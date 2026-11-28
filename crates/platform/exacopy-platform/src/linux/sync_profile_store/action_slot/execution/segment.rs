use std::cell::Cell;
use std::io::{self, Read, Seek, SeekFrom, Write};

mod intent;
pub use intent::ConfirmedChildGate;
pub(in crate::linux) use intent::NativeIntentReadback;

use exacopy_endpoint::{JournalFileBarrier, JournalSegment};

use super::{MAX_LEDGER_BYTES, ORIGIN_BYTES, SpentAction};
use crate::linux::job::FIRST_SEGMENT;
use crate::linux::sync_profile_store::pin::{AppendPin, Stamp};

// Bare projections are data. Only the trusted application joins these to an
// actual selected storage writer and supplies the real managed revocation guard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// One of the two allowed managed successor append kinds.
pub enum FrameKind {
	/// The intent successor frame.
	Intent,
	/// The observed successor frame.
	Observed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Exact selected sequence, digest, and physical extent of a ledger cut.
pub struct Boundary {
	/// Sequence of the last complete frame.
	pub sequence: u64,
	/// Digest of the last complete frame.
	pub digest: [u8; 32],
	/// Byte position immediately after the last complete frame.
	pub extent: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Exact append window selected by the trusted storage writer.
pub struct FrameWindow {
	/// Required successor kind.
	pub kind: FrameKind,
	/// Original ledger cut before this effect.
	pub start: Boundary,
	/// Exclusive physical extent of this planned append.
	pub end: u64,
	/// Digest of the acknowledged claim selected by the application.
	pub claim: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LedgerPhase {
	Origin(Boundary),
	AwaitIntentReadback(u64),
	Intent(Boundary),
	Complete,
	Retired,
}

#[derive(Clone, Copy)]
struct Active {
	window: FrameWindow,
}

struct SegmentState<'a, 'held> {
	slot: &'a SpentAction<'held>,
	pin: AppendPin,
	stamp: Cell<Stamp>,
	extent: Cell<u64>,
	phase: Cell<LedgerPhase>,
	active: Cell<Option<Active>>,
	claim: [u8; 32],
	// Concrete trusted app clock sampling under the already-held parent
	// revocation guard. It may not acquire locks or perform native discovery.
	clock: &'a dyn Fn() -> io::Result<()>,
}

/// Original native segment with writes confined to an active framed window.
pub struct ManagedSegment<'state, 'held>(&'state SegmentState<'state, 'held>);
/// Guarded append and readback controls for the original native segment.
pub struct FrameControl<'state, 'held>(&'state SegmentState<'state, 'held>);

impl<'held> SpentAction<'held> {
	/// Consumes this acknowledgment and lends the original guarded append handle once.
	///
	/// # Errors
	///
	/// Refuses inconsistent selected geometry, custody or native segment opening.
	pub fn with_segment<R, E>(
		self,
		prepared: Boundary,
		claim: [u8; 32],
		clock: &dyn Fn() -> io::Result<()>,
		run: impl for<'state> FnOnce(
			ManagedSegment<'state, 'held>,
			FrameControl<'state, 'held>,
		) -> Result<R, E>,
	) -> Result<R, E>
	where
		E: From<io::Error>,
	{
		if prepared.sequence != 1
			|| prepared.extent != ORIGIN_BYTES as u64
			|| prepared.digest == [0; 32]
			|| claim == [0; 32]
		{
			return Err(refused().into());
		}
		self.check_on_original_slot().map_err(io::Error::other)?;
		self.scope.check_prepared().map_err(io::Error::other)?;
		let slot = self.scope.slot;
		// Consuming self before this construction provides the single attempt.
		let pin = slot
			.segment
			.derive_append(&slot.directory, slot.selection.unique_mount)
			.map_err(io::Error::other)?;
		let state = SegmentState {
			slot: &self,
			pin,
			stamp: Cell::new(slot.segment.stamp),
			extent: Cell::new(prepared.extent),
			phase: Cell::new(LedgerPhase::Origin(prepared)),
			active: Cell::new(None),
			claim,
			clock,
		};
		state.check_idle()?;
		run(ManagedSegment(&state), FrameControl(&state))
	}
}

impl<'state, 'held> FrameControl<'state, 'held> {
	/// Arms one exact native frame window under the trusted parent effect guard.
	///
	/// # Errors
	///
	/// Refuses wrong phase, claim, geometry, custody or admission.
	pub fn arm<G>(
		&self,
		window: FrameWindow,
		enter: impl FnOnce() -> io::Result<G>,
	) -> io::Result<FrameGuard<'state, 'held, G>> {
		let state = self.0;
		let result = (|| {
			state.check_idle()?;
			check_window(state.phase.get(), state.claim, window)?;
			if state.extent.get() != window.start.extent
				|| (&state.pin.file).stream_position()? != window.start.extent
			{
				return Err(refused());
			}
			if window.kind == FrameKind::Observed {
				state
					.slot
					.scope
					.destination
					.recheck_published_scope()
					.map_err(io::Error::other)?;
			}
			let guard = enter()?;
			(state.clock)()?;
			state.active.set(Some(Active { window }));
			Ok(FrameGuard {
				state,
				_guard: guard,
			})
		})();
		state.retire_if_failed(result)
	}
}

/// Lexical append window retaining the parent guard through write and synchronization.
pub struct FrameGuard<'state, 'held, G> {
	state: &'state SegmentState<'state, 'held>,
	_guard: G,
}

impl<G> Drop for FrameGuard<'_, '_, G> {
	fn drop(&mut self) {
		if let Some(active) = self.state.active.take() {
			let finished = match active.window.kind {
				FrameKind::Intent => LedgerPhase::AwaitIntentReadback(active.window.end),
				FrameKind::Observed => LedgerPhase::Complete,
			};
			if self.state.phase.get() != finished {
				self.state.retire();
			}
		}
	}
}

impl SegmentState<'_, '_> {
	fn retire(&self) {
		self.active.set(None);
		self.phase.set(LedgerPhase::Retired);
		self.slot.scope.destination.retire_execution();
	}

	fn retire_if_failed<T>(&self, result: io::Result<T>) -> io::Result<T> {
		if result.is_err() {
			self.retire();
		}
		result
	}

	fn check_idle(&self) -> io::Result<()> {
		if self.phase.get() == LedgerPhase::Retired || self.active.get().is_some() {
			return Err(refused());
		}
		self.slot
			.check_on_original_slot()
			.map_err(io::Error::other)?;
		self.check_file()
	}

	fn inspect(&self, extent: u64) -> io::Result<Stamp> {
		self.pin
			.observe(
				&self.slot.scope.slot.directory,
				FIRST_SEGMENT.as_bytes(),
				extent,
			)
			.map_err(io::Error::other)
	}

	fn check_file(&self) -> io::Result<()> {
		if self.inspect(self.extent.get())? != self.stamp.get() {
			return Err(refused());
		}
		Ok(())
	}

	fn active_effect(&self) -> io::Result<FrameWindow> {
		let active = self.active.get().ok_or_else(refused)?;
		check_window(self.phase.get(), self.claim, active.window)?;
		self.check_file()?;
		let mut file = &self.pin.file;
		if file.stream_position()? != self.extent.get() {
			return Err(refused());
		}
		Ok(active.window)
	}
}

impl Read for ManagedSegment<'_, '_> {
	fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
		let state = self.0;
		state.retire_if_failed(state.check_idle())?;
		let result = (&state.pin.file).read(output);
		if result
			.as_ref()
			.is_err_and(|cause| cause.kind() == io::ErrorKind::Interrupted)
		{
			return result;
		}
		state.retire_if_failed(result)
	}
}

impl Seek for ManagedSegment<'_, '_> {
	fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
		let state = self.0;
		// The storage owner only seeks within the selected finite extent or
		// observes current position. No other cursor is useful to this adapter.
		let result = state.check_idle().and_then(|()| {
			match position {
				SeekFrom::Start(at) if at <= state.extent.get() => {}
				SeekFrom::Current(0) => {}
				_ => return Err(refused()),
			}
			(&state.pin.file).seek(position)
		});
		state.retire_if_failed(result)
	}
}

impl Write for ManagedSegment<'_, '_> {
	fn write(&mut self, input: &[u8]) -> io::Result<usize> {
		let state = self.0;
		let admitted = (|| {
			let window = state.active_effect()?;
			let offset = state.extent.get();
			let next = offset.checked_add(input.len() as u64).ok_or_else(refused)?;
			if input.is_empty() || offset < window.start.extent || next > window.end {
				return Err(refused());
			}
			(state.clock)()?;
			Ok(offset)
		})();
		let offset = state.retire_if_failed(admitted).map_err(io::Error::other)?;
		let write = (&state.pin.file).write(input);
		if write
			.as_ref()
			.is_err_and(|cause| cause.kind() == io::ErrorKind::Interrupted)
		{
			return write;
		}
		let count = state.retire_if_failed(write)?;
		let confirmed = (|| {
			if count == 0 || count > input.len() {
				return Err(refused());
			}
			let extent = offset + count as u64;
			let observed = state.inspect(extent)?;
			let mut file = &state.pin.file;
			if file.stream_position()? != extent {
				return Err(refused());
			}
			state.stamp.set(observed);
			state.extent.set(extent);
			Ok(count)
		})();
		state.retire_if_failed(confirmed).map_err(io::Error::other)
	}

	fn flush(&mut self) -> io::Result<()> {
		self.0.retire();
		Err(refused())
	}
}

impl JournalSegment for ManagedSegment<'_, '_> {
	const BARRIER: JournalFileBarrier = JournalFileBarrier::SyncAll;

	fn regular_length(&self) -> io::Result<Option<u64>> {
		let state = self.0;
		state.retire_if_failed(state.check_idle().map(|()| Some(state.extent.get())))
	}

	fn sync(&self) -> io::Result<()> {
		let state = self.0;
		let result = (|| {
			let window = state.active_effect()?;
			if state.extent.get() != window.end {
				return Err(refused());
			}
			(state.clock)()?;
			state.pin.file.sync_all()?;
			state.check_file()?;
			state.phase.set(match window.kind {
				FrameKind::Intent => LedgerPhase::AwaitIntentReadback(window.end),
				FrameKind::Observed => LedgerPhase::Complete,
			});
			Ok(())
		})();
		state.retire_if_failed(result)
	}
}

fn check_window(phase: LedgerPhase, claim: [u8; 32], window: FrameWindow) -> io::Result<()> {
	let valid = match (phase, window.kind) {
		(LedgerPhase::Origin(start), FrameKind::Intent) if start == window.start => window
			.end
			.checked_sub(start.extent)
			.is_some_and(|bytes| (220..=474).contains(&bytes)),
		(LedgerPhase::Intent(start), FrameKind::Observed) if start == window.start => {
			window.end.checked_sub(start.extent) == Some(243)
		}
		_ => false,
	};
	if !valid || window.claim != claim || window.end > MAX_LEDGER_BYTES {
		return Err(refused());
	}
	Ok(())
}

fn refused() -> io::Error {
	io::Error::new(
		io::ErrorKind::PermissionDenied,
		"managed original ledger window refused",
	)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn only_exact_original_phase_and_claim_can_arm_a_bounded_frame() {
		let origin = Boundary {
			sequence: 1,
			digest: [3; 32],
			extent: 432,
		};
		let valid = FrameWindow {
			kind: FrameKind::Intent,
			start: origin,
			end: 652,
			claim: [5; 32],
		};
		assert!(check_window(LedgerPhase::Origin(origin), [5; 32], valid).is_ok());
		assert!(check_window(LedgerPhase::Origin(origin), [7; 32], valid).is_err());
		assert!(check_window(LedgerPhase::Complete, [5; 32], valid).is_err());
		assert!(
			check_window(
				LedgerPhase::Origin(origin),
				[5; 32],
				FrameWindow { end: 651, ..valid }
			)
			.is_err()
		);
		let intent = Boundary {
			sequence: 2,
			digest: [9; 32],
			extent: 906,
		};
		let observed = FrameWindow {
			kind: FrameKind::Observed,
			start: intent,
			end: 1149,
			claim: [5; 32],
		};
		assert!(check_window(LedgerPhase::Intent(intent), [5; 32], observed).is_ok());
		assert!(check_window(LedgerPhase::AwaitIntentReadback(906), [5; 32], observed).is_err());
		assert!(
			check_window(
				LedgerPhase::Intent(intent),
				[5; 32],
				FrameWindow {
					end: 1150,
					..observed
				}
			)
			.is_err()
		);
		let substitute = Boundary {
			digest: [11; 32],
			..intent
		};
		assert!(check_window(LedgerPhase::Intent(substitute), [5; 32], observed).is_err());
	}
}
