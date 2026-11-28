use std::io;

use super::{Boundary, FrameControl, LedgerPhase, MAX_LEDGER_BYTES, SegmentState, refused};

// This observation is lent only within the original native reread continuation.
// It does not replace the combined managed and ordinary effect grant.
pub(in crate::linux) struct NativeIntentReadback(());

/// Scoped token for the real same-segment readback of the original selected intent.
pub struct ConfirmedChildGate<'gate, 'state, 'held> {
	state: &'gate SegmentState<'state, 'held>,
	selected: Boundary,
	bytes: &'gate [u8],
}

impl<'state, 'held> FrameControl<'state, 'held> {
	// The actual trusted SDK supplies its fixed verifier with full independent
	// selection. It compares the parsed literal snapshot to the actual held
	// storage writer's confirmed current intent, and owns the semantic check.
	// The mutable context prevents two simultaneous captures of the same writer.
	/// Rereads the original native segment before the trusted application verifies its literal bytes.
	///
	/// The verifier must join independent selection to the held storage writer and
	/// return the exact selected cut. The child callback borrows this readback.
	///
	/// # Errors
	///
	/// Refuses mismatch, changed custody, failed verification, or a child callback error.
	pub fn with_confirmed_intent<C, R, E>(
		&self,
		selected: Boundary,
		context: &mut C,
		verify: impl FnOnce(&mut C, &[u8]) -> Result<Boundary, E>,
		run: impl FnOnce(&mut C, &ConfirmedChildGate<'_, 'state, 'held>) -> Result<R, E>,
	) -> Result<R, E>
	where
		E: From<io::Error>,
	{
		let state = self.0;
		let result = (|| {
			let expected_phase = LedgerPhase::AwaitIntentReadback(selected.extent);
			if state.phase.get() != expected_phase
				|| selected.sequence != 2
				|| selected.digest == [0; 32]
				|| state.extent.get() != selected.extent
			{
				return Err(refused().into());
			}
			state.check_idle()?;
			let original_stamp = state.stamp.get();
			let mut scratch = [0; MAX_LEDGER_BYTES as usize];
			let bytes = scratch
				.get_mut(..selected.extent as usize)
				.ok_or_else(refused)?;
			let slot = state.slot.scope.slot;
			verify_literal_cut(
				selected,
				bytes,
				|output| {
					slot.segment
						.reread_grown_segment(
							&slot.directory,
							slot.selection.unique_mount,
							original_stamp,
							output,
						)
						.map_err(io::Error::other)
				},
				|actual| verify(context, actual),
				|| {
					if state.phase.get() != expected_phase
						|| state.stamp.get() != original_stamp
						|| state.extent.get() != selected.extent
					{
						return Err(refused());
					}
					state.check_idle()
				},
			)?;
			state
				.slot
				.scope
				.destination
				.bind_confirmed_child_intent(NativeIntentReadback(()))
				.map_err(io::Error::other)?;
			state.phase.set(LedgerPhase::Intent(selected));
			let gate = ConfirmedChildGate {
				state,
				selected,
				bytes,
			};
			run(context, &gate)
		})();
		if result.is_err() {
			state.retire();
		}
		result
	}
}

impl ConfirmedChildGate<'_, '_, '_> {
	/// Recheck the original parent scope and exact previously verified intent
	/// before a bounded child effect. Call before acquiring either effect mutex.
	///
	/// # Errors
	///
	/// Refuses changed custody, phase, native extent or literal history, and
	/// retires this invocation. The caller still needs both live effect guards.
	pub fn recheck_child_effect(&self) -> io::Result<()> {
		let state = self.state;
		let result = (|| {
			if state.phase.get() != LedgerPhase::Intent(self.selected) {
				return Err(refused());
			}
			state.check_idle()?;
			let stamp = state.stamp.get();
			let slot = state.slot.scope.slot;
			let mut scratch = [0; MAX_LEDGER_BYTES as usize];
			let output = &mut scratch[..self.bytes.len()];
			match_confirmed_readback(
				self.bytes,
				output,
				|output| {
					slot.segment
						.reread_grown_segment(
							&slot.directory,
							slot.selection.unique_mount,
							stamp,
							output,
						)
						.map_err(io::Error::other)
				},
				|| {
					if state.stamp.get() != stamp
						|| state.phase.get() != LedgerPhase::Intent(self.selected)
					{
						return Err(refused());
					}
					state.check_idle()
				},
			)
		})();
		state.retire_if_failed(result)
	}
}

impl Drop for ConfirmedChildGate<'_, '_, '_> {
	fn drop(&mut self) {
		self.state.slot.scope.destination.clear_child_reservation();
	}
}

fn match_confirmed_readback(
	expected: &[u8],
	output: &mut [u8],
	read: impl FnOnce(&mut [u8]) -> io::Result<()>,
	postflight: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
	read(output)?;
	if output != expected {
		return Err(refused());
	}
	postflight()
}

fn verify_literal_cut<E: From<io::Error>>(
	selected: Boundary,
	bytes: &mut [u8],
	read: impl FnOnce(&mut [u8]) -> io::Result<()>,
	verify: impl FnOnce(&[u8]) -> Result<Boundary, E>,
	postflight: impl FnOnce() -> io::Result<()>,
) -> Result<(), E> {
	read(bytes)?;
	if verify(bytes)? != selected {
		return Err(refused().into());
	}
	postflight()?;
	Ok(())
}

#[cfg(test)]
mod tests {
	use std::cell::Cell;

	use super::*;

	const SELECTED: Boundary = Boundary {
		sequence: 2,
		digest: [7; 32],
		extent: 652,
	};

	#[test]
	fn missing_original_read_never_reaches_verifier_or_custody_acceptance() {
		let result = verify_literal_cut::<io::Error>(
			SELECTED,
			&mut [0; 3],
			|output| {
				output[0] = b'a';
				Err(io::ErrorKind::UnexpectedEof.into())
			},
			|_| panic!("partial output cannot reach the verifier"),
			|| panic!("failed read cannot reach final custody"),
		);
		assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
	}

	#[test]
	fn literal_decode_failure_and_fake_head_never_reach_custody_acceptance() {
		for decode in [false, true] {
			let result = verify_literal_cut::<io::Error>(
				SELECTED,
				&mut [0; 3],
				|output| {
					output.copy_from_slice(b"abc");
					Ok(())
				},
				|actual| {
					assert_eq!(actual, b"abc");
					if decode {
						return Ok(Boundary {
							digest: [9; 32],
							..SELECTED
						});
					}
					Err(io::ErrorKind::InvalidData.into())
				},
				|| panic!("invalid intent cannot reach final custody"),
			);
			assert_eq!(
				result.unwrap_err().kind(),
				if decode {
					io::ErrorKind::PermissionDenied
				} else {
					io::ErrorKind::InvalidData
				}
			);
		}
	}

	#[test]
	fn exact_verified_boundary_still_requires_unchanged_epoch_and_names() {
		// A fresh original read, not a repeated boundary scalar, determines
		// later eligibility. Same-length changed bytes cannot pass postflight.
		let changed_bytes = match_confirmed_readback(
			b"abc",
			&mut [0; 3],
			|output| {
				output.copy_from_slice(b"axc");
				Ok(())
			},
			|| panic!("changed literal history must refuse before postflight"),
		);
		assert_eq!(
			changed_bytes.unwrap_err().kind(),
			io::ErrorKind::PermissionDenied
		);
		let late_change = match_confirmed_readback(
			b"abc",
			&mut [0; 3],
			|output| {
				output.copy_from_slice(b"abc");
				Ok(())
			},
			|| Err(io::ErrorKind::NotFound.into()),
		);
		assert_eq!(late_change.unwrap_err().kind(), io::ErrorKind::NotFound);

		for changed in [false, true] {
			let verified = Cell::new(false);
			let result = verify_literal_cut::<io::Error>(
				SELECTED,
				&mut [0; 3],
				|output| {
					output.copy_from_slice(b"abc");
					Ok(())
				},
				|actual| {
					assert_eq!(actual, b"abc");
					verified.set(true);
					Ok(SELECTED)
				},
				|| {
					assert!(verified.get());
					if changed {
						Err(io::Error::other("original native stamp changed"))
					} else {
						Ok(())
					}
				},
			);
			assert_eq!(result.is_err(), changed);
		}
	}
}
