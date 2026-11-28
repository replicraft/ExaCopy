//! Exact managed journal readback on the original supplied segment.

use std::io;

use exacopy_endpoint::{JournalFileBarrier, JournalSegment};

use super::{DurableJournal, DurableJournalError, check_length, frame_end, restore_boundary};
use crate::frame::{ChainHead, FrameKind, FrameWriter};
use crate::managed_action_prepared::{MANAGED_ACTION_PREPARED_FRAME_BYTES, ManagedActionPrepared};
use crate::managed_action_records::{
	MAX_MANAGED_ACTION_HISTORY_BYTES, ManagedActionBoundary, ManagedActionObserved,
	ManagedActionSelection, ManagedActionSource, check_claim, encode_managed_action_intent,
	encode_managed_action_observed,
};
use crate::managed_activation_claim::{
	ManagedActivationClaim, ManagedActivationClaimDigest, ManagedActivationPrepared,
};

mod error;
mod readback;
mod segment;
#[cfg(test)]
mod tests;

pub use error::{
	ManagedActionReadbackError, ManagedActionWriteError, ManagedActionWriteInterruption,
};
use readback::read_selection;
use segment::Segment;

/// Independent historical selection for one managed writer invocation.
pub struct ManagedActionJournalSelection<'input, 'name> {
	/// Independently selected prepared-origin fields.
	pub origin: &'input ManagedActionPrepared,
	/// Independently selected exact prepared head and extent.
	pub prepared: ManagedActivationPrepared,
	/// Literal claim bytes obtained independently from the original native slot.
	pub claim_bytes: &'input [u8],
	/// Complete expected claim from independently authenticated selection.
	pub expected_claim: &'input ManagedActivationClaim,
	/// Independently measured survivor from the original held scope.
	pub source: ManagedActionSource<'name>,
}

impl<'input, 'name> ManagedActionJournalSelection<'input, 'name> {
	fn for_replay(
		&self,
		observed: Option<ManagedActionObserved>,
	) -> ManagedActionSelection<'input, 'name> {
		ManagedActionSelection {
			claim_bytes: self.claim_bytes,
			expected_claim: self.expected_claim,
			source: self.source,
			observed,
		}
	}
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
	Prepared,
	Intent(ManagedActionBoundary),
	Observed,
}

/// Storage-side writer for the closed managed 45 → 27 → 28 sequence.
///
/// The consuming integration supplies the original named segment under the
/// held leases and its single native handoff after actual claim acknowledgement.
/// The adapter must recheck named custody when inspecting length and gate
/// writes and barriers independently. Generic segment I/O and selected bytes
/// confer no such authority. This type cannot authorize child operations.
pub struct ManagedActionJournal<'input, 'name, S> {
	selection: ManagedActionJournalSelection<'input, 'name>,
	journal: Option<DurableJournal<Segment<S>>>,
	phase: Phase,
	intent_payload: Vec<u8>,
	claim: ManagedActivationClaimDigest,
}

/// Exact proposed I/O window for one managed frame on the held segment.
///
/// The writer constructs this data from its checked starting boundary and
/// the canonical payload. The native admission callback must independently
/// verify custody and arm only this write/barrier window. These values convey
/// no claim acknowledgement, grant, or child authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlannedAppendWindow {
	kind: FrameKind,
	start_head: ChainHead,
	start_extent: u64,
	end_extent: u64,
	claim: ManagedActivationClaimDigest,
}

impl PlannedAppendWindow {
	/// The only frame kind proposed for the next append.
	#[must_use]
	pub const fn kind(self) -> FrameKind {
		self.kind
	}

	/// Exact accepted head immediately before this append.
	#[must_use]
	pub const fn start_head(self) -> ChainHead {
		self.start_head
	}

	/// Inclusive start offset of the proposed write window.
	#[must_use]
	pub const fn start_extent(self) -> u64 {
		self.start_extent
	}

	/// Exclusive end offset of the proposed write window.
	#[must_use]
	pub const fn end_extent(self) -> u64 {
		self.end_extent
	}

	/// Exact number of bytes of this complete envelope.
	#[must_use]
	pub const fn frame_bytes(self) -> u64 {
		self.end_extent - self.start_extent
	}

	/// Commitment to the exact independently matched claim bytes.
	#[must_use]
	pub const fn claim(self) -> ManagedActivationClaimDigest {
		self.claim
	}
}

/// Readback-confirmed kind 27 borrowed from the original storage writer.
///
/// The caller joins this with the original native spent slot, actual effect
/// gate and current managed and child authority before native job creation.
#[derive(Debug)]
#[must_use]
pub struct HeldManagedIntent<'writer> {
	boundary: &'writer ManagedActionBoundary,
}

impl HeldManagedIntent<'_> {
	/// The readback-confirmed intent boundary on the supplied segment.
	#[must_use]
	pub const fn boundary(&self) -> ManagedActionBoundary {
		*self.boundary
	}
}

impl<'input, 'name, S: JournalSegment> ManagedActionJournal<'input, 'name, S> {
	/// Takes the original segment at the exact independently selected origin.
	///
	/// Performs no writes or barriers. It reads the 432-byte origin and probes
	/// physical EOF. The caller establishes initial origin durability and
	/// retains namespace custody.
	///
	/// # Errors
	/// Refuses unsupported barriers, malformed selection, or record, physical
	/// read, length and cursor failures.
	pub fn open(
		mut segment: S,
		selection: ManagedActionJournalSelection<'input, 'name>,
	) -> Result<Self, ManagedActionWriteError> {
		use ManagedActionWriteError as Error;

		if S::BARRIER != JournalFileBarrier::SyncAll {
			return Err(Error::BeforeAppend(ManagedActionReadbackError::Journal(
				DurableJournalError::UnexpectedBarrier {
					expected: JournalFileBarrier::SyncAll,
					actual: S::BARRIER,
				},
			)));
		}
		let end = MANAGED_ACTION_PREPARED_FRAME_BYTES as u64;
		if selection.prepared.extent != end || selection.prepared.head.sequence() != 1 {
			return Err(Error::BeforeAppend(
				ManagedActionReadbackError::UnexpectedCut,
			));
		}
		let claim = check_claim(
			selection.origin,
			selection.prepared,
			&selection.for_replay(None),
		)
		.map_err(Error::Record)?;
		let intent_payload =
			encode_managed_action_intent(claim, selection.source).map_err(Error::Record)?;
		let boundary = open_boundary(&mut segment, end, &selection).map_err(Error::BeforeAppend)?;
		Ok(Self {
			selection,
			journal: Some(DurableJournal {
				writer: Some(FrameWriter::new(Segment::new(segment), boundary.head())),
				end,
			}),
			phase: Phase::Prepared,
			intent_payload,
			claim,
		})
	}

	/// Appends and confirms exactly one selected kind 27.
	///
	/// Admission receives the exact window once, immediately before the first
	/// write. The returned guard covers the complete frame and barrier and
	/// releases before readback. The native adapter independently verifies
	/// the window against its acknowledged claim and active held scope.
	///
	/// # Errors
	/// Refuses a wrong phase. Failure of a started transition, including
	/// precheck, admission, append, barrier or readback, retires the writer.
	pub fn append_intent<G>(
		&mut self,
		enter: impl FnOnce(PlannedAppendWindow) -> io::Result<G>,
	) -> Result<HeldManagedIntent<'_>, ManagedActionWriteError> {
		use ManagedActionWriteError as Error;

		if self.phase != Phase::Prepared {
			return Err(Error::Phase);
		}
		let mut journal = self.journal.take().ok_or(Error::Retired)?;
		let boundary = append(
			&mut journal,
			&self.selection,
			self.selection.prepared.head,
			self.claim,
			AppendRecord {
				kind: FrameKind::SyncActionIntent,
				payload: &self.intent_payload,
				observed: None,
			},
			enter,
		)?;
		self.journal = Some(journal);
		self.phase = Phase::Intent(boundary);
		self.intent_witness()
	}

	/// Reconfirms the exact current kind 27 and physical EOF without effects.
	///
	/// # Errors
	/// Refuses a missing intent or retired writer. Any failed held recheck
	/// permanently retires the writer.
	pub fn recheck_intent(&mut self) -> Result<HeldManagedIntent<'_>, ManagedActionWriteError> {
		use ManagedActionWriteError as Error;

		let Phase::Intent(expected) = self.phase else {
			return Err(Error::Phase);
		};
		let mut journal = self.journal.take().ok_or(Error::Retired)?;
		confirm(&mut journal, &self.selection, expected.head(), None)
			.map_err(Error::BeforeAppend)?;
		self.journal = Some(journal);
		self.intent_witness()
	}

	/// Appends and confirms the final kind 28 on the original segment.
	///
	/// Child values are historical fields. The caller must derive them from
	/// the same invocation while retaining the independently checked original
	/// child receipt and terminal journal. Uses the same one-window admission
	/// and guard lifetime as [Self::append_intent].
	///
	/// # Errors
	/// Refuses a wrong phase, invalid child fields, failed precheck, admission,
	/// append, barrier or readback. A failed closeout after taking the writer
	/// retires it. Success permanently closes it to new appends.
	pub fn append_observed<G>(
		&mut self,
		child: ManagedActionObserved,
		enter: impl FnOnce(PlannedAppendWindow) -> io::Result<G>,
	) -> Result<ManagedActionBoundary, ManagedActionWriteError> {
		use ManagedActionWriteError as Error;

		let Phase::Intent(intent) = self.phase else {
			return Err(Error::Phase);
		};
		let mut journal = self.journal.take().ok_or(Error::Retired)?;
		let payload = encode_managed_action_observed(child).map_err(Error::Record)?;
		let boundary = append(
			&mut journal,
			&self.selection,
			intent.head(),
			self.claim,
			AppendRecord {
				kind: FrameKind::SyncActionObserved,
				payload: &payload,
				observed: Some(child),
			},
			enter,
		)?;
		self.phase = Phase::Observed;
		Ok(boundary)
	}

	fn intent_witness(&self) -> Result<HeldManagedIntent<'_>, ManagedActionWriteError> {
		if let Phase::Intent(boundary) = &self.phase {
			return Ok(HeldManagedIntent { boundary });
		}
		Err(ManagedActionWriteError::Phase)
	}
}

impl<S> std::fmt::Debug for ManagedActionJournal<'_, '_, S> {
	fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		formatter
			.debug_struct("ManagedActionJournal")
			.field("phase", &self.phase)
			.field("writer_present", &self.journal.is_some())
			.finish_non_exhaustive()
	}
}

fn open_boundary<S: JournalSegment>(
	segment: &mut S,
	end: u64,
	selection: &ManagedActionJournalSelection<'_, '_>,
) -> Result<ManagedActionBoundary, ManagedActionReadbackError> {
	check_length(segment, end)?;
	let boundary = read_selection(segment, end, selection, None)?;
	restore_boundary(segment, end)?;
	Ok(boundary)
}

struct AppendRecord<'payload> {
	kind: FrameKind,
	payload: &'payload [u8],
	observed: Option<ManagedActionObserved>,
}

fn append<S: JournalSegment, G>(
	journal: &mut DurableJournal<Segment<S>>,
	selection: &ManagedActionJournalSelection<'_, '_>,
	previous: ChainHead,
	claim: ManagedActivationClaimDigest,
	record: AppendRecord<'_>,
	enter: impl FnOnce(PlannedAppendWindow) -> io::Result<G>,
) -> Result<ManagedActionBoundary, ManagedActionWriteError> {
	use ManagedActionWriteError as Error;

	let end = frame_end(journal.end, record.payload.len())
		.ok_or(Error::Append(DurableJournalError::OffsetOverflow))?;
	let limit = MAX_MANAGED_ACTION_HISTORY_BYTES as u64;
	if end > limit {
		return Err(Error::Append(DurableJournalError::SegmentTooLarge {
			length: end,
			limit,
		}));
	}
	let start = confirm(journal, selection, previous, None).map_err(Error::BeforeAppend)?;
	let window = PlannedAppendWindow {
		kind: record.kind,
		start_head: start.head(),
		start_extent: start.extent(),
		end_extent: end,
		claim,
	};
	let writer = journal.writer.as_mut().ok_or(Error::Retired)?;
	writer.sink_mut().begin_frame(window.start_extent());
	let synced = journal
		.append_admitted(record.kind, record.payload, || enter(window))
		.map_err(Error::Append)?;
	confirm(journal, selection, synced.head(), record.observed).map_err(Error::AfterAppend)
}

fn confirm<S: JournalSegment>(
	journal: &mut DurableJournal<Segment<S>>,
	selection: &ManagedActionJournalSelection<'_, '_>,
	expected: ChainHead,
	observed: Option<ManagedActionObserved>,
) -> Result<ManagedActionBoundary, ManagedActionReadbackError> {
	journal.confirm_boundary_using(expected, JournalFileBarrier::SyncAll, |segment, end| {
		read_selection(segment, end, selection, observed)
			.map(|boundary| (boundary.head(), boundary))
	})
}
