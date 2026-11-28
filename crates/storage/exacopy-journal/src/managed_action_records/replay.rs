use core::fmt;

use crate::frame::{ChainHead, Frame, FrameKind, FrameReader};
use crate::managed_action_prepared::{
	MANAGED_ACTION_PREPARED_FRAME_BYTES, ManagedActionPrepared, match_managed_action_prepared,
};
use crate::managed_activation_claim::{
	ManagedActivationClaim, ManagedActivationClaimDigest, ManagedActivationPrepared,
	match_managed_activation_claim,
};

use super::{
	INTENT_MAX_BYTES, ManagedActionObserved, ManagedActionRecordError as Error,
	ManagedActionSource, OBSERVED_BYTES, decode_intent, decode_observed,
};

/// Intended approval, survivor, and optional independent child record selection.
///
/// The caller must authenticate these expectations and obtain the supplied
/// claim bytes independently from the journal. The matcher joins the claim
/// to the selected origin and checks all selected fields using that claim.
pub struct ManagedActionSelection<'input, 'name> {
	/// Actual separately supplied claim bytes.
	pub claim_bytes: &'input [u8],
	/// Complete expected claim, including independently selected A, H, G and E.
	pub expected_claim: &'input ManagedActivationClaim,
	/// Exact independently selected source observation.
	pub source: ManagedActionSource<'name>,
	/// Optional independently checked child fields to compare with kind 28.
	pub observed: Option<ManagedActionObserved>,
}

/// Last verified byte boundary in the selected managed sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagedActionBoundary {
	head: ChainHead,
	extent: u64,
}

impl ManagedActionBoundary {
	/// Exact head at this boundary.
	#[must_use]
	pub const fn head(self) -> ChainHead {
		self.head
	}

	/// Logical byte extent measured from the start of the supplied slice.
	#[must_use]
	pub const fn extent(self) -> u64 {
		self.extent
	}
}

/// Exact selected history at the end of the supplied slice.
///
/// This is an observation of bytes. All variants require separate native
/// evidence for actual EOF, custody, or persistence. Child agreement across
/// separate ledgers cannot establish managed causal association.
#[derive(Debug, Eq, PartialEq)]
pub enum ManagedActionHistory<'name> {
	/// A matching origin with no successor bytes. Claim status is separate.
	OriginOnly(ManagedActionBoundary),
	/// The matching intent is the last record. Reconciliation is required.
	Intent {
		/// Verified intent boundary.
		boundary: ManagedActionBoundary,
		/// Exact matched claim commitment.
		claim: ManagedActivationClaimDigest,
		/// Exact selected survivor observation.
		source: ManagedActionSource<'name>,
	},
	/// A structurally valid observed record follows the matching intent.
	ObservedRecord {
		/// Verified intent boundary.
		intent: ManagedActionBoundary,
		/// Verified observed record boundary.
		boundary: ManagedActionBoundary,
		/// Exact matched claim commitment.
		claim: ManagedActivationClaimDigest,
		/// Exact selected survivor observation.
		source: ManagedActionSource<'name>,
		/// Recorded child facts. These never prove the actual child or causality.
		observed: ManagedActionObserved,
	},
}

/// Refused managed history with its last verified prefix, if any.
///
/// The prefix marks verified bytes only. It cannot be used as a clean cut
/// or an EOF observation. Underlying frame offsets are relative to the suffix.
#[derive(Debug)]
pub struct ManagedActionReplayError {
	prefix: Option<ManagedActionBoundary>,
	cause: Error,
}

impl ManagedActionReplayError {
	/// Last verified byte boundary before the refusal.
	#[must_use]
	pub const fn prefix(&self) -> Option<ManagedActionBoundary> {
		self.prefix
	}

	/// Specific refusal cause.
	#[must_use]
	pub const fn cause(&self) -> &Error {
		&self.cause
	}
}

impl fmt::Display for ManagedActionReplayError {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		fmt::Display::fmt(&self.cause, formatter)
	}
}

impl core::error::Error for ManagedActionReplayError {
	fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
		Some(&self.cause)
	}
}

/// Matches a selected origin and exactly zero, one or two ordered successors.
///
/// The original kind 45 is matched in its private codec. Kind 27 needs an
/// independently selected claim and survivor. Kind 28 records child facts
/// and checks an independent child projection when supplied. This function
/// accepts only logical slice ends. It performs no I/O and yields no permit.
///
/// # Errors
/// Refuses an invalid origin or successor, missing or mismatched selected
/// claim or observation, unsupported kind or sequence, or trailing bytes.
/// The reported prefix is retained independently from the refused suffix.
pub fn match_managed_action_history<'name>(
	bytes: &[u8],
	origin: &ManagedActionPrepared,
	prepared: ManagedActivationPrepared,
	selected: Option<&ManagedActionSelection<'_, 'name>>,
) -> Result<ManagedActionHistory<'name>, ManagedActionReplayError> {
	let (origin_bytes, suffix) = bytes
		.split_at_checked(MANAGED_ACTION_PREPARED_FRAME_BYTES)
		.ok_or(ManagedActionReplayError {
			prefix: None,
			cause: Error::Origin(
				crate::managed_action_prepared::ManagedActionPreparedError::Length,
			),
		})?;
	let accepted =
		match_managed_action_prepared(origin_bytes, origin, prepared).map_err(|cause| {
			ManagedActionReplayError {
				prefix: None,
				cause: Error::Origin(cause),
			}
		})?;
	let origin_end = ManagedActionBoundary {
		head: accepted.head,
		extent: accepted.extent,
	};
	if suffix.is_empty() {
		return Ok(ManagedActionHistory::OriginOnly(origin_end));
	}
	let after_origin = refusal_at(origin_end);
	let mut frames = FrameReader::new(suffix, accepted.head);
	let frame = required(
		&mut frames,
		FrameKind::SyncActionIntent,
		2,
		INTENT_MAX_BYTES,
	)
	.map_err(after_origin)?;
	let (claim_bytes, source) = decode_intent(frame.payload()).map_err(after_origin)?;
	let selected = selected.ok_or_else(|| after_origin(Error::MissingSelection))?;
	let claim = check_claim(origin, accepted, selected).map_err(after_origin)?;
	if claim.as_bytes() != &claim_bytes || source != selected.source {
		return Err(after_origin(Error::SelectionMismatch));
	}
	let intent = boundary(&frames, &frame);
	if frames.offset() == suffix.len() as u64 {
		return Ok(ManagedActionHistory::Intent {
			boundary: intent,
			claim,
			source: selected.source,
		});
	}

	let after_intent = refusal_at(intent);
	let frame = required(
		&mut frames,
		FrameKind::SyncActionObserved,
		3,
		OBSERVED_BYTES,
	)
	.map_err(after_intent)?;
	let observed = decode_observed(frame.payload()).map_err(after_intent)?;
	if selected
		.observed
		.is_some_and(|expected| expected != observed)
	{
		return Err(after_intent(Error::SelectionMismatch));
	}
	let end = boundary(&frames, &frame);
	if frames.offset() != suffix.len() as u64 {
		return Err(refusal_at(end)(Error::Trailing));
	}
	Ok(ManagedActionHistory::ObservedRecord {
		intent,
		boundary: end,
		claim,
		source: selected.source,
		observed,
	})
}

fn refusal_at(
	boundary: ManagedActionBoundary,
) -> impl Fn(Error) -> ManagedActionReplayError + Copy {
	move |cause| ManagedActionReplayError {
		prefix: Some(boundary),
		cause,
	}
}

fn boundary(frames: &FrameReader<&[u8]>, frame: &Frame) -> ManagedActionBoundary {
	ManagedActionBoundary {
		head: frame.head(),
		extent: MANAGED_ACTION_PREPARED_FRAME_BYTES as u64 + frames.offset(),
	}
}

fn required(
	frames: &mut FrameReader<&[u8]>,
	kind: FrameKind,
	sequence: u64,
	maximum: usize,
) -> Result<Frame, Error> {
	let mut wrong_kind = false;
	let read = frames.next_frame_with_payload_limit(|recorded| {
		wrong_kind = kind != recorded;
		if wrong_kind { 0 } else { maximum }
	});
	if wrong_kind {
		return Err(Error::Kind);
	}
	let frame = read.map_err(Error::Frame)?.ok_or(Error::Length)?;
	if frame.head().sequence() != sequence {
		return Err(Error::Sequence);
	}
	Ok(frame)
}

pub(crate) fn check_claim(
	origin: &ManagedActionPrepared,
	prepared: ManagedActivationPrepared,
	selected: &ManagedActionSelection<'_, '_>,
) -> Result<ManagedActivationClaimDigest, Error> {
	let claim = selected.expected_claim;
	if claim.profile != origin.profile
		|| claim.pair != origin.pair
		|| claim.predecessor_generation != origin.predecessor_generation
		|| claim.predecessor_root != origin.predecessor_root
		|| claim.review_parent != origin.review_parent
		|| claim.action != origin.reviewed_action
		|| claim.child != origin.child
		|| claim.slot != origin.slot
		|| claim.segment != origin.segment
		|| claim.prepared != prepared
	{
		return Err(Error::ClaimOrigin);
	}
	match_managed_activation_claim(selected.claim_bytes, claim).map_err(Error::Claim)
}
