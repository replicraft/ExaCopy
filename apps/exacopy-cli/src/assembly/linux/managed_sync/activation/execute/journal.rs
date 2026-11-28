use std::cell::Cell;
use std::io;

use exacopy_endpoint::ReadView as _;

use exacopy_journal::frame::{ChainHead, FrameKind};
use exacopy_journal::managed_action_prepared::ManagedActionPrepared;
use exacopy_journal::managed_action_records::{
	ManagedActionBoundary, ManagedActionHistory, ManagedActionObserved, ManagedActionSelection,
	ManagedActionSource, match_managed_action_history,
};
use exacopy_journal::managed_activation_claim::{
	ManagedActivationClaim, ManagedActivationClaimDigest, ManagedActivationPrepared,
	match_managed_activation_claim,
};
use exacopy_journal::{ManagedActionJournal, ManagedActionJournalSelection, PlannedAppendWindow};
use exacopy_model::{CopyBinding, EntryId, JobId, RunEpoch, StageId};
use exacopy_platform::linux::RunningExecutable;
use exacopy_platform::linux::managed_create_new::{
	Boundary, ClaimAdmission, ClaimEffect, ConfirmedChildGate, FrameControl, FrameGuard,
	FrameKind as NativeFrameKind, FrameWindow, ManagedSegment, SpentAction,
};
use exacopy_transfer::linux::{CheckedChildCloseout, LocalCopyPlan, PublicApplyReceipt};

use crate::assembly::linux::public_stage::managed::{EffectTime, ParentTimeGuard};

use super::{
	ManagedCloseoutError, ManagedCreateNew, ManagedCreateNewError, ManagedIntentError as Error,
	ManagedParentPrefix, invalid_selection,
};

pub(super) struct ParentAdmission<'call, 'allocation> {
	pub(super) image: &'call RunningExecutable,
	pub(super) time: &'call EffectTime<'allocation>,
}

impl ParentAdmission<'_, '_> {
	pub(super) fn recheck_image(&self) -> io::Result<()> {
		self.image.recheck_observation()
	}

	fn enter_effect(&self) -> io::Result<ParentTimeGuard<'_>> {
		self.recheck_image()?;
		self.time.enter_parent()
	}
}

impl ClaimAdmission for ParentAdmission<'_, '_> {
	type Guard<'a>
		= ParentTimeGuard<'a>
	where
		Self: 'a;

	fn enter(&self, _effect: ClaimEffect) -> io::Result<Self::Guard<'_>> {
		self.enter_effect()
	}

	fn reaffirm_before_ack(&self) -> io::Result<()> {
		self.recheck_image()?;
		self.time.recheck().map(|_| ())
	}
}

pub(super) struct LedgerSelection<'choice, 'name> {
	pub(super) origin: &'choice ManagedActionPrepared,
	pub(super) prepared: ManagedActivationPrepared,
	pub(super) claim: &'choice ManagedActivationClaim,
	pub(super) expected_claim_digest: ManagedActivationClaimDigest,
	pub(super) source: ManagedActionSource<'name>,
}

type Writer<'pick, 'name, 'state, 'held> =
	ManagedActionJournal<'pick, 'name, ManagedSegment<'state, 'held>>;
type Outcome = Result<ManagedCreateNew, ManagedCreateNewError>;

pub(super) fn with_intent<'held, 'name>(
	spent: SpentAction<'held>,
	selected: LedgerSelection<'_, 'name>,
	admission: &ParentAdmission<'_, '_>,
	run: impl for<'writer, 'state> FnOnce(
		&mut Writer<'writer, 'name, 'state, 'held>,
		&FrameControl<'state, 'held>,
		&ConfirmedChildGate<'_, 'state, 'held>,
		ManagedActionBoundary,
		ManagedActivationClaimDigest,
	) -> Outcome,
) -> Outcome {
	let parent = Cell::new(ManagedParentPrefix::Prepared(selected.prepared));
	let claim = selected.expected_claim_digest;
	let attempt = || -> Result<Outcome, Error> {
		let actual_marker = *spent.claim_bytes();
		let actual_claim =
			match_managed_activation_claim(&actual_marker, selected.claim).map_err(Error::Claim)?;
		if actual_claim != claim {
			return Err(Error::Selection);
		}
		let prepared = boundary(selected.prepared.head, selected.prepared.extent);
		spent.with_segment(
			prepared,
			*actual_claim.as_bytes(),
			&|| admission.time.sample_active(),
			|segment, frames| {
				let fields = ManagedActionJournalSelection {
					origin: selected.origin,
					prepared: selected.prepared,
					claim_bytes: &actual_marker,
					expected_claim: selected.claim,
					source: selected.source,
				};
				let mut writer =
					ManagedActionJournal::open(segment, fields).map_err(Error::Writer)?;
				let intent = writer
					.append_intent(|window| arm(&frames, window, admission))
					.map_err(Error::Writer)?
					.boundary();
				parent.set(ManagedParentPrefix::StorageIntent(intent));
				frames.with_confirmed_intent(
					boundary(intent.head(), intent.extent()),
					&mut writer,
					|writer, actual| {
						let literal =
							checked_literal_intent(actual, &selected, &actual_marker, claim)?;
						let original = writer.recheck_intent().map_err(Error::Writer)?;
						if literal != original.boundary() {
							return Err(Error::Selection);
						}
						Ok(boundary(literal.head(), literal.extent()))
					},
					|writer, gate| Ok(run(writer, &frames, gate, intent, actual_claim)),
				)
			},
		)
	};
	attempt().map_err(|cause| ManagedCreateNewError::Intent {
		claim,
		parent: parent.get(),
		cause: Box::new(cause),
	})?
}

fn checked_literal_intent(
	actual: &[u8],
	selected: &LedgerSelection<'_, '_>,
	claim_bytes: &[u8],
	expected: ManagedActivationClaimDigest,
) -> Result<ManagedActionBoundary, Error> {
	let history = match_managed_action_history(
		actual,
		selected.origin,
		selected.prepared,
		Some(&ManagedActionSelection {
			claim_bytes,
			expected_claim: selected.claim,
			source: selected.source,
			observed: None,
		}),
	)
	.map_err(Error::Replay)?;
	match history {
		ManagedActionHistory::Intent {
			boundary, claim, ..
		} if claim == expected => Ok(boundary),
		_ => Err(Error::Selection),
	}
}

fn boundary(head: ChainHead, extent: u64) -> Boundary {
	Boundary {
		sequence: head.sequence(),
		digest: head.digest(),
		extent,
	}
}

fn arm<'call, 'state, 'held>(
	frames: &FrameControl<'state, 'held>,
	window: PlannedAppendWindow,
	admission: &'call ParentAdmission<'_, '_>,
) -> io::Result<FrameGuard<'state, 'held, ParentTimeGuard<'call>>> {
	let kind = match window.kind() {
		FrameKind::SyncActionIntent => NativeFrameKind::Intent,
		FrameKind::SyncActionObserved => NativeFrameKind::Observed,
		_ => return Err(invalid_selection()),
	};
	frames.arm(
		FrameWindow {
			kind,
			start: boundary(window.start_head(), window.start_extent()),
			end: window.end_extent(),
			claim: *window.claim().as_bytes(),
		},
		|| admission.enter_effect(),
	)
}

pub(super) struct ChildAssociation<'call, 'name> {
	pub(super) private: &'call LocalCopyPlan<'name>,
	pub(super) source: ManagedActionSource<'name>,
	pub(super) child: exacopy_journal::managed_activation_claim::ManagedActivationChild,
	pub(super) qualification: exacopy_journal::ApplyQualificationDigest,
}

pub(super) fn associate(
	writer: &mut Writer<'_, '_, '_, '_>,
	frames: &FrameControl<'_, '_>,
	admission: &ParentAdmission<'_, '_>,
	held: &CheckedChildCloseout<'_, '_>,
	expected: ChildAssociation<'_, '_>,
) -> Result<ManagedActionBoundary, ManagedCloseoutError> {
	use ManagedCloseoutError as Failure;

	let ChildAssociation {
		private,
		source,
		child,
		qualification,
	} = expected;
	let literal = held.receipt_bytes();
	let record = PublicApplyReceipt::decode(literal).map_err(Failure::Receipt)?;
	let receipt_bytes = u16::try_from(literal.len()).map_err(|_| Failure::ChildAssociation)?;
	let associated = record.association();
	let evidence = record.private().evidence();
	let published = held.published();
	let job =
		JobId::try_from_bytes(*child.job.as_bytes()).map_err(|_| Failure::ChildAssociation)?;
	let expected_binding = CopyBinding::new(
		job,
		EntryId::new(1),
		RunEpoch::new(child.epoch.get()),
		StageId::from_bytes(*child.entry.as_bytes()),
	);
	if &record != held.receipt()
		|| record.intent() != held.intent()
		|| held.binding() != expected_binding
		|| associated.owner_digest != held.owner()
		|| associated.public_plan != child.public_plan
		|| associated.public_entry != child.public_entry
		|| record.qualification() != qualification
		|| evidence.context != private.context()
		|| evidence.entry != child.entry
		|| evidence.source != source.identity
		|| evidence.destination != private.destination().root
		|| evidence.target != source.name
		|| evidence.stream.length.get() != source.measured.byte_len
		|| evidence.stream.digest.as_bytes() != &source.measured.content_digest
		|| evidence.stream.identity.device() != published.target.device
		|| evidence.stream.identity.inode() != published.target.inode
		|| evidence.destination.identity.device() != published.destination.device
		|| evidence.destination.identity.inode() != published.destination.inode
	{
		return Err(Failure::ChildAssociation);
	}
	let child = ManagedActionObserved {
		owner: associated.owner_digest,
		receipt_digest: *record.digest().as_bytes(),
		receipt_bytes,
		intent: held.intent(),
		terminal: held.terminal(),
	};
	writer
		.append_observed(child, |window| arm(frames, window, admission))
		.map_err(Failure::Writer)
}
