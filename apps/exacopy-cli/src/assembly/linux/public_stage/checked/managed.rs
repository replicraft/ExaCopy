//! Adds the selected parent guard to the original checked child authority.

use std::io;

use ed25519_dalek::VerifyingKey;
use exacopy_endpoint::linux_apply::{
	ApplyStep, LocalApplyAdmission, NativeRenameFacts, PublishedFacts,
};
use exacopy_endpoint::linux_copy::{CopyDestinationView, CopySourceRoot};
use exacopy_journal::{ApprovedPublicPlanDigest, LinuxFileIdentity, OwnerDigest, OwnerTimestamp};
use exacopy_model::CopyBinding;
use exacopy_platform::linux::{
	ProcessCrashEligibility, ProcessCrashEnvironment, ProcessCrashProfileError,
};
use exacopy_transfer::linux::{
	CheckedApplyAuthority, CheckedApplyFence, PlanningRoots, PublicApplyIntentObservation,
	PublicApplyIntentSelection, PublicApplyStageRequest,
};

pub(in crate::assembly::linux) use crate::assembly::linux::public_stage::grant::read_effect_clock;
use crate::assembly::linux::public_stage::grant::{
	LocalApplyGrantError, LocalApplyIssuer, RootedApplyGrant,
};
use crate::assembly::linux::public_stage::qualification::{
	LocalApplyQualificationEnrollment, Qualification, RunningQualification, check_scope,
	read_record,
};

use super::{Authority, LiveQualificationError, LocalApplyEffectGuard};

mod time;

use time::CombinedGuard;
pub(in crate::assembly::linux) use time::{EffectTime, ParentTimeGuard};

/// Exact signed ordinary enrollment retained before entering parent EX.
pub(in crate::assembly::linux) struct ManagedChildEnrollment<'policy> {
	selected: &'policy LocalApplyQualificationEnrollment<'policy>,
	owner: VerifyingKey,
	record: Qualification,
}

impl ManagedChildEnrollment<'_> {
	pub(in crate::assembly::linux) fn window(
		&self,
	) -> Result<(OwnerTimestamp, OwnerTimestamp), LiveQualificationError> {
		self.record
			.window()
			.map_err(LiveQualificationError::Qualification)
	}
}

pub(in crate::assembly::linux) fn read_child_enrollment<'policy>(
	enrollment: &'policy LocalApplyQualificationEnrollment<'policy>,
	owner: &VerifyingKey,
) -> Result<ManagedChildEnrollment<'policy>, LiveQualificationError> {
	let record =
		read_record(enrollment, || *owner).map_err(LiveQualificationError::Qualification)?;
	Ok(ManagedChildEnrollment {
		selected: enrollment,
		owner: *owner,
		record,
	})
}

/// Independent ordinary grant and running qualification under the same wrappers.
pub(in crate::assembly::linux) struct PreparedManagedChild<
	'parent,
	'admission,
	'policy,
	'root,
	S,
	D,
> {
	parent: &'parent EffectTime<'admission>,
	grant: RootedApplyGrant<'policy, 'root, S, D>,
	running: RunningQualification<'root>,
}

pub(in crate::assembly::linux) fn prepare_child<'parent, 'admission, 'policy, 'root, S, D>(
	roots: PlanningRoots<'root, S, D>,
	request: &PublicApplyStageRequest<'_, '_, '_>,
	issuer: LocalApplyIssuer<'policy>,
	confirmed: ApprovedPublicPlanDigest,
	enrollment: ManagedChildEnrollment<'policy>,
	parent: &'parent EffectTime<'admission>,
	admit_native: impl FnOnce(
		ProcessCrashEnvironment,
	) -> Result<ProcessCrashEligibility<'root>, ProcessCrashProfileError>,
) -> Result<PreparedManagedChild<'parent, 'admission, 'policy, 'root, S, D>, LiveQualificationError>
where
	S: CopySourceRoot,
	D: CopyDestinationView,
{
	use LiveQualificationError::{Grant, Qualification};

	let observe = |sample| parent.observe_child(sample);
	let grant = issuer
		.issue_rooted_observed(confirmed, roots, request, observe)
		.map_err(Grant)?;
	grant
		.claim_observed(roots, request, observe)
		.map_err(Grant)?;
	if !std::ptr::eq(grant.enrollment(), enrollment.selected) {
		return Err(Grant(LocalApplyGrantError::Scope));
	}
	if request.profile.signer.verifying_key() != enrollment.owner {
		return Err(Qualification(
			super::QualifiedPublicApplyProposalError::Selection,
		));
	}
	let record = enrollment.record;
	check_scope(&record, roots, request).map_err(Qualification)?;
	let (from, until) = record.window().map_err(Qualification)?;
	grant
		.qualify_observed(record.digest, from, until, observe)
		.map_err(Grant)?;
	let running = RunningQualification::open_with(record, admit_native).map_err(Qualification)?;
	Ok(PreparedManagedChild {
		parent,
		grant,
		running,
	})
}

impl<'admission, 'policy, 'root, S, D> PreparedManagedChild<'_, 'admission, 'policy, 'root, S, D> {
	pub(in crate::assembly::linux) fn with_authority<R, F: Fn() -> io::Result<()>>(
		self,
		preflight: F,
		run: impl FnOnce(
			PublicApplyIntentSelection,
			&ManagedAuthority<'_, 'admission, 'policy, 'root, S, D, F>,
		) -> R,
	) -> R {
		let Self {
			parent,
			grant,
			running,
		} = self;
		let selection = running.selection;
		let authority = ManagedAuthority {
			child: Authority {
				grant: &grant,
				running,
			},
			parent,
			preflight,
		};
		run(selection, &authority)
	}
}

/// The trusted SDK supplies fixed original native checks outside both mutexes.
pub(in crate::assembly::linux) struct ManagedAuthority<'call, 'admission, 'policy, 'root, S, D, F> {
	child: Authority<'call, 'policy, 'root, S, D>,
	parent: &'call EffectTime<'admission>,
	preflight: F,
}

impl<S, D, F: Fn() -> io::Result<()>> LocalApplyAdmission
	for ManagedAuthority<'_, '_, '_, '_, S, D, F>
{
	type Guard<'gate>
		= CombinedGuard<'gate, LocalApplyEffectGuard<'gate>>
	where
		Self: 'gate;

	fn enter(&self, step: ApplyStep) -> io::Result<Self::Guard<'_>> {
		(self.preflight)()?;
		self.parent.enter_child(|| self.child.enter(step))
	}
}

impl<S, D, F: Fn() -> io::Result<()>> CheckedApplyAuthority
	for ManagedAuthority<'_, '_, '_, '_, S, D, F>
{
	type Error = LiveQualificationError;

	fn observe(&self) -> Result<PublicApplyIntentObservation, Self::Error> {
		self.child.observe_with(|| {
			self.child
				.grant
				.recheck_clock_observed(|sample| self.parent.observe_child(sample))
		})
	}

	fn bind_owner(&self, owner: OwnerDigest) -> Result<(), Self::Error> {
		self.child
			.grant
			.bind_owner_observed(owner, |sample| self.parent.observe_child(sample))
			.map_err(LiveQualificationError::Grant)
	}

	fn bind_stage(
		&self,
		binding: CopyBinding,
		stage: LinuxFileIdentity,
	) -> Result<(), Self::Error> {
		self.child
			.grant
			.bind_stage_observed(binding, stage, |sample| self.parent.observe_child(sample))
			.map_err(LiveQualificationError::Grant)
	}

	fn bind_intent(&self, fence: CheckedApplyFence) -> Result<(), Self::Error> {
		self.child
			.grant
			.bind_intent_observed(fence.owner(), fence.binding(), fence.head(), |sample| {
				self.parent.observe_child(sample)
			})
			.map_err(LiveQualificationError::Grant)
	}

	fn enter_rename(
		&self,
		fence: CheckedApplyFence,
		facts: NativeRenameFacts<'_>,
	) -> io::Result<Self::Guard<'_>> {
		(self.preflight)()?;
		self.parent
			.enter_child(|| self.child.enter_rename(fence, facts))
	}

	fn bind_settled(&self, facts: PublishedFacts) -> Result<(), Self::Error> {
		self.child.bind_settled(facts)
	}
}
