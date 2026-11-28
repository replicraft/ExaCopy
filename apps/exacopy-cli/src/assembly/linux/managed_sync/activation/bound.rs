//! Verifies one original held approval and optionally retains its checked child Plan.

use ed25519_dalek::VerifyingKey;
use exacopy_endpoint::linux_copy::{CopyDestinationView, CopySourceRoot};
use exacopy_endpoint::linux_job::JobFileIdentity;
#[cfg(feature = "experimental-linux-managed-create-new")]
use exacopy_journal::LinuxFileIdentity;
#[cfg(feature = "experimental-linux-managed-create-new")]
use exacopy_model::RegularFileEvidence;
use exacopy_model::SyncSide;
use exacopy_plan::{PlanBody, UnixTimestamp};
use exacopy_platform::linux::{PublishError, ReadError, StageError};
use exacopy_transfer::linux::sync_preview::HeldSyncPreview as _;
use exacopy_transfer::linux::{LocalCopyPlan, PlanningRoots, plan_with_capabilities};
use exacopy_transfer::sync_genesis::recreate::{
	ExpectedRecreateExport, RecreateSourceEvidence, verify_recreate_export,
};
use exacopy_transfer::sync_genesis::{AuthenticatedSyncGenesis, ExpectedSyncGenesis};

use crate::sync_preview::managed_policy::ManagedPolicyPin;

use super::super::manual_recreate::{RecreateReview, prepare_current};
use super::super::scope::{component, native_object};
use super::super::{ManagedHistoryPreview, ManualRecreateCandidate};
use super::{
	ApprovalArtifacts, ApprovalEnrollment, ApprovalError, ApprovalInput, ApprovalOperation,
	ApprovalSelection, check_time, check_time_after, wire,
};

pub(super) struct BoundApproval<'call, 'selection, 'input, 'operation, 'root, Clock, S, D> {
	pub(super) selection: &'call ApprovalSelection<'selection>,
	pub(super) input: ApprovalInput<'input>,
	pub(super) operation: ApprovalOperation<'operation>,
	pub(super) roots: PlanningRoots<'root, S, D>,
	pub(super) scratch: &'call mut [u8],
	pub(super) now: &'call Clock,
}

pub(super) struct VerifiedApproval {
	pub(super) artifacts: ApprovalArtifacts,
	pub(super) accepted_at: UnixTimestamp,
}

#[cfg(feature = "experimental-linux-managed-create-new")]
pub(super) struct RetainedChildPlan {
	pub(super) private_plan: Vec<u8>,
	pub(super) source_identity: LinuxFileIdentity,
	pub(super) source: RegularFileEvidence,
}

impl<Clock, S, D> BoundApproval<'_, '_, '_, '_, '_, Clock, S, D>
where
	Clock: Fn() -> Option<UnixTimestamp>,
	S: CopySourceRoot<Error = ReadError>,
	D: CopyDestinationView<Error = StageError>,
{
	pub(super) fn verify(
		self,
		pin: &ManagedPolicyPin,
		baseline: &AuthenticatedSyncGenesis<'_, '_>,
		current: &ManagedHistoryPreview<'_, '_, '_>,
		key: &VerifyingKey,
	) -> Result<VerifiedApproval, ApprovalError> {
		self.verify_retaining(pin, baseline, current, key, |_, _| ())
			.map(|(verified, ())| verified)
	}

	#[cfg(feature = "experimental-linux-managed-create-new")]
	pub(super) fn verify_for_execution(
		self,
		pin: &ManagedPolicyPin,
		baseline: &AuthenticatedSyncGenesis<'_, '_>,
		current: &ManagedHistoryPreview<'_, '_, '_>,
		key: &VerifyingKey,
	) -> Result<(VerifiedApproval, RetainedChildPlan), ApprovalError> {
		self.verify_retaining(pin, baseline, current, key, |private, candidate| {
			RetainedChildPlan {
				private_plan: private.encode(),
				source_identity: private.source().file_identity,
				source: candidate.source,
			}
		})
	}

	fn verify_retaining<R>(
		self,
		pin: &ManagedPolicyPin,
		baseline: &AuthenticatedSyncGenesis<'_, '_>,
		current: &ManagedHistoryPreview<'_, '_, '_>,
		key: &VerifyingKey,
		retain: impl FnOnce(&LocalCopyPlan<'_>, &ManualRecreateCandidate) -> R,
	) -> Result<(VerifiedApproval, R), ApprovalError> {
		use ApprovalError as Error;

		let Self {
			selection,
			input,
			operation,
			roots,
			scratch,
			now,
		} = self;
		let (review, enrollment) = (selection.review, selection.enrollment);
		let checked_at = check_time(enrollment, now)?;
		let candidate = prepare_current(
			baseline,
			current,
			key,
			pin.digest,
			RecreateReview {
				from: review.from,
				conflict: review.conflict,
				ids: review.ids,
				expires_at: Some(review.expires_at),
			},
			scratch,
		)
		.map_err(Error::Review)?;
		let subject = component(&current.policy.subject)?;
		let history = &current.policy.history;
		let old = baseline.root();
		let expected = ExpectedSyncGenesis {
			root_digest: enrollment.predecessor,
			profile: current.identity.owner_profile,
			revision: history.revision,
			owner: key,
			subject,
			endpoints: *baseline.endpoints(),
			scan: history.scan,
		};
		let verified = verify_recreate_export(
			input.review,
			&ExpectedRecreateExport {
				history: &expected,
				predecessor: [
					history.root.reference,
					old.endpoints[0],
					old.endpoints[1],
					old.leaf,
				],
				policy_digest: pin.digest,
				pair_id: review.pair,
				parent_id: review.parent,
				action_id: review.action,
				child_digest: review.child_digest,
				created_at: review.ids.observed_at,
				expires_at: review.expires_at,
				now: checked_at,
				root_aliases: candidate.roots.map(|root| root.child_alias),
				from: review.from,
				reviewed: review.conflict,
				source: RecreateSourceEvidence {
					native: native_object(candidate.source_identity)?,
					child: candidate.source_identity.into(),
					stream: candidate.source,
				},
			},
		)
		.map_err(|_| Error::Artifact)?;
		if verified.parent_digest() != review.parent_digest
			|| candidate.child.canonical_body() != input.review[2]
			|| candidate.child.canonical_page() != input.review[3]
		{
			return Err(Error::Selection);
		}
		let [source, target] = match review.from {
			SyncSide::Left => candidate.roots,
			SyncSide::Right => [candidate.roots[1], candidate.roots[0]],
		};
		if roots.source.identity() != JobFileIdentity::from(source.observed_identity)
			|| roots.destination.identity() != JobFileIdentity::from(target.observed_identity)
			|| roots.source_id.as_bytes() != source.child_alias.as_bytes()
			|| roots.destination_id.as_bytes() != target.child_alias.as_bytes()
		{
			return Err(Error::Selection);
		}
		let private = plan_with_capabilities::<_, _, PublishError>(
			roots,
			enrollment.attempt,
			subject,
			subject,
		)
		.map_err(|cause| Error::Plan(Box::new(cause)))?;
		match_private(&private, enrollment, &candidate)?;
		current.recheck_selection()?;
		let before_approval = check_time_after(enrollment, now, checked_at)?;
		let approved_child = PlanBody::from_canonical_cbor(review.child_digest, input.review[2])
			.map_err(|_| Error::Artifact)?;
		let budget = approved_child
			.fields()
			.resource_limits
			.buffer_budget_bytes();
		let result = wire::approve(
			selection,
			input.host_digest,
			verified.predecessor_pair_digest(),
			&candidate,
			budget,
			operation,
		)?;
		current.recheck_selection()?;
		let accepted_at = check_time_after(enrollment, now, before_approval)?;
		Ok((
			VerifiedApproval {
				artifacts: result,
				accepted_at,
			},
			retain(&private, &candidate),
		))
	}
}

fn match_private(
	private: &LocalCopyPlan<'_>,
	enrollment: &ApprovalEnrollment<'_>,
	candidate: &ManualRecreateCandidate,
) -> Result<(), ApprovalError> {
	let observed = private.source();
	if private.digest() != enrollment.private_plan
		|| observed.file_identity.device() != candidate.source_identity.device()
		|| observed.file_identity.inode() != candidate.source_identity.inode()
		|| observed.length != candidate.source.byte_len
	{
		return Err(ApprovalError::Selection);
	}
	Ok(())
}
