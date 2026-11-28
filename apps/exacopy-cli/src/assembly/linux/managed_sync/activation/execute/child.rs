use std::time::Instant;

use exacopy_endpoint::UnixComponent;
use exacopy_endpoint::linux_job::JobFileIdentity;
use exacopy_journal::managed_action_records::{ManagedActionBoundary, ManagedActionSource};
use exacopy_journal::managed_activation_claim::{
	ManagedActivationChild, ManagedActivationClaimDigest,
};
use exacopy_journal::{
	ApplyMetadataPolicyDigest, ApplyRequestedDurability, ApprovedPublicPlanDigest,
	ApprovedStreamDigest, OwnerTimestamp, PublicApplyBinding, PublicPlanEntryId, StreamLength,
};
use exacopy_plan::{PlanPath, UnixTimestamp};
use exacopy_transfer::copy_planning::linux_baseline_metadata_policy_digest;
use exacopy_transfer::linux::{CheckedApply, CopyProfile, LocalCopyPlan, PublicApplyStageRequest};
use exacopy_transfer::public_plan::{AdmittedCopyPlan, ExpectedCopyPlan, admit_single_file_plan};
use uuid::Uuid;

use crate::assembly::linux::{
	LiveQualificationError, LocalApplyHostSelection, LocalApplyIssuer, LocalApplyRootSelection,
};

use super::error::ManagedChildFailure;
use super::{
	CompletedManagedChild, ManagedAdmissionError as Error, ManagedCloseoutError, ManagedCreateNew,
	ManagedCreateNewArtifacts, ManagedCreateNewError, ManagedCreateNewSelection, invalid_selection,
};

pub(super) struct CheckedPlan<'input> {
	approved: AdmittedCopyPlan<'input>,
	binding: PublicApplyBinding,
	accepted_at: OwnerTimestamp,
}

impl<'input> CheckedPlan<'input> {
	pub(super) fn request<'request, 'name>(
		&'request self,
		selected: &ManagedCreateNewSelection<'request>,
		private: &'request LocalCopyPlan<'name>,
	) -> PublicApplyStageRequest<'request, 'input, 'name> {
		PublicApplyStageRequest {
			approved: &self.approved,
			private_plan: private,
			binding: self.binding,
			profile: CopyProfile {
				id: selected.approval.enrollment.ordinary_owner.0,
				signer: selected.signer,
				created: self.accepted_at,
				owner_token: selected.owner_token,
			},
		}
	}
}

pub(super) fn admit<'input>(
	selected: &ManagedCreateNewSelection<'_>,
	input: &ManagedCreateNewArtifacts<'input>,
	private: &LocalCopyPlan<'_>,
	now: UnixTimestamp,
	source: ManagedActionSource<'_>,
	scratch_len: usize,
) -> Result<CheckedPlan<'input>, Error> {
	let approval = selected.approval;
	let review = approval.review;
	let attempt = private.attempt();
	let original = private.source();
	let target = private.destination();
	let metadata = linux_baseline_metadata_policy_digest();
	let approved = admit_single_file_plan(
		input.approval.review[2],
		input.approval.review[3],
		ExpectedCopyPlan {
			digest: review.child_digest,
			source: PlanPath {
				root_id: Uuid::from_bytes(*original.root_id.as_bytes()),
				basename: source.name.as_bytes(),
			},
			destination: PlanPath {
				root_id: Uuid::from_bytes(*target.root.id.as_bytes()),
				basename: source.name.as_bytes(),
			},
			metadata_policy_digest: metadata,
			now,
		},
	)
	.map_err(Error::PublicPlan)?;
	let entry = approved.entry();
	let body = approved.body();
	if original.file_identity != source.identity
		|| original.component != source.name
		|| target.component != source.name
		|| original.length != source.measured.byte_len
		|| entry.stream_length != source.measured.byte_len
		|| entry.stream_digest != source.measured.content_digest
		|| entry.entry_id != review.ids.entry
		|| attempt != approval.enrollment.attempt
		|| private.digest() != approval.enrollment.private_plan
		|| body.fields().expires_at != Some(review.expires_at)
		|| scratch_len == 0
		|| !u64::try_from(scratch_len)
			.is_ok_and(|bytes| bytes <= body.fields().resource_limits.buffer_budget_bytes())
	{
		return Err(Error::Selection);
	}
	let timestamp = |time: UnixTimestamp| {
		OwnerTimestamp::new(time.seconds(), time.nanoseconds())
			.map_err(|cause| Error::Time(std::io::Error::other(cause)))
	};
	let binding = PublicApplyBinding {
		public_plan: ApprovedPublicPlanDigest::from_bytes(body.digest()),
		public_entry: PublicPlanEntryId::from_bytes(*entry.entry_id.as_bytes())
			.map_err(|_| Error::Selection)?,
		private_entry: attempt.entry,
		epoch: attempt.epoch,
		source_root: original.root_id,
		destination_root: target.root.id,
		stream_length: StreamLength::new(entry.stream_length).map_err(|_| Error::Selection)?,
		stream_digest: ApprovedStreamDigest::from_bytes(entry.stream_digest),
		metadata_policy: ApplyMetadataPolicyDigest::from_bytes(metadata),
		expires_at: Some(timestamp(review.expires_at)?),
		requested_durability: ApplyRequestedDurability::ProcessCrash,
	};
	Ok(CheckedPlan {
		accepted_at: timestamp(now)?,
		approved,
		binding,
	})
}

pub(super) fn issuer<'call>(
	selected: &ManagedCreateNewSelection<'call>,
	private: &LocalCopyPlan<'_>,
	subject: UnixComponent<'call>,
	child: ManagedActivationChild,
) -> Result<LocalApplyIssuer<'call>, Error> {
	let enrollment = selected.approval.enrollment;
	let original = private.source();
	let target = private.destination();
	let duration = selected
		.deadline
		.checked_duration_since(Instant::now())
		.ok_or_else(|| Error::Time(invalid_selection()))?;
	LocalApplyIssuer::from_host_selection(LocalApplyHostSelection {
		approved_plan: child.public_plan,
		public_entry: child.public_entry,
		source: LocalApplyRootSelection {
			alias: original.root_id,
			identity: original.root_identity,
			name: subject,
		},
		destination: LocalApplyRootSelection {
			alias: target.root.id,
			identity: target.root.identity,
			name: subject,
		},
		owner_profile: enrollment.ordinary_owner.0,
		owner_key: enrollment.ordinary_owner.1,
		enrollment: enrollment.qualification,
		duration,
	})
	.map_err(|cause| Error::Child(LiveQualificationError::Grant(cause)))
}

pub(super) struct CapturedCloseout {
	pub(super) receipt: Vec<u8>,
	pub(super) parent: Result<ManagedActionBoundary, ManagedCloseoutError>,
}

type CheckedChildResult<'name> =
	Result<(CheckedApply<'name>, CapturedCloseout), ManagedChildFailure>;

pub(super) fn report(
	result: CheckedChildResult<'_>,
	claim: ManagedActivationClaimDigest,
	intent: ManagedActionBoundary,
	known_job: impl FnOnce() -> Option<JobFileIdentity>,
) -> Result<ManagedCreateNew, ManagedCreateNewError> {
	let (completed, CapturedCloseout { receipt, parent }) =
		result.map_err(|cause| ManagedCreateNewError::Child {
			claim,
			intent,
			job: known_job(),
			cause: Box::new(cause),
		})?;
	let child = CompletedManagedChild {
		receipt,
		terminal: completed.terminal,
	};
	match parent {
		Ok(observed) => Ok(ManagedCreateNew {
			child,
			claim,
			intent,
			observed,
		}),
		Err(cause) => Err(ManagedCreateNewError::Closeout {
			child: Box::new(child),
			claim,
			intent,
			cause: Box::new(cause),
		}),
	}
}
