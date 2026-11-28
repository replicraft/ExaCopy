use std::io;

use ed25519_dalek::VerifyingKey;
use exacopy_endpoint::ReadView as _;
use exacopy_journal::managed_action_prepared::{
	MANAGED_ACTION_PREPARED_FRAME_BYTES, ManagedActionPrepared,
};
use exacopy_journal::managed_action_records::{
	MAX_MANAGED_ACTION_SOURCE_BYTES, ManagedActionSource,
};
use exacopy_journal::managed_activation_claim::{
	ManagedActivationClaim, ManagedActivationPrepared, encode_managed_activation_claim,
	match_managed_activation_claim,
};
use exacopy_model::SyncSide;
use exacopy_model::grant_time::UtcWindow;
use exacopy_plan::UnixTimestamp;
use exacopy_plan::workflow_sync::NativeObject;
use exacopy_platform::linux::RunningExecutable;
use exacopy_platform::linux::managed_create_new::{
	ExpectedParentSubstrate, ManagedCopySourceRoot, ManagedDestination, MutableActionScope,
};
use exacopy_transfer::linux::PlanningRoots;
use exacopy_transfer::sync_genesis::{AuthenticatedSyncGenesis, RetainedSyncGenesisMembers};

use crate::assembly::linux::public_stage::managed::{
	EffectTime, ManagedChildEnrollment, prepare_child,
};
use crate::assembly::linux::running_build;
use crate::profile::root_id_for_key;
use crate::sync_preview::managed_policy::{ManagedPolicy, ManagedPolicyPin};

use super::super::super::history::{HistoryCustody, with_bound_history};
use super::super::super::scope::{component, expected_object, fresh_endpoints, native_object};
use super::super::super::{ManagedHistoryPreview, ManagedSyncPreviewError};
use super::super::bound::{BoundApproval, RetainedChildPlan, VerifiedApproval};
use super::super::current::{SelectorFacts, SelectorInput, match_current_selector};
use super::super::parent_qualification::{
	ParentBuildSelection, ParentQualificationProfile, ParentQualificationSelection,
	verify_parent_qualification,
};
use super::super::prepared::origin_selection;
use super::super::{ApprovalInput, ApprovalOperation, wire};
use super::child;
use super::journal::{self, LedgerSelection, ParentAdmission};
use super::{
	ManagedAdmissionError as Error, ManagedCreateNew, ManagedCreateNewArtifacts,
	ManagedCreateNewError, ManagedCreateNewSelection,
};

pub(super) struct Inputs<'call, 'selection, 'input> {
	pub(super) selected: &'call ManagedCreateNewSelection<'selection>,
	pub(super) input: &'call ManagedCreateNewArtifacts<'input>,
	pub(super) policy: &'call ManagedPolicy,
	pub(super) policy_bytes: &'call [u8],
	pub(super) pin: &'call ManagedPolicyPin,
	pub(super) owner: &'call VerifyingKey,
	pub(super) child_record: ManagedChildEnrollment<'selection>,
	pub(super) started: (std::time::Instant, exacopy_journal::OwnerTimestamp),
}

type OriginalRoots<'held> =
	PlanningRoots<'held, ManagedCopySourceRoot<'held, 'held>, ManagedDestination<'held, 'held>>;

pub(super) fn run<'held>(
	scope: MutableActionScope<'held>,
	source: &'held ManagedCopySourceRoot<'held, 'held>,
	destination: &'held ManagedDestination<'held, 'held>,
	inputs: Inputs<'_, '_, '_>,
	scratch: &mut [u8],
) -> Result<ManagedCreateNew, ManagedCreateNewError> {
	let selected = inputs.selected;
	let approval = selected.approval;
	let enrollment = approval.enrollment;
	let parent = selected.parent;
	let actual = scope.recheck_history_roots()?;
	let endpoints = fresh_endpoints(inputs.policy, actual)?;
	let subject = component(&inputs.policy.subject)?;
	let native = scope.role_facts()?;
	let projections = native.role_projection_bytes();
	let roles = wire::role_projections(projections.slot(), projections.segment());
	let origin = origin_selection(approval, roles).map_err(Error::Approval)?;
	let prepared = ManagedActivationPrepared {
		head: enrollment.prepared,
		extent: enrollment.prepared_extent,
	};
	let mut origin_bytes = [0; MANAGED_ACTION_PREPARED_FRAME_BYTES];
	scope
		.read_origin(&mut origin_bytes)
		.map_err(ManagedSyncPreviewError::Store)?;
	let current = match_current_selector(
		scope.selector_bytes(),
		enrollment.current_selection,
		&SelectorInput {
			policy_bytes: inputs.policy_bytes,
			pin: inputs.pin,
			facts: SelectorFacts {
				profile: native_object(native.profile())?,
				actor: [native.uid(), native.gid()],
				endpoints,
				subject,
				slot_name: native.name(),
				roles,
				storage_mounts: [native.ordinary_mount(), native.unique_mount()],
			},
			approval,
			origin: &origin,
			origin_bytes: &origin_bytes,
			prepared,
		},
	)
	.map_err(|cause| Error::Current(Box::new(cause)))?;
	let image_selection = ParentBuildSelection {
		length: parent.image_length,
		image: parent.image_digest,
		deployment: parent.deployment,
	};
	let verified_parent = verify_parent_qualification(
		scope
			.parent_qualification_bytes()
			.map_err(ManagedSyncPreviewError::Store)?,
		&ParentQualificationSelection {
			current: &current,
			attestor_id: enrollment.qualification.attestor_id,
			attestor_key: enrollment.qualification.attestor_key,
			record_digest: parent.record_digest,
			evidence_manifest: parent.evidence_manifest,
			profile: ParentQualificationProfile::InitialWholeExt4,
			build: image_selection,
			device: parent.device,
			selector: NativeObject {
				major: parent.selector.major,
				minor: parent.selector.minor,
				inode: parent.selector.inode,
			},
			window: parent.window,
		},
	)
	.map_err(|cause| Error::ParentQualification(Box::new(cause)))?;
	// The parent and ordinary child attestations have independent purposes,
	// record pins and native admissions, even on this single shared device.
	let image = open_parent_image(image_selection)?;
	if verified_parent.record_digest() != parent.record_digest {
		return Err(Error::Selection.into());
	}
	// The parent qualification matcher already checked that its whole window
	// lies inside the activation's signed approval interval.
	let window = common_window(
		verified_parent.window(),
		inputs.child_record.window().map_err(Error::Child)?,
	);
	let time = EffectTime::new(
		&selected.revocation.0,
		inputs.started,
		selected.deadline,
		window,
	)
	.map_err(Error::Time)?;
	let now = || {
		time.recheck()
			.ok()
			.and_then(|sample| UnixTimestamp::new(sample.seconds(), sample.nanoseconds()).ok())
	};
	let root_ids = actual.map(|root| root_id_for_key(inputs.owner, root.root));
	let [left, right] = root_ids;
	let left = left.map_err(|_| Error::Selection)?;
	let right = right.map_err(|_| Error::Selection)?;
	let (source_id, destination_id) = match approval.review.from {
		SyncSide::Left => (left, right),
		SyncSide::Right => (right, left),
	};
	let roots = PlanningRoots {
		source,
		source_id,
		destination,
		destination_id,
	};
	let (verified, retained) = checked_history(&scope, &inputs, roots, scratch, &now)?;
	let measured = ManagedActionSource {
		side: approval.review.from,
		identity: retained.source_identity,
		measured: retained.source,
		name: subject,
	};
	if measured.measured.byte_len > MAX_MANAGED_ACTION_SOURCE_BYTES {
		return Err(Error::Selection.into());
	}
	let claim = claim_from_held_approval(&origin, prepared, selected.host_digest, &verified)?;
	let claim_bytes = encode_managed_activation_claim(&claim).map_err(Error::Claim)?;
	let expected_claim_digest =
		match_managed_activation_claim(&claim_bytes, &claim).map_err(Error::Claim)?;
	let private = exacopy_transfer::linux::LocalCopyPlan::decode(&retained.private_plan)
		.map_err(Error::PrivatePlan)?;
	let checked = child::admit(
		selected,
		inputs.input,
		&private,
		verified.accepted_at,
		measured,
		scratch.len(),
	)?;
	let request = checked.request(selected, &private);
	let issuer = child::issuer(selected, &private, measured.name, claim.child)?;
	let child = prepare_child(
		roots,
		&request,
		issuer,
		claim.child.public_plan,
		inputs.child_record,
		&time,
		|environment| scope.admit_child_process_crash(environment),
	)
	.map_err(Error::Child)?;
	let fixed = current.parent_binding();
	let substrate = scope
		.bind_parent_substrate(ExpectedParentSubstrate {
			boot_id: fixed.boot,
			mount_namespace: expected_object(fixed.mount_namespace),
			user_namespace: expected_object(fixed.user_namespace),
			ordinary_mount: fixed.mounts[0],
			unique_mount: fixed.mounts[1],
			device: parent.device,
			parent: expected_object(fixed.parent),
			profile: expected_object(fixed.profile),
			selector: parent.selector,
		})
		.map_err(Error::ParentSubstrate)?;
	let admission = ParentAdmission {
		image: &image,
		time: &time,
	};
	let spent = substrate
		.spend(&origin_bytes, &claim_bytes, &admission)
		.map_err(ManagedCreateNewError::Claim)?;
	journal::with_intent(
		spent,
		LedgerSelection {
			origin: &origin,
			prepared,
			claim: &claim,
			expected_claim_digest,
			source: measured,
		},
		&admission,
		|writer, frames, gate, intent, claim_digest| {
			let preflight = || {
				admission.recheck_image()?;
				gate.recheck_child_effect()
			};
			child.with_authority(preflight, |qualification, authority| {
				let result = exacopy_transfer::linux::apply_checked_public_plan_with_closeout(
					roots,
					request,
					qualification,
					authority,
					scratch,
					|held| {
						let receipt = held.receipt_bytes().to_vec();
						let parent = journal::associate(
							writer,
							frames,
							&admission,
							&held,
							journal::ChildAssociation {
								private: &private,
								source: measured,
								child: claim.child,
								qualification: qualification.qualification.record,
							},
						);
						child::CapturedCloseout { receipt, parent }
					},
				);
				child::report(result, claim_digest, intent, || {
					destination.known_child_job()
				})
			})
		},
	)
}

fn checked_history(
	scope: &MutableActionScope<'_>,
	inputs: &Inputs<'_, '_, '_>,
	roots: OriginalRoots<'_>,
	scratch: &mut [u8],
	now: &impl Fn() -> Option<UnixTimestamp>,
) -> Result<(VerifiedApproval, RetainedChildPlan), ManagedCreateNewError> {
	let selected = inputs.selected;
	let approval = selected.approval;
	let attachments = inputs.input;
	let (host, digest) = wire::host(
		approval,
		inputs.pin,
		scope.role_facts()?.profile(),
		inputs.owner,
	)
	.map_err(Error::Approval)?;
	if attachments.approval.host != host.as_slice() || attachments.approval.host_digest != digest {
		return Err(Error::Selection.into());
	}

	let recheck = || {
		scope
			.recheck_prepared_scope()
			.map_err(ManagedSyncPreviewError::PreparedCustody)
	};
	with_bound_history(
		HistoryCustody {
			policy: inputs.policy,
			identity: &inputs.pin.identity,
			key: inputs.owner,
			read_root: scope.history().read_root(),
			recheck_custody: &recheck,
		},
		|| {
			scope
				.recheck_history_roots()
				.map_err(ManagedCreateNewError::from)
		},
		|| {
			scope
				.observe_original_pair()
				.map_err(ManagedCreateNewError::from)
		},
		false,
		&mut Some(
			|baseline: &AuthenticatedSyncGenesis<'_, '_>,
			 current: &ManagedHistoryPreview<'_, '_, '_>,
			 key: &VerifyingKey,
			 _: Option<RetainedSyncGenesisMembers>| {
				BoundApproval {
					selection: approval,
					input: ApprovalInput {
						host: attachments.approval.host,
						host_digest: attachments.approval.host_digest,
						review: attachments.approval.review,
					},
					operation: ApprovalOperation::Verify {
						grant: attachments.grant,
						parent: attachments.parent,
						activation: attachments.activation,
						activation_digest: selected.activation_digest,
					},
					roots,
					scratch,
					now,
				}
				.verify_for_execution(inputs.pin, baseline, current, key)
				.map_err(|cause| Error::Approval(cause).into())
			},
		),
	)
}

fn claim_from_held_approval(
	origin: &ManagedActionPrepared,
	prepared: ManagedActivationPrepared,
	host: [u8; 32],
	verified: &VerifiedApproval,
) -> Result<ManagedActivationClaim, Error> {
	let (activation, grant, executable) =
		wire::checked_claim_digests(&verified.artifacts).ok_or(Error::Selection)?;
	Ok(ManagedActivationClaim {
		activation,
		host_selection: host,
		profile: origin.profile,
		pair: origin.pair,
		predecessor_generation: origin.predecessor_generation,
		predecessor_root: origin.predecessor_root,
		review_parent: origin.review_parent,
		execution_parent: executable,
		action: origin.reviewed_action,
		grant,
		child: origin.child,
		slot: origin.slot,
		segment: origin.segment,
		prepared,
	})
}

fn open_parent_image(selected: ParentBuildSelection) -> Result<RunningExecutable, Error> {
	let image = RunningExecutable::open().map_err(Error::ParentImage)?;
	if image.length() != selected.length.get()
		|| running_build::measure(&image, blake3::Hasher::new()).map_err(Error::ParentImage)?
			!= selected.image
	{
		return Err(Error::ParentImage(io::Error::new(
			io::ErrorKind::InvalidData,
			"running executable differs from qualified parent image",
		)));
	}
	Ok(image)
}

pub(super) fn common_window(
	parent: [UnixTimestamp; 2],
	child: (
		exacopy_journal::OwnerTimestamp,
		exacopy_journal::OwnerTimestamp,
	),
) -> UtcWindow {
	let [start, end] = parent.map(|time| (time.seconds(), time.nanoseconds()));
	let (from, until) = child;
	UtcWindow {
		starts_at: start.max((from.seconds(), from.nanoseconds())),
		expires_at: end.min((until.seconds(), until.nanoseconds())),
	}
}
