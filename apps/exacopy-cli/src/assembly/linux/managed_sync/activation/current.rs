//! Canonical initial fixed-parent selection data. I/O and admission are separate.

use std::fmt;
use std::num::{NonZeroU32, NonZeroU64};

use exacopy_endpoint::{MAX_UNIX_COMPONENT_BYTES, UnixComponent};
use exacopy_journal::managed_action_prepared::{
	MANAGED_ACTION_PREPARED_FRAME_BYTES, MANAGED_ACTION_PREPARED_PAYLOAD_BYTES,
	ManagedActionPrepared, ManagedActionPreparedError, encode_managed_action_prepared,
	match_managed_action_prepared,
};
use exacopy_journal::managed_activation_claim::{
	ManagedActivationChild, ManagedActivationPrepared,
};
use exacopy_journal::{ApprovedPublicPlanDigest, PublicPlanEntryId};
use exacopy_model::{JobId, SyncConflict, SyncSide};
use exacopy_plan::UnixTimestamp;
use exacopy_plan::workflow_sync::{EndpointFacts, NativeObject, WorkflowKind};

use crate::sync_preview::managed_ack::profile_path_digest;
use crate::sync_preview::managed_policy::{ManagedPolicyError, ManagedPolicyPin, decode};

use super::super::verify_owner_identity;
use super::ApprovalSelection;

const HEADER: [u8; 12] = *b"EXMAC001\x01\x00\x00\x00";
const DOMAIN: &str = "ExaCopy Linux managed current selector v1";
const NAME_COUNT: usize = 6;
const FIXED_BYTES: usize = 656 + MANAGED_ACTION_PREPARED_PAYLOAD_BYTES;
pub(super) const MIN_SELECTOR_BYTES: usize = FIXED_BYTES + NAME_COUNT * 2;
pub(super) const MAX_SELECTOR_BYTES: usize =
	FIXED_BYTES + NAME_COUNT * (1 + MAX_UNIX_COMPONENT_BYTES);

/// Independent observations projected from the original managed holders.
///
/// These values carry no proof of custody. Use only facts from the original
/// retained profile, ordered pair, and selected action slot.
#[derive(Clone, Copy)]
pub(super) struct SelectorFacts<'name> {
	pub(super) profile: NativeObject,
	pub(super) actor: [NonZeroU32; 2],
	pub(super) endpoints: [EndpointFacts<'name>; 2],
	pub(super) subject: UnixComponent<'name>,
	pub(super) slot_name: UnixComponent<'name>,
	pub(super) roles: [[u8; 32]; 2],
	pub(super) storage_mounts: [NonZeroU64; 2],
}

/// Expected semantics assembled independently of the selector's literal bytes.
#[derive(Clone, Copy)]
pub(super) struct SelectorInput<'scope, 'name> {
	pub(super) policy_bytes: &'scope [u8],
	pub(super) pin: &'scope ManagedPolicyPin,
	pub(super) facts: SelectorFacts<'name>,
	pub(super) approval: &'scope ApprovalSelection<'name>,
	pub(super) origin: &'scope ManagedActionPrepared,
	pub(super) origin_bytes: &'scope [u8],
	pub(super) prepared: ManagedActivationPrepared,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct CurrentSelectorDigest {
	digest: [u8; 32],
	parent: CurrentParentBinding,
}

/// Inert fields from the same exact selected body, retained for parent qualification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct CurrentParentBinding {
	pub(super) attestor_id: [u8; 16],
	pub(super) attestor_key: [u8; 32],
	pub(super) owner_profile: [u8; 16],
	pub(super) policy_digest: [u8; 32],
	pub(super) allocation: [u8; 16],
	pub(super) enrollment: [u8; 16],
	pub(super) pair: [u8; 16],
	pub(super) prepared: ManagedActivationPrepared,
	pub(super) boot: [u8; 16],
	pub(super) mount_namespace: NativeObject,
	pub(super) user_namespace: NativeObject,
	pub(super) mounts: [NonZeroU64; 2],
	pub(super) parent: NativeObject,
	pub(super) profile: NativeObject,
	pub(super) approval_window: [UnixTimestamp; 2],
}

impl CurrentSelectorDigest {
	pub(super) const fn as_bytes(&self) -> [u8; 32] {
		self.digest
	}

	pub(super) const fn parent_binding(&self) -> &CurrentParentBinding {
		&self.parent
	}
}

#[derive(Debug)]
pub(super) enum CurrentSelectorError {
	Bounds,
	Header,
	Selection,
	Policy(ManagedPolicyError),
	Origin(ManagedActionPreparedError),
	Bytes,
	Digest,
}

impl fmt::Display for CurrentSelectorError {
	fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Bounds => out.write_str("current selector extent refused"),
			Self::Header => out.write_str("current selector header refused"),
			Self::Selection => out.write_str("current selector independent facts differ"),
			Self::Policy(cause) => write!(out, "current selector policy refused: {cause:?}"),
			Self::Origin(cause) => fmt::Display::fmt(cause, out),
			Self::Bytes => out.write_str("current selector bytes differ"),
			Self::Digest => out.write_str("current selector commitment differs"),
		}
	}
}

impl std::error::Error for CurrentSelectorError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			Self::Origin(cause) => Some(cause),
			_ => None,
		}
	}
}

use CurrentSelectorError as Error;

/// Constructs the only accepted encoding from independently assembled facts.
///
/// Neither the incoming current_selection placeholder nor ordinary attestation
/// record digest participates in the current selector's dependency graph.
pub(super) fn encode_current_selector(input: &SelectorInput<'_, '_>) -> Result<Vec<u8>, Error> {
	let selection = input.approval;
	let (review, enrollment) = (selection.review, selection.enrollment);
	let (pin, facts) = (input.pin, &input.facts);
	let policy = decode(input.policy_bytes, pin).map_err(Error::Policy)?;
	let identity = &pin.identity;
	let owner = verify_owner_identity(identity).map_err(|_| Error::Selection)?;
	let attestor = enrollment.qualification.attestor_key;
	let approver = enrollment.approver;
	let history = policy.history.root.reference;
	let attempt = enrollment.attempt;
	let [from, until] = enrollment.window;
	let reason = match (review.from, review.conflict) {
		(side, SyncConflict::DeletionAgainstUnchanged { absent }) if side != absent => 0,
		(side, SyncConflict::EditAgainstDeletion { edited }) if side == edited => 1,
		_ => return Err(Error::Selection),
	};
	if !canonical_keys(&owner, approver, attestor)
		|| enrollment.ordinary_owner.1 != &owner
		|| enrollment.ordinary_owner.0.as_bytes() != &identity.owner_profile
		|| selection.profile.owner_key != identity.owner_key
		|| selection.profile.selection != identity.selection_id
		|| identity.selection_id == [0; 16]
		|| pin.digest == [0; 32]
		|| policy.cooperation.enrollment_id == [0; 16]
		|| policy.location.boot == [0; 16]
		|| review.ids.plan.is_nil()
		|| JobId::try_from_bytes(*review.ids.plan.as_bytes()).is_err()
		|| JobId::try_from_bytes(review.parent).is_err()
		|| review.ids.source_view.is_nil()
		|| review.ids.measurement.is_nil()
		|| enrollment.activation == [0; 16]
		|| enrollment.qualification.attestor_id == [0; 16]
		|| review.ids.observed_at > from
		|| from >= until
		|| until > review.expires_at
		|| history.kind != WorkflowKind::Root
		|| history.byte_len == 0
		|| history.digest != enrollment.predecessor
		|| input.prepared.head != enrollment.prepared
		|| input.prepared.head.sequence() != 1
		|| input.prepared.extent != enrollment.prepared_extent
		|| input.prepared.extent != MANAGED_ACTION_PREPARED_FRAME_BYTES as u64
		|| facts.actor != [policy.actor_uid, policy.actor_gid]
		|| (facts.profile.major, facts.profile.minor)
			!= (policy.location.parent.major, policy.location.parent.minor)
		|| facts.endpoints != policy.endpoint_facts().map_err(|_| Error::Selection)?
		|| facts.subject.as_bytes() != policy.subject.as_slice()
		|| facts.roles != enrollment.role_projections
		|| facts.storage_mounts != [policy.location.ordinary_mount, policy.location.unique_mount]
	{
		return Err(Error::Selection);
	}
	let [slot, segment] = facts.roles;
	let reconstructed = ManagedActionPrepared {
		enrollment: enrollment.origin_ids[0],
		allocation: enrollment.origin_ids[1],
		profile: enrollment.ordinary_owner.0,
		pair: review.pair,
		predecessor_generation: 1,
		predecessor_root: history.digest,
		review_parent: review.parent_digest,
		reviewed_action: review.action,
		child: ManagedActivationChild {
			public_plan: ApprovedPublicPlanDigest::from_bytes(review.child_digest),
			public_entry: PublicPlanEntryId::from_bytes(*review.ids.entry.as_bytes())
				.map_err(|_| Error::Selection)?,
			private_plan: *enrollment.private_plan.as_bytes(),
			job: attempt.job,
			entry: attempt.entry,
			epoch: attempt.epoch,
		},
		slot,
		segment,
	};
	if &reconstructed != input.origin {
		return Err(Error::Selection);
	}
	match_managed_action_prepared(input.origin_bytes, &reconstructed, input.prepared)
		.map_err(Error::Origin)?;
	let origin = encode_managed_action_prepared(&reconstructed).map_err(Error::Origin)?;
	let profile_path = profile_path_digest(selection.profile.path).map_err(|_| Error::Selection)?;

	let mut body = Vec::with_capacity(MAX_SELECTOR_BYTES);
	body.extend(HEADER);
	body.extend(identity.selection_id);
	body.extend(identity.revision.get().to_le_bytes());
	body.extend(pin.digest);
	body.extend(identity.owner_profile);
	body.extend(identity.owner_key);
	body.extend(profile_path);
	object(&mut body, facts.profile);

	for actor_id in facts.actor {
		body.extend(actor_id.get().to_le_bytes());
	}
	body.extend(policy.cooperation.enrollment_id);
	body.extend(policy.location.boot);
	object(&mut body, policy.location.mount_namespace);
	object(&mut body, policy.location.user_namespace);
	for mount in facts.storage_mounts {
		body.extend(mount.get().to_le_bytes());
	}
	body.extend(policy.parent_locator);
	object(&mut body, policy.location.parent);
	for root in facts.endpoints {
		body.extend(root.endpoint);
		body.extend(root.root);
		object(&mut body, root.location.root);
		body.extend(root.max_bytes.to_le_bytes());
	}

	body.extend(history.byte_len.to_le_bytes());
	body.extend(origin);
	body.extend(input.prepared.head.sequence().to_le_bytes());
	body.extend(input.prepared.head.digest());
	body.extend(input.prepared.extent.to_le_bytes());
	body.extend(review.parent);
	body.extend(review.ids.plan.as_bytes());
	body.extend(review.ids.source_view.as_bytes());
	body.extend(review.ids.measurement.as_bytes());
	body.extend(enrollment.qualification.attestor_id);
	body.extend(approver.as_bytes());
	body.extend(attestor.as_bytes());
	body.extend(enrollment.activation);
	for time in [review.ids.observed_at, review.expires_at, from, until] {
		timestamp(&mut body, time);
	}
	let direction = u8::from(review.from == SyncSide::Right);
	body.extend([direction, reason]);
	debug_assert_eq!(body.len(), FIXED_BYTES);

	let [left, right] = facts.endpoints;
	for name in [
		left.name,
		right.name,
		facts.subject,
		facts.slot_name,
		attempt.job_name,
		attempt.stage_name,
	] {
		let raw = name.as_bytes();
		body.push(u8::try_from(raw.len()).map_err(|_| Error::Bounds)?);
		body.extend(raw);
	}
	Ok(body)
}

/// Matches only this selected canonical body and exact independent outer digest.
///
/// The result is inert commitment data, with no authority, expiry check,
/// definition of currentness, or claim about physical EOF.
pub(super) fn match_current_selector(
	bytes: &[u8],
	expected_digest: [u8; 32],
	input: &SelectorInput<'_, '_>,
) -> Result<CurrentSelectorDigest, Error> {
	if !(MIN_SELECTOR_BYTES..=MAX_SELECTOR_BYTES).contains(&bytes.len()) {
		return Err(Error::Bounds);
	}
	if !bytes.starts_with(&HEADER) {
		return Err(Error::Header);
	}
	if encode_current_selector(input)? != bytes {
		return Err(Error::Bytes);
	}
	let digest = blake3::derive_key(DOMAIN, bytes);
	if expected_digest == [0; 32] || digest != expected_digest {
		return Err(Error::Digest);
	}
	let enrollment = input.approval.enrollment;
	let origin = input.origin;
	let location = input.facts.endpoints[0].location;
	Ok(CurrentSelectorDigest {
		digest,
		parent: CurrentParentBinding {
			attestor_id: enrollment.qualification.attestor_id,
			attestor_key: enrollment.qualification.attestor_key.to_bytes(),
			owner_profile: input.pin.identity.owner_profile,
			policy_digest: input.pin.digest,
			allocation: origin.allocation,
			enrollment: origin.enrollment,
			pair: origin.pair,
			prepared: input.prepared,
			boot: location.boot,
			mount_namespace: location.mount_namespace,
			user_namespace: location.user_namespace,
			mounts: input.facts.storage_mounts,
			parent: location.parent,
			profile: input.facts.profile,
			approval_window: enrollment.window,
		},
	})
}

fn canonical_keys(
	owner: &ed25519_dalek::VerifyingKey,
	approver: &ed25519_dalek::VerifyingKey,
	attestor: &ed25519_dalek::VerifyingKey,
) -> bool {
	owner != approver
		&& owner != attestor
		&& approver != attestor
		&& [approver, attestor]
			.into_iter()
			.all(|key| !key.is_weak() && key.to_edwards().compress().as_bytes() == key.as_bytes())
}

fn object(bytes: &mut Vec<u8>, object: NativeObject) {
	bytes.extend(object.major.to_le_bytes());
	bytes.extend(object.minor.to_le_bytes());
	bytes.extend(object.inode.get().to_le_bytes());
}

fn timestamp(bytes: &mut Vec<u8>, value: UnixTimestamp) {
	bytes.extend(value.seconds().to_le_bytes());
	bytes.extend(value.nanoseconds().to_le_bytes());
}

#[cfg(test)]
pub(super) mod tests;
