//! Foreground execution of one independently enrolled managed create-new action.

use std::io;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Mutex;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use exacopy_journal::OwnerToken;
use exacopy_journal::frame::ChainHead;
use exacopy_journal::managed_action_records::ManagedActionBoundary;
use exacopy_journal::managed_activation_claim::ManagedActivationClaimDigest;
use exacopy_plan::UnixTimestamp;
use exacopy_platform::linux::managed_create_new::MutableScopeRequest;
use exacopy_platform::linux::{ManagedSyncExpectedObject, PreparedActionSlotSelection};

use super::super::super::public_stage::managed::{read_child_enrollment, read_effect_clock};
use super::super::acknowledgement::with_acknowledgement;
use super::super::scope::{expected_native, expected_object, raw_path};
use super::super::{ManagedSyncPreviewError, verify_owner_identity};
use super::parent_qualification::PARENT_QUALIFICATION_BYTES;
use super::{ApprovalInput, ApprovalSelection, decode};

mod admission;
mod child;
mod error;
mod journal;
#[cfg(test)]
mod tests;

pub use error::{
	ManagedAdmissionError, ManagedChildFailure, ManagedCloseoutError, ManagedCreateNewError,
	ManagedIntentError, ManagedParentPrefix,
};

/// Nonserializable registration for one original, independently selected foreground attempt.
///
/// The trusted controller reserves and confirms this exact allocation once before
/// creating its original registration. It retires the allocation at issuance even
/// if execution refuses before submission. When controller restart is possible,
/// the host preserves retirement independently of this SDK and its files.
pub struct ManagedCreateNewRegistration<'selection> {
	selected: ManagedCreateNewSelection<'selection>,
}

impl<'selection> ManagedCreateNewRegistration<'selection> {
	/// Creates the original registration from freshly administered host policy.
	///
	/// The host supplies independent pins and an original reservation. This
	/// constructor is for provisioning a new allocation. The caller keeps the
	/// original registration and never reconstructs it after an attempt or loss.
	///
	/// # Errors
	/// Refuses missing independent digest pins or a detached owner key.
	pub fn from_fresh_host_selection(
		selected: ManagedCreateNewSelection<'selection>,
	) -> Result<Self, ManagedAdmissionError> {
		if [
			selected.host_digest,
			selected.activation_digest,
			selected.approval.enrollment.current_selection,
		]
		.contains(&[0; 32])
			|| selected.signer.verifying_key().to_bytes() != selected.approval.profile.owner_key
		{
			return Err(ManagedAdmissionError::Controller);
		}
		Ok(Self { selected })
	}
}

/// Candidate artifacts read against the independently confirmed host registration.
pub struct ManagedCreateNewArtifacts<'input> {
	/// Exact host bytes and the eight selected review members.
	pub approval: ApprovalInput<'input>,
	/// Exact scoped grant.
	pub grant: &'input [u8],
	/// Exact executable parent.
	pub parent: &'input [u8],
	/// Exact signed activation envelope.
	pub activation: &'input [u8],
}

/// Trusted inputs for one controlled foreground attempt.
///
/// Supply these from independently administered enrollment and confirmation.
/// The protected profile, pair and slot are reserved to this allocation and
/// excluded from overlapping or off-protocol writers. The host independently
/// qualifies the loaded-code closure and reserves the original private child name.
pub struct ManagedCreateNewSelection<'selection> {
	/// Original protected approval profile, sole reviewed action and enrollment.
	pub approval: &'selection ApprovalSelection<'selection>,
	/// Independent digest of the exact protected host selection H.
	pub host_digest: [u8; 32],
	/// Independent digest confirmed for the complete signed activation A.
	pub activation_digest: [u8; 32],
	/// Original native slot and first-segment selection for the prepared allocation.
	pub slot: PreparedActionSlotSelection<'selection>,
	/// Independent current selector and parent qualification enrollment.
	pub parent: ManagedParentEnrollment,
	/// Independently held ordinary owner signer, checked against the acknowledged role.
	pub signer: &'selection SigningKey,
	/// Fresh cryptographically random token reserved for the ordinary child job.
	pub owner_token: OwnerToken,
	/// Original exclusive monotonic deadline selected by the host controller.
	pub deadline: Instant,
	/// Revocation retained by the original controller for the foreground attempt.
	pub revocation: &'selection ManagedCreateNewRevocation,
}

/// Independently provisioned current selector and complete parent qualification record.
#[derive(Clone, Copy, Debug)]
pub struct ManagedParentEnrollment {
	/// Native object of the fixed direct managed.current role.
	pub selector: ManagedSyncExpectedObject,
	/// Exact byte extent of that original fixed selector.
	pub selector_extent: NonZeroUsize,
	/// Native object of the fixed directly held parent qualification record.
	pub record: ManagedSyncExpectedObject,
	/// Commitment to the selected whole signed parent qualification record.
	pub record_digest: [u8; 32],
	/// Independent commitment to the qualification campaign's evidence inventory.
	pub evidence_manifest: [u8; 32],
	/// Selected running-image byte extent.
	pub image_length: NonZeroU64,
	/// BLAKE3 of the independently selected main executable.
	pub image_digest: [u8; 32],
	/// Independently selected reviewed loaded-code and deployment closure.
	pub deployment: [u8; 32],
	/// Exact raw device number for the whole selected ext4 mount.
	pub device: u64,
	/// Selected inclusive start and exclusive expiry of parent qualification.
	pub window: [UnixTimestamp; 2],
}

/// Monotone revocation of a controller's managed allocation.
#[derive(Debug, Default)]
pub struct ManagedCreateNewRevocation(Mutex<bool>);

impl ManagedCreateNewRevocation {
	/// Revokes mutations that have yet to acquire a managed effect guard.
	///
	/// An already admitted bounded effect may finish. Submitted rename settlement
	/// remains available through the original ordinary child continuation.
	pub fn revoke(&self) {
		*self
			.0
			.lock()
			.unwrap_or_else(std::sync::PoisonError::into_inner) = true;
	}
}

/// Original successfully checked child, as canonical receipt bytes and terminal head.
#[derive(Debug)]
pub struct CompletedManagedChild {
	/// Complete verified ordinary v2 receipt, detached for reporting.
	pub receipt: Vec<u8>,
	/// Independently confirmed ordinary kind-18 boundary.
	pub terminal: ChainHead,
}

/// Both the checked child and the separately confirmed managed parent closeout.
#[derive(Debug)]
pub struct ManagedCreateNew {
	/// Verified child and receipt from this invocation.
	pub child: CompletedManagedChild,
	/// Exact independently matched claim acknowledged by the original slot.
	pub claim: ManagedActivationClaimDigest,
	/// Literal confirmed kind-27 boundary authorizing this live child.
	pub intent: ManagedActionBoundary,
	/// Literal confirmed kind-28 boundary observed during original child closeout.
	pub observed: ManagedActionBoundary,
}

/// Executes one selected managed create-new attempt from its original live controller.
///
/// The host owns enrollment and exclusion beyond the protected local leases.
/// The operation never derives permission from a claim or ledger, after exit or
/// during the invocation. It is available only through this default-off SDK.
///
/// # Errors
/// Reports established claim, parent append and child boundaries. Failed
/// parent association retains the independently verified child when available.
pub fn execute_managed_create_new<'selection>(
	registration: ManagedCreateNewRegistration<'selection>,
	input: ManagedCreateNewArtifacts<'_>,
	scratch: &mut [u8],
) -> Result<ManagedCreateNew, ManagedCreateNewError> {
	let ManagedCreateNewRegistration { selected } = registration;
	if input.approval.host_digest != selected.host_digest {
		return Err(ManagedAdmissionError::Selection.into());
	}
	let started = read_effect_clock().map_err(ManagedAdmissionError::Clock)?;
	let profile = &selected.approval.profile;
	let parent = selected.parent;
	let record_extent =
		NonZeroUsize::new(PARENT_QUALIFICATION_BYTES).expect("nonempty fixed qualification record");
	let qualification = selected.approval.enrollment.qualification;
	// Complete the independent protected snapshot before taking the managed
	// exclusive parent lease. The child later binds this exact record to the
	// borrowed native capabilities inside that scope.
	let child_record = read_child_enrollment(qualification, &selected.signer.verifying_key())
		.map_err(ManagedAdmissionError::Child)?;
	let (outcome, _) = with_acknowledgement(
		profile.path,
		profile.owner_key,
		profile.selection,
		profile.acknowledgement,
		|store, pin| {
			let owner = verify_owner_identity(&pin.identity)?;
			if selected.signer.verifying_key() != owner {
				return Err(ManagedAdmissionError::Selection.into());
			}
			let record = store
				.read(profile.selection)
				.map_err(ManagedSyncPreviewError::Store)?;
			let policy = decode(record.bytes(), pin).map_err(ManagedSyncPreviewError::Policy)?;
			record.with_mutable_action_scope(
				MutableScopeRequest {
					pair: expected_native(&policy)?,
					history_path: raw_path(&policy.history.path),
					history: expected_object(policy.history.directory),
					slot: selected.slot,
					selector: parent.selector,
					selector_extent: parent.selector_extent,
					parent_qualification: parent.record,
					parent_qualification_extent: record_extent,
					side: selected.approval.review.from,
					job: selected.approval.enrollment.attempt.job_name,
				},
				|scope, source, destination| {
					admission::run(
						scope,
						source,
						destination,
						admission::Inputs {
							selected: &selected,
							input: &input,
							policy: &policy,
							policy_bytes: record.bytes(),
							pin,
							owner: &owner,
							child_record,
							started,
						},
						scratch,
					)
				},
			)
		},
	)?;
	Ok(outcome)
}

fn invalid_selection() -> io::Error {
	io::Error::new(
		io::ErrorKind::InvalidData,
		"managed create-new selection differs",
	)
}
