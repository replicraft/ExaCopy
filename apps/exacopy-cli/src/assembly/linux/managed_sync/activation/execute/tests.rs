use std::num::{NonZeroU64, NonZeroUsize};
use std::path::Path;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use exacopy_endpoint::UnixComponent;
use exacopy_journal::frame::ChainHead;
use exacopy_journal::{
	ApplyQualificationDigest, JournalEntryId, JournalEpoch, JournalJobId, OwnerProfileId,
	OwnerTimestamp, OwnerToken, PlanDigest,
};
use exacopy_model::{SyncConflict, SyncSide};
use exacopy_plan::UnixTimestamp;
use exacopy_platform::linux::{ManagedSyncExpectedObject, PreparedActionSlotSelection};
use exacopy_transfer::linux::PlanAttempt;
use uuid::Uuid;

use crate::assembly::linux::managed_sync::ManualRecreatePlanIds;
use crate::assembly::linux::{
	LiveQualificationError, LocalApplyQualificationEnrollment, QualifiedPublicApplyProposalError,
};

use super::super::{
	ApprovalEnrollment, ApprovalInput, ApprovalProfile, ApprovalReview, ApprovalSelection,
};
use super::admission::common_window;
use super::{
	ManagedAdmissionError, ManagedCreateNewArtifacts, ManagedCreateNewError,
	ManagedCreateNewRegistration, ManagedCreateNewRevocation, ManagedCreateNewSelection,
	ManagedParentEnrollment, execute_managed_create_new,
};

const HOST: [u8; 32] = [0x51; 32];

#[test]
fn wrong_host_confirmation_never_opens_child_enrollment() {
	with_selection(|selection| {
		let refusal = execute_managed_create_new(
			ManagedCreateNewRegistration::from_fresh_host_selection(selection).unwrap(),
			artifacts([0x52; 32]),
			&mut [0; 16],
		)
		.unwrap_err();
		let ManagedCreateNewError::Admission(cause) = refusal else {
			panic!(
				"expected read-only admission refusal for wrong independent host pin: {refusal:?}"
			);
		};
		assert!(
			matches!(*cause, ManagedAdmissionError::Selection),
			"{cause:?}"
		);
	});
}

#[test]
fn unprovisioned_child_refuses_before_opening_profile() {
	with_selection(|selection| {
		let refusal = execute_managed_create_new(
			ManagedCreateNewRegistration::from_fresh_host_selection(selection).unwrap(),
			artifacts(HOST),
			&mut [0; 16],
		)
		.unwrap_err();
		let ManagedCreateNewError::Admission(cause) = refusal else {
			panic!("missing ordinary attestation reached a later boundary: {refusal:?}");
		};
		assert!(
			matches!(
				*cause,
				ManagedAdmissionError::Child(LiveQualificationError::Qualification(
					QualifiedPublicApplyProposalError::Snapshot(_)
				),)
			),
			"{cause:?}"
		);
	});
}

#[test]
fn common_window_uses_exact_child_and_parent_bounds() {
	let parent = [
		UnixTimestamp::new(10, 825).unwrap(),
		UnixTimestamp::new(20, 42).unwrap(),
	];
	let child = (
		OwnerTimestamp::new(10, 826).unwrap(),
		OwnerTimestamp::new(20, 43).unwrap(),
	);
	let window = common_window(parent, child);
	assert_eq!(window.starts_at, (10, 826));
	assert_eq!(window.expires_at, (20, 42));
}

fn artifacts(host_digest: [u8; 32]) -> ManagedCreateNewArtifacts<'static> {
	ManagedCreateNewArtifacts {
		approval: ApprovalInput {
			host: &[],
			host_digest,
			review: [&[]; 8],
		},
		grant: &[],
		parent: &[],
		activation: &[],
	}
}

fn with_selection(run: impl FnOnce(ManagedCreateNewSelection<'_>)) {
	let signing = SigningKey::from_bytes(&[7; 32]);
	let owner = signing.verifying_key();
	let approver = SigningKey::from_bytes(&[8; 32]).verifying_key();
	let attestor = SigningKey::from_bytes(&[9; 32]).verifying_key();
	let child_enrollment = LocalApplyQualificationEnrollment {
		record_path: Path::new(""),
		record_digest: ApplyQualificationDigest::from_bytes([0x69; 32]),
		attestor_id: [0x71; 16],
		attestor_key: &attestor,
	};
	let [start, end] = [10, 20].map(|seconds| UnixTimestamp::new(seconds, 0).unwrap());
	let job = *uuid::uuid!("019a0000-0000-7000-8000-000000000061").as_bytes();
	let review = ApprovalReview {
		pair: job,
		parent: job,
		parent_digest: [2; 32],
		action: [3; 16],
		from: SyncSide::Right,
		conflict: SyncConflict::EditAgainstDeletion {
			edited: SyncSide::Right,
		},
		ids: ManualRecreatePlanIds {
			plan: Uuid::from_bytes(job),
			entry: Uuid::from_bytes([4; 16]),
			source_view: Uuid::from_bytes([5; 16]),
			measurement: Uuid::from_bytes([6; 16]),
			observed_at: start,
		},
		child_digest: [7; 32],
		expires_at: end,
	};
	let enrollment = ApprovalEnrollment {
		origin_ids: [[8; 16], [9; 16]],
		current_selection: [10; 32],
		predecessor: [11; 32],
		role_projections: [[12; 32], [13; 32]],
		prepared: ChainHead::after(1, [14; 32]).unwrap(),
		prepared_extent: 432,
		attempt: PlanAttempt {
			job: JournalJobId::from_bytes(job).unwrap(),
			epoch: JournalEpoch::new(1),
			entry: JournalEntryId::from_bytes([15; 16]),
			job_name: UnixComponent::new(b"job").unwrap(),
			stage_name: UnixComponent::new(b"stage").unwrap(),
		},
		private_plan: PlanDigest::from_bytes([16; 32]),
		ordinary_owner: (OwnerProfileId::from_bytes([17; 16]).unwrap(), &owner),
		approver: &approver,
		qualification: &child_enrollment,
		window: [start, end],
		activation: [18; 16],
	};
	let approval = ApprovalSelection {
		profile: ApprovalProfile {
			path: Path::new(""),
			owner_key: owner.to_bytes(),
			selection: [19; 16],
			acknowledgement: &[],
		},
		review: &review,
		enrollment: &enrollment,
	};
	let object = |inode| ManagedSyncExpectedObject {
		major: 1,
		minor: 7,
		inode: NonZeroU64::new(inode).unwrap(),
	};
	let extent = |bytes| NonZeroUsize::new(bytes).unwrap();
	let revocation = ManagedCreateNewRevocation::default();
	run(ManagedCreateNewSelection {
		approval: &approval,
		host_digest: HOST,
		activation_digest: [0x73; 32],
		slot: PreparedActionSlotSelection {
			name: UnixComponent::new(b"slot").unwrap(),
			directory: object(11),
			segment: object(12),
			ordinary_mount: NonZeroU64::new(1).unwrap(),
			unique_mount: NonZeroU64::new(2).unwrap(),
			extent: extent(432),
			limit: extent(1149),
		},
		parent: ManagedParentEnrollment {
			selector: object(13),
			selector_extent: extent(1024),
			record: object(14),
			record_digest: [0x77; 32],
			evidence_manifest: [0x79; 32],
			image_length: NonZeroU64::new(1).unwrap(),
			image_digest: [0x7a; 32],
			deployment: [0x7b; 32],
			device: rustix::fs::makedev(1, 7),
			window: [start, end],
		},
		signer: &signing,
		owner_token: OwnerToken::from_bytes([0x7c; 16]).unwrap(),
		deadline: Instant::now() + Duration::from_secs(10),
		revocation: &revocation,
	});
}
