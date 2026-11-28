//! Independent literal and exact semantic substitution controls.

use std::path::Path;

use ed25519_dalek::VerifyingKey;
use exacopy_journal::frame::ChainHead;
use exacopy_journal::{
	ApplyQualificationDigest, JournalEntryId, JournalEpoch, JournalJobId, OwnerProfileId,
	PlanDigest,
};
use exacopy_transfer::linux::PlanAttempt;
use uuid::Uuid;

use super::super::{
	ApprovalEnrollment, ApprovalProfile, ApprovalReview, LocalApplyQualificationEnrollment,
	ManualRecreatePlanIds,
};
use super::*;

const VECTOR: &str = include_str!(concat!(
	env!("CARGO_MANIFEST_DIR"),
	"/verification/managed_current_selector/vector.hex",
));

fn vector(name: &str) -> Vec<u8> {
	let value = VECTOR
		.lines()
		.find_map(|line| {
			let (key, value) = line.split_once(' ').unwrap();
			(key == name).then_some(value)
		})
		.unwrap();
	let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
	assert!(remainder.is_empty(), "odd hexadecimal fixture extent");
	pairs
		.iter()
		.map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
		.collect()
}

fn fixed<const N: usize>(name: &str) -> [u8; N] {
	vector(name).try_into().unwrap()
}

fn v7(octet: u8) -> [u8; 16] {
	let mut bytes = [octet; 16];
	bytes[6] = (bytes[6] & 15) | 0x70;
	bytes[8] = (bytes[8] & 63) | 0x80;
	bytes
}

fn time(seconds: i64, nanos: u32) -> UnixTimestamp {
	UnixTimestamp::new(seconds, nanos).unwrap()
}

fn fixture(use_input: impl FnOnce(SelectorInput<'_, '_>)) {
	fixture_with_names(
		"",
		[b"L\xff", b"right", b"doc", b"slot", b"job", b"stage"],
		use_input,
	);
}

fn fixture_with_names(
	suffix: &str,
	[left, right, subject, slot, job, stage]: [&[u8]; 6],
	use_input: impl FnOnce(SelectorInput<'_, '_>),
) {
	let owner = VerifyingKey::from_bytes(&fixed("owner_key")).unwrap();
	let approver = VerifyingKey::from_bytes(&fixed("approver_key")).unwrap();
	let attestor = VerifyingKey::from_bytes(&fixed("attestor_key")).unwrap();
	let pin = ManagedPolicyPin::approved_request(
		[0x11; 16],
		NonZeroU64::new(3).unwrap(),
		owner.to_bytes(),
		fixed(&format!("policy_pin{suffix}")),
	)
	.unwrap();
	let owner_profile = OwnerProfileId::from_bytes(pin.identity.owner_profile).unwrap();
	let policy_bytes = vector(&format!("policy{suffix}"));
	let policy = decode(&policy_bytes, &pin).unwrap();
	let endpoints = policy.endpoint_facts().unwrap();
	assert_eq!(
		endpoints.map(|endpoint| endpoint.name.as_bytes()),
		[left, right]
	);
	let qualification = LocalApplyQualificationEnrollment {
		record_path: Path::new("/managed/attestation"),
		record_digest: ApplyQualificationDigest::from_bytes([0x54; 32]),
		attestor_id: [0x52; 16],
		attestor_key: &attestor,
	};
	let attempt = PlanAttempt {
		job: JournalJobId::from_bytes(v7(0x4a)).unwrap(),
		entry: JournalEntryId::from_bytes([0x4b; 16]),
		epoch: JournalEpoch::new(7),
		job_name: UnixComponent::new(job).unwrap(),
		stage_name: UnixComponent::new(stage).unwrap(),
	};
	let prepared = ManagedActivationPrepared {
		head: ChainHead::after(1, fixed("origin_head")).unwrap(),
		extent: 432,
	};
	let approval = ApprovalSelection {
		profile: ApprovalProfile {
			path: Path::new("/managed/profile"),
			owner_key: owner.to_bytes(),
			selection: [0x11; 16],
			acknowledgement: &[],
		},
		review: &ApprovalReview {
			pair: v7(0x43),
			parent: v7(0x44),
			parent_digest: [0x45; 32],
			action: [0x46; 16],
			from: SyncSide::Right,
			conflict: SyncConflict::EditAgainstDeletion {
				edited: SyncSide::Right,
			},
			ids: ManualRecreatePlanIds {
				plan: Uuid::from_bytes(v7(0x4f)),
				entry: Uuid::from_bytes([0x48; 16]),
				source_view: Uuid::from_bytes([0x50; 16]),
				measurement: Uuid::from_bytes([0x51; 16]),
				observed_at: time(100, 1),
			},
			child_digest: [0x47; 32],
			expires_at: time(300, 2),
		},
		enrollment: &ApprovalEnrollment {
			origin_ids: [[0x41; 16], [0x42; 16]],
			current_selection: [0; 32],
			predecessor: [0x3a; 32],
			role_projections: [[0x4c; 32], [0x4d; 32]],
			prepared: prepared.head,
			prepared_extent: prepared.extent,
			attempt,
			private_plan: PlanDigest::from_bytes([0x49; 32]),
			ordinary_owner: (owner_profile, &owner),
			approver: &approver,
			qualification: &qualification,
			window: [time(120, 3), time(280, 4)],
			activation: [0x53; 16],
		},
	};
	let origin_bytes = vector("origin");
	let origin = ManagedActionPrepared {
		enrollment: [0x41; 16],
		allocation: [0x42; 16],
		profile: owner_profile,
		pair: v7(0x43),
		predecessor_generation: 1,
		predecessor_root: [0x3a; 32],
		review_parent: [0x45; 32],
		reviewed_action: [0x46; 16],
		child: ManagedActivationChild {
			public_plan: ApprovedPublicPlanDigest::from_bytes([0x47; 32]),
			public_entry: PublicPlanEntryId::from_bytes([0x48; 16]).unwrap(),
			private_plan: [0x49; 32],
			job: attempt.job,
			entry: attempt.entry,
			epoch: attempt.epoch,
		},
		slot: [0x4c; 32],
		segment: [0x4d; 32],
	};
	use_input(SelectorInput {
		policy_bytes: &policy_bytes,
		pin: &pin,
		facts: SelectorFacts {
			profile: NativeObject {
				major: 1,
				minor: 2,
				inode: NonZeroU64::new(3).unwrap(),
			},
			actor: [
				NonZeroU32::new(1000).unwrap(),
				NonZeroU32::new(1001).unwrap(),
			],
			endpoints,
			subject: UnixComponent::new(subject).unwrap(),
			slot_name: UnixComponent::new(slot).unwrap(),
			roles: [[0x4c; 32], [0x4d; 32]],
			storage_mounts: [NonZeroU64::new(10).unwrap(), NonZeroU64::new(11).unwrap()],
		},
		approval: &approval,
		origin: &origin,
		origin_bytes: &origin_bytes,
		prepared,
	});
}

pub(in super::super) fn accepted_current() -> CurrentSelectorDigest {
	let mut matched = None;
	fixture(|input| {
		matched = Some(match_current_selector(&vector("body"), fixed("digest"), &input).unwrap());
	});
	matched.unwrap()
}

#[test]
fn selected_body_and_digest_match_the_independent_literal() {
	fixture(|input| {
		let bytes = vector("body");
		let digest = fixed("digest");
		assert_eq!(encode_current_selector(&input).unwrap(), bytes);
		assert_eq!(
			match_current_selector(&bytes, digest, &input)
				.unwrap()
				.as_bytes(),
			digest
		);
		assert!(matches!(
			match_current_selector(&bytes, [1; 32], &input),
			Err(Error::Digest)
		));
	});
}

#[test]
fn header_and_exact_byte_mutations_refuse_even_with_recomputed_digests() {
	fixture(|input| {
		let bytes = vector("body");
		for offset in 0..12 {
			let mut changed = bytes.clone();
			changed[offset] ^= 1;
			let digest = blake3::derive_key(DOMAIN, &changed);
			assert!(matches!(
				match_current_selector(&changed, digest, &input),
				Err(Error::Header)
			));
		}
		for (offset, original) in bytes.iter().copied().enumerate().skip(12) {
			let mut changed = bytes.clone();
			changed[offset] = original ^ 1;
			let digest = blake3::derive_key(DOMAIN, &changed);
			assert!(
				matches!(
					match_current_selector(&changed, digest, &input),
					Err(Error::Bytes)
				),
				"payload substitution at byte {offset}"
			);
		}
		for changed in [
			&bytes[..bytes.len() - 1],
			&[bytes.as_slice(), &[0]].concat(),
		] {
			let digest = blake3::derive_key(DOMAIN, changed);
			assert!(matches!(
				match_current_selector(changed, digest, &input),
				Err(Error::Bytes)
			));
		}
		assert!(matches!(
			match_current_selector(&[0; MAX_SELECTOR_BYTES + 1], fixed("digest"), &input),
			Err(Error::Bounds),
		));
	});
}

#[test]
fn six_raw_components_match_independent_minimum_and_maximum_extents() {
	let longest = (*b"LRQSJT").map(|octet| {
		let mut raw = [octet; 255];
		raw[254] = 0xff;
		raw
	});
	let min: [&[u8]; 6] = [b"\xff", b"R", b"Q", b"S", b"J", b"T"];
	let max = longest.each_ref().map(|name| name.as_slice());
	for (suffix, names, extent) in [("_min", min, 1008), ("_max", max, 2532)] {
		let bytes = vector(&format!("body{suffix}"));
		let digest = fixed(&format!("digest{suffix}"));
		assert_eq!(bytes.len(), extent);
		let mut suffix_bytes = &bytes[996..];
		for raw in names {
			let (&width, rest) = suffix_bytes.split_first().unwrap();
			assert_eq!(usize::from(width), raw.len());
			let (observed, rest) = rest.split_at(usize::from(width));
			assert_eq!(observed, raw);
			suffix_bytes = rest;
		}
		assert!(suffix_bytes.is_empty());
		fixture_with_names(suffix, names, |input| {
			assert_eq!(encode_current_selector(&input).unwrap(), bytes);
			assert_eq!(
				match_current_selector(&bytes, digest, &input)
					.unwrap()
					.as_bytes(),
				digest
			);
		});
	}
}

#[test]
fn semantic_substitutions_refuse_original_bytes() {
	fixture(|input| {
		let bytes = vector("body");
		let digest = fixed("digest");
		let mut swapped = input;
		swapped.facts.endpoints.swap(0, 1);
		assert!(matches!(
			match_current_selector(&bytes, digest, &swapped),
			Err(Error::Selection)
		));
		let mut other_mount = input;
		other_mount.facts.storage_mounts[0] = NonZeroU64::new(20).unwrap();
		assert!(matches!(
			match_current_selector(&bytes, digest, &other_mount),
			Err(Error::Selection)
		));
		let mut changed_role = input;
		changed_role.facts.roles.swap(0, 1);
		assert!(matches!(
			match_current_selector(&bytes, digest, &changed_role),
			Err(Error::Selection)
		));
		let mut wrong_profile = input;
		wrong_profile.facts.profile.inode = NonZeroU64::new(16).unwrap();
		assert!(matches!(
			match_current_selector(&bytes, digest, &wrong_profile),
			Err(Error::Bytes)
		));
		let mut wrong_slot = input;
		wrong_slot.facts.slot_name = UnixComponent::new(b"elsewhere").unwrap();
		assert!(matches!(
			match_current_selector(&bytes, digest, &wrong_slot),
			Err(Error::Bytes)
		));
		let mut foreign = (*input.origin).clone();
		foreign.allocation = [0xa1; 16];
		assert!(matches!(
			match_current_selector(
				&bytes,
				digest,
				&SelectorInput {
					origin: &foreign,
					..input
				}
			),
			Err(Error::Selection),
		));
		let mut foreign = input;
		foreign.prepared.extent += 1;
		assert!(matches!(
			match_current_selector(&bytes, digest, &foreign),
			Err(Error::Selection)
		));
		let alien_frame = &input.origin_bytes[..input.origin_bytes.len() - 1];
		assert!(matches!(
			match_current_selector(
				&bytes,
				digest,
				&SelectorInput {
					origin_bytes: alien_frame,
					..input
				}
			),
			Err(Error::Origin(ManagedActionPreparedError::Length)),
		));
		let policy = vector("policy");
		let changed = [policy.as_slice(), b" "].concat();
		assert!(matches!(
			match_current_selector(
				&bytes,
				digest,
				&SelectorInput {
					policy_bytes: &changed,
					..input
				}
			),
			Err(Error::Policy(ManagedPolicyError::Encoding)),
		));
	});
}

#[test]
fn downstream_approval_fields_cannot_change_the_selector() {
	fixture(|input| {
		let old = input.approval;
		let qualification = LocalApplyQualificationEnrollment {
			record_digest: ApplyQualificationDigest::from_bytes([0xf1; 32]),
			..*old.enrollment.qualification
		};
		let enrollment = ApprovalEnrollment {
			current_selection: [0xf2; 32],
			qualification: &qualification,
			..*old.enrollment
		};
		let selected = ApprovalSelection {
			profile: ApprovalProfile {
				path: old.profile.path,
				owner_key: old.profile.owner_key,
				selection: old.profile.selection,
				acknowledgement: old.profile.acknowledgement,
			},
			review: old.review,
			enrollment: &enrollment,
		};
		assert_eq!(
			encode_current_selector(&SelectorInput {
				approval: &selected,
				..input
			})
			.unwrap(),
			vector("body"),
		);
	});
}
