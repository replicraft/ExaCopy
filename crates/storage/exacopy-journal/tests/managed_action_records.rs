//! Selected managed-action bytes, bounded cuts and exact claim/child joins.

use exacopy_endpoint::UnixComponent;
use exacopy_journal::frame::{ChainHead, FrameKind, FrameProblem, FrameReadError, FrameReader};
use exacopy_journal::managed_action_prepared::ManagedActionPrepared;
use exacopy_journal::managed_action_records::{
	MAX_MANAGED_ACTION_HISTORY_BYTES, ManagedActionHistory, ManagedActionObserved,
	ManagedActionRecordError as Error, ManagedActionSelection, ManagedActionSource,
	encode_managed_action_intent, encode_managed_action_observed, match_managed_action_history,
};
use exacopy_journal::managed_activation_claim::{
	ManagedActivationChild, ManagedActivationClaim, ManagedActivationClaimError,
	ManagedActivationPrepared, encode_managed_activation_claim, match_managed_activation_claim,
};
use exacopy_journal::{
	ApprovedPublicPlanDigest, JournalEntryId, JournalEpoch, JournalJobId, LinuxFileIdentity,
	OwnerDigest, OwnerProfileId, PublicPlanEntryId,
};
use exacopy_model::{RegularFileEvidence, SyncSide};

const ORIGIN: usize = 432;
const INTENT: usize = 906;
const COMMITTED: usize = 1149;
const NAME: [u8; 255] = {
	let mut bytes = [b'v'; 255];
	bytes[254] = 0xff;
	bytes
};
const HISTORY: &str = include_str!("../verification/managed_action_records/history.hex");
const CLAIM: &str = include_str!("../verification/managed_action_records/claim.hex");
const ORIGIN_HEAD: &str = include_str!("../verification/managed_action_prepared/frame-head.hex");
const CLAIM_HEAD: &[&str] = &[
	"3d281a3adb6d47b3c0298b8208665ecc",
	"063c3207a0e6827c6cba82196d8fe54f",
];
const INTENT_HEAD: &[&str] = &[
	"b0e9daa2f015ea659b5971ece0aa77d17",
	"2b8044a177dad3e95965fab19f8a287",
];
const TERMINAL_HEAD: &[&str] = &[
	"8f6b3b3598a5540eceab9b6f0cfa4b193",
	"1e7599cf5d720f5211e206041fa5e35",
];
const EMPTY_HASH: &[&str] = &[
	"af1349b9f5f9a1a6a0404dea36dcc9499",
	"bcb25c9adc112b7cc9a93cae41f3262",
];

fn hex<const N: usize>(input: &str) -> [u8; N] {
	let digits: Vec<_> = input
		.chars()
		.filter(|ch| !ch.is_ascii_whitespace())
		.collect();
	assert_eq!(digits.len(), 2 * N);
	std::array::from_fn(|index| {
		let high = digits[2 * index].to_digit(16).unwrap();
		let low = digits[2 * index + 1].to_digit(16).unwrap();
		u8::try_from(high * 16 + low).unwrap()
	})
}

fn pattern<const N: usize>(start: u8) -> [u8; N] {
	std::array::from_fn(|index| start.wrapping_add(7_u8.wrapping_mul(u8::try_from(index).unwrap())))
}

struct Specimen {
	wire: [u8; COMMITTED],
	claim_wire: [u8; 496],
	origin: ManagedActionPrepared,
	prepared: ManagedActivationPrepared,
	claim: ManagedActivationClaim,
	observed: ManagedActionObserved,
	source: ManagedActionSource<'static>,
}

impl Specimen {
	fn independent() -> Self {
		let origin = ManagedActionPrepared {
			enrollment: pattern(0x15),
			allocation: pattern(0x36),
			profile: OwnerProfileId::from_bytes(pattern(0x57)).unwrap(),
			pair: hex("0186a634128e7aec9c6742a66e10b2cd"),
			predecessor_generation: 1,
			predecessor_root: pattern(0x78),
			review_parent: pattern(0x99),
			reviewed_action: pattern(0xba),
			child: ManagedActivationChild {
				public_plan: ApprovedPublicPlanDigest::from_bytes(pattern(0xdb)),
				public_entry: PublicPlanEntryId::from_bytes(pattern(0xfc)).unwrap(),
				private_plan: pattern(0x1d),
				job: JournalJobId::from_bytes(hex("019a4019d27373d3a68140fc89725c12")).unwrap(),
				entry: JournalEntryId::from_bytes(pattern(0x3e)),
				epoch: JournalEpoch::new(0xa1b2_c3d4_e5f6_0718),
			},
			slot: pattern(0x5f),
			segment: pattern(0x80),
		};
		let prepared = ManagedActivationPrepared {
			head: ChainHead::after(1, hex(ORIGIN_HEAD)).unwrap(),
			extent: 432,
		};
		let claim = ManagedActivationClaim {
			activation: pattern(0xd1),
			host_selection: pattern(0xe3),
			profile: origin.profile,
			pair: origin.pair,
			predecessor_generation: 1,
			predecessor_root: origin.predecessor_root,
			review_parent: origin.review_parent,
			execution_parent: pattern(0xf5),
			action: origin.reviewed_action,
			grant: pattern(0xb2),
			child: origin.child,
			slot: origin.slot,
			segment: origin.segment,
			prepared,
		};
		Self {
			wire: hex(HISTORY),
			claim_wire: hex(CLAIM),
			origin,
			prepared,
			claim,
			observed: ManagedActionObserved {
				owner: OwnerDigest::from_bytes(pattern(0x7d)),
				receipt_digest: pattern(0x89),
				receipt_bytes: 694,
				intent: ChainHead::after(17, pattern(0xab)).unwrap(),
				terminal: ChainHead::after(20, pattern(0xcd)).unwrap(),
			},
			source: ManagedActionSource {
				side: SyncSide::Right,
				identity: LinuxFileIdentity::new(0x1122_3344_5566_7788, 0x9911_2233_4455_6677),
				measured: RegularFileEvidence {
					byte_len: 0,
					content_digest: hex(&EMPTY_HASH.concat()),
					required_metadata_digest: pattern(0x65),
				},
				name: UnixComponent::new(&NAME).unwrap(),
			},
		}
	}

	fn selected(&self) -> ManagedActionSelection<'_, 'static> {
		ManagedActionSelection {
			claim_bytes: &self.claim_wire,
			expected_claim: &self.claim,
			source: self.source,
			observed: Some(self.observed),
		}
	}

	fn match_bytes(
		&self,
		wire: &[u8],
		selected: Option<&ManagedActionSelection<'_, 'static>>,
	) -> Result<
		ManagedActionHistory<'static>,
		exacopy_journal::managed_action_records::ManagedActionReplayError,
	> {
		match_managed_action_history(wire, &self.origin, self.prepared, selected)
	}

	fn check_prefix(
		&self,
		wire: &[u8],
		selected: Option<&ManagedActionSelection<'_, 'static>>,
		expected_extent: usize,
	) -> exacopy_journal::managed_action_records::ManagedActionReplayError {
		let error = self.match_bytes(wire, selected).unwrap_err();
		match expected_extent {
			0 => assert_eq!(error.prefix(), None),
			extent => {
				let prefix = error.prefix().unwrap();
				assert_eq!(prefix.extent(), u64::try_from(extent).unwrap());
				let digest = match extent {
					ORIGIN => hex(ORIGIN_HEAD),
					INTENT => hex(&INTENT_HEAD.concat()),
					COMMITTED => hex(&TERMINAL_HEAD.concat()),
					_ => panic!("expected a frozen verified prefix"),
				};
				assert_eq!(prefix.head().digest(), digest);
			}
		}
		error
	}
}

// Reframe mutations independently of FrameWriter. The positive bytes were generated
// with a separate fixed-data oracle and fix the offsets and domain used here.
fn frame(kind: u16, sequence: u64, previous: [u8; 32], payload: &[u8]) -> Vec<u8> {
	let mut bytes = b"EXAJNL01".to_vec();
	bytes.extend_from_slice(&1_u16.to_le_bytes());
	bytes.extend_from_slice(&kind.to_le_bytes());
	bytes.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
	bytes.extend_from_slice(&sequence.to_le_bytes());
	bytes.extend_from_slice(&previous);
	bytes.extend_from_slice(payload);
	let checksum = crc32c::crc32c(&bytes);
	bytes.extend_from_slice(&checksum.to_le_bytes());
	let mut digest = blake3::Hasher::new();
	digest.update(b"ExaCopy/journal-record/v1\0");
	digest.update(&bytes);
	bytes.extend_from_slice(digest.finalize().as_bytes());
	bytes
}

#[test]
fn managed_action_history_matches_literal_claim_intent_and_observed_chain() {
	let sample = Specimen::independent();
	let selected = sample.selected();
	let claim = match_managed_activation_claim(&sample.claim_wire, &sample.claim).unwrap();
	assert_eq!(*claim.as_bytes(), hex::<32>(&CLAIM_HEAD.concat()));
	assert_eq!(MAX_MANAGED_ACTION_HISTORY_BYTES, sample.wire.len());
	let intent = encode_managed_action_intent(claim, sample.source).unwrap();
	let observed = encode_managed_action_observed(sample.observed).unwrap();
	assert_eq!(intent, sample.wire[488..870]);
	assert_eq!(observed, sample.wire[962..1113]);
	assert_eq!(
		frame(27, 2, sample.prepared.head.digest(), &intent),
		sample.wire[ORIGIN..INTENT]
	);
	assert_eq!(
		frame(28, 3, hex(&INTENT_HEAD.concat()), &observed),
		sample.wire[INTENT..COMMITTED],
	);
	let ManagedActionHistory::ObservedRecord {
		intent,
		boundary,
		source,
		observed,
		..
	} = sample.match_bytes(&sample.wire, Some(&selected)).unwrap()
	else {
		panic!("expected the exact selected committed-record cut");
	};
	assert_eq!(
		intent.head(),
		ChainHead::after(2, hex(&INTENT_HEAD.concat())).unwrap()
	);
	assert_eq!(intent.extent(), 906);
	assert_eq!(
		boundary.head(),
		ChainHead::after(3, hex(&TERMINAL_HEAD.concat())).unwrap()
	);
	assert_eq!(boundary.extent(), 1149);
	assert_eq!(source, sample.source);
	assert_eq!(observed, sample.observed);
	let mut ordinary = FrameReader::new(sample.wire.as_slice(), ChainHead::start());
	assert!(matches!(
		ordinary.next_frame(),
		Err(FrameReadError::Corrupt {
			problem: FrameProblem::UnsupportedKind(45),
			..
		})
	));
	let mut ordinary = FrameReader::new(&sample.wire[ORIGIN..], sample.prepared.head);
	assert_eq!(
		ordinary.next_frame().unwrap().unwrap().kind(),
		FrameKind::SyncActionIntent
	);
	assert_eq!(
		ordinary.next_frame().unwrap().unwrap().kind(),
		FrameKind::SyncActionObserved
	);
}

#[test]
fn managed_action_history_distinguishes_every_cut_and_trailing_byte() {
	let sample = Specimen::independent();
	let selected = sample.selected();
	for cut in 0..=COMMITTED {
		let bytes = &sample.wire[..cut];
		match cut {
			ORIGIN => assert!(matches!(
				sample.match_bytes(bytes, None),
				Ok(ManagedActionHistory::OriginOnly(boundary)) if boundary.head() == sample.prepared.head
			)),
			INTENT => assert!(matches!(
				sample.match_bytes(bytes, Some(&selected)),
				Ok(ManagedActionHistory::Intent { boundary, .. })
					if boundary.head().sequence() == 2 && boundary.extent() == 906
			)),
			COMMITTED => assert!(matches!(
				sample.match_bytes(bytes, Some(&selected)),
				Ok(ManagedActionHistory::ObservedRecord { boundary, .. }) if boundary.extent() == 1149
			)),
			_ => {
				let prefix = if cut < ORIGIN {
					0
				} else if cut < INTENT {
					ORIGIN
				} else {
					INTENT
				};
				sample.check_prefix(bytes, Some(&selected), prefix);
			}
		}
	}
	let oversized = [sample.wire.as_slice(), &[0]].concat();
	assert!(matches!(
		sample
			.check_prefix(&oversized, Some(&selected), COMMITTED)
			.cause(),
		Error::Trailing
	));
	assert!(matches!(
		sample
			.check_prefix(&sample.wire[..INTENT], None, ORIGIN)
			.cause(),
		Error::MissingSelection
	));
}

#[test]
fn managed_action_history_refuses_exactly_resealed_phase_and_limit_changes() {
	let sample = Specimen::independent();
	let selected = sample.selected();
	let intent = &sample.wire[488..870];
	for (kind, sequence, previous, body, expected) in [
		(1, 2, sample.prepared.head.digest(), intent, 0),
		(29, 2, sample.prepared.head.digest(), intent, 0),
		(28, 2, sample.prepared.head.digest(), intent, 0),
		(27, 3, sample.prepared.head.digest(), intent, 1),
		(27, 2, [9; 32], intent, 2),
		(27, 2, sample.prepared.head.digest(), &[0; 383], 3),
	] {
		let wire = [
			&sample.wire[..ORIGIN],
			&frame(kind, sequence, previous, body),
		]
		.concat();
		let error = sample.check_prefix(&wire, Some(&selected), ORIGIN);
		match expected {
			0 => assert!(matches!(error.cause(), Error::Kind)),
			1 => assert!(matches!(error.cause(), Error::Sequence)),
			2 => assert!(matches!(
				error.cause(),
				Error::Frame(FrameReadError::Corrupt {
					problem: FrameProblem::PreviousDigest,
					..
				})
			)),
			3 => assert!(matches!(
				error.cause(),
				Error::Frame(FrameReadError::Corrupt {
					problem: FrameProblem::PayloadTooLarge(383),
					..
				})
			)),
			_ => unreachable!(),
		}
	}
	let duplicate = frame(27, 3, hex(&INTENT_HEAD.concat()), intent);
	let wire = [&sample.wire[..INTENT], duplicate.as_slice()].concat();
	assert!(matches!(
		sample.check_prefix(&wire, Some(&selected), INTENT).cause(),
		Error::Kind
	));
}

#[test]
fn managed_action_history_rejects_foreign_valid_claims_and_child_record() {
	let sample = Specimen::independent();
	for offset in [12, 44, 180, 228, 212] {
		let mut claim = sample.claim_wire;
		claim[offset] ^= 1;
		let checksum = crc32c::crc32c(&claim[..492]).to_le_bytes();
		claim[492..].copy_from_slice(&checksum);
		let mut selected = sample.selected();
		selected.claim_bytes = &claim;
		assert!(matches!(
			sample
				.check_prefix(&sample.wire[..INTENT], Some(&selected), ORIGIN)
				.cause(),
			Error::Claim(ManagedActivationClaimError::SelectionMismatch)
		));
	}
	let mut foreign = sample.claim.clone();
	foreign.action[0] ^= 1;
	let claim_bytes = encode_managed_activation_claim(&foreign).unwrap();
	let digest = match_managed_activation_claim(&claim_bytes, &foreign).unwrap();
	let mut intent = sample.wire[488..870].to_vec();
	intent[4..36].copy_from_slice(digest.as_bytes());
	let wire = [
		&sample.wire[..ORIGIN],
		&frame(27, 2, sample.prepared.head.digest(), &intent),
	]
	.concat();
	let selected = ManagedActionSelection {
		claim_bytes: &claim_bytes,
		expected_claim: &foreign,
		..sample.selected()
	};
	assert!(matches!(
		sample.check_prefix(&wire, Some(&selected), ORIGIN).cause(),
		Error::ClaimOrigin
	));

	let mut detached = sample.wire[962..1113].to_vec();
	detached[37] ^= 1;
	let wire = [
		&sample.wire[..INTENT],
		&frame(28, 3, hex(&INTENT_HEAD.concat()), &detached),
	]
	.concat();
	assert!(matches!(
		sample
			.check_prefix(&wire, Some(&sample.selected()), INTENT)
			.cause(),
		Error::SelectionMismatch
	));
	let historical = ManagedActionSelection {
		observed: None,
		..sample.selected()
	};
	assert!(matches!(
		sample.match_bytes(&wire, Some(&historical)),
		Ok(ManagedActionHistory::ObservedRecord { observed, .. })
			if observed.receipt_digest != sample.observed.receipt_digest
	));
}

#[path = "managed_action_records/shapes.rs"]
mod shapes;
