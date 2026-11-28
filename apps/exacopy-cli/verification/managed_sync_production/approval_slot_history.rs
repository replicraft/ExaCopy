//! Historical reader controls on the original owned prepared slot.

use std::os::unix::fs::FileExt as _;

use exacopy_cli::assembly::linux::managed_sync::activation::{
	ApprovalProfile, ManagedActionHistoryError, ManagedActionHistorySelection,
	inspect_managed_action_history,
};
use exacopy_journal::managed_action_records::{
	MAX_MANAGED_ACTION_HISTORY_BYTES, ManagedActionHistory, ManagedActionObserved,
	ManagedActionRecordError, ManagedActionSelection, ManagedActionSource,
	encode_managed_action_intent, encode_managed_action_observed,
};
use exacopy_journal::managed_activation_claim::{
	ManagedActivationClaim, ManagedActivationPrepared, encode_managed_activation_claim,
	match_managed_activation_claim,
};
use exacopy_journal::{LinuxFileIdentity, OwnerDigest};
use exacopy_model::RegularFileEvidence;
use exacopy_plan::workflow_sync::recreate::RecreateAction;
use exacopy_platform::linux::PreparedActionSlotSelection;

use super::{
	ApprovalSelection, ChainHead, FrameKind, FrameWriter, MANAGED_ACTION_PREPARED_FRAME_BYTES,
	NonZeroUsize, OFlags, SEGMENT, SelectedSlot, TestResult, assert_missing, exact,
	expected_identity, open_child, origin_fields,
};

pub(in super::super) fn exercise(
	slot: &SelectedSlot,
	selection: &ApprovalSelection<'_>,
	action: &RecreateAction<'_>,
	[host, activation]: [[u8; 32]; 2],
	check_prepared: impl FnOnce(PreparedActionSlotSelection<'static>),
) -> TestResult {
	let enrollment = selection.enrollment;
	let origin = origin_fields(selection.review, enrollment, enrollment.origin_ids[1])?;
	let first = exact(&slot.segment)?;
	let prepared = ManagedActivationPrepared {
		head: enrollment.prepared,
		extent: enrollment.prepared_extent,
	};
	// Owned fixture syntax. These values assert no issuer spend or child effect.
	let claim = ManagedActivationClaim {
		activation,
		host_selection: host,
		profile: origin.profile,
		pair: origin.pair,
		predecessor_generation: origin.predecessor_generation,
		predecessor_root: origin.predecessor_root,
		review_parent: origin.review_parent,
		execution_parent: [0x81; 32],
		action: origin.reviewed_action,
		grant: [0x82; 32],
		child: origin.child,
		slot: origin.slot,
		segment: origin.segment,
		prepared,
	};
	let source = ManagedActionSource {
		side: selection.review.from,
		identity: LinuxFileIdentity::new(
			rustix::fs::makedev(action.source.major, action.source.minor),
			action.source.inode.get(),
		),
		measured: RegularFileEvidence {
			byte_len: action.stream_length,
			content_digest: action.stream_digest,
			required_metadata_digest: action.metadata_digest,
		},
		name: action.name,
	};
	let observed = ManagedActionObserved {
		owner: OwnerDigest::from_bytes([0x83; 32]),
		receipt_digest: [0x84; 32],
		receipt_bytes: 257,
		intent: ChainHead::after(5, [0x85; 32]).unwrap(),
		terminal: ChainHead::after(8, [0x86; 32]).unwrap(),
	};
	let claim_bytes = encode_managed_activation_claim(&claim)?;
	let matched = match_managed_activation_claim(&claim_bytes, &claim)?;
	let native = |extent| PreparedActionSlotSelection {
		extent: NonZeroUsize::new(extent).unwrap(),
		limit: NonZeroUsize::new(MAX_MANAGED_ACTION_HISTORY_BYTES).unwrap(),
		..slot.native
	};
	let inspect = |extent, claim_bytes: &[u8]| {
		let profile = &selection.profile;
		inspect_managed_action_history(ManagedActionHistorySelection {
			profile: ApprovalProfile {
				path: profile.path,
				owner_key: profile.owner_key,
				selection: profile.selection,
				acknowledgement: profile.acknowledgement,
			},
			slot: native(extent),
			origin: &origin,
			prepared,
			successor: Some(ManagedActionSelection {
				claim_bytes,
				expected_claim: &claim,
				source,
				observed: Some(observed),
			}),
		})
	};

	assert!(matches!(
		inspect(first.len(), &claim_bytes)?,
		ManagedActionHistory::OriginOnly(boundary)
			if boundary.head() == prepared.head && boundary.extent() == prepared.extent
	));
	let mut suffix = Vec::new();
	let intent = FrameWriter::new(&mut suffix, prepared.head).append(
		FrameKind::SyncActionIntent,
		&encode_managed_action_intent(matched, source)?,
	)?;
	let intent_end = first.len() + suffix.len();
	let observed_head = FrameWriter::new(&mut suffix, intent).append(
		FrameKind::SyncActionObserved,
		&encode_managed_action_observed(observed)?,
	)?;
	let full_end = first.len() + suffix.len();
	let offset = MANAGED_ACTION_PREPARED_FRAME_BYTES as u64;
	slot.segment
		.write_all_at(&suffix[..intent_end - first.len()], offset)?;
	assert!(matches!(
		inspect(intent_end, &claim_bytes)?,
		ManagedActionHistory::Intent { boundary, claim, source: recorded }
			if boundary.head() == intent && boundary.extent() == intent_end as u64
				&& claim == matched && recorded == source
	));
	assert!(matches!(
		inspect(first.len(), &claim_bytes),
		Err(ManagedActionHistoryError::Custody { replay: None, .. })
	));
	let foreign = encode_managed_activation_claim(&ManagedActivationClaim {
		activation: [0xa1; 32],
		..claim.clone()
	})?;
	assert!(matches!(
		inspect(intent_end, &foreign),
		Err(ManagedActionHistoryError::Replay(cause))
			if matches!(cause.cause(), ManagedActionRecordError::Claim(_))
				&& cause.prefix().is_some_and(|prefix| prefix.head() == prepared.head)
	));

	slot.segment.write_all_at(&suffix, offset)?;
	assert!(matches!(
		inspect(full_end, &claim_bytes)?,
		ManagedActionHistory::ObservedRecord { intent: joined, boundary, observed: recorded, .. }
			if joined.head() == intent && boundary.head() == observed_head
				&& boundary.extent() == full_end as u64 && recorded == observed
	));
	check_prepared(native(full_end));
	slot.segment.write_all_at(&[0], full_end as u64)?;
	assert!(matches!(
		inspect(full_end + 1, &claim_bytes),
		Err(ManagedActionHistoryError::Replay(cause))
			if matches!(cause.cause(), ManagedActionRecordError::Trailing)
				&& cause.prefix().is_some_and(|prefix| prefix.head() == observed_head
					&& prefix.extent() == full_end as u64)
	));

	let named = open_child(&slot.directory, SEGMENT, OFlags::RDONLY)?;
	assert_eq!(
		expected_identity(&named)?,
		expected_identity(&slot.segment)?
	);
	let mut recorded = vec![0; full_end + 1];
	named.read_exact_at(&mut recorded, 0)?;
	assert_eq!(&recorded[..first.len()], &first);
	assert_eq!(&recorded[first.len()..full_end], &suffix);
	assert_eq!(recorded[full_end], 0);
	assert_eq!(named.read_at(&mut [0], full_end as u64 + 1)?, 0);
	assert_missing(&slot.directory, b"activation.claim");
	Ok(())
}
