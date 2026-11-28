use super::{
	Error, INTENT, INTENT_HEAD, ManagedActionHistory, ORIGIN, Specimen, SyncSide, UnixComponent,
	encode_managed_action_intent, frame, hex, match_managed_activation_claim, pattern,
};

#[test]
fn managed_action_records_enforce_live_profile_shapes_as_historical_bytes() {
	let sample = Specimen::independent();
	let selected = sample.selected();
	let canonical = &sample.wire[488..870];
	for (at, value, expected) in [
		(0, 2, 0),
		(1, 1, 0),
		(2, 1, 1),
		(36, 2, 2),
		(53, 1, 3),
		(61, 1, 2),
		(125, 0, 4),
		(127, b'/', 2),
		(127, 0, 2),
		(381, b'x', 3),
	] {
		let mut intent = canonical.to_vec();
		intent[at] = value;
		let wire = [
			&sample.wire[..ORIGIN],
			&frame(27, 2, sample.prepared.head.digest(), &intent),
		]
		.concat();
		let error = sample.check_prefix(&wire, Some(&selected), ORIGIN);
		assert!(match expected {
			0 => matches!(error.cause(), Error::UnsupportedVersion),
			1 => matches!(error.cause(), Error::UnsupportedFeatures),
			2 => matches!(error.cause(), Error::Field),
			3 => matches!(error.cause(), Error::SelectionMismatch),
			4 => matches!(error.cause(), Error::Length),
			_ => false,
		});
	}
	let canonical = &sample.wire[962..1113];
	for (offset, data) in [
		(4, &[2_u8][..]),
		(5, &[0; 32]),
		(37, &[0; 32]),
		(69, &0_u16.to_le_bytes()),
		(69, &695_u16.to_le_bytes()),
		(71, &0_u64.to_le_bytes()),
		(71, &u64::MAX.to_le_bytes()),
		(111, &21_u64.to_le_bytes()),
	] {
		let mut observed = canonical.to_vec();
		observed[offset..offset + data.len()].copy_from_slice(data);
		let wire = [
			&sample.wire[..INTENT],
			&frame(28, 3, hex(&INTENT_HEAD.concat()), &observed),
		]
		.concat();
		assert!(matches!(
			sample.check_prefix(&wire, Some(&selected), INTENT).cause(),
			Error::Field
		));
	}
}

#[test]
fn managed_action_intent_accepts_left_at_exact_source_cap_with_shortest_valid_name() {
	let sample = Specimen::independent();
	let claim = match_managed_activation_claim(&sample.claim_wire, &sample.claim).unwrap();
	let mut selected = sample.selected();
	selected.source.side = SyncSide::Left;
	selected.source.name = UnixComponent::new(b"x").unwrap();
	selected.source.measured.byte_len = 67_108_864;
	selected.source.measured.content_digest = pattern(0x50);
	let mut raw = sample.wire[488..615].to_vec();
	raw[36] = 0;
	raw[53..61].copy_from_slice(&67_108_864_u64.to_le_bytes());
	raw[61..93].copy_from_slice(&pattern::<32>(0x50));
	raw[125..127].copy_from_slice(&1_u16.to_le_bytes());
	raw.push(b'x');
	assert_eq!(
		encode_managed_action_intent(claim, selected.source).unwrap(),
		raw
	);
	let wire = [
		&sample.wire[..ORIGIN],
		&frame(27, 2, sample.prepared.head.digest(), &raw),
	]
	.concat();
	assert!(matches!(
		sample.match_bytes(&wire, Some(&selected)),
		Ok(ManagedActionHistory::Intent { boundary, source, .. })
			if boundary.extent() == 652 && source == selected.source
	));
	selected.source.measured.byte_len += 1;
	assert!(matches!(
		encode_managed_action_intent(claim, selected.source),
		Err(Error::Field)
	));
	raw[53..61].copy_from_slice(&67_108_865_u64.to_le_bytes());
	let wire = [
		&sample.wire[..ORIGIN],
		&frame(27, 2, sample.prepared.head.digest(), &raw),
	]
	.concat();
	assert!(matches!(
		sample.check_prefix(&wire, Some(&selected), ORIGIN).cause(),
		Error::Field
	));
}
