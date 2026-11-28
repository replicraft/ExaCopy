//! Independent signed records and exact fixed-shape refusals.

use super::super::current::tests::accepted_current;
use super::*;

const VECTOR: &str = include_str!(concat!(
	env!("CARGO_MANIFEST_DIR"),
	"/verification/managed_parent_qualification/vector.hex",
));

fn decode_hex(hex: &str) -> Vec<u8> {
	let (pairs, remainder) = hex.trim().as_bytes().as_chunks::<2>();
	assert!(remainder.is_empty(), "odd hexadecimal fixture extent");
	pairs
		.iter()
		.map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
		.collect()
}

fn vector(name: &str) -> Vec<u8> {
	let value = VECTOR
		.lines()
		.find_map(|line| {
			let (key, value) = line.split_once(' ').unwrap();
			(key == name).then_some(value)
		})
		.unwrap();
	decode_hex(value)
}

fn fixed<const N: usize>(name: &str) -> [u8; N] {
	vector(name).try_into().unwrap()
}

fn time(seconds: i64, nanos: u32) -> UnixTimestamp {
	UnixTimestamp::new(seconds, nanos).unwrap()
}

fn fixture(check: impl FnOnce(ParentQualificationSelection<'_>)) {
	let current = accepted_current();
	let attestor = VerifyingKey::from_bytes(&fixed("attestor_key")).unwrap();
	check(ParentQualificationSelection {
		current: &current,
		attestor_id: [0x52; 16],
		attestor_key: &attestor,
		record_digest: fixed("accepted_digest"),
		evidence_manifest: [0x93; 32],
		profile: ParentQualificationProfile::InitialWholeExt4,
		build: ParentBuildSelection {
			length: NonZeroU64::new(4096).unwrap(),
			image: [0x91; 32],
			deployment: [0x92; 32],
		},
		device: 258,
		selector: NativeObject {
			major: 1,
			minor: 2,
			inode: NonZeroU64::new(16).unwrap(),
		},
		window: [time(130, 7), time(270, 8)],
	});
}

#[test]
fn exact_current_and_independent_parent_envelope_match() {
	fixture(|selected| {
		let bytes = vector("accepted");
		assert_eq!(bytes.len(), 520);
		assert_eq!(expected_body(&selected).unwrap().as_slice(), &bytes[..456]);
		let verified = verify_parent_qualification(&bytes, &selected).unwrap();
		assert_eq!(verified.record_digest(), fixed("accepted_digest"));
		assert_eq!(verified.window(), [time(130, 7), time(270, 8)]);
	});
}

#[test]
fn shape_and_incomplete_or_unknown_coverage_refuse_before_signature() {
	fixture(|selected| {
		let bytes = vector("accepted");
		let long = [bytes.as_slice(), &[0]].concat();
		for altered in [&bytes[..519], long.as_slice()] {
			assert!(matches!(
				verify_parent_qualification(altered, &selected),
				Err(Error::Length)
			));
		}
		for (offset, original) in bytes.iter().copied().enumerate().take(456) {
			let mut altered = bytes.clone();
			altered[offset] = original ^ 1;
			let repinned = ParentQualificationSelection {
				record_digest: blake3::derive_key(DIGEST_DOMAIN, &altered),
				..selected
			};
			let expected = match offset {
				0..12 => Error::Header,
				204..206 => Error::Profile,
				206..208 => Error::Coverage,
				_ => Error::Body,
			};
			assert!(
				matches!(verify_parent_qualification(&altered, &repinned), Err(cause) if cause == expected),
				"altered body at byte {offset}",
			);
		}
		for (label, digest, expected) in [
			(
				"partial_coverage",
				"partial_coverage_digest",
				Error::Coverage,
			),
			("future_profile", "future_profile_digest", Error::Profile),
		] {
			assert!(matches!(
				verify_parent_qualification(&vector(label), &ParentQualificationSelection {
					record_digest: fixed(digest), ..selected
				}),
				Err(cause) if cause == expected
			));
		}
	});
}

#[test]
fn child_qualification_and_wrong_parent_signing_purpose_refuse() {
	fixture(|selected| {
		let child = decode_hex(include_str!(concat!(
			env!("CARGO_MANIFEST_DIR"),
			"/src/assembly/linux/public_stage/qualification/vectors/accepted.hex",
		)));
		assert!(matches!(
			verify_parent_qualification(&child, &selected),
			Err(Error::Length)
		));
		assert!(matches!(
			verify_parent_qualification(
				&vector("wrong_purpose"),
				&ParentQualificationSelection {
					record_digest: fixed("wrong_purpose_digest"),
					..selected
				}
			),
			Err(Error::Signature),
		));
		let mut altered = vector("accepted");
		altered[519] ^= 1;
		assert!(matches!(
			verify_parent_qualification(
				&altered,
				&ParentQualificationSelection {
					record_digest: blake3::derive_key(DIGEST_DOMAIN, &altered),
					..selected
				}
			),
			Err(Error::Signature),
		));
	});
}

#[test]
fn independently_selected_manifest_and_record_digest_are_distinct_checks() {
	fixture(|selected| {
		let alternate = vector("alternate_manifest");
		assert!(matches!(
			verify_parent_qualification(&alternate, &selected),
			Err(Error::Body)
		));
		let changed_manifest = ParentQualificationSelection {
			evidence_manifest: [0xa3; 32],
			..selected
		};
		assert!(matches!(
			verify_parent_qualification(&alternate, &changed_manifest),
			Err(Error::Digest)
		));
		assert!(
			verify_parent_qualification(
				&alternate,
				&ParentQualificationSelection {
					record_digest: fixed("alternate_manifest_digest"),
					..changed_manifest
				}
			)
			.is_ok()
		);
		let bytes = vector("accepted");
		assert!(matches!(
			verify_parent_qualification(
				&bytes,
				&ParentQualificationSelection {
					record_digest: [0; 32],
					..selected
				}
			),
			Err(Error::Digest),
		));
	});
}

#[test]
fn current_attestor_build_and_narrow_window_remain_independent() {
	fixture(|selected| {
		let bytes = vector("accepted");
		let owner = VerifyingKey::from_bytes(&fixed("owner_key")).unwrap();
		for altered in [
			ParentQualificationSelection {
				attestor_key: &owner,
				..selected
			},
			ParentQualificationSelection {
				attestor_id: [0x51; 16],
				..selected
			},
		] {
			assert!(matches!(
				verify_parent_qualification(&bytes, &altered),
				Err(Error::Role)
			));
		}
		for window in [
			[time(120, 2), time(270, 8)],
			[time(130, 7), time(280, 5)],
			[time(130, 7), time(130, 7)],
		] {
			assert!(matches!(
				verify_parent_qualification(
					&bytes,
					&ParentQualificationSelection { window, ..selected }
				),
				Err(Error::Window),
			));
		}
		let mut changed = selected;
		changed.selector.inode = NonZeroU64::new(17).unwrap();
		assert!(matches!(
			verify_parent_qualification(&bytes, &changed),
			Err(Error::Body)
		));
		let mut changed = selected;
		changed.build.image = [0x95; 32];
		assert!(matches!(
			verify_parent_qualification(&bytes, &changed),
			Err(Error::Body)
		));
		let mut changed = selected;
		changed.build.length = NonZeroU64::new(IMAGE_BYTES_LIMIT + 1).unwrap();
		assert!(matches!(
			verify_parent_qualification(&bytes, &changed),
			Err(Error::Selection)
		));
	});
}

#[test]
fn signed_raw_device_cannot_disagree_with_the_current_native_objects() {
	fixture(|selected| {
		let inconsistent = vector("inconsistent_device");
		let pinned = ParentQualificationSelection {
			record_digest: fixed("inconsistent_device_digest"),
			..selected
		};
		assert!(matches!(
			verify_parent_qualification(&inconsistent, &pinned),
			Err(Error::Body)
		));
		let wrong_device = ParentQualificationSelection {
			device: 259,
			..pinned
		};
		assert!(matches!(
			verify_parent_qualification(&inconsistent, &wrong_device),
			Err(Error::Selection)
		));
		assert!(matches!(
			verify_parent_qualification(
				&vector("accepted"),
				&ParentQualificationSelection {
					record_digest: selected.record_digest,
					..wrong_device
				}
			),
			Err(Error::Selection)
		));
	});
}
