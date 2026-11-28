//! Detached parent qualification data under the exact selected current role.

use std::fmt;
use std::num::NonZeroU64;

use ed25519_dalek::{Signature, VerifyingKey};
use exacopy_plan::UnixTimestamp;
use exacopy_plan::workflow_sync::NativeObject;

use super::current::CurrentSelectorDigest;

const HEADER: [u8; 12] = *b"EXMPQ001\x01\x00\x00\x00";
const SIGNATURE_PURPOSE: &[u8] = b"ExaCopy/linux-managed-parent-qualification/v1\0";
const DIGEST_DOMAIN: &str = "ExaCopy Linux managed parent qualification record v1";
const BODY_BYTES: usize = 456;
const SIGNATURE_BYTES: usize = 64;
pub(super) const PARENT_QUALIFICATION_BYTES: usize = BODY_BYTES + SIGNATURE_BYTES;
const IMAGE_BYTES_LIMIT: u64 = 512 * 1024 * 1024;
const COMPLETE_COVERAGE: u16 = 0x000f;

/// Frozen byte-profile selection. This tag alone qualifies no deployment.
#[derive(Clone, Copy)]
#[repr(u16)]
pub(super) enum ParentQualificationProfile {
	InitialWholeExt4 = 1,
}

/// Exact independently selected running image and deployment closure.
#[derive(Clone, Copy)]
pub(super) struct ParentBuildSelection {
	pub(super) length: NonZeroU64,
	pub(super) image: [u8; 32],
	pub(super) deployment: [u8; 32],
}

/// Independently pinned selection and exact native facts outside the envelope.
///
/// The trusted caller obtains the selector receipt inside the actual native
/// scope and separately verifies live image, profile, and record custody.
/// Neither this input nor the verified output is an admission capability.
#[derive(Clone, Copy)]
pub(super) struct ParentQualificationSelection<'scope> {
	pub(super) current: &'scope CurrentSelectorDigest,
	pub(super) attestor_id: [u8; 16],
	pub(super) attestor_key: &'scope VerifyingKey,
	pub(super) record_digest: [u8; 32],
	pub(super) evidence_manifest: [u8; 32],
	pub(super) profile: ParentQualificationProfile,
	pub(super) build: ParentBuildSelection,
	pub(super) device: u64,
	pub(super) selector: NativeObject,
	pub(super) window: [UnixTimestamp; 2],
}

/// Matched canonical evidence data, with no live time, build, or custody claim.
#[derive(Debug)]
pub(super) struct VerifiedParentQualification {
	record_digest: [u8; 32],
	window: [UnixTimestamp; 2],
}

impl VerifiedParentQualification {
	pub(super) const fn record_digest(&self) -> [u8; 32] {
		self.record_digest
	}

	pub(super) const fn window(&self) -> [UnixTimestamp; 2] {
		self.window
	}
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ParentQualificationError {
	Length,
	Header,
	Profile,
	Coverage,
	Role,
	Selection,
	Window,
	Body,
	Digest,
	Signature,
}

use ParentQualificationError as Error;

impl fmt::Display for Error {
	fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
		out.write_str(match self {
			Self::Length => "managed parent qualification extent refused",
			Self::Header => "managed parent qualification header refused",
			Self::Profile => "managed parent qualification profile differs",
			Self::Coverage => "managed parent qualification requires exact full coverage",
			Self::Role => "managed parent qualification attestor differs from the current role",
			Self::Selection => "managed parent qualification selected facts refused",
			Self::Window => "managed parent qualification window refused",
			Self::Body => "managed parent qualification bytes differ from the selection",
			Self::Digest => "managed parent qualification digest differs",
			Self::Signature => "managed parent qualification signature refused",
		})
	}
}

impl std::error::Error for Error {}

/// Verifies an exact purpose-signed record against independent selected facts.
///
/// Strict signature verification follows bounded shape and canonical content
/// checks. The caller keeps custody and checks actual time and effects separately.
pub(super) fn verify_parent_qualification(
	bytes: &[u8],
	selected: &ParentQualificationSelection<'_>,
) -> Result<VerifiedParentQualification, Error> {
	let exact: &[u8; PARENT_QUALIFICATION_BYTES] = bytes.try_into().map_err(|_| Error::Length)?;
	let (body, signature) = exact.split_at(BODY_BYTES);
	if !body.starts_with(&HEADER) {
		return Err(Error::Header);
	}
	if body[204..206] != (selected.profile as u16).to_le_bytes() {
		return Err(Error::Profile);
	}
	if body[206..208] != COMPLETE_COVERAGE.to_le_bytes() {
		return Err(Error::Coverage);
	}
	let expected = expected_body(selected)?;
	if body != expected.as_slice() {
		return Err(Error::Body);
	}
	let digest = blake3::derive_key(DIGEST_DOMAIN, exact);
	if selected.record_digest == [0; 32] || digest != selected.record_digest {
		return Err(Error::Digest);
	}

	let mut signed = [0; SIGNATURE_PURPOSE.len() + BODY_BYTES];
	signed[..SIGNATURE_PURPOSE.len()].copy_from_slice(SIGNATURE_PURPOSE);
	signed[SIGNATURE_PURPOSE.len()..].copy_from_slice(body);
	let signature = Signature::from_slice(signature).map_err(|_| Error::Length)?;
	selected
		.attestor_key
		.verify_strict(&signed, &signature)
		.map_err(|_| Error::Signature)?;
	Ok(VerifiedParentQualification {
		record_digest: digest,
		window: selected.window,
	})
}

fn expected_body(selected: &ParentQualificationSelection<'_>) -> Result<Vec<u8>, Error> {
	let binding = selected.current.parent_binding();
	let key = selected.attestor_key;
	if selected.attestor_id != binding.attestor_id
		|| key.to_bytes() != binding.attestor_key
		|| key.is_weak()
		|| key.to_edwards().compress().as_bytes() != key.as_bytes()
	{
		return Err(Error::Role);
	}
	let [start, end] = selected.window;
	let [approved_start, approved_end] = binding.approval_window;
	if start.seconds() < 0 || start < approved_start || start >= end || end > approved_end {
		return Err(Error::Window);
	}
	let mount_device = (binding.parent.major, binding.parent.minor);
	let build = selected.build;
	if selected.device == 0
		|| selected.device != rustix::fs::makedev(mount_device.0, mount_device.1)
		|| selected.selector == binding.parent
		|| selected.selector == binding.profile
		|| (selected.selector.major, selected.selector.minor) != mount_device
		|| (binding.profile.major, binding.profile.minor) != mount_device
		|| build.length.get() > IMAGE_BYTES_LIMIT
		|| [build.image, build.deployment, selected.evidence_manifest].contains(&[0; 32])
	{
		return Err(Error::Selection);
	}

	let mut expected = Vec::with_capacity(BODY_BYTES);
	expected.extend(HEADER);
	expected.extend(binding.attestor_id);
	expected.extend(binding.owner_profile);
	expected.extend(selected.current.as_bytes());
	expected.extend(binding.allocation);
	expected.extend(binding.enrollment);
	expected.extend(binding.policy_digest);
	expected.extend(binding.pair);
	expected.extend(binding.prepared.head.digest());
	expected.extend(binding.prepared.extent.to_le_bytes());
	expected.extend(binding.prepared.head.sequence().to_le_bytes());
	expected.extend((selected.profile as u16).to_le_bytes());
	expected.extend(COMPLETE_COVERAGE.to_le_bytes());
	expected.extend(build.length.get().to_le_bytes());
	expected.extend(build.image);
	expected.extend(build.deployment);
	expected.extend(binding.boot);
	object(&mut expected, binding.mount_namespace);
	object(&mut expected, binding.user_namespace);
	for mount in binding.mounts {
		expected.extend(mount.get().to_le_bytes());
	}
	expected.extend(selected.device.to_le_bytes());
	object(&mut expected, binding.parent);
	object(&mut expected, binding.profile);
	object(&mut expected, selected.selector);
	expected.extend(selected.evidence_manifest);
	for time in selected.window {
		expected.extend(time.seconds().to_le_bytes());
		expected.extend(time.nanoseconds().to_le_bytes());
	}
	debug_assert_eq!(expected.len(), BODY_BYTES);
	Ok(expected)
}

fn object(bytes: &mut Vec<u8>, object: NativeObject) {
	bytes.extend(object.major.to_le_bytes());
	bytes.extend(object.minor.to_le_bytes());
	bytes.extend(object.inode.get().to_le_bytes());
}

#[cfg(test)]
mod tests;
