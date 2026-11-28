//! Bounded, historical records for one selected managed create-new action.
//!
//! The records describe observations. They confer no live admission, mutation
//! capability, custody, crash durability, or proof of causality between ledgers.

use core::fmt;

use exacopy_endpoint::{MAX_UNIX_COMPONENT_BYTES, UnixComponent};
use exacopy_model::{RegularFileEvidence, SyncSide};

use crate::frame::{ChainHead, FRAME_OVERHEAD_BYTES, FrameReadError};
use crate::managed_action_prepared::{
	MANAGED_ACTION_PREPARED_FRAME_BYTES, ManagedActionPreparedError,
};
use crate::managed_activation_claim::{ManagedActivationClaimDigest, ManagedActivationClaimError};
use crate::{LinuxFileIdentity, OwnerDigest};

mod replay;
pub(crate) use replay::check_claim;

pub use replay::{
	ManagedActionBoundary, ManagedActionHistory, ManagedActionReplayError, ManagedActionSelection,
	match_managed_action_history,
};

const VERSION_MAJOR: u8 = 1;
const VERSION_MINOR: u8 = 0;
const REQUIRED_FEATURES: u16 = 0;
const HEADER_BYTES: usize = 4;
const COMMITTED: u8 = 1;
const INTENT_FIXED_BYTES: usize = 127;
const INTENT_MAX_BYTES: usize = INTENT_FIXED_BYTES + MAX_UNIX_COMPONENT_BYTES;
const OBSERVED_BYTES: usize = 151;

/// Maximum measured survivor stream size for this payload version.
pub const MAX_MANAGED_ACTION_SOURCE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum canonical ordinary v2 public-apply receipt extent for this payload version.
pub const MAX_MANAGED_ACTION_RECEIPT_BYTES: u16 = 694;
/// Maximum size of an accepted origin, intent and observed record sequence.
pub const MAX_MANAGED_ACTION_HISTORY_BYTES: usize = MANAGED_ACTION_PREPARED_FRAME_BYTES
	+ 2 * FRAME_OVERHEAD_BYTES
	+ INTENT_MAX_BYTES
	+ OBSERVED_BYTES;

/// Independent expected survivor and raw name for one exact intent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagedActionSource<'name> {
	/// The present side. The other side must be absent for independent live admission.
	pub side: SyncSide,
	/// The original held Linux survivor identity.
	pub identity: LinuxFileIdentity,
	/// Measured unnamed-stream length and the selected content and metadata digests.
	pub measured: RegularFileEvidence,
	/// Exact selected raw subject on both sides.
	pub name: UnixComponent<'name>,
}

impl ManagedActionSource<'_> {
	fn validate(self) -> Result<(), ManagedActionRecordError> {
		if self.identity.inode() == 0
			|| self.measured.byte_len > MAX_MANAGED_ACTION_SOURCE_BYTES
			|| self.measured.byte_len == 0
				&& self.measured.content_digest != *blake3::hash(b"").as_bytes()
		{
			return Err(ManagedActionRecordError::Field);
		}
		Ok(())
	}
}

/// Recorded facts about the ordinary checked child publication.
///
/// A record describing these facts does not verify the original child, exact
/// receipt bytes, physical EOF, or the causal association with the parent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagedActionObserved {
	/// Commitment to the complete canonical, independently verified signed owner.
	pub owner: OwnerDigest,
	/// Commitment to the canonical v2 wrapper in its existing receipt domain.
	pub receipt_digest: [u8; 32],
	/// Exact measured extent of that wrapper.
	pub receipt_bytes: u16,
	/// The child kind-7 frame head.
	pub intent: ChainHead,
	/// The child kind-18 frame head.
	pub terminal: ChainHead,
}

impl ManagedActionObserved {
	fn validate(self) -> Result<(), ManagedActionRecordError> {
		if self.owner.as_bytes() == &[0; 32]
			|| self.receipt_digest == [0; 32]
			|| !(1..=MAX_MANAGED_ACTION_RECEIPT_BYTES).contains(&self.receipt_bytes)
			|| self.intent == ChainHead::start()
			|| self.terminal == ChainHead::start()
			|| self.intent.sequence().checked_add(3) != Some(self.terminal.sequence())
		{
			return Err(ManagedActionRecordError::Field);
		}
		Ok(())
	}
}

/// Reason an exact managed action record or its selected history was refused.
#[derive(Debug)]
#[non_exhaustive]
pub enum ManagedActionRecordError {
	/// The original prepared record did not match the selected origin and boundary.
	Origin(ManagedActionPreparedError),
	/// The successor common journal envelope was torn or corrupt.
	Frame(FrameReadError),
	/// A known record kind occurred outside the required order.
	Kind,
	/// An envelope sequence was not the exact next managed sequence.
	Sequence,
	/// The payload length did not match its canonical extent.
	Length,
	/// The payload major or minor version was unsupported.
	UnsupportedVersion,
	/// The payload declared unsupported required features.
	UnsupportedFeatures,
	/// A record field was structurally invalid.
	Field,
	/// An intent had no independently selected claim and source.
	MissingSelection,
	/// The independent claim fields did not describe the selected origin.
	ClaimOrigin,
	/// The actual supplied claim bytes failed exact selected matching.
	Claim(ManagedActivationClaimError),
	/// The record differed from the independent selection.
	SelectionMismatch,
	/// Bytes follow the complete accepted three-frame sequence.
	Trailing,
}

impl fmt::Display for ManagedActionRecordError {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		formatter.write_str(match self {
			Self::Origin(error) => return write!(formatter, "managed origin refused: {error}"),
			Self::Frame(error) => return write!(formatter, "managed frame refused: {error}"),
			Self::Claim(error) => return write!(formatter, "managed claim refused: {error}"),
			Self::Kind => "unexpected managed action record kind",
			Self::Sequence => "unexpected managed action record sequence",
			Self::Length => "wrong managed action payload length",
			Self::UnsupportedVersion => "unsupported managed action payload version",
			Self::UnsupportedFeatures => "unsupported managed action payload features",
			Self::Field => "invalid managed action payload field",
			Self::MissingSelection => "no independent managed action claim and source selection",
			Self::ClaimOrigin => "managed action claim does not describe the selected origin",
			Self::SelectionMismatch => "managed action payload differs from selection",
			Self::Trailing => "bytes follow the complete managed action sequence",
		})
	}
}

impl core::error::Error for ManagedActionRecordError {
	fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
		match self {
			Self::Origin(error) => Some(error),
			Self::Frame(error) => Some(error),
			Self::Claim(error) => Some(error),
			_ => None,
		}
	}
}

/// Encodes kind 27 from selected observations and a matched claim commitment.
///
/// # Errors
/// Refuses invalid source fields. This function has no knowledge of a current
/// grant, the actual claim's native custody, or whether it reached a barrier.
pub fn encode_managed_action_intent(
	claim: ManagedActivationClaimDigest,
	source: ManagedActionSource<'_>,
) -> Result<Vec<u8>, ManagedActionRecordError> {
	source.validate()?;
	if claim.as_bytes() == &[0; 32] {
		return Err(ManagedActionRecordError::Field);
	}
	let name = source.name.as_bytes();
	let mut payload = Vec::with_capacity(INTENT_FIXED_BYTES + name.len());
	payload.extend_from_slice(&header());
	payload.extend_from_slice(claim.as_bytes());
	payload.push(match source.side {
		SyncSide::Left => 0,
		SyncSide::Right => 1,
	});
	payload.extend_from_slice(&source.identity.device().to_le_bytes());
	payload.extend_from_slice(&source.identity.inode().to_le_bytes());
	payload.extend_from_slice(&source.measured.byte_len.to_le_bytes());
	payload.extend_from_slice(&source.measured.content_digest);
	payload.extend_from_slice(&source.measured.required_metadata_digest);
	let width = u16::try_from(name.len()).expect("validated component fits two bytes");
	payload.extend_from_slice(&width.to_le_bytes());
	payload.extend_from_slice(name);
	Ok(payload)
}

/// Encodes kind 28 from the supplied ordinary child facts.
///
/// # Errors
/// Refuses an invalid receipt extent, digest or child sequence relation.
pub fn encode_managed_action_observed(
	record: ManagedActionObserved,
) -> Result<[u8; OBSERVED_BYTES], ManagedActionRecordError> {
	record.validate()?;
	let mut payload = [0; OBSERVED_BYTES];
	payload[..4].copy_from_slice(&header());
	payload[4] = COMMITTED;
	payload[5..37].copy_from_slice(record.owner.as_bytes());
	payload[37..69].copy_from_slice(&record.receipt_digest);
	payload[69..71].copy_from_slice(&record.receipt_bytes.to_le_bytes());
	payload[71..79].copy_from_slice(&record.intent.sequence().to_le_bytes());
	payload[79..111].copy_from_slice(&record.intent.digest());
	payload[111..119].copy_from_slice(&record.terminal.sequence().to_le_bytes());
	payload[119..151].copy_from_slice(&record.terminal.digest());
	Ok(payload)
}

fn decode_intent(
	payload: &[u8],
) -> Result<([u8; 32], ManagedActionSource<'_>), ManagedActionRecordError> {
	use ManagedActionRecordError as Error;

	if !(INTENT_FIXED_BYTES + 1..=INTENT_MAX_BYTES).contains(&payload.len()) {
		return Err(Error::Length);
	}
	check_header(payload)?;
	let width = usize::from(u16::from_le_bytes(field(payload, 125)));
	let name_bytes = &payload[INTENT_FIXED_BYTES..];
	if name_bytes.len() != width {
		return Err(Error::Length);
	}
	let claim = field(payload, 4);
	let source = ManagedActionSource {
		side: match payload[36] {
			0 => SyncSide::Left,
			1 => SyncSide::Right,
			_ => return Err(Error::Field),
		},
		identity: LinuxFileIdentity::new(
			u64::from_le_bytes(field(payload, 37)),
			u64::from_le_bytes(field(payload, 45)),
		),
		measured: RegularFileEvidence {
			byte_len: u64::from_le_bytes(field(payload, 53)),
			content_digest: field(payload, 61),
			required_metadata_digest: field(payload, 93),
		},
		name: UnixComponent::new(name_bytes).map_err(|_| Error::Field)?,
	};
	if claim == [0; 32] {
		return Err(Error::Field);
	}
	source.validate()?;
	Ok((claim, source))
}

fn decode_observed(payload: &[u8]) -> Result<ManagedActionObserved, ManagedActionRecordError> {
	use ManagedActionRecordError as Error;

	if payload.len() != OBSERVED_BYTES {
		return Err(Error::Length);
	}
	check_header(payload)?;
	if payload[4] != COMMITTED {
		return Err(Error::Field);
	}
	let record = ManagedActionObserved {
		owner: OwnerDigest::from_bytes(field(payload, 5)),
		receipt_digest: field(payload, 37),
		receipt_bytes: u16::from_le_bytes(field(payload, 69)),
		intent: ChainHead::after(u64::from_le_bytes(field(payload, 71)), field(payload, 79))
			.ok_or(Error::Field)?,
		terminal: ChainHead::after(u64::from_le_bytes(field(payload, 111)), field(payload, 119))
			.ok_or(Error::Field)?,
	};
	record.validate()?;
	Ok(record)
}

const fn header() -> [u8; HEADER_BYTES] {
	let [lo, hi] = REQUIRED_FEATURES.to_le_bytes();
	[VERSION_MAJOR, VERSION_MINOR, lo, hi]
}

fn check_header(payload: &[u8]) -> Result<(), ManagedActionRecordError> {
	if payload[..2] != [VERSION_MAJOR, VERSION_MINOR] {
		return Err(ManagedActionRecordError::UnsupportedVersion);
	}
	if u16::from_le_bytes(field(payload, 2)) != REQUIRED_FEATURES {
		return Err(ManagedActionRecordError::UnsupportedFeatures);
	}
	Ok(())
}

fn field<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
	bytes[at..at + N]
		.try_into()
		.expect("bounded managed action record fields")
}
