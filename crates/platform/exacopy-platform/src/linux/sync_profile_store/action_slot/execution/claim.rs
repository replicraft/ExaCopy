use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::FileExt as _;
use std::{error, fmt, io};

use exacopy_endpoint::MAX_INTERRUPTED_RETRIES;
use rustix::fs::{Mode, OFlags};
use rustix::{fs, io::Errno};

use super::{
	CLAIM_BYTES, ExpectedParentSubstrate, MARKER, MutableActionScope, ORIGIN_BYTES,
	ParentSubstrate, inventory, open_child, same_mount,
};
use crate::linux::sync_profile_store::pin::{Pin, Stamp};
use crate::linux::sync_profile_store::{BELOW, PRIVATE_FILE, SyncProfileStoreError as Native};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Bounded native mutation requested from the live parent admission.
pub enum ClaimEffect {
	/// Exclusive creation of the fixed marker.
	Create,
	/// A positioned write of the remaining claim bytes.
	Write {
		/// Current offset within the claim.
		offset: usize,
		/// Remaining byte count for this request.
		remaining: usize,
	},
	/// Synchronization of the original marker.
	FileBarrier,
	/// Synchronization of the original slot directory.
	SlotBarrier,
}

/// Trusted application admission for the original claim effects and final acknowledgment.
pub trait ClaimAdmission {
	/// Holds the live parent's admission for the requested mutation.
	type Guard<'a>
	where
		Self: 'a;
	/// Checks live admission for one bounded marker mutation.
	fn enter(&self, effect: ClaimEffect) -> io::Result<Self::Guard<'_>>;
	/// Reaffirms the original live parent admission after the literal readback.
	fn reaffirm_before_ack(&self) -> io::Result<()>;
}

#[derive(Debug)]
/// Disposition of an attempted fixed claim creation.
pub enum ClaimError {
	/// Creation was refused before submission.
	NotCreated(Native),
	/// The fixed marker name is occupied.
	Occupied,
	/// A submitted create has an unresolved result.
	OutcomeUncertain(Native),
	/// Creation succeeded but later work could not acknowledge the claim.
	CreatedUnconfirmed(Native),
}

impl fmt::Display for ClaimError {
	fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::NotCreated(cause) => write!(out, "claim creation refused: {cause}"),
			Self::Occupied => out.write_str("claim name is occupied"),
			Self::OutcomeUncertain(cause) => {
				write!(out, "claim creation outcome uncertain: {cause}")
			}
			Self::CreatedUnconfirmed(cause) => {
				write!(out, "claim created but unconfirmed: {cause}")
			}
		}
	}
}

impl error::Error for ClaimError {
	fn source(&self) -> Option<&(dyn error::Error + 'static)> {
		match self {
			Self::Occupied => None,
			Self::NotCreated(cause)
			| Self::OutcomeUncertain(cause)
			| Self::CreatedUnconfirmed(cause) => Some(cause),
		}
	}
}

/// The original scope holding a literal, acknowledged fixed claim and no marker writer.
pub struct SpentAction<'held> {
	pub(super) scope: MutableActionScope<'held>,
	marker: Pin,
	bytes: [u8; CLAIM_BYTES],
	stamp: SlotExtent,
	substrate: ExpectedParentSubstrate,
}

impl<'held> ParentSubstrate<'held> {
	/// Attempts one fixed claim on the original held slot using trusted live parent admission.
	///
	/// # Errors
	///
	/// Reports the native creation disposition or a later unconfirmed claim.
	pub fn spend(
		self,
		expected_origin: &[u8; ORIGIN_BYTES],
		expected: &[u8; CLAIM_BYTES],
		admission: &impl ClaimAdmission,
	) -> Result<SpentAction<'held>, ClaimError> {
		self.scope
			.spend_on_substrate(self.expected, expected_origin, expected, admission)
	}
}

impl<'held> MutableActionScope<'held> {
	fn spend_on_substrate(
		self,
		substrate: ExpectedParentSubstrate,
		expected_origin: &[u8; ORIGIN_BYTES],
		expected: &[u8; CLAIM_BYTES],
		admission: &impl ClaimAdmission,
	) -> Result<SpentAction<'held>, ClaimError> {
		let directory = &self.slot.directory;
		let mut original = [0; ORIGIN_BYTES];
		self.read_origin(&mut original)
			.map_err(ClaimError::NotCreated)?;
		if &original != expected_origin {
			return Err(ClaimError::NotCreated(Native::Changed));
		}
		let stamp = SlotExtent::observe(directory).map_err(ClaimError::NotCreated)?;
		let before = inventory(directory)
			.map_err(|cause| ClaimError::NotCreated(io::Error::other(cause).into()))?;
		if before.contains_key(MARKER) {
			return Err(ClaimError::Occupied);
		}
		self.check_slot_extent(stamp)
			.map_err(ClaimError::NotCreated)?;
		self.check_parent_substrate(substrate, None)
			.map_err(|cause| ClaimError::NotCreated(io::Error::other(cause).into()))?;
		let guard = admission
			.enter(ClaimEffect::Create)
			.map_err(|cause| ClaimError::NotCreated(cause.into()))?;
		let writer = fs::openat2(
			directory,
			MARKER,
			OFlags::RDWR
				| OFlags::CREATE
				| OFlags::EXCL
				| OFlags::NOFOLLOW
				| OFlags::CLOEXEC
				| OFlags::NONBLOCK,
			PRIVATE_FILE,
			BELOW,
		);
		drop(guard);
		let writer = writer.map(File::from).map_err(create_failure)?;
		let observe = |extent| self.observe_created(&writer, extent);
		let created = observe(0).map_err(ClaimError::CreatedUnconfirmed)?;
		let accepted = SlotExtent::observe(directory).map_err(ClaimError::CreatedUnconfirmed)?;
		let mut after = inventory(directory)
			.map_err(|cause| ClaimError::CreatedUnconfirmed(io::Error::other(cause).into()))?;
		if after.remove(MARKER) != Some(created.identity.inode())
			|| before != after
			|| accepted.links != stamp.links
		{
			return Err(ClaimError::CreatedUnconfirmed(Native::Changed));
		}
		let check = || self.check_after_create(accepted, substrate, writer.as_fd());
		let (marker, bytes) = (|| {
			check()?;
			let mut current = created;
			write_claim(expected, |offset, bytes| {
				check().map_err(io::Error::other)?;
				if observe(offset).map_err(io::Error::other)? != current {
					return Err(io::Error::other(Native::Changed));
				}
				let guard = admission
					.enter(ClaimEffect::Write {
						offset,
						remaining: bytes.len(),
					})
					.map_err(io::Error::other)?;
				let write = writer.write_at(bytes, offset as u64);
				drop(guard);
				let count = write?;
				if count > bytes.len() {
					return Err(io::Error::other("invalid marker write count"));
				}
				let observed = observe(offset + count).map_err(io::Error::other)?;
				if observed.identity != created.identity {
					return Err(io::Error::other(Native::Changed));
				}
				current = observed;
				Ok(count)
			})?;
			check()?;
			if observe(CLAIM_BYTES)? != current {
				return Err(Native::Changed);
			}
			let guard = admission.enter(ClaimEffect::FileBarrier)?;
			let file_sync = writer.sync_all();
			drop(guard);
			file_sync?;
			check()?;
			if observe(CLAIM_BYTES)? != current {
				return Err(Native::Changed);
			}
			let guard = admission.enter(ClaimEffect::SlotBarrier)?;
			let slot_sync = directory.sync_all();
			drop(guard);
			slot_sync?;
			check()?;
			let native = self.slot.selection;
			let marker = Pin::from_created_claim(
				directory,
				MARKER,
				&writer,
				current,
				native.ordinary_mount.get(),
				native.unique_mount,
			)?;
			let mut reread = [0; CLAIM_BYTES];
			marker.read_selected(directory, native.unique_mount, &mut reread)?;
			if reread != *expected {
				return Err(Native::Changed);
			}
			check()?;
			Ok((marker, reread))
		})()
		.map_err(ClaimError::CreatedUnconfirmed)?;
		drop(writer);
		marker
			.check_selected(directory, self.slot.selection.unique_mount)
			.map_err(ClaimError::CreatedUnconfirmed)?;
		self.check_after_create(accepted, substrate, marker.retained_fd())
			.map_err(ClaimError::CreatedUnconfirmed)?;
		admission
			.reaffirm_before_ack()
			.map_err(|cause| ClaimError::CreatedUnconfirmed(cause.into()))?;
		Ok(SpentAction {
			scope: self,
			marker,
			bytes,
			stamp: accepted,
			substrate,
		})
	}

	fn observe_created(&self, writer: &File, extent: usize) -> Result<Stamp, Native> {
		let native = self.slot.selection;
		let stamp = Stamp::observe(
			writer,
			self.slot.record.store.owner,
			native.ordinary_mount.get(),
		)?;
		if stamp.extent != extent || stamp.group() != rustix::process::getegid().as_raw() {
			return Err(Native::Changed);
		}
		same_mount(writer, native.ordinary_mount, native.unique_mount)?;
		let path = fs::openat2(
			&self.slot.directory,
			MARKER,
			OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
			Mode::empty(),
			BELOW,
		)?;
		same_mount(
			&File::from(path),
			native.ordinary_mount,
			native.unique_mount,
		)?;
		stamp.require_name(&self.slot.directory, MARKER)?;
		Ok(stamp)
	}

	fn check_slot_extent(&self, expected: SlotExtent) -> Result<(), Native> {
		let named = open_child(&self.slot.record.lease, self.slot.selection.name.as_bytes())?;
		if SlotExtent::observe(&self.slot.directory)? != expected
			|| SlotExtent::observe(&named)? != expected
		{
			return Err(Native::Changed);
		}
		Ok(())
	}

	fn check_after_create(
		&self,
		accepted: SlotExtent,
		substrate: ExpectedParentSubstrate,
		marker: BorrowedFd<'_>,
	) -> Result<(), Native> {
		self.check_prepared()?;
		self.check_parent_substrate(substrate, Some(marker))
			.map_err(io::Error::other)?;
		self.check_slot_extent(accepted)
	}
}

impl SpentAction<'_> {
	pub(super) fn check_on_original_slot(&self) -> Result<(), Native> {
		self.scope
			.check_parent_substrate(self.substrate, Some(self.marker.retained_fd()))
			.map_err(io::Error::other)?;
		self.scope.check_slot_extent(self.stamp)?;
		let mut checked = [0; CLAIM_BYTES];
		let native = self.scope.slot.selection;
		self.marker.read_selected(
			&self.scope.slot.directory,
			native.unique_mount,
			&mut checked,
		)?;
		if checked != self.bytes {
			return Err(Native::Changed);
		}
		self.scope.check_slot_extent(self.stamp)
	}

	/// Borrows the exact acknowledged claim record bytes.
	#[must_use]
	pub fn claim_bytes(&self) -> &[u8; CLAIM_BYTES] {
		&self.bytes
	}
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct SlotExtent {
	identity: crate::linux::FileIdentity,
	links: u64,
	size: i64,
	modified: crate::linux::SourceTimestamp,
	changed: crate::linux::SourceTimestamp,
}

impl SlotExtent {
	fn observe(directory: &File) -> Result<Self, Native> {
		let stat = fs::fstat(directory)?;
		#[cfg_attr(
			all(target_arch = "x86_64", target_pointer_width = "64"),
			expect(
				clippy::useless_conversion,
				reason = "Linux stat link count varies by ABI"
			)
		)]
		let links = u64::from(stat.st_nlink);
		Ok(Self {
			identity: crate::linux::FileIdentity::from_stat(&stat),
			links,
			size: stat.st_size,
			modified: crate::linux::SourceTimestamp::capture(stat.st_mtime, stat.st_mtime_nsec)
				.map_err(io::Error::other)?,
			changed: crate::linux::SourceTimestamp::capture(stat.st_ctime, stat.st_ctime_nsec)
				.map_err(io::Error::other)?,
		})
	}
}

fn create_failure(cause: Errno) -> ClaimError {
	match cause {
		Errno::EXIST => ClaimError::Occupied,
		// A submitted create may fail during a check after the filesystem
		// created the entry, including access or permission-related errors.
		_ => ClaimError::OutcomeUncertain(cause.into()),
	}
}

fn write_claim(
	expected: &[u8; CLAIM_BYTES],
	mut write: impl FnMut(usize, &[u8]) -> io::Result<usize>,
) -> io::Result<()> {
	let mut offset = 0;
	let mut retries = MAX_INTERRUPTED_RETRIES;
	while offset < expected.len() {
		let remaining = &expected[offset..];
		match write(offset, remaining) {
			Err(cause) if cause.kind() == io::ErrorKind::Interrupted && retries > 0 => retries -= 1,
			Err(cause) => return Err(cause),
			Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
			Ok(written) if written <= remaining.len() => offset += written,
			Ok(_) => return Err(io::Error::other("invalid marker progress")),
		}
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn claim_budget_counts_interruptions_across_progress() {
		let bytes = [0x7d; CLAIM_BYTES];
		for late in [8, 9] {
			let mut calls = 0;
			let result = write_claim(&bytes, |offset, remaining| {
				calls += 1;
				match calls {
					1..=8 => {
						assert_eq!(offset, 0);
						Err(io::ErrorKind::Interrupted.into())
					}
					9 => {
						assert_eq!(offset, 0);
						Ok(2)
					}
					n if n <= 9 + late => {
						assert_eq!(offset, 2);
						Err(io::ErrorKind::Interrupted.into())
					}
					_ => {
						assert_eq!(offset, 2);
						Ok(remaining.len())
					}
				}
			});
			if late == 8 {
				assert_eq!(calls, 18);
				result.unwrap();
			} else {
				assert_eq!(calls, 18);
				assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
			}
		}
	}

	#[test]
	fn claim_create_errors_do_not_convert_uncertainty_into_absence() {
		assert!(matches!(create_failure(Errno::EXIST), ClaimError::Occupied));
		assert!(matches!(
			create_failure(Errno::ACCESS),
			ClaimError::OutcomeUncertain(_)
		));
		assert!(matches!(
			create_failure(Errno::INTR),
			ClaimError::OutcomeUncertain(_)
		));
		assert!(matches!(
			create_failure(Errno::IO),
			ClaimError::OutcomeUncertain(_)
		));
	}
}
