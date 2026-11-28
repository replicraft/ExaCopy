use std::io::{self, Seek as _, SeekFrom};

use super::{File, Pin, Stamp, SyncProfileStoreError, check_unique_mount, read_bounded};
use crate::linux::source::reopen_regular_for_append;

use std::num::NonZeroU64;
use std::os::fd::AsFd;

impl Pin {
	pub(in crate::linux::sync_profile_store) fn retained_fd(&self) -> std::os::fd::BorrowedFd<'_> {
		self.file.as_fd()
	}

	pub(in crate::linux::sync_profile_store) fn from_created_claim(
		parent: &File,
		name: &[u8],
		writer: &File,
		stamp: Stamp,
		mount: u64,
		unique: NonZeroU64,
	) -> Result<Self, SyncProfileStoreError> {
		if Stamp::observe(writer, stamp.owner, mount)? != stamp {
			return Err(SyncProfileStoreError::Changed);
		}
		check_unique_mount(writer, unique)?;
		let (file, stat) = super::reopen_regular_without_atime(writer).map_err(io::Error::other)?;
		if Stamp::from_stat(&stat, stamp.owner)? != stamp {
			return Err(SyncProfileStoreError::Changed);
		}
		let pin = Self {
			name: name.to_vec(),
			file,
			stamp,
			mount,
		};
		pin.check_selected(parent, unique)?;
		Ok(pin)
	}

	pub(in crate::linux::sync_profile_store) fn read_execution_policy(
		&self,
		parent: &File,
		output: &mut [u8],
	) -> Result<(), SyncProfileStoreError> {
		use std::os::unix::fs::FileExt as _;
		if output.len() != self.stamp.extent {
			return Err(SyncProfileStoreError::InvalidExtent);
		}
		self.check(parent)?;
		read_bounded(output, |offset, bytes| self.file.read_at(bytes, offset))?;
		self.check(parent)
	}

	// The original RO holder remains pinned while the writable view advances.
	pub(in crate::linux::sync_profile_store) fn reread_grown_segment(
		&self,
		parent: &File,
		unique: NonZeroU64,
		accepted: Stamp,
		output: &mut [u8],
	) -> Result<(), SyncProfileStoreError> {
		use std::os::unix::fs::FileExt as _;

		if accepted.identity != self.stamp.identity
			|| accepted.owner != self.stamp.owner
			|| accepted.group != self.stamp.group
			|| accepted.extent != output.len()
		{
			return Err(SyncProfileStoreError::Changed);
		}
		let check = || {
			let held = observe_selected_file(
				&self.file,
				parent,
				&self.name,
				self.mount,
				unique,
				accepted.owner,
			)?;
			if held != accepted {
				return Err(SyncProfileStoreError::Changed);
			}
			Ok(())
		};
		check()?;
		read_bounded(output, |offset, bytes| self.file.read_at(bytes, offset))?;
		check()
	}

	pub(in crate::linux::sync_profile_store) fn derive_append(
		&self,
		parent: &File,
		unique: NonZeroU64,
	) -> Result<AppendPin, SyncProfileStoreError> {
		self.check_selected(parent, unique)?;
		let (mut file, stat) = reopen_regular_for_append(&self.file).map_err(io::Error::other)?;
		if Stamp::from_stat(&stat, self.stamp.owner)? != self.stamp {
			return Err(SyncProfileStoreError::Changed);
		}
		let end =
			u64::try_from(self.stamp.extent).map_err(|_| SyncProfileStoreError::InvalidExtent)?;
		if file.seek(SeekFrom::End(0))? != end {
			return Err(SyncProfileStoreError::Changed);
		}
		let pin = AppendPin {
			file,
			original: self.stamp,
			mount: self.mount,
			unique,
		};
		pin.observe(parent, &self.name, end)?;
		self.check_selected(parent, unique)?;
		Ok(pin)
	}
}

pub(in crate::linux::sync_profile_store) struct AppendPin {
	pub(in crate::linux::sync_profile_store) file: File,
	original: Stamp,
	mount: u64,
	unique: NonZeroU64,
}

impl AppendPin {
	pub(in crate::linux::sync_profile_store) fn observe(
		&self,
		parent: &File,
		name: &[u8],
		extent: u64,
	) -> Result<Stamp, SyncProfileStoreError> {
		let stamp = observe_selected_file(
			&self.file,
			parent,
			name,
			self.mount,
			self.unique,
			self.original.owner,
		)?;
		if stamp.identity != self.original.identity
			|| stamp.group != self.original.group
			|| u64::try_from(stamp.extent) != Ok(extent)
		{
			return Err(SyncProfileStoreError::Changed);
		}
		Ok(stamp)
	}
}

fn observe_selected_file(
	held: &File,
	parent: &File,
	name: &[u8],
	mount: u64,
	unique: NonZeroU64,
	owner: u32,
) -> Result<Stamp, SyncProfileStoreError> {
	let stamp = Stamp::observe(held, owner, mount)?;
	check_unique_mount(held, unique)?;
	let path = super::fs::openat2(
		parent,
		name,
		super::OFlags::PATH | super::OFlags::NOFOLLOW | super::OFlags::CLOEXEC,
		super::Mode::empty(),
		super::BELOW,
	)?;
	check_unique_mount(path.as_fd(), unique)?;
	if Stamp::observe(&path, owner, mount)? != stamp {
		return Err(SyncProfileStoreError::Changed);
	}
	stamp.require_name(parent, name)?;
	Ok(stamp)
}
