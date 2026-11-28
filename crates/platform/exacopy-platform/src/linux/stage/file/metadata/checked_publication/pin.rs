use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::num::{NonZeroU32, NonZeroU64};

use exacopy_endpoint::linux_apply::HeldCheckedPublication;
use rustix::fs::{self, Stat};

use super::{CheckedStageError, NativePublishedStage, check_same_metadata};
use crate::linux::handle::{FileIdentity, mount_id};
use crate::linux::stage::{PublicationNames, check_private_child};
use crate::linux::sync_preview::unique_mount_id;
use crate::linux::{DestinationRoot, StageError};

// All descriptors are duplicates of the original successful publication holders.
// The job duplicate shares the original locked open description. Only read-only
// metadata observations are available, and drop never explicitly unlocks it.
pub(in crate::linux) struct PublishedPin {
	destination: DestinationRoot,
	stage: File,
	job: File,
	file: File,
	job_name: Box<OsStr>,
	stage_directory_name: Box<OsStr>,
	old_name: Box<OsStr>,
	target: Box<OsStr>,
	job_identity: FileIdentity,
	stage_identity: FileIdentity,
	stage_stamp: Stat,
	group: NonZeroU32,
	settled: Stat,
	unique_mount: NonZeroU64,
}

impl NativePublishedStage<'_> {
	pub(in crate::linux) fn pin_managed_publication(
		&self,
		unique_mount: NonZeroU64,
		group: NonZeroU32,
	) -> Result<PublishedPin, CheckedStageError> {
		self.recheck_published()?;
		let directory = self.stage.location.directory;
		let job = directory.copy_job().ok_or(CheckedStageError::Binding)?;
		let names = self.stage.checked_names();
		let duplicate = |file: &File| {
			file.try_clone()
				.map_err(StageError::System)
				.map_err(CheckedStageError::custody)
		};
		let pin = PublishedPin {
			destination: names
				.destination
				.try_clone_held()
				.map_err(CheckedStageError::custody)?,
			stage: duplicate(names.stage)?,
			job: duplicate(job.directory())?,
			file: duplicate(&self.stage.file)?,
			job_name: job.raw_name().into(),
			stage_directory_name: directory.raw_name().into(),
			old_name: names.stage_name.into(),
			target: names.target_name.into(),
			job_identity: job.identity(),
			stage_identity: directory.identity(),
			stage_stamp: fs::fstat(names.stage)
				.map_err(StageError::from)
				.map_err(CheckedStageError::custody)?,
			group,
			settled: self.settled,
			unique_mount,
		};
		pin.recheck().map_err(CheckedStageError::custody)?;
		Ok(pin)
	}
}

impl PublishedPin {
	pub(in crate::linux) fn recheck(&self) -> Result<(), StageError> {
		self.check_parents()?;
		let names = PublicationNames {
			stage: &self.stage,
			stage_name: &self.old_name,
			destination: &self.destination,
			target_name: &self.target,
		};
		let named = names.observe_target(FileIdentity::from_stat(&self.settled))?;
		let held = fs::fstat(&self.file)?;
		check_same_metadata(&self.settled, &held)?;
		check_same_metadata(&self.settled, &named)?;
		super::super::check_no_visible_attributes(&self.file)?;
		self.check_parents()
	}

	pub(in crate::linux) fn target_identity(&self) -> FileIdentity {
		FileIdentity::from_stat(&self.settled)
	}

	pub(in crate::linux) const fn job_identity(&self) -> FileIdentity {
		self.job_identity
	}

	pub(in crate::linux) const fn stage_identity(&self) -> FileIdentity {
		self.stage_identity
	}

	fn check_parents(&self) -> Result<(), StageError> {
		self.destination.check_current()?;
		let mount = self.destination.mount;
		for file in [
			&self.destination.directory,
			&self.job,
			&self.stage,
			&self.file,
		] {
			if mount_id(file)? != mount
				|| unique_mount_id(file)
					.map_err(|cause| StageError::System(io::Error::other(cause)))?
					!= self.unique_mount
			{
				return Err(StageError::IdentityChanged);
			}
		}
		let job = fs::fstat(&self.job)?;
		let stage = fs::fstat(&self.stage)?;
		if job.st_gid != self.group.get()
			|| stage.st_gid != self.group.get()
			|| !same_directory_stamp(&self.stage_stamp, &stage)
		{
			return Err(StageError::IdentityChanged);
		}
		check_private_child(
			&self.destination.directory,
			&self.job,
			&self.job_name,
			self.job_identity,
			mount,
		)?;
		check_private_child(
			&self.job,
			&self.stage,
			&self.stage_directory_name,
			self.stage_identity,
			mount,
		)
	}
}

fn same_directory_stamp(original: &Stat, current: &Stat) -> bool {
	FileIdentity::from_stat(original) == FileIdentity::from_stat(current)
		&& original.st_mode == current.st_mode
		&& original.st_uid == current.st_uid
		&& original.st_gid == current.st_gid
		&& original.st_nlink == current.st_nlink
		&& original.st_size == current.st_size
		&& original.st_mtime == current.st_mtime
		&& original.st_mtime_nsec == current.st_mtime_nsec
		&& original.st_ctime == current.st_ctime
		&& original.st_ctime_nsec == current.st_ctime_nsec
}
