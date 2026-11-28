use std::num::{NonZeroU32, NonZeroU64};

use exacopy_endpoint::UnixComponent;
use exacopy_endpoint::linux_apply::NativeRenameFacts;
use exacopy_endpoint::linux_job::JobFileIdentity;

use super::{
	DirectoryStamp, FileIdentity, Inventory, ManagedChildCustody, Phase, PublishedPin, as_stage,
	inventory,
};
use crate::linux::sync_preview::{SyncPreviewEntry, names};
use crate::linux::{DestinationRoot, ManagedSyncError, StageError, SyncPreviewError};

// This data can be created only during final readiness. It freezes native facts
// for comparison with the returned publication holder, never grants authority.
#[derive(Clone, Copy)]
pub(in crate::linux) struct RenamePreparation {
	stamp: DirectoryStamp,
	job: FileIdentity,
	stage: JobFileIdentity,
	stage_directory: JobFileIdentity,
}

impl ManagedChildCustody<'_, '_> {
	pub(in crate::linux) fn unique_mount(&self) -> NonZeroU64 {
		self.pair.custody.scope.unique_mount
	}

	pub(in crate::linux) fn group(&self) -> NonZeroU32 {
		self.pair.custody.scope.gid
	}

	pub(in crate::linux) fn check_before_rename(
		&self,
		root: &DestinationRoot,
		facts: NativeRenameFacts<'_>,
	) -> Result<RenamePreparation, StageError> {
		let Phase::JobKnown { stamp, job } = self.phase.get() else {
			return Err(StageError::IdentityChanged);
		};
		if facts.destination != root.identity().into() || facts.target != self.target() {
			return Err(StageError::IdentityChanged);
		}
		self.check_scope(root, Some(stamp)).map_err(as_stage)?;
		Ok(RenamePreparation {
			stamp,
			job,
			stage: facts.stage,
			stage_directory: facts.stage_directory,
		})
	}

	pub(in crate::linux) fn rename_submitted(&self, prepared: RenamePreparation) {
		self.phase.set(Phase::RenameStarted(prepared));
	}

	pub(in crate::linux) fn confirm_publication(
		&self,
		root: &DestinationRoot,
		pin: PublishedPin,
	) -> Result<(), StageError> {
		let Phase::RenameStarted(prepared) = self.phase.get() else {
			return Err(StageError::IdentityChanged);
		};
		if pin.job_identity() != prepared.job
			|| JobFileIdentity::from(pin.target_identity()) != prepared.stage
			|| JobFileIdentity::from(pin.stage_identity()) != prepared.stage_directory
		{
			return Err(StageError::IdentityChanged);
		}
		let stamp = self.observe_publication(root, None, &pin)?;
		if stamp.links != prepared.stamp.links {
			return Err(StageError::IdentityChanged);
		}
		*self.published.borrow_mut() = Some(pin);
		self.phase.set(Phase::Published(stamp));
		Ok(())
	}

	pub(in crate::linux) fn check_published(
		&self,
		root: &DestinationRoot,
	) -> Result<(), StageError> {
		let result = self.observe_current_publication(root);
		self.retire_on_failure(result)
	}

	pub(super) fn observe_current_publication(
		&self,
		root: &DestinationRoot,
	) -> Result<(), StageError> {
		let Phase::Published(stamp) = self.phase.get() else {
			return Err(StageError::IdentityChanged);
		};
		let pin = self.published.borrow();
		let pin = pin.as_ref().ok_or(StageError::IdentityChanged)?;
		self.observe_publication(root, Some(stamp), pin).map(|_| ())
	}

	fn observe_publication(
		&self,
		root: &DestinationRoot,
		expected: Option<DirectoryStamp>,
		pin: &PublishedPin,
	) -> Result<DirectoryStamp, StageError> {
		let first = self.observe_directories(root, expected).map_err(as_stage)?;
		pin.recheck()?;
		self.check_original_survivor().map_err(as_stage)?;
		let after = inventory(&root.directory).map_err(as_stage)?;
		if !exact_publication_delta(
			&self.before,
			after,
			self.job_name,
			pin.job_identity().inode(),
			self.target(),
			pin.target_identity().inode(),
		) {
			return Err(StageError::IdentityChanged);
		}
		pin.recheck()?;
		self.observe_directories(root, Some(first))
			.map_err(as_stage)?;
		Ok(first)
	}

	fn check_original_survivor(&self) -> Result<(), ManagedSyncError> {
		let SyncPreviewEntry::Present(view) = self.pair.entries()[self.source] else {
			return Err(SyncPreviewError::Changed.into());
		};
		let current = view
			.recheck_named_observation()
			.map_err(SyncPreviewError::from)?;
		let directory = self.pair.custody.roots.roots[self.source].directory();
		names::confirm(directory, self.target(), Some(view.identity()))?;
		self.original_source
			.recheck(current)
			.map_err(SyncPreviewError::from)?;
		Ok(())
	}
}

fn exact_publication_delta(
	before: &Inventory,
	mut after: Inventory,
	job: UnixComponent<'_>,
	job_inode: u64,
	target: UnixComponent<'_>,
	target_inode: u64,
) -> bool {
	after.remove(job.as_bytes()) == Some(job_inode)
		&& after.remove(target.as_bytes()) == Some(target_inode)
		&& &after == before
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn managed_publication_accepts_only_known_job_and_original_published_inode_delta() {
		let job = UnixComponent::new(b"job").unwrap();
		let target = UnixComponent::new(b"\xff").unwrap();
		let before = Inventory::from([(b"unaffected".to_vec(), 10)]);
		let accepted = |job_inode, target_inode, unaffected| {
			Inventory::from([
				(b"job".to_vec(), job_inode),
				(b"\xff".to_vec(), target_inode),
				(b"unaffected".to_vec(), unaffected),
			])
		};
		assert!(exact_publication_delta(
			&before,
			accepted(11, 12, 10),
			job,
			11,
			target,
			12
		));
		assert!(!exact_publication_delta(
			&before,
			accepted(31, 12, 10),
			job,
			11,
			target,
			12
		));
		assert!(!exact_publication_delta(
			&before,
			accepted(11, 32, 10),
			job,
			11,
			target,
			12
		));
		assert!(!exact_publication_delta(
			&before,
			accepted(11, 12, 30),
			job,
			11,
			target,
			12
		));
	}
}
