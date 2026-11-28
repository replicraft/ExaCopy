use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::AsFd;

use exacopy_endpoint::UnixComponent;
use exacopy_endpoint::linux_staging::StagingSource as _;
use exacopy_model::SyncSide;
use rustix::fs::{self, Mode, OFlags, RawDir};

use super::super::{
	CHILD_RESOLUTION, DirectoryStamp, FileIdentity, ManagedSyncError, ManagedSyncPreviewPair,
	SourceObservation, SyncPreviewEntry, SyncPreviewError, check_lock_parent, unique_mount_id,
};
use super::ManagedSyncPreparationLease;
use crate::linux::job::managed_apply::ManagedDestination;
use crate::linux::named_read::ManagedCopySourceRoot;
use crate::linux::stage::{PublishedPin, check_private_child, component};
use crate::linux::sync_profile_store::NativeIntentReadback;
use crate::linux::{DestinationRoot, StageError, TargetStatus};

mod publication;
pub(in crate::linux) use publication::RenamePreparation;

const MAX_ENTRIES: usize = 4096;
const DIRECTORY_SCRATCH_BYTES: usize = 4096;

pub(in crate::linux) type Inventory = BTreeMap<Vec<u8>, u64>;

#[derive(Clone, Copy)]
enum Phase {
	Prepared,
	CheckingCreate,
	JobStarted,
	JobKnown {
		stamp: DirectoryStamp,
		job: FileIdentity,
	},
	RenameStarted(RenamePreparation),
	Published(DirectoryStamp),
	Retired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ScopeReadback {
	BeforeCreate,
	JobKnown,
	Published,
}

impl Phase {
	fn readback(self) -> Result<ScopeReadback, StageError> {
		match self {
			Self::Prepared | Self::CheckingCreate => Ok(ScopeReadback::BeforeCreate),
			Self::JobKnown { .. } => Ok(ScopeReadback::JobKnown),
			Self::Published(_) => Ok(ScopeReadback::Published),
			Self::JobStarted | Self::RenameStarted(_) | Self::Retired => {
				Err(StageError::IdentityChanged)
			}
		}
	}
}

// The phase and accepted destination stamp are on the same invocation that
// borrows the original EX lease through the selected pair.
pub(in crate::linux) struct ManagedChildCustody<'call, 'selection> {
	pair: &'call ManagedSyncPreviewPair<'call, 'selection>,
	source: usize,
	destination: usize,
	original_source: SourceObservation,
	before: Inventory,
	job_name: UnixComponent<'selection>,
	phase: Cell<Phase>,
	child_admitted: Cell<bool>,
	known_job: Cell<Option<FileIdentity>>,
	job_pin: RefCell<Option<File>>,
	published: RefCell<Option<PublishedPin>>,
}

impl<'selection> ManagedSyncPreparationLease<'_, 'selection> {
	pub(in crate::linux) fn prepare_child<'call>(
		&'call self,
		pair: &'call ManagedSyncPreviewPair<'call, 'selection>,
		source: SyncSide,
		job_name: UnixComponent<'selection>,
	) -> Result<
		(
			ManagedCopySourceRoot<'call, 'call>,
			ManagedDestination<'call, 'selection>,
		),
		StageError,
	> {
		if !std::ptr::eq(&self.custody, pair.custody) || job_name == self.custody.scope.subject {
			return Err(StageError::IdentityChanged);
		}
		let (source, destination) = match source {
			SyncSide::Left => (0, 1),
			SyncSide::Right => (1, 0),
		};
		let entries = pair.entries();
		let (SyncPreviewEntry::Present(view), SyncPreviewEntry::Absent) =
			(entries[source], entries[destination])
		else {
			return Err(StageError::IdentityChanged);
		};
		pair.recheck_history_subjects().map_err(as_stage)?;
		let original = &self.custody.roots.roots[destination];
		let directory = original
			.directory()
			.try_clone()
			.map_err(StageError::System)?;
		let root = DestinationRoot::from_directory(directory)?;
		let scope = self.custody.scope;
		if root.identity() != original.identity()
			|| root.mount != scope.ordinary_mount.get()
			|| unique_mount_id(&root.directory)
				.map_err(ManagedSyncError::from)
				.map_err(as_stage)?
				!= scope.unique_mount
		{
			return Err(StageError::IdentityChanged);
		}
		let before = inventory(&root.directory).map_err(as_stage)?;
		if before.len() > MAX_ENTRIES - 4 || self.custody.directories[destination + 1].links < 2 {
			return Err(StageError::InvalidLength);
		}
		let child = ManagedChildCustody {
			pair,
			source,
			destination,
			original_source: view.metadata(),
			before,
			job_name,
			phase: Cell::new(Phase::Prepared),
			child_admitted: Cell::new(false),
			known_job: Cell::new(None),
			job_pin: RefCell::new(None),
			published: RefCell::new(None),
		};
		child.check_before(&root).map_err(as_stage)?;
		Ok((
			ManagedCopySourceRoot::new(view),
			ManagedDestination::new(root, child),
		))
	}
}

impl ManagedChildCustody<'_, '_> {
	pub(in crate::linux) fn target(&self) -> UnixComponent<'_> {
		self.pair.custody.scope.subject
	}

	pub(in crate::linux) fn bind_confirmed_child_intent(
		&self,
		_readback: NativeIntentReadback,
	) -> Result<(), StageError> {
		if !matches!(self.phase.get(), Phase::Prepared) || self.child_admitted.get() {
			return Err(StageError::IdentityChanged);
		}
		self.child_admitted.set(true);
		Ok(())
	}

	pub(in crate::linux) fn clear_child_reservation(&self) {
		self.child_admitted.set(false);
	}

	pub(in crate::linux) fn begin(&self, name: UnixComponent<'_>) -> io::Result<()> {
		if name != self.job_name
			|| !matches!(self.phase.get(), Phase::Prepared)
			|| !self.child_admitted.replace(false)
		{
			return Err(io::Error::new(
				io::ErrorKind::PermissionDenied,
				"managed child creation refused",
			));
		}
		self.phase.set(Phase::CheckingCreate);
		Ok(())
	}

	pub(in crate::linux) fn check_before(
		&self,
		root: &DestinationRoot,
	) -> Result<(), ManagedSyncError> {
		let stamp = self.pair.custody.directories[self.destination + 1];
		self.check_scope(root, Some(stamp))?;
		let names = inventory(&root.directory)?;
		if names != self.before
			|| names.contains_key(self.job_name.as_bytes())
			|| root
				.target_status(self.job_name)
				.map_err(io::Error::other)?
				!= TargetStatus::Absent
		{
			return Err(SyncPreviewError::Changed.into());
		}
		self.check_scope(root, Some(stamp))?;
		Ok(())
	}

	pub(in crate::linux) fn submitted(&self) {
		self.phase.set(Phase::JobStarted);
	}

	pub(in crate::linux) fn known_job(&self) -> Option<FileIdentity> {
		self.known_job.get()
	}

	pub(in crate::linux) fn retire(&self) {
		self.phase.set(Phase::Retired);
		self.child_admitted.set(false);
		self.published.borrow_mut().take();
		self.job_pin.borrow_mut().take();
	}

	pub(in crate::linux) fn confirm(
		&self,
		root: &DestinationRoot,
		job: &File,
		identity: FileIdentity,
		check_job: impl Fn() -> Result<(), StageError>,
	) -> Result<(), StageError> {
		if !matches!(self.phase.get(), Phase::JobStarted) {
			return Err(StageError::IdentityChanged);
		}
		self.known_job.set(Some(identity));
		check_job()?;
		let stamp = self.check_scope(root, None).map_err(as_stage)?;
		let scope = self.pair.custody.scope;
		let job_stamp = DirectoryStamp::capture(job, scope).map_err(as_stage)?;
		if self.pair.custody.directories[self.destination + 1]
			.links
			.checked_add(1)
			!= Some(stamp.links)
			|| job_stamp.links != 2
			|| job_stamp.identity != identity
			|| identity.device() != root.identity().device()
			|| unique_mount_id(job)
				.map_err(ManagedSyncError::from)
				.map_err(as_stage)?
				!= scope.unique_mount
			|| !inventory(job).map_err(as_stage)?.is_empty()
		{
			return Err(StageError::IdentityChanged);
		}
		let after = inventory(&root.directory).map_err(as_stage)?;
		if !exact_new_child(&self.before, after, self.job_name, identity.inode()) {
			return Err(StageError::IdentityChanged);
		}
		check_job()?;
		if DirectoryStamp::capture(job, scope).map_err(as_stage)? != job_stamp {
			return Err(StageError::IdentityChanged);
		}
		self.check_scope(root, Some(stamp)).map_err(as_stage)?;
		*self.job_pin.borrow_mut() = Some(job.try_clone().map_err(StageError::System)?);
		self.phase.set(Phase::JobKnown {
			stamp,
			job: identity,
		});
		Ok(())
	}

	pub(in crate::linux) fn check_known(&self, root: &DestinationRoot) -> Result<(), StageError> {
		let Phase::JobKnown {
			stamp,
			job: identity,
		} = self.phase.get()
		else {
			return Err(StageError::IdentityChanged);
		};
		self.check_scope(root, Some(stamp)).map_err(as_stage)?;
		let pin = self.job_pin.borrow();
		let job = pin.as_ref().ok_or(StageError::IdentityChanged)?;
		let scope = self.pair.custody.scope;
		if DirectoryStamp::capture(job, scope)
			.map_err(as_stage)?
			.identity
			!= identity
			|| unique_mount_id(job)
				.map_err(ManagedSyncError::from)
				.map_err(as_stage)?
				!= scope.unique_mount
		{
			return Err(StageError::IdentityChanged);
		}
		// Child-owned stage, journal and receipt entries may change J's
		// mutable stamps. Check only its original locked inode and name.
		check_private_child(
			&root.directory,
			job,
			component(self.job_name),
			identity,
			root.mount,
		)?;
		self.check_scope(root, Some(stamp)).map_err(as_stage)?;
		Ok(())
	}

	// This observes custody only. The caller separately verifies the exact
	// effect role against the invocation's one-shot guard.
	pub(in crate::linux) fn recheck_execution(
		&self,
		root: &DestinationRoot,
	) -> Result<(), StageError> {
		let result = self.observe_execution(root);
		self.retire_on_failure(result)
	}

	fn observe_execution(&self, root: &DestinationRoot) -> Result<(), StageError> {
		match self.phase.get().readback()? {
			ScopeReadback::BeforeCreate => self.check_before(root).map_err(as_stage),
			ScopeReadback::JobKnown => self.check_known(root),
			ScopeReadback::Published => self.observe_current_publication(root),
		}
	}

	fn retire_on_failure(&self, result: Result<(), StageError>) -> Result<(), StageError> {
		if result.is_err() {
			self.retire();
		}
		result
	}

	fn observe_directories(
		&self,
		root: &DestinationRoot,
		expected: Option<DirectoryStamp>,
	) -> Result<DirectoryStamp, ManagedSyncError> {
		let custody = self.pair.custody;
		let before = custody.directories;
		check_lock_parent(&custody.locked_parent, before[0], custody.scope)?;
		let current = custody.roots.observe_managed_scope(custody.scope)?;
		if current.ownership != custody.ownership
			|| current.directories[0] != before[0]
			|| current.directories[self.source + 1] != before[self.source + 1]
		{
			return Err(ManagedSyncError::ScopeMismatch);
		}
		let at = self.destination + 1;
		let destination = current.directories[at];
		if destination.identity != before[at].identity
			|| expected.is_some_and(|stamp| stamp != destination)
			|| DirectoryStamp::capture(&root.directory, custody.scope)? != destination
			|| unique_mount_id(&root.directory)? != custody.scope.unique_mount
		{
			return Err(SyncPreviewError::Changed.into());
		}
		check_lock_parent(&custody.locked_parent, before[0], custody.scope)?;
		Ok(destination)
	}

	fn check_scope(
		&self,
		root: &DestinationRoot,
		expected: Option<DirectoryStamp>,
	) -> Result<DirectoryStamp, ManagedSyncError> {
		let first = self.observe_directories(root, expected)?;
		let subjects = self.pair.pair.recheck_subjects()?;
		check_subjects(
			self.original_source,
			subjects[self.source],
			subjects[self.destination],
		)?;
		self.observe_directories(root, Some(first))?;
		Ok(first)
	}
}

fn check_subjects(
	original: SourceObservation,
	survivor: Option<SourceObservation>,
	target: Option<SourceObservation>,
) -> Result<(), ManagedSyncError> {
	let survivor = survivor.ok_or(SyncPreviewError::Changed)?;
	if target.is_some() {
		return Err(SyncPreviewError::Changed.into());
	}
	// Keep the original atime for staging metadata. Read activity is allowed
	// to change only the later access-time observation.
	original.recheck(survivor).map_err(SyncPreviewError::from)?;
	Ok(())
}

fn as_stage(cause: ManagedSyncError) -> StageError {
	StageError::System(io::Error::other(cause))
}

pub(in crate::linux) fn inventory(directory: impl AsFd) -> Result<Inventory, ManagedSyncError> {
	let readable = fs::openat2(
		directory,
		c".",
		OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
		Mode::empty(),
		CHILD_RESOLUTION,
	)?;
	let mut scratch = [MaybeUninit::uninit(); DIRECTORY_SCRATCH_BYTES];
	let mut entries = RawDir::new(readable, &mut scratch);
	let mut result = BTreeMap::new();
	for index in 0..=MAX_ENTRIES {
		let Some(entry) = entries.next() else {
			return Ok(result);
		};
		if index == MAX_ENTRIES {
			return Err(SyncPreviewError::DirectoryLimit.into());
		}
		let entry = entry?;
		let name = entry.file_name().to_bytes();
		if name == b"." || name == b".." {
			continue;
		}
		if UnixComponent::new(name).is_err()
			|| entry.ino() == 0
			|| result.insert(name.to_vec(), entry.ino()).is_some()
		{
			return Err(SyncPreviewError::Changed.into());
		}
	}
	Err(SyncPreviewError::DirectoryLimit.into())
}

fn exact_new_child(
	before: &Inventory,
	mut after: Inventory,
	name: UnixComponent<'_>,
	inode: u64,
) -> bool {
	after.remove(name.as_bytes()) == Some(inode) && &after == before
}

#[cfg(test)]
mod tests;
