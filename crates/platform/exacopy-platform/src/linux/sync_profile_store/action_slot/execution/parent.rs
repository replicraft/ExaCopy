use std::io;
use std::num::NonZeroU64;
use std::os::fd::{AsFd, BorrowedFd};

use super::MutableActionScope;
use crate::linux::handle::file_identity;
use crate::linux::process_crash::check_parent_role_mounts;
use crate::linux::sync_preview::HeldNamespaces;
use crate::linux::{ManagedSyncExpectedObject, ProcessCrashEnvironment, ProcessCrashProfileError};

/// Independently selected native facts. The application joins these to the
/// signed record, current selector and reviewed parent evidence before effects.
#[derive(Clone, Copy)]
pub struct ExpectedParentSubstrate {
	/// Independently selected boot identifier.
	pub boot_id: [u8; 16],
	/// Independently selected mount namespace.
	pub mount_namespace: ManagedSyncExpectedObject,
	/// Independently selected user namespace.
	pub user_namespace: ManagedSyncExpectedObject,
	/// Selected ordinary mount ID.
	pub ordinary_mount: NonZeroU64,
	/// Selected unique mount ID.
	pub unique_mount: NonZeroU64,
	/// Selected native Linux device number.
	pub device: u64,
	/// Expected common-parent identity.
	pub parent: ManagedSyncExpectedObject,
	/// Expected profile identity.
	pub profile: ManagedSyncExpectedObject,
	/// Expected fixed current-selector identity.
	pub selector: ManagedSyncExpectedObject,
}

// Owns the original scope unchanged. It can enter the scoped claim interface
// only with separate trusted live parent admission. It does not prove effects
// or derive deployment qualification from current native observations.
/// Original held scope checked against independently selected native substrate facts.
///
/// Signed deployment evidence and trusted live parent admission remain application requirements.
pub struct ParentSubstrate<'held> {
	pub(super) scope: MutableActionScope<'held>,
	pub(super) expected: ExpectedParentSubstrate,
}

impl<'held> MutableActionScope<'held> {
	/// Checks the initial native parent process-crash substrate against the selected facts.
	///
	/// # Errors
	///
	/// Refuses unsupported platform facts or changed original roles.
	pub fn bind_parent_substrate(
		self,
		expected: ExpectedParentSubstrate,
	) -> Result<ParentSubstrate<'held>, ProcessCrashProfileError> {
		self.check_prepared().map_err(scope_error)?;
		self.check_parent_substrate(expected, None)?;
		Ok(ParentSubstrate {
			scope: self,
			expected,
		})
	}

	pub(super) fn check_parent_substrate(
		&self,
		expected: ExpectedParentSubstrate,
		marker: Option<BorrowedFd<'_>>,
	) -> Result<(), ProcessCrashProfileError> {
		use ProcessCrashProfileError as Error;

		self.check_scope().map_err(scope_error)?;
		let slot = self.slot;
		let selection = slot.selection;
		let check_namespaces = || {
			let selected =
				HeldNamespaces::current().map_err(|cause| Error::Io(io::Error::other(cause)))?;
			let observe = selected.facts();
			if !expected.mount_namespace.matches(observe.mount)
				|| !expected.user_namespace.matches(observe.user)
			{
				return Err(Error::EnvironmentChanged);
			}
			Ok(observe.mount.inode())
		};
		let environment = ProcessCrashEnvironment {
			boot_id: expected.boot_id,
			mount_namespace: check_namespaces()?,
			unique_mount: expected.unique_mount.get(),
			device: expected.device,
		};
		if expected.ordinary_mount != selection.ordinary_mount
			|| expected.unique_mount != selection.unique_mount
			|| !expected
				.parent
				.matches(file_identity(&self.parent).map_err(|cause| Error::Io(cause.into()))?)
			|| !expected.profile.matches(
				file_identity(&slot.record.lease).map_err(|cause| Error::Io(cause.into()))?,
			)
			|| !expected.selector.matches(
				file_identity(self.selector.retained_fd())
					.map_err(|cause| Error::Io(cause.into()))?,
			) {
			return Err(Error::EnvironmentChanged);
		}
		let parent = self.parent.as_fd();
		let [original_parent, left, right] = slot.pair.held_roots().held_directories();
		let mut roles = [
			parent,
			slot.record.lease.as_fd(),
			slot.record.pin.retained_fd(),
			slot.history.read_root().directory().as_fd(),
			self.selector.retained_fd(),
			self.parent_qualification.retained_fd(),
			slot.directory.as_fd(),
			slot.segment.retained_fd(),
			original_parent,
			left,
			right,
			self.source.retained_fd(),
			parent,
		];
		let count = if let Some(actual_marker) = marker {
			roles[roles.len() - 1] = actual_marker;
			roles.len()
		} else {
			roles.len() - 1
		};
		check_parent_role_mounts(&roles[..count], environment, expected.ordinary_mount)?;
		if check_namespaces()? != environment.mount_namespace {
			return Err(Error::EnvironmentChanged);
		}
		self.check_scope().map_err(scope_error)
	}
}

fn scope_error(cause: crate::linux::SyncProfileStoreError) -> ProcessCrashProfileError {
	ProcessCrashProfileError::Io(io::Error::other(cause))
}
