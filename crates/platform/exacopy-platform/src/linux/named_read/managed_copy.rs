use exacopy_endpoint::linux_apply::ExactSourceRoot;
use exacopy_endpoint::linux_copy::{CopySource, CopySourceObservation, CopySourceRoot};
use exacopy_endpoint::linux_job::JobFileIdentity;
use exacopy_endpoint::linux_staging::{ExtendedAttributes, StagingSource};
use exacopy_endpoint::{ReadView, UnixComponent};

use crate::linux::sync_preview::{SyncPreviewError, names};

use crate::linux::{
	DestinationRoot, ProcessCrashEligibility, ProcessCrashEnvironment, ProcessCrashProfileError,
};

use super::{FileIdentity, NamedReadView, ReadError, SourceObservation};

/// Exact selected surviving source under the original held managed pair.
pub struct ManagedCopySourceRoot<'held, 'view>(&'held NamedReadView<'view>);

impl<'held, 'view> ManagedCopySourceRoot<'held, 'view> {
	pub(in crate::linux) const fn new(view: &'held NamedReadView<'view>) -> Self {
		Self(view)
	}

	pub(in crate::linux) fn admit_child_process_crash<'root>(
		&'root self,
		destination: &'root DestinationRoot,
		expected: ProcessCrashEnvironment,
	) -> Result<ProcessCrashEligibility<'root>, ProcessCrashProfileError> {
		ProcessCrashEligibility::admit(expected, self.0.root, destination)
	}

	pub(in crate::linux) fn retained_fd(&self) -> std::os::fd::BorrowedFd<'_> {
		self.0.file.managed_retained_fd()
	}

	fn check(&self, name: UnixComponent<'_>) -> Result<(), ReadError> {
		if name != self.0.name {
			return Err(ReadError::IdentityChanged);
		}
		self.0.recheck_observation()?;
		names::confirm(self.0.root.directory(), name, Some(self.0.identity())).map_err(
			|cause| match cause {
				SyncPreviewError::Changed | SyncPreviewError::NameAlias => {
					ReadError::IdentityChanged
				}
				other => ReadError::System(std::io::Error::other(other)),
			},
		)?;
		self.0.recheck_observation()
	}
}

impl<'held, 'view> CopySourceRoot for ManagedCopySourceRoot<'held, 'view> {
	type Error = ReadError;
	type Source = ManagedCopySource<'held, 'view>;

	fn identity(&self) -> JobFileIdentity {
		self.0.root.identity().into()
	}

	fn open_regular(&self, name: UnixComponent<'_>) -> Result<Self::Source, Self::Error> {
		self.check(name)?;
		Ok(ManagedCopySource(self.0))
	}
}

impl ExactSourceRoot for ManagedCopySourceRoot<'_, '_> {
	fn recheck_exact_regular_name(
		&self,
		name: UnixComponent<'_>,
		source: &Self::Source,
	) -> Result<(), Self::Error> {
		if !std::ptr::eq(self.0, source.0) {
			return Err(ReadError::IdentityChanged);
		}
		self.check(name)
	}
}

/// Borrowed exact source accepted by the managed source adapter.
pub struct ManagedCopySource<'held, 'view>(&'held NamedReadView<'view>);

impl ReadView for ManagedCopySource<'_, '_> {
	type Error = ReadError;

	fn length(&self) -> u64 {
		self.0.length()
	}

	fn recheck_observation(&self) -> Result<(), Self::Error> {
		self.0.recheck_observation()
	}

	fn read_exact_at(&self, offset: u64, buffer: &mut [u8]) -> Result<(), Self::Error> {
		self.0.read_exact_at(offset, buffer)
	}
}

impl StagingSource for ManagedCopySource<'_, '_> {
	type Identity = FileIdentity;
	type Metadata = SourceObservation;

	fn identity(&self) -> Self::Identity {
		self.0.identity()
	}

	fn metadata(&self) -> Self::Metadata {
		self.0.metadata()
	}

	fn extended_attributes(&self) -> Result<ExtendedAttributes, Self::Error> {
		self.0.extended_attributes()
	}

	fn recheck_metadata(&self) -> Result<(), Self::Error> {
		self.0.recheck_metadata()
	}
}

impl CopySource for ManagedCopySource<'_, '_> {
	fn copy_observation(&self) -> CopySourceObservation {
		self.0.metadata().into()
	}
}
