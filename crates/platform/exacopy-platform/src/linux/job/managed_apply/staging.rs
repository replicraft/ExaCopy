use std::io;

use exacopy_endpoint::linux_apply::{
	CheckedPublication, CheckedRenameFailure, GuardedStageDirectory, GuardedStageReader,
	GuardedStageWriter, HeldCheckedPublication, LocalApplyAdmission, NativeRenameFacts,
	PublishedFacts,
};
use exacopy_endpoint::linux_copy::PublishableStageDirectory;
use exacopy_endpoint::linux_job::JobFileIdentity;
use exacopy_endpoint::linux_publication::PublicationFailure;
use exacopy_endpoint::linux_staging::{StageReader, StageWriter, StagingDirectory};
use exacopy_endpoint::{IoError, UnixComponent};
use exacopy_model::{CopyBinding, PublishNoClobber};

use super::{Scope, unguarded};
use crate::linux::{
	CheckedStageError, ClosedStage, FileIdentity, NativePublishedStage, PublishError,
	SourceObservation, SourceTimestamp, StageDirectory, StageError, WriteStage,
};

/// Guarded private child stage directory.
pub struct ManagedStage<'job> {
	pub(super) inner: StageDirectory<'job>,
	pub(super) scope: Scope<'job>,
}

impl StagingDirectory for ManagedStage<'_> {
	type Error = StageError;
	type Identity = FileIdentity;
	type Metadata = SourceObservation;
	type Writer<'stage>
		= ManagedWriter<'stage>
	where
		Self: 'stage;

	fn create_file(
		&self,
		_name: UnixComponent<'_>,
		_target: UnixComponent<'_>,
		_binding: CopyBinding,
	) -> Result<Self::Writer<'_>, StageError> {
		Err(unguarded())
	}

	fn sync_directory(&self) -> Result<(), StageError> {
		Err(unguarded())
	}
}

impl PublishableStageDirectory for ManagedStage<'_> {
	type PublishError = PublishError;

	fn identity(&self) -> JobFileIdentity {
		self.inner.identity().into()
	}

	fn publish<'stage>(
		&'stage self,
		_stage: ManagedReader<'stage>,
		_authorization: PublishNoClobber,
	) -> Result<(), PublicationFailure<PublishError>>
	where
		Self: 'stage,
	{
		Err(PublicationFailure::Uncertain(PublishError::StageChanged(
			unguarded(),
		)))
	}
}

impl GuardedStageDirectory for ManagedStage<'_> {
	type CheckedPublishError = CheckedStageError;
	type CheckedWriter<'stage>
		= ManagedWriter<'stage>
	where
		Self: 'stage;

	fn create_file_admitted(
		&self,
		name: UnixComponent<'_>,
		target: UnixComponent<'_>,
		binding: CopyBinding,
		admission: &impl LocalApplyAdmission,
	) -> Result<Self::CheckedWriter<'_>, StageError> {
		let inner = GuardedStageDirectory::create_file_admitted(
			&self.inner,
			name,
			target,
			binding,
			admission,
		)?;
		Ok(ManagedWriter {
			inner,
			scope: self.scope,
		})
	}

	fn sync_stage_admitted(&self, admission: &impl LocalApplyAdmission) -> Result<(), StageError> {
		self.inner.sync_stage_admitted(admission)
	}
}

/// Bounded writer for the guarded private child stage.
pub struct ManagedWriter<'stage> {
	inner: WriteStage<'stage>,
	scope: Scope<'stage>,
}

impl<'stage> StageWriter for ManagedWriter<'stage> {
	type Error = StageError;
	type Identity = FileIdentity;
	type Metadata = SourceObservation;
	type Reader = ManagedReader<'stage>;

	fn identity(&self) -> FileIdentity {
		self.inner.identity()
	}

	fn check_ownership(&self, metadata: SourceObservation) -> Result<(), StageError> {
		self.inner.check_ownership(metadata)
	}

	fn write_all_at(&mut self, _offset: u64, _bytes: &[u8]) -> Result<(), StageError> {
		Err(unguarded())
	}

	fn set_len(&mut self, _length: u64) -> Result<(), StageError> {
		Err(unguarded())
	}

	fn flush(&mut self) -> Result<(), StageError> {
		Err(unguarded())
	}

	fn close_writes(self) -> Result<Self::Reader, StageError> {
		Ok(ManagedReader {
			inner: self.inner.close_writes()?,
			scope: self.scope,
		})
	}
}

impl GuardedStageWriter for ManagedWriter<'_> {
	type CheckedPublishError = CheckedStageError;

	fn write_window_admitted(
		&mut self,
		offset: u64,
		bytes: &[u8],
		admission: &impl LocalApplyAdmission,
	) -> Result<(), StageError> {
		self.inner.write_window_admitted(offset, bytes, admission)
	}

	fn set_len_admitted(
		&mut self,
		length: u64,
		admission: &impl LocalApplyAdmission,
	) -> Result<(), StageError> {
		GuardedStageWriter::set_len_admitted(&mut self.inner, length, admission)
	}

	fn flush_stage_admitted(
		&mut self,
		admission: &impl LocalApplyAdmission,
	) -> Result<(), StageError> {
		self.inner.flush_stage_admitted(admission)
	}
}

/// Closed guarded child stage for verification and publication.
pub struct ManagedReader<'stage> {
	inner: ClosedStage<'stage>,
	scope: Scope<'stage>,
}

impl StageReader for ManagedReader<'_> {
	type Error = StageError;
	type Identity = FileIdentity;
	type Metadata = SourceObservation;

	fn identity(&self) -> FileIdentity {
		self.inner.identity()
	}
	fn length(&self) -> u64 {
		self.inner.length()
	}
	fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<(), IoError> {
		self.inner.read_exact_at(offset, bytes)
	}

	fn apply_metadata_with_access_time(
		self,
		_metadata: SourceObservation,
		_accessed_at: SourceTimestamp,
	) -> Result<Self, StageError> {
		Err(unguarded())
	}

	fn sync_stage_directory(&self) -> Result<(), StageError> {
		Err(unguarded())
	}
}

impl GuardedStageReader for ManagedReader<'_> {
	fn apply_metadata_admitted(
		self,
		metadata: SourceObservation,
		accessed_at: SourceTimestamp,
		admission: &impl LocalApplyAdmission,
	) -> Result<Self, StageError> {
		Ok(Self {
			inner: GuardedStageReader::apply_metadata_admitted(
				self.inner,
				metadata,
				accessed_at,
				admission,
			)?,
			scope: self.scope,
		})
	}

	fn seal_stage_admitted(&self, admission: &impl LocalApplyAdmission) -> Result<(), StageError> {
		self.inner.seal_stage_admitted(admission)
	}
}

/// Original held result of an acknowledged managed child publication.
pub struct ManagedPublished<'stage> {
	inner: NativePublishedStage<'stage>,
	scope: Scope<'stage>,
}

impl HeldCheckedPublication for ManagedPublished<'_> {
	type Error = CheckedStageError;

	fn recheck_published(&self) -> Result<PublishedFacts, Self::Error> {
		let checked = self.inner.recheck_published();
		let result = checked.and_then(|facts| {
			self.scope
				.custody
				.check_published(self.scope.root)
				.map_err(custody_error)?;
			Ok(facts)
		});
		if result.is_err() {
			self.scope.custody.retire();
		}
		result
	}
}

impl Drop for ManagedPublished<'_> {
	fn drop(&mut self) {
		self.scope.custody.retire();
	}
}

fn custody_error(cause: StageError) -> CheckedStageError {
	CheckedStageError::Custody(Box::new(cause))
}

impl<'stage> CheckedPublication for ManagedReader<'stage> {
	type Error = CheckedStageError;
	type Held = ManagedPublished<'stage>;

	fn publish_checked<Fence, Refusal, Guard>(
		self,
		permit: PublishNoClobber,
		final_check: impl FnOnce() -> Result<Fence, Refusal>,
		enter: impl FnOnce(Fence, NativeRenameFacts<'_>) -> io::Result<Guard>,
	) -> Result<Self::Held, CheckedRenameFailure<Self::Error, Refusal>> {
		let scope = self.scope;
		let custody = scope.custody;
		let held = match self
			.inner
			.publish_checked(permit, final_check, |fence, facts| {
				let rename = custody
					.check_before_rename(scope.root, facts)
					.map_err(io::Error::other)?;
				let guard = enter(fence, facts)?;
				custody.rename_submitted(rename);
				Ok(guard)
			}) {
			Ok(held) => held,
			Err(cause) => {
				custody.retire();
				return Err(cause);
			}
		};
		let managed = held
			.pin_managed_publication(custody.unique_mount(), custody.group())
			.and_then(|pin| {
				custody
					.confirm_publication(scope.root, pin)
					.map_err(custody_error)
			});
		if let Err(cause) = managed {
			custody.retire();
			return Err(CheckedRenameFailure::PublishedIncomplete {
				observation: Some(cause),
				barriers: None,
			});
		}
		Ok(ManagedPublished { inner: held, scope })
	}
}
