use exacopy_endpoint::linux_apply::{
	ApplyJobRecord, GuardedCheckpointPages, GuardedCopyJob, GuardedJournalDirectory, HeldJobRecord,
	LocalApplyAdmission,
};
use exacopy_endpoint::linux_copy::{CheckpointPages, CopyWorkspace};
use exacopy_endpoint::linux_job::{JobFileIdentity, JobJournalDirectory, JobWorkspace};
use exacopy_endpoint::linux_publication::{
	FreshReceiptError, FreshReceiptWorkspace, ReceiptWorkspace,
};

use super::super::{
	CheckpointDirectory, JobDirectory, JournalDirectory, NativeHeldJobRecord, StageError,
};
use super::staging::ManagedStage;
use super::{Scope, unguarded};
use crate::linux::{CheckedStageError, FileIdentity, PublishError, SourceObservation};

/// Guarded child job returned by original native creation.
pub struct ManagedJob<'root> {
	pub(super) inner: JobDirectory<'root>,
	pub(super) scope: Scope<'root>,
}

impl JobWorkspace for ManagedJob<'_> {
	type Error = StageError;
	type Record = <JobDirectory<'static> as JobWorkspace>::Record;
	type Segment = <JobDirectory<'static> as JobWorkspace>::Segment;
	type Journal<'job>
		= ManagedJournal<'job>
	where
		Self: 'job;

	fn identity(&self) -> JobFileIdentity {
		self.inner.identity().into()
	}

	fn create_owner_record(&self) -> Result<Self::Record, StageError> {
		Err(unguarded())
	}

	fn create_plan_record(&self) -> Result<Self::Record, StageError> {
		Err(unguarded())
	}

	fn create_journal_directory(&self) -> Result<Self::Journal<'_>, StageError> {
		Err(unguarded())
	}

	fn sync_directory(&self) -> Result<(), StageError> {
		Err(unguarded())
	}
}

impl ReceiptWorkspace for ManagedJob<'_> {
	type Error = StageError;
	type Directory<'job>
		= <JobDirectory<'static> as ReceiptWorkspace>::Directory<'job>
	where
		Self: 'job;

	fn create_receipt_directory(&self) -> Result<Self::Directory<'_>, StageError> {
		Err(unguarded())
	}

	fn sync_directory(&self) -> Result<(), StageError> {
		Err(unguarded())
	}
}

impl FreshReceiptWorkspace for ManagedJob<'_> {
	type Error = StageError;
	type HeldReceipt<'job>
		= <JobDirectory<'static> as FreshReceiptWorkspace>::HeldReceipt<'job>
	where
		Self: 'job;

	fn seal_fresh_receipt(
		&self,
		_bytes: &[u8],
	) -> Result<Self::HeldReceipt<'_>, FreshReceiptError<StageError>> {
		Err(FreshReceiptError::Namespace(unguarded()))
	}
}

impl CopyWorkspace for ManagedJob<'_> {
	type Identity = FileIdentity;
	type Metadata = SourceObservation;
	type PublishError = PublishError;
	type Stage<'job>
		= ManagedStage<'job>
	where
		Self: 'job;
	type Checkpoints<'job>
		= ManagedPages<'job>
	where
		Self: 'job;

	fn create_stage_directory(&self) -> Result<Self::Stage<'_>, StageError> {
		Err(unguarded())
	}

	fn create_checkpoint_directory(&self) -> Result<Self::Checkpoints<'_>, StageError> {
		Err(unguarded())
	}
}

/// Original held private managed child record.
pub struct HeldRecord(NativeHeldJobRecord);

impl HeldJobRecord<ManagedJob<'_>> for HeldRecord {
	type Error = StageError;

	fn read_exact_job_record(
		&self,
		job: &ManagedJob<'_>,
		output: &mut [u8],
	) -> Result<(), StageError> {
		self.0.read_exact_job_record(&job.inner, output)
	}
}

impl GuardedCopyJob for ManagedJob<'_> {
	type HeldRecord = HeldRecord;
	type CheckedPublishError = CheckedStageError;
	type CheckedJournal<'job>
		= ManagedJournal<'job>
	where
		Self: 'job;
	type CheckedStage<'job>
		= ManagedStage<'job>
	where
		Self: 'job;
	type CheckedCheckpoints<'job>
		= ManagedPages<'job>
	where
		Self: 'job;

	fn seal_job_record(
		&self,
		role: ApplyJobRecord,
		bytes: &[u8],
		admission: &impl LocalApplyAdmission,
	) -> Result<Self::HeldRecord, StageError> {
		self.inner
			.seal_job_record(role, bytes, admission)
			.map(HeldRecord)
	}

	fn create_journal_admitted(
		&self,
		admission: &impl LocalApplyAdmission,
	) -> Result<Self::CheckedJournal<'_>, StageError> {
		self.inner
			.create_journal_admitted(admission)
			.map(ManagedJournal)
	}

	fn create_stage_admitted(
		&self,
		admission: &impl LocalApplyAdmission,
	) -> Result<Self::CheckedStage<'_>, StageError> {
		let inner = self.inner.create_stage_admitted(admission)?;
		Ok(ManagedStage {
			inner,
			scope: self.scope,
		})
	}

	fn create_checkpoints_admitted(
		&self,
		admission: &impl LocalApplyAdmission,
	) -> Result<Self::CheckedCheckpoints<'_>, StageError> {
		self.inner
			.create_checkpoints_admitted(admission)
			.map(ManagedPages)
	}

	fn sync_job_admitted(&self, admission: &impl LocalApplyAdmission) -> Result<(), StageError> {
		self.inner.sync_job_admitted(admission)
	}

	fn seal_fresh_receipt_admitted(
		&self,
		bytes: &[u8],
		admission: &impl LocalApplyAdmission,
	) -> Result<Self::HeldReceipt<'_>, FreshReceiptError<StageError>> {
		self.inner.seal_fresh_receipt_admitted(bytes, admission)
	}
}

/// Guarded journal directory of the managed child.
pub struct ManagedJournal<'job>(JournalDirectory<'job>);

impl JobJournalDirectory for ManagedJournal<'_> {
	type Error = StageError;
	// This segment is lent only to the trusted generic engine's durable appender.
	type Segment = <JournalDirectory<'static> as JobJournalDirectory>::Segment;

	fn create_first_segment(&self) -> Result<Self::Segment, StageError> {
		Err(unguarded())
	}

	fn sync_directory(&self) -> Result<(), StageError> {
		Err(unguarded())
	}
}

impl GuardedJournalDirectory for ManagedJournal<'_> {
	fn create_first_segment_admitted(
		&self,
		admission: &impl LocalApplyAdmission,
	) -> Result<Self::Segment, StageError> {
		GuardedJournalDirectory::create_first_segment_admitted(&self.0, admission)
	}

	fn sync_journal_admitted(
		&self,
		admission: &impl LocalApplyAdmission,
	) -> Result<(), StageError> {
		self.0.sync_journal_admitted(admission)
	}
}

/// Guarded checkpoint directory of the managed child.
pub struct ManagedPages<'job>(CheckpointDirectory<'job>);

impl CheckpointPages for ManagedPages<'_> {
	type Error = StageError;

	fn persist_page(&self, _ordinal: u32, _bytes: &[u8]) -> Result<(), StageError> {
		Err(unguarded())
	}
}

impl GuardedCheckpointPages for ManagedPages<'_> {
	fn persist_page_admitted(
		&self,
		ordinal: u32,
		bytes: &[u8],
		admission: &impl LocalApplyAdmission,
	) -> Result<(), StageError> {
		self.0.persist_page_admitted(ordinal, bytes, admission)
	}
}
