//! Linux local transfer policy, bounded records, and recovery orchestration.

mod checkpoint;
mod job;
mod local_copy;
mod plan;
mod receipt;
mod recovery;
mod replay;
pub mod sync_genesis_measurement;
pub mod sync_preview;

pub use checkpoint::CopyCheckpoint;
pub use job::{BootstrapError, JobBootstrap, JobStep, PreparedJob};
pub use local_copy::{
	CheckedApply, CheckedApplyAuthority, CheckedApplyError, CheckedApplyFence,
	CheckedChildCloseout, CheckedCopyError, CopyError, CopyProfile, PlanningRoots,
	PublicApplyIntentObservation, PublicApplyIntentPreparationError, PublicApplyIntentSelection,
	PublicApplyStage, PublicApplyStageRequest, apply_checked_public_plan,
	apply_checked_public_plan_with_closeout, copy_with_capabilities, plan_with_capabilities,
	stage_public_apply, stage_public_apply_and_propose_intent,
};
pub use plan::{
	DestinationPlanBinding, LocalCopyPlan, LocalCopyPlanError, MAX_LOCAL_COPY_PLAN_BYTES,
	PlanAttempt, SourcePlanBinding,
};
pub use receipt::{
	CopyReceipt, MAX_COPY_RECEIPT_BYTES, MAX_PUBLIC_APPLY_RECEIPT_BYTES, PublicApplyCommitError,
	PublicApplyCommitSelection, PublicApplyReceipt, PublicApplyReceiptError, ReceiptError,
	ReceiptEvidence,
};
pub use recovery::{
	AuthenticatedPublicStage, FinishFailure, FinishReceiptDirectory, InspectionError,
	LeaseInventory, LeaseReadError, PublicApplyArchivedPhase, PublicApplyAssessment,
	PublicApplyCurrentName, PublicApplyHistory, PublicApplyReceiptObservation,
	PublicApplyReconcileSelection, PublicApplyReconciliation, PublicStageHistory,
	PublicStageInspection, PublicStageObservation, ReceiptLease, RecoveryDisposition,
	RecoveryInspection, RecoveryIssue, RecoveryLease, RecoveryProfile, RecoverySource,
	RecoveryStageLease, RecoveryStep, ResumeStageDirectory, SourceRecoveryFailure,
	SourceRecoveryResult, finish_with_lease, inspect_public_stage_with_job, inspect_with_job,
	reconcile_public_apply_with_lease, resume_with_lease, retry_with_lease,
};
pub use replay::{
	JournalBoundary, JournalReplay, JournalReplayError, JournalTail, MAX_LOCAL_JOURNAL_BYTES,
	replay_journal,
};

pub use crate::linux_staging::StageRequest;
use crate::linux_staging::{check_source, observe};
