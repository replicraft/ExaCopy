use std::error::Error;
use std::fmt;
use std::io;

use exacopy_endpoint::linux_job::JobFileIdentity;
use exacopy_journal::ManagedActionWriteError;
use exacopy_journal::managed_action_records::{ManagedActionBoundary, ManagedActionReplayError};
use exacopy_journal::managed_activation_claim::{
	ManagedActivationClaimDigest, ManagedActivationClaimError, ManagedActivationPrepared,
};
use exacopy_platform::linux::managed_create_new::{ClaimError, ManagedJobCreationError};
use exacopy_platform::linux::{
	CheckedStageError, PreparedManagedActionError, ProcessCrashProfileError, PublishError,
	ReadError, StageError,
};
use exacopy_transfer::linux::{
	CheckedApplyError, CheckedCopyError, LocalCopyPlanError, PublicApplyReceiptError,
};
use exacopy_transfer::public_plan::PlanAdmissionError;

use super::super::super::super::{LiveQualificationError, LocalApplyGrantError};
use super::super::super::ManagedSyncPreviewError;
use super::super::ApprovalError;
use super::CompletedManagedChild;

/// Why the independently selected live attempt could not reach native claim creation.
#[derive(Debug)]
#[non_exhaustive]
pub enum ManagedAdmissionError {
	/// Fresh host registration lacked required independent pins or owner authority.
	Controller,
	/// Independently selected signer, native roots, plan or scope differs.
	Selection,
	/// Original acknowledgement, policy or holder could not be verified.
	Scope(ManagedSyncPreviewError),
	/// Original selected native scope could not be checked.
	Native(PreparedManagedActionError),
	/// Actual protected current selector could not be matched.
	Current(Box<dyn Error + Send + Sync>),
	/// Separate signed parent qualification could not be matched.
	ParentQualification(Box<dyn Error + Send + Sync>),
	/// Running parent image observation failed.
	ParentImage(io::Error),
	/// Actual native substrate was not admitted for the selected parent profile.
	ParentSubstrate(ProcessCrashProfileError),
	/// Held origin, review, Plan and signed approval join failed.
	Approval(ApprovalError),
	/// Retained canonical private Plan was refused.
	PrivatePlan(LocalCopyPlanError),
	/// Selected ordinary public Plan admission was refused.
	PublicPlan(PlanAdmissionError),
	/// Independently pinned ordinary child enrollment or grant was refused.
	Child(LiveQualificationError),
	/// The initial live clock could not be sampled.
	Clock(LocalApplyGrantError),
	/// Managed clock, exact time conversion, or guard was refused.
	Time(io::Error),
	/// The approved coordinates could not encode the exact selected claim.
	Claim(ManagedActivationClaimError),
}

/// Why the acknowledged claim did not reach confirmed native intent.
#[derive(Debug)]
#[non_exhaustive]
pub enum ManagedIntentError {
	/// Original spent slot could not open or reconfirm the original native segment.
	Native(io::Error),
	/// Acknowledged native marker bytes differed from the selected claim.
	Claim(ManagedActivationClaimError),
	/// Kind-27 writer open, admission, append, barrier or confirmation failed.
	Writer(ManagedActionWriteError),
	/// Exact held native read did not replay against the selected origin and claim.
	Replay(ManagedActionReplayError),
	/// A selected literal cut differed from the actual held writer witness.
	Selection,
}

/// Why the completed child could not be associated with a confirmed kind 28.
#[derive(Debug)]
#[non_exhaustive]
pub enum ManagedCloseoutError {
	/// Actual original child values differed from the selected child or receipt.
	ChildAssociation,
	/// The actual ordinary v2 receipt did not decode canonically.
	Receipt(PublicApplyReceiptError),
	/// Kind-28 admission, append, barrier or exact confirmation failed.
	Writer(ManagedActionWriteError),
}

/// Exact ordinary checked failure on the original managed wrappers.
pub type ManagedChildFailure = CheckedApplyError<
	CheckedCopyError<
		ReadError,
		StageError,
		PublishError,
		ManagedJobCreationError,
		LiveQualificationError,
	>,
	CheckedStageError,
>;

/// Last established parent bytes when the separate native child gate did not open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedParentPrefix {
	/// The originally selected prepared origin was the last confirmed boundary.
	Prepared(ManagedActivationPrepared),
	/// Storage confirmed kind 27, and the native child gate did not establish permission.
	StorageIntent(ManagedActionBoundary),
}

/// Typed managed attempt report. Retained artifacts may require reconciliation.
#[derive(Debug)]
#[non_exhaustive]
pub enum ManagedCreateNewError {
	/// Admission refused before claim creation.
	Admission(Box<ManagedAdmissionError>),
	/// Native claim outcome, including occupied, submitted uncertain or created unconfirmed.
	Claim(ClaimError),
	/// Acknowledged claim, with the latest known parent boundary and precise failure.
	Intent {
		/// Acknowledged original claim digest.
		claim: ManagedActivationClaimDigest,
		/// Last verified parent byte boundary.
		parent: ManagedParentPrefix,
		/// Exact source of the failure.
		cause: Box<ManagedIntentError>,
	},
	/// Native managed intent was confirmed, and the ordinary child refused.
	Child {
		/// Acknowledged original claim digest.
		claim: ManagedActivationClaimDigest,
		/// Literal confirmed managed kind-27 boundary.
		intent: ManagedActionBoundary,
		/// Original native child job acknowledged before any later child refusal.
		job: Option<JobFileIdentity>,
		/// Ordinary typed failure, including known or uncertain publication effects.
		cause: Box<ManagedChildFailure>,
	},
	/// Checked child completed. The managed parent could not establish kind 28.
	Closeout {
		/// Original completed child, with exact receipt and terminal head.
		child: Box<CompletedManagedChild>,
		/// Acknowledged original claim digest.
		claim: ManagedActivationClaimDigest,
		/// Last confirmed parent boundary.
		intent: ManagedActionBoundary,
		/// Exact parent association failure.
		cause: Box<ManagedCloseoutError>,
	},
}

impl From<ManagedAdmissionError> for ManagedCreateNewError {
	fn from(cause: ManagedAdmissionError) -> Self {
		Self::Admission(Box::new(cause))
	}
}

impl From<ManagedSyncPreviewError> for ManagedCreateNewError {
	fn from(cause: ManagedSyncPreviewError) -> Self {
		ManagedAdmissionError::Scope(cause).into()
	}
}

impl From<PreparedManagedActionError> for ManagedCreateNewError {
	fn from(cause: PreparedManagedActionError) -> Self {
		ManagedAdmissionError::Native(cause).into()
	}
}

impl From<io::Error> for ManagedIntentError {
	fn from(cause: io::Error) -> Self {
		Self::Native(cause)
	}
}

impl fmt::Display for ManagedCreateNewError {
	fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Admission(cause) => write!(out, "managed admission refused: {cause}"),
			Self::Claim(cause) => fmt::Display::fmt(cause, out),
			Self::Intent { cause, .. } => write!(
				out,
				"managed claim acknowledged, intent incomplete: {cause}"
			),
			Self::Child { cause, .. } => {
				write!(out, "managed intent confirmed, child incomplete: {cause}")
			}
			Self::Closeout { cause, .. } => write!(
				out,
				"managed child complete, parent association incomplete: {cause}"
			),
		}
	}
}

impl Error for ManagedCreateNewError {
	fn source(&self) -> Option<&(dyn Error + 'static)> {
		Some(match self {
			Self::Admission(cause) => cause.as_ref(),
			Self::Claim(cause) => cause,
			Self::Intent { cause, .. } => cause.as_ref(),
			Self::Child { cause, .. } => cause.as_ref(),
			Self::Closeout { cause, .. } => cause.as_ref(),
		})
	}
}

impl fmt::Display for ManagedAdmissionError {
	fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self.source() {
			Some(cause) => fmt::Display::fmt(cause, out),
			None => out.write_str(match self {
				Self::Controller => {
					"fresh managed registration lacked independent pins or owner authority"
				}
				_ => "managed create-new selection differs",
			}),
		}
	}
}

impl Error for ManagedAdmissionError {
	fn source(&self) -> Option<&(dyn Error + 'static)> {
		Some(match self {
			Self::Scope(cause) => cause,
			Self::Native(cause) => cause,
			Self::Current(cause) | Self::ParentQualification(cause) => cause.as_ref(),
			Self::ParentImage(cause) | Self::Time(cause) => cause,
			Self::ParentSubstrate(cause) => cause,
			Self::Approval(cause) => cause,
			Self::PrivatePlan(cause) => cause,
			Self::PublicPlan(cause) => cause,
			Self::Child(cause) => cause,
			Self::Clock(cause) => cause,
			Self::Claim(cause) => cause,
			Self::Controller | Self::Selection => return None,
		})
	}
}

impl fmt::Display for ManagedIntentError {
	fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self.source() {
			Some(cause) => fmt::Display::fmt(cause, out),
			None => out.write_str("literal managed intent differs from the held writer witness"),
		}
	}
}

impl Error for ManagedIntentError {
	fn source(&self) -> Option<&(dyn Error + 'static)> {
		Some(match self {
			Self::Native(cause) => cause,
			Self::Claim(cause) => cause,
			Self::Writer(cause) => cause,
			Self::Replay(cause) => cause,
			Self::Selection => return None,
		})
	}
}

impl fmt::Display for ManagedCloseoutError {
	fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::ChildAssociation => {
				out.write_str("checked child differs from the selected managed action")
			}
			Self::Receipt(cause) => fmt::Display::fmt(cause, out),
			Self::Writer(cause) => fmt::Display::fmt(cause, out),
		}
	}
}

impl Error for ManagedCloseoutError {
	fn source(&self) -> Option<&(dyn Error + 'static)> {
		match self {
			Self::ChildAssociation => None,
			Self::Receipt(cause) => Some(cause),
			Self::Writer(cause) => Some(cause),
		}
	}
}
