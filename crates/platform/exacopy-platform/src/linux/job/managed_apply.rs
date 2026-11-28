use std::{fmt, io, ptr};

use exacopy_endpoint::UnixComponent;
use exacopy_endpoint::linux_apply::{ApplyRole, ApplyStep, GuardedJobRoot, LocalApplyAdmission};
use exacopy_endpoint::linux_copy::{CopyDestinationView, TargetObservation};
use exacopy_endpoint::linux_job::{JobBootstrapRoot, JobFileIdentity};

use super::{DestinationRoot, JobDirectoryCreationError, StageError, component};
use crate::linux::sync_preview::ManagedChildCustody;
use crate::linux::sync_profile_store::NativeIntentReadback;

use crate::linux::named_read::ManagedCopySourceRoot;
use crate::linux::{ProcessCrashEligibility, ProcessCrashEnvironment, ProcessCrashProfileError};

mod staging;
mod workspace;

use workspace::ManagedJob;

#[derive(Clone, Copy)]
struct Scope<'held> {
	root: &'held DestinationRoot,
	custody: &'held ManagedChildCustody<'held, 'held>,
}

/// Held destination of one managed child. Its write methods require live scoped admission.
pub struct ManagedDestination<'call, 'selection> {
	root: DestinationRoot,
	custody: ManagedChildCustody<'call, 'selection>,
}

/// Native disposition of managed child creation, including acknowledged creation with refused custody.
pub enum ManagedJobCreationError {
	/// The original native creation outcome and cause.
	Native(JobDirectoryCreationError),
	/// Native creation returned a held job, but managed observation failed.
	KnownCreated {
		/// Original destination identity.
		destination: JobFileIdentity,
		/// Actual returned job identity.
		job: JobFileIdentity,
		/// Cause of managed observation failure.
		cause: StageError,
	},
}

impl fmt::Debug for ManagedJobCreationError {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Native(cause) => formatter.debug_tuple("Native").field(cause).finish(),
			Self::KnownCreated {
				destination,
				job,
				cause,
			} => formatter
				.debug_struct("KnownCreated")
				.field("destination", destination)
				.field("job", job)
				.field("cause", cause)
				.finish(),
		}
	}
}

impl fmt::Display for ManagedJobCreationError {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Native(cause) => fmt::Display::fmt(cause, formatter),
			Self::KnownCreated { cause, .. } => {
				write!(formatter, "created job custody refused: {cause}")
			}
		}
	}
}

impl std::error::Error for ManagedJobCreationError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			Self::Native(cause) => Some(cause),
			Self::KnownCreated { cause, .. } => Some(cause),
		}
	}
}

impl<'call, 'selection> ManagedDestination<'call, 'selection> {
	pub(in crate::linux) fn new(
		root: DestinationRoot,
		custody: ManagedChildCustody<'call, 'selection>,
	) -> Self {
		Self { root, custody }
	}
}

impl ManagedDestination<'_, '_> {
	/// Identity of the actual locked child job returned by native creation.
	///
	/// This inert observation survives custody retirement. Uncertain or
	/// unconfirmed native creation does not supply an identity.
	#[must_use]
	pub fn known_child_job(&self) -> Option<JobFileIdentity> {
		self.custody.known_job().map(Into::into)
	}

	pub(in crate::linux) fn admit_child_process_crash<'root>(
		&'root self,
		source: &'root ManagedCopySourceRoot<'_, '_>,
		expected: ProcessCrashEnvironment,
	) -> Result<ProcessCrashEligibility<'root>, ProcessCrashProfileError> {
		source.admit_child_process_crash(&self.root, expected)
	}

	pub(in crate::linux) fn recheck_execution(&self) -> Result<(), StageError> {
		self.custody.recheck_execution(&self.root)
	}
	pub(in crate::linux) fn recheck_published_scope(&self) -> Result<(), StageError> {
		self.custody.check_published(&self.root)
	}

	pub(in crate::linux) fn bind_confirmed_child_intent(
		&self,
		readback: NativeIntentReadback,
	) -> Result<(), StageError> {
		self.custody.bind_confirmed_child_intent(readback)
	}

	pub(in crate::linux) fn clear_child_reservation(&self) {
		self.custody.clear_child_reservation();
	}

	pub(in crate::linux) fn retire_execution(&self) {
		self.custody.retire();
	}
}

fn unguarded() -> StageError {
	StageError::Admission(io::Error::new(
		io::ErrorKind::PermissionDenied,
		"managed destination requires guarded admission",
	))
}

impl CopyDestinationView for ManagedDestination<'_, '_> {
	type Error = StageError;

	fn identity(&self) -> JobFileIdentity {
		self.root.identity().into()
	}

	fn observe_target(&self, target: UnixComponent<'_>) -> Result<TargetObservation, Self::Error> {
		if target != self.custody.target() {
			return Err(StageError::IdentityChanged);
		}
		self.root.target_status(target)
	}
}

impl<'root> JobBootstrapRoot<'root> for ManagedDestination<'_, '_> {
	type Error = StageError;
	type Job = ManagedJob<'root>;

	fn identity(&self) -> JobFileIdentity {
		self.root.identity().into()
	}

	fn create_job_directory(
		&'root self,
		_name: UnixComponent<'_>,
	) -> Result<Self::Job, Self::Error> {
		Err(unguarded())
	}

	fn sync_directory(&self) -> Result<(), Self::Error> {
		Err(unguarded())
	}
}

impl<'root> GuardedJobRoot<'root> for ManagedDestination<'_, '_> {
	type CreateError = ManagedJobCreationError;

	fn create_job_admitted(
		&'root self,
		name: UnixComponent<'_>,
		admission: &impl LocalApplyAdmission,
	) -> Result<Self::Job, Self::CreateError> {
		self.custody.begin(name).map_err(|cause| {
			ManagedJobCreationError::Native(JobDirectoryCreationError::NotCreated(
				StageError::Admission(cause),
			))
		})?;
		let created = self.root.create_job_directory_admitted(name, || {
			self.custody
				.check_before(&self.root)
				.map_err(io::Error::other)?;
			// The composed admission must hold both live guards and sample
			// managed time after the last potentially blocking acquisition.
			let guard = admission.enter(ApplyStep::Create(ApplyRole::Job))?;
			self.custody.submitted();
			Ok(guard)
		});
		let job = match created {
			Ok(job) => job,
			Err(cause) => {
				self.custody.retire();
				return Err(ManagedJobCreationError::Native(cause));
			}
		};
		let check_job = || {
			if !ptr::eq(job.root, &self.root) || job.name.as_ref() != component(name) {
				return Err(StageError::IdentityChanged);
			}
			job.check_current()
		};
		if let Err(cause) =
			self.custody
				.confirm(&self.root, job.directory(), job.identity(), check_job)
		{
			self.custody.retire();
			return Err(ManagedJobCreationError::KnownCreated {
				destination: self.root.identity().into(),
				job: job.identity().into(),
				cause,
			});
		}
		Ok(ManagedJob {
			inner: job,
			scope: Scope {
				root: &self.root,
				custody: &self.custody,
			},
		})
	}

	fn sync_destination_admitted(
		&self,
		admission: &impl LocalApplyAdmission,
	) -> Result<(), Self::Error> {
		self.custody.check_known(&self.root)?;
		GuardedJobRoot::sync_destination_admitted(&self.root, admission)
	}
}
