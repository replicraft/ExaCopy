use std::{fmt, io};

use crate::DurableJournalError;
use crate::managed_action_records::{ManagedActionRecordError, ManagedActionReplayError};

/// Refusal to establish an exact held managed journal boundary.
#[derive(Debug)]
#[non_exhaustive]
pub enum ManagedActionReadbackError {
	/// Physical read or journal boundary failure.
	Journal(DurableJournalError),
	/// Physical read failed before the complete expected extent or EOF probe.
	Read {
		/// Exact offset of the failed call.
		offset: u64,
		/// Original I/O cause.
		source: io::Error,
	},
	/// The read, bounded bytes were not the selected canonical history.
	Replay(ManagedActionReplayError),
	/// The observed history did not have the required selected cut.
	UnexpectedCut,
}

impl From<DurableJournalError> for ManagedActionReadbackError {
	fn from(error: DurableJournalError) -> Self {
		Self::Journal(error)
	}
}

impl fmt::Display for ManagedActionReadbackError {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Journal(error) => write!(formatter, "managed journal readback: {error}"),
			Self::Read { offset, source } => {
				write!(formatter, "managed journal read at {offset}: {source}")
			}
			Self::Replay(error) => write!(formatter, "managed journal selection: {error}"),
			Self::UnexpectedCut => formatter.write_str("unexpected managed journal cut"),
		}
	}
}

impl std::error::Error for ManagedActionReadbackError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			Self::Journal(error) => Some(error),
			Self::Read { source, .. } => Some(source),
			Self::Replay(error) => Some(error),
			Self::UnexpectedCut => None,
		}
	}
}

/// Refusal in the managed writer lifecycle.
#[derive(Debug)]
#[non_exhaustive]
pub enum ManagedActionWriteError {
	/// Independent claim, intent or child record fields were refused.
	Record(ManagedActionRecordError),
	/// Held journal check failed before the requested append.
	BeforeAppend(ManagedActionReadbackError),
	/// Admission, journal write, inspection or file barrier failed.
	Append(DurableJournalError),
	/// Append and barrier returned success but actual confirmation failed.
	AfterAppend(ManagedActionReadbackError),
	/// Caller requested an operation outside the ordered sequence.
	Phase,
	/// A previous failure retired the underlying writer.
	Retired,
}

impl fmt::Display for ManagedActionWriteError {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Record(error) => write!(formatter, "managed journal record refused: {error}"),
			Self::BeforeAppend(error) => write!(formatter, "managed journal precheck: {error}"),
			Self::Append(error) => write!(formatter, "managed journal append: {error}"),
			Self::AfterAppend(error) => write!(formatter, "managed journal unconfirmed: {error}"),
			Self::Phase => formatter.write_str("wrong managed journal phase"),
			Self::Retired => formatter.write_str("managed journal retired pending reconciliation"),
		}
	}
}

impl std::error::Error for ManagedActionWriteError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			Self::Record(error) => Some(error),
			Self::BeforeAppend(error) | Self::AfterAppend(error) => Some(error),
			Self::Append(error) => Some(error),
			Self::Phase | Self::Retired => None,
		}
	}
}

/// Exhaustion of the bounded interruption allowance for one managed frame.
///
/// This error is carried by a terminal non-Interrupted I/O error. The original
/// interrupted I/O cause remains available through the standard source chain.
#[derive(Debug)]
pub struct ManagedActionWriteInterruption {
	pub(super) offset: u64,
	pub(super) remaining: usize,
	pub(super) source: io::Error,
}

impl ManagedActionWriteInterruption {
	/// Absolute segment offset of the interrupted write.
	#[must_use]
	pub const fn offset(&self) -> u64 {
		self.offset
	}

	/// Bytes remaining in the interrupted write request.
	#[must_use]
	pub const fn remaining(&self) -> usize {
		self.remaining
	}
}

impl fmt::Display for ManagedActionWriteInterruption {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(
			formatter,
			"managed journal write interrupted at byte {} with {} bytes remaining: {}",
			self.offset, self.remaining, self.source
		)
	}
}

impl std::error::Error for ManagedActionWriteInterruption {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		Some(&self.source)
	}
}
