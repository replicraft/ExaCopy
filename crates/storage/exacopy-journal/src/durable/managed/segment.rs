use std::io::{self, Read, Seek, SeekFrom, Write};

use exacopy_endpoint::{JournalFileBarrier, JournalSegment, MAX_INTERRUPTED_RETRIES};

use super::ManagedActionWriteInterruption;

/// Limits only managed writes; each operation still uses the original adapter.
pub(super) struct Segment<S> {
	inner: S,
	offset: u64,
	retries: u8,
}

impl<S> Segment<S> {
	pub(super) const fn new(inner: S) -> Self {
		Self {
			inner,
			offset: 0,
			retries: 0,
		}
	}

	pub(super) fn begin_frame(&mut self, offset: u64) {
		self.offset = offset;
		self.retries = MAX_INTERRUPTED_RETRIES;
	}
}

impl<S: JournalSegment> Read for Segment<S> {
	fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
		self.inner.read(output)
	}
}

impl<S: JournalSegment> Write for Segment<S> {
	fn write(&mut self, input: &[u8]) -> io::Result<usize> {
		match self.inner.write(input) {
			Err(source) if source.kind() == io::ErrorKind::Interrupted => {
				if self.retries == 0 {
					return Err(io::Error::other(ManagedActionWriteInterruption {
						offset: self.offset,
						remaining: input.len(),
						source,
					}));
				}
				self.retries -= 1;
				Err(source)
			}
			Ok(count) if count <= input.len() => {
				self.offset = self
					.offset
					.checked_add(count as u64)
					.ok_or_else(|| io::Error::other("managed journal write offset overflow"))?;
				Ok(count)
			}
			Ok(_) => Err(io::Error::other("invalid managed segment write count")),
			Err(error) => Err(error),
		}
	}

	fn flush(&mut self) -> io::Result<()> {
		self.inner.flush()
	}
}

impl<S: JournalSegment> Seek for Segment<S> {
	fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
		self.inner.seek(position)
	}
}

impl<S: JournalSegment> JournalSegment for Segment<S> {
	const BARRIER: JournalFileBarrier = S::BARRIER;

	fn regular_length(&self) -> io::Result<Option<u64>> {
		self.inner.regular_length()
	}

	fn sync(&self) -> io::Result<()> {
		self.inner.sync()
	}
}
