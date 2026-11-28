use std::io::{self, Read};

use exacopy_endpoint::{JournalSegment, MAX_INTERRUPTED_RETRIES};

use crate::DurableJournalError;
use crate::managed_action_records::{
	MAX_MANAGED_ACTION_HISTORY_BYTES, ManagedActionBoundary, ManagedActionHistory,
	ManagedActionObserved, match_managed_action_history,
};

use super::{ManagedActionJournalSelection, ManagedActionReadbackError as Error};

pub(super) fn read_selection(
	segment: &mut impl JournalSegment,
	end: u64,
	selection: &ManagedActionJournalSelection<'_, '_>,
	observed: Option<ManagedActionObserved>,
) -> Result<ManagedActionBoundary, Error> {
	let mut scratch = [0; MAX_MANAGED_ACTION_HISTORY_BYTES];
	let bytes = usize::try_from(end)
		.ok()
		.and_then(|length| scratch.get_mut(..length))
		.ok_or(DurableJournalError::SegmentTooLarge {
			length: end,
			limit: MAX_MANAGED_ACTION_HISTORY_BYTES as u64,
		})?;
	segment.rewind().map_err(DurableJournalError::Inspect)?;
	read_exact_through_eof(segment, bytes)?;
	let selected = selection.for_replay(observed);
	let history =
		match_managed_action_history(bytes, selection.origin, selection.prepared, Some(&selected))
			.map_err(Error::Replay)?;
	match history {
		ManagedActionHistory::OriginOnly(boundary)
		| ManagedActionHistory::Intent { boundary, .. }
			if observed.is_none() =>
		{
			Ok(boundary)
		}
		ManagedActionHistory::ObservedRecord { boundary, .. } if observed.is_some() => Ok(boundary),
		_ => Err(Error::UnexpectedCut),
	}
}

fn read_exact_through_eof(segment: &mut impl Read, bytes: &mut [u8]) -> Result<(), Error> {
	let mut remaining_interrupts = MAX_INTERRUPTED_RETRIES;
	let mut read = |output: &mut [u8], offset: u64| -> Result<usize, Error> {
		loop {
			match segment.read(output) {
				Err(error)
					if error.kind() == io::ErrorKind::Interrupted && remaining_interrupts > 0 =>
				{
					remaining_interrupts -= 1;
				}
				Err(source) => return Err(Error::Read { offset, source }),
				Ok(count) if count > output.len() => {
					return Err(Error::Read {
						offset,
						source: io::Error::other("invalid managed segment read count"),
					});
				}
				Ok(count) => return Ok(count),
			}
		}
	};
	let mut filled = 0;
	while filled < bytes.len() {
		let offset = filled as u64;
		let count = read(&mut bytes[filled..], offset)?;
		if count == 0 {
			return Err(Error::Read {
				offset,
				source: io::ErrorKind::UnexpectedEof.into(),
			});
		}
		filled += count;
	}
	let end = filled as u64;
	if read(&mut [0], end)? != 0 {
		return Err(DurableJournalError::TrailingSuffixData { offset: end }.into());
	}
	Ok(())
}
