use std::error::Error as _;
use std::io;

use crate::DurableJournalError;
use crate::frame::FrameWriteError;

use super::super::ManagedActionWriteInterruption;
use super::fixture::{Fault, Fixture, Guard, INTENT, ORIGIN, Segment};
use super::{Error, ManagedActionJournal, Readback, forbidden};

#[test]
fn managed_writer_distinguishes_refusal_write_and_barrier_failures() {
	let fixture = Fixture::independent();
	for fault in [Fault::None, Fault::WriteAfterPrefix, Fault::Barrier(1)] {
		let (segment, native) = Segment::scripted(&fixture.history[..ORIGIN]);
		let mut journal = ManagedActionJournal::open(segment, fixture.selection()).unwrap();
		native.borrow_mut().fault = fault;
		let error = journal
			.append_intent(|window| {
				if fault == Fault::None {
					return Err(io::ErrorKind::PermissionDenied.into());
				}
				Guard::enter(&native, window)
			})
			.unwrap_err();
		let kept = match fault {
			Fault::None => {
				assert!(matches!(
					error,
					Error::Append(DurableJournalError::Admission(_))
				));
				ORIGIN
			}
			Fault::WriteAfterPrefix => {
				assert!(matches!(
					error,
					Error::Append(DurableJournalError::Frame(FrameWriteError::Io(_)))
				));
				ORIGIN + 3
			}
			Fault::Barrier(1) => {
				assert!(matches!(error, Error::Append(DurableJournalError::Sync(_))));
				INTENT
			}
			_ => unreachable!(),
		};
		assert!(native.borrow().window.is_none());
		assert_eq!(
			native.borrow().cursor.get_ref().as_slice(),
			&fixture.history[..kept]
		);
		assert!(matches!(
			journal.append_intent(forbidden),
			Err(Error::Retired)
		));
	}
}

#[test]
fn managed_writer_requires_real_eof_and_semantic_readback_after_barrier() {
	let fixture = Fixture::independent();
	for fault in [
		Fault::CorruptAtBarrier,
		Fault::ExtraByteAfterBarrier,
		Fault::RestoreAfterBarrier,
	] {
		let (segment, native) = Segment::scripted(&fixture.history[..ORIGIN]);
		let mut journal = ManagedActionJournal::open(segment, fixture.selection()).unwrap();
		native.borrow_mut().fault = fault;
		let error = journal
			.append_intent(|window| Guard::enter(&native, window))
			.unwrap_err();
		match fault {
			Fault::CorruptAtBarrier => {
				assert!(matches!(error, Error::AfterAppend(Readback::Replay(_))))
			}
			Fault::ExtraByteAfterBarrier => assert!(matches!(
				error, Error::AfterAppend(Readback::Journal(DurableJournalError::TrailingSuffixData { offset }))
					if offset == INTENT as u64
			)),
			Fault::RestoreAfterBarrier => assert!(matches!(
				error, Error::AfterAppend(Readback::Journal(DurableJournalError::UnexpectedCursor { expected, actual }))
					if expected == INTENT as u64 && actual + 1 == expected
			)),
			_ => unreachable!(),
		}
		assert_eq!(native.borrow().syncs, 1);
		assert_eq!(native.borrow().cursor.get_ref().len(), INTENT);
		assert!(matches!(
			journal.append_intent(forbidden),
			Err(Error::Retired)
		));
		assert!(matches!(journal.recheck_intent(), Err(Error::Phase)));
	}
}

#[test]
fn managed_writer_shares_read_interruption_allowance_through_eof_probe() {
	let fixture = Fixture::independent();
	for at_eof in [8, 9] {
		let (segment, native) = Segment::scripted(&fixture.history[..ORIGIN]);
		let mut journal = ManagedActionJournal::open(segment, fixture.selection()).unwrap();
		native.borrow_mut().fault = Fault::ReadInterruptions { at_eof };
		let result = journal.append_intent(|window| Guard::enter(&native, window));
		assert_eq!(native.borrow().eof_interruptions, at_eof);
		if at_eof == 8 {
			assert_eq!(result.unwrap().boundary().extent(), INTENT as u64);
		} else {
			assert!(matches!(
				result,
				Err(Error::AfterAppend(Readback::Read { offset, source }))
					if offset == INTENT as u64 && source.kind() == io::ErrorKind::Interrupted
			));
			assert!(matches!(
				journal.append_intent(forbidden),
				Err(Error::Retired)
			));
		}
	}
}

#[test]
fn managed_writer_shares_write_budget_across_progress_and_refreshes_per_frame() {
	let fixture = Fixture::independent();
	for after_prefix in [8, 9] {
		let (segment, native) = Segment::scripted(&fixture.history[..ORIGIN]);
		let mut journal = ManagedActionJournal::open(segment, fixture.selection()).unwrap();
		native.borrow_mut().fault = Fault::WriteInterruptions { after_prefix };
		let result = journal.append_intent(|window| Guard::enter(&native, window));
		assert_eq!(native.borrow().writes_interrupted, [8, after_prefix]);
		if after_prefix == 8 {
			assert_eq!(result.unwrap().boundary().extent(), INTENT as u64);
			native.borrow_mut().reset_write_fault_progress();
			journal
				.append_observed(Fixture::observed(), |window| Guard::enter(&native, window))
				.unwrap();
			assert_eq!(native.borrow().writes_interrupted, [8, 8]);
			assert_eq!(
				native.borrow().cursor.get_ref().as_slice(),
				fixture.history.as_slice()
			);
		} else {
			let Err(Error::Append(DurableJournalError::Frame(FrameWriteError::Io(error)))) = result
			else {
				panic!("expected terminal interrupted write failure");
			};
			assert_eq!(error.kind(), io::ErrorKind::Other);
			let stopped = error
				.get_ref()
				.unwrap()
				.downcast_ref::<ManagedActionWriteInterruption>()
				.unwrap();
			assert_eq!(stopped.offset(), ORIGIN as u64 + 3);
			assert_eq!(stopped.remaining(), 53);
			let original = stopped
				.source()
				.unwrap()
				.downcast_ref::<io::Error>()
				.unwrap();
			assert_eq!(original.kind(), io::ErrorKind::Interrupted);
			assert_eq!(
				native.borrow().cursor.get_ref().as_slice(),
				&fixture.history[..ORIGIN + 3]
			);
			assert_eq!(native.borrow().syncs, 0);
			assert!(matches!(
				journal.append_intent(forbidden),
				Err(Error::Retired)
			));
		}
	}
}

#[test]
fn managed_writer_retires_held_intent_on_failed_fresh_check_or_closeout() {
	let fixture = Fixture::independent();
	for late_change in [false, true] {
		let (segment, native) = Segment::scripted(&fixture.history[..ORIGIN]);
		let mut journal = ManagedActionJournal::open(segment, fixture.selection()).unwrap();
		assert_eq!(
			journal
				.append_intent(|window| Guard::enter(&native, window))
				.unwrap()
				.boundary()
				.extent(),
			INTENT as u64,
		);
		if late_change {
			native.borrow_mut().cursor.get_mut()[ORIGIN + 56 + 4] ^= 1;
			assert!(matches!(
				journal.recheck_intent(),
				Err(Error::BeforeAppend(Readback::Replay(_)))
			));
			assert!(matches!(
				journal.append_observed(Fixture::observed(), forbidden),
				Err(Error::Retired)
			));
		} else {
			native.borrow_mut().fault = Fault::Barrier(2);
			assert!(matches!(
				journal
					.append_observed(Fixture::observed(), |window| Guard::enter(&native, window)),
				Err(Error::Append(DurableJournalError::Sync(_)))
			));
			assert_eq!(
				native.borrow().cursor.get_ref().as_slice(),
				fixture.history.as_slice()
			);
		}
		assert!(matches!(journal.recheck_intent(), Err(Error::Retired)));
	}
}
