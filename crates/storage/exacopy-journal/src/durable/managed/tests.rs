use std::io;

use super::{
	ManagedActionJournal, ManagedActionReadbackError as Readback, ManagedActionWriteError as Error,
};
use crate::DurableJournalError;
use crate::frame::{ChainHead, FrameProblem, FrameReadError, FrameReader};
use crate::managed_action_records::ManagedActionRecordError;
use crate::managed_activation_claim::encode_managed_activation_claim;

mod faults;
mod fixture;

use fixture::{Event, Fixture, Guard, INTENT, ORIGIN, Segment, TERMINAL};

fn forbidden(_: super::PlannedAppendWindow) -> io::Result<()> {
	panic!("a refused transition reached effect admission");
}

#[test]
fn managed_writer_confirms_exact_literal_chain_on_the_same_segment() {
	let fixture = Fixture::independent();
	let (segment, native) = Segment::scripted(&fixture.history[..ORIGIN]);
	let mut journal = ManagedActionJournal::open(segment, fixture.selection()).unwrap();
	assert_eq!(native.borrow().syncs, 0);
	assert_eq!(native.borrow().events, [Event::Read, Event::Read]);
	assert!(matches!(
		journal.append_observed(Fixture::observed(), forbidden),
		Err(Error::Phase)
	));
	let intent = journal
		.append_intent(|window| Guard::enter(&native, window))
		.unwrap()
		.boundary();
	assert_eq!(intent.extent(), INTENT as u64);
	assert_eq!(intent.head().sequence(), 2);
	assert_eq!(
		intent.head().digest().as_slice(),
		&fixture.history[INTENT - 32..INTENT]
	);
	assert_eq!(journal.recheck_intent().unwrap().boundary(), intent);
	assert!(matches!(
		journal.append_intent(forbidden),
		Err(Error::Phase)
	));
	assert_eq!(native.borrow().syncs, 1);
	assert_eq!(
		native.borrow().cursor.get_ref().as_slice(),
		&fixture.history[..INTENT]
	);

	let observed = journal
		.append_observed(Fixture::observed(), |window| Guard::enter(&native, window))
		.unwrap();
	assert_eq!(observed.extent(), TERMINAL as u64);
	assert_eq!(observed.head().sequence(), 3);
	assert_eq!(
		observed.head().digest().as_slice(),
		&fixture.history[TERMINAL - 32..]
	);
	assert!(matches!(journal.recheck_intent(), Err(Error::Phase)));
	assert!(matches!(
		journal.append_observed(Fixture::observed(), forbidden),
		Err(Error::Phase)
	));
	let native = native.borrow();
	assert_eq!(
		native.cursor.get_ref().as_slice(),
		fixture.history.as_slice()
	);
	assert_eq!(native.cursor.position(), TERMINAL as u64);
	assert_eq!(native.syncs, 2);
	let effects: Vec<_> = native
		.events
		.iter()
		.copied()
		.filter(|event| *event != Event::Read)
		.collect();
	assert_eq!(
		effects,
		[
			Event::Enter,
			Event::Write,
			Event::Write,
			Event::Write,
			Event::Write,
			Event::Sync,
			Event::Leave
		]
		.repeat(2),
	);
	let mut ordinary = FrameReader::new(native.cursor.get_ref().as_slice(), ChainHead::start());
	assert!(matches!(
		ordinary.next_frame(),
		Err(FrameReadError::Corrupt {
			problem: FrameProblem::UnsupportedKind(45),
			..
		})
	));
}

#[test]
fn managed_writer_accepts_only_exact_origin_and_its_independent_claim() {
	let fixture = Fixture::independent();
	let (segment, check) = Segment::scripted(&fixture.history[..INTENT]);
	assert!(matches!(
		ManagedActionJournal::open(segment, fixture.selection()),
		Err(Error::BeforeAppend(Readback::Journal(DurableJournalError::UnexpectedLength {
			expected, actual
		}))) if expected == ORIGIN as u64 && actual == INTENT as u64
	));
	assert!(check.borrow().events.is_empty());

	let mut foreign = fixture.expected_claim.clone();
	foreign.action[0] ^= 1;
	let foreign_bytes = encode_managed_activation_claim(&foreign).unwrap();
	let mut selection = fixture.selection();
	selection.claim_bytes = &foreign_bytes;
	selection.expected_claim = &foreign;
	let (segment, check) = Segment::scripted(&fixture.history[..ORIGIN]);
	assert!(matches!(
		ManagedActionJournal::open(segment, selection),
		Err(Error::Record(ManagedActionRecordError::ClaimOrigin))
	));
	assert!(check.borrow().events.is_empty());

	let (segment, _) = Segment::scripted(&fixture.history[..ORIGIN]);
	let mut selection = fixture.selection();
	selection.prepared.head = ChainHead::after(1, [9; 32]).unwrap();
	let mut matching_claim = fixture.expected_claim.clone();
	matching_claim.prepared = selection.prepared;
	let matching_bytes = encode_managed_activation_claim(&matching_claim).unwrap();
	selection.claim_bytes = &matching_bytes;
	selection.expected_claim = &matching_claim;
	assert!(matches!(
		ManagedActionJournal::open(segment, selection),
		Err(Error::BeforeAppend(Readback::Replay(_)))
	));
}

#[test]
fn managed_writer_rechecks_origin_before_admitting_first_append() {
	let fixture = Fixture::independent();
	let (segment, native) = Segment::scripted(&fixture.history[..ORIGIN]);
	let mut journal = ManagedActionJournal::open(segment, fixture.selection()).unwrap();
	native.borrow_mut().cursor.get_mut()[100] ^= 1;
	assert!(matches!(
		journal.append_intent(forbidden),
		Err(Error::BeforeAppend(Readback::Replay(_)))
	));
	assert!(matches!(
		journal.append_intent(forbidden),
		Err(Error::Retired)
	));
	assert_eq!(native.borrow().syncs, 0);
	assert_eq!(native.borrow().cursor.get_ref().len(), ORIGIN);
}

#[test]
fn managed_writer_derives_native_window_from_selected_canonical_name_width() {
	use exacopy_endpoint::UnixComponent;

	let fixture = Fixture::independent();
	let mut selection = fixture.selection();
	selection.source.name = UnixComponent::new(b"x").unwrap();
	let (segment, native) = Segment::scripted(&fixture.history[..ORIGIN]);
	let mut journal = ManagedActionJournal::open(segment, selection).unwrap();
	let intent = journal
		.append_intent(|window| {
			assert_eq!(window.frame_bytes(), 220);
			Guard::enter_at(&native, window, 652)
		})
		.unwrap();
	assert_eq!(intent.boundary().extent(), 652);
	assert_eq!(native.borrow().cursor.position(), 652);
	assert!(native.borrow().window.is_none());
}

#[test]
fn managed_writer_refuses_a_different_native_window_before_first_write() {
	let fixture = Fixture::independent();
	let (segment, native) = Segment::scripted(&fixture.history[..ORIGIN]);
	let mut journal = ManagedActionJournal::open(segment, fixture.selection()).unwrap();
	let error = journal
		.append_intent(|window| Guard::enter_at(&native, window, INTENT as u64 - 1))
		.unwrap_err();
	assert!(matches!(
		error,
		Error::Append(DurableJournalError::Admission(_))
	));
	assert!(matches!(
		journal.append_intent(forbidden),
		Err(Error::Retired)
	));
	let native = native.borrow();
	assert_eq!(
		native.cursor.get_ref().as_slice(),
		&fixture.history[..ORIGIN]
	);
	assert_eq!(native.cursor.position(), ORIGIN as u64);
	assert_eq!(native.syncs, 0);
	assert_eq!(native.events, [Event::Read; 4]);
	assert!(native.window.is_none());
}
