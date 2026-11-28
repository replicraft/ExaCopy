use std::cell::RefCell;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::rc::Rc;

use exacopy_endpoint::{JournalFileBarrier, JournalSegment, UnixComponent};
use exacopy_model::{RegularFileEvidence, SyncSide};

use super::super::{ManagedActionJournalSelection, PlannedAppendWindow};
use crate::frame::{ChainHead, FrameKind};
use crate::managed_action_prepared::ManagedActionPrepared;
use crate::managed_action_records::{ManagedActionObserved, ManagedActionSource};
use crate::managed_activation_claim::{
	ManagedActivationChild, ManagedActivationClaim, ManagedActivationPrepared,
};
use crate::{
	ApprovedPublicPlanDigest, JournalEntryId, JournalEpoch, JournalJobId, LinuxFileIdentity,
	OwnerDigest, OwnerProfileId, PublicPlanEntryId,
};

pub const ORIGIN: usize = 432;
pub const INTENT: usize = 906;
pub const TERMINAL: usize = 1149;
const HISTORY_HEX: &str =
	include_str!("../../../../verification/managed_action_records/history.hex");
const CLAIM_HEX: &str = include_str!("../../../../verification/managed_action_records/claim.hex");
const HEAD_HEX: &str =
	include_str!("../../../../verification/managed_action_prepared/frame-head.hex");
const NAME: [u8; 255] = {
	let mut bytes = [b'v'; 255];
	bytes[254] = 0xff;
	bytes
};

pub struct Fixture {
	pub history: [u8; TERMINAL],
	pub claim_bytes: [u8; 496],
	pub origin: ManagedActionPrepared,
	pub expected_claim: ManagedActivationClaim,
}

impl Fixture {
	pub fn independent() -> Self {
		let origin = ManagedActionPrepared {
			enrollment: pattern(0x15),
			allocation: pattern(0x36),
			profile: OwnerProfileId::from_bytes(pattern(0x57)).unwrap(),
			pair: hex("0186a634128e7aec9c6742a66e10b2cd"),
			predecessor_generation: 1,
			predecessor_root: pattern(0x78),
			review_parent: pattern(0x99),
			reviewed_action: pattern(0xba),
			child: ManagedActivationChild {
				public_plan: ApprovedPublicPlanDigest::from_bytes(pattern(0xdb)),
				public_entry: PublicPlanEntryId::from_bytes(pattern(0xfc)).unwrap(),
				private_plan: pattern(0x1d),
				job: JournalJobId::from_bytes(hex("019a4019d27373d3a68140fc89725c12")).unwrap(),
				entry: JournalEntryId::from_bytes(pattern(0x3e)),
				epoch: JournalEpoch::new(0xa1b2_c3d4_e5f6_0718),
			},
			slot: pattern(0x5f),
			segment: pattern(0x80),
		};
		let expected_claim = ManagedActivationClaim {
			activation: pattern(0xd1),
			host_selection: pattern(0xe3),
			profile: origin.profile,
			pair: origin.pair,
			predecessor_generation: origin.predecessor_generation,
			predecessor_root: origin.predecessor_root,
			review_parent: origin.review_parent,
			execution_parent: pattern(0xf5),
			action: origin.reviewed_action,
			grant: pattern(0xb2),
			child: origin.child,
			slot: origin.slot,
			segment: origin.segment,
			prepared: ManagedActivationPrepared {
				head: ChainHead::after(1, hex(HEAD_HEX)).unwrap(),
				extent: ORIGIN as u64,
			},
		};
		Self {
			history: hex(HISTORY_HEX),
			claim_bytes: hex(CLAIM_HEX),
			origin,
			expected_claim,
		}
	}

	pub fn selection(&self) -> ManagedActionJournalSelection<'_, 'static> {
		ManagedActionJournalSelection {
			origin: &self.origin,
			prepared: self.expected_claim.prepared,
			claim_bytes: &self.claim_bytes,
			expected_claim: &self.expected_claim,
			source: ManagedActionSource {
				side: SyncSide::Right,
				identity: LinuxFileIdentity::new(0x1122_3344_5566_7788, 0x9911_2233_4455_6677),
				measured: RegularFileEvidence {
					byte_len: 0,
					content_digest: hex(concat!(
						"af1349b9f5f9a1a6a0404dea36dcc9499",
						"bcb25c9adc112b7cc9a93cae41f3262",
					)),
					required_metadata_digest: pattern(0x65),
				},
				name: UnixComponent::new(&NAME).unwrap(),
			},
		}
	}

	pub fn observed() -> ManagedActionObserved {
		ManagedActionObserved {
			owner: OwnerDigest::from_bytes(pattern(0x7d)),
			receipt_digest: pattern(0x89),
			receipt_bytes: 694,
			intent: ChainHead::after(17, pattern(0xab)).unwrap(),
			terminal: ChainHead::after(20, pattern(0xcd)).unwrap(),
		}
	}
}

fn hex<const N: usize>(input: &str) -> [u8; N] {
	let digits: Vec<_> = input
		.chars()
		.filter(|ch| !ch.is_ascii_whitespace())
		.collect();
	assert_eq!(digits.len(), 2 * N);
	std::array::from_fn(|index| {
		let high = digits[2 * index].to_digit(16).unwrap();
		let low = digits[2 * index + 1].to_digit(16).unwrap();
		u8::try_from(high * 16 + low).unwrap()
	})
}

fn pattern<const N: usize>(start: u8) -> [u8; N] {
	std::array::from_fn(|index| start.wrapping_add(7_u8.wrapping_mul(u8::try_from(index).unwrap())))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
	None,
	WriteAfterPrefix,
	WriteInterruptions { after_prefix: u8 },
	Barrier(u8),
	CorruptAtBarrier,
	ExtraByteAfterBarrier,
	RestoreAfterBarrier,
	ReadInterruptions { at_eof: u8 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
	Read,
	Write,
	Sync,
	Enter,
	Leave,
}

pub struct Segment {
	state: Rc<RefCell<SegmentState>>,
}

pub struct SegmentState {
	pub cursor: Cursor<Vec<u8>>,
	pub events: Vec<Event>,
	pub fault: Fault,
	pub window: Option<PlannedAppendWindow>,
	pub syncs: u8,
	wrote_prefix: bool,
	pub writes_interrupted: [u8; 2],
	data_interruptions: u8,
	pub eof_interruptions: u8,
}

impl SegmentState {
	pub fn reset_write_fault_progress(&mut self) {
		self.wrote_prefix = false;
		self.writes_interrupted = [0; 2];
	}
}

impl Segment {
	pub fn scripted(bytes: &[u8]) -> (Self, Rc<RefCell<SegmentState>>) {
		let state = Rc::new(RefCell::new(SegmentState {
			cursor: Cursor::new(bytes.to_vec()),
			events: Vec::new(),
			fault: Fault::None,
			window: None,
			syncs: 0,
			wrote_prefix: false,
			writes_interrupted: [0; 2],
			data_interruptions: 0,
			eof_interruptions: 0,
		}));
		(
			Self {
				state: Rc::clone(&state),
			},
			state,
		)
	}
}

impl Read for Segment {
	fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
		let mut state = self.state.borrow_mut();
		assert!(state.window.is_none(), "guard must release before readback");
		state.events.push(Event::Read);
		let at_end = state.cursor.position() >= state.cursor.get_ref().len() as u64;
		if state.syncs != 0 {
			if state.fault == Fault::ExtraByteAfterBarrier && at_end {
				output[0] = 1;
				return Ok(1);
			}
			if let Fault::ReadInterruptions { at_eof } = state.fault {
				if at_end && state.eof_interruptions < at_eof {
					state.eof_interruptions += 1;
					return Err(io::ErrorKind::Interrupted.into());
				}
				if !at_end && state.data_interruptions < 8 {
					state.data_interruptions += 1;
					return Err(io::ErrorKind::Interrupted.into());
				}
				if state.cursor.position() == 0 {
					return state.cursor.read(&mut output[..1]);
				}
			}
		}
		state.cursor.read(output)
	}
}

impl Write for Segment {
	fn write(&mut self, input: &[u8]) -> io::Result<usize> {
		let mut state = self.state.borrow_mut();
		let window = state.window.expect("write without an armed window");
		let cursor = state.cursor.position();
		assert!(cursor >= window.start_extent());
		assert!(cursor + input.len() as u64 <= window.end_extent());
		state.events.push(Event::Write);
		if let Fault::WriteInterruptions { after_prefix } = state.fault {
			if !state.wrote_prefix {
				if state.writes_interrupted[0] < 8 {
					state.writes_interrupted[0] += 1;
					return Err(io::ErrorKind::Interrupted.into());
				}
				state.wrote_prefix = true;
				return state.cursor.write(&input[..3]);
			}
			if state.writes_interrupted[1] < after_prefix {
				state.writes_interrupted[1] += 1;
				return Err(io::ErrorKind::Interrupted.into());
			}
		}
		if state.fault == Fault::WriteAfterPrefix {
			if state.wrote_prefix {
				return Err(io::Error::other("scripted uncertain write"));
			}
			state.wrote_prefix = true;
			return state.cursor.write(&input[..3]);
		}
		state.cursor.write(input)
	}

	fn flush(&mut self) -> io::Result<()> {
		Ok(())
	}
}

impl Seek for Segment {
	fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
		let mut state = self.state.borrow_mut();
		if state.syncs != 0
			&& state.fault == Fault::RestoreAfterBarrier
			&& position == SeekFrom::Start(INTENT as u64)
		{
			return state.cursor.seek(SeekFrom::Start(INTENT as u64 - 1));
		}
		state.cursor.seek(position)
	}
}

impl JournalSegment for Segment {
	const BARRIER: JournalFileBarrier = JournalFileBarrier::SyncAll;

	fn regular_length(&self) -> io::Result<Option<u64>> {
		Ok(Some(self.state.borrow().cursor.get_ref().len() as u64))
	}

	fn sync(&self) -> io::Result<()> {
		let mut state = self.state.borrow_mut();
		let window = state.window.expect("sync without an armed window");
		assert_eq!(state.cursor.position(), window.end_extent());
		assert_eq!(state.cursor.get_ref().len() as u64, window.end_extent());
		state.events.push(Event::Sync);
		state.syncs += 1;
		if state.fault == Fault::Barrier(state.syncs) {
			return Err(io::Error::other("scripted barrier failure"));
		}
		if state.fault == Fault::CorruptAtBarrier {
			state.cursor.get_mut()[ORIGIN + 56 + 4] ^= 1;
		}
		Ok(())
	}
}

pub struct Guard(Rc<RefCell<SegmentState>>);

impl Guard {
	pub fn enter(
		state: &Rc<RefCell<SegmentState>>,
		window: PlannedAppendWindow,
	) -> io::Result<Self> {
		let end = if state.borrow().syncs == 0 {
			INTENT
		} else {
			TERMINAL
		};
		Self::enter_at(state, window, end as u64)
	}

	pub fn enter_at(
		state: &Rc<RefCell<SegmentState>>,
		window: PlannedAppendWindow,
		expected_end: u64,
	) -> io::Result<Self> {
		let mut native = state.borrow_mut();
		assert!(native.window.is_none());
		let golden = hex::<TERMINAL>(HISTORY_HEX);
		let (kind, sequence, start) = if native.syncs == 0 {
			(FrameKind::SyncActionIntent, 1, ORIGIN)
		} else {
			(FrameKind::SyncActionObserved, 2, INTENT)
		};
		let head = ChainHead::after(sequence, golden[start - 32..start].try_into().unwrap());
		if window.kind() != kind
			|| Some(window.start_head()) != head
			|| window.start_extent() != start as u64
			|| window.start_extent() != native.cursor.position()
			|| window.start_extent() != native.cursor.get_ref().len() as u64
			|| window.end_extent() != expected_end
			|| window.frame_bytes() != expected_end - start as u64
			|| window.claim().as_bytes().as_slice() != &golden[492..524]
		{
			return Err(io::Error::other("window differs from native selection"));
		}
		native.events.push(Event::Enter);
		native.window = Some(window);
		Ok(Self(Rc::clone(state)))
	}
}

impl Drop for Guard {
	fn drop(&mut self) {
		let mut state = self.0.borrow_mut();
		state.events.push(Event::Leave);
		assert!(state.window.take().is_some());
	}
}
