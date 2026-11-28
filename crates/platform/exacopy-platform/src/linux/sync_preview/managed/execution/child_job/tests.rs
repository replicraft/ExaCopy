use std::fs::{File, FileTimes};
use std::io::Write as _;
use std::time::{Duration, UNIX_EPOCH};

use exacopy_endpoint::ReadView as _;
use exacopy_endpoint::linux_copy::CopySourceRoot as _;
use exacopy_endpoint::linux_staging::StagingSource as _;

use super::*;
use crate::linux::{NamedReadView, ReadRoot};
use crate::scratch::Scratch;

const SURVIVOR: &str = "managed-child-survivor";

fn timed_survivor(scratch: &Scratch) -> File {
	let mut file = File::create(scratch.path(SURVIVOR)).expect("create owned survivor");
	file.write_all(b"contents").expect("write owned survivor");
	file.set_times(
		FileTimes::new()
			.set_accessed(UNIX_EPOCH + Duration::from_secs(100))
			.set_modified(UNIX_EPOCH + Duration::from_secs(200)),
	)
	.expect("set times before capturing the held observation");
	file
}

#[test]
fn managed_child_scope_allows_atime_only_and_refuses_other_subject_changes() {
	let scratch = Scratch::new();
	let file = timed_survivor(&scratch);
	let initial = fs::fstat(&file).expect("read original fixture stat");
	let original = SourceObservation::capture(&initial).expect("capture original source");
	let mut after = initial;
	after.st_atime += 1;
	let read = SourceObservation::capture(&after).expect("capture atime-only change");
	assert_ne!(read.accessed_at(), original.accessed_at());
	check_subjects(original, Some(read), None).expect("allow an atime-only delta");

	after.st_mtime += 1;
	let edited = SourceObservation::capture(&after).expect("capture mtime change");
	assert!(check_subjects(original, Some(edited), None).is_err());
	after = initial;
	after.st_ctime += 1;
	let changed = SourceObservation::capture(&after).expect("capture ctime change");
	assert!(check_subjects(original, Some(changed), None).is_err());
	assert!(check_subjects(original, None, None).is_err());
	assert!(check_subjects(original, Some(read), Some(read)).is_err());
}

#[test]
#[ignore = "requires an owned Linux fixture on an atime-updating mount"]
fn managed_child_normal_read_advances_atime_without_changing_staged_metadata() {
	let scratch = Scratch::new();
	let file = timed_survivor(&scratch);
	let root = ReadRoot::from_directory(scratch.open()).expect("hold source root");
	let name = UnixComponent::new(SURVIVOR.as_bytes()).expect("select source name");
	let view = NamedReadView::open(&root, name).expect("hold named survivor");
	let original = view.metadata();
	let root_adapter = ManagedCopySourceRoot::new(&view);
	let staged = root_adapter
		.open_regular(name)
		.expect("borrow the original source");
	let mut bytes = [0; 8];
	staged
		.read_exact_at(0, &mut bytes)
		.expect("read the original by its held view");
	assert_eq!(&bytes, b"contents");

	let actual = fs::fstat(&file).expect("observe fixture after ordinary read");
	let observed = SourceObservation::capture(&actual).expect("capture current source");
	assert_ne!(
		observed.accessed_at(),
		original.accessed_at(),
		"atime must advance"
	);
	check_subjects(original, Some(observed), None).expect("admit unchanged source");
	assert_eq!(staged.metadata().accessed_at(), original.accessed_at());
}

#[test]
fn managed_child_inventory_accepts_only_the_original_job_delta() {
	let job = UnixComponent::new(b"job").unwrap();
	let before = Inventory::from([(b"\xff".to_vec(), 51)]);
	assert!(exact_new_child(
		&before,
		Inventory::from([(b"\xff".to_vec(), 51), (b"job".to_vec(), 60)]),
		job,
		60
	));
	assert!(!exact_new_child(
		&before,
		Inventory::from([(b"\xff".to_vec(), 51), (b"job".to_vec(), 61)]),
		job,
		60
	));
	assert!(!exact_new_child(
		&before,
		Inventory::from([
			(b"\xff".to_vec(), 51),
			(b"job".to_vec(), 60),
			(b"alien".to_vec(), 99)
		]),
		job,
		60
	));
	assert!(!exact_new_child(
		&before,
		Inventory::from([(b"\xff".to_vec(), 55), (b"job".to_vec(), 60)]),
		job,
		60
	));
}

#[test]
fn creation_gate_can_observe_original_custody_before_submission_only() {
	assert_eq!(
		Phase::Prepared.readback().unwrap(),
		ScopeReadback::BeforeCreate
	);
	assert_eq!(
		Phase::CheckingCreate.readback().unwrap(),
		ScopeReadback::BeforeCreate
	);
	assert!(matches!(
		Phase::JobStarted.readback(),
		Err(StageError::IdentityChanged)
	));
	assert!(matches!(
		Phase::Retired.readback(),
		Err(StageError::IdentityChanged)
	));
}
