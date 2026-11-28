use std::fs::{self, DirBuilder, File};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::PathBuf;

use super::{NamedReadView, ReadError, ReadRoot, ReadView, UnixComponent};

#[cfg(feature = "experimental-linux-managed-create-new")]
use super::ManagedCopySourceRoot;
#[cfg(feature = "experimental-linux-managed-create-new")]
use exacopy_endpoint::linux_apply::ExactSourceRoot as _;
#[cfg(feature = "experimental-linux-managed-create-new")]
use exacopy_endpoint::linux_copy::CopySourceRoot as _;

#[test]
fn recheck_distinguishes_a_changed_source_from_a_rebound_name() {
	let scratch = Scratch::create();
	let selected = scratch.0.join("selected");
	fs::write(&selected, b"held file").unwrap();
	let root = ReadRoot::from_directory(File::open(&scratch.0).unwrap()).unwrap();
	let name = UnixComponent::new(b"selected").unwrap();
	let view = NamedReadView::open(&root, name).unwrap();
	view.recheck_observation().unwrap();
	#[cfg(feature = "experimental-linux-managed-create-new")]
	let (adapter, actual) = {
		let adapter = ManagedCopySourceRoot::new(&view);
		let actual = adapter.open_regular(name).unwrap();
		let mut buffer = [0; 9];
		actual.read_exact_at(0, &mut buffer).unwrap();
		assert_eq!(&buffer, b"held file");
		(adapter, actual)
	};

	fs::write(&selected, b"modified and longer").unwrap();
	assert!(matches!(
		view.recheck_observation(),
		Err(ReadError::SourceChanged)
	));

	let replacement = scratch.0.join("replacement");
	fs::write(&replacement, b"held file").unwrap();
	fs::rename(&replacement, &selected).unwrap();
	assert!(matches!(
		view.recheck_observation(),
		Err(ReadError::IdentityChanged)
	));
	#[cfg(feature = "experimental-linux-managed-create-new")]
	{
		assert!(matches!(
			adapter.open_regular(name),
			Err(ReadError::IdentityChanged)
		));
		assert!(matches!(
			adapter.recheck_exact_regular_name(name, &actual),
			Err(ReadError::IdentityChanged)
		));
	}
	assert_eq!(fs::read(selected).unwrap(), b"held file");
}

struct Scratch(PathBuf);

impl Scratch {
	fn create() -> Self {
		let name = format!("exacopy-named-read-{}", std::process::id());
		let path = std::env::temp_dir().join(name);
		DirBuilder::new().mode(0o700).create(&path).unwrap();
		Self(path)
	}
}

impl Drop for Scratch {
	fn drop(&mut self) {
		let _ = fs::remove_dir_all(&self.0);
	}
}

#[path = "../../../tests/unit/named_read.rs"]
mod coverage;
