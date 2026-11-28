use std::fs::File;
use std::io;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::Path;

use exacopy_endpoint::UnixComponent;
use exacopy_model::SyncSide;

use super::{
	Error, HeldActionSlot, PreparedActionSlotSelection, PreparedManagedActionView,
	check_slot_roles, mount_id, open_child,
};
use crate::linux::sync_profile_store::pin::{Pin, SelectedPin};
use crate::linux::{
	ManagedSyncExpectedObject, ManagedSyncNativeScope, ProcessCrashEligibility,
	ProcessCrashEnvironment, ProcessCrashProfileError, SyncPreviewEntry, SyncPreviewRoots,
	SyncProfileStoreError, SyncProfileStoreRecord,
	job::managed_apply::ManagedDestination,
	named_read::ManagedCopySourceRoot,
	sync_preview::{inventory, names, unique_mount_id},
};
use crate::linux::{ManagedSyncPreviewPair, SyncHistoryLocation, SyncProfileHistory};

mod claim;
mod parent;
pub use parent::{ExpectedParentSubstrate, ParentSubstrate};
mod segment;

pub use claim::{ClaimAdmission, ClaimEffect, ClaimError, SpentAction};
pub(in crate::linux) use segment::NativeIntentReadback;
pub use segment::{
	Boundary, ConfirmedChildGate, FrameControl, FrameGuard, FrameKind, FrameWindow, ManagedSegment,
};

const SELECTOR: &[u8] = b"managed.current";
const PARENT_QUALIFICATION: &[u8] = b"managed-parent.qualification";
const MARKER: &[u8] = b"activation.claim";
const MAX_SCOPE_RECORD_BYTES: usize = 4096;
const ORIGIN_BYTES: usize = 432;
const CLAIM_BYTES: usize = 496;
const MAX_LEDGER_BYTES: u64 = 1149;

/// Independently selected locations and exact role expectations for one managed action.
pub struct MutableScopeRequest<'a> {
	/// Expected common parent, ordered live roots, and reviewed direct subject.
	pub pair: ManagedSyncNativeScope<'a>,
	/// Path used to bind the original managed history root.
	pub history_path: &'a Path,
	/// Expected native identity of the managed history root.
	pub history: ManagedSyncExpectedObject,
	/// Selected pre-existing action slot and prepared ledger.
	pub slot: PreparedActionSlotSelection<'a>,
	/// Expected fixed current-selector inode.
	pub selector: ManagedSyncExpectedObject,
	/// Independently selected extent of the fixed current-selector record.
	pub selector_extent: NonZeroUsize,
	/// Expected fixed parent-qualification inode.
	pub parent_qualification: ManagedSyncExpectedObject,
	/// Independently selected extent of the parent qualification record.
	pub parent_qualification_extent: NonZeroUsize,
	/// Side holding the surviving original source.
	pub side: SyncSide,
	/// Exact name selected for the child job.
	pub job: UnixComponent<'a>,
}

/// Lexically held native preparation for one trusted application invocation.
pub struct MutableActionScope<'held> {
	slot: &'held HeldActionSlot<'held, 'held, 'held, 'held>,
	source: &'held ManagedCopySourceRoot<'held, 'held>,
	preview: &'held ManagedSyncPreviewPair<'held, 'held>,
	destination: &'held ManagedDestination<'held, 'held>,
	parent: File,
	selector: Pin,
	selector_bytes: Vec<u8>,
	parent_qualification: Pin,
	parent_qualification_bytes: Vec<u8>,
}

impl SyncProfileStoreRecord<'_> {
	fn recheck_execution_policy(&self) -> Result<(), SyncProfileStoreError> {
		self.store.recheck()?;
		let mut checked = vec![0; self.bytes.len()];
		self.pin.read_execution_policy(&self.lease, &mut checked)?;
		if self.bytes != checked {
			return Err(SyncProfileStoreError::Changed);
		}
		self.store.recheck()
	}

	// Only the trusted application bridge may consume this scope. The type
	// itself represents custody and does not authenticate an activation.
	/// Lends the original prepared scope and source/destination adapters to trusted application composition.
	///
	/// The application authenticates independent selection, deployment evidence and
	/// activation before using any scoped effect. This entry binds native custody.
	///
	/// # Errors
	///
	/// Refuses unsupported, occupied, changed, aliased or unbound native roles.
	pub fn with_mutable_action_scope<R, E>(
		&self,
		request: MutableScopeRequest<'_>,
		run: impl for<'held> FnOnce(
			MutableActionScope<'held>,
			&'held ManagedCopySourceRoot<'held, 'held>,
			&'held ManagedDestination<'held, 'held>,
		) -> Result<R, E>,
	) -> Result<R, E>
	where
		E: From<Error>,
	{
		if request.selector_extent.get() > MAX_SCOPE_RECORD_BYTES
			|| request.parent_qualification_extent.get() > MAX_SCOPE_RECORD_BYTES
			|| request.slot.extent.get() != ORIGIN_BYTES
			|| request.slot.limit.get() < MAX_LEDGER_BYTES as usize
			|| request.slot.ordinary_mount != request.pair.ordinary_mount
			|| request.slot.unique_mount != request.pair.unique_mount
		{
			return Err(Error::Bounds.into());
		}
		self.recheck_execution_policy().map_err(Error::Policy)?;
		same_mount(
			&self.lease,
			request.slot.ordinary_mount,
			request.slot.unique_mount,
		)
		.map_err(Error::Scope)?;
		let parent_qualification = Pin::open_selected(
			&self.lease,
			PARENT_QUALIFICATION,
			request.pair.uid.get(),
			request.slot.ordinary_mount.get(),
			SelectedPin {
				identity: request.parent_qualification,
				extent: request.parent_qualification_extent.get(),
				unique_mount: request.slot.unique_mount,
			},
		)
		.map_err(Error::Scope)?;
		if parent_qualification.stamp.group() != request.pair.gid.get() {
			return Err(Error::Scope(SyncProfileStoreError::Unprotected).into());
		}
		let mut parent_qualification_bytes = vec![0; request.parent_qualification_extent.get()];
		read_fixed_role(
			&parent_qualification,
			&self.lease,
			PARENT_QUALIFICATION,
			request.slot.unique_mount,
			&mut parent_qualification_bytes,
		)
		.map_err(Error::Scope)?;

		let roots = SyncPreviewRoots::open(
			request.pair.parent_path,
			request.pair.roots.map(|root| root.name),
		)
		.map_err(Error::Roots)?;
		let pair = roots
			.acquire_managed_preparation_lease(request.pair)
			.map_err(Error::Pair)?;
		let parent = pair.duplicate_locked_parent().map_err(Error::Pair)?;
		let history = self
			.open_history(request.history_path)
			.map_err(Error::Policy)?;
		if !request.history.matches(history.read_root().identity()) {
			return Err(Error::Scope(SyncProfileStoreError::Changed).into());
		}
		for file in [&parent, history.read_root().directory()] {
			same_mount(file, request.slot.ordinary_mount, request.slot.unique_mount)
				.map_err(Error::Scope)?;
		}
		let slot = self.open_action_slot_with(
			&history,
			&pair,
			request.slot,
			Self::recheck_execution_policy,
		)?;
		let selector = Pin::open_selected(
			&parent,
			SELECTOR,
			request.pair.uid.get(),
			request.slot.ordinary_mount.get(),
			SelectedPin {
				identity: request.selector,
				extent: request.selector_extent.get(),
				unique_mount: request.slot.unique_mount,
			},
		)
		.map_err(Error::Scope)?;
		if selector.stamp.group() != request.pair.gid.get() {
			return Err(Error::Scope(SyncProfileStoreError::Unprotected).into());
		}
		let mut selector_bytes = vec![0; request.selector_extent.get()];
		read_fixed_role(
			&selector,
			&parent,
			SELECTOR,
			request.slot.unique_mount,
			&mut selector_bytes,
		)
		.map_err(Error::Scope)?;

		let qualification_id = parent_qualification.stamp.identity;
		if [
			self.pin.stamp.identity,
			selector.stamp.identity,
			slot.segment.stamp.identity,
		]
		.contains(&qualification_id)
		{
			return Err(Error::Scope(SyncProfileStoreError::OverlappingRoles).into());
		}
		let observed = pair.observe().map_err(Error::Pair)?;
		if observed.entries().into_iter().any(|entry| {
			matches!(
				entry, SyncPreviewEntry::Present(file) if file.identity() == qualification_id
			)
		}) {
			return Err(Error::Scope(SyncProfileStoreError::OverlappingRoles).into());
		}
		let (source, destination) = pair
			.prepare_child(&observed, request.side, request.job)
			.map_err(|cause| Error::Scope(io::Error::other(cause).into()))?;
		let context = MutableActionScope {
			slot: &slot,
			source: &source,
			preview: &observed,
			destination: &destination,
			parent,
			selector,
			selector_bytes,
			parent_qualification,
			parent_qualification_bytes,
		};
		context.check_prepared().map_err(Error::Scope)?;
		run(context, &source, &destination)
	}
}

impl<'held> MutableActionScope<'held> {
	// The app's image-first check calls this aperture with independently
	// selected environment evidence. The returned verifier borrows the exact
	// original holders, so it can survive consuming this scope into spend.
	/// Checks the existing child process-crash profile on the actual original roots.
	///
	/// # Errors
	///
	/// Refuses unsupported child environments or changed prepared custody.
	pub fn admit_child_process_crash(
		&self,
		expected: ProcessCrashEnvironment,
	) -> Result<ProcessCrashEligibility<'held>, ProcessCrashProfileError> {
		let scope_error = |cause| ProcessCrashProfileError::Io(io::Error::other(cause));
		self.check_prepared().map_err(scope_error)?;
		let eligible = self
			.destination
			.admit_child_process_crash(self.source, expected)?;
		self.check_prepared().map_err(scope_error)?;
		Ok(eligible)
	}

	// Historical inspection borrows the original profiled objects. These
	// observations are for the prepared phase, before consuming the scope.
	/// Borrows the original held history root.
	#[must_use]
	pub fn history(&self) -> &'held SyncProfileHistory {
		self.slot.history
	}

	/// Checks the original scope and prepared segment.
	///
	/// # Errors
	///
	/// Refuses a changed or unsupported original role.
	pub fn recheck_prepared_scope(&self) -> Result<(), Error> {
		self.check_prepared().map_err(Error::Scope)
	}

	/// Returns the original ordered history-root observations.
	///
	/// # Errors
	///
	/// Refuses changed prepared custody or live-root names.
	pub fn recheck_history_roots(&self) -> Result<[SyncHistoryLocation<'held>; 2], Error> {
		self.recheck_prepared_scope()?;
		self.slot.pair.recheck_roots().map_err(Error::Pair)
	}

	/// Borrows the same source and absence observations used by the child adapters.
	///
	/// # Errors
	///
	/// Refuses changed or unbound source or target observations.
	pub fn observe_original_pair(
		&self,
	) -> Result<&'held ManagedSyncPreviewPair<'held, 'held>, Error> {
		self.recheck_prepared_scope()?;
		// Reuse the exact retained subject and absence observation that
		// already furnished the checked source and destination adapters.
		self.preview
			.recheck_history_subjects()
			.map_err(Error::Pair)?;
		Ok(self.preview)
	}

	/// Returns the literal prepared snapshot of the fixed current selector.
	#[must_use]
	pub fn selector_bytes(&self) -> &[u8] {
		&self.selector_bytes
	}

	/// Returns the fixed original parent qualification record bytes after recheck.
	///
	/// # Errors
	///
	/// Refuses a changed original record or scope.
	pub fn parent_qualification_bytes(&self) -> Result<&[u8], SyncProfileStoreError> {
		self.check_scope()?;
		Ok(&self.parent_qualification_bytes)
	}

	/// Reads the original prepared segment into the exact-sized buffer and verifies EOF.
	///
	/// # Errors
	///
	/// Refuses a changed segment or original prepared scope.
	pub fn read_origin(
		&self,
		output: &mut [u8; ORIGIN_BYTES],
	) -> Result<(), SyncProfileStoreError> {
		self.check_prepared()?;
		self.slot.segment.read_selected(
			&self.slot.directory,
			self.slot.selection.unique_mount,
			output,
		)?;
		self.check_prepared()
	}

	/// Returns prepared native role observations for trusted policy matching.
	///
	/// # Errors
	///
	/// Refuses any changed prepared scope.
	pub fn role_facts(&self) -> Result<super::PreparedActionRoleFacts<'_>, Error> {
		// Use the bounded execution check around the shared native-role observation.
		self.check_prepared().map_err(Error::Scope)?;
		let facts = PreparedManagedActionView::from_slot_for_execution(self.slot)
			.native_facts_using(|| self.check_prepared().map_err(Error::Scope))?;
		Ok(facts)
	}

	fn check_prepared(&self) -> Result<(), SyncProfileStoreError> {
		self.check_scope()?;
		self.slot
			.segment
			.check_selected(&self.slot.directory, self.slot.selection.unique_mount)
	}

	fn check_scope(&self) -> Result<(), SyncProfileStoreError> {
		self.slot.record.recheck_execution_policy()?;
		self.destination
			.recheck_execution()
			.map_err(io::Error::other)?;
		check_slot_roles(
			self.slot.record,
			self.slot.history,
			self.slot.pair,
			self.slot.selection,
			&self.slot.directory,
			self.slot.stamp,
		)
		.map_err(io::Error::other)?;
		let mount = self.slot.selection.unique_mount;
		check_fixed_role(
			&self.selector,
			&self.parent,
			SELECTOR,
			mount,
			&self.selector_bytes,
		)?;
		check_fixed_role(
			&self.parent_qualification,
			&self.slot.record.lease,
			PARENT_QUALIFICATION,
			mount,
			&self.parent_qualification_bytes,
		)?;
		self.destination
			.recheck_execution()
			.map_err(io::Error::other)?;
		self.slot.record.recheck_execution_policy()
	}
}

impl Drop for MutableActionScope<'_> {
	fn drop(&mut self) {
		self.destination.retire_execution();
	}
}

// Both callers choose their native role from fixed internal components.
fn read_fixed_role(
	pin: &Pin,
	parent: &File,
	name: &[u8],
	mount: NonZeroU64,
	output: &mut [u8],
) -> Result<(), SyncProfileStoreError> {
	let name = UnixComponent::new(name).expect("fixed action scope component");
	names::confirm(parent, name, Some(pin.stamp.identity)).map_err(io::Error::other)?;
	pin.read_selected(parent, mount, output)?;
	names::confirm(parent, name, Some(pin.stamp.identity)).map_err(io::Error::other)?;
	Ok(())
}

fn check_fixed_role(
	pin: &Pin,
	parent: &File,
	name: &[u8],
	mount: NonZeroU64,
	expected: &[u8],
) -> Result<(), SyncProfileStoreError> {
	let mut scratch = [0; MAX_SCOPE_RECORD_BYTES];
	let checked = &mut scratch[..expected.len()];
	read_fixed_role(pin, parent, name, mount, checked)?;
	if checked != expected {
		return Err(SyncProfileStoreError::Changed);
	}
	Ok(())
}

fn same_mount(
	file: &File,
	ordinary: NonZeroU64,
	unique: NonZeroU64,
) -> Result<(), SyncProfileStoreError> {
	if mount_id(file)? != ordinary.get()
		|| unique_mount_id(file).map_err(io::Error::other)? != unique
	{
		return Err(SyncProfileStoreError::Changed);
	}
	Ok(())
}
