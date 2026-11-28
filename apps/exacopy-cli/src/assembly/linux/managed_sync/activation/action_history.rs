//! Read-only historical action observation under the original native custody.

use std::fmt;

use exacopy_journal::managed_action_prepared::{
	MANAGED_ACTION_PREPARED_FRAME_BYTES, ManagedActionPrepared,
};
use exacopy_journal::managed_action_records::{
	MAX_MANAGED_ACTION_HISTORY_BYTES, ManagedActionHistory, ManagedActionReplayError,
	ManagedActionSelection, match_managed_action_history,
};
use exacopy_journal::managed_activation_claim::ManagedActivationPrepared;
use exacopy_platform::linux::{PreparedActionSlotSelection, PreparedManagedActionError};

use super::super::ManagedSyncPreviewError;
use super::super::acknowledgement::with_acknowledgement;
use super::super::scope::{expected_native, expected_object, raw_path};
use super::{ApprovalProfile, decode, wire};

/// Independently retained expectations for reading one managed action segment.
pub struct ManagedActionHistorySelection<'input, 'name> {
	/// Exact acknowledged protected profile and policy.
	pub profile: ApprovalProfile<'input>,
	/// Native slot identities, mount facts, exact physical extent, and read ceiling.
	pub slot: PreparedActionSlotSelection<'input>,
	/// Exact originally selected allocation and role commitments.
	pub origin: &'input ManagedActionPrepared,
	/// Independently retained first-frame head and extent.
	pub prepared: ManagedActivationPrepared,
	/// Separately obtained claim bytes and independently verified historical expectations.
	///
	/// Required for successors. Their provenance is supplied by the caller, and the
	/// reader does not inspect a claim file or check current approval or child state.
	pub successor: Option<ManagedActionSelection<'input, 'name>>,
}

/// Refusal to observe the selected historical segment.
#[derive(Debug)]
#[non_exhaustive]
pub enum ManagedActionHistoryError {
	/// A physical extent or ceiling was outside the admitted history range.
	Bounds,
	/// The acknowledged profile, policy, or original native scope refused.
	Scope(ManagedSyncPreviewError),
	/// The actual native role projections or acknowledged policy did not match.
	Selection,
	/// Native custody, exact read, EOF, or postflight failed.
	Custody {
		/// Original native refusal.
		cause: PreparedManagedActionError,
		/// If replay also refused, its verified byte prefix remains diagnostic data.
		replay: Option<Box<ManagedActionReplayError>>,
	},
	/// The scoped read passed, but the logical records refused.
	Replay(ManagedActionReplayError),
}

impl From<ManagedSyncPreviewError> for ManagedActionHistoryError {
	fn from(cause: ManagedSyncPreviewError) -> Self {
		Self::Scope(cause)
	}
}

impl fmt::Display for ManagedActionHistoryError {
	fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Bounds => out.write_str("managed action history extent refused"),
			Self::Scope(cause) => fmt::Display::fmt(cause, out),
			Self::Selection => out.write_str("managed action history selection differs"),
			Self::Custody { cause, .. } => fmt::Display::fmt(cause, out),
			Self::Replay(cause) => fmt::Display::fmt(cause, out),
		}
	}
}

impl std::error::Error for ManagedActionHistoryError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			Self::Scope(cause) => Some(cause),
			Self::Custody { cause, .. } => Some(cause),
			Self::Replay(cause) => Some(cause),
			_ => None,
		}
	}
}

enum ScopeError {
	Selection,
	Native(PreparedManagedActionError),
}

impl From<PreparedManagedActionError> for ScopeError {
	fn from(cause: PreparedManagedActionError) -> Self {
		Self::Native(cause)
	}
}

/// Reads exactly one independently selected action history through physical EOF.
///
/// The original profile record, common-parent lease and slot lease remain held
/// through the bounded read, replay and native postflight. A successful result
/// describes that observation only. It carries no current selection, grant,
/// spend, child causality, or lasting custody. Claim bytes are checked for exact
/// historical agreement when needed, with no observation of a claim file.
///
/// # Errors
/// Refuses invalid bounds, changed native custody, mismatched independent
/// selections, or refused records. A replay error preserves its checked prefix
/// as diagnostic data, even when the native postflight also refuses.
pub fn inspect_managed_action_history<'name>(
	selection: ManagedActionHistorySelection<'_, 'name>,
) -> Result<ManagedActionHistory<'name>, ManagedActionHistoryError> {
	use ManagedActionHistoryError as Error;

	let ManagedActionHistorySelection {
		profile,
		slot,
		origin,
		prepared,
		successor,
	} = selection;
	let extent = slot.extent.get();
	if !(MANAGED_ACTION_PREPARED_FRAME_BYTES..=MAX_MANAGED_ACTION_HISTORY_BYTES).contains(&extent)
		|| slot.extent > slot.limit
		|| slot.limit.get() > MAX_MANAGED_ACTION_HISTORY_BYTES
	{
		return Err(Error::Bounds);
	}

	let (accepted, _) = with_acknowledgement(
		profile.path,
		profile.owner_key,
		profile.selection,
		profile.acknowledgement,
		|store, pin| {
			let record = store
				.read(profile.selection)
				.map_err(ManagedSyncPreviewError::Store)?;
			let policy = decode(record.bytes(), pin).map_err(ManagedSyncPreviewError::Policy)?;
			if origin.profile.as_bytes() != &pin.identity.owner_profile
				|| origin.predecessor_root != policy.history.root.reference.digest
				|| (extent > MANAGED_ACTION_PREPARED_FRAME_BYTES
					&& successor.as_ref().is_some_and(|selected| {
						selected.source.name.as_bytes() != policy.subject.as_slice()
					})) {
				return Err(Error::Selection);
			}
			let scope = expected_native(&policy)?;
			let mut replay = None;
			let held = record.with_prepared_action_scope(
				scope,
				raw_path(&policy.history.path),
				expected_object(policy.history.directory),
				slot,
				|view| {
					let roles = view.native_facts()?.role_projection_bytes();
					if wire::role_projections(roles.slot(), roles.segment())
						!= [origin.slot, origin.segment]
					{
						return Err(ScopeError::Selection);
					}
					let mut bytes = [0; MAX_MANAGED_ACTION_HISTORY_BYTES];
					let selected = &mut bytes[..extent];
					view.read_prepared(selected)?;
					let history = match match_managed_action_history(
						selected,
						origin,
						prepared,
						successor.as_ref(),
					) {
						Ok(history) => Some(history),
						Err(cause) => {
							replay = Some(cause);
							None
						}
					};
					// Let the platform complete postflight on both replay outcomes.
					Ok(history)
				},
			);
			match (held, replay) {
				(Err(ScopeError::Selection), _) => Err(Error::Selection),
				(Err(ScopeError::Native(cause)), replay) => Err(Error::Custody {
					cause,
					replay: replay.map(Box::new),
				}),
				(Ok(_), Some(cause)) => Err(Error::Replay(cause)),
				(Ok(history), None) => Ok(history.expect("successful replay produced history")),
			}
		},
	)?;
	Ok(accepted)
}
