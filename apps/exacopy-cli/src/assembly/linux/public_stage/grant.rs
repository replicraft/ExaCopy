use std::error::Error;
use std::fmt;
use std::io;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use exacopy_endpoint::UnixComponent;
use exacopy_endpoint::linux_apply::{ApplyStep, NativeRenameFacts, PublishedFacts};
use exacopy_endpoint::linux_copy::{CopyDestinationView, CopySourceRoot};
use exacopy_journal::frame::ChainHead;
use exacopy_journal::{
	ApplyQualificationDigest, ApprovedPublicPlanDigest, LinuxFileIdentity, OwnerDigest,
	OwnerProfileId, OwnerTimestamp, PublicPlanEntryId, RootCapabilityId,
};
use exacopy_model::CopyBinding;
use exacopy_platform::linux::{DestinationRoot, ReadRoot};
use exacopy_transfer::linux::{PlanningRoots, PublicApplyStageRequest};

use super::super::CopyRoots;
use super::qualification::LocalApplyQualificationEnrollment;

mod clock;
mod effects;
#[cfg(kani)]
pub(crate) use effects::phase_proof;
mod scope;
#[cfg(test)]
mod tests;

use clock::{ClockSample, GrantClock, QualificationWindow};
use effects::{ExpectedSettlement, GrantState, journal_identity};
use scope::AttemptScope;

/// A root role from independent local policy, with its one allowed component.
#[derive(Clone, Copy, Debug)]
pub struct LocalApplyRootSelection<'policy> {
	/// The authorization alias assigned to this root role.
	pub alias: RootCapabilityId,
	/// The independently selected device and inode of the held directory.
	pub identity: LinuxFileIdentity,
	/// Exact raw source or destination component within this role.
	pub name: UnixComponent<'policy>,
}

/// Independent policy for one trusted local foreground confirmation.
///
/// The embedding host supplies these values from its own policy selection.
/// Candidate Plan, owner, journal and qualification bytes cannot configure it.
pub struct LocalApplyHostSelection<'policy> {
	/// Approved canonical public Plan digest.
	pub approved_plan: ApprovedPublicPlanDigest,
	/// The exact approved entry.
	pub public_entry: PublicPlanEntryId,
	/// Independently selected source role.
	pub source: LocalApplyRootSelection<'policy>,
	/// Independently selected destination role.
	pub destination: LocalApplyRootSelection<'policy>,
	/// Independently selected owner profile.
	pub owner_profile: OwnerProfileId,
	/// Independently configured owner verification key.
	pub owner_key: &'policy VerifyingKey,
	/// Separately configured process-crash qualification enrollment.
	pub enrollment: &'policy LocalApplyQualificationEnrollment<'policy>,
	/// Finite, nonzero lifetime measured from issuance.
	pub duration: Duration,
}

/// One trusted host selection, consumed when issuing a grant.
///
/// Provision a new selection and obtain fresh independent confirmation for a
/// separate invocation. The host controls the call site and the provenance of
/// that selection and confirmation.
pub struct LocalApplyIssuer<'policy> {
	host: LocalApplyHostSelection<'policy>,
}

impl<'policy> LocalApplyIssuer<'policy> {
	/// Accepts one selection from the embedding application's trusted policy.
	/// # Errors
	/// Refuses missing identifiers, invalid key roles, or an invalid lifetime.
	pub fn from_host_selection(
		host: LocalApplyHostSelection<'policy>,
	) -> Result<Self, LocalApplyGrantError> {
		if host.approved_plan.as_bytes() == &[0; 32]
			|| host.public_entry.as_bytes() == &[0; 16]
			|| host.source.identity.inode() == 0
			|| host.destination.identity.inode() == 0
			|| host.duration.is_zero()
			|| host.enrollment.attestor_id == [0; 16]
			|| host.enrollment.record_digest.as_bytes() == &[0; 32]
			|| host.owner_key == host.enrollment.attestor_key
			|| !canonical_key(host.owner_key)
			|| !canonical_key(host.enrollment.attestor_key)
		{
			return Err(LocalApplyGrantError::Selection);
		}
		Ok(Self { host })
	}

	/// Consumes this issuer even when the independently confirmed action differs.
	/// # Errors
	/// Refuses a different action, held root, signer, or unusable time window.
	pub fn issue<'root>(
		self,
		confirmed: ApprovedPublicPlanDigest,
		roots: CopyRoots<'root>,
		request: &PublicApplyStageRequest<'_, '_, '_>,
	) -> Result<LocalApplyGrant<'policy, 'root>, LocalApplyGrantError> {
		let rooted = self.issue_rooted(confirmed, roots, request)?;
		Ok(LocalApplyGrant { rooted })
	}

	pub(super) fn issue_rooted<'root, S: CopySourceRoot, D: CopyDestinationView>(
		self,
		confirmed: ApprovedPublicPlanDigest,
		roots: PlanningRoots<'root, S, D>,
		request: &PublicApplyStageRequest<'_, '_, '_>,
	) -> Result<RootedApplyGrant<'policy, 'root, S, D>, LocalApplyGrantError> {
		self.issue_rooted_observed(confirmed, roots, request, |_| Ok(()))
	}

	pub(super) fn issue_rooted_observed<'root, S: CopySourceRoot, D: CopyDestinationView>(
		self,
		confirmed: ApprovedPublicPlanDigest,
		roots: PlanningRoots<'root, S, D>,
		request: &PublicApplyStageRequest<'_, '_, '_>,
		observe: impl FnOnce(GrantReading) -> Result<(), LocalApplyGrantError>,
	) -> Result<RootedApplyGrant<'policy, 'root, S, D>, LocalApplyGrantError> {
		let initial = ClockSample::now();
		let observed = observe(initial.map(|sample| (sample.monotonic, sample.utc)));
		let initial = initial?;
		observed?;
		let scope = AttemptScope::capture(&self.host, confirmed, roots, request)?;
		let expiry = scope
			.binding
			.expires_at
			.ok_or(LocalApplyGrantError::Scope)?;
		let clock = GrantClock::new(initial, self.host.duration, scope.created, expiry)?;
		Ok(RootedApplyGrant {
			roots,
			scope,
			target: self.host.destination,
			enrollment: self.host.enrollment,
			state: Mutex::new(GrantState::new(clock)),
		})
	}
}

pub(super) type GrantReading = Result<(std::time::Instant, OwnerTimestamp), LocalApplyGrantError>;

fn canonical_key(key: &VerifyingKey) -> bool {
	!key.is_weak() && key.to_edwards().compress().as_bytes() == key.as_bytes()
}

/// Revocable, one-use foreground grant bound to one original held local action.
///
/// Reusing the same grant does not authorize a second attempt. Its per-effect
/// guards and the publication transition are private to the composed SDK path.
pub struct LocalApplyGrant<'policy, 'root> {
	pub(super) rooted: RootedApplyGrant<'policy, 'root, ReadRoot, DestinationRoot>,
}

impl LocalApplyGrant<'_, '_> {
	/// Revokes all mutations that have yet to enter this grant.
	///
	/// Waits for an already-admitted bounded native effect. Settlement of an
	/// already-submitted rename can continue after this call.
	pub fn revoke(&self) {
		self.rooted.revoke();
	}
}

pub(super) struct RootedApplyGrant<'policy, 'root, S, D> {
	roots: PlanningRoots<'root, S, D>,
	scope: AttemptScope,
	target: LocalApplyRootSelection<'policy>,
	enrollment: &'policy LocalApplyQualificationEnrollment<'policy>,
	state: Mutex<GrantState>,
}

impl<S, D> RootedApplyGrant<'_, '_, S, D> {
	fn revoke(&self) {
		if let Ok(mut state) = self.lock() {
			state.retire(LocalApplyGrantError::Revoked);
		}
	}

	pub(super) fn enrollment(&self) -> &LocalApplyQualificationEnrollment<'_> {
		self.enrollment
	}

	pub(super) fn claim(
		&self,
		roots: PlanningRoots<'_, S, D>,
		request: &PublicApplyStageRequest<'_, '_, '_>,
	) -> Result<(), LocalApplyGrantError> {
		self.claim_observed(roots, request, |_| Ok(()))
	}

	pub(super) fn claim_observed(
		&self,
		roots: PlanningRoots<'_, S, D>,
		request: &PublicApplyStageRequest<'_, '_, '_>,
		observe: impl FnOnce(GrantReading) -> Result<(), LocalApplyGrantError>,
	) -> Result<(), LocalApplyGrantError> {
		// Compute the bounded canonical comparisons outside the revocation lock.
		let matches = self.scope.matches(self.roots, roots, request);
		self.update_clocked(observe, |state, sample| {
			state.claim(matches, sample).map(|_| ())
		})
	}

	pub(super) fn qualify(
		&self,
		record: ApplyQualificationDigest,
		starts_at: OwnerTimestamp,
		expires_at: OwnerTimestamp,
	) -> Result<OwnerTimestamp, LocalApplyGrantError> {
		self.qualify_observed(record, starts_at, expires_at, |_| Ok(()))
	}

	pub(super) fn qualify_observed(
		&self,
		record: ApplyQualificationDigest,
		starts_at: OwnerTimestamp,
		expires_at: OwnerTimestamp,
		observe: impl FnOnce(GrantReading) -> Result<(), LocalApplyGrantError>,
	) -> Result<OwnerTimestamp, LocalApplyGrantError> {
		self.update_clocked(observe, |state, sample| {
			state.qualify(
				record == self.enrollment.record_digest,
				sample,
				QualificationWindow {
					starts_at,
					expires_at,
				},
			)
		})
	}

	pub(super) fn recheck_clock(&self) -> Result<OwnerTimestamp, LocalApplyGrantError> {
		self.recheck_clock_observed(|_| Ok(()))
	}

	pub(super) fn recheck_clock_observed(
		&self,
		observe: impl FnOnce(GrantReading) -> Result<(), LocalApplyGrantError>,
	) -> Result<OwnerTimestamp, LocalApplyGrantError> {
		self.update_clocked(observe, GrantState::observe)
	}

	pub(super) fn enter(&self, step: ApplyStep) -> io::Result<LocalApplyEffectGuard<'_>> {
		let mut state = self.lock().map_err(admission_error)?;
		let extent = self.scope.binding.stream_length.get();
		let buffer = self.scope.max_buffer;
		let sample = ClockSample::now();
		state
			.enter(step, extent, buffer, sample)
			.map_err(admission_error)?;
		Ok(LocalApplyEffectGuard {
			_state: state,
			#[cfg(feature = "experimental-linux-managed-create-new")]
			accepted: sample.map_err(admission_error)?,
		})
	}

	pub(super) fn bind_owner(&self, owner: OwnerDigest) -> Result<(), LocalApplyGrantError> {
		self.bind_owner_observed(owner, |_| Ok(()))
	}

	pub(super) fn bind_owner_observed(
		&self,
		owner: OwnerDigest,
		observe: impl FnOnce(GrantReading) -> Result<(), LocalApplyGrantError>,
	) -> Result<(), LocalApplyGrantError> {
		self.update_clocked(observe, |state, sample| state.bind_owner(owner, sample))
	}

	pub(super) fn bind_stage(
		&self,
		binding: CopyBinding,
		stage: LinuxFileIdentity,
	) -> Result<(), LocalApplyGrantError> {
		self.bind_stage_observed(binding, stage, |_| Ok(()))
	}

	pub(super) fn bind_stage_observed(
		&self,
		binding: CopyBinding,
		stage: LinuxFileIdentity,
		observe: impl FnOnce(GrantReading) -> Result<(), LocalApplyGrantError>,
	) -> Result<(), LocalApplyGrantError> {
		let matches = binding == self.scope.copy
			&& stage.inode() != 0
			&& stage.device() == self.target.identity.device()
			&& stage != self.scope.source_file
			&& stage != self.target.identity;
		self.update_clocked(observe, |state, sample| {
			state.bind_stage(matches, stage, sample)
		})
	}

	pub(super) fn bind_intent(
		&self,
		owner: OwnerDigest,
		binding: CopyBinding,
		head: ChainHead,
	) -> Result<(), LocalApplyGrantError> {
		self.bind_intent_observed(owner, binding, head, |_| Ok(()))
	}

	pub(super) fn bind_intent_observed(
		&self,
		owner: OwnerDigest,
		binding: CopyBinding,
		head: ChainHead,
		observe: impl FnOnce(GrantReading) -> Result<(), LocalApplyGrantError>,
	) -> Result<(), LocalApplyGrantError> {
		self.update_clocked(observe, |state, sample| {
			state.bind_intent(binding == self.scope.copy, owner, head, sample)
		})
	}

	pub(super) fn enter_rename(
		&self,
		owner: OwnerDigest,
		binding: CopyBinding,
		head: ChainHead,
		facts: NativeRenameFacts<'_>,
	) -> io::Result<LocalApplyEffectGuard<'_>> {
		let matches = binding == self.scope.copy
			&& facts.binding == binding
			&& facts.target.as_bytes() == self.target.name.as_bytes()
			&& journal_identity(facts.destination) == self.target.identity
			&& facts.stage_directory.device == facts.destination.device
			&& facts.stage_directory.inode != 0
			&& facts.stage_directory != facts.destination
			&& facts.stage_directory != facts.stage;
		let expected = ExpectedSettlement {
			target: facts.stage,
			stage_directory: facts.stage_directory,
			destination: facts.destination,
		};
		let mut state = self.lock().map_err(admission_error)?;
		let sample = ClockSample::now();
		state
			.enter_rename(matches, owner, head, expected, sample)
			.map_err(admission_error)?;
		Ok(LocalApplyEffectGuard {
			_state: state,
			#[cfg(feature = "experimental-linux-managed-create-new")]
			accepted: sample.map_err(admission_error)?,
		})
	}

	pub(super) fn bind_settled(&self, facts: PublishedFacts) -> Result<(), LocalApplyGrantError> {
		self.lock()?.bind_settled(facts)
	}

	fn update_clocked<T>(
		&self,
		observe: impl FnOnce(GrantReading) -> Result<(), LocalApplyGrantError>,
		update: impl FnOnce(
			&mut GrantState,
			Result<ClockSample, LocalApplyGrantError>,
		) -> Result<T, LocalApplyGrantError>,
	) -> Result<T, LocalApplyGrantError> {
		let mut state = self.lock()?;
		let sample = ClockSample::now();
		let result = update(&mut state, sample);
		finish_clock_sample(&mut state, sample, result, observe)
	}

	fn lock(&self) -> Result<MutexGuard<'_, GrantState>, LocalApplyGrantError> {
		lock_state(&self.state)
	}
}

fn finish_clock_sample<T>(
	state: &mut GrantState,
	sample: Result<ClockSample, LocalApplyGrantError>,
	result: Result<T, LocalApplyGrantError>,
	observe: impl FnOnce(GrantReading) -> Result<(), LocalApplyGrantError>,
) -> Result<T, LocalApplyGrantError> {
	// First hand the unmodified clock result to the original phase logic.
	// The managed observer only updates the parent's invocation-local cells.
	if let Err(cause) = observe(sample.map(|sample| (sample.monotonic, sample.utc))) {
		state.retire(cause);
		result?;
		return Err(cause);
	}
	result
}

fn lock_state(
	state: &Mutex<GrantState>,
) -> Result<MutexGuard<'_, GrantState>, LocalApplyGrantError> {
	state.lock().map_err(|_| LocalApplyGrantError::Poisoned)
}

pub(in crate::assembly::linux) struct LocalApplyEffectGuard<'gate> {
	_state: MutexGuard<'gate, GrantState>,
	#[cfg(feature = "experimental-linux-managed-create-new")]
	accepted: ClockSample,
}

#[cfg(feature = "experimental-linux-managed-create-new")]
impl LocalApplyEffectGuard<'_> {
	pub(super) const fn accepted_sample(&self) -> (std::time::Instant, OwnerTimestamp) {
		(self.accepted.monotonic, self.accepted.utc)
	}
}

#[cfg(feature = "experimental-linux-managed-create-new")]
pub(in crate::assembly::linux) fn read_effect_clock()
-> Result<(std::time::Instant, OwnerTimestamp), LocalApplyGrantError> {
	let sample = ClockSample::now()?;
	Ok((sample.monotonic, sample.utc))
}

fn admission_error(cause: LocalApplyGrantError) -> io::Error {
	io::Error::new(io::ErrorKind::PermissionDenied, cause)
}

/// The exact local grant could not authorize an invocation or effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum LocalApplyGrantError {
	/// Independent host policy was invalid.
	Selection,
	/// Current action or observation differs from the selected scope.
	Scope,
	/// The grant already claimed its invocation or spent its publication admission.
	Spent,
	/// The requested step is not admitted in the current phase.
	Phase,
	/// The authority window is not current.
	Expired,
	/// A clock sample could not be trusted.
	Clock,
	/// Revocation forbids a new effect.
	Revoked,
	/// The grant lock was poisoned and cannot authorize a new effect.
	Poisoned,
}

impl fmt::Display for LocalApplyGrantError {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		formatter.write_str(match self {
			Self::Selection => "invalid independent local apply selection",
			Self::Scope => "local apply scope differs from its foreground confirmation",
			Self::Spent => "local apply authorization was already used",
			Self::Phase => "local apply operation is out of phase",
			Self::Expired => "local apply authority window is not current",
			Self::Clock => "local apply clock is unavailable or moved backward",
			Self::Revoked => "local apply authority was revoked",
			Self::Poisoned => "local apply authority state is poisoned",
		})
	}
}

impl Error for LocalApplyGrantError {}
