//! Parent time and revocation checks for one already admitted invocation.

use std::cell::Cell;
use std::io;
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use exacopy_journal::OwnerTimestamp;
use exacopy_model::grant_time::{
	GrantTimeRefusal, MonotonicObservation, UtcWindow, check_grant_time,
};

use crate::assembly::linux::public_stage::grant::{
	LocalApplyEffectGuard, LocalApplyGrantError as Refusal, read_effect_clock,
};

pub(in crate::assembly::linux) type Sample = (Instant, OwnerTimestamp);

pub(in crate::assembly::linux) struct SystemClock;

pub(in crate::assembly::linux) trait Clock {
	fn sample(&self) -> Result<Sample, Refusal>;
}

impl Clock for SystemClock {
	fn sample(&self) -> Result<Sample, Refusal> {
		read_effect_clock()
	}
}

/// Retains time/revocation for a scoped invocation, with no qualification or
/// native permission by itself.
pub(in crate::assembly::linux) struct EffectTime<'invocation, C = SystemClock> {
	revoked: &'invocation Mutex<bool>,
	last: Cell<Sample>,
	retired: Cell<Option<Refusal>>,
	active: Cell<bool>,
	deadline: Instant,
	window: UtcWindow,
	clock: C,
	thread_bound: PhantomData<Rc<()>>,
}

impl<'invocation> EffectTime<'invocation> {
	pub(in crate::assembly::linux) fn new(
		revoked: &'invocation Mutex<bool>,
		prior: Sample,
		deadline: Instant,
		window: UtcWindow,
	) -> io::Result<Self> {
		Self::with_clock(revoked, prior, deadline, window, SystemClock)
	}
}

impl<'invocation, C: Clock> EffectTime<'invocation, C> {
	fn with_clock(
		revoked: &'invocation Mutex<bool>,
		prior: Sample,
		deadline: Instant,
		window: UtcWindow,
		clock: C,
	) -> io::Result<Self> {
		let time = Self {
			revoked,
			last: Cell::new(prior),
			retired: Cell::new(None),
			active: Cell::new(false),
			deadline,
			window,
			clock,
			thread_bound: PhantomData,
		};
		time.observe(Ok(prior))?;
		Ok(time)
	}

	// Invoked under an existing parent guard for each admitted bounded ledger
	// write or sync. Does not take another lock or access native scope.
	pub(in crate::assembly::linux) fn sample_active(&self) -> io::Result<()> {
		if !self.active.get() {
			return Err(refused(Refusal::Phase));
		}
		self.observe(self.clock.sample())
	}

	fn observe(&self, sample: Result<Sample, Refusal>) -> io::Result<()> {
		self.observe_child(sample).map_err(refused)
	}

	// Receives the actual clock result while the ordinary child lock is held.
	// The invocation-local cells are independent of the parent revocation lock.
	pub(super) fn observe_child(&self, sample: Result<Sample, Refusal>) -> Result<(), Refusal> {
		if let Some(cause) = self.retired.get() {
			return Err(cause);
		}
		let result = sample.and_then(|current| self.check_sample(current));
		if let Err(cause) = result {
			self.retired.set(Some(cause));
		}
		result
	}

	fn check_sample(&self, current: Sample) -> Result<(), Refusal> {
		let previous = self.last.get();
		let monotonic = if current.0 < previous.0 {
			MonotonicObservation::Regressed
		} else if current.0 >= self.deadline {
			MonotonicObservation::Expired
		} else {
			MonotonicObservation::Current
		};
		check_grant_time(
			monotonic,
			utc(current.1),
			utc(previous.1),
			self.window,
			None,
		)
		.map_err(|cause| match cause {
			GrantTimeRefusal::Regressed => Refusal::Clock,
			GrantTimeRefusal::Expired => Refusal::Expired,
		})?;
		self.last.set(current);
		Ok(())
	}

	pub(in crate::assembly::linux) fn enter_parent(&self) -> io::Result<ParentTimeGuard<'_>> {
		if self.active.get() {
			return Err(refused(Refusal::Phase));
		}
		let guard = self
			.revoked
			.lock()
			.map_err(|_| refused(Refusal::Poisoned))?;
		if *guard {
			return Err(refused(Refusal::Revoked));
		}
		self.observe(self.clock.sample())?;
		self.active.set(true);
		Ok(ParentTimeGuard {
			active: &self.active,
			_revocation: guard,
		})
	}

	pub(in crate::assembly::linux) fn recheck(&self) -> io::Result<OwnerTimestamp> {
		let _guard = self.enter_parent()?;
		Ok(self.last.get().1)
	}

	pub(super) fn enter_child<G: AcceptedChildTime>(
		&self,
		take_child: impl FnOnce() -> io::Result<G>,
	) -> io::Result<CombinedGuard<'_, G>> {
		let parent = self.enter_parent()?;
		let child = take_child()?;
		// The ordinary acquisition can block. The child's actual accepted
		// observation is the minimum for the final trusted parent sample.
		self.observe(Ok(child.sample()))?;
		self.sample_active()?;
		Ok(CombinedGuard {
			_child: child,
			_parent: parent,
		})
	}
}

pub(super) trait AcceptedChildTime {
	fn sample(&self) -> Sample;
}

impl AcceptedChildTime for LocalApplyEffectGuard<'_> {
	fn sample(&self) -> Sample {
		self.accepted_sample()
	}
}

/// Release the child guard before the parent guard.
pub(in crate::assembly::linux) struct CombinedGuard<'parent, G> {
	_child: G,
	_parent: ParentTimeGuard<'parent>,
}

pub(in crate::assembly::linux) struct ParentTimeGuard<'parent> {
	active: &'parent Cell<bool>,
	_revocation: MutexGuard<'parent, bool>,
}

impl Drop for ParentTimeGuard<'_> {
	fn drop(&mut self) {
		self.active.set(false);
	}
}

fn utc(time: OwnerTimestamp) -> (i64, u32) {
	(time.seconds(), time.nanoseconds())
}

fn refused(cause: Refusal) -> io::Error {
	io::Error::new(io::ErrorKind::PermissionDenied, cause)
}

#[cfg(test)]
mod tests;
