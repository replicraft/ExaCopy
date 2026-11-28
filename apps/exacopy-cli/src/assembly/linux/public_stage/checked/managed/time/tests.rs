//! Deterministic controls for the exact combined-lock and sampling sequence.

use std::sync::TryLockError;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::thread;
use std::time::Duration;

use super::*;

struct AtomicClock {
	anchor: Instant,
	seconds: AtomicI64,
	elapsed: AtomicU64,
}

impl AtomicClock {
	fn step(&self, elapsed: u64, seconds: i64) {
		self.elapsed.store(elapsed, Ordering::SeqCst);
		self.seconds.store(seconds, Ordering::SeqCst);
	}
}

impl Clock for AtomicClock {
	fn sample(&self) -> Result<Sample, Refusal> {
		Ok((
			self.anchor + Duration::from_secs(self.elapsed.load(Ordering::SeqCst)),
			OwnerTimestamp::new(self.seconds.load(Ordering::SeqCst), 0).unwrap(),
		))
	}
}

struct Child<'mutex> {
	_lock: MutexGuard<'mutex, ()>,
	accepted: Sample,
	parent: &'mutex Mutex<bool>,
}

impl AcceptedChildTime for Child<'_> {
	fn sample(&self) -> Sample {
		self.accepted
	}
}

impl Drop for Child<'_> {
	fn drop(&mut self) {
		assert!(matches!(
			self.parent.try_lock(),
			Err(TryLockError::WouldBlock)
		));
	}
}

fn effect_time(revoked: &Mutex<bool>) -> EffectTime<'_, AtomicClock> {
	let clock = AtomicClock {
		anchor: Instant::now(),
		seconds: AtomicI64::new(100),
		elapsed: AtomicU64::new(0),
	};
	let first = clock.sample().unwrap();
	EffectTime::with_clock(
		revoked,
		first,
		first.0 + Duration::from_secs(10),
		UtcWindow {
			starts_at: (100, 0),
			expires_at: (104, 0),
		},
		clock,
	)
	.unwrap()
}

fn assert_refuses<T>(result: io::Result<T>, expected: Refusal) {
	let Err(error) = result else {
		panic!("the effect gate was issued unexpectedly");
	};
	assert_eq!(
		error.get_ref().and_then(|cause| cause.downcast_ref()),
		Some(&expected)
	);
}

#[test]
fn parent_expiry_while_ordinary_admission_is_unavailable_never_opens_effect() {
	let parent = Mutex::new(false);
	let child = Mutex::new(());
	let effect = effect_time(&parent);
	let clock = &effect.clock;
	let (held, ready) = sync_channel(0);
	let (continue_clock, acquired) = sync_channel(0);
	let attempted_latch = Cell::new(0);
	thread::scope(|scope| {
		let child_lock = &child;
		let waiter = scope.spawn(move || {
			let _held_child = child_lock.lock().unwrap();
			held.send(()).unwrap();
			acquired.recv_timeout(Duration::from_secs(5)).unwrap();
			clock.step(3, 103);
		});
		ready.recv().unwrap();
		let result = effect.enter_child(|| {
			assert!(matches!(parent.try_lock(), Err(TryLockError::WouldBlock)));
			assert!(matches!(child.try_lock(), Err(TryLockError::WouldBlock)));
			continue_clock.send(()).unwrap();
			let lock = child.lock().unwrap();
			let accepted = clock.sample().unwrap();
			assert_eq!(accepted.1.seconds(), 103);
			// The accepted child sample is still within the parent window.
			// Only the final parent sample crosses its boundary.
			clock.step(4, 104);
			Ok(Child {
				_lock: lock,
				accepted,
				parent: &parent,
			})
		});
		if result.is_ok() {
			attempted_latch.set(attempted_latch.get() + 1);
		}
		assert_refuses(result, Refusal::Expired);
		waiter.join().unwrap();
	});
	assert_eq!(attempted_latch.get(), 0);
	effect.clock.step(5, 101);
	assert_refuses(effect.enter_parent(), Refusal::Expired);
	assert!(parent.try_lock().is_ok());
	assert!(child.try_lock().is_ok());
}

#[test]
fn final_parent_sample_cannot_regress_behind_the_accepted_child_sample() {
	let parent = Mutex::new(false);
	let child = Mutex::new(());
	let effect = effect_time(&parent);
	let result = effect.enter_child(|| {
		let lock = child.lock().unwrap();
		effect.clock.step(2, 102);
		let accepted = effect.clock.sample().unwrap();
		// Still above the parent's earlier UTC mark of 100. Comparing to
		// only that mark would wrongly admit this final sample.
		effect.clock.step(3, 101);
		Ok(Child {
			_lock: lock,
			accepted,
			parent: &parent,
		})
	});
	assert_refuses(result, Refusal::Clock);
	effect.clock.step(4, 103);
	assert_refuses(effect.enter_parent(), Refusal::Clock);
}

#[test]
fn active_ledger_time_requires_original_live_guard_without_relocking() {
	let parent = Mutex::new(false);
	let effect = effect_time(&parent);
	assert_refuses(effect.sample_active(), Refusal::Phase);
	let guard = effect.enter_parent().unwrap();
	assert!(matches!(parent.try_lock(), Err(TryLockError::WouldBlock)));
	effect.clock.step(1, 101);
	assert!(effect.sample_active().is_ok());
	assert_refuses(effect.enter_parent(), Refusal::Phase);
	drop(guard);
	assert_refuses(effect.sample_active(), Refusal::Phase);

	let child = Mutex::new(());
	let guard = effect
		.enter_child(|| {
			Ok(Child {
				_lock: child.lock().unwrap(),
				accepted: effect.clock.sample().unwrap(),
				parent: &parent,
			})
		})
		.unwrap();
	drop(guard);
	assert!(child.try_lock().is_ok());
	assert!(parent.try_lock().is_ok());
}

#[test]
fn an_intermediate_ordinary_sample_cannot_regress_and_then_be_hidden_by_recovery() {
	let parent = Mutex::new(false);
	let effect = effect_time(&parent);
	effect.clock.step(1, 102);
	effect.recheck().unwrap();

	// Issuance observes a lower UTC even though its later claim would again
	// fall within both windows. Refusal is sticky across that recovery.
	effect.clock.step(2, 101);
	assert_eq!(
		effect.observe_child(effect.clock.sample()),
		Err(Refusal::Clock)
	);
	effect.clock.step(3, 103);
	assert_refuses(effect.recheck(), Refusal::Clock);
	assert!(parent.try_lock().is_ok());
}
