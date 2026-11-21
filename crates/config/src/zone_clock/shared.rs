//! The zone clock of a running server, which its tick and the resume route share, and the resume
//! with the server stopped (task 18 of `11-console-parity/01-zone-editing.md`).
//!
//! One lock holds the clock. Each call takes its sample and its verdict of the gate under that
//! lock, so a call that waited never acts on a reading older than the one before it (review
//! ZC3-P-002). The stop takes the clock out under the same lock, so no tick and no resume that
//! waited writes after it (review ZC3-P-001).

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use tadoru_core::Clock;

use super::{
    Blocked, Failed, HoldEnd, Limit, Reliance, ResumeRefused, Resumed, Sample, Tick, Unwritten,
    ZoneClock,
};

/// How a call reads the two host clocks.
type Sampler = Box<dyn Fn() -> Sample + Send + Sync>;

/// How a call judges a wall time: the verdict of the clock gate.
type Judge = Box<dyn Fn(SystemTime) -> Clock + Send + Sync>;

/// The zone clock of a running server. `None` in the lock after the stop.
pub struct SharedClock {
    clock: Mutex<Option<ZoneClock>>,
    sample: Sampler,
    judge: Judge,
    /// A count that goes up after each tick, each resume and the stop, for the scheduler of the
    /// sweep (task 21).
    changes: tokio::sync::watch::Sender<u64>,
    /// What the clock says after the last call that held its lock, which a reader takes with no
    /// lock (task 22).
    snapshot: arc_swap::ArcSwap<ClockSnapshot>,
    /// A test waits here, right before the lock of a resume (review ZC3-002).
    #[cfg(test)]
    before_lock: Option<Box<dyn Fn() + Send + Sync>>,
}

/// Why a call found no clock to act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockGone {
    /// The stop took the clock.
    Stopped,
    /// A panic left the lock poisoned, so nothing writes the file again in this run (review
    /// ZC3-A-002). The next start finds the running mark and holds for a quiet hour.
    Poisoned,
}

impl std::fmt::Debug for SharedClock {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SharedClock")
            .finish_non_exhaustive()
    }
}

impl SharedClock {
    /// The clock of a server that `clock` started, sampled by `sample` and judged by `judge`: the
    /// host and the gate of the process, or a fake of each in a test.
    pub fn new(
        clock: ZoneClock,
        sample: impl Fn() -> Sample + Send + Sync + 'static,
        judge: impl Fn(SystemTime) -> Clock + Send + Sync + 'static,
    ) -> Self {
        let snapshot = arc_swap::ArcSwap::from_pointee(ClockSnapshot::of(&clock));
        Self {
            clock: Mutex::new(Some(clock)),
            sample: Box::new(sample),
            judge: Box::new(judge),
            changes: tokio::sync::watch::Sender::new(0),
            snapshot,
            #[cfg(test)]
            before_lock: None,
        }
    }

    /// The same, where a test waits in `before_lock` right before the lock of each resume.
    #[cfg(test)]
    fn with_before_lock(mut self, before_lock: impl Fn() + Send + Sync + 'static) -> Self {
        self.before_lock = Some(Box::new(before_lock));
        self
    }

    /// Whether a call holds the lock of the clock now, for a test whose sampler or gate checks
    /// that it runs under the lock (review ZC3-F-001). A call of the same thread sees its own lock.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    // Only a test of the witness calls it, from outside this module.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn locked(&self) -> bool {
        matches!(
            self.clock.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    }

    /// A build without debug assertions holds no probe above. A twin of its name makes such a
    /// build fail to compile where the gate is lost.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    pub(crate) fn locked() {}

    /// The count of the calls that can change the clock: each tick, each resume, refused or not,
    /// and the stop. It goes up once the call lets the lock go, a call that panicked included, so
    /// a reader that waits on it reads the clock after the change, or finds it broken (task 21,
    /// review SC21-P-011). A read of the limit does not move it.
    pub fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// What the clock said after the last call that held its lock, with no lock (task 22): a
    /// health report never waits for a sweep that holds the clock.
    pub fn snapshot(&self) -> Arc<ClockSnapshot> {
        self.snapshot.load_full()
    }

    /// One tick, sampled and judged under the lock.
    pub fn tick(&self) -> Result<Tick, ClockGone> {
        let _changed = Changed(&self.changes, &self.snapshot);
        let mut clock = self.clock.lock().map_err(|_| ClockGone::Poisoned)?;
        let clock = clock.as_mut().ok_or(ClockGone::Stopped)?;
        let sample = (self.sample)();
        let tick = clock.tick(sample, (self.judge)(sample.reading().wall()));
        self.snapshot.store(Arc::new(ClockSnapshot::of(clock)));
        Ok(tick)
    }

    /// The resume, sampled and judged under the lock, after any call that came first.
    pub fn resume(&self) -> Result<Resumed, ResumeRefused> {
        #[cfg(test)]
        if let Some(before_lock) = &self.before_lock {
            before_lock();
        }
        let _changed = Changed(&self.changes, &self.snapshot);
        let mut clock = self.clock.lock().map_err(|_| ResumeRefused::Poisoned)?;
        let clock = clock.as_mut().ok_or(ResumeRefused::Stopped)?;
        let sample = (self.sample)();
        let resumed = clock.resume(sample, (self.judge)(sample.reading().wall()));
        self.snapshot.store(Arc::new(ClockSnapshot::of(clock)));
        resumed
    }

    /// Run `f` with the limit of a sweep, sampled and judged under the lock of the clock, and with
    /// the lock held until `f` returns. So no tick, no resume and no stop lands between the limit
    /// and what `f` writes with it (task 20, review SW-P-001). The caller holds the lock of the
    /// applier: the locks go in that order, and nothing here takes a lock of `config`. A panic of
    /// `f` lets the lock go before it goes on, so it leaves the clock whole rather than poisoned
    /// (review SW-A-001): `f` changes nothing of the clock. The scheduler of the sweep reads the
    /// limit with a closure that copies it, with no lock of the applier, for its wakes alone; the
    /// writer reads it again under both locks (task 21, review SC21-P-004).
    pub fn with_limit<T>(
        &self,
        f: impl FnOnce(Result<Limit, Blocked>) -> T,
    ) -> Result<T, ClockGone> {
        self.with_limit_and_wall(|limit, _| f(limit))
    }

    /// [`SharedClock::with_limit`], with the wall time of the host in the sample too, for the
    /// times of the report of the scheduler where the clock blocks and gives no limit (task 22).
    pub fn with_limit_and_wall<T>(
        &self,
        f: impl FnOnce(Result<Limit, Blocked>, SystemTime) -> T,
    ) -> Result<T, ClockGone> {
        // A panic of the sampler, the gate or the limit poisons the lock: the guard marks the
        // snapshot broken on that unwind and wakes the scheduler, so the health report says it
        // (review ES22-A-002). A panic of `f` lets the lock go first, and the guard is off by then.
        let mut poisoning = Poisoning {
            changes: &self.changes,
            snapshot: &self.snapshot,
            armed: true,
        };
        let clock = self.clock.lock().map_err(|_| ClockGone::Poisoned)?;
        let held = clock.as_ref().ok_or(ClockGone::Stopped)?;
        let sample = (self.sample)();
        let wall = sample.reading().wall();
        let limit = held.limit(sample, (self.judge)(wall));
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(limit, wall)));
        drop(clock);
        poisoning.armed = false;
        match done {
            Ok(done) => Ok(done),
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    /// Whether the clock is held now. `None` after the stop.
    pub fn held(&self) -> Option<bool> {
        let clock = self.clock.lock().ok()?;
        Some(clock.as_ref()?.hold().is_some())
    }

    /// The clean stop: the clock leaves the lock, and its file clears the running mark.
    pub fn stop(&self) -> Result<Result<(), Unwritten>, ClockGone> {
        let _changed = Changed(&self.changes, &self.snapshot);
        let mut clock = self.clock.lock().map_err(|_| ClockGone::Poisoned)?;
        let stopped = clock.take().ok_or(ClockGone::Stopped)?;
        let held = ClockSnapshot::of(&stopped);
        let written = stopped.stop((self.sample)());
        self.snapshot.store(Arc::new(ClockSnapshot {
            stopped: true,
            // The failure of this write alone: a stop whose write took ends an earlier failure
            // (review ES22-A-008).
            failed: written.as_ref().err().map(Unwritten::failed),
            ..held
        }));
        Ok(written)
    }
}

/// What the zone clock said after a call, for a reader that takes no lock (task 22, review
/// ES22-P-007).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClockSnapshot {
    /// The hold, with how it ends, where the clock holds.
    pub held: Option<HoldEnd>,
    /// The start of an open outage of the stopped server.
    pub outage: Option<SystemTime>,
    /// Where the last write that the clock meant failed, until a later write takes.
    pub failed: Option<Failed>,
    /// A panic under the lock broke the clock for the rest of the run.
    pub broken: bool,
    /// The stop took the clock.
    pub stopped: bool,
}

impl ClockSnapshot {
    fn of(clock: &ZoneClock) -> Self {
        Self {
            held: clock.hold().map(|hold| hold.ends()),
            outage: clock.outage(),
            failed: clock.last_failed(),
            broken: false,
            stopped: false,
        }
    }
}

/// Moves the count of [`SharedClock::changes`] on its drop, after the lock of its call goes,
/// on an unwind too. On an unwind it marks the snapshot broken first, with no lock.
struct Changed<'a>(
    &'a tokio::sync::watch::Sender<u64>,
    &'a arc_swap::ArcSwap<ClockSnapshot>,
);

impl Drop for Changed<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let broken = ClockSnapshot {
                broken: true,
                ..**self.1.load()
            };
            self.1.store(Arc::new(broken));
        }
        self.0.send_modify(|count| *count = count.wrapping_add(1));
    }
}

/// Marks the snapshot broken and moves the count of [`SharedClock::changes`] where a call that
/// reads the limit unwinds with its lock held, which poisons it. A read that returns moves
/// nothing, so the scheduler does not wake on its own reads.
struct Poisoning<'a> {
    changes: &'a tokio::sync::watch::Sender<u64>,
    snapshot: &'a arc_swap::ArcSwap<ClockSnapshot>,
    armed: bool,
}

impl Drop for Poisoning<'_> {
    fn drop(&mut self) {
        if self.armed && std::thread::panicking() {
            let broken = ClockSnapshot {
                broken: true,
                ..**self.snapshot.load()
            };
            self.snapshot.store(Arc::new(broken));
            self.changes
                .send_modify(|count| *count = count.wrapping_add(1));
        }
    }
}

/// The resume with the server stopped, by `tadoru zone clock resume`. The caller holds the lock of
/// the state root. It refuses under the gate `Wrong` and on an incoherent sample, and then the disk
/// does not change.
///
/// It starts the clock on the file, which writes the running mark, synced. A missing file starts
/// as if a zone relied on the clock, so its file holds a hold of the resume until the end of the
/// hold is written (review ZC3-A-001). Then it resumes, which moves a file that did not read aside
/// and writes the end of the hold with the mark still set. Then it stops, which clears the mark. So
/// a crash before the end of the hold is renamed finds the hold at the next start, and a crash
/// before the clear finds the mark (review ZC3-P-003). A failed clear of the mark after a good
/// resume is [`ResumeRefused::Unfinished`], and [`Unwritten::clear_detail`] says what the next
/// start does.
pub fn resume_stopped(
    state_root: &Path,
    sample: impl Into<Sample>,
    gate: Clock,
) -> Result<Resumed, ResumeRefused> {
    if gate == Clock::Wrong {
        return Err(ResumeRefused::Wrong);
    }
    let Sample::Coherent(at) = sample.into() else {
        return Err(ResumeRefused::Unsampled);
    };
    let (mut clock, _) = ZoneClock::start(state_root, at, Reliance::RecordExpiry);
    let resumed = clock.resume(at, gate)?;
    clock.stop(at).map_err(ResumeRefused::Unfinished)?;
    Ok(resumed)
}

#[cfg(test)]
mod tests;
