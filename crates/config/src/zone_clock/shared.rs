//! The zone clock of a running server, which its tick and the resume route share, and the resume
//! with the server stopped (task 18 of `11-console-parity/01-zone-editing.md`).
//!
//! One lock holds the clock. Each call takes its sample and its verdict of the gate under that
//! lock, so a call that waited never acts on a reading older than the one before it (review
//! ZC3-P-002). The stop takes the clock out under the same lock, so no tick and no resume that
//! waited writes after it (review ZC3-P-001).

use std::path::Path;
use std::sync::Mutex;
use std::time::SystemTime;

use tadoru_core::Clock;

use super::{Blocked, Limit, Reliance, ResumeRefused, Resumed, Sample, Tick, Unwritten, ZoneClock};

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
        Self {
            clock: Mutex::new(Some(clock)),
            sample: Box::new(sample),
            judge: Box::new(judge),
            changes: tokio::sync::watch::Sender::new(0),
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
    #[cfg(test)]
    pub(crate) fn locked(&self) -> bool {
        matches!(
            self.clock.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    }

    /// The count of the calls that can change the clock: each tick, each resume, refused or not,
    /// and the stop. It goes up once the call lets the lock go, a call that panicked included, so
    /// a reader that waits on it reads the clock after the change, or finds it broken (task 21,
    /// review SC21-P-011). A read of the limit does not move it.
    pub fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// One tick, sampled and judged under the lock.
    pub fn tick(&self) -> Result<Tick, ClockGone> {
        let _changed = Changed(&self.changes);
        let mut clock = self.clock.lock().map_err(|_| ClockGone::Poisoned)?;
        let clock = clock.as_mut().ok_or(ClockGone::Stopped)?;
        let sample = (self.sample)();
        Ok(clock.tick(sample, (self.judge)(sample.reading().wall())))
    }

    /// The resume, sampled and judged under the lock, after any call that came first.
    pub fn resume(&self) -> Result<Resumed, ResumeRefused> {
        #[cfg(test)]
        if let Some(before_lock) = &self.before_lock {
            before_lock();
        }
        let _changed = Changed(&self.changes);
        let mut clock = self.clock.lock().map_err(|_| ResumeRefused::Poisoned)?;
        let clock = clock.as_mut().ok_or(ResumeRefused::Stopped)?;
        let sample = (self.sample)();
        clock.resume(sample, (self.judge)(sample.reading().wall()))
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
        let clock = self.clock.lock().map_err(|_| ClockGone::Poisoned)?;
        let held = clock.as_ref().ok_or(ClockGone::Stopped)?;
        let sample = (self.sample)();
        let limit = held.limit(sample, (self.judge)(sample.reading().wall()));
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(limit)));
        drop(clock);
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
        let _changed = Changed(&self.changes);
        let mut clock = self.clock.lock().map_err(|_| ClockGone::Poisoned)?;
        let stopped = clock.take().ok_or(ClockGone::Stopped)?;
        Ok(stopped.stop((self.sample)()))
    }
}

/// Moves the count of [`SharedClock::changes`] on its drop, after the lock of its call goes,
/// on an unwind too.
struct Changed<'a>(&'a tokio::sync::watch::Sender<u64>);

impl Drop for Changed<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count = count.wrapping_add(1));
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
