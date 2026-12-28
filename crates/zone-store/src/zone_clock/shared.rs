//! The zone clock of a running server, which its tick and the resume route share, and the resume
//! with the server stopped.
//!
//! One lock holds the clock. Each call takes its sample and its verdict of the gate under that
//! lock, so a call that waited never acts on a reading older than the one before it. The stop takes
//! the clock out under the same lock, so no tick and no resume that waited writes after it.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use tadoru_core::Clock;

use super::{
    Ask, Blocked, BootId, Causes, Failed, HoldEnd, Limit, Moment, Reading, Reliance, ResumeRefused,
    Resumed, Sample, SigningGate, Tick, Unwritten, WaitLook, ZoneClock, boot,
};

/// The word of the health report for a host where no time client set the clock.
pub const NO_TIME_WITNESS: &str = "no-time-witness";

/// How a call reads the two host clocks.
type Sampler = Box<dyn Fn() -> Sample + Send + Sync>;

/// How a call judges a wall time: the verdict of the clock gate.
type Judge = Box<dyn Fn(SystemTime) -> Clock + Send + Sync>;

/// How a call judges a wall time for a signature and a wait.
type SigningJudge = Box<dyn Fn(SystemTime) -> SigningGate + Send + Sync>;

/// How a call reads the raw clock of a wait.
type Raw = Box<dyn Fn() -> std::time::Duration + Send + Sync>;

/// The zone clock of a running server. `None` in the lock after the stop.
pub struct SharedClock {
    clock: Mutex<Option<ZoneClock>>,
    sample: Sampler,
    judge: Judge,
    /// The judge of a signature and of a wait, where it is not `judge`.
    signing_judge: Option<SigningJudge>,
    /// The boot of this run and its raw clock, by which a wait counts.
    boot_id: BootId,
    raw: Raw,
    /// A count that goes up after each tick, each resume and the stop, for the scheduler of the
    /// sweep.
    changes: tokio::sync::watch::Sender<u64>,
    /// A count that goes up where a look at the gate finds another verdict for a signature.
    gate_changes: tokio::sync::watch::Sender<u64>,
    /// The verdict of the last such look, `None` before the first.
    gate_seen: Mutex<Option<SigningGate>>,
    /// What the clock says after the last call that held its lock, which a reader takes with no
    /// lock.
    snapshot: arc_swap::ArcSwap<ClockSnapshot>,
    /// A test waits here, right before the lock of a resume. A build that is no test of this crate
    /// holds nothing here.
    before_lock: hooks::BeforeLock,
}

/// Why a call found no clock to act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockGone {
    /// The stop took the clock.
    Stopped,
    /// A panic left the lock poisoned, so nothing writes the file again in this run. The next start
    /// finds the running mark and holds for a quiet hour.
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
        let snapshot = arc_swap::ArcSwap::from_pointee(ClockSnapshot::of(&clock, None));
        Self {
            clock: Mutex::new(Some(clock)),
            sample: Box::new(sample),
            judge: Box::new(judge),
            signing_judge: None,
            boot_id: BootId::of_this_run(),
            raw: Box::new(boot::raw),
            changes: tokio::sync::watch::Sender::new(0),
            gate_changes: tokio::sync::watch::Sender::new(0),
            gate_seen: Mutex::new(None),
            snapshot,
            before_lock: hooks::no_wait(),
        }
    }

    /// The same clock, with `judge` for its signatures and its waits. It runs under the lock of the
    /// clock, so it reads no file.
    pub fn with_signing_judge(
        mut self,
        judge: impl Fn(SystemTime) -> SigningGate + Send + Sync + 'static,
    ) -> Self {
        self.signing_judge = Some(Box::new(judge));
        self
    }

    /// The verdict for a signature and a wait at `wall`.
    fn signing_gate(&self, wall: SystemTime) -> SigningGate {
        match &self.signing_judge {
            Some(judge) => judge(wall),
            None => (self.judge)(wall).into(),
        }
    }

    /// The count of the calls that can change the clock: each tick, each resume, refused or not,
    /// and the stop. It goes up once the call lets the lock go, a call that panicked included, so a
    /// reader that waits on it reads the clock after the change, or finds it broken. A read of the
    /// limit does not move it.
    pub fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// The count of the changes of the verdict for a signature, which [`Self::look_at_gate`] finds. A
    /// tick can come a minute later.
    pub fn gate_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.gate_changes.subscribe()
    }

    /// Ask the gate for its verdict now, and move the count of [`Self::gate_changes`] where it is
    /// another one than at the last look, or where this is the first look. The end of the grace
    /// window is such a change. It takes no lock of the clock and changes nothing of it.
    pub fn look_at_gate(&self) {
        let gate = self.signing_gate((self.sample)().reading().wall());
        let seen = self.gate_seen.lock();
        let mut seen = seen.unwrap_or_else(std::sync::PoisonError::into_inner);
        if seen.replace(gate) != Some(gate) {
            drop(seen);
            self.gate_changes
                .send_modify(|count| *count = count.wrapping_add(1));
        }
    }

    /// What the clock said after the last call that held its lock, with no lock: a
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
        let wall = sample.reading().wall();
        let signing = self.signing_gate(wall).clock;
        let tick = clock.tick_for(sample, (self.judge)(wall), signing);
        self.snapshot
            .store(Arc::new(ClockSnapshot::of(clock, Some(signing))));
        Ok(tick)
    }

    /// The resume, sampled and judged under the lock, after any call that came first.
    pub fn resume(&self) -> Result<Resumed, ResumeRefused> {
        hooks::before_lock(&self.before_lock);
        let _changed = Changed(&self.changes, &self.snapshot);
        let mut clock = self.clock.lock().map_err(|_| ResumeRefused::Poisoned)?;
        let clock = clock.as_mut().ok_or(ResumeRefused::Stopped)?;
        let sample = (self.sample)();
        let wall = sample.reading().wall();
        let resumed = clock.resume(sample, (self.judge)(wall));
        let signing = self.signing_gate(wall).clock;
        self.snapshot
            .store(Arc::new(ClockSnapshot::of(clock, Some(signing))));
        resumed
    }

    /// Run `f` with the limit of a sweep, sampled and judged under the lock of the clock, and with
    /// the lock held until `f` returns. So no tick, no resume and no stop lands between the limit
    /// and what `f` writes with it. The caller holds the lock of the applier: the locks go in that
    /// order, and nothing here takes a lock of `config`. A panic of `f` lets the lock go before it
    /// goes on, so it leaves the clock whole rather than poisoned: `f` changes nothing of the
    /// clock. The scheduler of the sweep reads the limit with a closure that copies it, with no
    /// lock of the applier, for its wakes alone; the writer reads it again under both locks.
    pub fn with_limit<T>(
        &self,
        f: impl FnOnce(Result<Limit, Blocked>) -> T,
    ) -> Result<T, ClockGone> {
        self.with_limit_and_wall(|limit, _| f(limit))
    }

    /// [`SharedClock::with_limit`], with the wall time of the host in the sample too, for the
    /// times of the report of the scheduler where the clock blocks and gives no limit.
    pub fn with_limit_and_wall<T>(
        &self,
        f: impl FnOnce(Result<Limit, Blocked>, SystemTime) -> T,
    ) -> Result<T, ClockGone> {
        self.with_look(
            |clock| {
                let sample = (self.sample)();
                let wall = sample.reading().wall();
                (clock.limit(sample, (self.judge)(wall)), wall)
            },
            |(limit, wall)| f(limit, wall),
        )
    }

    /// Run `f` with what the clock says now of a signature, a wait and an expiry of records, sampled and
    /// judged under the lock of the clock, and with the lock held until `f` returns.
    ///
    /// A run of the signer asks at its start, and again with that first answer in `ask` right before
    /// the fact that decides. It makes that fact durable inside `f`, before all else, so no tick, no
    /// resume and no stop lands between the two. `f` never calls this clock. The caller holds the
    /// lock of the applier first, as for [`SharedClock::with_limit`]. The call changes nothing of
    /// the clock and writes no file. It judges a step that no tick saw yet, and the next tick holds.
    pub fn with_signing_time<T>(
        &self,
        ask: Ask<'_>,
        f: impl FnOnce(Moment) -> T,
    ) -> Result<T, ClockGone> {
        self.with_look(
            |clock| {
                let (sample, gate) = self.settled();
                let sweeps = (self.judge)(sample.reading().wall());
                clock.moment(sample, (gate, sweeps), ask, self.boot_id, (self.raw)())
            },
            f,
        )
    }

    /// How old `look` is now, by the raw clock of its boot. `None` for a look of another boot. It takes
    /// no lock and reads no wall clock, so the body of [`Self::with_signing_time`] can call it.
    pub fn age_of(&self, look: &WaitLook) -> Option<std::time::Duration> {
        look.age_at(self.boot_id, (self.raw)())
    }

    /// How old the last look of a stored wait is now, by the raw clock of its boot, with nothing
    /// taken off. `boot_id` and `boot_ms` are those of the row. The row rounds the time of its look
    /// up to a millisecond, so the age rounds up by one. `None` for a look of another boot, and for
    /// a row whose last look proved nothing. It takes no lock, as [`Self::age_of`] does not.
    pub fn age_of_row(&self, boot_id: [u8; 16], boot_ms: u64) -> Option<std::time::Duration> {
        let is_same = boot_id != [0; 16] && self.boot_id.to_bytes() == boot_id;
        let raw = (self.raw)().checked_add(std::time::Duration::from_millis(1))?;
        raw.checked_sub(std::time::Duration::from_millis(boot_ms))
            .filter(|_| is_same)
    }

    /// A sample between two equal verdicts of the gate. The time client sets the clock before its
    /// witness appears. So a wall time read before the verdict `Synchronized` can be the one from
    /// before the correction, and only one read after that verdict counts. Verdicts that differ at
    /// each try give an incoherent sample.
    fn settled(&self) -> (Sample, SigningGate) {
        let mut tries = 0;
        loop {
            let before = self.signing_gate((self.sample)().reading().wall());
            let sample = (self.sample)();
            let gate = self.signing_gate(sample.reading().wall());
            if before == gate {
                return (sample, gate);
            }
            tries += 1;
            if tries >= Reading::TRIES {
                return (Sample::Incoherent(sample.reading()), gate);
            }
        }
    }

    /// Run `f` with what `look` reads of the clock, both with the lock held.
    fn with_look<L, T>(
        &self,
        look: impl FnOnce(&ZoneClock) -> L,
        f: impl FnOnce(L) -> T,
    ) -> Result<T, ClockGone> {
        // A panic of the sampler, the gate or the rules poisons the lock: the guard marks the
        // snapshot broken on that unwind and wakes the scheduler, so the health report says it. A
        // panic of `f` lets the lock go first, and the guard is off by then.
        let mut poisoning = Poisoning {
            changes: &self.changes,
            snapshot: &self.snapshot,
            armed: true,
        };
        let clock = self.clock.lock().map_err(|_| ClockGone::Poisoned)?;
        let held = clock.as_ref().ok_or(ClockGone::Stopped)?;
        let seen = look(held);
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(seen)));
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
        let held = ClockSnapshot::of(&stopped, self.snapshot.load().gate);
        let written = stopped.stop((self.sample)());
        self.snapshot.store(Arc::new(ClockSnapshot {
            stopped: true,
            // The failure of this write alone: a stop whose write took ends an earlier failure.
            failed: written.as_ref().err().map(Unwritten::failed),
            ..held
        }));
        Ok(written)
    }
}

/// What the zone clock said after a call, for a reader that takes no lock.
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
    /// The verdict for a signature at the last tick or resume, `None` before the first.
    pub gate: Option<Clock>,
    /// Each cause that signatures and waits keep. A hold that ended can leave some.
    pub causes: Causes,
    /// A person resumed the clock in this run, and no cause came after it.
    pub resumed: bool,
}

impl ClockSnapshot {
    /// Whether no time client set the clock of the host and the grace window ended: the state
    /// [`NO_TIME_WITNESS`].
    pub fn no_time_witness(&self) -> bool {
        self.gate == Some(Clock::Assumed)
    }

    /// Whether only a resume lets a wait end: the hold ends by nothing else, or no time client set
    /// the clock. With the gate `Wrong` it is false, because the date must be set before a resume.
    pub fn needs_resume(&self) -> bool {
        !self.broken
            && !self.stopped
            && self.gate != Some(Clock::Wrong)
            && (self.held == Some(HoldEnd::Resume) || (self.no_time_witness() && !self.resumed))
    }

    fn of(clock: &ZoneClock, gate: Option<Clock>) -> Self {
        Self {
            held: clock.hold().map(|hold| hold.ends()),
            outage: clock.outage(),
            failed: clock.last_failed(),
            broken: false,
            stopped: false,
            gate,
            causes: clock.record.causes,
            resumed: clock.record.resumed,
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
/// hold is written. Then it resumes, which moves a file that did not read aside
/// and writes the end of the hold with the mark still set. Then it stops, which clears the mark. So
/// a crash before the end of the hold is renamed finds the hold at the next start, and a crash
/// before the clear finds the mark. A failed clear of the mark after a good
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

/// What the clock says of a signature with the server stopped, by the rules of a start on the file in
/// `state_root` at `sample` under `gate`. The caller holds the lock of the state root. It writes
/// nothing, so the next start finds the file as it was.
///
/// A missing file counts as lost: each start of a server writes one, and this asks only after a
/// server ran.
pub fn stopped_moment(state_root: &Path, sample: Sample, gate: Clock, ask: Ask<'_>) -> Moment {
    let (clock, ..) = ZoneClock::found_in(state_root, sample, Reliance::RecordExpiry);
    clock.moment(
        sample,
        (gate.into(), gate),
        ask,
        BootId::of_this_run(),
        boot::raw(),
    )
}

#[cfg(test)]
mod tests;

/// A build without the hooks of the tests has their fallbacks: no resume waits for a test before
/// its lock.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    /// What a test waits on before the lock of a resume, of which a build without the hooks holds
    /// nothing.
    pub(super) struct BeforeLock;

    #[inline(always)]
    pub(super) fn no_wait() -> BeforeLock {
        BeforeLock
    }

    #[inline(always)]
    pub(super) fn before_lock(_: &BeforeLock) {}
}

/// The hooks of the shared clock: the wait of a test before the lock of a resume, the boot and the raw
/// clock of a test, and the probe of a test of whether a call holds the lock. Only a test build and a
/// debug build with the feature `test-support` hold them.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod hooks {
    use super::SharedClock;

    /// What a test waits on before the lock of a resume.
    #[cfg(test)]
    pub(super) struct BeforeLock(Option<Box<dyn Fn() + Send + Sync>>);

    /// Outside the tests of this crate, nothing waits before the lock of a resume.
    #[cfg(not(test))]
    pub(super) struct BeforeLock;

    #[cfg(test)]
    pub(super) fn no_wait() -> BeforeLock {
        BeforeLock(None)
    }

    #[cfg(not(test))]
    #[inline(always)]
    pub(super) fn no_wait() -> BeforeLock {
        BeforeLock
    }

    /// A resume is about to take the lock: a test waits here where it asked to.
    #[cfg(test)]
    pub(super) fn before_lock(before_lock: &BeforeLock) {
        if let Some(before_lock) = &before_lock.0 {
            before_lock();
        }
    }

    #[cfg(not(test))]
    #[inline(always)]
    pub(super) fn before_lock(_: &BeforeLock) {}

    impl SharedClock {
        /// The same, in the boot `boot_id` with the raw clock `raw`, so a wait of days passes in a
        /// test. It changes neither the wall clock nor the clock of the boot, which the sampler gives.
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        pub fn with_boot_for_tests(
            mut self,
            boot_id: [u8; 16],
            raw: impl Fn() -> std::time::Duration + Send + Sync + 'static,
        ) -> Self {
            self.boot_id = super::BootId::from_bytes(boot_id);
            self.raw = Box::new(raw);
            self
        }

        /// The same, where a test waits in `before_lock` right before the lock of each resume.
        #[cfg(test)]
        pub(super) fn with_before_lock(
            mut self,
            before_lock: impl Fn() + Send + Sync + 'static,
        ) -> Self {
            self.before_lock = BeforeLock(Some(Box::new(before_lock)));
            self
        }

        /// Whether a call holds the lock of the clock now, for a test whose sampler or gate checks
        /// that it runs under the lock. A call of the same thread sees its own lock.
        pub fn locked(&self) -> bool {
            matches!(
                self.clock.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            )
        }
    }
}
