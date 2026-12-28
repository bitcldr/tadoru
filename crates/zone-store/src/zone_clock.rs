//! The zone clock: the clock that the expiry sweep of a record reads, and later the sweep of aging.
//!
//! A restart or a jump of the wall clock must not make records go early. So the clock follows the
//! boot-time clock of the host from a trusted wall reading, and its state is on the disk in
//! `STATE_ROOT/aging.clock`. This module holds the two host clocks ([`Reading`], [`Sample`]), the
//! file ([`read`], [`write()`]) and the rules of one server run ([`ZoneClock`]).
//!
//! The rules read no clock: each call takes a [`Sample`] and the verdict of the clock gate. A step
//! of the wall clock holds the clock, and so do a clock more than 5 minutes away from the wall
//! and an incoherent sample. A quiet hour of boot time with the gate `Synchronized`, or
//! the resume, ends the hold. A change that holds the clock takes effect before its write, and
//! the end of a hold takes effect only after its write, the sync of the directory included. A
//! write that fails holds the clock until the resume.
//!
//! It fails closed: a missing file where a zone relies on the clock, and a file that does not
//! read, hold it until the resume. A start after a stop opens the outage of the stopped server,
//! and [`ZoneClock::limit`] keeps the records of the outage until it ends.
//!
//! The clock also says when a signature can be made ([`SharedClock::with_signing_time`]) and how much
//! time a wait has proved ([`Wait`]). For these it keeps a record of its own, with each cause
//! ([`Cause`]) and its own quiet hour, which changes nothing of the hold.

mod boot;
mod file;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod hooks;
mod shared;
mod signing;
mod wait;

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tadoru_core::Clock;

use boot::BootId;
pub use boot::COUNTS_SUSPEND;
use file::{Aside, set_aside};
pub use file::{
    ClockFile, ClockUnread, DAMAGED, FILE, Failed, Hold, HoldEnd, NEW, Stored, Unwritten, read,
    write,
};
pub use shared::{
    ClockGone, ClockSnapshot, NO_TIME_WITNESS, SharedClock, resume_stopped, stopped_moment,
};
use signing::Record;
pub use signing::{Ask, Cause, Causes, Moment, NoSigning, SigningGate, SigningTime, WaitBlocked};
pub use wait::{Evidence, Looked, NotYet, StoredWait, Wait, WaitLook, WaitUnread, Why};

/// One reading of the wall clock and the boot-time clock, taken together.
///
/// The rules of the clock take a reading as an argument and read no clock themselves, so a test
/// and the fake clock of a scheduler give any pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    wall: SystemTime,
    boot: Duration,
}

impl Reading {
    /// The longest time between the two reads of the boot clock around the read of the wall
    /// clock. A sample that takes longer had a pause or a suspend inside it.
    pub const BRACKET: Duration = Duration::from_secs(1);
    /// The tries of [`Reading::sample`] before it gives up.
    pub const TRIES: u32 = 3;

    /// The two clocks of the host now.
    pub fn now() -> Sample {
        Self::sample(boot::now, SystemTime::now)
    }

    /// A sample of `wall` between two reads of `boot`, tried up to [`Reading::TRIES`] times. The
    /// reading pairs the wall time with the later read of the boot clock. So a pause before the
    /// read of the wall moves both, and a pause after it puts the clock behind the wall, never
    /// ahead of it.
    pub fn sample(
        mut boot: impl FnMut() -> Duration,
        mut wall: impl FnMut() -> SystemTime,
    ) -> Sample {
        let mut tries = 0;
        loop {
            let before = boot();
            let at = wall();
            let after = boot();
            let reading = Self {
                wall: at,
                boot: after,
            };
            tries += 1;
            if after.saturating_sub(before) <= Self::BRACKET {
                return Sample::Coherent(reading);
            }
            if tries >= Self::TRIES {
                return Sample::Incoherent(reading);
            }
        }
    }

    /// A reading of the wall time `wall` at the boot time `boot`.
    pub fn new(wall: SystemTime, boot: Duration) -> Self {
        Self { wall, boot }
    }

    /// The wall time of the reading.
    pub fn wall(&self) -> SystemTime {
        self.wall
    }

    /// The boot time of the reading: the time since the host started, a suspend included where
    /// [`COUNTS_SUSPEND`] says so.
    pub fn boot(&self) -> Duration {
        self.boot
    }
}

/// A reading of the host, and whether its two reads of the boot clock came close enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sample {
    /// The wall clock was read between two reads of the boot clock at most
    /// [`Reading::BRACKET`] apart.
    Coherent(Reading),
    /// No try came that close: a pause fell inside each one. The reading puts the clock behind
    /// the wall, and the clock holds on it.
    Incoherent(Reading),
}

impl Sample {
    /// The reading, coherent or not.
    pub fn reading(&self) -> Reading {
        match self {
            Self::Coherent(reading) | Self::Incoherent(reading) => *reading,
        }
    }
}

impl From<Reading> for Sample {
    fn from(reading: Reading) -> Self {
        Self::Coherent(reading)
    }
}

/// The zone clock of one server run: the anchor in memory, and the state that `aging.clock`
/// holds.
#[derive(Debug)]
pub struct ZoneClock {
    state_root: PathBuf,
    /// The trusted wall reading. The clock time is its wall time plus the boot time since it. Only
    /// the start, the end of a hold and the resume move it.
    anchor: Reading,
    /// The reading of the last tick, or of the start, for the step test.
    last: Reading,
    hold: Option<Hold>,
    /// The boot time of the last step, or of the start for a hold found at the start.
    quiet_from: Duration,
    /// The boot time of the last good write.
    written_at: Duration,
    /// The last write failed, so the next tick writes again.
    unwritten: bool,
    /// Where the last write that this clock meant failed, until a later write takes: the write that
    /// `failed` makes at once to keep the hold does not clear it.
    last_failed: Option<Failed>,
    /// The state of the last good write. Only the tests read it, to hold the disk to it, so a build
    /// that is no test of this crate keeps nothing here.
    published: hooks::Published,
    file_time: Option<SystemTime>,
    /// The start of the outage of the stopped server: the time of the file at the start, where the
    /// clock began later. Each write keeps it as the time of the file until the outage ends, so a
    /// restart opens the same outage again.
    outage: Option<SystemTime>,
    /// The file on the disk did not read, and the clock does not write over it. The file itself
    /// holds the clock over a restart. Only the resume moves it aside.
    keeps_file: bool,
    /// What signatures and waits keep. The hold and the outage above are for the sweep alone.
    record: Record,
}

/// Whether a zone of the active generation relies on the clock, from its published
/// configuration. A zone that is frozen or stopped counts too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reliance {
    /// A zone has `record_expiry`, so a missing file holds the clock until the resume.
    RecordExpiry,
    /// No zone relies on the clock.
    Nothing,
}

/// The limit of one sweep, from [`ZoneClock::limit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    /// Each record whose expiry time is at or before this goes.
    pub through: SystemTime,
    /// The clock time now.
    pub now: SystemTime,
    /// The start of an open outage. A record whose time is after `through` and at or before `now`
    /// waits for its end: the reason `outage`.
    pub outage: Option<SystemTime>,
}

/// Why no sweep can run now. The order of the checks is the gate, then the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocked {
    /// The gate says `Wrong` or `Unconfirmed`: the reason `gate`.
    Gate(Clock),
    /// The clock is held: the reason `clock`.
    Held(HoldEnd),
    /// The sample is incoherent: the reason `clock`.
    Unsampled,
}

/// What a start found, for the log of its caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// No file, and no zone relies on the clock: a new clock.
    New,
    /// No file, and a zone relies on the clock: the clock holds until the resume, and the new file
    /// holds that hold.
    Lost,
    /// A file that does not read: the clock holds until the resume, and keeps the file.
    Unread(ClockUnread),
    /// A file of a clean stop, with no hold.
    Clean,
    /// A file with a hold, which stays.
    Kept,
    /// The running mark set, or a `.new` that a crash left: the last run did not stop cleanly, so
    /// the file may not hold its last change. The clock holds for a quiet hour.
    Unclean,
    /// The two clocks gave no coherent sample at the start. The clock holds for a quiet hour.
    Unsampled,
    /// The wall clock more than 5 minutes before the time of the file: a step back while the
    /// server was stopped. The clock holds for a quiet hour.
    BackwardGap,
}

/// What a start did.
#[derive(Debug)]
pub struct Started {
    pub found: Found,
    /// The write of the running mark failed, so the clock holds until the resume, and this run
    /// sweeps nothing.
    pub unwritten: Option<Unwritten>,
}

/// What a tick did.
#[derive(Debug, Default)]
pub struct Tick {
    /// The wall clock stepped since the last tick.
    pub step: Option<Step>,
    /// The clock ran more than 5 minutes away from the wall, over corrections that were no step
    /// each: `Forward` where the wall is ahead of the clock.
    pub drift: Option<Step>,
    /// The sample was not coherent, so the clock holds.
    pub unsampled: bool,
    /// The quiet hour ended a hold.
    pub ended: bool,
    /// The quiet hour ended the outage of the stopped server.
    pub outage_ended: bool,
    /// A write failed, so the clock holds until the resume.
    pub unwritten: Option<Unwritten>,
}

/// What a resume did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resumed {
    /// The wall time that the clock took.
    pub at: SystemTime,
    /// Whether a hold ended. Where it says no, the resume can still have ended an outage.
    pub held_before: bool,
}

/// A step of the wall clock against the boot-time clock, or against the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Forward(Duration),
    Backward(Duration),
}

/// Why a resume did not end the hold.
#[derive(Debug, thiserror::Error)]
pub enum ResumeRefused {
    /// The clock gate says `Wrong`: the wall clock is before the floor of this build.
    #[error("the clock reads earlier than this build, so the resume would trust a wrong time")]
    Wrong,
    /// The two clocks gave no coherent sample, so the resume would trust a reading that a pause
    /// cut in two.
    #[error(
        "the clocks of the host gave no coherent reading, so the zone clock stays held; try again"
    )]
    Unsampled,
    /// The write of the end of the hold failed, so the clock still holds until the resume. The
    /// error says where the sync of the directory failed after the file was written.
    #[error("the zone clock is still held: {0}")]
    Unwritten(Unwritten),
    /// The resume with the server stopped is on the disk, and the clear of the running mark after
    /// it failed, so the next start holds the clock for one quiet hour.
    #[error("the resume is written, and the running mark could not be cleared: {0}")]
    Unfinished(Unwritten),
    /// The clock of the server is stopped: nothing writes.
    #[error("the zone clock of this server is stopped")]
    Stopped,
    /// A panic left the lock of the clock poisoned: nothing writes in this run.
    #[error("the zone clock of this server broke after a panic, and holds until a restart")]
    Poisoned,
}

impl ZoneClock {
    /// A change of the wall time less the boot time above this, between two ticks, is a step.
    pub const STEP: Duration = Duration::from_secs(5 * 60);
    /// The boot time without a step, with the gate `Synchronized`, that ends a hold of `quiet`.
    pub const QUIET: Duration = Duration::from_secs(60 * 60);
    /// The boot time after which a tick writes the file again.
    pub const WRITE_EVERY: Duration = Duration::from_secs(60 * 60);

    /// Start the clock on the file in `state_root`, and write the running mark, synced, before it
    /// returns. It fails closed: a file that does not read, and a missing file where a zone relies
    /// on the clock, hold until the resume.
    pub fn start(
        state_root: &Path,
        sample: impl Into<Sample>,
        reliance: Reliance,
    ) -> (Self, Started) {
        let sample = sample.into();
        let (mut clock, found, crashed) = Self::found_in(state_root, sample, reliance);
        if crashed {
            // A removal that fails leaves the `.new`. The write below then fails, and holds.
            let _ = std::fs::remove_file(state_root.join(NEW));
        }
        let unwritten = clock.publish_or_hold(sample.reading());
        clock.show_held();
        (clock, Started { found, unwritten })
    }

    /// The clock that a start at `sample` finds in `state_root`, and whether a `.new` of a crash is
    /// there. It writes nothing.
    fn found_in(state_root: &Path, sample: Sample, reliance: Reliance) -> (Self, Found, bool) {
        let at = sample.reading();
        let crashed = std::fs::symlink_metadata(state_root.join(NEW)).is_ok();
        let (stored, unread) = match read(state_root) {
            ClockFile::Missing => (None, None),
            ClockFile::Read(stored) => (Some(stored), None),
            ClockFile::Unread(why) => (None, Some(why)),
        };
        let file_time = stored.map(|stored| stored.time());
        // The clock never begins before the time of the file.
        let begins = file_time.map_or(at.wall, |time| time.max(at.wall));
        let behind = file_time
            .and_then(|time| time.duration_since(at.wall).ok())
            .is_some_and(|gap| gap > Self::STEP);
        let quiet = Some(Hold::new(begins, Duration::ZERO, HoldEnd::Quiet));
        let resume = Some(Hold::new(begins, Duration::ZERO, HoldEnd::Resume));
        let lost = stored.is_none() && reliance == Reliance::RecordExpiry;
        let (found, hold) = match (
            unread.clone(),
            stored.and_then(|stored| stored.hold().copied()),
        ) {
            (Some(why), _) => (Found::Unread(why), resume),
            (None, _) if lost => (Found::Lost, resume),
            (None, Some(kept)) => (Found::Kept, Some(kept)),
            (None, None) if crashed || stored.is_some_and(|stored| stored.running()) => {
                (Found::Unclean, quiet)
            }
            (None, None) if matches!(sample, Sample::Incoherent(_)) => (Found::Unsampled, quiet),
            (None, None) if behind => (Found::BackwardGap, quiet),
            (None, None) if stored.is_none() => (Found::New, None),
            (None, None) => (Found::Clean, None),
        };
        // The time of the file stays at the start of an open outage, so a hold can begin later.
        let latest = file_time.max(stored.and_then(|stored| stored.hold().map(Hold::since)));
        let gap = latest
            .and_then(|latest| latest.duration_since(at.wall).ok())
            .is_some_and(|gap| gap > Self::STEP);
        // Each cause that the start sees, where `found` names the first alone.
        let kept = stored.and_then(|stored| stored.hold().copied());
        let causes = Causes::of([
            (unread.is_some(), Cause::Unread),
            (lost, Cause::Lost),
            (kept.is_some(), Cause::Kept),
            (
                kept.is_some_and(|hold| hold.steps > Duration::ZERO),
                Cause::Forward,
            ),
            (
                crashed || stored.is_some_and(|stored| stored.running()),
                Cause::Unclean,
            ),
            (matches!(sample, Sample::Incoherent(_)), Cause::Unsampled),
            (gap, Cause::Gap),
        ]);
        let clock = Self {
            state_root: state_root.to_path_buf(),
            anchor: Reading::new(begins, at.boot),
            last: at,
            hold,
            quiet_from: at.boot,
            written_at: at.boot,
            unwritten: false,
            last_failed: None,
            published: hooks::published(stored),
            file_time,
            // The outage of the stopped server: from the time of the file to the start.
            outage: file_time.filter(|time| *time < begins),
            keeps_file: unread.is_some(),
            record: Record::start(
                causes,
                file_time.is_some_and(|time| time < begins),
                latest.unwrap_or(at.wall),
                at,
            ),
        };
        (clock, found, crashed)
    }

    /// One tick, about once a minute: the step test, the bound of the clock against the wall,
    /// the end of a quiet hour under `gate`, and the hourly write.
    pub fn tick(&mut self, sample: impl Into<Sample>, gate: Clock) -> Tick {
        self.tick_for(sample.into(), gate, gate)
    }

    /// [`ZoneClock::tick`], with the verdict `signing` for the quiet hour of signatures and waits.
    fn tick_for(&mut self, sample: Sample, gate: Clock, signing: Clock) -> Tick {
        let tick = self.tick_held(sample, gate);
        self.record
            .tick(&tick, sample.reading(), signing, self.hold.is_some());
        self.show_held();
        tick
    }

    fn tick_held(&mut self, sample: Sample, gate: Clock) -> Tick {
        let mut tick = Tick::default();
        let at = match sample {
            Sample::Coherent(at) => at,
            Sample::Incoherent(at) => {
                // The step test keeps the last coherent reading, and the quiet hour starts again.
                tick.unsampled = true;
                self.hold_quiet(at, Duration::ZERO);
                tick.unwritten = self.publish_or_hold(at);
                return tick;
            }
        };
        let change = offset(at).saturating_sub(offset(self.last));
        self.last = at;
        if let Some(step) = step_of(change) {
            self.hold_quiet(at, step.forward());
            tick.step = Some(step);
            tick.unwritten = self.publish_or_hold(at);
            return tick;
        }
        // A running clock more than 5 minutes away from the wall holds.
        let gap = nanos_since_1970(at.wall).saturating_sub(nanos_since_1970(self.now(at)));
        if let Some(drift) = step_of(gap).filter(|_| self.hold.is_none()) {
            self.hold_quiet(at, drift.forward());
            tick.drift = Some(drift);
            tick.unwritten = self.publish_or_hold(at);
            return tick;
        }
        let quiet = at.boot.saturating_sub(self.quiet_from) >= Self::QUIET;
        if self.hold.is_some_and(|hold| hold.ends == HoldEnd::Quiet)
            && quiet
            && gate == Clock::Synchronized
        {
            let outage = self.outage.is_some();
            match self.release(at) {
                Ok(()) => (tick.ended, tick.outage_ended) = (true, outage),
                Err(error) => tick.unwritten = Some(self.failed(at, error)),
            }
            return tick;
        }
        if self.hold.is_none() && self.outage.is_some() && quiet && gate == Clock::Synchronized {
            match self.release(at) {
                Ok(()) => tick.outage_ended = true,
                Err(error) => tick.unwritten = Some(self.failed(at, error)),
            }
            return tick;
        }
        if self.unwritten || at.boot.saturating_sub(self.written_at) >= Self::WRITE_EVERY {
            tick.unwritten = self.publish_or_hold(at);
        }
        tick
    }

    /// The resume: trust the wall clock as it is, and end any hold. The gate `Wrong` and an
    /// incoherent sample refuse it, and then nothing changes.
    /// The step test then counts from this reading, so the next tick does not take the change
    /// that the resume accepted for a step.
    pub fn resume(
        &mut self,
        sample: impl Into<Sample>,
        gate: Clock,
    ) -> Result<Resumed, ResumeRefused> {
        let answer = self.resume_held(sample.into(), gate);
        self.show_held();
        answer
    }

    fn resume_held(&mut self, sample: Sample, gate: Clock) -> Result<Resumed, ResumeRefused> {
        if gate == Clock::Wrong {
            return Err(ResumeRefused::Wrong);
        }
        let Sample::Coherent(at) = sample else {
            return Err(ResumeRefused::Unsampled);
        };
        let held_before = self.hold.is_some();
        if self.keeps_file {
            // A file that did not read goes aside first, for a person. A rename that fails moves
            // nothing, and the next resume tries again. After the rename the file is the clock's
            // own, so the writes go on, and a failed sync of the directory is a failed write.
            match set_aside(&self.state_root) {
                Ok(()) => {}
                Err(Aside::Unmoved(error)) => return Err(ResumeRefused::Unwritten(error)),
                Err(Aside::Unsynced(error)) => {
                    self.keeps_file = false;
                    return Err(ResumeRefused::Unwritten(self.failed(at, error)));
                }
            }
            self.keeps_file = false;
        }
        match self.release(at) {
            Ok(()) => {
                self.record = Record::trusting(at, true);
                Ok(Resumed {
                    at: at.wall,
                    held_before,
                })
            }
            Err(error) => Err(ResumeRefused::Unwritten(self.failed(at, error))),
        }
    }

    /// The limit of a sweep now, read from the state that is on the disk. The gate comes first,
    /// then the hold and the sample. A clock that runs gives the limit: now, or the start of an
    /// open outage, where the records after it wait.
    pub fn limit(&self, sample: impl Into<Sample>, gate: Clock) -> Result<Limit, Blocked> {
        if matches!(gate, Clock::Wrong | Clock::Unconfirmed) {
            return Err(Blocked::Gate(gate));
        }
        if let Some(hold) = &self.hold {
            return Err(Blocked::Held(hold.ends));
        }
        let Sample::Coherent(at) = sample.into() else {
            return Err(Blocked::Unsampled);
        };
        let now = self.now(at);
        Ok(Limit {
            through: self.outage.map_or(now, |since| since.min(now)),
            now,
            outage: self.outage,
        })
    }

    /// The clean stop: the file with the running mark clear, and the hold as it is.
    pub fn stop(self, sample: impl Into<Sample>) -> Result<(), Unwritten> {
        if self.keeps_file {
            return Ok(());
        }
        let at = sample.into().reading();
        write(
            &self.state_root,
            &Stored::new(self.time_to_write(at), false, self.hold),
        )
    }

    /// The clock time at `at`.
    pub fn now(&self, at: Reading) -> SystemTime {
        self.anchor
            .wall
            .checked_add(at.boot.saturating_sub(self.anchor.boot))
            .unwrap_or(self.anchor.wall)
    }

    /// The hold, or `None` where the clock runs.
    pub fn hold(&self) -> Option<&Hold> {
        self.hold.as_ref()
    }

    /// The time of the file at the start, `None` where there was no file or it did not read.
    pub fn file_time(&self) -> Option<SystemTime> {
        self.file_time
    }

    /// Where the last write that this clock meant failed, until a later write takes.
    pub fn last_failed(&self) -> Option<Failed> {
        self.last_failed
    }

    /// The start of the open outage of the stopped server, `None` where none is open.
    pub fn outage(&self) -> Option<SystemTime> {
        self.outage
    }

    /// Hold the clock for a quiet hour from `at`, or start the quiet hour of a hold again, and
    /// add `forward` to its steps.
    fn hold_quiet(&mut self, at: Reading, forward: Duration) {
        let hold = match self.hold {
            None => Hold::new(self.now(at), forward, HoldEnd::Quiet),
            Some(hold) => Hold {
                steps: hold.steps.saturating_add(forward),
                ..hold
            },
        };
        self.hold = Some(hold);
        self.quiet_from = at.boot;
    }

    /// The time that a write gives the file: the clock time, or the start of an open outage, which
    /// stays the time of the file until the outage ends.
    fn time_to_write(&self, at: Reading) -> SystemTime {
        self.outage.unwrap_or_else(|| self.now(at))
    }

    /// Write the state as it is, with the running mark, or hold until the resume.
    fn publish_or_hold(&mut self, at: Reading) -> Option<Unwritten> {
        let error = self
            .publish(at, Stored::new(self.time_to_write(at), true, self.hold))
            .err()?;
        Some(self.failed(at, error))
    }

    /// The end of a hold or of the outage at `at`: the write first, and the change only after it.
    fn release(&mut self, at: Reading) -> Result<(), Unwritten> {
        self.publish(at, Stored::new(at.wall, true, None))?;
        self.hold = None;
        self.outage = None;
        self.anchor = at;
        self.last = at;
        Ok(())
    }

    /// One write. Over a file that did not read, a write writes nothing, and the file stays.
    fn publish(&mut self, at: Reading, stored: Stored) -> Result<(), Unwritten> {
        if self.keeps_file {
            return Ok(());
        }
        write(&self.state_root, &stored)?;
        hooks::publish(&mut self.published, stored);
        self.written_at = at.boot;
        self.unwritten = false;
        self.last_failed = None;
        Ok(())
    }

    /// A write failed: hold until the resume, and write that hold at once, so a hold of the
    /// resume that was on the disk stays on it where the failed write took it off after its
    /// rename. Where that write fails too, the next tick tries again.
    fn failed(&mut self, at: Reading, error: Unwritten) -> Unwritten {
        let hold = match self.hold {
            Some(hold) => Hold {
                ends: HoldEnd::Resume,
                ..hold
            },
            None => Hold::new(self.now(at), Duration::ZERO, HoldEnd::Resume),
        };
        self.hold = Some(hold);
        self.record.insert(Cause::Unwritten);
        self.unwritten = true;
        let _ = self.publish(at, Stored::new(self.time_to_write(at), true, self.hold));
        self.last_failed = Some(error.failed());
        error
    }

    /// Set the gauge `dns_zone_clock_held` from the hold. A start, each tick and each resume set
    /// it, so a recorder that a later generation installs reads it within a tick. An open outage
    /// alone gives 0.
    fn show_held(&self) {
        metrics::gauge!(crate::telemetry::ZONE_CLOCK_HELD)
            .set(f64::from(u8::from(self.hold.is_some())));
    }
}

/// The step that a change of `change` signed nanoseconds is, where it is more than
/// [`ZoneClock::STEP`].
fn step_of(change: i128) -> Option<Step> {
    if change.unsigned_abs() <= ZoneClock::STEP.as_nanos() {
        return None;
    }
    let size = Duration::from_nanos(u64::try_from(change.unsigned_abs()).unwrap_or(u64::MAX));
    Some(match change > 0 {
        true => Step::Forward(size),
        false => Step::Backward(size),
    })
}

impl Step {
    /// The cause that the step is.
    fn cause(self) -> Cause {
        match self {
            Self::Forward(_) => Cause::Forward,
            Self::Backward(_) => Cause::Back,
        }
    }

    /// The forward part, which adds to the steps of a hold.
    fn forward(self) -> Duration {
        match self {
            Self::Forward(size) => size,
            Self::Backward(_) => Duration::ZERO,
        }
    }
}

/// The wall time less the boot time, in signed nanoseconds.
fn offset(at: Reading) -> i128 {
    nanos_since_1970(at.wall).saturating_sub(nanos(at.boot))
}

/// A time in signed nanoseconds since 1970: a time before 1970 counts below zero.
fn nanos_since_1970(at: SystemTime) -> i128 {
    match at.duration_since(UNIX_EPOCH) {
        Ok(since) => nanos(since),
        Err(before) => -nanos(before.duration()),
    }
}

fn nanos(duration: Duration) -> i128 {
    i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX)
}

/// The faults of a write of the clock in a state root, for the tests of other crates.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use hooks::{
    clock_failures_left_for_tests, fail_next_directory_sync_for_tests, fail_next_write_for_tests,
    synchronized_for_tests,
};

/// A build without the hooks of the tests has their fallbacks: a clock keeps no state of its last
/// good write for a test.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    use super::Stored;

    /// The state of the last good write, of which a build without the hooks keeps nothing.
    #[derive(Debug)]
    pub(super) struct Published;

    #[inline(always)]
    pub(super) fn published(_: Option<Stored>) -> Published {
        Published
    }

    #[inline(always)]
    pub(super) fn publish(_: &mut Published, _: Stored) {}
}

#[cfg(test)]
mod tests;
