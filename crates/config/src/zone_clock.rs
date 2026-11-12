//! The zone clock: the clock that the expiry sweep of a record reads, and later the sweep of aging
//! (ADR-156 points 9 and 10, ADR-334 point 7, `docs/11-console-parity/01-zone-editing.md`).
//!
//! A restart or a jump of the wall clock must not make records go early. So the clock follows the
//! boot-time clock of the host from a trusted wall reading, and its state is on the disk in
//! `STATE_ROOT/aging.clock`. This module holds the two host clocks ([`Reading`], [`Sample`]), the
//! file ([`read`], [`write`]) and the rules of one server run ([`ZoneClock`]).
//!
//! The rules read no clock: each call takes a [`Sample`] and the verdict of the clock gate. A step
//! of the wall clock holds the clock, and so do a clock more than 5 minutes away from the wall
//! (ADR-354) and an incoherent sample. A quiet hour of boot time with the gate `Synchronized`, or
//! the resume, ends the hold. A change that holds the clock takes effect before its write, and
//! the end of a hold takes effect only after its write, the sync of the directory included. A
//! write that fails holds the clock until the resume.

mod boot;
mod file;

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tadoru_core::Clock;

use crate::ConfigError;

pub use boot::COUNTS_SUSPEND;
pub use file::{ClockFile, ClockUnread, FILE, Hold, HoldEnd, NEW, Stored, read, write};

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

    /// A sample of `wall` between two reads of `boot`, tried up to [`Reading::TRIES`] times
    /// (review ZC-001). The reading pairs the wall time with the later read of the boot clock. So
    /// a pause before the read of the wall moves both, and a pause after it puts the clock behind
    /// the wall, never ahead of it.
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
    /// The state of the last good write. Only the tests read it, to hold the disk to it.
    #[cfg_attr(not(test), allow(dead_code))]
    published: Option<Stored>,
    file_time: Option<SystemTime>,
}

/// What a start found, for the log of its caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// No file: a new clock.
    New,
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
    /// sweeps nothing (ADR-156 point 10).
    pub unwritten: Option<ConfigError>,
}

/// What a tick did.
#[derive(Debug, Default)]
pub struct Tick {
    /// The wall clock stepped since the last tick.
    pub step: Option<Step>,
    /// The clock ran more than 5 minutes away from the wall, over corrections that were no step
    /// each: `Forward` where the wall is ahead of the clock (ADR-354).
    pub drift: Option<Step>,
    /// The sample was not coherent, so the clock holds.
    pub unsampled: bool,
    /// The quiet hour ended a hold.
    pub ended: bool,
    /// A write failed, so the clock holds until the resume.
    pub unwritten: Option<ConfigError>,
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
    Unwritten(ConfigError),
}

impl ZoneClock {
    /// A change of the wall time less the boot time above this, between two ticks, is a step.
    pub const STEP: Duration = Duration::from_secs(5 * 60);
    /// The boot time without a step, with the gate `Synchronized`, that ends a hold of `quiet`.
    pub const QUIET: Duration = Duration::from_secs(60 * 60);
    /// The boot time after which a tick writes the time of the clock again.
    pub const WRITE_EVERY: Duration = Duration::from_secs(60 * 60);

    /// Start the clock on the file in `state_root`, and write the running mark, synced, before it
    /// returns. A file that is there and does not read is the error: the caller decides.
    pub fn start(
        state_root: &Path,
        sample: impl Into<Sample>,
    ) -> Result<(Self, Started), ClockUnread> {
        let sample = sample.into();
        let at = sample.reading();
        let new = state_root.join(NEW);
        let crashed = std::fs::symlink_metadata(&new).is_ok();
        if crashed {
            // A removal that fails leaves the `.new`. The write below then fails, and holds.
            let _ = std::fs::remove_file(&new);
        }
        let stored = match read(state_root) {
            ClockFile::Missing => None,
            ClockFile::Read(stored) => Some(stored),
            ClockFile::Unread(why) => return Err(why),
        };
        let file_time = stored.map(|stored| stored.time());
        // The clock never begins before the time of the file (ADR-156 point 10).
        let begins = file_time.map_or(at.wall, |time| time.max(at.wall));
        let behind = file_time
            .and_then(|time| time.duration_since(at.wall).ok())
            .is_some_and(|gap| gap > Self::STEP);
        let quiet = Some(Hold::new(begins, Duration::ZERO, HoldEnd::Quiet));
        let (found, hold) = match stored.and_then(|stored| stored.hold().copied()) {
            Some(kept) => (Found::Kept, Some(kept)),
            None if crashed || stored.is_some_and(|stored| stored.running()) => {
                (Found::Unclean, quiet)
            }
            None if matches!(sample, Sample::Incoherent(_)) => (Found::Unsampled, quiet),
            None if behind => (Found::BackwardGap, quiet),
            None if stored.is_none() => (Found::New, None),
            None => (Found::Clean, None),
        };
        let mut clock = Self {
            state_root: state_root.to_path_buf(),
            anchor: Reading::new(begins, at.boot),
            last: at,
            hold,
            quiet_from: at.boot,
            written_at: at.boot,
            unwritten: false,
            published: stored,
            file_time,
        };
        let unwritten = clock.publish_or_hold(at);
        Ok((clock, Started { found, unwritten }))
    }

    /// One tick, about once a minute: the step test, the bound of the clock against the wall,
    /// the end of a quiet hour under `gate`, and the hourly write.
    pub fn tick(&mut self, sample: impl Into<Sample>, gate: Clock) -> Tick {
        let mut tick = Tick::default();
        let at = match sample.into() {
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
        // A running clock more than 5 minutes away from the wall holds (ADR-354).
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
            match self.release(at) {
                Ok(()) => tick.ended = true,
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
    pub fn resume(&mut self, sample: impl Into<Sample>, gate: Clock) -> Result<(), ResumeRefused> {
        if gate == Clock::Wrong {
            return Err(ResumeRefused::Wrong);
        }
        let Sample::Coherent(at) = sample.into() else {
            return Err(ResumeRefused::Unsampled);
        };
        self.release(at)
            .map_err(|error| ResumeRefused::Unwritten(self.failed(at, error)))
    }

    /// The clean stop: the file with the running mark clear, and the hold as it is.
    pub fn stop(self, sample: impl Into<Sample>) -> Result<(), ConfigError> {
        let at = sample.into().reading();
        write(
            &self.state_root,
            &Stored::new(self.now(at), false, self.hold),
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

    /// The time of the file at the start, `None` where there was no file.
    pub fn file_time(&self) -> Option<SystemTime> {
        self.file_time
    }

    /// The state of the last good write.
    #[cfg(test)]
    fn published(&self) -> Option<&Stored> {
        self.published.as_ref()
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

    /// Write the state as it is, with the running mark, or hold until the resume.
    fn publish_or_hold(&mut self, at: Reading) -> Option<ConfigError> {
        let error = self
            .publish(at, Stored::new(self.now(at), true, self.hold))
            .err()?;
        Some(self.failed(at, error))
    }

    /// The end of a hold at `at`: the write first, and the change only after it.
    fn release(&mut self, at: Reading) -> Result<(), ConfigError> {
        self.publish(at, Stored::new(at.wall, true, None))?;
        self.hold = None;
        self.anchor = at;
        self.last = at;
        Ok(())
    }

    fn publish(&mut self, at: Reading, stored: Stored) -> Result<(), ConfigError> {
        write(&self.state_root, &stored)?;
        self.published = Some(stored);
        self.written_at = at.boot;
        self.unwritten = false;
        Ok(())
    }

    /// A write failed: hold until the resume, and write that hold at once, so a hold of the
    /// resume that was on the disk stays on it where the failed write took it off after its
    /// rename. Where that write fails too, the next tick tries again.
    fn failed(&mut self, at: Reading, error: ConfigError) -> ConfigError {
        let hold = match self.hold {
            Some(hold) => Hold {
                ends: HoldEnd::Resume,
                ..hold
            },
            None => Hold::new(self.now(at), Duration::ZERO, HoldEnd::Resume),
        };
        self.hold = Some(hold);
        self.unwritten = true;
        let _ = self.publish(at, Stored::new(self.now(at), true, self.hold));
        error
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

#[cfg(test)]
mod tests;
