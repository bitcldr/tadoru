//! When the clock allows a signature, and when a wait can end.
//!
//! A signature carries the time at which it was made, so a wrong clock makes one that no validator
//! takes. A [`Record`] keeps each cause to doubt the clock, and the strictest one decides: after a
//! step forward the word of a time client is enough, and after a step back nothing is until the
//! causes end. A resume ends them, and so does a quiet hour with the verdict for signatures
//! `Synchronized`.
//!
//! The record is not the hold. The hold is for the expiry sweep: the gate of the server ends it,
//! which can know a witness that the active revision does not name, and in a hold no tick looks at
//! the distance of the wall. So the end of a hold ends no cause here.
//!
//! These rules read no clock. They judge the wall as it is now, so a step or a drift that no tick saw
//! yet counts too.
//!
//! What they cannot see is a wrong time that the boot-time clock shares: a jump of the wall while the
//! server was stopped, or a suspend whose length the host took from a wrong battery clock. A time
//! client corrects both, and the step back of that correction is a cause. The record is of one run,
//! and the file holds the hold alone. So a clean restart after the hold ended forgets a cause that was
//! left.

use std::time::{Duration, SystemTime};

use tadoru_core::Clock;

use super::{BootId, Reading, Sample, Step, Tick, WaitLook, ZoneClock, offset, step_of};

/// Why the clock is in doubt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The file of the clock does not read.
    Unread,
    /// The wall clock stepped or ran back in this run.
    Back,
    /// At the start, the wall clock was before the latest time of the file.
    Gap,
    /// The wall clock stepped or ran forward.
    Forward,
    /// The file is missing, and a zone relies on the clock.
    Lost,
    /// The host gave no coherent sample.
    Unsampled,
    /// A write of the file failed.
    Unwritten,
    /// The file of the last run holds the hold, and not its cause.
    Kept,
    /// The last run did not stop cleanly.
    Unclean,
}

/// What a cause asks of the gate for a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Needs {
    /// The end of the causes: no verdict is enough.
    TheEnd,
    /// The verdict `Synchronized`.
    Synchronized,
    /// `Synchronized` or `Assumed`.
    AnyOpenGate,
}

impl Cause {
    /// Each cause, the strictest first.
    const ALL: [Self; 9] = [
        Self::Unread,
        Self::Back,
        Self::Gap,
        Self::Forward,
        Self::Lost,
        Self::Unsampled,
        Self::Unwritten,
        Self::Kept,
        Self::Unclean,
    ];

    /// What the cause asks for. `gap_closed` is the word of [`Record::gap_closed`].
    fn needs(self, gap_closed: bool) -> Needs {
        match self {
            Self::Unread | Self::Back => Needs::TheEnd,
            Self::Gap if !gap_closed => Needs::TheEnd,
            Self::Gap
            | Self::Forward
            | Self::Lost
            | Self::Unsampled
            | Self::Unwritten
            | Self::Kept => Needs::Synchronized,
            Self::Unclean => Needs::AnyOpenGate,
        }
    }

    /// The cause in words, for a refusal.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unread => "aging.clock does not read",
            Self::Back => "the wall clock went back",
            Self::Gap => "the wall clock was before the time of aging.clock at the start",
            Self::Forward => "the wall clock went forward",
            Self::Lost => "aging.clock is missing",
            Self::Unsampled => "the clocks of the host gave no coherent reading",
            Self::Unwritten => "a write of aging.clock failed",
            Self::Kept => "the last run left it held",
            Self::Unclean => "the last run did not stop cleanly",
        }
    }

    const fn bit(self) -> u16 {
        1 << self as u16
    }
}

/// A set of causes.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Causes(u16);

impl Causes {
    /// The causes that hold, from pairs of whether and which.
    pub(super) fn of<const N: usize>(pairs: [(bool, Cause); N]) -> Self {
        let mut causes = Self::default();
        for (_, cause) in pairs.into_iter().filter(|(holds, _)| *holds) {
            causes.insert(cause);
        }
        causes
    }

    pub(super) fn insert(&mut self, cause: Cause) {
        self.0 |= cause.bit();
    }

    /// Whether `cause` is in the set.
    pub fn contains(self, cause: Cause) -> bool {
        self.0 & cause.bit() != 0
    }

    /// Whether there is no cause.
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The causes, the strictest first.
    pub fn iter(self) -> impl Iterator<Item = Cause> {
        Cause::ALL
            .into_iter()
            .filter(move |cause| self.contains(*cause))
    }
}

impl std::fmt::Debug for Causes {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_set().entries(self.iter()).finish()
    }
}

/// The verdict for a signature and a wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningGate {
    pub clock: Clock,
    /// The witness came in this run: at its start the file was surely not there, and it came while
    /// the revision of the start was active.
    pub came: bool,
}

impl From<Clock> for SigningGate {
    fn from(clock: Clock) -> Self {
        Self { clock, came: false }
    }
}

/// What signatures and waits keep of the clock in one run, apart from the hold.
#[derive(Debug)]
pub(super) struct Record {
    /// Each cause since the last end. It is never empty while the clock is held.
    pub(super) causes: Causes,
    /// The outage of the stopped server is open for a wait.
    outage: bool,
    /// The boot time from which the quiet hour counts: the first tick with the verdict
    /// `Synchronized` after the start, the last cause and the last tick with another verdict.
    quiet_from: Option<Duration>,
    /// The reading from which a drift counts: the newest step or drift, the last end, or the start.
    mark: Reading,
    /// The latest time that the file of the start knew, with the boot time of the start.
    latest: Reading,
    /// A person resumed the clock in this run, and no cause came after it.
    pub(super) resumed: bool,
}

impl Record {
    /// The record of a start at `at`, which found `causes`. `latest` is the latest time that the file
    /// knew.
    pub(super) fn start(causes: Causes, outage: bool, latest: SystemTime, at: Reading) -> Self {
        let latest = Reading::new(latest, at.boot());
        // A wall behind the file is the cause `Gap` already, so a drift counts from the wall. A small
        // distance is no cause yet, and it counts.
        let mark = match causes.contains(Cause::Gap) || latest.wall() < at.wall() {
            true => at,
            false => latest,
        };
        Self {
            causes,
            outage,
            latest,
            mark,
            ..Self::trusting(at, false)
        }
    }

    /// The record of a clock that is right at `at`.
    pub(super) fn trusting(at: Reading, resumed: bool) -> Self {
        Self {
            causes: Causes::default(),
            outage: false,
            quiet_from: None,
            mark: at,
            latest: at,
            resumed,
        }
    }

    /// Take `cause`, and start the quiet hour again.
    pub(super) fn insert(&mut self, cause: Cause) {
        self.causes.insert(cause);
        self.quiet_from = None;
        self.resumed = false;
    }

    /// Take what `tick` found at `at`, and the drift that it does not look at in a hold. Then end the
    /// causes and the outage after a quiet hour with `gate` `Synchronized`, but never while the clock
    /// is `held`: some holds end by a resume alone.
    pub(super) fn tick(&mut self, tick: &Tick, at: Reading, gate: Clock, held: bool) {
        if tick.unsampled {
            self.insert(Cause::Unsampled);
            return;
        }
        let drift = self.drift(at);
        for moved in [tick.step, tick.drift, drift].into_iter().flatten() {
            self.insert(moved.cause());
            self.mark = at;
        }
        let quiet = match gate {
            Clock::Synchronized => {
                let from = *self.quiet_from.get_or_insert(at.boot());
                at.boot().saturating_sub(from) >= ZoneClock::QUIET
            }
            _ => {
                self.quiet_from = None;
                false
            }
        };
        let open = self.outage || !self.causes.is_empty();
        if open && !held && quiet {
            *self = Self::trusting(at, false);
        }
    }

    /// The way of the wall from the mark, where it is a step.
    fn drift(&self, at: Reading) -> Option<Step> {
        step_of(offset(at).saturating_sub(offset(self.mark)))
    }

    /// Whether the gap back that the start found is closed. In a run that began with no witness, and
    /// whose witness then came, any correction that brings the wall level with the file, to 5
    /// minutes, closes it. In any other run nothing does: the witness says only that some client
    /// once set the clock.
    fn gap_closed(&self, at: Reading, came: bool) -> bool {
        let behind = step_of(offset(at).saturating_sub(offset(self.latest)));
        came && !matches!(behind, Some(Step::Backward(_)))
    }
}

/// A time at which the clock allowed a signature. Only a permit of the clock makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningTime {
    at: Reading,
    /// The time of the zone clock then.
    clock: SystemTime,
}

impl SigningTime {
    /// The wall time for the signature.
    pub fn wall(&self) -> SystemTime {
        self.at.wall()
    }

    /// The time of the zone clock, by which a sweep takes its limit. It goes back only at a resume.
    pub fn zone_clock(&self) -> SystemTime {
        self.clock
    }

    /// How far the wall clock moved against the boot-time clock from `since` to this time, or `None`
    /// where a signature of `since` still has the time of this clock. So one time says which runs of
    /// a commit have to be made again. [`Ask::since`] asks the same for all of them at once.
    pub fn moved_since(&self, since: &SigningTime) -> Option<Step> {
        step_of(offset(self.at).saturating_sub(offset(since.at)))
    }
}

/// What a caller knows when it asks for a time.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ask<'a> {
    /// The newest inception of the signatures that the zone serves.
    pub newest_inception: Option<SystemTime>,
    /// The time that each run behind this commit got at its start. Empty at a start.
    pub since: &'a [SigningTime],
}

/// Why the clock allows no signature now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoSigning {
    /// No coherent sample, or a gate that changed at each try.
    #[error("the clocks of the host gave no coherent reading; try again")]
    Unsampled,
    /// The gate says `Wrong` or `Unconfirmed`.
    #[error("{}", gate_words(*.0))]
    Gate(Clock),
    /// This cause refuses under the gate of now.
    #[error("the zone clock is in doubt: {}", .0.as_str())]
    Held(Cause),
    /// The wall clock moved against the boot-time clock since the run began, so the signatures of
    /// the run carry another time.
    #[error("the wall clock stepped while the zone was signed; try again")]
    Moved(Step),
    /// No time client set the clock, and it is before the newest signature of the zone.
    #[error(
        "no time client set the clock, and it reads earlier than the signatures of the zone. Set \
         the clock of the host, then run `tadoru zone clock resume` with the server running"
    )]
    BeforeSignatures {
        /// The newest inception of the zone.
        newest_inception: SystemTime,
    },
}

/// Why no wait can end now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WaitBlocked {
    /// No coherent sample, or a gate that changed at each try.
    #[error("the clocks of the host gave no coherent reading; try again")]
    Unsampled,
    /// The gate says `Wrong` or `Unconfirmed`.
    #[error("{}", gate_words(*.0))]
    Gate(Clock),
    /// A cause to doubt the clock is left.
    #[error("the zone clock is in doubt: {}", .0.as_str())]
    Held(Cause),
    /// The outage of the stopped server is open.
    #[error("the zone clock has an open outage of the stopped server")]
    Outage,
    /// No time client set the clock, and nobody resumed the clock in this run.
    #[error(
        "no time client set the clock. Set the clock of the host, then run `tadoru zone clock \
         resume` with the server running"
    )]
    NoResume,
}

/// The words for a gate that is not open.
fn gate_words(gate: Clock) -> &'static str {
    match gate {
        Clock::Wrong => "the wall clock reads earlier than this build. Set the clock of the host",
        _ => "no time client has set the clock yet",
    }
}

/// What the clock says at one moment, from one sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    /// The time for a signature, or why there is none.
    pub signing: Result<SigningTime, NoSigning>,
    /// The look for the waits.
    pub wait: WaitLook,
}

impl ZoneClock {
    /// How far the wall can be before the newest inception under `Assumed`.
    const BEFORE_INCEPTION: Duration = Duration::from_secs(60 * 60);

    /// What the clock says at `sample` under `gate`, in the boot `boot_id` at its raw time `raw`.
    pub(super) fn moment(
        &self,
        sample: Sample,
        gate: SigningGate,
        ask: Ask<'_>,
        boot_id: BootId,
        raw: Duration,
    ) -> Moment {
        Moment {
            signing: self.signing(sample, gate, ask),
            wait: WaitLook::new(boot_id, raw, self.wait_end(sample, gate.clock)),
        }
    }

    fn signing(
        &self,
        sample: Sample,
        SigningGate { clock: gate, came }: SigningGate,
        ask: Ask<'_>,
    ) -> Result<SigningTime, NoSigning> {
        let Sample::Coherent(at) = sample else {
            return Err(NoSigning::Unsampled);
        };
        if gate.grace() {
            return Err(NoSigning::Gate(gate));
        }
        let gap_closed = self.record.gap_closed(at, came);
        let refuses = |cause: &Cause| match cause.needs(gap_closed) {
            Needs::TheEnd => true,
            Needs::Synchronized => gate != Clock::Synchronized,
            Needs::AnyOpenGate => false,
        };
        if let Some(cause) = self.causes_at(at).iter().find(refuses) {
            return Err(NoSigning::Held(cause));
        }
        let now = SigningTime {
            at,
            clock: self.now(at),
        };
        if let Some(step) = ask.since.iter().find_map(|since| now.moved_since(since)) {
            return Err(NoSigning::Moved(step));
        }
        if let Some(newest_inception) = ask.newest_inception.filter(|newest| {
            gate == Clock::Assumed
                && !self.record.resumed
                && newest
                    .duration_since(at.wall)
                    .is_ok_and(|before| before > Self::BEFORE_INCEPTION)
        }) {
            return Err(NoSigning::BeforeSignatures { newest_inception });
        }
        Ok(now)
    }

    /// Whether a wait that proved its time can end now.
    fn wait_end(&self, sample: Sample, gate: Clock) -> Result<(), WaitBlocked> {
        let Sample::Coherent(at) = sample else {
            return Err(WaitBlocked::Unsampled);
        };
        if gate.grace() {
            return Err(WaitBlocked::Gate(gate));
        }
        if let Some(cause) = self.causes_at(at).iter().next() {
            return Err(WaitBlocked::Held(cause));
        }
        if self.record.outage {
            return Err(WaitBlocked::Outage);
        }
        if gate == Clock::Assumed && !self.record.resumed {
            return Err(WaitBlocked::NoResume);
        }
        Ok(())
    }

    /// The causes of the record, with a step since the last tick and the drift of now.
    fn causes_at(&self, at: Reading) -> Causes {
        let mut causes = self.record.causes;
        let step = step_of(offset(at).saturating_sub(offset(self.last)));
        for moved in [step, self.record.drift(at)].into_iter().flatten() {
            causes.insert(moved.cause());
        }
        causes
    }
}

#[cfg(test)]
mod tests;
