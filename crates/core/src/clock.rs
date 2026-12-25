//! How far the server trusts the wall clock, for DNSSEC.
//!
//! A signature is judged against the time, and a Raspberry Pi has no clock that survives a power
//! cut. So the gate reads three things: the floor, a time this binary cannot come before; a grace
//! window after the start; and a witness that a time client set the clock. It reads no clock
//! itself, so every rule is a unit test.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

/// How far the server trusts the wall clock. Read once for each answer that is validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clock {
    /// Earlier than the floor. Wrong for certain, whatever else says otherwise.
    Wrong,
    /// Past the floor, no witness yet, and inside the grace window.
    Unconfirmed,
    /// Past the floor, and the witness file exists.
    Synchronized,
    /// Past the floor, the grace window has ended, and there is no witness.
    Assumed,
}

impl Clock {
    /// Every verdict, for the gauge that gives 1 to the current one and 0 to the others.
    pub const ALL: [Self; 4] = [
        Self::Wrong,
        Self::Unconfirmed,
        Self::Synchronized,
        Self::Assumed,
    ];

    /// The word the health report and the gauge give this verdict.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wrong => "wrong",
            Self::Unconfirmed => "unconfirmed",
            Self::Synchronized => "synchronized",
            Self::Assumed => "assumed",
        }
    }

    /// Whether the grace policy applies: the grace names skip validation, and a failure on the times
    /// is this server's own rather than the zone's.
    pub const fn grace(self) -> bool {
        matches!(self, Self::Wrong | Self::Unconfirmed)
    }

    /// The extra text of Extended DNS Error 5 on a grace answer. Empty where the grace policy does
    /// not apply. The text is fixed, so a client and an operator can search for it.
    pub const fn grace_text(self) -> &'static str {
        match self {
            Self::Wrong => "not validated: the clock reads earlier than this build",
            Self::Unconfirmed => "not validated: no time client has set the clock yet",
            Self::Synchronized | Self::Assumed => "",
        }
    }

    /// The extra text of Extended DNS Error 14 on the SERVFAIL the gate causes. Empty where the
    /// grace policy does not apply.
    pub const fn refusal_text(self) -> &'static str {
        match self {
            Self::Wrong => "the clock reads earlier than this build, so no signature can be judged",
            Self::Unconfirmed => {
                "a signature time failed, and no time client has set the clock yet"
            }
            Self::Synchronized | Self::Assumed => "",
        }
    }
}

/// The clock gate: the floor, the grace deadline and the witness.
///
/// In `core` because `resolver`, `pipeline`, `api` and the binary read one gate, and none of them may
/// depend on the others. An `Arc<ClockGate>` holds it. Every field is set once or is atomic, so a
/// read takes no lock.
#[derive(Debug)]
pub struct ClockGate {
    floor: SystemTime,
    started: Instant,
    /// Seconds from `started` to the end of the grace window. Only `shorten` changes it.
    deadline: AtomicU64,
    /// Set once the window is seen to have ended, and never cleared. So `Unconfirmed` never comes
    /// back after `Assumed`, whatever `Instant` a later caller passes.
    ended: AtomicBool,
    /// Set once, by the witness task, and never cleared.
    witnessed: AtomicBool,
    /// Answers the gate stopped since the start: grace names answered, and SERVFAILs it caused.
    graced: AtomicU64,
    refused: AtomicU64,
}

/// What the gate says, as a plain value for the health report and the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockReport {
    pub clock: Clock,
    pub wall: SystemTime,
    pub floor: SystemTime,
    pub witnessed: bool,
    /// The time left in the grace window, zero once it ended.
    pub grace_left: Duration,
    pub graced: u64,
    pub refused: u64,
}

impl ClockGate {
    /// A gate with `floor`, started at `started`, whose grace window lasts `window`.
    pub fn new(floor: SystemTime, started: Instant, window: Duration) -> Self {
        Self {
            floor,
            started,
            deadline: AtomicU64::new(window.as_secs()),
            ended: AtomicBool::new(false),
            witnessed: AtomicBool::new(false),
            graced: AtomicU64::new(0),
            refused: AtomicU64::new(0),
        }
    }

    /// The verdict at `wall` by the system clock and `now` by the monotonic one. The first rule that
    /// holds wins: earlier than the floor is `Wrong`, a witness is `Synchronized`, inside the window
    /// is `Unconfirmed`, and otherwise `Assumed`. The floor comes first, so a witness does not
    /// overrule it: an attacker on the path can move an unauthenticated time client, and not the
    /// floor.
    pub fn clock(&self, wall: SystemTime, now: Instant) -> Clock {
        self.clock_with(wall, now, self.witnessed.load(Ordering::Relaxed))
    }

    /// [`Self::clock`] with the word of another witness, `witnessed`, in the place of the one that
    /// this gate was told of. The floor and the grace window are those of this gate.
    pub fn clock_with(&self, wall: SystemTime, now: Instant, witnessed: bool) -> Clock {
        self.read(wall, now, witnessed).0
    }

    /// The verdict with the end of the window that it came from, read once, so a report is one
    /// moment.
    fn read(&self, wall: SystemTime, now: Instant, witnessed: bool) -> (Clock, Instant) {
        let deadline = self.deadline_at();
        let ended = self.ended.load(Ordering::Relaxed) || now >= deadline;
        if ended {
            self.ended.store(true, Ordering::Relaxed);
        }
        let clock = if wall < self.floor {
            Clock::Wrong
        } else if witnessed {
            Clock::Synchronized
        } else if ended {
            Clock::Assumed
        } else {
            Clock::Unconfirmed
        };
        (clock, deadline)
    }

    /// The witness appeared: a time client set the clock. Once set, never cleared.
    pub fn witness(&self) {
        self.witnessed.store(true, Ordering::Relaxed);
    }

    /// A new grace window from a new revision of `node.toml`. The deadline only moves earlier, so a
    /// verdict of `Assumed` or `Synchronized` never goes back to `Unconfirmed`. A larger value waits
    /// for the next start, and 0 ends the window at once.
    pub fn shorten(&self, window: Duration) {
        self.deadline.fetch_min(window.as_secs(), Ordering::Relaxed);
    }

    /// The grace window the gate holds now, from the start: the shortest that the start and every
    /// revision asked for, in whole seconds. It only shortens, so a revision that asks for more
    /// than this waits for the next start.
    pub fn window(&self) -> Duration {
        Duration::from_secs(self.deadline.load(Ordering::Relaxed))
    }

    /// Count an answer the grace policy let through.
    pub fn count_graced(&self) {
        self.graced.fetch_add(1, Ordering::Relaxed);
    }

    /// Count a SERVFAIL the gate caused.
    pub fn count_refused(&self) {
        self.refused.fetch_add(1, Ordering::Relaxed);
    }

    /// Everything the gate knows at `wall` and `now`.
    pub fn report(&self, wall: SystemTime, now: Instant) -> ClockReport {
        let witnessed = self.witnessed.load(Ordering::Relaxed);
        let (clock, deadline) = self.read(wall, now, witnessed);
        let grace_left = match clock {
            Clock::Unconfirmed => deadline.saturating_duration_since(now),
            _ => Duration::ZERO,
        };
        ClockReport {
            clock,
            wall,
            floor: self.floor,
            witnessed,
            grace_left,
            graced: self.graced.load(Ordering::Relaxed),
            refused: self.refused.load(Ordering::Relaxed),
        }
    }

    /// The end of the window. A window too long for an `Instant` ends at the start instead: the
    /// strict side, where a failure on the times is Bogus.
    fn deadline_at(&self) -> Instant {
        let seconds = self.deadline.load(Ordering::Relaxed);
        self.started
            .checked_add(Duration::from_secs(seconds))
            .unwrap_or(self.started)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    fn gate(started: Instant) -> (ClockGate, SystemTime) {
        let floor = SystemTime::UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        (ClockGate::new(floor, started, 10 * MINUTE), floor)
    }

    /// Each row of the verdict table, in its order.
    #[test]
    fn each_row_of_the_verdict_table() {
        let started = Instant::now();
        let (gate, floor) = gate(started);
        let after = floor + MINUTE;
        assert_eq!(gate.clock(floor - MINUTE, started), Clock::Wrong, "row 1");
        assert_eq!(
            gate.clock(after, started + MINUTE),
            Clock::Unconfirmed,
            "row 3"
        );
        assert_eq!(
            gate.clock(after, started + 11 * MINUTE),
            Clock::Assumed,
            "row 4"
        );
        gate.witness();
        assert_eq!(
            gate.clock(after, started + MINUTE),
            Clock::Synchronized,
            "row 2"
        );
        assert_eq!(
            gate.clock(floor - MINUTE, started),
            Clock::Wrong,
            "the floor wins over a witness"
        );
    }

    /// The deadline only moves earlier: a larger window waits for the next start, and 0 ends the
    /// window at once.
    #[test]
    fn shorten_never_moves_the_deadline_later() {
        let started = Instant::now();
        let (gate, floor) = gate(started);
        let after = floor + MINUTE;
        gate.shorten(60 * MINUTE);
        assert_eq!(
            gate.clock(after, started + 11 * MINUTE),
            Clock::Assumed,
            "not later"
        );
        gate.shorten(2 * MINUTE);
        assert_eq!(
            gate.clock(after, started + 3 * MINUTE),
            Clock::Assumed,
            "earlier"
        );
        gate.shorten(Duration::ZERO);
        assert_eq!(
            gate.clock(after, started),
            Clock::Assumed,
            "zero ends the window"
        );
    }

    /// The window is the shortest asked for: a longer one leaves it, and a shorter one moves it.
    #[test]
    fn the_window_is_the_shortest_asked_for() {
        let (gate, _) = gate(Instant::now());
        assert_eq!(gate.window(), 10 * MINUTE, "the window of the start");
        gate.shorten(20 * MINUTE);
        assert_eq!(gate.window(), 10 * MINUTE, "a longer one waits");
        gate.shorten(3 * MINUTE);
        assert_eq!(gate.window(), 3 * MINUTE, "a shorter one applies");
        gate.shorten(5 * MINUTE);
        assert_eq!(gate.window(), 3 * MINUTE, "and stays");
    }

    /// Once the window ended, an earlier `Instant` does not bring it back, and a window of any length
    /// shortens to a smaller one exactly.
    #[test]
    fn an_ended_window_stays_ended() {
        let started = Instant::now();
        let (gate, floor) = gate(started);
        let after = floor + MINUTE;
        assert_eq!(gate.clock(after, started + 11 * MINUTE), Clock::Assumed);
        assert_eq!(
            gate.clock(after, started),
            Clock::Assumed,
            "an older instant"
        );

        let long = ClockGate::new(floor, started, Duration::from_secs(u64::from(u32::MAX) + 5));
        long.shorten(Duration::from_secs(u64::from(u32::MAX) + 1));
        assert_eq!(long.clock(after, started + MINUTE), Clock::Unconfirmed);
        long.shorten(MINUTE);
        assert_eq!(long.clock(after, started + 2 * MINUTE), Clock::Assumed);
    }

    /// Two windows shortened at once end at the smaller.
    #[test]
    fn concurrent_shortens_keep_the_smallest() {
        let started = Instant::now();
        let (gate, floor) = gate(started);
        std::thread::scope(|scope| {
            for minutes in [9u64, 3, 7, 5] {
                let gate = &gate;
                scope.spawn(move || gate.shorten(Duration::from_secs(minutes * 60)));
            }
        });
        assert_eq!(
            gate.clock(floor + MINUTE, started + 2 * MINUTE),
            Clock::Unconfirmed
        );
        assert_eq!(
            gate.clock(floor + MINUTE, started + 4 * MINUTE),
            Clock::Assumed
        );
    }

    #[test]
    fn grace_is_for_the_two_weak_verdicts() {
        assert!(Clock::Wrong.grace());
        assert!(Clock::Unconfirmed.grace());
        assert!(!Clock::Synchronized.grace());
        assert!(!Clock::Assumed.grace());
    }

    #[test]
    fn the_report_holds_the_counts_and_the_time_left() {
        let started = Instant::now();
        let (gate, floor) = gate(started);
        gate.count_graced();
        gate.count_refused();
        gate.count_refused();
        let report = gate.report(floor + MINUTE, started + 4 * MINUTE);
        assert_eq!(report.clock, Clock::Unconfirmed);
        assert_eq!((report.graced, report.refused), (1, 2));
        assert_eq!(report.grace_left, 6 * MINUTE);
        assert!(!report.witnessed);
        assert_eq!(
            gate.report(floor + MINUTE, started + 20 * MINUTE)
                .grace_left,
            Duration::ZERO
        );
    }
}
