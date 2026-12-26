//! The time a signature is judged against, from the verdict of the clock gate.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dns_proto::Name;
use tadoru_core::Clock;

use crate::serial_time::SerialTime;

/// The time a signature is judged against, and what a failure on the times means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wall {
    /// Judge against this time. A failure on the times is Bogus, as RFC 4035 section 5.3.1 says.
    Checked(SerialTime),
    /// Judge against this time. A failure on the times alone is `Indeterminate(Undecided::Clock)`,
    /// because the clock is the likely cause. A Secure set lives 30 seconds at most.
    Unconfirmed(SerialTime),
    /// Judge nothing. The chase stops before any question, and every set is
    /// `Indeterminate(Undecided::Clock)`.
    Implausible,
}

impl Wall {
    /// The one place the verdict becomes a `Wall`. `grace_name` is true where the question's name is
    /// at or below an entry of `clock_grace_names`.
    ///
    /// | Verdict                     | A grace name  | Any other name |
    /// | --------------------------- | ------------- | -------------- |
    /// | `Wrong`                     | `Implausible` | `Implausible`  |
    /// | `Unconfirmed`               | `Implausible` | `Unconfirmed`  |
    /// | `Synchronized` or `Assumed` | `Checked`     | `Checked`      |
    ///
    /// The time is read from `wall` once for an answer. A step that runs later judges by
    /// [`Wall::after`], so a second reading of a clock that moved changes no verdict.
    pub fn of(clock: Clock, wall: SystemTime, grace_name: bool) -> Self {
        // A wall time before 1970 is no time a signature can be judged against.
        let Ok(since) = wall.duration_since(UNIX_EPOCH) else {
            return Self::Implausible;
        };
        let now = SerialTime::from_unix(since.as_secs());
        match (clock, grace_name) {
            (Clock::Wrong, _) | (Clock::Unconfirmed, true) => Self::Implausible,
            (Clock::Unconfirmed, false) => Self::Unconfirmed(now),
            (Clock::Synchronized | Clock::Assumed, _) => Self::Checked(now),
        }
    }

    /// This time once `gone` passed on the monotonic clock since `wall`, the reading that it was made
    /// of. A lifetime that a signature has left at this time then counts from now.
    #[must_use]
    pub fn after(self, wall: SystemTime, gone: Duration) -> Self {
        let whole = |of: SystemTime| {
            of.duration_since(UNIX_EPOCH)
                .ok()
                .map(|since| since.as_secs())
        };
        let seconds = whole(wall)
            .zip(wall.checked_add(gone).and_then(whole))
            .map_or(0, |(before, now)| now.saturating_sub(before));
        match self {
            Self::Checked(time) => Self::Checked(time.after(seconds)),
            Self::Unconfirmed(time) => Self::Unconfirmed(time.after(seconds)),
            Self::Implausible => Self::Implausible,
        }
    }

    /// The wall clock in seconds since 1970, where the gate trusts it, for the span store.
    /// `SerialTime` gives no number back, so the seconds come from `wall`. They count only where
    /// they are the time `Checked` holds, so `wall` is the time this `Wall` was made of.
    pub fn checked_seconds(self, wall: SystemTime) -> Option<u32> {
        let Self::Checked(checked) = self else {
            return None;
        };
        let since = wall.duration_since(UNIX_EPOCH).ok()?;
        (SerialTime::from_unix(since.as_secs()) == checked).then_some(since.as_secs() as u32)
    }
}

/// Whether `name` is at or below an entry of `names`, matched on labels, not on text. So
/// `ntp.example` covers `a.ntp.example` and not `badntp.example`.
pub fn grace_name(names: &[Name<'static>], name: &Name<'_>) -> bool {
    names.iter().any(|entry| name.is_subdomain_of(entry))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A wall time before 1970 is judged nothing, whatever the verdict.
    #[test]
    fn a_time_before_1970_is_implausible() {
        let before = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(
            Wall::of(Clock::Synchronized, before, false),
            Wall::Implausible
        );
    }

    /// Only a checked clock gives seconds, and only for the time it was made of.
    #[test]
    fn only_a_checked_clock_gives_seconds() {
        let wall = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        let checked = Wall::of(Clock::Synchronized, wall, false);
        assert_eq!(checked.checked_seconds(wall), Some(1_790_000_000));
        let later = wall + Duration::from_secs(1);
        assert_eq!(checked.checked_seconds(later), None);
        let unconfirmed = Wall::of(Clock::Unconfirmed, wall, false);
        assert_eq!(unconfirmed.checked_seconds(wall), None);
        assert_eq!(Wall::Implausible.checked_seconds(wall), None);
    }

    /// The time moves by the whole seconds that passed on both clocks: the part of a second that the
    /// reading held counts. Break: the whole seconds of the wait alone.
    #[test]
    fn a_later_time_counts_the_part_of_the_second() {
        let wall = UNIX_EPOCH + Duration::from_millis(1_790_000_000_600);
        let of = |seconds: u64| SerialTime::from_unix(1_790_000_000 + seconds);
        for (millis, seconds) in [(0, 0), (399, 0), (400, 1), (5_000, 5), (5_400, 6)] {
            let gone = Duration::from_millis(millis);
            let checked = Wall::Checked(of(0)).after(wall, gone);
            assert_eq!(checked, Wall::Checked(of(seconds)), "{millis}");
            let unconfirmed = Wall::Unconfirmed(of(0)).after(wall, gone);
            assert_eq!(unconfirmed, Wall::Unconfirmed(of(seconds)), "{millis}");
        }
        let gone = Duration::from_secs(9);
        assert_eq!(Wall::Implausible.after(wall, gone), Wall::Implausible);
    }

    /// Each cell of the table.
    #[test]
    fn each_cell_of_the_table() {
        let wall = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        let now = SerialTime::from_unix(1_790_000_000);
        let cases = [
            (Clock::Wrong, true, Wall::Implausible),
            (Clock::Wrong, false, Wall::Implausible),
            (Clock::Unconfirmed, true, Wall::Implausible),
            (Clock::Unconfirmed, false, Wall::Unconfirmed(now)),
            (Clock::Synchronized, true, Wall::Checked(now)),
            (Clock::Synchronized, false, Wall::Checked(now)),
            (Clock::Assumed, true, Wall::Checked(now)),
            (Clock::Assumed, false, Wall::Checked(now)),
        ];
        for (clock, grace, expected) in cases {
            assert_eq!(Wall::of(clock, wall, grace), expected, "{clock:?} {grace}");
        }
    }

    /// A grace name is matched on labels: at or below an entry, and nothing that only ends in its
    /// text.
    #[test]
    fn a_grace_name_is_matched_on_labels() {
        let names = vec![Name::from_text("pool.ntp.org").unwrap()];
        let is = |text: &str| grace_name(&names, &Name::from_text(text).unwrap());
        assert!(is("pool.ntp.org"), "the entry itself");
        assert!(is("2.debian.pool.ntp.org"), "a name below it");
        assert!(is("2.Debian.POOL.ntp.org"), "in any case");
        assert!(!is("badpool.ntp.org"), "a prefix of the text");
        assert!(
            !is("pool.ntp.org.example"),
            "the entry with a suffix after it"
        );
        assert!(!is("ntp.org"), "above it");
    }
}
