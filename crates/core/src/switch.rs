//! Whether the blocking test runs, and until when it does not.
//!
//! Runtime state rather than configuration: it lives in memory, and a restart brings blocking
//! back whatever a timer said (`04-blocking-responses.md`).

use std::time::{Duration, Instant};

/// Whether blocking is on, and until when it is not.
///
/// Three states rather than a number with a special value, because "off until somebody says
/// otherwise" has no number to be (ADR-011).
///
/// In `core` because both `pipeline`, which reads it on every query, and `api`, which reads and
/// writes it over `/api/blocking/state`, need the same shape, and neither may depend on the
/// other. An `Arc<ArcSwap<Switch>>` holds it; that type is not here, because a value this crate
/// hands out stays free of a holder its callers may not all want.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Switch {
    #[default]
    On,
    /// Off until this instant, read against the monotonic clock rather than a wall clock that a
    /// clock adjustment moves.
    OffUntil(Instant),
    /// Off until an `enable`, with no bound. Safe because it is loud: `/api/health`,
    /// `ariadne blocking status` and a restart all say so.
    OffUntilRestart,
}

impl Switch {
    /// Whether blocking is off right now.
    ///
    /// A timed disable past its deadline reads as on. Nothing owns a timer, so this is the read
    /// that expires one, and it costs nothing to repeat: a comparison of two instants.
    #[must_use]
    pub fn is_off(self, now: Instant) -> bool {
        match self {
            Self::On => false,
            Self::OffUntilRestart => true,
            Self::OffUntil(deadline) => now < deadline,
        }
    }

    /// Seconds left on a timed disable, rounded up. `None` for the other two states.
    ///
    /// Rounded up rather than down, because a disable with 900 milliseconds left is a disable
    /// with a second left rather than one with nothing left. Truncation printed
    /// `blocking is off, for 0 seconds more` for the whole of a one-second disable, which reads
    /// as a switch that is already back on. Found by review.
    #[must_use]
    pub fn remaining(self, now: Instant) -> Option<Duration> {
        match self {
            Self::OffUntil(deadline) if now < deadline => {
                let left = deadline.saturating_duration_since(now);
                // Whole seconds, and a part second counts as one. `Duration::as_secs` alone
                // floors, so the last second of every timed disable reported zero.
                Some(Duration::from_secs(
                    left.as_secs() + u64::from(left.subsec_nanos() > 0),
                ))
            }
            Self::On | Self::OffUntilRestart | Self::OffUntil(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn on_is_never_off() {
        assert!(!Switch::On.is_off(Instant::now()));
    }

    #[test]
    fn off_until_restart_is_always_off() {
        assert!(Switch::OffUntilRestart.is_off(Instant::now()));
        assert!(Switch::OffUntilRestart.is_off(Instant::now() + Duration::from_secs(999_999)));
    }

    #[test]
    fn a_deadline_not_yet_reached_is_off() {
        let deadline = Instant::now() + Duration::from_secs(60);
        assert!(Switch::OffUntil(deadline).is_off(Instant::now()));
    }

    #[test]
    fn a_deadline_already_passed_is_on() {
        let deadline = Instant::now();
        let later = deadline + Duration::from_secs(1);
        assert!(!Switch::OffUntil(deadline).is_off(later));
    }

    #[test]
    fn the_default_is_on() {
        assert_eq!(Switch::default(), Switch::On);
    }

    #[test]
    fn only_a_live_timed_disable_has_seconds_left() {
        let now = Instant::now();
        assert_eq!(Switch::On.remaining(now), None);
        assert_eq!(Switch::OffUntilRestart.remaining(now), None);
        assert_eq!(
            Switch::OffUntil(now - Duration::from_secs(1)).remaining(now),
            None
        );
        assert_eq!(
            Switch::OffUntil(now + Duration::from_secs(600)).remaining(now),
            Some(Duration::from_secs(600))
        );
    }

    #[test]
    fn a_part_second_left_reads_as_one_second() {
        let now = Instant::now();
        // The whole of a one-second disable used to read zero, because whole seconds floored.
        let switch = Switch::OffUntil(now + Duration::from_millis(1));
        assert!(switch.is_off(now));
        assert_eq!(switch.remaining(now), Some(Duration::from_secs(1)));
        assert_eq!(
            Switch::OffUntil(now + Duration::from_millis(1500)).remaining(now),
            Some(Duration::from_secs(2))
        );
    }

    #[test]
    fn a_whole_number_of_seconds_is_not_rounded_up() {
        let now = Instant::now();
        assert_eq!(
            Switch::OffUntil(now + Duration::from_secs(60)).remaining(now),
            Some(Duration::from_secs(60))
        );
    }
}
