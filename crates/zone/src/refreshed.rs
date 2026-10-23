//! The time of a record that ages (ADR-156 point 1): whole seconds since 1970, from
//! 1970-01-01T00:00:01Z to 9999-12-31T23:59:59Z, the range of a `;refreshed=` mark (point 5).
//!
//! A zone and a change hold a time only as a [`Refreshed`], so a time that no mark can hold never
//! enters a zone. The journal reads the time of a frame as a plain number, because a frame of
//! another build can hold any, and the replay turns it into a `Refreshed` or refuses the frame.

use std::num::NonZeroU64;

/// The time of a record that ages, in the range of a mark. Built only by [`Refreshed::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Refreshed(NonZeroU64);

impl Refreshed {
    /// The last moment that a `;refreshed=` mark can hold, 9999-12-31T23:59:59Z, in seconds since
    /// 1970 (ADR-156 point 5). Review asked for the bound of the type on the type (B1N-004).
    pub const MAX: u64 = 253_402_300_799;

    /// `seconds` since 1970 as a time of a record, or `None` for 0 and for a time past
    /// 9999-12-31T23:59:59Z, which no mark holds.
    pub fn new(seconds: u64) -> Option<Self> {
        match seconds <= Self::MAX {
            true => NonZeroU64::new(seconds).map(Self),
            false => None,
        }
    }

    /// The seconds since 1970.
    pub fn get(self) -> u64 {
        self.0.get()
    }
}

/// The time as a frame of the journal writes it, where 0 is no time.
impl From<Refreshed> for NonZeroU64 {
    fn from(time: Refreshed) -> Self {
        time.0
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A time is in the range of a mark or it is none: 0 and 9999-12-31T23:59:59Z plus one second
    /// are none, and the first and the last second are times. The bounds are written as literals,
    /// not as `Refreshed::MAX`. Breaks: take `seconds < Self::MAX`, or `seconds <= Self::MAX + 1`.
    #[test]
    fn a_time_is_in_the_range_of_a_mark() {
        assert_eq!(Refreshed::new(0), None);
        assert_eq!(Refreshed::new(1).map(Refreshed::get), Some(1));
        assert_eq!(
            Refreshed::new(253_402_300_799).map(Refreshed::get),
            Some(253_402_300_799)
        );
        assert_eq!(Refreshed::new(253_402_300_800), None);
        assert_eq!(Refreshed::new(u64::MAX), None);
    }

    /// The last time is the last moment that the reader of a mark reads, so a zone never holds a
    /// time that its file cannot keep (A1N-005). Break: move `Refreshed::MAX` by one second.
    #[test]
    fn the_last_time_is_the_last_moment_of_a_mark() {
        let last = crate::civil::moment_of("9999-12-31T23:59:59Z").unwrap();
        assert!(Refreshed::new(last).is_some());
        assert_eq!(Refreshed::new(last + 1), None);
    }
}
