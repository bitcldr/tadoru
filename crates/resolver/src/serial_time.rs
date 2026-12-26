//! The time of a DNSSEC signature, which counts in 32 bits and wraps.
//!
//! An RRSIG names its inception and its expiration in seconds since 1970, modulo 2 to the power 32
//! (RFC 4034 section 3.1.5). The count wraps in February 2106, so two times compare by serial number
//! arithmetic (RFC 1982 section 3.2) rather than as numbers. A signature made before the wrap and
//! checked after it still compares the right way round.

use core::cmp::Ordering;

/// A moment in the 32-bit form of RFC 4034 section 3.1.5: seconds since 1970, modulo 2 to the power
/// 32, compared by serial number arithmetic (RFC 1982 section 3.2).
///
/// No `Ord`. Serial order is not transitive over the whole circle, and an `Ord` lets a sort produce
/// nonsense. [`SerialTime::serial_cmp`] answers `None` where the order is undefined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SerialTime(u32);

impl SerialTime {
    /// Half the circle. Two times this far apart have no order (RFC 1982 section 3.2).
    const HALF: u32 = 1 << 31;

    /// A time as an RRSIG field holds it. Nothing gives the number back: a raw `u32` compares as a
    /// number, which is wrong across the wrap.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The low 32 bits of a Unix time. The bits above them are the count of wraps, and the form
    /// does not hold it.
    pub const fn from_unix(seconds: u64) -> Self {
        Self(seconds as u32)
    }

    /// The time `seconds` later.
    pub const fn after(self, seconds: u64) -> Self {
        Self(self.0.wrapping_add(seconds as u32))
    }

    /// The serial order of the two times. `None` where the two are exactly 2 to the power 31 apart,
    /// which RFC 1982 leaves undefined. A caller that needs an order there has none, and a check of
    /// a signature at that distance fails.
    pub fn serial_cmp(self, other: Self) -> Option<Ordering> {
        match other.0.wrapping_sub(self.0) {
            0 => Some(Ordering::Equal),
            Self::HALF => None,
            forward if forward < Self::HALF => Some(Ordering::Less),
            _ => Some(Ordering::Greater),
        }
    }

    /// Where `self` stands against the validity window of a signature: at or after `inception`,
    /// and at or before `expiration` (RFC 4035 section 5.3.1).
    ///
    /// It fails closed. A distance with no serial order is outside the window, so a signature half
    /// the circle away from the clock is not valid. The seconds left come with an open window,
    /// because the lifetime of what the signature proves ends there (RFC 4035 section 5.3.3).
    pub fn window(self, inception: Self, expiration: Self) -> Window {
        // An expiration before its inception is no window at all. Without this test, a moment can
        // be after the inception and before the expiration of such a pair, by serial order.
        if !matches!(
            inception.serial_cmp(expiration),
            Some(Ordering::Less | Ordering::Equal)
        ) {
            return Window::Ended;
        }
        if !matches!(
            inception.serial_cmp(self),
            Some(Ordering::Less | Ordering::Equal)
        ) {
            return Window::NotYet;
        }
        if !matches!(
            self.serial_cmp(expiration),
            Some(Ordering::Less | Ordering::Equal)
        ) {
            return Window::Ended;
        }
        Window::Open {
            left: self.until(expiration),
        }
    }

    /// The seconds from `self` forward to `later`, around the circle. Private, because the long
    /// way round is a number too: `1.until(0)` is `u32::MAX`. [`SerialTime::window`] asks the
    /// order first.
    const fn until(self, later: Self) -> u32 {
        later.0.wrapping_sub(self.0)
    }
}

/// Where a moment stands against the validity window of a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    /// Inside the window, with the seconds left until it ends.
    Open { left: u32 },
    /// Before the inception, or with no order against it.
    NotYet,
    /// After the expiration, or with no order against it.
    Ended,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2 to the power 32 seconds after 1970, in February 2106.
    const WRAP: u64 = 1 << 32;

    #[test]
    fn a_later_time_is_greater() {
        let (early, late) = (SerialTime::new(1_000), SerialTime::new(2_000));
        assert_eq!(early.serial_cmp(late), Some(Ordering::Less));
        assert_eq!(late.serial_cmp(early), Some(Ordering::Greater));
        assert_eq!(early.serial_cmp(early), Some(Ordering::Equal));
        assert_eq!(early.until(late), 1_000);
    }

    /// A signature made ten seconds before the wrap of 2106 and checked ten seconds after it. As
    /// numbers the order is the wrong way round. As serial times it is right.
    #[test]
    fn the_order_holds_across_the_wrap_of_2106() {
        let before = SerialTime::from_unix(WRAP - 10);
        let after = SerialTime::from_unix(WRAP + 10);
        assert!(before.0 > after.0, "the numbers wrapped");
        assert_eq!(before.serial_cmp(after), Some(Ordering::Less));
        assert_eq!(after.serial_cmp(before), Some(Ordering::Greater));
        assert_eq!(before.until(after), 20);
    }

    /// Exactly half the circle apart, the order is undefined both ways. One second less or more,
    /// it is defined, and each side is the reverse of the other.
    #[test]
    fn half_the_circle_apart_has_no_order() {
        let zero = SerialTime::new(0);
        let half = SerialTime::new(1 << 31);
        assert_eq!(zero.serial_cmp(half), None);
        assert_eq!(half.serial_cmp(zero), None);

        let short = SerialTime::new((1 << 31) - 1);
        assert_eq!(zero.serial_cmp(short), Some(Ordering::Less));
        assert_eq!(short.serial_cmp(zero), Some(Ordering::Greater));
        let long = SerialTime::new((1 << 31) + 1);
        assert_eq!(zero.serial_cmp(long), Some(Ordering::Greater));
        assert_eq!(long.serial_cmp(zero), Some(Ordering::Less));
    }

    /// Inside the window the seconds left come with it, and each edge is inside.
    #[test]
    fn a_moment_inside_the_window_is_open() {
        let (inception, expiration) = (SerialTime::new(100), SerialTime::new(200));
        let at = |second| SerialTime::new(second).window(inception, expiration);
        assert_eq!(at(150), Window::Open { left: 50 });
        assert_eq!(
            at(100),
            Window::Open { left: 100 },
            "the inception is inside"
        );
        assert_eq!(
            at(200),
            Window::Open { left: 0 },
            "the expiration is inside"
        );
        assert_eq!(at(99), Window::NotYet);
        assert_eq!(at(201), Window::Ended);
    }

    /// A window that spans the wrap of 2106 is open inside it, and the seconds left count across.
    #[test]
    fn a_window_across_the_wrap_is_open() {
        let inception = SerialTime::from_unix(WRAP - 100);
        let expiration = SerialTime::from_unix(WRAP + 100);
        let now = SerialTime::from_unix(WRAP + 10);
        assert_eq!(now.window(inception, expiration), Window::Open { left: 90 });
    }

    /// An expiration that is serially before its inception closes the window, wherever `now` is.
    #[test]
    fn an_expiration_before_the_inception_is_closed() {
        let now = SerialTime::new(1_000_000_000);
        let backwards = now.window(SerialTime::new(0), SerialTime::new(3_000_000_000));
        assert_eq!(backwards, Window::Ended);
    }

    /// Half the circle from either edge, the order is undefined, and the window is closed.
    #[test]
    fn no_order_is_outside_the_window() {
        let now = SerialTime::new(0);
        assert_eq!(
            now.window(SerialTime::new(1 << 31), SerialTime::new((1 << 31) + 10)),
            Window::NotYet
        );
        assert_eq!(
            now.window(SerialTime::new(u32::MAX), SerialTime::new(1 << 31)),
            Window::Ended
        );
    }

    /// A time from 2000 checked in 2015 is in the past. The count of wraps is not held, so a time
    /// one wrap later reads the same.
    #[test]
    fn a_unix_time_keeps_its_low_32_bits() {
        let signed_2000 = SerialTime::from_unix(946_684_800);
        let checked_2015 = SerialTime::from_unix(1_420_070_400);
        assert_eq!(signed_2000.serial_cmp(checked_2015), Some(Ordering::Less));
        assert_eq!(SerialTime::from_unix(WRAP + 5), SerialTime::new(5));
    }
}
