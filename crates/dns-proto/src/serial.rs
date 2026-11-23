//! The serial of an SOA record, a number on a circle of 2^32 that RFC 1982 orders.

use core::fmt;

/// The serial of an SOA record. RFC 1982 puts it on a circle of 2^32: past 4294967295 comes 0.
///
/// Two serials are equal or not, and one can be ahead of the other ([`Serial::is_ahead_of`]). But a
/// serial has no order of `<`, because `<` on the plain number is wrong across the wrap, and a
/// pair exactly 2^31 apart has no order at all. So the type has no `PartialOrd` or `Ord`:
///
/// ```compile_fail
/// use dns_proto::Serial;
/// let _ = Serial::new(1) < Serial::new(2);
/// ```
///
/// A serial equals a plain number with the same value, in both directions, because equality is
/// defined for every pair. `Display` and `Debug` both write the plain number.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Serial(u32);

impl Serial {
    /// The serial with this number. Every `u32` is a serial.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The number of the serial, for the wire, a file, a log line or a JSON body.
    pub const fn value(self) -> u32 {
        self.0
    }

    /// Whether this serial is ahead of `other` by RFC 1982 section 3.2: the distance from `other`
    /// to this serial, modulo 2^32, is between 1 and 2^31 - 1. Two equal serials are not ahead of
    /// each other. A pair exactly 2^31 apart has no order, so neither is ahead of the other.
    pub const fn is_ahead_of(self, other: Self) -> bool {
        self.0 != other.0 && self.0.wrapping_sub(other.0) < 1 << 31
    }

    /// The serial `distance` steps forward round the circle, modulo 2^32. This is a move on the
    /// circle, not the addition of RFC 1982 section 3.1, which is defined only up to 2^31 - 1. A
    /// move of 2^31 or more gives a serial that is behind this one or has no order with it, and a
    /// move of 0 gives this serial. So a move does not promise a serial ahead.
    pub const fn plus(self, distance: u32) -> Self {
        Self(self.0.wrapping_add(distance))
    }

    /// The serial `distance` steps back round the circle, modulo 2^32. Like [`Serial::plus`], it
    /// is a move on the circle and promises no order.
    pub const fn minus(self, distance: u32) -> Self {
        Self(self.0.wrapping_sub(distance))
    }

    /// The steps forward from `base` to this serial round the circle, modulo 2^32: 0 where the two
    /// are equal, and up to 2^32 - 1. Distances from one anchor compare as numbers, which is how
    /// the arc of one history orders more than two serials.
    pub const fn distance_from(self, base: Self) -> u32 {
        self.0.wrapping_sub(base.0)
    }
}

impl PartialEq<u32> for Serial {
    fn eq(&self, other: &u32) -> bool {
        self.0 == *other
    }
}

impl PartialEq<Serial> for u32 {
    fn eq(&self, other: &Serial) -> bool {
        *self == other.0
    }
}

impl fmt::Display for Serial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// The plain number, as `Display`, so a `{:?}` of a value that holds a serial reads as before.
impl fmt::Debug for Serial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

/// Whether serial `new` is ahead of serial `old` by RFC 1982 section 3.2: the distance from `old`
/// to `new`, modulo 2^32, is between 1 and 2^31 - 1. A distance of exactly 2^31 is no order, so it
/// is not ahead either.
pub fn is_ahead(new: u32, old: u32) -> bool {
    new != old && new.wrapping_sub(old) < 1 << 31
}

#[cfg(test)]
mod tests {
    use super::*;

    const HALF: u32 = 1 << 31;

    /// The edges of the order, by hand: a step of one across the wrap, the last distance that is
    /// ahead, the distance of 2^31 that is no order in either direction, and a serial equal to
    /// itself.
    #[test]
    fn the_order_at_its_edges() {
        assert!(is_ahead(0, 4_294_967_295));
        assert!(!is_ahead(4_294_967_295, 0));
        assert!(is_ahead(2_147_483_647, 0));
        assert!(!is_ahead(0, 2_147_483_647));
        assert!(!is_ahead(2_147_483_648, 0));
        assert!(!is_ahead(0, 2_147_483_648));
        assert!(is_ahead(2_147_483_648, 1));
        assert!(!is_ahead(7, 7));
    }

    /// How two serials stand by RFC 1982 section 3.2.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Stand {
        Equal,
        Ahead,
        Behind,
        Undefined,
    }

    fn stand(one: u32, other: u32) -> Stand {
        let (one, other) = (Serial::new(one), Serial::new(other));
        match (one == other, one.is_ahead_of(other), other.is_ahead_of(one)) {
            (true, false, false) => Stand::Equal,
            (false, true, false) => Stand::Ahead,
            (false, false, true) => Stand::Behind,
            (false, false, false) => Stand::Undefined,
            held => panic!("{one} and {other} stand as {held:?}"),
        }
    }

    /// The table of RFC 1982 section 3.2 at 32 bits, by hand: each clause of "greater than", its
    /// mirror, equality, and the pairs 2^31 apart that the section leaves without an order. The
    /// numbers are literals, not the constants of the code.
    #[test]
    fn the_table_of_section_3_2() {
        let rows: [(u32, u32, Stand); 24] = [
            // i1 > i2 and i1 - i2 < 2^31: ahead.
            (5, 3, Stand::Ahead),
            (1, 0, Stand::Ahead),
            (2_147_483_647, 0, Stand::Ahead),
            (4_294_967_295, 2_147_483_648, Stand::Ahead),
            // i1 < i2 and i2 - i1 > 2^31: ahead, across the wrap.
            (0, 4_294_967_295, Stand::Ahead),
            (0, 2_147_483_649, Stand::Ahead),
            (1, 4_294_967_295, Stand::Ahead),
            (2_147_483_646, 4_294_967_295, Stand::Ahead),
            // The mirrors: behind.
            (3, 5, Stand::Behind),
            (0, 2_147_483_647, Stand::Behind),
            (2_147_483_648, 4_294_967_295, Stand::Behind),
            (4_294_967_295, 0, Stand::Behind),
            (2_147_483_649, 0, Stand::Behind),
            (4_294_967_295, 2_147_483_646, Stand::Behind),
            // Equal.
            (0, 0, Stand::Equal),
            (7, 7, Stand::Equal),
            (2_147_483_648, 2_147_483_648, Stand::Equal),
            (4_294_967_295, 4_294_967_295, Stand::Equal),
            // Exactly 2^31 apart: no order.
            (0, 2_147_483_648, Stand::Undefined),
            (2_147_483_648, 0, Stand::Undefined),
            (1, 2_147_483_649, Stand::Undefined),
            (2_147_483_649, 1, Stand::Undefined),
            (2_147_483_647, 4_294_967_295, Stand::Undefined),
            (4_294_967_295, 2_147_483_647, Stand::Undefined),
        ];
        for (one, other, want) in rows {
            assert_eq!(stand(one, other), want, "{one} against {other}");
        }
    }

    /// The moves and the distance round the wrap, at exact values with 0 and 4294967295.
    #[test]
    fn the_wrap() {
        let max = Serial::new(4_294_967_295);
        assert_eq!(max.plus(1), 0);
        assert_eq!(Serial::new(0).minus(1), 4_294_967_295);
        assert_eq!(max.plus(0), max);
        assert_eq!(Serial::new(0).plus(4_294_967_295), max);
        assert_eq!(Serial::new(5).minus(7), 4_294_967_294);
        assert_eq!(Serial::new(10).plus(2_147_483_648), 2_147_483_658);
        assert!(Serial::new(0).is_ahead_of(max));
        assert!(!max.is_ahead_of(Serial::new(0)));
        assert!(max.plus(2_147_483_647).is_ahead_of(max), "the longest step");
        assert!(!max.plus(2_147_483_648).is_ahead_of(max), "half the circle");
        assert!(
            max.is_ahead_of(max.plus(2_147_483_649)),
            "past half is behind"
        );
        assert_eq!(Serial::new(2).distance_from(max), 3);
        assert_eq!(max.distance_from(Serial::new(2)), 4_294_967_293);
        assert_eq!(Serial::new(0).distance_from(Serial::new(0)), 0);
        assert_eq!(Serial::new(0).distance_from(max), 1);
        assert_eq!(max.distance_from(Serial::new(0)), 4_294_967_295);
        assert_eq!(
            Serial::new(2_147_483_648).distance_from(Serial::new(0)),
            2_147_483_648
        );
    }

    /// xorshift64, seeded, so a failure names the same pair on every run.
    fn generator() -> impl FnMut() -> u32 {
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u32
        }
    }

    /// Every serial and the serial half the circle away: not equal, and neither ahead of the other.
    #[test]
    fn a_pair_half_the_circle_apart_has_no_order() {
        let mut draw = generator();
        let edges = [0, 1, HALF - 1, HALF, HALF + 1, u32::MAX - 1, u32::MAX];
        for one in edges.into_iter().chain((0..100_000).map(|_| draw())) {
            let (one, other) = (Serial::new(one), Serial::new(one).plus(HALF));
            assert!(one != other, "{one}");
            assert!(!one.is_ahead_of(other), "{one} ahead of {other}");
            assert!(!other.is_ahead_of(one), "{other} ahead of {one}");
        }
    }

    /// `is_ahead_of` against the two clauses of section 3.2 written apart in `i64`, for pairs of
    /// edges and a million drawn pairs, some of them near half the circle apart.
    #[test]
    fn ahead_is_the_rule_of_the_section() {
        let rule = |one: u32, other: u32| {
            let (i1, i2) = (i64::from(one), i64::from(other));
            let half = 1_i64 << 31;
            (i1 < i2 && i2 - i1 > half) || (i1 > i2 && i1 - i2 < half)
        };
        let check = |one: u32, other: u32| {
            assert_eq!(
                Serial::new(one).is_ahead_of(Serial::new(other)),
                rule(one, other),
                "{one} against {other}"
            );
        };
        let edges = [
            0,
            1,
            2,
            HALF - 2,
            HALF - 1,
            HALF,
            HALF + 1,
            HALF + 2,
            u32::MAX - 1,
            u32::MAX,
        ];
        for one in edges {
            for other in edges {
                check(one, other);
            }
        }
        let mut draw = generator();
        for _ in 0..1_000_000 {
            let one = draw();
            check(one, draw());
            let near = one
                .wrapping_add(HALF)
                .wrapping_add(draw() % 5)
                .wrapping_sub(2);
            check(one, near);
            check(near, one);
        }
    }

    /// A serial writes as its plain number, in `Display` and in `Debug`, and equals that number
    /// both ways.
    #[test]
    fn a_serial_writes_and_equals_its_number() {
        assert_eq!(format!("{}", Serial::new(2_026_100_700)), "2026100700");
        assert_eq!(format!("{:?}", Serial::new(7)), "7");
        assert_eq!(
            format!("{:?}", Some(Serial::new(4_294_967_295))),
            "Some(4294967295)"
        );
        assert_eq!(Serial::new(9), 9);
        assert_eq!(9, Serial::new(9));
        assert!(Serial::new(9) != 10);
        assert_eq!(Serial::new(9).value(), 9);
    }
}
