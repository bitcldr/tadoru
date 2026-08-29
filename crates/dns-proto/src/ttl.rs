//! Record lifetimes.

use core::fmt;

/// How long a record may be cached, in seconds.
///
/// The wire field is 32 bits but only 31 are usable:
/// [RFC 2181 section 8](https://datatracker.ietf.org/doc/html/rfc2181#section-8)
/// reserves the top bit and says a receiver must treat any value with that bit
/// set as zero. Putting that rule in the type means no caller can hold a TTL
/// that a peer would interpret differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ttl(u32);

impl Ttl {
    /// Do not cache.
    pub const ZERO: Self = Self(0);

    /// The largest lifetime the wire field can express, about 68 years.
    pub const MAX: u32 = 0x7FFF_FFFF;

    /// Build a lifetime.
    ///
    /// Returns `None` above [`Ttl::MAX`], because such a value cannot be sent:
    /// every receiver would read it as zero.
    pub const fn new(seconds: u32) -> Option<Self> {
        if seconds <= Self::MAX {
            Some(Self(seconds))
        } else {
            None
        }
    }

    /// Interpret a wire value, applying the RFC 2181 rule: a set top bit means
    /// zero, not a very large number. Being liberal here is required rather than
    /// optional, because the alternative is caching something for decades.
    pub(crate) const fn from_wire(raw: u32) -> Self {
        if raw > Self::MAX { Self(0) } else { Self(raw) }
    }

    pub const fn seconds(self) -> u32 {
        self.0
    }
}

impl fmt::Display for Ttl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn accepts_every_value_with_the_top_bit_clear() {
        for seconds in [0u32, 1, 300, 86_400, Ttl::MAX] {
            assert_eq!(Ttl::new(seconds).map(Ttl::seconds), Some(seconds));
        }
    }

    /// Hand-written rather than derived from the constant.
    #[test]
    fn the_limit_is_thirty_one_bits() {
        assert_eq!(Ttl::MAX, 2_147_483_647);
        assert_eq!(Ttl::new(2_147_483_648), None);
        assert_eq!(Ttl::new(u32::MAX), None);
    }

    /// RFC 2181 section 8: a receiver treats a set top bit as zero rather than
    /// as a lifetime of decades.
    #[test]
    fn a_set_top_bit_reads_as_zero() {
        assert_eq!(Ttl::from_wire(0x8000_0000), Ttl::ZERO);
        assert_eq!(Ttl::from_wire(0x8000_012C), Ttl::ZERO);
        assert_eq!(Ttl::from_wire(u32::MAX), Ttl::ZERO);
    }

    #[test]
    fn ordinary_wire_values_survive() {
        assert_eq!(Ttl::from_wire(300).seconds(), 300);
        assert_eq!(Ttl::from_wire(Ttl::MAX).seconds(), Ttl::MAX);
    }
}
