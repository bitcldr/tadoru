//! DNS operation codes (RFC 1035 section 4.1.1).

use core::fmt;

/// The kind of operation a message requests.
///
/// A newtype over the wire value rather than an enum: unassigned opcodes must
/// round-trip unchanged so the server can answer NOTIMP without the parser
/// rejecting the message first.
///
/// Invariant: the value always fits the four-bit wire field. The field is
/// private and every constructor enforces the range, so no code path can
/// produce an opcode that would be silently truncated on write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Opcode(u8);

impl Opcode {
    /// Standard query (RFC 1035).
    pub const QUERY: Self = Self(0);
    /// Inverse query. Obsolete (RFC 3425); we answer NOTIMP.
    pub const IQUERY: Self = Self(1);
    /// Server status request (RFC 1035). Rarely used.
    pub const STATUS: Self = Self(2);
    /// Zone change notification (RFC 1996). Phase 10.
    pub const NOTIFY: Self = Self(4);
    /// Dynamic update (RFC 2136). Phase 09.
    pub const UPDATE: Self = Self(5);

    /// The largest value the four-bit wire field can hold.
    pub const MAX: u8 = 0xF;

    /// Build an opcode, including unassigned code points.
    ///
    /// Returns `None` above [`Opcode::MAX`], because such a value cannot be
    /// represented on the wire.
    pub const fn new(value: u8) -> Option<Self> {
        if value <= Self::MAX {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Build from bits already extracted from the four-bit wire field.
    pub(crate) const fn from_bits(bits: u8) -> Self {
        Self(bits & Self::MAX)
    }

    pub const fn value(self) -> u8 {
        self.0
    }
}

impl fmt::Display for Opcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match *self {
            Self::QUERY => "QUERY",
            Self::IQUERY => "IQUERY",
            Self::STATUS => "STATUS",
            Self::NOTIFY => "NOTIFY",
            Self::UPDATE => "UPDATE",
            Self(other) => return write!(f, "OPCODE{other}"),
        };
        f.write_str(name)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn well_known_opcodes_have_the_assigned_values() {
        // Hand-written from the IANA registry, not derived from the constants.
        assert_eq!(Opcode::QUERY.value(), 0);
        assert_eq!(Opcode::IQUERY.value(), 1);
        assert_eq!(Opcode::STATUS.value(), 2);
        assert_eq!(Opcode::NOTIFY.value(), 4);
        assert_eq!(Opcode::UPDATE.value(), 5);
    }

    #[test]
    fn accepts_every_four_bit_value_including_unassigned() {
        for value in 0..=Opcode::MAX {
            assert_eq!(Opcode::new(value).map(Opcode::value), Some(value));
        }
    }

    #[test]
    fn rejects_values_wider_than_the_wire_field() {
        for value in (Opcode::MAX + 1)..=u8::MAX {
            assert_eq!(Opcode::new(value), None, "value {value}");
        }
    }

    #[test]
    fn display_names_known_opcodes_and_numbers_the_rest() {
        assert_eq!(Opcode::UPDATE.to_string(), "UPDATE");
        assert_eq!(Opcode::from_bits(15).to_string(), "OPCODE15");
    }
}
