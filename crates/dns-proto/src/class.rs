//! Resource record classes (RFC 1035 section 3.2.4).

use core::fmt;

/// The class of a resource record or question.
///
/// In practice this is always `IN`. The others are historical, except `NONE`
/// and `ANY`, which dynamic update (RFC 2136) uses as prerequisite markers, so
/// the type must carry them. A newtype for the same reason as `RecordType`:
/// unknown values round-trip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Class(u16);

impl Class {
    /// The internet. Everything we serve uses this.
    pub const IN: Self = Self(1);
    /// CSNET. Obsolete, listed for completeness (RFC 1035).
    pub const CS: Self = Self(2);
    /// CHAOS. Occasionally used for server version queries.
    pub const CH: Self = Self(3);
    /// Hesiod.
    pub const HS: Self = Self(4);
    /// "No class", a dynamic update prerequisite marker (RFC 2136). Phase 09.
    pub const NONE: Self = Self(254);
    /// Any class, valid only in a question (RFC 1035 QCLASS).
    pub const ANY: Self = Self(255);

    /// Build from a wire value. Every `u16` is valid; unassigned values are
    /// preserved deliberately.
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u16 {
        self.0
    }
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match *self {
            Self::IN => "IN",
            Self::CS => "CS",
            Self::CH => "CH",
            Self::HS => "HS",
            Self::NONE => "NONE",
            Self::ANY => "ANY",
            // RFC 3597 section 5 presentation format for unknown classes.
            Self(other) => return write!(f, "CLASS{other}"),
        };
        f.write_str(name)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Hand-written from RFC 1035 section 3.2.4 and RFC 2136.
    #[test]
    fn well_known_classes_have_the_assigned_numbers() {
        assert_eq!(Class::IN.value(), 1);
        assert_eq!(Class::CS.value(), 2);
        assert_eq!(Class::CH.value(), 3);
        assert_eq!(Class::HS.value(), 4);
        assert_eq!(Class::NONE.value(), 254);
        assert_eq!(Class::ANY.value(), 255);
    }

    #[test]
    fn every_wire_value_round_trips() {
        for value in 0..=u16::MAX {
            assert_eq!(Class::new(value).value(), value);
        }
    }

    #[test]
    fn display_uses_the_rfc_3597_form_for_unknown_classes() {
        assert_eq!(Class::IN.to_string(), "IN");
        assert_eq!(Class::new(9999).to_string(), "CLASS9999");
    }
}
