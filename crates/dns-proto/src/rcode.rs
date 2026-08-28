//! DNS response codes, including the EDNS extension to twelve bits.

use core::fmt;

/// A response code.
///
/// The wire format splits this value: the low four bits live in the header
/// (RFC 1035 section 4.1.1) and the upper eight in the EDNS OPT record
/// (RFC 6891 section 6.1.3). This type always holds the whole twelve-bit
/// value, so no caller has to think about the halves. `Message` owns the
/// splitting and joining; the per-half accessors are crate-private.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rcode(pub(crate) u16);

impl Rcode {
    /// No error.
    pub const NOERROR: Self = Self(0);
    /// The query could not be interpreted.
    pub const FORMERR: Self = Self(1);
    /// The server failed to answer.
    pub const SERVFAIL: Self = Self(2);
    /// The queried name does not exist.
    pub const NXDOMAIN: Self = Self(3);
    /// The requested operation is not implemented.
    pub const NOTIMP: Self = Self(4);
    /// The server refuses to answer for policy reasons.
    pub const REFUSED: Self = Self(5);
    /// Unsupported EDNS version (RFC 6891). Needs an OPT record to express.
    pub const BADVERS: Self = Self(16);

    /// The largest value the twelve-bit space can hold.
    #[allow(dead_code)]
    pub(crate) const MAX: u16 = 0xFFF;

    // The four accessors below are used by `Message` once it lands
    // (docs/01-wire-format-and-transports/04-edns.md); the tests exercise them
    // now because the split is easy to get wrong and expensive to get wrong.

    /// The four bits carried by the header.
    #[allow(dead_code)]
    pub(crate) const fn low4(self) -> u8 {
        (self.0 & 0xF) as u8
    }

    /// The eight bits carried by the OPT record's TTL field.
    #[allow(dead_code)]
    pub(crate) const fn high8(self) -> u8 {
        (self.0 >> 4) as u8
    }

    /// True when this code cannot be expressed without an OPT record.
    #[allow(dead_code)]
    pub(crate) const fn needs_opt(self) -> bool {
        self.0 > 0xF
    }

    /// Rejoin a header nibble and an OPT record's extension byte.
    #[allow(dead_code)]
    pub(crate) const fn from_parts(low4: u8, high8: u8) -> Self {
        Self(((high8 as u16) << 4) | (low4 as u16 & 0xF))
    }
}

impl fmt::Display for Rcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match *self {
            Self::NOERROR => "NOERROR",
            Self::FORMERR => "FORMERR",
            Self::SERVFAIL => "SERVFAIL",
            Self::NXDOMAIN => "NXDOMAIN",
            Self::NOTIMP => "NOTIMP",
            Self::REFUSED => "REFUSED",
            Self::BADVERS => "BADVERS",
            Self(other) => return write!(f, "RCODE{other}"),
        };
        f.write_str(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-written from RFC 1035 section 4.1.1 and RFC 6891.
    #[test]
    fn well_known_codes_have_the_assigned_values() {
        assert_eq!(Rcode::NOERROR.0, 0);
        assert_eq!(Rcode::FORMERR.0, 1);
        assert_eq!(Rcode::SERVFAIL.0, 2);
        assert_eq!(Rcode::NXDOMAIN.0, 3);
        assert_eq!(Rcode::NOTIMP.0, 4);
        assert_eq!(Rcode::REFUSED.0, 5);
        assert_eq!(Rcode::BADVERS.0, 16);
    }

    /// The whole twelve-bit space must survive being split across the header
    /// and the OPT record and joined back together.
    #[test]
    fn split_and_rejoin_is_exhaustive() {
        for raw in 0..=Rcode::MAX {
            let rcode = Rcode(raw);
            assert_eq!(
                Rcode::from_parts(rcode.low4(), rcode.high8()),
                rcode,
                "raw {raw:#05x}"
            );
        }
    }

    #[test]
    fn only_codes_above_four_bits_need_an_opt_record() {
        for raw in 0..=0xF {
            assert!(!Rcode(raw).needs_opt(), "raw {raw:#05x}");
            assert_eq!(Rcode(raw).high8(), 0);
        }
        for raw in 0x10..=Rcode::MAX {
            assert!(Rcode(raw).needs_opt(), "raw {raw:#05x}");
        }
    }

    #[test]
    fn badvers_lives_entirely_in_the_opt_extension() {
        // 16 is 0b0001_0000: nothing in the header nibble, one in the extension.
        assert_eq!(Rcode::BADVERS.low4(), 0);
        assert_eq!(Rcode::BADVERS.high8(), 1);
        assert!(Rcode::BADVERS.needs_opt());
    }

    #[test]
    fn display_names_known_codes_and_numbers_the_rest() {
        assert_eq!(Rcode::NXDOMAIN.to_string(), "NXDOMAIN");
        assert_eq!(Rcode(3999).to_string(), "RCODE3999");
    }
}
