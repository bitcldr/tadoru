//! DNS response codes, including the EDNS extension to twelve bits.

use core::fmt;

/// A response code.
///
/// The wire format splits this value. The low four bits live in the header
/// (RFC 1035 section 4.1.1) and the upper eight in the EDNS OPT record
/// (RFC 6891 section 6.1.3).
///
/// This type always holds the whole twelve-bit value, so no caller has to think
/// about the halves. `Message` owns the splitting and joining. The per-half
/// accessors are crate-private.
///
/// Invariant: the value always fits twelve bits. The field is private and every
/// constructor enforces the range, so `high8` cannot truncate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rcode(u16);

impl Rcode {
    /// No error.
    pub const NOERROR: Self = Self(0);
    /// The query cannot be interpreted.
    pub const FORMERR: Self = Self(1);
    /// The server failed to answer.
    pub const SERVFAIL: Self = Self(2);
    /// The queried name does not exist.
    pub const NXDOMAIN: Self = Self(3);
    /// The requested operation is not implemented.
    pub const NOTIMP: Self = Self(4);
    /// The server refuses to answer for policy reasons.
    pub const REFUSED: Self = Self(5);
    /// A name exists that ought not to (RFC 2136 section 2.2). A resolver answers with it where a
    /// DNAME rewrites a name past 255 octets (RFC 6672 section 2.2).
    pub const YXDOMAIN: Self = Self(6);
    /// A record set exists that ought not to (RFC 2136 section 2.2).
    pub const YXRRSET: Self = Self(7);
    /// A record set that ought to exist does not (RFC 2136 section 2.2).
    pub const NXRRSET: Self = Self(8);
    /// The server is not authoritative for the zone of the update (RFC 2136 section 2.2).
    pub const NOTAUTH: Self = Self(9);
    /// A name of the update is outside the zone it names (RFC 2136 section 2.2).
    pub const NOTZONE: Self = Self(10);
    /// Unsupported EDNS version (RFC 6891). Needs an OPT record to express.
    pub const BADVERS: Self = Self(16);

    /// The largest value the twelve-bit space can hold.
    pub const MAX: u16 = 0xFFF;

    /// The largest value expressible without an OPT record.
    pub const MAX_WITHOUT_OPT: u16 = 0xF;

    /// Build a response code, including unassigned code points.
    ///
    /// Returns `None` above [`Rcode::MAX`], because such a value cannot be
    /// represented even with an OPT record.
    pub const fn new(value: u16) -> Option<Self> {
        if value <= Self::MAX {
            Some(Self(value))
        } else {
            None
        }
    }

    pub const fn value(self) -> u16 {
        self.0
    }

    // `Message` uses the three accessors below. The tests exercise them here
    // because the split is easy to get wrong and expensive to get wrong. See
    // docs/01-wire-format-and-transports/04-edns.md.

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
        self.0 > Self::MAX_WITHOUT_OPT
    }

    /// Rejoin a header nibble and an OPT record's extension byte. Both inputs
    /// come from the wire, so the result always fits twelve bits.
    #[allow(dead_code)]
    pub(crate) const fn from_parts(low4: u8, high8: u8) -> Self {
        Self(((high8 as u16) << 4) | (low4 as u16 & 0xF))
    }
}

/// The codes that have a name in text. Every other code is written `RCODE` and its number.
const NAMED: [(Rcode, &str); 12] = [
    (Rcode::NOERROR, "NOERROR"),
    (Rcode::FORMERR, "FORMERR"),
    (Rcode::SERVFAIL, "SERVFAIL"),
    (Rcode::NXDOMAIN, "NXDOMAIN"),
    (Rcode::NOTIMP, "NOTIMP"),
    (Rcode::REFUSED, "REFUSED"),
    (Rcode::YXDOMAIN, "YXDOMAIN"),
    (Rcode::YXRRSET, "YXRRSET"),
    (Rcode::NXRRSET, "NXRRSET"),
    (Rcode::NOTAUTH, "NOTAUTH"),
    (Rcode::NOTZONE, "NOTZONE"),
    (Rcode::BADVERS, "BADVERS"),
];

impl Rcode {
    /// Read a code written as text, or `None` where the text is not a code.
    ///
    /// The names of [`NAMED`] in any case, and `RCODE` with a number up to [`Rcode::MAX`] for
    /// any code, as [`Display`](fmt::Display) writes an unnamed one. So every text that
    /// `Display` writes reads back to its code, and `RCODE3` reads as NXDOMAIN.
    ///
    /// `None` rather than an error, as [`RecordType::parse`](crate::RecordType::parse) answers:
    /// the caller reads a request or a file, and has a better message to give.
    pub fn parse(text: &str) -> Option<Self> {
        for (rcode, name) in NAMED {
            if text.eq_ignore_ascii_case(name) {
                return Some(rcode);
            }
        }
        let (head, digits) = text.split_at_checked(5)?;
        if !head.eq_ignore_ascii_case("RCODE") {
            return None;
        }
        // `u16::from_str` takes a leading `+`, and `RCODE+1` is not a code.
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok().and_then(Self::new)
    }
}

impl fmt::Display for Rcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (rcode, name) in NAMED {
            if *self == rcode {
                return f.write_str(name);
            }
        }
        write!(f, "RCODE{}", self.0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Hand-written from RFC 1035 section 4.1.1 and RFC 6891.
    #[test]
    fn well_known_codes_have_the_assigned_values() {
        assert_eq!(Rcode::NOERROR.value(), 0);
        assert_eq!(Rcode::FORMERR.value(), 1);
        assert_eq!(Rcode::YXDOMAIN.value(), 6);
        // RFC 2136 section 2.2.
        assert_eq!(Rcode::YXRRSET.value(), 7);
        assert_eq!(Rcode::NXRRSET.value(), 8);
        assert_eq!(Rcode::NOTAUTH.value(), 9);
        assert_eq!(Rcode::NOTZONE.value(), 10);
        assert_eq!(Rcode::SERVFAIL.value(), 2);
        assert_eq!(Rcode::NXDOMAIN.value(), 3);
        assert_eq!(Rcode::NOTIMP.value(), 4);
        assert_eq!(Rcode::REFUSED.value(), 5);
        assert_eq!(Rcode::BADVERS.value(), 16);
    }

    /// Anchored by hand so a symmetric split and join mistake cannot pass. An
    /// inverse test alone accepts swapped halves.
    #[test]
    fn split_places_each_half_where_the_wire_expects_it() {
        let rcode = Rcode::new(0xABC).expect("inside twelve bits");
        assert_eq!(rcode.low4(), 0x0C, "header nibble");
        assert_eq!(rcode.high8(), 0xAB, "OPT extension byte");

        assert_eq!(Rcode::from_parts(0x0C, 0xAB), rcode);
        // Halves swapped must not reconstruct the original.
        assert_ne!(Rcode::from_parts(0xAB & 0xF, 0x0C), rcode);
    }

    /// The whole twelve-bit space must survive being split across the header
    /// and the OPT record and joined back together.
    #[test]
    fn split_and_rejoin_is_exhaustive() {
        for raw in 0..=Rcode::MAX {
            let rcode = Rcode::new(raw).expect("inside twelve bits");
            assert_eq!(
                Rcode::from_parts(rcode.low4(), rcode.high8()),
                rcode,
                "raw {raw:#05x}"
            );
        }
    }

    #[test]
    fn only_codes_above_four_bits_need_an_opt_record() {
        for raw in 0..=Rcode::MAX_WITHOUT_OPT {
            let rcode = Rcode::new(raw).expect("inside twelve bits");
            assert!(!rcode.needs_opt(), "raw {raw:#05x}");
            assert_eq!(rcode.high8(), 0);
        }
        for raw in (Rcode::MAX_WITHOUT_OPT + 1)..=Rcode::MAX {
            assert!(
                Rcode::new(raw).expect("inside twelve bits").needs_opt(),
                "raw {raw:#05x}"
            );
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
    fn rejects_values_wider_than_twelve_bits() {
        assert_eq!(Rcode::new(Rcode::MAX + 1), None);
        assert_eq!(Rcode::new(u16::MAX), None);
    }

    /// Every value the wire can produce must be constructible.
    #[test]
    fn accepts_every_value_the_wire_can_carry() {
        for low4 in 0..=0xFu8 {
            for high8 in 0..=u8::MAX {
                let rcode = Rcode::from_parts(low4, high8);
                assert!(rcode.value() <= Rcode::MAX);
                assert_eq!(Rcode::new(rcode.value()), Some(rcode));
            }
        }
    }

    #[test]
    fn display_names_known_codes_and_numbers_the_rest() {
        assert_eq!(Rcode::NXDOMAIN.to_string(), "NXDOMAIN");
        assert_eq!(
            Rcode::new(3999).expect("inside twelve bits").to_string(),
            "RCODE3999"
        );
    }

    /// `parse` reads every text that `Display` writes, for every code of the twelve bits, so
    /// the two cannot drift. Break: leave a name out of `parse`, and its code fails here.
    #[test]
    fn parse_reads_every_code_that_display_writes() {
        for raw in 0..=Rcode::MAX {
            let rcode = Rcode::new(raw).expect("inside twelve bits");
            let text = rcode.to_string();
            assert_eq!(Rcode::parse(&text), Some(rcode), "{text}");
            assert_eq!(
                Rcode::parse(&text.to_ascii_lowercase()),
                Some(rcode),
                "{text}"
            );
            // The number form reads for a named code too.
            assert_eq!(Rcode::parse(&format!("RCODE{raw}")), Some(rcode), "{raw}");
        }
        assert_eq!(Rcode::parse("ServFail"), Some(Rcode::SERVFAIL));
        assert_eq!(Rcode::parse("RCODE23").map(Rcode::value), Some(23));
    }

    #[test]
    fn parse_refuses_text_that_is_not_a_code() {
        for text in [
            "",
            "RCODE",
            "RCODE4096",
            "RCODE65536",
            "RCODE99999999999999999999",
            "RCODE+1",
            "RCODE-1",
            "RCODE 1",
            " NOERROR",
            "NOERROR ",
            "NOERR",
            "SERVFAILED",
            "TYPE1",
            "2",
            "RCODÉ1",
            "\u{1f600}",
        ] {
            assert_eq!(Rcode::parse(text), None, "{text:?}");
        }
    }
}
