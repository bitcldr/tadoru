//! Resource record types (RFC 1035 section 3.2.2 and later registrations).

use core::fmt;

/// The type of a resource record, or the type asked for in a question.
///
/// A newtype over the wire value rather than an enum, for the reason
/// [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) gives: a type we do
/// not recognize must round-trip unchanged. An enum forces every match to funnel
/// unknown values into a lossy bucket.
///
/// Values above 255 exist, for example SVCB and HTTPS. This wraps a `u16`, and
/// the whole space is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordType(u16);

impl RecordType {
    /// IPv4 host address (RFC 1035).
    pub const A: Self = Self(1);
    /// Authoritative name server (RFC 1035).
    pub const NS: Self = Self(2);
    /// Mail destination. Obsolete (RFC 973), but its payload is a name, so it
    /// must still be decompressed rather than copied (RFC 3597 section 4).
    pub const MD: Self = Self(3);
    /// Mail forwarder. Obsolete for the same reason as MD.
    pub const MF: Self = Self(4);
    /// Canonical name, an alias (RFC 1035).
    pub const CNAME: Self = Self(5);
    /// Mailbox. Experimental, carries a name (RFC 1035 section 3.3.3).
    pub const MB: Self = Self(7);
    /// Mail group member. Experimental, carries a name.
    pub const MG: Self = Self(8);
    /// Mail rename. Experimental, carries a name.
    pub const MR: Self = Self(9);
    /// Host information: two character strings, the hardware and the operating system (RFC 1035
    /// section 3.3.2).
    pub const HINFO: Self = Self(13);
    /// Mailbox information: two names (RFC 1035 section 3.3.7).
    pub const MINFO: Self = Self(14);
    /// Start of a zone of authority (RFC 1035).
    pub const SOA: Self = Self(6);
    /// Domain name pointer, used for reverse lookups (RFC 1035).
    pub const PTR: Self = Self(12);
    /// Mail exchange (RFC 1035).
    pub const MX: Self = Self(15);
    /// Text strings (RFC 1035).
    pub const TXT: Self = Self(16);
    /// Responsible person: a mailbox and a name with TXT records about it
    /// ([RFC 1183](https://datatracker.ietf.org/doc/html/rfc1183) section 2.2).
    pub const RP: Self = Self(17);
    /// IPv6 host address (RFC 3596).
    pub const AAAA: Self = Self(28);
    /// Service location (RFC 2782).
    pub const SRV: Self = Self(33);
    /// Naming authority pointer: a rule that rewrites a string into a name or a URI
    /// ([RFC 3403](https://datatracker.ietf.org/doc/html/rfc3403) section 4).
    pub const NAPTR: Self = Self(35);
    /// Redirection of a subtree ([RFC 6672](https://datatracker.ietf.org/doc/html/rfc6672)).
    ///
    /// The payload reads into `RData::Dname` where it is one name, and stays opaque otherwise.
    /// Synthesizing the alias a DNAME implies is the work of the query path, not of this crate. A
    /// reader of an answer needs this type number alone to see that a name below the owner was
    /// rewritten.
    pub const DNAME: Self = Self(39);
    /// EDNS pseudo-record (RFC 6891). Never stored in a zone.
    pub const OPT: Self = Self(41);
    /// Address prefix list: networks of IPv4 and IPv6, each with or without a negation
    /// ([RFC 3123](https://datatracker.ietf.org/doc/html/rfc3123)).
    pub const APL: Self = Self(42);
    /// Delegation signer ([RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) section 5).
    /// [`RData::Ds`](crate::RData::Ds) holds the payload.
    ///
    /// A query for the DS record of a locally served name asks about a delegation in the global
    /// tree, which a zone this build serves cannot answer.
    pub const DS: Self = Self(43);
    /// The fingerprint of an SSH host key ([RFC 4255](https://datatracker.ietf.org/doc/html/rfc4255)).
    pub const SSHFP: Self = Self(44);
    /// The signature over a record set ([RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034)
    /// section 3). [`RData::Rrsig`](crate::RData::Rrsig) holds the payload.
    ///
    /// The query path needs the number before then. A forwarded answer loses the records nobody
    /// asked about, and the signature of a record that stays has to stay beside it, or a client
    /// that validates cannot read the answer (`pipeline::without_volunteered`).
    pub const RRSIG: Self = Self(46);
    /// The next name of a zone and the types at the owner, which deny a name or a type in the span
    /// between ([RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) section 4).
    /// [`RData::Nsec`](crate::RData::Nsec) holds the payload.
    pub const NSEC: Self = Self(47);
    /// A zone's public key ([RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) section 2).
    /// [`RData::Dnskey`](crate::RData::Dnskey) holds the payload.
    pub const DNSKEY: Self = Self(48);
    /// An identifier that a DHCP server keeps for a name it updated
    /// ([RFC 4701](https://datatracker.ietf.org/doc/html/rfc4701)).
    pub const DHCID: Self = Self(49);
    /// The hashed form of NSEC ([RFC 5155](https://datatracker.ietf.org/doc/html/rfc5155) section
    /// 3). [`RData::Nsec3`](crate::RData::Nsec3) holds the payload.
    pub const NSEC3: Self = Self(50);
    /// The hash parameters a zone publishes for its own servers (RFC 5155 section 4).
    /// [`RData::Nsec3Param`](crate::RData::Nsec3Param) holds the payload.
    pub const NSEC3PARAM: Self = Self(51);
    /// The certificate or the key of a TLS server, for DANE
    /// ([RFC 6698](https://datatracker.ietf.org/doc/html/rfc6698)).
    pub const TLSA: Self = Self(52);
    /// The digest of a zone, at its apex ([RFC 8976](https://datatracker.ietf.org/doc/html/rfc8976)).
    /// [`RData::Zonemd`](crate::RData::Zonemd) holds the payload.
    pub const ZONEMD: Self = Self(63);
    /// A service binding: the endpoints of a service and their parameters
    /// ([RFC 9460](https://datatracker.ietf.org/doc/html/rfc9460) section 2).
    /// [`ServiceBinding`](crate::ServiceBinding) reads and writes the payload, which rides as
    /// [`RData::Unknown`](crate::RData::Unknown).
    pub const SVCB: Self = Self(64);
    /// SVCB for the `https` scheme, with the same payload (RFC 9460 section 9).
    pub const HTTPS: Self = Self(65);
    /// A URI for a service, with a priority and a weight
    /// ([RFC 7553](https://datatracker.ietf.org/doc/html/rfc7553)).
    pub const URI: Self = Self(256);
    /// The certificate authorities that may issue for a name
    /// ([RFC 8659](https://datatracker.ietf.org/doc/html/rfc8659)).
    pub const CAA: Self = Self(257);

    // Query-only types (QTYPE values, RFC 1035 section 3.2.3). They can appear
    // in a question but never as the type of a stored record.

    /// Transaction signature ([RFC 8945](https://datatracker.ietf.org/doc/html/rfc8945)). A meta
    /// record that goes last in the additional section, and that nothing of this server reads. The
    /// truncating writer sets TC rather than drop one without a word.
    pub const TSIG: Self = Self(250);
    /// Transaction key ([RFC 2930](https://datatracker.ietf.org/doc/html/rfc2930)). A meta record
    /// of a message, which no build reads.
    pub const TKEY: Self = Self(249);
    /// Mailbox records, a question type of RFC 1035 section 3.2.3.
    pub const MAILB: Self = Self(253);
    /// Mail agent records, a question type of RFC 1035 section 3.2.3, obsolete since RFC 973.
    pub const MAILA: Self = Self(254);
    /// Zone transfer (RFC 5936).
    pub const AXFR: Self = Self(252);
    /// Incremental zone transfer (RFC 1995).
    pub const IXFR: Self = Self(251);
    /// Any type the server holds (RFC 8482 restricts what we answer).
    pub const ANY: Self = Self(255);

    /// Build from a wire value. Every `u16` is a valid type, so this cannot
    /// fail; unassigned values are preserved deliberately.
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u16 {
        self.0
    }

    /// True for types that can only appear in a question, never as a stored
    /// record. Used when validating zone data and dynamic updates.
    pub const fn is_query_only(self) -> bool {
        matches!(self.0, 251..=255)
    }

    /// True for the EDNS pseudo-record, which is message metadata rather than
    /// zone data and must not be treated as an answer.
    pub const fn is_pseudo(self) -> bool {
        self.0 == Self::OPT.0
    }

    /// True for a type that a record of a zone can have. False for the reserved 0 and 65535, for
    /// OPT, and for the types 128 to 255, the question types and the metadata of a message such
    /// as TSIG (RFC 6895 section 3.1). The rule of a zone file, here for a reader of records that
    /// come from the network.
    pub const fn is_data(self) -> bool {
        !matches!(self.0, 0 | u16::MAX | 128..=255) && !self.is_pseudo()
    }
}

/// The types that have a name in presentation format, and the name each one has.
///
/// One table, read by [`RecordType::fmt`] and by [`RecordType::parse`]. Two lists would be
/// two places to add a type, and a type in one of them is a name that prints and does not
/// read back.
const NAMED: [(RecordType, &str); 42] = [
    (RecordType::A, "A"),
    (RecordType::NS, "NS"),
    (RecordType::MD, "MD"),
    (RecordType::MF, "MF"),
    (RecordType::CNAME, "CNAME"),
    (RecordType::MB, "MB"),
    (RecordType::MG, "MG"),
    (RecordType::MR, "MR"),
    (RecordType::HINFO, "HINFO"),
    (RecordType::MINFO, "MINFO"),
    (RecordType::SOA, "SOA"),
    (RecordType::PTR, "PTR"),
    (RecordType::MX, "MX"),
    (RecordType::TXT, "TXT"),
    (RecordType::RP, "RP"),
    (RecordType::AAAA, "AAAA"),
    (RecordType::SRV, "SRV"),
    (RecordType::NAPTR, "NAPTR"),
    (RecordType::DNAME, "DNAME"),
    (RecordType::OPT, "OPT"),
    (RecordType::APL, "APL"),
    (RecordType::DS, "DS"),
    (RecordType::SSHFP, "SSHFP"),
    (RecordType::RRSIG, "RRSIG"),
    (RecordType::NSEC, "NSEC"),
    (RecordType::DNSKEY, "DNSKEY"),
    (RecordType::DHCID, "DHCID"),
    (RecordType::NSEC3, "NSEC3"),
    (RecordType::NSEC3PARAM, "NSEC3PARAM"),
    (RecordType::TLSA, "TLSA"),
    (RecordType::ZONEMD, "ZONEMD"),
    (RecordType::SVCB, "SVCB"),
    (RecordType::HTTPS, "HTTPS"),
    (RecordType::TKEY, "TKEY"),
    (RecordType::TSIG, "TSIG"),
    (RecordType::IXFR, "IXFR"),
    (RecordType::AXFR, "AXFR"),
    (RecordType::MAILB, "MAILB"),
    (RecordType::MAILA, "MAILA"),
    (RecordType::ANY, "ANY"),
    (RecordType::URI, "URI"),
    (RecordType::CAA, "CAA"),
];

impl RecordType {
    /// Read a type written as text, or `None` where the text is not a type.
    ///
    /// The names of [`NAMED`] in any case, and the `TYPE3597` form for the rest (RFC 3597
    /// section 5). Presentation format does not care about case, so `aaaa` and `AAAA` are one
    /// type.
    ///
    /// `None` rather than an error, because [`ProtoError`](crate::ProtoError) is about bytes
    /// off a socket. A caller here is reading a configuration file or a command line, and it
    /// has a better message to give than this crate does.
    pub fn parse(text: &str) -> Option<Self> {
        for (qtype, name) in NAMED {
            if text.eq_ignore_ascii_case(name) {
                return Some(qtype);
            }
        }
        let (head, digits) = text.split_at_checked(4)?;
        if !head.eq_ignore_ascii_case("TYPE") {
            return None;
        }
        // `u16::from_str` takes a leading `+`, and `TYPE+1` is not a type.
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok().map(Self)
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (qtype, name) in NAMED {
            if *self == qtype {
                return f.write_str(name);
            }
        }
        // RFC 3597 section 5 presentation format for unknown types.
        write!(f, "TYPE{}", self.0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The types that hold no data, by hand from RFC 6895 section 3.1 and the reserved values,
    /// with the neighbours of each edge as the controls.
    #[test]
    fn the_types_that_hold_data() {
        for value in [0, 41, 128, 250, 251, 255, 65_535] {
            assert!(!RecordType::new(value).is_data(), "{value}");
        }
        for value in [1, 40, 42, 127, 256, 65_280, 65_534] {
            assert!(RecordType::new(value).is_data(), "{value}");
        }
    }

    /// Hand-written from the IANA DNS parameters registry, not derived from the
    /// constants themselves.
    #[test]
    fn well_known_types_have_the_assigned_numbers() {
        assert_eq!(RecordType::A.value(), 1);
        assert_eq!(RecordType::NS.value(), 2);
        assert_eq!(RecordType::MD.value(), 3);
        assert_eq!(RecordType::MF.value(), 4);
        assert_eq!(RecordType::CNAME.value(), 5);
        assert_eq!(RecordType::MB.value(), 7);
        assert_eq!(RecordType::MG.value(), 8);
        assert_eq!(RecordType::MR.value(), 9);
        assert_eq!(RecordType::MINFO.value(), 14);
        assert_eq!(RecordType::SOA.value(), 6);
        assert_eq!(RecordType::PTR.value(), 12);
        assert_eq!(RecordType::MX.value(), 15);
        assert_eq!(RecordType::TXT.value(), 16);
        assert_eq!(RecordType::AAAA.value(), 28);
        assert_eq!(RecordType::SRV.value(), 33);
        assert_eq!(RecordType::DNAME.value(), 39);
        assert_eq!(RecordType::OPT.value(), 41);
        assert_eq!(RecordType::TSIG.value(), 250);
        assert_eq!(RecordType::DS.value(), 43);
        assert_eq!(RecordType::RRSIG.value(), 46);
        assert_eq!(RecordType::DNSKEY.value(), 48);
        assert_eq!(RecordType::IXFR.value(), 251);
        assert_eq!(RecordType::NSEC.value(), 47);
        assert_eq!(RecordType::NSEC3.value(), 50);
        assert_eq!(RecordType::NSEC3PARAM.value(), 51);
        assert_eq!(RecordType::SVCB.value(), 64);
        assert_eq!(RecordType::HTTPS.value(), 65);
        assert_eq!(RecordType::AXFR.value(), 252);
        assert_eq!(RecordType::ANY.value(), 255);
        assert_eq!(RecordType::HINFO.value(), 13);
        assert_eq!(RecordType::RP.value(), 17);
        assert_eq!(RecordType::NAPTR.value(), 35);
        assert_eq!(RecordType::APL.value(), 42);
        assert_eq!(RecordType::SSHFP.value(), 44);
        assert_eq!(RecordType::DHCID.value(), 49);
        assert_eq!(RecordType::TLSA.value(), 52);
        assert_eq!(RecordType::URI.value(), 256);
        assert_eq!(RecordType::CAA.value(), 257);
        assert_eq!(RecordType::ZONEMD.value(), 63);
    }

    #[test]
    fn every_wire_value_round_trips() {
        for value in 0..=u16::MAX {
            assert_eq!(RecordType::new(value).value(), value);
        }
    }

    #[test]
    fn query_only_types_are_exactly_the_reserved_range() {
        for value in 0..=u16::MAX {
            let expected = (251..=255).contains(&value);
            assert_eq!(
                RecordType::new(value).is_query_only(),
                expected,
                "value {value}"
            );
        }
    }

    #[test]
    fn opt_is_the_only_pseudo_type_we_recognize() {
        assert!(RecordType::OPT.is_pseudo());
        assert!(!RecordType::A.is_pseudo());
        assert!(!RecordType::ANY.is_pseudo());
    }

    #[test]
    fn display_uses_the_rfc_3597_form_for_unknown_types() {
        assert_eq!(RecordType::AAAA.to_string(), "AAAA");
        assert_eq!(RecordType::new(64000).to_string(), "TYPE64000");
    }

    /// Every value prints and reads back as the same type, named or not.
    #[test]
    fn every_wire_value_round_trips_through_its_text() {
        for value in 0..=u16::MAX {
            let qtype = RecordType::new(value);
            assert_eq!(
                RecordType::parse(&qtype.to_string()),
                Some(qtype),
                "{value}"
            );
        }
    }

    /// Presentation format does not care about case, so neither does the parser.
    #[test]
    fn a_type_name_reads_in_any_case() {
        assert_eq!(RecordType::parse("aaaa"), Some(RecordType::AAAA));
        assert_eq!(RecordType::parse("AaAa"), Some(RecordType::AAAA));
        assert_eq!(RecordType::parse("type28"), Some(RecordType::AAAA));
        assert_eq!(RecordType::parse("TyPe28"), Some(RecordType::AAAA));
    }

    /// Each type prints and reads as the name the RFCs give it.
    ///
    /// Written out one type at a time rather than read from [`NAMED`], because a test that reads
    /// the table cannot see a wrong entry in it. Swap two names in `NAMED` and the round trip
    /// above still passes, which review found. The numbers behind these constants are held by
    /// `well_known_types_have_the_assigned_numbers`, so a name here is a name and a number
    /// there is a number.
    #[test]
    fn each_type_prints_and_reads_as_its_own_name() {
        let named = [
            (RecordType::A, "A"),
            (RecordType::NS, "NS"),
            (RecordType::MD, "MD"),
            (RecordType::MF, "MF"),
            (RecordType::CNAME, "CNAME"),
            (RecordType::SOA, "SOA"),
            (RecordType::MB, "MB"),
            (RecordType::MG, "MG"),
            (RecordType::MR, "MR"),
            (RecordType::PTR, "PTR"),
            (RecordType::MINFO, "MINFO"),
            (RecordType::MX, "MX"),
            (RecordType::TXT, "TXT"),
            (RecordType::AAAA, "AAAA"),
            (RecordType::SRV, "SRV"),
            (RecordType::DNAME, "DNAME"),
            (RecordType::OPT, "OPT"),
            (RecordType::DS, "DS"),
            (RecordType::RRSIG, "RRSIG"),
            (RecordType::NSEC, "NSEC"),
            (RecordType::DNSKEY, "DNSKEY"),
            (RecordType::NSEC3, "NSEC3"),
            (RecordType::NSEC3PARAM, "NSEC3PARAM"),
            (RecordType::SVCB, "SVCB"),
            (RecordType::HTTPS, "HTTPS"),
            (RecordType::TSIG, "TSIG"),
            (RecordType::IXFR, "IXFR"),
            (RecordType::AXFR, "AXFR"),
            (RecordType::ANY, "ANY"),
            (RecordType::TKEY, "TKEY"),
            (RecordType::MAILB, "MAILB"),
            (RecordType::MAILA, "MAILA"),
            (RecordType::HINFO, "HINFO"),
            (RecordType::RP, "RP"),
            (RecordType::NAPTR, "NAPTR"),
            (RecordType::APL, "APL"),
            (RecordType::SSHFP, "SSHFP"),
            (RecordType::DHCID, "DHCID"),
            (RecordType::TLSA, "TLSA"),
            (RecordType::URI, "URI"),
            (RecordType::CAA, "CAA"),
            (RecordType::ZONEMD, "ZONEMD"),
        ];
        assert_eq!(named.len(), NAMED.len(), "a type gained or lost a name");
        for (qtype, name) in named {
            assert_eq!(RecordType::parse(name), Some(qtype), "{name}");
            assert_eq!(qtype.to_string(), name, "{}", qtype.value());
        }
    }

    /// A number with no name prints and reads as RFC 3597 section 5 writes it.
    ///
    /// The numbers here are ones no name in `NAMED` holds, so the fallback is what answers.
    #[test]
    fn a_type_with_no_name_is_a_number() {
        for value in [0, 10, 11, 18, 62, 66, 65_535] {
            let qtype = RecordType::new(value);
            assert_eq!(qtype.to_string(), format!("TYPE{value}"));
            assert_eq!(RecordType::parse(&format!("TYPE{value}")), Some(qtype));
        }
    }

    /// Text that is not a type answers `None` rather than a type nobody wrote.
    #[test]
    fn text_that_is_not_a_type_does_not_read() {
        for text in [
            "",
            " A",
            "A ",
            "AAAAA",
            "TYPE",
            "TYPE ",
            "TYPE+1",
            "TYPE-1",
            "TYPE65536",
            "TYPE1.0",
            "1",
            "TYPEA",
            "TYP",
        ] {
            assert_eq!(RecordType::parse(text), None, "{text:?}");
        }
    }
}
