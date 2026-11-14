//! The Extended DNS Error option ([RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914)).
//!
//! A reason beside the response code, carried in an OPT record: a number from the IANA registry,
//! and a short text for a person. See `docs/07-dnssec-validation/06-extended-dns-errors.md`.

use std::borrow::Cow;
use std::fmt;

use thiserror::Error;

/// The option code of an Extended DNS Error (RFC 8914 section 2).
pub const EXTENDED_ERROR: u16 = 15;

/// The most bytes of text an option holds: the length field, less the two bytes of the code.
const MAX_TEXT_LEN: usize = u16::MAX as usize - 2;

/// An INFO-CODE (RFC 8914 section 4).
///
/// A newtype and not an enum, because the registry is open. A code this build does not name is
/// read and written unchanged, as an unknown record type is (RFC 3597).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InfoCode(u16);

impl InfoCode {
    /// An error that no other code names (RFC 8914 section 4.1).
    pub const OTHER_ERROR: Self = Self(0);
    /// The DNSKEY set holds only algorithms the validator does not have (section 4.2).
    pub const UNSUPPORTED_DNSKEY_ALGORITHM: Self = Self(1);
    /// The DS set holds only digests the validator does not have (section 4.3).
    pub const UNSUPPORTED_DS_DIGEST_TYPE: Self = Self(2);
    /// Cached data served past its time to live (section 4.4).
    pub const STALE_ANSWER: Self = Self(3);
    /// An answer made up for a policy reason (section 4.5).
    pub const FORGED_ANSWER: Self = Self(4);
    /// Validation ended in the state Indeterminate (section 4.6).
    pub const DNSSEC_INDETERMINATE: Self = Self(5);
    /// Validation ended in the state Bogus (section 4.7).
    pub const DNSSEC_BOGUS: Self = Self(6);
    /// No signature is valid, and some are expired (section 4.8).
    pub const SIGNATURE_EXPIRED: Self = Self(7);
    /// No signature is valid, and some are not valid yet (section 4.9).
    pub const SIGNATURE_NOT_YET_VALID: Self = Self(8);
    /// A DS record exists, and no key of the child matches it (section 4.10).
    pub const DNSKEY_MISSING: Self = Self(9);
    /// Signatures were expected and none came (section 4.11).
    pub const RRSIGS_MISSING: Self = Self(10);
    /// No DNSKEY had the Zone Key bit set (section 4.12).
    pub const NO_ZONE_KEY_BIT_SET: Self = Self(11);
    /// A denial came with no NSEC or NSEC3 record that proves it (section 4.13).
    pub const NSEC_MISSING: Self = Self(12);
    /// A failure read from the cache (section 4.14).
    pub const CACHED_ERROR: Self = Self(13);
    /// The server was not fully working at the time of the query (section 4.15).
    pub const NOT_READY: Self = Self(14);
    /// The name is on a list that the operator of this server chose (section 4.16).
    pub const BLOCKED: Self = Self(15);
    /// The name is on a list that somebody other than the operator requires (section 4.17).
    pub const CENSORED: Self = Self(16);
    /// The name is on a list that the client asked for (section 4.18).
    pub const FILTERED: Self = Self(17);
    /// The client is not allowed this service (section 4.19).
    pub const PROHIBITED: Self = Self(18);
    /// A cached NXDOMAIN served past its time to live (section 4.20).
    pub const STALE_NXDOMAIN_ANSWER: Self = Self(19);
    /// Recursion was not asked for, and this server does not hold the name (section 4.21).
    pub const NOT_AUTHORITATIVE: Self = Self(20);
    /// The query asked for something this server does not do (section 4.22).
    pub const NOT_SUPPORTED: Self = Self(21);
    /// No authoritative server answered (section 4.23).
    pub const NO_REACHABLE_AUTHORITY: Self = Self(22);
    /// A network error stopped the resolution (section 4.24).
    pub const NETWORK_ERROR: Self = Self(23);
    /// The data this server holds for the name is not valid (section 4.25).
    pub const INVALID_DATA: Self = Self(24);
    /// A signature expired before it became valid (the IANA registry).
    pub const SIGNATURE_EXPIRED_BEFORE_VALID: Self = Self(25);
    /// Early data over QUIC was refused ([RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250)).
    pub const TOO_EARLY: Self = Self(26);
    /// An NSEC3 iteration count past the validator's limit
    /// ([RFC 9276](https://datatracker.ietf.org/doc/html/rfc9276) section 3.2).
    pub const UNSUPPORTED_NSEC3_ITERATIONS_VALUE: Self = Self(27);
    /// The server cannot answer under the policy the client asked for (the IANA registry).
    pub const UNABLE_TO_CONFORM_TO_POLICY: Self = Self(28);
    /// An answer made from other records of the cache (the IANA registry).
    pub const SYNTHESIZED: Self = Self(29);
    /// A query type that no query can ask for
    /// ([RFC 9824](https://datatracker.ietf.org/doc/html/rfc9824)).
    pub const INVALID_QUERY_TYPE: Self = Self(30);
    /// The client sent more queries than its limit (the IANA registry).
    pub const RATE_LIMITED: Self = Self(31);
    /// The client used more than its quota (the IANA registry).
    pub const OVER_QUOTA: Self = Self(32);
    /// The answer was made with a negative trust anchor in effect
    /// ([draft-farrokhi-dnsop-ede-nta](https://datatracker.ietf.org/doc/html/draft-farrokhi-dnsop-ede-nta)).
    pub const NEGATIVE_TRUST_ANCHOR: Self = Self(33);
    /// The zone accepts only the new form of delegation (the IANA registry).
    pub const NEW_DELEGATION_ONLY: Self = Self(34);
    /// A server upstream of this one blocked the name (the IANA registry).
    pub const BLOCKED_BY_UPSTREAM_DNS_SERVER: Self = Self(35);

    /// Build from a wire value. Every `u16` is a code, so this cannot fail.
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u16 {
        self.0
    }

    /// The name the registry gives the code, where this build knows it, such as `DNSSEC Bogus`.
    pub fn name(self) -> Option<&'static str> {
        NAMES.get(usize::from(self.0)).copied()
    }
}

/// The names of the registry, spelled as the registry spells them, indexed by code.
const NAMES: [&str; 36] = [
    "Other Error",
    "Unsupported DNSKEY Algorithm",
    "Unsupported DS Digest Type",
    "Stale Answer",
    "Forged Answer",
    "DNSSEC Indeterminate",
    "DNSSEC Bogus",
    "Signature Expired",
    "Signature Not Yet Valid",
    "DNSKEY Missing",
    "RRSIGs Missing",
    "No Zone Key Bit Set",
    "NSEC Missing",
    "Cached Error",
    "Not Ready",
    "Blocked",
    "Censored",
    "Filtered",
    "Prohibited",
    "Stale NXDomain Answer",
    "Not Authoritative",
    "Not Supported",
    "No Reachable Authority",
    "Network Error",
    "Invalid Data",
    "Signature Expired before Valid",
    "Too Early",
    "Unsupported NSEC3 Iterations Value",
    "Unable to conform to policy",
    "Synthesized",
    "Invalid Query Type",
    "Rate Limited",
    "Over Quota",
    "Negative Trust Anchor",
    "New Delegation Only",
    "Blocked by Upstream DNS Server",
];

/// The number and the name, as `dig` prints them: `6 (DNSSEC Bogus)`. A code the registry did
/// not name when this build was made is its number alone.
impl fmt::Display for InfoCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "{} ({name})", self.0),
            None => write!(f, "{}", self.0),
        }
    }
}

/// Why an option of code 15 cannot be read.
///
/// Neither makes the message malformed. RFC 8914 section 3 has a receiver accept the option in
/// any message, so the reader that asks for the errors gets this for the bad one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MalformedExtendedError {
    /// Shorter than the two bytes of its INFO-CODE.
    #[error("the option is shorter than its info code")]
    TooShort,
    /// Longer than the length field of an option holds. No option on the wire is, but the reader
    /// takes any slice, and the writer could not write this one back.
    #[error("the option is longer than its length field holds")]
    TooLong,
    /// The extra text is not UTF-8 (RFC 8914 section 2).
    #[error("the extra text is not UTF-8")]
    TextNotUtf8,
}

/// One Extended DNS Error: a code, and the text where there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedError<'a> {
    code: InfoCode,
    /// Empty where the option carries no text.
    text: Cow<'a, str>,
    /// How much of `text` the writer keeps where the answer has no room for all of it. Always on a
    /// character boundary of `text`.
    kept: usize,
}

impl<'a> ExtendedError<'a> {
    /// The code with no text.
    pub const fn new(code: InfoCode) -> Self {
        Self {
            code,
            text: Cow::Borrowed(""),
            kept: 0,
        }
    }

    /// The same code with this text, cut at a character boundary to what the length field holds.
    /// The kept part stays inside the new text.
    #[must_use]
    pub fn with_text(mut self, text: impl Into<Cow<'a, str>>) -> Self {
        let mut text = text.into();
        if text.len() > MAX_TEXT_LEN {
            let end = text.floor_char_boundary(MAX_TEXT_LEN);
            text.to_mut().truncate(end);
        }
        self.kept = text.floor_char_boundary(self.kept);
        self.text = text;
        self
    }

    /// The first `kept` bytes of the text survive the second step of the writer, held to a
    /// character boundary inside the text. Zero unless this says otherwise.
    #[must_use]
    pub fn with_kept(mut self, kept: usize) -> Self {
        self.kept = self.text.floor_char_boundary(kept);
        self
    }

    pub const fn code(&self) -> InfoCode {
        self.code
    }

    /// The extra text, empty where the option carries none.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The part of [`ExtendedError::text`] that the writer keeps where the answer has no room for
    /// all of it.
    pub fn kept(&self) -> &str {
        &self.text[..self.kept]
    }

    /// Read the value of an option of code [`EXTENDED_ERROR`].
    ///
    /// The length of the value is where the text ends. A NUL at the end stays part of the text,
    /// because RFC 8914 section 2 says a reader must not assume one is there.
    pub fn parse(value: &'a [u8]) -> Result<Self, MalformedExtendedError> {
        if value.len() > usize::from(u16::MAX) {
            return Err(MalformedExtendedError::TooLong);
        }
        let [high, low, text @ ..] = value else {
            return Err(MalformedExtendedError::TooShort);
        };
        let text = std::str::from_utf8(text).map_err(|_| MalformedExtendedError::TextNotUtf8)?;
        Ok(Self {
            code: InfoCode(u16::from_be_bytes([*high, *low])),
            text: Cow::Borrowed(text),
            kept: 0,
        })
    }

    /// The value, for an option of code [`EXTENDED_ERROR`]: the code, then the text.
    pub fn to_value(&self) -> Vec<u8> {
        let mut value = Vec::with_capacity(2 + self.text.len());
        value.extend_from_slice(&self.code.0.to_be_bytes());
        value.extend_from_slice(self.text.as_bytes());
        value
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_code_with_no_text_is_two_bytes() {
        let error = ExtendedError::new(InfoCode::new(6));
        assert_eq!(error.to_value(), [0x00, 0x06]);
        let read = ExtendedError::parse(&[0x00, 0x06]).unwrap();
        assert_eq!(read.code().value(), 6);
        assert_eq!(read.text(), "");
    }

    #[test]
    fn a_code_with_text_carries_it_after_the_code() {
        let error = ExtendedError::new(InfoCode::new(33)).with_text("a.");
        assert_eq!(error.to_value(), [0x00, 0x21, 0x61, 0x2e]);
        let read = ExtendedError::parse(&[0x00, 0x21, 0x61, 0x2e]).unwrap();
        assert_eq!(read, error);
    }

    /// RFC 8914 section 2: the text can end in a NUL, and the length says where it ends.
    #[test]
    fn a_nul_at_the_end_is_part_of_the_text() {
        let read = ExtendedError::parse(&[0x00, 0x00, 0x61, 0x00]).unwrap();
        assert_eq!(read.text(), "a\0");
        assert_eq!(read.to_value(), [0x00, 0x00, 0x61, 0x00]);
    }

    #[test]
    fn an_option_shorter_than_its_code_is_refused() {
        assert_eq!(
            ExtendedError::parse(&[]),
            Err(MalformedExtendedError::TooShort)
        );
        assert_eq!(
            ExtendedError::parse(&[0x00]),
            Err(MalformedExtendedError::TooShort)
        );
    }

    /// The longest value an option holds reads, and one byte more is refused, so every error that
    /// reads writes back whole.
    #[test]
    fn an_option_longer_than_its_length_field_is_refused() {
        let mut value = vec![0x00, 0x06];
        value.resize(65535, b'a');
        let read = ExtendedError::parse(&value).unwrap();
        assert_eq!(read.text().len(), 65533);
        assert_eq!(read.to_value(), value);

        value.push(b'a');
        assert_eq!(
            ExtendedError::parse(&value),
            Err(MalformedExtendedError::TooLong)
        );
    }

    #[test]
    fn a_text_that_is_not_utf8_is_refused() {
        assert_eq!(
            ExtendedError::parse(&[0x00, 0x06, 0xff, 0xfe]),
            Err(MalformedExtendedError::TextNotUtf8)
        );
    }

    /// The whole code space is small enough to test, and a code the registry does not name reads
    /// and writes the same as one it does.
    #[test]
    fn every_code_survives_a_round_trip() {
        for value in 0..=u16::MAX {
            let error = ExtendedError::new(InfoCode::new(value));
            let bytes = error.to_value();
            assert_eq!(bytes, value.to_be_bytes());
            assert_eq!(ExtendedError::parse(&bytes).unwrap(), error, "code {value}");
        }
    }

    #[test]
    fn a_code_displays_its_number_and_its_name() {
        assert_eq!(InfoCode::new(6).to_string(), "6 (DNSSEC Bogus)");
        assert_eq!(InfoCode::new(0).to_string(), "0 (Other Error)");
        assert_eq!(
            InfoCode::new(35).to_string(),
            "35 (Blocked by Upstream DNS Server)"
        );
        assert_eq!(InfoCode::new(36).to_string(), "36");
        assert_eq!(InfoCode::new(65535).to_string(), "65535");
    }

    /// Each constant has the number of the registry, and the name table follows the numbers.
    #[test]
    fn the_constants_have_the_numbers_of_the_registry() {
        let named = [
            (InfoCode::OTHER_ERROR, 0, "Other Error"),
            (
                InfoCode::UNSUPPORTED_DNSKEY_ALGORITHM,
                1,
                "Unsupported DNSKEY Algorithm",
            ),
            (InfoCode::DNSSEC_BOGUS, 6, "DNSSEC Bogus"),
            (InfoCode::DNSKEY_MISSING, 9, "DNSKEY Missing"),
            (InfoCode::NOT_READY, 14, "Not Ready"),
            (InfoCode::BLOCKED, 15, "Blocked"),
            (InfoCode::STALE_NXDOMAIN_ANSWER, 19, "Stale NXDomain Answer"),
            (InfoCode::NOT_AUTHORITATIVE, 20, "Not Authoritative"),
            (InfoCode::INVALID_DATA, 24, "Invalid Data"),
            (
                InfoCode::UNSUPPORTED_NSEC3_ITERATIONS_VALUE,
                27,
                "Unsupported NSEC3 Iterations Value",
            ),
            (InfoCode::RATE_LIMITED, 31, "Rate Limited"),
            (InfoCode::NEGATIVE_TRUST_ANCHOR, 33, "Negative Trust Anchor"),
            (
                InfoCode::BLOCKED_BY_UPSTREAM_DNS_SERVER,
                35,
                "Blocked by Upstream DNS Server",
            ),
        ];
        for (code, value, name) in named {
            assert_eq!(code.value(), value);
            assert_eq!(code.name(), Some(name));
        }
    }

    /// A text past what the length field holds is cut, and the cut never splits a character.
    #[test]
    fn a_long_text_is_cut_at_a_character_boundary() {
        // 65532 bytes of `a` and a two-byte character: one byte past the limit, inside the
        // character.
        let long = format!("{}é", "a".repeat(65532));
        let error = ExtendedError::new(InfoCode::new(0)).with_text(long);
        assert_eq!(error.text().len(), 65532);
        let value = error.to_value();
        assert_eq!(value.len(), 65534);
        assert!(std::str::from_utf8(&value[2..]).is_ok());

        let fits = "é".repeat(65533 / 2);
        let error = ExtendedError::new(InfoCode::new(0)).with_text(fits.clone());
        assert_eq!(error.text(), fits, "a text inside the limit is not cut");
    }

    /// The kept part is a prefix of the text, on a character boundary, and never longer than it.
    #[test]
    fn the_kept_part_stays_on_a_character_boundary() {
        let error = ExtendedError::new(InfoCode::new(33)).with_text("é.example.");
        assert_eq!(
            error.kept(),
            "",
            "nothing is kept unless the sender says so"
        );
        assert_eq!(
            error.clone().with_kept(1).kept(),
            "",
            "inside the character"
        );
        assert_eq!(error.clone().with_kept(2).kept(), "é");
        assert_eq!(error.clone().with_kept(1000).kept(), "é.example.");

        // A shorter text set after the kept part holds the kept part inside it.
        let shorter = error.with_kept(11).with_text("é");
        assert_eq!(shorter.kept(), "é");
    }
}
