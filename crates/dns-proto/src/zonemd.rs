//! The data of a ZONEMD record ([RFC 8976](https://datatracker.ietf.org/doc/html/rfc8976) section
//! 2): the digest of a zone, which its publisher puts at the apex.

use core::fmt;
use std::borrow::Cow;

use crate::Serial;
use crate::heap::bytes_bound;

/// The data of a ZONEMD record (RFC 8976 section 2.2): the serial of the zone version that the
/// digest covers, the scheme that puts the records in order, the hash algorithm, and the digest.
///
/// The digest fills the rest of the data, with no length field, so its length is the length of the
/// data less the 6 octets of the three fields. Any numbers and any digest read from the wire, one
/// of fewer than 12 octets too: the rules of a verification (RFC 8976 section 4) are the work of
/// the verifier, not of the reader. Data of fewer than 6 octets has no three fields, and stays
/// opaque.
///
/// A zone holds a ZONEMD to one rule, in both of its text forms: the digest holds at least
/// [`Zonemd::MIN_DIGEST`] octets ([`Zonemd::rule_broken`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Zonemd<'a> {
    serial: Serial,
    scheme: u8,
    algorithm: u8,
    digest: Cow<'a, [u8]>,
}

impl<'a> Zonemd<'a> {
    /// The octets of the serial, the scheme and the algorithm, before the digest.
    pub const FIELDS: usize = 6;

    /// The fewest octets that a digest holds (RFC 8976 section 2.2.4).
    pub const MIN_DIGEST: usize = 12;

    pub fn new(
        serial: Serial,
        scheme: u8,
        algorithm: u8,
        digest: impl Into<Cow<'a, [u8]>>,
    ) -> Self {
        Self {
            serial,
            scheme,
            algorithm,
            digest: digest.into(),
        }
    }

    /// The SOA serial of the zone version that the digest covers (RFC 8976 section 2.2.1).
    pub fn serial(&self) -> Serial {
        self.serial
    }

    /// How the records are put in order and joined: 1 is SIMPLE (RFC 8976 section 2.2.2).
    pub fn scheme(&self) -> u8 {
        self.scheme
    }

    /// The hash function: 1 is SHA-384, 2 is SHA-512 (RFC 8976 section 2.2.3).
    pub fn algorithm(&self) -> u8 {
        self.algorithm
    }

    /// The output of the hash, as the record holds it (RFC 8976 section 2.2.4).
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }

    /// Which rule of RFC 8976 the record breaks, or `None`: a digest holds at least 12 octets
    /// (section 2.2.4). The length that an algorithm makes is no rule of the record: a verifier
    /// passes over an algorithm that it does not know, and refuses a wrong length of one it knows
    /// (section 4).
    pub fn rule_broken(&self) -> Option<&'static str> {
        (self.digest.len() < Self::MIN_DIGEST).then_some("a ZONEMD digest holds at least 12 octets")
    }

    /// Take ownership, so the digest can outlive the packet it was read from.
    pub fn into_owned(self) -> Zonemd<'static> {
        Zonemd {
            digest: Cow::Owned(self.digest.into_owned()),
            ..self
        }
    }

    /// The octets that [`Self::write`] appends.
    pub(crate) fn wire_len(&self) -> usize {
        Self::FIELDS + self.digest.len()
    }

    /// The serial, the scheme and the algorithm, then the digest. ZONEMD holds no name, so this is
    /// its canonical form too.
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.serial.value().to_be_bytes());
        out.extend_from_slice(&[self.scheme, self.algorithm]);
        out.extend_from_slice(&self.digest);
    }

    /// An upper bound on the heap that the record holds ([`crate::RData::heap_bound`]).
    pub(crate) fn heap_bound(&self) -> usize {
        bytes_bound(&self.digest)
    }
}

/// The master file form of RFC 8976 section 2.3: the serial, the scheme and the algorithm in
/// decimal, then the digest in hex as one word of lowercase digits. So the record takes one line,
/// with no parentheses.
impl fmt::Display for Zonemd<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.serial, self.scheme, self.algorithm)?;
        if !self.digest.is_empty() {
            f.write_str(" ")?;
        }
        for byte in self.digest.iter() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}
