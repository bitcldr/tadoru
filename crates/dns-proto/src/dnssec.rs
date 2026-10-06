//! The three record types of DNSSEC that the chain of trust reads: DNSKEY, RRSIG and DS
//! ([RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) sections 2, 3 and 5), and the numbers
//! inside them (`07-dnssec-validation/01-chain-of-trust.md`).
//!
//! Parsing and writing only. What a key proves and the checks are in the resolver
//! (`07-dnssec-validation/02-signature-validation.md`). The canonical form is wire format, so it is
//! in `canonical.rs` of this crate. Each field is private, and each record has one accessor per field.
//!
//! The parser reads the layout and nothing more. A key or a digest of no bytes, or a signature over
//! a type that is never a record set, still reads: such a record is one a validator cannot use,
//! not a message nobody can read. Refusing it here made one odd record in a referral cost the whole
//! reply. Found by review.

use core::fmt;
use std::borrow::Cow;

use crate::{Name, RecordType};

/// The DNSSEC algorithm number (RFC 4034 appendix A.1). A newtype, not an enum: an unassigned
/// number round-trips, and a validator treats it as unsupported rather than refusing the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Algorithm(u8);

impl Algorithm {
    pub const RSAMD5: Self = Self(1);
    pub const DSA: Self = Self(3);
    pub const RSASHA1: Self = Self(5);
    pub const DSA_NSEC3_SHA1: Self = Self(6);
    pub const RSASHA1_NSEC3_SHA1: Self = Self(7);
    pub const RSASHA256: Self = Self(8);
    pub const RSASHA512: Self = Self(10);
    pub const ECC_GOST: Self = Self(12);
    pub const ECDSAP256SHA256: Self = Self(13);
    pub const ECDSAP384SHA384: Self = Self(14);
    pub const ED25519: Self = Self(15);
    pub const ED448: Self = Self(16);
    pub const SM2SM3: Self = Self(17);
    pub const ECC_GOST12: Self = Self(23);
    pub const INDIRECT: Self = Self(252);
    pub const PRIVATEDNS: Self = Self(253);
    pub const PRIVATEOID: Self = Self(254);

    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u8 {
        self.0
    }
}

impl Algorithm {
    /// The mnemonic of the IANA registry, or `None` for a number it does not name here. A label of
    /// a metric reads this, so a known algorithm costs no allocation.
    pub const fn mnemonic(self) -> Option<&'static str> {
        Some(match self {
            Self::RSAMD5 => "RSAMD5",
            Self::DSA => "DSA",
            Self::RSASHA1 => "RSASHA1",
            Self::DSA_NSEC3_SHA1 => "DSA-NSEC3-SHA1",
            Self::RSASHA1_NSEC3_SHA1 => "RSASHA1-NSEC3-SHA1",
            Self::RSASHA256 => "RSASHA256",
            Self::RSASHA512 => "RSASHA512",
            Self::ECC_GOST => "ECC-GOST",
            Self::ECDSAP256SHA256 => "ECDSAP256SHA256",
            Self::ECDSAP384SHA384 => "ECDSAP384SHA384",
            Self::ED25519 => "ED25519",
            Self::ED448 => "ED448",
            Self::SM2SM3 => "SM2SM3",
            Self::ECC_GOST12 => "ECC-GOST12",
            Self::INDIRECT => "INDIRECT",
            Self::PRIVATEDNS => "PRIVATEDNS",
            Self::PRIVATEOID => "PRIVATEOID",
            _ => return None,
        })
    }
}

/// The mnemonic of the IANA registry, or the number for one it does not name here.
impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.mnemonic() {
            Some(name) => f.write_str(name),
            None => write!(f, "{}", self.0),
        }
    }
}

/// The DS digest type (RFC 4034 appendix A.2). A newtype for the reason [`Algorithm`] is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DigestType(u8);

impl DigestType {
    pub const SHA1: Self = Self(1);
    pub const SHA256: Self = Self(2);
    pub const GOST: Self = Self(3);
    pub const SHA384: Self = Self(4);
    pub const GOST12: Self = Self(5);
    pub const SM3: Self = Self(6);

    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u8 {
        self.0
    }

    /// The length in bytes of a digest of this type, where the type fixes one. A zone refuses a DS
    /// whose digest has another length, and the wire form and the text form carry it all the same. SHA-1 is RFC 3658,
    /// SHA-256 is RFC 4509, SHA-384 is RFC 6605, GOST is RFC 5933 and RFC 9558, and SM3 is RFC 9563.
    pub const fn digest_len(self) -> Option<usize> {
        match self {
            Self::SHA1 => Some(20),
            Self::SHA256 | Self::GOST | Self::GOST12 | Self::SM3 => Some(32),
            Self::SHA384 => Some(48),
            Self(_) => None,
        }
    }
}

/// The name of the IANA registry, or the number for one it does not name here.
impl fmt::Display for DigestType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match *self {
            Self::SHA1 => "SHA-1",
            Self::SHA256 => "SHA-256",
            Self::GOST => "GOST R 34.11-94",
            Self::SHA384 => "SHA-384",
            Self::GOST12 => "GOST R 34.11-2012",
            Self::SM3 => "SM3",
            Self(other) => return write!(f, "{other}"),
        };
        f.write_str(name)
    }
}

/// Where the DNSKEY flags sit in their sixteen bits. The RFCs number the bits from the most
/// significant, so bit 7 is `0x0100` and bit 15 is `0x0001`.
mod wire {
    /// Bit 7 (RFC 4034 section 2.1.1).
    pub(super) const ZONE_KEY: u16 = 0x0100;
    /// Bit 8 (RFC 5011 section 7).
    pub(super) const REVOKE: u16 = 0x0080;
    /// Bit 15 (RFC 4034 section 2.1.1).
    pub(super) const SECURE_ENTRY_POINT: u16 = 0x0001;
}

/// The sixteen DNSKEY flag bits (RFC 4034 section 2.1.1, RFC 5011 section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DnskeyFlags(u16);

impl DnskeyFlags {
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u16 {
        self.0
    }

    /// Bit 7: the key signs the zone's data. A key without it signs nothing a validator reads.
    pub const fn zone_key(self) -> bool {
        self.0 & wire::ZONE_KEY != 0
    }

    /// Bit 8: the key is revoked and signs nothing but its own revocation (RFC 5011 section 7).
    pub const fn revoke(self) -> bool {
        self.0 & wire::REVOKE != 0
    }

    /// Bit 15: the key is meant as an entry point, a key signing key. A hint to an operator, and
    /// nothing a validator relies on (RFC 4034 section 2.1.1).
    pub const fn secure_entry_point(self) -> bool {
        self.0 & wire::SECURE_ENTRY_POINT != 0
    }
}

/// A zone's public key (RFC 4034 section 2).
///
/// A Protocol other than 3 still parses and writes back. RFC 4034 section 2.1.2 makes such a key
/// one a validator does not use, rather than the record malformed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Dnskey<'a> {
    flags: DnskeyFlags,
    protocol: u8,
    algorithm: Algorithm,
    public_key: Cow<'a, [u8]>,
}

impl<'a> Dnskey<'a> {
    /// The protocol every DNSKEY carries (RFC 4034 section 2.1.2).
    pub const PROTOCOL: u8 = 3;

    pub fn new(
        flags: DnskeyFlags,
        protocol: u8,
        algorithm: Algorithm,
        public_key: impl Into<Cow<'a, [u8]>>,
    ) -> Self {
        Self {
            flags,
            protocol,
            algorithm,
            public_key: public_key.into(),
        }
    }

    pub fn flags(&self) -> DnskeyFlags {
        self.flags
    }

    pub fn protocol(&self) -> u8 {
        self.protocol
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The key tag of RFC 4034 appendix B: the number an RRSIG and a DS name the key by.
    ///
    /// A checksum of the whole payload, the flags, protocol and algorithm fields included. So the
    /// same key with the Revoke flag set has another tag, which is what RFC 5011 section 2.1 needs.
    /// The tag is a hint rather than a name. Two keys can share one, and a hostile zone can publish
    /// many keys with one tag on purpose, so a caller tries every key with the tag it wants.
    ///
    /// Not correct for algorithm 1, RSA/MD5, which has a rule of its own in appendix B.1. This
    /// server does not support that algorithm, so no check reads its tag.
    pub fn key_tag(&self) -> u16 {
        let mut sum: u32 = 0;
        let fixed = [
            self.flags.0.to_be_bytes()[0],
            self.flags.0.to_be_bytes()[1],
            self.protocol,
            self.algorithm.0,
        ];
        for (at, byte) in fixed.iter().chain(self.public_key.iter()).enumerate() {
            sum += match at % 2 {
                0 => u32::from(*byte) << 8,
                _ => u32::from(*byte),
            };
        }
        sum += (sum >> 16) & 0xFFFF;
        (sum & 0xFFFF) as u16
    }

    /// Take ownership, so the record can outlive the packet it was read from.
    pub fn into_owned(self) -> Dnskey<'static> {
        Dnskey {
            public_key: Cow::Owned(self.public_key.into_owned()),
            ..self
        }
    }

    /// The record data from its text form, as [`Display`](fmt::Display) writes it and `dig`
    /// prints it (RFC 4034 section 2.2): flags, protocol, algorithm, then the key in base64.
    ///
    /// Whitespace can split the base64, as it does in a zone file. The parentheses of a zone file
    /// are not read, because no reader of this form needs them. `None` where a number does not
    /// fit its field, where the key is missing, or where the base64 is not strict: whole groups of
    /// four, padding at the end alone, and the bits it pads zero.
    pub fn from_text(text: &str) -> Option<Dnskey<'static>> {
        let mut fields = text.split_ascii_whitespace();
        let flags = fields.next()?.parse().ok()?;
        let protocol = fields.next()?.parse().ok()?;
        let algorithm = fields.next()?.parse().ok()?;
        let key: String = fields.collect();
        if key.is_empty() {
            return None;
        }
        Some(Dnskey::new(
            DnskeyFlags::new(flags),
            protocol,
            Algorithm::new(algorithm),
            read_base64(&key)?,
        ))
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.flags.0.to_be_bytes());
        out.push(self.protocol);
        out.push(self.algorithm.0);
        out.extend_from_slice(&self.public_key);
    }
}

/// A signature over one record set (RFC 4034 section 3).
///
/// The case of the Signer's Name is kept as it arrived. A name that arrived compressed is written
/// in full, so the payload's bytes change and its meaning does not. The canonical form, which
/// lowercases the name, belongs to the check.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Rrsig<'a> {
    type_covered: RecordType,
    algorithm: Algorithm,
    labels: u8,
    original_ttl: u32,
    signature_expiration: u32,
    signature_inception: u32,
    key_tag: u16,
    signer_name: Name<'a>,
    signature: Cow<'a, [u8]>,
}

impl<'a> Rrsig<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        type_covered: RecordType,
        algorithm: Algorithm,
        labels: u8,
        original_ttl: u32,
        signature_expiration: u32,
        signature_inception: u32,
        key_tag: u16,
        signer_name: Name<'a>,
        signature: impl Into<Cow<'a, [u8]>>,
    ) -> Self {
        Self {
            type_covered,
            algorithm,
            labels,
            original_ttl,
            signature_expiration,
            signature_inception,
            key_tag,
            signer_name,
            signature: signature.into(),
        }
    }

    /// The same signature with another Signer's Name, for a reader that puts a name back in the
    /// case it asked with (`05-recursive-resolver/04-case-randomization.md`).
    #[must_use]
    pub fn with_signer_name(self, signer_name: Name<'a>) -> Self {
        Self {
            signer_name,
            ..self
        }
    }

    pub fn type_covered(&self) -> RecordType {
        self.type_covered
    }

    /// The bytes this signature owns beyond its own size: the Signer's Name and the signature.
    pub fn heap_size(&self) -> usize {
        self.signer_name.wire_len() + self.signature.len()
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    pub fn labels(&self) -> u8 {
        self.labels
    }

    pub fn original_ttl(&self) -> u32 {
        self.original_ttl
    }

    /// Seconds since 1970, compared in serial arithmetic (RFC 4034 section 3.1.5).
    pub fn signature_expiration(&self) -> u32 {
        self.signature_expiration
    }

    /// Seconds since 1970, compared in serial arithmetic (RFC 4034 section 3.1.5).
    pub fn signature_inception(&self) -> u32 {
        self.signature_inception
    }

    pub fn key_tag(&self) -> u16 {
        self.key_tag
    }

    pub fn signer_name(&self) -> &Name<'a> {
        &self.signer_name
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// Take ownership, so the record can outlive the packet it was read from.
    pub fn into_owned(self) -> Rrsig<'static> {
        Rrsig {
            type_covered: self.type_covered,
            algorithm: self.algorithm,
            labels: self.labels,
            original_ttl: self.original_ttl,
            signature_expiration: self.signature_expiration,
            signature_inception: self.signature_inception,
            key_tag: self.key_tag,
            signer_name: self.signer_name.into_owned(),
            signature: Cow::Owned(self.signature.into_owned()),
        }
    }

    /// The payload, with the Signer's Name written in full and no offset recorded for it. RFC 4034
    /// section 3.1.7 forbids a sender to compress it, and RFC 3597 section 4 forbids a pointer into
    /// a type a receiver can hold opaque.
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        self.write_fixed(out);
        self.signer_name.write(out);
        out.extend_from_slice(&self.signature);
    }

    /// The payload in canonical form: the Signer's Name in lowercase (RFC 4034 section 6.2, and RFC
    /// 6840 section 5.1, which keeps RRSIG on the list).
    pub(crate) fn write_canonical(&self, out: &mut Vec<u8>) {
        self.write_signed_fields(out);
        out.extend_from_slice(&self.signature);
    }

    /// The fields the signature covers: the payload without the Signature field, with the Signer's
    /// Name in canonical form. That is the first part of the signed data (RFC 4034 section
    /// 3.1.8.1).
    pub fn write_signed_fields(&self, out: &mut Vec<u8>) {
        self.write_fixed(out);
        self.signer_name.write_canonical(out);
    }

    /// The fields before the Signer's Name, which have one form only.
    fn write_fixed(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.type_covered.value().to_be_bytes());
        out.push(self.algorithm.0);
        out.push(self.labels);
        out.extend_from_slice(&self.original_ttl.to_be_bytes());
        out.extend_from_slice(&self.signature_expiration.to_be_bytes());
        out.extend_from_slice(&self.signature_inception.to_be_bytes());
        out.extend_from_slice(&self.key_tag.to_be_bytes());
    }
}

/// A digest of a child zone's key, which the parent holds (RFC 4034 section 5).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ds<'a> {
    key_tag: u16,
    algorithm: Algorithm,
    digest_type: DigestType,
    digest: Cow<'a, [u8]>,
}

impl<'a> Ds<'a> {
    pub fn new(
        key_tag: u16,
        algorithm: Algorithm,
        digest_type: DigestType,
        digest: impl Into<Cow<'a, [u8]>>,
    ) -> Self {
        Self {
            key_tag,
            algorithm,
            digest_type,
            digest: digest.into(),
        }
    }

    pub fn key_tag(&self) -> u16 {
        self.key_tag
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    pub fn digest_type(&self) -> DigestType {
        self.digest_type
    }

    pub fn digest(&self) -> &[u8] {
        &self.digest
    }

    /// Take ownership, so the record can outlive the packet it was read from.
    pub fn into_owned(self) -> Ds<'static> {
        Ds {
            digest: Cow::Owned(self.digest.into_owned()),
            ..self
        }
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.key_tag.to_be_bytes());
        out.push(self.algorithm.0);
        out.push(self.digest_type.0);
        out.extend_from_slice(&self.digest);
    }
}

/// The master file form of RFC 4034 section 2.2: the flags, the protocol and the algorithm as
/// numbers, then the key in base64.
impl fmt::Display for Dnskey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} ",
            self.flags.0, self.protocol, self.algorithm.0
        )?;
        write_base64(f, &self.public_key)
    }
}

/// The master file form of RFC 4034 section 3.2, with the two times as `YYYYMMDDHHmmSS`.
impl fmt::Display for Rrsig<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {} ",
            self.type_covered, self.algorithm.0, self.labels, self.original_ttl
        )?;
        write_time(f, self.signature_expiration)?;
        f.write_str(" ")?;
        write_time(f, self.signature_inception)?;
        write!(f, " {} {} ", self.key_tag, self.signer_name)?;
        write_base64(f, &self.signature)
    }
}

/// The master file form of RFC 4034 section 5.3: the numbers, then the digest in hexadecimal. A
/// record with no digest ends at its three numbers.
impl fmt::Display for Ds<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {}",
            self.key_tag, self.algorithm.0, self.digest_type.0
        )?;
        if !self.digest.is_empty() {
            f.write_str(" ")?;
        }
        for byte in self.digest.iter() {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

/// Base64 with the standard alphabet and padding ([RFC 4648](https://datatracker.ietf.org/doc/html/rfc4648)
/// section 4), which the master file form of a key and a signature uses.
fn write_base64(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for chunk in bytes.chunks(3) {
        let word = chunk.iter().enumerate().fold(0u32, |word, (at, byte)| {
            word | u32::from(*byte) << (16 - 8 * at)
        });
        for at in 0..4 {
            match at <= chunk.len() {
                true => {
                    let index = (word >> (18 - 6 * at)) & 0x3f;
                    fmt::Write::write_char(f, char::from(ALPHABET[index as usize]))?;
                }
                false => f.write_str("=")?,
            }
        }
    }
    Ok(())
}

/// Base64 back to bytes, strict: whole groups of four, padding at the end alone, and the bits it
/// pads zero. `None` otherwise, so each text has one reading and [`write_base64`] gives it back.
fn read_base64(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let padding = bytes.iter().rev().take_while(|byte| **byte == b'=').count();
    let body = &bytes[..bytes.len() - padding];
    if padding > 2 || body.contains(&b'=') {
        return None;
    }
    let value = |byte: u8| -> Option<u32> {
        let found = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        Some(u32::from(found))
    };
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    for chunk in body.chunks(4) {
        let digits: Vec<u32> = chunk
            .iter()
            .map(|byte| value(*byte))
            .collect::<Option<_>>()?;
        let word = digits
            .iter()
            .enumerate()
            .fold(0u32, |word, (at, digit)| word | digit << (18 - 6 * at));
        // A chunk holds two to four digits: groups of four, less at most two padding characters.
        // So `whole` is 1 to 3.
        let whole = digits.len() - 1;
        // The bits below the last whole byte are padding, and they must be zero.
        let unused = 24 - 8 * whole as u32;
        if word & ((1 << unused) - 1) != 0 {
            return None;
        }
        for at in 0..whole {
            out.push((word >> (16 - 8 * at)) as u8);
        }
    }
    Some(out)
}

/// A time of an RRSIG as `YYYYMMDDHHmmSS` in UTC (RFC 4034 section 3.2), read as seconds since
/// 1970. The field wraps in 2106, and the text form reads it as the first cycle.
fn write_time(f: &mut fmt::Formatter<'_>, seconds: u32) -> fmt::Result {
    let days = i64::from(seconds / 86_400);
    let left = seconds % 86_400;
    // The days since 1970 as a civil date, by the method of Howard Hinnant's `civil_from_days`.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let of_era = shifted.rem_euclid(146_097);
    let year_of_era = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_shifted = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month_shifted + 2) / 5 + 1;
    let month = if month_shifted < 10 {
        month_shifted + 3
    } else {
        month_shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    write!(
        f,
        "{year:04}{month:02}{day:02}{:02}{:02}{:02}",
        left / 3_600,
        left / 60 % 60,
        left % 60
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{ProtoError, RData};

    /// Base64 back to bytes, for the examples of RFC 4034, which print their keys and signatures
    /// that way.
    fn base64(text: &str) -> Vec<u8> {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let digits: Vec<u32> = text
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace() && *byte != b'=')
            .map(|byte| ALPHABET.iter().position(|a| *a == byte).unwrap() as u32)
            .collect();
        let mut out = Vec::new();
        for chunk in digits.chunks(4) {
            let word = chunk
                .iter()
                .enumerate()
                .fold(0u32, |word, (at, digit)| word | digit << (18 - 6 * at));
            for at in 0..chunk.len() - 1 {
                out.push((word >> (16 - 8 * at)) as u8);
            }
        }
        out
    }

    fn key(flags: u16, algorithm: u8, base64_key: &str) -> Dnskey<'static> {
        Dnskey::new(
            DnskeyFlags::new(flags),
            Dnskey::PROTOCOL,
            Algorithm::new(algorithm),
            base64(base64_key),
        )
    }

    /// The root keys, as a root server answered on 2026-09-27, with the tags `dig` printed for
    /// them. KSK-2017 is 20326 and KSK-2024 is 38696.
    #[test]
    fn the_root_keys_have_their_published_tags() {
        let keys = [
            (
                257,
                "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3 +/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kv ArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF 0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+e oZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfd RUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwN R1AkUTV74bU=",
                20326,
            ),
            (
                257,
                "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/c idltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHb GiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+s iFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqp dVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ 1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUe ayffKC73PYc=",
                38696,
            ),
            (
                256,
                "AwEAAcorNxNc9t0ue1ZenPjVMRujlQ2YLBJ0pR/4XMjHby9vr03cRxFS KnWpxeg5PL384D9VeqdS1bjrGyTsHtoagzI3NiXFd8sjHMOnZxu5pp/+ UBIg7tasYgVMMdUiM1Yu/c+t30d1Qw/v6NYLNnOnywTu6HuUh7Y1sZRq /GZcrxLENXHQoyKpOrOr8R3+qd6wK69IKB80ZBZtkX9rdEqKJk+yYXjE ZzZ0zkAFthmNgCreAoU9PVlU66dyOsaLjf3wKUlUm9SNOKs+tK6LuSmR bK6+1T/tPaRaMBSEuv2G6vXfnJ1uyMbGvtpRn/YDcvTjrp6DzE6XyF44 QdwJ3oKx4ek=",
                8763,
            ),
        ];
        for (flags, text, tag) in keys {
            assert_eq!(key(flags, 8, text).key_tag(), tag);
        }
    }

    /// The text form reads what `Display` writes, and the base64 can be split as `dig` splits it.
    #[test]
    fn a_key_reads_back_from_its_text() {
        let ksk_2010 = "AwEAAagAIKlVZrpC6Ia7gEzahOR+9W29euxhJhVVLOyQbSEW0O8gcCjFFVQUTf6v58fLjwBd0YI0EzrAcQqBGCzh/RStIoO8g0NfnfL2MTJRkxoXbfDaUeVPQuYEhg37NZWAJQ9VnMVDxP/VHL496M/QZxkjf5/Efucp2gaDX6RS6CXpoY68LsvPVjR0ZSwzz1apAzvN9dlzEheX7ICJBBtuA6G3LQpzW5hOA2hzCTMjJPJ8LbqF6dsV6DoBQzgul0sGIcGOYl7OyQdXfZ57relSQageu+ipAdTTJ25AsRTAoub8ONGcLmqrAmRLKBP1dfwhYB4N7knNnulqQxA+Uk1ihz0=";
        let written = key(257, 8, ksk_2010);
        let text = written.to_string();
        assert_eq!(Dnskey::from_text(&text), Some(written.clone()));
        let (head, tail) = ksk_2010.split_at(56);
        let split = format!(" 257  3 8 {head}\n\t{tail} ");
        assert_eq!(Dnskey::from_text(&split), Some(written));
        assert_eq!(
            Dnskey::from_text("385 3 8 AwEAAQ==").unwrap().public_key(),
            [3, 1, 0, 1]
        );
        assert_eq!(
            Dnskey::from_text("257 3 8 AwEA").unwrap().public_key(),
            [3, 1, 0]
        );
    }

    /// Each text that is not the form reads as nothing: a field out of range or missing, and base64
    /// that is not strict.
    #[test]
    fn a_broken_text_reads_as_no_key() {
        let broken = [
            "",
            "257 3",
            "257 3 8",
            "65536 3 8 AwEA",
            "257 256 8 AwEA",
            "257 3 -1 AwEA",
            "x 3 8 AwEA",
            "257 3 8 A-B=",
            "257 3 8 A",
            "257 3 8 AAAAA",
            "257 3 8 A=AA",
            "257 3 8 AB==",
            "257 3 8 A===",
            "257 3 8 AwEAAQ=",
            "257 3 8 =AAA",
            "257 3 8 ====",
            "257 3 8 AwEAAQ== AwEA",
        ];
        for text in broken {
            assert_eq!(Dnskey::from_text(text), None, "{text:?}");
        }
    }

    /// KSK-2010, the root key that KSK-2017 replaced.
    #[test]
    fn the_retired_root_key_has_its_tag() {
        let ksk_2010 = "AwEAAagAIKlVZrpC6Ia7gEzahOR+9W29euxhJhVVLOyQbSEW0O8gcCjFFVQUTf6v58fLjwBd0YI0EzrAcQqBGCzh/RStIoO8g0NfnfL2MTJRkxoXbfDaUeVPQuYEhg37NZWAJQ9VnMVDxP/VHL496M/QZxkjf5/Efucp2gaDX6RS6CXpoY68LsvPVjR0ZSwzz1apAzvN9dlzEheX7ICJBBtuA6G3LQpzW5hOA2hzCTMjJPJ8LbqF6dsV6DoBQzgul0sGIcGOYl7OyQdXfZ57relSQageu+ipAdTTJ25AsRTAoub8ONGcLmqrAmRLKBP1dfwhYB4N7knNnulqQxA+Uk1ihz0=";
        assert_eq!(key(257, 8, ksk_2010).key_tag(), 19036);
    }

    /// The examples of RFC 5702 section 6 and RFC 6605 section 6, with the tags they print.
    #[test]
    fn the_rfc_example_keys_have_their_tags() {
        let rsa_sha256 = "AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=";
        assert_eq!(
            key(256, 8, rsa_sha256).key_tag(),
            9033,
            "RFC 5702 section 6.1"
        );
        let rsa_sha512 = "AwEAAdHoNTOW+et86KuJOWRDp1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQujX/AyhqFDxj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8gpMpztNFLpPBz1bWXjDtaR7ZQBlZ3PFY12ZTSncorffcGmhOL";
        assert_eq!(
            key(256, 10, rsa_sha512).key_tag(),
            3740,
            "RFC 5702 section 6.2"
        );
        let p256 = "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==";
        assert_eq!(key(257, 13, p256).key_tag(), 55648, "RFC 6605 section 6.1");
        let p384 = "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40";
        assert_eq!(key(257, 14, p384).key_tag(), 10771, "RFC 6605 section 6.2");
    }

    /// The Revoke flag is part of the payload, so a revoked key has another tag (RFC 5011 section
    /// 2.1). The tag of KSK-2017 revoked is 20326 plus the flag bit, 128.
    #[test]
    fn a_revoked_key_has_another_tag() {
        let ksk = key(
            257,
            8,
            "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=",
        );
        let revoked = Dnskey::new(
            DnskeyFlags::new(257 | wire::REVOKE),
            3,
            Algorithm::RSASHA256,
            ksk.public_key().to_vec(),
        );
        assert_eq!(revoked.key_tag(), 20326 + 128);
    }

    /// The carry is added back once, and a sum that the carry takes past 16 bits keeps its low 16.
    /// Here the words add to 0x1FFFF, the carry makes 0x20000, and the tag is 0.
    #[test]
    fn the_carry_folds_once() {
        let edge = Dnskey::new(
            DnskeyFlags::new(0xFFFF),
            3,
            Algorithm::RSASHA256,
            vec![0xFC, 0xF8],
        );
        assert_eq!(edge.key_tag(), 0);
    }

    fn parse(rtype: RecordType, payload: &[u8]) -> Result<RData<'_>, ProtoError> {
        RData::parse(payload, rtype, 0..payload.len())
    }

    fn written(rdata: &RData<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        rdata.write(&mut out);
        out
    }

    const KEY_2_3: &str = "AQPSKmynfzW4kyBv015MUG2DeIQ3 Cbl+BBZH4b/0PY1kxkmvHjcZc8no \
                           kfzj31GajIQKY+5CptLr3buXA10h WqTkF7H6RfoRqXQeogmMHfpftf6z \
                           Mv1LyBUgia7za6ZEzOJBOztyvhjL 742iU/TpPSEDhm2SNKLijfUppn1U \
                           aNvv4w==";

    /// The DNSKEY of RFC 4034 section 2.3 parses to its fields, writes back byte for byte, and
    /// prints the text the RFC prints.
    #[test]
    fn the_dnskey_of_section_2_3_reads_writes_and_prints() {
        let key = base64(KEY_2_3);
        let mut payload = vec![0x01, 0x00, 3, 5];
        payload.extend_from_slice(&key);
        let rdata = parse(RecordType::DNSKEY, &payload).unwrap();
        let RData::Dnskey(dnskey) = &rdata else {
            panic!("{rdata:?}");
        };
        assert_eq!(dnskey.flags().value(), 256);
        assert!(dnskey.flags().zone_key());
        assert!(!dnskey.flags().secure_entry_point() && !dnskey.flags().revoke());
        assert_eq!(dnskey.protocol(), Dnskey::PROTOCOL);
        assert_eq!(dnskey.algorithm(), Algorithm::RSASHA1);
        assert_eq!(dnskey.public_key(), key.as_slice());
        assert_eq!(written(&rdata), payload);
        let text: String = KEY_2_3.split_whitespace().collect();
        assert_eq!(rdata.to_string(), format!("256 3 5 {text}"));
    }

    const SIGNATURE_3_3: &str = "oJB1W6WNGv+ldvQ3WDG0MQkg5IEhjRip8WTr PYGv07h108dUKGMeDPKijVCHX3DDKdfb+v6o \
                                 B9wfuh3DTJXUAfI/M0zmO/zz8bW0Rznl8O3t GNazPwQKkRN20XPXV6nwwfoXmJQbsLNrLfkG \
                                 J5D6fwFm8nN+6pBzeDQfsS3Ap3o=";

    /// The RRSIG of RFC 4034 section 3.3 parses to its fields, writes back byte for byte, and
    /// prints its two times as the RFC does.
    #[test]
    fn the_rrsig_of_section_3_3_reads_writes_and_prints() {
        let signature = base64(SIGNATURE_3_3);
        let mut payload = vec![0, 1, 5, 3];
        payload.extend_from_slice(&86_400u32.to_be_bytes());
        payload.extend_from_slice(&1_048_354_263u32.to_be_bytes());
        payload.extend_from_slice(&1_045_762_263u32.to_be_bytes());
        payload.extend_from_slice(&2642u16.to_be_bytes());
        payload.extend_from_slice(b"\x07example\x03com\x00");
        payload.extend_from_slice(&signature);
        let rdata = parse(RecordType::RRSIG, &payload).unwrap();
        let RData::Rrsig(rrsig) = &rdata else {
            panic!("{rdata:?}");
        };
        assert_eq!(rrsig.type_covered(), RecordType::A);
        assert_eq!(rrsig.algorithm(), Algorithm::RSASHA1);
        assert_eq!((rrsig.labels(), rrsig.original_ttl()), (3, 86_400));
        assert_eq!(
            (rrsig.signature_expiration(), rrsig.signature_inception()),
            (1_048_354_263, 1_045_762_263)
        );
        assert_eq!(rrsig.key_tag(), 2642);
        assert_eq!(rrsig.signer_name().to_string(), "example.com.");
        assert_eq!(rrsig.signature(), signature.as_slice());
        assert_eq!(written(&rdata), payload);
        let text: String = SIGNATURE_3_3.split_whitespace().collect();
        assert_eq!(
            rdata.to_string(),
            format!("A 5 3 86400 20030322173103 20030220173103 2642 example.com. {text}")
        );
    }

    /// The DS of RFC 4034 section 5.4 parses to its fields, writes back, and prints its digest in
    /// hexadecimal.
    #[test]
    fn the_ds_of_section_5_4_reads_writes_and_prints() {
        let digest = [
            0x2B, 0xB1, 0x83, 0xAF, 0x5F, 0x22, 0x58, 0x81, 0x79, 0xA5, 0x3B, 0x0A, 0x98, 0x63,
            0x1F, 0xAD, 0x1A, 0x29, 0x21, 0x18,
        ];
        let mut payload = vec![0xEC, 0x45, 5, 1];
        payload.extend_from_slice(&digest);
        let rdata = parse(RecordType::DS, &payload).unwrap();
        let RData::Ds(ds) = &rdata else {
            panic!("{rdata:?}");
        };
        assert_eq!(ds.key_tag(), 60485);
        assert_eq!(
            (ds.algorithm(), ds.digest_type()),
            (Algorithm::RSASHA1, DigestType::SHA1)
        );
        assert_eq!(ds.digest(), digest.as_slice());
        assert_eq!(written(&rdata), payload);
        assert_eq!(
            rdata.to_string(),
            "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118"
        );
    }

    /// An algorithm and a digest type nobody assigned still read and write back byte for byte, so
    /// the round trip of RFC 3597 holds for them.
    #[test]
    fn an_unknown_algorithm_and_digest_round_trip() {
        let key = [0x01, 0x01, 3, 200, 0xAA, 0xBB];
        let rdata = parse(RecordType::DNSKEY, &key).unwrap();
        assert_eq!(written(&rdata), key);
        let RData::Dnskey(dnskey) = &rdata else {
            panic!("{rdata:?}");
        };
        assert_eq!(dnskey.algorithm().to_string(), "200");
        let ds = [0x00, 0x01, 200, 99, 0x01];
        let rdata = parse(RecordType::DS, &ds).unwrap();
        assert_eq!(written(&rdata), ds);
        let RData::Ds(parsed) = &rdata else {
            panic!("{rdata:?}");
        };
        assert_eq!(parsed.digest_type().to_string(), "99");
    }

    /// A key or a digest of no bytes, and a signature over a question-only type or OPT, read and
    /// write back: each is a record a validator cannot use, not a message nobody can read. A
    /// payload shorter than the fixed fields is refused.
    #[test]
    fn a_record_a_validator_cannot_use_still_reads() {
        for (rtype, payload) in [
            (RecordType::DNSKEY, vec![0x01, 0x00, 3, 8]),
            (RecordType::DS, vec![0x00, 0x01, 8, 2]),
            (
                RecordType::RRSIG,
                vec![0, 255, 8, 1, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 1, 0],
            ),
            (
                RecordType::RRSIG,
                vec![
                    0, 41, 8, 1, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 1, 0, 0xAA,
                ],
            ),
        ] {
            let rdata = parse(rtype, &payload).unwrap_or_else(|error| panic!("{rtype}: {error}"));
            assert_eq!(written(&rdata), payload, "{rtype}");
        }
        assert!(parse(RecordType::DNSKEY, &[0x01]).is_err());
        assert!(parse(RecordType::DS, &[0x00, 0x01, 8]).is_err());
        assert!(parse(RecordType::RRSIG, &[0, 1, 8, 1, 0, 0]).is_err());
    }

    /// An RRSIG of an algorithm nobody assigned reads and writes back byte for byte.
    #[test]
    fn an_rrsig_of_an_unknown_algorithm_round_trips() {
        let mut payload = vec![0, 1, 200, 2];
        payload.extend_from_slice(&[0, 0, 1, 44, 0, 0, 0, 9, 0, 0, 0, 1, 0, 7]);
        payload.extend_from_slice(b"\x07example\x00\x01\x02");
        let rdata = parse(RecordType::RRSIG, &payload).unwrap();
        assert_eq!(written(&rdata), payload);
        let RData::Rrsig(rrsig) = &rdata else {
            panic!("{rdata:?}");
        };
        assert_eq!(rrsig.algorithm(), Algorithm::new(200));
    }

    /// A Signer's Name that arrived compressed is read, and written in full, with its case kept.
    #[test]
    fn a_compressed_signer_name_is_read_and_written_in_full() {
        // The name `Example.COM.` at offset 0, then an RRSIG payload whose signer points at it.
        let mut message = b"\x07Example\x03COM\x00".to_vec();
        let start = message.len();
        message.extend_from_slice(&[0, 1, 13, 2, 0, 0, 1, 44, 0, 0, 0, 9, 0, 0, 0, 1, 0, 7]);
        message.extend_from_slice(&[0xC0, 0x00, 0xFE]);
        let rdata = RData::parse(&message, RecordType::RRSIG, start..message.len()).unwrap();
        let RData::Rrsig(rrsig) = &rdata else {
            panic!("{rdata:?}");
        };
        assert!(
            rrsig
                .signer_name()
                .eq_exact(&Name::from_text("Example.COM").unwrap())
        );
        let out = written(&rdata);
        assert!(
            out.windows(13)
                .any(|window| window == b"\x07Example\x03COM\x00")
        );
        assert_eq!(out.last(), Some(&0xFE));
    }

    /// `UnknownRdata::new` refuses the three types, which have typed variants now.
    #[test]
    fn unknown_refuses_the_three_types() {
        for rtype in [RecordType::DNSKEY, RecordType::RRSIG, RecordType::DS] {
            assert!(
                crate::UnknownRdata::new(rtype, &[1, 2, 3, 4, 5]).is_none(),
                "{rtype}"
            );
        }
    }

    /// The flag bits sit where the RFCs number them from the most significant bit, held against
    /// literals over every value of the sixteen bits, so a mask that reaches a second bit fails.
    #[test]
    fn the_flag_bits_are_where_the_rfcs_number_them() {
        for value in 0..=u16::MAX {
            let flags = DnskeyFlags::new(value);
            assert_eq!(flags.zone_key(), value & 0x0100 != 0, "{value:#06x}");
            assert_eq!(flags.revoke(), value & 0x0080 != 0, "{value:#06x}");
            assert_eq!(
                flags.secure_entry_point(),
                value & 0x0001 != 0,
                "{value:#06x}"
            );
            assert_eq!(flags.value(), value);
        }
        let ksk = DnskeyFlags::new(257);
        assert!(ksk.zone_key() && ksk.secure_entry_point() && !ksk.revoke());
    }

    /// `with_signer_name` changes the Signer's Name and nothing else.
    #[test]
    fn with_signer_name_changes_the_name_alone() {
        let signature = Rrsig::new(
            RecordType::A,
            Algorithm::ED25519,
            2,
            300,
            9,
            1,
            7,
            Name::from_text("eXample.com").unwrap(),
            vec![1, 2, 3],
        );
        let renamed = signature
            .clone()
            .with_signer_name(Name::from_text("example.com").unwrap());
        assert!(
            renamed
                .signer_name()
                .eq_exact(&Name::from_text("example.com").unwrap())
        );
        assert_eq!(
            (renamed.key_tag(), renamed.signature()),
            (signature.key_tag(), signature.signature())
        );
    }

    /// The times print as UTC dates at the two ends of the field.
    #[test]
    fn a_time_prints_as_a_date() {
        struct At(u32);
        impl fmt::Display for At {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write_time(f, self.0)
            }
        }
        assert_eq!(At(0).to_string(), "19700101000000");
        assert_eq!(At(951_782_400).to_string(), "20000229000000");
        assert_eq!(At(u32::MAX).to_string(), "21060207062815");
    }

    /// Base64 pads a last group of one or two bytes, and leaves a group of three alone.
    #[test]
    fn base64_pads_the_last_group() {
        struct B<'a>(&'a [u8]);
        impl fmt::Display for B<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write_base64(f, self.0)
            }
        }
        assert_eq!(B(b"f").to_string(), "Zg==");
        assert_eq!(B(b"fo").to_string(), "Zm8=");
        assert_eq!(B(b"foo").to_string(), "Zm9v");
        assert_eq!(B(b"foobar").to_string(), "Zm9vYmFy");
    }

    /// The algorithms and digest types print their registry names.
    #[test]
    fn the_numbers_print_their_names() {
        assert_eq!(Algorithm::RSASHA256.to_string(), "RSASHA256");
        assert_eq!(Algorithm::ECDSAP256SHA256.to_string(), "ECDSAP256SHA256");
        assert_eq!(Algorithm::ED448.to_string(), "ED448");
        assert_eq!(Algorithm::ECC_GOST12.to_string(), "ECC-GOST12");
        assert_eq!(DigestType::SM3.to_string(), "SM3");
        assert_eq!(DigestType::SHA384.to_string(), "SHA-384");
        assert_eq!(RecordType::DNSKEY.to_string(), "DNSKEY");
        assert_eq!(RecordType::parse("rrsig"), Some(RecordType::RRSIG));
    }
}
