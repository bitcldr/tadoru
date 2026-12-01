//! The digest of a zone by RFC 8976 (ZONEMD), which a publisher puts at the apex of its zone.
//!
//! [`simple_digest`] computes the digest by the scheme SIMPLE (section 3.3): one hash over the
//! canonical form of each record of the zone, in canonical order. A verifier compares it with the
//! digest of an apex ZONEMD record. It is plain data in and octets out, with no `Zone`: a copy
//! that a secondary takes and the local copy of the root both hold their records as they came.
//!
//! The digest covers the lifetime of each record. So a caller passes each record at the lifetime
//! that its publisher sent, not the lifetime of a set that a zone serves.
//!
//! This digest is not the content digest of the serial witness ([`crate::ContentDigest`]). That
//! one proves that one serial names one content on this node, and this one that a copy is the zone
//! that its publisher made. The code never compares the two.

use std::cmp::Ordering;

use dns_proto::{Name, RData, Record, RecordType};
use sha2::{Digest, Sha384, Sha512};

/// A scheme of RFC 8976 section 5.2 that this build supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// SIMPLE (section 3.3): each record in canonical form and canonical order, in one hash.
    Simple,
}

impl Scheme {
    /// The number of the scheme in the registry of RFC 8976 section 5.2.
    pub const fn value(self) -> u8 {
        match self {
            Self::Simple => 1,
        }
    }

    /// The scheme of a number, or `None` for one that this build does not support: a reserved
    /// number, a private one or one that the registry has not assigned.
    pub const fn from_value(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Simple),
            _ => None,
        }
    }
}

/// A hash algorithm of RFC 8976 section 5.3 that this build supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    /// SHA-384, which every verifier must support (section 2.2.3).
    Sha384,
    /// SHA-512, which the RFC recommends.
    Sha512,
}

impl HashAlgorithm {
    /// The number of the algorithm in the registry of RFC 8976 section 5.3.
    pub const fn value(self) -> u8 {
        match self {
            Self::Sha384 => 1,
            Self::Sha512 => 2,
        }
    }

    /// The algorithm of a number, or `None` for one that this build does not support: a reserved
    /// number, a private one or one that the registry has not assigned.
    pub const fn from_value(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Sha384),
            2 => Some(Self::Sha512),
            _ => None,
        }
    }

    /// The octets of a digest by this algorithm, never truncated (section 2.2.3).
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// The digest of the zone at `apex` by the scheme SIMPLE (RFC 8976 section 3.3.1): the canonical
/// form of each record, in canonical order, once for each group of duplicates, less the apex
/// ZONEMD records and the apex RRSIG records that cover ZONEMD, and less each record outside the
/// zone.
///
/// - **The set.** A record at or below `apex` is in, the data that a cut hides and the glue too. A
///   record outside the zone is out. An apex record of type ZONEMD is out by its type, one whose
///   data does not read too. An apex RRSIG whose type covered is ZONEMD is out. A ZONEMD below the
///   apex, and its RRSIG, are ordinary records and stay in.
/// - **The form** of each record is that of RFC 4034 section 6.2, with the list of types whose
///   names fold as RFC 6840 section 5.1 corrects it: the owner in lowercase, the type, the class,
///   the lifetime and the length of the data, then the data with each name in full. So the next
///   name of an NSEC record keeps its case. Data that does not read by the layout of its type goes
///   in as its octets came.
/// - **The order** is that of RFC 4034 section 6.3: by owner in canonical order, then by type
///   number, then by the octets of the data, where a string that ends first comes first.
/// - **Duplicates.** Records with one owner in any case, one type, one class and the same data
///   are one record, whatever their lifetimes. The stream takes the one of the lowest lifetime,
///   which is the lifetime that a copy keeps for them, so the digest does not hang on the order of
///   the input.
pub fn simple_digest<'r>(
    apex: &Name<'_>,
    records: impl IntoIterator<Item = &'r Record<'static>>,
    algorithm: HashAlgorithm,
) -> Vec<u8> {
    let forms = Forms::of(apex, records);
    match algorithm {
        HashAlgorithm::Sha384 => forms.hash::<Sha384>(),
        HashAlgorithm::Sha512 => forms.hash::<Sha512>(),
    }
}

/// True for a record that the digest leaves out though it is in the zone: an apex ZONEMD, and an
/// apex RRSIG that covers ZONEMD (RFC 8976 section 3.3.1.1).
fn left_out(apex: &Name<'_>, record: &Record<'_>) -> bool {
    if record.name != *apex {
        return false;
    }
    match &record.rdata {
        RData::Rrsig(signature) => signature.type_covered() == RecordType::ZONEMD,
        rdata => rdata.record_type() == RecordType::ZONEMD,
    }
}

/// The canonical forms of the records of a digest, written once into one buffer and sorted once.
struct Forms<'r> {
    /// Every form, one after the other.
    octets: Vec<u8>,
    /// Where each form lies in `octets`, and its record, in the order of the stream once sorted.
    spans: Vec<Span<'r>>,
}

/// One form inside [`Forms::octets`]: `start..data` holds the owner and the fixed fields, and
/// `data..end` the data.
struct Span<'r> {
    record: &'r Record<'static>,
    start: usize,
    data: usize,
    end: usize,
}

impl<'r> Forms<'r> {
    /// The forms of the records of the zone at `apex` that the digest takes, in the order of the
    /// stream, each group of duplicates once.
    fn of(apex: &Name<'_>, records: impl IntoIterator<Item = &'r Record<'static>>) -> Self {
        let mut octets = Vec::new();
        let mut spans = Vec::new();
        for record in records {
            if !record.name.is_subdomain_of(apex) || left_out(apex, record) {
                continue;
            }
            let start = octets.len();
            record.name.write_canonical(&mut octets);
            octets.extend_from_slice(&record.record_type().value().to_be_bytes());
            octets.extend_from_slice(&record.class.value().to_be_bytes());
            octets.extend_from_slice(&record.ttl.seconds().to_be_bytes());
            let length = octets.len();
            octets.extend_from_slice(&[0, 0]);
            let data = octets.len();
            if record.rdata.write_canonical(&mut octets).is_err() {
                record.rdata.write(&mut octets);
            }
            let end = octets.len();
            // A payload read from a message is at most 65535 octets, but a name in it can come as
            // a pointer of two octets, and a name in full takes up to 255. So the canonical data
            // can pass the bound of the length field, as an RRSIG with a long signature and a
            // compressed Signer's Name does. Such a record has no canonical form that a publisher
            // could have hashed. The length saturates at 65535, so the digest matches no ZONEMD,
            // and the verification fails rather than panics.
            let written = u16::try_from(end - data).unwrap_or(u16::MAX);
            octets[length..data].copy_from_slice(&written.to_be_bytes());
            spans.push(Span {
                record,
                start,
                data,
                end,
            });
        }
        spans.sort_unstable_by(|one, other| {
            identity(&octets, one, other).then_with(|| one.record.ttl.cmp(&other.record.ttl))
        });
        spans.dedup_by(|later, kept| identity(&octets, later, kept) == Ordering::Equal);
        Self { octets, spans }
    }

    /// The hash of the forms, in order, with nothing between them.
    fn hash<D: Digest>(&self) -> Vec<u8> {
        let mut hasher = D::new();
        for span in &self.spans {
            hasher.update(&self.octets[span.start..span.end]);
        }
        hasher.finalize().to_vec()
    }
}

/// The order of two forms by what tells one record from another: the owner in canonical order,
/// the type number, the class, then the octets of the data. The lifetime takes no part.
fn identity(octets: &[u8], one: &Span<'_>, other: &Span<'_>) -> Ordering {
    one.record
        .name
        .canonical_cmp(&other.record.name)
        .then_with(|| {
            one.record
                .record_type()
                .value()
                .cmp(&other.record.record_type().value())
        })
        .then_with(|| one.record.class.value().cmp(&other.record.class.value()))
        .then_with(|| octets[one.data..one.end].cmp(&octets[other.data..other.end]))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
