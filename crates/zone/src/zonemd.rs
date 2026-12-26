//! The digest of a zone by RFC 8976 (ZONEMD), which a publisher puts at the apex of its zone.
//!
//! [`simple_digest`] computes the digest by the scheme SIMPLE (section 3.3): one hash over the
//! canonical form of each record of the zone, in canonical order. A verifier compares it with the
//! digest of an apex ZONEMD record. It is plain data in and octets out, with no `Zone`: a copy
//! that a secondary takes and the local copy of the root both hold their records as they came.
//!
//! [`verify`] runs steps 4 and 5 of the verification of section 4 over the records of a zone, and
//! gives a [`ZonemdOutcome`]. [`Copy::verify_zonemd`](crate::copy::Copy::verify_zonemd) runs it over
//! the records of a copy. The DNSSEC part, steps 1 to 3, is not here: it needs trust anchors and a
//! clock, which this crate does not hold.
//!
//! The digest covers the lifetime of each record. So a caller passes each record at the lifetime
//! that its publisher sent, not the lifetime of a set that a zone serves.
//!
//! This digest is not the content digest of the serial witness ([`crate::ContentDigest`]). That
//! one proves that one serial names one content on this node, and this one that a copy is the zone
//! that its publisher made. The code never compares the two.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use dns_proto::{Name, RData, Record, RecordType, Serial};
use sha2::{Digest, Sha384, Sha512};

use crate::canonical_data;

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

/// The name of the scheme in the registry: `SIMPLE`.
impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Simple => "SIMPLE",
        })
    }
}

/// The name of the algorithm in the registry: `SHA-384` or `SHA-512`.
impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        })
    }
}

/// What the verification of one zone found (RFC 8976 section 4, steps 4 and 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZonemdOutcome {
    /// A record with a supported pair verified the zone: the first one in canonical order that
    /// verifies.
    Verified {
        scheme: Scheme,
        algorithm: HashAlgorithm,
    },
    /// The apex holds no ZONEMD record.
    Absent,
    /// Every apex ZONEMD record has a pair of a scheme and an algorithm that this build does not
    /// support, such as a private one. Each pair is listed once, in ascending order, at most
    /// [`ZonemdOutcome::MAX_PAIRS`] of them.
    Unsupported { pairs: Vec<(u8, u8)> },
    /// No record verified, and at least one had a supported pair, or had no pair at all. The
    /// reason is that of the first such record in canonical order.
    Failed(ZonemdFailure),
}

impl ZonemdOutcome {
    /// The most pairs that [`ZonemdOutcome::Unsupported`] lists. A primary can send many records
    /// of private pairs, and a report names the first few.
    pub const MAX_PAIRS: usize = 8;
}

/// Why an apex ZONEMD record did not verify its zone, or why no record could.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ZonemdFailure {
    /// Step 5.6: the digests differ.
    #[error("the {algorithm} digest of the zone does not match its ZONEMD record")]
    Digest {
        scheme: Scheme,
        algorithm: HashAlgorithm,
    },
    /// Step 5.1: the serial of the record is not the serial of the SOA.
    #[error("the ZONEMD record covers the serial {zonemd}, and the SOA holds the serial {soa}")]
    Serial { zonemd: Serial, soa: Serial },
    /// Step 5.4: the digest has another length than the output of its algorithm.
    #[error(
        "the ZONEMD record holds a {algorithm} digest of {octets} octets, and {algorithm} gives {}",
        algorithm.digest_len()
    )]
    Length {
        algorithm: HashAlgorithm,
        octets: usize,
    },
    /// Step 4: two records with one pair. Each record of that pair fails.
    #[error("two ZONEMD records hold the scheme {scheme} and the algorithm {algorithm}")]
    Twice {
        scheme: Scheme,
        algorithm: HashAlgorithm,
    },
    /// An apex record of type 63 whose data is shorter than the 6 octets of the serial, the
    /// scheme and the algorithm. The reader keeps it opaque, and it has no pair.
    #[error(
        "an apex record of the type ZONEMD holds {octets} octets of data, fewer than the 6 of its \
         serial, its scheme and its algorithm"
    )]
    Malformed { octets: usize },
    /// The apex holds no SOA record, or SOA records that differ. Step 5.1 then has no serial to
    /// compare. `count` is the number of SOA records that differ, or 0.
    #[error("{}", no_soa(*count))]
    NoSoa { count: usize },
}

impl ZonemdFailure {
    /// The word of the reason of a refusal for this failure, which the API, the log, the metrics
    /// and `last_try` share: `digest`, `serial`, `length`, `twice`, `malformed` or `soa`.
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Digest { .. } => "digest",
            Self::Serial { .. } => "serial",
            Self::Length { .. } => "length",
            Self::Twice { .. } => "twice",
            Self::Malformed { .. } => "malformed",
            Self::NoSoa { .. } => "soa",
        }
    }
}

/// The word of the reason of a refusal of a copy with no apex ZONEMD record, where a copy must
/// verify.
pub const REASON_ABSENT: &str = "absent";

/// The word of the reason of a refusal of a copy whose apex ZONEMD records all hold a pair that
/// this build does not support, where a copy must verify.
pub const REASON_UNSUPPORTED: &str = "unsupported";

/// The word of the reason of a refusal of a copy whose parent did not prove what its DS set is.
pub const REASON_PARENT_UNKNOWN: &str = "parent-unknown";

/// The word of the reason of a refusal of a copy whose signatures the clock of this server cannot
/// judge.
pub const REASON_CLOCK: &str = "clock";

/// The words of [`ZonemdFailure::NoSoa`].
fn no_soa(count: usize) -> String {
    match count {
        0 => "the apex holds no SOA record".to_owned(),
        count => format!("the apex holds {count} SOA records that differ"),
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
    Forms::of(apex, records).digest(algorithm)
}

/// Steps 4 and 5 of RFC 8976 section 4, over the records of the zone at `apex` as they came, its
/// SOA record among them. It needs no `Zone`, so a caller that builds none can call it. It runs no
/// DNSSEC part.
///
/// - **The SOA.** The SOA records at the apex whose data reads, once for each group of duplicates,
///   give the serial. With none, or with two that differ, the outcome is
///   [`ZonemdFailure::NoSoa`], whatever the ZONEMD records are.
/// - **The candidates** are the records of type ZONEMD at the apex, once for each group of
///   duplicates: one data in any lifetime and any case of the owner is one record. A ZONEMD below
///   the apex is no candidate. With none, the outcome is [`ZonemdOutcome::Absent`].
/// - **Data of fewer than 6 octets** holds no pair, so it is no private pair either: such a record
///   fails with [`ZonemdFailure::Malformed`].
/// - **A pair that this build does not support** is passed over, as the note at the start of
///   section 4 allows. Where every candidate has such a pair, the outcome is
///   [`ZonemdOutcome::Unsupported`].
/// - **A supported pair held by two records or more** fails for each of them (step 4).
/// - **Each other record** goes through the steps in the order of the RFC: the serial, the length,
///   then the digest. So a record of the wrong serial or length costs no hash. The canonical forms
///   of the records are built at most once, and the digest by one algorithm is computed at most
///   once, whatever the number of records.
///
/// The candidates go in canonical order, the order of their data. The first one that verifies
/// ends the verification, so a zone in a change of algorithm costs one hash where its first
/// record verifies. Where none verifies, the reason is that of the first one that failed.
pub fn verify<'r>(
    apex: &Name<'_>,
    records: impl IntoIterator<Item = &'r Record<'static>> + Clone,
) -> ZonemdOutcome {
    verify_hashing(apex, records).0
}

/// [`verify`], and whether it computed a digest of the zone: `true` where a candidate came to the
/// compare of its digest, whatever the outcome. A record of a wrong serial before one whose digest
/// differs gives the reason `serial`, and still hashed.
pub fn verify_hashing<'r>(
    apex: &Name<'_>,
    records: impl IntoIterator<Item = &'r Record<'static>> + Clone,
) -> (ZonemdOutcome, bool) {
    let (serial, candidates) = match apex_records(apex, records.clone()) {
        Ok(read) => read,
        Err(count) => return (ZonemdOutcome::Failed(ZonemdFailure::NoSoa { count }), false),
    };
    if candidates.is_empty() {
        return (ZonemdOutcome::Absent, false);
    }
    // Step 4 asks how many records hold each pair. A primary can send many apex records, so the
    // count is made once, and each candidate looks its pair up.
    let mut held: BTreeMap<(u8, u8), usize> = BTreeMap::new();
    for fields in candidates.iter().filter_map(|octets| fields(octets)) {
        #[cfg(test)]
        hooks::counted();
        *held.entry(fields.pair()).or_default() += 1;
    }
    let mut forms = None;
    let mut failure = None;
    let mut unsupported = Vec::new();
    for octets in &candidates {
        let Some(fields) = fields(octets) else {
            failure.get_or_insert(ZonemdFailure::Malformed {
                octets: octets.len(),
            });
            continue;
        };
        let (Some(scheme), Some(algorithm)) = (
            Scheme::from_value(fields.scheme),
            HashAlgorithm::from_value(fields.algorithm),
        ) else {
            unsupported.push(fields.pair());
            continue;
        };
        let found = if held.get(&fields.pair()).is_some_and(|count| *count > 1) {
            ZonemdFailure::Twice { scheme, algorithm }
        } else if fields.serial != serial {
            ZonemdFailure::Serial {
                zonemd: fields.serial,
                soa: serial,
            }
        } else if fields.digest.len() != algorithm.digest_len() {
            ZonemdFailure::Length {
                algorithm,
                octets: fields.digest.len(),
            }
        } else {
            // A pair past step 4 is held by one record, so this hashes once for each algorithm,
            // and the forms of the records are built once for both.
            let forms = forms.get_or_insert_with(|| Forms::of(apex, records.clone()));
            if forms.digest(algorithm) == fields.digest {
                return (ZonemdOutcome::Verified { scheme, algorithm }, true);
            }
            ZonemdFailure::Digest { scheme, algorithm }
        };
        failure.get_or_insert(found);
    }
    // The forms are built right before the first digest, so they stand where it hashed.
    let hashed = forms.is_some();
    let outcome = match failure {
        Some(failure) => ZonemdOutcome::Failed(failure),
        None => {
            unsupported.sort_unstable();
            unsupported.dedup();
            unsupported.truncate(ZonemdOutcome::MAX_PAIRS);
            ZonemdOutcome::Unsupported { pairs: unsupported }
        }
    };
    (outcome, hashed)
}

impl crate::copy::Copy {
    /// [`verify`] over [`Copy::received`](crate::copy::Copy::received): each record as the
    /// primary sent it, at its own lifetime, which the digest covers.
    pub fn verify_zonemd(&self) -> ZonemdOutcome {
        self.verify_zonemd_hashing().0
    }

    /// [`verify_hashing`] over [`Copy::received`](crate::copy::Copy::received): the outcome, and
    /// whether the verification computed a digest of the copy.
    pub fn verify_zonemd_hashing(&self) -> (ZonemdOutcome, bool) {
        let records: Vec<&Record<'static>> = self.received().collect();
        verify_hashing(self.zone().apex(), records.iter().copied())
    }
}

impl crate::copy::RootRecords {
    /// [`verify`] over [`RootRecords::received`](crate::copy::RootRecords::received) at the root:
    /// each record as the source sent it, at its own lifetime, the records of the signer included.
    pub fn verify_zonemd(&self) -> ZonemdOutcome {
        self.verify_zonemd_hashing().0
    }

    /// [`verify_hashing`] over the records of the copy of the root: the outcome, and whether the
    /// verification computed a digest of the copy.
    pub fn verify_zonemd_hashing(&self) -> (ZonemdOutcome, bool) {
        let records: Vec<&Record<'static>> = self.received().collect();
        verify_hashing(&dns_proto::Name::root(), records.iter().copied())
    }
}

impl crate::Zone {
    /// The warning of a zone whose apex holds a ZONEMD record that no record verifies against the
    /// records that a transfer of the zone sends ([`Zone::holds`](crate::Zone::holds)). `None` for a
    /// zone with no apex ZONEMD record, which costs a look at the apex alone, for a record that
    /// verifies, and for one whose pairs this build does not support: no verifier of this build
    /// refuses those.
    pub(crate) fn zonemd_warning(&self) -> Option<crate::ZoneWarning> {
        if !self.holds_apex_zonemd() {
            return None;
        }
        match verify(&self.apex, self.holds()) {
            ZonemdOutcome::Failed(failure) => Some(crate::ZoneWarning::ZonemdMismatch {
                id: self.id.clone(),
                failure,
            }),
            _ => None,
        }
    }

    /// [`Zone::read`](crate::Zone::read) for a caller that keeps no zone and no warning: it checks
    /// that the text reads. It makes no digest, so a text with a ZONEMD record costs no more than
    /// one without.
    pub fn read_unwarned(
        id: crate::ZoneId,
        apex: Name<'static>,
        text: &str,
    ) -> Result<Self, crate::ZoneError> {
        let files = crate::Files::one(text);
        let file = crate::master::read_files(&files, &apex)
            .map_err(|in_file| Self::refused(&id, in_file))?;
        Self::from_file(id, apex, file)
    }

    /// The zone with the warning of [`Zone::zonemd_warning`] added, if it has one. The readers of a
    /// zone file that keep the zone call it after [`Zone::from_file`], whose warnings come first.
    pub(crate) fn with_zonemd_warning(mut self) -> Self {
        self.warnings.extend(self.zonemd_warning());
        self
    }

    /// True where the apex holds a record of type ZONEMD, whatever its data. It is a look at the
    /// apex and no scan of the records.
    pub(crate) fn holds_apex_zonemd(&self) -> bool {
        self.types_at(&self.apex)
            .any(|rtype| rtype == RecordType::ZONEMD)
    }

    /// The zone without each ZONEMD record at its apex, matched by type, whatever its data. The
    /// records of a copy that a promotion turns into a primary no longer match such a record. A
    /// ZONEMD record below the apex is an ordinary record and stays. The rules of a zone file run
    /// on the result, as on any change of records.
    pub fn without_apex_zonemd(&self) -> Result<Self, crate::ZoneError> {
        let kept = self
            .holds()
            .filter(|record| {
                !(record.name == self.apex && record.record_type() == RecordType::ZONEMD)
            })
            .cloned()
            .collect();
        self.with_records(kept, std::collections::HashMap::new())
    }
}

/// The serial of the one SOA at `apex`, and the data of each ZONEMD record there, once for each
/// group of duplicates, in canonical order. `Err` holds the count of SOA records that differ, or
/// 0 for none.
fn apex_records<'r>(
    apex: &Name<'_>,
    records: impl IntoIterator<Item = &'r Record<'static>>,
) -> Result<(Serial, Vec<Vec<u8>>), usize> {
    #[cfg(test)]
    hooks::scanned();
    let mut soas = Vec::new();
    let mut candidates = Vec::new();
    for record in records {
        if record.name != *apex {
            continue;
        }
        match &record.rdata {
            RData::Soa(soa) => soas.push((canonical_data(&record.rdata), soa.serial)),
            rdata if rdata.record_type() == RecordType::ZONEMD => {
                candidates.push(canonical_data(rdata));
            }
            _ => {}
        }
    }
    soas.sort_unstable_by(|one, other| one.0.cmp(&other.0));
    soas.dedup_by(|later, kept| later.0 == kept.0);
    let [(_, serial)] = soas[..] else {
        return Err(soas.len());
    };
    candidates.sort_unstable();
    candidates.dedup();
    Ok((serial, candidates))
}

/// The four fields of the data of a ZONEMD record (RFC 8976 section 2.2).
struct Fields<'o> {
    serial: Serial,
    scheme: u8,
    algorithm: u8,
    digest: &'o [u8],
}

impl Fields<'_> {
    fn pair(&self) -> (u8, u8) {
        (self.scheme, self.algorithm)
    }
}

/// The fields of the data of a ZONEMD record, or `None` for data shorter than the 6 octets of the
/// serial, the scheme and the algorithm. ZONEMD holds no name, so its canonical data is its data
/// as it came.
fn fields(octets: &[u8]) -> Option<Fields<'_>> {
    let [one, two, three, four, scheme, algorithm, digest @ ..] = octets else {
        return None;
    };
    Some(Fields {
        serial: Serial::new(u32::from_be_bytes([*one, *two, *three, *four])),
        scheme: *scheme,
        algorithm: *algorithm,
        digest,
    })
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
        #[cfg(test)]
        hooks::built();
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

    /// The digest of the forms by `algorithm`.
    fn digest(&self, algorithm: HashAlgorithm) -> Vec<u8> {
        match algorithm {
            HashAlgorithm::Sha384 => self.hash::<Sha384>(),
            HashAlgorithm::Sha512 => self.hash::<Sha512>(),
        }
    }

    /// The hash of the forms, in order, with nothing between them.
    fn hash<D: Digest>(&self) -> Vec<u8> {
        #[cfg(test)]
        hooks::hashed();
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

/// Counters of the work of a digest and of a verification, for the tests that hold its bounds:
/// the forms built, the hashes, and the candidates counted for step 4. Each test thread has its
/// own.
#[cfg(test)]
mod hooks {
    use std::cell::Cell;

    thread_local! {
        static BUILT: Cell<usize> = const { Cell::new(0) };
        static HASHED: Cell<usize> = const { Cell::new(0) };
        static COUNTED: Cell<usize> = const { Cell::new(0) };
        static SCANNED: Cell<usize> = const { Cell::new(0) };
    }

    fn add(counter: &'static std::thread::LocalKey<Cell<usize>>) {
        counter.with(|count| count.set(count.get() + 1));
    }

    pub(super) fn built() {
        add(&BUILT);
    }

    pub(super) fn hashed() {
        add(&HASHED);
    }

    pub(super) fn scanned() {
        add(&SCANNED);
    }

    /// The scans of the apex records since the last call, which sets the count back to 0.
    pub(super) fn take_scanned() -> usize {
        SCANNED.take()
    }

    pub(super) fn counted() {
        add(&COUNTED);
    }

    /// The forms built, the hashes and the candidates counted since the last call, which sets
    /// each back to 0.
    pub(super) fn take() -> (usize, usize, usize) {
        (BUILT.take(), HASHED.take(), COUNTED.take())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod verify_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod warning_tests;
