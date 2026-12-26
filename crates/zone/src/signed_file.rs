//! The file of one signed version of a zone: a header, then every record that the version
//! serves, those of the source among them.
//!
//! The body is the wire form of each record, sorted by its octets, which is
//! [`Zone::transferable`]. So the hash of the body is the digest of the version. A reader hands
//! out a version only after the whole body passed, and a signed zone comes only from
//! [`SignedFile::onto`], which puts the records of the signer on a source that fits the file.
//!
//! The served serial and the digest do not name one file: a change of the source alone gives a
//! second file with both. A [`Header`] names one, so a caller that must have exactly one file
//! compares the whole header.
//!
//! Each number is in network order. The header is the magic (8), the form (2), the length of the
//! header (2), the apex in lower case, the version of the digest rules (2), the digest of the
//! source (32), the identity of the key (32), the served serial (4), the digest of the version
//! (32), the policy (algorithm, split keys and denial of 1 octet each, signature days of 2), the
//! base, the change, the count of records (4), the octets of the body (8), and a checksum (32)
//! of all before it. Every later form keeps the magic and the form, and nothing else.
//!
//! This module reads and writes octets. It holds no file name and it syncs nothing, and no check
//! of a signature: the crate knows no crypto.

use std::collections::HashSet;
use std::io::{self, BufReader, Read, Write};

use dns_proto::{Algorithm, Class, Name, RData, Record, RecordType, Serial};

use crate::digest::{Hasher, wire_form, write_lowercase};
use crate::journal::JournalId;
use crate::signed::{chain_kind, check_overlay_record, keys_ttl};
use crate::{ContentDigest, SignedError, Zone, made_by_a_signer};

const MAGIC: [u8; 8] = *b"TDRSIGN\0";

/// The form of the file that this build writes and reads.
const FORM: u16 = 1;

/// The context from which BLAKE3 derives the key of the checksum of the header.
const CONTEXT: &str = "tadoru 2026-12-24 signed file header";

/// The magic, the form and the length of the header.
const PREFIX: usize = 12;
/// The octets of the magic and the form, which every form starts with.
const MARK: usize = 10;

const CHECKSUM: usize = 32;

/// The shortest header: the root as apex, no row and a renewal.
const MIN_HEADER: usize = 166;

/// The longest header that a reader takes.
const MAX_HEADER: usize = 1_024;

/// The longest name in wire form.
const MAX_NAME: usize = 255;

/// The fields of a record form between its owner and its data.
const FIXED: usize = 10;

/// The shortest record form: the root as owner and no data.
const MIN_FORM: u64 = 11;

/// The longest command that a header names.
const MAX_COMMAND: usize = 128;

/// The room of the buffer that reads the body.
const BUFFER: usize = 64 * 1024;

/// The served serial and the digest of all that a version serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionId {
    pub serial: Serial,
    pub digest: ContentDigest,
}

/// The row of the serial witness that a version was made on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base {
    NoRow,
    Row {
        serial: Serial,
        digest_version: u16,
        digest: Option<[u8; 32]>,
    },
}

/// The form of the denial of existence of a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    Nsec,
    Nsec3,
}

/// The settings of the signing that made a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// 8, 13 or 15.
    pub algorithm: Algorithm,
    pub split_keys: bool,
    pub denial: Denial,
    /// 14 to 90.
    pub signature_days: u16,
}

/// What made a version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// A frame of the journal of the zone, with 16 octets of the digest of its command.
    Journal {
        journal: JournalId,
        sequence: u64,
        checksum: [u8; 32],
        command: [u8; 16],
    },
    /// The decision of the command with this identifier: 1 to 128 printable ASCII characters
    /// with no space. The caller holds it to the grammar of an identifier.
    Decision { command: String },
    /// New signatures of an unchanged source.
    Renewal,
    /// The release of a hold, with the id of its audit entry.
    Release { audit: [u8; 16] },
}

/// What the caller of a write knows about a version, and the zone does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// The identity of the key file that signed.
    pub key: [u8; 32],
    pub policy: Policy,
    pub base: Base,
    pub change: Change,
}

/// The whole header of a file. Two headers that are equal name one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    apex: Name<'static>,
    source: ContentDigest,
    version: VersionId,
    made: Made,
    records: u64,
    octets: u64,
}

/// The field of a header that holds a value that no writer puts there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderField {
    Form,
    Length,
    Apex,
    Digests,
    Algorithm,
    SplitKeys,
    Denial,
    SignatureDays,
    Base,
    Change,
    Command,
    Records,
    Octets,
}

/// Why a file of a signed version was not taken.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SignedFileError {
    #[error(transparent)]
    Io(io::Error),
    #[error("the file has the form {0}, which a later build writes")]
    LaterForm(u16),
    #[error("the digests of the file have the version {0} of the rules, which this build lacks")]
    OtherDigestRules(u16),
    #[error("the file holds a version of the zone {0}")]
    OtherApex(Name<'static>),
    #[error("the file is no file of a signed version")]
    NotASignedFile,
    #[error("the file ends before its end")]
    Short,
    #[error("the header of the file does not fit its checksum")]
    HeaderChecksum,
    #[error("the header of the file holds a wrong {0:?}")]
    Header(HeaderField),
    #[error("the file is larger than a file of a signed version can be")]
    TooLarge,
    #[error("record {at} of the file is not a record in its full wire form")]
    Record { at: u64 },
    #[error("record {at} of the file is not after the record before it")]
    Order { at: u64 },
    #[error("the file holds more than its header names")]
    Rest,
    #[error("the records of the file do not give its digest")]
    Digest,
    #[error("the file holds no single SOA record at its apex with its served serial")]
    Soa,
    #[error("record {at} of the file is not of class IN")]
    Class { at: u64 },
    #[error("record {at} of the file is outside the zone")]
    Outside { at: u64 },
    #[error("the records of the signer in the file are wrong: {0}")]
    Overlay(SignedError),
    #[error("the signature over {covered} at {name} names no key of the DNSKEY set")]
    NoKey {
        name: Name<'static>,
        covered: RecordType,
    },
}

/// What a caller does with a file that was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    /// The file is proven wrong.
    Damaged,
    /// The file can be whole, but it is not of this build or of this zone.
    Foreign,
    /// Nothing is known about the file: a later read can succeed.
    Temporary,
}

impl SignedFileError {
    pub fn class(&self) -> FailureClass {
        match self {
            Self::Io(_) => FailureClass::Temporary,
            Self::LaterForm(_) | Self::OtherDigestRules(_) | Self::OtherApex(_) => {
                FailureClass::Foreign
            }
            _ => FailureClass::Damaged,
        }
    }
}

/// The most that one file holds.
#[derive(Debug, Clone, Copy)]
struct Limits {
    records: u64,
    octets: u64,
}

impl Limits {
    const FULL: Self = Self {
        records: SignedFile::MAX_RECORDS,
        octets: SignedFile::MAX_OCTETS,
    };

    fn takes(self, records: u64, octets: u64) -> bool {
        records <= self.records && octets <= self.octets
    }
}

fn no_room() -> SignedFileError {
    SignedFileError::Io(io::ErrorKind::OutOfMemory.into())
}

/// Read `octets` in full. An end of the source before it is [`SignedFileError::Short`].
fn fill(source: &mut impl Read, octets: &mut [u8]) -> Result<(), SignedFileError> {
    source
        .read_exact(octets)
        .map_err(|error| match error.kind() {
            io::ErrorKind::UnexpectedEof => SignedFileError::Short,
            _ => SignedFileError::Io(error),
        })
}

fn checksum(header: &[u8]) -> [u8; CHECKSUM] {
    let mut hasher = blake3::Hasher::new_derive_key(CONTEXT);
    hasher.update(header);
    *hasher.finalize().as_bytes()
}

/// The fields of a header that are left to read.
struct Fields<'h>(&'h [u8]);

impl Fields<'_> {
    fn take<const N: usize>(&mut self, field: HeaderField) -> Result<[u8; N], SignedFileError> {
        let (taken, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(SignedFileError::Header(field))?;
        self.0 = rest;
        Ok(*taken)
    }

    fn octet(&mut self, field: HeaderField) -> Result<u8, SignedFileError> {
        self.take::<1>(field).map(|[octet]| octet)
    }

    /// An octet that is 0 or 1.
    fn choice(&mut self, field: HeaderField) -> Result<bool, SignedFileError> {
        match self.octet(field)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(SignedFileError::Header(field)),
        }
    }

    fn apex(&mut self) -> Result<Name<'static>, SignedFileError> {
        let wrong = SignedFileError::Header(HeaderField::Apex);
        let Ok((name, end)) = Name::parse(self.0, 0) else {
            return Err(wrong);
        };
        let Some((written, rest)) = self.0.split_at_checked(end) else {
            return Err(wrong);
        };
        // A name with a pointer writes other octets. A length octet is at most 63, below every
        // letter, so an upper case octet is a letter of a label.
        if name.wire() != written || written.iter().any(u8::is_ascii_uppercase) {
            return Err(wrong);
        }
        let name = name.into_owned();
        self.0 = rest;
        Ok(name)
    }

    fn base(&mut self) -> Result<Base, SignedFileError> {
        let field = HeaderField::Base;
        if !self.choice(field)? {
            return Ok(Base::NoRow);
        }
        let serial = Serial::new(u32::from_be_bytes(self.take(field)?));
        let digest_version = u16::from_be_bytes(self.take(field)?);
        let digest = match self.choice(field)? {
            false => None,
            true => Some(self.take(field)?),
        };
        Ok(Base::Row {
            serial,
            digest_version,
            digest,
        })
    }

    fn change(&mut self) -> Result<Change, SignedFileError> {
        let field = HeaderField::Change;
        match self.octet(field)? {
            1 => Ok(Change::Journal {
                journal: JournalId::new(self.take(field)?),
                sequence: u64::from_be_bytes(self.take(field)?),
                checksum: self.take(field)?,
                command: self.take(field)?,
            }),
            2 => {
                let wrong = SignedFileError::Header(HeaderField::Command);
                let length = usize::from(self.octet(HeaderField::Command)?);
                let Some((command, rest)) = self.0.split_at_checked(length) else {
                    return Err(wrong);
                };
                let Some(command) = command_text(command) else {
                    return Err(wrong);
                };
                self.0 = rest;
                Ok(Change::Decision { command })
            }
            3 => Ok(Change::Renewal),
            4 => Ok(Change::Release {
                audit: self.take(field)?,
            }),
            _ => Err(SignedFileError::Header(field)),
        }
    }
}

/// The command of `octets`, where they are one: the grammar of an identifier of the command
/// ledger, which this crate does not name. It is letters, digits and `-`, `_`, `.` and `:`, with
/// `#` and digits at the end for a later attempt.
fn command_text(octets: &[u8]) -> Option<String> {
    if octets.len() > MAX_COMMAND {
        return None;
    }
    let mut parts = octets.splitn(2, |&octet| octet == b'#');
    let base = parts.next().unwrap_or_default();
    let named = |octet: &u8| octet.is_ascii_alphanumeric() || b"-_.:".contains(octet);
    if base.is_empty() || !base.iter().all(named) {
        return None;
    }
    if let Some(attempt) = parts.next()
        && (attempt.is_empty() || !attempt.iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    Some(octets.iter().map(|&octet| char::from(octet)).collect())
}

impl Header {
    /// The header at the start of `source`. It proves nothing about the body, so it serves to
    /// find a file, not to take a version.
    ///
    /// # Errors
    ///
    /// [`SignedFileError`] where no header of this build stands there.
    pub fn read_from(source: &mut impl Read) -> Result<Header, SignedFileError> {
        Self::read_with_length(source).map(|(header, _)| header)
    }

    /// The header, and the octets that it holds.
    fn read_with_length(source: &mut impl Read) -> Result<(Header, u64), SignedFileError> {
        let mark = Self::read_mark(source)?;
        Self::read_after(mark, source)
    }

    /// The first octets of a file, where they are the magic and this form. A file of a later form
    /// is told apart here, before any rule of this form judges it, however short it is after them.
    fn read_mark(source: &mut impl Read) -> Result<[u8; MARK], SignedFileError> {
        use HeaderField as Field;

        let mut mark = [0; MARK];
        fill(source, &mut mark)?;
        let mut fields = Fields(&mark);
        if fields.take(Field::Form)? != MAGIC {
            return Err(SignedFileError::NotASignedFile);
        }
        match u16::from_be_bytes(fields.take(Field::Form)?) {
            FORM => {}
            0 => return Err(SignedFileError::Header(Field::Form)),
            later => return Err(SignedFileError::LaterForm(later)),
        }
        Ok(mark)
    }

    /// The header that starts with `mark`, whose rest is in `source`.
    fn read_after(
        mark: [u8; MARK],
        source: &mut impl Read,
    ) -> Result<(Header, u64), SignedFileError> {
        use HeaderField as Field;

        let mut octets = [0; MAX_HEADER];
        let (start, after) = octets.split_at_mut(PREFIX);
        let (kept, counted) = start.split_at_mut(MARK);
        kept.copy_from_slice(&mark);
        fill(source, counted)?;
        let mut fields = Fields(counted);
        let length = usize::from(u16::from_be_bytes(fields.take(Field::Length)?));
        let wrong_length = || SignedFileError::Header(Field::Length);
        if !(MIN_HEADER..=MAX_HEADER).contains(&length) {
            return Err(wrong_length());
        }
        let rest = after.get_mut(..length - PREFIX).ok_or_else(wrong_length)?;
        fill(source, rest)?;
        let (summed, sum) = octets
            .get(..length)
            .and_then(|header| header.split_last_chunk::<CHECKSUM>())
            .ok_or_else(wrong_length)?;
        if checksum(summed) != *sum {
            return Err(SignedFileError::HeaderChecksum);
        }
        let mut fields = Fields(summed.get(PREFIX..).unwrap_or_default());
        let apex = fields.apex()?;
        let digests = u16::from_be_bytes(fields.take(Field::Digests)?);
        if digests != ContentDigest::VERSION {
            return Err(SignedFileError::OtherDigestRules(digests));
        }
        let source_digest = ContentDigest::new(fields.take(Field::Digests)?);
        let key = fields.take(Field::Length)?;
        let serial = Serial::new(u32::from_be_bytes(fields.take(Field::Length)?));
        let digest = ContentDigest::new(fields.take(Field::Digests)?);
        let algorithm = Algorithm::new(fields.octet(Field::Algorithm)?);
        if !signs(algorithm) {
            return Err(SignedFileError::Header(Field::Algorithm));
        }
        let split_keys = fields.choice(Field::SplitKeys)?;
        let denial = match fields.choice(Field::Denial)? {
            false => Denial::Nsec,
            true => Denial::Nsec3,
        };
        let signature_days = u16::from_be_bytes(fields.take(Field::SignatureDays)?);
        if !signature_days_fit(signature_days) {
            return Err(SignedFileError::Header(Field::SignatureDays));
        }
        let base = fields.base()?;
        let change = fields.change()?;
        let records = u64::from(u32::from_be_bytes(fields.take(Field::Records)?));
        if !(1..=SignedFile::MAX_RECORDS).contains(&records) {
            return Err(SignedFileError::Header(Field::Records));
        }
        let body = u64::from_be_bytes(fields.take(Field::Octets)?);
        if !(records * MIN_FORM..=SignedFile::MAX_OCTETS).contains(&body) {
            return Err(SignedFileError::Header(Field::Octets));
        }
        if !fields.0.is_empty() {
            return Err(wrong_length());
        }
        let header = Header {
            apex,
            source: source_digest,
            version: VersionId { serial, digest },
            made: Made {
                key,
                policy: Policy {
                    algorithm,
                    split_keys,
                    denial,
                    signature_days,
                },
                base,
                change,
            },
            records,
            octets: body,
        };
        Ok((header, length as u64))
    }

    /// The octets of this header, its checksum included.
    fn octets_of(&self) -> io::Result<Vec<u8>> {
        let refused = |what: &str| io::Error::new(io::ErrorKind::InvalidInput, what.to_owned());
        let Made {
            key,
            policy,
            base,
            change,
        } = &self.made;
        if !signs(policy.algorithm) || !signature_days_fit(policy.signature_days) {
            return Err(refused("the policy is none of a signed version"));
        }
        let mut out = Vec::with_capacity(MIN_HEADER + MAX_NAME);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&FORM.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        write_lowercase(&self.apex, &mut out);
        out.extend_from_slice(&ContentDigest::VERSION.to_be_bytes());
        out.extend_from_slice(&self.source.octets());
        out.extend_from_slice(key);
        out.extend_from_slice(&self.version.serial.value().to_be_bytes());
        out.extend_from_slice(&self.version.digest.octets());
        out.push(policy.algorithm.value());
        out.push(u8::from(policy.split_keys));
        out.push(match policy.denial {
            Denial::Nsec => 0,
            Denial::Nsec3 => 1,
        });
        out.extend_from_slice(&policy.signature_days.to_be_bytes());
        match base {
            Base::NoRow => out.push(0),
            Base::Row {
                serial,
                digest_version,
                digest,
            } => {
                out.push(1);
                out.extend_from_slice(&serial.value().to_be_bytes());
                out.extend_from_slice(&digest_version.to_be_bytes());
                out.push(u8::from(digest.is_some()));
                out.extend_from_slice(digest.as_ref().map_or(&[][..], |digest| digest));
            }
        }
        match change {
            Change::Journal {
                journal,
                sequence,
                checksum,
                command,
            } => {
                out.push(1);
                out.extend_from_slice(&journal.octets());
                out.extend_from_slice(&sequence.to_be_bytes());
                out.extend_from_slice(checksum);
                out.extend_from_slice(command);
            }
            Change::Decision { command } => {
                let length = command_text(command.as_bytes())
                    .and_then(|command| u8::try_from(command.len()).ok())
                    .ok_or_else(|| refused("the command is none that a header holds"))?;
                out.push(2);
                out.push(length);
                out.extend_from_slice(command.as_bytes());
            }
            Change::Renewal => out.push(3),
            Change::Release { audit } => {
                out.push(4);
                out.extend_from_slice(audit);
            }
        }
        let records = u32::try_from(self.records).map_err(|_| refused("too many records"))?;
        out.extend_from_slice(&records.to_be_bytes());
        out.extend_from_slice(&self.octets.to_be_bytes());
        let length = u16::try_from(out.len() + CHECKSUM).map_err(|_| refused("too long"))?;
        if let Some(field) = out.get_mut(PREFIX - 2..PREFIX) {
            field.copy_from_slice(&length.to_be_bytes());
        }
        let sum = checksum(&out);
        out.extend_from_slice(&sum);
        Ok(out)
    }

    /// The apex of the zone, in lower case.
    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    /// The digest of the source that the version was made from ([`Zone::source_digest`]).
    pub fn source(&self) -> ContentDigest {
        self.source
    }

    pub fn version(&self) -> VersionId {
        self.version
    }

    pub fn made(&self) -> &Made {
        &self.made
    }

    pub fn records(&self) -> u64 {
        self.records
    }

    pub fn octets(&self) -> u64 {
        self.octets
    }
}

fn signs(algorithm: Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::RSASHA256 | Algorithm::ECDSAP256SHA256 | Algorithm::ED25519
    )
}

fn signature_days_fit(days: u16) -> bool {
    (14..=90).contains(&days)
}

/// The first signature of `records` whose algorithm and key tag no DNSKEY record of them has.
fn without_key<'r>(
    records: impl Iterator<Item = &'r Record<'static>> + Clone,
) -> Option<(Name<'static>, RecordType)> {
    let keys: HashSet<(Algorithm, u16)> = records
        .clone()
        .filter_map(|record| match &record.rdata {
            RData::Dnskey(key) => Some((key.algorithm(), key.key_tag())),
            _ => None,
        })
        .collect();
    let mut records = records;
    records.find_map(|record| match &record.rdata {
        RData::Rrsig(signature)
            if !keys.contains(&(signature.algorithm(), signature.key_tag())) =>
        {
            Some((record.name.clone(), signature.type_covered()))
        }
        _ => None,
    })
}

/// Why a zone gives no file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotWritten {
    #[error("the zone is not signed")]
    NotSigned,
    #[error("the zone is stopped")]
    Stopped,
    #[error("the signature over {covered} at {name} names no key of the DNSKEY set")]
    NoKey {
        name: Name<'static>,
        covered: RecordType,
    },
    #[error(
        "the signed zone has {records} records of {octets} octets, more than its file can hold"
    )]
    AboveLimit { records: u64, octets: u64 },
}

/// A signed version, ready to be written.
#[derive(Debug)]
pub struct Encoded {
    apex: Name<'static>,
    source: ContentDigest,
    version: VersionId,
    /// The form of the chain of the version.
    pub(crate) denial: Option<Denial>,
    forms: Vec<Vec<u8>>,
    octets: u64,
}

impl Encoded {
    /// The version that `zone` serves.
    ///
    /// # Errors
    ///
    /// [`NotWritten`] where the zone serves no signed version, or one that no file holds. The
    /// size is judged before a record is copied.
    pub fn of(zone: &Zone) -> Result<Encoded, NotWritten> {
        Self::of_under(zone, Limits::FULL)
    }

    fn of_under(zone: &Zone, limits: Limits) -> Result<Encoded, NotWritten> {
        let signed = zone.signed().ok_or(NotWritten::NotSigned)?;
        if zone.stopped.is_some() {
            return Err(NotWritten::Stopped);
        }
        let (records, octets) =
            zone.served_records()
                .fold((0_u64, 0_u64), |(records, octets), record| {
                    (
                        records.saturating_add(1),
                        octets.saturating_add(record.wire_len() as u64),
                    )
                });
        if !limits.takes(records, octets) {
            return Err(NotWritten::AboveLimit { records, octets });
        }
        if let Some((name, covered)) = without_key(signed.records()) {
            return Err(NotWritten::NoKey { name, covered });
        }
        // Before the forms, so the forms of the source are gone when those of the version are
        // built.
        let source = zone.source_digest();
        let forms = zone.transferable();
        let mut hasher = Hasher::new(forms.len() as u64);
        for form in &forms {
            hasher.form(form);
        }
        let octets = forms.iter().map(|form| form.len() as u64).sum();
        Ok(Encoded {
            apex: zone.apex().clone(),
            source,
            version: VersionId {
                serial: zone.served_soa().serial,
                digest: hasher.finish(&[]),
            },
            denial: signed.denial(),
            forms,
            octets,
        })
    }

    pub fn version(&self) -> VersionId {
        self.version
    }

    /// The digest of the source that the version was made from.
    pub fn source(&self) -> ContentDigest {
        self.source
    }

    /// What the header says of the version, which holds no record.
    pub fn bodied(&self) -> Bodied {
        Bodied {
            apex: self.apex.clone(),
            source: self.source,
            version: self.version,
            denial: self.denial,
            records: self.forms.len() as u64,
            octets: self.octets,
        }
    }

    /// Write the body of the file, all after its header, into `out`.
    ///
    /// # Errors
    ///
    /// A write that failed.
    pub fn write_body(&self, out: &mut impl Write) -> io::Result<()> {
        self.forms.iter().try_for_each(|form| out.write_all(form))
    }

    /// Write the file of the version into `out`, and give its header. One version and one `made`
    /// give the same octets each time.
    ///
    /// # Errors
    ///
    /// A write that failed, and those of [`Bodied::header`].
    pub fn write_to(&self, made: &Made, out: &mut impl Write) -> io::Result<Header> {
        let (header, octets) = self.bodied().header(made)?;
        out.write_all(&octets)?;
        self.write_body(out)?;
        Ok(header)
    }
}

/// What a header says of a version, with no record of it. So the header can be made after the body
/// was written and its [`Encoded`] is gone.
#[derive(Debug, Clone)]
pub struct Bodied {
    apex: Name<'static>,
    source: ContentDigest,
    version: VersionId,
    denial: Option<Denial>,
    records: u64,
    octets: u64,
}

impl Bodied {
    /// The header of the file of this version with `made`, and its octets.
    ///
    /// # Errors
    ///
    /// A `made` that no header holds or that names another chain than the version has.
    pub fn header(&self, made: &Made) -> io::Result<(Header, Vec<u8>)> {
        if self
            .denial
            .is_some_and(|denial| denial != made.policy.denial)
        {
            let error = SignedError::OtherDenial;
            return Err(io::Error::new(io::ErrorKind::InvalidInput, error));
        }
        let mut apex = Vec::with_capacity(self.apex.wire_len());
        write_lowercase(&self.apex, &mut apex);
        let apex = Name::parse(&apex, 0)
            .map_err(io::Error::other)?
            .0
            .into_owned();
        let header = Header {
            apex,
            source: self.source,
            version: self.version,
            made: made.clone(),
            records: self.records,
            octets: self.octets,
        };
        let octets = header.octets_of()?;
        Ok((header, octets))
    }
}

/// Why a file does not fit a source.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OtherSource {
    #[error("the version was made from another source")]
    Source,
    #[error("the source takes the records of the signer no longer: {0}")]
    Refused(SignedError),
    #[error("the source with the records of the signer does not give the digest of the version")]
    Digest,
}

/// A file whose whole body was read and passed.
#[derive(Debug)]
pub struct SignedFile {
    header: Header,
    soa: Record<'static>,
    /// The records that the signer made: the DNSKEY records, the chain and the signatures.
    overlay: Vec<Record<'static>>,
}

impl SignedFile {
    /// The most records that one file holds.
    pub const MAX_RECORDS: u64 = 1_000_000;

    /// The most octets of the body of one file.
    pub const MAX_OCTETS: u64 = 256 << 20;

    /// Whether a file holds a version of `records` served records whose wire forms have `octets`
    /// octets together.
    pub fn fits(records: usize, octets: usize) -> bool {
        Limits::FULL.takes(records as u64, octets as u64)
    }

    /// The version of the zone `apex` in `source`, a file of `length` octets. Each buffer has a
    /// size that this build names, and the records of the signer alone are kept.
    ///
    /// # Errors
    ///
    /// [`SignedFileError`] where the file is not a whole version of the zone.
    pub fn read_from(
        apex: &Name<'_>,
        length: u64,
        source: &mut impl Read,
    ) -> Result<SignedFile, SignedFileError> {
        Self::read_under(apex, length, source, Limits::FULL)
    }

    fn read_under(
        apex: &Name<'_>,
        length: u64,
        source: &mut impl Read,
        limits: Limits,
    ) -> Result<SignedFile, SignedFileError> {
        let mark = Header::read_mark(source)?;
        if length > limits.octets.saturating_add(MAX_HEADER as u64) {
            return Err(SignedFileError::TooLarge);
        }
        let (header, header_octets) = Header::read_after(mark, source)?;
        if header.apex != *apex {
            return Err(SignedFileError::OtherApex(header.apex));
        }
        if !limits.takes(header.records, header.octets) {
            return Err(SignedFileError::TooLarge);
        }
        match length.cmp(&(header_octets + header.octets)) {
            std::cmp::Ordering::Less => return Err(SignedFileError::Short),
            std::cmp::Ordering::Greater => return Err(SignedFileError::Rest),
            std::cmp::Ordering::Equal => {}
        }
        let mut source = BufReader::with_capacity(BUFFER, source);
        let mut hasher = Hasher::new(header.records);
        let mut left = header.octets;
        let (mut form, mut before) = (Vec::new(), Vec::new());
        let mut soa: Option<Record<'static>> = None;
        let mut overlay: Vec<Record<'static>> = Vec::new();
        for at in 0..header.records {
            read_form(&mut source, &mut form, &mut left, at)?;
            if at > 0 && form <= before {
                return Err(SignedFileError::Order { at });
            }
            hasher.form(&form);
            let record = match Record::parse(&form, 0) {
                Ok((record, end)) if end == form.len() && wire_form(&record) == form => record,
                _ => return Err(SignedFileError::Record { at }),
            };
            if record.class != Class::IN {
                return Err(SignedFileError::Class { at });
            }
            if !record.name.is_subdomain_of(apex) {
                return Err(SignedFileError::Outside { at });
            }
            if record.record_type() == RecordType::SOA {
                if soa.is_some() || record.name != *apex {
                    return Err(SignedFileError::Soa);
                }
                soa = Some(record.into_owned());
            } else if made_by_a_signer(record.record_type()) {
                overlay.try_reserve(1).map_err(|_| no_room())?;
                overlay.push(record.into_owned());
            }
            std::mem::swap(&mut form, &mut before);
        }
        let mut more = [0];
        if left != 0 || source.read(&mut more).map_err(SignedFileError::Io)? != 0 {
            return Err(SignedFileError::Rest);
        }
        if hasher.finish(&[]) != header.version.digest {
            return Err(SignedFileError::Digest);
        }
        let served = |soa: &Record<'_>| matches!(&soa.rdata, RData::Soa(fields) if fields.serial == header.version.serial);
        let soa = soa.filter(served).ok_or(SignedFileError::Soa)?;
        let keys_ttl = keys_ttl(&overlay, apex).map_err(SignedFileError::Overlay)?;
        for record in &overlay {
            check_overlay_record(record, apex, keys_ttl).map_err(SignedFileError::Overlay)?;
        }
        if let Some((name, covered)) = without_key(overlay.iter()) {
            return Err(SignedFileError::NoKey { name, covered });
        }
        // A caller promotes a file that reads, so a kind that no source can take is refused here. A
        // file with no chain passes, as an older build wrote it.
        let named = Some(header.made.policy.denial);
        chain_kind(overlay.iter(), named).map_err(SignedFileError::Overlay)?;
        Ok(SignedFile {
            header,
            soa,
            overlay,
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The served SOA record of the version.
    pub fn soa(&self) -> &Record<'static> {
        &self.soa
    }

    /// `source` with the signed form of this file, where the file was made from that source.
    ///
    /// # Errors
    ///
    /// [`OtherSource`] where the file is whole and fits another source.
    pub fn onto(self, source: Zone) -> Result<Zone, OtherSource> {
        if source.source_digest() != self.header.source {
            return Err(OtherSource::Source);
        }
        let zone = source
            .with_signed_by(self.soa, self.overlay, self.header.made.policy.denial)
            .map_err(OtherSource::Refused)?;
        if zone.digest() != self.header.version.digest {
            return Err(OtherSource::Digest);
        }
        Ok(zone)
    }
}

/// The next record form of the body into `form`, within the `left` octets of the body.
fn read_form(
    source: &mut impl Read,
    form: &mut Vec<u8>,
    left: &mut u64,
    at: u64,
) -> Result<(), SignedFileError> {
    let wrong = || SignedFileError::Record { at };
    let mut take = |form: &mut Vec<u8>, count: usize| -> Result<(), SignedFileError> {
        *left = left.checked_sub(count as u64).ok_or_else(wrong)?;
        let from = form.len();
        form.try_reserve(count).map_err(|_| no_room())?;
        form.resize(from + count, 0);
        fill(source, form.get_mut(from..).unwrap_or_default())
    };
    form.clear();
    loop {
        take(form, 1)?;
        let label = usize::from(form.last().copied().unwrap_or_default());
        if label == 0 {
            break;
        }
        // Room for the label and the octet of the root after it.
        if label > 63 || form.len() + label + 1 > MAX_NAME {
            return Err(wrong());
        }
        take(form, label)?;
    }
    take(form, FIXED)?;
    let length = form
        .last_chunk::<2>()
        .map_or(0, |octets| usize::from(u16::from_be_bytes(*octets)));
    take(form, length)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
