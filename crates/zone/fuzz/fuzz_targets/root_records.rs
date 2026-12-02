//! Fuzz the copy of the root zone: a seeded signed root with drawn records in, then a run of drawn
//! differences, and never a panic.
//!
//! A local root builds its copy of the root from a transfer (`zone::copy::RootRecords::whole`),
//! applies the differences of an IXFR to it (`RootRecords::apply`), and writes it to the disk and
//! reads it back (`RootRecords::to_text` and `RootRecords::read`). The copy keeps the records that a
//! signer makes, so this target holds those three to a model of their rules.
//!
//! The input is bytes that the target reads one at a time, and an input that runs out ends there.
//! The first byte, mod 4, is a count of drawn records that join the records of `seeded`. Then up to
//! four differences follow, each:
//!
//! - a byte of the older SOA: 0 mod 5 moves its serial past the serial of the copy by 1 and the
//!   next byte, else it is the SOA of the copy. Bit 0x80 gives it the lifetime 60, which is no part
//!   of its identity.
//! - a byte of the steps of the serial to the newer SOA, less one.
//! - a byte of the count of deleted records, mod 4, and each record: a byte of its kind, 0 mod 3
//!   the record of the copy at the place of the next byte, 1 mod 3 that record in upper case at
//!   another lifetime, else a drawn record.
//! - a byte of the count of added records, mod 4, and each record: a byte of its kind, 0 mod 3 a
//!   drawn record, 1 mod 3 the record of the copy at the place of the next byte, else the deleted
//!   record of the difference at the place of the next byte, at another lifetime.
//!
//! A drawn record is a byte of its owner of `OWNERS`, a byte of its type of `TYPES`, a byte whose
//! bit 0x80 gives the class CH and whose other bits pick a lifetime of `LIFETIMES`, then its data:
//! four bytes for A, sixteen for AAAA, a byte of a name of `OWNERS` for NS, a byte of the serial for
//! SOA, and a byte of a length, mod 48, then that many bytes for any other type. The record is read
//! from its wire form by `Record::parse`, as the reader of a transfer reads it, so the data of a
//! signer type reads as its variant or as opaque bytes. A record that does not parse ends the input,
//! and so does a difference that `Difference::new` refuses.
//!
//! What this target holds:
//!
//! - `whole` gives what the model gives: a record of another class or of no data, the first in
//!   canonical order; then NSEC3 or NSEC3PARAM, the first; then two SOA records at the root, an SOA
//!   below it, or none; else the records once by their identity, each in the form of its first copy
//!   at the lowest lifetime of its copies, and the serial of the SOA.
//! - A copy writes a text that reads back as the same copy, with the mark that it wrote, and the
//!   copy that reads back writes the same text, so each record of a signer reads back as itself.
//!   The mark is one of the five, picked by the serial of the copy.
//! - Where the model refuses a difference, `apply` refuses it with the same fault at the same place.
//!   Where the model takes every difference, `apply` gives what `whole` gives for the records of the
//!   model, the same copy or the same refusal.
//! - Each difference applied in its own call gives the copy that one apply of all of them gives,
//!   where each call takes its difference.
//!
//! The seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.

#![no_main]

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

use libfuzzer_sys::fuzz_target;

use dns_proto::transfer::Difference;
use dns_proto::{Class, Name, RData, Record, RecordType, Serial, Ttl};
use zone::ZoneError;
use zone::ZoneId;
use zone::copy::{CopyApplyError, CopyError, CopyMark, RootRecords};
use zone::zonemd::{HashAlgorithm, Scheme};

/// The owners of a drawn record: the root, two TLDs, one in another case, their glue, and a name
/// two labels below a TLD that the root does not hold.
const OWNERS: [&str; 7] = [".", "com.", "COM.", "ns.com.", "org.", "ns.org.", "a.b.c."];

/// The types of a drawn record: data, the types that a signer makes, SOA, ZONEMD and a type that
/// holds no data of a zone.
const TYPES: [u16; 13] = [1, 28, 2, 16, 43, 46, 47, 48, 50, 51, 6, 63, 200];

/// The lifetimes of a drawn record. The last has the top bit set, so it reads as 0.
const LIFETIMES: [u32; 6] = [0, 60, 86_400, 172_800, 0x7fff_ffff, 0x8000_0001];

/// The serial of the seeded root.
const SERIAL: u32 = 2_026_113_000;

struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn next(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    fn take(&mut self, count: usize) -> Option<Vec<u8>> {
        (0..count).map(|_| self.next()).collect()
    }
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name")
}

fn name_wire(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    name(text).write(&mut bytes);
    bytes
}

/// One record from its wire form, with the lifetime field as the wire carries it.
fn wire(owner: &str, rtype: u16, class: Class, ttl: u32, data: &[u8]) -> Option<Record<'static>> {
    let mut bytes = name_wire(owner);
    bytes.extend_from_slice(&rtype.to_be_bytes());
    bytes.extend_from_slice(&class.value().to_be_bytes());
    bytes.extend_from_slice(&ttl.to_be_bytes());
    bytes.extend_from_slice(&u16::try_from(data.len()).ok()?.to_be_bytes());
    bytes.extend_from_slice(data);
    let (record, _) = Record::parse(&bytes, 0).ok()?;
    Some(record.into_owned())
}

/// The data of the SOA of the root at `serial`.
fn soa_data(serial: u32) -> Vec<u8> {
    let mut data = name_wire("a.root-servers.net.");
    data.extend(name_wire("nstld.verisign-grs.com."));
    for field in [serial, 1800, 900, 604_800, 86_400] {
        data.extend_from_slice(&field.to_be_bytes());
    }
    data
}

/// The data of an RRSIG over `covered`, signed by the root.
fn rrsig_data(covered: u16, labels: u8) -> Vec<u8> {
    let mut data = covered.to_be_bytes().to_vec();
    data.extend_from_slice(&[8, labels, 0, 1, 0x51, 0x80]);
    data.extend_from_slice(&[0x6a, 0, 0, 0, 0x69, 0, 0, 0, 0x30, 0x39, 0]);
    data.extend_from_slice(&[0xab; 16]);
    data
}

/// The records of a small signed root: the apex with its keys, its denial and its digest, and one
/// TLD with its DS set, its denial and its glue.
fn seeded() -> Vec<Record<'static>> {
    let mut nsec_root = name_wire("com.");
    nsec_root.extend_from_slice(&[0, 7, 0x22, 0, 0, 0, 0, 0x03, 0x80]);
    let mut nsec_com = name_wire(".");
    nsec_com.extend_from_slice(&[0, 6, 0x20, 0, 0, 0, 0, 0x13]);
    let mut dnskey = vec![1, 1, 3, 8, 3, 1, 0, 1];
    dnskey.extend_from_slice(&[0x5a; 32]);
    let mut zonemd = SERIAL.to_be_bytes().to_vec();
    zonemd.extend_from_slice(&[1, 1]);
    zonemd.extend_from_slice(&[0x3c; 48]);
    let mut ds = vec![0x4d, 0x06, 13, 2];
    ds.extend_from_slice(&[0x77; 32]);
    let lines: [(&str, u16, u32, Vec<u8>); 11] = [
        (".", 6, 86_400, soa_data(SERIAL)),
        (".", 2, 518_400, name_wire("a.root-servers.net.")),
        (".", 48, 172_800, dnskey),
        (".", 46, 86_400, rrsig_data(6, 0)),
        (".", 47, 86_400, nsec_root),
        (".", 63, 86_400, zonemd),
        ("com.", 2, 172_800, name_wire("ns.com.")),
        ("com.", 43, 86_400, ds),
        ("com.", 47, 86_400, nsec_com),
        ("com.", 46, 86_400, rrsig_data(43, 1)),
        ("ns.com.", 1, 172_800, vec![192, 0, 2, 53]),
    ];
    lines
        .into_iter()
        .map(|(owner, rtype, ttl, data)| {
            wire(owner, rtype, Class::IN, ttl, &data).expect("a seeded record")
        })
        .collect()
}

/// A drawn record, or `None` where the bytes run out or the record does not parse.
fn drawn(bytes: &mut Bytes<'_>) -> Option<Record<'static>> {
    let owner = OWNERS[usize::from(bytes.next()?) % OWNERS.len()];
    let rtype = TYPES[usize::from(bytes.next()?) % TYPES.len()];
    let flags = bytes.next()?;
    let class = match flags & 0x80 {
        0 => Class::IN,
        _ => Class::CH,
    };
    let ttl = LIFETIMES[usize::from(flags & 0x7f) % LIFETIMES.len()];
    let data = match rtype {
        1 => bytes.take(4)?,
        28 => bytes.take(16)?,
        2 => name_wire(OWNERS[usize::from(bytes.next()?) % OWNERS.len()]),
        6 => soa_data(u32::from(bytes.next()?)),
        _ => {
            let length = usize::from(bytes.next()? % 48);
            bytes.take(length)?
        }
    };
    wire(owner, rtype, class, ttl, &data)
}

/// The identity of a record: the owner in canonical form, the type, and the data in canonical
/// form, or as written where it has none.
fn identity(record: &Record<'_>) -> Vec<u8> {
    let mut key = Vec::new();
    record.name.write_canonical(&mut key);
    key.extend_from_slice(&record.record_type().value().to_be_bytes());
    key.extend(canonical_data(record));
    key
}

fn canonical_data(record: &Record<'_>) -> Vec<u8> {
    let mut data = Vec::new();
    if record.rdata.write_canonical(&mut data).is_err() {
        data.clear();
        record.rdata.write(&mut data);
    }
    data
}

/// Canonical order (RFC 4034 section 6.3): by owner, then type, then data.
fn canonical(one: &Record<'_>, other: &Record<'_>) -> Ordering {
    one.name
        .canonical_cmp(&other.name)
        .then_with(|| one.record_type().value().cmp(&other.record_type().value()))
        .then_with(|| canonical_data(one).cmp(&canonical_data(other)))
}

fn exact(record: &Record<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    record.write(&mut out).expect("a record that fits");
    out
}

fn exact_all<'r>(records: impl Iterator<Item = &'r Record<'static>>) -> Vec<Vec<u8>> {
    let mut forms: Vec<Vec<u8>> = records.map(exact).collect();
    forms.sort_unstable();
    forms
}

fn serial_of(soa: &Record<'_>) -> u32 {
    match &soa.rdata {
        RData::Soa(fields) => fields.serial.value(),
        _ => 0,
    }
}

/// A refusal of `whole`, as the model names it.
#[derive(Debug, PartialEq)]
enum Refusal {
    Foreign(Name<'static>, RecordType),
    Hashed(Name<'static>, RecordType),
    TwoSoa,
    SoaPlace(Name<'static>),
    NoSoa,
}

/// What `whole` gives for `records` by the rules of a copy of the root: a refusal, or the records
/// once by their identity and the serial.
fn judged(
    records: &[Record<'static>],
) -> Result<(BTreeMap<Vec<u8>, Record<'static>>, u32), Refusal> {
    let first = |keep: &dyn Fn(&Record<'static>) -> bool| {
        records
            .iter()
            .filter(|record| keep(record))
            .min_by(|one, other| canonical(one, other))
            .map(|record| (record.name.clone(), record.record_type()))
    };
    let no_data = |rtype: RecordType| {
        let value = rtype.value();
        value == 0 || value == 41 || value == u16::MAX || (128..=255).contains(&value)
    };
    if let Some((name, rtype)) =
        first(&|record| record.class != Class::IN || no_data(record.record_type()))
    {
        return Err(Refusal::Foreign(name, rtype));
    }
    let hashed = |record: &Record<'static>| {
        matches!(
            record.record_type(),
            RecordType::NSEC3 | RecordType::NSEC3PARAM
        )
    };
    if let Some((name, rtype)) = first(&hashed) {
        return Err(Refusal::Hashed(name, rtype));
    }
    let mut held: BTreeMap<Vec<u8>, Record<'static>> = BTreeMap::new();
    for record in records {
        held.entry(identity(record))
            .and_modify(|kept| kept.ttl = kept.ttl.min(record.ttl))
            .or_insert_with(|| record.clone());
    }
    let soas: Vec<&Record<'static>> = held
        .values()
        .filter(|record| record.record_type() == RecordType::SOA)
        .collect();
    if soas.iter().filter(|record| record.name.is_root()).count() > 1 {
        return Err(Refusal::TwoSoa);
    }
    if let Some(below) = soas
        .iter()
        .filter(|record| !record.name.is_root())
        .min_by(|one, other| canonical(one, other))
    {
        return Err(Refusal::SoaPlace(below.name.clone()));
    }
    let serial = soas
        .first()
        .map(|soa| serial_of(soa))
        .ok_or(Refusal::NoSoa)?;
    Ok((held, serial))
}

/// The refusal of `whole`, as the model names it, or `None` for one that the model does not make.
fn named(error: &CopyError) -> Option<Refusal> {
    Some(match error {
        CopyError::Class { name, rtype, .. } | CopyError::NotData { name, rtype, .. } => {
            Refusal::Foreign(name.clone(), *rtype)
        }
        CopyError::RootNsec3 { name, rtype, .. } => Refusal::Hashed(name.clone(), *rtype),
        CopyError::Zone(ZoneError::TwoSoa { .. }) => Refusal::TwoSoa,
        CopyError::Zone(ZoneError::SoaPlace { name, .. }) => Refusal::SoaPlace(name.clone()),
        CopyError::Zone(ZoneError::NoSoa { .. }) => Refusal::NoSoa,
        _ => return None,
    })
}

/// A fault of the strict apply, as the model names it.
#[derive(Debug)]
enum Fault {
    Start(Serial, Serial),
    Gap(usize, Serial, Serial),
    Missing(usize, Vec<u8>),
    Present(usize, Vec<u8>),
}

/// The model of a copy: its records by their identity, and its SOA record.
#[derive(Clone)]
struct Model {
    held: BTreeMap<Vec<u8>, Record<'static>>,
    soa: Record<'static>,
}

impl Model {
    fn records(&self) -> Vec<Record<'static>> {
        self.held.values().cloned().collect()
    }

    fn apply(&mut self, at: usize, difference: &Difference) -> Result<(), Fault> {
        let serial = Serial::new(serial_of(&self.soa));
        let starts = difference.older_serial();
        if starts != serial {
            return Err(match at {
                0 => Fault::Start(serial, starts),
                _ => Fault::Gap(at, serial, starts),
            });
        }
        for record in std::iter::once(difference.older()).chain(difference.deleted()) {
            if self.held.remove(&identity(record)).is_none() {
                return Err(Fault::Missing(at, identity(record)));
            }
        }
        for record in std::iter::once(difference.newer()).chain(difference.added()) {
            if self.held.insert(identity(record), record.clone()).is_some() {
                return Err(Fault::Present(at, identity(record)));
            }
        }
        self.soa = difference.newer().clone();
        Ok(())
    }
}

fn same(fault: &Fault, error: &CopyApplyError) -> bool {
    match (fault, error) {
        (
            Fault::Start(serial, starts),
            CopyApplyError::Start {
                serial: s,
                starts: t,
            },
        ) => serial == s && starts == t,
        (
            Fault::Gap(at, ended, starts),
            CopyApplyError::Gap {
                at: a,
                ended: e,
                starts: s,
            },
        ) => at == a && ended == e && starts == s,
        (Fault::Missing(at, record), CopyApplyError::Missing { at: a, record: r })
        | (Fault::Present(at, record), CopyApplyError::Present { at: a, record: r }) => {
            at == a && *record == identity(r)
        }
        _ => false,
    }
}

/// `record` with its owner in upper case and the lifetime that `byte` picks.
fn other_form(record: &Record<'static>, byte: u8) -> Record<'static> {
    let mut other = record.clone();
    other.name = name(&record.name.to_string().to_uppercase());
    other.ttl = Ttl::new(LIFETIMES[usize::from(byte) % 5]).expect("a lifetime");
    other
}

/// The SOA record of `soa` at `serial`, at the lifetime 60 where `short`.
fn soa_at(soa: &Record<'static>, serial: u32, short: bool) -> Record<'static> {
    let mut soa = soa.clone();
    if let RData::Soa(fields) = &mut soa.rdata {
        fields.serial = Serial::new(serial);
    }
    if short {
        soa.ttl = Ttl::new(60).expect("a lifetime");
    }
    soa
}

/// The next difference over `model`, or `None` where the bytes run out or `Difference::new`
/// refuses its parts.
fn difference(bytes: &mut Bytes<'_>, model: &Model) -> Option<Difference> {
    let held = model.records();
    let pick = |byte: u8| held.get(usize::from(byte) % held.len().max(1)).cloned();
    let mode = bytes.next()?;
    let serial = serial_of(&model.soa);
    let older = match mode % 5 {
        0 => {
            let past = u32::from(bytes.next()?) + 1;
            soa_at(&model.soa, serial.wrapping_add(past), mode & 0x80 != 0)
        }
        _ => soa_at(&model.soa, serial, mode & 0x80 != 0),
    };
    let steps = u32::from(bytes.next()?) + 1;
    let newer = soa_at(&older, serial_of(&older).wrapping_add(steps), false);
    let mut deleted = Vec::new();
    for _ in 0..bytes.next()? % 4 {
        let kind = bytes.next()?;
        let record = match kind % 3 {
            0 => pick(bytes.next()?),
            1 => pick(bytes.next()?).map(|record| other_form(&record, kind)),
            _ => Some(drawn(bytes)?),
        };
        deleted.extend(record.filter(|record| record.record_type() != RecordType::SOA));
    }
    let mut added = Vec::new();
    for _ in 0..bytes.next()? % 4 {
        let kind = bytes.next()?;
        let record = match kind % 3 {
            0 => Some(drawn(bytes)?),
            1 => pick(bytes.next()?),
            _ => {
                let byte = bytes.next()?;
                deleted
                    .get(usize::from(byte) % deleted.len().max(1))
                    .map(|record| other_form(record, byte))
            }
        };
        added.extend(record.filter(|record| record.record_type() != RecordType::SOA));
    }
    Difference::new(older, newer, deleted, added).ok()
}

fuzz_target!(|data: &[u8]| {
    let mut bytes = Bytes(data);
    let Some(count) = bytes.next() else {
        return;
    };
    let id = ZoneId::new("root").expect("an id");
    let mut records = seeded();
    for _ in 0..count % 4 {
        let Some(record) = drawn(&mut bytes) else {
            return;
        };
        records.push(record);
    }

    let model = judged(&records);
    let copy = match (RootRecords::whole(id.clone(), records.clone()), model) {
        (Ok(copy), Ok((held, serial))) => {
            assert_eq!(copy.serial().value(), serial);
            assert_eq!(exact_all(copy.received()), exact_all(held.values()));
            copy
        }
        (Err(error), Err(refusal)) => {
            assert_eq!(named(&error), Some(refusal), "{error}");
            return;
        }
        (whole, model) => panic!("whole gave {whole:?}, and the model {model:?}"),
    };

    // The text of the copy reads back as the copy with its mark, and writes again as the same
    // text.
    let from: SocketAddr = "192.0.32.132:53".parse().expect("an address");
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_000_000);
    let marks = [
        CopyMark::Verified {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha384,
        },
        CopyMark::Verified {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha512,
        },
        CopyMark::Absent,
        CopyMark::Unsupported,
        CopyMark::Off,
    ];
    let mark = marks[usize::try_from(copy.serial().value()).unwrap_or_default() % marks.len()];
    let text = copy.to_text(from, at, at, mark);
    let (header, back) = RootRecords::read(id.clone(), &text).expect("the text of a copy reads");
    assert_eq!(back, copy);
    assert_eq!(header.mark(), Some(mark));
    assert_eq!(back.to_text(from, at, at, mark), text);

    let soa = copy
        .received()
        .find(|record| record.record_type() == RecordType::SOA)
        .expect("a copy holds its SOA")
        .clone();
    let mut model = Model {
        held: copy
            .received()
            .map(|record| (identity(record), record.clone()))
            .collect(),
        soa,
    };
    let mut fault = None;
    let mut differences = Vec::new();
    while differences.len() < 4 {
        let Some(next) = difference(&mut bytes, &model) else {
            break;
        };
        if fault.is_none() {
            let mut after = model.clone();
            match after.apply(differences.len(), &next) {
                Ok(()) => model = after,
                Err(found) => fault = Some(found),
            }
        }
        differences.push(next);
    }
    let applied = copy.apply(&differences);

    let stepped = differences
        .iter()
        .try_fold(copy.clone(), |held, difference| held.apply([difference]));
    match (&stepped, &applied) {
        (Ok(stepped), applied) => assert_eq!(Some(stepped), applied.as_ref().ok()),
        (Err(CopyApplyError::Refused(_)), Ok(_)) | (Err(_), Err(_)) => {}
        (Err(error), Ok(_)) => panic!("one step failed with {error}, and the run applied"),
    }

    match (fault, applied) {
        (Some(fault), Err(error)) => assert!(same(&fault, &error), "{fault:?} against {error}"),
        (Some(fault), Ok(_)) => panic!("the apply took the fault {fault:?}"),
        (None, applied) => match (RootRecords::whole(id, model.records()), applied) {
            (Ok(whole), Ok(applied)) => {
                assert_eq!(applied, whole);
                assert_eq!(
                    exact_all(applied.received()),
                    exact_all(model.held.values())
                );
            }
            (Err(refused), Err(CopyApplyError::Refused(error))) => assert_eq!(refused, error),
            (whole, applied) => panic!("the whole copy {whole:?} against {applied:?}"),
        },
    }
});
