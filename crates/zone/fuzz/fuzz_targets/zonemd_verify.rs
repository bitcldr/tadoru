//! Fuzz the ZONEMD verification of a zone (RFC 8976 section 4, steps 4 and 5): drawn records and
//! drawn apex ZONEMD records in, and never a panic.
//!
//! A secondary loads a copy only where its verification passes, so a fault of the verification
//! either loads a copy that its publisher did not make or refuses a good one. The target builds a
//! zone from the input, adds an apex ZONEMD of each drawn pair of a scheme and an algorithm, with
//! the true digest or a drawn flaw, and holds `zone::zonemd::verify` to a model of the rules.
//!
//! The input is bytes that the target reads one at a time, and an input that runs out ends there.
//!
//! - A byte of flags. 0x01 leaves the SOA out. 0x02 adds a second SOA with another refresh
//!   field. 0x04 adds the SOA again at the lifetime 60, with its owner in capitals, which is the
//!   same SOA. The rest of the bits shape the second order of the records, below.
//! - A byte that the serial of the SOA adds to 2018031900.
//! - A byte of the count of drawn records, mod 8, and each record: a byte of its owner of
//!   `OWNERS`, a byte of its kind and a byte of its value. The kinds are A, AAAA, TXT, MX, an A at
//!   the lifetime 60, and a ZONEMD of the pair 1 1 whose digest is the value 48 times. At the apex
//!   that ZONEMD is a candidate of the verification too.
//! - A byte of the count of apex ZONEMD records, mod 6, and each record: a byte of its pair of
//!   `PAIRS` and a byte of its flaw. The low three bits are its kind: none, one octet of the
//!   digest changed, the serial ahead by one, one octet less, one octet more, data of fewer than 6
//!   octets, a digest of 12 octets of the byte, and none again. The bits above them are the place
//!   of the changed octet, mod the length of the digest, or the octets of the short data, mod 6.
//!   A record with no flaw holds the true digest of the zone by the algorithm of its pair, or by
//!   SHA-384 where this build does not support the algorithm.
//! - A byte of the rotation of the second order.
//!
//! What this target holds:
//!
//! - The outcome is the one of the model: the SOA first, then the candidates, each data once, in
//!   the order of their octets, each through its pair, its count, its serial, its length and its
//!   digest, the first one that verifies or else the first failure, or the pairs that this build
//!   does not support, at most eight, in ascending order.
//! - The outcome stays for another order of the records, reversed where flag 0x08 is set and
//!   rotated by the last byte, with each owner in capitals where flag 0x10 is set, and with each
//!   apex ZONEMD twice, at another lifetime, where flag 0x20 is set.
//! - Where the outcome is `Verified`, an apex record of that pair holds the digest of the zone by
//!   `simple_digest`.
//! - Where `Copy::whole` takes the records, `Copy::verify_zonemd` gives the same outcome.
//!
//! The seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.

#![no_main]

use std::collections::BTreeSet;

use libfuzzer_sys::fuzz_target;

use dns_proto::text::Word;
use dns_proto::{Class, Name, RData, Record, RecordType, Serial, Ttl};
use zone::ZoneId;
use zone::copy::Copy;
use zone::zonemd::{HashAlgorithm, Scheme, ZonemdFailure, ZonemdOutcome, simple_digest, verify};

/// The owners of a drawn record: the apex, names below it, one in capitals, and a name outside
/// the zone.
const OWNERS: [&str; 7] = [
    "example.",
    "www.example.",
    "WWW.Example.",
    "sub.example.",
    "a.sub.example.",
    "ns1.example.",
    "outside.test.",
];

/// The pairs of an apex ZONEMD: SHA-384 and SHA-512 by SIMPLE, a private algorithm, a private
/// scheme, the reserved scheme 0, the reserved algorithm 0, and the reserved 255 of both.
const PAIRS: [(u8, u8); 7] = [
    (1, 1),
    (1, 2),
    (1, 240),
    (241, 1),
    (0, 1),
    (1, 0),
    (255, 255),
];

/// The first serial of the SOA.
const SERIAL: u32 = 2_018_031_900;

struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn next(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }
}

fn apex() -> Name<'static> {
    Name::from_text("example.").expect("the apex")
}

/// The record of the owner, the lifetime, the type and the bare words of its data.
fn record(owner: &str, ttl: u32, rtype: RecordType, data: &[&str]) -> Record<'static> {
    let words: Vec<Word> = data.iter().map(|word| Word::new(*word, false)).collect();
    with_words(owner, ttl, rtype, &words)
}

fn with_words(owner: &str, ttl: u32, rtype: RecordType, words: &[Word]) -> Record<'static> {
    Record::new(
        Name::from_text(owner).expect("an owner"),
        Class::IN,
        Ttl::new(ttl).expect("a lifetime"),
        RData::from_text(rtype, words, &apex()).expect("the data of a drawn record"),
    )
}

fn soa(owner: &str, ttl: u32, serial: u32, refresh: u32) -> Record<'static> {
    let (serial, refresh) = (serial.to_string(), refresh.to_string());
    let data = [
        "ns1.example.",
        "admin.example.",
        &serial,
        &refresh,
        "900",
        "604800",
        "86400",
    ];
    record(owner, ttl, RecordType::SOA, &data)
}

fn zonemd(owner: &Name<'static>, ttl: u32, data: &[u8]) -> Record<'static> {
    let rdata = RData::parse(data, RecordType::ZONEMD, 0..data.len())
        .expect("the data of a ZONEMD")
        .into_owned();
    Record::new(
        owner.clone(),
        Class::IN,
        Ttl::new(ttl).expect("a lifetime"),
        rdata,
    )
}

/// The wire data of a ZONEMD record.
fn zonemd_data(serial: u32, (scheme, algorithm): (u8, u8), digest: &[u8]) -> Vec<u8> {
    let mut data = serial.to_be_bytes().to_vec();
    data.extend_from_slice(&[scheme, algorithm]);
    data.extend_from_slice(digest);
    data
}

/// The data of a record in canonical form, or as written where it has none.
fn canonical(rdata: &RData<'_>) -> Vec<u8> {
    let mut data = Vec::new();
    if rdata.write_canonical(&mut data).is_err() {
        data.clear();
        rdata.write(&mut data);
    }
    data
}

/// `name` with each ASCII letter in capitals.
fn upper(name: &Name<'_>) -> Name<'static> {
    Name::from_text(&name.to_string().to_ascii_uppercase()).expect("a name in capitals")
}

/// The rules of the verification, written apart from the code under test, over sets of octets.
fn model(records: &[Record<'static>]) -> ZonemdOutcome {
    let apex = apex();
    let at_apex = |rtype: RecordType| -> BTreeSet<Vec<u8>> {
        records
            .iter()
            .filter(|record| record.name == apex && record.record_type() == rtype)
            .map(|record| canonical(&record.rdata))
            .collect()
    };
    let soas = at_apex(RecordType::SOA);
    if soas.len() != 1 {
        return ZonemdOutcome::Failed(ZonemdFailure::NoSoa { count: soas.len() });
    }
    let serial = records
        .iter()
        .find_map(|record| match &record.rdata {
            RData::Soa(soa) if record.name == apex => Some(soa.serial),
            _ => None,
        })
        .expect("the serial of the one SOA");
    let candidates = at_apex(RecordType::ZONEMD);
    if candidates.is_empty() {
        return ZonemdOutcome::Absent;
    }
    let mut first = None;
    let mut unsupported = BTreeSet::new();
    for data in &candidates {
        if data.len() < 6 {
            first.get_or_insert(ZonemdFailure::Malformed { octets: data.len() });
            continue;
        }
        let pair = (data[4], data[5]);
        let (Some(scheme), Some(algorithm)) = (
            Scheme::from_value(pair.0),
            HashAlgorithm::from_value(pair.1),
        ) else {
            unsupported.insert(pair);
            continue;
        };
        let held = candidates
            .iter()
            .filter(|other| other.len() >= 6 && (other[4], other[5]) == pair)
            .count();
        let zonemd = Serial::new(u32::from_be_bytes([data[0], data[1], data[2], data[3]]));
        let digest = &data[6..];
        let failure = if held > 1 {
            ZonemdFailure::Twice { scheme, algorithm }
        } else if zonemd != serial {
            ZonemdFailure::Serial {
                zonemd,
                soa: serial,
            }
        } else if digest.len() != algorithm.digest_len() {
            ZonemdFailure::Length {
                algorithm,
                octets: digest.len(),
            }
        } else if simple_digest(&apex, records, algorithm) == digest {
            return ZonemdOutcome::Verified { scheme, algorithm };
        } else {
            ZonemdFailure::Digest { scheme, algorithm }
        };
        first.get_or_insert(failure);
    }
    match first {
        Some(failure) => ZonemdOutcome::Failed(failure),
        None => ZonemdOutcome::Unsupported {
            pairs: unsupported
                .into_iter()
                .take(ZonemdOutcome::MAX_PAIRS)
                .collect(),
        },
    }
}

fuzz_target!(|data: &[u8]| {
    let mut bytes = Bytes(data);
    let apex = apex();
    let flags = bytes.next().unwrap_or(0);
    let serial = SERIAL + u32::from(bytes.next().unwrap_or(0));
    let mut records = vec![
        record("example.", 3600, RecordType::NS, &["ns1.example."]),
        record("ns1.example.", 3600, RecordType::A, &["192.0.2.1"]),
    ];
    if flags & 0x01 == 0 {
        records.push(soa("example.", 86400, serial, 1800));
    }
    if flags & 0x02 != 0 {
        records.push(soa("example.", 86400, serial, 1801));
    }
    if flags & 0x04 != 0 {
        records.push(soa("EXAMPLE.", 60, serial, 1800));
    }
    for _ in 0..bytes.next().unwrap_or(0) % 8 {
        let (Some(owner), Some(kind), Some(value)) = (bytes.next(), bytes.next(), bytes.next())
        else {
            break;
        };
        let owner = OWNERS[usize::from(owner) % OWNERS.len()];
        records.push(match kind % 6 {
            0 => record(owner, 3600, RecordType::A, &[&format!("192.0.2.{value}")]),
            1 => record(
                owner,
                3600,
                RecordType::AAAA,
                &[&format!("2001:db8::{value:x}")],
            ),
            2 => with_words(
                owner,
                3600,
                RecordType::TXT,
                &[Word::new(format!("t{value}"), true)],
            ),
            3 => record(
                owner,
                3600,
                RecordType::MX,
                &[&value.to_string(), "mail.example."],
            ),
            4 => record(owner, 60, RecordType::A, &[&format!("192.0.2.{value}")]),
            _ => zonemd(
                &Name::from_text(owner).expect("an owner"),
                3600,
                &zonemd_data(serial, (1, 1), &[value; 48]),
            ),
        });
    }
    let mut added = Vec::new();
    for _ in 0..bytes.next().unwrap_or(0) % 6 {
        let (Some(pair), Some(flaw)) = (bytes.next(), bytes.next()) else {
            break;
        };
        let pair = PAIRS[usize::from(pair) % PAIRS.len()];
        let algorithm = HashAlgorithm::from_value(pair.1).unwrap_or(HashAlgorithm::Sha384);
        let mut digest = simple_digest(&apex, &records, algorithm);
        let mut serial = serial;
        match flaw & 0x07 {
            0 | 7 => {}
            1 => {
                let at = usize::from(flaw >> 3) % digest.len();
                digest[at] ^= 0x01;
            }
            2 => serial = serial.wrapping_add(1),
            3 => {
                digest.pop();
            }
            4 => digest.push(0),
            5 => {
                let data = zonemd_data(serial, pair, &digest);
                added.push(data[..usize::from(flaw >> 3) % 6].to_vec());
                continue;
            }
            _ => digest = vec![flaw; 12],
        }
        added.push(zonemd_data(serial, pair, &digest));
    }
    let rotation = usize::from(bytes.next().unwrap_or(0));
    records.extend(added.iter().map(|data| zonemd(&apex, 86400, data)));

    let outcome = verify(&apex, &records);
    assert_eq!(outcome, model(&records), "the outcome of the model");

    let mut other = records.clone();
    if flags & 0x08 != 0 {
        other.reverse();
    }
    let len = other.len();
    other.rotate_left(rotation % len);
    if flags & 0x10 != 0 {
        for record in &mut other {
            record.name = upper(&record.name);
        }
    }
    if flags & 0x20 != 0 {
        other.extend(added.iter().map(|data| zonemd(&upper(&apex), 60, data)));
    }
    assert_eq!(
        verify(&apex, &other),
        outcome,
        "the outcome of another order"
    );

    if let ZonemdOutcome::Verified { algorithm, .. } = outcome {
        let digest = simple_digest(&apex, &records, algorithm);
        let held = records.iter().any(|record| match &record.rdata {
            RData::Zonemd(zonemd) => {
                record.name == apex
                    && zonemd.algorithm() == algorithm.value()
                    && zonemd.digest() == digest.as_slice()
            }
            _ => false,
        });
        assert!(held, "a verified zone holds its digest at the apex");
    }

    if let Ok(copy) = Copy::whole(ZoneId::new("example").expect("an id"), apex, records) {
        assert_eq!(copy.verify_zonemd(), outcome, "the outcome of the copy");
    }
});
