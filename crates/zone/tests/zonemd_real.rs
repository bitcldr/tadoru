//! ZONEMD over a real zone: the root zone file of 2026-12-09, as the root servers publish it
//! (SOA serial 2026120900), kept as gzip in `tests/data/zonemd/`.
//!
//! The file holds one record on each line, with every name in full. The test reader below splits
//! a line into its words and reads the data with `RData::from_text`, as the reader of
//! `zonemd_vectors.rs` does. These tests judge the digest alone (steps 4 and 5 of RFC 8976
//! section 4). The proof of the signatures against the trust anchors is the part of `resolver`,
//! which has its own test over the same file. No test here reaches the network: the file is the
//! only input.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::Read;
use std::path::Path;

use dns_proto::text::Word;
use dns_proto::{Class, Name, RData, Record, RecordType, Serial, Ttl};
use flate2::read::GzDecoder;
use zone::zonemd::{HashAlgorithm, Scheme, ZonemdFailure, ZonemdOutcome, simple_digest, verify};

/// The file of the root, gzip, in the repository.
const ROOT_FILE: &str = "tests/data/zonemd/root-2026-12-09.zone.gz";
/// Its SOA serial, which its apex ZONEMD names too.
const ROOT_SERIAL: u32 = 2_026_120_900;

fn path_of_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(ROOT_FILE)
}

/// The words of one line: a quoted word keeps its escapes and loses its quotes, and a bare word
/// ends at a blank.
fn words_of(line: &str) -> Vec<Word> {
    let mut words = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&first) = chars.peek() {
        if first.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        let quoted = first == '"';
        if quoted {
            chars.next();
        }
        let mut text = String::new();
        while let Some(char) = chars.next() {
            match char {
                '"' if quoted => break,
                '\\' => {
                    text.push(char);
                    text.extend(chars.next());
                }
                blank if !quoted && blank.is_ascii_whitespace() => break,
                other => text.push(other),
            }
        }
        words.push(Word::new(text, quoted));
    }
    words
}

/// The text of the root file, unpacked.
fn root_text() -> String {
    let file = std::fs::File::open(path_of_root()).expect("the file of the root zone");
    let mut text = String::new();
    GzDecoder::new(file)
        .read_to_string(&mut text)
        .expect("a gzip file of text");
    text
}

/// The records of the root file, in the order of the file.
fn root() -> Vec<Record<'static>> {
    let text = root_text();
    let origin = Name::root();
    let mut records = Vec::new();
    for (at, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with(';') {
            continue;
        }
        let words = words_of(line);
        let [owner, ttl, class, rtype, data @ ..] = &words[..] else {
            panic!("line {}: an owner, a lifetime, a class and a type", at + 1);
        };
        assert_eq!(class.text(), "IN", "line {}", at + 1);
        let owner = Name::from_text(owner.text()).expect("an owner");
        let ttl = Ttl::new(ttl.text().parse().expect("a lifetime")).expect("a lifetime");
        let rtype = RecordType::parse(rtype.text()).expect("a type");
        let rdata = RData::from_text(rtype, data, &origin)
            .unwrap_or_else(|error| panic!("line {}: {error}", at + 1));
        records.push(Record::new(owner, Class::IN, ttl, rdata));
    }
    records
}

fn count(records: &[Record<'_>], rtype: RecordType) -> usize {
    records
        .iter()
        .filter(|record| record.record_type() == rtype)
        .count()
}

fn sha384() -> ZonemdOutcome {
    ZonemdOutcome::Verified {
        scheme: Scheme::Simple,
        algorithm: HashAlgorithm::Sha384,
    }
}

fn wrong_digest() -> ZonemdOutcome {
    ZonemdOutcome::Failed(ZonemdFailure::Digest {
        scheme: Scheme::Simple,
        algorithm: HashAlgorithm::Sha384,
    })
}

/// The first NS record of the top-level domain `tld`, as the place of a change.
fn first_ns_of(records: &[Record<'static>], tld: &str) -> usize {
    let owner = Name::from_text(tld).unwrap();
    records
        .iter()
        .position(|record| record.name == owner && record.record_type() == RecordType::NS)
        .expect("an NS record of the domain")
}

/// The file reads whole, with the counts that it held on the day, and its apex holds the SOA and
/// the ZONEMD of the same serial, by SIMPLE and SHA-384.
#[test]
fn the_root_file_reads_with_its_soa_and_its_zonemd() {
    let records = root();
    assert_eq!(records.len(), 24_904);
    for (rtype, expected) in [
        (RecordType::SOA, 1),
        (RecordType::ZONEMD, 1),
        (RecordType::DNSKEY, 3),
        (RecordType::NSEC, 1436),
        (RecordType::DS, 1555),
        (RecordType::NS, 7565),
        (RecordType::RRSIG, 2791),
    ] {
        assert_eq!(count(&records, rtype), expected, "{rtype}");
    }
    let soa = records
        .iter()
        .find_map(|record| match &record.rdata {
            RData::Soa(soa) => Some(soa.serial),
            _ => None,
        })
        .expect("the SOA record");
    assert_eq!(soa, Serial::new(ROOT_SERIAL));
    let apex = records
        .iter()
        .find_map(|record| match &record.rdata {
            RData::Zonemd(zonemd) => Some((record.name.clone(), zonemd.clone())),
            _ => None,
        })
        .expect("the ZONEMD record");
    assert_eq!(apex.0, Name::root());
    assert_eq!(apex.1.serial(), Serial::new(ROOT_SERIAL));
    assert_eq!((apex.1.scheme(), apex.1.algorithm()), (1, 1));
    assert_eq!(apex.1.digest().len(), 48);
}

/// The root zone of the day verifies by SIMPLE and SHA-384, and the digest that this crate
/// computes is the octets of the ZONEMD record. The check does not hold one value for good: it
/// reads the record of the file, so it fails if the file or the digest function changes.
#[test]
fn the_root_zone_verifies_and_the_digest_is_the_one_of_its_record() {
    let records = root();
    assert_eq!(verify(&Name::root(), &records), sha384());
    let record = records
        .iter()
        .find_map(|record| match &record.rdata {
            RData::Zonemd(zonemd) => Some(zonemd.digest().to_vec()),
            _ => None,
        })
        .expect("the ZONEMD record");
    assert_eq!(
        simple_digest(&Name::root(), &records, HashAlgorithm::Sha384),
        record
    );
}

/// The digest stays for what is no change of the zone: the records in the reverse order, a
/// record twice, and the case of an owner.
#[test]
fn the_root_zone_verifies_in_another_order_and_with_a_duplicate_and_another_case() {
    let mut records = root();
    records.reverse();
    assert_eq!(verify(&Name::root(), &records), sha384());
    let again = records[100].clone();
    records.push(again);
    assert_eq!(verify(&Name::root(), &records), sha384());
    let at = first_ns_of(&records, "aaa.");
    records[at].name = Name::from_text("AaA.").unwrap();
    assert_eq!(verify(&Name::root(), &records), sha384());
}

/// One NS record of one top-level domain changed: the digest fails, and it names the pair of the
/// record. The change of the NS data, of one glue address and of one DS record each fail alone,
/// and so does a record taken out and a record added.
#[test]
fn a_change_of_one_record_of_a_top_level_domain_fails_by_the_digest() {
    let base = root();
    let at = first_ns_of(&base, "aaa.");

    let mut changed = base.clone();
    changed[at].rdata =
        RData::from_text(RecordType::NS, &words_of("evil.nic.aaa."), &Name::root()).unwrap();
    assert_eq!(verify(&Name::root(), &changed), wrong_digest());

    let mut removed = base.clone();
    removed.remove(at);
    assert_eq!(verify(&Name::root(), &removed), wrong_digest());

    let mut added = base.clone();
    let mut extra = base[at].clone();
    extra.rdata =
        RData::from_text(RecordType::NS, &words_of("extra.nic.aaa."), &Name::root()).unwrap();
    added.push(extra);
    assert_eq!(verify(&Name::root(), &added), wrong_digest());

    let glue = base
        .iter()
        .position(|record| record.record_type() == RecordType::A)
        .expect("an address record");
    let mut address = base.clone();
    address[glue].rdata =
        RData::from_text(RecordType::A, &words_of("203.0.113.9"), &Name::root()).unwrap();
    assert_eq!(verify(&Name::root(), &address), wrong_digest());

    let ds = base
        .iter()
        .position(|record| record.record_type() == RecordType::DS)
        .expect("a DS record");
    let mut without_ds = base.clone();
    without_ds.remove(ds);
    assert_eq!(verify(&Name::root(), &without_ds), wrong_digest());
}

/// The ZONEMD record taken out: the digest check finds no record, and says `Absent`. That is not a
/// pass: the apex NSEC of the file still names ZONEMD, which the proof of the apex in `resolver`
/// refuses as missing (the test of that crate over this file). No path that loads a copy runs that
/// proof yet, so this test holds the data that it reads, and no load.
#[test]
fn the_root_zone_with_its_zonemd_taken_out_is_absent_and_its_nsec_still_names_it() {
    let records: Vec<Record<'static>> = root()
        .into_iter()
        .filter(|record| record.record_type() != RecordType::ZONEMD)
        .collect();
    assert_eq!(verify(&Name::root(), &records), ZonemdOutcome::Absent);
    let nsec = records
        .iter()
        .find_map(|record| match &record.rdata {
            RData::Nsec(nsec) if record.name == Name::root() => Some(nsec.clone()),
            _ => None,
        })
        .expect("the NSEC record of the apex");
    assert!(nsec.type_bit_maps.contains(RecordType::ZONEMD));
}
