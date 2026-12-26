//! The proof of the apex of the real root zone for its ZONEMD (steps 1 to 3 of RFC 8976 section 4),
//! with the trust anchors that this build holds.
//!
//! The file is the root zone as the root servers published it on 2026-12-09 (SOA serial
//! 2026120900), gzip, in `crates/zone/tests/data/zonemd/`. Its signatures run out two weeks on, so
//! each test fixes the clock inside the signatures of the file, and the file stays a test case
//! for good. No test reaches the network: the file is the only input. The digest of the zone, steps
//! 4 and 5, is tested over the same file in `zone`.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::Read;
use std::path::Path;
use std::time::{Duration, SystemTime};

use dns_proto::text::Word;
use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};
use flate2::read::GzDecoder;
use resolver::RootIndex;
use resolver::anchors::TrustAnchors;
use resolver::keys::Support;
use resolver::serial_time::SerialTime;
use resolver::signature::{CryptoBudget, CryptoLimits, Unverified};
use resolver::wall::Wall;
use resolver::zonemd::{ApexSets, ApexTrust, ZonemdDistrust, ZonemdTrust, authenticate_apex};

const ROOT_FILE: &str = "../zone/tests/data/zonemd/root-2026-12-09.zone.gz";

/// 2026-12-10 12:00:00 UTC: inside the signatures of every apex set of the file. The DNSKEY set
/// runs from 2026-11-30 to 2026-12-21, and the other sets from 2026-12-09 04:00 to 2026-12-22
/// 05:00.
const DAY: u64 = 1_796_904_000;
/// 2026-12-01 00:00:00 UTC: inside the signature of the DNSKEY set, before that of the others.
const BEFORE_THE_REST: u64 = 1_796_083_200;
/// 2027-01-15 00:00:00 UTC: past every signature of the file.
const AFTER: u64 = 1_799_971_200;
/// 2024-01-01 00:00:00 UTC: before KSK-2024 was valid, so the anchors hold KSK-2017 alone.
const BEFORE_KSK_2024: u64 = 1_704_067_200;

fn words_of(line: &str) -> Vec<Word> {
    line.split_ascii_whitespace()
        .map(|text| Word::new(text.to_owned(), false))
        .collect()
}

/// The records of the file, in its order. Its lines hold no quoted word, so a split at blanks is a
/// split into words.
fn root() -> Vec<Record<'static>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(ROOT_FILE);
    let file = std::fs::File::open(path).expect("the file of the root zone");
    let mut text = String::new();
    GzDecoder::new(file)
        .read_to_string(&mut text)
        .expect("a gzip file of text");
    let origin = Name::root();
    let mut records = Vec::new();
    for (at, line) in text.lines().enumerate() {
        let words = words_of(line);
        let [owner, ttl, class, rtype, data @ ..] = &words[..] else {
            panic!("line {}: an owner, a lifetime, a class and a type", at + 1);
        };
        assert_eq!(class.text(), "IN", "line {}", at + 1);
        let ttl = Ttl::new(ttl.text().parse().expect("a lifetime")).expect("a lifetime");
        let rtype = RecordType::parse(rtype.text()).expect("a type");
        let rdata = RData::from_text(rtype, data, &origin)
            .unwrap_or_else(|error| panic!("line {}: {error}", at + 1));
        records.push(Record::new(
            Name::from_text(owner.text()).expect("an owner"),
            Class::IN,
            ttl,
            rdata,
        ));
    }
    records
}

/// The index of the copy of the root that `records` hold, which builds the apex sets that the
/// server reads.
fn index_of(records: &[Record<'static>]) -> RootIndex {
    RootIndex::build(records).expect("a root that the index takes")
}

/// The built-in anchors at `seconds` since 1970.
fn anchors_at(seconds: u64) -> TrustAnchors {
    TrustAnchors::built_in(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds))
}

fn judge(
    sets: &ApexSets<'_>,
    anchors: &TrustAnchors,
    wall: Wall,
) -> Result<ZonemdTrust, ZonemdDistrust> {
    let mut budget = CryptoBudget::uncounted(CryptoLimits::default());
    authenticate_apex(
        sets,
        ApexTrust::Anchors(anchors),
        wall,
        Support::default(),
        &mut budget,
    )
}

fn checked(seconds: u64) -> Wall {
    Wall::Checked(SerialTime::from_unix(seconds))
}

/// The pin of the clock stands inside the signature of each apex set that the proof reads, as the
/// file holds it. A change of the file or of the pin shows here first.
#[test]
fn the_pinned_day_is_inside_the_signatures_of_the_file() {
    let records = root();
    let mut seen = 0;
    for record in &records {
        let RData::Rrsig(rrsig) = &record.rdata else {
            continue;
        };
        let covered = rrsig.type_covered();
        if record.name != Name::root()
            || !matches!(
                covered,
                RecordType::DNSKEY | RecordType::SOA | RecordType::ZONEMD | RecordType::NSEC
            )
        {
            continue;
        }
        let day = SerialTime::from_unix(DAY);
        let window = day.window(
            SerialTime::new(rrsig.signature_inception()),
            SerialTime::new(rrsig.signature_expiration()),
        );
        assert!(
            matches!(window, resolver::serial_time::Window::Open { .. }),
            "{covered}: {window:?}"
        );
        seen += 1;
    }
    assert_eq!(seen, 4);
}

/// The control: the root zone of the day is Secure with the built-in anchors of the day, under a
/// checked clock and under an unconfirmed one, and the keys that sign its DNSKEY set are a
/// built-in anchor.
#[test]
fn the_root_zone_is_secure_with_the_built_in_anchors() {
    let records = root();
    let index = index_of(&records);
    let sets = index.apex_sets();
    let anchors = anchors_at(DAY);
    // The key that signs the DNSKEY set of the file is a built-in anchor of the day.
    let signer = records
        .iter()
        .find_map(|record| match &record.rdata {
            RData::Rrsig(rrsig)
                if record.name == Name::root() && rrsig.type_covered() == RecordType::DNSKEY =>
            {
                Some(rrsig.key_tag())
            }
            _ => None,
        })
        .expect("the signature of the DNSKEY set");
    assert_eq!(signer, 38696);
    assert!(anchors.tags().contains(&signer), "{:?}", anchors.tags());
    for wall in [checked(DAY), Wall::Unconfirmed(SerialTime::from_unix(DAY))] {
        assert_eq!(
            judge(&sets, &anchors, wall),
            Ok(ZonemdTrust::Secure),
            "{wall:?}"
        );
    }
}

/// One NS record of a top-level domain changed does not touch an apex set, so the proof of the
/// apex still holds. The digest of the zone catches it: that is the test of `zone`.
#[test]
fn a_changed_ns_of_a_top_level_domain_leaves_the_proof_of_the_apex_alone() {
    let mut records = root();
    let owner = Name::from_text("aaa.").unwrap();
    let at = records
        .iter()
        .position(|record| record.name == owner && record.record_type() == RecordType::NS)
        .expect("an NS record of the domain");
    records[at].rdata =
        RData::from_text(RecordType::NS, &words_of("evil.nic.aaa."), &Name::root()).unwrap();
    let index = index_of(&records);
    assert_eq!(
        judge(&index.apex_sets(), &anchors_at(DAY), checked(DAY)),
        Ok(ZonemdTrust::Secure)
    );
}

/// The ZONEMD set taken out, its signatures too, and the NSEC of the apex left as it is: the
/// signed NSEC still names ZONEMD, so the copy is refused as missing, and not read as a zone
/// with no ZONEMD.
#[test]
fn the_root_zone_with_its_zonemd_taken_out_is_missing() {
    let records: Vec<Record<'static>> = root()
        .into_iter()
        .filter(|record| {
            let signed = matches!(
                &record.rdata,
                RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::ZONEMD
            );
            record.record_type() != RecordType::ZONEMD && !signed
        })
        .collect();
    let index = index_of(&records);
    let sets = index.apex_sets();
    assert!(sets.zonemd.is_none());
    assert_eq!(
        judge(&sets, &anchors_at(DAY), checked(DAY)),
        Err(ZonemdDistrust::Missing)
    );
}

/// Past the signatures of the file, a checked clock refuses each apex set that the proof reads,
/// the DNSKEY set first. An unconfirmed clock blames the clock. Before the signatures of the SOA
/// set, the DNSKEY set is valid and the SOA set is not yet.
#[test]
fn the_root_zone_fails_outside_its_signatures_and_the_clock_decides_the_blame() {
    let records = root();
    let index = index_of(&records);
    let sets = index.apex_sets();
    assert_eq!(
        judge(&sets, &anchors_at(AFTER), checked(AFTER)),
        Err(ZonemdDistrust::Signature {
            rtype: RecordType::DNSKEY,
            why: Unverified::Expired
        })
    );
    assert_eq!(
        judge(
            &sets,
            &anchors_at(AFTER),
            Wall::Unconfirmed(SerialTime::from_unix(AFTER))
        ),
        Err(ZonemdDistrust::Clock)
    );
    assert_eq!(
        judge(
            &sets,
            &anchors_at(BEFORE_THE_REST),
            checked(BEFORE_THE_REST)
        ),
        Err(ZonemdDistrust::Signature {
            rtype: RecordType::SOA,
            why: Unverified::NotYetValid
        })
    );
}

/// Anchors of a time before KSK-2024 hold KSK-2017 alone. The DNSKEY set of the file still holds
/// that key, but only KSK-2024 signs the set, and only a key that an anchor names may sign it: the
/// root zone is refused as a DNSKEY set with no signature by such a key.
#[test]
fn the_anchors_of_a_day_before_the_key_that_signs_the_zone_do_not_prove_it() {
    let records = root();
    let index = index_of(&records);
    let sets = index.apex_sets();
    let old = anchors_at(BEFORE_KSK_2024);
    assert_eq!(old.tags(), [20326]);
    assert_eq!(
        judge(&sets, &old, checked(DAY)),
        Err(ZonemdDistrust::Signature {
            rtype: RecordType::DNSKEY,
            why: Unverified::NoKey
        })
    );
}

/// A change of one octet in the apex SOA, in the ZONEMD set or in its digest fails the signature
/// of that set, and it names the set.
#[test]
fn a_change_in_a_signed_apex_set_fails_its_signature() {
    let anchors = anchors_at(DAY);

    let mut soa = root();
    for record in &mut soa {
        if let RData::Soa(data) = &mut record.rdata {
            data.serial = dns_proto::Serial::new(2_026_120_901);
        }
    }
    assert_eq!(
        judge(&index_of(&soa).apex_sets(), &anchors, checked(DAY)),
        Err(ZonemdDistrust::Signature {
            rtype: RecordType::SOA,
            why: Unverified::Invalid
        })
    );

    let mut zonemd = root();
    for record in &mut zonemd {
        if let RData::Zonemd(data) = &mut record.rdata {
            let mut digest = data.digest().to_vec();
            digest[0] ^= 0x01;
            *data = dns_proto::Zonemd::new(data.serial(), data.scheme(), data.algorithm(), digest);
        }
    }
    assert_eq!(
        judge(&index_of(&zonemd).apex_sets(), &anchors, checked(DAY)),
        Err(ZonemdDistrust::Signature {
            rtype: RecordType::ZONEMD,
            why: Unverified::Invalid
        })
    );
}
