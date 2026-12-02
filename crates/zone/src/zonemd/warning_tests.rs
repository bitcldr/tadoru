//! The tests of the three changes of records that hold a ZONEMD: the warning of a primary whose
//! apex ZONEMD does not match its records, the warning of a copy with mixed lifetimes, and the
//! promotion that drops each apex ZONEMD.

use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};

use super::{HashAlgorithm, hooks, simple_digest};
use crate::copy::Copy;
use crate::record_key;
use crate::warning::mixed_lifetimes;
use crate::{SerialScheme, Zone, ZoneId, ZoneWarning};

fn id() -> ZoneId {
    ZoneId::new("example").unwrap()
}

fn apex() -> Name<'static> {
    Name::from_text("example.").unwrap()
}

const BASE: &str = "$ORIGIN example.\n$TTL 3600\n\
@ IN SOA ns1 admin 2018031900 1800 900 604800 86400\n\
@ IN NS ns1\n\
ns1 IN A 203.0.113.63\n";

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

/// `BASE` and `more`, with an apex ZONEMD of the true SHA-384 digest of those records, and then
/// `after`, which is read after the digest was made.
fn with_zonemd(more: &str, after: &str) -> String {
    let text = format!("{BASE}{more}");
    let zone = Zone::read(id(), apex(), &text).unwrap();
    let digest = simple_digest(&apex(), zone.holds(), HashAlgorithm::Sha384);
    format!("{text}@ IN ZONEMD 2018031900 1 1 {}\n{after}", hex(&digest))
}

fn mismatches(zone: &Zone) -> usize {
    zone.warnings()
        .iter()
        .filter(|warning| matches!(warning, ZoneWarning::ZonemdMismatch { .. }))
        .count()
}

#[test]
fn a_zone_file_with_a_good_zonemd_loads_with_no_warning() {
    let text = with_zonemd("www IN A 192.0.2.1\n", "");
    hooks::take();
    let zone = Zone::read(id(), apex(), &text).unwrap();
    assert_eq!(zone.warnings(), &[], "the digest matches");
    assert_eq!(hooks::take().1, 1, "the read hashed the zone once");
}

#[test]
fn a_zone_file_with_a_stale_zonemd_gives_the_warning() {
    // The record of `www` changes after the digest was made, so the serial matches and the digest
    // does not.
    let text = with_zonemd("www IN A 192.0.2.1\n", "www IN A 192.0.2.2\n");
    let zone = Zone::read(id(), apex(), &text).unwrap();
    let [warning @ ZoneWarning::ZonemdMismatch { .. }] = zone.warnings() else {
        panic!("{:?}", zone.warnings());
    };
    assert_eq!(
        warning.to_string(),
        "zone example: the ZONEMD record of the zone does not match its records (the SHA-384 \
         digest of the zone does not match its ZONEMD record), and a secondary that verifies it \
         refuses the zone"
    );
    // The zone is served as written.
    assert_eq!(zone.records(), 6);
}

#[test]
fn a_zone_file_with_no_zonemd_spends_no_digest() {
    hooks::take();
    let zone = Zone::read(id(), apex(), BASE).unwrap();
    assert_eq!(zone.warnings(), &[]);
    assert_eq!(hooks::take(), (0, 0, 0));
}

#[test]
fn a_zonemd_of_a_private_pair_gives_no_warning() {
    let text = format!("{BASE}@ IN ZONEMD 2018031900 241 241 aabbccddaabbccddaabbccdd\n");
    let zone = Zone::read(id(), apex(), &text).unwrap();
    assert_eq!(zone.warnings(), &[]);
}

#[test]
fn an_update_of_a_stale_zone_gives_no_digest_and_no_warning() {
    let text = with_zonemd("www IN A 192.0.2.1\n", "www IN A 192.0.2.2\n");
    let zone = Zone::read(id(), apex(), &text).unwrap();
    assert_eq!(mismatches(&zone), 1);
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    apex().write(&mut bytes);
    bytes.extend_from_slice(&[0, 6, 0, 1]);
    Record::new(
        Name::from_text("new.example.").unwrap(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
    )
    .write(&mut bytes)
    .unwrap();
    let update = dns_proto::Update::parse(&bytes).unwrap();
    hooks::take();
    let applied = zone
        .update(
            &update,
            SerialScheme::default(),
            std::time::SystemTime::UNIX_EPOCH,
        )
        .unwrap();
    assert_eq!(applied.zone.records(), zone.records() + 1, "it applied");
    assert_eq!(hooks::take(), (0, 0, 0), "no digest");
    assert_eq!(mismatches(&applied.zone), 0, "no warning");
}

fn record(line: &str) -> Record<'static> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let [owner, ttl, "IN", rtype, data @ ..] = &words[..] else {
        panic!("{line}");
    };
    let rtype = RecordType::parse(rtype).unwrap();
    let data: Vec<dns_proto::text::Word> = data
        .iter()
        .map(|word| dns_proto::text::Word::new(*word, false))
        .collect();
    Record::new(
        Name::from_text(owner).unwrap(),
        Class::IN,
        Ttl::new(ttl.parse().unwrap()).unwrap(),
        RData::from_text(rtype, &data, &Name::root()).unwrap(),
    )
}

/// An RRSIG at `owner` that covers `covered`, at the lifetime `ttl`.
fn signature(owner: &str, ttl: u32, covered: RecordType, tag: u16) -> Record<'static> {
    let mut data = covered.value().to_be_bytes().to_vec();
    data.extend_from_slice(&[13, 2]);
    data.extend_from_slice(&300u32.to_be_bytes());
    data.extend_from_slice(&2_000_000_000u32.to_be_bytes());
    data.extend_from_slice(&1_000_000_000u32.to_be_bytes());
    data.extend_from_slice(&tag.to_be_bytes());
    data.extend_from_slice(&[0, 0xab]);
    Record::new(
        Name::from_text(owner).unwrap(),
        Class::IN,
        Ttl::new(ttl).unwrap(),
        RData::parse(&data, RecordType::RRSIG, 0..data.len())
            .unwrap()
            .into_owned(),
    )
}

const A_ZONEMD: &str = "example. 3600 IN ZONEMD 1 1 1 c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c";

/// The copy of `lines` and an apex ZONEMD record, whatever its digest: the copy verifies nothing.
fn copy_with_zonemd(lines: &[&str]) -> Copy {
    let mut all = lines.to_vec();
    all.push(A_ZONEMD);
    copy(&all)
}

/// `records` in the order of their identities, as a copy gives its records.
fn ordered(mut records: Vec<Record<'static>>) -> Vec<Record<'static>> {
    records.sort_by_key(record_key);
    records
}

fn mixed(copy: &Copy) -> Vec<&ZoneWarning> {
    copy.zone()
        .warnings()
        .iter()
        .filter(|warning| matches!(warning, ZoneWarning::MixedLifetimes { .. }))
        .collect()
}

fn copy(lines: &[&str]) -> Copy {
    let mut records = vec![
        record("example. 3600 IN SOA ns1.example. admin.example. 1 1800 900 604800 86400"),
        record("example. 3600 IN NS ns1.example."),
        record("ns1.example. 3600 IN A 203.0.113.63"),
    ];
    records.extend(lines.iter().map(|line| record(line)));
    Copy::whole(id(), apex(), records).unwrap()
}

#[test]
fn a_copy_with_a_set_at_two_lifetimes_gives_the_warning() {
    let copy = copy_with_zonemd(&[
        "www.example. 300 IN A 192.0.2.1",
        "www.example. 60 IN A 192.0.2.2",
    ]);
    let [warning @ ZoneWarning::MixedLifetimes { .. }] = copy.zone().warnings() else {
        panic!("{:?}", copy.zone().warnings());
    };
    assert_eq!(
        warning.to_string(),
        "zone example holds a set of A records at www.example. with mixed lifetimes, and a \
         secondary of this server that verifies ZONEMD refuses the copy that it sends"
    );
}

#[test]
fn a_copy_with_each_set_at_one_lifetime_gives_no_warning() {
    // Two sets at one owner at two lifetimes are two sets.
    let two_sets = copy_with_zonemd(&[
        "www.example. 300 IN A 192.0.2.1",
        "www.example. 60 IN TXT x",
    ]);
    assert_eq!(mixed(&two_sets), Vec::<&ZoneWarning>::new());
    // A record sent twice is one record, so it makes no second lifetime.
    let twice = copy_with_zonemd(&[
        "www.example. 300 IN A 192.0.2.1",
        "www.example. 60 IN A 192.0.2.1",
    ]);
    assert_eq!(mixed(&twice), Vec::<&ZoneWarning>::new());
}

#[test]
fn a_copy_with_no_apex_zonemd_gives_no_warning_of_mixed_lifetimes() {
    let lines = [
        "www.example. 300 IN A 192.0.2.1",
        "www.example. 60 IN A 192.0.2.2",
    ];
    assert_eq!(mixed(&copy(&lines)), Vec::<&ZoneWarning>::new());
    // A ZONEMD below the apex is no apex ZONEMD.
    let below = copy(&[
        lines[0],
        lines[1],
        &A_ZONEMD.replace("example. 3600", "sub.example. 3600"),
    ]);
    assert_eq!(mixed(&below), Vec::<&ZoneWarning>::new());
    assert_eq!(mixed(&copy_with_zonemd(&lines)).len(), 1);
}

#[test]
fn the_mixed_sets_past_the_bound_are_counted_in_the_last_warning() {
    let lines: Vec<String> = (0..Copy::MAX_WARNINGS + 5)
        .flat_map(|n| {
            [
                format!("h{n}.example. 300 IN A 192.0.2.1"),
                format!("h{n}.example. 60 IN A 192.0.2.2"),
            ]
        })
        .collect();
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    let copy = copy_with_zonemd(&lines);
    let warnings = copy.zone().warnings();
    assert_eq!(warnings.len(), Copy::MAX_WARNINGS + 1);
    assert!(matches!(
        warnings.last(),
        Some(ZoneWarning::More { count: 5, .. })
    ));
}

#[test]
fn a_set_and_its_signatures_at_two_lifetimes_give_no_warning() {
    let records = ordered(vec![
        record("www.example. 60 IN A 192.0.2.1"),
        signature("www.example.", 300, RecordType::A, 1),
    ]);
    assert_eq!(mixed_lifetimes(&records), vec![]);
}

#[test]
fn a_copy_keeps_the_lifetime_of_each_set_of_signatures() {
    let records = [
        signature("www.example.", 300, RecordType::A, 1),
        signature("www.example.", 60, RecordType::TXT, 1),
    ];
    let kept: Vec<u32> = crate::copy::lowered(records.iter())
        .iter()
        .map(|record| record.ttl.seconds())
        .collect();
    assert_eq!(kept, vec![300, 60]);
}

#[test]
fn the_read_of_a_check_makes_no_digest() {
    let text = with_zonemd("www IN A 192.0.2.1\n", "www IN A 192.0.2.2\n");
    hooks::take();
    let zone = Zone::read_unwarned(id(), apex(), &text).unwrap();
    assert_eq!(hooks::take(), (0, 0, 0), "no form, no hash");
    assert_eq!(hooks::take_scanned(), 0);
    assert_eq!(zone.warnings(), &[]);
    Zone::read(id(), apex(), &text).unwrap();
    assert_eq!(hooks::take().1, 1, "the read makes the digest");
}

#[test]
fn the_look_at_the_apex_runs_no_scan_for_a_zone_with_no_zonemd() {
    hooks::take_scanned();
    Zone::read(id(), apex(), BASE).unwrap();
    assert_eq!(hooks::take_scanned(), 0);
    Zone::read(id(), apex(), &with_zonemd("", "")).unwrap();
    assert_eq!(hooks::take_scanned(), 1);
}

#[test]
fn the_signatures_of_one_owner_at_two_lifetimes_are_two_sets_and_give_no_warning() {
    let records = ordered(vec![
        signature("www.example.", 300, RecordType::A, 1),
        signature("www.example.", 60, RecordType::TXT, 1),
        record("www.example. 300 IN A 192.0.2.1"),
        record("www.example. 60 IN TXT x"),
    ]);
    assert_eq!(mixed_lifetimes(&records), vec![]);
}

#[test]
fn the_signatures_of_one_covered_type_at_two_lifetimes_give_the_warning() {
    let records = ordered(vec![
        signature("www.example.", 300, RecordType::A, 1),
        signature("WWW.example.", 60, RecordType::A, 2),
        signature("www.example.", 60, RecordType::TXT, 1),
        record("www.example. 60 IN A 192.0.2.1"),
    ]);
    let found = mixed_lifetimes(&records);
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].1, found[0].2), (RecordType::A, true));
}

#[test]
fn the_promotion_of_a_copy_with_a_zonemd_writes_none() {
    let copy = copy(&[
        "example. 3600 IN ZONEMD 1 1 1 c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c",
        "example. 3600 IN ZONEMD 1 241 241 aabbccddaabbccddaabbccdd",
        "sub.example. 3600 IN ZONEMD 1 1 1 c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c",
    ]);
    let before = copy.zone().export();
    assert_eq!(before.matches("ZONEMD").count(), 3);
    let promoted = copy.zone().without_apex_zonemd().unwrap();
    let text = promoted.export();
    assert_eq!(text.matches("ZONEMD").count(), 1, "{text}");
    assert!(
        promoted
            .holds()
            .filter(|record| record.record_type() == RecordType::ZONEMD)
            .all(|record| record.name != apex()),
        "no apex ZONEMD"
    );
    assert_eq!(promoted.records(), copy.zone().records() - 2);
    // The text reads back as a zone with no apex ZONEMD, so the primary loads it with no warning.
    let read = Zone::read(id(), apex(), &text).unwrap();
    assert_eq!(read.warnings(), &[]);
}
