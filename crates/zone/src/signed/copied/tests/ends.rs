//! The end of the first set of a copy whose last good signature ends.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::*;
use crate::fixtures::set_times;

const NOW: u64 = 1_790_000_000;
const DAY: u64 = 24 * 3_600;
const CIRCLE: u64 = 1 << 32;

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// The field for `seconds`, the low half of it.
fn field(seconds: u64) -> u32 {
    (seconds % CIRCLE) as u32
}

/// The records of a copy whose signatures all have the times `all`, but the one over the A set of `www`,
/// which has the times `one`.
fn records(all: (u64, u64), one: (u64, u64)) -> Records {
    let mut records = signed_copy(&zone(SOURCE), &[CopyChain::Nsec], 1);
    set_times(&mut records, |record| {
        let is_one = is_over(record, RecordType::A) && record.name == name("www.example.test");
        let (first, last) = if is_one { one } else { all };
        Some((field(first), field(last)))
    });
    records
}

/// The end and the lifetime in seconds of the signature that `copy` gives, seen at `now`.
fn end(copy: &Copy, now: u64) -> Option<(u64, u64)> {
    let end = copy.zone().copy_signatures_end(at(now))?;
    let since = end.at.duration_since(UNIX_EPOCH).expect("after 1970");
    Some((since.as_secs(), end.lifetime.as_secs()))
}

/// The end of the set that is first counts, and the lifetime of its signature, wherever the set stands in
/// the zone. Break: the last end in place of the first one.
#[test]
fn the_set_that_ends_first_gives_the_end() {
    let all = (NOW - DAY, NOW + 13 * DAY);
    let sooner = copy_of(records(all, (NOW - 2 * DAY, NOW + 5 * DAY))).expect("a copy");
    assert_eq!(end(&sooner, NOW), Some((NOW + 5 * DAY, 7 * DAY)));
    let later = copy_of(records(all, (NOW - DAY, NOW + 20 * DAY))).expect("a copy");
    assert_eq!(end(&later, NOW), Some((NOW + 13 * DAY, 14 * DAY)));
    // It stays at its moment while the clock goes on, also past it, and through the file.
    assert_eq!(end(&sooner, NOW + 9 * DAY), Some((NOW + 5 * DAY, 7 * DAY)));
    assert_eq!(end(&read_back(&sooner), NOW), end(&sooner, NOW));
    // A stop loses the records and not the end.
    let stopped = sooner.into_zone().with_stopped(Arc::from("a reason"));
    let stopped = stopped.copy_signatures_end(at(NOW)).expect("an end");
    assert_eq!(stopped.at, at(NOW + 5 * DAY));
}

/// The fields turn in 2106, so the smaller number can be the later time. Break: the fields compared as
/// numbers.
#[test]
fn the_ends_have_the_order_of_their_circle() {
    let turn = CIRCLE - DAY;
    let all = (turn - DAY, CIRCLE + 5 * DAY);
    let copy = copy_of(records(all, (turn - DAY, CIRCLE - 60))).expect("a copy");
    assert_eq!(end(&copy, turn), Some((CIRCLE - 60, 2 * DAY - 60)));
    let copy = copy_of(records((turn - DAY, CIRCLE - 60), all)).expect("a copy");
    assert_eq!(end(&copy, turn), Some((CIRCLE - 60, 2 * DAY - 60)));
    let copy = copy_of(records(all, all)).expect("a copy");
    assert_eq!(end(&copy, turn), Some((CIRCLE + 5 * DAY, 7 * DAY)));
}

/// A signature whose expiration is not ahead of its inception is good at no time, so it ended at the
/// earlier of the two. Break: its expiration alone, which can be far ahead.
#[test]
fn a_signature_that_is_never_good_ended() {
    let all = (NOW - DAY, NOW + 13 * DAY);
    for one in [
        (NOW + 9 * DAY, NOW - 3 * DAY),
        (NOW - 3 * DAY, NOW - 3 * DAY),
        (NOW - 3 * DAY, NOW - 3 * DAY + CIRCLE / 2),
    ] {
        let copy = copy_of(records(all, one)).expect("a copy");
        assert_eq!(end(&copy, NOW), Some((NOW - 3 * DAY, 0)), "{one:?}");
    }
}

/// A signature that no validator uses has no end that counts. Break: every RRSIG record read.
#[test]
fn a_signature_that_no_validator_uses_does_not_count() {
    let all = (NOW - DAY, NOW + 13 * DAY);
    let mut records = records(all, (NOW - DAY, NOW + DAY));
    let www = "www.example.test";
    change_signature(&mut records, www, RecordType::A, |rrsig| {
        (rrsig.labels(), name("test"), rrsig.signature().to_vec())
    });
    let copy = copy_of(records).expect("a copy");
    assert_eq!(end(&copy, NOW), Some((NOW + 13 * DAY, 14 * DAY)));
}

/// Only a copy with signatures has an end, and a clock before 1970 has no answer.
#[test]
fn a_zone_with_no_signed_copy_has_no_end() {
    let source = zone(SOURCE);
    assert_eq!(source.copy_signatures_end(at(NOW)), None);
    let plain = Copy::whole_signed(
        id(),
        name("example.test"),
        source.holds().cloned().collect(),
    );
    assert_eq!(end(&plain.expect("a copy"), NOW), None);
    let all = (NOW - DAY, NOW + DAY);
    let copy = copy_of(records(all, all)).expect("a copy");
    let before = UNIX_EPOCH - Duration::from_secs(1);
    assert_eq!(copy.zone().copy_signatures_end(before), None);
}

/// `records` with a second signature over the set of `covered` at `at`, a copy of the one there with
/// the key tag `tag` and the times `times`.
fn second(
    mut records: Records,
    at: &str,
    covered: RecordType,
    tag: u16,
    times: (u64, u64),
) -> Records {
    let over = |record: &&Record<'static>| record.name == name(at) && is_over(record, covered);
    let mut other = records.iter().find(over).cloned().expect("a signature");
    let RData::Rrsig(rrsig) = &other.rdata else {
        panic!("{other:?}");
    };
    other.rdata = RData::Rrsig(Rrsig::new(
        covered,
        rrsig.algorithm(),
        rrsig.labels(),
        rrsig.original_ttl(),
        field(times.1),
        field(times.0),
        tag,
        rrsig.signer_name().clone(),
        vec![7; 64],
    ));
    records.push(other);
    records
}

/// A validator takes a set with one good signature, so the last end of each set counts, and then the
/// first of those. Break: the first end of all signatures.
#[test]
fn an_old_signature_beside_a_good_one_does_not_count() {
    let all = (NOW - DAY, NOW + 13 * DAY);
    let www = "www.example.test";
    let a = RecordType::A;
    let old = (NOW - 15 * DAY, NOW - DAY);
    let good = copy_of(second(records(all, all), www, a, 2, old)).expect("a copy");
    assert_eq!(end(&good, NOW), Some((NOW + 13 * DAY, 14 * DAY)));
    // Both ended, so the later one says since when.
    let older = (NOW - 20 * DAY, NOW - 6 * DAY);
    let ended = copy_of(second(records(all, old), www, a, 2, older)).expect("a copy");
    assert_eq!(end(&ended, NOW), Some((NOW - DAY, 14 * DAY)));
    // Another set that ends before both of them gives the end.
    let mut first = second(
        records(all, (NOW - DAY, NOW + 5 * DAY)),
        www,
        a,
        2,
        (NOW, NOW + 6 * DAY),
    );
    set_times(&mut first, |record| {
        let is_txt = is_over(record, RecordType::TXT);
        is_txt.then_some((field(NOW - DAY), field(NOW + 2 * DAY)))
    });
    let first = copy_of(first).expect("a copy");
    assert_eq!(end(&first, NOW), Some((NOW + 2 * DAY, 3 * DAY)));
    // One that is never good says nothing beside one that was good, though its field is later.
    let never = (NOW + 9 * DAY, NOW + 8 * DAY);
    let copy = copy_of(second(records(all, old), www, a, 2, never)).expect("a copy");
    assert_eq!(end(&copy, NOW), Some((NOW - DAY, 14 * DAY)));
}

/// The DNSKEY set counts for each key in it: a validator needs the signature of the key that the parent
/// names, and a good one of another key hides nothing. Breaks: the best of the set with no look at the
/// key, and a signature of a key that is gone.
#[test]
fn the_keys_count_one_by_one() {
    let all = (NOW - DAY, NOW + 13 * DAY);
    let apex = "example.test";
    let dnskey = RecordType::DNSKEY;
    let old = (NOW - 15 * DAY, NOW - DAY);
    let key_of_tag = |octet: u8| {
        let key = dns_proto::Dnskey::new(
            dns_proto::DnskeyFlags::new(257),
            dns_proto::Dnskey::PROTOCOL,
            dns_proto::Algorithm::ECDSAP256SHA256,
            vec![octet; 64],
        );
        (key.key_tag(), key)
    };
    let (one, _) = key_of_tag(1);
    let (two, second_key) = key_of_tag(2);
    // The fixture signs with the tag 1, which is no key of the set, so it does not count.
    let mut base = second(records(all, all), apex, dnskey, one, old);
    base = second(base, apex, dnskey, two, (NOW - DAY, NOW + 9 * DAY));
    let mut both = base.clone();
    let mut other = both
        .iter()
        .find(|record| record.record_type() == dnskey)
        .cloned()
        .expect("a key");
    other.rdata = RData::Dnskey(second_key);
    both.push(other.clone());
    let copy = copy_of(both.clone()).expect("a copy");
    assert_eq!(end(&copy, NOW), Some((NOW - DAY, 14 * DAY)));
    // With the first key gone, its ended signature says nothing.
    both.retain(|record| record.record_type() != dnskey || *record == other);
    let copy = copy_of(both).expect("a copy");
    assert_eq!(end(&copy, NOW), Some((NOW + 9 * DAY, 10 * DAY)));
}

/// A signature over a set that is not in the zone is in no answer, so it does not count, at a name that
/// has data, at one that is gone and at a delegation. A DS set does count. Break: no look at the set.
#[test]
fn a_signature_over_no_set_does_not_count() {
    let all = (NOW - DAY, NOW + 13 * DAY);
    let old = (NOW - 15 * DAY, NOW - DAY);
    let with = |at: &str, covered: RecordType| {
        let mut records = records(all, all);
        let labels = u8::try_from(name(at).rrsig_label_count()).expect("a few labels");
        let signature = Rrsig::new(
            covered,
            dns_proto::Algorithm::ECDSAP256SHA256,
            labels,
            900,
            field(old.1),
            field(old.0),
            1,
            name("example.test"),
            vec![1; 64],
        );
        let ttl = Ttl::new(900).expect("a lifetime");
        records.push(Record::new(
            name(at),
            Class::IN,
            ttl,
            RData::Rrsig(signature),
        ));
        end(&copy_of(records).expect("a copy"), NOW)
    };
    let others = Some((NOW + 13 * DAY, 14 * DAY));
    assert_eq!(with("www.example.test", RecordType::MX), others);
    assert_eq!(with("gone.example.test", RecordType::TXT), others);
    assert_eq!(with("x.wild.example.test", RecordType::A), others);
    assert_eq!(with("plain.example.test", RecordType::A), others);
    assert_eq!(with("plain.example.test", RecordType::DS), others);
    let mut records = records(all, all);
    set_times(&mut records, |record| {
        is_over(record, RecordType::DS).then_some((field(old.0), field(old.1)))
    });
    let copy = copy_of(records).expect("a copy");
    assert_eq!(end(&copy, NOW), Some((NOW - DAY, 14 * DAY)));
}
