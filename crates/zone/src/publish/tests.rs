//! The tests of [`Zones::with_published`]: each rule of precedence with its control, through the
//! strict apply, and a seeded run of publishes and setters that keeps every list beside a zone
//! that serves, at its SOA and its digest.

use std::collections::HashMap;
use std::sync::Arc;

use dns_proto::{Name, Serial};

use super::*;
use crate::testing::{Draw, Secondary, apply_strict};
use crate::{Served, ZoneId};

/// Thirty addresses beside the SOA, the NS of the apex and the address of `ns`, so a few
/// differences of a few records fit the octets of a whole answer.
static HOSTS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    (0..30)
        .map(|at| format!("h{at} IN A 192.0.2.{}\n", 100 + at))
        .collect()
});

static ID: std::sync::LazyLock<ZoneId> =
    std::sync::LazyLock::new(|| ZoneId::new("home-arpa").unwrap());

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn zone_at(apex: &str, serial: u32, mname: &str, body: &str) -> Zone {
    Zone::read(
        ID.clone(),
        name(apex),
        &format!(
            "$TTL 300\n@ IN SOA {mname} admin {serial} 3600 600 604800 300\n@ IN NS ns\n\
             ns IN A 192.0.2.1\n{}{body}",
            *HOSTS
        ),
    )
    .unwrap()
}

fn zone(serial: u32, body: &str) -> Zone {
    zone_at("home.arpa", serial, "ns", body)
}

fn set(zone: Zone) -> Zones {
    Zones::new(vec![zone], Served::Upstream).unwrap()
}

fn entry(how: Publish<'_>) -> Published<'_> {
    Published { id: &ID, how }
}

/// The set of `zone` as a start publishes it, with its empty list.
fn started(zone: Zone) -> Zones {
    let started = set(zone)
        .with_published(&Zones::default(), &[entry(Publish::Fresh(Fresh::Start))])
        .unwrap();
    assert_eq!(started.emptied, vec![(ID.clone(), Emptied::Start)]);
    started.zones
}

/// `live` with `next` in place of its zone, published as `how` against `live`.
fn publish(live: &Zones, next: Zone, how: Publish<'_>) -> Publishing {
    live.with_zone(next)
        .unwrap()
        .with_published(live, &[entry(how)])
        .unwrap()
}

fn list(zones: &Zones) -> &Differences {
    zones.differences(&held(zones)).unwrap()
}

fn held(zones: &Zones) -> Arc<Zone> {
    Arc::clone(zones.operator(&ID).unwrap())
}

/// A set of one difference: `x` added at serial 2.
fn holding() -> Zones {
    let live = publish(
        &started(zone(1, "")),
        zone(2, "x IN A 192.0.2.99\n"),
        Publish::Generation,
    )
    .zones;
    assert_eq!(list(&live).len(), 1);
    live
}

/// Each start of the list of `zones`, applied strictly to the copy that `copies` holds at its
/// serial, gives the copy of the zone.
fn each_start_applies(zones: &Zones, copies: &HashMap<u32, Secondary>) {
    let now = Secondary::of(&held(zones));
    for difference in list(zones).iter() {
        let from = difference.older_serial();
        let since = list(zones).since(from).unwrap();
        let applied = apply_strict(&copies[&from.value()], since.iter().map(AsRef::as_ref));
        assert_eq!(applied.as_ref(), Ok(&now), "from {from}");
    }
}

/// A zone that does not serve, stopped or turned off, gets no list and no reason. The control,
/// the same publish of a zone that serves, gets one difference.
#[test]
fn rule_0_a_zone_that_does_not_serve_has_no_list() {
    let live = started(zone(1, ""));
    let next = zone(2, "x IN A 192.0.2.99\n");
    let stopped = live
        .with_zone(next.clone())
        .unwrap()
        .with_stopped(&[(ID.clone(), Arc::from("damaged"))]);
    let published = stopped
        .with_published(&live, &[entry(Publish::Generation)])
        .unwrap();
    assert!(
        published
            .zones
            .differences(&held(&published.zones))
            .is_none()
    );
    assert!(published.emptied.is_empty());
    let off = publish(&live, next.clone().with_enabled(false), Publish::Generation);
    assert!(off.zones.differences(&held(&off.zones)).is_none());
    let control = publish(&live, next, Publish::Generation);
    assert_eq!(list(&control.zones).len(), 1);
}

/// Each fresh publish starts the list empty with its reason, onto a zone that served with a list
/// of one difference too: a `SerialMove` that lands among them. The control publishes the same
/// change as a generation and adds a difference.
#[test]
fn rule_1_a_fresh_publish_starts_empty_whatever_the_zone_before() {
    let live = holding();
    let next = zone(3, "y IN A 192.0.2.98\n");
    for (fresh, reason, label) in [
        (Fresh::Start, Emptied::Start, "start"),
        (
            Fresh::ServedNothing,
            Emptied::ServedNothing,
            "served-nothing",
        ),
        (Fresh::Move, Emptied::Move, "move"),
        (
            Fresh::WholeZoneTime,
            Emptied::WholeZoneTime,
            "whole-zone-time",
        ),
    ] {
        let published = publish(&live, next.clone(), Publish::Fresh(fresh));
        assert!(list(&published.zones).is_empty(), "{label}");
        assert_eq!(published.emptied, vec![(ID.clone(), reason)]);
        assert_eq!(reason.label(), label);
    }
    let same = publish(
        &live,
        zone(2, "x IN A 192.0.2.99\n"),
        Publish::Fresh(Fresh::Move),
    );
    assert!(
        list(&same.zones).is_empty(),
        "a move empties a list that the content would keep"
    );
    assert_eq!(
        list(&publish(&live, next, Publish::Generation).zones).len(),
        2
    );
}

/// No zone before, a zone before that is stopped or turned off, and one with no list each start
/// the list empty with `served-nothing`, and one at another apex with `apex`. A stopped zone at
/// another apex says `served-nothing`, the earlier check. The control has a list.
#[test]
fn rule_2_a_zone_before_that_served_nothing_or_moved_starts_empty() {
    let after = set(zone(2, "x IN A 192.0.2.99\n"));
    let live = started(zone(1, ""));
    let generation = [entry(Publish::Generation)];
    let reason = |before: &Zones| after.with_published(before, &generation).unwrap().emptied;
    let served_nothing = vec![(ID.clone(), Emptied::ServedNothing)];
    assert_eq!(reason(&Zones::default()), served_nothing);
    assert_eq!(
        reason(&live.with_stopped(&[(ID.clone(), Arc::from("x"))])),
        served_nothing
    );
    let off = live.with_zone(zone(1, "").with_enabled(false)).unwrap();
    assert_eq!(reason(&off), served_nothing);
    assert_eq!(reason(&set(zone(1, ""))), served_nothing, "no list before");
    let moved = started(zone_at("lan.example", 1, "ns", ""));
    assert_eq!(reason(&moved), vec![(ID.clone(), Emptied::Apex)]);
    let stopped_moved = moved.with_stopped(&[(ID.clone(), Arc::from("x"))]);
    assert_eq!(reason(&stopped_moved), served_nothing);
    let control = after.with_published(&live, &generation).unwrap();
    assert!(control.emptied.is_empty());
    assert_eq!(list(&control.zones).len(), 1);
}

/// A new version of the same content keeps the list, the same `Arc`: a generation that changed
/// nothing, and a freeze. The control changes one record and builds a new list.
#[test]
fn rule_3_the_same_soa_and_content_keep_the_list() {
    let live = holding();
    let same = publish(&live, zone(2, "x IN A 192.0.2.99\n"), Publish::Generation);
    assert!(std::ptr::eq(list(&same.zones), list(&live)));
    let frozen = zone(2, "x IN A 192.0.2.99\n").with_frozen(Some(crate::journal::Frozen {
        sequence: 1,
        serial: Serial::new(2),
        since: 0,
    }));
    let kept = publish(&live, frozen, Publish::Generation);
    assert!(std::ptr::eq(list(&kept.zones), list(&live)));
    let changed = publish(&live, zone(3, "x IN A 192.0.2.98\n"), Publish::Generation);
    assert!(!std::ptr::eq(list(&changed.zones), list(&live)));
    assert_eq!(list(&changed.zones).len(), 2);
}

/// A freeze gives the zone a new `Arc` and keeps its list (`Zones::with_frozen`), so the reader
/// finds the list through the frozen zone itself: it ends at the frozen zone, and its digest is the
/// digest of the frozen zone, because a freeze changes no record. The control: a zone that
/// `with_zone` puts in place, with the same records, has no list. Break: a freeze that drops the
/// list, as the other setters do, leaves the frozen zone with none.
#[test]
fn a_frozen_zone_keeps_a_list_that_ends_at_it_with_its_digest() {
    let live = holding();
    let freeze = crate::journal::Frozen {
        sequence: 1,
        serial: Serial::new(2),
        since: 0,
    };
    let frozen = live.with_frozen(&[(ID.clone(), freeze)]);
    let zone = held(&frozen);
    assert!(!Arc::ptr_eq(&zone, &held(&live)));
    assert!(zone.frozen().is_some());
    let kept = frozen
        .differences(&zone)
        .expect("the list of the frozen zone");
    assert!(std::ptr::eq(kept, list(&live)));
    assert!(kept.ends_at(&zone));
    assert_eq!(kept.digest(), zone.digest());
    let replaced = live.with_zone(zone.as_ref().clone()).unwrap();
    assert_eq!(replaced.differences(&held(&replaced)), None);
}

/// At the serial of the list, another SOA record (MNAME in another case alone), or another content
/// under the same SOA, starts the list empty with `digest`, for a journal publish too. The publish
/// computes the digest of the zone after itself, so the digest of the old content cannot keep the
/// old list. The control, the same content, keeps the list.
#[test]
fn rule_4_the_serial_of_the_list_with_another_content_starts_empty() {
    let live = holding();
    let digest = vec![(ID.clone(), Emptied::Digest)];
    let mname = zone_at("home.arpa", 2, "NS", "x IN A 192.0.2.99\n");
    assert_eq!(publish(&live, mname, Publish::Generation).emptied, digest);
    let content = publish(&live, zone(2, "x IN A 192.0.2.98\n"), Publish::Generation);
    assert_eq!(content.emptied, digest);
    assert!(list(&content.zones).is_empty());
    assert_eq!(list(&content.zones).digest(), held(&content.zones).digest());
    assert_ne!(list(&content.zones).digest(), list(&live).digest());
    let journal = publish(
        &live,
        zone(2, "x IN A 192.0.2.98\n"),
        Publish::Journal { owners: &[] },
    );
    assert_eq!(journal.emptied, digest);
    let same = publish(&live, zone(2, "x IN A 192.0.2.99\n"), Publish::Generation);
    assert!(same.emptied.is_empty());
}

/// A journal publish adds the difference at its owners, the one that a generation adds. The
/// control names an owner that the change did not touch: the difference misses the change, and
/// the strict apply does not reach the zone after, which shows that only the owners are walked.
#[test]
fn rule_5_and_6_a_journal_walks_its_owners_and_a_generation_every_owner() {
    let live = started(zone(1, ""));
    let next = zone(2, "x IN A 192.0.2.99\n");
    let owners = [name("x.home.arpa")];
    let journal = publish(&live, next.clone(), Publish::Journal { owners: &owners });
    let generation = publish(&live, next.clone(), Publish::Generation);
    let forms = |zones: &Zones| -> Vec<Vec<u8>> {
        list(zones)
            .iter()
            .flat_map(|one| one.records().map(wire_form).collect::<Vec<_>>())
            .collect()
    };
    assert_eq!(forms(&journal.zones), forms(&generation.zones));
    let copies = HashMap::from([(1, Secondary::of(&held(&live)))]);
    each_start_applies(&journal.zones, &copies);
    let wrong = publish(
        &live,
        next,
        Publish::Journal {
            owners: &[name("h0.home.arpa")],
        },
    );
    let applied = apply_strict(&copies[&1], list(&wrong.zones).iter().map(AsRef::as_ref));
    assert_ne!(applied, Ok(Secondary::of(&held(&wrong.zones))));
}

/// A serial behind the list is refused, and a change too large for the room of the list is out
/// of its bound. Each starts the list empty with its reason, and the empty list after the bound
/// counts the whole answer of the zone after. The control deletes one record, which fits.
#[test]
fn rule_7_a_refused_difference_or_one_past_the_bound_starts_empty() {
    let live = publish(
        &started(zone(5, "")),
        zone(6, "x IN A 192.0.2.99\n"),
        Publish::Generation,
    )
    .zones;
    let behind = publish(&live, zone(4, "x IN A 192.0.2.98\n"), Publish::Generation);
    assert_eq!(behind.emptied, vec![(ID.clone(), Emptied::Refused)]);
    let few = Zone::read(
        ID.clone(),
        name("home.arpa"),
        "$TTL 300\n@ IN SOA ns admin 7 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n\
         h0 IN A 192.0.2.10\n",
    )
    .unwrap();
    let hosts: Vec<Name<'static>> = (0..30)
        .map(|at| name(&format!("h{at}.home.arpa")))
        .collect();
    for how in [Publish::Generation, Publish::Journal { owners: &hosts }] {
        let bound = publish(&live, few.clone(), how);
        assert_eq!(bound.emptied, vec![(ID.clone(), Emptied::Bound)], "{how:?}");
        assert!(list(&bound.zones).is_empty());
        assert_eq!(
            Some(list(&bound.zones).whole_octets()),
            crate::differences::whole_octets_of(&held(&bound.zones))
        );
    }
    let one = publish(&live, zone(7, ""), Publish::Generation);
    assert!(one.emptied.is_empty());
    assert_eq!(list(&one.zones).len(), 2);
}

/// Three journal publishes chain three differences. From each older serial the strict apply
/// reaches the zone, and the octets of a whole answer match a pass over the zone.
#[test]
fn a_chain_of_publishes_applies_from_each_start() {
    let mut live = started(zone(1, ""));
    let mut copies = HashMap::from([(1, Secondary::of(&held(&live)))]);
    let owners = [name("a.home.arpa"), name("b.home.arpa")];
    for (serial, body) in [
        (2, "a IN A 192.0.2.40\n"),
        (3, "b IN A 192.0.2.41\n"),
        (4, ""),
    ] {
        live = publish(
            &live,
            zone(serial, body),
            Publish::Journal { owners: &owners },
        )
        .zones;
        copies.insert(serial, Secondary::of(&held(&live)));
    }
    assert_eq!(list(&live).len(), 3);
    each_start_applies(&live, &copies);
    assert!(list(&live).since(Serial::new(4)).is_none());
    assert_eq!(
        Some(list(&live).whole_octets()),
        crate::differences::whole_octets_of(&held(&live))
    );
}

/// A publish of a zone that the set does not hold as an operator's zone, and one that names a zone
/// twice in either order, is refused whole, and both sets keep what they held.
#[test]
fn a_publish_of_an_unknown_zone_or_of_one_zone_twice_is_refused_whole() {
    let live = holding();
    let next = live.with_zone(zone(3, "y IN A 192.0.2.98\n")).unwrap();
    let other = ZoneId::new("other").unwrap();
    let unknown = Published {
        id: &other,
        how: Publish::Generation,
    };
    assert_eq!(
        next.with_published(&live, &[entry(Publish::Generation), unknown])
            .err(),
        Some(PublishError::NotHeld(other.clone()))
    );
    let served = live
        .iter()
        .find(|zone| zone.origin() != Origin::Operator)
        .unwrap();
    let built_in = Published {
        id: served.id(),
        how: Publish::Generation,
    };
    assert!(matches!(
        next.with_published(&live, &[built_in]),
        Err(PublishError::NotHeld(_))
    ));
    let moved = entry(Publish::Fresh(Fresh::Move));
    for twice in [
        [entry(Publish::Generation), moved],
        [moved, entry(Publish::Generation)],
    ] {
        assert_eq!(
            next.with_published(&live, &twice).err(),
            Some(PublishError::Twice(ID.clone()))
        );
    }
    assert_eq!(list(&live).len(), 1, "the set before keeps its list");
    assert!(
        next.differences(&held(&next)).is_none(),
        "the set after is as it was"
    );
    let control = next.with_published(&live, &[moved]).unwrap();
    assert_eq!(control.emptied, vec![(ID.clone(), Emptied::Move)]);
}

/// A seeded run of publishes and setters over three zones keeps every list beside an operator's
/// zone that serves, at its SOA record in exact form and its digest, with the octets of a whole
/// answer of a pass over it, and from each start the strict apply reaches the zone. The run holds
/// that rules 1, 2 and 4 each started a list empty, so its setup reaches them.
#[test]
fn a_seeded_run_keeps_each_list_beside_its_zone() {
    let ids: Vec<ZoneId> = ["z0", "z1", "z2"]
        .iter()
        .map(|text| ZoneId::new(text).unwrap())
        .collect();
    let read = |at: usize, serial: u32, draw: &mut Draw| {
        let mut body = format!(
            "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\n\
             ns IN A 192.0.2.1\n{}",
            *HOSTS
        );
        let lines: std::collections::BTreeSet<String> = (0..draw.below(4))
            .map(|_| format!("g{} IN A 192.0.2.{}\n", draw.below(4), 50 + draw.below(4)))
            .collect();
        body.extend(lines);
        Zone::read(ids[at].clone(), name(&format!("z{at}.example")), &body).unwrap()
    };
    let mut seen = HashSet::new();
    for seed in 1..=40u64 {
        let mut draw = Draw(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let zones: Vec<Zone> = (0..3).map(|at| read(at, 1, &mut draw)).collect();
        let starts: Vec<Published<'_>> = ids
            .iter()
            .map(|id| Published {
                id,
                how: Publish::Fresh(Fresh::Start),
            })
            .collect();
        let mut live = Zones::new(zones, Served::Upstream)
            .unwrap()
            .with_published(&Zones::default(), &starts)
            .unwrap()
            .zones;
        let mut copies: HashMap<(usize, u32), Secondary> = HashMap::new();
        let mut serials = [1u32; 3];
        for (at, id) in ids.iter().enumerate() {
            copies.insert((at, 1), Secondary::of(live.operator(id).unwrap()));
        }
        for _ in 0..30 {
            let at = draw.below(3);
            let serial = match draw.below(6) {
                0 => serials[at],
                _ => serials[at] + 1,
            };
            let next = read(at, serial, &mut draw);
            let built = match draw.below(8) {
                0 => live.with_stopped(&[(ids[at].clone(), Arc::from("x"))]),
                1 => live.with_zone(next.with_enabled(false)).unwrap(),
                _ => live.with_zone(next).unwrap(),
            };
            let owners: Vec<Name<'static>> = (0..4)
                .map(|g| name(&format!("g{g}.z{at}.example")))
                .collect();
            let how = match draw.below(5) {
                0 => Publish::Fresh(Fresh::Move),
                1 | 2 => Publish::Generation,
                _ => Publish::Journal { owners: &owners },
            };
            let published = built
                .with_published(&live, &[Published { id: &ids[at], how }])
                .unwrap();
            seen.extend(published.emptied.iter().map(|(_, reason)| *reason));
            live = published.zones;
            let zone = live.operator(&ids[at]).unwrap();
            if zone.serves() {
                serials[at] = serial;
                copies.insert((at, serial), Secondary::of(zone));
            }
            for (each, id) in ids.iter().enumerate() {
                let zone = live.operator(id).unwrap();
                let Some(list) = live.differences(zone) else {
                    assert!(
                        !zone.serves(),
                        "seed {seed}: a zone that serves has no list"
                    );
                    continue;
                };
                assert!(
                    zone.serves(),
                    "seed {seed}: a list beside a zone that does not serve"
                );
                assert_eq!(wire_form(list.soa()), wire_form(zone.soa_record().unwrap()));
                assert_eq!(list.digest(), zone.digest(), "seed {seed}");
                assert_eq!(
                    Some(list.whole_octets()),
                    crate::differences::whole_octets_of(zone)
                );
                let now = Secondary::of(zone);
                for difference in list.iter() {
                    let from = difference.older_serial();
                    let since = list.since(from).unwrap();
                    let applied = apply_strict(
                        &copies[&(each, from.value())],
                        since.iter().map(AsRef::as_ref),
                    );
                    assert_eq!(applied.as_ref(), Ok(&now), "seed {seed} from {from}");
                }
            }
        }
    }
    for reason in [Emptied::Move, Emptied::ServedNothing, Emptied::Digest] {
        assert!(seen.contains(&reason), "{reason:?} in {seen:?}");
    }
}

/// A journal publish keeps a difference of exactly the room of its list, the octets of a whole
/// answer of the zone after less its SOA twice, and one octet more is out of the bound. The room
/// rests on the deletions alone: a difference fits where the records of the zone before, but its
/// SOA, hold both SOA records and twice what it deletes. Here the zone holds the NS of its apex,
/// 35 octets, the address of `ns`, 28, a filler `f` and a victim `v` of text, and the change
/// deletes `v`. Each SOA is 72 octets, so the room holds where `f` is 81 octets longer than `v`:
/// 91 octets of text against 10. With 90, one octet less, the change is out of the bound. The
/// generation of the same change agrees.
#[test]
fn a_journal_difference_of_exactly_the_room_is_kept_and_one_octet_more_is_bound() {
    let text = |serial: u32, filler: usize, victim: bool| {
        let mut text = format!(
            "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\n\
             ns IN A 192.0.2.1\nf IN TXT \"{}\"\n",
            "f".repeat(filler)
        );
        if victim {
            text += &format!("v IN TXT \"{}\"\n", "v".repeat(10));
        }
        Zone::read(ID.clone(), name("home.arpa"), &text).unwrap()
    };
    let owners = [name("v.home.arpa")];
    for (filler, kept) in [(91, true), (90, false)] {
        for how in [Publish::Journal { owners: &owners }, Publish::Generation] {
            let live = started(text(1, filler, true));
            let published = publish(&live, text(2, filler, false), how);
            let expected = match kept {
                true => Vec::new(),
                false => vec![(ID.clone(), Emptied::Bound)],
            };
            assert_eq!(published.emptied, expected, "{filler} {how:?}");
            assert_eq!(
                list(&published.zones).len(),
                usize::from(kept),
                "{filler} {how:?}"
            );
        }
    }
}

/// An operator's zone may carry the id of a zone that this build serves itself. A publish of that
/// id publishes the operator's zone, which then reads its list, and the built-in zone of the same
/// id still reads none.
#[test]
fn a_publish_of_an_id_that_a_built_in_zone_carries_publishes_the_operators_zone() {
    let built_in = Zones::new(Vec::new(), Served::Upstream)
        .unwrap()
        .iter()
        .find(|zone| zone.origin() != Origin::Operator)
        .unwrap()
        .id()
        .clone();
    let twin = Zone::read(
        built_in.clone(),
        name("lan.example"),
        &format!(
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n{}",
            *HOSTS
        ),
    )
    .unwrap();
    let published = Zones::new(vec![twin], Served::Upstream)
        .unwrap()
        .with_published(
            &Zones::default(),
            &[Published {
                id: &built_in,
                how: Publish::Fresh(Fresh::Start),
            }],
        )
        .unwrap();
    let zones = &published.zones;
    for zone in zones.iter().filter(|zone| *zone.id() == built_in) {
        match zone.origin() {
            Origin::Operator => assert!(zones.differences(zone).is_some(), "the operator's zone"),
            _ => assert!(zones.differences(zone).is_none(), "the built-in zone"),
        }
    }
}

/// The seeds of the fuzz target `zone_differences`: the zone of these tests with a server below a
/// name that a cut can take, then the steps of each run, each the byte of how it publishes, the
/// count and the length of its update records, and the records. A DHCP lease, its renewal and its
/// release; a cut made and removed; a new lifetime; a new case of an owner; a start between two
/// changes; a generation of three owners; and deletions past the bound. Written by
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`, and held to that writer here.
#[test]
fn seeds_for_the_zone_differences_target() {
    use dns_proto::{Class, RData, Record, RecordType, Ttl};
    let at = |owner: &str| name(&format!("{owner}.home.arpa"));
    let data = |owner: &str, class: Class, ttl: u32, rdata: RData<'static>| {
        let mut out = Vec::new();
        Record::new(at(owner), class, Ttl::new(ttl).unwrap(), rdata)
            .write(&mut out)
            .unwrap();
        out
    };
    let bare = |owner: &str, rtype: RecordType| {
        let mut out = Vec::new();
        at(owner).write(&mut out);
        out.extend_from_slice(&rtype.value().to_be_bytes());
        out.extend_from_slice(&Class::ANY.value().to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        out
    };
    let a = |last: u8| RData::A([192, 0, 2, last].into());
    let step = |how: u8, records: &[Vec<u8>]| {
        let bytes = records.concat();
        let mut out = vec![how, u8::try_from(records.len()).unwrap()];
        out.extend_from_slice(&u16::try_from(bytes.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&bytes);
        out
    };
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n\
         {}ns.sub IN A 192.0.2.53\n",
        *HOSTS
    );
    let seeds: Vec<(&str, Vec<Vec<u8>>)> = vec![
        (
            "dhcp",
            vec![
                step(0, &[data("laptop", Class::IN, 300, a(5))]),
                step(
                    1,
                    &[
                        bare("laptop", RecordType::A),
                        data("laptop", Class::IN, 300, a(6)),
                    ],
                ),
                step(2, &[bare("laptop", RecordType::ANY)]),
            ],
        ),
        (
            "cut",
            vec![
                step(0, &[data("sub", Class::IN, 300, RData::Ns(at("ns.sub")))]),
                step(1, &[bare("sub", RecordType::NS)]),
            ],
        ),
        (
            "lifetime",
            vec![step(0, &[data("h3", Class::IN, 60, a(103))])],
        ),
        (
            "case",
            vec![step(
                0,
                &[
                    data("h4", Class::NONE, 0, a(104)),
                    data("H4", Class::IN, 300, a(104)),
                ],
            )],
        ),
        (
            "fresh",
            vec![
                step(0, &[data("x1", Class::IN, 300, a(201))]),
                step(9, &[data("x2", Class::IN, 300, a(202))]),
                step(0, &[data("x3", Class::IN, 300, a(203))]),
            ],
        ),
        (
            "generation",
            vec![step(
                6,
                &[
                    data("g1", Class::IN, 300, a(211)),
                    data("g2", Class::IN, 300, a(212)),
                    bare("h5", RecordType::A),
                ],
            )],
        ),
        (
            "bound",
            vec![step(
                0,
                &(0..20)
                    .map(|host| bare(&format!("h{host}"), RecordType::A))
                    .collect::<Vec<_>>(),
            )],
        ),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/zone_differences");
    for (label, steps) in seeds {
        let mut bytes = text.clone().into_bytes();
        bytes.push(0);
        bytes.extend(steps.concat());
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(label), &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(dir.join(label)).unwrap(),
            bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
        );
    }
}
