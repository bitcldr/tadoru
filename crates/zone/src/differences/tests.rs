//! The tests of [`Differences`]: each bound at its edge, the octets of a whole answer as a change
//! moves them, and `since` across the wrap of the serials.
//!
//! Every SOA record here is `home.arpa IN SOA ns.home.arpa admin.home.arpa`, 72 octets in full:
//! the apex 11, the fixed part 10, `ns.home.arpa` 14, `admin.home.arpa` 17 and five times 4. A
//! difference of its two SOA records alone is 144 octets.

use dns_proto::Serial;
use dns_proto::{Class, Name, RData, Soa, Ttl};

use super::*;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn soa_named(serial: u32, mname: &str) -> Record<'static> {
    Record::new(
        name("home.arpa"),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(Soa {
            mname: name(mname),
            rname: name("admin.home.arpa"),
            serial: Serial::new(serial),
            refresh: 3600,
            retry: 600,
            expire: 604_800,
            minimum: 300,
        }),
    )
}

fn soa(serial: u32) -> Record<'static> {
    soa_named(serial, "ns.home.arpa")
}

/// `b.home.arpa IN A 192.0.2.2`: 27 octets.
fn address() -> Record<'static> {
    Record::new(
        name("b.home.arpa"),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A([192, 0, 2, 2].into()),
    )
}

fn step(older: u32, newer: u32) -> Difference {
    Difference::new(soa(older), soa(newer), Vec::new(), Vec::new()).unwrap()
}

fn digest() -> ContentDigest {
    ContentDigest::new([7; 32])
}

fn list(serial: u32, whole_octets: usize) -> Differences {
    Differences::empty_at(soa(serial), digest(), whole_octets)
}

/// `list` after the steps through `serials`.
fn through(mut list: Differences, serials: &[u32]) -> Differences {
    for pair in serials.windows(2) {
        list = list
            .with_difference(step(pair[0], pair[1]), digest())
            .unwrap();
    }
    list
}

fn starts(list: &Differences) -> Vec<u32> {
    list.iter().map(|one| one.older_serial().value()).collect()
}

/// Four differences of 144 octets and the SOA twice are 720 octets. A whole answer of 720 keeps
/// all four, and one of 719 drops the oldest.
#[test]
fn the_list_keeps_what_a_whole_answer_holds_and_drops_the_oldest_past_it() {
    let kept = through(list(1, 720), &[1, 2, 3, 4, 5]);
    assert_eq!((starts(&kept), kept.octets()), (vec![1, 2, 3, 4], 576));
    let dropped = through(list(1, 719), &[1, 2, 3, 4, 5]);
    assert_eq!((starts(&dropped), dropped.octets()), (vec![2, 3, 4], 432));
}

/// The list keeps 1,000 differences: the 1,001st drops the first.
#[test]
fn the_list_keeps_a_thousand_differences() {
    let serials: Vec<u32> = (1..=1_002).collect();
    let full = through(list(1, usize::MAX), &serials[..1_001]);
    assert_eq!((full.len(), starts(&full)[0]), (1_000, 1));
    let past = through(list(1, usize::MAX), &serials);
    assert_eq!((past.len(), starts(&past)[0]), (1_000, 2));
}

/// A difference that alone passes the room is refused with the octets of the whole answer after
/// it, and one octet more of room takes it. An added record moves the whole answer as much as
/// the difference, so it fits where the two SOA records fit: 2 * 72 + 171 against 288 + 27.
#[test]
fn a_difference_past_the_room_is_refused_with_the_octets_after_it() {
    assert_eq!(
        list(1, 287).with_difference(step(1, 2), digest()),
        Err(Unfit::Bound { whole_octets: 287 })
    );
    assert_eq!(
        list(1, 288)
            .with_difference(step(1, 2), digest())
            .unwrap()
            .len(),
        1
    );
    let grows = || Difference::new(soa(1), soa(2), Vec::new(), vec![address()]).unwrap();
    assert_eq!(
        list(1, 287).with_difference(grows(), digest()),
        Err(Unfit::Bound { whole_octets: 314 })
    );
    let grown = list(1, 288).with_difference(grows(), digest()).unwrap();
    assert_eq!((grown.len(), grown.whole_octets()), (1, 315));
    let shrinks = Difference::new(soa(2), soa(3), vec![address()], Vec::new()).unwrap();
    // A deletion lowers the whole answer as it grows the difference, so it counts twice.
    assert_eq!(
        grown.with_difference(shrinks, digest()),
        Err(Unfit::Bound { whole_octets: 288 })
    );
}

/// A list keeps the reason it started empty while it gains differences and loses its oldest to a
/// bound, and an eviction that takes its last difference names `Budget`. The control: a new list
/// reads the reason it was given. Breaks: `with_difference` that starts the reason again reads
/// `Start`, and `without_oldest` that keeps the reason of a list that it empties reads
/// `WholeZoneTime`.
#[test]
fn a_list_keeps_the_reason_it_started_empty_until_an_eviction_empties_it() {
    let fresh = list(1, 720).started_for(Emptied::WholeZoneTime);
    assert_eq!(fresh.started(), Emptied::WholeZoneTime);
    let grown = through(fresh, &[1, 2, 3, 4, 5, 6]);
    assert_eq!((grown.len(), grown.started()), (4, Emptied::WholeZoneTime));
    assert_eq!(grown.without_oldest(1).started(), Emptied::WholeZoneTime);
    assert_eq!(grown.without_oldest(4).started(), Emptied::Budget);
}

/// A list ends at the zone whose SOA record it holds in exact form, and at no zone whose SOA
/// differs in the case of a name or in its TTL alone, which the digest of the zone tells apart too.
/// The control: the list of the zone ends at it. Break: a compare by `Record ==`, which reads names
/// without their case, ends at the zone in another case.
#[test]
fn a_list_ends_at_the_zone_whose_soa_it_holds_in_exact_form() {
    let read = |text: &str| {
        crate::Zone::read(
            crate::ZoneId::new("home-arpa").unwrap(),
            name("home.arpa"),
            text,
        )
        .unwrap()
    };
    let records = "@ IN NS ns\nns IN A 192.0.2.1\n";
    let zone = read(&format!(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n{records}"
    ));
    let list = Differences::empty(&zone, digest()).unwrap();
    assert!(list.ends_at(&zone));
    for other in [
        "$TTL 300\n@ IN SOA NS admin 1 3600 600 604800 300\n",
        "$TTL 300\n@ 600 IN SOA ns admin 1 3600 600 604800 300\n",
        "$TTL 300\n@ IN SOA ns admin 2 3600 600 604800 300\n",
    ] {
        assert!(
            !list.ends_at(&read(&format!("{other}{records}"))),
            "{other}"
        );
    }
    let stopped = zone.with_stopped(std::sync::Arc::from("damaged"));
    assert!(!list.ends_at(&stopped));
}

/// The whole answer of a zone of its SOA, the NS of its apex and the address of `ns`: the SOA
/// twice, 144, `@ NS ns` 35 (the apex 11, the fixed 10, `ns.home.arpa` 14), and `ns A` 28. A
/// stopped zone holds no SOA, and has no list.
#[test]
fn the_empty_list_of_a_zone_counts_its_whole_answer() {
    let zone = crate::Zone::read(
        crate::ZoneId::new("home-arpa").unwrap(),
        name("home.arpa"),
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .unwrap();
    let empty = Differences::empty(&zone, digest()).unwrap();
    assert_eq!((empty.whole_octets(), empty.len()), (207, 0));
    assert_eq!(empty.soa(), zone.soa_record().unwrap());
    let stopped = zone.with_stopped(std::sync::Arc::from("damaged"));
    assert_eq!(Differences::empty(&stopped, digest()), None);
}

/// An MNAME ten octets longer moves the whole answer by twenty, because it sends the SOA twice.
#[test]
fn a_longer_mname_moves_the_whole_answer_twice() {
    let longer = Difference::new(
        soa(1),
        soa_named(2, "ns0123456789.home.arpa"),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let moved = list(1, 10_000).with_difference(longer, digest()).unwrap();
    assert_eq!(moved.whole_octets(), 10_020);
}

/// `since` finds each start of the list, across the wrap of 2^32, and no other serial: not the
/// serial of the zone, not one that no difference starts at, and not one half the circle away.
#[test]
fn since_finds_each_start_across_the_wrap_and_nothing_else() {
    let wrapped = through(
        list(0xFFFF_FFF0, usize::MAX),
        &[0xFFFF_FFF0, 0xFFFF_FFFA, 5, 20],
    );
    let from = |serial| wrapped.since(serial).map(|list| list.len());
    assert_eq!(
        [
            from(Serial::new(0xFFFF_FFF0)),
            from(Serial::new(0xFFFF_FFFA)),
            from(Serial::new(5))
        ],
        [Some(3), Some(2), Some(1)]
    );
    assert_eq!(wrapped.since(Serial::new(5)).unwrap()[0].older_serial(), 5);
    for serial in [20, 6, 0, 0xFFFF_FFF1, 0x8000_0005, 0x7FFF_FFF0] {
        assert_eq!(from(Serial::new(serial)), None, "{serial:#x}");
    }
    assert_eq!(
        list(1, usize::MAX).since(Serial::new(1)),
        None,
        "an empty list"
    );
}

/// Two steps of 2^30 make half the circle, and the oldest goes. The control, a second step one
/// shorter, keeps both.
#[test]
fn a_list_stays_inside_half_the_circle() {
    let half = through(list(0, usize::MAX), &[0, 1 << 30, 1 << 31]);
    assert_eq!(starts(&half), vec![1 << 30]);
    let under = through(list(0, usize::MAX), &[0, 1 << 30, (1 << 31) - 1]);
    assert_eq!(starts(&under), vec![0, 1 << 30]);
    let round = through(
        list(0, usize::MAX),
        &[0, 1 << 30, 1 << 31, (1 << 31) + (1 << 30)],
    );
    assert_eq!(starts(&round), vec![1 << 31]);
}

/// A difference must start at the SOA of the list in its exact form: an MNAME in another case
/// alone is refused, which `Record ==` would let through.
#[test]
fn a_difference_that_does_not_start_at_the_soa_is_refused() {
    let other =
        Difference::new(soa_named(1, "NS.home.arpa"), soa(2), Vec::new(), Vec::new()).unwrap();
    assert_eq!(
        soa_named(1, "NS.home.arpa"),
        soa(1),
        "Record == folds the case"
    );
    assert_eq!(
        list(1, usize::MAX).with_difference(other, digest()),
        Err(Unfit::Unchained)
    );
    assert!(
        list(1, usize::MAX)
            .with_difference(step(1, 2), digest())
            .is_ok()
    );
}

/// The memory of a list, part by part: an empty list is its own size, the two counts of the `Arc`
/// that a set holds it in, and the name of its SOA, 11 octets, with the data of the SOA. Each
/// difference adds its pointer, the two counts of its own `Arc` and its memory, exactly. A longer
/// name in a difference shows in it.
#[test]
fn the_memory_of_a_list_counts_each_part() {
    let counts = 2 * size_of::<usize>();
    let empty = list(1, usize::MAX);
    assert_eq!(
        empty.heap_size(),
        size_of::<Differences>() + counts + 11 + soa(1).rdata.heap_size()
    );
    let slot = size_of::<Arc<Difference>>() + counts;
    let one = through(list(1, usize::MAX), &[1, 2]);
    let two = through(list(1, usize::MAX), &[1, 2, 3]);
    assert_eq!(
        one.heap_size() - empty.heap_size(),
        slot + step(1, 2).heap_size()
    );
    assert_eq!(
        two.heap_size() - one.heap_size(),
        slot + step(2, 3).heap_size()
    );
    let short = Difference::new(soa(2), soa(3), Vec::new(), vec![address()]).unwrap();
    let long_name = Record::new(
        name(&format!("{}.home.arpa", "b".repeat(61))),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A([192, 0, 2, 2].into()),
    );
    let long = Difference::new(soa(2), soa(3), Vec::new(), vec![long_name]).unwrap();
    let with_short = one.with_difference(short, digest()).unwrap();
    let with_long = one.with_difference(long, digest()).unwrap();
    assert!(with_long.heap_size() >= with_short.heap_size() + 60);
}

/// The two zones of the tests of the setters, `home.arpa` and `example.org`, with `body` in the
/// first.
fn pair(body: &str) -> (crate::Zone, crate::Zone) {
    let read = |id: &str, apex: &str, body: &str| {
        crate::Zone::read(
            crate::ZoneId::new(id).unwrap(),
            name(apex),
            &format!(
                "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\n{body}"
            ),
        )
        .unwrap()
    };
    (
        read("home-arpa", "home.arpa", body),
        read("example-org", "example.org", ""),
    )
}

fn id(text: &str) -> crate::ZoneId {
    crate::ZoneId::new(text).unwrap()
}

/// A set of the two zones, each with its empty list put beside it by hand, as only
/// `Zones::with_published` puts one.
fn listed() -> crate::Zones {
    let (home, example) = pair("");
    let mut zones = crate::Zones::new(vec![home, example], crate::Served::Upstream).unwrap();
    for zone in zones
        .zones
        .clone()
        .iter()
        .filter(|zone| zone.origin == crate::Origin::Operator)
    {
        let list = Differences::empty(zone, zone.digest()).unwrap();
        zones.lists.set(zone.id().clone(), Arc::new(list));
    }
    zones
}

/// The list beside the operator's zone `zone` of `zones`.
fn listed_at<'z>(zones: &'z crate::Zones, zone: &str) -> Option<&'z Differences> {
    let held = zones
        .iter()
        .find(|held| held.origin() == crate::Origin::Operator && held.id().as_str() == zone)?;
    zones.differences(held)
}

/// Whether the two sets hold the same list beside `zone`: the same `Arc`, so no setter copied
/// or rebuilt it.
fn same_list(one: &crate::Zones, other: &crate::Zones, zone: &str) -> bool {
    match (one.lists.get(&id(zone)), other.lists.get(&id(zone))) {
        (Some(one), Some(other)) => Arc::ptr_eq(one, other),
        _ => false,
    }
}

/// `with_zone` drops the list of the zone that it replaces and keeps the other one, the same
/// `Arc`. The control replaces the other zone, and the lists swap roles.
#[test]
fn with_zone_drops_the_list_of_the_zone_it_replaces() {
    let zones = listed();
    let (home, example) = pair("h IN A 192.0.2.9\n");
    let replaced = zones.with_zone(home).unwrap();
    assert!(listed_at(&replaced, "home-arpa").is_none());
    assert!(same_list(&zones, &replaced, "example-org"));
    let other = zones.with_zone(example).unwrap();
    assert!(listed_at(&other, "example-org").is_none());
    assert!(same_list(&zones, &other, "home-arpa"));
}

/// `with_zones` drops the list of each zone that it replaces, and keeps the others.
#[test]
fn with_zones_drops_the_list_of_each_zone_it_replaces() {
    let zones = listed();
    let (home, example) = pair("h IN A 192.0.2.9\n");
    let both = zones.with_zones(vec![home.clone(), example]).unwrap();
    assert!(listed_at(&both, "home-arpa").is_none());
    assert!(listed_at(&both, "example-org").is_none());
    let one = zones.with_zones(vec![home]).unwrap();
    assert!(listed_at(&one, "home-arpa").is_none());
    assert!(same_list(&zones, &one, "example-org"));
}

/// `with_zones_from` drops the list of each zone that it takes from the other set, and keeps the
/// others.
#[test]
fn with_zones_from_drops_the_list_of_each_zone_it_takes() {
    let zones = listed();
    let (home, _) = pair("h IN A 192.0.2.9\n");
    let from = zones.with_zone(home).unwrap();
    let back = zones.with_zones_from(&from, &[id("home-arpa")]).unwrap();
    assert!(listed_at(&back, "home-arpa").is_none());
    assert!(same_list(&zones, &back, "example-org"));
}

/// `with_stopped` drops the list of each zone that it stops, and keeps the others. An id that the
/// set does not hold drops nothing.
#[test]
fn with_stopped_drops_the_list_of_each_zone_it_stops() {
    let zones = listed();
    let stopped = zones.with_stopped(&[(id("home-arpa"), Arc::from("damaged"))]);
    assert!(listed_at(&stopped, "home-arpa").is_none());
    assert!(same_list(&zones, &stopped, "example-org"));
    let none = zones.with_stopped(&[(id("other-zone"), Arc::from("damaged"))]);
    assert!(same_list(&zones, &none, "home-arpa") && same_list(&zones, &none, "example-org"));
}

/// `with_frozen` changes no record, so it keeps every list, the same `Arc`.
#[test]
fn with_frozen_keeps_every_list() {
    let zones = listed();
    let frozen = zones.with_frozen(&[(
        id("home-arpa"),
        crate::journal::Frozen {
            serial: Serial::new(1),
            sequence: 0,
            since: 0,
        },
    )]);
    assert!(
        frozen.iter().any(|zone| zone.frozen().is_some()),
        "a zone froze"
    );
    assert!(same_list(&zones, &frozen, "home-arpa") && same_list(&zones, &frozen, "example-org"));
}

/// A set that a generation, a start or a check builds has no list: `Zones::new`, and
/// `Zones::unchecked` then `check`. A zone this build serves itself never has one.
#[test]
fn a_set_built_new_has_no_list() {
    let (home, example) = pair("");
    let fresh =
        crate::Zones::new(vec![home.clone(), example.clone()], crate::Served::Upstream).unwrap();
    let checked = crate::Zones::unchecked(vec![home, example], crate::Served::Upstream)
        .unwrap()
        .check()
        .unwrap();
    for set in [&fresh, &checked] {
        assert!(set.iter().all(|zone| set.differences(zone).is_none()));
    }
    let zones = listed();
    let served = zones
        .iter()
        .find(|zone| zone.origin() != crate::Origin::Operator)
        .unwrap();
    assert!(zones.differences(served).is_none());
    assert!(listed_at(&zones, "home-arpa").is_some(), "the control");
}

/// An operator's zone may carry the id of a zone that this build serves itself. The list beside the
/// operator's zone is read through that zone alone: the built-in zone of the same id reads none,
/// and so does a copy of the operator's zone that the set does not hold. The control reads the list
/// through the zone of the set.
#[test]
fn a_list_is_read_through_its_own_zone_alone() {
    let built_in = crate::Zones::new(Vec::new(), crate::Served::Upstream)
        .unwrap()
        .iter()
        .find(|zone| zone.origin() != crate::Origin::Operator)
        .unwrap()
        .id()
        .clone();
    let twin = crate::Zone::read(
        built_in.clone(),
        name("lan.example"),
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .unwrap();
    let mut zones = crate::Zones::new(vec![twin.clone()], crate::Served::Upstream).unwrap();
    let list = Differences::empty(&twin, twin.digest()).unwrap();
    zones.lists.set(built_in.clone(), Arc::new(list));
    let both: Vec<&crate::Zone> = zones.iter().filter(|zone| *zone.id() == built_in).collect();
    assert_eq!(
        both.len(),
        2,
        "the operator's zone and the built-in zone share the id"
    );
    for zone in both {
        match zone.origin() {
            crate::Origin::Operator => assert!(zones.differences(zone).is_some(), "the control"),
            _ => assert!(zones.differences(zone).is_none(), "the built-in zone"),
        }
    }
    assert!(
        zones.differences(&twin).is_none(),
        "a copy that the set does not hold"
    );
}
