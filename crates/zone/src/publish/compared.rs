//! The tests of [`Compared`]: it gives the list of a generation, and its publish reads no zone.

use std::sync::Arc;

use dns_proto::Name;

use super::*;
use crate::Served;
use crate::counts::WALKS;
use crate::testing::Draw;

fn id() -> ZoneId {
    ZoneId::new("home-arpa").unwrap()
}

/// The zone at `serial` with an address for each of `hosts`.
fn zone(serial: u32, hosts: impl IntoIterator<Item = usize>) -> Zone {
    let mut text = format!(
        "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n"
    );
    for host in hosts {
        text += &format!("h{host} IN A 192.0.2.7\n");
    }
    Zone::read(id(), Name::from_text("home.arpa").unwrap(), &text).unwrap()
}

fn started(zone: Zone) -> Zones {
    let id = id();
    let how = Publish::Fresh(Fresh::Start);
    Zones::new(vec![zone], Served::Upstream)
        .unwrap()
        .with_published(&Zones::default(), &[Published { id: &id, how }])
        .unwrap()
        .zones
}

fn held(zones: &Zones) -> Arc<Zone> {
    Arc::clone(zones.operator(&id()).unwrap())
}

/// `after` published onto `live` as a generation and by a run, each under `budget`.
fn both(live: &Zones, after: &Zones, budget: usize) -> [Publishing; 2] {
    let id = id();
    let run = Compared::of_under(held(live), held(after), budget);
    [Publish::Generation, Publish::Compared(&run)].map(|how| {
        after
            .with_published_under(live, &[Published { id: &id, how }], budget)
            .unwrap()
    })
}

/// Random pairs of versions, with a serial that does not move, one that goes back, a zone that is
/// stopped or off on either side, a change past the bound and one past the budget: a run gives the
/// list and the reason of a generation. The run holds that it reached each of these ends. Breaks:
/// the limit without the SOA; the reason of a difference past the budget as `Bound`; the digest of
/// the zone before; the octets of the zone before.
#[test]
fn a_run_gives_the_list_of_a_generation() {
    let mut seen = HashSet::new();
    let mut longest = 0;
    for seed in 1..=60_u64 {
        let mut draw = Draw(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut live = started(zone(100, 0..20));
        let mut serial = 100;
        for _ in 0..25 {
            serial = match draw.below(8) {
                0 => serial,
                1 => serial - 1,
                _ => serial + 1,
            };
            let last = match draw.below(6) {
                0 => 0,
                1 => 60,
                _ => 20 + draw.below(5),
            };
            let next = zone(serial, 0..last);
            let after = match draw.below(10) {
                0 => live.with_stopped(&[(id(), Arc::from("a test"))]),
                1 => live.with_zone(next.with_enabled(false)).unwrap(),
                _ => live.with_zone(next).unwrap(),
            };
            let budget = match draw.below(3) {
                0 => 2_000 + draw.below(4_000),
                _ => DIFFERENCES_BUDGET,
            };
            let [generation, run] = both(&live, &after, budget);
            assert_eq!(run.zones.lists, generation.zones.lists, "seed {seed}");
            assert_eq!(run.emptied, generation.emptied, "seed {seed}");
            seen.extend(run.emptied.iter().map(|(_, reason)| *reason));
            live = run.zones;
            longest = longest.max(live.lists.count());
        }
    }
    for reason in [
        Emptied::ServedNothing,
        Emptied::Bound,
        Emptied::Budget,
        Emptied::Digest,
        Emptied::Refused,
    ] {
        assert!(seen.contains(&reason), "{reason:?} in {seen:?}");
    }
    assert!(longest > 3, "{longest}");
}

/// The publish of a run walks no zone, whatever the names of the zone and the differences of its
/// list, and also where the list starts empty. The control, a generation, walks. Breaks: take the
/// digest again; build an empty list by a pass; compare the two zones again.
#[test]
fn the_publish_of_a_run_walks_no_zone() {
    let id = id();
    let walks = |live: &Zones, after: &Zones, how: Publish<'_>| {
        WALKS.with(|walks| walks.set(0));
        let entry = Published { id: &id, how };
        let zones = after.with_published(live, &[entry]).unwrap().zones;
        (WALKS.with(std::cell::Cell::get), zones)
    };
    for (names, differences) in [(20, 1), (1_000, 1), (1_000, 40)] {
        let mut live = started(zone(1, 0..names));
        for serial in 2..=differences + 1 {
            let after = live.with_zone(zone(serial, 1..names)).unwrap();
            live = walks(&live, &after, Publish::Generation).1;
        }
        let next = differences + 2;
        // One record more, and then none of them: a difference past the bound.
        for (hosts, listed) in [(0..names, differences as usize + 1), (0..0, 0)] {
            let after = live.with_zone(zone(next, hosts)).unwrap();
            let run = Compared::of(held(&live), held(&after));
            let (count, published) = walks(&live, &after, Publish::Compared(&run));
            assert_eq!(count, 0, "{names} names, {differences} differences");
            assert_eq!(published.lists.count(), listed);
            assert!(walks(&live, &after, Publish::Generation).0 > 0);
        }
    }
}

/// A run that waits for its turn holds no difference that the publish would drop. Break: leave the
/// budget to the publish.
#[test]
fn a_run_drops_a_difference_past_the_budget() {
    let run = |budget| {
        let versions = [zone(1, 0..20), zone(2, 0..21)].map(Arc::new);
        let [before, after] = versions;
        Compared::of_under(before, after, budget).difference
    };
    let cost = Differences::cost(&run(usize::MAX).unwrap());
    assert!(run(cost).is_ok());
    assert_eq!(run(cost - 1).unwrap_err(), Emptied::Budget);
}

/// Two zones or three in one publish, in each order: the reasons of the runs come in the order of
/// those of the generations, also where one run dropped its difference before the publish and
/// another list starts empty for another reason. Break: name a dropped difference in its turn.
#[test]
fn the_runs_of_a_publish_name_their_empty_lists_as_generations_do() {
    let ids = ["one", "two", "three"].map(|id| ZoneId::new(id).unwrap());
    let zone = |at: usize, serial: u32, hosts: usize| {
        let apex = Name::from_text(&format!("{}.test", ids[at])).unwrap();
        let mut text = format!(
            "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n"
        );
        for host in 0..hosts {
            text += &format!("h{host} IN A 192.0.2.7\n");
        }
        Zone::read(ids[at].clone(), apex, &text).unwrap()
    };
    let entries = |hows: [Publish<'static>; 3]| {
        let mut hows = hows.into_iter();
        ids.each_ref().map(|id| Published {
            id,
            how: hows.next().unwrap(),
        })
    };
    let start = [Publish::Fresh(Fresh::Start); 3];
    let live = Zones::new(
        vec![zone(0, 1, 60), zone(1, 1, 60), zone(2, 1, 60)],
        Served::Upstream,
    )
    .unwrap()
    .with_published(&Zones::default(), &entries(start))
    .unwrap()
    .zones;
    let budget = live.lists.heap_size() + 1_000;
    // Each zone passes the budget, changes with its serial as it was, or changes by one record.
    let kinds = [
        (2, 80, Some(Emptied::Budget)),
        (1, 61, Some(Emptied::Digest)),
        (2, 61, None),
    ];
    let (mut seen, mut dropped) = (HashSet::new(), 0);
    for number in 0..27 {
        let of = [number % 3, number / 3 % 3, number / 9].map(|kind| kinds[kind]);
        let mut after = live.clone();
        for (at, (serial, hosts, _)) in of.into_iter().enumerate() {
            after = after.with_zone(zone(at, serial, hosts)).unwrap();
        }
        let runs = ids.each_ref().map(|id| {
            let [before, after] = [&live, &after].map(|set| Arc::clone(set.operator(id).unwrap()));
            Compared::of_under(before, after, budget)
        });
        for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
            let [generation, run] = [false, true].map(|is_run| {
                let published = order.map(|at: usize| Published {
                    id: &ids[at],
                    how: match is_run {
                        true => Publish::Compared(&runs[at]),
                        false => Publish::Generation,
                    },
                });
                after
                    .with_published_under(&live, &published, budget)
                    .unwrap()
            });
            assert_eq!(run.emptied, generation.emptied, "{of:?} in {order:?}");
            assert_eq!(
                run.zones.lists, generation.zones.lists,
                "{of:?} in {order:?}"
            );
            seen.extend(run.emptied.iter().map(|(_, reason)| *reason));
            // The eviction can empty the list of a small change too.
            let over = runs
                .iter()
                .filter(|run| run.difference == Err(Emptied::Budget));
            let named = run
                .emptied
                .iter()
                .filter(|(_, end)| *end == Emptied::Budget);
            assert!(named.count() >= over.clone().count(), "{of:?} in {order:?}");
            dropped = dropped.max(over.count());
        }
    }
    assert_eq!(seen, HashSet::from([Emptied::Budget, Emptied::Digest]));
    assert_eq!(dropped, 3);
}

/// A run of other versions than those of the publish counts as a generation: an equal zone that is
/// not the same one, before and after. Break: leave out one of the two looks.
#[test]
fn a_run_of_another_version_is_not_taken() {
    let id = id();
    let live = started(zone(1, 0..20));
    let after = live.with_zone(zone(2, 0..21)).unwrap();
    let wrong = [
        Compared::of(Arc::new(zone(1, 0..19)), held(&after)),
        Compared::of(held(&live), Arc::new(zone(2, 0..22))),
    ];
    let [generation, _] = both(&live, &after, DIFFERENCES_BUDGET);
    for run in &wrong {
        let how = Publish::Compared(run);
        let published = after.with_published(&live, &[Published { id: &id, how }]);
        assert_eq!(published.unwrap().zones.lists, generation.zones.lists);
    }
}
