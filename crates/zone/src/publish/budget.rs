//! The tests of the total budget of the lists: the oldest differences of the largest list go
//! first, each list stops losing once it is no longer the largest, and a seeded run keeps the
//! ordered set of sizes in step with the lists and the sum within the budget.

use std::collections::HashMap;
use std::sync::Arc;

use dns_proto::Name;

use super::*;
use crate::testing::{Draw, Secondary, apply_strict};
use crate::{Served, ZoneId};

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// The zone `label` at `label.example`, at `serial`, with thirty addresses and the addresses of
/// `added`, each `x<n>`.
fn zone(label: &str, serial: u32, added: &[usize]) -> Zone {
    let mut text = format!(
        "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n"
    );
    for at in 0..30 {
        text += &format!("h{at} IN A 192.0.2.{}\n", 100 + at);
    }
    for at in added {
        text += &format!("x{at} IN A 192.0.2.{at}\n");
    }
    Zone::read(
        ZoneId::new(label).unwrap(),
        name(&format!("{label}.example")),
        &text,
    )
    .unwrap()
}

/// A set of the zones `aa` and `bb`, the same in shape, after `aa` added one address `count.0`
/// times and `bb` added one `count.1` times, each by a journal publish: lists of that many
/// differences of one cost each.
fn grown(count: (usize, usize)) -> Zones {
    let starts: Vec<ZoneId> = ["aa", "bb"]
        .iter()
        .map(|id| ZoneId::new(id).unwrap())
        .collect();
    let fresh: Vec<Published<'_>> = starts
        .iter()
        .map(|id| Published {
            id,
            how: Publish::Fresh(Fresh::Start),
        })
        .collect();
    let mut live = Zones::new(
        vec![zone("aa", 1, &[]), zone("bb", 1, &[])],
        Served::Upstream,
    )
    .unwrap()
    .with_published(&Zones::default(), &fresh)
    .unwrap()
    .zones;
    for (label, times) in [("aa", count.0), ("bb", count.1)] {
        let id = ZoneId::new(label).unwrap();
        for at in 1..=times {
            let added: Vec<usize> = (1..=at).collect();
            let owners = [name(&format!("x{at}.{label}.example"))];
            let next = zone(label, 1 + u32::try_from(at).unwrap(), &added);
            live = live
                .with_zone(next)
                .unwrap()
                .with_published(
                    &live,
                    &[Published {
                        id: &id,
                        how: Publish::Journal { owners: &owners },
                    }],
                )
                .unwrap()
                .zones;
        }
    }
    live
}

/// The list beside the operator's zone `id` of `zones`.
fn listed<'z>(zones: &'z Zones, id: &ZoneId) -> Option<&'z Differences> {
    zones.differences(zones.operator(id)?)
}

fn lens(zones: &Zones) -> (usize, usize) {
    let len = |label| listed(zones, &ZoneId::new(label).unwrap()).unwrap().len();
    (len("aa"), len("bb"))
}

/// What one difference of these lists holds there: they are all of one shape.
fn cost(zones: &Zones) -> usize {
    let list = listed(zones, &ZoneId::new("aa").unwrap()).unwrap();
    let one = list.iter().next().unwrap();
    size_of::<Arc<dns_proto::transfer::Difference>>() + 2 * size_of::<usize>() + one.heap_size()
}

/// One octet past the budget, the larger list loses its oldest difference, and the other keeps
/// its list, the same `Arc`. The control, a budget of the lists as they are, loses nothing.
#[test]
fn the_largest_list_loses_its_oldest_difference_first() {
    let live = grown((4, 2));
    let heap = live.differences_heap_size();
    let kept = live.with_published_under(&live, &[], heap).unwrap();
    assert_eq!((lens(&kept.zones), kept.emptied.len()), ((4, 2), 0));
    let over = live.with_published_under(&live, &[], heap - 1).unwrap();
    assert_eq!(lens(&over.zones), (3, 2));
    let aa = ZoneId::new("aa").unwrap();
    let oldest = |zones: &Zones| {
        listed(zones, &aa)
            .unwrap()
            .iter()
            .next()
            .unwrap()
            .older_serial()
            .value()
    };
    assert_eq!((oldest(&live), oldest(&over.zones)), (1, 2));
    let bb = ZoneId::new("bb").unwrap();
    assert!(std::ptr::eq(
        listed(&live, &bb).unwrap(),
        listed(&over.zones, &bb).unwrap()
    ));
    assert!(over.zones.lists.in_step());
}

/// Three differences past the budget, the list of four loses two, until it is no longer the
/// larger: the two lists are then of one size, and the one of the larger id, `bb`, is the larger.
/// So `bb` loses the third.
#[test]
fn a_list_stops_losing_once_it_is_no_longer_the_largest() {
    let live = grown((4, 2));
    let budget = live.differences_heap_size() - 3 * cost(&live);
    let evicted = live.with_published_under(&live, &[], budget).unwrap();
    assert_eq!(lens(&evicted.zones), (2, 1));
    assert!(evicted.zones.differences_heap_size() <= budget);
    assert!(evicted.zones.lists.in_step());
}

/// A budget below the empty lists empties every list, names each with `budget`, and ends: an
/// empty list holds its SOA, and stays beside its zone.
#[test]
fn a_budget_below_the_empty_lists_empties_every_list() {
    let live = grown((2, 1));
    let evicted = live.with_published_under(&live, &[], 0).unwrap();
    assert_eq!(lens(&evicted.zones), (0, 0));
    let mut emptied = evicted.emptied.clone();
    emptied.sort_by(|one, other| one.0.cmp(&other.0));
    assert_eq!(
        emptied,
        vec![
            (ZoneId::new("aa").unwrap(), Emptied::Budget),
            (ZoneId::new("bb").unwrap(), Emptied::Budget)
        ]
    );
    assert_eq!(evicted.zones.differences_count(), 0);
    assert_eq!(live.differences_count(), 3);
}

/// A seeded run over five zones of publishes and setters under a budget of the empty lists and
/// 2 KiB more, so the budget takes differences and empties lists. After each
/// step the ordered set equals the sizes of the lists and the total their sum, the lists stay
/// within the budget or are all empty, the count is the sum of their lengths, and from each start
/// the strict apply reaches the zone. The run holds that the budget took differences, and that it
/// emptied a list.
#[test]
fn a_seeded_run_keeps_the_sizes_in_step_and_the_sum_within_the_budget() {
    let labels = ["za", "zb", "zc", "zd", "ze"];
    let ids: Vec<ZoneId> = labels.iter().map(|id| ZoneId::new(id).unwrap()).collect();
    let (mut took, mut emptied) = (0, 0);
    for seed in 1..=20u64 {
        let mut draw = Draw(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut added: Vec<Vec<usize>> = vec![Vec::new(); 5];
        let mut serials = [1u32; 5];
        let fresh: Vec<Published<'_>> = ids
            .iter()
            .map(|id| Published {
                id,
                how: Publish::Fresh(Fresh::Start),
            })
            .collect();
        let zones: Vec<Zone> = labels.iter().map(|label| zone(label, 1, &[])).collect();
        let mut live = Zones::new(zones, Served::Upstream)
            .unwrap()
            .with_published(&Zones::default(), &fresh)
            .unwrap()
            .zones;
        let budget = live.differences_heap_size() + 2 * 1024;
        let mut copies: HashMap<(usize, u32), Secondary> = HashMap::new();
        for (at, id) in ids.iter().enumerate() {
            copies.insert((at, 1), Secondary::of(live.operator(id).unwrap()));
        }
        for _ in 0..40 {
            let at = draw.below(5);
            let host = 1 + draw.below(6);
            match added[at].iter().position(|held| *held == host) {
                Some(place) => {
                    added[at].remove(place);
                }
                None => added[at].push(host),
            }
            serials[at] += 1;
            let next = zone(labels[at], serials[at], &added[at]);
            let built = match draw.below(10) {
                0 => live.with_stopped(&[(ids[at].clone(), Arc::from("x"))]),
                _ => live.with_zone(next).unwrap(),
            };
            let owners = [name(&format!("x{host}.{}.example", labels[at]))];
            let before_count = live.differences_count() + 1;
            let published = built
                .with_published_under(
                    &live,
                    &[Published {
                        id: &ids[at],
                        how: Publish::Journal { owners: &owners },
                    }],
                    budget,
                )
                .unwrap();
            emptied += published
                .emptied
                .iter()
                .filter(|(_, reason)| *reason == Emptied::Budget)
                .count();
            live = published.zones;
            took += usize::from(live.differences_count() < before_count);
            if let Some(zone) = live.operator(&ids[at]).filter(|zone| zone.serves()) {
                copies.insert((at, serials[at]), Secondary::of(zone));
            }
            assert!(live.lists.in_step(), "seed {seed}");
            let all_empty = ids
                .iter()
                .all(|id| listed(&live, id).is_none_or(Differences::is_empty));
            assert!(
                live.differences_heap_size() <= budget || all_empty,
                "seed {seed}: {} past {budget}",
                live.differences_heap_size()
            );
            let count: usize = ids
                .iter()
                .filter_map(|id| listed(&live, id))
                .map(Differences::len)
                .sum();
            assert_eq!(live.differences_count(), count);
            for (each, id) in ids.iter().enumerate() {
                let Some(list) = listed(&live, id) else {
                    continue;
                };
                let now = Secondary::of(live.operator(id).unwrap());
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
    assert!(took > 0 && emptied > 0, "took {took}, emptied {emptied}");
}

/// Two lists of one size, four differences over the budget, lose two differences each, in turn, and
/// each is built again once: two rebuilds. An eviction that built the largest list again after each
/// difference that it dropped built four.
#[test]
fn an_eviction_builds_each_list_that_it_touches_once() {
    let live = grown((3, 3));
    let budget = live.differences_heap_size() - 4 * cost(&live);
    crate::differences::REBUILDS.with(|rebuilds| rebuilds.set(0));
    let evicted = live.with_published_under(&live, &[], budget).unwrap();
    let rebuilds = crate::differences::REBUILDS.with(std::cell::Cell::get);
    assert_eq!(lens(&evicted.zones), (1, 1));
    assert_eq!(rebuilds, 2);
    assert!(evicted.zones.lists.in_step());
}
