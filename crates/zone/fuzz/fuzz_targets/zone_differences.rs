//! Fuzz the differences of a zone: a zone file and a run of updates in, and after each publish a
//! list of differences that the strict apply holds to every version, and never a panic
//! (`docs/12-zone-replication/03-ixfr.md`, task 8).
//!
//! An IXFR answer sends the differences of a list to a secondary, which applies them to the copy
//! that it holds. A difference that does not turn that copy into the zone leaves the secondary
//! with a zone that no version had. So each list must hold, from each of its starts, the change
//! from the version that served there to the zone.
//!
//! The input is the text of `records.zone` up to the first NUL byte, then steps, at most 32. Each
//! step is a byte of how it publishes, a byte of the count of its update records, two bytes of
//! their length, and the records, as an update section carries them. The target writes the header
//! and the zone section itself, for `home.arpa` in class IN. A byte of 0 to 5 publishes as a
//! journal command, with the owners of the records of its change, 6 to 8 as a generation, and 9 or
//! more as a start. The seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.
//!
//! What this target holds, after each step that applies:
//!
//! - `Zone::difference` over the owners of the change equals the difference over every owner,
//!   octet for octet, and two versions whose serial moved always give one, with no limit.
//! - The list ends at the SOA record of the zone in exact form, carries its digest, and counts the
//!   octets of its whole answer as the records of a transfer of it add up. It keeps within them,
//!   within 1,000 differences, and within half the circle of serials. Each difference starts where
//!   the one before it ended, and the last ends at the zone.
//! - From the older serial of each difference, `since` gives the list from there, and its strict
//!   apply to the copy of the version that served at that serial gives the copy of the zone. The
//!   serial of the zone, and a serial one past a start that no difference starts at, give nothing.
//! - Each step publishes as a journal command and as a generation, and the two agree: the same
//!   reasons and the same lists, octet for octet. The target keeps a model of the list: where the
//!   serial moved, the two versions always give a difference with no limit, which the model takes
//!   at its end where it fits the room of a list of it alone, its oldest going while more than
//!   1,000 stay, while the differences pass the whole answer, or while their steps reach half the
//!   circle. Where it does not fit, the model is empty, with the reason `bound`. A step that leaves
//!   the serial leaves the model, and the same list. A start empties it. After each step, whatever
//!   publish the input picks, the list is the model, difference for difference, of its length and
//!   from its oldest start. No publish refuses two versions that served (R-IX7-001 and A-001 of
//!   the review).

#![no_main]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use libfuzzer_sys::fuzz_target;

use dns_proto::transfer::Difference;
use dns_proto::{Name, Record, Update};
use zone::testing::{Secondary, apply_strict};
use zone::{
    Differences, Emptied, Fresh, MAX_DIFFERENCES, Owners, Publish, Published, SerialScheme, Served,
    Zone, ZoneId, Zones,
};

/// The most steps of one input.
const STEPS: usize = 32;

/// The exact form of each record of a difference, in its order.
fn forms(difference: &Difference) -> Vec<Vec<u8>> {
    difference
        .records()
        .map(|record| {
            let mut out = Vec::new();
            let _ = record.write(&mut out);
            out
        })
        .collect()
}

fn exact(record: &Record<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = record.write(&mut out);
    out
}

/// One difference of the model of a list: its records, its octets and the start of its step.
struct Kept {
    forms: Vec<Vec<u8>>,
    octets: usize,
    older: u32,
    step: u64,
}

impl Kept {
    fn of(difference: &Difference) -> Self {
        Self {
            forms: forms(difference),
            octets: difference.wire_len(),
            older: difference.older_serial(),
            step: u64::from(
                difference
                    .newer_serial()
                    .wrapping_sub(difference.older_serial()),
            ),
        }
    }
}

/// The model after `kept` takes `difference` at the end, for a zone whose SOA is `soa` octets and
/// whose whole answer is `whole` octets: the oldest go while more than 1,000 stay, while twice the
/// SOA and the differences pass the whole answer, or while the steps reach half the circle.
fn appended(mut kept: Vec<Kept>, difference: &Difference, soa: usize, whole: usize) -> Vec<Kept> {
    kept.push(Kept::of(difference));
    let over = |kept: &[Kept]| {
        kept.len() > MAX_DIFFERENCES
            || 2 * soa + kept.iter().map(|one| one.octets).sum::<usize>() > whole
            || kept.iter().map(|one| one.step).sum::<u64>() >= 1 << 31
    };
    while over(&kept) {
        kept.remove(0);
    }
    kept
}

/// The list beside the zone `id` of `zones` is the model: the same differences in their order,
/// octet for octet, of the same length and from the same oldest start.
fn holds_the_model(zones: &Zones, id: &ZoneId, model: &[Kept]) {
    let list = zones
        .differences(the_zone(zones, id))
        .expect("a zone that serves has a list");
    assert_eq!(list.len(), model.len(), "the length of the list");
    assert_eq!(
        list.iter().next().map(|one| one.older_serial()),
        model.first().map(|one| one.older),
        "the oldest start"
    );
    let expected: Vec<&Vec<Vec<u8>>> = model.iter().map(|one| &one.forms).collect();
    let held: Vec<Vec<Vec<u8>>> = list.iter().map(|one| forms(one)).collect();
    assert!(
        held.iter().eq(expected.iter().copied()),
        "the list is the model"
    );
}

/// The exact forms of every difference of the list beside the zone `id` of `zones`.
fn list_forms(zones: &Zones, id: &ZoneId) -> Vec<Vec<Vec<u8>>> {
    zones
        .differences(the_zone(zones, id))
        .map(|list| list.iter().map(|one| forms(one)).collect())
        .unwrap_or_default()
}

fn the_zone<'z>(zones: &'z Zones, id: &ZoneId) -> &'z Zone {
    zones
        .iter()
        .find(|zone| zone.id() == id)
        .expect("the zone of the input")
}

/// An UPDATE of `home.arpa` with `count` records in its update section, which `records` holds.
fn message(count: u8, records: &[u8]) -> Vec<u8> {
    let mut out = vec![
        0x12, 0x34, 0x28, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, count, 0x00, 0x00,
    ];
    out.extend_from_slice(&[4, b'h', b'o', b'm', b'e', 4, b'a', b'r', b'p', b'a', 0]);
    out.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
    out.extend_from_slice(records);
    out
}

fuzz_target!(|data: &[u8]| {
    let Some(nul) = data.iter().position(|byte| *byte == 0) else {
        return;
    };
    let Ok(text) = std::str::from_utf8(&data[..nul]) else {
        return;
    };
    let id = ZoneId::new("home-arpa").expect("an id");
    let apex = Name::from_text("home.arpa").expect("the apex");
    let Ok(first) = Zone::read(id.clone(), apex, text) else {
        return;
    };
    let Ok(set) = Zones::new(vec![first], Served::Upstream) else {
        return;
    };
    let start = [Published {
        id: &id,
        how: Publish::Fresh(Fresh::Start),
    }];
    let mut live = set
        .with_published(&Zones::default(), &start)
        .expect("a start publishes")
        .zones;
    let mut copies: HashMap<u32, Secondary> = HashMap::new();
    let zone = the_zone(&live, &id);
    copies.insert(zone.soa().serial, Secondary::of(zone));
    let mut model: Vec<Kept> = Vec::new();
    let mut rest = &data[nul + 1..];
    let mut now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_791_000_000);
    for _ in 0..STEPS {
        let [how, count, high, low, tail @ ..] = rest else {
            break;
        };
        let length = usize::from(u16::from_be_bytes([*high, *low])).min(tail.len());
        let (records, next) = tail.split_at(length);
        rest = next;
        now += Duration::from_secs(1);
        let bytes = message(*count, records);
        let Ok(update) = Update::parse(&bytes) else {
            continue;
        };
        let before = the_zone(&live, &id).clone();
        let Ok(applied) = before.update(&update, SerialScheme::Increment, now) else {
            continue;
        };
        let change = &applied.change;
        let owners: Vec<Name<'static>> = change
            .removed
            .iter()
            .chain(&change.added)
            .chain(&change.off_removed)
            .chain(&change.off_added)
            .map(|record| record.name.clone())
            .collect();
        let after = applied.zone;
        let moved = after.soa().serial != before.soa().serial;
        // Two versions that served, the serial ahead, always give a difference with no limit, and
        // the owners of the change give the same one (R-IX7-001 of the review).
        let expected = moved.then(|| {
            let all = before
                .difference(&after, Owners::All, usize::MAX)
                .expect("two versions that served, the serial ahead, give a difference");
            let of = before
                .difference(&after, Owners::Of(&owners), usize::MAX)
                .expect("the owners of the change give a difference");
            assert_eq!(forms(&of), forms(&all), "the owners of the change");
            all
        });
        // The SOA and the whole answer of the zone after, which the bounds of its list read.
        let soa_octets = after
            .transfer_order()
            .next()
            .expect("a zone that serves sends its SOA")
            .wire_len();
        let whole: usize = after.transfer_order().map(Record::wire_len).sum();
        // Whether that difference fits a list of it alone: the room of RFC 1995 section 5.
        let fits = expected
            .as_ref()
            .map(|difference| 2 * soa_octets + difference.wire_len() <= whole);
        let Ok(next_set) = live.with_zone(after) else {
            continue;
        };
        let list_before = live
            .differences(the_zone(&live, &id))
            .map(|list| list as *const Differences);
        // The same step as a journal and as a generation: one outcome, list for list (A-001).
        let as_journal = next_set
            .with_published(
                &live,
                &[Published {
                    id: &id,
                    how: Publish::Journal { owners: &owners },
                }],
            )
            .expect("the publish of a held zone");
        let as_generation = next_set
            .with_published(
                &live,
                &[Published {
                    id: &id,
                    how: Publish::Generation,
                }],
            )
            .expect("the publish of a held zone");
        assert_eq!(
            as_journal.emptied, as_generation.emptied,
            "journal and generation"
        );
        assert_eq!(
            list_forms(&as_journal.zones, &id),
            list_forms(&as_generation.zones, &id),
            "journal and generation"
        );
        // The one outcome of a journal or a generation, whatever publish the input picks: the
        // difference kept at the end of the model of the list, or the bound where it does not fit,
        // and never a refusal of two versions that served (R-IX7-001 and A-001 of the review).
        let modelled = match (&expected, fits) {
            (Some(difference), Some(true)) => {
                assert!(as_journal.emptied.is_empty(), "{:?}", as_journal.emptied);
                appended(std::mem::take(&mut model), difference, soa_octets, whole)
            }
            (Some(_), _) => {
                assert_eq!(as_journal.emptied, [(id.clone(), Emptied::Bound)]);
                Vec::new()
            }
            (None, _) => {
                assert!(as_journal.emptied.is_empty(), "{:?}", as_journal.emptied);
                assert_eq!(
                    list_before,
                    as_journal
                        .zones
                        .differences(the_zone(&as_journal.zones, &id))
                        .map(|list| list as *const Differences),
                    "a change of times alone keeps the list"
                );
                std::mem::take(&mut model)
            }
        };
        holds_the_model(&as_journal.zones, &id, &modelled);
        let published = match how {
            0..=5 => {
                model = modelled;
                as_journal
            }
            6..=8 => {
                model = modelled;
                as_generation
            }
            _ => {
                let fresh = next_set
                    .with_published(
                        &live,
                        &[Published {
                            id: &id,
                            how: Publish::Fresh(Fresh::Start),
                        }],
                    )
                    .expect("the publish of a held zone");
                assert_eq!(fresh.emptied, [(id.clone(), Emptied::Start)]);
                model = Vec::new();
                holds_the_model(&fresh.zones, &id, &model);
                fresh
            }
        };
        live = published.zones;
        let zone = the_zone(&live, &id);
        let list = live
            .differences(zone)
            .expect("a zone that serves has a list");
        holds_the_model(&live, &id, &model);
        copies.insert(zone.soa().serial, Secondary::of(zone));

        // The list against the zone.
        let soa = zone
            .transfer_order()
            .next()
            .expect("a zone that serves sends its SOA");
        assert_eq!(exact(list.soa()), exact(soa));
        assert_eq!(list.digest(), zone.digest());
        let whole: usize = zone.transfer_order().map(Record::wire_len).sum();
        assert_eq!(list.whole_octets(), whole);
        assert!(
            2 * soa.wire_len() + list.octets() <= whole,
            "the octets of a whole answer"
        );
        assert!(list.len() <= MAX_DIFFERENCES);
        let steps: u64 = list
            .iter()
            .map(|one| u64::from(one.newer_serial().wrapping_sub(one.older_serial())))
            .sum();
        assert!(steps < 1 << 31, "half the circle");
        let differences: Vec<&Arc<Difference>> = list.iter().collect();
        for pair in differences.windows(2) {
            assert_eq!(exact(pair[0].newer()), exact(pair[1].older()), "the chain");
        }
        if let Some(last) = differences.last() {
            assert_eq!(exact(last.newer()), exact(soa), "the end at the zone");
        }

        // Each start, through the strict apply, to the zone.
        let copy = Secondary::of(zone);
        for difference in &differences {
            let from = difference.older_serial();
            let since = list.since(from).expect("a start of the list");
            assert!(Arc::ptr_eq(&since[0], difference));
            let held = copies
                .get(&from)
                .expect("a version that served at each start");
            let applied = apply_strict(held, since.iter().map(AsRef::as_ref));
            assert_eq!(applied.as_ref(), Ok(&copy), "from {from}");
            let past = from.wrapping_add(1);
            if differences.iter().all(|one| one.older_serial() != past) {
                assert!(list.since(past).is_none());
            }
        }
        assert!(list.since(zone.soa().serial).is_none());
    }
});
