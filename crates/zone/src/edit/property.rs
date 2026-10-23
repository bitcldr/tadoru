//! A property test of a whole record change: a drawn request on a drawn zone, in several orders.

use std::time::SystemTime;

use dns_proto::{Name, Record, RecordType, Ttl};

use super::{Add, Edit, EditError, EditLine, EditList, Edited, Item, Lists, Outcome, Sent, SetTtl};
use crate::journal::Transaction;
use crate::testing::{Draw, drawn_zone_with_aliases, sets_in_order};
use crate::update::{Identity, identity};
use crate::{SerialScheme, Zone, ZoneId};

fn ttl(seconds: u32) -> Ttl {
    Ttl::new(seconds).unwrap()
}

/// The one record of `line`, read in a zone at home.arpa with `$TTL 300`.
fn record(line: &str) -> Record<'static> {
    let text = format!("$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n{line}\n");
    let zone = Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &text,
    )
    .unwrap();
    zone.holds()
        .find(|record| !matches!(record.record_type(), RecordType::SOA | RecordType::NS))
        .unwrap()
        .clone()
}

fn item_of(record: &Record<'static>) -> Item {
    Item::new(record.name.clone(), record.rdata.clone())
}

/// A drawn request on `zone`: lines of every list, about records that the zone serves, holds off
/// or does not hold, so some act, some are in effect and some are refused. Each line has a text of
/// its own, which names it whatever its place.
fn drawn_lists(draw: &mut Draw, zone: &Zone) -> Lists {
    let ns = Name::from_text("ns.home.arpa").unwrap();
    let mut served: Vec<Record<'static>> = zone
        .holds()
        .filter(|record| {
            !matches!(record.record_type(), RecordType::SOA | RecordType::NS) && record.name != ns
        })
        .cloned()
        .collect();
    served.sort_by_cached_key(identity);
    let mut off: Vec<Record<'static>> = zone.turned_off().to_vec();
    off.sort_by_cached_key(identity);
    let mut lists = Lists::default();
    for at in 0..=draw.below(8) {
        let new = record(&format!(
            "n{} IN A 192.0.2.{}",
            draw.below(3),
            draw.below(250)
        ));
        let pool: &[Record<'static>] = match draw.below(3) {
            0 => &served,
            1 => &off,
            _ => std::slice::from_ref(&new),
        };
        let Some(chosen) = (!pool.is_empty()).then(|| pool[draw.below(pool.len())].clone()) else {
            continue;
        };
        let text = format!("line {at}");
        match draw.below(5) {
            0 => {
                let lifetime = match draw.below(3) {
                    0 => Some(ttl([60, 300, 600][draw.below(3)])),
                    _ => None,
                };
                lists.add.push(Sent {
                    item: Add {
                        item: item_of(&chosen),
                        lifetime,
                    },
                    text,
                });
            }
            1 => lists.remove.push(Sent {
                item: item_of(&chosen),
                text,
            }),
            2 => lists.turn_off.push(Sent {
                item: item_of(&chosen),
                text,
            }),
            3 => lists.turn_on.push(Sent {
                item: item_of(&chosen),
                text,
            }),
            _ => lists.set_ttl.push(SetTtl {
                owner: chosen.name.clone(),
                rtype: chosen.record_type(),
                ttl: ttl([60, 300, 600][draw.below(3)]),
            }),
        }
    }
    lists
}

/// `lists` with each list in a drawn order.
fn shuffled(draw: &mut Draw, lists: &Lists) -> Lists {
    fn shuffle<T: Clone>(draw: &mut Draw, items: &[T]) -> Vec<T> {
        let mut items = items.to_vec();
        for at in (1..items.len()).rev() {
            items.swap(at, draw.below(at + 1));
        }
        items
    }
    Lists {
        add: shuffle(draw, &lists.add),
        remove: shuffle(draw, &lists.remove),
        turn_off: shuffle(draw, &lists.turn_off),
        turn_on: shuffle(draw, &lists.turn_on),
        set_ttl: shuffle(draw, &lists.set_ttl),
    }
}

/// What a result says, whatever the order sent: a refusal by its rule and the text of the line it
/// names, and a change by its records, the zone after set by set in order, its list of records
/// turned off and its serial, with the outcome of each line by its text.
#[derive(Debug, PartialEq)]
enum Said {
    Refused(Option<&'static str>, String),
    Unchanged(Vec<(String, EditList, Outcome)>, u32),
    Applied {
        change: [Vec<Identity>; 4],
        sets: std::collections::BTreeMap<(Vec<u8>, u16), Vec<Identity>>,
        off: Vec<Identity>,
        serial: u32,
        outcomes: Vec<(String, EditList, Outcome)>,
    },
}

fn said(edit: &Edit, result: &Result<Edited, EditError>) -> Said {
    let text = |line| {
        edit.text(line)
            .map(|text| text.into_owned())
            .unwrap_or_default()
    };
    let by_text = |outcomes: &super::Outcomes| {
        // One outcome per line, in the order of `Edit::each`, before they are put in the order
        // of their text (RZ7-006).
        let sent: Vec<EditList> = edit.each().map(EditLine::list).collect();
        let told: Vec<EditList> = outcomes.lines().iter().map(|(list, _)| *list).collect();
        assert_eq!(told, sent, "the lists of the outcomes");
        let mut lines: Vec<(String, EditList, Outcome)> = edit
            .each()
            .zip(outcomes.lines())
            .map(|(line, (list, outcome))| (text(line), *list, *outcome))
            .collect();
        lines.sort_by(|left, right| format!("{left:?}").cmp(&format!("{right:?}")));
        lines
    };
    let ids =
        |records: &[Record<'static>]| -> Vec<Identity> { records.iter().map(identity).collect() };
    match result {
        Err(error) => Said::Refused(
            error.rule(),
            match error.line() {
                Some(line) => text(line),
                None => format!("{error:?}"),
            },
        ),
        Ok(Edited::Unchanged { outcomes, serial }) => Said::Unchanged(by_text(outcomes), *serial),
        Ok(Edited::Applied { applied, outcomes }) => Said::Applied {
            change: [
                ids(&applied.change.removed),
                ids(&applied.change.added),
                ids(&applied.change.off_removed),
                ids(&applied.change.off_added),
            ],
            sets: sets_in_order(&applied.zone),
            off: ids(applied.zone.turned_off()),
            serial: applied.zone.soa().serial,
            outcomes: by_text(outcomes),
        },
    }
}

/// The rule token of every refusal of a record change, a closed set: a new one is added here on
/// purpose (RZ7-007).
const REFUSALS: [&str; 12] = [
    "kind",
    "outside-zone",
    "turned-off",
    "absent",
    "two-lifetimes",
    "lifetime-differs",
    "replaces-record",
    "last-apex-ns",
    "cname-beside-data",
    "data-at-cname",
    "broken",
    "change-too-large",
];

/// The serial of the zone of `seed`: 1, the serials at the turns of the space of serials, and one
/// drawn, so the serial after a change is held to the scheme beyond 1 (RZ7-004). From the seed,
/// so the draws of the zone and the request stay as they are.
fn serial_of(seed: u64) -> u32 {
    match seed % 6 {
        0 => 1,
        1 => 2,
        2 => 0x7FFF_FFFF,
        3 => 0x8000_0000,
        4 => u32::MAX,
        _ => u32::try_from(seed.wrapping_mul(0x9E37_79B9) >> 32).unwrap(),
    }
}

fn edit_of(zone: &Zone, edit: &Edit) -> Result<Edited, EditError> {
    zone.edit(
        edit,
        SerialScheme::Increment,
        ttl(300),
        SystemTime::UNIX_EPOCH,
    )
}

/// A drawn request, over 800 seeds, gives one result in four orders: the same refusal naming the same line, or the
/// same change, zone and outcome of each line. Where it changes nothing, every outcome is in
/// effect and the serial stays; where it changes the zone, the change is not empty, the serial
/// moves once, the replay of the change gives the zone after, and the same request again on the
/// zone after is unchanged (ADR-095 Decision 3).
#[test]
fn a_record_change_gives_one_result_in_every_order_and_holds_again() {
    let (mut applied_count, mut unchanged_count, mut refused_count) = (0, 0, 0);
    for seed in 1..=800u64 {
        let mut draw = Draw(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1);
        // An ANAME, which no line of a request touches, and which the change and its replay keep,
        // and two records with a time, which a request can touch (ADR-156).
        let before = drawn_zone_with_aliases(
            &mut draw,
            serial_of(seed),
            "lb IN ANAME h1.home.arpa.\n\
             m1 IN A 192.0.2.201 ;refreshed=2026-10-01T00:00:00Z\n\
             m2 60 IN TXT \"aged\" ;refreshed=2026-10-02T00:00:00Z\n",
        );
        let lists = drawn_lists(&mut draw, &before);
        let Ok(edit) = Edit::new(lists.clone()) else {
            continue;
        };
        let first = edit_of(&before, &edit);
        let told = said(&edit, &first);
        for _ in 0..3 {
            let other = Edit::new(shuffled(&mut draw, &lists)).unwrap();
            assert_eq!(said(&other, &edit_of(&before, &other)), told, "seed {seed}");
        }
        match first {
            // A refusal of the closed set, and never a defect of this build or a guard
            // (RZ7-007).
            Err(EditError::Refused(refusal)) => {
                assert!(
                    REFUSALS.contains(&refusal.rule()),
                    "seed {seed}: {refusal:?}"
                );
                refused_count += 1;
            }
            Err(error) => panic!("seed {seed}: {error:?}"),
            Ok(Edited::Unchanged { outcomes, serial }) => {
                assert_eq!(outcomes.lines().len(), edit.len());
                assert!(outcomes.unchanged());
                assert_eq!(serial, before.soa().serial);
                unchanged_count += 1;
            }
            Ok(Edited::Applied { applied, outcomes }) => {
                assert_eq!(outcomes.lines().len(), edit.len());
                assert!(!outcomes.unchanged() && !applied.change.is_empty());
                // The serial moves once, by the scheme in use (RZ7-004).
                assert_eq!(
                    applied.zone.soa().serial,
                    before.soa().serial.wrapping_add(1),
                    "seed {seed}"
                );
                let transaction = Transaction::change(
                    1,
                    (before.soa().serial, applied.zone.soa().serial),
                    0,
                    [0; 16],
                    &applied.change,
                )
                .unwrap();
                // The replay gives the zone after whole: every set, the ANAMEs, the records
                // turned off and every state of the zone (RZ7-005).
                let replayed = before.replay(&transaction).unwrap();
                assert_eq!(replayed, applied.zone, "seed {seed}");
                // The bound of the text after is the bound before, carried by the change, with
                // the mark of each timed record (ADR-094, ADR-156 point 5).
                assert_eq!(
                    applied
                        .change
                        .text_bound_after(&before, before.text_bound()),
                    Some(applied.zone.text_bound()),
                    "seed {seed}"
                );
                // Every time of the zone after is the time of a record that it serves (A1a2).
                assert_eq!(
                    applied.zone.times.len(),
                    applied.zone.times().len(),
                    "seed {seed}"
                );
                // The same request again changes nothing: an outcome per line, each in effect,
                // and the serial of the zone after (RZ7-003).
                let Edited::Unchanged {
                    outcomes: again,
                    serial,
                } = edit_of(&applied.zone, &edit).unwrap()
                else {
                    panic!("seed {seed}: the same request again changed the zone");
                };
                assert_eq!(again.lines().len(), edit.len(), "seed {seed}");
                assert!(
                    again
                        .lines()
                        .iter()
                        .all(|(_, outcome)| *outcome == Outcome::InEffect),
                    "seed {seed}: {again:?}"
                );
                assert_eq!(serial, applied.zone.soa().serial, "seed {seed}");
                applied_count += 1;
            }
        }
    }
    // The draws reach each kind of result.
    assert!(
        applied_count > 120 && unchanged_count > 20 && refused_count > 20,
        "{applied_count} {unchanged_count} {refused_count}"
    );
}

/// The seeds of the fuzz target `zone_edit`: a zone at home.arpa, a NUL, and the lines of a
/// request, each led by the byte of its list. Each one is a request that this test makes apply,
/// refuse, or change nothing, so the fuzzer starts from each kind of result. Written by
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`, and held to that writer here.
#[test]
fn seeds_for_the_zone_edit_target() {
    const ZONE: &str = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                        ns IN A 192.0.2.1\nwww 600 IN A 192.0.2.10\nalias IN CNAME www\n\
                        ;off nas IN A 192.0.2.5\n;off c IN CNAME www\n;off c IN A 192.0.2.7\n";
    let seeds = [
        (
            "applies",
            "anew IN A 192.0.2.40\nrwww IN A 192.0.2.10\nnnas IN A 192.0.2.5\n",
            "applied",
        ),
        (
            "retimes",
            "twww 60 IN A 192.0.2.10\nAwww 60 IN A 192.0.2.11\nfalias IN CNAME www\n",
            "applied",
        ),
        (
            "unchanged",
            "awww IN A 192.0.2.10\nrnone IN A 192.0.2.99\nfnas IN A 192.0.2.5\n",
            "unchanged",
        ),
        (
            "refused",
            "nc IN CNAME www\nnc IN A 192.0.2.7\n",
            "cname-beside-data",
        ),
        ("replaces", "aalias IN CNAME ns\n", "replaces-record"),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/zone_edit");
    let zone = Zone::read(
        ZoneId::new("fuzz").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        ZONE,
    )
    .unwrap();
    for (label, request, result) in seeds {
        let mut bytes = ZONE.as_bytes().to_vec();
        bytes.push(0);
        bytes.extend_from_slice(request.as_bytes());
        // Each seed reaches the result it is for, read as the target reads it.
        let mut lists = Lists::default();
        for (at, line) in request.lines().enumerate() {
            let (tag, rest) = line.split_at(1);
            let record = record(rest);
            let item = item_of(&record);
            let text = format!("line {at}");
            match tag {
                "a" | "A" => lists.add.push(Sent {
                    item: Add {
                        item,
                        lifetime: (tag == "A").then_some(record.ttl),
                    },
                    text,
                }),
                "r" => lists.remove.push(Sent { item, text }),
                "f" => lists.turn_off.push(Sent { item, text }),
                "n" => lists.turn_on.push(Sent { item, text }),
                _ => lists.set_ttl.push(SetTtl {
                    owner: record.name.clone(),
                    rtype: record.record_type(),
                    ttl: record.ttl,
                }),
            }
        }
        let got = match edit_of(&zone, &Edit::new(lists).unwrap()) {
            Ok(Edited::Applied { .. }) => "applied",
            Ok(Edited::Unchanged { .. }) => "unchanged",
            Err(error) => error.rule().unwrap_or("none"),
        };
        assert_eq!(got, result, "{label}");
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
