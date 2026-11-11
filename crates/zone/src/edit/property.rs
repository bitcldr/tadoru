//! A property test of a whole record change: a drawn request on a drawn zone, in several orders.

use std::time::SystemTime;

use dns_proto::{Name, RData, Record, RecordType, Ttl};

use super::{
    Add, AddLifetimes, Edit, EditError, EditLine, EditList, Edited, Item, Lists, Note, NoteField,
    Outcome, Replace, Sent, SetTtl,
};
use crate::journal::Transaction;
use crate::testing::{Draw, drawn_zone_with_aliases, sets_in_order};
use crate::update::{Identity, identity};
use crate::{SerialScheme, Zone, ZoneId};

fn ttl(seconds: u32) -> Ttl {
    Ttl::new(seconds).unwrap()
}

/// The one record of `line`, read in a zone at home.arpa with `$TTL 300`: any record but the SOA
/// and the NS record `ns` of the apex that the text around it holds, told by its owner and its
/// data together, so a line can be an NS record, `ns.home.arpa.` as the server of a delegation
/// too. A line that is that very record of the apex reads as it.
fn record(line: &str) -> Record<'static> {
    let read = |head: &str| {
        Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            &format!("$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n{head}{line}\n"),
        )
    };
    let apex = Name::from_text("home.arpa").unwrap();
    let held = RData::Ns(Name::from_text("ns.home.arpa").unwrap());
    let synthetic = |record: &Record<'_>| record.name == apex && record.rdata == held;
    // The record of the apex twice is a zone that does not read.
    let found = read("@ IN NS ns\n").ok().and_then(|zone| {
        zone.holds()
            .find(|record| record.record_type() != RecordType::SOA && !synthetic(record))
            .cloned()
    });
    // The line is the record of the apex itself: the zone without the one around it holds it.
    found.unwrap_or_else(|| {
        read("")
            .unwrap()
            .holds()
            .find(|record| synthetic(record))
            .unwrap()
            .clone()
    })
}

/// The lifetime that the set of each add of `lists` has in `after`, where the change applied,
/// read from the request and the zone before alone (ADR-095 Decision 3, ADR-334 point 9): the
/// `set_ttl` item of the set, else the lifetime that `before` serves it with, else the lifetime
/// that an add of the set states, else 600 for an NS set and 300 for any other. A set that a turn
/// on names is passed over, because the `;off` line gives its lifetime. A replaced set takes the
/// lifetime that an add states before the lifetime served, and a turn on states none there
/// (ADR-334 point 8). The answer counts the NS sets checked by the rule that gave each:
/// `set_ttl`, served, stated, and the lifetime of NS.
fn check_lifetimes(before: &Zone, lists: &Lists, after: &Zone, seed: u64) -> [usize; 4] {
    let mut counted = [0; 4];
    let same = |record: &Record<'_>, owner: &Name<'_>, rtype: RecordType| {
        record.record_type() == rtype
            && record
                .name
                .to_string()
                .eq_ignore_ascii_case(&owner.to_string())
    };
    for add in &lists.add {
        let (owner, rtype) = (add.item.item.owner(), add.item.item.record_type());
        let set: Vec<u32> = after
            .holds()
            .filter(|record| same(record, owner, rtype))
            .map(|record| record.ttl.seconds())
            .collect();
        let turned_on = lists.turn_on.iter().any(|line| {
            line.item
                .owner()
                .to_string()
                .eq_ignore_ascii_case(&owner.to_string())
                && line.item.record_type() == rtype
        });
        let replaced = lists.replace.iter().any(|item| {
            item.rtype == rtype
                && item
                    .owner
                    .to_string()
                    .eq_ignore_ascii_case(&owner.to_string())
        });
        if set.is_empty() || (turned_on && !replaced) {
            continue;
        }
        let named = lists.set_ttl.iter().find(|item| {
            item.rtype == rtype
                && item
                    .owner
                    .to_string()
                    .eq_ignore_ascii_case(&owner.to_string())
        });
        let served = before.holds().find(|record| same(record, owner, rtype));
        let stated = lists
            .add
            .iter()
            .filter(|other| {
                other.item.item.record_type() == rtype
                    && other
                        .item
                        .item
                        .owner()
                        .to_string()
                        .eq_ignore_ascii_case(&owner.to_string())
            })
            .find_map(|other| other.item.lifetime);
        let (rule, wanted) = match (named, served, stated) {
            (Some(item), _, _) => (0, item.ttl.seconds()),
            (None, _, Some(ttl)) if replaced => (2, ttl.seconds()),
            (None, Some(record), _) => (1, record.ttl.seconds()),
            (None, None, Some(ttl)) => (2, ttl.seconds()),
            (None, None, None) if rtype == RecordType::NS => (3, 600),
            (None, None, None) => (3, 300),
        };
        if rtype == RecordType::NS {
            counted[rule] += 1;
        }
        assert!(
            set.iter().all(|ttl| *ttl == wanted),
            "seed {seed}: {owner} {rtype} is at {set:?}, and the rules give {wanted}"
        );
    }
    counted
}

/// Each replaced set of `lists`, applied: the zone after serves exactly the records that the adds
/// and the turns on of the set name, and holds off the records of the set that `before` held off,
/// less those that a removal or a turn on names, with those that a turn off names (ADR-334 point
/// 8). By identity, from the request and the zone before alone.
fn check_replaced(before: &Zone, lists: &Lists, after: &Zone, seed: u64) {
    let of = |owner: &Name<'_>, rtype: RecordType, record: &Record<'_>| {
        record.record_type() == rtype
            && record
                .name
                .to_string()
                .eq_ignore_ascii_case(&owner.to_string())
    };
    for item in &lists.replace {
        let in_set = |line: &Item| {
            line.record_type() == item.rtype
                && line
                    .owner()
                    .to_string()
                    .eq_ignore_ascii_case(&item.owner.to_string())
        };
        let mut wanted: Vec<crate::RecordKey> = lists
            .add
            .iter()
            .map(|sent| &sent.item.item)
            .chain(lists.turn_on.iter().map(|sent| &sent.item))
            .filter(|line| in_set(line))
            .map(Item::key)
            .collect();
        wanted.sort();
        wanted.dedup();
        let mut served: Vec<crate::RecordKey> = after
            .holds()
            .filter(|record| of(&item.owner, item.rtype, record))
            .map(crate::record_key)
            .collect();
        served.sort();
        assert_eq!(
            served, wanted,
            "seed {seed}: the replaced set {}",
            item.owner
        );
        let named = |list: &[Sent<Item>], key: &crate::RecordKey| {
            list.iter().any(|sent| sent.item.key() == *key)
        };
        let mut off: Vec<crate::RecordKey> = before
            .turned_off()
            .iter()
            .filter(|record| of(&item.owner, item.rtype, record))
            .map(crate::record_key)
            .filter(|key| !named(&lists.remove, key) && !named(&lists.turn_on, key))
            .chain(
                lists
                    .turn_off
                    .iter()
                    .filter(|sent| in_set(&sent.item))
                    .map(|sent| sent.item.key()),
            )
            .collect();
        off.sort();
        off.dedup();
        let mut held_off: Vec<crate::RecordKey> = after
            .turned_off()
            .iter()
            .filter(|record| of(&item.owner, item.rtype, record))
            .map(crate::record_key)
            .collect();
        held_off.sort();
        assert_eq!(
            held_off, off,
            "seed {seed}: the records off of {}",
            item.owner
        );
    }
}

/// The notes of `record` in `zone` as plain values: its comment and its expiry time.
type Plain = (Option<String>, Option<u64>);

/// A record of a zone by its identity, with its notes as plain values.
type NotesOf = (Identity, Plain);

fn plain(zone: &Zone, key: &crate::RecordKey) -> Option<Plain> {
    zone.notes.get(key).map(|notes| {
        (
            notes.comment().map(|comment| comment.as_str().to_owned()),
            notes.expiry().map(crate::Expiry::get),
        )
    })
}

/// The notes of each record of `lists`, applied, against a model of keep, clear and set over the
/// notes before, which shares no code with the planner: a note gives its record the result, and a
/// record that an add brings as new and no note names has none (ADR-334 point 8).
fn check_notes(before: &Zone, lists: &Lists, after: &Zone, seed: u64) {
    for note in &lists.notes {
        let key = note.item.key();
        let (comment, expiry) = plain(before, &key).unwrap_or_default();
        let comment = match &note.comment {
            NoteField::Keep => comment,
            NoteField::Clear => None,
            NoteField::Set(text) => Some(text.clone()),
        };
        let expiry = match note.expires_at {
            NoteField::Keep => expiry,
            NoteField::Clear => None,
            NoteField::Set(seconds) => Some(seconds),
        };
        let wanted = (comment.is_some() || expiry.is_some()).then_some((comment, expiry));
        assert_eq!(
            plain(after, &key),
            wanted,
            "seed {seed}: the notes of {}",
            note.item.owner()
        );
    }
    for add in &lists.add {
        let key = add.item.item.key();
        let new = !before
            .holds()
            .chain(before.turned_off())
            .any(|held| crate::record_key(held) == key);
        if new && !lists.notes.iter().any(|note| note.item.key() == key) {
            assert_eq!(
                plain(after, &key),
                None,
                "seed {seed}: a new record with notes"
            );
        }
    }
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
        // A record that may be new: an address, an NS record of a new delegation, one of the
        // delegation `sub` that the zone serves, or one of the apex.
        let server = draw.below(3);
        let new = record(&match draw.below(5) {
            0 => format!("cut{} IN NS ns{server}.example.net.", draw.below(2)),
            1 => format!(
                "{} IN NS ns{server}.example.net.",
                ["sub", "@"][draw.below(2)]
            ),
            _ => format!("n{} IN A 192.0.2.{}", draw.below(3), draw.below(250)),
        });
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
    // A note of a record of a line, of a served record or of a record off, in about a third of the
    // requests: each field kept, cleared or set, with now and then a comment of another form.
    if draw.below(3) == 0 {
        let pool: Vec<Item> = lists
            .add
            .iter()
            .map(|sent| sent.item.item.clone())
            .chain(lists.turn_off.iter().map(|sent| sent.item.clone()))
            .chain(served.iter().map(item_of))
            .chain(off.iter().map(item_of))
            .collect();
        for at in 0..=draw.below(2) {
            if pool.is_empty() {
                break;
            }
            let item = pool[draw.below(pool.len())].clone();
            let comment = match draw.below(4) {
                0 => NoteField::Keep,
                1 => NoteField::Clear,
                2 if draw.below(8) == 0 => NoteField::Set(String::from(" bad")),
                _ => NoteField::Set(format!("note {at}")),
            };
            let expires_at = match draw.below(10) {
                0 => NoteField::Clear,
                1 => NoteField::Set(2_000_000 + u64::try_from(at).unwrap_or(0)),
                _ => NoteField::Keep,
            };
            lists.notes.push(Note {
                item,
                comment,
                expires_at,
            });
        }
    }
    // A replace of the set of a line, of a served record, or now and then of the NS set of the
    // apex, in about a third of the requests (ADR-334 point 8).
    if draw.below(3) == 0 {
        let apex = zone.apex().clone();
        let named: Vec<(Name<'static>, RecordType)> = lists
            .add
            .iter()
            .map(|sent| &sent.item.item)
            .chain(lists.turn_on.iter().map(|sent| &sent.item))
            .chain(lists.remove.iter().map(|sent| &sent.item))
            .map(|item| (item.owner().clone(), item.record_type()))
            .chain(
                served
                    .iter()
                    .map(|record| (record.name.clone(), record.record_type())),
            )
            .chain((draw.below(4) == 0).then_some((apex, RecordType::NS)))
            .collect();
        if named.is_empty() {
            return lists;
        }
        for _ in 0..=draw.below(2) {
            let (owner, rtype) = named[draw.below(named.len())].clone();
            lists.replace.push(Replace { owner, rtype });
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
        replace: shuffle(draw, &lists.replace),
        notes: shuffle(draw, &lists.notes),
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
        /// The notes of the change in its order, and the notes of the zone after.
        notes: (Vec<(Identity, Option<Plain>)>, Vec<NotesOf>),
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
            notes: (
                applied
                    .change
                    .notes()
                    .iter()
                    .map(|noted| {
                        let notes = noted.notes.as_ref().map(|notes| {
                            (
                                notes.comment().map(|comment| comment.as_str().to_owned()),
                                notes.expiry().map(crate::Expiry::get),
                            )
                        });
                        (identity(&noted.record), notes)
                    })
                    .collect(),
                applied
                    .zone
                    .notes()
                    .into_iter()
                    .filter_map(|(record, _)| {
                        Some((
                            identity(record),
                            plain(&applied.zone, &crate::record_key(record))?,
                        ))
                    })
                    .collect(),
            ),
            sets: sets_in_order(&applied.zone),
            off: ids(applied.zone.turned_off()),
            serial: applied.zone.soa().serial,
            outcomes: by_text(outcomes),
        },
    }
}

/// The rule token of every refusal of a record change, a closed set: a new one is added here on
/// purpose (RZ7-007).
const REFUSALS: [&str; 15] = [
    "kind",
    "outside-zone",
    "turned-off",
    "absent",
    "two-lifetimes",
    "lifetime-differs",
    "replaces-record",
    "last-apex-ns",
    "apex-ns-expiry",
    "cname-beside-data",
    "data-at-cname",
    "broken",
    "change-too-large",
    "expiry-off",
    "expiry-time",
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

/// The time of the lock of these tests and of the fuzz target `zone_edit`, 1,000,000 seconds after
/// 1970, so a note can set a time before it.
const NOW: u64 = 1_000_000;

fn edit_of(zone: &Zone, edit: &Edit) -> Result<Edited, EditError> {
    zone.edit(
        edit,
        SerialScheme::Increment,
        AddLifetimes::new(ttl(300)).with_ns(ttl(600)),
        SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(NOW),
    )
}

/// A drawn request, over 1,200 seeds, gives one result in four orders: the same refusal naming the same line, or the
/// same change, zone and outcome of each line. Where it changes nothing, every outcome is in
/// effect and the serial stays; where it changes the zone, the change is not empty, the serial
/// moves once, the replay of the change gives the zone after, and the same request again on the
/// zone after is unchanged (ADR-095 Decision 3).
#[test]
fn a_record_change_gives_one_result_in_every_order_and_holds_again() {
    let (mut applied_count, mut unchanged_count, mut refused_count) = (0, 0, 0);
    let mut notes_alone = 0;
    let mut ns_sets = [0; 4];
    for seed in 1..=1200u64 {
        let mut draw = Draw(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1);
        // An ANAME, which no line of a request touches, and which the change and its replay keep,
        // and two records with a time, which a request can touch (ADR-156).
        let before = drawn_zone_with_aliases(
            &mut draw,
            serial_of(seed),
            "lb IN ANAME h1.home.arpa.\n\
             m1 IN A 192.0.2.201 ;refreshed=2026-10-01T00:00:00Z\n\
             m2 60 IN TXT \"aged\" ;refreshed=2026-10-02T00:00:00Z\n\
             sub 900 IN NS ns.example.net.\n",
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
                let counted = check_lifetimes(&before, &lists, &applied.zone, seed);
                check_replaced(&before, &lists, &applied.zone, seed);
                check_notes(&before, &lists, &applied.zone, seed);
                for (sum, count) in ns_sets.iter_mut().zip(counted) {
                    *sum += count;
                }
                // The serial moves once, by the scheme in use (RZ7-004), and a change of notes
                // alone keeps it (ADR-334 point 3).
                let change = &applied.change;
                let records = !(change.removed.is_empty()
                    && change.added.is_empty()
                    && change.off_removed.is_empty()
                    && change.off_added.is_empty());
                let moved = match records {
                    true => before.soa().serial.wrapping_add(1),
                    false => before.soa().serial,
                };
                assert_eq!(applied.zone.soa().serial, moved, "seed {seed}");
                notes_alone += usize::from(!records);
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
    // The draws reach each kind of result, and a change of notes alone, which needs every other
    // line in effect, a few times.
    assert!(
        applied_count > 120 && unchanged_count > 20 && refused_count > 20 && notes_alone > 1,
        "{applied_count} {unchanged_count} {refused_count} {notes_alone}"
    );
    // And the NS sets of the adds reach each rule of their lifetime: a set_ttl item, the
    // lifetime that the zone serves, the lifetime that an add states, and the lifetime of NS.
    // The draws are fixed, so the counts are too: an NS set with a set_ttl item is rare.
    let [named, served, stated, default] = ns_sets;
    assert!(
        named > 0 && served > 5 && stated > 5 && default > 5,
        "{ns_sets:?}"
    );
}

/// Whether the NS records that the apex of `timed` serves after `lists`, read from the request
/// alone, hold one with no expiry time in `timed`: those served before, by identity, less each
/// removal and turn off, with each add and turn on of an NS of the apex. A record that `timed` does
/// not hold, served or off, is new and has none. The model of a request that the engine refused,
/// which gives no zone after (review NE-C2-001).
fn left_untimed(timed: &Zone, lists: &Lists) -> bool {
    let apex = timed.apex();
    let mut left: std::collections::HashSet<crate::RecordKey> = timed
        .holds()
        .filter(|record| record.name == *apex && record.record_type() == RecordType::NS)
        .map(crate::record_key)
        .collect();
    // A replace of the NS set of the apex keeps only the records that a record line names.
    if lists
        .replace
        .iter()
        .any(|item| item.owner == *apex && item.rtype == RecordType::NS)
    {
        let named: std::collections::HashSet<crate::RecordKey> = lists
            .add
            .iter()
            .map(|sent| sent.item.item.key())
            .chain(
                lists
                    .remove
                    .iter()
                    .chain(&lists.turn_off)
                    .chain(&lists.turn_on)
                    .map(|sent| sent.item.key()),
            )
            .collect();
        left.retain(|key| named.contains(key));
    }
    for sent in lists.remove.iter().chain(&lists.turn_off) {
        left.remove(&sent.item.key());
    }
    let come = lists
        .add
        .iter()
        .map(|sent| &sent.item.item)
        .chain(lists.turn_on.iter().map(|sent| &sent.item));
    for item in come.filter(|item| item.owner() == apex && item.record_type() == RecordType::NS) {
        left.insert(item.key());
    }
    left.iter().any(|key| timed.expiry_of_key(key).is_none())
}

/// The rules that the engine judges after the planner, so after `apex-ns-expiry`.
const AFTER_THE_PLANNER: [&str; 4] = [
    "cname-beside-data",
    "data-at-cname",
    "broken",
    "change-too-large",
];

/// The rule of the NS record of the apex with no expiry time, against a model that shares no code
/// with the planner (ADR-334 point 5). Each drawn request runs on a drawn zone with the NS records
/// `ns0.example.net.` and `ns1.example.net.` at its apex and `ns2.example.net.` turned off there,
/// and on the same zone where every one of them but `ns0` has an expiry time. The zone without
/// the times is the oracle. Where it applies the request, the model reads the NS records that the
/// apex of its zone after serves: one whose identity the zone with the times holds, served or off,
/// keeps its expiry time there, and a new one has none. Where none is left without a time, the zone
/// with the times refuses the request with `apex-ns-expiry`, and otherwise gives the same change. A
/// refusal of the oracle is the same refusal, or `apex-ns-expiry` where the engine refused the
/// oracle after the planner and the request, by a model of its own, leaves no NS without a time
/// (reviews NE-C-002, NE-A-002 and NE-C2-001). The draws reach the refusal. Break:
/// count the records turned on, or none, as without a time in `keeps_untimed_apex_ns`.
#[test]
fn a_record_change_keeps_one_ns_of_the_apex_without_an_expiry_time() {
    let ns0 = RData::Ns(Name::from_text("ns0.example.net").unwrap());
    let apex = Name::from_text("home.arpa").unwrap();
    let mut reached = 0;
    for seed in 1..=2000u64 {
        let mut draw = Draw(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let plain = drawn_zone_with_aliases(
            &mut draw,
            serial_of(seed),
            "@ IN NS ns0.example.net.\n@ IN NS ns1.example.net.\n;off @ IN NS ns2.example.net.\n",
        );
        let notes: std::collections::HashMap<crate::RecordKey, crate::Notes> = plain
            .holds()
            .chain(plain.turned_off())
            .filter(|record| {
                record.name == apex && record.record_type() == RecordType::NS && record.rdata != ns0
            })
            .map(|record| {
                let expiry = crate::Expiry::new(1_800_000_000);
                (
                    crate::record_key(record),
                    crate::Notes::new(None, expiry).unwrap(),
                )
            })
            .collect();
        let mut timed = plain.clone();
        timed.keep_notes(notes, plain.soa_comment().cloned());
        // The zone without the times is no oracle for a note, which clears a time in one zone and
        // not in the other (review ZR-P-002), so this test sends none.
        let mut lists = drawn_lists(&mut draw, &plain);
        lists.notes.clear();
        let Ok(edit) = Edit::new(lists.clone()) else {
            continue;
        };
        let oracle = edit_of(&plain, &edit);
        let judged = edit_of(&timed, &edit);
        // The model: an NS that the apex of `after` serves is without a time where the zone with
        // the times holds no record of its identity with one.
        let untimed = |after: &Zone| {
            after.holds().any(|record| {
                record.name == apex
                    && record.record_type() == RecordType::NS
                    && !timed.holds().chain(timed.turned_off()).any(|held| {
                        crate::record_key(held) == crate::record_key(record)
                            && timed.expiry_of(held).is_some()
                    })
            })
        };
        match (&oracle, &judged) {
            (Ok(Edited::Applied { applied, .. }), Err(EditError::Refused(refusal)))
                if !untimed(&applied.zone) =>
            {
                assert_eq!(refusal.rule(), "apex-ns-expiry", "seed {seed}");
                reached += 1;
            }
            (Ok(Edited::Applied { applied, .. }), Ok(Edited::Applied { applied: kept, .. })) => {
                assert!(untimed(&applied.zone), "seed {seed}");
                assert_eq!(kept.change, applied.change, "seed {seed}");
            }
            (Ok(Edited::Unchanged { .. }), Ok(Edited::Unchanged { .. })) => {}
            (Err(EditError::Refused(one)), Err(EditError::Refused(other))) => {
                // The rule stands in for a later refusal only where the request leaves no NS of
                // the apex without a time, by the model of the request (review NE-C2-001).
                let later = AFTER_THE_PLANNER.contains(&one.rule());
                let broken =
                    later && other.rule() == "apex-ns-expiry" && !left_untimed(&timed, &lists);
                assert!(
                    one.rule() == other.rule() || broken,
                    "seed {seed}: {one:?} against {other:?}"
                );
            }
            (oracle, judged) => panic!("seed {seed}: {oracle:?} against {judged:?}"),
        }
    }
    assert!(reached > 3, "{reached}");
}

/// The note of the line `rest` at `at`, as the fuzz target `zone_edit` reads a line led by `N`: a
/// letter for the comment and one for the time, each `k` to keep and `x` to clear, then the record.
/// A comment set is the text after the last `;` of the line, unchecked, or `note <at>`. A time
/// `s` is 2,000,000 plus `at`, after [`NOW`], `o` is 500,000, before it, and `z` is 0, which no
/// mark holds. `None` where the record does not read.
fn note_of(rest: &str, at: usize) -> Option<Note> {
    let mut letters = rest.chars();
    let (comment, time) = (letters.next()?, letters.next()?);
    let line = rest.get(2..)?;
    let read = record(line);
    let comment = match comment {
        'k' => NoteField::Keep,
        'x' => NoteField::Clear,
        _ => NoteField::Set(match line.rsplit_once(';') {
            Some((_, text)) => text.trim().to_owned(),
            None => format!("note {at}"),
        }),
    };
    let expires_at = match time {
        'k' => NoteField::Keep,
        'x' => NoteField::Clear,
        'o' => NoteField::Set(500_000),
        'z' => NoteField::Set(0),
        _ => NoteField::Set(2_000_000 + u64::try_from(at).ok()?),
    };
    Some(Note {
        item: item_of(&read),
        comment,
        expires_at,
    })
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
        // NS sets: a new delegation with no lifetime, which takes the lifetime of NS, one that
        // states its lifetime, an add to the NS set of the apex, which keeps its lifetime, and a
        // new delegation that a set_ttl item gives its lifetime.
        (
            "ns-sets",
            "acut IN NS ns1.example.net.\nAcut2 86400 IN NS ns1.example.net.\n\
             a@ IN NS ns2.example.net.\n",
            "applied",
        ),
        // A delegation to the name server of the apex, and an add of the NS record of the apex
        // that the zone serves, which is in effect (review NT-C-002).
        (
            "ns-in-zone",
            "acut IN NS ns.home.arpa.\na@ IN NS ns\n",
            "applied",
        ),
        (
            "ns-set-ttl",
            "acut IN NS ns1.example.net.\ntcut 7200 IN NS ns1.example.net.\n",
            "applied",
        ),
        // A replace, led by `p`, of the set of the owner and the type of its record (ADR-334
        // point 8): one that takes a record, one in effect, one that retimes a set whose records
        // stay, one of the NS set of the apex, one of a set held off alone, one of a CNAME, and one
        // that leaves the apex with no NS.
        (
            "replace-takes",
            "awww IN A 192.0.2.11\npwww IN A 192.0.2.10\n",
            "applied",
        ),
        (
            "replace-in-effect",
            "awww IN A 192.0.2.10\npwww IN A 192.0.2.10\n",
            "unchanged",
        ),
        (
            "replace-retimes",
            "Awww 60 IN A 192.0.2.10\npwww IN A 192.0.2.10\n",
            "applied",
        ),
        (
            "replace-apex-ns",
            "a@ IN NS ns2.example.net.\np@ IN NS ns\n",
            "applied",
        ),
        ("replace-off", "pnas IN A 192.0.2.5\n", "unchanged"),
        (
            "replace-cname",
            "aalias IN CNAME ns\npalias IN CNAME www\n",
            "applied",
        ),
        ("replace-last-ns", "p@ IN NS ns\n", "last-apex-ns"),
        // A note, led by `N` and a letter for its comment and one for its time: `k` keeps, `x`
        // clears, and a letter sets, `s` the comment after the last `;` and a time after now, `o`
        // a time before now. The zone has no key, so a time is `expiry-off`.
        (
            "note-comment",
            "Nskwww IN A 192.0.2.10 ; the web\n",
            "applied",
        ),
        ("note-in-effect", "Nxkwww IN A 192.0.2.10\n", "unchanged"),
        ("note-expiry-off", "Nkswww IN A 192.0.2.10\n", "expiry-off"),
        (
            "note-added",
            "anew IN A 192.0.2.40\nNsknew IN A 192.0.2.40 ; fresh\n",
            "applied",
        ),
        (
            "note-taken",
            "awww IN A 192.0.2.11\npwww IN A 192.0.2.10\nNskwww IN A 192.0.2.10 ; gone\n",
            "absent",
        ),
    ];
    // A zone with `record_expiry`, as the target reads a text with the line `;record_expiry`: its
    // NS `ns` and the NS `ns3` turned off have an expiry time, so `ns2` is the last NS of the
    // apex without one (ADR-334 point 5).
    const KEYED: &str = ";record_expiry\n$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n\
                         @ IN NS ns ;expires=2027-01-15T08:00:00Z\n@ IN NS ns2\n\
                         ns IN A 192.0.2.1\nns2 IN A 192.0.2.2\n\
                         ;off @ IN NS ns3 ;expires=2027-01-15T08:00:00Z\n";
    let keyed = [
        ("expiry-last-ns", "r@ IN NS ns2\n", "apex-ns-expiry"),
        ("expiry-turned-off", "f@ IN NS ns2\n", "apex-ns-expiry"),
        (
            "expiry-replaced",
            "a@ IN NS ns4.example.net.\nr@ IN NS ns2\n",
            "applied",
        ),
        (
            "expiry-turned-on",
            "n@ IN NS ns3\nr@ IN NS ns2\n",
            "apex-ns-expiry",
        ),
        ("expiry-timed-ns", "r@ IN NS ns\n", "applied"),
        // The rule answers before a CNAME beside data, a rule of the engine (review NE-A-002).
        (
            "expiry-before-cname",
            "ans IN CNAME ns2\nr@ IN NS ns2\n",
            "apex-ns-expiry",
        ),
        // The control: the same CNAME with `ns2` kept is the refusal of the engine (review
        // NE-C2-001).
        (
            "expiry-cname-kept-ns",
            "ans IN CNAME ns2\n",
            "cname-beside-data",
        ),
        // A replace of the NS set of the apex that keeps only the NS with a time.
        (
            "expiry-replace",
            "a@ IN NS ns\np@ IN NS ns\n",
            "apex-ns-expiry",
        ),
        // A note that times the last NS without one, a note that clears the time of the other,
        // which acts with the key and is in effect without it (review ZR-P-002), and a time
        // before now.
        ("note-times-last-ns", "Nks@ IN NS ns2\n", "apex-ns-expiry"),
        ("note-clears-ns", "Nkx@ IN NS ns\n", "applied"),
        ("note-past", "Nko@ IN NS ns\n", "expiry-time"),
        // A note that moves the time of `ns` beside the removal of `ns2`: the refusal names no
        // note, because none gives an NS its first time (review ZR-A-001).
        (
            "note-moves-time",
            "Nss@ IN NS ns ; moved\nr@ IN NS ns2\n",
            "apex-ns-expiry",
        ),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/zone_edit");
    let read = |text: &str, expiry: bool| {
        Zone::read_files(
            ZoneId::new("fuzz").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            &crate::Files::one(text).with_record_expiry(expiry),
        )
        .unwrap()
    };
    let books = [
        (ZONE, read(ZONE, false), &seeds[..]),
        (KEYED, read(KEYED, true), &keyed[..]),
    ];
    for (text, zone, label, request, result) in books.iter().flat_map(|(text, zone, seeds)| {
        seeds
            .iter()
            .map(move |(label, request, result)| (*text, zone, *label, *request, *result))
    }) {
        let mut bytes = text.as_bytes().to_vec();
        bytes.push(0);
        bytes.extend_from_slice(request.as_bytes());
        // Each seed reaches the result it is for, read as the target reads it.
        let mut lists = Lists::default();
        for (at, line) in request.lines().enumerate() {
            let (tag, rest) = line.split_at(1);
            let record = record(rest.get(usize::from(tag == "N") * 2..).unwrap_or_default());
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
                "p" => lists.replace.push(Replace {
                    owner: record.name.clone(),
                    rtype: record.record_type(),
                }),
                "N" => lists.notes.extend(note_of(rest, at)),
                _ => lists.set_ttl.push(SetTtl {
                    owner: record.name.clone(),
                    rtype: record.record_type(),
                    ttl: record.ttl,
                }),
            }
        }
        let got = match edit_of(zone, &Edit::new(lists).unwrap()) {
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
