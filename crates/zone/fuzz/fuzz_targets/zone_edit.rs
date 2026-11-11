//! Fuzz a record change of the API against a zone: a zone file and the lines of a request in, and
//! one result for two orders of the request out, and never a panic (ADR-095 Decision 3).
//!
//! The input is the text of `records.zone` at `home.arpa` up to the first NUL byte, then the lines
//! of the request, one to a line of text. The first byte of a line names its list: `a` an add with
//! no lifetime, `A` an add with the lifetime that its record states, `r` a removal, `f` a turn off,
//! `n` a turn on, `t` a `set_ttl` item of the owner, the type and the lifetime of its record, and
//! `p` a replace of the set of the owner and the type of its record (ADR-334 point 8). `N` is a
//! note, followed by a letter for its comment and one for its expiry time, each `k` to keep and
//! `x` to clear, then its record. A comment set is the text after the last `;` of the line,
//! unchecked, or `note <line>`. A time `s` is 2,000,000 plus the number of the line, after the
//! time of the lock of 1,000,000, `o` is 500,000, before it, and `z` is 0, which no mark holds.
//! The rest of the line is one record, read as a line of a master file at `home.arpa`. A line
//! that does not read is passed over. The seeds come from
//! `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.
//!
//! What this target holds `Zone::edit` to:
//!
//! - The request with each list in the reverse order gives the same result: the same refusal
//!   naming the same line, or the same change, zone after and outcome of each line.
//! - Each list of outcomes holds one outcome per line, in the order of `Edit::each`.
//! - A refusal is one of the closed set of rule tokens, and never a defect of this build
//!   (`unreplayable`) or a guard of the zone.
//! - A request whose every line is in effect is unchanged, with the serial of the zone.
//! - The set of each add has the lifetime that the rules give: its `set_ttl` item, else the
//!   lifetime that the zone serves it with, else the lifetime that an add states, else 600 for an
//!   NS set and 300 for any other. A replaced set takes the lifetime that an add states before the
//!   lifetime served, and a turn on states none there.
//! - A replaced set serves exactly the records that its adds and its turns on name, and holds off
//!   the records that it held off, less those that a removal or a turn on names, with those that a
//!   turn off names.
//! - The notes of each noted record after the change are the result of keep, clear and set over
//!   its notes before, and a record that an add brings as new and no note names has none. A change
//!   of notes alone keeps the serial.
//! - A change that holds something moves the serial once by the scheme in use, its replay onto
//!   the zone before gives the zone after whole, and the same request again on the zone after is
//!   unchanged: one outcome per line, each in effect, and the serial of the zone after. The
//!   change carries the bound of the text: from the zone before and its bound, the bound of the
//!   zone after, with the mark of each timed record (ADR-094, ADR-156 point 5).
//! - The NS record of the apex with no expiry time (ADR-334 point 5), for a request with no note,
//!   which the zone without the key cannot judge (review ZR-P-002). Where the text holds a line
//!   that starts `;record_expiry`, the zone is read with `record_expiry`, so its `;expires=` marks
//!   are expiry times, and the same text read without the key is the oracle. Where the oracle
//!   applies the request and the apex it leaves serves no NS that has no expiry time in the zone
//!   with the key, that zone refuses it with `apex-ns-expiry`. Otherwise both give the same
//!   result, or the rule refuses a request that the engine refused in the oracle after the planner:
//!   a CNAME beside data, data at a CNAME, a zone after that breaks a rule, or a change too large.

#![no_main]

use std::collections::BTreeMap;
use std::time::SystemTime;

use dns_proto::{Name, RData, Record, RecordType, Ttl};
use libfuzzer_sys::fuzz_target;
use zone::journal::Transaction;
use zone::{
    Add, AddLifetimes, Edit, EditError, EditLine, EditList, Edited, Files, Item, Lists, Note,
    NoteField, Outcome, Replace, Sent, SerialScheme, SetTtl, Zone, ZoneId,
};

/// The apex of the zone and of every line.
const APEX: &str = "home.arpa";

/// The rule token of every refusal of a record change, a closed set: a new one is added here on
/// purpose.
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

/// The time of the lock, in seconds since 1970, so a note can set a time before it.
const NOW: u64 = 1_000_000;

/// A record as a change counts it: its wire form, its owner as written and its lifetime included.
fn wire(record: &Record<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    // A record of the zone, or one that the request checked, always writes; an empty form only
    // makes two records equal that both failed, which the target never meets.
    let _ = record.write(&mut out);
    out
}

/// The records of each set of `zone`, set by set, in the order of the set.
fn sets(zone: &Zone) -> BTreeMap<(Vec<u8>, u16), Vec<Vec<u8>>> {
    let mut sets: BTreeMap<(Vec<u8>, u16), Vec<Vec<u8>>> = BTreeMap::new();
    for record in zone.holds() {
        let mut owner = Vec::new();
        record.name.write_canonical(&mut owner);
        sets.entry((owner, record.record_type().value()))
            .or_default()
            .push(wire(record));
    }
    sets
}

fn off(zone: &Zone) -> Vec<Vec<u8>> {
    zone.turned_off().iter().map(wire).collect()
}

/// The one record of `line` in a zone at the apex, or `None`: any record but the SOA and the NS
/// record `ns` of the apex that the text around it holds, told by its owner and its data together,
/// so a line can be an NS record, `ns.home.arpa.` as the server of a delegation too. A line that is
/// that very record of the apex reads as it, from the zone without the record around it.
fn read_line(line: &str) -> Option<Record<'static>> {
    let read = |head: &str| {
        let text = format!("$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n{head}{line}\n");
        Zone::read(ZoneId::new("fuzz").ok()?, Name::from_text(APEX)?, &text).ok()
    };
    let apex = Name::from_text(APEX)?;
    let held = RData::Ns(Name::from_text("ns.home.arpa")?);
    let synthetic = |record: &Record<'_>| record.name == apex && record.rdata == held;
    let one = |zone: &Zone, keep: &dyn Fn(&Record<'_>) -> bool| {
        let mut records = zone
            .holds()
            .filter(|record| record.record_type() != RecordType::SOA && keep(record));
        match (records.next(), records.next()) {
            (Some(record), None) => Some(record.clone()),
            _ => None,
        }
    };
    // The record of the apex twice is a zone that does not read, and the line is then that
    // record.
    match read("@ IN NS ns\n").and_then(|zone| one(&zone, &|record| !synthetic(record))) {
        Some(record) => Some(record),
        None => one(&read("")?, &|record| synthetic(record)),
    }
}

/// The lists of the request that `text` holds.
fn lists_of(text: &str) -> Lists {
    let mut lists = Lists::default();
    for (at, line) in text.lines().enumerate() {
        let Some(tag) = line.chars().next() else {
            continue;
        };
        if tag == 'N' {
            lists.notes.extend(note_of(&line[tag.len_utf8()..], at));
            continue;
        }
        let Some(record) = read_line(&line[tag.len_utf8()..]) else {
            continue;
        };
        let item = Item::new(record.name.clone(), record.rdata.clone());
        let text = format!("line {at}");
        match tag {
            'a' | 'A' => lists.add.push(Sent {
                item: Add {
                    item,
                    lifetime: (tag == 'A').then_some(record.ttl),
                },
                text,
            }),
            'r' => lists.remove.push(Sent { item, text }),
            'f' => lists.turn_off.push(Sent { item, text }),
            'n' => lists.turn_on.push(Sent { item, text }),
            't' => lists.set_ttl.push(SetTtl {
                owner: record.name.clone(),
                rtype: record.record_type(),
                ttl: record.ttl,
            }),
            'p' => lists.replace.push(Replace {
                owner: record.name.clone(),
                rtype: record.record_type(),
            }),
            _ => {}
        }
    }
    lists
}

/// The note of `rest`, the line after its `N`: the letters of its comment and of its time, then
/// its record. `None` where the record does not read.
fn note_of(rest: &str, at: usize) -> Option<Note> {
    let mut letters = rest.chars();
    let (comment, time) = (letters.next()?, letters.next()?);
    let line = letters.as_str();
    let record = read_line(line)?;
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
        item: Item::new(record.name.clone(), record.rdata.clone()),
        comment,
        expires_at,
    })
}

/// The notes of the record of `item` in `zone` as plain values, by its identity.
fn plain(zone: &Zone, item: &Item) -> Option<(Option<String>, Option<u64>)> {
    let record = Record::new(
        item.owner().clone(),
        dns_proto::Class::IN,
        Ttl::ZERO,
        item.rdata().clone(),
    );
    zone.notes_of(&record).map(|notes| {
        (
            notes.comment().map(|comment| comment.as_str().to_owned()),
            notes.expiry().map(zone::Expiry::get),
        )
    })
}

/// The notes of each noted record after the change, against keep, clear and set over its notes
/// before, and no notes on a record that an add brings as new and no note names.
fn check_notes(before: &Zone, lists: &Lists, after: &Zone) {
    for note in &lists.notes {
        let (comment, expiry) = plain(before, &note.item).unwrap_or_default();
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
            plain(after, &note.item),
            wanted,
            "the notes of {}",
            note.item.owner()
        );
    }
    let same = |one: &Item, other: &Item| {
        one.owner() == other.owner() && wire_data(one.rdata()) == wire_data(other.rdata())
    };
    for add in &lists.add {
        let item = &add.item.item;
        let held = before
            .holds()
            .chain(before.turned_off())
            .any(|record| same(&Item::new(record.name.clone(), record.rdata.clone()), item));
        if !held && !lists.notes.iter().any(|note| same(&note.item, item)) {
            assert_eq!(plain(after, item), None, "a new record with notes");
        }
    }
}

/// The data of a record as a set tells it apart: its canonical form, else its octets.
fn wire_data(rdata: &RData<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    if rdata.write_canonical(&mut bytes).is_err() {
        bytes.clear();
        rdata.write(&mut bytes);
    }
    bytes
}

/// The lifetime that the set of each add of `lists` has in `after`, from the request and the zone
/// before alone: the `set_ttl` item of the set, else the lifetime that `before` serves it with,
/// else the lifetime that an add of the set states, else 600 for an NS set and 300 for any other
/// (ADR-095 Decision 3, ADR-334 point 9). A set that a turn on names is passed over, because its
/// `;off` line gives the lifetime. A replaced set takes the lifetime that an add states before the
/// lifetime served, and a turn on states none there (ADR-334 point 8).
fn check_lifetimes(before: &Zone, lists: &Lists, after: &Zone) {
    let key = |owner: &Name<'_>| owner.to_string().to_ascii_lowercase();
    for add in &lists.add {
        let (owner, rtype) = (key(add.item.item.owner()), add.item.item.record_type());
        let of =
            |record: &&Record<'static>| record.record_type() == rtype && key(&record.name) == owner;
        let set: Vec<u32> = after
            .holds()
            .filter(of)
            .map(|record| record.ttl.seconds())
            .collect();
        let replaced = lists
            .replace
            .iter()
            .any(|item| item.rtype == rtype && key(&item.owner) == owner);
        let turned_on = lists
            .turn_on
            .iter()
            .any(|line| line.item.record_type() == rtype && key(line.item.owner()) == owner);
        if set.is_empty() || (turned_on && !replaced) {
            continue;
        }
        let named = lists
            .set_ttl
            .iter()
            .find(|item| item.rtype == rtype && key(&item.owner) == owner)
            .map(|item| item.ttl.seconds());
        let served = before.holds().find(of).map(|record| record.ttl.seconds());
        let stated = lists
            .add
            .iter()
            .filter(|other| {
                other.item.item.record_type() == rtype && key(other.item.item.owner()) == owner
            })
            .find_map(|other| other.item.lifetime)
            .map(|ttl| ttl.seconds());
        let first = match replaced {
            true => named.or(stated).or(served),
            false => named.or(served).or(stated),
        };
        let wanted = first.unwrap_or(match rtype {
            RecordType::NS => 600,
            _ => 300,
        });
        assert!(
            set.iter().all(|ttl| *ttl == wanted),
            "{owner} {rtype} is at {set:?}, and the rules give {wanted}"
        );
    }
}

/// Each replaced set of `lists`, applied: `after` serves exactly the records that the adds and the
/// turns on of the set name, and holds off those of the set that `before` held off, less those
/// that a removal or a turn on names, with those that a turn off names. By owner and data.
fn check_replaced(before: &Zone, lists: &Lists, after: &Zone) {
    let key = |owner: &Name<'_>| owner.to_string().to_ascii_lowercase();
    let data = wire_data;
    for replaced in &lists.replace {
        let (owner, rtype) = (key(&replaced.owner), replaced.rtype);
        let in_set = |item: &Item| item.record_type() == rtype && key(item.owner()) == owner;
        let of =
            |record: &&Record<'static>| record.record_type() == rtype && key(&record.name) == owner;
        let mut wanted: Vec<Vec<u8>> = lists
            .add
            .iter()
            .map(|sent| &sent.item.item)
            .chain(lists.turn_on.iter().map(|sent| &sent.item))
            .filter(|item| in_set(item))
            .map(|item| data(item.rdata()))
            .collect();
        wanted.sort();
        wanted.dedup();
        let mut served: Vec<Vec<u8>> = after
            .holds()
            .filter(of)
            .map(|record| data(&record.rdata))
            .collect();
        served.sort();
        assert_eq!(served, wanted, "the replaced set {owner} {rtype}");
        let named = |list: &[Sent<Item>], record: &Record<'_>| {
            list.iter()
                .any(|sent| in_set(&sent.item) && data(sent.item.rdata()) == data(&record.rdata))
        };
        let mut off: Vec<Vec<u8>> = before
            .turned_off()
            .iter()
            .filter(of)
            .filter(|record| !named(&lists.remove, record) && !named(&lists.turn_on, record))
            .map(|record| data(&record.rdata))
            .chain(
                lists
                    .turn_off
                    .iter()
                    .filter(|sent| in_set(&sent.item))
                    .map(|sent| data(sent.item.rdata())),
            )
            .collect();
        off.sort();
        off.dedup();
        let mut held_off: Vec<Vec<u8>> = after
            .turned_off()
            .iter()
            .filter(of)
            .map(|record| data(&record.rdata))
            .collect();
        held_off.sort();
        assert_eq!(held_off, off, "the records off of {owner} {rtype}");
    }
}

fn reversed(lists: &Lists) -> Lists {
    fn back<T: Clone>(items: &[T]) -> Vec<T> {
        items.iter().rev().cloned().collect()
    }
    Lists {
        add: back(&lists.add),
        remove: back(&lists.remove),
        turn_off: back(&lists.turn_off),
        turn_on: back(&lists.turn_on),
        set_ttl: back(&lists.set_ttl),
        replace: back(&lists.replace),
        notes: back(&lists.notes),
    }
}

/// What a result says, whatever the order sent.
#[derive(Debug, PartialEq)]
enum Said {
    Refused(Option<&'static str>, String),
    Unchanged(Vec<(String, EditList, Outcome)>, u32),
    Applied {
        change: [Vec<Vec<u8>>; 4],
        /// The notes of the change in its order, and those of the zone after.
        notes: (Vec<String>, Vec<String>),
        sets: BTreeMap<(Vec<u8>, u16), Vec<Vec<u8>>>,
        off: Vec<Vec<u8>>,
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
    let by_text = |outcomes: &zone::Outcomes| {
        // One outcome per line, in the order of `Edit::each`, before they are put in the order
        // of their text.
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
    let wires = |records: &[Record<'static>]| records.iter().map(wire).collect::<Vec<_>>();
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
                wires(&applied.change.removed),
                wires(&applied.change.added),
                wires(&applied.change.off_removed),
                wires(&applied.change.off_added),
            ],
            notes: (
                applied
                    .change
                    .notes()
                    .iter()
                    .map(|noted| format!("{:?} {:?}", wire(&noted.record), noted.notes))
                    .collect(),
                applied
                    .zone
                    .notes()
                    .into_iter()
                    .map(|(record, notes)| format!("{:?} {notes:?}", wire(record)))
                    .collect(),
            ),
            sets: sets(&applied.zone),
            off: off(&applied.zone),
            serial: applied.zone.soa().serial,
            outcomes: by_text(outcomes),
        },
    }
}

/// Whether the NS records that the apex of `keyed` serves after `lists`, read from the request
/// alone, hold one with no expiry time in `keyed`: those served before, by owner and data, less each
/// removal and turn off, with each add and turn on of an NS of the apex. A record that `keyed` does
/// not hold, served or off, is new and has none. The model of a request that the engine refused,
/// which gives no zone after (review NE-C2-001).
fn left_untimed(keyed: &Zone, lists: &Lists) -> bool {
    apex_ns_left(keyed, lists).iter().any(|(owner, rdata)| {
        keyed
            .holds()
            .chain(keyed.turned_off())
            .find(|held| held.name == *owner && held.rdata == *rdata)
            .is_none_or(|held| keyed.expiry_of(held).is_none())
    })
}

/// The NS records that the apex of `keyed` serves after `lists`, read from the request alone, by
/// owner and data: those served before, less what a replace takes, each removal and each turn off,
/// with each add and turn on of an NS of the apex.
fn apex_ns_left(keyed: &Zone, lists: &Lists) -> Vec<(Name<'static>, RData<'static>)> {
    let apex = keyed.apex();
    let same = |held: &(Name<'static>, RData<'static>), item: &Item| {
        held.0 == *item.owner() && held.1 == *item.rdata()
    };
    let mut left: Vec<(Name<'static>, RData<'static>)> = keyed
        .holds()
        .filter(|record| record.name == *apex && record.record_type() == RecordType::NS)
        .map(|record| (record.name.clone(), record.rdata.clone()))
        .collect();
    // A replace of the NS set of the apex keeps only the records that a record line names.
    if lists
        .replace
        .iter()
        .any(|item| item.owner == *apex && item.rtype == RecordType::NS)
    {
        let named: Vec<&Item> = lists
            .add
            .iter()
            .map(|sent| &sent.item.item)
            .chain(
                lists
                    .remove
                    .iter()
                    .chain(&lists.turn_off)
                    .chain(&lists.turn_on)
                    .map(|sent| &sent.item),
            )
            .collect();
        left.retain(|held| named.iter().any(|item| same(held, item)));
    }
    let gone = lists
        .remove
        .iter()
        .chain(&lists.turn_off)
        .map(|sent| &sent.item);
    for item in gone {
        left.retain(|held| !same(held, item));
    }
    let come = lists
        .add
        .iter()
        .map(|sent| &sent.item.item)
        .chain(lists.turn_on.iter().map(|sent| &sent.item));
    for item in come {
        let apex_ns = item.owner() == apex && item.record_type() == RecordType::NS;
        if apex_ns && !left.iter().any(|held| same(held, item)) {
            left.push((item.owner().clone(), item.rdata().clone()));
        }
    }
    left
}

/// The rule of the NS of the apex with no expiry time for a request with notes, in a zone with the
/// key (review ZR-A-003), against a model that shares no code with the planner: the NS records
/// that the apex keeps, each with its time after the request, that of its note by keep, clear and
/// set over its time before, else its time before, and none for a new one. The request is
/// `apex-ns-expiry` exactly where the model leaves no NS without a time, unless a rule before it
/// refuses the request. The refusal names a note exactly where one gives a kept NS its first time,
/// and then one of those.
fn notes_explained(keyed: &Zone, lists: &Lists, judged: &Result<Edited, EditError>) {
    let left = apex_ns_left(keyed, lists);
    let before = |owner: &Name<'_>, rdata: &RData<'_>| {
        keyed
            .holds()
            .chain(keyed.turned_off())
            .find(|held| held.name == *owner && held.rdata == *rdata)
            .and_then(|held| keyed.expiry_of(held))
            .map(zone::Expiry::get)
    };
    let noting = |owner: &Name<'_>, rdata: &RData<'_>| {
        lists
            .notes
            .iter()
            .position(|note| note.item.owner() == owner && note.item.rdata() == rdata)
    };
    let mut first_timed: Vec<usize> = Vec::new();
    let mut untimed = false;
    for (owner, rdata) in &left {
        let had = before(owner, rdata);
        let after = match noting(owner, rdata).map(|at| (at, &lists.notes[at].expires_at)) {
            Some((at, NoteField::Set(seconds))) => {
                if had.is_none() {
                    first_timed.push(at);
                }
                Some(*seconds)
            }
            Some((_, NoteField::Clear)) => None,
            Some((_, NoteField::Keep)) | None => had,
        };
        untimed |= after.is_none();
    }
    match judged {
        Err(EditError::Refused(refusal)) if refusal.rule() == "apex-ns-expiry" => {
            assert!(!untimed, "apex-ns-expiry where an NS without a time stays");
            match refusal.line() {
                Some(line) => {
                    assert_eq!(line.list(), EditList::Notes, "the line of apex-ns-expiry");
                    assert!(
                        first_timed.contains(&line.index()),
                        "a note named that gives no NS its first time"
                    );
                }
                None => assert!(
                    first_timed.is_empty(),
                    "no note named, and one gives a time"
                ),
            }
        }
        Err(EditError::Refused(refusal))
            if matches!(
                refusal.rule(),
                "cname-beside-data" | "data-at-cname" | "broken" | "change-too-large"
            ) =>
        {
            assert!(
                untimed,
                "a rule after apex-ns-expiry, and no NS without a time stays"
            );
        }
        Ok(_) => assert!(untimed, "a change that leaves no NS without a time"),
        Err(_) => {}
    }
}

/// The result `judged` of a request `lists` on `keyed`, a zone with expiry times, against
/// `oracle`, its result on the same text without them (ADR-334 point 5). Where the oracle leaves
/// an apex with no NS that `keyed` holds without an expiry time, the request is `apex-ns-expiry`.
fn expiry_explained(
    keyed: &Zone,
    lists: &Lists,
    oracle: &Result<Edited, EditError>,
    judged: &Result<Edited, EditError>,
) {
    let untimed = |after: &Zone| {
        after.holds().any(|record| {
            record.name == *keyed.apex()
                && record.record_type() == RecordType::NS
                && keyed
                    .holds()
                    .chain(keyed.turned_off())
                    .find(|held| {
                        held.name == record.name
                            && held.record_type() == RecordType::NS
                            && held.rdata == record.rdata
                    })
                    .is_none_or(|held| keyed.expiry_of(held).is_none())
        })
    };
    match (oracle, judged) {
        (Ok(Edited::Applied { applied, .. }), Err(EditError::Refused(refusal)))
            if !untimed(&applied.zone) =>
        {
            assert_eq!(
                refusal.rule(),
                "apex-ns-expiry",
                "the rule refused another way"
            );
        }
        (Ok(Edited::Applied { applied, .. }), Ok(Edited::Applied { applied: kept, .. })) => {
            assert!(
                untimed(&applied.zone),
                "a change that leaves no NS without a time"
            );
            assert_eq!(kept.change, applied.change, "the key changed the change");
        }
        (Ok(Edited::Unchanged { .. }), Ok(Edited::Unchanged { .. })) => {}
        (Err(EditError::Refused(one)), Err(EditError::Refused(other))) => {
            // The rules that the engine judges after the planner.
            let later = matches!(
                one.rule(),
                "cname-beside-data" | "data-at-cname" | "broken" | "change-too-large"
            );
            // The rule stands in for a later refusal only where the request leaves no NS of the
            // apex without a time, by the model of the request (review NE-C2-001).
            let broken = later && other.rule() == "apex-ns-expiry" && !left_untimed(keyed, lists);
            assert!(
                one.rule() == other.rule() || broken,
                "the key refused another way: {one:?} against {other:?}"
            );
        }
        (oracle, judged) => panic!("the key gave {judged:?}, and the oracle {oracle:?}"),
    }
}

fn edit_of(zone: &Zone, edit: &Edit) -> Result<Edited, EditError> {
    let default = Ttl::new(300).expect("a lifetime this target writes");
    let ns = Ttl::new(600).expect("a lifetime this target writes");
    zone.edit(
        edit,
        SerialScheme::Increment,
        AddLifetimes::new(default).with_ns(ns),
        SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(NOW),
    )
}

fuzz_target!(|data: &[u8]| {
    let split = data
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(data.len());
    let (Ok(zone_text), Ok(request)) = (
        std::str::from_utf8(&data[..split]),
        std::str::from_utf8(data.get(split + 1..).unwrap_or_default()),
    ) else {
        return;
    };
    let (Some(id), Some(apex)) = (ZoneId::new("fuzz").ok(), Name::from_text(APEX)) else {
        return;
    };
    let keyed = zone_text
        .lines()
        .any(|line| line.trim_start().starts_with(";record_expiry"));
    let files = Files::one(zone_text).with_record_expiry(keyed);
    let Ok(before) = Zone::read_files(id.clone(), apex.clone(), &files) else {
        return;
    };
    let lists = lists_of(request);
    let Ok(edit) = Edit::new(lists.clone()) else {
        return;
    };
    let first = edit_of(&before, &edit);
    if keyed && lists.notes.is_empty() {
        let plain = Zone::read(id, apex, zone_text).expect("a text that reads with the key");
        expiry_explained(&before, &lists, &edit_of(&plain, &edit), &first);
    }
    if keyed && !lists.notes.is_empty() {
        notes_explained(&before, &lists, &first);
    }
    let other = Edit::new(reversed(&lists)).expect("the same lines in another order");
    assert_eq!(
        said(&edit, &first),
        said(&other, &edit_of(&before, &other)),
        "two orders"
    );
    match first {
        Err(EditError::Refused(refusal)) => assert!(
            REFUSALS.contains(&refusal.rule()),
            "a refusal of no known rule: {refusal:?}"
        ),
        Err(error) => panic!("a defect or a guard: {error:?}"),
        Ok(Edited::Unchanged { outcomes, serial }) => {
            assert_eq!(outcomes.lines().len(), edit.len());
            assert!(outcomes.unchanged());
            assert_eq!(serial, before.soa().serial);
        }
        Ok(Edited::Applied { applied, outcomes }) => {
            assert_eq!(outcomes.lines().len(), edit.len());
            assert!(!outcomes.unchanged() && !applied.change.is_empty());
            check_lifetimes(&before, &lists, &applied.zone);
            check_replaced(&before, &lists, &applied.zone);
            check_notes(&before, &lists, &applied.zone);
            let serials = (before.soa().serial, applied.zone.soa().serial);
            let change = &applied.change;
            let notes_alone = change.removed.is_empty()
                && change.added.is_empty()
                && change.off_removed.is_empty()
                && change.off_added.is_empty();
            let moved = match notes_alone {
                true => serials.0,
                false => serials.0.wrapping_add(1),
            };
            assert_eq!(serials.1, moved, "the serial after");
            let transaction = Transaction::change(1, serials, 0, [0; 16], &applied.change)
                .expect("a frame that writes every time of the change");
            let replayed = before.replay(&transaction).expect("the change replays");
            // Every time of the zone after is the time of a record that it serves (ADR-156).
            assert!(
                applied.zone.times_are_held(),
                "a time of a record that the zone lacks"
            );
            assert_eq!(replayed, applied.zone, "the replay");
            // The bound of the text after is the bound before, carried by the change, with the
            // mark of each timed record (ADR-094, ADR-156 point 5).
            assert_eq!(
                applied
                    .change
                    .text_bound_after(&before, before.text_bound()),
                Some(applied.zone.text_bound()),
                "the change carries another bound of the text"
            );
            let again = edit_of(&applied.zone, &edit);
            let Ok(Edited::Unchanged {
                outcomes: again,
                serial,
            }) = again
            else {
                panic!("the same request again: {again:?}");
            };
            assert_eq!(again.lines().len(), edit.len(), "a line with no outcome");
            assert!(
                again
                    .lines()
                    .iter()
                    .all(|(_, outcome)| *outcome == Outcome::InEffect),
                "the same request again: {again:?}"
            );
            assert_eq!(serial, applied.zone.soa().serial, "the serial again");
        }
    }
});
