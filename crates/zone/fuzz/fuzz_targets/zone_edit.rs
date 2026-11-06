//! Fuzz a record change of the API against a zone: a zone file and the lines of a request in, and
//! one result for two orders of the request out, and never a panic (ADR-095 Decision 3).
//!
//! The input is the text of `records.zone` at `home.arpa` up to the first NUL byte, then the lines
//! of the request, one to a line of text. The first byte of a line names its list: `a` an add with
//! no lifetime, `A` an add with the lifetime that its record states, `r` a removal, `f` a turn off,
//! `n` a turn on, and `t` a `set_ttl` item of the owner, the type and the lifetime of its record.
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
//!   NS set and 300 for any other.
//! - A change that holds something moves the serial once by the scheme in use, its replay onto
//!   the zone before gives the zone after whole, and the same request again on the zone after is
//!   unchanged: one outcome per line, each in effect, and the serial of the zone after. The
//!   change carries the bound of the text: from the zone before and its bound, the bound of the
//!   zone after, with the mark of each timed record (ADR-094, ADR-156 point 5).

#![no_main]

use std::collections::BTreeMap;
use std::time::SystemTime;

use dns_proto::{Name, RData, Record, RecordType, Ttl};
use libfuzzer_sys::fuzz_target;
use zone::journal::Transaction;
use zone::{
    Add, AddLifetimes, Edit, EditError, EditLine, EditList, Edited, Item, Lists, Outcome, Sent,
    SerialScheme, SetTtl, Zone, ZoneId,
};

/// The apex of the zone and of every line.
const APEX: &str = "home.arpa";

/// The rule token of every refusal of a record change, a closed set: a new one is added here on
/// purpose.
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
            _ => {}
        }
    }
    lists
}

/// The lifetime that the set of each add of `lists` has in `after`, from the request and the zone
/// before alone: the `set_ttl` item of the set, else the lifetime that `before` serves it with,
/// else the lifetime that an add of the set states, else 600 for an NS set and 300 for any other
/// (ADR-095 Decision 3, ADR-334 point 9). A set that a turn on names is passed over, because its
/// `;off` line gives the lifetime.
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
        if set.is_empty()
            || lists
                .turn_on
                .iter()
                .any(|line| line.item.record_type() == rtype && key(line.item.owner()) == owner)
        {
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
        let wanted = named.or(served).or(stated).unwrap_or(match rtype {
            RecordType::NS => 600,
            _ => 300,
        });
        assert!(
            set.iter().all(|ttl| *ttl == wanted),
            "{owner} {rtype} is at {set:?}, and the rules give {wanted}"
        );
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
    }
}

/// What a result says, whatever the order sent.
#[derive(Debug, PartialEq)]
enum Said {
    Refused(Option<&'static str>, String),
    Unchanged(Vec<(String, EditList, Outcome)>, u32),
    Applied {
        change: [Vec<Vec<u8>>; 4],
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
            sets: sets(&applied.zone),
            off: off(&applied.zone),
            serial: applied.zone.soa().serial,
            outcomes: by_text(outcomes),
        },
    }
}

fn edit_of(zone: &Zone, edit: &Edit) -> Result<Edited, EditError> {
    let default = Ttl::new(300).expect("a lifetime this target writes");
    let ns = Ttl::new(600).expect("a lifetime this target writes");
    zone.edit(
        edit,
        SerialScheme::Increment,
        AddLifetimes::new(default).with_ns(ns),
        SystemTime::UNIX_EPOCH,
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
    let Ok(before) = Zone::read(id, apex, zone_text) else {
        return;
    };
    let lists = lists_of(request);
    let Ok(edit) = Edit::new(lists.clone()) else {
        return;
    };
    let first = edit_of(&before, &edit);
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
            let serials = (before.soa().serial, applied.zone.soa().serial);
            assert_eq!(serials.1, serials.0.wrapping_add(1), "the serial after");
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
