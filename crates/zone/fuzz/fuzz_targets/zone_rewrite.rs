//! Fuzz the writer of a change into a zone file: any text and any change in, and the text that
//! `Document::apply` gives reads as the changed zone (`09-authoritative-zones/04-zone-files.md`).
//!
//! The input is the text of `records.zone`, a NUL byte, and then the change, three bytes to a
//! step: what the step does, which record it takes, and a value. A step removes a record, adds a
//! TXT record at the owner of a record with the value as its lifetime, gives the set of a record a
//! new lifetime, or moves the serial on by the value. It also turns a record off, turns a record
//! that is off on, adds a TXT record off at the owner of a record, or deletes a record that is off
//! (`07-zone-types.md`). Every change moves the serial on by one at least, as an update does. A
//! text that does not read into a zone, or that passes 64 KiB, tests nothing.
//!
//! A step of kind 8 of 16 changes nothing. It writes the transaction of the change so far, gives
//! one of its records the flag that the value chooses, which can be a flag that does not fit, and
//! replays that. The replay answers without a panic. Where it gives a zone, no record is both
//! served and turned off, and the zone holds the records and the records turned off that a model
//! of the flags gives.
//!
//! Each step goes through `Zone::replay` of the whole change so far onto the zone, so the changed
//! zone is a zone that the server could hold. A step whose change the replay refuses, such as a TXT
//! record beside an alias, is passed over. The records go in the order of their identity before a
//! step takes one, so an input always changes the same records.
//!
//! What this target holds `apply` to:
//!
//! - It answers. A change gives a text or `Rewrite::Canonical`, and never a panic.
//! - `Canonical` comes for a text whose last byte is a backslash that escapes nothing, for every
//!   change, and for no other text of one file.
//! - A change of nothing gives the text back byte for byte.
//! - The text reads back into a zone, with no refusal of any kind, and the zone holds the records
//!   and the records turned off of the replayed zone, each by its owner as written, its type, its
//!   data and its lifetime. Its ANAMEs stay as they were, because a change carries no ANAME.

#![no_main]

use std::collections::HashMap;

use dns_proto::{Name, RData, Record, RecordType, Ttl, TxtData};
use libfuzzer_sys::fuzz_target;
use zone::journal::Transaction;
use zone::{Change, Files, Rewrite, Zone, ZoneId};

/// The steps of one change at most, so an input of any length costs a bounded change.
const MAX_STEPS: usize = 16;

/// The text of one input at most, well inside the limits of a zone, so a refusal of a limit never
/// stands for a defect of `apply`.
const MAX_TEXT: usize = 64 * 1024;

/// A record as `Change` counts it: its owner as written, its type, its data and its lifetime.
type Identity = (Vec<u8>, u16, Vec<u8>, u32);

fn identity(record: &Record<'_>) -> Identity {
    let mut data = Vec::new();
    record.rdata.write(&mut data);
    (
        record.name.wire().to_vec(),
        record.record_type().value(),
        data,
        record.ttl.seconds(),
    )
}

/// The records of a zone as `Change` counts them, sorted.
fn identities<'r>(records: impl Iterator<Item = &'r Record<'static>>) -> Vec<Identity> {
    let mut all: Vec<Identity> = records.map(identity).collect();
    all.sort();
    all
}

/// Whether `text` ends in a backslash that no backslash before it escapes.
fn ends_in_escape(text: &str) -> bool {
    text.bytes().rev().take_while(|byte| *byte == b'\\').count() % 2 == 1
}

/// The records and the records turned off after one step, or `None` for a step that changes
/// nothing.
fn stepped(
    (records, off): (&[Record<'static>], &[Record<'static>]),
    at: usize,
    [kind, which, value]: [u8; 3],
) -> Option<(Vec<Record<'static>>, Vec<Record<'static>>)> {
    let pick = |from: &[Record<'static>]| from.get(usize::from(which) % from.len().max(1)).cloned();
    let chosen = pick(records)?;
    let (mut out, mut out_off) = (records.to_vec(), off.to_vec());
    let take = |from: &mut Vec<Record<'static>>, record: &Record<'static>| {
        let place = from
            .iter()
            .position(|held| identity(held) == identity(record))?;
        Some(from.remove(place))
    };
    let txt = |text: String, owner: &Record<'static>, ttl: u32| {
        let mut bytes = vec![u8::try_from(text.len()).ok()?];
        bytes.extend_from_slice(text.as_bytes());
        let txt = TxtData::new(&bytes)?.into_owned();
        let ttl = Ttl::new(ttl).unwrap_or(Ttl::ZERO);
        Some(Record::new(
            owner.name.clone(),
            owner.class,
            ttl,
            RData::Txt(txt),
        ))
    };
    match kind % 8 {
        // The SOA stays, because a zone without one is no zone.
        0 => {
            if chosen.record_type() == RecordType::SOA {
                return None;
            }
            take(&mut out, &chosen)?;
        }
        1 => out.push(txt(format!("fuzz{at}"), &chosen, u32::from(value))?),
        2 => {
            let ttl = Ttl::new(u32::from(value) + 1).unwrap_or(Ttl::ZERO);
            for record in &mut out {
                if record.name.eq_exact(&chosen.name)
                    && record.record_type() == chosen.record_type()
                {
                    record.ttl = ttl;
                }
            }
        }
        // A record turned off, which is never the SOA.
        4 => {
            if chosen.record_type() == RecordType::SOA {
                return None;
            }
            out_off.push(take(&mut out, &chosen)?);
        }
        5 => {
            let record = pick(off)?;
            out.push(take(&mut out_off, &record)?);
        }
        6 => out_off.push(txt(format!("off{at}"), &chosen, u32::from(value))?),
        7 => {
            let record = pick(off)?;
            take(&mut out_off, &record)?;
        }
        _ => {}
    }
    Some((out, out_off))
}

/// The change from `base` to `after`, each identity counted for each time it stands: the records
/// of `base` that `after` lacks, in the order of `base`, and the records of `after` that `base`
/// lacks, in the order of `after`.
fn change_of(base: &[Record<'static>], after: &[Record<'static>]) -> Change {
    let left_out = |from: &[Record<'static>], other: &[Record<'static>]| {
        let mut counts: HashMap<Identity, usize> = HashMap::new();
        for record in other {
            *counts.entry(identity(record)).or_default() += 1;
        }
        let mut out = Vec::new();
        for record in from {
            match counts.get_mut(&identity(record)) {
                Some(count) if *count > 0 => *count -= 1,
                _ => out.push(record.clone()),
            }
        }
        out
    };
    Change {
        removed: left_out(base, after),
        added: left_out(after, base),
        ..Change::default()
    }
}

/// The change from `base` to `after`, and from `base_off` to `after_off` for the records turned
/// off, as `change_of` counts them.
fn change_with_off(
    (base, after): (&[Record<'static>], &[Record<'static>]),
    (base_off, after_off): (&[Record<'static>], &[Record<'static>]),
) -> Change {
    let served = change_of(base, after);
    let off = change_of(base_off, after_off);
    Change {
        off_removed: off.removed,
        off_added: off.added,
        ..served
    }
}

/// `records` with the serial of their SOA moved on from `serial` by `by`.
fn with_serial(records: &[Record<'static>], serial: u32, by: u32) -> Vec<Record<'static>> {
    let mut out = records.to_vec();
    for record in &mut out {
        if let RData::Soa(soa) = &mut record.rdata {
            soa.serial = serial.wrapping_add(by);
        }
    }
    out
}

/// A record by the identity of a record of a set: its owner in any case, its type and its
/// canonical data.
type Key = (Vec<u8>, u16, Vec<u8>);

fn key(record: &Record<'_>) -> Key {
    let mut data = Vec::new();
    if record.rdata.write_canonical(&mut data).is_err() {
        data.clear();
        record.rdata.write(&mut data);
    }
    (
        record.name.wire().to_ascii_lowercase(),
        record.record_type().value(),
        data,
    )
}

/// The records and the records turned off of `zone` after `transaction`, as the flags say: a
/// deletion and a record turned off leave the records as written, a record turned off joins the
/// list, a record deleted while off or turned on leaves the list by its key, a new record joins
/// the records unless the list holds its key, a record turned on joins them, and a record added
/// off joins the list.
fn modelled(zone: &Zone, transaction: &Transaction) -> (Vec<Identity>, Vec<Identity>) {
    use zone::journal::{Addition, Removal};
    let mut served: Vec<Record<'static>> = zone.holds().cloned().collect();
    let mut off: Vec<Record<'static>> = zone.turned_off().to_vec();
    let take = |from: &mut Vec<Record<'static>>, found: &dyn Fn(&Record<'static>) -> bool| {
        if let Some(at) = from.iter().position(found) {
            from.remove(at);
        }
    };
    for removed in &transaction.removed {
        let record = &removed.record;
        match removed.how {
            Removal::Deleted | Removal::TurnedOff => {
                take(&mut served, &|held| identity(held) == identity(record));
                if removed.how == Removal::TurnedOff {
                    off.push(record.clone());
                }
            }
            Removal::DeletedWhileOff => take(&mut off, &|held| key(held) == key(record)),
        }
    }
    for added in &transaction.added {
        let record = &added.record;
        match added.how {
            Addition::New => {
                if !off.iter().any(|held| key(held) == key(record)) {
                    served.push(record.clone());
                }
            }
            Addition::TurnedOn => {
                take(&mut off, &|held| key(held) == key(record));
                served.push(record.clone());
            }
            Addition::AddedOff => off.push(record.clone()),
        }
    }
    (identities(served.iter()), identities(off.iter()))
}

/// Replay `transaction` with the record at `which`, of its removals then its additions, given the
/// flag that `value` chooses, and hold the zone it gives to the model.
fn hostile(zone: &Zone, mut transaction: Transaction, which: u8, value: u8) {
    use zone::journal::{Addition, Removal};
    let records = transaction.removed.len() + transaction.added.len();
    if records == 0 {
        return;
    }
    let at = usize::from(which) % records;
    match transaction.removed.get_mut(at) {
        Some(removed) => {
            removed.how = [
                Removal::Deleted,
                Removal::TurnedOff,
                Removal::DeletedWhileOff,
            ][usize::from(value) % 3];
        }
        None => {
            if let Some(added) = transaction.added.get_mut(at - transaction.removed.len()) {
                added.how =
                    [Addition::New, Addition::TurnedOn, Addition::AddedOff][usize::from(value) % 3];
            }
        }
    }
    let Ok(after) = zone.replay(&transaction) else {
        return;
    };
    let served: Vec<Key> = after.holds().map(key).collect();
    assert!(
        !after
            .turned_off()
            .iter()
            .any(|off| served.contains(&key(off))),
        "a record is served and turned off: {transaction:?}"
    );
    assert_eq!(
        (
            identities(after.holds()),
            identities(after.turned_off().iter())
        ),
        modelled(zone, &transaction),
        "the replay is not the model of its flags: {transaction:?}"
    );
}

/// The transaction of `change` from the serial `before` to `after`, as the journal holds it.
fn transaction(change: &Change, before: u32, after: u32) -> Transaction {
    Transaction::change(1, (before, after), 0, [0; 16], change)
}

fuzz_target!(|data: &[u8]| {
    let mut parts = data.splitn(2, |byte| *byte == 0);
    let Ok(text) = std::str::from_utf8(parts.next().unwrap_or_default()) else {
        return;
    };
    if text.len() > MAX_TEXT {
        return;
    }
    let steps = parts.next().unwrap_or_default();
    let (Some(apex), Ok(id)) = (Name::from_text("home.arpa"), ZoneId::new("fuzzed")) else {
        return;
    };
    let Ok((zone, document)) = Zone::read_document(id.clone(), apex.clone(), &Files::one(text))
    else {
        return;
    };
    let mut base: Vec<Record<'static>> = zone.holds().cloned().collect();
    base.sort_by_key(|record| identity(record));
    let mut base_off: Vec<Record<'static>> = zone.turned_off().to_vec();
    base_off.sort_by_key(|record| identity(record));
    let serial = zone.soa().serial;

    // Every change moves the serial on, and the steps move it further.
    let mut records = base.clone();
    let mut off = base_off.clone();
    let mut by = 1u32;
    let mut replayed = None;
    for (at, step) in steps.chunks_exact(3).take(MAX_STEPS).enumerate() {
        let step = [step[0], step[1], step[2]];
        if step[0] % 16 == 8 {
            let after = with_serial(&records, serial, by);
            let change = change_with_off((&base, &after), (&base_off, &off));
            hostile(
                &zone,
                transaction(&change, serial, serial.wrapping_add(by)),
                step[1],
                step[2],
            );
            continue;
        }
        let more = if step[0] % 8 == 3 {
            u32::from(step[2])
        } else {
            0
        };
        let (candidate, candidate_off) =
            stepped((&records, &off), at, step).unwrap_or_else(|| (records.clone(), off.clone()));
        let candidate_by = by + more;
        let after = with_serial(&candidate, serial, candidate_by);
        let change = change_with_off((&base, &after), (&base_off, &candidate_off));
        let tx = transaction(&change, serial, serial.wrapping_add(candidate_by));
        if let Ok(next) = zone.replay(&tx) {
            records = candidate;
            off = candidate_off;
            by = candidate_by;
            replayed = Some((change, next));
        }
    }

    if ends_in_escape(text) {
        assert_eq!(
            document.apply(&Change::default()),
            Err(Rewrite::Canonical),
            "a text that ends in an escape took a change of nothing"
        );
        if let Some((change, _)) = &replayed {
            assert_eq!(
                document.apply(change),
                Err(Rewrite::Canonical),
                "a text that ends in an escape took a change"
            );
        }
        return;
    }
    assert_eq!(
        document.apply(&Change::default()).as_deref(),
        Ok(text),
        "a change of nothing changed the text"
    );
    let Some((change, after)) = replayed else {
        return;
    };
    let result = document
        .apply(&change)
        .unwrap_or_else(|_| panic!("no text for {change:?}"));
    let read = Zone::read(id, apex, &result).unwrap_or_else(|refused| {
        panic!("the text that apply wrote is refused: {refused}\n{result:?}")
    });
    assert_eq!(
        identities(read.holds()),
        identities(after.holds()),
        "the text does not read as the changed zone: {result:?}"
    );
    let names = |zone: &Zone| -> Vec<String> {
        zone.anames()
            .iter()
            .map(|owner| format!("{owner:?}"))
            .collect()
    };
    assert_eq!(names(&read), names(&zone), "the ANAMEs moved: {result:?}");
    assert_eq!(
        identities(read.turned_off().iter()),
        identities(after.turned_off().iter()),
        "the text does not hold the records turned off of the changed zone: {result:?}"
    );
});
