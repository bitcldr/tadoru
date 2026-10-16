//! Fuzz the writer of a change into a zone file: any text and any change in, and the text that
//! `Document::apply` gives reads as the changed zone (`09-authoritative-zones/04-zone-files.md`).
//!
//! The input is the text of `records.zone`, a NUL byte, and then the change, three bytes to a
//! step: what the step does, which record it takes, and a value. A step removes a record, adds a
//! TXT record at the owner of a record with the value as its lifetime, gives the set of a record a
//! new lifetime, or moves the serial on by the value. Every change moves the serial on by one at
//! least, as an update does. A text that does not read into a zone, or that passes 64 KiB, tests
//! nothing.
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
//!   of the replayed zone, each by its owner as written, its type, its data and its lifetime. Its
//!   ANAMEs stay as they were, because a change carries no ANAME, and so do its records turned off,
//!   whose `;off` lines are text to the document (ADR-069).

#![no_main]

use std::collections::HashMap;

use dns_proto::{Name, RData, Record, RecordType, Ttl, TxtData};
use libfuzzer_sys::fuzz_target;
use zone::journal::{Added, Addition, Kind, Removal, Removed, Transaction};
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

/// The records of `records` after one step, or `None` for a step that changes nothing.
fn stepped(
    records: &[Record<'static>],
    at: usize,
    [kind, which, value]: [u8; 3],
) -> Option<Vec<Record<'static>>> {
    let chosen = records
        .get(usize::from(which) % records.len().max(1))?
        .clone();
    let mut out = records.to_vec();
    match kind % 4 {
        // The SOA stays, because a zone without one is no zone.
        0 => {
            if chosen.record_type() == RecordType::SOA {
                return None;
            }
            let place = out
                .iter()
                .position(|held| identity(held) == identity(&chosen))?;
            out.remove(place);
        }
        1 => {
            let text = format!("fuzz{at}");
            let mut bytes = vec![u8::try_from(text.len()).ok()?];
            bytes.extend_from_slice(text.as_bytes());
            let txt = TxtData::new(&bytes)?.into_owned();
            let ttl = Ttl::new(u32::from(value)).unwrap_or(Ttl::ZERO);
            out.push(Record::new(
                chosen.name.clone(),
                chosen.class,
                ttl,
                RData::Txt(txt),
            ));
        }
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
        _ => {}
    }
    Some(out)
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

/// The transaction of `change` from the serial `before` to `after`, as the journal holds it.
fn transaction(change: &Change, before: u32, after: u32) -> Transaction {
    Transaction {
        kind: Kind::Change,
        sequence: 1,
        serial_before: before,
        serial_after: after,
        time: 0,
        command: [0; 16],
        removed: change
            .removed
            .iter()
            .map(|record| Removed {
                record: record.clone(),
                how: Removal::Deleted,
            })
            .collect(),
        added: change
            .added
            .iter()
            .map(|record| Added {
                record: record.clone(),
                refreshed: None,
                how: Addition::New,
            })
            .collect(),
    }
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
    let serial = zone.soa().serial;

    // Every change moves the serial on, and the steps move it further.
    let mut records = base.clone();
    let mut by = 1u32;
    let mut replayed = None;
    for (at, step) in steps.chunks_exact(3).take(MAX_STEPS).enumerate() {
        let step = [step[0], step[1], step[2]];
        let more = if step[0] % 4 == 3 {
            u32::from(step[2])
        } else {
            0
        };
        let candidate = stepped(&records, at, step).unwrap_or_else(|| records.clone());
        let candidate_by = by + more;
        let after = with_serial(&candidate, serial, candidate_by);
        let change = change_of(&base, &after);
        let tx = transaction(&change, serial, serial.wrapping_add(candidate_by));
        if let Ok(next) = zone.replay(&tx) {
            records = candidate;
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
        identities(zone.turned_off().iter()),
        "the records turned off moved: {result:?}"
    );
});
