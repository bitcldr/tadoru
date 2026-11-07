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
//!   change, and for no other text of one file. The zone of a text warns of such a backslash
//!   (`ZoneWarning::DanglingEscape`, ADR-173) only where the text ends so. A comment that ends in a
//!   backslash gives `Canonical` and no warning, so the other way does not hold.
//! - A change of nothing gives the text back byte for byte, but for each backslash right before a
//!   CRLF line end, which escapes the CR: `apply` writes it as `\013` in place, and nothing else
//!   changes (ADR-174, reviews ECP-001 and ECP-002). The places come from the scan of the zone
//!   crate (`crlf_escapes_for_fuzzing`). The oracle of `tests/support/escape_rules.rs` holds each
//!   place: the last of an odd run of backslashes, a CR and an LF right after it, on the line that
//!   it names, and each line that ends so with no `;` and no `"` named. So a lone CR, a CR before
//!   a CR or a byte, and the last line are never touched. The zone of the text warns of the first
//!   of them and their count. No such backslash gives `Canonical`.
//! - The text reads back into a zone, with no refusal of any kind, and the zone holds the records
//!   and the records turned off of the replayed zone, each by its owner as written, its type, its
//!   data and its lifetime. Its ANAMEs stay as they were, because a change carries no ANAME. It
//!   warns of no backslash before a CRLF line end: the server writes none.
//!
//! The times of aging (A2b-2 of `10-dynamic-updates-later.md`, ADR-156): where the change part of
//! the input starts with the byte 0xA2, its steps are four bytes, and a step whose first byte has
//! its high bit set is a step of time. Without that byte, the steps are the three bytes above, with
//! the same meaning. An old input whose change part starts with 0xA2 reads in the new format, but
//! no seed of this target before A2b-2 started so, and the target had no regressions then, so the
//! inputs kept in the repository keep their meaning. A step of time takes the
//! served record that its second byte chooses, but the SOA, and sets its time (bit 6 clear) from
//! the third and fourth bytes, inside the range of a mark, or clears it (bit 6 set). It is the add
//! alone of a held record, the form of the frames. The target keeps a model of the times of its
//! own: a set or a clear changes it, a removal or a turn off drops the time of its record, a new
//! lifetime keeps it, and a turn on and a new record have none; a step of time on a record that
//! the change turns on changes nothing, because a frame turns on no record with a time. It then
//! holds:
//!
//! - the replayed zone has the times of the model, by record;
//! - the text that `apply` wrote reads back with the same times, a record of a new lifetime whose
//!   change gives no time included: rule 6 takes its mark away (A2b-4);
//! - a set of a time past 9999-12-31T23:59:59Z (third and fourth bytes 0xFF) builds no change,
//!   because no `Refreshed` holds such a time, and the target checks that. The replay tests hold a
//!   raw frame with such a time to `ReplayError::TimeRange`. A set on the SOA gives
//!   `Rewrite::Canonical`. Every change of this target moves the serial, so it
//!   builds no frame of times alone at an equal serial: those come with A3;
//! - a valid change of times gives a text, but where it gives a time to the record of a line whose
//!   comment has no mark and a later word starting `;refreshed=`, as the reader cuts the comment
//!   and as a space, a tab or a CR delimit its words. A mark there would make that word a second
//!   one, so `apply` gives `Canonical` there, and never a text.
//!
//! The notes of a record (ADR-334 points 1 and 4, task 9 of `11-console-parity/01-zone-editing.md`):
//! where the change part starts with the byte 0xB1, the next byte says whether the zone has
//! `record_expiry` (its low bit), and the steps are four bytes, as after 0xA2, with the steps of
//! time. A step whose first byte has its high bit clear and bit 6 set is a step of notes. It takes
//! the served or `;off` record that its second byte chooses, but the SOA, and its third byte keeps,
//! clears or sets its comment (bits 0 and 1), from a list of hard comments that the fourth byte
//! chooses or as a text of the step, and keeps, clears or sets its expiry time (bits 2 and 3),
//! from the fourth and the third bytes. The text is read with the key, and so is the text that
//! `apply` writes (review EX-A-004). The target keeps a model of the notes of its own: a step sets
//! the notes of its record, a removal drops them, and a new lifetime, a turn off and a turn on
//! keep them, by the identity of the record. The change states the notes of each record whose
//! model differs from the zone, as a frame does, and it then holds:
//!
//! - the replayed zone has the notes of the model, by record;
//! - the text that `apply` wrote reads back with the notes of the replayed zone, and with its
//!   comment of the SOA, in every format of input;
//! - without the key, a step that sets an expiry time builds a change that `apply` refuses with
//!   `Canonical`, because the reader of that text reads the mark as comment, and the step is
//!   passed over;
//! - `Canonical` comes for a change of notes only where the replayed zone holds a record with a
//!   mark whose comment has a word that would read as a second mark (`Zone::respaced`), which the
//!   export writes with a space after its `;`. A text never comes there.

#![no_main]

use std::collections::HashMap;

use dns_proto::{Name, RData, Record, RecordType, Ttl, TxtData};
use libfuzzer_sys::fuzz_target;
use zone::journal::{Noted, Transaction};
use zone::{
    Change, Expiry, Files, Notes, RecordComment, Refreshed, Rewrite, Zone, ZoneId, ZoneWarning,
    crlf_escapes_for_fuzzing, marks_for_fuzzing,
};

/// The oracle of a backslash right before a CRLF line end, shared with `zone_read`.
#[path = "../../tests/support/escape_rules.rs"]
mod escape_rules;

/// The steps of one change at most, so an input of any length costs a bounded change.
const MAX_STEPS: usize = 16;

/// The text of one input at most, well inside the limits of a zone, so a refusal of a limit never
/// stands for a defect of `apply`.
const MAX_TEXT: usize = 64 * 1024;

/// The first byte of the change part of an input whose steps are four bytes, with steps of time.
const WITH_TIMES: u8 = 0xA2;

/// The first byte of the change part of an input whose steps are four bytes, with steps of time
/// and of notes, after a byte that says whether the zone has `record_expiry`.
const WITH_NOTES: u8 = 0xB1;

/// The comments that a step of notes chooses from: text that reads as a mark right after a `;`,
/// a word of a mark that may not follow a mark, a backslash at the end, a CR inside, and letters
/// past ASCII.
const COMMENTS: [&str; 8] = [
    "the web",
    "refreshed=x",
    "expires=2026-12-01T00:00:00Z",
    "see ;refreshed=2020-01-01T00:00:00Z",
    "a ;expires=2026-12-01T00:00:00Z",
    "ends in \\",
    "a\rb",
    "été ;off x",
];

/// The notes of each record by its key, as the model of the target holds them: a comment and an
/// expiry time.
type Model = HashMap<Key, (Option<String>, Option<u64>)>;

/// The notes of `zone`, by key, sorted.
fn notes_in(zone: &Zone) -> Vec<(Key, Option<String>, Option<u64>)> {
    let mut all: Vec<_> = zone
        .notes()
        .into_iter()
        .map(|(record, notes)| {
            let comment = notes.comment().map(|comment| comment.as_str().to_owned());
            (key(record), comment, notes.expiry().map(Expiry::get))
        })
        .collect();
    all.sort();
    all
}

/// `model` for the records of `held` alone, sorted, as `notes_in` gives them.
fn kept_notes(model: &Model, held: &[Record<'static>]) -> Vec<(Key, Option<String>, Option<u64>)> {
    let mut all: Vec<_> = held
        .iter()
        .filter_map(|record| {
            let (comment, expiry) = model.get(&key(record))?.clone();
            (comment.is_some() || expiry.is_some()).then(|| (key(record), comment, expiry))
        })
        .collect();
    all.sort();
    all.dedup();
    all
}

/// `change` with a note of each record of `held` whose notes in `model` differ from those of
/// `zone`, as a frame states them: the notes of the model, or none for a clear.
fn with_notes(change: Change, zone: &Zone, held: &[Record<'static>], model: &Model) -> Change {
    let mut noted = Vec::new();
    for record in held {
        let wanted = model.get(&key(record)).cloned().unwrap_or_default();
        let had = zone.notes_of(record).map(|notes| {
            let comment = notes.comment().map(|comment| comment.as_str().to_owned());
            (comment, notes.expiry().map(Expiry::get))
        });
        if had.unwrap_or_default() == wanted {
            continue;
        }
        let comment = wanted
            .0
            .as_deref()
            .map(|text| RecordComment::new(text).expect("a comment of the list stands as it is"));
        let expiry = wanted
            .1
            .map(|seconds| Expiry::new(seconds).expect("a time in range"));
        noted.push(Noted {
            record: record.clone(),
            notes: Notes::new(comment, expiry),
        });
    }
    change
        .with_notes(noted)
        .expect("one note per record, none of the SOA")
}

/// The last moment that a `;refreshed=` mark can hold, 9999-12-31T23:59:59Z (ADR-156 point 5).
const LAST_TIME: u64 = 253_402_300_799;

/// The time that the third and fourth bytes of a step of time choose: inside the range of a mark,
/// both ends of it included, and one past it for two bytes of 0xFF.
fn time_of_step(high: u8, low: u8) -> u64 {
    let chosen = u64::from(high) << 8 | u64::from(low);
    match chosen {
        0xFFFF => LAST_TIME + 1,
        0xFFFE => LAST_TIME,
        0 => 1,
        _ => 1 + chosen * 3_867_013 % LAST_TIME,
    }
}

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
    let mut change = Change::default();
    change.removed = left_out(base, after);
    change.added = left_out(after, base);
    change
}

/// The change from `base` to `after`, and from `base_off` to `after_off` for the records turned
/// off, as `change_of` counts them.
fn change_with_off(
    (base, after): (&[Record<'static>], &[Record<'static>]),
    (base_off, after_off): (&[Record<'static>], &[Record<'static>]),
) -> Change {
    let mut change = change_of(base, after);
    let off = change_of(base_off, after_off);
    change.off_removed = off.removed;
    change.off_added = off.added;
    change
}

/// The time of each record by its key, as the model of the target holds them.
type Times = HashMap<Key, u64>;

/// The times of `zone`, by key.
fn times_in(zone: &Zone) -> Vec<(Key, u64)> {
    let mut all: Vec<(Key, u64)> = zone
        .times()
        .into_iter()
        .map(|(record, time)| (key(record), time.get()))
        .collect();
    all.sort();
    all
}

/// `times` for the records of `records` alone, sorted, so the model drops the time of a record
/// that left the zone.
fn kept_times(times: &Times, records: &[Record<'static>]) -> Vec<(Key, u64)> {
    let mut all: Vec<(Key, u64)> = records
        .iter()
        .filter_map(|record| Some((key(record), *times.get(&key(record))?)))
        .collect();
    all.sort();
    all.dedup();
    all
}

/// `change`, from the records of `zone` to `after`, with the times of `times`: each added record
/// with its time where the model gives one, and the add alone of each record that both serve as
/// written whose time the model changed, a set with its time, a clear with none (ADR-156). The
/// times go through `Change::with_times`, which refuses a time on the SOA.
fn with_times(
    mut change: Change,
    zone: &Zone,
    after: &[Record<'static>],
    times: &Times,
) -> Result<Change, zone::TimesError> {
    let added: Vec<Identity> = change.added.iter().map(identity).collect();
    let mut set = Vec::new();
    let mut more = Vec::new();
    for record in after {
        let wanted = times.get(&key(record)).copied();
        if added.contains(&identity(record)) {
            if let Some(time) = wanted.and_then(Refreshed::new) {
                set.push((record.clone(), time));
            }
            continue;
        }
        let had = zone.time_of(record).map(Refreshed::get);
        if had != wanted {
            more.push(record.clone());
            if let Some(time) = wanted.and_then(Refreshed::new) {
                set.push((record.clone(), time));
            }
        }
    }
    change.added.extend(more);
    // Each record of `after` once, so the list holds one time per record.
    change.with_times(zone::Times::new(set).expect("one time for each record"))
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

/// A record by its owner as written, its type and its data: a record whatever its lifetime, as
/// rule 5 and rule 6 of `apply` find its entry.
type Written = (Vec<u8>, u16, Vec<u8>);

fn written(record: &Record<'_>) -> Written {
    let (name, rtype, data, _) = identity(record);
    (name, rtype, data)
}

/// The records of `text` whose line has a comment with no mark and a later word of a mark, and the
/// records of every other line. A later word of a mark is a word of the comment after its `;`, as
/// a space, a tab or a CR delimit them, that starts `;refreshed=`. A mark in front of it would make
/// it a second mark, so `apply` gives `Canonical` for a time on such a record. The comment is the
/// one the reader found, so a `;` inside quotes opens none.
fn later_marks(text: &str, apex: &Name<'_>, on: bool) -> (Vec<Written>, Vec<Written>) {
    const MARK: &str = ";refreshed=";
    const EXPIRES: &str = ";expires=";
    let Some(seen) = marks_for_fuzzing(&Files::one(text).with_record_expiry(on), apex) else {
        return (Vec::new(), Vec::new());
    };
    let blank = |letter: char| matches!(letter, ' ' | '\t' | '\r');
    let (mut later, mut other) = (Vec::new(), Vec::new());
    for (at, comment, mark) in &seen.entries {
        let Some(record) = seen.records.get(*at) else {
            continue;
        };
        let has_later = mark.is_none()
            && comment
                .as_ref()
                .and_then(|span| text.get(span.clone()))
                .and_then(|comment| comment.strip_prefix(';'))
                .is_some_and(|rest| {
                    rest.split(blank)
                        .any(|word| word.starts_with(MARK) || (on && word.starts_with(EXPIRES)))
                });
        match has_later {
            true => later.push(written(record)),
            false => other.push(written(record)),
        }
    }
    (later, other)
}

/// The transaction of `change` from the serial `before` to `after`, as the journal holds it.
fn transaction(change: &Change, before: u32, after: u32) -> Transaction {
    Transaction::change(1, (before, after), 0, [0; 16], change)
        .expect("a frame that writes every time of the change")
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
    let (timed, noting, on, steps, width) = match steps.split_first() {
        Some((&WITH_TIMES, rest)) => (true, false, false, rest, 4),
        Some((&WITH_NOTES, rest)) => match rest.split_first() {
            Some((flags, rest)) => (true, true, flags & 1 == 1, rest, 4),
            None => (true, true, false, rest, 4),
        },
        _ => (false, false, false, steps, 3),
    };
    let (Some(apex), Ok(id)) = (Name::from_text("home.arpa"), ZoneId::new("fuzzed")) else {
        return;
    };
    let files = Files::one(text).with_record_expiry(on);
    let Ok((zone, document)) = Zone::read_document(id.clone(), apex.clone(), &files) else {
        return;
    };
    let warned = zone
        .warnings()
        .iter()
        .any(|warning| matches!(warning, ZoneWarning::DanglingEscape { .. }));
    assert!(
        !warned || ends_in_escape(text),
        "a warning of a backslash at the end of a text that does not end so"
    );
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
    let mut times: Times = times_in(&zone).into_iter().collect();
    let mut model: Model = notes_in(&zone)
        .into_iter()
        .map(|(key, comment, expiry)| (key, (comment, expiry)))
        .collect();
    // The change from the zone to `after` and `after_off`, with the times of `times` and, where
    // the input notes, the notes of `model`.
    let build =
        |after: &[Record<'static>], after_off: &[Record<'static>], times: &Times, model: &Model| {
            let change = change_with_off((&base, after), (&base_off, after_off));
            let change = match timed {
                true => with_times(change, &zone, after, times)
                    .expect("the times of records that the change adds"),
                false => change,
            };
            match noting {
                true => {
                    let held: Vec<Record<'static>> =
                        after.iter().chain(after_off).cloned().collect();
                    with_notes(change, &zone, &held, model)
                }
                false => change,
            }
        };
    for (at, step) in steps.chunks_exact(width).take(MAX_STEPS).enumerate() {
        if noting && step[0] & 0xC0 == 0x40 {
            let held: Vec<&Record<'static>> = records
                .iter()
                .chain(&off)
                .filter(|record| record.record_type() != RecordType::SOA)
                .collect();
            let Some(&chosen) = held.get(usize::from(step[1]) % held.len().max(1)) else {
                continue;
            };
            let mut candidate = model.clone();
            let (mut comment, mut expiry) =
                candidate.get(&key(chosen)).cloned().unwrap_or_default();
            match step[2] % 4 {
                0 => {}
                1 => comment = None,
                2 => comment = Some(COMMENTS[usize::from(step[3]) % COMMENTS.len()].to_owned()),
                _ => comment = Some(format!("note {at}")),
            }
            match (step[2] >> 2) % 4 {
                0 => {}
                1 => expiry = None,
                _ => {
                    let time = time_of_step(step[3], step[2]);
                    if time > LAST_TIME {
                        assert_eq!(Expiry::new(time), None, "an expiry time past the range");
                        continue;
                    }
                    expiry = Some(time);
                }
            }
            candidate.insert(key(chosen), (comment, expiry));
            let after = with_serial(&records, serial, by);
            let change = build(&after, &off, &times, &candidate);
            if !on && expiry.is_some() {
                // The reader of a text without the key reads the mark as comment.
                assert_eq!(
                    document.apply(&change),
                    Err(Rewrite::Canonical),
                    "an expiry time went into a text without the key"
                );
                continue;
            }
            let tx = transaction(&change, serial, serial.wrapping_add(by));
            if let Ok(next) = zone.replay(&tx) {
                model = candidate;
                replayed = Some((change, next));
            }
            continue;
        }
        if timed && step[0] & 0x80 != 0 {
            let served: Vec<&Record<'static>> = records.iter().collect();
            let Some(&chosen) = served.get(usize::from(step[1]) % served.len().max(1)) else {
                continue;
            };
            // A record that the change turns on takes no time in the same frame (ADR-156 point 1),
            // so a step of time on it changes nothing.
            if base_off.iter().any(|record| key(record) == key(chosen)) {
                continue;
            }
            let clear = step[0] & 0x40 != 0;
            let time = time_of_step(step[2], step[3]);
            // A time past the range of a mark is no `Refreshed`, so no change carries it, and the
            // replay refuses it in a frame (`ReplayError::TimeRange`, a test of `Zone::onto`).
            if !clear && time > LAST_TIME {
                assert_eq!(
                    Refreshed::new(time),
                    None,
                    "a time past the range of a mark"
                );
                continue;
            }
            if !clear && chosen.record_type() == RecordType::SOA {
                // The SOA never ages, so no change carries a time on it: `Change::with_times`
                // refuses it (B3C-002), and the document refuses it too, in its own tests. The
                // change is the one of the steps so far, with the time of the model set, as any
                // step of time builds it. The SOA of the change is the one with the serial moved
                // on.
                let after = with_serial(&records, serial, by);
                let target = match chosen.record_type() {
                    RecordType::SOA => after
                        .iter()
                        .find(|record| record.record_type() == RecordType::SOA)
                        .unwrap_or(chosen),
                    _ => chosen,
                };
                let mut wanted = times.clone();
                wanted.insert(key(target), time);
                let change = change_with_off((&base, &after), (&base_off, &off));
                assert_eq!(
                    with_times(change, &zone, &after, &wanted).err(),
                    Some(zone::TimesError::Soa),
                    "a time on the SOA took a change"
                );
                continue;
            }
            let mut candidate_times = times.clone();
            match clear {
                true => candidate_times.remove(&key(chosen)),
                false => candidate_times.insert(key(chosen), time),
            };
            let after = with_serial(&records, serial, by);
            let change = build(&after, &off, &candidate_times, &model);
            let tx = transaction(&change, serial, serial.wrapping_add(by));
            if let Ok(next) = zone.replay(&tx) {
                times = candidate_times;
                replayed = Some((change, next));
            }
            continue;
        }
        let step = [step[0] & 0x7f, step[1], step[2]];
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
        // The times go with the records that stay. A record whose set took a new lifetime keeps
        // its time, by its key; a record turned on or new has none until a step of time. The
        // notes go with the records that stay, served or off, by their key.
        let candidate_model: Model = model
            .iter()
            .filter(|(held, _)| {
                candidate
                    .iter()
                    .chain(&candidate_off)
                    .any(|record| key(record) == **held)
            })
            .map(|(held, notes)| (held.clone(), notes.clone()))
            .collect();
        let change = build(&after, &candidate_off, &times, &candidate_model);
        let tx = transaction(&change, serial, serial.wrapping_add(candidate_by));
        if let Ok(next) = zone.replay(&tx) {
            records = candidate;
            off = candidate_off;
            by = candidate_by;
            model = candidate_model;
            replayed = Some((change, next));
            // A record that left the served records, removed or turned off, loses its time.
            times.retain(|held, _| records.iter().any(|record| key(record) == *held));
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
    let escapes = crlf_escapes_for_fuzzing(text);
    escape_rules::places_hold(text, &escapes);
    let warned: Vec<(usize, usize)> = zone
        .warnings()
        .iter()
        .filter_map(|warning| match warning {
            ZoneWarning::EscapedCrlf { line, lines, .. } => Some((*line, *lines)),
            _ => None,
        })
        .collect();
    let scanned = escapes.first().map(|&(line, _)| (line, escapes.len()));
    assert_eq!(
        warned,
        Vec::from_iter(scanned),
        "the warning and the scan disagree: {text:?}"
    );
    assert_eq!(
        document.apply(&Change::default()),
        Ok(escape_rules::with_decimal_escapes(text, &escapes)),
        "a change of nothing changed more than the backslashes before a CRLF line end"
    );
    let Some((change, after)) = replayed else {
        return;
    };
    if timed {
        assert_eq!(
            times_in(&after),
            kept_times(&times, &records),
            "the replay is not the model of the times: {change:?}"
        );
    }
    let held: Vec<Record<'static>> = records.iter().chain(&off).cloned().collect();
    if noting {
        assert_eq!(
            notes_in(&after),
            kept_notes(&model, &held),
            "the replay is not the model of the notes: {change:?}"
        );
    }
    // A record with a mark whose comment has a word that would read as a second mark: no line
    // holds the comment as it stands, so `apply` gives way to the export.
    let respaced = !after.respaced().is_empty();
    // A comment with no mark whose later word starts `;refreshed=` takes no mark, because the mark
    // would make that word a second one: the one `Canonical` of a valid change of times, and only
    // where the change gives a time to the record of such a line.
    let (later, other) = later_marks(text, &apex, on);
    // The records of a note take their comment from it, so their later words are those of the
    // note: `respaced` judges them.
    let noted: Vec<Key> = change
        .notes()
        .iter()
        .map(|noted| key(&noted.record))
        .collect();
    let timed: Vec<Written> = change
        .times()
        .iter()
        .filter(|(record, _)| !noted.contains(&key(record)))
        .map(|(record, _)| written(record))
        .collect();
    let result = match document.apply(&change) {
        Ok(result) => {
            // A record that only lines with a later word of a mark hold cannot take its time.
            assert!(
                timed
                    .iter()
                    .all(|record| !later.contains(record) || other.contains(record)),
                "a mark went in front of a later word of a mark: {result:?}"
            );
            assert!(
                !respaced,
                "a comment that reads as a mark went after one: {result:?}"
            );
            result
        }
        Err(Rewrite::Canonical) if respaced => return,
        Err(Rewrite::Canonical) if timed.iter().any(|record| later.contains(record)) => return,
        Err(_) => panic!("no text for {change:?}"),
    };
    let read = Zone::read_files(id, apex, &Files::one(&result).with_record_expiry(on))
        .unwrap_or_else(|refused| {
            panic!("the text that apply wrote is refused: {refused}\n{result:?}")
        });
    assert!(
        !read
            .warnings()
            .iter()
            .any(|warning| matches!(warning, ZoneWarning::EscapedCrlf { .. })),
        "the text that apply wrote holds a backslash before a CRLF line end: {result:?}"
    );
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
    // The text holds the times of the changed zone, each record of a new lifetime included.
    assert_eq!(
        times_in(&read),
        times_in(&after),
        "the text does not hold the times of the changed zone: {result:?}"
    );
    // And the notes, read back with the key of the zone (review EX-A-004), and the comment of the
    // SOA, which the zone carries apart (review NW-002).
    assert_eq!(
        notes_in(&read),
        notes_in(&after),
        "the text does not hold the notes of the changed zone: {result:?}"
    );
    assert_eq!(
        read.soa_comment().map(RecordComment::as_str),
        after.soa_comment().map(RecordComment::as_str),
        "the text does not hold the comment of the SOA: {result:?}"
    );
});
