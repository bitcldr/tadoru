//! Fuzz one sweep of aging: any zone, any intervals, any time of the clock of aging, any serial
//! scheme and any time of the serial in, and `Zone::expire` gives the sweep that a model of
//! ADR-156 point 8 of its own gives (A4c1 and A4c2 of
//! `09-authoritative-zones/10-dynamic-updates-later.md`).
//!
//! The input is thirteen bytes and then the text of `records.zone` in the zone `home.arpa`:
//!
//! - byte 0 chooses the serial scheme, of three;
//! - bytes 1 and 2 choose the no-refresh and the refresh interval, from 1 hour to 361 days;
//! - bytes 3 to 6 choose the time of the clock of aging: where the low bit is set, a time within
//!   400 days of 2026-09-01, where most marks of the seeds are; else any time of a mark;
//! - bytes 7 to 10 are the time of the serial, in seconds since 1970;
//! - byte 11 is the count of generated lines, eight to a step, and byte 12 their pattern. The
//!   generated lines follow the text: A records and TXT records at a few owners `gen0` and on,
//!   most with a mark in the autumn of 2026. So a sweep can pass its bound of 1,000 records,
//!   which a text of 64 KiB seldom does. Where bit 7 of the pattern is set, every mark is one
//!   time, so groups of one age go by their least record. Where bit 6 is set, each TXT record
//!   holds up to 230 strings of 255 octets, so a sweep can pass its bound of 1 MiB.
//!
//! A text that is not UTF-8, that passes 64 KiB, or that does not read into a zone tests nothing.
//!
//! What this target holds `expire` to:
//!
//! - It answers, and never with `NotSwept`, because a zone that this text reads into is one of the
//!   operator, turned on, not stopped and not frozen.
//! - Its `Kept` is that of the model: the stale protected records by their reason, and the records
//!   of the groups past the bound. The model protects the NS records of the apex and the A and
//!   AAAA records at a server that they name, then the NS records below the apex and the A and
//!   AAAA records at a server that they name, the first reason taking a record that both name.
//!   It groups the A, AAAA, PTR and DHCID records of one owner, and every other record alone. A
//!   group is stale where the time is at or past its newest time plus both intervals. The groups go
//!   whole, the oldest first by their newest time, then by the least timed record of the whole
//!   group in canonical DNS order, its protected members included, while the records stay within
//!   1,000 and the octets of the frame, counted as the journal writes them, within 1 MiB.
//! - The change of the model removes the SOA as the zone holds it, then the records that the model
//!   takes, in the order of the zone (the owner in lower case as wire bytes, the type, the
//!   canonical data), and adds the SOA with the serial of the scheme. Where the model takes
//!   nothing, the sweep is `Nothing`. Where the replay of the change of the model breaks a rule of
//!   the zone, the sweep is `Refused` with that change and that error. Where it replays, the sweep
//!   is `Removes` with that change, and the zone after is that replay. Review found a refusal that
//!   the target could not tell from another (A4C-004).
//! - The frame of a sweep has the octets that the model counts, the zone after keeps the times of
//!   every other record, and the bound of the text that the change carries is the bound of the
//!   zone after (A4N-005).
//! - A second sweep of the zone after at the same time keeps the same protected records, and takes
//!   something where the first left records, and nothing where it left none.
//! - Two zones read from one input give one sweep, and the zone of the generated lines in the other
//!   order gives the same outcome, change, error and frame where it holds the same records.

#![no_main]

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime};

use dns_proto::{Name, RData, Record, RecordType};
use libfuzzer_sys::fuzz_target;
use zone::journal::Transaction;
use zone::{
    Aging, Change, Kept, Refreshed, ReplayError, SerialScheme, Sweep, SweepOutcome, Zone, ZoneId,
};

/// The text of one input at most, well inside the limits of a zone.
const MAX_TEXT: usize = 64 * 1024;

/// The bounds of one sweep (ADR-156 point 8), written here apart from the crate.
const MOST_RECORDS: usize = 1_000;
const MOST_OCTETS: usize = 1 << 20;

/// The octets of a frame past its records: the length and its check, the kind, the sequence, the
/// two serials, the time, the command, the two counts and the checksum.
const FRAME_HEADER: usize = 4 + 4 + 1 + 8 + 4 + 4 + 8 + 16 + 4 + 4 + 32;

/// 2026-09-01T00:00:00Z, the first day of the times of the generated lines.
const AUTUMN: u64 = 1_788_220_800;

/// A record as a change counts it: its owner as written, its type, its data and its lifetime.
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

/// What tells one record from another: its owner in lower case, its type and its canonical data.
type Key = (Vec<u8>, u16, Vec<u8>);

fn canonical_data(record: &Record<'_>) -> Vec<u8> {
    let mut data = Vec::new();
    if record.rdata.write_canonical(&mut data).is_err() {
        data.clear();
        record.rdata.write(&mut data);
    }
    data
}

fn key(record: &Record<'_>) -> Key {
    (
        record.name.wire().to_ascii_lowercase(),
        record.record_type().value(),
        canonical_data(record),
    )
}

/// The canonical DNS order of two records (RFC 4034 section 6).
fn canonical(one: &Record<'_>, other: &Record<'_>) -> Ordering {
    one.name
        .canonical_cmp(&other.name)
        .then_with(|| one.record_type().value().cmp(&other.record_type().value()))
        .then_with(|| canonical_data(one).cmp(&canonical_data(other)))
}

/// The group of a record: its owner for the types of RFC 4703, else the record alone.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Group {
    Owner(Vec<u8>),
    Alone(Key),
}

fn group(record: &Record<'_>) -> Group {
    match record.record_type() {
        RecordType::A | RecordType::AAAA | RecordType::PTR | RecordType::DHCID => {
            Group::Owner(record.name.wire().to_ascii_lowercase())
        }
        _ => Group::Alone(key(record)),
    }
}

/// Why the model keeps a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    Apex,
    Delegation,
}

/// The protected records of a zone, by their key.
fn protection(zone: &Zone) -> HashMap<Key, Why> {
    let held: Vec<&Record<'static>> = zone.holds().collect();
    let same = |one: &Name<'_>, other: &Name<'_>| one.canonical_cmp(other) == Ordering::Equal;
    let mut protected = HashMap::new();
    for (at_apex, why) in [(true, Why::Apex), (false, Why::Delegation)] {
        for ns in held.iter().filter(|record| {
            record.record_type() == RecordType::NS && same(&record.name, zone.apex()) == at_apex
        }) {
            protected.entry(key(ns)).or_insert(why);
            let RData::Ns(server) = &ns.rdata else {
                continue;
            };
            for address in held.iter().filter(|record| {
                matches!(record.record_type(), RecordType::A | RecordType::AAAA)
                    && same(&record.name, server)
            }) {
                protected.entry(key(address)).or_insert(why);
            }
        }
    }
    protected
}

/// The octets of a record in a frame, past its flag or its flag and time.
fn octets(record: &Record<'_>) -> usize {
    let mut out = Vec::new();
    record.write(&mut out).expect("a record of a zone writes");
    out.len()
}

/// What the model takes: the records in the order it takes them, the kept counts, and the
/// octets of the frame.
struct Model {
    taken: Vec<Record<'static>>,
    kept: Kept,
    octets: usize,
}

fn model(zone: &Zone, aging: (u64, u64), now: u64, soa: &Record<'_>, after: &Record<'_>) -> Model {
    let protected = protection(zone);
    let mut groups: BTreeMap<Group, Vec<(&Record<'static>, u64)>> = BTreeMap::new();
    for (record, time) in zone.times() {
        groups
            .entry(group(record))
            .or_default()
            .push((record, time.get()));
    }
    let mut kept = Kept::default();
    let mut candidates: Vec<(u64, Record<'static>, Vec<Record<'static>>)> = Vec::new();
    for members in groups.into_values() {
        let newest = members.iter().map(|(_, time)| *time).max().unwrap_or(0);
        let Some(due) = newest
            .checked_add(aging.0)
            .and_then(|time| time.checked_add(aging.1))
        else {
            continue;
        };
        if now < due {
            continue;
        }
        // The least timed member of the whole group, protected or not, orders the groups of one
        // age. Review found the least member that a group removes in its place (A4C-003).
        let Some(least) = members
            .iter()
            .map(|(record, _)| *record)
            .min_by(|one, other| canonical(one, other))
            .cloned()
        else {
            continue;
        };
        let mut removes = Vec::new();
        for (record, _) in members {
            match protected.get(&key(record)) {
                Some(Why::Apex) => kept.ns_address += 1,
                Some(Why::Delegation) => kept.glue += 1,
                None => removes.push(record.clone()),
            }
        }
        if !removes.is_empty() {
            candidates.push((newest, least, removes));
        }
    }
    candidates.sort_by(|(one_time, one, _), (other_time, other, _)| {
        one_time.cmp(other_time).then_with(|| canonical(one, other))
    });
    let mut total = FRAME_HEADER + octets(soa) + 1 + octets(after) + 9;
    let mut taken: Vec<Record<'static>> = Vec::new();
    let mut done = false;
    for (_, _, removes) in candidates {
        if done {
            kept.left += removes.len();
            continue;
        }
        let with = total
            + removes
                .iter()
                .map(|record| octets(record) + 1)
                .sum::<usize>();
        if taken.len() + removes.len() <= MOST_RECORDS && with <= MOST_OCTETS {
            taken.extend(removes);
            total = with;
        } else if taken.is_empty() {
            // A frame of an input of this target is far below what the format holds.
            taken.extend(removes);
            total = with;
            done = true;
        } else {
            kept.left += removes.len();
            done = true;
        }
    }
    Model {
        taken,
        kept,
        octets: total,
    }
}

/// The generated lines of an input: `count` lines with the pattern `pattern`.
fn generated(count: usize, pattern: u8) -> Vec<String> {
    let owners = 1 + usize::from(pattern % 32);
    let (one_age, big) = (pattern & 0x80 != 0, pattern & 0x40 != 0);
    let pattern = usize::from(pattern);
    (0..count)
        .map(|at| {
            let owner = at % owners;
            let data = if (at + pattern) % 5 == 0 && big {
                let strings = 1 + (at * 37 + pattern) % 230;
                format!(
                    "TXT \"t{at}\" {}",
                    format!("\"{}\" ", "x".repeat(255)).repeat(strings)
                )
            } else if (at + pattern) % 5 == 0 {
                format!("TXT \"t{at}\"")
            } else {
                format!("A 10.{}.{}.{}", at / 256 % 256, at % 256, pattern)
            };
            let mark = if (at * 3 + pattern) % 11 == 0 {
                String::new()
            } else if one_age {
                String::from(" ;refreshed=2026-09-15T00:00:00Z")
            } else {
                format!(
                    " ;refreshed=2026-{:02}-{:02}T{:02}:00:00Z",
                    9 + (at * 7 + pattern) % 3,
                    1 + (at * 13 + pattern) % 28,
                    (at * 5 + pattern) % 24
                )
            };
            format!("gen{owner} {data}{mark}\n")
        })
        .collect()
}

fn read(text: &str) -> Option<Zone> {
    let id = ZoneId::new("fuzzed").ok()?;
    let apex = Name::from_text("home.arpa")?;
    Zone::read(id, apex, text).ok()
}

/// The frame of a change, as the journal writes it.
fn frame(change: &Change, serials: (u32, u32)) -> (Transaction, Vec<u8>) {
    let transaction =
        Transaction::change(1, serials, 0, [0; 16], change).expect("a sweep makes a frame");
    let mut bytes = Vec::new();
    transaction
        .write(&mut bytes)
        .expect("a frame of a sweep writes");
    (transaction, bytes)
}

fn times_of(zone: &Zone) -> Vec<(Identity, u64)> {
    let mut all: Vec<(Identity, u64)> = zone
        .times()
        .into_iter()
        .map(|(record, time)| (identity(record), time.get()))
        .collect();
    all.sort();
    all
}

fn holds_of(zone: &Zone) -> Vec<Identity> {
    let mut all: Vec<Identity> = zone.holds().map(identity).collect();
    all.sort();
    all
}

fuzz_target!(|data: &[u8]| {
    let Some((head, text)) = data.split_first_chunk::<13>() else {
        return;
    };
    if text.len() > MAX_TEXT {
        return;
    }
    let Ok(text) = core::str::from_utf8(text) else {
        return;
    };
    let scheme = [
        SerialScheme::Increment,
        SerialScheme::UnixTime,
        SerialScheme::Date,
    ][usize::from(head[0] % 3)];
    let hours = |byte: u8| 3_600 * (1 + u64::from(byte) * 34);
    let (no_refresh, refresh) = (hours(head[1]), hours(head[2]));
    let Some(aging) = Aging::new(
        Duration::from_secs(no_refresh),
        Duration::from_secs(refresh),
    ) else {
        return;
    };
    let chosen = u32::from_be_bytes([head[3], head[4], head[5], head[6]]);
    let now = if chosen & 1 == 1 {
        AUTUMN + u64::from(chosen >> 1) % (400 * 86_400)
    } else {
        1 + u64::from(chosen) * 59_000 % Refreshed::MAX
    };
    let Some(now) = Refreshed::new(now) else {
        return;
    };
    let serial_now = SystemTime::UNIX_EPOCH
        + Duration::from_secs(u64::from(u32::from_be_bytes([
            head[7], head[8], head[9], head[10],
        ])));
    let lines = generated(usize::from(head[11]) * 8, head[12]);
    let forward = format!("{text}\n{}", lines.concat());
    let Some(zone) = read(&forward) else {
        return;
    };

    let sweep = |zone: &Zone| -> Sweep {
        zone.expire(&aging, now, scheme, serial_now)
            .expect("a zone of the operator, on, not stopped and not frozen, takes a sweep")
    };
    let swept = sweep(&zone);

    let soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .expect("a zone holds its SOA")
        .clone();
    let serial = zone.soa().serial;
    let next = scheme.next(serial, serial_now);
    let mut after_soa = soa.clone();
    if let RData::Soa(numbers) = &mut after_soa.rdata {
        numbers.serial = next;
    }
    let expected = model(&zone, (no_refresh, refresh), now.get(), &soa, &after_soa);
    assert_eq!(swept.kept, expected.kept, "the kept records");

    // The change that the model makes, and its replay onto the zone: a refusal is right only where
    // that replay breaks a rule of the zone, with the same error (A4C-004).
    let wanted = (!expected.taken.is_empty()).then(|| {
        let mut taken = expected.taken.clone();
        taken.sort_by_cached_key(|record| key(record));
        let mut change = Change::default();
        change.removed = std::iter::once(soa.clone()).chain(taken).collect();
        change.added = vec![after_soa.clone()];
        change
    });
    let replayed = wanted
        .as_ref()
        .map(|change| zone.replay(&frame(change, (serial, next)).0));
    let identities = |change: &Change| -> Vec<Identity> {
        change
            .removed
            .iter()
            .chain(&change.added)
            .map(identity)
            .collect()
    };
    match (&swept.outcome, &wanted, replayed) {
        (SweepOutcome::Nothing, None, None) => {}
        (
            SweepOutcome::Refused { error, change },
            Some(want),
            Some(Err(ReplayError::Broken { error: broken, .. })),
        ) => {
            assert_eq!(
                identities(change),
                identities(want),
                "the change of a refusal"
            );
            assert_eq!(error, &broken, "the error of a refusal");
        }
        (
            SweepOutcome::Removes {
                change,
                zone: after,
            },
            Some(want),
            Some(Ok(replayed)),
        ) => {
            assert_eq!(
                identities(change),
                identities(want),
                "the change of a sweep"
            );
            assert!(change.times().is_empty(), "a sweep sets no time");
            let (_, bytes) = frame(change, (serial, next));
            assert_eq!(bytes.len(), expected.octets, "the octets of the frame");
            assert_eq!(&replayed, &**after, "the replay of the frame");
            assert_eq!(after.soa().serial, next, "the serial after");
            assert_eq!(
                change.text_bound_after(&zone, zone.text_bound()),
                Some(after.text_bound()),
                "the bound of the text after"
            );
            let gone: Vec<Identity> = expected.taken.iter().map(identity).collect();
            let kept_times: Vec<(Identity, u64)> = times_of(&zone)
                .into_iter()
                .filter(|(record, _)| !gone.contains(record))
                .collect();
            assert_eq!(times_of(after), kept_times, "the times after");

            let again = sweep(after);
            assert_eq!(again.kept.ns_address, swept.kept.ns_address);
            assert_eq!(again.kept.glue, swept.kept.glue);
            if swept.kept.left == 0 {
                assert_eq!(again.outcome, SweepOutcome::Nothing, "a second sweep");
            } else {
                assert_ne!(again.outcome, SweepOutcome::Nothing, "a second sweep");
            }
        }
        (outcome, _, replayed) => panic!(
            "the sweep is {:?} where the model takes {} records and its change replays as {:?}",
            std::mem::discriminant(outcome),
            expected.taken.len(),
            replayed.map(|replayed| replayed.err()),
        ),
    }

    let twice = read(&forward).expect("one text reads twice");
    assert_eq!(sweep(&twice), swept, "two zones of one text");

    let backward = format!(
        "{text}\n{}",
        lines.iter().rev().cloned().collect::<String>()
    );
    if let Some(other) = read(&backward)
        && holds_of(&other) == holds_of(&zone)
        && times_of(&other) == times_of(&zone)
    {
        let turned = sweep(&other);
        assert_eq!(
            turned.kept, swept.kept,
            "the kept records of the other order"
        );
        match (&turned.outcome, &swept.outcome) {
            (
                SweepOutcome::Removes { change: one, .. },
                SweepOutcome::Removes { change: other, .. },
            ) => {
                assert_eq!(one, other, "the change of the other order");
                assert_eq!(
                    frame(one, (serial, next)).1,
                    frame(other, (serial, next)).1,
                    "the frame of the other order"
                );
            }
            (
                SweepOutcome::Refused {
                    error: one_error,
                    change: one,
                },
                SweepOutcome::Refused {
                    error: other_error,
                    change: other,
                },
            ) => {
                assert_eq!(one, other, "the change of a refusal of the other order");
                assert_eq!(one_error, other_error, "the error of the other order");
            }
            (SweepOutcome::Nothing, SweepOutcome::Nothing) => {}
            (one, other) => panic!(
                "the outcome {:?} of the other order, and {:?}",
                std::mem::discriminant(one),
                std::mem::discriminant(other)
            ),
        }
    }
});
