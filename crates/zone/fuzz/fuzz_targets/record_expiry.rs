//! Fuzz one expiry sweep: any zone with expiry times, any limit, any serial scheme and any time of
//! the serial in, and `Zone::remove_expired` gives the sweep that a model of its own of "The expiry
//! sweep" gives (task 19 of `11-console-parity/01-zone-editing.md`, decision 496).
//!
//! The input is twelve bytes and then the text of `records.zone` in the zone `home.arpa`:
//!
//! - byte 0 chooses the serial scheme, of three;
//! - bytes 1 to 4 choose the limit: where the low bit is set, a time within 400 days of
//!   2026-09-01, where most marks of the seeds are; else any time of a mark;
//! - bytes 5 to 8 are the time of the serial, in seconds since 1970;
//! - byte 9 is the count of generated lines, eight to a step, and byte 10 their pattern. The
//!   generated lines follow the text: A and TXT records at a few owners `gen0` and on, most with
//!   an expiry time in the autumn of 2026. So a sweep can pass its bound of 1,000 records. Bit 7
//!   gives every line one time, so groups of one time go by their least record. Bit 6 makes some
//!   TXT records 230 strings of 255 octets, so a sweep can pass its bound of 1 MiB. Bit 5 turns
//!   some lines off, bit 4 gives some lines a time of aging too, and bit 3 makes every eighth line
//!   a cut with its glue. The NS of the cut always has a time, and its glue expires at it, before
//!   it or after it;
//! - bit 0 of byte 11 reads the text without `record_expiry`, the control.
//!
//! A text that is not UTF-8, that passes 64 KiB, or that does not read into a zone tests nothing.
//!
//! What this target holds `remove_expired` to:
//!
//! - Without the key, it is `NotSwept::ExpiryOff`. With it, it answers, because a zone that this
//!   text reads into is one of the operator, turned on, not stopped and not frozen.
//! - The model groups the records with an expiry time. The NS and DS records of each cut and the
//!   A and AAAA records at or below it are of its delegation, and two cuts are one delegation
//!   where one address ties them: the NS records of both name it, or it sits below the one and the
//!   NS records of the other name it. The timed records of a delegation are one group, due at the
//!   latest of their times. Every other timed record, served or off, is a group alone. The due
//!   groups go oldest first, then by their least member in canonical DNS order, while the records
//!   stay within 1,000 and the frame, counted as the journal writes it, within 1 MiB. The first
//!   group that does not fit waits with each group after it (`left`), and a first group past the
//!   bound goes alone.
//! - The change of a prefix of the groups removes the SOA as the zone holds it, the served
//!   records and the records turned off of those groups, each in the order of the zone (the owner
//!   in lower case as wire bytes, the type, the canonical data), and adds the SOA with the serial
//!   of the scheme. Where the model takes nothing, the sweep is `Nothing`.
//! - `Refused`: its change is that of the whole prefix that the bound takes, with no note and no
//!   time and the octets that the model counts, and its own frame replays into the same error
//!   (review ZE-002). Where the bound left groups, every shorter prefix of the groups breaks a
//!   rule too, as the scan of decision 507 tries each (review ZE-F-001). The same sweep again gives
//!   the same refusal. Where the bound takes more than 64 groups, the target replays a sample of
//!   the prefixes, the 16 longest, the shortest and every 64th, because each is a rebuild, and a
//!   large refusal whose bound left groups runs once, with no sweep after it.
//! - `Removes`: it takes a prefix of whole groups. Where the prefix is shorter than the one that
//!   the bound takes, the bound left groups, and each longer prefix up to the whole one breaks a
//!   rule, so the sweep took the longest prefix that passes (reviews ZE-A-004 and ZE-F-001).
//!   `left` counts the groups that it gives back. Its change replays, and the zone after is that
//!   replay. Each record that went has no notes, no expiry time and no time of aging. Each other
//!   record keeps its notes and its time as before, and the SOA its comment. The frame has the
//!   octets that the model counts, the serial moved once, and the bound of the text that the
//!   change carries is the bound of the zone after. A second sweep of the zone after is held to
//!   the model the same way, and takes nothing where the first left nothing (review ZE-P-002).
//! - A sweep at an earlier limit removes a part of what this one removes, where this one took its
//!   whole prefix.
//! - Two zones read from one input give one sweep.

#![no_main]

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime};

use dns_proto::{Name, RData, Record, RecordType};
use libfuzzer_sys::fuzz_target;
use zone::journal::Transaction;
use zone::{
    Change, Expiry, ExpirySweep, Files, NotSwept, Notes, Refreshed, ReplayError, SerialScheme,
    SweepOutcome, Zone, ZoneId,
};

/// The text of one input at most, well inside the limits of a zone.
const MAX_TEXT: usize = 64 * 1024;

/// The bounds of one sweep (ADR-156 point 8), written here apart from the crate.
const MOST_RECORDS: usize = 1_000;
const MOST_OCTETS: usize = 1 << 20;

/// The octets of a frame past its records: the length and its check, the kind, the sequence, the
/// two serials, the time, the command, the two counts and the checksum.
const FRAME_HEADER: usize = 4 + 4 + 1 + 8 + 4 + 4 + 8 + 16 + 4 + 4 + 32;

/// The most prefix lengths that the target replays one by one; past it, it replays a sample.
const EVERY_PREFIX: usize = 64;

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

fn same(one: &Name<'_>, other: &Name<'_>) -> bool {
    one.canonical_cmp(other) == Ordering::Equal
}

/// The octets of a record in a frame, past its flag or its flag and time.
fn octets(record: &Record<'_>) -> usize {
    let mut out = Vec::new();
    record.write(&mut out).expect("a record of a zone writes");
    out.len()
}

/// The delegation of each record of a cut, by its key: the place of a cut that stands for it.
fn delegations(zone: &Zone) -> HashMap<Key, usize> {
    let held: Vec<&Record<'static>> = zone.holds().collect();
    let mut cuts: Vec<Name<'static>> = Vec::new();
    for record in &held {
        if record.record_type() == RecordType::NS
            && !same(&record.name, zone.apex())
            && !cuts.iter().any(|cut| same(cut, &record.name))
        {
            cuts.push(record.name.clone());
        }
    }
    let mut parent: Vec<usize> = (0..cuts.len()).collect();
    fn find(parent: &mut [usize], mut at: usize) -> usize {
        while parent[at] != at {
            at = parent[at];
        }
        at
    }
    let mut join = |one: usize, other: usize| {
        let (one, other) = (find(&mut parent, one), find(&mut parent, other));
        parent[one.max(other)] = one.min(other);
    };
    let below = |name: &Name<'_>| cuts.iter().position(|cut| name.is_subdomain_of(cut));
    let addresses: Vec<&Record<'static>> = held
        .iter()
        .copied()
        .filter(|record| {
            matches!(record.record_type(), RecordType::A | RecordType::AAAA)
                && below(&record.name).is_some()
        })
        .collect();
    for address in &addresses {
        let Some(above) = below(&address.name) else {
            continue;
        };
        for record in &held {
            let RData::Ns(server) = &record.rdata else {
                continue;
            };
            if same(server, &address.name)
                && let Some(namer) = cuts.iter().position(|cut| same(cut, &record.name))
            {
                join(above, namer);
            }
        }
    }
    let mut of = HashMap::new();
    for record in &held {
        let at = match record.record_type() {
            RecordType::NS | RecordType::DS => cuts.iter().position(|cut| same(cut, &record.name)),
            RecordType::A | RecordType::AAAA => below(&record.name),
            _ => None,
        };
        if let Some(at) = at {
            of.insert(key(record), find(&mut parent, at));
        }
    }
    of
}

/// One group of the model: its served and its off members.
struct Group {
    served: Vec<Record<'static>>,
    off: Vec<Record<'static>>,
}

impl Group {
    fn count(&self) -> usize {
        self.served.len() + self.off.len()
    }

    fn octets(&self) -> usize {
        self.served
            .iter()
            .chain(&self.off)
            .map(|record| octets(record) + 1)
            .sum()
    }
}

/// What the model gives: the due groups in the order of the sweep, how many of them the bound
/// takes, the records of the groups after them, and the octets of the frame with no group.
struct Model {
    groups: Vec<Group>,
    taken: usize,
    left: usize,
    base: usize,
}

impl Model {
    /// The records of the first `count` groups, served and off.
    fn records(&self, count: usize) -> (Vec<Record<'static>>, Vec<Record<'static>>) {
        let (mut served, mut off) = (Vec::new(), Vec::new());
        for group in self.groups.iter().take(count) {
            served.extend(group.served.iter().cloned());
            off.extend(group.off.iter().cloned());
        }
        (served, off)
    }

    /// The change that removes the first `count` groups.
    fn change(&self, count: usize, soa: &Record<'static>, after: &Record<'static>) -> Change {
        let (mut served, mut off) = self.records(count);
        served.sort_by_cached_key(|record| key(record));
        off.sort_by_cached_key(|record| key(record));
        let mut change = Change::default();
        change.removed = std::iter::once(soa.clone()).chain(served).collect();
        change.added = vec![after.clone()];
        change.off_removed = off;
        change
    }

    /// The octets of the frame that removes the first `count` groups.
    fn octets(&self, count: usize) -> usize {
        self.base
            + self
                .groups
                .iter()
                .take(count)
                .map(Group::octets)
                .sum::<usize>()
    }

    /// The records of the groups from `from` to the bound.
    fn given_back(&self, from: usize) -> usize {
        self.groups
            .iter()
            .take(self.taken)
            .skip(from)
            .map(Group::count)
            .sum()
    }
}

fn model(zone: &Zone, limit: u64, soa: &Record<'_>, after: &Record<'_>) -> Model {
    let delegations = delegations(zone);
    // Each group: its time, its served members and its off members.
    let mut groups: Vec<(u64, Vec<Record<'static>>, Vec<Record<'static>>)> = Vec::new();
    let mut joined: BTreeMap<usize, (u64, Vec<Record<'static>>)> = BTreeMap::new();
    for record in zone.holds() {
        let Some(time) = zone.expiry_of(record).map(Expiry::get) else {
            continue;
        };
        match delegations.get(&key(record)) {
            Some(&at) => {
                let (latest, members) = joined.entry(at).or_insert((0, Vec::new()));
                *latest = (*latest).max(time);
                members.push(record.clone());
            }
            None => groups.push((time, vec![record.clone()], Vec::new())),
        }
    }
    for record in zone.turned_off() {
        if let Some(time) = zone.expiry_of(record).map(Expiry::get) {
            groups.push((time, Vec::new(), vec![record.clone()]));
        }
    }
    groups.extend(
        joined
            .into_values()
            .map(|(time, members)| (time, members, Vec::new())),
    );
    groups.retain(|(time, _, _)| *time <= limit);
    let least = |served: &[Record<'static>], off: &[Record<'static>]| -> Record<'static> {
        served
            .iter()
            .chain(off)
            .min_by(|one, other| canonical(one, other))
            .cloned()
            .expect("a group has a member")
    };
    groups.sort_by(
        |(one_time, one_served, one_off), (other_time, other_served, other_off)| {
            one_time.cmp(other_time).then_with(|| {
                canonical(&least(one_served, one_off), &least(other_served, other_off))
            })
        },
    );
    let groups: Vec<Group> = groups
        .into_iter()
        .map(|(_, served, off)| Group { served, off })
        .collect();
    let base = FRAME_HEADER + octets(soa) + 1 + octets(after) + 9;
    let (mut total, mut records, mut taken, mut left, mut done) = (base, 0, 0, 0, false);
    for group in &groups {
        if done {
            left += group.count();
            continue;
        }
        let with = total + group.octets();
        let fits = records + group.count() <= MOST_RECORDS && with <= MOST_OCTETS;
        if !fits && taken > 0 {
            left += group.count();
            done = true;
            continue;
        }
        // A frame of an input of this target is far below what the format holds, so a first
        // group past the bound goes alone.
        taken += 1;
        records += group.count();
        total = with;
        done = !fits;
    }
    Model {
        groups,
        taken,
        left,
        base,
    }
}

/// The time of a mark of a generated line `at` of the pattern `pattern`.
fn mark_time(at: usize, pattern: usize) -> String {
    format!(
        "2026-{:02}-{:02}T{:02}:00:00Z",
        9 + (at * 7 + pattern) % 3,
        1 + (at * 13 + pattern) % 28,
        (at * 5 + pattern) % 24
    )
}

/// The generated lines of an input: `count` lines with the pattern `pattern`.
fn generated(count: usize, pattern: u8) -> Vec<String> {
    let owners = 1 + usize::from(pattern % 32);
    let (one_time, big, off, aged, cuts) = (
        pattern & 0x80 != 0,
        pattern & 0x40 != 0,
        pattern & 0x20 != 0,
        pattern & 0x10 != 0,
        pattern & 0x08 != 0,
    );
    let pattern = usize::from(pattern);
    let time = |at: usize| match one_time {
        true => String::from("2026-09-15T00:00:00Z"),
        false => mark_time(at, pattern),
    };
    (0..count)
        .map(|at| {
            let expires = match (at * 3 + pattern) % 11 == 0 {
                true => String::new(),
                false => format!(" ;expires={}", time(at)),
            };
            if cuts && at % 8 == 0 {
                // The NS of the cut always has a time, so its glue never leaves alone. The glue
                // goes at the time of the cut, a day before it, or later.
                let expires = format!(" ;expires={}", time(at));
                let glue = match (at / 8) % 3 {
                    0 => expires.clone(),
                    1 => format!(" ;expires={}", time(at + 1)),
                    _ => format!(" ;expires={}", time(at + 2)),
                };
                return format!(
                    "cut{at} NS ns.cut{at}{expires}\nns.cut{at} A 10.200.{}.{}{glue}\n",
                    at / 256 % 256,
                    at % 256
                );
            }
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
            if off && at % 4 == 1 {
                return format!(";off gen{owner} {data}{expires}\n");
            }
            let refreshed = match aged && at % 3 == 0 {
                true => format!(" ;refreshed={}", mark_time(at + 5, pattern)),
                false => String::new(),
            };
            format!("gen{owner} {data}{refreshed}{expires}\n")
        })
        .collect()
}

fn read(text: &str, keyed: bool) -> Option<Zone> {
    let id = ZoneId::new("fuzzed").ok()?;
    let apex = Name::from_text("home.arpa")?;
    Zone::read_files(id, apex, &Files::one(text).with_record_expiry(keyed)).ok()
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

/// The identities of a change, in its order: the removed, the added and the removed while off.
fn identities(change: &Change) -> Vec<Identity> {
    change
        .removed
        .iter()
        .chain(&change.added)
        .chain(&change.off_removed)
        .map(identity)
        .collect()
}

/// What a sweep removes past the SOA, served or off, by key, sorted.
fn removed_keys(sweep: &ExpirySweep) -> Vec<Key> {
    let change = match &sweep.outcome {
        SweepOutcome::Nothing => return Vec::new(),
        SweepOutcome::Removes { change, .. } | SweepOutcome::Refused { change, .. } => change,
    };
    let mut all: Vec<Key> = change
        .removed
        .iter()
        .chain(&change.off_removed)
        .filter(|record| record.record_type() != RecordType::SOA)
        .map(key)
        .collect();
    all.sort();
    all
}

/// The notes and the time of aging of each record of `zone`, served or off, by its identity.
fn metadata(zone: &Zone) -> Vec<(Identity, Option<Notes>, Option<Refreshed>)> {
    let mut all: Vec<_> = zone
        .holds()
        .chain(zone.turned_off())
        .filter(|record| record.record_type() != RecordType::SOA)
        .map(|record| {
            (
                identity(record),
                zone.notes_of(record).cloned(),
                zone.time_of(record),
            )
        })
        .collect();
    all.sort_by(|one, other| one.0.cmp(&other.0));
    all
}

/// Hold the sweep of `zone` at `limit` to the model, and go one sweep deeper after a removal
/// where `deeper` says so.
/// The prefix lengths from `from` to `to` that the target replays: each of them where they are
/// at most [`EVERY_PREFIX`], and else the 16 longest, the shortest and every 64th, since each
/// replay rebuilds the zone.
fn prefixes(from: usize, to: usize) -> Vec<usize> {
    if to < from {
        return Vec::new();
    }
    if to - from < EVERY_PREFIX {
        return (from..=to).collect();
    }
    let mut chosen: Vec<usize> = (to.saturating_sub(15).max(from)..=to)
        .chain((from..=to).step_by(64))
        .collect();
    chosen.sort_unstable();
    chosen.dedup();
    chosen
}

/// Hold the sweep of `zone` at `limit` to the model, and go one sweep deeper after a removal
/// where `deeper` says so. Whether the sweeps after it may run: not after a large refusal whose
/// bound left groups, which scans up to 999 prefixes.
fn check(
    zone: &Zone,
    limit: Expiry,
    scheme: SerialScheme,
    serial_now: SystemTime,
    deeper: bool,
) -> bool {
    let sweep = |zone: &Zone, limit: Expiry| -> ExpirySweep {
        zone.remove_expired(limit, scheme, serial_now)
            .expect("a zone of the operator with the key, on, not stopped and not frozen")
    };
    let swept = sweep(zone, limit);
    assert_eq!(swept.bound, 0, "no group of an input passes the format");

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
    let expected = model(zone, limit.get(), &soa, &after_soa);
    let replay = |count: usize| {
        let change = expected.change(count, &soa, &after_soa);
        zone.replay(&frame(&change, (serial, next)).0)
    };
    let mut unshrunk = true;
    match &swept.outcome {
        SweepOutcome::Nothing => {
            assert_eq!(expected.taken, 0, "the model takes nothing");
            assert_eq!(swept.left, 0, "nothing taken, nothing left");
        }
        SweepOutcome::Refused { error, change } => {
            let whole = expected.change(expected.taken, &soa, &after_soa);
            assert!(expected.taken > 0, "a refusal takes something");
            assert_eq!(
                identities(change),
                identities(&whole),
                "the change of a refusal"
            );
            assert!(
                change.times().is_empty() && change.notes().is_empty(),
                "a refusal sets no time and no note"
            );
            assert_eq!(swept.left, expected.left, "the records left of a refusal");
            let (written, bytes) = frame(change, (serial, next));
            assert_eq!(
                bytes.len(),
                expected.octets(expected.taken),
                "the octets of a refusal"
            );
            // The returned change itself breaks that rule (review ZE-002).
            let Err(ReplayError::Broken { error: broken, .. }) = zone.replay(&written) else {
                panic!("the change of a refusal replays");
            };
            assert_eq!(error, &broken, "the error of a refusal");
            // Where the bound left groups, the scan of decision 507 found no prefix: every shorter
            // prefix breaks a rule too (reviews ZE-A-004 and ZE-F-001).
            if expected.left > 0 {
                for count in prefixes(1, expected.taken - 1) {
                    assert!(
                        replay(count).is_err(),
                        "a refusal where {count} groups pass"
                    );
                }
            }
            // Such a sweep costs up to 999 rebuilds, so a large one runs once.
            if expected.left > 0 && expected.taken > EVERY_PREFIX {
                return false;
            }
            assert_eq!(sweep(zone, limit), swept, "a refusal again");
        }
        SweepOutcome::Removes {
            change,
            zone: after,
        } => {
            // The number of groups taken, by the records that the change removes.
            let removed = change.removed.len() - 1 + change.off_removed.len();
            let mut count = 0;
            let mut sum = 0;
            while sum < removed && count < expected.taken {
                sum += expected.groups[count].count();
                count += 1;
            }
            assert_eq!(sum, removed, "a sweep takes whole groups");
            assert!(count > 0, "a sweep that removes takes a group");
            let want = expected.change(count, &soa, &after_soa);
            assert_eq!(
                identities(change),
                identities(&want),
                "the change of a sweep"
            );
            if count < expected.taken {
                // A shrink: the bound left groups, and each longer prefix, the whole one included,
                // breaks a rule, so the sweep took the longest prefix that passes (decision 507).
                unshrunk = false;
                assert!(expected.left > 0, "a shrink where every group fits");
                for longer in prefixes(count + 1, expected.taken) {
                    assert!(
                        replay(longer).is_err(),
                        "a shrink past {longer} groups that pass"
                    );
                }
            }
            assert_eq!(
                swept.left,
                expected.left + expected.given_back(count),
                "the records left"
            );
            let replayed = replay(count).expect("the change of a sweep replays");
            assert!(
                change.times().is_empty() && change.notes().is_empty(),
                "a sweep sets no time and no note"
            );
            let (_, bytes) = frame(change, (serial, next));
            assert_eq!(
                bytes.len(),
                expected.octets(count),
                "the octets of the frame"
            );
            assert_eq!(&replayed, &**after, "the replay of the frame");
            assert_eq!(after.soa().serial, next, "the serial after");
            assert_eq!(
                after.soa_comment(),
                zone.soa_comment(),
                "the comment of the SOA"
            );
            assert_eq!(
                change.text_bound_after(zone, zone.text_bound()),
                Some(after.text_bound()),
                "the bound of the text after"
            );
            // The records that went have no notes and no time, and the others keep theirs, judged
            // apart from the replay (review ZE-P-003).
            let (served, off) = expected.records(count);
            for record in served.iter().chain(&off) {
                assert!(
                    after.notes_of(record).is_none(),
                    "the notes of a record that went"
                );
                assert!(
                    after.expiry_of(record).is_none(),
                    "the expiry of a record that went"
                );
                assert!(
                    after.time_of(record).is_none(),
                    "the time of a record that went"
                );
            }
            let gone: Vec<Identity> = served.iter().chain(&off).map(identity).collect();
            let kept: Vec<_> = metadata(zone)
                .into_iter()
                .filter(|(record, _, _)| !gone.contains(record))
                .collect();
            assert_eq!(metadata(after), kept, "the notes and times after");
            if swept.left == 0 {
                assert_eq!(
                    sweep(after, limit).outcome,
                    SweepOutcome::Nothing,
                    "a second sweep"
                );
            }
            if deeper {
                check(after, limit, scheme, serial_now, false);
            }
        }
    }

    // A sweep at an earlier limit removes a part of what this one removes, where this one took
    // its whole prefix: a shrink can take less than an earlier limit takes.
    if unshrunk && let Some(earlier) = Expiry::new(limit.get().saturating_sub(5 * 86_400)) {
        let part = removed_keys(&sweep(zone, earlier));
        let whole = removed_keys(&swept);
        assert!(
            part.iter()
                .all(|record| whole.binary_search(record).is_ok()),
            "a sweep at an earlier limit"
        );
    }
    true
}

fuzz_target!(|data: &[u8]| {
    let Some((head, text)) = data.split_first_chunk::<12>() else {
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
    let chosen = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    let limit = if chosen & 1 == 1 {
        AUTUMN + u64::from(chosen >> 1) % (400 * 86_400)
    } else {
        1 + u64::from(chosen) * 59_000 % Expiry::MAX
    };
    let Some(limit) = Expiry::new(limit) else {
        return;
    };
    let serial_now = SystemTime::UNIX_EPOCH
        + Duration::from_secs(u64::from(u32::from_be_bytes([
            head[5], head[6], head[7], head[8],
        ])));
    let lines = generated(usize::from(head[9]) * 8, head[10]);
    let keyed = head[11] & 1 == 0;
    let whole = format!("{text}\n{}", lines.concat());
    let Some(zone) = read(&whole, keyed) else {
        return;
    };
    if !keyed {
        assert_eq!(
            zone.remove_expired(limit, scheme, serial_now),
            Err(NotSwept::ExpiryOff),
            "a zone without the key"
        );
        return;
    }
    if !check(&zone, limit, scheme, serial_now, true) {
        return;
    }
    let twice = read(&whole, true).expect("one text reads twice");
    assert_eq!(
        twice.remove_expired(limit, scheme, serial_now),
        zone.remove_expired(limit, scheme, serial_now),
        "two zones of one text"
    );
});
