//! Fuzz the fold of a journal against the replay one by one: a zone file and the transactions of a
//! journal in, and the same zone or the same error out of both, and never a panic.
//!
//! A start, a generation, a checkpoint and a cut replay the journal of a zone with
//! `Zone::replay_all`, and the journal is a file on the disk that a checksum guards and nothing
//! authenticates. So the fold must hold to `Zone::replay`, one transaction at a time, on any
//! journal that reads.
//!
//! The input is the text of `records.zone` up to the first NUL byte, then the transactions. Each
//! is two bytes of length and then the fields of one frame of the journal, as `Transaction::write`
//! writes them between the length and the checksum. The target sets the sequence of each to one
//! past the one before, seals the frame with its length check and its checksum, and reads the
//! whole run with the reader of the journal. So the fuzzer spends its time on the records of a
//! transaction rather than on the checksums. The seeds come from
//! `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.
//!
//! What this target holds `Zone::replay_all` to, against the replay one by one:
//!
//! - Where both give a zone, it is the same zone, and each time of it is the time of a record that
//!   it serves (ADR-156). Each frame of the run carries the bound of the text: the bound before it
//!   with what leaves and what joins, and the mark of each timed record, is the bound after it
//!   (ADR-094). The target reads the change of a frame in its order, by the identity of each
//!   record, as the replay does: a turn on and a removal of a line turned off take the line that
//!   the zone holds, and an add of a record held off changes nothing.
//! - Where both refuse, it is the same error, at the same transaction.
//! - Where the replay one by one refuses a zone that breaks a rule and the fold gives a zone, the
//!   fold built that zone with every rule of a zone. That is the one difference of the fold: a
//!   journal that breaks a rule and mends it later (`05-dynamic-updates.md`). So the break is not
//!   the last transaction, and the fold of the run up to the break gives the same refusal: a fold
//!   that skips the broken transaction, or the rules at the head, fails here.
//! - Nothing else: the fold never gives a zone where the replay one by one refuses for another
//!   reason, and never refuses where it gives one.
//! - At each frame that the replay one by one applies, what the frame does to the times of the
//!   records is the diff of the zones before and after it (ADR-307, `record_times.rs`).

#![no_main]

use libfuzzer_sys::fuzz_target;

use std::collections::HashMap;

use dns_proto::{Name, Record};
use zone::journal::{Addition, Header, JournalId, Removal, Transaction, read};
use zone::{Change, Refreshed, ReplayError, Times, Zone, ZoneId};

/// The octets of the checksum of a frame.
const CHECKSUM: usize = 32;

/// The journal of `bodies`, each sealed as a frame after a header of base 0, with the sequence of
/// each set to one past the one before.
fn journal(bodies: &[&[u8]]) -> Vec<u8> {
    let header = Header {
        zone: ZoneId::new("fuzz").expect("an id this target writes"),
        id: JournalId::new([1; 16]),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut bytes = Vec::new();
    header.write(&mut bytes);
    for (at, body) in bodies.iter().enumerate() {
        let mut body = body.to_vec();
        if let Some(sequence) = body.get_mut(1..9) {
            let number = u64::try_from(at + 1).unwrap_or(u64::MAX);
            sequence.copy_from_slice(&number.to_be_bytes());
        }
        let length = u32::try_from(body.len() + CHECKSUM).unwrap_or(u32::MAX);
        let start = bytes.len();
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&blake3::hash(&length.to_be_bytes()).as_bytes()[..4]);
        bytes.extend_from_slice(&body);
        let checksum = *blake3::hash(&bytes[start..]).as_bytes();
        bytes.extend_from_slice(&checksum);
    }
    bytes
}

/// The bodies of the input after the text: two bytes of length, then that many octets, to the end.
fn bodies(mut rest: &[u8]) -> Vec<&[u8]> {
    let mut found = Vec::new();
    while let [high, low, after @ ..] = rest {
        let length = usize::from(u16::from_be_bytes([*high, *low])).min(after.len());
        let (body, next) = after.split_at(length);
        found.push(body);
        rest = next;
    }
    found
}

/// The identity of a record, as the replay keys it: its owner in any case, its type and its data
/// in the canonical form of RFC 4034 section 6.2, whatever its lifetime.
fn key_of(record: &Record<'_>) -> (String, u16, Vec<u8>) {
    let mut data = Vec::new();
    if record.rdata.write_canonical(&mut data).is_err() {
        data.clear();
        record.rdata.write(&mut data);
    }
    (
        record.name.to_string().to_ascii_lowercase(),
        record.record_type().value(),
        data,
    )
}

/// The change that `transaction` makes of `zone`, as the replay reads the frame: the inverse of
/// `Transaction::change`, in the order of the frame. The keys turned off start from the lines of
/// the zone, lose each line that the frame deletes while off or turns on, and gain each record
/// that it turns off or adds off, by identity. A removal of a line turned off and a turn on name
/// the line as the zone holds it, which can differ in its lifetime or its case. An add of a record
/// whose key is off at that point changes nothing in the replay, so it leaves the change alone,
/// and the rest of the frame still counts. `None` where the frame names a line that the zone does
/// not hold off, or gives one record two times.
fn change_of(zone: &Zone, transaction: &Transaction) -> Option<Change> {
    let mut off: HashMap<(String, u16, Vec<u8>), Record<'static>> = zone
        .turned_off()
        .iter()
        .map(|line| (key_of(line), line.clone()))
        .collect();
    let mut change = Change::default();
    let mut times = Vec::new();
    for removed in &transaction.removed {
        match removed.how {
            Removal::Deleted => change.removed.push(removed.record.clone()),
            Removal::TurnedOff => {
                change.removed.push(removed.record.clone());
                change.off_added.push(removed.record.clone());
                off.insert(key_of(&removed.record), removed.record.clone());
            }
            Removal::DeletedWhileOff => {
                let line = off.remove(&key_of(&removed.record))?;
                change.off_removed.push(line);
            }
        }
    }
    for added in &transaction.added {
        let key = key_of(&added.record);
        match added.how {
            // An add of a record that is off changes nothing, and the replay goes on.
            Addition::New if off.contains_key(&key) => {}
            Addition::New => {
                change.added.push(added.record.clone());
                if let Some(time) = added.refreshed.and_then(|time| Refreshed::new(time.get())) {
                    times.push((added.record.clone(), time));
                }
            }
            Addition::TurnedOn => {
                let line = off.remove(&key)?;
                change.off_removed.push(line);
                change.added.push(added.record.clone());
            }
            Addition::AddedOff => {
                change.off_added.push(added.record.clone());
                off.insert(key, added.record.clone());
            }
        }
    }
    // A frame that gives one record two times has no change that writes it.
    change.with_times(Times::new(times).ok()?).ok()
}

/// Each frame of a run that replays carries the bound of the text: the bound before it, less what
/// leaves and plus what joins, with the mark of each timed record, is the bound of the zone after
/// it (ADR-094, ADR-156 point 5). A frame of times alone moves the bound by its marks alone.
fn bounds_carry(zone: &Zone, transactions: &[Transaction]) {
    let mut at = zone.clone();
    for transaction in transactions {
        let Ok(after) = at.replay(transaction) else {
            return;
        };
        if let Some(change) = change_of(&at, transaction) {
            assert_eq!(
                change.text_bound_after(&at, at.text_bound()),
                Some(after.text_bound()),
                "the frame at {} carries another bound of the text",
                transaction.sequence
            );
        }
        at = after;
    }
}

/// At each frame of a run that replays, the rows that it gives the times of the records are the
/// diff of the zones on both sides of it (ADR-307).
fn times_follow(zone: &Zone, transactions: &[Transaction]) {
    let mut at = zone.clone();
    for transaction in transactions {
        let Ok(after) = at.replay(transaction) else {
            return;
        };
        // The replay takes a change and a freeze alone, and each has rows of its own.
        let change = at
            .record_times_change(&after, transaction)
            .expect("a frame that replays has the rows of its change");
        assert_eq!(
            change,
            at.record_times_difference(&after),
            "the frame at {} changes other times than the diff",
            transaction.sequence
        );
        at = after;
    }
}

fuzz_target!(|input: &[u8]| {
    let end = input
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(input.len());
    let (text, rest) = input.split_at(end);
    let Ok(text) = core::str::from_utf8(text) else {
        return;
    };
    let id = ZoneId::new("fuzz").expect("an id this target writes");
    let apex = Name::from_text("home.arpa").expect("an apex this target writes");
    let Ok(zone) = Zone::read(id, apex, text) else {
        return;
    };
    let bodies = bodies(rest.get(1..).unwrap_or_default());
    let Ok(reading) = read(&journal(&bodies)) else {
        return;
    };
    let transactions: Vec<_> = reading
        .transactions
        .into_iter()
        .map(|(transaction, _)| transaction)
        .collect();
    times_follow(&zone, &transactions);
    let fold = zone.replay_all(&transactions);
    let each = transactions
        .iter()
        .try_fold(zone.clone(), |zone, transaction| zone.replay(transaction));
    match (&fold, &each) {
        (Ok(fold), Ok(each)) => {
            assert_eq!(fold, each, "the fold gave another zone");
            bounds_carry(&zone, &transactions);
            // Every time of the zone is the time of a record that it serves (ADR-156).
            assert!(
                fold.times_are_held(),
                "a time of a record that the zone lacks"
            );
        }
        (Err(fold), Err(each)) => assert_eq!(fold, each, "the fold gave another error"),
        (Ok(_), Err(ReplayError::Broken { sequence, .. })) => {
            let at = transactions
                .iter()
                .position(|transaction| transaction.sequence == *sequence)
                .expect("the broken transaction is in the run");
            assert!(
                at + 1 < transactions.len(),
                "the break is the last transaction"
            );
            assert_eq!(
                zone.replay_all(&transactions[..=at]),
                each,
                "the run up to the break folds"
            );
        }
        _ => panic!("the fold gave {fold:?}, and the replay one by one {each:?}"),
    }
});
