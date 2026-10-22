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
//!   it serves (ADR-156).
//! - Where both refuse, it is the same error, at the same transaction.
//! - Where the replay one by one refuses a zone that breaks a rule and the fold gives a zone, the
//!   fold built that zone with every rule of a zone. That is the one difference of the fold: a
//!   journal that breaks a rule and mends it later (`05-dynamic-updates.md`). So the break is not
//!   the last transaction, and the fold of the run up to the break gives the same refusal: a fold
//!   that skips the broken transaction, or the rules at the head, fails here.
//! - Nothing else: the fold never gives a zone where the replay one by one refuses for another
//!   reason, and never refuses where it gives one.

#![no_main]

use libfuzzer_sys::fuzz_target;

use dns_proto::Name;
use zone::journal::{Header, JournalId, read};
use zone::{ReplayError, Zone, ZoneId};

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
    let fold = zone.replay_all(&transactions);
    let each = transactions
        .iter()
        .try_fold(zone.clone(), |zone, transaction| zone.replay(transaction));
    match (&fold, &each) {
        (Ok(fold), Ok(each)) => {
            assert_eq!(fold, each, "the fold gave another zone");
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
