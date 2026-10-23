//! Fuzz the reader of the journal of a zone: any bytes in, a reading or a refusal out, and never a
//! panic (`docs/09-authoritative-zones/05-dynamic-updates.md`).
//!
//! A journal is a file on a disk that can tear an append or flip a bit, and the start reads it
//! before it serves. So the reader holds the rule of `dns-proto` for bytes off a socket: no input
//! takes the server down.
//!
//! The first octet chooses how the rest is read, by its remainder of four. Zero, the rest is the
//! journal as it is. One, the target writes a valid header and seals the rest as the fields of one
//! frame, with its length, the check of the length and the checksum, and a base one below the
//! sequence the fields hold. Two, the target builds up to four valid transactions from the rest
//! and writes them, and the reading must give them back whole. Three, the first 122 octets of the
//! rest, padded with zeros, go behind the magic and get a checksum, so the fields of a header are read
//! behind a checksum that holds. Random octets almost never pass a `blake3` checksum, so without
//! the last three the readers of the fields would see the seeds alone.
//!
//! What this target holds the reader to:
//!
//! - It answers, with a header or the reason it has none, and that reason is the one a second
//!   reading of the layout gives: another magic, a file shorter than a header, or damage. A header
//!   that the second reading finds valid reads.
//! - What it read writes back to the same octets: the header, and each whole transaction, with the
//!   checksum that the reading gave.
//! - Each sequence number is one more than the one before, from the base of the header.
//! - A freeze, a thaw and a base that read hold no record, and a freeze that reads records one
//!   serial: the writer refuses any other, so the reader reads it as damage of its fields.
//! - The order of the marks reads as `state` says, and as a second reading of the marks gives,
//!   the kind and the fields of a refusal included: a freeze stands until the thaw that follows it
//!   at once from its serial, and a thaw that is the first transaction is in order only past a
//!   header base of 0, where a prune dropped its freeze.
//! - The reading stops where it says, and for the reason a second reading of the frame gives:
//!   `Whole` reads every octet. A frame shorter than its length and its check, or whose length
//!   passes its check, says a size a transaction has, and asks for more octets than the file
//!   holds, is `Short`. A length that fails its check, a size no transaction has, and a checksum
//!   that fails are damage of those kinds, and the rest of the damage is in the fields or the
//!   sequence. A sealed frame follows its base, so its damage is in the fields. A length past the
//!   largest frame of the writer (ADR-168) is no damage: the reader takes any length.
//! - `Frames`, the reader of one frame at a time, reads what the reading read, over a source of
//!   reads of any size, with interrupted reads, from any whole frame, with a ceiling or a failure
//!   of its source at any offset (`check_frames`). The other bits of the first octet and the last
//!   four octets of the input choose them, so an input keeps its meaning as a journal. The frames
//!   are the ones that end at or before the ceiling, each with its octets, and the stop is the
//!   one that a second reading of the layout gives. No octet past the ceiling is read. A source
//!   that fails stops the reading with its error, after the frames that end before the failure.
//!
//! The seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::{self, Read};
use std::num::NonZeroU64;
use zone::ZoneId;

use dns_proto::{Class, Name, RData, Record, Ttl};
use zone::journal::{
    Added, Addition, Damage, End, Frames, Header, HeaderError, JournalId, Kind, OrderError,
    Reading, Removal, Removed, Stop, Transaction, read, state,
};

/// The magic of the format, written here a second time.
const MAGIC: &[u8; 8] = b"TADORUJ1";
/// The octets of a header: the magic, the zone id with its length padded to 40, the journal id,
/// the base and its checksum, the flag with its point and the journal replaced, and the checksum.
const HEADER: usize = 8 + 1 + 40 + 16 + 8 + 32 + 1 + 8 + 16 + 32;
/// The smallest transaction after its length and its check.
const SMALLEST: usize = 1 + 8 + 4 + 4 + 8 + 16 + 4 + 4 + 32;

/// A valid header with `base`, then the fields `body` sealed as one frame.
fn sealed(body: &[u8]) -> Vec<u8> {
    let sequence = body.get(1..9).map_or(1, |octets| {
        u64::from_be_bytes(octets.try_into().unwrap_or([0; 8]))
    });
    let header = Header {
        zone: ZoneId::new("fuzz").expect("an id this target writes"),
        id: JournalId::new([1; 16]),
        base: sequence.wrapping_sub(1),
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut bytes = Vec::new();
    header.write(&mut bytes);
    let length = u32::try_from(body.len() + 32).unwrap_or(u32::MAX);
    let start = bytes.len();
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(&blake3::hash(&length.to_be_bytes()).as_bytes()[..4]);
    bytes.extend_from_slice(body);
    let checksum = *blake3::hash(&bytes[start..]).as_bytes();
    bytes.extend_from_slice(&checksum);
    bytes
}

/// Whether the 162 octets of a header are one this format writes, read without `zone`: the
/// magic, the checksum, a zone id of 1 to 40 octets of lower case letters, digits and hyphens with
/// zeros after it, a journal id that is not the id of zeros, and a flag. A flag of zero has zeros
/// after it. A flag of one, a cut, names a journal that is neither the id of zeros nor the journal
/// itself. A flag of two, a remake, has a point of zero and does not name the journal itself. No
/// rule of the base, which the prune moves.
fn valid_header(header: &[u8]) -> bool {
    let (signed, checksum) = header.split_at(HEADER - 32);
    let length = usize::from(signed[8]);
    let (zone, padding) = signed[9..49].split_at(length.min(40));
    // The magic and the length (9), the zone id (40), the journal id (16), the base (8) and its
    // checksum (32) come before the flag, the point (8) and the journal replaced (16).
    let number = |range: core::ops::Range<usize>| {
        signed[range]
            .iter()
            .fold(0u64, |number, octet| number << 8 | u64::from(*octet))
    };
    let zeros = |range: core::ops::Range<usize>| signed[range].iter().all(|octet| *octet == 0);
    let point = number(106..114);
    let itself = signed[114..130] == signed[49..65] && !zeros(114..130);
    let replacement = match signed[105] {
        0 => zeros(106..130),
        1 => !zeros(114..130) && !itself,
        2 => point == 0 && !itself,
        _ => false,
    };
    &signed[..8] == MAGIC
        && checksum == blake3::hash(signed).as_bytes()
        && (1..=40).contains(&length)
        && padding.iter().all(|octet| *octet == 0)
        && !zeros(49..65)
        && zone
            .iter()
            .all(|octet| octet.is_ascii_lowercase() || octet.is_ascii_digit() || *octet == b'-')
        && replacement
}

/// Up to four valid transactions built from `rest`, after a base the first octets choose.
fn built(rest: &[u8]) -> (Header, Vec<Transaction>) {
    let mut octets = rest.iter().copied().chain(core::iter::repeat(0));
    let mut next = || octets.next().unwrap_or(0);
    let base = u64::from(next()) << 8 | u64::from(next());
    let header = Header {
        zone: ZoneId::new("fuzz").expect("an id this target writes"),
        // The id of zeros names no journal, so the reader refuses it as an own id.
        id: JournalId::new([next().max(1); 16]),
        base,
        base_checksum: [next(); 32],
        replacement: None,
    };
    let record = |owner: u8, last: u8| {
        let name = Name::from_text(&format!("r{owner}.Home.arpa")).expect("a name");
        Record::new(
            name,
            Class::IN,
            Ttl::new(300).expect("a ttl"),
            RData::A([192, 0, 2, last].into()),
        )
    };
    let mut transactions = Vec::new();
    for sequence in base + 1..=base + u64::from(next() % 4) + 1 {
        let kind = [Kind::Change, Kind::Freeze, Kind::Thaw, Kind::Base][usize::from(next() % 4)];
        let removed: Vec<Removed> = (0..next() % 3)
            .map(|_| Removed {
                record: record(next(), next()),
                how: [
                    Removal::Deleted,
                    Removal::TurnedOff,
                    Removal::DeletedWhileOff,
                ][usize::from(next() % 3)],
            })
            .collect();
        let added: Vec<Added> = (0..next() % 3)
            .map(|_| Added {
                record: record(next(), next()),
                refreshed: NonZeroU64::new(u64::from(next()) * 1000),
                how: [Addition::New, Addition::TurnedOn, Addition::AddedOff]
                    [usize::from(next() % 3)],
            })
            .collect();
        // A mark holds no record, and a freeze records one serial.
        let (removed, added) = if kind.is_mark() {
            (Vec::new(), Vec::new())
        } else {
            (removed, added)
        };
        let serial_before = u32::from(next());
        let serial_after = u32::from(next());
        transactions.push(Transaction {
            kind,
            sequence,
            serial_before,
            serial_after: if kind == Kind::Freeze {
                serial_before
            } else {
                serial_after
            },
            time: u64::from(next()) << 24,
            command: [next(); 16],
            removed,
            added,
        });
    }
    (header, transactions)
}

/// What the order of the marks of `transactions` after the header base `base` says, read a second
/// time: the freeze that stands, as its sequence, serial and time, or the order that no writer makes,
/// with its fields. A first thaw is in order only past a base of 0, where a prune dropped its freeze.
fn order(transactions: &[Transaction], base: u64) -> Result<Option<(u64, u32, u64)>, OrderError> {
    let mut frozen: Option<&Transaction> = None;
    for (at, transaction) in transactions.iter().enumerate() {
        let sequence = transaction.sequence;
        match (transaction.kind, frozen) {
            (Kind::Freeze, None) => frozen = Some(transaction),
            (Kind::Freeze, Some(freeze)) => {
                return Err(OrderError::FrozenTwice {
                    sequence,
                    freeze: freeze.sequence,
                });
            }
            (Kind::Thaw, Some(freeze)) if freeze.serial_before == transaction.serial_before => {
                frozen = None;
            }
            (Kind::Thaw, Some(freeze)) => {
                return Err(OrderError::ThawSerial {
                    sequence,
                    thaw: transaction.serial_before,
                    freeze: freeze.serial_before,
                });
            }
            (Kind::Thaw, None) if at == 0 && base > 0 => {}
            (Kind::Thaw, None) => return Err(OrderError::ThawWithoutFreeze { sequence }),
            (kind, Some(freeze)) => {
                return Err(OrderError::WhileFrozen {
                    sequence,
                    kind,
                    freeze: freeze.sequence,
                });
            }
            (_, None) => {}
        }
    }
    Ok(frozen.map(|freeze| (freeze.sequence, freeze.serial_before, freeze.time)))
}

/// `state` of `read`, held to [`order`] and to the rule of the marks.
fn check_marks(read: &Reading) {
    let transactions: Vec<Transaction> = read
        .transactions
        .iter()
        .map(|(transaction, _)| transaction.clone())
        .collect();
    for transaction in &transactions {
        if transaction.kind.is_mark() {
            assert!(
                transaction.removed.is_empty() && transaction.added.is_empty(),
                "a mark that reads holds no record"
            );
        }
        if transaction.kind == Kind::Freeze {
            assert_eq!(transaction.serial_before, transaction.serial_after);
        }
    }
    let said = state(read).map(|freezing| {
        freezing
            .frozen()
            .map(|frozen| (frozen.sequence, frozen.serial, frozen.since))
    });
    assert_eq!(
        said,
        order(&transactions, read.header.base),
        "the order of the marks"
    );
}

/// Why the frame at `rest` stops a reading, by the layout alone: `None` for short, the damage of
/// the length, the size or the checksum, or `Some(None)` where the fields or the sequence decide.
fn stop(rest: &[u8]) -> Option<Option<Damage>> {
    let (length, check) = (rest.get(..4)?, rest.get(4..8)?);
    if check != &blake3::hash(length).as_bytes()[..4] {
        return Some(Some(Damage::Length));
    }
    let Some(total) = usize::try_from(u32::from_be_bytes(length.try_into().ok()?))
        .ok()
        .filter(|length| *length >= SMALLEST)
        .and_then(|length| length.checked_add(8))
    else {
        return Some(Some(Damage::Size));
    };
    let frame = rest.get(..total)?;
    let (signed, checksum) = frame.split_at(frame.len() - 32);
    if checksum != blake3::hash(signed).as_bytes() {
        return Some(Some(Damage::Checksum));
    }
    Some(None)
}

/// A source of `bytes` from `at` that gives reads of the two sizes of `sizes` in turn, an
/// interrupted read for every third call where `interrupt`, and an error for each call at or past
/// `fail`. It notes the furthest offset where a read was asked, once one was.
struct Chunks<'a> {
    bytes: &'a [u8],
    at: usize,
    sizes: [usize; 2],
    calls: usize,
    interrupt: bool,
    fail: Option<usize>,
    asked: Option<usize>,
}

impl Read for Chunks<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.interrupt && self.calls % 3 == 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.asked = Some(self.asked.map_or(self.at, |asked| asked.max(self.at)));
        if self.fail.is_some_and(|fail| self.at >= fail) {
            return Err(io::Error::other("injected"));
        }
        let end = self.fail.unwrap_or(usize::MAX).min(self.bytes.len());
        let length = buffer
            .len()
            .min(self.sizes[self.calls % 2])
            .min(end - self.at);
        buffer[..length].copy_from_slice(&self.bytes[self.at..self.at + length]);
        self.at += length;
        Ok(length)
    }
}

/// What a reading of frames from `start` of `data` must give, with `frames` the whole frames
/// after it that `reading` read, each its offset, its end and its sequence, and with a ceiling:
/// the frames that end at or before it, and the reason and the offset of the stop. Read from the
/// layout a second time, but for the kind of damage of a whole frame, which the reading gives.
fn frames_expected(
    data: &[u8],
    start: usize,
    frames: &[(usize, usize, u64)],
    end: &End,
    ceiling: Option<usize>,
) -> (Vec<(usize, u64)>, Stop, usize) {
    let taken = frames
        .iter()
        .take_while(|(_, end, _)| ceiling.is_none_or(|ceiling| *end <= ceiling))
        .count();
    let at = taken.checked_sub(1).map_or(start, |last| frames[last].1);
    let read = frames[..taken]
        .iter()
        .map(|(offset, _, sequence)| (*offset, *sequence))
        .collect();
    let room = ceiling.map_or(usize::MAX, |ceiling| ceiling.saturating_sub(at));
    let head = data.get(at..at + 8);
    let stop = match head {
        _ if room == 0 => Stop::Whole,
        _ if room < 8 => Stop::Ceiling,
        // A whole frame that passes the ceiling.
        _ if taken < frames.len() => Stop::Ceiling,
        _ if at == data.len() => Stop::Whole,
        None => Stop::Short,
        Some(head) => {
            let length = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
            let total = usize::try_from(length)
                .unwrap_or(usize::MAX)
                .saturating_add(8);
            match end {
                _ if head[4..] != blake3::hash(&head[..4]).as_bytes()[..4] => {
                    Stop::Damaged(Damage::Length)
                }
                _ if total < SMALLEST + 8 => Stop::Damaged(Damage::Size),
                _ if room < total => Stop::Ceiling,
                _ if data.len() - at < total => Stop::Short,
                End::Damaged { why, .. } => Stop::Damaged(*why),
                end => panic!("a whole frame at {at}, and the reading ended as {end:?}"),
            }
        }
    };
    (read, stop, at)
}

/// Read the journal `data` with [`Frames`] from the frame that `choice` picks, over a source of
/// reads of the sizes it picks, and hold it to [`frames_expected`]: the same frames, each with its
/// octets as `data` holds them, and the same stop. With a ceiling, no octet past it is read. A
/// source that fails gives the reading without the failure where that reading asked for no octet
/// at or past it, and otherwise the frames that end before it, then its error, then nothing.
fn check_frames(data: &[u8], reading: &Reading, choice: &[u8]) {
    let mut frames = Vec::new();
    let mut offset = HEADER;
    for (transaction, _) in &reading.transactions {
        let mut written = Vec::new();
        let _ = transaction.write(&mut written);
        frames.push((offset, offset + written.len(), transaction.sequence));
        offset += written.len();
    }
    let octet = |at: usize| usize::from(choice.get(at).copied().unwrap_or(0));
    let mode = octet(0);
    let first = (mode >> 2) % (frames.len() + 1);
    let (start, sequence) = match first.checked_sub(1).map(|before| frames[before]) {
        Some((_, end, sequence)) => (end, sequence),
        None => (HEADER, reading.header.base),
    };
    let position = |high: usize, low: usize| (octet(high) << 8 | octet(low)) % (data.len() + 9);
    let ceiling = (mode & 0x40 != 0).then(|| position(1, 2).max(start));
    let fail = (mode & 0x80 != 0).then(|| position(3, 4));
    let source = |fail: Option<usize>| Chunks {
        bytes: data,
        at: start,
        sizes: [((mode >> 2) & 7) + 1, (mode >> 5) * 97 + 1],
        calls: 0,
        interrupt: mode & 0x20 != 0,
        fail,
        asked: None,
    };
    let run = |chunks: &mut Chunks<'_>| {
        let mut reader = Frames::new(chunks, start as u64, sequence);
        if let Some(ceiling) = ceiling {
            reader = reader.with_ceiling(ceiling as u64);
        }
        let mut read = Vec::new();
        let failed = loop {
            match reader.next_frame() {
                Ok(Some(frame)) => {
                    let at = usize::try_from(frame.offset).unwrap_or(usize::MAX);
                    assert_eq!(Some(frame.octets), data.get(at..at + frame.octets.len()));
                    read.push((at, frame.transaction.sequence));
                }
                Ok(None) => break false,
                Err(_) => break true,
            }
        };
        if failed {
            assert!(matches!(reader.next_frame(), Ok(None)), "a spent reading");
        }
        (read, reader.stopped(), reader.offset() as usize, failed)
    };
    let (read, stop, at) = frames_expected(data, start, &frames[first..], &reading.end, ceiling);
    let mut whole = source(None);
    let ran = run(&mut whole);
    assert_eq!(ran, (read.clone(), Some(stop), at, false), "{ceiling:?}");
    if let Some(ceiling) = ceiling {
        assert!(whole.at <= ceiling, "an octet past the ceiling");
    }
    let Some(fail) = fail else { return };
    let ran = run(&mut source(Some(fail)));
    // The reading without the failure asked for a read at or past it, or was given an octet there.
    let reached = whole.asked.is_some_and(|asked| asked >= fail) || whole.at > fail.max(start);
    if !reached {
        assert_eq!(
            ran,
            (read, Some(stop), at, false),
            "a failure never reached"
        );
        return;
    }
    let before: Vec<(usize, u64)> = frames[first..]
        .iter()
        .filter(|(_, end, _)| *end <= fail)
        .map(|(offset, _, sequence)| (*offset, *sequence))
        .take(read.len())
        .collect();
    assert_eq!(
        (ran.0, ran.1, ran.3),
        (before, None, true),
        "a source that fails at {fail}"
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((mode, rest)) = data.split_first() else {
        return;
    };
    // The mode and the last four octets of the input choose how the frame reader reads, past the
    // meaning that they have as octets of the journal.
    let choice: Vec<u8> = core::iter::once(*mode)
        .chain(rest.iter().rev().take(4).copied())
        .collect();
    let owned;
    let data = match mode % 4 {
        0 => rest,
        1 => {
            owned = sealed(rest);
            &owned[..]
        }
        3 => {
            let mut header = MAGIC.to_vec();
            header.extend(rest.iter().take(HEADER - 32 - 8));
            header.resize(HEADER - 32, 0);
            let checksum = *blake3::hash(&header).as_bytes();
            header.extend_from_slice(&checksum);
            header.extend(rest.iter().skip(HEADER - 32 - 8));
            owned = header;
            &owned[..]
        }
        _ => {
            let (header, transactions) = built(rest);
            let mut bytes = Vec::new();
            header.write(&mut bytes);
            let mut sums = Vec::new();
            for transaction in &transactions {
                sums.push(
                    transaction
                        .write(&mut bytes)
                        .expect("a transaction this target builds"),
                );
            }
            let read = read(&bytes).expect("a header this target writes");
            assert_eq!(read.end, End::Whole, "valid transactions read whole");
            assert_eq!(read.header, header);
            check_marks(&read);
            check_frames(&bytes, &read, &choice);
            let mut again = Vec::new();
            read.header.write(&mut again);
            assert_eq!(
                read.transactions.len(),
                sums.len(),
                "as many transactions as written"
            );
            let mut back = Vec::new();
            for ((transaction, checksum), sum) in read.transactions.into_iter().zip(&sums) {
                assert_eq!(&checksum, sum, "the checksum that the writer gave");
                transaction
                    .write(&mut again)
                    .expect("a transaction that read writes");
                back.push(transaction);
            }
            assert_eq!(back, transactions, "valid transactions read back as built");
            assert_eq!(
                again, bytes,
                "and to the same octets, each name in its case"
            );
            return;
        }
    };
    let valid = data.get(..HEADER).is_some_and(valid_header);
    let read = match read(data) {
        Ok(read) => read,
        Err(error) => {
            assert!(!valid, "a valid header was refused: {error:?}");
            let expected = match data.get(..8) {
                Some(magic) if magic != MAGIC => HeaderError::Magic,
                _ if data.len() < HEADER => HeaderError::Short,
                _ => HeaderError::Damaged,
            };
            assert_eq!(error, expected, "the reason a header does not read");
            return;
        }
    };
    assert!(valid, "a header that is not valid was read");
    check_marks(&read);
    let mut again = Vec::new();
    read.header.write(&mut again);
    assert_eq!(again.len(), HEADER);
    let mut sequence = read.header.base;
    for (transaction, checksum) in &read.transactions {
        assert_eq!(Some(transaction.sequence), sequence.checked_add(1));
        sequence = transaction.sequence;
        let written = transaction
            .write(&mut again)
            .expect("a transaction that read writes");
        assert_eq!(&written, checksum, "the checksum of the reading");
    }
    assert_eq!(
        &data[..again.len()],
        &again[..],
        "the reading writes back to the same octets"
    );
    check_frames(data, &read, &choice);
    let offset = again.len();
    match (read.end, stop(&data[offset..])) {
        (End::Whole, _) => assert_eq!(offset, data.len(), "a whole journal ends at its last frame"),
        (End::Short { offset: at }, None) => {
            assert_eq!(at, offset);
            assert!(offset < data.len(), "a short reading where the file ends");
        }
        (End::Damaged { offset: at, why }, Some(Some(expected))) => {
            assert_eq!((at, why), (offset, expected));
        }
        (End::Damaged { offset: at, why }, Some(None)) => {
            assert_eq!(at, offset);
            match mode % 4 {
                // A sequence of zero has no base below it, so the base wraps to the largest.
                1 if data.get(HEADER + 9..HEADER + 17) == Some(&[0; 8]) => {
                    assert!(matches!(why, Damage::Fields | Damage::Sequence), "{why:?}");
                }
                1 => assert_eq!(why, Damage::Fields, "a sealed frame follows its base"),
                _ => assert!(matches!(why, Damage::Fields | Damage::Sequence), "{why:?}"),
            }
        }
        (end, expected) => {
            panic!("the reading stopped as {end:?}, and the layout says {expected:?}")
        }
    }
});
