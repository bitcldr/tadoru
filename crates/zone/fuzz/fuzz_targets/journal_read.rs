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
//!   sequence. A sealed frame follows its base, so its damage is in the fields.
//!
//! The seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::num::NonZeroU64;
use zone::ZoneId;

use dns_proto::{Class, Name, RData, Record, Ttl};
use zone::journal::{
    Added, Addition, Damage, End, Freezing, Header, HeaderError, JournalId, Kind, OrderError,
    Reading, Removal, Removed, Transaction, read, state,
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
        signed[range].iter().fold(0u64, |number, octet| number << 8 | u64::from(*octet))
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
    let said = state(read).map(|freezing| match freezing {
        Freezing::Thawed => None,
        Freezing::Frozen {
            sequence,
            serial,
            since,
        } => Some((sequence, serial, since)),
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

fuzz_target!(|data: &[u8]| {
    let Some((mode, rest)) = data.split_first() else {
        return;
    };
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
