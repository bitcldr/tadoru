#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use dns_proto::{Class, Name, RData, Ttl};

fn header(cut: bool) -> Header {
    Header {
        zone: ZoneId::new("home-arpa").unwrap(),
        id: JournalId::new([7; 16]),
        base: 41,
        base_checksum: [9; 32],
        replacement: cut.then_some(Replacement::Cut {
            at: 43,
            from: JournalId::new([3; 16]),
        }),
    }
}

fn record(owner: &str, last: u8) -> Record<'static> {
    let name = Name::from_text(owner).unwrap();
    let ttl = Ttl::new(300).unwrap();
    Record::new(name, Class::IN, ttl, RData::A([192, 0, 2, last].into()))
}

fn transaction(sequence: u64) -> Transaction {
    Transaction {
        kind: Kind::Change,
        sequence,
        serial_before: Serial::new(7),
        serial_after: Serial::new(8),
        time: 1_791_374_400,
        command: [5; 16],
        removed: vec![Removed {
            record: record("old.home.arpa", 1),
            how: Removal::DeletedWhileOff,
        }],
        added: vec![
            Added {
                record: record("laptop.home.arpa", 5),
                refreshed: NonZeroU64::new(1_791_374_400),
                how: Addition::New,
            },
            Added {
                record: record("printer.home.arpa", 6),
                refreshed: None,
                how: Addition::AddedOff,
            },
        ],
        noted: Vec::new(),
    }
}

/// A header and two transactions, as bytes, with the offset where each frame starts and the
/// offset of the end.
fn journal() -> (Vec<u8>, Vec<usize>) {
    let mut bytes = Vec::new();
    header(true).write(&mut bytes);
    let mut starts = vec![bytes.len()];
    transaction(42).write(&mut bytes).unwrap();
    starts.push(bytes.len());
    transaction(43).write(&mut bytes).unwrap();
    starts.push(bytes.len());
    (bytes, starts)
}

/// `bytes` with the checksum of the frame at `start` made right again, and its length and
/// check where `length` is one, so a test can damage a field behind a checksum that holds.
fn seal(bytes: &mut [u8], start: usize, length: Option<u32>) {
    if let Some(length) = length {
        bytes[start..start + 4].copy_from_slice(&length.to_be_bytes());
        bytes[start + 4..start + 8].copy_from_slice(&length_check(length));
    }
    let length = u32::from_be_bytes(bytes[start..start + 4].try_into().unwrap());
    let end = start + layout::LENGTH + usize::try_from(length).unwrap();
    let checksum = *blake3::hash(&bytes[start..end - layout::CHECKSUM]).as_bytes();
    bytes[end - layout::CHECKSUM..end].copy_from_slice(&checksum);
}

/// A record with no wire form is named by its owner and its type. An owner with an address that
/// writes and a record of another type that does not names the second one, so the caller
/// reports the record that failed.
#[test]
fn a_record_that_does_not_write_is_named_by_its_type() {
    let data = vec![7u8; 70_000];
    let rtype = RecordType::new(65_280);
    let rdata = dns_proto::UnknownRdata::new(rtype, &data)
        .unwrap()
        .into_owned();
    let owner = Name::from_text("laptop.home.arpa").unwrap();
    let big = Record::new(
        owner.clone(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Unknown(rdata),
    );
    let mut written = transaction(42);
    written.added.push(Added {
        record: big,
        refreshed: None,
        how: Addition::New,
    });
    assert_eq!(written.added[0].record.name, owner, "an address first");
    match written.write(&mut Vec::new()) {
        Err(JournalError::Record {
            name,
            rtype: failed,
            ..
        }) => assert_eq!((name, failed), (owner, rtype)),
        other => panic!("{other:?}"),
    }
}

/// What is written reads back the same, every kind, flag and refresh time with it, and the
/// checksum that `write` returned is the one that `read` gives.
#[test]
fn a_journal_reads_back_as_written() {
    let mut bytes = Vec::new();
    header(false).write(&mut bytes);
    assert_eq!(bytes.len(), layout::HEADER);
    let mut sums = Vec::new();
    let freeze = Transaction::freeze(43, Serial::new(7), 1_791_374_400, [6; 16]);
    let thaw = Transaction::thaw(44, Serial::new(7), Serial::new(9), 1_791_374_500, [7; 16]);
    for written in [transaction(42), freeze.clone(), thaw.clone()] {
        sums.push(written.write(&mut bytes).unwrap());
    }
    let mut turned = transaction(45);
    turned.removed[0].how = Removal::TurnedOff;
    turned.added[0].how = Addition::TurnedOn;
    turned.removed.push(Removed {
        record: record("gone.home.arpa", 2),
        how: Removal::Deleted,
    });
    sums.push(turned.write(&mut bytes).unwrap());
    let mut base = transaction(46);
    (base.kind, base.removed, base.added) = (Kind::Base, Vec::new(), Vec::new());
    sums.push(base.write(&mut bytes).unwrap());
    let mut empty = transaction(47);
    (empty.removed, empty.added) = (Vec::new(), Vec::new());
    sums.push(empty.write(&mut bytes).unwrap());

    let read = read(&bytes).unwrap();
    assert_eq!(read.header, header(false));
    assert_eq!(read.end, End::Whole);
    assert_eq!(read.transactions[1].0, freeze);
    assert_eq!(read.transactions[2].0, thaw);
    assert_eq!(read.transactions[3].0, turned);
    assert_eq!(read.transactions[4].0, base);
    assert_eq!(read.transactions[5].0, empty);
    let read_sums: Vec<_> = read.transactions.iter().map(|(_, sum)| *sum).collect();
    assert_eq!(read_sums, sums);
    assert_eq!(read.transactions[0].0.added[1].refreshed, None);
}

/// The outline gives each field of each frame as it was written, the checksum that the writer
/// gave, the length of the frame and how many records carry each flag. The extent gives the
/// last sequence, and the decoded reading gives the outline and the records. A frame of no
/// record takes 89 octets: the length and its check, the smallest transaction and its checksum.
#[test]
fn an_outline_gives_each_field_of_each_frame() {
    let mut turned = transaction(43);
    turned.removed = vec![
        Removed {
            record: record("a.home.arpa", 1),
            how: Removal::TurnedOff,
        },
        Removed {
            record: record("b.home.arpa", 2),
            how: Removal::Deleted,
        },
    ];
    turned.added = vec![Added {
        record: record("c.home.arpa", 3),
        refreshed: None,
        how: Addition::TurnedOn,
    }];
    let mut base = transaction(46);
    (base.kind, base.removed, base.added) = (Kind::Base, Vec::new(), Vec::new());
    let mut empty = transaction(47);
    (empty.removed, empty.added) = (Vec::new(), Vec::new());
    let written = vec![
        transaction(42),
        turned,
        Transaction::freeze(44, Serial::new(8), 1_791_374_500, [6; 16]),
        Transaction::thaw(45, Serial::new(8), Serial::new(9), 1_791_374_600, [7; 16]),
        base,
        empty,
    ];
    let mut bytes = Vec::new();
    header(true).write(&mut bytes);
    let (mut starts, mut sums) = (vec![bytes.len()], Vec::new());
    for transaction in &written {
        sums.push(transaction.write(&mut bytes).unwrap());
        starts.push(bytes.len());
    }
    let lengths: Vec<u64> = starts
        .windows(2)
        .map(|pair| u64::try_from(pair[1] - pair[0]).unwrap())
        .collect();
    assert_eq!(lengths[2..], [89; 4], "frames of no record");
    // Deleted, turned off, deleted while off; new, turned on, added off.
    let counts = |flags: [u32; 6]| Counts {
        deleted: flags[0],
        turned_off: flags[1],
        deleted_while_off: flags[2],
        new: flags[3],
        turned_on: flags[4],
        added_off: flags[5],
    };
    let summary = |at: usize, kind, (serial_before, serial_after), time, command, flags| Summary {
        kind,
        sequence: 42 + u64::try_from(at).unwrap(),
        serial_before,
        serial_after,
        time,
        command,
        checksum: sums[at],
        length: lengths[at],
        counts: counts(flags),
    };
    let (at, none) = (1_791_374_400, [0; 6]);
    let expected = Outline {
        header: header(true),
        frames: vec![
            summary(
                0,
                Kind::Change,
                (Serial::new(7), Serial::new(8)),
                at,
                [5; 16],
                [0, 0, 1, 1, 0, 1],
            ),
            summary(
                1,
                Kind::Change,
                (Serial::new(7), Serial::new(8)),
                at,
                [5; 16],
                [1, 1, 0, 0, 1, 0],
            ),
            summary(
                2,
                Kind::Freeze,
                (Serial::new(8), Serial::new(8)),
                1_791_374_500,
                [6; 16],
                none,
            ),
            summary(
                3,
                Kind::Thaw,
                (Serial::new(8), Serial::new(9)),
                1_791_374_600,
                [7; 16],
                none,
            ),
            summary(
                4,
                Kind::Base,
                (Serial::new(7), Serial::new(8)),
                at,
                [5; 16],
                none,
            ),
            summary(
                5,
                Kind::Change,
                (Serial::new(7), Serial::new(8)),
                at,
                [5; 16],
                none,
            ),
        ],
        end: End::Whole,
    };
    let outlined = outline(&bytes).unwrap();
    assert_eq!(outlined, expected);
    assert_eq!(outlined.sequence(), 47);
    assert_eq!(
        extent(&bytes).unwrap(),
        Extent {
            header: header(true),
            sequence: 47,
            end: End::Whole
        }
    );
    let decoded = decode(&bytes).unwrap();
    assert_eq!(decoded.outline(), &expected);
    assert!(decoded.frames().map(|(_, t)| t).eq(&written), "the records");
    assert!(
        decoded
            .frames()
            .all(|(summary, t)| summary.sequence == t.sequence)
    );
    assert_eq!(Counts::of(&written[0]), counts([0, 0, 1, 1, 0, 1]));
    assert_eq!(Counts::of(&written[1]), counts([1, 1, 0, 0, 1, 0]));

    // The header alone: no frame, and the last sequence is the base.
    let alone = outline(&bytes[..layout::HEADER]).unwrap();
    assert_eq!(
        (alone.frames.len(), alone.sequence(), alone.end),
        (0, 41, End::Whole)
    );
    assert_eq!(extent(&bytes[..layout::HEADER]).unwrap().sequence, 41);
}

/// A header that does not read is refused by each reader as by `read`: cut short, another
/// magic, or a field that fails its checksum.
#[test]
fn a_header_that_does_not_read_is_refused_by_each_reader() {
    let (bytes, _) = journal();
    let mut magic = bytes.clone();
    magic[0] = b'X';
    let mut damaged = bytes.clone();
    damaged[20] ^= 1;
    for (broken, why) in [
        (&bytes[..layout::HEADER - 1], HeaderError::Short),
        (&magic[..], HeaderError::Magic),
        (&damaged[..], HeaderError::Damaged),
    ] {
        assert_eq!(read(broken).err(), Some(why));
        assert_eq!(outline(broken).err(), Some(why));
        assert_eq!(extent(broken).err(), Some(why));
        assert_eq!(decode(broken).err(), Some(why));
    }
}

/// A freeze, a thaw and a base hold no record, and a freeze records one serial. The writer
/// refuses each one that does not, and the reader reads such a frame as damage of its fields,
/// because it does not write again.
#[test]
fn a_mark_holds_no_record_and_a_freeze_one_serial() {
    for kind in [Kind::Freeze, Kind::Thaw, Kind::Base] {
        let mut marked = transaction(42);
        marked.serial_after = marked.serial_before;
        marked.kind = kind;
        assert_eq!(
            marked.write(&mut Vec::new()),
            Err(JournalError::MarkHoldsRecords { kind })
        );
    }
    let mut moved = Transaction::freeze(42, Serial::new(7), 1, [5; 16]);
    moved.serial_after = Serial::new(8);
    assert_eq!(
        moved.write(&mut Vec::new()),
        Err(JournalError::FreezeMovesSerial {
            before: Serial::new(7),
            after: Serial::new(8)
        })
    );
    assert!(
        Transaction::thaw(42, Serial::new(7), Serial::new(8), 1, [5; 16])
            .write(&mut Vec::new())
            .is_ok()
    );

    // Behind a checksum that holds, the reader reads each such frame as damage of its fields:
    // a change with records made a freeze, a thaw or a base, and a change with none, from
    // serial 7 to 8, made a freeze.
    let damaged = |written: Transaction, kind: u8| {
        let mut bytes = Vec::new();
        header(false).write(&mut bytes);
        let start = bytes.len();
        written.write(&mut bytes).unwrap();
        bytes[start + layout::LENGTH] = kind;
        seal(&mut bytes, start, None);
        let reading = read(&bytes).unwrap();
        (reading.transactions.is_empty(), reading.end)
    };
    let mut empty = transaction(42);
    (empty.removed, empty.added) = (Vec::new(), Vec::new());
    let at = End::Damaged {
        offset: layout::HEADER,
        why: Damage::Fields,
    };
    for kind in [1, 2, 3] {
        assert_eq!(
            damaged(transaction(42), kind),
            (true, at.clone()),
            "kind {kind}"
        );
    }
    assert_eq!(damaged(empty, 1), (true, at), "a freeze from 7 to 8");
}

/// The outline of the journal of `header` and `transactions`, written out.
fn outline_of(header: &Header, transactions: &[Transaction]) -> Outline {
    let mut bytes = Vec::new();
    header.write(&mut bytes);
    for transaction in transactions {
        transaction.write(&mut bytes).unwrap();
    }
    let outlined = outline(&bytes).unwrap();
    assert_eq!(outlined.end, End::Whole);
    outlined
}

/// A freeze stands until the thaw that follows it at once, from its serial. A thaw that is the
/// first transaction of a journal whose base is past 0 follows a freeze that a prune dropped,
/// and a first thaw at base 0 has no freeze. Every other order is refused.
#[test]
fn the_marks_of_a_journal_hold_their_order() {
    let freeze =
        |sequence| Transaction::freeze(sequence, Serial::new(7), 1_000 + sequence, [6; 16]);
    let thaw =
        |sequence| Transaction::thaw(sequence, Serial::new(7), Serial::new(9), 2_000, [7; 16]);
    let mut base = Transaction::thaw(0, Serial::new(0), Serial::new(0), 0, [0; 16]);
    base.kind = Kind::Base;
    let based = |sequence| Transaction {
        sequence,
        ..base.clone()
    };
    // Each order as the outline of the journal, written out after a base of 41, says it.
    let state_of =
        |transactions: Vec<Transaction>| outline_of(&header(false), &transactions).state();
    assert_eq!(state_of(Vec::new()), Ok(Freezing::Thawed));
    assert_eq!(
        state_of(vec![transaction(42), freeze(43)]),
        Ok(Freezing::Frozen(Frozen {
            sequence: 43,
            serial: Serial::new(7),
            since: 1_043
        }))
    );
    assert_eq!(
        state_of(vec![freeze(42), thaw(43), transaction(44)]),
        Ok(Freezing::Thawed)
    );
    assert_eq!(
        state_of(vec![thaw(42), transaction(43)]),
        Ok(Freezing::Thawed),
        "a thaw at base 41, whose freeze a prune dropped"
    );
    let unpruned = Header {
        base: 0,
        ..header(false)
    };
    assert_eq!(
        outline_of(&unpruned, &[thaw(1)]).state(),
        Err(OrderError::ThawWithoutFreeze { sequence: 1 }),
        "a first thaw at base 0"
    );
    assert_eq!(
        state_of(vec![transaction(42), thaw(43)]),
        Err(OrderError::ThawWithoutFreeze { sequence: 43 })
    );
    assert_eq!(
        state_of(vec![freeze(42), transaction(43)]),
        Err(OrderError::WhileFrozen {
            sequence: 43,
            kind: Kind::Change,
            freeze: 42
        })
    );
    assert_eq!(
        state_of(vec![freeze(42), based(43)]),
        Err(OrderError::WhileFrozen {
            sequence: 43,
            kind: Kind::Base,
            freeze: 42
        })
    );
    assert_eq!(
        state_of(vec![freeze(42), freeze(43)]),
        Err(OrderError::FrozenTwice {
            sequence: 43,
            freeze: 42
        })
    );
    let mut late = thaw(43);
    late.serial_before = Serial::new(8);
    assert_eq!(
        state_of(vec![freeze(42), late]),
        Err(OrderError::ThawSerial {
            sequence: 43,
            thaw: Serial::new(8),
            freeze: Serial::new(7)
        })
    );
}

/// Names inside data, names in mixed case, a class other than IN and a type this build does
/// not know all read back octet for octet.
#[test]
fn every_record_reads_back_octet_for_octet() {
    let ttl = Ttl::new(60).unwrap();
    let owner = Name::from_text("MiXeD.Home.Arpa").unwrap();
    let mut unknown = Vec::new();
    owner.write(&mut unknown);
    unknown.extend_from_slice(&[0xff, 0x00, 0x00, 0x03, 0, 0, 0, 60, 0, 3, 1, 2, 3]);
    let unknown = Record::parse(&unknown, 0).unwrap().0.into_owned();
    let records = [
        Record::new(
            owner.clone(),
            Class::IN,
            ttl,
            RData::Cname(Name::from_text("NaS.home.arpa").unwrap()),
        ),
        Record::new(
            owner.clone(),
            Class::IN,
            ttl,
            RData::Mx {
                preference: 10,
                exchange: Name::from_text("Mail.home.arpa").unwrap(),
            },
        ),
        Record::new(owner, Class::CH, ttl, RData::A([10, 0, 0, 1].into())),
        unknown,
    ];
    let mut bytes = Vec::new();
    header(false).write(&mut bytes);
    let mut written = transaction(42);
    written.removed = Vec::new();
    written.added = records
        .iter()
        .map(|record| Added {
            record: record.clone(),
            refreshed: None,
            how: Addition::New,
        })
        .collect();
    written.write(&mut bytes).unwrap();
    let read = read(&bytes).unwrap();
    assert_eq!(read.end, End::Whole);
    let mut again = Vec::new();
    header(false).write(&mut again);
    read.transactions[0].0.write(&mut again).unwrap();
    assert_eq!(again, bytes, "the same octets, each name in its case");
    assert_eq!(
        read.transactions[0].0.added[0].record.name.to_string(),
        "MiXeD.Home.Arpa."
    );
}

/// The octets of a small journal, fixed here, so a change that moves the writer and the
/// reader the same way still fails. Made once by this writer.
#[test]
fn the_format_is_these_octets() {
    let mut bytes = Vec::new();
    header(false).write(&mut bytes);
    let mut small = transaction(42);
    small.removed = Vec::new();
    small.added.truncate(1);
    small.write(&mut bytes).unwrap();
    let hex: String = bytes.iter().map(|octet| format!("{octet:02x}")).collect();
    assert_eq!(hex, FIXTURE);
}

/// The header of `home-arpa` without a cut, then one change of sequence 42 that adds
/// `laptop.home.arpa A 192.0.2.5` with a refresh time: a frame of length 122.
const FIXTURE: &str = concat!(
    "5441444f52554a3109686f6d652d6172706100000000000000000000000000000000000000000000",
    "00000000000000000007070707070707070707070707070707000000000000002909090909090909",
    "09090909090909090909090909090909090909090909090909000000000000000000000000000000",
    "000000000000000000008fb5983fac564e08670a353650e77a93b8e225b6ddeefe27e7874db9d3af",
    "67660000007a30f24f2900000000000000002a0000000700000008000000006ac634400505050505",
    "05050505050505050505050000000000000001066c6170746f7004686f6d65046172706100000100",
    "010000012c0004c0000205000000006ac63440006cb32c842ac4a7ec35553b35a842d89dd2b59bfd",
    "31fbefe6e0b23eb09e35453e",
);

/// A transaction with no note writes no section of notes, so its frame is the frame of the
/// build before notes, octet for octet: a change with a record of each list, and a freeze,
/// against the octets that the writer of that build wrote for them.
#[test]
fn a_frame_with_no_note_is_the_frame_of_today() {
    let mut bytes = Vec::new();
    transaction(42).write(&mut bytes).unwrap();
    Transaction::freeze(43, Serial::new(8), 1_791_374_500, [6; 16])
        .write(&mut bytes)
        .unwrap();
    let hex: String = bytes.iter().map(|octet| format!("{octet:02x}")).collect();
    assert_eq!(hex, TODAY);
}

/// The frames of [`a_frame_with_no_note_is_the_frame_of_today`], as the writer before notes
/// wrote them: a change of length 194 and a freeze of length 81.
const TODAY: &str = concat!(
    "000000c2939e49b000000000000000002a0000000700000008000000006ac6344005050505050505",
    "05050505050505050500000001036f6c6404686f6d65046172706100000100010000012c0004c000",
    "02010200000002066c6170746f7004686f6d65046172706100000100010000012c0004c000020500",
    "0000006ac6344000077072696e74657204686f6d65046172706100000100010000012c0004c00002",
    "060000000000000000020197fb8397be355584ba9445e4f4fd0070d94ae2a10e34917e78fc8d8ac0",
    "5b510000005128f567e901000000000000002b0000000800000008000000006ac634a40606060606",
    "060606060606060606060600000000000000001d1b40a2238d9e86ea66ec1e0ce2986547f3a87a1b",
    "e1461fa58af504b6ff029e",
);

/// The note of `record` with the comment `comment` and the expiry time `expiry`, or one that
/// clears its notes where it has neither.
fn noted(record: Record<'static>, comment: Option<&str>, expiry: Option<u64>) -> Noted {
    let comment = comment.map(|text| RecordComment::new(text).unwrap());
    let expiry = expiry.map(|seconds| Expiry::new(seconds).unwrap());
    Noted {
        record,
        notes: Notes::new(comment, expiry),
    }
}

/// The fields of [`transaction`] at `sequence` as its frame holds them, before the section of
/// notes: the frame of today without its length, its check and its checksum.
fn fields_of_today(sequence: u64) -> Vec<u8> {
    let mut frame = Vec::new();
    transaction(sequence).write(&mut frame).unwrap();
    frame[layout::LENGTH..frame.len() - layout::CHECKSUM].to_vec()
}

/// The section of notes after the adds, written out by hand: the count, then each record, the
/// length of its comment in four octets and its octets, and its expiry time in eight. A note
/// with no comment says a length of 0, and one with no expiry time a time of 0.
#[test]
fn the_notes_are_these_octets() {
    let mut written = transaction(42);
    written.noted = vec![
        noted(
            record("laptop.home.arpa", 5),
            Some("the NAS"),
            Some(1_800_000_000),
        ),
        noted(record("printer.home.arpa", 6), Some("été"), None),
        noted(record("old.home.arpa", 1), None, None),
    ];
    let mut frame = Vec::new();
    written.write(&mut frame).unwrap();
    let mut body = fields_of_today(42);
    body.extend_from_slice(&[0, 0, 0, 3]);
    body.extend_from_slice(&wire(&record("laptop.home.arpa", 5)));
    body.extend_from_slice(&[0, 0, 0, 7]);
    body.extend_from_slice(b"the NAS");
    body.extend_from_slice(&[0, 0, 0, 0, 0x6b, 0x49, 0xd2, 0x00]);
    body.extend_from_slice(&wire(&record("printer.home.arpa", 6)));
    body.extend_from_slice(&[0, 0, 0, 5, 0xc3, 0xa9, b't', 0xc3, 0xa9]);
    body.extend_from_slice(&[0; 8]);
    body.extend_from_slice(&wire(&record("old.home.arpa", 1)));
    body.extend_from_slice(&[0; 12]);
    assert_eq!(frame, sealed_frame(&body));
    assert_eq!(verdict(&frame, 41).unwrap().0, written, "it reads back");
    assert_eq!(written_again(&frame, 41).unwrap().0, written);
}

/// A comment of 70,000 octets, past what two octets can say, writes its length in four and
/// reads back whole in each reader. So does an expiry time at the last moment of a mark.
#[test]
fn a_note_with_a_comment_of_70_000_octets_reads_back() {
    let text: String = (0..70_000)
        .map(|at| if at % 10 == 5 { ' ' } else { 'x' })
        .collect();
    let mut written = transaction(42);
    written.noted = vec![noted(
        record("laptop.home.arpa", 5),
        Some(&text),
        Some(Expiry::MAX),
    )];
    let mut bytes = Vec::new();
    header(false).write(&mut bytes);
    let start = bytes.len();
    written.write(&mut bytes).unwrap();
    // The fields of today, the count of the notes and the record of the note.
    let length = start + layout::LENGTH + fields_of_today(42).len() + 4 + 32;
    assert_eq!(bytes[length..length + 4], [0x00, 0x01, 0x11, 0x70]);
    let expiry = length + 4 + 70_000;
    assert_eq!(
        bytes[expiry..expiry + 8],
        [0, 0, 0, 0x3a, 0xff, 0xf4, 0x41, 0x7f]
    );
    let reading = read(&bytes).unwrap();
    assert_eq!(reading.end, End::Whole);
    assert_eq!(reading.transactions[0].0, written);
    assert!(held_to_reading(&bytes, "a long comment").is_some());
    // The readers that keep no record check the comment in place, and copy none of it. The
    // reading that keeps each record makes it once.
    crate::notes::COMMENTS_MADE.with(|made| made.set(0));
    outline(&bytes).unwrap();
    extent(&bytes).unwrap();
    let mut frames = Frames::new(&bytes[layout::HEADER..], layout::HEADER as u64, 41);
    while frames.next_frame().unwrap().is_some() {}
    assert_eq!(frames.stopped(), Some(Stop::Whole));
    assert_eq!(crate::notes::COMMENTS_MADE.with(std::cell::Cell::get), 0);
    read(&bytes).unwrap();
    assert_eq!(crate::notes::COMMENTS_MADE.with(std::cell::Cell::get), 1);
    let notes = reading.transactions[0].0.noted[0].notes.clone().unwrap();
    assert_eq!(notes.comment().map(RecordComment::len), Some(70_000));
}

/// Behind a checksum that holds, a section of notes that does not read is damage of its
/// fields: a count of 0, so a frame has one form, octets after the adds that hold no count,
/// a count past the notes there, a comment that is not text, that starts or ends with a blank
/// or holds a line feed, a comment past the frame, and an expiry time past the last that a mark
/// holds. The controls read: a comment with blanks inside, a time at the last moment, and a
/// note with neither, which clears the notes of its record.
#[test]
fn a_section_of_notes_that_does_not_read_is_damage() {
    let note = |comment: &[u8], expiry: u64| {
        let mut octets = wire(&record("laptop.home.arpa", 5));
        octets.extend_from_slice(&u32::try_from(comment.len()).unwrap().to_be_bytes());
        octets.extend_from_slice(comment);
        octets.extend_from_slice(&expiry.to_be_bytes());
        octets
    };
    let section = |count: u32, notes: &[Vec<u8>]| {
        let mut body = fields_of_today(42);
        body.extend_from_slice(&count.to_be_bytes());
        body.extend(notes.concat());
        body
    };
    let last = 253_402_300_799;
    // A length one past the octets after it, and the largest length.
    let past = |length: Option<u32>| {
        let mut body = section(1, &[note(b"the NAS", 0)]);
        let at = body.len() - 8 - 7 - 4;
        let rest = u32::try_from(body.len() - at - 4).unwrap();
        body[at..at + 4].copy_from_slice(&length.unwrap_or(rest + 1).to_be_bytes());
        body
    };
    let mut stray = fields_of_today(42);
    stray.push(0);
    let damaged = [
        ("a count of 0", section(0, &[])),
        ("an octet after the adds", stray),
        ("a count past the notes", section(2, &[note(b"x", 0)])),
        ("not text", section(1, &[note(&[0xff], 0)])),
        ("a blank first", section(1, &[note(b" x", 0)])),
        ("a tab last", section(1, &[note(b"x\t", 0)])),
        ("a CR last", section(1, &[note(b"x\r", 0)])),
        ("a line feed", section(1, &[note(b"x\ny", 0)])),
        ("blanks alone", section(1, &[note(b" ", 0)])),
        ("a comment one past the frame", past(None)),
        ("a comment of the largest length", past(Some(u32::MAX))),
        ("a time past the last", section(1, &[note(b"", last + 1)])),
    ];
    for (case, body) in damaged {
        let frame = sealed_frame(&body);
        assert_eq!(verdict(&frame, 41), Err(Damage::Fields), "{case}");
        assert_eq!(written_again(&frame, 41), Err(Damage::Fields), "{case}");
        // A field that does not read comes before a sequence that does not follow.
        assert_eq!(verdict(&frame, 50), Err(Damage::Fields), "{case}");
        // Each reader refuses it alike, those that keep no record included.
        let mut journal = Vec::new();
        header(false).write(&mut journal);
        journal.extend_from_slice(&frame);
        let outlined = held_to_reading(&journal, case).unwrap();
        let damaged = End::Damaged {
            offset: layout::HEADER,
            why: Damage::Fields,
        };
        assert_eq!(outlined.end, damaged, "{case}");
    }
    let readable = [
        ("blanks inside", section(1, &[note(b"a \t\r b", 1)])),
        ("the last time", section(1, &[note(b"", last)])),
        ("neither", section(1, &[note(b"", 0)])),
    ];
    for (case, body) in readable {
        let frame = sealed_frame(&body);
        let (read, _) = verdict(&frame, 41).unwrap();
        assert_eq!(read.noted.len(), 1, "{case}");
        assert_eq!(
            written_again(&frame, 41).map(|(t, _)| t),
            Ok(read),
            "{case}"
        );
        assert_eq!(verdict(&frame, 50), Err(Damage::Sequence), "{case}");
    }
    let (cleared, _) = verdict(&sealed_frame(&section(1, &[note(b"", 0)])), 41).unwrap();
    assert_eq!(cleared.noted[0].notes, None, "a note of neither clears");
}

/// Every comment holds the form that the reader of the journal takes, however it was made, so
/// the writer never writes a frame that each reader refuses. A text with a
/// line feed makes no comment, and each comment that the reader of a file keeps, blanks and
/// marks inside included, is taken again as it stands, written in a frame and read back.
#[test]
fn every_comment_writes_a_frame_that_reads() {
    for text in ["a\nb", "\n", "x\n", "\nx", " a \n b "] {
        assert_eq!(RecordComment::read(text), None, "{text:?}");
        assert_eq!(RecordComment::new(text), None, "{text:?}");
    }
    let texts = [
        " x ",
        "\t the NAS\r",
        "a \t\r b",
        "été ;refreshed=x ;expires=y",
        "\u{7f}",
    ];
    for text in texts {
        let comment = RecordComment::read(text).unwrap();
        assert_eq!(
            RecordComment::new(comment.as_str()).as_ref(),
            Some(&comment)
        );
        let mut written = transaction(42);
        written.noted = vec![Noted {
            record: record("laptop.home.arpa", 5),
            notes: Notes::new(Some(comment), None),
        }];
        let mut frame = Vec::new();
        written.write(&mut frame).unwrap();
        assert_eq!(verdict(&frame, 41).unwrap().0, written, "{text:?}");
    }
}

/// A second note of one record, by its owner in any case, its type and its canonical data,
/// reads, as two adds of one record read: the replay refuses it, where the frame holds every
/// record. Without it, the checks of the frame alone take the notes, and so
/// do they with none.
#[test]
fn a_second_note_of_one_record_reads_and_does_not_replay() {
    let mut twice = transaction(42);
    twice.noted = vec![
        noted(record("Laptop.home.arpa", 5), Some("one"), None),
        noted(record("printer.home.arpa", 6), None, Some(1_800_000_000)),
        noted(record("laptop.HOME.arpa", 5), None, None),
    ];
    let mut frame = Vec::new();
    twice.write(&mut frame).unwrap();
    assert_eq!(verdict(&frame, 41).unwrap().0, twice, "it reads");
    assert_eq!(
        crate::Zone::alone(&twice, Serial::new(7)),
        Err(crate::ReplayError::NotedTwice {
            sequence: 42,
            name: Name::from_text("laptop.HOME.arpa").unwrap(),
            rtype: RecordType::A,
        })
    );
    twice.noted.pop();
    assert_eq!(
        crate::Zone::alone(&twice, Serial::new(7)),
        Ok(true),
        "a frame with notes"
    );
    twice.noted.clear();
    assert_eq!(
        crate::Zone::alone(&twice, Serial::new(7)),
        Ok(true),
        "a frame of today"
    );
}

/// A mark holds no note: the writer refuses a freeze, a thaw or a base with one, and the
/// reader reads a frame of notes alone, sealed as a freeze, as damage of its fields. Written as
/// a change, the same frame reads.
#[test]
fn a_mark_holds_no_note() {
    let mut alone = transaction(42);
    (alone.serial_after, alone.removed, alone.added) = (Serial::new(7), Vec::new(), Vec::new());
    alone.noted = vec![noted(record("laptop.home.arpa", 5), Some("x"), None)];
    for kind in [Kind::Freeze, Kind::Thaw, Kind::Base] {
        let marked = Transaction {
            kind,
            ..alone.clone()
        };
        let mut out = vec![1];
        assert_eq!(
            marked.write(&mut out),
            Err(JournalError::MarkHoldsRecords { kind })
        );
        assert_eq!(out, [1]);
    }
    let mut frame = Vec::new();
    alone.write(&mut frame).unwrap();
    assert_eq!(verdict(&frame, 41).unwrap().0, alone);
    for kind in [1, 2, 3] {
        frame[layout::LENGTH] = kind;
        seal(&mut frame, 0, None);
        assert_eq!(verdict(&frame, 41), Err(Damage::Fields), "kind {kind}");
        assert_eq!(
            written_again(&frame, 41),
            Err(Damage::Fields),
            "kind {kind}"
        );
    }
}

/// The writer holds a note to its bound before it copies the comment: a note of a comment of
/// 1 MiB under a bound of 1,000 octets is refused with the length that it would have, and
/// leaves `out` as it was and no larger than the frame before the comment. The fields before the
/// notes take 49 octets, the count of the notes 4, the record 32, the length and the time 12,
/// and the checksum 32. A frame of exactly that length writes, and one octet less does not.
#[test]
fn the_writer_holds_a_note_to_its_bound_before_its_comment() {
    let comment = "x".repeat(1_048_576);
    let mut long = transaction(42);
    (long.removed, long.added) = (Vec::new(), Vec::new());
    long.noted = vec![noted(record("laptop.home.arpa", 5), Some(&comment), None)];
    let octets = 49 + 4 + 32 + 12 + 1_048_576 + 32;
    let mut out = vec![1];
    assert_eq!(
        long.write_within(&mut out, 1_000),
        Err(JournalError::TooLong { octets })
    );
    assert_eq!(out, [1]);
    assert!(out.capacity() < 1_000, "{}", out.capacity());
    let mut out = vec![1];
    assert_eq!(
        long.write_within(&mut out, layout::LENGTH + octets - 1),
        Err(JournalError::TooLong { octets })
    );
    long.write_within(&mut out, layout::LENGTH + octets)
        .unwrap();
    assert_eq!(out.len(), 1 + layout::LENGTH + octets);
}

/// Each octet of the fields of a frame with notes, flipped by either of two masks and sealed
/// again, reads as the check that wrote the whole frame again read it, after the right sequence
/// and after a wrong one, and each reader reads it alike. The notes hold a comment and an
/// expiry time, a comment of several octets for one letter with a word `;refreshed=`, an
/// expiry time alone, and neither.
#[test]
fn every_octet_of_a_frame_with_notes_flipped_reads_as_before() {
    let mut written = transaction(42);
    written.noted = vec![
        noted(
            record("a.home.arpa", 1),
            Some("the NAS"),
            Some(1_800_000_000),
        ),
        noted(record("b.home.arpa", 2), Some("é ;refreshed=x"), None),
        noted(record("c.home.arpa", 3), None, Some(Expiry::MAX)),
        noted(record("d.home.arpa", 4), None, None),
    ];
    let mut frame = Vec::new();
    written.write(&mut frame).unwrap();
    assert_eq!(verdict(&frame, 41).unwrap().0, written);
    let (mut whole, mut fields, mut sequence) = (0, 0, 0);
    for at in layout::LENGTH..frame.len() - layout::CHECKSUM {
        for mask in [0x01, 0xff] {
            let mut flipped = frame.clone();
            flipped[at] ^= mask;
            seal(&mut flipped, 0, None);
            for after in [41, 50] {
                let read = verdict(&flipped, after);
                assert_eq!(
                    read,
                    written_again(&flipped, after),
                    "{at} {mask:#x} {after}"
                );
                let mut journal = Vec::new();
                Header {
                    base: after,
                    ..header(false)
                }
                .write(&mut journal);
                journal.extend_from_slice(&flipped);
                held_to_reading(&journal, &format!("{at} {mask:#x} {after}"));
                match read {
                    Ok(_) => whole += 1,
                    Err(Damage::Fields) => fields += 1,
                    Err(Damage::Sequence) => sequence += 1,
                    Err(why) => panic!("{at}: {why:?} behind a checksum that holds"),
                }
            }
        }
    }
    assert!(
        whole > 0 && fields > 0 && sequence > 0,
        "{whole} {fields} {sequence}"
    );
}

/// A journal cut at any octet after its header reads the whole frames before the cut and
/// stops short, or whole where the cut falls between frames. A cut inside the header is a
/// short header. The outline, the extent and the decoded reading stop at the same place.
#[test]
fn a_cut_anywhere_is_short() {
    let (bytes, starts) = journal();
    for length in 0..bytes.len() {
        let cut = &bytes[..length];
        match read(cut) {
            Err(error) => {
                assert!(length < starts[0], "{length}");
                assert_eq!(error, HeaderError::Short, "{length}");
                assert_eq!(outline(cut).err(), Some(HeaderError::Short), "{length}");
                assert_eq!(extent(cut).err(), Some(HeaderError::Short), "{length}");
                assert_eq!(decode(cut).err(), Some(HeaderError::Short), "{length}");
            }
            Ok(read) => {
                let whole = starts.iter().filter(|start| **start <= length).count() - 1;
                assert_eq!(read.transactions.len(), whole, "{length}");
                let expected = match starts.contains(&length) {
                    true => End::Whole,
                    false => End::Short {
                        offset: starts[whole],
                    },
                };
                assert_eq!(read.end, expected, "{length}");
                let outlined = outline(cut).unwrap();
                assert_eq!(outlined.frames.len(), whole, "{length}");
                assert_eq!(outlined.end, expected, "{length}");
                let decoded = decode(cut).unwrap();
                assert_eq!(decoded.outline(), &outlined, "{length}");
                assert_eq!(decoded.frames().count(), whole, "{length}");
                let extended = extent(cut).unwrap();
                let last = 41 + u64::try_from(whole).unwrap();
                assert_eq!((extended.sequence, extended.end), (last, expected));
            }
        }
    }
}

/// Any bit flipped in a length or its check fails the check, and one in the fields fails the
/// checksum. Either stops the reading at that frame, with the frames before it read, and the
/// outline, the extent and the decoded reading stop there too.
#[test]
fn a_flipped_bit_is_damage() {
    let (bytes, starts) = journal();
    for at in starts[1]..starts[2] {
        for bit in 0..8 {
            let mut flipped = bytes.clone();
            flipped[at] ^= 1 << bit;
            let read = read(&flipped).unwrap();
            assert_eq!(read.transactions.len(), 1, "{at}");
            let why = match at - starts[1] < layout::LENGTH {
                true => Damage::Length,
                false => Damage::Checksum,
            };
            let expected = End::Damaged {
                offset: starts[1],
                why,
            };
            assert_eq!(read.end, expected, "{at} bit {bit}");
            let outlined = outline(&flipped).unwrap();
            assert_eq!(decode(&flipped).unwrap().outline(), &outlined);
            assert_eq!((outlined.frames.len(), outlined.end), (1, expected.clone()));
            let extended = extent(&flipped).unwrap();
            assert_eq!((extended.sequence, extended.end), (42, expected));
        }
    }
}

/// A length that passes its check and says a size no transaction has is damage, whether the
/// file holds that many octets or not. A length past the bound of the writer is no damage: the
/// frame of an older build reads as it did.
#[test]
fn an_impossible_size_is_damage() {
    let (bytes, starts) = journal();
    // 81 octets is the smallest transaction: the kind, the sequence, the two serials, the
    // time, the command, two counts of zero and the checksum. The largest length is a size
    // that a frame can have where an octet count holds it, which is every target of 64 bits.
    let largest = match usize::BITS >= 64 {
        true => None,
        false => Some(Damage::Size),
    };
    for (length, expected) in [
        (0, Some(Damage::Size)),
        (80, Some(Damage::Size)),
        (81, None),
        (536_870_904, None),
        (536_870_905, None),
        (u32::MAX, largest),
    ] {
        let mut sized = bytes[..starts[1]].to_vec();
        sized.extend_from_slice(&length.to_be_bytes());
        sized.extend_from_slice(&length_check(length));
        let expected = match expected {
            Some(why) => End::Damaged {
                offset: starts[1],
                why,
            },
            None => End::Short { offset: starts[1] },
        };
        assert_eq!(read(&sized).unwrap().end, expected, "{length}");
    }
    // A size no transaction has is damage where the file holds that many octets too.
    let mut held = bytes[..starts[1]].to_vec();
    held.extend_from_slice(&80u32.to_be_bytes());
    held.extend_from_slice(&length_check(80));
    held.extend_from_slice(&[0; 80]);
    let expected = End::Damaged {
        offset: starts[1],
        why: Damage::Size,
    };
    assert_eq!(read(&held).unwrap().end, expected);
}

/// Behind a checksum that holds, a field that does not read is damage: a kind, a flag, and a
/// count that the frame does not hold.
#[test]
fn a_broken_field_behind_a_good_checksum_is_damage() {
    let (bytes, starts) = journal();
    let start = starts[1];
    let kind = start + layout::LENGTH;
    let flag = starts[2] - layout::CHECKSUM - 1;
    let count = kind + 1 + 8 + 4 + 4 + 8 + 16;
    for (at, value) in [(kind, 4), (flag, 3), (count + 3, 9)] {
        let mut broken = bytes.clone();
        broken[at] = value;
        seal(&mut broken, start, None);
        let read = read(&broken).unwrap();
        let expected = End::Damaged {
            offset: start,
            why: Damage::Fields,
        };
        assert_eq!(read.end, expected, "{at}");
    }
}

/// A name compressed into a record reads, and writes again to other octets, so the frame is
/// damage: the journal keeps every name in full.
#[test]
fn a_compressed_name_is_damage() {
    let mut bytes = Vec::new();
    header(false).write(&mut bytes);
    let start = bytes.len();
    let owner = Name::from_text("www.home.arpa").unwrap();
    let ttl = Ttl::new(300).unwrap();
    let mut alias = transaction(42);
    alias.removed = Vec::new();
    alias.added = vec![Added {
        record: Record::new(owner.clone(), Class::IN, ttl, RData::Cname(owner)),
        refreshed: None,
        how: Addition::New,
    }];
    alias.write(&mut bytes).unwrap();
    // The target of the alias, written in full after the owner, becomes a pointer to the
    // owner at the start of the record.
    let record = start + layout::LENGTH + 1 + 8 + 4 + 4 + 8 + 16 + 4 + 4;
    let owner_length = 15;
    let target = record + owner_length + 10;
    let mut compressed = bytes[..target].to_vec();
    compressed[target - 2..target].copy_from_slice(&2u16.to_be_bytes());
    compressed.extend_from_slice(&[0xc0, 0x00]);
    compressed.extend_from_slice(&bytes[target + owner_length..]);
    let length = u32::try_from(compressed.len() - start - layout::LENGTH).unwrap();
    seal(&mut compressed, start, Some(length));
    let read = read(&compressed).unwrap();
    let expected = End::Damaged {
        offset: start,
        why: Damage::Fields,
    };
    assert_eq!(read.end, expected);
}

/// Behind a checksum that holds, a header whose fields are not ones this module writes is
/// damage: a zone id of no octets or of 41, octets after the zone id, an id that is no zone
/// id, a flag of three, a flag of zero with a point or a journal after it, and the flag of a
/// remake with a point.
#[test]
fn a_broken_header_behind_a_good_checksum_is_damage() {
    let mut bytes = Vec::new();
    header(false).write(&mut bytes);
    // The magic, then the length of the zone id, the id, and after the journal id, the base
    // and its checksum, the flag, the point and the journal replaced.
    let (length, zone, flag) = (8, 9, 9 + 40 + 16 + 8 + 32);
    let empty: Vec<(usize, u8)> = (0..40)
        .map(|at| (zone + at, 0))
        .chain([(length, 0)])
        .collect();
    let cases: [&[(usize, u8)]; 8] = [
        &empty,
        &[(length, 41)],
        &[(zone + 20, 1)],
        &[(zone, b'H')],
        &[(flag, 3)],
        &[(flag + 3, 1)],
        &[(flag + 9, 1)],
        &[(flag, 2), (flag + 8, 1)],
    ];
    for case in cases {
        let mut broken = bytes.clone();
        for (at, value) in case {
            broken[*at] = *value;
        }
        let end = layout::HEADER - layout::CHECKSUM;
        let checksum = *blake3::hash(&broken[..end]).as_bytes();
        broken[end..layout::HEADER].copy_from_slice(&checksum);
        assert_eq!(
            Header::read(&broken).unwrap_err(),
            HeaderError::Damaged,
            "{case:?}"
        );
    }
}

/// A remake reads back with the journal it replaces or with none, and so does one whose base
/// the prune moved. A cut reads back below its base too, which a prune past its point gives. A
/// cut of the id of zeros is damage, and so are a cut or a remake of the journal itself and a
/// journal whose own id is zeros.
#[test]
fn a_header_says_how_its_journal_replaces_another() {
    let remake = |from: Option<[u8; 16]>| Header {
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(Replacement::Remake {
            from: from.map(JournalId::new),
        }),
        ..header(false)
    };
    let pruned = Header {
        base: 9,
        base_checksum: [9; 32],
        ..remake(Some([3; 16]))
    };
    let below = Header {
        replacement: Some(Replacement::Cut {
            at: 40,
            from: JournalId::new([3; 16]),
        }),
        ..header(true)
    };
    // The id of zeros names no journal, so no journal has it as its own.
    let zeros = Header {
        id: JournalId::new([0; 16]),
        ..remake(None)
    };
    for good in [
        remake(None),
        remake(Some([3; 16])),
        pruned,
        below,
        header(true),
    ] {
        let mut bytes = Vec::new();
        good.write(&mut bytes);
        assert_eq!(Header::read(&bytes).unwrap().0, good);
    }

    let of_none = Header {
        replacement: Some(Replacement::Cut {
            at: 43,
            from: JournalId::new([0; 16]),
        }),
        ..header(true)
    };
    let cut_of_itself = Header {
        replacement: Some(Replacement::Cut {
            at: 43,
            from: JournalId::new([7; 16]),
        }),
        ..header(true)
    };
    for broken in [of_none, cut_of_itself, remake(Some([7; 16])), zeros] {
        let mut bytes = Vec::new();
        broken.write(&mut bytes);
        assert_eq!(
            Header::read(&bytes).unwrap_err(),
            HeaderError::Damaged,
            "{broken:?}"
        );
    }
}

/// A transaction whose sequence is not one more than the one before is damage, and so is the
/// first one where it does not follow the base.
#[test]
fn a_gap_in_the_sequence_is_damage() {
    let mut bytes = Vec::new();
    header(false).write(&mut bytes);
    let start = bytes.len();
    transaction(43).write(&mut bytes).unwrap();
    let read = read(&bytes).unwrap();
    assert!(read.transactions.is_empty());
    let expected = End::Damaged {
        offset: start,
        why: Damage::Sequence,
    };
    assert_eq!(read.end, expected);
    let outlined = outline(&bytes).unwrap();
    assert_eq!(decode(&bytes).unwrap().outline(), &outlined);
    assert_eq!((outlined.frames.len(), outlined.end), (0, expected.clone()));
    assert_eq!(extent(&bytes).unwrap().end, expected);
}

/// A frame past the bound of the writer reads in each reader alike, and the oracle takes its
/// length from the journal and not from the writer. Under a bound of 100 octets the writer
/// refuses both frames of the journal, which read whole.
#[test]
fn a_frame_past_the_bound_of_the_writer_reads_in_each_reader() {
    let (bytes, starts) = journal();
    let lengths = [starts[1] - starts[0], starts[2] - starts[1]];
    assert!(lengths.iter().all(|length| *length > 100), "{lengths:?}");
    with_writer_bound(100, || {
        let refused = transaction(42).write(&mut Vec::new());
        assert!(matches!(refused, Err(JournalError::TooLong { .. })));
        let outlined = held_to_reading(&bytes, "past the bound").unwrap();
        let read: Vec<u64> = outlined.frames.iter().map(|frame| frame.length).collect();
        assert_eq!(read, lengths.map(|length| u64::try_from(length).unwrap()));
        assert_eq!(outlined.end, End::Whole);
    });
}

/// No sequence follows the largest: behind a header base of `u64::MAX`, a frame of sequence 0
/// is damage, and not the frame after it.
#[test]
fn no_frame_follows_the_largest_base() {
    let mut bytes = Vec::new();
    Header {
        base: u64::MAX,
        ..header(false)
    }
    .write(&mut bytes);
    let start = bytes.len();
    transaction(0).write(&mut bytes).unwrap();
    let read = read(&bytes).unwrap();
    assert!(read.transactions.is_empty());
    let expected = End::Damaged {
        offset: start,
        why: Damage::Sequence,
    };
    assert_eq!(read.end, expected);
}

/// The check of form as the earlier reader had it, the oracle of the check record by record:
/// the fields read with each record owned, then the whole transaction written again and held to
/// the frame, octet for octet.
fn written_again(frame: &[u8], sequence: u64) -> Result<(Transaction, [u8; 32]), Damage> {
    let split = frame
        .len()
        .checked_sub(layout::CHECKSUM)
        .ok_or(Damage::Size)?;
    let (signed, checksum) = frame.split_at(split);
    let checksum: [u8; 32] = checksum.try_into().map_err(|_| Damage::Size)?;
    if checksum != *blake3::hash(signed).as_bytes() {
        return Err(Damage::Checksum);
    }
    let body = signed.get(layout::LENGTH..).ok_or(Damage::Size)?;
    let transaction = fields_owned(body).ok_or(Damage::Fields)?;
    if Some(transaction.sequence) != sequence.checked_add(1) {
        return Err(Damage::Sequence);
    }
    // The frame written again with no bound but the four octets of its length.
    let mut again = Vec::with_capacity(frame.len());
    let written = transaction.write_within(&mut again, usize::MAX);
    if written.ok() != Some(checksum) || again != frame {
        return Err(Damage::Fields);
    }
    Ok((transaction, checksum))
}

/// The fields of a transaction as the earlier reader read them, each record owned, with the
/// section of notes.
fn fields_owned(bytes: &[u8]) -> Option<Transaction> {
    let mut at = Cursor { bytes, pos: 0 };
    let owned = |at: &mut Cursor<'_>| {
        let rest = at.bytes.get(at.pos..)?;
        let (record, length) = Record::parse(rest, 0).ok()?;
        at.pos += length;
        Some(record.into_owned())
    };
    let kind = [Kind::Change, Kind::Freeze, Kind::Thaw, Kind::Base]
        .get(usize::from(at.u8()?))
        .copied()?;
    let (sequence, serial_before, serial_after) = (at.u64()?, at.u32()?, at.u32()?);
    let (time, command) = (at.u64()?, at.array()?);
    let mut removed = Vec::new();
    for _ in 0..at.u32()? {
        let record = owned(&mut at)?;
        let how = [
            Removal::Deleted,
            Removal::TurnedOff,
            Removal::DeletedWhileOff,
        ]
        .get(usize::from(at.u8()?))
        .copied()?;
        removed.push(Removed { record, how });
    }
    let mut added = Vec::new();
    for _ in 0..at.u32()? {
        let record = owned(&mut at)?;
        let refreshed = NonZeroU64::new(at.u64()?);
        let how = [Addition::New, Addition::TurnedOn, Addition::AddedOff]
            .get(usize::from(at.u8()?))
            .copied()?;
        added.push(Added {
            record,
            refreshed,
            how,
        });
    }
    // The section of notes, where octets are left: a count that is not 0, then each record,
    // its comment and its expiry time. A comment holds what the reader of a file would keep
    // of it, and no line feed, or it has no value to read as.
    let mut noted = Vec::new();
    let count = match at.pos < bytes.len() {
        true => at.u32().filter(|count| *count > 0)?,
        false => 0,
    };
    for _ in 0..count {
        let record = owned(&mut at)?;
        let length = usize::try_from(at.u32()?).unwrap();
        let comment = match length {
            0 => None,
            _ => {
                let text = core::str::from_utf8(at.take(length)?).ok()?;
                let kept = RecordComment::read(text)?;
                (kept.as_str() == text && !text.contains('\n')).then_some(())?;
                Some(kept)
            }
        };
        let expiry = match at.u64()? {
            0 => None,
            seconds => Some(Expiry::new(seconds)?),
        };
        noted.push(Noted {
            record,
            notes: Notes::new(comment, expiry),
        });
    }
    (at.pos == bytes.len()).then_some(Transaction {
        kind,
        sequence,
        serial_before: Serial::new(serial_before),
        serial_after: Serial::new(serial_after),
        time,
        command,
        removed,
        added,
        noted,
    })
}

/// The reading of `bytes` with the oracle in place of the check of form, as [`read`] reads.
fn read_written_again(bytes: &[u8]) -> Result<Reading, HeaderError> {
    let (header, mut offset) = Header::read(bytes)?;
    let (mut transactions, mut sequence) = (Vec::new(), header.base);
    let end = loop {
        let rest = &bytes[offset..];
        if rest.is_empty() {
            break End::Whole;
        }
        let total = match frame_octets(rest) {
            Ok(total) => total,
            Err(None) => break End::Short { offset },
            Err(Some(why)) => break End::Damaged { offset, why },
        };
        let Some(frame) = rest.get(..total) else {
            break End::Short { offset };
        };
        match written_again(frame, sequence) {
            Ok((transaction, checksum)) => {
                sequence = transaction.sequence;
                transactions.push((transaction, checksum));
                offset += total;
            }
            Err(why) => break End::Damaged { offset, why },
        }
    };
    Ok(Reading {
        header,
        transactions,
        end,
    })
}

/// The check of form of this build on one frame, with a buffer of its own.
fn verdict(frame: &[u8], sequence: u64) -> Result<(Transaction, [u8; 32]), Damage> {
    transaction_of(frame, sequence, &mut Vec::new())
}

/// The frame of `body`, the fields of a transaction: its length, the check of the length,
/// the fields and the checksum.
fn sealed_frame(body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len() + layout::CHECKSUM).unwrap();
    let mut frame = length.to_be_bytes().to_vec();
    frame.extend_from_slice(&length_check(length));
    frame.extend_from_slice(body);
    let checksum = *blake3::hash(&frame).as_bytes();
    frame.extend_from_slice(&checksum);
    frame
}

/// The fields before the records of a transaction of `kind` and `sequence`, from serial
/// `before` to `after`.
fn head_octets(kind: u8, sequence: u64, before: u32, after: u32) -> Vec<u8> {
    let mut head = vec![kind];
    head.extend_from_slice(&sequence.to_be_bytes());
    head.extend_from_slice(&before.to_be_bytes());
    head.extend_from_slice(&after.to_be_bytes());
    head.extend_from_slice(&1_791_374_400u64.to_be_bytes());
    head.extend_from_slice(&[5; 16]);
    head
}

/// One record in wire form.
fn wire(record: &Record<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    record.write(&mut out).unwrap();
    out
}

/// Every seed of the target `journal_read` that is a journal, as it is or sealed as one frame,
/// with its path.
fn seed_journals() -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/journal_read");
    let mut journals = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        let Some((mode, rest)) = bytes.split_first() else {
            continue;
        };
        let journal = match mode % 4 {
            0 => rest.to_vec(),
            1 => {
                // As the target seals it: a header whose base is one below the sequence.
                let sequence = rest
                    .get(1..9)
                    .map_or(1, |octets| u64::from_be_bytes(octets.try_into().unwrap()));
                let mut journal = Vec::new();
                Header {
                    base: sequence.wrapping_sub(1),
                    ..header(false)
                }
                .write(&mut journal);
                journal.extend_from_slice(&sealed_frame(rest));
                journal
            }
            _ => continue,
        };
        journals.push((path, journal));
    }
    journals
}

/// The summary of `transaction`, read with `checksum` from a frame of `length` octets, worked
/// out here: its fields, and the count of its records of each flag.
fn summary_by_hand(transaction: &Transaction, checksum: [u8; 32], length: usize) -> Summary {
    let removed = |how| transaction.removed.iter().filter(|r| r.how == how).count();
    let added = |how| transaction.added.iter().filter(|a| a.how == how).count();
    let count = |n: usize| u32::try_from(n).unwrap();
    Summary {
        kind: transaction.kind,
        sequence: transaction.sequence,
        serial_before: transaction.serial_before,
        serial_after: transaction.serial_after,
        time: transaction.time,
        command: transaction.command,
        checksum,
        length: u64::try_from(length).unwrap(),
        counts: Counts {
            deleted: count(removed(Removal::Deleted)),
            turned_off: count(removed(Removal::TurnedOff)),
            deleted_while_off: count(removed(Removal::DeletedWhileOff)),
            new: count(added(Addition::New)),
            turned_on: count(added(Addition::TurnedOn)),
            added_off: count(added(Addition::AddedOff)),
        },
    }
}

/// Hold the outline, the extent and the decoded reading of `journal` to its reading, worked out
/// here: the same refusal of its header, or a summary of each frame of the reading, the last
/// sequence and the end. The length of each frame comes from its length field in `journal`, and
/// never from the writer, whose bound a frame can pass. The lengths add up to where the reading
/// stopped. Gives the outline, or `None` where the header does not read.
fn held_to_reading(journal: &[u8], name: &str) -> Option<Outline> {
    let reading = match read(journal) {
        Ok(reading) => reading,
        Err(why) => {
            assert_eq!(outline(journal).err(), Some(why), "{name}");
            assert_eq!(extent(journal).err(), Some(why), "{name}");
            assert_eq!(decode(journal).err(), Some(why), "{name}");
            return None;
        }
    };
    let mut at = layout::HEADER;
    let mut frames = Vec::new();
    for (transaction, checksum) in &reading.transactions {
        let field: [u8; 4] = journal[at..at + 4].try_into().unwrap();
        let length = layout::LENGTH + usize::try_from(u32::from_be_bytes(field)).unwrap();
        frames.push(summary_by_hand(transaction, *checksum, length));
        at += length;
    }
    let stop = match reading.end {
        End::Whole => journal.len(),
        End::Short { offset } | End::Damaged { offset, .. } => offset,
    };
    assert_eq!(at, stop, "{name}: the frames end where the reading stops");
    let expected = Outline {
        header: reading.header.clone(),
        frames,
        end: reading.end.clone(),
    };
    assert_eq!(outline(journal).as_ref(), Ok(&expected), "{name}");
    let decoded = decode(journal).unwrap();
    assert_eq!(decoded.outline(), &expected, "{name}");
    let records = reading.transactions.iter().map(|(t, _)| t);
    assert!(decoded.frames().map(|(_, t)| t).eq(records), "{name}");
    let sequence = expected
        .frames
        .last()
        .map_or(reading.header.base, |frame| frame.sequence);
    let (header, end) = (reading.header.clone(), reading.end.clone());
    let extended = Extent {
        header,
        sequence,
        end,
    };
    assert_eq!(extent(journal), Ok(extended), "{name}");
    Some(expected)
}

/// Every seed of the target `journal_read` that is a journal gives the outline, the extent
/// and the decoded reading that the reading which keeps every record gives, or the same
/// refusal of its header (`held_to_reading`). The seeds hold records of every flag.
#[test]
fn an_outline_reads_as_the_reading_of_every_seed() {
    let (mut seen, mut notes) = (Counts::default(), 0);
    for (path, journal) in seed_journals() {
        if let Ok(reading) = read(&journal) {
            notes += reading
                .transactions
                .iter()
                .map(|(t, _)| t.noted.len())
                .sum::<usize>();
        }
        let Some(expected) = held_to_reading(&journal, &path.display().to_string()) else {
            continue;
        };
        for counts in expected.frames.iter().map(|frame| frame.counts) {
            seen.deleted += counts.deleted;
            seen.turned_off += counts.turned_off;
            seen.deleted_while_off += counts.deleted_while_off;
            seen.new += counts.new;
            seen.turned_on += counts.turned_on;
            seen.added_off += counts.added_off;
        }
    }
    let Counts {
        deleted,
        turned_off,
        deleted_while_off,
        new,
        turned_on,
        added_off,
    } = seen;
    let flags = [
        deleted,
        turned_off,
        deleted_while_off,
        new,
        turned_on,
        added_off,
    ];
    assert!(flags.iter().all(|seen| *seen > 0), "{seen:?}");
    assert!(notes > 0, "a seed with notes");
}

/// Every seed of the target `journal_read` that is a journal, as it is or sealed as one frame,
/// reads as the check that wrote the whole frame again read it: the same transactions, the
/// same end and the same kind of damage. The seeds hold a journal of each kind of
/// damage, the marks and their order, and a frame of many short records.
#[test]
fn a_frame_reads_as_the_check_that_wrote_it_again_did() {
    let (mut journals, mut fields) = (0, 0);
    let mut ends = Vec::new();
    for (path, journal) in seed_journals() {
        journals += 1;
        let reading = read(&journal);
        assert_eq!(reading, read_written_again(&journal), "{}", path.display());
        if let Ok(reading) = reading {
            fields += usize::from(matches!(
                reading.end,
                End::Damaged {
                    why: Damage::Fields,
                    ..
                }
            ));
            ends.push(reading.end);
        }
    }
    assert!(journals >= 20, "{journals} journals");
    assert!(fields >= 4, "{fields} frames damaged in their fields");
    assert!(ends.contains(&End::Whole));
}

/// The variant of `rdata`, by a match that names every variant, so a variant that `dns-proto`
/// adds fails to build here until a record of it joins [`every_variant`].
fn variant(rdata: &RData<'_>) -> &'static str {
    match rdata {
        RData::A(_) => "A",
        RData::Aaaa(_) => "AAAA",
        RData::Ns(_) => "NS",
        RData::Cname(_) => "CNAME",
        RData::Ptr(_) => "PTR",
        RData::Soa(_) => "SOA",
        RData::Mx { .. } => "MX",
        RData::Txt(_) => "TXT",
        RData::MailName(_) => "a mail name",
        RData::Minfo { .. } => "MINFO",
        RData::Srv { .. } => "SRV",
        RData::Dnskey(_) => "DNSKEY",
        RData::Rrsig(_) => "RRSIG",
        RData::Ds(_) => "DS",
        RData::Nsec(_) => "NSEC",
        RData::Nsec3(_) => "NSEC3",
        RData::Nsec3Param(_) => "NSEC3PARAM",
        RData::Dname(_) => "DNAME",
        RData::Dhcid(_) => "DHCID",
        RData::Hinfo(_) => "HINFO",
        RData::Rp(_) => "RP",
        RData::Naptr(_) => "NAPTR",
        RData::Apl(_) => "APL",
        RData::Caa(_) => "CAA",
        RData::Tlsa(_) => "TLSA",
        RData::Sshfp(_) => "SSHFP",
        RData::Svcb(_) => "SVCB",
        RData::Https(_) => "HTTPS",
        RData::Uri(_) => "URI",
        RData::Zonemd(_) => "ZONEMD",
        RData::Unknown(_) => "an unknown type",
    }
}

/// The owner `name` in wire form.
fn name_octets(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    Name::from_text(name).unwrap().write(&mut out);
    out
}

/// The record of `owner`, of type `rtype` with the data `data`, read from its wire form: the
/// record of the variant that `dns-proto` reads for that type.
fn from_wire(owner: &str, rtype: u16, data: &[u8]) -> Record<'static> {
    let mut wire = name_octets(owner);
    wire.extend_from_slice(&rtype.to_be_bytes());
    wire.extend_from_slice(&[0, 1, 0, 0, 1, 44]);
    wire.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    wire.extend_from_slice(data);
    let (record, length) = Record::parse(&wire, 0).unwrap();
    assert_eq!(length, wire.len(), "type {rtype}");
    record.into_owned()
}

/// A record of each variant of `RData`, the five types of a mail name among them, each with
/// names inside in mixed case where its type has them, and each of its type the master reader
/// reads or not: a journal made by hand can hold any of them. Each writes back to its octets.
fn every_variant() -> Vec<Record<'static>> {
    let name = name_octets;
    let (ns, mail) = (name("Ns.home.arpa"), name("Mail.home.arpa"));
    let number = |value: u16| value.to_be_bytes();
    let soa = [
        &ns[..],
        &mail,
        &[
            0, 0, 0, 1, 0, 0, 0x0e, 0x10, 0, 0, 3, 0x84, 0, 9, 0x3a, 0x80, 0, 0, 1, 44,
        ],
    ]
    .concat();
    let rrsig = [
        &number(1)[..],
        &[13, 2, 0, 0, 1, 44, 0x68, 0x9d, 0x2f, 0, 0x68, 0x75, 0xa2, 0],
        &number(12_345),
        &name("home.arpa"),
        &[9; 64],
    ]
    .concat();
    let naptr = [
        &number(10)[..],
        &number(100),
        b"\x01S\x07SIP+D2U\x00",
        &name("_sip._udp.Home.arpa"),
    ]
    .concat();
    let svcb = [
        &number(1)[..],
        &name("Svc.home.arpa"),
        &number(1),
        &number(3),
        &[2, b'h', b'2'],
        &number(3),
        &number(2),
        &number(443),
    ]
    .concat();
    let cases: Vec<(u16, Vec<u8>)> = vec![
        (1, vec![192, 0, 2, 1]),
        (28, [&[0x20, 1, 0x0d, 0xb8][..], &[0; 11], &[1]].concat()),
        (2, ns.clone()),
        (5, name("Alias.home.arpa")),
        (12, name("Host.home.arpa")),
        (6, soa),
        (15, [&number(10)[..], &mail].concat()),
        (16, b"\x05hello\x00".to_vec()),
        (3, mail.clone()),
        (4, mail.clone()),
        (7, mail.clone()),
        (8, mail.clone()),
        (9, mail.clone()),
        (14, [&mail[..], &name("Errors.home.arpa")].concat()),
        (
            33,
            [
                &number(0)[..],
                &number(5),
                &number(5060),
                &name("Sip.home.arpa"),
            ]
            .concat(),
        ),
        (48, [&[1, 0, 3, 13][..], &[7; 64]].concat()),
        (46, rrsig),
        (43, [&number(12_345)[..], &[13, 2], &[3; 32]].concat()),
        (47, [&name("Next.home.arpa")[..], &[0, 1, 0x40]].concat()),
        (
            50,
            [&[1, 0, 0, 0, 0, 20][..], &[4; 20], &[0, 1, 0x40]].concat(),
        ),
        (51, vec![1, 0, 0, 0, 2, 0xab, 0xcd]),
        (39, name("Other.arpa")),
        (49, [&[0, 2, 1][..], &[5; 32]].concat()),
        (13, b"\x03x86\x05linux".to_vec()),
        (17, [&mail[..], &name("Info.home.arpa")].concat()),
        (35, naptr),
        (42, vec![0, 1, 24, 3, 192, 0, 2]),
        (257, [&[0, 5][..], b"issue", b"ca.example"].concat()),
        (52, [&[3, 1, 1][..], &[6; 32]].concat()),
        (44, [&[4, 2][..], &[8; 32]].concat()),
        (64, svcb),
        (
            65,
            [
                &number(1)[..],
                &[0],
                &number(1),
                &number(3),
                &[2, b'h', b'3'],
            ]
            .concat(),
        ),
        (
            256,
            [&number(10)[..], &number(1), b"https://home.arpa/"].concat(),
        ),
        // ZONEMD: the serial, the scheme and the algorithm of RFC 8976 section 2.4, then a digest
        // of 48 octets. Then data too short for the three fields, which stays opaque.
        (63, [&[0x78, 0x48, 0xB7, 0x8C, 1, 1][..], &[9; 48]].concat()),
        (63, vec![0, 0, 0, 1, 1]),
        (65_280, vec![1, 2, 3]),
    ];
    let records: Vec<Record<'static>> = cases
        .iter()
        .map(|(rtype, data)| from_wire("X.home.arpa", *rtype, data))
        .collect();
    for (record, (rtype, data)) in records.iter().zip(&cases) {
        let mut written = Vec::new();
        record.write(&mut written).unwrap();
        assert!(
            written.ends_with(data),
            "type {rtype} writes back to its octets"
        );
    }
    records
}

/// [`every_variant`] holds a record of every variant, and one of each type of a mail name. Its two
/// records of type 63 are a ZONEMD and data of 5 octets, which stays opaque.
#[test]
fn the_records_of_every_variant_are_all_there() {
    let records = every_variant();
    let variants: std::collections::BTreeSet<&str> = records
        .iter()
        .map(|record| variant(&record.rdata))
        .collect();
    assert_eq!(variants.len(), 31, "{variants:?}");
    let zonemd: Vec<&str> = records
        .iter()
        .filter(|record| record.record_type().value() == 63)
        .map(|record| variant(&record.rdata))
        .collect();
    assert_eq!(zonemd, ["ZONEMD", "an unknown type"]);
    let mail: Vec<u16> = records
        .iter()
        .filter(|record| matches!(record.rdata, RData::MailName(_)))
        .map(|record| record.record_type().value())
        .collect();
    assert_eq!(mail, [3, 4, 7, 8, 9]);
}

/// The lines of each type that the master reader reads, each its widest text to the least wire:
/// the samples of `rdata_text`, with `hints` times `::` in the `ipv6hint` of SVCB and HTTPS.
/// Then the five types of a mail name and MINFO, in the generic form, the one form that the
/// reader takes for them. The DNSSEC types are not here: the reader refuses them in a zone file.
fn widest_lines(hints: usize) -> Vec<String> {
    let hints = vec!["::"; hints].join(",");
    let mut lines: Vec<String> = [
        "@ A 0.0.0.0",
        "@ AAAA ::",
        "@ NS @",
        "@ CNAME @",
        "@ PTR @",
        "@ DNAME @",
        "@ MX 0 @",
        "@ SOA @ @ 0 0 0 0 0",
        r#"@ TXT "" "" "" """#,
        "@ SRV 0 0 0 @",
        r#"@ NAPTR 0 0 "" "" "" @"#,
        r#"@ HINFO "" """#,
        "@ RP @ @",
        "@ DHCID AAAA",
        "@ DS 0 0 0 00",
        "@ APL 1:0.0.0.0/0",
        r#"@ CAA 0 a """#,
        "@ TLSA 0 0 0 00",
        "@ SSHFP 0 0 00",
        "@ URI 0 0 a:",
        r"@ TYPE65000 \# 0",
        r"@ MD \# 1 00",
        r"@ MF \# 1 00",
        r"@ MB \# 1 00",
        r"@ MG \# 1 00",
        r"@ MR \# 1 00",
        r"@ MINFO \# 2 0000",
    ]
    .map(str::to_string)
    .to_vec();
    lines.push(format!("@ SVCB 1 @ ipv6hint={hints}"));
    lines.push(format!("@ HTTPS 1 @ ipv6hint={hints}"));
    lines
}

/// The one record of `line`, read in the zone `home.arpa` with a lifetime of 0.
fn record_of(line: &str) -> Record<'static> {
    let origin = Name::from_text("home.arpa").unwrap();
    let text = format!("$TTL 0\n{line}\n");
    let file =
        crate::master::read(&text, &origin).unwrap_or_else(|error| panic!("{line}: {error}"));
    let [record] = &file.records[..] else {
        panic!("{line}: one record");
    };
    record.clone()
}

/// Each octet of the fields of a frame that holds a record of every variant, flipped by either
/// of two masks and sealed again, reads as the check that wrote the whole frame again read it.
/// It does so after the right sequence and after a wrong one: the same transaction, or the same
/// kind of damage. The frame reads as it is, and the sweep holds every outcome, so a check that
/// drifts fails it.
#[test]
fn every_octet_of_a_frame_of_every_type_flipped_reads_as_before() {
    let records = every_variant();
    let mut written = transaction(42);
    written.removed = records
        .iter()
        .zip(
            [
                Removal::Deleted,
                Removal::TurnedOff,
                Removal::DeletedWhileOff,
            ]
            .into_iter()
            .cycle(),
        )
        .map(|(record, how)| Removed {
            record: record.clone(),
            how,
        })
        .collect();
    written.added = records
        .iter()
        .zip(
            [Addition::New, Addition::TurnedOn, Addition::AddedOff]
                .into_iter()
                .cycle(),
        )
        .map(|(record, how)| Added {
            record: record.clone(),
            refreshed: NonZeroU64::new(1_791_374_400),
            how,
        })
        .collect();
    let mut frame = Vec::new();
    written.write(&mut frame).unwrap();
    assert_eq!(
        verdict(&frame, 41).unwrap().0,
        written,
        "the frame reads as it is"
    );
    let (mut whole, mut fields, mut sequence) = (0, 0, 0);
    for at in layout::LENGTH..frame.len() - layout::CHECKSUM {
        for mask in [0x01, 0xff] {
            let mut flipped = frame.clone();
            flipped[at] ^= mask;
            seal(&mut flipped, 0, None);
            for after in [41, 50] {
                let read = verdict(&flipped, after);
                assert_eq!(
                    read,
                    written_again(&flipped, after),
                    "{at} {mask:#x} {after}"
                );
                // The public readers over a journal of that frame, after a base of `after`.
                let mut journal = Vec::new();
                Header {
                    base: after,
                    ..header(false)
                }
                .write(&mut journal);
                journal.extend_from_slice(&flipped);
                held_to_reading(&journal, &format!("{at} {mask:#x} {after}"));
                match read {
                    Ok(_) => whole += 1,
                    Err(Damage::Fields) => fields += 1,
                    Err(Damage::Sequence) => sequence += 1,
                    Err(why) => panic!("{at}: {why:?} behind a checksum that holds"),
                }
            }
        }
    }
    assert!(
        whole > 0 && fields > 0 && sequence > 0,
        "{whole} {fields} {sequence}"
    );
}

/// A frame of two faults: what it holds, its fields to seal, and its kind of damage after the
/// right sequence and after a wrong one.
type TwoFaults = (&'static str, Vec<u8>, Damage, Damage);

/// The fields of frames of two faults each, to seal, with the kind of damage after the right
/// sequence, 41, and after a wrong one, 50; and a control: the address of the second case
/// after the record before it, written in full.
fn two_faults() -> ([TwoFaults; 5], Vec<u8>) {
    let ttl = Ttl::new(300).unwrap();
    // `www.home.arpa CNAME`, its target a pointer to its owner at the start of the record.
    let owner = Name::from_text("www.home.arpa").unwrap();
    let mut compressed = wire(&Record::new(
        owner.clone(),
        Class::IN,
        ttl,
        RData::Cname(owner),
    ));
    compressed.truncate(15 + 8);
    compressed.extend_from_slice(&[0, 2, 0xc0, 0x00]);
    let address = wire(&record("a.home.arpa", 1));
    // An address whose owner points at the owner of the record before it, at octet 45 of the
    // fields: the kind, the sequence, the serials, the time, the command and the count.
    let pointing = [&[0xc0, 45][..], &address[13..]].concat();
    let added = |records: &[&[u8]]| {
        let mut body = 0u32.to_be_bytes().to_vec();
        body.extend_from_slice(&u32::try_from(records.len()).unwrap().to_be_bytes());
        for record in records {
            body.extend_from_slice(record);
            body.extend_from_slice(&[0; 9]);
        }
        body
    };
    let removed = |records: &[&[u8]]| {
        let mut body = u32::try_from(records.len()).unwrap().to_be_bytes().to_vec();
        for record in records {
            body.extend_from_slice(record);
            body.push(0);
        }
        body.extend_from_slice(&0u32.to_be_bytes());
        body
    };
    let change = head_octets(0, 42, 7, 8);
    let cut = [&compressed[..], &[0; 9], &address[..5]].concat();
    let cases = [
        (
            "a compressed name",
            [&change[..], &added(&[&compressed])].concat(),
            Damage::Fields,
            Damage::Sequence,
        ),
        (
            "a pointer into the record before",
            [&change[..], &removed(&[&address, &pointing])].concat(),
            Damage::Fields,
            Damage::Fields,
        ),
        (
            "a compressed name, then a record cut short",
            [&change[..], &0u32.to_be_bytes(), &2u32.to_be_bytes(), &cut].concat(),
            Damage::Fields,
            Damage::Fields,
        ),
        (
            "a freeze with a record",
            [&head_octets(1, 42, 7, 7)[..], &removed(&[&address])].concat(),
            Damage::Fields,
            Damage::Sequence,
        ),
        (
            "a freeze that moves its serial",
            [&head_octets(1, 42, 7, 8)[..], &removed(&[])].concat(),
            Damage::Fields,
            Damage::Sequence,
        ),
    ];
    // The control: the same address after the record before it, written in full.
    let control = [&change[..], &removed(&[&address, &address])].concat();
    (cases, control)
}

/// The names in the data of each type that has them, written as a pointer to the owner at the
/// start of the record, read as the check that wrote the whole frame again read them. The
/// journal keeps every name in full. So a type whose data reads with a pointer is damage of its
/// fields after the right sequence, and damage of the sequence after a wrong one. NSEC refuses
/// the pointer, so it is damage of its fields before the sequence. SVCB and HTTPS take no
/// compression, so their data stays an unknown payload of the same octets, and the frame reads.
#[test]
fn a_compressed_name_in_the_data_of_each_type_reads_as_before() {
    let pointer = [0xc0, 0x00];
    let number = |value: u16| value.to_be_bytes();
    let two = [&pointer[..], &pointer].concat();
    let rrsig = [
        &number(1)[..],
        &[13, 2, 0, 0, 1, 44],
        &[0; 8],
        &number(1),
        &pointer,
        &[9; 64],
    ]
    .concat();
    let naptr = [&number(10)[..], &number(100), b"\x01S\x00\x00", &pointer].concat();
    let srv = [&number(0)[..], &number(5), &number(5060), &pointer].concat();
    let pointed = (Err(Damage::Fields), Err(Damage::Sequence));
    let unknown = (Ok(()), Err(Damage::Sequence));
    let cases: [(&str, u16, Vec<u8>, Verdicts); 19] = [
        ("NS", 2, pointer.to_vec(), pointed),
        ("CNAME", 5, pointer.to_vec(), pointed),
        ("PTR", 12, pointer.to_vec(), pointed),
        ("DNAME", 39, pointer.to_vec(), pointed),
        ("MD", 3, pointer.to_vec(), pointed),
        ("MF", 4, pointer.to_vec(), pointed),
        ("MB", 7, pointer.to_vec(), pointed),
        ("MG", 8, pointer.to_vec(), pointed),
        ("MR", 9, pointer.to_vec(), pointed),
        ("MX", 15, [&number(10)[..], &pointer].concat(), pointed),
        ("SRV", 33, srv, pointed),
        ("MINFO", 14, two.clone(), pointed),
        ("RP", 17, two.clone(), pointed),
        ("SOA", 6, [&two[..], &[0; 20]].concat(), pointed),
        ("RRSIG", 46, rrsig, pointed),
        ("NAPTR", 35, naptr, pointed),
        (
            "NSEC",
            47,
            [&pointer[..], &[0, 1, 0x40]].concat(),
            (Err(Damage::Fields), Err(Damage::Fields)),
        ),
        ("SVCB", 64, [&number(1)[..], &pointer].concat(), unknown),
        ("HTTPS", 65, [&number(1)[..], &pointer].concat(), unknown),
    ];
    for (name, rtype, data, (right, wrong)) in cases {
        let mut record = name_octets("x.home.arpa");
        record.extend_from_slice(&rtype.to_be_bytes());
        record.extend_from_slice(&[0, 1, 0, 0, 1, 44]);
        record.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        record.extend_from_slice(&data);
        let mut body = head_octets(0, 42, 7, 8);
        body.extend_from_slice(&1u32.to_be_bytes());
        body.extend_from_slice(&record);
        body.push(0);
        body.extend_from_slice(&0u32.to_be_bytes());
        let frame = sealed_frame(&body);
        for (after, expected) in [(41, right), (50, wrong)] {
            let new = verdict(&frame, after).map(|_| ());
            let old = written_again(&frame, after).map(|_| ());
            assert_eq!((new, old), (expected, expected), "{name}, after {after}");
        }
    }
}

/// What a frame reads as after the right sequence and after a wrong one.
type Verdicts = (Result<(), Damage>, Result<(), Damage>);

/// Where a frame has two faults, the kind of its damage is the one of the check that wrote the
/// whole frame again: a field that does not read comes before the sequence, and the sequence
/// before a record that writes again to other octets, a mark with a record, and a freeze that
/// moves its serial. A record is read from its own octets, so a name at its start that points
/// into the record before it does not read.
#[test]
fn the_kind_of_damage_keeps_its_order() {
    let (cases, control) = two_faults();
    for (case, body, right, wrong) in cases {
        let frame = sealed_frame(&body);
        for (after, expected) in [(41, right), (50, wrong)] {
            assert_eq!(
                verdict(&frame, after),
                Err(expected),
                "{case}, after {after}"
            );
            assert_eq!(
                written_again(&frame, after),
                Err(expected),
                "{case}, after {after}"
            );
            assert_eq!(
                summary_of(&frame, after, &mut Vec::new()),
                Err(expected),
                "{case}, after {after}"
            );
        }
    }
    // The control reads.
    assert_eq!(
        verdict(&sealed_frame(&control), 41)
            .unwrap()
            .0
            .removed
            .len(),
        2
    );
}

/// The check of form holds one record at a time: over a frame of three records of 65,535
/// octets and a thousand short ones, about 215 KB, its buffer holds 131,072 octets at most,
/// the most that a record of 65,548 octets grows a buffer to, and not the frame.
#[test]
fn the_check_holds_one_record_at_a_time() {
    let data: &'static [u8] = Box::leak(vec![7u8; 65_535].into_boxed_slice());
    let owner = Name::from_text("a").unwrap();
    let large = Record::new(
        owner.clone(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Unknown(dns_proto::UnknownRdata::new(RecordType::new(65_280), data).unwrap()),
    );
    let short = Record::new(
        owner,
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A([192, 0, 2, 1].into()),
    );
    let mut written = transaction(42);
    written.removed = [large.clone(), large.clone(), large]
        .into_iter()
        .chain(std::iter::repeat_n(short, 1_000))
        .map(|record| Removed {
            record,
            how: Removal::Deleted,
        })
        .collect();
    let mut bytes = Vec::new();
    header(false).write(&mut bytes);
    written.write(&mut bytes).unwrap();
    SCRATCH_HELD.with(|held| held.set(0));
    let reading = read(&bytes).unwrap();
    let held = SCRATCH_HELD.with(std::cell::Cell::get);
    assert_eq!(reading.end, End::Whole);
    assert_eq!(reading.transactions[0].0, written);
    assert!(bytes.len() > 214_000, "{}", bytes.len());
    assert!((65_548..=131_072).contains(&held), "{held}");
}

/// A count that a frame says takes no memory before its records are there: a change whose
/// removed count is `u32::MAX`, with three records, and a change of 4 MiB whose first record
/// does not read, both behind a checksum that holds, are damage of their fields, and the lists
/// of the second hold nothing. The control: the change of three records says three.
#[test]
fn a_count_of_the_frame_takes_no_memory_before_its_records() {
    let address = wire(&record("a.home.arpa", 1));
    let mut three = head_octets(0, 42, 7, 8);
    three.extend_from_slice(&u32::MAX.to_be_bytes());
    for _ in 0..3 {
        three.extend_from_slice(&address);
        three.push(0);
    }
    three.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(verdict(&sealed_frame(&three), 41), Err(Damage::Fields));
    three[41..45].copy_from_slice(&3u32.to_be_bytes());
    let (read, _) = verdict(&sealed_frame(&three), 41).unwrap();
    assert_eq!(read.removed.len(), 3);
    // A label of 64 octets, one past the most, so the first record does not read.
    let mut large = head_octets(0, 42, 7, 8);
    large.extend_from_slice(&u32::MAX.to_be_bytes());
    large.push(64);
    large.resize(4 * 1024 * 1024, 0);
    let frame = sealed_frame(&large);
    LISTS_HELD.with(|held| held.set(0));
    assert_eq!(verdict(&frame, 41), Err(Damage::Fields));
    assert_eq!(LISTS_HELD.with(std::cell::Cell::get), 0);
}

/// The writer refuses a frame past its largest: the small change of [`FIXTURE`] takes 130
/// octets, its length 122, so it writes within 130 and not within 129, and leaves no octet.
#[test]
fn the_writer_refuses_a_frame_past_its_largest() {
    let mut small = transaction(42);
    small.removed = Vec::new();
    small.added.truncate(1);
    let mut out = vec![1];
    assert_eq!(
        small.write_within(&mut out, 129),
        Err(JournalError::TooLong { octets: 122 })
    );
    assert_eq!(out, [1]);
    small.write_within(&mut out, 130).unwrap();
    assert_eq!(out.len(), 131);
    // The writer stops at the first record past the bound and encodes no more. The fields
    // before the records take 45 octets, the first removed record 30 with its flag, and the
    // checksum 32: 107, though the whole frame is longer.
    let mut out = vec![1];
    assert_eq!(
        transaction(42).write_within(&mut out, 114),
        Err(JournalError::TooLong { octets: 107 })
    );
    assert_eq!(out, [1]);
}

/// The reader checks a frame with no bound of the writer: with the writer held to 100 octets,
/// which refuses each frame of [`journal`] now, the journal still reads whole. Review found a
/// reader that took the bound of the writer passing every test, because no frame of a test
/// passed the bound. The reader now writes each record again on its own.
#[test]
fn the_reader_takes_a_frame_past_the_bound_of_the_writer() {
    let (bytes, starts) = journal();
    assert!(starts[1] - starts[0] > 100);
    WRITER_BOUND.with(|bound| bound.set(Some(100)));
    let refused = transaction(42).write(&mut Vec::new());
    let reading = read(&bytes);
    WRITER_BOUND.with(|bound| bound.set(None));
    assert!(
        matches!(refused, Err(JournalError::TooLong { .. })),
        "{refused:?}"
    );
    let reading = reading.unwrap();
    assert_eq!(reading.transactions.len(), 2);
    assert_eq!(reading.end, End::Whole);
}

/// A test of another crate holds the writer to a smaller bound while a closure runs
/// (`with_writer_bound`). The small change of [`FIXTURE`] takes 130 octets, so it is written
/// under a bound of 130 and refused under 129. The bound before comes back when the closure
/// returns, nested or after a panic. A bound past [`MAX_FRAME`] holds [`MAX_FRAME`], so no test
/// raises it.
#[test]
fn a_test_of_another_crate_runs_under_a_smaller_bound() {
    let mut small = transaction(42);
    small.removed = Vec::new();
    small.added.truncate(1);
    let write = |small: &Transaction| {
        let mut out = Vec::new();
        small.write(&mut out).map(|_| out.len())
    };
    let refused = Err(JournalError::TooLong { octets: 122 });
    assert_eq!(with_writer_bound(130, || write(&small)), Ok(130));
    assert_eq!(with_writer_bound(129, || write(&small)), refused);
    let (inner, outer) = with_writer_bound(130, || {
        let inner = with_writer_bound(129, || write(&small));
        (inner, write(&small))
    });
    assert_eq!((inner, outer), (refused.clone(), Ok(130)));
    assert_eq!(writer_bound(), MAX_FRAME);
    let panicked = std::panic::catch_unwind(|| {
        with_writer_bound::<()>(129, || panic!("a test that fails under the bound"))
    });
    assert!(panicked.is_err());
    assert_eq!(writer_bound(), MAX_FRAME);
    assert_eq!(with_writer_bound(usize::MAX, writer_bound), MAX_FRAME);
    assert_eq!(with_writer_bound(MAX_FRAME + 1, writer_bound), MAX_FRAME);
    assert_eq!(
        with_writer_bound(MAX_FRAME - 1, writer_bound),
        MAX_FRAME - 1
    );
}

/// The public writer writes a frame of exactly 512 MiB and refuses one octet more: 8,190
/// records of 65,535 octets of data and one of 24,499 or 24,500, each 14 octets more with its
/// owner `a.`, its fields and its flag, and 89 octets of the frame around them. The data is one
/// buffer that every record borrows, and `out` holds 512 MiB from the start, so the test takes
/// that much memory and no more.
#[test]
fn the_writer_takes_512_mib_and_not_one_octet_more() {
    let large: &'static [u8] = Box::leak(vec![7u8; 65_535].into_boxed_slice());
    let rtype = RecordType::new(65_280);
    let owner = Name::from_text("a").unwrap();
    let removed = |data: &'static [u8]| Removed {
        record: Record::new(
            owner.clone(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Unknown(dns_proto::UnknownRdata::new(rtype, data).unwrap()),
        ),
        how: Removal::Deleted,
    };
    let mut largest = transaction(42);
    largest.added = Vec::new();
    largest.removed = (0..8_190).map(|_| removed(large)).collect();
    largest.removed.push(removed(&large[..24_499]));
    let mut out = Vec::with_capacity(536_870_912);
    let checksum = largest.write(&mut out).unwrap();
    assert_eq!(out.len(), 536_870_912);
    assert_eq!(frame_octets(&out), Ok(536_870_912));
    assert_eq!(out[out.len() - 32..], checksum);
    drop(out);

    let mut past = largest;
    past.removed.pop();
    past.removed.push(removed(&large[..24_500]));
    let mut out = Vec::with_capacity(536_870_912);
    assert_eq!(
        past.write(&mut out),
        Err(JournalError::TooLong {
            octets: 536_870_905
        })
    );
    assert!(out.is_empty());
}

/// The wire form of a record takes at most 16/3 octets for each octet of its line in a master
/// file, and 832 more, which the comment of [`MAX_FRAME`] counts on. Each line is the
/// widest text that its type reads to the least wire: a short owner left to the origin, no
/// lifetime and no class, and one record of each type that the master reader reads. A list of
/// `::` in an `ipv6hint` is the widest of all.
#[test]
fn a_record_takes_at_most_16_thirds_of_its_text_and_832_octets() {
    let lines = widest_lines(4000);
    assert_eq!(lines.len(), 29);
    for line in &lines {
        let wire = wire(&record_of(line));
        assert!(
            3 * wire.len() <= 16 * line.len() + 3 * 832,
            "{line}: {} octets for {}",
            wire.len(),
            line.len()
        );
    }
}

/// A source that gives `size` octets a read at most, fails where it reaches `fail`, with an
/// interrupted read before each read where `interrupt` says so, and says how far it read.
struct Chunks<'a> {
    bytes: &'a [u8],
    at: usize,
    size: usize,
    fail: Option<usize>,
    interrupt: bool,
    interrupted: bool,
}

impl<'a> Chunks<'a> {
    fn new(bytes: &'a [u8], size: usize) -> Self {
        Self {
            bytes,
            at: 0,
            size,
            fail: None,
            interrupt: false,
            interrupted: false,
        }
    }
}

impl Read for Chunks<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.interrupt && !std::mem::replace(&mut self.interrupted, true) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.interrupted = false;
        if self.fail.is_some_and(|fail| self.at >= fail) {
            return Err(io::Error::other("the disk fails"));
        }
        let end = self.fail.unwrap_or(usize::MAX).min(self.bytes.len());
        let length = buffer.len().min(self.size).min(end - self.at);
        buffer[..length].copy_from_slice(&self.bytes[self.at..self.at + length]);
        self.at += length;
        Ok(length)
    }
}

/// The offsets and sequences of the frames of `frames`, each held to the octets of `journal`
/// at its offset and to the transaction that [`read`] reads there, and where and why it
/// stopped.
fn frames_of(
    frames: &mut Frames<impl Read>,
    journal: &[u8],
) -> (Vec<(u64, u64)>, Option<Stop>, u64) {
    let mut read = Vec::new();
    while let Some(frame) = frames.next_frame().unwrap() {
        let start = usize::try_from(frame.offset).unwrap();
        assert_eq!(frame.octets, &journal[start..start + frame.octets.len()]);
        let (transaction, checksum) = verdict(frame.octets, frame.sequence - 1).unwrap();
        assert_eq!(
            (transaction.sequence, checksum),
            (frame.sequence, frame.checksum)
        );
        let mut again = Vec::new();
        assert_eq!(transaction.write(&mut again).unwrap(), frame.checksum);
        assert_eq!(again, frame.octets);
        read.push((frame.offset, frame.sequence));
    }
    (read, frames.stopped(), frames.offset())
}

/// Read a frame at a time, by one octet, three or any number a read, and with an interrupted
/// read before each, a journal cut at any octet reads the frames before the cut, and stops
/// short there, or whole where the cut falls between frames.
#[test]
fn frames_read_a_cut_anywhere_as_short() {
    let (bytes, starts) = journal();
    let at = |at: usize| u64::try_from(at).unwrap();
    for length in starts[0]..=bytes.len() {
        for (size, interrupt) in [(1, false), (3, true), (usize::MAX, false)] {
            let mut source = Chunks::new(&bytes[starts[0]..length], size);
            source.interrupt = interrupt;
            let mut frames = Frames::new(source, at(starts[0]), 41);
            let whole = starts.iter().filter(|start| **start <= length).count() - 1;
            let expected: Vec<(u64, u64)> = [(at(starts[0]), 42), (at(starts[1]), 43)]
                .into_iter()
                .take(whole)
                .collect();
            let stop = match starts.contains(&length) {
                true => Stop::Whole,
                false => Stop::Short,
            };
            let offset = at(starts[whole]);
            assert_eq!(
                frames_of(&mut frames, &bytes),
                (expected, Some(stop), offset),
                "{length} {size}"
            );
        }
    }
}

/// With a ceiling, the frames read are the ones that end at or before it, and no octet past
/// it is read: the reading is whole at a ceiling between frames, and stops at the ceiling
/// before a frame that passes it, its length and check too, though the source holds it.
#[test]
fn frames_read_nothing_past_a_ceiling() {
    let (bytes, starts) = journal();
    let at = |at: usize| u64::try_from(at).unwrap();
    let cases = [
        (starts[1], 1, Stop::Whole),
        (starts[1] + 1, 1, Stop::Ceiling),
        (starts[1] + 7, 1, Stop::Ceiling),
        (starts[1] + 8, 1, Stop::Ceiling),
        (starts[2] - 1, 1, Stop::Ceiling),
        (starts[2], 2, Stop::Whole),
        (starts[2] + 9, 2, Stop::Whole),
    ];
    for (ceiling, whole, stop) in cases {
        let mut source = Chunks::new(&bytes[starts[0]..], 5);
        let mut frames = Frames::new(&mut source, at(starts[0]), 41).with_ceiling(at(ceiling));
        let (read, stopped, offset) = frames_of(&mut frames, &bytes);
        assert_eq!(read.len(), whole, "{ceiling}");
        assert_eq!(
            (stopped, offset),
            (Some(stop), at(starts[whole])),
            "{ceiling}"
        );
        assert!(starts[0] + source.at <= ceiling, "{ceiling}");
    }
    // A source that ends before the ceiling ends the reading as without one.
    let source = Chunks::new(&bytes[starts[0]..starts[2] - 1], 5);
    let mut frames = Frames::new(source, at(starts[0]), 41).with_ceiling(at(starts[2] + 9));
    let (read, stopped, offset) = frames_of(&mut frames, &bytes);
    assert_eq!(
        (read.len(), stopped, offset),
        (1, Some(Stop::Short), at(starts[1]))
    );
}

/// The buffer of the reader grows to the length of the frame and no further: a frame of three
/// records of 65,535 octets, 196,736 octets in all, leaves a buffer of that many and less than
/// the 262,144 of a doubling, though its chunks double from 64 KiB. A smaller frame after it
/// keeps the buffer as it is, so the buffer is the largest frame read so far. A length that
/// asks for more than the source holds grows it to what the source holds.
#[test]
fn the_buffer_of_the_reader_is_the_frame_and_no_more() {
    let data: &'static [u8] = Box::leak(vec![7u8; 65_535].into_boxed_slice());
    let owner = Name::from_text("a").unwrap();
    let mut large = transaction(42);
    large.added = Vec::new();
    large.removed = (0..3)
        .map(|_| Removed {
            record: Record::new(
                owner.clone(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Unknown(
                    dns_proto::UnknownRdata::new(RecordType::new(65_280), data).unwrap(),
                ),
            ),
            how: Removal::Deleted,
        })
        .collect();
    let mut bytes = Vec::new();
    large.write(&mut bytes).unwrap();
    assert_eq!(bytes.len(), 196_736);
    let mut small = transaction(43);
    small.removed = Vec::new();
    let mut both = bytes.clone();
    let checksum = small.write(&mut both).unwrap();
    let mut frames = Frames::new(Chunks::new(&both, 4096), 0, 41);
    assert!(frames.next_frame().unwrap().is_some());
    let largest = frames.buffer.capacity();
    assert!((196_736..262_144).contains(&largest), "{largest}");
    let second = frames
        .next_frame()
        .unwrap()
        .map(|frame| (frame.sequence, frame.checksum));
    assert_eq!(second, Some((43, checksum)));
    assert_eq!(frames.buffer.len(), both.len() - bytes.len());
    assert_eq!(frames.buffer.capacity(), largest);
    assert_eq!(frames.stopped(), None);
    assert!(frames.next_frame().unwrap().is_none());
    assert_eq!(frames.stopped(), Some(Stop::Whole));
    let mut frames = Frames::new(Chunks::new(&bytes[..100_000], 4096), 0, 41);
    assert!(frames.next_frame().unwrap().is_none());
    assert_eq!(frames.stopped(), Some(Stop::Short));
    assert!(
        frames.buffer.capacity() <= 131_088,
        "{}",
        frames.buffer.capacity()
    );
}

/// Frames read from the offset of a frame after the one before it, and stop for damage as
/// the reading of the whole journal does. A source that fails stops the reading with its
/// error, and every read after it gives nothing.
#[test]
fn frames_read_from_an_offset_and_stop_for_damage_or_a_failed_source() {
    let (bytes, starts) = journal();
    let at = |at: usize| u64::try_from(at).unwrap();
    let mut frames = Frames::new(&bytes[starts[1]..], at(starts[1]), 42);
    let expected = (vec![(at(starts[1]), 43)], Some(Stop::Whole), at(starts[2]));
    assert_eq!(frames_of(&mut frames, &bytes), expected);
    // After another sequence, the same frame is damage of its sequence.
    let mut frames = Frames::new(&bytes[starts[1]..], at(starts[1]), 41);
    let damaged = Some(Stop::Damaged(Damage::Sequence));
    assert_eq!(
        frames_of(&mut frames, &bytes),
        (vec![], damaged, at(starts[1]))
    );
    let mut flipped = bytes.clone();
    flipped[starts[1] + 3] ^= 1;
    let mut frames = Frames::new(&flipped[starts[0]..], at(starts[0]), 41);
    let expected = (
        vec![(at(starts[0]), 42)],
        Some(Stop::Damaged(Damage::Length)),
        at(starts[1]),
    );
    assert_eq!(frames_of(&mut frames, &bytes), expected);

    for fail in [starts[0], starts[0] + 3, starts[1] - 1, starts[1] + 20] {
        let mut source = Chunks::new(&bytes, 7);
        source.at = starts[0];
        source.fail = Some(fail);
        let mut frames = Frames::new(source, at(starts[0]), 41);
        let first = frames
            .next_frame()
            .map(|frame| frame.map(|frame| frame.offset));
        let error = match fail < starts[1] {
            true => first.unwrap_err(),
            false => {
                assert_eq!(first.unwrap(), Some(at(starts[0])));
                frames.next_frame().unwrap_err()
            }
        };
        assert_eq!(error.to_string(), "the disk fails", "{fail}");
        assert!(frames.next_frame().unwrap().is_none(), "{fail}");
        assert_eq!(frames.stopped(), None, "{fail}");
    }
}

/// A header reads from a source as from its bytes, a few octets a read: whole, short where
/// the source ends first, of another format, damaged, or not at all where the source fails.
#[test]
fn a_header_reads_from_a_source() {
    let (bytes, starts) = journal();
    let read_from = |bytes: &[u8], fail: Option<usize>| {
        let mut source = Chunks::new(bytes, 7);
        source.interrupt = true;
        source.fail = fail;
        Header::read_from(&mut source).map(|header| (header, source.at))
    };
    assert_eq!(read_from(&bytes, None).unwrap(), (header(true), starts[0]));
    assert_eq!(Header::OCTETS, starts[0]);
    let short = read_from(&bytes[..starts[0] - 1], None).unwrap_err();
    assert!(matches!(short, HeaderReadError::Header(HeaderError::Short)));
    let mut other = bytes.clone();
    other[0] ^= 1;
    let magic = read_from(&other, None).unwrap_err();
    assert!(matches!(magic, HeaderReadError::Header(HeaderError::Magic)));
    other[0] ^= 1;
    other[starts[0] - 1] ^= 1;
    let damaged = read_from(&other, None).unwrap_err();
    assert!(matches!(
        damaged,
        HeaderReadError::Header(HeaderError::Damaged)
    ));
    let failed = read_from(&bytes, Some(100)).unwrap_err();
    assert!(matches!(failed, HeaderReadError::Io(error) if error.to_string() == "the disk fails"));
}

/// A header of another format is not read, and a flipped bit anywhere in a header, with or
/// without a cut, is damage and never a short header.
#[test]
fn a_header_reads_only_whole() {
    for cut in [false, true] {
        let mut bytes = Vec::new();
        header(cut).write(&mut bytes);
        assert_eq!(Header::read(&bytes).unwrap(), (header(cut), layout::HEADER));
        for at in 0..bytes.len() {
            for bit in 0..8 {
                let mut flipped = bytes.clone();
                flipped[at] ^= 1 << bit;
                let expected = match at < layout::MAGIC.len() {
                    true => HeaderError::Magic,
                    false => HeaderError::Damaged,
                };
                assert_eq!(Header::read(&flipped).unwrap_err(), expected, "{at} {bit}");
            }
        }
    }
}

/// The seeds of the `journal_read` fuzz target: a whole journal, a torn one, a flipped length
/// and a flipped field, a journal of no transaction, the fields of a transaction to seal, the
/// octets of valid transactions to build, the fields of a header to seal, the header of a
/// remake as it is and as fields to seal, a frozen journal, a thawed one, a change after a
/// freeze, the fields of a freeze that holds a record or moves its serial, to seal, and a
/// change that holds each flag of a record turned off or on. Then journals for the reader of
/// frames, whose first octet also picks the frame it starts at, the sizes of its reads, and an
/// interrupted read, a ceiling or a failure of its source. Then a change of a thousand short
/// records, as it is and as fields to seal, a change of a record of every variant, and the
/// frames of two faults each behind a wrong sequence, whose kinds of damage keep their order.
/// Written with `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`, and held to that writer
/// here.
#[test]
fn seeds_for_the_journal_read_target() {
    let (whole, starts) = journal();
    let mut length = whole.clone();
    length[starts[1] + 3] ^= 0x01;
    let mut field = whole.clone();
    field[starts[1] + 9] ^= 0x01;
    let mut empty = Vec::new();
    header(false).write(&mut empty);
    let mut remade = Vec::new();
    Header {
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(Replacement::Remake {
            from: Some(JournalId::new([3; 16])),
        }),
        ..header(false)
    }
    .write(&mut remade);
    // The first octet is the mode of the target: zero reads the rest as it is, one seals the
    // rest as the fields of a frame, here the fields of the first transaction, two builds
    // valid transactions from the rest, and three seals the rest as the fields of a header.
    let raw = |bytes: &[u8]| [&[0], bytes].concat();
    let fields = &whole[starts[0] + layout::LENGTH..starts[1] - layout::CHECKSUM];
    // A frozen journal, a thawed one, and a change after a freeze, which the order refuses.
    let marked = |marks: &[Transaction]| {
        let mut bytes = Vec::new();
        header(false).write(&mut bytes);
        for mark in marks {
            mark.write(&mut bytes).unwrap();
        }
        bytes
    };
    let frozen = marked(&[
        transaction(42),
        Transaction::freeze(43, Serial::new(8), 1, [6; 16]),
    ]);
    let thawed = marked(&[
        Transaction::freeze(42, Serial::new(7), 1, [6; 16]),
        Transaction::thaw(43, Serial::new(7), Serial::new(9), 2, [7; 16]),
    ]);
    let mut after = transaction(43);
    after.serial_before = Serial::new(7);
    let change_after = marked(&[Transaction::freeze(42, Serial::new(7), 1, [6; 16]), after]);
    // The fields of a freeze with a record, and of a freeze that moves its serial, to seal: the
    // writer refuses both, so a sealed frame of either is damage of its fields.
    let fields_of = |kind: u8, records: bool| {
        let mut written = transaction(42);
        if !records {
            (written.removed, written.added) = (Vec::new(), Vec::new());
        }
        let mut bytes = Vec::new();
        written.write(&mut bytes).unwrap();
        bytes[layout::LENGTH] = kind;
        [&[1], &bytes[layout::LENGTH..bytes.len() - layout::CHECKSUM]].concat()
    };
    let freeze_with_records = fields_of(1, true);
    let freeze_moving = fields_of(1, false);
    // A change that turns one record off and one on, deletes one while off and adds one off.
    let host = |last: u8| {
        dns_proto::Record::new(
            dns_proto::Name::from_text(&format!("h{last}.home.arpa")).unwrap(),
            dns_proto::Class::IN,
            dns_proto::Ttl::new(300).unwrap(),
            dns_proto::RData::A([192, 0, 2, last].into()),
        )
    };
    let change = crate::Change {
        removed: vec![host(1)],
        added: vec![host(2)],
        off_removed: vec![host(2), host(3)],
        off_added: vec![host(1), host(4)],
        times: crate::Times::empty(),
        notes: Vec::new(),
    };
    let turning =
        Transaction::change(42, (Serial::new(7), Serial::new(8)), 1, [8; 16], &change).unwrap();
    let hows: Vec<Removal> = turning.removed.iter().map(|removed| removed.how).collect();
    assert_eq!(hows, [Removal::TurnedOff, Removal::DeletedWhileOff]);
    let hows: Vec<Addition> = turning.added.iter().map(|added| added.how).collect();
    assert_eq!(hows, [Addition::TurnedOn, Addition::AddedOff]);
    let flagged = marked(&[turning]);
    // A change of times alone: at an equal serial, with no removal, every record added
    // as new, one with a time and one with none.
    let mut alone = transaction(42);
    alone.serial_after = alone.serial_before;
    alone.removed.clear();
    for added in &mut alone.added {
        added.how = Addition::New;
    }
    let times_alone = marked(&[alone]);
    // A change of a thousand short records, about 18 KB: a frame whose records decode to
    // several times their octets, as it is and as fields to seal.
    let mut short = transaction(42);
    short.added = Vec::new();
    short.removed = (0..1_000)
        .map(|_| Removed {
            record: Record::new(
                Name::from_text("a").unwrap(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::A([192, 0, 2, 1].into()),
            ),
            how: Removal::Deleted,
        })
        .collect();
    let short_records = marked(&[short]);
    let short_fields =
        &short_records[layout::HEADER + layout::LENGTH..short_records.len() - layout::CHECKSUM];
    // A change that removes a record of every variant, and the frames of two faults each
    // behind a header base of 49, so that each follows a wrong sequence.
    let mut every = transaction(42);
    every.removed = every_variant()
        .into_iter()
        .map(|record| Removed {
            record,
            how: Removal::Deleted,
        })
        .collect();
    let every_type = marked(&[every]);
    let behind_a_gap = |body: &[u8]| {
        let mut bytes = Vec::new();
        Header {
            base: 49,
            ..header(false)
        }
        .write(&mut bytes);
        bytes.extend_from_slice(&sealed_frame(body));
        raw(&bytes)
    };
    let [
        compressed,
        pointing,
        cut,
        freeze_with_a_record,
        freeze_moving_serial,
    ] = two_faults().0.map(|(_, body, _, _)| behind_a_gap(&body));
    // A change with notes, one a comment and an expiry time and one that clears, then a frame
    // of notes alone at an equal serial, and a frame with two notes of one record, which
    // reads.
    let mut with_notes = transaction(42);
    with_notes.noted = vec![
        noted(
            record("laptop.home.arpa", 5),
            Some("the NAS ;refreshed=x"),
            Some(1_800_000_000),
        ),
        noted(record("old.home.arpa", 1), None, None),
    ];
    let mut notes_alone = transaction(43);
    (
        notes_alone.serial_before,
        notes_alone.removed,
        notes_alone.added,
    ) = (Serial::new(8), Vec::new(), Vec::new());
    notes_alone.noted = vec![noted(
        record("printer.home.arpa", 6),
        Some("été"),
        Some(Expiry::MAX),
    )];
    let noted_journal = marked(&[with_notes.clone(), notes_alone]);
    let mut twice = with_notes.clone();
    twice
        .noted
        .push(noted(record("LAPTOP.home.arpa", 5), Some("two"), None));
    let noted_twice = marked(&[twice]);
    let noted_fields = {
        let mut frame = Vec::new();
        with_notes.write(&mut frame).unwrap();
        [&[1], &frame[layout::LENGTH..frame.len() - layout::CHECKSUM]].concat()
    };
    let empty_notes = [&[1], &fields_of_today(42)[..], &[0, 0, 0, 0]].concat();
    let seeds = [
        ("whole", raw(&whole)),
        ("torn", raw(&whole[..starts[2] - 5])),
        ("flipped-length", raw(&length)),
        ("flipped-field", raw(&field)),
        ("empty", raw(&empty)),
        ("sealed", [&[1], fields].concat()),
        (
            "built",
            vec![2, 0, 41, 7, 9, 2, 1, 1, 200, 2, 3, 2, 4, 5, 6, 1, 7, 8],
        ),
        ("header", [&[3], &empty[8..130]].concat()),
        ("remake", raw(&remade)),
        ("remake-header", [&[3], &remade[8..130]].concat()),
        ("frozen", raw(&frozen)),
        ("thawed", raw(&thawed)),
        ("change-after-freeze", raw(&change_after)),
        ("sealed-freeze-with-records", freeze_with_records),
        ("sealed-freeze-moving", freeze_moving),
        ("flagged", raw(&flagged)),
        ("times-alone", raw(&times_alone)),
        // From the second frame, by reads of 8 and 1 octets.
        ("frames-chunked", [&[0x1c], &whole[..]].concat()),
        // Reads of 2 and 98 octets, with an interrupted read every third call.
        ("frames-interrupted", [&[0x24], &whole[..]].concat()),
        ("frames-ceiling", [&[0x48], &whole[..]].concat()),
        (
            "frames-torn-ceiling",
            [&[0x48], &whole[..starts[2] - 5]].concat(),
        ),
        // From the end, with reads of 4 and 389 octets, over a source that fails.
        ("frames-failing", [&[0x8c], &whole[..]].concat()),
        (
            "frames-built-failing",
            vec![0xce, 0, 41, 7, 9, 2, 1, 1, 200, 2, 3, 2, 4, 5],
        ),
        // A ceiling at the first frame, and a failure before it that no read reaches.
        ("frames-ceiling-at-start", vec![0xf9]),
        // A ceiling three octets into the first frame: its last two octets say 165.
        (
            "frames-ceiling-in-a-head",
            [&[0x48], &whole[..], &[165, 0]].concat(),
        ),
        // The fields of a frame of sequence 0, which follow no base.
        ("sealed-sequence-zero", {
            let mut zero = Vec::new();
            transaction(0).write(&mut zero).unwrap();
            [&[1], &zero[layout::LENGTH..zero.len() - layout::CHECKSUM]].concat()
        }),
        // A length past the largest frame of the writer, with its check, which reads short.
        ("frame-past-the-largest", {
            let length = u32::MAX.to_be_bytes();
            [&[0], &empty[..], &length, &length_check(u32::MAX)].concat()
        }),
        ("short-records", raw(&short_records)),
        ("sealed-short-records", [&[1], short_fields].concat()),
        ("every-type", raw(&every_type)),
        ("two-faults-compressed", compressed),
        ("two-faults-pointer-into-the-record-before", pointing),
        ("two-faults-compressed-then-cut", cut),
        ("two-faults-freeze-with-a-record", freeze_with_a_record),
        ("two-faults-freeze-moving", freeze_moving_serial),
        ("noted", raw(&noted_journal)),
        ("noted-twice", raw(&noted_twice)),
        ("sealed-noted", noted_fields),
        ("sealed-empty-notes", empty_notes),
        // From the second frame, by reads of 8 and 1 octets.
        (
            "frames-noted-chunked",
            [&[0x1c], &noted_journal[..]].concat(),
        ),
        // Built: one change of no removal and no add, with two notes: an address with the
        // comment `a é\tz` and a time, and an AAAA record with no comment and the last time.
        (
            "built-noted",
            vec![
                2, 0, 41, 7, 9, 0, 0, 0, 0, 7, 8, 1, 2, 2, 0, 5, 1, 1, 5, 0, 1, 6, 2, 7, 9, 1, 2,
                3, 4, 0, 255,
            ],
        ),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/journal_read");
    for (label, bytes) in seeds {
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(label), &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(dir.join(label)).unwrap(),
            bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
        );
    }
}
