use super::*;
use crate::transfer::{Difference, Pack};
use crate::{Class, Edns, Padding, Question, Rcode, Soa, Ttl};
use std::net::Ipv4Addr;
use std::num::NonZeroU16;
use std::path::Path;

const ID: u16 = 0x1234;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn a(owner: &str, last: u8) -> Record<'static> {
    let rdata = RData::A(Ipv4Addr::new(192, 0, 2, last));
    Record::new(name(owner), Class::IN, Ttl::new(300).unwrap(), rdata)
}

fn soa(serial: u32) -> Record<'static> {
    let rdata = RData::Soa(Soa {
        mname: name("ns.example.com."),
        rname: name("admin.example.com."),
        serial: crate::Serial::new(serial),
        refresh: 3600,
        retry: 600,
        expire: 86400,
        minimum: 300,
    });
    Record::new(
        name("example.com."),
        Class::IN,
        Ttl::new(3600).unwrap(),
        rdata,
    )
}

/// The messages that `Pack` writes for `records`, at an aim of `aim`, for a question of `qtype`.
fn packed(qtype: RecordType, records: &[Record<'static>], aim: usize) -> Vec<Vec<u8>> {
    let question = Question {
        name: name("example.com."),
        qtype,
        qclass: Class::IN,
    };
    Pack::new(
        ID,
        question,
        false,
        Some(&Edns::new(1232)),
        1232,
        0,
        records.iter(),
    )
    .with_aim(aim)
    .map(Result::unwrap)
    .collect()
}

/// An input: the octet of the mode, the serial of the client, the three octets of the limits,
/// the apex `example.com.` and each message as a frame.
fn input(mode: u8, client: u32, limits: [u8; 3], frames: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = vec![mode];
    bytes.extend(client.to_be_bytes());
    bytes.extend(ID.to_be_bytes());
    bytes.extend(limits);
    bytes.push(13);
    bytes.extend(b"\x07example\x03com\x00");
    for frame in frames {
        bytes.extend(u16::try_from(frame.len()).unwrap().to_be_bytes());
        bytes.extend(frame);
    }
    bytes
}

/// A zone of the SOA at serial 7 and five A records, two of them copies, closed by the SOA.
fn zone() -> Vec<Record<'static>> {
    let mut records = vec![soa(7)];
    records.extend((1..=3).map(|last| a("www.example.com.", last)));
    records.push(a("WWW.example.com.", 1));
    records.push(a("mail.example.com.", 1));
    records.push(soa(7));
    records
}

/// A message read and changed, then written again.
fn changed(bytes: &[u8], change: impl FnOnce(&mut Message<'_>)) -> Vec<u8> {
    let mut message = Message::parse(bytes).unwrap();
    change(&mut message);
    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    out
}

/// A message read and written again with an OPT record, padded to the block of an answer, 468
/// octets, as a primary over TLS or QUIC pads it.
fn padded(bytes: &[u8]) -> Vec<u8> {
    let mut message = Message::parse(bytes).unwrap();
    message.edns.get_or_insert_with(|| Edns::new(65_535));
    let mut out = Vec::new();
    let padding = Padding::new(NonZeroU16::new(468).unwrap(), 65_535);
    message
        .write_within_padded(&mut out, 65_535, padding)
        .unwrap();
    assert_eq!(out.len() % 468, 0);
    out
}

fn read_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let axfr = packed(RecordType::AXFR, &zone(), 60);
    let ixfr = |records: &[Record<'static>]| packed(RecordType::IXFR, records, 60);
    let lone = ixfr(&[soa(7)]);
    let mut ahead_then_zone = lone.clone();
    ahead_then_zone.extend(
        packed(RecordType::IXFR, &zone()[1..], 60)
            .into_iter()
            .map(|bytes| changed(&bytes, |message| message.questions.clear())),
    );
    let mut other_id = axfr.clone();
    other_id.insert(1, changed(&axfr[1], |message| message.id = 0x9999));
    let mut trailing = axfr.clone();
    trailing.push(axfr[1].clone());
    let mut cut = input(0, 0, [0; 3], &axfr[..2]);
    cut.extend([0x01, 0x00, 0xab]);
    let mut empty_second = axfr.clone();
    empty_second[1] = changed(&axfr[1], |message| message.answers.clear());
    let second_soa = vec![
        packed(
            RecordType::IXFR,
            &[soa(7), soa(6), a("www.example.com.", 1), soa(7)],
            16_000,
        )
        .remove(0),
    ];
    let truncated = changed(&lone[0], |message| {
        message.flags = message.flags.with_truncated(true);
    });
    let mut tsig = axfr.clone();
    tsig[1] = changed(&axfr[1], |message| {
        let mut bytes = Vec::new();
        Name::from_text("www.example.com.")
            .unwrap()
            .write(&mut bytes);
        bytes.extend(b"\x00\xfa\x00\x01\x00\x00\x00\x00\x00\x00");
        message
            .answers
            .push(Record::parse(&bytes, 0).unwrap().0.into_owned());
    });
    let mut after_end = packed(
        RecordType::AXFR,
        &[soa(7), a("www.example.com.", 1), soa(7)],
        16_000,
    );
    after_end[0] = changed(&after_end[0], |message| {
        message.answers.push(a("x.example.com.", 1))
    });
    let mut seeds = vec![
        ("axfr-in-many-messages", input(0, 0, [0; 3], &axfr)),
        (
            "axfr-in-one-message",
            input(0, 0, [0; 3], &packed(RecordType::AXFR, &zone(), 16_000)),
        ),
        ("ixfr-current-at-c", input(1, 7, [0; 3], &lone)),
        ("ixfr-current-behind", input(2, 9, [0; 3], &lone)),
        ("ixfr-udp-over-tcp", input(2, 6, [0; 3], &lone)),
        (
            "ixfr-tcp-ahead-goes-on",
            input(1, 6, [0; 3], &ahead_then_zone),
        ),
        (
            "ixfr-tcp-2-31-goes-on",
            input(1, 7u32.wrapping_add(1 << 31), [0; 3], &ahead_then_zone),
        ),
        (
            "ixfr-udp-whole",
            input(2, 6, [0; 3], &packed(RecordType::IXFR, &zone(), 16_000)),
        ),
        ("ixfr-second-soa", input(1, 5, [0; 3], &second_soa)),
        ("empty-second-message", input(0, 0, [0; 3], &empty_second)),
        ("early-end", input(0, 0, [0; 3], &axfr[..axfr.len() - 1])),
        ("cut-frame", cut),
        (
            "refused",
            input(
                0,
                0,
                [0; 3],
                &[changed(&axfr[0], |message| {
                    message.set_rcode(Rcode::REFUSED)
                })],
            ),
        ),
        ("wrong-id", input(0, 0, [0; 3], &other_id)),
        ("other-id-passed-over", input(0x80, 0, [0; 3], &other_id)),
        ("trailing-frame", input(0x80, 0, [0; 3], &trailing)),
        ("after-end", input(0, 0, [0; 3], &after_end)),
        ("small-limits", input(0, 0, [6, 3, 2], &axfr)),
        ("ixfr-udp-truncated", input(2, 6, [0; 3], &[truncated])),
        ("tsig-in-the-answer", input(0, 0, [0; 3], &tsig)),
    ];
    seeds.extend(incremental_seeds());
    seeds.extend(padded_seeds());
    seeds
}

/// The seeds of a padded stream, bit 6 of the mode, each named for the outcome it reaches. Most
/// have a twin above or here without the bit, which ends in `Empty`.
fn padded_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let axfr = packed(RecordType::AXFR, &zone(), 60);
    let ixfr = |records: &[Record<'static>]| packed(RecordType::IXFR, records, 60);
    let blank = changed(&axfr[1], |message| message.answers.clear());
    let alone = padded(&blank);
    let mut empty_second = axfr.clone();
    empty_second[1] = blank.clone();
    let mut empty_first = axfr.clone();
    empty_first[0] = padded(&changed(&axfr[0], |message| message.answers.clear()));
    let mut every: Vec<Vec<u8>> = axfr.iter().map(|bytes| padded(bytes)).collect();
    for at in (1..every.len()).rev() {
        every.insert(at, alone.clone());
    }
    let lone = ixfr(&[soa(7)]);
    let mut lone_then_zone = lone.clone();
    lone_then_zone.push(alone.clone());
    lone_then_zone.extend(
        ixfr(&zone()[1..])
            .into_iter()
            .map(|bytes| changed(&bytes, |message| message.questions.clear())),
    );
    let many = ixfr(&two_changes(soa(6)));
    let mut incremental = vec![many[0].clone()];
    for bytes in &many[1..] {
        incremental.push(alone.clone());
        incremental.push(padded(bytes));
    }
    let mut endless = vec![axfr[0].clone()];
    endless.extend(std::iter::repeat_n(alone.clone(), 5));
    let mut trailing = axfr.clone();
    trailing.push(alone.clone());
    let part = packed(
        RecordType::IXFR,
        &[soa(7), a("www.example.com.", 1)],
        16_000,
    );
    let with_empty = |change: fn(&mut Message<'_>)| {
        let mut frames = axfr.clone();
        frames.insert(1, padded(&changed(&blank, change)));
        frames
    };
    let authority = with_empty(|message| {
        let rdata = RData::Ns(name("ns.example.com."));
        let ns = Record::new(
            name("example.com."),
            Class::IN,
            Ttl::new(300).unwrap(),
            rdata,
        );
        message.authorities = vec![ns];
    });
    let other_class = with_empty(|message| {
        message.questions = vec![Question {
            name: name("example.com."),
            qtype: RecordType::AXFR,
            qclass: Class::CH,
        }];
    });
    vec![
        (
            "padded-empty-second-message",
            input(0x40, 0, [0; 3], &empty_second),
        ),
        (
            "padded-empty-first-message",
            input(0x40, 0, [0; 3], &empty_first),
        ),
        ("padded-every-message", input(0x40, 0, [0; 3], &every)),
        ("plain-padding-alone", input(0, 0, [0; 3], &every)),
        (
            "ixfr-padded-after-lone-soa",
            input(0x41, 6, [0; 3], &lone_then_zone),
        ),
        (
            "ixfr-plain-after-lone-soa",
            input(1, 6, [0; 3], &lone_then_zone),
        ),
        (
            "ixfr-padded-incremental",
            input(0x41, 5, [0; 3], &incremental),
        ),
        (
            "ixfr-plain-incremental-padded",
            input(1, 5, [0; 3], &incremental),
        ),
        (
            "padded-empty-messages-bound",
            input(0x40, 0, [0, 4, 0], &endless),
        ),
        (
            "padded-empty-octets-bound",
            input(0x40, 0, [0, 0, 3], &endless),
        ),
        ("ixfr-udp-padded-unfinished", input(0x42, 6, [0; 3], &part)),
        ("padded-trailing-empty", input(0xc0, 0, [0; 3], &trailing)),
        ("padded-empty-authority", input(0x40, 0, [0; 3], &authority)),
        (
            "padded-empty-other-class",
            input(0x40, 0, [0; 3], &other_class),
        ),
    ]
}

fn www(last: u8) -> Record<'static> {
    a("www.example.com.", last)
}

fn but(mut record: Record<'static>, change: impl FnOnce(&mut Record<'static>)) -> Record<'static> {
    change(&mut record);
    record
}

/// Two differences from 5 to 7, with `boundary` as the older SOA of the second one.
fn two_changes(boundary: Record<'static>) -> Vec<Record<'static>> {
    let mut records = vec![soa(7), soa(5), www(1), soa(6), www(2)];
    records.extend([boundary, www(3), soa(7), www(4), soa(7)]);
    records
}

/// The seeds of the incremental form, each named for the outcome it reaches.
fn incremental_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let ixfr = |records: &[Record<'static>], aim: usize| packed(RecordType::IXFR, records, aim);
    let whole = two_changes(soa(6));
    let one = ixfr(&whole, 16_000);
    let many = ixfr(&whole, 60);
    let ttl = |record: Record<'static>| but(record, |record| record.ttl = Ttl::new(60).unwrap());
    let capitals = |serial: u32| {
        but(soa(serial), |record| {
            if let RData::Soa(data) = &mut record.rdata {
                data.mname = name("NS.EXAMPLE.COM.");
            }
        })
    };
    let owner_case = |serial: u32| but(soa(serial), |record| record.name = name("EXAMPLE.com."));
    let mut by_owner = two_changes(owner_case(6));
    by_owner[7] = owner_case(7);
    by_owner[9] = owner_case(7);
    let host = |text: &str| afsdb("www.example.com.", text);
    let long_dnames = [
        soa(7),
        soa(6),
        long_dname(b'a'),
        long_dname(b'A'),
        soa(7),
        soa(7),
    ];
    let afsdb_copies = [
        soa(7),
        soa(6),
        host("afs.example.net."),
        host("AFS.Example.NET."),
        soa(7),
        host("db.example.net."),
        soa(7),
    ];
    let start = u32::MAX - 1;
    let mut wrap = vec![soa(3), soa(start), www(1), soa(1), soa(1)];
    wrap.extend([www(2), soa(3), soa(3)]);
    let top = (1 << 31) - 1;
    let looping = [
        soa(top),
        soa(0),
        soa(1 << 30),
        soa(1 << 30),
        soa((1 << 31) + (1 << 29)),
    ];
    let mut after = whole.clone();
    after.push(www(9));
    let mut empty = many.clone();
    empty.insert(2, changed(&many[2], |message| message.answers.clear()));
    let mut copy = ttl(www(1));
    copy.name = name("WWW.example.com.");
    let copies = [soa(7), soa(6), www(1), copy, soa(7), www(1), soa(7)];
    vec![
        ("ixfr-incremental", input(1, 5, [0; 3], &one)),
        ("ixfr-incremental-many", input(1, 5, [0; 3], &many)),
        (
            "ixfr-condensed",
            input(
                1,
                5,
                [0; 3],
                &ixfr(&[soa(7), soa(5), www(1), soa(7), www(2), soa(7)], 60),
            ),
        ),
        ("ixfr-incremental-udp", input(2, 5, [0; 3], &one)),
        (
            "ixfr-incremental-udp-cut",
            input(2, 5, [0; 3], &ixfr(&whole[..9], 16_000)),
        ),
        (
            "ixfr-across-wrap",
            input(1, start, [0; 3], &ixfr(&wrap, 16_000)),
        ),
        (
            "ixfr-at-c-not-behind",
            input(1, 7, [0; 3], &ixfr(&[soa(7), ttl(soa(7)), soa(7)], 16_000)),
        ),
        (
            "ixfr-one-soa-at-c",
            input(1, 7, [0; 3], &ixfr(&[soa(7), soa(7)], 16_000)),
        ),
        (
            "ixfr-boundary-ttl",
            input(1, 5, [0; 3], &ixfr(&two_changes(ttl(soa(6))), 16_000)),
        ),
        (
            "ixfr-boundary-case",
            input(1, 5, [0; 3], &ixfr(&two_changes(capitals(6)), 16_000)),
        ),
        (
            "ixfr-past-z",
            input(1, 5, [0; 3], &ixfr(&[soa(7), soa(5), soa(8)], 16_000)),
        ),
        ("ixfr-loop", input(1, 0, [0; 3], &ixfr(&looping, 16_000))),
        (
            "ixfr-newer-at-z-differs",
            input(
                1,
                6,
                [0; 3],
                &ixfr(&[soa(7), soa(6), capitals(7), soa(7)], 16_000),
            ),
        ),
        (
            "ixfr-closing-differs",
            input(
                1,
                6,
                [0; 3],
                &ixfr(&[soa(7), soa(6), soa(7), ttl(soa(7))], 16_000),
            ),
        ),
        (
            "ixfr-closes-early",
            input(
                1,
                5,
                [0; 3],
                &ixfr(
                    &whole[..5]
                        .iter()
                        .cloned()
                        .chain([soa(7)])
                        .collect::<Vec<_>>(),
                    16_000,
                ),
            ),
        ),
        (
            "ixfr-after-closing",
            input(1, 5, [0; 3], &ixfr(&after, 16_000)),
        ),
        (
            "ixfr-incremental-early-end",
            input(1, 5, [0; 3], &many[..many.len() - 1]),
        ),
        (
            "ixfr-incremental-empty-message",
            input(1, 5, [0; 3], &empty),
        ),
        (
            "ixfr-incremental-small-limits",
            input(1, 5, [9, 0, 0], &one),
        ),
        (
            "ixfr-copies-in-a-list",
            input(1, 6, [0; 3], &ixfr(&copies, 16_000)),
        ),
        (
            "ixfr-owner-case",
            input(1, 5, [0; 3], &ixfr(&by_owner, 16_000)),
        ),
        (
            "ixfr-afsdb-copies",
            input(1, 6, [0; 3], &ixfr(&afsdb_copies, 16_000)),
        ),
        (
            "ixfr-long-dname-case",
            input(1, 6, [0; 3], &ixfr(&long_dnames, 16_000)),
        ),
    ]
}

/// An opaque DNAME at `www.example.com.` whose data is a name of 257 octets of `letter`, which is no
/// name, so the reader keeps it as it arrived.
fn long_dname(letter: u8) -> Record<'static> {
    let mut data = Vec::new();
    for _ in 0..4 {
        data.push(63);
        data.extend(std::iter::repeat_n(letter, 63));
    }
    data.push(0);
    let mut wire = Vec::new();
    name("www.example.com.").write(&mut wire);
    wire.extend_from_slice(&[0, 39, 0, 1, 0, 0, 1, 44]);
    wire.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    wire.extend_from_slice(&data);
    Record::parse(&wire, 0).unwrap().0.into_owned()
}

/// An AFSDB record of `owner` (RFC 1183), which this crate holds as opaque data: a subtype, then
/// the host `host`, whose case folds in the canonical form.
fn afsdb(owner: &str, host: &str) -> Record<'static> {
    let mut data = vec![0, 1];
    name(host).write(&mut data);
    let rdata = RData::Unknown(crate::UnknownRdata::new(RecordType::new(18), &data).unwrap());
    Record::new(name(owner), Class::IN, Ttl::new(300).unwrap(), rdata).into_owned()
}

/// What the reader gave for a seed, and whether a frame trailed.
fn seen(label: &str) -> Seen {
    let (_, bytes) = read_seeds().into_iter().find(|(l, _)| *l == label).unwrap();
    harness(&Input::read(&bytes).unwrap()).0
}

/// The seeds of `transfer_read`, which each pass through it:
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds`.
#[test]
fn seeds_for_the_transfer_read_target() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/transfer_read");
    let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
    if write {
        std::fs::create_dir_all(&dir).unwrap();
    }
    for (label, bytes) in read_seeds() {
        assert_eq!(transfer_read_for_fuzzing(&bytes), Ok(()), "{label}");
        let path = dir.join(label);
        if write {
            std::fs::write(&path, &bytes).unwrap();
        }
        assert!(
            std::fs::read(&path).unwrap_or_default() == bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds"
        );
    }
}

/// Every seed and every regression of `transfer_read` passes the target. The replay is here and
/// not in `tests/regressions.rs`, because the driver is private to the crate outside fuzz builds.
#[test]
fn every_transfer_read_input_passes() {
    let mut count = 0;
    for (path, bytes) in super::super::inputs("transfer_read") {
        assert_eq!(
            transfer_read_for_fuzzing(&bytes),
            Ok(()),
            "{}",
            path.display()
        );
        count += 1;
    }
    assert!(count >= read_seeds().len(), "only {count} inputs");
}

/// Each seed reaches the form or the error it is named for, so the seeds cover each mode and
/// form, each end of a stream, and the harness passing over a frame of another ID or reporting a
/// frame after the end.
#[test]
fn the_seeds_reach_each_form_and_each_end() {
    let whole = |label: &str| matches!(seen(label).outcome, Ok(Transferred::Whole { .. }));
    let error = |label: &str| seen(label).outcome.err();
    for label in [
        "axfr-in-many-messages",
        "axfr-in-one-message",
        "ixfr-tcp-ahead-goes-on",
        "ixfr-tcp-2-31-goes-on",
        "ixfr-udp-whole",
        "other-id-passed-over",
    ] {
        assert!(whole(label), "{label}: {:?}", seen(label));
        assert!(!seen(label).trailing, "{label}");
    }
    for label in ["ixfr-current-at-c", "ixfr-current-behind"] {
        assert!(
            matches!(seen(label).outcome, Ok(Transferred::Current { .. })),
            "{label}"
        );
    }
    assert!(matches!(
        seen("ixfr-udp-over-tcp").outcome,
        Ok(Transferred::OverTcp { .. })
    ));
    assert_eq!(error("ixfr-second-soa"), Some(TransferError::Sequence));
    assert_eq!(error("empty-second-message"), Some(TransferError::Empty));
    assert_eq!(error("early-end"), Some(TransferError::Unfinished));
    assert_eq!(error("cut-frame"), Some(TransferError::Unfinished));
    assert_eq!(error("refused"), Some(TransferError::Rcode(Rcode::REFUSED)));
    assert_eq!(
        error("wrong-id"),
        Some(TransferError::WrongId {
            expected: ID,
            got: 0x9999
        })
    );
    assert_eq!(error("after-end"), Some(TransferError::AfterEnd));
    assert!(matches!(
        error("small-limits"),
        Some(TransferError::TooLarge(_))
    ));
    assert_eq!(error("ixfr-udp-truncated"), Some(TransferError::Truncated));
    let tsig = Some(TransferError::NotData(RecordType::new(250)));
    assert_eq!(error("tsig-in-the-answer"), tsig);
    for label in [
        "ixfr-incremental",
        "ixfr-incremental-many",
        "ixfr-condensed",
        "ixfr-incremental-udp",
        "ixfr-across-wrap",
        "ixfr-copies-in-a-list",
        "ixfr-owner-case",
        "ixfr-afsdb-copies",
        "ixfr-long-dname-case",
    ] {
        assert!(
            matches!(seen(label).outcome, Ok(Transferred::Incremental { .. })),
            "{label}: {:?}",
            seen(label)
        );
    }
    assert!(matches!(
        seen("ixfr-one-soa-at-c").outcome,
        Ok(Transferred::Whole { ref records, .. }) if records.is_empty()
    ));
    for (label, expected) in [
        ("ixfr-incremental-udp-cut", TransferError::Unfinished),
        ("ixfr-at-c-not-behind", TransferError::SerialOrder),
        ("ixfr-boundary-ttl", TransferError::Sequence),
        ("ixfr-boundary-case", TransferError::Sequence),
        ("ixfr-past-z", TransferError::SerialOrder),
        ("ixfr-loop", TransferError::SerialOrder),
        ("ixfr-newer-at-z-differs", TransferError::SoaMismatch),
        ("ixfr-closing-differs", TransferError::SoaMismatch),
        ("ixfr-closes-early", TransferError::Sequence),
        ("ixfr-after-closing", TransferError::AfterEnd),
        ("ixfr-incremental-early-end", TransferError::Unfinished),
        ("ixfr-incremental-empty-message", TransferError::Empty),
        (
            "ixfr-incremental-small-limits",
            TransferError::TooLarge(Bound::Records),
        ),
    ] {
        assert_eq!(error(label), Some(expected), "{label}");
    }
    let trailing = seen("trailing-frame");
    assert!(
        trailing.trailing && trailing.outcome.is_ok(),
        "{trailing:?}"
    );
    the_padded_seeds_reach_each_form_and_each_end();
}

/// The part of the test above for the seeds of a padded stream.
fn the_padded_seeds_reach_each_form_and_each_end() {
    let error = |label: &str| seen(label).outcome.err();
    for label in [
        "padded-empty-second-message",
        "padded-every-message",
        "ixfr-padded-after-lone-soa",
    ] {
        assert!(
            matches!(seen(label).outcome, Ok(Transferred::Whole { .. })),
            "{label}: {:?}",
            seen(label)
        );
    }
    assert!(matches!(
        seen("ixfr-padded-incremental").outcome,
        Ok(Transferred::Incremental { ref differences, .. }) if differences.len() == 2
    ));
    for (label, expected) in [
        ("padded-empty-first-message", TransferError::FirstNotSoa),
        ("plain-padding-alone", TransferError::Empty),
        ("ixfr-plain-after-lone-soa", TransferError::Empty),
        ("ixfr-plain-incremental-padded", TransferError::Empty),
        (
            "padded-empty-messages-bound",
            TransferError::TooLarge(Bound::Messages),
        ),
        (
            "padded-empty-octets-bound",
            TransferError::TooLarge(Bound::Octets),
        ),
        ("ixfr-udp-padded-unfinished", TransferError::Unfinished),
        ("padded-empty-authority", TransferError::Authority),
        ("padded-empty-other-class", TransferError::Question),
    ] {
        assert_eq!(error(label), Some(expected), "{label}");
    }
    let trailing = seen("padded-trailing-empty");
    assert!(
        trailing.trailing && matches!(trailing.outcome, Ok(Transferred::Whole { .. })),
        "{trailing:?}"
    );
}

/// The duplicate check of the target, built apart from the key of the reader: an owner in another
/// case is the same record, and so is an NS whose target differs in case alone, because NS folds.
/// An NSEC whose next name differs in case is not, because NSEC keeps its case (RFC 6840 section
/// 5.1). Other data, and another owner, are other records.
#[test]
fn the_duplicate_check_of_the_target() {
    let ns = |owner: &str, target: &str| {
        let rdata = RData::Ns(name(target));
        Record::new(name(owner), Class::IN, Ttl::new(300).unwrap(), rdata)
    };
    let nsec = |next: &str| {
        let bitmap = crate::TypeBitmap::new(b"\x00\x01\x40".to_vec()).unwrap();
        let rdata = RData::Nsec(crate::Nsec {
            next_domain_name: name(next),
            type_bit_maps: bitmap,
        });
        Record::new(
            name("a.example.com."),
            Class::IN,
            Ttl::new(300).unwrap(),
            rdata,
        )
    };
    assert!(twice(&[a("www.example.com.", 1), a("WWW.example.com.", 1)]));
    assert!(twice(&[
        ns("example.com.", "ns.example.com."),
        ns("example.com.", "NS.example.com.")
    ]));
    assert!(!twice(&[nsec("b.example.com."), nsec("B.example.com.")]));
    assert!(!twice(&[
        a("www.example.com.", 1),
        a("www.example.com.", 2)
    ]));
    assert!(!twice(&[
        a("www.example.com.", 1),
        a("mail.example.com.", 1)
    ]));
    assert!(twice(&[
        afsdb("www.example.com.", "afs.example.net."),
        afsdb("www.example.com.", "AFS.Example.NET.")
    ]));
    assert!(!twice(&[
        afsdb("www.example.com.", "afs.example.net."),
        afsdb("www.example.com.", "db.example.net.")
    ]));
}

/// The layouts of the opaque types whose names fold, each walked by the target itself: the names
/// fold, and the octets around them do not. A payload that does not follow its layout has none.
#[test]
fn the_target_folds_the_names_of_each_opaque_layout() {
    let wire = |text: &str| {
        let mut out = Vec::new();
        name(text).write(&mut out);
        out
    };
    let host = wire("AFS.Example.NET.");
    let low = wire("afs.example.net.");
    let with = |head: &[u8], names: &[&[u8]], tail: &[u8]| {
        [head.to_vec(), names.concat(), tail.to_vec()].concat()
    };
    for rtype in [18, 21, 36] {
        let data = with(b"\x00A", &[&host], b"");
        assert_eq!(
            folded(rtype, &data),
            Some(with(b"\x00A", &[&low], b"")),
            "{rtype}"
        );
    }
    let px = with(b"\x00A", &[&host, &host], b"");
    assert_eq!(folded(26, &px), Some(with(b"\x00A", &[&low, &low], b"")));
    let sig = with(&[b'K'; 18], &[&host], b"SIG");
    assert_eq!(folded(24, &sig), Some(with(&[b'K'; 18], &[&low], b"SIG")));
    let nxt = with(b"", &[&host], b"\x40Z");
    assert_eq!(folded(30, &nxt), Some(with(b"", &[&low], b"\x40Z")));
    assert_eq!(folded(39, &host), Some(low.clone()));
    let a6 = with(
        &[64, b'A', b'B', b'C', b'D', b'E', b'F', b'G', b'H'],
        &[&host],
        b"",
    );
    let a6_low = with(
        &[64, b'A', b'B', b'C', b'D', b'E', b'F', b'G', b'H'],
        &[&low],
        b"",
    );
    assert_eq!(folded(38, &a6), Some(a6_low));
    assert_eq!(folded(38, &[0; 17]), Some(vec![0; 17]));
    assert_eq!(folded(18, &with(b"\x00A", &[&host], b"X")), None);
    assert_eq!(folded(1, &host), None);
}

/// The duplicate check of the target finds two copies of an opaque record whose names differ in
/// case alone, for each layout that folds: AFSDB (TYPE18), RT, SIG, PX, NXT, KX and A6 (RFC 4034
/// section 6.2, RFC 3597 section 7). Another name in the same layout is another record. The
/// controls are an NSEC whose next name differs in case, which keeps its case (RFC 6840 section
/// 5.1), and an opaque type of no such layout, which compares octet for octet. Two copies that
/// differ in the case of an octet outside the names are two records. Breaks: drop the arm of A6
/// (38) from `folded`; fold the whole data in `one_record`.
#[test]
fn the_duplicate_check_folds_each_opaque_layout() {
    let wire = |text: &str| {
        let mut out = Vec::new();
        name(text).write(&mut out);
        out
    };
    let opaque = |rtype: u16, data: &[u8]| {
        let rdata = RData::Unknown(crate::UnknownRdata::new(RecordType::new(rtype), data).unwrap());
        Record::new(
            name("www.example.com."),
            Class::IN,
            Ttl::new(300).unwrap(),
            rdata,
        )
        .into_owned()
    };
    // Each layout holds a letter outside its names, in capitals, so a fold of the whole data shows.
    let a6_head = [64, 0x20, 0x01, 0x0d, 0x41, 0, 0, 0, 1];
    let layouts: [(u16, &[u8], usize, &[u8]); 7] = [
        (18, b"\x00A", 1, b""),
        (21, b"\x00A", 1, b""),
        (24, &[b'K'; 18], 1, b"SIG"),
        (26, b"\x00A", 2, b""),
        (30, b"", 1, b"\x40Z"),
        (36, b"\x00A", 1, b""),
        (38, &a6_head, 1, b""),
    ];
    for (rtype, head, names, tail) in layouts {
        let around = |head: &[u8], host: &str, tail: &[u8]| {
            let data = [head, &wire(host).repeat(names), tail].concat();
            opaque(rtype, &data)
        };
        let with = |host: &str| around(head, host, tail);
        let low = with("afs.example.net.");
        assert!(twice(&[low.clone(), with("AFS.Example.NET.")]), "{rtype}");
        assert!(!twice(&[low.clone(), with("db.example.net.")]), "{rtype}");
        let (head_low, tail_low) = (head.to_ascii_lowercase(), tail.to_ascii_lowercase());
        assert!((head_low.as_slice(), tail_low.as_slice()) != (head, tail));
        let other_octets = around(&head_low, "afs.example.net.", &tail_low);
        assert!(!twice(&[low, other_octets]), "{rtype}");
    }
    let nsec = |next: &str| {
        let bitmap = crate::TypeBitmap::new(b"\x00\x01\x40".to_vec()).unwrap();
        let rdata = RData::Nsec(crate::Nsec {
            next_domain_name: name(next),
            type_bit_maps: bitmap,
        });
        Record::new(
            name("www.example.com."),
            Class::IN,
            Ttl::new(300).unwrap(),
            rdata,
        )
    };
    assert!(!twice(&[nsec("b.example.com."), nsec("B.example.com.")]));
    let private = |host: &str| opaque(65_280, &[b"\x00\x01".as_slice(), &wire(host)].concat());
    assert!(!twice(&[
        private("afs.example.net."),
        private("AFS.Example.NET.")
    ]));
}

/// `check_done` holds the question of each message on its own: one question of the apex, class IN
/// and the type of the mode in the first, none or that one in a later one. A first question of
/// type A fails it, and so does a second question in a later message. The control is the apex in
/// capitals, which passes.
#[test]
fn check_done_holds_the_question_of_each_message() {
    let (_, bytes) = read_seeds()
        .into_iter()
        .find(|(l, _)| *l == "axfr-in-many-messages")
        .unwrap();
    let input = Input::read(&bytes).unwrap();
    let (seen, fed) = harness(&input);
    let done = seen.outcome.unwrap();
    assert_eq!(check_done(&input, &fed.frames, &done), Ok(()));
    let with = |at: usize, change: fn(&mut Message<'_>)| {
        let mut frames: Vec<Vec<u8>> = fed.frames.iter().map(|frame| frame.to_vec()).collect();
        frames[at] = changed(&frames[at], change);
        check_done(
            &input,
            &frames.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            &done,
        )
    };
    assert!(with(0, |message| message.questions[0].qtype = RecordType::A).is_err());
    let twice_asked = |message: &mut Message<'_>| {
        let question = Question {
            name: Name::from_text("example.com.").unwrap(),
            qtype: RecordType::AXFR,
            qclass: Class::IN,
        };
        message.questions = vec![question.clone(), question];
    };
    assert!(with(1, twice_asked).is_err());
    let capitals = |message: &mut Message<'_>| {
        message.questions[0].name = Name::from_text("EXAMPLE.COM.").unwrap();
    };
    assert_eq!(with(0, capitals), Ok(()));
}

/// The comparison of the reader with the model fails where the reader gives another outcome for the
/// same frames. The control is what the reader gave, which agrees.
#[test]
fn a_reader_that_differs_from_the_model_is_reported() {
    for label in ["axfr-in-many-messages", "ixfr-current-at-c", "wrong-id"] {
        let (_, bytes) = read_seeds().into_iter().find(|(l, _)| *l == label).unwrap();
        let input = Input::read(&bytes).unwrap();
        let (seen, fed) = harness(&input);
        assert_eq!(agrees(&input, &seen, &fed), Ok(()), "{label}");
        let wrong = Seen {
            outcome: Err(TransferError::Empty),
            trailing: seen.trailing,
        };
        assert!(agrees(&input, &wrong, &fed).is_err(), "{label}");
    }
}

/// A harness that feeds one more frame than the reader took is reported: the model ends at the
/// frame of the end, one before the last fed. The control is the frames the harness fed.
#[test]
fn a_harness_that_feeds_one_more_frame_is_reported() {
    let (_, bytes) = read_seeds()
        .into_iter()
        .find(|(l, _)| *l == "trailing-frame")
        .unwrap();
    let input = Input::read(&bytes).unwrap();
    let (seen, fed) = harness(&input);
    assert!(seen.trailing);
    assert_eq!(agrees(&input, &seen, &fed), Ok(()));
    let mut frames = fed.frames.clone();
    frames.push(input.frames[input.frames.len() - 1]);
    let more = Fed {
        frames,
        last: fed.last,
        finished: false,
    };
    assert!(agrees(&input, &seen, &more).is_err());
}

/// `check_done` holds each rule of an incremental answer on its own. The control is the Done of the
/// seed, which passes. A boundary that differs in its TTL, a difference left out, a list without one
/// of its records, and a client other than the start of the first difference each fail.
#[test]
fn check_done_holds_each_incremental_rule() {
    let (_, bytes) = read_seeds()
        .into_iter()
        .find(|(l, _)| *l == "ixfr-incremental")
        .unwrap();
    let input = Input::read(&bytes).unwrap();
    let (seen, fed) = harness(&input);
    let done = seen.outcome.unwrap();
    assert_eq!(check_done(&input, &fed.frames, &done), Ok(()));
    let difference = |older: Record<'static>, newer: Record<'static>, deleted, added| {
        Difference::new(older, newer, deleted, added).unwrap()
    };
    let mut ttl6 = soa(6);
    ttl6.ttl = Ttl::new(60).unwrap();
    let forged = [
        vec![
            difference(soa(5), ttl6.clone(), vec![www(1)], vec![www(2)]),
            difference(soa(6), soa(7), vec![www(3)], vec![www(4)]),
        ],
        vec![difference(soa(6), soa(7), vec![www(3)], vec![www(4)])],
        vec![
            difference(soa(5), soa(6), vec![www(1)], vec![www(2)]),
            difference(soa(6), soa(7), vec![], vec![www(4)]),
        ],
    ];
    for differences in forged {
        let done = Transferred::Incremental {
            soa: soa(7),
            differences,
        };
        assert!(check_done(&input, &fed.frames, &done).is_err(), "{done:?}");
    }
    let shifted = Input {
        mode: Mode::Ixfr {
            serial: crate::Serial::new(4),
            datagram: false,
        },
        ..input
    };
    assert!(check_done(&shifted, &fed.frames, &done).is_err());
}

/// The comparison with the model reads each record of each difference in its case. The control is
/// what the reader gave; the same differences with one added record in capitals fail.
#[test]
fn a_reader_that_differs_in_the_case_of_a_difference_is_reported() {
    let (_, bytes) = read_seeds()
        .into_iter()
        .find(|(l, _)| *l == "ixfr-incremental")
        .unwrap();
    let input = Input::read(&bytes).unwrap();
    let (seen, fed) = harness(&input);
    assert_eq!(agrees(&input, &seen, &fed), Ok(()));
    let Ok(Transferred::Incremental { soa, differences }) = &seen.outcome else {
        unreachable!()
    };
    let mut capitals = www(2);
    capitals.name = name("WWW.EXAMPLE.COM.");
    let first = &differences[0];
    let changed = Difference::new(
        first.older().clone(),
        first.newer().clone(),
        first.deleted().to_vec(),
        vec![capitals],
    )
    .unwrap();
    let wrong = Seen {
        outcome: Ok(Transferred::Incremental {
            soa: soa.clone(),
            differences: vec![changed, differences[1].clone()],
        }),
        trailing: seen.trailing,
    };
    assert!(agrees(&input, &wrong, &fed).is_err());
}

/// A name of more than 255 octets is no name, so the target keeps data that holds one as it is, as
/// the canonical form of the crate does, in a DNAME and in an A6. Two such payloads that differ in
/// case alone are then two records. The control is a name of exactly 255 octets, which folds, and
/// whose copies in another case are one record.
#[test]
fn a_name_past_255_octets_does_not_fold() {
    let name_of = |last: usize, letter: u8| {
        let mut wire = Vec::new();
        for len in [63, 63, 63, last] {
            wire.push(u8::try_from(len).unwrap());
            wire.extend(std::iter::repeat_n(letter, len));
        }
        wire.push(0);
        wire
    };
    let (long, long_upper) = (name_of(63, b'a'), name_of(63, b'A'));
    let (most, most_upper) = (name_of(61, b'a'), name_of(61, b'A'));
    assert_eq!((long.len(), most.len()), (257, Name::MAX_WIRE));
    assert_eq!(folded(39, &long_upper), None);
    assert_eq!(folded(39, &most_upper), Some(most.clone()));
    let a6 = |name: &[u8]| [&[64, 1, 2, 3, 4, 5, 6, 7, 8][..], name].concat();
    assert_eq!(folded(38, &a6(&long_upper)), None);
    assert_eq!(folded(38, &a6(&most_upper)), Some(a6(&most)));
    // Records of the network: a DNAME whose data is no name stays opaque.
    let record = |rtype: u16, data: &[u8]| {
        let mut wire = Vec::new();
        name("x.example.com.").write(&mut wire);
        wire.extend_from_slice(&rtype.to_be_bytes());
        wire.extend_from_slice(&[0, 1, 0, 0, 1, 44]);
        wire.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(data);
        Record::parse(&wire, 0).unwrap().0.into_owned()
    };
    for rtype in [39, 38] {
        let wrap = |name: &[u8]| if rtype == 38 { a6(name) } else { name.to_vec() };
        let (one, other) = (
            record(rtype, &wrap(&long)),
            record(rtype, &wrap(&long_upper)),
        );
        assert!(matches!(one.rdata, RData::Unknown(_)), "{rtype}");
        assert!(!one_record(&one, &other), "{rtype} past 255");
        let (one, other) = (
            record(rtype, &wrap(&most)),
            record(rtype, &wrap(&most_upper)),
        );
        assert!(one_record(&one, &other), "{rtype} at 255");
    }
}

/// Through the reader, two opaque DNAME records whose data differ in case alone, and is no name
/// because it passes 255 octets, stay two records of the deleted list, and the target agrees.
#[test]
fn copies_of_a_name_past_255_octets_stay_two_records() {
    let Ok(Transferred::Incremental { differences, .. }) = seen("ixfr-long-dname-case").outcome
    else {
        unreachable!()
    };
    assert_eq!(differences[0].deleted().len(), 2);
}

/// `check_done` holds on its own that a message with no answer record comes only after the first
/// message of a padded stream. The control is the padded input, which passes; the same frames read
/// as a plain stream fail.
#[test]
fn check_done_holds_where_an_empty_message_may_come() {
    let (_, bytes) = read_seeds()
        .into_iter()
        .find(|(l, _)| *l == "padded-every-message")
        .unwrap();
    let input = Input::read(&bytes).unwrap();
    let (seen, fed) = harness(&input);
    let done = seen.outcome.unwrap();
    assert_eq!(check_done(&input, &fed.frames, &done), Ok(()));
    let plain = Input {
        padded: false,
        ..input
    };
    assert!(check_done(&plain, &fed.frames, &done).is_err());
}

/// `same_without_empties` replays a padded stream without its empty messages through a plain
/// reader. The control is the `Done` of the seed, which the replay gives again. A `Done` with one
/// record fewer, and one of another form, each fail.
#[test]
fn the_replay_without_empty_messages_can_fail() {
    for label in ["padded-every-message", "ixfr-padded-incremental"] {
        let (_, bytes) = read_seeds().into_iter().find(|(l, _)| *l == label).unwrap();
        let input = Input::read(&bytes).unwrap();
        let (seen, fed) = harness(&input);
        let done = seen.outcome.unwrap();
        assert_eq!(
            same_without_empties(&input, &fed.frames, &done),
            Ok(()),
            "{label}"
        );
        let forged = match &done {
            Transferred::Whole { soa, records } => Transferred::Whole {
                soa: soa.clone(),
                records: records[1..].to_vec(),
            },
            Transferred::Incremental { soa, .. } => Transferred::Whole {
                soa: soa.clone(),
                records: Vec::new(),
            },
            other => panic!("{label}: {other:?}"),
        };
        assert!(
            same_without_empties(&input, &fed.frames, &forged).is_err(),
            "{label}"
        );
    }
}
