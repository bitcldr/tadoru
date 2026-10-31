use super::*;
use crate::transfer::Pack;
use crate::{Class, Edns, Question, Rcode, Soa, Ttl};
use std::net::Ipv4Addr;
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
        serial,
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
    vec![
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
        ("ixfr-second-soa", input(1, 6, [0; 3], &second_soa)),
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
    ]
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
    let trailing = seen("trailing-frame");
    assert!(
        trailing.trailing && trailing.outcome.is_ok(),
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
