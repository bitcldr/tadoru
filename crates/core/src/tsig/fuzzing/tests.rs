//! The seeds of `tsig_stream`, the replay of its inputs, the outcome that each seed reaches, and
//! the times of the oracle.

use std::path::{Path, PathBuf};

use super::{
    Case, Change, LETTERS, Message, Outcome, Record, check, check_times, hundredth, made,
    outcome_of, tsig_stream_for_fuzzing,
};
use crate::tsig::ReplyFault;
use crate::tsig::asked::tests::layout;

/// The octets of `case`, as [`Case::read`] reads them back.
fn encode(case: &Case) -> Vec<u8> {
    let pair = |value: i64| u16::try_from(value).unwrap().to_be_bytes();
    let mut data = vec![
        u8::try_from(case.algorithm).unwrap(),
        u8::try_from(case.key_name).unwrap(),
    ];
    data.extend_from_slice(&case.id.to_be_bytes());
    data.extend_from_slice(&case.request_time.to_be_bytes());
    data.extend_from_slice(&pair(case.judge_offset + 300));
    data.push(u8::try_from(case.messages.len() - 1).unwrap());
    for message in &case.messages {
        data.push(u8::from(message.unsigned) | u8::try_from(message.records.len() << 1).unwrap());
        data.extend_from_slice(&pair(message.step + 600));
        data.extend_from_slice(&pair(message.offset + 300));
        for record in &message.records {
            match &record.owner {
                None => data.push(0),
                Some(labels) => {
                    data.push(1 | u8::try_from((labels.len() - 1) << 1).unwrap());
                    for label in labels {
                        data.push(u8::try_from(label.len() - 1).unwrap());
                        for octet in label {
                            let index = LETTERS.iter().position(|letter| letter == octet).unwrap();
                            data.push(u8::try_from(index).unwrap());
                        }
                    }
                }
            }
            data.push(record.kind);
            data.push(u8::try_from(record.data.len()).unwrap());
            data.extend_from_slice(&record.data);
        }
    }
    match case.change {
        None => data.push(0),
        Some(change) => {
            data.push(1);
            data.push(u8::try_from(change.message).unwrap());
            data.extend_from_slice(&u16::try_from(change.at).unwrap().to_be_bytes());
            data.push(change.mask);
        }
    }
    data
}

fn pointer_record() -> Record {
    Record {
        owner: None,
        kind: 1,
        data: vec![192, 0, 2, 1],
    }
}

fn full_record() -> Record {
    Record {
        owner: Some(vec![b"www".to_vec(), b"zone9".to_vec()]),
        kind: 16,
        data: b"\x05hello".to_vec(),
    }
}

fn message(unsigned: bool) -> Message {
    Message {
        unsigned,
        step: 1,
        offset: 0,
        records: vec![pointer_record(), full_record()],
    }
}

/// Three messages of `key.test.` and `hmac-sha256`, all signed.
fn three() -> Case {
    Case {
        algorithm: 3,
        key_name: 0,
        id: 0x2A2A,
        request_time: 100,
        judge_offset: 0,
        messages: vec![message(false), message(false), message(false)],
        change: None,
    }
}

/// `case` with one change at `at` of message `message`, where `at` comes from the stream made.
fn changed(case: Case, message: usize, at: impl Fn(&[u8]) -> usize, mask: u8) -> Case {
    let wires = made(&case).unwrap().wires;
    let at = at(&wires[message]);
    Case {
        change: Some(Change { message, at, mask }),
        ..case
    }
}

/// What a seed must reach: a stream that checks, or the first fault and its message.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Reach {
    Passes,
    Fails(usize, ReplyFault),
}

fn seeds() -> Vec<(&'static str, Case, Reach)> {
    let legacy = Case {
        messages: vec![message(false), message(true), message(false)],
        ..three()
    };
    let run = |unsigned: usize, count: usize| Case {
        messages: (0..count)
            .map(|index| Message {
                unsigned: (1..=unsigned).contains(&index),
                step: 0,
                offset: 0,
                records: if index % 7 == 0 {
                    vec![pointer_record()]
                } else {
                    Vec::new()
                },
            })
            .collect(),
        ..three()
    };
    let pointer = Case {
        key_name: 1,
        ..three()
    };
    let mut clock_back = three();
    clock_back.messages[1].step = -500;
    let mut fudge_edge = three();
    fudge_edge.messages[0].offset = 300;
    fudge_edge.messages[1].offset = -300;
    fudge_edge.messages[2].offset = 300;
    fudge_edge.judge_offset = -300;
    vec![
        ("signed_three", three(), Reach::Passes),
        ("legacy_one", legacy.clone(), Reach::Passes),
        (
            "legacy_changed",
            changed(legacy, 1, |wire| wire.len() - 1, 0x01),
            Reach::Fails(2, ReplyFault::Mac),
        ),
        ("run_99", run(99, 101), Reach::Passes),
        (
            "run_100",
            run(100, 102),
            Reach::Fails(100, ReplyFault::Unsigned),
        ),
        (
            "run_100_changed_after",
            changed(run(100, 102), 101, |wire| layout(wire).mac, 0x01),
            Reach::Fails(100, ReplyFault::Unsigned),
        ),
        (
            "owner_case",
            changed(three(), 1, |wire| layout(wire).owner + 1, 0x20),
            Reach::Passes,
        ),
        (
            "algorithm_case",
            changed(three(), 2, |wire| layout(wire).algorithm + 1, 0x20),
            Reach::Passes,
        ),
        (
            "header_id",
            changed(three(), 1, |_| 1, 0x01),
            Reach::Fails(1, ReplyFault::HeaderId { got: 0x2A2B }),
        ),
        ("clock_back", clock_back, Reach::Passes),
        ("fudge_edge", fudge_edge, Reach::Passes),
        (
            "truncated_key",
            Case {
                algorithm: 4,
                ..three()
            },
            Reach::Passes,
        ),
        ("owner_pointer", pointer.clone(), Reach::Passes),
        (
            "owner_redirect",
            // The owner of the key `example.` points at the question at 12. The first answer
            // record, after the header, the question of 9 octets and its type and class, starts at
            // 25 with a pointer to the question too.
            changed(pointer, 1, |wire| layout(wire).owner + 1, 0x0C ^ 25),
            Reach::Passes,
        ),
    ]
}

/// The seeds of `tsig_stream`, written by `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p tadoru-core
/// seeds`, and each the octets of its case.
#[test]
fn seeds_for_the_tsig_stream_target() {
    let dir = fuzz_dir("seeds");
    let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
    if write {
        std::fs::create_dir_all(&dir).unwrap();
    }
    for (label, case, _) in seeds() {
        let bytes = encode(&case);
        assert_eq!(Case::read(&bytes), case, "{label}: the octets read back");
        let path = dir.join(label);
        if write {
            std::fs::write(&path, &bytes).unwrap();
        }
        assert!(
            std::fs::read(&path).unwrap_or_default() == bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p tadoru-core seeds"
        );
    }
}

/// Each seed reaches the outcome that it is named for.
#[test]
fn the_seeds_reach_each_outcome() {
    for (label, case, reach) in seeds() {
        let outcome = outcome_of(&encode(&case)).unwrap_or_else(|error| panic!("{label}: {error}"));
        let reached = match outcome {
            Outcome {
                fault: None,
                finish: Ok(()),
                ..
            } => Reach::Passes,
            Outcome {
                fault: Some((index, fault)),
                ..
            } => Reach::Fails(index, fault),
            Outcome {
                fault: None,
                finish: Err(fault),
                ..
            } => Reach::Fails(usize::MAX, fault),
        };
        assert_eq!(reached, reach, "{label}");
    }
}

/// The run of the seeds: `run_100` is the 100th unsigned message at 100, `run_99` has none.
#[test]
fn the_runs_of_the_seeds() {
    let seeds = seeds();
    let case = |label| &seeds.iter().find(|seed| seed.0 == label).unwrap().1;
    assert_eq!(hundredth(case("run_99")), None);
    assert_eq!(hundredth(case("run_100")), Some(100));
}

/// The times of the oracle. With a step back of the signer of 600 seconds, larger than the Fudge,
/// the check at `T_k` passes. The same stream checked at the clock of the signer, `s_k`, gives
/// `Time` at the message that stepped back, as the oracle expects of such a check.
#[test]
fn the_check_follows_the_time_signed_not_the_clock_of_the_signer() {
    let mut case = three();
    case.messages[1].step = -600;
    let made = made(&case).unwrap();
    assert_eq!(made.times[0], made.times[1], "the signer holds Time Signed");
    let checks = check_times(&case, &made.times);
    let outcome = check(&made.asked, &made.wires, &checks, &case).unwrap();
    assert_eq!(outcome.fault, None);

    let request_time = super::BASE + u64::from(case.request_time);
    let mut clock = request_time;
    let signer_clock: Vec<u64> = case
        .messages
        .iter()
        .map(|message| {
            clock = clock.saturating_add_signed(message.step);
            clock
        })
        .collect();
    let outcome = check(&made.asked, &made.wires, &signer_clock, &case).unwrap();
    assert_eq!(
        outcome.fault,
        Some((
            1,
            ReplyFault::Time {
                time_signed: made.times[1]
            }
        ))
    );
}

/// Every seed and every regression of `tsig_stream` passes the target.
#[test]
fn every_tsig_stream_input_passes() {
    let mut count = 0;
    for (path, bytes) in inputs() {
        assert_eq!(
            tsig_stream_for_fuzzing(&bytes),
            Ok(()),
            "{}",
            path.display()
        );
        count += 1;
    }
    assert!(count >= seeds().len(), "only {count} inputs");
}

/// Short inputs and inputs of zeros read as cases too, and pass.
#[test]
fn short_inputs_pass() {
    for len in 0..64 {
        assert_eq!(
            tsig_stream_for_fuzzing(&vec![0; len]),
            Ok(()),
            "{len} zeros"
        );
        assert_eq!(
            tsig_stream_for_fuzzing(&vec![0xFF; len]),
            Ok(()),
            "{len} ones"
        );
    }
}

fn fuzz_dir(kind: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(kind)
        .join("tsig_stream")
}

/// The files of the seeds and of the regressions, but a README.
fn inputs() -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    for dir in [fuzz_dir("seeds"), fuzz_dir("regressions")] {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|extension| extension == "md") {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            found.push((path, bytes));
        }
    }
    found.sort();
    found
}
