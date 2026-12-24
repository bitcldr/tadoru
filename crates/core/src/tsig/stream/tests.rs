//! The tests of a signed stream: the signer of the server and the check of a client, each case
//! beside the valid stream, which passes.

use std::borrow::Cow;
use std::sync::Arc;

use dns_proto::tsig::{self, TsigError};

use crate::tsig::asked::tests::{
    Fields, ID, KEY, NOW, body, exchange, key, key_of, layout, mac_of, name,
};
use crate::tsig::{ReplyFault, Signed, TsigAlgorithm, TsigAsked, TsigKey};

/// What a check of `wires` at `times` gave: the first fault and its message, and `finish`.
type Outcome = (Option<(usize, ReplyFault)>, Result<(), ReplyFault>);

fn run(asked: &TsigAsked, wires: &[Vec<u8>], times: &[u64]) -> Outcome {
    let mut stream = asked.stream();
    let mut fault = None;
    for (index, (wire, &now)) in wires.iter().zip(times).enumerate() {
        if fault.is_some() {
            assert_eq!(stream.next(wire, now), Err(ReplyFault::After), "{index}");
            continue;
        }
        if let Err(error) = stream.next(wire, now) {
            fault = Some((index, error));
        }
    }
    (fault, stream.finish())
}

const PASSES: Outcome = (None, Ok(()));

/// `bodies` signed by the stream signer of `signed`, each at its time.
fn signed_stream(signed: &Signed, bodies: &[Vec<u8>], times: &[u64]) -> Vec<Vec<u8>> {
    let mut signer = signed.stream();
    bodies
        .iter()
        .zip(times)
        .map(|(body, &now)| {
            let mut wire = body.clone();
            signer.sign(&mut wire, now).unwrap();
            wire
        })
        .collect()
}

fn bodies(count: u16) -> Vec<Vec<u8>> {
    (0..count).map(|index| body(ID, index + 1)).collect()
}

/// A stream of three messages for each algorithm, with the key name in full and as a pointer into
/// the question: each message comes back without its record, as it was before its signature.
#[test]
fn a_stream_of_three_checks_for_each_algorithm() {
    for algorithm in TsigAlgorithm::ALL {
        for key_name in [KEY, "example.com.", "axfr.example.com."] {
            let key = key_of(key_name, algorithm);
            let (asked, signed) = exchange(&key, NOW);
            let bodies = bodies(3);
            let times = [NOW, NOW + 1, NOW + 2];
            let wires = signed_stream(&signed, &bodies, &times);
            let mut stream = asked.stream();
            for ((wire, body), &now) in wires.iter().zip(&bodies).zip(&times) {
                let record = tsig::find(wire).unwrap().unwrap().into_record();
                assert_eq!(record.mac().len(), algorithm.mac_len(), "{algorithm:?}");
                assert_eq!(record.original_id(), ID, "{algorithm:?}");
                assert_eq!(record.fudge(), 300, "{algorithm:?}");
                assert_eq!(
                    stream.next(wire, now),
                    Ok(Cow::Owned(body.clone())),
                    "{algorithm:?} {key_name}"
                );
            }
            assert_eq!(stream.finish(), Ok(()), "{algorithm:?} {key_name}");
        }
    }
}

/// The later messages of a stream are signed over the prior MAC and the timers alone: a message
/// signed by hand so checks, and so does the message of the signer.
#[test]
fn a_later_message_is_signed_over_the_prior_mac_and_the_timers() {
    let key = key();
    let (asked, signed) = exchange(&key, NOW);
    let bodies = bodies(2);
    let wires = signed_stream(&signed, &bodies, &[NOW, NOW]);
    let by_hand = Fields::of(&key, NOW).later(&key, &mac_of(&wires[0]), &[], &bodies[1]);
    assert_eq!(wires[1], by_hand);
    assert_eq!(run(&asked, &wires, &[NOW, NOW]), PASSES);
}

/// The first message must carry a record, and so must the last. A stream with no message does
/// not finish. A fault ends the stream, and `finish` gives it again.
#[test]
fn an_unsigned_first_or_last_message_fails() {
    let key = key();
    let (asked, signed) = exchange(&key, NOW);
    let bodies = bodies(3);
    let times = [NOW; 3];
    let wires = signed_stream(&signed, &bodies, &times);
    assert_eq!(run(&asked, &wires, &times), PASSES);

    let first = [bodies[0].clone(), wires[1].clone(), wires[2].clone()];
    assert_eq!(
        run(&asked, &first, &times),
        (Some((0, ReplyFault::Unsigned)), Err(ReplyFault::Unsigned))
    );
    let last = [wires[0].clone(), wires[1].clone(), bodies[2].clone()];
    assert_eq!(
        run(&asked, &last, &times),
        (None, Err(ReplyFault::Unsigned))
    );
    assert_eq!(asked.stream().finish(), Err(ReplyFault::Unsigned));

    let mut bad_last = wires.clone();
    let at = layout(&bad_last[2]).mac + 3;
    bad_last[2][at] ^= 0x01;
    assert_eq!(
        run(&asked, &bad_last, &times),
        (Some((2, ReplyFault::Mac)), Err(ReplyFault::Mac)),
        "a last message with a bad MAC carried a record, and still fails finish"
    );
}

/// A message with no record between two signed ones comes back borrowed, and goes into the MAC of
/// the next signed message.
#[test]
fn an_unsigned_middle_message_goes_into_the_next_mac() {
    let key = key();
    let (asked, signed) = exchange(&key, NOW);
    let bodies = bodies(3);
    let first = signed_stream(&signed, &bodies[..1], &[NOW]).remove(0);
    let last = Fields::of(&key, NOW).later(&key, &mac_of(&first), &[&bodies[1]], &bodies[2]);
    let mut stream = asked.stream();
    assert!(matches!(stream.next(&first, NOW), Ok(Cow::Owned(_))));
    assert!(
        matches!(stream.next(&bodies[1], NOW), Ok(Cow::Borrowed(back)) if back == bodies[1].as_slice())
    );
    assert_eq!(stream.next(&last, NOW), Ok(Cow::Owned(bodies[2].clone())));
    assert_eq!(stream.finish(), Ok(()));

    let skipped = Fields::of(&key, NOW).later(&key, &mac_of(&first), &[], &bodies[2]);
    let wires = [first.clone(), bodies[1].clone(), skipped];
    assert_eq!(
        run(&asked, &wires, &[NOW; 3]),
        (Some((2, ReplyFault::Mac)), Err(ReplyFault::Mac)),
        "the MAC of the last message must cover the unsigned one"
    );
}

/// 99 messages in a row with no record pass, and a signed message after them checks over all of
/// them. The 100th in a row is `Unsigned`.
#[test]
fn the_run_of_unsigned_messages_stops_at_99() {
    let key = key();
    let (asked, signed) = exchange(&key, NOW);
    let first = signed_stream(&signed, &[body(ID, 1)], &[NOW]).remove(0);
    let unsigned: Vec<Vec<u8>> = (0..100).map(|index| body(ID, index % 5)).collect();
    let refs: Vec<&[u8]> = unsigned[..99].iter().map(Vec::as_slice).collect();
    let last = Fields::of(&key, NOW).later(&key, &mac_of(&first), &refs, &body(ID, 2));

    let mut wires = vec![first.clone()];
    wires.extend(unsigned[..99].iter().cloned());
    wires.push(last);
    assert_eq!(run(&asked, &wires, &[NOW; 101]), PASSES);

    let mut wires = vec![first];
    wires.extend(unsigned.iter().cloned());
    assert_eq!(
        run(&asked, &wires, &[NOW; 101]),
        (Some((100, ReplyFault::Unsigned)), Err(ReplyFault::Unsigned))
    );
}

/// Each octet of each message of a signed stream of three, changed by `^ 0x01` in turn, fails at
/// that message, at a later one, or at `finish`. The two octets of the header ID are in the walk.
/// A change of the unsigned middle message of a stream fails the next signed message.
#[test]
fn one_changed_octet_fails() {
    let key = key();
    let (asked, signed) = exchange(&key, NOW);
    let bodies = bodies(3);
    let times = [NOW; 3];
    let wires = signed_stream(&signed, &bodies, &times);
    assert_eq!(run(&asked, &wires, &times), PASSES);
    for message in 0..wires.len() {
        for at in 0..wires[message].len() {
            let mut changed = wires.clone();
            changed[message][at] ^= 0x01;
            let (fault, finish) = run(&asked, &changed, &times);
            assert!(
                fault.as_ref().is_some_and(|(index, _)| *index >= message) || finish.is_err(),
                "octet {at} of message {message}: {fault:?} {finish:?}"
            );
            if at < 2 {
                assert_eq!(
                    fault,
                    Some((
                        message,
                        ReplyFault::HeaderId {
                            got: ID ^ if at == 0 { 0x0100 } else { 0x0001 }
                        }
                    )),
                    "the header ID of message {message}"
                );
            }
        }
    }

    let first = wires[0].clone();
    let last = Fields::of(&key, NOW).later(&key, &mac_of(&first), &[&bodies[1]], &bodies[2]);
    let legacy = [first, bodies[1].clone(), last];
    assert_eq!(run(&asked, &legacy, &times), PASSES);
    for at in 0..legacy[1].len() {
        let mut changed = legacy.clone();
        changed[1][at] ^= 0x01;
        let (fault, _) = run(&asked, &changed, &times);
        assert!(
            fault
                .as_ref()
                .is_some_and(|(index, _)| *index == 1 || *index == 2),
            "octet {at} of the unsigned message: {fault:?}"
        );
    }
}

/// The time of each signed message checks against its own Fudge alone: a Time Signed that goes
/// back inside the Fudge passes, at exactly the Fudge it passes, and past it fails.
#[test]
fn the_time_of_a_later_message() {
    let key = key();
    let (asked, signed) = exchange(&key, NOW);
    let bodies = bodies(2);
    let first = signed_stream(&signed, &bodies[..1], &[NOW]).remove(0);
    let at = |time_signed| {
        let mut fields = Fields::of(&key, time_signed);
        fields.time_signed = time_signed;
        vec![
            first.clone(),
            fields.later(&key, &mac_of(&first), &[], &bodies[1]),
        ]
    };
    assert_eq!(run(&asked, &at(NOW - 200), &[NOW, NOW]), PASSES, "back 200");
    assert_eq!(
        run(&asked, &at(NOW - 400), &[NOW, NOW]),
        (
            Some((
                1,
                ReplyFault::Time {
                    time_signed: NOW - 400
                }
            )),
            Err(ReplyFault::Time {
                time_signed: NOW - 400
            })
        )
    );
    assert_eq!(run(&asked, &at(NOW), &[NOW, NOW + 300]), PASSES);
    assert_eq!(run(&asked, &at(NOW), &[NOW, NOW - 300]), PASSES);
    assert_eq!(
        run(&asked, &at(NOW), &[NOW, NOW + 301]).0,
        Some((1, ReplyFault::Time { time_signed: NOW }))
    );
}

/// The signer never writes a Time Signed below the one before. A check at the clock of a signer
/// that stepped back further than the Fudge fails, and a check at the Time Signed passes.
#[test]
fn the_signer_under_a_clock_that_steps_back() {
    let key = key();
    let (asked, signed) = exchange(&key, 1_000);
    let bodies = bodies(3);
    let wires = signed_stream(&signed, &bodies, &[1_000, 990, 1_005]);
    let written: Vec<u64> = wires
        .iter()
        .map(|wire| tsig::find(wire).unwrap().unwrap().record().time_signed())
        .collect();
    assert_eq!(written, [1_000, 1_000, 1_005]);
    assert_eq!(run(&asked, &wires, &[1_000, 990, 1_005]), PASSES);

    let wires = signed_stream(&signed, &bodies[..2], &[1_000, 600]);
    assert_eq!(
        tsig::find(&wires[1])
            .unwrap()
            .unwrap()
            .record()
            .time_signed(),
        1_000
    );
    assert_eq!(run(&asked, &wires, &[1_000, 1_000]), PASSES);
    assert_eq!(
        run(&asked, &wires, &[1_000, 600]).0,
        Some((1, ReplyFault::Time { time_signed: 1_000 }))
    );
}

/// A change of the case of a letter of the TSIG owner or of the algorithm name of a signed message
/// leaves the same names, and the stream still checks. A change of the same letter to another
/// letter fails.
#[test]
fn a_change_that_leaves_the_same_names_checks() {
    let key = key();
    let (asked, signed) = exchange(&key, NOW);
    let bodies = bodies(3);
    let times = [NOW; 3];
    let wires = signed_stream(&signed, &bodies, &times);
    let mut letters = 0;
    for message in 0..wires.len() {
        let parts = layout(&wires[message]);
        let owner = parts.owner..parts.fixed;
        let algorithm = parts.algorithm..parts.mac - 10;
        for at in owner.chain(algorithm) {
            if !wires[message][at].is_ascii_alphabetic() {
                continue;
            }
            letters += 1;
            let mut flipped = wires.clone();
            flipped[message][at] ^= 0x20;
            assert_eq!(run(&asked, &flipped, &times), PASSES, "{message} {at}");
            let mut other = wires.clone();
            other[message][at] ^= 0x01;
            assert_eq!(
                run(&asked, &other, &times).0,
                Some((message, ReplyFault::Key)),
                "{message} {at}"
            );
        }
    }
    assert_eq!(
        letters,
        3 * (7 + 7),
        "the letters of key.test and hmac-sha256"
    );
}

/// A pointer of the owner that leads to the same name leaves the same names. The owner of the key
/// `example.com.` points at the question, and a pointer at the owner of the first answer record,
/// itself a pointer to the question, is the same name.
#[test]
fn an_owner_pointer_that_leads_to_the_same_name_checks() {
    let key = key_of("example.com.", TsigAlgorithm::HmacSha256);
    let (asked, signed) = exchange(&key, NOW);
    let bodies = bodies(2);
    let times = [NOW; 2];
    let wires = signed_stream(&signed, &bodies, &times);
    for message in 0..2 {
        let owner = layout(&wires[message]).owner;
        assert_eq!(wires[message][owner..owner + 2], [0xC0, 0x0C]);
        let mut redirected = wires.clone();
        // The first answer record starts after the header, the question of 13 octets, and its type
        // and class.
        redirected[message][owner + 1] = 29;
        assert_eq!(run(&asked, &redirected, &times), PASSES, "{message}");
        let mut elsewhere = wires.clone();
        elsewhere[message][owner + 1] = 20;
        assert_eq!(
            run(&asked, &elsewhere, &times).0,
            Some((message, ReplyFault::Key)),
            "a pointer to `com.`"
        );
    }
}

/// The case of the review: the question `x.` at 12, another owner `x.` in full at 19, and the
/// owner of the key `x.` changed from a pointer to 12 into a pointer to 19.
#[test]
fn an_owner_pointer_to_another_copy_of_the_name_checks() {
    let key = key_of("x.", TsigAlgorithm::HmacSha256);
    let mut request = ID.to_be_bytes().to_vec();
    request.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'x', 0, 0, 252, 0, 1]);
    let asked = TsigAsked::sign(&mut request, Arc::clone(&key), NOW).unwrap();
    let mut keys = crate::tsig::TsigKeys::new();
    keys.add(
        TsigKey::new(
            &name("x."),
            key.algorithm(),
            crate::tsig::asked::tests::SECRET,
        )
        .unwrap(),
    )
    .unwrap();
    let crate::tsig::Judged::Signed(signed) = crate::tsig::judge(
        &request,
        &keys,
        &crate::tsig::Replays::new(),
        crate::Transport::Tcp,
        NOW,
    ) else {
        panic!("the request of x.");
    };
    let mut body = ID.to_be_bytes().to_vec();
    body.extend_from_slice(&[0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1, b'x', 0, 0, 252, 0, 1]);
    body.extend_from_slice(&[1, b'x', 0, 0, 1, 0, 1, 0, 0, 0x0E, 0x10, 0, 4, 192, 0, 2, 1]);
    let wires = signed_stream(&signed, &[body], &[NOW]);
    let owner = layout(&wires[0]).owner;
    assert_eq!(wires[0][owner..owner + 2], [0xC0, 0x0C]);
    assert_eq!(run(&asked, &wires, &[NOW]), PASSES);
    let mut redirected = wires;
    redirected[0][owner + 1] = 0x13;
    assert_eq!(run(&asked, &redirected, &[NOW]), PASSES);
}

/// `trailer_len` is exactly what each signature adds where the owner is written in full, for each
/// algorithm, with a key name of 128 octets that shares no label with the question.
#[test]
fn the_trailer_is_what_each_signature_adds() {
    let long = format!("{}.{}.test.", "x".repeat(63), "y".repeat(57));
    assert_eq!(name(&long).wire_len(), 128);
    for algorithm in TsigAlgorithm::ALL {
        let key = key_of(&long, algorithm);
        let (_, signed) = exchange(&key, NOW);
        let mut signer = signed.stream();
        for body in bodies(3) {
            let mut wire = body.clone();
            signer.sign(&mut wire, NOW).unwrap();
            assert_eq!(
                wire.len() - body.len(),
                signer.trailer_len(),
                "{algorithm:?}"
            );
        }
    }
}

/// A message that does not fit with its record is refused and stays as it was. The signer stays
/// as it was too: the next message signs at its own time, over the MAC of the last message sent.
#[test]
fn a_refusal_leaves_the_signer_as_it_was() {
    let key = key();
    let (asked, signed) = exchange(&key, 1_000);
    let mut signer = signed.stream();
    let mut first = body(ID, 1);
    signer.sign(&mut first, 1_000).unwrap();
    let mut long = body(ID, 1);
    long.resize(65_500, 0);
    let before = long.clone();
    assert!(signer.sign(&mut long, 2_000).is_err());
    assert_eq!(long, before);
    let mut next = body(ID, 2);
    signer.sign(&mut next, 1_001).unwrap();
    assert_eq!(
        tsig::find(&next).unwrap().unwrap().record().time_signed(),
        1_001
    );
    assert_eq!(run(&asked, &[first, next], &[1_000, 1_001]), PASSES);
}

/// The chain binds the order of the messages: a signed message dropped from the middle fails, and
/// so do two messages swapped. The limit: a stream that loses its last message leaves a prefix
/// that checks, and `finish` passes it, because the end of a transfer is the work of its reader.
#[test]
fn the_chain_binds_the_order_of_the_messages() {
    let key = key();
    let (asked, signed) = exchange(&key, NOW);
    let bodies = bodies(3);
    let times = [NOW; 3];
    let wires = signed_stream(&signed, &bodies, &times);
    assert_eq!(run(&asked, &wires, &times), PASSES);

    let dropped = [wires[0].clone(), wires[2].clone()];
    assert_eq!(run(&asked, &dropped, &times).0, Some((1, ReplyFault::Mac)));
    let swapped = [wires[0].clone(), wires[2].clone(), wires[1].clone()];
    assert_eq!(run(&asked, &swapped, &times).0, Some((1, ReplyFault::Mac)));
    let prefix = [wires[0].clone(), wires[1].clone()];
    assert_eq!(run(&asked, &prefix, &times), PASSES);
}

/// A later message with no error carries no Other Data. Its MAC does not cover the Other Data, so
/// the check of the fields alone refuses it, and the stream ends there.
#[test]
fn a_later_message_with_other_data_fails() {
    let key = key();
    let (asked, signed) = exchange(&key, NOW);
    let bodies = bodies(2);
    let mut wires = signed_stream(&signed, &bodies, &[NOW, NOW]);
    let mut fields = Fields::of(&key, NOW);
    fields.other_data = (NOW + 7).to_be_bytes()[2..].to_vec();
    wires[1] = fields.later(&key, &mac_of(&wires[0]), &[], &bodies[1]);
    let fault = ReplyFault::OtherData { len: 6 };
    assert_eq!(
        run(&asked, &wires, &[NOW, NOW]),
        (Some((1, fault.clone())), Err(fault))
    );
}

/// Each message of the stream signer carries the Error NOERROR and no Other Data, as the signer of
/// an answer does.
#[test]
fn each_message_of_the_signer_carries_noerror() {
    let key = key();
    let (_, signed) = exchange(&key, NOW);
    for wire in signed_stream(&signed, &bodies(3), &[NOW; 3]) {
        let record = tsig::find(&wire).unwrap().unwrap().into_record();
        assert_eq!(record.error(), TsigError::NOERROR);
        assert!(record.other_data().is_empty());
    }
}
