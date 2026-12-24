//! The client side against the exchanges that BIND, dig, nsupdate and dnspython recorded in the
//! fixtures of `tests/fixtures/tsig/`, so that no code of this server wrote the octets that it is
//! held to.
//!
//! - Each answer of BIND checks with the `TsigAsked` of the recorded request, each message of each
//!   AXFR checks through `StreamCheck`, and each refusal of BIND is `Refused` with its error.
//! - Each answer that this server signs to a recorded request checks with the `TsigAsked` of that
//!   request, and so does a stream that `StreamSigner` signs.
//! - A recorded request of dig or nsupdate, without its record and signed again by `TsigAsked` at its
//!   own Time Signed, carries the same record and, with the owner in the same form, the same octets.

use std::sync::Arc;

use dns_proto::Name;
use dns_proto::tsig::{self, TsigError};

use super::TsigAsked;
use crate::Transport;
use crate::tsig::{Judged, Replays, ReplyFault, TsigAlgorithm, TsigKey, TsigKeys, judge};

use crate::tsig::judge::known::reader::{Exchange, Fixture, Key, Sender, fixtures};

fn tsig_key(key: &Key) -> Arc<TsigKey> {
    let name = Name::from_text(&key.name).expect("a key name of a fixture");
    let algorithm = TsigAlgorithm::from_name(&key.algorithm).expect("an algorithm of a fixture");
    Arc::new(TsigKey::new(&name, algorithm, &key.secret).expect("a key of a fixture"))
}

/// The `TsigAsked` of a recorded request: its key, its MAC and its Original ID, as this server keeps
/// them for a request that it signed.
fn asked_of(key: &Key, request: &[u8]) -> TsigAsked {
    let record = tsig::find(request)
        .unwrap()
        .expect("a signed request")
        .into_record();
    TsigAsked {
        key: tsig_key(key),
        request_mac: Box::from(record.mac()),
        original_id: record.original_id(),
    }
}

/// The messages of the server in `exchange`.
fn answers(exchange: &Exchange) -> impl Iterator<Item = &[u8]> {
    exchange
        .messages
        .iter()
        .filter(|(sender, _)| *sender == Sender::Server)
        .map(|(_, wire)| wire.as_slice())
}

fn exchanges(fixtures: &[Fixture]) -> impl Iterator<Item = (&Fixture, &Exchange)> {
    fixtures.iter().flat_map(|fixture| {
        fixture
            .exchanges
            .iter()
            .map(move |exchange| (fixture, exchange))
    })
}

/// Each answer of BIND to a valid query and update checks with the `TsigAsked` of its request, at the
/// time of its exchange. Each AXFR checks message by message, and `finish` passes. The BADTIME of
/// BIND is `Refused` with the time of BIND, and BADSIG and BADKEY are `Refused` with their error.
#[test]
fn each_answer_of_bind_checks_with_the_asked_of_its_request() {
    let fixtures = fixtures();
    let mut streams = 0;
    let mut refusals = 0;
    for (fixture, exchange) in exchanges(&fixtures) {
        let place = format!("{} {}", fixture.file, exchange.case);
        let asked = asked_of(exchange.signer(fixture), exchange.request());
        let now = exchange.time;
        match exchange.case.as_str() {
            "query" | "update" => {
                let answer = answers(exchange).next().expect("an answer");
                let found = tsig::find(answer).unwrap().unwrap();
                assert_eq!(
                    asked.check_reply(answer, now),
                    Ok(tsig::without(&found)),
                    "{place}"
                );
            }
            "axfr" => {
                let mut stream = asked.stream();
                let mut count = 0;
                for message in answers(exchange) {
                    assert!(
                        stream.next(message, now).is_ok(),
                        "{place}: message {count}"
                    );
                    count += 1;
                }
                assert!(count >= 2, "{place}: {count} messages");
                assert_eq!(stream.finish(), Ok(()), "{place}");
                streams += 1;
            }
            "badtime" => {
                let answer = answers(exchange).next().expect("an answer");
                let other = tsig::find(answer).unwrap().unwrap().into_record();
                let theirs = other
                    .other_data()
                    .iter()
                    .fold(0u64, |sum, &octet| (sum << 8) | u64::from(octet));
                assert!(
                    theirs.abs_diff(now) <= 2,
                    "{place}: BIND at {theirs}, here {now}"
                );
                assert_eq!(
                    asked.check_reply(answer, now),
                    Err(ReplyFault::Refused {
                        error: TsigError::BADTIME,
                        server_time: Some(theirs)
                    }),
                    "{place}"
                );
                refusals += 1;
            }
            "badsig" | "badkey" => {
                let answer = answers(exchange).next().expect("an answer");
                let error = if exchange.case == "badsig" {
                    TsigError::BADSIG
                } else {
                    TsigError::BADKEY
                };
                assert_eq!(
                    asked.check_reply(answer, now),
                    Err(ReplyFault::Refused {
                        error,
                        server_time: None
                    }),
                    "{place}"
                );
                refusals += 1;
            }
            other => panic!("{place}: a case {other:?}"),
        }
    }
    assert!(streams >= 9, "{streams} streams");
    assert!(refusals >= 27, "{refusals} refusals");
}

/// The answers that `Signed::sign` gives to the valid requests of the fixtures check with the
/// `TsigAsked` of each request, and a stream of three messages that `StreamSigner` signs for each AXFR
/// request checks through `StreamCheck`.
#[test]
fn each_answer_signed_here_checks_with_the_asked_of_its_request() {
    let fixtures = fixtures();
    let mut count = 0;
    for (fixture, exchange) in exchanges(&fixtures) {
        if !["query", "update", "axfr"].contains(&exchange.case.as_str()) {
            continue;
        }
        let place = format!("{} {}", fixture.file, exchange.case);
        let key = tsig_key(&fixture.key);
        let mut keys = TsigKeys::new();
        keys.add(
            TsigKey::new(key.name(), key.algorithm(), &fixture.key.secret).expect("the same key"),
        )
        .unwrap();
        let transport = if exchange.transport == "tcp" {
            Transport::Tcp
        } else {
            Transport::Udp
        };
        let now = exchange.time;
        let Judged::Signed(signed) =
            judge(exchange.request(), &keys, &Replays::new(), transport, now)
        else {
            panic!("{place}: the request does not pass");
        };
        let asked = asked_of(&fixture.key, exchange.request());
        let mut answer = signed.request().to_vec();
        answer[2] |= 0x80;
        let unsigned = answer.clone();
        signed.sign(&mut answer, now).unwrap();
        assert_eq!(
            asked.check_reply(&answer, now),
            Ok(unsigned.clone()),
            "{place}"
        );
        if exchange.case == "axfr" {
            let mut signer = signed.stream();
            let mut stream = asked.stream();
            for step in 0..3 {
                let mut message = unsigned.clone();
                signer.sign(&mut message, now + step).unwrap();
                assert!(stream.next(&message, now + step).is_ok(), "{place}: {step}");
            }
            assert_eq!(stream.finish(), Ok(()), "{place}");
        }
        count += 1;
    }
    assert!(count >= 27, "{count} requests");
}

/// A recorded request of dig or nsupdate, without its record and signed again by `TsigAsked` at its
/// own Time Signed, carries the same record, MAC and all. Where the owner has the same form, the
/// octets are the same.
#[test]
fn a_request_of_dig_or_nsupdate_signed_again_here_is_the_same() {
    let fixtures = fixtures();
    let mut same = 0;
    let mut octets = 0;
    for (fixture, exchange) in exchanges(&fixtures) {
        if !["dig", "nsupdate"].contains(&exchange.tool.as_str()) || exchange.client_key.is_some() {
            continue;
        }
        let place = format!("{} {}", fixture.file, exchange.case);
        let request = exchange.request();
        let found = tsig::find(request).unwrap().unwrap();
        let theirs = found.record();
        if theirs.fudge() != 300 {
            continue;
        }
        let mut ours = tsig::without(&found);
        TsigAsked::sign(&mut ours, tsig_key(&fixture.key), theirs.time_signed()).unwrap();
        let mine = tsig::find(&ours).unwrap().unwrap();
        assert_eq!(mine.record(), theirs, "{place}: the record");
        assert_eq!(mine.record().mac(), theirs.mac(), "{place}: the MAC");
        same += 1;
        if ours.len() == request.len() {
            assert_eq!(ours, request, "{place}: the octets");
            octets += 1;
        }
    }
    assert!(same >= 36, "{same} requests");
    assert!(octets >= 1, "{octets} with the same octets");
}
