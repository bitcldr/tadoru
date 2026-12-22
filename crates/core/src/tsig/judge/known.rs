//! The check and the signature against the exchanges that BIND, dig, nsupdate and dnspython
//! recorded in the fixtures of `tests/fixtures/tsig/`, so that no code of this server wrote the
//! octets that it is held to.
//!
//! - The known answers: the answer of BIND, signed again here at the time of BIND, carries the
//!   record of BIND, MAC and all.
//! - Each answer that this server signs to a request of a fixture checks under the key.
//! - A property test over every one-octet change of each request of a fixture.

use std::sync::Arc;

use dns_proto::Name;
use dns_proto::tsig::{self, Tsig, TsigError};

use super::tests::{
    BADKEY, BADSIG, BADTIME, Verdict, answer_checks, record_of, refusal, signed_answer, six,
    verdict, written,
};
use super::{Judged, judge};
use crate::Transport;
use crate::tsig::signed::Signer;
use crate::tsig::{Replays, TsigAlgorithm, TsigKey, TsigKeys};

#[path = "../../../tests/support/tsig_fixtures.rs"]
pub(in crate::tsig) mod reader;

use reader::{Exchange, Fixture, Key, Sender, fixtures};

/// The cases whose request passes every check at the time of its exchange.
const VALID: [&str; 3] = ["query", "axfr", "update"];

fn tsig_key(key: &Key) -> TsigKey {
    let name = Name::from_text(&key.name).expect("a key name of a fixture");
    let algorithm = TsigAlgorithm::from_name(&key.algorithm).expect("an algorithm of a fixture");
    TsigKey::new(&name, algorithm, &key.secret).expect("a key of a fixture")
}

fn keys(key: &Key) -> TsigKeys {
    let mut set = TsigKeys::new();
    set.add(tsig_key(key)).expect("a key that the set takes");
    set
}

fn transport(exchange: &Exchange) -> Transport {
    match exchange.transport.as_str() {
        "udp" => Transport::Udp,
        "tcp" => Transport::Tcp,
        other => panic!("{}: a transport {other:?}", exchange.case),
    }
}

/// The first answer of the server in `exchange`.
fn first_answer(exchange: &Exchange) -> &[u8] {
    exchange
        .messages
        .iter()
        .find(|(sender, _)| *sender == Sender::Server)
        .map(|(_, wire)| wire.as_slice())
        .expect("an answer of the server")
}

/// Each exchange of the fixtures, with its fixture.
fn exchanges(fixtures: &[Fixture]) -> impl Iterator<Item = (&Fixture, &Exchange)> {
    fixtures.iter().flat_map(|fixture| {
        fixture
            .exchanges
            .iter()
            .map(move |exchange| (fixture, exchange))
    })
}

/// The answer of BIND without its record, signed here at the Time Signed of BIND, is the answer of
/// BIND: the same record field for field, the same MAC, and where the key name is in full, the same
/// octets. That holds for each algorithm and each truncation, for each query, update, the first
/// message of each AXFR, and the query of dnspython whose key name is a pointer, which this server
/// writes as a pointer too.
///
/// Break BK2: the Time Signed of `sign` is `now + 1`. Break BK3: the answer takes the input of a
/// request, which leaves out the request MAC.
#[test]
fn the_answers_of_bind_signed_here_are_the_answers_of_bind() {
    let fixtures = fixtures();
    let mut signed = 0;
    for (fixture, exchange) in exchanges(&fixtures) {
        if !VALID.contains(&exchange.case.as_str()) {
            continue;
        }
        let place = format!("{} {}", fixture.file, exchange.case);
        let keys = keys(&fixture.key);
        let judged = judge(
            exchange.request(),
            &keys,
            &Replays::new(),
            transport(exchange),
            exchange.time,
        );
        let Judged::Signed(verdict) = &judged else {
            panic!("{place}: not signed: {judged:?}");
        };
        let bind = first_answer(exchange);
        let found = tsig::find(bind).unwrap().unwrap();
        let theirs = found.record().clone().into_owned();
        let mut ours = tsig::without(&found);
        verdict.sign(&mut ours, theirs.time_signed()).unwrap();
        assert_eq!(record_of(&ours), theirs, "{place}: the record");
        assert_eq!(record_of(&ours).mac(), theirs.mac(), "{place}: the MAC");
        if fixture.file == "pointer" {
            assert_ne!(
                ours.as_slice(),
                bind,
                "{place}: BIND writes the key name in full"
            );
        } else {
            assert_eq!(ours.as_slice(), bind, "{place}: the octets");
        }
        signed += 1;
    }
    assert_eq!(signed, 28);
}

/// The BADTIME of BIND: its answer without its record, sealed here with the Time Signed and the
/// Fudge of the request and the time of BIND, is the answer of BIND. The refusal that this server
/// writes carries the same fields of its record, apart from the MAC, which covers another message.
///
/// Break BK24: the Time Signed of BADTIME is `now`.
#[test]
fn the_badtime_of_bind_sealed_here_is_the_badtime_of_bind() {
    let fixtures = fixtures();
    let mut sealed = 0;
    for (fixture, exchange) in exchanges(&fixtures) {
        if exchange.case != "badtime" {
            continue;
        }
        let place = &fixture.file;
        let key = Arc::new(tsig_key(&fixture.key));
        let request = record_of(exchange.request());
        let bind = first_answer(exchange);
        let found = tsig::find(bind).unwrap().unwrap();
        let theirs = found.record().clone().into_owned();
        let other = theirs.other_data();
        let now = other
            .iter()
            .fold(0u64, |sum, &octet| (sum << 8) | u64::from(octet));
        let mut ours = tsig::without(&found);
        Signer::new(Arc::clone(&key), &request)
            .seal(
                &mut ours,
                request.time_signed(),
                request.fudge(),
                TsigError::BADTIME,
                &six(now),
            )
            .unwrap();
        assert_eq!(ours.as_slice(), bind, "{place}: the octets");

        let judged = judge(
            exchange.request(),
            &keys(&fixture.key),
            &Replays::new(),
            transport(exchange),
            now,
        );
        assert_eq!(verdict(&judged), BADTIME, "{place}");
        let out = written(&refusal(judged));
        let record = record_of(&out);
        let without_mac = |record: &Tsig<'_>| {
            (
                record.name().clone().into_owned(),
                record.algorithm().clone().into_owned(),
                record.time_signed(),
                record.fudge(),
                record.mac().len(),
                record.original_id(),
                record.error(),
                record.other_data().to_vec(),
            )
        };
        assert_eq!(without_mac(&record), without_mac(&theirs), "{place}");
        assert!(answer_checks(&key, request.mac(), &out), "{place}");
        sealed += 1;
    }
    assert_eq!(sealed, 9);
}

/// Each request of the fixtures gets the verdict of its case at the time of its exchange, over its
/// transport, and each answer that this server signs to a valid one checks under the key.
///
/// Break BK3 fails this too.
#[test]
fn each_answer_to_a_request_of_a_fixture_checks() {
    let fixtures = fixtures();
    for (fixture, exchange) in exchanges(&fixtures) {
        let place = format!("{} {}", fixture.file, exchange.case);
        let key = tsig_key(&fixture.key);
        let judged = judge(
            exchange.request(),
            &keys(&fixture.key),
            &Replays::new(),
            transport(exchange),
            exchange.time,
        );
        let expected = match exchange.case.as_str() {
            "badtime" => BADTIME,
            "badsig" => BADSIG,
            "badkey" => BADKEY,
            _ => Verdict::Signed,
        };
        assert_eq!(verdict(&judged), expected, "{place}");
        let request_mac = record_of(exchange.request()).mac().to_vec();
        match judged {
            Judged::Signed(_) => {
                let answer = signed_answer(&judged, exchange.time + 1);
                assert!(answer_checks(&key, &request_mac, &answer), "{place}");
            }
            Judged::Refused(refusal) if refusal.is_signed() => {
                assert!(
                    answer_checks(&key, &request_mac, &written(&refusal)),
                    "{place}"
                );
            }
            _ => {}
        }
    }
}

/// The octets of the key name and the algorithm name in the record of `wire` that no other part
/// of the message reads: the labels of the owner before a pointer, and the algorithm name, which
/// is always in full. A change of case there changes only the canonical TSIG variables, which fold
/// case.
fn variable_octets(wire: &[u8]) -> Vec<usize> {
    let found = tsig::find(wire).unwrap().unwrap();
    let mut octets = Vec::new();
    let mut at = found.offset();
    while let Some(&length) = wire.get(at) {
        if length == 0 || length >= 0xC0 {
            break;
        }
        octets.extend(at + 1..=at + usize::from(length));
        at += 1 + usize::from(length);
    }
    let (_, fixed) = Name::parse(wire, found.offset()).unwrap();
    let data = fixed + 10;
    let (algorithm, _) = Name::parse(wire, data).unwrap();
    let mut label = data;
    while label < data + algorithm.wire_len() - 1 {
        let length = usize::from(wire[label]);
        octets.extend(label + 1..=label + length);
        label += 1 + length;
    }
    octets
}

/// Every one-octet change of each request of the fixtures, by `^ 0x01` and by `^ 0x20`, judged
/// against a new book at the time of its exchange. Nothing panics, and each refusal writes.
///
/// For the 28 valid requests, two kinds of change keep `Signed`: a change of the header ID, which
/// the input of the MAC replaces by Original ID, and a change of case of a letter that only the
/// key name or the algorithm name of the record holds. Every other change gets another verdict. A
/// change of the header ID of an AXFR is a replay, so the second one over a shared book is BADTIME.
///
/// Break BK37: the input of a request puts the header ID in place of Original ID, so a change of
/// the header ID gets BADSIG.
#[test]
fn every_one_octet_change_of_a_request_gets_its_verdict() {
    let fixtures = fixtures();
    let mut valid = 0;
    let mut axfr_seen = false;
    for (fixture, exchange) in exchanges(&fixtures) {
        let place = format!("{} {}", fixture.file, exchange.case);
        let keys = keys(&fixture.key);
        let request = exchange.request();
        let is_valid = VALID.contains(&exchange.case.as_str());
        let variables = variable_octets(request);
        for at in 0..request.len() {
            for flip in [0x01u8, 0x20] {
                let mut changed = request.to_vec();
                changed[at] ^= flip;
                let judged = judge(
                    &changed,
                    &keys,
                    &Replays::new(),
                    transport(exchange),
                    exchange.time,
                );
                if let Judged::Refused(refusal) = &judged {
                    written(refusal);
                }
                if !is_valid {
                    continue;
                }
                let letter = request[at].is_ascii_alphabetic();
                let keeps = at < 2 || (flip == 0x20 && letter && variables.contains(&at));
                assert_eq!(
                    verdict(&judged) == Verdict::Signed,
                    keeps,
                    "{place}: octet {at} ^ {flip:#04x} gives {:?}",
                    verdict(&judged)
                );
            }
        }
        if is_valid {
            valid += 1;
        }
        if exchange.case == "axfr" && !axfr_seen {
            axfr_seen = true;
            let shared = Replays::new();
            let mut verdicts = Vec::new();
            for id in [0x0102u16, 0x0304] {
                let mut changed = request.to_vec();
                changed[..2].copy_from_slice(&id.to_be_bytes());
                verdicts.push(verdict(&judge(
                    &changed,
                    &keys,
                    &shared,
                    Transport::Tcp,
                    exchange.time,
                )));
            }
            assert_eq!(verdicts, [Verdict::Signed, BADTIME], "{place}");
        }
    }
    assert_eq!(valid, 28);
    assert!(axfr_seen);
}

/// The fields of a fixture that the checks above do not use, as the fixtures hold them: the
/// directory is the one of the files that were read, each exchange names its tool among the tools
/// of the fixture, only the cases that sign with another key name one, and only BADTIME has a
/// skew. The reader is shared with the tests outside the crate, which read the same fields, so
/// this test reads them too, for a build of the crate's own tests.
///
/// Break: the `signer` of an exchange gives the key of the fixture always.
#[test]
fn each_field_of_a_fixture_agrees_with_its_case() {
    assert!(reader::directory().is_dir());
    let fixtures = fixtures();
    for fixture in &fixtures {
        assert_eq!(
            fixture.fudge, 300,
            "{}: the fudge of the tools",
            fixture.file
        );
    }
    let mut own_key = 0;
    let mut skewed = 0;
    for (fixture, exchange) in exchanges(&fixtures) {
        let place = format!("{} {}", fixture.file, exchange.case);
        assert!(
            fixture.tools.contains_key(&exchange.tool),
            "{place}: the tool {:?} is not among {:?}",
            exchange.tool,
            fixture.tools.keys().collect::<Vec<_>>()
        );
        let has_own_key = exchange.client_key.is_some();
        assert_eq!(
            has_own_key,
            matches!(exchange.case.as_str(), "badsig" | "badkey"),
            "{place}: a key of its own"
        );
        let signer = exchange.signer(fixture);
        match &exchange.client_key {
            Some(own) => assert_eq!(signer.secret, own.secret, "{place}: the signer"),
            None => assert_eq!(signer.secret, fixture.key.secret, "{place}: the signer"),
        }
        assert_eq!(
            exchange.skew.is_some(),
            exchange.case == "badtime",
            "{place}: only BADTIME has a skew"
        );
        own_key += usize::from(has_own_key);
        skewed += usize::from(exchange.skew.is_some());
    }
    assert!(own_key > 0 && skewed > 0, "{own_key} {skewed}");
}
