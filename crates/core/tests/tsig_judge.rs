//! The check of a signed request through the open API of the crate, against the requests that
//! dig, nsupdate and dnspython signed in the fixtures of `tests/fixtures/tsig/`.
//!
//! Each request is judged at the time of its exchange, over its transport, with a set of its one
//! key and a new book. The query, the AXFR, the update and the query whose key name is a pointer
//! pass, and the request goes on without its record. BADTIME is signed. BADSIG and BADKEY are not,
//! and the BADKEY of a query is a refusal, not a name for the path of an update.

#![allow(clippy::expect_used)]

use dns_proto::tsig::{self, TsigError};
use dns_proto::{Name, Rcode};
use tadoru_core::Transport;
use tadoru_core::tsig::{Judged, Replays, TsigAlgorithm, TsigKey, TsigKeys, judge};

#[path = "support/tsig_fixtures.rs"]
#[allow(
    dead_code,
    reason = "each test of the crate reads a part of the fixtures"
)]
mod reader;

use reader::{Key, fixtures};

fn keys(key: &Key) -> TsigKeys {
    let name = Name::from_text(&key.name).expect("a key name of a fixture");
    let algorithm = TsigAlgorithm::from_name(&key.algorithm).expect("an algorithm of a fixture");
    let mut set = TsigKeys::new();
    set.add(TsigKey::new(&name, algorithm, &key.secret).expect("a key of a fixture"))
        .expect("a key that the set takes");
    set
}

/// Break BK1: the MAC input is the message with its record, not without it.
#[test]
fn each_request_of_the_fixtures_gets_the_verdict_of_its_case() {
    let mut judged = 0;
    for fixture in fixtures() {
        let keys = keys(&fixture.key);
        for exchange in &fixture.exchanges {
            let place = format!("{} {}", fixture.file, exchange.case);
            let transport = match exchange.transport.as_str() {
                "udp" => Transport::Udp,
                "tcp" => Transport::Tcp,
                other => panic!("{place}: a transport {other:?}"),
            };
            let request = exchange.request();
            let verdict = judge(request, &keys, &Replays::new(), transport, exchange.time);
            match exchange.case.as_str() {
                "query" | "axfr" | "update" => {
                    let Judged::Signed(signed) = verdict else {
                        panic!("{place}: not signed: {verdict:?}");
                    };
                    let found = tsig::find(request)
                        .expect("a record in its place")
                        .expect("a record");
                    assert_eq!(signed.request(), tsig::without(&found), "{place}");
                    assert_eq!(signed.key().name(), keys.iter().next().expect("one").name());
                }
                case => {
                    let Judged::Refused(refusal) = verdict else {
                        panic!("{place}: not refused: {verdict:?}");
                    };
                    let (error, is_signed) = match case {
                        "badtime" => (TsigError::BADTIME, true),
                        "badsig" => (TsigError::BADSIG, false),
                        "badkey" => (TsigError::BADKEY, false),
                        other => panic!("{place}: a case {other:?}"),
                    };
                    assert_eq!(refusal.rcode(), Rcode::NOTAUTH, "{place}");
                    assert_eq!(refusal.error(), Some(error), "{place}");
                    assert_eq!(refusal.is_signed(), is_signed, "{place}");
                    let mut out = Vec::new();
                    refusal.write(1232, &mut out).expect("the refusal writes");
                    assert_eq!(out[..2], request[..2], "{place}: the header ID");
                }
            }
            judged += 1;
        }
    }
    assert_eq!(judged, 9 * 6 + 1);
}
