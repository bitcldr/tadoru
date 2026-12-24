//! The query mode of the fuzz target `pipeline`: a query that is no update and no NOTIFY, whose
//! TSIG record names the key of the mode, [`KEY`], goes through `DnsService::handle` to a service
//! that holds it. No control byte picks this mode: the record does, so a signed query takes it
//! whichever transport it comes on. The stream mode comes first and takes its own inputs, signed or
//! not. The first byte picks the transport by [`super::super::fuzz_control`], and its quotient
//! modulo 3 the sender: `192.168.0.1`, `192.168.0.2`, which the default `allow_recursion` holds, or
//! a stranger outside it, `198.51.100.7`. The two other bytes are the size limit of the server over
//! UDP. The service holds `home.arpa` and `big.test`, whose apex carries a set of [`BIG`] texts of
//! TXT records that does not fit a datagram of 1,232 octets. The checks live here, so `cargo test`
//! runs the seeds through them as the target does.
//!
//! The service reads the clock at [`NOW`], and so does the oracle, so a request signed at the edge
//! of its window has one verdict. The rules:
//!
//! - A request that the TSIG step refuses and that is dropped leaves nothing to send, and over a
//!   stream every refusal goes out. A dropped query leaves nothing to send.
//! - An answer to a request that the step refuses is the refusal of the step, with its code and
//!   its record: the rules of `signature_rules` and of the refusal of the stream mode.
//! - An answer to a request that passed carries a record that checks with `TsigAsked`, as its client
//!   checks it, whoever sent it, whatever path wrote it (a zone, a refusal of a rule, the answer of
//!   a stranger). Over UDP the answer with its record fits the budget of the request. The answer
//!   without its record keeps the rules of every answer (`answer_checked`).
//! - An answer to a request that carries no record carries none, and the same for each answer to a
//!   request with a record that the step refuses but for the record of its refusal.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use dns_proto::{Header, Message, Name, Opcode};

use super::{answer_checked_of, named_zone, refusal_checked, signed};
use crate::notify::fuzzing::{KEY, NOW, Verdict, keyed};
use crate::tsig::FixedNow;
use crate::{DnsService, QueryContext, Relays, Response, Transport};

/// The texts at the apex of `big.test`, each 120 octets long: the TXT set of 8 of them is about
/// 1,100 octets, which fits a datagram of 1,232 octets and no datagram of 512.
const BIG: usize = 8;

/// One input of the mode, as its control bytes read.
#[derive(Debug, Clone, Copy)]
struct Input<'a> {
    transport: Transport,
    sender: [u8; 4],
    server_limit: u16,
    query: &'a [u8],
}

/// The zones of the mode: `home.arpa`, and `big.test` with its set of texts. Built once.
fn zones() -> Arc<zone::Zones> {
    static ZONES: OnceLock<Arc<zone::Zones>> = OnceLock::new();
    ZONES
        .get_or_init(|| {
            let home = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                        ns IN A 192.168.0.53\nnas IN A 192.168.0.10\n";
            let mut big = String::from(
                "$TTL 300\n@ IN SOA ns admin 1 3600 600 86400 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
            );
            for at in 0..BIG {
                big.push_str(&format!("@ IN TXT \"{at:03}{}\"\n", "x".repeat(117)));
            }
            let read = |apex: &str, text: &str| {
                let (id, name) = named_zone(apex)?;
                zone::Zone::read(id, name, text).ok()
            };
            let held: Option<Vec<_>> = [read("home.arpa", home), read("big.test", &big)]
                .into_iter()
                .collect();
            Arc::new(
                held.and_then(|held| zone::Zones::new(held, zone::Served::Upstream).ok())
                    .unwrap_or_default(),
            )
        })
        .clone()
}

/// The input of the query mode in `data`, or `None` where it belongs to another mode: no query of
/// the header that reads, a response, an update, a NOTIFY or another opcode, and a query with no
/// TSIG record that names [`KEY`].
fn query_input(data: &[u8]) -> Option<Input<'_>> {
    let [control, high, low, query @ ..] = data else {
        return None;
    };
    let header = Header::parse(query).ok()?;
    if header.is_response() || header.flags.opcode() != Opcode::QUERY {
        return None;
    }
    let found = dns_proto::tsig::find(query).ok()??;
    if Name::from_text(KEY).is_none_or(|key| key != *found.record().name()) {
        return None;
    }
    let (transport, quotient) = super::super::fuzz_control(*control);
    let sender = match quotient % 3 {
        0 => [192, 168, 0, 1],
        1 => [192, 168, 0, 2],
        _ => [198, 51, 100, 7],
    };
    Some(Input {
        transport,
        sender,
        server_limit: u16::from_be_bytes([*high, *low]),
        query,
    })
}

/// The checks of the module documentation, for the target: `None` where the input is not of the
/// query mode, and the rule that failed otherwise.
pub(super) async fn checked(data: &[u8]) -> Option<Result<(), String>> {
    let input = query_input(data)?;
    let _now = FixedNow::at(NOW);
    let service = keyed(
        DnsService::new()
            .with_zones(zones())
            .with_answer_payload(u16::MAX),
    );
    let context = QueryContext::new(
        crate::PeerAddress::new(SocketAddr::from((input.sender, 53535)))?,
        SocketAddr::from(([192, 0, 2, 53], 53)),
        input.transport,
        input.server_limit,
        Relays::PLAIN,
    );
    let mut out = Vec::new();
    let response = service.handle(input.query, context, &mut out).await;
    Some(check(&input, response, &out))
}

/// The rules of the module documentation over one answer.
fn check(input: &Input<'_>, response: Response, out: &[u8]) -> Result<(), String> {
    let Input {
        transport,
        server_limit,
        query,
        ..
    } = *input;
    let verdict = Verdict::of(query, transport);
    match response {
        Response::Drop | Response::Close => {
            if !out.is_empty() {
                return Err("a dropped query left bytes to send".to_owned());
            }
            // Over a stream every refusal of the TSIG step goes out.
            return match (&verdict.refusal, transport.is_datagram()) {
                (Some(_), false) => {
                    Err("a request that the TSIG step refuses got no answer over a stream".into())
                }
                _ => Ok(()),
            };
        }
        Response::Answered | Response::AnsweredThenClose => {}
    }
    let answer = Message::parse(out)
        .map_err(|error| format!("an answer we wrote does not read: {error}"))?;
    let rcode = answer.rcode();
    if let Some(refusal) = &verdict.refusal {
        let coded = refusal_checked(query, out, transport, refusal)?;
        signed::answer(query, out, coded, &verdict)?;
        return Ok(());
    }
    let plain = signed::plain_of(query, transport);
    // Over UDP the answer with its record fits the budget of the request.
    if let Some(plain) = plain.as_deref().filter(|_| transport.is_datagram()) {
        let budget = Message::parse(plain)
            .map_err(|error| format!("a query we answered did not read: {error}"))?
            .effective_payload_size(server_limit);
        if out.len() > usize::from(budget) {
            return Err(format!(
                "a signed answer of {} octets in a budget of {budget}",
                out.len()
            ));
        }
    }
    let without = signed::answer(query, out, rcode, &verdict)?;
    let request = plain.as_deref().unwrap_or(query);
    answer_checked_of(
        request,
        without.as_deref().unwrap_or(out),
        transport,
        server_limit,
        out.len(),
    )?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::Path;

    use dns_proto::{Edns, Rcode, RecordType};

    use super::super::tests::{query as message, signed_input, wire, with_id};
    use super::*;

    /// A query of `qtype` for `name`, with an OPT record that advertises `payload` where it is
    /// given, signed by [`KEY`] at `at` behind the control byte `control`.
    fn signed_query(
        control: u8,
        name: &str,
        qtype: RecordType,
        payload: Option<u16>,
        at: u64,
    ) -> Vec<u8> {
        let mut query = message(name, qtype, None);
        query.edns = payload.map(Edns::new);
        signed_input(control, &query, at)
    }

    /// The seeds of the mode, each a name this test names: `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p
    /// pipeline seeds` writes them to `fuzz/seeds/pipeline/`, and each passes the checks here. The
    /// control bytes: 0 is UDP, 1 TCP, 2 TLS, 3 DoH and 4 QUIC from `192.168.0.1`, 10 UDP and 11
    /// TCP from a stranger, and 20 UDP from `192.168.0.2`.
    fn seeds() -> Vec<(&'static str, Vec<u8>)> {
        let a = |control, at| signed_query(control, "nas.home.arpa", RecordType::A, Some(1232), at);
        let big =
            |control, payload| signed_query(control, "big.test", RecordType::TXT, payload, NOW);
        vec![
            ("query-signed-a-udp", a(0, NOW)),
            ("query-signed-a-tcp", a(1, NOW)),
            ("query-signed-a-tls", a(2, NOW)),
            ("query-signed-a-https", a(3, NOW)),
            ("query-signed-a-quic", a(4, NOW)),
            ("query-signed-a-other-sender-udp", a(20, NOW)),
            ("query-signed-a-other-id-udp", with_id(a(0, NOW), 0x5a5a)),
            (
                "query-signed-a-no-edns-udp",
                signed_query(0, "nas.home.arpa", RecordType::A, None, NOW),
            ),
            (
                "query-signed-nxdomain-udp",
                signed_query(0, "none.home.arpa", RecordType::A, Some(1232), NOW),
            ),
            (
                "query-signed-outside-tcp",
                signed_query(1, "outside.example", RecordType::A, Some(1232), NOW),
            ),
            ("query-signed-big-udp", big(0, Some(1232))),
            ("query-signed-big-udp-512", big(0, Some(512))),
            // The signed answer is 1,183 octets: it fits a budget of 1,183, and no budget below.
            ("query-signed-big-udp-exact", big(0, Some(1_183))),
            ("query-signed-big-udp-below", big(0, Some(1_182))),
            ("query-signed-big-udp-no-edns", big(0, None)),
            ("query-signed-big-tcp", big(1, Some(1232))),
            ("query-signed-big-tls", big(2, Some(1232))),
            ("query-signed-stranger-udp", a(10, NOW)),
            ("query-signed-stranger-tcp", a(11, NOW)),
            ("query-signed-edge-udp", a(0, NOW - 300)),
            ("query-signed-stale-udp", a(0, NOW - 301)),
            ("query-signed-stale-tcp", a(1, NOW - 301)),
            (
                "query-signed-stale-other-id-tcp",
                with_id(a(1, NOW - 301), 0x5a5a),
            ),
            ("query-signed-future-tcp", a(1, NOW + 301)),
        ]
    }

    /// The seed `name`.
    fn seed(name: &str) -> Vec<u8> {
        seeds()
            .into_iter()
            .find(|(seed, _)| *seed == name)
            .map(|(_, data)| data)
            .unwrap()
    }

    /// What the service of the mode answers to `data`: the input, the response, the octets.
    async fn ran<'d>(data: &'d [u8]) -> (Input<'d>, Response, Vec<u8>) {
        let input = query_input(data).expect("an input of the mode");
        let _now = FixedNow::at(NOW);
        let service = keyed(
            DnsService::new()
                .with_zones(zones())
                .with_answer_payload(u16::MAX),
        );
        let context = QueryContext::new(
            crate::PeerAddress::new(SocketAddr::from((input.sender, 53535))).unwrap(),
            SocketAddr::from(([192, 0, 2, 53], 53)),
            input.transport,
            input.server_limit,
            Relays::PLAIN,
        );
        let mut out = Vec::new();
        let response = service.handle(input.query, context, &mut out).await;
        (input, response, out)
    }

    /// The seeds hold, and the files of `fuzz/seeds/pipeline` are the seeds written.
    #[tokio::test]
    async fn seeds_of_the_query_mode_hold() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/pipeline");
        let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
        for (label, bytes) in seeds() {
            assert_eq!(checked(&bytes).await, Some(Ok(())), "{label}");
            assert_eq!(
                super::super::stream_for_fuzzing(&bytes).await,
                Some(Ok(())),
                "{label}"
            );
            let path = dir.join(label);
            if write {
                std::fs::write(&path, &bytes).unwrap();
            }
            assert!(
                std::fs::read(&path).unwrap_or_default() == bytes,
                "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p pipeline seeds"
            );
        }
    }

    /// Every seed and every regression of the target that is of the query mode passes it.
    #[tokio::test]
    async fn every_input_of_the_query_mode_passes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz");
        let mut queried = 0;
        for dir in ["seeds", "regressions"] {
            for entry in std::fs::read_dir(root.join(dir).join("pipeline")).unwrap() {
                let path = entry.unwrap().path();
                let bytes = std::fs::read(&path).unwrap();
                if let Some(result) = checked(&bytes).await {
                    assert!(result.is_ok(), "{}: {result:?}", path.display());
                    queried += 1;
                }
            }
        }
        assert!(
            queried >= seeds().len(),
            "only {queried} inputs of the mode"
        );
    }

    /// The code of the answer to the seed `name`, and its octets.
    async fn answer_to(name: &str) -> (Rcode, Vec<u8>) {
        let data = seed(name);
        let (_, response, out) = ran(&data).await;
        assert_eq!(response, Response::Answered, "{name}");
        (Message::parse(&out).unwrap().rcode(), out)
    }

    /// The seeds reach each kind of answer: a signed answer of every path, the truncation of a
    /// set that does not fit with the room of the record, the signed refusals, and the answer to a
    /// stranger.
    #[tokio::test]
    async fn the_seeds_reach_each_kind_of_answer() {
        for name in [
            "query-signed-a-udp",
            "query-signed-a-tls",
            "query-signed-a-https",
            "query-signed-a-quic",
            "query-signed-a-other-id-udp",
            "query-signed-a-no-edns-udp",
            "query-signed-edge-udp",
        ] {
            let (rcode, out) = answer_to(name).await;
            assert_eq!(rcode, Rcode::NOERROR, "{name}");
            assert!(dns_proto::tsig::find(&out).unwrap().is_some(), "{name}");
        }
        assert_eq!(
            answer_to("query-signed-nxdomain-udp").await.0,
            Rcode::NXDOMAIN
        );
        for name in ["query-signed-big-udp-512", "query-signed-big-udp-no-edns"] {
            let data = seed(name);
            let (input, _, out) = ran(&data).await;
            let answer = Message::parse(&out).unwrap();
            let budget = usize::from(
                Message::parse(&wire_plain(&data))
                    .unwrap()
                    .effective_payload_size(input.server_limit),
            );
            assert!(answer.flags.truncated(), "{name}");
            assert!(out.len() <= budget, "{name}: {} in {budget}", out.len());
            assert!(dns_proto::tsig::find(&out).unwrap().is_some(), "{name}");
        }
        let (_, whole) = answer_to("query-signed-big-tcp").await;
        assert!(
            whole.len() > 1_000,
            "the whole set over TCP is {} octets",
            whole.len()
        );
        for name in [
            "query-signed-stale-udp",
            "query-signed-stale-tcp",
            "query-signed-stale-other-id-tcp",
        ] {
            let data = seed(name);
            let (input, response, out) = ran(&data).await;
            assert_eq!(response, Response::Answered, "{name}");
            assert_eq!(
                Message::parse(&out).unwrap().rcode(),
                Rcode::NOTAUTH,
                "{name}"
            );
            let found = dns_proto::tsig::find(&out).unwrap().unwrap();
            assert_eq!(
                found.record().error(),
                dns_proto::tsig::TsigError::BADTIME,
                "{name}"
            );
            assert!(!found.record().mac().is_empty(), "{name}");
            let _ = input;
        }
        // A stranger that holds the key gets a signed answer over a stream.
        let (rcode, out) = answer_to("query-signed-stranger-tcp").await;
        assert_eq!(rcode, Rcode::REFUSED);
        assert!(dns_proto::tsig::find(&out).unwrap().is_some());
        // The stranger over UDP is dropped or answered by its own rules, and holds the checks.
        assert_eq!(
            checked(&seed("query-signed-stranger-udp")).await,
            Some(Ok(()))
        );
    }

    /// The query of the seed `data` without its record, for its budget.
    fn wire_plain(data: &[u8]) -> Vec<u8> {
        signed::plain_of(&data[3..], Transport::Udp).unwrap_or_default()
    }

    /// The answer of the seed `name` with the octet `at` of its end changed: the MAC of a record
    /// that ends with the MAC, the Original ID, the Error and the length of the Other Data.
    fn flipped(out: &[u8], from_end: usize) -> Vec<u8> {
        let mut bad = out.to_vec();
        let at = bad.len() - from_end;
        bad[at] ^= 1;
        bad
    }

    /// The answer to a signed query for the big set over UDP fits each budget from 1,100 to 1,232
    /// octets with its record, and some budget is filled within the room of the record: the set
    /// goes record by record, so only a sweep reaches a budget that the room decides. Break: the
    /// room of the record dropped from the budget of a writer.
    #[tokio::test]
    async fn the_big_set_fits_each_budget_with_its_record() {
        let (mut tightest, mut at) = (usize::MAX, 0);
        for payload in 1_100..=1_232u16 {
            let data = signed_query(0, "big.test", RecordType::TXT, Some(payload), NOW);
            assert_eq!(checked(&data).await, Some(Ok(())), "payload {payload}");
            let (_, _, out) = ran(&data).await;
            let slack = usize::from(payload.min(1_232)) - out.len();
            if out.len() > 600 && slack < tightest {
                (tightest, at) = (slack, payload);
            }
        }
        // The record is 87 octets with the key of the mode: a slack below it is a budget that the
        // room decided.
        assert!(tightest < 87, "the tightest slack is {tightest} at {at}");
    }

    /// A signed answer with one octet of its MAC changed fails, whatever the transport. Break: the
    /// check of the MAC left out, as `check_reply` that reads the record alone.
    #[tokio::test]
    async fn a_signed_answer_with_another_mac_fails() {
        for name in [
            "query-signed-a-udp",
            "query-signed-a-tcp",
            "query-signed-big-tcp",
        ] {
            let data = seed(name);
            let (input, response, out) = ran(&data).await;
            assert_eq!(check(&input, response, &out), Ok(()), "{name}");
            let failure = check(&input, response, &flipped(&out, 8)).unwrap_err();
            assert!(failure.contains("does not check"), "{name}: {failure}");
        }
    }

    /// A signed refusal with one octet of its MAC changed fails, and so does a BADTIME that
    /// carries no MAC.
    #[tokio::test]
    async fn a_signed_refusal_with_another_mac_fails() {
        for name in ["query-signed-stale-udp", "query-signed-stale-tcp"] {
            let data = seed(name);
            let (input, response, out) = ran(&data).await;
            assert_eq!(check(&input, response, &out), Ok(()), "{name}");
            // The Other Data of a BADTIME holds 6 octets, so the MAC ends 14 octets before the end.
            let failure = check(&input, response, &flipped(&out, 15)).unwrap_err();
            assert!(failure.contains("does not check"), "{name}: {failure}");
        }
    }

    /// An answer with a signature of the wrong kind fails: a refusal of the step that goes out as
    /// NOERROR, and the answer to a request that passed with a signed refusal in its place.
    #[tokio::test]
    async fn an_answer_of_the_wrong_code_fails() {
        let stale = seed("query-signed-stale-udp");
        let (input, response, out) = ran(&stale).await;
        let mut noerror = out.clone();
        // The low four bits of the code are the last octet of the flags.
        noerror[3] &= 0xf0;
        assert!(check(&input, response, &noerror).is_err());
        let fresh = seed("query-signed-a-udp");
        let (input, response, _) = ran(&fresh).await;
        let failure = check(&input, response, &out).unwrap_err();
        assert!(!failure.is_empty());
    }

    /// Over UDP the answer with its record fits the budget of the request: the whole answer over
    /// TCP, which is longer than any datagram, fails as an answer over UDP. Break: the room of the
    /// record dropped from the budget of a writer, so an answer with its record is longer than the
    /// request allows.
    #[tokio::test]
    async fn an_answer_over_the_budget_fails() {
        let tcp = seed("query-signed-big-tcp");
        let (_, _, whole) = ran(&tcp).await;
        // The query over UDP with a budget of 512, signed.
        let udp = seed("query-signed-big-udp-512");
        let input = query_input(&udp).unwrap();
        let failure = check(&input, Response::Answered, &whole).unwrap_err();
        assert!(failure.contains("in a budget of"), "{failure}");
    }

    /// A request that the TSIG step refuses gets its refusal out over a stream: a drop of the
    /// stale request over TCP fails, and over UDP passes. A dropped query leaves no bytes.
    #[tokio::test]
    async fn a_refusal_goes_out_over_a_stream() {
        let tcp = seed("query-signed-stale-tcp");
        let input = query_input(&tcp).unwrap();
        let failure = check(&input, Response::Drop, &[]).unwrap_err();
        assert!(failure.contains("no answer over a stream"), "{failure}");
        let udp = seed("query-signed-stale-udp");
        let input = query_input(&udp).unwrap();
        assert_eq!(check(&input, Response::Drop, &[]), Ok(()));
        assert!(check(&input, Response::Drop, &[0]).is_err());
    }

    /// The inputs of other modes are not of this one: a query with no record, one of another key,
    /// an update, a NOTIFY and a response.
    #[test]
    fn the_other_modes_keep_their_inputs() {
        let plain = message("nas.home.arpa", RecordType::A, None);
        let control = super::super::tests::input(0, &plain);
        assert!(query_input(&control).is_none(), "no record");
        assert!(
            query_input(&super::super::tests::badkey(0, wire(&plain))).is_none(),
            "another key"
        );
        let key = Arc::new(crate::notify::fuzzing::key().unwrap());
        for (opcode, bits) in [(Opcode::UPDATE, 5u8), (Opcode::NOTIFY, 4)] {
            let mut other = wire(&plain);
            other[2] = (other[2] & 0x87) | (bits << 3);
            tadoru_core::tsig::TsigAsked::sign(&mut other, Arc::clone(&key), NOW).unwrap();
            let mut data = vec![0, 4, 0xd0];
            data.extend_from_slice(&other);
            assert!(query_input(&data).is_none(), "{opcode:?}");
        }
        assert!(
            query_input(&seed("query-signed-a-udp")).is_some(),
            "the control"
        );
        let mut response = wire(&plain);
        response[2] |= 0x80;
        tadoru_core::tsig::TsigAsked::sign(&mut response, key, NOW).unwrap();
        let mut data = vec![0, 4, 0xd0];
        data.extend_from_slice(&response);
        assert!(query_input(&data).is_none(), "a response");
    }
}
