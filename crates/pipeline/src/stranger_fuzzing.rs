//! The stranger mode of the fuzz target `pipeline`: a query over plain UDP from a client outside
//! the recursion list, asked three times of one service whose bar is two. The checks live here, so
//! `cargo test` runs the seeds through them as the target does.
//!
//! An input is three control bytes, then the query, as the target reads every input. It is of this
//! mode where the first byte picks plain UDP by `fuzz_control`, its quotient is odd, and the
//! quotient divided by 4 is even, which leaves the inputs of the gate `Settings::ixfr` to the
//! stream mode, and where the query is not an update. The service holds `open.test`, which every
//! address may ask, with a name of four sets, a long TXT set and three aliases into `closed.test`,
//! which refuses the stranger. The checks:
//!
//! - Each answer keeps the rules of `answer_for_fuzzing`, which the mode of `handle` checks too.
//! - An answer to ANY with records holds one type at the name of the question, its signatures
//!   aside, and no record of another name.
//! - The third answer is past the bar. It is nothing, an answer with no record and no Extended DNS
//!   Error that is no longer than the query, or the empty answer with TC set, no record and no
//!   longer than the query. A refusal of the TSIG step is charged as an answer that carries
//!   something, so past the bar it is nothing.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use dns_proto::{Header, Message, Name, Opcode, Rcode};

use crate::{DnsService, QueryContext, Relays, Response, Settings, Transport};

/// The client of the mode: outside the recursion list of the default settings.
const STRANGER: [u8; 4] = [198, 51, 100, 7];

/// `open.test` and `closed.test`, built once.
fn zones() -> Arc<zone::Zones> {
    static ZONES: OnceLock<Arc<zone::Zones>> = OnceLock::new();
    ZONES
        .get_or_init(|| {
            let long = format!("\"{}\"", "t".repeat(200));
            let open = format!(
                "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\nhost IN A 192.0.2.10\nhost IN AAAA 2001:db8::10\n\
                 host IN MX 10 mail.open.test.\nhost IN TXT \"one\"\n\
                 long IN TXT {long} {long} {long}\nsub IN NS ns.sub\nns.sub IN A 192.0.2.53\n\
                 a1 IN CNAME a2\na2 IN CNAME a3\na3 IN CNAME www.closed.test.\n"
            );
            let read = |id: &str, apex: &str, text: &str| {
                let id = zone::ZoneId::new(id).ok()?;
                let apex = Name::from_text(apex)?;
                zone::Zone::read(id, apex, text).ok()
            };
            let house = dns_proto::IpNet::parse("10.0.0.0/8");
            let zones = [
                read("open-test", "open.test", &open),
                read(
                    "closed-test",
                    "closed.test",
                    "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                     ns IN A 10.0.0.1\nwww IN A 10.0.0.2\n",
                )
                .map(|zone| {
                    zone.with_overrides(zone::Overrides::new(
                        None,
                        None,
                        Some(house.into_iter().collect()),
                    ))
                }),
            ];
            let zones = zones.into_iter().flatten().collect();
            Arc::new(zone::Zones::new(zones, zone::Served::Locally).unwrap_or_default())
        })
        .clone()
}

/// The query of an input of this mode, with the size limit of the server, or `None` for an input
/// of another mode.
fn stranger_input(data: &[u8]) -> Option<(u16, &[u8])> {
    let [control, high, low, query @ ..] = data else {
        return None;
    };
    let (transport, quotient) = crate::transfer::fuzz_control(*control);
    if transport != Transport::Udp || quotient % 2 == 0 || (quotient / 4) % 2 == 1 {
        return None;
    }
    let update = Header::parse(query)
        .is_ok_and(|header| !header.is_response() && header.flags.opcode() == Opcode::UPDATE);
    (!update).then_some((u16::from_be_bytes([*high, *low]), query))
}

/// The checks of the module documentation, for the target: `None` where the input is not of the
/// stranger mode, and the rule that failed otherwise.
pub async fn stranger_for_fuzzing(data: &[u8]) -> Option<Result<(), String>> {
    let (server_limit, query) = stranger_input(data)?;
    let service = DnsService::new()
        .with_zones(zones())
        .with_answer_payload(u16::MAX);
    let running = service.settings();
    let world = ["0.0.0.0/0", "::/0"]
        .iter()
        .filter_map(|net| dns_proto::IpNet::parse(net))
        .collect();
    service.reload(
        tadoru_core::Revision::new(1),
        Settings {
            zone_query_from: world,
            rates: tadoru_core::RateLimits::new(2, Vec::new()).with_strangers(2, 0),
            ..running
        },
    );
    let mut last = (Response::Drop, Vec::new());
    for _ in 0..3 {
        let ctx = QueryContext::new(
            crate::PeerAddress::new(SocketAddr::from((STRANGER, 53535)))?,
            SocketAddr::from(([192, 0, 2, 53], 53)),
            Transport::Udp,
            server_limit,
            Relays::PLAIN,
        );
        let mut out = Vec::new();
        let outcome = service.handle(query, ctx, &mut out).await;
        if outcome == Response::Drop && !out.is_empty() {
            return Some(Err(String::from("a dropped query left bytes to send")));
        }
        if outcome != Response::Drop
            && let Err(failure) = crate::transfer::fuzzing::answer_for_fuzzing(
                query,
                &out,
                Transport::Udp,
                server_limit,
            )
        {
            return Some(Err(failure));
        }
        if let Err(failure) = one_set_over_udp(query, &out) {
            return Some(Err(failure));
        }
        last = (outcome, out);
    }
    if crate::transfer::fuzzing::step_refusal(query, Transport::Udp).is_some()
        && last.0 != Response::Drop
    {
        return Some(Err(String::from(
            "a refusal of the TSIG step went out past the bar",
        )));
    }
    Some(past_the_bar(query, &last.0, &last.1))
}

/// The rule of ANY over plain UDP: an answer with records holds one type at the name of the
/// question, the signatures of that type aside, and nothing of another name, as no zone of the
/// fixture holds a DNAME.
fn one_set_over_udp(query: &[u8], out: &[u8]) -> Result<(), String> {
    let (Ok(asked), Ok(answer)) = (Message::parse(query), Message::parse(out)) else {
        return Ok(());
    };
    let Some(question) = asked.questions.first() else {
        return Ok(());
    };
    if question.qtype != dns_proto::RecordType::ANY || answer.rcode() != Rcode::NOERROR {
        return Ok(());
    }
    let mut types = Vec::new();
    for record in &answer.answers {
        if record.name != question.name {
            return Err(format!("ANY over UDP kept a record of {}", record.name));
        }
        let rtype = match &record.rdata {
            dns_proto::RData::Rrsig(signature) => signature.type_covered(),
            _ => record.record_type(),
        };
        if !types.contains(&rtype) {
            types.push(rtype);
        }
    }
    match types.len() {
        0 | 1 => Ok(()),
        _ => Err(format!("ANY over UDP kept the types {types:?}")),
    }
}

/// The rule of the third answer, which is past the bar.
fn past_the_bar(query: &[u8], outcome: &Response, out: &[u8]) -> Result<(), String> {
    if *outcome == Response::Drop {
        return Ok(());
    }
    let answer = Message::parse(out).map_err(|error| format!("an answer that reads: {error}"))?;
    let empty =
        answer.answers.is_empty() && answer.authorities.is_empty() && answer.additionals.is_empty();
    // An answer with nothing in it, no Extended DNS Error and no longer than the query is not
    // counted, whatever its code: a bare REFUSED, FORMERR or NOTIMP.
    let coded = answer
        .edns
        .as_ref()
        .is_some_and(|edns| edns.extended_errors().next().is_some());
    if empty && !coded && out.len() <= query.len() {
        return Ok(());
    }
    if !answer.flags.truncated() || !empty {
        return Err(format!(
            "past the bar a stranger got {} with {} records and TC {}",
            answer.rcode(),
            answer.answers.len() + answer.authorities.len() + answer.additionals.len(),
            answer.flags.truncated()
        ));
    }
    if out.len() > query.len() {
        return Err(format!(
            "an empty answer of {} octets to a query of {}",
            out.len(),
            query.len()
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A query of `name` and `qtype` with an OPT record, behind the control bytes of this mode:
    /// plain UDP with a quotient of 1, and a limit of 1232.
    fn input(name: &str, qtype: dns_proto::RecordType) -> Vec<u8> {
        let question = dns_proto::Question {
            name: Name::from_text(name).expect("a name"),
            qtype,
            qclass: dns_proto::Class::IN,
        };
        let mut message = Message::query(0x1234, Opcode::QUERY, question);
        message.edns = Some(dns_proto::Edns::new(1232));
        let mut query = Vec::new();
        message.write(&mut query).expect("a query");
        let mut data = vec![5, 0x04, 0xd0];
        data.extend_from_slice(&query);
        data
    }

    /// The seeds of the mode, each a name this test names: `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p
    /// pipeline seeds` writes them to `fuzz/seeds/pipeline/`, and each passes the checks here.
    fn seeds() -> Vec<(&'static str, Vec<u8>)> {
        use dns_proto::RecordType;
        vec![
            ("stranger-any", input("host.open.test", RecordType::ANY)),
            ("stranger-txt", input("long.open.test", RecordType::TXT)),
            ("stranger-aliases", input("a1.open.test", RecordType::A)),
            (
                "stranger-referral",
                input("www.sub.open.test", RecordType::A),
            ),
            (
                "stranger-outside",
                input("elsewhere.example", RecordType::A),
            ),
            ("stranger-badkey", of_a_stranger_key("host.open.test")),
        ]
    }

    /// [`input`] of an A query of `name` with a TSIG record of a key that the service does not
    /// hold, with MAC Size 0. The TSIG step refuses each copy with BADKEY, which the table of
    /// strangers charges, so the third copy gets nothing.
    fn of_a_stranger_key(name: &str) -> Vec<u8> {
        let mut data = input(name, dns_proto::RecordType::A);
        let mut query = data.split_off(3);
        let record = dns_proto::tsig::Tsig::new(
            Name::from_text("key.").unwrap(),
            Name::from_text("hmac-sha256.").unwrap(),
            1,
            300,
            0x1234,
        )
        .unwrap();
        dns_proto::tsig::append(&mut query, &record).unwrap();
        data.extend_from_slice(&query);
        data
    }

    #[tokio::test]
    async fn seeds_of_the_stranger_mode_are_written_and_hold() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/pipeline");
        for (name, data) in seeds() {
            assert!(stranger_input(&data).is_some(), "{name} is of the mode");
            let checked = stranger_for_fuzzing(&data).await.expect("of the mode");
            assert_eq!(checked, Ok(()), "{name}");
            let path = dir.join(name);
            if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
                std::fs::write(&path, &data).expect("a seed");
            }
            let held = std::fs::read(&path).unwrap_or_default();
            assert_eq!(
                held, data,
                "{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p pipeline seeds"
            );
        }
    }

    /// Each mode of the target keeps its inputs: an update, TCP, the ixfr gate and an even
    /// quotient are not of this mode.
    #[test]
    fn the_mode_takes_its_inputs_alone() {
        let any = input("host.open.test", dns_proto::RecordType::ANY);
        for control in [0u8, 1, 6, 10, 20, 25] {
            let mut other = any.clone();
            other[0] = control;
            assert!(stranger_input(&other).is_none(), "control {control}");
        }
        let mut update = any.clone();
        // The opcode is bits 3 to 6 of the third octet of the header; 5 is UPDATE.
        update[5] = (5 << 3) | (update[5] & 0x87);
        assert!(stranger_input(&update).is_none(), "an update");
    }

    /// The check of the third answer fails where a stranger past the bar got its answer, which is
    /// what the target would see without the table of strangers.
    #[tokio::test]
    async fn the_check_catches_a_full_answer_past_the_bar() {
        let data = input("host.open.test", dns_proto::RecordType::ANY);
        let query = &data[3..];
        let service = DnsService::new()
            .with_zones(zones())
            .with_answer_payload(u16::MAX);
        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(1),
            Settings {
                zone_query_from: vec![dns_proto::IpNet::parse("0.0.0.0/0").unwrap()],
                ..running
            },
        );
        let ctx = QueryContext::new(
            crate::PeerAddress::new(SocketAddr::from((STRANGER, 53535))).unwrap(),
            SocketAddr::from(([192, 0, 2, 53], 53)),
            Transport::Udp,
            1232,
            Relays::PLAIN,
        );
        let mut out = Vec::new();
        let outcome = service.handle(query, ctx, &mut out).await;
        assert!(past_the_bar(query, &outcome, &out).is_err());
    }
}
