//! Fuzz the request pipeline: garbage in, silence out.
//!
//! `DnsService::handle` is the first code that sees bytes from the network with
//! nothing in front of it but a length check. Everything the other targets cover
//! is reachable from here, in the combination an attacker controls: a query, a
//! transport, and the budget the answer has to fit.
//!
//! The rules it must keep are all about what leaves the machine:
//!
//! - A packet we could not read gets no reply. A reply to a forged source
//!   address makes this server an amplifier.
//! - A reply is a response, echoes the query's identifier, and echoes its
//!   questions. A client matches answers on those, so getting them wrong is
//!   worse than silence.
//! - A reply on a datagram transport fits the budget the query negotiated.
//! - A response is never answered, whatever it contains, because answering one
//!   starts a loop between two servers.
//! - Only an answer over DoT, DoH or DoQ to a query with an OPT record carries
//!   padding: one option, last, and to a block of 468 or the ceiling. Where it
//!   carries none, it had no room for the option, or it took an exit of step 5
//!   of the padded writer (`08-encrypted-transports/05-padding.md`).
//! - An update (opcode 5) is read by its own reader, because `Message::parse`
//!   refuses the records of a deletion. A request whose header reads is
//!   answered: the header and the zone section where the update reads, and the
//!   header alone, FORMERR or REFUSED, where it does not. Over UDP the answer is
//!   never longer than the update and carries no Extended DNS Error, so a forged
//!   source gains nothing. Where the zone section would make it longer, as a name
//!   that points into the header does, the answer goes without the section and
//!   keeps its OPT record. The
//!   service holds one zone, `home.arpa`, whose policy names the client, so
//!   an update reaches every verdict of the branch
//!   (`09-authoritative-zones/05-dynamic-updates.md`). The zone is frozen for
//!   some inputs, and then an update that its policy lets in is REFUSED, with
//!   code 18 and the text `zone frozen` over a connection
//!   (`09-authoritative-zones/06-freeze-thaw.md`).

#![no_main]

use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Instant;

use std::sync::Arc;

use dns_proto::{
    Header, MAX_MESSAGE_LEN, Message, MessageKind, Name, Opcode, PADDING, Padding, Rcode,
    RecordType, Update,
};
use libfuzzer_sys::fuzz_target;
use pipeline::{DnsService, QueryContext, Response, Transport};
use tokio::runtime::Runtime;

/// One runtime for the whole run. Building one per input would measure tokio
/// rather than the pipeline.
fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a current-thread runtime")
    })
}

/// The client of an input: `192.168.0.1`, which the rule of [`zones`] names, or `198.51.100.7`.
fn sender(named: bool) -> [u8; 4] {
    match named {
        true => [192, 168, 0, 1],
        false => [198, 51, 100, 7],
    }
}

/// The text of the code 18 on the refusal of an update of a frozen zone.
const FROZEN: &str = "zone frozen";

/// [`zones`], frozen where `frozen` says so. Built once each.
fn zones_of(frozen: bool) -> Arc<zone::Zones> {
    static FROZEN_ZONES: OnceLock<Arc<zone::Zones>> = OnceLock::new();
    match frozen {
        false => zones(),
        true => FROZEN_ZONES
            .get_or_init(|| {
                let id = zone::ZoneId::new("home-arpa").expect("an id this target writes");
                let freeze = zone::journal::Frozen {
                    sequence: 1,
                    serial: 1,
                    since: 0,
                };
                Arc::new(zones().with_frozen(&[(id, freeze)]))
            })
            .clone(),
    }
}

/// `home.arpa`, whose policy lets the client of every input change the A records below its apex,
/// over UDP too. Built once, because a zone per input would measure the reader.
fn zones() -> Arc<zone::Zones> {
    static ZONES: OnceLock<Arc<zone::Zones>> = OnceLock::new();
    ZONES
        .get_or_init(|| {
            let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                        ns IN A 192.168.0.53\nnas IN A 192.168.0.10\n";
            let apex = Name::from_text("home.arpa").expect("a name this target writes");
            let id = zone::ZoneId::new("home-arpa").expect("an id this target writes");
            let rule = zone::UpdateRule::new(
                vec![dns_proto::IpNet::parse("192.168.0.1").expect("a range this target writes")],
                vec![
                    zone::NamePattern::parse("*.home.arpa").expect("a pattern this target writes"),
                ],
                zone::UpdateTypes::Only(vec![RecordType::A]),
                true,
            );
            let held = zone::Zone::read(id, apex, text)
                .expect("a zone this target writes")
                .with_policy(rule.and_then(|rule| zone::UpdatePolicy::new(vec![rule])));
            Arc::new(
                zone::Zones::new(vec![held], zone::Served::Upstream)
                    .expect("one zone this target writes"),
            )
        })
        .clone()
}

fuzz_target!(|data: &[u8]| {
    // Three control bytes, then the query. The transport decides whether a
    // budget applies at all and whether the answer is padded, and the payload
    // size is half of what the budget is made from, so both come from the input.
    // The first byte modulo 5 picks the transport, so the seeds of 0 and 1 kept
    // UDP and TCP when the encrypted transports joined.
    if data.len() < 3 {
        return;
    }
    let transport = match data[0] % 5 {
        0 => Transport::Udp,
        1 => Transport::Tcp,
        2 => Transport::Tls,
        3 => Transport::Https,
        _ => Transport::Quic,
    };
    let server_limit = u16::from_be_bytes([data[1], data[2]]);
    let query = &data[3..];
    let update = Header::parse(query)
        .ok()
        .filter(|header| !header.is_response() && header.flags.opcode() == Opcode::UPDATE);
    // A query keeps the client inside `allow_recursion`, below.
    let named = update.is_none() || (data[0] / 5) % 2 == 0;
    // The next bit of the quotient freezes `home.arpa` for an update. The seeds below 10 keep it
    // served.
    let frozen = update.is_some() && (data[0] / 10) % 2 == 1;

    let ctx = QueryContext {
        // A client the default `allow_recursion` holds. The documentation address `192.0.2.1` is
        // outside it, so every well-formed query stopped at the access list and the target fuzzed
        // the refusal rather than the pipeline. Found by review
        // (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
        //
        // The quotient of the first byte picks the sender of an update: the client that the rule
        // of `home.arpa` names, or one it does not. The seeds of 0 to 4 keep the first, and so
        // does every query that is not an update.
        client: pipeline::PeerAddress::new(SocketAddr::from((sender(named), 53535)))
            .expect("not mapped"),
        arrived_on: SocketAddr::from(([192, 0, 2, 53], 53)),
        transport,
        max_udp_payload: server_limit,
        received_at: Instant::now(),
        client_address: None,
        relays: pipeline::Relays::PLAIN,
        gate: None,
    };

    // `handle` writes into an empty buffer. The transports give it a fresh one,
    // and the SERVFAIL path clears what it is given, so anything already there
    // would be lost rather than kept.
    let mut out = Vec::new();
    let service = DnsService::new().with_zones(zones_of(frozen));
    let outcome = runtime().block_on(async { service.handle(query, ctx, &mut out).await });

    if let Some(header) = update {
        check_update(
            query,
            header,
            &out,
            outcome,
            transport,
            server_limit,
            named,
            frozen,
        );
        return;
    }

    let parsed = Message::parse(query);

    if outcome == Response::Drop {
        assert!(out.is_empty(), "a dropped query must leave nothing to send");
        return;
    }

    // Anything we send has to be readable, or the client cannot use it.
    let answer = Message::parse(&out).expect("an answer we wrote must parse");
    let request = parsed.expect("a query we answered must have parsed");

    assert_eq!(
        request.flags.kind(),
        MessageKind::Query,
        "answering a response starts a loop between two servers"
    );
    assert_eq!(
        answer.flags.kind(),
        MessageKind::Response,
        "an answer must carry the QR bit"
    );
    assert_eq!(
        answer.id, request.id,
        "the client matches answers on the id"
    );
    assert_eq!(
        answer.questions, request.questions,
        "the client matches answers on the question"
    );

    if transport.is_datagram() {
        let budget = usize::from(request.effective_payload_size(server_limit));
        assert!(
            out.len() <= budget,
            "wrote {} bytes into a budget of {budget}",
            out.len()
        );
    }

    check_padding(&answer, &request, transport, out.len());
});

/// The rules of an update in the module documentation.
#[allow(clippy::too_many_arguments)]
fn check_update(
    query: &[u8],
    header: Header,
    out: &[u8],
    outcome: Response,
    transport: Transport,
    server_limit: u16,
    named: bool,
    frozen: bool,
) {
    assert_eq!(
        outcome,
        Response::Answered,
        "an update whose header reads is answered"
    );
    let answer = Message::parse(out).expect("an answer we wrote must parse");
    assert_eq!(
        answer.flags.kind(),
        MessageKind::Response,
        "an answer must carry the QR bit"
    );
    assert_eq!(answer.id, header.id, "the client matches answers on the id");
    let flags = answer.flags;
    assert_eq!(
        flags.opcode(),
        Opcode::UPDATE,
        "the answer keeps the opcode"
    );
    assert!(
        !(flags.authoritative()
            || flags.truncated()
            || flags.recursion_desired()
            || flags.recursion_available()
            || flags.authentic_data()
            || flags.checking_disabled()),
        "the Z field of an update goes back clear"
    );
    assert!(answer.answers.is_empty() && answer.authorities.is_empty());
    let codes: Vec<(u16, String)> = answer
        .edns
        .iter()
        .flat_map(|edns| edns.extended_errors())
        .map(|error| {
            error.map_or((0, String::new()), |error| {
                (error.code().value(), error.text().to_owned())
            })
        })
        .collect();
    let (rcode, text) = expected(query, transport, named, frozen);
    assert_eq!(answer.rcode(), rcode, "the verdict on the update");
    match Update::parse(query) {
        Ok(update) => {
            // The answer goes without the zone section over UDP where the section would outgrow
            // the update.
            let alone = transport.is_datagram() && answer.questions.is_empty();
            if alone {
                // Only where the whole answer did not fit: the header, the zone section and the
                // OPT record of the response, against the budget and the length of the update.
                let opt = if update.edns().is_some() { 11 } else { 0 };
                let whole = Header::LEN + update.zone().wire_len() + opt;
                let budget = usize::from(
                    update
                        .edns()
                        .map_or(dns_proto::Edns::MIN_PAYLOAD_SIZE, |edns| {
                            edns.effective_payload_size(server_limit)
                        }),
                );
                assert!(
                    whole > budget.min(query.len()),
                    "the zone section went without need"
                );
            }
            assert_eq!(
                answer.edns.is_some(),
                update.edns().is_some(),
                "an OPT record for one, with the zone section or without it"
            );
            if !alone {
                assert_eq!(
                    answer.questions,
                    [update.zone().clone()],
                    "the zone section is echoed"
                );
                let want: Vec<(u16, String)> = text
                    .map(|text| (18, String::from(text)))
                    .into_iter()
                    .collect();
                assert_eq!(codes, want, "code 18");
            }
            let mut asked = Message::query(update.id(), Opcode::UPDATE, update.zone().clone());
            asked.edns = update.edns().cloned();
            if transport.is_datagram() {
                let budget = usize::from(asked.effective_payload_size(server_limit));
                assert!(
                    out.len() <= budget,
                    "wrote {} bytes into a budget of {budget}",
                    out.len()
                );
            }
            check_padding(&answer, &asked, transport, out.len());
        }
        Err(_) => assert_eq!(
            out.len(),
            12,
            "an update that did not read gets the header alone"
        ),
    }
    if transport.is_datagram() {
        assert!(
            codes.is_empty(),
            "an Extended DNS Error in an answer to an update over UDP"
        );
        assert!(
            out.len() <= query.len(),
            "an answer of {} bytes to an update of {} over UDP",
            out.len(),
            query.len()
        );
    }
}

/// The apex of the one zone of the service.
fn apex() -> Name<'static> {
    Name::from_text("home.arpa").expect("a name this target writes")
}

/// The zone section alone, by the rules of RFC 2136 section 3.1.1 and the feature file: `Ok`
/// where it names `home.arpa`, with whether the one rule names the sender, and the code otherwise.
fn zone_alone(section: &dns_proto::Question<'_>, named: bool) -> Result<bool, Rcode> {
    if section.qclass != dns_proto::Class::IN || !section.name.is_subdomain_of(&apex()) {
        return Err(Rcode::REFUSED);
    }
    match (section.name == apex(), named) {
        (true, named) => Ok(named),
        (false, true) => Err(Rcode::NOTAUTH),
        (false, false) => Err(Rcode::REFUSED),
    }
}

/// The code of the answer to `query`, and the text of the code 18 it carries where it carries one,
/// read without the branch of the pipeline.
fn expected(
    query: &[u8],
    transport: Transport,
    named: bool,
    frozen: bool,
) -> (Rcode, Option<&'static str>) {
    let update = match Update::parse(query) {
        Ok(update) => update,
        Err(dns_proto::ProtoError::UpdateZoneClass { .. }) => return (Rcode::REFUSED, None),
        Err(
            dns_proto::ProtoError::UpdateZoneCount { .. }
            | dns_proto::ProtoError::UpdateZoneType { .. },
        ) => return (Rcode::FORMERR, None),
        Err(_) => {
            let code = match dns_proto::Question::parse(query, Header::LEN) {
                Ok((section, _)) if section.qtype == RecordType::SOA => {
                    match zone_alone(&section, named) {
                        Ok(true) => Rcode::FORMERR,
                        Ok(false) => Rcode::REFUSED,
                        Err(code) => code,
                    }
                }
                _ => Rcode::FORMERR,
            };
            return (code, None);
        }
    };
    if update.edns().is_some_and(|edns| edns.version > 0) {
        return (Rcode::BADVERS, None);
    }
    match zone_alone(update.zone(), named) {
        Err(code) => (code, None),
        Ok(false) => (Rcode::REFUSED, None),
        Ok(true) => {
            let held = zones().covering(&apex()).cloned();
            let sender = std::net::IpAddr::from([192, 168, 0, 1]);
            let allowed = transport != Transport::Https
                && held
                    .is_some_and(|zone| zone.allows(&update, sender, transport == Transport::Udp));
            // A code goes over a connection alone, and only in an OPT record.
            let coded = !transport.is_datagram() && update.edns().is_some();
            match (allowed, frozen) {
                (true, false) => (Rcode::NOTIMP, None),
                (true, true) => (Rcode::REFUSED, coded.then_some(FROZEN)),
                (false, _) => (Rcode::REFUSED, coded.then_some("")),
            }
        }
    }
}

/// The padding rules of the module documentation.
fn check_padding(answer: &Message<'_>, request: &Message<'_>, transport: Transport, len: usize) {
    let options: Vec<u16> = answer
        .edns
        .iter()
        .flat_map(|edns| edns.options())
        .map(|(code, _)| code)
        .collect();
    let paddings: Vec<usize> = options
        .iter()
        .enumerate()
        .filter(|(_, code)| **code == PADDING)
        .map(|(index, _)| index)
        .collect();
    assert!(paddings.len() <= 1, "two padding options");
    if let Some(&index) = paddings.first() {
        assert_eq!(index + 1, options.len(), "the padding option is not last");
    }
    let padded = !paddings.is_empty();
    let ceiling = match (transport, &request.edns) {
        (Transport::Udp | Transport::Tcp, _) | (_, None) => {
            assert!(
                !padded,
                "padding over {transport:?} or without an OPT record"
            );
            return;
        }
        (Transport::Tls, Some(edns)) => usize::from(edns.effective_payload_size(u16::MAX)),
        (Transport::Https | Transport::Quic, Some(_)) => MAX_MESSAGE_LEN,
    };
    let block = usize::from(Padding::RESPONSE_BLOCK);
    if padded {
        assert!(
            len <= ceiling,
            "padded to {len} past a ceiling of {ceiling}"
        );
        assert!(
            len % block == 0 || len == ceiling,
            "padded to {len}, neither a block nor the ceiling of {ceiling}"
        );
    } else {
        // No room for the option, or an exit of step 5, which needs a padded
        // length past offset 16383.
        let target = (len + 4).div_ceil(block).saturating_mul(block).min(ceiling);
        assert!(
            len + 4 > ceiling || target > 16383,
            "an answer of {len} over {transport:?} went out unpadded under a ceiling of {ceiling}"
        );
    }
}
