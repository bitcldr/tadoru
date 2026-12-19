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
//!   address makes this server an amplifier. The one exception is a packet
//!   whose records walk and whose TSIG record the TSIG step refuses: it gets
//!   the refusal of the step, FORMERR with no record or BADKEY with an
//!   unsigned one, since the service holds no key. Such a refusal copies the
//!   first question where its name is in full after the header, carries no
//!   option, and over UDP is never longer than its request. An update with
//!   such a record gets the refusal too, not the answer of its branch.
//! - A reply is a response, echoes the query's identifier, and echoes its
//!   questions. A client matches answers on those, so getting them wrong is
//!   worse than silence.
//! - A reply on a datagram transport fits the budget the query negotiated.
//! - A response is never answered, whatever it contains, because answering one
//!   starts a loop between two servers.
//! - Only an answer over DoT, DoH or DoQ to a query with an OPT record carries
//!   padding: one option, last, and to a block of 468 or the ceiling. Where it
//!   carries none, it had no room for the option, or it took an exit of step 5
//!   of the padded writer.
//! - An update (opcode 5) is read by its own reader, because `Message::parse`
//!   refuses the records of a deletion. A request whose header reads is
//!   answered: the header and the zone section where the update reads, and the
//!   header alone, FORMERR or REFUSED, where it does not. Over UDP the answer is
//!   never longer than the update and carries no Extended DNS Error, so a forged
//!   source gains nothing. Where the zone section would make it longer, as a name
//!   that points into the header does, the answer goes without the section and
//!   keeps its OPT record. The
//!   service holds one zone, `home.arpa`, whose policy names the client, so
//!   an update reaches every verdict of the branch.
//!   The zone is frozen for
//!   some inputs, and then an update that its policy lets in is REFUSED, with
//!   code 18 and the text `zone frozen` over a connection.
//! - The service holds three secondaries beside `home.arpa`: `copy.test`, the copy of a secondary
//!   whose deadline is a day ahead and that only `192.168.0.1` may ask, `corp.test`, which holds no
//!   copy, and `gone.test`, whose copy expired. An update at the apex of a secondary, from a sender
//!   that may ask it, is REFUSED, with code 18 and the text `a secondary zone takes no update` over
//!   a connection, DoH included. Below the apex it is NOTAUTH, and a sender that may not ask the
//!   zone gets the REFUSED of a name outside every zone. An answer for a name at or below
//!   `corp.test` or `gone.test` never has AA set with NOERROR or NXDOMAIN, and a plain query of
//!   data there gets SERVFAIL. An answer carries EDNS
//!   EXPIRE only with AA set, to a query that asked for it with no data. An answer for a name of
//!   `home.arpa` or `copy.test` in class IN, to such a query, with AA set, TC clear and an OPT
//!   record, carries it: the EXPIRE field of the SOA of `home.arpa`, and at most a day for
//!   `copy.test`.
//! - The service holds a catalog zone too, `catalog.invalid`, which `zone::catalog::build` makes
//!   with two members and whose `query_from` is the one of its kind, loopback alone. Both senders
//!   of the target are outside it. An answer for a name at or below it holds no record whose owner
//!   is at or below it, in any section, and does not carry AA with NOERROR. An update of it gets
//!   the REFUSED of a name outside every zone, with no code 18.
//! - A query over TCP or TLS, or over QUIC with a session below, whose first
//!   byte divided by 5 is odd goes through
//!   `DnsService::handle_stream`, the entry of a stream transport, and divided
//!   by 10 picks a client that the transfer rule of `home.arpa` names or a
//!   stranger. Its answer keeps every rule above. A stranger never gets a
//!   transfer, and gets REFUSED, FORMERR or BADVERS with every section empty
//!   to one, the same answer as for a name outside every zone.
//!   A transfer comes over TCP, or over TLS and QUIC on a session that the
//!   gate admits, and its messages read back through `Reader` to the records
//!   of the zone. With the gate shut, the first byte divided by 80 picks the
//!   session (0 none, 1 TLS 1.3 with a client key, 2 with none, 3 TLS 1.2,
//!   from the bytes 246, 247 and 249 alone, so never from a stranger), and a
//!   byte of a session takes QUIC too. `tls.test` and `pin.test` transfer on
//!   an encrypted channel, and the second with its key, alone. The checks live in
//!   `crates/pipeline/src/transfer/fuzzing.rs`, so `cargo test` runs the seeds
//!   through them.
//! - Divided by 20, an odd first byte opens the gate `Settings::ixfr` of that
//!   mode over zones whose lists hold differences, and takes UDP too, through
//!   `handle`. Each answer to the named client is the one that the fixture
//!   expects, a run of differences applies strictly to the version at the
//!   serial of the client and gives the zone, and a query over UDP reads no
//!   list. Divided by 40, an odd byte makes the budget of a transfer tight.
//! - Over plain UDP, an odd quotient of the first byte whose half of a half is even sends a query
//!   that is not an update from a stranger, three times to one service with a bar of two. The third
//!   answer is nothing, an answer with nothing in it and no Extended DNS Error, or the empty answer
//!   with TC set, each no longer than the query. The checks live in
//!   `crates/pipeline/src/stranger_fuzzing.rs`.
//! - A query whose header reads with opcode 4 is a NOTIFY, and goes to its own mode before every
//!   mode above. The control bytes pick the sender (the primary of a secondary zone, a host inside
//!   `notify_from`, or a stranger), a load balancer with a PROXY header, and a service with no slots
//!   of NOTIFY. A response or a request outside the profile of RFC 1996 gets no answer. A stranger
//!   gets no answer over UDP, and wakes nothing on any transport. NOERROR comes only with the one
//!   wake of a commit, and a commit can get no answer only over UDP. BADVERS answers only a request
//!   whose OPT names a version other than 0. The checks live in
//!   `crates/pipeline/src/notify/fuzzing.rs`.

#![no_main]

use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use std::sync::Arc;

use dns_proto::{Expire, Header, Message, MessageKind, Name, Opcode, Rcode, RecordType, Update};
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

/// The client of an input: `192.168.0.1`, which the rule of [`zones`] names, or `192.168.0.2`,
/// which it does not. Both are inside the default of `query_from`, so the rule decides, and not the
/// list.
fn sender(named: bool) -> [u8; 4] {
    match named {
        true => [192, 168, 0, 1],
        false => [192, 168, 0, 2],
    }
}

/// The text of the code 18 on the refusal of an update of a frozen zone.
const FROZEN: &str = "zone frozen";

/// The text of the code 18 on the refusal of an update of a secondary zone.
const SECONDARY: &str = "a secondary zone takes no update";

/// The secondaries of [`zones`], each with whether only `192.168.0.1` may ask it, by its
/// `query_from`. The default `query_from` holds both senders of the target.
const SECONDARIES: [(&str, bool); 3] = [
    ("copy.test", true),
    ("corp.test", false),
    ("gone.test", false),
];

/// The secondaries of [`zones`] that answer no name: `corp.test` holds no copy, and the copy of
/// `gone.test` expired.
const STOPPED: [&str; 2] = ["corp.test", "gone.test"];

/// The catalog zone of [`zones`], which answers loopback alone.
const CATALOG: &str = "catalog.invalid";

/// The catalog zone [`CATALOG`] as `config` builds it, with two members and the `query_from` of its
/// kind, loopback alone.
fn catalog() -> zone::Zone {
    let epoch = zone::catalog::Epoch::default();
    let listings = [
        zone::catalog::Listing::new(name("one.example"), epoch),
        zone::catalog::Listing::new(name("two.example"), epoch),
    ];
    let loopback = ["127.0.0.0/8", "::1/128"]
        .map(|range| dns_proto::IpNet::parse(range).expect("a range this target writes"));
    zone::catalog::build(
        id_of(CATALOG),
        name(CATALOG),
        &listings,
        dns_proto::Serial::new(1),
        zone::catalog::Timers::new(3_600, 600),
    )
    .expect("a catalog zone this target writes")
    .with_overrides(zone::Overrides::new(None, None, Some(loopback.to_vec())))
}

/// The longest EDNS EXPIRE of an answer of `copy.test`: its deadline is a day ahead when the
/// fixture is built.
const DAY: u32 = 86_400;

/// The EXPIRE field of the SOA of `home.arpa`, which each answer of it gives.
const HOME_EXPIRE: u32 = 604_800;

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
                    serial: dns_proto::Serial::new(1),
                    since: 0,
                };
                Arc::new(zones().with_frozen(&[(id, freeze)]))
            })
            .clone(),
    }
}

/// The name `text`, which this target writes.
fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name this target writes")
}

/// The id of the zone at `apex`.
fn id_of(apex: &str) -> zone::ZoneId {
    zone::ZoneId::new(&apex.replace('.', "-")).expect("an id this target writes")
}

/// The values of a secondary of `192.0.2.53`, that only `192.168.0.1` may ask where `only_named`.
fn of_a_secondary(only_named: bool) -> zone::Overrides {
    let query_from = only_named
        .then(|| vec![dns_proto::IpNet::parse("192.168.0.1").expect("a range this target writes")]);
    let primaries = vec![SocketAddr::from(([192, 0, 2, 53], 53))];
    zone::Overrides::new(None, None, query_from)
        .with_notifiers(zone::Notifiers::new(primaries, None))
}

/// The secondary at `apex` as `config` puts it in a set: the copy of a transfer of a small zone,
/// with the values of the secondary, and answering by a deadline a day ahead. The EXPIRE field of
/// its SOA is two weeks, which no answer of the copy gives.
fn copy_of(apex: &str, only_named: bool) -> zone::Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( 7 3600 600 1209600 300 )\n\
         @ IN NS ns.{apex}.\nns IN A 192.0.2.7\nwww IN A 192.0.2.80\n"
    );
    let sent = zone::Zone::read(id_of(apex), name(apex), &text).expect("a zone this target writes");
    let mut records: Vec<_> = sent.transfer_order().cloned().collect();
    // The closing SOA is the opening one again.
    records.pop();
    let served =
        zone::Zone::unloaded(id_of(apex), name(apex)).with_overrides(of_a_secondary(only_named));
    let deadline =
        zone::copy::CopyDeadline::new(SystemTime::now() + Duration::from_secs(DAY.into()));
    zone::copy::Copy::whole(id_of(apex), name(apex), records)
        .expect("a copy this target writes")
        .with_values_of(&served)
        .with_deadline(&deadline)
        .into_zone()
}

/// `home.arpa`, whose policy lets the client of every input change the A records below its apex,
/// over UDP too, the [`SECONDARIES`]: `copy.test`, `corp.test` with no copy, and `gone.test`,
/// whose copy is stopped `expired`, and the catalog zone [`CATALOG`]. Built once, because a zone
/// per input would measure the reader.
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
            let held = vec![
                held,
                copy_of("copy.test", true),
                zone::Zone::unloaded(id_of("corp.test"), name("corp.test"))
                    .with_overrides(of_a_secondary(false)),
                copy_of("gone.test", false),
                catalog(),
            ];
            let set = zone::Zones::new(held, zone::Served::Upstream)
                .expect("the zones this target writes");
            Arc::new(set.with_stopped(&[(id_of("gone.test"), Arc::from("expired"))]))
        })
        .clone()
}

fuzz_target!(|data: &[u8]| {
    // Three control bytes, then the query. The transport decides whether a
    // budget applies at all and whether the answer is padded, and the payload
    // size is half of what the budget is made from, so both come from the input.
    // The first byte picks the transport and a quotient through `fuzz_control`: modulo 5 below
    // 250, so the seeds of 0 and 1 kept UDP and TCP when the encrypted transports joined, and DoH
    // on HTTP/3 from 250, which no saved input starts with.
    if data.len() < 3 {
        return;
    }
    // A NOTIFY first, before every mode below that would take opcode 4.
    if let Some(checked) = runtime().block_on(pipeline::notify_for_fuzzing(data)) {
        if let Err(failure) = checked {
            panic!("{failure}");
        }
        return;
    }
    if let Some(checked) = runtime().block_on(pipeline::stream_for_fuzzing(data)) {
        if let Err(failure) = checked {
            panic!("{failure}");
        }
        return;
    }
    if let Some(checked) = runtime().block_on(pipeline::stranger_for_fuzzing(data)) {
        if let Err(failure) = checked {
            panic!("{failure}");
        }
        return;
    }
    let (transport, quotient) = pipeline::fuzz_control(data[0]);
    let server_limit = u16::from_be_bytes([data[1], data[2]]);
    let query = &data[3..];
    let update = Header::parse(query)
        .ok()
        .filter(|header| !header.is_response() && header.flags.opcode() == Opcode::UPDATE);
    // A query keeps the client inside `allow_recursion`, below.
    let named = update.is_none() || quotient % 2 == 0;
    // The next bit of the quotient freezes `home.arpa` for an update. The seeds below 10 keep it
    // served.
    let frozen = update.is_some() && (quotient / 2) % 2 == 1;

    let ctx = QueryContext::new(
        // A client the default `allow_recursion` holds. The documentation address `192.0.2.1` is
        // outside it, so every well-formed query stopped at the access list and the target fuzzed
        // the refusal rather than the pipeline. Found by review.
        //
        // The quotient of the first byte picks the sender of an update: the client that the rule
        // of `home.arpa` names, or one it does not. The seeds of 0 to 4 keep the first, and so
        // does every query that is not an update.
        pipeline::PeerAddress::new(SocketAddr::from((sender(named), 53535))).expect("not mapped"),
        SocketAddr::from(([192, 0, 2, 53], 53)),
        transport,
        server_limit,
        pipeline::Relays::PLAIN,
    );

    // `handle` writes into an empty buffer. The transports give it a fresh one,
    // and the SERVFAIL path clears what it is given, so anything already there
    // would be lost rather than kept.
    let mut out = Vec::new();
    // No ceiling of the policy, so the limit of the input alone decides the size of an answer,
    // as it did before `edns_answer_payload`.
    let service = DnsService::new()
        .with_zones(zones_of(frozen))
        .with_answer_payload(u16::MAX);
    let outcome = runtime().block_on(async { service.handle(query, ctx, &mut out).await });

    // A request whose TSIG record the TSIG step refuses gets the refusal of the step, an update
    // too, whatever the rest of it says. The service holds no key.
    if let Some(refused) = pipeline::refusal_for_fuzzing(query, &out, transport) {
        match outcome {
            Response::Drop if transport.is_datagram() => {
                assert!(out.is_empty(), "a dropped query must leave nothing to send");
            }
            // Over a stream every refusal of the step goes out.
            Response::Drop => panic!("a request that the TSIG step refuses got no answer over a stream"),
            _ => {
                if let Err(failure) = refused {
                    panic!("{failure}");
                }
            }
        }
        return;
    }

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

    if outcome == Response::Drop {
        assert!(out.is_empty(), "a dropped query must leave nothing to send");
        return;
    }

    // The rules of every answer, which the stream mode checks too: the query was a query, and the
    // answer reads, carries the QR bit, echoes the id and the question, fits the budget of a
    // datagram, and is padded as its transport asks.
    if let Err(failure) = pipeline::answer_for_fuzzing(query, &out, transport, server_limit) {
        panic!("{failure}");
    }
    check_secondaries(query, &out);
    check_catalog(&out);
});

/// The rule of the catalog zone in the module documentation, over an answer that keeps the rules of
/// every answer, so it reads.
fn check_catalog(out: &[u8]) {
    let answer = Message::parse(out).expect("an answer we wrote reads");
    let Some(question) = answer.questions.first() else {
        return;
    };
    let under = |owner: &Name<'_>| owner.is_subdomain_of(&name(CATALOG));
    if !under(&question.name) {
        return;
    }
    let sections = [&answer.answers, &answer.authorities, &answer.additionals];
    if let Some(record) = sections.into_iter().flatten().find(|record| under(&record.name)) {
        panic!(
            "an answer of {} holds the record {} of a catalog zone that answers loopback alone",
            question.name, record.name
        );
    }
    assert!(
        !(answer.flags.authoritative() && answer.rcode() == Rcode::NOERROR),
        "an answer of {} carries AA with NOERROR from a catalog zone that answers loopback alone",
        question.name
    );
}

/// Whether `request` is a plain query, which a zone answers by its state: opcode QUERY, one
/// question in class IN of a type of data, no DS, which the zone above answers, no record outside
/// the OPT record, and an OPT record of version 0 with no option but EDNS EXPIRE and padding.
/// Every sender of the target may ask `corp.test` and `gone.test`.
fn plain(request: &Message<'_>) -> bool {
    let [question] = request.questions.as_slice() else {
        return false;
    };
    request.flags.opcode() == Opcode::QUERY
        && question.qclass == dns_proto::Class::IN
        && question.qtype.is_data()
        && question.qtype != RecordType::DS
        && request.answers.is_empty()
        && request.authorities.is_empty()
        && request.additionals.is_empty()
        && request.edns.as_ref().is_none_or(|edns| {
            edns.version == 0
                && edns
                    .options()
                    .all(|(code, _)| code == 9 || code == dns_proto::PADDING)
        })
}

/// The rules of the secondaries and of EDNS EXPIRE in the module documentation, over an answer
/// that keeps the rules of every answer, so both read.
fn check_secondaries(query: &[u8], out: &[u8]) {
    let request = Message::parse(query).expect("a query that was answered reads");
    let answer = Message::parse(out).expect("an answer we wrote reads");
    let flags = answer.flags;
    let Some(question) = answer.questions.first() else {
        return;
    };
    let under = |apex: &str| question.name.is_subdomain_of(&name(apex));
    if STOPPED.into_iter().any(under) {
        assert!(
            !(flags.authoritative() && matches!(answer.rcode(), Rcode::NOERROR | Rcode::NXDOMAIN)),
            "a secondary that answers no name answered {:?} with AA set",
            answer.rcode()
        );
        if plain(&request) {
            assert_eq!(
                answer.rcode(),
                Rcode::SERVFAIL,
                "a plain query of a secondary that answers no name"
            );
        }
    }
    let asked = request
        .edns
        .as_ref()
        .is_some_and(|edns| edns.expire() == Some(Expire::Asked));
    let expire = answer.edns.as_ref().and_then(|edns| edns.expire());
    if expire.is_some() {
        assert!(
            asked && flags.authoritative(),
            "EDNS EXPIRE {expire:?} with AA {} to a query that asked {asked}",
            flags.authoritative()
        );
    }
    let given = asked
        && flags.authoritative()
        && !flags.truncated()
        && answer.edns.is_some()
        && question.qclass == dns_proto::Class::IN;
    if given && under("home.arpa") {
        assert_eq!(
            expire,
            Some(Expire::Seconds(HOME_EXPIRE)),
            "the EXPIRE of a primary"
        );
    }
    if given && under("copy.test") {
        assert!(
            matches!(expire, Some(Expire::Seconds(seconds)) if seconds <= DAY),
            "the EXPIRE of a copy a day from its deadline: {expire:?}"
        );
    }
}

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

/// The verdict on the zone section alone, by the rules of RFC 2136 section 3.1.1.
enum Alone {
    /// The apex of `home.arpa`, with whether its one rule names the sender.
    Primary(bool),
    /// The apex of a secondary, to a sender that may ask it.
    Secondary,
    /// The code of every other section.
    Code(Rcode),
}

/// The zone section alone: a secondary takes no update, and has no rule to name a sender, so a
/// sender that may ask it counts as named.
fn zone_alone(section: &dns_proto::Question<'_>, named: bool) -> Alone {
    if section.qclass != dns_proto::Class::IN {
        return Alone::Code(Rcode::REFUSED);
    }
    for (secondary, only_named) in SECONDARIES {
        let secondary = name(secondary);
        if section.name.is_subdomain_of(&secondary) {
            let inside = named || !only_named;
            return match (section.name == secondary, inside) {
                (true, true) => Alone::Secondary,
                (false, true) => Alone::Code(Rcode::NOTAUTH),
                (_, false) => Alone::Code(Rcode::REFUSED),
            };
        }
    }
    if !section.name.is_subdomain_of(&apex()) {
        return Alone::Code(Rcode::REFUSED);
    }
    match (section.name == apex(), named) {
        (true, named) => Alone::Primary(named),
        (false, true) => Alone::Code(Rcode::NOTAUTH),
        (false, false) => Alone::Code(Rcode::REFUSED),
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
                        Alone::Primary(true) => Rcode::FORMERR,
                        Alone::Primary(false) | Alone::Secondary => Rcode::REFUSED,
                        Alone::Code(code) => code,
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
    // A code goes over a connection alone, and only in an OPT record.
    let coded = !transport.is_datagram() && update.edns().is_some();
    match zone_alone(update.zone(), named) {
        Alone::Code(code) => (code, None),
        Alone::Primary(false) => (Rcode::REFUSED, None),
        // Before the refusal of DoH, which reads the policy of a primary.
        Alone::Secondary => (Rcode::REFUSED, coded.then_some(SECONDARY)),
        Alone::Primary(true) => {
            let held = zones().covering(&apex()).cloned();
            let sender = std::net::IpAddr::from([192, 168, 0, 1]);
            let over_wire = if transport == Transport::Udp {
                zone::Transport::Udp
            } else {
                zone::Transport::Stream
            };
            let allowed = !transport.is_http()
                && held.is_some_and(|zone| {
                    zone.allows(&update, &zone::Sender::new(sender, over_wire))
                });
            match (allowed, frozen) {
                (true, false) => (Rcode::NOTIMP, None),
                (true, true) => (Rcode::REFUSED, coded.then_some(FROZEN)),
                (false, _) => (Rcode::REFUSED, coded.then_some("")),
            }
        }
    }
}

/// The padding rules of the module documentation, which the crate holds for both modes.
fn check_padding(answer: &Message<'_>, request: &Message<'_>, transport: Transport, len: usize) {
    if let Err(failure) = pipeline::padding_for_fuzzing(answer, request, transport, len) {
        panic!("{failure}");
    }
}
