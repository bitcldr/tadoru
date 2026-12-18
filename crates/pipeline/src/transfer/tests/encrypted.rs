//! The gate of the transport and its session, the channel of the requester, the text of a client
//! that the zone allows over TLS or QUIC alone, and the label `transport` with the fields of the
//! lines of a transfer.
//!
//! Each refusal has its allowed client beside it, and each control reads its stream back.

use super::signed::{checked, keyed, sealed, signed};
use super::*;
use crate::tests::browsing::Tally;
use crate::tests::tsig::{KEY, now};
use crate::transfer::{DESCENDANT, ENCRYPTED_ONLY, Ended, NEEDS_DOT, NEEDS_TLS_13};
use crate::{Alpn, Session, TlsVersion};
use dns_proto::KeyPin;

/// The client that the rules of these tests name.
const CLIENT: &str = "192.0.2.1";

/// The pin `n`, 32 octets of `n`.
fn pin(n: u8) -> KeyPin {
    KeyPin::new([n; KeyPin::LEN])
}

/// A session of `version` with the ALPN `alpn` and the client key `key`.
fn session(version: TlsVersion, alpn: Option<Alpn>, key: Option<KeyPin>) -> Session {
    Session {
        version,
        alpn,
        client_key: key,
    }
}

/// The session of DNS over TLS that carries a transfer, with the client key `key`.
fn dot(key: Option<KeyPin>) -> Session {
    session(TlsVersion::Tls13, Some(Alpn::Dot), key)
}

/// The session of DNS over QUIC, with the client key `key`.
fn doq(key: Option<KeyPin>) -> Session {
    session(TlsVersion::Tls13, Some(Alpn::Doq), key)
}

/// A context of `client` over `transport`, on the session `session` where there is one.
fn over(client: &str, transport: Transport, session: Option<Session>) -> QueryContext {
    let ctx = context(client, transport);
    match session {
        Some(session) => ctx.with_session(Arc::new(session)),
        None => ctx,
    }
}

/// A rule of the networks `from` that asks for an encrypted channel.
fn encrypted(from: &[&str]) -> zone::TransferRule {
    zone::TransferRule::new(nets(from))
        .expect("a rule this test wrote")
        .with_encrypted(true)
}

/// A rule of the networks `from` and the pins `pins`.
fn pinned(from: &[&str], pins: Vec<KeyPin>) -> zone::TransferRule {
    zone::TransferRule::with_client_keys(nets(from), Vec::new(), pins).expect("a rule")
}

/// The rules `rules` of one zone.
fn of(rules: Vec<zone::TransferRule>) -> zone::TransferRules {
    zone::TransferRules::new(rules).expect("rules this test wrote")
}

/// A service with `example.test.` under its own `rules`, and `query_from` where it names one.
fn guarded(rules: Vec<zone::TransferRule>, query_from: Option<&[&str]>) -> DnsService {
    service(
        vec![zone_of(
            "example.test.",
            EXAMPLE,
            query_from,
            Some(of(rules)),
        )],
        zone::TransferRules::default(),
    )
}

/// Code 18 with the text `text`.
fn with_text(text: &str) -> (Rcode, Vec<(u16, String)>) {
    (Rcode::REFUSED, vec![(18, text.to_owned())])
}

/// What `run` logs at the level of debug and above.
async fn logged<F: std::future::Future<Output = ()>>(run: F) -> String {
    let (kept, guard) = crate::capture::logging(tracing::Level::DEBUG);
    run.await;
    drop(guard);
    kept.text()
}

/// The lines of `logs` that say `message`.
fn lines<'l>(logs: &'l str, message: &str) -> Vec<&'l str> {
    logs.lines().filter(|line| line.contains(message)).collect()
}

/// What `handle` answers `message` from `ctx`, with the bytes it wrote.
async fn single_of(service: &DnsService, message: &Message<'_>, ctx: QueryContext) -> Vec<u8> {
    let mut out = Vec::new();
    let answered = service.handle(&wire(message), ctx, &mut out).await;
    assert_eq!(answered, Response::Answered);
    out
}

/// The code and the Extended DNS Errors of the answer in `out`.
fn codes(out: &[u8]) -> (Rcode, Vec<(u16, String)>) {
    coded(&(Streamed::Once(Response::Answered), out.to_vec()))
}

/// The text and the reason of a refusal of the gate, or `None` for a row that transfers.
type Refusal = Option<(String, &'static str)>;

/// Each row of the gate of step 1, through the stream entry, with and without an OPT record, and
/// the reason of its debug line. The same row through `handle` is refused as today. The IXFR over
/// UDP behind `Incremental` goes through `handle` and gets its SOA. Breaks: admit TLS 1.2, skip
/// the ALPN, admit TLS through `handle`, or read a TLS context with no session as encrypted.
#[tokio::test]
async fn the_gate_of_each_transport_and_session() {
    let service = example();
    let refused = |text: &str, reason: &'static str| Some((text.to_owned(), reason));
    let rows: Vec<(Transport, Option<Session>, Refusal)> = vec![
        (Transport::Tcp, None, None),
        (Transport::Tcp, Some(dot(Some(pin(1)))), None),
        (Transport::Tls, Some(dot(None)), None),
        (Transport::Tls, Some(dot(Some(pin(1)))), None),
        (
            Transport::Tls,
            Some(session(TlsVersion::Tls12, Some(Alpn::Dot), None)),
            refused(NEEDS_TLS_13, "tls-version"),
        ),
        (
            Transport::Tls,
            Some(session(TlsVersion::Tls12, None, None)),
            refused(NEEDS_TLS_13, "tls-version"),
        ),
        (
            Transport::Tls,
            Some(session(TlsVersion::Tls13, None, None)),
            refused(NEEDS_DOT, "tls-alpn"),
        ),
        (
            Transport::Tls,
            Some(session(TlsVersion::Tls13, Some(Alpn::Doq), None)),
            refused(NEEDS_DOT, "tls-alpn"),
        ),
        (Transport::Tls, None, refused("", "transport")),
        (Transport::Quic, Some(doq(None)), None),
        (
            Transport::Quic,
            Some(session(TlsVersion::Tls12, Some(Alpn::Doq), None)),
            refused("", "tls-version"),
        ),
        (
            Transport::Quic,
            Some(session(TlsVersion::Tls13, Some(Alpn::Dot), None)),
            refused("", "tls-alpn"),
        ),
        (Transport::Quic, None, refused("", "transport")),
        (Transport::Https, Some(dot(None)), refused("", "transport")),
        (Transport::Http3, Some(doq(None)), refused("", "transport")),
    ];
    for (transport, session, refusal) in rows {
        let row = format!("{transport:?} {session:?}");
        match &refusal {
            None => reads_whole(&transfer(
                ask(&service, &axfr(), over(CLIENT, transport, session)).await,
            )),
            Some((text, reason)) => {
                let mut asked = None;
                let logs = logged(async {
                    asked = Some(ask(&service, &axfr(), over(CLIENT, transport, session)).await);
                })
                .await;
                let asked = asked.expect("an answer");
                assert_eq!(coded(&asked), with_text(text), "{row}");
                assert!(single(&asked).0.answers.is_empty(), "{row}");
                let reason = format!("reason=\"{reason}\"");
                assert!(
                    lines(&logs, "refused a zone transfer")
                        .iter()
                        .any(|line| line.contains(&reason)),
                    "{row}: {logs}"
                );
                let mut bare = axfr();
                bare.edns = None;
                let asked = ask(&service, &bare, over(CLIENT, transport, session)).await;
                assert_eq!(coded(&asked), (Rcode::REFUSED, vec![]), "{row}");
            }
        }
        let out = single_of(&service, &axfr(), over(CLIENT, transport, session)).await;
        assert_eq!(codes(&out), prohibited(), "{row} through handle");
    }
    let incremental = {
        let settings = crate::Settings {
            ixfr: crate::Ixfr::Incremental,
            ..service.settings()
        };
        service.built_with(settings)
    };
    let current = ixfr(SERIAL);
    let out = single_of(&incremental, &current, context(CLIENT, Transport::Udp)).await;
    let answer = Message::parse(&out).expect("an answer");
    assert_eq!(answer.rcode(), Rcode::NOERROR);
    assert_eq!(answer.answers.len(), 1);
}

/// A refusal of step 1 spends no start. Under the default limits, 7 refusals of the session come
/// first. Then 6 AXFRs over TCP each get their transfer, each dropped before the next, so no place
/// is held. The seventh gets SERVFAIL at the limit of the starts. Break: the start before the
/// checks of the session.
#[tokio::test]
async fn a_refusal_of_the_session_spends_no_start() {
    let service = DnsService::new()
        .with_zones(set(vec![zone_of("example.test.", EXAMPLE, None, None)]))
        .open_to_every_address();
    let settings = crate::Settings {
        zone_transfer: rules(&[&[CLIENT]]),
        ..service.settings()
    };
    let service = service.built_with(settings);
    let refusals = [
        Some(session(TlsVersion::Tls12, Some(Alpn::Dot), None)),
        Some(session(TlsVersion::Tls12, Some(Alpn::Dot), None)),
        Some(session(TlsVersion::Tls12, None, None)),
        Some(session(TlsVersion::Tls13, None, None)),
        Some(session(TlsVersion::Tls13, Some(Alpn::Doq), None)),
        None,
        None,
    ];
    for session in refusals {
        let asked = ask(&service, &axfr(), over(CLIENT, Transport::Tls, session)).await;
        assert_eq!(coded(&asked).0, Rcode::REFUSED, "{session:?}");
    }
    for _ in 0..6 {
        drop(transfer(
            ask(&service, &axfr(), context(CLIENT, Transport::Tcp)).await,
        ));
    }
    let seventh = ask(&service, &axfr(), context(CLIENT, Transport::Tcp)).await;
    assert_eq!(coded(&seventh).0, Rcode::SERVFAIL);
}

/// A trusted PROXY header over TLS names the client, and makes no channel: with no session the
/// transfer is refused at the gate, and with a session of TLS 1.3 the same claim transfers.
#[tokio::test]
async fn a_trusted_proxy_claim_over_tls_without_a_session_is_refused() {
    let service = example();
    let settings = crate::Settings {
        proxy_protocol_from: nets(&["203.0.113.0/24"]),
        ..service.settings()
    };
    let service = service.built_with(settings);
    let behind = |session: Option<Session>| {
        over("203.0.113.9", Transport::Tls, session)
            .with_client_address(CLIENT.parse().expect("an address"))
            .expect("a claim a rule can name")
            .with_relays(Relays::Ip {
                proxy_header: true,
                http: None,
            })
    };
    let asked = ask(&service, &axfr(), behind(None)).await;
    assert_eq!(coded(&asked), prohibited());
    reads_whole(&transfer(
        ask(&service, &axfr(), behind(Some(dot(None)))).await,
    ));
}

/// A session on a context of plain TCP makes no encrypted channel. The zone has a rule that asks
/// for TLS or QUIC and a rule of a pin: over TCP with a session that shows the pin, the client gets
/// the refusal with its text, and over TLS the same session transfers. Break: the channel comes
/// from the session whatever the transport.
#[tokio::test]
async fn a_session_on_plain_tcp_makes_no_encrypted_channel() {
    let service = guarded(
        vec![encrypted(&[CLIENT]), pinned(&[CLIENT], vec![pin(1)])],
        None,
    );
    let shown = Some(dot(Some(pin(1))));
    let asked = ask(&service, &axfr(), over(CLIENT, Transport::Tcp, shown)).await;
    assert_eq!(coded(&asked), with_text(ENCRYPTED_ONLY));
    reads_whole(&transfer(
        ask(&service, &axfr(), over(CLIENT, Transport::Tls, shown)).await,
    ));
}

/// The text goes to a client that the zone allows over TLS or QUIC alone, and to nobody else. The
/// rule takes 192.0.2.0/24 over an encrypted channel. Over plain TCP, 192.0.2.1 gets the text.
/// 192.0.2.2 is inside the rule and outside the `query_from` of the zone, and the zone below takes
/// it. 192.0.2.3 is inside both, and the zone below refuses it. A stranger is outside the rule, and
/// 203.0.113.5 only a rule of a pin names. Each of them gets code 18 with no text. A name below the
/// apex from 192.0.2.1 gets the same. Over TLS, 192.0.2.1 transfers, and 192.0.2.3 gets the text of
/// the zone below. A stopped zone of the same rules gives 192.0.2.1 the text too. Breaks: the
/// second check skips `query_from`, skips the zone below, or every plain refusal gets the text.
#[tokio::test]
async fn the_text_goes_to_an_otherwise_allowed_client_alone() {
    let rules = || {
        of(vec![
            encrypted(&["192.0.2.0/24"]),
            pinned(&["203.0.113.5"], vec![pin(1)]),
        ])
    };
    let query_from: &[&str] = &["192.0.2.1", "192.0.2.3", "203.0.113.5"];
    let apex = zone_of("example.test.", EXAMPLE, Some(query_from), Some(rules()));
    let below = hosted_below("192.0.2.1", "192.0.2.2");
    let service = service(vec![apex, below], zone::TransferRules::default());
    let plain = |client: &str| context(client, Transport::Tcp);
    let asked = ask(&service, &axfr(), plain(CLIENT)).await;
    assert_eq!(coded(&asked), with_text(ENCRYPTED_ONLY));
    assert!(single(&asked).0.answers.is_empty());
    for client in ["192.0.2.2", "192.0.2.3", "198.51.100.7", "203.0.113.5"] {
        let asked = ask(&service, &axfr(), plain(client)).await;
        assert_eq!(coded(&asked), prohibited(), "{client}");
    }
    let www = query("www.example.test.", RecordType::AXFR, true);
    assert_eq!(
        coded(&ask(&service, &www, plain(CLIENT)).await),
        prohibited()
    );
    let tls = |client: &str| over(client, Transport::Tls, Some(dot(None)));
    reads_whole(&transfer(ask(&service, &axfr(), tls(CLIENT)).await));
    let asked = ask(&service, &axfr(), tls("192.0.2.3")).await;
    assert_eq!(coded(&asked), with_text(DESCENDANT));

    let id = zone::ZoneId::new("example-test").expect("an id");
    let served = set(vec![zone_of(
        "example.test.",
        EXAMPLE,
        Some(query_from),
        Some(rules()),
    )]);
    let (stopped, _cells) = crate::tests::expired::stopped_as(
        &served,
        &[(id, Arc::from("a test"))],
        crate::tests::expired::Stop::Published,
    );
    let stopped = example().with_zones(Arc::new(stopped));
    let asked = ask(&stopped, &axfr(), plain(CLIENT)).await;
    assert_eq!(coded(&asked), with_text(ENCRYPTED_ONLY));
    let asked = ask(&stopped, &axfr(), tls(CLIENT)).await;
    assert_eq!(coded(&asked).0, Rcode::SERVFAIL);
}

/// The zone at `lab.example.test.`, below the apex, whose `query_from` takes `first` and `second`.
fn hosted_below(first: &str, second: &str) -> zone::Zone {
    let text = "$TTL 300\n@ IN SOA ns.lab.example.test. admin.lab.example.test. \
                ( 1 3600 600 604800 300 )\n@ IN NS ns.lab.example.test.\nns IN A 192.0.2.54\n";
    zone_of("lab.example.test.", text, Some(&[first, second]), None)
}

/// A signed client keeps its key on each channel. The rule takes the address, the key and an
/// encrypted channel. Signed over plain TCP, the client gets the text. Signed over TLS, it gets the
/// transfer, each message signed. Unsigned over TLS, it gets code 18 with no text. Break: the
/// requester is built from the address alone, with no key.
#[tokio::test]
async fn a_signed_client_keeps_its_key_on_each_channel() {
    let key = Name::from_text(KEY).expect("a name");
    let rule = zone::TransferRule::with_keys(nets(&[CLIENT]), vec![key])
        .expect("a rule")
        .with_encrypted(true);
    let service = keyed(guarded(vec![rule], None));
    let (bytes, asked) = signed(&axfr(), 0x6100);
    let mut out = Vec::new();
    let streamed = service
        .handle_stream(&bytes, context(CLIENT, Transport::Tcp), &mut out)
        .await;
    assert!(matches!(streamed, Streamed::Once(Response::Answered)));
    let without = asked.check_reply(&out, now()).expect("a signed answer");
    assert_eq!(codes(&without), with_text(ENCRYPTED_ONLY));

    let (bytes, asked) = signed(&axfr(), 0x6101);
    let mut out = Vec::new();
    let streamed = service
        .handle_stream(
            &bytes,
            over(CLIENT, Transport::Tls, Some(dot(None))),
            &mut out,
        )
        .await;
    let streamed = transfer((streamed, out));
    let messages = checked(&asked, &sealed(&streamed));
    assert!(!messages.is_empty());

    let unsigned = ask(
        &service,
        &axfr(),
        over(CLIENT, Transport::Tls, Some(dot(None))),
    )
    .await;
    assert_eq!(coded(&unsigned), prohibited());
}

/// A rule of a pin takes the key of the session, over TLS and over QUIC alike: the right pin
/// transfers, and a wrong pin or a session with no key gets code 18 with no text. Breaks: the
/// channel drops the key, on either transport.
#[tokio::test]
async fn a_pin_rule_takes_the_key_of_the_session() {
    let service = guarded(vec![pinned(&[CLIENT], vec![pin(1)])], None);
    for (transport, made) in [
        (Transport::Tls, dot as fn(Option<KeyPin>) -> Session),
        (Transport::Quic, doq),
    ] {
        reads_whole(&transfer(
            ask(
                &service,
                &axfr(),
                over(CLIENT, transport, Some(made(Some(pin(1))))),
            )
            .await,
        ));
        for key in [Some(pin(2)), None] {
            let asked = ask(&service, &axfr(), over(CLIENT, transport, Some(made(key)))).await;
            assert_eq!(coded(&asked), prohibited(), "{transport:?} {key:?}");
        }
    }
}

/// A zone whose rules all ask for TLS or QUIC refuses an AXFR over plain TCP and an IXFR over UDP
/// behind `Incremental`, each with the text, and still answers an SOA query over UDP. Break: the
/// IXFR over UDP reads as an encrypted channel.
#[tokio::test]
async fn a_zone_of_encrypted_rules_refuses_plain_tcp_and_udp() {
    let service = guarded(vec![encrypted(&[CLIENT])], None);
    let settings = crate::Settings {
        ixfr: crate::Ixfr::Incremental,
        ..service.settings()
    };
    let service = service.built_with(settings);
    let asked = ask(&service, &axfr(), context(CLIENT, Transport::Tcp)).await;
    assert_eq!(coded(&asked), with_text(ENCRYPTED_ONLY));
    let out = single_of(&service, &ixfr(SERIAL - 1), context(CLIENT, Transport::Udp)).await;
    assert_eq!(codes(&out), with_text(ENCRYPTED_ONLY));
    assert!(Message::parse(&out).expect("an answer").answers.is_empty());
    let soa = query("example.test.", RecordType::SOA, true);
    let out = single_of(&service, &soa, context(CLIENT, Transport::Udp)).await;
    let answer = Message::parse(&out).expect("an answer");
    assert_eq!(answer.rcode(), Rcode::NOERROR);
    assert_eq!(answer.answers.len(), 1);
}

/// A transfer over TLS takes the places and the starts of its client as one over TCP does. With a
/// transfer over TCP and one over TLS held, a third over either transport is SERVFAIL. Under the
/// default limits, three starts over TCP and three over TLS leave the seventh over TLS busy.
/// Break: a transfer over TLS spends no start.
#[tokio::test]
async fn a_transfer_over_tls_shares_the_places_and_starts_of_tcp() {
    let service = example();
    let tls = || over(CLIENT, Transport::Tls, Some(dot(None)));
    let held = [
        transfer(ask(&service, &axfr(), context(CLIENT, Transport::Tcp)).await),
        transfer(ask(&service, &axfr(), tls()).await),
    ];
    for ctx in [context(CLIENT, Transport::Tcp), tls()] {
        assert_eq!(coded(&ask(&service, &axfr(), ctx).await).0, Rcode::SERVFAIL);
    }
    drop(held);

    let service = DnsService::new()
        .with_zones(set(vec![zone_of("example.test.", EXAMPLE, None, None)]))
        .open_to_every_address();
    let settings = crate::Settings {
        zone_transfer: rules(&[&[CLIENT]]),
        ..service.settings()
    };
    let service = service.built_with(settings);
    for at in 0..6 {
        let ctx = match at % 2 {
            0 => context(CLIENT, Transport::Tcp),
            _ => tls(),
        };
        drop(transfer(ask(&service, &axfr(), ctx).await));
    }
    assert_eq!(
        coded(&ask(&service, &axfr(), tls()).await).0,
        Rcode::SERVFAIL
    );
}

/// `dns_transfers_total` names the transport of each outcome: `sent` over TCP, TLS and QUIC, `cut`,
/// `busy`, `failed` of a stopped zone and the `sent` of a current IXFR over TLS. The line `sent a
/// zone transfer` names the transport, and the key of the client certificate where the client
/// showed one, and no key where it showed none. The line `cut a zone transfer` names the transport
/// and no key. Breaks: the label is always `tcp`, or the line has no `client_key`.
#[tokio::test]
async fn the_counter_and_the_lines_name_the_transport() {
    let tally = Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let service = guarded(
        vec![
            zone::TransferRule::new(nets(&[CLIENT])).expect("a rule"),
            pinned(&[CLIENT], vec![pin(7)]),
        ],
        None,
    );
    let shown = || over(CLIENT, Transport::Tls, Some(dot(Some(pin(7)))));
    let logs = logged(async {
        transfer(ask(&service, &axfr(), context(CLIENT, Transport::Tcp)).await).end(Ended::Sent);
        transfer(ask(&service, &axfr(), shown()).await).end(Ended::Sent);
        let quic = over(CLIENT, Transport::Quic, Some(doq(None)));
        transfer(ask(&service, &axfr(), quic).await).end(Ended::Sent);
        drop(transfer(ask(&service, &axfr(), shown()).await));
    })
    .await;
    let sent = lines(&logs, "sent a zone transfer");
    assert_eq!(sent.len(), 3, "{logs}");
    assert!(sent[0].contains("transport=\"tcp\""), "{logs}");
    assert!(!sent[0].contains("client_key="), "{logs}");
    assert!(sent[1].contains("transport=\"tls\""), "{logs}");
    assert!(
        sent[1].contains(&format!("client_key={} ", pin(7))),
        "{logs}"
    );
    assert!(sent[2].contains("transport=\"quic\""), "{logs}");
    assert!(!sent[2].contains("client_key="), "{logs}");
    let cut = lines(&logs, "cut a zone transfer");
    assert_eq!(cut.len(), 1, "{logs}");
    assert!(cut[0].contains("transport=\"tls\""), "{logs}");
    assert!(!cut[0].contains("client_key="), "{logs}");

    let held = [
        transfer(ask(&service, &axfr(), shown()).await),
        transfer(ask(&service, &axfr(), shown()).await),
    ];
    let busy = ask(&service, &axfr(), shown()).await;
    assert_eq!(coded(&busy).0, Rcode::SERVFAIL);
    drop(held);
    let current = ask(&service, &ixfr(SERIAL), shown()).await;
    assert_eq!(single(&current).0.answers.len(), 1);
    let id = zone::ZoneId::new("example-test").expect("an id");
    let served = set(vec![zone_of("example.test.", EXAMPLE, None, None)]);
    let (stopped, _cells) = crate::tests::expired::stopped_as(
        &served,
        &[(id, Arc::from("a test"))],
        crate::tests::expired::Stop::Published,
    );
    let stopped = example().with_zones(Arc::new(stopped));
    let failed = ask(&stopped, &axfr(), shown()).await;
    assert_eq!(coded(&failed).0, Rcode::SERVFAIL);

    let of = |kind: &str, outcome: &str, transport: &str| {
        tally.labelled(
            crate::telemetry::TRANSFERS,
            &[
                ("kind", kind),
                ("outcome", outcome),
                ("transport", transport),
            ],
        )
    };
    assert_eq!(of("axfr", "sent", "tcp"), 1);
    assert_eq!(of("axfr", "sent", "tls"), 1);
    assert_eq!(of("axfr", "sent", "quic"), 1);
    // The cut of the logged run, and the two held transfers that dropped.
    assert_eq!(of("axfr", "cut", "tls"), 3);
    assert_eq!(of("axfr", "busy", "tls"), 1);
    assert_eq!(of("axfr", "failed", "tls"), 1);
    assert_eq!(of("ixfr", "sent", "tls"), 1);
    assert_eq!(tally.total(crate::telemetry::TRANSFERS), 9);
}
