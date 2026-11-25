use super::*;

/// The cap of a listener of the binary, the largest datagram that its sockets read.
const CAP: u16 = 4096;

/// How many addresses `mid.example.test` holds: an answer of about 1300 bytes, over 1232
/// and under 1400.
const MID_RECORDS: u8 = 78;

/// How many addresses `few.example.test` holds: an answer of about 370 bytes, over 300 and
/// under 512.
const FEW_RECORDS: u8 = 20;

/// The test zone, with `mid` and `few` beside it, and `edns_answer_payload` at `payload`.
fn serving(payload: u16) -> DnsService {
    let mut text = String::from(
        "$TTL 300\n\
         @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @   IN NS  ns.example.test.\n\
         ns  IN A   192.168.1.1\n\
         nas IN A   192.168.1.10\n",
    );
    for last in 1..=MID_RECORDS {
        text.push_str(&format!("mid IN A 10.0.1.{last}\n"));
    }
    for last in 1..=FEW_RECORDS {
        text.push_str(&format!("few IN A 10.0.2.{last}\n"));
    }
    for last in 1..=BIG_ANSWER_RECORDS {
        text.push_str(&format!("big IN A 10.0.0.{last}\n"));
    }
    DnsService::new().built_with(Settings {
        zones: zones_from(&[("example-test", "example.test.", &text)]),
        edns_answer_payload: payload,
        ..settings()
    })
}

fn name(label: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    Name::from_text(&format!("{label}.example.test"))
        .expect("a name")
        .write(&mut wire);
    wire
}

/// The answer to `query` over `transport`, with the cap of a listener of the binary,
/// through the entry point that the transport calls: `handle_stream` for a stream.
async fn ask(service: &DnsService, query: &[u8], transport: Transport) -> Vec<u8> {
    ask_under(service, query, transport, CAP).await
}

/// [`ask`], under the cap `cap` of a listener.
async fn ask_under(service: &DnsService, query: &[u8], transport: Transport, cap: u16) -> Vec<u8> {
    let ctx = QueryContext {
        max_udp_payload: cap,
        ..context(transport)
    };
    let mut out = Vec::new();
    let response = match transport.is_datagram() {
        true => service.handle(query, ctx, &mut out).await,
        false => match service.handle_stream(query, ctx, &mut out).await {
            Streamed::Once(response) => response,
            Streamed::Transfer(_) => panic!("no query here is a transfer"),
        },
    };
    assert!(
        matches!(response, Response::Answered | Response::AnsweredThenClose),
        "{response:?}"
    );
    out
}

/// The payload size that the OPT record of `out` offers.
fn offered(out: &[u8]) -> Option<u16> {
    let message = Message::parse(out).expect("an answer");
    message.edns.as_ref().map(|edns| edns.payload_size)
}

fn truncated(out: &[u8]) -> bool {
    Message::parse(out).expect("an answer").flags.truncated()
}

/// With 1400, an answer of about 1300 bytes goes over UDP whole, and its OPT record offers
/// 1400. With 1232 the same answer is cut with TC, and offers 1232.
#[tokio::test]
async fn the_setting_decides_what_fits_in_a_datagram() {
    let query = query_with_edns(&name("mid"), RecordType::A, CAP);
    let out = ask(&serving(1400), &query, Transport::Udp).await;
    assert!(!truncated(&out), "cut at 1400");
    assert!(
        out.len() > 1232 && out.len() <= 1400,
        "the fixture is {} bytes",
        out.len()
    );
    assert_eq!(
        Message::parse(&out).unwrap().answers.len(),
        usize::from(MID_RECORDS)
    );
    assert_eq!(offered(&out), Some(1400));

    let out = ask(&serving(1232), &query, Transport::Udp).await;
    assert!(truncated(&out), "whole at 1232");
    assert!(out.len() <= 1232);
    assert_eq!(offered(&out), Some(1232));
}

/// A client with no OPT record gets 512 whatever the setting, so the answer of about 1300
/// bytes is cut. An offer of 300 is read as 512, so an answer of about 370 bytes goes
/// whole, where an offer read as 300 would cut it.
#[tokio::test]
async fn a_client_without_edns_gets_512_and_a_small_offer_is_raised() {
    let service = serving(CAP);
    let out = ask(
        &service,
        &query_for(&name("mid"), RecordType::A),
        Transport::Udp,
    )
    .await;
    assert!(truncated(&out));
    assert!(out.len() <= 512);
    assert_eq!(offered(&out), None, "no OPT record in, none out");

    let out = ask(
        &service,
        &query_with_edns(&name("few"), RecordType::A, 300),
        Transport::Udp,
    )
    .await;
    assert!(!truncated(&out), "the offer of 300 was not read as 512");
    assert!(
        out.len() > 300 && out.len() <= 512,
        "the fixture is {} bytes",
        out.len()
    );
    assert_eq!(offered(&out), Some(CAP), "the server offers its own size");
}

/// The cap of the listener wins where it is smaller than the setting: under a cap of 1232,
/// a setting of 1400 and an offer of 4096 give an answer cut at 1232, whose OPT record
/// offers 1232, never more than the listener reads.
#[tokio::test]
async fn a_smaller_cap_of_the_listener_wins() {
    let query = query_with_edns(&name("mid"), RecordType::A, CAP);
    let out = ask_under(&serving(1400), &query, Transport::Udp, 1232).await;
    assert!(truncated(&out));
    assert!(out.len() <= 1232, "{} bytes", out.len());
    assert_eq!(offered(&out), Some(1232));
}

/// Under the cap of 4096, a setting of 1400 and an offer of 1232 give an answer cut at
/// the offer of 1232, and its OPT record offers the setting, 1400: the size of this
/// server, not of the client.
#[tokio::test]
async fn a_smaller_offer_cuts_and_the_answer_still_offers_the_setting() {
    let query = query_with_edns(&name("mid"), RecordType::A, 1232);
    let out = ask(&serving(1400), &query, Transport::Udp).await;
    assert!(truncated(&out));
    assert!(out.len() <= 1232, "{} bytes", out.len());
    assert_eq!(offered(&out), Some(1400));
}

/// The size that the client offers wins where it is smaller than the setting.
#[tokio::test]
async fn a_smaller_offer_of_the_client_wins() {
    let service = serving(CAP);
    let query = |offer| query_with_edns(&name("mid"), RecordType::A, offer);
    let out = ask(&service, &query(1232), Transport::Udp).await;
    assert!(truncated(&out));
    assert!(out.len() <= 1232);
    let out = ask(&service, &query(1400), Transport::Udp).await;
    assert!(!truncated(&out));
}

/// A stream answer is never cut for the size of a datagram, and its OPT record offers the
/// setting, on each stream transport.
#[tokio::test]
async fn a_stream_answer_is_whole_and_offers_the_setting() {
    let service = DnsService::new().built_with(Settings {
        encrypted_recursion: everybody(),
        ..serving(1400).settings()
    });
    let query = query_with_edns(&name("big"), RecordType::A, 512);
    for transport in [
        Transport::Tcp,
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
    ] {
        let out = ask(&service, &query, transport).await;
        assert!(!truncated(&out), "{transport:?}");
        assert_eq!(
            Message::parse(&out).unwrap().answers.len(),
            usize::from(BIG_ANSWER_RECORDS),
            "{transport:?}"
        );
        assert_eq!(offered(&out), Some(1400), "{transport:?}");
    }
}

/// The REFUSED of a rate limit over DoT offers the setting, as every answer does.
#[tokio::test]
async fn the_refused_of_a_rate_limit_offers_the_setting() {
    let service = DnsService::new().built_with(Settings {
        rates: tadoru_core::RateLimits::new(1, Vec::new()),
        encrypted_recursion: everybody(),
        ..serving(1400).settings()
    });
    let query = query_with_edns(&name("nas"), RecordType::A, 1232);
    ask(&service, &query, Transport::Tls).await;
    let out = ask(&service, &query, Transport::Tls).await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED);
    assert_eq!(offered(&out), Some(1400));
}

/// A revision applies the setting to the next query on the same service, with nothing of
/// the transport made again.
#[tokio::test]
async fn a_revision_applies_to_the_next_query() {
    let service = serving(1232);
    let query = query_with_edns(&name("mid"), RecordType::A, CAP);
    assert!(truncated(&ask(&service, &query, Transport::Udp).await));
    let running = service.settings();
    service.reload(
        Revision::new(2),
        Settings {
            edns_answer_payload: 1400,
            ..running
        },
    );
    let out = ask(&service, &query, Transport::Udp).await;
    assert!(!truncated(&out), "the revision did not apply");
    assert_eq!(offered(&out), Some(1400));
}

/// Control: at the default of 1232, under the cap of 4096, the answers are those of the
/// cap of 1232 of before: the same bytes over UDP and over TCP, for a query that fits, one
/// that is cut, and one with no OPT record.
#[tokio::test]
async fn at_1232_the_answers_are_those_of_before() {
    let service = serving(Edns::DEFAULT_PAYLOAD_SIZE);
    for query in [
        query_with_edns(&name("nas"), RecordType::A, CAP),
        query_with_edns(&name("mid"), RecordType::A, CAP),
        query_with_edns(&name("big"), RecordType::A, 1232),
        query_for(&name("few"), RecordType::A),
    ] {
        for transport in [Transport::Udp, Transport::Tcp] {
            let now = ask(&service, &query, transport).await;
            let ctx = QueryContext {
                max_udp_payload: Edns::DEFAULT_PAYLOAD_SIZE,
                ..context(transport)
            };
            let mut before = Vec::new();
            service.handle(&query, ctx, &mut before).await;
            assert_eq!(now, before, "{transport:?}");
        }
    }
    let out = ask(
        &service,
        &query_with_edns(&name("nas"), RecordType::A, CAP),
        Transport::Udp,
    )
    .await;
    assert_eq!(offered(&out), Some(1232));
}
