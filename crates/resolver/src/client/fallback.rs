//! The fallback to 1232 bytes after a large datagram that got no reply (RFC 6891 section 6.2.5),
//! as the exchanges of one client question share it through one [`Offer`]. The fake server sits
//! behind a path that drops each datagram larger than it carries ([`crate::lossy`]).

use std::sync::Arc;
use std::time::Duration;

use dns_proto::{Class, Message, Name, Question, Rcode, RecordType};
use tokio::net::UdpSocket;

use super::*;
use crate::lossy::{Lossy, Over, many};
use crate::telemetry::PAYLOAD_FALLBACKS;

/// How long one exchange of these tests waits.
const WAIT: Duration = Duration::from_millis(300);

fn question() -> Question<'static> {
    Question {
        name: Name::parse(b"\x07example\x03com\x00", 0)
            .unwrap()
            .0
            .into_owned(),
        qtype: RecordType::A,
        qclass: Class::IN,
    }
}

fn client(size: u16) -> UpstreamClient {
    UpstreamClient::new()
        .with_payload_size(size)
        .with_timeout(WAIT)
}

/// One exchange of the question whose datagrams `offer` sizes.
async fn ask(
    client: &UpstreamClient,
    request: &Request<'_>,
    upstream: &Upstream,
    offer: &Offer,
) -> Exchange {
    let sends = Sends::default().offering(offer);
    client
        .resolve_within(request, upstream, Instant::now() + client.timeout(), &sends)
        .await
}

/// What `run` came back with, and how many fallbacks it counted. The recorder is the one of this
/// thread, so the test runs on a runtime of several threads.
fn counting<T>(run: impl std::future::Future<Output = T>) -> (T, u64) {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let out = metrics::with_local_recorder(&recorder, || {
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(run))
    });
    let count = handle
        .render()
        .lines()
        .find_map(|line| line.strip_prefix(PAYLOAD_FALLBACKS)?.trim().parse().ok())
        .unwrap_or(0);
    (out, count)
}

/// A UDP port with a socket that reads and never answers.
async fn silent() -> (UdpSocket, Upstream) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = Upstream::udp([socket.local_addr().unwrap()]);
    (socket, upstream)
}

/// A datagram at 4096 whose answer of about 2000 bytes the path drops times out and turns the
/// offer of its question, once. The next exchange of the question offers 1232, gets TC, and reads
/// the whole answer over TCP, whose query keeps 4096. The control, a path that carries the answer,
/// reads it from the one datagram, with no fallback. Break: never call `lost`, and the second
/// datagram offers 4096 and is lost too.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_large_datagram_makes_the_next_exchange_of_its_question_offer_1232() {
    let lossy = Lossy::answering(1232, 120).await;
    let upstream = Upstream::udp([lossy.address]);
    let (client, offer, request) = (client(4096), Offer::default(), Request::new(question()));
    let (first, counted) = counting(ask(&client, &request, &upstream, &offer));
    assert!(
        matches!(first.reply, Err(UpstreamError::TimedOut { .. })),
        "{:?}",
        first.reply
    );
    assert_eq!(counted, 1);
    let (second, counted) = counting(ask(&client, &request, &upstream, &offer));
    assert_eq!(second.reply.unwrap().answers.len(), 120);
    assert_eq!(counted, 0, "the fallback counts once");
    assert_eq!(lossy.offers(Over::Udp), [Some(4096), Some(1232)]);
    assert_eq!(lossy.offers(Over::Tcp), [Some(4096)]);

    let carried = Lossy::answering(4096, 120).await;
    let (whole, counted) = counting(ask(
        &client,
        &request,
        &Upstream::udp([carried.address]),
        &Offer::default(),
    ));
    assert_eq!(whole.reply.unwrap().answers.len(), 120);
    assert_eq!(counted, 0);
    assert_eq!(carried.offers(Over::Udp), [Some(4096)]);
    assert_eq!(carried.offers(Over::Tcp), []);
}

/// An offer that fell back lowers a client of 4096 and keeps a client of 1000 or 1232 at its own
/// size: each asks once over UDP, gets TC, and reads the answer over TCP. A client of 1000 or 1232
/// whose datagram is lost starts no fallback. Break: answer 1232 from `size_for` once the
/// fallback started, and the client of 1000 offers 1232.
#[tokio::test(flavor = "multi_thread")]
async fn a_fallback_never_raises_a_smaller_setting() {
    let (_quiet, nobody) = silent().await;
    let request = Request::new(question());
    for size in [1000, 1232] {
        let offer = Offer::default();
        let (lost, counted) = counting(ask(&client(size), &request, &nobody, &offer));
        assert!(matches!(lost.reply, Err(UpstreamError::TimedOut { .. })));
        assert_eq!(counted, 0, "{size}");
        assert!(!offer.smaller(), "{size}");
    }

    let lossy = Lossy::answering(1232, 120).await;
    let upstream = Upstream::udp([lossy.address]);
    let offer = Offer::default();
    let _ = ask(&client(4096), &request, &upstream, &offer).await;
    for size in [1000, 1232, 4096] {
        let exchange = ask(&client(size), &request, &upstream, &offer).await;
        assert_eq!(exchange.reply.unwrap().answers.len(), 120, "{size}");
    }
    assert_eq!(
        lossy.offers(Over::Udp),
        [Some(4096), Some(1000), Some(1232), Some(1232)]
    );
}

/// A datagram that came back with TC arrived, so a stream after it that times out is no loss of
/// fragments. The next exchange offers 4096 again, and so does every TCP query. The answer of 300
/// records passes 4096, so it is cut at 4096. Break: start the fallback on the timeout of the
/// stream, and the second datagram offers 1232.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_stream_after_a_truncated_datagram_starts_no_fallback() {
    let lossy = Lossy::serve(4096, 1, Box::new(|query| many(query, 300))).await;
    let upstream = Upstream::udp([lossy.address]);
    let (client, offer, request) = (client(4096), Offer::default(), Request::new(question()));
    let (first, counted) = counting(ask(&client, &request, &upstream, &offer));
    assert!(
        matches!(first.reply, Err(UpstreamError::TimedOut { .. })),
        "{:?}",
        first.reply
    );
    assert_eq!(counted, 0);
    let second = ask(&client, &request, &upstream, &offer).await;
    assert_eq!(second.reply.unwrap().answers.len(), 300);
    assert_eq!(lossy.offers(Over::Udp), [Some(4096), Some(4096)]);
    assert_eq!(lossy.offers(Over::Tcp), [Some(4096), Some(4096)]);
}

/// The fallback lowers the size alone. The OPT record stays, with DO, CD and the client subnet
/// option: for a validating client, and for a request that asks for DNSSEC and carries a subnet.
/// The answer comes over TCP. Break: send the datagram of the fallback without the OPT record, as
/// the retry after FORMERR does, and DO and the option go.
#[tokio::test]
async fn a_fallback_keeps_the_opt_record_and_its_bits() {
    let subnet = dns_proto::ClientSubnet::new("192.0.2.0".parse().unwrap(), 24);
    let cases = [
        (
            "validating",
            client(4096).with_dnssec(true),
            Request::new(question()),
            false,
        ),
        (
            "asking",
            client(4096),
            Request {
                dnssec_ok: true,
                checking_disabled: true,
                client_subnet: Some(subnet),
                ..Request::new(question())
            },
            true,
        ),
    ];
    for (case, client, request, carries_subnet) in cases {
        let lossy = Lossy::answering(1232, 120).await;
        let upstream = Upstream::udp([lossy.address]);
        let offer = Offer::default();
        let _ = ask(&client, &request, &upstream, &offer).await;
        let answered = ask(&client, &request, &upstream, &offer).await;
        assert_eq!(answered.reply.unwrap().answers.len(), 120, "{case}");
        let datagrams: Vec<_> = lossy
            .asked()
            .into_iter()
            .filter(|asked| asked.over == Over::Udp)
            .map(|asked| {
                (
                    asked.offer,
                    asked.dnssec_ok,
                    asked.checking_disabled,
                    asked.client_subnet,
                )
            })
            .collect();
        assert_eq!(
            datagrams,
            [
                (Some(4096), true, true, carries_subnet),
                (Some(1232), true, true, carries_subnet)
            ],
            "{case}"
        );
    }
}

/// Each failure that is no lost large datagram leaves the offer as it was: a datagram sent without
/// the OPT record because a mark says the server refuses it, the retry without the record after
/// FORMERR, a socket error from a closed port, a silent TCP upstream, and an exchange dropped
/// while it waited. After each, a datagram of the same question offers 4096, and no fallback was
/// counted. Breaks: drop `datagram.edns` from the test, and the first two start the fallback;
/// start it on every `TimedOut` of the exchange, and the TCP upstream does.
#[tokio::test(flavor = "multi_thread")]
async fn a_failure_that_is_no_lost_large_datagram_keeps_the_offer() {
    let request = Request::new(question());

    // A server marked as refusing the OPT record, which then says nothing.
    let (quiet, marked) = silent().await;
    let marks = Arc::new(EdnsMarks::default());
    marks.mark(
        &tadoru_core::Destination::Address(quiet.local_addr().unwrap()),
        UpstreamProtocol::Udp,
        std::time::Instant::now(),
    );
    let marking = client(4096).with_edns_marks(Arc::clone(&marks));

    // A server that refuses the OPT record and drops the query without it.
    let refusing = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let refused = Upstream::udp([refusing.local_addr().unwrap()]);
    let refusing = Arc::new(refusing);
    let replying = Arc::clone(&refusing);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        while let Ok((len, from)) = replying.recv_from(&mut buffer).await {
            let query = Message::parse(&buffer[..len]).unwrap();
            if query.edns.is_none() {
                continue;
            }
            let mut reply = Message::response_to(&query, 512).into_owned();
            reply.edns = None;
            reply.set_rcode(Rcode::FORMERR);
            let mut bytes = Vec::new();
            reply.write(&mut bytes).unwrap();
            let _ = replying.send_to(&bytes, from).await;
        }
    });

    // A port nobody listens on, which answers with an ICMP port unreachable.
    let closed = crate::scripted::closed_udp();

    // A TCP upstream that accepts and says nothing.
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let stream_upstream = Upstream::tcp_per_query([listener.local_addr().unwrap()]);
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });

    let lossy = Lossy::answering(4096, 120).await;
    let carried = Upstream::udp([lossy.address]);
    let (_nobody, silent_upstream) = silent().await;
    let cases: [(&str, &UpstreamClient, &Upstream); 4] = [
        ("marked", &marking, &marked),
        ("refused", &client(4096), &refused),
        ("closed", &client(4096), &Upstream::udp([closed])),
        ("stream", &client(4096), &stream_upstream),
    ];
    let plain = client(4096);
    for (case, client, upstream) in cases {
        let offer = Offer::default();
        let (failed, counted) = counting(ask(client, &request, upstream, &offer));
        assert!(failed.reply.is_err(), "{case}: {:?}", failed.reply);
        assert_eq!(counted, 0, "{case}");
        let after = ask(&plain, &request, &carried, &offer).await;
        assert_eq!(after.reply.unwrap().answers.len(), 120, "{case}");
    }
    let offer = Offer::default();
    let dropped = tokio::time::timeout(
        Duration::from_millis(50),
        ask(&plain, &request, &silent_upstream, &offer),
    )
    .await;
    assert!(dropped.is_err(), "the exchange ended before its drop");
    let after = ask(&plain, &request, &carried, &offer).await;
    assert_eq!(after.reply.unwrap().answers.len(), 120, "dropped");
    assert_eq!(lossy.offers(Over::Udp), [Some(4096); 5]);
}

/// Two exchanges of one walk spend one budget, and so share its offer: the second, asked after
/// the first lost its datagram at 4096, offers 1232. Two exchanges of two budgets do not. Break:
/// leave `Sends::spending` without the offer of the budget, and the second offers 4096.
#[tokio::test]
async fn the_exchanges_of_one_budget_share_its_offer() {
    let lossy = Lossy::answering(1232, 120).await;
    let address = UpstreamAddress::plain(lossy.address);
    let (client, request) = (client(4096), Request::new(question()));
    let exchange = |budget: crate::allowance::Budget| {
        let (client, request, address) = (&client, &request, &address);
        async move {
            client
                .exchange_counted(
                    Ask {
                        request,
                        protocol: UpstreamProtocol::Udp,
                        address,
                        deadline: Instant::now() + WAIT,
                        recursion: Recursion::Clear,
                        on_mismatch: OnMismatch::MoveOn,
                    },
                    &Sends::within(Allowance::FULL).spending(&budget),
                )
                .await
        }
    };
    let shared = crate::allowance::Budget::new(64);
    let _ = exchange(shared.clone()).await;
    let _ = exchange(crate::allowance::Budget::new(64)).await;
    let answered = exchange(shared).await;
    assert_eq!(answered.reply.unwrap().answers.len(), 120);
    assert_eq!(
        lossy.offers(Over::Udp),
        [Some(4096), Some(4096), Some(1232)]
    );
}
