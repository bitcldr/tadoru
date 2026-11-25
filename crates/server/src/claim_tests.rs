//! A client that a relay names reaches the pipeline in one form through each way in. An IPv4
//! address written as IPv6 (`::ffff:192.0.2.1`) is the IPv4 address, and the deprecated compatible
//! form (`::192.0.2.1`) names no client.
//!
//! Each test asks through a real listener and reads what the pipeline made of the claim: the
//! answer of a zone that answers `192.0.2.1` alone, and the client and the relay of the row in the
//! query log. The pipeline writes that row from the address getters of the query context.
//!
//! Two layers read a claim: the reader of the header, and the builder of the context. In the
//! mapped PROXY cases and in the compatible HTTP cases, each layer gives the same result alone,
//! so those cases prove the result of the two together. A compatible PROXY source is also counted
//! by the reader, which proves that layer alone.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::{ArcSwap, ArcSwapOption};
use bytes::{Buf, Bytes};
use dns_proto::{IpNet, Message, Rcode};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use pipeline::DnsService;
use pipeline::telemetry::PROXY_HEADER_FAILURES;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::proxy::{Carrier, Header};
use crate::quic::{self, Protocol};
use crate::tcp::{read_message, write_message};
use crate::testing::{self, Tally, proxy_v1, proxy_v2};

/// The client of every claim, in its clean form.
const CLIENT: &str = "192.0.2.1";
/// The same client, written as IPv6.
const MAPPED: &str = "::ffff:192.0.2.1";
/// The deprecated compatible form of the same address, which no rule can name.
const COMPATIBLE: &str = "::192.0.2.1";
/// The relay and the peer of every test.
const LOOPBACK: &str = "127.0.0.1";

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// The one zone of these tests, which answers `192.0.2.1` and refuses every other client. So an
/// answer says which address the pipeline read as the client.
fn zones() -> Arc<zone::Zones> {
    let read = zone::Zone::read(
        zone::ZoneId::new("example-test").unwrap(),
        dns_proto::Name::from_text("example.test.").unwrap(),
        "$TTL 300\n\
         @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.example.test.\n\
         @  IN A   127.0.0.1\n",
    )
    .unwrap()
    .with_overrides(zone::Overrides::new(
        None,
        None,
        Some(vec![IpNet::parse(CLIENT).unwrap()]),
    ));
    Arc::new(zone::Zones::new(vec![read], zone::Served::Upstream).unwrap())
}

/// A query log in a directory of its own, kept open while the test runs.
struct Logged {
    telemetry: query_log::Telemetry,
    _dir: tempfile::TempDir,
}

impl Logged {
    fn open() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let telemetry =
            query_log::TelemetryStore::open(dir.path(), query_log::Retention::default()).unwrap();
        telemetry.store.reload(
            query_log::Retention::default(),
            query_log::Privacy::STORE_ALL,
        );
        Self {
            telemetry,
            _dir: dir,
        }
    }

    /// The rows, once `want` arrived. The writer runs on its own thread, so the test waits on
    /// the count, up to four seconds.
    async fn rows(&self, want: usize) -> Vec<query_log::StoredRow> {
        for _ in 0..80 {
            let rows = self
                .telemetry
                .store
                .reader()
                .unwrap()
                .between(0, i64::MAX, None, 100)
                .unwrap()
                .rows;
            if rows.len() >= want {
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the query log never held {want} rows");
    }
}

/// A service on [`zones`] that logs to `logged`. It reads a PROXY header from the peers of
/// `proxy_from`, and the HTTP header from `127.0.0.1`. The client table names `192.0.2.1`
/// `laptop` and the subnet `203.0.113.0/24` `branch`, and a client subnet option from
/// `192.0.2.1` is trusted.
fn service(logged: &Logged, proxy_from: &[&str]) -> DnsService {
    let service = DnsService::new()
        .with_zones(zones())
        .with_query_log(logged.telemetry.log.clone());
    let mut clients = tadoru_core::Clients::default();
    let laptop = clients
        .add(
            tadoru_core::ClientName::new("laptop").unwrap(),
            tadoru_core::GroupId::DEFAULT,
        )
        .unwrap();
    clients.claim_address(ip(CLIENT), laptop).unwrap();
    let branch = clients
        .add(
            tadoru_core::ClientName::new("branch").unwrap(),
            tadoru_core::GroupId::DEFAULT,
        )
        .unwrap();
    clients
        .claim_subnet(IpNet::parse("203.0.113.0/24").unwrap(), branch)
        .unwrap();
    let running = service.settings();
    service.reload(
        tadoru_core::Revision::new(1),
        pipeline::Settings {
            proxy_protocol_from: proxy_from
                .iter()
                .map(|text| IpNet::parse(text).unwrap())
                .collect(),
            http_trust: testing::access_list(&[LOOPBACK]),
            clients: Arc::new(clients),
            subnets: tadoru_core::SubnetPolicy::new(
                None,
                true,
                vec![IpNet::parse(CLIENT).unwrap()],
            ),
            ..running
        },
    );
    service
}

/// The query of `example.test A`, with an EDNS Client Subnet option for `203.0.113.0/24` where
/// `subnet` holds.
fn query(subnet: bool) -> Vec<u8> {
    let mut bytes = vec![0x51, 0x51, 1, 0, 0, 1, 0, 0, 0, 0, 0, u8::from(subnet)];
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
    if subnet {
        bytes.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 11]);
        bytes.extend_from_slice(&[0, 8, 0, 7, 0, 1, 24, 0, 203, 0, 113]);
    }
    bytes
}

fn rcode(answer: &[u8]) -> Rcode {
    Message::parse(answer).unwrap().rcode()
}

/// A PROXY header that names `source` as the client, for `carrier`, in version 2.
fn naming(source: &str, carrier: Carrier) -> Vec<u8> {
    proxy_v2(proxied(source), carrier, b"")
}

/// A header names one family for both addresses, so the destination follows the source.
fn proxied(source: &str) -> Header {
    let source = ip(source);
    let destination = match source {
        IpAddr::V4(_) => ip("203.0.113.1"),
        IpAddr::V6(_) => ip("2001:db8::1"),
    };
    Header::Proxied {
        source: SocketAddr::new(source, 40000),
        destination: SocketAddr::new(destination, 53),
    }
}

/// Run `test` on a runtime of this thread, under a recorder of its metrics.
fn counted(test: impl std::future::Future<Output = ()>) -> Tally {
    let tally = Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    metrics::with_local_recorder(&tally, || runtime.block_on(test));
    tally
}

/// Each row names the client `192.0.2.1`, with `via` as its relay, and the rows with a subnet
/// option name `branch`, the others `laptop`.
fn assert_clean(rows: &[query_log::StoredRow], via: Option<&str>, subnets: usize) {
    for row in rows {
        assert_eq!(row.client, Some(ip(CLIENT)), "{row:?}");
        assert_eq!(row.via, via.map(ip), "{row:?}");
    }
    let named = |name: &str| {
        rows.iter()
            .filter(|row| row.client_name.as_deref() == Some(name))
            .count()
    };
    assert_eq!(named("branch"), subnets, "{rows:?}");
    assert_eq!(named("laptop"), rows.len() - subnets, "{rows:?}");
}

/// How long a test waits for a step of the server, so a server that neither answers nor closes
/// fails the test rather than holding it.
const STEP: Duration = Duration::from_secs(5);

/// How long a test waits for an answer that must come over UDP.
const ANSWERED: Duration = Duration::from_secs(3);

/// How long a test waits before it calls a datagram dropped. The count of the reader proves the
/// drop, so this wait only has to be longer than an answer on loopback takes.
const DROPPED: Duration = Duration::from_millis(500);

/// `step`, or a failure where the server took longer than [`STEP`].
async fn bounded<F: std::future::Future>(step: F) -> F::Output {
    tokio::time::timeout(STEP, step)
        .await
        .expect("the server neither answered nor closed")
}

/// Send `header` and `query` to the UDP listener at `to` in one datagram, and wait up to `wait`
/// for the answer.
async fn over_udp(to: SocketAddr, header: &[u8], query: &[u8], wait: Duration) -> Option<Vec<u8>> {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut datagram = header.to_vec();
    datagram.extend_from_slice(query);
    socket.send_to(&datagram, to).await.unwrap();
    let mut buffer = [0u8; 2048];
    let wait = tokio::time::timeout(wait, socket.recv(&mut buffer));
    let length = wait.await.ok()?.unwrap();
    Some(buffer[..length].to_vec())
}

/// Send `query` on `stream` and read its answer. `None` where the server closed instead.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    query: &[u8],
) -> Option<Vec<u8>> {
    bounded(write_message(stream, query)).await.ok()?;
    bounded(read_message(stream)).await.ok()
}

/// Connect to `to`, send `header`, and then `query` in the clear (`tls` is `false`) or over TLS.
async fn over_stream(to: SocketAddr, header: &[u8], tls: bool, query: &[u8]) -> Option<Vec<u8>> {
    let mut socket = bounded(tokio::net::TcpStream::connect(to)).await.unwrap();
    bounded(socket.write_all(header)).await.ok()?;
    if !tls {
        return exchange(&mut socket, query).await;
    }
    let connector = tokio_rustls::TlsConnector::from(testing::client_config(&[b"dot"]));
    let mut stream = bounded(connector.connect(testing::server_name(), socket))
        .await
        .ok()?;
    exchange(&mut stream, query).await
}

/// A POST of `query` that names `xff` in `X-Forwarded-For`.
fn post(xff: Option<&str>, query: &[u8]) -> Request<Full<Bytes>> {
    let mut request = Request::post("https://example.test/dns-query")
        .header("content-type", "application/dns-message");
    if let Some(xff) = xff {
        request = request.header("x-forwarded-for", xff);
    }
    request
        .body(Full::new(Bytes::from(query.to_vec())))
        .unwrap()
}

/// Send `request` over HTTP/1.1 on `io`, and read its status and body. `None` where the server
/// closed instead.
async fn over_http<I>(io: I, request: Request<Full<Bytes>>) -> Option<(StatusCode, Vec<u8>)>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = bounded(hyper::client::conn::http1::handshake(TokioIo::new(io)))
        .await
        .ok()?;
    tokio::spawn(connection);
    let answered = bounded(sender.send_request(request)).await.ok()?;
    let status = answered.status();
    let body = bounded(answered.into_body().collect())
        .await
        .ok()?
        .to_bytes();
    Some((status, body.to_vec()))
}

/// Connect to the DoH listener at `to`, send `header`, run the TLS handshake, and POST `query`
/// with `xff` in `X-Forwarded-For`.
async fn over_https(
    to: SocketAddr,
    header: &[u8],
    xff: Option<&str>,
    query: &[u8],
) -> Option<(StatusCode, Vec<u8>)> {
    let mut socket = bounded(tokio::net::TcpStream::connect(to)).await.unwrap();
    bounded(socket.write_all(header)).await.ok()?;
    let connector = tokio_rustls::TlsConnector::from(testing::client_config(&[b"http/1.1"]));
    let stream = bounded(connector.connect(testing::server_name(), socket))
        .await
        .ok()?;
    over_http(stream, post(xff, query)).await
}

/// The settings of an HTTP listener on `/dns-query` that reads `X-Forwarded-For` from `127.0.0.1`.
fn http() -> crate::https::LiveHttp {
    let trust = testing::access_list(&[LOOPBACK]);
    let http = crate::https::Http::new(String::from("/dns-query"), "X-Forwarded-For", trust);
    Arc::new(ArcSwap::from_pointee(http.unwrap()))
}

/// A DoH listener on loopback serving `service`. Answers its address.
fn serving_https(service: DnsService) -> SocketAddr {
    let bound = crate::https::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let certificate: crate::tls::Live = Arc::new(ArcSwapOption::from_pointee(
        crate::https::server_config(testing::certified()).unwrap(),
    ));
    let challenges = crate::tls::Challenges::default();
    tokio::spawn(crate::https::serve_bound(
        bound,
        certificate,
        challenges,
        http(),
        service,
        1232,
    ));
    address
}

/// A QUIC endpoint of `protocol` on loopback, serving `service`. Answers its address and the
/// root a client trusts.
fn serving_quic(
    service: DnsService,
    protocol: Protocol,
) -> (SocketAddr, rustls::pki_types::CertificateDer<'static>) {
    let (certified, root) = testing::another_certified();
    let tuning = quic::Tuning {
        idle_timeout: Duration::from_secs(30),
        max_streams: 100,
        backlog: 256,
    };
    let config = quic::server_config(quic::crypto(certified, protocol).unwrap(), tuning, protocol);
    let bound = quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let endpoint = bound.endpoint(Some(config)).unwrap();
    let (serving, http) = (service.clone(), http());
    tokio::spawn(quic::accept(
        endpoint,
        protocol,
        service,
        quic::Places::default(),
        move |connection, admission| {
            let (service, http) = (serving.clone(), Arc::clone(&http));
            async move {
                match protocol {
                    Protocol::Doq => {
                        crate::doq::serve(connection, admission, address, service, 1232).await;
                    }
                    Protocol::Http3 => {
                        let waits = crate::http3::Waits::SERVED;
                        crate::http3::serve(
                            connection, admission, address, service, http, 1232, 100, waits,
                        )
                        .await;
                    }
                }
            }
        },
    ));
    (address, root)
}

/// A QUIC connection to `to` that offers `alpn` and trusts `root`.
async fn connect_quic(
    to: SocketAddr,
    root: rustls::pki_types::CertificateDer<'static>,
    alpn: &[u8],
) -> quinn::Connection {
    let tls = testing::client_trusting(root, &[alpn]);
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    bounded(endpoint.connect(to, "example.test").unwrap())
        .await
        .unwrap()
}

/// POST `query` over HTTP/3 on `connection`, with `xff` in `X-Forwarded-For`.
async fn over_http3(
    connection: quinn::Connection,
    xff: &str,
    query: &[u8],
) -> (StatusCode, Vec<u8>) {
    let (mut driver, mut send) = bounded(h3::client::new(h3_quinn::Connection::new(connection)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let request = Request::post("https://example.test/dns-query")
        .header("content-type", "application/dns-message")
        .header("x-forwarded-for", xff)
        .body(())
        .unwrap();
    let mut stream = bounded(send.send_request(request)).await.unwrap();
    bounded(stream.send_data(Bytes::from(query.to_vec())))
        .await
        .unwrap();
    bounded(stream.finish()).await.unwrap();
    let status = bounded(stream.recv_response()).await.unwrap().status();
    let mut body = Vec::new();
    while let Some(mut chunk) = bounded(stream.recv_data()).await.unwrap() {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    (status, body)
}

/// UDP: a version 2 header that names the client as `::ffff:192.0.2.1` is the client
/// `192.0.2.1`, with and without a client subnet option, and one that names it as `::192.0.2.1`
/// is dropped and counted by the reader.
#[test]
fn a_datagram_header_names_the_clean_client() {
    let tally = counted(async {
        let logged = Logged::open();
        let bound = crate::udp::bind_all("127.0.0.1:0".parse().unwrap(), 1).unwrap();
        let to = bound.address();
        tokio::spawn(crate::udp::serve_bound(
            bound,
            service(&logged, &[LOOPBACK]),
            1232,
        ));
        let compatible = naming(COMPATIBLE, Carrier::Datagram);
        let dropped = over_udp(to, &compatible, &query(false), DROPPED).await;
        assert_eq!(dropped, None);
        for source in [CLIENT, MAPPED] {
            for subnet in [false, true] {
                let header = naming(source, Carrier::Datagram);
                let answer = over_udp(to, &header, &query(subnet), ANSWERED)
                    .await
                    .expect("no answer");
                assert_eq!(rcode(&answer), Rcode::NOERROR, "{source} {subnet}");
            }
        }
        let rows = logged.rows(4).await;
        assert_eq!(rows.len(), 4, "the compatible source was logged");
        assert_clean(&rows, Some(LOOPBACK), 2);
    });
    assert_eq!(tally.of(PROXY_HEADER_FAILURES, "reason", "unsupported"), 1);
}

/// TCP and DoT: a header of either version that names the client as `::ffff:192.0.2.1` is the
/// client `192.0.2.1`, and one that names it as `::192.0.2.1` closes the connection and is counted
/// by the reader.
#[test]
fn a_stream_header_names_the_clean_client() {
    let tally = counted(async {
        let logged = Logged::open();
        let waits = || testing::live_waits(crate::tcp::Waits::DEFAULT);
        let plain = crate::tcp::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let tls = crate::tls::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let (plain_to, tls_to) = (plain.address(), tls.address());
        let service = service(&logged, &[LOOPBACK]);
        tokio::spawn(crate::tcp::serve_bound(
            plain,
            service.clone(),
            1232,
            waits(),
        ));
        let certificate: crate::tls::Live = Arc::new(ArcSwapOption::from_pointee(
            crate::tls::server_config(testing::certified()).unwrap(),
        ));
        let challenges = crate::tls::Challenges::default();
        tokio::spawn(crate::tls::serve_bound(
            tls,
            certificate,
            challenges,
            service,
            1232,
            waits(),
        ));
        let headers = |source: &str| [proxy_v1(proxied(source)), naming(source, Carrier::Stream)];
        for (to, over_tls) in [(plain_to, false), (tls_to, true)] {
            for header in headers(COMPATIBLE) {
                let answer = over_stream(to, &header, over_tls, &query(false)).await;
                assert_eq!(answer, None, "tls {over_tls}");
            }
        }
        for (to, over_tls) in [(plain_to, false), (tls_to, true)] {
            for header in headers(MAPPED).into_iter().chain(headers(CLIENT)) {
                let answer = over_stream(to, &header, over_tls, &query(over_tls)).await;
                assert_eq!(
                    rcode(&answer.expect("no answer")),
                    Rcode::NOERROR,
                    "tls {over_tls}"
                );
            }
        }
        let rows = logged.rows(8).await;
        assert_eq!(rows.len(), 8, "a compatible source was logged");
        assert_clean(&rows, Some(LOOPBACK), 4);
    });
    assert_eq!(tally.of(PROXY_HEADER_FAILURES, "reason", "unsupported"), 4);
}

/// DoH behind a load balancer: a header that names the client as `::ffff:192.0.2.1` is the client
/// `192.0.2.1`, and one that names it as `::192.0.2.1` closes the connection and is counted by
/// the reader.
#[test]
fn a_header_in_front_of_doh_names_the_clean_client() {
    let tally = counted(async {
        let logged = Logged::open();
        let to = serving_https(service(&logged, &[LOOPBACK]));
        let compatible = naming(COMPATIBLE, Carrier::Stream);
        assert_eq!(over_https(to, &compatible, None, &query(false)).await, None);
        for source in [CLIENT, MAPPED] {
            let header = naming(source, Carrier::Stream);
            let (status, answer) = over_https(to, &header, None, &query(false)).await.unwrap();
            assert_eq!(
                (status, rcode(&answer)),
                (StatusCode::OK, Rcode::NOERROR),
                "{source}"
            );
        }
        let rows = logged.rows(2).await;
        assert_eq!(rows.len(), 2, "the compatible source was logged");
        assert_clean(&rows, Some(LOOPBACK), 0);
    });
    assert_eq!(tally.of(PROXY_HEADER_FAILURES, "reason", "unsupported"), 1);
}

/// DoH from a trusted proxy: `X-Forwarded-For: ::ffff:192.0.2.1` is the client `192.0.2.1`, with
/// and without a client subnet option. `::192.0.2.1` names nobody, so the request gets 400 and no
/// row. A request that names the proxy itself is refused by the zone: the control that the zone
/// reads the claim.
#[tokio::test]
async fn the_http_header_of_doh_names_the_clean_client() {
    let logged = Logged::open();
    let to = serving_https(service(&logged, &[]));
    let (status, _) = over_https(to, b"", Some(COMPATIBLE), &query(false))
        .await
        .unwrap();
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, answer) = over_https(to, b"", Some(LOOPBACK), &query(false))
        .await
        .unwrap();
    assert_eq!((status, rcode(&answer)), (StatusCode::OK, Rcode::REFUSED));
    for xff in [CLIENT, MAPPED] {
        for subnet in [false, true] {
            let (status, answer) = over_https(to, b"", Some(xff), &query(subnet))
                .await
                .unwrap();
            assert_eq!(
                (status, rcode(&answer)),
                (StatusCode::OK, Rcode::NOERROR),
                "{xff}"
            );
        }
    }
    let rows = logged.rows(5).await;
    assert_eq!(rows.len(), 5, "the compatible claim was logged");
    assert_eq!(
        rows.iter()
            .filter(|row| row.client == Some(ip(LOOPBACK)))
            .count(),
        1
    );
    let claimed: Vec<_> = rows
        .into_iter()
        .filter(|row| row.client != Some(ip(LOOPBACK)))
        .collect();
    assert_clean(&claimed, Some(LOOPBACK), 2);
}

/// `doh.sock`: every peer is the proxy. `X-Forwarded-For: ::ffff:192.0.2.1` is the client
/// `192.0.2.1`, and its row names no relay, because a peer of the socket has no address.
/// `::192.0.2.1` names nobody, so the request gets 400 and no row.
#[tokio::test]
async fn the_http_header_of_the_socket_names_the_clean_client() {
    let logged = Logged::open();
    let dir = tempfile::Builder::new()
        .prefix("doh")
        .tempdir_in("/tmp")
        .unwrap();
    let path = dir.path().join(crate::https::SOCKET);
    let bound = crate::https::bind_socket(&path).unwrap();
    tokio::spawn(crate::https::serve_socket_bound(
        bound,
        http(),
        service(&logged, &[]),
        1232,
    ));
    let ask = |xff: &'static str| {
        let path = path.clone();
        async move {
            let socket = bounded(tokio::net::UnixStream::connect(&path))
                .await
                .unwrap();
            over_http(socket, post(Some(xff), &query(false)))
                .await
                .unwrap()
        }
    };
    assert_eq!(ask(COMPATIBLE).await.0, StatusCode::BAD_REQUEST);
    for xff in [CLIENT, MAPPED] {
        let (status, answer) = ask(xff).await;
        assert_eq!(
            (status, rcode(&answer)),
            (StatusCode::OK, Rcode::NOERROR),
            "{xff}"
        );
    }
    let rows = logged.rows(2).await;
    assert_eq!(rows.len(), 2, "the compatible claim was logged");
    assert_clean(&rows, None, 0);
}

/// DoH over HTTP/3 from a trusted proxy: `X-Forwarded-For: ::ffff:192.0.2.1` is the client
/// `192.0.2.1`, and `::192.0.2.1` names nobody, so the request gets 400 and no row.
#[tokio::test]
async fn the_http_header_of_http3_names_the_clean_client() {
    let logged = Logged::open();
    let (to, root) = serving_quic(service(&logged, &[]), Protocol::Http3);
    let ask = |xff: &'static str| {
        let root = root.clone();
        async move {
            let connection = connect_quic(to, root, b"h3").await;
            over_http3(connection, xff, &query(false)).await
        }
    };
    assert_eq!(ask(COMPATIBLE).await.0, StatusCode::BAD_REQUEST);
    for xff in [CLIENT, MAPPED] {
        let (status, answer) = ask(xff).await;
        assert_eq!(
            (status, rcode(&answer)),
            (StatusCode::OK, Rcode::NOERROR),
            "{xff}"
        );
    }
    let rows = logged.rows(2).await;
    assert_eq!(rows.len(), 2, "the compatible claim was logged");
    assert_clean(&rows, Some(LOOPBACK), 0);
}

/// DoQ carries no claim, so its client is the peer: the row names `127.0.0.1` with no relay, and
/// the zone refuses it.
#[tokio::test]
async fn a_doq_query_is_the_query_of_its_peer() {
    let logged = Logged::open();
    let (to, root) = serving_quic(service(&logged, &[]), Protocol::Doq);
    let connection = connect_quic(to, root, b"doq").await;
    let (mut send, mut recv) = bounded(connection.open_bi()).await.unwrap();
    // A DoQ message has the ID 0 (RFC 9250 section 4.2.1).
    let mut asked = query(false);
    asked[..2].fill(0);
    let mut framed = u16::try_from(asked.len()).unwrap().to_be_bytes().to_vec();
    framed.extend_from_slice(&asked);
    bounded(send.write_all(&framed)).await.unwrap();
    send.finish().unwrap();
    let answer = bounded(recv.read_to_end(65_537)).await.unwrap();
    assert_eq!(rcode(&answer[2..]), Rcode::REFUSED);
    let rows = logged.rows(1).await;
    assert_eq!(rows[0].client, Some(ip(LOOPBACK)));
    assert_eq!(rows[0].via, None);
}
