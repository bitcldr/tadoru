//! The queries of a forwarder whose route is a proxy (`11-console-parity/08-outbound-proxy.md`).
//!
//! Each proxied entry is an address of TEST-NET, of its own test, where no server of this machine
//! listens. The fake proxy maps every destination to an origin on loopback, so an answer proves the
//! tunnel. [`dialed`] counts every socket opened for a target, so a direct attempt shows even where
//! it fails (plan review PR-P-004).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dns_proto::{Class, Name, Question, RecordType};
use rustls::RootCertStore;
use tadoru_core::{Forwarder, Proxy, ProxyKind, RequestKind, Route, Routes};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use super::*;
use crate::allowance::{Allowance, Budget};
use crate::dot::tests::{NAME, certified, read_frame, write_raw};
use crate::proxy::ProxyPassword;
use crate::proxy::fake::{Answer, Fake};

const USER: &str = "marker-user-31c7";
const PASSWORD: &str = "marker-password-d40a";

fn question() -> Question<'static> {
    Question {
        name: Name::from_text("www.example.test.").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    }
}

fn socket(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn password(text: &str) -> Option<outbound::Credential> {
    Some(outbound::Credential::Password(tadoru_core::Secret::new(
        text,
    )))
}

/// Routes through the proxy at `at`, of `kind`, for the forwarders, with `user`.
fn routes(kind: ProxyKind, at: SocketAddr, user: Option<&str>) -> Routes {
    Routes::new(
        Some(Proxy::new(kind, at).unwrap()),
        vec![RequestKind::Forwarders],
        Vec::new(),
        user.map(str::to_owned),
    )
    .unwrap()
}

fn route(kind: ProxyKind, at: SocketAddr, user: Option<&str>) -> Route {
    Route::Proxy {
        proxy: Proxy::new(kind, at).unwrap(),
        user: user.map(str::to_owned),
    }
}

/// The one upstream of `entry` under `routes`.
fn routed(entry: &str, routes: &Routes) -> Upstream {
    let mut upstreams = Upstream::routed(&Forwarder::parse(entry).unwrap(), routes);
    assert_eq!(upstreams.len(), 1, "{entry}");
    upstreams.remove(0)
}

/// A reply to the query `frame`, with one A record. A query with an OPT record gets FORMERR with
/// none where `formerr` is set, as a server that predates EDNS answers.
fn reply_to(frame: &[u8], formerr: bool) -> Vec<u8> {
    let query = dns_proto::Message::parse(frame).unwrap();
    let mut response = dns_proto::Message::response_to(&query, 1232).into_owned();
    if formerr && query.edns.is_some() {
        response.edns = None;
        response.set_rcode(dns_proto::Rcode::FORMERR);
    } else {
        response.answers.push(dns_proto::Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            dns_proto::Ttl::new(300).unwrap(),
            dns_proto::RData::A([192, 0, 2, 1].into()),
        ));
    }
    let mut reply = Vec::new();
    response.write(&mut reply).unwrap();
    reply
}

/// How an origin serves its connections.
#[derive(Clone, Copy, Default)]
struct Serving {
    /// Plain DNS over TCP, not TLS.
    plain: bool,
    /// Close each connection after its first answer.
    close_after_one: bool,
    /// Never speak on a connection: a TLS handshake that stalls.
    silent: bool,
    /// FORMERR with no OPT record to a query with one.
    formerr: bool,
    /// Close each connection as it comes, before any byte: a setup that fails after the tunnel.
    closing: bool,
    /// On the first connection alone: answer the first query, then read the second and close
    /// with no answer, so the client resends it.
    drop_second: bool,
    /// On the first connection alone: the first answer flips the case of one letter of the
    /// question, as a server that rewrites the case does.
    flip_first: bool,
    /// DNS over HTTPS on HTTP/2, in place of DNS over TLS.
    http2: bool,
    /// The name that the certificate holds, in place of the name of the tests of DoT or of DoH.
    holds: Option<&'static str>,
}

/// A DNS server over TLS or plain TCP on loopback, the origin that a fake proxy tunnels to.
struct Origin {
    address: SocketAddr,
    roots: RootCertStore,
    /// Every TCP connection it accepted.
    accepted: Arc<AtomicUsize>,
    /// The server name of each TLS handshake that ended.
    names: Arc<Mutex<Vec<String>>>,
    /// Every TLS handshake that ended.
    handshakes: Arc<AtomicUsize>,
    /// Whether each TLS handshake that ended resumed a session, in order.
    resumed: Arc<Mutex<Vec<bool>>>,
}

impl Origin {
    async fn start(serving: Serving) -> Self {
        Self::held(serving, None).await
    }

    /// The same, where the handshake of the first connection waits at `gate` first.
    async fn held(serving: Serving, gate: Option<Arc<Semaphore>>) -> Self {
        let (mut config, roots) = match (serving.holds, serving.http2) {
            (Some(name), _) => certified(name),
            (None, true) => certified(crate::doh::tests::NAME),
            (None, false) => certified(NAME),
        };
        config.alpn_protocols = match serving.http2 {
            true => vec![b"h2".to_vec()],
            false => vec![b"dot".to_vec()],
        };
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let names = Arc::new(Mutex::new(Vec::new()));
        let handshakes = Arc::new(AtomicUsize::new(0));
        let resumed = Arc::new(Mutex::new(Vec::new()));
        let origin = Self {
            address,
            roots,
            accepted: Arc::clone(&accepted),
            names: Arc::clone(&names),
            handshakes: Arc::clone(&handshakes),
            resumed: Arc::clone(&resumed),
        };
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let first = accepted.fetch_add(1, Ordering::SeqCst) == 0;
                let (acceptor, names, handshakes, resumed) = (
                    acceptor.clone(),
                    Arc::clone(&names),
                    Arc::clone(&handshakes),
                    Arc::clone(&resumed),
                );
                let serving = Serving {
                    drop_second: serving.drop_second && first,
                    flip_first: serving.flip_first && first,
                    ..serving
                };
                let gate = gate.clone().filter(|_| first);
                tokio::spawn(async move {
                    if serving.closing {
                        drop(stream);
                        return;
                    }
                    if serving.silent {
                        let _held = stream;
                        return std::future::pending::<()>().await;
                    }
                    if let Some(gate) = gate {
                        gate.acquire().await.unwrap().forget();
                    }
                    if serving.plain {
                        serve(stream, serving).await;
                        return;
                    }
                    let Ok(stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    if let Some(name) = stream.get_ref().1.server_name() {
                        names.lock().unwrap().push(name.to_owned());
                    }
                    let kind = stream.get_ref().1.handshake_kind();
                    resumed
                        .lock()
                        .unwrap()
                        .push(kind == Some(rustls::HandshakeKind::Resumed));
                    handshakes.fetch_add(1, Ordering::SeqCst);
                    if serving.http2 {
                        serve_http2(stream).await;
                        return;
                    }
                    serve(stream, serving).await;
                });
            }
        });
        origin
    }
}

/// Answer each query on `stream`.
async fn serve<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: S,
    serving: Serving,
) {
    let mut read = 0;
    while let Some(frame) = read_frame(&mut stream).await {
        read += 1;
        if serving.drop_second && read == 2 {
            return;
        }
        let mut reply = reply_to(&frame, serving.formerr);
        // The first letter of the question, after the header and the length of its first label.
        if serving.flip_first
            && read == 1
            && let Some(letter) = reply
                .get_mut(13)
                .filter(|letter| letter.is_ascii_alphabetic())
        {
            *letter ^= 0x20;
        }
        write_raw(&mut stream, &reply).await;
        if serving.close_after_one {
            return;
        }
    }
}

/// Answer each request of DNS over HTTPS on `stream`, over HTTP/2.
async fn serve_http2<S>(stream: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service =
        hyper::service::service_fn(|request: http::Request<hyper::body::Incoming>| async move {
            let body = http_body_util::BodyExt::collect(request.into_body())
                .await
                .map(http_body_util::Collected::to_bytes)
                .unwrap_or_default();
            Ok::<_, std::convert::Infallible>(
                http::Response::builder()
                    .header(http::header::CONTENT_TYPE, "application/dns-message")
                    .body(http_body_util::Full::new(bytes::Bytes::from(reply_to(
                        &body, false,
                    ))))
                    .unwrap(),
            )
        });
    let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
        .await;
}

/// A client with the encrypted transports, trusting `roots`.
fn client(roots: &RootCertStore) -> UpstreamClient {
    UpstreamClient::new()
        .with_timeout(Duration::from_secs(5))
        .with_encrypted(Encrypted::new(&TlsClients::new(roots.clone()).unwrap()))
}

async fn ask(client: &UpstreamClient, upstream: &Upstream) -> Exchange {
    let sends = Sends::within(Allowance::FULL);
    tokio::time::timeout(
        client.timeout() + Duration::from_secs(20),
        client.resolve_within(
            &Request::new(question()),
            upstream,
            Instant::now() + client.timeout(),
            &sends,
        ),
    )
    .await
    .expect("the exchange ends")
}

fn answered(exchange: &Exchange, case: &str) {
    match &exchange.reply {
        Ok(reply) => assert_eq!(reply.answers.len(), 1, "{case}"),
        Err(error) => panic!("{case}: {error}"),
    }
}

/// Run `test` under a watchdog: a test that does not end within `seconds` fails, rather than
/// hanging the suite.
fn watchdog<F>(seconds: u64, test: impl FnOnce() -> F + Send + 'static)
where
    F: std::future::Future<Output = ()>,
{
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(test());
        drop(runtime);
        let _ = done.send(());
    });
    match finished.recv_timeout(Duration::from_secs(seconds)) {
        Ok(()) => {}
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("the test did not end within {seconds} s")
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!("the test failed: see its panic above")
        }
    }
}

/// DoT, DoH and `tcp://` through a fake SOCKS5 proxy, each upstream made by `Upstream::routed` from
/// an entry at an address of TEST-NET. The answer comes back through the tunnel; the proxy was
/// asked for the address (ATYP 1, its four bytes and the port), never for a name; the TLS server
/// saw the name of the entry; and no socket was opened for the address. Break: connect direct in
/// `open_stream` (no answer, and a socket for the address), or send the name to the proxy.
#[tokio::test]
async fn dot_doh_and_tcp_go_through_a_socks5_proxy_with_the_address_sent() {
    let origin = Origin::start(Serving::default()).await;
    let fake = Fake::socks(origin.address, Answer::Tunnel, Duration::ZERO).await;
    let client = client(&origin.roots);
    let socks = routes(ProxyKind::Socks5, fake.address, None);
    let dot = routed(&format!("tls://{NAME} (192.0.2.11)"), &socks);
    answered(&ask(&client, &dot).await, "dot");
    assert_eq!(origin.names.lock().unwrap().as_slice(), [NAME]);

    let tcp_origin = Origin::start(Serving {
        plain: true,
        ..Serving::default()
    })
    .await;
    let tcp_fake = Fake::socks(tcp_origin.address, Answer::Tunnel, Duration::ZERO).await;
    let tcp = routed(
        "tcp://192.0.2.12:53",
        &routes(ProxyKind::Socks5, tcp_fake.address, None),
    );
    answered(&ask(&client, &tcp).await, "tcp");

    let doh_server = crate::doh::tests::server(
        &[b"h2"],
        Arc::new(|seen: &crate::doh::tests::Seen| {
            http::Response::builder()
                .header(http::header::CONTENT_TYPE, "application/dns-message")
                .body(http_body_util::Full::new(bytes::Bytes::from(reply_to(
                    &seen.body, false,
                ))))
                .unwrap()
        }),
        crate::doh::tests::Close::Never,
    )
    .await;
    let Destination::Address(doh_origin) = doh_server.address.peer().clone() else {
        panic!("an address");
    };
    let doh_fake = Fake::socks(doh_origin, Answer::Tunnel, Duration::ZERO).await;
    let doh_client = self::client(&doh_server.roots);
    let doh = routed(
        &format!("https://{} (192.0.2.13)", "doh.example.test/dns-query"),
        &routes(ProxyKind::Socks5, doh_fake.address, None),
    );
    answered(&ask(&doh_client, &doh).await, "doh");

    for (fake, address, port, case) in [
        (&fake, [192, 0, 2, 11], 853, "dot"),
        (&tcp_fake, [192, 0, 2, 12], 53, "tcp"),
        (&doh_fake, [192, 0, 2, 13], 443, "doh"),
    ] {
        let asked = fake.asked();
        assert_eq!(asked.len(), 1, "{case}");
        assert_eq!(asked[0].kind, Some(1), "{case}");
        assert_eq!(asked[0].address, address, "{case}");
        assert_eq!(asked[0].port, port, "{case}");
        let target = SocketAddr::from((address, port));
        assert_eq!(dialed::count(target), 0, "{case}: a socket went direct");
    }
}

/// DoT through a fake HTTP proxy: the request is `CONNECT 192.0.2.21:853`, with `Host` and no
/// `Proxy-Authorization`, and the answer comes back. The peer of an IPv4-mapped entry stays raw in
/// the key, `[::ffff:192.0.2.22]:853`, and `outbound` writes it on the wire in its IPv4 form, to
/// both kinds: `CONNECT 192.0.2.22:853`, and ATYP 1 with its four bytes. Q7 of the plan is B,
/// because `outbound` already writes the form that the selection reads (decision 709).
#[tokio::test]
async fn dot_goes_through_an_http_proxy_and_a_mapped_address_goes_in_its_ipv4_form() {
    let origin = Origin::start(Serving::default()).await;
    let client = client(&origin.roots);
    let http = Fake::http(origin.address, Answer::Tunnel).await;
    let dot = routed(
        &format!("tls://{NAME} (192.0.2.21)"),
        &routes(ProxyKind::Http, http.address, None),
    );
    answered(&ask(&client, &dot).await, "http");
    let asked = http.asked();
    assert_eq!(asked[0].line, "CONNECT 192.0.2.21:853 HTTP/1.1");
    assert!(
        asked[0].head.contains("Host: 192.0.2.21:853\r\n"),
        "{}",
        asked[0].head
    );
    assert!(asked[0].authorization.is_none());

    let mapped_http = Fake::http(origin.address, Answer::Tunnel).await;
    let entry = format!("tls://{NAME} (::ffff:192.0.2.22)");
    let mapped = routed(&entry, &routes(ProxyKind::Http, http.address, None));
    let address = &mapped.addresses()[0];
    let key = crate::connections::Key::of(
        UpstreamProtocol::Tls,
        address,
        &Way::of(address, &ProxyPassword::default()),
    );
    assert_eq!(
        key.peer,
        Destination::Address(socket("[::ffff:192.0.2.22]:853")),
        "the key keeps the raw peer"
    );
    answered(
        &ask(
            &client,
            &routed(&entry, &routes(ProxyKind::Http, mapped_http.address, None)),
        )
        .await,
        "mapped http",
    );
    assert_eq!(
        mapped_http.asked()[0].line,
        "CONNECT 192.0.2.22:853 HTTP/1.1"
    );
    let mapped_socks = Fake::socks(origin.address, Answer::Tunnel, Duration::ZERO).await;
    answered(
        &ask(
            &client,
            &routed(
                &entry,
                &routes(ProxyKind::Socks5, mapped_socks.address, None),
            ),
        )
        .await,
        "mapped socks",
    );
    let asked = &mapped_socks.asked()[0];
    assert_eq!(asked.kind, Some(1));
    assert_eq!(asked.address, [192, 0, 2, 22]);
}

/// A plain forwarder through a proxy asks over TCP alone: the answer comes through the tunnel, the
/// exchange used TCP once and UDP never, no datagram socket was asked for (the client refuses one
/// to the entry, and refused none), and no socket was opened for the entry. Its control, direct,
/// asks for the datagram socket, which the client refuses. Break: keep `Udp` in `routed` for a
/// proxied plain entry.
#[tokio::test]
async fn a_plain_forwarder_through_a_proxy_sends_no_datagram() {
    let origin = Origin::start(Serving {
        plain: true,
        ..Serving::default()
    })
    .await;
    let fake = Fake::socks(origin.address, Answer::Tunnel, Duration::ZERO).await;
    let target = socket("192.0.2.31:53");
    let refusals = Arc::new(Refusals::new().datagrams(target, 1));
    let client = UpstreamClient::new()
        .with_timeout(Duration::from_secs(5))
        .with_refusals(Arc::clone(&refusals));
    let proxied = routed("192.0.2.31", &routes(ProxyKind::Socks5, fake.address, None));
    assert_eq!(proxied.protocol().label(), "tcp");
    let exchange = ask(&client, &proxied).await;
    answered(&exchange, "plain");
    assert_eq!(exchange.used.on(UpstreamProtocol::Tcp), 1);
    assert_eq!(exchange.used.on(UpstreamProtocol::Udp), 0);
    assert_eq!(
        refusals.made.available_permits(),
        0,
        "a datagram socket was asked for"
    );
    assert_eq!(dialed::count(target), 0);
    assert_eq!(fake.accepted(), 1);

    let direct = routed("192.0.2.31", &Routes::direct());
    assert_eq!(direct.protocol(), UpstreamProtocol::Udp);
    let refused = ask(&client, &direct).await;
    assert_eq!(
        refusals.made.available_permits(),
        1,
        "the control asked for no datagram"
    );
    assert!(refused.reply.is_err());
}

/// An open direct connection, and a direct handshake that ends after the change of route, are
/// taken by no proxied query, and the other way round (review PR-P-003). One `Encrypted`, and one
/// peer on loopback with a direct upstream and a proxied one, made with explicit routes because
/// the selector sends loopback direct: every other field of their keys is the same. The fake
/// proxy tunnels to the same peer.
///
/// 1. The direct upstream opens its connection: the peer accepts one, the proxy none.
/// 2. The proxied one opens its own through the proxy: the peer accepts a second.
/// 3. On a second peer, the direct handshake waits at a gate, and its query gives up. A proxied
///    query meanwhile opens its own tunnel. The gate opens, the late handshake ends under its own
///    key, and the proxied query that comes after still rides its tunnel: that proxy accepted
///    once in all.
///
/// Break: build the key without the route (step 2 takes the direct connection).
#[tokio::test]
async fn a_change_of_route_never_shares_a_connection() {
    let gate = Arc::new(Semaphore::new(0));
    let origin = Origin::start(Serving::default()).await;
    let fake = Fake::socks(origin.address, Answer::Tunnel, Duration::ZERO).await;
    let client = client(&origin.roots);
    let name = rustls::pki_types::ServerName::try_from(NAME).unwrap();
    let direct = Upstream::tls(name.clone(), [origin.address]);
    let proxied = direct
        .clone()
        .routed_for_tests(&route(ProxyKind::Socks5, fake.address, None));
    answered(&ask(&client, &direct).await, "direct");
    assert_eq!(
        (origin.accepted.load(Ordering::SeqCst), fake.accepted()),
        (1, 0)
    );
    answered(&ask(&client, &proxied).await, "proxied");
    assert_eq!(
        (origin.accepted.load(Ordering::SeqCst), fake.accepted()),
        (2, 1)
    );
    answered(&ask(&client, &direct).await, "direct again");
    assert_eq!(
        (origin.accepted.load(Ordering::SeqCst), fake.accepted()),
        (2, 1)
    );

    // A late direct handshake, on a peer whose first handshake waits at the gate.
    let late = Origin::held(Serving::default(), Some(Arc::clone(&gate))).await;
    let late_fake = Fake::socks(late.address, Answer::Tunnel, Duration::ZERO).await;
    let late_client = self::client(&late.roots).with_timeout(Duration::from_millis(300));
    let direct = Upstream::tls(name, [late.address]);
    let proxied =
        direct
            .clone()
            .routed_for_tests(&route(ProxyKind::Socks5, late_fake.address, None));
    let given_up = ask(&late_client, &direct).await;
    assert!(
        matches!(given_up.reply, Err(UpstreamError::TimedOut { .. })),
        "{:?}",
        given_up.reply
    );
    let late_client = late_client.with_timeout(Duration::from_secs(5));
    answered(
        &ask(&late_client, &proxied).await,
        "proxied beside a pending handshake",
    );
    gate.add_permits(1);
    let encrypted = late_client.encrypted().unwrap();
    let direct_leg = Way::of(&direct.addresses()[0], &ProxyPassword::default());
    tokio::time::timeout(Duration::from_secs(10), async {
        while !encrypted.dot.is_open(&direct.addresses()[0], &direct_leg) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the late direct handshake ends under its own key");
    assert_eq!(late.handshakes.load(Ordering::SeqCst), 2);
    answered(
        &ask(&late_client, &proxied).await,
        "proxied after the late handshake",
    );
    assert_eq!(
        late_fake.accepted(),
        1,
        "the proxied query took a direct connection"
    );
    assert_eq!(late.accepted.load(Ordering::SeqCst), 2);
}

/// Wait until `fake` read one more request whole, for 10 seconds at most.
async fn heard(fake: &Fake, case: &str) {
    match tokio::time::timeout(Duration::from_secs(10), fake.heard.acquire()).await {
        Ok(permit) => permit.unwrap().forget(),
        Err(_) => panic!("{case}: the proxy heard nothing"),
    }
}

/// A new count of the password opens a new tunnel with the new password; two queries before it
/// share one tunnel. Two handles made apart, each at the count 0 with a password of its own, on one
/// `Encrypted`, each open their own tunnel, with an open connection and with a handshake that is
/// still pending; two clones of one handle share one (review PR-P-001). Each login is compared by
/// value and never printed. Break: leave the stamp out of the key (the third query rides the old
/// tunnel), or the handle out of the stamp (the second client rides the first one's tunnel).
#[tokio::test]
async fn each_password_opens_a_tunnel_of_its_own() {
    let origin = Origin::start(Serving::default()).await;
    let gate = Arc::new(Semaphore::new(0));
    let fake = Fake::socks_held(origin.address, Arc::clone(&gate)).await;
    gate.add_permits(100);
    let handle = ProxyPassword::new(password("first"));
    let encrypted = Encrypted::new(&TlsClients::new(origin.roots.clone()).unwrap());
    let client = |handle: &ProxyPassword| {
        UpstreamClient::new()
            .with_timeout(Duration::from_secs(5))
            .with_encrypted(encrypted.clone())
            .with_password(handle.clone())
    };
    let upstream = routed(
        &format!("tls://{NAME} (192.0.2.41)"),
        &routes(ProxyKind::Socks5, fake.address, Some(USER)),
    );
    answered(&ask(&client(&handle), &upstream).await, "first");
    answered(&ask(&client(&handle.clone()), &upstream).await, "a clone");
    assert_eq!(fake.accepted(), 1, "a clone opened a tunnel of its own");
    handle.set(password("second"));
    answered(&ask(&client(&handle), &upstream).await, "after the set");
    let other = ProxyPassword::new(password("other"));
    answered(&ask(&client(&other), &upstream).await, "another handle");
    let logins: Vec<_> = fake
        .asked()
        .into_iter()
        .map(|asked| asked.login.unwrap())
        .collect();
    assert_eq!(logins.len(), 3);
    assert!(logins.iter().all(|(user, _)| user.is(USER)));
    assert!(logins[0].1.is("first"), "the first login");
    assert!(logins[1].1.is("second"), "the login after the set");
    assert!(logins[2].1.is("other"), "the login of the other handle");

    // A pending handshake: the proxy holds its answer to one handle, and a handle made apart,
    // at the count 0 too, opens a tunnel of its own beside it.
    let held_gate = Arc::new(Semaphore::new(0));
    let held = Fake::socks_held(origin.address, Arc::clone(&held_gate)).await;
    let upstream = routed(
        &format!("tls://{NAME} (192.0.2.42)"),
        &routes(ProxyKind::Socks5, held.address, Some(USER)),
    );
    let (one, two) = (
        ProxyPassword::new(password("one")),
        ProxyPassword::new(password("two")),
    );
    let pending = {
        let (client, upstream) = (client(&one), upstream.clone());
        tokio::spawn(async move { ask(&client, &upstream).await.reply.is_ok() })
    };
    heard(&held, "the first handshake").await;
    let beside = {
        let (client, upstream) = (client(&two), upstream.clone());
        tokio::spawn(async move { ask(&client, &upstream).await.reply.is_ok() })
    };
    heard(
        &held,
        "the second handle waited on the first one's handshake",
    )
    .await;
    assert_eq!(held.accepted(), 2);
    held_gate.add_permits(2);
    for (task, case) in [(pending, "the first"), (beside, "the second")] {
        let ended = tokio::time::timeout(Duration::from_secs(20), task).await;
        assert!(ended.expect(case).unwrap(), "{case} got no answer");
    }
    let logins: Vec<_> = held
        .asked()
        .into_iter()
        .map(|asked| asked.login.unwrap())
        .collect();
    assert!(logins[0].1.is("one") && logins[1].1.is("two"));
}

/// A fake SOCKS5 proxy that answers after 8 seconds, on the real clock: the first query, with a
/// timeout of 1 second, gives up, the connection opens in its slot, and the next query takes it
/// with no tunnel and no handshake of its own. The pool test of the paused clock holds the control
/// of a direct key. Break: a limit of 5 seconds for a proxied key.
#[test]
fn a_proxy_that_answers_after_eight_seconds_serves_the_next_query() {
    watchdog(40, || async {
        let origin = Origin::start(Serving::default()).await;
        let fake = Fake::socks(origin.address, Answer::Tunnel, Duration::from_secs(8)).await;
        let client = client(&origin.roots).with_timeout(Duration::from_secs(1));
        let upstream = routed(
            &format!("tls://{NAME} (192.0.2.51)"),
            &routes(ProxyKind::Socks5, fake.address, None),
        );
        let first = ask(&client, &upstream).await;
        assert!(
            matches!(first.reply, Err(UpstreamError::TimedOut { .. })),
            "{:?}",
            first.reply
        );
        fake.answered.acquire().await.unwrap().forget();
        let way = Way::of(&upstream.addresses()[0], &ProxyPassword::default());
        let encrypted = client.encrypted().unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            while !encrypted.dot.is_open(&upstream.addresses()[0], &way) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the connection opens in its slot");
        answered(&ask(&client, &upstream).await, "the next query");
        assert_eq!(fake.accepted(), 1);
        assert_eq!(origin.handshakes.load(Ordering::SeqCst), 1);
    });
}

/// The socket to the proxy binds as every socket of a query binds: from a source of
/// `outbound_addresses`, here `127.0.0.2` where this machine holds it, and on a port that
/// `exclude_ports` leaves, for DoT (the rules of `Encrypted`) and for `tcp://` (the rules of the
/// client). Its place in the socket budget stays held while the tunnel is open. Break: open the
/// socket to the proxy with `TcpStream::connect` in `open_stream`.
#[tokio::test]
async fn the_socket_to_the_proxy_keeps_the_outbound_rules_and_its_permit() {
    let source: IpAddr = "127.0.0.2".parse().unwrap();
    let held = std::net::UdpSocket::bind((source, 0)).is_ok();
    assert!(held || !cfg!(target_os = "linux"), "Linux holds 127.0.0.2");
    let sources: Vec<IpAddr> = if held { vec![source] } else { Vec::new() };
    let excluded = [1..=39_999, 40_101..=65_535];
    let allowed = 40_000..=40_100;

    let origin = Origin::start(Serving::default()).await;
    let fake = Fake::socks(origin.address, Answer::Tunnel, Duration::ZERO).await;
    let encrypted = Encrypted::new(&TlsClients::new(origin.roots.clone()).unwrap());
    encrypted.set_rules(&excluded, &sources);
    let client = UpstreamClient::new()
        .with_timeout(Duration::from_secs(5))
        .with_max_sockets(1)
        .with_encrypted(encrypted);
    let dot = routed(
        &format!("tls://{NAME} (192.0.2.61)"),
        &routes(ProxyKind::Socks5, fake.address, None),
    );
    answered(&ask(&client, &dot).await, "dot");
    let from = fake.asked()[0].from.unwrap();
    assert!(allowed.contains(&from.port()), "{from}");
    if held {
        assert_eq!(from.ip(), source);
    }
    assert!(
        client.budget().acquire().is_err(),
        "the tunnel holds no place in the budget"
    );
    // The place comes back once the connection closes, as the pool drops with the client.
    let budget = client.budget().clone();
    drop(client);
    tokio::time::timeout(Duration::from_secs(10), async {
        while budget.acquire().is_err() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the place of the closed tunnel comes back");

    let tcp_origin = Origin::start(Serving {
        plain: true,
        ..Serving::default()
    })
    .await;
    let tcp_fake = Fake::socks(tcp_origin.address, Answer::Tunnel, Duration::ZERO).await;
    let tcp_client = UpstreamClient::new()
        .with_timeout(Duration::from_secs(5))
        .with_excluded_ports(&excluded)
        .with_sources(&sources);
    let tcp = routed(
        "tcp://192.0.2.62:53",
        &routes(ProxyKind::Socks5, tcp_fake.address, None),
    );
    answered(&ask(&tcp_client, &tcp).await, "tcp");
    let from = tcp_fake.asked()[0].from.unwrap();
    assert!(allowed.contains(&from.port()), "{from}");
    if held {
        assert_eq!(from.ip(), source);
    }
}

/// The error of `exchange`, which failed.
fn failure(exchange: Exchange, case: &str) -> UpstreamError {
    match exchange.reply {
        Err(error) => error,
        Ok(_) => panic!("{case}: answered"),
    }
}

/// Each failure of the proxy fails the query and sends nothing direct (review PR-P-004): a proxy
/// that is down, a refused login, a refused `CONNECT`, and a setup that fails after the tunnel.
/// Each refusal names the proxy and the destination, with the label `proxy`; the failure after the
/// tunnel is the handshake's. The next query finds the key down, with the copy of the failure.
/// No socket was opened for the destination in any case. Each failure is a step of the path, and a
/// shortage of sockets, the control, is not. Break: try the destination direct after a refusal of
/// the proxy, in `open_stream` (the count is 1), or leave `Proxy` out of `is_step`.
#[tokio::test]
async fn a_failure_of_the_proxy_sends_nothing_direct() {
    let origin = Origin::start(Serving::default()).await;
    let closing = Origin::start(Serving {
        closing: true,
        ..Serving::default()
    })
    .await;
    let down = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let cases = [
        (
            None,
            Answer::Tunnel,
            None,
            "proxy",
            "the proxy is down",
            "192.0.2.71",
        ),
        (
            Some(&origin),
            Answer::RefuseLogin,
            Some(USER),
            "proxy",
            "refused the user",
            "192.0.2.72",
        ),
        (
            Some(&origin),
            Answer::Refuse(5),
            None,
            "proxy",
            "connection refused",
            "192.0.2.73",
        ),
        (
            Some(&closing),
            Answer::Tunnel,
            None,
            "handshake",
            "",
            "192.0.2.74",
        ),
    ];
    for (to, answer, user, label, said, address) in cases {
        let case = format!("{address} {label} {said}");
        let fake = match to {
            Some(to) => Some(Fake::socks(to.address, answer, Duration::ZERO).await),
            None => None,
        };
        let at = fake.as_ref().map_or(down, |fake| fake.address);
        let client = client(&origin.roots).with_password(ProxyPassword::new(password(PASSWORD)));
        let upstream = routed(
            &format!("tls://{NAME} ({address})"),
            &routes(ProxyKind::Socks5, at, user),
        );
        let exchange = ask(&client, &upstream).await;
        // A refusal of the proxy spent the time of the client, so it is a step of the path
        // (review PR-A-002), as a failed handshake is.
        assert!(crate::resolution::is_step(&exchange), "{case}: no step");
        let error = failure(exchange, &case);
        assert_eq!(error.label(), label, "{case}: {error}");
        if label == "proxy" {
            let shown = error.to_string();
            assert!(
                shown.starts_with(&format!("{address}:853 through the proxy socks5://{at}")),
                "{case}: {shown}"
            );
        }
        let again = failure(ask(&client, &upstream).await, &case);
        match &again {
            UpstreamError::Down { reason, .. } => assert_eq!(reason.label(), label, "{case}"),
            other => panic!("{case}: {other}"),
        }
        assert_eq!(
            dialed::count(SocketAddr::new(address.parse().unwrap(), 853)),
            0,
            "{case}"
        );
    }
    let short = Exchange::of(Err(UpstreamError::NoSocketsLeft { limit: 0 }));
    assert!(
        !crate::resolution::is_step(&short),
        "a shortage of this machine is a step"
    );
}

/// The resend of a query that a lost connection left unanswered goes through the proxy, on a new
/// tunnel: the origin answers the first query, reads the second, and closes with no answer, so the
/// second goes again once (two sends of TLS), and no socket is opened for the destination (review
/// PR-X-001). Break: try the destination direct before the proxy, in `open_stream`.
#[tokio::test]
async fn a_resend_of_an_unanswered_query_goes_through_the_proxy() {
    let origin = Origin::start(Serving {
        drop_second: true,
        ..Serving::default()
    })
    .await;
    let fake = Fake::socks(origin.address, Answer::Tunnel, Duration::ZERO).await;
    let client = client(&origin.roots);
    let target = socket("192.0.2.83:853");
    let upstream = routed(
        &format!("tls://{NAME} (192.0.2.83)"),
        &routes(ProxyKind::Socks5, fake.address, None),
    );
    answered(&ask(&client, &upstream).await, "the first query");
    let resent = ask(&client, &upstream).await;
    answered(&resent, "the resent query");
    assert_eq!(resent.used.on(UpstreamProtocol::Tls), 2, "no resend");
    assert_eq!(fake.accepted(), 2);
    assert_eq!(origin.accepted.load(Ordering::SeqCst), 2);
    assert_eq!(dialed::count(target), 0);
}

/// The replacement of a pooled connection that closed goes through the proxy: the origin closes
/// after its first answer, the test waits until the client saw the close, and the next query moves
/// to a new tunnel with one send, and no socket is opened for the destination (review PR-X-001).
/// Break: as above.
#[tokio::test]
async fn a_closed_slot_is_replaced_through_the_proxy() {
    let origin = Origin::start(Serving {
        close_after_one: true,
        ..Serving::default()
    })
    .await;
    let fake = Fake::socks(origin.address, Answer::Tunnel, Duration::ZERO).await;
    let client = client(&origin.roots);
    let target = socket("192.0.2.84:853");
    let upstream = routed(
        &format!("tls://{NAME} (192.0.2.84)"),
        &routes(ProxyKind::Socks5, fake.address, None),
    );
    answered(&ask(&client, &upstream).await, "the first query");
    let address = &upstream.addresses()[0];
    let way = Way::of(address, &ProxyPassword::default());
    let dot = &client.encrypted().unwrap().dot;
    tokio::time::timeout(Duration::from_secs(10), async {
        while dot.closed_for_tests(address, &way) != Some(true) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the client sees the close");
    let moved = ask(&client, &upstream).await;
    answered(&moved, "the query after the close");
    assert_eq!(moved.used.on(UpstreamProtocol::Tls), 1);
    assert_eq!(fake.accepted(), 2);
    assert_eq!(dialed::count(target), 0);
}

/// A DoH server that answers each query with one A record, and closes as `close` says.
async fn doh_server(close: crate::doh::tests::Close) -> crate::doh::tests::Server {
    crate::doh::tests::server(
        &[b"h2"],
        Arc::new(|seen: &crate::doh::tests::Seen| {
            http::Response::builder()
                .header(http::header::CONTENT_TYPE, "application/dns-message")
                .body(http_body_util::Full::new(bytes::Bytes::from(reply_to(
                    &seen.body, false,
                ))))
                .unwrap()
        }),
        close,
    )
    .await
}

/// The resend loop of DoH goes through the proxy too: the server answers the first request, and
/// drops the connection at the second with no answer, so the client sends it again on a new tunnel,
/// and no socket is opened for the destination (review PR-X-001). Break: as above.
#[tokio::test]
async fn a_resend_over_doh_goes_through_the_proxy() {
    let server = doh_server(crate::doh::tests::Close::AtSecondRequest).await;
    let Destination::Address(origin) = server.address.peer().clone() else {
        panic!("an address");
    };
    let fake = Fake::socks(origin, Answer::Tunnel, Duration::ZERO).await;
    let client = client(&server.roots);
    let target = socket("192.0.2.85:443");
    let upstream = routed(
        "https://doh.example.test/dns-query (192.0.2.85)",
        &routes(ProxyKind::Socks5, fake.address, None),
    );
    answered(&ask(&client, &upstream).await, "the first query");
    let resent = ask(&client, &upstream).await;
    answered(&resent, "the resent query");
    assert_eq!(resent.used.on(UpstreamProtocol::Https), 2, "no resend");
    assert_eq!(fake.accepted(), 2);
    assert_eq!(server.accepted.load(Ordering::SeqCst), 2);
    assert_eq!(dialed::count(target), 0);
}

/// The retry of a plain forwarder over TCP without the OPT record, after a FORMERR, goes through
/// the proxy on the pooled tunnel: two sends of TCP, none of UDP, no datagram socket asked for, and
/// no socket opened for the destination (review PR-P-004). The case retry has a test of its own,
/// `a_case_retry_of_a_plain_forwarder_goes_through_the_proxy`. Break: as above.
#[tokio::test]
async fn a_retry_without_edns_goes_through_the_proxy() {
    let formerr = Origin::start(Serving {
        plain: true,
        formerr: true,
        ..Serving::default()
    })
    .await;
    let plain_fake = Fake::socks(formerr.address, Answer::Tunnel, Duration::ZERO).await;
    let plain = socket("192.0.2.82:53");
    let refusals = Arc::new(Refusals::new().datagrams(plain, 4));
    let plain_client = UpstreamClient::new()
        .with_timeout(Duration::from_secs(5))
        .with_refusals(Arc::clone(&refusals));
    let upstream = routed(
        "192.0.2.82",
        &routes(ProxyKind::Socks5, plain_fake.address, None),
    );
    let exchange = ask(&plain_client, &upstream).await;
    answered(&exchange, "the retry without EDNS");
    assert_eq!(
        exchange.used.on(UpstreamProtocol::Tcp),
        2,
        "no retry without EDNS"
    );
    assert_eq!(exchange.used.on(UpstreamProtocol::Udp), 0);
    assert_eq!(refusals.made.available_permits(), 0);
    assert_eq!(dialed::count(plain), 0);
}

/// A setup past its deadline is `TimedOut`, with the label `timeout`, at both stages: a proxy that
/// never answers the method offer, and a TLS handshake that stalls after the tunnel opened (review
/// PR-P-007). The next query finds the key down with the copy of it. No open slot, and the place in
/// the budget comes back. Each at 30 seconds of a paused clock. Break: map a `Deadline` of the
/// connector to `UpstreamError::Proxy` in `stream_error` (the first case is `proxy`).
#[tokio::test(start_paused = true)]
async fn a_setup_past_its_deadline_times_out_at_each_stage() {
    let silent = Origin::start(Serving {
        silent: true,
        ..Serving::default()
    })
    .await;
    let origin = Origin::start(Serving::default()).await;
    for (fake, address) in [
        (
            Fake::socks(origin.address, Answer::Silent, Duration::ZERO).await,
            "192.0.2.91",
        ),
        (
            Fake::socks(silent.address, Answer::Tunnel, Duration::ZERO).await,
            "192.0.2.92",
        ),
    ] {
        let client = client(&origin.roots)
            .with_timeout(Duration::from_secs(60))
            .with_max_sockets(1);
        let upstream = routed(
            &format!("tls://{NAME} ({address})"),
            &routes(ProxyKind::Socks5, fake.address, None),
        );
        let started = Instant::now();
        let error = failure(ask(&client, &upstream).await, address);
        assert!(
            matches!(error, UpstreamError::TimedOut { .. }),
            "{address}: {error}"
        );
        assert_eq!(error.label(), "timeout", "{address}");
        assert!(
            Instant::now() - started >= Duration::from_secs(30),
            "{address}"
        );
        let again = failure(ask(&client, &upstream).await, address);
        match &again {
            UpstreamError::Down { reason, .. } => {
                assert_eq!(reason.label(), "timeout", "{address}");
                assert_eq!(again.label(), "down", "{address}");
            }
            other => panic!("{address}: {other}"),
        }
        assert!(
            client.budget().acquire().is_ok(),
            "{address}: the place stayed held"
        );
    }
}

/// A peer that is a name passes the top of `attempt` on a route through a proxy, for DoT, DoH and
/// `tcp://`, and goes to the proxy as a name: ATYP 3 and its bytes, which this machine never looks
/// up. QUIC, HTTP/3, UDP and the TCP of one query on such a route fail with `Unrouted`, before
/// anything is taken. Each is refused twice, by `routable` and by the `direct` of its transport, so
/// the break that fails this test lets QUIC through both; `routable_takes_tcp_alone_on_a_proxy`
/// holds `routable` alone (review PR-A-012).
#[tokio::test]
async fn a_route_through_a_proxy_takes_tcp_alone_and_a_name_goes_as_a_name() {
    let origin = Origin::start(Serving::default()).await;
    let fake = Fake::socks(origin.address, Answer::Tunnel, Duration::ZERO).await;
    let client = client(&origin.roots);
    let through = route(ProxyKind::Socks5, fake.address, None);
    let named = Upstream::named(UpstreamProtocol::Tls, NAME, 853).routed_for_tests(&through);
    answered(&ask(&client, &named).await, "a named DoT peer");
    let asked = &fake.asked()[0];
    assert_eq!(asked.kind, Some(3));
    assert_eq!(asked.address, NAME.as_bytes());
    assert_eq!(asked.port, 853);

    let doh = doh_server(crate::doh::tests::Close::Never).await;
    let Destination::Address(doh_origin) = doh.address.peer().clone() else {
        panic!("an address");
    };
    let doh_fake = Fake::socks(doh_origin, Answer::Tunnel, Duration::ZERO).await;
    let named = Upstream::named(UpstreamProtocol::Https, crate::doh::tests::NAME, 443)
        .routed_for_tests(&route(ProxyKind::Socks5, doh_fake.address, None));
    answered(
        &ask(&self::client(&doh.roots), &named).await,
        "a named DoH peer",
    );
    let plain = Origin::start(Serving {
        plain: true,
        ..Serving::default()
    })
    .await;
    let tcp_fake = Fake::socks(plain.address, Answer::Tunnel, Duration::ZERO).await;
    let named = Upstream::named(UpstreamProtocol::Tcp, "dns.invalid", 53).routed_for_tests(&route(
        ProxyKind::Socks5,
        tcp_fake.address,
        None,
    ));
    answered(&ask(&client, &named).await, "a named tcp:// peer");
    for (fake, name, port) in [
        (&doh_fake, crate::doh::tests::NAME, 443),
        (&tcp_fake, "dns.invalid", 53),
    ] {
        let asked = &fake.asked()[0];
        assert_eq!(asked.kind, Some(3), "{name}");
        assert_eq!(asked.address, name.as_bytes(), "{name}");
        assert_eq!(asked.port, port, "{name}");
    }

    let starved = UpstreamClient::new()
        .with_max_sockets(0)
        .with_timeout(Duration::from_millis(300))
        .with_encrypted(Encrypted::new(
            &TlsClients::new(origin.roots.clone()).unwrap(),
        ));
    let budget = Budget::new(1);
    let at = socket("192.0.2.101:853");
    let name = rustls::pki_types::ServerName::try_from("dns.test").unwrap();
    let path = tadoru_core::UrlPath::parse("/dns-query").unwrap();
    for (upstream, case) in [
        (Upstream::udp([at]), "udp"),
        (Upstream::tcp_per_query([at]), "tcp of one query"),
        (Upstream::quic(name.clone(), [at]), "quic"),
        (Upstream::http3(name, path, [at]), "h3"),
    ] {
        let upstream = upstream.routed_for_tests(&through);
        let sends = Sends::within(Allowance::FULL).spending(&budget);
        let exchange = starved
            .resolve_within(
                &Request::new(question()),
                &upstream,
                Instant::now() + starved.timeout(),
                &sends,
            )
            .await;
        match &exchange.reply {
            Err(UpstreamError::Unrouted { address }) => {
                assert_eq!(address.to_string(), "192.0.2.101:853", "{case}");
            }
            other => panic!("{case}: {other:?}"),
        }
        assert_eq!(exchange.queries, 0, "{case}");
        assert_eq!(exchange.used.total(), 0, "{case}");
        assert_eq!(sends.count(), 0, "{case}");
        assert_eq!(budget.spent(), 0, "{case}");
    }
    assert_eq!(dialed::count(at), 0);
}

/// A direct connection keeps the error of today: a DoT connect to a closed port on loopback fails
/// with `Socket`, label `socket`, and the text of the system. Break: map a direct `Io` to
/// `UpstreamError::Proxy` in `stream_error`.
#[tokio::test]
async fn a_direct_failure_keeps_its_error() {
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let client = client(&RootCertStore::empty());
    let name = rustls::pki_types::ServerName::try_from(NAME).unwrap();
    let error = failure(ask(&client, &Upstream::tls(name, [closed])).await, "direct");
    assert_eq!(error.label(), "socket", "{error}");
    if cfg!(target_os = "linux") {
        assert_eq!(
            error.to_string(),
            format!("socket error talking to {closed}: Connection refused (os error 111)")
        );
    }
}

/// A writer of log lines that keeps what it is given.
#[derive(Clone, Default)]
struct Kept(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Kept {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// No output holds the credential (review PR-P-008): a refused login of SOCKS5 and of HTTP with a
/// marker user and a marker password, through the pool and its copy for the next query. The text
/// and the JSON logs hold the warning of the refusal first, and then neither marker nor the base64
/// of `user:password` that Basic sends; nor does the `Display`, the `Debug` or the chain of
/// sources of each error, nor the record of the fake.
#[tokio::test]
async fn no_output_holds_the_credential() {
    crate::scripted::registered_beside();
    let origin = Origin::start(Serving::default()).await;
    // The base64 of `marker-user-31c7:marker-password-d40a`, which Basic sends.
    let basic = "bWFya2VyLXVzZXItMzFjNzptYXJrZXItcGFzc3dvcmQtZDQwYQ==";
    let mut n = 0;
    for kind in [ProxyKind::Socks5, ProxyKind::Http] {
        for json in [false, true] {
            n += 1;
            let kept = Kept::default();
            let writer = {
                let kept = kept.clone();
                move || kept.clone()
            };
            let builder = tracing_subscriber::fmt()
                .with_writer(writer)
                .with_ansi(false)
                .with_max_level(tracing::Level::DEBUG);
            let _guard = match json {
                true => tracing::subscriber::set_default(builder.json().finish()),
                false => tracing::subscriber::set_default(builder.finish()),
            };
            let fake = match kind {
                ProxyKind::Socks5 => {
                    Fake::socks(origin.address, Answer::RefuseLogin, Duration::ZERO).await
                }
                ProxyKind::Http => Fake::http(origin.address, Answer::RefuseLogin).await,
            };
            let client =
                client(&origin.roots).with_password(ProxyPassword::new(password(PASSWORD)));
            let upstream = routed(
                &format!("tls://{NAME} (192.0.2.11{n})"),
                &routes(kind, fake.address, Some(USER)),
            );
            let first = failure(ask(&client, &upstream).await, "first");
            let copy = failure(ask(&client, &upstream).await, "copy");
            assert_eq!(first.label(), "proxy", "{kind:?}");
            // The markers went to the proxy, so their absence below says something.
            let asked = &fake.asked()[0];
            match kind {
                ProxyKind::Socks5 => {
                    let (user, password) = asked.login.as_ref().unwrap();
                    assert!(
                        user.is(USER) && password.is(PASSWORD),
                        "{kind:?}: the login"
                    );
                }
                ProxyKind::Http => {
                    let sent = asked.authorization.as_ref().unwrap();
                    assert!(sent.is(&format!("Basic {basic}")), "{kind:?}: the login");
                }
            }
            let logged = String::from_utf8(kept.0.lock().unwrap().clone()).unwrap();
            assert!(
                logged.contains("an upstream could not be reached through the proxy"),
                "{kind:?} {json}: no warning"
            );
            let mut outputs = vec![logged, format!("{:?}", fake.asked())];
            for error in [&first, &copy] {
                outputs.push(error.to_string());
                outputs.push(format!("{error:?}"));
                let mut source = std::error::Error::source(error);
                while let Some(next) = source {
                    outputs.push(next.to_string());
                    outputs.push(format!("{next:?}"));
                    source = next.source();
                }
            }
            for output in outputs {
                assert!(
                    !output.contains(USER),
                    "{kind:?} {json}: the user is in an output"
                );
                assert!(
                    !output.contains(PASSWORD),
                    "{kind:?} {json}: the password is in an output"
                );
                assert!(
                    !output.contains(basic),
                    "{kind:?} {json}: Basic is in an output"
                );
            }
        }
    }
}

/// `routable` alone, for each protocol on a route through a proxy: DoT, DoH and the pooled TCP of
/// a `tcp://` upstream pass, to an address or to a name, and UDP, the TCP of one query, DoQ and
/// HTTP/3 fail with `Unrouted`. On a direct route, an address passes and a name fails, and through
/// an HTTP proxy too. Written by hand from the design (review PR-A-012). Break: let QUIC through in
/// `routable`, or a name through an HTTP proxy.
#[test]
fn routable_takes_tcp_alone_on_a_proxy() {
    let plain = Request::new(question());
    let through = route(ProxyKind::Socks5, socket("127.0.0.1:9050"), None);
    let at = socket("192.0.2.121:853");
    let name = rustls::pki_types::ServerName::try_from("dns.test").unwrap();
    let path = tadoru_core::UrlPath::parse("/dns-query").unwrap();
    let cases = [
        (Upstream::tls(name.clone(), [at]), true),
        (Upstream::https(name.clone(), path.clone(), [at]), true),
        (Upstream::tcp([at]), true),
        (
            Upstream::named(UpstreamProtocol::Tls, "dns.test", 853),
            true,
        ),
        (Upstream::named(UpstreamProtocol::Tcp, "dns.test", 53), true),
        (Upstream::udp([at]), false),
        (Upstream::tcp_per_query([at]), false),
        (Upstream::quic(name.clone(), [at]), false),
        (Upstream::http3(name, path, [at]), false),
    ];
    for (upstream, passes) in cases {
        let upstream = upstream.routed_for_tests(&through);
        let address = &upstream.addresses()[0];
        let checked = routable(&plain, address, upstream.protocol());
        assert_eq!(checked.is_ok(), passes, "{upstream:?}");
        if let Err(error) = checked {
            assert_eq!(error.label(), "unrouted", "{upstream:?}");
        }
    }
    assert!(
        routable(
            &plain,
            &Upstream::udp([at]).addresses()[0],
            UpstreamProtocol::Udp
        )
        .is_ok()
    );
    let named = Upstream::named(UpstreamProtocol::Tls, "dns.test", 853);
    assert!(matches!(
        routable(&plain, &named.addresses()[0], UpstreamProtocol::Tls),
        Err(UpstreamError::Unrouted { .. })
    ));
    // Through an HTTP proxy, an address passes and a name fails: a name goes through SOCKS5 alone
    // (review PF-A-007).
    let http = route(ProxyKind::Http, socket("127.0.0.1:3128"), None);
    let named = rustls::pki_types::ServerName::try_from("dns.test").unwrap();
    let address = Upstream::tls(named, [at]).routed_for_tests(&http);
    assert!(routable(&plain, &address.addresses()[0], UpstreamProtocol::Tls).is_ok());
    for protocol in [
        UpstreamProtocol::Tls,
        UpstreamProtocol::Https,
        UpstreamProtocol::Tcp,
    ] {
        let named = Upstream::named(protocol, "dns.test", 853).routed_for_tests(&http);
        assert!(
            matches!(
                routable(&plain, &named.addresses()[0], protocol),
                Err(UpstreamError::Unrouted { .. })
            ),
            "{protocol:?}"
        );
    }
}

/// A socket to the proxy that this machine cannot bind, because `exclude_ports` leaves one port
/// and a listener holds it, is the error of a socket, label `socket`, and no fault of the proxy
/// (review PR-A-003). Nothing reaches the proxy. Break: map every `Io` through a proxy to
/// `UpstreamError::Proxy` in `stream_error`.
#[tokio::test]
async fn a_socket_that_cannot_bind_is_no_fault_of_the_proxy() {
    let origin = Origin::start(Serving::default()).await;
    let fake = Fake::socks(origin.address, Answer::Tunnel, Duration::ZERO).await;
    let holder = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = holder.local_addr().unwrap().port();
    let mut excluded = Vec::new();
    if port > 1 {
        excluded.push(1..=port - 1);
    }
    if port < u16::MAX {
        excluded.push(port + 1..=u16::MAX);
    }
    let encrypted = Encrypted::new(&TlsClients::new(origin.roots.clone()).unwrap());
    encrypted.set_rules(&excluded, &[]);
    let client = UpstreamClient::new()
        .with_timeout(Duration::from_secs(5))
        .with_encrypted(encrypted);
    let upstream = routed(
        &format!("tls://{NAME} (192.0.2.122)"),
        &routes(ProxyKind::Socks5, fake.address, None),
    );
    let error = failure(ask(&client, &upstream).await, "bind");
    assert_eq!(error.label(), "socket", "{error}");
    assert_eq!(fake.accepted(), 0);
    assert_eq!(dialed::count(socket("192.0.2.122:853")), 0);
}

/// No tunnel resumes a TLS session of another way, so no ticket links it to a direct connection,
/// or to a tunnel of another password (review PR-A-001). `origin` issues tickets, and the control
/// proves it: `direct` and `other_direct`, two direct peers of one name, the second resumed. Then
/// each on an `Encrypted` of its own: a direct connection then a tunnel, a tunnel then a direct
/// connection, and the tunnels of two password handles. Each tunnel, and the direct connection
/// after a tunnel, is a full handshake.
async fn no_session_crosses_a_way(origin: &Origin, direct: &Upstream, other_direct: &Upstream) {
    let fake = Fake::socks(origin.address, Answer::Tunnel, Duration::ZERO).await;
    let tunnel = |user: Option<&str>| {
        direct
            .clone()
            .routed_for_tests(&route(ProxyKind::Socks5, fake.address, user))
    };
    let resumed = |from: usize| origin.resumed.lock().unwrap()[from..].to_vec();

    let control = client(&origin.roots);
    answered(&ask(&control, direct).await, "direct");
    answered(&ask(&control, other_direct).await, "another direct peer");
    assert_eq!(resumed(0), [false, true], "the origin issues no tickets");

    let first = client(&origin.roots);
    answered(&ask(&first, direct).await, "direct");
    answered(
        &ask(&first, &tunnel(None)).await,
        "a tunnel after a direct connection",
    );
    assert_eq!(
        resumed(2),
        [false, false],
        "the tunnel resumed a direct session"
    );

    let second = client(&origin.roots);
    answered(&ask(&second, &tunnel(None)).await, "a tunnel");
    answered(
        &ask(&second, direct).await,
        "a direct connection after a tunnel",
    );
    assert_eq!(
        resumed(4),
        [false, false],
        "a direct connection resumed a tunnel's session"
    );

    let encrypted = Encrypted::new(&TlsClients::new(origin.roots.clone()).unwrap());
    let with = |handle: &ProxyPassword| {
        UpstreamClient::new()
            .with_timeout(Duration::from_secs(5))
            .with_encrypted(encrypted.clone())
            .with_password(handle.clone())
    };
    let user = Some(USER);
    answered(
        &ask(&with(&ProxyPassword::new(password("one"))), &tunnel(user)).await,
        "one",
    );
    answered(
        &ask(&with(&ProxyPassword::new(password("two"))), &tunnel(user)).await,
        "two",
    );
    assert_eq!(
        resumed(6),
        [false, false],
        "the tunnels of two passwords shared a session"
    );
}

/// The two direct peers of one origin: its address, and the same in its IPv4-mapped form.
fn two_peers(origin: &Origin) -> (SocketAddr, SocketAddr) {
    let mapped = socket(&format!("[::ffff:127.0.0.1]:{}", origin.address.port()));
    (origin.address, mapped)
}

/// No DoT tunnel resumes a session of another way. Break: give a proxied way the connector of the
/// direct ones in `Connectors::of`.
#[tokio::test]
async fn a_tunnel_of_dot_never_resumes_a_session_of_another_way() {
    let origin = Origin::start(Serving::default()).await;
    let name = rustls::pki_types::ServerName::try_from(NAME).unwrap();
    let (one, two) = two_peers(&origin);
    let direct = Upstream::tls(name.clone(), [one]);
    no_session_crosses_a_way(&origin, &direct, &Upstream::tls(name, [two])).await;
}

/// No DoH tunnel resumes a session of another way, on the connectors of DoH (review PR-Y-002).
/// Break: let DoH take the connector of the direct ways in `Doh::ask`.
#[tokio::test]
async fn a_tunnel_of_doh_never_resumes_a_session_of_another_way() {
    let origin = Origin::start(Serving {
        http2: true,
        ..Serving::default()
    })
    .await;
    let name = rustls::pki_types::ServerName::try_from(crate::doh::tests::NAME).unwrap();
    let path = tadoru_core::UrlPath::parse("/dns-query").unwrap();
    let (one, two) = two_peers(&origin);
    let direct = Upstream::https(name.clone(), path.clone(), [one]);
    no_session_crosses_a_way(&origin, &direct, &Upstream::https(name, path, [two])).await;
}

/// The case retry of a plain forwarder goes through the proxy (review PR-Y-001). The client
/// randomises the case, as `with_case_marks` turns on for a forwarder, and the origin flips one
/// letter of the question in its first answer. The reply in another case marks the server, and the
/// retry in the caller's case answers: two sends over TCP, none over UDP, no datagram socket asked
/// for, one tunnel, and no socket opened for the destination. Break: send the retry of the case
/// over UDP in `settle` (the route through the proxy refuses it).
#[tokio::test]
async fn a_case_retry_of_a_plain_forwarder_goes_through_the_proxy() {
    let origin = Origin::start(Serving {
        plain: true,
        flip_first: true,
        ..Serving::default()
    })
    .await;
    let fake = Fake::socks(origin.address, Answer::Tunnel, Duration::ZERO).await;
    let target = socket("192.0.2.86:53");
    let refusals = Arc::new(Refusals::new().datagrams(target, 4));
    let client = UpstreamClient::new()
        .with_timeout(Duration::from_secs(5))
        .with_refusals(Arc::clone(&refusals))
        .with_case_marks(Arc::new(CaseMarks::default()));
    let upstream = routed("192.0.2.86", &routes(ProxyKind::Socks5, fake.address, None));
    let exchange = ask(&client, &upstream).await;
    answered(&exchange, "the case retry");
    assert_eq!(exchange.queries, 2, "no case retry");
    assert_eq!(exchange.used.on(UpstreamProtocol::Tcp), 2);
    assert_eq!(exchange.used.on(UpstreamProtocol::Udp), 0);
    assert_eq!(refusals.made.available_permits(), 0);
    assert_eq!(fake.accepted(), 1);
    assert_eq!(dialed::count(target), 0);
}

/// The upstreams of the named form, which a SOCKS5 proxy reaches by their name (task 12).
mod named;
