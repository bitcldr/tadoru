//! The tests of the attempt over DoH, against fake DoH servers on loopback, written on the server of
//! h2 so each test holds every frame, with certificates that the tests make, each under a watchdog.
//! The tests of time run on a paused clock that a busy task keeps still.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use h2::Reason;
use http::HeaderValue;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{HandshakeKind, RootCertStore, ServerConfig};
use tadoru_core::ClientTarget;
use tadoru_core::destination::{DnsListener, Refusal, Unsendable};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::*;
use crate::SocketBudget;
use crate::TlsClients;
use crate::dns_client::tcp::tests::{ended, spin};
use crate::dns_client::udp::tests::{answer, other_id, query_to, soon, watchdog};
use crate::dns_client::{Answer, ClientEdns, ClientServer};

const NAME: &str = "doh.example.test";

/// A certificate and its key, signed by itself, for `names`.
fn certified(names: &[&str]) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    let mut params = rcgen::CertificateParams::new(names).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let certificate = params.self_signed(&key).unwrap();
    (
        certificate.der().clone(),
        PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
}

/// A server configuration of `certificate` that offers `alpn`, or no protocol where it is empty, and
/// asks for a certificate of the client that one of `client_roots` signed, where there are some.
fn server_config(
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    alpn: &[u8],
    client_roots: Option<RootCertStore>,
) -> Arc<ServerConfig> {
    let builder = ServerConfig::builder_with_provider(crate::crypto::tls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap();
    let builder = match client_roots {
        Some(roots) => builder.with_client_cert_verifier(
            rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                crate::crypto::tls_provider(),
            )
            .build()
            .unwrap(),
        ),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_single_cert(vec![certificate], key).unwrap();
    if !alpn.is_empty() {
        config.alpn_protocols = vec![alpn.to_vec()];
    }
    Arc::new(config)
}

/// A server of a certificate for `names` that offers `h2`, and the TLS clients that trust it.
fn trusted(names: &[&str]) -> (Arc<ServerConfig>, TlsClients) {
    let (certificate, key) = certified(names);
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    (
        server_config(certificate, key, b"h2", None),
        TlsClients::new(roots).unwrap(),
    )
}

/// The reply of the fake server to the body of a request.
struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

/// `200` of `application/dns-message`, with an A record of 192.0.2.1 for the query.
fn answering(query: &[u8]) -> Reply {
    Reply {
        status: 200,
        headers: vec![("content-type", MEDIA_TYPE.to_owned())],
        body: answer(query, [192, 0, 2, 1]),
    }
}

/// What the fake server does beside its reply.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Act {
    /// The reply, whole.
    Reply,
    /// A reset of the stream with this reason, before the head.
    Reset(Reason),
    /// The connection dropped, with no GOAWAY, before the head.
    Drop,
    /// A GOAWAY that names the stream of the query, then the reply.
    GoAwayFirst,
    /// The reply, then the connection dropped at once.
    DropAfter,
    /// A body of this many octets sent as fast as the window of the client lets it.
    Flood(usize),
    /// This many octets of the reply with no end of stream, then a reset with no error, once the
    /// client kept them (reviews DH10-001 and DH10-F-003).
    ResetAfter(usize),
    /// The whole reply with its end of stream, then a reset with no error, once the client kept it.
    EndThenReset,
    /// 10 octets of the reply, then a reset with no error and a frame that breaks HTTP/2 on the
    /// connection, once the client kept them (review DH10-F-001).
    ResetThenJunk,
}

/// A frame that breaks HTTP/2: DATA on the stream 0, which is a protocol error of the connection
/// (RFC 9113 section 6.1).
const JUNK: [u8; 10] = [0, 0, 1, 0, 0, 0, 0, 0, 0, 0];

/// Wait, at most 2 s of real time, until the attempt of this thread kept `length` octets of the
/// body (reviews DH10-F-002 and DH10-F-003).
async fn kept(length: usize) -> bool {
    let wall = std::time::Instant::now();
    while wall.elapsed() < Duration::from_secs(2) {
        if KEPT.with(std::cell::Cell::get) >= length {
            return true;
        }
        tokio::task::yield_now().await;
    }
    false
}

/// The TLS stream of the fake server, which writes `junk` once after the next whole write of h2.
struct Injected<S> {
    inner: S,
    junk: Arc<Mutex<Option<Vec<u8>>>>,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Injected<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Injected<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        octets: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.inner).poll_write(context, octets);
        if let Poll::Ready(Ok(count)) = written
            && count == octets.len()
        {
            let junk = self.junk.lock().unwrap().take();
            if let Some(junk) = junk {
                // The TLS stream takes a whole buffer at once.
                let _ = Pin::new(&mut self.inner).poll_write(context, &junk);
            }
        }
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

/// The steps of one connection of the fake server.
struct Plan {
    told_hello: Option<oneshot::Sender<()>>,
    hold_handshake: Option<oneshot::Receiver<()>>,
    told_request: Option<oneshot::Sender<()>>,
    hold_head: Option<oneshot::Receiver<()>>,
    /// Send this many octets of the body, then wait for the word before the rest.
    hold_body: Option<(usize, oneshot::Receiver<()>)>,
    /// The word that the attempt kept the first part of a held body, which the server gives once
    /// [`KEPT`] says so (reviews DH10-004 and DH10-F-002).
    told_body: Option<oneshot::Sender<()>>,
    /// The word that the head of the reply left.
    told_head: Option<oneshot::Sender<()>>,
    reply: fn(&[u8]) -> Reply,
    act: Act,
}

impl Plan {
    fn answering() -> Self {
        Self {
            told_hello: None,
            hold_handshake: None,
            told_request: None,
            hold_head: None,
            hold_body: None,
            told_body: None,
            told_head: None,
            reply: answering,
            act: Act::Reply,
        }
    }
}

/// One request that the server saw.
struct Request {
    method: http::Method,
    uri: http::Uri,
    headers: http::HeaderMap,
    body: Vec<u8>,
}

/// What the fake server saw.
#[derive(Default)]
struct Seen {
    accepted: AtomicUsize,
    names: Mutex<Vec<Option<String>>>,
    kinds: Mutex<Vec<Option<HandshakeKind>>>,
    requests: Mutex<Vec<Request>>,
    /// Whether an octet of a body left the server.
    body_sent: AtomicBool,
    /// The octets of a flood that left the server.
    flooded: AtomicUsize,
    /// The connections that ended.
    closed: AtomicUsize,
    /// The octets that each connection with no `h2` received after its handshake.
    octets: Mutex<Vec<usize>>,
}

/// A word from the task of a stream to the task of its connection.
enum Control {
    GoAway,
    Drop,
}

/// A fake DoH server on 127.0.0.1 that serves `plans`, one connection each, and then takes and
/// counts every later connection.
async fn serve(config: Arc<ServerConfig>, plans: Vec<Plan>) -> (SocketAddr, Arc<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let serving = Arc::clone(&seen);
    let acceptor = TlsAcceptor::from(config);
    tokio::spawn(async move {
        let mut plans = plans.into_iter();
        while let Ok((stream, _)) = listener.accept().await {
            serving.accepted.fetch_add(1, Ordering::SeqCst);
            let Some(plan) = plans.next() else {
                // Kept open, so a test sees a connection that it did not plan.
                tokio::spawn(async move {
                    let _stream = stream;
                    std::future::pending::<()>().await;
                });
                continue;
            };
            tokio::spawn(serve_one(
                stream,
                acceptor.clone(),
                plan,
                Arc::clone(&serving),
            ));
        }
    });
    (address, seen)
}

async fn serve_one(stream: TcpStream, acceptor: TlsAcceptor, mut plan: Plan, seen: Arc<Seen>) {
    if let Some(told) = plan.told_hello.take() {
        let _ = told.send(());
    }
    if let Some(hold) = plan.hold_handshake.take() {
        let _ = hold.await;
    }
    // Each frame leaves at once, so a test on a paused clock does not wait for real time.
    let _ = stream.set_nodelay(true);
    let Ok(mut tls) = acceptor.accept(stream).await else {
        return;
    };
    let session = tls.get_ref().1;
    seen.names
        .lock()
        .unwrap()
        .push(session.server_name().map(str::to_owned));
    seen.kinds.lock().unwrap().push(session.handshake_kind());
    if session.alpn_protocol() != Some(b"h2") {
        let mut octets = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut octets)).await;
        seen.octets.lock().unwrap().push(octets.len());
        seen.closed.fetch_add(1, Ordering::SeqCst);
        return;
    }
    let junk = Arc::new(Mutex::new(None));
    let tls = Injected {
        inner: tls,
        junk: Arc::clone(&junk),
    };
    let Ok(mut connection) = h2::server::handshake(tls).await else {
        return;
    };
    let Some(Ok((request, respond))) = connection.accept().await else {
        seen.closed.fetch_add(1, Ordering::SeqCst);
        return;
    };
    let (control, mut controls) = mpsc::unbounded_channel();
    tokio::spawn(respond_to(
        request,
        respond,
        plan,
        Arc::clone(&seen),
        control,
        junk,
    ));
    let mut listening = true;
    loop {
        tokio::select! {
            accepted = connection.accept() => match accepted {
                Some(Ok(_)) => {}
                _ => break,
            },
            word = controls.recv(), if listening => match word {
                Some(Control::GoAway) => connection.graceful_shutdown(),
                Some(Control::Drop) => break,
                None => listening = false,
            },
        }
    }
    drop(connection);
    seen.closed.fetch_add(1, Ordering::SeqCst);
}

async fn respond_to(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    mut plan: Plan,
    seen: Arc<Seen>,
    control: mpsc::UnboundedSender<Control>,
    junk: Arc<Mutex<Option<Vec<u8>>>>,
) {
    let (parts, mut body) = request.into_parts();
    let mut octets = Vec::new();
    while let Some(Ok(chunk)) = body.data().await {
        let _ = body.flow_control().release_capacity(chunk.len());
        octets.extend_from_slice(&chunk);
    }
    let reply = (plan.reply)(&octets);
    seen.requests.lock().unwrap().push(Request {
        method: parts.method,
        uri: parts.uri,
        headers: parts.headers,
        body: octets,
    });
    if let Some(told) = plan.told_request.take() {
        let _ = told.send(());
    }
    match plan.act {
        Act::Reset(reason) => return respond.send_reset(reason),
        Act::Drop => {
            let _ = control.send(Control::Drop);
            return;
        }
        Act::GoAwayFirst => {
            let _ = control.send(Control::GoAway);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        _ => {}
    }
    if let Some(hold) = plan.hold_head.take() {
        let _ = hold.await;
    }
    let mut head = http::Response::builder().status(reply.status);
    for (name, value) in &reply.headers {
        head = head.header(*name, value);
    }
    let head = head.body(()).unwrap();
    if let Act::Flood(length) = plan.act {
        let Ok(mut send) = respond.send_response(head, false) else {
            return;
        };
        let mut left = length;
        send.reserve_capacity(left);
        while left > 0 {
            match std::future::poll_fn(|context| send.poll_capacity(context)).await {
                Some(Ok(granted)) if granted > 0 => {
                    let part = granted.min(left);
                    if send
                        .send_data(Bytes::from(vec![0u8; part]), part == left)
                        .is_err()
                    {
                        return;
                    }
                    seen.flooded.fetch_add(part, Ordering::SeqCst);
                    left -= part;
                }
                Some(Ok(_)) => {}
                _ => return,
            }
        }
        return;
    }
    if let Act::ResetAfter(_) | Act::EndThenReset | Act::ResetThenJunk = plan.act {
        let Ok(mut send) = respond.send_response(head, false) else {
            return;
        };
        let body = Bytes::from(reply.body);
        let (length, end) = match plan.act {
            Act::ResetAfter(length) => (length.min(body.len()), false),
            Act::EndThenReset => (body.len(), true),
            _ => (10, false),
        };
        let _ = send.send_data(body.slice(..length), end);
        // The reset goes once the client kept what came, so it cannot get ahead of the body.
        assert!(kept(length).await, "the client kept {length} octets");
        if plan.act == Act::ResetThenJunk {
            *junk.lock().unwrap() = Some(JUNK.to_vec());
        }
        send.send_reset(Reason::NO_ERROR);
        std::future::pending::<()>().await;
        return;
    }
    let ends_at_head = reply.body.is_empty() && plan.hold_body.is_none();
    let Ok(mut send) = respond.send_response(head, ends_at_head) else {
        return;
    };
    if let Some(told) = plan.told_head.take() {
        let _ = told.send(());
    }
    if !ends_at_head {
        let body = Bytes::from(reply.body);
        match plan.hold_body.take() {
            Some((first, hold)) => {
                let first = first.min(body.len());
                // No empty frame goes before the hold.
                if first > 0 {
                    seen.body_sent.store(true, Ordering::SeqCst);
                    let _ = send.send_data(body.slice(..first), false);
                }
                if let Some(told) = plan.told_body.take() {
                    // The word goes once the client kept the first part (review DH10-F-002).
                    assert!(kept(first).await, "the client kept {first} octets");
                    let _ = told.send(());
                }
                let _ = hold.await;
                seen.body_sent.store(true, Ordering::SeqCst);
                let _ = send.send_data(body.slice(first..), true);
            }
            None => {
                seen.body_sent.store(true, Ordering::SeqCst);
                let _ = send.send_data(body, true);
            }
        }
    }
    if plan.act == Act::DropAfter {
        // A few turns for the task of the connection to write the reply, then the drop.
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        let _ = control.send(Control::Drop);
    }
    // The stream stays until the client read it, or the connection ends.
    std::future::pending::<()>().await;
}

/// A query of `www.Example.com` A IN over DoH to `name` at `address`, with no OPT record.
fn doh_query(name: &str, address: SocketAddr) -> ClientQuery {
    let text = format!(
        "https://{name}:{}/dns-query ({})",
        address.port(),
        address.ip()
    );
    let target = ClientTarget::parse(&text, None).unwrap();
    ClientQuery {
        server: ClientServer::pinned(&target, address.ip()).unwrap(),
        ..query_to(address)
    }
}

fn https_transports(clients: &TlsClients) -> Transports {
    Transports::new(SocketBudget::new(8)).with_tls(clients)
}

async fn ask(query: &ClientQuery, transports: &Transports, deadline: Instant) -> Attempt {
    over_doh(query, Gate::Local, transports, deadline).await
}

/// One attempt against a fake server of `plan`, on the real clock with 3 s.
async fn one_attempt(plan: Plan) -> (Attempt, Arc<Seen>) {
    let (config, clients) = trusted(&[NAME]);
    let (address, seen) = serve(config, vec![plan]).await;
    let attempt = ask(
        &doh_query(NAME, address),
        &https_transports(&clients),
        soon(3000),
    )
    .await;
    (attempt, seen)
}

fn address_of(reply: &Answer) -> [u8; 4] {
    reply.octets()[45..49].try_into().unwrap()
}

/// Wait on the real clock, at most 2 s, until the fake server counts `count` connections ended.
async fn closes(seen: &Seen, count: usize) -> bool {
    for _ in 0..200 {
        if seen.closed.load(Ordering::SeqCst) >= count {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

// The answer.

/// An answer over DoH: one `POST` to the path, with the authority and its port, the type and the
/// accept of `application/dns-message`, and the query with the ID 0 as the body. The attempt has the
/// time of its handshake, no age, and its connection ends with it.
#[test]
fn an_answer_over_doh_is_one_post_of_the_query() {
    watchdog(10, false, || async {
        let (attempt, seen) = one_attempt(Plan::answering()).await;
        let AttemptOutcome::Answered(reply) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert_eq!(address_of(reply), [192, 0, 2, 1]);
        assert_eq!(attempt.transport(), Transport::Https);
        assert!(attempt.handshake().is_some());
        assert_eq!(attempt.age(), None);
        let requests = std::mem::take(&mut *seen.requests.lock().unwrap());
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.method, http::Method::POST);
        assert_eq!(request.uri.path(), "/dns-query");
        let authority = request.uri.authority().unwrap().as_str().to_owned();
        assert!(authority.starts_with(&format!("{NAME}:")), "{authority}");
        assert_eq!(request.headers.get("content-type").unwrap(), MEDIA_TYPE);
        assert_eq!(request.headers.get("accept").unwrap(), MEDIA_TYPE);
        // one.one.one.one answers 400 to a POST with no length.
        assert_eq!(
            request.headers.get("content-length").unwrap(),
            request.body.len().to_string().as_str()
        );
        assert_eq!(&request.body[..2], &[0, 0], "the ID 0");
        assert_eq!(*seen.names.lock().unwrap(), [Some(NAME.to_owned())]);
        assert!(
            closes(&seen, 1).await,
            "the connection ended with the attempt"
        );
    });
}

/// The `Age` of a reply goes with the attempt, and the TTLs stay as the server sent them.
#[test]
fn the_age_of_a_reply_goes_apart_from_its_ttls() {
    watchdog(10, false, || async {
        let plan = Plan {
            reply: |query| Reply {
                headers: vec![
                    ("content-type", MEDIA_TYPE.to_owned()),
                    ("age", "120".to_owned()),
                ],
                ..answering(query)
            },
            ..Plan::answering()
        };
        let (attempt, _) = one_attempt(plan).await;
        let AttemptOutcome::Answered(reply) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert_eq!(attempt.age(), Some(120));
        let ttl = u32::from_be_bytes(reply.octets()[39..43].try_into().unwrap());
        assert_eq!(ttl, 300, "the TTL that the server sent");
    });
}

/// A content type with a parameter, in another case, answers.
#[test]
fn a_content_type_with_a_parameter_answers() {
    watchdog(10, false, || async {
        let plan = Plan {
            reply: |query| Reply {
                headers: vec![("content-type", "Application/DNS-Message; x=1".to_owned())],
                ..answering(query)
            },
            ..Plan::answering()
        };
        let (attempt, _) = one_attempt(plan).await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
    });
}

/// A query with EDNS goes padded to a block of 128, and one without EDNS as asked.
#[test]
fn a_query_with_edns_over_doh_is_padded() {
    watchdog(10, false, || async {
        let (config, clients) = trusted(&[NAME]);
        let (address, seen) = serve(config, vec![Plan::answering(), Plan::answering()]).await;
        let transports = https_transports(&clients);
        let plain = doh_query(NAME, address);
        let edns = ClientQuery {
            edns: Some(ClientEdns {
                payload_size: tadoru_core::PayloadSize::DEFAULT,
                dnssec_ok: false,
            }),
            ..doh_query(NAME, address)
        };
        let _ = ask(&plain, &transports, soon(3000)).await;
        let _ = ask(&edns, &transports, soon(3000)).await;
        let requests = seen.requests.lock().unwrap();
        assert_eq!(requests[0].body, plain.first().unwrap().octets);
        assert_eq!(
            requests[1].body.len() % 128,
            0,
            "{}",
            requests[1].body.len()
        );
    });
}

// The head.

/// A reply of the fake server, and the status and the type that the attempt gives for it.
type Refused = (fn(&[u8]) -> Reply, u16, Option<&'static str>);

/// A reply that is not `200` of `application/dns-message` is `http`, with its status and its type:
/// a 404 of the type, a 200 of `text/html`, a 200 with no type, a 203 and a 204 of the type.
#[test]
fn a_reply_that_is_not_200_of_the_type_is_http() {
    watchdog(20, false, || async {
        let cases: [Refused; 5] = [
            (
                |query| Reply {
                    status: 404,
                    ..answering(query)
                },
                404,
                Some(MEDIA_TYPE),
            ),
            (
                |query| Reply {
                    headers: vec![("content-type", "text/html".to_owned())],
                    ..answering(query)
                },
                200,
                Some("text/html"),
            ),
            (
                |query| Reply {
                    headers: Vec::new(),
                    ..answering(query)
                },
                200,
                None,
            ),
            (
                |query| Reply {
                    status: 203,
                    ..answering(query)
                },
                203,
                Some(MEDIA_TYPE),
            ),
            (
                |query| Reply {
                    status: 204,
                    body: Vec::new(),
                    ..answering(query)
                },
                204,
                Some(MEDIA_TYPE),
            ),
        ];
        for (reply, status, content_type) in cases {
            let plan = Plan {
                reply,
                ..Plan::answering()
            };
            let (attempt, _) = one_attempt(plan).await;
            assert_eq!(
                attempt.outcome(),
                &AttemptOutcome::Http {
                    status,
                    content_type: content_type.map(str::to_owned),
                },
                "{status}"
            );
            assert_eq!(attempt.age(), None);
        }
    });
}

/// The `Location` of the redirect test: a listener of its own.
static LOCATION: Mutex<String> = Mutex::new(String::new());

/// A `302` to a listener on loopback is `http`, and nothing connects to its `Location`: the
/// listener counts no connection after a wait of 300 ms past the attempt.
#[test]
fn a_redirect_is_not_followed() {
    watchdog(10, false, || async {
        let elsewhere = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = elsewhere.local_addr().unwrap().port();
        *LOCATION.lock().unwrap() = format!("https://127.0.0.1:{port}/dns-query");
        let (config, clients) = trusted(&[NAME]);
        let plan = Plan {
            reply: |query| Reply {
                status: 302,
                headers: vec![
                    ("content-type", "text/html".to_owned()),
                    ("location", LOCATION.lock().unwrap().clone()),
                ],
                ..answering(query)
            },
            ..Plan::answering()
        };
        let (address, _) = serve(config, vec![plan]).await;
        let attempt = ask(
            &doh_query(NAME, address),
            &https_transports(&clients),
            soon(3000),
        )
        .await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Http { status: 302, .. }),
            "{attempt:?}"
        );
        let connected = tokio::time::timeout(Duration::from_millis(300), elsewhere.accept()).await;
        assert!(connected.is_err(), "a connection to the Location");
    });
}

/// A refused head ends the attempt with its body unread, on a clock that does not move: the
/// server holds its body behind a word, and the attempt ends before the word goes, with no octet of
/// the body sent (reviews DH10-P-006 and DH10-A-002).
#[test]
fn a_refused_head_ends_before_its_body() {
    watchdog(10, true, || async {
        let _spinner = spin();
        let (config, clients) = trusted(&[NAME]);
        let (told, head_went) = oneshot::channel();
        let (go_body, hold) = oneshot::channel();
        let plan = Plan {
            reply: |query| Reply {
                status: 404,
                ..answering(query)
            },
            told_head: Some(told),
            hold_body: Some((0, hold)),
            ..Plan::answering()
        };
        let (address, seen) = serve(config, vec![plan]).await;
        let query = doh_query(NAME, address);
        let transports = https_transports(&clients);
        let deadline = Instant::now() + Duration::from_secs(60);
        let asking =
            tokio::spawn(async move { over_doh(&query, Gate::Local, &transports, deadline).await });
        head_went.await.unwrap();
        // The clock does not move, so only the head can end the attempt. Turns, for at most 2 s of
        // real time.
        let wall = std::time::Instant::now();
        while !asking.is_finished() && wall.elapsed() < Duration::from_secs(2) {
            tokio::task::yield_now().await;
        }
        assert!(asking.is_finished(), "the attempt waited for the body");
        let attempt = asking.await.unwrap();
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Http { status: 404, .. }),
            "{attempt:?}"
        );
        assert!(!seen.body_sent.load(Ordering::SeqCst));
        let _ = go_body.send(());
    });
}

/// The judge of a head, its pure part: the status, the type, its parameter and its case.
#[test]
fn the_judge_of_a_head() {
    let typed = |value: &str| {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_str(value).unwrap());
        headers
    };
    assert!(judge_head(StatusCode::OK, &typed(MEDIA_TYPE)).is_ok());
    assert!(judge_head(StatusCode::OK, &typed(" application/DNS-message ;q=1")).is_ok());
    assert!(judge_head(StatusCode::OK, &typed("application/dns-messages")).is_err());
    assert!(judge_head(StatusCode::CREATED, &typed(MEDIA_TYPE)).is_err());
    assert_eq!(
        judge_head(StatusCode::OK, &HeaderMap::new()),
        Err(AttemptOutcome::Http {
            status: 200,
            content_type: None
        })
    );
}

/// The `Age` header: digits alone that fit 32 bits, once.
#[test]
fn the_rule_of_the_age_header() {
    let aged = |values: &[&str]| {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(AGE, HeaderValue::from_str(value).unwrap());
        }
        age_of(&headers)
    };
    assert_eq!(aged(&["300"]), Some(300));
    assert_eq!(aged(&["0"]), Some(0));
    assert_eq!(aged(&["4294967295"]), Some(u32::MAX));
    assert_eq!(aged(&[]), None);
    assert_eq!(aged(&["abc"]), None);
    assert_eq!(aged(&["-1"]), None);
    assert_eq!(aged(&["+1"]), None);
    assert_eq!(aged(&["99999999999"]), None);
    assert_eq!(aged(&["1.5"]), None);
    assert_eq!(aged(&["300", "300"]), None);
}

/// The authority of each kind of name, with the port where it is not 443.
#[test]
fn the_authority_of_each_name() {
    let host = PeerName::parse(NAME).unwrap();
    assert_eq!(authority(&host, 443), NAME);
    assert_eq!(authority(&host, 8443), format!("{NAME}:8443"));
    let v4 = PeerName::Address("192.0.2.1".parse().unwrap());
    assert_eq!(authority(&v4, 443), "192.0.2.1");
    let v6 = PeerName::Address("2001:db8::1".parse().unwrap());
    assert_eq!(authority(&v6, 443), "[2001:db8::1]");
    assert_eq!(authority(&v6, 444), "[2001:db8::1]:444");
}

// The body.

/// A body of a valid message and junk past 65535 octets is `malformed` past the bound, and the
/// windows of the attempt keep the server from sending much more: of 300 KiB, the server sent at
/// most two windows (review DH10-P-004).
#[test]
fn a_body_past_the_bound_is_too_long() {
    watchdog(10, false, || async {
        let (attempt, _) = one_attempt(Plan {
            reply: |query| {
                let mut body = answer(query, [192, 0, 2, 1]);
                body.resize(70_000, 0);
                Reply {
                    body,
                    ..answering(query)
                }
            },
            ..Plan::answering()
        })
        .await;
        let AttemptOutcome::Malformed(Broken::TooLong { length, most }) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert!(*length > 65535, "{length}");
        assert_eq!(*most, 65535);

        let (attempt, seen) = one_attempt(Plan {
            act: Act::Flood(300 * 1024),
            ..Plan::answering()
        })
        .await;
        assert!(
            matches!(
                attempt.outcome(),
                AttemptOutcome::Malformed(Broken::TooLong { .. })
            ),
            "{attempt:?}"
        );
        let flooded = seen.flooded.load(Ordering::SeqCst);
        assert!(flooded <= 2 * WINDOW as usize, "the server sent {flooded}");
    });
}

/// A body of the type that does not read, an empty body, and a reply with an ID other than 0 are
/// each `malformed`, which holds no message.
#[test]
fn a_body_that_is_not_the_reply_is_malformed() {
    watchdog(20, false, || async {
        let cases: [fn(&[u8]) -> Reply; 3] = [
            |query| Reply {
                body: vec![0, 0, 0x81, 0x80, 0, 1],
                ..answering(query)
            },
            |query| Reply {
                body: Vec::new(),
                ..answering(query)
            },
            |query| Reply {
                body: other_id(&answer(query, [192, 0, 2, 1])),
                ..answering(query)
            },
        ];
        for reply in cases {
            let (attempt, _) = one_attempt(Plan {
                reply,
                ..Plan::answering()
            })
            .await;
            assert!(
                matches!(attempt.outcome(), AttemptOutcome::Malformed(_)),
                "{attempt:?}"
            );
        }
    });
}

/// A `Content-Length` that names more octets than the body holds is a rule of HTTP/2 broken:
/// `malformed`, with the text of h2, also where the server closes the connection right after the
/// body, so the socket ends too (reviews DH10-P-002, DH10-002 and DH10-A-001).
#[test]
fn a_content_length_that_does_not_match_is_malformed() {
    watchdog(20, false, || async {
        for act in [Act::Reply, Act::DropAfter] {
            let (attempt, _) = one_attempt(Plan {
                reply: |query| Reply {
                    headers: vec![
                        ("content-type", MEDIA_TYPE.to_owned()),
                        ("content-length", "400".to_owned()),
                    ],
                    ..answering(query)
                },
                act,
                ..Plan::answering()
            })
            .await;
            assert!(
                matches!(
                    attempt.outcome(),
                    AttemptOutcome::Malformed(Broken::Http(_))
                ),
                "{act:?}: {attempt:?}"
            );
        }
    });
}

// The stream and the connection.

/// A reset of the stream and a close of the connection before the head are `unreachable`, and so is a
/// reset with no error after a body with no end of stream, whole or in part, also where the server
/// breaks the connection after the reset.
#[test]
fn a_stream_or_connection_that_the_server_ends_is_unreachable() {
    watchdog(20, false, || async {
        // A reset with no error after the whole reply with no end of stream, and after 10 octets,
        // is no end of the reply (review DH10-001). A reset and then a frame that breaks the
        // connection stays the reset (review DH10-F-001).
        for act in [
            Act::Reset(Reason::INTERNAL_ERROR),
            Act::Reset(Reason::REFUSED_STREAM),
            Act::Drop,
            Act::ResetAfter(usize::MAX),
            Act::ResetAfter(10),
            Act::ResetThenJunk,
        ] {
            let (attempt, _) = one_attempt(Plan {
                act,
                ..Plan::answering()
            })
            .await;
            assert_eq!(
                attempt.outcome(),
                &AttemptOutcome::Unreachable(io::ErrorKind::ConnectionReset),
                "{act:?}"
            );
        }
    });
}

/// A GOAWAY that names the stream of the query, then the reply, answers, and so do a whole reply
/// with a close of the connection right after it, and a whole reply with its end of stream and then a
/// reset (reviews DH10-P-003 and DH10-F-003).
#[test]
fn a_reply_that_came_wins_over_the_end_of_its_connection() {
    watchdog(20, false, || async {
        for act in [Act::GoAwayFirst, Act::DropAfter, Act::EndThenReset] {
            let (attempt, _) = one_attempt(Plan {
                act,
                ..Plan::answering()
            })
            .await;
            assert!(
                matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
                "{act:?}: {attempt:?}"
            );
        }
    });
}

// The deadline.

/// A server that holds the TLS handshake, one that holds the head, and one that holds the body after
/// 10 octets: each ends at the deadline and not before it, `Silent`, `Silent` and `Partial` with the
/// 10 octets. The place of the budget comes back at the end (review DH10-P-005).
#[test]
fn a_held_step_ends_at_the_deadline() {
    watchdog(30, true, || async {
        let _spinner = spin();
        for step in 0..3 {
            let (config, clients) = trusted(&[NAME]);
            let (told, heard) = oneshot::channel();
            let (go, hold) = oneshot::channel();
            let plan = match step {
                0 => Plan {
                    told_hello: Some(told),
                    hold_handshake: Some(hold),
                    ..Plan::answering()
                },
                1 => Plan {
                    told_request: Some(told),
                    hold_head: Some(hold),
                    ..Plan::answering()
                },
                _ => Plan {
                    told_body: Some(told),
                    hold_body: Some((10, hold)),
                    ..Plan::answering()
                },
            };
            let (address, _) = serve(config, vec![plan]).await;
            let budget = SocketBudget::new(1);
            let transports = Transports::new(budget.clone()).with_tls(&clients);
            let query = doh_query(NAME, address);
            let deadline = Instant::now() + Duration::from_millis(300);
            let asking =
                tokio::spawn(
                    async move { over_doh(&query, Gate::Local, &transports, deadline).await },
                );
            heard.await.unwrap();
            // Time for the client to read what the server sent, on a clock that does not move.
            for _ in 0..2000 {
                tokio::task::yield_now().await;
            }
            tokio::time::sleep(Duration::ZERO).await;
            assert!(
                budget.acquire().is_err(),
                "{step}: the attempt holds its place"
            );
            let left = deadline.saturating_duration_since(Instant::now());
            tokio::time::advance(left.saturating_sub(Duration::from_millis(1))).await;
            assert!(!ended(&asking).await, "{step}: the attempt still waits");
            tokio::time::advance(Duration::from_millis(1)).await;
            let attempt = asking.await.unwrap();
            let expected = match step {
                2 => Timeout::Partial { got: 10 },
                _ => Timeout::Silent,
            };
            assert_eq!(
                attempt.outcome(),
                &AttemptOutcome::Timeout(expected),
                "{step}"
            );
            assert!(budget.acquire().is_ok(), "{step}: the place came back");
            drop(go);
        }
    });
}

/// A cancel in the middle of the body, once the client read its first part, gives the place back
/// with the drop of the attempt and in the same turn, with no turn of the runtime between: the TLS
/// stream holds the place, and the attempt owns the connection, so the place goes back only with the
/// socket (reviews DH10-P-001 and DH10-A-003).
#[test]
fn a_cancel_drops_the_connection_with_the_attempt() {
    watchdog(10, false, || async {
        let (config, clients) = trusted(&[NAME]);
        let (told, heard) = oneshot::channel();
        let (go, hold) = oneshot::channel();
        let plan = Plan {
            told_body: Some(told),
            hold_body: Some((10, hold)),
            ..Plan::answering()
        };
        let (address, seen) = serve(config, vec![plan]).await;
        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone()).with_tls(&clients);
        let query = doh_query(NAME, address);
        let mut asking = Box::pin(over_doh(&query, Gate::Local, &transports, soon(5000)));
        tokio::select! {
            attempt = &mut asking => panic!("the attempt ended: {attempt:?}"),
            told = heard => told.unwrap(),
        }
        assert!(budget.acquire().is_err());
        drop(asking);
        assert!(
            budget.acquire().is_ok(),
            "the place came back with the drop"
        );
        assert!(closes(&seen, 1).await, "the server saw the connection end");
        drop(go);
    });
}

// TLS.

/// A certificate for another name, an untrusted authority, a server that offers no `h2`, one that
/// chooses no protocol, and a server that asks for a certificate of the client are each `tls`, with
/// no request. The last one
/// sends its alert after the handshake of the client, inside HTTP/2 (review DH10-P-002).
#[test]
fn a_failure_of_tls_is_tls() {
    watchdog(20, false, || async {
        let (certificate, key) = certified(&[NAME]);
        let (other, _) = certified(&[NAME]);
        let mut others = RootCertStore::empty();
        others.add(other).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let (wrong, wrong_clients) = trusted(&["other.example.test"]);
        let cases = [
            (wrong, wrong_clients, false),
            (
                server_config(certificate.clone(), key.clone_key(), b"h2", None),
                TlsClients::new(others).unwrap(),
                false,
            ),
            (
                server_config(certificate.clone(), key.clone_key(), b"http/1.1", None),
                TlsClients::new(roots.clone()).unwrap(),
                false,
            ),
            // A server that chooses no protocol at all, which rustls takes: the attempt refuses it.
            (
                server_config(certificate.clone(), key.clone_key(), b"", None),
                TlsClients::new(roots.clone()).unwrap(),
                true,
            ),
            (
                server_config(certificate, key, b"h2", Some(roots.clone())),
                TlsClients::new(roots).unwrap(),
                true,
            ),
        ];
        for (config, clients, handshaken) in cases {
            let (address, seen) = serve(config, vec![Plan::answering()]).await;
            let attempt = ask(
                &doh_query(NAME, address),
                &https_transports(&clients),
                soon(3000),
            )
            .await;
            assert!(
                matches!(attempt.outcome(), AttemptOutcome::Tls(_)),
                "{attempt:?}"
            );
            if handshaken {
                assert!(attempt.handshake().is_some(), "{attempt:?}");
            }
            assert!(seen.requests.lock().unwrap().is_empty());
            // No octet of HTTP left the attempt where the server chose no `h2` (review DH10-A-004).
            assert!(closes(&seen, 0).await);
            for _ in 0..200 {
                if !seen.octets.lock().unwrap().is_empty() || seen.names.lock().unwrap().is_empty()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                seen.octets
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|octets| *octets == 0),
                "{:?}",
                seen.octets.lock().unwrap()
            );
        }
    });
}

/// A target named by its address sends no server name and needs the address in the certificate.
#[test]
fn an_address_must_be_in_the_certificate() {
    watchdog(10, false, || async {
        let (config, clients) = trusted(&["127.0.0.1"]);
        let (address, seen) = serve(config, vec![Plan::answering()]).await;
        let attempt = ask(
            &doh_query("127.0.0.1", address),
            &https_transports(&clients),
            soon(3000),
        )
        .await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
        assert_eq!(*seen.names.lock().unwrap(), [None]);

        let (config, clients) = trusted(&[NAME]);
        let (address, _) = serve(config, vec![Plan::answering()]).await;
        let attempt = ask(
            &doh_query("127.0.0.1", address),
            &https_transports(&clients),
            soon(3000),
        )
        .await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Tls(_)),
            "{attempt:?}"
        );
    });
}

/// The DNS client resumes no session that the forwarders hold: the client of DoH of the forwarders
/// resumes at its second handshake, the control, and the DNS client then makes a full one
/// (decision 516).
#[test]
fn the_dns_client_resumes_no_session_of_the_forwarders() {
    watchdog(10, false, || async {
        let (config, clients) = trusted(&[NAME]);
        let warm = || Plan {
            act: Act::Drop,
            ..Plan::answering()
        };
        let (address, seen) = serve(config, vec![warm(), warm(), Plan::answering()]).await;
        for _ in 0..2 {
            let tcp = TcpStream::connect(address).await.unwrap();
            let connector = TlsConnector::from(Arc::clone(clients.doh()));
            let name = rustls::pki_types::ServerName::try_from(NAME).unwrap();
            let mut tls = connector.connect(name, tcp).await.unwrap();
            // Read the tickets that TLS 1.3 sends after the handshake.
            let mut buffer = [0u8; 16];
            let _ = tokio::time::timeout(Duration::from_millis(200), tls.read(&mut buffer)).await;
        }
        let attempt = ask(
            &doh_query(NAME, address),
            &https_transports(&clients),
            soon(3000),
        )
        .await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
        assert_eq!(
            *seen.kinds.lock().unwrap(),
            [
                Some(HandshakeKind::Full),
                Some(HandshakeKind::Resumed),
                Some(HandshakeKind::Full)
            ]
        );
    });
}

// The steps before a socket.

/// No trust store, a full budget, the gate before the budget, and a server that is not DoH: no
/// socket opens, and the server sees no connection.
#[test]
fn nothing_opens_before_the_socket() {
    watchdog(10, false, || async {
        let (config, clients) = trusted(&[NAME]);
        let (address, seen) = serve(config, Vec::new()).await;
        let query = doh_query(NAME, address);
        let attempt = ask(&query, &Transports::new(SocketBudget::new(8)), soon(3000)).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Tls(NO_TRUST_STORE.to_owned())
        );

        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone()).with_tls(&clients);
        let _held = budget.acquire().unwrap();
        let attempt = ask(&query, &transports, soon(3000)).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Local(Local::NoSocketsLeft { limit: 1 })
        );
        let none = watch::channel::<Arc<[DnsListener]>>(Arc::from(Vec::new())).1;
        let gate = Gate::Route {
            listeners: &none,
            nat64: &[],
        };
        let attempt = over_doh(&query, gate, &transports, soon(3000)).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Refused {
                address: "127.0.0.1".parse().unwrap(),
                refusal: Refusal::Address(Unsendable::Loopback),
            }
        );

        for text in [
            address.to_string(),
            format!("tls://{NAME}:{} (127.0.0.1)", address.port()),
            format!("quic://{NAME}:{} (127.0.0.1)", address.port()),
        ] {
            let target = ClientTarget::parse(&text, None).unwrap();
            let query = ClientQuery {
                server: ClientServer::pinned(&target, "127.0.0.1".parse().unwrap()).unwrap(),
                ..query_to(address)
            };
            let attempt = ask(&query, &https_transports(&clients), soon(3000)).await;
            assert_eq!(
                attempt.outcome(),
                &AttemptOutcome::Local(Local::Unsent(Unsent::NotHttps)),
                "{text}"
            );
        }
        let past = ask(&query, &https_transports(&clients), Instant::now()).await;
        assert_eq!(
            past.outcome(),
            &AttemptOutcome::Timeout(Timeout::NoTimeLeft)
        );
        assert_eq!(seen.accepted.load(Ordering::SeqCst), 0);
    });
}

/// The failures of h2, with what the socket saw first: a rule of HTTP/2 broken wins over any error
/// of the socket after it, then a refusal of rustls, then the kind that the socket saw, and a
/// reason of the peer alone is `unreachable` (reviews DH10-002 and DH10-A-001).
#[test]
fn a_failure_of_h2_has_its_outcome() {
    let heard = Heard::default();
    let eof = SocketError::Kind(io::ErrorKind::UnexpectedEof);
    let tls = SocketError::Tls("an alert".to_owned());
    assert_eq!(
        classify(Failure::Library("a rule".to_owned()), Some(&eof), &heard),
        AttemptOutcome::Malformed(Broken::Http("a rule".to_owned()))
    );
    assert_eq!(
        classify(Failure::Library("a rule".to_owned()), Some(&tls), &heard),
        AttemptOutcome::Malformed(Broken::Http("a rule".to_owned()))
    );
    assert_eq!(
        classify(Failure::Peer, Some(&tls), &heard),
        AttemptOutcome::Tls("an alert".to_owned())
    );
    assert_eq!(
        classify(Failure::Peer, None, &heard),
        AttemptOutcome::Unreachable(io::ErrorKind::ConnectionReset)
    );
    let kept = io::Error::from(io::ErrorKind::UnexpectedEof);
    let denied = SocketError::Kind(io::ErrorKind::PermissionDenied);
    assert_eq!(
        classify(Failure::Socket(&kept), Some(&denied), &heard),
        AttemptOutcome::Local(Local::Socket(io::ErrorKind::PermissionDenied))
    );
    assert_eq!(
        classify(Failure::Socket(&kept), None, &heard),
        AttemptOutcome::Unreachable(io::ErrorKind::ConnectionReset)
    );
    assert!(matches!(
        Failure::of(&h2::Error::from(Reason::PROTOCOL_ERROR)),
        Failure::Peer
    ));
    let alert = io::Error::other(rustls::Error::AlertReceived(
        rustls::AlertDescription::CertificateRequired,
    ));
    assert!(matches!(io_failed(&alert, &heard), AttemptOutcome::Tls(_)));
}

/// The failure of a step comes first: a reset that the peer sent stays `unreachable` where a frame
/// that broke the connection ended the connection after it, and only a loss that says nothing takes
/// the error of the connection (review DH10-F-001).
#[test]
fn a_reset_of_the_peer_stays_its_own_outcome() {
    let heard = Heard::default();
    let broken = || Some(Failure::Library("a frame on the stream 0".to_owned()));
    assert_eq!(
        failure(Failure::Remote, broken(), None, &heard),
        AttemptOutcome::Unreachable(io::ErrorKind::ConnectionReset)
    );
    assert_eq!(
        failure(Failure::Peer, broken(), None, &heard),
        AttemptOutcome::Malformed(Broken::Http("a frame on the stream 0".to_owned()))
    );
    assert_eq!(
        failure(Failure::Peer, None, None, &heard),
        AttemptOutcome::Unreachable(io::ErrorKind::ConnectionReset)
    );
}

/// One step of the reads of the body: a frame that is ready at the deadline is late, and its octets
/// do not count, so the attempt gives the octets before it (review DH10-004). A frame in time is
/// kept, past the bound it is `TooLong`, and the end of the stream ends the reads.
#[test]
fn a_frame_at_the_deadline_does_not_count() {
    let heard = Heard::default();
    let five = || Some(Ok(Bytes::from_static(&[1, 2, 3, 4, 5])));
    let mut octets = vec![0; 10];
    assert!(matches!(
        on_frame(Within::Late(five()), &mut octets, &heard),
        Frame::Ended(AttemptOutcome::Timeout(Timeout::Partial { got: 10 }))
    ));
    assert_eq!(octets.len(), 10);
    assert!(matches!(
        on_frame(Within::Late(five()), &mut Vec::new(), &heard),
        Frame::Ended(AttemptOutcome::Timeout(Timeout::Silent))
    ));
    assert!(matches!(
        on_frame(Within::Done(five()), &mut octets, &heard),
        Frame::More(5)
    ));
    assert_eq!(octets.len(), 15);
    let mut full = vec![0; 65533];
    assert!(matches!(
        on_frame(Within::Done(five()), &mut full, &heard),
        Frame::Ended(AttemptOutcome::Malformed(Broken::TooLong {
            length: 65538,
            most: 65535
        }))
    ));
    assert!(matches!(
        on_frame(Within::Done(None), &mut octets, &heard),
        Frame::End
    ));
}

/// The verdict of a whole body counts only where the clock is still before the deadline after the
/// judge: a clock at the deadline drops it, and the attempt gives the octets that came (review
/// DH10-003).
#[test]
fn a_verdict_at_the_deadline_does_not_count() {
    let heard = Heard::default();
    let query = doh_query(NAME, "127.0.0.1:443".parse().unwrap());
    let sent = query.first().unwrap();
    let reply = answer(&sent.octets, [192, 0, 2, 1]);
    let deadline = Instant::now() + Duration::from_secs(1);
    assert!(matches!(
        verdict(&sent, &reply, deadline, &heard, || deadline
            - Duration::from_millis(1)),
        AttemptOutcome::Answered(_)
    ));
    assert_eq!(
        verdict(&sent, &reply, deadline, &heard, || deadline),
        AttemptOutcome::Timeout(Timeout::Partial { got: reply.len() })
    );
}
