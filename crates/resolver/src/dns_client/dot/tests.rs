//! The tests of the attempt over DoT, against fake DoT servers on loopback with certificates that
//! the tests make, each under a watchdog.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{HandshakeKind, RootCertStore, ServerConfig};
use tadoru_core::destination::{DnsListener, Refusal, Unsendable};
use tadoru_core::{ClientTarget, Transport};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

use super::*;
use crate::SocketBudget;
use crate::TlsClients;
use crate::dns_client::step::Heard;
use crate::dns_client::tcp::tests::{Untouched, ended, framed, listen, spin};
use crate::dns_client::udp::tests::{answer, other_id, query_to, soon, watchdog};
use crate::dns_client::{Answer, Broken, ClientEdns, ClientQuery, ClientServer};

const NAME: &str = "dns.example.test";

/// A certificate and its key, signed by itself, for `names`: DNS names, or IP addresses written as
/// such, which become IP addresses of the certificate.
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

/// A server configuration of DoT for `certificate`.
fn server_config(
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(crate::crypto::tls_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    config.alpn_protocols = vec![b"dot".to_vec()];
    Arc::new(config)
}

/// A server of a certificate for `names`, and the TLS clients that trust it.
fn trusted(names: &[&str]) -> (Arc<ServerConfig>, TlsClients) {
    let (certificate, key) = certified(names);
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    (
        server_config(certificate, key),
        TlsClients::new(roots).unwrap(),
    )
}

/// What the fake server saw, over all its connections.
#[derive(Default)]
struct Seen {
    accepted: AtomicUsize,
    names: Mutex<Vec<Option<String>>>,
    kinds: Mutex<Vec<Option<HandshakeKind>>>,
    queries: Mutex<Vec<Vec<u8>>>,
}

/// What a fake server answers to a query, framed.
type Reply = fn(&[u8]) -> Vec<u8>;

/// What the fake server does once the ClientHello came.
enum Hello {
    /// Make the handshake.
    Handshake,
    /// Close with no TLS octet.
    Close,
    /// Reset, with no TLS octet.
    Reset,
    /// Write these octets, which are not TLS, and close.
    Write(Vec<u8>),
    /// Do nothing more.
    Stall,
}

/// The steps of one connection of the fake server, each told or held where the test asks.
struct Plan {
    told_hello: Option<oneshot::Sender<()>>,
    hold_handshake: Option<oneshot::Receiver<()>>,
    hello: Hello,
    told_query: Option<oneshot::Sender<()>>,
    hold_reply: Option<oneshot::Receiver<()>>,
    /// The reply, or none to stay silent.
    reply: Option<Reply>,
    /// Block the one thread of the runtime until this instant, once the server has sent its first
    /// flight of the handshake, so the client ends its handshake only after the instant.
    block_in_handshake: Option<Instant>,
    /// The first write of the server stream gives `Pending` once, as a stream under pressure does.
    pend_once: bool,
    /// After the reply, end the TLS stream: with close_notify (`true`) or without it (`false`),
    /// where this is set.
    end_after_reply: Option<bool>,
    /// Octets that the server writes on the raw TCP after the handshake, past TLS.
    raw_after_handshake: Option<Vec<u8>>,
    told_closed: Option<oneshot::Sender<()>>,
}

impl Plan {
    fn answering() -> Self {
        Self {
            told_hello: None,
            hold_handshake: None,
            hello: Hello::Handshake,
            told_query: None,
            hold_reply: None,
            reply: Some(|query| framed(&answer(query, [192, 0, 2, 1]))),
            block_in_handshake: None,
            pend_once: false,
            end_after_reply: None,
            raw_after_handshake: None,
            told_closed: None,
        }
    }
}

/// Serve one connection on `listener` by `plan`.
async fn serve_one(
    listener: &TcpListener,
    config: &Arc<ServerConfig>,
    seen: &Seen,
    mut plan: Plan,
) {
    let Ok((tcp, _)) = listener.accept().await else {
        return;
    };
    seen.accepted.fetch_add(1, Ordering::SeqCst);
    let mut peek = [0u8; 1];
    let _ = tcp.peek(&mut peek).await;
    if let Some(told) = plan.told_hello.take() {
        let _ = told.send(());
    }
    if let Some(hold) = plan.hold_handshake.take() {
        let _ = hold.await;
    }
    let mut tcp = tcp;
    match plan.hello {
        Hello::Handshake => {}
        Hello::Close => return,
        Hello::Reset => {
            #[allow(deprecated)]
            let _ = tcp.set_linger(Some(Duration::ZERO));
            return;
        }
        Hello::Write(octets) => {
            let _ = tcp.write_all(&octets).await;
            return;
        }
        Hello::Stall => {
            wait_close(&mut tcp, plan.told_closed.take()).await;
            return;
        }
    }
    // A second handle of the socket, so the server still sees the close of the attempt where its
    // handshake fails and the acceptor drops the first (review DD-002).
    let std = tcp.into_std().unwrap();
    let clone = std.try_clone().unwrap();
    let io = ServerIo {
        inner: TcpStream::from_std(std).unwrap(),
        block_once: plan.block_in_handshake,
        pend_once: plan.pend_once,
    };
    match TlsAcceptor::from(Arc::clone(config)).accept(io).await {
        Ok(tls) => {
            drop(clone);
            serve_tls(tls, seen, plan).await;
        }
        Err(_) => {
            let mut observer = TcpStream::from_std(clone).unwrap();
            wait_close(&mut observer, plan.told_closed.take()).await;
        }
    }
}

/// The rest of a connection whose handshake ended.
async fn serve_tls(
    mut tls: tokio_rustls::server::TlsStream<ServerIo>,
    seen: &Seen,
    mut plan: Plan,
) {
    {
        let (_, connection) = tls.get_ref();
        seen.names
            .lock()
            .unwrap()
            .push(connection.server_name().map(str::to_owned));
        seen.kinds.lock().unwrap().push(connection.handshake_kind());
    }
    if let Some(raw) = plan.raw_after_handshake.take() {
        let _ = tls.get_mut().0.inner.write_all(&raw).await;
    }
    let mut field = [0u8; 2];
    if tls.read_exact(&mut field).await.is_ok() {
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(field))];
        if tls.read_exact(&mut query).await.is_ok() {
            seen.queries.lock().unwrap().push(query.clone());
            if let Some(told) = plan.told_query.take() {
                let _ = told.send(());
            }
            if let Some(hold) = plan.hold_reply.take() {
                let _ = hold.await;
            }
            if let Some(reply) = plan.reply {
                let _ = tls.write_all(&reply(&query)).await;
                let _ = tls.flush().await;
            }
            match plan.end_after_reply {
                Some(true) => {
                    let _ = tls.shutdown().await;
                    return;
                }
                // A drop of the TLS stream sends no close_notify.
                Some(false) => return,
                None => {}
            }
        }
    }
    wait_close(&mut tls, plan.told_closed.take()).await;
}

/// The stream of the fake server, which can block the one thread of the runtime after its first
/// write, once.
struct ServerIo {
    inner: TcpStream,
    block_once: Option<Instant>,
    pend_once: bool,
}

impl AsyncRead for ServerIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ServerIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if std::mem::take(&mut this.pend_once) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let written = Pin::new(&mut this.inner).poll_write(cx, buf);
        // The block is spent only on a write that sent octets (review DD-003).
        if matches!(written, Poll::Ready(Ok(sent)) if sent > 0)
            && let Some(until) = this.block_once.take()
        {
            std::thread::sleep(until.saturating_duration_since(Instant::now()));
        }
        written
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Read until the attempt closes or resets its end, and say so.
async fn wait_close<S: AsyncRead + Unpin>(stream: &mut S, told: Option<oneshot::Sender<()>>) {
    let mut rest = [0u8; 256];
    loop {
        match stream.read(&mut rest).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    if let Some(told) = told {
        let _ = told.send(());
    }
}

/// A fake DoT server on 127.0.0.1 that serves `plans` one connection each, in their order.
async fn serve(config: Arc<ServerConfig>, plans: Vec<Plan>) -> (SocketAddr, Arc<Seen>) {
    let (listener, address) = listen().await;
    let seen = Arc::new(Seen::default());
    let serving = Arc::clone(&seen);
    tokio::spawn(async move {
        for plan in plans {
            serve_one(&listener, &config, &serving, plan).await;
        }
        // Count every later connection too, and keep it open, so a second connect after a failure
        // is seen (review DD-A-004).
        let mut kept = Vec::new();
        while let Ok((tcp, _)) = listener.accept().await {
            serving.accepted.fetch_add(1, Ordering::SeqCst);
            kept.push(tcp);
        }
    });
    (address, seen)
}

/// A query of `www.Example.com` A IN over DoT to `name` at `address`.
fn dot_query(name: &str, address: SocketAddr) -> ClientQuery {
    let text = format!("tls://{name}:{} ({})", address.port(), address.ip());
    let target = ClientTarget::parse(&text, None).unwrap();
    ClientQuery {
        server: ClientServer::pinned(&target, address.ip()).unwrap(),
        ..query_to(address)
    }
}

fn tls_transports(clients: &TlsClients) -> Transports {
    Transports::new(SocketBudget::new(8)).with_tls(clients)
}

fn address_of(reply: &Answer) -> [u8; 4] {
    reply.octets()[45..49].try_into().unwrap()
}

// The answer, the name and the certificate.

/// An answer over DoT, on a clock that only the test moves. The server holds its handshake 40 ms
/// and then its answer 70 ms, so the handshake took 40 ms of the 110 ms of the attempt (review
/// DD-P-004). The server got `dns.example.test` as the server name (review DD-P-005).
#[test]
fn an_answer_over_dot_comes_with_the_time_of_its_handshake() {
    watchdog(10, true, || async {
        let _spinner = spin();
        let (config, clients) = trusted(&[NAME]);
        let (told_hello, hello) = oneshot::channel();
        let (go_handshake, hold_handshake) = oneshot::channel();
        let (told_query, query_in) = oneshot::channel();
        let (go_reply, hold_reply) = oneshot::channel();
        let plan = Plan {
            told_hello: Some(told_hello),
            hold_handshake: Some(hold_handshake),
            told_query: Some(told_query),
            hold_reply: Some(hold_reply),
            ..Plan::answering()
        };
        let (address, seen) = serve(config, vec![plan]).await;
        let query = dot_query(NAME, address);
        let transports = tls_transports(&clients);
        let asking =
            tokio::spawn(
                async move { over_dot(&query, Gate::Local, &transports, soon(5000)).await },
            );
        hello.await.unwrap();
        tokio::time::advance(Duration::from_millis(40)).await;
        go_handshake.send(()).unwrap();
        query_in.await.unwrap();
        tokio::time::advance(Duration::from_millis(70)).await;
        go_reply.send(()).unwrap();
        let attempt = asking.await.unwrap();
        let AttemptOutcome::Answered(reply) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert_eq!(address_of(reply), [192, 0, 2, 1]);
        assert_eq!(attempt.transport(), Transport::Tls);
        assert_eq!(attempt.handshake(), Some(Duration::from_millis(40)));
        assert_eq!(attempt.elapsed(), Duration::from_millis(110));
        assert_eq!(*seen.names.lock().unwrap(), [Some(NAME.to_owned())]);
    });
}

/// Each query has a connection of its own: two attempts in a row both answer, and the server took
/// two connections, each closed after its answer.
#[test]
fn each_query_over_dot_has_its_own_connection() {
    watchdog(10, false, || async {
        let (config, clients) = trusted(&[NAME]);
        let (closed_one, one) = oneshot::channel();
        let (closed_two, two) = oneshot::channel();
        let plans = vec![
            Plan {
                told_closed: Some(closed_one),
                ..Plan::answering()
            },
            Plan {
                told_closed: Some(closed_two),
                ..Plan::answering()
            },
        ];
        let (address, seen) = serve(config, plans).await;
        let transports = tls_transports(&clients);
        for _ in 0..2 {
            let attempt = over_dot(
                &dot_query(NAME, address),
                Gate::Local,
                &transports,
                soon(3000),
            )
            .await;
            assert!(
                matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
                "{attempt:?}"
            );
        }
        assert_eq!(seen.accepted.load(Ordering::SeqCst), 2);
        assert!(saw(one).await, "the first connection closed");
        assert!(saw(two).await, "the second connection closed");
    });
}

/// A certificate for another name is `tls`, with the reason of rustls, and no query and no other
/// connection follow it. The server sees the close after its handshake failed.
#[test]
fn a_certificate_for_another_name_is_tls() {
    watchdog(10, false, || async {
        let (config, clients) = trusted(&["other.example.test"]);
        let (told_closed, closed) = oneshot::channel();
        let plan = Plan {
            told_closed: Some(told_closed),
            ..Plan::answering()
        };
        let (address, seen) = serve(config, vec![plan]).await;
        let attempt = over_dot(
            &dot_query(NAME, address),
            Gate::Local,
            &tls_transports(&clients),
            soon(3000),
        )
        .await;
        let AttemptOutcome::Tls(reason) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert!(reason.contains("certificate"), "{reason}");
        assert_eq!(attempt.handshake(), None);
        assert!(
            saw(closed).await,
            "the server saw the close after its failed handshake"
        );
        assert!(seen.queries.lock().unwrap().is_empty());
        assert_eq!(
            seen.accepted.load(Ordering::SeqCst),
            1,
            "no other connection"
        );
    });
}

/// A certificate with the right name from an authority that the client does not trust is `tls`: the
/// path of the certificate is checked, not the name alone (RFC 8310 section 8.1).
#[test]
fn a_certificate_of_an_untrusted_authority_is_tls() {
    watchdog(10, false, || async {
        let (certificate, key) = certified(&[NAME]);
        let (other, _) = certified(&[NAME]);
        let mut roots = RootCertStore::empty();
        roots.add(other).unwrap();
        let clients = TlsClients::new(roots).unwrap();
        let (address, seen) = serve(server_config(certificate, key), vec![Plan::answering()]).await;
        let attempt = over_dot(
            &dot_query(NAME, address),
            Gate::Local,
            &tls_transports(&clients),
            soon(3000),
        )
        .await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Tls(_)),
            "{attempt:?}"
        );
        assert!(seen.queries.lock().unwrap().is_empty());
    });
}

/// A target named by its address needs the address in the certificate, and sends no server name. A
/// certificate for a DNS name alone is `tls`, and one with the address 127.0.0.1 is the control that
/// answers.
#[test]
fn an_address_must_be_in_the_certificate() {
    watchdog(10, false, || async {
        let (config, clients) = trusted(&[NAME]);
        let (address, _) = serve(config, vec![Plan::answering()]).await;
        let attempt = over_dot(
            &dot_query("127.0.0.1", address),
            Gate::Local,
            &tls_transports(&clients),
            soon(3000),
        )
        .await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Tls(_)),
            "{attempt:?}"
        );

        let (config, clients) = trusted(&["127.0.0.1"]);
        let (address, seen) = serve(config, vec![Plan::answering()]).await;
        let attempt = over_dot(
            &dot_query("127.0.0.1", address),
            Gate::Local,
            &tls_transports(&clients),
            soon(3000),
        )
        .await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
        assert_eq!(*seen.names.lock().unwrap(), [None]);
    });
}

/// The DNS client resumes no session that the forwarders hold: after a handshake of the client of the
/// forwarders, which a second handshake of that client resumes, the control, the attempt of the DNS
/// client makes a full handshake (decision 516, review DD-P-002).
#[test]
fn the_dns_client_resumes_no_session_of_the_forwarders() {
    watchdog(10, false, || async {
        let (config, clients) = trusted(&[NAME]);
        let warm = || Plan {
            reply: None,
            ..Plan::answering()
        };
        let (address, seen) = serve(config, vec![warm(), warm(), Plan::answering()]).await;
        for _ in 0..2 {
            let tcp = TcpStream::connect(address).await.unwrap();
            let connector = TlsConnector::from(Arc::clone(clients.dot()));
            let name = ServerName::try_from(NAME).unwrap();
            let mut tls = connector.connect(name, tcp).await.unwrap();
            // Read the tickets that TLS 1.3 sends after the handshake.
            let mut buffer = [0u8; 16];
            let _ = tokio::time::timeout(Duration::from_millis(200), tls.read(&mut buffer)).await;
        }
        let attempt = over_dot(
            &dot_query(NAME, address),
            Gate::Local,
            &tls_transports(&clients),
            soon(3000),
        )
        .await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
        let kinds = seen.kinds.lock().unwrap().clone();
        assert_eq!(
            kinds,
            [
                Some(HandshakeKind::Full),
                Some(HandshakeKind::Resumed),
                Some(HandshakeKind::Full)
            ]
        );
    });
}

// The deadline.

/// A handshake that stalls ends at the deadline, on a clock that only the test moves. The server has
/// the ClientHello and the attempt holds its place before the clock moves. At 299 ms it still waits,
/// and at 300 ms it times out silent, with no handshake. The server sees the close, and the place
/// comes back (review DD-P-003).
#[test]
fn a_handshake_that_stalls_ends_at_the_deadline() {
    watchdog(10, true, || async {
        let _spinner = spin();
        let (config, clients) = trusted(&[NAME]);
        let (told_hello, hello) = oneshot::channel();
        let (told_closed, closed) = oneshot::channel();
        let plan = Plan {
            told_hello: Some(told_hello),
            hello: Hello::Stall,
            told_closed: Some(told_closed),
            ..Plan::answering()
        };
        let (address, _) = serve(config, vec![plan]).await;
        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone()).with_tls(&clients);
        let query = dot_query(NAME, address);
        let deadline = Instant::now() + Duration::from_millis(300);
        let asking =
            tokio::spawn(async move { over_dot(&query, Gate::Local, &transports, deadline).await });
        hello.await.unwrap();
        assert!(
            budget.acquire().is_err(),
            "the attempt holds its place in the handshake"
        );
        tokio::time::advance(Duration::from_millis(299)).await;
        assert!(!ended(&asking).await, "the attempt still waits at 299 ms");
        tokio::time::advance(Duration::from_millis(1)).await;
        let attempt = asking.await.unwrap();
        assert_eq!(attempt.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
        assert_eq!(attempt.handshake(), None);
        assert_eq!(attempt.elapsed(), Duration::from_millis(300));
        assert!(matches!(closed.await, Ok(())), "the server saw the close");
        assert!(budget.acquire().is_ok(), "the place came back");
    });
}

/// One deadline holds the handshake and the exchange: the handshake takes 150 ms, the reply would
/// take another 150 ms, and the attempt has 250 ms. At 249 ms it still waits, and at 250 ms it ends
/// silent (review DD-P-003).
#[test]
fn one_deadline_holds_the_handshake_and_the_exchange() {
    watchdog(10, true, || async {
        let _spinner = spin();
        let (config, clients) = trusted(&[NAME]);
        let (told_hello, hello) = oneshot::channel();
        let (go_handshake, hold_handshake) = oneshot::channel();
        let (told_query, query_in) = oneshot::channel();
        let (_go_reply, hold_reply) = oneshot::channel::<()>();
        let plan = Plan {
            told_hello: Some(told_hello),
            hold_handshake: Some(hold_handshake),
            told_query: Some(told_query),
            hold_reply: Some(hold_reply),
            ..Plan::answering()
        };
        let (address, _) = serve(config, vec![plan]).await;
        let query = dot_query(NAME, address);
        let transports = tls_transports(&clients);
        let deadline = Instant::now() + Duration::from_millis(250);
        let asking =
            tokio::spawn(async move { over_dot(&query, Gate::Local, &transports, deadline).await });
        hello.await.unwrap();
        tokio::time::advance(Duration::from_millis(150)).await;
        go_handshake.send(()).unwrap();
        query_in.await.unwrap();
        tokio::time::advance(Duration::from_millis(99)).await;
        assert!(!ended(&asking).await, "the attempt still waits at 249 ms");
        tokio::time::advance(Duration::from_millis(1)).await;
        let attempt = asking.await.unwrap();
        assert_eq!(attempt.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
        assert_eq!(attempt.handshake(), Some(Duration::from_millis(150)));
        assert_eq!(attempt.elapsed(), Duration::from_millis(250));
    });
}

/// Whether the server said, within 2 s, that it saw the close of the attempt. A sender that dropped
/// without a word is no close seen (review DD-002).
async fn saw(closed: oneshot::Receiver<()>) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(2), closed).await,
        Ok(Ok(()))
    )
}

/// A handshake that the client ends only after the deadline sends no query, though the server ended
/// its part: the server sends its first flight, then holds the one thread of the runtime 2 s past the
/// deadline, so the client reads that flight only at a poll where the deadline passed. The attempt
/// is `Silent` with no time of a handshake, the server ended its handshake and got no query, the
/// stream closes, and the place comes back (reviews DD-P-003 and DD-A-005). The real clock decides
/// only that the client sends its ClientHello within the 2 s before the deadline. A write of the
/// server that gives `Pending` first leaves the hold armed (review DD-003).
#[test]
fn a_handshake_that_the_client_ends_after_the_deadline_sends_no_query() {
    for pend_once in [false, true] {
        watchdog(20, false, move || async move {
            let (config, clients) = trusted(&[NAME]);
            let deadline = soon(2000);
            let (told_closed, closed) = oneshot::channel();
            let plan = Plan {
                block_in_handshake: Some(deadline + Duration::from_millis(200)),
                pend_once,
                told_closed: Some(told_closed),
                ..Plan::answering()
            };
            let (address, seen) = serve(config, vec![plan]).await;
            let budget = SocketBudget::new(1);
            let transports = Transports::new(budget.clone()).with_tls(&clients);
            let query = dot_query(NAME, address);
            let attempt = over_dot(&query, Gate::Local, &transports, deadline).await;
            assert_eq!(attempt.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
            assert_eq!(attempt.handshake(), None);
            assert!(saw(closed).await, "the server saw the close");
            assert_eq!(
                seen.names.lock().unwrap().len(),
                1,
                "the server ended its handshake"
            );
            assert!(seen.queries.lock().unwrap().is_empty(), "no query went out");
            assert!(budget.acquire().is_ok());
        });
    }
}

// The failures of the handshake.

/// A peer that ends the handshake with no TLS octet, by a close or by a reset, and one that answers
/// with HTTP, are each `tls`, with no query, and the place comes back (review DD-P-006).
#[test]
fn a_peer_that_ends_the_handshake_is_tls() {
    watchdog(20, false, || async {
        let (config, clients) = trusted(&[NAME]);
        for hello in [
            Hello::Close,
            Hello::Reset,
            Hello::Write(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec()),
        ] {
            let plan = Plan {
                hello,
                ..Plan::answering()
            };
            let (address, seen) = serve(Arc::clone(&config), vec![plan]).await;
            let budget = SocketBudget::new(1);
            let transports = Transports::new(budget.clone()).with_tls(&clients);
            let attempt = over_dot(
                &dot_query(NAME, address),
                Gate::Local,
                &transports,
                soon(3000),
            )
            .await;
            assert!(
                matches!(attempt.outcome(), AttemptOutcome::Tls(_)),
                "{attempt:?}"
            );
            assert!(seen.queries.lock().unwrap().is_empty());
            assert_eq!(
                seen.accepted.load(Ordering::SeqCst),
                1,
                "no other connection"
            );
            assert!(budget.acquire().is_ok());
        }
    });
}

/// A machine with no TLS clients gives `tls`, and no connection opens.
#[test]
fn no_trust_store_sends_nothing() {
    watchdog(10, false, || async {
        let untouched = Untouched::bind();
        let query = dot_query(NAME, untouched.address());
        let transports = Transports::new(SocketBudget::new(8));
        let attempt = over_dot(&query, Gate::Local, &transports, soon(3000)).await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Tls(
                "this machine has no trust store that the server reads".to_owned()
            )
        );
        assert_eq!(untouched.connections(), 0);
    });
}

/// The pure mapping of a failed handshake: an error of rustls and a peer that ends the stream are
/// `tls`, and another kind reads as for any socket (review DD-A-003).
#[test]
fn each_failure_of_the_handshake_has_its_outcome() {
    let heard = Heard::default();
    let alert = std::io::Error::new(
        ErrorKind::InvalidData,
        rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure),
    );
    assert!(matches!(
        handshake_failure(&alert, &heard),
        AttemptOutcome::Tls(_)
    ));
    for kind in [
        ErrorKind::UnexpectedEof,
        ErrorKind::ConnectionReset,
        ErrorKind::ConnectionAborted,
        ErrorKind::BrokenPipe,
    ] {
        assert_eq!(
            handshake_failure(&kind.into(), &heard),
            AttemptOutcome::Tls(format!("the handshake ended: {kind}"))
        );
    }
    assert_eq!(
        handshake_failure(&ErrorKind::PermissionDenied.into(), &heard),
        AttemptOutcome::Local(Local::Socket(ErrorKind::PermissionDenied))
    );
    assert_eq!(
        handshake_failure(&ErrorKind::TimedOut.into(), &heard),
        AttemptOutcome::Timeout(Timeout::Silent)
    );
}

// The failures after the handshake.

/// A peer that drops the TLS stream with no close_notify ends the reply as a close does: with no
/// reply, `Closed { got: 0 }`, and after the length field and 5 octets, `Closed { got: 7 }`. With
/// close_notify first, the control, the outcome is the same (review DD-001).
#[test]
fn a_tls_stream_that_ends_early_is_malformed_with_what_came() {
    watchdog(20, false, || async {
        let (config, clients) = trusted(&[NAME]);
        let none: Reply = |_| Vec::new();
        let seven: Reply = |query| framed(&answer(query, [192, 0, 2, 1]))[..7].to_vec();
        for (reply, got) in [(none, 0usize), (seven, 7)] {
            for close_notify in [false, true] {
                let plan = Plan {
                    reply: Some(reply),
                    end_after_reply: Some(close_notify),
                    ..Plan::answering()
                };
                let (address, _) = serve(Arc::clone(&config), vec![plan]).await;
                let attempt = over_dot(
                    &dot_query(NAME, address),
                    Gate::Local,
                    &tls_transports(&clients),
                    soon(3000),
                )
                .await;
                assert_eq!(
                    attempt.outcome(),
                    &AttemptOutcome::Malformed(Broken::Closed { got }),
                    "{got} {close_notify}"
                );
            }
        }
    });
}

/// A server over TLS 1.3 that asks for a certificate of the client refuses the client with an alert
/// after the handshake, at the first read: `tls`, with the time of the handshake (review DD-A-002).
#[test]
fn a_server_that_requires_a_client_certificate_is_tls() {
    watchdog(10, false, || async {
        let (certificate, key) = certified(&[NAME]);
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            crate::crypto::tls_provider(),
        )
        .build()
        .unwrap();
        let mut config = ServerConfig::builder_with_provider(crate::crypto::tls_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![certificate], key)
            .unwrap();
        config.alpn_protocols = vec![b"dot".to_vec()];
        let clients = TlsClients::new(roots).unwrap();
        let (address, _) = serve(Arc::new(config), vec![Plan::answering()]).await;
        let attempt = over_dot(
            &dot_query(NAME, address),
            Gate::Local,
            &tls_transports(&clients),
            soon(3000),
        )
        .await;
        let AttemptOutcome::Tls(reason) = attempt.outcome() else {
            panic!("{attempt:?}");
        };
        assert!(!reason.is_empty());
        assert!(attempt.handshake().is_some(), "{attempt:?}");
    });
}

/// A record that the server writes on the raw TCP after the handshake, past TLS, is an error of TLS
/// at the read: `tls` (review DD-A-002).
#[test]
fn a_bad_record_after_the_handshake_is_tls() {
    watchdog(10, false, || async {
        let (config, clients) = trusted(&[NAME]);
        let plan = Plan {
            raw_after_handshake: Some(vec![0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5]),
            ..Plan::answering()
        };
        let (address, _) = serve(config, vec![plan]).await;
        let attempt = over_dot(
            &dot_query(NAME, address),
            Gate::Local,
            &tls_transports(&clients),
            soon(3000),
        )
        .await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Tls(_)),
            "{attempt:?}"
        );
    });
}

// The gate, the budget and the exchange.

/// The gate refuses before the budget: a full budget and a refused target give `refused`, and no
/// connection opens. A TLS listener in the watch is the control that answers.
#[test]
fn the_gate_refuses_dot_before_the_budget() {
    watchdog(10, false, || async {
        let (config, clients) = trusted(&[NAME]);
        let untouched = Untouched::bind();
        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone()).with_tls(&clients);
        let held = budget.acquire().unwrap();
        let none = watch::channel::<Arc<[DnsListener]>>(Arc::from(Vec::new())).1;
        let gate = Gate::Route {
            listeners: &none,
            nat64: &[],
        };
        let attempt = over_dot(
            &dot_query(NAME, untouched.address()),
            gate,
            &transports,
            soon(3000),
        )
        .await;
        assert_eq!(
            attempt.outcome(),
            &AttemptOutcome::Refused {
                address: "127.0.0.1".parse().unwrap(),
                refusal: Refusal::Address(Unsendable::Loopback),
            }
        );
        assert_eq!(untouched.connections(), 0);
        drop(held);
        let (address, _) = serve(config, vec![Plan::answering()]).await;
        let bound = watch::channel::<Arc<[DnsListener]>>(Arc::from(vec![DnsListener {
            address,
            transport: Transport::Tls,
        }]))
        .1;
        let gate = Gate::Route {
            listeners: &bound,
            nat64: &[],
        };
        let attempt = over_dot(&dot_query(NAME, address), gate, &transports, soon(3000)).await;
        assert!(
            matches!(attempt.outcome(), AttemptOutcome::Answered(_)),
            "{attempt:?}"
        );
    });
}

/// A reply over DoT that breaks a rule is `malformed`.
#[test]
fn a_reply_over_dot_that_breaks_a_rule_is_malformed() {
    watchdog(10, false, || async {
        let (config, clients) = trusted(&[NAME]);
        let plan = Plan {
            reply: Some(|query| framed(&other_id(&answer(query, [192, 0, 2, 1])))),
            ..Plan::answering()
        };
        let (address, _) = serve(config, vec![plan]).await;
        let attempt = over_dot(
            &dot_query(NAME, address),
            Gate::Local,
            &tls_transports(&clients),
            soon(3000),
        )
        .await;
        assert!(
            matches!(
                attempt.outcome(),
                AttemptOutcome::Malformed(Broken::Id { .. })
            ),
            "{attempt:?}"
        );
    });
}

/// A cancel in the handshake gives the place back and closes the connection.
#[test]
fn a_cancel_during_the_handshake_closes_the_socket() {
    watchdog(10, false, || async {
        let (config, clients) = trusted(&[NAME]);
        let (told_hello, hello) = oneshot::channel();
        let (told_closed, closed) = oneshot::channel();
        let plan = Plan {
            told_hello: Some(told_hello),
            hello: Hello::Stall,
            told_closed: Some(told_closed),
            ..Plan::answering()
        };
        let (address, _) = serve(config, vec![plan]).await;
        let budget = SocketBudget::new(1);
        let transports = Transports::new(budget.clone()).with_tls(&clients);
        let query = dot_query(NAME, address);
        let waiting =
            tokio::spawn(
                async move { over_dot(&query, Gate::Local, &transports, soon(5000)).await },
            );
        tokio::time::timeout(Duration::from_secs(2), hello)
            .await
            .unwrap()
            .unwrap();
        assert!(budget.acquire().is_err());
        waiting.abort();
        assert!(waiting.await.unwrap_err().is_cancelled());
        assert!(saw(closed).await, "the server saw the close");
        assert!(budget.acquire().is_ok());
    });
}

/// A query with EDNS over DoT is padded: the server reads a query whose length is a multiple of 128.
#[test]
fn a_query_with_edns_over_dot_is_padded() {
    watchdog(10, false, || async {
        let (config, clients) = trusted(&[NAME]);
        let (address, seen) = serve(config, vec![Plan::answering()]).await;
        let query = ClientQuery {
            edns: Some(ClientEdns {
                payload_size: tadoru_core::PayloadSize::DEFAULT,
                dnssec_ok: false,
            }),
            ..dot_query(NAME, address)
        };
        let _ = over_dot(&query, Gate::Local, &tls_transports(&clients), soon(3000)).await;
        let queries = seen.queries.lock().unwrap().clone();
        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].len() % 128, 0, "{}", queries[0].len());
    });
}

/// A server that is not asked over DoT opens nothing: a plain server and a server over DoH.
#[test]
fn a_server_that_is_not_dot_sends_nothing() {
    watchdog(10, false, || async {
        let untouched = Untouched::bind();
        let (_, clients) = trusted(&[NAME]);
        let doh = format!(
            "https://{NAME}:{}/dns-query (127.0.0.1)",
            untouched.address().port()
        );
        let target = ClientTarget::parse(&doh, None).unwrap();
        let over_doh = ClientQuery {
            server: ClientServer::pinned(&target, "127.0.0.1".parse().unwrap()).unwrap(),
            ..query_to(untouched.address())
        };
        for query in [query_to(untouched.address()), over_doh] {
            let attempt =
                over_dot(&query, Gate::Local, &tls_transports(&clients), soon(3000)).await;
            assert_eq!(
                attempt.outcome(),
                &AttemptOutcome::Local(Local::Unsent(Unsent::NotTls))
            );
        }
        assert_eq!(untouched.connections(), 0);
    });
}

/// A stream that takes the octets of a write and sends them only at a flush: its write gives
/// `Pending` once, after the handshake, so rustls keeps the records of the query (review DD-P-001).
struct HoldsWrites {
    inner: TcpStream,
    hold: Arc<AtomicBool>,
}

impl AsyncRead for HoldsWrites {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for HoldsWrites {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.hold.swap(false, Ordering::SeqCst) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The exchange flushes the TLS records of the query: over a stream that holds the first write after
/// the handshake, the answer still comes (review DD-P-001).
#[test]
fn the_exchange_flushes_its_query_over_tls() {
    watchdog(10, false, || async {
        let (config, clients) = trusted(&[NAME]);
        let (address, _) = serve(config, vec![Plan::answering()]).await;
        let hold = Arc::new(AtomicBool::new(false));
        let stream = HoldsWrites {
            inner: TcpStream::connect(address).await.unwrap(),
            hold: Arc::clone(&hold),
        };
        let connector = TlsConnector::from(Arc::clone(clients.dot()));
        let mut tls = connector
            .connect(ServerName::try_from(NAME).unwrap(), stream)
            .await
            .unwrap();
        hold.store(true, Ordering::SeqCst);
        let sent = dot_query(NAME, address).first().unwrap();
        let framed = frame(&sent).unwrap();
        let outcome = exchange_on(&mut tls, &sent, &framed, soon(2000), &Heard::default()).await;
        assert!(
            matches!(outcome, AttemptOutcome::Answered(_)),
            "{outcome:?}"
        );
    });
}

/// The name of the certificate follows the target: a host name becomes a DNS name, and an address
/// an IP address.
#[test]
fn the_name_of_the_certificate_follows_the_target() {
    let host = PeerName::parse(NAME).unwrap();
    assert_eq!(server_name(&host), Ok(ServerName::try_from(NAME).unwrap()));
    let address = PeerName::parse("127.0.0.1").unwrap();
    assert!(matches!(
        server_name(&address),
        Ok(ServerName::IpAddress(_))
    ));
}

/// [`crate::dns_client::tcp::verdict`] takes a query over DoT: a reply whose judge ends at the
/// deadline gives the octets that came, and one before it answers (review DH10-003).
#[test]
fn a_verdict_at_the_deadline_does_not_count() {
    let heard = Heard::default();
    let query = dot_query(NAME, "127.0.0.1:853".parse().unwrap());
    let sent = query.first().unwrap();
    let reply = answer(sent.octets(), [192, 0, 2, 1]);
    let deadline = Instant::now() + Duration::from_secs(1);
    assert!(matches!(
        crate::dns_client::tcp::verdict(&sent, &reply, reply.len() + 2, deadline, &heard, || {
            deadline - Duration::from_millis(1)
        }),
        AttemptOutcome::Answered(_)
    ));
    assert_eq!(
        crate::dns_client::tcp::verdict(&sent, &reply, reply.len() + 2, deadline, &heard, || {
            deadline
        }),
        AttemptOutcome::Timeout(Timeout::Partial {
            got: reply.len() + 2
        })
    );
}
