//! DNS over QUIC to an upstream (RFC 9250): one QUIC connection per key, and one stream per query.
//!
//! One `quinn` endpoint per address family serves every DoQ upstream. A query opens a
//! bidirectional stream, writes the length and the message with ID 0, and ends the stream with
//! FIN. The answer is the whole stream: one length-prefixed message and then FIN, with nothing
//! after it. Anything else is a protocol error, which closes the connection with
//! `DOQ_PROTOCOL_ERROR` (RFC 9250 section 4.3.3). A query that stops waiting cancels its stream
//! with `DOQ_REQUEST_CANCELLED` (section 4.3.1)
//! (`08-encrypted-transports/04-encrypted-forwarders.md`).
//!
//! This module works on the bytes of a message. The caller writes the query and reads the answer,
//! with the same checks that a TCP answer passes.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};

use dns_proto::ProtoError;
use metrics::counter;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, ConnectionError, Endpoint, EndpointConfig,
    ReadToEndError, RecvStream, Runtime, SendStream, TokioRuntime, TransportConfig, UdpPoller,
    VarInt,
};
use rustls::pki_types::ServerName;
use tokio::time::Instant;

use crate::UpstreamError;
use crate::allowance::BoundStep;
use crate::budget::{Permit, SocketBudget};
use crate::client::{SendPermit, Sends};
use crate::client::{bind_ephemeral, socket_error};
use crate::connections::{IDLE_LIMIT, Key, OpenConnection, Outbound, Pool, SWEEP_EVERY};
use crate::telemetry::UPSTREAM_HANDSHAKES;
use crate::upstream::{UpstreamAddress, UpstreamProtocol};

/// The code that closes a connection whose peer broke the protocol (RFC 9250 section 4.3).
const DOQ_PROTOCOL_ERROR: VarInt = VarInt::from_u32(0x2);

/// The code that cancels the stream of a query that stopped waiting (RFC 9250 section 4.3).
const DOQ_REQUEST_CANCELLED: VarInt = VarInt::from_u32(0x3);

/// The largest stream an answer can be: the length field and the largest DNS message.
const MOST_STREAM: usize = 2 + 65535;

/// The TLS alerts that a refused certificate raises: bad, unsupported, revoked, expired or unknown
/// certificate, and unknown CA. quinn reports the alert, not the error of rustls.
const CERTIFICATE_ALERTS: [u8; 6] = [42, 43, 44, 45, 46, 48];

/// DNS over QUIC to every upstream: the QUIC client, the endpoint of each address family, and the
/// pool of the connections.
#[derive(Clone)]
pub(crate) struct Doq {
    client: ClientConfig,
    endpoints: Arc<Mutex<Endpoints>>,
    pool: Pool<DoqConnection>,
}

/// The endpoint of each address family, made by the first connection of the family.
#[derive(Default)]
struct Endpoints {
    v4: Option<Endpoint>,
    v6: Option<Endpoint>,
}

impl Endpoints {
    fn of(&mut self, target: SocketAddr) -> &mut Option<Endpoint> {
        match target {
            SocketAddr::V4(_) => &mut self.v4,
            SocketAddr::V6(_) => &mut self.v6,
        }
    }
}

/// The UDP socket of an endpoint, with the place in the socket budget that it holds.
///
/// quinn keeps the socket in the endpoint driver and in the state of each connection, so no step
/// of the `Endpoint` API proves that the socket closed. The permit rides on the socket instead:
/// it goes back when the last handle of this wrapper drops, whoever held it. Each poller that
/// quinn asks for holds a handle too. The socket is the first field, so it closes before the
/// permit goes back.
#[derive(Debug)]
pub(crate) struct BudgetSocket {
    socket: Arc<dyn AsyncUdpSocket>,
    _permit: Permit,
}

impl BudgetSocket {
    /// Wrap `socket`, which holds `permit`, for quinn on tokio.
    pub(crate) fn new(socket: std::net::UdpSocket, permit: Permit) -> std::io::Result<Self> {
        Ok(Self {
            socket: TokioRuntime.wrap_udp_socket(socket)?,
            _permit: permit,
        })
    }
}

impl AsyncUdpSocket for BudgetSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let inner = Arc::clone(&self.socket).create_io_poller();
        Box::pin(Polling {
            inner,
            _socket: self,
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> std::io::Result<()> {
        self.socket.try_send(transmit)
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        self.socket.poll_recv(context, buffers, meta)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.socket.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}

/// A poller of the inner socket that keeps the [`BudgetSocket`] alive while it exists. The inner
/// poller is the first field, so its handle of the socket drops before the wrapper can return the
/// place.
#[derive(Debug)]
struct Polling {
    inner: Pin<Box<dyn UdpPoller>>,
    _socket: Arc<BudgetSocket>,
}

impl UdpPoller for Polling {
    fn poll_writable(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_writable(context)
    }
}

/// Whether the socket of `endpoint` fits `rules`.
fn fits(endpoint: &Endpoint, rules: &Outbound) -> bool {
    endpoint.local_addr().is_ok_and(|local| rules.allows(local))
}

/// Wait until every connection of `endpoint` ended, close it, and drop it. A connection ends once
/// the last query on it drops its handle, and then it drains for three probe timeouts (RFC 9000
/// section 10.2). The socket closes once the last handle of it drops, which can come later, and
/// its place in the budget comes back then.
fn retire(endpoint: Endpoint) {
    tokio::spawn(async move {
        endpoint.wait_idle().await;
        endpoint.close(VarInt::from_u32(0), b"");
    });
}

impl Doq {
    /// DNS over QUIC on `crypto`, the DoQ client of `TlsClients` in the form quinn takes. This
    /// starts the task that closes idle connections, so it needs a tokio runtime.
    ///
    /// The client allows the server to open no stream, of either kind. The idle timeout is the
    /// one of the pool, and the client sends no keep-alive.
    pub(crate) fn new(crypto: Arc<QuicClientConfig>) -> Self {
        let mut transport = TransportConfig::default();
        let idle = u32::try_from(IDLE_LIMIT.as_millis()).unwrap_or(u32::MAX);
        transport
            .max_concurrent_bidi_streams(VarInt::from_u32(0))
            .max_concurrent_uni_streams(VarInt::from_u32(0))
            .max_idle_timeout(Some(quinn::IdleTimeout::from(VarInt::from_u32(idle))))
            .keep_alive_interval(None);
        let mut client = ClientConfig::new(crypto);
        client.transport_config(Arc::new(transport));
        let pool = Pool::default();
        pool.sweep_every(SWEEP_EVERY);
        Self {
            client,
            endpoints: Arc::default(),
            pool,
        }
    }

    /// Put the outbound rules of a revision in force for the next connect.
    ///
    /// The pool forgets a connection that breaks the rules, and quinn closes it once the last
    /// query on it drops its handle. An endpoint that breaks them retires: it keeps its
    /// connections until they end, and the next connect of its family binds a new one.
    pub(crate) fn set_rules(&self, rules: Outbound) {
        // The endpoints first, then the pool, the order of `endpoint`.
        let mut guard = self.lock();
        drop(self.pool.set_rules(rules.clone()));
        let endpoints = &mut *guard;
        for slot in [&mut endpoints.v4, &mut endpoints.v6] {
            if slot
                .as_ref()
                .is_some_and(|endpoint| !fits(endpoint, &rules))
                && let Some(old) = slot.take()
            {
                retire(old);
            }
        }
    }

    /// Whether this and `other` share one pool of connections.
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        self.pool.same_as(&other.pool)
    }

    /// Whether `address` has an open connection, so a query to it takes no new socket.
    pub(crate) fn is_open(&self, address: &UpstreamAddress) -> bool {
        self.pool.is_open(&Key::of(UpstreamProtocol::Quic, address))
    }

    /// Send `query`, a whole DNS message with ID 0, to `address`, and wait for its answer until
    /// `deadline`. The answer comes without its length field.
    ///
    /// The resend rules of DoT hold. A query that finds its connection closed sent nothing, and
    /// it moves to a new connection once. A query that loses a connection which answered before,
    /// with no answer of its own, goes again once on a new connection.
    pub(crate) async fn ask(
        &self,
        address: &UpstreamAddress,
        query: &[u8],
        deadline: Instant,
        budget: &SocketBudget,
        sends: &Sends,
        resend: bool,
    ) -> Result<Vec<u8>, UpstreamError> {
        let target = address.socket();
        let Some(name) = address.server_name() else {
            // `Upstream::quic` takes a name, so no QUIC address lacks one.
            return Err(UpstreamError::no_transport(UpstreamProtocol::Quic));
        };
        let Ok(length) = u16::try_from(query.len()) else {
            return Err(UpstreamError::Unparsable {
                address: target,
                source: ProtoError::MessageTooLong { len: query.len() },
            });
        };
        let mut frame = Vec::with_capacity(query.len() + 2);
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(query);
        let key = Key::of(UpstreamProtocol::Quic, address);
        // Taken before anything is set up, so a connection that fails holds the query until the
        // attempt ends, and an exchange dropped while it waits, such as the loser of a hedge, gives
        // it back. The allowance of the address can have none left, and then nothing is asked
        // (RFC 9520 section 3.1).
        let mut first = sends
            .take(UpstreamProtocol::Quic, BoundStep::Initial)
            .map_err(|ceiling| UpstreamError::Bounded {
                address: target,
                replied: false,
                ceiling,
            })?;
        // The resend, where there is one, outlives the wait like the first, so a resend that a
        // new connection or the deadline stopped before it left still counts as work, and a
        // cancel alone gives it back. Found by review.
        let mut again: Option<SendPermit<'_>> = None;
        let asking = async {
            let mut resent = false;
            let mut moved = false;
            loop {
                let pooled = self
                    .pool
                    // `open` reads the rules of the pool once it runs, in its own task. The pool
                    // calls this function under its lock, so a read here would wait on itself.
                    .get(&key, deadline, || {
                        self.clone().open(target, name.clone(), budget.clone())
                    })
                    .await
                    .map_err(|error| error.upstream(target))?;
                // The connection keeps the permit only where the bytes begin to leave.
                let permit = match again.as_mut() {
                    Some(permit) => permit,
                    None => &mut first,
                };
                match pooled.connection.ask(&frame, permit).await {
                    Ok(answer) => return Ok(answer),
                    Err(Refusal::Broken(reason)) => {
                        self.pool.lost(&key, pooled.generation);
                        return Err(UpstreamError::Protocol {
                            address: target,
                            reason,
                        });
                    }
                    Err(Refusal::Closed) => {
                        self.pool.lost(&key, pooled.generation);
                        if !moved {
                            moved = true;
                            continue;
                        }
                        return Err(UpstreamError::ConnectionLost { address: target });
                    }
                    Err(Refusal::Lost { served }) => {
                        self.pool.lost(&key, pooled.generation);
                        // Once, where the connection answered before and the address has a send
                        // left (`MAX_TRANSMISSIONS` of `resolution.rs`). A query that never left
                        // goes again on its own permit, and one that left takes a second.
                        if served && resend && !resent {
                            resent = true;
                            if first.sent() {
                                again = Some(sends.take_resend(UpstreamProtocol::Quic, target)?);
                            }
                            continue;
                        }
                        return Err(UpstreamError::ConnectionLost { address: target });
                    }
                }
            }
        };
        let asked = tokio::time::timeout_at(deadline, asking)
            .await
            .unwrap_or(Err(UpstreamError::TimedOut { address: target }));
        first.done();
        if let Some(again) = again {
            again.done();
        }
        asked
    }

    /// Connect to `target` for `name` from the endpoint of its family, which the first connection
    /// of the family binds under the outbound rules of the pool. The pool checks the local
    /// address of the endpoint again once this ends.
    async fn open(
        self,
        target: SocketAddr,
        name: ServerName<'static>,
        budget: SocketBudget,
    ) -> Result<(DoqConnection, SocketAddr), UpstreamError> {
        let endpoint = self.endpoint(target, &budget).await?;
        let local = endpoint
            .local_addr()
            .map_err(|error| socket_error(target, error))?;
        let connecting = endpoint
            .connect_with(self.client.clone(), target, &name.to_str())
            .map_err(|error| UpstreamError::Handshake {
                address: target,
                source: std::io::Error::other(error),
            })?;
        let connection = connecting
            .await
            .map_err(|error| connect_error(target, error))?;
        // quinn does not say whether the handshake resumed a session, so the label says so.
        counter!(
            UPSTREAM_HANDSHAKES,
            "protocol" => UpstreamProtocol::Quic.label(),
            "resumed" => "unknown",
        )
        .increment(1);
        Ok((
            DoqConnection {
                connection,
                served: Arc::new(AtomicBool::new(false)),
                _open: Arc::new(OpenConnection::new(UpstreamProtocol::Quic)),
            },
            local,
        ))
    }

    /// The endpoint of the family of `target`, bound now where there is none yet, or where the
    /// one there no longer fits the outbound rules of the pool. The connections of a replaced
    /// endpoint keep it until they close. The drain of that endpoint is the task of a revision.
    ///
    /// The lock of the endpoints is taken before the lock of the pool, here and in
    /// [`Self::set_rules`], so the rules read under it are the rules in force.
    async fn endpoint(
        &self,
        target: SocketAddr,
        budget: &SocketBudget,
    ) -> Result<Endpoint, UpstreamError> {
        {
            let mut endpoints = self.lock();
            let rules = self.pool.rules();
            let slot = endpoints.of(target);
            if let Some(endpoint) = slot.as_ref().filter(|endpoint| fits(endpoint, &rules)) {
                return Ok(endpoint.clone());
            }
            // The endpoint there no longer fits the rules. It retires now, so its place in the
            // budget comes back once its socket closed, and the new one can take it.
            if let Some(old) = slot.take() {
                retire(old);
            }
        }
        // The socket of the endpoint holds this place in the budget.
        let permit = budget.acquire()?;
        let socket = bind_ephemeral(target, self.pool.rules().local())
            .await?
            .into_std()
            .map_err(|error| socket_error(target, error))?;
        let socket =
            BudgetSocket::new(socket, permit).map_err(|error| socket_error(target, error))?;
        let made = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            Arc::new(socket),
            Arc::new(TokioRuntime),
        )
        .map_err(|error| socket_error(target, error))?;
        let mut endpoints = self.lock();
        // The rules now. A revision can have changed them while this socket was bound, and then
        // the new endpoint is refused rather than kept.
        let rules = self.pool.rules();
        let slot = endpoints.of(target);
        // Two connects of one family can bind at once. The first to get here keeps its endpoint,
        // and the other one closes with its socket.
        if let Some(endpoint) = slot.as_ref().filter(|endpoint| fits(endpoint, &rules)) {
            return Ok(endpoint.clone());
        }
        if !fits(&made, &rules) {
            return Err(UpstreamError::ConnectionLost { address: target });
        }
        if let Some(old) = slot.take() {
            retire(old);
        }
        Ok(slot.insert(made).clone())
    }

    fn lock(&self) -> MutexGuard<'_, Endpoints> {
        match self.endpoints.lock() {
            Ok(endpoints) => endpoints,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The error of a failed QUIC handshake: `Certificate` where the TLS alert says this client
/// refused the certificate, and `Handshake` for the rest.
fn connect_error(address: SocketAddr, error: ConnectionError) -> UpstreamError {
    if let ConnectionError::TransportError(transport) = &error {
        let code = u64::from(transport.code);
        let refused = code & !0xff == 0x100
            && u8::try_from(code & 0xff).is_ok_and(|alert| CERTIFICATE_ALERTS.contains(&alert));
        if refused {
            let reason = rustls::OtherError(Arc::new(error.clone()));
            return UpstreamError::Certificate {
                address,
                source: rustls::Error::InvalidCertificate(rustls::CertificateError::Other(reason)),
            };
        }
    }
    if matches!(error, ConnectionError::TimedOut) {
        return UpstreamError::TimedOut { address };
    }
    UpstreamError::Handshake {
        address,
        source: std::io::Error::other(error),
    }
}

/// Why a query on an open connection got no answer.
#[derive(Debug)]
enum Refusal {
    /// The connection closed before the query went out.
    Closed,
    /// The connection failed before the answer. `served` says whether it answered a query before
    /// this one, which makes a send on a new connection worth its cost.
    Lost { served: bool },
    /// The server broke the protocol on the stream of the query, and the connection closed.
    Broken(&'static str),
}

/// One QUIC connection to one upstream, shared by every query for its key. A clone is another
/// handle. The connection closes once the last handle drops.
#[derive(Clone)]
pub(crate) struct DoqConnection {
    connection: Connection,
    /// The connection delivered an answer. As with DoT, a peer that sends a bad answer wins one
    /// more send of a query at most.
    served: Arc<AtomicBool>,
    _open: Arc<OpenConnection>,
}

impl DoqConnection {
    /// Send `frame` on a stream of its own and read its answer. A query past the stream limit of
    /// the server waits for a stream, under the deadline of the caller.
    async fn ask(&self, frame: &[u8], permit: &mut SendPermit<'_>) -> Result<Vec<u8>, Refusal> {
        if self.connection.close_reason().is_some() {
            return Err(Refusal::Closed);
        }
        let served = self.served.load(Ordering::Relaxed);
        let (send, recv) = self
            .connection
            .open_bi()
            .await
            .map_err(|_| Refusal::Lost { served })?;
        let mut stream = Stream {
            send,
            recv,
            done: false,
        };
        // The stream is open and the bytes of the query leave next, so it stays counted. A wait
        // for the stream that ended in a failure leaves the permit unsent, and a cancel gives it
        // back. Found by review.
        permit.mark_sent();
        let lost = Refusal::Lost { served };
        stream.send.write_all(frame).await.map_err(|_| lost)?;
        // The stream ends once the query is out, which is the FIN of RFC 9250 section 4.2.
        stream.send.finish().map_err(|_| Refusal::Lost { served })?;
        let read = stream.recv.read_to_end(MOST_STREAM).await;
        // The stream ended, one way or another, so a drop now cancels nothing.
        stream.done = true;
        let bytes = match read {
            Ok(bytes) => bytes,
            Err(ReadToEndError::TooLong) => return Err(self.broken("octets after the answer")),
            Err(ReadToEndError::Read(_)) => return Err(Refusal::Lost { served }),
        };
        let answer = match bytes.split_first_chunk::<2>() {
            Some((length, rest)) => match usize::from(u16::from_be_bytes(*length)) {
                length if rest.len() < length => {
                    return Err(self.broken("the stream ended before the whole answer"));
                }
                length if rest.len() > length => {
                    return Err(self.broken("octets after the answer"));
                }
                _ => rest,
            },
            None => return Err(self.broken("the stream ended before the whole answer")),
        };
        // The ID must be 0 (RFC 9250 section 4.2.1), so an answer too short to hold one breaks
        // the rule as well.
        match answer.first_chunk::<2>() {
            Some([0, 0]) => {}
            Some(_) => return Err(self.broken("an answer with an ID other than 0")),
            None => return Err(self.broken("an answer too short for its ID")),
        }
        self.served.store(true, Ordering::Relaxed);
        Ok(answer.to_vec())
    }

    /// Close the connection with `DOQ_PROTOCOL_ERROR`, and answer why.
    fn broken(&self, reason: &'static str) -> Refusal {
        self.connection.close(DOQ_PROTOCOL_ERROR, reason.as_bytes());
        Refusal::Broken(reason)
    }
}

/// The two halves of the stream of one query. A query that stops waiting before the stream ended
/// drops this, and the drop cancels both halves with `DOQ_REQUEST_CANCELLED`: STOP_SENDING for the
/// answer, and RESET_STREAM for the query.
///
/// The reset matters after `finish` too. Until the peer acknowledges the FIN, the octets of the
/// query can still wait or go again, and the reset stops them. After the acknowledgment, quinn
/// has no send half to reset and answers `ClosedStream`, which the drop ignores. The signals come
/// from this drop, so the drop of the quinn streams after it changes nothing.
struct Stream {
    send: SendStream,
    recv: RecvStream,
    done: bool,
}

impl Drop for Stream {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let _ = self.recv.stop(DOQ_REQUEST_CANCELLED);
        let _ = self.send.reset(DOQ_REQUEST_CANCELLED);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::RootCertStore;
    use tokio::net::UdpSocket;
    use tokio::sync::mpsc;

    use super::*;

    /// A count of its own for each query of a test, so no test spends from another's allowance.
    /// Leaked, because a query can outlive the statement that asked it, and a test is short.
    fn sent() -> &'static crate::client::Sends {
        Box::leak(Box::new(crate::client::Sends::default()))
    }
    use crate::TlsClients;
    use crate::upstream::Upstream;

    pub(crate) const NAME: &str = "doq.example.test";

    /// A DoQ server on loopback. Each connection it accepts arrives on `connections`, and the
    /// test serves it by hand.
    pub(crate) struct Server {
        pub(crate) socket: SocketAddr,
        pub(crate) roots: RootCertStore,
        pub(crate) connections: mpsc::UnboundedReceiver<Connection>,
        pub(crate) accepted: Arc<AtomicUsize>,
    }

    /// A server whose streams take `window` octets before the client has to wait, or the quinn
    /// default.
    pub(crate) async fn server(window: Option<u32>) -> Server {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![NAME.to_owned()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let certificate = params.self_signed(&key).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.der().clone()).unwrap();
        let mut tls = rustls::ServerConfig::builder_with_provider(crate::crypto::tls_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"doq".to_vec()];
        let crypto = Arc::new(QuicServerConfig::try_from(Arc::new(tls)).unwrap());
        let mut transport = TransportConfig::default();
        transport.max_concurrent_bidi_streams(VarInt::from_u32(100));
        if let Some(window) = window {
            transport.stream_receive_window(VarInt::from_u32(window));
        }
        let mut config = quinn::ServerConfig::with_crypto(crypto);
        config.transport_config(Arc::new(transport));
        let endpoint = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let socket = endpoint.local_addr().unwrap();
        let (sender, connections) = mpsc::unbounded_channel();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counting = Arc::clone(&accepted);
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                counting.fetch_add(1, Ordering::SeqCst);
                if let Ok(connection) = incoming.await {
                    let _ = sender.send(connection);
                }
            }
        });
        Server {
            socket,
            roots,
            connections,
            accepted,
        }
    }

    /// The address of a DoQ upstream at `socket` with the name of the test certificate.
    pub(crate) fn address_of(socket: SocketAddr) -> UpstreamAddress {
        let upstream = Upstream::quic(ServerName::try_from(NAME).unwrap(), [socket]);
        upstream.addresses()[0].clone()
    }

    fn doq(roots: RootCertStore) -> Doq {
        Doq::new(Arc::clone(TlsClients::new(roots).unwrap().quic()))
    }

    /// `Doq::ask` on arguments it owns, so a test can join it with the server side.
    async fn ask(
        doq: &Doq,
        address: UpstreamAddress,
        query: Vec<u8>,
        deadline: Instant,
    ) -> Result<Vec<u8>, UpstreamError> {
        doq.ask(&address, &query, deadline, &PLENTY, sent(), true)
            .await
    }

    /// `running`, under a limit, so a test whose server waits on a client that never comes fails
    /// rather than hangs.
    async fn within<F: std::future::Future>(running: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(10), running)
            .await
            .expect("the test waited past its limit")
    }

    /// A budget that no test here fills, shared by the tests of the module.
    static PLENTY: std::sync::LazyLock<crate::SocketBudget> =
        std::sync::LazyLock::new(crate::SocketBudget::default);

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    /// A query for `example.com. A` with ID 0, `padding` octets longer.
    pub(crate) fn query(padding: usize) -> Vec<u8> {
        let mut bytes = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        bytes.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        bytes.resize(bytes.len() + padding, 0);
        bytes
    }

    /// `message` with its length field in front.
    pub(crate) fn framed(message: &[u8]) -> Vec<u8> {
        let mut bytes = u16::try_from(message.len()).unwrap().to_be_bytes().to_vec();
        bytes.extend_from_slice(message);
        bytes
    }

    /// Serve one stream of `connection`: read the query to its end, then write `answer` and FIN.
    /// Answers the query that came, without its length field.
    pub(crate) async fn serve_with(
        connection: &Connection,
        answer: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        let (mut send, mut recv) = within(connection.accept_bi()).await.unwrap();
        let bytes = recv.read_to_end(MOST_STREAM).await.unwrap();
        let query = bytes[2..].to_vec();
        assert_eq!(
            usize::from(u16::from_be_bytes([bytes[0], bytes[1]])),
            query.len()
        );
        send.write_all(&answer(&query)).await.unwrap();
        send.finish().unwrap();
        // Wait until the client read it all, so the stream is not reset by a drop.
        let _ = send.stopped().await;
        query
    }

    /// Echo the query as the answer.
    async fn echo(connection: &Connection) -> Vec<u8> {
        serve_with(connection, framed).await
    }

    /// Two queries go on two streams of one connection, with ID 0, and each ends its stream with
    /// FIN: the server reads each to its end.
    #[tokio::test]
    async fn queries_go_on_streams_of_one_connection_with_id_0() {
        let mut server = server(None).await;
        let doq = doq(server.roots.clone());
        let address = address_of(server.socket);
        for _ in 0..2 {
            let serving = async {
                let connection = match server.connections.try_recv() {
                    Ok(connection) => connection,
                    Err(_) => server.connections.recv().await.unwrap(),
                };
                let query = echo(&connection).await;
                (connection, query)
            };
            let (answer, (connection, seen)) =
                tokio::join!(ask(&doq, address.clone(), query(0), soon()), serving);
            assert_eq!(answer.unwrap(), query(0));
            assert_eq!(seen[..2], [0, 0], "the ID went out other than 0");
            // Keep the connection for the next round.
            let (sender, connections) = mpsc::unbounded_channel();
            sender.send(connection).unwrap();
            server.connections = connections;
        }
        assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
    }

    /// Outbound rules that the endpoint no longer fits make the next connect bind a new endpoint,
    /// rather than fail on the old one each time.
    #[tokio::test]
    async fn an_endpoint_that_breaks_new_rules_is_replaced() {
        let mut server = server(None).await;
        let doq = doq(server.roots.clone());
        let address = address_of(server.socket);
        let serving = async {
            let connection = within(server.connections.recv()).await.unwrap();
            echo(&connection).await;
            connection
        };
        let (answer, first) =
            within(async { tokio::join!(ask(&doq, address.clone(), query(0), soon()), serving) })
                .await;
        assert_eq!(answer.unwrap(), query(0));
        let old = doq.lock().v4.as_ref().unwrap().local_addr().unwrap();
        first.close(VarInt::from_u32(0), b"");

        // The new rules leave out the port of the old endpoint.
        doq.pool.set_rules(crate::connections::Outbound {
            ports: crate::ports::PortSet::excluding(std::slice::from_ref(
                &(old.port()..=old.port()),
            ))
            .map(Arc::new),
            sources: Vec::new(),
        });
        let serving = async {
            let connection = within(server.connections.recv()).await.unwrap();
            echo(&connection).await
        };
        let (answer, _) =
            within(async { tokio::join!(ask(&doq, address.clone(), query(0), soon()), serving) })
                .await;
        assert_eq!(answer.unwrap(), query(0));
        let new = doq.lock().v4.as_ref().unwrap().local_addr().unwrap();
        assert_ne!(new.port(), old.port());
    }

    /// A rule change retires the endpoint, and a query that waits on it still gets its answer:
    /// the endpoint keeps its connections until they end. The next query binds a new endpoint.
    #[tokio::test]
    async fn a_retired_endpoint_keeps_its_queries() {
        let mut server = server(None).await;
        let doq = doq(server.roots.clone());
        let address = address_of(server.socket);
        let serving = async {
            let connection = within(server.connections.recv()).await.unwrap();
            echo(&connection).await;
            connection
        };
        let (answer, connection) =
            within(async { tokio::join!(ask(&doq, address.clone(), query(0), soon()), serving) })
                .await;
        assert_eq!(answer.unwrap(), query(0));
        let old = endpoint_address(&doq);

        let waiting = tokio::spawn({
            let (doq, address) = (doq.clone(), address.clone());
            async move { ask(&doq, address, query(0), soon()).await }
        });
        let (mut send, mut recv) = within(connection.accept_bi()).await.unwrap();
        let rules = crate::connections::Outbound {
            ports: crate::ports::PortSet::excluding(std::slice::from_ref(
                &(old.port()..=old.port()),
            ))
            .map(Arc::new),
            sources: Vec::new(),
        };
        doq.set_rules(rules);
        assert!(doq.lock().v4.is_none(), "the endpoint did not retire");
        let asked = recv.read_to_end(MOST_STREAM).await.unwrap();
        send.write_all(&asked).await.unwrap();
        send.finish().unwrap();
        assert_eq!(within(waiting).await.unwrap().unwrap(), query(0));

        let serving = async {
            let connection = within(server.connections.recv()).await.unwrap();
            echo(&connection).await
        };
        let (answer, _) =
            within(async { tokio::join!(ask(&doq, address.clone(), query(0), soon()), serving) })
                .await;
        assert_eq!(answer.unwrap(), query(0));
        assert_ne!(endpoint_address(&doq).port(), old.port());
    }

    /// Wait until `budget` has a free place, and take it.
    async fn freed(budget: &SocketBudget) -> Permit {
        within(async {
            loop {
                if let Ok(permit) = budget.acquire() {
                    return permit;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
    }

    /// The local address of the endpoint of the IPv4 family.
    fn endpoint_address(doq: &Doq) -> SocketAddr {
        doq.lock().v4.as_ref().unwrap().local_addr().unwrap()
    }

    /// New rules that leave out the port of `old`.
    fn without_port_of(doq: &Doq, old: SocketAddr) {
        doq.pool.set_rules(crate::connections::Outbound {
            ports: crate::ports::PortSet::excluding(std::slice::from_ref(
                &(old.port()..=old.port()),
            ))
            .map(Arc::new),
            sources: Vec::new(),
        });
    }

    /// A socket holds its place until the last handle drops, a poller included. The socket is
    /// closed by then: its address binds again.
    #[tokio::test]
    async fn a_budget_socket_gives_its_place_back_after_it_closed() {
        let budget = SocketBudget::new(1);
        let bound = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = bound.local_addr().unwrap();
        let socket = Arc::new(BudgetSocket::new(bound, budget.acquire().unwrap()).unwrap());
        let poller = Arc::clone(&socket).create_io_poller();
        drop(socket);
        assert!(
            budget.acquire().is_err(),
            "a poller left the socket and its place went back"
        );
        drop(poller);
        let permit = budget.acquire().expect("the place did not come back");
        std::net::UdpSocket::bind(address).expect("the socket is still open");
        drop(permit);
    }

    /// With a budget of one, an endpoint that no longer fits the rules retires while a query
    /// waits on it. The new endpoint gets no place until the old socket closed, and the place
    /// comes back only then: the old address binds once the place is free.
    #[tokio::test]
    async fn a_retired_endpoint_gives_its_place_back_once_its_socket_closed() {
        let mut server = server(None).await;
        let budget = SocketBudget::new(1);
        let doq = doq(server.roots.clone());
        let address = address_of(server.socket);
        let first = query(0);
        let serving = async {
            let connection = within(server.connections.recv()).await.unwrap();
            echo(&connection).await;
            connection
        };
        let (answer, connection) = within(async {
            tokio::join!(
                doq.ask(&address, &first, soon(), &budget, sent(), true),
                serving
            )
        })
        .await;
        assert_eq!(answer.unwrap(), query(0));
        let old = endpoint_address(&doq);

        // A query waits on the connection, and the server never answers it.
        let waiting = tokio::spawn({
            let (doq, address, budget) = (doq.clone(), address.clone(), budget.clone());
            let shortly = Instant::now() + Duration::from_secs(1);
            async move {
                doq.ask(&address, &query(0), shortly, &budget, sent(), true)
                    .await
            }
        });
        let _stream = within(connection.accept_bi()).await.unwrap();

        without_port_of(&doq, old);
        let refused = doq.endpoint(address.socket(), &budget).await.unwrap_err();
        assert_eq!(refused.label(), "no_sockets_left", "{refused}");
        let permit = freed(&budget).await;
        std::net::UdpSocket::bind(old).expect("the place came back before the socket closed");
        drop(permit);
        assert!(within(waiting).await.unwrap().is_err());
    }

    /// A clone of a `Connection` keeps the socket of a retired endpoint open past `wait_idle`,
    /// and its place stays out until the clone drops.
    #[tokio::test]
    async fn a_kept_connection_holds_the_place_of_a_retired_endpoint() {
        let mut server = server(None).await;
        let budget = SocketBudget::new(1);
        let doq = doq(server.roots.clone());
        let address = address_of(server.socket);
        let first = query(0);
        let serving = async {
            let connection = within(server.connections.recv()).await.unwrap();
            echo(&connection).await;
            connection
        };
        let (answer, _connection) = within(async {
            tokio::join!(
                doq.ask(&address, &first, soon(), &budget, sent(), true),
                serving
            )
        })
        .await;
        assert_eq!(answer.unwrap(), query(0));
        let old = endpoint_address(&doq);
        let key = Key {
            protocol: UpstreamProtocol::Quic,
            socket: address.socket(),
            name: address.server_name().cloned(),
            path: None,
        };
        let pooled = doq
            .pool
            .get(&key, soon(), || async {
                unreachable!("the connection is in the pool")
            })
            .await
            .unwrap();
        let kept = pooled.connection.connection.clone();
        doq.pool.lost(&key, pooled.generation);
        drop(pooled);

        without_port_of(&doq, old);
        assert!(doq.endpoint(address.socket(), &budget).await.is_err());
        // Past the draining period of the closed connection, the clone still holds the socket.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            budget.acquire().is_err(),
            "the place came back while a clone held the socket"
        );
        drop(kept);
        let permit = freed(&budget).await;
        std::net::UdpSocket::bind(old).expect("the place came back before the socket closed");
        drop(permit);
    }

    /// What a test server writes on a stream, from the query that came.
    type Answering = fn(&[u8]) -> Vec<u8>;

    /// Each protocol error of RFC 9250 section 4.3.3 fails with `Protocol` and closes the
    /// connection with `DOQ_PROTOCOL_ERROR`.
    #[tokio::test]
    async fn a_broken_answer_closes_the_connection() {
        let broken: [(&str, Answering); 4] = [
            ("octets after the answer", |query| {
                let mut bytes = framed(query);
                bytes.push(0);
                bytes
            }),
            ("the end before the whole answer", |query| {
                let mut bytes = framed(query);
                bytes.pop();
                bytes
            }),
            ("an answer too short for its ID", |_| framed(&[0])),
            ("an ID other than 0", |query| {
                let mut bytes = framed(query);
                bytes[3] = 1;
                bytes
            }),
        ];
        for (case, answer) in broken {
            let mut server = server(None).await;
            let doq = doq(server.roots.clone());
            let serving = async {
                let connection = server.connections.recv().await.unwrap();
                let (mut send, mut recv) = within(connection.accept_bi()).await.unwrap();
                let query = recv.read_to_end(MOST_STREAM).await.unwrap();
                send.write_all(&answer(&query[2..])).await.unwrap();
                send.finish().unwrap();
                connection.closed().await
            };
            let (error, closed) = tokio::join!(
                ask(&doq, address_of(server.socket), query(0), soon()),
                serving
            );
            assert_eq!(error.unwrap_err().label(), "protocol", "{case}");
            assert!(
                matches!(closed, ConnectionError::ApplicationClosed(ref close) if close.error_code == DOQ_PROTOCOL_ERROR),
                "{case}: {closed:?}"
            );
        }
    }

    /// The client grants the server no stream, so a stream that the server opens never opens,
    /// and the connection serves the query as before.
    #[tokio::test]
    async fn the_server_can_open_no_stream() {
        let mut server = server(None).await;
        let doq = doq(server.roots.clone());
        let address = address_of(server.socket);
        let serving = async {
            let connection = server.connections.recv().await.unwrap();
            let one_way = tokio::time::timeout(Duration::from_millis(300), connection.open_uni());
            assert!(one_way.await.is_err(), "the server opened a one-way stream");
            let two_way = tokio::time::timeout(Duration::from_millis(300), connection.open_bi());
            assert!(two_way.await.is_err(), "the server opened a two-way stream");
            echo(&connection).await;
        };
        let (answer, ()) = tokio::join!(ask(&doq, address.clone(), query(0), soon()), serving);
        assert_eq!(answer.unwrap(), query(0));
    }

    /// What the server saw of a stream that the client cancelled: the code of STOP_SENDING, and
    /// the code of RESET_STREAM where the query did not arrive whole before it.
    async fn cancelled(
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> (Option<VarInt>, Option<VarInt>) {
        let stopped = tokio::time::timeout(Duration::from_secs(5), send.stopped())
            .await
            .ok()
            .and_then(|stopped| stopped.ok())
            .flatten();
        let reset =
            match tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(MOST_STREAM)).await
            {
                Ok(Err(ReadToEndError::Read(quinn::ReadError::Reset(code)))) => Some(code),
                _ => None,
            };
        let _ = &mut send;
        (stopped, reset)
    }

    /// A query that stops waiting while its write waits on the flow control of the server sends
    /// STOP_SENDING and RESET_STREAM, both with `DOQ_REQUEST_CANCELLED`.
    #[tokio::test]
    async fn a_cancellation_during_the_send_sends_both_signals() {
        let mut server = server(Some(64)).await;
        let doq = doq(server.roots.clone());
        let shortly = Instant::now() + Duration::from_millis(300);
        let (answer, connection) = tokio::join!(
            ask(&doq, address_of(server.socket), query(2000), shortly),
            server.connections.recv()
        );
        assert_eq!(answer.unwrap_err().label(), "timeout");
        let (send, recv) = within(connection.unwrap().accept_bi()).await.unwrap();
        assert_eq!(
            cancelled(send, recv).await,
            (Some(DOQ_REQUEST_CANCELLED), Some(DOQ_REQUEST_CANCELLED))
        );
    }

    /// A UDP relay between the client and the server that drops the datagrams of the server
    /// while `hold` is set, so the client never hears that its FIN arrived.
    async fn relay(server: SocketAddr, hold: Arc<AtomicBool>) -> SocketAddr {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        back.connect(server).await.unwrap();
        let address = front.local_addr().unwrap();
        let client = Arc::new(Mutex::new(None::<SocketAddr>));
        let (inbound, outbound) = (Arc::clone(&front), Arc::clone(&back));
        let seen = Arc::clone(&client);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 65535];
            while let Ok((read, from)) = inbound.recv_from(&mut buffer).await {
                *seen.lock().unwrap() = Some(from);
                let _ = outbound.send(&buffer[..read]).await;
            }
        });
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 65535];
            while let Ok(read) = back.recv(&mut buffer).await {
                let to = *client.lock().unwrap();
                if let (false, Some(to)) = (hold.load(Ordering::SeqCst), to) {
                    let _ = front.send_to(&buffer[..read], to).await;
                }
            }
        });
        address
    }

    /// A query that stops waiting after `finish`, before the server acknowledges the FIN, still
    /// sends both signals: the octets of the query could go again, and the reset stops them.
    #[tokio::test]
    async fn a_cancellation_before_the_fin_is_acknowledged_sends_both_signals() {
        let mut server = server(None).await;
        let hold = Arc::new(AtomicBool::new(false));
        let address = address_of(relay(server.socket, Arc::clone(&hold)).await);
        let doq = doq(server.roots.clone());
        // One answered query opens the connection through the relay.
        let (answer, connection) =
            tokio::join!(ask(&doq, address.clone(), query(0), soon()), async {
                let connection = server.connections.recv().await.unwrap();
                echo(&connection).await;
                connection
            });
        assert_eq!(answer.unwrap(), query(0));

        hold.store(true, Ordering::SeqCst);
        let shortly = Instant::now() + Duration::from_millis(300);
        let (answer, stream) = tokio::join!(
            ask(&doq, address.clone(), query(0), shortly),
            within(connection.accept_bi())
        );
        assert_eq!(answer.unwrap_err().label(), "timeout");
        let (send, recv) = stream.unwrap();
        assert_eq!(
            cancelled(send, recv).await,
            (Some(DOQ_REQUEST_CANCELLED), Some(DOQ_REQUEST_CANCELLED))
        );
    }

    /// A query that stops waiting after the server read it whole sends STOP_SENDING, the reset
    /// finds no send half and changes nothing, and the connection serves the next query.
    #[tokio::test]
    async fn a_cancellation_after_the_query_arrived_keeps_the_connection() {
        let mut server = server(None).await;
        let doq = doq(server.roots.clone());
        let address = address_of(server.socket);
        let shortly = Instant::now() + Duration::from_millis(500);
        let (answer, connection) =
            tokio::join!(ask(&doq, address.clone(), query(0), shortly), async {
                let connection = server.connections.recv().await.unwrap();
                let (send, mut recv) = within(connection.accept_bi()).await.unwrap();
                recv.read_to_end(MOST_STREAM).await.unwrap();
                (connection, send)
            });
        assert_eq!(answer.unwrap_err().label(), "timeout");
        let (connection, send) = connection;
        let stopped = tokio::time::timeout(Duration::from_secs(5), send.stopped())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stopped, Some(DOQ_REQUEST_CANCELLED));

        let (answer, _) = tokio::join!(
            ask(&doq, address.clone(), query(0), soon()),
            echo(&connection)
        );
        assert_eq!(answer.unwrap(), query(0));
        assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
    }

    /// A server that closes its connection after an answer costs the next query nothing. The
    /// client saw the close, so the query sends nothing on the old connection and moves.
    #[tokio::test]
    async fn a_server_that_closes_its_connection_costs_no_query() {
        let mut server = server(None).await;
        let doq = doq(server.roots.clone());
        let address = address_of(server.socket);
        let serving = async {
            let connection = server.connections.recv().await.unwrap();
            echo(&connection).await;
            connection.close(VarInt::from_u32(0), b"");
        };
        let (answer, ()) =
            within(async { tokio::join!(ask(&doq, address.clone(), query(0), soon()), serving) })
                .await;
        assert_eq!(answer.unwrap(), query(0));
        let key = Key {
            protocol: UpstreamProtocol::Quic,
            socket: address.socket(),
            name: address.server_name().cloned(),
            path: None,
        };
        let pooled = doq
            .pool
            .get(&key, soon(), || async {
                unreachable!("the connection is in the pool")
            })
            .await
            .unwrap();
        within(pooled.connection.connection.closed()).await;
        drop(pooled);

        let serving = async {
            let connection = server.connections.recv().await.unwrap();
            echo(&connection).await
        };
        let (answer, _) =
            within(async { tokio::join!(ask(&doq, address.clone(), query(0), soon()), serving) })
                .await;
        assert_eq!(answer.unwrap(), query(0));
        assert_eq!(server.accepted.load(Ordering::SeqCst), 2);
    }

    /// A connection that answered and then closes when the next query arrives costs that query
    /// nothing: it goes again once, on a new connection.
    #[tokio::test]
    async fn a_connection_lost_after_an_answer_sends_the_query_again() {
        let mut server = server(None).await;
        let doq = doq(server.roots.clone());
        let address = address_of(server.socket);
        let serving = async {
            let connection = server.connections.recv().await.unwrap();
            echo(&connection).await;
            connection
        };
        let (answer, connection) =
            within(async { tokio::join!(ask(&doq, address.clone(), query(0), soon()), serving) })
                .await;
        assert_eq!(answer.unwrap(), query(0));

        let serving = async {
            let _stream = within(connection.accept_bi()).await.unwrap();
            connection.close(VarInt::from_u32(0), b"");
            let connection = server.connections.recv().await.unwrap();
            echo(&connection).await;
        };
        let (answer, ()) =
            within(async { tokio::join!(ask(&doq, address.clone(), query(0), soon()), serving) })
                .await;
        assert_eq!(answer.unwrap(), query(0));
        assert_eq!(server.accepted.load(Ordering::SeqCst), 2);
    }
}
