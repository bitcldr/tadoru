//! DNS over QUIC to an upstream (RFC 9250): one QUIC connection per key, and one stream per query.
//!
//! The QUIC endpoint of each address family (`quic.rs`) serves every DoQ upstream, and each DoQ
//! connection opens on it with the client config of DoQ. A query opens a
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
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use dns_proto::ProtoError;
use metrics::counter;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    ClientConfig, Connection, ReadToEndError, RecvStream, SendStream, TransportConfig, VarInt,
};
use rustls::pki_types::ServerName;
use tokio::time::Instant;

use crate::UpstreamError;
use crate::allowance::BoundStep;
use crate::budget::SocketBudget;
use crate::client::{SendPermit, Sends};
use crate::connections::{IDLE_LIMIT, Key, OpenConnection, Outbound, Pool, SWEEP_EVERY};
use crate::proxy::Way;
use crate::quic::Endpoints;
use crate::telemetry::UPSTREAM_HANDSHAKES;
use crate::upstream::{UpstreamAddress, UpstreamProtocol};

/// The code that closes a connection whose peer broke the protocol (RFC 9250 section 4.3).
const DOQ_PROTOCOL_ERROR: VarInt = VarInt::from_u32(0x2);

/// The code that cancels the stream of a query that stopped waiting (RFC 9250 section 4.3).
const DOQ_REQUEST_CANCELLED: VarInt = VarInt::from_u32(0x3);

/// The largest stream an answer can be: the length field and the largest DNS message.
const MOST_STREAM: usize = 2 + 65535;

/// DNS over QUIC to every upstream: the QUIC client, the endpoint of each address family, and the
/// pool of the connections.
#[derive(Clone)]
pub(crate) struct Doq {
    client: ClientConfig,
    endpoints: Endpoints,
    pool: Pool<DoqConnection>,
}

impl Doq {
    /// DNS over QUIC on `crypto`, the DoQ client of `TlsClients` in the form quinn takes, from
    /// `endpoints`, which every protocol over QUIC shares. This starts the task that closes idle
    /// connections, so it needs a tokio runtime.
    ///
    /// The client allows the server to open no stream, of either kind. The idle timeout is the
    /// one of the pool, and the client sends no keep-alive.
    pub(crate) fn new(crypto: Arc<QuicClientConfig>, endpoints: Endpoints) -> Self {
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
            endpoints,
            pool,
        }
    }

    /// Put the outbound rules of a revision in force for the next connect, with the endpoints
    /// alone. `Encrypted::set_rules` gives the rules to the pool of each protocol over QUIC under
    /// one lock of the endpoints, through [`Doq::take_rules`].
    #[cfg(test)]
    pub(crate) fn set_rules(&self, rules: Outbound) {
        self.endpoints
            .set_rules(&rules, |rules| self.take_rules(rules.clone()));
    }

    /// Give the pool the outbound rules of a revision. The caller holds the lock of the endpoints
    /// ([`Endpoints::set_rules`]).
    ///
    /// The pool forgets a connection that breaks the rules, and quinn closes it once the last
    /// query on it drops its handle. An endpoint that breaks them retires: it keeps its
    /// connections until they end, and the next connect of its family binds a new one.
    pub(crate) fn take_rules(&self, rules: Outbound) {
        drop(self.pool.set_rules(rules));
    }

    /// Whether this and `other` share one pool of connections.
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        self.pool.same_as(&other.pool)
    }

    /// Whether `address` has an open connection, so a query to it takes no new socket.
    pub(crate) fn is_open(&self, address: &UpstreamAddress) -> bool {
        self.pool.is_open(&Key::of(
            UpstreamProtocol::Quic,
            address,
            &Way::unstamped(address),
        ))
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
    ) -> Result<Vec<u8>, UpstreamError> {
        let target = address.peer();
        let Some(name) = address.server_name() else {
            // `Upstream::quic` takes a name, so no QUIC address lacks one.
            return Err(UpstreamError::no_transport(UpstreamProtocol::Quic));
        };
        // QUIC never goes through a proxy, so a name fails here, before anything is taken.
        let at = crate::client::direct(address)?;
        let Ok(length) = u16::try_from(query.len()) else {
            return Err(UpstreamError::Unparsable {
                address: target.clone(),
                source: ProtoError::MessageTooLong { len: query.len() },
            });
        };
        let mut frame = Vec::with_capacity(query.len() + 2);
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(query);
        let key = Key::of(UpstreamProtocol::Quic, address, &Way::unstamped(address));
        // Taken before anything is set up, so a connection that fails holds the query until the
        // attempt ends, and an exchange dropped while it waits, such as the loser of a hedge, gives
        // it back. The allowance of the address can have none left, and then nothing is asked
        // (RFC 9520 section 3.1).
        let mut first = sends
            .take(UpstreamProtocol::Quic, BoundStep::Initial)
            .map_err(|ceiling| UpstreamError::Bounded {
                address: target.clone(),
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
                    .get(&key, deadline, |_| {
                        self.clone().open(at, name.clone(), budget.clone())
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
                            address: target.clone(),
                            protocol: "DNS over QUIC",
                            reason,
                        });
                    }
                    Err(Refusal::Closed) => {
                        self.pool.lost(&key, pooled.generation);
                        if !moved {
                            moved = true;
                            continue;
                        }
                        return Err(UpstreamError::ConnectionLost {
                            address: target.clone(),
                        });
                    }
                    Err(Refusal::Lost { served }) => {
                        self.pool.lost(&key, pooled.generation);
                        // Once, where the connection answered before. The allowance of the
                        // address holds the resend. A query that never left goes again on its own
                        // permit, and one that left takes a second.
                        if served && !resent {
                            resent = true;
                            if first.sent() {
                                again = Some(sends.take_resend(UpstreamProtocol::Quic, target)?);
                            }
                            continue;
                        }
                        return Err(UpstreamError::ConnectionLost {
                            address: target.clone(),
                        });
                    }
                }
            }
        };
        let asked = tokio::time::timeout_at(deadline, asking)
            .await
            .unwrap_or(Err(UpstreamError::TimedOut {
                address: target.clone(),
            }));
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
        let (connection, local) = self
            .endpoints
            .connect(&self.client, target, &name, &budget, &self.pool)
            .await?;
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
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use quinn::crypto::rustls::QuicServerConfig;
    use quinn::{AsyncUdpSocket, ConnectionError, Endpoint};
    use rustls::RootCertStore;
    use tokio::net::UdpSocket;
    use tokio::sync::mpsc;

    use super::*;
    use crate::budget::Permit;
    use crate::quic::BudgetSocket;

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
        server_offering(b"doq", window).await
    }

    /// A server like [`server`] that offers `alpn` alone.
    pub(crate) async fn server_offering(alpn: &[u8], window: Option<u32>) -> Server {
        server_storing(alpn, window, None).await
    }

    /// A server like [`server_offering`] that keeps its sessions in `sessions`, where it is given.
    async fn server_storing(
        alpn: &[u8],
        window: Option<u32>,
        sessions: Option<Arc<dyn rustls::server::StoresServerSessions>>,
    ) -> Server {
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
        tls.alpn_protocols = vec![alpn.to_vec()];
        if let Some(sessions) = sessions {
            tls.session_storage = sessions;
        }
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
        Doq::new(
            Arc::clone(TlsClients::new(roots).unwrap().quic()),
            Endpoints::default(),
        )
    }

    /// `Doq::ask` on arguments it owns, so a test can join it with the server side.
    async fn ask(
        doq: &Doq,
        address: UpstreamAddress,
        query: Vec<u8>,
        deadline: Instant,
    ) -> Result<Vec<u8>, UpstreamError> {
        doq.ask(&address, &query, deadline, &PLENTY, sent()).await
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
        let old = doq.endpoints.v4().unwrap();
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
        let new = doq.endpoints.v4().unwrap();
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
        assert!(doq.endpoints.v4().is_none(), "the endpoint did not retire");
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
        doq.endpoints.v4().unwrap()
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
            tokio::join!(doq.ask(&address, &first, soon(), &budget, sent()), serving)
        })
        .await;
        assert_eq!(answer.unwrap(), query(0));
        let old = endpoint_address(&doq);

        // A query waits on the connection, and the server never answers it.
        let waiting = tokio::spawn({
            let (doq, address, budget) = (doq.clone(), address.clone(), budget.clone());
            let shortly = Instant::now() + Duration::from_secs(1);
            async move { doq.ask(&address, &query(0), shortly, &budget, sent()).await }
        });
        let _stream = within(connection.accept_bi()).await.unwrap();

        without_port_of(&doq, old);
        let refused = doq
            .endpoints
            .endpoint(address.socket(), &budget, &doq.pool)
            .await
            .unwrap_err();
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
            tokio::join!(doq.ask(&address, &first, soon(), &budget, sent()), serving)
        })
        .await;
        assert_eq!(answer.unwrap(), query(0));
        let old = endpoint_address(&doq);
        let key = Key {
            protocol: UpstreamProtocol::Quic,
            peer: address.peer().clone(),
            name: address.server_name().cloned(),
            path: None,
            route: tadoru_core::Route::Direct,
            stamp: None,
        };
        let pooled = doq
            .pool
            .get(&key, soon(), |_| async {
                unreachable!("the connection is in the pool")
            })
            .await
            .unwrap();
        let kept = pooled.connection.connection.clone();
        doq.pool.lost(&key, pooled.generation);
        drop(pooled);

        without_port_of(&doq, old);
        assert!(
            doq.endpoints
                .endpoint(address.socket(), &budget, &doq.pool)
                .await
                .is_err()
        );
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
            peer: address.peer().clone(),
            name: address.server_name().cloned(),
            path: None,
            route: tadoru_core::Route::Direct,
            stamp: None,
        };
        let pooled = doq
            .pool
            .get(&key, soon(), |_| async {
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

    /// The ALPN token that `connection` negotiated.
    pub(crate) fn alpn_of(connection: &Connection) -> Vec<u8> {
        let data = connection.handshake_data().unwrap();
        let data = data
            .downcast::<quinn::crypto::rustls::HandshakeData>()
            .unwrap();
        data.protocol.unwrap()
    }

    /// The handle of the open connection of `address` in the pool of `doq`.
    async fn pooled(doq: &Doq, address: &UpstreamAddress) -> Connection {
        let key = Key::of(UpstreamProtocol::Quic, address, &Way::unstamped(address));
        let pooled = doq
            .pool
            .get(&key, soon(), |_| async {
                unreachable!("the connection is in the pool")
            })
            .await
            .unwrap();
        pooled.connection.connection.clone()
    }

    /// A DoQ connection negotiates the token `doq`.
    #[tokio::test]
    async fn a_doq_connection_negotiates_doq() {
        let mut server = server(None).await;
        let doq = doq(server.roots.clone());
        let serving = async {
            let connection = within(server.connections.recv()).await.unwrap();
            echo(&connection).await;
            connection
        };
        let (answer, connection) = within(async {
            tokio::join!(
                ask(&doq, address_of(server.socket), query(0), soon()),
                serving
            )
        })
        .await;
        assert_eq!(answer.unwrap(), query(0));
        assert_eq!(alpn_of(&connection), b"doq");
    }

    /// A server that does not offer `doq` fails the handshake, and the client tries nothing else.
    #[tokio::test]
    async fn a_server_without_doq_fails_the_handshake() {
        let server = server_offering(b"h3", None).await;
        let doq = doq(server.roots.clone());
        let error = within(ask(&doq, address_of(server.socket), query(0), soon()))
            .await
            .unwrap_err();
        assert_eq!(error.label(), "handshake", "{error}");
        assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
    }

    /// The client refuses a certificate that its roots do not hold, and a certificate for
    /// another name.
    #[tokio::test]
    async fn a_certificate_that_the_client_cannot_trust_is_refused() {
        let server = server(None).await;
        // Roots with one certificate of another subject, so no root can have signed the one of
        // the server.
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![NAME.to_owned()]).unwrap();
        let mut other = RootCertStore::empty();
        other
            .add(params.self_signed(&key).unwrap().der().clone())
            .unwrap();
        let error = within(ask(
            &doq(other),
            address_of(server.socket),
            query(0),
            soon(),
        ))
        .await
        .unwrap_err();
        assert_eq!(error.label(), "certificate", "unknown roots: {error}");

        let elsewhere = Upstream::quic(
            ServerName::try_from("other.example.test").unwrap(),
            [server.socket],
        );
        let address = elsewhere.addresses()[0].clone();
        let error = within(ask(&doq(server.roots.clone()), address, query(0), soon()))
            .await
            .unwrap_err();
        assert_eq!(error.label(), "certificate", "another name: {error}");
    }

    /// A verifier that counts the certificates it checks, and hands each to the WebPKI verifier.
    #[derive(Debug)]
    struct Counting {
        inner: Arc<rustls::client::WebPkiServerVerifier>,
        checked: AtomicUsize,
    }

    impl rustls::client::danger::ServerCertVerifier for Counting {
        fn verify_server_cert(
            &self,
            end_entity: &rustls::pki_types::CertificateDer<'_>,
            intermediates: &[rustls::pki_types::CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            self.checked.fetch_add(1, Ordering::SeqCst);
            self.inner.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            )
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    /// The session cache of rustls, which says when a ticket arrives.
    #[derive(Debug)]
    struct Watched {
        inner: rustls::client::ClientSessionMemoryCache,
        ticket: tokio::sync::Notify,
    }

    impl rustls::client::ClientSessionStore for Watched {
        fn set_kx_hint(&self, name: ServerName<'static>, group: rustls::NamedGroup) {
            self.inner.set_kx_hint(name, group);
        }

        fn kx_hint(&self, name: &ServerName<'_>) -> Option<rustls::NamedGroup> {
            self.inner.kx_hint(name)
        }

        fn set_tls12_session(
            &self,
            name: ServerName<'static>,
            value: rustls::client::Tls12ClientSessionValue,
        ) {
            self.inner.set_tls12_session(name, value);
        }

        fn tls12_session(
            &self,
            name: &ServerName<'_>,
        ) -> Option<rustls::client::Tls12ClientSessionValue> {
            self.inner.tls12_session(name)
        }

        fn remove_tls12_session(&self, name: &ServerName<'static>) {
            self.inner.remove_tls12_session(name);
        }

        fn insert_tls13_ticket(
            &self,
            name: ServerName<'static>,
            value: rustls::client::Tls13ClientSessionValue,
        ) {
            self.inner.insert_tls13_ticket(name, value);
            self.ticket.notify_one();
        }

        fn take_tls13_ticket(
            &self,
            name: &ServerName<'static>,
        ) -> Option<rustls::client::Tls13ClientSessionValue> {
            self.inner.take_tls13_ticket(name)
        }
    }

    /// A DoQ client on `roots` as `TlsClients` builds it, with a [`Counting`] verifier and a
    /// [`Watched`] session cache.
    fn watched(roots: RootCertStore) -> (Doq, Arc<Counting>, Arc<Watched>) {
        let provider = crate::crypto::tls_provider();
        let verifier = Arc::new(Counting {
            inner: rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::clone(&provider),
            )
            .build()
            .unwrap(),
            checked: AtomicUsize::new(0),
        });
        let store = Arc::new(Watched {
            inner: rustls::client::ClientSessionMemoryCache::new(256),
            ticket: tokio::sync::Notify::new(),
        });
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&verifier) as _)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"doq".to_vec()];
        config.resumption = rustls::client::Resumption::store(Arc::clone(&store) as _);
        let quic = QuicClientConfig::try_from(Arc::new(config)).unwrap();
        (
            Doq::new(Arc::new(quic), Endpoints::default()),
            verifier,
            store,
        )
    }

    /// Each connect takes the one client config, so a second connection resumes the session of
    /// the first with its ticket. The resumed handshake checks no certificate.
    #[tokio::test]
    async fn a_second_connection_resumes_the_session_of_the_first() {
        let mut server = server(None).await;
        let (doq, verifier, store) = watched(server.roots.clone());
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
        // The ticket comes after the handshake, so wait for it before the connection ends.
        within(store.ticket.notified()).await;
        first.close(VarInt::from_u32(0), b"");
        within(pooled(&doq, &address).await.closed()).await;

        let serving = async {
            let connection = within(server.connections.recv()).await.unwrap();
            echo(&connection).await;
            connection
        };
        let (answer, second) =
            within(async { tokio::join!(ask(&doq, address.clone(), query(0), soon()), serving) })
                .await;
        assert_eq!(answer.unwrap(), query(0));
        assert_eq!(server.accepted.load(Ordering::SeqCst), 2);
        assert_ne!(first.stable_id(), second.stable_id());
        assert!(
            first.close_reason().is_some(),
            "the first connection is open"
        );
        assert!(
            second.close_reason().is_none(),
            "the second connection closed"
        );
        assert_eq!(
            verifier.checked.load(Ordering::SeqCst),
            1,
            "the second handshake did not resume"
        );
    }

    /// DoQ and a second protocol share one endpoint and its one place in the budget. Each
    /// connection opens with the config of its own protocol: its ALPN token, and its transport,
    /// which lets the peer of the second protocol open one unidirectional stream and the DoQ peer
    /// none.
    #[tokio::test]
    async fn one_endpoint_holds_one_socket_for_two_protocols() {
        let mut doq_server = server(None).await;
        let mut other_server = server_offering(b"x-test", None).await;
        let mut roots = doq_server.roots.clone();
        roots.roots.extend(other_server.roots.roots.iter().cloned());
        let doq = doq(roots.clone());
        let mut tls = rustls::ClientConfig::builder_with_provider(crate::crypto::tls_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"x-test".to_vec()];
        let mut transport = TransportConfig::default();
        transport.max_concurrent_uni_streams(VarInt::from_u32(1));
        let mut other =
            ClientConfig::new(Arc::new(QuicClientConfig::try_from(Arc::new(tls)).unwrap()));
        other.transport_config(Arc::new(transport));
        let other_pool = Pool::<()>::default();
        let budget = SocketBudget::new(1);
        let name = ServerName::try_from(NAME).unwrap();

        let (mine, theirs) = within(async {
            tokio::join!(
                doq.endpoints
                    .connect(&doq.client, doq_server.socket, &name, &budget, &doq.pool),
                doq_server.connections.recv()
            )
        })
        .await;
        let ((doq_connection, doq_local), doq_peer) = (mine.unwrap(), theirs.unwrap());
        let (mine, theirs) = within(async {
            tokio::join!(
                doq.endpoints
                    .connect(&other, other_server.socket, &name, &budget, &other_pool),
                other_server.connections.recv()
            )
        })
        .await;
        let ((other_connection, other_local), other_peer) = (mine.unwrap(), theirs.unwrap());

        assert_eq!(alpn_of(&doq_peer), b"doq");
        assert_eq!(alpn_of(&other_peer), b"x-test");
        let one_way = tokio::time::timeout(Duration::from_millis(300), other_peer.open_uni());
        assert!(
            matches!(one_way.await, Ok(Ok(_))),
            "the peer of the second protocol could not open its stream"
        );
        let one_way = tokio::time::timeout(Duration::from_millis(300), doq_peer.open_uni());
        assert!(
            one_way.await.is_err(),
            "the DoQ peer opened a one-way stream"
        );

        // Both connections are open while the checks of the socket run.
        assert!(doq_connection.close_reason().is_none());
        assert!(other_connection.close_reason().is_none());
        assert_eq!(doq_local, other_local, "two sockets for two protocols");
        assert_eq!(doq.endpoints.v4(), Some(doq_local));
        assert!(
            budget.acquire().is_err(),
            "the two connections hold more than one place"
        );
        drop((doq_connection, other_connection, doq_peer, other_peer));
    }

    /// The session store of a test server: the cache of rustls, which says when the server
    /// issues a ticket and counts the tickets that a client hands back.
    #[derive(Debug)]
    struct Sessions {
        inner: Arc<rustls::server::ServerSessionMemoryCache>,
        issued: tokio::sync::Notify,
        found: AtomicUsize,
    }

    impl rustls::server::StoresServerSessions for Sessions {
        fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
            let stored = self.inner.put(key, value);
            self.issued.notify_one();
            stored
        }

        fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.inner.get(key)
        }

        fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
            let taken = self.inner.take(key);
            if taken.is_some() {
                self.found.fetch_add(1, Ordering::SeqCst);
            }
            taken
        }

        fn can_cache(&self) -> bool {
            self.inner.can_cache()
        }
    }

    /// The DoQ client of `TlsClients` keeps the ticket of its first connection, and its second
    /// connection hands it back to the server. The test above shows that such a ticket resumes.
    #[tokio::test]
    async fn the_doq_client_of_tls_clients_hands_its_ticket_back() {
        let sessions = Arc::new(Sessions {
            inner: rustls::server::ServerSessionMemoryCache::new(256),
            issued: tokio::sync::Notify::new(),
            found: AtomicUsize::new(0),
        });
        let mut server = server_storing(b"doq", None, Some(Arc::clone(&sessions) as _)).await;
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
        within(sessions.issued.notified()).await;
        // One more answer on the connection, which comes after the ticket.
        let (answer, _) = within(async {
            tokio::join!(ask(&doq, address.clone(), query(0), soon()), echo(&first))
        })
        .await;
        assert_eq!(answer.unwrap(), query(0));
        assert_eq!(sessions.found.load(Ordering::SeqCst), 0);
        first.close(VarInt::from_u32(0), b"");
        within(pooled(&doq, &address).await.closed()).await;

        let serving = async {
            let connection = within(server.connections.recv()).await.unwrap();
            echo(&connection).await;
            connection
        };
        let (answer, _second) =
            within(async { tokio::join!(ask(&doq, address.clone(), query(0), soon()), serving) })
                .await;
        assert_eq!(answer.unwrap(), query(0));
        assert_eq!(server.accepted.load(Ordering::SeqCst), 2);
        assert_eq!(
            sessions.found.load(Ordering::SeqCst),
            1,
            "the second connection did not hand the ticket back"
        );
    }

    /// `Doq::set_rules` gives the rules to its pool under the lock of the endpoints, so no
    /// connect sees the endpoints of the new rules with the pool of the old ones.
    #[tokio::test]
    async fn the_pool_takes_new_rules_under_the_lock_of_the_endpoints() {
        let doq = doq(RootCertStore::empty());
        let probe = SocketAddr::from(([127, 0, 0, 1], 53));
        let seen = Arc::new(Mutex::new(None));
        doq.endpoints.after_pools({
            let (endpoints, pool, seen) =
                (doq.endpoints.clone(), doq.pool.clone(), Arc::clone(&seen));
            move || {
                *seen.lock().unwrap() = Some((endpoints.is_locked(), pool.rules().allows(probe)));
            }
        });
        doq.set_rules(crate::connections::Outbound {
            ports: crate::ports::PortSet::excluding(std::slice::from_ref(&(53..=53))).map(Arc::new),
            sources: Vec::new(),
        });
        assert_eq!(
            *seen.lock().unwrap(),
            Some((true, false)),
            "(the endpoints locked, the pool allows the old port)"
        );
    }
}
