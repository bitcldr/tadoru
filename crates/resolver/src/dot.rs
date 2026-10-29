//! DNS over TLS to an upstream (RFC 7858): one TLS stream per key, shared by every query.
//!
//! A query does not wait for the answer of the query before it. Each query takes an ID that no
//! other waiting query holds, and a reader task hands each answer to the query of its ID (RFC 7858
//! section 3.3). Only a writer task writes to the stream, and it writes each frame whole. The
//! pool of `connections.rs` holds the connection, so the handshake happens once per key, and a
//! second connection resumes the TLS session of the first
//! (`08-encrypted-transports/04-encrypted-forwarders.md`).
//!
//! This module works on the bytes of a message. The caller writes the query and reads the answer,
//! with the same checks that a TCP answer passes.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use dns_proto::{Header, ProtoError};
use metrics::counter;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use crate::UpstreamError;
use crate::allowance::BoundStep;
use crate::budget::SocketBudget;
use crate::client::{SendPermit, Sends};
use crate::client::{connect, socket_error};
use crate::connections::{
    Budgeted, CONNECT_LIMIT, Key, OpenConnection, Outbound, Pool, SWEEP_EVERY, handshake_error,
};
use crate::telemetry::UPSTREAM_HANDSHAKES;
use crate::upstream::{UpstreamAddress, UpstreamProtocol};

/// How many queries one connection holds at once. Past this, a query fails with `Busy` and the
/// retry moves on, as the socket budget refuses rather than queues.
pub(crate) const MOST_PENDING: usize = 100;

/// How many abandoned entries make a connection drain. A server that stops answering then costs
/// at most this many slots before the pool replaces the connection.
pub(crate) const DRAIN_AT: usize = 16;

/// An answer, with the ID that its query went out with. The caller reads the answer against it.
#[derive(Debug)]
pub(crate) struct Answer {
    pub(crate) id: u16,
    pub(crate) bytes: Vec<u8>,
}

/// DNS over TLS to every upstream: the TLS client, and the pool of its connections.
#[derive(Clone)]
pub(crate) struct Dot {
    tls: TlsConnector,
    pool: Pool<DotConnection>,
}

impl Dot {
    /// DNS over TLS on `client`, the DoT client of `TlsClients`. This starts the task that
    /// closes idle connections, so it needs a tokio runtime.
    pub(crate) fn new(client: Arc<ClientConfig>) -> Self {
        let pool = Pool::default();
        pool.sweep_every(SWEEP_EVERY);
        Self {
            tls: TlsConnector::from(client),
            pool,
        }
    }

    /// Put the outbound rules of a revision in force for the next connect.
    ///
    /// A connection that breaks the rules drains: the pool forgets it, so it takes no new query,
    /// and it closes once the last query on it drops its handle.
    pub(crate) fn set_rules(&self, rules: Outbound) {
        drop(self.pool.set_rules(rules));
    }

    /// Whether this and `other` share one pool of connections.
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        self.pool.same_as(&other.pool)
    }

    /// Whether `address` has an open connection, so a query to it takes no new socket.
    pub(crate) fn is_open(&self, address: &UpstreamAddress) -> bool {
        self.pool.is_open(&Key::of(UpstreamProtocol::Tls, address))
    }

    /// Send `query`, a whole DNS message, to `address`, and wait for its answer until `deadline`.
    /// The ID of `query` does not matter, because the connection writes its own. The write of its
    /// frame can take `write_limit`, which is `upstream_timeout_ms`. The limit travels with each
    /// frame rather than with the connection, because the pool outlives a revision that changes
    /// it.
    ///
    /// The server can close a connection at any time. A query that loses a connection which
    /// answered before goes again once, on a new connection, so a server that closes an idle
    /// connection costs no failed query. A query that loses a new connection fails. A query that
    /// finds its connection closed or draining sent nothing, and it moves to a new connection once.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn ask(
        &self,
        address: &UpstreamAddress,
        query: &[u8],
        deadline: Instant,
        write_limit: Duration,
        budget: &SocketBudget,
        sends: &Sends,
        resend: bool,
    ) -> Result<Answer, UpstreamError> {
        let target = address.socket();
        // A message is at least a header, and the length prefix holds 65535 bytes at most.
        let length = match u16::try_from(query.len()) {
            Ok(length) if usize::from(length) >= Header::LEN => length,
            Ok(_) => {
                return Err(UpstreamError::Unparsable {
                    address: target,
                    source: ProtoError::UnexpectedEnd {
                        offset: 0,
                        needed: Header::LEN,
                        available: query.len(),
                    },
                });
            }
            Err(_) => {
                return Err(UpstreamError::Unparsable {
                    address: target,
                    source: ProtoError::MessageTooLong { len: query.len() },
                });
            }
        };
        let Some(name) = address.server_name() else {
            // `Upstream::tls` takes a name, so no TLS address lacks one.
            return Err(UpstreamError::no_transport(UpstreamProtocol::Tls));
        };
        let key = Key::of(UpstreamProtocol::Tls, address);
        // Taken before anything is set up, so a connection that fails holds the query until the
        // attempt ends, and an exchange dropped while it waits, such as the loser of a hedge, gives
        // it back. The allowance of the address can have none left, and then nothing is asked
        // (RFC 9520 section 3.1).
        let mut first = sends
            .take(UpstreamProtocol::Tls, BoundStep::Initial)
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
                        open(
                            self.tls.clone(),
                            target,
                            name.clone(),
                            self.pool.clone(),
                            budget.clone(),
                        )
                    })
                    .await
                    .map_err(|error| error.upstream(target))?;
                // The connection keeps the permit only where the bytes begin to leave.
                let permit = match again.as_mut() {
                    Some(permit) => permit,
                    None => &mut first,
                };
                match pooled
                    .connection
                    .ask(query, length, write_limit, permit)
                    .await
                {
                    Ok(answer) => return Ok(answer),
                    Err(Refusal::Busy) => {
                        return Err(UpstreamError::Busy { address: target });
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
                        // left (`MAX_TRANSMISSIONS` of `resolution.rs`). A frame that never left
                        // goes again on its own permit, and one that left takes a second.
                        if served && resend && !resent {
                            resent = true;
                            if first.sent() {
                                again = Some(sends.take_resend(UpstreamProtocol::Tls, target)?);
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
}

/// Connect to `target`, make the TLS handshake for `name`, and start the two tasks of the stream.
/// The socket binds under the outbound rules of `pool`, which the pool checks again once this ends.
async fn open(
    tls: TlsConnector,
    target: SocketAddr,
    name: ServerName<'static>,
    pool: Pool<DotConnection>,
    budget: SocketBudget,
) -> Result<(DotConnection, SocketAddr), UpstreamError> {
    // The connection holds this place in the budget for as long as its socket lives.
    let permit = budget.acquire()?;
    let rules = pool.rules();
    let stream = connect(target, rules.local())
        .await
        .map_err(|error| socket_error(target, error))?;
    let local = stream
        .local_addr()
        .map_err(|error| socket_error(target, error))?;
    // Each frame goes out in one write, so Nagle's wait for more bytes only delays it.
    let _ = stream.set_nodelay(true);
    let stream = tls
        .connect(name, stream)
        .await
        .map_err(|error| handshake_error(target, error))?;
    let resumed = stream.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
    counter!(
        UPSTREAM_HANDSHAKES,
        "protocol" => UpstreamProtocol::Tls.label(),
        "resumed" => if resumed { "true" } else { "false" },
    )
    .increment(1);
    Ok((DotConnection::start(Budgeted::new(stream, permit)), local))
}

/// Why a query on an open connection got no answer.
#[derive(Debug)]
enum Refusal {
    /// The connection holds [`MOST_PENDING`] queries.
    Busy,
    /// The connection closed or drains, and nothing went out on it.
    Closed,
    /// The connection closed before the answer. `served` says whether it answered a query before
    /// this one, which makes a send on a new connection worth its cost.
    Lost { served: bool },
}

/// One frame for the writer: the length prefix and the message, with the ID of `entry`, and how
/// long its write can take.
struct Frame {
    id: u16,
    entry: u64,
    bytes: Vec<u8>,
    limit: Duration,
}

/// A query that waits on the connection.
///
/// A query that stops waiting before the writer takes its frame leaves, and its ID is free at once.
/// One that stops after it leaves its entry abandoned: the ID stays taken until the answer arrives
/// or the connection closes. A late answer then finds the abandoned entry, so it never reaches a
/// newer query that drew the same ID for the same question.
struct Entry {
    /// Tells this entry apart from a later one with the same ID, so the writer never sends the
    /// frame of a query that stopped waiting.
    number: u64,
    /// The writer took the frame. It sets this under the lock of the map, before the write.
    written: bool,
    /// Where the answer goes, or `None` once the query stopped waiting after the write.
    answer: Option<oneshot::Sender<Vec<u8>>>,
}

/// The queries that wait on one connection, by ID.
#[derive(Default)]
struct Waiting {
    entries: HashMap<u16, Entry>,
    next: u64,
    /// The stream closed or failed. Each waiting query got `Lost`, and no new one gets in.
    closed: bool,
    /// The connection held [`DRAIN_AT`] abandoned entries. It takes no new query, and it closes
    /// once no query waits on it.
    draining: bool,
    /// The connection delivered an answer. The reader sets it before the caller checks the
    /// message, so a peer that sends a bad frame wins one more send of a query at most. That peer
    /// is the upstream whose certificate passed, and the bound on sends per address holds the
    /// cost.
    served: bool,
}

impl Waiting {
    /// Whether a draining connection has no query left that waits on it, so it can close.
    fn drained(&self) -> bool {
        self.draining && self.entries.values().all(|entry| entry.answer.is_none())
    }
}

/// What the queries, the writer and the reader of one connection share.
#[derive(Default)]
struct Shared {
    waiting: Mutex<Waiting>,
    /// Tells the writer to close the stream.
    stop: Notify,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Waiting> {
        match self.waiting.lock() {
            Ok(waiting) => waiting,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Fail every waiting query, let no new one in, and tell the writer to close the stream. A
    /// dropped sender ends the wait of its query. The entries stay, so a query that leaves still
    /// reads whether its frame went out. A close once cleared them, and a frame that never left
    /// its queue was then counted as sent. Found by review.
    ///
    /// An abandoned entry has no query to read it, so it goes now. Each other entry goes when its
    /// query leaves. Review found abandoned entries kept until the connection dropped. The reader
    /// and the writer both close, so a second close finds every entry without its sender, and
    /// leaves them to their queries.
    fn close(&self, waiting: &mut Waiting) {
        if !waiting.closed {
            waiting.closed = true;
            waiting
                .entries
                .retain(|_, entry| entry.answer.take().is_some());
        }
        self.stop.notify_one();
    }
}

/// One TLS stream to one upstream, shared by every query for its key. A clone is another handle.
/// The stream closes once the last handle drops.
#[derive(Clone)]
pub(crate) struct DotConnection {
    inner: Arc<Handle>,
}

struct Handle {
    frames: mpsc::Sender<Frame>,
    shared: Arc<Shared>,
    _open: OpenConnection,
}

impl DotConnection {
    /// Start the writer task and the reader task of `stream`.
    ///
    /// The writer ends once every handle dropped, or once the connection closes, and it stops
    /// the reader then. So the stream closes when the writer ends.
    fn start<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (read, write) = tokio::io::split(stream);
        let shared = Arc::new(Shared::default());
        // The channel holds as many frames as the map holds queries.
        let (frames, queued) = mpsc::channel(MOST_PENDING);
        let reader = tokio::spawn(read_answers(read, Arc::clone(&shared))).abort_handle();
        tokio::spawn(write_frames(write, queued, Arc::clone(&shared), reader));
        Self {
            inner: Arc::new(Handle {
                frames,
                shared,
                _open: OpenConnection::new(UpstreamProtocol::Tls),
            }),
        }
    }

    /// Send `query`, of `length` bytes, on this connection and wait for its answer, with no
    /// deadline. The caller holds the deadline. The write of its frame can take `write_limit`. A
    /// query that stops waiting takes its entry out.
    async fn ask(
        &self,
        query: &[u8],
        length: u16,
        write_limit: Duration,
        permit: &mut SendPermit<'_>,
    ) -> Result<Answer, Refusal> {
        let (answer, waiting) = oneshot::channel();
        let (id, number, served) = {
            let mut waiting = self.inner.shared.lock();
            if waiting.closed || waiting.draining {
                return Err(Refusal::Closed);
            }
            if waiting.entries.len() >= MOST_PENDING {
                return Err(Refusal::Busy);
            }
            // At most 100 of 65536 IDs are taken, so a draw finds a free one at once.
            let id = loop {
                let id = crate::client::transaction_id();
                if !waiting.entries.contains_key(&id) {
                    break id;
                }
            };
            let number = waiting.next;
            waiting.next += 1;
            waiting.entries.insert(
                id,
                Entry {
                    number,
                    written: false,
                    answer: Some(answer),
                },
            );
            (id, number, waiting.served)
        };
        let entry = Leaving {
            shared: &self.inner.shared,
            id,
            number,
            permit,
        };

        // The length prefix and the message in one buffer, so they leave in one write. The
        // message keeps its length, with this ID in its first two bytes.
        let mut bytes = Vec::with_capacity(query.len() + 2);
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&id.to_be_bytes());
        bytes.extend_from_slice(query.get(2..).unwrap_or_default());
        let frame = Frame {
            id,
            entry: number,
            bytes,
            limit: write_limit,
        };
        match self.inner.frames.try_send(frame) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => return Err(Refusal::Busy),
            Err(mpsc::error::TrySendError::Closed(_)) => return Err(Refusal::Closed),
        }
        let answer = waiting.await;
        drop(entry);
        match answer {
            Ok(bytes) => Ok(Answer { id, bytes }),
            Err(_closed) => Err(Refusal::Lost { served }),
        }
    }
}

/// Takes the entry of a query out of the map when the query stops waiting, or leaves it abandoned
/// where the writer took its frame, unless the reader or a close took it first.
///
/// The entry that makes [`DRAIN_AT`] abandoned starts the drain, and the last query to leave a
/// draining connection closes it.
///
/// It holds the permit of the query too. The query stays counted where the writer took its frame,
/// or where the reader took the entry with an answer. A frame that never left its queue, a close
/// before the writer took it included, leaves the permit to its attempt, which gives back the
/// allowance. Found by review.
struct Leaving<'a, 'p, 's> {
    shared: &'a Shared,
    id: u16,
    number: u64,
    permit: &'p mut SendPermit<'s>,
}

impl Drop for Leaving<'_, '_, '_> {
    fn drop(&mut self) {
        let mut waiting = self.shared.lock();
        let closed = waiting.closed;
        let Some(entry) = waiting
            .entries
            .get_mut(&self.id)
            .filter(|entry| entry.number == self.number)
        else {
            // The reader took the entry with its answer, which only a frame that left gets. A
            // close leaves the entry, so it never ends up here.
            self.permit.mark_sent();
            return;
        };
        if entry.written {
            self.permit.mark_sent();
        }
        // A closed connection reads no answer, so the entry of a query that leaves it goes.
        if entry.written && !closed {
            entry.answer = None;
            let abandoned = waiting
                .entries
                .values()
                .filter(|entry| entry.answer.is_none())
                .count();
            if abandoned >= DRAIN_AT {
                waiting.draining = true;
            }
        } else {
            waiting.entries.remove(&self.id);
        }
        if waiting.drained() {
            self.shared.close(&mut waiting);
        }
    }
}

/// The writer task: write each frame whose query still waits, until every handle dropped or the
/// connection closes. Then send close_notify and stop the reader, so the stream closes.
///
/// A write is `write_all` and then `flush`, under the one limit that its frame carries. `write_all` can
/// return while the bytes still wait in the TLS layer, so a limit on it alone misses a peer that
/// stopped reading. A write past the limit closes the connection, and every query on it fails.
/// That close, a failed write, and a close in the middle of a write send no close_notify, because
/// the stream does not take the bytes it already holds.
async fn write_frames<S: AsyncWrite>(
    mut stream: WriteHalf<S>,
    mut frames: mpsc::Receiver<Frame>,
    shared: Arc<Shared>,
    reader: tokio::task::AbortHandle,
) {
    loop {
        let frame = tokio::select! {
            biased;
            () = shared.stop.notified() => break,
            frame = frames.recv() => match frame {
                Some(frame) => frame,
                None => break,
            },
        };
        // The check and the mark under one lock, so a query that stops waiting sees either a
        // frame it can still take back or one that goes out.
        // A closed connection keeps its entries, and sends none of their frames.
        let wanted = {
            let mut waiting = shared.lock();
            let closed = waiting.closed;
            match waiting.entries.get_mut(&frame.id) {
                Some(entry) if !closed && entry.number == frame.entry => {
                    entry.written = true;
                    true
                }
                _ => false,
            }
        };
        if !wanted {
            continue;
        }
        let written = async {
            stream.write_all(&frame.bytes).await?;
            stream.flush().await
        };
        // A close in the middle of a write, such as the reader that saw the stream end, stops
        // the write rather than wait for the limit.
        let written = tokio::select! {
            biased;
            () = shared.stop.notified() => None,
            written = tokio::time::timeout(frame.limit, written) => Some(written),
        };
        if !matches!(written, Some(Ok(Ok(())))) {
            shared.close(&mut shared.lock());
            reader.abort();
            return;
        }
    }
    shared.close(&mut shared.lock());
    // close_notify, under a limit, because a peer that stops reading must not hold the task.
    let _ = tokio::time::timeout(CONNECT_LIMIT, stream.shutdown()).await;
    reader.abort();
}

/// The reader task: hand each answer to the query of its ID, until the stream ends.
async fn read_answers<S: AsyncRead>(mut stream: ReadHalf<S>, shared: Arc<Shared>) {
    loop {
        let mut prefix = [0u8; 2];
        if stream.read_exact(&mut prefix).await.is_err() {
            break;
        }
        let mut bytes = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        if stream.read_exact(&mut bytes).await.is_err() {
            break;
        }
        // A frame too short for an ID is no answer, and the stream goes on.
        let Some(id) = bytes.first_chunk::<2>().map(|id| u16::from_be_bytes(*id)) else {
            continue;
        };
        let mut waiting = shared.lock();
        // An answer for an abandoned entry frees its ID and goes nowhere. One for an ID that no
        // entry holds is dropped.
        if let Some(entry) = waiting.entries.remove(&id) {
            waiting.served = true;
            if let Some(answer) = entry.answer {
                let _ = answer.send(bytes);
            }
        }
        if waiting.drained() {
            shared.close(&mut waiting);
        }
    }
    shared.close(&mut shared.lock());
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use std::time::Duration;

    use rustls::RootCertStore;
    use tokio::io::DuplexStream;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::server::TlsStream as ServerStream;

    use super::*;

    /// A count of its own for each query of a test, so no test spends from another's allowance.
    /// Leaked, because a query can outlive the statement that asked it, and a test is short.
    fn sent() -> &'static crate::client::Sends {
        Box::leak(Box::new(crate::client::Sends::default()))
    }
    use crate::TlsClients;
    use crate::upstream::Upstream;

    pub(crate) const NAME: &str = "dns.example.test";

    /// The write limit of the tests, the default of `upstream_timeout_ms`.
    const LIMIT: Duration = Duration::from_secs(2);

    /// A DoT server on loopback. Each connection it accepts, after the handshake, arrives on
    /// `streams`, and the test answers on it by hand.
    pub(crate) struct Peer {
        pub(crate) address: UpstreamAddress,
        pub(crate) roots: RootCertStore,
        pub(crate) streams: mpsc::UnboundedReceiver<ServerStream<TcpStream>>,
        /// Every TCP connection it accepted, with a handshake or without one.
        pub(crate) accepted: Arc<std::sync::atomic::AtomicUsize>,
        /// The task that accepts. Abort it, and await it, and the next connect is refused.
        pub(crate) accepting: tokio::task::JoinHandle<()>,
    }

    /// A server whose certificate holds `holds`. The client asks for [`NAME`] and trusts that
    /// certificate as a root.
    pub(crate) async fn peer(holds: &str) -> Peer {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![holds.to_owned()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let certificate = params.self_signed(&key).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.der().clone()).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(crate::crypto::tls_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        peer_with(config, roots).await
    }

    /// A DoT server on loopback that serves `config`, for a client that trusts `roots`.
    async fn peer_with(mut config: rustls::ServerConfig, roots: RootCertStore) -> Peer {
        config.alpn_protocols = vec![b"dot".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = listener.local_addr().unwrap();
        let (sender, streams) = mpsc::unbounded_channel();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counting = Arc::clone(&accepted);
        let accepting = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counting.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // A refused handshake ends here, and the next connection is served.
                if let Ok(stream) = acceptor.accept(stream).await {
                    let _ = sender.send(stream);
                }
            }
        });
        let name = ServerName::try_from(NAME).unwrap();
        let upstream = Upstream::tls(name, [socket]);
        Peer {
            address: upstream.addresses()[0].clone(),
            roots,
            streams,
            accepted,
            accepting,
        }
    }

    /// The key of the pool for `address`, as `Dot::ask` makes it.
    fn key(address: &UpstreamAddress) -> Key {
        Key {
            protocol: UpstreamProtocol::Tls,
            socket: address.socket(),
            name: address.server_name().cloned(),
            path: None,
        }
    }

    /// A DoT test server that answers every query with one A record, and the upstream that asks
    /// it.
    pub(crate) async fn answering() -> (Peer, Upstream) {
        answering_after(Duration::ZERO).await
    }

    /// The same, where each answer waits `delay` first.
    pub(crate) async fn answering_after(delay: Duration) -> (Peer, Upstream) {
        answers(peer(NAME).await, delay)
    }

    /// A DoT server that presents a certificate for another name until `fixed` is set, and then
    /// one for [`NAME`]. It answers as [`answering_after`] does, after `delay`.
    pub(crate) async fn switching(
        fixed: Arc<std::sync::atomic::AtomicBool>,
        delay: Duration,
    ) -> (Peer, Upstream) {
        #[derive(Debug)]
        struct Switching {
            fixed: Arc<std::sync::atomic::AtomicBool>,
            good: Arc<rustls::sign::CertifiedKey>,
            other: Arc<rustls::sign::CertifiedKey>,
        }
        impl rustls::server::ResolvesServerCert for Switching {
            fn resolve(
                &self,
                _: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(Arc::clone(
                    if self.fixed.load(std::sync::atomic::Ordering::SeqCst) {
                        &self.good
                    } else {
                        &self.other
                    },
                ))
            }
        }
        let provider = crate::crypto::tls_provider();
        let mut roots = RootCertStore::empty();
        let mut certified = |holds: &str| {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(vec![holds.to_owned()]).unwrap();
            params.distinguished_name = rcgen::DistinguishedName::new();
            let certificate = params.self_signed(&key).unwrap();
            roots.add(certificate.der().clone()).unwrap();
            let signing = provider
                .key_provider
                .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(
                    key.serialize_der().into(),
                ))
                .unwrap();
            Arc::new(rustls::sign::CertifiedKey::new(
                vec![certificate.der().clone()],
                signing,
            ))
        };
        let good = certified(NAME);
        let other = certified("other.example.test");
        let config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Switching { fixed, good, other }));
        answers(peer_with(config, roots).await, delay)
    }

    /// Answer each query on the connections of `peer` with one A record, after `delay`.
    fn answers(mut peer: Peer, delay: Duration) -> (Peer, Upstream) {
        let mut streams = std::mem::replace(&mut peer.streams, mpsc::unbounded_channel().1);
        tokio::spawn(async move {
            while let Some(mut stream) = streams.recv().await {
                tokio::spawn(async move {
                    while let Some(frame) = read_frame(&mut stream).await {
                        tokio::time::sleep(delay).await;
                        let query = dns_proto::Message::parse(&frame).unwrap();
                        let mut response =
                            dns_proto::Message::response_to(&query, 1232).into_owned();
                        response.answers.push(dns_proto::Record::new(
                            query.questions[0].name.clone().into_owned(),
                            dns_proto::Class::IN,
                            dns_proto::Ttl::new(300).unwrap(),
                            dns_proto::RData::A([192, 0, 2, 1].into()),
                        ));
                        let mut reply = Vec::new();
                        response.write(&mut reply).unwrap();
                        write_frame(&mut stream, &reply).await;
                    }
                });
            }
        });
        let upstream = Upstream::tls(
            peer.address.server_name().cloned().unwrap(),
            [peer.address.socket()],
        );
        (peer, upstream)
    }

    fn dot(roots: RootCertStore) -> Dot {
        Dot::new(Arc::clone(TlsClients::new(roots).unwrap().dot()))
    }

    /// A query for `q<n>.example. A`, with ID 0. The connection writes its own.
    fn query(n: u8) -> Vec<u8> {
        let mut bytes = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        let label = format!("q{n}");
        bytes.push(u8::try_from(label.len()).unwrap());
        bytes.extend_from_slice(label.as_bytes());
        bytes.extend_from_slice(b"\x07example\x00\x00\x01\x00\x01");
        bytes
    }

    pub(crate) async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
        let mut prefix = [0u8; 2];
        stream.read_exact(&mut prefix).await.ok()?;
        let mut bytes = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        stream.read_exact(&mut bytes).await.ok()?;
        Some(bytes)
    }

    /// Send `bytes` back as the answer. The test server echoes each query.
    pub(crate) async fn write_frame<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) {
        let length = u16::try_from(bytes.len()).unwrap();
        stream.write_all(&length.to_be_bytes()).await.unwrap();
        stream.write_all(bytes).await.unwrap();
        stream.flush().await.unwrap();
    }

    /// `running`, under a limit, so a test that waits on a server which never hears from the
    /// client fails rather than hangs.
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

    /// The answer is the echo of `query`, under the ID the connection gave it.
    fn assert_echo(answer: &Answer, query: &[u8]) {
        assert_eq!(answer.bytes[..2], answer.id.to_be_bytes());
        assert_eq!(answer.bytes[2..], query[2..]);
    }

    /// Ten queries go out on one connection without a wait for each answer. The server holds the
    /// query that arrives first and answers the other nine before it, and each query gets its own
    /// answer.
    #[tokio::test]
    async fn ten_queries_share_one_connection_and_a_slow_one_holds_none() {
        let mut peer = peer(NAME).await;
        let dot = dot(peer.roots.clone());
        let mut asking = tokio::task::JoinSet::new();
        for n in 0..10 {
            let dot = dot.clone();
            let address = peer.address.clone();
            asking.spawn(async move {
                let query = query(n);
                (
                    dot.ask(&address, &query, soon(), LIMIT, &PLENTY, sent(), true)
                        .await,
                    query,
                )
            });
        }
        let mut stream = within(peer.streams.recv()).await.unwrap();
        let mut frames = Vec::new();
        for _ in 0..10 {
            frames.push(read_frame(&mut stream).await.unwrap());
        }
        let mut ids: Vec<_> = frames.iter().map(|frame| [frame[0], frame[1]]).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 10, "two queries in flight shared an ID");
        for frame in frames.iter().skip(1).chain(frames.first()) {
            write_frame(&mut stream, frame).await;
        }
        let mut answered = 0;
        while let Some(joined) = asking.join_next().await {
            let (answer, query) = joined.unwrap();
            assert_echo(&answer.unwrap(), &query);
            answered += 1;
        }
        assert_eq!(answered, 10);
        assert!(
            peer.streams.try_recv().is_err(),
            "a query opened a second connection"
        );
    }

    /// A second connection to the same server resumes the TLS session of the first, and the
    /// handshake counter says so.
    #[tokio::test]
    async fn a_second_connection_resumes() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        // A runtime of one thread, so every task of the test sees this recorder.
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let mut peer = peer(NAME).await;
        // Two pools on one client: each connects once, and the session cache is the client's.
        let client = Arc::clone(TlsClients::new(peer.roots.clone()).unwrap().dot());
        for dot in [Dot::new(Arc::clone(&client)), Dot::new(client)] {
            let query = query(1);
            let asking = dot.ask(&peer.address, &query, soon(), LIMIT, &PLENTY, sent(), true);
            let serving = async {
                let mut stream = peer.streams.recv().await.unwrap();
                let frame = read_frame(&mut stream).await.unwrap();
                write_frame(&mut stream, &frame).await;
                stream
            };
            let (answer, _stream) = within(async { tokio::join!(asking, serving) }).await;
            assert_echo(&answer.unwrap(), &query);
        }
        let rendered = handle.render();
        let count = |resumed: &str| {
            rendered
                .lines()
                .find(|line| {
                    line.starts_with(UPSTREAM_HANDSHAKES)
                        && line.contains(r#"protocol="tls""#)
                        && line.contains(&format!(r#"resumed="{resumed}""#))
                })
                .and_then(|line| line.rsplit(' ').next())
                .map(str::to_owned)
        };
        assert_eq!(count("false").as_deref(), Some("1"), "{rendered}");
        assert_eq!(count("true").as_deref(), Some("1"), "{rendered}");
    }

    /// A certificate for another name fails with `Certificate`, and the next query fails at once
    /// with `Down`, with no second handshake.
    #[tokio::test]
    async fn a_certificate_for_another_name_is_refused() {
        let mut peer = peer("other.example.test").await;
        let dot = dot(peer.roots.clone());
        let error = dot
            .ask(
                &peer.address,
                &query(1),
                soon(),
                LIMIT,
                &PLENTY,
                sent(),
                true,
            )
            .await
            .unwrap_err();
        assert_eq!(error.label(), "certificate", "{error}");
        let error = dot
            .ask(
                &peer.address,
                &query(2),
                soon(),
                LIMIT,
                &PLENTY,
                sent(),
                true,
            )
            .await
            .unwrap_err();
        assert_eq!(error.label(), "down", "{error}");
        assert!(
            peer.streams.try_recv().is_err(),
            "the server finished a handshake"
        );
    }

    /// A server that closes a connection after it answered costs the next query nothing: the
    /// query goes again on a new connection.
    #[tokio::test]
    async fn a_server_that_closes_an_idle_connection_costs_no_query() {
        let mut peer = peer(NAME).await;
        let dot = dot(peer.roots.clone());
        let serving = async {
            let mut stream = peer.streams.recv().await.unwrap();
            let frame = read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &frame).await;
            stream
        };
        let first = query(1);
        let (answer, mut stream) = within(async {
            tokio::join!(
                dot.ask(&peer.address, &first, soon(), LIMIT, &PLENTY, sent(), true),
                serving
            )
        })
        .await;
        assert_echo(&answer.unwrap(), &first);
        stream.shutdown().await.unwrap();
        drop(stream);
        // The client sees the close before the next query, as it does when a server closed an
        // idle connection long ago. The pool still holds the connection.
        let connection = dot
            .pool
            .get(&key(&peer.address), soon(), || async {
                unreachable!("the connection is in the pool")
            })
            .await
            .unwrap()
            .connection;
        within(async {
            while !connection.inner.shared.lock().closed {
                tokio::task::yield_now().await;
            }
        })
        .await;
        drop(connection);

        let second = query(2);
        let serving = async {
            let mut stream = peer.streams.recv().await.unwrap();
            let frame = read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &frame).await;
            stream
        };
        let (answer, _stream) = within(async {
            tokio::join!(
                dot.ask(&peer.address, &second, soon(), LIMIT, &PLENTY, sent(), true),
                serving
            )
        })
        .await;
        assert_echo(&answer.unwrap(), &second);
    }

    /// A connection that closes before its first answer fails the query with `ConnectionLost`,
    /// with no second send. Only a connection that answered before earns one.
    #[tokio::test]
    async fn a_new_connection_that_closes_fails_the_query() {
        let mut peer = peer(NAME).await;
        let dot = dot(peer.roots.clone());
        let serving = async {
            let mut stream = peer.streams.recv().await.unwrap();
            read_frame(&mut stream).await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let first = query(1);
        let (answer, ()) = within(async {
            tokio::join!(
                dot.ask(&peer.address, &first, soon(), LIMIT, &PLENTY, sent(), true),
                serving
            )
        })
        .await;
        // A second send would wait on a connection that nobody answers, and end with `timeout`.
        assert_eq!(answer.unwrap_err().label(), "connection_lost");
    }

    /// A query that times out after its write leaves its entry abandoned. The ID stays taken until
    /// the late answer arrives, and that answer then frees it and reaches nobody.
    #[tokio::test]
    async fn a_written_query_keeps_its_id_until_the_late_answer() {
        let mut peer = peer(NAME).await;
        let dot = dot(peer.roots.clone());
        let first = query(1);
        let serving = async {
            let mut stream = peer.streams.recv().await.unwrap();
            let frame = read_frame(&mut stream).await.unwrap();
            (stream, frame)
        };
        let shortly = Instant::now() + Duration::from_millis(500);
        let (answer, (mut stream, frame)) = within(async {
            tokio::join!(
                dot.ask(&peer.address, &first, shortly, LIMIT, &PLENTY, sent(), true),
                serving
            )
        })
        .await;
        assert_eq!(answer.unwrap_err().label(), "timeout");

        let connection = dot
            .pool
            .get(&key(&peer.address), soon(), || async {
                unreachable!("the connection is in the pool")
            })
            .await
            .unwrap()
            .connection;
        let id = u16::from_be_bytes([frame[0], frame[1]]);
        let abandoned = |connection: &DotConnection| {
            connection
                .inner
                .shared
                .lock()
                .entries
                .get(&id)
                .is_some_and(|entry| entry.written && entry.answer.is_none())
        };
        assert!(abandoned(&connection), "the ID went free after its write");

        write_frame(&mut stream, &frame).await;
        within(async {
            while abandoned(&connection) {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(connection.inner.shared.lock().entries.is_empty());

        // The connection serves the next query as before.
        let second = query(2);
        let serving = async {
            let frame = read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &frame).await;
        };
        let (answer, ()) = within(async {
            tokio::join!(
                dot.ask(&peer.address, &second, soon(), LIMIT, &PLENTY, sent(), true),
                serving
            )
        })
        .await;
        assert_echo(&answer.unwrap(), &second);
    }

    /// A connection holds 100 waiting queries, and the next one fails with `Busy` at once.
    #[tokio::test]
    async fn the_hundred_and_first_query_is_busy() {
        let mut peer = peer(NAME).await;
        let dot = dot(peer.roots.clone());
        let mut asking = tokio::task::JoinSet::new();
        for _ in 0..MOST_PENDING {
            let dot = dot.clone();
            let address = peer.address.clone();
            asking.spawn(async move {
                dot.ask(&address, &query(1), soon(), LIMIT, &PLENTY, sent(), true)
                    .await
            });
        }
        let mut stream = within(peer.streams.recv()).await.unwrap();
        for _ in 0..MOST_PENDING {
            read_frame(&mut stream).await.unwrap();
        }
        let error = dot
            .ask(
                &peer.address,
                &query(2),
                soon(),
                LIMIT,
                &PLENTY,
                sent(),
                true,
            )
            .await
            .unwrap_err();
        assert_eq!(error.label(), "busy", "{error}");
        asking.abort_all();
    }

    /// A connection over an in-memory pipe that holds `buffer` bytes, and the end of the peer.
    fn piped(buffer: usize) -> (DotConnection, DuplexStream) {
        let (client, server) = tokio::io::duplex(buffer);
        (DotConnection::start(client), server)
    }

    /// A write limit that no test reaches but the one that tests it.
    const SLOW: Duration = Duration::from_secs(100);

    /// A query of `length` bytes. A frame of it fills a small pipe, and the writer then blocks.
    fn padded(n: u8, length: usize) -> Vec<u8> {
        let mut bytes = query(n);
        bytes.resize(length, 0);
        bytes
    }

    fn send(
        connection: &DotConnection,
        query: Vec<u8>,
    ) -> tokio::task::JoinHandle<Result<Answer, Refusal>> {
        send_limited(connection, query, SLOW)
    }

    /// The same, where the write of the frame can take `limit`.
    fn send_limited(
        connection: &DotConnection,
        query: Vec<u8>,
        limit: Duration,
    ) -> tokio::task::JoinHandle<Result<Answer, Refusal>> {
        let connection = connection.clone();
        tokio::spawn(async move {
            let length = u16::try_from(query.len()).unwrap();
            let sends = Sends::default();
            let mut permit = permit(&sends);
            connection.ask(&query, length, limit, &mut permit).await
        })
    }

    /// A permit of one query over TLS from `sends`.
    fn permit(sends: &Sends) -> SendPermit<'_> {
        sends
            .take(UpstreamProtocol::Tls, BoundStep::Initial)
            .unwrap()
    }

    /// The same, where the query stops waiting after `after`.
    fn send_for(
        connection: &DotConnection,
        query: Vec<u8>,
        after: Duration,
    ) -> tokio::task::JoinHandle<Option<Result<Answer, Refusal>>> {
        let connection = connection.clone();
        tokio::spawn(async move {
            let length = u16::try_from(query.len()).unwrap();
            let sends = Sends::default();
            let mut permit = permit(&sends);
            tokio::time::timeout(after, connection.ask(&query, length, SLOW, &mut permit))
                .await
                .ok()
        })
    }

    /// The same, answering with what the query left of the allowance over TLS once its attempt
    /// ended, as `Dot::ask` ends it.
    fn send_for_counted(
        connection: &DotConnection,
        query: Vec<u8>,
        after: Duration,
    ) -> tokio::task::JoinHandle<(Option<Result<Answer, Refusal>>, u8)> {
        let connection = connection.clone();
        tokio::spawn(async move {
            let length = u16::try_from(query.len()).unwrap();
            let sends = Sends::default();
            let mut permit = permit(&sends);
            let heard =
                tokio::time::timeout(after, connection.ask(&query, length, SLOW, &mut permit))
                    .await
                    .ok();
            permit.done();
            (heard, sends.used().on(UpstreamProtocol::Tls))
        })
    }

    /// Run the other tasks until `holds` is true of the connection. A sleep rather than a yield,
    /// so a paused clock moves on and the timeouts of the queries can end.
    async fn until(connection: &DotConnection, holds: impl Fn(&Waiting) -> bool) {
        within(async {
            while !holds(&connection.inner.shared.lock()) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
    }

    /// The message of a frame without its ID, to compare with the query that went out.
    fn body(frame: &[u8]) -> &[u8] {
        &frame[2..]
    }

    /// A query that times out while its frame waits behind a blocked write frees its ID at once,
    /// and its frame never goes out.
    #[tokio::test(start_paused = true)]
    async fn a_timeout_frees_a_queued_id_and_sends_nothing() {
        let (connection, mut peer) = piped(64);
        let blocking = padded(1, 300);
        let _first = send(&connection, blocking.clone());
        until(&connection, |waiting| {
            waiting.entries.values().any(|entry| entry.written)
        })
        .await;
        let queued = send_for_counted(&connection, query(2), Duration::from_secs(1));
        let (heard, used) = queued.await.unwrap();
        assert!(heard.is_none(), "the queued query got an answer");
        // Its frame never left the queue, so it spent nothing of the allowance of the address.
        // Found by review.
        assert_eq!(used, 0, "a query that never left kept its permit");
        assert_eq!(
            connection.inner.shared.lock().entries.len(),
            1,
            "the queued ID stayed taken"
        );

        // The peer reads again: the blocked frame, then the next query, and nothing between.
        assert_eq!(body(&read_frame(&mut peer).await.unwrap()), &blocking[2..]);
        let third = query(3);
        let _third = send(&connection, third.clone());
        assert_eq!(
            body(&within(read_frame(&mut peer)).await.unwrap()),
            &third[2..]
        );
    }

    /// A close takes out the entry of a query that a caller abandoned, which no query reads, and
    /// the entry of each query that waited goes when that query leaves. So a closed connection
    /// keeps no entry. Abandoned entries once stayed until the connection dropped. Found by review.
    #[tokio::test(start_paused = true)]
    async fn a_close_leaves_no_entry_behind() {
        let (connection, peer) = piped(64);
        let abandoned = send_for(&connection, padded(1, 300), Duration::from_secs(1));
        until(&connection, |waiting| {
            waiting.entries.values().any(|entry| entry.written)
        })
        .await;
        assert!(
            abandoned.await.unwrap().is_none(),
            "the blocked query got an answer"
        );
        assert!(
            connection
                .inner
                .shared
                .lock()
                .entries
                .values()
                .all(|entry| entry.written && entry.answer.is_none()),
            "the written query was not abandoned"
        );
        let waits = send_for_counted(&connection, query(2), Duration::from_secs(5));
        until(&connection, |waiting| waiting.entries.len() == 2).await;
        drop(peer);
        let (heard, used) = waits.await.unwrap();
        assert!(matches!(heard, Some(Err(Refusal::Lost { .. }))));
        assert_eq!(used, 0);
        let waiting = connection.inner.shared.lock();
        assert!(waiting.closed);
        assert_eq!(waiting.entries.len(), 0, "an entry stayed behind the close");
    }

    /// A resend that never left, because the new connection for it failed, stays counted as the
    /// work of its attempt, as a first send does, and gives back its allowance. It was dropped with
    /// the wait, which gave back its count as if the attempt had been cancelled. Found by review.
    #[tokio::test]
    async fn a_resend_that_never_left_stays_counted() {
        let mut peer = peer(NAME).await;
        let dot = dot(peer.roots.clone());
        let first = query(1);
        let serving = async {
            let mut stream = peer.streams.recv().await.unwrap();
            let frame = read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &frame).await;
            stream
        };
        let (answer, mut stream) = within(async {
            tokio::join!(
                dot.ask(&peer.address, &first, soon(), LIMIT, &PLENTY, sent(), true),
                serving
            )
        })
        .await;
        answer.unwrap();
        // No new connection gets in, and the open one closes on the next query, which it read.
        peer.accepting.abort();
        let _ = (&mut peer.accepting).await;
        let closing = async {
            read_frame(&mut stream).await.unwrap();
            drop(stream);
        };
        let sends = Sends::default();
        let second = query(2);
        let (lost, ()) = within(async {
            tokio::join!(
                dot.ask(&peer.address, &second, soon(), LIMIT, &PLENTY, &sends, true),
                closing
            )
        })
        .await;
        assert!(lost.is_err());
        let tls = UpstreamProtocol::Tls;
        assert_eq!(
            (sends.count(), sends.used().on(tls)),
            (2, 1),
            "the query that left, and the resend as work"
        );
    }

    /// A peer that closes while a frame waits behind a blocked write fails both queries, and only
    /// the frame the writer took stays counted. A close once cleared the entries, and the frame
    /// that never left its queue was then counted as sent. Found by review.
    #[tokio::test(start_paused = true)]
    async fn a_close_leaves_a_queued_frame_uncounted() {
        let (connection, peer) = piped(64);
        let blocked = send_for_counted(&connection, padded(1, 300), Duration::from_secs(5));
        until(&connection, |waiting| {
            waiting.entries.values().any(|entry| entry.written)
        })
        .await;
        let queued = send_for_counted(&connection, query(2), Duration::from_secs(5));
        until(&connection, |waiting| waiting.entries.len() == 2).await;
        drop(peer);
        let (heard, used) = queued.await.unwrap();
        assert!(
            matches!(heard, Some(Err(Refusal::Lost { .. }))),
            "the queued query was not told of the close"
        );
        assert_eq!(used, 0, "a frame that never left its queue stayed counted");
        let (heard, used) = blocked.await.unwrap();
        assert!(matches!(heard, Some(Err(Refusal::Lost { .. }))));
        assert_eq!(used, 1, "the frame the writer took");
        assert!(
            connection.inner.shared.lock().entries.is_empty(),
            "an entry stayed behind its query"
        );
    }

    /// A query dropped while its frame is half written leaves the frame to finish, and the next
    /// frame follows whole.
    #[tokio::test(start_paused = true)]
    async fn a_drop_in_the_middle_of_a_write_leaves_the_next_frame_whole() {
        let (connection, mut peer) = piped(64);
        let first = padded(1, 300);
        let dropped = send(&connection, first.clone());
        until(&connection, |waiting| {
            waiting.entries.values().any(|entry| entry.written)
        })
        .await;
        dropped.abort();
        let _ = dropped.await;
        until(&connection, |waiting| {
            waiting.entries.values().all(|entry| entry.answer.is_none())
        })
        .await;
        let second = query(2);
        let _second = send(&connection, second.clone());
        assert_eq!(body(&read_frame(&mut peer).await.unwrap()), &first[2..]);
        assert_eq!(
            body(&within(read_frame(&mut peer)).await.unwrap()),
            &second[2..]
        );
    }

    /// 15 abandoned entries leave the connection open, and the 16th drains it: it takes no new
    /// query, and it closes once the last query that waits on it ends. `answered` says whether
    /// that query ends with its answer or at its deadline.
    async fn drain(answered: bool) {
        let (connection, mut peer) = piped(64 * 1024);
        let lasting = query(99);
        let last = send_for(&connection, lasting.clone(), Duration::from_secs(5));
        let waits = within(read_frame(&mut peer)).await.unwrap();
        let abandoned = |waiting: &Waiting| {
            waiting
                .entries
                .values()
                .filter(|entry| entry.answer.is_none())
                .count()
        };
        for n in 0..u8::try_from(DRAIN_AT - 1).unwrap() {
            drop(send_for(&connection, query(n), Duration::from_secs(1)));
        }
        for _ in 1..DRAIN_AT {
            within(read_frame(&mut peer)).await.unwrap();
        }
        until(&connection, |waiting| abandoned(waiting) == DRAIN_AT - 1).await;
        assert!(!connection.inner.shared.lock().draining, "drained at 15");

        drop(send_for(&connection, query(16), Duration::from_secs(1)));
        within(read_frame(&mut peer)).await.unwrap();
        until(&connection, |waiting| waiting.draining).await;
        assert!(
            !connection.inner.shared.lock().closed,
            "closed while a query waited"
        );
        let sends = Sends::default();
        let mut permit = permit(&sends);
        let refused = connection
            .ask(
                &query(50),
                u16::try_from(query(50).len()).unwrap(),
                SLOW,
                &mut permit,
            )
            .await;
        assert!(
            matches!(refused, Err(Refusal::Closed)),
            "a draining connection took a query"
        );

        if answered {
            write_frame(&mut peer, &waits).await;
            assert_echo(&last.await.unwrap().unwrap().ok().unwrap(), &lasting);
        } else {
            assert!(last.await.unwrap().is_none());
        }
        until(&connection, |waiting| waiting.closed).await;
        assert!(
            within(read_frame(&mut peer)).await.is_none(),
            "the stream stayed open"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn sixteen_abandoned_entries_drain_the_connection() {
        drain(true).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_draining_connection_closes_when_its_last_query_times_out() {
        drain(false).await;
    }

    /// A writer blocked behind a peer that stops reading, with 99 queued queries that time out,
    /// frees their IDs. A new query then gets an entry.
    #[tokio::test(start_paused = true)]
    async fn a_blocked_writer_with_cancelled_frames_frees_their_ids() {
        let (connection, _peer) = piped(64);
        let _blocking = send(&connection, padded(1, 300));
        until(&connection, |waiting| {
            waiting.entries.values().any(|entry| entry.written)
        })
        .await;
        let mut queued = Vec::new();
        for n in 0..u8::try_from(MOST_PENDING - 1).unwrap() {
            queued.push(send_for(&connection, query(n), Duration::from_secs(1)));
        }
        until(&connection, |waiting| waiting.entries.len() == MOST_PENDING).await;
        for query in queued {
            assert!(query.await.unwrap().is_none());
        }
        assert_eq!(connection.inner.shared.lock().entries.len(), 1);
        let _new = send(&connection, query(200));
        until(&connection, |waiting| waiting.entries.len() == 2).await;
    }

    /// The write limit is the one of each frame, not the one of the query that opened the
    /// connection. So a revision that lowers `upstream_timeout_ms` reaches a pooled connection.
    #[tokio::test(start_paused = true)]
    async fn each_frame_carries_its_own_write_limit() {
        let (connection, mut peer) = piped(64);
        let first = query(1);
        let answered = send(&connection, first.clone());
        let frame = within(read_frame(&mut peer)).await.unwrap();
        write_frame(&mut peer, &frame).await;
        assert_echo(&answered.await.unwrap().ok().unwrap(), &first);

        // The peer stops reading, and a frame under the shorter limit fills the pipe.
        let started = Instant::now();
        let blocked = send_limited(&connection, padded(2, 300), LIMIT);
        assert!(matches!(
            within(blocked).await.unwrap(),
            Err(Refusal::Lost { .. })
        ));
        let elapsed = started.elapsed();
        assert!(
            elapsed >= LIMIT && elapsed < LIMIT + Duration::from_millis(50),
            "the connection closed after {elapsed:?}"
        );
    }

    /// A TLS stream to a peer that stops reading, over a small pipe. `write_all` hands the frame
    /// to the TLS layer and returns, `flush` blocks, and the write limit closes the connection.
    #[tokio::test(start_paused = true)]
    async fn a_write_past_the_limit_closes_the_connection() {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec![NAME.to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.der().clone()).unwrap();
        let server = rustls::ServerConfig::builder_with_provider(crate::crypto::tls_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        // No session tickets. The server flushes them at the end of its handshake, and the client
        // stops reading once its own handshake ends, so they would fill the small pipe.
        let mut server = server;
        server.send_tls13_tickets = 0;
        let (client, server_end) = tokio::io::duplex(64);
        let tls = TlsConnector::from(Arc::clone(TlsClients::new(roots).unwrap().dot()));
        let (client, server_end) = within(async {
            tokio::join!(
                tls.connect(ServerName::try_from(NAME).unwrap(), client),
                TlsAcceptor::from(Arc::new(server)).accept(server_end)
            )
        })
        .await;
        // The peer holds its end open and never reads again.
        let server_end = server_end.unwrap();
        let connection = DotConnection::start(client.unwrap());

        let started = Instant::now();
        let first = send_limited(&connection, padded(1, 300), LIMIT);
        until(&connection, |waiting| {
            waiting.entries.values().any(|entry| entry.written)
        })
        .await;
        let second = send(&connection, query(2));
        assert!(matches!(
            within(first).await.unwrap(),
            Err(Refusal::Lost { .. })
        ));
        // The polls of `until` move the paused clock a millisecond at a time.
        let elapsed = started.elapsed();
        assert!(
            elapsed >= LIMIT && elapsed < LIMIT + Duration::from_millis(50),
            "the connection closed after {elapsed:?}"
        );
        assert!(matches!(second.await.unwrap(), Err(Refusal::Lost { .. })));
        assert!(connection.inner.shared.lock().closed);
        // The peer sees the stream end.
        let mut server_end = server_end;
        let mut rest = [0u8; 256];
        within(async { while matches!(server_end.read(&mut rest).await, Ok(read) if read > 0) {} })
            .await;
    }

    /// New rules that leave out the local port of the open connection of `address`.
    fn without_port_of(dot: &Dot, address: &UpstreamAddress) -> u16 {
        let old = dot
            .pool
            .local_of(&Key::of(UpstreamProtocol::Tls, address))
            .expect("an open connection");
        dot.set_rules(crate::connections::Outbound {
            ports: crate::ports::PortSet::excluding(std::slice::from_ref(
                &(old.port()..=old.port()),
            ))
            .map(Arc::new),
            sources: Vec::new(),
        });
        old.port()
    }

    /// A rule change drains a connection that breaks it, and the next query opens a connection
    /// from an allowed port.
    #[tokio::test]
    async fn a_rule_change_drains_a_connection_that_breaks_it() {
        let (peer, upstream) = answering().await;
        let dot = dot(peer.roots.clone());
        let address = upstream.addresses()[0].clone();
        within(dot.ask(&address, &query(1), soon(), LIMIT, &PLENTY, sent(), true))
            .await
            .unwrap();
        let old = without_port_of(&dot, &address);
        within(dot.ask(&address, &query(2), soon(), LIMIT, &PLENTY, sent(), true))
            .await
            .unwrap();
        assert_eq!(peer.accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
        let new = dot
            .pool
            .local_of(&Key::of(UpstreamProtocol::Tls, &address))
            .unwrap();
        assert_ne!(new.port(), old);
    }

    /// With a budget of one, a rule change during a query drains its connection. The replacement
    /// gets no place while that query waits, and it connects once the query ended.
    #[tokio::test]
    async fn the_replacement_connects_once_the_drained_query_ended() {
        let mut peer = peer(NAME).await;
        let dot = dot(peer.roots.clone());
        let budget = crate::SocketBudget::new(1);
        let address = peer.address.clone();
        let first = query(1);
        let waiting = tokio::spawn({
            let (dot, address, budget, first) =
                (dot.clone(), address.clone(), budget.clone(), first.clone());
            async move {
                dot.ask(&address, &first, soon(), LIMIT, &budget, sent(), true)
                    .await
            }
        });
        let mut stream = within(peer.streams.recv()).await.unwrap();
        let frame = within(read_frame(&mut stream)).await.unwrap();
        without_port_of(&dot, &address);

        let refused = dot
            .ask(&address, &query(2), soon(), LIMIT, &budget, sent(), true)
            .await
            .unwrap_err();
        assert_eq!(refused.label(), "no_sockets_left", "{refused}");

        write_frame(&mut stream, &frame).await;
        assert_echo(&within(waiting).await.unwrap().unwrap(), &first);
        within(async {
            while budget.acquire().is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let third = query(3);
        let serving = async {
            let mut stream = within(peer.streams.recv()).await.unwrap();
            let frame = within(read_frame(&mut stream)).await.unwrap();
            write_frame(&mut stream, &frame).await;
            stream
        };
        let (answer, _stream) = within(async {
            tokio::join!(
                dot.ask(&address, &third, soon(), LIMIT, &budget, sent(), true),
                serving
            )
        })
        .await;
        assert_echo(&answer.unwrap(), &third);
    }

    /// The gauge of open connections counts a DoT connection from its handshake, and drops it once
    /// the pool forgot it and no query holds it.
    #[tokio::test]
    async fn the_gauge_counts_an_open_connection() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        // A runtime of one thread, so every task of the test sees this recorder.
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let open = || {
            handle
                .render()
                .lines()
                .find(|line| {
                    line.starts_with(crate::telemetry::UPSTREAM_CONNECTIONS_OPEN)
                        && line.contains(r#"protocol="tls""#)
                })
                .and_then(|line| line.rsplit(' ').next())
                .map(str::to_owned)
        };
        let (peer, upstream) = answering().await;
        let dot = dot(peer.roots.clone());
        let address = upstream.addresses()[0].clone();
        within(dot.ask(&address, &query(1), soon(), LIMIT, &PLENTY, sent(), true))
            .await
            .unwrap();
        assert_eq!(open().as_deref(), Some("1"));
        without_port_of(&dot, &address);
        assert_eq!(open().as_deref(), Some("0"));
    }
}
