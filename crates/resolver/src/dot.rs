//! DNS over TLS to an upstream (RFC 7858): one TLS stream per key, shared by every query.
//!
//! A query does not wait for the answer of the query before it. Each query takes an ID that no
//! other waiting query holds, and a reader task hands each answer to the query of its ID (RFC 7858
//! section 3.3). Only a writer task writes to the stream, and it writes each frame whole. The
//! pool of `connections.rs` holds the connection, so the handshake happens once per key, and a
//! second connection resumes the TLS session of the first.
//!
//! The connection, [`StreamConnection`], works on any stream. So a `tcp://` forwarder of
//! `tcp.rs` shares it, with a plain TCP connect in place of the TLS handshake: the length of two
//! octets in front of each message, the table of the queries that wait, and [`Streams::ask`], the
//! loop that takes a connection from the pool, moves once and sends once more.
//!
//! A reply reaches the query of its ID only once the writer took the frame of that query, and only
//! where it asks the question of the query: its name without regard to case, its type and its class
//! (RFC 7766 section 7). A reply to another question is dropped, and the query still waits, so an
//! ID stays taken until the reply to its own question comes (RFC 7766 section 6.2.1). A frame under
//! the ID of a written query that is no reply to it, such as a query, a reply with no question, or
//! records that do not parse, closes the connection, so its ID is never free while the real reply
//! can still come. RFC 7766 section 7 matches a reply with no question by its ID alone. This
//! connection does not: such a frame cannot show which question it answers. The check does not
//! authenticate a peer. Over plain TCP, anybody on the path can write a frame with the right ID and
//! question, as over UDP. Only TLS proves the peer.
//!
//! This module works on the bytes of a message. The caller writes the query and reads the answer,
//! with the same checks that a TCP answer passes.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use dns_proto::{Header, MessageKind, Opcode, ProtoError, Question};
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
use crate::client::socket_error;
use crate::client::{SendPermit, Sends};
use crate::connections::{
    Budgeted, CONNECT_LIMIT, Connectors, Key, OpenConnection, Outbound, Pool, SWEEP_EVERY,
    handshake_error, open_stream,
};
use crate::proxy::Way;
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
    tls: Connectors,
    streams: Streams,
}

/// The connections of a [`Dot`] that wait for the release of their streams, by key.
pub(crate) type Releasing = Arc<Mutex<HashMap<Key, Arc<Shared>>>>;

impl Dot {
    /// DNS over TLS on `client`, the DoT client of `TlsClients`. This starts the task that
    /// closes idle connections, so it needs a tokio runtime.
    pub(crate) fn new(client: Arc<ClientConfig>) -> Self {
        let streams = Streams::default();
        streams.pool.sweep_every(SWEEP_EVERY);
        Self {
            tls: Connectors::new(client),
            streams,
        }
    }

    /// Put the outbound rules of a revision in force for the next connect.
    ///
    /// A connection that breaks the rules drains: the pool forgets it, so it takes no new query,
    /// and it closes once the last query on it drops its handle.
    pub(crate) fn set_rules(&self, rules: Outbound) {
        drop(self.streams.pool.set_rules(rules));
    }

    /// Whether this and `other` share one pool of connections.
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        self.streams.pool.same_as(&other.streams.pool)
    }

    /// Whether the open connection of `address` on `way` closed, for a test that waits for the
    /// close before its next query. `None` where the slot holds no open connection.
    #[cfg(test)]
    pub(crate) fn closed_for_tests(&self, address: &UpstreamAddress, way: &Way) -> Option<bool> {
        self.streams
            .pool
            .open_of(&Key::of(UpstreamProtocol::Tls, address, way))
            .map(|connection| connection.is_closed())
    }

    /// Whether `address` has an open connection on `way`, so a query to it takes no new socket.
    pub(crate) fn is_open(&self, address: &UpstreamAddress, way: &Way) -> bool {
        self.streams
            .pool
            .is_open(&Key::of(UpstreamProtocol::Tls, address, way))
    }

    /// Send `query`, a whole DNS message, to `address`, and wait for its answer until `deadline`.
    /// The ID of `query` does not matter, because the connection writes its own. The write of its
    /// frame can take `write_limit`, which is the timeout of the forwarder (`forwarder_timeout_ms`,
    /// else `upstream_timeout_ms`). The limit travels with each frame rather than with the
    /// connection, because the pool outlives a revision that changes it.
    ///
    /// The moves and the resend follow [`Streams::ask`], over TLS: the first query under
    /// [`BoundStep::Initial`]. An address with no name fails before anything is taken. The
    /// connection goes by `way`, the route of the address and the stamp of its password.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn ask(
        &self,
        address: &UpstreamAddress,
        way: &Way,
        query: &[u8],
        deadline: Instant,
        write_limit: Duration,
        budget: &SocketBudget,
        sends: &Sends,
    ) -> Result<Answer, UpstreamError> {
        let Some(name) = address.server_name() else {
            // `Upstream::tls` takes a name, so no TLS address lacks one.
            return Err(UpstreamError::no_transport(UpstreamProtocol::Tls));
        };
        let key = Key::of(UpstreamProtocol::Tls, address, way);
        self.streams
            .ask(
                &key,
                query,
                deadline,
                write_limit,
                BoundStep::Initial,
                sends,
                // `open` reads the rules of the pool once it runs, in its own task. The pool calls
                // this function under its lock, so a read here would wait on itself.
                |until| {
                    open(
                        self.tls.of(way).clone(),
                        way.clone(),
                        name.clone(),
                        self.streams.pool.clone(),
                        budget.clone(),
                        (Arc::clone(&self.streams.releasing), key.clone()),
                        until,
                    )
                },
            )
            .await
    }
}

/// The connections of one transport over a stream, DoT or `tcp://`, by key, and the connections
/// that an ask closed as drained, until their streams dropped. A replacement for a key there waits
/// for that drop before it takes a socket of the budget, whoever opens it, so no caller can reach a
/// full budget while the old socket is still held.
#[derive(Clone, Default)]
pub(crate) struct Streams {
    pub(crate) pool: Pool<StreamConnection>,
    pub(crate) releasing: Releasing,
}

impl Streams {
    /// Send `query`, a whole DNS message, on the connection of `key`, and wait for its answer
    /// until `deadline`. `open` makes the connection where the pool has none. DoT and `tcp://` share
    /// it, so the moves, the resend and the permits follow one rule over both.
    ///
    /// Every query is counted over the protocol of `key`. The first is taken under `step`, where the
    /// allowance of the address refuses it, and a resend under [`BoundStep::Resend`].
    ///
    /// The server can close a connection at any time. A query that finds its connection closed or
    /// draining sent nothing, and it moves to a new connection once. A query that loses a
    /// connection once the writer took its frame goes again once, on a new connection, where the
    /// connection had answered a query before this one was admitted (`served`, read as the query
    /// takes its ID). So a server that
    /// closes an idle connection costs no failed query. A query that loses a connection which had
    /// answered nothing when it got in fails, even where another query got an answer later. RFC 7766
    /// section 6.2.4 asks a client to retry the queries that a closed connection left unanswered, and
    /// leaves the way to the client.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn ask<F, Fut>(
        &self,
        key: &Key,
        query: &[u8],
        deadline: Instant,
        write_limit: Duration,
        step: BoundStep,
        sends: &Sends,
        open: F,
    ) -> Result<Answer, UpstreamError>
    where
        F: Fn(Instant) -> Fut,
        Fut: std::future::Future<Output = Result<(StreamConnection, SocketAddr), UpstreamError>>
            + Send
            + 'static,
    {
        let target = &key.peer;
        let protocol = key.protocol;
        // A message is at least a header, and the length prefix holds 65535 bytes at most.
        let length = match u16::try_from(query.len()) {
            Ok(length) if usize::from(length) >= Header::LEN => length,
            Ok(_) => {
                return Err(UpstreamError::Unparsable {
                    address: target.clone(),
                    source: ProtoError::UnexpectedEnd {
                        offset: 0,
                        needed: Header::LEN,
                        available: query.len(),
                    },
                });
            }
            Err(_) => {
                return Err(UpstreamError::Unparsable {
                    address: target.clone(),
                    source: ProtoError::MessageTooLong { len: query.len() },
                });
            }
        };
        // Taken before anything is set up, so a connection that fails holds the query until the
        // attempt ends, and an exchange dropped while it waits, such as the loser of a hedge, gives
        // it back. The allowance of the address can have none left, and then nothing is asked
        // (RFC 9520 section 3.1).
        let mut first = sends
            .take(protocol, step)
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
                    .get(key, deadline, &open)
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
                        return Err(UpstreamError::Busy {
                            address: target.clone(),
                        });
                    }
                    // A connection that drains while a query still waits on it refuses this one, and
                    // the pool forgets it. Its socket stays held until that last query leaves, so the
                    // move opens a new connection where the budget has a place, and fails with
                    // `NoSocketsLeft` where it has none.
                    Err(Refusal::Closed) => {
                        self.pool.lost(key, pooled.generation);
                        if !moved {
                            moved = true;
                            continue;
                        }
                        return Err(UpstreamError::ConnectionLost {
                            address: target.clone(),
                        });
                    }
                    // This ask closed a drained connection that nothing waits on. Its socket goes
                    // back once the stream drops, outside the lock of the connection, before the
                    // move opens a new one, so a full budget does not refuse the move.
                    // The connection noted itself as it closed, so every replacement of the key,
                    // this one and those of other callers, waits for its release.
                    Err(Refusal::Drained) => {
                        self.pool.lost(key, pooled.generation);
                        drop(pooled);
                        if !moved {
                            moved = true;
                            continue;
                        }
                        return Err(UpstreamError::ConnectionLost {
                            address: target.clone(),
                        });
                    }
                    Err(Refusal::Lost { served }) => {
                        self.pool.lost(key, pooled.generation);
                        // Once, where the connection answered before. The allowance of the
                        // address holds the resend. A frame that never left goes again on its own
                        // permit, and one that left takes a second.
                        if served && !resent {
                            resent = true;
                            if first.sent() {
                                again = Some(sends.take_resend(protocol, target)?);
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
}

/// Wait until a connection of `key` that an ask closed as drained gave its socket back, so the
/// replacement that is about to take a place in the budget finds that place free.
pub(crate) async fn released_first(releasing: &Releasing, key: &Key) {
    let old = releasing
        .lock()
        .ok()
        .and_then(|releasing| releasing.get(key).cloned());
    if let Some(old) = old {
        old.released().await;
        if let Ok(mut releasing) = releasing.lock()
            && releasing
                .get(key)
                .is_some_and(|held| Arc::ptr_eq(held, &old))
        {
            releasing.remove(key);
        }
    }
}

/// Connect to the peer of `key` by `way`, make the TLS handshake for `name`, and start the two
/// tasks of the stream, all before `until`, the deadline of the setup that the pool took. The
/// socket binds under the outbound rules of `pool`, which the pool checks again once this ends.
async fn open(
    tls: TlsConnector,
    way: Way,
    name: ServerName<'static>,
    pool: Pool<StreamConnection>,
    budget: SocketBudget,
    (releasing, key): (Releasing, Key),
    until: Instant,
) -> Result<(StreamConnection, SocketAddr), UpstreamError> {
    // A connection of this key that an ask closed as drained gives its socket back first.
    released_first(&releasing, &key).await;
    // The connection holds this place in the budget for as long as its socket lives.
    let permit = budget.acquire()?;
    let rules = pool.rules();
    let stream = open_stream(&way, &key.peer, &rules, until).await?;
    let local = stream
        .local_addr()
        .map_err(|error| socket_error(&key.peer, error))?;
    // Each frame goes out in one write, so Nagle's wait for more bytes only delays it.
    let _ = stream.set_nodelay(true);
    let stream = tls
        .connect(name, stream)
        .await
        .map_err(|error| handshake_error(key.peer.clone(), error))?;
    let resumed = stream.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
    counter!(
        UPSTREAM_HANDSHAKES,
        "protocol" => UpstreamProtocol::Tls.label(),
        "resumed" => if resumed { "true" } else { "false" },
    )
    .increment(1);
    Ok((
        StreamConnection::start(
            Budgeted::new(stream, permit),
            Some((releasing, key)),
            UpstreamProtocol::Tls,
        ),
        local,
    ))
}

/// Why a query on an open connection got no answer.
#[derive(Debug)]
enum Refusal {
    /// The connection holds [`MOST_PENDING`] queries.
    Busy,
    /// The connection closed or drains, and nothing went out on it.
    Closed,
    /// This ask found the drain of the connection due with no query waiting on it, and closed it.
    /// Its socket goes back to the budget once both halves of its stream dropped. The connection
    /// noted itself as it closed, so a replacement of its key waits for that in `open`.
    Drained,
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
/// newer query that drew the same ID for the same question. One that a race settled after its
/// write leaves its entry settled until its deadline, and abandoned after it, with its ID taken in
/// the same way.
struct Entry {
    /// Tells this entry apart from a later one with the same ID, so the writer never sends the
    /// frame of a query that stopped waiting.
    number: u64,
    /// The writer took the frame. It sets this under the lock of the map, before the write.
    written: bool,
    /// Where the answer goes, or `None` once the query stopped waiting after the write.
    answer: Option<oneshot::Sender<Vec<u8>>>,
    /// How long the write of its frame can take: the timeout of the forwarder, which the frame
    /// carries (`forwarder_timeout_ms`, else `upstream_timeout_ms`).
    limit: Duration,
    /// When the writer took the frame.
    written_at: Option<Instant>,
    /// The question of the query, which an answer must ask: its name without regard to case, its
    /// type and its class (RFC 7766 section 7). `None` for a query whose question does not read,
    /// which no frame answers. Every query of this crate asks one question.
    question: Option<Question<'static>>,
    /// Until when the entry is settled: a race dropped its query at the win of another, before the
    /// moment of its write plus `limit`, the timeout of the forwarder. Until then it is no
    /// abandoned entry, so a live server that answers a loser late does not drain the connection.
    /// After it, a settled entry with no reply is abandoned, as a dead server's are.
    settled: Option<Instant>,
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
    /// The connection delivered an answer: a frame with the ID and the question of a written
    /// query. A query reads it as it takes its ID, and a loss of the connection sends that query
    /// once more only where it was set then. So of two queries that get into a new connection
    /// together, the one whose answer does not come before a close fails, though the other was
    /// answered. The reader sets it before the caller checks the rest of the message, so a peer
    /// that sends a bad answer wins one more send of a query at most. Over DoT that peer is the
    /// upstream whose certificate passed. Over plain TCP it is whoever holds the stream. The bound
    /// on sends per address holds the cost in both.
    served: bool,
}

impl Waiting {
    /// The entries whose query stopped waiting after the write and that count toward
    /// [`DRAIN_AT`] at `now`: each one with no reply, but a settled one before its deadline.
    fn abandoned(&self, now: Instant) -> usize {
        self.entries
            .values()
            .filter(|entry| {
                entry.answer.is_none() && entry.settled.is_none_or(|until| until <= now)
            })
            .count()
    }

    /// Whether a draining connection has no query left that waits on it, so it can close.
    fn drained(&self) -> bool {
        self.draining && self.entries.values().all(|entry| entry.answer.is_none())
    }
}

/// What the queries, the writer and the reader of one connection share.
#[derive(Default)]
pub(crate) struct Shared {
    waiting: Mutex<Waiting>,
    /// The IDs that the next queries draw, before any random one, so a test can make two queries
    /// draw the same ID.
    #[cfg(test)]
    draws: Mutex<std::collections::VecDeque<u16>>,
    /// Tells the writer to close the stream.
    stop: Notify,
    /// Both halves of the stream dropped, so its socket went back to the budget, and the
    /// notification of it.
    released: std::sync::atomic::AtomicBool,
    gone: Notify,
    /// Where an ask that closes this connection as drained notes it, under the key of its pool,
    /// and the key. Set where the connection was opened for a pool.
    note: Option<(Releasing, Key)>,
}

/// The stream of a connection, which tells its [`Shared`] when it drops: once both halves of a
/// split dropped, and with them the place of the socket in the budget.
struct Watched<S> {
    /// `None` only inside its drop, which destroys it first.
    inner: Option<S>,
    shared: Arc<Shared>,
}

impl<S> Watched<S> {
    /// The stream, or the error of one that is gone.
    fn inner(&mut self) -> std::io::Result<&mut S> {
        self.inner
            .as_mut()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotConnected))
    }
}

impl<S> Drop for Watched<S> {
    /// The stream goes first, and with it the place of its socket in the budget, and only then the
    /// release is published, so a replacement that waits for it finds the socket free.
    fn drop(&mut self) {
        drop(self.inner.take());
        self.shared
            .released
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.shared.gone.notify_waiters();
        // The note of this connection goes with its release, where no newer one took the key.
        if let Some((releasing, key)) = &self.shared.note
            && let Ok(mut releasing) = releasing.lock()
            && releasing
                .get(key)
                .is_some_and(|held| std::ptr::eq(Arc::as_ptr(held), Arc::as_ptr(&self.shared)))
        {
            releasing.remove(key);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.inner() {
            Ok(inner) => std::pin::Pin::new(inner).poll_read(cx, buf),
            Err(error) => std::task::Poll::Ready(Err(error)),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.inner() {
            Ok(inner) => std::pin::Pin::new(inner).poll_write(cx, buf),
            Err(error) => std::task::Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.inner() {
            Ok(inner) => std::pin::Pin::new(inner).poll_flush(cx),
            Err(error) => std::task::Poll::Ready(Err(error)),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.inner() {
            Ok(inner) => std::pin::Pin::new(inner).poll_shutdown(cx),
            Err(error) => std::task::Poll::Ready(Err(error)),
        }
    }
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

impl Shared {
    /// The ID of the next query: random, or the next of `draws` in a test.
    fn draw(&self) -> u16 {
        #[cfg(test)]
        if let Some(id) = self
            .draws
            .lock()
            .ok()
            .and_then(|mut draws| draws.pop_front())
        {
            return id;
        }
        crate::client::transaction_id()
    }

    /// Wait until both halves of the stream dropped.
    async fn released(&self) {
        loop {
            let gone = self.gone.notified();
            tokio::pin!(gone);
            gone.as_mut().enable();
            if self.released.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            gone.await;
        }
    }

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
    fn close(self: &Arc<Self>, waiting: &mut Waiting) {
        if !waiting.closed {
            // Noted as it closes, under the lock of its table, so any caller that finds it closed
            // already finds the note, and a replacement of its key waits until its stream dropped
            // and its socket is back in the budget: a drain that a query leaving or an ask makes, a
            // write that failed, and a stream that ended alike.
            if let Some((releasing, key)) = &self.note
                && let Ok(mut releasing) = releasing.lock()
            {
                releasing.insert(key.clone(), Arc::clone(self));
            }
            waiting.closed = true;
            waiting
                .entries
                .retain(|_, entry| entry.answer.take().is_some());
        }
        self.stop.notify_one();
    }
}

/// One stream to one upstream, TLS or plain TCP, shared by every query for its key. A clone is
/// another handle. The stream closes once the last handle drops.
#[derive(Clone)]
pub(crate) struct StreamConnection {
    inner: Arc<Handle>,
}

struct Handle {
    frames: mpsc::Sender<Frame>,
    shared: Arc<Shared>,
    _open: OpenConnection,
}

impl StreamConnection {
    /// Start the writer task and the reader task of `stream`, a connection of `protocol`, which
    /// names it in the gauge `dns_upstream_connections_open`.
    ///
    /// The writer ends once every handle dropped, or once the connection closes, and it stops
    /// the reader then. So the stream closes when the writer ends.
    pub(crate) fn start<S>(
        stream: S,
        note: Option<(Releasing, Key)>,
        protocol: UpstreamProtocol,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let shared = Arc::new(Shared {
            note,
            ..Shared::default()
        });
        let stream = Watched {
            inner: Some(stream),
            shared: Arc::clone(&shared),
        };
        let (read, write) = tokio::io::split(stream);
        // The channel holds as many frames as the map holds queries.
        let (frames, queued) = mpsc::channel(MOST_PENDING);
        let reader = tokio::spawn(read_answers(read, Arc::clone(&shared))).abort_handle();
        tokio::spawn(write_frames(write, queued, Arc::clone(&shared), reader));
        Self {
            inner: Arc::new(Handle {
                frames,
                shared,
                _open: OpenConnection::new(protocol),
            }),
        }
    }

    /// Whether the connection closed, for a test.
    #[cfg(test)]
    pub(crate) fn is_closed(&self) -> bool {
        self.inner.shared.lock().closed
    }

    /// The IDs of the entries that hold one, for a test.
    #[cfg(test)]
    pub(crate) fn ids(&self) -> Vec<u16> {
        self.inner.shared.lock().entries.keys().copied().collect()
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
        let question = asked(query);
        let (id, number, served) = {
            let mut waiting = self.inner.shared.lock();
            // Settled entries that reached their deadline with no reply count from now, so a dead
            // server reached only by races still drains. Where nothing waits on the connection, it
            // closes here, because no query is left to close it as it leaves.
            if !waiting.closed && waiting.abandoned(Instant::now()) >= DRAIN_AT {
                waiting.draining = true;
                if waiting.drained() {
                    self.inner.shared.close(&mut waiting);
                    return Err(Refusal::Drained);
                }
            }
            if waiting.closed || waiting.draining {
                return Err(Refusal::Closed);
            }
            if waiting.entries.len() >= MOST_PENDING {
                return Err(Refusal::Busy);
            }
            // At most 100 of 65536 IDs are taken, so a draw finds a free one at once.
            let id = loop {
                let id = self.inner.shared.draw();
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
                    limit: write_limit,
                    written_at: None,
                    settled: None,
                    question,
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
/// draining connection closes it. A query that a race settled leaves its written entry settled
/// until its deadline, which counts toward [`DRAIN_AT`] only after it, and starts no drain as it
/// leaves.
///
/// It holds the permit of the query too. The query stays counted where the writer took its frame,
/// or where the reader took the entry with an answer. A frame that never left its queue, a close
/// before the writer took it included, leaves the permit to its attempt, which gives back the
/// allowance. Found by review.
struct Leaving<'a, 'p, 's> {
    shared: &'a Arc<Shared>,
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
            let now = Instant::now();
            // A query that a race settled before the timeout of its attempt is kept apart until
            // then, with its ID and its place, and does not start a drain.
            if self.permit.settled()
                && let Some(until) = entry.written_at.map(|at| at + entry.limit)
                && now < until
            {
                entry.settled = Some(until);
            }
            if waiting.abandoned(now) >= DRAIN_AT {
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
                    entry.written_at = Some(Instant::now());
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

/// What a frame under the ID of a written query is to that query.
enum Heard {
    /// A reply to it: QR set, the opcode QUERY, one question that is its question, and a message
    /// that parses whole.
    Reply,
    /// A reply to another question that parses whole, which is dropped.
    Other,
    /// No reply to it: the header does not read or is no response to a standard query, the
    /// question section is empty, holds two or does not read, or the records do not parse.
    Broken,
}

/// What `frame` is to the query that asked `asked`. RFC 7766 section 7 matches a reply that
/// holds no question by its ID alone. Here such a frame closes the connection: a reply with no
/// question cannot show which question it answers, and the query fails at once under the rule of
/// the resend rather than at its timeout.
fn heard(asked: Option<&Question<'static>>, frame: &[u8]) -> Heard {
    let Ok(header) = Header::parse(frame) else {
        return Heard::Broken;
    };
    if header.flags.kind() != MessageKind::Response
        || header.flags.opcode() != Opcode::QUERY
        || header.qdcount() != 1
    {
        return Heard::Broken;
    }
    let Ok((question, _)) = Question::parse(frame, Header::LEN) else {
        return Heard::Broken;
    };
    // The whole message first, so a frame with another question and records that do not parse
    // closes the connection too, rather than pass as a reply to another question.
    if dns_proto::Message::parse(frame).is_err() {
        return Heard::Broken;
    }
    match asked == Some(&question) {
        true => Heard::Reply,
        false => Heard::Other,
    }
}

/// The question of `message`, where its header says one question and the question reads.
fn asked(message: &[u8]) -> Option<Question<'static>> {
    let header = Header::parse(message).ok()?;
    if header.qdcount() != 1 {
        return None;
    }
    Question::parse(message, Header::LEN)
        .ok()
        .map(|(question, _)| question.into_owned())
}

/// The reader task: hand each answer to the query of its ID and question, until the stream ends.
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
        // A frame for an ID that no entry holds, or for a query whose frame the writer has not
        // taken, is dropped. So is a reply to another question, and the entry keeps its ID and
        // its wait. The reply of a written query frees its ID, and a reply for
        // an abandoned entry goes nowhere. A frame under the ID of a written query that is no
        // reply to it closes the connection, so no ID is freed while its reply can still come.
        let heard = match waiting.entries.get(&id) {
            Some(entry) if entry.written => heard(entry.question.as_ref(), &bytes),
            Some(_) | None => Heard::Other,
        };
        match heard {
            Heard::Reply => {
                if let Some(entry) = waiting.entries.remove(&id) {
                    waiting.served = true;
                    if let Some(answer) = entry.answer {
                        let _ = answer.send(bytes);
                    }
                }
            }
            Heard::Other => {}
            Heard::Broken => {
                shared.close(&mut waiting);
                break;
            }
        }
        if waiting.drained() {
            shared.close(&mut waiting);
        }
    }
    shared.close(&mut shared.lock());
}

#[cfg(test)]
pub(crate) mod tests;
