//! The traits of `h3::quic` over a connection of quinn, for a server.
//!
//! Every octet of a stream of the peer goes through [`crate::frames::Reader`] before `h3` sees it,
//! so `h3` holds no undecoded octet of a stream between two calls. A frame that a stream gathers
//! takes room for its whole length in the budget of its connection, [`Limits::held_most`], before
//! its payload is read, and gives it back when it goes to `h3`. A stream that finds no room waits,
//! holding none, with one waker that each release wakes. Trailers keep their room until their
//! stream ends, because `h3` can keep them while it waits for the end.
//!
//! A stream lets its task go once in a while: after [`STREAK_HANDOFFS`] handoffs or
//! [`STREAK_OCTETS`] octets with no `Pending`, its next read answers `Pending` once and wakes the
//! task. Without it, a peer that never pauses its small frames keeps one poll of `h3` busy for
//! ever, and no deadline of the caller fires.
//!
//! A request stream:
//!
//! - reads in place, so a stop and an ID always find their stream;
//! - ends both halves at a breach of its reader: its receive side stops and its send side resets
//!   with the code of the breach, a writer that waits is woken, and no write or finish follows.
//!   A breach other than a frame past its bound closes the connection;
//! - resets and stops on a drop before its end, with `H3_REQUEST_REJECTED` while its head has not
//!   resolved and `H3_REQUEST_CANCELLED` after it ([`Streams::take`]). An answer of `h3` itself
//!   before the head resolved, such as 431, ends with FIN. A receive side that drops after a whole
//!   answer stops with `H3_NO_ERROR`;
//! - counts as abandoned where both halves drop before it was taken. `h3` keeps the ID of such a
//!   stream for the life of the connection, so past [`Limits::abandoned_most`] the connection
//!   closes with `H3_EXCESSIVE_LOAD`.
//!
//! A breach of the control stream, or of another unidirectional stream, closes the connection with
//! its code.

use std::collections::HashMap;
use std::collections::hash_map::Entry as Slot;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};

use bytes::{Buf, Bytes, BytesMut};
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use quinn::VarInt;

use crate::frames::{Breach, Kind, Reader, Room, Took};

/// The handoffs of one stream with no `Pending` after which it lets its task go once.
pub const STREAK_HANDOFFS: u32 = 64;

/// The octets of one stream with no `Pending` after which it lets its task go once.
pub const STREAK_OCTETS: usize = 64 * 1024;

/// The bounds of one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The request streams that can drop before their head resolved, in the life of the
    /// connection, before it closes.
    pub abandoned_most: usize,
    /// The octets of the frames that the streams of the connection can gather at once.
    pub held_most: usize,
}

impl Limits {
    /// The budget of a connection: the octets of the frames that its streams gather for `h3`.
    pub const HELD_MOST: usize = 256 * 1024;

    /// The most octets of the decoded field section of a request (RFC 9114 section 4.2.2).
    pub const FIELD_SECTION_MOST: u64 = 16 * 1024;

    /// The bounds of a connection that takes `streams` request streams at once: twice that many
    /// abandoned heads, and [`Limits::HELD_MOST`].
    #[must_use]
    pub fn for_streams(streams: u32) -> Self {
        Self {
            abandoned_most: usize::try_from(streams)
                .unwrap_or(usize::MAX)
                .saturating_mul(2),
            held_most: Self::HELD_MOST,
        }
    }
}

/// The number of a code of HTTP/3 as quinn takes it.
fn code(value: u64) -> VarInt {
    VarInt::from_u64(value).unwrap_or(VarInt::MAX)
}

/// The ID of a stream of quinn as `h3` takes it. quinn numbers its streams below 2^62, which `h3`
/// takes, so the refusal is for a stream that cannot exist.
fn id_of(id: quinn::StreamId) -> Result<StreamId, StreamErrorIncoming> {
    StreamId::try_from(u64::from(id)).map_err(|_| internal("a stream ID out of range"))
}

/// An internal error of the glue, which `h3` answers by closing the connection with
/// `H3_INTERNAL_ERROR`.
fn internal(why: &str) -> StreamErrorIncoming {
    StreamErrorIncoming::ConnectionErrorIncoming {
        connection_error: ConnectionErrorIncoming::InternalError(why.to_owned()),
    }
}

/// The error of a connection of quinn in the words of `h3`.
fn connection_error(error: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match error {
        quinn::ConnectionError::ApplicationClosed(close) => {
            ConnectionErrorIncoming::ApplicationClose {
                error_code: close.error_code.into_inner(),
            }
        }
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        other => ConnectionErrorIncoming::Undefined(Arc::new(other)),
    }
}

/// The error of a stream that quinn could not read.
fn read_error(error: quinn::ReadError) -> StreamErrorIncoming {
    match error {
        quinn::ReadError::Reset(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        quinn::ReadError::ConnectionLost(lost) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: connection_error(lost),
        },
        other => StreamErrorIncoming::Unknown(Box::new(other)),
    }
}

/// The error of a stream that quinn could not write.
fn write_error(error: quinn::WriteError) -> StreamErrorIncoming {
    match error {
        quinn::WriteError::Stopped(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        quinn::WriteError::ConnectionLost(lost) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: connection_error(lost),
        },
        other => StreamErrorIncoming::Unknown(Box::new(other)),
    }
}

/// The error of an act of a send side after a breach of its receive side.
fn after_breach(code: u64) -> StreamErrorIncoming {
    StreamErrorIncoming::StreamTerminated { error_code: code }
}

/// Keep `waker` in `slot`, unless the one there wakes the same task.
fn keep_waker(slot: &mut Option<Waker>, waker: &Waker) {
    if !slot.as_ref().is_some_and(|kept| kept.will_wake(waker)) {
        *slot = Some(waker.clone());
    }
}

/// A future of quinn, boxed so that a trait of `h3` can poll it again.
type Boxed<T> = Pin<Box<dyn Future<Output = Result<T, quinn::ConnectionError>> + Send + Sync>>;

/// What every stream of one connection shares.
struct Shared {
    connection: quinn::Connection,
    limits: Limits,
    state: Mutex<State>,
}

/// The budget of one connection: the room that its streams hold, and the stream that waits.
struct Budget {
    held: usize,
    most: usize,
    /// The waker of each stream that waits for room, by the number of its ID: one for each, kept
    /// until the stream gets room or ends.
    waiting: HashMap<u64, Waker>,
}

impl Budget {
    fn new(most: usize) -> Self {
        Self {
            held: 0,
            most,
            waiting: HashMap::new(),
        }
    }

    /// Take `octets` for the stream `key`, or keep `waker` as its one waker and say no. An empty
    /// budget always gives, so one frame passes whatever the bound.
    fn reserve(&mut self, key: u64, waker: &Waker, octets: usize) -> bool {
        if self.held > 0 && self.held.saturating_add(octets) > self.most {
            match self.waiting.entry(key) {
                Slot::Occupied(mut kept) if !kept.get().will_wake(waker) => {
                    kept.insert(waker.clone());
                }
                Slot::Occupied(_) => {}
                Slot::Vacant(slot) => {
                    slot.insert(waker.clone());
                }
            }
            return false;
        }
        self.waiting.remove(&key);
        self.held += octets;
        true
    }

    /// Give `octets` back, and give the wakers of every stream that waits, to wake.
    fn release(&mut self, octets: usize) -> HashMap<u64, Waker> {
        self.held = self.held.saturating_sub(octets);
        std::mem::take(&mut self.waiting)
    }
}

struct State {
    budget: Budget,
    /// The capacity of the buffers of the receive streams, which the tests read.
    buffered: usize,
    /// The request streams that are open, by the number of their ID.
    streams: HashMap<u64, Entry>,
    abandoned: usize,
}

impl State {
    fn new(limits: Limits) -> Self {
        Self {
            budget: Budget::new(limits.held_most),
            buffered: 0,
            streams: HashMap::new(),
            abandoned: 0,
        }
    }
}

struct Entry {
    request: Arc<Request>,
    /// The stop of the send side, until the caller takes it.
    stopped: Option<Stopped>,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take `octets` of the budget for the stream `key`, or keep its waker and say no.
    fn reserve(&self, cx: &Context<'_>, key: u64, octets: usize) -> bool {
        self.state().budget.reserve(key, cx.waker(), octets)
    }

    /// Give `octets` back, and wake every stream that waits.
    fn release(&self, octets: usize) {
        if octets == 0 {
            return;
        }
        let waiting = self.state().budget.release(octets);
        for waker in waiting.into_values() {
            waker.wake();
        }
    }

    /// The stream `key` ended: it waits no more.
    fn unwait(&self, key: u64) {
        self.state().budget.waiting.remove(&key);
    }

    /// A receive stream's buffer went from `before` octets of capacity to `after`.
    fn buffered(&self, before: usize, after: usize) {
        if before != after {
            let mut state = self.state();
            state.buffered = state.buffered.saturating_sub(before) + after;
        }
    }

    /// The last half of the request stream `key` dropped.
    fn retire(&self, key: u64) {
        let mut state = self.state();
        let Some(entry) = state.streams.remove(&key) else {
            return;
        };
        if entry.request.taken.load(Ordering::SeqCst) {
            return;
        }
        state.abandoned += 1;
        if state.abandoned > self.limits.abandoned_most {
            drop(state);
            self.connection.close(
                code(Code::H3_EXCESSIVE_LOAD.value()),
                b"too many abandoned requests",
            );
        }
    }
}

/// What the two halves of one request stream share.
struct Request {
    send: Mutex<SendState>,
    empty_data: AtomicU64,
    /// The pseudo-header fields of the head are malformed (`crate::head`).
    malformed_head: AtomicBool,
    /// The head resolved, and the caller took the stream.
    taken: AtomicBool,
    halves: AtomicU8,
}

struct SendState {
    stream: quinn::SendStream,
    /// It finished or reset, so a drop leaves it.
    closed: bool,
    /// It finished: the answer is whole.
    finished: bool,
    /// It reset: after a finish too, where quinn still held bytes of it.
    reset: bool,
    /// Some octet of an answer went out.
    wrote: bool,
    /// The code of a breach of the receive side, which every later act of the send side keeps.
    breach: Option<u64>,
    /// The waker of a write that waits for credit, which a breach wakes.
    writer: Option<Waker>,
}

impl Request {
    fn send(&self) -> MutexGuard<'_, SendState> {
        self.send.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The code of a drop before the end: a cancel once the caller took the stream, and else a
    /// refusal, which tells the client that nothing ran.
    fn drop_code(&self) -> u64 {
        if self.taken.load(Ordering::SeqCst) {
            Code::H3_REQUEST_CANCELLED.value()
        } else {
            Code::H3_REQUEST_REJECTED.value()
        }
    }

    /// Reset the send side with `wanted`, or with the code of a breach, unless it reset or closed
    /// otherwise. A send side that finished still resets: quinn then drops the bytes of it that
    /// the peer did not acknowledge, and refuses where none is left.
    fn reset(&self, wanted: u64) {
        let mut send = self.send();
        if !send.reset && (!send.closed || send.finished) {
            let reset = send.breach.unwrap_or(wanted);
            let _ = send.stream.reset(code(reset));
            send.closed = true;
            send.reset = true;
        }
    }

    /// The receive side breached with `breach`: the send side resets with its code, and a write
    /// that waits wakes to find it.
    fn breach(&self, breach: u64) {
        let writer = {
            let mut send = self.send();
            send.breach = Some(breach);
            if !send.closed {
                let _ = send.stream.reset(code(breach));
                send.closed = true;
                send.reset = true;
            }
            send.writer.take()
        };
        if let Some(writer) = writer {
            writer.wake();
        }
    }

    /// Whether the answer went out whole.
    fn finished(&self) -> bool {
        self.send().finished
    }

    /// The send side dropped, with `partial` where a frame was still going out. Before the head
    /// resolved, an answer that `h3` wrote whole itself, such as 431, ends with FIN. Any other drop
    /// before the end resets, a frame cut in the middle too, so a client never takes a cut frame
    /// for an answer.
    fn send_dropped(&self, partial: bool) {
        let taken = self.taken.load(Ordering::SeqCst);
        let mut send = self.send();
        if send.closed {
            return;
        }
        if !taken && send.wrote && !partial && send.breach.is_none() {
            let _ = send.stream.finish();
            send.closed = true;
            send.finished = true;
            return;
        }
        drop(send);
        self.reset(self.drop_code());
    }
}

/// The handle of the request streams and of the budget of one connection, for the caller of `h3`.
#[derive(Clone)]
pub struct Streams(Arc<Shared>);

impl Streams {
    /// Take the request stream `id`, whose head resolved: its drop is a cancel from now on, and the
    /// caller gets the stop of its send side and the count of its empty DATA frames. `None` for a
    /// stream that this connection does not hold, or that was taken before.
    #[must_use]
    pub fn take(&self, id: StreamId) -> Option<Taken> {
        let mut state = self.0.state();
        let entry = state.streams.get_mut(&id.into_inner())?;
        let stopped = entry.stopped.take()?;
        entry.request.taken.store(true, Ordering::SeqCst);
        Some(Taken {
            stopped,
            progress: Progress(Arc::clone(&entry.request)),
        })
    }

    /// The octets of the budget that the streams of the connection hold now.
    #[must_use]
    pub fn held(&self) -> usize {
        self.0.state().budget.held
    }

    /// The streams that wait for room in the budget.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.0.state().budget.waiting.len()
    }

    /// The capacity of the buffers that the receive streams keep between two calls.
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.0.state().buffered
    }

    /// The request streams that are open.
    #[must_use]
    pub fn open(&self) -> usize {
        self.0.state().streams.len()
    }

    /// The request streams abandoned before their head resolved.
    #[must_use]
    pub fn abandoned(&self) -> usize {
        self.0.state().abandoned
    }
}

/// A request stream that the caller took.
pub struct Taken {
    /// The stop of its send side by the peer.
    pub stopped: Stopped,
    /// What its reader counts.
    pub progress: Progress,
}

/// How the send side of a request stream ended, as [`Stopped`] gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// The peer stopped it with this code.
    Code(u64),
    /// The connection was lost.
    Lost,
    /// It finished, and the peer has all of it.
    Finished,
}

/// The future of quinn's `SendStream::stopped`.
type StoppedFuture =
    Pin<Box<dyn Future<Output = Result<Option<VarInt>, quinn::StoppedError>> + Send + Sync>>;

/// The stop of the send side of a request stream by the peer: quinn's `SendStream::stopped`.
pub struct Stopped(StoppedFuture);

impl Future for Stopped {
    type Output = Stop;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Stop> {
        Poll::Ready(match ready!(self.0.as_mut().poll(cx)) {
            Ok(Some(stopped)) => Stop::Code(stopped.into_inner()),
            Ok(None) => Stop::Finished,
            Err(_) => Stop::Lost,
        })
    }
}

/// What the reader of a request stream counts.
#[derive(Clone)]
pub struct Progress(Arc<Request>);

impl Progress {
    /// The empty DATA frames whose head the reader passed, counted before `h3` saw them.
    #[must_use]
    pub fn empty_data(&self) -> u64 {
        self.0.empty_data.load(Ordering::SeqCst)
    }

    /// Whether the pseudo-header fields of the head are malformed, as [`crate::head`] reads them
    /// before `h3` folds them. The caller refuses such a request with `H3_MESSAGE_ERROR` (RFC 9114
    /// section 4.3).
    #[must_use]
    pub fn malformed_head(&self) -> bool {
        self.0.malformed_head.load(Ordering::SeqCst)
    }
}

/// One connection of quinn, as the server of `h3` takes it.
pub struct Connection {
    shared: Arc<Shared>,
    opener: Opener,
    accepting_uni: Option<Boxed<quinn::RecvStream>>,
    accepting_bi: Option<Boxed<(quinn::SendStream, quinn::RecvStream)>>,
}

impl Connection {
    /// The glue over `connection`, with `limits`.
    #[must_use]
    pub fn new(connection: quinn::Connection, limits: Limits) -> Self {
        Self {
            opener: Opener::new(connection.clone()),
            shared: Arc::new(Shared {
                connection,
                limits,
                state: Mutex::new(State::new(limits)),
            }),
            accepting_uni: None,
            accepting_bi: None,
        }
    }

    /// The handle of its request streams and of its budget.
    #[must_use]
    pub fn streams(&self) -> Streams {
        Streams(Arc::clone(&self.shared))
    }
}

impl<B: Buf> quic::Connection<B> for Connection {
    type RecvStream = RecvStream;
    type OpenStreams = Opener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let connection = &self.shared.connection;
        let accepting = self.accepting_uni.get_or_insert_with(|| {
            let connection = connection.clone();
            Box::pin(async move { connection.accept_uni().await })
        });
        let accepted = ready!(accepting.as_mut().poll(cx));
        self.accepting_uni = None;
        let recv = accepted.map_err(connection_error)?;
        Poll::Ready(
            RecvStream::new(recv, Kind::Unidirectional, None, Arc::clone(&self.shared)).map_err(
                |_| {
                    ConnectionErrorIncoming::InternalError(String::from("a stream ID out of range"))
                },
            ),
        )
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let connection = &self.shared.connection;
        let accepting = self.accepting_bi.get_or_insert_with(|| {
            let connection = connection.clone();
            Box::pin(async move { connection.accept_bi().await })
        });
        let accepted = ready!(accepting.as_mut().poll(cx));
        self.accepting_bi = None;
        let (send, recv) = accepted.map_err(connection_error)?;
        Poll::Ready(BidiStream::new(send, recv, &self.shared).map_err(|_| {
            ConnectionErrorIncoming::InternalError(String::from("a stream ID out of range"))
        }))
    }

    fn opener(&self) -> Self::OpenStreams {
        Opener::new(self.shared.connection.clone())
    }
}

impl<B: Buf> quic::OpenStreams<B> for Connection {
    type BidiStream = BidiStream<B>;
    type SendStream = SendStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        quic::OpenStreams::<B>::poll_open_bidi(&mut self.opener, cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        quic::OpenStreams::<B>::poll_open_send(&mut self.opener, cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        quic::OpenStreams::<B>::close(&mut self.opener, code, reason);
    }
}

/// What opens the unidirectional streams of the server: its control stream and its streams of
/// QPACK. A server opens no request stream.
pub struct Opener {
    connection: quinn::Connection,
    opening_uni: Option<Boxed<quinn::SendStream>>,
}

impl Opener {
    fn new(connection: quinn::Connection) -> Self {
        Self {
            connection,
            opening_uni: None,
        }
    }
}

impl Clone for Opener {
    fn clone(&self) -> Self {
        Self::new(self.connection.clone())
    }
}

impl<B: Buf> quic::OpenStreams<B> for Opener {
    type BidiStream = BidiStream<B>;
    type SendStream = SendStream<B>;

    fn poll_open_bidi(
        &mut self,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        Poll::Ready(Err(internal("a server opens no request stream")))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let connection = &self.connection;
        let opening = self.opening_uni.get_or_insert_with(|| {
            let connection = connection.clone();
            Box::pin(async move { connection.open_uni().await })
        });
        let opened = ready!(opening.as_mut().poll(cx));
        self.opening_uni = None;
        let send = opened.map_err(|lost| StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: connection_error(lost),
        })?;
        Poll::Ready(Ok(SendStream {
            id: id_of(send.id())?,
            side: SendSide::Plain(send),
            writing: None,
        }))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.connection.close(self::code(code.value()), reason);
    }
}

/// The send side of a stream.
pub struct SendStream<B: Buf> {
    id: StreamId,
    side: SendSide,
    writing: Option<WriteBuf<B>>,
}

enum SendSide {
    /// A unidirectional stream of the server, which quinn finishes on its drop.
    Plain(quinn::SendStream),
    /// The send side of a request stream.
    Request {
        request: Arc<Request>,
        shared: Arc<Shared>,
        key: u64,
    },
}

impl<B: Buf> Drop for SendStream<B> {
    fn drop(&mut self) {
        if let SendSide::Request {
            request,
            shared,
            key,
        } = &self.side
        {
            let partial = self.writing.as_ref().is_some_and(Buf::has_remaining);
            request.send_dropped(partial);
            half_dropped(request, shared, *key);
        }
    }
}

/// One half of the request stream `key` dropped. The last one retires it.
fn half_dropped(request: &Request, shared: &Shared, key: u64) {
    if request.halves.fetch_sub(1, Ordering::SeqCst) == 1 {
        shared.retire(key);
    }
}

impl<B: Buf> quic::SendStream<B> for SendStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        let Some(data) = self.writing.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match &mut self.side {
            SendSide::Plain(stream) => {
                while data.has_remaining() {
                    let written = ready!(Pin::new(&mut *stream).poll_write(cx, data.chunk()))
                        .map_err(write_error)?;
                    data.advance(written);
                }
            }
            SendSide::Request { request, .. } => {
                let mut send = request.send();
                while data.has_remaining() {
                    if let Some(code) = send.breach {
                        return Poll::Ready(Err(after_breach(code)));
                    }
                    match Pin::new(&mut send.stream).poll_write(cx, data.chunk()) {
                        Poll::Ready(written) => {
                            let written = written.map_err(write_error)?;
                            send.wrote = true;
                            data.advance(written);
                        }
                        Poll::Pending => {
                            keep_waker(&mut send.writer, cx.waker());
                            return Poll::Pending;
                        }
                    }
                }
                send.writer = None;
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if let SendSide::Request { request, .. } = &self.side
            && let Some(code) = request.send().breach
        {
            return Err(after_breach(code));
        }
        if self.writing.is_some() {
            return Err(internal("a write while the last one is not out"));
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        let finished = match &mut self.side {
            SendSide::Plain(stream) => stream.finish(),
            SendSide::Request { request, .. } => {
                let mut send = request.send();
                if let Some(code) = send.breach {
                    return Poll::Ready(Err(after_breach(code)));
                }
                send.closed = true;
                send.finished = true;
                send.stream.finish()
            }
        };
        Poll::Ready(finished.map_err(|closed| StreamErrorIncoming::Unknown(Box::new(closed))))
    }

    fn reset(&mut self, reset_code: u64) {
        match &mut self.side {
            SendSide::Plain(stream) => {
                let _ = stream.reset(code(reset_code));
            }
            SendSide::Request { request, .. } => request.reset(reset_code),
        }
    }

    fn send_id(&self) -> StreamId {
        self.id
    }
}

/// The receive side of a stream of the peer, through its reader.
pub struct RecvStream {
    stream: quinn::RecvStream,
    id: StreamId,
    /// The number of its ID, the key of its waker and of its request.
    key: u64,
    reader: Reader,
    gathered: BytesMut,
    /// The octets of the budget that this stream holds: the length of the frame that it gathers.
    charged: usize,
    /// The room of trailers that went to `h3`, which can keep them until the end of the stream.
    trailers: Option<usize>,
    /// The peer ended it, it failed, or it was stopped, so a drop leaves it.
    ended: bool,
    /// The handoffs and the octets since the last `Pending`.
    streak: (u32, usize),
    /// The first HEADERS frame, the head of a request, went through [`crate::head`].
    head_read: bool,
    /// The capacity of its buffer, as the budget last counted it.
    counted: usize,
    request: Option<Arc<Request>>,
    shared: Arc<Shared>,
}

impl RecvStream {
    fn new(
        stream: quinn::RecvStream,
        kind: Kind,
        request: Option<Arc<Request>>,
        shared: Arc<Shared>,
    ) -> Result<Self, StreamErrorIncoming> {
        Ok(Self {
            id: id_of(stream.id())?,
            key: u64::from(stream.id()),
            stream,
            reader: Reader::new(kind),
            gathered: BytesMut::new(),
            charged: 0,
            trailers: None,
            ended: false,
            streak: (0, 0),
            head_read: false,
            counted: 0,
            request,
            shared,
        })
    }

    /// Give back the room of the frame that this stream gathers.
    fn release(&mut self) {
        self.shared.release(std::mem::take(&mut self.charged));
    }

    /// The stream ends: it gives back all its room, its trailers too, and its buffer, and waits no
    /// more.
    fn finish_reading(&mut self) {
        self.ended = true;
        self.gathered = BytesMut::new();
        self.release();
        let trailers = self.trailers.take().unwrap_or(0);
        self.shared.release(trailers);
        self.shared.unwait(self.key);
    }

    /// The reader breached. A frame past its bound on a request stream ends both halves with its
    /// code. Any other breach closes the connection.
    fn breached(&mut self, breach: Breach) -> StreamErrorIncoming {
        self.finish_reading();
        let value = breach.code();
        if let Some(request) = &self.request {
            let _ = self.stream.stop(code(value));
            request.breach(value);
            if !breach.ends_the_connection() {
                return StreamErrorIncoming::StreamTerminated { error_code: value };
            }
        }
        self.shared
            .connection
            .close(code(value), b"a frame that cannot be read");
        StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: ConnectionErrorIncoming::ApplicationClose { error_code: value },
        }
    }

    /// Hand what was gathered to `h3`, and give back its room, but for trailers, whose room stays
    /// until the end of the stream. The buffer goes with it, so no allocation stays behind.
    fn hand(&mut self) -> Option<Bytes> {
        if self.reader.trailing() && self.trailers.is_none() {
            self.trailers = Some(std::mem::take(&mut self.charged));
        }
        self.release();
        let handed = std::mem::take(&mut self.gathered).freeze();
        if let Some(request) = &self.request
            && !self.head_read
            && let Some(malformed) = crate::head::malformed_request(&handed)
        {
            self.head_read = true;
            request.malformed_head.store(malformed, Ordering::SeqCst);
        }
        self.streak.0 += 1;
        self.streak.1 += handed.len();
        (!handed.is_empty()).then_some(handed)
    }

    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        if self.streak.0 >= STREAK_HANDOFFS || self.streak.1 >= STREAK_OCTETS {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        loop {
            let room = match self.reader.room() {
                Err(breach) => return Poll::Ready(Err(self.breached(breach))),
                Ok(Room::Ended) => return Poll::Ready(Ok(None)),
                Ok(Room::Read(room)) => room,
            };
            // A frame other than DATA takes room for its whole length before its payload is read,
            // so a stream that holds room always ends its frame, and one that waits holds none. The
            // head of a frame, at most 16 octets, and DATA, which goes on at once, take none.
            if let Some(length) = self.reader.gathering()
                && self.charged == 0
            {
                if !self.shared.reserve(cx, self.key, length) {
                    return Poll::Pending;
                }
                self.charged = length;
            }
            let start = self.gathered.len();
            self.gathered.resize(start + room, 0);
            let polled = self.stream.poll_read(cx, &mut self.gathered[start..]);
            let read = match polled {
                Poll::Ready(Ok(read)) => read,
                Poll::Ready(Err(error)) => {
                    self.finish_reading();
                    return Poll::Ready(Err(read_error(error)));
                }
                Poll::Pending => {
                    // A part of DATA that never came keeps no buffer.
                    if start == 0 {
                        self.gathered = BytesMut::new();
                    } else {
                        self.gathered.truncate(start);
                    }
                    return Poll::Pending;
                }
            };
            self.gathered.truncate(start + read);
            if read == 0 {
                // An end inside a frame is an error of the connection (RFC 9114 section 7.1),
                // and never a clean end: `h3` would reach an assert.
                if self.reader.cut() {
                    return Poll::Ready(Err(self.breached(Breach::Cut)));
                }
                self.reader.ended();
                self.finish_reading();
                return Poll::Ready(Ok(None));
            }
            let took = self.reader.took(&self.gathered[start..]);
            if let Some(request) = &self.request {
                request
                    .empty_data
                    .store(self.reader.empty_data(), Ordering::SeqCst);
            }
            match took {
                Ok(Took::Hand) => return Poll::Ready(Ok(self.hand())),
                Ok(Took::Gather) => {}
                Err(breach) => return Poll::Ready(Err(self.breached(breach))),
            }
        }
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        let ended = self.ended;
        self.finish_reading();
        self.shared.buffered(self.counted, 0);
        if let Some(request) = &self.request {
            if !ended {
                let stop = if request.finished() {
                    Code::H3_NO_ERROR.value()
                } else {
                    request.send().breach.unwrap_or_else(|| request.drop_code())
                };
                let _ = self.stream.stop(code(stop));
            }
            half_dropped(request, &self.shared, self.key);
        }
    }
}

impl quic::RecvStream for RecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        let polled = self.poll_read(cx);
        if polled.is_pending() {
            self.streak = (0, 0);
        }
        let capacity = self.gathered.capacity();
        self.shared.buffered(self.counted, capacity);
        self.counted = capacity;
        polled
    }

    fn stop_sending(&mut self, error_code: u64) {
        let _ = self.stream.stop(code(error_code));
        self.ended = true;
        self.gathered = BytesMut::new();
        self.release();
        self.shared.unwait(self.key);
        self.shared.buffered(self.counted, 0);
        self.counted = 0;
    }

    fn recv_id(&self) -> StreamId {
        self.id
    }
}

/// A request stream: its send side and its receive side.
pub struct BidiStream<B: Buf> {
    send: SendStream<B>,
    recv: RecvStream,
}

impl<B: Buf> BidiStream<B> {
    fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        shared: &Arc<Shared>,
    ) -> Result<Self, StreamErrorIncoming> {
        let id = id_of(send.id())?;
        let key = id.into_inner();
        let stopped = Stopped(Box::pin(send.stopped()));
        let request = Arc::new(Request {
            send: Mutex::new(SendState {
                stream: send,
                closed: false,
                finished: false,
                reset: false,
                wrote: false,
                breach: None,
                writer: None,
            }),
            empty_data: AtomicU64::new(0),
            malformed_head: AtomicBool::new(false),
            taken: AtomicBool::new(false),
            halves: AtomicU8::new(2),
        });
        shared.state().streams.insert(
            key,
            Entry {
                request: Arc::clone(&request),
                stopped: Some(stopped),
            },
        );
        let recv = RecvStream::new(
            recv,
            Kind::Request,
            Some(Arc::clone(&request)),
            Arc::clone(shared),
        )?;
        Ok(Self {
            send: SendStream {
                id,
                side: SendSide::Request {
                    request,
                    shared: Arc::clone(shared),
                    key,
                },
                writing: None,
            },
            recv,
        })
    }
}

impl<B: Buf> quic::SendStream<B> for BidiStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        quic::SendStream::<B>::reset(&mut self.send, reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.send.id
    }
}

impl<B: Buf> quic::RecvStream for BidiStream<B> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.id
    }
}

impl<B: Buf> quic::BidiStream<B> for BidiStream<B> {
    type SendStream = SendStream<B>;
    type RecvStream = RecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

#[cfg(test)]
mod tests;
