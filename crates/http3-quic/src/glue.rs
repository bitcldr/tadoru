//! The traits of `h3::quic` over a connection of quinn, for a server (ADR-367).
//!
//! Every octet of a stream of the peer goes through [`crate::frames::Reader`] before `h3` sees it,
//! so `h3` holds no undecoded octet of a stream between two calls.
//!
//! A request stream:
//!
//! - reads in place, so a stop and an ID always find their stream (review H3C-P-001);
//! - ends both halves at a breach of its reader: its receive side stops and its send side resets
//!   with the code of the breach, a writer that waits is woken, and no write or finish follows
//!   (review H3-Q-005). A breach other than a frame past its bound closes the connection;
//! - resets and stops on a drop before its end with `H3_REQUEST_CANCELLED`. A receive side that
//!   drops after a whole answer stops with `H3_NO_ERROR`.
//!
//! A breach of the control stream, or of another unidirectional stream, closes the connection with
//! its code.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};

use bytes::{Buf, Bytes, BytesMut};
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use quinn::VarInt;

use crate::frames::{Breach, Kind, Reader, Room, Took};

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
}

/// What the two halves of one request stream share.
struct Request {
    send: Mutex<SendState>,
}

struct SendState {
    stream: quinn::SendStream,
    /// It finished or reset, so a drop leaves it.
    closed: bool,
    /// It finished: the answer is whole.
    finished: bool,
    /// Some octet of an answer went out.
    wrote: bool,
    /// The code of a breach of the receive side, which every later act of the send side keeps.
    breach: Option<u64>,
    /// The waker of a write that waits for credit, which a breach wakes (review H3-X-104).
    writer: Option<Waker>,
}

impl Request {
    fn send(&self) -> MutexGuard<'_, SendState> {
        self.send.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The code of a drop before the end: a cancel.
    fn drop_code(&self) -> u64 {
        Code::H3_REQUEST_CANCELLED.value()
    }

    /// Reset the send side with `wanted`, or with the code of a breach, unless it closed.
    fn reset(&self, wanted: u64) {
        let mut send = self.send();
        if !send.closed {
            let reset = send.breach.unwrap_or(wanted);
            let _ = send.stream.reset(code(reset));
            send.closed = true;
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

    /// The send side dropped: a drop before the end resets.
    fn send_dropped(&self) {
        self.reset(self.drop_code());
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
    /// The glue over `connection`.
    #[must_use]
    pub fn new(connection: quinn::Connection) -> Self {
        Self {
            opener: Opener::new(connection.clone()),
            shared: Arc::new(Shared { connection }),
            accepting_uni: None,
            accepting_bi: None,
        }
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
            request.send_dropped();
            let _ = (shared, key);
        }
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
    reader: Reader,
    gathered: BytesMut,
    /// The peer ended it, it failed, or it was stopped, so a drop leaves it.
    ended: bool,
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
            stream,
            reader: Reader::new(kind),
            gathered: BytesMut::new(),
            ended: false,
            request,
            shared,
        })
    }

    /// The stream ends, and gives back its buffer.
    fn finish_reading(&mut self) {
        self.ended = true;
        self.gathered = BytesMut::new();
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

    /// Hand what was gathered to `h3`. The buffer goes with it.
    fn hand(&mut self) -> Option<Bytes> {
        let handed = std::mem::take(&mut self.gathered).freeze();
        (!handed.is_empty()).then_some(handed)
    }

    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        loop {
            let room = match self.reader.room() {
                Err(breach) => return Poll::Ready(Err(self.breached(breach))),
                Ok(Room::Ended) => return Poll::Ready(Ok(None)),
                Ok(Room::Read(room)) => room,
            };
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
                    self.gathered.truncate(start);
                    return Poll::Pending;
                }
            };
            self.gathered.truncate(start + read);
            if read == 0 {
                // An end inside a frame is an error of the connection (RFC 9114 section 7.1),
                // and never a clean end: `h3` would reach an assert (review H3-X-101).
                if self.reader.cut() {
                    return Poll::Ready(Err(self.breached(Breach::Cut)));
                }
                self.reader.ended();
                self.finish_reading();
                return Poll::Ready(Ok(None));
            }
            let took = self.reader.took(&self.gathered[start..]);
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
        if let Some(request) = &self.request
            && !ended
        {
            let stop = if request.finished() {
                Code::H3_NO_ERROR.value()
            } else {
                request.send().breach.unwrap_or_else(|| request.drop_code())
            };
            let _ = self.stream.stop(code(stop));
        }
    }
}

impl quic::RecvStream for RecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.poll_read(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        let _ = self.stream.stop(code(error_code));
        self.ended = true;
        self.gathered = BytesMut::new();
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
        let request = Arc::new(Request {
            send: Mutex::new(SendState {
                stream: send,
                closed: false,
                finished: false,
                wrote: false,
                breach: None,
                writer: None,
            }),
        });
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
