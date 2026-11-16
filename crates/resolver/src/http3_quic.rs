//! The QUIC streams that `h3` runs on, over quinn, for the client of DNS over HTTPS on HTTP/3.
//!
//! `h3` is the library of HTTP/3 and quinn the library of QUIC (ADR-001). This module is the glue
//! between the two: the traits of `h3::quic` over the connection and the streams of quinn. It parses
//! no frame of HTTP/3 and no QPACK, and it knows no DNS. It takes the place of `h3-quinn` for the
//! client alone, for three rules that `h3-quinn` 0.0.10 does not keep (ADR-360, decision 660):
//!
//! - A read never takes its stream away. `h3-quinn` moves the stream into a read that waits, and a
//!   stop of the stream then finds none and panics (review H3C-P-001). Here a read polls the stream
//!   in place, so a stop, an ID and a drop always find it.
//! - Each stream of the peer takes a bound of octets. `h3` buffers a whole frame other than DATA
//!   before it decodes it, and each read gives the peer more credit, so the receive windows alone do
//!   not bound that buffer (review H3C-P-003). A request stream takes at most
//!   [`REQUEST_STREAM_MOST`] octets, and a unidirectional stream of the peer at most
//!   [`PEER_STREAM_MOST`] in its life. Past its bound, a read fails as an internal error, which
//!   closes the connection with `H3_INTERNAL_ERROR`.
//! - A request stream that drops before its own end resets its send side and stops its receive
//!   side with `H3_REQUEST_CANCELLED` (RFC 9114 section 4.1.1), in every phase, also while `h3`
//!   writes its HEADERS (review H3C-P-002). quinn's own drop finishes the send side, so a server
//!   would go on with a query that nobody waits for.
//!
//! The stream of a request marks [`Opened`] when quinn opens it, so the caller counts a query as
//! sent once its stream holds credit, the rule of DoQ.
//!
//! `resolver::testing::Peer::over_http3`, a server of the tests of other crates, runs the server
//! of `h3` on this glue too. Its request streams then take the drop rules of a client, which no
//! such test reads (review H3C-A-011).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{IdleTimeout, TransportConfig, VarInt};

use crate::connections::IDLE_LIMIT;

/// The most octets that the receive side of one request stream hands to `h3`: the size of its
/// receive window. A header section of 16 KiB, a body of 65535 octets, trailers, the framing and
/// unknown frames all fit below it.
pub(crate) const REQUEST_STREAM_MOST: usize = 128 * 1024;

/// The most octets that one unidirectional stream of the peer hands to `h3` in its life: the
/// control stream and the two QPACK streams. With a QPACK table of capacity 0, the QPACK streams
/// carry almost nothing, and the control stream a SETTINGS and a GOAWAY or two.
pub(crate) const PEER_STREAM_MOST: usize = 16 * 1024;

/// The most octets of one read.
const CHUNK: usize = 16 * 1024;

/// The decoded size of a header section of a response or of its trailers, at most (RFC 9114
/// section 4.2.2). `h3` sends it in its SETTINGS and refuses a larger section.
pub(crate) const HEADER_SECTION_MOST: u64 = 16 * 1024;

/// The unidirectional streams that the peer may open: the control stream and the two QPACK
/// streams (RFC 9114 section 6.2).
const PEER_UNIDIRECTIONAL: u32 = 3;

/// The receive window of one stream, and of the connection.
const STREAM_WINDOW: u32 = 128 * 1024;
const CONNECTION_WINDOW: u32 = 1024 * 1024;

tokio::task_local! {
    /// The mark of the request whose `send_request` polls in this task.
    static OPENED: Arc<AtomicBool>;
}

/// The mark that a request's stream is open. [`Opened::scope`] runs `send_request` of `h3`, which
/// polls [`quic::OpenStreams::poll_open_bidi`] in the task of its caller, and the open of the stream
/// sets the mark.
#[derive(Debug, Clone, Default)]
pub(crate) struct Opened(Arc<AtomicBool>);

impl Opened {
    /// Run `future` with this mark, so a stream that it opens sets it.
    pub(crate) async fn scope<F: Future>(&self, future: F) -> F::Output {
        OPENED.scope(Arc::clone(&self.0), future).await
    }

    /// Whether the stream of the request is open.
    pub(crate) fn is_set(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// The configuration of quinn for a connection of HTTP/3 to an upstream, on `crypto`, the client of
/// `TlsClients` with the ALPN `h3`.
///
/// The peer may open the three unidirectional streams of RFC 9114 section 6.2 and no
/// bidirectional one. The idle timeout is the one of the pool, with no keep-alive, as for DoQ.
pub(crate) fn client_config(crypto: Arc<QuicClientConfig>) -> quinn::ClientConfig {
    let mut transport = TransportConfig::default();
    let idle = u32::try_from(IDLE_LIMIT.as_millis()).unwrap_or(u32::MAX);
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(0))
        .max_concurrent_uni_streams(VarInt::from_u32(PEER_UNIDIRECTIONAL))
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .receive_window(VarInt::from_u32(CONNECTION_WINDOW))
        .max_idle_timeout(Some(IdleTimeout::from(VarInt::from_u32(idle))))
        .keep_alive_interval(None);
    let mut client = quinn::ClientConfig::new(crypto);
    client.transport_config(Arc::new(transport));
    client
}

/// The builder of `h3` for a connection to an upstream: a header section of at most
/// [`HEADER_SECTION_MOST`] octets, decoded, and no grease.
///
/// No grease, because `h3` 0.0.8 drops the frame of the control stream that it just read while its
/// own grease stream waits for credit. A server that grants three unidirectional streams would
/// then make the client lose its GOAWAY (decision 659, Q4). `h3` sends no setting of QPACK, so the
/// table of the server stays at capacity 0 with no blocked stream (RFC 9204 section 5), and both
/// sides encode with the static table alone.
pub(crate) fn builder() -> h3::client::Builder {
    let mut builder = h3::client::builder();
    builder
        .max_field_section_size(HEADER_SECTION_MOST)
        .send_grease(false);
    builder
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

/// The octets that a receive stream may still hand on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Bound {
    left: usize,
}

/// A read past the bound of its stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Over;

impl Bound {
    /// A bound of `most` octets.
    pub(crate) const fn new(most: usize) -> Self {
        Self { left: most }
    }

    /// The size of the next read: one octet more than is left, at most [`CHUNK`], so a read past
    /// the bound shows at its first octet over it.
    pub(crate) fn room(self) -> usize {
        self.left.saturating_add(1).min(CHUNK)
    }

    /// Take `octets` that a read gave, or refuse them where they pass the bound.
    pub(crate) fn take(&mut self, octets: usize) -> Result<(), Over> {
        self.left = self.left.checked_sub(octets).ok_or(Over)?;
        Ok(())
    }
}

/// A future of quinn, boxed so that a trait of `h3` can poll it again.
type Boxed<T> = Pin<Box<dyn Future<Output = Result<T, quinn::ConnectionError>> + Send + Sync>>;

/// One connection of quinn, as `h3` takes it.
pub(crate) struct Connection {
    connection: quinn::Connection,
    opener: Opener,
    accepting_uni: Option<Boxed<quinn::RecvStream>>,
    accepting_bi: Option<Boxed<(quinn::SendStream, quinn::RecvStream)>>,
}

impl Connection {
    /// The glue over `connection`.
    pub(crate) fn new(connection: quinn::Connection) -> Self {
        Self {
            opener: Opener::new(connection.clone()),
            connection,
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
        let connection = &self.connection;
        let accepting = self.accepting_uni.get_or_insert_with(|| {
            let connection = connection.clone();
            Box::pin(async move { connection.accept_uni().await })
        });
        let accepted = ready!(accepting.as_mut().poll(cx));
        self.accepting_uni = None;
        let recv = accepted.map_err(connection_error)?;
        Poll::Ready(RecvStream::new(recv, PEER_STREAM_MOST, false).map_err(|_| {
            ConnectionErrorIncoming::InternalError(String::from("a stream ID out of range"))
        }))
    }

    /// The limit of 0 of the client keeps the peer from opening a bidirectional stream, so for the
    /// client this never ends with a stream, and `h3` would refuse one with
    /// `H3_STREAM_CREATION_ERROR`. The test server of `resolver::testing` takes its requests here.
    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let connection = &self.connection;
        let accepting = self.accepting_bi.get_or_insert_with(|| {
            let connection = connection.clone();
            Box::pin(async move { connection.accept_bi().await })
        });
        let accepted = ready!(accepting.as_mut().poll(cx));
        self.accepting_bi = None;
        let (send, recv) = accepted.map_err(connection_error)?;
        Poll::Ready(BidiStream::new(send, recv).map_err(|_| {
            ConnectionErrorIncoming::InternalError(String::from("a stream ID out of range"))
        }))
    }

    fn opener(&self) -> Self::OpenStreams {
        Opener::new(self.connection.clone())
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

/// What opens the streams of one connection. A clone opens its own, so a request that drops drops
/// the open that it waits for, and quinn opens nothing for it: quinn opens a stream at the poll
/// that finds credit, not before.
pub(crate) struct Opener {
    connection: quinn::Connection,
    opening_bi: Option<Boxed<(quinn::SendStream, quinn::RecvStream)>>,
    opening_uni: Option<Boxed<quinn::SendStream>>,
}

impl Opener {
    fn new(connection: quinn::Connection) -> Self {
        Self {
            connection,
            opening_bi: None,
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
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let connection = &self.connection;
        let opening = self.opening_bi.get_or_insert_with(|| {
            let connection = connection.clone();
            Box::pin(async move { connection.open_bi().await })
        });
        let opened = ready!(opening.as_mut().poll(cx));
        self.opening_bi = None;
        let (send, recv) = opened.map_err(|lost| StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: connection_error(lost),
        })?;
        let stream = BidiStream::new(send, recv)?;
        // The stream holds credit, and its HEADERS leave next. Outside a scope, as for a request
        // that a test makes by hand, there is no mark to set.
        let _ = OPENED.try_with(|mark| mark.store(true, Ordering::Relaxed));
        Poll::Ready(Ok(stream))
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
        Poll::Ready(SendStream::new(send, false))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.connection.close(self::code(code.value()), reason);
    }
}

/// The send side of a stream. A request stream resets on its drop where it neither finished nor
/// reset before.
pub(crate) struct SendStream<B: Buf> {
    stream: quinn::SendStream,
    id: StreamId,
    writing: Option<WriteBuf<B>>,
    /// Whether a drop before the end resets the stream: true for a request stream.
    request: bool,
    /// The stream finished or reset, so a drop leaves it.
    closed: bool,
}

impl<B: Buf> SendStream<B> {
    fn new(stream: quinn::SendStream, request: bool) -> Result<Self, StreamErrorIncoming> {
        Ok(Self {
            id: id_of(stream.id())?,
            stream,
            writing: None,
            request,
            closed: false,
        })
    }
}

impl<B: Buf> Drop for SendStream<B> {
    fn drop(&mut self) {
        if self.request && !self.closed {
            let _ = self.stream.reset(code(Code::H3_REQUEST_CANCELLED.value()));
        }
    }
}

impl<B: Buf> quic::SendStream<B> for SendStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(data) = self.writing.as_mut() {
            while data.has_remaining() {
                let written = ready!(Pin::new(&mut self.stream).poll_write(cx, data.chunk()))
                    .map_err(write_error)?;
                data.advance(written);
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            return Err(internal("a write while the last one is not out"));
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.closed = true;
        Poll::Ready(
            self.stream
                .finish()
                .map_err(|closed| StreamErrorIncoming::Unknown(Box::new(closed))),
        )
    }

    fn reset(&mut self, reset_code: u64) {
        self.closed = true;
        let _ = self.stream.reset(code(reset_code));
    }

    fn send_id(&self) -> StreamId {
        self.id
    }
}

/// The receive side of a stream, with its bound of octets. A request stream stops on its drop where
/// its peer has not ended it.
pub(crate) struct RecvStream {
    stream: quinn::RecvStream,
    id: StreamId,
    bound: Bound,
    /// The buffer of one read, made at the first read.
    buffer: Vec<u8>,
    /// Whether a drop before the end stops the stream: true for a request stream.
    request: bool,
    /// The peer ended the stream, it failed, or it was stopped, so a drop leaves it.
    ended: bool,
}

impl RecvStream {
    fn new(
        stream: quinn::RecvStream,
        most: usize,
        request: bool,
    ) -> Result<Self, StreamErrorIncoming> {
        Ok(Self {
            id: id_of(stream.id())?,
            stream,
            bound: Bound::new(most),
            buffer: Vec::new(),
            request,
            ended: false,
        })
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        if self.request && !self.ended {
            let _ = self.stream.stop(code(Code::H3_REQUEST_CANCELLED.value()));
        }
    }
}

impl quic::RecvStream for RecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        if self.ended {
            return Poll::Ready(Ok(None));
        }
        let room = self.bound.room();
        self.buffer.resize(CHUNK, 0);
        let octets = match ready!(self.stream.poll_read(cx, &mut self.buffer[..room])) {
            Ok(octets) => octets,
            Err(error) => {
                self.ended = true;
                return Poll::Ready(Err(read_error(error)));
            }
        };
        if octets == 0 {
            self.ended = true;
            return Poll::Ready(Ok(None));
        }
        if self.bound.take(octets).is_err() {
            self.ended = true;
            // A request stream stops. A stream of the peer does not: RFC 9114 section 6.2.1 keeps
            // a receiver from asking the sender to close the control stream, and the error closes
            // the connection all the same (review H3C-A-008).
            if self.request {
                let _ = self.stream.stop(code(Code::H3_EXCESSIVE_LOAD.value()));
            }
            return Poll::Ready(Err(internal(
                "a stream of the peer passed its bound of octets",
            )));
        }
        Poll::Ready(Ok(Some(Bytes::copy_from_slice(&self.buffer[..octets]))))
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.ended = true;
        let _ = self.stream.stop(code(error_code));
    }

    fn recv_id(&self) -> StreamId {
        self.id
    }
}

/// A request stream: its send side and its receive side.
pub(crate) struct BidiStream<B: Buf> {
    send: SendStream<B>,
    recv: RecvStream,
}

impl<B: Buf> BidiStream<B> {
    fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Result<Self, StreamErrorIncoming> {
        Ok(Self {
            send: SendStream::new(send, true)?,
            recv: RecvStream::new(recv, REQUEST_STREAM_MOST, true)?,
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
        self.send.reset(reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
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
        self.recv.recv_id()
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests;
