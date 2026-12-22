//! A link over QUIC (RFC 9250): an endpoint of its own on a socket of `bind_exact`, made for the
//! try and closed at its end, and a stream of its own for each query (section 5.7).
//!
//! Each query has the ID 0 (section 4.2.1), goes with its length of two octets, and ends its
//! stream with a FIN. Only then does the client read. The answer of each query ends with the FIN of
//! the primary: a frame after it, or a frame cut by it, breaks the protocol (section 4.3.3).
//!
//! The socket asks the gate of the try at each send, under one lock, so no datagram leaves after
//! a revision moved the turn but the one send that held the lock then (`super::socket`). It also
//! reads the deadline of the try, the `until` of the link, so a send that asks at or after it
//! sends nothing, also not the close of a link that drops late. The window of one send stays: a
//! send whose clock read came before the deadline can still reach `sendto`, and a datagram that
//! the kernel queued before it can leave later. The handshake and each stream ask the gate at each
//! poll too.
//!
//! A query that drops before its answer ended resets its stream and stops its reading with
//! `DOQ_REQUEST_CANCELLED`, because quinn finishes a stream that drops, and would send the rest of
//! the query and a FIN. quinn can still send one datagram that it built before the reset while its
//! socket was not writable.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn::crypto::rustls::HandshakeData;
use quinn::{
    ClientConfig, Connecting, Connection, Endpoint, EndpointConfig, RecvStream, SendStream,
    TokioRuntime, TransportConfig, VarInt,
};
use tadoru_core::{Destination, EncryptedPrimary, PeerName};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use super::socket::{GatedSocket, LinkUdp};
use super::{ALPN_DOQ, LinkFailed, SharedGate, XotClients, ZoneTls};
use crate::budget::Permit;
use crate::client::{UpstreamClient, bind_exact, socket_error};
use crate::gate::{Gate, Withdrawn};

/// The code of a close or a reset with no error (RFC 9250 section 4.3).
pub(crate) const DOQ_NO_ERROR: VarInt = VarInt::from_u32(0x0);

/// The code of a close where the peer broke the protocol (RFC 9250 section 4.3).
pub(crate) const DOQ_PROTOCOL_ERROR: VarInt = VarInt::from_u32(0x2);

/// The code of a stream that the client stopped waiting for (RFC 9250 section 4.3).
pub(crate) const DOQ_REQUEST_CANCELLED: VarInt = VarInt::from_u32(0x3);

/// The connection of a link over QUIC, on an endpoint of its own.
pub(crate) struct QuicLink {
    pub(super) endpoint: Endpoint,
    pub(super) connection: Connection,
}

impl QuicLink {
    /// Close the connection with `DOQ_PROTOCOL_ERROR`, in the call that found the fault, and give
    /// the failure.
    pub(super) fn broken(&self, primary: SocketAddr, reason: &'static str) -> LinkFailed {
        self.connection.close(DOQ_PROTOCOL_ERROR, reason.as_bytes());
        LinkFailed::QuicProtocol { primary, reason }
    }
}

impl Drop for QuicLink {
    /// A link that drops closes its connection with no error, where nothing closed it before. A
    /// close that came first keeps its code. From the deadline of the try on, the socket refuses
    /// the close, so the primary gets no close frame and its side ends at its idle timeout. On this
    /// side the close starts the drain timer of quinn, three probe timeouts, and when it fires the
    /// endpoint ends and the socket gives its place of the budget back.
    fn drop(&mut self) {
        self.connection.close(DOQ_NO_ERROR, b"");
    }
}

/// The two halves of the stream of one query. A query that drops before its answer ended resets
/// the query and stops the answer, both with `DOQ_REQUEST_CANCELLED`, before quinn drops the
/// streams: quinn finishes a send half that drops.
pub(crate) struct Query<'g> {
    pub(super) send: GatedStream<'g, SendStream>,
    pub(super) recv: GatedStream<'g, RecvStream>,
    /// Whether the answer ended with its FIN.
    pub(super) done: bool,
}

impl Drop for Query<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let _ = self.recv.inner.stop(DOQ_REQUEST_CANCELLED);
        let _ = self.send.inner.reset(DOQ_REQUEST_CANCELLED);
    }
}

/// The code of the stop of the primary on `send`, where it stopped the stream: the peer read no
/// more of the query, so it may lack its end. The stop is read as it stands, with no wait.
pub(super) fn stopped(send: &SendStream) -> Option<VarInt> {
    let stopped = std::pin::pin!(send.stopped());
    match stopped.poll(&mut Context::from_waker(std::task::Waker::noop())) {
        Poll::Ready(Ok(Some(code))) => Some(code),
        Poll::Ready(Ok(None) | Err(_)) | Poll::Pending => None,
    }
}

/// A stream half whose every poll of a read, a write or a flush asks the gate first, as the
/// stream of a link over TLS does.
pub(crate) struct GatedStream<'g, S> {
    pub(super) inner: S,
    gate: Gate<'g>,
}

impl<'g, S> GatedStream<'g, S> {
    pub(super) fn new(inner: S, gate: Gate<'g>) -> Self {
        Self { inner, gate }
    }

    fn holds(&self) -> io::Result<()> {
        match (self.gate)() {
            true => Ok(()),
            false => Err(io::Error::other(Withdrawn)),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for GatedStream<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.holds()?;
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GatedStream<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.holds()?;
        if super::hooks::stream_write(cx, buf).is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.holds()?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    /// A shutdown is the FIN, which the query sends through `finish`, so it is never polled.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The handshake of a connection, which asks the gate at each poll.
struct GatedConnecting<'g> {
    connecting: Connecting,
    gate: Gate<'g>,
}

impl Future for GatedConnecting<'_> {
    type Output = Result<Result<Connection, quinn::ConnectionError>, Withdrawn>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if !(this.gate)() {
            return Poll::Ready(Err(Withdrawn));
        }
        Pin::new(&mut this.connecting).poll(cx).map(Ok)
    }
}

/// The transport of a link: no stream from the primary, no keep-alive. Every query carries the
/// padding option of its OPT record, so the datagrams need no padding of their own.
fn transport() -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(0))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .keep_alive_interval(None);
    transport
}

/// The name that the handshake checks, in the form that quinn takes: the host name, or the address
/// as text, which makes rustls send no server name.
fn quinn_name(name: &PeerName) -> String {
    match name {
        PeerName::Host(host) => host.as_str().to_owned(),
        PeerName::Address(address) => address.to_string(),
    }
}

/// A connection to `primary` over the DoQ configuration of `zone`, from a socket of the source rule
/// that holds `place` and that the fence of `clients` covers, with the handshake within `deadline`.
/// The socket asks `gate` at each send and sends nothing from `until` on, the deadline of the try.
#[allow(clippy::too_many_arguments)]
pub(super) async fn connect(
    client: &UpstreamClient,
    clients: &XotClients,
    zone: &ZoneTls,
    primary: &EncryptedPrimary,
    deadline: Instant,
    until: Instant,
    gate: &SharedGate,
    place: Permit,
) -> Result<QuicLink, LinkFailed> {
    let address = *primary.address();
    let peer = Destination::Address(address);
    super::hooks::before_bind();
    let socket = bind_exact(address, client.local())
        .await
        .map_err(LinkFailed::Socket)?
        .into_std()
        .map_err(|error| LinkFailed::Socket(socket_error(&peer, error)))?;
    let socket = LinkUdp::new(socket, place)
        .map_err(|error| LinkFailed::Socket(socket_error(&peer, error)))?;
    let socket: Arc<dyn quinn::AsyncUdpSocket> = Arc::new(socket);
    let socket = super::hooks::under_gate(socket);
    let gated = Arc::new(GatedSocket::new(
        socket,
        Arc::clone(gate),
        until,
        clients.sends(),
    ));
    super::hooks::made_socket(&gated);
    let endpoint = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        gated,
        Arc::new(TokioRuntime),
    )
    .map_err(|error| LinkFailed::Socket(socket_error(&peer, error)))?;
    let mut config = ClientConfig::new(Arc::clone(&zone.quic) as _);
    config.transport_config(Arc::new(transport()));
    let built = zone.doq();
    built.clear();
    // The setup of the endpoint can outlast the wait, and the connect sends at once.
    super::hooks::before_connect();
    if Instant::now() >= deadline {
        return Err(LinkFailed::Connect { primary: address });
    }
    let connecting = endpoint
        .connect_with(config, address, &quinn_name(primary.name()))
        .map_err(|error| LinkFailed::of_connect_error(address, &error))?;
    let handshake = super::link::within(
        deadline,
        GatedConnecting {
            connecting,
            gate: &**gate,
        },
    )
    .await;
    let refusal = built.refusal();
    let connection = match handshake {
        Err(_) => return Err(LinkFailed::Connect { primary: address }),
        Ok(Err(Withdrawn)) => return Err(LinkFailed::Withdrawn { primary: address }),
        Ok(Ok(Err(error))) => {
            return Err(match refusal {
                Some(refusal) => LinkFailed::of_refusal(address, refusal),
                None => LinkFailed::of_quic(address, &error, true),
            });
        }
        Ok(Ok(Ok(connection))) => connection,
    };
    let link = QuicLink {
        endpoint,
        connection,
    };
    let alpn = link
        .connection
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok())
        .and_then(|data| data.protocol);
    if alpn.as_deref() != Some(ALPN_DOQ) {
        return Err(LinkFailed::Alpn {
            primary: address,
            alpn: "doq",
        });
    }
    Ok(link)
}
