//! The stream that [`crate::connect`] gives: the socket to the destination, or to the proxy with
//! the tunnel open on it.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// The stream that the caller speaks its TLS, HTTP or DNS over.
///
/// Direct, it is the socket to the destination. Through SOCKS5, it is the socket to the proxy after
/// the reply of `CONNECT`, with no byte of the tunnel read, because the reads of the handshake
/// never pass a reply. Through HTTP, the read of the head can take the first bytes of the tunnel
/// with it, so the stream gives those bytes first, and then the socket.
pub struct Stream {
    socket: TcpStream,
    /// The bytes of the tunnel that came with the head of the answer of an HTTP proxy.
    early: Vec<u8>,
    /// How many of `early` the caller has read.
    taken: usize,
}

impl Stream {
    pub(crate) fn new(socket: TcpStream) -> Self {
        Self::with_early(socket, Vec::new())
    }

    pub(crate) fn with_early(socket: TcpStream, early: Vec<u8>) -> Self {
        Self {
            socket,
            early,
            taken: 0,
        }
    }

    // No access to the socket itself: a read of it, such as `peek` or `try_read`, would skip the
    // early bytes of an HTTP tunnel (review OT-A-008). The addresses and the options alone.

    /// The address at the other end of the socket: the destination, or the proxy.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.socket.peer_addr()
    }

    /// The address of this end of the socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Whether `TCP_NODELAY` is set.
    pub fn nodelay(&self) -> io::Result<bool> {
        self.socket.nodelay()
    }

    /// Set `TCP_NODELAY`, as a stream of DNS over TCP wants.
    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.socket.set_nodelay(nodelay)
    }

    /// The time to live of the packets that the socket sends.
    pub fn ttl(&self) -> io::Result<u32> {
        self.socket.ttl()
    }

    /// Set the time to live of the packets that the socket sends.
    pub fn set_ttl(&self, ttl: u32) -> io::Result<()> {
        self.socket.set_ttl(ttl)
    }
}

/// The socket and the count of early bytes left, never the bytes, which belong to the target.
impl fmt::Debug for Stream {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Stream")
            .field("socket", &self.socket)
            .field("early", &self.early.len().saturating_sub(self.taken))
            .finish()
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        let left = stream.early.get(stream.taken..).unwrap_or_default();
        if left.is_empty() {
            return Pin::new(&mut stream.socket).poll_read(context, buffer);
        }
        let count = left.len().min(buffer.remaining());
        buffer.put_slice(left.get(..count).unwrap_or_default());
        stream.taken += count;
        if stream.taken == stream.early.len() {
            stream.early = Vec::new();
            stream.taken = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write(context, bytes)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write_vectored(context, slices)
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_shutdown(context)
    }
}
