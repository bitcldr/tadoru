//! The gate of the sends of an SOA check and of a transfer: a test that the caller answers at each
//! poll of each socket, before anything goes out or comes in.
//!
//! The refresh task of a secondary zone asks its primaries over plain DNS. A revision can make that
//! zone take its copy over TLS or QUIC alone while a try runs, and from then on no plain query of
//! the zone may leave. A test once before an `.await` is not enough: a write can return `Pending`,
//! and a later poll can then send the datagram or the rest of a frame. So the gate is asked at each
//! poll. A gate that fails ends the exchange with [`Withdrawn`].
//!
//! A stream asks the gate at each poll of a read too, so a transfer ends at its next message. A read
//! of a datagram sends nothing, so it asks no gate: the next send asks it. A check over TCP and a
//! transfer also ask it right before their connect, so a gate that failed makes no TCP connect.
//!
//! What stays: the gate and the system call of one poll run one after the other in that poll. A
//! revision that lands between the two does not stop that one send.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;

/// The test of a gate: `true` while the exchange may go on.
pub type Gate<'g> = &'g (dyn Fn() -> bool + Send + Sync);

/// The gate that always holds, for a caller that needs none.
pub(crate) const OPEN: Gate<'static> = &open;

fn open() -> bool {
    true
}

/// The error of an I/O that a gate stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the revision in force no longer asks this primary over plain DNS, so nothing more went out"
)]
pub struct Withdrawn;

/// The I/O error that a stopped poll gives.
fn withdrawn() -> io::Error {
    io::Error::other(Withdrawn)
}

/// Whether `error` is the error of a poll that a gate stopped.
pub(crate) fn is_withdrawn(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<Withdrawn>())
}

/// A stream whose every poll of a read, a write or a flush asks the gate first.
pub(crate) struct Gated<'g, S> {
    inner: S,
    gate: Gate<'g>,
}

impl<'g, S> Gated<'g, S> {
    pub(crate) fn new(inner: S, gate: Gate<'g>) -> Self {
        Self { inner, gate }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Gated<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !(this.gate)() {
            return Poll::Ready(Err(withdrawn()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Gated<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !(this.gate)() {
            return Poll::Ready(Err(withdrawn()));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !(this.gate)() {
            return Poll::Ready(Err(withdrawn()));
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    /// The close sends no query, so it asks no gate.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Send `wire` on the connected `socket`, asking `gate` at each poll.
pub(crate) async fn send(socket: &UdpSocket, wire: &[u8], gate: Gate<'_>) -> io::Result<usize> {
    poll_fn(|cx| gated(gate, || socket.poll_send(cx, wire))).await
}

/// One poll of `poll`, where `gate` holds.
fn gated<T>(gate: Gate<'_>, poll: impl FnOnce() -> Poll<io::Result<T>>) -> Poll<io::Result<T>> {
    if !gate() {
        return Poll::Ready(Err(withdrawn()));
    }
    poll()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "gate/tests.rs"]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "gate/accepts.rs"]
pub(crate) mod accepts;
