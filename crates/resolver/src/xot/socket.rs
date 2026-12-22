//! The socket of the endpoint of one try over QUIC, which asks the gate of the try and reads the
//! deadline of the try at each send.
//!
//! quinn sends every datagram of the endpoint and of its connection through one socket, from two
//! drivers that run apart. So the gate sits here, and each send takes one lock for the gate and
//! the system call together: once a revision stores its turn, no datagram that a later send
//! builds goes out. At most the one datagram that holds the lock with a gate that passed before
//! the store still goes out, the window of one send.
//!
//! The deadline is the `until` that the caller gave to the link, the end of its try. The socket
//! takes it when the link makes it, and keeps it for its life. A send that reads the clock at or
//! after the deadline sends nothing. Where a read wakes a driver of quinn after the deadline, the
//! driver sends no frame of the handshake or of flow control and no octet of a query, and a link
//! that drops after the deadline sends no close. The clock is the one of tokio, which quinn runs
//! on, read under the same locks as the gate. The window of one send stays here too: a send whose
//! clock read came before the deadline can still make its one call of `sendto` just after it, and
//! a datagram that the kernel queued before the deadline can leave later.
//!
//! Each send also reads the lock of the sends of the clients that made the socket, across the
//! gate and the system call, so a fence of those clients waits for that one datagram. Under the
//! locks, a send makes one call of `sendto` that does not block, and no log: [`LinkUdp`] gives
//! the error of the call as it is, and the gated socket reads it only after both locks are gone.
//! Where a signal broke the call, the gated socket takes the locks again and asks the gate again
//! before the next call, at most [`TRIES`] calls in all. A send that still fails counts as lost,
//! and its log, at most one each [`LOG_INTERVAL`] as quinn-udp keeps it, comes after the locks.
//!
//! A send whose gate fails, on a revocation or on the deadline, drops its datagram and answers that
//! it went: an error other than `WouldBlock` ends the driver of quinn, which then leaves the
//! connection to hang. The datagram counts as lost, and each retransmit is dropped the same way.
//! Each send is one datagram, with no batch of segments.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use socket2::{SockAddr, SockRef};
use tokio::io::Interest;

use super::SharedGate;
use crate::budget::Permit;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The most calls of `sendto` for one datagram: the first, and three after a signal broke a call.
const TRIES: usize = 4;

/// The least time between two logs of a datagram that did not go out, as quinn-udp keeps it.
const LOG_INTERVAL: Duration = Duration::from_secs(60);

/// The socket of an endpoint of a try, with the gate and the deadline of the try on each send.
pub(crate) struct GatedSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    gate: SharedGate,
    /// The deadline of the try, from which on no datagram goes out.
    until: tokio::time::Instant,
    /// Held for the gate and the send of one datagram together.
    sending: Mutex<()>,
    /// The lock of the sends of the clients, read inside `sending` for the gate and the send.
    sends: Arc<RwLock<()>>,
    /// When a datagram that did not go out was last logged.
    logged: Mutex<Option<Instant>>,
    /// The pauses of a send, in a test.
    pub(crate) hooks: super::hooks::SocketHooks,
    /// The counts of the sends, in a test.
    pub(crate) counts: super::hooks::SendCounts,
}

impl GatedSocket {
    /// The socket over `inner` whose sends ask `gate` and stop at `until`, under the read lock
    /// `sends`.
    pub(crate) fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        gate: SharedGate,
        until: tokio::time::Instant,
        sends: Arc<RwLock<()>>,
    ) -> Self {
        Self {
            inner,
            gate,
            until,
            sending: Mutex::new(()),
            sends,
            logged: Mutex::new(None),
            hooks: Default::default(),
            counts: Default::default(),
        }
    }
}

impl fmt::Debug for GatedSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GatedSocket")
            .finish_non_exhaustive()
    }
}

impl GatedSocket {
    /// The one attempt of a send, under the lock of the socket and the read lock of the sends,
    /// with the gate between them and the system call. A send whose gate fails sends nothing.
    fn sent_under_gate(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let _in_send = super::hooks::in_send();
        super::hooks::send_before_lock(&self.hooks);
        let _sending = self.sending.lock().unwrap_or_else(PoisonError::into_inner);
        let _fenced = self.sends.read().unwrap_or_else(PoisonError::into_inner);
        if !self.holds() {
            super::hooks::send_refused(&self.counts);
            return Ok(());
        }
        super::hooks::send_inside_lock(&self.hooks);
        super::hooks::send_passed(&self.counts);
        self.inner.try_send(transmit)
    }

    /// The gate of a send: the deadline of the try has not come, and the gate of the try holds.
    fn holds(&self) -> bool {
        tokio::time::Instant::now() < self.until && (self.gate)()
    }

    /// The log of a datagram that did not go out, after both locks: none for `EMSGSIZE`, which a
    /// probe of the path MTU expects, and at most one each [`LOG_INTERVAL`] for the rest.
    fn lost(&self, error: &io::Error, transmit: &Transmit<'_>) {
        if error.raw_os_error() == Some(libc::EMSGSIZE) {
            return;
        }
        let now = Instant::now();
        let mut logged = self.logged.lock().unwrap_or_else(PoisonError::into_inner);
        if logged.is_some_and(|at| now.saturating_duration_since(at) <= LOG_INTERVAL) {
            return;
        }
        *logged = Some(now);
        drop(logged);
        tracing::debug!(
            error = %error,
            to = %transmit.destination,
            "a datagram of a link over QUIC did not go out, and counts as lost"
        );
    }

    /// Whether no send holds the lock of this socket now, for a test.
    #[cfg(test)]
    pub(crate) fn sending_free_for_tests(&self) -> bool {
        self.sending.try_lock().is_ok()
    }
}

impl AsyncUdpSocket for GatedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let mut tries = 1;
        let error = loop {
            match self.sent_under_gate(transmit) {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Err(error),
                // Both locks are gone here. The next try takes them again and asks the gate again.
                Err(error) if error.kind() == io::ErrorKind::Interrupted && tries < TRIES => {
                    tries += 1;
                }
                Err(error) => break error,
            }
        };
        // Any other error would end the driver of quinn. The datagram counts as lost, as quinn
        // counts it on its own socket.
        self.lost(&error, transmit);
        Ok(())
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(context, buffers, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// One datagram for each send, so the gate is asked for each.
    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// The UDP socket of the endpoint of a link, with the place of the budget of the sockets that it
/// holds. Its send is one call of `sendto`, a plain datagram with no control data, and it gives the
/// error of the call as it is, so the gated socket above it reads the error after its locks.
///
/// The socket has no ECN. Its send leaves out the mark and the source address that quinn names,
/// and its receive reads every datagram as unmarked. quinn has no switch for ECN: it marks the
/// first packets of a path and stops at the first acknowledgement that counts no mark, and with
/// no mark read here, its own acknowledgements count none, so the peer stops marking too. The
/// macros of the C library that place control data are `unsafe`, which the workspace denies, so
/// the one call of a send under the gate carries none, in place of headers written by hand.
/// quinn-udp sets up the socket and reads it.
///
/// The place goes back when the last handle drops: each poller holds one. The socket is the first
/// field, so it closes before the place goes back.
#[derive(Debug)]
pub(crate) struct LinkUdp {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
    _place: Permit,
}

impl LinkUdp {
    /// `socket`, which holds `place`, for quinn on tokio.
    pub(crate) fn new(socket: std::net::UdpSocket, place: Permit) -> io::Result<Self> {
        Ok(Self {
            state: UdpSocketState::new((&socket).into())?,
            io: tokio::net::UdpSocket::from_std(socket)?,
            _place: place,
        })
    }
}

impl AsyncUdpSocket for LinkUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable {
            socket: self,
            waiting: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit
            .segment_size
            .is_some_and(|size| size < transmit.contents.len())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a batch of segments on a socket that sends one datagram at a time",
            ));
        }
        // The ECN mark and the source address of `transmit` stay out: the socket has no ECN.
        let to = SockAddr::from(transmit.destination);
        self.io.try_io(Interest::WRITABLE, || {
            SockRef::from(&self.io)
                .send_to(transmit.contents, &to)
                .map(drop)
        })
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            std::task::ready!(self.io.poll_recv_ready(context))?;
            if let Ok(read) = self.io.try_io(Interest::READABLE, || {
                self.state.recv((&self.io).into(), buffers, meta)
            }) {
                // The socket has no ECN, so quinn counts no mark that it would answer.
                for received in meta.iter_mut().take(read) {
                    received.ecn = None;
                }
                return Poll::Ready(Ok(read));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    /// One datagram for each send, with no offload of segments.
    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }
}

/// The wait of a send until the socket can take a datagram, for quinn, which polls it after a send
/// that answered `WouldBlock`. Each wait is a new future, so each poller has its own waker.
struct Writable {
    socket: Arc<LinkUdp>,
    waiting: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl fmt::Debug for Writable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Writable").finish_non_exhaustive()
    }
}

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let socket = &this.socket;
        let waiting = this.waiting.get_or_insert_with(|| {
            let socket = Arc::clone(socket);
            Box::pin(async move { socket.io.writable().await })
        });
        let polled = waiting.as_mut().poll(context);
        if polled.is_ready() {
            this.waiting = None;
        }
        polled
    }
}
