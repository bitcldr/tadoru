//! The socket of the endpoint of one try over QUIC, which asks the gate of the try at each send.
//!
//! quinn sends every datagram of the endpoint and of its connection through one socket, from two
//! drivers that run apart. So the gate sits here, and each send takes one lock for the gate and
//! the system call together: once a revision stores its turn, no datagram that a later send
//! builds goes out. At most the one datagram that holds the lock with a gate that passed before
//! the store still goes out, the window of one send.
//!
//! A send whose gate fails drops its datagram and answers that it went: an error other than
//! `WouldBlock` ends the driver of quinn, which then leaves the connection to hang. The datagram
//! counts as lost, and each retransmit is dropped the same way. Each send is one datagram, with no
//! batch of segments.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

use super::SharedGate;

/// The socket of an endpoint of a try, with the gate of the try on each send.
pub(crate) struct GatedSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    gate: SharedGate,
    /// Held for the gate and the send of one datagram together.
    sending: Mutex<()>,
    /// The pauses of a send, in a test.
    pub(crate) hooks: super::hooks::SocketHooks,
}

impl GatedSocket {
    pub(crate) fn new(inner: Arc<dyn AsyncUdpSocket>, gate: SharedGate) -> Self {
        Self {
            inner,
            gate,
            sending: Mutex::new(()),
            hooks: Default::default(),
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

impl AsyncUdpSocket for GatedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        super::hooks::send_before_lock(&self.hooks);
        let _sending = self.sending.lock().unwrap_or_else(PoisonError::into_inner);
        if !(self.gate)() {
            return Ok(());
        }
        super::hooks::send_inside_lock(&self.hooks);
        self.inner.try_send(transmit)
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
