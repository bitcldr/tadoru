//! The hooks of the tests of `xot`: the pauses of a show of the identity and of a send of a gated
//! socket, the count of the full handshakes of a verifier, the IDs that a test sets for the draws
//! of a link, the stream under TLS that a test holds, the calls before each frame and before the
//! result of an exchange, before a connect over QUIC, after the open of a stream and before its FIN, the sockets
//! of the links of a test, a socket under the gate whose sends a test holds, and the writes of a
//! stream over QUIC that a test holds. Only the tests of this crate set them. A build with no test has the
//! fallback of each, which does nothing.

/// The points of the hooks in a test.
#[cfg(test)]
pub(crate) mod points;

/// The points of the hooks outside the tests, where nothing happens.
#[cfg(not(test))]
pub(crate) mod points {
    /// The stream under TLS of a link.
    pub(crate) type Io = tokio::net::TcpStream;

    /// The stream of a link as it is.
    #[inline(always)]
    pub(crate) fn wrapped(tcp: Io) -> Io {
        tcp
    }

    #[inline(always)]
    pub(crate) fn before_frame() {}

    #[inline(always)]
    pub(crate) fn before_result() {}

    #[inline(always)]
    pub(crate) fn after_open() {}

    #[inline(always)]
    pub(crate) fn before_connect() {}

    /// A write of a stream over QUIC goes on.
    #[inline(always)]
    pub(crate) fn stream_write(_: &mut std::task::Context<'_>, _: &[u8]) -> std::task::Poll<()> {
        std::task::Poll::Ready(())
    }

    #[inline(always)]
    pub(crate) fn before_finish() {}

    /// The socket under the gate of a link over QUIC, as it is.
    #[inline(always)]
    pub(crate) fn under_gate(
        socket: std::sync::Arc<dyn quinn::AsyncUdpSocket>,
    ) -> std::sync::Arc<dyn quinn::AsyncUdpSocket> {
        socket
    }

    #[inline(always)]
    pub(crate) fn made_socket(_: &std::sync::Arc<crate::xot::socket::GatedSocket>) {}

    pub(crate) type Count = ();

    #[inline(always)]
    pub(crate) fn count(_: &Count) {}

    pub(crate) type Drawn = ();

    #[inline(always)]
    pub(crate) fn drawn_id(_: &mut Drawn) -> Option<u16> {
        None
    }

    pub(crate) type SocketHooks = ();

    #[inline(always)]
    pub(crate) fn send_before_lock(_: &SocketHooks) {}

    #[inline(always)]
    pub(crate) fn send_inside_lock(_: &SocketHooks) {}

    pub(crate) type ShowPauses = ();

    #[inline(always)]
    pub(crate) fn show_before_lock(_: &ShowPauses) {}

    #[inline(always)]
    pub(crate) fn show_inside_lock(_: &ShowPauses) {}
}

#[cfg(test)]
pub(crate) use points::*;
#[cfg(not(test))]
pub(crate) use points::*;
