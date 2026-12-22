//! The hooks of the tests of `xot`: the pauses of a show of the identity and of a send of a gated
//! socket, the counts of the sends of a gated socket that went on and that its gate refused, the
//! count of the full handshakes of a verifier, the IDs that a test sets for the draws
//! of a link, the stream under TLS that a test holds, the calls before each frame and before the
//! result of an exchange, before a connect over QUIC, after the open of a stream and before its
//! FIN, the sockets of the links of a test, a socket under the gate whose sends a test holds, the
//! writes of a stream over QUIC that a test holds, the pause of a fence that finds a send in
//! flight, and the calls before the bind of a link over QUIC and before a link is given. Only the
//! tests of this crate set them. A build with no test has the fallback of each, which does
//! nothing. Beside them, a debug build marks a send of a gated socket on its thread, so it
//! refuses a gate that sends or fences.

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

    #[inline(always)]
    pub(crate) fn before_bind() {}

    #[inline(always)]
    pub(crate) fn before_given() {}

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

    pub(crate) type SendCounts = ();

    #[inline(always)]
    pub(crate) fn send_passed(_: &SendCounts) {}

    #[inline(always)]
    pub(crate) fn send_refused(_: &SendCounts) {}

    pub(crate) type ShowPauses = ();

    #[inline(always)]
    pub(crate) fn show_before_lock(_: &ShowPauses) {}

    #[inline(always)]
    pub(crate) fn show_inside_lock(_: &ShowPauses) {}

    pub(crate) type FencePause = ();

    #[inline(always)]
    pub(crate) fn fence_contended(_: &FencePause) {}
}

#[cfg(test)]
pub(crate) use points::*;
#[cfg(not(test))]
pub(crate) use points::*;

/// The mark of a send of a gated socket on its thread, by which a debug build refuses a gate that
/// sends through a gated socket or calls the fence. A gate runs under the locks of a send, so the
/// thread would wait for itself.
#[cfg(debug_assertions)]
mod mark {
    use std::cell::Cell;

    thread_local! {
        /// Whether this thread is in a send of a gated socket: between its locks and its system
        /// call, where the gate of the socket runs.
        static IN_SEND: Cell<bool> = const { Cell::new(false) };
    }

    /// A send of a gated socket on this thread, until it drops. A send inside another, which only
    /// a gate that sends can make, panics.
    pub(crate) fn in_send() -> InSend {
        assert!(
            !IN_SEND.get(),
            "a gate sent through a gated socket inside the send that asked it"
        );
        IN_SEND.set(true);
        InSend(())
    }

    /// The mark of a send of a gated socket on this thread.
    pub(crate) struct InSend(());

    impl Drop for InSend {
        fn drop(&mut self) {
            IN_SEND.set(false);
        }
    }

    /// A fence inside a send, which only a gate that fences can make, panics: the send holds the
    /// read lock that the fence waits for.
    pub(crate) fn fence_outside_send() {
        assert!(
            !IN_SEND.get(),
            "a gate called the fence of the sends inside the send that asked it"
        );
    }
}

/// No mark in a build without debug assertions.
#[cfg(not(debug_assertions))]
mod mark {
    /// No mark of a send.
    pub(crate) struct InSend;

    #[inline(always)]
    pub(crate) fn in_send() -> InSend {
        InSend
    }

    #[inline(always)]
    pub(crate) fn fence_outside_send() {}
}

#[cfg(debug_assertions)]
pub(crate) use mark::*;
#[cfg(not(debug_assertions))]
pub(crate) use mark::*;
