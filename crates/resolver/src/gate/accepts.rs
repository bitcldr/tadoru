//! The log of the TCP connections that a fake primary of a test accepted, in the order of its
//! accepts, and a read of it that waits for the listener. A test of a gate reads it to show that
//! a try whose gate failed made no TCP connect, not only that it sent no query.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// The side of the accept loop: it notes the peer of each connection as it accepts it, before it
/// reads anything on it.
#[derive(Clone)]
pub(crate) struct Noted(mpsc::UnboundedSender<SocketAddr>);

impl Noted {
    pub(crate) fn note(&self, peer: SocketAddr) {
        let _ = self.0.send(peer);
    }
}

/// The side of the test: the peers that the accept loop noted.
pub(crate) struct Accepts(mpsc::UnboundedReceiver<SocketAddr>);

/// A new log: the side of the accept loop, and the side of the test.
pub(crate) fn log() -> (Noted, Accepts) {
    let (noted, accepts) = mpsc::unbounded_channel();
    (Noted(noted), Accepts(accepts))
}

impl Accepts {
    /// The connections that the listener at `listener` accepted before a control connection that
    /// this call makes now. The listener takes the connections of its queue in the order that they
    /// came, so each connect that ended before this call counts, also one that the accept loop had
    /// not taken yet. The accept loop must go on to its next accept after a connection that closes
    /// with nothing on it, as the control does.
    pub(crate) async fn before_a_control(&mut self, listener: SocketAddr) -> usize {
        let control = TcpStream::connect(listener).await.unwrap();
        let mine = control.local_addr().unwrap();
        drop(control);
        let mut before = 0;
        loop {
            let peer = tokio::time::timeout(Duration::from_secs(10), self.0.recv())
                .await
                .expect("the listener took the control within ten seconds")
                .expect("the accept loop runs");
            if peer == mine {
                return before;
            }
            before += 1;
        }
    }
}
