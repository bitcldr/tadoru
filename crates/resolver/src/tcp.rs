//! Plain DNS over TCP to a `tcp://` forwarder: one connection per key, shared by every query, as
//! RFC 7766 section 6.2.1 asks (`11-console-parity/05-resolver-and-forwarders.md`, "`tcp://`
//! forwarders").
//!
//! The connection is the one of DoT, [`StreamConnection`], over a plain TCP stream: the length of
//! two octets in front of each message, several queries at once with an ID each, and the rules of
//! abandoned and settled entries. A plain connect takes the place of the TLS handshake. The key
//! holds the protocol, so a `tcp://` and a DoT connection to one address are two keys.
//!
//! Plain TCP authenticates nothing. The ID, the question and the case of the name check that an
//! answer belongs to its query, and anybody on the path can still write one that passes them.
//!
//! The stream after a truncated datagram and every TCP query of the walk open a connection for each
//! query, in `UpstreamClient::query_tcp`, and do not come here.

use std::net::SocketAddr;
use std::sync::{Arc, Once};
use std::time::Duration;

use tokio::time::Instant;

use crate::UpstreamError;
use crate::allowance::BoundStep;
use crate::budget::SocketBudget;
use crate::client::{Sends, connect, socket_error};
use crate::connections::{Budgeted, Key, Outbound, Pool, SWEEP_EVERY};
use crate::dot::{Answer, Releasing, StreamConnection, Streams, released_first};
use crate::proxy::Way;
use crate::upstream::{UpstreamAddress, UpstreamProtocol};

/// The connections of one client to its `tcp://` upstreams. A clone is another handle of the
/// same pool.
///
/// The pool binds each socket under the outbound rules it was made with, so the client that holds
/// it makes a new one where its rules or its budget change (`UpstreamClient::with_sources` and the
/// rest). A revision builds a new client, so each revision has a pool of its own. The old pool
/// closes its connections once the last query of its revision ends.
#[derive(Clone)]
pub(crate) struct Tcp {
    /// The connections by key, and those that an ask closed as drained until their streams dropped.
    streams: Streams,
    /// The task that closes idle connections starts at the first query, in its runtime. A client
    /// is often made outside one.
    sweeping: Arc<Once>,
}

impl std::fmt::Debug for Tcp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tcp").finish_non_exhaustive()
    }
}

impl Tcp {
    /// An empty pool whose connections bind under `rules`. It starts no task.
    pub(crate) fn new(rules: Outbound) -> Self {
        let streams = Streams::default();
        drop(streams.pool.set_rules(rules));
        Self {
            streams,
            sweeping: Arc::new(Once::new()),
        }
    }

    /// Put an open connection in the slot of `address`, for a test that needs one where no socket
    /// can reach, such as at a name. Its far end is answered, and the connection stays open while
    /// the far end lives.
    #[cfg(test)]
    pub(crate) async fn hold_open(&self, address: &UpstreamAddress) -> tokio::io::DuplexStream {
        let key = Key::of(UpstreamProtocol::Tcp, address, &Way::unstamped(address));
        let (near, far) = tokio::io::duplex(1024);
        let local = SocketAddr::from(([127, 0, 0, 1], 1));
        self.streams
            .pool
            .get(
                &key,
                Instant::now() + Duration::from_secs(1),
                move |_| async move {
                    Ok((
                        StreamConnection::start(near, None, UpstreamProtocol::Tcp),
                        local,
                    ))
                },
            )
            .await
            .unwrap_or_else(|_| panic!("the slot of {} opens", address.peer()));
        far
    }

    /// Whether `address` has an open connection on `way`, so a query to it takes no new socket.
    pub(crate) fn is_open(&self, address: &UpstreamAddress, way: &Way) -> bool {
        self.streams
            .pool
            .is_open(&Key::of(UpstreamProtocol::Tcp, address, way))
    }

    /// Send `query`, a whole DNS message, to `address`, and wait for its answer until `deadline`.
    /// The connection writes its own ID. The write of its frame can take `write_limit`, the timeout
    /// of the forwarder. The first query is taken from `sends` over TCP under `step`, and the
    /// moves and the resend follow [`Streams::ask`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn ask(
        &self,
        address: &UpstreamAddress,
        way: &Way,
        query: &[u8],
        deadline: Instant,
        write_limit: Duration,
        budget: &SocketBudget,
        sends: &Sends,
        step: BoundStep,
    ) -> Result<Answer, UpstreamError> {
        self.sweeping
            .call_once(|| self.streams.pool.sweep_every(SWEEP_EVERY));
        let key = Key::of(UpstreamProtocol::Tcp, address, way);
        let target = crate::client::direct(address)?;
        self.streams
            .ask(
                &key,
                query,
                deadline,
                write_limit,
                step,
                sends,
                // `open` reads the rules of the pool once it runs, in its own task. The pool calls
                // this function under its lock, so a read here would wait on itself.
                |until| {
                    open(
                        target,
                        self.streams.pool.clone(),
                        budget.clone(),
                        (Arc::clone(&self.streams.releasing), key.clone()),
                        until,
                    )
                },
            )
            .await
    }
}

/// Connect to `target` and start the two tasks of the stream. The socket binds under the outbound
/// rules of `pool`, which the pool checks again once this ends.
async fn open(
    target: SocketAddr,
    pool: Pool<StreamConnection>,
    budget: SocketBudget,
    (releasing, key): (Releasing, Key),
    _until: Instant,
) -> Result<(StreamConnection, SocketAddr), UpstreamError> {
    // A connection of this key that an ask closed as drained gives its socket back first.
    released_first(&releasing, &key).await;
    // The connection holds this place in the budget for as long as its socket lives.
    let permit = budget.acquire()?;
    let rules = pool.rules();
    let stream = connect(target, rules.local())
        .await
        .map_err(|error| socket_error(&key.peer, error))?;
    let local = stream
        .local_addr()
        .map_err(|error| socket_error(&key.peer, error))?;
    // Each frame goes out in one write, so Nagle's wait for more bytes only delays it.
    let _ = stream.set_nodelay(true);
    Ok((
        StreamConnection::start(
            Budgeted::new(stream, permit),
            Some((releasing, key)),
            UpstreamProtocol::Tcp,
        ),
        local,
    ))
}

#[cfg(test)]
mod tests;
