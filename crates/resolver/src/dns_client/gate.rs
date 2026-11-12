//! The rule that each attempt of the DNS client meets before its socket opens (review DC-A-004).

use std::net::SocketAddr;
use std::sync::Arc;

use dns_proto::IpNet;
use tadoru_core::Transport;
use tadoru_core::destination::{self, DnsListener, Refusal};
use tokio::sync::watch;

/// The rule that `ask` applies before each socket of a query opens, the retry over TCP included.
#[derive(Debug, Clone, Copy)]
pub enum Gate<'a> {
    /// The rule of the route: the reader of the DNS listeners that the binary holds bound, and the
    /// prefixes of `rebind_nat64` of the snapshot that accepted the query.
    Route {
        /// The listeners that the reconciler publishes after each bind and each close.
        listeners: &'a watch::Receiver<Arc<[DnsListener]>>,
        /// The NAT64 prefixes of the snapshot.
        nat64: &'a [IpNet],
    },
    /// No rule: `tadoru dig`, which speaks for the person who runs it.
    Local,
}

impl Gate<'_> {
    /// Whether an attempt over `transport` may open a socket to `target`.
    ///
    /// [`Gate::Route`] runs [`destination::client_allowed`] on the list that the reader holds at
    /// this moment, so a listener whose close the reconciler has published no longer makes an
    /// attempt pass. The list is read once, for this check alone.
    pub fn check(&self, target: SocketAddr, transport: Transport) -> Result<(), Refusal> {
        match self {
            Self::Local => Ok(()),
            Self::Route { listeners, nat64 } => {
                let bound = Arc::clone(&listeners.borrow());
                destination::client_allowed(target.ip(), target.port(), transport, &bound, nat64)
            }
        }
    }
}
