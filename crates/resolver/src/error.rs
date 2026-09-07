//! What can go wrong when asking an upstream.

use std::net::SocketAddr;

use crate::upstream::UpstreamProtocol;

/// One attempt against one address failed.
///
/// Most variants are a reason to try somewhere else, which is why none of them
/// carries an answer. [`UpstreamError::NoSocketsLeft`] is the exception: it is
/// our own limit, so another address cannot relieve it and `resolution` returns
/// it rather than retrying. A reply that failed the RFC 5452 match is not here: that
/// is not a failed attempt, it is a packet to ignore while the attempt
/// continues.
#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    /// No reply arrived before the attempt's timeout.
    #[error("no reply from {address} within the timeout")]
    TimedOut { address: SocketAddr },

    /// The socket failed. Binding, connecting, sending, or receiving.
    #[error("socket error talking to {address}: {source}")]
    Socket {
        address: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    /// A reply arrived, matched the query, and could not be parsed. The
    /// upstream is answering with something that is not a DNS message.
    #[error("unparsable reply from {address}: {source}")]
    Unparsable {
        address: SocketAddr,
        #[source]
        source: dns_proto::ProtoError,
    },

    /// The upstream speaks a protocol this phase does not.
    #[error("{protocol} upstreams are not supported until phase 08")]
    UnsupportedProtocol { protocol: &'static str },

    /// The upstream has no addresses to try.
    #[error("upstream has no addresses")]
    NoAddresses,

    /// The socket budget is full. Refused rather than queued, because a queue
    /// is memory whose size a client chooses.
    #[error("all {limit} query sockets are in use")]
    NoSocketsLeft { limit: usize },

    /// The whole-resolution deadline was spent before any attempt could run.
    /// Distinct from a timeout, which is one attempt running out of time.
    #[error("the {deadline:?} resolution deadline was spent before any attempt")]
    DeadlineSpent { deadline: std::time::Duration },
}

impl UpstreamError {
    pub(crate) fn unsupported(protocol: UpstreamProtocol) -> Self {
        Self::UnsupportedProtocol {
            protocol: protocol.label(),
        }
    }

    /// A stable label for metrics, so a counter does not move when an error
    /// message is reworded.
    pub fn label(&self) -> &'static str {
        match self {
            Self::TimedOut { .. } => "timeout",
            Self::Socket { .. } => "socket",
            Self::Unparsable { .. } => "unparsable",
            Self::UnsupportedProtocol { .. } => "unsupported_protocol",
            Self::NoAddresses => "no_addresses",
            Self::NoSocketsLeft { .. } => "no_sockets_left",
            Self::DeadlineSpent { .. } => "deadline_spent",
        }
    }
}
