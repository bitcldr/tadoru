//! How a query reached this server.
//!
//! This type lives here rather than in `pipeline` because [`Observed`] holds one
//! (`crates/core/src/identity.rs`), and a crate below the pipeline cannot name a
//! type inside it.
//!
//! [`Observed`]: crate::Observed

/// How the query reached us.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
}

impl Transport {
    /// The name this transport carries in a metric label and a log line.
    ///
    /// A fixed string rather than `Debug`, because a metric label that changes
    /// when someone renames a variant breaks every dashboard built on it.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Https => "https",
            Self::Quic => "quic",
        }
    }

    /// True when one message must fit one datagram.
    ///
    /// Only plain UDP is limited this way. The others carry a length prefix or a
    /// stream, so a large answer is delivered rather than truncated. That is why
    /// DNS over QUIC counts as a stream here despite riding on datagrams.
    pub const fn is_datagram(self) -> bool {
        matches!(self, Self::Udp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A label is written once and read by every dashboard built on it, so it
    /// cannot follow a variant name that someone renames later.
    #[test]
    fn every_transport_has_a_stable_label() {
        assert_eq!(Transport::Udp.label(), "udp");
        assert_eq!(Transport::Tcp.label(), "tcp");
        assert_eq!(Transport::Tls.label(), "tls");
        assert_eq!(Transport::Https.label(), "https");
        assert_eq!(Transport::Quic.label(), "quic");
    }

    /// One datagram holds one message, and every other transport frames its own.
    #[test]
    fn only_plain_udp_is_a_datagram() {
        assert!(Transport::Udp.is_datagram());
        for stream in [
            Transport::Tcp,
            Transport::Tls,
            Transport::Https,
            Transport::Quic,
        ] {
            assert!(!stream.is_datagram(), "{} is framed", stream.label());
        }
    }
}
