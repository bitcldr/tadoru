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
    /// DNS over HTTPS on HTTP/2 or HTTP/1.1, and on `doh.sock`.
    Https,
    Quic,
    /// DNS over HTTPS on HTTP/3, over QUIC (RFC 9114). Its own label, apart from `https`
    /// (decision 678): a query log row and a metric that an older build wrote say `https` for it.
    Http3,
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
            Self::Http3 => "h3",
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

    /// Whether the transport encrypts what it carries: DNS over TLS, HTTPS on either version of
    /// HTTP, or QUIC. An answer on one of them is padded, so its length says less about the name it
    /// answers (RFC 7830).
    pub const fn is_encrypted(self) -> bool {
        matches!(self, Self::Tls | Self::Https | Self::Quic | Self::Http3)
    }

    /// Whether the transport is DNS over HTTPS, on HTTP/2 or on HTTP/3. Every rule of DoH reads
    /// this, rather than a comparison with [`Transport::Https`] that a new transport would pass
    /// quietly: an update over DoH is refused, because a proxy in front can name its sender
    /// (ADR-071).
    pub const fn is_http(self) -> bool {
        matches!(self, Self::Https | Self::Http3)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TLS, HTTPS on both versions and QUIC encrypt, and plain UDP and TCP do not. Break: leave
    /// `Http3` out of `is_encrypted`.
    #[test]
    fn the_encrypted_transports_say_so() {
        for (transport, encrypted) in [
            (Transport::Udp, false),
            (Transport::Tcp, false),
            (Transport::Tls, true),
            (Transport::Https, true),
            (Transport::Quic, true),
            (Transport::Http3, true),
        ] {
            assert_eq!(transport.is_encrypted(), encrypted, "{transport:?}");
        }
    }

    /// DoH is HTTPS on HTTP/2 and on HTTP/3, and nothing else. Break: `is_http` that reads
    /// `Https` alone.
    #[test]
    fn doh_is_both_versions_of_http() {
        for (transport, http) in [
            (Transport::Udp, false),
            (Transport::Tcp, false),
            (Transport::Tls, false),
            (Transport::Https, true),
            (Transport::Quic, false),
            (Transport::Http3, true),
        ] {
            assert_eq!(transport.is_http(), http, "{transport:?}");
        }
    }

    /// A label is written once and read by every dashboard built on it, so it
    /// cannot follow a variant name that someone renames later.
    #[test]
    fn every_transport_has_a_stable_label() {
        assert_eq!(Transport::Udp.label(), "udp");
        assert_eq!(Transport::Tcp.label(), "tcp");
        assert_eq!(Transport::Tls.label(), "tls");
        assert_eq!(Transport::Https.label(), "https");
        assert_eq!(Transport::Quic.label(), "quic");
        assert_eq!(Transport::Http3.label(), "h3");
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
            Transport::Http3,
        ] {
            assert!(!stream.is_datagram(), "{} is framed", stream.label());
        }
    }
}
