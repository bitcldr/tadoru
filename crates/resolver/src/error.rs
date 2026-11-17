//! What can go wrong when asking an upstream.

use std::sync::Arc;

use tadoru_core::Destination;

use crate::allowance::Ceiling;
use crate::upstream::UpstreamProtocol;

/// One attempt against one address failed.
///
/// `address` names the peer of the attempt: the socket address of the upstream as it was built,
/// or the name and port of one that a proxy reaches by its name, shown as `name:port`
/// (`11-console-parity/08-outbound-proxy.md`).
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
    TimedOut { address: Destination },

    /// The socket failed. Binding, connecting, sending, or receiving.
    #[error("socket error talking to {address}: {source}")]
    Socket {
        address: Destination,
        #[source]
        source: std::io::Error,
    },

    /// A reply arrived, matched the query, and could not be parsed. The
    /// upstream is answering with something that is not a DNS message.
    #[error("unparsable reply from {address}: {source}")]
    Unparsable {
        address: Destination,
        #[source]
        source: dns_proto::ProtoError,
    },

    /// A stream reply arrived with the truncation bit set. TCP has no size
    /// limit worth truncating for, so the bit says the upstream cut the answer
    /// and there is nowhere further to ask it (RFC 7766 section 8). Passing a
    /// cut answer on as a whole one is worse than failing over.
    #[error("truncated reply over a stream from {address}")]
    TruncatedOverStream { address: Destination },

    /// A reply matched every attribute of the query but the case of its name. `stream` says
    /// whether it came over TCP, where only the server can have written it.
    #[error("the reply from {address} changed the case of the question")]
    CaseMismatch { address: Destination, stream: bool },

    /// A reply's EDNS Client Subnet option did not echo what went out, which RFC 7871 section 11.2
    /// answers by dropping the whole reply. The field is one an attacker has to guess.
    #[error("the reply from {address} did not echo the client subnet that went out")]
    SubnetMismatch { address: Destination },

    /// The upstream answered with a delegation rather than an answer, so it is
    /// not the recursive resolver this server was told it was.
    #[error("{address} answered with a referral, so it is not a recursive resolver")]
    Referral { address: Destination },

    /// The reply's alias chain cannot be walked: two links at one name, a name that is an alias
    /// and owns other data, or a chain past sixteen links. A client reading it would follow one of
    /// two answers, or names no rule of this server read, so it is a failed reply from that server
    /// and another is asked (`04-blocking-and-first-deploy/08-cname-cloaking.md`).
    #[error("{address} sent an answer whose alias chain cannot be walked ({})", fault.label())]
    Unwalkable {
        address: Destination,
        fault: crate::alias_chain::Unreadable,
    },

    /// An encrypted upstream asked of a client built without the encrypted transports. The
    /// binary builds them from the trust store, and refuses an encrypted forwarder where the store
    /// gave no root, so only a caller of the library meets this.
    #[error("a {protocol} upstream needs the encrypted transports, and this client has none")]
    NoTransport { protocol: &'static str },

    /// The upstream has no addresses to try.
    #[error("upstream has no addresses")]
    NoAddresses,

    /// The route of the peer is not one that this transport takes: a name on a direct route or
    /// through an HTTP proxy, which only a SOCKS5 proxy reaches, or a route through a proxy, which
    /// carries TCP alone and never a client subnet. Nothing was sent, and no name was looked up
    /// (`11-console-parity/08-outbound-proxy.md`).
    #[error(
        "nothing was sent to {address}, because no transport of this client takes its route, or \
         the query carries a client subnet, which never goes through a proxy"
    )]
    Unrouted { address: Destination },

    /// The source addresses of this client name none of the family of `address`, so nothing went
    /// to it. A NOTIFY alone meets this: it never lets the system pick for a family that a list
    /// with addresses leaves out (`12-zone-replication/04-notify.md`).
    #[error("outbound_addresses names no address of the family of {address}")]
    NoSource { address: Destination },

    /// The socket budget is full. Refused rather than queued, because a queue
    /// is memory whose size a client chooses.
    #[error("all {limit} query sockets are in use")]
    NoSocketsLeft { limit: usize },

    /// The upstream refused the OPT record, and this server validates. Asking again without the
    /// record gets an answer without signatures, so the attempt fails instead
    /// (`07-dnssec-validation/01-chain-of-trust.md`).
    #[error("{address} refused EDNS, which a validating server needs")]
    EdnsRefused { address: Destination },

    /// A bound withheld the next query to the address. `ceiling` says which: the three queries of
    /// one question to one address over one transport (RFC 9520 section 3.1), or the queries of
    /// the whole resolution. `replied` says a reply came before the bound stopped the exchange,
    /// such as a truncated datagram whose stream was withheld. A truncated reply is an instruction
    /// to ask again, so it is never returned as data.
    #[error("a bound on queries withheld the next one to {address}")]
    Bounded {
        address: Destination,
        replied: bool,
        ceiling: Ceiling,
    },

    /// The TLS handshake with an encrypted upstream failed for a reason other than its
    /// certificate, such as a version or a cipher that the two sides do not share.
    ///
    /// The text names the kind of the failure alone, which [`UpstreamError::handshake`] reads
    /// from the source as the error is made, so a copy keeps it: the source can hold text that the
    /// peer sent (task 8s, kind K10). The source stays for a caller that matches on it, and no
    /// form of the error shows it.
    #[error("the TLS handshake with {address} failed: {category}")]
    Handshake {
        address: Destination,
        category: String,
        source: Withheld<std::io::Error>,
    },

    /// The certificate of an encrypted upstream did not pass: another name, an unknown issuer, or
    /// a date out of range. No query went out.
    ///
    /// The text names the kind of the refusal alone, which [`UpstreamError::certificate`] reads
    /// as the error is made: the source can hold the names that the certificate of the peer
    /// presents (task 8s, kind K10). No form of the error shows the source.
    #[error("the certificate of {address} was refused: {category}")]
    Certificate {
        address: Destination,
        category: &'static str,
        /// Always `rustls::Error::InvalidCertificate`.
        source: Withheld<rustls::Error>,
    },

    /// The connection to an encrypted upstream closed while a query waited on it.
    #[error("the connection to {address} closed before the answer")]
    ConnectionLost { address: Destination },

    /// The connection to an encrypted upstream holds as many waiting queries as it takes.
    /// Refused rather than queued, as the socket budget refuses.
    #[error("the connection to {address} has no room for another query")]
    Busy { address: Destination },

    /// The proxy of the route did not carry the connection: it was down, refused the login or the
    /// tunnel, answered in a way that the client cannot read, or the credential could not be sent.
    /// Nothing went direct in its place. The refusal names the proxy, the destination and the
    /// reason, and nothing of the user or the password (`11-console-parity/08-outbound-proxy.md`).
    /// Boxed, because a refusal holds the proxy and the destination, and every result of a query
    /// carries this error.
    #[error("{refusal}")]
    Proxy {
        address: Destination,
        refusal: Box<outbound::Refusal>,
    },

    /// The last connect to this upstream failed a short time ago, so this query did not try again.
    #[error("{address} is down after a failed connect: {reason}")]
    Down {
        address: Destination,
        #[source]
        reason: Arc<UpstreamError>,
    },

    /// A DoH upstream answered with a status other than 2xx, or with a body that is not a DNS
    /// message (RFC 8484 section 4.2.1). `status` is the HTTP status of the answer.
    #[error("{address} answered over HTTPS with status {status} and no DNS message")]
    Http { address: Destination, status: u16 },

    /// An upstream broke the protocol of its transport. Over DoQ: an end before a whole answer, an
    /// octet after it, or an ID other than 0 (RFC 9250 section 4.3.3), and the connection closed
    /// with `DOQ_PROTOCOL_ERROR`. Over HTTP/3: a header section over 16 KiB, a frame where none may
    /// stand, a DATA frame cut by the end of its stream (`http3_cut.rs`), a connection that broke
    /// HTTP/3, or a stream past its bound of octets (`http3.rs`). `protocol` names the transport.
    #[error("{address} broke {protocol}: {reason}")]
    Protocol {
        address: Destination,
        protocol: &'static str,
        reason: &'static str,
    },

    /// Every upstream of the route rests after it answered nothing, and its probe is out or not
    /// yet due, so nothing was asked (`02-forwarder-and-cache/05-latency-based-selection.md`).
    #[error("every upstream rests after answering nothing, so none was asked")]
    Resting,

    /// The whole-resolution deadline was spent before any attempt could run.
    /// Distinct from a timeout, which is one attempt running out of time.
    #[error("the {deadline:?} resolution deadline was spent before any attempt")]
    DeadlineSpent { deadline: std::time::Duration },
}

/// The error of a library that a variant of [`UpstreamError`] keeps for a caller that matches on
/// it. Neither its `Display` nor its `Debug` shows it, and it is the end of the chain of sources,
/// because its text can hold what the peer sent (task 8s, kind K10).
pub struct Withheld<E>(pub E);

impl<E> std::fmt::Debug for Withheld<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Withheld(..)")
    }
}

impl<E> std::fmt::Display for Withheld<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an error that the peer caused")
    }
}

impl<E> std::error::Error for Withheld<E> {}

impl UpstreamError {
    /// A failed handshake with `address`, named by the category of `source`.
    pub(crate) fn handshake(address: Destination, source: std::io::Error) -> Self {
        Self::Handshake {
            address,
            category: crate::connections::handshake_category(&source),
            source: Withheld(source),
        }
    }

    /// A refused certificate of `address`, named by the category of `source`.
    pub(crate) fn certificate(address: Destination, source: rustls::Error) -> Self {
        Self::Certificate {
            address,
            category: crate::connections::certificate_category(&source),
            source: Withheld(source),
        }
    }

    /// A refused certificate of a QUIC upstream, which the handshake names by the alert of TLS
    /// alone (RFC 9001 section 4.8): `alert` gives the category.
    pub(crate) fn certificate_alert(
        address: Destination,
        alert: u8,
        source: rustls::Error,
    ) -> Self {
        Self::Certificate {
            address,
            category: crate::connections::alert_category(alert),
            source: Withheld(source),
        }
    }

    pub(crate) fn no_transport(protocol: UpstreamProtocol) -> Self {
        Self::NoTransport {
            protocol: protocol.label(),
        }
    }

    /// A stable label for metrics, so a counter does not move when an error
    /// message is reworded.
    pub fn label(&self) -> &'static str {
        match self {
            Self::TimedOut { .. } => "timeout",
            Self::Socket { .. } => "socket",
            Self::Proxy { .. } => "proxy",
            Self::Unparsable { .. } => "unparsable",
            Self::TruncatedOverStream { .. } => "truncated_over_stream",
            Self::CaseMismatch { .. } => "case_mismatch",
            Self::SubnetMismatch { .. } => "subnet_mismatch",
            Self::Referral { .. } => "referral",
            Self::Unwalkable { .. } => "unwalkable",
            Self::NoTransport { .. } => "no_transport",
            Self::NoAddresses => "no_addresses",
            Self::Unrouted { .. } => "unrouted",
            Self::NoSource { .. } => "no_source",
            Self::NoSocketsLeft { .. } => "no_sockets_left",
            Self::DeadlineSpent { .. } => "deadline_spent",
            Self::Resting => "resting",
            Self::EdnsRefused { .. } => "edns_refused",
            Self::Bounded { .. } => "bounded",
            Self::Handshake { .. } => "handshake",
            Self::Certificate { .. } => "certificate",
            Self::ConnectionLost { .. } => "connection_lost",
            Self::Busy { .. } => "busy",
            Self::Down { .. } => "down",
            Self::Http { .. } => "http",
            Self::Protocol { .. } => "protocol",
        }
    }

    /// The error itself where nobody else holds it, or a copy of it. Every query that waits on
    /// one handshake gets its failure, and an I/O error does not clone, so the copy carries the
    /// kind and the text of one.
    pub(crate) fn unshared(shared: Arc<Self>) -> Self {
        Arc::try_unwrap(shared).unwrap_or_else(|shared| shared.copied())
    }

    fn copied(&self) -> Self {
        let io = |error: &std::io::Error| std::io::Error::new(error.kind(), error.to_string());
        match self {
            Self::TimedOut { address } => Self::TimedOut {
                address: address.clone(),
            },
            Self::Socket { address, source } => Self::Socket {
                address: address.clone(),
                source: io(source),
            },
            Self::Unparsable { address, source } => Self::Unparsable {
                address: address.clone(),
                source: source.clone(),
            },
            Self::TruncatedOverStream { address } => Self::TruncatedOverStream {
                address: address.clone(),
            },
            Self::CaseMismatch { address, stream } => Self::CaseMismatch {
                address: address.clone(),
                stream: *stream,
            },
            Self::SubnetMismatch { address } => Self::SubnetMismatch {
                address: address.clone(),
            },
            Self::Referral { address } => Self::Referral {
                address: address.clone(),
            },
            Self::Unwalkable { address, fault } => Self::Unwalkable {
                address: address.clone(),
                fault: *fault,
            },
            Self::NoTransport { protocol } => Self::NoTransport { protocol },
            Self::NoAddresses => Self::NoAddresses,
            Self::Unrouted { address } => Self::Unrouted {
                address: address.clone(),
            },
            Self::NoSource { address } => Self::NoSource {
                address: address.clone(),
            },
            Self::Resting => Self::Resting,
            Self::NoSocketsLeft { limit } => Self::NoSocketsLeft { limit: *limit },
            Self::EdnsRefused { address } => Self::EdnsRefused {
                address: address.clone(),
            },
            Self::Bounded {
                address,
                replied,
                ceiling,
            } => Self::Bounded {
                address: address.clone(),
                replied: *replied,
                ceiling: *ceiling,
            },
            Self::Handshake {
                address,
                category,
                source,
            } => Self::Handshake {
                address: address.clone(),
                category: category.clone(),
                source: Withheld(io(&source.0)),
            },
            Self::Certificate {
                address,
                category,
                source,
            } => Self::Certificate {
                address: address.clone(),
                category,
                source: Withheld(source.0.clone()),
            },
            Self::ConnectionLost { address } => Self::ConnectionLost {
                address: address.clone(),
            },
            Self::Busy { address } => Self::Busy {
                address: address.clone(),
            },
            Self::Proxy { address, refusal } => Self::Proxy {
                address: address.clone(),
                refusal: refusal.clone(),
            },
            Self::Down { address, reason } => Self::Down {
                address: address.clone(),
                reason: Arc::clone(reason),
            },
            Self::Http { address, status } => Self::Http {
                address: address.clone(),
                status: *status,
            },
            Self::Protocol {
                address,
                protocol,
                reason,
            } => Self::Protocol {
                address: address.clone(),
                protocol,
                reason,
            },
            Self::DeadlineSpent { deadline } => Self::DeadlineSpent {
                deadline: *deadline,
            },
        }
    }
}
