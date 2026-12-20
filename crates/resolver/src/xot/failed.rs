//! Why a link to an encrypted primary failed, one variant for each reason that a try reports.
//!
//! The words of each variant are fixed. They never hold the octets of a certificate or the text of
//! a close that the peer sent, only the kind of the failure and its code.

use std::io;
use std::net::SocketAddr;

use rustls::PeerMisbehaved;
use tadoru_core::Destination;

use super::verify::Refusal;
use crate::error::UpstreamError;

/// The alerts of TLS by which a primary refuses the client certificate of this node, or asks for
/// one that the zone does not show: bad, unsupported, revoked, expired and unknown certificates, an
/// unknown authority, access denied, and a certificate required (RFC 8446 section 6.2).
const CERTIFICATE_ALERTS: [u8; 8] = [42, 43, 44, 45, 46, 48, 49, 116];

/// The alert `no_application_protocol` (RFC 7301 section 3.2).
const NO_APPLICATION_PROTOCOL: u8 = 120;

/// Why a link to an encrypted primary gave no connection that a query can use.
#[derive(Debug, thiserror::Error)]
pub enum LinkFailed {
    /// The connect and the handshake did not end within the wait of a connect.
    #[error("{primary}: the connect and the handshake of TLS did not end in time")]
    Connect { primary: SocketAddr },
    /// The primary refused or reset the connect, as a closed port does.
    #[error("{primary}: the primary refused the connection")]
    Refused { primary: SocketAddr },
    /// A failure of TLS in the handshake, in the fixed words of its kind.
    #[error("{primary}: the handshake of TLS failed: {category}")]
    Handshake {
        primary: SocketAddr,
        category: String,
    },
    /// The chain, the name, the address or the dates of the certificate did not check.
    #[error("{primary}: the certificate of the primary was refused: {category}")]
    Certificate {
        primary: SocketAddr,
        category: &'static str,
    },
    /// No pin of the zone is the pin of the key of the primary.
    #[error("{primary}: the key of the primary matches no pin of primary_pins")]
    Pin { primary: SocketAddr },
    /// The primary agreed no ALPN, or another one than the transport needs.
    #[error("{primary}: the primary agreed no ALPN {alpn}")]
    Alpn {
        primary: SocketAddr,
        alpn: &'static str,
    },
    /// The primary refused the client certificate of this node, or asked for one that the zone
    /// does not show.
    #[error("{primary}: the primary refused the client certificate, with the alert {alert}")]
    ClientCertificate { primary: SocketAddr, alert: u8 },
    /// The zone shows a client certificate, and the node has no client identity that reads, so
    /// nothing went out.
    #[error(
        "{primary}: the zone shows the client identity of this node, and it has none that reads, \
         so nothing went out"
    )]
    NoIdentity { primary: SocketAddr },
    /// The entry is not one of the zone of the configuration, so nothing went out.
    #[error("{primary} is not a primary of the zone, so nothing went out")]
    NotOfZone { primary: SocketAddr },
    /// A revision changed how the zone asks its primaries during the try.
    #[error(
        "a revision changed how the zone asks its primaries, so nothing more went to {primary}"
    )]
    Withdrawn { primary: SocketAddr },
    /// An earlier exchange left the link busy: it failed, or its future was dropped. Nothing went
    /// out.
    #[error("{primary}: the link broke in an earlier exchange, so nothing went out")]
    Broken { primary: SocketAddr },
    /// A frame that answers no query of the link: another ID, such as a late frame of an earlier
    /// query. The link broke there.
    #[error("{primary} sent a frame that answers no query of the link")]
    Stray { primary: SocketAddr },
    /// The entry is over QUIC, which this build does not ask yet, so nothing went out.
    #[error("{primary}: this build takes no copy over QUIC yet, so nothing went out")]
    Unserved { primary: SocketAddr },
    /// The configuration of the zone could not be built again.
    #[error("{primary}: {source}")]
    Unbuilt {
        primary: SocketAddr,
        source: super::ZoneTlsError,
    },
    /// The source rule, the budget of the sockets, a bind, or another fault of a socket.
    #[error(transparent)]
    Socket(UpstreamError),
}

impl LinkFailed {
    /// The reason of a try of TLS or QUIC, in the words of the log and of the detail of the last
    /// try. `None` for a failure that is not of TLS: a fault of this side, or a revision.
    pub fn reason(&self) -> Option<&'static str> {
        match self {
            Self::Connect { .. } => Some("tls-connect"),
            Self::Refused { .. } | Self::Handshake { .. } | Self::Unbuilt { .. } => {
                Some("tls-handshake")
            }
            Self::Certificate { .. } => Some("tls-certificate"),
            Self::Pin { .. } => Some("tls-pin"),
            Self::Alpn { .. } => Some("tls-alpn"),
            Self::ClientCertificate { .. } => Some("tls-client-certificate"),
            Self::NoIdentity { .. } => Some("tls-no-identity"),
            Self::Unserved { .. } => Some("tls-unserved"),
            Self::NotOfZone { .. }
            | Self::Withdrawn { .. }
            | Self::Broken { .. }
            | Self::Stray { .. }
            | Self::Socket(_) => None,
        }
    }

    /// The failure of a refusal that the verifier kept.
    pub(crate) fn of_refusal(primary: SocketAddr, refusal: Refusal) -> Self {
        match refusal {
            Refusal::Pin => Self::Pin { primary },
            Refusal::Certificate(category) => Self::Certificate { primary, category },
            Refusal::KeyNotProved => Self::Handshake {
                primary,
                category: String::from(
                    "the handshake was not signed by the key of the certificate",
                ),
            },
        }
    }

    /// The failure of the connect of a stream to `primary`, which ran before any octet of TLS.
    pub(crate) fn of_connect(primary: SocketAddr, error: UpstreamError) -> Self {
        match error {
            UpstreamError::TimedOut { .. } => Self::Connect { primary },
            UpstreamError::Socket { source, .. }
                if matches!(
                    source.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                ) =>
            {
                Self::Refused { primary }
            }
            error => Self::Socket(error),
        }
    }

    /// The failure of an I/O of TLS to `primary`, in the handshake or after it, where the verifier
    /// kept no refusal. The error of rustls rides in the `io::Error` of tokio-rustls. A connection
    /// that ends with no close-notify fails the handshake where `in_handshake` says it is in one,
    /// and is a lost connection after it, such as between two messages of a transfer.
    pub(crate) fn of_tls(primary: SocketAddr, error: io::Error, in_handshake: bool) -> Self {
        if crate::gate::is_withdrawn(&error) {
            return Self::Withdrawn { primary };
        }
        if let Some(tls) = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        {
            return Self::of_rustls(primary, tls, &error);
        }
        match error.kind() {
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
                if in_handshake =>
            {
                Self::Handshake {
                    primary,
                    category: format!("the connection ended: {}", error.kind()),
                }
            }
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe => Self::Socket(UpstreamError::ConnectionLost {
                address: Destination::Address(primary),
            }),
            _ => Self::Socket(crate::client::socket_error(
                &Destination::Address(primary),
                error,
            )),
        }
    }

    /// The failure of an error of rustls.
    fn of_rustls(primary: SocketAddr, tls: &rustls::Error, error: &io::Error) -> Self {
        match tls {
            rustls::Error::PeerMisbehaved(PeerMisbehaved::SelectedUnofferedApplicationProtocol)
            | rustls::Error::NoApplicationProtocol => Self::Alpn {
                primary,
                alpn: "dot",
            },
            rustls::Error::AlertReceived(alert) => match u8::from(*alert) {
                NO_APPLICATION_PROTOCOL => Self::Alpn {
                    primary,
                    alpn: "dot",
                },
                alert if CERTIFICATE_ALERTS.contains(&alert) => {
                    Self::ClientCertificate { primary, alert }
                }
                _ => Self::Handshake {
                    primary,
                    category: crate::connections::handshake_category(error),
                },
            },
            rustls::Error::InvalidCertificate(_) => Self::Certificate {
                primary,
                category: crate::connections::certificate_category(tls),
            },
            _ => Self::Handshake {
                primary,
                category: crate::connections::handshake_category(error),
            },
        }
    }
}
