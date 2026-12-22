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
///
/// The display of a failure with a [`LinkFailed::reason`] is the primary and then its
/// [`LinkFailed::words`].
#[derive(Debug, thiserror::Error)]
pub enum LinkFailed {
    /// The connect and the handshake did not end within the wait of a connect.
    #[error("{primary}: {}", self.said())]
    Connect { primary: SocketAddr },
    /// The primary refused or reset the connect, as a closed port does.
    #[error("{primary}: {}", self.said())]
    Refused { primary: SocketAddr },
    /// A failure of TLS in the handshake, in the fixed words of its kind.
    #[error("{primary}: {}", self.said())]
    Handshake {
        primary: SocketAddr,
        category: String,
    },
    /// The chain, the name, the address or the dates of the certificate did not check.
    #[error("{primary}: {}", self.said())]
    Certificate {
        primary: SocketAddr,
        category: &'static str,
    },
    /// No pin of the zone is the pin of the key of the primary.
    #[error("{primary}: {}", self.said())]
    Pin { primary: SocketAddr },
    /// The primary agreed no ALPN, or another one than the transport needs.
    #[error("{primary}: {}", self.said())]
    Alpn {
        primary: SocketAddr,
        alpn: &'static str,
    },
    /// The primary refused the client certificate of this node, or asked for one that the zone
    /// does not show.
    #[error("{primary}: {}", self.said())]
    ClientCertificate { primary: SocketAddr, alert: u8 },
    /// The zone shows a client certificate, and the node has no client identity that reads, so
    /// nothing went out.
    #[error("{primary}: {}", self.said())]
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
    /// A message of an answer over DoQ broke RFC 9250 section 4.3.3: an ID that is not 0, the
    /// option edns-tcp-keepalive, a frame cut by the end of its stream, or octets after the
    /// answer. The connection closed with `DOQ_PROTOCOL_ERROR`.
    #[error("{primary} {}", self.said())]
    QuicProtocol {
        primary: SocketAddr,
        reason: &'static str,
    },
    /// The configuration of the zone could not be built again.
    #[error("{primary}: {}", self.said())]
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
            Self::QuicProtocol { .. } => Some("quic-protocol"),
            Self::NotOfZone { .. }
            | Self::Withdrawn { .. }
            | Self::Broken { .. }
            | Self::Stray { .. }
            | Self::Socket(_) => None,
        }
    }

    /// The words of a failure of TLS or QUIC without the primary, which a try writes after the
    /// primary and the [`LinkFailed::reason`]. `None` where the failure has no reason. They are the
    /// fixed words of the kind and its code, never octets that the peer chose.
    pub fn words(&self) -> Option<String> {
        self.reason().map(|_| self.said())
    }

    /// The words of a failure with a reason, and none for the others, whose display holds the
    /// primary inside its words.
    fn said(&self) -> String {
        match self {
            Self::Connect { .. } => {
                String::from("the connect and the handshake of TLS did not end in time")
            }
            Self::Refused { .. } => String::from("the primary refused the connection"),
            Self::Handshake { category, .. } => format!("the handshake of TLS failed: {category}"),
            Self::Certificate { category, .. } => {
                format!("the certificate of the primary was refused: {category}")
            }
            Self::Pin { .. } => {
                String::from("the key of the primary matches no pin of primary_pins")
            }
            Self::Alpn { alpn, .. } => format!("the primary agreed no ALPN {alpn}"),
            Self::ClientCertificate { alert, .. } => {
                format!("the primary refused the client certificate, with the alert {alert}")
            }
            Self::NoIdentity { .. } => String::from(
                "the zone shows the client identity of this node, and it has none that reads, so \
                 nothing went out",
            ),
            Self::QuicProtocol { reason, .. } => format!("broke DNS over QUIC: {reason}"),
            Self::Unbuilt { source, .. } => source.to_string(),
            Self::NotOfZone { .. }
            | Self::Withdrawn { .. }
            | Self::Broken { .. }
            | Self::Stray { .. }
            | Self::Socket(_) => String::new(),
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

/// The crypto range of the codes of a QUIC close: 0x100 plus the alert of TLS (RFC 9001 section
/// 4.8).
const CRYPTO: std::ops::Range<u64> = 0x100..0x200;

/// The alert of a crypto code, where `code` is one.
fn alert_of(code: u64) -> Option<u8> {
    match CRYPTO.contains(&code) {
        true => u8::try_from(code - CRYPTO.start).ok(),
        false => None,
    }
}

impl LinkFailed {
    /// The failure of a connection over QUIC to `primary`, where the verifier kept no refusal. A
    /// close of the primary with an alert of a refused client certificate reads the same in the
    /// handshake and after it. `in_handshake` tells the rest apart: in the handshake, a failure of
    /// the handshake; after it, a lost connection.
    pub(crate) fn of_quic(
        primary: SocketAddr,
        error: &quinn::ConnectionError,
        in_handshake: bool,
    ) -> Self {
        use quinn::ConnectionError;
        let lost = || {
            Self::Socket(UpstreamError::ConnectionLost {
                address: Destination::Address(primary),
            })
        };
        match error {
            ConnectionError::TimedOut if in_handshake => Self::Connect { primary },
            ConnectionError::TimedOut => Self::Socket(UpstreamError::TimedOut {
                address: Destination::Address(primary),
            }),
            ConnectionError::ConnectionClosed(close) => {
                match alert_of(u64::from(close.error_code)) {
                    Some(alert) if CERTIFICATE_ALERTS.contains(&alert) => {
                        Self::ClientCertificate { primary, alert }
                    }
                    Some(NO_APPLICATION_PROTOCOL) if in_handshake => Self::Alpn {
                        primary,
                        alpn: "doq",
                    },
                    _ if in_handshake => Self::Handshake {
                        primary,
                        category: format!(
                            "the primary closed the connection (code {})",
                            u64::from(close.error_code)
                        ),
                    },
                    _ => lost(),
                }
            }
            // A transport error that this side raised, such as the alert of rustls. An ALPN that
            // the client did not offer is the alert 47, which tells nothing more: it reads as a
            // failure of the handshake.
            ConnectionError::TransportError(transport) => {
                Self::of_local_code(primary, u64::from(transport.code), in_handshake)
            }
            ConnectionError::ApplicationClosed(_)
            | ConnectionError::Reset
            | ConnectionError::VersionMismatch
                if in_handshake =>
            {
                Self::Handshake {
                    primary,
                    category: crate::connections::handshake_category(&io::Error::other(
                        error.clone(),
                    )),
                }
            }
            ConnectionError::ApplicationClosed(_)
            | ConnectionError::Reset
            | ConnectionError::VersionMismatch => lost(),
            ConnectionError::LocallyClosed | ConnectionError::CidsExhausted => {
                Self::Socket(crate::client::socket_error(
                    &Destination::Address(primary),
                    io::Error::other("this side closed the connection"),
                ))
            }
        }
    }
}

impl LinkFailed {
    /// The failure of a transport error of `code` that this side raised, such as an alert of
    /// rustls. An ALPN that the client did not offer is the alert 47, which tells nothing more,
    /// so it reads as a failure of the handshake.
    pub(crate) fn of_local_code(primary: SocketAddr, code: u64, in_handshake: bool) -> Self {
        match alert_of(code) {
            Some(NO_APPLICATION_PROTOCOL) => Self::Alpn {
                primary,
                alpn: "doq",
            },
            Some(alert) => Self::Handshake {
                primary,
                category: format!("the handshake failed with the alert {alert}"),
            },
            None if in_handshake => Self::Handshake {
                primary,
                category: format!("a QUIC transport error (code {code})"),
            },
            None => Self::Socket(UpstreamError::ConnectionLost {
                address: Destination::Address(primary),
            }),
        }
    }

    /// The failure of a connect that quinn refused before any datagram: a fault of this side.
    pub(crate) fn of_connect_error(primary: SocketAddr, error: &quinn::ConnectError) -> Self {
        Self::Socket(crate::client::socket_error(
            &Destination::Address(primary),
            io::Error::other(format!("the connect did not start: {error}")),
        ))
    }

    /// The failure of an I/O of a stream of `connection` to `primary`, after the handshake. quinn
    /// wraps the error of the connection in its errors of a read and of a write, and those in an
    /// `io::Error`. Behind a stream that closed, the cause is the reason of the close of the
    /// connection, where it has one.
    pub(crate) fn of_quic_io(
        primary: SocketAddr,
        error: io::Error,
        connection: &quinn::Connection,
    ) -> Self {
        Self::of_stream_error(primary, &error)
            .unwrap_or_else(|| Self::of_closed(primary, connection))
    }

    /// The failure that an error of a stream to `primary` holds in itself, or `None` where it only
    /// says that the stream closed, so the cause is in the connection.
    pub(crate) fn of_stream_error(primary: SocketAddr, error: &io::Error) -> Option<Self> {
        use quinn::{ReadError, WriteError};
        if crate::gate::is_withdrawn(error) {
            return Some(Self::Withdrawn { primary });
        }
        let inner = error.get_ref();
        let read = inner.and_then(|inner| inner.downcast_ref::<ReadError>());
        let write = inner.and_then(|inner| inner.downcast_ref::<WriteError>());
        match (read, write) {
            (Some(ReadError::ConnectionLost(lost)), _)
            | (_, Some(WriteError::ConnectionLost(lost))) => {
                Some(Self::of_quic(primary, lost, false))
            }
            (Some(ReadError::Reset(code)), _) => Some(Self::reset(
                primary,
                format!("the primary reset the answer stream (code {code})"),
            )),
            (_, Some(WriteError::Stopped(code))) => Some(Self::of_stopped(primary, *code)),
            (Some(ReadError::ZeroRttRejected), _) | (_, Some(WriteError::ZeroRttRejected)) => {
                Some(Self::Handshake {
                    primary,
                    category: String::from("the primary refused data sent before the handshake"),
                })
            }
            _ => None,
        }
    }

    /// The failure of a query stream that the primary stopped with `code`.
    pub(crate) fn of_stopped(primary: SocketAddr, code: quinn::VarInt) -> Self {
        Self::reset(
            primary,
            format!("the primary stopped the query stream (code {code})"),
        )
    }

    /// A reset of a stream by the primary, in the fixed words of `what`.
    fn reset(primary: SocketAddr, what: String) -> Self {
        Self::Socket(crate::client::socket_error(
            &Destination::Address(primary),
            io::Error::new(io::ErrorKind::ConnectionReset, what),
        ))
    }

    /// The failure of a stream that quinn calls closed: the reason of the close of the connection,
    /// where it has one, or a fault of this side.
    pub(crate) fn of_closed(primary: SocketAddr, connection: &quinn::Connection) -> Self {
        match connection.close_reason() {
            Some(reason) => Self::of_quic(primary, &reason, false),
            None => Self::Socket(crate::client::socket_error(
                &Destination::Address(primary),
                io::Error::other("a stream of the link closed"),
            )),
        }
    }
}
