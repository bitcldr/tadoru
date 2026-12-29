//! Why a request to a provider failed.
//!
//! The reasons are a closed list. None holds a text of the provider, of its certificate, of the HTTP
//! library or of the TLS library, because each of them can hold what the provider sent back.

use tokio_rustls::rustls::{CertificateError, Error};

use crate::flow::FlowProblem;
use crate::keys::KeySetProblem;
use crate::metadata::MetadataProblem;
use crate::redemption::{OauthError, TokensProblem, UserinfoProblem};

/// The request that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskStep {
    Metadata,
    Keys,
    Token,
    Userinfo,
}

impl AskStep {
    fn name(self) -> &'static str {
        match self {
            Self::Metadata => "the metadata",
            Self::Keys => "the keys",
            Self::Token => "the token",
            Self::Userinfo => "userinfo",
        }
    }
}

/// A request that failed, with its reason. It has no source.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the request for {} failed: {reason}", .step.name())]
pub struct AskProblem {
    pub step: AskStep,
    pub reason: AskReason,
}

/// Why a request failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AskReason {
    #[error("the host has no route, such as a name under onion with no SOCKS5 proxy")]
    NoRoute,
    #[error("the proxy: {0}")]
    Proxy(outbound::Problem),
    #[error("the lookup of the host gave no address")]
    Lookup,
    #[error(
        "the address of the host is link-local, unspecified or multicast, where no provider runs"
    )]
    Address,
    #[error("no address of the host took the connection")]
    Connect,
    #[error("TLS: {0}")]
    Tls(HandshakeProblem),
    #[error("the login took longer than its 15 seconds")]
    TimedOut,
    #[error("the request cannot be written")]
    Request,
    #[error("the answer is a redirect, and none is followed")]
    Redirect,
    #[error("the answer has the status {0}")]
    Status(u16),
    #[error("the provider refused: {0}")]
    Refused(OauthError),
    #[error("the head of the answer does not read, or has more than 64 KiB")]
    Head,
    #[error("the answer is compressed, and this server asked for a plain one")]
    Encoded,
    #[error("the answer is a signed or encrypted token, and this server reads JSON alone")]
    Jwt,
    #[error("the answer has more than 256 KiB, or more than 1 MiB with all that comes around it")]
    TooLong,
    #[error("the connection ended before the answer did")]
    Cut,
    #[error("{0}")]
    Metadata(MetadataProblem),
    #[error("{0}")]
    Provider(FlowProblem),
    #[error("{0}")]
    Keys(KeySetProblem),
    #[error("the provider has no key that can check the signature of a token")]
    NoSigningKey,
    #[error("the answer: {0}")]
    Tokens(TokensProblem),
    #[error("the answer: {0}")]
    Userinfo(UserinfoProblem),
    #[error("the provider has no userinfo endpoint")]
    NoUserinfo,
}

/// Why no TLS connection was made, or why the certificate of the host was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HandshakeProblem {
    #[error("the certificate does not name the host")]
    WrongName,
    #[error("the certificate expired")]
    Expired,
    #[error("the certificate is not valid yet")]
    NotYetValid,
    #[error("the certificate is of an authority that this machine does not trust")]
    UnknownIssuer,
    #[error("the certificate is refused")]
    Certificate,
    #[error("the host ended the handshake with an alert")]
    Alert,
    #[error("the connection closed during the handshake")]
    Closed,
    #[error("the handshake failed")]
    Other,
}

impl HandshakeProblem {
    /// The kind of `error` alone. Its text can hold the names of the certificate.
    pub(super) fn of(error: &std::io::Error) -> Self {
        let inner = error.get_ref().and_then(|inner| inner.downcast_ref());
        match inner {
            Some(Error::InvalidCertificate(problem)) => match problem {
                CertificateError::NotValidForName
                | CertificateError::NotValidForNameContext { .. } => Self::WrongName,
                CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                    Self::Expired
                }
                CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                    Self::NotYetValid
                }
                CertificateError::UnknownIssuer => Self::UnknownIssuer,
                _ => Self::Certificate,
            },
            Some(Error::AlertReceived(_)) => Self::Alert,
            Some(_) => Self::Other,
            None => Self::Closed,
        }
    }
}
