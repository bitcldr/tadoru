//! The one error type of the crate, [`Problem`], and [`Refusal`], which gives it the context of
//! one connection.
//!
//! No value here holds a byte or a length of the user or the password. A refusal names the proxy by
//! its scheme, address and port, and the destination by its host and port, so it holds no path, no
//! query and no user part (decision 478). An error of the socket keeps its kind and its code of the
//! system alone: its text and its sources can come from anywhere, and they drop at once (review
//! OC-P-001).

use std::fmt;
use std::io;

use tadoru_core::{Destination, Proxy};

use crate::socks::{Method, ReplyCode};

/// The step of a connection that a refusal names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// The socket that `open` opens, to the proxy or to a direct address.
    Open,
    /// The method offer of SOCKS5 and its reply.
    Method,
    /// The user and the password of SOCKS5 and their answer.
    Login,
    /// The request of `CONNECT`, of SOCKS5 or of HTTP, and its reply.
    Connect,
}

impl fmt::Display for Stage {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Open => "the opening of the connection",
            Self::Method => "the method offer",
            Self::Login => "the login",
            Self::Connect => "the request of CONNECT",
        })
    }
}

/// What a refusal keeps of an error of the socket: its kind, and its code of the system where it
/// has one. Never the error itself, whose text the caller's `open` or the system wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoFact {
    kind: io::ErrorKind,
    code: Option<i32>,
}

impl IoFact {
    /// The kind and the code of `error`, and nothing else of it.
    #[must_use]
    pub fn of(error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            code: error.raw_os_error(),
        }
    }

    /// The kind of the error.
    #[must_use]
    pub fn kind(&self) -> io::ErrorKind {
        self.kind
    }

    /// The code of the system, where the error came from the system.
    #[must_use]
    pub fn code(&self) -> Option<i32> {
        self.code
    }
}

/// The kind, as `connection refused (os error 111)`.
impl fmt::Display for IoFact {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}", self.kind)?;
        match self.code {
            Some(code) => write!(out, " (os error {code})"),
            None => Ok(()),
        }
    }
}

/// Why a connection cannot be made: a request that cannot be written, a reply of the proxy that is
/// refused, a credential that is missing, or a socket that fails or runs out of time.
///
/// No variant holds a byte or a length of the user or the password, so no refusal prints a part of
/// the credential. A reply variant holds one byte of the reply at most.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Problem {
    /// The host of `Address::Domain` is empty.
    #[error("the name is empty, and SOCKS5 carries 1 to 255 bytes")]
    NameEmpty,
    /// The host of `Address::Domain` is longer than 255 bytes.
    #[error("the name is longer than SOCKS5 carries, which is 255 bytes")]
    NameTooLong,
    /// The user is empty.
    #[error("the user is empty, and SOCKS5 carries 1 to 255 bytes")]
    UserEmpty,
    /// The user is longer than 255 bytes.
    #[error("the user is longer than SOCKS5 carries, which is 255 bytes")]
    UserTooLong,
    /// The password is empty: the method of RFC 1929 has no empty password.
    #[error("the password is empty, and SOCKS5 carries 1 to 255 bytes")]
    PasswordEmpty,
    /// The password is longer than 255 bytes.
    #[error("the password is longer than SOCKS5 carries, which is 255 bytes")]
    PasswordTooLong,
    /// VER of a reply is not the version of its message: 5, or 1 for the answer to a login.
    #[error(
        "the proxy answered version 0x{found:02X}, where version {expected} is due. Check that it \
         is a SOCKS5 proxy"
    )]
    Version {
        /// The version of the message.
        expected: u8,
        /// The version of the reply.
        found: u8,
    },
    /// METHOD X'FF': the proxy refused the one method that the client offered.
    #[error("{}", refused_offer(*.offered))]
    NoAcceptableMethod {
        /// The method that the client offered.
        offered: Method,
    },
    /// METHOD is neither the offer nor X'FF'.
    #[error("the proxy chose the method 0x{method:02X}, which the client did not offer")]
    MethodNotOffered {
        /// The method of the reply.
        method: u8,
    },
    /// STATUS of the answer to the login is not 0.
    #[error("the proxy refused the user and the password, with status 0x{status:02X}")]
    LoginRefused {
        /// STATUS of the reply.
        status: u8,
    },
    /// REP of the reply of `CONNECT` is not 0.
    #[error("the proxy refused the connection: {0}")]
    Refused(ReplyCode),
    /// RSV of the reply of `CONNECT` is not 0.
    #[error("the reply holds 0x{found:02X} in its reserved byte, where 0 is due")]
    Reserved {
        /// RSV of the reply.
        found: u8,
    },
    /// ATYP of the reply of `CONNECT` is not 1, 3 or 4.
    #[error("the reply names an address of type {found}, which SOCKS5 does not define")]
    AddressType {
        /// ATYP of the reply.
        found: u8,
    },
    /// The bound domain of the reply of `CONNECT` has a length of 0.
    #[error("the reply names a bound domain of length 0")]
    EmptyDomain,
    /// A `Direct` route with a name destination. The caller looks the name up and passes each
    /// address that it checked, because the connector looks up no name.
    #[error(
        "a name goes direct only as an address that the caller looked up, and the connector looks up no name"
    )]
    NameDirect,
    /// SOCKS5 with a user, and no password stored.
    #[error("the proxy needs a password, and none is set")]
    PasswordMissing,
    /// A user is set, and the password could not be read.
    #[error("the password of the proxy is unreadable")]
    PasswordUnreadable,
    /// The user holds a colon or a control character, which Basic does not carry (RFC 7617
    /// section 2).
    #[error("the user holds a character that Basic does not carry")]
    BasicUser,
    /// The password holds a control character, which Basic does not carry.
    #[error("the password holds a character that Basic does not carry")]
    BasicPassword,
    /// An HTTP proxy answered 101, a switch of protocol, which is not a tunnel.
    #[error("the proxy answered 101, which opens no tunnel")]
    Switching,
    /// An HTTP proxy answered 407 where no user is set.
    #[error("the proxy asked for a user and a password")]
    AuthenticationAsked,
    /// An HTTP proxy answered 407 to the user that the request sent.
    #[error("the proxy refused the user")]
    UserRefused,
    /// An HTTP proxy answered 403: many proxies tunnel to port 443 alone.
    #[error("the proxy refused a tunnel to this port")]
    PortRefused,
    /// An HTTP proxy answered a final status that is not 2xx. The refusal uses the status code
    /// alone. It never includes the reason phrase or the body, because a proxy can repeat bytes of
    /// the request there (review OT-001).
    #[error("the proxy refused the tunnel with status {code}")]
    TunnelRefused {
        /// The status code.
        code: u16,
    },
    /// The deadline passed before `stage` ended.
    #[error("the deadline passed during {stage}")]
    Deadline {
        /// The step that ran out of time.
        stage: Stage,
    },
    /// The socket failed during `stage`.
    #[error("{fact}, during {stage}")]
    Io {
        /// The step that failed.
        stage: Stage,
        /// The kind and the code of the error.
        fact: IoFact,
    },
    /// The proxy closed the stream inside a reply, after `read` bytes of it.
    #[error("{}", closed(*stage, *read))]
    Closed {
        /// The step whose reply was cut.
        stage: Stage,
        /// The bytes of the reply that came before the end.
        read: usize,
    },
    /// The heads of the answer of an HTTP proxy do not end within 8 KiB.
    #[error("the head of the answer of the proxy is longer than 8 KiB")]
    HeadTooLarge,
    /// The answer of an HTTP proxy breaks the rules of a head at byte `at`.
    #[error("the answer of the proxy is not an HTTP head that the client reads, at byte {at}")]
    HeadUnreadable {
        /// The offset of the first byte after which no valid head can follow.
        at: usize,
    },
    /// The hook of the caller of `connect_gated` refused a poll of `stage`. The bytes of the polls
    /// before it can have gone, and no more went.
    #[error("the caller stopped the connection during {stage}")]
    Stopped {
        /// The step whose poll the hook refused.
        stage: Stage,
    },
    /// The reader of a reply asked for no byte, or for a byte past the longest reply. The codec
    /// never does, so this names a defect of the code, not of the proxy.
    #[error("the reader of the reply asked for a count of bytes that it never asks for")]
    Ask,
}

/// The message of [`Problem::Closed`], with the count of bytes in words.
fn closed(stage: Stage, read: usize) -> String {
    match read {
        0 => format!("the proxy closed the stream before any byte of the reply to {stage}"),
        1 => format!("the proxy closed the stream after 1 byte of the reply to {stage}"),
        read => format!("the proxy closed the stream after {read} bytes of the reply to {stage}"),
    }
}

/// The message of [`Problem::NoAcceptableMethod`]: X'FF' says that the proxy refused the
/// offer, not which method it wants.
fn refused_offer(offered: Method) -> &'static str {
    match offered {
        Method::NoAuthentication => "the proxy does not accept a connection without authentication",
        Method::UsernamePassword => "the proxy refused user and password authentication",
    }
}

/// Why a connection failed, with the proxy and the destination that it went to.
///
/// It holds the [`Proxy`], never the route, so it holds no user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    proxy: Option<Proxy>,
    destination: Destination,
    problem: Problem,
}

impl Refusal {
    pub(crate) fn new(proxy: Option<Proxy>, destination: Destination, problem: Problem) -> Self {
        Self {
            proxy,
            destination,
            problem,
        }
    }

    /// The proxy that the connection went through, or `None` where it went direct.
    #[must_use]
    pub fn proxy(&self) -> Option<&Proxy> {
        self.proxy.as_ref()
    }

    /// Where the connection went.
    #[must_use]
    pub fn destination(&self) -> &Destination {
        &self.destination
    }

    /// Why it failed.
    #[must_use]
    pub fn problem(&self) -> &Problem {
        &self.problem
    }
}

/// `dns.invalid:853 through the proxy socks5://127.0.0.1:9050: <problem>`, or
/// `192.0.2.1:853, direct: <problem>`.
impl fmt::Display for Refusal {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.proxy {
            Some(proxy) => write!(
                out,
                "{} through the proxy {proxy}: {}",
                self.destination, self.problem
            ),
            None => write!(out, "{}, direct: {}", self.destination, self.problem),
        }
    }
}

/// The text of the problem is part of the text of the refusal, so it gives no source, and a printer
/// of the chain does not print it twice.
impl std::error::Error for Refusal {}
