//! What the attempts of a query of the DNS client gave (`11-console-parity/03-dns-client.md`, "The
//! outcomes of an attempt", review DC-P-015).

use std::fmt;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use tadoru_core::Transport;
use tadoru_core::destination::Refusal;

use super::Unsent;
use super::reply::{Answer, Broken};

/// Why an attempt ended with nothing that answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Timeout {
    /// Nothing that counts came back in time: nothing came, or an answer whose verdict came at the
    /// deadline.
    Silent,
    /// Datagrams came back, and none answered.
    AfterDropped {
        /// How many that broke a rule came back.
        count: NonZeroU32,
        /// The rule that the last one broke.
        last: Broken,
    },
    /// The query had no time left for the attempt, which made no step: the deadline had passed as it
    /// began, or less than 100 ms were left for the retry over TCP (decision 515).
    NoTimeLeft,
    /// A part of a reply came on a stream, and the rest did not come in time (review DT-A-009), or a
    /// whole reply came whose verdict came at the deadline (review DH10-003).
    Partial {
        /// The octets that came, the length field included where the transport has one.
        got: usize,
    },
}

impl fmt::Display for Timeout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Silent => f.write_str("no reply came back in time"),
            Self::AfterDropped { count, last } => {
                write!(
                    f,
                    "no reply that answers came back in time, {count} datagrams were dropped, and the last one broke a rule: {last}"
                )
            }
            Self::NoTimeLeft => f.write_str("no time was left"),
            Self::Partial { got } => write!(
                f,
                "{got} octets of a reply came, and the rest did not come in time"
            ),
        }
    }
}

/// Why an attempt failed on this machine: it did not start here, or a socket of this machine failed
/// after it started (reviews DC-A-010 and DU-P-005).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Local {
    /// The socket budget of the server is full.
    NoSocketsLeft {
        /// The places of the budget.
        limit: usize,
    },
    /// The bind of a socket failed.
    Bind(ErrorKind),
    /// The query was not written or not sent, for the reason of [`Unsent`]. Nothing panics for it.
    Unsent(Unsent),
    /// A socket of this machine failed at the connect, the send, or a read of a stream, with a kind
    /// that is not a refusal of the network, such as `PermissionDenied`. The kind is the kind of the
    /// operating system, and says nothing of who refused. An error of a read of a datagram after the
    /// send is `unreachable` (review DT-A-006).
    Socket(ErrorKind),
}

impl fmt::Display for Local {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSocketsLeft { limit } => {
                write!(
                    f,
                    "the {limit} sockets of the server for upstream queries are in use"
                )
            }
            Self::Bind(kind) => write!(f, "a socket could not be bound: {kind}"),
            Self::Unsent(unsent) => write!(f, "{unsent}"),
            Self::Socket(kind) => write!(f, "a socket of this machine failed: {kind}"),
        }
    }
}

/// How one attempt ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// A reply that answers the attempt came back, whatever its response code.
    Answered(Answer),
    /// Nothing that answers came back by the end of the attempt, or no time was left.
    Timeout(Timeout),
    /// The connection was refused, or the network said that there is no route.
    Unreachable(ErrorKind),
    /// The rule of the target refused this attempt, such as the retry over TCP.
    Refused {
        /// The address that the attempt was to go to.
        address: IpAddr,
        /// The rule that refused it.
        refusal: Refusal,
    },
    /// The handshake failed, the certificate did not pass, or the machine has no trust store that
    /// the server reads. The text is the reason.
    Tls(String),
    /// A DoH reply that is not `200` with `application/dns-message`. No octet of its body is kept.
    Http {
        /// The status code.
        status: u16,
        /// The content type, where the reply named one.
        content_type: Option<String>,
    },
    /// A reply on a stream that does not answer the attempt, or that passes a bound.
    Malformed(Broken),
    /// The attempt did not start here, or a socket of this machine failed after it started.
    Local(Local),
}

impl AttemptOutcome {
    /// The word of the outcome, for the answer of the route, the log line and the label of
    /// `dns_client_attempts_total`.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Answered(_) => "answered",
            Self::Timeout(_) => "timeout",
            Self::Unreachable(_) => "unreachable",
            Self::Refused { .. } => "refused",
            Self::Tls(_) => "tls",
            Self::Http { .. } => "http",
            Self::Malformed(_) => "malformed",
            Self::Local(_) => "local",
        }
    }
}

/// The `problem` of the outcome. An answer has none to give, so it says that it answered.
impl fmt::Display for AttemptOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Answered(_) => f.write_str("the reply answers the attempt"),
            Self::Timeout(timeout) => write!(f, "{timeout}"),
            Self::Unreachable(kind) => write!(f, "the server cannot be reached: {kind}"),
            Self::Refused { address, refusal } => {
                write!(
                    f,
                    "the rule of the target refuses the address: {address} {refusal}"
                )
            }
            Self::Tls(reason) => write!(f, "TLS failed: {reason}"),
            Self::Http {
                status,
                content_type: Some(content_type),
            } => write!(
                f,
                "the HTTP reply has the status {status} and the type {content_type}, not 200 with application/dns-message"
            ),
            Self::Http {
                status,
                content_type: None,
            } => write!(
                f,
                "the HTTP reply has the status {status} and no type, not 200 with application/dns-message"
            ),
            Self::Malformed(broken) => write!(f, "{broken}"),
            Self::Local(local) => write!(f, "{local}"),
        }
    }
}

/// One exchange over one transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    transport: Transport,
    outcome: AttemptOutcome,
    elapsed: Duration,
    handshake: Option<Duration>,
    dropped_datagrams: u32,
    age: Option<u32>,
}

impl Attempt {
    /// An attempt over `transport` that ended with `outcome` after `elapsed`, with no handshake, no
    /// datagram dropped and no `Age`.
    #[must_use]
    pub fn new(transport: Transport, outcome: AttemptOutcome, elapsed: Duration) -> Self {
        Self {
            transport,
            outcome,
            elapsed,
            handshake: None,
            dropped_datagrams: 0,
            age: None,
        }
    }

    /// The same attempt, whose handshake of TLS or QUIC took `handshake` of its time.
    #[must_use]
    pub fn with_handshake(self, handshake: Duration) -> Self {
        Self {
            handshake: Some(handshake),
            ..self
        }
    }

    /// The same attempt over UDP, which dropped `dropped` datagrams that did not answer it.
    #[must_use]
    pub fn with_dropped_datagrams(self, dropped: u32) -> Self {
        Self {
            dropped_datagrams: dropped,
            ..self
        }
    }

    /// The same attempt over DoH, whose reply had the `Age` header `age`. The TTLs of the reply stay
    /// as the server sent them (decision 10).
    #[must_use]
    pub fn with_age(self, age: u32) -> Self {
        Self {
            age: Some(age),
            ..self
        }
    }

    /// The transport.
    #[must_use]
    pub fn transport(&self) -> Transport {
        self.transport
    }

    /// How it ended.
    #[must_use]
    pub fn outcome(&self) -> &AttemptOutcome {
        &self.outcome
    }

    /// The time it took, its handshake included.
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        self.elapsed
    }

    /// The time of its handshake, for TLS and QUIC.
    #[must_use]
    pub fn handshake(&self) -> Option<Duration> {
        self.handshake
    }

    /// The datagrams it dropped, over UDP.
    #[must_use]
    pub fn dropped_datagrams(&self) -> u32 {
        self.dropped_datagrams
    }

    /// The `Age` header of a DoH reply.
    #[must_use]
    pub fn age(&self) -> Option<u32> {
        self.age
    }

    /// The reply, where the attempt answered.
    fn answer(&self) -> Option<&Answer> {
        match &self.outcome {
            AttemptOutcome::Answered(answer) => Some(answer),
            _ => None,
        }
    }
}

/// What the attempts of one query gave: one attempt, or two where a UDP reply had TC and the query
/// asked again over TCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientReply {
    first: Attempt,
    retry: Option<Attempt>,
}

impl ClientReply {
    /// The reply of a query with one attempt.
    #[must_use]
    pub fn single(attempt: Attempt) -> Self {
        Self {
            first: attempt,
            retry: None,
        }
    }

    /// The reply of a query that asked again over TCP: `first` over UDP answered with TC, and
    /// `retry` went over TCP. Any other pair is refused, because no query makes it, and the refusal
    /// gives both attempts back, so a caller keeps what they hold.
    pub fn retried(first: Attempt, retry: Attempt) -> Result<Self, Box<NotRetried>> {
        let why = if first.transport != Transport::Udp {
            Some(NoRetry::FirstNotUdp(first.transport))
        } else if !first.answer().is_some_and(Answer::truncated) {
            Some(NoRetry::FirstNotTruncated)
        } else if retry.transport != Transport::Tcp {
            Some(NoRetry::RetryNotTcp(retry.transport))
        } else {
            None
        };
        match why {
            Some(why) => Err(Box::new(NotRetried { why, first, retry })),
            None => Ok(Self {
                first,
                retry: Some(retry),
            }),
        }
    }

    /// The attempts, in their order.
    pub fn attempts(&self) -> impl Iterator<Item = &Attempt> {
        std::iter::once(&self.first).chain(self.retry.as_ref())
    }

    /// The reply of the last attempt that answered: the TCP reply, or the UDP reply with TC where
    /// the retry did not answer. `None` where no attempt answered.
    #[must_use]
    pub fn message(&self) -> Option<&Answer> {
        self.retry
            .as_ref()
            .and_then(Attempt::answer)
            .or_else(|| self.first.answer())
    }

    /// The outcome of the query: answered where an attempt answered, and otherwise the outcome of the
    /// last attempt.
    #[must_use]
    pub fn outcome(&self) -> &AttemptOutcome {
        let last = self.retry.as_ref().unwrap_or(&self.first);
        match (last.answer(), self.first.answer()) {
            (None, Some(_)) => self.first.outcome(),
            _ => last.outcome(),
        }
    }
}

/// Why two attempts are not a UDP attempt and its retry over TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoRetry {
    /// The first attempt did not go over UDP.
    #[error("the first attempt went over {}, and only UDP is asked again", .0.label())]
    FirstNotUdp(Transport),
    /// The first attempt did not answer with TC set.
    #[error("the first attempt did not answer with TC set")]
    FirstNotTruncated,
    /// The retry did not go over TCP.
    #[error("the retry went over {}, not TCP", .0.label())]
    RetryNotTcp(Transport),
}

/// Two attempts that [`ClientReply::retried`] refused, given back with the reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{why}")]
pub struct NotRetried {
    /// Why the pair is no retry.
    pub why: NoRetry,
    /// The first attempt.
    pub first: Attempt,
    /// The attempt that was to be its retry.
    pub retry: Attempt,
}

/// The sockets of one query that can outlive its attempts: the socket of a QUIC endpoint, which the
/// driver of quinn keeps until the drain of its connection ends (`11-console-parity/03-dns-client.md`,
/// "The path of the permit", decision 518).
///
/// The owner of the query makes one and gives it to each attempt. An attempt registers its socket
/// here as soon as the socket exists, before any wait, so a cancel of the attempt cannot lose it.
/// The owner keeps the permit of the route until [`Lingering::closed`] ends. A clone shares the
/// register, which counts the sockets that are still open.
#[derive(Debug, Clone)]
pub struct Lingering(Arc<watch::Sender<usize>>);

impl Default for Lingering {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(0)))
    }
}

impl Lingering {
    /// Count one more open socket, until the [`Closes`] that this gives drops.
    pub(crate) fn hold(&self) -> Closes {
        self.0.send_modify(|open| *open += 1);
        Closes(Arc::clone(&self.0))
    }

    /// `Lingering::hold`, for a test of another crate that holds a socket of a query open
    /// (feature `test-lingering`, with debug assertions).
    #[cfg(all(debug_assertions, feature = "test-lingering"))]
    pub fn hold_for_tests(&self) -> Closes {
        self.hold()
    }

    /// End once no socket of the register is open, those that register meanwhile included. A
    /// cancel of this wait loses nothing: a later wait sees the same count.
    pub async fn closed(&self) {
        let mut open = self.0.subscribe();
        // `self` keeps the sender, so the wait ends only at a count of 0.
        let _ = open.wait_for(|open| *open == 0).await;
    }
}

/// One open socket of a [`Lingering`]: the count goes down when this drops. Only this crate makes
/// one. With the feature `test-lingering` and debug assertions, the type is public, for
/// `Lingering::hold_for_tests`, whose caller holds it.
#[cfg(all(debug_assertions, feature = "test-lingering"))]
#[derive(Debug)]
pub struct Closes(Arc<watch::Sender<usize>>);

/// One open socket of a [`Lingering`]: the count goes down when this drops.
#[cfg(not(all(debug_assertions, feature = "test-lingering")))]
#[derive(Debug)]
pub(crate) struct Closes(Arc<watch::Sender<usize>>);

impl Drop for Closes {
    fn drop(&mut self) {
        self.0.send_modify(|open| *open = open.saturating_sub(1));
    }
}
