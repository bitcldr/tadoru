//! The answer of `POST /api/dns-client`, and the conversion of its reply on a blocking thread
//! (`11-console-parity/03-dns-client.md`, "The answer" and "The size", reviews DC-C-003 and
//! CR-P-004).

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde::Serialize;
use tadoru_core::Transport;
use tokio::time::Instant;

use super::{Converted, DnsClientMessage, convert};

/// The `problem` of a reply that had no time left for its conversion.
const NO_TIME: &str = "no time was left to convert the reply";

/// What the route answers with `200`: the server, the outcome, each attempt, and the message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DnsClientReply {
    pub server: DnsClientServer,
    pub outcome: DnsClientOutcome,
    /// What went wrong with the query itself, where the attempts do not say it. Absent where the
    /// query answered, and where the problem of the last attempt is the whole story.
    ///
    /// - `too-large`: the bound that the reply passed, such as "the text of the reply passes 1 MiB".
    /// - `malformed` from the conversion: why the octets do not read.
    /// - `timeout` of the conversion: "no time was left to convert the reply".
    /// - `unresolved` and `refused` of a host name: what the lookup gave, and the rule of each
    ///   address (task 15).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    pub attempts: Vec<DnsClientAttempt>,
    /// The message of the last attempt that answered. For `too-large`, its header part and its
    /// counts alone, with no question, no record and no `edns`. Absent where no attempt answered,
    /// where the octets do not read (`malformed`), and where no time was left to convert it
    /// (`timeout`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<DnsClientMessage>,
}

/// The server that the query went to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DnsClientServer {
    /// The address that the query went to. Absent where no query left.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub address: Option<IpAddr>,
    pub port: u16,
    /// The name that the certificate must hold, for `tls`, `https`, `quic` and `h3`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_name: Option<String>,
    /// The path of a DoH server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The host name that the request named, where it named one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    /// Every address that the lookup of the host name gave. Empty where the request named an
    /// address.
    #[schema(value_type = Vec<String>)]
    pub resolved: Vec<IpAddr>,
}

/// A transport of the DNS client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum DnsClientTransport {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
    /// DNS over HTTPS on HTTP/3.
    #[serde(rename = "h3")]
    Http3,
}

impl From<Transport> for DnsClientTransport {
    fn from(transport: Transport) -> Self {
        match transport {
            Transport::Udp => Self::Udp,
            Transport::Tcp => Self::Tcp,
            Transport::Tls => Self::Tls,
            Transport::Https => Self::Https,
            Transport::Quic => Self::Quic,
            Transport::Http3 => Self::Http3,
        }
    }
}

/// How one attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DnsClientAttemptOutcome {
    /// A reply that answers the attempt came back, whatever its response code.
    Answered,
    /// Nothing that answers came back in time, a part of a reply on a stream, or no time was left.
    Timeout,
    /// The connection was refused, or the network said that there is no route.
    Unreachable,
    /// The rule of the target refused this attempt.
    Refused,
    /// The handshake failed, or the certificate did not pass.
    Tls,
    /// A DoH reply that is not `200` with `application/dns-message`.
    Http,
    /// A reply on a stream that does not answer the attempt, or that passes a bound.
    Malformed,
    /// The attempt did not start here, or a socket of this machine failed.
    Local,
}

/// How the query ended: the outcome of its attempts, or one of the query itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DnsClientOutcome {
    Answered,
    Timeout,
    Unreachable,
    Refused,
    Tls,
    Http,
    Malformed,
    Local,
    /// The host name of `server` gave no address.
    Unresolved,
    /// The reply passed the bounds of its conversion.
    TooLarge,
}

/// How a query with no answer ended, as the task of the binary hands it back. It holds no
/// `answered`, which comes with the octets of a reply, and no `too-large`, which only the
/// conversion gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unanswered {
    Timeout,
    Unreachable,
    Refused,
    Tls,
    Http,
    Malformed,
    Local,
    Unresolved,
}

impl From<Unanswered> for DnsClientOutcome {
    fn from(outcome: Unanswered) -> Self {
        match outcome {
            Unanswered::Timeout => Self::Timeout,
            Unanswered::Unreachable => Self::Unreachable,
            Unanswered::Refused => Self::Refused,
            Unanswered::Tls => Self::Tls,
            Unanswered::Http => Self::Http,
            Unanswered::Malformed => Self::Malformed,
            Unanswered::Local => Self::Local,
            Unanswered::Unresolved => Self::Unresolved,
        }
    }
}

/// One exchange over one transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DnsClientAttempt {
    pub transport: DnsClientTransport,
    pub outcome: DnsClientAttemptOutcome,
    /// What went wrong, for an outcome other than `answered`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// The microseconds of the handshake of TLS or QUIC, which `elapsed_us` holds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handshake_us: Option<u64>,
    /// The microseconds of the attempt. That of the last attempt is "the time it took".
    pub elapsed_us: u64,
    /// The octets of the reply that came.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    /// The status of a DoH reply.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The content type of a DoH reply, where it named one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// The datagrams that came back over UDP and did not answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped_datagrams: Option<u32>,
    /// The `Age` header of a DoH reply. The TTLs of the message stay as the server sent them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age: Option<u32>,
}

/// A conversion that panicked, or whose runtime shut down. The route answers it with
/// `503 dns-client-unavailable`, as a panic of the task of the query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the conversion of the reply failed")]
pub struct ConversionPanicked;

/// What the task of the binary hands back for one query, before the conversion of its reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unconverted {
    server: DnsClientServer,
    attempts: Vec<DnsClientAttempt>,
    ran: Ran,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ran {
    /// The octets of the reply of the last attempt that answered.
    Answered(Vec<u8>),
    Unanswered {
        outcome: Unanswered,
        problem: Option<String>,
    },
}

/// The permit of a conversion, which the conversion takes as it starts and the cancel takes where
/// the conversion has not. Whoever takes it first owns it, so a conversion that waits for a thread
/// holds no permit once its caller has gone (review CR-001).
struct Slot<P>(Mutex<Option<P>>);

impl<P> Slot<P> {
    fn take(&self) -> Option<P> {
        // Nothing panics while the lock is held, so a poisoned lock still holds a whole value.
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

/// The cancel of a conversion, when the future that waits for it goes away or `deadline` passes
/// first. It sets the flag that the clock of a running conversion reads, and takes the permit of a
/// conversion that has not started, so the permit drops at once (reviews CR-P-004 and CR-001).
struct Cancel<P> {
    flag: Arc<AtomicBool>,
    slot: Arc<Slot<P>>,
}

impl<P> Drop for Cancel<P> {
    fn drop(&mut self) {
        self.flag.store(true, Ordering::Release);
        drop(self.slot.take());
    }
}

impl Unconverted {
    /// A query whose attempt answered with `octets`.
    #[must_use]
    pub fn answered(
        server: DnsClientServer,
        attempts: Vec<DnsClientAttempt>,
        octets: Vec<u8>,
    ) -> Self {
        Self {
            server,
            attempts,
            ran: Ran::Answered(octets),
        }
    }

    /// A query that no attempt answered.
    #[must_use]
    pub fn unanswered(
        server: DnsClientServer,
        attempts: Vec<DnsClientAttempt>,
        outcome: Unanswered,
        problem: Option<String>,
    ) -> Self {
        Self {
            server,
            attempts,
            ran: Ran::Unanswered { outcome, problem },
        }
    }

    /// The answer of the route, with the reply converted on a blocking thread by `deadline`, under
    /// `permit`, which drops when the conversion ends, or at the cancel where it has not started.
    ///
    /// - A query with no answer is built here, and the permit drops on return.
    /// - The conversion takes the permit as it starts. Where this future goes away or `deadline`
    ///   passes first, the cancel sets a flag and takes the permit if the conversion has not. So
    ///   the permit drops at once, even while every blocking thread is busy, and a conversion that
    ///   finds no permit never runs.
    /// - A running conversion reads the flag and `deadline` at each read of its clock.
    /// - A conversion that ends after `deadline`, or never starts, answers `timeout` with the
    ///   attempts, no `message`, and the problem "no time was left to convert the reply".
    pub async fn convert<P: Send + 'static>(
        self,
        deadline: Instant,
        permit: P,
    ) -> Result<DnsClientReply, ConversionPanicked> {
        self.convert_by(deadline, permit, |octets, time_left| {
            convert(octets, time_left)
        })
        .await
    }

    /// [`Unconverted::convert`] with the conversion that the tests give.
    async fn convert_by<P, C>(
        self,
        deadline: Instant,
        permit: P,
        conversion: C,
    ) -> Result<DnsClientReply, ConversionPanicked>
    where
        P: Send + 'static,
        C: FnOnce(&[u8], &mut dyn FnMut() -> bool) -> Converted + Send + 'static,
    {
        let Self {
            server,
            attempts,
            ran,
        } = self;
        let octets = match ran {
            Ran::Answered(octets) => octets,
            Ran::Unanswered { outcome, problem } => {
                drop(permit);
                return Ok(DnsClientReply {
                    server,
                    outcome: outcome.into(),
                    problem,
                    attempts,
                    message: None,
                });
            }
        };
        let cancel = Cancel {
            flag: Arc::new(AtomicBool::new(false)),
            slot: Arc::new(Slot(Mutex::new(Some(permit)))),
        };
        let cancelled = Arc::clone(&cancel.flag);
        let slot = Arc::clone(&cancel.slot);
        let work = tokio::task::spawn_blocking(move || {
            let _permit = slot.take()?;
            let mut time_left = || !cancelled.load(Ordering::Acquire) && Instant::now() < deadline;
            match time_left() {
                true => Some(conversion(&octets, &mut time_left)),
                false => None,
            }
        });
        let converted = match tokio::time::timeout_at(deadline, work).await {
            Ok(Ok(converted)) => converted.filter(|_| Instant::now() < deadline),
            Ok(Err(_)) => return Err(ConversionPanicked),
            Err(_) => None,
        };
        drop(cancel);
        let (outcome, problem, message) = match converted {
            Some(Converted::Message(message)) => (DnsClientOutcome::Answered, None, Some(*message)),
            Some(Converted::TooLarge { message, bound }) => (
                DnsClientOutcome::TooLarge,
                Some(bound.to_string()),
                Some(*message),
            ),
            Some(Converted::Unread(unread)) => {
                (DnsClientOutcome::Malformed, Some(unread.to_string()), None)
            }
            Some(Converted::Late) | None => {
                (DnsClientOutcome::Timeout, Some(NO_TIME.to_owned()), None)
            }
        };
        Ok(DnsClientReply {
            server,
            outcome,
            problem,
            attempts,
            message,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
