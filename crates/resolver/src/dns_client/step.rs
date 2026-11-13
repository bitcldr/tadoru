//! The steps that the attempts of the DNS client share: the deadline of each step, the count of
//! what the attempt dropped, and the outcome of an error of a socket
//! (`11-console-parity/03-dns-client.md`, tasks 6 and 7).

use std::future::Future;
use std::io::{self, ErrorKind};
use std::num::NonZeroU32;

use tokio::time::Instant;

use super::reply::Broken;
use super::{AttemptOutcome, Local, Timeout};
use crate::UpstreamError;

/// How a step ended against the deadline.
#[derive(Debug)]
pub(super) enum Within<T> {
    /// Before the deadline.
    Done(T),
    /// At the deadline or after it, which does not count.
    Late(T),
    /// The deadline came first, and the step was dropped.
    Expired,
}

/// `step`, run until `deadline`. The clock is read before the step and after it, so a step that is
/// ready at the deadline is [`Within::Late`] and does not count.
pub(super) async fn within<T>(deadline: Instant, step: impl Future<Output = T>) -> Within<T> {
    if Instant::now() >= deadline {
        return Within::Expired;
    }
    match tokio::time::timeout_at(deadline, step).await {
        Err(_) => Within::Expired,
        Ok(done) if Instant::now() < deadline => Within::Done(done),
        Ok(done) => Within::Late(done),
    }
}

/// The verdict of the judge of a whole reply of `got` octets, which the clock read `now` after the
/// judge. A verdict at the deadline or after it is late and does not count: the attempt ends as a
/// timeout with the octets that came, as a step that is ready at the deadline does (decision 515,
/// review DH10-003).
pub(super) fn judged(
    verdict: AttemptOutcome,
    got: usize,
    deadline: Instant,
    now: Instant,
    heard: &Heard,
) -> AttemptOutcome {
    match now < deadline {
        true => verdict,
        false if got > 0 => AttemptOutcome::Timeout(Timeout::Partial { got }),
        false => heard.timeout(),
    }
}

/// Where the send ends the attempt, or `None` where the query went out in time. A send that the
/// deadline cut, or that returned at the deadline or after it, is the timeout of the attempt, with
/// what it dropped so far (reviews DU-A-002 and DT-A-001, decision 515). [`Timeout::NoTimeLeft`] is
/// for an attempt that the deadline stops before its first step, and never for a step that it cuts.
pub(super) fn after_send<T>(step: Within<io::Result<T>>, heard: &Heard) -> Option<AttemptOutcome> {
    match step {
        Within::Done(Ok(_)) => None,
        Within::Done(Err(error)) => Some(socket_failed(error.kind(), heard)),
        Within::Late(_) | Within::Expired => Some(heard.timeout()),
    }
}

/// The datagrams that an attempt dropped, and the rule that the last one broke.
#[derive(Debug, Default)]
pub(super) struct Heard {
    pub(super) dropped: u32,
    last: Option<Broken>,
}

impl Heard {
    /// Count a datagram that broke `broken`.
    pub(super) fn record(&mut self, broken: Broken) {
        self.dropped = self.dropped.saturating_add(1);
        self.last = Some(broken);
    }

    /// The timeout of the attempt: silent, or after the datagrams that it dropped.
    pub(super) fn timeout(&self) -> AttemptOutcome {
        let timeout = match (NonZeroU32::new(self.dropped), &self.last) {
            (Some(count), Some(last)) => Timeout::AfterDropped {
                count,
                last: last.clone(),
            },
            _ => Timeout::Silent,
        };
        AttemptOutcome::Timeout(timeout)
    }
}

/// The outcome of a connect, a send, or a read of a stream, that failed with `kind`. The refusals
/// of the network are `unreachable`, a timeout of the socket is the timeout of the attempt, and the
/// rest is a socket of this machine that failed.
pub(super) fn socket_failed(kind: ErrorKind, heard: &Heard) -> AttemptOutcome {
    match kind {
        ErrorKind::ConnectionRefused
        | ErrorKind::HostUnreachable
        | ErrorKind::NetworkUnreachable
        | ErrorKind::ConnectionReset => AttemptOutcome::Unreachable(kind),
        ErrorKind::TimedOut => heard.timeout(),
        other => AttemptOutcome::Local(Local::Socket(other)),
    }
}

/// The outcome of a read of a datagram that failed with `kind`, after the query went out. The error
/// of a read of a connected UDP socket is an ICMP error that the network sent back, so every kind
/// is `unreachable`, but a timeout of the socket, which is the timeout of the attempt (review
/// DU-A-001).
pub(super) fn datagram_read_failed(kind: ErrorKind, heard: &Heard) -> AttemptOutcome {
    match kind {
        ErrorKind::TimedOut => heard.timeout(),
        other => AttemptOutcome::Unreachable(other),
    }
}

/// The outcome of a connect of a stream that failed with `kind`. The kinds of a bind, a port in use
/// or an address that this machine does not hold, are [`Local::Bind`], as the bind of a datagram
/// socket gives them (review DT-A-007). The rest is [`socket_failed`].
pub(super) fn connect_failed(kind: ErrorKind, heard: &Heard) -> AttemptOutcome {
    match kind {
        ErrorKind::AddrInUse | ErrorKind::AddrNotAvailable => {
            AttemptOutcome::Local(Local::Bind(kind))
        }
        other => socket_failed(other, heard),
    }
}

/// The reason of rustls where `error` holds one: an error of TLS, such as a certificate that does
/// not pass, or an alert that the peer sent after the handshake.
pub(super) fn tls_refusal(error: &io::Error) -> Option<String> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .map(ToString::to_string)
}

/// The kind of the error of a bind, which names no address.
pub(super) fn kind_of(error: &UpstreamError) -> ErrorKind {
    match error {
        UpstreamError::Socket { source, .. } => source.kind(),
        _ => ErrorKind::Other,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
