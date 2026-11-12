//! The attempt of the DNS client over UDP (`11-console-parity/03-dns-client.md`, "What a reply must
//! be", task 6).

use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::num::NonZeroU32;

use tadoru_core::{PlainTransport, Transport};
use tokio::time::Instant;

use super::reply::Broken;
use super::{
    Attempt, AttemptOutcome, ClientProtocol, ClientQuery, Gate, Local, Sent, Timeout, Transports,
    Unsent,
};
use crate::UpstreamError;
use crate::client::{MAX_DATAGRAM, bind_ephemeral};

/// Ask the server of `query` its question once over UDP, and end by `deadline`.
///
/// `deadline` is the absolute end of this attempt: the caller gives the smaller of the time of an
/// attempt and the time that the query has left, and the attempt ends at it, within a tick of the
/// timer. Each step meets it: the bind, the connect, the send and each read. A step that is ready
/// at the deadline or after it does not count, so a reply that comes at the deadline is no answer.
///
/// The steps, and where each ends:
///
/// 1. A server that is not asked over plain UDP: [`Unsent::NotUdp`], with nothing written.
/// 2. No time left: [`Timeout::NoTimeLeft`].
/// 3. The query does not write: [`Local::Unsent`].
/// 4. The gate refuses the address of the server: `refused`, before a place of the budget is taken.
/// 5. The budget is full: [`Local::NoSocketsLeft`].
/// 6. The bind, on a port and from a source that the outbound rules allow: [`Local::Bind`].
/// 7. The connect, so the kernel drops most datagrams from another address or port, and lets an
///    ICMP refusal reach the attempt. A datagram that came between the bind and the connect can
///    still wait in the queue, so the attempt also reads the source of each datagram, and ignores
///    one from another address or port without counting it (RFC 5452 section 9.1).
/// 8. The send, and then each read into 4097 octets, which [`super::Sent::judge`] judges. A datagram
///    from the server that breaks a rule is dropped and counted, and the attempt reads on.
///
/// An error of the connect or the send ends the attempt: the refusals of the network are
/// `unreachable`, a timeout of the socket is the timeout of the attempt, and every other kind is
/// [`Local::Socket`]. After the send, an error of a read is an ICMP error that the network sent
/// back, so every kind but a timeout is `unreachable`. A send that returns after the deadline sent
/// its query, so the attempt then times out as a query that went out. The attempt keeps its place
/// in the budget and its socket until it ends, and gives both back at each exit, a cancel included.
/// The count of dropped datagrams goes with every outcome.
///
/// `pub` until `ask` calls it, so a crate without the caller still builds with no warning.
pub async fn over_udp(
    query: &ClientQuery,
    gate: Gate<'_>,
    transports: &Transports,
    deadline: Instant,
) -> Attempt {
    attempt(query, gate, transports, deadline, |_, _| {}).await
}

/// [`over_udp`], with `before_connect` run between the bind and the connect, with the local
/// address of the socket and the query. A test queues a datagram there.
async fn attempt(
    query: &ClientQuery,
    gate: Gate<'_>,
    transports: &Transports,
    deadline: Instant,
    before_connect: impl FnOnce(SocketAddr, &Sent),
) -> Attempt {
    let started = Instant::now();
    let mut heard = Heard::default();
    let outcome = exchange(
        query,
        gate,
        transports,
        deadline,
        &mut heard,
        before_connect,
    )
    .await;
    Attempt::new(Transport::Udp, outcome, started.elapsed()).with_dropped_datagrams(heard.dropped)
}

/// The steps of [`over_udp`], which counts what `heard` holds.
async fn exchange(
    query: &ClientQuery,
    gate: Gate<'_>,
    transports: &Transports,
    deadline: Instant,
    heard: &mut Heard,
    before_connect: impl FnOnce(SocketAddr, &Sent),
) -> AttemptOutcome {
    if query.server.protocol() != &ClientProtocol::Plain(PlainTransport::Udp) {
        return AttemptOutcome::Local(Local::Unsent(Unsent::NotUdp));
    }
    if Instant::now() >= deadline {
        return AttemptOutcome::Timeout(Timeout::NoTimeLeft);
    }
    let sent = match query.first() {
        Ok(sent) => sent,
        Err(unsent) => return AttemptOutcome::Local(Local::Unsent(unsent)),
    };
    let target = query.server.address();
    if let Err(refusal) = gate.check(target, Transport::Udp) {
        return AttemptOutcome::Refused {
            address: target.ip(),
            refusal,
        };
    }
    // Declared before the socket, so it drops after the socket closes, at every exit.
    let Ok(_place) = transports.budget().acquire() else {
        return AttemptOutcome::Local(Local::NoSocketsLeft {
            limit: transports.budget().limit(),
        });
    };
    let socket = match within(deadline, bind_ephemeral(target, transports.local())).await {
        Within::Done(Ok(socket)) => socket,
        Within::Done(Err(error)) => return AttemptOutcome::Local(Local::Bind(kind_of(&error))),
        Within::Late(_) | Within::Expired => return AttemptOutcome::Timeout(Timeout::NoTimeLeft),
    };
    if let Ok(local) = socket.local_addr() {
        before_connect(local, &sent);
    }
    match within(deadline, socket.connect(target)).await {
        Within::Done(Ok(())) => {}
        Within::Done(Err(error)) => return before_send(error.kind(), heard),
        Within::Late(_) | Within::Expired => return AttemptOutcome::Timeout(Timeout::NoTimeLeft),
    }
    if let Some(ended) = after_send(within(deadline, socket.send(sent.octets())).await, heard) {
        return ended;
    }
    // One octet past the largest reply, so a datagram past the bound reads as 4097 octets, which
    // `judge` refuses before it reads any of them.
    let mut buffer = vec![0u8; MAX_DATAGRAM + 1];
    loop {
        let (length, peer) = match within(deadline, socket.recv_from(&mut buffer)).await {
            Within::Done(Ok(read)) => read,
            Within::Done(Err(error)) => return at_read(error.kind(), heard),
            Within::Late(_) | Within::Expired => return heard.timeout(),
        };
        // A datagram that waited in the queue from before the connect: not the server's, so it is
        // neither judged nor counted.
        if peer.ip() != target.ip() || peer.port() != target.port() {
            continue;
        }
        let datagram = buffer.get(..length).unwrap_or(&buffer);
        match sent.judge(datagram) {
            Ok(answer) => return AttemptOutcome::Answered(answer),
            Err(broken) => heard.record(broken),
        }
    }
}

/// How a step ended against the deadline.
#[derive(Debug)]
enum Within<T> {
    /// Before the deadline.
    Done(T),
    /// At the deadline or after it, which does not count.
    Late(T),
    /// The deadline came first, and the step was dropped.
    Expired,
}

/// `step`, run until `deadline`. The clock is read before the step and after it, so a step that is
/// ready at the deadline is [`Within::Late`] and does not count.
async fn within<T>(deadline: Instant, step: impl Future<Output = T>) -> Within<T> {
    if Instant::now() >= deadline {
        return Within::Expired;
    }
    match tokio::time::timeout_at(deadline, step).await {
        Err(_) => Within::Expired,
        Ok(done) if Instant::now() < deadline => Within::Done(done),
        Ok(done) => Within::Late(done),
    }
}

/// Where the send ends the attempt, or `None` where the query went out in time. A send that
/// returned after the deadline still sent its query, so the attempt times out as one that went out
/// (review DU-A-002). A send that the deadline cut, or that failed after it, sent nothing.
fn after_send(step: Within<io::Result<usize>>, heard: &Heard) -> Option<AttemptOutcome> {
    match step {
        Within::Done(Ok(_)) => None,
        Within::Done(Err(error)) => Some(before_send(error.kind(), heard)),
        Within::Late(Ok(_)) => Some(heard.timeout()),
        Within::Late(Err(_)) | Within::Expired => {
            Some(AttemptOutcome::Timeout(Timeout::NoTimeLeft))
        }
    }
}

/// The datagrams that an attempt dropped, and the rule that the last one broke.
#[derive(Debug, Default)]
struct Heard {
    dropped: u32,
    last: Option<Broken>,
}

impl Heard {
    /// Count a datagram that broke `broken`.
    fn record(&mut self, broken: Broken) {
        self.dropped = self.dropped.saturating_add(1);
        self.last = Some(broken);
    }

    /// The timeout of the attempt: silent, or after the datagrams that it dropped.
    fn timeout(&self) -> AttemptOutcome {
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

/// The outcome of a connect or a send that failed with `kind`. The refusals of the network are
/// `unreachable`, a timeout of the socket is the timeout of the attempt, and the rest is a socket of
/// this machine that failed.
fn before_send(kind: ErrorKind, heard: &Heard) -> AttemptOutcome {
    match kind {
        ErrorKind::ConnectionRefused
        | ErrorKind::HostUnreachable
        | ErrorKind::NetworkUnreachable
        | ErrorKind::ConnectionReset => AttemptOutcome::Unreachable(kind),
        ErrorKind::TimedOut => heard.timeout(),
        other => AttemptOutcome::Local(Local::Socket(other)),
    }
}

/// The outcome of a read that failed with `kind`, after the query went out. The error of a read of
/// a connected UDP socket is an ICMP error that the network sent back, so every kind is
/// `unreachable`, but a timeout of the socket, which is the timeout of the attempt (review
/// DU-A-001).
fn at_read(kind: ErrorKind, heard: &Heard) -> AttemptOutcome {
    match kind {
        ErrorKind::TimedOut => heard.timeout(),
        other => AttemptOutcome::Unreachable(other),
    }
}

/// The kind of the error of a bind, which names no address.
fn kind_of(error: &UpstreamError) -> ErrorKind {
    match error {
        UpstreamError::Socket { source, .. } => source.kind(),
        _ => ErrorKind::Other,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
