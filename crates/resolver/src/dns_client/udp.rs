//! The attempt of the DNS client over UDP (`11-console-parity/03-dns-client.md`, "What a reply must
//! be", task 6).

use std::net::SocketAddr;

use tadoru_core::{PlainTransport, Transport};
use tokio::time::Instant;

use super::step::{
    Heard, Within, after_send, datagram_read_failed, kind_of, socket_failed, within,
};
use super::{
    Attempt, AttemptOutcome, ClientProtocol, ClientQuery, Gate, Local, Sent, Timeout, Transports,
    Unsent,
};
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
///    from the server that breaks a rule is dropped and counted, and the attempt reads on. A verdict
///    counts only where the clock is still before the deadline after it: a late datagram ends the
///    attempt as its timeout, and a broken one is counted first (review DH10-003).
///
/// An error of the connect or the send ends the attempt: the refusals of the network are
/// `unreachable`, a timeout of the socket is the timeout of the attempt, and every other kind is
/// [`Local::Socket`]. After the send, an error of a read is an ICMP error that the network sent
/// back, so every kind but a timeout is `unreachable`. A step that the deadline cuts, the bind, the
/// connect, the send or a read, is the timeout of the attempt, and [`Timeout::NoTimeLeft`] is only
/// for an attempt that the deadline stops before its first step (decision 515). The attempt keeps its place
/// in the budget and its socket until it ends, and gives both back at each exit, a cancel included.
/// The count of dropped datagrams goes with every outcome.
///
/// [`super::ask_plain`] calls it for a server over UDP.
pub(crate) async fn over_udp(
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
        Within::Late(_) | Within::Expired => return heard.timeout(),
    };
    if let Ok(local) = socket.local_addr() {
        before_connect(local, &sent);
    }
    match within(deadline, socket.connect(target)).await {
        Within::Done(Ok(())) => {}
        Within::Done(Err(error)) => return socket_failed(error.kind(), heard),
        Within::Late(_) | Within::Expired => return heard.timeout(),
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
            Within::Done(Err(error)) => return datagram_read_failed(error.kind(), heard),
            Within::Late(_) | Within::Expired => return heard.timeout(),
        };
        // A datagram that waited in the queue from before the connect: not the server's, so it is
        // neither judged nor counted.
        if peer.ip() != target.ip() || peer.port() != target.port() {
            continue;
        }
        let datagram = buffer.get(..length).unwrap_or(&buffer);
        if let Some(ended) = on_datagram(&sent, datagram, deadline, heard, Instant::now) {
            return ended;
        }
    }
}

/// The verdict of one datagram from the target: the answer, or `None` where it broke a rule, which
/// `heard` counts, and the attempt waits on. The verdict counts only where `clock` still reads
/// before the deadline after the judge. A late one ends the attempt as its timeout, the rule of a
/// late datagram counted (decision 515, review DH10-003).
pub(super) fn on_datagram(
    sent: &Sent,
    datagram: &[u8],
    deadline: Instant,
    heard: &mut Heard,
    clock: impl FnOnce() -> Instant,
) -> Option<AttemptOutcome> {
    let verdict = sent.judge(datagram);
    let late = clock() >= deadline;
    match (verdict, late) {
        (Ok(answer), false) => Some(AttemptOutcome::Answered(answer)),
        (Err(broken), false) => {
            heard.record(broken);
            None
        }
        (Ok(_), true) => Some(heard.timeout()),
        (Err(broken), true) => {
            heard.record(broken);
            Some(heard.timeout())
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests;
