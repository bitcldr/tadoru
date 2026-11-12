//! The attempt of the DNS client over TCP (`11-console-parity/03-dns-client.md`, "The retry over
//! TCP", task 7).

use std::net::SocketAddr;

use dns_proto::ProtoError;

use tadoru_core::Transport;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::reply::Broken;
use super::step::{Heard, Within, after_send, connect_failed, socket_failed, within};
use super::{Attempt, AttemptOutcome, Gate, Local, Sent, Timeout, Transports, Unsent};
use crate::client::connect;

/// The octets of the length field of a message on a stream (RFC 7766 section 8).
const LENGTH_FIELD: usize = 2;

/// Ask over TCP once, with the query `sent` to `target`, and end by `deadline`: the first attempt of
/// a server over TCP, or the retry after a UDP reply with TC.
///
/// `deadline` is the absolute end of this attempt, as for [`super::udp::over_udp`]: the connect, the
/// write, and every read of the length field and of the message meet it, and a step that is ready at
/// it does not count.
///
/// The steps, and where each ends:
///
/// 1. `sent` is no query, or not one for TCP: [`Local::Unsent`], with nothing opened.
/// 2. No time left: [`Timeout::NoTimeLeft`].
/// 3. The gate refuses the address for TCP: `refused`, before a place of the budget is taken.
/// 4. The budget is full: [`Local::NoSocketsLeft`].
/// 5. The connect, on a port and from a source that the outbound rules allow.
/// 6. The write of the length field and the query, as one buffer through one write, so the two are
///    likely to go in one segment (RFC 7766 section 8).
/// 7. The reads of the length field and of the message that it names, counted, so a stream that
///    ends early is `malformed` with the octets that came ([`Broken::Closed`]).
/// 8. [`super::Sent::judge`]: on a stream the reply is the reply, so one that breaks a rule is
///    `malformed`. TC is shown as the server sent it, and leads to no other attempt.
///
/// A step that the deadline cuts is the timeout of the attempt, and where a part of the reply came,
/// [`Timeout::Partial`] with its octets (decision 515, review DT-A-009). A reset after a part of the
/// reply is a close. The attempt reads one message and nothing after it, and never waits for the end
/// of the stream. It does not connect again after a close, though RFC 7766 section 6.2.4 asks a
/// client to send a query again that a closed connection did not answer: the person sees what the
/// server did, and one connection serves one attempt. An error of a socket is `unreachable` for a
/// refusal of the network, the timeout of the attempt for a timeout of the socket, [`Local::Bind`]
/// for a port in use or an address that this machine does not hold, and [`Local::Socket`] for the
/// rest. The stream closes before its place of the budget goes back, at every exit and at a cancel.
pub(crate) async fn over_tcp(
    sent: Result<Sent, Unsent>,
    target: SocketAddr,
    gate: Gate<'_>,
    transports: &Transports,
    deadline: Instant,
) -> Attempt {
    let started = Instant::now();
    let outcome = exchange(sent, target, gate, transports, deadline).await;
    Attempt::new(Transport::Tcp, outcome, started.elapsed())
}

/// The steps of [`over_tcp`].
async fn exchange(
    sent: Result<Sent, Unsent>,
    target: SocketAddr,
    gate: Gate<'_>,
    transports: &Transports,
    deadline: Instant,
) -> AttemptOutcome {
    let sent = match sent {
        Ok(sent) if sent.transport() == Transport::Tcp => sent,
        Ok(_) => return AttemptOutcome::Local(Local::Unsent(Unsent::NotTcp)),
        Err(unsent) => return AttemptOutcome::Local(Local::Unsent(unsent)),
    };
    // A checked query is far below the bound of the length field.
    let Ok(length) = u16::try_from(sent.octets().len()) else {
        let len = sent.octets().len();
        return AttemptOutcome::Local(Local::Unsent(Unsent::Unwritable(
            ProtoError::MessageTooLong { len },
        )));
    };
    if Instant::now() >= deadline {
        return AttemptOutcome::Timeout(Timeout::NoTimeLeft);
    }
    if let Err(refusal) = gate.check(target, Transport::Tcp) {
        return AttemptOutcome::Refused {
            address: target.ip(),
            refusal,
        };
    }
    // Declared before the stream, so it drops after the stream closes, at every exit.
    let Ok(_place) = transports.budget().acquire() else {
        return AttemptOutcome::Local(Local::NoSocketsLeft {
            limit: transports.budget().limit(),
        });
    };
    let heard = Heard::default();
    let mut stream = match within(deadline, connect(target, transports.local())).await {
        Within::Done(Ok(stream)) => stream,
        Within::Done(Err(error)) => return connect_failed(error.kind(), &heard),
        Within::Late(_) | Within::Expired => return heard.timeout(),
    };
    let mut framed = Vec::with_capacity(LENGTH_FIELD + sent.octets().len());
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(sent.octets());
    if let Some(ended) = after_send(within(deadline, stream.write_all(&framed)).await, &heard) {
        return ended;
    }
    let mut got = 0;
    let mut field = [0u8; LENGTH_FIELD];
    if let Some(ended) = fill(&mut stream, &mut field, &mut got, deadline, &heard).await {
        return ended;
    }
    let mut message = vec![0u8; usize::from(u16::from_be_bytes(field))];
    if let Some(ended) = fill(&mut stream, &mut message, &mut got, deadline, &heard).await {
        return ended;
    }
    match sent.judge(&message) {
        Ok(answer) => AttemptOutcome::Answered(answer),
        Err(broken) => AttemptOutcome::Malformed(broken),
    }
}

/// Read `buffer` full from `stream` by `deadline`, adding each octet read to `got`. `None` where it
/// is full, and the end of the attempt where the stream ended, failed or ran out of time.
async fn fill(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    got: &mut usize,
    deadline: Instant,
    heard: &Heard,
) -> Option<AttemptOutcome> {
    let mut filled = 0;
    while filled < buffer.len() {
        let Some(rest) = buffer.get_mut(filled..) else {
            break;
        };
        match within(deadline, stream.read(rest)).await {
            Within::Done(Ok(0)) => {
                return Some(AttemptOutcome::Malformed(Broken::Closed { got: *got }));
            }
            Within::Done(Ok(read)) => {
                filled += read;
                *got += read;
            }
            // A reset after a part of the reply ends the stream as a close does (review DT-A-006).
            Within::Done(Err(error))
                if error.kind() == std::io::ErrorKind::ConnectionReset && *got > 0 =>
            {
                return Some(AttemptOutcome::Malformed(Broken::Closed { got: *got }));
            }
            Within::Done(Err(error)) => return Some(socket_failed(error.kind(), heard)),
            Within::Late(_) | Within::Expired if *got > 0 => {
                return Some(AttemptOutcome::Timeout(Timeout::Partial { got: *got }));
            }
            Within::Late(_) | Within::Expired => return Some(heard.timeout()),
        }
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests;
