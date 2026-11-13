//! The attempt of the DNS client over TCP (`11-console-parity/03-dns-client.md`, "The retry over
//! TCP", task 7).

use std::net::SocketAddr;

use dns_proto::ProtoError;

use tadoru_core::Transport;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

use super::reply::Broken;
use super::step::{Heard, Within, connect_failed, judged, socket_failed, tls_refusal, within};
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
/// 6. The write of the length field and the query, as one buffer through one write and a flush, so
///    the two are likely to go in one segment (RFC 7766 section 8).
/// 7. The reads of the length field and of the message that it names, counted, so a stream that
///    ends early is `malformed` with the octets that came ([`Broken::Closed`]).
/// 8. [`super::Sent::judge`]: on a stream the reply is the reply, so one that breaks a rule is
///    `malformed`. TC is shown as the server sent it, and leads to no other attempt. The verdict
///    counts only where the clock is still before the deadline after it, and a late one is
///    [`Timeout::Partial`] with the octets that came (review DH10-003).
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
    let framed = match frame(&sent) {
        Ok(framed) => framed,
        Err(ended) => return ended,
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
    exchange_on(&mut stream, &sent, &framed, deadline, &heard).await
}

/// The query of `sent` with its length field in front, as one buffer, which the callers make before
/// they connect (review DD-A-008). A checked query is far below the bound of the field.
pub(super) fn frame(sent: &Sent) -> Result<Vec<u8>, AttemptOutcome> {
    let Ok(length) = u16::try_from(sent.octets().len()) else {
        let len = sent.octets().len();
        return Err(AttemptOutcome::Local(Local::Unsent(Unsent::Unwritable(
            ProtoError::MessageTooLong { len },
        ))));
    };
    let mut framed = Vec::with_capacity(LENGTH_FIELD + sent.octets().len());
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(sent.octets());
    Ok(framed)
}

/// The exchange of one query on a stream that is open, TCP or TLS, by `deadline`: `framed` through
/// one write and a flush, then the counted reads of the length field and of the message, then
/// [`Sent::judge`], whose verdict counts only where the clock is still before the deadline after it
/// ([`verdict`]).
///
/// The flush matters over TLS, where a write can take the query and keep its records in the TLS
/// state until a flush sends them (review DD-P-001). Over TCP it costs nothing. An error of the
/// write or of a read reads as [`stream_failed`] says.
pub(super) async fn exchange_on<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    sent: &Sent,
    framed: &[u8],
    deadline: Instant,
    heard: &Heard,
) -> AttemptOutcome {
    let write = async {
        stream.write_all(framed).await?;
        stream.flush().await
    };
    match within(deadline, write).await {
        Within::Done(Ok(())) => {}
        Within::Done(Err(error)) => return stream_failed(&error, 0, heard),
        Within::Late(_) | Within::Expired => return heard.timeout(),
    }
    let mut got = 0;
    let mut field = [0u8; LENGTH_FIELD];
    if let Some(ended) = fill(stream, &mut field, &mut got, deadline, heard).await {
        return ended;
    }
    let mut message = vec![0u8; usize::from(u16::from_be_bytes(field))];
    if let Some(ended) = fill(stream, &mut message, &mut got, deadline, heard).await {
        return ended;
    }
    verdict(sent, &message, got, deadline, heard, Instant::now)
}

/// The verdict of a whole reply on a stream, of `got` octets with its length field, over TCP and
/// DoT: the judge of 5b, read with `clock` after it, so a verdict at the deadline or after it is
/// late, and the attempt gives the octets that came (decision 515, review DH10-003).
pub(super) fn verdict(
    sent: &Sent,
    message: &[u8],
    got: usize,
    deadline: Instant,
    heard: &Heard,
    clock: impl FnOnce() -> Instant,
) -> AttemptOutcome {
    let verdict = match sent.judge(message) {
        Ok(answer) => AttemptOutcome::Answered(answer),
        Err(broken) => AttemptOutcome::Malformed(broken),
    };
    judged(verdict, got, deadline, clock(), heard)
}

/// Read `buffer` full from `stream` by `deadline`, adding each octet read to `got`. `None` where it
/// is full, and the end of the attempt where the stream ended, failed or ran out of time.
async fn fill<S: AsyncRead + Unpin>(
    stream: &mut S,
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
            Within::Done(Err(error)) => return Some(stream_failed(&error, *got, heard)),
            Within::Late(_) | Within::Expired if *got > 0 => {
                return Some(AttemptOutcome::Timeout(Timeout::Partial { got: *got }));
            }
            Within::Late(_) | Within::Expired => return Some(heard.timeout()),
        }
    }
    None
}

/// The outcome of an error of a stream after `got` octets of the reply came.
///
/// - An error of TLS, such as an alert that the server sent after the handshake because it asks for
///   a certificate of the client, is `tls` with the reason of rustls (review DD-A-002).
/// - A stream that the peer ended is a close, `malformed` with the octets that came: the end of a
///   TLS stream with no close_notify, which rustls gives as `UnexpectedEof` (review DD-001), a
///   broken pipe or an aborted connection, and a reset after a part of the reply (review DT-A-006).
/// - The rest reads as for any socket ([`socket_failed`]), so a reset before any octet of the reply
///   is `unreachable`.
fn stream_failed(error: &std::io::Error, got: usize, heard: &Heard) -> AttemptOutcome {
    use std::io::ErrorKind;
    if let Some(reason) = tls_refusal(error) {
        return AttemptOutcome::Tls(reason);
    }
    match error.kind() {
        ErrorKind::UnexpectedEof | ErrorKind::BrokenPipe | ErrorKind::ConnectionAborted => {
            AttemptOutcome::Malformed(Broken::Closed { got })
        }
        ErrorKind::ConnectionReset if got > 0 => AttemptOutcome::Malformed(Broken::Closed { got }),
        kind => socket_failed(kind, heard),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests;
