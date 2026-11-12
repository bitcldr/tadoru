//! The query of the DNS client to a server of plain DNS: over UDP with its retry over TCP after TC,
//! or over TCP alone (`11-console-parity/03-dns-client.md`, "The retry over TCP", task 7).

use std::time::Duration;

use tadoru_core::{PlainTransport, Transport};
use tokio::time::Instant;

use super::tcp::over_tcp;
use super::udp::over_udp;
use super::{
    Attempt, AttemptOutcome, ClientProtocol, ClientQuery, ClientReply, Gate, Local, Timeout,
    Transports, Unsent,
};

/// The least time that the retry over TCP needs: with less left, it is not made.
const RETRY_FLOOR: Duration = Duration::from_millis(100);

/// Ask a server of plain DNS the question of `query`, and end by `deadline`.
///
/// The contract is limited to plain servers: a server over DoT, DoH or DoQ gets one attempt with
/// [`Unsent::NotPlain`], and nothing is sent. `ask`, which asks every server, comes with the
/// attempts of those transports.
///
/// `deadline` is the absolute end of the network part of the query. Task 14 passes it: the binary
/// is to work it out once, as the deadline of the query less the second that it keeps for the
/// conversion, so the lookup of a host name, the UDP attempt and the retry over TCP all end by it
/// (review DT-A-008).
///
/// - A server over UDP gets one attempt, which ends at the smaller of its `attempt_time` and
///   `deadline`. Where it answers with TC and the query asks again, the retry goes over TCP to the
///   same address and port, through the gate for TCP, read again at that moment. It ends at the
///   smaller of a fresh `attempt_time` and `deadline`. With less than 100 ms left, the retry is not
///   made: it is a TCP attempt with [`Timeout::NoTimeLeft`] and no time, and no socket opens.
/// - A server over TCP gets one attempt over TCP.
///
/// Where the retry fails, the message of the reply is the UDP reply with TC, and the outcome of
/// the query is `answered`.
pub async fn ask_plain(
    query: &ClientQuery,
    gate: Gate<'_>,
    transports: &Transports,
    deadline: Instant,
) -> ClientReply {
    let attempt_time = query.attempt_time.value();
    match query.server.protocol() {
        ClientProtocol::Plain(PlainTransport::Udp) => {
            let first = over_udp(
                query,
                gate,
                transports,
                end(Instant::now(), attempt_time, deadline),
            )
            .await;
            let truncated =
                matches!(first.outcome(), AttemptOutcome::Answered(answer) if answer.truncated());
            let Some(sent) = query.retry_over_tcp().filter(|_| truncated) else {
                return ClientReply::single(first);
            };
            let retry = match retry_deadline(Instant::now(), deadline, attempt_time) {
                None => Attempt::new(
                    Transport::Tcp,
                    AttemptOutcome::Timeout(Timeout::NoTimeLeft),
                    Duration::ZERO,
                ),
                Some(until) => {
                    over_tcp(sent, query.server.address(), gate, transports, until).await
                }
            };
            match ClientReply::retried(first, retry) {
                Ok(reply) => reply,
                // The pair holds by construction: UDP answered with TC, and the retry is over TCP.
                // Were it refused all the same, the reply keeps the UDP attempt, and nothing panics.
                Err(refused) => ClientReply::single(refused.first),
            }
        }
        ClientProtocol::Plain(PlainTransport::Tcp) => {
            let until = end(Instant::now(), attempt_time, deadline);
            ClientReply::single(
                over_tcp(
                    query.first(),
                    query.server.address(),
                    gate,
                    transports,
                    until,
                )
                .await,
            )
        }
        ClientProtocol::Encrypted { .. } => ClientReply::single(Attempt::new(
            query.server.protocol().transport(),
            AttemptOutcome::Local(Local::Unsent(Unsent::NotPlain)),
            Duration::ZERO,
        )),
    }
}

/// The end of an attempt that starts at `now`: its own time, or the deadline of the query where
/// that comes first.
fn end(now: Instant, attempt_time: Duration, deadline: Instant) -> Instant {
    (now + attempt_time).min(deadline)
}

/// The end of the retry over TCP that would start at `now`, or `None` where less than 100 ms are left
/// before `deadline`.
fn retry_deadline(now: Instant, deadline: Instant, attempt_time: Duration) -> Option<Instant> {
    (deadline.saturating_duration_since(now) >= RETRY_FLOOR)
        .then(|| end(now, attempt_time, deadline))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
