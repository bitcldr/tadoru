//! The one entry of the DNS client: the query to any server, over the transport of its target
//! (`11-console-parity/03-dns-client.md`, "The query", task 10b).

use tadoru_core::ClientEncryption;
use tokio::time::Instant;

use super::doh::over_doh;
use super::doq::over_doq;
use super::dot::over_dot;
use super::plain::ask_plain;
use super::{
    Attempt, AttemptOutcome, ClientProtocol, ClientQuery, ClientReply, Gate, Lingering, Local,
    Transports, Unsent,
};

/// Ask the server of `query` its question, over the transport of its target, and end by
/// `deadline`.
///
/// `deadline` is the absolute end of the network part of the query. Task 14 passes it: the deadline
/// of the query less the second that it keeps for the conversion (review DT-A-008).
///
/// - A plain server goes to `ask_plain`: one attempt over UDP, with its retry over TCP after TC,
///   or one attempt over TCP.
/// - A server over DoT, DoH on either version of HTTP, or DoQ gets one attempt, which ends at the
///   smaller of its `attempt_time` and `deadline`.
///
/// `lingering` is the register of the sockets of the query (decision 518). The attempts over DoQ and
/// HTTP/3 add their socket to it, because that socket can stay open past the answer. The owner of the query keeps
/// the permit of the route until [`Lingering::closed`] ends.
pub async fn ask(
    query: &ClientQuery,
    gate: Gate<'_>,
    transports: &Transports,
    lingering: &Lingering,
    deadline: Instant,
) -> ClientReply {
    let ClientProtocol::Encrypted { protocol, .. } = query.server.protocol() else {
        return ask_plain(query, gate, transports, deadline).await;
    };
    let until = (Instant::now() + query.attempt_time.value()).min(deadline);
    ClientReply::single(match protocol {
        ClientEncryption::Tls => over_dot(query, gate, transports, until).await,
        ClientEncryption::Https { .. } => over_doh(query, gate, transports, until).await,
        ClientEncryption::Quic => over_doq(query, gate, transports, lingering, until).await,
        // The attempt over HTTP/3 comes with 21b2. Until then a target of HTTP/3, which only code
        // builds (`ClientTarget::parse` refuses the text), sends nothing.
        ClientEncryption::Http3 { .. } => Attempt::new(
            tadoru_core::Transport::Http3,
            AttemptOutcome::Local(Local::Unsent(Unsent::NotHttp3)),
            std::time::Duration::ZERO,
        ),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
