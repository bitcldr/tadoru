//! The attempt of the DNS client over DNS over TLS (`11-console-parity/03-dns-client.md`, "TLS and
//! the name of the certificate", task 8).

use std::io;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tadoru_core::{Encryption, PeerName, Transport};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use super::step::{Heard, Within, connect_failed, socket_failed, tls_refusal, within};
use super::tcp::{exchange_on, frame};
use super::{
    Attempt, AttemptOutcome, ClientProtocol, ClientQuery, Gate, Local, Timeout, Transports, Unsent,
};
use crate::client::connect;

/// The reason of a DoT attempt on a machine with no trust store that the server reads.
const NO_TRUST_STORE: &str = "this machine has no trust store that the server reads";

/// Ask the server of `query` its question once over DNS over TLS, and end by `deadline`.
///
/// `deadline` is the absolute end of this attempt: the caller gives the smaller of the time of an
/// attempt and the time that the query has left. The one deadline covers the connect, the TLS
/// handshake, the write and its flush, and the reads, and a step that is ready at it does not
/// count.
///
/// The steps, and where each ends:
///
/// 1. A server that is not asked over DoT: [`Unsent::NotTls`], with nothing opened.
/// 2. No time left: [`Timeout::NoTimeLeft`].
/// 3. No TLS clients, so no trust store: `tls`, with no socket and no packet.
/// 4. The name of the certificate: a host name is sent as the server name and checked against the
///    certificate, and an address sends no server name and must be in the certificate (RFC 8310
///    section 8.1).
/// 5. The query, the gate for TLS before a place of the budget, and the budget, as over TCP.
/// 6. The connect, through the outbound rules, and the TLS handshake on it with the client of the DNS
///    client, which resumes no session ([`Transports::with_tls`]). The time of the handshake goes
///    with the attempt.
/// 7. The one exchange of the query and the reply, as over TCP, with a flush after the write.
///
/// A refusal of the handshake by rustls is `tls`, with its reason. A peer that closes or resets the
/// stream in the handshake is `tls` too, because TCP connected and TLS failed. A refused connect is
/// `unreachable`, and a handshake that the deadline cuts is a timeout. A query never goes on in
/// plain DNS after a failure of TLS (RFC 7858 section 3.1, RFC 8310 section 5.1).
///
/// One connection serves one attempt. The attempt drives the handshake and the exchange itself, with
/// no task of its own, so nothing outlives it, and the stream closes before its place of the budget
/// goes back, at every exit and at a cancel.
///
/// `pub` until `ask` calls it in task 10, which also makes it crate-private, so a crate without the
/// caller still builds with no warning.
pub async fn over_dot(
    query: &ClientQuery,
    gate: Gate<'_>,
    transports: &Transports,
    deadline: Instant,
) -> Attempt {
    let started = Instant::now();
    let mut handshake = None;
    let outcome = exchange(query, gate, transports, deadline, &mut handshake).await;
    let attempt = Attempt::new(Transport::Tls, outcome, started.elapsed());
    match handshake {
        Some(time) => attempt.with_handshake(time),
        None => attempt,
    }
}

/// The steps of [`over_dot`], which gives the time of the handshake in `handshake` where it ended.
async fn exchange(
    query: &ClientQuery,
    gate: Gate<'_>,
    transports: &Transports,
    deadline: Instant,
    handshake: &mut Option<Duration>,
) -> AttemptOutcome {
    let ClientProtocol::Encrypted {
        name,
        protocol: Encryption::Tls,
    } = query.server.protocol()
    else {
        return AttemptOutcome::Local(Local::Unsent(Unsent::NotTls));
    };
    if Instant::now() >= deadline {
        return AttemptOutcome::Timeout(Timeout::NoTimeLeft);
    }
    let Some(client) = transports.dot() else {
        return AttemptOutcome::Tls(NO_TRUST_STORE.to_owned());
    };
    let server_name = match server_name(name) {
        Ok(server_name) => server_name,
        Err(reason) => return AttemptOutcome::Tls(reason),
    };
    let sent = match query.first() {
        Ok(sent) => sent,
        Err(unsent) => return AttemptOutcome::Local(Local::Unsent(unsent)),
    };
    let framed = match frame(&sent) {
        Ok(framed) => framed,
        Err(ended) => return ended,
    };
    let target = query.server.address();
    if let Err(refusal) = gate.check(target, Transport::Tls) {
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
    let stream = match within(deadline, connect(target, transports.local())).await {
        Within::Done(Ok(stream)) => stream,
        Within::Done(Err(error)) => return connect_failed(error.kind(), &heard),
        Within::Late(_) | Within::Expired => return heard.timeout(),
    };
    // The query goes in one write, so the wait of Nagle for more bytes only delays it.
    let _ = stream.set_nodelay(true);
    let begun = Instant::now();
    let connector = TlsConnector::from(std::sync::Arc::clone(client));
    let mut tls = match within(deadline, connector.connect(server_name, stream)).await {
        Within::Done(Ok(tls)) => {
            *handshake = Some(begun.elapsed());
            tls
        }
        Within::Done(Err(error)) => return handshake_failure(&error, &heard),
        // A handshake that ended at the deadline sends no query: the stream closes here.
        Within::Late(_) | Within::Expired => return heard.timeout(),
    };
    exchange_on(&mut tls, &sent, &framed, deadline, &heard).await
}

/// The name that the handshake checks: a host name, sent as the server name, or an address, which
/// sends none. A name that rustls takes no form of is a refusal of TLS, which a checked target never
/// reaches, because [`tadoru_core::HostName`] holds the rules of rustls.
pub(super) fn server_name(name: &PeerName) -> Result<ServerName<'static>, String> {
    match name {
        PeerName::Host(host) => ServerName::try_from(host.as_str().to_owned())
            .map_err(|_| "the name of the certificate is not one that TLS takes".to_owned()),
        PeerName::Address(address) => Ok(ServerName::IpAddress((*address).into())),
    }
}

/// The outcome of a handshake that failed with `error` (reviews DD-A-003 and DD-P-006, decision 515).
/// An error of rustls, such as a certificate that does not pass, is `tls` with its reason. A peer
/// that ends the stream in the handshake, by a close with no TLS octet, a reset, an abort or a
/// broken pipe, is `tls` too, because TCP connected and TLS failed. Any other kind reads as for any
/// socket, such as a refusal of this machine, which is `local`.
pub(super) fn handshake_failure(error: &io::Error, heard: &Heard) -> AttemptOutcome {
    if let Some(reason) = tls_refusal(error) {
        return AttemptOutcome::Tls(reason);
    }
    match error.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe => {
            AttemptOutcome::Tls(format!("the handshake ended: {}", error.kind()))
        }
        kind => socket_failed(kind, heard),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
