//! One NOTIFY round: the request of one zone to one secondary over UDP, with its retransmissions
//! (RFC 1996 section 3.6, `docs/12-zone-replication/04-notify.md`, ADR-313).
//!
//! The round is a method of its own, not a kind of `exchange`. Every part of that exchange assumes
//! a standard query: the case of the name, the retry without an OPT record, the retry over TCP. It
//! shares the rule of the ports and the socket budget, and binds through [`bind_exact`], so a
//! NOTIFY never falls back from a source address that the operator named. The plan of the rounds
//! and their log lines belong to the binary.

use std::net::SocketAddr;
use std::time::Duration;

use dns_proto::notify::Notify;
use dns_proto::{Name, Rcode, Record};
use tokio::time::Instant;

use crate::client::{MAX_DATAGRAM, UpstreamClient, bind_exact, socket_error, transaction_id};
use crate::error::UpstreamError;

/// How one round ended, and how many datagrams it sent.
#[derive(Debug)]
pub struct NotifyExchange {
    pub outcome: NotifyOutcome,
    /// The datagrams that went out.
    pub sends: usize,
}

/// Why a round ended.
#[derive(Debug)]
pub enum NotifyOutcome {
    /// A reply that matches, with its code.
    Replied(Rcode),
    /// No reply after the last wait.
    Unanswered,
    /// The system said that the target cannot be reached: nothing listens at the port, the host
    /// or its network is unreachable, or a filter on the path refused the datagram. These are the
    /// hard errors of ICMP, which a connected socket reports ([`unreachable`]).
    Unreachable,
    /// No source address of the family, the socket could not be made, or a send failed.
    Failed(UpstreamError),
}

impl UpstreamClient {
    /// One NOTIFY of the zone at `apex` to `target`, sent again after each of `waits` that passes
    /// with no reply.
    ///
    /// The round sends once for each wait, and no send follows the last one. Every send carries the
    /// same octets and the same random ID. The socket is connected to `target`, so the system drops
    /// every datagram from another address or port, which is the match of RFC 1996 section 3.6
    /// beside `Notify::check_reply`. A reply that fails that check is dropped, and the wait goes
    /// on, with its deadline unchanged. A reply that passes ends the round, whatever its code. On
    /// Linux a hard error of ICMP ends a read or a send with an error that [`unreachable`] reads,
    /// which is `Unreachable`. Another system can report nothing, and the round then ends
    /// `Unanswered`.
    /// A round that fails before its first send has sent nothing. The socket closes when the round
    /// ends or is dropped, so a late reply meets a closed port.
    ///
    /// `sent` runs once after each datagram that went out, at that moment. A caller that drops the
    /// round, such as one that cancels it, gets no [`NotifyExchange`], so this is how it counts
    /// the datagrams of a round that never ended.
    pub async fn exchange_notify(
        &self,
        apex: &Name<'_>,
        soa: Option<&Record<'_>>,
        target: SocketAddr,
        waits: &[Duration],
        mut sent: impl FnMut(),
    ) -> NotifyExchange {
        let ended = |outcome, sends| NotifyExchange { outcome, sends };
        let request = Notify::new(transaction_id(), apex, soa, 0);
        let _place = match self.budget().acquire() {
            Ok(place) => place,
            Err(error) => return ended(NotifyOutcome::Failed(error), 0),
        };
        let socket = match bind_exact(target, self.local()).await {
            Ok(socket) => socket,
            Err(error) => return ended(NotifyOutcome::Failed(error), 0),
        };
        if let Err(error) = socket.connect(target).await {
            return ended(
                NotifyOutcome::Failed(socket_error(
                    &tadoru_core::Destination::Address(target),
                    error,
                )),
                0,
            );
        }
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        let mut sends = 0;
        for wait in waits {
            match socket.send(request.wire()).await {
                Ok(_) => {
                    sends += 1;
                    sent();
                }
                Err(error) if unreachable(&error) => {
                    return ended(NotifyOutcome::Unreachable, sends);
                }
                Err(error) => {
                    return ended(
                        NotifyOutcome::Failed(socket_error(
                            &tadoru_core::Destination::Address(target),
                            error,
                        )),
                        sends,
                    );
                }
            }
            let sleep = tokio::time::sleep_until(Instant::now() + *wait);
            tokio::pin!(sleep);
            loop {
                tokio::select! {
                    () = &mut sleep => break,
                    read = socket.recv(&mut buffer) => match read {
                        Ok(len) => {
                            if let Ok(code) = request.check_reply(&buffer[..len]) {
                                return ended(NotifyOutcome::Replied(code), sends);
                            }
                        }
                        Err(error) if unreachable(&error) => {
                            return ended(NotifyOutcome::Unreachable, sends);
                        }
                        Err(error) => {
                            return ended(NotifyOutcome::Failed(socket_error(&tadoru_core::Destination::Address(target), error)), sends);
                        }
                    },
                }
            }
        }
        ended(NotifyOutcome::Unanswered, sends)
    }
}

/// Whether a send or a read on the connected socket failed with a hard error of ICMP: port
/// unreachable (`ConnectionRefused`), host or network unreachable, or a filter that refused the
/// datagram, such as "communication administratively prohibited" (`PermissionDenied` on Linux).
/// Each says that the target cannot hear this NOTIFY, so the round ends there (RFC 1996 section
/// 3.6 names the port unreachable).
fn unreachable(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        error.kind(),
        ErrorKind::ConnectionRefused
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::PermissionDenied
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
