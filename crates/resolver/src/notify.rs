//! One NOTIFY round: the request of one zone to one secondary over UDP, with its retransmissions
//! (RFC 1996 section 3.6).
//!
//! The round is a method of its own, not a kind of `exchange`. Every part of that exchange assumes
//! a standard query: the case of the name, the retry without an OPT record, the retry over TCP. It
//! shares the rule of the ports and the socket budget, and binds through [`bind_exact`], so a
//! NOTIFY never falls back from a source address that the operator named. The plan of the rounds
//! and their log lines belong to the binary.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dns_proto::notify::Notify;
use dns_proto::{Name, ProtoError, Rcode, Record};
use metrics::counter;
use tadoru_core::TsigKey;
use tadoru_core::tsig::{Asked, ReplyFault};
use tokio::time::Instant;

use crate::client::{MAX_DATAGRAM, UpstreamClient, bind_exact, socket_error, transaction_id};
use crate::error::UpstreamError;
use crate::telemetry;

/// How one round ended, and how many datagrams it sent.
#[derive(Debug)]
pub struct NotifyExchange {
    pub outcome: NotifyOutcome,
    /// The datagrams that went out.
    pub sends: usize,
    /// The first reply of a signed round that the check of its TSIG record dropped: a reply with
    /// no record, a TSIG error of the secondary, another key, a bad MAC or a stale time. `None`
    /// for a round with no key, and for a signed round that dropped no reply.
    pub dropped: Option<ReplyFault>,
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
    /// The key could not sign the request, so nothing went out. `Asked::sign` refuses only a
    /// message that this round cannot write, or a clock past the 48 bits of Time Signed.
    NotSigned(ProtoError),
}

impl UpstreamClient {
    /// One NOTIFY of the zone at `apex` to `target`, sent again after each of `waits` that passes
    /// with no reply, and signed by `key` where there is one.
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
    /// With a key, the request keeps the room of its TSIG record, so the SOA hint goes in only where
    /// the signed message fits in 512 octets, and the round signs it once, before the first send,
    /// at the wall clock. A reply must then pass `Notify::check_reply` and then the check of its
    /// TSIG record against the request, at the wall clock of its read (RFC 8945 section 5.4). A
    /// reply that fails the second check is dropped, and the round waits on, as for the first: a
    /// reply with no record, an unsigned BADKEY of a secondary that does not hold the key, and a
    /// reply that a forger made cannot end it. The round keeps the first such fault, and counts
    /// each reply that it checked in `dns_tsig_replies_total`. A key of a round stays its key to
    /// the end of the round.
    ///
    /// `sent` runs once after each datagram that went out, at that moment. A caller that drops the
    /// round, such as one that cancels it, gets no [`NotifyExchange`], so this is how it counts
    /// the datagrams of a round that never ended.
    pub async fn exchange_notify(
        &self,
        apex: &Name<'_>,
        soa: Option<&Record<'_>>,
        key: Option<Arc<TsigKey>>,
        target: SocketAddr,
        waits: &[Duration],
        sent: impl FnMut(),
    ) -> NotifyExchange {
        self.exchange_notify_at(apex, soa, key, target, waits, sent, unix_now)
            .await
    }

    /// [`Self::exchange_notify`], with `clock` as the wall clock of TSIG in seconds since 1970, so
    /// a test can move it between two sends.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn exchange_notify_at(
        &self,
        apex: &Name<'_>,
        soa: Option<&Record<'_>>,
        key: Option<Arc<TsigKey>>,
        target: SocketAddr,
        waits: &[Duration],
        mut sent: impl FnMut(),
        clock: impl Fn() -> u64,
    ) -> NotifyExchange {
        let mut dropped = None;
        let room = key.as_deref().map_or(0, |key| Asked::room(key, apex));
        let request = Notify::new(transaction_id(), apex, soa, room);
        let _place = match self.budget().acquire() {
            Ok(place) => place,
            Err(error) => return ended(NotifyOutcome::Failed(error), 0, dropped),
        };
        let socket = match bind_exact(target, self.local()).await {
            Ok(socket) => socket,
            Err(error) => return ended(NotifyOutcome::Failed(error), 0, dropped),
        };
        if let Err(error) = socket.connect(target).await {
            return ended(
                NotifyOutcome::Failed(socket_error(
                    &tadoru_core::Destination::Address(target),
                    error,
                )),
                0,
                dropped,
            );
        }
        // Signed once, so each send carries the same octets and the ID that the record holds.
        let mut wire = request.wire().to_vec();
        let asked = match key.map(|key| Asked::sign(&mut wire, key, clock())) {
            None => None,
            Some(Ok(asked)) => Some(asked),
            Some(Err(error)) => return ended(NotifyOutcome::NotSigned(error), 0, dropped),
        };
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        let mut sends = 0;
        for wait in waits {
            match socket.send(&wire).await {
                Ok(_) => {
                    sends += 1;
                    sent();
                }
                Err(error) if unreachable(&error) => {
                    return ended(NotifyOutcome::Unreachable, sends, dropped);
                }
                Err(error) => {
                    return ended(
                        NotifyOutcome::Failed(socket_error(
                            &tadoru_core::Destination::Address(target),
                            error,
                        )),
                        sends,
                        dropped,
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
                            let reply = &buffer[..len];
                            let Ok(code) = request.check_reply(reply) else {
                                continue;
                            };
                            let Some(asked) = &asked else {
                                return ended(NotifyOutcome::Replied(code), sends, dropped);
                            };
                            match asked.check_reply(reply, clock()) {
                                Ok(_) => {
                                    count_reply(None);
                                    return ended(NotifyOutcome::Replied(code), sends, dropped);
                                }
                                Err(fault) => {
                                    count_reply(Some(&fault));
                                    dropped.get_or_insert(fault);
                                }
                            }
                        }
                        Err(error) if unreachable(&error) => {
                            return ended(NotifyOutcome::Unreachable, sends, dropped);
                        }
                        Err(error) => {
                            return ended(NotifyOutcome::Failed(socket_error(&tadoru_core::Destination::Address(target), error)), sends, dropped);
                        }
                    },
                }
            }
        }
        ended(NotifyOutcome::Unanswered, sends, dropped)
    }
}

/// The end of a round.
fn ended(outcome: NotifyOutcome, sends: usize, dropped: Option<ReplyFault>) -> NotifyExchange {
    NotifyExchange {
        outcome,
        sends,
        dropped,
    }
}

/// One count of a reply whose TSIG record a round checked: `None` where it passed.
fn count_reply(fault: Option<&ReplyFault>) {
    counter!(telemetry::TSIG_REPLIES, "outcome" => telemetry::tsig_reply_word(fault)).increment(1);
}

/// The seconds since 1970 of the wall clock, which TSIG reads: it has no other clock.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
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
