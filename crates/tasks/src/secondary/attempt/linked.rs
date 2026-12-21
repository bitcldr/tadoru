//! One try of a zone whose primaries are encrypted: each entry on one link of its own, the entries
//! at the host of a NOTIFY first. A link that fails moves the try to the next entry, and no step
//! of the try asks over plain DNS. A refused SOA query asks the transfer next on the same link, and
//! an IXFR refused in one whole first frame asks the AXFR next on it. An IXFR whose copy this side
//! refused asks the AXFR on one new link to the same entry, once, with the same gate and policy.
//!
//! The link and its place go back before each call of the applier and before the build of each
//! answer, and a close never runs in the last [`CLOSE_RESERVE`] of the try. The gate of each send
//! reads the cell of the channel and the stop of the task. Once either moves, a socket of the try
//! sends only what passed its gate before: at most one send for each socket that lives.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use config::HeldCopy;
use dns_proto::Serial;
use dns_proto::transfer::Limits;
use resolver::xot::{
    Link, LinkFailed, PrimaryPolicy, SharedGate, XotAsk, XotCheckFailed, XotClients,
    XotTransferFailed, ZoneTls,
};
use resolver::{CheckFailed, Checked, TransferFailed};
use tadoru_core::{EncryptedPrimary, PrimaryProtocol};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;
use zone::copy::CopyOver;

use super::{Channel, Ended, Stop, Turn, Why, With, failure_class, link_class};
use crate::secondary::{Definition, Shared, notified};

/// The last part of the time of a try in which a link drops with no close and waits for none,
/// though over QUIC quinn still sends its close frame, under the gate. A close waits at most a
/// second, so in the last minute the try skips it and loses only the tickets of TLS. It promises
/// no time to the load: the lock of the applier still refuses one that comes late.
pub(super) const CLOSE_RESERVE: Duration = Duration::from_secs(60);

/// The TLS of a zone that its last try left, so the next try resumes its sessions. A try that
/// panics or is cancelled loses it, and the next try builds it again.
#[derive(Default)]
pub(in crate::secondary) struct Sessions(Option<ZoneTls>);

impl std::fmt::Debug for Sessions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("Sessions")
            .field(&self.0.is_some())
            .finish()
    }
}

#[cfg(test)]
impl Sessions {
    /// The sessions of `zone`, as a try leaves them.
    pub(in crate::secondary) fn of(zone: ZoneTls) -> Self {
        Self(Some(zone))
    }
}

/// What a try takes for its encrypted primaries: the clients of TLS and QUIC, where the task has
/// them, the sessions of the zone, and the sender of the NOTIFY that the try takes.
#[derive(Debug, Default)]
pub(in crate::secondary) struct Linked {
    pub(in crate::secondary) clients: Option<XotClients>,
    pub(in crate::secondary) sessions: Sessions,
    pub(in crate::secondary) sender: Option<SocketAddr>,
}

/// How the try of one primary asks: over plain DNS, or on the link of an encrypted entry.
pub(super) enum Over<'a> {
    Plain,
    Linked {
        /// The link, until it goes back.
        link: Option<Link<'a>>,
        /// The place of the primary, which goes back with the link.
        place: Option<OwnedSemaphorePermit>,
        protocol: PrimaryProtocol,
        /// The one new link to the same entry that the try can still make, after a copy that
        /// this side refused. Boxed, since the entry is large and a plain try holds none.
        again: Option<Box<Again<'a>>>,
    },
}

/// What a new link to the entry of a try takes: the TLS and the policy of the zone, the entry,
/// and the gate of the try.
pub(super) struct Again<'a> {
    prepared: &'a mut Prepared,
    entry: EncryptedPrimary,
    gate: &'a SharedGate,
}

impl Over<'_> {
    /// Whether the try asks on a link.
    pub(super) fn linked(&self) -> bool {
        matches!(self, Self::Linked { .. })
    }

    /// The transport, in the word of the log, which the header of the copy holds too.
    pub(super) fn transport(&self) -> &'static str {
        self.copy_over().word()
    }

    /// The transport of the entry that the try chose, which the header of a copy that it loads
    /// names. A release keeps the protocol, so the load reads it after the link went back. It is
    /// never found by the address: two entries of two protocols can share an address and a port.
    pub(super) fn copy_over(&self) -> CopyOver {
        match self {
            Self::Plain => CopyOver::Tcp,
            Self::Linked {
                protocol: PrimaryProtocol::Tls,
                ..
            } => CopyOver::Tls,
            Self::Linked {
                protocol: PrimaryProtocol::Quic,
                ..
            } => CopyOver::Quic,
        }
    }
}

/// The words of a try that a revision stopped.
fn withdrawn() -> Why {
    Why::Other(String::from(
        "a revision changed how the zone asks its primaries, so nothing more went out",
    ))
}

/// The stop of a try whose link failed as `failed`: the end where a revision withdrew it, else
/// the next entry, with the reason of TLS or QUIC where it has one.
fn link_stop(failed: &LinkFailed) -> Stop {
    match (failed, failed.reason(), failed.words()) {
        (LinkFailed::Withdrawn { .. }, _, _) => Stop::End(withdrawn()),
        (_, Some(reason), Some(words)) => Stop::Next(Why::Tls { reason, words }),
        _ => Stop::Next(Why::Other(failed.to_string())),
    }
}

/// What a transfer of a link that failed as `failed` leaves the try with, and how it ended. An
/// IXFR refused in one whole first frame asks the AXFR next on the same link, with the words of
/// the refusal.
pub(in crate::secondary) fn transfer_turn(failed: XotTransferFailed) -> (Turn, Ended) {
    let words = failed.to_string();
    let (stop, ended) = match failed {
        XotTransferFailed::Link(failed) => (link_stop(&failed), link_class(&failed)),
        refused @ XotTransferFailed::Refused { .. } => {
            let words = refused.refusal().unwrap_or(words);
            return (Turn::Whole(Why::Other(words)), Ended::Refused);
        }
        XotTransferFailed::Transfer { failed, .. } => match *failed {
            TransferFailed::Tsig { fault, .. } => (Stop::Next(Why::Tsig(fault)), Ended::Stream),
            TransferFailed::Withdrawn { .. } => (Stop::End(withdrawn()), Ended::Local),
            failed => (Stop::Next(Why::Other(words)), failure_class(&failed)),
        },
    };
    (Turn::Done(Err(stop)), ended)
}

/// The words of a refused SOA query of a link, after which the transfer goes next on it, or the
/// stop of a check that failed as `failed` in any other way.
fn check_stop(failed: XotCheckFailed) -> Result<String, Stop> {
    let words = failed.to_string();
    Err(match failed {
        XotCheckFailed::Link(failed) => link_stop(&failed),
        refused @ XotCheckFailed::Refused { .. } => return Ok(refused.refusal().unwrap_or(words)),
        XotCheckFailed::Check { failed, .. } => match *failed {
            CheckFailed::Tsig { fault, .. } => Stop::Next(Why::Tsig(fault)),
            CheckFailed::Withdrawn { .. } => Stop::End(withdrawn()),
            _ => Stop::Next(Why::Other(words)),
        },
    })
}

/// The gate of each send of a try over TLS or QUIC. It holds the cell of the channel and the flag
/// of the stop alone, so a driver of quinn that outlives the try keeps nothing else of the task.
pub(super) fn gate(shared: &Shared, channel: &Channel) -> SharedGate {
    let (turn, cell) = (channel.turn, channel.cell.clone());
    let revoked = Arc::clone(&shared.stop.revoked);
    #[cfg(test)]
    let pause = Arc::clone(&shared.hooks.gate_pause);
    Arc::new(move || {
        #[cfg(test)]
        pause.wait();
        cell.now() == turn && !revoked.load(Ordering::SeqCst)
    })
}

/// What a try over encrypted primaries holds across its entries: the clients, the policy of the
/// zone, its TLS and the entries in the order of the try.
pub(in crate::secondary) struct Prepared {
    clients: XotClients,
    policy: PrimaryPolicy,
    zone: ZoneTls,
    order: Vec<EncryptedPrimary>,
}

impl Prepared {
    /// The try of a zone of `definition` over its encrypted primaries, with the clients and the
    /// TLS that `linked` holds, the entries at the host of its NOTIFY first. `None` for a plain
    /// zone. Why the try ends where `linked` holds no clients, or the TLS of the zone does not
    /// build: an encrypted zone never asks over plain DNS.
    pub(in crate::secondary) fn of(
        definition: &Definition,
        linked: &mut Linked,
    ) -> Result<Option<Self>, Why> {
        let Some(encrypted) = definition.channel.encrypted() else {
            return Ok(None);
        };
        let Some(clients) = &linked.clients else {
            return Err(Why::Encrypted);
        };
        // In the order of the file, since a TLS of the zone fits only the whole policy.
        let policy = PrimaryPolicy::new(
            encrypted.entries().to_vec(),
            encrypted.pins().to_vec(),
            encrypted.shows_client_certificate(),
        );
        let zone = match linked.sessions.0.take() {
            Some(zone) => zone,
            None => ZoneTls::new(clients, policy.clone())
                .map_err(|error| Why::Other(error.to_string()))?,
        };
        let order = notified::entries_first(encrypted.entries(), linked.sender);
        Ok(Some(Self {
            clients: clients.clone(),
            policy,
            zone,
            order,
        }))
    }

    /// The address and the entry of each primary, in the order of the try.
    pub(super) fn targets(&self) -> Vec<(SocketAddr, Option<EncryptedPrimary>)> {
        let target = |entry: &EncryptedPrimary| (*entry.address(), Some(entry.clone()));
        self.order.iter().map(target).collect()
    }

    /// A place of the primary of `entry`, then its link within `until`, whose sends ask `gate`,
    /// and the one new link to `entry` that the try can still make. A try whose gate fails
    /// waits for no place ([`super::Places::take_while`]).
    pub(super) async fn link<'a>(
        &'a mut self,
        shared: &Shared,
        client: &resolver::UpstreamClient,
        entry: EncryptedPrimary,
        until: Instant,
        gate: &'a SharedGate,
    ) -> Result<Over<'a>, Stop> {
        // The first link of an entry comes before its check and its transfer, so it counts none.
        let (link, place) = self
            .dial(shared, client, &entry, until, gate)
            .await
            .map_err(|(stop, _)| stop)?;
        Ok(Over::Linked {
            link: Some(link),
            place: Some(place),
            protocol: entry.protocol(),
            again: Some(Box::new(Again {
                prepared: self,
                entry,
                gate,
            })),
        })
    }

    /// A place of the primary of `entry`, then its link within `until`, whose sends ask `gate`.
    /// Where it fails, how a transfer on it ended, as [`link_class`] reads it, or `None` where it
    /// got no place, or a revision stopped it before its place: nothing went out then.
    async fn dial<'g>(
        &mut self,
        shared: &Shared,
        client: &resolver::UpstreamClient,
        entry: &EncryptedPrimary,
        until: Instant,
        gate: &'g SharedGate,
    ) -> Result<(Link<'g>, OwnedSemaphorePermit), (Stop, Option<Ended>)> {
        let place = match shared
            .places
            .take_while(*entry.address(), until, &**gate)
            .await
        {
            Ok(Some(place)) => place,
            Ok(None) => {
                let why = Why::Other(String::from(
                    "no place of a transfer from the primary came free in the time of the try",
                ));
                return Err((Stop::Next(why), None));
            }
            Err(_) => return Err((Stop::End(withdrawn()), None)),
        };
        let linked = client
            .link(
                &self.clients,
                &mut self.zone,
                &self.policy,
                entry,
                until,
                gate,
            )
            .await;
        #[cfg(test)]
        shared.hooks.link_ends.fetch_add(1, Ordering::SeqCst);
        let link = linked.map_err(|failed| (link_stop(&failed), Some(link_class(&failed))))?;
        Ok((link, place))
    }

    /// Keep the TLS of the zone in `linked` for the next try.
    pub(super) fn keep(self, linked: &mut Linked) {
        linked.sessions.0 = Some(self.zone);
    }
}

impl With<'_> {
    /// The SOA check on the link of this primary, or `None` where the primary refused the SOA
    /// query: the try keeps the words of the refusal, and the transfer goes next on the link.
    pub(super) async fn linked_check(&mut self) -> Result<Option<Checked>, Stop> {
        let Over::Linked {
            link: Some(link), ..
        } = &mut self.over
        else {
            return Err(Stop::Next(Why::Other(String::from(
                "the link of the primary went back before its check",
            ))));
        };
        match link
            .check_soa(&self.definition.apex, self.key, self.until)
            .await
        {
            Ok(checked) => Ok(Some(checked)),
            Err(failed) => {
                self.passed.push(check_stop(failed)?);
                Ok(None)
            }
        }
    }

    /// IXFR from `incremental`, or AXFR where it is `None`, on the link of this primary, under
    /// `limits`, and what it gave, as [`With::turn`] reads it. A whole answer gives the link back
    /// before its build. Where it went back before a copy that this side refused, the AXFR goes
    /// on one new link to the same entry. `Err` where that link got no place, or a revision
    /// stopped it before its place: nothing went out, so no transfer counts.
    pub(super) async fn fetch(
        &mut self,
        limits: Limits,
        incremental: Option<&HeldCopy>,
        start: Option<&HeldCopy>,
        copy: Option<Serial>,
    ) -> Result<(Turn, Ended), Stop> {
        match self.relink().await {
            Ok(()) => {}
            Err((stop, Some(ended))) => return Ok((Turn::Done(Err(stop)), ended)),
            Err((stop, None)) => return Err(stop),
        }
        let Over::Linked {
            link: Some(link), ..
        } = &mut self.over
        else {
            let why = Why::Other(String::from(
                "the link of the primary went back before its transfer",
            ));
            return Ok((Turn::Done(Err(Stop::Next(why))), Ended::Local));
        };
        let ask = match incremental {
            Some(from) => XotAsk::Ixfr(from.copy().zone().soa()),
            None => XotAsk::Axfr,
        };
        let fetched = link
            .transfer(&self.definition.apex, ask, self.key, limits, self.until)
            .await;
        Ok(match fetched {
            Ok(received) => {
                self.release().await;
                self.received(received, incremental, start, copy).await
            }
            Err(failed) => transfer_turn(failed),
        })
    }

    /// One new link to the entry of this primary where its link went back, which only a copy
    /// that this side refused leaves: once in the try of the entry, with the same gate, policy and
    /// TLS of the zone. A primary with a short idle timeout can close a link that waits through a
    /// build, so the AXFR does not go on the old one. A failure of the link fails this primary,
    /// with how its transfer ended where one counts ([`Prepared::dial`]).
    async fn relink(&mut self) -> Result<(), (Stop, Option<Ended>)> {
        let (shared, client, until) = (self.shared, self.client, self.until);
        let Over::Linked {
            link: link @ None,
            place,
            again,
            ..
        } = &mut self.over
        else {
            return Ok(());
        };
        let Some(again) = again.take() else {
            return Ok(());
        };
        let Again {
            prepared,
            entry,
            gate,
        } = *again;
        let (dialed, taken) = prepared.dial(shared, client, &entry, until, gate).await?;
        (*link, *place) = (Some(dialed), Some(taken));
        Ok(())
    }

    /// Give the link and the place of this primary back. An open link closes where the try has
    /// more than [`CLOSE_RESERVE`] left, within the bound of a close. Else it drops with no
    /// close-notify and polls no close at all, since a wait of tokio polls its work once also
    /// where its time passed. Over QUIC, quinn still sends its close frame then, under the gate. A
    /// plain try holds neither.
    pub(super) async fn release(&mut self) {
        let Over::Linked { link, place, .. } = &mut self.over else {
            return;
        };
        if let Some(link) = link.take() {
            match self.until.checked_sub(CLOSE_RESERVE) {
                Some(closing) if link.is_open() && Instant::now() < closing => {
                    link.close(closing).await;
                }
                _ => drop(link),
            }
        }
        *place = None;
    }
}
