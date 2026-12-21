//! The plan of the NOTIFY rounds.
//!
//! A round is the NOTIFY of one serial of one zone to one target, with its retries.
//! [`Rounds`] holds one entry for each zone id, apex and target, in one of three states:
//!
//! - `Idle`: the serial of the last round that ended. A new entry has none, and goes straight to
//!   `Waiting` as a start round.
//! - `Waiting`: a serial, its kind, the moment it began to wait, and its place in the queue. A
//!   newer serial replaces the serial, and the entry keeps its place and its time.
//! - `Sending`: the round in flight, and a newer serial that waits behind it. A round runs to its
//!   end. Only a zone or a target that leaves cuts it.
//!
//! The plan is pure: each call takes `now`, and the transfers that run now come from the caller.
//! The task does the IO. A change round goes before every start round of its address and of its
//! prefix, the two keys that it waits on. A round starts only where its
//! target address and its prefix each hold fewer than [`NOTIFY_PLACES`] places: a round in
//! `Sending`, a round that a reply ended in the last [`NOTIFY_CLAIM`], and a transfer in flight.
//! Past a burst of [`NOTIFY_BURST`], an address gets one round each 15 seconds and a prefix one
//! each 6 seconds. At most [`NOTIFY_AT_ONCE`] rounds are in flight. A round that waits as long as
//! the REFRESH of its zone and cannot start is dropped, so none starts past REFRESH, and
//! [`Start::send_at`] keeps the jitter inside it too (RFC 1996 section 4.3). The pacing is best
//! effort: it cannot see every limit of the transfer that a round leads to.
//!
//! [`task`] runs the plan: it reads the zones, sends the rounds, and logs and counts their ends.

pub mod task;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use dns_proto::{Name, Serial};
use pipeline::TransferPlaces;
use tokio::time::Instant;
use zone::ZoneId;

/// The places of a target address, and of its prefix: the 2 places at once that a transfer gives
/// one client.
pub(crate) const NOTIFY_PLACES: usize = 2;

/// How long a round that a reply ended holds a place of its target: the time a secondary takes
/// from the reply to its transfer.
pub(crate) const NOTIFY_CLAIM: Duration = Duration::from_secs(30);

/// The rounds of one address, and of one prefix, that can start at once.
pub(crate) const NOTIFY_BURST: u32 = 2;

/// The time between two rounds past the burst: for an address and for its prefix.
pub(crate) const NOTIFY_SPACING: Spacing = Spacing {
    address: Duration::from_secs(15),
    prefix: Duration::from_secs(6),
};

/// The rounds in flight on the server, each with one socket.
pub(crate) const NOTIFY_AT_ONCE: usize = 16;

/// How long a round that waits for a place of a transfer sleeps before the plan reads the places
/// again. A transfer gives no signal at its end.
pub(crate) const NOTIFY_RECHECK: Duration = Duration::from_secs(1);

/// The waits of a round, one after each send: one send and 5 retransmissions, with backoff (RFC
/// 1996 section 3.6). No send follows the last wait, so a round lasts 122 seconds at most.
pub(crate) const NOTIFY_WAITS: [Duration; 6] = [
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
    Duration::from_secs(32),
    Duration::from_secs(60),
];

/// The longest random wait of a round before its first send, so that the rounds of several targets
/// of one zone do not leave in the same moment (RFC 1996 section 4.3).
pub(crate) const NOTIFY_JITTER: Duration = Duration::from_secs(1);

/// The spacing of the rounds of an address and of a prefix.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Spacing {
    pub(crate) address: Duration,
    pub(crate) prefix: Duration,
}

/// A zone that sends, as the task reads it from the live set: an operator's primary, secondary
/// or catalog zone that serves, holds no ANAME, and has a target.
#[derive(Debug, Clone)]
pub(crate) struct Sender {
    pub(crate) zone: ZoneId,
    pub(crate) apex: Name<'static>,
    pub(crate) serial: Serial,
    /// The publish at which the zone came to serve last (`settings::Snapshot::serving`). A new
    /// number says that the zone stopped and served again, also between two reads of the task.
    pub(crate) serving: u64,
    /// The REFRESH of the SOA of the zone, the longest a round of it waits.
    pub(crate) refresh: Duration,
    pub(crate) targets: Vec<SocketAddr>,
}

/// What one entry of the plan aims at: a zone at its apex, and one target.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Aim {
    pub(crate) zone: ZoneId,
    pub(crate) apex: Name<'static>,
    pub(crate) target: SocketAddr,
}

/// Why a round goes out. The order of the variants is the order of the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    /// The serial of the zone moved.
    Change,
    /// The first read of the zones, a new target, a zone turned on, or a zone that serves again.
    Start,
}

/// The handle of one round. Each round has a new one, so a round of a newer serial is not the
/// round before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct RoundId(u64);

/// A round that the task starts now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Start {
    pub(crate) round: RoundId,
    pub(crate) aim: Aim,
    pub(crate) serial: Serial,
    pub(crate) kind: Kind,
    /// The end of the REFRESH of the wait, which the first send must not pass (RFC 1996 section
    /// 4.3). The plan starts a round only at it or before it.
    pub(crate) deadline: Instant,
}

impl Start {
    /// The moment of the first send of a round that starts at `now`: `now` and `jitter`, cut to
    /// half the time that is left before the deadline, so the jitter never carries the first
    /// send past it. A round that starts at its deadline, such as a round of a zone whose REFRESH
    /// is 0, sends at `now`. The task that sleeps until this moment must read the clock again
    /// before it sends, and send nothing past the deadline, because its sleep can wake late.
    pub(crate) fn send_at(&self, now: Instant, jitter: Duration) -> Instant {
        now + jitter.min(self.deadline.saturating_duration_since(now) / 2)
    }
}

/// A round in flight that the task cancels, because its zone or its target left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Cancelled {
    pub(crate) round: RoundId,
    pub(crate) aim: Aim,
    pub(crate) serial: Serial,
    pub(crate) left: Left,
}

/// What left the plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Left {
    /// The zone was deleted, turned off, stopped, or moved to another apex.
    Zone,
    /// A revision took the target out of the list of the zone.
    Target,
}

/// A serial that waited as long as the REFRESH of its zone, and that no round sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Dropped {
    pub(crate) aim: Aim,
    pub(crate) serial: Serial,
}

/// How a round ended, as the plan counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// A reply that matched, whatever its code. It can lead the secondary to a transfer, so the
    /// round holds a place of its target for [`NOTIFY_CLAIM`].
    Replied,
    /// No reply, ICMP, or a failure. Its place frees at once.
    Other,
}

/// What [`Rounds::due`] gives the task.
#[derive(Debug, Default)]
pub(crate) struct Due {
    /// The rounds to start now, in the order of the queue.
    pub(crate) starts: Vec<Start>,
    pub(crate) dropped: Vec<Dropped>,
    /// The earliest time that the plan can change with no other event, where it has one. A round
    /// that ends and a publish of the zones wake the task too.
    pub(crate) wake: Option<Instant>,
}

#[derive(Debug, Clone, Copy)]
struct Waiting {
    serial: Serial,
    kind: Kind,
    since: Instant,
    place: u64,
}

#[derive(Debug, Clone, Copy)]
enum State {
    Idle {
        serial: Serial,
    },
    Waiting(Waiting),
    Sending {
        round: RoundId,
        serial: Serial,
        /// A newer serial, which waits as a change round from the moment it came.
        behind: Option<Waiting>,
    },
}

#[derive(Debug, Clone)]
struct Entry {
    refresh: Duration,
    /// The [`Sender::serving`] of the zone when the entry came.
    serving: u64,
    state: State,
}

/// What the pacing counts a target by: its address, and its prefix by the rule of the limits of a
/// transfer. Tagged, so an address that is the first address of its own prefix keeps two counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Address(IpAddr),
    Prefix(IpAddr),
}

impl Key {
    fn of(address: IpAddr) -> [Self; 2] {
        [
            Self::Address(address),
            Self::Prefix(pipeline::rate::prefix_of(address)),
        ]
    }

    fn spacing(self) -> Duration {
        match self {
            Self::Address(_) => NOTIFY_SPACING.address,
            Self::Prefix(_) => NOTIFY_SPACING.prefix,
        }
    }
}

/// The plan of the rounds. See the module documentation.
#[derive(Debug, Default, Clone)]
pub(crate) struct Rounds {
    entries: HashMap<Aim, Entry>,
    /// The address of each round that a reply ended, and the end of its claim.
    claims: Vec<(IpAddr, Instant)>,
    /// For each key, the moment its next round would start with no burst left: a round starts
    /// where `now` is at least that moment less the burst. A key past it is taken out.
    paces: HashMap<Key, Instant>,
    rounds: u64,
    places: u64,
}

impl Rounds {
    /// Read the zones that send at `now`, and give the rounds in flight that their zone or their
    /// target left, which the task cancels.
    ///
    /// A new entry waits as a start round. An idle entry at another serial waits as a change
    /// round. A waiting entry takes the new serial, and a start round becomes a change round. A
    /// round in flight runs on, and the new serial waits behind it. An entry that no sender names
    /// goes.
    ///
    /// A zone whose [`Sender::serving`] moved stopped and served again since the read before. Its
    /// entries go, as for a zone that left, and come again as start rounds, and its round in
    /// flight is cancelled. So a zone that serves again sends its start round, also where the task
    /// read none of the sets in which it was stopped.
    pub(crate) fn observe(&mut self, senders: &[Sender], now: Instant) -> Vec<Cancelled> {
        let mut named = HashSet::new();
        let mut cancelled = Vec::new();
        for sender in senders {
            for target in &sender.targets {
                let aim = Aim {
                    zone: sender.zone.clone(),
                    apex: sender.apex.clone(),
                    target: *target,
                };
                let served_again = self
                    .entries
                    .get(&aim)
                    .is_some_and(|entry| entry.serving != sender.serving);
                // The entry goes whatever its state. Only a round in flight has more to cancel.
                if served_again
                    && let Some(Entry {
                        state: State::Sending { round, serial, .. },
                        ..
                    }) = self.entries.remove(&aim)
                {
                    cancelled.push(Cancelled {
                        round,
                        aim: aim.clone(),
                        serial,
                        left: Left::Zone,
                    });
                }
                self.read(&aim, sender.serial, sender.serving, sender.refresh, now);
                named.insert(aim);
            }
        }
        let gone: Vec<Aim> = self
            .entries
            .keys()
            .filter(|aim| !named.contains(*aim))
            .cloned()
            .collect();
        for aim in gone {
            if let Some(Entry {
                state: State::Sending { round, serial, .. },
                ..
            }) = self.entries.remove(&aim)
            {
                let zone_stays = senders
                    .iter()
                    .any(|sender| sender.zone == aim.zone && sender.apex == aim.apex);
                let left = if zone_stays { Left::Target } else { Left::Zone };
                cancelled.push(Cancelled {
                    round,
                    aim,
                    serial,
                    left,
                });
            }
        }
        cancelled.sort_by_key(|one| one.round.0);
        cancelled
    }

    /// One entry of [`Rounds::observe`].
    fn read(&mut self, aim: &Aim, serial: Serial, serving: u64, refresh: Duration, now: Instant) {
        let place = self.places;
        let waiting = |kind| Waiting {
            serial,
            kind,
            since: now,
            place,
        };
        let Some(entry) = self.entries.get_mut(aim) else {
            self.places += 1;
            self.entries.insert(
                aim.clone(),
                Entry {
                    refresh,
                    serving,
                    state: State::Waiting(waiting(Kind::Start)),
                },
            );
            return;
        };
        entry.refresh = refresh;
        match &mut entry.state {
            State::Idle { serial: last } if *last != serial => {
                self.places += 1;
                entry.state = State::Waiting(waiting(Kind::Change));
            }
            State::Idle { .. } => {}
            State::Waiting(wait) => {
                if wait.serial != serial {
                    wait.serial = serial;
                    wait.kind = Kind::Change;
                }
            }
            State::Sending {
                serial: sent,
                behind,
                ..
            } => match behind {
                _ if *sent == serial => *behind = None,
                Some(wait) => wait.serial = serial,
                None => {
                    self.places += 1;
                    *behind = Some(waiting(Kind::Change));
                }
            },
        }
    }

    /// The rounds to start at `now`, the serials dropped past REFRESH, and the next wake.
    /// `transfers` gives the places that the transfers of a target address and its prefix hold.
    ///
    /// The queue runs in order: change rounds, then start rounds, each in their places. A round
    /// that cannot start keeps its address and its prefix for the rest of the pass, so no round
    /// behind it takes a place or a start before it. A serial that waited longer than REFRESH is
    /// dropped before the pass, so no round starts past REFRESH (RFC 1996 section 4.3 forbids a
    /// longer wait, and a wait of REFRESH itself is allowed). One that waited as long as REFRESH
    /// starts where it can, and is dropped in the pass where it cannot, so it keeps nothing and a
    /// round behind it can start in the same pass. Those that the pass does not reach are dropped
    /// after it. A newer serial behind a round in flight waits until that round ends, and is judged
    /// then.
    pub(crate) fn due<F>(&mut self, now: Instant, transfers: F) -> Due
    where
        F: Fn(IpAddr) -> TransferPlaces,
    {
        self.claims.retain(|(_, until)| *until > now);
        self.paces.retain(|_, next| *next > now);
        let mut due = Due {
            dropped: self.drop_past(now, |waited, refresh| waited > refresh),
            ..Due::default()
        };
        let mut held = self.held();
        let mut in_flight = self
            .entries
            .values()
            .filter(|entry| matches!(entry.state, State::Sending { .. }))
            .count();
        let mut queue: Vec<(Waiting, Duration, Aim)> = self
            .entries
            .iter()
            .filter_map(|(aim, entry)| match entry.state {
                State::Waiting(wait) => Some((wait, entry.refresh, aim.clone())),
                _ => None,
            })
            .collect();
        queue.sort_by_key(|(wait, _, _)| (wait.kind, wait.place));
        let mut kept: HashSet<Key> = HashSet::new();
        for (wait, refresh, aim) in queue {
            if in_flight >= NOTIFY_AT_ONCE {
                break;
            }
            let address = aim.target.ip();
            let keys = Key::of(address);
            let spent = now.saturating_duration_since(wait.since) >= refresh;
            if keys.iter().any(|key| kept.contains(key)) {
                if spent {
                    due.dropped.push(self.give_up(aim, wait));
                }
                continue;
            }
            let transfer = transfers(address);
            let full =
                keys.iter()
                    .zip([transfer.address, transfer.prefix])
                    .any(|(key, transfers)| {
                        held.get(key).copied().unwrap_or(0) + transfers >= NOTIFY_PLACES
                    });
            let free_at = keys.iter().filter_map(|key| self.free_at(*key, now)).max();
            if !full && free_at.is_none() {
                due.starts.push(self.start(aim, wait, refresh, now));
                in_flight += 1;
                for key in keys {
                    *held.entry(key).or_insert(0) += 1;
                }
                continue;
            }
            if spent {
                due.dropped.push(self.give_up(aim, wait));
                continue;
            }
            kept.extend(keys);
            let mut soonest = free_at;
            if full {
                if transfer.address + transfer.prefix > 0 {
                    soonest = earliest(soonest, Some(now + NOTIFY_RECHECK));
                }
                let claimed = self
                    .claims
                    .iter()
                    .filter(|(claim, _)| Key::of(*claim).iter().any(|key| keys.contains(key)))
                    .map(|(_, until)| *until)
                    .min();
                soonest = earliest(soonest, claimed);
            }
            due.wake = earliest(due.wake, soonest);
        }
        due.dropped
            .extend(self.drop_past(now, |waited, refresh| waited >= refresh));
        for entry in self.entries.values() {
            if let State::Waiting(wait) = entry.state {
                due.wake = earliest(due.wake, wait.since.checked_add(entry.refresh));
            }
        }
        due
    }

    /// Drop each waiting serial whose wait at `now` `past` judges past the REFRESH of its zone, in
    /// the order of the queue.
    fn drop_past<P>(&mut self, now: Instant, past: P) -> Vec<Dropped>
    where
        P: Fn(Duration, Duration) -> bool,
    {
        let mut spent: Vec<(Waiting, Aim)> = self
            .entries
            .iter()
            .filter_map(|(aim, entry)| match entry.state {
                State::Waiting(wait)
                    if past(now.saturating_duration_since(wait.since), entry.refresh) =>
                {
                    Some((wait, aim.clone()))
                }
                _ => None,
            })
            .collect();
        spent.sort_by_key(|(wait, _)| wait.place);
        spent
            .into_iter()
            .map(|(wait, aim)| self.give_up(aim, wait))
            .collect()
    }

    /// Drop the waiting serial of `aim`, which no round sends.
    fn give_up(&mut self, aim: Aim, wait: Waiting) -> Dropped {
        if let Some(entry) = self.entries.get_mut(&aim) {
            entry.state = State::Idle {
                serial: wait.serial,
            };
        }
        Dropped {
            aim,
            serial: wait.serial,
        }
    }

    /// The places that rounds hold now, by key: each round in flight, and each claim.
    fn held(&self) -> HashMap<Key, usize> {
        let mut held = HashMap::new();
        let flying = self
            .entries
            .iter()
            .filter_map(|(aim, entry)| match entry.state {
                State::Sending { .. } => Some(aim.target.ip()),
                _ => None,
            });
        let claimed = self.claims.iter().map(|(address, _)| *address);
        for address in flying.chain(claimed) {
            for key in Key::of(address) {
                *held.entry(key).or_insert(0) += 1;
            }
        }
        held
    }

    /// The moment `key` has a start again, where it has none at `now`.
    fn free_at(&self, key: Key, now: Instant) -> Option<Instant> {
        let next = *self.paces.get(&key)?;
        let burst = key.spacing() * NOTIFY_BURST.saturating_sub(1);
        let free = next.checked_sub(burst).unwrap_or(now);
        (free > now).then_some(free)
    }

    /// Start the round of `wait`, the state of the entry `aim`, and spend a start of its address
    /// and of its prefix.
    fn start(&mut self, aim: Aim, wait: Waiting, refresh: Duration, now: Instant) -> Start {
        self.rounds += 1;
        let round = RoundId(self.rounds);
        for key in Key::of(aim.target.ip()) {
            let next = self.paces.get(&key).copied().unwrap_or(now).max(now);
            self.paces.insert(key, next + key.spacing());
        }
        if let Some(entry) = self.entries.get_mut(&aim) {
            entry.state = State::Sending {
                round,
                serial: wait.serial,
                behind: None,
            };
        }
        Start {
            round,
            aim,
            serial: wait.serial,
            kind: wait.kind,
            deadline: wait.since.checked_add(refresh).unwrap_or(now),
        }
    }

    /// The end of `round` at `now`. The entry goes to `Idle` at the serial of the round, or waits
    /// at the newer serial behind it, as a change round. A round that the plan no longer holds,
    /// because its zone or its target left, changes nothing, and the answer is false.
    pub(crate) fn end(&mut self, round: RoundId, end: End, now: Instant) -> bool {
        let Some((aim, entry)) = self.entries.iter_mut().find(
            |(_, entry)| matches!(entry.state, State::Sending { round: held, .. } if held == round),
        ) else {
            return false;
        };
        if let State::Sending { serial, behind, .. } = entry.state {
            entry.state = match behind {
                Some(wait) => State::Waiting(wait),
                None => State::Idle { serial },
            };
        }
        if end == End::Replied {
            self.claims.push((aim.target.ip(), now + NOTIFY_CLAIM));
        }
        true
    }

    /// The rounds that wait or run now, for the gauge `dns_notify_waiting`: each entry in `Waiting`
    /// or in `Sending`, and each newer serial that waits behind a round in flight.
    pub(crate) fn pending(&self) -> usize {
        self.entries
            .values()
            .map(|entry| match entry.state {
                State::Idle { .. } => 0,
                State::Waiting(_) => 1,
                State::Sending { behind, .. } => 1 + usize::from(behind.is_some()),
            })
            .sum()
    }

    /// The state of the entry `aim`, for a test.
    #[cfg(test)]
    pub(crate) fn view(&self, aim: &Aim) -> Option<View> {
        self.entries.get(aim).map(|entry| match entry.state {
            State::Idle { serial } => View::Idle(serial.value()),
            State::Waiting(wait) => View::Waiting(wait.serial.value(), wait.kind),
            State::Sending {
                round,
                serial,
                behind,
            } => View::Sending {
                round,
                serial,
                behind: behind.map(|wait| wait.serial.value()),
            },
        })
    }

    /// Every entry of the plan, for a test.
    #[cfg(test)]
    pub(crate) fn aims(&self) -> impl Iterator<Item = &Aim> {
        self.entries.keys()
    }
}

/// The state of one entry, as a test reads it.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum View {
    Idle(u32),
    Waiting(u32, Kind),
    Sending {
        round: RoundId,
        serial: Serial,
        behind: Option<u32>,
    },
}

fn earliest(one: Option<Instant>, other: Option<Instant>) -> Option<Instant> {
    match (one, other) {
        (Some(one), Some(other)) => Some(one.min(other)),
        (one, other) => one.or(other),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod property;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
