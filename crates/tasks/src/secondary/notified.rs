//! The NOTIFY of the secondary zones in the refresh task: the drain of the slots that the pipeline
//! fills, the check that each one asks for, the sender to ask first, and the bucket that bounds
//! the tries that NOTIFY starts.
//!
//! - **The drain.** The task takes every slot ([`NotifyWake::take`]) before each decision that can
//!   start a try: at each turn, and before it answers an ask. The locked take is the cutoff. A
//!   NOTIFY that commits before it rides the try that the decision starts. One that commits after
//!   it fills a new slot and sends a new wake, so it leads to one more try after that one.
//! - **The judgement.** A slot with no check does nothing. The task drops a slot of a zone that it
//!   does not follow, of another apex, or of a revision older than the generation of the zone: the
//!   revision since which the zone has been a secondary at its apex. A slot of an older revision of
//!   the same generation counts. A slot that the task cannot judge yet, because it has not followed
//!   a revision as new as the slot, waits in [`Held`] until it has.
//! - **The pending check.** A slot that counts marks its zone with a [`Notify`]: the sender to ask
//!   first, where it is still a primary of the zone, and the order of the first slot. Each later
//!   slot merges into it, so however many come, the zone gets one try. The start of a try takes it,
//!   whatever started the try, so a NOTIFY during a try leads to one more try after it.
//! - **The bucket.** A try that a NOTIFY alone makes due takes a place of the [`Bucket`]: at most
//!   [`NOTIFY_CHECKS`] such starts in any one second over the server. A zone that its timers, a
//!   revision or an ask make due starts as before, and its try takes the NOTIFY with it.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use dns_proto::Name;
use pipeline::{Notified, NotifyWake};
use tadoru_core::EncryptedPrimary;
use zone::ZoneId;

use super::{NOTIFY_CHECKS, Task};

/// The target of the log events of this module: the path that it would have in the crate
/// `tadoru`, as the other tasks name theirs.
const TARGET: &str = "tadoru::secondary::notified";

/// The span of the window of the bucket: an entry expires at this age.
pub(super) const WINDOW: Duration = Duration::from_secs(1);

/// The check that a NOTIFY asked for, which waits for the next try of its zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Notify {
    /// The primary to ask first: the first one whose NOTIFY counted and that is still a primary.
    pub(super) sender: Option<SocketAddr>,
    /// The count of the task at the first slot, which orders the zones that wait on a NOTIFY. A
    /// later slot keeps it, so a zone keeps its place.
    pub(super) order: u64,
}

/// The most senders that a slot that waits keeps: as many as a zone has primaries.
const SENDERS: usize = settings::Server::MAX_DESTINATIONS;

/// One slot as the task judges it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Noted {
    pub(super) zone: ZoneId,
    pub(super) apex: Name<'static>,
    pub(super) revision: u64,
    pub(super) check: bool,
    /// The primaries whose NOTIFY set the check, in the order they came, each once. The judgement
    /// asks first the first of them that is still a primary.
    pub(super) senders: Vec<SocketAddr>,
}

impl From<Notified> for Noted {
    fn from(notified: Notified) -> Self {
        Self {
            zone: notified.zone().clone(),
            apex: notified.apex().clone(),
            revision: notified.revision().value(),
            check: notified.check(),
            senders: notified.sender().into_iter().collect(),
        }
    }
}

/// A slot that waits until the task follows a revision as new as its own.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Waiting {
    apex: Name<'static>,
    revision: u64,
    /// Each sender once, in the order they came, at most [`SENDERS`]. The primaries of the
    /// revision that judges the slot are not known yet, so none is dropped before.
    senders: Vec<SocketAddr>,
    /// The count of [`Held`] at the first slot, so the slots that wait apply in the order they
    /// came.
    arrived: u64,
}

impl Waiting {
    fn add(&mut self, senders: Vec<SocketAddr>) {
        for sender in senders {
            if !self.senders.contains(&sender) && self.senders.len() < SENDERS {
                self.senders.push(sender);
            }
        }
    }
}

/// The slots that the task cannot judge yet, one for each zone, which merge as the slots of the
/// pipeline merge. At most [`pipeline::MAX_SLOTS`].
#[derive(Debug, Default)]
pub(super) struct Held {
    by_zone: BTreeMap<ZoneId, Waiting>,
    /// The count of the slots that came, which orders them.
    arrivals: u64,
}

impl Held {
    pub(super) fn is_empty(&self) -> bool {
        self.by_zone.is_empty()
    }

    /// How many zones wait.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.by_zone.len()
    }

    /// The apex, the revision and the senders that wait for `zone`.
    #[cfg(test)]
    pub(super) fn entry(&self, zone: &ZoneId) -> Option<(String, u64, Vec<SocketAddr>)> {
        self.by_zone.get(zone).map(|waiting| {
            (
                waiting.apex.to_string(),
                waiting.revision,
                waiting.senders.clone(),
            )
        })
    }

    /// Keep `noted`, a slot with a check. A slot of the same apex takes the newer revision, and
    /// adds its senders after those that wait. A slot of another apex replaces an older one, and
    /// goes where it is the older. Where [`pipeline::MAX_SLOTS`] zones wait, the zone of the
    /// oldest revision goes for a newer slot, and else the new slot goes.
    pub(super) fn keep(&mut self, noted: Noted) {
        self.arrivals += 1;
        let arrived = self.arrivals;
        let waiting = |noted: Noted| Waiting {
            apex: noted.apex,
            revision: noted.revision,
            senders: noted.senders.into_iter().take(SENDERS).collect(),
            arrived,
        };
        if let Some(kept) = self.by_zone.get_mut(&noted.zone) {
            if same_apex(&kept.apex, &noted.apex) {
                kept.revision = kept.revision.max(noted.revision);
                kept.add(noted.senders);
            } else if noted.revision > kept.revision {
                *kept = waiting(noted);
            }
            return;
        }
        if self.by_zone.len() >= pipeline::MAX_SLOTS {
            let oldest = self
                .by_zone
                .iter()
                .min_by_key(|(_, waiting)| waiting.revision)
                .map(|(id, waiting)| (id.clone(), waiting.revision));
            match oldest {
                Some((id, revision)) if revision < noted.revision => {
                    tracing::warn!(target: TARGET, zone = %id, revision, "a NOTIFY that waited for a revision to read is dropped, because too many wait");
                    self.by_zone.remove(&id);
                }
                _ => {
                    tracing::warn!(target: TARGET, zone = %noted.zone, revision = noted.revision, "a NOTIFY that waits for a revision to read is dropped, because too many wait");
                    return;
                }
            }
        }
        let zone = noted.zone.clone();
        self.by_zone.insert(zone, waiting(noted));
    }

    /// Take out each slot that `judges` can judge now, in the order they came.
    fn take_judged(&mut self, judges: impl Fn(u64) -> bool) -> Vec<Noted> {
        let ready: Vec<ZoneId> = self
            .by_zone
            .iter()
            .filter(|(_, waiting)| judges(waiting.revision))
            .map(|(id, _)| id.clone())
            .collect();
        let mut taken: Vec<(u64, Noted)> = ready
            .into_iter()
            .filter_map(|id| {
                let waiting = self.by_zone.remove(&id)?;
                let noted = Noted {
                    zone: id,
                    apex: waiting.apex,
                    revision: waiting.revision,
                    check: true,
                    senders: waiting.senders,
                };
                Some((waiting.arrived, noted))
            })
            .collect();
        taken.sort_by_key(|(arrived, _)| *arrived);
        taken.into_iter().map(|(_, noted)| noted).collect()
    }
}

/// The starts of the tries that a NOTIFY alone caused, on the monotonic clock: a rolling window,
/// in which an entry expires at an age of [`WINDOW`]. At most [`NOTIFY_CHECKS`] entries live.
#[derive(Debug, Default)]
pub(super) struct Bucket {
    starts: VecDeque<tokio::time::Instant>,
}

impl Bucket {
    /// The entries that still live at `now`, from the oldest.
    fn live(&self, now: tokio::time::Instant) -> impl Iterator<Item = &tokio::time::Instant> {
        self.starts
            .iter()
            .filter(move |at| now.saturating_duration_since(**at) < WINDOW)
    }

    /// Take a place at `now`, where fewer than [`NOTIFY_CHECKS`] entries live. Whether it took one.
    pub(super) fn take(&mut self, now: tokio::time::Instant) -> bool {
        while self
            .starts
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= WINDOW)
        {
            self.starts.pop_front();
        }
        if self.starts.len() >= NOTIFY_CHECKS {
            return false;
        }
        self.starts.push_back(now);
        true
    }

    /// The first moment from `now` at which a place is free: `now` where one is free, else the
    /// moment that the oldest entry that lives expires.
    pub(super) fn free_at(&self, now: tokio::time::Instant) -> tokio::time::Instant {
        match self.live(now).count() >= NOTIFY_CHECKS {
            true => self.live(now).next().map_or(now, |oldest| *oldest + WINDOW),
            false => now,
        }
    }
}

/// `primaries` with `sender` first and the others after it in their order, where `sender` is one
/// of them. Else `primaries` as they are.
pub(super) fn sender_first(
    primaries: &[SocketAddr],
    sender: Option<SocketAddr>,
) -> Vec<SocketAddr> {
    match sender.filter(|sender| primaries.contains(sender)) {
        Some(sender) => std::iter::once(sender)
            .chain(
                primaries
                    .iter()
                    .copied()
                    .filter(|primary| *primary != sender),
            )
            .collect(),
        None => primaries.to_vec(),
    }
}

/// The host of `at`, as a zone matches the sender of a NOTIFY: the address in its canonical form,
/// an IPv4 address for its mapped IPv6 form, with the scope id that the form keeps, never the port.
fn host(at: SocketAddr) -> (IpAddr, u32) {
    match zone::NotifyTargets::canonical(at) {
        SocketAddr::V4(four) => (IpAddr::V4(*four.ip()), 0),
        SocketAddr::V6(six) => (IpAddr::V6(*six.ip()), six.scope_id()),
    }
}

/// The first of `primaries` at the host of `sender`, which a NOTIFY from it names.
pub(super) fn primary_at(primaries: &[SocketAddr], sender: SocketAddr) -> Option<SocketAddr> {
    let sender = host(sender);
    primaries
        .iter()
        .copied()
        .find(|&primary| host(primary) == sender)
}

/// `entries` with each entry at the host of `sender` first, in the order of the file among them,
/// then the others in theirs: `tls://B:853` and `quic://B:8853` both move.
pub(super) fn entries_first(
    entries: &[EncryptedPrimary],
    sender: Option<SocketAddr>,
) -> Vec<EncryptedPrimary> {
    let Some(sender) = sender.map(host) else {
        return entries.to_vec();
    };
    let (first, rest): (Vec<_>, Vec<_>) = entries
        .iter()
        .cloned()
        .partition(|entry| host(*entry.address()) == sender);
    first.into_iter().chain(rest).collect()
}

fn same_apex(one: &Name<'_>, other: &Name<'_>) -> bool {
    one.wire().eq_ignore_ascii_case(other.wire())
}

impl Task {
    /// Whether the task can judge a slot of `revision`: it followed a revision at least as new.
    fn judges(&self, revision: u64) -> bool {
        self.revision.is_some_and(|followed| revision <= followed)
    }

    /// Take every slot of the wake once, under its lock, and judge each slot that waits in
    /// [`Held`] and can be judged now, in the order they came, then the slots just taken. So a
    /// slot that waited goes before a later one. The task calls this before each decision that
    /// can start a try.
    pub(super) fn drain(&mut self) {
        let fresh = self.wake.as_ref().map(NotifyWake::take).unwrap_or_default();
        if !self.held.is_empty() {
            let followed = self.revision;
            let judged = self
                .held
                .take_judged(|revision| followed.is_some_and(|followed| revision <= followed));
            for noted in judged {
                self.noted(noted);
            }
        }
        for notified in fresh {
            self.noted(Noted::from(notified));
        }
    }

    /// Judge one slot: drop it, keep it for later, or mark its zone with the check.
    pub(super) fn noted(&mut self, noted: Noted) {
        if !noted.check {
            return;
        }
        if !self.judges(noted.revision) {
            self.held.keep(noted);
            return;
        }
        let Some(followed) = self.followed.get_mut(&noted.zone) else {
            tracing::debug!(target: TARGET, zone = %noted.zone, revision = noted.revision, "a NOTIFY of a zone that the task does not follow is dropped");
            return;
        };
        if !same_apex(&followed.definition.apex, &noted.apex) {
            tracing::debug!(target: TARGET, zone = %noted.zone, apex = %noted.apex, "a NOTIFY of another apex of a zone is dropped");
            return;
        }
        if noted.revision < followed.generation {
            tracing::debug!(target: TARGET, zone = %noted.zone, revision = noted.revision, generation = followed.generation, "a NOTIFY of a zone before its generation is dropped");
            return;
        }
        // A sender is the primary at its host, so a port that a revision moved, or an address in
        // another form, keeps it first.
        let primaries = &followed.definition.primaries;
        let sender = noted
            .senders
            .iter()
            .find_map(|&sender| primary_at(primaries, sender));
        match &mut followed.notified {
            Some(notify) => {
                notify.sender = notify
                    .sender
                    .and_then(|kept| primary_at(primaries, kept))
                    .or(sender);
            }
            None => {
                self.notify_count += 1;
                followed.notified = Some(Notify {
                    sender,
                    order: self.notify_count,
                });
            }
        }
    }
}
