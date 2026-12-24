//! How fast each upstream has been answering, and which one to ask next.
//!
//! A configured list of upstreams is a list of equals until one of them is not.
//! Resolvers go slow before they go down, and a fixed order sends every query
//! to one taking 400 milliseconds while a healthy one sits idle. Round-robin is
//! no better: it spreads the damage evenly instead of avoiding it.
//!
//! The failure caching of the negative cache handles an upstream that is plainly broken. This
//! handles the commoner case, where an upstream still answers but is now the slowest way to an
//! answer.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use metrics::{counter, histogram};
use tadoru_core::Destination;
use tokio::time::Instant;

use crate::recent::{Attempt, Recent};
pub use crate::recent::{Figures, LAST_HOUR};
pub use crate::rest::{Heard, Probe};
use crate::rest::{Lease, Rest};
use crate::telemetry;
use crate::upstream::Upstream;

/// How far one sample moves the average, in hundredths.
///
/// A fifth of the way, which is a long way: a single 200 millisecond answer
/// takes an average of 20 milliseconds to 56, and a single two second timeout
/// takes one millisecond to 400. That is deliberate, because an upstream that
/// has just failed to answer is not the one to ask next.
///
/// This is where a server starts when nothing says otherwise. `server.toml`
/// says otherwise through [`UpstreamHealth::with_alpha`].
pub const DEFAULT_ALPHA_PERCENT: u64 = 20;

/// How often the fastest upstream is chosen, in hundredths.
///
/// Not all of them. An upstream that stops being chosen stops producing
/// samples, and an average that receives no samples never moves: it freezes at
/// whatever it last was, however stale. The remaining share is the only thing
/// that lets a recovery be noticed, which makes it load-bearing rather than a
/// refinement.
pub(crate) const FASTEST_PERCENT: u32 = 90;

/// What we know about how each upstream has been behaving.
///
/// One entry per address of every upstream, in the order the upstreams were
/// given, fixed at construction. That is what makes the read path an index
/// rather than a lookup behind a lock: every query reads this and every answer
/// writes it, from every worker, so a mutex here would queue the whole server
/// behind one lock.
#[derive(Debug)]
pub struct UpstreamHealth {
    /// The smoothed round-trip time of each address, in microseconds. Zero
    /// means no sample has ever been taken.
    ///
    /// Read with `Relaxed` and written with a compare-and-swap. A lost update
    /// under contention loses one sample, which an average that forgets
    /// geometrically does not care about.
    latency: Vec<AtomicU32>,
    /// Where each upstream's addresses begin in `latency`.
    starts: Vec<usize>,
    /// A counter that decides the weighted choice, so a test can reason about
    /// the shares without a random generator in the way.
    choices: AtomicU64,
    /// A counter of the exploring turns alone, which moves on across blocks. The position inside
    /// one block reaches ten upstreams at most, so with sixteen five of them never got a turn.
    explores: AtomicU64,
    /// How far one measurement moves an average, in hundredths. Fixed at
    /// construction, so the read path does not synchronize on it.
    alpha: u64,
    /// The rest of each upstream, one word each, in the order the upstreams were given
    /// ([`crate::rest`]). Per upstream rather than per address: every configured upstream holds one
    /// address, and the rest is about the destination an operator wrote. Written with a
    /// compare-and-swap that retries until it wins, because a lost update here loses a rest or the
    /// answer that ended one.
    rests: Vec<AtomicU64>,
    /// What each upstream did in the last hour, in the order the upstreams were given. A writer and
    /// a reader share no lock and no order: every access is `Relaxed`, and each count is one word
    /// that a compare-and-swap moves with the 5 minutes it is of. So no writer loses the attempt of
    /// another, and no count has the minutes of another. A read can miss an attempt that is done,
    /// unless a join, a channel or a lock puts it after the write, and it is no picture of one
    /// moment ([`crate::recent`]).
    ///
    /// Behind an `Arc`, so the health that a reload makes counts on where this one stands, and an
    /// attempt that was out at the reload still counts ([`Self::with_last_hours`]).
    recent: Vec<Arc<Recent>>,
    /// Until when, in seconds from `base`, the one probe of a route whose every upstream rests is
    /// out. Claimed with a compare-and-swap before the probe's upstream is, so such a route sends
    /// one probe at a time, not one per upstream.
    probe_lease: AtomicU32,
    /// The instant the rests count their seconds from.
    base: Instant,
    /// The route these upstreams serve, for the log lines and the counter of a rest: `ordinary`, or
    /// the suffix of a `[[forward]]`. Two routes can list one address, and each keeps its own rest.
    route: std::sync::Arc<str>,
}

/// The order of the attempts of one resolution, and the probe it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    /// Positions in the upstream list for the client's question: the upstreams that do not rest,
    /// then the ones that do. Empty where every upstream rests and this order carries a probe.
    pub upstreams: Vec<usize>,
    /// The probe this resolution claimed, a question of the server's own that goes out before the
    /// client's.
    pub probe: Option<Probe>,
    /// Whether the first of `upstreams` was chosen to take a sample: a turn of exploration, or an
    /// upstream with no sample yet. A race sends it alone, so no other upstream wins and drops it
    /// before its sample. Read from the [`Choice`] of the call that chose, never worked out again
    /// after it.
    pub sampling: bool,
}

/// Why [`UpstreamHealth::choose_among`] chose its upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reason {
    /// One open upstream, which has a sample, or none open at all. Nothing was compared and no
    /// counter moved.
    Only,
    /// The first open upstream with no sample, chosen before any comparison, even where it is the
    /// only one open. No counter moved.
    Unknown,
    /// The fastest, at its share of the turns. `choices` moved by one.
    Fastest,
    /// Another upstream, at a turn of exploration. `choices` and `explores` moved by one each.
    Explore,
}

impl Reason {
    /// Whether the upstream was chosen to take a sample.
    const fn samples(self) -> bool {
        matches!(self, Self::Unknown | Self::Explore)
    }
}

/// The upstream that [`UpstreamHealth::choose_among`] chose, and why. One call answers both, after
/// it moved its counters once, so another question that chooses at the same moment cannot change
/// the reason of this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Choice {
    pub(crate) index: usize,
    pub(crate) reason: Reason,
}

impl UpstreamHealth {
    /// One entry per address of every upstream, in the order given.
    pub fn new(upstreams: &[Upstream]) -> Self {
        let mut starts = Vec::with_capacity(upstreams.len() + 1);
        let mut total = 0;
        for upstream in upstreams {
            starts.push(total);
            total += upstream.addresses().len();
        }
        starts.push(total);
        let now = Instant::now();

        Self {
            latency: (0..total).map(|_| AtomicU32::new(0)).collect(),
            starts,
            choices: AtomicU64::new(0),
            explores: AtomicU64::new(0),
            alpha: DEFAULT_ALPHA_PERCENT,
            rests: (0..upstreams.len()).map(|_| AtomicU64::new(0)).collect(),
            recent: upstreams
                .iter()
                .map(|_| Arc::new(Recent::new(now)))
                .collect(),
            probe_lease: AtomicU32::new(0),
            base: now,
            route: std::sync::Arc::from("ordinary"),
        }
    }

    /// The same, naming `route` in the log lines and the counter of a rest: the suffix of a
    /// `[[forward]]`, or `ordinary` (the default).
    #[must_use]
    pub fn with_route(mut self, route: &str) -> Self {
        self.route = std::sync::Arc::from(route);
        self
    }

    /// The route the log lines and the counter of a rest name.
    pub fn route(&self) -> &str {
        &self.route
    }

    /// Set the counter of turns to `turn`, so a test of a race picks a turn of the fastest or of
    /// exploration.
    #[cfg(test)]
    pub(crate) fn set_turn(&self, turn: u64) {
        self.choices.store(turn, Ordering::Relaxed);
    }

    /// Put `rest` in the word of `upstream`, so a test starts from a rest that is over without
    /// moving the clock.
    #[cfg(test)]
    pub(crate) fn put(&self, upstream: usize, rest: Rest) {
        if let Some(cell) = self.rests.get(upstream) {
            cell.store(rest.bits(), Ordering::Relaxed);
        }
    }

    /// How far one measurement moves an average, in hundredths.
    ///
    /// Clamped to 1 to 100. Zero would freeze every average at its first
    /// sample, and above 100 the average would overshoot past the measurement
    /// it is chasing. `server.toml` refuses both before they reach here; this
    /// is the other caller, which is a test.
    #[must_use]
    pub fn with_alpha(mut self, hundredths: u32) -> Self {
        self.alpha = u64::from(hundredths.clamp(1, 100));
        self
    }

    /// The same, built for `upstreams`, with the last hour of each upstream that `old` counted for
    /// an equal one of `before`, the list that `old` was built for. The two are of one route. The
    /// averages and the rests start anew, because they depend on the timeout and the deadline. How
    /// often an upstream answered, and how fast, does not.
    ///
    /// Equal is the whole [`Upstream`]: an address over another protocol, or through a proxy, is
    /// another upstream. Each hour of `old` goes to one upstream at most.
    #[must_use]
    pub fn with_last_hours(
        mut self,
        upstreams: &[Upstream],
        (old, before): (&Self, &[Upstream]),
    ) -> Self {
        let mut left: Vec<_> = before.iter().zip(&old.recent).map(Some).collect();
        for (recent, upstream) in self.recent.iter_mut().zip(upstreams) {
            let held = left
                .iter_mut()
                .find(|held| held.is_some_and(|(same, _)| same == upstream))
                .and_then(Option::take);
            if let Some((_, held)) = held {
                *recent = Arc::clone(held);
            }
        }
        self
    }

    /// How many upstreams this was built for.
    pub fn len(&self) -> usize {
        self.starts.len().saturating_sub(1)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Which upstream to ask first.
    ///
    /// An upstream with no samples is chosen before any comparison, because an
    /// upstream that is never chosen never gets samples and so could never be
    /// compared. Otherwise the fastest most of the time, and one of the others
    /// the rest of it.
    pub fn choose(&self, upstreams: &[Upstream]) -> usize {
        // Built for a different list than the one being asked about. That is a
        // caller's mistake rather than a state to reason about, and the first
        // upstream is the answer that cannot be wrong: it is the order the
        // operator gave.
        if upstreams.len() <= 1 || upstreams.len() != self.len() {
            return 0;
        }
        self.choose_among(&vec![true; self.len()]).index
    }

    /// [`Self::choose`] over the upstreams `open` holds true for, which are at least one, with the
    /// reason of the choice.
    fn choose_among(&self, open: &[bool]) -> Choice {
        let open_at = |index: usize| open.get(index).copied().unwrap_or(false);
        let candidates = (0..self.len()).filter(|index| open_at(*index)).count();
        let first_open = (0..self.len()).find(|index| open_at(*index)).unwrap_or(0);
        let only = Choice {
            index: first_open,
            reason: Reason::Only,
        };
        // No upstream is open: the caller asked about none, and the first is the answer that
        // cannot be wrong, with no turn spent.
        if candidates == 0 {
            return only;
        }

        // An upstream with no sample comes before any comparison, a lone open one included, so a
        // race sends it alone and it gets its sample. No counter moves.
        if let Some(unknown) =
            (0..self.len()).find(|index| open_at(*index) && self.smoothed(*index).is_none())
        {
            return Choice {
                index: unknown,
                reason: Reason::Unknown,
            };
        }

        if candidates == 1 {
            return only;
        }

        // Every open upstream has a sample by now, so a fastest exists.
        let Some(fastest) = self.fastest_among(open) else {
            return only;
        };
        let fastest_choice = Choice {
            index: fastest,
            reason: Reason::Fastest,
        };

        // A counter and not a random draw. The share is what matters, and a
        // counter gives exactly the share while a generator gives it on
        // average, which a test would then have to hedge against.
        let turn = self.choices.fetch_add(1, Ordering::Relaxed);
        #[allow(clippy::cast_possible_truncation)]
        let percent = (turn % 100) as u32;
        if percent < FASTEST_PERCENT {
            return fastest_choice;
        }

        // The rest, spread evenly over the upstreams that are not the fastest. An upstream at
        // rest takes no explore turn: that is the turn which cost a client a timeout.
        let others = candidates - 1;
        // A counter of the exploring turns, so they go round the losers one after another and
        // each gets a turn once in every `others` of them. The block number sent every explore of
        // a block to one loser, and the position inside a block reached ten losers at most.
        #[allow(clippy::cast_possible_truncation)]
        let nth = (self.explores.fetch_add(1, Ordering::Relaxed) % others as u64) as usize;
        (0..self.len())
            .filter(|index| *index != fastest && open_at(*index))
            .nth(nth)
            .map_or(fastest_choice, |index| Choice {
                index,
                reason: Reason::Explore,
            })
    }

    /// The order of the attempts of one resolution over `upstreams` at `now`, and the probe it
    /// sends first, or `None` where nothing may be asked.
    ///
    /// The upstreams that do not rest come first, the first of them by [`Self::choose`], and the
    /// ones at rest after them, so a resting upstream is still asked where the others failed the
    /// question. A suspect upstream does not rest, so it stays in the first group.
    ///
    /// Where `lease` is given, this call claims one probe: of a suspect upstream, or of one whose
    /// rest is over, the one that waited longest. The probe is the server's own question, which the
    /// resolution sends before the client's, and it is not in [`Order::upstreams`]. The probe goes
    /// out whatever is left of the deadline: its reply ends the rest, and only its silence for a
    /// whole timeout settles one. Where every upstream rests, the route sends that probe alone, one
    /// at a time, with no attempt after it in this order, and otherwise nothing: `None`.
    pub fn order(
        &self,
        upstreams: &[Upstream],
        now: Instant,
        lease: Option<Duration>,
    ) -> Option<Order> {
        let seen = (0..self.len()).map(|index| self.rest(index)).collect();
        self.order_seen(upstreams, now, lease, seen)
    }

    /// [`Self::order`] from the rests `seen`, read a moment before. Where the claim of a route at
    /// rest then finds every upstream moved, a reply that cleared a rest among them, the rests are
    /// read again rather than the question failed. Split out so a test can put the reply between
    /// the read and the claim.
    fn order_seen(
        &self,
        upstreams: &[Upstream],
        now: Instant,
        lease: Option<Duration>,
        mut seen: Vec<Rest>,
    ) -> Option<Order> {
        let count = upstreams.len();
        let rotation = |first: usize| (0..count).map(move |step| (first + step) % count.max(1));
        if count != self.len() || count == 0 {
            return Some(Order {
                upstreams: rotation(self.choose(upstreams)).collect(),
                probe: None,
                // A list of another length is a caller's mistake, and its first upstream is the
                // order the operator gave, not a sample.
                sampling: false,
            });
        }
        let at = self.seconds(now);
        // Once per upstream at most: each turn that finds nothing to claim follows a change of
        // some rest, and an upstream that was healthy at a read ends the loop.
        for _ in 0..=count {
            let open: Vec<bool> = seen.iter().map(|rest| rest.level() == 0).collect();
            let mut due: Vec<usize> = (0..count).filter(|index| seen[*index].due(at)).collect();
            due.sort_by_key(|index| seen[*index].until());

            if open.contains(&true) {
                let probe = lease.and_then(|lease| {
                    due.into_iter()
                        .find_map(|index| self.claim(index, now, lease))
                });
                let choice = self.choose_among(&open);
                let first = choice.index;
                let mut order: Vec<usize> = rotation(first).filter(|index| open[*index]).collect();
                order.extend(rotation(first).filter(|index| !open[*index]));
                return Some(Order {
                    upstreams: order,
                    probe,
                    sampling: choice.reason.samples(),
                });
            }

            let lease = lease?;
            if due.is_empty() {
                return None;
            }
            let held = self.lease_route(now, lease)?;
            if let Some(probe) = due
                .into_iter()
                .find_map(|index| self.claim(index, now, lease))
            {
                return Some(Order {
                    upstreams: Vec::new(),
                    probe: Some(probe.with_route(held)),
                    sampling: false,
                });
            }
            // Nothing was left to claim: the rests moved since they were read. The lease of the
            // route goes back, and the rests are read again.
            self.release_route(held);
            seen = (0..count).map(|index| self.rest(index)).collect();
        }
        None
    }

    /// Take the one probe of a route whose every upstream rests, for `lease` from `now`. Answers
    /// the lease taken, or `None` where another probe of the route is out.
    fn lease_route(&self, now: Instant, lease: Duration) -> Option<Lease> {
        let at = self.seconds(now);
        let until = at.saturating_add(lease_seconds(lease));
        self.probe_lease
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                (held <= at).then_some(until)
            })
            .ok()
            .map(|was| Lease { was, until })
    }

    /// Give back the lease `held`, which [`Self::lease_route`] took, where nobody took another.
    fn release_route(&self, held: Lease) {
        let _ = self.probe_lease.compare_exchange(
            held.until,
            held.was,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    /// Give back the claims of `probe`, a probe that was cancelled or could not be sent, so the
    /// next resolution sends it at once: the claim of its upstream, where the upstream still holds
    /// it, and then the lease of the route, where the probe took one. The level and the suspicion
    /// stay. Without this, a probe that the budget, the sockets or the deadline of one resolution
    /// kept from leaving held the route for a whole lease, and every other question of the route
    /// failed `resting` meanwhile.
    ///
    /// Where the upstream no longer holds the claim, nothing goes back. Two leases of the route
    /// taken in one second are the same two numbers, so a probe whose claim moved on would give
    /// back the lease of the probe after it.
    pub(crate) fn release(&self, probe: Probe) {
        let Some(cell) = self.rests.get(probe.upstream) else {
            return;
        };
        let freed = cell
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |bits| {
                Rest::from_bits(bits).released(probe).map(Rest::bits)
            })
            .is_ok();
        if let (true, Some(held)) = (freed, probe.route) {
            self.release_route(held);
        }
    }

    /// Record how long an answer took. `peer` is the peer that answered, and its `Display` is
    /// the label `upstream`: the socket address of the upstream as it was built, or the name and
    /// port of one that a proxy reaches by its name.
    ///
    /// A reply that failed the RFC 5452 checks is **not** a sample, because it says
    /// nothing about the upstream's speed; the caller does not offer one.
    pub fn record(
        &self,
        upstream: usize,
        address: usize,
        peer: &Destination,
        protocol: &'static str,
        rtt: Duration,
    ) {
        self.blend_in(upstream, address, rtt);
        // Both labels on one recording. Two places recording one metric name
        // with different label sets counted every query twice, which review of
        // the numbers on the wire made obvious.
        histogram!(
            telemetry::UPSTREAM_DURATION,
            "upstream" => peer.to_string(),
            "protocol" => protocol,
        )
        .record(rtt.as_secs_f64());
        self.count(upstream, Attempt::Answered(rtt), peer, protocol);
    }

    /// Record an attempt that produced no answer, at the value it is worth.
    ///
    /// A timeout, or a reply carrying a failure code. The average takes the sample the caller
    /// gives, which is the timeout: an upstream that never answers must look slow, and skipping
    /// the sample makes it look like one with no history, which `choose` prefers over every
    /// measured one.
    ///
    /// The histogram takes nothing, because there is no measurement to put in it. A REFUSED that
    /// arrived at once is not a ten second answer, so the difference between this counter and that
    /// histogram is the attempts nobody answered. Found by review, which saw the synthetic value
    /// going into the histogram and the documented difference always zero.
    pub fn record_unanswered(
        &self,
        upstream: usize,
        address: usize,
        peer: &Destination,
        protocol: &'static str,
        rtt: Duration,
    ) {
        self.blend_in(upstream, address, rtt);
        self.count(upstream, Attempt::Failed, peer, protocol);
    }

    /// Record an attempt that failed and takes no sample: a reply that the rules refuse, or a route
    /// that the transport does not take. Neither says how fast the upstream is, so the average takes
    /// no sample. Whether the upstream is there is read apart, by [`Self::heard`].
    pub(crate) fn record_failed(
        &self,
        upstream: usize,
        peer: &Destination,
        protocol: &'static str,
    ) {
        self.count(upstream, Attempt::Failed, peer, protocol);
    }

    /// Record an attempt that was dropped before its reply, because another one won the race. It
    /// did not fail, and nobody knows how long its reply takes, so the average takes no sample.
    pub(crate) fn record_dropped(
        &self,
        upstream: usize,
        peer: &Destination,
        protocol: &'static str,
    ) {
        self.count(upstream, Attempt::Dropped, peer, protocol);
    }

    /// One sample into one upstream's average.
    fn blend_in(&self, upstream: usize, address: usize, rtt: Duration) {
        let Some(cell) = self.cell(upstream, address) else {
            return;
        };
        #[allow(clippy::cast_possible_truncation)]
        let sample = u32::try_from(rtt.as_micros()).unwrap_or(u32::MAX).max(1);
        let _ = cell.try_update(Ordering::Relaxed, Ordering::Relaxed, |average| {
            Some(blend(average, sample, self.alpha))
        });
    }

    /// One attempt against one upstream, by how it ended. The one place that counts an attempt, in
    /// the last hour and in the metric. They are two updates, so a reader can see an attempt in one
    /// before it is in the other.
    fn count(&self, upstream: usize, attempt: Attempt, peer: &Destination, protocol: &'static str) {
        if let Some(recent) = self.recent.get(upstream) {
            recent.record(attempt, Instant::now());
        }
        counter!(
            telemetry::UPSTREAM_CHOSEN,
            "upstream" => peer.to_string(),
            "protocol" => protocol,
        )
        .increment(1);
    }

    /// What `upstream` did in the hour before `now`, or `None` where it is out of range. The probes
    /// of the server are not in it.
    pub fn last_hour(&self, upstream: usize, now: Instant) -> Option<Figures> {
        Some(self.recent.get(upstream)?.read(now))
    }

    /// Record what one attempt against `upstream`, at `peer` over `protocol`, heard, for its
    /// rest, at `now`. Answers the rest before and after.
    ///
    /// A reply of any kind ends the rest. Three silent attempts in a row make the upstream suspect,
    /// and only the server's own probe that holds the claim starts a rest or lengthens one. A probe
    /// of another upstream is no probe here. A suspicion, a rest that starts or lengthens, and the
    /// reply that ends one are each counted and logged once. At the longest rest, each probe that
    /// gets no answer is still counted, and logs at debug: an upstream that is gone for days wrote
    /// a warning every five minutes, which said nothing new after the first.
    pub fn heard(
        &self,
        upstream: usize,
        peer: &Destination,
        protocol: &'static str,
        heard: Heard,
        now: Instant,
    ) -> (Rest, Rest) {
        let Some(cell) = self.rests.get(upstream) else {
            return (Rest::default(), Rest::default());
        };
        let heard = match heard {
            Heard::Silence(Some(probe)) if probe.upstream != upstream => Heard::Silence(None),
            heard => heard,
        };
        let at = self.seconds(now);
        let before = cell
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |bits| {
                Some(Rest::from_bits(bits).after(heard, at).bits())
            })
            .unwrap_or_else(|bits| bits);
        let before = Rest::from_bits(before);
        let after = before.after(heard, at);
        let route = &*self.route;
        let seconds = after.until().saturating_sub(at);
        if before.settled_by(heard) {
            // Every failed probe is counted, the ones at the longest rest as well: a count that
            // stops at the cap says the upstream recovered when it did not.
            match (before.level(), before.longest(), after.longest()) {
                (0, _, _) => tracing::warn!(
                    route,
                    upstream = %peer,
                    protocol,
                    seconds,
                    "an upstream answered nothing, nor the server's own question, so it is asked \
                     after the others until its rest ends"
                ),
                (_, false, false) => tracing::warn!(
                    route,
                    upstream = %peer,
                    protocol,
                    seconds,
                    "the probe of an upstream at rest got no answer, so it rests again"
                ),
                (_, false, true) => tracing::warn!(
                    route,
                    upstream = %peer,
                    protocol,
                    seconds,
                    "the probe of an upstream at rest got no answer, so it rests the longest rest. \
                     It is probed at the end of each rest, and a probe with no answer logs at debug \
                     from now on"
                ),
                (_, true, _) => tracing::debug!(
                    route,
                    upstream = %peer,
                    protocol,
                    seconds,
                    "the probe of an upstream at its longest rest got no answer"
                ),
            }
            self.count_rest(telemetry::UPSTREAM_RESTS, peer, protocol);
        } else if after.suspect() && !before.suspect() {
            tracing::info!(
                route,
                upstream = %peer,
                protocol,
                "an upstream answered nothing three times in a row, so the server asks it a \
                 question of its own"
            );
            self.count_rest(telemetry::UPSTREAM_SUSPECTS, peer, protocol);
        } else if before.level() > 0 && after.level() == 0 {
            tracing::info!(route, upstream = %peer, protocol, "an upstream at rest answered again");
        }
        (before, after)
    }

    /// One more of `metric` for the upstream at `peer`, under the route.
    fn count_rest(&self, metric: &'static str, peer: &Destination, protocol: &'static str) {
        counter!(
            metric,
            "route" => self.route.to_string(),
            "upstream" => peer.to_string(),
            "protocol" => protocol,
        )
        .increment(1);
    }

    /// Whether `upstream` rests at `now`, the lease of a probe included.
    pub fn resting(&self, upstream: usize, now: Instant) -> bool {
        self.rest(upstream).resting(self.seconds(now))
    }

    /// Whether the order puts `upstream` after the healthy ones: from the start of a rest until a
    /// reply, so also between the end of a rest and the next probe.
    pub fn asked_last(&self, upstream: usize) -> bool {
        self.rest(upstream).level() > 0
    }

    /// Whether every one of `upstreams` rests at `now`, for a health built for that list. A route
    /// at rest sends nothing but its probe.
    pub fn every_upstream_rests(&self, upstreams: &[Upstream], now: Instant) -> bool {
        let at = self.seconds(now);
        upstreams.len() == self.len()
            && !upstreams.is_empty()
            && (0..self.len()).all(|index| self.rest(index).resting(at))
    }

    /// Whether three silent attempts in a row made `upstream` suspect, and no probe settled it yet.
    pub fn suspect(&self, upstream: usize) -> bool {
        self.rest(upstream).suspect()
    }

    /// Claim the probe of `upstream` at `now`, where it is suspect or its rest is over, and nobody
    /// probes it, for `lease`: the time its attempt may take. Its level stays, so a probe that is
    /// cancelled, or that sends nothing, settles nothing, and the next one claims it when the
    /// lease runs out.
    pub fn claim(&self, upstream: usize, now: Instant, lease: Duration) -> Option<Probe> {
        let mut seen = self.rests.get(upstream)?.load(Ordering::Relaxed);
        loop {
            match self.claim_step(upstream, seen, now, lease) {
                Ok(probe) => return probe,
                Err(current) => seen = current,
            }
        }
    }

    /// One compare-and-swap of a claim, from the word `seen`. `Err` carries the word another
    /// writer left, to try again from. Split from [`Self::claim`] so a test can run two claims in
    /// a fixed interleaving.
    fn claim_step(
        &self,
        upstream: usize,
        seen: u64,
        now: Instant,
        lease: Duration,
    ) -> Result<Option<Probe>, u64> {
        let Some(cell) = self.rests.get(upstream) else {
            return Ok(None);
        };
        let before = Rest::from_bits(seen);
        let Some(claimed) = before.claimed(self.seconds(now), lease_seconds(lease)) else {
            return Ok(None);
        };
        cell.compare_exchange(seen, claimed.bits(), Ordering::Relaxed, Ordering::Relaxed)
            .map(|_| Some(Probe::new(upstream, claimed.claim_number(), before.until())))
    }

    /// The rest of `upstream`, or a healthy one where it is out of range.
    pub(crate) fn rest(&self, upstream: usize) -> Rest {
        self.rests.get(upstream).map_or_else(Rest::default, |cell| {
            Rest::from_bits(cell.load(Ordering::Relaxed))
        })
    }

    /// Whole seconds from the start of this health to `now`.
    fn seconds(&self, now: Instant) -> u32 {
        u32::try_from(now.saturating_duration_since(self.base).as_secs()).unwrap_or(u32::MAX)
    }

    /// The smoothed round-trip time of an upstream, or `None` when none of its
    /// addresses has ever answered.
    ///
    /// The **best** of its addresses. One upstream holds several, which are
    /// separate machines that fail separately, and a retry moves to the next
    /// one; what an upstream is worth is therefore what its best address is
    /// worth, not what the first one happens to be.
    pub fn smoothed(&self, upstream: usize) -> Option<Duration> {
        let (start, end) = self.range(upstream)?;
        (start..end)
            .filter_map(
                |index| match self.latency.get(index)?.load(Ordering::Relaxed) {
                    0 => None,
                    micros => Some(Duration::from_micros(u64::from(micros))),
                },
            )
            .min()
    }

    /// The cell holding one address of one upstream.
    fn cell(&self, upstream: usize, address: usize) -> Option<&AtomicU32> {
        let (start, end) = self.range(upstream)?;
        let index = start + address;
        (index < end).then(|| self.latency.get(index))?
    }

    fn range(&self, upstream: usize) -> Option<(usize, usize)> {
        Some((*self.starts.get(upstream)?, *self.starts.get(upstream + 1)?))
    }

    #[cfg(test)]
    fn fastest(&self) -> Option<usize> {
        self.fastest_among(&vec![true; self.len()])
    }

    /// The fastest of the upstreams `open` holds true for.
    fn fastest_among(&self, open: &[bool]) -> Option<usize> {
        (0..self.len())
            .filter(|index| open.get(*index).copied().unwrap_or(false))
            .filter_map(|index| Some((index, self.smoothed(index)?)))
            .min_by_key(|(_, latency)| *latency)
            .map(|(index, _)| index)
    }
}

/// A lease of `lease` in whole seconds, rounded up, and one more, so a lease never ends while its
/// attempt still waits.
fn lease_seconds(lease: Duration) -> u32 {
    u32::try_from(lease.as_secs().saturating_add(2)).unwrap_or(u32::MAX)
}

/// One step of the exponentially weighted average.
///
/// `average + alpha * (sample - average)`, in integers. Old samples fade
/// geometrically rather than falling off the end of a window, which is the
/// behaviour wanted anyway, and it costs one word of state instead of a ring
/// buffer and a walk over it.
pub(crate) fn blend(average: u32, sample: u32, alpha: u64) -> u32 {
    if average == 0 {
        return sample;
    }
    let average = u64::from(average);
    let sample = u64::from(sample);
    // Rounded, not truncated. Truncating leaves an average of one microsecond
    // stuck at one for every sample up to four, because a fifth of the way from
    // 1 to 4 is 1.6 and the fraction is thrown away.
    let blended = (average * (100 - alpha) + sample * alpha + 50) / 100;
    u32::try_from(blended).unwrap_or(u32::MAX).max(1)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
