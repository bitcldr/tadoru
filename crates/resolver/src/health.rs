//! How fast each upstream has been answering, and which one to ask next.
//!
//! A configured list of upstreams is a list of equals until one of them is not.
//! Resolvers go slow before they go down, and a fixed order sends every query
//! to one taking 400 milliseconds while a healthy one sits idle. Round-robin is
//! no better: it spreads the damage evenly instead of avoiding it.
//!
//! The failure caching in `03-negative-caching.md` handles an upstream that is
//! plainly broken. This handles the commoner case, where an upstream still
//! answers but is now the slowest way to an answer.
//!
//! See `docs/02-forwarder-and-cache/05-latency-based-selection.md`.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use metrics::{counter, histogram};
use tadoru_core::Destination;
use tokio::time::Instant;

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
    /// before its sample (`11-console-parity/05-resolver-and-forwarders.md`, "The pair, and fresh
    /// samples"). Read from the [`Choice`] of the call that chose, never worked out again after it.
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
/// the reason of this one (review RACE-07).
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

        Self {
            latency: (0..total).map(|_| AtomicU32::new(0)).collect(),
            starts,
            choices: AtomicU64::new(0),
            explores: AtomicU64::new(0),
            alpha: DEFAULT_ALPHA_PERCENT,
            rests: (0..upstreams.len()).map(|_| AtomicU64::new(0)).collect(),
            probe_lease: AtomicU32::new(0),
            base: Instant::now(),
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
        // race sends it alone and it gets its sample (review ATH-5B-01). No counter moves.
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
        // a block to one loser, and the position inside a block reached ten losers at most
        // (`08-encrypted-transports/04-encrypted-forwarders.md`).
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
    /// whole timeout settles one (R-UFA-002). Where every upstream rests, the route sends that
    /// probe alone, one at a time, with no attempt after it in this order, and otherwise nothing:
    /// `None`.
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
    /// read again rather than the question failed (R-UF-006). Split out so a test can put the reply
    /// between the read and the claim.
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
    /// failed `resting` meanwhile (R-UF2-001).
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
        self.count(peer, protocol);
    }

    /// Record an attempt that produced no answer, at the value it is worth.
    ///
    /// A timeout, or a reply carrying a failure code. The average takes the sample the caller
    /// gives, which is the timeout: an upstream that never answers must look slow, and skipping
    /// the sample makes it look like one with no history, which `choose` prefers over every
    /// measured one.
    ///
    /// The histogram takes nothing, because there is no measurement to put in it. A REFUSED that
    /// arrived at once is not a ten second answer, and
    /// `02-forwarder-and-cache/05-latency-based-selection.md` reads the difference between this
    /// counter and that histogram as the attempts nobody answered. Found by review, which saw the
    /// synthetic value going into the histogram and the documented difference always zero.
    pub fn record_unanswered(
        &self,
        upstream: usize,
        address: usize,
        peer: &Destination,
        protocol: &'static str,
        rtt: Duration,
    ) {
        self.blend_in(upstream, address, rtt);
        self.count(peer, protocol);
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

    /// One attempt against one upstream, answered or not.
    pub(crate) fn count(&self, peer: &Destination, protocol: &'static str) {
        counter!(
            telemetry::UPSTREAM_CHOSEN,
            "upstream" => peer.to_string(),
            "protocol" => protocol,
        )
        .increment(1);
    }

    /// Record what one attempt against `upstream`, at `peer` over `protocol`, heard, for its
    /// rest, at `now`. Answers the rest before and after.
    ///
    /// A reply of any kind ends the rest. Three silent attempts in a row make the upstream suspect,
    /// and only the server's own probe that holds the claim starts a rest or lengthens one. A probe
    /// of another upstream is no probe here. A suspicion, a rest that starts or lengthens, and the
    /// reply that ends one are each counted and logged once, so an upstream at rest writes a line a
    /// minute at most.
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
            // stops at the cap says the upstream recovered when it did not (R-UFA-003).
            match before.level() {
                0 => tracing::warn!(
                    route,
                    upstream = %peer,
                    protocol,
                    seconds,
                    "an upstream answered nothing, nor the server's own question, so it is asked \
                     after the others until its rest ends"
                ),
                _ => tracing::warn!(
                    route,
                    upstream = %peer,
                    protocol,
                    seconds,
                    "the probe of an upstream at rest got no answer, so it rests again"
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
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    fn upstreams(count: u8) -> Vec<Upstream> {
        (0..count)
            .map(|n| Upstream::udp([SocketAddr::from((Ipv4Addr::new(192, 0, 2, n + 1), 53))]))
            .collect()
    }

    fn socket(n: u8) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::new(192, 0, 2, n + 1), 53))
    }

    fn address(n: u8) -> Destination {
        Destination::Address(socket(n))
    }

    /// The numbers in `05-latency-based-selection.md`, which the file states as
    /// the behaviour of an alpha of 0.2 rather than assuming it.
    #[test]
    fn one_sample_moves_the_average_a_long_way() {
        assert_eq!(
            blend(20_000, 200_000, DEFAULT_ALPHA_PERCENT),
            56_000,
            "20 ms then a 200 ms answer"
        );
        assert_eq!(
            blend(1_000, 2_000_000, DEFAULT_ALPHA_PERCENT),
            400_800,
            "1 ms then a 2 s timeout"
        );
    }

    #[test]
    fn the_first_sample_is_the_average() {
        assert_eq!(blend(0, 1_234, DEFAULT_ALPHA_PERCENT), 1_234);
    }

    /// An upstream that has never answered is chosen before any comparison,
    /// because one that is never chosen never gets a sample and so could never
    /// be compared.
    #[test]
    fn an_upstream_with_no_history_is_tried() {
        let health = UpstreamHealth::new(&upstreams(3));
        let list = upstreams(3);

        assert_eq!(health.choose(&list), 0);
        health.record(0, 0, &address(0), "udp", Duration::from_millis(1));
        assert_eq!(health.choose(&list), 1, "the next one nobody has tried");
        health.record(1, 0, &address(1), "udp", Duration::from_millis(1));
        assert_eq!(health.choose(&list), 2);
    }

    /// The fastest gets most of the queries, and the others get the rest. All
    /// of them would be the bug: an upstream that receives nothing produces no
    /// samples, and its average freezes.
    #[test]
    fn the_fastest_gets_most_and_the_others_get_some() {
        let list = upstreams(2);
        let health = UpstreamHealth::new(&list);
        health.record(0, 0, &address(0), "udp", Duration::from_millis(1));
        health.record(1, 0, &address(1), "udp", Duration::from_millis(200));

        let mut chosen = [0usize; 2];
        for _ in 0..1_000 {
            chosen[health.choose(&list)] += 1;
        }

        assert_eq!(chosen[0], 900, "the fastest takes ninety percent");
        assert_eq!(chosen[1], 100, "and the slower one keeps being sampled");
    }

    /// Choosing is a decision with a share attached, so one query spends one
    /// turn of it. Asking twice per query would halve the share the policy
    /// says it gives.
    #[test]
    fn one_choice_spends_one_turn() {
        let list = upstreams(2);
        let health = UpstreamHealth::new(&list);
        health.record(0, 0, &address(0), "udp", Duration::from_millis(1));
        health.record(1, 0, &address(1), "udp", Duration::from_millis(200));

        // Ninety of the first hundred turns go to the fastest, so the
        // hundredth call is the first that does not.
        for turn in 0..90 {
            assert_eq!(health.choose(&list), 0, "turn {turn}");
        }
        assert_eq!(health.choose(&list), 1, "the ninety-first turn explores");
    }

    /// With three upstreams the exploring share is split evenly over the two
    /// that are not the fastest, rather than all of it going to one.
    #[test]
    fn the_exploring_share_is_split_over_the_others() {
        let list = upstreams(3);
        let health = UpstreamHealth::new(&list);
        health.record(0, 0, &address(0), "udp", Duration::from_millis(1));
        health.record(1, 0, &address(1), "udp", Duration::from_millis(200));
        health.record(2, 0, &address(2), "udp", Duration::from_millis(300));

        let mut chosen = [0usize; 3];
        for _ in 0..1_000 {
            chosen[health.choose(&list)] += 1;
        }

        assert_eq!(chosen[0], 900);
        assert_eq!(chosen[1], 50, "half of the exploring share");
        assert_eq!(chosen[2], 50, "and the other half");
    }

    /// One upstream holds several addresses, which are separate machines that
    /// fail separately. Measuring them together would let a dead alternate hide
    /// behind a healthy primary, or the reverse.
    #[test]
    fn each_address_of_an_upstream_is_measured_on_its_own() {
        let pair = vec![Upstream::udp([socket(0), socket(1)])];
        let health = UpstreamHealth::new(&pair);

        health.record(0, 0, &address(0), "udp", Duration::from_secs(2));
        assert_eq!(health.smoothed(0), Some(Duration::from_secs(2)));

        // The second address answers quickly, and the upstream is worth what
        // its best address is worth, because a retry moves to that one.
        health.record(0, 1, &address(1), "udp", Duration::from_millis(5));
        assert_eq!(health.smoothed(0), Some(Duration::from_millis(5)));
    }

    /// An average that truncates cannot rise by less than a whole unit, so a
    /// small average stays where it is however slow the samples become.
    #[test]
    fn a_small_average_can_still_rise() {
        assert_eq!(
            blend(1, 4, DEFAULT_ALPHA_PERCENT),
            2,
            "a fifth of the way from 1 to 4 is 1.6"
        );
        assert_eq!(
            blend(1, 2, DEFAULT_ALPHA_PERCENT),
            1,
            "and a fifth of the way to 2 is 1.2"
        );
    }

    /// A configured alpha is the alpha the recording path uses.
    ///
    /// Recorded through `UpstreamHealth`, not by calling `blend` directly: the
    /// point is that `record` reads `self.alpha` rather than the default, and a
    /// test of `blend` alone passes when it does not.
    #[test]
    fn the_configured_alpha_is_what_records_a_sample() {
        let list = upstreams(1);

        // Two averages built from the same two samples, differing only in alpha.
        let slow = UpstreamHealth::new(&list).with_alpha(1);
        let fast = UpstreamHealth::new(&list).with_alpha(100);
        for health in [&slow, &fast] {
            health.record(0, 0, &address(0), "udp", Duration::from_millis(20));
            health.record(0, 0, &address(0), "udp", Duration::from_millis(200));
        }

        // Alpha 100 forgets everything but the last sample. Alpha 1 barely moves.
        assert_eq!(fast.smoothed(0), Some(Duration::from_millis(200)));
        let slow = slow.smoothed(0).expect("a sample was recorded");
        assert!(
            slow < Duration::from_millis(23),
            "alpha 1 moved the average to {slow:?}, which is the default's work"
        );

        // And the default sits between them, so neither above is the default.
        let plain = UpstreamHealth::new(&list);
        plain.record(0, 0, &address(0), "udp", Duration::from_millis(20));
        plain.record(0, 0, &address(0), "udp", Duration::from_millis(200));
        let plain = plain.smoothed(0).expect("a sample was recorded");
        assert!(
            slow < plain && plain < Duration::from_millis(200),
            "{plain:?}"
        );
    }

    /// Out of range is clamped rather than obeyed. Zero would freeze an average
    /// at its first sample forever, and above 100 it would overshoot.
    #[test]
    fn an_alpha_outside_its_range_is_clamped() {
        let list = upstreams(1);

        let zero = UpstreamHealth::new(&list).with_alpha(0);
        zero.record(0, 0, &address(0), "udp", Duration::from_millis(20));
        zero.record(0, 0, &address(0), "udp", Duration::from_millis(200));
        assert!(
            zero.smoothed(0).expect("a sample") > Duration::from_millis(20),
            "alpha zero froze the average at its first sample"
        );

        let huge = UpstreamHealth::new(&list).with_alpha(9999);
        huge.record(0, 0, &address(0), "udp", Duration::from_millis(20));
        huge.record(0, 0, &address(0), "udp", Duration::from_millis(200));
        assert_eq!(
            huge.smoothed(0),
            Some(Duration::from_millis(200)),
            "a large alpha overshot instead of clamping to 100"
        );
    }

    /// The exploring turns of one block are spread over the losers. Sending
    /// them all to one meant that with four upstreams two of them waited a
    /// hundred queries for a sample.
    #[test]
    fn one_block_of_exploring_reaches_every_loser() {
        let list = upstreams(4);
        let health = UpstreamHealth::new(&list);
        health.record(0, 0, &address(0), "udp", Duration::from_millis(1));
        for n in 1..4u8 {
            health.record(
                usize::from(n),
                0,
                &address(n),
                "udp",
                Duration::from_millis(100),
            );
        }

        let mut chosen = [0usize; 4];
        // One block of a hundred, which holds ten exploring turns.
        for _ in 0..100 {
            chosen[health.choose(&list)] += 1;
        }

        assert_eq!(chosen[0], 90);
        for (n, count) in chosen.iter().enumerate().skip(1) {
            assert!(*count > 0, "upstream {n} got nothing in a whole block");
        }
    }

    /// With sixteen measured upstreams, each of the fifteen that are not the fastest gets a turn,
    /// and so a fresh sample, within fifteen exploring turns.
    #[test]
    fn every_one_of_fifteen_losers_gets_a_turn() {
        let list = upstreams(16);
        let health = UpstreamHealth::new(&list);
        health.record(0, 0, &address(0), "udp", Duration::from_millis(1));
        for n in 1..16u8 {
            health.record(
                usize::from(n),
                0,
                &address(n),
                "udp",
                Duration::from_millis(100),
            );
        }
        let mut chosen = [0usize; 16];
        // Two blocks of a hundred hold twenty exploring turns.
        for _ in 0..200 {
            chosen[health.choose(&list)] += 1;
        }
        for (n, count) in chosen.iter().enumerate().skip(1) {
            assert!(*count > 0, "upstream {n} never got a turn");
        }
    }

    /// A starved upstream that turns fast gets its turn, and its fresh samples win it first place.
    #[test]
    fn a_starved_upstream_that_turns_fast_wins_first_place() {
        let list = upstreams(16);
        let health = UpstreamHealth::new(&list);
        health.record(0, 0, &address(0), "udp", Duration::from_millis(50));
        for n in 1..16u8 {
            health.record(
                usize::from(n),
                0,
                &address(n),
                "udp",
                Duration::from_secs(2),
            );
        }
        // Upstream 15 now answers in a millisecond, each time it is asked. It gets one turn in
        // every 150 choices, and about seventeen samples bring its average below the 50 of the
        // fastest.
        for _ in 0..3000 {
            let chosen = health.choose(&list);
            let rtt = match chosen {
                15 => Duration::from_millis(1),
                0 => Duration::from_millis(50),
                _ => Duration::from_secs(2),
            };
            let n = u8::try_from(chosen).unwrap();
            health.record(chosen, 0, &address(n), "udp", rtt);
        }
        assert_eq!(health.fastest(), Some(15));
    }

    /// A timeout is a sample at the timeout value. Skipping it would leave an
    /// upstream that never answers looking like one with no history, which is
    /// the one thing that gets chosen first.
    #[test]
    fn a_timeout_counts_against_an_upstream() {
        let list = upstreams(2);
        let health = UpstreamHealth::new(&list);
        health.record(0, 0, &address(0), "udp", Duration::from_millis(20));
        health.record(1, 0, &address(1), "udp", Duration::from_secs(2));

        assert_eq!(health.fastest(), Some(0));
        assert!(health.smoothed(1).unwrap() > Duration::from_secs(1));
    }

    /// The average is the point: one slow answer from a healthy resolver is
    /// normal and must not hand its place to a slower one for good.
    #[test]
    fn one_slow_answer_does_not_settle_the_matter() {
        let list = upstreams(2);
        let health = UpstreamHealth::new(&list);
        for _ in 0..20 {
            health.record(0, 0, &address(0), "udp", Duration::from_millis(10));
        }
        health.record(1, 0, &address(1), "udp", Duration::from_millis(50));

        // One 200 millisecond answer takes the fast one to 48 milliseconds,
        // which is still ahead of 50.
        health.record(0, 0, &address(0), "udp", Duration::from_millis(200));
        assert_eq!(health.fastest(), Some(0), "one slow answer lost its place");
    }

    /// Recovery, in the number of samples the constants say it takes. The file
    /// works this out as 21 samples for an upstream returning from 2 seconds
    /// against a 20 millisecond incumbent.
    #[test]
    fn a_recovered_upstream_takes_its_place_back() {
        let list = upstreams(2);
        let health = UpstreamHealth::new(&list);
        health.record(0, 0, &address(0), "udp", Duration::from_millis(20));
        health.record(1, 0, &address(1), "udp", Duration::from_secs(2));
        assert_eq!(health.fastest(), Some(0));

        let mut samples = 0;
        while health.fastest() != Some(1) {
            health.record(1, 0, &address(1), "udp", Duration::from_millis(1));
            samples += 1;
            assert!(samples < 100, "recovery took more than the policy allows");
        }
        assert_eq!(samples, 21, "the number the file works out from alpha");
    }

    /// `now`, `seconds` after the start of `health`.
    fn at(health: &UpstreamHealth, seconds: u64) -> Instant {
        health.base + Duration::from_secs(seconds)
    }

    /// Two claims that read one word, in a fixed interleaving: the first swap wins, the second
    /// finds the word moved, and from the word it finds there is nothing left to claim. So two
    /// resolutions never probe one upstream at once. Break: write the claim with a store rather
    /// than a compare-and-swap, and the second claim wins too.
    #[test]
    fn two_claims_from_one_word_give_one_probe() {
        let list = upstreams(1);
        let health = UpstreamHealth::new(&list);
        for _ in 0..3 {
            health.heard(0, &address(0), "udp", Heard::Silence(None), at(&health, 0));
        }
        let now = at(&health, 60);
        let lease = Duration::from_secs(2);
        let seen = health.rests[0].load(Ordering::Relaxed);

        let first = health.claim_step(0, seen, now, lease);
        assert!(matches!(first, Ok(Some(_))), "{first:?}");
        let second = health.claim_step(0, seen, now, lease);
        let Err(current) = second else {
            panic!("the second claim won from an old word: {second:?}");
        };
        assert_eq!(health.claim_step(0, current, now, lease), Ok(None));
        assert_eq!(health.claim(0, now, lease), None, "the probe is out");
    }

    /// The rest belongs to the upstream it was heard of, and a probe of another upstream is no
    /// probe of this one. Break: skip the check of the probe's upstream, and the other one rests.
    #[test]
    fn a_rest_is_the_upstream_s_own() {
        let list = upstreams(2);
        let health = UpstreamHealth::new(&list);
        for upstream in [0, 1] {
            for _ in 0..3 {
                health.heard(
                    upstream,
                    &address(0),
                    "udp",
                    Heard::Silence(None),
                    at(&health, 0),
                );
            }
        }
        assert!(health.suspect(0) && health.suspect(1));
        assert!(
            !health.resting(0, at(&health, 0)),
            "a suspect does not rest"
        );

        let lease = Duration::from_secs(2);
        let probe = health.claim(0, at(&health, 0), lease).expect("a suspect");
        assert_eq!(
            health.claim(1, at(&health, 0), lease).map(|p| p.upstream),
            Some(1)
        );
        let (_, other) = health.heard(
            1,
            &address(1),
            "udp",
            Heard::Silence(Some(probe)),
            at(&health, 1),
        );
        assert_eq!(other.level(), 0, "not this upstream's probe");
        let (_, own) = health.heard(
            0,
            &address(0),
            "udp",
            Heard::Silence(Some(probe)),
            at(&health, 1),
        );
        assert_eq!(own.level(), 1, "its own failed probe");
        assert!(health.resting(0, at(&health, 60)) && !health.resting(0, at(&health, 61)));
        health.heard(0, &address(0), "udp", Heard::Reply, at(&health, 62));
        assert!(
            !health.suspect(0) && !health.resting(0, at(&health, 62)),
            "a reply ends it"
        );
        assert!(
            !health.resting(5, at(&health, 0)),
            "out of range is healthy"
        );
    }

    /// Three silences for `upstream` at `seconds`, which make it suspect.
    fn suspected(health: &UpstreamHealth, upstream: usize, seconds: u64) {
        for _ in 0..3 {
            health.heard(
                upstream,
                &address(0),
                "udp",
                Heard::Silence(None),
                at(health, seconds),
            );
        }
    }

    /// A suspect `upstream` whose probe got no answer at `seconds`, so it rests 60 seconds.
    fn rested(health: &UpstreamHealth, upstream: usize, seconds: u64) {
        suspected(health, upstream, seconds);
        let probe = health.claim(upstream, at(health, seconds), Duration::from_secs(2));
        assert!(probe.is_some(), "a suspect is due its probe");
        health.heard(
            upstream,
            &address(0),
            "udp",
            Heard::Silence(probe),
            at(health, seconds),
        );
    }

    const LEASE: Option<Duration> = Some(Duration::from_secs(2));

    /// The upstreams at rest go after the others, and the first of the others is the fastest of
    /// them. Break: give `choose_among` every upstream, and the resting one leads.
    #[test]
    fn the_upstreams_at_rest_go_after_the_others() {
        let list = upstreams(3);
        let health = UpstreamHealth::new(&list);
        for (n, millis) in [(0u8, 1), (1, 5), (2, 9)] {
            health.record(
                usize::from(n),
                0,
                &address(n),
                "udp",
                Duration::from_millis(millis),
            );
        }
        let order = |health: &UpstreamHealth| health.order(&list, at(health, 1), LEASE).unwrap();
        assert_eq!(order(&health).upstreams, [0, 1, 2], "the control");
        rested(&health, 0, 1);
        let rest = order(&health);
        assert_eq!(rest.upstreams, [1, 2, 0]);
        assert_eq!(rest.probe, None, "the rest is not over");
    }

    /// An upstream at rest takes no explore turn: that turn is the one that cost a client a
    /// timeout. Break: explore over every upstream, and the resting one gets 50.
    #[test]
    fn the_explore_share_skips_an_upstream_at_rest() {
        let list = upstreams(3);
        let health = UpstreamHealth::new(&list);
        for (n, millis) in [(0u8, 1), (1, 200), (2, 300)] {
            health.record(
                usize::from(n),
                0,
                &address(n),
                "udp",
                Duration::from_millis(millis),
            );
        }
        rested(&health, 2, 0);
        let mut first = [0usize; 3];
        for _ in 0..1_000 {
            first[health
                .order(&list, at(&health, 1), LEASE)
                .unwrap()
                .upstreams[0]] += 1;
        }
        assert_eq!(first, [900, 100, 0]);
    }

    /// A route of one upstream at rest sends nothing until the rest is over, and then one probe
    /// alone. A call that may not claim one sends nothing. Break: give the rotation where every
    /// upstream rests, and the first call asks.
    #[test]
    fn one_upstream_at_rest_sends_nothing_until_its_probe() {
        let list = upstreams(1);
        let health = UpstreamHealth::new(&list);
        rested(&health, 0, 0);
        assert_eq!(health.order(&list, at(&health, 10), LEASE), None, "at rest");
        assert_eq!(health.order(&list, at(&health, 61), None), None, "no claim");
        let probe = health
            .order(&list, at(&health, 61), LEASE)
            .expect("the probe");
        assert_eq!(probe.upstreams, Vec::<usize>::new(), "the probe alone");
        assert_eq!(probe.probe.map(|probe| probe.upstream), Some(0));
        assert_eq!(
            health.order(&list, at(&health, 61), LEASE),
            None,
            "it is out"
        );
    }

    /// A route whose every upstream rests sends one probe at a time, not one per upstream.
    /// Break: take the lease of the route with a store, and the second call probes the other.
    #[test]
    fn a_route_at_rest_sends_one_probe_at_a_time() {
        let list = upstreams(2);
        let health = UpstreamHealth::new(&list);
        rested(&health, 0, 0);
        rested(&health, 1, 0);
        assert!(
            health.order(&list, at(&health, 61), LEASE).is_some(),
            "one probe"
        );
        assert_eq!(
            health.order(&list, at(&health, 61), LEASE),
            None,
            "and no second"
        );
        assert!(
            health.order(&list, at(&health, 65), LEASE).is_some(),
            "the lease ran out"
        );
    }

    /// A probe given back frees its upstream and the lease of its route, so the next order of a
    /// route at rest claims the probe again. A second give-back of the same probe, after another
    /// resolution claimed it again, frees nothing, the lease of the route included (R-UF2-001).
    /// Break: skip the lease of the route in `release`, and the next order finds the probe out.
    /// Break: give the lease of the route back whether or not the claim went back, and the stale
    /// give-back frees the lease of the new probe.
    #[test]
    fn a_probe_given_back_frees_its_upstream_and_its_route() {
        let list = upstreams(2);
        let health = UpstreamHealth::new(&list);
        rested(&health, 0, 0);
        rested(&health, 1, 0);
        let now = at(&health, 61);
        let first = health
            .order(&list, now, LEASE)
            .and_then(|order| order.probe)
            .expect("the probe");
        assert_eq!(health.order(&list, now, LEASE), None, "it is out");
        health.release(first);
        let second = health
            .order(&list, now, LEASE)
            .and_then(|order| order.probe)
            .expect("given back, it goes again");
        assert_eq!(
            second.upstream, first.upstream,
            "the one that waited longest"
        );
        health.release(first);
        assert!(
            health.resting(second.upstream, now),
            "the stale give-back left the new claim"
        );
        assert_eq!(
            health.order(&list, now, LEASE),
            None,
            "and the route's lease"
        );
    }

    /// A suspect upstream stays in the order and gets its probe claimed once. So does one whose
    /// rest is over, which goes after the others. Break: claim no probe of a suspect, and the
    /// first order carries none.
    #[test]
    fn a_suspect_or_a_rest_that_is_over_gets_one_probe() {
        let list = upstreams(2);
        let health = UpstreamHealth::new(&list);
        suspected(&health, 0, 0);
        let first = health.order(&list, at(&health, 0), LEASE).unwrap();
        assert_eq!(first.probe.map(|probe| probe.upstream), Some(0));
        assert_eq!(first.upstreams, [0, 1], "a suspect does not rest");
        assert_eq!(
            health.order(&list, at(&health, 0), LEASE).unwrap().probe,
            None,
            "out"
        );

        let health = UpstreamHealth::new(&list);
        rested(&health, 0, 0);
        let due = health.order(&list, at(&health, 61), LEASE).unwrap();
        assert_eq!(
            (due.upstreams, due.probe.map(|probe| probe.upstream)),
            (vec![1, 0], Some(0))
        );
    }

    /// A reply that clears the only rest between the read of the rests and the claim leaves the
    /// claim with nothing to take. The order reads the rests again, and the upstream answers the
    /// question. Break: give up where the claim finds nothing, and the question fails `resting`.
    #[test]
    fn a_reply_between_the_read_and_the_claim_fails_no_question() {
        let list = upstreams(1);
        let health = UpstreamHealth::new(&list);
        rested(&health, 0, 0);
        let now = at(&health, 61);
        let seen = vec![health.rest(0)];
        health.heard(0, &address(0), "udp", Heard::Reply, now);
        let order = health
            .order_seen(&list, now, LEASE, seen)
            .expect("an order");
        assert_eq!((order.upstreams, order.probe), (vec![0], None));
    }

    /// A suspicion, the rest its probe starts and every failed probe after it are counted once
    /// each, under the route, the address and the protocol, the probes at the longest rest
    /// included. The silences of a live rest are not. Break: count a probe only where the level
    /// grows, and the probe at the cap is not counted: 4 rests, not 5.
    #[test]
    fn a_rest_is_counted_under_its_route() {
        let list = upstreams(1);
        let health = UpstreamHealth::new(&list).with_route("home.lan.");
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let lease = Duration::from_secs(2);
        metrics::with_local_recorder(&recorder, || {
            for _ in 0..8 {
                health.heard(0, &address(0), "udp", Heard::Silence(None), at(&health, 0));
            }
            let mut now = 0;
            for _ in 0..5 {
                let probe = health.claim(0, at(&health, now), lease);
                assert!(probe.is_some(), "due at {now}");
                health.heard(
                    0,
                    &address(0),
                    "udp",
                    Heard::Silence(probe),
                    at(&health, now),
                );
                now += 300;
            }
        });
        let rendered = handle.render();
        // Sorted, because the recorder renders its series in no fixed order.
        let mut series: Vec<&str> = rendered
            .lines()
            .filter(|line| line.starts_with("dns_upstream_"))
            .collect();
        series.sort_unstable();
        let labels = "{route=\"home.lan.\",upstream=\"192.0.2.1:53\",protocol=\"udp\"}";
        assert_eq!(
            series,
            [
                format!("dns_upstream_rests_total{labels} 5"),
                format!("dns_upstream_suspects_total{labels} 1"),
            ]
        );
    }

    #[test]
    fn one_upstream_is_always_the_choice() {
        let list = upstreams(1);
        let health = UpstreamHealth::new(&list);
        assert_eq!(health.choose(&list), 0);
        health.record(0, 0, &address(0), "udp", Duration::from_secs(5));
        assert_eq!(health.choose(&list), 0, "there is nowhere else to go");
    }

    /// Each choice carries the branch that made it (review RACE-07). Two upstreams with samples,
    /// the second the fastest: over 100 turns from a counter at 0, the first 90 are `Fastest` on
    /// it and the last 10 are `Explore` on the other. One upstream open is `Only`, and an open
    /// upstream with no sample is `Unknown`, ahead of any comparison. Break: read the counter again
    /// after the choice to name the reason, and turn 89 reads 90 and says `Explore` of the fastest.
    #[test]
    fn each_choice_carries_the_branch_that_made_it() {
        let list = upstreams(3);
        let health = UpstreamHealth::new(&list);
        health.record(0, 0, &address(0), "udp", Duration::from_millis(30));
        health.record(1, 0, &address(1), "udp", Duration::from_millis(10));
        let both = [true, true, false];
        let choices: Vec<Choice> = (0..100).map(|_| health.choose_among(&both)).collect();
        let fastest = Choice {
            index: 1,
            reason: Reason::Fastest,
        };
        let explore = Choice {
            index: 0,
            reason: Reason::Explore,
        };
        assert_eq!(choices[..90], [fastest; 90]);
        assert_eq!(choices[90..], [explore; 10]);
        assert_eq!(
            health.choose_among(&[false, true, false]),
            Choice {
                index: 1,
                reason: Reason::Only
            }
        );
        assert_eq!(
            health.choose_among(&[true, true, true]),
            Choice {
                index: 2,
                reason: Reason::Unknown
            }
        );
    }

    /// Choices made at once on several threads each name their own branch: a `Fastest` choice is
    /// the fastest upstream, an `Explore` one is not, and the counter gives the shares exactly,
    /// 900 and 100 of 1000. Break: name the reason from a second read of the counter, and a
    /// choice of the fastest is named `Explore` where another thread moved the counter between.
    #[test]
    fn choices_at_once_each_name_their_own_branch() {
        let list = upstreams(3);
        let health = UpstreamHealth::new(&list);
        for (n, millis) in [(0u8, 10), (1, 20), (2, 30)] {
            health.record(
                usize::from(n),
                0,
                &address(n),
                "udp",
                Duration::from_millis(millis),
            );
        }
        let open = [true; 3];
        let choices: Vec<Choice> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        (0..250)
                            .map(|_| health.choose_among(&open))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            threads
                .into_iter()
                .flat_map(|thread| thread.join().unwrap())
                .collect()
        });
        let mut shares = [0usize; 2];
        for choice in choices {
            match choice.reason {
                Reason::Fastest => {
                    assert_eq!(choice.index, 0, "{choice:?}");
                    shares[0] += 1;
                }
                Reason::Explore => {
                    assert_ne!(choice.index, 0, "{choice:?}");
                    shares[1] += 1;
                }
                other => panic!("no such branch here: {other:?}"),
            }
        }
        assert_eq!(shares, [900, 100]);
    }

    /// An order says it samples where its first upstream was chosen to take a sample, and each
    /// order says it of its own choice: the one that claims a probe, and the one read again after
    /// the probe, as `Schedule::start` reads it. Upstream 0 rests and is due its probe, 1 is the
    /// fastest of the other two. At the turn of the counter 89, the order claims the probe of 0
    /// and leads with 1, no sample. The order read after it is turn 90, a turn of exploration,
    /// and leads with 2, a sample. A route with an upstream with no sample samples too, and the
    /// same route with every sample does not at turn 0. Break: set `sampling` to false in
    /// `order_seen`.
    #[test]
    fn an_order_samples_where_its_own_choice_did() {
        let list = upstreams(3);
        let health = UpstreamHealth::new(&list);
        for (n, millis) in [(1u8, 10), (2, 30)] {
            health.record(
                usize::from(n),
                0,
                &address(n),
                "udp",
                Duration::from_millis(millis),
            );
        }
        rested(&health, 0, 0);
        health.choices.store(89, Ordering::Relaxed);
        let claimed = health.order(&list, at(&health, 61), LEASE).unwrap();
        assert_eq!(claimed.probe.map(|probe| probe.upstream), Some(0));
        assert_eq!((claimed.upstreams[0], claimed.sampling), (1, false));
        let after = health.order(&list, at(&health, 61), None).unwrap();
        assert_eq!(after.probe, None);
        assert_eq!((after.upstreams[0], after.sampling), (2, true));

        let list = upstreams(2);
        let health = UpstreamHealth::new(&list);
        health.record(0, 0, &address(0), "udp", Duration::from_millis(10));
        let unknown = health.order(&list, at(&health, 1), None).unwrap();
        assert_eq!((unknown.upstreams[0], unknown.sampling), (1, true));
        health.record(1, 0, &address(1), "udp", Duration::from_millis(30));
        let known = health.order(&list, at(&health, 1), None).unwrap();
        assert_eq!((known.upstreams[0], known.sampling), (0, false));
    }

    /// A lone open upstream with no sample is `Unknown`, not `Only`, so its order samples and a
    /// race sends it alone (review ATH-5B-01). No counter moves. Break: return `Only` for one open
    /// upstream before the check of a sample, as the first version did.
    #[test]
    fn a_lone_open_upstream_with_no_sample_is_a_sample() {
        let list = upstreams(3);
        let health = UpstreamHealth::new(&list);
        assert_eq!(
            health.choose_among(&[true, false, false]),
            Choice {
                index: 0,
                reason: Reason::Unknown
            }
        );
        rested(&health, 1, 0);
        rested(&health, 2, 0);
        let order = health.order(&list, at(&health, 1), None).unwrap();
        assert_eq!((order.upstreams, order.sampling), (vec![0, 1, 2], true));
        assert_eq!(health.choices.load(Ordering::Relaxed), 0);
    }

    /// The order and its `sampling` for every pattern of rests over three upstreams, at the turns
    /// 0, 89, 90, 99 and 100 of the counter, and how far each order moves the two counters, all
    /// against literals (review ATH-5B-02). The averages are 10, 20 and 30 ms, so the first open
    /// upstream by speed is the fastest. A turn of exploration takes the first open upstream that
    /// is not the fastest, because `explores` starts at 0. Where one upstream is open, nothing is
    /// compared and no counter moves. Where all three rest, no order may be asked. The last rows
    /// give upstream 2 no sample: it leads the order, alone open or not, and no counter moves.
    /// Break: move the `fetch_add` of `choices` above the check of a sample, and the counters of
    /// the rows of one open upstream and of no sample move.
    #[test]
    fn every_pattern_of_rests_gives_its_order_and_moves_its_counters() {
        // The order, whether it samples, and the moves of `choices` and `explores`.
        type Expected = Option<(Vec<usize>, bool, (u64, u64))>;
        let fastest = |order: Vec<usize>| Some((order, false, (1, 0)));
        let explore = |order: Vec<usize>| Some((order, true, (1, 1)));
        let only = |order: Vec<usize>| Some((order, false, (0, 0)));
        let unknown = |order: Vec<usize>| Some((order, true, (0, 0)));
        // Each row: the upstreams at rest, whether 2 has a sample, and the order at a turn of the
        // fastest (0, 89, 100) and at a turn of exploration (90, 99).
        let rows: Vec<(Vec<usize>, bool, Expected, Expected)> = vec![
            (vec![], true, fastest(vec![0, 1, 2]), explore(vec![1, 2, 0])),
            (
                vec![0],
                true,
                fastest(vec![1, 2, 0]),
                explore(vec![2, 1, 0]),
            ),
            (
                vec![1],
                true,
                fastest(vec![0, 2, 1]),
                explore(vec![2, 0, 1]),
            ),
            (
                vec![2],
                true,
                fastest(vec![0, 1, 2]),
                explore(vec![1, 0, 2]),
            ),
            (vec![0, 1], true, only(vec![2, 0, 1]), only(vec![2, 0, 1])),
            (vec![0, 2], true, only(vec![1, 2, 0]), only(vec![1, 2, 0])),
            (vec![1, 2], true, only(vec![0, 1, 2]), only(vec![0, 1, 2])),
            (vec![0, 1, 2], true, None, None),
            (
                vec![],
                false,
                unknown(vec![2, 0, 1]),
                unknown(vec![2, 0, 1]),
            ),
            (
                vec![0, 1],
                false,
                unknown(vec![2, 0, 1]),
                unknown(vec![2, 0, 1]),
            ),
            (
                vec![1],
                false,
                unknown(vec![2, 0, 1]),
                unknown(vec![2, 0, 1]),
            ),
        ];
        let list = upstreams(3);
        for (resting, sampled, at_fastest, at_explore) in rows {
            for turn in [0u64, 89, 90, 99, 100] {
                let health = UpstreamHealth::new(&list);
                health.record(0, 0, &address(0), "udp", Duration::from_millis(10));
                health.record(1, 0, &address(1), "udp", Duration::from_millis(20));
                if sampled {
                    health.record(2, 0, &address(2), "udp", Duration::from_millis(30));
                }
                for upstream in &resting {
                    rested(&health, *upstream, 0);
                }
                health.choices.store(turn, Ordering::Relaxed);
                let order = health.order(&list, at(&health, 1), None);
                let moved = (
                    health.choices.load(Ordering::Relaxed) - turn,
                    health.explores.load(Ordering::Relaxed),
                );
                let got = order.map(|order| (order.upstreams, order.sampling, moved));
                let expected = match turn % 100 {
                    90.. => &at_explore,
                    _ => &at_fastest,
                };
                assert_eq!(
                    &got, expected,
                    "rests {resting:?}, a sample of 2 {sampled}, turn {turn}"
                );
            }
        }
    }

    /// Each peer is a series of its own in each metric: two names at one port, one name at
    /// another port, and an IPv6 address, which keeps the label of today, the `Display` of its
    /// socket address. Breaks: label with the host alone, and the two ports of `a.invalid` are
    /// one series; label with the port alone, and `a.invalid` and `b.invalid` are one.
    #[test]
    fn each_named_peer_is_a_series_of_its_own() {
        let list = upstreams(4);
        let health = UpstreamHealth::new(&list).with_route("home.lan.");
        let v6 = Destination::Address("[2001:db8::1]:853".parse().unwrap());
        let peers = [
            crate::upstream::named("a.invalid", 853),
            crate::upstream::named("b.invalid", 853),
            crate::upstream::named("a.invalid", 443),
            v6,
        ];
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            for (n, peer) in peers.iter().enumerate() {
                for _ in 0..=n {
                    health.record(n, 0, peer, "tls", Duration::from_millis(10));
                }
                for _ in 0..3 {
                    health.heard(n, peer, "tls", Heard::Silence(None), at(&health, 0));
                }
            }
        });
        let rendered = handle.render();
        let mut series: Vec<&str> = rendered
            .lines()
            .filter(|line| {
                line.starts_with("dns_upstream_chosen_total")
                    || line.starts_with("dns_upstream_suspects_total")
                    || line.starts_with("dns_upstream_duration_seconds_count")
            })
            .collect();
        series.sort_unstable();
        let mut expected = Vec::new();
        for (count, upstream) in [
            (1, "a.invalid:853"),
            (2, "b.invalid:853"),
            (3, "a.invalid:443"),
            (4, "[2001:db8::1]:853"),
        ] {
            expected.push(format!(
                "dns_upstream_chosen_total{{upstream=\"{upstream}\",protocol=\"tls\"}} {count}"
            ));
            expected.push(format!(
                "dns_upstream_duration_seconds_count{{upstream=\"{upstream}\",protocol=\"tls\"}} {count}"
            ));
            expected.push(format!(
                "dns_upstream_suspects_total{{route=\"home.lan.\",upstream=\"{upstream}\",protocol=\"tls\"}} 1"
            ));
        }
        expected.sort_unstable();
        assert_eq!(series, expected);
    }
}
