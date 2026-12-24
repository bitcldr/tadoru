//! The schedule of the attempts of one resolution, and the step of one attempt.
//!
//! [`Resolution`] asks upstreams one attempt at a time. What the attempts share lives in a
//! [`Schedule`]: the order of the upstreams, one cursor in it, one deadline, the allowance of each
//! address, the addresses that refused the OPT record or sent a chain that cannot be walked, the
//! backoff, and the best failure reply. One attempt is three calls on it:
//!
//! 1. [`Schedule::begin`] picks the place of the attempt in the order, waits out the backoff, and
//!    checks the deadline, the rests and the allowance. It answers an [`Attempt`] that is ready to
//!    send, or why none goes out. It is [`Schedule::place`], the wait, and [`Schedule::ready`], and
//!    neither half waits, so a race keeps the place across a wait that can be dropped.
//! 2. [`Attempt::send`] makes the exchange. It borrows nothing of the schedule, so two attempts can
//!    be out at once, and [`Attempt::exchange`] is the same exchange as a future that borrows
//!    nothing of the attempt either. The attempt holds its own count of what it sent, so a dropped
//!    exchange still says what left.
//! 3. [`Schedule::end`] records what the exchange did, to the path, the allowance and the health of
//!    the upstream, and gives a [`Verdict`] on that one exchange. [`Schedule::lose`] does the same
//!    for an exchange that was dropped before it ended.
//!
//! [`Schedule::finish`] says what the resolution answers where no attempt ended it.

use std::sync::Arc;
use std::time::Duration;

use dns_proto::Message;
use metrics::counter;
use tadoru_core::Destination;
use tokio::time::Instant;

use super::{
    Claimed, Cut, Resolution, carried_by, heard_from, is_failure_code, record, refuses_edns,
};
use crate::allowance::{Allowance, BoundStep, Budget, Ceiling};
use crate::client::{Exchange, Sends, UpstreamClient};
use crate::error::UpstreamError;
use crate::health::{Order, UpstreamHealth};
use crate::offer::Offer;
use crate::path::{Outcome, Path, Purpose, Step};
use crate::request::Request;
use crate::telemetry::{UPSTREAM_QUERIES, UPSTREAM_REJECTIONS, UPSTREAM_RETRIES};
use crate::upstream::{Upstream, UpstreamAddress};

/// How an attempt follows the attempts before it.
///
/// A race starts its exchanges in pairs. The backoff comes once before a pair, so only its first
/// member waits, and no member of the first pair is a retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Turn {
    /// The first attempt of the resolution: it waits for no backoff and is no retry.
    First,
    /// A member of the first pair of a race after its first one, or one that takes the place of a
    /// member that sent nothing: it waits for no backoff and is no retry.
    Beside,
    /// An attempt after another one: it waits out the backoff, unless it moves to an open
    /// connection, and it counts as a retry. In a race, the first member of a later pair.
    Retry,
    /// A member of a later pair of a race after its first one, or one that takes the place of a
    /// member that sent nothing: it waits for no backoff, because the pair waited once, and it
    /// counts as a retry.
    RetryBeside,
}

impl Turn {
    /// Whether the attempt waits out the backoff before it, where it does not move to an open
    /// connection.
    const fn waits(self) -> bool {
        matches!(self, Self::Retry)
    }

    /// Whether the attempt counts in `dns_upstream_retries_total`.
    const fn counts_retry(self) -> bool {
        matches!(self, Self::Retry | Self::RetryBeside)
    }
}

/// What [`Schedule::place`] answers.
#[must_use]
pub(super) enum Taken {
    /// A place in the order, with the wait before its attempt is made ready.
    Placed(Placed),
    /// This turn sends nothing, as [`Begin::Skip`] says.
    Skip,
    /// No attempt goes out any more, as [`Begin::Stop`] says.
    Stop,
}

/// A place in the order that [`Schedule::place`] took, before [`Schedule::ready`] makes its attempt
/// ready. The attempt is used, the cursor has moved and the backoff is fixed, so a caller that
/// keeps this across its wait loses nothing when the wait is dropped and taken up again.
#[must_use]
pub(super) struct Placed {
    turn: Turn,
    place: usize,
    chosen: usize,
    address: usize,
    rotated: Upstream,
    target: Destination,
    /// Until when the backoff waits before the attempt, or `None` where it waits for none.
    wait: Option<Instant>,
}

impl Placed {
    /// Until when the backoff waits before [`Schedule::ready`], or `None` where it waits for none.
    pub(super) const fn wait(&self) -> Option<Instant> {
        self.wait
    }
}

/// A member of a race that is out now: its upstream and the peer it went to. The move after a
/// socket shortage passes over it, so no pair asks one upstream or one peer twice. Two names are
/// two peers, and a name is never the same peer as an address: nothing here looks a name up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Busy {
    pub(super) upstream: usize,
    pub(super) target: Destination,
}

impl Busy {
    /// Whether a place at `upstream` and `target` is this member again: its upstream, or its peer.
    /// The admission of a race and the move after a socket shortage both ask it.
    pub(super) fn clashes(&self, upstream: usize, target: Option<&Destination>) -> bool {
        self.upstream == upstream || Some(&self.target) == target
    }
}

/// What [`Schedule::begin`] answers.
pub(super) enum Begin<'a> {
    /// An attempt that is ready to send.
    Send(Attempt<'a>),
    /// This turn sends nothing, and the next one goes on: an address whose alias chain cannot be
    /// walked, or one with nothing left over the transport of its upstream.
    Skip,
    /// No attempt goes out any more: the deadline is spent, or every upstream of the route rests.
    Stop,
}

/// What one exchange came to, as [`Schedule::end`] reads it.
pub(super) enum Verdict {
    /// An answer, which ends the resolution. In a race, a candidate.
    Answer(Message<'static>),
    /// The exchange failed, and the schedule goes on. The failure is kept for
    /// [`Schedule::finish`]: a failure code in `rejected`, a chain that cannot be walked in
    /// `unwalked`, and any other error in `last`. A move to an open connection is one too.
    Failed,
    /// The bound of queries of the caller's resolution has no query left. No other upstream can
    /// relieve that, so the resolution ends with the error.
    Ends(UpstreamError),
    /// No socket was left for this exchange, and no upstream after it in the order has an open
    /// connection that a member of the race out now does not hold, at its upstream or at its
    /// address. One resolution at a time ends with the error, as a new socket elsewhere would meet
    /// the same refusal. In a race, it ends this exchange alone while another is out.
    NoSocket(UpstreamError),
}

/// What the attempts of one resolution share.
pub(super) struct Schedule<'a> {
    resolution: &'a Resolution,
    request: &'a Request<'a>,
    upstreams: &'a [Upstream],
    health: &'a UpstreamHealth,
    budget: Option<&'a Budget>,
    started: Instant,
    until: Option<Instant>,
    order: Order,
    /// The length of the order, and at least one.
    ordered: usize,
    /// Where the next attempt stands in the order, counted on past its end so the turns of the
    /// addresses follow it. A move to an open connection puts it there, and the attempts after the
    /// move go on from it. They started again from the number of the attempt, which asked the
    /// moved-to upstream twice and skipped the next one.
    cursor: usize,
    /// Where the next attempt goes instead of the turn order, with the turn of its address,
    /// after a connect found no socket left.
    /// One place, because one attempt at a time can meet the shortage. Where two exchanges are out
    /// at once, the second move takes the place of the first.
    moved: Option<usize>,
    /// Doubling carried forward, so no shift can overflow however large the retry count is set.
    backoff: Duration,
    /// Whether an attempt sent anything, for the error where none could.
    asked: bool,
    /// The best of the failure replies seen so far, kept so a run where every upstream fails still
    /// answers with a real response code.
    rejected: Option<Message<'static>>,
    last: Option<UpstreamError>,
    /// Addresses that answered FORMERR or NOTIMP in this resolution, and what each address has
    /// left. At most one entry per attempt, so both are a handful of addresses and a scan beats a
    /// hash.
    edns_blind: Vec<Destination>,
    allowances: Vec<(Destination, Allowance)>,
    /// Addresses that sent an answer whose alias chain cannot be walked, and the first such
    /// failure. Such an address is not asked again in this resolution: the next reply is the same
    /// zone, read the same way. The failure is what the resolution says where nobody answered and
    /// no upstream sent a failure code, whatever failed after it, so the client learns why. Found
    /// by review.
    unwalkable: Vec<Destination>,
    unwalked: Option<UpstreamError>,
    /// The size that the datagrams of the question offer, shared by every attempt: that of the
    /// budget, which a walk shares, where there is one. So an attempt after a large datagram that
    /// was lost offers 1232, to the same address or the next (RFC 6891 section 6.2.5).
    offer: Offer,
}

/// One attempt, ready to send: where it goes, until when, and with what it may send.
pub(super) struct Attempt<'a> {
    client: &'a UpstreamClient,
    request: &'a Request<'a>,
    /// Its place in the order, counted on past its end.
    place: usize,
    /// The position of its upstream in the upstream list.
    chosen: usize,
    /// Which of the upstream's addresses the rotation lands on, so the measurement goes against
    /// the machine that was actually asked.
    address: usize,
    /// The upstream with that address first.
    rotated: Upstream,
    target: Destination,
    deadline: Instant,
    /// Whether this attempt may wait its whole timeout. Only such an attempt can say that nothing
    /// came back: one the deadline cuts short says nothing of a server that answers in a second,
    /// reached as a second attempt with 900 milliseconds left.
    full: bool,
    /// What the address has left over each transport before this attempt.
    allowance: Allowance,
    /// Whether it goes without the OPT record.
    blind: bool,
    started: std::time::Instant,
    /// What it may send and what it sent. It lives here and not in the exchange, so what left is
    /// known where the exchange was dropped ([`Schedule::lose`]). Shared with the future of the
    /// exchange, which owns what it sends ([`Attempt::exchange`]).
    sends: Arc<Sends>,
}

impl<'a> Schedule<'a> {
    /// The schedule of a resolution of `request` over `upstreams`, ending at `until` at the latest
    /// where there is one, with each query counted in `budget` where there is one. Each datagram
    /// offers what `offer`, the state of the client question, says, or the offer of `budget` where
    /// there is no offer. Its [`Cut`] says what a probe that `until` cut short does with its
    /// claims. The probe of an upstream at rest goes out here, before any attempt, and is recorded
    /// in `path`.
    pub(super) async fn start(
        resolution: &'a Resolution,
        request: &'a Request<'a>,
        upstreams: &'a [Upstream],
        health: &'a UpstreamHealth,
        (budget, offer): (Option<&'a Budget>, Option<&Offer>),
        until: Option<(Instant, Cut)>,
        path: &mut Path,
    ) -> Result<Self, UpstreamError> {
        let (until, cut) = match until {
            Some((until, cut)) => (Some(until), cut),
            None => (None, Cut::Keeps),
        };
        if upstreams.is_empty() {
            return Err(UpstreamError::NoAddresses);
        }

        let started = Instant::now();
        // The size that the datagrams of the question offer: the one given, that of the budget
        // where there is one, which a walk shares, and a new one otherwise. Read before the probe, so a probe whose
        // large datagram is lost starts the fallback of the question too.
        let offer = match (offer, budget) {
            (Some(offer), _) => offer.clone(),
            (None, Some(budget)) => budget.offer().clone(),
            (None, None) => Offer::default(),
        };
        // The order of the attempts, chosen once: the upstreams that do not rest, the first of them
        // by the latency choice, then the ones at rest. The attempts walk on through it, so a retry
        // still reaches everybody and still starts somewhere other than the attempt that just
        // failed.
        //
        // Once, and not once per attempt: choosing is a decision with a share
        // attached, and asking twice for one query spends two turns of that
        // share on a query that only takes one of the answers.
        //
        // Every upstream of the route rests and its probe is out, or not due: nothing is asked,
        // and the question fails at once.
        let Some(mut order) = health.order(upstreams, started, Some(resolution.client.timeout()))
        else {
            return Err(UpstreamError::Resting);
        };
        // A suspect upstream, or one whose rest is over, gets the server's own probe first, and the
        // order is read again after it, with no second claim. A client question never settles a
        // rest, so no client chooses which upstream rests. A probe that could not be sent gave its
        // claims back, and where the route is at rest its cause is the answer: the budget, the
        // sockets or the deadline of this machine, not `resting`.
        if let Some(probe) = order.probe.take() {
            let sent = resolution
                .probe(
                    Claimed::new(health, probe),
                    upstreams,
                    budget,
                    &offer,
                    (started, until, cut),
                    path,
                )
                .await;
            order = match (health.order(upstreams, Instant::now(), None), sent) {
                (Some(after), _) => after,
                (None, Err(error)) => return Err(error),
                (None, Ok(())) => return Err(UpstreamError::Resting),
            };
        }
        let ordered = order.upstreams.len().max(1);
        Ok(Self {
            resolution,
            request,
            upstreams,
            health,
            budget,
            started,
            until,
            order,
            ordered,
            cursor: 0,
            moved: None,
            backoff: resolution.policy.backoff,
            asked: false,
            rejected: None,
            last: None,
            edns_blind: Vec::new(),
            allowances: Vec::new(),
            unwalkable: Vec::new(),
            unwalked: None,
            offer,
        })
    }

    /// Make the next attempt ready, as `turn` says it follows the ones before it: [`Self::place`],
    /// the wait of its backoff, then [`Self::ready`].
    pub(super) async fn begin(&mut self, turn: Turn) -> Begin<'a> {
        let placed = match self.place(turn) {
            Taken::Placed(placed) => placed,
            Taken::Skip => return Begin::Skip,
            Taken::Stop => return Begin::Stop,
        };
        if let Some(wait) = placed.wait {
            tokio::time::sleep_until(wait).await;
        }
        self.ready(placed)
    }

    /// Take the place of the next attempt in the order, as `turn` says it follows the ones before
    /// it, and fix the wait of its backoff. Nothing here waits, so a race keeps what this answers
    /// across a wait that can be dropped.
    pub(super) fn place(&mut self, turn: Turn) -> Taken {
        let resolution = self.resolution;
        // A retry goes somewhere else. Asking the address that just failed
        // to answer usually fails again, and it is the one upstream we have
        // evidence against. The address rotates as well as the upstream:
        // one operator's primary and secondary are separate machines, so
        // retrying an upstream without moving to its other address asks the
        // dead machine again.
        let moving = self.moved.is_some();
        let place = self.moved.take().unwrap_or(self.cursor);
        // A move goes on from the place it moved to, and never back behind the cursor, where a
        // member of a race that ended meanwhile already took its place.
        self.cursor = self.cursor.max(place + 1);
        let (chosen, address, rotated, target) = self.spot(place);

        // An address that sent an answer whose alias chain cannot be walked is not asked again,
        // and the turn that comes back to it sends nothing. So it waits for no backoff and
        // counts no retry. The first version skipped it after both, which spent the deadline
        // and counted retries that never went out. Found by review.
        if self.unwalkable.contains(&target) {
            return Taken::Skip;
        }

        // A move to an open connection waits for no backoff: the last attempt asked nobody.
        let mut wait = None;
        if turn.waits() && !moving {
            let Some(left) = resolution.remaining(self.started, self.until) else {
                return Taken::Stop;
            };
            // Never past what is left. A backoff that outlasts the deadline
            // is a wait with no attempt after it.
            wait = Some(Instant::now() + self.backoff.min(left));
            self.backoff = self.backoff.saturating_mul(2);
        }
        Taken::Placed(Placed {
            turn,
            place,
            chosen,
            address,
            rotated,
            target,
            wait,
        })
    }

    /// Where `place` lands: the position of its upstream in the list, which of its addresses the
    /// rotation lands on, the upstream with that address first, and that address.
    fn spot(&self, place: usize) -> (usize, usize, Upstream, Destination) {
        let at = place % self.ordered;
        let turn_of_address = place / self.ordered;
        let chosen = self.order.upstreams.get(at).copied().unwrap_or(0);
        let upstream = &self.upstreams[chosen];
        // Which of this upstream's addresses the rotation lands on, so the
        // measurement goes against the machine that was actually asked.
        let address = turn_of_address % upstream.addresses().len().max(1);
        let rotated = upstream.rotated(turn_of_address);
        let target = rotated.addresses()[0].peer().clone();
        (chosen, address, rotated, target)
    }

    /// The member that the next [`Self::place`] takes, without taking it: the move where there is
    /// one, and the cursor otherwise. A race reads it to admit the member, or to defer the place to
    /// the next pair with no attempt used.
    pub(super) fn peek(&self) -> Busy {
        let (upstream, _, _, target) = self.spot(self.moved.unwrap_or(self.cursor));
        Busy { upstream, target }
    }

    /// Whether `upstream` rests now, so a race sends no second member to it or beside it.
    pub(super) fn rests(&self, upstream: usize) -> bool {
        self.health.resting(upstream, Instant::now())
    }

    /// Whether the first upstream of the order was chosen to take a sample, so the first turn of a
    /// race goes alone ([`crate::health::Order::sampling`]).
    pub(super) const fn sampling(&self) -> bool {
        self.order.sampling
    }

    /// Whether the next place is a move to an open connection, which [`Self::end`] left after a
    /// socket shortage. A race fills the place of that member again in its pair.
    pub(super) const fn moving(&self) -> bool {
        self.moved.is_some()
    }

    /// Mark `target` as an address whose alias chain cannot be walked, so a test of a race skips
    /// its place.
    #[cfg(test)]
    pub(super) fn mark_unwalkable(&mut self, target: Destination) {
        self.unwalkable.push(target);
    }

    /// What the address `target` has left over each transport, for a test that compares it with
    /// what its server heard.
    #[cfg(test)]
    pub(super) fn allowance_of(&self, target: &Destination) -> Allowance {
        self.allowances
            .iter()
            .find(|(address, _)| address == target)
            .map_or(Allowance::FULL, |(_, allowance)| *allowance)
    }

    /// Keep `error` as the last failure, for [`Self::finish`]: the error of a member of a race that
    /// found no socket while another member went on, which the loop of one attempt at a time
    /// answers at once instead.
    pub(super) fn keep(&mut self, error: UpstreamError) {
        self.last = Some(error);
    }

    /// Make the attempt of `placed` ready, after the wait of its backoff: the deadline, the rests,
    /// the retry counter, the allowance of its address and what it may send.
    pub(super) fn ready(&mut self, placed: Placed) -> Begin<'a> {
        let resolution = self.resolution;
        let Placed {
            turn,
            place,
            chosen,
            address,
            rotated,
            target,
            wait: _,
        } = placed;

        // The attempt gets the smaller of its own timeout and what is left
        // of the whole deadline, so a slow first attempt shortens the
        // second rather than overrunning the budget.
        let Some(left) = resolution.remaining(self.started, self.until) else {
            return Begin::Stop;
        };
        // The rests again, before each send. Where every upstream of the route rests by now, a
        // probe that another resolution sent heard nothing, and no question may go to a route at
        // rest but its probe. The order was read before that.
        if self
            .health
            .every_upstream_rests(self.upstreams, Instant::now())
        {
            return Begin::Stop;
        }
        self.asked = true;
        let timeout = resolution.client.timeout();
        let deadline = Instant::now() + left.min(timeout);
        let full = left >= timeout;

        // Counted here rather than before the wait, so a backoff that
        // consumed the budget does not record a retry that never happened.
        if turn.counts_retry() {
            counter!(UPSTREAM_RETRIES).increment(1);
        }

        // An address with nothing left over the transport of this upstream is skipped rather
        // than asked again. The rotation can come back to it, and RFC 9520 section 3.1 counts
        // queries to one server over one transport, not attempts by us.
        let protocol = rotated.protocol();
        let allowance = self
            .allowances
            .iter()
            .find(|(address, _)| *address == target)
            .map_or(Allowance::FULL, |(_, allowance)| *allowance);
        if allowance.left(protocol) == 0 {
            BoundStep::Initial.refused();
            return Begin::Skip;
        }

        // An address that already rejected our OPT record is asked without
        // one. The client would otherwise spend the fallback query on it
        // again, which is a transmission that has already bought its answer.
        let blind = !resolution.client.edns_required(self.request, protocol)
            && self.edns_blind.contains(&target);
        let started = std::time::Instant::now();
        // The attempt sends no query past what the address has left, the stream after a
        // truncated datagram, the retry without an OPT record and the resend after a lost
        // connection included.
        let sends = Arc::new(
            match self.budget {
                Some(budget) => Sends::within(allowance).spending(budget),
                None => Sends::within(allowance),
            }
            .offering(&self.offer)
            .uncut(full),
        );
        Begin::Send(Attempt {
            client: &resolution.client,
            request: self.request,
            place,
            chosen,
            address,
            rotated,
            target,
            deadline,
            full,
            allowance,
            blind,
            started,
            sends,
        })
    }

    /// Take what `exchange`, the exchange of `attempt`, did: its step in `path`, what it left the
    /// address, the sample and the rest of its upstream. Answers what the exchange came to.
    ///
    /// `busy` holds the other members of a race that are out now, and is empty for one attempt at
    /// a time. A move after a socket shortage passes over each of them, so no pair asks one
    /// upstream or one address twice.
    pub(super) fn end(
        &mut self,
        attempt: &Attempt<'a>,
        exchange: Exchange,
        busy: &[Busy],
        path: &mut Path,
    ) -> Verdict {
        let resolution = self.resolution;
        let health = self.health;
        let &Attempt {
            place,
            chosen,
            address,
            ref rotated,
            ref target,
            full,
            allowance,
            started,
            ..
        } = attempt;
        let protocol = rotated.protocol();
        let timeout = resolution.client.timeout();
        // The step of this attempt, at the address and over the transport it went to. A failure
        // that every upstream caused has its steps too.
        record(
            path,
            &exchange,
            (target.clone(), protocol),
            &self.request.question,
            started.elapsed(),
            Purpose::Answer,
        );

        // What that attempt left the address, from what the exchange sent over each transport
        // rather than this guessing from the reply. A stream after a truncated datagram and a
        // retry without an OPT record are both queries this client sent, and reading the reply
        // alone missed the first of them. Review found that under-count. Nothing is charged
        // that did not leave. An over-charge for a refusal of the OPT record spent a datagram
        // that no attempt sent, and a third attempt that would have answered was not made.
        // Found by review.
        self.charge(target.clone(), allowance.after(exchange.used));

        // What that attempt cost, measured around the whole of it: the
        // EDNS retry and the stream fallback are part of what an answer
        // from this upstream takes. A timeout is a sample at the timeout
        // value, because an upstream that never answers must look slow
        // rather than look like one with no history. A reply that failed
        // the RFC 5452 checks is not a sample and never reaches here.
        match &exchange.reply {
            // A reply carrying a failure code is the upstream saying it cannot
            // answer, so it is sampled the way a timeout is: at the timeout value
            // rather than at the clock. An upstream that refuses in a millisecond
            // otherwise holds the best measurement on the table and takes the
            // first attempt of every resolution, ahead of one that answers in
            // twenty. The explore share is what gives it another chance, and the
            // ordinary share is what it has to earn back. Found by review.
            Ok(reply) if is_failure_code(reply.rcode()) => {
                health.record_unanswered(chosen, address, target, protocol.label(), timeout);
            }
            Ok(_) => health.record(chosen, address, target, protocol.label(), started.elapsed()),
            // At the timeout value and not at what the clock says. An
            // attempt gets the smaller of its own timeout and what is left
            // of the deadline, so a late attempt gives up early, and
            // recording that as the measurement would make an upstream that
            // did not answer at all look faster than one that did.
            // A refusal of EDNS is an upstream a validating server cannot use, which counts as
            // one that did not answer.
            //
            // So does each error of the peer of an encrypted upstream: a failed handshake, a
            // refused certificate, a lost connection, a key still down after a failed connect,
            // a broken DoQ stream and an HTTP failure. So does a refusal of the proxy of its route,
            // which the pool rests for 5 seconds as it rests a failed connect.
            // Without a sample, an upstream with a bad
            // certificate keeps none, and `choose` puts it first in every resolution.
            // `Busy` and
            // `NoSocketsLeft` are shortages on this machine, and they record nothing.
            Err(
                UpstreamError::TimedOut { .. }
                | UpstreamError::EdnsRefused { .. }
                | UpstreamError::Handshake { .. }
                | UpstreamError::Certificate { .. }
                | UpstreamError::ConnectionLost { .. }
                | UpstreamError::Down { .. }
                | UpstreamError::Proxy { .. }
                | UpstreamError::Protocol { .. }
                | UpstreamError::Http { .. }
                | UpstreamError::Unwalkable { .. },
            ) => health.record_unanswered(chosen, address, target, protocol.label(), timeout),
            // A socket error after a query left is the network saying the server is not there, such
            // as an ICMP port unreachable on the connected datagram socket (RFC 9520 section 2.3).
            // It sinks the upstream as a timeout does. Without it, a router whose DNS port closed
            // kept its last average and took the first attempt of every resolution. A socket error
            // before anything left, such as a bind that failed, is this machine's own and records
            // nothing.
            Err(UpstreamError::Socket { .. }) if exchange.used.total() > 0 => {
                health.record_unanswered(chosen, address, target, protocol.label(), timeout);
            }
            // A route that this transport does not take: a name on a direct route, or a route
            // through a proxy for UDP, the TCP of one query, DoQ or HTTP/3. Nothing was sent, so
            // there is no sample and no rest, but the attempt is counted against its upstream, so
            // the refusal shows in `dns_upstream_chosen_total`.
            Err(UpstreamError::Unrouted { .. }) => {
                health.record_failed(chosen, target, protocol.label());
            }
            // A reply that the rules refuse. The upstream did not answer the question, so the
            // attempt failed. The reply came, and nobody knows what a usable one takes, so there is
            // no sample.
            Err(
                UpstreamError::Referral { .. }
                | UpstreamError::TruncatedOverStream { .. }
                | UpstreamError::CaseMismatch { .. }
                | UpstreamError::SubnetMismatch { .. }
                | UpstreamError::Unparsable { .. }
                | UpstreamError::Bounded { replied: true, .. },
            ) => health.record_failed(chosen, target, protocol.label()),
            // A shortage of this machine, a bound of this server, or a plain socket that failed
            // before the question left. It says nothing of the upstream, so it counts nowhere. Each
            // error has its name here, so a new one makes its author choose.
            Err(
                UpstreamError::Socket { .. }
                | UpstreamError::Bounded { replied: false, .. }
                | UpstreamError::Busy { .. }
                | UpstreamError::NoSocketsLeft { .. }
                | UpstreamError::NoTransport { .. }
                | UpstreamError::NoAddresses
                | UpstreamError::NoSource { .. }
                | UpstreamError::Resting
                | UpstreamError::DeadlineSpent { .. },
            ) => {}
        }

        // What the attempt says about whether the upstream is there, for its rest.
        if let Some(heard) = heard_from(&exchange, full) {
            health.heard(chosen, target, protocol.label(), heard, Instant::now());
        }

        match exchange.reply {
            // A failure code is the upstream saying it could not answer, so
            // the next one gets the question. Without this, one resolver
            // returning SERVFAIL hides a second that works.
            Ok(reply) if is_failure_code(reply.rcode()) => {
                counter!(UPSTREAM_REJECTIONS, "rcode" => reply.rcode().to_string()).increment(1);
                // Marked blind only where dropping the OPT record is allowed. The
                // reply has to carry none of its own, because a FORMERR that
                // carries one is about the question rather than about EDNS. And
                // the request must not have asked for DNSSEC, because dropping
                // the OPT record drops the DO bit with it. That is the silent
                // downgrade of exactly the request that asked not to be
                // downgraded (RFC 6891 section 6.2.2), and `UpstreamClient` holds
                // the same two conditions for its own retry. Found by review.
                // Never where this client validates, which sends DO on every query, nor
                // for a client subnet option or an encrypted upstream, which keeps the OPT
                // record that holds the padding of its transport. One predicate,
                // `UpstreamClient::edns_required`, says all of it.
                if refuses_edns(reply.rcode())
                    && reply.edns.is_none()
                    && !resolution.client.edns_required(self.request, protocol)
                {
                    self.edns_blind.push(target.clone());
                }
                self.rejected = Some(reply);
            }
            Ok(answer) => return Verdict::Answer(answer),
            // A full socket budget is ours, not the upstream's. A new socket elsewhere would meet
            // the same refusal, so retrying would spend the backoff and the deadline to reach the
            // same answer. An upstream with an open pooled connection needs no new socket, so the
            // next attempt goes to the first such upstream after this one in the turn order, with
            // no backoff. The move counts as an attempt, so the bound on attempts stays the same.
            // The search follows the order from where this attempt stands, so it reaches an
            // upstream at rest only after every other one. The numbers of the list took a resting
            // upstream ahead of one that answers. In a race it passes over each upstream and each
            // address of a member that is out (`busy`), so the move never asks one upstream or one
            // address twice in a pair, and two attempts never charge the allowance of one address
            // at once. The single path passes no member, and searches as it did.
            Err(error @ UpstreamError::NoSocketsLeft { .. }) => {
                let ordered = self.ordered;
                // From the cursor where it went past this place: in a race, a member started after
                // this one can have ended already, and its upstream was asked. One attempt at a
                // time has its cursor right after this place, as before.
                let from = self.cursor.max(place + 1);
                let next = (0..ordered - 1).map(|step| from + step).find(|next| {
                    self.order
                        .upstreams
                        .get(next % ordered)
                        .is_some_and(|&index| {
                            let rotated = self.upstreams[index].rotated(next / ordered);
                            let target = rotated.addresses().first().map(UpstreamAddress::peer);
                            let out = busy.iter().any(|busy| busy.clashes(index, target));
                            !out && resolution.client.is_connected(&rotated)
                        })
                });
                match next {
                    Some(next) => {
                        self.moved = Some(next);
                        self.last = Some(error);
                    }
                    None => return Verdict::NoSocket(error),
                }
            }
            // The bound of the resolution of a caller, the walk of a stub, has no query left.
            // No other upstream can relieve that, so the resolution ends.
            Err(
                error @ UpstreamError::Bounded {
                    ceiling: Ceiling::Resolution,
                    ..
                },
            ) => return Verdict::Ends(error),
            Err(error @ UpstreamError::Unwalkable { .. }) => {
                self.unwalkable.push(target.clone());
                self.unwalked.get_or_insert(error);
            }
            Err(error) => self.last = Some(error),
        }
        Verdict::Failed
    }

    /// Take what `attempt` sent where its exchange was dropped before it ended, as a race drops an
    /// exchange that still waits when another wins. The queries whose bytes began to leave are
    /// charged to the allowance of the address, and they are a step of `path`, lost, where any
    /// left. A query that was taken and had not left yet never leaves, because the drop of the
    /// exchange gives it back. The exchange said nothing of its upstream, so it records no sample,
    /// no rest and no failure, but a dropped attempt. It never reaches the end of `UpstreamClient::resolve_within`, which
    /// counts each exchange, so it is counted here, once: one question in
    /// `dns_upstream_queries_total` under its protocol, and one choice of its upstream in
    /// `dns_upstream_chosen_total`.
    ///
    /// It takes `exchange`, the future of the attempt, and drops it first, so the count of what
    /// left is read after every query the drop gives back went back, and never before. Before the
    /// drop it marks the exchange settled, so a DoT connection that holds its written query does
    /// not count it toward its drain before the timeout of the attempt.
    pub(super) fn lose(
        &mut self,
        attempt: &Attempt<'a>,
        exchange: impl Future<Output = Exchange>,
        path: &mut Path,
    ) {
        attempt.sends.settle();
        drop(exchange);
        let label = attempt.rotated.protocol().label();
        counter!(UPSTREAM_QUERIES, "protocol" => label).increment(1);
        self.health
            .record_dropped(attempt.chosen, &attempt.target, label);
        let used = attempt.sends.left();
        self.charge(attempt.target.clone(), attempt.allowance.after(used));
        if used.total() == 0 {
            return;
        }
        let question = &self.request.question;
        path.record(|| Step {
            server: attempt.target.clone(),
            protocol: carried_by(attempt.rotated.protocol(), used),
            zone: None,
            name: question.name.clone().into_owned(),
            qtype: question.qtype,
            outcome: Outcome::Lost,
            queries: used.total(),
            elapsed: attempt.started.elapsed(),
            purpose: Purpose::Answer,
        });
    }

    /// Keep `after` as what the address `target` has left over each transport.
    fn charge(&mut self, target: Destination, after: Allowance) {
        match self
            .allowances
            .iter_mut()
            .find(|(address, _)| *address == target)
        {
            Some((_, allowance)) => *allowance = after,
            None => self.allowances.push((target, after)),
        }
    }

    /// What the resolution answers where no attempt ended it.
    pub(super) fn finish(&mut self) -> Result<Message<'static>, UpstreamError> {
        // Everybody failed, but somebody said so in a real response. That code
        // is more truthful than an error we invent, and it carries the reply's
        // authority section and its extended error, if it has one.
        //
        // It wins over every error, a referral included. So where one upstream
        // answered SERVFAIL and another sent a referral, the client gets the
        // SERVFAIL, and the referral shows only in the attempt's own failure
        // counter. The referral is the outcome only where no upstream sent a
        // failure code.
        if let Some(reply) = self.rejected.take() {
            return Ok(reply);
        }

        // No attempt ran, so the deadline was already spent when we started, or the route came to
        // rest before the first send. Reporting `NoAddresses` here would name the wrong cause.
        if !self.asked
            && self
                .resolution
                .remaining(self.started, self.until)
                .is_some()
        {
            return Err(UpstreamError::Resting);
        }
        Err(self
            .unwalked
            .take()
            .or(self.last.take())
            .unwrap_or(UpstreamError::DeadlineSpent {
                deadline: self.resolution.policy.deadline,
            }))
    }
}

impl<'a> Attempt<'a> {
    /// Make the exchange of this attempt, within what its `sends` allows.
    pub(super) async fn send(&self) -> Exchange {
        self.exchange().await
    }

    /// The exchange of this attempt, as a future that owns what it sends and borrows nothing of
    /// the attempt, so a race holds the attempt and its exchange side by side. Its count of what
    /// it sent is shared with the attempt, which [`Schedule::lose`] reads where it is dropped.
    pub(super) fn exchange(&self) -> impl Future<Output = Exchange> + Send + use<'a> {
        let client = self.client;
        let request = self.request;
        let rotated = self.rotated.clone();
        let deadline = self.deadline;
        let sends = Arc::clone(&self.sends);
        let blind = self.blind;
        async move {
            if blind {
                client
                    .clone()
                    .without_edns()
                    .resolve_within(request, &rotated, deadline, &sends)
                    .await
            } else {
                // Each attempt draws a new identifier and binds a new socket,
                // so an attacker who guessed one does not get a second chance.
                client
                    .resolve_within(request, &rotated, deadline, &sends)
                    .await
            }
        }
    }

    /// Whether a query of this attempt began to leave, so it counts as a member of a race that
    /// asked.
    pub(super) fn sent(&self) -> bool {
        self.sends.left().total() > 0
    }

    /// This attempt as a member that is out, for the move search of [`Schedule::end`].
    pub(super) fn busy(&self) -> Busy {
        Busy {
            upstream: self.chosen,
            target: self.target.clone(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::Ordering;

    use dns_proto::{Class, Name, Question, RecordType};
    use tokio::net::UdpSocket;

    use super::*;
    use crate::UpstreamProtocol;
    use crate::allowance::Used;
    use crate::resolution::RetryPolicy;

    fn question() -> Question<'static> {
        Question {
            name: Name::parse(b"\x07example\x03com\x00", 0)
                .unwrap()
                .0
                .into_owned(),
            qtype: RecordType::A,
            qclass: Class::IN,
        }
    }

    /// A move to an open connection waits for no backoff, because the attempt before it asked
    /// nobody. With a budget of one socket and a connection open to B, A finds no socket, and the
    /// move to B answers at once, though the backoff is ten seconds and the deadline two. Break:
    /// wait the backoff before a move too. The wait then spends the deadline, and the resolution
    /// fails with no socket left.
    #[tokio::test]
    async fn a_move_to_an_open_connection_waits_for_no_backoff() {
        use crate::dot::tests::answering;

        let (a, to_a) = answering().await;
        let (b, to_b) = answering().await;
        let mut roots = a.roots.clone();
        roots.roots.extend(b.roots.roots.iter().cloned());
        let client = UpstreamClient::new()
            .with_max_sockets(1)
            .with_timeout(Duration::from_millis(500))
            .with_encrypted(crate::Encrypted::new(
                &crate::TlsClients::new(roots).unwrap(),
            ));
        let resolution = Resolution::new(
            client.clone(),
            RetryPolicy {
                deadline: Duration::from_secs(2),
                max_retries: 2,
                backoff: Duration::from_secs(10),
            },
        );
        let request = Request::new(question());
        client
            .resolve(&request, &to_b)
            .await
            .expect("B answers and keeps its connection");
        let upstreams = [to_a, to_b];
        let health = UpstreamHealth::new(&upstreams);
        assert_eq!(health.choose(&upstreams), 0, "the test needs A first");
        let started = Instant::now();
        let answer = resolution
            .resolve(&request, &upstreams, &health)
            .await
            .expect("B answers on its open connection");
        assert_eq!(answer.answers.len(), 1);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the move waited: {:?}",
            started.elapsed()
        );
        assert_eq!(a.accepted.load(Ordering::SeqCst), 0);
        assert_eq!(b.accepted.load(Ordering::SeqCst), 1);
    }

    /// An attempt marks its upstream as losing large datagrams only where its wait was a whole
    /// timeout. Under a bound of 150 ms from the caller, as a later half of a chase
    /// has, the attempt of 300 ms is cut, the question fails, and the silent upstream is not
    /// marked. With no bound, its first attempt waits the whole 300 ms and marks it. Break: give
    /// every attempt `uncut`, and the cut attempt marks the upstream.
    #[tokio::test]
    async fn an_attempt_marks_its_upstream_only_after_a_whole_wait() {
        let policy = RetryPolicy {
            deadline: Duration::from_millis(700),
            max_retries: 1,
            backoff: Duration::from_millis(10),
        };
        let marks = std::sync::Arc::new(crate::PayloadMarks::default());
        let resolution = Resolution::new(
            UpstreamClient::new()
                .with_payload_size(4096)
                .with_timeout(Duration::from_millis(300)),
            policy,
        )
        .with_payload_marks(std::sync::Arc::clone(&marks));
        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = silent.local_addr().unwrap();
        let upstreams = [Upstream::udp([address])];
        let health = UpstreamHealth::new(&upstreams);
        let request = Request::new(question());
        let cut = resolution
            .resolve_offering(
                &request,
                &upstreams,
                &health,
                Some(Instant::now() + Duration::from_millis(150)),
                &Offer::default(),
                &mut Path::off(),
            )
            .await;
        assert!(cut.is_err());
        assert!(!marks.smaller(address, std::time::Instant::now()));
        let whole = resolution.resolve(&request, &upstreams, &health).await;
        assert!(whole.is_err());
        assert!(marks.smaller(address, std::time::Instant::now()));
    }

    /// A forwarded question whose datagram at 4096 is lost on a path that drops fragments asks
    /// its next attempt at 1232, gets TC, and reads the whole answer over TCP. With one upstream
    /// the next attempt goes to the same address, and with two to the other. The next question
    /// starts again at 4096. Breaks: hold the offer in the client, and the second question starts
    /// at 1232; give each attempt an offer of its own, and the second attempt offers 4096.
    #[tokio::test]
    async fn the_attempt_after_a_lost_large_datagram_offers_1232() {
        use crate::lossy::{Lossy, Over};

        let policy = RetryPolicy {
            deadline: Duration::from_secs(2),
            max_retries: 2,
            backoff: Duration::from_millis(10),
        };
        let resolution = Resolution::new(
            UpstreamClient::new()
                .with_payload_size(4096)
                .with_timeout(Duration::from_millis(300)),
            policy,
        );
        let request = Request::new(question());

        let lossy = Lossy::answering(1232, 120).await;
        let upstreams = [Upstream::udp([lossy.address])];
        let health = UpstreamHealth::new(&upstreams);
        for _ in 0..2 {
            let answer = resolution
                .resolve(&request, &upstreams, &health)
                .await
                .expect("the attempt at 1232 answers over TCP");
            assert_eq!(answer.answers.len(), 120);
        }
        assert_eq!(
            lossy.offers(Over::Udp),
            [Some(4096), Some(1232), Some(4096), Some(1232)]
        );
        assert_eq!(lossy.offers(Over::Tcp), [Some(4096), Some(4096)]);

        let (one, two) = (
            Lossy::answering(1232, 120).await,
            Lossy::answering(1232, 120).await,
        );
        let upstreams = [Upstream::udp([one.address]), Upstream::udp([two.address])];
        let health = UpstreamHealth::new(&upstreams);
        let answer = resolution
            .resolve(&request, &upstreams, &health)
            .await
            .expect("the other upstream answers at 1232");
        assert_eq!(answer.answers.len(), 120);
        let mut offers = [one.offers(Over::Udp), two.offers(Over::Udp)];
        offers.sort();
        assert_eq!(offers, [vec![Some(1232)], vec![Some(4096)]]);
    }

    /// The same under the policy of the server: two seconds for an attempt, three for the
    /// question, 100 ms of backoff. The lost datagram spends two seconds, and the attempt at 1232
    /// with its TCP query fits the second that is left, on loopback.
    #[tokio::test]
    async fn under_the_default_policy_the_attempt_after_a_loss_answers_in_time() {
        use crate::lossy::{Lossy, Over};

        let resolution = Resolution::new(
            UpstreamClient::new().with_payload_size(4096),
            RetryPolicy::default(),
        );
        let lossy = Lossy::answering(1232, 120).await;
        let upstreams = [Upstream::udp([lossy.address])];
        let health = UpstreamHealth::new(&upstreams);
        let started = Instant::now();
        let answer = resolution
            .resolve(&Request::new(question()), &upstreams, &health)
            .await
            .expect("the attempt at 1232 answers inside the deadline");
        assert_eq!(answer.answers.len(), 120);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(lossy.offers(Over::Udp), [Some(4096), Some(1232)]);
    }

    /// An exchange dropped after its datagram left is charged one datagram, and it is a lost step
    /// of the path, over UDP, at the address it went to. One dropped before it was sent is charged
    /// nothing and is no step. Break: read `used` as empty in `lose`, and the first case keeps three
    /// datagrams and no step.
    #[tokio::test]
    async fn a_dropped_exchange_is_charged_what_left_and_is_a_lost_step() {
        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = silent.local_addr().unwrap();
        let upstreams = [Upstream::udp([address])];
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(500)),
            RetryPolicy::default(),
        );
        let request = Request::new(question());
        for sent in [true, false] {
            let health = UpstreamHealth::new(&upstreams);
            let mut path = Path::new();
            let mut schedule = Schedule::start(
                &resolution,
                &request,
                &upstreams,
                &health,
                (None, None),
                None,
                &mut path,
            )
            .await
            .unwrap();
            let Begin::Send(attempt) = schedule.begin(Turn::First).await else {
                panic!("the first attempt goes out");
            };
            let mut exchange = Box::pin(attempt.exchange());
            if sent {
                // The upstream never answers, so the exchange still waits when it is dropped.
                let waited = tokio::time::timeout(Duration::from_millis(50), &mut exchange).await;
                assert!(waited.is_err(), "the exchange ended: {waited:?}");
                let mut buffer = [0u8; 512];
                silent.recv_from(&mut buffer).await.unwrap();
            }
            schedule.lose(&attempt, exchange, &mut path);

            let left = schedule
                .allowances
                .iter()
                .find(|(at, _)| *at == tadoru_core::Destination::Address(address))
                .map(|(_, allowance)| allowance.left(UpstreamProtocol::Udp));
            let steps: Vec<_> = path
                .steps()
                .iter()
                .map(|step| (step.socket(), step.protocol, step.outcome, step.queries))
                .collect();
            match sent {
                true => {
                    assert_eq!(left, Some(2), "one datagram of three is spent");
                    assert_eq!(steps, [(address, UpstreamProtocol::Udp, Outcome::Lost, 1)]);
                }
                false => {
                    assert_eq!(left, Some(3), "nothing left, so nothing is spent");
                    assert_eq!(steps, []);
                }
            }
        }
    }

    /// `lose` drops the exchange before it reads what left. A DoT query whose frame the connection
    /// wrote is counted as sent only when its exchange drops, so a read before the drop sees
    /// nothing. The server reads nothing and never answers, so the exchange still waits when it is
    /// lost: it is charged its one query over TLS, and it is a lost step. Break: read
    /// `sends.left()` before `drop(exchange)` in `lose`, and the query is charged nothing and is no
    /// step.
    #[tokio::test]
    async fn a_lost_exchange_is_read_after_its_drop() {
        use crate::dot::tests::{NAME, peer};

        // Kept to the end, so the connection stays open and its query unanswered.
        let silent = peer(NAME).await;
        let upstream = Upstream::tls(
            silent.address.server_name().cloned().unwrap(),
            [silent.address.socket()],
        );
        let at = silent.address.socket();
        let client = UpstreamClient::new()
            .with_timeout(Duration::from_secs(5))
            .with_encrypted(crate::Encrypted::new(
                &crate::TlsClients::new(silent.roots.clone()).unwrap(),
            ));
        let resolution = Resolution::new(client, RetryPolicy::default());
        let request = Request::new(question());
        let upstreams = [upstream];
        let health = UpstreamHealth::new(&upstreams);
        let mut path = Path::new();
        let mut schedule = Schedule::start(
            &resolution,
            &request,
            &upstreams,
            &health,
            (None, None),
            None,
            &mut path,
        )
        .await
        .unwrap();
        let Begin::Send(attempt) = schedule.begin(Turn::First).await else {
            panic!("the attempt goes out");
        };
        let mut exchange = Box::pin(attempt.exchange());
        let waited = tokio::time::timeout(Duration::from_millis(500), &mut exchange).await;
        assert!(waited.is_err(), "the exchange ended: {waited:?}");
        assert!(!attempt.sends.settled());
        schedule.lose(&attempt, exchange, &mut path);
        assert!(
            attempt.sends.settled(),
            "a lost exchange is marked settled, so its connection keeps it apart"
        );
        let left = schedule
            .allowances
            .iter()
            .find(|(address, _)| *address == tadoru_core::Destination::Address(at))
            .map(|(_, allowance)| allowance.left(UpstreamProtocol::Tls));
        assert_eq!(left, Some(2), "one query of three over TLS is spent");
        let steps: Vec<_> = path
            .steps()
            .iter()
            .map(|step| (step.socket(), step.protocol, step.outcome, step.queries))
            .collect();
        assert_eq!(steps, [(at, UpstreamProtocol::Tls, Outcome::Lost, 1)]);
    }

    /// `count` DoT servers that answer, and a client that trusts them all, with a budget of
    /// `sockets`. The servers are kept with the upstreams, so they serve until the test ends.
    async fn dot_peers(
        count: usize,
        sockets: usize,
    ) -> (Vec<crate::dot::tests::Peer>, Vec<Upstream>, UpstreamClient) {
        let mut peers = Vec::new();
        let mut upstreams = Vec::new();
        for _ in 0..count {
            let (peer, upstream) = crate::dot::tests::answering().await;
            peers.push(peer);
            upstreams.push(upstream);
        }
        let mut roots = peers[0].roots.clone();
        for peer in &peers[1..] {
            roots.roots.extend(peer.roots.roots.iter().cloned());
        }
        let client = UpstreamClient::new()
            .with_max_sockets(sockets)
            .with_timeout(Duration::from_millis(500))
            .with_encrypted(crate::Encrypted::new(
                &crate::TlsClients::new(roots).unwrap(),
            ));
        (peers, upstreams, client)
    }

    /// Start a schedule over `upstreams`, make ready one attempt at each of `turns`, send the one
    /// at `short`, which finds no socket, and end it with the attempts at `out` out, each taken
    /// with `Attempt::busy` from its own `Begin::Send`. Answers the address that the move goes
    /// to, or `None` where the exchange ends with no socket left.
    async fn moved_after_a_shortage(
        client: &UpstreamClient,
        upstreams: &[Upstream],
        turns: &[Turn],
        (short, out): (usize, &[usize]),
    ) -> Option<SocketAddr> {
        let resolution = Resolution::new(client.clone(), RetryPolicy::default());
        let request = Request::new(question());
        let health = UpstreamHealth::new(upstreams);
        let mut path = Path::off();
        let mut schedule = Schedule::start(
            &resolution,
            &request,
            upstreams,
            &health,
            (None, None),
            None,
            &mut path,
        )
        .await
        .unwrap();
        let mut attempts = Vec::new();
        for turn in turns {
            let Begin::Send(attempt) = schedule.begin(*turn).await else {
                panic!("the turn {turn:?} goes out");
            };
            attempts.push(attempt);
        }
        let exchange = attempts[short].send().await;
        assert!(
            matches!(exchange.reply, Err(UpstreamError::NoSocketsLeft { .. })),
            "the short attempt found a socket: {:?}",
            exchange.reply
        );
        let busy: Vec<Busy> = out.iter().map(|at| attempts[*at].busy()).collect();
        match schedule.end(&attempts[short], exchange, &busy, &mut path) {
            Verdict::Failed => {
                let Begin::Send(moved) = schedule.begin(Turn::RetryBeside).await else {
                    panic!("the move goes out");
                };
                Some(moved.rotated.addresses()[0].socket())
            }
            Verdict::NoSocket(_) => None,
            _ => panic!("a shortage is a move or no socket"),
        }
    }

    /// A move after a socket shortage passes over the members of a race that are out, at their
    /// upstream and at their address. Each member out is a real attempt.
    ///
    /// - A, B, C, with open connections to B and C, which hold the budget. A finds no socket. With
    ///   nobody out the move goes to B, with B out to C, and with B and C out it ends with no socket.
    /// - A, B and B2, a second upstream at the address of B, with a connection to B. With B out, B2
    ///   is the same server, so the move ends with no socket. With nobody out it goes to B.
    /// - A, D of two addresses, and C, with connections to both addresses of D and to C. A goes out
    ///   again at its second turn, and the next place of D is its other address. With D out at its
    ///   first address, the move passes over D at the other one and goes to C. With nobody out it
    ///   goes to D at its other address.
    ///
    /// Breaks: drop the check of the upstream in the move search (the third case moves to D), drop
    /// the check of the address (the second case moves to B2), drop both (the first case moves to
    /// B while B is out).
    #[tokio::test]
    async fn a_move_passes_over_the_members_that_are_out() {
        let target = |upstream: &Upstream| upstream.addresses()[0].socket();
        let request = Request::new(question());

        let (_peers, three, client) = dot_peers(3, 2).await;
        for upstream in &three[1..] {
            client
                .resolve(&request, upstream)
                .await
                .expect("it answers");
        }
        let (at_b, at_c) = (target(&three[1]), target(&three[2]));
        let first = [Turn::First, Turn::Beside, Turn::Beside];
        let cases = [
            (&first[..1], &[][..], Some(at_b)),
            (&first[..2], &[1][..], Some(at_c)),
            (&first[..], &[1, 2][..], None),
        ];
        for (turns, out, expected) in cases {
            let moved = moved_after_a_shortage(&client, &three, turns, (0, out)).await;
            assert_eq!(moved, expected, "A, B, C with {out:?} out");
        }

        let (_peers, two, client) = dot_peers(2, 1).await;
        client.resolve(&request, &two[1]).await.expect("it answers");
        let same = [two[0].clone(), two[1].clone(), two[1].clone()];
        let at_b = target(&same[1]);
        for (out, expected) in [(&[][..], Some(at_b)), (&[1][..], None)] {
            let turns = [Turn::First, Turn::Beside];
            let moved = moved_after_a_shortage(&client, &same, &turns, (0, out)).await;
            assert_eq!(moved, expected, "A, B, B2 with {out:?} out");
        }

        let (_peers, four, client) = dot_peers(4, 3).await;
        let name = four[1].addresses()[0].server_name().cloned().unwrap();
        let d = Upstream::tls(name, [target(&four[1]), target(&four[2])]);
        for upstream in &four[1..] {
            client
                .resolve(&request, upstream)
                .await
                .expect("it answers");
        }
        let at_other = target(&four[2]);
        let at_c = target(&four[3]);
        let around = [four[0].clone(), d, four[3].clone()];
        let turns = [Turn::First, Turn::Beside, Turn::Beside, Turn::RetryBeside];
        for (out, expected) in [(&[][..], Some(at_other)), (&[1][..], Some(at_c))] {
            let moved = moved_after_a_shortage(&client, &around, &turns, (3, out)).await;
            assert_eq!(moved, expected, "A, D, C with {out:?} out");
        }
    }

    /// A move goes on from the cursor, never back to a place that a member started after it already
    /// took. A, B and C, with open connections to B and C, which hold the budget. A and B go out as
    /// a pair, B answers first, and A then finds no socket: the move goes to C, and B, asked
    /// already, is not asked again. Break: search from the place of A, as one attempt at a time
    /// did, and the move goes to B.
    #[tokio::test]
    async fn a_move_goes_on_from_the_cursor() {
        let (_peers, upstreams, client) = dot_peers(3, 2).await;
        let request = Request::new(question());
        for upstream in &upstreams[1..] {
            client
                .resolve(&request, upstream)
                .await
                .expect("it answers");
        }
        let resolution = Resolution::new(client, RetryPolicy::default());
        let health = UpstreamHealth::new(&upstreams);
        let mut path = Path::off();
        let mut schedule = Schedule::start(
            &resolution,
            &request,
            &upstreams,
            &health,
            (None, None),
            None,
            &mut path,
        )
        .await
        .unwrap();
        let Begin::Send(a) = schedule.begin(Turn::First).await else {
            panic!("A goes out");
        };
        let Begin::Send(b) = schedule.begin(Turn::Beside).await else {
            panic!("B goes out");
        };
        let answered = b.send().await;
        assert!(answered.reply.is_ok(), "B answers: {:?}", answered.reply);
        assert!(matches!(
            schedule.end(&b, answered, &[a.busy()], &mut path),
            Verdict::Answer(_)
        ));
        let short = a.send().await;
        assert!(matches!(
            short.reply,
            Err(UpstreamError::NoSocketsLeft { .. })
        ));
        assert!(matches!(
            schedule.end(&a, short, &[], &mut path),
            Verdict::Failed
        ));
        let Begin::Send(moved) = schedule.begin(Turn::RetryBeside).await else {
            panic!("the move goes out");
        };
        assert_eq!(
            moved.target,
            tadoru_core::Destination::Address(upstreams[2].addresses()[0].socket())
        );
    }

    /// `lose` sets the settle mark before it drops the exchange: an exchange that reads the mark of
    /// its `Sends` as it drops sees it set. Break: set the mark after the drop.
    #[tokio::test]
    async fn lose_marks_the_exchange_before_it_drops_it() {
        struct Watch {
            sends: Arc<Sends>,
            seen: Arc<std::sync::atomic::AtomicBool>,
        }
        impl Future for Watch {
            type Output = Exchange;
            fn poll(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Exchange> {
                std::task::Poll::Pending
            }
        }
        impl Drop for Watch {
            fn drop(&mut self) {
                self.seen.store(self.sends.settled(), Ordering::SeqCst);
            }
        }
        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstreams = [Upstream::udp([silent.local_addr().unwrap()])];
        let resolution = Resolution::new(UpstreamClient::new(), RetryPolicy::default());
        let request = Request::new(question());
        let health = UpstreamHealth::new(&upstreams);
        let mut path = Path::off();
        let mut schedule = Schedule::start(
            &resolution,
            &request,
            &upstreams,
            &health,
            (None, None),
            None,
            &mut path,
        )
        .await
        .unwrap();
        let Begin::Send(attempt) = schedule.begin(Turn::First).await else {
            panic!("the attempt goes out");
        };
        let seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watch = Watch {
            sends: Arc::clone(&attempt.sends),
            seen: Arc::clone(&seen),
        };
        schedule.lose(&attempt, watch, &mut path);
        assert!(seen.load(Ordering::SeqCst), "the mark came after the drop");
    }

    /// The count of `dns_upstream_retries_total` that the recorder of a test holds.
    fn retries(handle: &metrics_exporter_prometheus::PrometheusHandle) -> u64 {
        handle
            .render()
            .lines()
            .find(|line| line.starts_with(UPSTREAM_RETRIES))
            .and_then(|line| line.rsplit(' ').next())
            .map_or(0, |count| count.parse().unwrap())
    }

    /// Each turn waits the backoff and counts a retry as the single path of today does, and the
    /// turns of a pair as the race needs them. An address with no allowance left is skipped after
    /// the backoff and the count of its retry, and an unwalkable one before both. A second member
    /// waits for nothing and counts nothing in the first pair, and counts a retry in a later one. A
    /// retry with 60 ms left of a deadline waits those 60 ms, not the backoff, and then stops with
    /// no retry counted. The clock is paused, so a wait is exactly the backoff of 100 ms or what is
    /// left. Breaks: check the allowance in `place`, before the wait (the skip then waits 0 ms);
    /// check the unwalkable address in `ready` (it then waits 100 ms); count `Beside` as a retry;
    /// count the retry in `place` (the stop counts one).
    #[tokio::test(start_paused = true)]
    async fn the_turns_wait_and_count_as_the_single_path_and_a_pair_need() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let addresses: Vec<SocketAddr> = (1..=3)
            .map(|last| SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), 53)))
            .collect();
        let upstreams: Vec<Upstream> = addresses.iter().map(|at| Upstream::udp([*at])).collect();
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(500)),
            RetryPolicy {
                deadline: Duration::from_secs(3),
                max_retries: 2,
                backoff: Duration::from_millis(100),
            },
        );
        let short = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(500)),
            RetryPolicy {
                deadline: Duration::from_millis(60),
                max_retries: 2,
                backoff: Duration::from_millis(100),
            },
        );
        let request = Request::new(question());
        let spent = Allowance::FULL.after(
            Used::one(UpstreamProtocol::Udp)
                .and(Used::one(UpstreamProtocol::Udp))
                .and(Used::one(UpstreamProtocol::Udp)),
        );
        assert_eq!(
            spent.left(UpstreamProtocol::Udp),
            0,
            "the test needs none left"
        );

        // What one turn did: whether it sent, how long it waited, and the retries it counted.
        #[derive(Debug, PartialEq, Eq)]
        enum Did {
            Sent,
            Skipped,
            Stopped,
        }
        let mut cases = Vec::new();
        for (case, turns) in [
            ("no allowance", [Turn::First, Turn::Retry]),
            ("unwalkable", [Turn::First, Turn::Retry]),
            ("first pair", [Turn::First, Turn::Beside]),
            ("later pair", [Turn::Retry, Turn::RetryBeside]),
            ("short deadline", [Turn::First, Turn::Retry]),
        ] {
            let resolution = match case {
                "short deadline" => &short,
                _ => &resolution,
            };
            let health = UpstreamHealth::new(&upstreams);
            let mut path = Path::off();
            let mut schedule = Schedule::start(
                resolution,
                &request,
                &upstreams,
                &health,
                (None, None),
                None,
                &mut path,
            )
            .await
            .unwrap();
            // The order starts at the first upstream, and the second turn goes to the second.
            match case {
                "no allowance" => schedule
                    .allowances
                    .push((Destination::Address(addresses[1]), spent)),
                "unwalkable" => schedule.unwalkable.push(Destination::Address(addresses[1])),
                _ => {}
            }
            let mut did = Vec::new();
            for turn in turns {
                let before = (Instant::now(), retries(&handle));
                let outcome = match schedule.begin(turn).await {
                    Begin::Send(_) => Did::Sent,
                    Begin::Skip => Did::Skipped,
                    Begin::Stop => Did::Stopped,
                };
                let waited = u64::try_from(before.0.elapsed().as_millis()).unwrap();
                did.push((outcome, waited, retries(&handle) - before.1));
            }
            cases.push((case, did));
        }
        assert_eq!(
            cases,
            [
                (
                    "no allowance",
                    vec![(Did::Sent, 0, 0), (Did::Skipped, 100, 1)]
                ),
                ("unwalkable", vec![(Did::Sent, 0, 0), (Did::Skipped, 0, 0)]),
                ("first pair", vec![(Did::Sent, 0, 0), (Did::Sent, 0, 0)]),
                ("later pair", vec![(Did::Sent, 100, 1), (Did::Sent, 0, 1)]),
                (
                    "short deadline",
                    vec![(Did::Sent, 0, 0), (Did::Stopped, 60, 0)]
                ),
            ]
        );
    }

    /// Two names at one port and one name at two ports are three peers in one resolution. A peer
    /// that `charge` left no allowance, or that has an unwalkable chain, is skipped alone. A peer
    /// that refused EDNS is asked without it alone. Each case marks `b.invalid:53`, and then
    /// `a.invalid:53`, whose other port stays asked with EDNS. The control marks nothing. Breaks:
    /// compare the keys by the port alone, and `a.invalid:53` is skipped with `b.invalid:53`; by
    /// the host alone, and `a.invalid:5353` is skipped with `a.invalid:53`.
    #[tokio::test(start_paused = true)]
    async fn each_named_peer_has_keys_of_its_own_in_a_resolution() {
        use crate::upstream::named;
        let upstreams = [
            Upstream::named(UpstreamProtocol::Udp, "a.invalid", 53),
            Upstream::named(UpstreamProtocol::Udp, "b.invalid", 53),
            Upstream::named(UpstreamProtocol::Udp, "a.invalid", 5353),
        ];
        let peers = [
            named("a.invalid", 53),
            named("b.invalid", 53),
            named("a.invalid", 5353),
        ];
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(500)),
            RetryPolicy {
                deadline: Duration::from_secs(3),
                max_retries: 2,
                backoff: Duration::from_millis(100),
            },
        );
        let request = Request::new(question());
        let spent = Allowance::FULL.after(
            Used::one(UpstreamProtocol::Udp)
                .and(Used::one(UpstreamProtocol::Udp))
                .and(Used::one(UpstreamProtocol::Udp)),
        );
        let mut cases = vec![("control", 0)];
        for marked in [1, 0] {
            for case in ["no allowance", "unwalkable", "edns blind"] {
                cases.push((case, marked));
            }
        }
        for (case, marked) in cases {
            let health = UpstreamHealth::new(&upstreams);
            let mut path = Path::off();
            let mut schedule = Schedule::start(
                &resolution,
                &request,
                &upstreams,
                &health,
                (None, None),
                None,
                &mut path,
            )
            .await
            .unwrap();
            let peer = peers[marked].clone();
            match case {
                "no allowance" => schedule.charge(peer, spent),
                "unwalkable" => schedule.unwalkable.push(peer),
                "edns blind" => schedule.edns_blind.push(peer),
                _ => {}
            }
            let mut seen = Vec::new();
            for turn in [Turn::First, Turn::Retry, Turn::Retry] {
                seen.push(match schedule.begin(turn).await {
                    Begin::Send(attempt) => Some((attempt.target.clone(), attempt.blind)),
                    Begin::Skip => None,
                    Begin::Stop => panic!("{case}: the resolution stopped"),
                });
            }
            let mut expected: Vec<_> = peers
                .iter()
                .map(|peer| Some((peer.clone(), false)))
                .collect();
            match case {
                "control" => {}
                "edns blind" => expected[marked] = Some((peers[marked].clone(), true)),
                _ => expected[marked] = None,
            }
            assert_eq!(seen, expected, "{case} at {}", peers[marked]);
        }
    }

    /// The move after a socket shortage goes to an open connection of a named peer, and passes
    /// over a member out at that peer alone. `192.0.2.1:53` finds no socket. `a.invalid:53` and
    /// `b.invalid:53`, named `tcp://` upstreams, hold open connections. The move goes to
    /// `a.invalid:53` with nobody out, or with a member out at `a.invalid:5353` or at
    /// `b.invalid:53`. It goes to `b.invalid:53` with a member out at `a.invalid:53`. Breaks:
    /// compare the peer of a member by its port alone, and the member at `b.invalid:53` moves it
    /// on; by its host alone, and the member at `a.invalid:5353` does.
    #[tokio::test]
    async fn a_move_after_a_shortage_passes_over_a_named_peer_that_is_out() {
        use crate::upstream::named;
        let upstreams = [
            Upstream::tcp(["192.0.2.1:53".parse().unwrap()]),
            Upstream::named(UpstreamProtocol::Tcp, "a.invalid", 53),
            Upstream::named(UpstreamProtocol::Tcp, "b.invalid", 53),
        ];
        let client = UpstreamClient::new()
            .with_max_sockets(0)
            .with_timeout(Duration::from_millis(500));
        let _held = [
            client.hold_open_tcp(&upstreams[1]).await,
            client.hold_open_tcp(&upstreams[2]).await,
        ];
        let resolution = Resolution::new(client, RetryPolicy::default());
        let request = Request::new(question());
        for (out, expected) in [
            (None, named("a.invalid", 53)),
            (Some(named("a.invalid", 5353)), named("a.invalid", 53)),
            (Some(named("b.invalid", 53)), named("a.invalid", 53)),
            (Some(named("a.invalid", 53)), named("b.invalid", 53)),
        ] {
            let health = UpstreamHealth::new(&upstreams);
            let mut path = Path::off();
            let mut schedule = Schedule::start(
                &resolution,
                &request,
                &upstreams,
                &health,
                (None, None),
                None,
                &mut path,
            )
            .await
            .unwrap();
            let Begin::Send(short) = schedule.begin(Turn::First).await else {
                panic!("the first upstream goes out");
            };
            let exchange = short.send().await;
            assert!(
                matches!(exchange.reply, Err(UpstreamError::NoSocketsLeft { .. })),
                "{:?}",
                exchange.reply
            );
            let busy: Vec<Busy> = out
                .iter()
                .map(|target| Busy {
                    upstream: 99,
                    target: target.clone(),
                })
                .collect();
            assert!(matches!(
                schedule.end(&short, exchange, &busy, &mut path),
                Verdict::Failed
            ));
            let Begin::Send(moved) = schedule.begin(Turn::RetryBeside).await else {
                panic!("the move goes out with {out:?} out");
            };
            assert_eq!(moved.target, expected, "with {out:?} out");
        }
    }

    /// A member out clashes with a place at its upstream or at its peer, and a name is a peer of
    /// its own: two names at one port, one name at two ports, and a name beside an address do not
    /// clash. The control is the same peer at another upstream, which does. The admission of a
    /// race and the move after a socket shortage both ask `Busy::clashes`. Breaks: compare the
    /// peers by the port alone, and `b.invalid:853` clashes; drop the check of the peer, and the
    /// control does not.
    #[test]
    fn a_named_peer_clashes_with_itself_alone() {
        use crate::upstream::named;
        let out = Busy {
            upstream: 0,
            target: named("a.invalid", 853),
        };
        let address = Destination::Address("192.0.2.1:853".parse().unwrap());
        assert!(
            out.clashes(0, Some(&named("b.invalid", 853))),
            "its upstream"
        );
        assert!(
            out.clashes(1, Some(&named("a.invalid", 853))),
            "its peer at another upstream"
        );
        assert!(
            out.clashes(1, Some(&named("A.invalid.", 853))),
            "its peer in another case"
        );
        assert!(
            !out.clashes(1, Some(&named("b.invalid", 853))),
            "another name"
        );
        assert!(
            !out.clashes(1, Some(&named("a.invalid", 443))),
            "another port"
        );
        assert!(!out.clashes(1, Some(&address)), "an address");
        assert!(!out.clashes(1, None), "no address");
    }

    /// An attempt at a named peer, which no transport reaches, is counted against its upstream in
    /// `dns_upstream_chosen_total`, with no sample of its speed and no change of its rest, and
    /// writes no step. The resolution goes on to the next upstream, and four such attempts make no
    /// suspect. Breaks: leave `Unrouted` to the arm that records nothing (no count); record it as
    /// unanswered (a sample in the average); read it as a silence in `heard_from` (a suspect); count
    /// it for upstream 0.
    #[tokio::test]
    async fn an_unrouted_attempt_is_counted_and_samples_nothing() {
        let other: std::net::SocketAddr = "192.0.2.1:53".parse().unwrap();
        let upstreams = [
            Upstream::udp([other]),
            Upstream::named(UpstreamProtocol::Tls, "a.invalid", 853),
        ];
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(200)),
            RetryPolicy::default(),
        );
        let request = Request::new(question());
        let health = UpstreamHealth::new(&upstreams);
        // The other one has a sample, so the named one, which never gets one, goes first.
        let peer = tadoru_core::Destination::Address(other);
        health.record(0, 0, &peer, "udp", Duration::from_millis(10));
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let mut path = Path::new();
        let mut schedule = Schedule::start(
            &resolution,
            &request,
            &upstreams,
            &health,
            (None, None),
            None,
            &mut path,
        )
        .await
        .unwrap();
        let Begin::Send(attempt) = schedule.begin(Turn::First).await else {
            panic!("the named upstream goes first");
        };
        assert_eq!(attempt.chosen, 1);
        let exchange = attempt.send().await;
        assert!(
            matches!(exchange.reply, Err(UpstreamError::Unrouted { .. })),
            "{:?}",
            exchange.reply
        );
        assert!(matches!(
            schedule.end(&attempt, exchange, &[], &mut path),
            Verdict::Failed
        ));
        assert!(path.steps().is_empty(), "{:?}", path.steps());
        let rendered = handle.render();
        let lines: Vec<&str> = rendered
            .lines()
            .filter(|line| line.contains("a.invalid:853"))
            .collect();
        assert_eq!(
            lines,
            ["dns_upstream_chosen_total{upstream=\"a.invalid:853\",protocol=\"tls\"} 1"]
        );
        use crate::resolution::race::tests::racing::hour;
        assert_eq!(hour(&health, 0), (1, 0, 0));
        assert_eq!(hour(&health, 1), (0, 1, 0));
        let order = health.order(&upstreams, Instant::now(), None).unwrap();
        assert_eq!(
            order.upstreams,
            [1, 0],
            "no sample moved the named one: {order:?}"
        );
        let Begin::Send(next) = schedule.begin(Turn::Retry).await else {
            panic!("the resolution goes on");
        };
        assert_eq!(next.chosen, 0);
        drop(next);
        drop(schedule);
        // Three more resolutions, each with one attempt that sent nothing: three silences would
        // make the upstream suspect, and these are no silence.
        for _ in 0..3 {
            let mut path = Path::off();
            let mut schedule = Schedule::start(
                &resolution,
                &request,
                &upstreams,
                &health,
                (None, None),
                None,
                &mut path,
            )
            .await
            .unwrap();
            let Begin::Send(attempt) = schedule.begin(Turn::First).await else {
                panic!("the named upstream goes first again");
            };
            assert_eq!(attempt.chosen, 1);
            let exchange = attempt.send().await;
            schedule.end(&attempt, exchange, &[], &mut path);
        }
        assert!(
            !health.suspect(1),
            "four attempts that sent nothing made it suspect"
        );
        assert!(!health.resting(1, Instant::now()));
    }
}
