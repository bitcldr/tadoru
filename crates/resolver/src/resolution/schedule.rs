//! The schedule of the attempts of one resolution, and the step of one attempt.
//!
//! [`Resolution`] asks upstreams one attempt at a time. What the attempts share lives in a
//! [`Schedule`]: the order of the upstreams, one cursor in it, one deadline, the allowance of each
//! address, the addresses that refused the OPT record or sent a chain that cannot be walked, the
//! backoff, and the best failure reply. One attempt is three calls on it:
//!
//! 1. [`Schedule::begin`] picks the place of the attempt in the order, waits out the backoff, and
//!    checks the deadline, the rests and the allowance. It answers an [`Attempt`] that is ready to
//!    send, or why none goes out.
//! 2. [`Attempt::send`] makes the exchange. It borrows nothing of the schedule, so two attempts can
//!    be out at once. The attempt holds its own count of what it sent, so a dropped exchange still
//!    says what left.
//! 3. [`Schedule::end`] records what the exchange did, to the path, the allowance and the health of
//!    the upstream, and gives a [`Verdict`] on that one exchange. [`Schedule::lose`] does the same
//!    for an exchange that was dropped before it ended.
//!
//! [`Schedule::finish`] says what the resolution answers where no attempt ended it.
//!
//! See `docs/11-console-parity/05-resolver-and-forwarders.md`, "The scheduler of a route".

use std::net::SocketAddr;
use std::time::Duration;

use dns_proto::Message;
use metrics::counter;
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
use crate::telemetry::{UPSTREAM_REJECTIONS, UPSTREAM_RETRIES};
use crate::upstream::Upstream;

/// How an attempt follows the attempts before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Turn {
    /// The first attempt of the resolution: it waits for no backoff and is no retry.
    First,
    /// An attempt after another one: it waits out the backoff, unless it moves to an open
    /// connection, and it counts as a retry.
    Retry,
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
    /// connection. One resolution at a time ends with the error, as a new socket elsewhere would
    /// meet the same refusal. In a race, it ends this exchange alone while another is out.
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
    /// addresses follow it. A move to an open connection puts it there, and the attempts after
    /// the move go on from it. They started again from the number of the attempt, which asked
    /// the moved-to upstream twice and skipped the next one (R-UF-002).
    cursor: usize,
    /// Where the next attempt goes instead of the turn order, with the turn of its address,
    /// after a connect found no socket left (`08-encrypted-transports/04-encrypted-forwarders.md`).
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
    edns_blind: Vec<SocketAddr>,
    allowances: Vec<(SocketAddr, Allowance)>,
    /// Addresses that sent an answer whose alias chain cannot be walked, and the first such
    /// failure. Such an address is not asked again in this resolution: the next reply is the same
    /// zone, read the same way. The failure is what the resolution says where nobody answered and
    /// no upstream sent a failure code, whatever failed after it, so the client learns why. Found
    /// by review.
    unwalkable: Vec<SocketAddr>,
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
    target: SocketAddr,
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
    /// known where the exchange was dropped ([`Schedule::lose`]).
    sends: Sends,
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
        // and the question fails at once (`05-latency-based-selection.md`).
        let Some(mut order) = health.order(upstreams, started, Some(resolution.client.timeout()))
        else {
            return Err(UpstreamError::Resting);
        };
        // A suspect upstream, or one whose rest is over, gets the server's own probe first, and the
        // order is read again after it, with no second claim. A client question never settles a
        // rest, so no client chooses which upstream rests (R-UFA-001). A probe that could not be
        // sent gave its claims back, and where the route is at rest its cause is the answer: the
        // budget, the sockets or the deadline of this machine, not `resting` (R-UF2-001).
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

    /// Make the next attempt ready, as `turn` says it follows the ones before it.
    pub(super) async fn begin(&mut self, turn: Turn) -> Begin<'a> {
        let resolution = self.resolution;
        // A retry goes somewhere else. Asking the address that just failed
        // to answer usually fails again, and it is the one upstream we have
        // evidence against. The address rotates as well as the upstream:
        // one operator's primary and secondary are separate machines, so
        // retrying an upstream without moving to its other address asks the
        // dead machine again.
        let moving = self.moved.is_some();
        let place = self.moved.take().unwrap_or(self.cursor);
        self.cursor = place + 1;
        let at = place % self.ordered;
        let turn_of_address = place / self.ordered;
        let chosen = self.order.upstreams.get(at).copied().unwrap_or(0);
        let upstream = &self.upstreams[chosen];
        // Which of this upstream's addresses the rotation lands on, so the
        // measurement goes against the machine that was actually asked.
        let address = turn_of_address % upstream.addresses().len().max(1);
        let rotated = upstream.rotated(turn_of_address);
        let target = rotated.addresses()[0].socket();

        // An address that sent an answer whose alias chain cannot be walked is not asked again,
        // and the turn that comes back to it sends nothing. So it waits for no backoff and
        // counts no retry. The first version skipped it after both, which spent the deadline
        // and counted retries that never went out. Found by review.
        if self.unwalkable.contains(&target) {
            return Begin::Skip;
        }

        // A move to an open connection waits for no backoff: the last attempt asked nobody.
        if turn == Turn::Retry && !moving {
            let Some(left) = resolution.remaining(self.started, self.until) else {
                return Begin::Stop;
            };
            // Never past what is left. A backoff that outlasts the deadline
            // is a wait with no attempt after it.
            tokio::time::sleep(self.backoff.min(left)).await;
            self.backoff = self.backoff.saturating_mul(2);
        }

        // The attempt gets the smaller of its own timeout and what is left
        // of the whole deadline, so a slow first attempt shortens the
        // second rather than overrunning the budget.
        let Some(left) = resolution.remaining(self.started, self.until) else {
            return Begin::Stop;
        };
        // The rests again, before each send. Where every upstream of the route rests by now, a
        // probe that another resolution sent heard nothing, and no question may go to a route at
        // rest but its probe. The order was read before that (R-UF-001).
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
        if turn == Turn::Retry {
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
        let sends = match self.budget {
            Some(budget) => Sends::within(allowance).spending(budget),
            None => Sends::within(allowance),
        }
        .offering(&self.offer)
        .uncut(full);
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
    pub(super) fn end(
        &mut self,
        attempt: &Attempt<'a>,
        exchange: Exchange,
        path: &mut Path,
    ) -> Verdict {
        let resolution = self.resolution;
        let health = self.health;
        let &Attempt {
            place,
            chosen,
            address,
            ref rotated,
            target,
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
            (target, protocol),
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
        self.charge(target, allowance.after(exchange.used));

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
            // a broken DoQ stream and an HTTP failure. Without a sample, an upstream with a bad
            // certificate keeps none, and `choose` puts it first in every resolution
            // (`08-encrypted-transports/04-encrypted-forwarders.md`). `Busy` and
            // `NoSocketsLeft` are shortages on this machine, and they record nothing.
            Err(
                UpstreamError::TimedOut { .. }
                | UpstreamError::EdnsRefused { .. }
                | UpstreamError::Handshake { .. }
                | UpstreamError::Certificate { .. }
                | UpstreamError::ConnectionLost { .. }
                | UpstreamError::Down { .. }
                | UpstreamError::Protocol { .. }
                | UpstreamError::Http { .. }
                | UpstreamError::Unwalkable { .. },
            ) => health.record_unanswered(chosen, address, target, protocol.label(), timeout),
            // A socket error after a query left is the network saying the server is not there,
            // such as an ICMP port unreachable on the connected datagram socket (RFC 9520
            // section 2.3). It sinks the upstream as a timeout does. Without it, a router whose
            // DNS port closed kept its last average and took the first attempt of every
            // resolution. A socket error before anything left, such as a bind that failed, is
            // this machine's own and records nothing. Found by review of the plan.
            Err(UpstreamError::Socket { .. }) if exchange.used.total() > 0 => {
                health.record_unanswered(chosen, address, target, protocol.label(), timeout);
            }
            // Everything else says nothing about how fast this upstream is.
            Err(_) => {}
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
                    self.edns_blind.push(target);
                }
                self.rejected = Some(reply);
            }
            Ok(answer) => return Verdict::Answer(answer),
            // A full socket budget is ours, not the upstream's. A new socket elsewhere would
            // meet the same refusal, so retrying would spend the backoff and the deadline to
            // reach the same answer. An upstream with an open pooled connection needs no new
            // socket, so the next attempt goes to the first such upstream after this one in
            // the turn order, with no backoff. The move counts as an attempt, so the bound
            // on attempts stays the same.
            // The search follows the order from where this attempt stands, so it reaches an
            // upstream at rest only after every other one. The numbers of the list took a
            // resting upstream ahead of one that answers. Found by the plan pass.
            Err(error @ UpstreamError::NoSocketsLeft { .. }) => {
                let ordered = self.ordered;
                let next = (1..ordered).map(|step| place + step).find(|next| {
                    self.order
                        .upstreams
                        .get(next % ordered)
                        .is_some_and(|&index| {
                            resolution
                                .client
                                .is_connected(&self.upstreams[index].rotated(next / ordered))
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
                self.unwalkable.push(target);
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
    /// no rest and no failure. The counters of a dropped exchange come with the race of
    /// `11-console-parity/05-resolver-and-forwarders.md`, "Accounting".
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the race of 11.05 task 5 calls it")
    )]
    pub(super) fn lose(&mut self, attempt: &Attempt<'a>, path: &mut Path) {
        let used = attempt.sends.left();
        self.charge(attempt.target, attempt.allowance.after(used));
        if used.total() == 0 {
            return;
        }
        let question = &self.request.question;
        path.record(|| Step {
            server: attempt.target,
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
    fn charge(&mut self, target: SocketAddr, after: Allowance) {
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
    pub(super) fn finish(self) -> Result<Message<'static>, UpstreamError> {
        // Everybody failed, but somebody said so in a real response. That code
        // is more truthful than an error we invent, and it carries the reply's
        // authority section and its extended error, if it has one.
        //
        // It wins over every error, a referral included. So where one upstream
        // answered SERVFAIL and another sent a referral, the client gets the
        // SERVFAIL, and the referral shows only in the attempt's own failure
        // counter. The referral is the outcome only where no upstream sent a
        // failure code.
        if let Some(reply) = self.rejected {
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
            .or(self.last)
            .unwrap_or(UpstreamError::DeadlineSpent {
                deadline: self.resolution.policy.deadline,
            }))
    }
}

impl Attempt<'_> {
    /// Make the exchange of this attempt, within what its `sends` allows.
    pub(super) async fn send(&self) -> Exchange {
        if self.blind {
            self.client
                .clone()
                .without_edns()
                .resolve_within(self.request, &self.rotated, self.deadline, &self.sends)
                .await
        } else {
            // Each attempt draws a new identifier and binds a new socket,
            // so an attacker who guessed one does not get a second chance.
            self.client
                .resolve_within(self.request, &self.rotated, self.deadline, &self.sends)
                .await
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::Ordering;

    use dns_proto::{Class, Name, Question, RecordType};
    use tokio::net::UdpSocket;

    use super::*;
    use crate::UpstreamProtocol;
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
    /// timeout (decision 433). Under a bound of 150 ms from the caller, as a later half of a chase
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
            if sent {
                // The upstream never answers, so the exchange still waits when it is dropped.
                let waited = tokio::time::timeout(Duration::from_millis(50), attempt.send()).await;
                assert!(waited.is_err(), "the exchange ended: {waited:?}");
                let mut buffer = [0u8; 512];
                silent.recv_from(&mut buffer).await.unwrap();
            }
            schedule.lose(&attempt, &mut path);

            let left = schedule
                .allowances
                .iter()
                .find(|(at, _)| *at == address)
                .map(|(_, allowance)| allowance.left(UpstreamProtocol::Udp));
            let steps: Vec<_> = path
                .steps()
                .iter()
                .map(|step| (step.server, step.protocol, step.outcome, step.queries))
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
}
