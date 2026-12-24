//! The steps of [`Iteration::ask`]: the state of one ask of a zone across its servers, and the
//! steps that read and change it between the awaits of `ask`.
//!
//! Every step is synchronous, and every await stays in `ask`, so the order of the exchanges reads
//! in one place. A step that ends the ask hands back the error that `ask` returns with its `?`.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant as StdInstant};

use dns_proto::{Message, Name};
use metrics::counter;
use tokio::time::Instant;

use super::group::Member;
use super::last_hour::Ran;
use super::{
    Candidate, Exchanged, Heard, Hedge, Iteration, IterationError, Lost, Parallel, Pending, Plan,
    Raced, Silence, read_outcome, replied, spent_bound, unwalkable_reply,
};
use crate::allowance::{Allowance, BoundStep, Reserved};
use crate::client::{Exchange, OnMismatch};
use crate::delegation::Delegation;
use crate::error::UpstreamError;
use crate::path::{Outcome, Purpose};
use crate::recent::Attempt;
use crate::request::Request;
use crate::resolution::{error_outcome, outcome_of};
use crate::selection::Server;
use crate::step::{Asked, Query, Step};
use crate::telemetry::BELOW_ROOT_QUERIES;
use crate::upstream::UpstreamProtocol;
use crate::walk::{Bound, Walk};

/// The state of one ask of a zone, from its first server to its end.
pub(super) struct Round<'z> {
    pub(super) asked: Asked<'z>,
    zone: &'z Delegation,
    asking: &'z Request<'z>,
    /// The question without the client subnet.
    pub(super) plain: Request<'z>,
    query: Query,
    pub(super) on_mismatch: OnMismatch,
    lone: bool,
    /// Where every server needs a lookup, a looked-up address is the only way in, lame or not.
    only_lookups: bool,
    /// A server with no address that leads while servers with one follow it leads on an
    /// explore turn. Its lookup gets one timeout, the price of exploring a slow server, so
    /// the servers after it still have the rest of the deadline. Found by review.
    exploring: bool,
    /// Whether a server of this zone may hear the client's subnet at all (RFC 7871 section 12.1).
    subnet_zone: bool,
    /// With `Two` or `Three`, a socket refusal is a shortage of this machine that can pass: the
    /// walk marks the address and goes on. A mark goes where its address later gets a socket.
    /// One still set at the end ends the walk with `NoSocketsLeft`, which is no failure of the
    /// network, so the zone is not marked failing. With `One`, a refusal ends the walk at once,
    /// as before.
    marks_refusals: bool,
    /// Whether every server was asked, and every one stayed silent for the whole of its timeout.
    /// That is the one outcome that says the zone is down rather than this name.
    silence: Silence,
    escalate: Option<(IpAddr, SocketAddr)>,
    /// A server of the zone sent an answer whose alias chain cannot be walked, which says why the
    /// zone failed where no server said anything useful.
    unwalkable: bool,
    plan: Option<Plan<'z>>,
    /// The members of the first exchange whose replies the walk did not read, in member order.
    lost: Vec<Lost>,
    /// The members of a group that a socket refusal stopped before they sent anything, the lead
    /// too. Each is asked again alone, before the next server, so a `break` out of a server and
    /// a lead already passed skip none of them. `retried` holds those asked so, and whether that
    /// retry heard a reply, which the loop reads where it meets them later.
    stopped: VecDeque<Candidate<'z>>,
    retried: Vec<(IpAddr, bool)>,
    refused: Vec<IpAddr>,
    refused_limit: Option<usize>,
    /// The first address of this zone whose datagram of more than 1232 bytes was lost, and the
    /// address of the one retry at 1232 once it is asked. Where every server was asked and none
    /// answered, that address is asked once more: the one exception to one whole question per
    /// address. The retry spends from the same deadline, budget and allowance, and its reply is
    /// read as any other.
    lost_large: Option<(&'z Name<'static>, IpAddr)>,
    again: Option<IpAddr>,
    servers: VecDeque<Server<'z>>,
    at: usize,
}

/// The next server to ask, from [`Round::next_server`].
pub(super) struct Next<'z> {
    pub(super) server: Server<'z>,
    /// The member of a group that a socket refusal stopped, which this server is, alone.
    pub(super) again_alone: Option<Candidate<'z>>,
    /// Whether it is the first server of the round.
    pub(super) first: bool,
}

/// What the loop does with one address of a server, from [`Round::entry`].
pub(super) enum Entry {
    /// The next address, with this one not asked.
    Pass,
    /// The next address, with this one counted as asked already.
    Asked,
    /// The next server, with this one counted as asked already.
    Left,
    /// Ask it now.
    Ask {
        socket: SocketAddr,
        allowance: Allowance,
    },
}

/// When one exchange starts, and how long it may wait, from [`timed`].
pub(super) struct Timing {
    pub(super) now: Instant,
    /// The end of its wait: the end of a whole timeout of the client, or the deadline of the
    /// walk where that comes sooner.
    pub(super) until: Instant,
    /// The end of a whole timeout of the client.
    pub(super) full: Instant,
}

/// How the first exchange with a zone starts, from [`Round::start`].
pub(super) enum Start<'z> {
    Hedge(Hedge),
    /// The members of a group, with the guard of their first queries.
    Group(Vec<Candidate<'z>>, Reserved),
    Alone,
}

/// The exchange whose reply the walk reads, where it went and what it cost.
#[derive(Clone, Copy)]
pub(super) struct Fetched {
    /// The server that sent the reply. The winner of a race, which can be another address than
    /// the one the loop meant to ask.
    address: IpAddr,
    socket: SocketAddr,
    took: Duration,
    /// Where a hedge ran: when its reply read arrived, and its place in the order the members
    /// ended, which the booking of the members that lost reads.
    hedged: Option<(StdInstant, Option<usize>)>,
    /// The socket budget, where the half of a hedge that lost found it full.
    no_sockets: Option<usize>,
}

/// The steps of one exchange as [`Round::booked`] leaves them.
pub(super) struct Booked {
    step: Pending,
    /// A refusal of the socket before anything left: the address was not asked, so the walk can
    /// ask it again.
    refused_unsent: bool,
    ran: Ran,
}

/// What the loop does after the read of one reply, from [`Round::heard`].
#[expect(
    clippy::large_enum_variant,
    reason = "`ask` returns the answer at once, so a box would add an allocation per answer, and \
              the result of `ask` is as large"
)]
pub(super) enum Then {
    Answered(Heard),
    NextAddress,
    NextServer,
}

/// Whether `passing`, the address of a server whose reply the walk asks again about, is one of
/// `addresses`.
pub(super) fn passed(passing: Option<IpAddr>, addresses: &[IpAddr]) -> bool {
    passing.is_some_and(|from| addresses.contains(&from))
}

/// The permit and the times of one exchange, or the end of the walk where its bound or its
/// deadline is spent.
pub(super) fn timed(
    it: &Iteration,
    walk: &Walk,
    deadline: Instant,
) -> Result<Timing, IterationError> {
    walk.permit().map_err(IterationError::Spent)?;
    let now = Instant::now();
    if now >= deadline {
        return Err(IterationError::DeadlineSpent);
    }
    let full = now + it.client.timeout();
    let until = deadline.min(full);
    Ok(Timing { now, until, full })
}

impl Fetched {
    /// The exchange of one address alone, its step the lead of no hedge.
    pub(super) fn alone(
        address: IpAddr,
        socket: SocketAddr,
        exchange: Exchange,
        took: Duration,
    ) -> (Self, Exchange, Pending) {
        // The step of this exchange, recorded once what its reply was is known.
        let step = Pending {
            read: (
                Member::LEAD,
                Exchanged::of(&exchange, socket, UpstreamProtocol::Udp, took),
            ),
            lost: Vec::new(),
        };
        let fetched = Self {
            address,
            socket,
            took,
            hedged: None,
            no_sockets: None,
        };
        (fetched, exchange, step)
    }
}

impl<'z> Round<'z> {
    /// The round of `zone` for `asking`, or the end of the ask where the zone is failing.
    pub(super) fn open(
        it: &Iteration,
        walk: &Walk,
        zone: &'z Delegation,
        asking: &'z Request<'z>,
        query: Query,
        passing: Option<IpAddr>,
    ) -> Result<Self, IterationError> {
        let asked = Asked {
            name: &asking.question.name,
            qtype: asking.question.qtype,
            zone: zone.apex(),
            query,
        };
        // A zone another resolution found failing since this walk started is not asked either, and
        // neither is its parent about a name inside it. The name asked is the shortened one where
        // the query is shortened, which is the zone itself when it failed. Found by review.
        if let Some(failed) =
            it.delegations
                .failing_zone(&asking.question.name, zone.apex(), StdInstant::now())
        {
            return Err(IterationError::Unresolvable { zone: failed });
        }
        let mut silence = Silence::new();
        let (mut servers, led) = it.health.order_led(
            zone,
            it.delegations.turn(zone.apex()),
            StdInstant::now(),
            it.lame_interval,
            it.family,
        );
        // The server passed over replied, so the zone is not silent. That holds where the order
        // left the server out too. Found by review.
        if passing.is_some() {
            silence.heard();
        }
        servers.retain(|server| !passed(passing, &server.addresses));
        let only_lookups = servers.iter().all(|server| server.addresses.is_empty());
        // A reply in another case moves the walk to the next server, and the sequence that tells an
        // attacker from a server that rewrites the case runs once, where no server answered: on
        // the first server that mismatched. A zone with one server
        // runs it at once. Review found the first version escalating on the last server listed,
        // so a silent last server left the zone unresolvable.
        let lone = servers.len() == 1;
        let on_mismatch = match lone {
            true => OnMismatch::Escalate,
            false => OnMismatch::MoveOn,
        };
        let subnet_zone = asking.client_subnet.is_some()
            && crate::subnet::may_carry(zone.apex(), &it.subnet_exclusions);
        let plain = Request {
            client_subnet: None,
            ..asking.clone()
        };
        let plan = it.plan_for(&servers, led, walk, asking, query, subnet_zone);
        let marks_refusals = it.parallel_of(walk) != Parallel::One;
        let exploring = servers
            .first()
            .is_some_and(|lead| lead.addresses.is_empty())
            && servers.iter().any(|server| !server.addresses.is_empty());
        Ok(Self {
            asked,
            zone,
            asking,
            plain,
            query,
            on_mismatch,
            lone,
            only_lookups,
            exploring,
            subnet_zone,
            marks_refusals,
            silence,
            escalate: None,
            unwalkable: false,
            plan,
            lost: Vec::new(),
            stopped: VecDeque::new(),
            retried: Vec::new(),
            refused: Vec::new(),
            refused_limit: None,
            lost_large: None,
            again: None,
            servers: VecDeque::from(servers),
            at: 0,
        })
    }

    /// The next server: a member that a socket refusal stopped, asked again alone, then the next
    /// server of the order, then the retry at 1232. `None` where none is left.
    pub(super) fn next_server(&mut self) -> Option<Next<'z>> {
        let again_alone = self.stopped.pop_front();
        if let Some(member) = again_alone {
            self.retried.push((member.address, false));
        }
        let server = match again_alone
            .map(Candidate::alone)
            .or_else(|| self.servers.pop_front())
        {
            Some(server) => server,
            None => match self.lost_large.take() {
                Some((name, address)) => {
                    self.again = Some(address);
                    Server {
                        name,
                        addresses: vec![address],
                    }
                }
                None => return None,
            },
        };
        let first = self.at == 0;
        self.at += 1;
        Some(Next {
            server,
            again_alone,
            first,
        })
    }

    /// Until when the lookup of the address of a server may run.
    pub(super) fn lookup_until(&self, it: &Iteration, first: bool, deadline: Instant) -> Instant {
        match self.exploring && first {
            true => deadline.min(Instant::now() + it.client.timeout()),
            false => deadline,
        }
    }

    /// The addresses that a lookup `found` that the walk may ask.
    pub(super) fn reachable(&self, it: &Iteration, mut found: Vec<IpAddr>) -> Vec<IpAddr> {
        // A lookup can find an address marked lame for this zone, such as glue that
        // expired, or one that is down, and the order never saw it. Found by review.
        if !self.only_lookups {
            let now = StdInstant::now();
            found.retain(|address| {
                !it.health
                    .lame(self.zone.apex(), *address, now, it.lame_interval)
                    && !it.health.down(*address)
            });
        }
        found
    }

    /// What the loop does with `address`, before any exchange with it.
    pub(super) fn entry(
        &self,
        it: &Iteration,
        walk: &Walk,
        address: IpAddr,
        again_alone: Option<Candidate<'z>>,
    ) -> Entry {
        let socket = it.socket(address);
        // The retry at 1232 is the one exchange past the rule of one whole question per
        // address below, and it can go to the half of a hedge that lost.
        let retry = self.again == Some(address);
        // The losing half of a hedge was asked already, and the hedge booked its reply, its
        // refusal and its case when it settled. So the loop passes it here. Asking it again
        // sent a shortened query twice. Found by review.
        if let Some(gone) = self
            .lost
            .iter()
            .find(|gone| gone.address == address && !retry)
        {
            return match gone.heard {
                false => Entry::Asked,
                true => Entry::Left,
            };
        }
        // A member that a socket refusal stopped was asked again alone already. Where that
        // retry heard a reply, the server answered, so the loop goes on to the next server,
        // as it does after a member that lost and replied.
        if again_alone.is_none()
            && !retry
            && let Some((_, heard)) = self.retried.iter().find(|(at, _)| *at == address)
        {
            return match *heard {
                true => Entry::Left,
                false => Entry::Asked,
            };
        }
        // A shortened query and a whole one can carry the same name and type and still be
        // two questions, read by two sets of rules. So only a whole one is held to one
        // exchange per address, and a shortened one spends from the budget alone. Found by
        // review: a shortened query otherwise stopped the walk from asking the same name
        // whole after an alias.
        if self.query == Query::Whole && walk.asked(socket, &self.asking.question) && !retry {
            return Entry::Pass;
        }
        // A shortened query with the same name, type and class spent from the same
        // allowance, and the address may have no datagram left for the question.
        let allowance = walk.allowance(socket, &self.asking.question);
        if allowance.left(UpstreamProtocol::Udp) == 0 {
            BoundStep::Initial.refused();
            return Entry::Pass;
        }
        Entry::Ask { socket, allowance }
    }

    /// How the first exchange with the zone starts at `address`: the plan of the round, taken
    /// once, where `address` leads it and the walk has room for it.
    pub(super) fn start(&mut self, it: &Iteration, walk: &Walk, address: IpAddr) -> Start<'z> {
        match self.plan.take() {
            Some(Plan::Hedge(hedge)) if hedge.lead == address && walk.permits(2).is_ok() => {
                Start::Hedge(hedge)
            }
            // The members of a group send no client subnet: the plan holds none where one
            // of them could carry it.
            Some(Plan::Group(members))
                if members.first().is_some_and(|lead| lead.address == address) =>
            {
                match it.admit(walk, members, &self.asking.question, self.query) {
                    Some((members, reserved)) => Start::Group(members, reserved),
                    None => Start::Alone,
                }
            }
            _ => Start::Alone,
        }
    }

    /// The members of the group that a socket refusal stopped before they sent anything, which
    /// the walk asks again alone, and marks.
    pub(super) fn stopped_by(&mut self, raced: &Raced, members: &[Candidate<'z>]) {
        for (member, limit) in &raced.stopped {
            if let Some(member) = members.get(member.place()) {
                self.stopped.push_back(*member);
                if !self.refused.contains(&member.address) {
                    self.refused.push(member.address);
                }
                self.refused_limit = Some(*limit);
            }
        }
    }

    /// The exchange of the member of a race that the walk reads, and the steps of every member.
    pub(super) fn fetched_of(&mut self, raced: Raced) -> (Fetched, Exchange, Pending) {
        // Each member of a hedge is a step: the one the walk reads here, and each other as
        // `lose` found it, in member order, which is the order they started.
        let losers = raced
            .lost
            .iter()
            .filter_map(|(member, lost)| lost.step.map(|(step, outcome)| (*member, step, outcome)))
            .collect();
        self.lost = raced.lost.into_iter().map(|(_, lost)| lost).collect();
        let fetched = Fetched {
            address: raced.address,
            socket: raced.socket,
            took: raced.took,
            hedged: Some((raced.arrived, raced.read_arrival)),
            no_sockets: raced.no_sockets,
        };
        let step = Pending {
            read: (
                raced.read_at,
                Exchanged::of(
                    &raced.exchange,
                    raced.socket,
                    UpstreamProtocol::Udp,
                    raced.took,
                ),
            ),
            lost: losers,
        };
        (fetched, raced.exchange, step)
    }

    /// Book what `exchange` cost and what its members said, before its reply is read. Ends the
    /// ask where the hedge found no socket, where the bound of the walk stopped the exchange, and
    /// where a member that lost spent the bound of refused replies, each after the record of the
    /// steps.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn booked(
        &mut self,
        it: &Iteration,
        walk: &mut Walk,
        fetched: &Fetched,
        exchange: &Exchange,
        step: Pending,
        again_alone: Option<Candidate<'z>>,
        name: &'z Name<'static>,
        timing: &Timing,
    ) -> Result<Booked, IterationError> {
        let (zone, asking) = (self.zone, self.asking);
        let Fetched {
            address,
            socket,
            hedged,
            no_sockets,
            ..
        } = *fetched;
        let refused_unsent = exchange.used.total() == 0
            && matches!(exchange.reply, Err(UpstreamError::NoSocketsLeft { .. }));
        match self.query {
            Query::Whole if self.marks_refusals && refused_unsent => {}
            Query::Whole => walk.charge(socket, &asking.question, exchange.used),
            Query::Shortened => walk.spend_on(socket, &asking.question, exchange.used),
        }
        if self.marks_refusals
            && !matches!(exchange.reply, Err(UpstreamError::NoSocketsLeft { .. }))
        {
            self.refused.retain(|at| *at != address);
        }
        if again_alone.is_some_and(|member| member.address == address)
            && let Some((_, heard)) = self.retried.iter_mut().find(|(at, _)| *at == address)
        {
            *heard = exchange.reply.is_ok() || replied(exchange);
        }
        // The first address of the zone whose own datagram of more than 1232 bytes got no
        // reply: the half of the exchange that the walk reads, or the half of a hedge
        // beside it. The address is asked again at 1232 where no other is left. A half
        // that got TC and then lost its stream lost no datagram, so it is not the one.
        if self.again.is_none() && self.lost_large.is_none() {
            let gone = self.lost.iter().find(|gone| gone.lost_large);
            self.lost_large = match (exchange.lost_large, gone) {
                (true, _) => Some((name, address)),
                (false, Some(gone)) => Some((name, gone.address)),
                (false, None) => None,
            };
        }
        // The ends below leave before the reply is read, so each counts what is known of it.
        let ran = Ran::of(exchange, timing.until < timing.full);
        let count_error = || {
            if let Err(error) = &exchange.reply {
                it.count_error(error, ran);
            }
        };
        // The half of a hedge that lost found no socket, and this one said nothing useful.
        if let Some(limit) = no_sockets {
            match exchange.reply {
                Ok(_) => it.last_hour.count(Attempt::Failed),
                Err(_) => count_error(),
            }
            step.record(walk, zone.apex(), asking, outcome_of(&exchange.reply));
            return Err(IterationError::NoSocketsLeft { limit });
        }
        // The bound of the walk stopped the exchange. No other server can relieve it.
        if spent_bound(exchange) {
            count_error();
            step.record(walk, zone.apex(), asking, outcome_of(&exchange.reply));
            return Err(IterationError::Spent(Bound::Queries));
        }
        // The members of a hedge that lost are booked once, here, in the order they ended:
        // a reply says the zone is not silent, a reply the rules refuse counts against the
        // bound, and the first reply in another case is the one to escalate. The reply read
        // is booked by the rest of this loop, once. One that lost and ended in the grace
        // still says the zone is not silent, and nothing more: it is no refusal and no
        // server to escalate. Before, the loop booked a member that lost only where it met
        // its address, so a walk that returned first never booked it.
        if let Some((_, read_arrival)) = hedged {
            let mut ended: Vec<(usize, Option<&Lost>)> = self
                .lost
                .iter()
                .filter_map(|gone| gone.arrival.map(|at| (at, Some(gone))))
                .collect();
            ended.extend(read_arrival.map(|at| (at, None)));
            ended.sort_by_key(|(at, _)| *at);
            for (_, gone) in ended {
                let Some(gone) = gone else {
                    if matches!(exchange.reply, Err(UpstreamError::CaseMismatch { .. }))
                        && !self.lone
                        && self.escalate.is_none()
                    {
                        self.escalate = Some((address, socket));
                    }
                    continue;
                };
                if gone.heard {
                    self.silence.heard();
                }
                // A member of a group that sent its datagram and then found no socket for
                // its stream was asked, and is marked.
                if self.marks_refusals
                    && let Some(limit) = gone.no_sockets
                {
                    if !self.refused.contains(&gone.address) {
                        self.refused.push(gone.address);
                    }
                    self.refused_limit = Some(limit);
                }
                if gone.mismatched && !gone.in_grace && !self.lone && self.escalate.is_none() {
                    self.escalate = Some((gone.address, it.socket(gone.address)));
                }
                if gone.rejected
                    && !gone.in_grace
                    && let Err(bound) = walk.refuse()
                {
                    // A reply that came is not read any more, so it counts nothing.
                    count_error();
                    step.record(walk, zone.apex(), asking, outcome_of(&exchange.reply));
                    return Err(IterationError::Spent(bound));
                }
            }
        }
        Ok(Booked {
            step,
            refused_unsent,
            ran,
        })
    }

    /// Read the reply of `exchange`, and say what the loop does next.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn heard(
        &mut self,
        it: &Iteration,
        walk: &mut Walk,
        fetched: Fetched,
        exchange: Exchange,
        booked: Booked,
        timing: &Timing,
        name: &'z Name<'static>,
    ) -> Result<Then, IterationError> {
        // A second attempt inside one exchange follows a reply: a truncated datagram, or a
        // server that refused the OPT record. So such a server replied, whatever the second
        // attempt did. Found by review. So did one whose second attempt the bound withheld.
        let replied = replied(&exchange);
        if replied {
            self.silence.heard();
        }
        match exchange.reply {
            Ok(reply) => self.judged(it, walk, &reply, &fetched, booked.step),
            Err(error) => self.failed(it, walk, error, &fetched, booked, timing, name),
        }
    }

    /// An exchange that ended in `error`.
    #[allow(clippy::too_many_arguments)]
    fn failed(
        &mut self,
        it: &Iteration,
        walk: &mut Walk,
        error: UpstreamError,
        fetched: &Fetched,
        booked: Booked,
        timing: &Timing,
        name: &'z Name<'static>,
    ) -> Result<Then, IterationError> {
        let (zone, asking) = (self.zone, self.asking);
        let Booked {
            step,
            refused_unsent,
            ran,
        } = booked;
        let (address, socket) = (fetched.address, fetched.socket);
        let (until, full) = (timing.until, timing.full);
        match error {
            // Ours rather than the server's, so another address cannot relieve it. An
            // exchange whose retry found no socket after its first query left is a step.
            UpstreamError::NoSocketsLeft { limit } => {
                // The half of a hedge beside it can be a step too.
                step.record(walk, zone.apex(), asking, Outcome::Failed);
                if !self.marks_refusals {
                    return Err(IterationError::NoSocketsLeft { limit });
                }
                // Marked, and the walk goes on. A read that sent nothing, such as the lead
                // of a group that no member answered, is asked again alone, once.
                if !self.refused.contains(&address) {
                    self.refused.push(address);
                }
                self.refused_limit = Some(limit);
                if refused_unsent && !self.retried.iter().any(|(at, _)| *at == address) {
                    self.stopped.push_back(Candidate { name, address });
                }
                Ok(Then::NextAddress)
            }
            error => {
                step.record(walk, zone.apex(), asking, error_outcome(&error));
                tracing::debug!(
                    target: "resolver::iterate",
                    %error,
                    %socket,
                    "name server did not answer"
                );
                it.failed(address, &error, ran);
                match &error {
                    // A wait the resolution's deadline cut short says nothing about the
                    // server, and neither does a reply that arrived and did not parse.
                    // Found by review. So does the retry at 1232: a zone is marked failing
                    // only where the retry waited its whole time too. A server that answers
                    // a moment past the deadline is alive.
                    UpstreamError::TimedOut { .. } if until < full => self.silence.heard(),
                    UpstreamError::Unparsable { .. } => self.silence.heard(),
                    // The bound withheld a query after a reply, such as the stream after a
                    // truncated datagram. The server replied. One that the bound stopped
                    // before anything left says nothing.
                    UpstreamError::Bounded { replied: true, .. } => self.silence.heard(),
                    // The server replied, in another case. It is given up for this
                    // question, and the next server gets it. The reply counts against
                    // the refused-reply bound like any reply the rules refuse. Found by
                    // review.
                    UpstreamError::CaseMismatch { .. } => {
                        self.silence.heard();
                        if !self.lone && self.escalate.is_none() {
                            self.escalate = Some((address, socket));
                        }
                        walk.refuse().map_err(IterationError::Spent)?;
                        return Ok(Then::NextServer);
                    }
                    // A reply that did not echo the client subnet is dropped whole, and
                    // counts as a reply the rules refuse (RFC 7871 section 11.2). So does a
                    // refusal of EDNS where the walk validates: the server replied, and it
                    // cannot give signatures.
                    UpstreamError::SubnetMismatch { .. } | UpstreamError::EdnsRefused { .. } => {
                        self.silence.heard();
                        walk.refuse().map_err(IterationError::Spent)?;
                        return Ok(Then::NextServer);
                    }
                    _ => {}
                }
                Ok(Then::NextAddress)
            }
        }
    }

    /// An exchange that ended in `reply`.
    fn judged(
        &mut self,
        it: &Iteration,
        walk: &mut Walk,
        reply: &Message<'static>,
        fetched: &Fetched,
        step: Pending,
    ) -> Result<Then, IterationError> {
        let (zone, asking) = (self.zone, self.asking);
        let (address, socket) = (fetched.address, fetched.socket);
        // The end of the exchange of the reply, and not the end of a grace after it.
        let arrived = fetched
            .hedged
            .map_or_else(StdInstant::now, |(arrived, _)| arrived);
        self.silence.heard();
        let (judged, outcome) = self.judged_reply(it, walk, reply, address, socket, arrived);
        step.record(walk, zone.apex(), asking, outcome);
        if judged.is_err() {
            // The reply ends the walk, so its server gets no sample.
            it.last_hour.count(Attempt::Failed);
        }
        if let Some((step, followed)) = judged? {
            it.sample(address, fetched.took);
            it.delegations.answered(zone.apex());
            return Ok(Then::Answered(Heard {
                step,
                from: address,
                arrived,
                copy: None,
                followed,
            }));
        }
        // A reply that says nothing useful is worth what silence is worth. A server that
        // answers SERVFAIL at once was otherwise the fastest, and led nine turns in ten.
        // Found by review.
        it.useless(address);
        walk.refuse().map_err(IterationError::Spent)?;
        // The next server rather than the next address of this one. A reply is what the
        // server holds, and asking it again at another address reads the same zone.
        Ok(Then::NextServer)
    }

    /// The step that `reply` of the server at `socket` gives, with the outcome that its exchange
    /// is recorded with. The caller records the exchange before it reads the step, which is
    /// `None` where the reply is one the walk cannot use, and an error where it ends the walk.
    fn judged_reply(
        &mut self,
        it: &Iteration,
        walk: &mut Walk,
        reply: &Message<'static>,
        address: IpAddr,
        socket: SocketAddr,
        arrived: StdInstant,
    ) -> (Result<Option<(Step, usize)>, IterationError>, Outcome) {
        match unwalkable_reply(reply, self.asked, &it.forwarded, socket) {
            true => {
                self.unwalkable = true;
                (Ok(None), Outcome::Unusable)
            }
            false => {
                let judged = it.judge(
                    walk,
                    reply,
                    self.asked,
                    self.zone,
                    self.asking,
                    self.query,
                    address,
                    socket,
                    arrived,
                );
                // A reply that ends the walk, such as one past the bound of aliases, is
                // a reply the walk could not use.
                let outcome = match &judged {
                    Ok(judged) => {
                        read_outcome(reply, self.asked, judged.as_ref().map(|(step, _)| step))
                    }
                    Err(_) => Outcome::Unusable,
                };
                (judged, outcome)
            }
        }
    }

    /// Count a server the loop is done with: one it asked, or one it did not.
    pub(super) fn tally(&mut self, tried: bool) {
        // A server this resolution did not ask, because it had no address or every address
        // was asked already, is a server nobody knows to be down. Found by review.
        match tried {
            true => self.silence.asked(),
            false => self.silence.missed(),
        }
    }

    /// The server to escalate, with the allowance of its address, where it has a stream left.
    pub(super) fn escalation(&self, walk: &Walk) -> Option<(IpAddr, SocketAddr, Allowance)> {
        self.escalate.and_then(|(address, socket)| {
            let allowance = walk.allowance(socket, &self.asking.question);
            match allowance.left(UpstreamProtocol::Tcp) {
                // The rest of the case sequence goes over TCP, and the address has none left.
                0 => {
                    BoundStep::Case.refused();
                    None
                }
                _ => Some((address, socket, allowance)),
            }
        })
    }

    /// Whether an exchange with `address` carries the client subnet. A server known not to
    /// support the option does not hear the address, and one with no record hears it once,
    /// which is the probe.
    pub(super) fn carries(&self, it: &Iteration, address: IpAddr) -> bool {
        self.subnet_zone && !it.health.subnet_unsupported(address, StdInstant::now())
    }

    /// The request that goes out, with the client subnet where it `carries` it.
    pub(super) fn sent(&self, carries: bool) -> &Request<'z> {
        match carries {
            true => self.asking,
            false => &self.plain,
        }
    }

    /// Book and read the exchange of the escalation, which ran for `took`. `cut` says whether the
    /// deadline of the walk cut its wait short. The order of the servers takes no second sample.
    pub(super) fn escalated(
        &mut self,
        it: &Iteration,
        walk: &mut Walk,
        exchange: Exchange,
        (address, socket): (IpAddr, SocketAddr),
        (took, cut): (Duration, bool),
    ) -> Result<Option<Heard>, IterationError> {
        let (zone, asking) = (self.zone, self.asking);
        walk.spend_on(socket, &asking.question, exchange.used);
        // The rest of the case sequence, over TCP, is one exchange and one step.
        let step = Exchanged::of(&exchange, socket, UpstreamProtocol::Tcp, took);
        if let Err(error) = &exchange.reply {
            it.count_error(error, Ran::of(&exchange, cut));
        }
        if spent_bound(&exchange) {
            if let Some(step) = step {
                step.record(walk, zone.apex(), asking, outcome_of(&exchange.reply));
            }
            return Err(IterationError::Spent(Bound::Queries));
        }
        if let Err(error) = &exchange.reply
            && let Some(step) = step
        {
            step.record(walk, zone.apex(), asking, error_outcome(error));
        }
        // A refusal of the socket of the escalation marks its address too, so the zone ends
        // with no socket rather than as the network's failure.
        if self.marks_refusals
            && let Err(UpstreamError::NoSocketsLeft { limit }) = &exchange.reply
        {
            if !self.refused.contains(&address) {
                self.refused.push(address);
            }
            self.refused_limit = Some(*limit);
        }
        if let Ok(reply) = exchange.reply {
            let arrived = StdInstant::now();
            self.silence.heard();
            let (judged, outcome) = self.judged_reply(it, walk, &reply, address, socket, arrived);
            if let Some(step) = step {
                step.record(walk, zone.apex(), asking, outcome);
            }
            it.last_hour.count(match &judged {
                Ok(Some(_)) => Attempt::Answered(took),
                Ok(None) | Err(_) => Attempt::Failed,
            });
            if let Some((step, followed)) = judged? {
                return Ok(Some(Heard {
                    step,
                    from: address,
                    arrived,
                    copy: None,
                    followed,
                }));
            }
            walk.refuse().map_err(IterationError::Spent)?;
        }
        Ok(None)
    }

    /// The error of a zone where no server said anything useful.
    pub(super) fn unanswered(
        self,
        it: &Iteration,
        walk: &Walk,
        deadline: Instant,
    ) -> IterationError {
        // Every server was asked and none said anything useful, which is the network's failure.
        // The zone is remembered as failing only where every server was asked and stayed silent. A
        // zone that replied with nothing useful for this name can still serve the next one, and
        // remembering it would turn one broken name into a broken zone. The mark is tied to the
        // NS set asked, so a walk that started before a new referral arrived cannot mark the
        // servers that referral named.
        // A walk whose own deadline ran out on the way failed for its own reason. Reporting the
        // zone as unresolvable caches the name as the network's failure. Found by review.
        if Instant::now() >= deadline {
            return IterationError::DeadlineSpent;
        }
        // An address that a socket refusal stopped, and that never got a socket after it, leaves
        // the zone unanswered by this machine's shortage: no failure of the network, and no mark of
        // the zone.
        if let Some(limit) = self.refused_limit
            && !self.refused.is_empty()
        {
            return IterationError::NoSocketsLeft { limit };
        }
        // Only the real question marks a zone. A zone silent for a shortened name can answer the
        // whole one, and the fallback of the `relaxed` mode asks exactly that. Found by review.
        if self.query == Query::Whole && self.silence.is_whole() && it.unflushed(walk) {
            let now = StdInstant::now();
            it.delegations.fail(
                self.zone.apex(),
                self.zone.servers().value(),
                now,
                it.failure,
            );
        }
        match self.unwalkable {
            true => IterationError::Unwalkable {
                zone: self.zone.apex().clone(),
            },
            false => IterationError::Unresolvable {
                zone: self.zone.apex().clone(),
            },
        }
    }
}

/// Count `queries`, which an exchange with a server of `zone` charged for `purpose`, where `zone` is
/// below the root. A query for the root zone counts nothing here, whatever the address of its
/// server. Each label is a literal, so the count allocates nothing.
pub(super) fn sent_below_root(zone: &Name<'_>, purpose: Purpose, queries: u32) {
    if zone.is_root() {
        return;
    }
    let counter = match purpose {
        Purpose::Answer => counter!(BELOW_ROOT_QUERIES, "purpose" => "answer"),
        Purpose::Lookup => counter!(BELOW_ROOT_QUERIES, "purpose" => "lookup"),
        Purpose::Chain => counter!(BELOW_ROOT_QUERIES, "purpose" => "chain"),
        Purpose::Probe => counter!(BELOW_ROOT_QUERIES, "purpose" => "probe"),
    };
    counter.increment(u64::from(queries));
}
