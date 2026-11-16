//! The race of a route: two exchanges of one forwarded question at a time, in one schedule.
//!
//! [`Resolution::race`] starts it. [`Race::next`] gives each reply that passed the checks of one
//! upstream's reply, a candidate, in the order of arrival, while the pipeline judges the one before
//! it. [`Race::settle`] drops what is still out at the win. [`Race::unanswered`] says what the route
//! answers where no candidate won, and [`Race::join`] joins the paths of the race.
//!
//! The race is the schedule of one attempt at a time, two places at a time:
//!
//! - A pair is up to two members. The second waits for no backoff, and the backoff comes once
//!   before each pair after the first. The next pair starts only where every member of the pair
//!   failed in the schedule and no candidate came. After the first candidate, nothing more starts.
//! - A member that sent nothing, a skip or a move to an open connection, is replaced in its pair.
//! - A member joins a pair only where its upstream and its address are not those of a member out
//!   now, and a second member only where neither upstream rests. A place that fails is deferred
//!   to the next pair, with no attempt used.
//! - The first turn of an order chosen to take a sample goes alone.
//!
//! [`Race::next`] is cancel safe: every change of state happens in a poll, after a future it
//! polled was ready, and the wait of a backoff is kept in the race. So the pipeline can drop it in
//! a `select!` with a judgement and call it again.
//!
//! See `docs/11-console-parity/05-resolver-and-forwarders.md`, "Concurrent forwarding".

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use dns_proto::Message;
use tokio::time::{Instant, Sleep};

use super::schedule::{Attempt, Begin, Busy, Placed, Schedule, Taken, Turn, Verdict};
use super::{Cut, Resolution, is_failure_code};
use crate::client::Exchange;
use crate::error::UpstreamError;
use crate::health::UpstreamHealth;
use crate::offer::Offer;
use crate::path::{Path, Purpose};
use crate::request::Request;
use crate::upstream::Upstream;

/// A reply that passed the checks of one upstream's reply: the ID, the question, the case where
/// the case was randomised, and the scrub of what nobody asked about. The pipeline judges it.
#[derive(Debug)]
pub struct Candidate {
    /// The member of the race that sent it.
    pub entrant: Entrant,
    pub reply: Message<'static>,
    /// When the poll of its exchange completed, not when its judgement starts. A reply that waits
    /// while another is judged is aged from here (review RACE-04). The pipeline polls the race all
    /// the time beside a judgement, so this is when the reply came. Where the race is not polled
    /// for a while, replies that came meanwhile complete in one poll, and they come out in the
    /// order of the members (review R5D-V2-01).
    pub arrived: std::time::Instant,
}

/// What a race does now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// It starts pairs as members fail.
    Running,
    /// A candidate came, so it starts nothing more and waits for the members out.
    Draining,
    /// It starts nothing more: the deadline, a route at rest, the attempts used, or a bound.
    Stopped,
    /// Its members out were dropped at the win.
    Settled,
}

/// The pair that the race fills now.
#[derive(Debug, Clone, Copy)]
struct Pair {
    /// Whether a pair came before it, so its members are retries and it waits the backoff once.
    later: bool,
    /// The places it still has to fill.
    left: usize,
    /// Whether a member of it took its place, so the next one is a second member.
    started: bool,
    /// Whether its backoff was fixed, so no member after it waits again.
    waited: bool,
}

/// A member of a race that is out: its attempt, its exchange, the path of its exchange, and what
/// the exchange came to where it completed and the race has not taken it yet.
struct Out<'a> {
    entrant: Entrant,
    attempt: Attempt<'a>,
    exchange: Pin<Box<dyn Future<Output = Exchange> + Send + 'a>>,
    path: Path,
    /// The exchange and the moment its poll completed, kept until the race ends the member, so a
    /// member that completed stays out until its result and its charges are taken (review
    /// R5D-V2-02).
    done: Option<(Exchange, std::time::Instant)>,
}

/// The exchanges of one forwarded question, two at a time ([`Resolution::race`]).
pub struct Race<'a> {
    schedule: Schedule<'a>,
    /// The attempts of the resolution, and how many places used one.
    attempts: usize,
    used: usize,
    /// The pairs started, so a pair after the first waits the backoff and counts its retries.
    pairs: usize,
    pair: Option<Pair>,
    /// The place taken and not yet ready, and the wait of its backoff.
    placed: Option<Placed>,
    sleep: Option<Pin<Box<Sleep>>>,
    out: Vec<Out<'a>>,
    queue: VecDeque<Candidate>,
    ended: Vec<Member>,
    /// The member whose failure reply the schedule keeps, for the path where it goes out.
    rejected: Option<Entrant>,
    /// The bound of the caller that ended the race, which it answers where no candidate came.
    ends: Option<UpstreamError>,
    state: State,
    /// Each pair of members that were out at once, and the members that sent a query, known
    /// when each ended, so `raced` counts a race only where both of a pair asked.
    beside: Vec<(Entrant, Entrant)>,
    sent: Vec<Entrant>,
    /// The path that each member records into, with the room the path of the question has left.
    template: Path,
    entrants: u16,
    /// Each member as it went out, with the members out beside it, for the tests of admission.
    #[cfg(test)]
    log: Vec<(Busy, Vec<Busy>)>,
}

impl Resolution {
    /// The race of `request` over `upstreams`: the schedule of [`Resolution::resolve_offering`], two
    /// exchanges at a time. It ends at `until` at the latest, and each datagram offers what `offer`
    /// says. The probe of an upstream at rest goes out first, and is recorded in `path`, as for one
    /// attempt at a time. Answers why nothing can be asked where the route is at rest or has no
    /// upstream (`11-console-parity/05-resolver-and-forwarders.md`, "Concurrent forwarding").
    pub async fn race<'a>(
        &'a self,
        request: &'a Request<'a>,
        upstreams: &'a [Upstream],
        health: &'a UpstreamHealth,
        until: Option<Instant>,
        offer: &Offer,
        path: &mut Path,
    ) -> Result<Race<'a>, UpstreamError> {
        let until = until.map(|until| (until, Cut::Keeps));
        let schedule = Schedule::start(
            self,
            request,
            upstreams,
            health,
            (None, Some(offer)),
            until,
            path,
        )
        .await?;
        Ok(Race {
            schedule,
            attempts: self.attempts(upstreams.len()),
            used: 0,
            pairs: 0,
            pair: None,
            placed: None,
            sleep: None,
            out: Vec::with_capacity(2),
            queue: VecDeque::new(),
            ended: Vec::new(),
            rejected: None,
            ends: None,
            state: State::Running,
            beside: Vec::new(),
            sent: Vec::new(),
            template: path.nested(),
            entrants: 0,
            #[cfg(test)]
            log: Vec::new(),
        })
    }
}

impl<'a> Race<'a> {
    /// The next candidate, in the order of arrival, or `None` where no further candidate can come.
    ///
    /// Cancel safe. A drop at any point loses no attempt, no backoff and no candidate: the race
    /// keeps each of them, and the next call goes on from there.
    pub async fn next(&mut self) -> Option<Candidate> {
        std::future::poll_fn(|cx| self.poll_next(cx)).await
    }

    /// Drop every member still out, and start nothing more. Each one dropped is charged what it
    /// sent, is a lost step, and counts once, with no sample ([`Schedule::lose`]). A second call
    /// drops nothing.
    pub fn settle(&mut self) {
        // A member that completed and was not taken yet replied or failed: it ends as any member
        // that ended does, with its sample and its count, and is not dropped.
        while let Some(at) = self.out.iter().position(|out| out.done.is_some()) {
            let mut out = self.out.remove(at);
            if let Some((exchange, arrived)) = out.done.take() {
                self.end(out, exchange, arrived);
            }
        }
        for out in std::mem::take(&mut self.out) {
            let Out {
                entrant,
                attempt,
                exchange,
                mut path,
                ..
            } = out;
            self.schedule.lose(&attempt, exchange, &mut path);
            if attempt.sent() {
                self.sent.push(entrant);
            }
            self.ended.push(Member {
                entrant,
                role: Role::Dropped,
                path,
            });
        }
        self.placed = None;
        self.sleep = None;
        self.queue.clear();
        self.state = State::Settled;
    }

    /// What the route answers where no candidate won: the bound of the caller that ended the race,
    /// or what one attempt at a time answers where every attempt failed, the failure reply of the
    /// schedule first ([`Schedule::finish`]). The member of that reply comes with it, so
    /// [`Race::join`] ends the path with its step.
    ///
    /// Call it once, after `next` answered `None`. It takes what it answers out of the race, so a
    /// second call answers what is left: an error of the schedule, never the failure reply again
    /// (review A-08).
    pub fn unanswered(&mut self) -> (Option<Entrant>, Result<Message<'static>, UpstreamError>) {
        if let Some(error) = self.ends.take() {
            return (None, Err(error));
        }
        match self.schedule.finish() {
            Ok(reply) => (self.rejected, Ok(reply)),
            Err(error) => (None, Err(error)),
        }
    }

    /// Whether two members of the race were out at once at some point, and each of them sent a
    /// query, so it counts as a race. A member that found no socket sent nothing, and does not
    /// make a race (review A-02).
    pub fn raced(&self) -> bool {
        let sent = |entrant: Entrant| {
            self.sent.contains(&entrant)
                || self
                    .out
                    .iter()
                    .any(|out| out.entrant == entrant && out.attempt.sent())
        };
        self.beside
            .iter()
            .any(|(one, two)| sent(*one) && sent(*two))
    }

    /// Join the paths of the race into `path`, the path of the question, with the step of
    /// `selected` last, and the judgement path of each candidate in `judged` after its step
    /// (`join`). A member still out counts as dropped, so call [`Race::settle`] first where one is.
    pub fn join(
        mut self,
        selected: Option<Entrant>,
        judged: Vec<(Entrant, Path)>,
        path: &mut Path,
    ) {
        self.settle();
        let mut members = std::mem::take(&mut self.ended);
        members.sort_by_key(|member| member.entrant.0);
        join(members, selected, judged, path);
    }

    /// One poll of [`Race::next`]: start what can start, take what ended, and answer the first
    /// candidate taken, until nothing moves. Each future started here is polled here, so it holds
    /// the waker before this answers `Pending`.
    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Candidate>> {
        loop {
            let started = self.fill(cx);
            let ended = self.take_one(cx);
            if !started && !ended {
                break;
            }
        }
        if let Some(candidate) = self.queue.pop_front() {
            return Poll::Ready(Some(candidate));
        }
        // Nothing moved, nothing is out and nothing waits: no candidate can come any more.
        if self.out.is_empty() && self.placed.is_none() {
            if self.state == State::Running {
                self.state = State::Stopped;
            }
            return Poll::Ready(None);
        }
        Poll::Pending
    }

    /// Start the members that can start now. Answers whether one started, or whether the state
    /// moved in a way that the next turn of the loop reads.
    fn fill(&mut self, cx: &mut Context<'_>) -> bool {
        let mut moved = false;
        while self.state == State::Running {
            let pair = match self.pair {
                Some(pair) => pair,
                // A pair ends when every member of it ended. The next one starts only then.
                None if !self.out.is_empty() => return moved,
                None if self.used >= self.attempts => {
                    self.state = State::Stopped;
                    return true;
                }
                None => {
                    let first = self.pairs == 0;
                    self.pairs += 1;
                    let width = match first && self.schedule.sampling() {
                        true => 1,
                        false => 2,
                    };
                    let pair = Pair {
                        later: !first,
                        left: width,
                        started: false,
                        waited: false,
                    };
                    self.pair = Some(pair);
                    moved = true;
                    pair
                }
            };
            if pair.left == 0 || (self.placed.is_none() && self.used >= self.attempts) {
                // Every place of the pair is out, or no attempt is left for one more.
                if self.out.is_empty() && self.placed.is_none() {
                    self.pair = None;
                    continue;
                }
                return moved;
            }
            if self.placed.is_none() {
                if !self.admits(pair) {
                    // Deferred to the next pair, with no attempt used.
                    self.close_pair();
                    continue;
                }
                let turn = match (pair.later, pair.started || pair.waited) {
                    (false, false) => Turn::First,
                    (false, true) => Turn::Beside,
                    (true, false) => Turn::Retry,
                    (true, true) => Turn::RetryBeside,
                };
                self.used += 1;
                moved = true;
                match self.schedule.place(turn) {
                    Taken::Skip => continue,
                    Taken::Stop => {
                        self.stop();
                        return true;
                    }
                    Taken::Placed(placed) => {
                        if let Some(wait) = placed.wait() {
                            self.sleep = Some(Box::pin(tokio::time::sleep_until(wait)));
                            self.pair = Some(Pair {
                                waited: true,
                                ..pair
                            });
                        }
                        self.placed = Some(placed);
                    }
                }
            }
            if let Some(sleep) = self.sleep.as_mut() {
                if sleep.as_mut().poll(cx).is_pending() {
                    return moved;
                }
                self.sleep = None;
            }
            let Some(placed) = self.placed.take() else {
                continue;
            };
            moved = true;
            match self.schedule.ready(placed) {
                // An address with no allowance left: the place goes to the next member.
                Begin::Skip => {
                    self.mark_started();
                }
                Begin::Stop => {
                    self.stop();
                    return true;
                }
                Begin::Send(attempt) => self.send(attempt),
            }
        }
        moved
    }

    /// Whether the next place can join the pair `pair`: its upstream and its address are not those
    /// of a member out now, and a second member goes only where neither upstream rests.
    fn admits(&self, pair: Pair) -> bool {
        let next = self.schedule.peek();
        let clash = self.out.iter().any(|out| {
            let busy = out.attempt.busy();
            busy.clashes(next.upstream, Some(&next.target))
        });
        let beside = !self.out.is_empty() || pair.started;
        let rests = beside
            && (self.schedule.rests(next.upstream)
                || self
                    .out
                    .iter()
                    .any(|out| self.schedule.rests(out.attempt.busy().upstream)));
        !clash && !rests
    }

    /// Put `attempt` out, as a member of the pair, with a path of its own.
    fn send(&mut self, attempt: Attempt<'a>) {
        let busy = attempt.busy();
        #[cfg(test)]
        self.log.push((
            busy.clone(),
            self.out.iter().map(|out| out.attempt.busy()).collect(),
        ));
        debug_assert!(
            self.out.iter().all(|out| {
                let out = out.attempt.busy();
                !out.clashes(busy.upstream, Some(&busy.target))
            }),
            "a pair asks one upstream or one address twice"
        );
        // At most the attempts of one resolution, which `max_retries` and the upstreams bound far
        // below 65536.
        let entrant = Entrant(self.entrants);
        self.entrants = self.entrants.saturating_add(1);
        self.beside
            .extend(self.out.iter().map(|out| (out.entrant, entrant)));
        let exchange = Box::pin(attempt.exchange());
        self.out.push(Out {
            entrant,
            attempt,
            exchange,
            path: self.template.nested(),
            done: None,
        });
        self.mark_started();
        if let Some(pair) = self.pair.as_mut() {
            pair.left = pair.left.saturating_sub(1);
        }
    }

    /// Note that a member of the pair took its place, so the next one is a second member.
    fn mark_started(&mut self) {
        if let Some(pair) = self.pair.as_mut() {
            pair.started = true;
        }
    }

    /// Fill no more places of the pair now: the members out finish it.
    fn close_pair(&mut self) {
        if let Some(pair) = self.pair.as_mut() {
            pair.left = 0;
        }
    }

    /// Start nothing more: the deadline, a route at rest, or a bound.
    fn stop(&mut self) {
        self.state = State::Stopped;
        self.close_pair();
        self.placed = None;
        self.sleep = None;
    }

    /// Poll each member out that has not completed, keep what each that completes came to with the
    /// moment it completed, and end the first one that completed, by that moment and then by the
    /// order of the members. Answers whether one ended. A member that completed stays out until it
    /// is ended, so the pair is not over and no new pair starts while its result waits, and its
    /// allowance is charged before any member after it reads one (review R5D-V2-02). The caller
    /// fills the pair again before it ends the next, so the refill of a member that moved to an
    /// open connection comes before the next member is taken.
    fn take_one(&mut self, cx: &mut Context<'_>) -> bool {
        for out in self.out.iter_mut().filter(|out| out.done.is_none()) {
            if let Poll::Ready(exchange) = out.exchange.as_mut().poll(cx) {
                out.done = Some((exchange, std::time::Instant::now()));
            }
        }
        let first = self
            .out
            .iter()
            .enumerate()
            .filter_map(|(at, out)| Some((at, out.done.as_ref()?.1, out.entrant.0)))
            .min_by_key(|&(_, completed, entrant)| (completed, entrant))
            .map(|(at, _, _)| at);
        let Some(at) = first else {
            return false;
        };
        let mut out = self.out.remove(at);
        match out.done.take() {
            Some((exchange, arrived)) => self.end(out, exchange, arrived),
            None => self.out.insert(at, out),
        }
        true
    }

    /// Take what the exchange of `out` came to: its step, its sample and its counts, through
    /// [`Schedule::end`], with the members still out passed over by a move.
    fn end(&mut self, out: Out<'a>, exchange: Exchange, arrived: std::time::Instant) {
        let Out {
            entrant,
            attempt,
            exchange: future,
            mut path,
            ..
        } = out;
        drop(future);
        if exchange.used.total() > 0 || exchange.replied {
            self.sent.push(entrant);
        }
        let rejected = matches!(&exchange.reply, Ok(reply) if is_failure_code(reply.rcode()));
        let busy: Vec<Busy> = self.out.iter().map(|out| out.attempt.busy()).collect();
        let role = match self.schedule.end(&attempt, exchange, &busy, &mut path) {
            Verdict::Answer(reply) => {
                self.queue.push_back(Candidate {
                    entrant,
                    reply,
                    arrived,
                });
                // The first candidate ends the starts: the race waits for the members out alone.
                if self.state == State::Running {
                    self.state = State::Draining;
                }
                self.close_pair();
                self.placed = None;
                self.sleep = None;
                Role::Candidate
            }
            Verdict::Failed => {
                if rejected {
                    self.rejected = Some(entrant);
                }
                // A move to an open connection asked nobody, so its place is filled again.
                if self.state == State::Running
                    && self.schedule.moving()
                    && let Some(pair) = self.pair.as_mut()
                {
                    pair.left += 1;
                }
                Role::Failed
            }
            // No socket for this member, and no open connection to move to: it ends alone, and
            // its error is the last one where nothing better comes.
            Verdict::NoSocket(error) => {
                self.schedule.keep(error);
                Role::Failed
            }
            // A bound of the caller: nothing more starts, and the race answers it.
            Verdict::Ends(error) => {
                self.ends = Some(error);
                self.stop();
                Role::Failed
            }
        };
        self.ended.push(Member {
            entrant,
            role,
            path,
        });
    }
}

/// One exchange of a race, by its number in the order the race started them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entrant(u16);

/// What a member of a race came to, as the join of the paths reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    /// Its reply passed the checks of the schedule, so it was a candidate.
    Candidate,
    /// It ended in the schedule with no candidate: a failure code, a timeout, or a reply that the
    /// rules refused.
    Failed,
    /// It was dropped at the settle of the race. Its step, where it has one, is lost already.
    Dropped,
}

/// One member of a race: which exchange it is, what it came to, and the path of its exchange.
pub(super) struct Member {
    pub(super) entrant: Entrant,
    pub(super) role: Role,
    pub(super) path: Path,
}

/// Join the paths of a race into `path`, the path of the question.
///
/// Each member but `selected`, in `members` order, goes in first, then the judgement path of it in
/// `judged`, with one place of the room kept free where a member is selected. A step of a
/// candidate whose reply did not go out becomes [`Outcome::Lost`](crate::path::Outcome::Lost). A
/// member that failed in the schedule keeps the outcome of its step, as in the path of one attempt
/// at a time, and a dropped one is lost already. Then the step of `selected` goes in with its own
/// outcome, a failure code included, and its judgement path after it. So the last step that
/// [`Path::answered`] can read is the one of `selected`, even where the steps of the others fill
/// the path. Steps past the room go to `left_out`, and so does a judgement path of no member, so
/// each step is kept or counted once.
///
/// Pass `selected` as `None` only where no member's step is a reply. A member that failed keeps a
/// reply step, such as REFUSED, and [`Path::answered`] then reads that step (review R5C-02). The
/// race selects the failure reply of the schedule where it goes out, so its step is last.
///
/// A judgement path keeps the purposes of its steps, the chain questions of a validation, and a
/// step of it with the purpose `Answer` becomes `Chain`, so it is never the answer.
pub(super) fn join(
    members: Vec<Member>,
    selected: Option<Entrant>,
    mut judged: Vec<(Entrant, Path)>,
    path: &mut Path,
) {
    let spare = usize::from(selected.is_some());
    let mut chosen = None;
    for member in members {
        if Some(member.entrant) == selected && chosen.is_none() {
            chosen = Some(member);
            continue;
        }
        let mut own = member.path;
        if member.role == Role::Candidate {
            own.lose_replies();
        }
        path.absorb_leaving(own, Purpose::Answer, spare);
        if let Some(judgement) = take(&mut judged, member.entrant) {
            path.absorb_leaving(judgement, Purpose::Chain, spare);
        }
    }
    if let Some(member) = chosen {
        path.absorb(member.path, Purpose::Answer);
        if let Some(judgement) = take(&mut judged, member.entrant) {
            path.absorb(judgement, Purpose::Chain);
        }
    }
    for (_, judgement) in judged {
        path.absorb(judgement, Purpose::Chain);
    }
}

/// Take the judgement path of `entrant` out of `judged`, where it has one.
fn take(judged: &mut Vec<(Entrant, Path)>, entrant: Entrant) -> Option<Path> {
    let at = judged.iter().position(|(of, _)| *of == entrant)?;
    Some(judged.remove(at).1)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use dns_proto::{Name, Rcode, RecordType};

    use super::*;
    use crate::path::{MAX_STEPS, Outcome, Step};
    use crate::upstream::UpstreamProtocol;

    /// A step to the server at `192.0.2.<last>`, so a test tells steps apart by their address.
    fn step(last: u8, outcome: Outcome, purpose: Purpose) -> Step {
        Step {
            server: tadoru_core::Destination::Address(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)),
                53,
            )),
            protocol: UpstreamProtocol::Udp,
            zone: None,
            name: Name::from_text("example.com.").unwrap(),
            qtype: RecordType::A,
            outcome,
            queries: 1,
            elapsed: Duration::from_millis(5),
            purpose,
        }
    }

    /// The path of one member: its one step, where it has one.
    fn member(n: u8, role: Role, outcome: Option<Outcome>) -> Member {
        let mut path = Path::new();
        if let Some(outcome) = outcome {
            path.record(|| step(n, outcome, Purpose::Answer));
        }
        Member {
            entrant: Entrant(u16::from(n)),
            role,
            path,
        }
    }

    /// A judgement path of `count` chain questions, all to the server at `192.0.2.<last>`.
    fn judgement(last: u8, count: usize) -> Path {
        let mut path = Path::new();
        for _ in 0..count {
            path.record(|| step(last, Outcome::Answer, Purpose::Chain));
        }
        path
    }

    /// The last byte of the address, the outcome and the purpose of each step.
    fn kept(path: &Path) -> Vec<(u8, Outcome, Purpose)> {
        path.steps()
            .iter()
            .map(|step| match step.socket().ip() {
                IpAddr::V4(address) => (address.octets()[3], step.outcome, step.purpose),
                IpAddr::V6(_) => unreachable!("the tests use IPv4"),
            })
            .collect()
    }

    /// The selected member comes last with its own outcome, and `answered` reads it. The other
    /// candidate is lost, a member that failed keeps its code, a dropped one stays lost, and the
    /// judgement of the other candidate comes after its own step. The selected member started
    /// first, so the order of `members` is not the order of the path. Breaks (review R5C-03): join
    /// the members in their order with no move of the selected one, and the literal of the path
    /// fails first, and `answered` then reads the SERVFAIL of member 2, because member 1 went in
    /// first and was marked lost; skip `lose_replies`, and the literal of the path fails, as
    /// member 3 keeps its answer, while `answered` still reads member 1, the last step. The test of
    /// the control with nothing selected is the one where that break changes `answered`.
    #[test]
    fn the_selected_step_is_last_and_is_the_answer() {
        let members = vec![
            member(1, Role::Candidate, Some(Outcome::NoData)),
            member(2, Role::Failed, Some(Outcome::Code(Rcode::SERVFAIL))),
            member(3, Role::Candidate, Some(Outcome::Answer)),
            member(4, Role::Dropped, Some(Outcome::Lost)),
        ];
        let judged = vec![
            (Entrant(3), judgement(30, 1)),
            (Entrant(1), judgement(10, 2)),
        ];
        let mut path = Path::new();
        join(members, Some(Entrant(1)), judged, &mut path);
        assert_eq!(
            kept(&path),
            [
                (2, Outcome::Code(Rcode::SERVFAIL), Purpose::Answer),
                (3, Outcome::Lost, Purpose::Answer),
                (30, Outcome::Answer, Purpose::Chain),
                (4, Outcome::Lost, Purpose::Answer),
                (1, Outcome::NoData, Purpose::Answer),
                (10, Outcome::Answer, Purpose::Chain),
                (10, Outcome::Answer, Purpose::Chain),
            ]
        );
        assert_eq!(path.answered().map(|step| step.socket().ip()), Some(ip(1)));
        assert_eq!(path.left_out(), 0);
    }

    /// The address of the server at `192.0.2.<last>`.
    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    /// A failure reply that the schedule kept is the selected one where no candidate passed, so
    /// the path ends with its code and `answered` reads it, though a candidate replied after it.
    /// Controls: the same members with nothing selected, and `answered` reads the REFUSED of the
    /// member that failed, the last reply step, so `None` is only for members with no reply step
    /// (review R5C-02). A candidate and a timeout with nothing selected, and `answered` finds
    /// nothing at all, because the candidate is lost and the timeout is no reply. Break: skip
    /// `lose_replies`, and `answered` reads the candidate in both controls.
    #[test]
    fn a_failure_reply_is_the_answer_where_it_is_selected() {
        let members = || {
            vec![
                member(1, Role::Failed, Some(Outcome::Code(Rcode::REFUSED))),
                member(2, Role::Candidate, Some(Outcome::Answer)),
                member(3, Role::Failed, Some(Outcome::Timeout)),
            ]
        };
        let mut path = Path::new();
        join(members(), Some(Entrant(1)), Vec::new(), &mut path);
        assert_eq!(
            path.answered()
                .map(|step| (step.socket().ip(), step.outcome)),
            Some((ip(1), Outcome::Code(Rcode::REFUSED)))
        );
        let mut path = Path::new();
        join(members(), None, Vec::new(), &mut path);
        assert_eq!(
            path.answered()
                .map(|step| (step.socket().ip(), step.outcome)),
            Some((ip(1), Outcome::Code(Rcode::REFUSED))),
            "the failed member's reply step is the last reply"
        );

        let members = vec![
            member(2, Role::Candidate, Some(Outcome::Answer)),
            member(3, Role::Failed, Some(Outcome::Timeout)),
        ];
        let mut path = Path::new();
        join(members, None, Vec::new(), &mut path);
        assert_eq!(
            kept(&path),
            [
                (2, Outcome::Lost, Purpose::Answer),
                (3, Outcome::Timeout, Purpose::Answer)
            ]
        );
        assert_eq!(path.answered(), None);
    }

    /// The judgement of a rejected candidate that fills the room leaves the place of the selected
    /// step: the path holds 64 steps, the last is the selected one, and the rest is counted in
    /// `left_out`. Here the rejected candidate's step and 62 of its 70 chain questions are kept,
    /// and 8 are left out. Break: absorb the others with no spare place, and the selected step is
    /// left out, so `answered` finds nothing.
    #[test]
    fn a_full_judgement_leaves_the_place_of_the_selected_step() {
        let members = vec![
            member(1, Role::Candidate, Some(Outcome::Answer)),
            member(2, Role::Candidate, Some(Outcome::Answer)),
        ];
        let judged = vec![(Entrant(1), judgement(10, 70))];
        let mut path = Path::new();
        join(members, Some(Entrant(2)), judged, &mut path);
        assert_eq!(path.steps().len(), MAX_STEPS);
        assert_eq!(path.left_out(), 8);
        assert_eq!(
            path.answered()
                .map(|step| (step.socket().ip(), step.outcome)),
            Some((ip(2), Outcome::Answer))
        );
        assert_eq!(
            path.steps()[0].outcome,
            Outcome::Lost,
            "the rejected candidate"
        );
    }

    /// A judgement path of no member is still kept or counted, as the invariant of a path asks,
    /// and an `Answer` step in a judgement is a chain question, never the answer.
    #[test]
    fn a_judgement_is_never_the_answer() {
        let mut stray = Path::new();
        stray.record(|| step(9, Outcome::Answer, Purpose::Answer));
        let members = vec![member(1, Role::Failed, Some(Outcome::Timeout))];
        let mut path = Path::new();
        join(members, None, vec![(Entrant(7), stray)], &mut path);
        assert_eq!(
            kept(&path),
            [
                (1, Outcome::Timeout, Purpose::Answer),
                (9, Outcome::Answer, Purpose::Chain)
            ]
        );
        assert_eq!(path.answered(), None);
    }

    /// The tests of the race itself, with servers on loopback that answer after a delay.
    mod racing {
        use dns_proto::{Class, Question};
        use metrics_exporter_prometheus::{
            PrometheusBuilder, PrometheusHandle, PrometheusRecorder,
        };

        use super::*;
        use crate::UpstreamClient;
        use crate::resolution::RetryPolicy;
        use crate::scripted::{Act, Over, Scripted};
        use crate::telemetry::{UPSTREAM_CHOSEN, UPSTREAM_QUERIES, UPSTREAM_RETRIES};

        fn question() -> Question<'static> {
            Question {
                name: Name::from_text("example.com.").unwrap(),
                qtype: RecordType::A,
                qclass: Class::IN,
            }
        }

        /// A server that does `act` to each datagram after `delay` ms, and answers over TCP.
        async fn server(act: Act, delay: u64) -> Scripted {
            let script = move |over: Over, _: usize, _: bool| match over {
                Over::Udp => act,
                Over::Tcp => Act::Answer([192, 0, 2, 99]),
            };
            Scripted::serve_after(Box::new(script), Duration::from_millis(delay)).await
        }

        fn answer(last: u8) -> Act {
            Act::Answer([192, 0, 2, last])
        }

        /// A server that does `act` to each datagram once the test opens its gate, and answers
        /// over TCP at once.
        async fn gated(act: Act) -> Scripted {
            let script = move |over: Over, _: usize, _: bool| match over {
                Over::Udp => act,
                Over::Tcp => Act::Answer([192, 0, 2, 99]),
            };
            Scripted::gated(Box::new(script)).await
        }

        /// `running`, which must end within 10 s. Past that the test fails, rather than hangs.
        async fn within<F: Future>(running: F) -> F::Output {
            tokio::time::timeout(Duration::from_secs(10), running)
                .await
                .expect("the race moves within 10 s")
        }

        fn resolving(client: UpstreamClient, retries: usize, backoff: u64) -> Resolution {
            Resolution::new(
                client.with_timeout(Duration::from_millis(300)),
                RetryPolicy {
                    deadline: Duration::from_secs(3),
                    max_retries: retries,
                    backoff: Duration::from_millis(backoff),
                },
            )
        }

        /// A health where each upstream has a sample, the first the fastest, so a turn of the
        /// counter at 0 is a turn of the fastest and the order is the order of the list.
        fn sampled(upstreams: &[Upstream]) -> UpstreamHealth {
            let health = UpstreamHealth::new(upstreams);
            for (n, upstream) in upstreams.iter().enumerate() {
                let millis = 10 * (u64::try_from(n).unwrap() + 1);
                let socket = upstream.addresses()[0].socket();
                let peer = tadoru_core::Destination::Address(socket);
                health.record(n, 0, &peer, "udp", Duration::from_millis(millis));
            }
            health
        }

        fn recorder() -> (PrometheusRecorder, PrometheusHandle) {
            let recorder = PrometheusBuilder::new().build_recorder();
            let handle = recorder.handle();
            (recorder, handle)
        }

        /// The sum of every series of `name` that the recorder of the test holds.
        fn count(handle: &PrometheusHandle, name: &str) -> u64 {
            handle
                .render()
                .lines()
                .filter(|line| line.starts_with(name) && !line.starts_with('#'))
                .filter_map(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
                .sum()
        }

        /// The last octet of the address that a candidate answers.
        fn answered_by(candidate: &Candidate) -> u8 {
            match &candidate.reply.answers[0].rdata {
                dns_proto::RData::A(address) => address.octets()[3],
                other => panic!("not an address: {other:?}"),
            }
        }

        /// Every candidate until none can come.
        async fn every_candidate(race: &mut Race<'_>) -> Vec<u8> {
            let mut all = Vec::new();
            while let Some(candidate) = race.next().await {
                all.push(answered_by(&candidate));
            }
            all
        }

        /// Candidates come in the order of arrival, and `settle` drops the member still out: its
        /// server hears one datagram and nothing after, and it counts once in
        /// `dns_upstream_queries_total` and `dns_upstream_chosen_total`, with no sample. A second
        /// `settle` counts nothing, `next` answers nothing after it, and the second member of the
        /// first pair is no retry. The path ends with the winner, and the loser is lost. Breaks:
        /// count nothing in `lose` (the queries are 1); give the second member `Turn::Retry` (a
        /// retry is counted). Both servers hold their replies until they heard one query each.
        /// Only the winner's gate opens before the settle, so the clock cannot make the loser
        /// answer first. Its reply leaves after the settle and before the counts are checked.
        #[tokio::test]
        async fn candidates_come_in_their_order_and_settle_drops_the_rest() {
            let slow = gated(answer(1)).await;
            let fast = gated(answer(2)).await;
            let upstreams = [Upstream::udp([slow.address]), Upstream::udp([fast.address])];
            let health = sampled(&upstreams);
            // After the samples of `sampled`, which count as choices too.
            let (recorder, handle) = recorder();
            let _recorder = metrics::set_default_local_recorder(&recorder);
            let before = health.smoothed(0);
            // A thread that stalls past the client timeout times the loser out while the winner's
            // reply waits, and the race then sends the loser a retry. The fixture's waits end
            // within 10 s each, so the timeout is far past them.
            let resolution = Resolution::new(
                UpstreamClient::new().with_timeout(Duration::from_secs(60)),
                RetryPolicy {
                    deadline: Duration::from_secs(120),
                    max_retries: 2,
                    backoff: Duration::from_millis(10),
                },
            );
            let request = Request::new(question());
            let mut path = Path::new();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            let heard = async {
                slow.until(|seen| seen.udp == 1).await;
                fast.until(|seen| seen.udp == 1).await;
                fast.open();
            };
            let (first, ()) = within(async { tokio::join!(race.next(), heard) }).await;
            let first = first.expect("the fast one answers");
            assert_eq!(answered_by(&first), 2);
            assert!(race.raced());
            race.settle();
            race.settle();
            slow.open();
            slow.until(|seen| seen.replied == 1).await;
            assert!(race.next().await.is_none(), "nothing after settle");
            assert_eq!((slow.counts(), fast.counts()), ((1, 0), (1, 0)));
            assert_eq!(
                health.smoothed(0),
                before,
                "a dropped loser takes no sample"
            );
            assert_eq!(count(&handle, UPSTREAM_QUERIES), 2);
            assert_eq!(count(&handle, UPSTREAM_CHOSEN), 2);
            assert_eq!(count(&handle, UPSTREAM_RETRIES), 0);
            race.join(Some(first.entrant), Vec::new(), &mut path);
            let steps: Vec<(SocketAddr, Outcome)> = path
                .steps()
                .iter()
                .map(|step| (step.socket(), step.outcome))
                .collect();
            assert_eq!(
                steps,
                [
                    (slow.address, Outcome::Lost),
                    (fast.address, Outcome::Answer)
                ]
            );
            assert_eq!(
                path.answered().map(|step| step.socket()),
                Some(fast.address)
            );
        }

        /// After `settle`, no query of the loser leaves: no stream after a truncated datagram, and
        /// no retry without the OPT record after FORMERR. Its server hears one datagram. A silent
        /// loser that is settled takes no sample and no silence, so its average stays (review
        /// A-03). Controls: with no `settle`, the truncated loser asks over TCP, the loser with
        /// FORMERR asks again without the OPT record, and the silent one is sampled at the timeout.
        ///
        /// The clock orders nothing (11.05 task 23). Both servers hold their replies at a gate. The
        /// winner's opens once both servers heard their query, and the loser's only after the
        /// settle or the choice not to settle. So the winner answers first under any load, as long
        /// as each reply comes within the timeout of the client, 1 s. The count needs no sleep.
        /// Where the race was settled, its reply has left before `next` is asked again, and a
        /// member kept past the settle would take it there. Where it was not, the race has run to
        /// its end, so every query of the loser has been heard. A settled race then waits a grace
        /// of 200 ms and counts again. The grace cannot fail a correct run, and it lets a settle
        /// that drains the losers in a task of their own show.
        ///
        /// Break: keep the futures out in `settle`, and the stream, the second datagram and the
        /// sample of the silence come.
        #[tokio::test]
        async fn a_settled_loser_sends_nothing_more() {
            let cases = [
                (Act::Truncate, (1, 1)),
                (Act::Code(Rcode::FORMERR), (2, 0)),
                (Act::Silent, (1, 0)),
            ];
            for (act, unsettled) in cases {
                for settle in [true, false] {
                    let winner = gated(answer(1)).await;
                    let loser = gated(act).await;
                    let upstreams = [
                        Upstream::udp([winner.address]),
                        Upstream::udp([loser.address]),
                    ];
                    let health = sampled(&upstreams);
                    let before = health.smoothed(1);
                    // A timeout far past a reply on loopback under load, which the silent loser
                    // runs out where it is not settled.
                    let resolution = Resolution::new(
                        UpstreamClient::new().with_timeout(Duration::from_secs(1)),
                        RetryPolicy {
                            deadline: Duration::from_secs(5),
                            max_retries: 1,
                            backoff: Duration::from_millis(10),
                        },
                    );
                    let request = Request::new(question());
                    let mut path = Path::off();
                    let mut race = resolution
                        .race(
                            &request,
                            &upstreams,
                            &health,
                            None,
                            &Offer::default(),
                            &mut path,
                        )
                        .await
                        .unwrap();
                    let heard = async {
                        winner.until(|seen| seen.udp == 1).await;
                        loser.until(|seen| seen.udp == 1).await;
                        winner.open();
                    };
                    let (first, ()) = tokio::join!(within(race.next()), heard);
                    let first = first.expect("the winner answers");
                    assert_eq!(answered_by(&first), 1);
                    match settle {
                        true => {
                            race.settle();
                            loser.open();
                            if !matches!(act, Act::Silent) {
                                loser.until(|seen| seen.replied == 1).await;
                            }
                            assert!(
                                within(race.next()).await.is_none(),
                                "{act:?}: nothing after settle"
                            );
                            assert_eq!(loser.counts(), (1, 0), "{act:?}, at the settle");
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                        false => {
                            loser.open();
                            while within(race.next()).await.is_some() {}
                        }
                    }
                    let expected = if settle { (1, 0) } else { unsettled };
                    assert_eq!(loser.counts(), expected, "{act:?}, settled {settle}");
                    if matches!(act, Act::Silent) {
                        assert_eq!(
                            health.smoothed(1) == before,
                            settle,
                            "the silent loser is sampled only where the race runs to its end"
                        );
                    }
                }
            }
        }

        /// Three upstreams where only the third answers: the first pair fails with SERVFAIL, and
        /// the second pair, of one attempt left, gets the answer. That member is a retry, and each
        /// exchange counts once. Break: start no pair after the first, and no candidate comes.
        #[tokio::test]
        async fn the_second_pair_gets_the_answer_that_the_first_did_not() {
            let (recorder, handle) = recorder();
            let _recorder = metrics::set_default_local_recorder(&recorder);
            let first = server(Act::Code(Rcode::SERVFAIL), 0).await;
            let second = server(Act::Code(Rcode::SERVFAIL), 0).await;
            let third = server(answer(3), 0).await;
            let upstreams =
                [first.address, second.address, third.address].map(|at| Upstream::udp([at]));
            let health = sampled(&upstreams);
            let resolution = resolving(UpstreamClient::new(), 2, 10);
            let request = Request::new(question());
            let mut path = Path::off();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            assert_eq!(every_candidate(&mut race).await, [3]);
            assert_eq!(
                (first.counts(), second.counts(), third.counts()),
                ((1, 0), (1, 0), (1, 0))
            );
            assert_eq!(count(&handle, UPSTREAM_QUERIES), 3);
            assert_eq!(count(&handle, UPSTREAM_RETRIES), 1);
        }

        /// A turn of exploration sends its upstream alone, and it gets its sample. Control: a
        /// turn of the fastest sends both. An upstream with no sample goes alone too, and gets
        /// one. Break: ignore `sampling`, and the turn of exploration asks both.
        #[tokio::test]
        async fn a_sampled_turn_goes_alone_and_gets_its_sample() {
            for (turn, heard) in [(90, ((0, 0), (1, 0))), (0, ((1, 0), (1, 0)))] {
                let one = server(answer(1), 30).await;
                let two = server(answer(2), 30).await;
                let upstreams = [Upstream::udp([one.address]), Upstream::udp([two.address])];
                let health = sampled(&upstreams);
                health.set_turn(turn);
                let before = health.smoothed(1);
                let resolution = resolving(UpstreamClient::new(), 1, 10);
                let request = Request::new(question());
                let mut path = Path::off();
                let mut race = resolution
                    .race(
                        &request,
                        &upstreams,
                        &health,
                        None,
                        &Offer::default(),
                        &mut path,
                    )
                    .await
                    .unwrap();
                let first = race.next().await.expect("an answer");
                race.settle();
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert_eq!((one.counts(), two.counts()), heard, "turn {turn}");
                assert_eq!(race.raced(), turn == 0, "turn {turn}");
                if turn == 90 {
                    assert_eq!(answered_by(&first), 2);
                    assert_ne!(
                        health.smoothed(1),
                        before,
                        "the explored upstream has a sample"
                    );
                }
            }

            let one = server(answer(1), 20).await;
            let two = server(answer(2), 20).await;
            let upstreams = [Upstream::udp([one.address]), Upstream::udp([two.address])];
            let health = UpstreamHealth::new(&upstreams);
            let resolution = resolving(UpstreamClient::new(), 1, 10);
            let request = Request::new(question());
            let mut path = Path::off();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            assert_eq!(every_candidate(&mut race).await, [1]);
            assert_eq!((one.counts(), two.counts()), ((1, 0), (0, 0)));
            assert!(
                health.smoothed(0).is_some(),
                "the upstream with no sample has one"
            );
        }

        /// A sampled turn that fails in the schedule is followed by a pair that races. A sampled
        /// turn that gives a candidate is followed by nothing, whatever its judgement says. The
        /// turn of exploration at 90 takes upstream 1, so the order is 1, 2, 0. Break: start a pair
        /// after a candidate, and the second case asks 2 and 0.
        #[tokio::test]
        async fn after_a_sampled_turn_a_pair_races_only_where_it_failed() {
            for (lone, raced) in [(Act::Code(Rcode::SERVFAIL), true), (answer(1), false)] {
                let zero = server(answer(0), 30).await;
                let one = server(lone, 0).await;
                let two = server(answer(2), 30).await;
                let upstreams =
                    [zero.address, one.address, two.address].map(|at| Upstream::udp([at]));
                let health = sampled(&upstreams);
                health.set_turn(90);
                let resolution = resolving(UpstreamClient::new(), 2, 10);
                let request = Request::new(question());
                let mut path = Path::off();
                let mut race = resolution
                    .race(
                        &request,
                        &upstreams,
                        &health,
                        None,
                        &Offer::default(),
                        &mut path,
                    )
                    .await
                    .unwrap();
                let candidates = every_candidate(&mut race).await;
                assert_eq!(race.raced(), raced, "{lone:?}");
                let others = (zero.counts(), two.counts());
                match raced {
                    true => {
                        assert_eq!(candidates.len(), 2);
                        assert_eq!(others, ((1, 0), (1, 0)));
                    }
                    false => {
                        assert_eq!(candidates, [1]);
                        assert_eq!(others, ((0, 0), (0, 0)));
                    }
                }
            }
        }

        /// A budget of one socket runs the race as one exchange: the second member finds no
        /// socket and ends alone, and the first answers. One upstream of two addresses asks one
        /// address at a time, because a pair never asks one upstream twice. Break: drop the check
        /// of a clash in `admits`, and the second address is asked (the assertion in `send` fires
        /// first).
        #[tokio::test]
        async fn a_race_runs_with_fewer_where_it_must() {
            let one = server(answer(1), 30).await;
            let two = server(answer(2), 30).await;
            let upstreams = [Upstream::udp([one.address]), Upstream::udp([two.address])];
            let health = sampled(&upstreams);
            let resolution = resolving(UpstreamClient::new().with_max_sockets(1), 1, 10);
            let request = Request::new(question());
            let mut path = Path::off();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            assert_eq!(every_candidate(&mut race).await, [1]);
            assert_eq!((one.counts(), two.counts()), ((1, 0), (0, 0)));
            assert!(!race.raced(), "a member that found no socket makes no race");

            let one = server(answer(1), 30).await;
            let two = server(answer(2), 30).await;
            let upstreams = [Upstream::udp([one.address, two.address])];
            // A sample, so its turn is `Only` and not a sample that goes alone anyway.
            let health = sampled(&upstreams);
            let resolution = resolving(UpstreamClient::new(), 1, 10);
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            assert_eq!(every_candidate(&mut race).await, [1]);
            assert!(!race.raced());
            assert_eq!((one.counts(), two.counts()), ((1, 0), (0, 0)));
        }

        /// Where no candidate comes, `unanswered` gives the failure reply that the schedule keeps,
        /// the last of them, with its member, and the path joined with it ends with its code.
        #[tokio::test]
        async fn unanswered_gives_the_failure_reply_and_its_member() {
            let fails = server(Act::Code(Rcode::SERVFAIL), 0).await;
            let refuses = server(Act::Code(Rcode::REFUSED), 40).await;
            let upstreams = [
                Upstream::udp([fails.address]),
                Upstream::udp([refuses.address]),
            ];
            let health = sampled(&upstreams);
            let resolution = resolving(UpstreamClient::new(), 1, 10);
            let request = Request::new(question());
            let mut path = Path::new();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            assert_eq!(every_candidate(&mut race).await, Vec::<u8>::new());
            let (selected, reply) = race.unanswered();
            assert_eq!(reply.unwrap().rcode(), Rcode::REFUSED);
            assert!(selected.is_some());
            race.join(selected, Vec::new(), &mut path);
            assert_eq!(
                path.answered().map(|step| (step.socket(), step.outcome)),
                Some((refuses.address, Outcome::Code(Rcode::REFUSED)))
            );
        }

        /// `next` dropped at each point and made again loses nothing (review RACE-02):
        ///
        /// - during the backoff before the second pair: the third upstream is asked once, after one
        ///   backoff of 500 ms, not two, which would take 1 s (review R5D-V2-03);
        /// - while every member is out and waits: each server hears one datagram;
        /// - with a candidate in the queue: the next call gives it at once.
        ///
        /// Breaks: use the attempt in `ready` in place of `place` (the pair after a drop asks
        /// another upstream); fix the backoff again at each call (the wait doubles).
        #[tokio::test]
        async fn a_dropped_next_loses_nothing() {
            let (recorder, handle) = recorder();
            let _recorder = metrics::set_default_local_recorder(&recorder);
            let first = server(Act::Code(Rcode::SERVFAIL), 0).await;
            let second = server(Act::Code(Rcode::SERVFAIL), 0).await;
            let third = server(answer(3), 0).await;
            let upstreams =
                [first.address, second.address, third.address].map(|at| Upstream::udp([at]));
            let health = sampled(&upstreams);
            let resolution = resolving(UpstreamClient::new(), 2, 500);
            let request = Request::new(question());
            let mut path = Path::off();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            let started = Instant::now();
            let mut drops = 0;
            let candidate = loop {
                match tokio::time::timeout(Duration::from_millis(20), race.next()).await {
                    Ok(candidate) => break candidate.expect("the third answers"),
                    Err(_) => drops += 1,
                }
            };
            let took = started.elapsed();
            assert_eq!(answered_by(&candidate), 3);
            assert!(drops >= 5, "{drops} drops");
            assert!(
                took >= Duration::from_millis(500) && took < Duration::from_millis(900),
                "{took:?}"
            );
            assert_eq!(
                (first.counts(), second.counts(), third.counts()),
                ((1, 0), (1, 0), (1, 0))
            );
            assert_eq!(count(&handle, UPSTREAM_RETRIES), 1);

            // Two delays apart, so the winner is the first whatever the load (review A-06).
            let one = server(answer(1), 60).await;
            let two = server(answer(2), 120).await;
            let upstreams = [Upstream::udp([one.address]), Upstream::udp([two.address])];
            let health = sampled(&upstreams);
            let resolution = resolving(UpstreamClient::new(), 1, 10);
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            let candidate = loop {
                if let Ok(candidate) =
                    tokio::time::timeout(Duration::from_millis(10), race.next()).await
                {
                    break candidate.expect("an answer");
                }
            };
            assert_eq!(answered_by(&candidate), 1);
            assert_eq!((one.counts(), two.counts()), ((1, 0), (1, 0)));

            let one = server(answer(1), 10).await;
            let two = server(answer(2), 10).await;
            let upstreams = [Upstream::udp([one.address]), Upstream::udp([two.address])];
            let health = sampled(&upstreams);
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            // One poll sends both, and both replies wait in their sockets for the next poll.
            assert!(
                tokio::time::timeout(Duration::ZERO, race.next())
                    .await
                    .is_err()
            );
            tokio::time::sleep(Duration::from_millis(80)).await;
            let first = race.next().await.expect("one answer");
            let queued = tokio::time::timeout(Duration::ZERO, race.next())
                .await
                .expect("the other is in the queue already")
                .expect("an answer");
            let mut both = [answered_by(&first), answered_by(&queued)];
            both.sort_unstable();
            assert_eq!(both, [1, 2]);
        }

        /// A race dropped from outside, with no `settle`, counts what ended and nothing more, as a
        /// cancelled resolution does.
        #[tokio::test]
        async fn a_race_dropped_from_outside_counts_what_ended() {
            let fast = server(answer(1), 10).await;
            let silent = server(Act::Silent, 0).await;
            let upstreams = [
                Upstream::udp([fast.address]),
                Upstream::udp([silent.address]),
            ];
            let health = sampled(&upstreams);
            // After the samples of `sampled`, which count as choices too.
            let (recorder, handle) = recorder();
            let _recorder = metrics::set_default_local_recorder(&recorder);
            let resolution = resolving(UpstreamClient::new(), 1, 10);
            let request = Request::new(question());
            let mut path = Path::off();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            assert!(race.next().await.is_some());
            drop(race);
            assert_eq!(count(&handle, UPSTREAM_QUERIES), 1);
            assert_eq!(count(&handle, UPSTREAM_CHOSEN), 1);
        }

        /// What one upstream of a case of the property does with each datagram.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Does {
            Answers,
            Fails,
            Silent,
            /// A datagram with TC, then the answer over TCP.
            Truncates,
        }

        /// How the three servers of a case are listed as upstreams.
        #[derive(Debug, Clone, Copy)]
        enum Listed {
            /// One upstream for each.
            Apart,
            /// The first two as one upstream of two addresses, and the third.
            TwoAddresses,
            /// The first twice, as two upstreams of one address, and the third.
            OneAddressTwice,
        }

        /// One case of the property: what each of three servers does, after how many ms, how
        /// they are listed, the retries, and whether the race is settled at its first candidate
        /// or run to its end.
        /// The servers of one thread of the property, one for each of what a server does, its
        /// place and its delay, made once and shared by the cases of the thread. Few sockets are
        /// bound, so the property leaves the ports of the other tests alone.
        struct Pool(Vec<((Does, usize, u64), Scripted)>);

        impl Pool {
            async fn new() -> Self {
                let mut servers = Vec::new();
                for does in [Does::Answers, Does::Fails, Does::Silent, Does::Truncates] {
                    for n in 0..3 {
                        for delay in [0, 20, 40] {
                            let act = match does {
                                Does::Answers => answer(u8::try_from(n).unwrap()),
                                Does::Fails => Act::Code(Rcode::SERVFAIL),
                                Does::Silent => Act::Silent,
                                Does::Truncates => Act::Truncate,
                            };
                            servers.push(((does, n, delay), server(act, delay).await));
                        }
                    }
                }
                Self(servers)
            }

            fn get(&self, does: Does, n: usize, delay: u64) -> &Scripted {
                &self
                    .0
                    .iter()
                    .find(|(key, _)| *key == (does, n, delay))
                    .unwrap()
                    .1
            }
        }

        async fn one_case(
            pool: &Pool,
            does: [Does; 3],
            delays: [u64; 3],
            listed: Listed,
            retries: usize,
            settle: bool,
        ) {
            let servers: Vec<&Scripted> = (0..3).map(|n| pool.get(does[n], n, delays[n])).collect();
            let before: Vec<(usize, usize)> =
                servers.iter().map(|server| server.counts()).collect();
            let at: Vec<SocketAddr> = servers.iter().map(|server| server.address).collect();
            let upstreams: Vec<Upstream> = match listed {
                Listed::Apart => at.iter().map(|at| Upstream::udp([*at])).collect(),
                Listed::TwoAddresses => vec![Upstream::udp([at[0], at[1]]), Upstream::udp([at[2]])],
                Listed::OneAddressTwice => vec![
                    Upstream::udp([at[0]]),
                    Upstream::udp([at[0]]),
                    Upstream::udp([at[2]]),
                ],
            };
            let health = sampled(&upstreams);
            let (recorder, handle) = recorder();
            let _recorder = metrics::set_default_local_recorder(&recorder);
            let resolution = Resolution::new(
                UpstreamClient::new().with_timeout(Duration::from_millis(60)),
                RetryPolicy {
                    deadline: Duration::from_secs(2),
                    max_retries: retries,
                    backoff: Duration::from_millis(5),
                },
            );
            let request = Request::new(question());
            // A path that records, so each member's step names where it went.
            let mut path = Path::new();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            match settle {
                true => {
                    let _ = race.next().await;
                    race.settle();
                }
                false => while race.next().await.is_some() {},
            }
            let case = format!(
                "{does:?} after {delays:?}, {listed:?}, {retries} retries, settled {settle}"
            );
            assert!(race.out.is_empty(), "{case}: a member is still out");
            let begun = race.ended.len();
            assert_eq!(
                count(&handle, UPSTREAM_QUERIES),
                u64::try_from(begun).unwrap(),
                "{case}: each exchange counts once"
            );
            for (busy, beside) in &race.log {
                assert!(
                    beside
                        .iter()
                        .all(|out| out.upstream != busy.upstream && out.target != busy.target),
                    "{case}: {busy:?} went out beside {beside:?}"
                );
            }
            // What the members' steps say left for each server, over each transport.
            let sent_to: Vec<(usize, usize)> = servers
                .iter()
                .map(|server| {
                    let mut sent = (0, 0);
                    for member in &race.ended {
                        for step in member.path.steps() {
                            if step.socket() != server.address {
                                continue;
                            }
                            let queries = usize::try_from(step.queries).unwrap();
                            match step.protocol {
                                crate::UpstreamProtocol::Tcp => {
                                    sent.0 += queries - 1;
                                    sent.1 += 1;
                                }
                                _ => sent.0 += queries,
                            }
                        }
                    }
                    sent
                })
                .collect();
            // A query that left before the end is on its way to its server, and on a loaded
            // machine that can take longer than any fixed wait. So wait, with a deadline, until
            // each server has heard what the steps say left. Then a short quiet window: a query
            // sent after the end would arrive in it and make a server hear more than the steps
            // say. The window can only miss such a query, never fail a run for want of time.
            for ((server, before), sent) in servers.iter().zip(&before).zip(&sent_to) {
                // A shortfall is not a panic here: the assert below names the case, the server
                // and the counts.
                let _ = server
                    .reached(|seen| seen.udp - before.0 >= sent.0 && seen.tcp - before.1 >= sent.1)
                    .await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            for ((server, before), sent) in servers.iter().zip(&before).zip(sent_to) {
                let (udp, tcp) = server.counts();
                let heard = (udp - before.0, tcp - before.1);
                assert_eq!(heard, sent, "{case}: what {} heard", server.address);
                let left = race
                    .schedule
                    .allowance_of(&tadoru_core::Destination::Address(server.address));
                let charged = (
                    usize::from(3 - left.left(crate::UpstreamProtocol::Udp)),
                    usize::from(3 - left.left(crate::UpstreamProtocol::Tcp)),
                );
                assert_eq!(charged, sent, "{case}: what {} was charged", server.address);
            }
        }

        /// The property of the accounting and of admission. For every set of what three servers
        /// do (answer, fail, keep silent, or truncate and answer over TCP), in two orders of
        /// arrival, settled at the first candidate or run to the end, each exchange begun counts
        /// once in `dns_upstream_queries_total`, each server hears what the members' steps say
        /// they sent it, its allowance is charged that much, nothing leaves after the end, and no
        /// member went out beside one of its upstream or its address (the log of `send`). The
        /// same holds where two servers are one upstream of two addresses, where one address is
        /// listed twice, and where the attempts pass the upstreams (reviews A-04, Codex-03). 418
        /// cases on sixteen threads, each with a recorder of its own and its servers made once, so the
        /// property binds few sockets beside the other tests. Breaks: count a dropped
        /// member twice in `lose`; drop the check of a clash in `admits` (the log, and the
        /// assertion in `send`); charge a dropped member nothing in `lose`.
        #[test]
        fn every_case_counts_each_exchange_once() {
            let four = [Does::Answers, Does::Fails, Does::Silent, Does::Truncates];
            let three = [Does::Answers, Does::Fails, Does::Silent];
            let mut cases = Vec::new();
            for a in four {
                for b in four {
                    for c in four {
                        for delays in [[0, 20, 40], [40, 20, 0]] {
                            for settle in [true, false] {
                                cases.push(([a, b, c], delays, Listed::Apart, 2, settle));
                            }
                        }
                    }
                }
            }
            for (listed, retries) in [
                (Listed::TwoAddresses, 2),
                (Listed::OneAddressTwice, 2),
                (Listed::Apart, 4),
            ] {
                for a in three {
                    for b in three {
                        for c in three {
                            for settle in [true, false] {
                                cases.push(([a, b, c], [0, 20, 40], listed, retries, settle));
                            }
                        }
                    }
                }
            }
            assert_eq!(cases.len(), 418);
            let per_thread = cases.len().div_ceil(16);
            std::thread::scope(|scope| {
                for chunk in cases.chunks(per_thread) {
                    scope.spawn(move || {
                        let runtime = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .unwrap();
                        runtime.block_on(async {
                            let pool = Pool::new().await;
                            for (does, delays, listed, retries, settle) in chunk {
                                one_case(&pool, *does, *delays, *listed, *retries, *settle).await;
                            }
                        });
                    });
                }
            });
        }

        /// A server that answers after `first` ms with a datagram of another ID, which the
        /// client skips, and after `then` ms with its answer, `answer(last)`.
        async fn noisy(last: u8, first: u64, then: u64) -> SocketAddr {
            let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let address = socket.local_addr().unwrap();
            let socket = std::sync::Arc::new(socket);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    let query = Message::parse(&buffer[..len]).unwrap().into_owned();
                    let socket = std::sync::Arc::clone(&socket);
                    tokio::spawn(async move {
                        let mut reply = Message::response_to(&query, 1232).into_owned();
                        reply.answers.push(dns_proto::Record::new(
                            query.questions[0].name.clone(),
                            Class::IN,
                            dns_proto::Ttl::new(300).unwrap(),
                            dns_proto::RData::A([192, 0, 2, last].into()),
                        ));
                        let mut bytes = Vec::new();
                        reply.write(&mut bytes).unwrap();
                        let mut other = bytes.clone();
                        other[0] ^= 0xff;
                        tokio::time::sleep(Duration::from_millis(first)).await;
                        let _ = socket.send_to(&other, from).await;
                        tokio::time::sleep(Duration::from_millis(then - first)).await;
                        let _ = socket.send_to(&bytes, from).await;
                    });
                }
            });
            address
        }

        /// A candidate's `arrived` is when its exchange completed, not when its member was first
        /// woken (review R5D-V2-01). The first member hears a datagram of another ID at 10 ms and
        /// its answer at 60 ms, the second its answer at 30 ms: polled all the time, as the
        /// pipeline polls it, the second comes out first, with the earlier `arrived`. Replies that
        /// came while the race was not polled at all complete in one poll and come out in the
        /// order of the members, as the doc of `Candidate::arrived` says. Break: stamp the first
        /// wake of a member, and the first member, woken at 10 ms, comes out first.
        #[tokio::test]
        async fn a_candidate_arrives_when_its_exchange_completes() {
            let first = noisy(1, 10, 60).await;
            let second = server(answer(2), 30).await;
            let upstreams = [Upstream::udp([first]), Upstream::udp([second.address])];
            let health = sampled(&upstreams);
            let resolution = Resolution::new(
                UpstreamClient::new().with_timeout(Duration::from_secs(2)),
                RetryPolicy {
                    deadline: Duration::from_secs(3),
                    max_retries: 1,
                    backoff: Duration::from_millis(10),
                },
            );
            let request = Request::new(question());
            let mut path = Path::off();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            let one = race.next().await.expect("an answer");
            let two = race.next().await.expect("an answer");
            assert_eq!((answered_by(&one), answered_by(&two)), (2, 1));
            assert!(one.arrived < two.arrived);

            let late = server(answer(1), 60).await;
            let early = server(answer(2), 20).await;
            let upstreams = [
                Upstream::udp([late.address]),
                Upstream::udp([early.address]),
            ];
            let health = sampled(&upstreams);
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            assert!(
                tokio::time::timeout(Duration::ZERO, race.next())
                    .await
                    .is_err()
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
            let one = race.next().await.expect("both answered");
            let two = race.next().await.expect("both answered");
            assert_eq!(
                (answered_by(&one), answered_by(&two)),
                (1, 2),
                "the order of the members"
            );
        }

        /// Members that complete together are ended one at a time, and each stays out until it
        /// is ended (review R5D-V2-02). A fails and B answers, both before the race is polled
        /// again: B comes out, and no new pair asks C, with no backoff. A and B both fail together
        /// twice: each server hears two queries and is charged two, in order. While B waits to be
        /// ended, no pair and no attempt is reserved: the race used two attempts in one pair, which
        /// the count of pairs and of attempts reads at the end, whatever the timer of a backoff
        /// does (review R5D-V3-01). Break: let the pair end while a member that completed waits
        /// (`fill` reads only the members that have not completed), and a second pair is reserved.
        ///
        /// A refill after a move to an open connection waits for no backoff, but it cannot find a
        /// member of its pair that completed and waits: a member meets no socket in its first poll,
        /// in the same pass as the first poll of the other member of its pair, which cannot have
        /// heard its reply yet. Where both meet no socket, the other stays out until it is ended,
        /// so the move search passes over it.
        #[tokio::test]
        async fn members_that_complete_together_end_one_at_a_time() {
            let a = server(Act::Code(Rcode::SERVFAIL), 0).await;
            let b = server(answer(2), 0).await;
            let c = server(answer(3), 0).await;
            let upstreams = [a.address, b.address, c.address].map(|at| Upstream::udp([at]));
            let health = sampled(&upstreams);
            let resolution = resolving(UpstreamClient::new(), 2, 0);
            let request = Request::new(question());
            let mut path = Path::off();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            assert!(
                tokio::time::timeout(Duration::ZERO, race.next())
                    .await
                    .is_err()
            );
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert_eq!(every_candidate(&mut race).await, [2]);
            assert_eq!(c.counts(), (0, 0), "no new pair while B waited to be ended");
            assert_eq!(
                (race.pairs, race.used),
                (1, 2),
                "no pair and no attempt was reserved while B waited (review R5D-V3-01)"
            );

            let a = server(Act::Code(Rcode::SERVFAIL), 0).await;
            let b = server(Act::Code(Rcode::SERVFAIL), 0).await;
            let upstreams = [Upstream::udp([a.address]), Upstream::udp([b.address])];
            let health = sampled(&upstreams);
            let resolution = resolving(UpstreamClient::new(), 3, 0);
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            assert!(
                tokio::time::timeout(Duration::ZERO, race.next())
                    .await
                    .is_err()
            );
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert_eq!(every_candidate(&mut race).await, Vec::<u8>::new());
            for server in [&a, &b] {
                assert_eq!(server.counts(), (2, 0));
                let left = race
                    .schedule
                    .allowance_of(&tadoru_core::Destination::Address(server.address));
                assert_eq!(
                    left.left(crate::UpstreamProtocol::Udp),
                    1,
                    "two of three charged"
                );
            }
        }

        /// The rest of an upstream keeps it from the place beside another: one upstream awake and
        /// one at rest send one query, to the awake one (review A-05). Break: drop the check of a
        /// rest in `admits`, and the resting one is asked too.
        #[tokio::test]
        async fn an_upstream_at_rest_goes_beside_nobody() {
            let awake = server(answer(1), 30).await;
            let resting = server(answer(2), 30).await;
            let upstreams = [
                Upstream::udp([awake.address]),
                Upstream::udp([resting.address]),
            ];
            let health = sampled(&upstreams);
            let now = Instant::now();
            for _ in 0..3 {
                health.heard(
                    1,
                    &tadoru_core::Destination::Address(resting.address),
                    "udp",
                    crate::health::Heard::Silence(None),
                    now,
                );
            }
            let probe = health.claim(1, now, Duration::from_secs(2));
            health.heard(
                1,
                &tadoru_core::Destination::Address(resting.address),
                "udp",
                crate::health::Heard::Silence(probe),
                now,
            );
            assert!(
                health.resting(1, Instant::now()),
                "the test needs 1 at rest"
            );
            let resolution = resolving(UpstreamClient::new(), 1, 10);
            let request = Request::new(question());
            let mut path = Path::off();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            assert_eq!(every_candidate(&mut race).await, [1]);
            assert_eq!((awake.counts(), resting.counts()), ((1, 0), (0, 0)));
            assert!(!race.raced());
        }

        /// A place skipped because its chain cannot be walked is filled again in its pair: in
        /// the first pair with no wait and no retry, and in a later pair once the pair waited its
        /// backoff, counted as one retry. A `next` dropped every millisecond around the refill
        /// changes none of it: the same servers hear one query each, the attempts used are the
        /// same, and so is the count (review A-05). Every server answers, at once or after 20 ms,
        /// so the client waits up to 2 s: a stall of a loaded machine is no timeout, where 300 ms
        /// once was one in a run of the suite. Breaks: give the refill of a later pair the turn
        /// `RetryBeside` before it waited (no backoff and the retry counts differ); count the skip
        /// as no attempt (a fifth place goes out).
        #[tokio::test]
        async fn a_skipped_place_is_filled_again_in_its_pair() {
            let patient = |retries, backoff| {
                Resolution::new(
                    UpstreamClient::new().with_timeout(Duration::from_secs(2)),
                    RetryPolicy {
                        deadline: Duration::from_secs(5),
                        max_retries: retries,
                        backoff: Duration::from_millis(backoff),
                    },
                )
            };
            for dropping in [false, true] {
                let (recorder, handle) = recorder();
                let _recorder = metrics::set_default_local_recorder(&recorder);
                let a = server(answer(1), 20).await;
                let b = server(answer(2), 20).await;
                let c = server(answer(3), 20).await;
                let upstreams = [a.address, b.address, c.address].map(|at| Upstream::udp([at]));
                let health = sampled(&upstreams);
                let resolution = patient(2, 10);
                let request = Request::new(question());
                let mut path = Path::off();
                let mut race = resolution
                    .race(
                        &request,
                        &upstreams,
                        &health,
                        None,
                        &Offer::default(),
                        &mut path,
                    )
                    .await
                    .unwrap();
                race.schedule
                    .mark_unwalkable(tadoru_core::Destination::Address(b.address));
                let mut all = Vec::new();
                loop {
                    let next = match dropping {
                        true => match tokio::time::timeout(Duration::from_millis(1), race.next())
                            .await
                        {
                            Ok(next) => next,
                            Err(_) => continue,
                        },
                        false => race.next().await,
                    };
                    match next {
                        Some(candidate) => all.push(answered_by(&candidate)),
                        None => break,
                    }
                }
                all.sort_unstable();
                assert_eq!(all, [1, 3], "dropping {dropping}");
                assert_eq!(
                    (a.counts(), b.counts(), c.counts()),
                    ((1, 0), (0, 0), (1, 0))
                );
                assert_eq!(race.used, 3, "the skip used its attempt");
                assert_eq!(
                    count(&handle, UPSTREAM_RETRIES),
                    0,
                    "a refill of the first pair"
                );
            }

            let (recorder, handle) = recorder();
            let _recorder = metrics::set_default_local_recorder(&recorder);
            let a = server(Act::Code(Rcode::SERVFAIL), 0).await;
            let b = server(Act::Code(Rcode::SERVFAIL), 0).await;
            let c = server(answer(3), 0).await;
            let d = server(answer(4), 0).await;
            let upstreams =
                [a.address, b.address, c.address, d.address].map(|at| Upstream::udp([at]));
            let health = sampled(&upstreams);
            let resolution = patient(3, 50);
            let request = Request::new(question());
            let mut path = Path::off();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            race.schedule
                .mark_unwalkable(tadoru_core::Destination::Address(c.address));
            let started = Instant::now();
            assert_eq!(every_candidate(&mut race).await, [4]);
            assert!(
                started.elapsed() >= Duration::from_millis(50),
                "the later pair waited"
            );
            assert_eq!(c.counts(), (0, 0));
            assert_eq!(race.used, 4);
            assert_eq!(
                count(&handle, UPSTREAM_RETRIES),
                1,
                "the refill of a later pair"
            );
        }

        /// Two upstreams that list one address are one server, and never go in one pair: one
        /// query at a time (review A-05). Break: drop the check of the address in `admits`.
        #[tokio::test]
        async fn one_address_listed_twice_is_one_server() {
            let one = server(answer(1), 30).await;
            let upstreams = [Upstream::udp([one.address]), Upstream::udp([one.address])];
            let health = sampled(&upstreams);
            let resolution = resolving(UpstreamClient::new(), 1, 10);
            let request = Request::new(question());
            let mut path = Path::off();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            assert_eq!(every_candidate(&mut race).await, [1]);
            assert_eq!(one.counts(), (1, 0));
            assert!(!race.raced());
        }

        /// `count` DoT servers that answer, a client that trusts them all with a budget of
        /// `sockets`, and the servers kept with their upstreams.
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

        /// A member that finds no socket moves to an upstream with an open connection, and its
        /// place in the pair is filled with that move: A has no connection, B and C hold the two
        /// sockets of the budget, so the pair is B and C, as `Beside`, with no retry and no new
        /// connection (review A-05). Break: fill no place after a move, and C is not asked.
        #[tokio::test]
        async fn a_move_fills_its_place_in_the_pair() {
            let (peers, upstreams, client) = dot_peers(3, 2).await;
            let request = Request::new(question());
            for upstream in &upstreams[1..] {
                client
                    .resolve(&request, upstream)
                    .await
                    .expect("it answers");
            }
            let (recorder, handle) = recorder();
            let _recorder = metrics::set_default_local_recorder(&recorder);
            let health = sampled(&upstreams);
            let resolution = resolving(client, 1, 10);
            let mut path = Path::new();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            let mut candidates = 0;
            while race.next().await.is_some() {
                candidates += 1;
            }
            assert_eq!(candidates, 2, "B and C answer");
            assert!(race.raced());
            assert_eq!(count(&handle, UPSTREAM_RETRIES), 0);
            let accepted: Vec<usize> = peers
                .iter()
                .map(|peer| peer.accepted.load(std::sync::atomic::Ordering::SeqCst))
                .collect();
            assert_eq!(accepted, [0, 1, 1], "no connection opened in the race");
        }

        /// An upstream with no sample that keeps meeting a shortage of this machine goes alone,
        /// gets no sample, and stays first, while the next upstream answers each question by the
        /// move (RACE-08, review A-05). A has no connection and no socket is free, and B holds
        /// the one socket. Break: give the upstream with no sample a place beside, and B is asked
        /// beside A as well as by the move.
        #[tokio::test]
        async fn an_unknown_upstream_short_of_sockets_stays_alone() {
            let (_peers, upstreams, client) = dot_peers(2, 1).await;
            let request = Request::new(question());
            client
                .resolve(&request, &upstreams[1])
                .await
                .expect("it answers");
            let health = UpstreamHealth::new(&upstreams);
            let resolution = resolving(client, 1, 10);
            for question in 0..2 {
                let mut path = Path::off();
                let mut race = resolution
                    .race(
                        &request,
                        &upstreams,
                        &health,
                        None,
                        &Offer::default(),
                        &mut path,
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    every_candidate(&mut race).await.len(),
                    1,
                    "question {question}"
                );
                assert!(!race.raced(), "question {question}");
                assert_eq!(race.log.len(), 2, "A alone, then the move to B");
                assert!(race.log.iter().all(|(_, beside)| beside.is_empty()));
                assert_eq!(health.smoothed(0), None, "a shortage is no sample");
            }
        }

        /// The race is `Send`, because the pipeline runs it in a task of its own.
        #[test]
        fn a_race_is_send() {
            fn send<T: Send>() {}
            send::<Race<'static>>();
        }
    }
}
