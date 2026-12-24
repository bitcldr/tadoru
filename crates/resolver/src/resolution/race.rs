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
    /// while another is judged is aged from here. The pipeline polls the race all the time beside a
    /// judgement, so this is when the reply came. Where the race is not polled for a while, replies
    /// that came meanwhile complete in one poll, and they come out in the order of the members.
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
    /// member that completed stays out until its result and its charges are taken.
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
    /// upstream.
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
    /// second call answers what is left: an error of the schedule, never the failure reply again.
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
    /// query, so it counts as a race. A member that found no socket sent nothing, and does not make
    /// a race.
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
    /// allowance is charged before any member after it reads one. The caller fills the pair again
    /// before it ends the next, so the refill of a member that moved to an open connection comes
    /// before the next member is taken.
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
/// reply step, such as REFUSED, and [`Path::answered`] then reads that step. The race selects the
/// failure reply of the schedule where it goes out, so its step is last.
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
pub(super) mod tests;
