//! Driving one question to an answer, across however many upstreams it takes.
//!
//! [`crate::UpstreamClient`] makes one attempt against one upstream. This is
//! the layer above: it decides how many attempts happen, where each one goes,
//! and when to stop.
//!
//! The stopping rule is a deadline rather than a count, and that is the point
//! of the module. A count and a per-attempt timeout multiply, and nobody
//! multiplies them: three attempts at two seconds is six seconds, which is
//! longer than the pipeline will wait, so the resolver's own limit would never
//! apply. A deadline states the worst case directly.
//!
//! See `docs/02-forwarder-and-cache/01-upstream-client.md`.

use std::net::SocketAddr;
use std::time::Duration;

use dns_proto::{Message, Rcode};
use metrics::counter;
use tokio::time::Instant;

use crate::allowance::{Allowance, BoundStep, Budget, Ceiling};
use crate::client::{Exchange, Sends, UpstreamClient};
use crate::error::UpstreamError;
use crate::health::{Heard, Probe, UpstreamHealth};
use crate::path::{Outcome, Path, Purpose, Step};
use crate::request::Request;
use crate::telemetry::{UPSTREAM_REJECTIONS, UPSTREAM_RETRIES};
use crate::upstream::Upstream;

/// How the retry budget is spent.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    /// The whole resolution, across every attempt.
    ///
    /// The pipeline allows 4 seconds (`DnsService::DEFAULT_DEADLINE`), and the
    /// answer still has to be written, so this finishes inside it.
    pub deadline: Duration,
    /// How many attempts after the first. RFC 9520 section 3.1 wants a bound
    /// per server, because retrying without one is how a resolver attacks its
    /// own upstreams.
    ///
    /// A floor rather than a ceiling when there are more upstreams than
    /// attempts: every upstream is tried at least once, or a failure would be
    /// reported while somewhere that could answer was never asked.
    pub max_retries: usize,
    /// The wait before the first retry. Each further one doubles, which
    /// RFC 1123 section 6.1.3.3 asks for.
    pub backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            deadline: Duration::from_secs(3),
            max_retries: 2,
            backoff: Duration::from_millis(100),
        }
    }
}

/// Whether a response code says the upstream failed rather than answered.
///
/// A resolver that fails, refuses, or cannot read the query has told us nothing
/// about the name, so the next upstream can still answer it. NOERROR and
/// NXDOMAIN are answers wherever they come from, including an empty NOERROR, so
/// they end the resolution.
///
/// Public because the pipeline counts a forward that ends this way as a
/// failure, and one definition of the set is what keeps the two in step.
pub fn is_failure_code(rcode: Rcode) -> bool {
    matches!(
        rcode,
        Rcode::SERVFAIL | Rcode::REFUSED | Rcode::NOTIMP | Rcode::FORMERR
    )
}

/// The subset of those codes that an upstream sends when it dislikes our OPT
/// record (RFC 6891 section 6.2.2).
///
/// [`crate::UpstreamClient`] answers one of these with a second query that
/// carries no OPT record. An address that has already spent that pair is asked
/// plainly the next time, so the fallback is not bought twice. The allowance of
/// [`crate::allowance`] bounds what the address receives over each transport
/// (RFC 9520 section 3.1).
fn refuses_edns(rcode: Rcode) -> bool {
    matches!(rcode, Rcode::NOTIMP | Rcode::FORMERR)
}

/// What one attempt says about whether its upstream is there, for the rest of
/// `05-latency-based-selection.md`, or `None` where it says nothing.
///
/// A reply of the server of any kind is a reply: an answer, a failure code, a referral, a reply in
/// another case, and a datagram with TC whose stream then failed. Silence is an attempt that heard
/// nothing and timed out after its whole timeout (`full`). Everything else says nothing: a timeout
/// the deadline cut short, a socket error, which a forged ICMP message can raise, a failure of an
/// encrypted transport, which proves a peer that speaks, and a shortage of this machine's own.
fn heard_from(outcome: &Exchange, full: bool) -> Option<Heard> {
    match &outcome.reply {
        _ if outcome.replied => Some(Heard::Reply),
        Ok(_) => Some(Heard::Reply),
        Err(UpstreamError::TimedOut { .. }) if full => Some(Heard::Silence(None)),
        Err(_) => None,
    }
}

/// What the reply of one exchange of the forwarding mode was, as the path of an answer records it
/// (`10-web-console/06-query-log.md`, "The path of an answer").
///
/// A reply is read by [`Outcome::of_reply`], so a failure code such as SERVFAIL is its code. An
/// error is a timeout, a reply that the rules refused, or a connection that failed. A reply the
/// rules refused is one that did not parse, a stream reply with TC, a referral, a reply in another
/// case, a chain that cannot be walked, a refusal of EDNS, or a truncated datagram whose stream the
/// bound of queries withheld. A cause on this machine sends nothing, so [`record`] keeps no step of
/// it.
pub(crate) fn outcome_of(reply: &Result<Message<'_>, UpstreamError>) -> Outcome {
    match reply {
        Ok(reply) => Outcome::of_reply(reply.rcode(), !reply.answers.is_empty()),
        Err(error) => error_outcome(error),
    }
}

/// What an exchange that ended in `error` was, as [`outcome_of`] reads it. The walk reads its
/// replies itself, and its errors by this.
pub(crate) fn error_outcome(error: &UpstreamError) -> Outcome {
    match error {
        UpstreamError::TimedOut { .. } => Outcome::Timeout,
        UpstreamError::Unparsable { .. }
        | UpstreamError::TruncatedOverStream { .. }
        | UpstreamError::CaseMismatch { .. }
        | UpstreamError::SubnetMismatch { .. }
        | UpstreamError::Referral { .. }
        | UpstreamError::Unwalkable { .. }
        | UpstreamError::EdnsRefused { .. }
        | UpstreamError::Bounded { replied: true, .. } => Outcome::Unusable,
        _ => Outcome::Failed,
    }
}

/// Whether an exchange is a step of the path: a query left, a reply came, or the server cost the
/// exchange its wait before any query could leave. A stream or an encrypted transport counts a
/// query as sent once the connection is up, so a connect that timed out, a handshake that failed
/// and a refused certificate sent nothing and still spent the time of the client. The health of the
/// upstream counts each of them too. A shortage of this machine sends nothing and waits for
/// nothing, so it is no step: no socket, a busy connection, a key known to be down, the bound of
/// queries before the first one, and a socket error before anything left.
pub(crate) fn is_step(exchange: &Exchange) -> bool {
    exchange.used.total() > 0
        || exchange.replied
        || matches!(
            exchange.reply,
            Err(UpstreamError::TimedOut { .. }
                | UpstreamError::Handshake { .. }
                | UpstreamError::Certificate { .. }
                | UpstreamError::ConnectionLost { .. }
                | UpstreamError::Protocol { .. }
                | UpstreamError::Http { .. })
        )
}

/// The transport that carried the last query of an exchange over `protocol`. A truncated
/// datagram sends the question again over TCP inside the same exchange, so where a query left over
/// TCP, the step names TCP, and its `queries` says that a datagram came first. A stream whose query
/// never left keeps the datagram's transport.
pub(crate) fn carried_by(
    protocol: crate::UpstreamProtocol,
    used: crate::allowance::Used,
) -> crate::UpstreamProtocol {
    match protocol {
        crate::UpstreamProtocol::Udp if used.on(crate::UpstreamProtocol::Tcp) > 0 => {
            crate::UpstreamProtocol::Tcp
        }
        other => other,
    }
}

/// Record the step of one exchange with `server` over `protocol`, where [`is_step`] says it is one,
/// with the transport that carried its last query ([`carried_by`]).
fn record(
    path: &mut Path,
    exchange: &Exchange,
    (server, protocol): (SocketAddr, crate::UpstreamProtocol),
    question: &dns_proto::Question<'_>,
    elapsed: Duration,
    purpose: Purpose,
) {
    if !is_step(exchange) {
        return;
    }
    path.record(|| Step {
        server,
        protocol: carried_by(protocol, exchange.used),
        zone: None,
        name: question.name.clone().into_owned(),
        qtype: question.qtype,
        outcome: outcome_of(&exchange.reply),
        queries: exchange.queries,
        elapsed,
        purpose,
    });
}

/// What a probe that the caller's `until` cut short does with its claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    /// It keeps them for their lease, as one cut by its own deadline does: a later half of a
    /// client question.
    Keeps,
    /// It gives them back, as a probe cancelled at that instant did: the lookup of a walk through
    /// the forwarders, which ended at its deadline from outside before it passed `until` in. So the
    /// next resolution probes the forwarder again. Found by review.
    GivesBack,
}

/// The claims of one probe, given back where it is dropped before it was kept: a probe that was
/// cancelled, or that could not be sent (R-UF2-001).
struct Claimed<'a> {
    health: &'a UpstreamHealth,
    probe: Probe,
    kept: bool,
}

impl<'a> Claimed<'a> {
    fn new(health: &'a UpstreamHealth, probe: Probe) -> Self {
        Self {
            health,
            probe,
            kept: false,
        }
    }

    /// Keep the claims: the probe was sent. Answers the health, to settle the rest in.
    fn keep(mut self) -> &'a UpstreamHealth {
        self.kept = true;
        self.health
    }
}

impl Drop for Claimed<'_> {
    fn drop(&mut self) {
        if !self.kept {
            self.health.release(self.probe);
        }
    }
}

/// Resolves a question by asking upstreams until one answers.
#[derive(Debug, Clone, Default)]
pub struct Resolution {
    client: UpstreamClient,
    policy: RetryPolicy,
}

impl Resolution {
    pub fn new(client: UpstreamClient, policy: RetryPolicy) -> Self {
        Self { client, policy }
    }

    /// The client that sends the attempts.
    pub fn client(&self) -> &UpstreamClient {
        &self.client
    }

    /// The same, asking a server that refused the OPT record without one for five minutes,
    /// reading and writing `marks` ([`UpstreamClient::with_edns_marks`]).
    #[must_use]
    pub fn with_edns_marks(mut self, marks: std::sync::Arc<crate::EdnsMarks>) -> Self {
        self.client = self.client.with_edns_marks(marks);
        self
    }

    /// The same, setting DO and CD on every query where `on` says this server validates
    /// ([`UpstreamClient::with_dnssec`]).
    #[must_use]
    pub fn with_dnssec(mut self, on: bool) -> Self {
        self.client = self.client.with_dnssec(on);
        self
    }

    /// How many attempts one resolution over `upstreams` upstreams makes at most: one per
    /// upstream, and the retry count plus one where that is more. Each attempt is one exchange.
    pub(crate) fn attempts(&self, upstreams: usize) -> usize {
        (self.policy.max_retries + 1).max(upstreams)
    }

    /// How long one attempt waits before this gives up on it.
    ///
    /// Read by a caller that keeps latency measurements across a configuration
    /// change. An attempt that timed out is sampled as the timeout itself, so
    /// measurements taken under one timeout say something different from
    /// measurements taken under another (`07-hot-reload.md`).
    pub const fn upstream_timeout(&self) -> Duration {
        self.client.timeout()
    }

    /// The whole resolution, across every attempt. The recursive mode gives a walk the same
    /// deadline, so `resolution_deadline_ms` bounds both modes alike.
    pub const fn deadline(&self) -> Duration {
        self.policy.deadline
    }

    /// What is left of the deadline, or `None` when it is spent.
    ///
    /// One place, called twice: once before waiting out a backoff and once
    /// before an attempt. A second copy of this arithmetic is how a deadline
    /// quietly stops being enforced.
    ///
    /// `until` is an upper bound of the caller's: a resolution that answers a later part of a client
    /// question ends at the deadline of that question at the latest (ADR-179).
    fn remaining(&self, started: Instant, until: Option<Instant>) -> Option<Duration> {
        let mut left = self.policy.deadline.checked_sub(started.elapsed())?;
        if let Some(until) = until {
            left = left.min(until.checked_duration_since(Instant::now())?);
        }
        (!left.is_zero()).then_some(left)
    }

    /// Ask until one upstream answers, the deadline is spent, or the retries
    /// run out.
    ///
    /// `upstreams` is tried in the order given. Phase 02's
    /// `05-latency-based-selection.md` decides that order; here it is whatever
    /// the caller passed.
    ///
    /// The error returned is the **last** one, which is the most recent thing
    /// that went wrong. Every attempt is counted, so the ones that are not
    /// returned are still visible.
    ///
    /// A reply carrying a failure code is not an answer, so it does not
    /// stop the loop. It is kept, and returned only when nobody does better.
    /// Passing the upstream's own code on beats synthesizing SERVFAIL over it,
    /// because REFUSED and SERVFAIL tell an operator different things.
    pub async fn resolve(
        &self,
        request: &Request<'_>,
        upstreams: &[Upstream],
        health: &UpstreamHealth,
    ) -> Result<Message<'static>, UpstreamError> {
        self.resolve_traced(request, upstreams, health, &mut Path::off())
            .await
    }

    /// [`Resolution::resolve`], recording each exchange in `path`: each attempt that sent a query,
    /// a failure that every upstream caused included, and the server's own probe of an upstream at
    /// rest, with the purpose `probe` (`10-web-console/06-query-log.md`, "The path of an answer").
    pub async fn resolve_traced(
        &self,
        request: &Request<'_>,
        upstreams: &[Upstream],
        health: &UpstreamHealth,
        path: &mut Path,
    ) -> Result<Message<'static>, UpstreamError> {
        self.resolve_within(request, upstreams, health, None, None, path)
            .await
    }

    /// The same, ending at `until` at the latest, where that comes before the deadline. An attempt
    /// that `until` cuts short ends as any attempt that its deadline cuts short does, with its
    /// error and its sample (ADR-179). Each exchange is recorded in `path`, as
    /// [`Resolution::resolve_traced`] records it.
    pub async fn resolve_before(
        &self,
        request: &Request<'_>,
        upstreams: &[Upstream],
        health: &UpstreamHealth,
        until: Instant,
        path: &mut Path,
    ) -> Result<Message<'static>, UpstreamError> {
        self.resolve_within(
            request,
            upstreams,
            health,
            None,
            Some((until, Cut::Keeps)),
            path,
        )
        .await
    }

    /// The same, counting each query in `budget` before it leaves, where there is one. The walk asks
    /// a stub's forwarders through this, with its own budget, so the forwarders spend from the
    /// bound of the walk query by query, and a lookup the deadline cut short leaves counted what it
    /// sent. Charging the most they could cost left a walk with nothing for the server after them,
    /// and charging what they cost after the fact charged nothing for a lookup cut short. Both found
    /// by review. It ends at `until` at the latest, as [`Resolution::resolve_before`] does, so the
    /// attempt in flight there ends with its error and keeps its step: the walk passes the deadline
    /// of its lookup rather than cutting the resolution from outside. A probe that `until` cuts short
    /// gives its claims back, as one cancelled there did. Each exchange is recorded in `path`, as
    /// [`Resolution::resolve_traced`] records it.
    pub async fn resolve_spending(
        &self,
        request: &Request<'_>,
        upstreams: &[Upstream],
        health: &UpstreamHealth,
        budget: Option<&Budget>,
        until: Instant,
        path: &mut Path,
    ) -> Result<Message<'static>, UpstreamError> {
        self.resolve_within(
            request,
            upstreams,
            health,
            budget,
            Some((until, Cut::GivesBack)),
            path,
        )
        .await
    }

    /// Send the server's own probe, `. NS`, to the upstream `claimed` holds, and settle its rest by
    /// what came back (`05-latency-based-selection.md`).
    ///
    /// The question is the server's, so no client chooses it. It goes over the route's transport,
    /// with the route's EDNS and DNSSEC bits, within what is left of the deadline. A reply of any
    /// kind ends the rest or the suspicion. Silence for a whole timeout starts a rest or lengthens
    /// one, and silence for less settles nothing, so the claim runs out and the next resolution
    /// asks again (R-UFA-002). It spends from `budget` where there is one, as any query of the
    /// resolution does.
    ///
    /// A probe that could not be sent, because the budget, the sockets or the deadline of this
    /// resolution kept it back, gives its claims back and answers why. That is this machine's
    /// cause, and the question says so rather than `resting`. A probe that is cancelled gives its
    /// claims back too (R-UF2-001), and so does one that `until` cut short where `cut` says so.
    ///
    /// A probe that sent something is a step of `path`, with the purpose `probe`: it costs the
    /// client its time and counts in the budget.
    async fn probe(
        &self,
        claimed: Claimed<'_>,
        upstreams: &[Upstream],
        budget: Option<&Budget>,
        (started, until, cut): (Instant, Option<Instant>, Cut),
        path: &mut Path,
    ) -> Result<(), UpstreamError> {
        let probe = claimed.probe;
        let (upstream, address) = upstreams
            .get(probe.upstream)
            .and_then(|upstream| Some((upstream, upstream.addresses().first()?)))
            .ok_or(UpstreamError::NoAddresses)?;
        let left = self
            .remaining(started, until)
            .ok_or(UpstreamError::DeadlineSpent {
                deadline: self.policy.deadline,
            })?;
        let full = left >= self.client.timeout();
        let deadline = Instant::now() + left.min(self.client.timeout());
        let question = Request::new(dns_proto::Question {
            name: dns_proto::Name::root(),
            qtype: dns_proto::RecordType::NS,
            qclass: dns_proto::Class::IN,
        });
        let sends = match budget {
            Some(budget) => Sends::within(Allowance::FULL).spending(budget),
            None => Sends::within(Allowance::FULL),
        };
        let probe_started = std::time::Instant::now();
        let outcome = self
            .client
            .resolve_within(&question, upstream, deadline, &sends)
            .await;
        record(
            path,
            &outcome,
            (address.socket(), upstream.protocol()),
            &question.question,
            probe_started.elapsed(),
            Purpose::Probe,
        );
        let heard = match (heard_from(&outcome, full), outcome.reply) {
            (Some(Heard::Silence(None)), _) => Heard::Silence(Some(probe)),
            (Some(heard), _) => heard,
            // Nothing left this machine, so the upstream was not asked.
            (None, Err(error)) if outcome.used.total() == 0 => return Err(error),
            // Cut short by `until` where the caller cancelled the probe at that instant before: the
            // claim goes back on drop, so the next resolution probes again.
            (None, _)
                if cut == Cut::GivesBack && until.is_some_and(|until| Instant::now() >= until) =>
            {
                return Ok(());
            }
            // Sent, and cut short or failed in a way that says nothing of the upstream. The claim
            // holds for its lease, so a dead upstream is not probed on every question.
            (None, _) => {
                claimed.keep();
                return Ok(());
            }
        };
        let health = claimed.keep();
        health.heard(
            probe.upstream,
            address.socket(),
            upstream.protocol().label(),
            heard,
            Instant::now(),
        );
        Ok(())
    }

    /// [`Resolution::resolve_spending`], ending at `until` at the latest where there is one, and
    /// recording each exchange in `path`. Its [`Cut`] says what a probe that `until` cut short does
    /// with its claims.
    async fn resolve_within(
        &self,
        request: &Request<'_>,
        upstreams: &[Upstream],
        health: &UpstreamHealth,
        budget: Option<&Budget>,
        until: Option<(Instant, Cut)>,
        path: &mut Path,
    ) -> Result<Message<'static>, UpstreamError> {
        let (until, cut) = match until {
            Some((until, cut)) => (Some(until), cut),
            None => (None, Cut::Keeps),
        };
        if upstreams.is_empty() {
            return Err(UpstreamError::NoAddresses);
        }

        let started = Instant::now();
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
        let Some(mut order) = health.order(upstreams, started, Some(self.client.timeout())) else {
            return Err(UpstreamError::Resting);
        };
        // A suspect upstream, or one whose rest is over, gets the server's own probe first, and the
        // order is read again after it, with no second claim. A client question never settles a
        // rest, so no client chooses which upstream rests (R-UFA-001). A probe that could not be
        // sent gave its claims back, and where the route is at rest its cause is the answer: the
        // budget, the sockets or the deadline of this machine, not `resting` (R-UF2-001).
        if let Some(probe) = order.probe.take() {
            let sent = self
                .probe(
                    Claimed::new(health, probe),
                    upstreams,
                    budget,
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
        let mut last = None;
        // The best of the failure replies seen so far, kept so a run where
        // every upstream fails still answers with a real response code.
        let mut rejected: Option<Message<'static>> = None;
        // Addresses that answered FORMERR or NOTIMP in this resolution, and
        // what each address has left. At most one entry per attempt, so
        // both are a handful of addresses and a scan beats a hash.
        let mut edns_blind: Vec<SocketAddr> = Vec::new();
        let mut allowances: Vec<(SocketAddr, Allowance)> = Vec::new();
        // Addresses that sent an answer whose alias chain cannot be walked, and the first such
        // failure. Such an address is not asked again in this resolution: the next reply is the same
        // zone, read the same way. The failure is what the resolution says where nobody answered and
        // no upstream sent a failure code, whatever failed after it, so the client learns why. Found
        // by review.
        let mut unwalkable: Vec<SocketAddr> = Vec::new();
        let mut unwalked: Option<UpstreamError> = None;
        // Doubling carried forward, so no shift can overflow however large the
        // retry count is set.
        let mut backoff = self.policy.backoff;
        // Where the next attempt goes instead of the turn order, with the turn of its address,
        // after a connect found no socket left (`08-encrypted-transports/04-encrypted-forwarders.md`).
        let mut moved: Option<usize> = None;

        // At least one attempt per upstream, whatever the retry count says. A
        // list of four upstreams and a count of two would otherwise leave the
        // fourth untried, and the caller would cache a failure that suppresses
        // the upstream that could have answered. The deadline still bounds the
        // wall time, and the allowance of each address still bounds what
        // any one server receives.
        let attempts = self.attempts(upstreams.len());
        // Where the next attempt stands in the order, counted on past its end so the turns of the
        // addresses follow it. A move to an open connection puts it there, and the attempts after
        // the move go on from it. They started again from the number of the attempt, which asked
        // the moved-to upstream twice and skipped the next one (R-UF-002).
        let mut cursor = 0usize;
        // Whether an attempt sent anything, for the error where none could.
        let mut asked = false;

        for attempt in 0..attempts {
            // A retry goes somewhere else. Asking the address that just failed
            // to answer usually fails again, and it is the one upstream we have
            // evidence against. The address rotates as well as the upstream:
            // one operator's primary and secondary are separate machines, so
            // retrying an upstream without moving to its other address asks the
            // dead machine again.
            let moving = moved.is_some();
            let place = moved.take().unwrap_or(cursor);
            cursor = place + 1;
            let at = place % ordered;
            let turn = place / ordered;
            let chosen = order.upstreams.get(at).copied().unwrap_or(0);
            let upstream = &upstreams[chosen];
            // Which of this upstream's addresses the rotation lands on, so the
            // measurement goes against the machine that was actually asked.
            let address = turn % upstream.addresses().len().max(1);
            let rotated = upstream.rotated(turn);
            let target = rotated.addresses()[0].socket();

            // An address that sent an answer whose alias chain cannot be walked is not asked again,
            // and the turn that comes back to it sends nothing. So it waits for no backoff and
            // counts no retry. The first version skipped it after both, which spent the deadline
            // and counted retries that never went out. Found by review.
            if unwalkable.contains(&target) {
                continue;
            }

            // A move to an open connection waits for no backoff: the last attempt asked nobody.
            if attempt > 0 && !moving {
                let Some(left) = self.remaining(started, until) else {
                    break;
                };
                // Never past what is left. A backoff that outlasts the deadline
                // is a wait with no attempt after it.
                tokio::time::sleep(backoff.min(left)).await;
                backoff = backoff.saturating_mul(2);
            }

            // The attempt gets the smaller of its own timeout and what is left
            // of the whole deadline, so a slow first attempt shortens the
            // second rather than overrunning the budget.
            let Some(left) = self.remaining(started, until) else {
                break;
            };
            // The rests again, before each send. Where every upstream of the route rests by now, a
            // probe that another resolution sent heard nothing, and no question may go to a route at
            // rest but its probe. The order was read before that (R-UF-001).
            if health.every_upstream_rests(upstreams, Instant::now()) {
                break;
            }
            asked = true;
            let deadline = Instant::now() + left.min(self.client.timeout());
            // Whether this attempt may wait its whole timeout. Only such an attempt can say that
            // nothing came back: one the deadline cuts short says nothing of a server that answers
            // in a second, reached as a second attempt with 900 milliseconds left.
            let full = left >= self.client.timeout();

            // Counted here rather than before the wait, so a backoff that
            // consumed the budget does not record a retry that never happened.
            if attempt > 0 {
                counter!(UPSTREAM_RETRIES).increment(1);
            }

            // An address with nothing left over the transport of this upstream is skipped rather
            // than asked again. The rotation can come back to it, and RFC 9520 section 3.1 counts
            // queries to one server over one transport, not attempts by us.
            let protocol = rotated.protocol();
            let allowance = allowances
                .iter()
                .find(|(address, _)| *address == target)
                .map_or(Allowance::FULL, |(_, allowance)| *allowance);
            if allowance.left(protocol) == 0 {
                BoundStep::Initial.refused();
                continue;
            }

            // An address that already rejected our OPT record is asked without
            // one. The client would otherwise spend the fallback query on it
            // again, which is a transmission that has already bought its answer.
            let blind =
                !self.client.edns_required(request, protocol) && edns_blind.contains(&target);
            let attempt_started = std::time::Instant::now();
            // The attempt sends no query past what the address has left, the stream after a
            // truncated datagram, the retry without an OPT record and the resend after a lost
            // connection included.
            let sends = match budget {
                Some(budget) => Sends::within(allowance).spending(budget),
                None => Sends::within(allowance),
            };
            let outcome = if blind {
                self.client
                    .clone()
                    .without_edns()
                    .resolve_within(request, &rotated, deadline, &sends)
                    .await
            } else {
                // Each attempt draws a new identifier and binds a new socket,
                // so an attacker who guessed one does not get a second chance.
                self.client
                    .resolve_within(request, &rotated, deadline, &sends)
                    .await
            };
            // The step of this attempt, at the address and over the transport it went to. A failure
            // that every upstream caused has its steps too.
            record(
                path,
                &outcome,
                (target, protocol),
                &request.question,
                attempt_started.elapsed(),
                Purpose::Answer,
            );

            // What that attempt left the address, from what the exchange sent over each transport
            // rather than this guessing from the reply. A stream after a truncated datagram and a
            // retry without an OPT record are both queries this client sent, and reading the reply
            // alone missed the first of them. Review found that under-count. Nothing is charged
            // that did not leave. An over-charge for a refusal of the OPT record spent a datagram
            // that no attempt sent, and a third attempt that would have answered was not made.
            // Found by review.
            let after = allowance.after(outcome.used);
            match allowances
                .iter_mut()
                .find(|(address, _)| *address == target)
            {
                Some((_, allowance)) => *allowance = after,
                None => allowances.push((target, after)),
            }

            // What that attempt cost, measured around the whole of it: the
            // EDNS retry and the stream fallback are part of what an answer
            // from this upstream takes. A timeout is a sample at the timeout
            // value, because an upstream that never answers must look slow
            // rather than look like one with no history. A reply that failed
            // the RFC 5452 checks is not a sample and never reaches here.
            let target = rotated.addresses()[0].socket();
            match &outcome.reply {
                // A reply carrying a failure code is the upstream saying it cannot
                // answer, so it is sampled the way a timeout is: at the timeout value
                // rather than at the clock. An upstream that refuses in a millisecond
                // otherwise holds the best measurement on the table and takes the
                // first attempt of every resolution, ahead of one that answers in
                // twenty. The explore share is what gives it another chance, and the
                // ordinary share is what it has to earn back. Found by review.
                Ok(reply) if is_failure_code(reply.rcode()) => health.record_unanswered(
                    chosen,
                    address,
                    target,
                    rotated.protocol().label(),
                    self.client.timeout(),
                ),
                Ok(_) => health.record(
                    chosen,
                    address,
                    target,
                    rotated.protocol().label(),
                    attempt_started.elapsed(),
                ),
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
                ) => health.record_unanswered(
                    chosen,
                    address,
                    target,
                    rotated.protocol().label(),
                    self.client.timeout(),
                ),
                // A socket error after a query left is the network saying the server is not there,
                // such as an ICMP port unreachable on the connected datagram socket (RFC 9520
                // section 2.3). It sinks the upstream as a timeout does. Without it, a router whose
                // DNS port closed kept its last average and took the first attempt of every
                // resolution. A socket error before anything left, such as a bind that failed, is
                // this machine's own and records nothing. Found by review of the plan.
                Err(UpstreamError::Socket { .. }) if outcome.used.total() > 0 => health
                    .record_unanswered(
                        chosen,
                        address,
                        target,
                        rotated.protocol().label(),
                        self.client.timeout(),
                    ),
                // Everything else says nothing about how fast this upstream is.
                Err(_) => {}
            }

            // What the attempt says about whether the upstream is there, for its rest.
            if let Some(heard) = heard_from(&outcome, full) {
                health.heard(chosen, target, protocol.label(), heard, Instant::now());
            }

            match outcome.reply {
                // A failure code is the upstream saying it could not answer, so
                // the next one gets the question. Without this, one resolver
                // returning SERVFAIL hides a second that works.
                Ok(reply) if is_failure_code(reply.rcode()) => {
                    counter!(UPSTREAM_REJECTIONS, "rcode" => reply.rcode().to_string())
                        .increment(1);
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
                        && !self.client.edns_required(request, protocol)
                    {
                        edns_blind.push(target);
                    }
                    rejected = Some(reply);
                }
                Ok(answer) => return Ok(answer),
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
                    let next = (1..ordered).map(|step| place + step).find(|next| {
                        order.upstreams.get(next % ordered).is_some_and(|&index| {
                            self.client
                                .is_connected(&upstreams[index].rotated(next / ordered))
                        })
                    });
                    match next {
                        Some(next) => {
                            moved = Some(next);
                            last = Some(error);
                        }
                        None => return Err(error),
                    }
                }
                // The bound of the resolution of a caller, the walk of a stub, has no query left.
                // No other upstream can relieve that, so the resolution ends.
                Err(
                    error @ UpstreamError::Bounded {
                        ceiling: Ceiling::Resolution,
                        ..
                    },
                ) => return Err(error),
                Err(error @ UpstreamError::Unwalkable { .. }) => {
                    unwalkable.push(target);
                    unwalked.get_or_insert(error);
                }
                Err(error) => last = Some(error),
            }
        }

        // Everybody failed, but somebody said so in a real response. That code
        // is more truthful than an error we invent, and it carries the reply's
        // authority section and its extended error, if it has one.
        //
        // It wins over every error, a referral included. So where one upstream
        // answered SERVFAIL and another sent a referral, the client gets the
        // SERVFAIL, and the referral shows only in the attempt's own failure
        // counter. The referral is the outcome only where no upstream sent a
        // failure code.
        if let Some(reply) = rejected {
            return Ok(reply);
        }

        // No attempt ran, so the deadline was already spent when we started, or the route came to
        // rest before the first send. Reporting `NoAddresses` here would name the wrong cause.
        if !asked && self.remaining(started, until).is_some() {
            return Err(UpstreamError::Resting);
        }
        Err(unwalked.or(last).unwrap_or(UpstreamError::DeadlineSpent {
            deadline: self.policy.deadline,
        }))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use super::*;
    use dns_proto::{Class, Name, Question, RData, Rcode, Record, RecordType, Ttl};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UdpSocket;

    /// What a test upstream does with a query.
    #[derive(Clone, Copy)]
    enum Reply {
        /// Answer NOERROR with this address.
        Address([u8; 4]),
        /// The same, after a wait, so a test can make one upstream slower than
        /// another without either of them failing.
        Slow { address: [u8; 4], delay: Duration },
        /// Answer with this response code and nothing else.
        Code(Rcode),
        /// Say nothing, so the attempt times out.
        Silence,
        /// Answer NOERROR with an alias chain that cannot be walked, of this shape.
        Broken(Broken),
        /// The same shape under another response code, one that is not a failure code.
        Coded(Rcode, Broken),
        /// Say nothing to a question for a name under `blackhole.`, and answer this address to any
        /// other: an upstream in front of a zone whose servers drop queries.
        SilentUnderBlackhole([u8; 4]),
    }

    /// The shapes of an answer whose alias chain cannot be walked, each with its readable twin.
    #[derive(Clone, Copy, Debug)]
    enum Broken {
        /// The asked name is an alias and owns an address too.
        Crowded,
        /// The asked name has two aliases with two targets.
        Forked,
        /// Seventeen links.
        Long,
        /// The readable twin of each: one alias and the address at its target.
        Readable,
    }

    impl Broken {
        fn records(self, name: &Name<'_>) -> Vec<Record<'static>> {
            let owned = name.clone().into_owned();
            let at = |owner: &Name<'static>, rdata: RData<'static>| {
                Record::new(owner.clone(), Class::IN, Ttl::new(300).unwrap(), rdata)
            };
            let host = |n: usize| Name::from_text(&format!("h{n}.test")).unwrap();
            let address = RData::A([192, 0, 2, 9].into());
            match self {
                Self::Crowded => vec![
                    at(&owned, RData::Cname(host(1))),
                    at(&owned, address.clone()),
                    at(&host(1), address),
                ],
                Self::Forked => vec![
                    at(&owned, RData::Cname(host(1))),
                    at(&owned, RData::Cname(host(2))),
                    at(&host(1), address),
                ],
                Self::Long => {
                    let mut records = vec![at(&owned, RData::Cname(host(1)))];
                    records.extend((1..=16).map(|n| at(&host(n), RData::Cname(host(n + 1)))));
                    records.push(at(&host(17), address));
                    records
                }
                Self::Readable => vec![at(&owned, RData::Cname(host(1))), at(&host(1), address)],
            }
        }
    }

    /// An upstream that answers, or does not, and counts what it was asked.
    struct Counting {
        // The address is read by tests that build a multi-address upstream.
        address: SocketAddr,
        asked: Arc<AtomicUsize>,
        /// The questions of type NS, which is the server's own probe in these tests.
        probed: Arc<AtomicUsize>,
    }

    impl Counting {
        async fn bind(answer: Reply) -> Self {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = socket.local_addr().unwrap();
            let asked = Arc::new(AtomicUsize::new(0));
            let probed = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&asked);
            let probes = Arc::clone(&probed);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                loop {
                    let Ok((len, from)) = socket.recv_from(&mut buffer).await else {
                        return;
                    };
                    counter.fetch_add(1, Ordering::Relaxed);
                    let query = Message::parse(&buffer[..len]).unwrap();
                    if query.questions[0].qtype == RecordType::NS {
                        probes.fetch_add(1, Ordering::Relaxed);
                    }
                    let mut reply = Message::response_to(&query, 1232).into_owned();
                    if let Reply::Slow { delay, .. } = answer {
                        tokio::time::sleep(delay).await;
                    }
                    let blackholed = query.questions[0].name.to_string().ends_with("blackhole.");
                    match answer {
                        Reply::Silence => continue,
                        Reply::SilentUnderBlackhole(_) if blackholed => continue,
                        Reply::Code(code) => reply.set_rcode(code),
                        Reply::Broken(shape) => {
                            reply.set_rcode(Rcode::NOERROR);
                            reply.answers = shape.records(&query.questions[0].name);
                        }
                        Reply::Coded(code, shape) => {
                            reply.set_rcode(code);
                            reply.answers = shape.records(&query.questions[0].name);
                        }
                        Reply::Address(address)
                        | Reply::Slow { address, .. }
                        | Reply::SilentUnderBlackhole(address) => {
                            reply.set_rcode(Rcode::NOERROR);
                            reply.answers.push(Record::new(
                                query.questions[0].name.clone().into_owned(),
                                Class::IN,
                                Ttl::new(300).unwrap(),
                                RData::A(address.into()),
                            ));
                        }
                    }
                    let mut out = Vec::new();
                    reply.write(&mut out).unwrap();
                    let _ = socket.send_to(&out, from).await;
                }
            });
            Self {
                address,
                asked,
                probed,
            }
        }

        fn probed(&self) -> usize {
            self.probed.load(Ordering::Relaxed)
        }

        fn upstream(&self) -> Upstream {
            Upstream::udp([self.address])
        }

        fn asked(&self) -> usize {
            self.asked.load(Ordering::Relaxed)
        }
    }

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

    /// Health with no samples, which is the state every test below assumes:
    /// an upstream nobody has measured is tried in the order given.
    fn health() -> UpstreamHealth {
        UpstreamHealth::new(&[])
    }

    fn quick() -> Resolution {
        Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(60)),
            RetryPolicy {
                deadline: Duration::from_millis(500),
                max_retries: 2,
                backoff: Duration::from_millis(10),
            },
        )
    }

    /// A resolution given an upper bound ends there, before its own deadline, with the error of
    /// an attempt that timed out and a sample of the upstream, and one with a bound past its own
    /// deadline ends at that deadline (ADR-179).
    #[tokio::test]
    async fn a_bound_before_the_deadline_ends_the_resolution() {
        let silent = Counting::bind(Reply::Silence).await;
        let measured = UpstreamHealth::new(&[silent.upstream()]);
        let slow = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_secs(5)),
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 0,
                backoff: Duration::from_millis(10),
            },
        );
        let started = Instant::now();
        let ended = slow
            .resolve_before(
                &Request::new(question()),
                &[silent.upstream()],
                &measured,
                started + Duration::from_millis(100),
                &mut Path::off(),
            )
            .await;
        assert!(
            matches!(ended, Err(UpstreamError::TimedOut { .. })),
            "{ended:?}"
        );
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(90), "ended early: {took:?}");
        assert!(took < Duration::from_secs(1), "the bound held: {took:?}");
        assert!(measured.smoothed(0).is_some(), "no sample");
        assert_eq!(silent.asked(), 1);
        // A bound past the deadline leaves the deadline in charge: the attempt ends at it, with
        // its error and its sample, and not at the bound.
        let short = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_secs(5)),
            RetryPolicy {
                deadline: Duration::from_millis(300),
                max_retries: 0,
                backoff: Duration::from_millis(10),
            },
        );
        let fresh = UpstreamHealth::new(&[silent.upstream()]);
        let started = Instant::now();
        let late = short
            .resolve_before(
                &Request::new(question()),
                &[silent.upstream()],
                &fresh,
                started + Duration::from_secs(30),
                &mut Path::off(),
            )
            .await;
        let took = started.elapsed();
        assert!(
            matches!(late, Err(UpstreamError::TimedOut { .. })),
            "{late:?}"
        );
        assert!(took >= Duration::from_millis(250), "ended early: {took:?}");
        assert!(took < Duration::from_secs(1), "the deadline held: {took:?}");
        assert!(fresh.smoothed(0).is_some(), "no sample");
    }

    /// An upstream whose answer cannot be walked is a failed reply, and the next upstream answers.
    /// The broken one is asked once, though the retries would come back to it: its next reply is the
    /// same. Each shape, against its readable twin, which answers. Found by review.
    #[tokio::test]
    async fn an_answer_that_cannot_be_walked_asks_the_next_upstream() {
        for shape in [Broken::Crowded, Broken::Forked, Broken::Long] {
            let broken = Counting::bind(Reply::Broken(shape)).await;
            let good = Counting::bind(Reply::Address([2, 2, 2, 2])).await;
            let measured = UpstreamHealth::new(&[broken.upstream(), good.upstream()]);
            let answer = quick()
                .resolve(
                    &Request::new(question()),
                    &[broken.upstream(), good.upstream()],
                    &measured,
                )
                .await
                .unwrap();
            assert_eq!(
                answer.answers[0].rdata,
                RData::A([2, 2, 2, 2].into()),
                "{shape:?}"
            );
            assert_eq!((broken.asked(), good.asked()), (1, 1), "{shape:?}");
            assert!(
                measured.smoothed(0).is_some(),
                "{shape:?}: no sample for the broken one"
            );

            let twin = Counting::bind(Reply::Broken(Broken::Readable)).await;
            let answer = quick()
                .resolve(&Request::new(question()), &[twin.upstream()], &health())
                .await
                .unwrap();
            assert_eq!(answer.answers.len(), 2, "the twin of {shape:?}");
        }
    }

    /// Where no upstream gives a clean answer, the resolution says why: the broken answer, whatever
    /// failed after it. A failure code from another upstream is still what the client gets, because
    /// it is a reply. Found by review.
    #[tokio::test]
    async fn the_broken_answer_is_the_failure_where_nobody_answered() {
        let broken = Counting::bind(Reply::Broken(Broken::Crowded)).await;
        let error = quick()
            .resolve(&Request::new(question()), &[broken.upstream()], &health())
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                UpstreamError::Unwalkable {
                    fault: crate::Unreadable::Crowded,
                    ..
                }
            ),
            "{error}"
        );
        assert_eq!((error.label(), broken.asked()), ("unwalkable", 1));

        let broken = Counting::bind(Reply::Broken(Broken::Forked)).await;
        let silent = Counting::bind(Reply::Silence).await;
        let error = quick()
            .resolve(
                &Request::new(question()),
                &[broken.upstream(), silent.upstream()],
                &health(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.label(), "unwalkable", "{error}");

        let broken = Counting::bind(Reply::Broken(Broken::Long)).await;
        let failing = Counting::bind(Reply::Code(Rcode::SERVFAIL)).await;
        let answer = quick()
            .resolve(
                &Request::new(question()),
                &[broken.upstream(), failing.upstream()],
                &health(),
            )
            .await
            .unwrap();
        assert_eq!(answer.rcode(), Rcode::SERVFAIL);
    }

    /// Every response code that is not a failure code is read, YXDOMAIN among them: its records
    /// go to the validation and the client as an answer does. A crowded YXDOMAIN asks the next
    /// upstream, whose clean answer wins, and one alone ends the resolution as a broken answer. The
    /// readable twin under the same code is the answer. The first version read NOERROR and NXDOMAIN
    /// alone. Found by review.
    #[tokio::test]
    async fn an_answer_under_any_code_but_a_failure_is_walked() {
        let broken = Counting::bind(Reply::Coded(Rcode::YXDOMAIN, Broken::Crowded)).await;
        let good = Counting::bind(Reply::Address([2, 2, 2, 2])).await;
        let answer = quick()
            .resolve(
                &Request::new(question()),
                &[broken.upstream(), good.upstream()],
                &health(),
            )
            .await
            .unwrap();
        assert_eq!(
            (answer.rcode(), &answer.answers[0].rdata),
            (Rcode::NOERROR, &RData::A([2, 2, 2, 2].into()))
        );
        assert_eq!((broken.asked(), good.asked()), (1, 1));

        let broken = Counting::bind(Reply::Coded(Rcode::YXDOMAIN, Broken::Crowded)).await;
        let error = quick()
            .resolve(&Request::new(question()), &[broken.upstream()], &health())
            .await
            .unwrap_err();
        assert_eq!(error.label(), "unwalkable", "{error}");

        let twin = Counting::bind(Reply::Coded(Rcode::YXDOMAIN, Broken::Readable)).await;
        let answer = quick()
            .resolve(&Request::new(question()), &[twin.upstream()], &health())
            .await
            .unwrap();
        assert_eq!((answer.rcode(), answer.answers.len()), (Rcode::YXDOMAIN, 2));
    }

    /// The turn that comes back to an address that sent a broken answer sends nothing, so it waits
    /// for no backoff and counts no retry. Here the broken upstream comes first and a silent one
    /// second, with a long backoff: one wait and one retry for the silent upstream, and none for
    /// the third turn, which is the broken one again. The first version waited the doubled backoff
    /// and counted a second retry before it skipped. Found by review.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_skipped_address_waits_for_no_backoff_and_counts_no_retry() {
        let broken = Counting::bind(Reply::Broken(Broken::Crowded)).await;
        let silent = Counting::bind(Reply::Silence).await;
        let backoff = Duration::from_millis(700);
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(60)),
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 2,
                backoff,
            },
        );
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let started = Instant::now();
        let error = metrics::with_local_recorder(&recorder, || {
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(resolution.resolve(
                    &Request::new(question()),
                    &[broken.upstream(), silent.upstream()],
                    &health(),
                ))
            })
        })
        .unwrap_err();
        let took = started.elapsed();
        assert_eq!(error.label(), "unwalkable", "{error}");
        assert_eq!((broken.asked(), silent.asked()), (1, 1));
        // One backoff, and not the doubled one after it.
        assert!(took < backoff * 2, "{took:?}");
        let rendered = handle.render();
        assert!(
            rendered.contains("dns_upstream_retries_total 1\n"),
            "{rendered}"
        );
    }

    #[tokio::test]
    async fn the_first_upstream_answers_and_the_rest_are_untouched() {
        let good = Counting::bind(Reply::Address([1, 1, 1, 1])).await;
        let spare = Counting::bind(Reply::Address([2, 2, 2, 2])).await;

        let answer = quick()
            .resolve(
                &Request::new(question()),
                &[good.upstream(), spare.upstream()],
                &health(),
            )
            .await
            .expect("the first one answered");

        assert_eq!(answer.answers[0].rdata, RData::A([1, 1, 1, 1].into()));
        assert_eq!(good.asked(), 1);
        assert_eq!(
            spare.asked(),
            0,
            "a working upstream must not be retried past"
        );
    }

    /// The point of the retry: a dead upstream costs one timeout, not the
    /// answer.
    #[tokio::test]
    async fn a_retry_goes_to_a_different_upstream() {
        let dead = Counting::bind(Reply::Silence).await;
        let alive = Counting::bind(Reply::Address([2, 2, 2, 2])).await;

        let answer = quick()
            .resolve(
                &Request::new(question()),
                &[dead.upstream(), alive.upstream()],
                &health(),
            )
            .await
            .expect("the second one answered");

        assert_eq!(answer.answers[0].rdata, RData::A([2, 2, 2, 2].into()));
        assert_eq!(dead.asked(), 1, "the dead one is not asked twice in a row");
        assert_eq!(alive.asked(), 1);
    }

    /// The point of measuring: a slow upstream loses traffic to a fast one
    /// without anybody editing a configuration file.
    ///
    /// A share and not all of it. An upstream that receives nothing produces no
    /// samples, and an average that receives no samples never moves, so the
    /// system could never notice it recovering.
    #[tokio::test]
    async fn a_slow_upstream_loses_traffic_to_a_fast_one() {
        let fast = Counting::bind(Reply::Address([1, 1, 1, 1])).await;
        let slow = Counting::bind(Reply::Slow {
            address: [2, 2, 2, 2],
            delay: Duration::from_millis(60),
        })
        .await;
        let upstreams = [fast.upstream(), slow.upstream()];
        let health = UpstreamHealth::new(&upstreams);
        let resolution = quick();

        for _ in 0..100 {
            let _ = resolution
                .resolve(&Request::new(question()), &upstreams, &health)
                .await;
        }

        assert!(
            fast.asked() > slow.asked() * 4,
            "the fast one got {} and the slow one {}",
            fast.asked(),
            slow.asked()
        );
        assert!(
            slow.asked() > 0,
            "the slow one got nothing, so its average can never move again"
        );
    }

    /// An upstream that never answers stops being chosen, without ever having
    /// returned an error. The timeout is the sample.
    #[tokio::test]
    async fn a_silent_upstream_stops_being_chosen() {
        let silent = Counting::bind(Reply::Silence).await;
        let answering = Counting::bind(Reply::Address([3, 3, 3, 3])).await;
        // The silent one first, so its position cannot be what saves it.
        let upstreams = [silent.upstream(), answering.upstream()];
        let health = UpstreamHealth::new(&upstreams);
        let resolution = quick();

        for _ in 0..40 {
            let _ = resolution
                .resolve(&Request::new(question()), &upstreams, &health)
                .await;
        }

        let silence = health.smoothed(0).expect("a timeout is a sample");
        let answers = health.smoothed(1).expect("an answer is a sample");
        assert!(
            silence > answers * 4,
            "silence measured {silence:?} against {answers:?}"
        );
    }

    /// A port that nothing listens on answers a datagram with an ICMP port unreachable, which the
    /// connected socket reports as an error after the query left. That is a sample at the timeout,
    /// as silence is (RFC 9520 section 2.3). A socket that could not even be bound sent nothing,
    /// and records nothing: the fault is this machine's.
    ///
    /// Break: drop the `used.total() > 0` guard, and the bind failure takes a sample. Drop the arm,
    /// and the closed port keeps none.
    #[tokio::test]
    async fn a_refused_port_lowers_the_average_and_a_failed_bind_records_nothing() {
        let closed = {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            socket.local_addr().unwrap()
        };
        let upstreams = [Upstream::udp([closed])];

        let health = UpstreamHealth::new(&upstreams);
        let error = quick()
            .resolve(&Request::new(question()), &upstreams, &health)
            .await
            .expect_err("nothing listens");
        assert_eq!(error.label(), "socket", "got {error}");
        assert_eq!(
            health.smoothed(0),
            Some(Duration::from_millis(60)),
            "a sample at the timeout"
        );

        // Every port excluded, so no socket can be bound and no query leaves.
        let every_port = vec![0..=u16::MAX / 2, u16::MAX / 2 + 1..=u16::MAX];
        let unbindable = Resolution::new(
            UpstreamClient::new()
                .with_timeout(Duration::from_millis(60))
                .with_excluded_ports(every_port.as_slice()),
            RetryPolicy::default(),
        );
        let health = UpstreamHealth::new(&upstreams);
        let error = unbindable
            .resolve(&Request::new(question()), &upstreams, &health)
            .await
            .expect_err("no socket");
        assert_eq!(error.label(), "socket", "got {error}");
        assert_eq!(health.smoothed(0), None, "this machine's own failure");
    }

    /// What an attempt says about whether its upstream is there, read from the exchange: a reply
    /// of any kind is a reply, a whole timeout with nothing heard is silence, and a timeout the
    /// deadline cut short, a socket error and a failed handshake say nothing.
    ///
    /// Break: drop the `full` guard, and the cut timeout reads as silence.
    #[test]
    fn an_attempt_is_silent_only_where_it_heard_nothing_for_a_whole_timeout() {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        let exchange = |reply, replied| Exchange {
            queries: 1,
            used: crate::allowance::Used::one(crate::UpstreamProtocol::Udp),
            reply,
            replied,
        };
        let timed_out = || Err(UpstreamError::TimedOut { address });
        let silence = Some(Heard::Silence(None));

        assert_eq!(heard_from(&exchange(timed_out(), false), true), silence);
        assert_eq!(
            heard_from(&exchange(timed_out(), false), false),
            None,
            "cut short"
        );
        assert_eq!(
            heard_from(&exchange(timed_out(), true), true),
            Some(Heard::Reply),
            "a datagram with TC came first"
        );
        let sending = crate::request::Sending {
            payload_size: 1232,
            edns: true,
            dnssec: false,
            recursion: crate::request::Recursion::Desired,
        };
        let mut servfail =
            Message::response_to(&Request::new(question()).to_query(1, sending), 512).into_owned();
        servfail.set_rcode(Rcode::SERVFAIL);
        assert_eq!(
            heard_from(&exchange(Ok(servfail), true), true),
            Some(Heard::Reply)
        );
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        let socket = Err(UpstreamError::Socket {
            address,
            source: refused,
        });
        assert_eq!(
            heard_from(&exchange(socket, false), true),
            None,
            "maybe forged"
        );
    }

    /// Three attempts in a row that heard nothing for a whole timeout make the upstream suspect; two
    /// do not. Attempts the deadline cut short never do, however many. And no client question rests
    /// it: only the server's own probe can.
    ///
    /// Break: count a timeout as silence whether or not the attempt had its whole timeout, and the
    /// cut upstream is suspect.
    #[tokio::test]
    async fn three_whole_silences_make_a_suspect_and_cut_ones_never_do() {
        let silent = Counting::bind(Reply::Silence).await;
        let upstreams = [silent.upstream()];
        let once = |deadline| {
            Resolution::new(
                UpstreamClient::new().with_timeout(Duration::from_millis(40)),
                RetryPolicy {
                    deadline,
                    max_retries: 0,
                    backoff: Duration::from_millis(1),
                },
            )
        };

        let whole = once(Duration::from_millis(200));
        let health = UpstreamHealth::new(&upstreams);
        for round in 0..3 {
            assert!(!health.suspect(0), "suspect after {round}");
            let _ = whole
                .resolve(&Request::new(question()), &upstreams, &health)
                .await;
        }
        assert!(health.suspect(0), "three whole silences");
        assert!(
            !health.resting(0, Instant::now()),
            "a client question rests nothing"
        );

        let cut = once(Duration::from_millis(20));
        let health = UpstreamHealth::new(&upstreams);
        for _ in 0..5 {
            let _ = cut
                .resolve(&Request::new(question()), &upstreams, &health)
                .await;
        }
        assert!(!health.suspect(0), "cut timeouts say nothing");
    }

    /// Upstream `upstream` of `health` put to rest at `now`: three silences, then the silence of
    /// its probe.
    fn rest_now(health: &UpstreamHealth, upstream: usize, now: Instant) {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        for _ in 0..3 {
            health.heard(upstream, address, "udp", Heard::Silence(None), now);
        }
        let probe = health.claim(upstream, now, Duration::from_secs(1));
        assert!(probe.is_some(), "a suspect is due its probe");
        health.heard(upstream, address, "udp", Heard::Silence(probe), now);
    }

    /// A health for `upstreams` where `upstream` rested and its rest is over, so its probe is due.
    fn rest_over(upstreams: &[Upstream], upstream: usize) -> UpstreamHealth {
        let health = UpstreamHealth::new(upstreams);
        health.put(upstream, crate::rest::Rest::over(1));
        health
    }

    /// An upstream at rest gets no query while another answers, however many resolutions there
    /// are. Break: order every upstream as though none rested, and the first one is asked.
    #[tokio::test]
    async fn a_resting_upstream_is_asked_after_the_others() {
        let first = Counting::bind(Reply::Address([1, 1, 1, 1])).await;
        let second = Counting::bind(Reply::Address([2, 2, 2, 2])).await;
        let upstreams = [first.upstream(), second.upstream()];
        let health = UpstreamHealth::new(&upstreams);
        rest_now(&health, 0, Instant::now());
        // A whole second for each attempt, so a slow machine does not time the second upstream out
        // and send the question on to the first, which this design allows.
        let patient = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_secs(1)),
            RetryPolicy::default(),
        );
        for _ in 0..10 {
            let answer = patient
                .resolve(&Request::new(question()), &upstreams, &health)
                .await
                .unwrap();
            assert_eq!(answer.answers[0].rdata, RData::A([2, 2, 2, 2].into()));
        }
        assert_eq!((first.asked(), second.asked()), (0, 10));
    }

    /// An upstream at rest is still asked where the others failed the question, so a resolution
    /// fails only after every upstream that does not rest was tried, and the one at rest after
    /// them. Break: leave the resting upstreams out of the order, and the client gets SERVFAIL.
    #[tokio::test]
    async fn a_resting_upstream_still_answers_where_the_others_fail() {
        let resting = Counting::bind(Reply::Address([1, 1, 1, 1])).await;
        let failing = Counting::bind(Reply::Code(Rcode::SERVFAIL)).await;
        let upstreams = [resting.upstream(), failing.upstream()];
        let health = UpstreamHealth::new(&upstreams);
        rest_now(&health, 0, Instant::now());
        let answer = quick()
            .resolve(&Request::new(question()), &upstreams, &health)
            .await
            .unwrap();
        assert_eq!(answer.rcode(), Rcode::NOERROR);
        assert_eq!((failing.asked(), resting.asked()), (1, 1));
        assert!(
            !health.resting(0, Instant::now()),
            "its answer ended the rest"
        );
    }

    /// A route whose one upstream rests asks nothing until the rest is over, and fails with
    /// `resting`. At the end of the rest the server's own probe goes first, its answer ends the
    /// rest, and the client's question follows it. Break: let the order give the rotation where
    /// every upstream rests, and drop the check before each send that stands behind it, and the
    /// upstream is asked while it rests.
    #[tokio::test]
    async fn a_route_at_rest_fails_at_once_and_its_probe_ends_the_rest() {
        let only = Counting::bind(Reply::Address([1, 1, 1, 1])).await;
        let upstreams = [only.upstream()];
        let health = UpstreamHealth::new(&upstreams);
        rest_now(&health, 0, Instant::now());
        let error = quick()
            .resolve(&Request::new(question()), &upstreams, &health)
            .await
            .expect_err("the route rests");
        assert_eq!(error.label(), "resting", "got {error}");
        assert_eq!(only.asked(), 0, "nothing was asked");

        let due = rest_over(&upstreams, 0);
        let answer = quick()
            .resolve(&Request::new(question()), &upstreams, &due)
            .await
            .expect("the probe answers, and so does the question");
        assert_eq!(answer.answers[0].rdata, RData::A([1, 1, 1, 1].into()));
        assert_eq!(
            (only.probed(), only.asked()),
            (1, 2),
            "one probe, one question"
        );
        assert!(!due.resting(0, Instant::now()));
    }

    /// An upstream silent on every name under `blackhole.` and answering every other is not
    /// rested by three questions of a client for such names. They make it suspect, and the
    /// server's own probe, which it answers, clears that. The next question answers. The control,
    /// an upstream silent on everything, fails its probe and rests (R-UFA-001). Break: rest an
    /// upstream on the third silence, and the route goes down.
    #[tokio::test]
    async fn the_questions_of_one_client_cannot_rest_a_working_upstream() {
        let once = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(60)),
            RetryPolicy {
                deadline: Duration::from_millis(500),
                max_retries: 0,
                backoff: Duration::from_millis(1),
            },
        );
        let blackholed = |n: u8| {
            Request::new(Question {
                name: Name::from_text(&format!("n{n}.blackhole")).unwrap(),
                qtype: RecordType::A,
                qclass: Class::IN,
            })
        };
        for (answering, rests) in [(true, false), (false, true)] {
            let reply = match answering {
                true => Reply::SilentUnderBlackhole([1, 1, 1, 1]),
                false => Reply::Silence,
            };
            let upstream = Counting::bind(reply).await;
            let upstreams = [upstream.upstream()];
            let health = UpstreamHealth::new(&upstreams);
            let (a, b, c) = (blackholed(1), blackholed(2), blackholed(3));
            let _ = tokio::join!(
                once.resolve(&a, &upstreams, &health),
                once.resolve(&b, &upstreams, &health),
                once.resolve(&c, &upstreams, &health),
            );
            assert!(health.suspect(0), "three silences, answering {answering}");
            let ordinary = once
                .resolve(&Request::new(question()), &upstreams, &health)
                .await;
            assert_eq!(upstream.probed(), 1, "the server's own probe");
            assert_eq!(
                health.resting(0, Instant::now()),
                rests,
                "answering {answering}"
            );
            match answering {
                true => assert_eq!(ordinary.unwrap().rcode(), Rcode::NOERROR),
                false => assert_eq!(ordinary.unwrap_err().label(), "resting"),
            }
        }
    }

    /// A probe that waited its whole timeout and heard nothing doubles the rest. One that was
    /// cancelled lengthens nothing, and gives its claims back, so the next question sends the probe
    /// at once (R-UF2-001). Break: raise the level when the claim is taken, as the first plan did,
    /// and the cancelled probe lengthens the rest too. Break: keep the claims in `Claimed::drop`,
    /// and the next question finds the probe out.
    #[tokio::test]
    async fn only_a_probe_that_was_sent_and_heard_nothing_lengthens_the_rest() {
        let silent = Counting::bind(Reply::Silence).await;
        let upstreams = [silent.upstream()];

        let failed = rest_over(&upstreams, 0);
        let error = quick()
            .resolve(&Request::new(question()), &upstreams, &failed)
            .await
            .expect_err("the probe heard nothing, so the route rests");
        assert_eq!(error.label(), "resting", "got {error}");
        assert_eq!(failed.rest(0).level(), 2, "a failed probe");
        assert_eq!((silent.probed(), silent.asked()), (1, 1), "the probe alone");

        let cancelled = rest_over(&upstreams, 0);
        let request = Request::new(question());
        let resolution = quick();
        let cut = resolution.resolve(&request, &upstreams, &cancelled);
        let _ = tokio::time::timeout(Duration::from_millis(10), cut).await;
        assert_eq!(cancelled.rest(0).level(), 1, "a cancelled probe");
        assert!(
            !cancelled.resting(0, Instant::now()),
            "its claims went back"
        );
        let next = cancelled.order(&upstreams, Instant::now(), Some(Duration::from_secs(1)));
        assert_eq!(
            next.and_then(|order| order.probe)
                .map(|probe| probe.upstream),
            Some(0),
            "the next question sends the probe"
        );
    }

    /// A probe that the deadline of a walk's lookup through the forwarders cut short gives its
    /// claims back, as one cancelled at that deadline did, so the next question sends the probe at
    /// once. A later half of a client question that its deadline cut keeps them for their lease, as
    /// before. Neither lengthens the rest. Break: keep the claims wherever `until` cut the probe,
    /// and the next question after the lookup finds the probe out.
    #[tokio::test]
    async fn a_probe_cut_by_the_deadline_of_a_lookup_gives_its_claims_back() {
        let silent = Counting::bind(Reply::Silence).await;
        let upstreams = [silent.upstream()];
        let request = Request::new(question());
        for lookup in [true, false] {
            let health = rest_over(&upstreams, 0);
            let until = Instant::now() + Duration::from_millis(20);
            let failed = match lookup {
                true => {
                    quick()
                        .resolve_spending(
                            &request,
                            &upstreams,
                            &health,
                            None,
                            until,
                            &mut Path::off(),
                        )
                        .await
                }
                false => {
                    quick()
                        .resolve_before(&request, &upstreams, &health, until, &mut Path::off())
                        .await
                }
            };
            assert!(failed.is_err(), "{failed:?}");
            assert_eq!(silent.probed(), 1, "lookup {lookup}: the probe went out");
            assert_eq!(
                health.rest(0).level(),
                1,
                "lookup {lookup}: it settles nothing"
            );
            let next = health
                .order(&upstreams, Instant::now(), Some(Duration::from_secs(1)))
                .and_then(|order| order.probe)
                .map(|probe| probe.upstream);
            assert_eq!(next, lookup.then_some(0), "lookup {lookup}: the next probe");
            silent.probed.store(0, Ordering::Relaxed);
            silent.asked.store(0, Ordering::Relaxed);
        }
    }

    /// A probe that could not be sent, because the budget of the resolution, the sockets of this
    /// machine or the deadline kept it back, gives its claims back, that of its upstream and that
    /// of the route. The question fails with that cause, not `resting`, and the rest stays as it
    /// was. Another client then sends the probe at once, and its answer ends the rest (R-UF2-001).
    /// Break: keep the claims in `Claimed::drop`, and the other client fails `resting` with
    /// nothing asked. Break: answer `resting` where the probe could not be sent, and the cause is
    /// lost. Break: give the claim of the upstream back and not the lease of the route, and the
    /// other client fails `resting` too.
    #[tokio::test]
    async fn a_probe_that_cannot_be_sent_gives_its_claims_back() {
        let only = Counting::bind(Reply::Address([1, 1, 1, 1])).await;
        let upstreams = [only.upstream()];
        let request = Request::new(question());
        let socketless = Resolution::new(
            UpstreamClient::new()
                .with_max_sockets(0)
                .with_timeout(Duration::from_millis(60)),
            RetryPolicy {
                deadline: Duration::from_millis(500),
                max_retries: 2,
                backoff: Duration::from_millis(10),
            },
        );
        for cause in ["bounded", "no_sockets_left", "deadline_spent"] {
            let health = rest_over(&upstreams, 0);
            let spent = crate::allowance::Budget::new(0);
            let failed = match cause {
                "bounded" => {
                    quick()
                        .resolve_spending(
                            &request,
                            &upstreams,
                            &health,
                            Some(&spent),
                            Instant::now() + Duration::from_secs(60),
                            &mut Path::off(),
                        )
                        .await
                }
                "no_sockets_left" => socketless.resolve(&request, &upstreams, &health).await,
                _ => {
                    quick()
                        .resolve_before(
                            &request,
                            &upstreams,
                            &health,
                            Instant::now(),
                            &mut Path::off(),
                        )
                        .await
                }
            };
            let error = failed.expect_err("the probe cannot be sent");
            assert_eq!(error.label(), cause, "got {error}");
            assert_eq!(
                (only.probed(), only.asked()),
                (0, 0),
                "{cause}: nothing left"
            );
            assert_eq!(health.rest(0).level(), 1, "{cause}: it settles nothing");
            assert!(!health.resting(0, Instant::now()), "{cause}: claims back");

            let answer = quick()
                .resolve(&request, &upstreams, &health)
                .await
                .expect("another client sends the probe at once");
            assert_eq!(answer.answers[0].rdata, RData::A([1, 1, 1, 1].into()));
            assert_eq!(
                (only.probed(), only.asked()),
                (1, 2),
                "{cause}: one probe, one question"
            );
            assert_eq!(
                health.rest(0).level(),
                0,
                "{cause}: its answer ends the rest"
            );
            only.probed.store(0, Ordering::Relaxed);
            only.asked.store(0, Ordering::Relaxed);
        }
    }

    /// A probe goes out where no whole timeout fits, as with a deadline no longer than the
    /// timeout, and its answer ends the rest. Its silence would settle nothing. Break: claim a
    /// probe only where a whole timeout fits, as the first version did, and the route stays at
    /// rest for good.
    #[tokio::test]
    async fn a_probe_goes_out_where_no_whole_timeout_fits() {
        let only = Counting::bind(Reply::Address([1, 1, 1, 1])).await;
        let upstreams = [only.upstream()];
        let health = rest_over(&upstreams, 0);
        let tight = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(500)),
            RetryPolicy {
                deadline: Duration::from_millis(500),
                max_retries: 0,
                backoff: Duration::from_millis(1),
            },
        );
        let _ = tight
            .resolve(&Request::new(question()), &upstreams, &health)
            .await;
        assert_eq!(only.probed(), 1, "the probe went out");
        assert!(
            !health.resting(0, Instant::now()),
            "and its answer ended the rest"
        );
    }

    /// The rests are read again before each send. An upstream that another resolution's probe put
    /// to rest after this one read the order gets no retry: the route is at rest, and only its
    /// probe may go. The control, with nobody resting it, gets its three attempts (R-UF-001).
    /// Break: drop the check before each send, and the rested upstream is asked three times.
    #[tokio::test]
    async fn a_route_that_comes_to_rest_gets_no_retry() {
        for rest in [true, false] {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = socket.local_addr().unwrap();
            let upstreams = [Upstream::udp([address])];
            let health = Arc::new(UpstreamHealth::new(&upstreams));
            let asked = Arc::new(AtomicUsize::new(0));
            let (resting, counter) = (Arc::clone(&health), Arc::clone(&asked));
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while socket.recv_from(&mut buffer).await.is_ok() {
                    // The first query is the moment another resolution's probe failed.
                    if counter.fetch_add(1, Ordering::Relaxed) == 0 && rest {
                        rest_now(&resting, 0, Instant::now());
                    }
                }
            });
            let resolution = Resolution::new(
                UpstreamClient::new().with_timeout(Duration::from_millis(300)),
                RetryPolicy {
                    deadline: Duration::from_secs(2),
                    max_retries: 2,
                    backoff: Duration::from_millis(1),
                },
            );
            let error = resolution
                .resolve(&Request::new(question()), &upstreams, &health)
                .await
                .expect_err("nothing answers");
            assert_eq!(error.label(), "timeout", "rest {rest}");
            let want = if rest { 1 } else { 3 };
            assert_eq!(asked.load(Ordering::Relaxed), want, "rest {rest}");
        }
    }

    /// Attempts stop when the budget is gone, whatever number they reached.
    /// This is the difference between a deadline and a count: three attempts
    /// at 60 milliseconds would fit, but the deadline here does not allow it.
    #[tokio::test]
    async fn the_deadline_stops_the_attempts() {
        let dead = Counting::bind(Reply::Silence).await;
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(100)),
            RetryPolicy {
                // Room for one attempt and a little of the next.
                deadline: Duration::from_millis(120),
                max_retries: 5,
                backoff: Duration::from_millis(10),
            },
        );

        let started = Instant::now();
        let error = resolution
            .resolve(&Request::new(question()), &[dead.upstream()], &health())
            .await
            .expect_err("nobody answered");

        assert_eq!(error.label(), "timeout", "got {error}");
        assert!(
            started.elapsed() <= Duration::from_millis(200),
            "the deadline was overrun: {:?}",
            started.elapsed()
        );
        assert!(
            dead.asked() < 5,
            "the retry count was spent instead of the deadline: {} attempts",
            dead.asked()
        );
    }

    /// Every upstream is tried at least once, whatever the retry count says.
    /// A caller that caches a failure would otherwise suppress an upstream
    /// that was never asked.
    #[tokio::test]
    async fn every_upstream_is_tried_even_past_the_retry_count() {
        let first = Counting::bind(Reply::Silence).await;
        let second = Counting::bind(Reply::Silence).await;
        let third = Counting::bind(Reply::Silence).await;
        let last = Counting::bind(Reply::Address([9, 9, 9, 9])).await;

        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(40)),
            RetryPolicy {
                deadline: Duration::from_secs(5),
                // Fewer than the four upstreams below, which is the case that
                // used to leave the last one unasked.
                max_retries: 1,
                backoff: Duration::from_millis(1),
            },
        );

        let answer = resolution
            .resolve(
                &Request::new(question()),
                &[
                    first.upstream(),
                    second.upstream(),
                    third.upstream(),
                    last.upstream(),
                ],
                &health(),
            )
            .await
            .expect("the fourth upstream answered");

        assert_eq!(answer.answers[0].rdata, RData::A([9, 9, 9, 9].into()));
        assert_eq!(last.asked(), 1);
    }

    /// A timeout is a sample at the **timeout value**, not at what the clock
    /// says. An attempt gets the smaller of its own timeout and what is left of
    /// the deadline, so a late attempt gives up early; recording that as the
    /// measurement would make an upstream that did not answer at all look
    /// faster than one that did.
    ///
    /// The deadline is far below the client timeout, so the attempt is cut
    /// short: it waits 200 milliseconds of a 10 second timeout and must still
    /// be recorded as 10 seconds.
    ///
    /// The first version arranged a cut-short **second** attempt, with a 100
    /// millisecond timeout inside a 130 millisecond deadline, and asserted that
    /// two attempts had happened. That left 30 milliseconds for scheduling, so
    /// a loaded machine spent the whole deadline on the first attempt and the
    /// test failed for a reason that was not a bug, about one run in three.
    /// What is asserted here is a gap of fifty times rather than a margin.
    #[tokio::test]
    async fn a_timeout_cut_short_by_the_deadline_is_still_a_timeout() {
        let silent = Counting::bind(Reply::Silence).await;
        let upstreams = [silent.upstream()];
        let health = UpstreamHealth::new(&upstreams);

        let timeout = Duration::from_secs(10);
        let deadline = Duration::from_millis(200);
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(timeout),
            RetryPolicy {
                deadline,
                max_retries: 3,
                backoff: Duration::from_millis(1),
            },
        );

        let started = std::time::Instant::now();
        let outcome = resolution
            .resolve(&Request::new(question()), &upstreams, &health)
            .await;
        let waited = started.elapsed();

        // It gave up at the deadline and not at its own timeout, which is what
        // makes this a cut-short attempt. Ten times the deadline, so a loaded
        // machine does not fail it, and a fiftieth of the timeout, so an
        // attempt that ran to its own timeout does not pass it.
        assert!(
            waited < deadline * 10,
            "it waited {waited:?}, so the deadline did not cut the attempt short"
        );
        assert!(silent.asked() >= 1, "the upstream was never asked");
        assert!(
            matches!(outcome, Err(UpstreamError::TimedOut { .. })),
            "a silent upstream gave {outcome:?}"
        );

        // And what it recorded is the timeout, not the wait.
        let sample = health.smoothed(0).expect("a timeout is a sample");
        assert_eq!(
            sample, timeout,
            "a timeout cut short at {waited:?} was recorded as {sample:?}"
        );
    }

    /// A **retry** that is cut short records the timeout too.
    ///
    /// The first upstream answers at once with a failure code, so it costs
    /// almost nothing and the whole deadline is left for the retry. The retry
    /// goes to a silent upstream with a 10 second timeout and about 200
    /// milliseconds of deadline, so it is cut short, and its own health entry
    /// must hold 10 seconds.
    ///
    /// Two upstreams, so the retry writes an entry the first attempt never
    /// touched. The first version of this used one silent upstream and asserted
    /// the shared average, which cannot tell the two apart: every attempt
    /// against it samples the same number whether the timeout or the clock is
    /// recorded. Review found that.
    #[tokio::test]
    async fn a_retry_cut_short_is_a_sample_at_the_timeout_too() {
        // Answers immediately, so attempt zero costs no deadline worth naming.
        let quick = Counting::bind(Reply::Code(Rcode::SERVFAIL)).await;
        let silent = Counting::bind(Reply::Silence).await;
        let upstreams = [quick.upstream(), silent.upstream()];
        let health = UpstreamHealth::new(&upstreams);

        let timeout = Duration::from_secs(10);
        let deadline = Duration::from_millis(200);
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(timeout),
            RetryPolicy {
                deadline,
                max_retries: 3,
                backoff: Duration::from_millis(1),
            },
        );

        let started = std::time::Instant::now();
        let _ = resolution
            .resolve(&Request::new(question()), &upstreams, &health)
            .await;
        let waited = started.elapsed();

        assert!(
            silent.asked() >= 1,
            "the retry never reached the second one"
        );
        assert!(
            waited < deadline * 10,
            "it waited {waited:?}, so nothing was cut short"
        );

        // The silent upstream's own entry, written only by the retry.
        let sample = health.smoothed(1).expect("the retry is a sample");
        assert_eq!(
            sample, timeout,
            "a retry cut short at {waited:?} was recorded as {sample:?}"
        );
    }

    /// A failure code is sampled at the timeout, not at the clock.
    ///
    /// An upstream that refuses in a millisecond otherwise holds the best measurement on the
    /// table and takes the first attempt of every resolution, ahead of one that answers in
    /// twenty. Found by review.
    #[tokio::test]
    async fn a_failure_code_is_not_a_fast_sample() {
        let refusing = Counting::bind(Reply::Code(Rcode::REFUSED)).await;
        let upstreams = [refusing.upstream()];
        let health = UpstreamHealth::new(&upstreams);

        let timeout = Duration::from_secs(10);
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(timeout),
            RetryPolicy {
                deadline: Duration::from_millis(500),
                max_retries: 0,
                backoff: Duration::from_millis(1),
            },
        );

        let answer = resolution
            .resolve(&Request::new(question()), &upstreams, &health)
            .await
            .expect("the refusal is an answer");
        assert_eq!(answer.rcode(), Rcode::REFUSED);
        assert_eq!(refusing.asked(), 1);

        let sample = health.smoothed(0).expect("the attempt is a sample");
        assert_eq!(
            sample, timeout,
            "a refusal answered at once was recorded as {sample:?}"
        );
    }

    /// The count bounds it too, when the deadline is generous. RFC 9520
    /// section 3.1 wants a bound per server, because retrying without one is
    /// how a resolver attacks its own upstreams.
    #[tokio::test]
    async fn the_retry_count_bounds_a_generous_deadline() {
        let dead = Counting::bind(Reply::Silence).await;
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(20)),
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 2,
                backoff: Duration::from_millis(1),
            },
        );

        let error = resolution
            .resolve(&Request::new(question()), &[dead.upstream()], &health())
            .await
            .expect_err("nobody answered");

        assert_eq!(error.label(), "timeout");
        assert_eq!(dead.asked(), 3, "one attempt plus two retries");
    }

    /// The deadline covers the whole attempt, fallback included.
    ///
    /// This is the bug Codex found: UDP and TCP each took the attempt timeout,
    /// so a truncated datagram arriving late followed by a stalled stream cost
    /// two timeouts inside a budget that allowed one.
    #[tokio::test]
    async fn a_truncated_reply_then_a_stalled_stream_stays_inside_the_deadline() {
        // One port serving both. UDP answers TC after a delay; TCP accepts and
        // never replies.
        let datagram = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let shared = datagram.local_addr().unwrap();
        let listener = tokio::net::TcpListener::bind(shared).await.unwrap();
        tokio::spawn(async move {
            // Accept and hold, so the stream stalls rather than refusing.
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = datagram.recv_from(&mut buffer).await {
                tokio::time::sleep(Duration::from_millis(150)).await;
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.flags = reply.flags.with_truncated(true);
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = datagram.send_to(&out, from).await;
            }
        });

        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(200)),
            RetryPolicy {
                deadline: Duration::from_millis(250),
                max_retries: 0,
                backoff: Duration::from_millis(1),
            },
        );

        let started = Instant::now();
        let error = resolution
            .resolve(
                &Request::new(question()),
                &[Upstream::udp([shared])],
                &health(),
            )
            .await
            .expect_err("the stream never answered");

        assert_eq!(error.label(), "timeout", "got {error}");
        // The truncated reply arrives at 150 milliseconds. One attempt budget
        // is 200, so the stream gets the remaining 50 and the whole thing ends
        // at 200. Giving each transport its own 200 would end at 350 instead,
        // and 280 sits between the two.
        assert!(
            started.elapsed() < Duration::from_millis(280),
            "the attempt took {:?}, which is more than one timeout",
            started.elapsed()
        );
    }

    /// A full socket budget is our limit, not the upstream's. Retrying spends
    /// the backoff and the deadline to arrive at the same refusal.
    #[tokio::test]
    async fn a_full_socket_budget_is_not_retried() {
        let dead = Counting::bind(Reply::Silence).await;
        let client = UpstreamClient::new()
            .with_max_sockets(1)
            .with_timeout(Duration::from_millis(300));

        // Hold the only permit.
        let held = tokio::spawn({
            let client = client.clone();
            let upstream = dead.upstream();
            async move { client.resolve(&Request::new(question()), &upstream).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let resolution = Resolution::new(
            client,
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 2,
                backoff: Duration::from_millis(50),
            },
        );
        let started = Instant::now();
        let error = resolution
            .resolve(&Request::new(question()), &[dead.upstream()], &health())
            .await
            .expect_err("no socket to send it from");

        assert_eq!(error.label(), "no_sockets_left", "got {error}");
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "the refusal waited out a backoff: {:?}",
            started.elapsed()
        );
        let _ = held.await;
    }

    /// A resolver that answers SERVFAIL has not answered the question, so the
    /// next one gets it. Without this, one broken upstream hides a working one.
    #[tokio::test]
    async fn a_servfail_moves_to_the_next_upstream() {
        let broken = Counting::bind(Reply::Code(Rcode::SERVFAIL)).await;
        let working = Counting::bind(Reply::Address([4, 4, 4, 4])).await;

        let answer = quick()
            .resolve(
                &Request::new(question()),
                &[broken.upstream(), working.upstream()],
                &health(),
            )
            .await
            .expect("the second one answered");

        assert_eq!(answer.rcode(), Rcode::NOERROR);
        assert_eq!(answer.answers[0].rdata, RData::A([4, 4, 4, 4].into()));
        assert_eq!(broken.asked(), 1);
        assert_eq!(working.asked(), 1);
    }

    /// REFUSED is the other one that means "not from me". A resolver refuses a
    /// client outside its access list, and the next upstream can still serve us.
    #[tokio::test]
    async fn a_refused_moves_to_the_next_upstream() {
        let refusing = Counting::bind(Reply::Code(Rcode::REFUSED)).await;
        let working = Counting::bind(Reply::Address([5, 5, 5, 5])).await;

        let answer = quick()
            .resolve(
                &Request::new(question()),
                &[refusing.upstream(), working.upstream()],
                &health(),
            )
            .await
            .expect("the second one answered");

        assert_eq!(answer.answers[0].rdata, RData::A([5, 5, 5, 5].into()));
    }

    /// When every upstream fails, the client gets the code they sent rather
    /// than one we invented. REFUSED and SERVFAIL mean different things to an
    /// operator, so replacing one with the other loses the diagnosis.
    ///
    /// The two upstreams answer differently, so keeping the first rejection
    /// instead of the last is a different result and this test sees it.
    #[tokio::test]
    async fn the_failure_code_of_the_last_upstream_is_returned() {
        let failing = Counting::bind(Reply::Code(Rcode::SERVFAIL)).await;
        let refusing = Counting::bind(Reply::Code(Rcode::REFUSED)).await;
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(60)),
            RetryPolicy {
                deadline: Duration::from_millis(500),
                // One attempt each, so the second upstream is the last one.
                max_retries: 1,
                backoff: Duration::from_millis(10),
            },
        );

        let answer = resolution
            .resolve(
                &Request::new(question()),
                &[failing.upstream(), refusing.upstream()],
                &health(),
            )
            .await
            .expect("a reply arrived, even though it is a refusal");

        assert_eq!(answer.rcode(), Rcode::REFUSED);
        assert_eq!(failing.asked(), 1);
        assert_eq!(refusing.asked(), 1);
    }

    /// An upstream that cannot read our query does not stop the resolution.
    /// The next one gets the question, which matters most for a DNSSEC query:
    /// the client's EDNS fallback is skipped there, so without failover one
    /// FORMERR would end the lookup.
    #[tokio::test]
    async fn an_edns_rejection_moves_to_the_next_upstream() {
        for rejection in [Rcode::FORMERR, Rcode::NOTIMP] {
            let stubborn = Counting::bind(Reply::Code(rejection)).await;
            let working = Counting::bind(Reply::Address([8, 8, 8, 8])).await;

            let answer = quick()
                .resolve(
                    &Request::new(question()),
                    &[stubborn.upstream(), working.upstream()],
                    &health(),
                )
                .await
                .expect("the second one answered");

            assert_eq!(answer.answers[0].rdata, RData::A([8, 8, 8, 8].into()));
            assert_eq!(working.asked(), 1, "{rejection}");
        }
    }

    /// A DNSSEC request is never asked again without its OPT record.
    ///
    /// Dropping the OPT record drops the DO bit with it, so the answer comes back unsigned and the
    /// client cannot tell. RFC 6891 section 6.2.2 says not to fall back where DNSSEC is required.
    /// The address is marked blind on a bare FORMERR, and this request must not reach that path.
    /// Found by review.
    #[tokio::test]
    async fn a_dnssec_request_keeps_its_opt_record_on_every_attempt() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let seen: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
        let recorder = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                recorder.lock().unwrap().push(query.edns.is_some());
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.edns = None;
                reply.set_rcode(Rcode::FORMERR);
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });

        let request = Request {
            question: question(),
            dnssec_ok: true,
            checking_disabled: false,
            client_subnet: None,
            store_names: false,
        };
        let answer = quick()
            .resolve(&request, &[Upstream::udp([address])], &health())
            .await
            .expect("the rejection is the reply");

        assert_eq!(answer.rcode(), Rcode::FORMERR);
        let asked = seen.lock().unwrap().clone();
        assert!(!asked.is_empty(), "the fake was never asked");
        assert!(
            asked.iter().all(|had_edns| *had_edns),
            "a DNSSEC request was asked again with no OPT record: {asked:?}"
        );
    }

    /// The worst a server can make of one forwarded question to one address: it truncates every
    /// datagram, refuses the OPT record over the stream, and rewrites the case of the stream
    /// without the record. The first attempt costs a datagram and a stream, and the second runs the
    /// longest exchange there is. The address receives three datagrams and three streams, which is
    /// the bound of RFC 9520 section 3.1 for each transport, and no fourth on either. Before the
    /// allowance it received three datagrams and four streams.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn one_address_receives_no_more_than_the_bound_in_the_worst_case() {
        use crate::scripted::{Act, Over, Scripted};
        // Written by hand, in the order the queries arrive:
        // attempt 1: U1 with OPT, truncated. T1 with OPT, SERVFAIL.
        // attempt 2: U2 with OPT, truncated. T2 with OPT, FORMERR. U3 plain, truncated. T3 plain,
        //            in another case. The stream in the caller's case would be T4, and is withheld.
        // attempts 3 and 4: no datagram left, so the address is not asked.
        let server = Scripted::serve(Box::new(|over, at, edns| match (over, at, edns) {
            (Over::Udp, _, _) => Act::Truncate,
            (Over::Tcp, 1, _) => Act::Code(Rcode::SERVFAIL),
            (Over::Tcp, _, true) => Act::Code(Rcode::FORMERR),
            (Over::Tcp, _, false) => Act::Flipped([192, 0, 2, 9]),
        }))
        .await;
        let resolution = Resolution::new(
            UpstreamClient::new()
                .with_timeout(Duration::from_millis(500))
                .with_case_randomisation(true),
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 3,
                backoff: Duration::from_millis(1),
            },
        );
        let answer = resolution
            .resolve(
                &Request::new(question()),
                &[Upstream::udp([server.address])],
                &health(),
            )
            .await
            .expect("the SERVFAIL of the first attempt is a reply");

        assert_eq!(answer.rcode(), Rcode::SERVFAIL);
        assert_eq!(server.counts(), (3, 3), "datagrams and streams");
    }

    /// A query with DO set gets no retry without the OPT record, so a refusal of the record costs
    /// one datagram. Two such refusals and then an answer are three datagrams to one address, inside
    /// the bound, and the answer arrives. An over-charge for each refusal spent the bound at the
    /// second, and the attempt that answers was never made. Found by review.
    #[tokio::test]
    async fn two_refusals_of_the_opt_record_leave_room_for_the_answer() {
        use crate::scripted::{Act, Over, Scripted};
        let server = Scripted::serve(Box::new(|over, at, _| match (over, at) {
            (Over::Udp, 1 | 2) => Act::Code(Rcode::FORMERR),
            _ => Act::Answer([192, 0, 2, 9]),
        }))
        .await;
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(500)),
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 2,
                backoff: Duration::from_millis(1),
            },
        );
        let request = Request {
            dnssec_ok: true,
            ..Request::new(question())
        };
        let answer = resolution
            .resolve(&request, &[Upstream::udp([server.address])], &health())
            .await
            .unwrap();

        assert_eq!(answer.rcode(), Rcode::NOERROR);
        assert_eq!(server.counts(), (3, 0));
    }

    /// The same server without the rewrite of the case answers on the stream without the OPT
    /// record. Three datagrams and three streams again, and the answer arrives inside the bound.
    #[tokio::test]
    async fn the_answer_after_every_fallback_arrives_inside_the_bound() {
        use crate::scripted::{Act, Over, Scripted};
        let server = Scripted::serve(Box::new(|over, at, edns| match (over, at, edns) {
            (Over::Udp, _, _) => Act::Truncate,
            (Over::Tcp, 1, _) => Act::Code(Rcode::SERVFAIL),
            (Over::Tcp, _, true) => Act::Code(Rcode::FORMERR),
            (Over::Tcp, _, false) => Act::Answer([192, 0, 2, 9]),
        }))
        .await;
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(500)),
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 3,
                backoff: Duration::from_millis(1),
            },
        );
        let answer = resolution
            .resolve(
                &Request::new(question()),
                &[Upstream::udp([server.address])],
                &health(),
            )
            .await
            .unwrap();

        assert_eq!(answer.rcode(), Rcode::NOERROR);
        assert_eq!(answer.answers[0].rdata, RData::A([192, 0, 2, 9].into()));
        assert_eq!(server.counts(), (3, 3));
    }

    /// A truncated datagram and the stream that follows it cost the address one of each.
    ///
    /// The exchange counts both, each against its own transport, so the fourth attempt against
    /// this address is refused: three datagrams and three streams is the bound of RFC 9520 section
    /// 3.1. The cost used to be read off the final reply, which saw one query where two went out.
    /// Found by review.
    #[tokio::test]
    async fn a_stream_after_a_truncated_datagram_costs_one_query_of_each_transport() {
        // One port for both, because UDP and TCP port numbers are separate namespaces. That is
        // what a real server looks like.
        let datagram = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let shared = datagram.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = datagram.recv_from(&mut buffer).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.set_rcode(Rcode::NOERROR);
                reply.flags = reply.flags.with_truncated(true);
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = datagram.send_to(&out, from).await;
            }
        });
        // The stream side refuses, so the resolution keeps retrying rather than stopping at an
        // answer. SERVFAIL is a reply, so it is what the caller gets in the end.
        let listener = tokio::net::TcpListener::bind(shared).await.unwrap();
        let streams = Arc::new(AtomicUsize::new(0));
        let streamed = Arc::clone(&streams);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut prefix = [0u8; 2];
                if stream.read_exact(&mut prefix).await.is_err() {
                    return;
                }
                let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                if stream.read_exact(&mut body).await.is_err() {
                    return;
                }
                streamed.fetch_add(1, Ordering::Relaxed);
                let query = Message::parse(&body).unwrap();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.set_rcode(Rcode::SERVFAIL);
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let length = u16::try_from(out.len()).unwrap();
                let _ = stream.write_all(&length.to_be_bytes()).await;
                let _ = stream.write_all(&out).await;
            }
        });

        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(200)),
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 3,
                backoff: Duration::from_millis(1),
            },
        );
        let answer = resolution
            .resolve(
                &Request::new(question()),
                &[Upstream::udp([shared])],
                &health(),
            )
            .await
            .expect("the stream said SERVFAIL, which is a reply");

        assert_eq!(answer.rcode(), Rcode::SERVFAIL);
        assert_eq!(
            (
                asked.load(Ordering::Relaxed),
                streams.load(Ordering::Relaxed)
            ),
            (3, 3),
            "each attempt costs one of each, so the fourth one is refused"
        );
    }

    /// RFC 9520 section 3.1 bounds what one lookup sends to one server. An
    /// address that rejected our OPT record has already cost two queries, the
    /// fallback included, so the next attempt against it carries no OPT record
    /// and costs one. Three transmissions, and no more.
    #[tokio::test]
    async fn an_edns_blind_address_is_not_asked_with_edns_twice() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let seen: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
        let recorder = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                recorder.lock().unwrap().push(query.edns.is_some());
                // FORMERR with no OPT record, which is what an upstream that
                // predates EDNS answers. The client's fallback runs on it.
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.edns = None;
                reply.set_rcode(Rcode::FORMERR);
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });

        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(100)),
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 2,
                backoff: Duration::from_millis(1),
            },
        );
        let answer = resolution
            .resolve(
                &Request::new(question()),
                &[Upstream::udp([address])],
                &health(),
            )
            .await
            .expect("the rejection is the reply");

        assert_eq!(answer.rcode(), Rcode::FORMERR);
        let asked = seen.lock().unwrap().clone();
        assert_eq!(
            asked,
            vec![true, false, false],
            "the EDNS query and its fallback, then plain queries only"
        );
    }

    /// A DoT upstream that answers FORMERR with no OPT record gets no query without EDNS, with
    /// validation off. Each visit carries the OPT record and charges one transmission, so the
    /// address takes three and not two.
    #[tokio::test]
    async fn an_encrypted_upstream_never_loses_its_opt_record() {
        use crate::dot::tests::{NAME, peer, read_frame, write_frame};

        let mut peer = peer(NAME).await;
        let seen: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
        let recorder = Arc::clone(&seen);
        let mut streams =
            std::mem::replace(&mut peer.streams, tokio::sync::mpsc::unbounded_channel().1);
        tokio::spawn(async move {
            while let Some(mut stream) = streams.recv().await {
                let recorder = Arc::clone(&recorder);
                tokio::spawn(async move {
                    while let Some(frame) = read_frame(&mut stream).await {
                        let query = Message::parse(&frame).unwrap();
                        recorder.lock().unwrap().push(query.edns.is_some());
                        let mut reply = Message::response_to(&query, 1232).into_owned();
                        reply.edns = None;
                        reply.set_rcode(Rcode::FORMERR);
                        let mut out = Vec::new();
                        reply.write(&mut out).unwrap();
                        write_frame(&mut stream, &out).await;
                    }
                });
            }
        });

        let client = UpstreamClient::new()
            .with_timeout(Duration::from_millis(500))
            .with_encrypted(crate::Encrypted::new(
                &crate::TlsClients::new(peer.roots.clone()).unwrap(),
            ));
        let resolution = Resolution::new(
            client,
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 3,
                backoff: Duration::from_millis(1),
            },
        );
        let upstream = Upstream::tls(
            peer.address.server_name().cloned().unwrap(),
            [peer.address.socket()],
        );
        let answer = resolution
            .resolve(&Request::new(question()), &[upstream], &health())
            .await
            .expect("the rejection is the reply");

        assert_eq!(answer.rcode(), Rcode::FORMERR);
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![true, true, true],
            "three visits, each with the OPT record and none without it"
        );
    }

    /// An encrypted upstream that refuses EDNS is a failure of that upstream, so the next query goes
    /// to the next upstream, with its OPT record and its padding. No query goes out without EDNS
    /// (`08-encrypted-transports/05-padding.md`).
    #[tokio::test]
    async fn a_refusal_of_edns_moves_to_the_next_encrypted_upstream() {
        use crate::dot::tests::{NAME, Peer, peer, read_frame, write_frame};

        /// Serve `peer` with `rcode`, and record the length of each query and whether it carried
        /// an OPT record.
        fn serve(peer: &mut Peer, rcode: Rcode) -> Arc<std::sync::Mutex<Vec<(usize, bool)>>> {
            let seen: Arc<std::sync::Mutex<Vec<(usize, bool)>>> = Arc::default();
            let recorder = Arc::clone(&seen);
            let mut streams =
                std::mem::replace(&mut peer.streams, tokio::sync::mpsc::unbounded_channel().1);
            tokio::spawn(async move {
                while let Some(mut stream) = streams.recv().await {
                    let recorder = Arc::clone(&recorder);
                    tokio::spawn(async move {
                        while let Some(frame) = read_frame(&mut stream).await {
                            let query = Message::parse(&frame).unwrap();
                            recorder
                                .lock()
                                .unwrap()
                                .push((frame.len(), query.edns.is_some()));
                            let mut reply = Message::response_to(&query, 1232).into_owned();
                            reply.set_rcode(rcode);
                            if rcode == Rcode::FORMERR {
                                reply.edns = None;
                            } else {
                                reply.answers.push(Record::new(
                                    query.questions[0].name.clone().into_owned(),
                                    Class::IN,
                                    Ttl::new(300).unwrap(),
                                    RData::A([192, 0, 2, 1].into()),
                                ));
                            }
                            let mut out = Vec::new();
                            reply.write(&mut out).unwrap();
                            write_frame(&mut stream, &out).await;
                        }
                    });
                }
            });
            seen
        }

        let (mut refusing, mut answering) = (peer(NAME).await, peer(NAME).await);
        let refused = serve(&mut refusing, Rcode::FORMERR);
        let answered = serve(&mut answering, Rcode::NOERROR);
        let mut roots = refusing.roots.clone();
        roots.roots.extend(answering.roots.roots.iter().cloned());
        let client = UpstreamClient::new()
            .with_timeout(Duration::from_millis(500))
            .with_encrypted(crate::Encrypted::new(
                &crate::TlsClients::new(roots).unwrap(),
            ));
        let resolution = Resolution::new(
            client,
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 3,
                backoff: Duration::from_millis(1),
            },
        );
        let upstream = |peer: &Peer| {
            Upstream::tls(
                peer.address.server_name().cloned().unwrap(),
                [peer.address.socket()],
            )
        };
        let answer = resolution
            .resolve(
                &Request::new(question()),
                &[upstream(&refusing), upstream(&answering)],
                &health(),
            )
            .await
            .expect("the second upstream answers");

        assert_eq!(answer.rcode(), Rcode::NOERROR);
        assert_eq!(answer.answers.len(), 1);
        let refused = refused.lock().unwrap().clone();
        let answered = answered.lock().unwrap().clone();
        assert_eq!(refused.len(), 1, "the refusing upstream was asked once");
        assert_eq!(answered.len(), 1, "the next upstream was asked once");
        for (len, edns) in refused.iter().chain(&answered) {
            assert!(edns, "a query went out without its OPT record");
            assert_eq!(len % 128, 0, "a query of {len} octets is not padded");
        }
    }

    /// With a budget of one and an open connection to upstream B, the attempt that chooses
    /// upstream A first finds no socket for its connect. The next attempt goes to B, which needs
    /// no socket, and B answers.
    #[tokio::test]
    async fn no_socket_left_moves_to_an_upstream_with_an_open_connection() {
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
                deadline: Duration::from_secs(5),
                max_retries: 2,
                backoff: Duration::from_millis(1),
            },
        );
        let request = Request::new(question());
        client
            .resolve(&request, &to_b)
            .await
            .expect("B answers and keeps its connection");
        // Neither has a sample, so A, the first, goes first.
        let upstreams = [to_a, to_b];
        let health = UpstreamHealth::new(&upstreams);
        assert_eq!(health.choose(&upstreams), 0, "the test needs A first");
        let answer = resolution
            .resolve(&request, &upstreams, &health)
            .await
            .expect("B answers on its open connection");
        assert_eq!(answer.answers.len(), 1);
        assert_eq!(a.accepted.load(Ordering::SeqCst), 0);
        assert_eq!(b.accepted.load(Ordering::SeqCst), 1);
    }

    /// The move to an open connection follows the order of the attempts. A, B and C, with
    /// connections open to B and C and no socket left for A, and B at rest. The move from A goes to
    /// C, the next in the order, not to B, the next in the list. The control, with no rest, moves
    /// to B. Break: search the list from A rather than the order, and B answers.
    #[tokio::test]
    async fn no_socket_left_moves_along_the_order() {
        use crate::dot::tests::answering;

        let (a, to_a) = answering().await;
        let (b, to_b) = answering().await;
        let (c, to_c) = answering().await;
        let mut roots = a.roots.clone();
        roots.roots.extend(b.roots.roots.iter().cloned());
        roots.roots.extend(c.roots.roots.iter().cloned());
        let client = UpstreamClient::new()
            .with_max_sockets(2)
            .with_timeout(Duration::from_millis(500))
            .with_encrypted(crate::Encrypted::new(
                &crate::TlsClients::new(roots).unwrap(),
            ));
        let resolution = Resolution::new(
            client.clone(),
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 2,
                backoff: Duration::from_millis(1),
            },
        );
        let request = Request::new(question());
        for open in [&to_b, &to_c] {
            client
                .resolve(&request, open)
                .await
                .expect("it answers and stays open");
        }
        let upstreams = [to_a, to_b, to_c];

        let health = UpstreamHealth::new(&upstreams);
        rest_now(&health, 1, Instant::now());
        resolution
            .resolve(&request, &upstreams, &health)
            .await
            .expect("C answers on its open connection");
        assert!(health.smoothed(2).is_some(), "C was asked");
        assert!(health.smoothed(1).is_none(), "B rests");

        let control = UpstreamHealth::new(&upstreams);
        resolution
            .resolve(&request, &upstreams, &control)
            .await
            .expect("B answers");
        assert!(
            control.smoothed(1).is_some(),
            "B is next where nothing rests"
        );
        assert_eq!(a.accepted.load(Ordering::SeqCst), 0, "A never had a socket");
    }

    /// The move to an open connection goes on from where it moved. A has no socket, B no
    /// connection, and C and D open connections. C fails with SERVFAIL and D answers. The move
    /// from A goes to C, and the next attempt to D: C is asked once. Break: go on from the number
    /// of the attempt after a move, as the first version did, and C is asked twice (R-UF-002).
    #[tokio::test]
    async fn the_attempts_after_a_move_go_on_from_it() {
        use crate::dot::tests::{Peer, answering, peer, read_frame, write_frame};

        /// A DoT server that answers every query with `rcode`, and counts them.
        fn failing(peer: &mut Peer, rcode: Rcode) -> Arc<AtomicUsize> {
            let asked = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&asked);
            let mut streams =
                std::mem::replace(&mut peer.streams, tokio::sync::mpsc::unbounded_channel().1);
            tokio::spawn(async move {
                while let Some(mut stream) = streams.recv().await {
                    let counter = Arc::clone(&counter);
                    tokio::spawn(async move {
                        while let Some(frame) = read_frame(&mut stream).await {
                            counter.fetch_add(1, Ordering::SeqCst);
                            let query = Message::parse(&frame).unwrap();
                            let mut reply = Message::response_to(&query, 1232).into_owned();
                            reply.set_rcode(rcode);
                            let mut out = Vec::new();
                            reply.write(&mut out).unwrap();
                            write_frame(&mut stream, &out).await;
                        }
                    });
                }
            });
            asked
        }

        let (a, to_a) = answering().await;
        let (b, to_b) = answering().await;
        let mut c = peer(crate::dot::tests::NAME).await;
        let c_asked = failing(&mut c, Rcode::SERVFAIL);
        let to_c = Upstream::tls(
            c.address.server_name().cloned().unwrap(),
            [c.address.socket()],
        );
        let (d, to_d) = answering().await;
        let mut roots = a.roots.clone();
        for other in [&b, &c, &d] {
            roots.roots.extend(other.roots.roots.iter().cloned());
        }
        let client = UpstreamClient::new()
            .with_max_sockets(2)
            .with_timeout(Duration::from_millis(500))
            .with_encrypted(crate::Encrypted::new(
                &crate::TlsClients::new(roots).unwrap(),
            ));
        let request = Request::new(question());
        let _ = client.resolve(&request, &to_c).await;
        client
            .resolve(&request, &to_d)
            .await
            .expect("D answers and stays open");
        let before = c_asked.load(Ordering::SeqCst);
        let upstreams = [to_a, to_b, to_c, to_d];
        let health = UpstreamHealth::new(&upstreams);
        let resolution = Resolution::new(
            client,
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 3,
                backoff: Duration::from_millis(1),
            },
        );
        let answer = resolution
            .resolve(&request, &upstreams, &health)
            .await
            .expect("D answers");
        assert_eq!(answer.rcode(), Rcode::NOERROR);
        assert_eq!(c_asked.load(Ordering::SeqCst) - before, 1, "C once");
        assert_eq!(
            (
                a.accepted.load(Ordering::SeqCst),
                b.accepted.load(Ordering::SeqCst)
            ),
            (0, 0)
        );
    }

    /// The addresses of one encrypted entry are separate upstreams, each with its own samples. A
    /// fast secondary then gets the first attempt, ahead of a slow primary.
    #[tokio::test]
    async fn a_fast_secondary_goes_ahead_of_a_slow_primary() {
        use crate::dot::tests::answering_after;

        let (slow, primary) = answering_after(Duration::from_millis(200)).await;
        let (fast, secondary) = answering_after(Duration::ZERO).await;
        let mut roots = slow.roots.clone();
        roots.roots.extend(fast.roots.roots.iter().cloned());
        let resolution = Resolution::new(
            UpstreamClient::new()
                .with_timeout(Duration::from_secs(2))
                .with_encrypted(crate::Encrypted::new(
                    &crate::TlsClients::new(roots).unwrap(),
                )),
            RetryPolicy::default(),
        );
        let upstreams = [primary, secondary];
        let health = UpstreamHealth::new(&upstreams);
        let request = Request::new(question());
        // Each has no sample yet, so the first two resolutions measure one each.
        for _ in 0..2 {
            resolution
                .resolve(&request, &upstreams, &health)
                .await
                .unwrap();
        }
        assert_eq!(health.choose(&upstreams), 1, "the slow primary went first");
    }

    /// An entry with eight addresses is eight upstreams, so the floor of one attempt per upstream
    /// reaches the eighth where the first seven refuse the connection.
    #[tokio::test]
    async fn the_retry_reaches_the_eighth_address() {
        use crate::dot::tests::answering;

        let (eighth, answers) = answering().await;
        let name = answers.addresses()[0].server_name().cloned().unwrap();
        let mut upstreams = Vec::new();
        for _ in 0..7 {
            // A port that refuses: bound once, then closed.
            let closed = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap();
            upstreams.push(Upstream::tls(name.clone(), [closed]));
        }
        upstreams.push(answers);
        let resolution = Resolution::new(
            UpstreamClient::new()
                .with_timeout(Duration::from_millis(500))
                .with_encrypted(crate::Encrypted::new(
                    &crate::TlsClients::new(eighth.roots.clone()).unwrap(),
                )),
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 2,
                backoff: Duration::from_millis(1),
            },
        );
        let health = UpstreamHealth::new(&upstreams);
        assert_eq!(
            health.choose(&upstreams),
            0,
            "the test needs the first to go first"
        );
        let answer = resolution
            .resolve(&Request::new(question()), &upstreams, &health)
            .await
            .expect("the eighth answers");
        assert_eq!(answer.answers.len(), 1);
        assert_eq!(eighth.accepted.load(Ordering::SeqCst), 1);
    }

    /// A primary that fails with `Certificate` records a sample at the timeout value, so a healthy
    /// secondary goes first after one resolution. Once the primary is fixed and its `Down` ended,
    /// the explore share brings it samples, and it wins first place back.
    #[tokio::test]
    async fn a_refused_certificate_loses_first_place_until_it_is_fixed() {
        use crate::dot::tests::{answering_after, switching};

        let fixed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (broken, primary) = switching(Arc::clone(&fixed), Duration::ZERO).await;
        let (healthy, secondary) = answering_after(Duration::from_millis(20)).await;
        let mut roots = broken.roots.clone();
        roots.roots.extend(healthy.roots.roots.iter().cloned());
        let resolution = Resolution::new(
            UpstreamClient::new()
                .with_timeout(Duration::from_millis(500))
                .with_encrypted(crate::Encrypted::new(
                    &crate::TlsClients::new(roots).unwrap(),
                )),
            RetryPolicy::default(),
        );
        let upstreams = [primary, secondary];
        let health = UpstreamHealth::new(&upstreams);
        let request = Request::new(question());
        resolution
            .resolve(&request, &upstreams, &health)
            .await
            .unwrap();
        assert!(
            health.smoothed(0).is_some(),
            "the refused certificate left no sample"
        );
        assert_eq!(health.choose(&upstreams), 1, "the primary still goes first");

        fixed.store(true, Ordering::SeqCst);
        tokio::time::sleep(crate::connections::DOWN_FOR).await;
        let mut won = false;
        for _ in 0..400 {
            resolution
                .resolve(&request, &upstreams, &health)
                .await
                .unwrap();
            if health.smoothed(0) < health.smoothed(1) {
                won = true;
                break;
            }
        }
        assert!(won, "the fixed primary never won first place back");
    }

    /// What the scripted DoT server does with each query it reads, in order across connections.
    #[derive(Debug, Clone, Copy)]
    pub(crate) enum Act {
        Answer,
        Silent,
        Close,
    }

    /// A DoT server that acts on its queries by `script`, and closes once the script ends. It
    /// counts the queries it read.
    pub(crate) async fn scripted(
        script: Vec<Act>,
    ) -> (crate::dot::tests::Peer, Upstream, Arc<AtomicUsize>) {
        use crate::dot::tests::{NAME, peer, read_frame, write_frame};

        let mut peer = peer(NAME).await;
        let mut streams =
            std::mem::replace(&mut peer.streams, tokio::sync::mpsc::unbounded_channel().1);
        let read = Arc::new(AtomicUsize::new(0));
        let counting = Arc::clone(&read);
        let script = Arc::new(script);
        tokio::spawn(async move {
            while let Some(mut stream) = streams.recv().await {
                let (counting, script) = (Arc::clone(&counting), Arc::clone(&script));
                tokio::spawn(async move {
                    while let Some(frame) = read_frame(&mut stream).await {
                        let at = counting.fetch_add(1, Ordering::SeqCst);
                        match script.get(at).copied().unwrap_or(Act::Close) {
                            Act::Answer => {
                                let query = Message::parse(&frame).unwrap();
                                let mut response = Message::response_to(&query, 1232).into_owned();
                                response.answers.push(dns_proto::Record::new(
                                    query.questions[0].name.clone().into_owned(),
                                    dns_proto::Class::IN,
                                    dns_proto::Ttl::new(300).unwrap(),
                                    dns_proto::RData::A([192, 0, 2, 1].into()),
                                ));
                                let mut reply = Vec::new();
                                response.write(&mut reply).unwrap();
                                write_frame(&mut stream, &reply).await;
                            }
                            Act::Silent => {}
                            Act::Close => return,
                        }
                    }
                });
            }
        });
        let upstream = Upstream::tls(
            peer.address.server_name().cloned().unwrap(),
            [peer.address.socket()],
        );
        (peer, upstream, read)
    }

    /// Resolve once against `script` after one answered query opened the connection, and count
    /// the queries of the resolution that reached the server.
    async fn sends_under(script: Vec<Act>) -> usize {
        let (peer, upstream, read) = scripted(script).await;
        let resolution = Resolution::new(
            UpstreamClient::new()
                .with_timeout(Duration::from_millis(300))
                .with_encrypted(crate::Encrypted::new(
                    &crate::TlsClients::new(peer.roots.clone()).unwrap(),
                )),
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 3,
                backoff: Duration::from_millis(1),
            },
        );
        let request = Request::new(question());
        resolution
            .client()
            .resolve(&request, &upstream)
            .await
            .unwrap();
        let upstreams = [upstream];
        let health = UpstreamHealth::new(&upstreams);
        assert!(
            resolution
                .resolve(&request, &upstreams, &health)
                .await
                .is_err()
        );
        read.load(Ordering::SeqCst) - 1
    }

    /// A resend that a bound of the caller refuses ends with that bound, and not with the lost
    /// connection. A walk ends at its bound, and a lost connection only moves it on to the next
    /// forwarder, or ends it unresolvable where there is none. The first send is charged, and the
    /// resend never leaves. Found by review.
    #[tokio::test]
    async fn a_resend_past_the_bound_of_the_caller_ends_bounded() {
        let (peer, upstream, read) = scripted(vec![Act::Answer, Act::Close]).await;
        let client = UpstreamClient::new()
            .with_timeout(Duration::from_millis(300))
            .with_encrypted(crate::Encrypted::new(
                &crate::TlsClients::new(peer.roots.clone()).unwrap(),
            ));
        let request = Request::new(question());
        client.resolve(&request, &upstream).await.unwrap();
        let sends = Sends::within(Allowance::FULL.at_most(1));
        let outcome = client
            .resolve_within(
                &request,
                &upstream,
                Instant::now() + Duration::from_secs(5),
                &sends,
            )
            .await;
        assert!(
            matches!(
                outcome.reply,
                Err(UpstreamError::Bounded {
                    ceiling: crate::allowance::Ceiling::Resolution,
                    ..
                })
            ),
            "{:?}",
            outcome.reply
        );
        let tls = crate::UpstreamProtocol::Tls;
        assert_eq!((outcome.queries, outcome.used.on(tls)), (1, 1));
        assert_eq!(read.load(Ordering::SeqCst), 2, "the resend left");
    }

    /// The resend after a lost connection is a second send to the address. A timeout, then a
    /// loss that goes again on a new connection, makes three, and the fourth never leaves.
    #[tokio::test]
    async fn the_resend_counts_against_the_bound_of_an_address() {
        let sent = sends_under(vec![Act::Answer, Act::Silent, Act::Close, Act::Close]).await;
        assert_eq!(sent, 3);
    }

    /// With one send left, a loss gets no resend. Two timeouts and a loss make three, and the
    /// fourth never leaves.
    #[tokio::test]
    async fn the_last_send_of_an_address_gets_no_resend() {
        let sent = sends_under(vec![Act::Answer, Act::Silent, Act::Silent, Act::Close]).await;
        assert_eq!(sent, 3);
    }

    #[tokio::test]
    async fn an_nxdomain_is_an_answer_and_stops_the_loop() {
        let denying = Counting::bind(Reply::Code(Rcode::NXDOMAIN)).await;
        let spare = Counting::bind(Reply::Address([6, 6, 6, 6])).await;

        let answer = quick()
            .resolve(
                &Request::new(question()),
                &[denying.upstream(), spare.upstream()],
                &health(),
            )
            .await
            .expect("NXDOMAIN is a reply");

        assert_eq!(answer.rcode(), Rcode::NXDOMAIN);
        assert_eq!(spare.asked(), 0, "a second opinion was asked for");
    }

    /// An empty NOERROR is an answer too: the name exists with no record of
    /// this type. Treating it as a failure would ask every upstream in turn for
    /// every AAAA lookup of an IPv4-only name.
    #[tokio::test]
    async fn an_empty_noerror_is_an_answer_and_stops_the_loop() {
        let empty = Counting::bind(Reply::Code(Rcode::NOERROR)).await;
        let spare = Counting::bind(Reply::Address([7, 7, 7, 7])).await;

        let answer = quick()
            .resolve(
                &Request::new(question()),
                &[empty.upstream(), spare.upstream()],
                &health(),
            )
            .await
            .expect("an empty NOERROR is a reply");

        assert!(answer.answers.is_empty());
        assert_eq!(spare.asked(), 0, "a second opinion was asked for");
    }

    #[tokio::test]
    async fn no_upstreams_is_refused_rather_than_waited_on() {
        let error = quick()
            .resolve(&Request::new(question()), &[], &health())
            .await
            .expect_err("nowhere to send it");
        assert_eq!(error.label(), "no_addresses");
    }

    /// Every attempt uses a new identifier, so an attacker who guessed one
    /// does not get a second chance at the same guess.
    #[tokio::test]
    async fn each_attempt_uses_a_new_identifier() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, _)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                recorder.lock().unwrap().push(query.id);
            }
        });

        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(20)),
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 2,
                backoff: Duration::from_millis(1),
            },
        );
        let _ = resolution
            .resolve(
                &Request::new(question()),
                &[Upstream::udp([address])],
                &health(),
            )
            .await;

        let ids = seen.lock().unwrap().clone();
        assert_eq!(ids.len(), 3, "one attempt plus two retries");
        // Not "all distinct": three draws from sixteen bits collide by chance
        // about once in twenty thousand runs, and a test that fails on correct
        // behaviour is worse than no test. Reuse produces one repeated value,
        // which "all the same" catches and chance does not: three equal draws
        // has a probability of about 2 to the power of -32.
        assert!(
            ids.iter().any(|id| *id != ids[0]),
            "every attempt used the same identifier: {ids:?}"
        );
    }

    /// A backoff that consumed the budget must not record a retry that never
    /// happened, or the metric counts intentions rather than queries.
    #[tokio::test]
    async fn a_backoff_that_spends_the_deadline_starts_no_attempt() {
        let dead = Counting::bind(Reply::Silence).await;
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(30)),
            RetryPolicy {
                deadline: Duration::from_millis(40),
                max_retries: 3,
                // Longer than the deadline, so the first backoff ends it.
                backoff: Duration::from_millis(500),
            },
        );

        let error = resolution
            .resolve(&Request::new(question()), &[dead.upstream()], &health())
            .await
            .expect_err("nobody answered");

        assert_eq!(error.label(), "timeout", "got {error}");
        assert_eq!(
            dead.asked(),
            1,
            "a second attempt ran after the budget was gone"
        );
    }

    /// A deadline already spent is not the same as having nowhere to send the
    /// query, and saying so names the wrong cause.
    #[tokio::test]
    async fn a_spent_deadline_is_not_reported_as_no_addresses() {
        let dead = Counting::bind(Reply::Silence).await;
        let resolution = Resolution::new(
            UpstreamClient::new(),
            RetryPolicy {
                deadline: Duration::ZERO,
                max_retries: 2,
                backoff: Duration::from_millis(1),
            },
        );

        let error = resolution
            .resolve(&Request::new(question()), &[dead.upstream()], &health())
            .await
            .expect_err("no time to ask");

        assert_eq!(error.label(), "deadline_spent", "got {error}");
        assert_eq!(dead.asked(), 0, "an attempt ran with no budget");
    }

    /// One operator's addresses are separate machines. Retrying the upstream
    /// without moving to its other address asks the dead machine again.
    #[tokio::test]
    async fn a_retry_moves_to_the_other_address_of_one_upstream() {
        let dead = Counting::bind(Reply::Silence).await;
        let alive = Counting::bind(Reply::Address([3, 3, 3, 3])).await;
        let one_operator = Upstream::udp([dead.address, alive.address]);

        let answer = quick()
            .resolve(&Request::new(question()), &[one_operator], &health())
            .await
            .expect("the secondary answered");

        assert_eq!(answer.answers[0].rdata, RData::A([3, 3, 3, 3].into()));
        assert_eq!(dead.asked(), 1, "the dead primary was asked again");
        assert_eq!(alive.asked(), 1);
    }

    /// A retry count larger than a shift width must not panic. The old backoff
    /// computed `1 << (attempt - 1)`, which overflows at attempt 33.
    #[tokio::test]
    async fn a_large_retry_count_does_not_overflow_the_backoff() {
        let dead = Counting::bind(Reply::Silence).await;
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(1)),
            RetryPolicy {
                deadline: Duration::from_millis(200),
                max_retries: 64,
                backoff: Duration::ZERO,
            },
        );

        let error = resolution
            .resolve(&Request::new(question()), &[dead.upstream()], &health())
            .await
            .expect_err("nobody answered");
        assert_eq!(error.label(), "timeout", "got {error}");
    }

    /// A query with no answer anywhere reports the last thing that went wrong,
    /// not a generic failure.
    #[tokio::test]
    async fn the_last_error_is_reported() {
        // An encrypted upstream asked of a client without the transports fails at once.
        let unreachable = Upstream::tls(
            rustls::pki_types::ServerName::try_from("one.one.one.one").unwrap(),
            ["1.1.1.1:853".parse().unwrap()],
        );
        let error = quick()
            .resolve(&Request::new(question()), &[unreachable], &health())
            .await
            .expect_err("this client has no encrypted transports");
        assert_eq!(error.label(), "no_transport");
    }
    /// The server, the outcome and the purpose of each step of `path`, in order.
    fn steps_of(path: &Path) -> Vec<(SocketAddr, Outcome, Purpose)> {
        path.steps()
            .iter()
            .map(|step| (step.server, step.outcome, step.purpose))
            .collect()
    }

    /// Each attempt is a step: the upstream that failed with its code, and the one that answered,
    /// at its address, over UDP, for the question asked, charged one query each. The answered step
    /// is the second. The control is the same resolution with a path that is off, which keeps
    /// nothing. Break: record the step after the match that returns the answer.
    #[tokio::test]
    async fn each_attempt_of_the_forwarding_mode_is_a_step() {
        let failing = Counting::bind(Reply::Code(Rcode::SERVFAIL)).await;
        let good = Counting::bind(Reply::Address([2, 2, 2, 2])).await;
        let upstreams = [failing.upstream(), good.upstream()];
        let mut path = Path::new();
        let answer = quick()
            .resolve_traced(&Request::new(question()), &upstreams, &health(), &mut path)
            .await
            .unwrap();
        assert_eq!(answer.answers[0].rdata, RData::A([2, 2, 2, 2].into()));
        assert_eq!(
            steps_of(&path),
            vec![
                (
                    failing.address,
                    Outcome::Code(Rcode::SERVFAIL),
                    Purpose::Answer
                ),
                (good.address, Outcome::Answer, Purpose::Answer),
            ]
        );
        for step in path.steps() {
            assert_eq!(step.protocol, crate::UpstreamProtocol::Udp);
            assert_eq!(step.zone, None);
            assert_eq!(step.name.to_string(), "example.com.");
            assert_eq!(step.qtype, RecordType::A);
            assert_eq!(step.queries, 1);
        }
        assert_eq!(path.answered().map(|step| step.server), Some(good.address));
        assert_eq!(path.left_out(), 0);

        let mut off = Path::off();
        quick()
            .resolve_traced(&Request::new(question()), &upstreams, &health(), &mut off)
            .await
            .unwrap();
        assert!(off.steps().is_empty());
    }

    /// A resolution that every upstream failed keeps the steps of its failure: a silent upstream
    /// is a timeout, and the reply the client gets is the one of the answered step, whose code it
    /// carries. Break: return before the step of an attempt that failed.
    #[tokio::test]
    async fn a_failure_of_every_upstream_keeps_its_steps() {
        let refusing = Counting::bind(Reply::Code(Rcode::REFUSED)).await;
        let silent = Counting::bind(Reply::Silence).await;
        let upstreams = [refusing.upstream(), silent.upstream()];
        let mut path = Path::new();
        let reply = quick()
            .resolve_traced(&Request::new(question()), &upstreams, &health(), &mut path)
            .await
            .expect("the code of the refusal");
        assert_eq!(reply.rcode(), Rcode::REFUSED);
        assert_eq!(
            steps_of(&path),
            vec![
                (
                    refusing.address,
                    Outcome::Code(Rcode::REFUSED),
                    Purpose::Answer
                ),
                (silent.address, Outcome::Timeout, Purpose::Answer),
                (
                    refusing.address,
                    Outcome::Code(Rcode::REFUSED),
                    Purpose::Answer
                ),
            ]
        );
        let answered = path.answered().unwrap();
        assert_eq!(answered.outcome, Outcome::Code(reply.rcode()));
        assert_eq!(answered.server, refusing.address);
    }

    /// A turn that comes back to an address whose answer cannot be walked sends nothing, so it
    /// records no step: three turns, two steps. Break: record a step for a turn that is skipped.
    #[tokio::test]
    async fn a_turn_that_sends_nothing_is_no_step() {
        let broken = Counting::bind(Reply::Broken(Broken::Crowded)).await;
        let silent = Counting::bind(Reply::Silence).await;
        let upstreams = [broken.upstream(), silent.upstream()];
        let mut path = Path::new();
        let error = quick()
            .resolve_traced(&Request::new(question()), &upstreams, &health(), &mut path)
            .await
            .expect_err("nobody answered");
        assert!(matches!(error, UpstreamError::Unwalkable { .. }), "{error}");
        assert_eq!(broken.asked(), 1);
        assert_eq!(
            steps_of(&path),
            vec![
                (broken.address, Outcome::Unusable, Purpose::Answer),
                (silent.address, Outcome::Timeout, Purpose::Answer),
            ]
        );
    }

    /// The server's own probe of an upstream whose rest is over is a step with the purpose
    /// `probe`, for `. NS`, before the step of the question. The answered step is the question's.
    /// Break: record the probe with the purpose `answer`.
    #[tokio::test]
    async fn the_probe_of_an_upstream_at_rest_is_a_step() {
        let only = Counting::bind(Reply::Address([1, 1, 1, 1])).await;
        let upstreams = [only.upstream()];
        let due = rest_over(&upstreams, 0);
        let mut path = Path::new();
        quick()
            .resolve_traced(&Request::new(question()), &upstreams, &due, &mut path)
            .await
            .expect("the probe answers, and so does the question");
        assert_eq!(only.probed(), 1);
        assert_eq!(
            steps_of(&path),
            vec![
                (only.address, Outcome::Answer, Purpose::Probe),
                (only.address, Outcome::Answer, Purpose::Answer),
            ]
        );
        let probe = &path.steps()[0];
        assert_eq!(probe.name, Name::root());
        assert_eq!(probe.qtype, RecordType::NS);
        let answered = path.answered().unwrap();
        assert_eq!(answered.qtype, RecordType::A);
    }

    /// Which exchanges are steps, and over which transport. A query that left, or a reply, makes a
    /// step. So does a wait that the server cost before any query left: a connect that timed out,
    /// a failed handshake and a refused certificate. A shortage of this machine makes none. A
    /// datagram followed by a stream is one step over TCP with 2 queries, and a stream that never
    /// left keeps UDP. Breaks: keep the old check of what left, and the timeout and the handshake
    /// make no step. Name the protocol of the attempt, and the stream reads as UDP.
    #[test]
    fn an_exchange_is_a_step_where_it_sent_heard_or_waited() {
        use crate::UpstreamProtocol::{Tcp, Tls, Udp};
        use crate::allowance::Used;
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        let io = || std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        let none = Used::default();
        let datagram = Used::one(Udp);
        let both = Used::one(Udp).and(Used::one(Tcp));
        /// A case, the transport of its attempt, its exchange, and the step it makes, if any.
        type Case = (
            &'static str,
            crate::UpstreamProtocol,
            Exchange,
            Option<(crate::UpstreamProtocol, Outcome)>,
        );
        let cases: Vec<Case> = vec![
            (
                "a datagram that timed out",
                Udp,
                Exchange {
                    queries: 1,
                    used: datagram,
                    reply: Err(UpstreamError::TimedOut { address }),
                    replied: false,
                },
                Some((Udp, Outcome::Timeout)),
            ),
            (
                "a connect that timed out",
                Tcp,
                Exchange {
                    queries: 1,
                    used: none,
                    reply: Err(UpstreamError::TimedOut { address }),
                    replied: false,
                },
                Some((Tcp, Outcome::Timeout)),
            ),
            (
                "a handshake that failed",
                Tls,
                Exchange {
                    queries: 1,
                    used: none,
                    reply: Err(UpstreamError::Handshake {
                        address,
                        source: io(),
                    }),
                    replied: false,
                },
                Some((Tls, Outcome::Failed)),
            ),
            (
                "a truncated datagram, then a stream that timed out",
                Udp,
                Exchange {
                    queries: 2,
                    used: both,
                    reply: Err(UpstreamError::TimedOut { address }),
                    replied: true,
                },
                Some((Tcp, Outcome::Timeout)),
            ),
            (
                "a truncated datagram whose stream never left",
                Udp,
                Exchange {
                    queries: 2,
                    used: datagram,
                    reply: Err(UpstreamError::Socket {
                        address,
                        source: io(),
                    }),
                    replied: true,
                },
                Some((Udp, Outcome::Failed)),
            ),
            (
                "a truncated datagram whose stream the bound withheld",
                Udp,
                Exchange {
                    queries: 1,
                    used: datagram,
                    reply: Err(UpstreamError::Bounded {
                        address,
                        replied: true,
                        ceiling: Ceiling::Resolution,
                    }),
                    replied: true,
                },
                Some((Udp, Outcome::Unusable)),
            ),
            (
                "no socket over TCP",
                Tcp,
                Exchange {
                    queries: 1,
                    used: none,
                    reply: Err(UpstreamError::NoSocketsLeft { limit: 1 }),
                    replied: false,
                },
                None,
            ),
            (
                "a busy connection",
                Tls,
                Exchange {
                    queries: 1,
                    used: none,
                    reply: Err(UpstreamError::Busy { address }),
                    replied: false,
                },
                None,
            ),
            (
                "a socket error before anything left",
                Udp,
                Exchange {
                    queries: 1,
                    used: none,
                    reply: Err(UpstreamError::Socket {
                        address,
                        source: io(),
                    }),
                    replied: false,
                },
                None,
            ),
            (
                "the bound before the first query",
                Udp,
                Exchange {
                    queries: 0,
                    used: none,
                    reply: Err(UpstreamError::Bounded {
                        address,
                        replied: false,
                        ceiling: Ceiling::Resolution,
                    }),
                    replied: false,
                },
                None,
            ),
        ];
        for (case, protocol, exchange, expected) in cases {
            let mut path = Path::new();
            record(
                &mut path,
                &exchange,
                (address, protocol),
                &question(),
                Duration::ZERO,
                Purpose::Answer,
            );
            let got = path
                .steps()
                .first()
                .map(|step| (step.protocol, step.outcome));
            assert_eq!(got, expected, "{case}");
            if let Some(step) = path.steps().first() {
                assert_eq!(step.queries, exchange.queries, "{case}");
            }
        }
    }

    /// A datagram with TC, then the stream on the same port that answers, is one step: TCP, 2
    /// queries, an answer. The stream that accepts and stays silent is one step too, over TCP, a
    /// timeout and not a reply the rules refused. An upstream of TCP alone is a step over TCP.
    /// Break: name the protocol of the attempt.
    #[tokio::test]
    async fn a_truncated_datagram_and_its_stream_are_one_step_over_tcp() {
        use crate::UpstreamProtocol::Tcp;
        for (answers, outcome) in [(true, Outcome::Answer), (false, Outcome::Timeout)] {
            let at = serve_tc_then_stream(answers).await;
            let mut path = Path::new();
            let _ = quick()
                .resolve_traced(
                    &Request::new(question()),
                    &[Upstream::udp([at])],
                    &health(),
                    &mut path,
                )
                .await;
            let first = path
                .steps()
                .first()
                .map(|step| (step.server, step.protocol, step.outcome, step.queries));
            assert_eq!(
                first,
                Some((at, Tcp, outcome, 2)),
                "the stream answers: {answers}"
            );
        }
        let at = serve_tc_then_stream(true).await;
        let mut path = Path::new();
        quick()
            .resolve_traced(
                &Request::new(question()),
                &[Upstream::tcp([at])],
                &health(),
                &mut path,
            )
            .await
            .unwrap();
        let steps: Vec<_> = path
            .steps()
            .iter()
            .map(|step| (step.protocol, step.outcome, step.queries))
            .collect();
        assert_eq!(steps, vec![(Tcp, Outcome::Answer, 1)]);
    }

    /// A server whose datagram side answers with TC and nothing else, and whose TCP side on the
    /// same port answers an address, or accepts and says nothing.
    async fn serve_tc_then_stream(answers: bool) -> SocketAddr {
        use crate::dot::tests::{read_frame, write_frame};
        let (socket, listener) = 'pair: {
            for _ in 0..20 {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let port = socket.local_addr().unwrap().port();
                if let Ok(listener) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
                    break 'pair (socket, listener);
                }
            }
            panic!("no port was free for both UDP and TCP");
        };
        let at = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.flags = reply.flags.with_truncated(true);
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    while let Some(frame) = read_frame(&mut stream).await {
                        if !answers {
                            continue;
                        }
                        let query = Message::parse(&frame).unwrap();
                        let mut reply = Message::response_to(&query, 65535).into_owned();
                        reply.answers.push(Record::new(
                            query.questions[0].name.clone().into_owned(),
                            Class::IN,
                            Ttl::new(300).unwrap(),
                            RData::A([3, 3, 3, 3].into()),
                        ));
                        let mut out = Vec::new();
                        reply.write(&mut out).unwrap();
                        write_frame(&mut stream, &out).await;
                    }
                });
            }
        });
        at
    }

    /// A probe that the budget kept back sent nothing, so the path has no step of it, and the
    /// question that cannot follow has none either. The control is the same probe with room in the
    /// budget, which is a step. Break: drop the check of what left in `record`.
    #[tokio::test]
    async fn a_probe_that_sent_nothing_is_no_step() {
        let only = Counting::bind(Reply::Address([1, 1, 1, 1])).await;
        let upstreams = [only.upstream()];
        let request = Request::new(question());
        for (room, steps) in [(0, 0), (8, 2)] {
            let due = rest_over(&upstreams, 0);
            let budget = crate::allowance::Budget::new(room);
            let mut path = Path::new();
            let _ = quick()
                .resolve_spending(
                    &request,
                    &upstreams,
                    &due,
                    Some(&budget),
                    Instant::now() + Duration::from_secs(60),
                    &mut path,
                )
                .await;
            assert_eq!(path.steps().len(), steps, "room {room}");
        }
    }
}

/// The DNSSEC cases of the forwarding mode over every protocol of an upstream
/// (`07-dnssec-validation/01-chain-of-trust.md`, "The transport matrix").
///
/// `Chase` reads a parsed reply and knows nothing of the protocol that carried it. These tests hold
/// that to the facts: a fixture serves a signed root and a signed `example` over UDP, TCP, DNS over
/// TLS, DNS over HTTPS and DNS over QUIC, each on 127.0.0.1 with the certificate of a test, and
/// a driver judges the reply and each chain question that follows. A case runs over all five, and
/// the verdict has to be the same over each. No protocol skips a case. One more case has a
/// datagram answer truncated and the full answer come over TCP on the same port, the way a server
/// reaches TCP in use.
///
/// The driver is a copy of `Forwarder::chase` in `pipeline` without its chain routes, its single
/// flight or its stores. It keeps the filter of failure codes, and the client sets DO and CD and
/// randomises the case, as a validating route does. A fault of the pipeline's own loop does not
/// show here. The pipeline holds no encrypted upstream in its tests, and the task for one is in
/// the feature file.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod dnssec_transports {
    use super::*;
    use crate::chain::Chain;
    use crate::chase::testing::{NOW, Signed};
    use crate::chase::{Chase, Chased, Speaker, Trust};
    use crate::keys::Support;
    use crate::serial_time::SerialTime;
    use crate::wall::Wall;
    use crate::{Encrypted, TlsClients, UpstreamProtocol};
    use dns_proto::{Class, Name, Question, RData, Rcode, Record, RecordType, Ttl};
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::UNIX_EPOCH;
    use tadoru_core::{Fault, NegativeAnchors, Validation};
    use tokio::net::{TcpListener, UdpSocket};

    /// What the fixture serves for `www.example`.
    #[derive(Clone, Copy)]
    enum Case {
        /// The set and its signature.
        Signed,
        /// A server that fails every question.
        Failing,
        /// The signed set, with its address changed after the signature was made.
        Changed,
        /// The set alone, with its signature removed.
        Stripped,
    }

    /// The five ways to ask an upstream, and the name that each case reports.
    const PROTOCOLS: [UpstreamProtocol; 5] = [
        UpstreamProtocol::Udp,
        UpstreamProtocol::Tcp,
        UpstreamProtocol::Tls,
        UpstreamProtocol::Https,
        UpstreamProtocol::Quic,
    ];

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn address(octet: u8) -> Record<'static> {
        Record::new(
            name("www.example"),
            Class::IN,
            Ttl::new(3_600).unwrap(),
            RData::A([192, 0, 2, octet].into()),
        )
    }

    /// The sets that answer by name and type, the records that go in the authority section of
    /// an answer with no data, and the DO and CD bits of every query it heard.
    struct Fixture {
        table: HashMap<(Name<'static>, RecordType), Vec<Record<'static>>>,
        nodata: HashMap<(Name<'static>, RecordType), Vec<Record<'static>>>,
        /// Whether every answer is SERVFAIL, which no chase judges.
        failing: bool,
        heard: std::sync::Mutex<Vec<(bool, bool)>>,
    }

    impl Fixture {
        /// A signed root, and `example` below it with the DS record in the root and `www` as `case`
        /// says. Gives the root's anchor.
        fn of(case: Case) -> (Arc<Self>, crate::TrustAnchors) {
            let (root, example) = (Signed::new("."), Signed::new("example"));
            let mut table = HashMap::new();
            table.insert((name("."), RecordType::DNSKEY), root.key_set());
            table.insert(
                (name("example"), RecordType::DS),
                root.sign(vec![example.ds()]),
            );
            table.insert((name("example"), RecordType::DNSKEY), example.key_set());
            let www = match case {
                Case::Signed | Case::Failing => example.sign(vec![address(1)]),
                Case::Changed => {
                    let mut signed = example.sign(vec![address(1)]);
                    signed[0] = address(99);
                    signed
                }
                Case::Stripped => vec![address(1)],
            };
            table.insert((name("www.example"), RecordType::A), www);
            // Where the zone starts, which the chase asks once a set has no signature: an answer
            // with no data and the SOA of `example` beside it.
            let soa = Record::new(
                name("example"),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Soa(dns_proto::Soa {
                    mname: name("ns1.example"),
                    rname: name("hostmaster.example"),
                    serial: 1,
                    refresh: 3_600,
                    retry: 600,
                    expire: 86_400,
                    minimum: 300,
                }),
            );
            let nodata = HashMap::from([((name("www.example"), RecordType::SOA), vec![soa])]);
            let fixture = Self {
                table,
                nodata,
                failing: matches!(case, Case::Failing),
                heard: std::sync::Mutex::default(),
            };
            (Arc::new(fixture), root.anchor())
        }

        /// The reply to one query, as the bytes of a message.
        fn respond(&self, query: &[u8]) -> Vec<u8> {
            let query = Message::parse(query).unwrap();
            let dnssec_ok = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
            self.heard
                .lock()
                .unwrap()
                .push((dnssec_ok, query.flags.checking_disabled()));
            let asked = &query.questions[0];
            let mut reply = Message::response_to(&query, 1232).into_owned();
            if self.failing {
                reply.set_rcode(Rcode::SERVFAIL);
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                return out;
            }
            let key = (asked.name.clone().into_owned(), asked.qtype);
            match self.table.get(&key) {
                // A signature goes with DO set alone (RFC 4035 section 3.1.1).
                Some(records) => {
                    reply.answers = records
                        .iter()
                        .filter(|record| dnssec_ok || record.record_type() != RecordType::RRSIG)
                        .cloned()
                        .collect();
                }
                None => match self.nodata.get(&key) {
                    Some(authority) => reply.authorities = authority.clone(),
                    None => reply.set_rcode(Rcode::NXDOMAIN),
                },
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            out
        }
    }

    /// Serve `fixture` on loopback over `protocol`. Gives the upstream to ask, and the roots that
    /// its certificate needs, which are empty for the protocols with no certificate.
    async fn serve(
        protocol: UpstreamProtocol,
        fixture: &Arc<Fixture>,
    ) -> (Upstream, rustls::RootCertStore) {
        use crate::dot::tests::{read_frame, write_frame};
        let fixture = Arc::clone(fixture);
        let none = rustls::RootCertStore::empty();
        match protocol {
            UpstreamProtocol::Udp => {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let at = socket.local_addr().unwrap();
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 4096];
                    while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                        let _ = socket.send_to(&fixture.respond(&buffer[..len]), from).await;
                    }
                });
                (Upstream::udp([at]), none)
            }
            UpstreamProtocol::Tcp => {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let at = listener.local_addr().unwrap();
                tokio::spawn(async move {
                    while let Ok((mut stream, _)) = listener.accept().await {
                        let fixture = Arc::clone(&fixture);
                        tokio::spawn(async move {
                            while let Some(query) = read_frame(&mut stream).await {
                                write_frame(&mut stream, &fixture.respond(&query)).await;
                            }
                        });
                    }
                });
                (Upstream::tcp([at]), none)
            }
            UpstreamProtocol::Tls => {
                let mut peer = crate::dot::tests::peer(crate::dot::tests::NAME).await;
                let upstream = Upstream::tls(
                    peer.address.server_name().cloned().unwrap(),
                    [peer.address.socket()],
                );
                let roots = peer.roots.clone();
                tokio::spawn(async move {
                    while let Some(mut stream) = peer.streams.recv().await {
                        let fixture = Arc::clone(&fixture);
                        tokio::spawn(async move {
                            while let Some(query) = read_frame(&mut stream).await {
                                write_frame(&mut stream, &fixture.respond(&query)).await;
                            }
                        });
                    }
                });
                (upstream, roots)
            }
            UpstreamProtocol::Https => {
                use crate::doh::tests::{Close, Reply, Seen, server};
                let reply: Reply = Arc::new(move |seen: &Seen| {
                    http::Response::builder()
                        .header(http::header::CONTENT_TYPE, "application/dns-message")
                        .body(http_body_util::Full::new(bytes::Bytes::from(
                            fixture.respond(&seen.body),
                        )))
                        .unwrap()
                });
                let server = server(&[b"h2"], reply, Close::Never).await;
                let upstream = Upstream::https(
                    server.address.server_name().cloned().unwrap(),
                    tadoru_core::UrlPath::parse(server.address.path().unwrap()).unwrap(),
                    [server.address.socket()],
                );
                let roots = server.roots.clone();
                // The server answers from its own tasks, and holding it keeps its channels open.
                tokio::spawn(async move {
                    let _server = server;
                    std::future::pending::<()>().await;
                });
                (upstream, roots)
            }
            UpstreamProtocol::Quic => {
                use crate::doq::tests::{NAME, framed, server};
                let mut server = server(None).await;
                let upstream = Upstream::quic(
                    rustls::pki_types::ServerName::try_from(NAME).unwrap(),
                    [server.socket],
                );
                let roots = server.roots.clone();
                tokio::spawn(async move {
                    while let Some(connection) = server.connections.recv().await {
                        let fixture = Arc::clone(&fixture);
                        tokio::spawn(async move {
                            // One query on each stream, a length field before it and before its
                            // answer (RFC 9250 section 4.2).
                            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                                let Ok(bytes) = recv.read_to_end(70_000).await else {
                                    break;
                                };
                                // The length field names the whole query, as RFC 9250 section 4.2
                                // has it, and the stream holds nothing after it.
                                assert!(bytes.len() > 2, "a query without a message");
                                assert_eq!(
                                    usize::from(u16::from_be_bytes([bytes[0], bytes[1]])),
                                    bytes.len() - 2,
                                    "the length field of a query is not the length of its stream"
                                );
                                let answer = framed(&fixture.respond(&bytes[2..]));
                                let _ = send.write_all(&answer).await;
                                let _ = send.finish();
                                let _ = send.stopped().await;
                            }
                        });
                    }
                });
                (upstream, roots)
            }
        }
    }

    /// Ask for `question` with DO and CD set, as a validating route does, and judge the reply by
    /// the chain, asking each chain question over the same upstream. Gives the state, `None` for a
    /// reply with a failure code, which carries nothing to judge, or why no state came.
    ///
    /// The client sets DO and CD itself and randomises the case with a table of marks, as the
    /// server builds the client of a validating route.
    async fn judged(
        upstream: &Upstream,
        roots: rustls::RootCertStore,
        anchors: &crate::TrustAnchors,
    ) -> Result<Option<Validation>, String> {
        let resolution = Resolution::new(
            UpstreamClient::new()
                .with_timeout(Duration::from_secs(5))
                .with_case_marks(Arc::new(crate::CaseMarks::default()))
                .with_encrypted(Encrypted::new(&TlsClients::new(roots).unwrap())),
            RetryPolicy {
                deadline: Duration::from_secs(20),
                max_retries: 0,
                backoff: Duration::ZERO,
            },
        )
        .with_dnssec(true);
        let health = UpstreamHealth::new(&[]);
        let ask = |question: Question<'static>| {
            let (resolution, health) = (&resolution, &health);
            async move {
                let mut request = Request::new(question);
                request.dnssec_ok = true;
                request.checking_disabled = true;
                resolution
                    .resolve(&request, std::slice::from_ref(upstream), health)
                    .await
            }
        };
        let asked = Question {
            name: name("www.example"),
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        let reply = ask(asked.clone())
            .await
            .map_err(|error| error.to_string())?;
        if is_failure_code(reply.rcode()) {
            return Ok(None);
        }
        let mut chase = Chase::new(&reply, &asked, Speaker::Resolver);
        let chain = Chain::default();
        let lookup = |_: &Name<'_>| &chain;
        let negative = NegativeAnchors::default();
        let trust = Trust {
            anchors,
            chains: &lookup,
            cuts: None,
            wall: Wall::Checked(SerialTime::from_unix(u64::from(NOW))),
            negative: &negative,
            system_time: UNIX_EPOCH + Duration::from_secs(u64::from(NOW)),
            support: Support::default(),
            failure_ttl: Duration::from_secs(60),
            seen: None,
        };
        loop {
            match chase.next(&trust, std::time::Instant::now()) {
                Chased::Ask(question) => {
                    let heard = ask(question.clone()).await;
                    chase.hear(&question, heard.as_ref().ok());
                }
                Chased::Done(verdict) => return Ok(Some(verdict.validation)),
                Chased::Unresolvable => return Err("the chase could not decide".to_string()),
            }
        }
    }

    /// Run `case` over every protocol. Each state has to arrive over each, and each query that
    /// the fixture heard, the chain questions included, has to carry DO and CD.
    async fn over_every_protocol(case: Case, expected: Option<Validation>, questions: usize) {
        for protocol in PROTOCOLS {
            let (fixture, anchors) = Fixture::of(case);
            let (upstream, roots) = serve(protocol, &fixture).await;
            let state = judged(&upstream, roots, &anchors).await;
            assert_eq!(state, Ok(expected), "over {}", protocol.label());
            let heard = fixture.heard.lock().unwrap().clone();
            assert_eq!(
                heard,
                vec![(true, true); questions],
                "the queries over {}",
                protocol.label()
            );
        }
    }

    /// A signed answer is Secure over every protocol, and costs the answer and three chain
    /// questions: the keys of the root, the DS set of `example` and its keys.
    #[tokio::test]
    async fn a_signed_answer_is_secure_over_every_protocol() {
        over_every_protocol(Case::Signed, Some(Validation::Secure), 4).await;
    }

    /// A record changed after it was signed is Bogus with the fault of the signature, over every
    /// protocol. The control of the case above: the same fixture, the same questions, and the
    /// opposite verdict.
    #[tokio::test]
    async fn a_changed_answer_is_bogus_over_every_protocol() {
        over_every_protocol(Case::Changed, Some(Validation::Bogus(Fault::Signature)), 4).await;
    }

    /// An answer whose signature an upstream removed is Bogus with `RrsigsMissing` once the zone
    /// is known to be signed, over every protocol. It costs one question more than the cases
    /// above: the SOA that tells where the zone starts.
    #[tokio::test]
    async fn a_stripped_answer_is_bogus_over_every_protocol() {
        over_every_protocol(
            Case::Stripped,
            Some(Validation::Bogus(Fault::RrsigsMissing)),
            5,
        )
        .await;
    }

    /// A server that fails every question gives a reply with nothing to judge, over every
    /// protocol, and the driver asks it nothing more. The pipeline skips the chase for a failure
    /// code in the same place.
    #[tokio::test]
    async fn a_failing_server_is_not_judged_over_any_protocol() {
        over_every_protocol(Case::Failing, None, 1).await;
    }

    /// A server that cuts the datagram short and answers in full over TCP on the same port: the
    /// way a client reaches TCP in use. Each question goes by UDP first, comes back with TC and
    /// no records, and goes again by TCP. The verdict is the Secure of the other protocols, and
    /// every question was asked once on each.
    #[tokio::test]
    async fn a_truncated_datagram_is_judged_by_the_answer_over_tcp() {
        let (fixture, anchors) = Fixture::of(Case::Signed);
        let (upstream, by_udp, by_tcp) = serve_truncating(&fixture).await;
        let state = judged(&upstream, rustls::RootCertStore::empty(), &anchors).await;
        assert_eq!(state, Ok(Some(Validation::Secure)));
        assert_eq!(by_udp.load(Ordering::SeqCst), 4, "questions by UDP");
        assert_eq!(by_tcp.load(Ordering::SeqCst), 4, "questions by TCP");
        assert_eq!(*fixture.heard.lock().unwrap(), vec![(true, true); 4]);
    }

    /// A server whose datagram side answers TC with empty sections, and whose TCP side on the
    /// same port answers from `fixture`. Gives the upstream, and how many questions came by UDP
    /// and by TCP.
    async fn serve_truncating(
        fixture: &Arc<Fixture>,
    ) -> (Upstream, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        use crate::dot::tests::{read_frame, write_frame};
        // The port of the datagram socket, taken again by a listener. Another process can hold
        // the same number for TCP, so the pair is tried again.
        let (socket, listener) = 'pair: {
            for _ in 0..20 {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let port = socket.local_addr().unwrap().port();
                if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
                    break 'pair (socket, listener);
                }
            }
            panic!("no port was free for both UDP and TCP");
        };
        let at = socket.local_addr().unwrap();
        let (by_udp, by_tcp) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let counting = Arc::clone(&by_udp);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                counting.fetch_add(1, Ordering::SeqCst);
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.flags = reply.flags.with_truncated(true);
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        let (fixture, counting) = (Arc::clone(fixture), Arc::clone(&by_tcp));
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (fixture, counting) = (Arc::clone(&fixture), Arc::clone(&counting));
                tokio::spawn(async move {
                    while let Some(query) = read_frame(&mut stream).await {
                        counting.fetch_add(1, Ordering::SeqCst);
                        write_frame(&mut stream, &fixture.respond(&query)).await;
                    }
                });
            }
        });
        (Upstream::udp([at]), by_udp, by_tcp)
    }
}
