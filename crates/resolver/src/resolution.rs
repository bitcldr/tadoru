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

mod pick;
mod race;
mod rank;
mod schedule;

pub use pick::{Judgement, RaceEnd, RaceJudge, RacePick, RaceRuling, pick_in_race};
pub use race::{Candidate, Entrant, Race};
pub use rank::{RaceFailure, fallback};

use std::time::Duration;

use dns_proto::{Message, Rcode};
use tadoru_core::Destination;
use tokio::time::Instant;

use crate::allowance::{Allowance, Budget};
// The tests below read it through `super::*`, as they did while the loop of attempts lived here.
#[cfg(test)]
use crate::allowance::Ceiling;
use crate::client::{Exchange, Sends, UpstreamClient};
use crate::error::UpstreamError;
use crate::health::{Heard, Probe, UpstreamHealth};
use crate::offer::Offer;
use crate::path::{Outcome, Path, Purpose, Step};
use crate::request::Request;
use crate::upstream::Upstream;
use schedule::{Begin, Schedule, Turn, Verdict};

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

/// What one attempt says about whether its upstream is there, for the latency selection, or `None`
/// where it says nothing.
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

/// What the reply of one exchange of the forwarding mode was, as the path of an answer records it.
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
/// and a refused certificate sent nothing and still spent the time of the client, and so did a
/// refusal of the proxy of the route. The health of the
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
                | UpstreamError::Http { .. }
                | UpstreamError::Proxy { .. })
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
    (server, protocol): (Destination, crate::UpstreamProtocol),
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
/// cancelled, or that could not be sent.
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

    /// The same, offering 1232 at most for a minute to a server that lost a larger datagram,
    /// reading and writing `marks` ([`UpstreamClient::with_payload_marks`]).
    #[must_use]
    pub fn with_payload_marks(mut self, marks: std::sync::Arc<crate::PayloadMarks>) -> Self {
        self.client = self.client.with_payload_marks(marks);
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
    /// measurements taken under another.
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
    /// question ends at the deadline of that question at the latest.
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
    /// `upstreams` is tried in the order given. The latency selection decides that order; here it
    /// is whatever the caller passed.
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
    /// rest, with the purpose `probe`.
    pub async fn resolve_traced(
        &self,
        request: &Request<'_>,
        upstreams: &[Upstream],
        health: &UpstreamHealth,
        path: &mut Path,
    ) -> Result<Message<'static>, UpstreamError> {
        self.resolve_within(request, upstreams, health, (None, None), None, path)
            .await
    }

    /// The same, ending at `until` at the latest, where that comes before the deadline. An attempt
    /// that `until` cuts short ends as any attempt that its deadline cuts short does, with its
    /// error and its sample. Each exchange is recorded in `path`, as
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
            (None, None),
            Some((until, Cut::Keeps)),
            path,
        )
        .await
    }

    /// [`Resolution::resolve_before`] where `until` holds a time, and [`Resolution::resolve_traced`]
    /// otherwise, each datagram offering what `offer`, the state of the client question, says. The
    /// pipeline gives one offer to the forwarded resolution and to each chain question of its
    /// chase, so a question that fell back to 1232 asks its chase at 1232 too.
    pub async fn resolve_offering(
        &self,
        request: &Request<'_>,
        upstreams: &[Upstream],
        health: &UpstreamHealth,
        until: Option<Instant>,
        offer: &Offer,
        path: &mut Path,
    ) -> Result<Message<'static>, UpstreamError> {
        let until = until.map(|until| (until, Cut::Keeps));
        self.resolve_within(request, upstreams, health, (None, Some(offer)), until, path)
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
            (budget, None),
            Some((until, Cut::GivesBack)),
            path,
        )
        .await
    }

    /// Send the server's own probe, `. NS`, to the upstream `claimed` holds, and settle its rest by
    /// what came back.
    ///
    /// The question is the server's, so no client chooses it. It goes over the route's transport,
    /// with the route's EDNS and DNSSEC bits, within what is left of the deadline. A reply of any
    /// kind ends the rest or the suspicion. Silence for a whole timeout starts a rest or lengthens
    /// one, and silence for less settles nothing, so the claim runs out and the next resolution
    /// asks again. It spends from `budget` where there is one, as any query of the resolution does,
    /// and its datagram offers what `offer`, the state of the question, says. A probe whose
    /// datagram of more than 1232 bytes is lost starts the fallback of the question.
    ///
    /// A probe that could not be sent, because the budget, the sockets or the deadline of this
    /// resolution kept it back, gives its claims back and answers why. That is this machine's
    /// cause, and the question says so rather than `resting`. A probe that is cancelled gives its
    /// claims back too, and so does one that `until` cut short where `cut` says so.
    ///
    /// A probe that sent something is a step of `path`, with the purpose `probe`: it costs the
    /// client its time and counts in the budget.
    async fn probe(
        &self,
        claimed: Claimed<'_>,
        upstreams: &[Upstream],
        budget: Option<&Budget>,
        offer: &Offer,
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
        }
        .offering(offer)
        .uncut(full);
        let probe_started = std::time::Instant::now();
        let outcome = self
            .client
            .resolve_within(&question, upstream, deadline, &sends)
            .await;
        record(
            path,
            &outcome,
            (address.peer().clone(), upstream.protocol()),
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
            address.peer(),
            upstream.protocol().label(),
            heard,
            Instant::now(),
        );
        Ok(())
    }

    /// [`Resolution::resolve_spending`], ending at `until` at the latest where there is one, and
    /// recording each exchange in `path`. Its [`Cut`] says what a probe that `until` cut short does
    /// with its claims. Each datagram offers what `offer` says, or the offer of `budget` where no
    /// offer is given.
    async fn resolve_within(
        &self,
        request: &Request<'_>,
        upstreams: &[Upstream],
        health: &UpstreamHealth,
        (budget, offer): (Option<&Budget>, Option<&Offer>),
        until: Option<(Instant, Cut)>,
        path: &mut Path,
    ) -> Result<Message<'static>, UpstreamError> {
        let mut schedule = Schedule::start(
            self,
            request,
            upstreams,
            health,
            (budget, offer),
            until,
            path,
        )
        .await?;
        // At least one attempt per upstream, whatever the retry count says. A
        // list of four upstreams and a count of two would otherwise leave the
        // fourth untried, and the caller would cache a failure that suppresses
        // the upstream that could have answered. The deadline still bounds the
        // wall time, and the allowance of each address still bounds what
        // any one server receives.
        for attempt in 0..self.attempts(upstreams.len()) {
            let turn = if attempt == 0 {
                Turn::First
            } else {
                Turn::Retry
            };
            let attempt = match schedule.begin(turn).await {
                Begin::Send(attempt) => attempt,
                Begin::Skip => continue,
                Begin::Stop => break,
            };
            let exchange = attempt.send().await;
            match schedule.end(&attempt, exchange, &[], path) {
                Verdict::Answer(answer) => return Ok(answer),
                Verdict::Failed => {}
                Verdict::Ends(error) | Verdict::NoSocket(error) => return Err(error),
            }
        }
        schedule.finish()
    }
}

#[cfg(test)]
pub(crate) mod tests;

/// The DNSSEC cases of the forwarding mode over every protocol of an upstream.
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
/// show here. The pipeline holds no encrypted upstream in its tests.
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

    /// Every way to ask an upstream, and the name that each case reports.
    const PROTOCOLS: [UpstreamProtocol; 6] = UpstreamProtocol::ALL;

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
                    serial: dns_proto::Serial::new(1),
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
                (Upstream::tcp_per_query([at]), none)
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
            UpstreamProtocol::Http3 => {
                use crate::http3_quic::tests::{NAME, raw, serve_h3};
                let mut server = raw(&[b"h3"], quinn::TransportConfig::default());
                let upstream = Upstream::http3(
                    rustls::pki_types::ServerName::try_from(NAME).unwrap(),
                    tadoru_core::UrlPath::parse("/dns-query").unwrap(),
                    [server.socket],
                );
                let roots = server.roots.clone();
                tokio::spawn(async move {
                    while let Some(connection) = server.connections.recv().await {
                        let fixture = Arc::clone(&fixture);
                        tokio::spawn(serve_h3(connection, move |query| {
                            let head = http::Response::builder()
                                .header(http::header::CONTENT_TYPE, "application/dns-message")
                                .body(())
                                .unwrap();
                            (head, fixture.respond(&query))
                        }));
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
            read_at: std::time::Instant::now(),
            support: Support::default(),
            failure_ttl: Duration::from_secs(60),
            seen: None,
        };
        loop {
            match chase.next(&trust, std::time::Instant::now()) {
                Chased::Ask(question) => {
                    let heard = ask(question.clone()).await;
                    chase.hear(&question, heard.as_ref().ok(), None);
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
