//! The root's servers, learned by asking one of them.
//!
//! The walk starts at the root, and with an empty store nothing says who the root's servers are.
//! Priming asks one address from a list of hints for the root's NS records, and stores the answer.
//! The hints are a way to reach one root server once. What the store keeps is what that server
//! said, with its own lifetime. The priming follows [RFC
//! 9609](https://datatracker.ietf.org/doc/html/rfc9609).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dns_proto::{Class, Message, Name, Question, RData, Rcode, Record, RecordType, Ttl};
use metrics::counter;
use rand::seq::SliceRandom;
use tadoru_core::{RecordSet, Validation};
use tokio::time::Instant as Deadline;

use crate::allowance::Allowance;
use crate::chain::Chain;
use crate::chase::{Chase, Chased, Speaker, Trust, Validator, Verdict};
use crate::client::{Ask, OnMismatch, Sends};
use crate::delegation::{Delegation, Known, Source, address_of, sendable};
use crate::delegations::Delegations;
use crate::error::UpstreamError;
use crate::inflight::{InFlight, Joined};
use crate::iterate::{Exchanged, Iteration, chain_fault};
use crate::path::{Outcome, Purpose};
use crate::request::{Recursion, Request};
use crate::resolution::error_outcome;
use crate::signature::CryptoBudget;
use crate::step::{Asked, Query, glue, is_alias};
use crate::telemetry::{PRIMING_FAILURES, PRIMINGS};
use crate::upstream::{UpstreamAddress, UpstreamProtocol};
use crate::walk::{Bound, Walk};

/// The addresses of the root servers, as the root zone's operator publishes them.
///
/// Taken from `https://www.internic.net/domain/named.root` on 2026-09-25. That file says it was
/// last updated on 2026-09-24, for root zone version 2026092401. One IPv4 and one IPv6 address for
/// each of the thirteen servers, A to M, in that order.
///
/// These are hints and nothing more. Priming asks one of them once, and the answer it gets is what
/// the walk uses. So an address that went stale costs one failed query at a cold start, and a list
/// a few years old still primes. Refreshing it is a task like refreshing any vendored data: fetch
/// the file, copy the addresses, and change the date above. A test holds the count, so an edit that
/// drops a line fails the build rather than the next cold start.
pub const ROOT_HINTS: [IpAddr; 26] = [
    v4(198, 41, 0, 4),
    v6([0x2001, 0x503, 0xba3e, 0, 0, 0, 0x2, 0x30]),
    v4(170, 247, 170, 2),
    v6([0x2801, 0x1b8, 0x10, 0, 0, 0, 0, 0xb]),
    v4(192, 33, 4, 12),
    v6([0x2001, 0x500, 0x2, 0, 0, 0, 0, 0xc]),
    v4(199, 7, 91, 13),
    v6([0x2001, 0x500, 0x2d, 0, 0, 0, 0, 0xd]),
    v4(192, 203, 230, 10),
    v6([0x2001, 0x500, 0xa8, 0, 0, 0, 0, 0xe]),
    v4(192, 5, 5, 241),
    v6([0x2001, 0x500, 0x2f, 0, 0, 0, 0, 0xf]),
    v4(192, 112, 36, 4),
    v6([0x2001, 0x500, 0x12, 0, 0, 0, 0, 0xd0d]),
    v4(198, 97, 190, 53),
    v6([0x2001, 0x500, 0x1, 0, 0, 0, 0, 0x53]),
    v4(192, 36, 148, 17),
    v6([0x2001, 0x7fe, 0, 0, 0, 0, 0, 0x53]),
    v4(192, 58, 128, 30),
    v6([0x2001, 0x503, 0xc27, 0, 0, 0, 0x2, 0x30]),
    v4(193, 0, 14, 129),
    v6([0x2001, 0x7fd, 0, 0, 0, 0, 0, 0x1]),
    v4(199, 7, 83, 42),
    v6([0x2001, 0x500, 0x9f, 0, 0, 0, 0, 0x42]),
    v4(202, 12, 27, 33),
    v6([0x2001, 0xdc3, 0, 0, 0, 0, 0, 0x35]),
];

const fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

const fn v6(segments: [u16; 8]) -> IpAddr {
    let [a, b, c, d, e, f, g, h] = segments;
    IpAddr::V6(Ipv6Addr::new(a, b, c, d, e, f, g, h))
}

/// Why a priming response is not one the walk can use.
///
/// Named rather than a flag, because the log line that says a root server answered something
/// strange has to say what.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The question section is not the root, NS and IN.
    OtherQuestion,
    /// A response code other than NOERROR.
    Failed(Rcode),
    /// AA clear, which is somebody other than a root server talking about the root.
    NotAuthoritative,
    /// Something in the authority section, which RFC 9609 section 4.1 says is empty.
    Authority,
    /// The TC bit, which says the response is part of one. The transport asks again over a
    /// stream for a truncated datagram, so this is a guard for a caller that did not.
    Truncated,
    /// NS records owned by another name than the root, which is a reply about another zone.
    OtherZone,
    /// A CNAME at the root beside its NS set, which is a response that says two things about one
    /// name (RFC 2181 section 10.1).
    Contradicts,
    /// No NS record of the root in the answer section, or none that is not an alias.
    NoServers,
    /// More servers or more addresses than the delegation store takes.
    TooLarge,
}

/// The root delegation a priming response carries, or why it is not one.
///
/// The rules of RFC 9609 section 4.1, in one function with no IO. The question first, because a
/// reply to somebody else's query is that whatever else it holds. Then the response code, the AA
/// bit and the empty authority section. Then the NS set, which has to be owned by the root and of
/// class IN. An echoed question proves what the sender read, and the records prove what it said,
/// so both are tested.
///
/// The two halves are ranked apart (RFC 2181 section 5.4.1). The NS set is from the answer section
/// of a reply with AA set, so it is `Source::Answer`. The addresses are from the additional
/// section, so they are `Source::Additional`, the same rank as glue. Only the addresses of names
/// the NS set holds are kept, which is the rule the walk holds for glue. A root server whose name
/// the reply shows to be an alias is dropped (RFC 2181 section 10.3).
///
/// Fewer than thirteen names is not a refusal (section 4.1), and neither is a response with no
/// addresses at all. Section 4.2 has the missing addresses asked for on their own.
pub fn primed(response: &Message<'_>, now: Instant) -> Result<Delegation, Refused> {
    let root = Name::root();
    let asked = match response.questions.as_slice() {
        [question] => {
            question.name.is_root()
                && question.qtype == RecordType::NS
                && question.qclass == Class::IN
        }
        _ => false,
    };
    if !asked {
        return Err(Refused::OtherQuestion);
    }
    if response.flags.truncated() {
        return Err(Refused::Truncated);
    }
    if response.rcode() != Rcode::NOERROR {
        return Err(Refused::Failed(response.rcode()));
    }
    if !response.flags.authoritative() {
        return Err(Refused::NotAuthoritative);
    }
    if !response.authorities.is_empty() {
        return Err(Refused::Authority);
    }

    let servers: Vec<&Record<'_>> = response
        .answers
        .iter()
        .filter(|record| record.class == Class::IN && record.record_type() == RecordType::NS)
        .collect();
    if servers.iter().any(|record| !record.name.is_root()) {
        return Err(Refused::OtherZone);
    }
    let aliased = response.answers.iter().any(|record| {
        record.class == Class::IN
            && record.record_type() == RecordType::CNAME
            && record.name.is_root()
    });
    if aliased {
        return Err(Refused::Contradicts);
    }
    let usable: Vec<Record<'static>> = servers
        .into_iter()
        .filter(|record| matches!(&record.rdata, RData::Ns(target) if !is_alias(response, target)))
        .map(|record| record.clone().into_owned())
        .collect();
    let set = RecordSet::new(usable).ok_or(Refused::NoServers)?;
    let targets: Vec<&Name<'static>> = set
        .rdata()
        .iter()
        .filter_map(|rdata| match rdata {
            RData::Ns(target) => Some(target),
            _ => None,
        })
        .collect();
    let addresses = glue(response, &root, &targets)
        .into_iter()
        .map(|set| Known::arrived(set, now, Source::Additional))
        .collect();
    let servers = Known::arrived(set, now, Source::Answer);
    let delegation = Delegation::new(root, servers, addresses).ok_or(Refused::NoServers)?;
    match Delegations::admits(&delegation) {
        true => Ok(delegation),
        false => Err(Refused::TooLarge),
    }
}

/// Why the walk has no root to start from.
///
/// Every variant is this server's own failure rather than the root's, so none is cached as a
/// failure of the root zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PrimingError {
    /// Every hint was asked, and none answered with a response the rules take.
    #[error("no root server answered the priming query, {tried} addresses tried")]
    Unreachable { tried: usize },
    /// A priming that failed against every hint a moment ago. The caller is refused at once
    /// rather than parked behind another round of timeouts.
    #[error("the last priming failed, and the retry floor has not passed")]
    Cooling,
    /// Too many questions are in flight to take this one.
    #[error("too many questions are in flight to prime")]
    Busy,
    /// The caller that was priming went away before it answered.
    #[error("the priming the query waited for was abandoned")]
    Abandoned,
    /// A bound of the caller's walk was reached while priming.
    #[error("the resolution reached its bound on {} while priming", .0.label())]
    Spent(Bound),
    /// The caller's deadline passed while priming.
    #[error("the resolution deadline passed while priming")]
    DeadlineSpent,
    /// The socket budget is full.
    #[error("all {limit} query sockets are in use")]
    NoSocketsLeft { limit: usize },
}

/// How long a failed priming holds the next one off, where nobody says otherwise.
///
/// A few seconds rather than a minute. A network with no route to any root then costs one failed
/// answer per query rather than a round of timeouts, and a route that came back is found quickly.
pub const DEFAULT_RETRY_FLOOR: Duration = Duration::from_secs(5);

/// The most direct queries one priming sends for the addresses a response left out, counted as
/// what went out rather than as exchanges.
///
/// Eight covers four names in both families. A root that answers with thirteen names and no
/// addresses is not worth twenty-six queries out of a client's budget of sixty-four, and the next
/// priming fills in more.
const MOST_CHASED: u32 = 8;

/// How many root servers with an address priming wants before it stops asking for more. Three
/// survives a dead server and a bad route, and one does not: one address is one way in, and losing
/// it loses the root.
const ENOUGH_SERVERS: usize = 3;

/// What a single-flight priming hands its waiters.
pub(crate) type Primed = Result<Delegation, PrimingError>;

/// What the chase of a priming reply says of the root NS set it carries.
enum RootVerdict {
    /// The verdict on the set.
    Judged(Verdict),
    /// No verdict: the walk does not validate, or the chase found no keys to judge with.
    Unjudged,
    /// A reply to a question of the chase had an alias chain that cannot be walked, so the hint
    /// that sent it is a hint whose answer the rules refuse.
    Unwalkable,
}

/// What priming shares between every query, behind the `Iteration` that owns it.
#[derive(Debug)]
pub(crate) struct Priming {
    pub(crate) hints: Vec<IpAddr>,
    pub(crate) inflight: Arc<InFlight<Primed>>,
    pub(crate) retry_floor: Duration,
    /// When the last priming that failed against every hint ended.
    pub(crate) failed_at: Mutex<Option<Instant>>,
    /// Whether the hints are asked in a random order. Always, but for a test that needs to know
    /// which hint is asked first.
    pub(crate) shuffled: bool,
}

impl Priming {
    pub(crate) fn new(hints: Vec<IpAddr>) -> Self {
        Self {
            hints,
            inflight: Arc::new(InFlight::quiet(1)),
            retry_floor: DEFAULT_RETRY_FLOOR,
            failed_at: Mutex::new(None),
            shuffled: true,
        }
    }

    fn cooling(&self, now: Instant) -> bool {
        let failed_at = match self.failed_at.lock() {
            Ok(failed_at) => *failed_at,
            Err(poisoned) => *poisoned.into_inner(),
        };
        failed_at.is_some_and(|at| now.saturating_duration_since(at) < self.retry_floor)
    }

    fn note(&self, outcome: &Primed, now: Instant) {
        let mut failed_at = match self.failed_at.lock() {
            Ok(failed_at) => failed_at,
            Err(poisoned) => poisoned.into_inner(),
        };
        match outcome {
            Ok(_) => *failed_at = None,
            // Only a priming that asked every hint starts the cooldown. One the caller's budget or
            // deadline cut short says nothing about the roots.
            Err(PrimingError::Unreachable { .. }) => *failed_at = Some(now),
            Err(_) => {}
        }
    }
}

impl Iteration {
    /// The root delegation, priming first where the store holds none that is usable.
    ///
    /// The one entry point to the root, and the walk calls it wherever it needs the root. So "only
    /// where it is needed" (RFC 9609 section 3.1) is a property of the code: a store that holds a
    /// live root answers without a query.
    ///
    /// `walk` is the caller's, so every query this sends is charged to the caller's budget.
    /// `deadline` is the caller's for the same reason: priming inside one client's query cannot
    /// outlive it. The first caller primes and every caller behind it waits for the same answer, so
    /// a cold start with a hundred clients sends one query. A waiter spends nothing, because it
    /// sent nothing.
    pub(crate) async fn root(
        &self,
        walk: &mut Walk,
        deadline: Deadline,
    ) -> Result<Delegation, PrimingError> {
        let root = Name::root();
        let held = |iteration: &Self| {
            iteration
                .delegations
                .closest(&root, RecordType::NS, std::time::Instant::now())
        };
        let key = Request::new(Question {
            name: root.clone(),
            qtype: RecordType::NS,
            qclass: Class::IN,
        });
        let priming = &self.priming;
        loop {
            if let Some(delegation) = held(self) {
                if ageing(&delegation, std::time::Instant::now()) {
                    self.refresh_behind(&delegation);
                }
                return Ok(delegation);
            }
            if priming.cooling(std::time::Instant::now()) {
                return Err(PrimingError::Cooling);
            }
            match priming.inflight.join(&key) {
                Joined::Leader(leader) => {
                    // The store and the cooldown again, now that this caller leads. Another leader
                    // can have primed, or failed, and gone between the tests above and the join.
                    // Found by review, and by a test that saw two primings for one cold start.
                    if let Some(delegation) = held(self) {
                        leader.finish(Ok(delegation.clone()));
                        return Ok(delegation);
                    }
                    if priming.cooling(std::time::Instant::now()) {
                        return Err(PrimingError::Cooling);
                    }
                    let outcome = self.prime(walk, deadline).await;
                    priming.note(&outcome, std::time::Instant::now());
                    leader.finish(outcome.clone());
                    return outcome;
                }
                Joined::Waiter(mut answer) => {
                    // The store again, after joining. The leader writes it before it sends, so the
                    // root is there to read without waiting for the channel.
                    if let Some(delegation) = held(self) {
                        return Ok(delegation);
                    }
                    let outcome = match tokio::time::timeout_at(deadline, answer.recv()).await {
                        Ok(Some(outcome)) => outcome,
                        // The leader went away without answering. Its own caller left, and
                        // this one still has time, so it asks again.
                        Ok(None) => continue,
                        Err(_) => return Err(PrimingError::DeadlineSpent),
                    };
                    match outcome {
                        // What the roots said is shared. What the leader's own budget, deadline or
                        // sockets did is the leader's, and this caller asks again rather than fail
                        // with a caller whose deadline was shorter. Found by review.
                        Ok(_) | Err(PrimingError::Unreachable { .. } | PrimingError::Cooling) => {
                            return outcome;
                        }
                        // The failure stays on the flight until the leader leaves. This waits for
                        // that, or it joined the same flight and read the same failure at once,
                        // again and again. Found by review.
                        Err(_) => {
                            if tokio::time::timeout_at(deadline, answer.ended())
                                .await
                                .is_err()
                            {
                                return Err(PrimingError::DeadlineSpent);
                            }
                            continue;
                        }
                    }
                }
                Joined::Refused => return Err(PrimingError::Busy),
            }
        }
    }

    /// One priming: every hint in a random order, until one answers with a response the rules
    /// take.
    ///
    /// The order is random because every root server answers the same question equally well, and a
    /// fixed order sends every resolver to one address (RFC 9609 section 3.2). No response, and a
    /// response the rules refuse, both move to the next hint (section 3.1). The query has RD clear,
    /// because a root server is not asked to recurse, and DO set only where the walk validates, so
    /// the root's NS set comes with its signatures.
    async fn prime(&self, walk: &mut Walk, deadline: Deadline) -> Primed {
        let hints = self.ordered(self.priming.hints.clone());
        self.prime_from(hints, walk, deadline).await
    }

    /// `addresses` in a random order, unless a test asked for the order given.
    fn shuffled(&self, mut addresses: Vec<IpAddr>) -> Vec<IpAddr> {
        if self.priming.shuffled {
            addresses.shuffle(&mut rand::rng());
        }
        addresses
    }

    /// `addresses` in the order a priming asks them: at random, in the families of the mode, and
    /// with the two families taking turns.
    ///
    /// Each caller orders its own list, because a refresh orders the stored addresses and the
    /// hints apart, so that no hint goes before a stored address. Found by review. The first
    /// version filtered the hints of a cold priming alone, and a refresh sent to IPv6 where it was
    /// disabled. Found by review as well.
    ///
    /// The two families take turns, IPv4 first and IPv6 first for `Preferred`, and each keeps
    /// its random order. In a random order two IPv6 hints in a row came up about one priming in
    /// four, on a network with an IPv6 route and no IPv6 connectivity. Two timeouts spend the whole
    /// resolution deadline. A live run found it.
    fn ordered(&self, addresses: Vec<IpAddr>) -> Vec<IpAddr> {
        alternated(
            self.shuffled(addresses)
                .into_iter()
                .filter(|address| self.family.reaches(*address))
                .collect(),
            self.family == crate::selection::Family::Preferred,
        )
    }

    /// Fetch the root again where its NS set is in the last tenth of its life, without making the
    /// caller wait.
    ///
    /// RFC 9609 section 3.1 allows a fetch before the set expires, and it sends that fetch to the
    /// addresses in the store rather than to the hints, so a stale hint costs nothing while the
    /// server runs. The hints come after them, because an outdated hint beats no root at all.
    ///
    /// It rides on a query rather than on a timer, because a timer wakes a server nobody is using.
    /// It is the same single-flight as a cold priming, so a busy server refreshes once, and it runs
    /// in a task of its own with a walk of its own: the caller already has the live set. A refresh
    /// that fails changes nothing. The live set stays until it dies, and the next query tries again.
    fn refresh_behind(&self, held: &Delegation) {
        let key = Request::new(Question {
            name: Name::root(),
            qtype: RecordType::NS,
            qclass: Class::IN,
        });
        let Joined::Leader(leader) = self.priming.inflight.join(&key) else {
            return;
        };
        let mut targets = self.ordered(
            held.addresses()
                .iter()
                .flat_map(|known| known.value().rdata())
                .filter_map(address_of)
                .filter(|address| sendable(*address))
                .collect(),
        );
        targets.dedup();
        let mut seen: Vec<IpAddr> = Vec::with_capacity(targets.len());
        targets.retain(|address| {
            let first = !seen.contains(address);
            seen.push(*address);
            first
        });
        for hint in self.ordered(self.priming.hints.clone()) {
            if !targets.contains(&hint) {
                targets.push(hint);
            }
        }
        let this = self.clone();
        tokio::spawn(async move {
            let mut walk = Walk::new(this.limits);
            let deadline = Deadline::now() + REFRESH_TIME;
            let outcome = this.prime_from(targets, &mut walk, deadline).await;
            match &outcome {
                Ok(_) => this.priming.note(&outcome, std::time::Instant::now()),
                // One place for every way a refresh fails, the budget and the deadline included,
                // so none of them is silent. The cooldown is left alone: the live set still
                // answers. Found by review.
                Err(error) => {
                    counter!(PRIMING_FAILURES).increment(1);
                    tracing::warn!(%error, "the root could not be fetched again before it expires");
                }
            }
            leader.finish(outcome);
        });
    }

    /// One priming against `targets`, in the order given. Each caller orders them with
    /// [`Self::ordered`].
    async fn prime_from(
        &self,
        targets: Vec<IpAddr>,
        walk: &mut Walk,
        deadline: Deadline,
    ) -> Primed {
        counter!(PRIMINGS).increment(1);
        let hints = targets;
        // DO where the walk validates, so the root's NS set comes with its signatures.
        let request = Request {
            dnssec_ok: self.validator.is_some(),
            ..Request::new(Question {
                name: Name::root(),
                qtype: RecordType::NS,
                qclass: Class::IN,
            })
        };
        let mut tried: Vec<IpAddr> = Vec::new();
        // One crypto budget for every hint, so hostile hints cannot multiply the work.
        let mut budget = CryptoBudget::default();
        for hint in hints {
            let socket = self.socket(hint);
            walk.permit().map_err(PrimingError::Spent)?;
            let now = Deadline::now();
            if now >= deadline {
                return Err(PrimingError::DeadlineSpent);
            }
            let exchange = self
                .client
                .exchange_counted(
                    Ask {
                        request: &request,
                        protocol: UpstreamProtocol::Udp,
                        address: &UpstreamAddress::plain(socket),
                        deadline: deadline.min(now + self.client.timeout()),
                        recursion: Recursion::Clear,
                        // Another hint answers as well as this one.
                        on_mismatch: OnMismatch::MoveOn,
                    },
                    // One question to each hint, once.
                    &Sends::within(Allowance::FULL).spending(walk.budget()),
                )
                .await;
            tried.push(hint);
            // The step of this question, a lookup of the servers of the root: no part of the
            // question the walk asks, whatever it is.
            let root = Name::root();
            let step = Exchanged::of(&exchange, socket, UpstreamProtocol::Udp, now.elapsed());
            let record = |walk: &mut Walk, outcome| {
                if let Some(step) = step {
                    step.record_as(walk, &root, &request, outcome, Purpose::Lookup);
                }
            };
            if let Err(error) = &exchange.reply {
                record(walk, error_outcome(error));
            }
            let reply = match exchange.reply {
                Ok(reply) => reply,
                Err(UpstreamError::NoSocketsLeft { limit }) => {
                    return Err(PrimingError::NoSocketsLeft { limit });
                }
                // A reply in another case counts against the refused-reply bound like any reply
                // the rules refuse. Found by review.
                Err(error @ UpstreamError::CaseMismatch { .. }) => {
                    tracing::debug!(%error, address = %hint, "a root hint replied in another case");
                    walk.refuse().map_err(PrimingError::Spent)?;
                    continue;
                }
                // A root hint that refuses EDNS replied, and a validating walk cannot use it.
                Err(error @ UpstreamError::EdnsRefused { .. }) => {
                    tracing::debug!(%error, address = %hint, "a root hint refused EDNS");
                    walk.refuse().map_err(PrimingError::Spent)?;
                    continue;
                }
                Err(error) => {
                    tracing::debug!(%error, address = %hint, "a root hint did not answer");
                    continue;
                }
            };
            let arrived = std::time::Instant::now();
            let mut delegation = match primed(&reply, arrived) {
                Ok(delegation) => {
                    record(walk, Outcome::Answer);
                    delegation
                }
                Err(reason) => {
                    record(walk, Outcome::Unusable);
                    tracing::debug!(?reason, address = %hint, "a root hint's answer was refused");
                    walk.refuse().map_err(PrimingError::Spent)?;
                    continue;
                }
            };
            match self
                .judge_root(walk, &reply, socket, deadline, &mut budget)
                .await?
            {
                RootVerdict::Judged(verdict)
                    if matches!(verdict.validation, Validation::Bogus(_)) =>
                {
                    tracing::debug!(address = %hint, "a root hint's NS set is Bogus");
                    walk.refuse().map_err(PrimingError::Spent)?;
                    continue;
                }
                // A Secure NS set lives no longer than its signatures allow (RFC 4035 section
                // 5.3.3). An opt-out set has a TTL too, and it caps the same way.
                RootVerdict::Judged(verdict) => {
                    if let Some(most) = verdict.sets.iter().filter_map(|judged| judged.ttl).min() {
                        delegation = capped(delegation, arrived, most);
                    }
                }
                RootVerdict::Unjudged => {}
                // The chase read the keys out of a reply that says two things about one name, so
                // its verdict would be one of two answers. The next hint is asked, as for a Bogus
                // set. The first version handed such a reply to the chase whole. Found by review.
                RootVerdict::Unwalkable => {
                    tracing::debug!(address = %hint, "a root hint sent an alias chain that cannot be walked");
                    walk.refuse().map_err(PrimingError::Spent)?;
                    continue;
                }
            }
            self.chase(walk, &mut delegation, socket, deadline).await?;
            // Stored before it is answered with, and only what the store takes is an answer. A
            // delegation it refuses is one no later walk could read, so the next hint gets the
            // question. Found by review. One already dead, such as a set with a time to live of
            // zero, is refused here too: merged, it changes nothing, and a refresh then reported the
            // old set as a new one. Found by review as well.
            let now = std::time::Instant::now();
            if delegation.servers().expires_at() <= now {
                continue;
            }
            if !self
                .delegations
                .insert(delegation.clone(), &Name::root(), now)
            {
                tracing::debug!(address = %hint, "a root hint's answer is not one the store takes");
                continue;
            }
            let Some(delegation) = self.delegations.closest(&Name::root(), RecordType::NS, now)
            else {
                continue;
            };
            tracing::info!(
                address = %hint,
                names = delegation.server_names().count(),
                addresses = delegation.addresses().iter().map(|known| known.value().count()).sum::<usize>(),
                "primed the root"
            );
            return Ok(delegation);
        }
        if Deadline::now() >= deadline {
            return Err(PrimingError::DeadlineSpent);
        }
        counter!(PRIMING_FAILURES).increment(1);
        let tried_text: Vec<String> = tried.iter().map(IpAddr::to_string).collect();
        tracing::warn!(
            tried = %tried_text.join(", "),
            "no root server answered the priming query"
        );
        Err(PrimingError::Unreachable { tried: tried.len() })
    }

    /// The verdict on the root NS set of a priming reply, judged with the root anchor,
    /// or `None` where the walk does not validate.
    /// A Bogus set is a useless reply, and the next hint is asked. The root's keys are asked of the
    /// server that answered, as the addresses are in [`Self::chase`], because the walk needs the
    /// root this builds. The addresses are not judged: the zone that holds the names of the public
    /// root servers is not signed.
    ///
    /// The chase keeps its links in a store of its own. One hint's forged keys then make no Bogus
    /// root for the hints after it, and for every answer after them. The walk proves the root's
    /// keys again, with one question. `budget` is the one every hint of this priming spends.
    async fn judge_root(
        &self,
        walk: &mut Walk,
        reply: &Message<'_>,
        socket: SocketAddr,
        deadline: Deadline,
        budget: &mut CryptoBudget,
    ) -> Result<RootVerdict, PrimingError> {
        let Some(validator) = &self.validator else {
            return Ok(RootVerdict::Unjudged);
        };
        let root = Name::root();
        let question = Question {
            name: root.clone(),
            qtype: RecordType::NS,
            qclass: Class::IN,
        };
        let alone = root_set_alone(reply);
        let chase =
            Chase::new(&alone, &question, Speaker::Zone(root)).with_budget(std::mem::take(budget));
        let (chase, verdict) = self
            .drive_root(walk, validator, chase, socket, deadline)
            .await;
        // Back on every exit, so a failed chase leaves no fresh budget behind it.
        *budget = chase.into_budget();
        verdict
    }

    /// The loop of [`Self::judge_root`]. A key set that no reply brought leaves the NS set for
    /// the chase of each answer to judge, and so does a clock the gate does not trust. A reply to a
    /// question of the chase whose alias chain cannot be walked ends it, as the walk reads such a
    /// reply ([`crate::iterate::unwalkable`]). The chase comes back on every exit.
    async fn drive_root(
        &self,
        walk: &mut Walk,
        validator: &Arc<Validator>,
        mut chase: Chase,
        socket: SocketAddr,
        deadline: Deadline,
    ) -> (Chase, Result<RootVerdict, PrimingError>) {
        let root = Name::root();
        let read_at = Instant::now();
        let system_time = std::time::SystemTime::now();
        let wall = validator.wall(&root, system_time, read_at);
        let anchors = validator.anchors.load();
        let negative = validator.negative.load_full();
        let scratch = Arc::new(Chain::default());
        loop {
            if Deadline::now() >= deadline {
                return (chase, Err(PrimingError::DeadlineSpent));
            }
            // On the blocking pool, as the walk does it, so the step owns what it reads.
            let (validator, anchors, negative, scratch) = (
                Arc::clone(validator),
                Arc::clone(&anchors),
                Arc::clone(&negative),
                Arc::clone(&scratch),
            );
            let stepped = chase
                .next_blocking(deadline, move |chase| {
                    let chains = |_: &Name<'_>| &*scratch;
                    let trust = Trust {
                        anchors: &anchors,
                        chains: &chains,
                        cuts: None,
                        wall,
                        negative: &negative,
                        system_time,
                        read_at,
                        support: validator.support,
                        failure_ttl: validator.failure_ttl,
                        // The chase of a priming reply keeps its links in a store of its own,
                        // which nothing else reads, so no flush has anything to drop here.
                        seen: None,
                    };
                    chase.next(&trust, Instant::now())
                })
                .await;
            let (back, next) = match stepped {
                Ok(stepped) => stepped,
                Err(late) => return (*late, Err(PrimingError::DeadlineSpent)),
            };
            chase = back;
            let asked = match next {
                Chased::Done(verdict) => return (chase, Ok(RootVerdict::Judged(verdict))),
                Chased::Unresolvable => return (chase, Ok(RootVerdict::Unjudged)),
                Chased::Ask(asked) => asked,
            };
            // The public tree hears nothing about a name of a forward, DS at a suffix included: the
            // question is not sent, as if its server were silent.
            if self.forward_owning(&asked.name).is_some() {
                chase.hear(&asked, None, None);
                continue;
            }
            if let Err(bound) = walk.permit() {
                return (chase, Err(PrimingError::Spent(bound)));
            }
            let now = Deadline::now();
            let request = Request {
                dnssec_ok: true,
                checking_disabled: true,
                ..Request::new(asked.clone())
            };
            let exchange = self
                .client
                .exchange_counted(
                    Ask {
                        request: &request,
                        protocol: UpstreamProtocol::Udp,
                        address: &UpstreamAddress::plain(socket),
                        deadline: deadline.min(now + self.client.timeout()),
                        recursion: Recursion::Clear,
                        on_mismatch: OnMismatch::Escalate,
                    },
                    // Each question of the chase once, to the server that primed.
                    &Sends::within(Allowance::FULL).spending(walk.budget()),
                )
                .await;
            // A question of the chain of the root's NS set, a chain step of the path.
            let step = Exchanged::of(&exchange, socket, UpstreamProtocol::Udp, now.elapsed());
            let record = |walk: &mut Walk, outcome| {
                if let Some(step) = step {
                    step.record_as(walk, &root, &request, outcome, Purpose::Chain);
                }
            };
            match exchange.reply {
                Ok(keys) => {
                    let read = Asked {
                        name: &asked.name,
                        qtype: asked.qtype,
                        zone: &root,
                        query: Query::Whole,
                    };
                    if chain_fault(&keys, read, &[]).is_some() {
                        record(walk, Outcome::Unusable);
                        return (chase, Ok(RootVerdict::Unwalkable));
                    }
                    record(
                        walk,
                        Outcome::of_reply(keys.rcode(), !keys.answers.is_empty()),
                    );
                    chase.hear(&asked, Some(&keys), None);
                }
                Err(UpstreamError::NoSocketsLeft { limit }) => {
                    return (chase, Err(PrimingError::NoSocketsLeft { limit }));
                }
                Err(error) => {
                    record(walk, error_outcome(&error));
                    chase.hear(&asked, None, None);
                }
            }
        }
    }

    /// Ask for the addresses a priming response left out, while fewer than three servers have one.
    ///
    /// Section 4.2 of RFC 9609: retrying the priming query helps nothing, because a server that
    /// leaves addresses out answers the same way again. So the names are asked for directly, in
    /// both families, of the server that answered. A root server is authoritative for the zone its
    /// own names live in, so it answers them itself, and the walk is not used, because the walk
    /// needs the root this is building.
    ///
    /// Bounded at eight queries, and every one spends from the caller's walk. A direct reply that
    /// fails the rules leaves that server unusable rather than failing the priming. An operator's
    /// own root is not always authoritative for its servers' names.
    async fn chase(
        &self,
        walk: &mut Walk,
        delegation: &mut Delegation,
        socket: SocketAddr,
        deadline: Deadline,
    ) -> Result<(), PrimingError> {
        // A server named under a `[[forward]]` is not asked about here, as the walk asks about no
        // name of a forward: the root servers are the public tree.
        let missing: Vec<Name<'static>> = delegation
            .server_names()
            .filter(|server| !reachable(delegation, server))
            .filter(|server| self.forward_owning(server).is_none())
            .cloned()
            .collect();
        let mut sent = 0;
        for server in missing {
            for rtype in [RecordType::A, RecordType::AAAA] {
                // Tested before every query rather than between names, so an answer that makes
                // three stops the chase at once. And the bound counts what went out, because one
                // exchange can send five. Found by review. The exchange gets what is left of the
                // bound as its allowance, so it stops inside it. A reserve of the most one
                // exchange sends stopped the chase after four ordinary queries, short of three
                // servers. Found by review.
                let known = delegation
                    .server_names()
                    .filter(|name| reachable(delegation, name))
                    .count();
                if known >= ENOUGH_SERVERS || sent >= MOST_CHASED {
                    return Ok(());
                }
                let request = Request::new(Question {
                    name: server.clone(),
                    qtype: rtype,
                    qclass: Class::IN,
                });
                walk.permit().map_err(PrimingError::Spent)?;
                let now = Deadline::now();
                if now >= deadline {
                    return Err(PrimingError::DeadlineSpent);
                }
                let exchange = self
                    .client
                    .exchange_counted(
                        Ask {
                            request: &request,
                            protocol: UpstreamProtocol::Udp,
                            address: &UpstreamAddress::plain(socket),
                            deadline: deadline.min(now + self.client.timeout()),
                            recursion: Recursion::Clear,
                            // The server that answered the priming is the only one asked here.
                            on_mismatch: OnMismatch::Escalate,
                        },
                        &Sends::within(Allowance::FULL.at_most(MOST_CHASED - sent))
                            .spending(walk.budget()),
                    )
                    .await;
                sent += exchange.queries;
                // The address of a server of the root, a lookup step of the path.
                if let Some(step) =
                    Exchanged::of(&exchange, socket, UpstreamProtocol::Udp, now.elapsed())
                {
                    let outcome = match &exchange.reply {
                        Ok(reply) => Outcome::of_reply(reply.rcode(), !reply.answers.is_empty()),
                        Err(error) => error_outcome(error),
                    };
                    step.record_as(walk, &Name::root(), &request, outcome, Purpose::Lookup);
                }
                let reply = match exchange.reply {
                    Ok(reply) => reply,
                    Err(UpstreamError::NoSocketsLeft { limit }) => {
                        return Err(PrimingError::NoSocketsLeft { limit });
                    }
                    Err(UpstreamError::CaseMismatch { .. }) => {
                        walk.refuse().map_err(PrimingError::Spent)?;
                        continue;
                    }
                    Err(_) => continue,
                };
                let arrived = std::time::Instant::now();
                if let Some(set) = direct(&reply, &request.question) {
                    let known = Known::arrived(set, arrived, Source::Answer);
                    delegation.take_address(known, arrived);
                }
            }
        }
        Ok(())
    }
}

/// The root NS set of a priming reply and its signatures, alone, which [`Iteration::judge_root`]
/// judges. Priming uses nothing else of the reply, and the chase of another signed set would ask
/// about its signer, which can be a name of a forward.
fn root_set_alone(reply: &Message<'_>) -> Message<'static> {
    let mut alone = reply.clone().into_owned();
    alone.answers.retain(|record| {
        record.name.is_root()
            && match &record.rdata {
                RData::Ns(_) => true,
                RData::Rrsig(signature) => signature.type_covered() == RecordType::NS,
                _ => false,
            }
    });
    alone.authorities.clear();
    alone.additionals.clear();
    alone
}

/// The delegation with its NS set living `most` at the longest from `arrived`, the life its
/// signatures allow.
///
/// The TTL of the set falls to `most` as well as its end, so the set says how long it lives.
/// [`ageing`] reads the last tenth of that life. The first version moved the end alone. A set
/// primed under an unconfirmed clock then lived 30 seconds against a TTL of 518400, and each root
/// lookup in those 30 seconds started a refresh. A live run found it.
fn capped(delegation: Delegation, arrived: Instant, most: Ttl) -> Delegation {
    let servers = delegation.servers();
    if servers.value().ttl() <= most {
        return delegation;
    }
    let set = servers.value().clone().with_ttl(most);
    let servers = Known::arrived(set, arrived, servers.source());
    let apex = delegation.apex().clone();
    let addresses = delegation.addresses().to_vec();
    Delegation::new(apex, servers, addresses).unwrap_or(delegation)
}

/// How long a refresh behind a query may take. It has a walk of its own and nobody waits for it,
/// so the caller's deadline does not apply. Long enough to get past a few dead stored addresses to
/// the hints, each of which costs a timeout. The first version gave it the 4 seconds of one query,
/// and two dead addresses spent them before a hint was asked. Found by review.
const REFRESH_TIME: Duration = Duration::from_secs(30);

/// Whether the root's NS set is in the last tenth of its life, which is when a query that touches
/// it fetches it again. The life is the TTL of the set, which [`capped`] lowers with its end.
///
/// A set of 30 seconds, primed under an unconfirmed clock, has a tenth of 3 seconds. A refresh
/// that meets a dead address first takes longer. Then the set dies, and the next query waits for
/// that refresh or primes cold. That costs one priming each 30 seconds, and the waiters share it. A window as long as
/// [`REFRESH_TIME`] covers the whole life, and a priming then follows each lookup. Review
/// proposed that window, and it was rejected for that reason.
fn ageing(root: &Delegation, now: Instant) -> bool {
    let servers = root.servers();
    let lifetime = Duration::from_secs(u64::from(servers.value().ttl().seconds()));
    let left = servers.expires_at().saturating_duration_since(now);
    left < lifetime / 10
}

/// Whether the delegation holds an address the walk sends to, for `server`.
fn reachable(delegation: &Delegation, server: &Name<'_>) -> bool {
    delegation
        .addresses()
        .iter()
        .filter(|known| known.value().name() == server)
        .flat_map(|known| known.value().rdata())
        .filter_map(address_of)
        .any(sendable)
}

/// The address set a direct reply carries, where it is the answer to exactly what was asked.
///
/// NOERROR, AA set, the question echoed, and nothing in the answer section but records of the name
/// and the type asked for, in class IN, and signatures over that set. A CNAME anywhere in it refuses
/// the reply, because RFC 2181 section 10.3 says a name server's name is not an alias.
///
/// A walk that validates asks with DO set, so a root that holds and signs the name of its own
/// server sends the signatures too. They are left out and not checked, as those of an address in the
/// additional section are. The signed data of a server at that address is judged as any other.
fn direct(reply: &Message<'_>, question: &Question<'_>) -> Option<RecordSet> {
    let echoed = matches!(reply.questions.as_slice(), [asked] if asked == question);
    if !echoed || reply.rcode() != Rcode::NOERROR || !reply.flags.authoritative() {
        return None;
    }
    let signs = |record: &Record<'_>| match &record.rdata {
        RData::Rrsig(signature) => signature.type_covered() == question.qtype,
        _ => false,
    };
    let exact = reply.answers.iter().all(|record| {
        record.class == Class::IN
            && record.name == question.name
            && (record.record_type() == question.qtype || signs(record))
    });
    if !exact {
        return None;
    }
    RecordSet::new(
        reply
            .answers
            .iter()
            .filter(|record| !signs(record))
            .map(|record| record.clone().into_owned())
            .collect(),
    )
}

/// `addresses` with the two families taking turns, IPv6 first where `six_first`, and each family
/// in the order it arrived. A family that runs out leaves the rest to the other.
fn alternated(addresses: Vec<IpAddr>, six_first: bool) -> Vec<IpAddr> {
    let (six, four): (Vec<IpAddr>, Vec<IpAddr>) = addresses.into_iter().partition(IpAddr::is_ipv6);
    let (first, second) = match six_first {
        true => (six, four),
        false => (four, six),
    };
    let mut first = first.into_iter();
    let mut second = second.into_iter();
    let mut turns = Vec::new();
    loop {
        match (first.next(), second.next()) {
            (None, None) => return turns,
            (one, other) => turns.extend(one.into_iter().chain(other)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Opcode, Question, Ttl};

    /// The families take turns, each in its own order, and the longer one finishes the list.
    #[test]
    fn the_families_take_turns() {
        let four = |last: u8| IpAddr::from([192, 0, 2, last]);
        let six = |last: u16| IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, last]);
        let mixed = vec![six(1), six(2), four(1), six(3), four(2)];
        assert_eq!(
            alternated(mixed.clone(), false),
            [four(1), six(1), four(2), six(2), six(3)]
        );
        assert_eq!(
            alternated(mixed, true),
            [six(1), four(1), six(2), four(2), six(3)]
        );
        assert_eq!(alternated(vec![four(1), four(2)], true), [four(1), four(2)]);
    }

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn ttl() -> Ttl {
        Ttl::new(518_400).unwrap()
    }

    fn ns(owner: &str, target: &str) -> Record<'static> {
        Record::new(name(owner), Class::IN, ttl(), RData::Ns(name(target)))
    }

    fn a(owner: &str, last: u8) -> Record<'static> {
        Record::new(
            name(owner),
            Class::IN,
            ttl(),
            RData::A(Ipv4Addr::new(192, 0, 2, last)),
        )
    }

    /// A response to the priming question, with `servers` named in the answer and an address in
    /// the additional section for each.
    fn response(servers: &[&str]) -> Message<'static> {
        let query = Message::query(
            1,
            Opcode::QUERY,
            Question {
                name: Name::root(),
                qtype: RecordType::NS,
                qclass: Class::IN,
            },
        );
        let mut response = Message::response_to(&query, 1232).into_owned();
        response.flags = response.flags.with_authoritative(true);
        for (index, server) in servers.iter().enumerate() {
            response.answers.push(ns(".", server));
            let last = u8::try_from(index + 1).unwrap();
            response.additionals.push(a(server, last));
        }
        response
    }

    fn thirteen() -> Vec<String> {
        (b'a'..=b'm')
            .map(|letter| format!("{}.root-servers.net", char::from(letter)))
            .collect()
    }

    fn named(servers: &[String]) -> Vec<&str> {
        servers.iter().map(String::as_str).collect()
    }

    /// The published list holds one IPv4 and one IPv6 address for each of the thirteen servers.
    /// An edit that drops a line fails here rather than at the next cold start.
    #[test]
    fn the_built_in_hints_hold_both_addresses_of_thirteen_servers() {
        assert_eq!(ROOT_HINTS.len(), 26);
        assert_eq!(
            ROOT_HINTS
                .iter()
                .filter(|address| address.is_ipv4())
                .count(),
            13
        );
        let mut distinct = ROOT_HINTS.to_vec();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), 26, "no address twice");
        assert!(
            ROOT_HINTS
                .iter()
                .all(|address| crate::delegation::sendable(*address)),
            "every hint is an address the walk sends to"
        );
    }

    #[test]
    fn a_good_response_becomes_a_delegation() {
        let servers = thirteen();
        let delegation = primed(&response(&named(&servers)), Instant::now()).unwrap();

        assert!(delegation.apex().is_root());
        assert_eq!(delegation.server_names().count(), 13);
        assert_eq!(delegation.addresses().len(), 13);
        assert_eq!(delegation.servers().source(), Source::Answer);
        assert!(
            delegation
                .addresses()
                .iter()
                .all(|known| known.source() == Source::Additional),
            "an additional record is never an answer"
        );
    }

    #[test]
    fn a_response_without_aa_is_refused() {
        let mut message = response(&["a.root-servers.net"]);
        message.flags = message.flags.with_authoritative(false);
        assert_eq!(
            primed(&message, Instant::now()),
            Err(Refused::NotAuthoritative)
        );
    }

    #[test]
    fn a_response_with_a_failure_code_is_refused() {
        let mut message = response(&["a.root-servers.net"]);
        message.set_rcode(Rcode::SERVFAIL);
        assert_eq!(
            primed(&message, Instant::now()),
            Err(Refused::Failed(Rcode::SERVFAIL))
        );
    }

    #[test]
    fn an_empty_answer_section_is_refused() {
        let mut message = response(&[]);
        message.additionals.push(a("a.root-servers.net", 1));
        assert_eq!(primed(&message, Instant::now()), Err(Refused::NoServers));
    }

    /// RFC 9609 section 4.1 read literally.
    #[test]
    fn a_non_empty_authority_section_is_refused() {
        let mut message = response(&["a.root-servers.net"]);
        message.authorities.push(ns(".", "a.root-servers.net"));
        assert_eq!(primed(&message, Instant::now()), Err(Refused::Authority));
    }

    /// Fewer than thirteen is normal, and the count is reported rather than judged.
    #[test]
    fn eleven_names_are_accepted() {
        let servers: Vec<String> = thirteen().into_iter().take(11).collect();
        let delegation = primed(&response(&named(&servers)), Instant::now()).unwrap();
        assert_eq!(delegation.server_names().count(), 11);
    }

    #[test]
    fn an_address_for_a_name_the_ns_set_does_not_hold_is_dropped() {
        let mut message = response(&["a.root-servers.net"]);
        message.additionals.push(a("bank.example", 66));
        let delegation = primed(&message, Instant::now()).unwrap();
        assert_eq!(delegation.addresses().len(), 1);
    }

    /// Section 4.2 has the missing addresses asked for on their own, so a response with none is
    /// still a delegation.
    #[test]
    fn a_response_with_no_addresses_is_accepted() {
        let mut message = response(&["a.root-servers.net", "b.root-servers.net"]);
        message.additionals.clear();
        let delegation = primed(&message, Instant::now()).unwrap();
        assert_eq!(delegation.server_names().count(), 2);
        assert!(delegation.addresses().is_empty());
    }

    #[test]
    fn a_response_answering_another_question_is_refused() {
        let mut message = response(&["a.root-servers.net"]);
        message.questions[0].name = name("com");
        assert_eq!(
            primed(&message, Instant::now()),
            Err(Refused::OtherQuestion)
        );
        message.questions[0].name = Name::root();
        message.questions[0].qtype = RecordType::A;
        assert_eq!(
            primed(&message, Instant::now()),
            Err(Refused::OtherQuestion)
        );
    }

    #[test]
    fn an_ns_set_owned_by_another_name_is_refused() {
        let mut message = response(&["a.root-servers.net"]);
        message.answers.push(ns("com", "a.gtld-servers.net"));
        assert_eq!(primed(&message, Instant::now()), Err(Refused::OtherZone));
    }

    /// A record of another class is not part of this namespace, in the NS set or in the addresses.
    #[test]
    fn a_record_of_another_class_is_not_read() {
        let mut message = response(&["a.root-servers.net"]);
        let mut chaos_ns = ns(".", "evil.example");
        chaos_ns.class = Class::CH;
        message.answers.push(chaos_ns);
        let mut chaos_address = a("a.root-servers.net", 66);
        chaos_address.class = Class::CH;
        message.additionals.push(chaos_address);

        let delegation = primed(&message, Instant::now()).unwrap();

        assert_eq!(delegation.server_names().count(), 1);
        assert_eq!(delegation.addresses_of(&name("a.root-servers.net")), 1);
    }

    /// A root server whose name the response shows to be an alias is dropped (RFC 2181 section
    /// 10.3).
    #[test]
    fn a_root_server_named_by_an_alias_is_dropped() {
        let mut message = response(&["a.root-servers.net", "b.root-servers.net"]);
        message.additionals.push(Record::new(
            name("b.root-servers.net"),
            Class::IN,
            ttl(),
            RData::Cname(name("elsewhere.example")),
        ));
        let delegation = primed(&message, Instant::now()).unwrap();
        let names: Vec<&Name<'static>> = delegation.server_names().collect();
        assert_eq!(names, [&name("a.root-servers.net")]);
    }

    /// More servers than the store takes is refused rather than cut.
    #[test]
    fn a_response_past_the_stores_counts_is_refused() {
        let servers: Vec<String> = (0..=Delegations::MAX_SERVERS)
            .map(|index| format!("s{index}.root-servers.net"))
            .collect();
        assert_eq!(
            primed(&response(&named(&servers)), Instant::now()),
            Err(Refused::TooLarge)
        );
    }

    #[test]
    fn a_truncated_response_is_refused() {
        let mut message = response(&["a.root-servers.net"]);
        message.flags = message.flags.with_truncated(true);
        assert_eq!(primed(&message, Instant::now()), Err(Refused::Truncated));
    }

    /// A CNAME at the root beside its NS set says two things about one name. Found by review.
    #[test]
    fn a_cname_at_the_root_is_refused() {
        let mut message = response(&["a.root-servers.net"]);
        message.answers.push(Record::new(
            Name::root(),
            Class::IN,
            ttl(),
            RData::Cname(name("elsewhere.example")),
        ));
        assert_eq!(primed(&message, Instant::now()), Err(Refused::Contradicts));
    }

    /// A server name below a DNAME is an alias of the rewritten name, so it is dropped like one
    /// under a CNAME. Found by review.
    #[test]
    fn a_root_server_below_a_dname_is_dropped() {
        let mut message = response(&["a.root-servers.net", "b.other-servers.net"]);
        let mut wire = Vec::new();
        name("elsewhere.example").write(&mut wire);
        message.additionals.push(Record::new(
            name("other-servers.net"),
            Class::IN,
            ttl(),
            RData::Dname(name("elsewhere.example")),
        ));
        let delegation = primed(&message, Instant::now()).unwrap();
        let names: Vec<&Name<'static>> = delegation.server_names().collect();
        assert_eq!(names, [&name("a.root-servers.net")]);
    }

    /// A repeated record is one record, so a response that repeats itself does not pass the
    /// store's counts for it. Found by review.
    #[test]
    fn repeated_records_count_once() {
        let mut message = response(&["a.root-servers.net"]);
        for _ in 0..Delegations::MAX_SERVERS {
            message.answers.push(ns(".", "a.root-servers.net"));
            message.additionals.push(a("a.root-servers.net", 1));
        }
        let delegation = primed(&message, Instant::now()).unwrap();
        assert_eq!(delegation.server_names().count(), 1);
        assert_eq!(delegation.addresses_of(&name("a.root-servers.net")), 1);
    }

    /// A root set capped by its signatures ages in the last tenth of the capped life. The first
    /// version read the tenth against the TTL it arrived with, 518400 seconds, so a set capped to
    /// 30 seconds was ageing from its first second. A live run found it.
    #[test]
    fn a_capped_root_ages_in_the_last_tenth_of_its_capped_life() {
        let arrived = Instant::now();
        let delegation = primed(&response(&["a.root-servers.net"]), arrived).unwrap();
        let delegation = capped(delegation, arrived, Ttl::new(30).unwrap());
        assert_eq!(delegation.servers().value().ttl().seconds(), 30);
        assert_eq!(
            delegation.servers().expires_at(),
            arrived + Duration::from_secs(30)
        );
        assert!(
            !ageing(&delegation, arrived + Duration::from_secs(1)),
            "most of its life left"
        );
        assert!(
            ageing(&delegation, arrived + Duration::from_secs(28)),
            "two seconds left"
        );
    }

    /// A cap at or past the TTL of the set changes nothing.
    #[test]
    fn a_cap_at_or_past_the_ttl_leaves_the_root_alone() {
        let arrived = Instant::now();
        let delegation = primed(&response(&["a.root-servers.net"]), arrived).unwrap();
        for most in [ttl(), Ttl::new(1_000_000).unwrap()] {
            let kept = capped(delegation.clone(), arrived, most);
            assert_eq!(kept.servers().value().ttl(), ttl());
            assert_eq!(
                kept.servers().expires_at(),
                delegation.servers().expires_at()
            );
        }
    }

    /// The capped TTL survives the store, which is where the live run read it. Found by review:
    /// the first test of the cap read the delegation before it was stored.
    #[test]
    fn a_capped_root_ages_the_same_out_of_the_store() {
        let arrived = Instant::now();
        let delegation = primed(&response(&["a.root-servers.net"]), arrived).unwrap();
        let store = Delegations::new(1 << 20);
        assert!(store.insert(
            capped(delegation, arrived, Ttl::new(30).unwrap()),
            &Name::root(),
            arrived
        ));
        let read = |after: u64| {
            let now = arrived + Duration::from_secs(after);
            let held = store.closest(&Name::root(), RecordType::NS, now).unwrap();
            ageing(&held, now)
        };
        assert!(!read(1), "most of its life left");
        assert!(read(28), "two seconds left");
    }

    /// The last tenth of a lifetime, at its edges.
    #[test]
    fn a_root_ages_in_the_last_tenth_of_its_life() {
        let now = Instant::now();
        let root = |lifetime: u32, left: Duration| {
            let servers = RecordSet::new(vec![Record::new(
                Name::root(),
                Class::IN,
                Ttl::new(lifetime).unwrap(),
                RData::Ns(name("a.root-servers.net")),
            )])
            .unwrap();
            Delegation::new(
                Name::root(),
                Known::new(servers, now + left, Source::Answer),
                Vec::new(),
            )
            .unwrap()
        };
        assert!(
            !ageing(&root(100, Duration::from_secs(50)), now),
            "half its life left"
        );
        assert!(
            !ageing(&root(100, Duration::from_secs(10)), now),
            "exactly a tenth left"
        );
        assert!(
            ageing(&root(100, Duration::from_secs(9)), now),
            "less than a tenth left"
        );
        assert!(ageing(&root(100, Duration::ZERO), now), "dead");
        assert!(
            !ageing(&root(0, Duration::ZERO), now),
            "a lifetime of zero has no last tenth"
        );
        assert!(!ageing(
            &root(u32::MAX >> 1, Duration::from_secs(u64::from(u32::MAX >> 2))),
            now
        ));
    }
}
