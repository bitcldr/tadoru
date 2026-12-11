//! The forwarder: its build, its race, the judge of a forwarded answer and its probe.

use crate::answer::{Answer, Cost};
use crate::cached::{Trigger, refreshes};
use crate::chase::{
    Cut, RebindRefusal, Rebound, Spend, alias_inside, chain_of, kept_before, traced_answer,
    upstream_of, upstream_of_walk, without_unread_bindings, without_volunteered,
};
use crate::policy::Policy;
use crate::route::{RouteKind, RouteWalk};
use crate::stop::Clock;
use crate::{
    DnsService, QueryContext, Settings, Unjudged, aged, bogus, on_budget, scoped, spent,
    spent_late, telemetry,
};
use cache::Cache;
use dns_proto::{Message, Name, Question, Rcode, RecordType, Ttl};
use metrics::counter;
use query_log::Source;
use resolver::{Request, Resolution, Upstream, UpstreamHealth, cacheable};
use std::sync::Arc;
use std::time::Instant;
use tadoru_core::{Generation, RecordSet, Via};

/// Everything the forwarding path is configured with.
///
/// One value rather than a builder method per setting. The upstream list, the
/// retry policy and the latency alpha are read together when the forwarder is
/// made, so setting them one at a time would mean whichever call came last
/// silently rebuilt what the others had decided.
#[derive(Debug, Clone)]
pub struct Forwarding {
    pub upstreams: Vec<Upstream>,
    /// The client and the retry policy, which carry the wait of one forwarder, the
    /// resolution deadline and the retry count. The ordinary list and each `[[forward]]` share
    /// them, and so does a stub whose servers are reached through a forwarder. The binary builds
    /// them from `forwarder_timeout_ms` and `forwarder_retries`, which fall back to
    /// `upstream_timeout_ms` and `max_retries`. A walk takes only the deadline from them: its own
    /// client carries its timeout.
    pub resolution: Resolution,
    /// How far one measurement moves an upstream's average, in hundredths.
    pub latency_alpha: u32,
    /// How many upstreams a question that a client waits for goes to at once
    /// (`forwarder_concurrency`). The ordinary list and each `[[forward]]` share it.
    pub concurrency: Concurrency,
    /// The proxy routes of the revision (`tadoru_core::Routes`, not a route of DNS such as a
    /// `[[forward]]` or a stub). The binary builds `upstreams` with them, and the pipeline builds
    /// the upstreams of each `[[forward]]` with them, so each entry takes the route of its whole
    /// entry. Direct by default.
    pub routes: tadoru_core::Routes,
}

impl Forwarding {
    /// Forward to these upstreams, with the defaults for everything else.
    pub fn to(upstreams: Vec<Upstream>) -> Self {
        Self {
            upstreams,
            resolution: Resolution::default(),
            latency_alpha: u32::try_from(resolver::DEFAULT_ALPHA_PERCENT).unwrap_or(20),
            concurrency: Concurrency::One,
            routes: tadoru_core::Routes::direct(),
        }
    }
}

/// How many upstreams of a route a forwarded question that a client waits for goes to at once.
/// An enum,
/// because the setting has two values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Concurrency {
    /// One at a time, as before the race.
    #[default]
    One,
    /// Two at a time, in a race whose first reply that passes judgement wins.
    Two,
}

/// What answers a name nothing else covers: the walk from the root, the upstream list, or nothing.
///
/// The walk travels as a [`Forwarder`] because everything after the answer arrives is the same for
/// both: the rebinding test, the scrub of what nobody asked about, the cache and the failure cache.
/// So a walked answer passes every rule a forwarded one does, and one code path holds them.
///
/// The walk borrows the answer cache and this policy's generation. It reads a denial of a
/// shortened name there before asking about it, and it writes the denials shortened queries meet,
/// which carry no address and no alias.
pub(crate) fn build_ordinary(
    settings: &Settings,
    keep: Option<&Forwarder>,
    (cache, generation): (&Arc<Cache>, Generation),
    flushes: &Arc<tadoru_core::Flushes>,
) -> Option<Arc<Forwarder>> {
    match settings.recurse() {
        Some(walk) => {
            // The walk asks the public tree about no name of a forward, and it stops at an alias
            // into one, so the forward answers for it. A reload builds this again, so the names
            // follow the forwards in force.
            let forwarded = settings
                .forwards
                .iter()
                .map(|forward| forward.suffix().clone());
            let walk = walk
                .clone()
                .caching(Arc::clone(cache), generation)
                .with_flushes(Arc::clone(flushes))
                .with_forwarded(forwarded.collect());
            let walk = match &settings.dnssec {
                Some(validator) => walk.with_validator(Arc::clone(validator)),
                None => walk,
            };
            Some(Arc::new(Forwarder {
                walk: Some(RouteWalk::Root(walk)),
                validator: settings.dnssec.clone(),
                ..forwarder_of(&settings.forwarding, None)
            }))
        }
        None => build_forwarder(&settings.forwarding, keep).map(|forwarder| {
            match (&settings.dnssec, Arc::try_unwrap(forwarder)) {
                (Some(validator), Ok(forwarder)) => Arc::new(Forwarder {
                    validator: Some(Arc::clone(validator)),
                    resolution: forwarder.resolution.clone().with_dnssec(true),
                    ..forwarder
                }),
                (_, Ok(forwarder)) => Arc::new(forwarder),
                (_, Err(shared)) => shared,
            }
        }),
    }
}

/// Build the forwarder a forwarding configuration asks for.
///
/// `keep` is the forwarder in force when its latency history is still about the
/// same upstreams under the same rules, and `None` when it is not.
fn build_forwarder(forwarding: &Forwarding, keep: Option<&Forwarder>) -> Option<Arc<Forwarder>> {
    if forwarding.upstreams.is_empty() {
        // Nowhere to forward to, so no recursion is offered. Not the same as an
        // unchanged list: dropping the forwarder is the change.
        return None;
    }
    Some(Arc::new(forwarder_of(forwarding, keep)))
}

/// The forwarder itself, for a caller that already knows there is something to forward to.
///
/// Split out of [`build_forwarder`] so the per-suffix path needs no `Option`. A `[[forward]]`
/// always names a destination, because `config` refuses one without. Its routed build can still
/// give it no upstream, such as for an entry of the named form on a direct route.
/// Such a forward stays in place with an empty list and
/// answers SERVFAIL for its names. It never falls through to the walk or to the ordinary list.
pub(crate) fn forwarder_of(forwarding: &Forwarding, keep: Option<&Forwarder>) -> Forwarder {
    forwarder_on(forwarding, keep, "ordinary")
}

/// [`forwarder_of`] for the route that `route` names in the log lines and the counter of a rest
/// of its upstreams: the suffix of a `[[forward]]`, or `ordinary`. A router that two routes list
/// rests on each apart, and a line that named no route sent an operator to the wrong one.
pub(crate) fn forwarder_on(
    forwarding: &Forwarding,
    keep: Option<&Forwarder>,
    route: &str,
) -> Forwarder {
    let health = match keep {
        Some(old) => Arc::clone(&old.health),
        None => Arc::new(
            UpstreamHealth::new(&forwarding.upstreams)
                .with_alpha(forwarding.latency_alpha)
                .with_route(route),
        ),
    };
    Forwarder {
        suffix: None,
        exempt: None,
        walk: None,
        validator: None,
        resolution: forwarding.resolution.clone(),
        upstreams: forwarding.upstreams.clone(),
        health,
        epoch: 0,
        concurrency: forwarding.concurrency,
        rests_on_stop: false,
    }
}

/// The upstream list and the policy for spending it.
#[derive(Debug)]
pub(crate) struct Forwarder {
    /// The `[[forward]]` suffix this client belongs to, or `None` for the ordinary upstream list.
    ///
    /// A log line names it, because a router that stops answering makes every name under its suffix
    /// SERVFAIL, and a line without it sends an operator to the wrong upstream.
    pub(crate) suffix: Option<Name<'static>>,
    /// The suffix this destination is allowed to answer private addresses for.
    ///
    /// `Some` only where the entry set `rebind_protection = false`, so a forward is as guarded as the
    /// ordinary list until an operator says otherwise. It is the suffix rather than a flag, because
    /// the exemption reaches the names this destination answers for and no further. Review found a
    /// flag exempting the whole answer, which let one reply put a private address in the cache under
    /// any name at all.
    ///
    /// Not the whole rule, and not the whole subtree either. [`Policy::exempts`] asks whether the
    /// forward covering a record's own name is this one, so a nested forward keeps its own names
    /// whatever its setting is.
    pub(crate) exempt: Option<Name<'static>>,
    /// The walk, where this route walks rather than forwards: the walk from the root of the
    /// ordinary route where this server recurses, or the walk of a stub zone. `upstreams` is then
    /// empty, and `resolution` gives the walk its deadline.
    pub(crate) walk: Option<RouteWalk>,
    /// What this route validates with, with its own chain store, where validation is on. The
    /// walk carries the same one inside `walk`.
    pub(crate) validator: Option<Arc<resolver::Validator>>,
    pub(crate) resolution: Resolution,
    pub(crate) upstreams: Vec<Upstream>,
    /// How fast each of them has been answering. Read on every query and
    /// written on every answer, so it holds one atomic per upstream rather
    /// than anything a lock would guard.
    ///
    /// Behind an `Arc` so a reload that changed nothing it was measured against
    /// can keep it. Latency is measured rather than configured, and a new one
    /// starts with no samples at all, which sends the next queries to whichever
    /// upstream comes first rather than to the one answering fastest. What it is
    /// measured against is the upstream list, the alpha and the timeout, and
    /// [`DnsService::reload`] compares all three.
    pub(crate) health: Arc<UpstreamHealth>,
    /// The trust epoch of the route of a stub or a validating `[[forward]]`, and 0 for every other
    /// route. It moves where the chain store of the route is new, and the part of the cache and the
    /// spans of the route carry it ([`Forwarder::partition`], [`Forwarder::via`]). So an answer or a
    /// span that the old store proved, one that lands after the reload included, is never read
    /// under the new store. Review found such a proof read.
    pub(crate) epoch: u64,
    /// Whether a question that a client waits for races two upstreams of this route.
    pub(crate) concurrency: Concurrency,
    /// Whether the walk of this route can reach a server through the route that a secondary copy
    /// gave it, which serves only until the deadline of the copy, or names a server in a zone with
    /// a published stop, whose lift moves no cache generation for a primary. Work that sends
    /// through such a route marks its clock, so its answer goes into no store that another query
    /// reads.
    pub(crate) rests_on_stop: bool,
}

/// What one probe of a negative trust anchor found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probed {
    /// Every reply is Secure or Insecure. The chain works again, so the entry can end.
    Fixed,
    /// A reply is Bogus, so the names are still broken.
    Broken,
    /// No reply came, or this server could not decide the state of a reply.
    Failed,
    /// Nothing was asked. No route validates the name, a zone this server holds answers it, or
    /// the server has no place left for background work.
    Skipped,
}

impl Probed {
    /// The word of this outcome, which is the `outcome` label of [`telemetry::NTA_PROBES`].
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fixed => "fixed",
            Self::Broken => "broken",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }

    /// The outcome of these states, one per server asked, and `None` where a server gave no
    /// reply. One Bogus reply keeps the entry, whatever the others say. A server that gives no
    /// reply is not evidence either way, so it does not keep the entry. Otherwise one address
    /// with no route, such as an IPv6 address on a host with no IPv6, keeps it for ever. A lift
    /// still needs at least one reply. No state at all means that nothing was asked.
    pub(crate) fn of(states: &[Option<tadoru_core::Validation>]) -> Self {
        use tadoru_core::Validation;
        if states.is_empty() {
            return Self::Skipped;
        }
        let replies: Vec<&Validation> = states.iter().flatten().collect();
        if replies
            .iter()
            .any(|state| matches!(state, Validation::Bogus(_)))
        {
            return Self::Broken;
        }
        let fixed = !replies.is_empty()
            && replies
                .iter()
                .all(|state| matches!(state, Validation::Secure | Validation::Insecure(_)));
        match fixed {
            true => Self::Fixed,
            false => Self::Failed,
        }
    }
}

impl Forwarder {
    /// The part of the cache this route reads and writes under `generation`: the part of its stub
    /// for the route of a stub, the part of its suffix for every `[[forward]]`, each at the trust
    /// epoch of the route, and the shared part for the ordinary route. A private answer under a
    /// stub and a public one for the same name are two entries, and neither route reads the other.
    /// The answers of a validating forward rest on the DS set of the route above it, so a new chain
    /// store moves its epoch, and the rest of the cache stays.
    ///
    /// A forward that does not validate has its part too, at epoch 0. A router answers for its
    /// suffix, and its answer can hold an alias to a public name and an address there, or a denial
    /// of it. In the shared part that answer answered every client of the ordinary route, and the
    /// ordinary route's view of a name under the suffix answered the forward. Where the ordinary
    /// route validates, it served the router's set as it was, unchecked. The stub arm stays first,
    /// because the walk of a stub has a suffix of its own. Found by
    /// review.
    ///
    /// The part borrows the name of the route, so a query that names its part copies nothing. A
    /// store that keeps the part owns a copy ([`tadoru_core::Partition::into_owned`]).
    pub(crate) fn partition(&self, generation: Generation) -> tadoru_core::Partition<'_> {
        match (&self.walk, &self.suffix) {
            (Some(RouteWalk::Stub(walk)), _) => {
                tadoru_core::Partition::in_stub(generation, walk.start().apex().borrowed())
                    .at_epoch(self.epoch)
            }
            (None, Some(suffix)) => {
                tadoru_core::Partition::in_forward(generation, suffix.borrowed())
                    .at_epoch(self.epoch)
            }
            _ => generation.into(),
        }
    }

    /// The kind of this route, as the chase of an alias names the route that answered: the stub of
    /// its walk, its `[[forward]]`, or the ordinary route.
    pub(crate) fn kind(&self) -> RouteKind {
        match (&self.walk, &self.suffix) {
            (Some(RouteWalk::Stub(walk)), _) => RouteKind::Stub(walk.start().apex().clone()),
            (_, Some(suffix)) => RouteKind::Forward(suffix.clone()),
            (_, None) => RouteKind::Ordinary,
        }
    }

    /// The route of the names this destination answers, which keeps the spans of one route from
    /// answering a name of another.
    /// `Policy::route` picks the destination, so its suffix is the route: the apex of the walk of a
    /// stub, or the suffix of a `[[forward]]`. A stub and a forward at one name are two routes,
    /// so neither reads the spans of the other. It borrows the name of the route, as
    /// [`Forwarder::partition`] does.
    pub(crate) fn via(&self) -> Via<'_> {
        match (&self.walk, &self.suffix) {
            (Some(RouteWalk::Stub(walk)), _) => {
                Via::Stub(walk.start().apex().borrowed(), self.epoch)
            }
            (_, Some(suffix)) => Via::Forward(suffix.borrowed(), self.epoch),
            (_, None) => Via::Upstream,
        }
    }

    /// Ask upstream, and turn what comes back into an answer for the client.
    ///
    /// The upstream's answer is not passed through whole. Its identifier,
    /// question section, and OPT record belong to the exchange between us and
    /// that upstream, and the response template rebuilds all three for the
    /// client. What crosses over is the data: the response code, the answer
    /// records, and the authority section a negative answer needs.
    ///
    /// Where this route validates, the reply is judged by the chain of trust before `cacheable`
    /// reads it. `policy` routes the chain questions.
    ///
    /// `spend` is the deadline and the budget of the client question this resolution answers a
    /// part of, where it can cross routes. Its chase spends from that budget. A later half
    /// ends at that deadline at the latest, as an upper bound of the resolution's own clock.
    ///
    /// `traced` says whether the query log will store the path of this answer: the log is on and
    /// `store_names` is on. Otherwise the path is off, and records nothing and costs nothing.
    ///
    /// `waited` says whether a client waits on the question. The offer of a question that nobody
    /// waits on, a prefetch or work of the server, says so, and every walk of the question reads
    /// it: the walk of this route, the lookups inside it, and the chain questions of the chase of
    /// its reply on any route. Each walks as with `recursion_parallel` 1, whatever the setting
    /// says, so it sends no group, and it keeps the hedge and the race of two families of a walk
    /// at 1.
    ///
    /// `clock` is the clock of the work. A route that a copy gave marks it here, before anything
    /// goes out through it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn forward_for(
        &self,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        seen: Option<(tadoru_core::Seen, &Arc<tadoru_core::Flushes>)>,
        spend: Option<&Spend>,
        (traced, waited): (bool, bool),
        clock: &Clock,
    ) -> Answer<'static> {
        if self.rests_on_stop {
            clock.touch();
        }
        let path = || match traced {
            true => resolver::Path::new(),
            false => resolver::Path::off(),
        };
        if let Some(walk) = &self.walk {
            // The deadline of the question, where this is a later half of it.
            let until = spend
                .filter(|spend| spend.later())
                .map(|spend| spend.deadline);
            // The path of the walk, and of the chase of a stub's reply, as for a forward.
            let mut path = path();
            let answer = self
                .recurse(
                    walk,
                    request,
                    policy,
                    seen,
                    (spend, until),
                    (waited, clock),
                    &mut path,
                )
                .await;
            // The server whose reply ended the walk, as for a forward: a referral before it, a
            // server silent after it, a lookup and a chain question are never it. Only where the
            // answer is the walk's: a SERVFAIL that this server wrote, because the walk failed or a
            // budget ran out, is no server's reply.
            let upstream = match answer.source {
                Source::Recursed => upstream_of_walk(&path),
                _ => None,
            };
            return Answer { upstream, ..answer }.with_path(path);
        }
        // The path of this query: each attempt, and each chain question of the chase, whatever the
        // answer is, a failure included.
        let mut path = path();
        let answer = self
            .forward_traced(request, policy, seen, spend, (waited, clock), &mut path)
            .await;
        // The upstream whose reply the client got: the last attempt that a server replied to, a
        // failure code included. A later attempt that timed out does not hide it, and a chain
        // question is never it (`resolver::Path::answered`). Only where the answer stays the
        // upstream's: a SERVFAIL that this server wrote, because a chain question failed or a
        // budget ran out, is no upstream's reply, and its path says what happened.
        let upstream = match answer.source {
            Source::Forwarded => upstream_of(Some(&path)),
            _ => None,
        };
        Answer { upstream, ..answer }.with_path(path)
    }

    /// [`Forwarder::forward_for`] over the upstreams, recording each exchange in `path`: the
    /// resolution, then [`Forwarder::judge`] of its reply or [`Forwarder::unanswered`] of its error,
    /// with the one [`Judging`] of the question.
    async fn forward_traced(
        &self,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        seen: Option<(tadoru_core::Seen, &Arc<tadoru_core::Flushes>)>,
        spend: Option<&Spend>,
        (waited, clock): (bool, &Clock),
        path: &mut resolver::Path,
    ) -> Answer<'static> {
        let judging = self.judging(spend, waited);
        let resolved = self
            .resolution
            .resolve_offering(
                request,
                &self.upstreams,
                &self.health,
                judging.until,
                &judging.offer,
                path,
            )
            .await;
        match resolved {
            Ok(reply) => {
                let arrived = Instant::now();
                let alone = judging.inherited;
                self.judge(
                    reply,
                    arrived,
                    &judging,
                    alone,
                    request,
                    (policy, clock),
                    seen,
                    spend,
                    path,
                )
                .await
                .answer
            }
            Err(error) => self.unanswered(error, &judging),
        }
    }

    /// The race of `request` over the upstreams of this route, with the one [`Judging`] of the
    /// question, which comes back whatever the race answers, so the error of a race that could not
    /// start is read with it. Its probe, where a rest is due, goes into `path`.
    async fn race<'a>(
        &'a self,
        request: &'a Request<'a>,
        spend: Option<&Spend>,
        path: &mut resolver::Path,
    ) -> (Judging, Result<resolver::Race<'a>, resolver::UpstreamError>) {
        // Only a question that a client waits on races.
        let judging = self.judging(spend, true);
        let race = self
            .resolution
            .race(
                request,
                &self.upstreams,
                &self.health,
                judging.until,
                &judging.offer,
                path,
            )
            .await;
        (judging, race)
    }

    /// What one forwarded question fixes at its start, for the resolution and for the judgement of
    /// each reply: its deadlines, its `until`, its offer, and whether a budget that runs out fails
    /// it alone. A race judges each candidate with the same one, so no candidate gets a fresh
    /// deadline.
    ///
    /// `waited` says whether a client waits on the question, which its offer then carries.
    pub(crate) fn judging(&self, spend: Option<&Spend>, waited: bool) -> Judging {
        // The deadline of the question, where this is a later half of it.
        let until = spend
            .filter(|spend| spend.later())
            .map(|spend| spend.deadline);
        // Whether this later half got less than a whole budget, which only then fails alone.
        let inherited = until.is_some() && spend.is_some_and(Spend::reduced);
        // One deadline for the resolution and the chase of its reply.
        let own = tokio::time::Instant::now() + self.resolution.deadline();
        let deadline = until.map_or(own, |until| until.min(own));
        // One offer for the resolution and the chase of its reply, so a question whose datagram of
        // more than 1232 bytes was lost asks each chain question at 1232 too. Where the
        // question crosses routes, every half shares the offer of its spend.
        let offer = offer_of(spend, waited);
        Judging {
            own,
            deadline,
            until,
            offer,
            inherited,
        }
    }

    /// Judge `reply`, which arrived at `arrived`, as the answer of `request`: the exit of an alias
    /// chain that leaves the route, the chase of validation where this route validates, what the
    /// cache can keep, and the ageing of the records by the time since `arrived`. A reply that
    /// waited while another was judged is aged for that wait too.
    ///
    /// `alone` says that a budget that runs out in this chase fails this question alone, with
    /// `spent()`: a later half whose share was reduced, and in a race a candidate after another
    /// whose share was reduced. The answer comes with why it fails, where it does, for the rank of
    /// a race where no candidate passes.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn judge(
        &self,
        reply: Message<'static>,
        arrived: Instant,
        judging: &Judging,
        alone: bool,
        request: &Request<'_>,
        (policy, clock): (&Arc<Policy>, &Clock),
        seen: Option<(tadoru_core::Seen, &Arc<tadoru_core::Flushes>)>,
        spend: Option<&Spend>,
        path: &mut resolver::Path,
    ) -> ForwardJudged {
        // A chain that leaves this route for a name that the route does not answer is judged as
        // the aliases before that name, and nothing of it is kept, what it said past that name
        // included: the pipeline asks that name on its own route ([`Policy::exit_of`]). A chain
        // into a name of a `[[forward]]` leaves on every route, so an upstream cannot answer for a
        // name that the operator sent to a forward. A chain with nothing at its end, or with a
        // denial of the ordinary route there, leaves only where this route validates, so a server
        // with validation off answers it as before.
        let exit = (!resolver::is_failure_code(reply.rcode()))
            .then(|| {
                policy.exit_of(
                    &reply.answers,
                    &reply.authorities,
                    reply.rcode(),
                    &request.question,
                    (request.dnssec_ok, self.validator.is_some()),
                    (&self.kind(), clock),
                )
            })
            .flatten();
        // A DNAME kept before the exit that also rewrites the name of the exit says what that name
        // leads to, and the answer of the other route there would contradict it. Neither half can
        // go, so the answer fails closed: SERVFAIL, not cached, and nobody is asked past the cut.
        // Review found such a DNAME kept beside the answer of the forward.
        if exit
            .as_ref()
            .is_some_and(|exit| exit.rewritten_in(&reply.answers))
        {
            return ForwardJudged::failed(
                Unjudged::Unknown.answer(),
                Failure::Unjudged(Unjudged::Unknown),
            );
        }
        // A failure code carries nothing to judge.
        let verdict = match &self.validator {
            Some(validator) if !resolver::is_failure_code(reply.rcode()) => {
                let speaker = resolver::Speaker::Resolver;
                let chase = match &exit {
                    Some(exit) => {
                        let mut before = reply.clone();
                        before.answers = kept_before(&reply.answers, &exit.used);
                        match exit.chased || request.question.qtype == RecordType::ANY {
                            // An answer of ANY cut at the name of a forward is its aliases, as
                            // the half of a chase is.
                            true => resolver::Chase::aliases(&before, speaker),
                            // An answer of RRSIG cut at the name of a forward goes out as the
                            // aliases, NOERROR with no authority section, and is judged as such an
                            // answer to its own question, as before.
                            false => {
                                before.authorities = Vec::new();
                                before.set_rcode(Rcode::NOERROR);
                                resolver::Chase::new(&before, &request.question, speaker)
                            }
                        }
                    }
                    None => resolver::Chase::new(&reply, &request.question, speaker),
                };
                match self
                    .chase(
                        validator,
                        chase,
                        request,
                        policy,
                        seen,
                        judging.deadline,
                        spend,
                        (&judging.offer, clock),
                        path,
                    )
                    .await
                {
                    // A later half, or a candidate of a race after another, whose chase ran out
                    // of the budget that an earlier one reduced failed for that question alone:
                    // a crypto budget that ends Bogus here was not full when it began. Review
                    // found its Bogus failure held for every client.
                    Ok(verdict) if alone && on_budget(&verdict) => {
                        return ForwardJudged::failed(spent(), Failure::Spent);
                    }
                    Ok(verdict) => Some(verdict),
                    Err(why @ (Unjudged::Unknown | Unjudged::Late)) if alone => {
                        return ForwardJudged::failed(
                            spent_late(why == Unjudged::Late),
                            Failure::Spent,
                        );
                    }
                    Err(why) => return ForwardJudged::failed(why.answer(), Failure::Unjudged(why)),
                }
            }
            _ => None,
        };
        // A reply arrived, and it can still be a failure: every upstream
        // answered SERVFAIL or REFUSED, and the last of those codes is
        // what the client gets. That is a failed forward from the
        // client's side, so it is counted as one. The per-code
        // breakdown is on the resolver's own rejection counter.
        // Every upstream answered with a failure code and the last of
        // them is what the client gets. No answer was obtained, which
        // is what RFC 9520 section 3.2 calls a resolution failure,
        // whether it arrived as a response code or as silence.
        let failed = resolver::is_failure_code(reply.rcode());
        if failed {
            counter!(telemetry::FORWARD_FAILURES, "reason" => "rejected").increment(1);
        }
        let kept = match exit {
            Some(_) => resolver::Cacheable::default(),
            None => cacheable(&reply, &request.question),
        };
        // The client counts a time to live from when it gets the answer, so the seconds the
        // chase took come off, as they come off in the cache. Found by review.
        let spent = u32::try_from(arrived.elapsed().as_secs()).unwrap_or(u32::MAX);
        // A chain that leaves the route keeps the half of this route alone, for every
        // client, one with CD and the failure entry of a Bogus half included: what this
        // route said past that name is another route's to say, the denial with it. Review
        // found the whole reply handed to a client with CD.
        let rcode = match exit {
            Some(_) => Rcode::NOERROR,
            None => reply.rcode(),
        };
        let (records, authorities) = match &exit {
            Some(exit) => (kept_before(&reply.answers, &exit.used), Vec::new()),
            None => (reply.answers, reply.authorities),
        };
        let failure = match (failed, bogus(verdict.as_ref())) {
            (true, _) => Some(Failure::Code),
            (false, true) => Some(Failure::Bogus),
            (false, false) => None,
        };
        let answer = Answer {
            arrived: Some(arrived),
            extended: Vec::new(),
            // An exit with no chase is a cut answer that goes out as it is.
            exit: exit.filter(|exit| exit.chased).map(|exit| exit.target),
            spent: false,
            resting: false,
            rcode,
            source: Source::Forwarded,
            // Which upstream answered comes from the path, in `forward`.
            upstream: None,
            path: None,
            cacheable: kept.sets,
            denial: kept.denial,
            // A Bogus answer is a failed resolution to the failure cache and to
            // serve-stale.
            failed: failed || bogus(verdict.as_ref()),
            records: aged(records, spent),
            authorities: aged(authorities, spent),
            additionals: Vec::new(),
            required: 0,
            truncated: false,
            // Never. We are repeating somebody else's answer, and AA
            // would claim this server owns the zone.
            authoritative: false,
            expire: None,
            soa_line: None,
            blocked: None,
            limited: false,
            skipped: false,
            chain_judged: false,
            timed_out: false,
            touched: false,
            costly: None,
            scope: 0,
            verdict,
            held: None,
        };
        ForwardJudged {
            answer,
            failure,
            aged: spent,
        }
    }

    /// The answer where the route gave no reply: `error`, the last thing that went wrong, read as
    /// one attempt at a time reads it, with the deadlines of `judging`.
    fn unanswered(&self, error: resolver::UpstreamError, judging: &Judging) -> Answer<'static> {
        // The suffix, where this client belongs to one. A router that went quiet makes
        // every name under its suffix fail, and a line naming no suffix reads as the
        // ordinary upstream list going down.
        match &self.suffix {
            Some(suffix) => tracing::debug!(%error, %suffix, "forwarding failed"),
            None => tracing::debug!(%error, "forwarding failed"),
        }
        counter!(telemetry::FORWARD_FAILURES, "reason" => error.label()).increment(1);
        // No upstream gave an answer whose alias chain can be walked, and one sent such an
        // answer. A failure of the upstreams, cached as one, and the client learns why.
        if matches!(error, resolver::UpstreamError::Unwalkable { .. }) {
            return Answer::unwalkable();
        }
        // Every upstream of this route rests, so nothing was asked. SERVFAIL, and nothing
        // else: the rest is the cached failure, keyed by the destination as RFC 9520
        // section 3.2 allows, and an entry for the question would outlive a probe that
        // answers. No prefix is held off, because no client caused it. Stale data behind
        // the question still answers, as for any refresh that failed.
        if matches!(error, resolver::UpstreamError::Resting) {
            return Answer {
                resting: true,
                ..Answer::code(Rcode::SERVFAIL)
            };
        }
        let mut answer = Answer::code(Rcode::SERVFAIL);
        // A full socket budget and a deadline spent before any attempt are this server's
        // own, and say nothing about the upstreams. Caching one answered every client
        // SERVFAIL for a failure one client's flood caused, so they are costly instead,
        // which holds off that client's prefix alone. Found by review.
        // So is the deadline of the question of a later half, where it came first: the
        // name did not fail, this question ran out.
        let cut = judging
            .until
            .is_some_and(|until| until < judging.own && tokio::time::Instant::now() >= until);
        let ours = cut
            || matches!(
                error,
                resolver::UpstreamError::NoSocketsLeft { .. }
                    | resolver::UpstreamError::DeadlineSpent { .. }
            );
        answer.failed = !ours;
        answer.costly = ours.then_some(Cost::Machine);
        answer.spent = cut;
        // Nothing answered in time: the last attempt timed out, or a deadline was spent.
        answer.timed_out = cut
            || matches!(
                error,
                resolver::UpstreamError::TimedOut { .. }
                    | resolver::UpstreamError::DeadlineSpent { .. }
            );
        answer
    }
}

/// The offer of a question: that of `spend` where the question crosses routes, so each half
/// shares its state of the size, else a fresh one. Where `waited` is false, nobody waits on the
/// question, and the offer says so to each walk of it.
pub(crate) fn offer_of(spend: Option<&Spend>, waited: bool) -> resolver::Offer {
    let offer = spend.map_or_else(resolver::Offer::default, |spend| spend.offer().clone());
    match waited {
        true => offer,
        false => offer.unwaited(),
    }
}

/// What one forwarded question fixes at its start ([`Forwarder::judging`]).
#[derive(Debug)]
pub(crate) struct Judging {
    /// The end of the resolution's own deadline.
    pub(crate) own: tokio::time::Instant,
    /// The one deadline of the resolution and of the chase of its reply: `own`, or `until` where
    /// that comes first.
    pub(crate) deadline: tokio::time::Instant,
    /// The deadline of the question, where this is a later half of it.
    pub(crate) until: Option<tokio::time::Instant>,
    /// The offer of the question, shared by every datagram of it.
    pub(crate) offer: resolver::Offer,
    /// Whether this later half got less than a whole budget, so a budget that runs out fails it
    /// alone.
    pub(crate) inherited: bool,
}

/// A judged reply: the answer, and why it fails where it does ([`Forwarder::judge`]). Named apart
/// from the `Judged` of blocking.
#[derive(Debug)]
pub(crate) struct ForwardJudged {
    pub(crate) answer: Answer<'static>,
    pub(crate) failure: Option<Failure>,
    /// The whole seconds that the judgement took off each time to live of the answer, from its
    /// arrival to the end of the judgement.
    aged: u32,
}

impl ForwardJudged {
    /// An answer of this server that fails as `failure` says, with no record to age.
    fn failed(answer: Answer<'static>, failure: Failure) -> Self {
        Self {
            answer,
            failure: Some(failure),
            aged: 0,
        }
    }
}

/// `answer`, whose judgement took `aged` whole seconds off each time to live, aged to `now`: the
/// whole seconds since it arrived, less those taken off already, in the answer and the authority
/// sections. So a reply that waited after its judgement loses that wait, and no second is taken
/// twice or kept. An answer with no moment of arrival is this server's, and stays as it is.
pub(crate) fn aged_to(answer: Answer<'static>, aged: u32, now: Instant) -> Answer<'static> {
    let Some(arrived) = answer.arrived else {
        return answer;
    };
    let whole = u32::try_from(now.saturating_duration_since(arrived).as_secs()).unwrap_or(u32::MAX);
    let more = whole.saturating_sub(aged);
    Answer {
        records: self::aged(answer.records, more),
        authorities: self::aged(answer.authorities, more),
        ..answer
    }
}

/// A candidate of a race that did not pass ([`DnsService::race_forward`]): why, its answer, the
/// verdict of rebinding protection where that refused it, and the seconds its judgement aged it.
struct Failed {
    entrant: resolver::Entrant,
    failure: Failure,
    answer: Answer<'static>,
    rebound: Rebound,
    aged: u32,
}

/// Why a judged reply fails, so the rank of a race where no candidate passes reads the cause and
/// not the code of the answer, which is SERVFAIL for most of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    /// A share of the budget that an earlier half or candidate reduced ran out: `spent()`.
    Spent,
    /// Validation found the reply Bogus.
    Bogus,
    /// The chase of the reply gave no verdict.
    Unjudged(Unjudged),
    /// The reply carries a failure code.
    Code,
    /// Rebinding protection refused the answer of the reply (`DnsService::rebound`), which a
    /// race reads after the judgement.
    Refused,
}

impl Failure {
    /// The place of a failed candidate in the rank of [`fallback`], the best first, or `None` for
    /// a failure code, which ranks with the failure reply of the route. A schedule never makes a
    /// reply with a failure code a candidate, so that arm is a guard.
    const fn rank(self) -> Option<u8> {
        match self {
            Self::Spent => Some(0),
            Self::Bogus => Some(1),
            Self::Unjudged(_) => Some(2),
            Self::Refused => Some(3),
            Self::Code => None,
        }
    }
}

/// Which reply goes out of a race where no candidate passed (the choice of the maintainer,
/// 2026-11-09): the place in `failed`, the candidates that failed in the order they were judged, of
/// the one whose answer goes out, or `None` where the route's own answer goes out, which
/// `Race::unanswered` gives: the failure reply of the schedule, else its error.
///
/// The rank, the best first:
///
/// 1. a candidate that ran out of a share an earlier one reduced: `spent()`, SERVFAIL with no
///    failure entry;
/// 2. a Bogus candidate, so a client with CD gets its data and its failure entry is written;
/// 3. a candidate whose chase gave no verdict;
/// 4. a candidate that rebinding protection refused, with the refusal of today;
/// 5. the failure reply of the route, then its error.
///
/// Two of one rank go to the earlier. The rank reads the cause and not the code, so two SERVFAIL
/// answers of different causes rank apart.
pub(crate) fn fallback(failed: &[Failure]) -> Option<usize> {
    failed
        .iter()
        .enumerate()
        .filter_map(|(at, failure)| Some((failure.rank()?, at)))
        .min()
        .map(|(_, at)| at)
}

impl Forwarder {
    /// The state of each reply to the SOA question of a probe, `None` where no reply came. The
    /// walk from the root and the walk of a stub ask each server of the zone, and an upstream list
    /// gives one reply. `validator` judges the reply of an upstream list and each reply of the walk
    /// of a stub, with every negative trust anchor ignored. The walk from the root judges with its
    /// own validator in the same way (`resolver::Iteration::probe`).
    ///
    /// `None` where a reply of the walk of a stub or of the upstreams holds an alias. The walk from
    /// the root follows an alias in its own walk and judges it with its own store, as before. The
    /// probe follows no alias, so it
    /// cannot decide, and the entry stays until it ends. Such a reply is not a silent server, which
    /// a Secure reply beside it would outweigh. `None` too where the stub is past its expire, or a
    /// chain question of a reply found a stub past its expire.
    pub(crate) async fn probe(
        &self,
        validator: &resolver::Validator,
        question: &Question<'static>,
        policy: &Arc<Policy>,
        seen: (tadoru_core::Seen, &Arc<tadoru_core::Flushes>),
    ) -> Option<Vec<Option<tadoru_core::Validation>>> {
        let deadline = tokio::time::Instant::now() + self.resolution.deadline();
        let validator = validator.ignoring_negative_anchors();
        let (replies, validator) = match &self.walk {
            Some(RouteWalk::Root(walk)) => return Some(walk.probe(&question.name, deadline).await),
            // The walk of a stub gives the reply of each server of the zone, as the walk from the
            // root asks each one, and the route judges each reply as it judges a walk. A stub that
            // validates nothing is probed by a walk that asks for DNSSEC, with a chain store for
            // the probe alone, so the links of its private zone reach no store that a route reads.
            // Review found one server asked, and an entry under an `insecure` stub never probed.
            Some(RouteWalk::Stub(walk)) => {
                let validator = match &self.validator {
                    Some(_) => validator,
                    None => resolver::Validator {
                        chain: Arc::new(resolver::Chain::new(resolver::Chain::FORWARD_BYTES)),
                        ..validator
                    },
                };
                // Past the expire the servers can be gone, so the probe asks none, and it decides
                // nothing: `Failed`, as a probe with no reply. Review found it read as one with
                // nothing to ask.
                let Ok(replies) = walk
                    .clone()
                    .with_dnssec(true)
                    .probe(&question.name, deadline)
                    .await
                else {
                    return None;
                };
                (replies, validator)
            }
            // A reply of the upstreams that holds an alias fails the probe, as one of a stub does:
            // the chain of its target takes routes that the trust of the probe does not note
            // (`Policy::chain_marks`). Review found the target judged.
            None => {
                let reply = resolver::ProbeReply::of(self.ask_with_dnssec(question).await);
                (vec![reply], validator)
            }
        };
        let validator = Arc::new(validator);
        let request = Request {
            dnssec_ok: true,
            ..Request::new(question.clone())
        };
        let mut states = Vec::with_capacity(replies.len());
        for reply in replies {
            let reply = match reply {
                resolver::ProbeReply::Read(reply) => reply,
                resolver::ProbeReply::Silent => {
                    states.push(None);
                    continue;
                }
                resolver::ProbeReply::Alias => return None,
            };
            let chase = resolver::Chase::new(&reply, question, resolver::Speaker::Resolver);
            match self
                .chase(
                    &validator,
                    chase,
                    &request,
                    policy,
                    Some(seen),
                    deadline,
                    None,
                    // The probe is work of the server, so its chain questions send no group. Its
                    // verdict goes into no store that a query reads, so it takes a clock of its own.
                    (&resolver::Offer::default().unwaited(), &Clock::new()),
                    &mut resolver::Path::off(),
                )
                .await
            {
                Ok(verdict) => states.push(Some(verdict.validation)),
                Err(Unjudged::StubExpired) => return None,
                Err(Unjudged::Unknown | Unjudged::Late) => states.push(None),
            }
        }
        Some(states)
    }
}

impl DnsService {
    /// Ask upstream and remember what comes back.
    ///
    /// `bypass` says the answer must not be remembered: a query with checking
    /// disabled or with DNSSEC OK is shared with the clients that asked the
    /// same way, and stored for nobody.
    ///
    /// The rebinding check runs here, ahead of both: ahead of the cache, so a refused answer is
    /// never stored and the next query asks again, and ahead of the `bypass` return, so a query
    /// with CD or DO set does not walk past the rule. This is the one place an upstream answer
    /// enters the server, so one test here covers the leader, every waiter behind it and the
    /// cache. The alias check reads the
    /// zones, which can change while the cache holds the answer, so it runs again as each answer
    /// leaves (`DnsService::guarded`).
    ///
    /// `clock` is the clock of the work. Where the work read the deadline of a secondary copy, sent
    /// through a route that a copy or a stopped zone gave, or read a route past a cut of a zone with
    /// a published stop, the clock is touched: the answer carries `touched`, and none of it goes
    /// into a store that another query reads. Such a decision holds only at the clock that made
    /// it: the deadline can move with no publish, and the lift of the stop of a primary moves no
    /// cache generation.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn fetch(
        &self,
        forwarder: &Forwarder,
        request: &Request<'_>,
        bypass: bool,
        policy: Arc<Policy>,
        trigger: Trigger,
        spend: Option<&Spend>,
        clock: &Clock,
    ) -> Answer<'static> {
        // Read before the resolution starts, so a flush while it runs drops what it stores below.
        // The walk reads the same count at its own start.
        let seen = self.inner.flushes.seen();
        // The path of the answer, where the query log will store it.
        let traced = self.inner.queries.is_some() && policy.settings.privacy.store_names;
        // A question that a client waits for races two upstreams of a forwarded route where the
        // route asks for it. A prefetch and the work of the server run one at a time, so the extra
        // queries go only to a question that somebody waits for.
        let racing = forwarder.concurrency == Concurrency::Two
            && forwarder.walk.is_none()
            && trigger.waited_on();
        let (mut answer, rebound) = match racing {
            true => {
                self.race_forward(forwarder, request, &policy, (seen, spend), (traced, clock))
                    .await
            }
            false => {
                // A prefetch and the work of the server walk as with `recursion_parallel` 1 too, with
                // no group, their chases included.
                let answer = forwarder
                    .forward_for(
                        request,
                        &policy,
                        Some((seen, &self.inner.flushes)),
                        spend,
                        (traced, trigger.waited_on()),
                        clock,
                    )
                    .await;
                let rebound = self.rebound(request, &answer, &policy, (forwarder, clock));
                if let Rebound::Refused(refusal) = &rebound {
                    refusal.log(self.names_at(&policy), &request.question);
                }
                (answer, rebound)
            }
        };
        // Every read of the work is done, the rebinding check included.
        answer.touched = clock.touched();
        // The rebinding check reads the answer as it arrived, because a volunteered record with a
        // private address in it is what says this upstream is hostile. A refusal for the whole
        // answer beats a quiet drop of the record that earned it. So the scrub below runs after
        // this and not before it. A race read it for each candidate, logged each refusal, and gives
        // the one of its reply. One refusal counts here, for the reply that goes out.
        match rebound {
            Rebound::Ordinary => {}
            // The source, the upstream and the verdict stay, so the query log reads a fresh refusal
            // as it reads one from the cache (`DnsService::guarded`).
            Rebound::Refused(_) => {
                RebindRefusal::count();
                return Answer {
                    source: answer.source,
                    upstream: answer.upstream,
                    path: answer.path,
                    verdict: answer.verdict,
                    touched: answer.touched,
                    ..Answer::code(Rcode::SERVFAIL)
                };
            }
            // An answer the allow list covers goes to the clients that asked and no further. The
            // cache is keyed by name and shared by everybody, and `resolver::cacheable` stores the
            // set at the end of the chain under its own name. Storing it would answer a later
            // question for that name, from any client, with an address an exception was written for
            // one name. Review found it.
            Rebound::Allowed => return without_volunteered(request, answer),
        }
        let mut answer = without_volunteered(request, answer);
        if policy.settings.rebinding.is_on() {
            answer = without_unread_bindings(answer);
        }
        if bypass {
            // A query with DNSSEC OK or checking disabled skips the failure cache, so a failure it
            // met is held off for its prefix instead. Each one otherwise spent a whole deadline
            // again. Found by review.
            // The kind is never read here: such a query neither reads nor writes the cache, so no
            // stale data stands behind it.
            // A client with CD set gets the data of a Bogus answer, so it met no failure.
            let served = request.checking_disabled && bogus(answer.verdict.as_ref());
            if answer.failed && !served {
                answer.costly = answer.costly.or(Some(Cost::Question));
            }
            return answer;
        }

        // The time the answer arrived, taken after the wait rather than before
        // it. A time to live counts down from when the answer was received
        // (RFC 1035 section 3.2.1), so measuring from when the query arrived
        // would enter a one second answer into the cache already expired after
        // a two second upstream. A forward takes it before the chase of its
        // reply, so a chase that asks for seconds does not add them. A failure
        // hold is this server's own lifetime, so it starts `now`, and a long
        // chase does not spend it. Found by review.
        let now = Instant::now();
        let arrived = answer.arrived.unwrap_or(now);
        // A flush since this resolution started drops every write below. The answer can come from a
        // cut or a server the flush removed, and storing it would undo the flush. The clients that
        // asked still get it, and the SCOPE they are told is the same either way.
        // Asked again before each write, so the time between two writes is not a window as well.
        // Touched work writes nothing either: its decisions hold at its own clock alone.
        let touched = answer.touched;
        let unflushed = || !touched && !self.inner.flushes.since(seen);
        // The part of the cache of the route that answered: the route of a stub or a forward keeps
        // its answers apart, so a lookup of another route never reads them, and a new trust epoch
        // of the route leaves them unread.
        // The spans of a proof are kept apart by `Forwarder::via` instead, which names the route
        // and its epoch, `Via::Stub` and `Via::Forward`.
        let partition = forwarder.partition(policy.cache_generation);
        // An answer a server tailored to the client's network goes to the network-aware store,
        // under the network the rules of RFC 7871 section 7.3.1 decide, and not to the plain cache.
        // A denial is not network-specific, which section 7.4 asks a resolver to assume, so it goes
        // to the plain cache below whatever its scope.
        // A chain whose alias was tailored and whose target is denied stores the alias as tailored
        // and the denial as general. Found by review.
        // The route of a stub stores no tailored answer. The walk of a stub sends no option, so a
        // scope in its reply was not asked for, and the answer goes to the plain cache, in the part
        // of the stub. Review found the scoped store open to it. The scoped store is keyed by the
        // part as the plain cache is, so a tailored answer of another route stays in its part.
        let tailored = request
            .client_subnet
            .filter(|_| !matches!(forwarder.walk, Some(RouteWalk::Stub(_))))
            .and_then(|option| {
                let most = policy.settings.subnets.bits_for(option.address())?;
                scoped::stored_under(option.address(), option.source(), answer.scope, most)
            });
        // A Bogus answer that a server tailored to one network is not a failure of every network.
        let tailored_answer = tailored.is_some();
        if let Some((stored, matches)) = tailored {
            // The bounds the plain cache puts on every answer, applied here because this store
            // holds its answers apart from it. The first version stored them as they arrived, so a
            // tailored answer with a lifetime of a week lived a week. Found while designing the
            // prefetch. A set with a lifetime of zero keeps the whole answer out, which is RFC 2181
            // section 8, and a chain with a set left out is not an answer. `with_ttl` keeps the
            // signatures of each set, which the rebuild from its records dropped. The state of each
            // set bounds it as it bounds the plain cache, and a Bogus answer is not stored here
            // either.
            let limits = self.inner.cache.limits();
            let bounded: Option<Vec<RecordSet>> = answer
                .cacheable
                .iter()
                .map(|set| {
                    let unsigned = set.signatures().is_empty();
                    let kept = answer.kept(set.name(), set.class(), Some(set.rtype()), unsigned)?;
                    match set.ttl() == Ttl::ZERO {
                        true => None,
                        false => {
                            let ttl = cache::kept_ttl(limits.clamp(set.ttl()), kept);
                            Some(answer.proved(set).with_ttl(ttl))
                        }
                    }
                })
                .collect();
            // A set of a name that another route answers keeps the whole answer out, as the plain
            // cache keeps such a set out (`Policy::caches_at`). The address still goes to the
            // client. Review found the store taking a set of a stub.
            let elsewhere = answer
                .cacheable
                .iter()
                .any(|set| !policy.caches_at(forwarder, set.name()));
            if let Some(sets) = bounded
                && !elsewhere
                && unflushed()
            {
                self.inner.scoped.insert(
                    &request.question.name,
                    request.question.qtype,
                    request.question.qclass,
                    partition.clone(),
                    stored,
                    matches,
                    sets,
                    answer.validation(),
                    arrived,
                );
            }
            answer.scope = stored.prefix();
        } else {
            answer.scope = 0;
            // Each set with its own state. A Bogus one is not stored here: its failure entry is
            // `Cache::fail_bogus`.
            // A Secure set that a wildcard made is also stored at its source of synthesis, with
            // the same signatures. The spans then prove the next name under that wildcard, and
            // the set there answers it. A
            // tailored answer is not stored there, because its network is not every network.
            for set in answer
                .cacheable
                .iter()
                .filter(|set| unflushed() && policy.caches_at(forwarder, set.name()))
            {
                let unsigned = set.signatures().is_empty();
                if let Some(kept) =
                    answer.kept(set.name(), set.class(), Some(set.rtype()), unsigned)
                {
                    self.inner
                        .cache
                        .insert(partition.clone(), answer.proved(set), kept, arrived);
                    if kept.validation() == tadoru_core::Validation::Secure
                        && let Some(source) = set.clone().into_source()
                    {
                        self.inner
                            .cache
                            .insert(partition.clone(), source, kept, arrived);
                    }
                }
            }
        }
        // A denial with no SOA is a bare denial (`resolver::cacheable`). It goes in through its own
        // call, which reads the limit that the operator set under the lock of its shard, so a
        // revision that lowers it holds a resolution that runs across it.
        // A Bogus one has no
        // `kept`, and its failure entry below is all that is written.
        if let Some(denial) = &answer.denial
            && unflushed()
            && policy.caches_at(forwarder, &denial.name)
            && let Some(kept) = answer.kept(&denial.name, denial.class, denial.rtype, false)
        {
            match denial.denial.soa {
                Some(_) => self
                    .inner
                    .cache
                    .deny(partition.clone(), denial, kept, arrived),
                None => {
                    self.inner
                        .cache
                        .insert_bare_denial(partition.clone(), denial, kept, arrived)
                }
            };
        }
        // The NSEC and NSEC3 sets that proved a denial answer later names of their zone. The chase
        // gives them only for a proof that held against a trusted clock. With `aggressive_nsec`
        // off, the store stays empty.
        if let Some(verdict) = &answer.verdict
            && forwarder
                .validator
                .as_ref()
                .is_some_and(|validator| validator.aggressive)
            && unflushed()
        {
            let via = forwarder.via();
            resolver::learn(
                &self.inner.cache,
                policy.cache_generation,
                verdict,
                &via,
                arrived,
            );
        }
        // Only when the **whole** resolution failed, which is what the
        // forwarder reports: every upstream tried, or the deadline spent. A
        // fast SERVFAIL from one upstream must never beat a slower real answer
        // from another, and it does not, because this is written after the
        // resolution gave up rather than after an attempt did.
        //
        // With stale data behind the question, a failed refresh writes the failure recheck entry of
        // RFC 8767 section 5 instead, for `stale_reset_ttl`. While it lives, the stale answer goes
        // out at once. That covers a walk that spent a budget or its deadline on this question,
        // which the resolver does not cache, because the entry sends no client SERVFAIL, it sends
        // them the stale answer. A failure of the machine is left to the prefix, because the entry
        // is shared, and one client that spent the socket budget would otherwise stop every refresh
        // it touched, for everybody.
        //
        // A failed prefetch writes the stale rule above and nothing else.
        // A plain entry still inside its time to live keeps
        // answering, and one that went stale during the refresh gets the recheck entry. A tailored
        // entry has no stale window, and a failure in the plain cache would answer every client for
        // a failure one network met, so it writes nothing in either store.
        let prefetching = matches!(trigger, Trigger::Prefetch { .. });
        // A Bogus answer is held whole as the failure of its question, for a client with CD set.
        // The lifetime is a failure's, or `stale_reset_ttl` where stale data stands behind it, and
        // a prefetch writes no failure, as for any other.
        let bogus = matches!(answer.validation(), tadoru_core::Validation::Bogus(_));
        if let tadoru_core::Validation::Bogus(fault) = answer.validation()
            && !tailored_answer
        {
            let lifetime = match self.stale(request, &policy, forwarder).is_some() {
                true => Some(policy.settings.stale_reset_ttl),
                false => (!prefetching).then_some(policy.settings.failure_ttl),
            };
            let bad = tadoru_core::BadAnswer {
                rcode: answer.rcode,
                answers: answer.records.clone(),
                authorities: answer.authorities.clone(),
            };
            if let Some(lifetime) = lifetime
                && unflushed()
                && self.inner.cache.fail_bogus(
                    partition.clone(),
                    &request.question,
                    bad,
                    fault,
                    lifetime,
                    now,
                )
            {
                counter!(cache::telemetry::FAILURES).increment(1);
            }
        }
        // A Bogus answer has its own failure entry above, and this one would replace it.
        let lifetime = match (
            self.stale(request, &policy, forwarder).is_some(),
            answer.costly,
        ) {
            _ if bogus => None,
            (true, Some(Cost::Machine)) => None,
            (true, _) => (!refreshes(&answer)).then_some(policy.settings.stale_reset_ttl),
            (false, _) if prefetching => None,
            (false, _) => answer.failed.then_some(policy.settings.failure_ttl),
        };
        if let Some(lifetime) = lifetime
            && unflushed()
            && self.inner.cache.fail(
                partition,
                request.question.name.clone().into_owned(),
                request.question.qclass,
                request.question.qtype,
                lifetime,
                now,
            )
        {
            // Counted after the write, not before it. The cache can refuse an
            // entry, and a counter that says one was made when none was would
            // have an operator looking for a suppression that is not happening.
            counter!(cache::telemetry::FAILURES).increment(1);
        }
        answer
    }

    /// The race of a forwarded question that a client waits for. Answers the reply that goes out,
    /// with its path, and what rebinding protection said of it.
    ///
    /// The race gives each candidate in the order of arrival, and the candidates are judged one at
    /// a time, with the one [`Judging`] and the one [`Spend`] of the question, so validation stays
    /// sequential and no candidate gets a fresh budget. Where the caller gives no `Spend`, the race
    /// makes one for the question. While a candidate is judged, `Race::next` is polled beside it,
    /// so the other exchange goes on and its time is measured; a candidate that arrives meanwhile
    /// waits in a queue. A candidate passes where its judgement gave no failure and rebinding
    /// protection says `Ordinary` or `Allowed`; the first that passes wins, and `Race::settle`
    /// drops the rest. A candidate after another, whose share was reduced before its judgement,
    /// fails alone where it runs out (`alone`). Where none passes, [`fallback`] picks the reply.
    /// The loop ends where the race can give no more candidates, no judgement runs and none waits.
    ///
    /// `dns_forward_races_total` counts the question where two of its exchanges went out at once:
    /// `first` where the first candidate to arrive passed the checks, `later` where it failed them
    /// and a later one passed, `none` where none passed (the choice of the maintainer). A candidate
    /// is a usable reply: the schedule keeps a failure code and a timeout back, so neither is
    /// first.
    async fn race_forward(
        &self,
        forwarder: &Forwarder,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        (seen, spend): (tadoru_core::Seen, Option<&Spend>),
        (traced, clock): (bool, &Clock),
    ) -> (Answer<'static>, Rebound) {
        let seen = Some((seen, &self.inner.flushes));
        let own;
        let spend = match spend {
            Some(spend) => spend,
            None => {
                own = Spend::until(tokio::time::Instant::now() + forwarder.resolution.deadline());
                &own
            }
        };
        let fresh = || match traced {
            true => resolver::Path::new(),
            false => resolver::Path::off(),
        };
        // The verdict of rebinding protection on one reply, with its refusal logged. A refusal of a
        // candidate that does not go out is logged and not counted.
        let verdict = |answer: &Answer<'_>| {
            let rebound = self.rebound(request, answer, policy, (forwarder, clock));
            if let Rebound::Refused(refusal) = &rebound {
                refusal.log(self.names_at(policy), &request.question);
            }
            rebound
        };
        let mut path = fresh();
        let (judging, race) = forwarder.race(request, Some(spend), &mut path).await;
        let mut race = match race {
            Ok(race) => race,
            Err(error) => {
                let answer = traced_answer(forwarder.unanswered(error, &judging), path);
                let rebound = verdict(&answer);
                return (answer, rebound);
            }
        };
        type Judgement<'j> = std::pin::Pin<
            Box<dyn std::future::Future<Output = (ForwardJudged, resolver::Path)> + Send + 'j>,
        >;
        let mut queue: std::collections::VecDeque<resolver::Candidate> =
            std::collections::VecDeque::new();
        let mut current: Option<(resolver::Entrant, Judgement<'_>)> = None;
        let mut done = false;
        let mut judged = 0usize;
        let mut first: Option<resolver::Entrant> = None;
        let mut paths: Vec<(resolver::Entrant, resolver::Path)> = Vec::new();
        let mut failed: Vec<Failed> = Vec::new();
        let mut winner: Option<(resolver::Entrant, Answer<'static>, Rebound)> = None;
        loop {
            if current.is_none()
                && let Some(candidate) = queue.pop_front()
            {
                // Read before the chase takes the share: a candidate after another fails alone
                // where the one before it spent any of the budget.
                let alone = judging.inherited || (judged > 0 && spend.reduced());
                judged += 1;
                let mut own_path = fresh();
                let judging = &judging;
                let judgement: Judgement<'_> = Box::pin(async move {
                    let judged = forwarder
                        .judge(
                            candidate.reply,
                            candidate.arrived,
                            judging,
                            alone,
                            request,
                            (policy, clock),
                            seen,
                            Some(spend),
                            &mut own_path,
                        )
                        .await;
                    (judged, own_path)
                });
                current = Some((candidate.entrant, judgement));
            }
            if done && current.is_none() && queue.is_empty() {
                break;
            }
            let active = current.is_some();
            let judging_now = async {
                match current.as_mut() {
                    Some((_, judgement)) => judgement.as_mut().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                (judged_reply, own_path) = judging_now, if active => {
                    let Some((entrant, _)) = current.take() else {
                        continue;
                    };
                    paths.push((entrant, own_path));
                    let ForwardJudged {
                        answer,
                        failure,
                        aged,
                    } = judged_reply;
                    let failure = match failure {
                        Some(failure) => Some((failure, Rebound::Ordinary)),
                        None => match verdict(&answer) {
                            Rebound::Refused(refusal) => {
                                Some((Failure::Refused, Rebound::Refused(refusal)))
                            }
                            rebound => {
                                race.settle();
                                winner = Some((entrant, answer, rebound));
                                break;
                            }
                        },
                    };
                    if let Some((failure, rebound)) = failure {
                        failed.push(Failed {
                            entrant,
                            failure,
                            answer,
                            rebound,
                            aged,
                        });
                    }
                }
                next = race.next(), if !done => match next {
                    Some(candidate) => {
                        first.get_or_insert(candidate.entrant);
                        queue.push_back(candidate);
                    }
                    None => done = true,
                },
            }
        }
        let raced = race.raced();
        let count = |outcome: &'static str| {
            if raced {
                counter!(telemetry::FORWARD_RACES, "outcome" => outcome).increment(1);
            }
        };
        if let Some((entrant, answer, rebound)) = winner {
            count(match first == Some(entrant) {
                true => "first",
                false => "later",
            });
            race.join(Some(entrant), paths, &mut path);
            return (traced_answer(answer, path), rebound);
        }
        count("none");
        let failures: Vec<Failure> = failed.iter().map(|failed| failed.failure).collect();
        if let Some(at) = fallback(&failures) {
            let Failed {
                entrant,
                failure,
                answer,
                rebound,
                aged,
            } = failed.swap_remove(at);
            race.join(Some(entrant), paths, &mut path);
            // It waited after its judgement for the rest of the race.
            let answer = traced_answer(aged_to(answer, aged, Instant::now()), path);
            // A refused candidate was read once; any other is read now, as one reply is today.
            let rebound = match failure {
                Failure::Refused => rebound,
                _ => verdict(&answer),
            };
            return (answer, rebound);
        }
        let (selected, unanswered) = race.unanswered();
        let answer = match unanswered {
            // The failure reply of the route is judged as one reply is, where a failure code
            // carries nothing to judge.
            Ok(reply) => {
                forwarder
                    .judge(
                        reply,
                        Instant::now(),
                        &judging,
                        judging.inherited,
                        request,
                        (policy, clock),
                        seen,
                        Some(spend),
                        &mut resolver::Path::off(),
                    )
                    .await
                    .answer
            }
            Err(error) => forwarder.unanswered(error, &judging),
        };
        race.join(selected, paths, &mut path);
        let answer = traced_answer(answer, path);
        let rebound = verdict(&answer);
        (answer, rebound)
    }

    /// What to do with an upstream answer that points at an address inside the network.
    ///
    /// [`Rebound::Ordinary`] for every answer on an ordinary server. The chain walk runs only where
    /// the check can act: the setting off returns before the walk rather than after it.
    ///
    /// The refusal carries no records and is remembered nowhere, so the next query reaches a
    /// corrected upstream. The cost of the rule is one forwarded query per client that asks.
    ///
    /// A verdict and nothing else: the caller logs and counts a refusal with [`RebindRefusal::log`]
    /// and [`RebindRefusal::count`], so a race that reads each candidate counts the reply that goes
    /// out alone.
    pub(crate) fn rebound(
        &self,
        request: &Request<'_>,
        answer: &Answer<'_>,
        policy: &Policy,
        (forwarder, clock): (&Forwarder, &Clock),
    ) -> Rebound {
        let rebinding = &policy.settings.rebinding;
        if !rebinding.is_on() {
            return Rebound::Ordinary;
        }
        // A failure carries no answer to read, and the records of a SERVFAIL or a REFUSED are
        // whatever the upstream sent beside it. Refusing one of those would replace a failure the
        // resolver already recorded with a second failure that the failure cache never sees, so
        // every client would ask again. `cloaked` stops at the same place. Found by review.
        if answer.rcode != Rcode::NOERROR {
            return Rebound::Ordinary;
        }
        // A query for the alias itself is answered with the alias, and the chain it starts is not
        // followed (RFC 1034 section 4.3.2). `cloaked` reads the same rule. Such an answer holds
        // the alias and nothing a client connects to. Found by review.
        if request.question.qtype == RecordType::CNAME {
            return Rebound::Ordinary;
        }
        let chain = chain_of(&request.question, &answer.records);
        // A walk that stopped early leaves a name no rule was read against, and the address can sit
        // on exactly that name. `cloaked` refuses such an answer already, but only where a rule
        // tests the question at all, so a server that blocks nothing serves it. This check is not
        // about blocking, so it reads every record of the answer instead. Found by review.
        let walked: Vec<&Name<'_>> = chain.targets.iter().collect();
        let reach = match chain.stop {
            Cut::Ended => tadoru_core::Reach::Walked(&walked),
            Cut::TooLong | Cut::Ambiguous | Cut::Crowded => tadoru_core::Reach::Unknown,
        };
        // The subtree this destination is allowed to answer private addresses for, and `None` for
        // every other query. A `[[forward]]` to a resolver on this network exists to answer those,
        // and an entry says so with `rebind_protection = false`. `Policy::exempts` is the rule: a
        // record passes where the forward covering its own name is the one that answered. So one
        // answer cannot carry a private address for a name nobody forwarded, and a nested forward
        // keeps its own names.
        // An alias into this network, checked before an address. The address check reads the rdata of
        // each record for one that points inside, and the rdata of a CNAME holds a name. So
        // `evil.example CNAME nas.home.arpa` carries no address and passes it, the client asks for
        // the target next, and a zone here answers it with the private address. The browser's origin
        // stays `evil.example`, which is the whole of a rebinding attack.
        if let Some((record, target)) = alias_inside(
            &request.question,
            &answer.records,
            policy,
            forwarder,
            (&self.inner.flattened, clock),
        ) {
            if rebinding.allows(&request.question.name) {
                return Rebound::Allowed;
            }
            return Rebound::Refused(RebindRefusal::Alias {
                owner: record.name.clone().into_owned(),
                target: target.into_owned(),
            });
        }
        let Some((record, address)) =
            rebinding.refuses(&request.question, reach, &answer.records, |name| {
                policy.exempts(forwarder.exempt.as_ref(), name)
            })
        else {
            return Rebound::Ordinary;
        };
        if rebinding.allows(&request.question.name) {
            return Rebound::Allowed;
        }
        // SERVFAIL rather than REFUSED. REFUSED says this server will not do the work for policy
        // reasons (RFC 1035 section 4.1.1), and it did the work. What came back is the thing at
        // fault, so the failure is this server's to report.
        Rebound::Refused(RebindRefusal::Address {
            owner: record.name.clone().into_owned(),
            address,
        })
    }

    /// Answer SERVFAIL when the real response cannot be written.
    ///
    /// The failure is written inside the same budget as any other answer. It
    /// carries no records, but it does echo the question section, and a query
    /// with many questions has a question section that does not fit. Writing it
    /// unbounded put a datagram on the wire larger than the client asked for,
    /// and made this server amplify by the size of the questions it echoed. A
    /// fuzzer found it: nine questions in 345 bytes came back as 586 against a
    /// budget of 512.
    ///
    /// When even the failure does not fit, silence is all that is left. The
    /// client asked for an answer it cannot receive.
    pub(crate) fn failure<'a>(
        &self,
        request: &Message<'a>,
        ctx: &QueryContext,
        policy: &Policy,
    ) -> Message<'a> {
        let mut response = Message::response_to(request, ctx.max_udp_payload());
        response.set_rcode(Rcode::SERVFAIL);
        // The same recursion flag the successful path sets. A client that reads
        // RA from this reply must not conclude the server stopped offering
        // recursion because one answer failed to serialize.
        response.flags = response
            .flags
            .with_recursion_available(policy.offers_recursion());
        response
    }
}
