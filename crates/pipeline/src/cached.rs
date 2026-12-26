//! The cached path: the cache, the network-aware store, stale data, prefetch, the single flight
//! and the refresh of a question.

use std::sync::Arc;
use std::time::Instant;

use dns_proto::{ExtendedError, InfoCode, Rcode, Ttl};
use metrics::counter;
use query_log::Source;
use resolver::{Admitted, Request, Spend, assemble};

use crate::answer::{Answer, Cost};
use crate::forward::Forwarder;
use crate::policy::Policy;
use crate::route::RouteWalk;
use crate::stop::Clock;
use crate::{DnsService, Origin, background_places, meters, note_limited, rate, scoped, telemetry};

impl DnsService {
    /// The answer of `request` on the route of `forwarder`: the cache, stale data, the hold of a
    /// prefix, or a resolution, started or joined.
    ///
    /// `clock` is the clock of the query. A flight that it leads takes its moment, and a flight
    /// that it joins answers at the clock of its leader, which the query takes only where the
    /// answer read no copy of a secondary.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn resolve(
        &self,
        forwarder: &Arc<Forwarder>,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        origin: Origin,
        asker: Option<scoped::Asker>,
        spend: Option<&Arc<Spend>>,
        clock: &Clock,
    ) -> Answer<'static> {
        let bypass = bypassed(request, forwarder);
        // The server's own lookup claims no prefetch, marks no name asked, is held off nothing, and
        // takes no stale answer: those are a client's. A stale answer would renew a flattened set
        // from data past its lifetime, and a claim it does not use would take the one prefetch of
        // the entry from the next client.
        let client = origin.client();
        let prefetch = client.and(policy.settings.prefetch);

        // A tailored answer for this client's network comes before the plain cache, for a name the
        // store holds one for. The plain cache first answered from the general entry for ever, and
        // broke the longest-prefix rule of RFC 7871 section 7.3.2.
        if !bypass
            && let Some((answer, claimed)) =
                self.tailored(forwarder, request, policy, asker, prefetch)
        {
            // A due hit on a tailored answer refreshes with the client's own request, whose option
            // `outbound_subnet` built. That carries the longest SOURCE this server caches, unless
            // the client's own trusted option asked for fewer bits (RFC 7871 section 7.1.1).
            if claimed && let Some(client) = client {
                self.prefetch(forwarder, request, policy, client);
            }
            return answer;
        }
        // The plain cache, counted here rather than inside the read, so a stale answer counts once,
        // in its own counter, and not as a hit or a miss as well.
        let mut stale = None;
        if !bypass {
            match self.look(request, policy, forwarder, prefetch) {
                Some(found) if found.negative() != Some("failed") => {
                    // This read claimed the one prefetch of a due link's life, so the question is
                    // refreshed behind the answer.
                    if found.claimed
                        && let Some(client) = client
                    {
                        self.prefetch(forwarder, request, policy, client);
                    }
                    // The read marked the name as asked by a client in the entry's life, which
                    // the late counter of the prefetch reads: a client's read alone, and an
                    // answer that stands.
                    return read_answer(found, &self.inner.meters);
                }
                // A failure holds the question. Stale data behind it answers at once, with no
                // refresh: that is the failure recheck timer of RFC 8767 section 5.
                Some(failure) => {
                    if client.is_some()
                        && let Some(old) = self.stale(request, policy, forwarder)
                    {
                        counter!(cache::telemetry::STALE_SERVED, "reason" => "held").increment(1);
                        return from_cache(old, Source::Stale);
                    }
                    return read_answer(failure, &self.inner.meters);
                }
                // The miss counter counts what clients miss. The server's own lookup is no
                // client's, and one that then finds no place would count a miss for every retry.
                None if client.is_none() => {}
                None => {
                    self.note_late(request, policy, forwarder);
                    // Boxed, because it is kept across the wait of every query that misses.
                    stale = self.stale(request, policy, forwarder).map(Box::new);
                    if stale.is_none() {
                        counter!(cache::telemetry::MISSES).increment(1);
                    }
                }
            }
        }

        // Nothing cached, so somebody has to ask. Whoever gets here first does
        // it and the rest wait for that one answer: fifty clients asking for
        // one name in one moment is fifty misses, and without this it is fifty
        // upstream queries.
        //
        // A query that goes past the cache is coalesced too. What separates it
        // is what it may store, not who may share it: the key carries the DO
        // and CD bits, so a query that asked to see what validation hides can
        // only ever share with another that asked the same.
        // A name whose resolution failed at a cost for this client's prefix a second ago fails
        // again at once, rather than walking again for a failure nobody caches.
        let suppressible = client.filter(|client| !policy.settings.rates.bypasses(*client));
        if let Some(client) = suppressible
            && self.inner.suppressed.holds(
                client,
                &request.question,
                policy.cache_generation,
                Instant::now(),
            )
        {
            counter!(
                telemetry::RATE_LIMITED,
                "limit" => "suppressed",
                "scope" => "prefix",
            )
            .increment(1);
            // A prefix the suppression holds gets the stale answer, and starts no refresh.
            if let Some(old) = stale {
                counter!(
                    cache::telemetry::REFRESHES,
                    "trigger" => "stale",
                    "outcome" => "refused",
                )
                .increment(1);
                counter!(cache::telemetry::STALE_SERVED, "reason" => "refused").increment(1);
                return from_cache(*old, Source::Stale);
            }
            return Answer::code(Rcode::SERVFAIL);
        }
        if let (Some(old), Some(client)) = (stale, client) {
            return self
                .race(forwarder, request, policy, client, asker, old, spend, clock)
                .await;
        }
        let answer = self
            .resolve_new(
                forwarder, request, policy, origin, asker, bypass, spend, clock,
            )
            .await;
        // A later half that ran out of its own question's budget holds no prefix off: the failure
        // is that question's, not this client's. Nor does touched work, the resolution or this
        // query: the deadline of a copy moves with no publish, and the lift of the stop of a
        // primary moves no generation.
        if let Some(client) = suppressible
            && answer.costly.is_some()
            && !answer.spent
            && !answer.touched
            && !clock.touched()
        {
            self.inner.suppressed.hold(
                client,
                &request.question,
                policy.cache_generation,
                Instant::now(),
            );
        }
        answer
    }

    /// The part of [`Self::resolve`] after the cache and the suppression: the single flight, and
    /// the resolution itself.
    ///
    /// A waiter whose flight answered what it cannot take asks once more ([`Self::retry`]): a
    /// leader that ran out of the budget of its own question, or an answer that read the deadline
    /// of a copy at the clock of its leader, which holds at that clock alone.
    #[allow(clippy::too_many_arguments)]
    async fn resolve_new(
        &self,
        forwarder: &Arc<Forwarder>,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        origin: Origin,
        asker: Option<scoped::Asker>,
        bypass: bool,
        spend: Option<&Arc<Spend>>,
        clock: &Clock,
    ) -> Answer<'static> {
        let request = request.clone().into_owned();
        let trigger = match origin {
            Origin::Client { address, .. } => Trigger::Query { client: address },
            Origin::Server => Trigger::Background,
        };
        let refreshed = self.refresh(
            forwarder,
            &request,
            policy,
            (bypass, trigger),
            spend.cloned(),
            Some(clock),
        );
        let mut answer = match refreshed {
            Refresh::Leader(mut answer) => return received(heard(&mut answer, origin).await),
            Refresh::Waiter(answer) => answer,
            Refresh::Refused(refusal) => return refused_by(refusal, origin),
        };
        // The cache again, after joining and before waiting. The leader writes the cache
        // before it sends, so a waiter that joined late reads the answer here at once. A
        // waiter that finds nothing reads the answer off the flight, which keeps it until
        // the last waiter has read it, so one that joined after the send still gets it. The
        // flight saves a query that reads no cache, and an answer the leader did not store.
        // The network-aware store as well, which the leader can have written instead of
        // the plain cache. Found by review.
        if !bypass
            && let Some((answer, _)) = self.tailored(forwarder, &request, policy, asker, None)
        {
            return answer;
        }
        // A failure found here reads stale data the way `resolve` does, or a waiter that
        // subscribed a moment late got SERVFAIL where every other client got the stale
        // answer.
        if !bypass && let Some(found) = self.look(&request, policy, forwarder, None) {
            if found.negative() != Some("failed") {
                return read_answer(found, &self.inner.meters);
            }
            if let Some(old) = self.stale(&request, policy, forwarder) {
                counter!(cache::telemetry::STALE_SERVED, "reason" => "held").increment(1);
                return from_cache(old, Source::Stale);
            }
            return read_answer(found, &self.inner.meters);
        }
        let waited = received(heard(&mut answer, origin).await);
        // The leader ran out of what was left of the budget of its own question: a later half of
        // a chase of another question, or a candidate of a race after one that reduced the share.
        // That failure is not this question's. Review found a client able to hand its spent budget
        // to every client that waited. An answer that read the deadline of a copy holds at the
        // clock of its leader alone, so this query reads none of it. Either way it asks again,
        // once, and runs the race again where its route races.
        if !waited.spent && !waited.touched {
            return waited;
        }
        // Boxed: a retry is a cold arm, so its state stays out of the future of a plain query.
        let retried = Box::pin(self.retry(
            forwarder,
            &request,
            policy,
            (bypass, trigger),
            spend.cloned(),
            clock,
            answer,
        ))
        .await;
        match retried {
            Ok(answer) => received(answer),
            Err(refusal) => refused_by(refusal, origin),
        }
    }

    /// The one retry of a query whose flight answered what the query cannot take. It waits for
    /// that flight to leave, or it joins the same flight again and reads the same answer. Review
    /// found it. Then it leads a new flight where no flight of the question is open, and resolves
    /// alone where one is ([`Self::alone`]): it never waits on a flight of another query, whose
    /// answer can rest on another clock too. So a query resolves twice at most, and the answer of
    /// the retry stands. The guard of the answers reads it as it leaves.
    #[allow(clippy::too_many_arguments)]
    async fn retry(
        &self,
        forwarder: &Arc<Forwarder>,
        request: &Request<'static>,
        policy: &Arc<Policy>,
        (bypass, trigger): (bool, Trigger),
        spend: Option<Arc<Spend>>,
        clock: &Clock,
        mut read: resolver::Waiting<Arc<Answer<'static>>>,
    ) -> Result<Option<Arc<Answer<'static>>>, Refusal> {
        read.ended().await;
        drop(read);
        #[cfg(test)]
        crate::tests::before_retry(&request.question).await;
        let refreshed = self.refresh(
            forwarder,
            request,
            policy,
            (bypass, trigger),
            spend.clone(),
            Some(clock),
        );
        let mut answer = match refreshed {
            Refresh::Leader(answer) => answer,
            Refresh::Waiter(_) => {
                let task =
                    self.alone(forwarder, request, policy, (bypass, trigger), spend, clock)?;
                return Ok(task.await.ok().map(Arc::new));
            }
            Refresh::Refused(refusal) => return Err(refusal),
        };
        Ok(match trigger {
            Trigger::Background => answer.recv().await,
            _ => answer.recv_for_client().await,
        })
    }

    /// Resolve `request` alone, outside the table of flights, for the retry of a query that found
    /// a flight of the question open. It takes the two permits of `trigger` as a leader takes them,
    /// the capacity of resolutions and the place of its client, so the caps hold for it. It runs in
    /// a task of its own, which goes on where its caller stops waiting, as a flight does, at
    /// `clock.for_flight()`: the moment of the query, and a mark of its own.
    fn alone(
        &self,
        forwarder: &Arc<Forwarder>,
        request: &Request<'static>,
        policy: &Arc<Policy>,
        (bypass, trigger): (bool, Trigger),
        spend: Option<Arc<Spend>>,
        clock: &Clock,
    ) -> Result<tokio::task::JoinHandle<Answer<'static>>, Refusal> {
        let admitted = self.admit(policy, trigger)?;
        let (service, forwarder) = (self.clone(), Arc::clone(forwarder));
        let (request, policy, clock) = (request.clone(), Arc::clone(policy), clock.for_flight());
        Ok(tokio::spawn(async move {
            let fetched = service
                .fetch(
                    &forwarder,
                    &request,
                    bypass,
                    policy,
                    trigger,
                    spend.as_deref(),
                    &clock,
                )
                .await;
            count_refresh(trigger, &fetched);
            drop(admitted);
            fetched
        }))
    }

    /// Refresh `request` behind the answer a hit found due, paid for by `client`, and wait for
    /// nothing.
    ///
    /// The client's own request, which is the query its miss sends, so it discloses nothing the
    /// miss does not, and a miss of the same request joins it in the single flight. A refusal is
    /// counted as a skipped prefetch and nowhere else: nothing was dropped, so no rate limit line
    /// and no rate limit counter.
    fn prefetch(
        &self,
        forwarder: &Arc<Forwarder>,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        client: std::net::IpAddr,
    ) {
        let request = request.clone().into_owned();
        let refreshed = self.refresh(
            forwarder,
            &request,
            policy,
            (false, Trigger::Prefetch { client }),
            None,
            None,
        );
        let skipped = match refreshed {
            Refresh::Leader(_) => return,
            Refresh::Waiter(_) => "joined",
            Refresh::Refused(Refusal::Spent | Refusal::Limited(_)) => "limited",
            Refresh::Refused(Refusal::Capacity) => "capacity",
            Refresh::Refused(Refusal::Full) => "busy",
        };
        counter!(
            cache::telemetry::PREFETCH_SKIPPED,
            "trigger" => "prefetch",
            "reason" => skipped,
        )
        .increment(1);
    }

    /// A query with stale data behind it: a refresh started or joined, and a wait of `stale_wait`
    /// for it (RFC 8767 section 5).
    ///
    /// Three outcomes. A refresh that answers inside the wait answers the client, and `fetch`
    /// already wrote it to the cache. A refresh that fails inside the wait sends the stale answer
    /// at once, rather than waiting out the rest. And where the wait ends first, the cache is read
    /// once more, because the leader writes the cache before it sends. Without an answer there, the
    /// stale one goes out, and the refresh runs on in its own task.
    ///
    /// A refresh that does not start, because the client is past a limit or the server is at its
    /// cap, sends the stale answer with no refresh. A stale answer is from the cache, and a client
    /// past its limit is still answered from the cache.
    ///
    /// `spend` is the budget of a chase across routes that this refresh is a half of, which it
    /// spends from as `resolve_new` does.
    ///
    /// A waiter whose flight read the deadline of a copy at the clock of its leader reads nothing
    /// of that answer: not whether it refreshes, not the stale data, not the hold of a prefix. It
    /// takes its one retry inside what is left of the wait, and the outcomes above read the
    /// answer of the retry. Where the wait ends first, the retry runs on in its own task.
    #[allow(clippy::too_many_arguments)]
    async fn race(
        &self,
        forwarder: &Arc<Forwarder>,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        client: std::net::IpAddr,
        asker: Option<scoped::Asker>,
        old: Box<resolver::CachedAnswer>,
        spend: Option<&Arc<Spend>>,
        clock: &Clock,
    ) -> Answer<'static> {
        let until = tokio::time::Instant::now() + policy.settings.stale_wait;
        let request = request.clone().into_owned();
        let served = |reason: &'static str| {
            counter!(cache::telemetry::STALE_SERVED, "reason" => reason).increment(1);
            from_cache((*old).clone(), Source::Stale)
        };
        let trigger = Trigger::Stale { client };
        let refreshed = self.refresh(
            forwarder,
            &request,
            policy,
            (false, trigger),
            spend.cloned(),
            Some(clock),
        );
        let (mut answer, led) = match refreshed {
            Refresh::Leader(answer) => (answer, true),
            Refresh::Waiter(answer) => (answer, false),
            Refresh::Refused(refusal) => {
                self.refused_stale(refusal, client, &request, policy, clock);
                return served("refused");
            }
        };
        let mut heard = tokio::time::timeout_at(until, answer.recv_for_client())
            .await
            .map(Ok);
        if !led && matches!(&heard, Ok(Ok(Some(fetched))) if fetched.touched) {
            // Boxed, as the retry of a query with no stale data is.
            let retry = Box::pin(self.retry(
                forwarder,
                &request,
                policy,
                (false, trigger),
                spend.cloned(),
                clock,
                answer,
            ));
            heard = tokio::time::timeout_at(until, retry).await;
        }
        match heard {
            Ok(Ok(Some(fetched))) if refreshes(&fetched) => {
                counter!(cache::telemetry::MISSES).increment(1);
                (*fetched).clone()
            }
            // A costly failure holds this client's prefix off, as it holds a waiter's that asked
            // with no stale data. A prefetch leader holds none, because no client asked. Found by
            // review. Touched work holds none either.
            Ok(Ok(Some(fetched))) => {
                if fetched.costly.is_some()
                    && !fetched.spent
                    && !fetched.touched
                    && !clock.touched()
                    && !policy.settings.rates.bypasses(client)
                {
                    self.inner.suppressed.hold(
                        client,
                        &request.question,
                        policy.cache_generation,
                        Instant::now(),
                    );
                }
                // The resolution of this query failed, so its row shows why.
                Answer {
                    path: fetched.path.clone(),
                    ..served("failed")
                }
            }
            Ok(Err(refusal)) => {
                self.refused_stale(refusal, client, &request, policy, clock);
                served("refused")
            }
            Ok(Ok(None)) => served("failed"),
            Err(_) => {
                if let Some((answer, _)) = self.tailored(forwarder, &request, policy, asker, None) {
                    return answer;
                }
                match self.look(&request, policy, forwarder, None) {
                    Some(found) if found.negative() != Some("failed") => {
                        read_answer(found, &self.inner.meters)
                    }
                    _ => served("waited"),
                }
            }
        }
    }

    /// The side effects that a refusal of the refresh of a stale query has, as on a query with no
    /// stale data: the limit noted, the capacity counted, and a prefix that found the server full
    /// held off for a second. Only the answer differs, the stale one. Found by review. A query
    /// whose reads met the deadline of a copy holds no prefix, as no such work does.
    fn refused_stale(
        &self,
        refusal: Refusal,
        client: std::net::IpAddr,
        request: &Request<'_>,
        policy: &Policy,
        clock: &Clock,
    ) {
        match refusal {
            Refusal::Limited(over) => note_limited(over),
            Refusal::Capacity | Refusal::Full | Refusal::Spent => {
                if matches!(refusal, Refusal::Capacity) {
                    counter!(telemetry::CAPACITY_REFUSED).increment(1);
                }
                if !policy.settings.rates.bypasses(client) && !clock.touched() {
                    self.inner.suppressed.hold(
                        client,
                        &request.question,
                        policy.cache_generation,
                        Instant::now(),
                    );
                }
            }
        }
        counter!(
            cache::telemetry::REFRESHES,
            "trigger" => "stale",
            "outcome" => "refused",
        )
        .increment(1);
    }

    /// Count a miss auto prefetch would have prevented, where prefetch is on.
    /// The cache still holds the expired entry of such a
    /// miss, because expiry is lazy and serve-stale keeps it for the stale window.
    fn note_late(&self, request: &Request<'_>, policy: &Policy, forwarder: &Forwarder) {
        let Some(rule) = policy.settings.prefetch else {
            return;
        };
        let late = resolver::due_at(
            &self.inner.cache,
            &request.question,
            forwarder.partition(policy.cache_generation),
            rule,
            Instant::now(),
        )
        .is_some_and(|due| due.asked && due.expired);
        if late {
            counter!(cache::telemetry::PREFETCH_LATE).increment(1);
        }
    }

    /// The stale answer for `request` from the plain cache, where serve-stale is on and the cache
    /// holds one.
    ///
    /// The plain cache alone. The network-aware store of ECS keeps no stale window, so a stale
    /// answer covers every client and goes out with SCOPE 0. An answer whose every link is fresh is
    /// not stale, so it is `None` here: the fresh reads own it.
    pub(crate) fn stale(
        &self,
        request: &Request<'_>,
        policy: &Policy,
        forwarder: &Forwarder,
    ) -> Option<resolver::CachedAnswer> {
        if self.inner.cache.stale_limits().window() == Ttl::ZERO {
            return None;
        }
        resolver::assemble_stale(
            &self.inner.cache,
            &request.question,
            forwarder.partition(policy.cache_generation),
            wall_seconds(),
            Instant::now(),
        )
        .filter(|found| found.freshness == cache::Freshness::Stale)
        // An entry the clock gate made has no stale window. A window of three days makes a short
        // deviation a long one.
        .filter(|found| {
            found.validation
                != tadoru_core::Validation::Indeterminate(tadoru_core::Undecided::Clock)
        })
    }

    /// A resolution of one question, started or joined, with nobody obliged to wait for it.
    ///
    /// The one place a resolution starts. A query waits on what this answers with no bound, a stale
    /// query waits on it for `stale_max_wait_ms`, and a prefetch does not wait at all. So the three
    /// share one single flight, one task, one match that takes the permits, and one write to the
    /// cache.
    ///
    /// The permits are taken under the lock the single flight holds, so a cache hit and a waiter
    /// cost nothing against them, and a leader refused a permit opens no slot for others to wait on.
    /// The server's own cap is asked first, so a
    /// client the cap refuses spends none of its own budget. Both permits come back together to the
    /// leader, and neither leaves a slot open where the other refused.
    ///
    /// `clock` is the clock of the query that asks, and `None` for a prefetch, which no query
    /// leads. A leader runs its flight at `clock.for_flight()`, the moment of its query with a mark
    /// of its own, and a prefetch at [`Clock::for_work`].
    fn refresh(
        &self,
        forwarder: &Arc<Forwarder>,
        request: &Request<'static>,
        policy: &Arc<Policy>,
        (bypass, trigger): (bool, Trigger),
        spend: Option<Arc<Spend>>,
        clock: Option<&Clock>,
    ) -> Refresh {
        let joined = policy
            .asking
            .join_admitted(request, || self.admit(policy, trigger));
        match joined {
            Err(refusal) => Refresh::Refused(refusal),
            Ok(Admitted::Refused) => Refresh::Refused(Refusal::Full),
            Ok(Admitted::Waiter(answer)) => Refresh::Waiter(answer),
            Ok(Admitted::Leader(leader, resolving)) => {
                // In a task of its own, so no client's disconnection ends a
                // query that others are waiting for. The caller then waits on
                // the same channel as everybody else, or does not wait at all.
                let answer = leader.subscribe();
                let service = self.clone();
                let forwarder = Arc::clone(forwarder);
                let request = request.clone();
                // The task outlives this call, so it owns the policy it was
                // started under rather than borrowing it. That is also what
                // makes the coalesced answer consistent: every waiter gets the
                // answer the leader fetched under one generation.
                let policy = Arc::clone(policy);
                let suppressible = trigger.client().filter(|client| {
                    trigger.waited_on() && !policy.settings.rates.bypasses(*client)
                });
                let flight = clock.map_or_else(Clock::for_work, Clock::for_flight);
                tokio::spawn(async move {
                    let fetched = service
                        .fetch(
                            &forwarder,
                            &request,
                            bypass,
                            Arc::clone(&policy),
                            trigger,
                            spend.as_deref(),
                            &flight,
                        )
                        .await;
                    count_refresh(trigger, &fetched);
                    // The leader's own prefix is held off before the flight closes, the way the
                    // cache is written before it. A query from that prefix arriving between the
                    // two otherwise walked again. Found by review. Each waiter holds its own
                    // prefix when its answer comes back.
                    // A spent later half holds no prefix off: its failure is its question's alone.
                    // Nor does work that read the deadline of a copy.
                    if let Some(client) = suppressible
                        && fetched.costly.is_some()
                        && !fetched.spent
                        && !fetched.touched
                    {
                        service.inner.suppressed.hold(
                            client,
                            &request.question,
                            policy.cache_generation,
                            Instant::now(),
                        );
                    }
                    // The cache is written before the answer is sent, so a query that arrives after
                    // the question is forgotten finds the answer there rather than asking again. A
                    // waiter that joined before then reads it off the flight. A prefetch reads
                    // nothing, so its answer counts for the clients that joined it alone.
                    // The places of this resolution, under the cap and among those of its client
                    // in flight, come back here, whether or not that client still waits. They come
                    // back before the answer goes out, so a client that has its answer finds its
                    // places free. No await lies between the two steps.
                    drop(resolving);
                    leader.finish(Arc::new(fetched));
                });
                Refresh::Leader(answer)
            }
        }
    }

    /// The two permits of a resolution for `trigger`: the capacity of resolutions and the budget of
    /// its client. The server's own cap is asked first, so a client the cap refuses spends none of
    /// its own budget.
    fn admit(
        &self,
        policy: &Policy,
        trigger: Trigger,
    ) -> Result<(rate::Running, rate::Permit), Refusal> {
        match trigger {
            Trigger::Query { client } | Trigger::Stale { client } => {
                let running = self
                    .inner
                    .capacity
                    .start(policy.settings.max_resolutions)
                    .ok_or(Refusal::Capacity)?;
                let permit = self
                    .inner
                    .rates
                    .start_resolution(client, &policy.settings.rates, Instant::now())
                    .map_err(Refusal::Limited)?;
                Ok((running, permit))
            }
            // Half the cap and half the client's budget, so a refresh nobody waits on never
            // refuses a query somebody waits on.
            Trigger::Prefetch { client } => {
                let running = self
                    .inner
                    .capacity
                    .start(background_places(&policy.settings))
                    .ok_or(Refusal::Capacity)?;
                let permit = self
                    .inner
                    .rates
                    .start_prefetch(client, &policy.settings.rates, Instant::now())
                    .ok_or(Refusal::Spent)?;
                Ok((running, permit))
            }
            // Half the cap, as for a prefetch, and no client's budget, because no client asked.
            Trigger::Background => {
                let running = self
                    .inner
                    .capacity
                    .start(background_places(&policy.settings))
                    .ok_or(Refusal::Capacity)?;
                Ok((running, rate::Permit::uncounted_resolution()))
            }
        }
    }

    /// The tailored answer the network-aware store holds for this client, if it holds one.
    ///
    /// The client is matched by the address its option named where the query carries one, and by
    /// its own address otherwise. An entry stored for an exact source length answers only a query
    /// whose option has that length (RFC 7871 section 7.3.2).
    ///
    /// With the outbound direction off, nothing is read and no lock is taken. No answer goes into
    /// the store under such a policy, because an answer is stored for the bits this server sends.
    /// The bits sent are part of what an answer depends on, so a policy that sends none runs under
    /// a cache generation of its own, and the store holds nothing that its reads can match.
    pub(crate) fn tailored(
        &self,
        forwarder: &Forwarder,
        request: &Request<'_>,
        policy: &Policy,
        asker: Option<scoped::Asker>,
        prefetch: Option<tadoru_core::Prefetch>,
    ) -> Option<(Answer<'static>, bool)> {
        let asker = asker?;
        // The outbound direction off: nothing to read, and no lock.
        policy.settings.subnets.send()?;
        // An empty store: no lock, and no part, whose suffix of a forward or apex of a stub is a
        // name to copy, and no read of the clock.
        if self.inner.scoped.is_empty() {
            return None;
        }
        let found = self.inner.scoped.get(
            &request.question.name,
            request.question.qtype,
            request.question.qclass,
            forwarder.partition(policy.cache_generation),
            asker,
            prefetch,
            Instant::now(),
        )?;
        // The same rule as the plain cache: an entry the clock gate made is a miss once the gate
        // trusts the clock. The tailored read skipped it first. Found by review.
        if !self.decided(found.validation, policy) {
            return None;
        }
        self.inner.meters.now().count_hit();
        let answer = Answer {
            arrived: None,
            records: found.records,
            authorities: found.authorities,
            hops: found.hops,
            source: Source::Cache,
            scope: found.scope,
            // The state it was stored with. No set of it is judged again.
            verdict: (found.validation != tadoru_core::Validation::Unchecked).then(|| {
                resolver::Verdict {
                    validation: found.validation,
                    sets: Vec::new(),
                }
            }),
            ..Answer::code(Rcode::NOERROR)
        };
        // The claim goes back beside the answer, so the caller that passed the rule starts the
        // refresh.
        Some((answer, found.claimed))
    }

    /// The answer the cache already holds, or the one the spans of proven denials make.
    pub(crate) fn cached(
        &self,
        request: &Request<'_>,
        policy: &Policy,
        forwarder: &Forwarder,
    ) -> Option<Answer<'static>> {
        // One hit or one miss for one query, however many lookups the answer
        // took. An answer behind an alias is a chain of them, and an operator
        // reading a hit ratio means "how many queries did this save", not "how
        // many map lookups succeeded". An answer the spans made is neither. The
        // hit ratio stays the ratio of answers the answer cache held, and a
        // counter of its own counts the spans.
        match self.look(request, policy, forwarder, None) {
            Some(found) => Some(read_answer(found, &self.inner.meters)),
            None => {
                counter!(cache::telemetry::MISSES).increment(1);
                None
            }
        }
    }

    /// What the plain cache holds for `request`, fresh, and counted nowhere. The caller counts it
    /// where it chooses the answer, so a query moves one of the cache counters and not three.
    pub(crate) fn look(
        &self,
        request: &Request<'_>,
        policy: &Policy,
        forwarder: &Forwarder,
        prefetch: Option<tadoru_core::Prefetch>,
    ) -> Option<resolver::CachedAnswer> {
        let now = Instant::now();
        let system_time = std::time::SystemTime::now();
        // A client's read marks the name it asked where the answer stands, so it reads the verdict
        // of the clock gate before the read, and the test below reads the same verdict. A read
        // then never marks an answer that the test drops.
        let client = prefetch.map(|prefetch| cache::ClientRead {
            prefetch,
            dropped: self.dropped(policy, system_time, now),
        });
        let found = self.read(request, policy, forwarder, client, now, system_time)?;
        // An entry the clock gate made is a miss once the gate trusts the clock, so the first query
        // after a time client sets it validates again, and no client waits out the 30 seconds with a
        // SERVFAIL.
        let stands = match client {
            Some(client) => Some(found.validation) != client.dropped,
            None => self.decided(found.validation, policy),
        };
        stands.then_some(found)
    }

    /// Whether a state the cache holds still stands. Every state but the clock's does. A clock the
    /// gate now trusts makes its own entries a miss.
    pub(crate) fn decided(&self, state: tadoru_core::Validation, policy: &Policy) -> bool {
        state != tadoru_core::Validation::Indeterminate(tadoru_core::Undecided::Clock)
            || self
                .dropped(policy, std::time::SystemTime::now(), Instant::now())
                .is_none()
    }

    /// The state of a cached answer that no longer stands at this moment: the state the clock gate
    /// gives its own entries, once the gate trusts the clock. `None` where no state is dropped.
    fn dropped(
        &self,
        policy: &Policy,
        system_time: std::time::SystemTime,
        now: Instant,
    ) -> Option<tadoru_core::Validation> {
        let validator = policy.settings.dnssec.as_ref()?;
        (!validator.clock.clock(system_time, now).grace()).then_some(
            tadoru_core::Validation::Indeterminate(tadoru_core::Undecided::Clock),
        )
    }

    /// The three readers of the cache, by the route.
    fn read(
        &self,
        request: &Request<'_>,
        policy: &Policy,
        forwarder: &Forwarder,
        client: Option<cache::ClientRead>,
        now: Instant,
        system_time: std::time::SystemTime,
    ) -> Option<resolver::CachedAnswer> {
        // A name the walk answers reads a denial of a name above as well (RFC 8020), stopped at the
        // cuts the walk knows. Only such a name, and not every name of the recursive mode: a name
        // under a `[[forward]]` goes to that forward, and a denial the walk cached for its parent
        // says nothing about what the router there holds. Review found the first version reading
        // the reach for every route. A forwarded NXDOMAIN carries no proof of the zone that said
        // it, so the forwarding mode reads the name alone.
        //
        // Where this route validates, `aggressive_nsec` is on and the clock gate trusts the wall
        // clock, the spans of proven denials answer a miss in either mode.
        // A span lives up to three hours. A clock set back past the floor in that time is `Wrong`,
        // and `Wall::checked_seconds` gives it no seconds, so it reads none of the spans.
        let via = forwarder.via();
        let negative = forwarder
            .validator
            .as_ref()
            .filter(|validator| validator.aggressive)
            .map(|validator| (validator, validator.negative.load()));
        let aggressive = negative.as_ref().and_then(|(validator, negative)| {
            let wall = validator.wall(&request.question.name, system_time, now);
            Some(resolver::Aggressive {
                via: &via,
                wall: wall.checked_seconds(system_time)?,
                negative,
                system_time,
            })
        });
        match forwarder.walk.as_ref().map(RouteWalk::delegations) {
            Some(delegations) => resolver::assemble_reaching(
                &self.inner.cache,
                &request.question,
                forwarder.partition(policy.cache_generation),
                delegations,
                client,
                aggressive,
                now,
            ),
            None => assemble(
                &self.inner.cache,
                &request.question,
                forwarder.partition(policy.cache_generation),
                client,
                aggressive,
                now,
            ),
        }
    }
}

/// Why a leader was not admitted.
enum Refusal {
    /// The server runs as many resolutions as its cap allows.
    Capacity,
    /// The client is past one of its own limits.
    Limited(rate::Over),
    /// Too many distinct questions are in flight, which is the bound of the single flight.
    Full,
    /// The payer of a prefetch spent the first half of its resolution budget, which is all a
    /// prefetch may spend. Counted as a skipped prefetch and nowhere else.
    Spent,
}

/// A resolution of one question, started or joined by [`DnsService::refresh`]. The variants carry
/// the names of `resolver::Admitted`, which is what they come from.
enum Refresh {
    /// This call started it, in a task of its own. The receiver hears the answer.
    Leader(resolver::Waiting<Arc<Answer<'static>>>),
    /// One was running already, and this call joined it.
    Waiter(resolver::Waiting<Arc<Answer<'static>>>),
    /// None started, and the `Refusal` says why.
    Refused(Refusal),
}

/// Why a resolution was wanted, and who pays for it.
///
/// The client lives inside the variants that have one. A resolution no client asked for then has no
/// client to invent, which is the auto prefetch.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Trigger {
    /// A client asked, and waits with no bound.
    Query { client: std::net::IpAddr },
    /// A client asked, found stale data, and waits `stale_max_wait_ms` at most.
    Stale { client: std::net::IpAddr },
    /// A client's hit found the entry due, and the client pays. Nobody waits.
    Prefetch { client: std::net::IpAddr },
    /// The server asked for itself, for the flattening task of an ANAME. No client pays, and the
    /// task waits.
    Background,
}

impl Trigger {
    /// The client whose query caused the work, or `None` for work of the server.
    fn client(self) -> Option<std::net::IpAddr> {
        match self {
            Self::Query { client } | Self::Stale { client } | Self::Prefetch { client } => {
                Some(client)
            }
            Self::Background => None,
        }
    }

    /// Whether a client waits on this resolution. A costly failure of one that nobody waits on
    /// holds no prefix, because no client asked.
    pub(crate) fn waited_on(self) -> bool {
        match self {
            Self::Query { .. } | Self::Stale { .. } => true,
            // The task waits, but no client asked, so no prefix is held.
            Self::Prefetch { .. } | Self::Background => false,
        }
    }

    /// The label on `dns_cache_refreshes_total`, or `None` for a plain miss, which the miss
    /// counter counts.
    fn refresh_label(self) -> Option<&'static str> {
        match self {
            Self::Query { .. } | Self::Background => None,
            Self::Stale { .. } => Some("stale"),
            Self::Prefetch { .. } => Some("prefetch"),
        }
    }
}

/// Count a refresh by what triggered it, and by whether it refreshed. A plain miss is counted by the
/// miss counter, so it is not counted here.
fn count_refresh(trigger: Trigger, fetched: &Answer<'_>) {
    if let Some(label) = trigger.refresh_label() {
        let outcome = match refreshes(fetched) {
            true => "refreshed",
            false => "failed",
        };
        counter!(
            cache::telemetry::REFRESHES,
            "trigger" => label,
            "outcome" => outcome,
        )
        .increment(1);
    }
}

/// What a query whose resolution was refused is told, by who asked. The server's own lookup asked
/// nothing where the cap or the table of questions in flight was full, and no client waits on it: no
/// refusal is counted, and the task tries again a moment later.
fn refused_by(refusal: Refusal, origin: Origin) -> Answer<'static> {
    match (refusal, origin) {
        (Refusal::Capacity | Refusal::Full, Origin::Server) => Answer {
            skipped: true,
            ..Answer::code(Rcode::SERVFAIL)
        },
        (refusal, _) => refused(refusal),
    }
}

/// A read of the cache as an answer. One that the spans made is not a hit of the answer cache, so
/// it moves no hit counter. It counts in `dns_cache_synthesized_total` instead, and the query log
/// names it apart.
pub(crate) fn read_answer(
    found: resolver::CachedAnswer,
    meters: &meters::Meters,
) -> Answer<'static> {
    if found.synthesized {
        // The spans make a denial or a wildcard answer. A denial at the end of an alias chain
        // carries the chain as records, so the rcode and the SOA give the kind, not the records.
        let kind = match found.negative() {
            None => "wildcard",
            Some(kind) => {
                debug_assert!(matches!(kind, "nxdomain" | "nodata"), "spans made {kind}");
                kind
            }
        };
        counter!(cache::telemetry::SYNTHESIZED, "kind" => kind).increment(1);
        from_cache(found, Source::Synthesized)
    } else {
        from_cache(counted_hit(found, meters), Source::Cache)
    }
}

/// A cache hit, counted: a hit, and a negative hit of its kind where it is one.
fn counted_hit(found: resolver::CachedAnswer, meters: &meters::Meters) -> resolver::CachedAnswer {
    meters.now().count_hit();
    if let Some(kind) = found.negative() {
        counter!(cache::telemetry::NEGATIVE_HITS, "kind" => kind).increment(1);
    }
    found
}

/// Whether this query goes past the cache in both directions.
///
/// Where this server validates, nothing does. Every entry was fetched with DO, so a DO query reads
/// the same entries and the writer adds the signatures. A CD query reads them too: a Secure or
/// Insecure entry is what the upstream returned, and a Bogus one is the failure entry that holds
/// the data.
///
/// Where the route does not validate, the CD and DO bits still bypass it. A query with checking
/// disabled asks the upstream for data it would otherwise refuse, and storing that would serve it
/// to the next client. A query with DO wants signatures that nothing stores, and a cached answer
/// would hand a validating client an unsigned copy of a signed name. A `[[forward]]` with
/// `dnssec = "insecure"` is such a route on a server that validates.
pub(crate) fn bypassed(request: &Request<'_>, forwarder: &Forwarder) -> bool {
    forwarder.validator.is_none() && (request.checking_disabled || request.dnssec_ok)
}

/// The wall clock in seconds since 1970, which a signature is judged against. A clock before 1970
/// reads as zero, and every signature is then past, which is the strict side. The count wraps at
/// 2106, as the serial time of RFC 1982 does.
fn wall_seconds() -> u32 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    since as u32
}

/// The answer a client gets from what the cache holds.
///
/// The records carry what is left of their time to live, not what arrived (RFC 2181 section 8),
/// so every cache downstream expires in step with this one. A denial comes back with its own
/// response code and the SOA that says how long it is good for. A stale answer carries the stale
/// answer time to live on every stale link, which the cache gave it.
///
/// A stale answer carries code 3, and a stale NXDOMAIN code 19 alone, because section 4.20 of RFC
/// 8914 defines 19 for that answer and 3 beside it says nothing more.
///
/// It does not read `CachedAnswer::synthesized`. `read_answer` is its one reader. A stale read
/// passes no spans to the cache, so a stale answer is never synthesized.
pub(crate) fn from_cache(found: resolver::CachedAnswer, source: Source) -> Answer<'static> {
    let failed = found.negative() == Some("failed");
    let extended = match (source, found.rcode) {
        (Source::Stale, Rcode::NXDOMAIN) => {
            vec![ExtendedError::new(InfoCode::STALE_NXDOMAIN_ANSWER)]
        }
        (Source::Stale, Rcode::NOERROR) => vec![ExtendedError::new(InfoCode::STALE_ANSWER)],
        _ => Vec::new(),
    };
    Answer {
        exit: None,
        spent: false,
        resting: false,
        arrived: None,
        extended,
        rcode: found.rcode,
        records: found.records,
        source,
        upstream: None,
        path: None,
        authorities: found.authorities,
        additionals: Vec::new(),
        required: 0,
        truncated: false,
        // Already remembered, which is how it came to be here.
        cacheable: Vec::new(),
        denial: None,
        // A failure entry is a failed resolution, read again. The chase across routes holds its
        // own question off where the target's entry says so.
        failed,
        authoritative: false,
        soa_line: None,
        blocked: None,
        limited: false,
        skipped: false,
        chain_judged: false,
        timed_out: false,
        touched: false,
        unproven: false,
        hops: found.hops,
        note: None,
        expire: None,
        costly: None,
        scope: 0,
        // The weakest state of the links it was read from. No set of it is judged again.
        held: found.held,
        verdict: (found.validation != tadoru_core::Validation::Unchecked).then(|| {
            resolver::Verdict {
                validation: found.validation,
                sets: Vec::new(),
            }
        }),
    }
}

/// Whether an answer refreshes the question it answers (RFC 8767 section 4).
///
/// NOERROR or NXDOMAIN, and not a failure, a costly failure, a refusal by a limit or an answer
/// that failed validation. Whether the
/// cache stored it does not matter: the client gets a current answer either way. The response code
/// is read here rather than trusted from `failed`, because a walk's reply comes back as an answer
/// whatever its code. REFUSED does not refresh, although RFC 8767 section 6 allows it: every
/// upstream refusing this server is an outage from the client's side.
pub(crate) fn refreshes(answer: &Answer<'_>) -> bool {
    matches!(answer.rcode, Rcode::NOERROR | Rcode::NXDOMAIN)
        && !answer.failed
        && answer.costly.is_none()
        && !answer.limited
        // An answer that failed validation is no fresher than the stale one it would replace.
        && !matches!(answer.validation(), tadoru_core::Validation::Bogus(_))
}

/// The answer of a flight, read as a client's where a client asked. The coalescing counters count
/// the reads of clients alone, so the server's own lookup moves neither.
async fn heard(
    answer: &mut resolver::Waiting<Arc<Answer<'static>>>,
    origin: Origin,
) -> Option<Arc<Answer<'static>>> {
    match origin {
        Origin::Client { .. } => answer.recv_for_client().await,
        Origin::Server => answer.recv().await,
    }
}

/// What a query waiting with no bound is told, from what its resolution sent.
fn received(answer: Option<Arc<Answer<'static>>>) -> Answer<'static> {
    match answer {
        Some(answer) => (*answer).clone(),
        // The leader's task ended without sending, which a panic inside it would do. SERVFAIL is
        // what this server says when it could not resolve.
        None => Answer::code(Rcode::SERVFAIL),
    }
}

/// What a query whose resolution was refused is told.
fn refused(refusal: Refusal) -> Answer<'static> {
    match refusal {
        Refusal::Limited(over) => {
            note_limited(over);
            Answer {
                arrived: None,
                limited: true,
                ..Answer::code(Rcode::REFUSED)
            }
        }
        // The server is full. SERVFAIL rather than silence, because this is the server's own
        // condition rather than an attacker's traffic, and not a queue, because a queue here is
        // memory an attacker chooses the size of. It is a capacity failure, so it is not cached,
        // and the prefix that asked is held off for a second.
        Refusal::Capacity => {
            counter!(telemetry::CAPACITY_REFUSED).increment(1);
            Answer {
                arrived: None,
                costly: Some(Cost::Machine),
                ..Answer::code(Rcode::SERVFAIL)
            }
        }
        // Too many distinct questions at once. Refusing is the answer: a queue here is memory a
        // client chooses the size of. It is this server at capacity, which is a costly failure.
        Refusal::Full | Refusal::Spent => Answer {
            arrived: None,
            costly: Some(Cost::Machine),
            ..Answer::code(Rcode::SERVFAIL)
        },
    }
}
