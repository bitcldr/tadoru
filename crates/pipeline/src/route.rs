//! Where a name goes: the routes of a policy, their build, and the answer of a zone, a stub or a
//! route that reads the answer of another.

use crate::answer::{Answer, Note, WalkedChain};
use crate::chase::parent::ParentUnknown;
use crate::chase::{
    AliasExit, ChaseState, LeadsTo, Rewrites, alias_step, alias_target, chain_failure,
    dname_rewrites, held_within, joined_chain, joined_path, joined_upstream, kept_before,
    rewrites_name,
};
use crate::forward::{Concurrency, Forwarder, Forwarding, Running, forwarder_on};
use crate::policy::Policy;
use crate::stop::{self, Clock};
use crate::{
    Deciding, DnsService, Forbidden, LearnedStubs, Origin, RecursionList, Settings, dnssec_ok,
    flattened, identity, joined_verdict, outbound_subnet, update,
};
use cache::Cache;
use dns_proto::{
    Class, InfoCode, LowercaseName, LowercaseSuffix, Message, Name, Question, RData, Rcode, Record,
    RecordType, Suffixes,
};
use resolver::{Upstream, UpstreamHealth};
use std::sync::Arc;
use std::time::Instant;
use tadoru_core::Generation;

mod ds_above;

/// Where one chain question goes ([`Policy::chain_route`]).
#[derive(Debug)]
pub(crate) enum ChainRoute<'p> {
    /// A zone this server holds answers the name. It is unsigned, and it takes the place of a
    /// signed parent, so the zone the question is about reads Insecure.
    Local,
    /// This route answers it.
    Ask(&'p Arc<Forwarder>),
    /// The route of the name has nobody to ask: no ordinary upstream, or a stub with no servers to
    /// start at. The chain cannot be built, so a route that validates answers SERVFAIL. Review
    /// found it read as a zone of this server, Insecure, so a tampered answer passed.
    Unreachable,
}

/// What answers one name.
///
/// A zone covers the two zone classes, because the difference between them is which one wins and
/// the answer is built the same way from either. Each variant borrows the policy, so a route is a
/// copy of a few references, and the query passes the one it read down.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Route<'p> {
    /// A zone this server holds, whoever put it there.
    Zone(&'p zone::Zone),
    /// A suffix an operator sends somewhere, with the client that spends its destinations.
    ///
    /// The entry itself is not here. `Policy::forward_for` answers with it, which is what the
    /// validation reads `dnssec` and `note` through, and the suffix travels on the [`Forwarder`]
    /// because that is what names it in a log line.
    Forwarded(&'p Arc<Forwarder>),
    /// A stub zone an operator wrote, whose servers a walk starts at.
    Stub(&'p StubRoute),
    /// The ordinary upstream list, which is every name nothing above covers.
    Upstream,
}

impl StubRoute {
    /// The part of the cache of this route under `generation`: the part of its forwarder, at its
    /// trust epoch, or the part of its apex at the trust epoch of the route where it has no servers
    /// to ask, which a refresh that loses the servers moves.
    pub(crate) fn partition(&self, generation: Generation) -> tadoru_core::Partition<'_> {
        self.forwarder.as_ref().map_or_else(
            || {
                tadoru_core::Partition::in_stub(generation, self.apex.borrowed())
                    .at_epoch(self.epoch)
            },
            |forwarder| forwarder.partition(generation),
        )
    }

    /// The store of the cuts that the walk of this stub learned, where it has servers to start at.
    pub(crate) fn delegations(&self) -> Option<&resolver::Delegations> {
        match &self.forwarder.as_ref()?.walk {
            Some(RouteWalk::Stub(walk)) => Some(&**walk.delegations()),
            Some(RouteWalk::Root(_)) | None => None,
        }
    }
}

/// A stub zone that is on, with the client that walks from its servers.
#[derive(Debug, Clone)]
pub(crate) struct StubRoute {
    /// The id of the stub zone, which the report of the routes in force names it by.
    id: zone::ZoneId,
    pub(crate) apex: Name<'static>,
    /// What a stub that learns its servers starts at, its last refresh, which the route was built
    /// from. `None` for a static stub and for a learned one before its first refresh.
    learned: Option<Arc<zone::LearnedStub>>,
    /// Whether the answers of the stub are held to the check of rebinding, its `rebind_protection`.
    protected: bool,
    /// The client whose walk starts at the servers of the stub. `None` for a stub with no servers
    /// to start at, such as a learned stub before its first refresh, which answers SERVFAIL to the
    /// walk.
    pub(crate) forwarder: Option<Arc<Forwarder>>,
    /// The trust epoch of the route, the one of its forwarder where it has one, kept across a time
    /// with none.
    pub(crate) epoch: u64,
}

impl Route<'_> {
    /// Whether answering this way means asking somebody else.
    ///
    /// A zone is data on this machine, so answering from one costs nothing and hides nothing. The
    /// other two are work done for whoever asked, which is what the recursion list decides about.
    /// Asking a router on a client's behalf is still work done for them.
    pub(crate) fn asks_elsewhere(&self) -> bool {
        matches!(self, Self::Forwarded(_) | Self::Stub(_) | Self::Upstream)
    }
}

/// Build one forwarder per `[[forward]]`, keeping the latency history where it still holds.
///
/// `running` is the policy in force. A suffix keeps its history where all of these are the same:
/// the suffix, its entries, the upstreams built from them, with the route and the protocol of
/// each, the alpha, the timeout and the deadline. The history is measured against them, which is
/// what [`DnsService::reload`] compares for the ordinary list. The chain store and the trust epoch
/// of a validating forward go with the history.
///
/// Matched by suffix rather than by place in the file. An entry added above another one moves every
/// place below it, and the history belongs to the destinations rather than to a line number.
pub(crate) fn build_suffix_forwarders(
    settings: &Settings,
    running: Option<&Policy>,
    epochs: &Epochs<'_>,
) -> Vec<(tadoru_core::Forward, Arc<Forwarder>)> {
    settings
        .forwards
        .iter()
        .map(|forward| {
            // One `Upstream` per address rather than one holding them all. The resolver budgets its
            // attempts by upstream count and measures health per upstream, so a single one would
            // leave every address past the retry budget untried and would average them into one
            // number. Review found that: `to = [a, b, c]` never reached `c`.
            // Each entry takes the route of its whole entry, from the routes that the ordinary
            // list was built with.
            let upstreams: Vec<Upstream> = forward
                .to()
                .flat_map(|entry| Upstream::routed(entry, &settings.forwarding.routes))
                .collect();
            let forwarding = Forwarding {
                upstreams,
                resolution: settings.forwarding.resolution.clone(),
                latency_alpha: settings.forwarding.latency_alpha,
                concurrency: settings.forwarding.concurrency,
                routes: settings.forwarding.routes.clone(),
            };
            // The entry with this exact suffix, rather than the one a lookup would answer with. A
            // shorter suffix covering this one is a different entry with its own destinations.
            let in_force = running.and_then(|running| {
                let mut held = running.by_suffix.iter();
                held.find(|(same, _)| same.suffix() == forward.suffix())
            });
            let keep = running.zip(in_force).and_then(|(running, (same, held))| {
                // The same entries, and the same upstreams built from them. An upstream holds the
                // route of its entry and its protocol, so a change of route, such as from one proxy
                // to another, or of a plain entry from UDP to TCP through a proxy, keeps no
                // history, no rest, no chain store and no trust epoch: each was measured or proved
                // over the old way.
                if !same.to().eq(forward.to()) || held.upstreams != forwarding.upstreams {
                    return None;
                }
                if running.settings.forwarding.latency_alpha != settings.forwarding.latency_alpha
                    || running.settings.forwarding.resolution.upstream_timeout()
                        != settings.forwarding.resolution.upstream_timeout()
                    || running.settings.forwarding.resolution.deadline()
                        != settings.forwarding.resolution.deadline()
                {
                    return None;
                }
                Some(held.as_ref())
            });
            // A forward the operator wrote `dnssec = "insecure"` for validates nothing, and
            // neither does one inside such a forward: its chain runs through a name the operator
            // took out of validation.
            let validates = *forward.dnssec() == tadoru_core::Dnssec::Validate
                && !inside_insecure(settings, forward.suffix());
            // A store of its own, because a link this route proves says nothing about another
            // route's zone. Kept where the forwarder itself is kept, so a reload that keeps the
            // answers keeps the links that judged them. Not kept where `dnssec_sha1` changed: a
            // SHA-1 zone proved Secure under `validate` is Insecure under `insecure`, and a kept
            // link would judge it by keys the new rule cannot use. Found by review.
            let held = keep.and_then(|held| held.validator.as_ref());
            let validator = settings
                .dnssec
                .as_ref()
                .filter(|_| validates)
                .map(|validator| {
                    let chain = held
                        .filter(|held| held.support == validator.support)
                        .map(|held| Arc::clone(&held.chain))
                        .unwrap_or_else(|| {
                            Arc::new(resolver::Chain::new(resolver::Chain::FORWARD_BYTES))
                        });
                    Arc::new(resolver::Validator {
                        chain,
                        ..resolver::Validator::clone(validator)
                    })
                });
            // A validating route sets DO and CD on every query it sends.
            let base = forwarder_on(
                &forwarding,
                Running {
                    keep,
                    same_route: in_force.map(|(_, held)| held.as_ref()),
                },
                &forward.suffix().to_string(),
            );
            let resolution = base.resolution.clone().with_dnssec(validator.is_some());
            let epoch = forward_epoch(running, forward.suffix(), validator.as_deref(), epochs);
            let client = Arc::new(Forwarder {
                suffix: Some(forward.suffix().clone()),
                exempt: match forward.rebind_protection() {
                    true => None,
                    false => Some(forward.suffix().clone()),
                },
                validator,
                resolution,
                epoch,
                ..base
            });
            (forward.clone(), client)
        })
        .collect()
}

/// The trust epoch of the forward of `suffix` built with `validator` over the policy `running`. A
/// forward that does not validate has none, so its part is the part of its suffix at epoch 0. One
/// that keeps the chain store of the forward of `running` keeps its epoch, and one with a new store
/// takes a new one from `epochs` ([`Epochs::next`]), as a stub does, so no answer that the old
/// store proved is read under the new one, nor one that another service over the cache proved under
/// its own new store. A forward that `running` does not hold starts at 0: its suffix moved the
/// cache generation, because the forwards are in `AnswerIdentity`.
fn forward_epoch(
    running: Option<&Policy>,
    suffix: &Name<'static>,
    validator: Option<&resolver::Validator>,
    epochs: &Epochs<'_>,
) -> u64 {
    let Some(validator) = validator else {
        return 0;
    };
    let held = running.and_then(|running| {
        running
            .by_suffix
            .iter()
            .find(|(forward, _)| forward.suffix() == suffix)
    });
    match held {
        Some((_, held)) => match held.validator.as_ref() {
            Some(old) if Arc::ptr_eq(&old.chain, &validator.chain) => held.epoch,
            _ => epochs.next(held.epoch),
        },
        None => 0,
    }
}

/// Where the trust epochs of one build of a policy come from.
///
/// A build takes each new epoch from the cache ([`Cache::next_epoch`]), so two policies over one
/// cache never share an epoch of one route. Where the cache has no epoch left, the build notes it,
/// and must not be put in force: its caller builds again `apart`, under a generation that the cache
/// gives anew. Every part of such a generation is new, so a route keeps the epoch it had, and no
/// epoch is taken. A cache given to a service built over another one is built apart too, because
/// the epochs of the service came from the other cache.
pub(crate) struct Epochs<'c> {
    cache: &'c Cache,
    apart: bool,
    short: std::cell::Cell<bool>,
}

impl<'c> Epochs<'c> {
    pub(crate) fn of(cache: &'c Cache, apart: bool) -> Self {
        Self {
            cache,
            apart,
            short: std::cell::Cell::new(false),
        }
    }

    /// The epoch of a route with a new chain store or a new start, whose epoch was `after`.
    fn next(&self, after: u64) -> u64 {
        if self.apart {
            return after;
        }
        self.cache.next_epoch(after).unwrap_or_else(|| {
            self.short.set(true);
            after
        })
    }

    /// Whether the cache had no epoch left for the build.
    pub(crate) fn short(&self) -> bool {
        self.short.get()
    }
}

/// The walk that one route runs, where it walks rather than forwards: the walk from the root of the
/// ordinary route, or the walk of one stub zone. Each is made from the [`WalkBase`] of the settings.
#[derive(Debug, Clone)]
pub(crate) enum RouteWalk {
    /// The walk from the root of the ordinary route.
    Root(resolver::Iteration),
    /// The walk of one stub zone, from its servers.
    Stub(resolver::StubWalk),
}

impl RouteWalk {
    /// The store of zone cuts the walk reads.
    pub(crate) fn delegations(&self) -> &Arc<resolver::Delegations> {
        match self {
            Self::Root(walk) => walk.delegations(),
            Self::Stub(walk) => walk.delegations(),
        }
    }
}

/// The stub routes of `policy`, as the report of the routes in force gives them.
pub(crate) fn stubs_in_force_of(policy: &Policy) -> zone::StubsInForce {
    zone::StubsInForce {
        revision: policy.revision.value(),
        stubs: policy
            .stubs
            .iter()
            .map(|stub| {
                let route = zone::StubInForce {
                    apex: stub.apex.clone(),
                    learned: stub.learned.clone(),
                };
                (stub.id.clone(), route)
            })
            .collect(),
    }
}

/// One route per stub zone that is on, keeping the store of a walk whose servers are the same.
///
/// The walk of each stub is made from [`Settings::stub_base`]. A server of a stub named outside it
/// gets its address from `ordinary`, the ordinary route of the policy, which asks about no private
/// name of this server: no name at or below an apex of a zone that is on, of an operator or of
/// this build, a suffix of a `[[forward]]` or an apex of a stub that is on. A stub with no servers to start at, a learned stub before its
/// first refresh among them, gets no client, and its walk answers SERVFAIL.
pub(crate) fn build_stub_routes(
    settings: &Settings,
    running: Option<&Policy>,
    ordinary: Option<&Arc<Forwarder>>,
    flushes: &Arc<tadoru_core::Flushes>,
    learned: &LearnedStubs,
    epochs: &Epochs<'_>,
) -> Vec<StubRoute> {
    if settings.stubs.is_empty() {
        return Vec::new();
    }
    let ordinary = ordinary.and_then(|ordinary| match &ordinary.walk {
        Some(RouteWalk::Root(walk)) => Some(resolver::stub::Ordinary::Walk(walk.clone())),
        Some(RouteWalk::Stub(_)) => None,
        None => Some(resolver::stub::Ordinary::Forward(
            resolver::stub::Forwarders::new(
                ordinary.resolution.clone(),
                ordinary.upstreams.clone(),
                Arc::clone(&ordinary.health),
            ),
        )),
    });
    // The names that answer on a route of their own: each zone that is on, of an operator or of
    // this build, each forward, and each stub that is on. A zone or a stub that is off sends its
    // names to the next class, so it hides nothing. Review found them in the set. A name that the
    // set withholds answers on its route too, with SERVFAIL.
    let private: Vec<Name<'static>> = settings
        .zones
        .iter()
        .filter(|zone| zone.enabled())
        .map(|zone| zone.apex().clone())
        .chain(settings.zones.withheld().map(|(apex, _)| apex.clone()))
        .chain(
            settings
                .forwards
                .iter()
                .map(|forward| forward.suffix().clone()),
        )
        .chain(
            settings
                .stubs
                .iter()
                .filter(|stub| stub.enabled())
                .map(|stub| stub.apex().clone()),
        )
        .collect();
    // The flushes of the service, as the walk from the root has them, so a referral in flight
    // across a flush writes no cut back into the store of a stub. Review found the stubs without.
    let base = settings
        .stub_base()
        .map(|base| base.clone().with_flushes(Arc::clone(flushes)));
    settings
        .stubs
        .iter()
        .filter(|stub| stub.enabled())
        .map(|stub| {
            let apex = stub.apex().clone();
            let rule = settings.stub_rules.iter().find(|rule| rule.apex() == &apex);
            // A stub with its protection off answers private addresses for the names under its
            // apex, as a forward to a router on this network does.
            let protected = rule.is_none_or(tadoru_core::StubRule::rebind_protection);
            // A stub that validates checks its answers by the chain of trust, with a chain store of
            // its own, because a link one route proved says nothing true about another route's
            // zone. A stub that is `insecure`, or that sits inside an insecure forward or stub,
            // checks nothing. A stub at a cut of a zone
            // of this server validates: the unsigned zone above takes the place of a signed parent,
            // so its answers read Insecure, as those of a forward there do.
            let validates = rule.is_none_or(|rule| *rule.dnssec() == tadoru_core::Dnssec::Validate)
                && !inside_insecure(settings, &apex);
            // A stub that learns its servers starts at those of its last refresh, and its walk
            // answers SERVFAIL past their expire.
            let learned = match stub.source() {
                zone::StubSource::Learned { .. } => learned.get(stub.id()),
                zone::StubSource::Static(_) => None,
            };
            let expires = learned
                .as_ref()
                .map(|learned| learned.refreshed() + learned.timers().expire());
            let walk = base
                .as_ref()
                .zip(start_of(stub, learned.as_deref()))
                .and_then(|(base, start)| {
                    let outside = ordinary
                        .clone()
                        .map(|ordinary| resolver::stub::Outside::new(ordinary, private.clone()));
                    resolver::StubWalk::new(base, start, outside)
                        .map(|walk| walk.with_expires(expires))
                        .inspect_err(|error| {
                            tracing::warn!(%error, apex = %stub.apex(), "a stub zone has no walk");
                        })
                        .ok()
                });
            let kept_route =
                running.and_then(|running| running.stubs.iter().find(|kept| kept.apex == apex));
            let kept = kept_route.and_then(|kept| kept.forwarder.as_ref());
            let held = kept.and_then(|kept| match &kept.walk {
                Some(RouteWalk::Stub(walk)) => Some(walk),
                _ => None,
            });
            // What the old servers proved is no proof of what the new ones say, so the chain store
            // is kept only where the walk starts at the same servers. Review found it kept by apex.
            let same_start = walk
                .as_ref()
                .zip(held)
                .is_some_and(|(walk, held)| walk.start() == held.start());
            let walk = match (walk, held) {
                (Some(walk), Some(held)) => Some(walk.keeping(held)),
                (walk, _) => walk,
            };
            // The chain store is kept where the stub is, as the store of a forward is, and not
            // where the rule of SHA-1 changed. [`renew_chains`] gives a new one where the
            // route above the apex changed.
            let validator = settings
                .dnssec
                .as_ref()
                .filter(|_| validates)
                .map(|validator| {
                    let chain = kept
                        .filter(|_| same_start)
                        .and_then(|kept| kept.validator.as_ref())
                        .filter(|held| held.support == validator.support)
                        .map(|held| Arc::clone(&held.chain))
                        .unwrap_or_else(|| {
                            Arc::new(resolver::Chain::new(resolver::Chain::FORWARD_BYTES))
                        });
                    Arc::new(resolver::Validator {
                        chain,
                        ..resolver::Validator::clone(validator)
                    })
                });
            // The epoch of the stub as it ran, while its chain store and its start stay, and a new
            // one from the cache where either is new, so two services built from one over the cache
            // never share one. The servers of a stub that learns them change with no revision, so
            // the generation of the cache stays, and the epoch alone keeps the answers of the old
            // servers unread, whether or not the stub validates. The epoch is the route's, so it
            // keeps rising across a time with no servers to start at: a stub whose learned servers
            // went and came back never meets the epoch of the servers before. Review found it
            // starting again at 0.
            let same = kept.is_some_and(|kept| {
                same_start
                    && match (&kept.validator, &validator) {
                        (Some(before), Some(now)) => Arc::ptr_eq(&before.chain, &now.chain),
                        (None, None) => true,
                        (Some(_), None) | (None, Some(_)) => false,
                    }
            });
            let epoch = match (kept_route, same) {
                (None, _) => 0,
                (Some(kept), true) => kept.epoch,
                (Some(kept), false) => epochs.next(kept.epoch),
            };
            let forwarder = walk.map(|walk| {
                Arc::new(Forwarder {
                    suffix: Some(apex.clone()),
                    exempt: (!protected).then(|| apex.clone()),
                    walk: Some(RouteWalk::Stub(walk.with_dnssec(validator.is_some()))),
                    validator,
                    resolution: settings.forwarding.resolution.clone(),
                    upstreams: Vec::new(),
                    health: Arc::new(UpstreamHealth::new(&[])),
                    epoch,
                    // A stub walks, and a walk never races.
                    concurrency: Concurrency::One,
                    rests_on_stop: false,
                })
            });
            StubRoute {
                id: stub.id().clone(),
                apex,
                learned,
                protected,
                forwarder,
                epoch,
            }
        })
        .collect()
}

/// Give a new chain store to each validating stub and each validating `[[forward]]` of `policy`
/// that kept the store of `running`, where the DS question at its apex or its suffix goes to another
/// chain store than it did. The links of the route rest on the DS set that the route above gave, so
/// a route above that changed leaves them no proof: a
/// zone of this server that comes or goes over the name, a `[[forward]]` or a stub added above it,
/// or the route above given a new store. Review found them kept, for the stubs and then for the
/// forwards.
///
/// The routes are read outer first, stubs and forwards in one pass, so a stub inside a forward
/// that got a new store gets one too, and a forward inside such a stub. A new store moves the trust
/// epoch of the route ([`Forwarder::with_chain`]). The answers and the spans of a stub or a
/// validating forward carry that epoch, so those of its old store answer nothing, and the rest of
/// the cache stays. A route above whose servers changed has a new store of its own, and the routes
/// are read outer first, so a change two routes up reaches the forward too. A store that a build
/// made anew is not renewed here:
/// it is at a new epoch already ([`forward_epoch`]). Review found the answers kept where the
/// store was not. Whether a forward got a new store.
pub(crate) fn renew_chains(policy: &mut Policy, running: &Policy, epochs: &Epochs<'_>) -> bool {
    // Where the DS question at an apex goes: a zone of this server, nobody, or a route with the
    // chain store it validates with, where it validates.
    #[derive(PartialEq)]
    enum Above {
        Local,
        Unreachable,
        Ask(Option<*const resolver::Chain>),
    }
    // The three are three states, so a change between a zone of this server and a route with
    // nobody to ask moves the epoch too. Review found the two read as one.
    fn above(policy: &Policy, apex: &Name<'static>) -> Above {
        let question = Question {
            name: apex.clone(),
            qtype: RecordType::DS,
            qclass: Class::IN,
        };
        // The clock of the build: a copy past its deadline reads as stopped, as a query reads it
        // at this moment.
        match policy.chain_route(&question, &Clock::new()) {
            ChainRoute::Ask(forwarder) => Above::Ask(
                forwarder
                    .validator
                    .as_ref()
                    .map(|validator| Arc::as_ptr(&validator.chain)),
            ),
            ChainRoute::Local => Above::Local,
            ChainRoute::Unreachable => Above::Unreachable,
        }
    }
    // One route of either kind, by its place in its list.
    #[derive(Clone, Copy)]
    enum At {
        Stub(usize),
        Forward(usize),
    }
    let name_of = |policy: &Policy, at: At| match at {
        At::Stub(at) => policy.stubs[at].apex.clone(),
        At::Forward(at) => policy.by_suffix[at].0.suffix().clone(),
    };
    let mut order: Vec<At> = (0..policy.stubs.len())
        .map(At::Stub)
        .chain((0..policy.by_suffix.len()).map(At::Forward))
        .collect();
    order.sort_by_key(|at| name_of(policy, *at).label_count());
    let mut renewed = false;
    for at in order {
        let name = name_of(policy, at);
        let (forwarder, held) = match at {
            At::Stub(at) => {
                let Some(forwarder) = &policy.stubs[at].forwarder else {
                    continue;
                };
                let held = running
                    .stubs
                    .iter()
                    .find(|held| held.apex == name)
                    .and_then(|held| held.forwarder.as_ref());
                (forwarder, held)
            }
            At::Forward(at) => {
                let held = running
                    .by_suffix
                    .iter()
                    .find(|(forward, _)| *forward.suffix() == name)
                    .map(|(_, forwarder)| forwarder);
                (&policy.by_suffix[at].1, held)
            }
        };
        let Some(chain) = forwarder
            .validator
            .as_ref()
            .map(|validator| &validator.chain)
        else {
            continue;
        };
        let kept = held
            .and_then(|held| held.validator.as_ref())
            .is_some_and(|held| Arc::ptr_eq(&held.chain, chain));
        if !kept || above(policy, &name) == above(running, &name) {
            continue;
        }
        let fresh = Arc::new(forwarder.with_chain(
            Arc::new(resolver::Chain::new(resolver::Chain::FORWARD_BYTES)),
            epochs.next(forwarder.epoch),
        ));
        match at {
            At::Stub(at) => {
                policy.stubs[at].epoch = fresh.epoch;
                policy.stubs[at].forwarder = Some(fresh);
            }
            At::Forward(at) => {
                policy.by_suffix[at].1 = fresh;
                renewed = true;
            }
        }
    }
    renewed
}

/// Give the walk of each stub the route of each of its servers named under a private name of this
/// server: the route that [`Policy::route`] gives that name, as a question of a client takes it.
/// A zone of this server gives the addresses it holds,
/// a `[[forward]]` its forwarders, and another stub its walk, which takes no such route of its own,
/// so one lookup never leads to another. A name of the ordinary route takes that route as before.
/// Review found such a server passed over, although its name has a route of its own.
///
/// A name below a cut of a zone takes the stub or the forward that covers it first, as the cut
/// step of a question of a client reads [`Policy::elsewhere`], then a zone of this build at or
/// below the cut, and the glue of the cut only where none does. Each walk gets its routes, none
/// included, so a publish whose zones hold a server no more drops the route that the walk kept.
/// Review found both.
///
/// A route that a copy gave holds until the deadline of the copy: the build reads no clock, and the
/// walk judges the cell at its own ([`stop::CopyGate`]). So the route closes when the cell passes,
/// and opens again when a check moves it later, with no build. A stub with such a route is marked
/// ([`Forwarder::rests_on_stop`]), so what its work brings back goes into no shared store. So is a
/// stub whose server is in a zone with a published stop, which gives the server no address: a
/// publish lifts the stop of a primary with no new cache generation, and the build after the lift
/// gives the address back and drops the mark.
pub(crate) fn route_stub_servers(policy: &mut Policy) {
    use resolver::stub::PrivateRoute;
    // The walks as they are, without routes of their own, for a server named under another stub.
    let walks: Vec<(Name<'static>, resolver::StubWalk)> = policy
        .stubs
        .iter()
        .filter_map(|stub| match &stub.forwarder.as_ref()?.walk {
            Some(RouteWalk::Stub(walk)) => {
                Some((stub.apex.clone(), walk.clone().with_routes(Vec::new())))
            }
            Some(RouteWalk::Root(_)) | None => None,
        })
        .collect();
    for at in 0..policy.stubs.len() {
        let Some(forwarder) = policy.stubs[at].forwarder.clone() else {
            continue;
        };
        let Some(RouteWalk::Stub(walk)) = &forwarder.walk else {
            continue;
        };
        let mut rests_on_stop = false;
        let routes: Vec<(Name<'static>, PrivateRoute)> = walk
            .start()
            .outside_servers()
            .filter_map(|server| {
                let (route, cell) = policy.server_route_open(server);
                rests_on_stop |=
                    cell.is_some() || matches!(route, Route::Zone(zone) if stop::may_stop(zone));
                let route = match route {
                    Route::Zone(zone) => PrivateRoute::Zone(addresses_in(zone, server)),
                    Route::Forwarded(forward) => {
                        PrivateRoute::Forward(Box::new(resolver::stub::Forwarders::new(
                            forward.resolution.clone(),
                            forward.upstreams.clone(),
                            Arc::clone(&forward.health),
                        )))
                    }
                    Route::Stub(other) => {
                        let (_, walk) = walks.iter().find(|(apex, _)| *apex == other.apex)?;
                        PrivateRoute::Stub(Box::new(walk.clone()))
                    }
                    Route::Upstream => return None,
                };
                let route = match cell {
                    Some(cell) => {
                        PrivateRoute::Until(Arc::new(stop::CopyGate(cell.clone())), Box::new(route))
                    }
                    None => route,
                };
                Some((server.clone(), route))
            })
            .collect();
        let walk = RouteWalk::Stub(walk.clone().with_routes(routes));
        policy.stubs[at].forwarder = Some(Arc::new(Forwarder {
            rests_on_stop,
            ..forwarder.with_walk(walk)
        }));
    }
}

impl Policy {
    /// The route of `server`, a server of a stub named outside it, as the zones serve it, with the
    /// deadline cell of the zone that gives it, where that zone is a copy that answers by one. The
    /// route can come from a cut of the copy, and takes the same cell. A zone with a published stop
    /// gives itself, which holds no address and no cut, and no cell. [`route_stub_servers`] gives
    /// the walk the route until the cell, and the probe marks it at its clock.
    fn server_route_open(
        &self,
        server: &Name<'_>,
    ) -> (Route<'_>, Option<&zone::copy::CopyDeadline>) {
        let question = Question {
            name: server.clone(),
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        // A question of type A reads no stop, so the clock of this route is never read.
        let zone = match self.route(&question, false, &Clock::new()) {
            Route::Zone(zone) => zone,
            route => return (route, None),
        };
        let route = match zone.look_up(server, RecordType::A) {
            // The cut hands the name on: to a stub or a forward that covers it, then to a zone of
            // this build at or below the cut, such as a delegated `home.arpa`, and to the glue of
            // the cut only where none does.
            zone::Found::Referral(cut) => match self.elsewhere(server) {
                Route::Upstream => self
                    .settings
                    .zones
                    .covering_in(server, zone::Origin::BuiltIn)
                    .filter(|built| built.apex().is_subdomain_of(cut.name()))
                    .map_or(Route::Zone(zone), Route::Zone),
                other => other,
            },
            _ => Route::Zone(zone),
        };
        (route, stop::cell_of(zone))
    }
}

/// Whether `name` is at or below a cut of `zone` for a question of `qtype`, at `clock`: a zone
/// stopped at the clock holds no cut. A zone with a published stop holds no cut at all, so the read
/// cannot tell a name that had one, and it marks the work for each name of such a zone
/// ([`stop::published`]). The cell of a copy is read only where the zone gives a referral, so a
/// read of a copy that meets no cut marks no clock.
fn past_a_cut(zone: &zone::Zone, name: &Name<'_>, qtype: RecordType, clock: &Clock) -> bool {
    !stop::published(zone, clock)
        && matches!(zone.look_up(name, qtype), zone::Found::Referral(_))
        && !stop::stopped(zone, clock)
}

/// Whether a name of the route `kind` is of another route than `answering`, as the chase of an
/// alias reads it ([`Policy::crosses`]).
fn crosses_from(kind: &RouteKind, answering: &RouteKind) -> bool {
    kind != answering && (*kind != RouteKind::Zone || matches!(answering, RouteKind::Stub(_)))
}

/// The most alias steps that one reply may hold: the bound of the reader of the client, which
/// refuses a reply with a longer chain before any route reads it.
const CHAIN_STEPS: usize = resolver::MOST_ALIASES;

/// The addresses that `zone` holds for `server`: its address sets, or the glue at a cut above it.
/// An alias gives none (RFC 2181 section 10.3), and a zone with a published stop gives none. The
/// deadline of a copy is judged where the route is used, at the clock of its use.
fn addresses_in(zone: &zone::Zone, server: &Name<'_>) -> Vec<std::net::IpAddr> {
    if stop::published_alone(zone) {
        return Vec::new();
    }
    let mut addresses = Vec::new();
    for rtype in [RecordType::A, RecordType::AAAA] {
        let records: Vec<Record<'static>> = match zone.look_up(server, rtype) {
            zone::Found::Data(records) => records.to_vec(),
            zone::Found::Made(records) => records,
            zone::Found::Referral(cut) => cut
                .glue()
                .chain(cut.sibling_glue())
                .filter(|record| record.name == *server && record.record_type() == rtype)
                .cloned()
                .collect(),
            _ => Vec::new(),
        };
        addresses.extend(records.iter().filter_map(|record| match record.rdata {
            RData::A(address) => Some(std::net::IpAddr::V4(address)),
            RData::Aaaa(address) => Some(std::net::IpAddr::V6(address)),
            _ => None,
        }));
    }
    addresses
}

/// Where an answer came from, by the route of its name, as the chase reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RouteKind {
    /// A zone of this server holds the name as data.
    Zone,
    /// A `[[forward]]` at this suffix.
    Forward(Name<'static>),
    /// A stub at this apex.
    Stub(Name<'static>),
    /// The ordinary route.
    Ordinary,
}

/// What the probe of a negative trust anchor rests on, as it notes it at its start and reads it
/// again at its end ([`DnsService::probe`]). Each part is compared by what it means, and never by
/// the address of the policy, so a policy built again with the same routes leaves the probe as it
/// is. The probe holds the policy it started under, so no store of it goes while the two are
/// compared, and a new store cannot be at the address of an old one.
///
/// The check at the end and the lift at the end of the round are not one step: a change can come
/// after the check, before the NTA task lifts the entry. That is safe, because a lift only ends
/// the exception: the answers under the suffix then follow the validation policy in force, which
/// is never less strict than it was while the entry acted. An entry lifted on trust that changed
/// just after the check answers as one lifted just before that change.
#[derive(Debug)]
pub(crate) struct ProbeTrust {
    /// The route that the probe asks.
    data: RouteMark,
    /// The chain store of the validator that judges its replies. Under a stub that validates
    /// nothing, the probe keeps the links of the stub in a store of its own, and this is the store
    /// of the ordinary validator, which the chain questions above the stub use.
    judge: Arc<resolver::Chain>,
    /// The trust anchors of that validator, and the count of their changes, `None` while one runs
    /// ([`resolver::Anchors::changes`]). A count that is `None` at the start or at the end fails the
    /// probe, so a change that never ends holds every probe Failed.
    anchors: Arc<resolver::Anchors>,
    changes: Option<u64>,
    /// The route of each chain question at the suffix and at the names above it
    /// ([`Policy::chain_marks`]).
    chain: Vec<ChainMark>,
}

impl ProbeTrust {
    /// Whether the trust noted at the start of a probe still stands in `now`, noted at its end.
    /// Not where a change of the trust anchors ran as either was noted.
    pub(crate) fn stands_in(&self, now: &Self) -> bool {
        self.data == now.data
            && Arc::ptr_eq(&self.judge, &now.judge)
            && Arc::ptr_eq(&self.anchors, &now.anchors)
            && self.changes.is_some()
            && self.changes == now.changes
            && self.chain == now.chain
    }
}

/// One route as the probe reads it ([`ProbeTrust`]).
#[derive(Debug)]
struct RouteMark {
    /// The suffix of a `[[forward]]` or the apex of a stub, and `None` for the ordinary route.
    at: Option<Name<'static>>,
    asks: Asks,
    epoch: u64,
    /// The chain store of the route, where it validates.
    chain: Option<Arc<resolver::Chain>>,
}

impl PartialEq for RouteMark {
    fn eq(&self, other: &Self) -> bool {
        let chain = match (&self.chain, &other.chain) {
            (Some(one), Some(other)) => Arc::ptr_eq(one, other),
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
        };
        self.at == other.at && self.asks == other.asks && self.epoch == other.epoch && chain
    }
}

/// How a route asks, as the probe reads it ([`RouteMark`]).
#[derive(Debug, PartialEq, Eq)]
enum Asks {
    /// The upstreams of a forward or of the ordinary route, in order.
    Upstreams(Vec<Upstream>),
    /// The walk from the root.
    Root,
    /// The walk of a stub, with the route of each of its servers named outside it, and whether the
    /// servers that it learned expired.
    Stub(Vec<(Name<'static>, ServerMark)>, bool),
}

/// The route of one server of a stub named outside it ([`Policy::server_mark`]).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ServerMark {
    /// The addresses that a zone of this server holds for it.
    Zone(Vec<std::net::IpAddr>),
    /// The upstreams of the `[[forward]]` at this suffix.
    Forward(Option<Name<'static>>, Vec<Upstream>),
    /// The walk of the stub at this apex, at this trust epoch.
    Stub(Name<'static>, u64),
    /// The ordinary route.
    Ordinary,
}

/// Where one chain question goes, as the probe reads it ([`ChainRoute`]).
#[derive(Debug, PartialEq)]
enum ChainMark {
    Ask(RouteMark),
    Local,
    Unreachable,
}

/// Where the walk of `stub` starts: the servers of a static stub. A learned stub has none until
/// its refresh task gives them.
fn start_of(
    stub: &zone::StubZone,
    learned: Option<&zone::LearnedStub>,
) -> Option<resolver::StubStart> {
    let servers = match stub.source() {
        zone::StubSource::Static(servers) => servers,
        zone::StubSource::Learned { .. } => learned?.servers(),
    };
    let named = servers
        .servers()
        .iter()
        .map(|server| (server.name().clone(), server.addresses().to_vec()))
        .collect();
    resolver::StubStart::new(stub.apex().clone(), named)
        .inspect_err(
            |error| tracing::warn!(%error, apex = %stub.apex(), "a stub zone has no start"),
        )
        .ok()
}

/// Whether a `[[forward]]` or a stub at `suffix` sits inside another `[[forward]]` or stub that the
/// operator took out of validation.
///
/// Every other entry that covers the suffix counts, at any depth, and every stub that is on with a
/// rule that is not `validate`. A chain that runs through a name outside validation cannot be
/// built. Review found the longest covering entry
/// alone deciding: with `a.lan` insecure and `b.a.lan` validating, a forward for `c.b.a.lan`
/// validated, although its chain runs through `a.lan`. Review found the stubs left out too.
fn inside_insecure(settings: &Settings, suffix: &Name<'_>) -> bool {
    let inside = |apex: &Name<'_>| apex != suffix && suffix.is_subdomain_of(apex);
    let forward = settings
        .forwards
        .iter()
        .any(|other| inside(other.suffix()) && *other.dnssec() != tadoru_core::Dnssec::Validate);
    let stub = settings
        .stubs
        .iter()
        .filter(|stub| stub.enabled() && inside(stub.apex()))
        .any(|stub| {
            settings
                .stub_rules
                .iter()
                .find(|rule| rule.apex() == stub.apex())
                .is_some_and(|rule| *rule.dnssec() != tadoru_core::Dnssec::Validate)
        });
    forward || stub
}

impl Policy {
    /// What the route that covers `name` means for the rule above: the stub or the `[[forward]]` of
    /// the longest apex, read by its protection, or `None` where neither covers it. A stub reads as
    /// a forwarded suffix does, so an alias from outside into an unprotected stub leads into this
    /// network. Review found the stubs left out.
    pub(crate) fn route_leads(&self, name: &Name<'_>) -> Option<LeadsTo> {
        let protected = match self.elsewhere(name) {
            Route::Stub(stub) => stub.protected,
            Route::Forwarded(forwarder) => forwarder.exempt.is_none(),
            Route::Zone(_) | Route::Upstream => return None,
        };
        Some(match protected {
            // The answer from there is read like any other, so a client asking for this name gets
            // a private address refused at that point. Nothing to do here.
            true => LeadsTo::Outside,
            false => LeadsTo::Inside,
        })
    }

    /// The forward for this name, and the client that spends its destinations.
    ///
    /// `None` for a name no suffix covers, which is every name in a revision that writes no
    /// `[[forward]]`. The two come from one place in the file, so a set and its clients cannot
    /// drift apart without this answering `None` and the name going to the ordinary list.
    ///
    /// It reads the forwards alone. A stub below the forward hides nothing here, because the zone
    /// path asks this for a name of a narrowed zone, where only a forward may answer.
    pub(crate) fn forward_for(
        &self,
        name: &Name<'_>,
    ) -> Option<(&tadoru_core::Forward, &Arc<Forwarder>)> {
        if self.settings.forwards.is_empty() {
            return None;
        }
        let mut found = Found::forwards_only();
        found.walk(self, LowercaseName::of(name).suffixes());
        found.forward.flatten()
    }

    /// The forward at exactly `suffix`, paired with the client built for it: `None` where no
    /// forward is there, and `Some(None)` where one is and the client is not.
    ///
    /// The rule of the longest suffix is the walk of the caller, over `Forwards::at_suffix`. The
    /// pair is always there: `build_suffix_forwarders` maps over these same entries, one client
    /// each, in their order, so the place finds it. A check of the suffix holds the pair, and a
    /// search by suffix takes over where the place does not hold it. If no client is there, the
    /// name goes to the ordinary upstream list, and the recursion gate stays right, because both
    /// readers ask this one function.
    fn forward_at(
        &self,
        suffix: LowercaseSuffix<'_>,
    ) -> Option<Option<(&tadoru_core::Forward, &Arc<Forwarder>)>> {
        let (place, forward) = self.settings.forwards.at_suffix(suffix)?;
        let paired =
            |(same, _): &&(tadoru_core::Forward, Arc<Forwarder>)| same.suffix() == forward.suffix();
        let pair = self
            .by_suffix
            .get(place)
            .filter(paired)
            .or_else(|| self.by_suffix.iter().find(paired));
        Some(pair.map(|(same, forwarder)| (same, forwarder)))
    }

    /// Whether this server resolves anything for a client, which is what the RA bit says.
    ///
    /// The ordinary upstream list, the walk from the root, or one `[[forward]]`. A server with a
    /// forward and no `forwarders` does recursion for the names of that suffix, so it offers
    /// recursion and the RA bit has to say so. Review found both answer paths reading the ordinary
    /// list alone. Named for what it answers rather than for
    /// forwarding, which stopped being the only way once the walk existed.
    ///
    /// A stub zone is such a route too, so a server whose only route is a stub sets the bit.
    pub(crate) fn offers_recursion(&self) -> bool {
        self.forwarder.is_some() || !self.by_suffix.is_empty() || !self.stubs.is_empty()
    }

    /// The stub at exactly `suffix` that is on, with its route: `None` where no stub is there,
    /// and `Some(None)` where one is and the policy built no route for it.
    fn stub_at(&self, suffix: LowercaseSuffix<'_>) -> Option<Option<&StubRoute>> {
        let zone = self.settings.stubs.at_suffix(suffix)?;
        Some(self.stubs.iter().find(|stub| stub.apex == *zone.apex()))
    }

    /// What covers a name, from one walk of `suffixes`, the suffixes of the name in lower case:
    /// the zone of an operator and the zone of this build of the longest apex, and the route of
    /// the name past the zones ([`Policy::elsewhere`]).
    ///
    /// Each suffix is one probe of the zones, one of the stubs where a stub is on, and one of the
    /// forwards where a forward has its length. The walk stops at the first zone of an operator,
    /// which answers the name ahead of every route past it ([`Policy::route`]). The zone of this
    /// build at `resolver.arpa` is met before it, because no zone of an operator sits at that name
    /// or under it.
    fn covering(&self, suffixes: Suffixes<'_>) -> Covering<'_> {
        let mut operator = None;
        let mut built_in = None;
        let mut found = Found::stubs_and_forwards();
        for suffix in suffixes {
            match self.settings.zones.at_suffix(suffix) {
                Some(zone) if zone.origin() == zone::Origin::Operator => {
                    operator = Some(zone);
                    break;
                }
                Some(zone) => {
                    built_in.get_or_insert(zone);
                }
                None => {}
            }
            if !found.decided() {
                found.probe(self, suffix);
            }
        }
        Covering {
            operator,
            built_in,
            elsewhere: found.route(),
        }
    }

    /// Whether an answer of `forwarder` may put what it says about `owner` in the cache: the route
    /// of a stub keeps the names of that stub, and every other route keeps no name of a stub. The
    /// route of a stub is part of the cache key ([`Forwarder::partition`]), so the sets of two
    /// routes for one name never meet there. This keeps what another route says about a name of a
    /// stub out of the cache all the same, and out of the scoped store, because no question of
    /// that route reads it back. Found by review.
    pub(crate) fn caches_at(&self, forwarder: &Forwarder, owner: &Name<'_>) -> bool {
        let route = match &forwarder.walk {
            Some(RouteWalk::Stub(walk)) => Some(walk.start().apex()),
            _ => None,
        };
        let owner = match self.elsewhere(owner) {
            Route::Stub(stub) => Some(&stub.apex),
            Route::Zone(_) | Route::Forwarded(_) | Route::Upstream => None,
        };
        route == owner
    }

    /// The kind of route that answers `name` for a question of `qtype`, as the chase of an alias
    /// reads it: a name below a cut of a zone takes the route of a name that no zone holds. A zone
    /// stopped at `clock` holds no cut, so the name stays with the zone, and a published stop marks
    /// `clock`.
    pub(crate) fn route_kind(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        dnssec_ok: bool,
        clock: &Clock,
    ) -> RouteKind {
        let question = Question {
            name: name.clone(),
            qtype,
            qclass: Class::IN,
        };
        let kind = |route: Route<'_>| match route {
            Route::Zone(_) => RouteKind::Zone,
            Route::Forwarded(forwarder) => {
                RouteKind::Forward(forwarder.suffix.clone().unwrap_or_else(Name::root))
            }
            Route::Stub(stub) => RouteKind::Stub(stub.apex.clone()),
            Route::Upstream => RouteKind::Ordinary,
        };
        match self.route(&question, dnssec_ok, clock) {
            Route::Zone(zone) => kind(self.past_zone(zone, name, qtype, clock)),
            route => kind(route),
        }
    }

    /// The trust epoch of every route: the ordinary route, each `[[forward]]` and each stub, in the
    /// order of the policy. A hold of a chase across routes rests on all of them ([`ChaseHolds`]).
    pub(crate) fn trust_epochs(&self) -> Vec<u64> {
        let ordinary = self.forwarder.as_ref().map(|forwarder| forwarder.epoch);
        ordinary
            .into_iter()
            .chain(self.by_suffix.iter().map(|(_, forwarder)| forwarder.epoch))
            .chain(self.stubs.iter().map(|stub| stub.epoch))
            .collect()
    }

    /// Whether `name` belongs to another route than `answering`, for a question of `qtype`, as the
    /// chase of an alias reads it: a name outside the stub that answered, and a name of a stub or a
    /// forward that it does not serve. Review found the forwards crossed without a cut. A name of a
    /// zone of this server in an answer from outside is left to the guards that read such an
    /// answer, the stopped zones and the check of rebinding, as before. A stub stops at it, and the
    /// zone answers it.
    fn crosses(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        dnssec_ok: bool,
        (answering, clock): (&RouteKind, &Clock),
    ) -> bool {
        crosses_from(&self.route_kind(name, qtype, dnssec_ok, clock), answering)
    }

    /// Where the chain of an answer of the route `answering` to `question` leaves that route, and
    /// what the server does there: the first name of another route, the places of the aliases
    /// before it, and whether the chase asks that name on its own route.
    ///
    /// Three rules give such an exit.
    ///
    /// - A chain that reaches a name that a `[[forward]]` other than `answering` owns, with
    ///   validation on or off, and whatever the answer says past that name: records, nothing, or a
    ///   denial. That name is the forward's to answer, not the upstream's, so its data goes, and the
    ///   chase asks the forward. The exit is at the first crossing of the chain, which can be a name
    ///   of a stub or of the ordinary route before the name of the forward. The chain is read before
    ///   any test of its end, so a loop through the name of the forward is cut too, before its links
    ///   reach the cache. A question of type ANY or RRSIG takes the cut with no chase: the answer of
    ///   ANY at an alias is the alias, and an RRSIG question asks for no target.
    /// - The same for a DS question whose chain reaches the apex of a signed zone here, where the
    ///   route of the zone above is another one than `answering` ([`Policy::ds_above`]).
    /// - Where the route validates, an answer that holds an alias and not its target, whose chain
    ///   reaches a name of another route, and a denial of the ordinary route there, NXDOMAIN or
    ///   NODATA with its SOA. A public resolver that follows an alias into the suffix of a forward or
    ///   the apex of a stub cannot see the zone there, so it says nothing there, or denies a name
    ///   that the other route answers. A forward's denial of a public name stays the forward's
    ///   answer. A question of type ANY or RRSIG takes no such exit, and neither does a chain that
    ///   loops: such an answer is judged whole, as before.
    ///
    /// `None` for a failure code and for a code other than NOERROR and NXDOMAIN, whose records are
    /// no answer to cut, and for a question for the alias itself, whose answer is the alias.
    pub(crate) fn exit_of(
        &self,
        records: &[Record<'_>],
        authorities: &[Record<'_>],
        rcode: Rcode,
        question: &Question<'_>,
        (dnssec_ok, validates): (bool, bool),
        (answering, clock): (&RouteKind, &Clock),
    ) -> Option<AliasExit> {
        if !matches!(rcode, Rcode::NOERROR | Rcode::NXDOMAIN) || question.qtype == RecordType::CNAME
        {
            return None;
        }
        let denies = rcode == Rcode::NXDOMAIN
            || authorities
                .iter()
                .any(|record| record.record_type() == RecordType::SOA);
        let alone = !matches!(question.qtype, RecordType::ANY | RecordType::RRSIG);
        let open = validates && alone && (!denies || *answering == RouteKind::Ordinary) && {
            let end = resolver::ChainEnd::of(records, question);
            matches!(end, resolver::ChainEnd::Terminal(_)) && !end.is_answered_in(records, question)
        };
        // With no forward, only the rule of an alias alone and that of a DS question can give an
        // exit, so a server with no forward reads no route for any other answered chain.
        let ds = question.qtype == RecordType::DS;
        if !open && !ds && self.settings.forwards.is_empty() {
            return None;
        }
        let mut name = question.name.clone().into_owned();
        let mut seen = vec![name.clone()];
        let mut used = Vec::new();
        let mut first: Option<AliasExit> = None;
        // The bound of the client that read the reply, which refuses a chain of more steps. A step
        // is a CNAME or a DNAME, and one DNAME can make several steps, so the bound counts steps,
        // not records. Review found a bound by records stopping short of the name of a forward.
        for _ in 0..CHAIN_STEPS {
            let Some((next, at)) = alias_step(records, &name, question.qclass) else {
                break;
            };
            used.extend(at);
            let kind = self.route_kind(&next, question.qtype, dnssec_ok, clock);
            if first.is_none() && crosses_from(&kind, answering) {
                let exit = AliasExit {
                    target: next.clone(),
                    used: used.clone(),
                    chased: alone,
                };
                if open {
                    return Some(exit);
                }
                first = Some(exit);
            }
            // A name of a forward other than `answering` always crosses, so `first` holds the
            // first crossing at or before it.
            let elsewhere = matches!(kind, RouteKind::Forward(_))
                || ds && self.asks_above(&next, question.qtype, dnssec_ok, clock);
            if elsewhere && kind != *answering {
                return first;
            }
            // A name passed before closes a loop. What the loop leads to was read at its first pass.
            if seen.contains(&next) {
                break;
            }
            seen.push(next.clone());
            name = next;
        }
        None
    }

    /// The stub whose part of the cache a query of `qtype` for `name` reads, as the query path
    /// routes it: a name at or below a cut of a zone of this server goes on past the cut, as
    /// `route_kind` reads it. `None` for every other route.
    pub(crate) fn stub_of(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        clock: &Clock,
    ) -> Option<&StubRoute> {
        let question = Question {
            name: name.clone().into_owned(),
            qtype,
            qclass: Class::IN,
        };
        let route = match self.route(&question, false, clock) {
            Route::Zone(zone) => self.past_zone(zone, name, qtype, clock),
            route => route,
        };
        match route {
            Route::Stub(stub) => Some(stub),
            Route::Zone(_) | Route::Forwarded(_) | Route::Upstream => None,
        }
    }

    /// The part of the cache that a query of `qtype` for `name` reads, as the query path routes it:
    /// the part of its stub, or of its `[[forward]]`, at the trust epoch of the route,
    /// and the shared part for every other route. A name at or below a cut of a zone of this server
    /// goes on past the cut, as [`Policy::stub_of`] reads it.
    pub(crate) fn part_of(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        clock: &Clock,
    ) -> tadoru_core::Partition<'_> {
        let generation = self.cache_generation;
        let question = Question {
            name: name.clone().into_owned(),
            qtype,
            qclass: Class::IN,
        };
        let route = match self.route(&question, false, clock) {
            Route::Zone(zone) => self.past_zone(zone, name, qtype, clock),
            route => route,
        };
        match route {
            Route::Stub(stub) => stub.partition(generation),
            Route::Forwarded(forwarder) => forwarder.partition(generation),
            Route::Zone(_) | Route::Upstream => generation.into(),
        }
    }

    /// The route of a name that no zone holds: the stub or the `[[forward]]` of the longest apex
    /// that covers `name`, and the ordinary route otherwise. A stub and a forward at one
    /// apex are refused where the revision is checked, so the two never tie. Never a zone.
    pub(crate) fn elsewhere(&self, name: &Name<'_>) -> Route<'_> {
        if self.settings.stubs.is_empty() && self.settings.forwards.is_empty() {
            return Route::Upstream;
        }
        let mut found = Found::stubs_and_forwards();
        found.walk(self, LowercaseName::of(name).suffixes());
        found.route()
    }

    /// Whether the zone `owner` of an operator may hand on what a lookup of one of its ANAME
    /// targets read, whose chain holds `names`, the target first: the two rules of ANAME flattening
    /// at each lookup. A zone of an operator that the chain reaches must answer every client of
    /// `owner`: its `query_from` covers that of `owner`. A name that a `[[forward]]` or a stub
    /// answers must be one that every client of `owner` may resolve: the `query_from` of `owner`
    /// lies inside `allow_recursion`, and inside `encrypted_allow_recursion` where
    /// [`Settings::encrypted_listener`] says a listener reads it. The upstream route and the zones
    /// that this build serves itself answer everybody.
    ///
    /// Each name takes the route of the query path. A name at or below a cut of a zone keeps the
    /// rule of that zone, whose `query_from` refuses an outsider there too,
    /// and then takes the route of a name that no zone holds ([`Policy::elsewhere`]): a forward or a
    /// stub at, below or above the cut, as the query path answers it. Review found such a name
    /// read as the zone alone.
    pub(crate) fn may_flatten(
        &self,
        owner: &zone::ZoneId,
        names: &[Name<'static>],
        qtype: RecordType,
        (dnssec_ok, clock): (bool, &Clock),
    ) -> Result<(), Forbidden> {
        let list_of = |zone: &zone::Zone| {
            zone.overrides()
                .query_from()
                .unwrap_or(&self.settings.zone_query_from)
                .to_vec()
        };
        // A network covers another where it holds the other whole, as the check of the set reads
        // it for a narrower zone (`settings::cross_file`), which errs on the side of the narrowed
        // zone. A recursion list holds the owner's list where the clients that it allows hold
        // every address of it, deny entries applied ([`tadoru_core::Recursion::covers`]), as the
        // check of the set reads it for a route. Review found a list of two halves refused.
        let covers = |outer: &[dns_proto::IpNet], inner: &[dns_proto::IpNet]| {
            inner.iter().all(|net| {
                outer
                    .iter()
                    .any(|wide| wide.prefix() <= net.prefix() && wide.contains(net.address()))
            })
        };
        let Some(home) = self
            .settings
            .zones
            .iter()
            .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == owner)
        else {
            return Err(Forbidden::NoZone {
                zone: owner.clone(),
            });
        };
        let open = list_of(home);
        let mut lists = vec![(RecursionList::Plain, &self.settings.recursion)];
        if self.settings.encrypted_listener {
            lists.push((RecursionList::Encrypted, &self.settings.encrypted_recursion));
        }
        let private =
            |name: &Name<'static>| match lists.iter().find(|(_, list)| !list.covers(&open)) {
                Some((list, _)) => Err(Forbidden::Private {
                    name: name.clone(),
                    list: *list,
                    owner: owner.clone(),
                }),
                None => Ok(()),
            };
        for name in names {
            let step = Question {
                name: name.clone(),
                qtype,
                qclass: Class::IN,
            };
            match self.route(&step, dnssec_ok, clock) {
                // A stopped zone answers SERVFAIL for every name in it, as the query path answers
                // it, so the chain ends there with nothing read, and the lookup fails as SERVFAIL
                // rather than as a refusal. Review found it refused. A copy past its deadline is
                // stopped too.
                Route::Zone(zone) if stop::stopped(zone, clock) => break,
                Route::Zone(zone) => {
                    if zone.origin() == zone::Origin::Operator && !covers(&list_of(zone), &open) {
                        return Err(Forbidden::Narrower {
                            name: name.clone(),
                            zone: zone.id().clone(),
                            owner: owner.clone(),
                        });
                    }
                    if matches!(zone.look_up(name, qtype), zone::Found::Referral(_))
                        && let Route::Forwarded(_) | Route::Stub(_) = self.elsewhere(name)
                    {
                        private(name)?;
                    }
                }
                Route::Forwarded(_) | Route::Stub(_) => private(name)?,
                Route::Upstream => {}
            }
        }
        Ok(())
    }

    /// Whether this policy keeps the set of `owner`: each chain that its lookups read passes
    /// [`Policy::may_flatten`] for the zone of the owner, as a lookup under this policy would judge
    /// it. The hand-over of a revision and the publish of new zones ask it of every set, so a
    /// change of a recursion list, a listener, a route, a `query_from`, or of the shape of a zone,
    /// such as a cut that makes a forward answer a name, drops a set that it forbids.
    /// Review found a list of inputs that missed the shape
    /// of a zone. A lookup asks with DO clear, so the chain is judged so too.
    pub(crate) fn keeps_set(&self, owner: &flattened::OwnerKey, set: &flattened::FlatSet) -> bool {
        // A set keeps to the rule of a published stop: the expired copy reads as its stop here too.
        let clock = Clock::new();
        set.chains().iter().all(|(qtype, names)| {
            self.may_flatten(owner.zone(), names, *qtype, (false, &clock))
                .is_ok()
        })
    }

    /// Whether `client` may ask `holder` about `name` of type `qtype`, by `query_from`:
    /// inside the list of the zone, its own from
    /// `zone.toml` or else that of `[zones]`.
    ///
    /// A DS question at the apex of a zone of the operator below `holder` asks `holder`, which
    /// holds the DS set at its cut (RFC 4035 section 5). It needs the client inside the list of
    /// that zone as well, because a zone above a narrowed zone does not answer for it. Review found
    /// the DS set of a narrowed child zone, or its absence, told to a client that the child
    /// refuses.
    fn may_ask(
        &self,
        holder: &zone::Zone,
        name: &Name<'_>,
        qtype: RecordType,
        client: std::net::IpAddr,
    ) -> bool {
        let inside =
            |zone: &zone::Zone| update::in_query_from(zone, &self.settings.zone_query_from, client);
        if !inside(holder) {
            return false;
        }
        if qtype != RecordType::DS {
            return true;
        }
        self.settings
            .zones
            .covering_in(name, zone::Origin::Operator)
            .filter(|child| child.apex() == name && child.apex() != holder.apex())
            .is_none_or(inside)
    }

    /// What answers this name: the four classes of reverse forwarding, in their order.
    ///
    /// One walk and one rule, because two readers need the answer. The routing step needs to know
    /// where to go, and the policy step needs to know whether going there is work done for the
    /// client. A second copy of the order in one of the two is a server that refuses a client for a
    /// name it would have answered locally, or the reverse.
    ///
    /// The name is folded to lower case once, and its suffixes are walked once
    /// ([`Policy::covering`]). The rules below read what the walk found, in their order. A DS
    /// question at the apex of a zone or of a stub walks the suffixes above that apex once more,
    /// with no new fold.
    ///
    /// `clock` is the clock of the query, which the stop of the zone above a child reads for a DS
    /// question.
    pub(crate) fn route(
        &self,
        question: &Question<'_>,
        dnssec_ok: bool,
        clock: &Clock,
    ) -> Route<'_> {
        #[cfg(test)]
        hooks::count_route();
        let name = &question.name;
        // One name leaves the machine whatever the zones hold. RFC 8375 section 4 item B says a DS
        // query for `home.arpa` with the DNSSEC OK bit set must return the real answer, with the
        // records that prove no DS record exists. That proof lives in the `arpa` zone, so this
        // server cannot write it. The rule sits here rather than in the routing step, so the
        // recursion list sees it too: the query leaves the machine, which is work done for whoever
        // asked.
        if question.qtype == RecordType::DS && dnssec_ok && zone::ds_goes_upstream(name) {
            return Route::Upstream;
        }
        let lowercase = LowercaseName::of(name);
        let covering = self.covering(lowercase.suffixes());
        let built_in_first = zone::under_resolver_arpa(name) && covering.built_in.is_some();
        if question.qtype != RecordType::DS || built_in_first {
            return covering.route(name);
        }
        if let Some(zone) = covering.operator {
            // DS is data of the parent zone (RFC 4035 section 5). A DS question for the apex of a
            // zone this server holds goes to the zone above it, where this server holds that zone
            // too and it holds a cut at the apex. Without a cut, the apex is no name of the zone
            // above at all, which answers NXDOMAIN, and a resolver that follows RFC 8020 then
            // denies the whole child. So the child answers its own DS question with NODATA, as for
            // any child without a cut.
            //
            // The zones above are walked up to the first that holds the cut, because a zone of this
            // server can sit between the child and the zone that delegates it. Found by review.
            // Each zone above is at a suffix of the same name, so the walk goes on from the parent.
            if zone.apex() == name {
                let above = lowercase.suffixes().skip(1);
                let holders = above
                    .filter_map(|suffix| self.settings.zones.at_suffix(suffix))
                    .filter(|holder| holder.origin() == zone::Origin::Operator);
                for holder in holders {
                    // A stopped zone answers the question itself, with SERVFAIL: its files can lack
                    // the cut that its journal holds. So does a copy past its deadline.
                    if holder.cut_at(name).is_some() || stop::stopped(holder, clock) {
                        return Route::Zone(holder);
                    }
                }
            }
            return Route::Zone(zone);
        }
        // DS is data of the parent zone (RFC 4035 section 5). The DS question at the apex of a stub
        // goes to the route of the name above, as the chain of trust asks it there. That name is
        // routed for a type other than DS, so no rule for DS moves it up once more: the DS set of
        // a stub inside another stub is the outer stub's. Review found it moved twice. The name
        // above takes a walk of its own, from the next suffix: what covers the stub's own apex,
        // such as a zone of this build there, does not cover the name above.
        if let Route::Stub(stub) = covering.elsewhere
            && stub.apex == *name
            && let Some(parent) = name.parent()
        {
            let mut above = lowercase.suffixes();
            above.next();
            return self.covering(above).route(&parent);
        }
        covering.route(name)
    }

    /// Whether an answer from outside to `question` reaches into a zone that is stopped, by
    /// `records`, its answer section, by `held`, the chain of a failure that a client with CD set
    /// reads, or for a question for the alias itself by the SOA records of `authorities`. Each name
    /// is read by [`Policy::route`], as the query path reads it, so a name under `resolver.arpa` is
    /// the built-in zone's.
    ///
    /// A stopped zone answers SERVFAIL for every name in it, an alias into it included.
    /// An answer from outside that leads into it
    /// carries data for a name that this server says it cannot answer, or sends the client there,
    /// so the caller answers SERVFAIL too. For a question of any type but CNAME, the names read are
    /// the owner of each record, the target of each CNAME and of each SVCB or HTTPS record, and
    /// each name that the DNAMEs make of the question and of those targets, as a client derives it
    /// (RFC 6672 section 3.3, and [`dname_rewrites`]). For a question of type CNAME they are the
    /// owner of each record, the target of the CNAME at the queried name, and the owner of each SOA
    /// of the authority sections, and nothing else. After `without_volunteered` these are the
    /// names of the chain, and a
    /// chain past the bound of a walk, or with two aliases at one name, keeps every record as it
    /// arrived. SVCB and HTTPS count where the question asks for them or for every type, in
    /// AliasMode and in ServiceMode, as `alias_inside` reads them (RFC 9460 sections 2.4.2 and
    /// 2.5.2).
    ///
    /// A question for every type is answered with the alias, whose chain is not followed (RFC 1034
    /// section 4.3.2), so no CNAME target is read for it. A DNAME still rewrites the question,
    /// because the server that answers makes the CNAME for any type (RFC 6672 section 3.2), so the
    /// DNAMEs are walked from the question and the other targets.
    ///
    /// A question for the alias itself reads only the owner of each record, the target of the CNAME
    /// at the queried name, and the owner of an SOA in the authority sections. `without_volunteered`
    /// keeps only the records of the queried name for it, so no DNAME is left to walk, and the cache
    /// keeps no DNAME either: a CNAME it gives back, fresh, stale or asked for by an earlier question
    /// of another type, can be the one a DNAME into a stopped zone made. So a CNAME whose target is
    /// in a stopped zone answers SERVFAIL. That is stricter than the query path, which answers a
    /// question for a local alias into a stopped zone with the alias, because that alias is this
    /// server's own data. The zone that gives the code and the SOA of the authority section can be
    /// the stopped one, where an upstream followed a DNAME anyway, so the owner of that SOA is read
    /// too. The owner of each record counts for a question in every class, which the scrub leaves as
    /// it arrived. In class IN the scrub leaves only the queried name, so that refuses nothing more
    /// there. Review found a CNAME made into a stopped zone reaching the client, fresh and from the
    /// cache, and then a record of a stopped zone in an answer in every class.
    ///
    /// Nothing is copied before the answer is known to name an alias and a zone to be stopped, and
    /// a name is copied only as a DNAME makes it. Review found ANY passed over the DNAMEs and the
    /// SVCB and HTTPS records, the SOA of a stopped zone under a question for a CNAME, and the names
    /// copied before the bound. An answer with no alias, and a set with no stopped zone, are read
    /// without a route, which is nearly every answer.
    pub(crate) fn leads_into_stopped(
        &self,
        question: &Question<'_>,
        records: &[Record<'_>],
        held: &[Record<'_>],
        authorities: [&[Record<'_>]; 2],
        dnssec_ok: bool,
        clock: &Clock,
    ) -> bool {
        let cname = question.qtype == RecordType::CNAME;
        let any = question.qtype == RecordType::ANY;
        let cnames = !any;
        let bindings = matches!(
            question.qtype,
            RecordType::SVCB | RecordType::HTTPS | RecordType::ANY
        );
        let rewrites = |record: &Record<'_>| record.record_type() == RecordType::DNAME;
        let aliases = |record: &Record<'_>| match &record.rdata {
            RData::Cname(_) => cnames,
            RData::Svcb(_) | RData::Https(_) => bindings,
            _ => rewrites(record),
        };
        let all = || records.iter().chain(held);
        let soas = || {
            authorities
                .iter()
                .flat_map(|section| section.iter())
                .filter(|record| record.record_type() == RecordType::SOA)
        };
        // The CNAME at the queried name, which is the answer to a question for the alias itself.
        let alias = || {
            all().filter_map(|record| match &record.rdata {
                RData::Cname(target) if record.name == question.name => Some(target),
                _ => None,
            })
        };
        let reads = match cname {
            true => soas().next().is_some() || all().next().is_some(),
            false => all().any(aliases),
        };
        if !reads || !stop::any_may_stop(&self.settings.zones) {
            return false;
        }
        let stopped = |name: &Name<'_>| {
            let question = Question {
                name: name.clone(),
                qtype: question.qtype,
                qclass: Class::IN,
            };
            match self.route(&question, dnssec_ok, clock) {
                Route::Zone(zone) => stop::stopped(zone, clock),
                Route::Forwarded(_) | Route::Stub(_) | Route::Upstream => false,
            }
        };
        if cname {
            return soas().any(|record| stopped(&record.name))
                || all().any(|record| stopped(&record.name))
                || alias().any(&stopped);
        }
        let targets = || all().filter_map(|record| alias_target(record, cnames, bindings));
        if all().any(|record| stopped(&record.name)) || targets().any(&stopped) {
            return true;
        }
        let dnames: Vec<&Record<'_>> = all().filter(|record| rewrites(record)).collect();
        if dnames.is_empty() {
            return false;
        }
        let first: Vec<&Name<'_>> = std::iter::once(&question.name).chain(targets()).collect();
        match dname_rewrites(&first, &dnames).0 {
            Rewrites::Read(made) => made.iter().any(&stopped),
            Rewrites::Unread(_) => true,
        }
    }

    /// The route that the probe of a negative trust anchor at `question` asks, the validator that
    /// judges its replies, and what the probe rests on ([`DnsService::probe`]). `None` where the
    /// probe asks nothing: a zone this server holds answers the name, the route has nobody to ask,
    /// or nothing validates.
    ///
    /// A forward with `dnssec = "insecure"` validates with the validator of the ordinary route.
    /// So does a stub that validates nothing, which [`Forwarder::probe`] probes all the same,
    /// because the probe seeks the proof that the operator's rule does not ask for. Such a stub
    /// keeps the links of its private zone in a chain store of the probe alone, and the trust notes
    /// the ordinary validator, whose anchors and rules judge, and whose store the chain marks reach.
    pub(crate) fn probed_route(
        &self,
        question: &Question<'_>,
        clock: &Clock,
    ) -> Option<(&Arc<Forwarder>, &Arc<resolver::Validator>, ProbeTrust)> {
        let forwarder = match self.route(question, true, clock) {
            // An entry over a zone this server holds changes no answer.
            Route::Zone(_) => return None,
            Route::Forwarded(forwarder) => forwarder,
            // A stub with no servers to start at has nobody to ask.
            Route::Stub(stub) => stub.forwarder.as_ref()?,
            Route::Upstream => self.forwarder.as_ref()?,
        };
        let validator = forwarder
            .validator
            .as_ref()
            .or(self.settings.dnssec.as_ref())?;
        let trust = self.trust_in(forwarder, validator, &question.name, clock);
        Some((forwarder, validator, trust))
    }

    /// The route of `question`, the DS question of a zone, with the validator that judges its reply
    /// and what the answer rests on, as [`Policy::probed_route`] gives them for a probe
    /// ([`DnsService::parent_ds`]). It is the route of a chain question, so the DS question at the
    /// suffix of a `[[forward]]` goes to the route above it.
    pub(crate) fn parent_route(
        &self,
        question: &Question<'_>,
        clock: &Clock,
    ) -> Result<(&Arc<Forwarder>, &Arc<resolver::Validator>, ProbeTrust), ParentUnknown> {
        let forwarder = match self.chain_route(question, clock) {
            ChainRoute::Ask(forwarder) => forwarder,
            ChainRoute::Local => return Err(ParentUnknown::Local),
            ChainRoute::Unreachable => return Err(ParentUnknown::NoRoute),
        };
        let validator = forwarder
            .validator
            .as_ref()
            .or(self.settings.dnssec.as_ref())
            .ok_or(ParentUnknown::ValidationOff)?;
        let trust = self.trust_in(forwarder, validator, &question.name, clock);
        Ok((forwarder, validator, trust))
    }

    /// What a judgement at `name` rests on, where `forwarder` is asked and `validator` judges.
    fn trust_in(
        &self,
        forwarder: &Forwarder,
        validator: &resolver::Validator,
        name: &Name<'_>,
        clock: &Clock,
    ) -> ProbeTrust {
        ProbeTrust {
            data: self.route_mark(forwarder, clock),
            judge: Arc::clone(&validator.chain),
            anchors: Arc::clone(&validator.anchors),
            changes: validator.anchors.changes(),
            chain: self.chain_marks(name, clock),
        }
    }

    /// What the probe reads of `forwarder`: where it is, how it asks, with the route of each server
    /// of a stub named outside it, its trust epoch and its chain store ([`ProbeTrust`]). The servers
    /// are in the order of their names in canonical form, whatever the order of the start, as
    /// `resolver::StubStart` compares its servers. So a refresh that learns the same servers in
    /// another order leaves the mark as it is. Review found the order read.
    fn route_mark(&self, forwarder: &Forwarder, clock: &Clock) -> RouteMark {
        let asks = match &forwarder.walk {
            Some(RouteWalk::Root(_)) => Asks::Root,
            Some(RouteWalk::Stub(walk)) => {
                let mut servers: Vec<(Vec<u8>, Name<'static>, ServerMark)> = walk
                    .start()
                    .outside_servers()
                    .map(|server| {
                        let mut canonical = Vec::new();
                        server.write_canonical(&mut canonical);
                        (canonical, server.clone(), self.server_mark(server, clock))
                    })
                    .collect();
                servers.sort_by(|one, other| one.0.cmp(&other.0));
                Asks::Stub(
                    servers
                        .into_iter()
                        .map(|(_, server, mark)| (server, mark))
                        .collect(),
                    walk.is_expired(),
                )
            }
            None => Asks::Upstreams(forwarder.upstreams.clone()),
        };
        RouteMark {
            at: forwarder.suffix.clone(),
            asks,
            epoch: forwarder.epoch,
            chain: forwarder
                .validator
                .as_ref()
                .map(|validator| Arc::clone(&validator.chain)),
        }
    }

    /// The route of `server`, a server of a stub named outside it, as the probe reads it at
    /// `clock`: the one that [`route_stub_servers`] gives the walk. The addresses of a zone are in
    /// order, so a zone that holds the same addresses in another order gives the same mark. Past
    /// the deadline of the copy that gave the route, the mark is that of a zone with no address,
    /// as for a published stop, so a probe across the deadline sees its route moved.
    pub(crate) fn server_mark(&self, server: &Name<'_>, clock: &Clock) -> ServerMark {
        let (route, cell) = self.server_route_open(server);
        if cell.is_some_and(|cell| stop::passed(cell, clock)) {
            return ServerMark::Zone(Vec::new());
        }
        match route {
            Route::Zone(zone) => {
                let mut addresses = addresses_in(zone, server);
                addresses.sort_unstable();
                ServerMark::Zone(addresses)
            }
            Route::Forwarded(forward) => {
                ServerMark::Forward(forward.suffix.clone(), forward.upstreams.clone())
            }
            Route::Stub(stub) => ServerMark::Stub(stub.apex.clone(), stub.epoch),
            Route::Upstream => ServerMark::Ordinary,
        }
    }

    /// The route of the DS and the DNSKEY question at `name` and at each name above it, up to the
    /// root: every chain question that the proof of an answer or a denial at `name` with no alias
    /// can ask, because each key that signs at `name` belongs to `name` or to a name above it. A
    /// reply that holds an alias makes the probe Failed before any of it is judged
    /// ([`Forwarder::probe`]), so the chain of a target is never read. Review found the arm of the
    /// upstreams judging the target of an alias, whose routes these marks do not hold.
    fn chain_marks(&self, name: &Name<'_>, clock: &Clock) -> Vec<ChainMark> {
        let mut marks = Vec::new();
        let mut at = Some(name.clone().into_owned());
        while let Some(name) = at {
            for qtype in [RecordType::DS, RecordType::DNSKEY] {
                let question = Question {
                    name: name.clone(),
                    qtype,
                    qclass: Class::IN,
                };
                marks.push(match self.chain_route(&question, clock) {
                    ChainRoute::Ask(forwarder) => ChainMark::Ask(self.route_mark(forwarder, clock)),
                    ChainRoute::Local => ChainMark::Local,
                    ChainRoute::Unreachable => ChainMark::Unreachable,
                });
            }
            at = name.parent().map(Name::into_owned);
        }
        marks
    }

    /// Every chain store this policy holds: the ordinary route's, one per `[[forward]]` that
    /// validates, and one per stub that validates.
    /// A flush and the probe of a negative trust anchor reach each one. Review found the stores
    /// of the stubs left out.
    pub(crate) fn chain_stores(&self) -> impl Iterator<Item = &resolver::Chain> {
        let ordinary = self
            .settings
            .dnssec
            .as_ref()
            .map(|validator| &*validator.chain);
        let forwards = self
            .by_suffix
            .iter()
            .filter_map(|(_, forwarder)| forwarder.validator.as_ref());
        let stubs = self
            .stubs
            .iter()
            .filter_map(|stub| stub.forwarder.as_ref()?.validator.as_ref());
        ordinary
            .into_iter()
            .chain(forwards.chain(stubs).map(|validator| &*validator.chain))
    }

    /// Every delegation store this policy holds, each once: the store of the walk the stubs are made
    /// from, which is the walk from the root where this server recurses, and the store of the walk
    /// of each stub that has servers to start at. A
    /// flush reaches each one. Review found the stores of the stubs left out, so a flushed cut
    /// under a stub led the walk on.
    pub(crate) fn delegation_stores(&self) -> impl Iterator<Item = &resolver::Delegations> {
        let root = self.settings.stub_base().map(|walk| &**walk.delegations());
        let stubs = self
            .stubs
            .iter()
            .filter_map(|stub| match &stub.forwarder.as_ref()?.walk {
                Some(RouteWalk::Stub(walk)) => Some(&**walk.delegations()),
                Some(RouteWalk::Root(_)) | None => None,
            });
        root.into_iter().chain(stubs)
    }

    /// The route of one chain question: [`Policy::route`] read for its owner, or for a DS question
    /// for the name one label above it, because DS is data of the parent (RFC 4035 section
    /// 3.1.4.1). The two differ only where the owner is the suffix of a `[[forward]]` or the apex
    /// of a stub. So a DS question for that apex goes to the route above, and a DNSKEY question for
    /// it goes to the forward's destination or the servers of the stub. That is the one split that
    /// proves a private zone under a signed public name.
    ///
    /// The name above is routed for NS, a type with no rule of its own, so the move to the parent
    /// happens here once. The DS question of a zone one label below a stub then goes to the stub,
    /// which holds the cut. Review found it moved twice, to the public route.
    ///
    /// A name at or below a cut of a zone of this server takes the route of a name that no zone
    /// holds ([`Policy::elsewhere`]), as the query path sends it. So a forward or a stub below a
    /// cut asks its own route for its keys, and its DS question goes to the route of the child of
    /// the cut. Where that route has nobody to ask, no ordinary upstream or a stub with no servers,
    /// the zone that holds the cut answers, as `Local`. Review found every name of a zone read as
    /// `Local`, so a route above a forward below a cut that changed went unseen, and then the
    /// route with nobody to ask answering SERVFAIL.
    ///
    /// A zone stopped at `clock` holds no cut, so the zone answers the question, as `Local`. A
    /// published stop marks `clock`, as a copy past its cell does, so nothing judged on it is kept.
    pub(crate) fn chain_route(&self, question: &Question<'_>, clock: &Clock) -> ChainRoute<'_> {
        let routed = match question.qtype == RecordType::DS {
            true => Question {
                name: question
                    .name
                    .parent()
                    .map_or_else(Name::root, Name::into_owned),
                qtype: RecordType::NS,
                qclass: question.qclass,
            },
            false => question.clone().into_owned(),
        };
        let route = match self.route(&routed, true, clock) {
            Route::Zone(zone) if past_a_cut(zone, &routed.name, routed.qtype, clock) => {
                // The unsigned zone that holds the cut is the boundary where the route of the child
                // has nobody to ask, so the chain reads Insecure there rather than unbuilt, as a
                // stub below a cut reads. Review found it SERVFAIL.
                match self.elsewhere(&routed.name) {
                    Route::Upstream if self.forwarder.is_none() => return ChainRoute::Local,
                    Route::Stub(stub) if stub.forwarder.is_none() => return ChainRoute::Local,
                    route => route,
                }
            }
            route => route,
        };
        let asked = match route {
            Route::Forwarded(forwarder) => Some(forwarder),
            Route::Stub(stub) => stub.forwarder.as_ref(),
            Route::Upstream => self.forwarder.as_ref(),
            Route::Zone(_) => return ChainRoute::Local,
        };
        asked.map_or(ChainRoute::Unreachable, ChainRoute::Ask)
    }

    /// The route of the DS question above each validating `[[forward]]`, and above each route
    /// that question goes to, up to the ordinary route: a zone of this server, nobody, or the
    /// route that answers, by kind and name, with the servers of a stub. Sorted, each once. A
    /// value of the policy rather than of the settings, because a learned stub has its servers
    /// from its last refresh, and none before the first.
    ///
    /// The answers of a forward rest on the DS set that this chain gave. Where the route above one
    /// forward changes, that forward gets a new chain store at the next trust epoch
    /// ([`renew_chains`]), and the rest of the cache stays. A snapshot carries the whole list
    /// ([`Policy::identity`]), so a snapshot of other routes above does not load. No pointer is in
    /// it, such as the chain store of a route, so a start of the server under the same routes reads
    /// the same value.
    pub(crate) fn routes_above(&self) -> Vec<(String, String)> {
        let mut above = Vec::new();
        // The clock of this read: a copy past its deadline reads as stopped, as a query reads it
        // now. The stops that `config` publishes go into the identity on their own.
        let clock = Clock::new();
        for (forward, forwarder) in &self.by_suffix {
            if forwarder.validator.is_none() {
                continue;
            }
            let mut at = forward.suffix().clone();
            loop {
                let question = Question {
                    name: at.clone(),
                    qtype: RecordType::DS,
                    qclass: Class::IN,
                };
                let (kind, next) = match self.chain_route(&question, &clock) {
                    ChainRoute::Local => ("local".to_owned(), None),
                    ChainRoute::Unreachable => ("unreachable".to_owned(), None),
                    ChainRoute::Ask(route) => match (&route.walk, &route.suffix) {
                        (Some(RouteWalk::Stub(walk)), suffix) => {
                            (format!("stub {}", walk.start()), suffix.clone())
                        }
                        (_, Some(suffix)) => (format!("forward {suffix}"), Some(suffix.clone())),
                        (_, None) => ("ordinary".to_owned(), None),
                    },
                };
                above.push((at.to_string().to_ascii_lowercase(), kind));
                // The route above answers for a name above `at`, so the chain ends.
                match next.filter(|next| next.label_count() < at.label_count()) {
                    Some(next) => at = next,
                    None => break,
                }
            }
        }
        above.sort();
        above.dedup();
        above
    }

    /// The part of the cache of each `[[forward]]`, at its trust epoch: what a snapshot
    /// holds beside the shared part, and where a load files the names of each forward.
    pub(crate) fn forward_parts(&self) -> Vec<tadoru_core::Partition<'_>> {
        self.by_suffix
            .iter()
            .map(|(_, forwarder)| forwarder.partition(self.cache_generation))
            .filter(|part| part.route.forward().is_some())
            .collect()
    }

    /// The identity of the answers of this policy, which a snapshot carries:
    /// that of its settings, and the routes above its
    /// validating forwards ([`Policy::routes_above`]).
    pub(crate) fn identity(&self) -> identity::AnswerIdentity {
        identity::AnswerIdentity::of(&self.settings).with_routes_above(self.routes_above())
    }

    /// The chain store of the route that holds the zone at `apex`, which is the route of its
    /// DNSKEY question at `clock`. `fallback` where that route does not validate.
    pub(crate) fn chain_store<'p>(
        &'p self,
        apex: &Name<'_>,
        fallback: &'p resolver::Chain,
        clock: &Clock,
    ) -> &'p resolver::Chain {
        let question = Question {
            name: apex.clone().into_owned(),
            qtype: RecordType::DNSKEY,
            qclass: Class::IN,
        };
        match self.chain_route(&question, clock) {
            // A route that a copy or a stopped zone gave marks the work that reads its store, as one
            // that asks on it does: a step of a chase can judge by its links with no question asked.
            ChainRoute::Ask(forwarder) => {
                if forwarder.rests_on_stop {
                    clock.touch();
                }
                forwarder
                    .validator
                    .as_deref()
                    .map_or(fallback, |validator| &*validator.chain)
            }
            ChainRoute::Local | ChainRoute::Unreachable => fallback,
        }
    }
}

/// Whether `continue_chain` has anything to do for an answer, which comes back with the verdict.
pub(crate) enum RouteChain<'a> {
    /// The answer is final: the chain would return it as it is.
    Ends(Answer<'a>),
    /// The chain goes on from the answer.
    Goes(Answer<'a>),
}

/// `segment`, the answer of a route for `from` with no aliases before it, as [`RouteChain::Ends`]
/// where `continue_chain` has nothing to do for it, and as [`RouteChain::Goes`] where it has. It has nothing to do
/// where the question follows no alias, or where the answer holds no alias at `from` and no held
/// answer for a client with CD set that the chain would cut. Then the chain returns `segment` as it
/// is, which the caller can do without the future of the chase and the box it needs.
pub(crate) fn chain_ends_here<'a>(
    request: &Message<'_>,
    segment: Answer<'a>,
    from: &Name<'_>,
) -> RouteChain<'a> {
    let question = &request.questions[0];
    if matches!(question.qtype, RecordType::CNAME | RecordType::ANY) {
        return RouteChain::Ends(segment);
    }
    if segment.held.is_some() {
        return RouteChain::Goes(segment);
    }
    let ends = matches!(segment.rcode, Rcode::NOERROR | Rcode::NXDOMAIN) && !segment.failed;
    match ends && alias_step(&segment.records, from, question.qclass).is_some() {
        true => RouteChain::Goes(segment),
        false => RouteChain::Ends(segment),
    }
}

impl DnsService {
    /// Everything the blocking test let through: the local zone this server holds, or the
    /// cache and forwarder.
    ///
    /// The question is `request.questions[0]` rather than a second parameter: the two cannot
    /// disagree if there is only one of them, and a caller that already checked there is
    /// exactly one question would otherwise have to pass it again and could pass the wrong one.
    ///
    /// `recursion` is whether this client is one this server resolves for. It reaches the zone
    /// path below, for the chase that leaves a zone. The other path does not need it: `decide`
    /// already refused a client outside the list for every name no zone covers, which is every
    /// name that goes there.
    pub(crate) async fn resolve_or_answer_locally<'a>(
        &self,
        request: &Message<'a>,
        policy: &Arc<Policy>,
        deciding: Deciding<'_>,
        recursion: bool,
    ) -> Answer<'a> {
        let route = policy.route(&request.questions[0], dnssec_ok(request), deciding.clock);
        self.answer_on_route(request, policy, route, deciding, recursion)
            .await
    }

    /// [`DnsService::resolve_or_answer_locally`] on `route`, the route of the question that the
    /// caller read under `policy`. A query reads its route once, and its gate and its answer share
    /// it.
    pub(crate) async fn answer_on_route<'a>(
        &self,
        request: &Message<'a>,
        policy: &Arc<Policy>,
        route: Route<'_>,
        deciding: Deciding<'_>,
        recursion: bool,
    ) -> Answer<'a> {
        // A transfer never arrives here: the policy step above refuses it with the other protocol
        // refusals.
        match route {
            Route::Zone(zone) => {
                self.answer_in_zone(request, zone, policy, deciding, recursion)
                    .await
            }
            Route::Forwarded(forwarder) => {
                let forwarder = Arc::clone(forwarder);
                self.ask_elsewhere(request, policy, Some(forwarder), &deciding)
                    .await
            }
            // This server holds no data of a stub zone, so a client that asks for no recursion
            // gets REFUSED, with code 20, rather than an answer of the cache. A stub at or below a
            // cut of a zone never arrives here: the zone answers the cut first.
            Route::Stub(stub) => {
                if !request.flags.recursion_desired() {
                    return Answer::code(Rcode::REFUSED).with_extended(InfoCode::NOT_AUTHORITATIVE);
                }
                let stub = stub.clone();
                self.ask_stub(request, policy, &stub, &deciding).await
            }
            Route::Upstream => self.ask_elsewhere(request, policy, None, &deciding).await,
        }
    }

    /// The answer of `route`, which leads past a zone of this server and is never one.
    async fn ask_past_zone<'a>(
        &self,
        request: &Message<'a>,
        policy: &Arc<Policy>,
        route: Route<'_>,
        deciding: &Deciding<'_>,
    ) -> Answer<'a> {
        let forwarder = match route {
            Route::Stub(stub) => {
                let stub = stub.clone();
                return self.ask_stub(request, policy, &stub, deciding).await;
            }
            Route::Forwarded(forwarder) => Some(Arc::clone(forwarder)),
            Route::Zone(_) | Route::Upstream => None,
        };
        self.ask_elsewhere(request, policy, forwarder, deciding)
            .await
    }

    /// The answer of the walk of `stub`, or SERVFAIL with code 22 where the stub has no servers to
    /// start at.
    async fn ask_stub<'a>(
        &self,
        request: &Message<'a>,
        policy: &Arc<Policy>,
        stub: &StubRoute,
        deciding: &Deciding<'_>,
    ) -> Answer<'a> {
        let Some(forwarder) = &stub.forwarder else {
            return Answer::code(Rcode::SERVFAIL).with_extended(InfoCode::NO_REACHABLE_AUTHORITY);
        };
        // A stub that validates holds the failure of its chase across routes, as the chase that
        // `ask_elsewhere` starts does. The count of flushes is read before the
        // walk. A stub that validates nothing answers as before.
        let seen = self.inner.flushes.seen();
        let question = Question::clone(&request.questions[0]).into_owned();
        let holds = forwarder.validator.is_some();
        let subnet = outbound_subnet(deciding.subnet, deciding.client(), &policy.settings.subnets);
        if holds && let Some(held) = self.held_chase(forwarder, &question, policy, subnet) {
            return held;
        }
        let answer = self
            .ask_elsewhere(request, policy, Some(Arc::clone(forwarder)), deciding)
            .await;
        // The walk's own failure is in the part of the stub already, and only a failure past it
        // is the chase's to hold.
        let walked_failed = answer.failed;
        // The walk of a stub stops at an alias that leaves the stub, with the chain so far. The
        // target takes the route of its own name, as the target of an alias of a zone does, so the
        // store and the servers of the stub never meet a name outside it.
        // The chain goes on only where the answer holds an alias, or a held answer that the
        // chain cuts. Every other answer, a cached one included, leaves as it is, with no box.
        // The chase itself is boxed, so a plain answer reserves none of its room.
        let chased = match chain_ends_here(request, answer, &request.questions[0].name) {
            RouteChain::Ends(plain) => plain,
            RouteChain::Goes(answer) => {
                let name = request.questions[0].name.clone().into_owned();
                let state = ChaseState::starting_at(&name);
                Box::pin(self.continue_chain(
                    request,
                    None,
                    answer,
                    name,
                    RouteKind::Stub(stub.apex.clone()),
                    state,
                    policy,
                    *deciding,
                ))
                .await
            }
        };
        if holds && !walked_failed {
            self.hold_failed_chase(
                forwarder,
                &question,
                policy,
                (&chased, deciding.clock),
                seen,
                subnet,
            );
        }
        chased
    }

    /// Read the chain of `segment`, the answer of the route `answering` for `from`, and go on where
    /// it crosses into another route: a name outside the stub that answered, or a name of a stub
    /// that did not. The records from there on are what the wrong route said, so they are cut, and
    /// the chase asks the route of that name. Each step counts in `state`, so a loop or a chain
    /// past the bound answers SERVFAIL before any data at its end is taken. `prefix` holds the
    /// aliases of the routes before, and the answer is `segment` behind them. Review found the
    /// chase going on only where the target was a stub.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn continue_chain<'a>(
        &self,
        request: &Message<'a>,
        prefix: Option<Answer<'a>>,
        segment: Answer<'a>,
        from: Name<'static>,
        answering: RouteKind,
        mut state: ChaseState,
        policy: &Arc<Policy>,
        deciding: Deciding<'_>,
    ) -> Answer<'a> {
        let question = &request.questions[0];
        let crosses = |next: &Name<'_>| {
            let at = (&answering, deciding.clock);
            policy.crosses(next, question.qtype, dnssec_ok(request), at)
        };
        let follows = !matches!(question.qtype, RecordType::CNAME | RecordType::ANY);
        // The name where the walk from the root stopped at a forward crosses too, so a zone of this
        // server that covers it answers. The mark of any other route needs a route that crosses
        // there, or a half that no route takes is no answer.
        let marked = segment
            .exit
            .clone()
            .filter(|_| matches!(segment.source, query_log::Source::Recursed));
        // The answer that a client with CD set reads is held to the same rules: its chain stops at
        // the first name of another route, and it is dropped where its chain loops or passes the
        // bound. Review found it read whole.
        let segment = Answer {
            held: match follows {
                true => segment
                    .held
                    .and_then(|held| {
                        held_within(*held, &from, question.qclass, state.clone(), crosses)
                    })
                    .map(Box::new),
                false => segment.held,
            },
            ..segment
        };
        let mut name = from;
        let mut used: Vec<usize> = Vec::new();
        // A denial is read as an answer is: its aliases lead to the name that the route denied,
        // which can be a name of another route. Review found it joined uncut.
        let ends =
            matches!(segment.rcode, Rcode::NOERROR | Rcode::NXDOMAIN) && !segment.failed && follows;
        while ends && let Some((next, at)) = alias_step(&segment.records, &name, question.qclass) {
            if !state.step(&next) {
                // The routes so far keep their touch, so a loop of a clock holds nothing.
                let touched =
                    segment.touched || prefix.as_ref().is_some_and(|prefix| prefix.touched);
                return Answer {
                    touched,
                    ..chain_failure()
                };
            }
            used.extend(at);
            if crosses(&next) || marked.as_ref() == Some(&next) {
                let kept = kept_before(&segment.records, &used);
                // A DNAME that a route so far kept, or that this route keeps, and that also
                // rewrites the name where the chain crosses says what that name leads to, which
                // the route of that name answers. Neither can go, so the chain fails closed, as
                // `Forwarder::judge` fails the first crossing of a reply. Review found the check
                // read at the first crossing alone.
                let before = prefix
                    .as_ref()
                    .map_or(&[][..], |prefix| &prefix.records[..]);
                if rewrites_name(before.iter().chain(&kept), &next) {
                    let touched =
                        segment.touched || prefix.as_ref().is_some_and(|prefix| prefix.touched);
                    return Answer {
                        touched,
                        ..chain_failure()
                    };
                }
                // The authority section of this route goes, and with it the proof of an alias
                // that it keeps.
                let mut segment = segment.proven();
                segment.authorities = Vec::new();
                let source = segment.source;
                // The verdict of each route so far, so the part of this route counts.
                let aliased = match prefix {
                    // The path of each route so far, so a chain across three routes shows all of
                    // them.
                    Some(prefix) => Answer {
                        upstream: joined_upstream(&prefix, &segment),
                        verdict: joined_verdict(prefix.verdict.clone(), segment.verdict.clone()),
                        path: joined_path(prefix.path.as_deref(), segment.path.as_deref()),
                        records: prefix.records.into_iter().chain(kept).collect(),
                        source,
                        held: None,
                        // A route so far that read a cell makes the chain an answer of its clock.
                        touched: prefix.touched || segment.touched,
                        ..prefix
                    }
                    .with_hops(segment.hops.take()),
                    None => Answer {
                        records: kept,
                        held: None,
                        exit: None,
                        ..segment
                    },
                };
                return self
                    .follow_target(request, aliased, next, state, policy, deciding)
                    .await;
            }
            name = next;
        }
        match prefix {
            Some(prefix) => joined_chain(prefix, segment),
            None => segment,
        }
    }

    /// The answer a local zone gives, with a chain of aliases followed.
    ///
    /// Every answer here sets AA, the negative ones included. This server holds the zone, so
    /// the claim is true. It stays set where an alias was chased outside the zone, because AA
    /// is a claim about the question's name and that name is inside the zone
    /// (RFC 1035 section 4.1.1).
    ///
    /// A negative answer carries a SOA in the authority section, which is what lets a client
    /// remember it (RFC 2308 section 5). The SOA belongs to the zone that said no, which is not
    /// always the zone the walk started in: an alias can cross into a second local zone, and
    /// the second zone is the one that holds the name with nothing on it.
    ///
    /// A chain that ends at a name no zone holds answers NXDOMAIN with the aliases still in the
    /// answer section. The code is about the last name of the chain, and the aliases are true
    /// whatever the code is.
    async fn answer_in_zone<'a, 'z>(
        &self,
        request: &Message<'a>,
        zone: &'z zone::Zone,
        policy: &'z Arc<Policy>,
        deciding: Deciding<'_>,
        recursion: bool,
    ) -> Answer<'a> {
        let name = request.questions[0].name.clone();
        let state = ChaseState::starting_at(&name);
        self.answer_in_zone_from(
            request,
            zone,
            name,
            Vec::new(),
            state,
            true,
            policy,
            deciding,
            recursion,
        )
        .await
    }

    /// The answer of `zone` for `name`, with `answer` in front of it: the aliases that led there.
    /// [`DnsService::answer_in_zone`] starts at the name of the question, with no alias, and the
    /// chase out of a stub starts at the target of its last alias.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn answer_in_zone_from<'a, 'z>(
        &self,
        request: &Message<'a>,
        zone: &'z zone::Zone,
        mut name: Name<'a>,
        mut answer: Vec<Record<'a>>,
        mut state: ChaseState,
        authoritative: bool,
        policy: &'z Arc<Policy>,
        deciding: Deciding<'_>,
        recursion: bool,
    ) -> Answer<'a> {
        // The proof of each alias that a wildcard of a signed zone made, which every exit of the
        // walk below takes.
        let mut hops = None;
        let question = &request.questions[0];
        // The answer being built: each alias of the chain, and then the records the last name
        // holds. Empty for the answers with no alias in them, which are most of them.
        // The zone that holds the name being looked up, which moves when an alias crosses into
        // another local zone.
        let mut holder = zone;
        // EDNS EXPIRE (RFC 7314 section 3) gives the seconds of the zone that answers the name of
        // the question, as AA speaks for that name (RFC 1035 section 4.1.1): read once, at the
        // first turn, after `query_from` chose the zone, and only where the query asked. A walk
        // that a chase starts at the target of an alias answers no question name, so it gives none.
        let asks_expire = crate::expire::asked(request) && answer.is_empty();
        let mut expire: Option<Option<u32>> = None;
        // What the last zone of the chain answers, from its one load of the cell: an alias inside a
        // zone reads the zone again, and a second load could give the next hop another verdict.
        let mut last: Option<(&zone::Zone, crate::stop::Served<'_>)> = None;
        // One turn per link of the longest chain a revision can hold, plus the turn that finds
        // the data at the end of it. `config` refuses a longer chain and a loop while it checks
        // the revision, so the loop below cannot run out inside a published snapshot. It is
        // bounded anyway, because a query path with an unbounded walk in it is one bad
        // validation away from a hang.
        // How many records of the answer are aliases, at the last name that the walk looked up.
        let mut links = 0;
        let ended = 'walk: {
            for _ in 0..=zone::MAX_CHAIN {
                links = answer.len();
                // `query_from`: a zone an operator wrote
                // answers only the clients of its networks. The zones this build serves itself answer
                // everybody, and the lookups of the server itself have no client. Each zone of a chase
                // is checked. Ahead of the stopped zone below, so a refusal says nothing about the state
                // of the zone.
                // The list of the zone's own `zone.toml`, and else the one of `[zones]`, and for a DS
                // question at the apex of a zone below, that zone's list too.
                if let Origin::Client { address, transport } = deciding.origin
                    && holder.origin() == zone::Origin::Operator
                    && !policy.may_ask(holder, &name, question.qtype, address)
                {
                    // Two routes past the zones of the operator are taken, in the order of
                    // `Policy::route`: a `[[forward]]` that covers the name, then a built-in zone that
                    // covers it. Every other name of the zone is refused, and is never asked about
                    // anywhere: the names of a narrowed zone stay inside the network (the choice of the
                    // maintainer). Review found a REFUSED under `home.arpa` that told which names held
                    // a zone, and then a built-in zone ahead of a forward.
                    //
                    // A forward is work done for the client, so a client that this server does not
                    // resolve for gets the refusal of `decide` there, as on a server without the zone.
                    // A client that it resolves for is asked about at the forward, with RD as it set
                    // it. A built-in zone answers anybody: `home.arpa` above a zone of the operator, or
                    // a private reverse range that the operator's zone of the same apex shadows.
                    //
                    // A zone of the operator above this one does not answer for it, even where the
                    // client may ask that zone: the names of the narrowed zone stay its own.
                    if let Some((_, forwarder)) = policy.forward_for(&name) {
                        if !recursion {
                            break 'walk Answer::refused_in_zone(answer, transport);
                        }
                        let forwarder = Arc::clone(forwarder);
                        if answer.is_empty() {
                            break 'walk self
                                .ask_elsewhere(request, policy, Some(forwarder), &deciding)
                                .await;
                        }
                        // The chase takes the forward too: it reads the forward of its target first.
                        let target = name.clone().into_owned();
                        // Boxed: a chase across routes is a cold arm, so its state stays out of the future of a plain
                        // query.
                        break 'walk Box::pin(self.chase_outside(
                            request,
                            Answer {
                                authoritative,
                                ..Answer::authoritative(answer)
                            },
                            target,
                            state,
                            policy,
                            deciding,
                            recursion,
                        ))
                        .await;
                    }
                    match policy
                        .settings
                        .built_in_zones
                        .covering_in(&name, zone::Origin::BuiltIn)
                    {
                        Some(built_in) => holder = built_in,
                        None => break 'walk Answer::refused_in_zone(answer, transport),
                    }
                }
                // One load of the cell of a copy decides both the stop and EXPIRE, for each hop in it.
                let served = match last {
                    Some((zone, served)) if std::ptr::eq(zone, holder) => served,
                    _ => crate::stop::served(holder, deciding.clock),
                };
                last = Some((holder, served));
                let expire = *expire.get_or_insert_with(|| match asks_expire {
                    true => crate::expire::seconds_of(holder, served),
                    false => None,
                });
                // A zone that the start stopped answers nothing: its files can lack an update that was
                // answered, or hold a record that an update took away. A copy past its deadline answers
                // the same, before the refresh task publishes its stop.
                // An alias into it ends the same way.
                // The aliases that led here are true, as the arm of an ANAME owner keeps them.
                if let crate::stop::Served::Stopped(_) = served {
                    break 'walk match answer.is_empty() {
                        true => Answer::code(Rcode::SERVFAIL),
                        false => Answer {
                            rcode: Rcode::SERVFAIL,
                            ..Answer::authoritative(answer)
                        },
                    };
                }
                // A DS question at the apex of a signed zone goes to the zone above, for a client that
                // gets recursion. Every other client gets the NODATA of this zone.
                if question.qtype == RecordType::DS
                    && !refers(request, policy, recursion)
                    && let Some(above) =
                        policy.ds_above(holder, &name, question.qtype, deciding.clock)
                {
                    // Nobody to ask. The NODATA of this zone would say that no DS set is there, which
                    // this server does not know.
                    if matches!(above, Route::Upstream) && policy.forwarder.is_none() {
                        break 'walk Answer {
                            rcode: Rcode::SERVFAIL,
                            authoritative: authoritative && !answer.is_empty(),
                            ..Answer::authoritative(answer)
                        }
                        .with_extended(InfoCode::NO_REACHABLE_AUTHORITY);
                    }
                    if answer.is_empty() {
                        // Boxed: a cold arm, so its state stays out of the future of a plain query.
                        break 'walk Box::pin(
                            self.ask_past_zone(request, policy, above, &deciding),
                        )
                        .await;
                    }
                    let target = name.clone().into_owned();
                    break 'walk Box::pin(self.chase_outside(
                        request,
                        Answer {
                            authoritative,
                            ..Answer::authoritative(answer)
                        },
                        target,
                        state,
                        policy,
                        deciding,
                        recursion,
                    ))
                    .await;
                }
                // A signed zone looks the name up on its own, so an unsigned one pays for no more than the
                // test, and no value of it lives across a wait below.
                let signed = match holder.signed().is_some() && dnssec_ok(request) {
                    true => match self.signed_answer(
                        request,
                        holder,
                        &name,
                        &mut answer,
                        &mut hops,
                        refers(request, policy, recursion),
                        expire,
                        policy,
                    ) {
                        Some(crate::signed::Turn::Answer(signed)) => break 'walk signed,
                        // The alias and its signatures are in `answer` already.
                        Some(crate::signed::Turn::Alias(target)) => Some(target),
                        None => None,
                    },
                    false => None,
                };
                let target = match signed {
                    Some(target) => target,
                    // The arms that answer return. The arms of an alias give the name to look up next.
                    None => match holder.look_up(&name, question.qtype) {
                        zone::Found::Data(records) => {
                            let first = answer.len();
                            answer.extend(records.iter().cloned());
                            if question.qtype == RecordType::NSEC {
                                crate::signed::lower_nsec(holder, &mut answer[first..]);
                            }
                            break 'walk Answer::authoritative(answer)
                                .with_addresses_in(holder)
                                .with_expire(expire);
                        }
                        // Records the zone made for the name that was asked for rather than records a
                        // file holds, which is how `db.localhost` answers loopback.
                        // The same answer either way: the zone owns the
                        // name and this server holds it.
                        zone::Found::Made(records) => {
                            answer.extend(records);
                            break 'walk Answer::authoritative(answer)
                                .with_addresses_in(holder)
                                .with_expire(expire);
                        }
                        // The name is here and holds nothing of this type, which is NOERROR with no
                        // records rather than NXDOMAIN. An empty non-terminal comes back this way too:
                        // `b.home.arpa` exists because `a.b.home.arpa` does, so saying the name does
                        // not exist would deny the name under it as well (RFC 8020).
                        zone::Found::NoData => {
                            break 'walk Answer::denied_locally(Rcode::NOERROR, holder, answer)
                                .with_expire(expire);
                        }
                        zone::Found::Missing => {
                            break 'walk Answer::denied_locally(Rcode::NXDOMAIN, holder, answer)
                                .with_expire(expire);
                        }
                        // An A, AAAA or ANY question at an ANAME owner, answered from the set of the
                        // owner: its addresses, owned by the name that was looked up, with the other
                        // records of the name for ANY, and the lifetime that the set gives at this moment.
                        // A family with no address is NODATA with
                        // the SOA. An owner with no set within its stale limit answers SERVFAIL with
                        // Extended DNS Error 14, Not Ready. NODATA there would stay in the cache of a
                        // resolver after the set arrives.
                        zone::Found::Flattened { owner, data } => {
                            // A lookup of the flattening task never reads a set. Two owners that lead to
                            // each other would feed each other their last good set forever.
                            if deciding.origin == Origin::Server {
                                break 'walk Answer::code(Rcode::SERVFAIL);
                            }
                            let key = flattened::OwnerKey::new(holder.id().clone(), owner.clone());
                            let Some((set, ttl)) =
                                self.inner.flattened.get(&key).and_then(|set| {
                                    set.ttl_at(Instant::now()).map(|ttl| (set, ttl))
                                })
                            else {
                                // The aliases that led here are true, as a chase outside that fails keeps
                                // its aliases too.
                                let failed = match answer.is_empty() {
                                    true => Answer::code(Rcode::SERVFAIL),
                                    false => Answer {
                                        rcode: Rcode::SERVFAIL,
                                        ..Answer::authoritative(answer)
                                    },
                                };
                                break 'walk failed.with_extended(InfoCode::NOT_READY);
                            };
                            let qtype = question.qtype;
                            let four = matches!(qtype, RecordType::A | RecordType::ANY);
                            let six = matches!(qtype, RecordType::AAAA | RecordType::ANY);
                            let addresses = set
                                .a()
                                .iter()
                                .filter(|_| four)
                                .map(|four| RData::A(*four))
                                .chain(
                                    set.aaaa()
                                        .iter()
                                        .filter(|_| six)
                                        .map(|six| RData::Aaaa(*six)),
                                )
                                .map(|rdata| Record::new(name.clone(), Class::IN, ttl, rdata));
                            // The aliases of a chain that led here are in the answer already, so the count
                            // before says whether this name added anything.
                            let before = answer.len();
                            answer.extend(data.into_owned());
                            answer.extend(addresses);
                            if answer.len() == before {
                                // A resolver keeps NODATA for the lifetime of the SOA (RFC 2308 section 5),
                                // and the set can end sooner. A family that appears at the next lookup then
                                // reaches the client when the set does.
                                let mut denied =
                                    Answer::denied_locally(Rcode::NOERROR, holder, answer);
                                for soa in &mut denied.authorities {
                                    soa.ttl = soa.ttl.min(ttl);
                                }
                                break 'walk denied.with_expire(expire);
                            }
                            break 'walk Answer::authoritative(answer)
                                .with_addresses_in(holder)
                                .with_expire(expire);
                        }
                        zone::Found::Alias(alias) => {
                            let RData::Cname(target) = &alias.rdata else {
                                // `Found::Alias` is a CNAME record by construction, so this arm is
                                // unreachable. SERVFAIL rather than a panic, because a query path that
                                // can panic is a query path a bug can stop.
                                break 'walk Answer::code(Rcode::SERVFAIL);
                            };
                            let target = target.clone();
                            answer.push(alias.clone());
                            target
                        }
                        // A wildcard's CNAME, its owner already the name that was asked for. The chase
                        // from here is the same as an ordinary alias, on an owned record instead of a
                        // borrowed one.
                        zone::Found::MadeAlias(alias) => {
                            let RData::Cname(target) = &alias.rdata else {
                                break 'walk Answer::code(Rcode::SERVFAIL);
                            };
                            let target = target.clone();
                            answer.push(alias);
                            target
                        }
                        // A DNAME above the name, and the CNAME it makes (RFC 6672 section 3.1). Both go
                        // in the answer, and the mapped name is routed like the target of a CNAME. So a
                        // mapped name in another local zone continues there, and one outside every zone
                        // goes out with the rights of the client.
                        zone::Found::Rewritten { dname, alias } => {
                            let RData::Cname(target) = &alias.rdata else {
                                break 'walk Answer::code(Rcode::SERVFAIL);
                            };
                            let target = target.clone();
                            // A chain can use one DNAME two times, and its set goes in one time.
                            if !answer.contains(dname) {
                                answer.push(dname.clone());
                            }
                            answer.push(alias);
                            // The alias that was made is the answer to a question for it (RFC 6672 section
                            // 3.1).
                            if question.qtype == RecordType::CNAME {
                                break 'walk Answer::authoritative(answer).with_expire(expire);
                            }
                            target
                        }
                        // The mapped name is longer than a name can be, which is YXDOMAIN with the DNAME
                        // in the answer (RFC 6672 section 2.2).
                        zone::Found::TooLong(dname) => {
                            if !answer.contains(dname) {
                                answer.push(dname.clone());
                            }
                            break 'walk Answer {
                                rcode: Rcode::YXDOMAIN,
                                ..Answer::authoritative(answer)
                            }
                            .with_expire(expire);
                        }
                        // A cut. A client that asks for recursion and gets it is given an answer,
                        // a name error or a temporary error, never a referral (RFC 1034 section 4.3.1). It
                        // gets recursion where it is on the list and this server resolves anything, which
                        // is what the RA bit says. Its query takes the route of a name no zone holds: a
                        // `[[forward]]` that covers the name, at or below the cut or above it, and the
                        // ordinary route otherwise. The aliases before the cut stay in front of that answer.
                        // Every other client gets the referral, with the aliases in front of it too.
                        zone::Found::Referral(cut) => {
                            if refers(request, policy, recursion) {
                                break 'walk Answer::referral(holder, cut, answer);
                            }
                            if answer.is_empty() {
                                let past = policy.elsewhere(&name);
                                // Boxed, as the question for the zone above is.
                                break 'walk Box::pin(
                                    self.ask_past_zone(request, policy, past, &deciding),
                                )
                                .await;
                            }
                            let target = name.clone().into_owned();
                            // Boxed: a chase across routes is a cold arm, so its state stays out of the future of a plain
                            // query.
                            break 'walk Box::pin(self.chase_outside(
                                request,
                                Answer {
                                    authoritative,
                                    ..Answer::authoritative(answer)
                                },
                                target,
                                state,
                                policy,
                                deciding,
                                recursion,
                            ))
                            .await;
                        }
                    },
                };
                // The same four classes the question's own name went through. A target a forward
                // covers leaves this walk even where a zone this build serves holds it, because a
                // forward beats that zone. Review of the first draft
                // found `Zones::covering` here, which sent such a target into the empty served zone
                // instead of to the destination the operator named. The chase asks about the target
                // with the question's own type and bits.
                // Each step of the chain counts in the chase, which can run across routes and back.
                if !state.step(&target) {
                    break 'walk chain_failure();
                }
                let chased = Question {
                    name: target.clone(),
                    qtype: question.qtype,
                    qclass: question.qclass,
                };
                match policy.route(&chased, dnssec_ok(request), deciding.clock) {
                    Route::Zone(next) => {
                        holder = next;
                        name = target;
                    }
                    Route::Forwarded(_) | Route::Stub(_) | Route::Upstream => {
                        // Boxed: a chase across routes is a cold arm, so its state stays out of the future of a plain
                        // query.
                        break 'walk Box::pin(self.chase_outside(
                            request,
                            Answer {
                                authoritative,
                                ..Answer::authoritative(answer)
                            },
                            target,
                            state,
                            policy,
                            deciding,
                            recursion,
                        ))
                        .await;
                    }
                }
            }
            // A chain longer than the budget, which a checked revision does not hold. SERVFAIL says
            // this server could not answer, which is true and is what an operator can act on.
            Answer::code(Rcode::SERVFAIL)
        };
        with_chain(ended, links, &name, question).with_hops_before(hops)
    }
}

/// What covers one name, from one walk of its suffixes ([`Policy::covering`]).
struct Covering<'p> {
    /// The zone of an operator of the longest apex.
    operator: Option<&'p zone::Zone>,
    /// The zone of this build of the longest apex, of those met before `operator`.
    built_in: Option<&'p zone::Zone>,
    /// The route of the name past the zones ([`Policy::elsewhere`]).
    elsewhere: Route<'p>,
}

impl<'p> Covering<'p> {
    /// The route of `name` by the order of the classes, where no rule of a DS question decides
    /// it ([`Policy::route`]).
    fn route(self, name: &Name<'_>) -> Route<'p> {
        // `resolver.arpa` answers from the built-in zone ahead of everything else. RFC 9462
        // section 6.1 asks a forwarder not to send it on, and section 6.4 asks for NODATA under
        // it. A `[[forward]]` for `arpa` covers it, and so does a zone of an operator's at `arpa`,
        // which answers NXDOMAIN for a name it does not hold. A zone at `resolver.arpa` itself is
        // refused.
        if zone::under_resolver_arpa(name)
            && let Some(zone) = self.built_in
        {
            return Route::Zone(zone);
        }
        if let Some(zone) = self.operator {
            return Route::Zone(zone);
        }
        // A stub or a forward beats a zone this build serves, as an operator's route does.
        if !matches!(self.elsewhere, Route::Upstream) {
            return self.elsewhere;
        }
        match self.built_in {
            Some(zone) => Route::Zone(zone),
            None => Route::Upstream,
        }
    }
}

/// The stub and the forward that a walk of the suffixes of a name met, each the first that its
/// index holds, so the longest.
///
/// For each, `None` is not met yet, and `Some(None)` is met with no route that the policy built.
/// Such a hit ends the search of its kind all the same, because the longest apex is the one that
/// decides. A kind that the walk does not read starts as met with no route.
struct Found<'p> {
    stub: Option<Option<&'p StubRoute>>,
    forward: Option<Option<(&'p tadoru_core::Forward, &'p Arc<Forwarder>)>>,
}

impl<'p> Found<'p> {
    /// A search of the forwards alone: the stubs start as met with no route, so none hides a
    /// forward above it.
    fn forwards_only() -> Self {
        Self {
            stub: Some(None),
            forward: None,
        }
    }

    /// A search of the stubs and the forwards together, for the longer of the two.
    fn stubs_and_forwards() -> Self {
        Self {
            stub: None,
            forward: None,
        }
    }

    /// Whether the route past the zones is known. A stub with its route wins at its suffix and
    /// below. A forward with its client wins where no stub was met before it, because a stub met
    /// after it is shorter. And the route is known where both kinds were met.
    fn decided(&self) -> bool {
        matches!(self.stub, Some(Some(_)))
            || matches!(self.forward, Some(Some(_)))
            || (self.stub.is_some() && self.forward.is_some())
    }

    /// One suffix, for each kind not met yet. The stub is read first, so a stub and a forward at
    /// one apex give the stub. The check of the revision refuses the two at one apex.
    fn probe(&mut self, policy: &'p Policy, suffix: LowercaseSuffix<'_>) {
        if self.stub.is_none() {
            self.stub = policy.stub_at(suffix);
        }
        if self.forward.is_none() {
            self.forward = policy.forward_at(suffix);
        }
    }

    /// Every suffix of `suffixes`, longest first, until the route is known.
    fn walk(&mut self, policy: &'p Policy, suffixes: Suffixes<'_>) {
        for suffix in suffixes {
            self.probe(policy, suffix);
            if self.decided() {
                break;
            }
        }
    }

    /// The route past the zones: the stub or the forward of the longest apex, and the ordinary
    /// route where neither has one. Both at once is a stub and a forward at one apex, where the
    /// stub wins.
    fn route(&self) -> Route<'p> {
        match (self.stub.flatten(), self.forward.flatten()) {
            (Some(stub), _) => Route::Stub(stub),
            (None, Some((_, forwarder))) => Route::Forwarded(forwarder),
            (None, None) => Route::Upstream,
        }
    }
}

/// Whether a delegation of a local zone answers with a referral. A client that asks for recursion and
/// gets it is given an answer instead.
fn refers(request: &Message<'_>, policy: &Policy, recursion: bool) -> bool {
    !(request.flags.recursion_desired() && recursion && policy.offers_recursion())
}

/// `answer` with the chain that the walk followed to `end`, for a question whose answer at the end
/// can hold a set of the chain again. Each record goes in one time. The first `links` records of
/// `answer` are the aliases.
fn with_chain<'a>(
    mut answer: Answer<'a>,
    links: usize,
    end: &Name<'_>,
    question: &Question<'_>,
) -> Answer<'a> {
    let qtype = question.qtype;
    let local = answer.source == query_log::Source::Local;
    let wanted = matches!(
        qtype,
        RecordType::ANY | RecordType::RRSIG | RecordType::DNAME
    );
    if !local || !wanted || *end == question.name || links > answer.records.len() {
        return answer;
    }
    let after = answer.records.split_off(links);
    for record in after {
        if !answer.records[..links].contains(&record) {
            answer.records.push(record);
        }
    }
    if qtype != RecordType::DNAME {
        let chain = WalkedChain::of(&answer.records[..links], end.clone().into_owned());
        answer.note = Some(Box::new(Note::Chain(chain)));
    }
    answer
}

/// The count of the routes that this thread read, which a test reads to hold a query to one route.
#[cfg(test)]
pub(crate) mod hooks {
    use std::cell::Cell;

    thread_local! {
        static ROUTES: Cell<usize> = const { Cell::new(0) };
    }

    /// One more route on this thread.
    pub(crate) fn count_route() {
        ROUTES.with(|routes| routes.set(routes.get() + 1));
    }

    /// The routes that this thread read so far.
    pub(crate) fn routes() -> usize {
        ROUTES.with(Cell::get)
    }
}
