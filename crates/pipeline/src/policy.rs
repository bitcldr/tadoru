//! Blocking and the policy of one generation: the groups, the verdict of a block and the
//! answer of a built-in name.

use crate::answer::Answer;
use crate::chase::{Cut, LeadsTo, MAX_CHAIN, chain_of};
use crate::forward::Forwarder;
use crate::route::{Route, StubRoute};
use crate::row::{chain_json, origin_of};
use crate::{DnsService, QueryContext, Settings, designation, flattened, identity, telemetry};
use dns_proto::{Class, Name, Question, RData, Rcode, Record, RecordType, Ttl, TxtData};
use metrics::counter;
use query_log::Source;
use resolver::{InFlight, RESOLUTION_TARGET};
use std::sync::Arc;
use std::time::Instant;
use tadoru_core::{Generation, Revision};

/// The walk of a server, by where it starts.
///
/// One value rather than two, because a server either recurses or forwards: its walk starts at the
/// root, or it serves the stub zones alone. Review found two fields that a caller could fill both.
#[derive(Debug, Clone)]
pub enum WalkBase {
    /// The walk from the root, where the server recurses.
    Root(resolver::Iteration),
    /// The walk that the stub zones are bound to where the server forwards, and so has no walk
    /// from the root. It has no root hints, and every
    /// walk made from it starts at the servers of a stub and never goes above its apex.
    Stubs(resolver::Iteration),
}

impl WalkBase {
    /// The walk itself.
    pub fn iteration(&self) -> &resolver::Iteration {
        match self {
            Self::Root(walk) | Self::Stubs(walk) => walk,
        }
    }
}

/// Every group of one revision, as a request reads them.
///
/// The default group is its own field rather than the first element of the vector. Every
/// revision has that group, and a `Groups` with an empty vector would make
/// [`GroupId::DEFAULT`](tadoru_core::GroupId::DEFAULT) name nothing. So the type carries
/// the invariant instead of a comment asking a builder to keep it.
///
/// A `default: GroupId` field beside the vector would always be zero, so it would say nothing the
/// constant does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Groups {
    pub(crate) default: Group,
    /// Every group the file declares past the default one, in the order the ids number
    /// them. Index zero here is group id one.
    rest: Vec<Group>,
}

impl Groups {
    /// The groups of one revision, the default one first.
    #[must_use]
    pub fn new(default: Group, rest: Vec<Group>) -> Self {
        Self { default, rest }
    }

    /// One group, or the default group for an id past the end of this list.
    ///
    /// No `Option`, because a query has to be answered. The id comes from the client table
    /// of the same revision, so the fallback is unreachable inside a published snapshot.
    #[must_use]
    pub fn at(&self, id: tadoru_core::GroupId) -> &Group {
        match id.index().checked_sub(1) {
            None => &self.default,
            Some(index) => self.rest.get(index).unwrap_or(&self.default),
        }
    }

    /// How many groups there are, the default one included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rest.len() + 1
    }

    /// Never true. It is here because a type with a `len` and no `is_empty` is a lint.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        false
    }
}

impl Default for Groups {
    /// The default group alone, blocking every baseline entry and no list.
    fn default() -> Self {
        Self::new(Group::default(), Vec::new())
    }
}

/// What one group blocks, as a request reads it.
///
/// The `config` half of this is `settings::clients::GroupConfig`, which holds the sources as
/// the file named them. Here they are keys into the refresh task's map, resolved where the
/// snapshot becomes settings: `sources = "all"` is every source of the revision, and a
/// source added tomorrow is a new revision that builds this again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// What the group is called, which is what a log row carries.
    pub name: tadoru_core::GroupName,
    /// The keys that find this group's compiled content, in the order the group named the
    /// sources. Two groups naming one list hold two keys that resolve to one set.
    pub sources: Vec<blocklist::SourceKey>,
    /// Whether anything is tested for this group at all.
    pub blocking: bool,
    /// The names this group blocks and allows of its own, above the baseline entries.
    pub entries: Arc<blocklist::Rules>,
    /// The pattern rules of this group, compiled: the allow half and the block half.
    ///
    /// Compiled while the revision was validated, because a compile can fail and a query cannot
    /// refuse a revision that is already current. Two groups whose rules
    /// are the same list hold the same two lists, and every group of the revision holds the one
    /// program.
    pub patterns: blocklist::GroupPatterns,
    /// What a blocked answer is for this group.
    ///
    /// Resolved, unlike the `Option` in `config`: the group's own three keys where it wrote
    /// them, and the `blocking.toml` answer where it did not. One file cannot read the
    /// other, and the binary reads both.
    pub blocked: tadoru_core::Blocked,
    /// Whether the names inside an answer are tested as well as the name asked for.
    ///
    /// Resolved the same way as `blocked`: the group's own key where it wrote one, and the
    /// `blocking.toml` answer where it did not. Per group rather than per server, because the
    /// setting changes what this server protects and what it refuses: a group that keeps its
    /// lists can still tolerate one vendor's alias behavior, and turning the group's blocking
    /// off instead would take every rule away from it. Review found
    /// the first version, which was one switch for everybody.
    pub cname_blocking: bool,
    /// Whether `use-application-dns.net` is answered NXDOMAIN for this group.
    ///
    /// Resolved the same way as `blocked`. On by default, because a resolver that filters names
    /// and lets Firefox switch to another resolver filters nothing after the next update.
    pub canary: bool,
    /// Whether the two Private Relay start-up names are answered NXDOMAIN for this group.
    ///
    /// Off by default, and resolved the same way. Private Relay is a feature people pay for, so
    /// the operator asks for this rather than finding it.
    pub private_relay_blocked: bool,
}

impl Default for Group {
    /// The `default` group as a file that declares nothing gives it.
    ///
    /// No sources, so a caller that builds `Settings` by hand blocks the entries it wrote
    /// and no list. The binary fills the real key list in from the revision.
    fn default() -> Self {
        Self {
            name: tadoru_core::GroupName::default_group(),
            sources: Vec::new(),
            blocking: true,
            entries: Arc::default(),
            patterns: blocklist::GroupPatterns::default(),
            blocked: tadoru_core::Blocked::default(),
            cname_blocking: true,
            canary: true,
            private_relay_blocked: false,
        }
    }
}

/// What a revision says about blocking, for every group.
///
/// The operator's own entries travel here, compiled, because they are configuration.
/// Which sources a query tests is not here: a group names those,
/// and [`Group`] carries the keys. The first version held one source
/// list beside the entries, which was the list of the one group there was.
///
/// What a blocked answer is is not here either, for the same reason. It was, and then a
/// group could write its own, so [`Group::blocked`] holds the resolved value and nothing
/// read the copy here. Found by review: one fact in two fields is one fact that can
/// disagree with itself. Whether the names inside an answer are tested went the same way, to
/// [`Group::cname_blocking`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocking {
    /// The setting `enabled` of `blocking.toml`: false turns blocking off for every client, as a
    /// revision. Blocking is in force where this is true and the switch in memory is on. Each path
    /// reads the two together, through `DnsService::blocking_off` or `blocking_off_at`, so no path
    /// reads one state alone.
    pub enabled: bool,
    /// How long a blocked answer lives.
    pub ttl: Ttl,
    /// Whether a TXT question about a blocked name answers with the list and the rule.
    pub report: bool,
    /// A client address or subnet no rule ever blocks.
    pub bypass: Vec<dns_proto::IpNet>,
    /// The operator's own block and allow entries. The allow entries beat every list, and the
    /// block entries beat every block list. An allow source and the allow rules of a source with
    /// global exceptions answer before them, in the first allow tier.
    ///
    /// The baseline tier: it applies to every group that tests anything, and a group's own
    /// entries are read before it. The word baseline rather than
    /// global, because a group allow entry cancels one of these.
    pub entries: Arc<blocklist::Rules>,
}

impl Default for Blocking {
    /// No entries and nobody bypassed, which is what a file that names nothing gives.
    ///
    /// Hand-written because a `Ttl` has no default: zero seconds is a lifetime somebody means, and
    /// deriving it would have made "nothing said" and "cache this for no time" the same value.
    fn default() -> Self {
        Self {
            enabled: true,
            ttl: BLOCKED_TTL,
            report: true,
            bypass: Vec::new(),
            entries: Arc::default(),
        }
    }
}

/// The settings of one revision, and what was built from them.
#[derive(Debug)]
pub(crate) struct Policy {
    /// Which revision this came from, so a reload can tell what changed. Revision 0
    /// before anything has been published.
    pub(crate) revision: Revision,
    pub(crate) settings: Settings,
    /// Where to send a question this server cannot answer itself.
    ///
    /// `None` means no recursion is offered, which is what the transports get
    /// until an upstream list is configured. Behind an `Arc` so every transport
    /// worker's clone shares one socket budget.
    pub(crate) forwarder: Option<Arc<Forwarder>>,
    /// Each `[[forward]]` with the client that spends its destinations, in the order the file wrote
    /// them.
    ///
    /// One client per suffix rather than one shared, because a `Forwarder` holds the health and the
    /// latency of its own destinations. A router that is slow must not make a public upstream look
    /// slow, and a shared value averages the two.
    ///
    /// The entry and its client are one value rather than two lists read by the same index. Review
    /// found the pair drifting apart without a sound: a missing client answered `None`, and the
    /// query then fell through to a route the operator did not ask for.
    pub(crate) by_suffix: Vec<(tadoru_core::Forward, Arc<Forwarder>)>,
    /// Each stub zone that is on, with the client that walks from its servers, in the order of
    /// `settings.stubs`. A reload keeps the store of a walk whose servers are the same.
    pub(crate) stubs: Vec<StubRoute>,
    /// What the cache keys entries under, from the settings that decide what an
    /// answer **is** rather than how it was fetched.
    ///
    /// The upstream list is one of those: two upstreams can answer one name
    /// differently, which is what split horizon means. An answer fetched from
    /// the old list is not an answer under the new one, so the key changes and
    /// the old entries stop being found. Everything else here is about timing
    /// and retries, and changing those does not make a stored answer wrong, so
    /// the key does not move and the cache survives.
    pub(crate) cache_generation: Generation,
    /// The questions being asked upstream right now, for this generation.
    ///
    /// Per generation rather than per server, so a waiter never receives an
    /// answer that a different upstream list produced. Review found that: with
    /// one map, a query under the new list could join a query in flight under
    /// the old one and be answered from the upstream the operator had just
    /// replaced.
    pub(crate) asking: Arc<InFlight<Arc<Answer<'static>>>>,
    /// What [`NamesKept`] watches: one token for each policy that [`DnsService::reload`] or a
    /// builder makes, and the same one for each policy that [`DnsService::reload_zones`] makes from
    /// it.
    pub(crate) names_epoch: Arc<()>,
}

impl Policy {
    /// The generation a fresh policy starts at.
    ///
    /// One rather than [`Generation::INITIAL`], which means "before any
    /// configuration was read".
    pub(crate) const FIRST_CACHE_GENERATION: Generation = Generation::new(1);

    /// The cache generation to use, given what is running.
    ///
    /// A counter, moved when the upstream list changes and left alone otherwise.
    /// Not a hash of the list: a hash is 64 bits of identity, and two lists that
    /// collided would share their cached answers, which is the one thing this
    /// exists to prevent. A counter cannot collide. Found by review, which also
    /// pointed out that the standard hasher promises nothing across releases.
    ///
    /// Turning the rebinding check on moves it too. An entry the cache took while the check was off
    /// is an answer the check now refuses, and a lookup reads the cache without reading the rule, so
    /// those entries have to be left behind. A change to `rebind_inside` moves it for the same
    /// reason: an address the setting now calls this network's own is an address the cache can be
    /// holding from before, under a name that reached it. Review found that one. `rebind_nat64` is in
    /// the same comparison, because it moves answers in both directions: a translated private
    /// address starts being refused, and a translated public one stops being refused where the
    /// prefix sits inside a range `rebind_inside` holds.
    ///
    /// `rebind_allow` does not move it, and the difference is which way the edit runs. While the
    /// check is on, no answer that points inside is stored at all, not even an allowed one. So a
    /// name that arrives in `rebind_allow` has nothing in the cache to hide, and an edit that only
    /// reorders the list flushes nothing. Review found the earlier rule threw the cache away for a
    /// reordered list. `rebind_inside` runs the other way, because it makes the check refuse more
    /// than it did. A prefix that leaves the setting widens what is served and needs no flush, and
    /// this reads the whole list rather than the direction, because one flush on a rare edit costs
    /// less than a rule that has to be right about which way it went. The whole map from suffix to
    /// destination is part of that identity, not only the ordinary list. Two destinations can
    /// answer one name differently, which is what a router answering for `home.lan` means, so an
    /// answer fetched under the old map is not an answer under the new one. A change to one entry
    /// therefore moves the generation and the answers cached under the old map stop being found,
    /// which is the property that the generation gives.
    pub(crate) fn cache_generation_after(running: &Self, settings: &Settings) -> Generation {
        // The settings an answer depends on are one value, `AnswerIdentity`, which a snapshot
        // carries as well, so the live rule and the snapshot read one list. Two rules
        // stay here, because the identity cannot hold them. A new store of zone cuts has forgotten
        // the cuts that stop a denial's reach, and it is known by its pointer alone. And turning
        // the rebinding check off moves nothing, because it stores nothing a server with it on
        // would refuse, while turning it on does.
        //
        // What the identity reads, and why each one, is the history of this function: the mode as
        // well as the upstreams, because a forwarded NXDOMAIN carries no proof and the recursive
        // mode lets a denial answer the names below it; the hints, another root; the minimisation
        // mode, because `strict` stores a denial `relaxed` would have tested first; the map of
        // `[[forward]]` entries and each one's `rebind_protection`; the bits of a client's address
        // that go out; and the lists that decide what the rebinding check refuses. Each was found
        // by review.
        let before = identity::AnswerIdentity::of(&running.settings);
        let after = identity::AnswerIdentity::of(settings);
        let store = |settings: &Settings| {
            settings
                .recurse()
                .map(|walk| Arc::as_ptr(walk.delegations()))
        };
        // A change of the stop of a secondary moves it too: the routes past the cuts of a copy
        // change with it, and nothing judged under one state may answer under the other.
        if after.answers_as(&before)
            && store(&running.settings) == store(settings)
            && !after.protection_arrived_after(&before)
            && !crate::stop::stops_moved(&running.settings.zones, &settings.zones)
        {
            return running.cache_generation;
        }
        Generation::new(running.cache_generation.value().wrapping_add(1))
    }

    /// Whether this record's own name is allowed to point at a private address.
    ///
    /// One question: is the route that covers this name the one that answered? `answering` is the
    /// suffix of the forward, or the apex of the stub, that the answer came from, and it is `Some`
    /// only where that route turned its protection off. So a match means the answer came from the
    /// route this very name would have been asked of, and that route is one an operator declared
    /// answers private addresses.
    ///
    /// Everything else follows. A name outside the suffix or the apex cannot match, so an answer
    /// from anywhere else carries no exemption. And [`Policy::elsewhere`] takes the longest apex
    /// between the forwards and the stubs, so a nested route keeps its own names: an unprotected
    /// parent for `home.lan` above a child for `secure.home.lan` does not cover a name under the
    /// child, whatever the child's own setting is, and a stub and a forward nest the same way.
    ///
    /// Two versions of this were wrong, and review found both. Reading the suffix alone exempted a
    /// name a protected child covered, and the cache kept a private address the child refuses. Adding
    /// "and the covering forward is unprotected" fixed that one and left another: an unprotected
    /// parent could still inject a cached address for an unprotected child's names, which is a second
    /// destination's business.
    pub(crate) fn exempts(&self, answering: Option<&Name<'_>>, name: &Name<'_>) -> bool {
        let Some(suffix) = answering else {
            return false;
        };
        // The route of the record's own name: the stub or the forward of the longest apex that
        // covers it. So a stub exempts the names under its apex, and a stub or a forward nested in
        // it keeps its own setting.
        match self.elsewhere(name) {
            Route::Stub(stub) => stub.apex == *suffix,
            Route::Forwarded(forwarder) => {
                forwarder.suffix.as_ref().is_some_and(|own| own == suffix)
            }
            Route::Zone(_) | Route::Upstream => false,
        }
    }

    /// Whether this server leads `name` into this network with no rebinding check on the way.
    ///
    /// The question an alias from outside has to be read against. A zone answer never reaches
    /// [`DnsService::rebound`], which runs on the upstream path alone, and neither does an answer
    /// from a `[[forward]]` whose `rebind_protection` is off. So an alias into either of those hands
    /// a client a private address that no rule here ever sees.
    ///
    /// It asks the three classes in the order [`Policy::route`] asks them: an operator's zone, then a
    /// forward, then a zone this build serves. That order is the point rather than a detail. A first
    /// version asked the zones first, and then an unprotected forward for `home.arpa` or for `test`
    /// was invisible behind the empty built-in zone at the same name, which is a bypass review found.
    ///
    /// A local alias is followed rather than assumed to lead in. A zone holding
    /// `away IN CNAME outside.example.com.` leads out, and refusing an alias at `away` would refuse a
    /// legitimate answer. The walk is bounded by [`zone::MAX_CHAIN`], and a chain longer than that
    /// counts as leading in, because this cannot say that it does not.
    ///
    /// `qtype` is the question's own type, so a name with a public address of the type asked for and a
    /// private one of the other type is not refused. The caller only asks about an address question at
    /// all.
    ///
    /// `flattened` holds the sets of the ANAME owners, whose addresses an owner answers with. `None`
    /// reads every ANAME owner as leading inside, which is how the targets of an owner are read.
    pub(crate) fn leads_into_this_network(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        (flattened, clock): (Option<&flattened::Flattened>, &crate::stop::Clock),
    ) -> bool {
        let mut at = name.clone().into_owned();
        for _ in 0..zone::MAX_CHAIN {
            match self.local_answer(&at, qtype, flattened, clock) {
                LeadsTo::Inside => return true,
                LeadsTo::Outside => return false,
                LeadsTo::Alias(target) => at = target,
                // An address record never names an endpoint, so this goes one level deep.
                LeadsTo::Endpoints(hosts) => {
                    return self.hosts_lead_inside(&hosts, (flattened, clock));
                }
            }
        }
        true
    }

    /// Whether the target of an ANAME leads into this network for `family`, read as the flattening
    /// task asks it: A or AAAA, so no other type walks from it, and with no map of sets.
    ///
    /// Each name of the walk is tested against the allow list as well. The task asks for each name
    /// a local alias leads it to, and an answer for a name in the allow list can carry an address
    /// of this network into the set. So a name in the list on the way leads inside here.
    fn target_leads_inside(
        &self,
        target: &Name<'_>,
        family: RecordType,
        clock: &crate::stop::Clock,
    ) -> bool {
        let mut at = target.clone().into_owned();
        for _ in 0..zone::MAX_CHAIN {
            if self.settings.rebinding.allows(&at) {
                return true;
            }
            match self.local_answer(&at, family, None, clock) {
                LeadsTo::Inside => return true,
                LeadsTo::Outside => return false,
                LeadsTo::Alias(next) => at = next,
                // An address question never meets an endpoint, which only SVCB and HTTPS give.
                LeadsTo::Endpoints(hosts) => return self.hosts_lead_inside(&hosts, (None, clock)),
            }
        }
        true
    }

    /// Whether the A or AAAA records of any of `hosts` lead into this network, as the endpoints of
    /// an SVCB or HTTPS record do.
    pub(crate) fn hosts_lead_inside(
        &self,
        hosts: &[Name<'_>],
        (flattened, clock): (Option<&flattened::Flattened>, &crate::stop::Clock),
    ) -> bool {
        hosts.iter().any(|host| {
            [RecordType::A, RecordType::AAAA]
                .into_iter()
                .any(|rtype| self.leads_into_this_network(host, rtype, (flattened, clock)))
        })
    }

    /// What this server's own data says about one name, for the rule above.
    ///
    /// A name at or below a cut is not data of the zone. A client that asks for it with recursion
    /// gets the answer of the route that a name of no zone takes, so the rule reads that
    /// route: a `[[forward]]` that covers the name, at, below or above the cut, decides as it does
    /// for any name it covers. With no forward, the query goes to the ordinary route, and the check
    /// of addresses reads its answer, so the name leads nowhere here.
    ///
    /// An ANAME owner leads where the addresses of its set lead, as a client that asks it gets them.
    fn local_answer(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        flattened: Option<&flattened::Flattened>,
        clock: &crate::stop::Clock,
    ) -> LeadsTo {
        // What one zone answers, with an ANAME owner read through its targets and its set. Each
        // class of zone reads it the same way, so neither rests on the other holding no ANAME.
        let read = |zone: &zone::Zone, found: zone::Found<'_>| match found {
            zone::Found::Flattened { owner, data } => {
                let rebinding = &self.settings.rebinding;
                // The targets of another owner are read with no map, and the zones refuse a target
                // that leads to an owner. An owner met there is a shape that changed, and refusing
                // is the safe answer. It also ends every walk at the first owner.
                let Some(flattened) = flattened else {
                    return LeadsTo::Inside;
                };
                // The targets come first. A set changes without a revision, and an answer that
                // read it is read again only as it leaves (`DnsService::guarded`), with the set of
                // that moment. A target that can lead inside makes the owner one that can, set or
                // no set, so the decision waits on no lookup of the flattening task.
                let families: &[RecordType] = match qtype {
                    RecordType::A => &[RecordType::A],
                    RecordType::AAAA => &[RecordType::AAAA],
                    _ => &[RecordType::A, RecordType::AAAA],
                };
                let targets_inside = zone.aname(owner).is_some_and(|aname| {
                    aname.targets().iter().any(|target| {
                        families
                            .iter()
                            .any(|family| self.target_leads_inside(target, *family, clock))
                    })
                });
                if targets_inside {
                    return LeadsTo::Inside;
                }
                // A set past its stale limit answers nothing, so it decides nothing either.
                let key = flattened::OwnerKey::new(zone.id().clone(), owner.clone());
                let now = Instant::now();
                let set = flattened.get(&key).filter(|set| now < set.stale_until());
                LeadsTo::of_set(set.as_deref(), &data, qtype, rebinding)
            }
            found => LeadsTo::of(found, &self.settings.rebinding),
        };
        // The built-in zone answers every name under `resolver.arpa`, ahead of a zone of an
        // operator's at `arpa`, as `route` reads it. So that zone decides nothing here. Review
        // found a stopped zone at `arpa` refusing an alias into `resolver.arpa`.
        if zone::under_resolver_arpa(name)
            && let Some(zone) = self.settings.zones.covering_in(name, zone::Origin::BuiltIn)
        {
            return read(zone, zone.look_up(name, qtype));
        }
        if let Some(zone) = self
            .settings
            .zones
            .covering_in(name, zone::Origin::Operator)
        {
            // A stopped zone answers SERVFAIL, and its files can lack a record an update added.
            // What it holds is not known, and refusing is the safe answer. A copy past its deadline
            // reads the same, at the clock of the work.
            if crate::stop::stopped(zone, clock) {
                return LeadsTo::Inside;
            }
            return match zone.look_up(name, qtype) {
                zone::Found::Referral(_) => self.route_leads(name).unwrap_or(LeadsTo::Outside),
                found => read(zone, found),
            };
        }
        // A forward beats a zone this build serves, which is what `route` does. An operator who sends
        // `home.arpa` to their router has a router answering it, and the empty zone behind that
        // forward answers nobody.
        if let Some(leads) = self.route_leads(name) {
            return leads;
        }
        if let Some(zone) = self.settings.zones.covering_in(name, zone::Origin::BuiltIn) {
            return read(zone, zone.look_up(name, qtype));
        }
        LeadsTo::Outside
    }
}

/// What a blocked answer tells the query log.
///
/// The kind of rule, the list and the rule, and nothing about the group. Whoever asks gets the
/// answer, so a group name in it tells a device in the house which policy the house put it under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Blocked {
    /// Which kind of rule matched, which is the `block_origin` column.
    /// Not an `Option` here: every rule that answers came from
    /// somewhere, and the column is empty only for a query nothing blocked.
    pub(crate) origin: query_log::BlockOrigin,
    /// The source that holds the rule, or `None` for the operator's own entry.
    pub(crate) list: Option<String>,
    /// The rule as this server compiled it, which is `name` or `*.name`. `None` where names are
    /// not stored: a rule is a name, and the list and the group are not. Suppressing all three
    /// took away two columns that carry no name. Found by review.
    pub(crate) rule: Option<String>,
    /// The name in the answer's alias chain that matched, which is the `block_name` column.
    ///
    /// `None` for a block on the name asked for, which is how a row says which of the two tests
    /// fired. It is a name, so it follows `store_names`.
    pub(crate) name: Option<String>,
    /// The whole chain as JSON, the question's name first, which is the `chain` column.
    ///
    /// `None` where the answer held no alias. It is a list of names, so it follows `store_names`.
    pub(crate) chain: Option<String>,
}

/// One record of a blocked answer, with the short lifetime a blocked answer has.
///
/// Two seconds, which is what a common blocker uses and for the same reason: an operator adds an allow
/// entry, and a client holding a five minute answer keeps failing for five minutes. The cost is
/// one query per client per two seconds for a name that stays blocked, and a blocked answer is
/// built from memory.
pub(crate) fn blocked_record<'a>(
    question: &Question<'a>,
    rdata: RData<'a>,
    ttl: Ttl,
) -> Record<'a> {
    Record {
        name: question.name.clone(),
        class: Class::IN,
        ttl,
        rdata,
    }
}

/// Counts one blocked answer, labelled by whose rule it was.
///
/// One function for both answer paths, so the group label is decided once. A rule of the
/// operator's own belongs to no list, so it counts under its own label rather than an empty one,
/// and a built-in answer counts under a bracketed label that no source id can spell
/// (`blocklist::telemetry`).
///
/// The group label follows `store_clients`, the same as the log column: a counter per group is
/// behavior per machine where a group holds one machine. Found by review,
/// twice. The second time was on the copy of this that `built_in_answer` held, which a
/// later privacy change could have missed.
fn count_blocked(source: &str, group: &Group, policy: &Policy) {
    counter!(
        blocklist::telemetry::BLOCKED,
        "group" => match policy.settings.privacy.store_clients {
            true => group.name.as_str().to_owned(),
            false => String::from(blocklist::telemetry::HIDDEN_GROUP),
        },
        "source" => source.to_owned(),
    )
    .increment(1);
}

/// What a group's rules say about one name.
///
/// The name-by-name half of the order of the client groups, which the two tests of one request
/// share: the question, before the lookup, and every target of the answer's alias chain afterward.
/// One function for both, because a rule about a name means the same thing wherever the name came
/// from.
///
/// The guards that answer without testing anything are not here. The switch, the bypass list and
/// a group that tests nothing are about the client rather than the name, so they run once per
/// request in [`DnsService::blocked`].
///
/// Allowed and unlisted are one answer for the query path, which calls [`Judged::blocked`]: the
/// question goes on either way, and a target of a chain is walked past either way, because an
/// allow rule exempts the name it is about and nothing else. [`Judged`] keeps the allow rule
/// for a caller that wants to show it.
///
/// One read of the compiled sets and one key, whatever the answer. The key is built once and
/// passed to every set, so a server with five sources reverses the name once.
pub(crate) fn judged<'h>(
    name: &Name<'_>,
    qtype: RecordType,
    group: &'h Group,
    blocking: &'h Blocking,
    held: &'h blocklist::Sources,
) -> Judged<'h> {
    // The labels of the name, lower-cased as the key is built. A name this cannot key is a name
    // no rule can be about.
    let Some(key) = blocklist::Key::new(name.labels()) else {
        return Judged::Unlisted;
    };
    // The sets this group asked for, in the order it named them, looked up by the key that
    // carries the fingerprint. A set compiled under other settings answers to another key, so
    // this finds nothing rather than the wrong thing.
    //
    // An iterator rather than a collected `Vec`: this runs on every query, and the allocation
    // bought nothing. Found by review.
    let named = group
        .sources
        .iter()
        .filter_map(|key| held.get(key))
        .map(std::sync::Arc::as_ref);
    // The group's own entries, then the baseline entries, then the group's sources. The narrow
    // tier first is what lets a group allow a name the baseline blocks.
    //
    // Each tier says what a hit from it is called, because a `Rules` is four sets with no name of
    // its own. That word is the `block_origin` column.
    let by_name = blocklist::decide(
        &[
            (blocklist::Origin::Group, &group.entries),
            (blocklist::Origin::Baseline, &blocking.entries),
        ],
        named,
        &key,
    );
    // An allow rule of a name answers, and no pattern runs. A block rule of a name is held
    // rather than answered, because the allow half is not finished: an allow pattern is the last
    // chance to cancel it.
    let found = match by_name {
        blocklist::Decision::Allowed(matched) => return Judged::Allowed(Hit::Name(matched)),
        blocklist::Decision::Blocked(matched) => Some(Hit::Name(matched)),
        blocklist::Decision::Unlisted => None,
    };

    // The text the patterns read, built once for both halves and only where a half will read it.
    // It allocates and it escapes, so a group with no pattern pays nothing, and neither does a
    // name a list already blocked in a group whose allow half is empty
    // (`blocklist::escaped_text_of`). Review asked for the second case.
    let reads_text = !group.patterns.allow().is_empty()
        || (found.is_none() && !group.patterns.block().is_empty());
    // One search, which both halves read. The revision compiles every pattern into one program,
    // so a second search for the second half would be the same work twice. The answer
    // carries the group it came from, so neither half reads it against the rules of another group.
    let searched = reads_text.then(|| group.patterns.search(&key.escaped_text()));
    // The end of the allow half: after the group's entries, the baseline entries and the global
    // exceptions of the group's sources, which `decide` read above.
    if let Some(rule) = searched.as_ref().and_then(|search| search.allow(qtype)) {
        return Judged::Allowed(Hit::Pattern(rule));
    }
    // Then the end of the block half. A name a list blocked keeps that rule, because the block
    // patterns cannot beat a block that already answered.
    match found.or_else(|| {
        searched
            .as_ref()
            .and_then(|search| search.block(qtype))
            .map(Hit::Pattern)
    }) {
        Some(hit) => Judged::Blocked(hit),
        None => Judged::Unlisted,
    }
}

/// Whether this group holds a block rule that can answer a query of this type.
///
/// Four things can hold one, and the block patterns are in the list because a group can hold
/// patterns and nothing else. A fast path that forgot them would answer without testing them.
///
/// Every one of the four is counted rather than tested for emptiness, which review asked for. A
/// container can be full of rules that block nothing:
///
/// - Entries that are all allow rules. An allow rule answers only where a block rule found the
///   name first, so a tier of them alone blocks nothing.
/// - A source the group names that the map does not hold. A list that never fetched, or one whose
///   compiled set answers to another key, is a source no query can read.
/// - A source whose compiled set holds allow rules only, which a list of exceptions is.
/// - Block patterns that are all about another query type. A rule with a `qtype` is about that type
///   and no other.
///
/// The allow patterns are not in the list, for the reason the allow entries are counted out of it:
/// a group whose only rules are allow rules answers what an allow rule answers, so matching them
/// costs a pattern run per query and changes no answer.
///
/// Both tests of a request read this. The second one has to: a group that blocks nothing must
/// refuse nothing either, whatever shape an answer arrives in. Review
/// found the second case, after the first was written as a fast path here.
/// The answer without the extra additional records whose owner a rule of `group` blocks for their
/// type. The address of a blocked host would otherwise reach the client beside an answer that
/// names it, which the first test never read. The required records of a referral stay, because a
/// resolver cannot follow the referral without them. Found by review.
pub(crate) fn without_blocked_additionals<'a>(
    mut answer: Answer<'a>,
    group: &Group,
    policy: &Policy,
    held: &blocklist::Sources,
) -> Answer<'a> {
    let blocking = &policy.settings.blocking;
    if answer.additionals.len() <= answer.required {
        return answer;
    }
    let extra = answer.additionals.split_off(answer.required);
    answer
        .additionals
        .extend(extra.into_iter().filter(|record| {
            // A signature goes where the set that it covers goes.
            let rtype = match &record.rdata {
                RData::Rrsig(signature) => signature.type_covered(),
                _ => record.record_type(),
            };
            tests_nothing(group, blocking, held, rtype)
                || judged(&record.name, rtype, group, blocking, held)
                    .blocked()
                    .is_none()
        }));
    answer
}

pub(crate) fn tests_nothing(
    group: &Group,
    blocking: &Blocking,
    held: &blocklist::Sources,
    qtype: RecordType,
) -> bool {
    group.entries.block_rules() == 0
        && blocking.entries.block_rules() == 0
        && !group
            .sources
            .iter()
            .any(|key| held.get(key).is_some_and(|set| set.rules.block_rules() > 0))
        && !group.patterns.block().any_applies(qtype)
}

/// The names this server answers about itself rather than from a list.
///
/// Two answers that keep a client asking this server rather than somebody else's. Neither is a
/// list entry: they are not a list an operator curates, and a list entry for them is one an update
/// removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BuiltIn {
    /// Mozilla's canary domain, answered NXDOMAIN so Firefox keeps the resolver it was given.
    Canary,
    /// A Private Relay start-up name, answered NXDOMAIN where an operator asked for that.
    PrivateRelay,
}

impl BuiltIn {
    /// Which kind of answer this is, which is the `block_origin` column.
    pub(crate) const fn origin(self) -> query_log::BlockOrigin {
        match self {
            Self::Canary => query_log::BlockOrigin::Canary,
            Self::PrivateRelay => query_log::BlockOrigin::PrivateRelay,
        }
    }

    /// The `source` label of the blocked counter for this answer.
    ///
    /// Its own word rather than the label of the operator's own entries, because an operator
    /// watching the counter wants to know that the canary is what answers. The brackets keep it
    /// apart from a source id, the same as `blocklist::telemetry::OWN_ENTRIES`.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Canary => "(canary)",
            Self::PrivateRelay => "(private-relay)",
        }
    }

    /// The extra text of the Extended DNS Error on this answer, where `block_report` is on. It
    /// names the origin with the words the query log uses.
    const fn report(self) -> &'static str {
        match self {
            Self::Canary => "blocked by tadoru: canary",
            Self::PrivateRelay => "blocked by tadoru: private-relay",
        }
    }
}

/// Which built-in answer covers this name, if any.
///
/// The group carries both settings, resolved, so this reads no other file. A group with `canary`
/// off reads the canary as an ordinary name, which is the only way to turn either answer off.
///
/// The names are compiled in as wire bytes and parsed where they are compared, which allocates
/// nothing: `Name::parse` borrows the slice it reads, and `Name` compares case-insensitively. A
/// `blocklist::Key` for each name is the other choice. A key exists to binary-search a compiled
/// set, and there is no set here, so three name comparisons are the cheaper shape and the one the
/// local zone already uses.
pub(crate) fn built_in(name: &Name<'_>, group: &Group) -> Option<BuiltIn> {
    /// `use-application-dns.net`, which Firefox asks for before it turns on its own resolver.
    const CANARY: &[u8] = b"\x13use-application-dns\x03net\x00";
    /// The two names a device starts Private Relay through, which Apple documents.
    const RELAY: [&[u8]; 2] = [
        b"\x04mask\x06icloud\x03com\x00",
        b"\x07mask-h2\x06icloud\x03com\x00",
    ];
    let is = |wire: &[u8]| Name::parse(wire, 0).is_ok_and(|(held, _)| &held == name);
    if group.canary && is(CANARY) {
        return Some(BuiltIn::Canary);
    }
    if group.private_relay_blocked && RELAY.iter().any(|wire| is(wire)) {
        return Some(BuiltIn::PrivateRelay);
    }
    None
}

/// Which rule decided a name: a name in a sorted set, or a pattern. It is a blocking rule or an
/// allow rule; the `block_*` column methods below are read for a blocking hit.
///
/// One type for the two kinds, because everything after the decision is the same work: the
/// counter, the log row, the report string and the answer to send. Two kinds handled apart would
/// be two copies of all four, and a fix applied to one of them.
///
/// `blocklist::Matched` cannot carry a pattern. Its rule is an encoded name, and its `Origin`
/// names the three tiers of sorted sets, while a pattern belongs to the revision rather than to a
/// tier.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Hit<'a> {
    /// A name rule, from a source, the baseline entries or the group's entries.
    Name(blocklist::Matched<'a>),
    /// A `[[regex]]` rule of this revision.
    Pattern(&'a blocklist::RegexRule),
}

/// What a group's rules say about one name: the rule that blocks it, the allow rule that lets it
/// through, or nothing.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Judged<'a> {
    /// A block rule answered, and no allow rule cancelled it.
    Blocked(Hit<'a>),
    /// An allow rule answered, so the query is answered normally. The search reads the rule.
    Allowed(Hit<'a>),
    /// No rule is about this name.
    Unlisted,
}

impl<'a> Judged<'a> {
    /// The blocking rule, which is all the query path reads.
    pub(crate) const fn blocked(self) -> Option<Hit<'a>> {
        match self {
            Self::Blocked(hit) => Some(hit),
            Self::Allowed(_) | Self::Unlisted => None,
        }
    }
}

impl Hit<'_> {
    /// The kind of rule, which is the `block_origin` column.
    pub(crate) const fn origin(&self) -> query_log::BlockOrigin {
        match self {
            Self::Name(matched) => origin_of(matched.origin),
            Self::Pattern(_) => query_log::BlockOrigin::Regex,
        }
    }

    /// The source that holds the rule, which is the `block_list` column.
    ///
    /// `None` for a rule of the operator's own, of either kind. A pattern belongs to a revision
    /// rather than to a published list, so nothing goes in the column.
    pub(crate) fn list(&self) -> Option<&str> {
        match self {
            Self::Name(matched) => matched.origin.list().map(blocklist::SourceId::as_str),
            Self::Pattern(_) => None,
        }
    }

    /// The rule as an operator reads it: a name, `*.name`, or the pattern as it was written.
    ///
    /// It is the `block_rule` column, and `store_names` clears it for both kinds. A pattern is
    /// often a name with a character escaped, so a server told not to store a name must not store
    /// the pattern either.
    pub(crate) fn rule(&self) -> String {
        match self {
            Self::Name(matched) => matched.rule(),
            Self::Pattern(rule) => rule.pattern.clone(),
        }
    }

    /// What holds the rule, for the counter's `source` label and for the TXT report.
    ///
    /// A source id where a list matched, and a bracketed word for a rule of the operator's own.
    /// Two words rather than one, because a pattern is not an entry and an operator watching the
    /// counter wants to know which of their own rules does the blocking
    /// (`blocklist::telemetry`).
    pub(crate) fn held_by(&self) -> &str {
        match self {
            Self::Name(_) => self.list().unwrap_or(blocklist::telemetry::OWN_ENTRIES),
            Self::Pattern(_) => blocklist::telemetry::OWN_PATTERNS,
        }
    }

    /// What a blocked answer is for this rule, given the group's answer.
    ///
    /// A pattern rule can carry a `mode` of its own, and it wins where it is written. A name rule
    /// cannot, so the group's answer is what it gets.
    pub(crate) fn answer(&self, group: tadoru_core::Blocked) -> tadoru_core::Blocked {
        match self {
            Self::Name(_) => group,
            Self::Pattern(rule) => rule.mode.unwrap_or(group),
        }
    }
}

/// The query log column holds the longest pattern a revision can carry, whole.
///
/// Two crates own the two numbers, and `state` cannot read `blocklist`, so this is the check in
/// the crate that reads both. It fails the build rather than a test, because a pattern the column
/// cuts is a row that names a rule nobody wrote. Cutting at the row limit made two patterns with
/// the same first 512 bytes one row that names neither, which review found.
const _: () = assert!(blocklist::pattern::MAX_PATTERN_BYTES <= query_log::MAX_RULE_TEXT);

/// The string a TXT question about a blocked name answers with.
///
/// One RFC 1035 section 3.3.14 character string, 255 octets at most. A source id is 40 bytes at
/// most and a rule is a name, so an ordinary answer fits with room. A rule too long for it is
/// cut, and the string ends `...`, so nobody reads a cut rule as the whole one. A pattern is up
/// to 1024 bytes, so a long one is cut the same way. The report is never split into a second
/// string, because a client reading the first string alone reads half a sentence.
pub(crate) fn report_of(hit: &Hit<'_>) -> String {
    const MAX_OCTETS: usize = 255;
    let mut text = format!(
        "blocked by tadoru: list {}, rule {}",
        hit.held_by(),
        hit.rule()
    );
    if text.len() > MAX_OCTETS {
        let mut end = MAX_OCTETS - 3;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("...");
    }
    text
}

/// What a blocked answer tells the client about the rule that blocked it.
///
/// Two facts, because each one decides a different part. `block_report` decides whether a TXT
/// question reads the report and whether the Extended DNS Error carries it as its text. The OPT
/// record of the query decides whether a code goes out at all, because the code travels in the OPT
/// record of the response and a query with none gets none. The code and its text are built only
/// where one goes out, because a blocked answer comes from memory.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Report {
    /// `block_report` is on.
    pub(crate) on: bool,
    /// The query carries an OPT record.
    pub(crate) option: bool,
}

/// The TXT record a blocked name answers with, where the report is on, and the report it holds.
///
/// The report comes back as well, because the Extended DNS Error of the answer carries the same
/// sentence, and building it once is the cheaper way.
///
/// `report_of` keeps the text to 255 octets, so its length fits the one length octet and the record
/// is always made. A record that could not be made is left out rather than ending the query.
pub(crate) fn report_record<'a>(
    question: &Question<'a>,
    hit: &Hit<'_>,
    ttl: Ttl,
) -> (Option<Record<'a>>, String) {
    let text = report_of(hit);
    let record = u8::try_from(text.len()).ok().and_then(|len| {
        let mut bytes = Vec::with_capacity(text.len() + 1);
        bytes.push(len);
        bytes.extend_from_slice(text.as_bytes());
        let txt = TxtData::new(&bytes)?.into_owned();
        Some(blocked_record(question, RData::Txt(txt), ttl))
    });
    (record, text)
}

/// How long a blocked answer lives where nothing says otherwise.
///
/// The same number `settings::blocking::ANSWER_TTL_SECONDS` is, for a caller that builds an answer
/// without a configuration: the tests here, and `Settings::default`.
pub const BLOCKED_TTL: Ttl = match Ttl::new(2) {
    Some(ttl) => ttl,
    None => Ttl::ZERO,
};

impl DnsService {
    /// Whether blocking is off for a query: the setting `enabled` of this revision is false, or
    /// the switch says off. The four paths of a query call this, with the blocking settings of
    /// the policy that the query reads, so no path reads one state alone.
    ///
    /// The switch is read whatever the setting says, so a timed disable that ended is written
    /// back to `On`, with its line, at the first query after its deadline, as it is with the
    /// setting true. The switch keeps its own state, and the setting does not hold it off.
    pub(crate) fn blocking_off(&self, blocking: &Blocking) -> bool {
        let off = self.switch_off(blocking);
        off || !blocking.enabled
    }

    /// [`DnsService::blocking_off`] at `now`, which writes nothing: the switch is read with
    /// `Switch::is_off(now)` and not with `switch_off`, which writes an ended timed disable back.
    /// The search calls this, because a search writes nothing.
    pub(crate) fn blocking_off_at(&self, blocking: &Blocking, now: Instant) -> bool {
        !blocking.enabled || self.inner.switch.load().is_off(now)
    }

    /// Whether the switch is off right now.
    ///
    /// Nothing owns a timer: a timed disable expires by being
    /// read, and this is the read. Past its deadline, the first call to notice writes it back
    /// to `On` and logs the line that says the switch is back on. Every later call finds `On`
    /// already there and says nothing, because the swap failed on a pointer that had moved.
    ///
    /// The line names the switch, and where the setting `enabled` of `blocking` is false, it says
    /// that the setting keeps blocking off, so nobody reads it as blocking in force.
    ///
    /// The gauge is not written here. `report_switch` in the binary samples it on its own clock,
    /// the same as the cache and blocklist gauges, because the switch changes while no query
    /// arrives: a disable on a quiet server left the gauge reading 0 until traffic came. Found
    /// by review.
    fn switch_off(&self, blocking: &Blocking) -> bool {
        let current = self.inner.switch.load();
        let off = current.is_off(std::time::Instant::now());
        if !off && matches!(**current, tadoru_core::Switch::OffUntil(_)) {
            let previous = self
                .inner
                .switch
                .compare_and_swap(&current, Arc::new(tadoru_core::Switch::On));
            if Arc::ptr_eq(&previous, &current) {
                match blocking.enabled {
                    true => tracing::info!("the switch is on again: the timed disable ended"),
                    false => tracing::info!(
                        "the switch is on again: the timed disable ended, and the setting \
                         enabled = false of blocking.toml keeps blocking off"
                    ),
                }
            }
        }
        off
    }

    /// What the blocklists say about this question, where they say anything.
    ///
    /// `None` for a client in `bypass`, answered as though no rule matched, the smallest form of
    /// the client model. Checked before either set is read, and before the fast path for a file
    /// that names neither: a bypassed client reads `bypassed` in the query log whether or not
    /// anything else is configured.
    ///
    /// The second value is why `blocked` is empty, when it is, for the query log row: a
    /// client the policy never ran for, or simply one no rule matched.
    ///
    /// One read of the compiled sets and one key, whatever the answer. The key is built once
    /// and passed to every set, so a server with five sources reverses the name once.
    ///
    /// Steps 2 to 5 of the order of the client groups. Step 1 is the setting `enabled` and the
    /// switch, which `decide` reads before this through `blocking_off`: an operator who turned
    /// blocking off means off for everybody, group by group included.
    ///
    /// The pattern rules are the last step of each half, after the sorted sets, because a binary
    /// search over a buffer is cheaper than a pattern match. They run here rather than inside
    /// `blocklist::decide`, which that function's comment expected. `decide` takes a key and knows
    /// nothing of the text a pattern reads or of the query type, and the answer is the same either
    /// way: an allow beats a block wherever the two are found, so asking the allow patterns after
    /// `decide` returns a block gives the order that the groups need.
    pub(crate) fn blocked<'a>(
        &self,
        question: &Question<'a>,
        client: std::net::IpAddr,
        group: &Group,
        policy: &Arc<Policy>,
        held: &blocklist::Sources,
        option: bool,
    ) -> (Option<Answer<'a>>, query_log::PolicyState) {
        let blocking = &policy.settings.blocking;
        // Bypass first, whatever else the file names: a client in it reads `bypassed` even
        // where no source or entry is configured either, and the list stays short enough
        // that scanning it costs nothing worth saving for that
        // case. Found by review, which is why the order is written down.
        if blocking.bypass.iter().any(|net| net.contains(client)) {
            return (None, query_log::PolicyState::Bypassed);
        }
        // Then the group, which is the third way to answer without testing anything. Its own
        // value in the log rather than `bypassed`: an operator who turned this group off
        // edits `clients.toml`, and one who wrote the bypass list edits `blocking.toml`.
        if !group.blocking {
            return (None, query_log::PolicyState::GroupOff);
        }
        // Then the two built-in answers, ahead of the lists and the entries. An allow entry must
        // not answer the canary normally, because such an entry is a rule about advertising and
        // this answer is about which resolver a browser uses. They
        // sit after the three checks above rather than before, because each of those three is the
        // operator saying "stop filtering", and a server that filters nothing has no business
        // telling Firefox that it does. Review found the first draft, which ran them ahead
        // of the switch and so left `tadoru blocking disable` unable to bring Private Relay
        // back. Only `canary` and `private_relay` turn these off, and `built_in` reads both from
        // the group.
        if let Some(kind) = built_in(&question.name, group) {
            return (
                Some(self.built_in_answer(kind, group, policy, option)),
                query_log::PolicyState::Applied,
            );
        }
        // Nothing configured for this group that can block a query of this type, so there is
        // nothing to test.
        if tests_nothing(group, blocking, held, question.qtype) {
            return (None, query_log::PolicyState::Applied);
        }

        match judged(&question.name, question.qtype, group, blocking, held).blocked() {
            Some(hit) => (
                Some(self.blocked_answer(question, &hit, group, policy, option)),
                query_log::PolicyState::Applied,
            ),
            // Allowed by a rule and unlisted are the same answer here: the query goes on the
            // way it would have without any list.
            None => (None, query_log::PolicyState::Applied),
        }
    }

    /// The answer at `_dns.resolver.arpa` that names the encrypted endpoints of this node, or
    /// `None` where the built-in zone answers NODATA instead.
    ///
    /// Five conditions, beside the recursion gate that the caller already passed:
    ///
    /// 1. The question is `_dns.resolver.arpa` of type SVCB, in class IN, which the caller holds.
    /// 2. The settings hold a designation with a set for the address the query arrived on.
    /// 3. The client is inside `encrypted_allow_recursion`. A client that the encrypted listeners
    ///    refuse loses its DNS after it follows the records.
    /// 4. The blocking test lets the TargetName through for this client, for type A and for type
    ///    AAAA. The client looks up both later (RFC 9460 section 7.3), and that lookup meets the
    ///    test before the zone does, so a group that blocks either type would get no listener
    ///    address. The test runs per query, so a blocklist refresh reaches the next answer. The
    ///    setting, the switch and the bypass subnets apply as for any other question.
    /// 5. The zone of the TargetName is not stopped at `clock`, the clock of the query. The build
    ///    took the address of the name as a copy serves it, and the lookup of the client would get
    ///    SERVFAIL from a copy past its deadline. So the answer moves with the deadline cell, with
    ///    no build.
    ///
    /// Two kinds of record then drop for one client, read by the address it is answered for. A
    /// client in `http_trust` loses the DoH records, because the DoH listener wants a client header
    /// from it, and a standard DoH client sends none. A client in `proxy_protocol_from` loses every
    /// record, because every listener wants a PROXY header from it. A set with no record left is
    /// NODATA.
    pub(crate) fn designated<'a>(
        &self,
        question: &Question<'_>,
        ctx: &QueryContext,
        policy: &Arc<Policy>,
        group: &Group,
        held: &blocklist::Sources,
        clock: &crate::stop::Clock,
    ) -> Option<Answer<'a>> {
        if question.qtype != RecordType::SVCB
            || Name::from_text("_dns.resolver.arpa")? != question.name
        {
            return None;
        }
        let settings = &policy.settings;
        let set = settings
            .designation
            .as_ref()?
            .for_address(ctx.arrived_on().ip())?;
        let client = ctx.client_ip();
        if !settings.encrypted_recursion.allows(client) {
            return None;
        }
        // No certificate serves yet, so a client that moved would fail its handshake.
        if settings
            .certificate_serves
            .as_ref()
            .is_some_and(|serves| !serves.load(std::sync::atomic::Ordering::Acquire))
        {
            return None;
        }
        let target = &set.additional().name;
        let zone = settings.zones.covering(target);
        if zone.is_some_and(|zone| crate::stop::stopped(zone, clock)) {
            return None;
        }
        if !self.blocking_off(&settings.blocking) {
            for qtype in [RecordType::A, RecordType::AAAA] {
                let lookup = Question {
                    name: target.clone(),
                    qtype,
                    qclass: Class::IN,
                };
                if self
                    .blocked(&lookup, client, group, policy, held, false)
                    .0
                    .is_some()
                {
                    return None;
                }
            }
        }
        let listed =
            |ranges: &[dns_proto::IpNet]| ranges.iter().any(|range| range.contains(client));
        if listed(&settings.proxy_protocol_from) {
            return None;
        }
        let without_doh = settings.http_trust.allows(client);
        let records: Vec<Record<'a>> = set
            .records()
            .iter()
            .filter(|(endpoint, _)| !(without_doh && *endpoint == designation::Endpoint::Doh))
            .map(|(_, record)| record.clone())
            .collect();
        if records.is_empty() {
            return None;
        }
        counter!(telemetry::DESIGNATION_ANSWERS, "transport" => ctx.transport().label())
            .increment(1);
        let mut answer = Answer::code(Rcode::NOERROR);
        answer.records = records;
        answer.additionals = vec![set.additional().clone()];
        // This server serves `resolver.arpa` as a local zone, so the claim is true.
        answer.authoritative = true;
        Some(answer)
    }

    /// The second blocking test: the names inside the answer rather than the name in the question.
    ///
    /// A query for `metrics.example.com` can come back as an alias chain that ends at a tracker on
    /// a list, and the name the client asked for is on no list at all. So the chain is walked and
    /// every target goes through the same decision the question went through.
    ///
    /// It runs where the first test found nothing, on the answer the cache or the resolver
    /// produced, and before that answer is written to the client. The caller holds it to that:
    /// this runs inside the arm that resolved an answer, so a query the first test answered never
    /// reaches here.
    ///
    /// The decision is not cached and the answer is. So a cached cloaked answer is tested again on
    /// every request, which buys one cache for every group and a policy change that takes effect
    /// on the next query rather than at the next expiry.
    ///
    /// An answer with no CNAME leaves here having allocated nothing. That is nearly every answer.
    pub(crate) fn cloaked<'a>(
        &self,
        question: &Question<'a>,
        answer: Answer<'a>,
        group: &Group,
        policy: &Policy,
        held: &blocklist::Sources,
        option: bool,
    ) -> Answer<'a> {
        let blocking = &policy.settings.blocking;
        if !group.cname_blocking {
            return answer;
        }
        // The chase out of a local zone tested this chain before its query left, and the answer is
        // its block (`DnsService::chase_outside`). Testing it again blocks the same target twice.
        if answer.chain_judged {
            return answer;
        }
        // A query for the alias itself is answered with the alias, and the chain it starts is not
        // followed (RFC 1034 section 4.3.2). `resolver::assemble` reads the same rule. So the
        // answer to such a query is data rather than a chain, and walking it would replace a valid
        // CNAME answer with a block that no rule about the name asked for exists. Found by review.
        if question.qtype == RecordType::CNAME {
            return answer;
        }
        // A group with no rule that can block cannot block a target either, and the refusal below
        // must not happen where no rule exists to hide from. A fresh install blocks nothing, and
        // it has to answer a long chain rather than refuse it. Found by review.
        if tests_nothing(group, blocking, held, question.qtype) {
            return answer;
        }
        // A failure carries no chain worth reading. The records of a SERVFAIL or a REFUSED are
        // whatever the upstream sent with its failure, and the resolver recorded that failure
        // before this runs: a block built from them answers one query with a block and the next
        // from the cached failure. An NXDOMAIN needs no block either, because the last name of
        // its chain resolves for nobody. Found by review.
        if answer.rcode != Rcode::NOERROR {
            return answer;
        }
        let chain = chain_of(question, &answer.records);
        if chain.targets.is_empty() && chain.stop == Cut::Ended {
            return answer;
        }

        for target in &chain.targets {
            // An allow rule exempts the name it is about and nothing else, so a target it
            // exempts is a target this walks past rather than a chain it clears. A publisher who
            // owns one allowed name would otherwise carry any tracker behind it.
            let Some(hit) = judged(target, question.qtype, group, blocking, held).blocked() else {
                continue;
            };
            let mut blocked = self.blocked_answer(question, &hit, group, policy, option);
            // Which name matched, and the chain it sits in. Filled here rather than in
            // `Answer::blocked`, because the first test has no chain to report.
            if let Some(carried) = blocked.blocked.as_mut()
                && policy.settings.privacy.store_names
            {
                carried.name = Some(target.to_string());
                carried.chain = chain_json(question, &chain);
            }
            return blocked;
        }

        // The walk stopped before the end of the chain, and nothing was blocked in the part it
        // covered. The answer is refused rather than sent: a target the walk never reached is a
        // target no rule was read against, and sending the answer would make a chain this cannot
        // read the way to reach a blocked tracker through this server.
        //
        // The name goes into the line only where the query log would hold it anyway. A line in
        // the journal is a name written down, which is the one thing `store_names = false` asks
        // this server not to do. Found by review.
        match (chain.stop, policy.settings.privacy.store_names) {
            (Cut::Ended, _) => answer,
            (Cut::TooLong, names) => {
                let reason = "an answer whose alias chain is longer than this server tests";
                match names {
                    true => {
                        tracing::warn!(target: RESOLUTION_TARGET, name = %question.name, hops = MAX_CHAIN, "{reason}")
                    }
                    false => {
                        tracing::warn!(target: RESOLUTION_TARGET, hops = MAX_CHAIN, "{reason}")
                    }
                }
                Answer::code(Rcode::SERVFAIL)
            }
            (Cut::Ambiguous, names) => {
                let reason = "an answer with two aliases of one name, which has no one chain";
                match names {
                    true => {
                        tracing::warn!(target: RESOLUTION_TARGET, name = %question.name, "{reason}")
                    }
                    false => tracing::warn!(target: RESOLUTION_TARGET, "{reason}"),
                }
                Answer::code(Rcode::SERVFAIL)
            }
            (Cut::Crowded, names) => {
                let reason = "an answer whose alias owns other data, which has no one chain";
                match names {
                    true => {
                        tracing::warn!(target: RESOLUTION_TARGET, name = %question.name, "{reason}")
                    }
                    false => tracing::warn!(target: RESOLUTION_TARGET, "{reason}"),
                }
                Answer::code(Rcode::SERVFAIL)
            }
        }
    }

    /// The blocked answer a hit produces, with the counter a person watches.
    ///
    /// Both tests of a request end here. Everything after a decision is the same work whichever
    /// name matched: the counter, the log strings, the report and the answer to send.
    fn blocked_answer<'a>(
        &self,
        question: &Question<'a>,
        hit: &Hit<'_>,
        group: &Group,
        policy: &Policy,
        option: bool,
    ) -> Answer<'a> {
        count_blocked(hit.held_by(), group, policy);
        Answer::blocked(
            question,
            hit,
            // Whether anything is worth rendering into strings. A log that is off has nothing to
            // do with them, and a blocked answer is a hot path on a home network. Found by
            // review.
            self.inner.queries.is_some(),
            // And whether the rule in particular is, which is a name.
            policy.settings.privacy.store_names,
            // The group's answer, which a pattern rule with a `mode` of its own overrides
            // inside. `ttl` and `report` stay global on purpose: a lifetime per group is a
            // setting with no question behind it, and the report is about what this server
            // tells a device.
            group.blocked,
            policy.settings.blocking.ttl,
            Report {
                on: policy.settings.blocking.report,
                option,
            },
        )
    }

    /// The answer for a name this server holds an opinion about itself.
    ///
    /// NXDOMAIN for every type, with no record and no SOA, which is what Mozilla asks for and what
    /// turns a Private Relay device back onto this resolver. No SOA, for the reason
    /// [`Answer::blocked`] gives: a SOA lets a client cache the refusal, and a cached refusal
    /// outlives the operator turning the setting off.
    ///
    /// It takes no [`Hit`], because there is none. No list holds the name, no operator wrote the
    /// rule, and the mode of the group says nothing about it. So the three things a hit answers are
    /// all absent here, and the log row says so.
    fn built_in_answer<'a>(
        &self,
        kind: BuiltIn,
        group: &Group,
        policy: &Policy,
        option: bool,
    ) -> Answer<'a> {
        // The same counter as a blocked name, under a label of its own, so an operator reading
        // "why is Firefox not using DNS over HTTPS" finds the answer in the metrics as well as in
        // the log.
        count_blocked(kind.label(), group, policy);
        Answer {
            arrived: None,
            source: Source::Blocked,
            // Only where a row will carry it, the same as a blocked answer. Nothing in it is a
            // name, so `store_names` has no say: the origin word is the whole row.
            blocked: self.inner.queries.is_some().then(|| Blocked {
                origin: kind.origin(),
                list: None,
                rule: None,
                name: None,
                chain: None,
            }),
            ..Answer::code(Rcode::NXDOMAIN)
        }
        .with_block_code(
            Report {
                on: policy.settings.blocking.report,
                option,
            },
            || kind.report(),
        )
    }
}
