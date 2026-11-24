//! Blocking and the policy of one generation: the groups, the verdict of a block and the
//! answer of a built-in name.

use super::*;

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
/// The `config` half of this is `config::clients::GroupConfig`, which holds the sources as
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

/// One generation's settings, and what was built from them.
#[derive(Debug)]
pub(crate) struct Policy {
    /// Which generation this came from, so a reload can tell what changed. Zero
    /// before anything has been published.
    pub(crate) revision: u64,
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
        if after.answers_as(&before)
            && store(&running.settings) == store(settings)
            && !after.protection_arrived_after(&before)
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
        flattened: Option<&flattened::Flattened>,
    ) -> bool {
        let mut at = name.clone().into_owned();
        for _ in 0..zone::MAX_CHAIN {
            match self.local_answer(&at, qtype, flattened) {
                LeadsTo::Inside => return true,
                LeadsTo::Outside => return false,
                LeadsTo::Alias(target) => at = target,
                // An address record never names an endpoint, so this goes one level deep.
                LeadsTo::Endpoints(hosts) => return self.hosts_lead_inside(&hosts, flattened),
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
    fn target_leads_inside(&self, target: &Name<'_>, family: RecordType) -> bool {
        let mut at = target.clone().into_owned();
        for _ in 0..zone::MAX_CHAIN {
            if self.settings.rebinding.allows(&at) {
                return true;
            }
            match self.local_answer(&at, family, None) {
                LeadsTo::Inside => return true,
                LeadsTo::Outside => return false,
                LeadsTo::Alias(next) => at = next,
                // An address question never meets an endpoint, which only SVCB and HTTPS give.
                LeadsTo::Endpoints(hosts) => return self.hosts_lead_inside(&hosts, None),
            }
        }
        true
    }

    /// Whether the A or AAAA records of any of `hosts` lead into this network, as the endpoints of
    /// an SVCB or HTTPS record do.
    pub(crate) fn hosts_lead_inside(
        &self,
        hosts: &[Name<'_>],
        flattened: Option<&flattened::Flattened>,
    ) -> bool {
        hosts.iter().any(|host| {
            [RecordType::A, RecordType::AAAA]
                .into_iter()
                .any(|rtype| self.leads_into_this_network(host, rtype, flattened))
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
                            .any(|family| self.target_leads_inside(target, *family))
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
            // What it holds is not known, and refusing is the safe answer.
            if zone.stopped().is_some() {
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

    /// What the route that covers `name` means for the rule above: the stub or the `[[forward]]` of
    /// the longest apex, read by its protection, or `None` where neither covers it. A stub reads as
    /// a forwarded suffix does, so an alias from outside into an unprotected stub leads into this
    /// network. Review found the stubs left out.
    fn route_leads(&self, name: &Name<'_>) -> Option<LeadsTo> {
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
    pub(crate) fn forward_for(
        &self,
        name: &Name<'_>,
    ) -> Option<(&tadoru_core::Forward, &Arc<Forwarder>)> {
        // The rule lives in `Forwards::for_name`, which is where it is written and tested. This
        // pairs its answer with the client built for that entry.
        //
        // The pair is always there: `build_suffix_forwarders` maps over these same entries, one
        // client each. If it were not, this answers `None`, the name goes to the ordinary upstream
        // list, and the recursion gate stays right, because both readers ask this one function.
        let (_, forward) = self.settings.forwards.for_name(name)?;
        self.by_suffix
            .iter()
            .find(|(same, _)| same.suffix() == forward.suffix())
            .map(|(same, forwarder)| (same, forwarder))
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

    /// The stub zone that covers `name`, the one of the longest apex that is on, where one does.
    fn stub_for(&self, name: &Name<'_>) -> Option<&StubRoute> {
        let zone = self.settings.stubs.covering(name)?;
        self.stubs.iter().find(|stub| stub.apex == *zone.apex())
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
    /// reads it: a name below a cut of a zone takes the route of a name that no zone holds.
    fn route_kind(&self, name: &Name<'_>, qtype: RecordType, dnssec_ok: bool) -> RouteKind {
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
        match self.route(&question, dnssec_ok) {
            Route::Zone(zone) if matches!(zone.look_up(name, qtype), zone::Found::Referral(_)) => {
                kind(self.elsewhere(name))
            }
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
    pub(crate) fn crosses(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        dnssec_ok: bool,
        answering: &RouteKind,
    ) -> bool {
        let kind = self.route_kind(name, qtype, dnssec_ok);
        kind != *answering && (kind != RouteKind::Zone || matches!(answering, RouteKind::Stub(_)))
    }

    /// Where an answer of the route `answering` to `question` holds an alias and not its target,
    /// and the chain reaches a name of another route: that name, and the places of the aliases
    /// before it. The answer is NOERROR with nothing of the type asked at the end of its
    /// chain and no SOA, so it denies nothing. Such an answer is judged as its aliases, and the
    /// chase asks the target on its own route. The
    /// upstream proved nothing at the target, and the target is not its route's to answer.
    ///
    /// The ordinary route's denial counts too: NXDOMAIN, or NODATA with its SOA. A public resolver
    /// that follows an alias into the suffix of a forward or the apex of a stub cannot see the zone
    /// there, so it denies a name that the other route answers, with a signed proof of the public
    /// tree. A forward's denial of a public name stays the forward's answer.
    ///
    /// `None` for a question for the alias itself or for every type, whose answer is the alias, and
    /// for an RRSIG question, which judges nothing. `None` too where the chain loops, runs past the
    /// bound or cannot be read: such an answer is judged whole, as before.
    pub(crate) fn exit_of(
        &self,
        records: &[Record<'_>],
        authorities: &[Record<'_>],
        rcode: Rcode,
        question: &Question<'_>,
        dnssec_ok: bool,
        answering: &RouteKind,
    ) -> Option<AliasExit> {
        let denies = rcode == Rcode::NXDOMAIN
            || authorities
                .iter()
                .any(|record| record.record_type() == RecordType::SOA);
        if !matches!(rcode, Rcode::NOERROR | Rcode::NXDOMAIN)
            || matches!(
                question.qtype,
                RecordType::CNAME | RecordType::ANY | RecordType::RRSIG
            )
            || (denies && *answering != RouteKind::Ordinary)
        {
            return None;
        }
        let end = resolver::ChainEnd::of(records, question);
        if !matches!(end, resolver::ChainEnd::Terminal(_)) || end.is_answered_in(records, question)
        {
            return None;
        }
        let mut name = question.name.clone().into_owned();
        let mut used = Vec::new();
        // A terminal end holds no loop, and the reader bounds the chain, so this ends. The bound is
        // there for a reader that changes.
        for _ in 0..=zone::MAX_CHAIN * 2 {
            let (next, at) = alias_step(records, &name, question.qclass)?;
            used.extend(at);
            if self.crosses(&next, question.qtype, dnssec_ok, answering) {
                return Some(AliasExit { target: next, used });
            }
            name = next;
        }
        None
    }

    /// The stub whose part of the cache a query of `qtype` for `name` reads, as the query path
    /// routes it: a name at or below a cut of a zone of this server goes on past the cut, as
    /// `route_kind` reads it. `None` for every other route.
    pub(crate) fn stub_of(&self, name: &Name<'_>, qtype: RecordType) -> Option<&StubRoute> {
        let question = Question {
            name: name.clone().into_owned(),
            qtype,
            qclass: Class::IN,
        };
        let route = match self.route(&question, false) {
            Route::Zone(zone) if matches!(zone.look_up(name, qtype), zone::Found::Referral(_)) => {
                self.elsewhere(name)
            }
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
    pub(crate) fn part_of(&self, name: &Name<'_>, qtype: RecordType) -> tadoru_core::Partition<'_> {
        let generation = self.cache_generation;
        let question = Question {
            name: name.clone().into_owned(),
            qtype,
            qclass: Class::IN,
        };
        let route = match self.route(&question, false) {
            Route::Zone(zone) if matches!(zone.look_up(name, qtype), zone::Found::Referral(_)) => {
                self.elsewhere(name)
            }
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
        let stub = self.stub_for(name);
        let forward = self.forward_for(name);
        match (stub, forward) {
            (Some(stub), Some((forward, forwarder))) => {
                match stub.apex.is_subdomain_of(forward.suffix()) {
                    true => Route::Stub(stub),
                    false => Route::Forwarded(forwarder),
                }
            }
            (Some(stub), None) => Route::Stub(stub),
            (None, Some((_, forwarder))) => Route::Forwarded(forwarder),
            (None, None) => Route::Upstream,
        }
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
        dnssec_ok: bool,
    ) -> Result<(), Forbidden> {
        let list_of = |zone: &zone::Zone| {
            zone.overrides()
                .query_from()
                .unwrap_or(&self.settings.zone_query_from)
                .to_vec()
        };
        // A network covers another where it holds the other whole, as the check of the set reads
        // it for a narrower zone (`config::cross_file`), which errs on the side of the narrowed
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
            match self.route(&step, dnssec_ok) {
                // A stopped zone answers SERVFAIL for every name in it, as the query path answers
                // it, so the chain ends there with nothing read, and the lookup fails as SERVFAIL
                // rather than as a refusal. Review found it refused.
                Route::Zone(zone) if zone.stopped().is_some() => break,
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
        set.chains()
            .iter()
            .all(|(qtype, names)| self.may_flatten(owner.zone(), names, *qtype, false).is_ok())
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
    pub(crate) fn may_ask(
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
    pub(crate) fn route(&self, question: &Question<'_>, dnssec_ok: bool) -> Route<'_> {
        // One name leaves the machine whatever the zones hold. RFC 8375 section 4 item B says a DS
        // query for `home.arpa` with the DNSSEC OK bit set must return the real answer, with the
        // records that prove no DS record exists. That proof lives in the `arpa` zone, so this
        // server cannot write it. The rule sits here rather than in the routing step, so the
        // recursion list sees it too: the query leaves the machine, which is work done for whoever
        // asked.
        if question.qtype == RecordType::DS && dnssec_ok && zone::ds_goes_upstream(&question.name) {
            return Route::Upstream;
        }
        let name = &question.name;
        // `resolver.arpa` answers from the built-in zone ahead of everything else. RFC 9462
        // section 6.1 asks a forwarder not to send it on, and section 6.4 asks for NODATA under
        // it. A `[[forward]]` for `arpa` covers it, and so does a zone of an operator's at `arpa`,
        // which answers NXDOMAIN for a name it does not hold. A zone at `resolver.arpa` itself is
        // refused.
        if zone::under_resolver_arpa(name)
            && let Some(zone) = self.settings.zones.covering_in(name, zone::Origin::BuiltIn)
        {
            return Route::Zone(zone);
        }
        if let Some(zone) = self
            .settings
            .zones
            .covering_in(name, zone::Origin::Operator)
        {
            // DS is data of the parent zone (RFC 4035 section 5). A DS question for the apex of a
            // zone this server holds goes to the zone above it, where this server holds that zone
            // too and it holds a cut at the apex. Without a cut, the apex is no name of the zone
            // above at all, which answers NXDOMAIN, and a resolver that follows RFC 8020 then
            // denies the whole child. So the child answers its own DS question with NODATA, as for
            // any child without a cut.
            //
            // The zones above are walked up to the first that holds the cut, because a zone of this
            // server can sit between the child and the zone that delegates it. Found by review.
            if question.qtype == RecordType::DS && zone.apex() == name {
                let mut above = name.parent();
                while let Some(at) = above {
                    let Some(holder) = self.settings.zones.covering_in(&at, zone::Origin::Operator)
                    else {
                        break;
                    };
                    // A stopped zone answers the question itself, with SERVFAIL: its files can lack
                    // the cut that its journal holds.
                    if holder.stopped().is_some() || holder.cut_at(name).is_some() {
                        return Route::Zone(holder);
                    }
                    above = holder.apex().parent();
                }
            }
            return Route::Zone(zone);
        }
        // DS is data of the parent zone (RFC 4035 section 5). The DS question at the apex of a stub
        // goes to the route of the name above, as the chain of trust asks it there. That name is
        // routed for a type other than DS, so no rule for DS moves it up once more: the DS set of
        // a stub inside another stub is the outer stub's. Review found it moved twice.
        if question.qtype == RecordType::DS
            && let Route::Stub(stub) = self.elsewhere(name)
            && stub.apex == *name
            && let Some(parent) = name.parent()
        {
            let above = Question {
                name: parent.into_owned(),
                qtype: RecordType::NS,
                qclass: question.qclass,
            };
            return self.route(&above, dnssec_ok);
        }
        // A stub or a forward beats a zone this build serves, as an operator's route does.
        let elsewhere = self.elsewhere(name);
        if !matches!(elsewhere, Route::Upstream) {
            return elsewhere;
        }
        match self.settings.zones.covering_in(name, zone::Origin::BuiltIn) {
            Some(zone) => Route::Zone(zone),
            None => Route::Upstream,
        }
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
        if !reads
            || self
                .settings
                .zones
                .iter()
                .all(|zone| zone.stopped().is_none())
        {
            return false;
        }
        let stopped = |name: &Name<'_>| {
            let question = Question {
                name: name.clone(),
                qtype: question.qtype,
                qclass: Class::IN,
            };
            match self.route(&question, dnssec_ok) {
                Route::Zone(zone) => zone.stopped().is_some(),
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
    ) -> Option<(&Arc<Forwarder>, &Arc<resolver::Validator>, ProbeTrust)> {
        let forwarder = match self.route(question, true) {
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
        let trust = ProbeTrust {
            data: self.route_mark(forwarder),
            judge: Arc::clone(&validator.chain),
            anchors: Arc::clone(&validator.anchors),
            changes: validator.anchors.changes(),
            chain: self.chain_marks(&question.name),
        };
        Some((forwarder, validator, trust))
    }

    /// What the probe reads of `forwarder`: where it is, how it asks, with the route of each server
    /// of a stub named outside it, its trust epoch and its chain store ([`ProbeTrust`]). The servers
    /// are in the order of their names in canonical form, whatever the order of the start, as
    /// `resolver::StubStart` compares its servers. So a refresh that learns the same servers in
    /// another order leaves the mark as it is. Review found the order read.
    fn route_mark(&self, forwarder: &Forwarder) -> RouteMark {
        let asks = match &forwarder.walk {
            Some(RouteWalk::Root(_)) => Asks::Root,
            Some(RouteWalk::Stub(walk)) => {
                let mut servers: Vec<(Vec<u8>, Name<'static>, ServerMark)> = walk
                    .start()
                    .outside_servers()
                    .map(|server| {
                        let mut canonical = Vec::new();
                        server.write_canonical(&mut canonical);
                        (canonical, server.clone(), self.server_mark(server))
                    })
                    .collect();
                servers.sort_by(|one, other| one.0.cmp(&other.0));
                Asks::Stub(
                    servers
                        .into_iter()
                        .map(|(_, server, mark)| (server, mark))
                        .collect(),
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

    /// The route of `server`, a server of a stub named outside it, as the probe reads it: the one
    /// that [`route_stub_servers`] gives the walk. The addresses of a zone are in order, so a zone
    /// that holds the same addresses in another order gives the same mark.
    fn server_mark(&self, server: &Name<'_>) -> ServerMark {
        match self.server_route(server) {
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
    fn chain_marks(&self, name: &Name<'_>) -> Vec<ChainMark> {
        let mut marks = Vec::new();
        let mut at = Some(name.clone().into_owned());
        while let Some(name) = at {
            for qtype in [RecordType::DS, RecordType::DNSKEY] {
                let question = Question {
                    name: name.clone(),
                    qtype,
                    qclass: Class::IN,
                };
                marks.push(match self.chain_route(&question) {
                    ChainRoute::Ask(forwarder) => ChainMark::Ask(self.route_mark(forwarder)),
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
    pub(crate) fn chain_route(&self, question: &Question<'_>) -> ChainRoute<'_> {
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
        let route = match self.route(&routed, true) {
            Route::Zone(zone)
                if matches!(
                    zone.look_up(&routed.name, routed.qtype),
                    zone::Found::Referral(_)
                ) =>
            {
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
                let (kind, next) = match self.chain_route(&question) {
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
    /// DNSKEY question. `fallback` where that route does not validate.
    pub(crate) fn chain_store<'p>(
        &'p self,
        apex: &Name<'_>,
        fallback: &'p resolver::Chain,
    ) -> &'p resolver::Chain {
        let question = Question {
            name: apex.clone().into_owned(),
            qtype: RecordType::DNSKEY,
            qclass: Class::IN,
        };
        match self.chain_route(&question) {
            ChainRoute::Ask(forwarder) => forwarder
                .validator
                .as_deref()
                .map_or(fallback, |validator| &*validator.chain),
            ChainRoute::Local | ChainRoute::Unreachable => fallback,
        }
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
pub(crate) fn count_blocked(source: &str, group: &Group, policy: &Policy) {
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
            tests_nothing(group, blocking, held, record.record_type())
                || judged(&record.name, record.record_type(), group, blocking, held)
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
/// The same number `config::blocking::ANSWER_TTL_SECONDS` is, for a caller that builds an answer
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
    /// Four conditions, beside the recursion gate that the caller already passed:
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
            .for_address(ctx.arrived_on.ip())?;
        let client = ctx.client_ip().to_canonical();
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
        counter!(telemetry::DESIGNATION_ANSWERS, "transport" => ctx.transport.label()).increment(1);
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
