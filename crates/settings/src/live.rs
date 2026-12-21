//! The running configuration: built once per generation, published, and read
//! without a lock.
//!
//! A generation on disk is text. This is what the running server reads instead:
//! one immutable value holding everything a query needs, replaced whole when a
//! generation activates. Immutable is what makes the read path lock-free, and
//! whole is what makes it consistent, because there is no moment at which a
//! query holds one snapshot for the forwarder list and another for the cache
//! policy.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use tadoru_core::{GroupName, Revision};
use tokio::sync::watch;

use crate::blocking::Blocking;
use crate::clients::Checked;
use crate::local_root_state::LocalRootState;
use crate::node::Node;
use crate::server::Server;

/// The secondary catalog zones of a revision, by their ids.
pub type SecondaryCatalogs = BTreeMap<zone::ZoneId, crate::zones::SecondaryCatalog>;

/// Everything the running server reads, from one generation.
///
/// `node` is here beside `server` because the listener reconciler reads it, and a
/// reconciler that read the file instead could act on a generation that is not the
/// one being published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// The generation this was built from.
    pub revision: Revision,
    pub node: Node,
    pub server: Server,
    /// What this revision blocks: the sources it names, and the operator's own entries
    /// compiled. The entries travel
    /// here rather than by a path of their own, so a request reads entries and settings from
    /// one revision.
    pub blocking: Blocking,
    /// Who each query is, and which group that client is in. Here rather than read per query,
    /// because a name and the id that stands for it are one revision's answer and the query log
    /// writes both.
    ///
    /// The whole checked value rather than the client table alone. A `ClientId` carries a
    /// `GroupId`, and a snapshot without the group list holds a number that resolves to
    /// nothing. Found by review.
    pub clients: Checked,
    /// The pattern rules of this revision, compiled: one program, and one pair of rule lists per group.
    /// One entry per group of `clients`,
    /// under the group's name, because a name cannot slip the way a position can.
    ///
    /// Compiled here rather than on the query path, because a compile can fail and a query
    /// cannot refuse a revision that is already current. Validating a revision is what builds
    /// these, which is the same reason the rest of this struct is built there.
    pub patterns: BTreeMap<GroupName, blocklist::GroupPatterns>,
    /// The names this server answers for itself, compiled from the two files of each zone
    /// under `zones/`.
    ///
    /// Compiled while the revision was validated, for the reason `patterns` is: reading a
    /// master file can fail and the commit path cannot. So a zone that reaches here already
    /// parsed, and the query path has no error case beyond "no zone covers this name".
    ///
    /// Behind an `Arc` because a zone holds every record of itself, and most revisions do not
    /// change a zone. Equality stays what the records are, so a revision that edited one is
    /// not equal to the revision before it.
    pub zones: Arc<zone::Zones>,
    /// The stub zones of the revision, checked against its zones, and the rule of the route of
    /// each, matched by apex. Empty unless
    /// [`Snapshot::with_stubs`] gives them.
    pub stubs: Arc<zone::Stubs>,
    pub stub_rules: Vec<tadoru_core::StubRule>,
    /// The ids of the secondary zones of the revision, whose records come from their primaries
    /// alone, so each journal command onto one is refused. Read in one step under the lock of the
    /// applier. Empty unless [`Snapshot::with_secondaries`] gives them.
    pub secondaries: Arc<std::collections::HashSet<zone::ZoneId>>,
    /// Each secondary zone of the revision whose primaries are encrypted, with its pins and its
    /// client certificate, as its `zone.toml` says. The preflight of the binary and the warnings of
    /// a revision read it. Empty unless [`Snapshot::with_encrypted_secondaries`] gives them.
    pub encrypted_secondaries: Arc<crate::zones::EncryptedSecondaries>,
    /// The ids of the catalog zones of the revision, whose records the server builds, so each
    /// journal command onto one is refused, as onto a secondary. Empty unless
    /// [`Snapshot::with_catalogs`] gives them.
    pub catalogs: Arc<std::collections::HashSet<zone::ZoneId>>,
    /// Each member of a catalog zone of the revision that its build gave a salt above 0, so a
    /// reader names the salt beside the label that the build holds. Empty unless
    /// [`Snapshot::with_salted`] gives them.
    pub salted: Arc<Vec<crate::zones::SaltedMember>>,
    /// Each catalog zone of the revision with its members, read back from its build before any
    /// stop. A stopped zone keeps its name alone, so a reader of the members of a stopped catalog
    /// zone reads them here. Empty unless [`Snapshot::with_catalog_members`] gives them.
    pub catalog_members: Arc<std::collections::HashMap<zone::ZoneId, zone::catalog::Catalog>>,
    /// Each secondary catalog zone of the revision, by its id, as its `zone.toml` says: its scope,
    /// `[member]` and its profiles. Each is in `secondaries` too. Empty unless
    /// [`Snapshot::with_secondary_catalogs`] gives them.
    pub secondary_catalogs: Arc<SecondaryCatalogs>,
    /// For each operator zone of `zones`, the publish at which it came to serve last, where it
    /// serves now. [`Live`] writes it at each publish, in place of what the caller gave, because
    /// only `Live` sees every publish. A snapshot that no `Live` published has none.
    pub serving: Serving,
    /// The local root of the revision: its id, whether it is on, its sources and the bounds of its
    /// timers. Its copy is in no set of zones: [`Live::local_root`] gives it. `None` unless
    /// [`Snapshot::with_local_root`] gives one.
    pub local_root: Option<crate::zones::LocalRootZone>,
}

/// For each operator zone of a snapshot, whether it serves, and the publish of [`Live`] at which
/// it came to serve last.
///
/// A zone serves where it is on and not stopped. A zone with no copy is stopped, so it does not
/// serve. A publish where a zone serves that did not serve before, or that the set did not hold,
/// gives the zone the number of that publish. No publish before had that number. So a reader that
/// skips publishes still sees that a zone stopped and served again between two of its reads,
/// because the number moved. The task of NOTIFY reads it, so a zone that serves again sends its
/// start round, also where it serves again at the same serial before the task reads the set.
///
/// It holds the ids of the zones of its snapshot alone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Serving(Arc<std::collections::HashMap<zone::ZoneId, Option<u64>>>);

impl Serving {
    /// The publish at which zone `id` came to serve last, or `None` where it does not serve now
    /// or the snapshot does not hold it.
    pub fn since(&self, id: &zone::ZoneId) -> Option<u64> {
        self.0.get(id).copied().flatten()
    }

    /// The serving of `zones` after `self`, the serving of the snapshot before, at the publish
    /// `at`. Where no zone came to serve, stopped serving, came or left, it is `self` again, with
    /// no allocation: one pass over the zones, with one look-up each.
    fn after(&self, zones: &zone::Zones, at: u64) -> Self {
        let operators = || {
            zones
                .iter()
                .filter(|zone| zone.origin() == zone::Origin::Operator)
        };
        let serves = |zone: &zone::Zone| zone.enabled() && zone.stopped().is_none();
        let mut held = 0;
        let kept = operators().all(|zone| {
            held += 1;
            self.0
                .get(zone.id())
                .is_some_and(|since| since.is_some() == serves(zone))
        });
        if kept && held == self.0.len() {
            return self.clone();
        }
        let next = operators()
            .map(|zone| {
                let since = match (serves(zone), self.since(zone.id())) {
                    (false, _) => None,
                    (true, Some(since)) => Some(since),
                    (true, None) => Some(at),
                };
                (zone.id().clone(), since)
            })
            .collect();
        Self(Arc::new(next))
    }
}

impl Snapshot {
    /// Seven arguments rather than three and four setters, so a caller cannot publish a
    /// revision whose blocking, clients, patterns or zones are silently the default.
    pub fn new(
        revision: Revision,
        node: Node,
        server: Server,
        blocking: Blocking,
        clients: Checked,
        patterns: BTreeMap<GroupName, blocklist::GroupPatterns>,
        zones: Arc<zone::Zones>,
    ) -> Self {
        Self {
            revision,
            node,
            server,
            blocking,
            clients,
            patterns,
            zones,
            stubs: Arc::default(),
            stub_rules: Vec::new(),
            secondaries: Arc::default(),
            encrypted_secondaries: Arc::default(),
            catalogs: Arc::default(),
            salted: Arc::default(),
            catalog_members: Arc::default(),
            secondary_catalogs: Arc::default(),
            serving: Serving::default(),
            local_root: None,
        }
    }

    /// The same snapshot with the ids of its secondary zones `secondaries`.
    #[must_use]
    pub fn with_secondaries(
        self,
        secondaries: Arc<std::collections::HashSet<zone::ZoneId>>,
    ) -> Self {
        Self {
            secondaries,
            ..self
        }
    }

    /// The same snapshot with `encrypted_secondaries`, its secondary zones with encrypted
    /// primaries.
    #[must_use]
    pub fn with_encrypted_secondaries(
        self,
        encrypted_secondaries: Arc<crate::zones::EncryptedSecondaries>,
    ) -> Self {
        Self {
            encrypted_secondaries,
            ..self
        }
    }

    /// The same snapshot with the ids of its catalog zones `catalogs`.
    #[must_use]
    pub fn with_catalogs(self, catalogs: Arc<std::collections::HashSet<zone::ZoneId>>) -> Self {
        Self { catalogs, ..self }
    }

    /// The same snapshot with `salted`, the members of its catalog zones that took a salt.
    #[must_use]
    pub fn with_salted(self, salted: Arc<Vec<crate::zones::SaltedMember>>) -> Self {
        Self { salted, ..self }
    }

    /// The same snapshot with `local_root`, the local root of the revision.
    #[must_use]
    pub fn with_local_root(self, local_root: Option<crate::zones::LocalRootZone>) -> Self {
        Self { local_root, ..self }
    }

    /// The same snapshot with `catalog_members`, each catalog zone with its members.
    #[must_use]
    pub fn with_catalog_members(
        self,
        catalog_members: Arc<std::collections::HashMap<zone::ZoneId, zone::catalog::Catalog>>,
    ) -> Self {
        Self {
            catalog_members,
            ..self
        }
    }

    /// The same snapshot with `secondary_catalogs`, each secondary catalog zone of the revision.
    #[must_use]
    pub fn with_secondary_catalogs(self, secondary_catalogs: Arc<SecondaryCatalogs>) -> Self {
        Self {
            secondary_catalogs,
            ..self
        }
    }

    /// The same snapshot with the stub zones `stubs` and the rules of their routes.
    #[must_use]
    pub fn with_stubs(
        self,
        stubs: Arc<zone::Stubs>,
        stub_rules: Vec<tadoru_core::StubRule>,
    ) -> Self {
        Self {
            stubs,
            stub_rules,
            ..self
        }
    }
}

/// A revision built from its files, before the rules of its zones ran: what a generation, the
/// recovery and the start build first.
///
/// Its zones are at their files and unchecked ([`zone::UncheckedZones`]), so nothing serves
/// them. [`Unserved::serve`] takes a checked set from the caller and gives the [`Snapshot`] to
/// publish. A [`zone::Zones`] comes only out of a check, so a revision whose zones no check ran on
/// cannot be published.
#[derive(Debug, Clone)]
pub struct Unserved {
    pub revision: Revision,
    pub node: Node,
    pub server: Server,
    pub blocking: Blocking,
    pub clients: Checked,
    pub patterns: BTreeMap<GroupName, blocklist::GroupPatterns>,
    pub zones: zone::UncheckedZones,
    /// The stub zones, checked against the zones at their files, and the rules of their routes.
    pub stubs: Arc<zone::Stubs>,
    pub stub_rules: Vec<tadoru_core::StubRule>,
    /// The ids of the secondary zones of the revision, by the `kind` of each `zone.toml`.
    pub secondaries: Arc<std::collections::HashSet<zone::ZoneId>>,
    /// Each secondary zone of the revision with encrypted primaries, by its `zone.toml`.
    pub encrypted_secondaries: Arc<crate::zones::EncryptedSecondaries>,
    /// The ids of the catalog zones of the revision, by the `kind` of each `zone.toml`.
    pub catalogs: Arc<std::collections::HashSet<zone::ZoneId>>,
    /// Each secondary catalog zone of the revision, by the `kind` of each `zone.toml`.
    pub secondary_catalogs: SecondaryCatalogs,
    /// Each member that the build of a catalog zone gave a salt. The save of a change logs them
    /// once its generation is active, and the snapshot keeps them for its readers.
    pub salted: Vec<crate::zones::SaltedMember>,
    /// The local root of the revision, by the `kind` of its `zone.toml`.
    pub local_root: Option<crate::zones::LocalRootZone>,
}

/// `unserved` with its fresh set attached to the cell of the records that `live` leaves free for
/// the copy of the local root, where a `live` is given: the set of a revision then counts the copy
/// that the process holds. A process with no `live` holds no copy.
pub fn reserved(live: Option<&Live>, mut unserved: Unserved) -> Unserved {
    if let Some(live) = live {
        unserved.zones = unserved.zones.with_reserve(live.record_reserve());
    }
    unserved
}

impl Unserved {
    /// The snapshot of this revision with `zones` in place of its unchecked zones, which it drops.
    /// It checks nothing: the caller gives the set that it built with
    /// [`zone::UncheckedZones::check`], from these zones or from them with journals replayed.
    ///
    /// The members of each catalog zone are read back from the build of these zones, which no
    /// stop has met yet: a stop comes onto the set that the caller checks, or onto the snapshot.
    pub fn serve(self, zones: Arc<zone::Zones>) -> Snapshot {
        let catalog_members = self
            .zones
            .iter()
            .filter(|zone| self.catalogs.contains(zone.id()))
            .filter_map(|zone| {
                let read = zone::catalog::Catalog::read(zone).ok()?;
                Some((zone.id().clone(), read))
            })
            .collect();
        Snapshot::new(
            self.revision,
            self.node,
            self.server,
            self.blocking,
            self.clients,
            self.patterns,
            zones,
        )
        .with_stubs(self.stubs, self.stub_rules)
        .with_secondaries(self.secondaries)
        .with_encrypted_secondaries(self.encrypted_secondaries)
        .with_catalogs(self.catalogs)
        .with_salted(Arc::new(self.salted))
        .with_catalog_members(Arc::new(catalog_members))
        .with_secondary_catalogs(Arc::new(self.secondary_catalogs))
        .with_local_root(self.local_root)
    }
}

/// The published snapshot, and a signal that it changed.
///
/// One pointer swap publishes a generation. A query that started before the swap
/// finishes on the old snapshot, which is correct: it was answered under the
/// configuration that was current when it arrived.
///
/// The signal carries the revision number and nothing else. A `watch` channel
/// can skip intermediate values, which is exactly right for "there is something
/// newer" and exactly wrong for anything ordered, so nothing ordered goes
/// through it.
#[derive(Debug)]
pub struct Live {
    current: ArcSwap<Snapshot>,
    changed: watch::Sender<Revision>,
    /// A count that every publish of the zones moves, a new revision and an update alike.
    /// The count says only "the zones changed", so a reader
    /// that skips values reads the zones that run and loses nothing.
    zones_changed: watch::Sender<u64>,
    /// Held while a revision takes effect, and by a second writer that publishes something keyed
    /// to a revision.
    ///
    /// The configuration is not the only thing published: the compiled blocklists are a second map,
    /// with a second writer, and a pass over a source decides whether the current revision still
    /// names that source and then stores its set. A revision landing between the decision and the
    /// store makes the set current under a revision that never asked for it.
    ///
    /// Nothing on the query path takes it. A query reads pointers, and a report that waited for a
    /// writer would put the cost of publishing on the thing being published.
    publishing: std::sync::Mutex<()>,
    /// The count of the publishes, which numbers each publish for [`Snapshot::serving`]. It moves
    /// under the publishing lock alone.
    publishes: AtomicU64,
    /// The records that each set of zones of this process leaves free for the copy of its local
    /// root, which every set that the applier checks shares ([`zone::RecordReserve`]). The applier
    /// sets it under its lock as the copy comes and goes.
    record_reserve: zone::RecordReserve,
    /// The state of the local root, which the applier publishes under its lock after each
    /// revision, each start and each load that moves it.
    local_root: ArcSwap<LocalRootState>,
    /// A count that each publish of [`Live::local_root`] moves.
    local_root_changed: watch::Sender<u64>,
    /// The TSIG keys that the server holds, which the secret task publishes, set once by the
    /// binary ([`Live::serve_tsig_keys`]). The warnings of a revision read it after its store.
    /// Unset, no warning names a key: nothing here knows the set.
    tsig_keys: std::sync::OnceLock<Arc<ArcSwap<tadoru_core::TsigKeys>>>,
    /// The warnings with no key of the newest revision that [`Live::publish_after`] logged, for
    /// [`Live::warnings`].
    warnings: ArcSwap<LoggedWarnings>,
    /// The entries of the zones that take the default of `query_from`
    /// ([`crate::zone_reach::reach_warnings`]) of the revision that runs and of the newest new one,
    /// each with its revision, for [`Live::warnings`]. [`Live::publish_after`] writes them under its
    /// lock, before the store of the snapshot, so a reader finds the entries of the revision that it
    /// reads on either side of the store.
    reach: ArcSwap<Vec<(Revision, Vec<crate::revision_warnings::RevisionWarning>)>>,
    /// A test's step right after the store of a new revision, before its warnings.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) after_store: AfterStore,
    /// A test's step in a publish right before its activation.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) before_activate: AfterStore,
}

/// The warnings of a revision that name no key, as the log of its publish cut them, with the
/// revision and the set of zones that they read. `None` before the first new revision. The
/// warnings of a key, held or not, are not kept: they follow the key set, which changes with no new
/// revision, so [`Live::warnings`] builds them at each read.
///
/// The set of zones is held weak, so the kept list keeps no set alive past its publish, and a weak
/// pointer holds its allocation, so no later set takes its address. An update of the zones alone
/// ([`Live::publish_zones`]) publishes another set under the same revision, and the kept list is
/// then not of the zones that run.
#[derive(Debug, Default)]
struct LoggedWarnings {
    revision: Option<Revision>,
    zones: std::sync::Weak<zone::Zones>,
    unkeyed: crate::revision_warnings::CappedWarnings,
}

/// The wake of the readers of a revision that [`Live::publish_after`] stored, when it drops: also
/// where a step after the store unwinds.
struct Wake<'a> {
    live: &'a Live,
    revision: Revision,
}

impl Drop for Wake<'_> {
    fn drop(&mut self) {
        let _ = self.live.changed.send(self.revision);
        self.live.moved_zones();
    }
}

/// The step of [`Live::after_store`] and of [`Live::before_activate`]. It builds for the tests and
/// with the feature `test-support` in a build with debug assertions alone, so a test of `config`
/// can set it.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[derive(Default)]
pub(crate) struct AfterStore(pub(crate) std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>);

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
impl std::fmt::Debug for AfterStore {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("AfterStore")
    }
}

impl Live {
    /// A pointer with nothing published yet.
    ///
    /// Revision zero and the compiled-in defaults, which is not a configuration
    /// anybody asked for. It exists because the config manager holds this
    /// pointer and the first snapshot is built from files that same manager has
    /// to recover first. Nothing is served from it: the binary publishes the
    /// snapshot it loaded before it starts a listener, and revision zero is a
    /// revision no generation ever has.
    pub fn starting() -> Self {
        Self::new(Snapshot::new(
            Revision::new(Self::NOTHING_PUBLISHED),
            Node::default(),
            Server::default(),
            Blocking::default(),
            Checked::default(),
            BTreeMap::new(),
            std::sync::Arc::default(),
        ))
    }

    /// The revision of a pointer nothing has been published to.
    pub const NOTHING_PUBLISHED: u64 = 0;

    pub fn new(snapshot: Snapshot) -> Self {
        let revision = snapshot.revision;
        // The first snapshot is publish 1, so no number of `Live` is 0, which a reader can take
        // for a snapshot that no `Live` published.
        let serving = Serving::default().after(&snapshot.zones, 1);
        Self {
            current: ArcSwap::from_pointee(Snapshot {
                serving,
                ..snapshot
            }),
            changed: watch::Sender::new(revision),
            zones_changed: watch::Sender::new(0),
            publishing: std::sync::Mutex::new(()),
            publishes: AtomicU64::new(1),
            record_reserve: zone::RecordReserve::new(),
            local_root: ArcSwap::from_pointee(LocalRootState::starting()),
            local_root_changed: watch::Sender::new(0),
            tsig_keys: std::sync::OnceLock::new(),
            warnings: ArcSwap::from_pointee(LoggedWarnings::default()),
            reach: ArcSwap::from_pointee(Vec::new()),
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            after_store: AfterStore::default(),
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            before_activate: AfterStore::default(),
        }
    }

    /// Read the TSIG keys of the server from `keys` at each new revision, for its warnings. The
    /// binary calls it once, before the first revision. A second call changes nothing.
    pub fn serve_tsig_keys(&self, keys: Arc<ArcSwap<tadoru_core::TsigKeys>>) {
        let _ = self.tsig_keys.set(keys);
    }

    /// The TSIG keys that the server holds now, or `None` where nothing serves them.
    pub fn tsig_keys(&self) -> Option<Arc<tadoru_core::TsigKeys>> {
        self.tsig_keys.get().map(|keys| keys.load_full())
    }

    /// The state of the local root: the local root of a revision, its use, its token, the
    /// generation and the copy of the book, as one value. Its revision can be behind
    /// [`Live::snapshot`] for a moment, never ahead of it, so a reader that needs both compares the
    /// two revisions and waits for the next move of [`Live::local_root_changed`] where they differ.
    pub fn local_root(&self) -> Arc<LocalRootState> {
        self.local_root.load_full()
    }

    /// A receiver that wakes after each publish of [`Live::local_root`]. The value is a count with
    /// no other meaning.
    pub fn local_root_changed(&self) -> watch::Receiver<u64> {
        self.local_root_changed.subscribe()
    }

    /// Put `state` in force, then move the count of [`Live::local_root_changed`]. The applier
    /// calls it under its lock.
    pub fn publish_local_root(&self, state: LocalRootState) {
        self.local_root.store(Arc::new(state));
        self.local_root_changed
            .send_modify(|count| *count = count.wrapping_add(1));
    }

    /// The records that each set of zones of this process leaves free for the copy of its local
    /// root. The applier attaches it to the fresh set of each revision, and every set that derives
    /// from a published one shares it.
    pub fn record_reserve(&self) -> &zone::RecordReserve {
        &self.record_reserve
    }

    /// Where a copy of the local root holds records, a published set must share the cell of this
    /// process: a set with a cell of its own would leave nothing free for the copy. A test build
    /// checks it at each publish of the zones.
    fn holds_reserve(&self, zones: &zone::Zones) {
        debug_assert!(
            self.record_reserve.get() == 0 || zones.reserve().is(&self.record_reserve),
            "a set of zones published with a cell of its own while the copy of the local root \
             holds {} records",
            self.record_reserve.get()
        );
    }

    /// The serving of `zones` after the snapshot `before`, at the next publish. The caller holds
    /// the publishing lock, so two publishes never take one number.
    fn serving_after(&self, before: &Snapshot, zones: &zone::Zones) -> Serving {
        let at = self.publishes.fetch_add(1, Ordering::Relaxed) + 1;
        before.serving.after(zones, at)
    }

    /// What is running. Lock-free, and called on every query.
    pub fn load(&self) -> arc_swap::Guard<Arc<Snapshot>> {
        self.current.load()
    }

    /// What is running, as an owned handle for a caller that holds it a while.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.current.load_full()
    }

    pub fn revision(&self) -> Revision {
        self.load().revision
    }

    /// Put a new snapshot in force, and say so.
    ///
    /// The swap comes first and the signal second. A reconciler woken by the
    /// signal reads the pointer, so the other order would wake it to read what
    /// it had already seen.
    pub fn publish(&self, snapshot: Snapshot) {
        self.publish_after(snapshot, |_| {});
    }

    /// Make the query path use this snapshot, then put it in force here.
    ///
    /// `activate` is what makes the new revision the one queries are answered under: it reloads the
    /// pipeline and reconciles the listeners. It runs before the pointer moves, so a reader that
    /// sees a published revision sees one the query path is already using. The other order let
    /// `/health` report a revision the pipeline had not loaded yet.
    ///
    /// Both are inside the publishing lock, and that is the point of this method rather than a
    /// `publish` a caller wraps. The query path starts using the new revision inside `activate`, so a
    /// lock that covered only the pointer swap left a gap where a second writer read the old revision
    /// while queries were already answered under the new one. It published content for an address
    /// that revision had moved. Found
    /// by review.
    ///
    /// So `activate` runs with the lock held, and it is the one thing here that is not a pointer
    /// swap: it can bind a socket. The only other taker of this lock is a writer of something keyed
    /// to a revision, which waits those milliseconds. No query waits for it.
    pub fn publish_after(&self, snapshot: Snapshot, activate: impl FnOnce(&Snapshot)) {
        let revision = snapshot.revision;
        self.holds_reserve(&snapshot.zones);
        let held = self.hold();
        // Under the lock, so two writers of one revision cannot both take it for new, and a writer
        // held behind another decides after that one has published.
        let before = self.current.load_full();
        let new = before.revision != revision;
        let snapshot = Snapshot {
            serving: self.serving_after(&before, &snapshot.zones),
            ..snapshot
        };
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if let Some(step) = self
            .before_activate
            .0
            .lock()
            .ok()
            .and_then(|mut step| step.take())
        {
            step();
        }
        activate(&snapshot);
        // The entries of the zones on the default of `query_from`, with the revision before, kept
        // before the store: a reader of the revision that ran and a reader of this one each find
        // theirs. They read the keys of `zone.toml`, `[zones]` and the node, which an update of the
        // zones alone does not change, so they hold for the revision whatever its set of zones.
        if new {
            self.keep_reach(
                before.revision,
                revision,
                crate::zone_reach::reach_warnings(Some(&before), &snapshot),
            );
        }
        let published = Arc::new(snapshot);
        self.current.store(Arc::clone(&published));
        // From the store on, the readers of revisions wake, also where a step after it unwinds: the
        // revision serves, and a reader that slept through it would follow the one before.
        let wake = Wake {
            live: self,
            revision,
        };
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if let Some(step) = self
            .after_store
            .0
            .lock()
            .ok()
            .and_then(|mut step| step.take())
        {
            step();
        }
        drop(held);
        // A send with no receivers is not a failure. Nothing has to be
        // reconciled on a server with no listeners to reconcile, and the
        // pointer is published either way.
        //
        // After the lock rather than inside it: whoever wakes up takes the same lock, and waking
        // them while it is held is a wake-up straight into a wait. A step that unwinds before
        // here wakes them as the lock goes.
        drop(wake);
        // What the transfers of a new revision do not do, once the revision runs: after the
        // publication, so a line names a revision that serves, and outside the lock, so the walk of
        // the records holds back no other writer. An update of
        // the zones alone, `publish_zones`, logs nothing again.
        // The key set is read here, after the store, never at the check of the revision. A remove
        // of a key reads the revision in force after it publishes the set without the key
        // (`front::secrets::tsig::routes`). So of a store and a remove that cross, one of the two
        // reads sees the other, and a revision that names a removed key always warns. That rests on
        // the one order of every operation on an `ArcSwap` under its default strategy.
        //
        // The warnings that name no key are kept for the answers of the API ([`Live::warnings`]),
        // with the `before` that a snapshot alone does not have.
        if new {
            use crate::revision_warnings::{
                CappedWarnings, held_revision_warnings, key_revision_warnings,
                unkeyed_revision_warnings,
            };
            let keys = self.tsig_keys();
            let keyed = key_revision_warnings(&published, keys.as_deref());
            let unkeyed = CappedWarnings::of(unkeyed_revision_warnings(Some(&before), &published));
            let held = held_revision_warnings(&published, keys.as_deref());
            crate::transfer::log_capped(&CappedWarnings::joined(keyed, &unkeyed, held));
            self.keep_warnings(revision, &published.zones, unkeyed);
        }
    }

    /// Keep `unkeyed`, the warnings with no key of `revision` and its set of zones `zones`, where
    /// no newer revision is kept. Two publishes log after their lock, so the older one can come
    /// second, and it must not write over the newer list.
    pub(crate) fn keep_warnings(
        &self,
        revision: Revision,
        zones: &Arc<zone::Zones>,
        unkeyed: crate::revision_warnings::CappedWarnings,
    ) {
        self.warnings.rcu(|kept| match kept.revision {
            Some(at) if at >= revision => Arc::clone(kept),
            _ => Arc::new(LoggedWarnings {
                revision: Some(revision),
                zones: Arc::downgrade(zones),
                unkeyed: unkeyed.clone(),
            }),
        });
    }

    /// Keep `reach`, the entries of `revision`, beside those of `running`, the revision that runs,
    /// and drop any other. Under the lock of a publish, so writers come one at a time.
    fn keep_reach(
        &self,
        running: Revision,
        revision: Revision,
        reach: Vec<crate::revision_warnings::RevisionWarning>,
    ) {
        let mut next: Vec<_> = self
            .reach
            .load()
            .iter()
            .filter(|(at, _)| *at == running)
            .cloned()
            .collect();
        next.push((revision, reach));
        self.reach.store(Arc::new(next));
    }

    /// The warnings of the revision that runs, as an answer of the API lists them
    /// ([`crate::revision_warnings::answer_list`]): the warnings of a key that the key set of now
    /// does not hold, then the warnings with no key that the publish of the revision logged, then
    /// those of a key of a forward that the set of now holds, cut at the cap, then the entry
    /// `more`, then the entries of the zones that take the default of `query_from` that the publish
    /// built with the revision before, then the exposures of its node.
    ///
    /// Where the kept list is not of the revision of [`Live::snapshot`] and of its set of zones,
    /// the list is built whole from the snapshot, with no revision before it: only a catalog zone
    /// with a new name has no warning then. That is the moment between a store and its log, the
    /// time before the first new revision, and the time after an update of the zones alone until
    /// the next revision, such as an RFC 2136 update that takes away an oversized record. Another
    /// publish can come between the call and its read of the snapshot, so the list is of the
    /// revision that runs at the read.
    ///
    /// The entries of the zones that take the default are those that the publish of the revision of
    /// the snapshot kept, also after an update of the zones alone, which changes none of what they
    /// read, and also between the store of a revision and the log of its warnings. Where none are
    /// kept for it, as for the revision of a start, they are built with no revision before, so
    /// `zone_reach_default` shows where any zone takes the default.
    pub fn warnings(&self) -> Vec<crate::revision_warnings::RevisionWarning> {
        use crate::revision_warnings::{
            CappedWarnings, answer_list, held_revision_warnings, key_revision_warnings,
            revision_warnings,
        };
        let snapshot = self.snapshot();
        let keys = self.tsig_keys();
        let kept = self.warnings.load();
        let same = kept.revision == Some(snapshot.revision)
            && std::ptr::eq(kept.zones.as_ptr(), Arc::as_ptr(&snapshot.zones));
        let capped = match same {
            true => CappedWarnings::joined(
                key_revision_warnings(&snapshot, keys.as_deref()),
                &kept.unkeyed,
                held_revision_warnings(&snapshot, keys.as_deref()),
            ),
            false => CappedWarnings::of(revision_warnings(None, &snapshot, keys.as_deref())),
        };
        let reach = self
            .reach
            .load()
            .iter()
            .find(|(at, _)| *at == snapshot.revision)
            .map(|(_, reach)| reach.clone())
            .unwrap_or_else(|| crate::zone_reach::reach_warnings(None, &snapshot));
        answer_list(&capped, &reach, &snapshot.node)
    }

    /// Make the query path use these zones, then put them in force here, in the snapshot that runs.
    ///
    /// For an RFC 2136 update, which changes the zones alone and makes no revision. The
    /// revision and every other part of the snapshot stay, but [`Snapshot::serving`], which
    /// follows the zones. `activate` runs first and inside the publishing lock, as in
    /// [`Live::publish_after`]. No signal goes out on [`Live::changed`],
    /// because the signal says a new revision runs, and its readers reload or restart work on it.
    /// Review found every update restarting the probes of the negative trust anchors. The signal of
    /// the zones, [`Live::zones_changed`], moves.
    pub fn publish_zones(&self, zones: Arc<zone::Zones>, activate: impl FnOnce(&Arc<zone::Zones>)) {
        self.holds_reserve(&zones);
        let held = self.hold();
        activate(&zones);
        let current = self.current.load_full();
        let serving = self.serving_after(&current, &zones);
        self.current.store(Arc::new(Snapshot {
            zones,
            serving,
            ..(*current).clone()
        }));
        drop(held);
        self.moved_zones();
    }

    /// A receiver that wakes when a new revision is published.
    pub fn changed(&self) -> watch::Receiver<Revision> {
        self.changed.subscribe()
    }

    /// A receiver that wakes after each publish of the zones: [`Live::publish_after`], which every
    /// new revision takes, and [`Live::publish_zones`], which an update takes. It wakes also where
    /// a load or a check of a secondary brings the deadline of a copy earlier with no publish, so
    /// a reader of the cells of the published zones reads them again. The value is a count with
    /// no other meaning, which wraps after 2^64 moves. A reader reads the zones from
    /// [`Live::snapshot`] after each wake, so the values that a `watch` channel skips lose no
    /// change. The task of NOTIFY reads the serial of each zone there.
    pub fn zones_changed(&self) -> watch::Receiver<u64> {
        self.zones_changed.subscribe()
    }

    /// Move the count of [`Live::zones_changed`], after the zones are stored and outside the lock,
    /// for the reason that [`Live::publish_after`] gives for its signal. `send_modify` stores the
    /// count with no receiver too, so a reader that subscribes later starts from the count of now.
    fn moved_zones(&self) {
        self.zones_changed
            .send_modify(|count| *count = count.wrapping_add(1));
    }

    /// Move the count of [`Live::zones_changed`] where a commit of the applier brought the deadline
    /// of a copy earlier and published no zones.
    pub fn moved_deadline(&self) {
        self.moved_zones();
    }

    /// Run this work with the revision held still.
    ///
    /// For a writer of something keyed to a revision. It reads what is current, decides, and
    /// publishes, and this is what stops a revision landing in the middle of those three steps.
    ///
    /// A closure rather than a returned guard, so the lock cannot be held across an await: this is a
    /// blocking lock, and the work inside it is a pointer swap rather than anything that waits. A
    /// caller that needs to fetch or read a file does that outside and calls this with the answer.
    ///
    /// Do not publish inside it. The lock is not reentrant, so a closure that calls `publish` or
    /// `while_current` again waits for itself for ever. Nothing here can stop that at compile time,
    /// so it is written down instead.
    pub fn while_current<T>(&self, work: impl FnOnce(&Snapshot) -> T) -> T {
        let held = self.hold();
        let snapshot = self.load();
        let answer = work(&snapshot);
        drop(snapshot);
        drop(held);
        answer
    }

    /// Whether a caller holds the lock of the publish now, for a test of a caller that must run
    /// under it, such as the spawn of a try of the refresh task. It builds for the tests and with
    /// the feature `test-support` in a build with debug assertions alone.
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    pub fn publish_held_for_tests(&self) -> bool {
        self.publishing.try_lock().is_err()
    }

    /// The twin of [`Live::publish_held_for_tests`] for a build with no hook.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn publish_held_for_tests(&self) {}

    /// Run `step` in the next publish right after the store of its snapshot, before its warnings,
    /// for a test that unwinds there. It builds for the tests and with the feature `test-support`
    /// in a build with debug assertions alone.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn set_after_store_for_tests(&self, step: Box<dyn FnOnce() + Send>) {
        *self
            .after_store
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(step);
    }

    /// The twin of [`Live::set_after_store_for_tests`] for a build with no hook.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn set_after_store_for_tests(&self) {}

    /// Run `step` in the next publish right before its activation, for a test that unwinds there.
    /// It builds for the tests and with the feature `test-support` in a build with debug assertions
    /// alone.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn set_before_activate_for_tests(&self, step: Box<dyn FnOnce() + Send>) {
        *self
            .before_activate
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(step);
    }

    /// The twin of [`Live::set_before_activate_for_tests`] for a build with no hook.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn set_before_activate_for_tests(&self) {}

    /// The publishing lock, taken, poisoned or not.
    ///
    /// Poison says a panic happened while somebody held it, and the question is whether that leaves
    /// anything half done. Here it does not. Each critical section is one decision and one pointer
    /// swap: a panic before the swap leaves the pointer as it was, and a panic after it leaves the
    /// new value in force, which is the same two states an ordinary return leaves. There is no
    /// sequence of stores to be caught between.
    ///
    /// So the lock is taken rather than refused, because a writer that panicked once must not stop
    /// every later revision from being published. A caller whose own critical section is more than
    /// that pair would need a different answer, and this comment is the place that would change.
    /// Review argued the first version's reason, that the value inside is `()`, said nothing. It was
    /// right.
    fn hold(&self) -> std::sync::MutexGuard<'_, ()> {
        self.publishing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// What makes the zones of an RFC 2136 update the ones being served, before they are published.
///
/// An update changes the zones and nothing else, and it makes no revision. So this reloads the zones
/// alone. A freeze, a thaw and the commands of the witness publish their zones through it too.
pub trait ZonesCommitted: Send + Sync {
    /// Serve `zones`.
    fn commit_zones(&self, zones: &Arc<zone::Zones>);
}

impl<F> ZonesCommitted for F
where
    F: Fn(&Arc<zone::Zones>) + Send + Sync,
{
    fn commit_zones(&self, zones: &Arc<zone::Zones>) {
        self(zones);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn snapshot(revision: u64) -> Snapshot {
        Snapshot::new(
            Revision::new(revision),
            Node::default(),
            Server::default(),
            Blocking::default(),
            Checked::default(),
            BTreeMap::new(),
            std::sync::Arc::default(),
        )
    }

    #[test]
    fn what_is_published_is_what_is_read() {
        let live = Live::new(snapshot(1));
        assert_eq!(live.revision(), 1);

        live.publish(snapshot(2));
        assert_eq!(live.revision(), 2);
        assert_eq!(live.load().revision, 2);
    }

    /// The zones of an update go in force with the revision and every other part of the snapshot
    /// kept, after the hook, and no reader of `changed` wakes.
    #[test]
    fn zones_alone_are_published_without_a_new_revision() {
        let mut before = snapshot(4);
        let raw: crate::raw::Server = toml::from_str("max_retries = 7").unwrap();
        before.server = Server::validate(raw, std::path::Path::new(crate::server::FILE)).unwrap();
        assert_ne!(before.server, Server::default());
        let live = Live::new(before.clone());
        let mut changed = live.changed();
        changed.borrow_and_update();
        let old = Arc::clone(&before.zones);
        let zones = Arc::new(zone::Zones::default());
        let mut activated = false;
        live.publish_zones(Arc::clone(&zones), |given| {
            // The hook runs first: the query path takes the zones before a reader of `Live` can
            // see them.
            activated = Arc::ptr_eq(given, &zones) && Arc::ptr_eq(&live.load().zones, &old);
        });
        assert!(
            activated,
            "the hook got the new zones while the old ones were live"
        );
        assert_eq!(
            **live.load(),
            Snapshot {
                zones: Arc::clone(&zones),
                ..before
            },
            "every other part of the snapshot stays"
        );
        assert!(
            !changed.has_changed().unwrap(),
            "a reader of `changed` woke for an update"
        );
    }

    /// An update of the zones moves `zones_changed` and leaves `changed` as it was. It moves also
    /// with no receiver, so a reader that subscribes later reads the count of now.
    #[test]
    fn an_update_of_the_zones_moves_zones_changed_alone() {
        let live = Live::new(snapshot(4));
        live.publish_zones(Arc::new(zone::Zones::default()), |_| {});
        let mut zones = live.zones_changed();
        assert_eq!(
            *zones.borrow_and_update(),
            1,
            "the publish before the subscribe"
        );
        let mut changed = live.changed();
        changed.borrow_and_update();
        live.publish_zones(Arc::new(zone::Zones::default()), |_| {});
        assert!(zones.has_changed().unwrap(), "a reader of the zones woke");
        assert_eq!(*zones.borrow_and_update(), 2);
        assert!(
            !changed.has_changed().unwrap(),
            "a reader of `changed` woke for an update"
        );
        assert_eq!(live.revision(), 4);
    }

    /// A new revision moves both signals, and so does a publish of the same revision again, since
    /// it publishes the zones too.
    #[tokio::test]
    async fn a_revision_moves_both_signals() {
        let live = Live::new(snapshot(1));
        let mut changed = live.changed();
        let mut zones = live.zones_changed();
        changed.borrow_and_update();
        assert_eq!(*zones.borrow_and_update(), 0);
        live.publish_after(snapshot(5), |_| {});
        changed.changed().await.unwrap();
        assert_eq!(*changed.borrow_and_update(), 5);
        zones.changed().await.unwrap();
        assert_eq!(*zones.borrow_and_update(), 1);
        live.publish(snapshot(5));
        assert!(zones.has_changed().unwrap());
        assert_eq!(*zones.borrow_and_update(), 2);
    }

    /// A reader that took a snapshot keeps it across a publish, which is what
    /// makes a query in flight finish under the configuration it started with.
    #[test]
    fn a_snapshot_already_taken_does_not_change_underneath_its_reader() {
        let live = Live::new(snapshot(1));
        let held = live.snapshot();

        live.publish(snapshot(2));

        assert_eq!(held.revision, 1, "the value a reader holds was rewritten");
        assert_eq!(live.revision(), 2);
    }

    /// A revision cannot land while a second writer is publishing something keyed to one.
    ///
    /// The compiled blocklists are that second thing: a pass reads which sources this revision
    /// names and then stores its set, and a revision landing between the two makes content current
    /// under a revision that never asked for it.
    #[test]
    fn a_revision_waits_for_a_writer_that_holds_the_current_one() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let live = std::sync::Arc::new(Live::new(snapshot(1)));
        let published = std::sync::Arc::new(AtomicBool::new(false));
        let inside = std::sync::Arc::new(AtomicBool::new(false));

        let publisher = {
            let live = std::sync::Arc::clone(&live);
            let published = std::sync::Arc::clone(&published);
            let inside = std::sync::Arc::clone(&inside);
            std::thread::spawn(move || {
                // Wait until the other writer is inside its work, so the publish really does meet
                // the lock rather than arriving before it.
                while !inside.load(Ordering::SeqCst) {
                    std::thread::yield_now();
                }
                live.publish(snapshot(2));
                published.store(true, Ordering::SeqCst);
            })
        };

        live.while_current(|held| {
            assert_eq!(held.revision, 1);
            inside.store(true, Ordering::SeqCst);
            // Long enough that a publish which does not wait would land inside this.
            std::thread::sleep(std::time::Duration::from_millis(50));
            assert!(
                !published.load(Ordering::SeqCst),
                "a revision landed while a writer held the current one"
            );
            assert_eq!(
                live.revision(),
                1,
                "the revision changed underneath the writer"
            );
        });

        publisher.join().expect("the publisher finished");
        assert_eq!(
            live.revision(),
            2,
            "and it lands as soon as the work is done"
        );
    }

    /// The work that makes a revision current runs inside the same lock as the swap.
    ///
    /// The query path starts answering under the new revision inside that work, so a writer of
    /// something keyed to a revision must not be able to read the older one while it runs. A lock
    /// that covered only the swap left exactly that gap.
    /// Found by review.
    #[test]
    fn a_writer_cannot_read_a_revision_while_another_is_taking_effect() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let live = std::sync::Arc::new(Live::new(snapshot(1)));
        let activating = std::sync::Arc::new(AtomicBool::new(false));
        let read = std::sync::Arc::new(AtomicBool::new(false));

        let reader = {
            let live = std::sync::Arc::clone(&live);
            let activating = std::sync::Arc::clone(&activating);
            let read = std::sync::Arc::clone(&read);
            std::thread::spawn(move || {
                while !activating.load(Ordering::SeqCst) {
                    std::thread::yield_now();
                }
                // Whatever this reads, it reads with nobody in the middle of an activation.
                let seen = live.while_current(|snapshot| snapshot.revision);
                read.store(true, Ordering::SeqCst);
                seen
            })
        };

        live.publish_after(snapshot(2), |snapshot| {
            assert_eq!(snapshot.revision, 2, "the one taking effect");
            activating.store(true, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(50));
            assert!(
                !read.load(Ordering::SeqCst),
                "a writer read a revision while another was taking effect"
            );
        });

        let seen = reader.join().expect("the reader finished");
        assert_eq!(
            seen, 2,
            "and what it reads afterwards is the revision that took effect"
        );
    }

    #[tokio::test]
    async fn a_publish_wakes_a_watcher_with_the_revision() {
        let live = Live::new(snapshot(1));
        let mut changed = live.changed();
        assert_eq!(*changed.borrow(), 1);

        live.publish(snapshot(7));
        changed.changed().await.unwrap();
        assert_eq!(*changed.borrow(), 7);
    }

    /// The channel carries the latest revision and not a queue of them. A
    /// reconciler that missed 8 and sees 9 does the right thing, because 9 is
    /// the truth.
    #[tokio::test]
    async fn a_watcher_that_missed_one_sees_the_latest() {
        let live = Live::new(snapshot(1));
        let mut changed = live.changed();

        live.publish(snapshot(8));
        live.publish(snapshot(9));

        changed.changed().await.unwrap();
        assert_eq!(*changed.borrow(), 9);
    }

    /// Nothing listening is not a failure. The pointer is published either way.
    #[test]
    fn publishing_with_nobody_listening_still_publishes() {
        let live = Live::new(snapshot(1));
        live.publish(snapshot(2));
        assert_eq!(live.revision(), 2);
    }

    /// A snapshot of `revision` whose one zone the rules of `[zones]` open to every address of
    /// IPv4, which is one warning about transfers.
    fn warned(revision: u64) -> Snapshot {
        let raw: crate::raw::Server =
            toml::from_str("[[zones.transfer.allow]]\nfrom = [\"0.0.0.0/0\"]\n").unwrap();
        let mut snapshot = snapshot(revision);
        snapshot.server = Server::validate(raw, std::path::Path::new(crate::server::FILE)).unwrap();
        let zone = zone::Zone::read(
            zone::ZoneId::new("home").unwrap(),
            dns_proto::Name::from_text("home.example").unwrap(),
            "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.example.\n",
        )
        .unwrap();
        snapshot.zones = Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).unwrap());
        snapshot
    }

    const LINE: &str = "zone home can be transferred by every address of IPv4";

    /// A new revision logs its warnings about transfers once it runs, with the file they are
    /// about. The same revision again logs nothing, and nor does an update of its zones alone.
    #[test]
    fn a_revision_logs_the_warnings_of_its_transfers() {
        let live = Live::new(snapshot(1));
        let logged = crate::zones::tests::logged(|| live.publish(warned(2)));
        assert_eq!(logged.matches(LINE).count(), 1, "{logged}");
        assert!(
            logged.contains("path") && logged.contains("server.toml"),
            "{logged}"
        );
        let logged = crate::zones::tests::logged(|| {
            live.publish(warned(2));
            live.publish_zones(Arc::clone(&warned(2).zones), |_| {});
        });
        assert!(!logged.contains(LINE), "{logged}");
        // The control: a revision with no rule logs nothing about transfers.
        let logged = crate::zones::tests::logged(|| live.publish(snapshot(3)));
        assert!(!logged.contains("transfer"), "{logged}");
    }

    /// Writers that publish one revision at once log its warnings once, because the one that finds
    /// the revision new decides it under the publishing lock. They all wait behind a holder of the
    /// lock first, so each asks while the old revision still runs.
    #[test]
    fn two_writers_of_one_revision_log_once() {
        let (dispatch, read) = crate::zones::tests::capture();
        let live = Arc::new(Live::new(snapshot(1)));
        let (held, holding) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let holder = {
            let live = live.clone();
            std::thread::spawn(move || {
                live.while_current(|_| {
                    held.send(()).unwrap();
                    released.recv().unwrap();
                });
            })
        };
        holding.recv().unwrap();
        let writers: Vec<_> = (0..8)
            .map(|_| {
                let (live, dispatch) = (live.clone(), dispatch.clone());
                std::thread::spawn(move || {
                    tracing::dispatcher::with_default(&dispatch, || live.publish(warned(2)));
                })
            })
            .collect();
        std::thread::sleep(std::time::Duration::from_millis(200));
        release.send(()).unwrap();
        holder.join().unwrap();
        for writer in writers {
            writer.join().unwrap();
        }
        assert_eq!(live.revision(), 2);
        assert_eq!(read().matches(LINE).count(), 1, "{}", read());
    }

    /// A writer held behind another, here one inside `while_current`, logs nothing until it has
    /// published, and then logs once.
    #[test]
    fn a_writer_held_behind_another_logs_after_its_publication() {
        let (dispatch, read) = crate::zones::tests::capture();
        let live = Arc::new(Live::new(snapshot(1)));
        let (held, holding) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let holder = {
            let live = live.clone();
            std::thread::spawn(move || {
                live.while_current(|_| {
                    held.send(()).unwrap();
                    released.recv().unwrap();
                });
            })
        };
        holding.recv().unwrap();
        let writer = {
            let (live, dispatch) = (live.clone(), dispatch.clone());
            std::thread::spawn(move || {
                tracing::dispatcher::with_default(&dispatch, || live.publish(warned(2)));
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(live.revision(), 1, "the writer waits for the lock");
        assert!(
            !read().contains(LINE),
            "logged before its publication: {}",
            read()
        );
        release.send(()).unwrap();
        holder.join().unwrap();
        writer.join().unwrap();
        assert_eq!(live.revision(), 2);
        assert_eq!(read().matches(LINE).count(), 1, "{}", read());
    }

    /// The operator zone `id` at `id.test.` at `serial`.
    fn serving_zone(id: &str, serial: u32) -> zone::Zone {
        let text = format!(
            "$TTL 300\n@ IN SOA ns1 hostmaster {serial} 3600 900 604800 300\n@ IN NS ns1\n\
             ns1 IN A 192.0.2.1\n"
        );
        let apex = dns_proto::Name::from_text(&format!("{id}.test.")).unwrap();
        zone::Zone::read(zone::ZoneId::new(id).unwrap(), apex, &text).unwrap()
    }

    fn set_of(zones: Vec<zone::Zone>) -> Arc<zone::Zones> {
        Arc::new(zone::Zones::new(zones, zone::Served::Upstream).unwrap())
    }

    fn id(text: &str) -> zone::ZoneId {
        zone::ZoneId::new(text).unwrap()
    }

    fn since(live: &Live, zone: &str) -> Option<u64> {
        live.snapshot().serving.since(&id(zone))
    }

    /// A zone that stops and serves again takes a new number, also at the same serial and with
    /// the same records, and the zone beside it keeps its number. A stopped zone has none. Break:
    /// a zone that comes to serve keeps the number that it had before its stop, or takes 0.
    #[test]
    fn a_zone_that_stops_and_serves_again_takes_a_new_number() {
        let zones = set_of(vec![serving_zone("a", 10), serving_zone("b", 1)]);
        let live = Live::new(Snapshot {
            zones: Arc::clone(&zones),
            ..snapshot(1)
        });
        let (first, beside) = (since(&live, "a"), since(&live, "b"));
        assert!(
            first > Some(0) && beside > Some(0),
            "each zone serves, from publish 1, so no number is 0"
        );

        let stops = [(id("a"), Arc::from("expired"))];
        live.publish_zones(Arc::new(zones.with_stopped(&stops)), |_| {});
        assert_eq!(since(&live, "a"), None, "a stopped zone does not serve");
        assert_eq!(since(&live, "b"), beside);

        live.publish_zones(Arc::clone(&zones), |_| {});
        let again = since(&live, "a");
        assert!(again.is_some(), "the zone serves again");
        assert_ne!(again, first, "a new number");
        assert_eq!(
            since(&live, "b"),
            beside,
            "the zone beside keeps its number"
        );
    }

    /// A zone that is turned off does not serve, though it is not stopped, and once it is turned on
    /// again it takes a new number. The zone beside it keeps its number. Break: count a zone that
    /// is turned off as one that serves, and it keeps its number through the off.
    #[test]
    fn a_zone_turned_off_and_on_takes_a_new_number() {
        let set = |on: bool| {
            set_of(vec![
                serving_zone("a", 10).with_enabled(on),
                serving_zone("b", 1),
            ])
        };
        let live = Live::new(Snapshot {
            zones: set(true),
            ..snapshot(1)
        });
        let (first, beside) = (since(&live, "a"), since(&live, "b"));
        assert!(first.is_some(), "the zone serves");

        live.publish(Snapshot {
            zones: set(false),
            ..snapshot(2)
        });
        assert_eq!(since(&live, "a"), None, "a zone turned off does not serve");
        assert_eq!(since(&live, "b"), beside);

        live.publish(Snapshot {
            zones: set(true),
            ..snapshot(3)
        });
        let again = since(&live, "a");
        assert!(again.is_some(), "the zone turned on serves again");
        assert_ne!(again, first, "a new number");
        assert_eq!(since(&live, "b"), beside);
    }

    /// A publish where no zone changes whether it serves keeps every number and the very same
    /// map, so it allocates nothing: a new serial of a zone, and a new revision with the same
    /// zones. Break: build the map again at each publish.
    #[test]
    fn a_publish_that_keeps_each_zone_serving_keeps_the_map() {
        let live = Live::new(Snapshot {
            zones: set_of(vec![serving_zone("a", 10)]),
            ..snapshot(1)
        });
        let before = live.snapshot().serving.clone();
        live.publish_zones(set_of(vec![serving_zone("a", 11)]), |_| {});
        live.publish(Snapshot {
            zones: set_of(vec![serving_zone("a", 12)]),
            ..snapshot(2)
        });
        let after = live.snapshot().serving.clone();
        assert!(Arc::ptr_eq(&before.0, &after.0), "the same map");
        assert_eq!(after.since(&id("a")), before.since(&id("a")));
    }

    /// A zone that a revision takes out and a later revision puts back takes a new number, and
    /// the map holds the ids of the zones of its snapshot alone. A zone that a revision adds takes
    /// the number of that publish. Break: keep the ids of the zones that left, and the zone that
    /// comes back takes the number that it had before.
    #[test]
    fn a_zone_that_leaves_and_comes_back_takes_a_new_number() {
        let live = Live::new(Snapshot {
            zones: set_of(vec![serving_zone("a", 10), serving_zone("b", 1)]),
            ..snapshot(1)
        });
        let (first, beside) = (since(&live, "a"), since(&live, "b"));
        live.publish(Snapshot {
            zones: set_of(vec![serving_zone("b", 1)]),
            ..snapshot(2)
        });
        assert_eq!(since(&live, "a"), None, "a zone that left");
        assert_eq!(since(&live, "b"), beside);
        assert_eq!(
            live.snapshot().serving.0.len(),
            1,
            "the ids of the snapshot"
        );

        live.publish(Snapshot {
            zones: set_of(vec![serving_zone("a", 10), serving_zone("b", 1)]),
            ..snapshot(3)
        });
        let back = since(&live, "a");
        assert!(back.is_some(), "the zone that came back serves");
        assert_ne!(back, first, "a new number");
        assert_eq!(since(&live, "b"), beside);

        live.publish(Snapshot {
            zones: set_of(vec![
                serving_zone("a", 10),
                serving_zone("b", 1),
                serving_zone("c", 1),
            ]),
            ..snapshot(4)
        });
        let added = since(&live, "c");
        assert!(added.is_some(), "a zone that a revision adds serves");
        assert_ne!(added, back, "a number of its own publish");
    }

    /// The numbers come from `Live` alone. A snapshot that a caller builds has none, and the
    /// serving that a caller gives with a publish is replaced. Break: keep the serving of the
    /// caller.
    #[test]
    fn the_serving_of_the_caller_is_replaced() {
        let built = Snapshot {
            zones: set_of(vec![serving_zone("a", 10)]),
            ..snapshot(1)
        };
        assert_eq!(built.serving.since(&id("a")), None, "a built snapshot");
        let live = Live::new(snapshot(1));
        let forged = Serving(Arc::new(std::collections::HashMap::from([(
            id("a"),
            Some(u64::MAX),
        )])));
        live.publish(Snapshot {
            serving: forged,
            ..built
        });
        let given = since(&live, "a");
        assert!(given.is_some_and(|number| number != u64::MAX), "{given:?}");
    }
}
