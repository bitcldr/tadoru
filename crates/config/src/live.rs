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

use arc_swap::ArcSwap;
use tadoru_core::GroupName;
use tokio::sync::watch;

use crate::blocking::Blocking;
use crate::clients::Checked;
use crate::node::Node;
use crate::server::Server;

/// Everything the running server reads, from one generation.
///
/// `node` is here beside `server` because the listener reconciler reads it, and a
/// reconciler that read the file instead could act on a generation that is not the
/// one being published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// The generation this was built from.
    pub revision: u64,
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
}

impl Snapshot {
    /// Seven arguments rather than three and four setters, so a caller cannot publish a
    /// revision whose blocking, clients, patterns or zones are silently the default.
    pub fn new(
        revision: u64,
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
            catalogs: Arc::default(),
            salted: Arc::default(),
            catalog_members: Arc::default(),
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
    pub revision: u64,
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
    /// The ids of the catalog zones of the revision, by the `kind` of each `zone.toml`.
    pub catalogs: Arc<std::collections::HashSet<zone::ZoneId>>,
    /// Each member that the build of a catalog zone gave a salt. The save of a change logs them
    /// once its generation is active, and the snapshot keeps them for its readers.
    pub salted: Vec<crate::zones::SaltedMember>,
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
        .with_catalogs(self.catalogs)
        .with_salted(Arc::new(self.salted))
        .with_catalog_members(Arc::new(catalog_members))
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
    changed: watch::Sender<u64>,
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
            Self::NOTHING_PUBLISHED,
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
        Self {
            current: ArcSwap::from_pointee(snapshot),
            changed: watch::Sender::new(revision),
            zones_changed: watch::Sender::new(0),
            publishing: std::sync::Mutex::new(()),
        }
    }

    /// What is running. Lock-free, and called on every query.
    pub fn load(&self) -> arc_swap::Guard<Arc<Snapshot>> {
        self.current.load()
    }

    /// What is running, as an owned handle for a caller that holds it a while.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.current.load_full()
    }

    pub fn revision(&self) -> u64 {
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
        let held = self.hold();
        // Under the lock, so two writers of one revision cannot both take it for new, and a writer
        // held behind another decides after that one has published.
        let before = self.current.load_full();
        let new = before.revision != revision;
        activate(&snapshot);
        let published = Arc::new(snapshot);
        self.current.store(Arc::clone(&published));
        drop(held);
        // A send with no receivers is not a failure. Nothing has to be
        // reconciled on a server with no listeners to reconcile, and the
        // pointer is published either way.
        //
        // After the lock rather than inside it: whoever wakes up takes the same lock, and waking
        // them while it is held is a wake-up straight into a wait.
        let _ = self.changed.send(revision);
        self.moved_zones();
        // What the transfers of a new revision do not do, once the revision runs: after the
        // publication, so a line names a revision that serves, and outside the lock, so the walk of
        // the records holds back no other writer. An update of
        // the zones alone, `publish_zones`, logs nothing again.
        if new {
            crate::transfer::log_revision_warnings(Some(&before), &published);
        }
    }

    /// Make the query path use these zones, then put them in force here, in the snapshot that runs.
    ///
    /// For an RFC 2136 update, which changes the zones alone and makes no revision. The
    /// revision and every other part of the snapshot stay. `activate` runs first and inside the
    /// publishing lock, as in [`Live::publish_after`]. No signal goes out on [`Live::changed`],
    /// because the signal says a new revision runs, and its readers reload or restart work on it.
    /// Review found every update restarting the probes of the negative trust anchors. The signal of
    /// the zones, [`Live::zones_changed`], moves.
    pub fn publish_zones(&self, zones: Arc<zone::Zones>, activate: impl FnOnce(&Arc<zone::Zones>)) {
        let held = self.hold();
        activate(&zones);
        let current = self.current.load_full();
        self.current.store(Arc::new(Snapshot {
            zones,
            ..(*current).clone()
        }));
        drop(held);
        self.moved_zones();
    }

    /// A receiver that wakes when a new revision is published.
    pub fn changed(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// A receiver that wakes after each publish of the zones: [`Live::publish_after`], which every
    /// new revision takes, and [`Live::publish_zones`], which an update takes. The value is a
    /// count with no other meaning. A reader reads the zones from [`Live::snapshot`] after each
    /// wake, so the values that a `watch` channel skips lose no change. The task of NOTIFY reads
    /// the serial of each zone there.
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn snapshot(revision: u64) -> Snapshot {
        Snapshot::new(
            revision,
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
}
