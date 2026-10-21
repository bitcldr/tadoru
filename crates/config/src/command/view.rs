//! The state of each zone, published beside the live snapshot (`09-authoritative-zones/07-zone-types.md`).
//!
//! A reader of the zones takes no lock of the applier. It loads one pointer, a [`ZoneView`], that
//! holds a snapshot and the state of each zone in it, published together. So a reader gets the
//! view before a writer or the view after it, each whole, and never half of a change.
//!
//! As the applier lets its lock go, it builds the view of what the writer left and publishes it
//! ([`ConfigManager::publish_view`]). Until then a reader gets the view before. The query path
//! switches inside the writer, before the view is published, so for that moment a reader can see
//! the zones before while the query path already serves the zones after.
//!
//! A writer that panics under the lock leaves a view whose states do not read
//! ([`ConfigManager::lose_view`]): what it changed is not known. The next writer builds the view
//! again.
//!
//! The states are not in `Live`, because one swap of `Live` cannot carry them. The heads and the
//! reasons at the files settle after the swap: a hook that panics must leave them as they were.
//!
//! A writer that changed nothing builds no view. A view keeps what it was built from: the
//! snapshot, and how many times the heads and the zones at their files were taken to change
//! ([`Counted`]).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LockResult, Mutex, MutexGuard, PoisonError};

use sha2::Digest as _;
use state::JournalPlace;
use zone::Origin;

use super::ConfigManager;
use super::updates::{AtFiles, Head, ZoneState};

/// The zones of one moment: the live snapshot, and the state of each zone of an operator in it.
#[derive(Debug)]
pub struct ZoneView {
    /// The snapshot that the states belong to.
    pub snapshot: Arc<crate::live::Snapshot>,
    zones: Result<BTreeMap<zone::ZoneId, ZoneStatus>, Arc<str>>,
    /// The zones that the record of a revision lists at their files, from a read that worked.
    /// Kept for the next view of the same revision, so an update reads no record again. A read
    /// that failed is not kept, and the next writer reads the record again.
    listed: Option<Listed>,
    /// What the states were built from, or `None` where a writer panicked under the lock. The
    /// next writer then builds the view again, whatever changed.
    built: Option<Built>,
    /// What names the record of the revision of the snapshot, which the version of the records of
    /// each zone names ([`ZoneView::records_version`]). `None` where the record does not read.
    identity: Option<[u8; 32]>,
}

/// The zones at their files that one read of the record of `revision` gave.
#[derive(Debug, Clone)]
struct Listed {
    revision: u64,
    /// The count of changes of the zones at their files at the read. A remake that passes its
    /// check takes that map to change it, and can anchor a listed zone, so the record is read
    /// again.
    at_files: u64,
    zones: Arc<AtFiles>,
    /// What names the record of `revision` ([`crate::ConfigGeneration::identity`]).
    identity: [u8; 32],
}

/// The counts of changes that a view was built from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Built {
    heads: u64,
    at_files: u64,
}

/// What a view says after a writer that panicked under the lock.
const LOST: &str = "a writer of the configuration failed while it held the zones, so their state \
                    is not known until the next writer builds it again";

impl ZoneView {
    /// The state of each zone of an operator in [`ZoneView::snapshot`], by id, or why the states
    /// do not read: a writer panicked under the lock, or the record of the revision is
    /// missing, names another revision, or does not read. A reader answers that as a failure of
    /// the server, never as a healthy zone.
    pub fn zones(&self) -> Result<&BTreeMap<zone::ZoneId, ZoneStatus>, &str> {
        self.zones.as_ref().map_err(|why| why.as_ref())
    }

    /// What names the record of the revision of [`ZoneView::snapshot`], or `None` where the record
    /// does not read.
    pub(super) fn identity(&self) -> Option<[u8; 32]> {
        self.identity
    }

    /// A version of the records of zone `id` in this view, opaque to a client, or `None` where
    /// the records that the zone serves are not known: the states do not read, or an append or a
    /// publish did not finish. Only the cursor of the pages of records reads it, to tell that a
    /// later page comes from the same records. A new revision moves it, though the records stay.
    ///
    /// It names the zone, the record of the revision by its nonce, and the place in the journal
    /// that the records follow. A restore rolls the count of revisions back, so a revision number
    /// can come again for other files. Its record then has another nonce, so a version from
    /// before the restore never matches the records after it. Two zones of one revision have two
    /// versions. Review found both: the version was the revision and the head alone.
    pub fn records_version(&self, id: &zone::ZoneId) -> Option<String> {
        let identity = self.identity?;
        let status = self.zones.as_ref().ok()?.get(id)?;
        let mut hasher = sha2::Sha256::new();
        hasher.update(b"tadoru/records-version/2");
        hasher.update(identity);
        hasher.update(self.snapshot.revision.to_le_bytes());
        let name = id.as_str().as_bytes();
        hasher.update(u64::try_from(name.len()).unwrap_or(u64::MAX).to_le_bytes());
        hasher.update(name);
        match status.head {
            ZoneHead::Files => hasher.update([0]),
            ZoneHead::At(place) => {
                hasher.update([1]);
                hasher.update(place.journal);
                hasher.update(place.sequence.to_le_bytes());
            }
            ZoneHead::Unsettled => return None,
        }
        let digest: [u8; 32] = hasher.finalize().into();
        Some(
            digest[..16]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        )
    }
}

/// The state of one zone of an operator at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneStatus {
    /// What the zone answers where it is not served as usual, and why.
    pub serving: Option<(ZoneState, Arc<str>)>,
    /// The place in the journal of the zone that its records follow.
    pub head: ZoneHead,
}

/// Where the records of a zone stand against its journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneHead {
    /// No transaction of this process or of the replay of the start: the zone serves its files.
    Files,
    /// The zone serves its journal up to this place.
    At(JournalPlace),
    /// An append to the journal, or the publish after it, did not finish, so the records that the
    /// zone serves are not known until the next start.
    Unsettled,
}

impl ConfigManager {
    /// The last [`ZoneView`] that the applier published, with no lock. `None` before the applier
    /// first let its lock go with a live snapshot.
    pub fn zone_view(&self) -> Option<Arc<ZoneView>> {
        self.view.load_full()
    }

    /// Put in place of the last view one whose states do not read. The applier calls it where a
    /// writer panics under the lock, so a reader never takes the view before as the zones served:
    /// what the writer changed is not known. It keeps the last read of the record of the revision,
    /// and it does not panic.
    pub(super) fn lose_view(&self) {
        let Some(last) = self.view.load_full() else {
            return;
        };
        if last.built.is_none() {
            return;
        }
        self.view.store(Some(Arc::new(ZoneView {
            snapshot: Arc::clone(&last.snapshot),
            zones: Err(Arc::from(LOST)),
            listed: last.listed.clone(),
            built: None,
            identity: None,
        })));
    }

    /// Build the [`ZoneView`] of the live snapshot and publish it. The applier calls it as it lets
    /// its lock go, so every change of the zones, of the heads and of the reasons at the files is
    /// in the view before the next writer starts.
    ///
    /// It builds nothing where the last view reads and was built from the same snapshot, heads and
    /// zones at their files: a refused update leaves the view that it found. A view of the same
    /// revision as the last keeps what the last read of the record of the revision gave, where
    /// that read worked. A read that failed is tried again by the next writer.
    pub(super) fn publish_view(&self) {
        let Some(live) = self.live() else {
            return;
        };
        let snapshot = live.snapshot();
        // Counted before the maps are read, so a change after the count builds again next time.
        let built = Built {
            heads: self.heads.changes(),
            at_files: self.at_files.changes(),
        };
        let last = self.view.load_full();
        if let Some(last) = &last
            && last.built == Some(built)
            && last.zones.is_ok()
            && Arc::ptr_eq(&last.snapshot, &snapshot)
        {
            return;
        }
        let listed = match last.as_ref().and_then(|last| last.listed.clone()) {
            Some(listed)
                if listed.revision == snapshot.revision && listed.at_files == built.at_files =>
            {
                Ok(listed)
            }
            _ => self.read_listed(snapshot.revision, built.at_files),
        };
        let zones = listed
            .as_ref()
            .map(|listed| self.statuses(&snapshot, &listed.zones))
            .map_err(Arc::clone);
        let identity = listed.as_ref().ok().map(|listed| listed.identity);
        self.view.store(Some(Arc::new(ZoneView {
            snapshot,
            zones,
            listed: listed.ok(),
            built: Some(built),
            identity,
        })));
    }

    /// The zones that the record of `revision` lists at their files, or why it does not read.
    fn read_listed(&self, revision: u64, at_files: u64) -> Result<Listed, Arc<str>> {
        let read = self
            .listed_at_files(revision, true)
            .and_then(|zones| Ok(zones.zip(self.recorded_identity(revision)?)));
        match read {
            Ok(Some((zones, identity))) => Ok(Listed {
                revision,
                at_files,
                zones: Arc::new(zones),
                identity,
            }),
            Ok(None) => Err(Arc::from(format!(
                "revision {revision} has no record that reads, so the state of its zones is not \
                 known"
            ))),
            Err(error) => Err(Arc::from(format!(
                "the record of revision {revision} does not read: {error}"
            ))),
        }
    }

    /// The state of each zone of an operator in `snapshot`, by id, with `listed` as the zones at
    /// their files that the record of its revision lists. Each zone is found by its key, never by
    /// a scan.
    fn statuses(
        &self,
        snapshot: &crate::live::Snapshot,
        listed: &[(zone::ZoneId, Arc<str>)],
    ) -> BTreeMap<zone::ZoneId, ZoneStatus> {
        let mut serving: BTreeMap<zone::ZoneId, (ZoneState, Arc<str>)> = self
            .states_of(snapshot, listed)
            .into_iter()
            .map(|(id, state, reason)| (id, (state, reason)))
            .collect();
        let heads = self.heads.lock().unwrap_or_else(PoisonError::into_inner);
        snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator)
            .map(|zone| {
                let head = match heads.get(zone.id()) {
                    None => ZoneHead::Files,
                    Some(Head::At { place, .. }) => ZoneHead::At(*place),
                    Some(Head::Unsettled { .. }) => ZoneHead::Unsettled,
                };
                let serving = serving.remove(zone.id());
                (zone.id().clone(), ZoneStatus { serving, head })
            })
            .collect()
    }

    /// Publish `view` in place of the one the applier built, for the tests of a reader. The next
    /// writer builds its own again.
    #[cfg(any(test, feature = "test-support"))]
    pub fn publish_view_for_tests(&self, view: ZoneView) {
        self.view.store(Some(Arc::new(view)));
    }
}

impl ZoneView {
    /// A view of `snapshot` with `zones`, for the tests of a reader: a zone that is unsettled or
    /// stopped, or states that do not read. The next writer builds the view again.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests(
        snapshot: Arc<crate::live::Snapshot>,
        zones: Result<BTreeMap<zone::ZoneId, ZoneStatus>, Arc<str>>,
    ) -> Self {
        Self {
            snapshot,
            zones,
            listed: None,
            built: None,
            identity: Some([0; 32]),
        }
    }
}

/// A value behind a lock that counts each time a writer takes it to change it, so the applier
/// builds the view again only after a change ([`ConfigManager::publish_view`]).
///
/// It counts each mutable borrow, whether or not the value then changes. So a count that stays
/// the same means that nothing changed, and a count that moved means that something may have.
/// [`Counted::lock`] gives what [`Mutex::lock`] gives, so a caller reads the poison the same way.
#[derive(Debug, Default)]
pub(super) struct Counted<T> {
    value: Mutex<T>,
    changes: AtomicU64,
}

impl<T> Counted<T> {
    pub(super) fn lock(&self) -> LockResult<CountedGuard<'_, T>> {
        let counted = |guard| CountedGuard {
            guard,
            changes: &self.changes,
        };
        self.value
            .lock()
            .map(counted)
            .map_err(|poisoned| PoisonError::new(counted(poisoned.into_inner())))
    }

    /// How many times a writer took the value to change it.
    pub(super) fn changes(&self) -> u64 {
        self.changes.load(Ordering::Acquire)
    }
}

/// The lock of a [`Counted`], held.
pub(super) struct CountedGuard<'a, T> {
    guard: MutexGuard<'a, T>,
    changes: &'a AtomicU64,
}

impl<T> std::ops::Deref for CountedGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> std::ops::DerefMut for CountedGuard<'_, T> {
    /// Counted before the change, with the lock held, so a reader that counts and then takes the
    /// lock either sees the change or counts it the next time.
    fn deref_mut(&mut self) -> &mut T {
        self.changes.fetch_add(1, Ordering::AcqRel);
        &mut self.guard
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;
    use crate::command::tests::{ZONE_META, ZONE_RECORDS, id, manager};
    use crate::command::updates::tests::{add, command, sent_by, stranger};
    use crate::live::Live;
    use crate::{ChangeOrigin, Command, Payload};

    /// The command that adds `example-test` from its two files.
    fn add_zone() -> Command {
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
            content: content.into(),
        };
        Command {
            id: id("add-zone"),
            origin: ChangeOrigin::Filesystem,
            revision: None,
            payload: Payload::Batch(vec![
                files("zone.toml", ZONE_META),
                files("records.zone", ZONE_RECORDS),
            ]),
        }
    }

    /// A command that sets `max_retries` to `value`, which changes no zone.
    fn set_retries(name: &str, value: &str) -> Command {
        Command {
            id: id(name),
            origin: ChangeOrigin::Filesystem,
            revision: None,
            payload: Payload::Set {
                path: std::path::PathBuf::from("server.toml"),
                setting: String::from("max_retries"),
                value: String::from(value),
            },
        }
    }

    /// A manager with a live snapshot that serves `example-test`.
    fn serving() -> (tempfile::TempDir, ConfigManager) {
        let (dir, manager) = manager();
        let manager = manager.with_live(Arc::new(Live::starting()));
        manager.submit(add_zone(), 100).unwrap();
        (dir, manager)
    }

    fn example_test() -> zone::ZoneId {
        zone::ZoneId::new("example-test").unwrap()
    }

    /// The applier publishes a view as it lets its lock go: the view of a revision holds the
    /// snapshot of that revision and the state of each zone of an operator in it.
    #[test]
    fn a_command_publishes_the_view_of_its_revision() {
        let (_dir, manager) = serving();
        let view = manager.zone_view().expect("a view");
        let revision = manager.generations.current().unwrap().unwrap();
        assert_eq!(view.snapshot.revision, revision);
        let zones = view.zones().unwrap();
        let status = zones.get(&example_test()).expect("the zone");
        assert_eq!(status.serving, None);
        assert_eq!(status.head, ZoneHead::Files);
        assert!(view.records_version(&example_test()).is_some());
    }

    /// The version of the records names the record of the revision: the same view of the same
    /// record gives the same version, a record of the same revision with another nonce, as after
    /// a restore that brings the revision number back, gives another, and a record of an older
    /// build with no nonce gives one of its own, the same at each view. A zone that the view does
    /// not hold has none (RC1-002, RCN1-01).
    #[test]
    fn the_version_names_the_record_of_its_revision() {
        let (_dir, manager) = serving();
        let revision = manager.generations.current().unwrap().unwrap();
        let version = |manager: &ConfigManager| {
            manager.view.store(None);
            manager.publish_view();
            manager
                .zone_view()
                .unwrap()
                .records_version(&example_test())
                .expect("a version")
        };
        let first = version(&manager);
        assert_eq!(version(&manager), first, "the same record");
        let mut record = manager.recorded_generation(revision).unwrap().unwrap();
        record.nonce = Some([0x5a; 16]);
        set_record(&manager, revision, Some(record.to_bytes().unwrap()));
        let other = version(&manager);
        assert_ne!(other, first, "another nonce under the same revision");
        record.nonce = None;
        set_record(&manager, revision, Some(record.to_bytes().unwrap()));
        let older = version(&manager);
        assert_ne!(older, first);
        assert_ne!(older, other);
        assert_eq!(
            version(&manager),
            older,
            "a record of an older build, read again"
        );
        let view = manager.zone_view().unwrap();
        assert_eq!(
            view.records_version(&zone::ZoneId::new("no-such-zone").unwrap()),
            None
        );
    }

    /// The identity of the record of the running revision comes from the view, and it is the one
    /// that the ledger gives. A record that changed under the view, which no code writes, is read
    /// again only by a view built again. A revision with no record has none (ADR-099).
    #[test]
    fn the_identity_of_a_record_comes_from_the_view_or_the_ledger() {
        let (_dir, manager) = serving();
        let revision = manager.generations.current().unwrap().unwrap();
        manager.view.store(None);
        manager.publish_view();
        let ledger = manager
            .recorded_identity(revision)
            .unwrap()
            .expect("a record");
        assert_eq!(manager.record_identity(revision).unwrap(), Some(ledger));

        let mut record = manager.recorded_generation(revision).unwrap().unwrap();
        record.nonce = Some([0x5a; 16]);
        set_record(&manager, revision, Some(record.to_bytes().unwrap()));
        assert_eq!(
            manager.record_identity(revision).unwrap(),
            Some(ledger),
            "the view answers for its revision"
        );
        manager.view.store(None);
        assert_ne!(
            manager.record_identity(revision).unwrap(),
            Some(ledger),
            "with no view, the ledger answers"
        );
        manager.publish_view();
        assert!(manager.zone_view().is_some());
        assert_eq!(
            manager.record_identity(revision + 1).unwrap(),
            None,
            "the view answers for its own revision alone"
        );
    }

    /// Point the generation of the record of `revision` at `generation`, or at nothing.
    fn set_record(manager: &ConfigManager, revision: u64, generation: Option<Vec<u8>>) {
        manager
            .control
            .lock_for_tests()
            .execute(
                "UPDATE commands SET generation = ?1 WHERE revision = ?2",
                (generation, i64::try_from(revision).unwrap()),
            )
            .unwrap();
    }

    /// A record of the live revision that is missing, or that names another revision, gives a
    /// view whose states do not read, rather than a zone that reads as healthy.
    #[test]
    fn a_record_that_is_missing_or_names_another_revision_gives_no_states() {
        for case in ["missing", "another revision"] {
            let (_dir, manager) = serving();
            let revision = manager.generations.current().unwrap().unwrap();
            let mut before = manager.recorded_generation(revision).unwrap().unwrap();
            before.revision = revision + 7;
            let generation = match case {
                "missing" => None,
                _ => Some(before.to_bytes().unwrap()),
            };
            set_record(&manager, revision, generation);
            // A view of a new revision reads the record again.
            manager.view.store(None);
            manager.publish_view();
            let view = manager.zone_view().unwrap();
            assert!(view.zones().is_err(), "{case}");
        }
    }

    /// A read of the record that failed once is not kept: the next writer of the same revision
    /// reads it again, even one that changes nothing, and its view reads. Review found one failed
    /// read kept for every view of the revision.
    #[test]
    fn a_record_that_failed_to_read_once_reads_again_at_the_next_writer() {
        let (_dir, manager) = serving();
        let revision = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        set_record(&manager, revision, None);
        // A first view of the revision reads the record.
        manager.view.store(None);
        manager.publish_view();
        assert!(manager.zone_view().unwrap().zones().is_err());
        set_record(&manager, revision, Some(record.to_bytes().unwrap()));
        let refused = sent_by(
            command("r1", add("a", 1)),
            stranger(),
            tadoru_core::Transport::Tcp,
        );
        assert!(manager.submit_update(refused, 200).is_err());
        let view = manager.zone_view().unwrap();
        assert_eq!(view.snapshot.revision, revision);
        assert!(view.zones().unwrap().contains_key(&example_test()));
    }

    /// A refused update changes no snapshot, no head and no zone at its files, so the applier
    /// builds no view: the reader finds the same view after it. An update that lands builds the
    /// view of its head. Review found every writer building the view again.
    #[test]
    fn a_refused_update_builds_no_view() {
        let (_dir, manager) = serving();
        let before = manager.zone_view().unwrap();
        for name in ["r1", "r2"] {
            let refused = sent_by(
                command(name, add("a", 1)),
                stranger(),
                tadoru_core::Transport::Tcp,
            );
            assert!(manager.submit_update(refused, 200).is_err());
        }
        // The prerequisite "new.example.test has an A record" fails, after the update is bound to
        // its journal.
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
        bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
        bytes.extend_from_slice(
            b"\x03new\x07example\x04test\x00\x00\x01\x00\xff\x00\x00\x00\x00\x00\x00",
        );
        let failing = dns_proto::Update::parse(&bytes).unwrap().into_owned();
        let error = manager
            .submit_update(command("r3", failing), 250)
            .expect_err("the prerequisite fails");
        assert_eq!(error.rcode(), dns_proto::Rcode::NXRRSET, "{error}");
        assert!(Arc::ptr_eq(&before, &manager.zone_view().unwrap()));
        manager
            .submit_update(command("u1", add("a", 1)), 300)
            .unwrap();
        let after = manager.zone_view().unwrap();
        assert!(!Arc::ptr_eq(&before, &after));
        let status = &after.zones().unwrap()[&example_test()];
        assert!(matches!(status.head, ZoneHead::At(_)), "{status:?}");
    }

    /// A hook of the query path that stalls the writer once armed: it says that it stalled, and
    /// waits until the test lets it go.
    #[derive(Default)]
    struct Stall {
        armed: AtomicBool,
        /// Whether the hook stalled, and whether the test let it go.
        state: Mutex<(bool, bool)>,
        changed: std::sync::Condvar,
    }

    impl Stall {
        fn hold(&self) {
            if !self.armed.load(Ordering::SeqCst) {
                return;
            }
            let mut state = self.state.lock().unwrap();
            state.0 = true;
            self.changed.notify_all();
            while !state.1 {
                state = self.changed.wait(state).unwrap();
            }
        }

        fn stalled(&self) {
            let mut state = self.state.lock().unwrap();
            while !state.0 {
                state = self.changed.wait(state).unwrap();
            }
        }

        fn release(&self) {
            self.state.lock().unwrap().1 = true;
            self.changed.notify_all();
        }
    }

    /// Whether `view` reads, as a GET of the zones answers 200, and is whole: its states name each
    /// zone of an operator of its snapshot, and no other.
    fn whole(view: &ZoneView) -> bool {
        let Ok(zones) = view.zones() else {
            return false;
        };
        let held: std::collections::BTreeSet<&zone::ZoneId> = view
            .snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator)
            .map(zone::Zone::id)
            .collect();
        zones.keys().collect::<std::collections::BTreeSet<_>>() == held
    }

    /// Every view that a reader loads while a writer stalls in the hook of the query path, and
    /// while it finishes, reads and is whole, and it is the view before or the view after. A
    /// generation that changes no zone and an update are each stalled. During the stall the
    /// reader gets the view before. Review found every GET of the zones a 503 for the whole of a
    /// writer, with a view that said the zones were changing.
    #[test]
    fn a_reader_gets_the_view_before_or_after_a_writer_whole() {
        for update in [false, true] {
            let stall = Arc::new(Stall::default());
            let (_dir, manager) = manager();
            let manager = manager
                .with_live(Arc::new(Live::starting()))
                .with_commit(Box::new({
                    let stall = Arc::clone(&stall);
                    move |_| stall.hold()
                }))
                .with_zones_commit(Box::new({
                    let stall = Arc::clone(&stall);
                    move |_| stall.hold()
                }));
            manager.submit(add_zone(), 100).unwrap();
            let before = manager.zone_view().unwrap();
            stall.armed.store(true, Ordering::SeqCst);
            let done = AtomicBool::new(false);
            let (during, mut seen) = std::thread::scope(|scope| {
                let writer = scope.spawn(|| match update {
                    true => {
                        manager
                            .submit_update(command("u1", add("a", 1)), 300)
                            .unwrap();
                    }
                    false => {
                        manager.submit(set_retries("set", "4"), 200).unwrap();
                    }
                });
                // Each view that the reader loads, kept once while the pointer holds it.
                let reader = scope.spawn(|| {
                    let mut seen: Vec<Arc<ZoneView>> = Vec::new();
                    while !done.load(Ordering::SeqCst) {
                        let view = manager.zone_view().unwrap();
                        if !seen.last().is_some_and(|last| Arc::ptr_eq(last, &view)) {
                            seen.push(view);
                        }
                    }
                    seen
                });
                stall.stalled();
                let during: Vec<Arc<ZoneView>> =
                    (0..100).map(|_| manager.zone_view().unwrap()).collect();
                stall.release();
                writer.join().unwrap();
                done.store(true, Ordering::SeqCst);
                (during, reader.join().unwrap())
            });
            let after = manager.zone_view().unwrap();
            assert!(!Arc::ptr_eq(&before.snapshot, &after.snapshot), "{update}");
            assert!(
                during
                    .iter()
                    .all(|view| Arc::ptr_eq(&view.snapshot, &before.snapshot)),
                "{update}"
            );
            seen.extend(during);
            let head = |view: &ZoneView| view.zones().unwrap()[&example_test()].head;
            for view in &seen {
                assert!(whole(view), "{update}: {view:?}");
                let like = if Arc::ptr_eq(&view.snapshot, &before.snapshot) {
                    &before
                } else {
                    assert!(Arc::ptr_eq(&view.snapshot, &after.snapshot), "{update}");
                    &after
                };
                assert_eq!(head(view), head(like), "{update}");
            }
            assert_eq!(matches!(head(&after), ZoneHead::At(_)), update);
        }
    }

    /// A writer whose hook panics leaves a view that does not read, a 503 of the routes, never
    /// the view before it as healthy. The next writer builds the view again, with the zone
    /// unsettled. Review found the healthy view before kept after a panic.
    #[test]
    fn a_writer_that_panics_leaves_a_view_that_does_not_read() {
        let (_dir, manager) = manager();
        let manager = manager
            .with_live(Arc::new(Live::starting()))
            .with_zones_commit(Box::new(|_| panic!("a zones hook that fails")));
        manager.submit(add_zone(), 100).unwrap();
        assert!(manager.zone_view().unwrap().zones().is_ok());
        let update = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            manager.submit_update(command("u1", add("a", 1)), 200)
        }));
        assert!(update.is_err());
        assert!(manager.zone_view().unwrap().zones().is_err());
        manager.submit(set_retries("set", "4"), 300).unwrap();
        let view = manager.zone_view().unwrap();
        let status = &view.zones().unwrap()[&example_test()];
        assert_eq!(status.head, ZoneHead::Unsettled);
    }

    /// A writer that panics anywhere under the lock leaves a view that does not read, though it
    /// changed nothing that the view shows: what it changed is not known.
    #[test]
    fn a_panic_under_the_lock_leaves_a_view_that_does_not_read() {
        let (_dir, manager) = serving();
        assert!(manager.zone_view().unwrap().zones().is_ok());
        let panicked = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _applying = manager.hold_applying().unwrap();
                    panic!("a writer that fails");
                })
                .join()
        });
        assert!(panicked.is_err());
        assert!(manager.zone_view().unwrap().zones().is_err());
    }

    /// A slow read of the view holds no lock of the applier: a command lands while a reader
    /// keeps a view, and the reader then sees the view it loaded, whole.
    #[test]
    fn a_reader_of_the_view_holds_no_lock() {
        let (_dir, manager) = serving();
        let held = manager.zone_view().unwrap();
        let before = held.snapshot.revision;
        manager.submit(set_retries("set", "4"), 200).unwrap();
        assert_eq!(held.snapshot.revision, before);
        assert!(manager.zone_view().unwrap().snapshot.revision > before);
    }

    /// A head that changes with no new snapshot, as after an append that failed, builds the view
    /// again: the count of the heads moved.
    #[test]
    fn a_head_that_changes_alone_builds_the_view_again() {
        let (_dir, manager) = serving();
        let known = JournalPlace {
            journal: [7; 16],
            sequence: 1,
        };
        let applying = manager.hold_applying().unwrap();
        manager.set_head(&example_test(), Head::Unsettled { known });
        drop(applying);
        let view = manager.zone_view().unwrap();
        assert_eq!(
            view.zones().unwrap()[&example_test()].head,
            ZoneHead::Unsettled
        );
    }

    /// A count moves at each mutable borrow and at no shared one, poisoned or not.
    #[test]
    fn a_count_moves_at_each_change_alone() {
        let counted: Counted<Vec<u8>> = Counted::default();
        assert!(counted.lock().unwrap().is_empty());
        assert_eq!(counted.changes(), 0);
        counted.lock().unwrap().push(1);
        assert_eq!(counted.changes(), 1);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = counted.lock().unwrap();
            panic!("a holder that fails");
        }));
        assert_eq!(counted.changes(), 1);
        counted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(2);
        assert_eq!(counted.changes(), 2);
        assert_eq!(
            *counted.lock().unwrap_or_else(PoisonError::into_inner),
            [1, 2]
        );
    }
}
