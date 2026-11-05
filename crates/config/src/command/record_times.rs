//! The rows of `record_times.sqlite` that a change of a zone writes at its time (ADR-307,
//! `09-authoritative-zones/07-zone-types.md`, "The time a record last changed"). `zone` says which
//! identities a change sets and deletes; this gives them their time, in the range of `Refreshed`.
//!
//! The command applier writes them. The server start opens the store and judges the point of each
//! zone against the zone that it serves. As the lock of the applier goes, the drain writes what
//! the writers of that lock queued, and then the view is published, so the order of ADR-307
//! Decision 4, commit, store, view, holds for every writer. A known zone whose point moved with
//! nothing queued for it is unrepaired: its records show no time for the rest of the process, and
//! nothing more is written for it. A failure of the store does the same and never fails a change.
//! Task 4 repairs such a zone.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use state::record_times::{RecordTimes, Timed, TimedRow, TimesPoint, TimesStart, TimesWrite};
use zone::RecordTimesChange;

use super::ConfigManager;

/// The rows that one change writes: those it sets with their time, and those it deletes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimedRows {
    pub set: Vec<TimedRow>,
    pub deleted: Vec<[u8; 32]>,
}

impl TimedRows {
    /// The rows of `change` at `at`, in seconds since 1970. Where `at` is 0 or past the range of
    /// `Refreshed`, as a clock before 1970 gives, the change writes no time: each identity that it
    /// sets is deleted, so its record shows no time rather than the time before the change.
    pub fn at(change: &RecordTimesChange, at: u64) -> Self {
        let mut rows = Self {
            set: Vec::with_capacity(change.set().len()),
            deleted: change
                .deleted()
                .iter()
                .map(|identity| identity.octets())
                .collect(),
        };
        for set in change.set() {
            match Timed::new(set.ttl.seconds(), set.off, at) {
                Some(timed) => rows.set.push((set.identity.octets(), timed)),
                None => rows.deleted.push(set.identity.octets()),
            }
        }
        rows
    }

    /// The write of these rows, for `RecordTimes::write`.
    pub fn write(&self) -> TimesWrite<'_> {
        TimesWrite::Delta {
            set: &self.set,
            deleted: &self.deleted,
        }
    }
}

#[cfg(test)]
mod start_tests;

/// The rows and the point of one zone that this process knows. The rows are shared, so a change
/// that moves the point alone, such as a change of a setting, copies no row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownTimes {
    /// The point of the rows, or `None` where the store holds none for the zone yet.
    pub point: Option<TimesPoint>,
    pub rows: Arc<HashMap<[u8; 32], Timed>>,
}

/// What this process knows of the times of one zone.
#[derive(Debug, Clone)]
pub(super) enum Known {
    /// The rows are those of the zone at their point.
    Rows(Arc<KnownTimes>),
    /// The times of the zone are not known: a write failed, a change moved its point with nothing
    /// queued, or the start found its point anywhere but at the zone. Nothing is written for the
    /// zone in this process, and its records show no time until the repair of task 4.
    Unrepaired,
}

/// Where the store of this process stands (`07-zone-types.md`, task 3).
#[derive(Debug, Default)]
pub(super) enum Mode {
    /// No store: the command line, and a start before its open, where an adoption and a reconcile
    /// run. Nothing is queued or written, and the judgment of the start decides after them (review
    /// RT3-P-002).
    #[default]
    Unopened,
    /// The points are judged. The writers queue, and the drain writes.
    Ready(Arc<RecordTimes>),
    /// The store did not open for a cause outside the file, or a writer panicked under the lock.
    /// No zone has a time in this process, and nothing is written.
    Unavailable,
}

/// The state of the times of this process: the store, and what is known of each zone.
#[derive(Debug, Default)]
pub(super) struct TimesState {
    pub(super) mode: Mode,
    pub(super) zones: BTreeMap<zone::ZoneId, Known>,
}

impl TimesState {
    /// Stop the times of the process: a writer panicked under the lock, so what it changed is not
    /// known, and a zone that it made is in no map yet (review RT3-P-003, R-RT3-002). Nothing is
    /// written from now on, and no record shows a time.
    fn stop(&mut self) {
        self.mode = Mode::Unavailable;
        self.zones.clear();
    }
}

/// The digest of the files of zone `id` in a revision, for its point: each file of its directory
/// with the digest of the manifest, in the order of the paths. `files` is that list
/// ([`super::view::zone_files_of`]).
pub(super) fn files_digest(
    id: &zone::ZoneId,
    files: &[(std::path::PathBuf, [u8; 32])],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"tadoru/record-times/files/1");
    hasher.update(
        &u64::try_from(id.as_str().len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    hasher.update(id.as_str().as_bytes());
    hasher.update(&u64::try_from(files.len()).unwrap_or(u64::MAX).to_be_bytes());
    for (path, digest) in files {
        let path = path.as_os_str().as_encoded_bytes();
        hasher.update(&u64::try_from(path.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(path);
        hasher.update(digest);
    }
    *hasher.finalize().as_bytes()
}

/// Whether two points differ in their revision and its record alone.
fn moved_alone(stored: &TimesPoint, now: &TimesPoint) -> bool {
    stored.version == now.version && stored.files == now.files && stored.head == now.head
}

/// The warning of a zone whose times this process stops knowing (review RT3-P-009).
fn warn_unrepaired(id: &zone::ZoneId, cause: &str) {
    tracing::warn!(
        zone = %id,
        cause,
        "the change times of the records of the zone are not known from now on, so its records \
         show none. The zone answers as before"
    );
}

/// What the drain decided for one zone.
enum Decided {
    /// The new rows and point of the zone.
    Rows(Arc<KnownTimes>),
    /// The zone is unrepaired, for this cause.
    Unrepaired(String),
}

impl ConfigManager {
    /// Whether the store is ready, so that a writer queues.
    #[cfg(test)]
    pub(super) fn times_ready(&self) -> bool {
        matches!(
            self.times
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .mode,
            Mode::Ready(_)
        )
    }

    /// What this process knows of the times of zone `id`: `None` where it does not judge the
    /// zone, `Some(None)` where the zone is unrepaired. For a test.
    #[cfg(test)]
    pub(super) fn times_known(&self, id: &zone::ZoneId) -> Option<Option<Arc<KnownTimes>>> {
        let times = self
            .times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        times.zones.get(id).map(|known| match known {
            Known::Rows(rows) => Some(Arc::clone(rows)),
            Known::Unrepaired => None,
        })
    }

    /// Stop the times of the process: a writer panicked under the lock of the applier, before or
    /// after the commit of its change, so what it changed is not known (review RT3-P-003).
    pub(super) fn times_after_panic(&self) {
        let mut times = self
            .times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Mode::Ready(_) = times.mode {
            times.stop();
            tracing::error!(
                "a writer of the configuration failed, so no record shows a change time in this \
                 process. The zones answer as before"
            );
        }
    }

    /// Write what this lock changed into the store, as the lock goes and before the view is
    /// published (ADR-307 Decision 4). Where nothing changed since the last view, it reads nothing
    /// and changes nothing, so the view stays (review A-RT3-002). The point of each known zone may
    /// move alone, as a generation that keeps its records moves it, which one statement writes for
    /// every such zone. Any other move of a point is a change that wrote no time, and the zone is
    /// unrepaired.
    pub(super) fn times_drain(&self) {
        let (store, known) = {
            let times = self
                .times
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Mode::Ready(store) = &times.mode else {
                return;
            };
            if times.zones.is_empty() {
                return;
            }
            (Arc::clone(store), times.zones.clone())
        };
        let Some(view) = self.built_view() else {
            return;
        };
        if self
            .view
            .load()
            .as_ref()
            .is_some_and(|last| Arc::ptr_eq(last, &view))
        {
            return;
        }
        let decided = sweep(&store, &view, &known, &std::collections::BTreeSet::new());
        self.times_apply(decided);
    }

    /// Put what the drain decided in memory: a changed zone takes its new rows, and a zone that
    /// the drain found unrepaired is so from now on, with one warning. The state is borrowed to
    /// change only where something changed, so a drain that decided nothing builds no new view.
    fn times_apply(&self, decided: Vec<(zone::ZoneId, Decided)>) {
        if decided.is_empty() {
            return;
        }
        let mut times = self
            .times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (id, decided) in decided {
            let unrepaired = matches!(times.zones.get(&id), Some(Known::Unrepaired));
            match decided {
                Decided::Rows(rows) if !unrepaired => {
                    times.zones.insert(id, Known::Rows(rows));
                }
                Decided::Rows(_) => {}
                Decided::Unrepaired(cause) => {
                    if !unrepaired {
                        warn_unrepaired(&id, &cause);
                    }
                    times.zones.insert(id, Known::Unrepaired);
                }
            }
        }
    }

    /// Open the store of the times of the records and judge each point against the zones that the
    /// start serves (ADR-307 Decisions 7 and 9). The server calls it once, after the replay of the
    /// start published the zones, under the lock of the applier, so its judgment and the first
    /// view with times are one writer. A store that does not open leaves no time in this process.
    ///
    /// A zone keeps its rows where its point is the zone: the version of its records, the digest
    /// of its files and its head, and the revision and its record, or a later revision where each
    /// record from the point to it holds the same files of the zone (rule 0 of the repair). A zone
    /// with no point that the view gives a point starts with no rows. Any other zone is
    /// unrepaired: the rules of the repair that replay frames or read an older generation are task
    /// 4's.
    pub fn start_record_times(&self) {
        let start = match RecordTimes::open_at_start(&self.roots.state.path) {
            Ok(start) => start,
            Err(error) => {
                tracing::warn!(
                    %error,
                    "the store of the change times of records does not open, so no record shows \
                     one. The zones answer as before"
                );
                self.times
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .mode = Mode::Unavailable;
                return;
            }
        };
        if let state::record_times::TimesFound::Damaged { problem, moved } = &start.found {
            tracing::warn!(
                problem,
                moved = moved.len(),
                "the store of the change times of records is damaged, and was moved aside, so no \
                 record shows a time until it changes"
            );
        }
        let Ok(applying) = self.hold_applying() else {
            return;
        };
        let TimesStart { store, zones, .. } = start;
        let store = Arc::new(store);
        let judged = match self.built_view() {
            Some(view) => self.times_judge(&store, &view, zones),
            None => BTreeMap::new(),
        };
        let mut times = self
            .times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        times.zones = judged;
        times.mode = Mode::Ready(store);
        drop(times);
        drop(applying);
    }

    /// The judgment of the start for each zone of an operator of `view`, against `stored`, the
    /// rows and the point of each zone that the store holds (rule 0 of the repair). The points that
    /// rule 0 keeps at an older revision move to the revision of the view in one statement.
    fn times_judge(
        &self,
        store: &RecordTimes,
        view: &super::view::ZoneView,
        mut stored: BTreeMap<String, state::record_times::ZoneTimes>,
    ) -> BTreeMap<zone::ZoneId, Known> {
        let mut judged = BTreeMap::new();
        let mut moved = Vec::new();
        // Each record that rule 0 reads, once for every zone (review A-RT3-005).
        let mut records = RecordsRead::default();
        for zone in view
            .snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator)
        {
            let id = zone.id();
            let known = match (stored.remove(id.as_str()), view.times_point(id)) {
                (None, Some(_)) => Known::Rows(Arc::default()),
                (_, None) => Known::Unrepaired,
                (Some(held), Some(point)) if held.point == point => {
                    Known::Rows(Arc::new(KnownTimes {
                        point: Some(point),
                        rows: Arc::new(held.rows),
                    }))
                }
                (Some(held), Some(point))
                    if moved_alone(&held.point, &point)
                        && records.kept(self, id, &held.point, point.revision) =>
                {
                    moved.push(id.clone());
                    Known::Rows(Arc::new(KnownTimes {
                        point: Some(point),
                        rows: Arc::new(held.rows),
                    }))
                }
                (Some(_), Some(_)) => Known::Unrepaired,
            };
            if let Known::Unrepaired = known {
                warn_unrepaired(id, "its point is not the zone that the start serves");
            }
            judged.insert(id.clone(), known);
        }
        if let (Some(revision), Some(record)) = (Some(view.snapshot.revision), view.identity())
            && !moved.is_empty()
        {
            let names: Vec<&str> = moved.iter().map(zone::ZoneId::as_str).collect();
            if let Err(error) = store.move_points(&names, revision, record) {
                for id in &moved {
                    warn_unrepaired(id, &error.to_string());
                    judged.insert(id.clone(), Known::Unrepaired);
                }
            }
        }
        judged
    }
}

/// The records of the revisions that the judgment of the start reads, each read once: its files
/// of each zone, and what names it, or `None` where it does not read (review A-RT3-005).
#[derive(Default)]
struct RecordsRead {
    read: BTreeMap<u64, Option<RecordRead>>,
}

struct RecordRead {
    identity: [u8; 32],
    files: BTreeMap<zone::ZoneId, Vec<(std::path::PathBuf, [u8; 32])>>,
}

impl RecordsRead {
    fn of(&mut self, manager: &ConfigManager, revision: u64) -> Option<&RecordRead> {
        self.read
            .entry(revision)
            .or_insert_with(|| match manager.recorded_with_bytes(revision) {
                Ok(Some((record, bytes))) => Some(RecordRead {
                    identity: record.identity(&bytes),
                    files: super::view::zone_files_of(&record),
                }),
                _ => None,
            })
            .as_ref()
    }

    /// Whether every revision after the point `stored` of zone `id`, up to `current`, has its
    /// record, and each holds the files of the zone that the point names, and the record of the
    /// revision of the point is the one that it names: rule 0 of the repair, where no generation
    /// since the point changed the files of the zone. A revision that the prune removed proves
    /// nothing.
    fn kept(
        &mut self,
        manager: &ConfigManager,
        id: &zone::ZoneId,
        stored: &TimesPoint,
        current: u64,
    ) -> bool {
        if stored.revision >= current {
            return false;
        }
        if self.of(manager, stored.revision).map(|read| read.identity) != Some(stored.record) {
            return false;
        }
        (stored.revision + 1..=current).all(|revision| {
            self.of(manager, revision)
                .and_then(|read| read.files.get(id))
                .is_some_and(|files| files_digest(id, files) == stored.files)
        })
    }
}

/// The known zones that nothing in this lock wrote, judged against `view`: a point that moved in
/// its revision alone moves in one statement; a known zone that the view gives no point, or whose
/// point moved otherwise, is unrepaired. `written` are the zones that the queue of this lock
/// decided already.
fn sweep(
    store: &RecordTimes,
    view: &super::view::ZoneView,
    known: &BTreeMap<zone::ZoneId, Known>,
    written: &std::collections::BTreeSet<zone::ZoneId>,
) -> Vec<(zone::ZoneId, Decided)> {
    let mut decided = Vec::new();
    let mut moves: Vec<(zone::ZoneId, Arc<KnownTimes>)> = Vec::new();
    for (id, rows) in known {
        let Known::Rows(rows) = rows else {
            continue;
        };
        if written.contains(id) {
            continue;
        }
        match (rows.point, view.times_point(id)) {
            (Some(stored), Some(point)) if stored == point => {}
            (Some(stored), Some(point)) if moved_alone(&stored, &point) => moves.push((
                id.clone(),
                Arc::new(KnownTimes {
                    point: Some(point),
                    rows: Arc::clone(&rows.rows),
                }),
            )),
            // A zone that the store holds nothing of takes its rows from its first change.
            (None, Some(_)) => {}
            (_, None) => decided.push((
                id.clone(),
                Decided::Unrepaired("the view gives the zone no point".into()),
            )),
            (Some(_), Some(_)) => decided.push((
                id.clone(),
                Decided::Unrepaired("the zone changed, and its change wrote no time".into()),
            )),
        }
    }
    move_points(store, view, moves, &mut decided);
    decided
}

/// Move the points of `moves` to the revision of `view` and its record, in one statement.
fn move_points(
    store: &RecordTimes,
    view: &super::view::ZoneView,
    moves: Vec<(zone::ZoneId, Arc<KnownTimes>)>,
    decided: &mut Vec<(zone::ZoneId, Decided)>,
) {
    if moves.is_empty() {
        return;
    }
    let Some(record) = view.identity() else {
        decided.extend(
            moves
                .into_iter()
                .map(|(id, _)| (id, Decided::Unrepaired("the record does not read".into()))),
        );
        return;
    };
    let names: Vec<&str> = moves.iter().map(|(id, _)| id.as_str()).collect();
    match store.move_points(&names, view.snapshot.revision, record) {
        Ok(()) => decided.extend(
            moves
                .into_iter()
                .map(|(id, rows)| (id, Decided::Rows(rows))),
        ),
        Err(error) => decided.extend(
            moves
                .into_iter()
                .map(|(id, _)| (id, Decided::Unrepaired(error.to_string()))),
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use dns_proto::{Name, Ttl};
    use zone::{RecordIdentity, RecordTimesSet};

    use super::*;

    fn identity(target: &str) -> RecordIdentity {
        RecordIdentity::of_aname(
            &Name::from_text("home.arpa").unwrap(),
            &Name::from_text(target).unwrap(),
        )
    }

    /// One set at a lifetime of 300, turned off, and one deletion.
    fn change() -> RecordTimesChange {
        RecordTimesChange::new(
            vec![RecordTimesSet {
                identity: identity("set.example"),
                ttl: Ttl::new(300).unwrap(),
                off: true,
            }],
            vec![identity("gone.example")],
        )
    }

    /// The first and the last second of the range of `Refreshed` set the row with its lifetime, its
    /// off flag and its time. 0, the second past the range and the largest number give no time:
    /// the row that the change sets is deleted, after the deletions of the change. Breaks: keep the
    /// row out of range with no time; drop the deletions of the change.
    #[test]
    fn a_time_outside_the_range_of_refreshed_gives_no_time() {
        for at in [1, 253_402_300_799] {
            let rows = TimedRows::at(&change(), at);
            assert_eq!(
                rows,
                TimedRows {
                    set: vec![(
                        identity("set.example").octets(),
                        Timed::new(300, true, at).unwrap()
                    )],
                    deleted: vec![identity("gone.example").octets()],
                },
                "{at}"
            );
        }
        for at in [0, 253_402_300_800, u64::MAX] {
            assert_eq!(
                TimedRows::at(&change(), at),
                TimedRows {
                    set: vec![],
                    deleted: vec![
                        identity("gone.example").octets(),
                        identity("set.example").octets()
                    ],
                },
                "{at}"
            );
        }
    }

    /// The write is a delta of these rows.
    #[test]
    fn the_write_is_a_delta_of_the_rows() {
        let rows = TimedRows::at(&change(), 1_000);
        let TimesWrite::Delta { set, deleted } = rows.write() else {
            panic!("not a delta");
        };
        assert_eq!(
            (set, deleted),
            (rows.set.as_slice(), rows.deleted.as_slice())
        );
    }
}
