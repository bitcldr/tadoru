//! The rows of `record_times.sqlite` that a change of a zone writes at its time. `zone` says which
//! identities a change sets and deletes; this gives them their time, in the range of `Refreshed`.
//!
//! The command applier writes them. The server start opens the store and judges the point of each
//! zone against the zone that it serves. As the lock of the applier goes, the drain writes what the
//! writers of that lock queued, and then the view is published, so the order commit, store, view
//! holds for every writer. A known zone whose point moved with nothing queued for it is unrepaired:
//! its records show no time for the rest of the process, and nothing more is written for it. A
//! failure of the store does the same and never fails a change.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use tadoru_core::{Revision, UnixSeconds};

use state::record_times::{
    RecordTimes, Switch, Timed, TimedRow, TimesPoint, TimesStart, TimesWrite,
};
use zone::RecordTimesChange;

use super::ConfigManager;
use crate::command::ZonesHandle;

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
        let at = UnixSeconds::new(i64::try_from(at).unwrap_or(i64::MAX));
        for set in change.set() {
            match Timed::new(set.ttl.seconds(), Switch::from_off(set.off), at) {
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
mod generation_tests;
#[cfg(test)]
mod start_tests;
#[cfg(test)]
mod view_fixture;
#[cfg(test)]
mod view_tests;
#[cfg(test)]
mod writer_tests;

/// The rows and the point of one zone that this process knows. The rows are shared, so a change
/// that moves the point alone, such as a change of a setting, copies no row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownTimes {
    /// The point of the rows, or `None` where the store holds none for the zone yet.
    pub point: Option<TimesPoint>,
    pub rows: Arc<HashMap<[u8; 32], Timed>>,
}

impl KnownTimes {
    /// The time of the last change of the record `identity`, with lifetime `ttl` and off where
    /// `off` says so, in seconds since 1970. `None` where it has no row, or where its row holds
    /// another lifetime or another off flag, so a row that drifted from its record gives no time.
    pub fn modified_at(
        &self,
        identity: zone::RecordIdentity,
        ttl: dns_proto::Ttl,
        off: bool,
    ) -> Option<u64> {
        let timed = self.rows.get(&identity.octets())?;
        (timed.ttl() == ttl.seconds() && timed.off() == off)
            .then(|| u64::try_from(timed.at().value()).ok())
            .flatten()
    }
}

/// What this process knows of the times of one zone.
#[derive(Debug, Clone)]
pub(super) enum Known {
    /// The rows are those of the zone at their point.
    Rows(Arc<KnownTimes>),
    /// The times of the zone are not known: a write failed, a change moved its point with nothing
    /// queued, or the start found its point anywhere but at the zone. Nothing is written for the
    /// zone in this process, and its records show no time for the rest of the process.
    Unrepaired,
}

/// Where the store of this process stands.
#[derive(Debug, Default)]
pub(super) enum Mode {
    /// No store: the command line, and a start before its open, where an adoption and a reconcile
    /// run. Nothing is queued or written, and the judgment of the start decides after them.
    #[default]
    Unopened,
    /// The points are judged. The writers queue, and the drain writes.
    Ready(Arc<RecordTimes>),
    /// The store did not open for a cause outside the file, or a writer panicked under the lock.
    /// No zone has a time in this process, and nothing is written.
    Unavailable,
}

/// One change of the times of a zone, queued by its writer under the lock of the applier.
#[derive(Debug, Clone)]
pub(super) enum Pending {
    /// The rows of a frame, or of the diff of a generation.
    Rows(zone::ZoneId, TimedRows),
    /// Every row of a zone that a generation makes, in place of any it had.
    Whole(zone::ZoneId, Vec<TimedRow>),
    /// A change that keeps every record: a freeze, a prune of the journal, a generation that keeps
    /// the version of the zone. The point moves.
    Kept(zone::ZoneId),
    /// A generation dropped the zone: its rows and its point go.
    Deleted(zone::ZoneId),
    /// A writer that cannot say what it did to the times of the zone, such as a frame from a
    /// stopped stand-in of the zone: the zone is unrepaired.
    Unknown(zone::ZoneId),
}

impl Pending {
    fn zone(&self) -> &zone::ZoneId {
        match self {
            Self::Rows(zone, _)
            | Self::Whole(zone, _)
            | Self::Kept(zone)
            | Self::Deleted(zone)
            | Self::Unknown(zone) => zone,
        }
    }
}

/// The state of the times of this process: the store, what is known of each zone, and the queue
/// of the lock that runs.
#[derive(Debug, Default)]
pub(super) struct TimesState {
    pub(super) mode: Mode,
    pub(super) zones: BTreeMap<zone::ZoneId, Known>,
    pub(super) pending: Vec<Pending>,
    /// How many times the maps that a view shows changed. A view counts this, and not each queue,
    /// so a change builds the view once.
    pub(super) maps_changed: u64,
}

impl TimesState {
    /// The rows of each zone with known times, for a view.
    pub(super) fn maps(&self) -> BTreeMap<zone::ZoneId, Arc<KnownTimes>> {
        self.zones
            .iter()
            .filter_map(|(id, known)| match known {
                Known::Rows(times) => Some((id.clone(), Arc::clone(times))),
                Known::Unrepaired => None,
            })
            .collect()
    }

    /// Stop the times of the process: a writer panicked under the lock, so what it changed is not
    /// known, and a zone that it made is in no map yet. Nothing is written from now on, and no
    /// record shows a time.
    fn stop(&mut self) {
        self.mode = Mode::Unavailable;
        self.zones.clear();
        self.pending.clear();
        self.maps_changed += 1;
    }
}

/// What the changes of one zone in one lock fold into.
#[derive(Debug, Default)]
struct Folded {
    /// Each identity that the changes set or delete, the later change winning.
    rows: BTreeMap<[u8; 32], Option<Timed>>,
    /// The rows are every row of the zone: a generation made it, or dropped it and made it again.
    whole: bool,
    /// A generation dropped the zone, and nothing made it again yet.
    deleted: bool,
    /// A writer could not say what it did.
    unknown: bool,
}

impl Folded {
    /// Fold the next change of the zone in, in the order of the lock.
    fn add(&mut self, pending: Pending) {
        match pending {
            Pending::Rows(_, rows) => {
                self.rows
                    .extend(rows.deleted.into_iter().map(|digest| (digest, None)));
                self.rows.extend(
                    rows.set
                        .into_iter()
                        .map(|(digest, timed)| (digest, Some(timed))),
                );
            }
            Pending::Whole(_, rows) => {
                self.rows = rows
                    .into_iter()
                    .map(|(digest, timed)| (digest, Some(timed)))
                    .collect();
                self.whole = true;
                self.deleted = false;
            }
            Pending::Kept(_) => {}
            Pending::Deleted(_) => {
                self.rows.clear();
                self.whole = false;
                self.deleted = true;
            }
            Pending::Unknown(_) => self.unknown = true,
        }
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

/// The warning of a zone whose times this process stops knowing.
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
    /// The zone went with its rows.
    Gone,
    /// The zone is unrepaired, for this cause.
    Unrepaired(String),
}

#[cfg(test)]
thread_local! {
    /// A panic in the drain once it handled this many zones, for a test.
    pub(super) static PANIC_IN_DRAIN: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
    /// The write of the store fails for each zone, for a test.
    pub(super) static FAIL_WRITES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The deletion of a zone from the store fails, for a test.
    pub(super) static FAIL_DELETES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The deletions of a zone from the store, for a test.
    pub(super) static DELETES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Seconds that the applier adds to `finished_at` of a generation, so a test tells it from
    /// `received_at`.
    pub(super) static FINISHED_LATER: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
    /// `serve_append` queues nothing, as a writer that forgot its queue, for a test.
    pub(super) static SKIP_QUEUE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The rows that the writes of the store set or replaced, for a test.
    pub(super) static ROWS_WRITTEN: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A panic of the drain once it handled `handled` zones, for a test.
fn handled(handled: usize) {
    #[cfg(test)]
    if PANIC_IN_DRAIN.with(|at| at.get() == Some(handled)) {
        PANIC_IN_DRAIN.with(|at| at.set(None));
        panic!("a panic in the drain of the times, for a test");
    }
    let _ = handled;
}

impl crate::command::Locked<'_> {
    /// Queue `pending`, where the store is ready. Under the lock of the applier, right after the
    /// commit marker of the change.
    pub(super) fn times_queue(&self, pending: Pending) {
        let mut times = self
            .zone_book()
            .times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Mode::Ready(_) = times.mode {
            times.pending.push(pending);
        }
    }
}

impl crate::command::Locked<'_> {
    /// Queue the rows of the frames that zone `id` took, from `before`, the zone before them, to
    /// `after`. One frame gives its own rows. A run of steps that share one time, as the serial
    /// move writes, gives the diff of its ends at that time: each step names the SOA alone, and its
    /// serial moves ahead at each step, so the ends hold every change. A stopped zone holds none of
    /// its records, so a frame from one gives no rows, and the zone is unrepaired.
    pub(super) fn times_queue_frames(
        &self,
        id: &zone::ZoneId,
        (before, after): (&zone::Zone, &zone::Zone),
        frames: &[zone::journal::Transaction],
    ) {
        if !self.times_ready() {
            return;
        }
        #[cfg(test)]
        if SKIP_QUEUE.with(std::cell::Cell::get) {
            return;
        }
        let pending = match frames {
            _ if before.stopped().is_some() || after.stopped().is_some() => {
                Pending::Unknown(id.clone())
            }
            [] => Pending::Kept(id.clone()),
            [frame] => match before.record_times_change(after, frame) {
                Ok(change) => Pending::Rows(id.clone(), TimedRows::at(&change, frame.time)),
                Err(_) => Pending::Unknown(id.clone()),
            },
            [first, rest @ ..] if rest.iter().all(|frame| frame.time == first.time) => {
                Pending::Rows(
                    id.clone(),
                    TimedRows::at(&before.record_times_difference(after), first.time),
                )
            }
            _ => Pending::Unknown(id.clone()),
        };
        self.times_queue(pending);
    }
}

impl crate::command::Locked<'_> {
    /// Queue what a generation did to the times of each zone of an operator, from the snapshot
    /// `before` to `after`, with `v0` and `v1` the views before and after it and `at` its time, the
    /// `received_at` of its command. A zone whose version the generation kept keeps its rows;
    /// another takes the diff; a new zone, or a stub turned primary, takes every row; a zone that
    /// went, or a primary turned stub, loses them. A zone stopped on either side holds none of its
    /// records there, so its diff would name every record: it is unrepaired.
    pub(super) fn times_queue_generation(
        &self,
        (before, after): (Option<&crate::live::Snapshot>, &crate::live::Snapshot),
        (v0, v1): (
            Option<&super::view::ZoneView>,
            Option<&super::view::ZoneView>,
        ),
        at: i64,
    ) {
        if !self.times_ready() {
            return;
        }
        let at = u64::try_from(at).unwrap_or(0);
        fn operator(snapshot: &crate::live::Snapshot) -> BTreeMap<zone::ZoneId, &zone::Zone> {
            snapshot
                .zones
                .iter()
                .filter(|zone| zone.origin() == zone::Origin::Operator)
                .map(|zone| (zone.id().clone(), zone))
                .collect()
        }
        let old = before.map(operator).unwrap_or_default();
        let new = operator(after);
        for (id, zone) in &new {
            let version = |view: Option<&super::view::ZoneView>| {
                view.and_then(|view| view.records_version(id))
            };
            let pending = match old.get(id) {
                Some(_) if version(v0).is_some() && version(v0) == version(v1) => {
                    Pending::Kept(id.clone())
                }
                Some(was) if was.stopped().is_some() || zone.stopped().is_some() => {
                    Pending::Unknown(id.clone())
                }
                Some(was) => Pending::Rows(
                    id.clone(),
                    TimedRows::at(&was.record_times_difference(zone), at),
                ),
                None if zone.stopped().is_some() => Pending::Unknown(id.clone()),
                None => Pending::Whole(
                    id.clone(),
                    TimedRows::at(&zone.record_times_whole(), at).set,
                ),
            };
            self.times_queue(pending);
        }
        for id in old.keys().filter(|id| !new.contains_key(*id)) {
            self.times_queue(Pending::Deleted(id.clone()));
        }
    }
}

impl crate::command::Locked<'_> {
    /// Whether the store is ready, so that a writer queues.
    pub(super) fn times_ready(&self) -> bool {
        matches!(
            self.zone_book()
                .times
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
            .zone_book()
            .times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        times.zones.get(id).map(|known| match known {
            Known::Rows(rows) => Some(Arc::clone(rows)),
            Known::Unrepaired => None,
        })
    }

    /// Stop the times of the process: a writer panicked under the lock of the applier, before or
    /// after the commit of its change, so what it changed is not known.
    pub(super) fn times_after_panic(&self) {
        let mut times = self
            .zone_book()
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
    /// published. Where nothing changed since the last view, it reads nothing and changes nothing,
    /// so the view stays. The point of each known zone may move alone, as a generation that keeps
    /// its records moves it, which one statement writes for every such zone. Any other move of a
    /// point is a change that wrote no time, and the zone is unrepaired.
    ///
    /// Each zone of the queue takes one transaction of its rows and its new point. A failure sends
    /// its zones unrepaired, and fails no change. A panic of the drain itself stops the times of
    /// the process and loses the view, and goes no further: the change that it followed is
    /// committed, and its writer answers as it would.
    pub(super) fn times_drain(&self) {
        let (store, queued, known) = {
            let times = self
                .zone_book()
                .times
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Mode::Ready(store) = &times.mode else {
                return;
            };
            if times.zones.is_empty() && times.pending.is_empty() {
                return;
            }
            (
                Arc::clone(store),
                !times.pending.is_empty(),
                times.zones.clone(),
            )
        };
        let Some(view) = self.built_view() else {
            return;
        };
        let unchanged = self
            .view
            .load()
            .as_ref()
            .is_some_and(|last| Arc::ptr_eq(last, &view));
        if unchanged && !queued {
            return;
        }
        // The queue is taken only where it holds something, so a drain with nothing queued leaves
        // the count of changes alone.
        let pending = match queued {
            true => std::mem::take(
                &mut self
                    .zone_book()
                    .times
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .pending,
            ),
            false => Vec::new(),
        };
        let drained = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (mut decided, written) = decide(&store, &view, pending, &known);
            decided.extend(sweep(&store, &view, &known, &written, written.len()));
            decided
        }));
        match drained {
            Ok(decided) => {
                self.times_apply(decided);
                // The view of the drain, with the maps after it, which the publish takes up, so the
                // change builds one view.
                let times = self
                    .zone_book()
                    .times
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(after) = view.with_times(times.maps(), times.maps_changed) {
                    self.zone_book().view_prepared.store(Some(Arc::new(after)));
                }
            }
            Err(_) => {
                self.zone_book()
                    .times
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .stop();
                tracing::error!(
                    "the write of the change times of the records failed, so no record shows one \
                     in this process. The zones answer as before"
                );
                self.lose_view();
            }
        }
    }

    /// Put what the drain decided in memory: a changed zone takes its new rows, and a zone that
    /// the drain found unrepaired is so from now on, with one warning. The state is borrowed to
    /// change only where something changed, so a drain that decided nothing builds no new view.
    fn times_apply(&self, decided: Vec<(zone::ZoneId, Decided)>) {
        if decided.is_empty() {
            return;
        }
        let mut times = self
            .zone_book()
            .times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        times.maps_changed += 1;
        for (id, decided) in decided {
            let unrepaired = matches!(times.zones.get(&id), Some(Known::Unrepaired));
            match decided {
                Decided::Rows(rows) if !unrepaired => {
                    times.zones.insert(id, Known::Rows(rows));
                }
                Decided::Rows(_) => {}
                Decided::Gone => {
                    times.zones.remove(&id);
                }
                Decided::Unrepaired(cause) => {
                    if !unrepaired {
                        warn_unrepaired(&id, &cause);
                    }
                    times.zones.insert(id, Known::Unrepaired);
                }
            }
        }
    }
}

impl ZonesHandle<'_> {
    /// Open the store of the times of the records and judge each point against the zones that the
    /// start serves. The server calls it once, after the replay of the
    /// start published the zones, under the lock of the applier, so its judgment and the first
    /// view with times are one writer. A store that does not open leaves no time in this process.
    ///
    /// A zone keeps its rows where its point is the zone: the version of its records, the digest
    /// of its files and its head, and the revision and its record, or a later revision where each
    /// record from the point to it holds the same files of the zone (rule 0 of the repair). A zone
    /// with no point starts with no rows. Any other zone is unrepaired: the rules of the repair that replay frames or read an older generation are task
    /// 4's.
    pub fn start_record_times(self) {
        let start = match RecordTimes::open_at_start(&self.manager.roots.state.path) {
            Ok(start) => start,
            Err(error) => {
                tracing::warn!(
                    %error,
                    "the store of the change times of records does not open, so no record shows \
                     one. The zones answer as before"
                );
                self.manager
                    .hold_plain()
                    .locked()
                    .zone_book()
                    .times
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
        let Ok(applying) = self.manager.hold_applying() else {
            return;
        };
        let TimesStart { store, zones, .. } = start;
        let store = Arc::new(store);
        let judged = match applying.locked().built_view() {
            Some(view) => self.manager.times_judge(&store, &view, zones),
            None => BTreeMap::new(),
        };
        let mut times = applying
            .locked()
            .zone_book()
            .times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        times.zones = judged;
        times.maps_changed += 1;
        times.mode = Mode::Ready(store);
        drop(times);
        drop(applying);
    }
}

impl ConfigManager {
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
        // Each record that rule 0 reads, once for every zone.
        let mut records = RecordsRead::default();
        for zone in view
            .snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator)
        {
            let id = zone.id();
            let known = match (stored.remove(id.as_str()), view.times_point(id)) {
                // A zone that the store holds nothing of has no row to be wrong about. A zone that
                // waits stopped for a move of its serial gives no point until the move, and the
                // move takes its times from its candidate.
                (None, _) => Known::Rows(Arc::default()),
                (Some(_), None) => Known::Unrepaired,
                (Some(held), Some(point)) if held.point == point => {
                    Known::Rows(Arc::new(KnownTimes {
                        point: Some(point),
                        rows: Arc::new(held.rows),
                    }))
                }
                (Some(held), Some(point))
                    if moved_alone(&held.point, &point)
                        && records.kept(self, id, &held.point, point.revision.value()) =>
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
            if let Err(error) = store.move_points(&names, Revision::new(revision), record) {
                for id in &moved {
                    warn_unrepaired(id, &error.to_string());
                    judged.insert(id.clone(), Known::Unrepaired);
                }
            }
        }
        judged
    }
}

/// The records of the revisions that the judgment of the start reads, each read once: its files of
/// each zone, and what names it, or `None` where it does not read.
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
        let stored_revision = stored.revision.value();
        if stored_revision >= current {
            return false;
        }
        if self.of(manager, stored_revision).map(|read| read.identity) != Some(stored.record) {
            return false;
        }
        (stored_revision + 1..=current).all(|revision| {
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
    mut count: usize,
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
        handled(count);
        count += 1;
        match (rows.point, view.times_point(id)) {
            (Some(stored), Some(point)) if stored == point => {}
            (Some(stored), Some(point)) if moved_alone(&stored, &point) => moves.push((
                id.clone(),
                Arc::new(KnownTimes {
                    point: Some(point),
                    rows: Arc::clone(&rows.rows),
                }),
            )),
            // A zone that the store holds nothing of takes its rows from its first change, which
            // never takes a stopped stand-in as the zone before it.
            (None, _) => {}
            (Some(_), None) => decided.push((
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

/// What the queue `pending` of this lock writes against `view` and what is `known`, writing the
/// store as it goes: one transaction per zone of its rows and its new point. Gives what it decided,
/// and the zones that it handled, which the sweep passes over.
fn decide(
    store: &RecordTimes,
    view: &super::view::ZoneView,
    pending: Vec<Pending>,
    known: &BTreeMap<zone::ZoneId, Known>,
) -> (
    Vec<(zone::ZoneId, Decided)>,
    std::collections::BTreeSet<zone::ZoneId>,
) {
    let mut order: Vec<zone::ZoneId> = Vec::new();
    let mut folds: BTreeMap<zone::ZoneId, Folded> = BTreeMap::new();
    for pending in pending {
        let id = pending.zone().clone();
        folds
            .entry(id.clone())
            .or_insert_with(|| {
                order.push(id);
                Folded::default()
            })
            .add(pending);
    }
    let written: std::collections::BTreeSet<zone::ZoneId> = order.iter().cloned().collect();
    let mut decided = Vec::new();
    let mut moves = Vec::new();
    for (count, id) in order.into_iter().enumerate() {
        handled(count);
        let Some(fold) = folds.remove(&id) else {
            continue;
        };
        let current = match known.get(&id) {
            Some(Known::Unrepaired) => continue,
            Some(Known::Rows(rows)) => Arc::clone(rows),
            None => Arc::default(),
        };
        if fold.unknown {
            decided.push((
                id,
                Decided::Unrepaired("a writer could not say what it changed".into()),
            ));
            continue;
        }
        // A zone that the lock dropped and did not make again goes from the store. One that it made
        // again takes its rows whole, in one transaction.
        if fold.deleted {
            match delete(store, &id) {
                Ok(()) => decided.push((id, Decided::Gone)),
                Err(error) => decided.push((id, Decided::Unrepaired(error.to_string()))),
            }
            continue;
        }
        let current = match fold.whole {
            true => Arc::default(),
            false => current,
        };
        let Some(point) = view.times_point(&id) else {
            decided.push((
                id,
                Decided::Unrepaired("the view gives the zone no point".into()),
            ));
            continue;
        };
        match write_rows(store, &id, &current, fold.rows, &point) {
            Ok(Some(rows)) => decided.push((id, Decided::Rows(rows))),
            // The point moved in its revision alone, with no row: one statement for all such.
            Ok(None) => moves.push((
                id,
                Arc::new(KnownTimes {
                    point: Some(point),
                    rows: Arc::clone(&current.rows),
                }),
            )),
            Err(error) => decided.push((id, Decided::Unrepaired(error.to_string()))),
        }
    }
    move_points(store, view, moves, &mut decided);
    (decided, written)
}

/// The write of the rows `delta` of zone `id`, whose times are `current`, at `point`: `None` where
/// the delta is empty and the point moved in its revision alone, so a statement for all such zones
/// moves it. A zone with no point holds no row that this process trusts, so its first write
/// replaces what the store holds. Any other write is a delta, so a change that keeps every record,
/// such as a freeze, writes no row, and shares the rows.
fn write_rows(
    store: &RecordTimes,
    id: &zone::ZoneId,
    current: &Arc<KnownTimes>,
    delta: BTreeMap<[u8; 32], Option<Timed>>,
    point: &TimesPoint,
) -> Result<Option<Arc<KnownTimes>>, state::StoreError> {
    let Some(stored) = current.point else {
        let rows: HashMap<[u8; 32], Timed> = delta
            .into_iter()
            .filter_map(|(digest, timed)| Some((digest, timed?)))
            .collect();
        let list: Vec<TimedRow> = rows
            .iter()
            .map(|(digest, timed)| (*digest, *timed))
            .collect();
        write(store, id, TimesWrite::Whole { rows: &list }, point)?;
        return Ok(Some(Arc::new(KnownTimes {
            point: Some(*point),
            rows: Arc::new(rows),
        })));
    };
    if delta.is_empty() {
        if stored == *point {
            return Ok(Some(Arc::clone(current)));
        }
        if moved_alone(&stored, point) {
            return Ok(None);
        }
        write(
            store,
            id,
            TimesWrite::Delta {
                set: &[],
                deleted: &[],
            },
            point,
        )?;
        return Ok(Some(Arc::new(KnownTimes {
            point: Some(*point),
            rows: Arc::clone(&current.rows),
        })));
    }
    let mut rows = (*current.rows).clone();
    let mut set = Vec::new();
    let mut deleted = Vec::new();
    for (digest, timed) in delta {
        match timed {
            Some(timed) => {
                rows.insert(digest, timed);
                set.push((digest, timed));
            }
            None => {
                rows.remove(&digest);
                deleted.push(digest);
            }
        }
    }
    write(
        store,
        id,
        TimesWrite::Delta {
            set: &set,
            deleted: &deleted,
        },
        point,
    )?;
    Ok(Some(Arc::new(KnownTimes {
        point: Some(*point),
        rows: Arc::new(rows),
    })))
}

/// The deletion of zone `id` from the store, which a test can make fail.
fn delete(store: &RecordTimes, id: &zone::ZoneId) -> Result<(), state::StoreError> {
    #[cfg(test)]
    {
        if FAIL_DELETES.with(std::cell::Cell::get) {
            return Err(state::StoreError::Refused {
                problem: "a deletion of the times that fails, for a test".to_string(),
            });
        }
        DELETES.with(|deletes| deletes.set(deletes.get() + 1));
    }
    store.delete_zone(id.as_str())
}

/// One write of the store, which a test can make fail, and whose rows a test counts.
fn write(
    store: &RecordTimes,
    id: &zone::ZoneId,
    write: TimesWrite<'_>,
    point: &TimesPoint,
) -> Result<(), state::StoreError> {
    #[cfg(test)]
    {
        if FAIL_WRITES.with(std::cell::Cell::get) {
            return Err(state::StoreError::Refused {
                problem: "a write of the times that fails, for a test".to_string(),
            });
        }
        let rows = match write {
            TimesWrite::Delta { set, deleted } => set.len() + deleted.len(),
            TimesWrite::Whole { rows } => rows.len(),
        };
        ROWS_WRITTEN.with(|written| written.set(written.get() + rows));
    }
    store.write(id.as_str(), write, point)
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
    match store.move_points(&names, Revision::new(view.snapshot.revision), record) {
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
    use tadoru_core::UnixSeconds;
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
                        Timed::new(
                            300,
                            Switch::Off,
                            UnixSeconds::new(i64::try_from(at).unwrap())
                        )
                        .unwrap()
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
