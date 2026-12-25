//! The rows of the part `record_times` of the state file that a change of a zone writes at its
//! time. `zone` says which identities a change sets and deletes; this gives them their time, in the
//! range of `Refreshed`.
//!
//! The command applier writes them. The server start opens the part from the open of the state
//! file and judges the point of each zone against the zone that it serves. As the lock of the
//! applier goes, the drain writes what the writers of that lock queued, and then the view is
//! published, so the order commit, store, view holds for every writer. A known zone whose point
//! moved with nothing queued for it is unrepaired: its records show no time for the rest of the
//! process, and nothing more is written for it. A failure of the store does the same and never
//! fails a change. Nothing mends such a zone while the process runs. The next start keeps the times
//! of a zone only where it proves them, and deletes every other row before a writer comes.
//!
//! A delta never lands over rows of an older state. It needs a point in memory, which comes only
//! from the proof of a start or from a write that succeeded, and the first write of a zone with no
//! point replaces every row of the zone.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tadoru_core::{Revision, UnixSeconds};

use state::record_times::{
    RecordTimes, Switch, Timed, TimedRow, TimesHead, TimesPoint, TimesStart, TimesWrite,
};
use zone::RecordTimesChange;

use super::ConfigManager;
use crate::command::ZonesHandle;
use crate::command::applying::Purpose;
use crate::command::journal::book::times::ToDrain;

/// The rows that one change writes: those it sets with their time, and those it deletes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimedRows {
    pub set: Vec<TimedRow>,
    pub deleted: Vec<[u8; 32]>,
}

/// The time of a frame of a journal, which it holds as a `u64` of seconds, as a time of the wall
/// clock. A time past `i64::MAX` seconds is `i64::MAX`.
fn frame_time(time: u64) -> UnixSeconds {
    UnixSeconds::new(i64::try_from(time).unwrap_or(i64::MAX))
}

impl TimedRows {
    /// The rows of `change` at `at`, in seconds since 1970. Where `at` is 0 or past the range of
    /// `Refreshed`, as a clock before 1970 gives, the change writes no time: each identity that it
    /// sets is deleted, so its record shows no time rather than the time before the change.
    pub fn at(change: &RecordTimesChange, at: UnixSeconds) -> Self {
        let mut rows = Self {
            set: Vec::with_capacity(change.set().len()),
            deleted: change
                .deleted()
                .iter()
                .map(|identity| identity.octets())
                .collect(),
        };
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
mod clean_tests;
#[cfg(test)]
mod generation_tests;
#[cfg(test)]
mod proof_tests;
#[cfg(test)]
mod property_tests;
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
    ) -> Option<UnixSeconds> {
        let timed = self.rows.get(&identity.octets())?;
        // A time before 1970 gives none, as a time that a reader cannot show.
        (timed.ttl() == ttl.seconds() && timed.off() == off)
            .then(|| timed.at())
            .filter(|at| at.value() >= 0)
    }
}

/// What this process knows of the times of one zone.
#[derive(Debug, Clone)]
pub(super) enum Known {
    /// The rows are those of the zone at their point.
    Rows(Arc<KnownTimes>),
    /// The times of the zone are not known: a write failed, a change moved its point with nothing
    /// queued, or the start could not delete rows that it did not prove. Nothing is written for the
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
pub(super) fn warn_unrepaired(id: &zone::ZoneId, cause: &str) {
    tracing::warn!(
        zone = %id,
        cause,
        "the change times of the records of the zone are not known from now on, so its records \
         show none until the next start. The zone answers as before"
    );
}

/// The warning of a zone that serves and whose stored times the start deleted.
fn warn_cleaned(id: &zone::ZoneId) {
    tracing::warn!(
        zone = id.as_str(),
        "the stored change times of the records of the zone have no proof, so the start removed \
         them. A record shows a time again once it changes. The zone answers as before"
    );
}

/// What the drain decided for one zone.
pub(super) enum Decided {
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
    /// The deletions of a zone from the store that failed so, for a test.
    static FAILED_DELETES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The deletions of a zone from the store, for a test.
    pub(super) static DELETES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How long each deletion takes by the clock of the start, on top of its real time, for a test.
    pub(super) static DELETE_TAKES: std::cell::Cell<Duration> =
        const { std::cell::Cell::new(Duration::ZERO) };
    /// How far the deletions so far moved that clock ahead, for a test.
    static CLOCK_AHEAD: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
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
        self.zone_book().times_queue(pending);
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
                Ok(change) => {
                    Pending::Rows(id.clone(), TimedRows::at(&change, frame_time(frame.time)))
                }
                Err(_) => Pending::Unknown(id.clone()),
            },
            [first, rest @ ..] if rest.iter().all(|frame| frame.time == first.time) => {
                Pending::Rows(
                    id.clone(),
                    TimedRows::at(
                        &before.record_times_difference(after),
                        frame_time(first.time),
                    ),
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
        (before, after): (Option<&settings::live::Snapshot>, &settings::live::Snapshot),
        (v0, v1): (
            Option<&super::view::ZoneView>,
            Option<&super::view::ZoneView>,
        ),
        at: i64,
    ) {
        if !self.times_ready() {
            return;
        }
        // A time before 1970 is 0, which writes no time.
        let at = UnixSeconds::new(at.max(0));
        fn operator(snapshot: &settings::live::Snapshot) -> BTreeMap<zone::ZoneId, &zone::Zone> {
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
        self.zone_book().times_ready()
    }

    /// What this process knows of the times of zone `id`: `None` where it does not judge the
    /// zone, `Some(None)` where the zone is unrepaired. For a test.
    #[cfg(test)]
    pub(super) fn times_known(&self, id: &zone::ZoneId) -> Option<Option<Arc<KnownTimes>>> {
        self.zone_book().times_known(id)
    }

    /// Stop the times of the process: a writer panicked under the lock of the applier, before or
    /// after the commit of its change, so what it changed is not known.
    pub(super) fn times_after_panic(&self) {
        self.zone_book().times_after_panic();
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
        let Some(ToDrain {
            store,
            queued,
            known,
        }) = self.zone_book().times_to_drain()
        else {
            return;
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
            true => self.zone_book().times_take_pending(),
            false => Vec::new(),
        };
        let drained = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (mut decided, written) = decide(&store, &view, pending, &known);
            decided.extend(sweep(&store, &view, &known, &written, written.len()));
            decided
        }));
        match drained {
            Ok(decided) => {
                self.zone_book().times_apply(decided);
                // The view of the drain, with the maps after it, which the publish takes up, so the
                // change builds one view.
                self.zone_book().times_prepare(&view);
            }
            Err(_) => {
                self.zone_book().times_stop();
                tracing::error!(
                    "the write of the change times of the records failed, so no record shows one \
                     in this process. The zones answer as before"
                );
                self.lose_view();
            }
        }
    }
}

impl ZonesHandle<'_> {
    /// Take the part of the times of the records that the open of the state file at the start
    /// checked, `opened`, and judge each point against the zones that the start serves. The server
    /// calls it once, after the replay of the start published the zones, under the lock of the
    /// applier, so its judgment and the first view with times are one writer. A part that does not
    /// open leaves no time in this process.
    ///
    /// A zone keeps its rows only where the start proves them ([`RecordsRead::proved`]). The start
    /// deletes the rows of every other zone that the store holds, before the store opens for the
    /// writers: a zone with no proof, a stopped zone, and a zone that the running revision does not
    /// hold. Each writer of the zones starts after this, so none waits for the lock meanwhile.
    /// Where no revision is live, there is nothing to judge against, so the start deletes nothing
    /// and the times stay unavailable in this process.
    pub fn start_record_times(self, opened: Result<TimesStart, state::StoreError>) {
        let start = match opened {
            Ok(start) => start,
            Err(error) => {
                tracing::warn!(
                    %error,
                    "the times of records in the state file do not open, so no record shows one. \
                     The zones answer as before"
                );
                self.manager
                    .hold_plain()
                    .locked()
                    .zone_book()
                    .times_unavailable();
                return;
            }
        };
        if let state::record_times::TimesFound::Damaged { problem, moved } = &start.found {
            tracing::warn!(
                problem,
                moved = moved.len(),
                "the times of records in the state file are damaged, and the start made them \
                 again empty, so no record shows a time until it changes"
            );
        }
        let Ok(applying) = self.manager.hold_for(Purpose::Memory) else {
            return;
        };
        let TimesStart { store, zones, .. } = start;
        let store = Arc::new(store);
        let Some(view) = applying.locked().built_view() else {
            applying.locked().zone_book().times_unavailable();
            return;
        };
        let judged = self.manager.times_judge(&store, &view, zones);
        applying.locked().zone_book().times_open(judged, store);
        drop(applying);
    }
}

#[cfg(test)]
impl ZonesHandle<'_> {
    /// [`ZonesHandle::start_record_times`] as the server start runs it: the open of the state file
    /// first, then the part from its result.
    #[allow(clippy::expect_used)]
    pub(crate) fn start_record_times_as_a_start(self) {
        let opened = state::state_file::open_at_start(&self.manager.roots.state.path, &mut |_| {})
            .expect("the state file opens")
            .record_times();
        self.start_record_times(opened);
    }
}

impl ConfigManager {
    /// The judgment of the start for each zone of an operator of `view`, against `stored`, the
    /// rows and the point of each zone that the store holds. The proved points at an older revision
    /// move to the revision of the view in one statement. Then every zone of `stored` that is not
    /// proved goes from the store ([`clean`]).
    fn times_judge(
        &self,
        store: &RecordTimes,
        view: &super::view::ZoneView,
        mut stored: BTreeMap<String, state::record_times::ZoneTimes>,
    ) -> BTreeMap<zone::ZoneId, Known> {
        let mut judged = BTreeMap::new();
        let mut moved = Vec::new();
        let mut unproved = Vec::new();
        // Each record that the proof reads, once for every zone.
        let mut records = RecordsRead::default();
        for zone in view
            .snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator)
        {
            let id = zone.id();
            // A zone that the store holds nothing of has no row to be wrong about.
            let Some(held) = stored.remove(id.as_str()) else {
                judged.insert(id.clone(), Known::Rows(Arc::default()));
                continue;
            };
            // A stopped zone gives no point, so nothing proves its rows.
            let proved = view
                .times_point(id)
                .filter(|point| records.proved(self, id, &held.point, point));
            let Some(point) = proved else {
                unproved.push((id.clone(), zone.stopped().is_some()));
                continue;
            };
            if held.point != point {
                moved.push(id.clone());
            }
            judged.insert(
                id.clone(),
                Known::Rows(Arc::new(KnownTimes {
                    point: Some(point),
                    rows: Arc::new(held.rows),
                })),
            );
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
        // A stopped zone goes after each zone that serves.
        unproved.sort_by_key(|(_, stopped)| *stopped);
        judged.extend(clean(store, unproved, stored.keys()));
        judged
    }
}

/// How long the start asks for deletions of times that it did not prove, from the first of them.
/// The store has no limit on its rows, and the updates and the API of the server wait for this
/// step. A full set of zones takes about 2 s on a server. A deletion that began goes on to its end.
const CLEAN_FOR: Duration = Duration::from_secs(5);

/// Delete the rows and the points of `unproved` in its order, each with whether the zone is stopped,
/// then those of `gone`, the zones that the running revision does not hold. Each has a transaction
/// of its own. Give what is known of each zone of `unproved`. A deleted zone is known with no row,
/// as a new zone is, and the log names it where it serves.
///
/// The deletions stop at the first that fails, and once [`CLEAN_FOR`] passed. A zone of `unproved`
/// that then remains is unrepaired, and the next start judges it again. One of `gone` that remains
/// is in no map: where a generation makes it again, its first write replaces its rows.
fn clean<'a>(
    store: &RecordTimes,
    unproved: Vec<(zone::ZoneId, bool)>,
    gone: impl Iterator<Item = &'a String>,
) -> Vec<(zone::ZoneId, Known)> {
    let began = Instant::now();
    let mut stopped: Option<String> = None;
    let mut deleted = |zone: &str| -> Result<(), String> {
        if stopped.is_none() && ran(began) >= CLEAN_FOR {
            stopped = Some(String::from(
                "the start had no time left to remove the times that it did not prove",
            ));
        }
        if let Some(cause) = &stopped {
            return Err(cause.clone());
        }
        delete(store, zone).map_err(|error| stopped.insert(error.to_string()).clone())
    };
    let mut known = Vec::with_capacity(unproved.len());
    for (id, is_stopped) in unproved {
        let now = match deleted(id.as_str()) {
            Ok(()) => {
                if !is_stopped {
                    warn_cleaned(&id);
                }
                Known::Rows(Arc::default())
            }
            Err(cause) => {
                warn_unrepaired(&id, &cause);
                Known::Unrepaired
            }
        };
        known.push((id, now));
    }
    for zone in gone {
        if deleted(zone).is_err() {
            break;
        }
    }
    known
}

/// How long the deletions of the start ran since `began`, by a clock that a test can move.
fn ran(began: Instant) -> Duration {
    let ran = began.elapsed();
    #[cfg(test)]
    let ran = ran + CLOCK_AHEAD.with(std::cell::Cell::get);
    ran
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
    /// The marks of the journals of the zones.
    journals: Vec<crate::generation::ZoneMarks>,
    /// The zones that the record lists as marking no journal of theirs.
    unmarked: Vec<String>,
}

impl RecordsRead {
    fn of(&mut self, manager: &ConfigManager, revision: u64) -> Option<&RecordRead> {
        self.read
            .entry(revision)
            .or_insert_with(
                || match manager.recorded_with_bytes(Revision::new(revision)) {
                    Ok(Some((record, bytes))) => Some(RecordRead {
                        identity: record.identity(&bytes),
                        files: super::view::zone_files_of(&record),
                        journals: record.journals,
                        unmarked: record.unmarked,
                    }),
                    _ => None,
                },
            )
            .as_ref()
    }

    /// Whether the rows of zone `id` at the point `stored` are its times at `now`, the point of the
    /// zone that serves: the two are one point, or no generation between them changed the files of
    /// the zone, and nothing took a change back.
    fn proved(
        &mut self,
        manager: &ConfigManager,
        id: &zone::ZoneId,
        stored: &TimesPoint,
        now: &TimesPoint,
    ) -> bool {
        let current = now.revision.value();
        (stored == now || moved_alone(stored, now) && self.kept(manager, id, stored, current))
            && self.nothing_taken_back(manager, id, stored, current)
    }

    /// Whether nothing from the point `stored` of zone `id` to the revision `current` can have taken
    /// a change of the zone back.
    ///
    /// A point in a journal names the journal and the place in it, and its version covers every frame
    /// up to that place, so it never comes back. A point at the files names no place. A cut, a remake or a
    /// rollback with the server stopped gives the zone the same files again, and the write of a
    /// change between can be lost. Two facts rule that out:
    ///
    /// - The ledger holds no journal of the zone that was made under the revision of the point or a
    ///   later one, except the journal that the revision of the point marks. A cut and a remake each
    ///   make a journal, and so does the first change of a zone. A row that names no zone can be
    ///   the zone's, and a journal with no first revision can be of any time, so both count.
    /// - Each revision from the point to `current` marks the journal of the zone in the same way, or
    ///   lists the zone as unmarked in the same way. A rollback lists it.
    fn nothing_taken_back(
        &mut self,
        manager: &ConfigManager,
        id: &zone::ZoneId,
        stored: &TimesPoint,
        current: u64,
    ) -> bool {
        if stored.head != TimesHead::Files {
            return true;
        }
        let from = stored.revision.value();
        let standing = |read: &RecordRead| {
            (
                read.journals
                    .iter()
                    .find(|marks| marks.zone == id.as_str())
                    .cloned(),
                read.unmarked.iter().any(|zone| zone == id.as_str()),
            )
        };
        let Some(at) = self.of(manager, from).map(standing) else {
            return false;
        };
        let marked = at.0.as_ref().map(|marks| marks.base.journal);
        let Ok(journals) = manager.control.journals_of(id.as_str(), &[]) else {
            return false;
        };
        journals
            .iter()
            .filter(|made| Some(made.journal) != marked)
            .filter(|made| {
                made.row
                    .zone
                    .as_deref()
                    .is_none_or(|zone| zone == id.as_str())
            })
            .all(|made| {
                made.first_revision
                    .is_some_and(|first| first.value() < from)
            })
            && (from + 1..=current)
                .all(|revision| self.of(manager, revision).map(standing).as_ref() == Some(&at))
    }

    /// Whether every revision after the point `stored` of zone `id`, up to `current`, has its
    /// record, and each holds the files of the zone that the point names, and the record of the
    /// revision of the point is the one that it names: no generation since the point changed the
    /// files of the zone. The version alone does not say so, since a generation that changes the
    /// zone and a later one that puts the same records back give the same version. A revision that
    /// the prune removed proves nothing.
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
            match delete(store, id.as_str()) {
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

/// The deletion of `zone` from the store, which a test can make fail.
fn delete(store: &RecordTimes, zone: &str) -> Result<(), state::StoreError> {
    #[cfg(test)]
    {
        if FAIL_DELETES.with(std::cell::Cell::get) {
            FAILED_DELETES.with(|failed| failed.set(failed.get() + 1));
            return Err(state::StoreError::Refused {
                problem: "a deletion of the times that fails, for a test".to_string(),
            });
        }
        DELETES.with(|deletes| deletes.set(deletes.get() + 1));
        CLOCK_AHEAD.with(|ahead| ahead.set(ahead.get() + DELETE_TAKES.with(std::cell::Cell::get)));
    }
    store.delete_zone(zone)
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

    /// The time of a frame past `i64::MAX` seconds is the largest time, as the rows took it before
    /// they took a typed time. Break: a wrap to a negative time.
    #[test]
    fn a_frame_time_past_the_range_saturates() {
        assert_eq!(super::frame_time(u64::MAX), UnixSeconds::new(i64::MAX));
        assert_eq!(super::frame_time(7), UnixSeconds::new(7));
    }

    /// The first and the last second of the range of `Refreshed` set the row with its lifetime, its
    /// off flag and its time. A time before 1970, 0, the second past the range and the largest
    /// number give no time: the row that the change sets is deleted, after the deletions of the
    /// change. Breaks: keep the row out of range with no time; drop the deletions of the change.
    #[test]
    fn a_time_outside_the_range_of_refreshed_gives_no_time() {
        for at in [1, 253_402_300_799] {
            let rows = TimedRows::at(&change(), UnixSeconds::new(at));
            assert_eq!(
                rows,
                TimedRows {
                    set: vec![(
                        identity("set.example").octets(),
                        Timed::new(300, Switch::Off, UnixSeconds::new(at)).unwrap()
                    )],
                    deleted: vec![identity("gone.example").octets()],
                },
                "{at}"
            );
        }
        for at in [-1, 0, 253_402_300_800, i64::MAX] {
            assert_eq!(
                TimedRows::at(&change(), UnixSeconds::new(at)),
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
        let rows = TimedRows::at(&change(), UnixSeconds::new(1_000));
        let TimesWrite::Delta { set, deleted } = rows.write() else {
            panic!("not a delta");
        };
        assert_eq!(
            (set, deleted),
            (rows.set.as_slice(), rows.deleted.as_slice())
        );
    }
}
