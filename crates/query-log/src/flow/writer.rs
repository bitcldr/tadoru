//! The writer thread: the one writer of the files of the log.
//!
//! Once the start of its run synced the start frame, the writer gives the ids to the intake. Then,
//! each `FLUSH_EVERY`, or sooner where 4,096 rows or 4 MiB of rows wait, it appends the frames of
//! the rows that wait, the counts frames and the gap of the items that dropped, and covers them
//! with one sync, at most once a second. After the sync, the rows leave the chunks that wait in the
//! same swap that their frames enter the snapshot. At a stop it writes and syncs what waits, until
//! the limit of the stop ends.
//!
//! The frames since the last sync stay within [`RETRY_ROOM`]: past it, the rest waits for the next
//! turn. A write that fails is cut back and written again at the next turn. A sync that fails is cut
//! back to the last sync, and the frames since then are written again from memory and synced. A
//! cut, a write again or a second sync that fails stops the writes until a restart: nothing more
//! is written to any file of the log, so no frame is ever in two files.
//!
//! The groups of a counts frame stay in memory until a sync covers the frame, and where the writes
//! stop first, they are counted as dropped. A roll syncs the frames before its seal, so a seal that
//! fails leaves them synced and not counted. Where the limit of a stop ends, the writer syncs once
//! what it wrote, with no new append: each item is then on the disk or counted. No item that a
//! sync covered is counted. One limit stays: where the repair of a failed sync fails too, as a cut
//! that fails or a second sync that fails after the frames went to the file again, the frames
//! since the last sync can reach the disk and still be counted as dropped. A count then says more
//! than the log lost, never less.
//!
//! A panic of the writer or of the intake counts as a crash, and no exact count is kept after it:
//! the writes stop, and gaps of an unknown count cover the time of the loss.
//!
//! The writer also keeps the rollups. It counts each frame of rows or counts after its append,
//! and after the sync of a flush it closes each hour before the hour of the clock. Where the
//! clock is past the open hour, a row or a count group past the next hour of the rollups ends the
//! frames of the flush before it: after the sync, the hours before the hour before it close, or
//! those before the hour of the clock where that is earlier, and it goes at the next turn. A
//! question more than an hour ahead of the clock so counts into a correction. At a stop no close
//! comes, and the frames go on. The rows of a frame share one N of the sample, and a run frame
//! comes before them where the N of the segment differs. While a seal of the rollups waits, the
//! writer appends nothing, tries the close again each [`CLOSE_AGAIN`], and the intake drops each
//! item. A close of the start that waits goes again the same way, and the start then counts the
//! rest of its frames.

use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

#[cfg(test)]
mod metrics_tests;
#[cfg(test)]
mod months_tests;
mod redact;
mod retain;
#[cfg(test)]
mod room_tests;
mod view;
#[cfg(test)]
mod view_tests;

use super::counts::{forget_transports, frame_bound, merge_checked, merge_groups, split};
use super::held::Held;
use super::shared::{Chunk, Shared, State};
use super::{FLUSH_BYTES, FLUSH_EVERY, FLUSH_ROWS, PUBLISH_ROWS, RETRY_ROOM, TAKE_BOUND};
use super::{Settings, begin, panicked};
use crate::durable::Tree;
use crate::frame::{
    Body, CountGroup, Counters, Gap, GapCause, HeadBound, MAX_HEADER, Position, Row, Run,
    Unwritable,
};
use crate::handle::{Loss, Window};
use crate::index::{OpenNames, fresh_of};
use crate::part::{Ids, Part};
use crate::reads::Reads;
use crate::rollup::{
    Base, Closed, Found, Latest, LogFault, MonthRoom, OPEN_HOUR, Rollups, Runs, Segment,
    StartBound, StartError, hour_of, latest_of, target_before,
};
use crate::segment::{self, AppendError, MAX_SPAN_MS, OpenSegment, Rule, SegmentError, Start};
use crate::telemetry;
use crate::{HOUR_MS, OneIn};
pub(crate) use redact::TICK;
pub(crate) use retain::{Retain, not_in_full, uncounted};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::flow::writer";

/// The least time between two syncs of the writer. At a stop, only a step that failed waits for it
/// before it goes again.
pub const SYNC_GAP: Duration = Duration::from_secs(1);

/// How long the writer waits at a stop for the intake to hand it more, before it looks again.
const DRAIN_TICK: Duration = Duration::from_millis(10);

/// How long a close of the rollups whose seal found no room waits before it goes again.
pub const CLOSE_AGAIN: Duration = Duration::from_secs(60);

/// Why a step of the writer did not end.
#[derive(Debug)]
enum Fault {
    /// The step is tried again at the next turn: a write was cut back, or the next segment did not
    /// open.
    Again,
    /// The next segment did not open, for this reason, which no later try clears: a folder that
    /// the layer does not trust, a root that stopped, or a sync of a folder that failed. Each path
    /// but the job of a redaction tries again at the next turn, as for [`Self::Again`].
    Lasting(String),
    /// The frame cannot be encoded. Nothing was written.
    Unwritable(Unwritable),
    /// The writes stop until a restart, for this reason.
    Stop(String),
    /// The account of the log refused the step for room. Nothing was written, and the input of the
    /// turn drops.
    NoRoom,
}

/// How a pass of the counts frames, or of the rows frames, ended.
enum Pass {
    /// Each frame went, or waits for the next turn for a reason of its own.
    Written,
    /// An off of `store_clients` or of `store_names` came after the check of the pass: a frame
    /// went back with the frames after it, for a pass that holds no value of that switch.
    Stale,
}

/// Which switches cover a value that a body holds, so an off of that switch makes it wrong to
/// write. The two are found apart, so the check of one never waits on the other.
#[derive(Clone, Copy)]
struct Covered {
    /// A transport of a count, or a fact of a client of a row, in any of the six columns that
    /// `store_clients` covers: the address, the name and the group of the client, `via`, the
    /// group of a blocked row, and the transport.
    clients: bool,
    /// A value of a row that `store_names` covers, in any of its six columns.
    names: bool,
}

/// The switches that cover a value of `body`.
fn covered_of(body: &Body<'_>) -> Covered {
    match body {
        Body::Counts(groups) => Covered {
            clients: groups
                .iter()
                .any(|group| group.counters.transports.iter().any(|count| *count != 0)),
            names: false,
        },
        Body::Rows(rows) => Covered {
            clients: rows.iter().any(crate::frame::Row::holds_client),
            names: rows.iter().any(crate::frame::Row::holds_name),
        },
        _ => Covered {
            clients: false,
            names: false,
        },
    }
}

/// The turn that the writer takes next.
enum Turn {
    Flush,
    Drain,
    /// The limit of a stop ended before the writer wrote what waits: the end of the flow counts
    /// the rest.
    End,
    /// The writes stopped, as after a panic of the intake: the writer ends its turns at once.
    Stopped,
    /// A request of a redaction waits, or a step of the job is due.
    Job,
    /// The view of the open hour waits, and its time came.
    Publish,
}

pub(crate) struct Writer {
    shared: Arc<Shared>,
    tree: Tree,
    part: Part,
    store: [u8; 16],
    size_bound: u64,
    /// The segment that takes the appends, or none between a seal and the open of the next one.
    open: Option<OpenSegment>,
    /// The next segment whose head found no room: its file stands under its number, and the next
    /// open writes its head again in it, so no second file takes the number.
    head_waits: Option<Box<segment::HeadWaits>>,
    /// The roll of the reserve of a split whose head past the reserve waited for room: the number
    /// of that head, and the total of the numbers that it reserved. It holds only while that head
    /// waits or is the open segment; the reserve takes it, and drops it where another head stands.
    reserve_waits: Option<(u64, u64)>,
    next_number: u64,
    /// The entries of the open segment that the snapshot holds.
    published: usize,
    /// The names that the frames of the open segment past the snapshot added to its dictionary.
    unpublished_names: Vec<Box<str>>,
    /// The last id of the rows that a frame holds, synced or not.
    written: Option<u64>,
    /// The count groups that the writer took and did not write yet, one for each hour, and the
    /// bytes of all that it took and no sync covers yet.
    counts: BTreeMap<i64, Counters>,
    counts_bytes: usize,
    /// The count of the offs of `store_clients` at which the transports of `counts` were last
    /// checked.
    counts_offs: u64,
    /// The counts frames of the groups taken out of `counts` are being written: a seal in the
    /// middle frees none of their bytes.
    writing_counts: bool,
    /// The drops that the writer took and did not write yet.
    dropped: Option<Window>,
    /// The groups of the counts frames that the writer appended and that no sync covers yet: a
    /// stop of the writes counts their questions as lost.
    appended: Vec<CountGroup>,
    /// When the last flush began, by the monotonic clock of the flow.
    last_flush: Duration,
    /// A step failed and is tried again after [`SYNC_GAP`].
    again: bool,
    /// Frames wait past [`RETRY_ROOM`] for the next turn, after the sync of this one. At a stop the
    /// next turn comes at once.
    more: bool,
    /// The days of the stats, for the late questions of the rollups.
    stats_days: u32,
    /// The rollups, where they write in this run. Where they go, the slot of the view empties.
    rollups: Option<Rollups>,
    /// Whether the view of the open hour waits for a build, and when the last one was.
    view: view::Publish,
    /// The run of the rows of the open segment, or none where it is not known: the next frame of
    /// rows then has a run frame before it.
    runs: Option<Runs>,
    /// The N of the frame of rows that an append holds, for the run frame of a new segment.
    rows_one_in: Option<OneIn>,
    /// A seal of the rollups waits for room: the close goes again at this time of the monotonic
    /// clock, and nothing is appended until it passes.
    seal_waits: Option<Duration>,
    /// The closes of the rollups in this run, past the end of the hour of the due of a job at step
    /// 3.8, that waited for a reason other than a backup, as a seal with no room or a lock that
    /// does not open. Step 3.8 counts each one as a try.
    close_failures: u64,
    /// A close stopped for a backup with nothing of it on the disk: it goes again at this time of
    /// the monotonic clock. No barrier: the flush and the intake go on.
    busy_again: Option<Duration>,
    /// The reason that the make of the lock of the month files failed, until a make or a hold of
    /// it works. The health says it while no other reason makes a close wait.
    lock_unmade: Option<String>,
    /// A row or a count group past the next hour of the rollups waits: after the sync of this
    /// flush, the hours before this hour close.
    close_first: Option<i64>,
    /// The account, the floor of coverage and the segments of retention.
    retain: Retain,
    /// A step of this flush found no room, so the rest of its input dropped.
    short: bool,
    /// This flush wrote a frame of input.
    wrote_input: bool,
    /// A close of the rollups ended `Done`, or they started: the next turn of the prune looks at
    /// the month files too.
    months_due: bool,
    /// A backup held the lock at the trim of `set-aside/` of the start, and the folder holds more
    /// than the whole bound of the log: each turn of the prune tries the trim again.
    aside_due: bool,
    /// A close or the start of the rollups holds them, apart from the writer.
    closing: bool,
    /// The bound of the rollups at the time that a close took them. A segment that opens in the
    /// close takes it. The start of the rollups saves the bound from the data, as its frames wait
    /// for their count.
    taken_bound: HeadBound,
    /// The start opened its segment with no bound, and the bound roll has not run yet.
    bound_owed: bool,
    /// The latest hour of a question of the frames past the position that the last valid seal of
    /// the start covers: from the read of the start, raised by each frame of input that the writer
    /// appends.
    latest: Latest,
    /// The base of the bound from the data, where the start had one: the open hour after its last
    /// valid seal, or the bound of the first head past a gap that it met.
    data_base: Option<Base>,
    /// The segments that a prune deleted while a close held the rollups: they forget them at
    /// their next append, before their daily lists, or once the close ends.
    forgotten: Vec<u64>,
    /// The redaction: the state of the job, with its hold of `prune.lock`.
    redaction: redact::Redaction,
    /// The account of the month files in memory mode. None on the disk.
    room: Option<Arc<MonthRoom>>,
    /// A try of the window of the purge of the job runs now: its step 3.3 to 3.6, the write of
    /// its boundary, or a try of its 3.8.
    window: bool,
    /// A try of the job runs the closes of the start of the rollups now, at its step 3.1 or 3.8,
    /// in memory mode.
    replay_try: bool,
    /// The month of the file that holds the newest seal of the log, as the start found it and the
    /// rollups keep it. It stays when the rollups stop, so a prune by room with the rollups off
    /// keeps that file also after a step of the clock back.
    last_sealed_file: Option<(i32, u8)>,
    /// The reads of the run, whose catalog the writer feeds at each open of a segment. `retain`
    /// feeds it at each seal, delete and rewrite.
    reads: Arc<Reads>,
    /// A count of rows does not read the open segment in full: the start took it up with bytes that
    /// no frame covers, or a stop of the writes left frames or bytes in it that no snapshot holds,
    /// and no seal of the run sealed it since. It outlives the handle of the segment, which a stop
    /// of the writes drops while the file stays on the disk, and a later start takes it up.
    open_not_in_full: bool,
}

/// Whether the frames of `open` leave bytes that no frame covers, as damaged bytes that the start
/// kept in the segment that it took up: the check of the seal for its mark of damage. A count of
/// rows then does not read the segment in full.
pub(super) fn untiled(open: &OpenSegment) -> bool {
    !segment::tiles(open.entries(), open.written_end)
}

/// Run the writer: the start of its run, its turns until a stop, and the hand back of what it did
/// not write, so the end of the flow counts it. A panic of the writer, or of the intake, counts as
/// a crash: the writes stop, and the gaps of the panic cover the time from the least time that the
/// panic can lose to the stop, or to the largest such time where it is later.
pub(crate) fn run(
    shared: Arc<Shared>,
    (tree, part_at): (Tree, super::PartAt),
    (settings, reads): (&Settings, Arc<Reads>),
    waker: std::sync::mpsc::SyncSender<super::Item>,
) {
    #[cfg(test)]
    if let Some(recorder) = recorder_of(&tree) {
        return metrics::with_local_recorder(&*recorder, || {
            run_writer(shared, (tree, part_at), (settings, reads), waker);
        });
    }
    run_writer(shared, (tree, part_at), (settings, reads), waker);
}

/// The recorder of the metrics that a test gives the writer of each start on the tree of a root,
/// as the writer thread records into no recorder of the test thread.
#[cfg(test)]
pub(crate) static RECORDERS: std::sync::Mutex<
    Vec<(std::path::PathBuf, Arc<dyn metrics::Recorder + Send + Sync>)>,
> = std::sync::Mutex::new(Vec::new());

/// The recorder that a test gave the writer of a start on `tree`.
#[cfg(test)]
fn recorder_of(tree: &Tree) -> Option<Arc<dyn metrics::Recorder + Send + Sync>> {
    RECORDERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(path, _)| path == tree.path())
        .map(|(_, recorder)| Arc::clone(recorder))
}

/// [`run`], in the recorder of the metrics of the thread.
fn run_writer(
    shared: Arc<Shared>,
    (tree, part_at): (Tree, super::PartAt),
    (settings, reads): (&Settings, Arc<Reads>),
    waker: std::sync::mpsc::SyncSender<super::Item>,
) {
    let _end = End(Arc::clone(&shared));
    let (size_bound, stats_days) = (settings.size_bound, settings.stats_days);
    let fresh: [u8; 16] = rand::random();
    // The start set the barrier of the reads: it opens first where no job file is there. A stop
    // that came first keeps it shut, as no open of a stopped flow clears the bit.
    if begin::job_absent(&shared, &tree) {
        shared.barrier().open_unchanged();
    }
    // The account first: no step of the start grows a file of the log outside it.
    let policy = crate::retention::Policy::of(settings.log_bytes, size_bound);
    let account = match shared.on_disk(|| crate::retention::bind(&tree, policy)) {
        Ok(account) => account,
        Err(error) => return stop(&shared, format!("the account of the log: {error}")),
    };
    if let Some(room) = account.aside_room() {
        shared.damaged.note_room(room);
    }
    // The month files come first: the start of the log writes no frame at a position that a seal
    // covers.
    let found = match shared.on_disk(|| Found::read(&tree)) {
        Ok(found) => found,
        Err(error) => return stop(&shared, format!("the month files of the rollups: {error}")),
    };
    let covered = found.covered;
    shared.on_disk(|| crate::retention::warn_room(&tree, &account, stats_days));
    // In memory mode the month files keep to their half of the room, on the pages of the tree.
    let room = match settings.rollups_bytes {
        None => None,
        Some(half) => match shared.on_disk(|| tree.block_size()) {
            Ok(page) => Some(Arc::new(MonthRoom::new(half, page))),
            Err(error) => return stop(&shared, format!("the room of the month files: {error}")),
        },
    };
    let retain = Retain::new(account, settings.retention_days, &found);
    let mut tree = Some(tree);
    let mut writer = None;
    let served = panic::catch_unwind(AssertUnwindSafe(|| {
        serve(
            &shared,
            (&mut tree, &mut writer),
            (fresh, &part_at, Arc::clone(&reads)),
            (size_bound, stats_days, found, retain, room),
            waker,
        );
    }));
    if served.is_err() {
        panicked::mark(&shared, panicked::WRITER);
    }
    let Some(&at) = shared.panicked.get() else {
        return;
    };
    // What the writer held can be half changed by the panic. Of it, only the tree is kept, and the
    // log is read again from the disk.
    let Some(tree) = tree.or_else(|| writer.take().map(Writer::into_tree)) else {
        return;
    };
    drop(writer);
    // The writer held frames since the start, so the bound of the start no longer holds.
    let start = Start {
        store: fresh,
        now: shared.clock.wall_ms(),
        covered,
        size_bound,
        bound: HeadBound::Unknown,
    };
    panicked::recover(&shared, (&tree, &reads), &start, at);
}

/// The start of the run, then the turns of the writer and its hand back. The tree leaves `tree`
/// only for the writer in `slot`, so a panic leaves it in one of the two.
fn serve(
    shared: &Arc<Shared>,
    (tree, slot): (&mut Option<Tree>, &mut Option<Writer>),
    (fresh, part_at, reads): ([u8; 16], &super::PartAt, Arc<Reads>),
    bounds: (u64, u32, Found, Retain, Option<Arc<MonthRoom>>),
    waker: std::sync::mpsc::SyncSender<super::Item>,
) {
    let (size_bound, stats_days, mut found, mut retain, room) = bounds;
    // The splits of a job of a redaction whose places are named, from a read of its file before
    // the start of the log, so the prunes of the start take no source and no part of them. The read
    // tries again where it failed for a while, and stops the start where no try clears it. A file
    // that does not read holds none: the read below decides what the job is.
    let Some(peek) = tree.as_ref().and_then(|tree| begin::read_job(shared, tree)) else {
        return;
    };
    if let super::redact::Found::Job(job) = &peek {
        retain.hold_named(job);
        // The record of the files that the job deleted bounds the heads of the start too, before
        // the start of the log writes the first of them.
        found.gone.clone_from(&job.gone);
    }
    // The bound of the heads of the start, read by each try of the start of the log after its
    // prunes and before it writes anything.
    let mut bound = StartBound::UNKNOWN;
    let Some(ready) = tree.as_ref().and_then(|tree| {
        begin::start(
            shared,
            (tree, part_at),
            fresh,
            (size_bound, &found),
            (&mut retain, &mut bound),
        )
    }) else {
        return;
    };
    // The job of a redaction, read before the rollups start, so the start purges for it.
    let Some(job) = tree.as_ref().and_then(|tree| begin::read_job(shared, tree)) else {
        return;
    };
    if let super::redact::Found::Job(job) = &job {
        retain.hold_named(job);
    }
    let Some(tree) = tree.take() else {
        return;
    };
    let (part, store, open, ids, segments, known) = ready;
    retain.started(known);
    // The parts of a split that the job names stay out of the catalog until their segment is
    // written again: their rows are in that segment too.
    if let super::redact::Found::Job(job) = &job {
        let reserves: Vec<(u64, u64)> = job
            .split
            .iter()
            .map(|split| (split.first, split.last()))
            .collect();
        retain.stage(&reserves);
    }
    let writer = slot.insert(Writer::started(
        Arc::clone(shared),
        tree,
        (part, store, size_bound),
        open,
        (retain, reads),
    ));
    writer.stats_days = stats_days;
    writer.room = room;
    writer.latest = bound.latest;
    writer.data_base = bound.base;
    // A head of the start with no bound rolls once a bound is known, also where the rollups do
    // not start.
    writer.bound_owed = writer
        .open
        .as_ref()
        .is_some_and(|open| !open.bound().is_known());
    writer.last_sealed_file = found.months.last_file();
    writer.redaction.wake_with(waker);
    writer.resume(job);
    let purge = writer.redaction.start_purge();
    let shared = Arc::clone(shared);
    // The lock of the month files is there before any close, and before the start of the
    // rollups can return early, so a backup after any start finds it.
    if let Err(error) = crate::backup::make_lock(writer.tree.path()) {
        let why = crate::backup::lock_failed(writer.tree.path(), &error);
        tracing::warn!(target: TARGET, %why, "the lock of the month files was not made, and each close waits for it");
        shared.set_rollups_waits(Some(why.clone()));
        writer.lock_unmade = Some(why);
    }
    shared.on_disk(|| writer.start_rollups(found, segments, purge.as_ref()));
    // A start of the rollups that stopped the writes gives no ids: a read of the run then ends,
    // and no page or count reads a run with no open segment as an empty log.
    if shared.stopped.get().is_some() {
        writer.hand_back();
        return;
    }
    writer.give(ids);
    writer.serve();
    writer.hand_back();
}

/// The end of the writer thread, also in a panic that the writer did not catch, as one in the
/// writes after a panic. The thread says that it ended only after this.
struct End(Arc<Shared>);

impl Drop for End {
    fn drop(&mut self) {
        let shared = &self.0;
        if std::thread::panicking() {
            stop(shared, panicked::WRITER.to_owned());
        }
        // A flow that stops leaves its reads refused: a later flow on the tree can run a job.
        if shared.is_stopping() {
            shared.barrier().shut();
        }
        shared.starting.store(false, Ordering::Release);
        shared.writer_ended.store(true, Ordering::Release);
        {
            let _state = shared.lock();
            shared.turned.notify_all();
        }
        shared.end_thread();
    }
}

/// Stop the writes for `why`. Nothing more is written to a file of the log until a restart.
pub(super) fn stop(shared: &Shared, why: String) {
    tracing::error!(target: TARGET, %why, "the query log writes nothing more until a restart");
    let _ = shared.stopped.set(why);
    shared.turned.notify_all();
}

pub(super) fn stopped<T>(shared: &Shared, why: String) -> Option<T> {
    stop(shared, why);
    None
}

impl Writer {
    /// The writer of a run that started: `held` is the part, the store and the size of a
    /// segment. [`Self::give`] then gives the ids to the intake.
    pub(super) fn started(
        shared: Arc<Shared>,
        tree: Tree,
        held: (Part, [u8; 16], u64),
        open: OpenSegment,
        (mut retain, reads): (Retain, Arc<Reads>),
    ) -> Self {
        let (part, store, size_bound) = held;
        // The catalog of the reads takes the log of the start before any close of the start of
        // the rollups can roll, and before the ids, so no read of the run sees it empty.
        retain.feed(Arc::clone(&reads));
        reads.catalog().opened(open.number(), open.place());
        let open_not_in_full = untiled(&open);
        retain.feed_uncounted(open_not_in_full);
        let last_flush = shared.clock.mono();
        let limit = retain.account.policy().limit;
        let aside_due = retain
            .account
            .aside_room()
            .is_some_and(|room| room.trim_waits(limit));
        Self {
            shared,
            tree,
            part,
            store,
            size_bound,
            next_number: open.number() + 1,
            published: open.entries().len(),
            unpublished_names: Vec::new(),
            open: Some(open),
            head_waits: None,
            reserve_waits: None,
            written: None,
            counts: BTreeMap::new(),
            counts_bytes: 0,
            counts_offs: 0,
            writing_counts: false,
            dropped: None,
            last_flush,
            appended: Vec::new(),
            again: false,
            more: false,
            stats_days: 0,
            rollups: None,
            view: view::Publish::default(),
            runs: None,
            rows_one_in: None,
            seal_waits: None,
            close_failures: 0,
            busy_again: None,
            lock_unmade: None,
            close_first: None,
            retain,
            short: false,
            wrote_input: false,
            months_due: false,
            aside_due,
            closing: false,
            taken_bound: HeadBound::Unknown,
            bound_owed: false,
            latest: Latest::Unknown,
            data_base: None,
            forgotten: Vec::new(),
            redaction: redact::Redaction::default(),
            room: None,
            window: false,
            replay_try: false,
            last_sealed_file: None,
            reads,
            open_not_in_full,
        }
    }

    /// What retention keeps of the segments, and the open segment, for a test of the feed.
    #[cfg(test)]
    pub(super) fn fed(&self) -> (&Retain, Option<&OpenSegment>) {
        (&self.retain, self.open.as_ref())
    }

    /// The start of the rollups: the counting rebuilt from the log past the seals, and the close
    /// of the hours that are past. A month file of a later version, or a segment that does not
    /// read to its end, leaves the rollups off for the run: the log goes on, and no seal is
    /// written. A close of the start that waits goes again from the writer, as any seal that waits.
    fn start_rollups(
        &mut self,
        found: Found,
        segments: Vec<Segment>,
        purge: Option<&(Vec<crate::Column>, Option<u64>)>,
    ) {
        // The reason of a start that failed takes the place of one before it, as a start that a
        // redaction owes runs while the rollups are off.
        let off = |shared: &Shared, why: String| {
            tracing::warn!(target: TARGET, %why, "the rollups write nothing in this run");
            shared.restop_rollups(why);
        };
        if let Some(month) = found.months.last_file() {
            self.last_sealed_file = Some(month);
        }
        if let Some(why) = found.kept() {
            return off(&self.shared, why);
        }
        // The record of the job in work: each file that it deleted, with the hours of its questions.
        // It raises the latest hour of a question that the heads of each later roll bound.
        let mut found = found;
        found.gone = self.redaction.start_gone();
        self.latest = crate::rollup::with_gone(self.latest, &found.gone, None);
        let now = self.shared.clock.wall_ms();
        self.closing = true;
        // The frames of the start wait for their count, so a roll in its closes takes the bound
        // from the data.
        self.taken_bound = self.data_bound();
        let purge = purge.map(|(columns, boundary)| (columns.as_slice(), *boundary));
        // A job in work keeps no copy of a month file in `set-aside/`, with a purge or not: a
        // request that purges can still join it, and its step 1 does not run again.
        let copy = !self.redaction.in_work();
        let sink = Arc::clone(&self.shared.damaged);
        let started = Rollups::start_into(
            found,
            segments,
            (now, OPEN_HOUR, self.stats_days),
            (purge, copy),
            self,
            &sink,
        );
        self.closing = false;
        let forgotten = std::mem::take(&mut self.forgotten);
        match started {
            Ok(mut rollups) => {
                rollups.carry_gone(self.redaction.gone_hours());
                for number in forgotten {
                    rollups.forget_segment(number);
                }
                self.take_runs(&mut rollups);
                self.retain.closed(rollups.take_committed());
                self.last_sealed_file = rollups.last_sealed_file();
                self.set_rollups(Some(rollups));
                self.bound_owed = self
                    .open
                    .as_ref()
                    .is_some_and(|open| !open.bound().is_known());
                self.close(now, None);
            }
            Err(StartError::Stop(why)) => self.stop(why),
            Err(error) => off(&self.shared, format!("the start of the rollups: {error}")),
        }
    }

    /// The run of the rows at the end of the segment that the start of `rollups` read last, once
    /// it counted every frame: where that segment is still the open one. A close of the start
    /// can seal it, and the next one starts at one in 1.
    fn take_runs(&mut self, rollups: &mut Rollups) {
        if let Some((number, runs)) = rollups.take_runs()
            && self
                .open
                .as_ref()
                .is_some_and(|open| open.number() == number)
        {
            self.runs = Some(runs);
        }
    }

    /// Close the hours of the rollups before the hour of `now`, or before `target` where it is
    /// given. A seal that waits goes again after [`CLOSE_AGAIN`], and the intake drops each item
    /// until it passes. The frames that the start has left count first.
    fn close(&mut self, now: i64, target: Option<i64>) {
        self.close_by(now, target, false);
    }

    /// The early seal of the open hour for a redaction, as a close: none where the rollups do
    /// not write, or the day has no early seal left.
    fn close_early(&mut self, now: i64) -> Option<Closed> {
        self.close_by(now, None, true)
    }

    /// [`Self::close`], or the early seal of the open hour where `early`.
    fn close_by(&mut self, now: i64, target: Option<i64>, early: bool) -> Option<Closed> {
        let mut rollups = self.rollups.take()?;
        let shown = view::shown(&rollups);
        self.busy_again = None;
        self.closing = true;
        self.taken_bound = self.rollups_bound(&rollups);
        let closed = match (target, early) {
            (_, true) => rollups.close_early(self, now).ok(),
            (Some(target), false) => Some(rollups.close_to(self, now, target)),
            (None, false) => Some(rollups.close(self, now)),
        };
        self.closing = false;
        for number in std::mem::take(&mut self.forgotten) {
            rollups.forget_segment(number);
        }
        self.take_runs(&mut rollups);
        self.retain.closed(rollups.take_committed());
        self.shared.no_room.store(rollups.full(), Ordering::Release);
        self.shared
            .late_dropped
            .store(rollups.late_dropped(), Ordering::Release);
        self.shared.damaged.note_uncounted(rollups.uncounted());
        self.shared
            .lists_dropped
            .store(rollups.lists_dropped(), Ordering::Release);
        // A close that a backup stopped goes again soon. Where nothing of it is on the disk, the
        // log goes on meanwhile. Else the barrier holds only until that next try.
        let stall = rollups
            .stall_again()
            .map(|again| self.shared.clock.mono() + again);
        let (busy, barrier) = (rollups.busy(), rollups.stalled_barrier());
        self.last_sealed_file = rollups.last_sealed_file();
        self.rollups = Some(rollups);
        self.redaction.wake_finish();
        // Before the return of a close that gave nothing, as an early seal with no share left.
        self.closed_view(shown, closed.is_none());
        let waits = match closed.clone()? {
            Closed::Done => {
                self.seal_waits = None;
                self.months_due = true;
                self.lock_still_unmade()
            }
            Closed::Waits(why) => {
                // A lock that a backup holds is no failure. A lock that does not open is one.
                let backup = self
                    .rollups
                    .as_ref()
                    .is_some_and(crate::rollup::Rollups::waits_for_backup);
                let past = self
                    .redaction
                    .close_due()
                    .is_some_and(|hour| crate::rollup::hour_of(now) > hour);
                if !backup && past {
                    self.close_failures += 1;
                }
                match (stall, busy, barrier) {
                    (Some(again), true, _) => self.busy_again = Some(again),
                    (Some(again), false, true) => self.seal_waits = Some(again),
                    _ => self.seal_waits = Some(self.shared.clock.mono() + CLOSE_AGAIN),
                }
                Some(why)
            }
            Closed::Stop(why) => {
                self.seal_waits = None;
                self.busy_again = None;
                self.stop(why);
                None
            }
            Closed::Off(why) => {
                tracing::warn!(target: TARGET, %why, "the rollups write nothing more in this run");
                self.shared.stop_rollups(why);
                self.set_rollups(None);
                self.seal_waits = None;
                self.busy_again = None;
                None
            }
        };
        self.shared
            .seal_waits
            .store(self.seal_waits.is_some(), Ordering::Release);
        self.shared.set_rollups_waits(waits);
        self.shared
            .set_rollups_from(self.rollups.as_ref().and_then(Rollups::kept_from));
        closed
    }

    /// The reason that the lock of the month files is still not there, after one more make of it
    /// where it failed before. A close that took a hold of it finds it made, so this make works
    /// then too.
    fn lock_still_unmade(&mut self) -> Option<String> {
        self.lock_unmade.as_ref()?;
        match crate::backup::make_lock(self.tree.path()) {
            Ok(()) => {
                tracing::info!(target: TARGET, "the lock of the month files is made");
                self.lock_unmade = None;
            }
            Err(error) => {
                self.lock_unmade = Some(crate::backup::lock_failed(self.tree.path(), &error));
            }
        }
        self.lock_unmade.clone()
    }

    /// The next hour of the rollups, past which a row or a count group waits for a close, where
    /// the rollups write, no stop runs and the clock is past the open hour.
    fn split_hour(&self) -> Option<i64> {
        match self.shared.is_stopping() {
            true => None,
            false => self
                .rollups
                .as_ref()
                .and_then(|rollups| rollups.split_hour(self.shared.clock.wall_ms())),
        }
    }

    /// A row or a count group of `hour`, past the next hour of the rollups, waits: the hours
    /// before the hour before it close after the sync, or those before the hour of the clock
    /// where that is earlier, and the rest goes at the next turn.
    fn close_first(&mut self, hour: i64) {
        self.more = true;
        let target = target_before(hour, self.shared.clock.wall_ms());
        self.close_first = Some(self.close_first.map_or(target, |first| first.min(target)));
    }

    /// The tree of the writer, alone of all that it holds.
    fn into_tree(self) -> Tree {
        self.tree
    }

    /// Hand back to the shared state what the writer took and no sync covers, at its end: the
    /// groups that it did not write and those of the counts frames that no sync covers.
    fn hand_back(&mut self) {
        let groups = std::mem::take(&mut self.counts)
            .into_iter()
            .map(|(hour, counters)| CountGroup { hour, counters })
            .chain(std::mem::take(&mut self.appended))
            .collect();
        self.shared.lock().counts.put_back(groups, self.counts_offs);
        if let Some(window) = self.dropped.take() {
            self.shared.dropped.put_back(window);
        }
    }

    /// Give the ids to the intake: first to the rows that it kept while the start ran, in their
    /// order, then to every row after them.
    fn give(&self, mut ids: Ids) {
        // Every row on the disk has an id below the first id of the run, and every row of the run
        // one at or past it. So before the first sync of the run, the id before its first id is
        // the synced id, taken before the rows that waited through the start take their ids.
        let before_run = ids.next().checked_sub(1);
        // A close of the start of the rollups can link a month file into `set-aside/`.
        self.retain.feed_uncounted(self.open_not_in_full);
        let mut state = self.shared.lock();
        let rows = std::mem::take(&mut state.unnumbered);
        let taken = state.unnumbered_since.take().unwrap_or_default();
        let mut freed = 0;
        let mut kept = Vec::with_capacity(rows.len());
        for mut row in rows {
            match ids.give() {
                Ok(id) => {
                    row.id = id;
                    kept.push(row);
                }
                Err(_) => {
                    freed += row.bytes();
                    self.shared.dropped.record(row.at());
                    Loss::WriteFailed.count(1);
                }
            }
        }
        for rows in kept.chunks(PUBLISH_ROWS) {
            state.fresh_rows += rows.len();
            state.fresh_bytes += rows.iter().map(Held::encoded_bytes).sum::<usize>();
            state.chunks.push(Arc::new(Chunk {
                bytes: rows.iter().map(Held::bytes).sum(),
                rows: rows.to_vec(),
                taken,
            }));
        }
        state.ids = Some(ids);
        if state.synced.is_none() {
            state.synced = before_run;
        }
        state.segment = self.open.as_ref().map(OpenSegment::number);
        // The frames of a segment that the start took up again are on the disk, and so are the
        // names of their rows.
        state.frames = self
            .open
            .as_ref()
            .map(|open| open.entries())
            .filter(|entries| !entries.is_empty())
            .map(|entries| vec![entries.into()])
            .unwrap_or_default();
        state.names = self.open.as_ref().map_or_else(OpenNames::default, |open| {
            let through = open.entries().last().map(|entry| entry.number);
            OpenNames::whole(open.number(), &open.names.sorted(), through)
        });
        self.shared.publish(&state);
        drop(state);
        self.shared.free_pending(freed);
        self.shared.starting.store(false, Ordering::Release);
        tracing::debug!(target: TARGET, "the query log started its run");
    }

    /// The turns of the writer, until a stop drains what waits.
    fn serve(&mut self) {
        self.retain.account.report();
        loop {
            if self.shared.stopped.get().is_some() {
                return;
            }
            match self.wait_turn() {
                Turn::Stopped => return,
                Turn::Flush => self.flush(),
                Turn::Publish => self.publish_view(),
                Turn::Job => {
                    let shared = Arc::clone(&self.shared);
                    shared.on_disk(|| self.redaction_turn());
                }
                Turn::Drain => {
                    self.flush();
                    if self.drained() {
                        tracing::debug!(target: TARGET, "the query log wrote what waited at the stop");
                        // The last turn: no later one reports what its drain wrote.
                        self.retain.account.report();
                        return;
                    }
                }
                Turn::End => {
                    // One sync of what is written, with no new append: a row is then on the disk
                    // or counted as lost.
                    let shared = Arc::clone(&self.shared);
                    let unsynced = self
                        .open
                        .as_ref()
                        .is_some_and(|open| open.durable_end() != open.written_end);
                    let synced = match unsynced {
                        true => shared.on_disk(|| self.sync()),
                        false => Ok(()),
                    };
                    #[cfg(test)]
                    shared.end_turn.run();
                    match synced {
                        Ok(()) => self.after_sync(),
                        Err(Fault::Stop(why)) => self.stop(why),
                        Err(_) => {}
                    }
                    tracing::warn!(target: TARGET, "the limit of the stop ended before the query log wrote what waited");
                    // The last turn: no later one reports what its sync or its repair changed.
                    self.retain.account.report();
                    return;
                }
            }
            // At the end of each turn that does not end the run: a step of a redaction or the trim
            // of `set-aside/` can take away a file that a count of rows did not read in full. Each
            // such file comes in at the start alone, as a start of the rollups again in a run comes
            // in a job, which keeps no copy in `set-aside/`. The count reads no file: each part of
            // it is kept as its files come and go, and a stop of the writes feeds it itself.
            self.retain.feed_uncounted(self.open_not_in_full);
            // What the daily lists owe, as the closes and the job of the turn left it.
            self.publish_lists();
            // The gauges of the account, as the syncs, the rolls, the prune and the job of the
            // turn left it.
            self.retain.account.report();
        }
    }

    /// Whether the intake drained the queue and every item is on the disk.
    fn drained(&self) -> bool {
        // While a seal waits, nothing more is written: the end of the flow counts what waits.
        if self.seal_waits.is_some() {
            return true;
        }
        let state = self.shared.lock();
        state.drained
            && state.chunks.is_empty()
            && state.counts.is_empty()
            && self.counts.is_empty()
            && self.dropped.is_none()
            && self.shared.dropped.total() == 0
            && self
                .open
                .as_ref()
                .is_none_or(|open| open.durable_end() == open.written_end)
    }

    /// Wait for the next turn: the timer of the flush, rows enough for a frame, an intake at its
    /// bound, a step to try again, a stop, or the end of its limit.
    fn wait_turn(&mut self) -> Turn {
        let shared = Arc::clone(&self.shared);
        let clock = &shared.clock;
        let mut state = shared.lock();
        loop {
            let now = clock.mono();
            let gap_end = self.last_flush + SYNC_GAP;
            if shared.stopped.get().is_some() {
                return Turn::Stopped;
            }
            if shared.past_stop() {
                return Turn::End;
            }
            if shared.is_stopping() {
                let unsynced = self
                    .open
                    .as_ref()
                    .is_some_and(|open| open.durable_end() != open.written_end);
                let work = state.drained
                    || state.fresh_rows > 0
                    || !state.counts.is_empty()
                    || !state.chunks.is_empty()
                    || self.again
                    || self.more
                    || !self.counts.is_empty()
                    || self.dropped.is_some()
                    || shared.dropped.total() > 0
                    || unsynced;
                if work && (!self.again || now >= gap_end) {
                    return Turn::Drain;
                }
                state = shared.wait(state, clock.wait_for(shared.within_stop(now + DRAIN_TICK)));
                continue;
            }
            // A request of a redaction, or a step of its job, looked at under the lock of the
            // state, so no wake that it waits for is missed.
            let waiting = state.redaction.waiting();
            if self.redaction.asks_due(waiting, now)
                || self.redaction.job_due(&shared, state.pause.acked, now)
            {
                return Turn::Job;
            }
            // An intake at its bound takes no item until a flush frees room.
            let rows_due = self.again
                || self.more
                || state.fresh_rows >= FLUSH_ROWS
                || state.fresh_bytes >= FLUSH_BYTES
                || shared.pending() >= TAKE_BOUND;
            let timer = self.last_flush + FLUSH_EVERY;
            // The next try of a close that a backup stopped, with no barrier or with one.
            let stalled = self
                .rollups
                .as_ref()
                .is_some_and(crate::rollup::Rollups::stalled_barrier);
            let busy = self
                .busy_again
                .or(self.seal_waits.filter(|_| stalled))
                .filter(|_| self.rollups.is_some());
            // A view that is due comes before another flush, so flushes that each fail after
            // the gap of the sync never hold it back.
            let view = self.view_due();
            if view.is_some_and(|at| now >= at) {
                return Turn::Publish;
            }
            if (rows_due && now >= gap_end) || now >= timer || busy.is_some_and(|at| now >= at) {
                return Turn::Flush;
            }
            let until = if rows_due { gap_end.min(timer) } else { timer };
            let until = busy.map_or(until, |at| until.min(at));
            let until = view.map_or(until, |at| until.min(at));
            let until = self
                .redaction
                .next_look(waiting)
                .map_or(until, |look| until.min(look));
            #[cfg(test)]
            if shared.redaction_hooks.before_wait.armed() {
                drop(state);
                shared.redaction_hooks.before_wait.run();
                state = shared.lock();
                continue;
            }
            #[cfg(test)]
            if shared.idle.armed() {
                drop(state);
                shared.idle.run();
                state = shared.lock();
                continue;
            }
            #[cfg(test)]
            if let Some(step) = shared.take_on_writer() {
                drop(state);
                step(self);
                state = shared.lock();
                continue;
            }
            // No turn is due at `now`: every turn that the clock up to `now` asked for ended.
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            clock.writer_waits(now);
            state = shared.wait(state, clock.wait_for(until));
        }
    }

    /// One flush: the reservation, the roll of a day, the frames of the rows, the counts and the
    /// drops, and one sync.
    fn flush(&mut self) {
        let shared = Arc::clone(&self.shared);
        shared.on_disk(|| self.flush_steps());
    }

    /// The steps of [`Self::flush`].
    fn flush_steps(&mut self) {
        self.last_flush = self.shared.clock.mono();
        // A seal of the rollups that waits for room holds every append: the close goes again
        // once its time comes, and the flush goes on only once it passed.
        // A close that a backup stopped goes again once its time passed, with no look at
        // whether a close is due, so the daily lists that it owes go too. No close runs at a stop.
        let passed = |at: Option<Duration>| at.is_none_or(|at| self.last_flush >= at);
        let busy = self.busy_again.filter(|_| !self.shared.is_stopping());
        if self.seal_waits.is_some() || busy.is_some() {
            if passed(self.seal_waits) && passed(busy) {
                self.close(self.shared.clock.wall_ms(), None);
            }
            if self.seal_waits.is_some() {
                // The bound roll writes no input, so it can run while the seal holds the appends.
                self.bound_roll();
                return;
            }
        }
        self.again = false;
        self.more = false;
        self.short = false;
        self.wrote_input = false;
        self.reserve();
        // A refusal for room never ends the flush before its sync and its close: where no segment
        // takes input, or a frame finds no room, the rest of the input of the turn drops.
        let ready = self.open_next().and_then(|()| self.roll_day());
        let done = self.refused(ready).and_then(|()| {
            let chunks = self.take();
            match self.short {
                true => {
                    self.drop_rows(&chunks);
                    Ok(())
                }
                false => {
                    let written = self.write_rows(&chunks);
                    if matches!(written, Err(Fault::NoRoom)) {
                        self.drop_rows(&chunks);
                    }
                    written
                }
            }
        });
        let done = self.refused(done).and_then(|()| match self.short {
            true => {
                self.drop_counts();
                Ok(())
            }
            false => self.write_counts(),
        });
        let done = self.refused(done).and_then(|()| self.write_gap());
        #[cfg(test)]
        self.shared.before_sync.run();
        let done = done.and_then(|()| self.sync());
        if self.wrote_input {
            self.counted();
        }
        if self.short {
            self.shared.appends_short.store(true, Ordering::Release);
        } else if self.wrote_input {
            self.shared.appends_short.store(false, Ordering::Release);
        }
        match done {
            Ok(()) => {
                self.after_sync();
                // The sync covers what the flush took: the marks fall back to what the writer
                // still holds for the next turn.
                self.shared.taken.set(self.held_span());
                // The close of an hour waits for a flush that wrote all that it took, and comes
                // at no stop: the next start closes the hour.
                // A row past the next hour closes the hours before it in any case.
                let now = self.shared.clock.wall_ms();
                let due = self
                    .rollups
                    .as_ref()
                    .is_some_and(|rollups| rollups.due(now));
                let first = self.close_first.take();
                let busy = self
                    .busy_again
                    .is_some_and(|at| self.shared.clock.mono() < at);
                if busy {
                    self.close_first = first;
                } else if !self.shared.is_stopping() {
                    match first {
                        Some(target) => self.close(now, Some(target)),
                        None if due && !self.more => self.close(now, None),
                        None => {}
                    }
                }
                if let Some(rollups) = self.rollups.as_ref() {
                    self.shared
                        .late_dropped
                        .store(rollups.late_dropped(), Ordering::Release);
                    self.shared.damaged.note_uncounted(rollups.uncounted());
                }
                if !self.shared.is_stopping() {
                    self.bound_roll();
                    self.prune(false);
                }
            }
            Err(Fault::Again | Fault::Lasting(_) | Fault::Unwritable(_) | Fault::NoRoom) => {
                self.again = true;
            }
            Err(Fault::Stop(why)) => self.stop(why),
        }
    }

    /// A refusal for room: the flush goes on, and the rest of its input drops.
    fn refused(&mut self, done: Result<(), Fault>) -> Result<(), Fault> {
        match done {
            Err(Fault::NoRoom) => {
                self.short = true;
                Ok(())
            }
            done => done,
        }
    }

    /// One turn of the prune, after a close, or for a slot of the count before the open of a
    /// segment. The rollups forget each segment that went, also where a close holds them. The
    /// health then says what retention did, with the rows of the open segment.
    fn prune(&mut self, slot: bool) {
        let now = self.shared.clock.wall_ms();
        // The room before the trim of `set-aside/` and the prune, so the room of both wakes step 4.
        let before = self.retain.account.usage().bytes;
        if self.months_due && !slot {
            self.prune_months(now);
        }
        if self.aside_due && !slot {
            self.trim_aside();
        }
        // While the rollups are off, a head that the run writes holds the bound from the data where
        // its start had one, so the prune keeps the carrier then. Where the start had none, no head
        // of the run holds a bound, and the prune keeps no carrier. Where a redaction starts the
        // rollups again in such a run, the bound comes back only with the next head that the roll
        // writes. A carrier that the prune took before then is gone, so that span has no bound, as
        // after a crash before the next open head.
        let carry = self.rollups.is_some() || self.closing || self.data_base.is_some();
        // A prune for the open of a segment frees one slot of the count. The prune after a sync
        // frees the slots that the parts of a split that waits for room need, so the open of the
        // next segment does not take the slot that it frees first.
        let slots = match slot {
            true => (1, None),
            false => self.redaction.room_slots(),
        };
        let deleted = self.retain.turn(
            &self.tree,
            self.redaction.held(),
            now,
            (self.open.as_ref(), carry),
            slots,
        );
        // Only the prune after the sync of a flush wakes step 4: a prune for a slot of the count
        // comes inside the open of a segment, before the rows of that flush.
        if !slot && self.retain.account.usage().bytes < before {
            self.redaction.room_freed();
        }
        match self.rollups.as_mut() {
            Some(rollups) => {
                for number in &deleted {
                    rollups.forget_segment(*number);
                }
            }
            None if self.closing => self.forgotten.extend(deleted),
            None => {}
        }
        let health = self
            .retain
            .health(self.open.as_ref().and_then(OpenSegment::least_at));
        *self
            .shared
            .retained
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = health;
    }

    /// The trim of `set-aside/` again, where no backup holds the lock: it waits while one does.
    fn trim_aside(&mut self) {
        let out = match redact::hold(self.redaction.held(), &self.tree) {
            Ok(Some(out)) => out,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "the hold of the backups for the trim of set-aside/ failed");
                return;
            }
        };
        match crate::retention::trim_aside(&self.tree, &out, &self.retain.account) {
            Ok(room) => {
                self.aside_due = false;
                if let Some(room) = room {
                    self.shared.damaged.note_room(room);
                }
            }
            Err(error) => self.stop(format!("the trim of set-aside/: {error}")),
        }
    }

    /// The turn of the month files, where no backup holds the lock. A turn that a backup or a
    /// failed delete stops goes again at the next turn of the prune.
    fn prune_months(&mut self, now: i64) {
        let Some(rollups) = self.rollups.as_mut() else {
            return;
        };
        let out = match redact::hold(self.redaction.held(), &self.tree) {
            Ok(Some(out)) => out,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "the hold of the backups for the prune of the month files failed");
                return;
            }
        };
        let (_, failed) = rollups.prune_months(&self.tree, &out, now);
        self.months_due = failed.is_some();
    }

    /// Drop each row of `chunks` past the last one written, as the log has no room for it: it
    /// counts as `store_full`, and its time goes into the drops, so a gap frame records it.
    fn drop_rows(&mut self, chunks: &[Arc<Chunk>]) {
        let after = self.written.unwrap_or(0);
        let Some(last) = chunks
            .iter()
            .flat_map(|chunk| chunk.rows.iter())
            .map(Held::id)
            .filter(|id| *id > after)
            .max()
        else {
            return;
        };
        self.lost_frame(chunks, after, Some(last), Loss::StoreFull);
        self.written = Some(last);
    }

    /// Drop each count group that the writer took, as the log has no room for it.
    fn drop_counts(&mut self) {
        let groups = std::mem::take(&mut self.counts);
        for (hour, counters) in groups {
            self.shared.lose(hour, counters.queries, Loss::StoreFull);
        }
    }

    /// The least and the largest time of what the writer holds out of the shared state: its count
    /// groups, those of the counts frames that no sync covers, and its drops.
    fn held_span(&self) -> Option<(i64, i64)> {
        let hours = self
            .counts
            .keys()
            .copied()
            .chain(self.appended.iter().map(|group| group.hour))
            .flat_map(|hour| [hour, hour.saturating_add(HOUR_MS - 1)]);
        let drops = self
            .dropped
            .into_iter()
            .flat_map(|window| [window.first_at, window.last_at]);
        span_of(hours.chain(drops))
    }

    /// Reserve the next range of ids where the intake has used half of its range.
    fn reserve(&mut self) {
        let end = match self.shared.lock().ids.as_ref() {
            Some(ids) if ids.due() => ids.end(),
            _ => return,
        };
        match self.part.reserve(end) {
            Ok(reserved) => {
                if let Some(ids) = self.shared.lock().ids.as_mut() {
                    ids.extend(reserved);
                }
            }
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "the query log could not reserve ids, and tries again");
            }
        }
    }

    /// Take what waits: the chunks to write, the count groups and the drops.
    fn take(&mut self) -> Vec<Arc<Chunk>> {
        let mut state = self.shared.lock();
        // The marks take the times of what the flush takes before any of it leaves the shared
        // state: a panic that loses it from the locals of the writer finds its times there.
        let after = self.written.unwrap_or(0);
        let rows = state
            .chunks
            .iter()
            .flat_map(|chunk| chunk.rows.iter())
            .filter(|row| row.id() > after)
            .map(Held::at);
        let hours = state
            .counts
            .queries()
            .flat_map(|(hour, _)| [hour, hour.saturating_add(HOUR_MS - 1)]);
        let drops = self
            .shared
            .dropped
            .span()
            .into_iter()
            .flat_map(|(first, last)| [first, last]);
        let held = self
            .held_span()
            .into_iter()
            .flat_map(|(least, most)| [least, most]);
        let span = span_of(rows.chain(hours).chain(drops).chain(held));
        self.shared.taken.set(span);
        let (groups, bytes, oldest, offs) = state.counts.take();
        merge_checked(&mut self.counts, &mut self.counts_offs, groups, offs);
        self.counts_bytes += bytes;
        state.in_flight = match (state.in_flight, oldest) {
            (Some(one), Some(two)) => Some(one.min(two)),
            (one, two) => one.or(two),
        };
        state.fresh_rows = 0;
        state.fresh_bytes = 0;
        let chunks = state.chunks.clone();
        drop(state);
        #[cfg(test)]
        self.shared.before_drops.run();
        if self.dropped.is_none() {
            self.dropped = self.shared.dropped.take();
            // A drop of a time outside the marks can come between their set and the take.
            if let Some(window) = self.dropped {
                self.shared.taken.widen(window.first_at, window.last_at);
            }
        }
        chunks
    }

    /// The frames of the rows of `chunks` past the last one written, as [`Self::write_rows_pass`]
    /// writes them. A next pass runs where an off of `store_clients` or of `store_names` came after
    /// the read of the pass before: it holds no value of that switch. Three passes at most: the
    /// third holds no value of either, so its frames pass.
    ///
    /// Why a pass after a refusal holds no value of the switch that refused. Each pass walks the
    /// same `chunks`, which the take cloned under the lock, and the intake set the counts of the
    /// offs of each row before it gave the row to that lock. So no row of them holds a count past
    /// that of the first read. The check that refused a frame is a read-modify-write, so it read
    /// the newest word in the order of the sets, and the read of the next pass comes after it. So
    /// that read holds a count of the switch that refused past that of every row, and no view of
    /// the next pass keeps a value of that switch. A second refusal can then come only from the
    /// other switch, and the third pass keeps a value of neither.
    fn write_rows(&mut self, chunks: &[Arc<Chunk>]) -> Result<(), Fault> {
        for _ in 0..3 {
            let reading = self.shared.switches.read();
            if let Pass::Written = self.write_rows_pass(chunks, reading)? {
                return Ok(());
            }
        }
        // A pass with no client and no name is always accepted, so this is not reached: the rows
        // wait for the next turn.
        self.more = true;
        Ok(())
    }

    /// One pass of [`Self::write_rows`]: the frames of the rows of `chunks` past the last one
    /// written, 4,096 rows, 4 MiB of rows, and 24 hours of `at` at most each, each row under
    /// `reading`. A frame that holds a fact of a client is accepted only where no off of
    /// `store_clients` came since `reading`, and a frame that holds a name only where no off of
    /// `store_names` came since, by a read ordered with each set. A frame that is not
    /// accepted is not written, and the pass is [`Pass::Stale`]: the frames before it stay, and
    /// the next pass starts after them.
    fn write_rows_pass(
        &mut self,
        chunks: &[Arc<Chunk>],
        reading: crate::Switched,
    ) -> Result<Pass, Fault> {
        let after = self.written.unwrap_or(0);
        let mut rows = chunks
            .iter()
            .flat_map(|chunk| chunk.rows.iter())
            .filter(|row| row.id() > after)
            .peekable();
        let limit = self.split_hour();
        let mut past = None;
        while rows.peek().is_some() && past.is_none() {
            let mut frame: Vec<Row<'_>> = Vec::new();
            let (mut bytes, mut least, mut most) = (0, i64::MAX, i64::MIN);
            // The rows of a frame share one N: a row of another N starts the next frame.
            let mut one_in = None;
            while let Some(row) = rows.peek() {
                let (at, more) = (row.at(), row.encoded_bytes());
                // A row past the next hour of the rollups waits for the close of the hours
                // before it.
                if limit.is_some_and(|limit| hour_of(at) > limit) {
                    past = Some(hour_of(at));
                    break;
                }
                let span = i128::from(most.max(at)) - i128::from(least.min(at));
                let fits = frame.len() < FLUSH_ROWS
                    && bytes + more <= FLUSH_BYTES
                    && span <= i128::from(MAX_SPAN_MS);
                let other = one_in.is_some_and(|one_in| row.one_in().is_some_and(|n| n != one_in));
                if !frame.is_empty() && (!fits || other) {
                    break;
                }
                one_in = one_in.or(row.one_in());
                frame.push(row.view_at(reading));
                (bytes, least, most) = (bytes + more, least.min(at), most.max(at));
                rows.next();
            }
            if frame.is_empty() {
                break;
            }
            let last = frame.last().map(|row| row.id);
            if !self.has_room(bytes + bytes / 64 + MAX_HEADER) {
                // The rest waits for the next turn, after the sync of what this one wrote.
                self.more = true;
                #[cfg(test)]
                self.shared.splits.fetch_add(1, Ordering::AcqRel);
                return Ok(Pass::Written);
            }
            let one_in =
                one_in.unwrap_or_else(|| self.runs.map_or(OneIn::EVERY, |runs| runs.one_in()));
            let body = Body::Rows(frame);
            self.rows_one_in = Some(one_in);
            let shared = Arc::clone(&self.shared);
            // The check after the encode is a read-modify-write of the switches, so it is ordered
            // with each set: an off that a set made before it is never missed, as for a page. Each
            // switch is checked only where the frame holds a value of it.
            let accept = |body: &Body<'_>| {
                let covered = covered_of(body);
                if !covered.clients && !covered.names {
                    return true;
                }
                let now = shared.switches.read_in_order();
                (!covered.clients || now.offs == reading.offs)
                    && (!covered.names || now.names_offs == reading.names_offs)
            };
            let appended = self.append_with(&body, accept);
            self.rows_one_in = None;
            match appended {
                // An off came after `reading`: nothing was written, and the rows of this frame
                // and after it go in the next pass, with no value of the switch that went off.
                Ok(None) => return Ok(Pass::Stale),
                Ok(Some(at)) => {
                    // A roll that the append needed came before the frame, so its head needs
                    // no hour of it, and a frame that dropped raises nothing.
                    self.latest = self.latest.with(latest_of(&body));
                    if let (Some(rollups), Body::Rows(rows)) = (self.rollups.as_mut(), &body) {
                        rollups
                            .counting_mut()
                            .count_rows(at, rows, &Runs::of(one_in));
                    }
                }
                Err(Fault::Unwritable(why)) => {
                    tracing::warn!(target: TARGET, %why, "a frame of rows could not be encoded, and its rows are dropped");
                    let from = after.max(self.written.unwrap_or(0));
                    self.lost_frame(chunks, from, last, Loss::WriteFailed);
                }
                Err(fault) => return Err(fault),
            }
            self.wrote_input = true;
            self.written = last.or(self.written);
        }
        if let Some(hour) = past {
            self.close_first(hour);
        }
        Ok(Pass::Written)
    }

    /// Count the rows of `chunks` past `after` and up to `last` as dropped, and take them out of
    /// the chunks that wait: their frame cannot be written. The rows before them stay, as they wait
    /// for a sync, so the end of the flow counts each row once.
    fn lost_frame(&self, chunks: &[Arc<Chunk>], after: u64, last: Option<u64>, loss: Loss) {
        let last = last.unwrap_or(after);
        for row in chunks.iter().flat_map(|chunk| chunk.rows.iter()) {
            if row.id() > after && row.id() <= last {
                self.shared.dropped.record(row.at());
                loss.count(1);
            }
        }
        let mut state = self.shared.lock();
        let freed = cut(&mut state, after, last);
        self.shared.publish(&state);
        drop(state);
        self.shared.free_pending(freed);
    }

    /// Whether a frame of at most `bound` bytes fits in [`RETRY_ROOM`] beside the frames since the
    /// last sync. The first frame after a sync always fits.
    fn has_room(&self, bound: usize) -> bool {
        let tail = self.open.as_ref().map_or(0, OpenSegment::unsynced_bytes);
        tail == 0 || tail + bound <= RETRY_ROOM
    }

    /// The counts frames of the groups that the writer took, as [`Self::write_counts_within`]
    /// writes them. A second pass runs where an off of `store_clients` came after the check of the
    /// first: it holds no transport, so its frames pass.
    fn write_counts(&mut self) -> Result<(), Fault> {
        for _ in 0..2 {
            if let Pass::Written = self.write_counts_pass()? {
                return Ok(());
            }
        }
        // A pass with no transport is always accepted, so this is not reached: the groups wait
        // for the next turn.
        self.more = true;
        Ok(())
    }

    /// One pass of [`Self::write_counts`]: the check of the transports, then the frames. The
    /// groups past the next hour of the rollups wait for the close of the hours before them, and
    /// go at the next turn.
    fn write_counts_pass(&mut self) -> Result<Pass, Fault> {
        let checked = self.check_transports();
        let later = match self.split_hour() {
            Some(limit) => self.counts.split_off(&limit.saturating_add(1)),
            None => BTreeMap::new(),
        };
        if let Some(hour) = later.keys().next() {
            self.close_first(hour_of(*hour));
        }
        let done = self.write_counts_within(checked);
        merge_groups(
            &mut self.counts,
            later
                .into_iter()
                .map(|(hour, counters)| CountGroup { hour, counters }),
        );
        done
    }

    /// Zero the transports of every group that the writer holds where `store_clients` is off now,
    /// or where an off came since they were checked, also one that is over. It runs before the
    /// split, so it covers the groups of the later hours too. The count of the offs of the check.
    fn check_transports(&mut self) -> u64 {
        let reading = self.shared.switches.read();
        if !reading.keeps_transport_of(self.counts_offs) {
            self.counts.values_mut().for_each(forget_transports);
        }
        self.counts_offs = self.counts_offs.max(reading.offs);
        reading.offs
    }

    /// The counts frames of the groups that the writer took, split within the bounds of a frame,
    /// the hours of each rising. The groups of a frame that is appended wait for its sync. A frame
    /// that fails, and the frames after it, go back into the groups, each merged into the group of
    /// its hour, and go again at the next turn.
    ///
    /// Each frame is accepted only where it holds no transport, or where no off of `store_clients`
    /// came since the check at the count of the offs `checked`. The read of that look is ordered
    /// with each set. A frame that is not accepted goes back with the frames after it, and the
    /// pass is [`Pass::Stale`].
    fn write_counts_within(&mut self, checked: u64) -> Result<Pass, Fault> {
        if self.counts.is_empty() {
            return Ok(Pass::Written);
        }
        let groups = std::mem::take(&mut self.counts)
            .into_iter()
            .map(|(hour, counters)| CountGroup { hour, counters })
            .collect();
        let mut frames = split(groups).into_iter();
        self.writing_counts = true;
        let shared = Arc::clone(&self.shared);
        let done = loop {
            let Some(groups) = frames.next() else {
                break Ok(Pass::Written);
            };
            #[cfg(test)]
            self.shared.in_counts.run();
            if !self.has_room(frame_bound(&groups) + MAX_HEADER) {
                self.more = true;
                #[cfg(test)]
                self.shared.splits.fetch_add(1, Ordering::AcqRel);
                merge_groups(&mut self.counts, groups.into_iter().chain(frames.flatten()));
                break Ok(Pass::Written);
            }
            let body = Body::Counts(groups);
            let accept = |body: &Body<'_>| {
                !covered_of(body).clients || shared.switches.read_in_order().offs == checked
            };
            let appended = self.append_with(&body, accept);
            if matches!(appended, Ok(Some(_))) {
                self.latest = self.latest.with(latest_of(&body));
            }
            let Body::Counts(groups) = body else {
                break Ok(Pass::Written);
            };
            match appended {
                // An off came after the check: nothing was written, and the groups go back for a
                // pass that holds no transport.
                Ok(None) => {
                    merge_groups(&mut self.counts, groups.into_iter().chain(frames.flatten()));
                    break Ok(Pass::Stale);
                }
                Ok(Some(at)) => {
                    if let Some(rollups) = self.rollups.as_mut() {
                        rollups.counting_mut().count_groups(at, &groups);
                    }
                    self.appended.extend(groups);
                    self.wrote_input = true;
                }
                Err(Fault::NoRoom) => {
                    for group in groups
                        .iter()
                        .chain(frames.flatten().collect::<Vec<_>>().iter())
                    {
                        self.shared
                            .lose(group.hour, group.counters.queries, Loss::StoreFull);
                    }
                    break Err(Fault::NoRoom);
                }
                Err(Fault::Unwritable(why)) => {
                    tracing::warn!(target: TARGET, %why, "a counts frame could not be encoded, and its questions are counted as dropped");
                    for group in &groups {
                        self.shared
                            .lose(group.hour, group.counters.queries, Loss::WriteFailed);
                    }
                }
                Err(fault) => {
                    merge_groups(&mut self.counts, groups.into_iter().chain(frames.flatten()));
                    break Err(fault);
                }
            }
        };
        self.writing_counts = false;
        done
    }

    /// The gap frame of the items that dropped since the last one, with their count.
    fn write_gap(&mut self) -> Result<(), Fault> {
        let Some(window) = self.dropped.take() else {
            return Ok(());
        };
        let gap = Gap {
            from_at: window.first_at,
            to_at: window.last_at,
            rows: Some(window.lost),
            cause: GapCause::Dropped,
        };
        match self.append(&Body::Gap(gap)) {
            Ok(_) => Ok(()),
            Err(Fault::Unwritable(why)) => {
                tracing::warn!(target: TARGET, %why, "the gap of the items that dropped could not be encoded, and goes again");
                self.shared.dropped.put_back(window);
                Ok(())
            }
            // A gap that finds no room waits for the next turn: the close never waits for it.
            Err(Fault::NoRoom) => {
                self.dropped = Some(window);
                Ok(())
            }
            Err(fault) => {
                self.dropped = Some(window);
                Err(fault)
            }
        }
    }

    /// Append `body` to the open segment. A rule of the seal seals it first and opens the next
    /// segment. A write that fails is cut back, and goes again at the next turn. A frame of rows
    /// whose N, in `rows_one_in`, differs from the run of the open segment has a run frame before
    /// it, in the same segment. The position of the frame.
    fn append(&mut self, body: &Body<'_>) -> Result<Position, Fault> {
        self.append_with(body, |_| true)?.ok_or(Fault::Again)
    }

    /// [`Self::append`], where `accept` says yes to each encode of the frame, in each segment that
    /// it tries, before any room is taken or any byte written. Where it says no, nothing is
    /// written, and the answer is `None`: the caller then touches nothing that a frame moves.
    fn append_with(
        &mut self,
        body: &Body<'_>,
        accept: impl Fn(&Body<'_>) -> bool,
    ) -> Result<Option<Position>, Fault> {
        #[cfg(test)]
        if self.shared.unencodable(body.kind()) {
            return Err(Fault::Unwritable(Unwritable::Differs));
        }
        #[cfg(test)]
        if self.shared.seals_before(body.kind()) {
            self.roll(Rule::Size)?;
        }
        for _ in 0..3 {
            // With no open segment after a refusal for room in this turn, the frame finds no room
            // either: a gap then waits, and the close goes on.
            let Some(open) = self.open.as_mut() else {
                return Err(if self.short {
                    Fault::NoRoom
                } else {
                    Fault::Again
                });
            };
            let run = match (body, self.rows_one_in) {
                (Body::Rows(rows), Some(one_in))
                    if self.runs.is_none_or(|runs| runs.one_in() != one_in) =>
                {
                    rows.first().map(|row| Run {
                        first_id: row.id,
                        one_in,
                    })
                }
                _ => None,
            };
            let mut before = open.unsynced_bytes();
            let mut refused = None;
            if let Some(run) = run {
                match open.append(&Body::Run(run)) {
                    Ok(_) => {
                        self.runs = Some(Runs::of(run.one_in));
                        let grew = open.unsynced_bytes().saturating_sub(before);
                        self.shared.add_pending(grew);
                        before = open.unsynced_bytes();
                    }
                    Err(error) => refused = Some(error),
                }
            }
            // The names that the frame adds to the dictionary of the segment, known before the
            // append adds them.
            let fresh = match (body, &refused) {
                (Body::Rows(rows), None) => fresh_of(&open.names.set, rows),
                _ => Vec::new(),
            };
            let appended = match refused {
                Some(error) => Err(error),
                None => {
                    #[cfg(test)]
                    let appended =
                        open.append_with(body, || accept(body), || self.shared.after_encode.run());
                    #[cfg(not(test))]
                    let appended = open.append_with(body, || accept(body));
                    appended
                }
            };
            let error = match appended {
                Ok(Some(at)) => {
                    let grew = open.unsynced_bytes().saturating_sub(before);
                    self.shared.add_pending(grew);
                    self.unpublished_names.extend(fresh);
                    return Ok(Some(at));
                }
                Ok(None) => return Ok(None),
                Err(AppendError::SealFirst(rule)) => {
                    self.roll(rule)?;
                    continue;
                }
                Err(AppendError::Segment(SegmentError::Unwritable(why))) => {
                    return Err(Fault::Unwritable(why));
                }
                Err(AppendError::Segment(error)) if error.is_no_room() => {
                    return Err(Fault::NoRoom);
                }
                Err(AppendError::Segment(error)) => error,
                Err(other) => return Err(Fault::Stop(format!("an append of the log: {other}"))),
            };
            tracing::warn!(target: TARGET, %error, "an append of the query log failed");
            return match open.repair() {
                Ok(()) => Err(Fault::Again),
                Err(again) => Err(Fault::Stop(format!(
                    "an append failed ({error}), and its cut failed too: {again}"
                ))),
            };
        }
        Err(Fault::Stop("a new segment refused a frame".to_owned()))
    }

    /// Seal the open segment by the day rule where the UTC day of the clock is past its day.
    fn roll_day(&mut self) -> Result<(), Fault> {
        let now = self.shared.clock.wall_ms();
        match self.open.as_ref().and_then(|open| open.due(now)) {
            Some(rule) => self.roll(rule),
            None => Ok(()),
        }
    }

    /// Seal the open segment by `rule`, and open the next one. The frames before the seal are
    /// synced first, with the repair of a sync, so their rows leave the chunks and their frames
    /// enter the snapshot even where a later step of the seal fails. Until the next segment opens,
    /// a read finds those rows in the frames of the sealed segment. A seal that fails stops the
    /// writes.
    fn roll(&mut self, rule: Rule) -> Result<(), Fault> {
        self.roll_past(rule, 0)
    }

    /// [`Self::roll`], with the `skip` numbers after the sealed segment left to the parts of a
    /// split of a redaction: the next segment takes the number past them. Once that segment is
    /// open, the newest number on the disk is past them, so no start opens one of them.
    fn roll_past(&mut self, rule: Rule, skip: u64) -> Result<(), Fault> {
        if self.open.is_none() {
            return Err(Fault::Again);
        }
        self.sync()?;
        self.after_sync();
        let Some(open) = self.open.take() else {
            return Err(Fault::Again);
        };
        let (number, head) = (open.number(), open.head(self.store));
        let sealed = match open.seal_or_back(rule) {
            Ok(sealed) => sealed,
            // The trailer found no room: the segment stays open and live, and takes no input this
            // turn.
            Err((Some(open), error)) => {
                tracing::warn!(target: TARGET, number, %error, "the seal of a segment of the query log waits for room");
                self.open = Some(*open);
                return Err(Fault::NoRoom);
            }
            Err((None, error)) => {
                return Err(Fault::Stop(format!(
                    "the seal of segment {number}: {error}"
                )));
            }
        };
        #[cfg(test)]
        self.shared.before_seal_feed.run();
        self.retain.sealed(segment::of_sealed(&sealed, head));
        // The summary of the seal marks bytes that no frame covers, so the count goes on to take
        // the segment as not read in full, and the next segment covers each of its bytes.
        self.open_not_in_full = false;
        #[cfg(test)]
        self.shared.after_seal_feed.run();
        self.next_number = number + 1 + skip;
        self.published = 0;
        self.open_next()
    }

    /// The bound of the head of a segment that opens now. It is the open hour of the rollups where
    /// they counted every frame. While their replay waits, it is the later of their open hour and
    /// the hour before the latest question. Where a close holds them, it is the bound at the take.
    /// Where they are off, it is the bound from the data, where the start had one. Each bound
    /// that needs the latest question is `Unknown` where that is not known.
    fn head_bound(&self) -> HeadBound {
        match (&self.rollups, self.closing) {
            (Some(rollups), _) => self.rollups_bound(rollups),
            (None, true) => self.taken_bound,
            (None, false) => self.data_bound(),
        }
    }

    /// The bound of a head while `rollups` hold the frames: their open hour once they counted
    /// every frame. While their replay waits, the bound of the replay, only where the start had a
    /// base or the rule of a hole set the dark hours: else nothing bounds what a missing number or
    /// a file with no head held, and the head is `Unknown` until the replay is done.
    fn rollups_bound(&self, rollups: &Rollups) -> HeadBound {
        match self.data_base.is_some() || rollups.uncounted().is_some() {
            true => rollups.open_bound_with(self.latest),
            false => rollups.open_bound(),
        }
    }

    /// The bound from the data: the later of the base of the start and the hour before the latest
    /// question. `Unknown` where the start had no base, or the latest question is not known.
    fn data_bound(&self) -> HeadBound {
        self.data_base
            .and_then(|base| self.latest.bound(base.hour, base.policy))
            .unwrap_or(HeadBound::Unknown)
    }

    /// The bound roll. Where the open segment of the start holds no bound, it seals that segment
    /// once the writer knows one: the open hour of the rollups once they counted every frame, the
    /// bound of the replay while it waits, or the bound from the data with the rollups off. It runs
    /// once for each start. It waits for a turn where the trailer, a new head and a slot of the
    /// count fit, while a job of a redaction runs, while a seal of the rollups waits for room, and
    /// at a stop. A roll that fails drops no input: the next turn tries again.
    fn bound_roll(&mut self) {
        if !self.bound_owed || self.shared.is_stopping() {
            return;
        }
        // A seal that waits for room takes the room first.
        if self.rollups.as_ref().is_some_and(Rollups::full) {
            return;
        }
        let Some(open) = self.open.as_ref() else {
            return;
        };
        // A roll by another rule gave a head with a bound already.
        if open.bound().is_known() {
            self.bound_owed = false;
            return;
        }
        if !matches!(self.head_bound(), HeadBound::Open { .. }) || self.redaction.in_work() {
            return;
        }
        if self.retain.needs_slot() || self.retain.account.fits(segment::ROOM_STEP).is_err() {
            return;
        }
        match self.roll(Rule::Bound) {
            Ok(()) => self.bound_owed = false,
            Err(Fault::Stop(why)) => self.stop(why),
            Err(fault) => {
                tracing::debug!(target: TARGET, ?fault, "the bound roll of the query log waits for a later turn");
            }
        }
    }

    /// [`Self::open_next`], as a flush opens the next segment, for a test: whether it opened.
    #[cfg(test)]
    pub(in crate::flow) fn open_next_as_a_flush(&mut self) -> bool {
        self.open_next().is_ok()
    }

    /// [`Self::close`] of the hours before the hour of the clock, as a flush runs it after its
    /// sync, for a test.
    #[cfg(test)]
    pub(in crate::flow) fn close_as_a_flush(&mut self) {
        let now = self.shared.clock.wall_ms();
        self.close(now, None);
    }

    /// Open the next segment where none is open.
    fn open_next(&mut self) -> Result<(), Fault> {
        if self.open.is_some() {
            return Ok(());
        }
        let now = self.shared.clock.wall_ms();
        // The places that a split of a redaction named for its parts stay theirs.
        let taken = self.redaction.split_places();
        // A segment whose head found no room takes its head again in its own file, in the slot
        // of the count that it holds already: only a new file prunes for a slot.
        let opened = match self.head_waits.take() {
            Some(waits) => waits.retry(),
            None => {
                if self.retain.needs_slot() {
                    self.prune(true);
                }
                segment::open_next_or_wait(
                    &self.tree,
                    self.store,
                    self.next_number,
                    (now, self.size_bound),
                    self.head_bound(),
                    &taken,
                )
            }
        };
        let open = opened.map_err(|error| match error {
            // The file stands under its number with no head: the log takes no input, as a write
            // that finds no room, and the next open writes the head into the same file.
            SegmentError::HeadWaits(waits) => {
                tracing::debug!(target: TARGET, number = waits.number(), "the head of the next segment of the query log waits for room");
                self.head_waits = Some(waits);
                Fault::NoRoom
            }
            // The file of the head stands with a head that no sync covers: a second try would
            // name its number twice.
            SegmentError::Broken(why) => Fault::Stop(format!("the head of segment {}: {why}", self.next_number)),
            error if error.is_no_room() => {
                tracing::debug!(target: TARGET, %error, "the next segment of the query log waits for room");
                Fault::NoRoom
            }
            SegmentError::Durable(error) if redact::lasting(&error) => {
                tracing::warn!(target: TARGET, %error, "the next segment of the query log did not open, and no try clears it");
                Fault::Lasting(error.to_string())
            }
            error => {
                tracing::warn!(target: TARGET, %error, "the next segment of the query log did not open, and is tried again");
                Fault::Again
            }
        })?;
        // The catalog knows the place of the segment before any snapshot names it.
        self.reads.catalog().opened(open.number(), open.place());
        let mut state = self.shared.lock();
        state.segment = Some(open.number());
        state.frames.clear();
        state.names = OpenNames::opened(open.number());
        self.shared.publish(&state);
        drop(state);
        self.published = 0;
        self.unpublished_names.clear();
        self.open = Some(open);
        // Each segment starts at one in 1.
        self.runs = Some(Runs::new());
        // The head of the new segment is in, after the seal of the one before: the gauges show
        // both, also where no turn ends soon, as in a step of a redaction.
        self.retain.account.report();
        Ok(())
    }

    /// One sync of what the flush wrote. A sync that fails is repaired once, else the writes stop.
    fn sync(&mut self) -> Result<(), Fault> {
        let Some(open) = self.open.as_mut() else {
            return Ok(());
        };
        if open.durable_end() == open.written_end {
            return Ok(());
        }
        let unsynced = open.unsynced_bytes();
        let began = std::time::Instant::now();
        if let Err(error) = open.sync() {
            tracing::warn!(target: TARGET, %error, "a sync of the query log failed");
            let repaired = open.repair();
            metrics::histogram!(telemetry::SYNC_SECONDS).record(began.elapsed().as_secs_f64());
            repaired.map_err(|again| {
                Fault::Stop(format!(
                    "a sync failed ({error}), and so did its repair: {again}"
                ))
            })?;
        } else {
            metrics::histogram!(telemetry::SYNC_SECONDS).record(began.elapsed().as_secs_f64());
        }
        self.shared.free_pending(unsynced);
        Ok(())
    }

    /// After a sync: the ids learn the last synced id, the rows of the synced frames leave the
    /// chunks, and the frames enter the snapshot, in one swap. Their bytes leave what waits.
    fn after_sync(&mut self) {
        let mut state = self.shared.lock();
        let mut freed = 0;
        self.appended.clear();
        if let Some(written) = self.written {
            if let Some(ids) = state.ids.as_mut() {
                ids.synced(written);
            }
            freed += leave(&mut state, written);
            state.synced = Some(written);
        }
        // The bytes of the groups leave only once a sync covers every group that the writer took.
        if self.counts.is_empty() && !self.writing_counts {
            freed += std::mem::take(&mut self.counts_bytes);
            state.in_flight = None;
        }
        let covered = self.published;
        if let Some(open) = &self.open {
            let entries = open.entries();
            if let Some(last) = entries.last().filter(|_| entries.len() > self.published) {
                let fresh = std::mem::take(&mut self.unpublished_names);
                state.names.add(fresh, last.number);
                state.frames.push(entries[self.published..].into());
                self.published = entries.len();
            }
        }
        self.shared.publish(&state);
        drop(state);
        self.shared.free_pending(freed);
        if let Some(open) = &self.open {
            count_synced(&open.entries()[covered..self.published]);
        }
    }

    fn stop(&mut self, why: String) {
        // The file stays on the disk with what the handle holds past the snapshot, frames or
        // bytes that no sync covers, and a later start takes them up: the count waits for it.
        if self.open.as_ref().is_some_and(|open| {
            open.durable_end() != open.written_end || open.entries().len() > self.published
        }) {
            self.open_not_in_full = true;
        }
        self.retain.feed_uncounted(self.open_not_in_full);
        self.open = None;
        stop(&self.shared, why);
    }
}

/// Count the frames of `entries`, which a sync just covered, by their kind, and the rows of the
/// frames of rows: a row counts once, when a sync covers its frame.
fn count_synced(entries: &[crate::frame::IndexEntry]) {
    for entry in entries {
        metrics::counter!(telemetry::FRAMES, telemetry::KIND => telemetry::kind_label(entry.kind))
            .increment(1);
        if entry.kind == crate::frame::Kind::Rows {
            metrics::counter!(telemetry::ROWS).increment(u64::from(entry.rows));
        }
    }
}

/// The writer as the log of a close of the rollups: its appends, with the seals of segments and
/// the repairs of a write, and its syncs.
impl crate::rollup::Log for Writer {
    fn append(&mut self, body: &Body<'_>) -> Result<Position, LogFault> {
        Self::append(self, body).map_err(|fault| match fault {
            Fault::Again | Fault::Lasting(_) | Fault::Unwritable(_) | Fault::NoRoom => {
                LogFault::Again
            }
            Fault::Stop(why) => LogFault::Stop(why),
        })
    }

    fn sync(&mut self) -> Result<(), LogFault> {
        match Self::sync(self) {
            Ok(()) => {
                self.after_sync();
                Ok(())
            }
            Err(Fault::Stop(why)) => Err(LogFault::Stop(why)),
            Err(_) => Err(LogFault::Again),
        }
    }

    fn tree(&self) -> &Tree {
        &self.tree
    }

    fn segment(&self) -> Option<Segment> {
        self.open.as_ref().map(|open| Segment {
            number: open.number(),
            path: open.place().path(),
        })
    }

    fn forgotten(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.forgotten)
    }

    fn held(&self) -> Option<&crate::durable::BackupsOut> {
        self.redaction.held()
    }

    fn room(&self) -> Option<&Arc<MonthRoom>> {
        self.room.as_ref()
    }

    fn hold(&self) -> crate::rollup::Hold {
        self.hold_now()
    }
}

/// The least and the largest of `times`.
pub(super) fn span_of(times: impl IntoIterator<Item = i64>) -> Option<(i64, i64)> {
    times.into_iter().fold(None, |span, at| match span {
        None => Some((at, at)),
        Some((least, most)) => Some((least.min(at), most.max(at))),
    })
}

/// Take the rows past `after` and up to `last` out of the chunks that wait, a chunk that holds
/// rows on both sides split in two. The bytes that left.
fn cut(state: &mut State, after: u64, last: u64) -> usize {
    let mut freed = 0;
    let chunks = std::mem::take(&mut state.chunks);
    for chunk in chunks {
        let lost = |row: &Held| row.id() > after && row.id() <= last;
        if !chunk.rows.iter().any(lost) {
            state.chunks.push(chunk);
            continue;
        }
        freed += chunk
            .rows
            .iter()
            .filter(|row| lost(row))
            .map(Held::bytes)
            .sum::<usize>();
        let before: Vec<Held> = chunk
            .rows
            .iter()
            .filter(|row| row.id() <= after)
            .cloned()
            .collect();
        let behind: Vec<Held> = chunk
            .rows
            .iter()
            .filter(|row| row.id() > last)
            .cloned()
            .collect();
        for rows in [before, behind] {
            if !rows.is_empty() {
                state.chunks.push(Arc::new(Chunk {
                    bytes: rows.iter().map(Held::bytes).sum(),
                    rows,
                    taken: chunk.taken,
                }));
            }
        }
    }
    freed
}

/// Take the rows at `written` or before out of the chunks that wait, a chunk that a frame cut
/// split in two. The bytes that left.
pub(super) fn leave(state: &mut State, written: u64) -> usize {
    let mut freed = 0;
    let chunks = std::mem::take(&mut state.chunks);
    for chunk in chunks {
        if chunk.last_id() <= written {
            freed += chunk.bytes;
        } else if let Some(rest) = chunk.after(written) {
            freed += chunk.bytes.saturating_sub(rest.bytes);
            state.chunks.push(Arc::new(rest));
        } else {
            state.chunks.push(chunk);
        }
    }
    freed
}
