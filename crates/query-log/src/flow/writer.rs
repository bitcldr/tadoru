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

use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::counts::{frame_bound, merge_groups, split};
use super::held::Held;
use super::shared::{Chunk, Shared, State};
use super::{FLUSH_BYTES, FLUSH_EVERY, FLUSH_ROWS, PUBLISH_ROWS, RETRY_ROOM, TAKE_BOUND};
use super::{begin, panicked};
use crate::durable::Tree;
use crate::frame::{
    Body, CountGroup, Counters, Gap, GapCause, MAX_HEADER, Position, Row, Unwritable,
};
use crate::part::{Ids, Part};
use crate::segment::{self, AppendError, MAX_SPAN_MS, OpenSegment, Rule, SegmentError, Start};
use crate::writer::{Loss, Window};
use crate::{HOUR_MS, Privacy};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::flow::writer";

/// The least time between two syncs of the writer. At a stop, only a step that failed waits for it
/// before it goes again.
pub const SYNC_GAP: Duration = Duration::from_secs(1);

/// How long the writer waits at a stop for the intake to hand it more, before it looks again.
const DRAIN_TICK: Duration = Duration::from_millis(10);

/// Why a step of the writer did not end.
#[derive(Debug)]
enum Fault {
    /// The step is tried again at the next turn: a write was cut back, or the next segment did not
    /// open.
    Again,
    /// The frame cannot be encoded. Nothing was written.
    Unwritable(Unwritable),
    /// The writes stop until a restart, for this reason.
    Stop(String),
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
}

pub(crate) struct Writer {
    shared: Arc<Shared>,
    tree: Tree,
    part: Part,
    store: [u8; 16],
    size_bound: u64,
    /// The segment that takes the appends, or none between a seal and the open of the next one.
    open: Option<OpenSegment>,
    next_number: u64,
    /// The entries of the open segment that the snapshot holds.
    published: usize,
    /// The last id of the rows that a frame holds, synced or not.
    written: Option<u64>,
    /// The count groups that the writer took and did not write yet, one for each hour, and the
    /// bytes of all that it took and no sync covers yet.
    counts: BTreeMap<i64, Counters>,
    counts_bytes: usize,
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
}

/// Run the writer: the start of its run, its turns until a stop, and the hand back of what it did
/// not write, so the end of the flow counts it. A panic of the writer, or of the intake, counts as
/// a crash: the writes stop, and the gaps of the panic cover the time from the least time that the
/// panic can lose to the stop, or to the largest such time where it is later.
pub(crate) fn run(shared: Arc<Shared>, tree: Tree, size_bound: u64, covered: Option<Position>) {
    let _end = End(Arc::clone(&shared));
    let fresh: [u8; 16] = rand::random();
    let mut tree = Some(tree);
    let mut writer = None;
    let served = panic::catch_unwind(AssertUnwindSafe(|| {
        serve(
            &shared,
            &mut tree,
            &mut writer,
            fresh,
            (size_bound, covered),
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
    let start = Start {
        store: fresh,
        now: shared.clock.wall_ms(),
        covered,
        size_bound,
    };
    panicked::recover(&shared, &tree, &start, at);
}

/// The start of the run, then the turns of the writer and its hand back. The tree leaves `tree`
/// only for the writer in `slot`, so a panic leaves it in one of the two.
fn serve(
    shared: &Arc<Shared>,
    tree: &mut Option<Tree>,
    slot: &mut Option<Writer>,
    fresh: [u8; 16],
    bounds: (u64, Option<Position>),
) {
    let (size_bound, covered) = bounds;
    let Some(ready) = tree
        .as_ref()
        .and_then(|tree| begin::start(shared, tree, fresh, size_bound, covered))
    else {
        return;
    };
    let Some(tree) = tree.take() else {
        return;
    };
    let (part, store, open, ids) = ready;
    let writer = slot.insert(Writer::started(
        Arc::clone(shared),
        tree,
        (part, store, size_bound),
        open,
    ));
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
    ) -> Self {
        let (part, store, size_bound) = held;
        let last_flush = shared.clock.mono();
        Self {
            shared,
            tree,
            part,
            store,
            size_bound,
            next_number: open.number() + 1,
            published: open.entries().len(),
            open: Some(open),
            written: None,
            counts: BTreeMap::new(),
            counts_bytes: 0,
            writing_counts: false,
            dropped: None,
            last_flush,
            appended: Vec::new(),
            again: false,
            more: false,
        }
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
            .chain(std::mem::take(&mut self.appended));
        self.shared.lock().counts.put_back(groups);
        if let Some(window) = self.dropped.take() {
            self.shared.dropped.put_back(window);
        }
    }

    /// Give the ids to the intake: first to the rows that it kept while the start ran, in their
    /// order, then to every row after them.
    fn give(&self, mut ids: Ids) {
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
        state.segment = self.open.as_ref().map(OpenSegment::number);
        // The frames of a segment that the start took up again are on the disk.
        state.frames = self
            .open
            .as_ref()
            .map(|open| open.entries())
            .filter(|entries| !entries.is_empty())
            .map(|entries| vec![entries.into()])
            .unwrap_or_default();
        self.shared.publish(&state);
        drop(state);
        self.shared.free_pending(freed);
        self.shared.starting.store(false, Ordering::Release);
        tracing::debug!(target: TARGET, "the query log started its run");
    }

    /// The turns of the writer, until a stop drains what waits.
    fn serve(&mut self) {
        loop {
            if self.shared.stopped.get().is_some() {
                return;
            }
            match self.wait_turn() {
                Turn::Stopped => return,
                Turn::Flush => self.flush(),
                Turn::Drain => {
                    self.flush();
                    if self.drained() {
                        tracing::debug!(target: TARGET, "the query log wrote what waited at the stop");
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
                    return;
                }
            }
        }
    }

    /// Whether the intake drained the queue and every item is on the disk.
    fn drained(&self) -> bool {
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
            // An intake at its bound takes no item until a flush frees room.
            let rows_due = self.again
                || self.more
                || state.fresh_rows >= FLUSH_ROWS
                || state.fresh_bytes >= FLUSH_BYTES
                || shared.pending() >= TAKE_BOUND;
            let timer = self.last_flush + FLUSH_EVERY;
            if (rows_due && now >= gap_end) || now >= timer {
                return Turn::Flush;
            }
            let until = if rows_due { gap_end.min(timer) } else { timer };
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
        self.again = false;
        self.more = false;
        self.reserve();
        let done = self
            .open_next()
            .and_then(|()| self.roll_day())
            .and_then(|()| {
                let (chunks, privacy) = self.take();
                self.write_rows(&chunks, privacy)
            });
        let done = done
            .and_then(|()| self.write_counts())
            .and_then(|()| self.write_gap());
        #[cfg(test)]
        self.shared.before_sync.run();
        let done = done.and_then(|()| self.sync());
        match done {
            Ok(()) => {
                self.after_sync();
                // The sync covers what the flush took: the marks fall back to what the writer
                // still holds for the next turn.
                self.shared.taken.set(self.held_span());
            }
            Err(Fault::Again | Fault::Unwritable(_)) => self.again = true,
            Err(Fault::Stop(why)) => self.stop(why),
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
    fn take(&mut self) -> (Vec<Arc<Chunk>>, Privacy) {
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
        let (groups, bytes, oldest) = state.counts.take();
        merge_groups(&mut self.counts, groups);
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
        (chunks, self.shared.switches.reading())
    }

    /// The frames of the rows of `chunks` past the last one written: 4,096 rows, 4 MiB of rows,
    /// and 24 hours of `at` at most each.
    fn write_rows(&mut self, chunks: &[Arc<Chunk>], privacy: Privacy) -> Result<(), Fault> {
        let after = self.written.unwrap_or(0);
        let mut rows = chunks
            .iter()
            .flat_map(|chunk| chunk.rows.iter())
            .filter(|row| row.id() > after)
            .peekable();
        while rows.peek().is_some() {
            let mut frame: Vec<Row<'_>> = Vec::new();
            let (mut bytes, mut least, mut most) = (0, i64::MAX, i64::MIN);
            while let Some(row) = rows.peek() {
                let (at, more) = (row.at(), row.encoded_bytes());
                let span = i128::from(most.max(at)) - i128::from(least.min(at));
                let fits = frame.len() < FLUSH_ROWS
                    && bytes + more <= FLUSH_BYTES
                    && span <= i128::from(MAX_SPAN_MS);
                if !frame.is_empty() && !fits {
                    break;
                }
                frame.push(row.view(privacy));
                (bytes, least, most) = (bytes + more, least.min(at), most.max(at));
                rows.next();
            }
            let last = frame.last().map(|row| row.id);
            if !self.has_room(bytes + bytes / 64 + MAX_HEADER) {
                // The rest waits for the next turn, after the sync of what this one wrote.
                self.more = true;
                #[cfg(test)]
                self.shared.splits.fetch_add(1, Ordering::AcqRel);
                return Ok(());
            }
            match self.append(&Body::Rows(frame)) {
                Ok(()) => {}
                Err(Fault::Unwritable(why)) => {
                    tracing::warn!(target: TARGET, %why, "a frame of rows could not be encoded, and its rows are dropped");
                    self.lost_frame(chunks, after.max(self.written.unwrap_or(0)), last);
                }
                Err(fault) => return Err(fault),
            }
            self.written = last.or(self.written);
        }
        Ok(())
    }

    /// Count the rows of `chunks` past `after` and up to `last` as dropped, and take them out of
    /// the chunks that wait: their frame cannot be written. The rows before them stay, as they wait
    /// for a sync, so the end of the flow counts each row once.
    fn lost_frame(&self, chunks: &[Arc<Chunk>], after: u64, last: Option<u64>) {
        let last = last.unwrap_or(after);
        for row in chunks.iter().flat_map(|chunk| chunk.rows.iter()) {
            if row.id() > after && row.id() <= last {
                self.shared.dropped.record(row.at());
                Loss::WriteFailed.count(1);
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

    /// The counts frames of the groups that the writer took, split within the bounds of a frame,
    /// the hours of each rising. The groups of a frame that is appended wait for its sync. A frame
    /// that fails, and the frames after it, go back into the groups, each merged into the group of
    /// its hour, and go again at the next turn.
    fn write_counts(&mut self) -> Result<(), Fault> {
        if self.counts.is_empty() {
            return Ok(());
        }
        let groups = std::mem::take(&mut self.counts)
            .into_iter()
            .map(|(hour, counters)| CountGroup { hour, counters })
            .collect();
        let mut frames = split(groups).into_iter();
        self.writing_counts = true;
        let done = loop {
            let Some(groups) = frames.next() else {
                break Ok(());
            };
            #[cfg(test)]
            self.shared.in_counts.run();
            if !self.has_room(frame_bound(&groups) + MAX_HEADER) {
                self.more = true;
                #[cfg(test)]
                self.shared.splits.fetch_add(1, Ordering::AcqRel);
                merge_groups(&mut self.counts, groups.into_iter().chain(frames.flatten()));
                break Ok(());
            }
            let body = Body::Counts(groups);
            let appended = self.append(&body);
            let Body::Counts(groups) = body else {
                break Ok(());
            };
            match appended {
                Ok(()) => self.appended.extend(groups),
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
            Ok(()) => Ok(()),
            Err(Fault::Unwritable(why)) => {
                tracing::warn!(target: TARGET, %why, "the gap of the items that dropped could not be encoded, and goes again");
                self.shared.dropped.put_back(window);
                Ok(())
            }
            Err(fault) => {
                self.dropped = Some(window);
                Err(fault)
            }
        }
    }

    /// Append `body` to the open segment. A rule of the seal seals it first and opens the next
    /// segment. A write that fails is cut back, and goes again at the next turn.
    fn append(&mut self, body: &Body<'_>) -> Result<(), Fault> {
        #[cfg(test)]
        if self.shared.unencodable(body.kind()) {
            return Err(Fault::Unwritable(Unwritable::Differs));
        }
        for _ in 0..2 {
            let Some(open) = self.open.as_mut() else {
                return Err(Fault::Again);
            };
            let before = open.unsynced_bytes();
            let error = match open.append(body) {
                Ok(_) => {
                    let grew = open.unsynced_bytes().saturating_sub(before);
                    self.shared.add_pending(grew);
                    return Ok(());
                }
                Err(AppendError::SealFirst(rule)) => {
                    self.roll(rule)?;
                    continue;
                }
                Err(AppendError::Segment(SegmentError::Unwritable(why))) => {
                    return Err(Fault::Unwritable(why));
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
        if self.open.is_none() {
            return Err(Fault::Again);
        }
        self.sync()?;
        self.after_sync();
        let Some(open) = self.open.take() else {
            return Err(Fault::Again);
        };
        let number = open.number();
        open.seal(rule)
            .map_err(|error| Fault::Stop(format!("the seal of segment {number}: {error}")))?;
        self.next_number = number + 1;
        self.published = 0;
        self.open_next()
    }

    /// Open the next segment where none is open.
    fn open_next(&mut self) -> Result<(), Fault> {
        if self.open.is_some() {
            return Ok(());
        }
        let now = self.shared.clock.wall_ms();
        let open = segment::open_next(
            &self.tree,
            self.store,
            self.next_number,
            now,
            self.size_bound,
        )
        .map_err(|error| match error {
            // The file of the head stands with a head that no sync covers: a second try would
            // name its number twice.
            SegmentError::Broken(why) => Fault::Stop(format!("the head of segment {}: {why}", self.next_number)),
            error => {
                tracing::warn!(target: TARGET, %error, "the next segment of the query log did not open, and is tried again");
                Fault::Again
            }
        })?;
        let mut state = self.shared.lock();
        state.segment = Some(open.number());
        state.frames.clear();
        self.shared.publish(&state);
        drop(state);
        self.published = 0;
        self.open = Some(open);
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
        if let Err(error) = open.sync() {
            tracing::warn!(target: TARGET, %error, "a sync of the query log failed");
            open.repair().map_err(|again| {
                Fault::Stop(format!(
                    "a sync failed ({error}), and so did its repair: {again}"
                ))
            })?;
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
        if let Some(open) = &self.open {
            let entries = open.entries();
            if entries.len() > self.published {
                state.frames.push(entries[self.published..].into());
                self.published = entries.len();
            }
        }
        self.shared.publish(&state);
        drop(state);
        self.shared.free_pending(freed);
    }

    fn stop(&mut self, why: String) {
        self.open = None;
        stop(&self.shared, why);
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
