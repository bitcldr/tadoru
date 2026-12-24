//! A panic of a thread of the flow counts as a crash. The writes stop, and no exact count of what
//! the threads held is kept. One gap of an unknown count covers the time from the least time that
//! the panic can lose to the panic, and a second one covers the time from the panic to the stop,
//! so a read of that time knows that it is not whole.
//!
//! The least time is the least of the last row that the log holds and of the times that the flow
//! tracks: the marks of the writer, with the least and the largest time of what a flush took out of
//! the shared state, the time of the item in the hand of the intake, the times of its open rows,
//! and the times of what the shared state holds. A panic never leaves a mark half changed. A loss
//! after the first gap, of a time before it, gets one more gap at the stop, which ends where the
//! first one begins. The second gap ends at the stop, or at the largest time of a loss where that
//! is later.
//!
//! The writer writes the gaps where it still runs: after a panic of the intake, and after a panic
//! of its own, which it catches. It trusts nothing that it held, as a panic can leave it half
//! changed. It reads the log again from the disk as a start does, with the cut of a torn tail, and
//! the rows that this read finds on the disk are not counted as lost. Where a step of that fails,
//! the writes stop with no gap of the panic. Where the limit of the stop ends first, or the process
//! ends before the stop, the next start writes the second gap. It reads the gaps of the panics in
//! the order of the segments and of their frames, and finds a first gap that no later gap closes
//! by a begin where it ends.

use std::panic::{self, AssertUnwindSafe};

use super::FLUSH_EVERY;
use super::held::Held;
use super::shared::Shared;
use super::writer;
use crate::HOUR_MS;
use crate::durable::Tree;
use crate::frame::{Body, Gap, GapCause, Kind};
use crate::index::SegmentEntry;
use crate::reads::Reads;
use crate::segment::{self, AppendError, Known, OpenSegment, Start};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::flow::panicked";

/// Why the writes stopped after a panic of the writer.
pub(crate) const WRITER: &str = "the writer thread of the query log panicked";

/// Why the writes stopped after a panic of the intake.
pub(crate) const INTAKE: &str = "the intake thread of the query log panicked";

/// Note a panic of a thread of the flow: its time, the first panic alone, and the stop of the
/// writes for `why`.
pub(super) fn mark(shared: &Shared, why: &str) {
    let _ = shared.panicked.set(shared.clock.wall_ms());
    writer::stop(shared, why.to_owned());
    // The writer waits for its turn under the lock, so the call under it cannot come between its
    // look at the stop and its wait.
    let _state = shared.lock();
    shared.turned.notify_all();
}

/// After a panic at `at`: the log read again from the disk as `start` says, the first gap of the
/// panic appended and synced, then at the stop the second one. Each step on the disk counts in
/// the limit of the stop, and a panic in one of them is a step that failed.
pub(super) fn recover(shared: &Shared, (tree, reads): (&Tree, &Reads), start: &Start, at: i64) {
    let opened = panic::catch_unwind(AssertUnwindSafe(|| {
        shared.on_disk(|| {
            #[cfg(test)]
            shared.in_recovery.run();
            open_with_gap(shared, tree, start, at)
        })
    }));
    #[cfg(test)]
    shared
        .recovered
        .store(true, std::sync::atomic::Ordering::Release);
    let Recovered {
        open,
        segments,
        first,
        store,
        last_id,
    } = match opened {
        Ok(Ok(opened)) => opened,
        Ok(Err(why)) => {
            tracing::warn!(target: TARGET, %why, "after a panic, the query log could not write the gap of the loss, and no gap covers it");
            return;
        }
        Err(_) => {
            tracing::warn!(target: TARGET, "after a panic, the write of the gap of the loss panicked too, and no gap covers it");
            return;
        }
    };
    tracing::info!(target: TARGET, from = first.from_at, to = first.to_at, "after a panic, the query log wrote the gap of the loss");
    // The catalog of the reads takes the log as the read of the disk found it, with the seal of
    // the gap, before the snapshot names its open segment: a panic between a change of the disk
    // and its feed leaves it naming a segment that went, or missing one.
    let counted = writer::uncounted(
        writer::not_in_full(&segments),
        tree.account().map(AsRef::as_ref),
        writer::untiled(&open),
    );
    reads.restart(
        segments.iter().filter_map(SegmentEntry::of_known),
        (open.number(), open.place()),
        counted,
    );
    // The rows that the read of the disk found are on the disk: the end of the flow does not
    // count them as lost.
    on_the_disk(shared, &open, last_id);
    wait_for_stop(shared);
    if shared.past_stop() {
        tracing::info!(target: TARGET, "the limit of the stop ended before the second gap of the panic: the next start writes it");
        return;
    }
    // What was lost after the first gap: the drops since, and what the end of the flow counts.
    let lost = tracked(shared);
    let now = shared.clock.wall_ms();
    let mut second = segment::after_panic(&first, now);
    if let Some((_, most)) = lost {
        second.to_at = second.to_at.max(most);
    }
    // A loss of a time before the first gap gets a gap of its own, which ends where the first
    // begins, so the second gap still begins where the first ends.
    let below = lost
        .filter(|(least, _)| *least < first.from_at)
        .map(|(least, _)| Gap {
            from_at: least,
            to_at: first.from_at,
            rows: None,
            cause: GapCause::Dropped,
        });
    let start = Start { now, ..*start };
    let closed = panic::catch_unwind(AssertUnwindSafe(|| {
        shared.on_disk(|| {
            // No read runs once the stop began, so no seal here goes to the catalog.
            let open = match below {
                Some(below) => {
                    append_synced(tree, open, &below, store, &start)
                        .map_err(|why| format!("the gap of a loss before the first gap: {why}"))?
                        .0
                }
                None => open,
            };
            append_synced(tree, open, &second, store, &start)
        })
    }));
    match closed {
        Ok(Ok(_)) => {}
        Ok(Err(why)) => {
            tracing::warn!(target: TARGET, %why, "a gap of the stop after a panic could not be written: the next start writes the second gap");
        }
        Err(_) => {
            tracing::warn!(target: TARGET, "the write of the gaps of the stop after a panic panicked: the next start writes the second gap");
        }
    }
}

/// What the read of the log after a panic gives: the segment that holds the first gap, the other
/// segments, the gap, the store of the log, and the last id of the rows on the disk.
struct Recovered {
    open: OpenSegment,
    /// The segments of the log but the open one, as the read found them, with the seal of the gap.
    segments: Vec<Known>,
    first: Gap,
    store: [u8; 16],
    last_id: Option<u64>,
}

/// The least and the largest time of what can still be lost, as the flow holds it in memory: the
/// marks of what the writer took, the item in the hand of the intake, its open rows, the rows that
/// no sync covers, the rows with no id, the hours of the count groups, and the drops of the slots.
///
/// The intake moves an item from its hand to its open rows, and from there to the shared state.
/// It notes the new place before it clears the old one. The reads here go in the same order, so an
/// item that moves meanwhile is in one of them. An item that the intake takes off the queue after
/// the read of its hand can be missing here: its time gets a gap at the stop.
fn tracked(shared: &Shared) -> Option<(i64, i64)> {
    let marks = [
        shared.taken.get(),
        shared.in_hand.get(),
        shared.in_open.get(),
    ]
    .into_iter()
    .flatten()
    .flat_map(|(least, most)| [least, most]);
    let state = shared.lock();
    let synced = state.synced.unwrap_or(0);
    let rows = state
        .chunks
        .iter()
        .flat_map(|chunk| chunk.rows.iter())
        .filter(|row| row.id() > synced)
        .chain(state.unnumbered.iter())
        .map(Held::at);
    let hours = state
        .counts
        .queries()
        .flat_map(|(hour, _)| [hour, hour.saturating_add(HOUR_MS - 1)]);
    let drops = shared
        .dropped
        .span()
        .into_iter()
        .flat_map(|(first, last)| [first, last]);
    writer::span_of(rows.chain(hours).chain(drops).chain(marks))
}

/// The rows of ids up to `last_id` leave what waits, as a sync took them: the read of the disk
/// after a panic found them in a frame. The snapshot takes the number and the frames of `open`,
/// the segment that the read took up, so a reader finds those rows there.
fn on_the_disk(shared: &Shared, open: &OpenSegment, last_id: Option<u64>) {
    let mut state = shared.lock();
    let mut freed = 0;
    if let Some(last_id) = last_id {
        let synced = state.synced.map_or(last_id, |synced| synced.max(last_id));
        freed = writer::leave(&mut state, synced);
        state.synced = Some(synced);
    }
    state.segment = Some(open.number());
    state.frames = match open.entries() {
        [] => Vec::new(),
        entries => vec![entries.into()],
    };
    shared.publish(&state);
    drop(state);
    shared.free_pending(freed);
}

/// The log read again from the disk, with the first gap of the panic at `at` appended and synced.
/// It begins at the least of the last row that the log holds and of the times that the flow
/// tracks of what it can lose, and at `at` where neither is there.
fn open_with_gap(
    shared: &Shared,
    tree: &Tree,
    start: &Start,
    at: i64,
) -> Result<Recovered, String> {
    let segment::Log {
        open,
        mut segments,
        report,
    } = segment::start_into(tree, start, &shared.damaged)
        .map_err(|error| format!("the start of the log: {error}"))?;
    let store = report.store.unwrap_or(start.store);
    let last = open
        .entries()
        .iter()
        .filter(|entry| entry.kind == Kind::Rows)
        .map(|entry| entry.max_at)
        .max()
        .or_else(|| segments.iter().filter_map(|known| known.max_at).max());
    let least = [last, tracked(shared).map(|(least, _)| least)]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(at);
    let gap = Gap {
        from_at: least.min(at),
        to_at: least.max(at),
        rows: None,
        cause: GapCause::Dropped,
    };
    let last_id = report.last_id;
    let (open, sealed) = append_synced(tree, open, &gap, store, start)?;
    segments.extend(sealed);
    Ok(Recovered {
        open,
        segments,
        first: gap,
        store,
        last_id,
    })
}

/// Append `gap` to `open` and sync it. Where a rule of the seal refuses it, the segment is sealed
/// by the rule and the gap goes to the next one. The segment that holds it, and the summary of the
/// segment that it sealed, where it sealed one.
fn append_synced(
    tree: &Tree,
    mut open: OpenSegment,
    gap: &Gap,
    store: [u8; 16],
    start: &Start,
) -> Result<(OpenSegment, Option<Known>), String> {
    let body = Body::Gap(*gap);
    let mut sealed = None;
    match open.append(&body) {
        Ok(_) => {}
        Err(AppendError::SealFirst(rule)) => {
            let number = open.number();
            let head = open.head(store);
            let seal = open
                .seal(rule)
                .map_err(|error| format!("the seal of segment {number}: {error}"))?;
            sealed = Some(segment::of_sealed(&seal, head));
            open = segment::open_next(tree, store, number + 1, start.now, start.size_bound)
                .map_err(|error| format!("the segment of the gap: {error}"))?;
            open.append(&body)
                .map_err(|error| format!("the gap of the panic: {error}"))?;
        }
        Err(error) => return Err(format!("the gap of the panic: {error}")),
    }
    open.sync()
        .map_err(|error| format!("the sync of the gap of the panic: {error}"))?;
    Ok((open, sealed))
}

/// Wait until a stop of the flow begins and the intake drained the queue, or the limit of the stop
/// ended: nothing more comes in.
fn wait_for_stop(shared: &Shared) {
    let mut state = shared.lock();
    while !(shared.is_stopping() && (state.drained || shared.past_stop())) {
        let until = shared.within_stop(shared.clock.mono() + FLUSH_EVERY);
        state = shared.wait(state, shared.clock.wait_for(until));
    }
}
