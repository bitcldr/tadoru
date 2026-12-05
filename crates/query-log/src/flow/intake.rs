//! The intake thread: it takes the items off the queue, in memory alone, and touches no file.
//!
//! It gives each row its id where the ids of the run are there, and else keeps it, in order,
//! until the writer has the start frame of the run on the disk. It adds each count to the group
//! of its hour. It publishes the rows that wait at 256 rows and each second, and on the same timer
//! it says whether the oldest item that no sync covers is older than twice `FLUSH_EVERY`. It takes
//! no item while all that waits holds [`PENDING_BYTES`], so the queue fills and drops instead.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError};
use std::time::Duration;

use super::held::Held;
use super::shared::{Chunk, Shared, State};
use super::{
    FLUSH_BYTES, FLUSH_EVERY, FLUSH_ROWS, Item, PENDING_BYTES, PUBLISH_EVERY, PUBLISH_ROWS, What,
    micros,
};
use crate::writer::Loss;

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::flow::intake";

/// The rows that the intake has taken and not published yet.
#[derive(Debug, Default)]
struct Open {
    rows: Vec<Held>,
    bytes: usize,
    encoded: usize,
    taken: Option<Duration>,
}

struct Intake {
    shared: Arc<Shared>,
    open: Open,
    /// The next tick of the publish and of the check of `writes_behind`, by the monotonic clock.
    next_tick: Duration,
}

/// Run the intake until a stop, and drain the queue at its end.
pub(crate) fn run(shared: Arc<Shared>, items: &Receiver<Item>) {
    let next_tick = shared.clock.mono() + PUBLISH_EVERY;
    let mut intake = Intake {
        shared,
        open: Open::default(),
        next_tick,
    };
    loop {
        intake.tick_when_due();
        if intake.shared.pending() >= PENDING_BYTES {
            // At a stop with the writes stopped, nothing frees room: what the queue holds is lost.
            if intake.shared.is_stopping() && intake.shared.stopped.get().is_some() {
                break;
            }
            intake.wait_for_room();
            continue;
        }
        let item = match intake.shared.is_stopping() {
            true => match items.try_recv() {
                Ok(item) => item,
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            },
            false => {
                let wait = intake.shared.clock.wait_for(intake.next_tick);
                match items.recv_timeout(wait) {
                    Ok(item) => item,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        };
        intake.take(item);
    }
    intake.drained();
}

impl Intake {
    /// Take one item off the queue: count it out of the queue, and keep it.
    fn take(&mut self, item: Item) {
        let shared = &self.shared;
        shared.queued_bytes.fetch_sub(item.bytes, Ordering::AcqRel);
        if !matches!(item.what, What::Wake) && shared.queued.fetch_sub(1, Ordering::AcqRel) > 1 {
            // The items left in the queue came after this one.
            shared.head.fetch_max(item.stamp, Ordering::AcqRel);
        }
        let now = shared.clock.mono();
        match item.what {
            What::Wake => {}
            What::Row(row) => {
                let held = Held::of(&row, shared.switches.reading());
                self.keep(held, now);
            }
            What::Count(count) => {
                let mut state = shared.lock();
                let grew = state.counts.add(&count, now);
                shared.add_pending(grew);
            }
        }
    }

    /// Keep `row`, taken at `now`: with its id where the ids are there, else in order until they
    /// are.
    fn keep(&mut self, mut row: Held, now: Duration) {
        let shared = &self.shared;
        let bytes = row.bytes();
        shared.add_pending(bytes);
        let mut state = shared.lock();
        let Some(ids) = state.ids.as_mut() else {
            state.unnumbered_since.get_or_insert(now);
            state.unnumbered.push(row);
            return;
        };
        match ids.give() {
            Ok(id) => row.id = id,
            Err(why) => {
                drop(state);
                tracing::trace!(target: TARGET, ?why, "a row got no id, and is dropped");
                shared.free_pending(bytes);
                shared.dropped.record(row.at());
                Loss::WriteFailed.count(1);
                return;
            }
        }
        self.open.taken.get_or_insert(now);
        self.open.bytes += bytes;
        self.open.encoded += row.encoded_bytes();
        self.open.rows.push(row);
        if self.open.rows.len() >= PUBLISH_ROWS {
            publish(&mut self.open, shared, &mut state);
        }
    }

    /// At each tick: publish the open rows, and say whether the writes are behind.
    fn tick_when_due(&mut self) {
        let now = self.shared.clock.mono();
        if now < self.next_tick {
            return;
        }
        self.next_tick = now + PUBLISH_EVERY;
        let shared = Arc::clone(&self.shared);
        let mut state = shared.lock();
        publish(&mut self.open, &shared, &mut state);
        let oldest = state.oldest();
        drop(state);
        let age = oldest.map(|oldest| now.saturating_sub(oldest));
        let behind = age.filter(|age| *age > 2 * FLUSH_EVERY);
        let was = self
            .shared
            .behind
            .swap(behind.map_or(0, micros), Ordering::AcqRel);
        match (was, behind) {
            (0, Some(age)) => tracing::warn!(target: TARGET, age_s = age.as_secs(),
                "the query log writes behind: the oldest row that no sync covers is older than two flushes"),
            (1.., None) => {
                tracing::info!(target: TARGET, "the query log writes are no longer behind")
            }
            _ => {}
        }
    }

    /// Wait for the writer to free room, until the next tick at most.
    fn wait_for_room(&self) {
        let state = self.shared.lock();
        if self.shared.pending() >= PENDING_BYTES {
            let wait = self.shared.clock.wait_for(self.next_tick);
            drop(self.shared.wait(state, wait));
        }
    }

    /// The queue is drained at a stop: publish the rest, and tell the writer.
    fn drained(&mut self) {
        let shared = Arc::clone(&self.shared);
        let mut state = shared.lock();
        publish(&mut self.open, &shared, &mut state);
        state.drained = true;
        drop(state);
        self.shared.turned.notify_all();
    }
}

/// Publish the open rows as a chunk, and wake the writer where a frame of rows is due, and at a
/// stop.
fn publish(open: &mut Open, shared: &Shared, state: &mut State) {
    let open = std::mem::take(open);
    if open.rows.is_empty() {
        return;
    }
    state.fresh_rows += open.rows.len();
    state.fresh_bytes += open.encoded;
    state.chunks.push(Arc::new(Chunk {
        rows: open.rows,
        bytes: open.bytes,
        taken: open.taken.unwrap_or_default(),
    }));
    shared.publish(state);
    let due = state.fresh_rows >= FLUSH_ROWS || state.fresh_bytes >= FLUSH_BYTES;
    if due || shared.is_stopping() {
        shared.turned.notify_all();
    }
}
