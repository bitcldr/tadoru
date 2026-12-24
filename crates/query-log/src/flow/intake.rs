//! The intake thread: it takes the items off the queue, in memory alone, and touches no file.
//!
//! It gives each row its id where the ids of the run are there, and else keeps it, in order,
//! until the writer has the start frame of the run on the disk. It adds each count to the group
//! of its hour. It publishes the rows that wait at 256 rows and each second, and on the same timer
//! it says whether the oldest item that no sync covers is older than twice `FLUSH_EVERY`. It takes
//! no item while all that waits holds `PENDING_BYTES` less the room of the frames of a retry: it
//! publishes its rows and wakes the writer for a flush, and the queue fills and drops meanwhile. At
//! a stop it drains the queue, and counts as lost each item that nothing can write any more.
//!
//! At a stop the intake closes the queue once it reads it empty, or at once where the limit of the
//! stop ends: a send from then on counts its item as lost, and the intake takes items until no send
//! that came before the close is on its way. Its waits end at the limit of the stop.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError};
use std::time::Duration;

use super::held::Held;
use super::panicked;
use super::shared::{Chunk, Shared, State};
use super::{
    FLUSH_BYTES, FLUSH_EVERY, FLUSH_ROWS, Item, PUBLISH_EVERY, PUBLISH_ROWS, TAKE_BOUND, What,
    micros,
};
use crate::handle::Loss;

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

/// Count each item of `items` as lost, and close the queue so each later send counts itself: a
/// start that did not come, as no intake runs for it.
pub(crate) fn lose_all(shared: Arc<Shared>, items: &Receiver<Item>) {
    lose_by(shared, items, true);
}

/// [`lose_all`] with no wait for a send on its way: each item that the queue holds now counts.
/// Whether no send that counted its item is still on its way to the queue.
pub(crate) fn lose_now(shared: Arc<Shared>, items: &Receiver<Item>) -> bool {
    lose_by(shared, items, false)
}

fn lose_by(shared: Arc<Shared>, items: &Receiver<Item>, wait: bool) -> bool {
    let next_tick = shared.clock.mono() + PUBLISH_EVERY;
    let intake = Intake {
        shared,
        open: Open::default(),
        next_tick,
    };
    intake.lose_the_queue_by(items, wait)
}

/// Run the intake until a stop, and drain the queue at its end.
pub(crate) fn run(shared: Arc<Shared>, items: &Receiver<Item>) {
    let next_tick = shared.clock.mono() + PUBLISH_EVERY;
    let mut end = End {
        intake: Intake {
            shared,
            open: Open::default(),
            next_tick,
        },
        items,
    };
    let intake = &mut end.intake;
    loop {
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        crate::testing::intake_holds(Arc::as_ptr(&intake.shared) as usize);
        intake.tick_when_due();
        intake.pause_when_asked();
        // While a seal waits, each item drops, which needs no room.
        let seal_waits = intake.shared.seal_waits.load(Ordering::Acquire);
        if intake.shared.pending() >= TAKE_BOUND && !seal_waits {
            // At a stop with the writes stopped, with the writer gone, or past the limit of the
            // stop, nothing frees room: what the queue holds is lost, and counted.
            let shared = &intake.shared;
            let ended = shared.stopped.get().is_some()
                || shared.writer_ended.load(Ordering::Acquire)
                || shared.past_stop();
            if shared.is_stopping() && ended {
                intake.lose_the_queue(items);
                break;
            }
            intake.wait_for_room();
            continue;
        }
        if intake.shared.past_stop() {
            // The limit of the stop ended: the queue closes, and what it holds is counted.
            intake.lose_the_queue(items);
            break;
        }
        #[cfg(test)]
        if intake.shared.is_stopping() {
            intake.shared.each_read.run();
        }
        let item = match intake.shared.is_stopping() {
            true => match items.try_recv() {
                Ok(item) => item,
                Err(TryRecvError::Empty) if intake.close() => break,
                // A send counted its item and has not handed it to the queue yet.
                Err(TryRecvError::Empty) => {
                    std::thread::yield_now();
                    continue;
                }
                Err(TryRecvError::Disconnected) => break,
            },
            false => {
                #[cfg(test)]
                intake.shared.before_wait.run();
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
    #[cfg(test)]
    intake.shared.after_drain.run();
}

/// The end of the intake thread, also in a panic. A panic counts as a crash: the writes stop, the
/// writer writes the gaps of the panic, and the queue closes, with what it holds counted. The rest
/// of the drain is published and told to the writer, and the end of the thread counts what no sync
/// covers. The thread says that it ended only after that.
struct End<'a> {
    intake: Intake,
    items: &'a Receiver<Item>,
}

impl Drop for End<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            // The item in the hand of the intake is lost before the mark, so the gap of the panic
            // finds it among the drops.
            let shared = Arc::clone(&self.intake.shared);
            if let Some((at, _)) = shared.in_hand.get() {
                shared.lose(at, 1, Loss::WriteFailed);
            }
            // The open rows go to the shared state before the mark too, so the gap of the panic
            // finds their times.
            {
                let mut state = shared.lock();
                publish(&mut self.intake.open, &shared, &mut state);
            }
            panicked::mark(&shared, panicked::INTAKE);
            #[cfg(test)]
            shared.after_mark.run();
            self.intake.lose_the_queue(self.items);
        }
        self.intake.drained();
        self.intake.shared.end_thread();
    }
}

impl Intake {
    /// Close the queue to every send from now on, and say whether no send that came before is
    /// still on its way to the queue.
    fn close(&self) -> bool {
        self.shared.closed.store(true, Ordering::SeqCst);
        self.shared.queued.load(Ordering::SeqCst) == 0
    }

    /// Take one item off the queue: count it out of the queue, and keep it. Its send leaves its
    /// epoch once the item is kept or counted, after the lock of the state is free.
    fn take(&mut self, item: Item) {
        let (epoch, counted) = (item.epoch, !matches!(item.what, What::Wake));
        self.take_item(item);
        if counted {
            self.shared.leave_epoch(epoch);
        }
    }

    fn take_item(&mut self, item: Item) {
        let shared = &self.shared;
        shared.queued_bytes.fetch_sub(item.bytes, Ordering::AcqRel);
        if !matches!(item.what, What::Wake) && shared.queued.fetch_sub(1, Ordering::AcqRel) > 1 {
            // The items left in the queue came after this one.
            shared.head.fetch_max(item.stamp, Ordering::AcqRel);
        }
        let now = shared.clock.mono();
        // The time of the item stays in `in_hand` until the shared state or the open rows hold
        // it, so a panic in between loses it with its time and its count.
        let at = match &item.what {
            What::Wake => None,
            What::Row(row) => Some(row.at()),
            What::Count(count) => Some(count.at()),
        };
        if let Some(at) = at {
            shared.in_hand.set(Some((at, at)));
        }
        #[cfg(test)]
        if at.is_some() {
            shared.in_take.run();
        }
        let handled = match item.what {
            What::Wake => false,
            // A seal of the rollups waits for room: the log takes nothing until it passes.
            What::Row(row) if shared.seal_waits.load(Ordering::Acquire) => {
                shared.dropped.record(row.at());
                Loss::StoreFull.count(1);
                true
            }
            What::Count(count) if shared.seal_waits.load(Ordering::Acquire) => {
                shared.lose(count.at(), 1, Loss::StoreFull);
                true
            }
            What::Row(row) => {
                // The row keeps its client only with the proof of this flow, and where no off of
                // `store_clients` came since its construction, as a count keeps its transport. It
                // keeps its names only with that proof too, and where no off of `store_names`
                // came since. A row with no proof keeps neither. The frame and the page check both
                // counts of the offs again.
                let reading = shared.switches.read();
                let ours = row.stamp.filter(|stamp| stamp.flow == shared.serial);
                let privacy = crate::Privacy {
                    store_names: ours
                        .is_some_and(|stamp| reading.keeps_names_of(stamp.names_offs())),
                    store_clients: ours
                        .is_some_and(|stamp| reading.keeps_transport_of(stamp.offs())),
                };
                let held = Held::of(&row, privacy).checked_at(reading);
                self.keep(held, now);
                true
            }
            What::Count(count) => {
                let mut state = shared.lock();
                // The switches are read under the lock, so a strip of the writer comes before the
                // read or after the add. The count keeps its transport only with the proof of this
                // flow, and where no off came since its construction.
                let reading = shared.switches.read();
                let proven = count.stamp.is_some_and(|stamp| {
                    stamp.flow == shared.serial && reading.keeps_transport_of(stamp.offs())
                });
                let count = match proven {
                    true => count,
                    false => count.without_transport(),
                };
                let grew = state.counts.add(&count, now, reading.offs);
                shared.add_pending(grew);
                true
            }
        };
        self.shared.in_hand.set(None);
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if handled {
            self.shared.handled.fetch_add(1, Ordering::AcqRel);
        }
        #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
        let _ = handled;
    }

    /// Close the queue, and count each item that it still holds as lost: nothing writes it any
    /// more. The queue closes first, so the sends that go on add nothing to it, and the loop ends
    /// once the items of the sends that came before the close are counted.
    fn lose_the_queue(&self, items: &Receiver<Item>) {
        self.lose_the_queue_by(items, true);
    }

    /// [`Self::lose_the_queue`], and with `wait` false, no wait for a send that counted its item
    /// and has not handed it to the queue yet. Whether no such send is left.
    fn lose_the_queue_by(&self, items: &Receiver<Item>, wait: bool) -> bool {
        let shared = &self.shared;
        shared.closed.store(true, Ordering::SeqCst);
        let loss = match shared.stopped.get() {
            Some(_) => Loss::WriteFailed,
            None => Loss::LogOff,
        };
        let mut lost = 0;
        loop {
            let item = match items.try_recv() {
                Ok(item) => item,
                Err(TryRecvError::Empty) if self.close() => break,
                Err(TryRecvError::Empty) if !wait => {
                    Self::warn_of_lost(lost);
                    return false;
                }
                Err(TryRecvError::Empty) => {
                    std::thread::yield_now();
                    continue;
                }
                Err(TryRecvError::Disconnected) => break,
            };
            shared.queued_bytes.fetch_sub(item.bytes, Ordering::AcqRel);
            let at = match &item.what {
                What::Wake => continue,
                What::Row(row) => row.at(),
                What::Count(count) => count.at(),
            };
            shared.queued.fetch_sub(1, Ordering::AcqRel);
            shared.lose(at, 1, loss);
            item.done(shared);
            lost += 1;
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            shared.handled.fetch_add(1, Ordering::AcqRel);
        }
        Self::warn_of_lost(lost);
        true
    }

    fn warn_of_lost(lost: u64) {
        if lost > 0 {
            tracing::warn!(target: TARGET, items = lost, "the query log stopped with items in its queue that nothing writes, and counts them as dropped");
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
        // The marks take the time before `in_hand` lets it go, so it is in one of them always.
        shared.in_open.widen(row.at(), row.at());
        self.open.rows.push(row);
        #[cfg(test)]
        shared
            .open_rows
            .store(self.open.rows.len(), Ordering::Release);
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
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        self.shared.clock.intake_published(now);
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

    /// Publish the open rows and wake the writer, whose flush frees room, and wait for it until
    /// the next tick at most.
    fn wait_for_room(&mut self) {
        self.pause_when_asked();
        let shared = Arc::clone(&self.shared);
        let mut state = shared.lock();
        if shared.pending() >= TAKE_BOUND {
            publish(&mut self.open, &shared, &mut state);
            shared.turned.notify_all();
            let wait = shared.clock.wait_for(shared.within_stop(self.next_tick));
            drop(shared.wait(state, wait));
        }
    }

    /// The pause of a redaction, where the writer asks for it. The intake holds no item in its
    /// hand here, so it publishes its open rows, acks under the lock of the state, wakes the
    /// writer and waits. Its wait ends at the end of the pause, at a stop and past its limit, and
    /// at the end or the panic of the writer.
    fn pause_when_asked(&mut self) {
        let shared = Arc::clone(&self.shared);
        let mut state = shared.lock();
        if !state.pause.asked || state.pause.acked {
            return;
        }
        // The writer can end a pause and ask the next one before this wait looks again: the ack
        // then goes again, as the intake holds no item in its hand here either.
        while state.pause.asked && !ends_a_pause(&shared) {
            if !state.pause.acked {
                publish(&mut self.open, &shared, &mut state);
                state.pause.acked = true;
                shared.turned.notify_all();
            }
            let wait = shared.clock.wait_for(shared.within_stop(self.next_tick));
            state = shared.wait(state, wait);
        }
        state.pause.acked = false;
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

/// Whether a pause of the intake ends without the end of the pause: at a stop, past its limit,
/// and at the end or the panic of the writer.
fn ends_a_pause(shared: &Shared) -> bool {
    shared.is_stopping()
        || shared.past_stop()
        || shared.writer_ended.load(Ordering::Acquire)
        || shared.panicked.get().is_some()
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
    // The state holds the rows now, under its lock: a read of the marks that finds none here
    // finds the rows once it takes the lock.
    shared.in_open.set(None);
    shared.publish(state);
    #[cfg(test)]
    shared.open_rows.store(0, Ordering::Release);
    let due = state.fresh_rows >= FLUSH_ROWS || state.fresh_bytes >= FLUSH_BYTES;
    if due || shared.is_stopping() {
        shared.turned.notify_all();
    }
}
