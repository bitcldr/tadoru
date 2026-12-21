//! The messages of a zone transfer on one connection.
//!
//! The pipeline hands the task of a query a [`Transfer`], and the task queues its messages in the
//! channel of the connection, between the answers of the other queries. One transfer holds at most
//! [`QUEUED_PER_TRANSFER`] items there, so the other queries keep their place. Every item of a
//! transfer carries its [`Line`], which the task and the writer share: a transfer that ends early
//! cancels it, and the writer skips what it still queues, but never cuts a write it began. The
//! writer checks the deadline of the transfer as it takes each item, so no item goes out past it
//! where the task has not run yet to cancel the line.
//!
//! The write of the last message decides how a transfer ends once the writer took it. A peer that
//! resets the connection right after the closing SOA cancels the task of the transfer, and the task
//! can drop before it hears of the write, or while the write still goes on. So the task leaves its
//! transfer in an [`Orphan`] that it shares with the writer, and the writer ends it as sent once the
//! message went out whole.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use dns_proto::Rcode;
use pipeline::{ConnectionGate, CutReason, Ended, Stop, Transfer};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::time::Instant;

use super::Outgoing;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// How many messages of one transfer wait in the channel of its connection at most: about 128 KB.
pub(super) const QUEUED_PER_TRANSFER: usize = 8;

/// What the transfers of one connection share with its loop.
#[derive(Debug)]
pub(super) struct Streams {
    /// The gate of the connection. A transfer that cannot end in order closes it.
    gate: Arc<ConnectionGate>,
    /// Wakes the reader of the connection, which then stops reading.
    closing: Arc<Notify>,
    /// The transfers in flight on the connection. The idle timer of its reader is off while this
    /// is above 0.
    count: watch::Sender<usize>,
    /// The latest deadline of a transfer of the connection, which bounds a half-closed one.
    latest: std::sync::Mutex<Option<Instant>>,
    /// The lines of the transfers of the connection, which a drain cancels at once.
    lines: std::sync::Mutex<Vec<Weak<Line>>>,
    /// Set once the connection drains, so a transfer that waits for a slot wakes and ends.
    draining: watch::Sender<bool>,
    /// The write wait of the connection, which bounds the wait for a slot of a terminator.
    write: std::time::Duration,
    /// Why the connection ends, the first word kept: the reason of a transfer that the connection
    /// ends without the transfer seeing it.
    reason: OnceLock<CutReason>,
}

impl Streams {
    pub(super) fn new(
        gate: Arc<ConnectionGate>,
        closing: Arc<Notify>,
        write: std::time::Duration,
    ) -> Self {
        Self {
            gate,
            closing,
            write,
            count: watch::Sender::new(0),
            latest: std::sync::Mutex::new(None),
            lines: std::sync::Mutex::new(Vec::new()),
            draining: watch::Sender::new(false),
            reason: OnceLock::new(),
        }
    }

    /// The latest deadline of a transfer that started on the connection, or `None` before the
    /// first.
    pub(super) fn latest(&self) -> Option<Instant> {
        *self
            .latest
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keep `deadline` where it is the latest deadline of a transfer of the connection.
    fn started(&self, deadline: Instant) {
        let mut latest = self
            .latest
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *latest = Some(latest.map_or(deadline, |latest| latest.max(deadline)));
    }

    /// Say why the connection ends, unless something said it first.
    pub(super) fn end_as(&self, reason: CutReason) {
        let _ = self.reason.set(reason);
    }

    /// Why the connection ends: what [`Streams::end_as`] heard first, and otherwise a close that
    /// no side named, which a retired listener or the end of the process is.
    fn reason(&self) -> CutReason {
        self.reason.get().copied().unwrap_or(CutReason::PeerClosed)
    }

    /// The connection drains: every transfer of it ends now. The value is kept with no receiver, so
    /// a transfer that waits later sees it too. Each line of a transfer is cancelled here, by the
    /// compare and swap that the take of its last message also makes, so a last message that the
    /// writer has not taken yet never goes out.
    pub(super) fn drain(&self) {
        self.draining.send_replace(true);
        let lines = self
            .lines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for line in lines.iter().filter_map(Weak::upgrade) {
            line.cancel(CutReason::Drain);
        }
    }

    /// Keep `line` among the lines that a drain cancels, and forget those of transfers that
    /// ended.
    fn watch(&self, line: &Arc<Line>) {
        let mut lines = self
            .lines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lines.retain(|line| line.strong_count() > 0);
        lines.push(Arc::downgrade(line));
    }

    /// Whether the connection drains, by its gate or by its notice.
    fn draining(&self) -> bool {
        self.gate.is_draining() || *self.draining.borrow()
    }

    /// Wait until the connection drains.
    async fn drained(&self) {
        let mut draining = self.draining.subscribe();
        if draining.wait_for(|draining| *draining).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Wake the reader of the connection.
    pub(super) fn wake(&self) {
        self.closing.notify_one();
    }

    /// The count of the transfers in flight, which tells each change.
    pub(super) fn count(&self) -> watch::Receiver<usize> {
        self.count.subscribe()
    }

    /// End the connection as a drain does: no query is admitted again, the reader stops, and the
    /// connection is dropped at the hard bound of the drain.
    pub(super) fn close_now(&self) {
        self.end_as(CutReason::Drain);
        self.gate.close();
        self.drain();
        self.closing.notify_one();
    }
}

/// The state of the messages of one transfer, which its task and the writer share.
///
/// Each change is one compare and swap away from [`LIVE`]: the writer takes the last message to
/// [`CLOSING`], and an end before it, at the deadline or a drain, cancels the line with its reason.
/// So the end of a transfer and the take of its last message are one step, and whichever comes
/// first decides: a take that wins writes the message whole, and a cancel that wins makes the
/// writer skip it. The first reason stays with the line.
#[derive(Debug, Default)]
pub(super) struct Line(AtomicU8);

/// The transfer goes on.
const LIVE: u8 = 0;
/// The writer took the last message. The transfer can no longer end early.
const CLOSING: u8 = 1;
/// The transfer ended before its last message: this value plus the code of its reason. The
/// writer skips what it still queues.
const CANCELLED: u8 = 2;

/// The code of `reason` in the state of a line.
const fn code(reason: CutReason) -> u8 {
    CANCELLED
        + match reason {
            CutReason::PeerClosed => 0,
            CutReason::PeerStoppedReading => 1,
            CutReason::TimeLimit => 2,
            CutReason::Drain => 3,
            CutReason::Oversized => 4,
            CutReason::Octets => 5,
        }
}

/// The reason of a cancelled line, from its state.
const fn reason_of(state: u8) -> Option<CutReason> {
    Some(match state.checked_sub(CANCELLED) {
        Some(0) => CutReason::PeerClosed,
        Some(1) => CutReason::PeerStoppedReading,
        Some(2) => CutReason::TimeLimit,
        Some(3) => CutReason::Drain,
        Some(4) => CutReason::Oversized,
        Some(5) => CutReason::Octets,
        _ => return None,
    })
}

impl Line {
    /// End the transfer before its last message, for `reason`. Gives the reason the line holds:
    /// `reason`, or the reason of an earlier cancel. `None` where the writer took the last message
    /// first, which it then writes whole.
    fn cancel(&self, reason: CutReason) -> Option<CutReason> {
        match self
            .0
            .compare_exchange(LIVE, code(reason), Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Some(reason),
            Err(now) => reason_of(now),
        }
    }

    /// Take the last message for the writer. False where the transfer ended first.
    fn take(&self) -> bool {
        self.0
            .compare_exchange(LIVE, CLOSING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// The reason of the end of the transfer, where it ended before its last message.
    fn cancelled(&self) -> Option<CutReason> {
        reason_of(self.0.load(Ordering::Acquire))
    }
}

/// What the last message of a transfer carries beside it.
#[derive(Debug)]
pub(super) struct Last {
    /// Told once the writer wrote the message.
    written: oneshot::Sender<()>,
    /// The connection. The writer never takes the last message once it drains.
    streams: Arc<Streams>,
    /// The slot that the task of the transfer leaves it in, where the task ends before it hears of
    /// the write.
    orphan: Arc<Orphan>,
}

/// The transfer of a task that ended while the writer held its last message, as a task that the
/// connection cancels does. The writer ends it as sent once it wrote the message. Where the
/// message drops unwritten, the drop of the last holder ends it as cut.
#[derive(Debug)]
struct Orphan {
    transfer: std::sync::Mutex<Option<Transfer>>,
    streams: Arc<Streams>,
}

impl Orphan {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Transfer>> {
        self.transfer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Drop for Orphan {
    fn drop(&mut self) {
        let left = self
            .transfer
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(transfer) = left {
            transfer.end(Ended::Cut(self.streams.reason()));
        }
    }
}

/// What an item of a transfer carries.
#[derive(Debug)]
pub(super) struct Queued {
    line: Arc<Line>,
    /// The deadline of the transfer. The writer never takes an item past it.
    deadline: Instant,
    /// One of the places of the transfer in the channel. It comes back as the item drops: after
    /// the writer wrote it or skipped it, or with the channel.
    _place: OwnedSemaphorePermit,
    /// On the last message alone.
    last: Option<Last>,
}

impl Queued {
    /// Whether the writer writes this item. It skips an item of a transfer that ended early.
    ///
    /// A writer that meets any item past the deadline ends the transfer itself, by the compare and
    /// swap of [`Line`], rather than wait for the task of the transfer to do it. So a full queue
    /// never goes out past the deadline while that task waits to run. The last message it takes by
    /// the same compare and swap, so the transfer cannot end early once its write began, and the
    /// writer skips it where the transfer ended first. A writer that meets the last message with a
    /// gate that drains before [`Streams::drain`] ran ends the transfer the same way.
    pub(super) fn take(&self) -> bool {
        if Instant::now() >= self.deadline {
            self.line.cancel(CutReason::TimeLimit);
        }
        match &self.last {
            Some(last) => {
                if last.streams.draining() {
                    self.line.cancel(CutReason::Drain);
                }
                self.line.take()
            }
            None => self.line.cancelled().is_none(),
        }
    }

    /// The writer wrote the item.
    pub(super) fn written(&mut self) {
        if let Some(last) = self.last.take() {
            // Under the lock of the orphan: the task of the transfer hears the word, or it left
            // its transfer here first, and the writer ends it.
            let mut orphan = last.orphan.lock();
            match orphan.take() {
                Some(transfer) => {
                    drop(orphan);
                    transfer.end(Ended::Sent);
                }
                None => {
                    let _ = last.written.send(());
                }
            }
        }
    }
}

/// One transfer in flight on its connection. Dropped with no word, as a task that the connection
/// cancels is, before the writer took the last message, it cancels its line and ends the transfer
/// as cut. Dropped after the take, it leaves the end to the write of that message: sent where the
/// message went out whole, and cut where it dropped unwritten.
struct Streaming {
    transfer: Option<Transfer>,
    line: Arc<Line>,
    /// Hears that the writer wrote the last message, once it is queued.
    heard: Option<oneshot::Receiver<()>>,
    /// Where a drop leaves the transfer while the writer holds its last message.
    orphan: Arc<Orphan>,
    /// Counts the transfer in flight on its connection, until it drops.
    counted: Counted,
}

impl Streaming {
    fn new(transfer: Transfer, streams: &Arc<Streams>) -> Self {
        Self {
            transfer: Some(transfer),
            line: Arc::default(),
            heard: None,
            orphan: Arc::new(Orphan {
                transfer: std::sync::Mutex::new(None),
                streams: Arc::clone(streams),
            }),
            counted: Counted::new(streams),
        }
    }

    fn end(mut self, ended: Ended) {
        if let Some(transfer) = self.transfer.take() {
            transfer.end(ended);
        }
    }
}

impl Drop for Streaming {
    fn drop(&mut self) {
        if let Some(transfer) = self.transfer.take() {
            // A transfer that ended early keeps its own reason, which its line holds, so a drop
            // during its terminator does not rename it.
            let connection = self.counted.0.reason();
            if let Some(reason) = self.line.cancel(connection) {
                transfer.end(Ended::Cut(reason));
                return;
            }
            // The writer took the last message, so its write decides. Under the lock of the
            // orphan, as the writer tells the write.
            let mut orphan = self.orphan.lock();
            match self.heard.as_mut().map(oneshot::Receiver::try_recv) {
                Some(Ok(())) => {
                    drop(orphan);
                    transfer.end(Ended::Sent);
                }
                Some(Err(oneshot::error::TryRecvError::Empty)) => *orphan = Some(transfer),
                _ => {
                    drop(orphan);
                    transfer.end(Ended::Cut(connection));
                }
            }
        }
    }
}

/// One transfer in the count of its connection: one more while it lives, one less as it drops,
/// on every path, an abort included.
struct Counted(Arc<Streams>);

impl Counted {
    fn new(streams: &Arc<Streams>) -> Self {
        streams.count.send_modify(|count| *count += 1);
        Self(Arc::clone(streams))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0
            .count
            .send_modify(|count| *count = count.saturating_sub(1));
    }
}

/// Stream `transfer` into the channel of its connection. `slot` is the slot that the reader
/// reserved for its query, which the first message takes.
pub(super) async fn stream(
    transfer: Transfer,
    slot: mpsc::OwnedPermit<Outgoing>,
    streams: Arc<Streams>,
) {
    streams.started(transfer.deadline());
    let mut streaming = Streaming::new(transfer, &streams);
    streams.watch(&streaming.line);
    let ended = match &streaming.transfer {
        Some(transfer) => {
            let kept = (&streaming.line, &mut streaming.heard, &streaming.orphan);
            run(transfer, kept, slot, &streams).await
        }
        None => return,
    };
    streaming.end(ended);
}

/// How a wait of a transfer ended.
enum Waited<T> {
    Got(T),
    /// The transfer ends early, for this reason: its deadline passed, or its connection drains.
    Ended(CutReason),
}

/// Wait for `wanted` until `deadline` or a drain of the connection. Either wins over a value
/// that is ready.
async fn until<T>(
    deadline: Instant,
    streams: &Streams,
    wanted: impl Future<Output = T>,
) -> Waited<T> {
    tokio::select! {
        biased;
        () = streams.drained() => Waited::Ended(CutReason::Drain),
        () = tokio::time::sleep_until(deadline) => Waited::Ended(CutReason::TimeLimit),
        got = wanted => Waited::Got(got),
    }
}

/// How the messages of a transfer ended.
enum Queue {
    /// The last message is queued. The receiver that the stream keeps hears when the writer wrote
    /// it.
    Whole,
    /// The transfer ends early, for this reason, with a terminator.
    Cut(CutReason),
    /// The writer is gone, so nothing more can go out.
    Lost,
}

/// The body of [`stream`]: queue each message, then wait for the last one to go out, or end
/// early with one terminator or a close.
async fn run(
    transfer: &Transfer,
    (line, kept, orphan): (&Arc<Line>, &mut Option<oneshot::Receiver<()>>, &Arc<Orphan>),
    slot: mpsc::OwnedPermit<Outgoing>,
    streams: &Arc<Streams>,
) -> Ended {
    let deadline = transfer.deadline();
    let places = Arc::new(Semaphore::new(QUEUED_PER_TRANSFER));
    // The slot of the query until the first message spends it, and the sender after it.
    let mut first = Some(slot);
    let mut sender: Option<mpsc::Sender<Outgoing>> = None;
    let queue = 'queue: {
        // Walked once: each message is charged to the octets of the client as it is given.
        let mut messages = transfer.messages().peekable();
        loop {
            // A check of its own, because a wait that is ready never sees the deadline.
            if Instant::now() >= deadline {
                break 'queue Queue::Cut(CutReason::TimeLimit);
            }
            // The gate of the connection, before each message.
            if streams.draining() {
                break 'queue Queue::Cut(CutReason::Drain);
            }
            let message = match messages.next() {
                Some(Ok(message)) => message,
                Some(Err(Stop::Oversized(_))) => break 'queue Queue::Cut(CutReason::Oversized),
                Some(Err(Stop::Octets)) => break 'queue Queue::Cut(CutReason::Octets),
                // The loop leaves after the last message, so the stream never runs dry here.
                None => break 'queue Queue::Lost,
            };
            let last = messages.peek().is_none();
            let reserved = until(deadline, streams, async {
                let place = Arc::clone(&places).acquire_owned().await.ok()?;
                let slot = match first.take() {
                    Some(slot) => slot,
                    None => sender.clone()?.reserve_owned().await.ok()?,
                };
                Some((place, slot))
            })
            .await;
            let (place, slot) = match reserved {
                Waited::Got(Some(reserved)) => reserved,
                Waited::Got(None) => break 'queue Queue::Lost,
                Waited::Ended(reason) => break 'queue Queue::Cut(reason),
            };
            let (last, heard) = match last {
                true => {
                    let (written, heard) = oneshot::channel();
                    let streams = Arc::clone(streams);
                    let orphan = Arc::clone(orphan);
                    let last = Last {
                        written,
                        streams,
                        orphan,
                    };
                    (Some(last), Some(heard))
                }
                false => (None, None),
            };
            sender = Some(slot.send(Outgoing {
                message,
                last: false,
                transfer: Some(Queued {
                    line: Arc::clone(line),
                    deadline,
                    _place: place,
                    last,
                }),
                seal: transfer.seal().cloned(),
            }));
            if let Some(heard) = heard {
                *kept = Some(heard);
                break 'queue Queue::Whole;
            }
        }
    };
    let reason = match queue {
        // The last message waits behind the answers ahead of it. Until the writer takes it, the
        // deadline and a drain still cut the transfer. Once the writer took it, it goes out whole,
        // or the writer fails: the write timeout bounds that wait.
        Queue::Whole => {
            let Some(heard) = kept.as_mut() else {
                return Ended::Cut(streams.reason());
            };
            let reason = tokio::select! {
                biased;
                written = &mut *heard => match (written, line.cancelled()) {
                    (Ok(()), _) => return Ended::Sent,
                    // The transfer ended first, with the reason its line keeps, and the writer left
                    // the message.
                    (Err(_), Some(reason)) => reason,
                    (Err(_), None) => return Ended::Cut(streams.reason()),
                },
                () = streams.drained() => CutReason::Drain,
                () = tokio::time::sleep_until(deadline) => CutReason::TimeLimit,
            };
            // The take and the cancel are one step: where the writer took the message first, it
            // goes out whole. Where the line was cancelled first, its reason stays.
            match line.cancel(reason) {
                Some(reason) => reason,
                None => return sent(heard.await, streams),
            }
        }
        Queue::Lost => return Ended::Cut(streams.reason()),
        // The last message is not queued, so the writer cannot have taken it. An earlier cancel,
        // such as a drain, keeps its reason.
        Queue::Cut(reason) => line.cancel(reason).unwrap_or(reason),
    };
    // The messages that still wait are skipped, so the terminator comes next.
    terminate(transfer, first, sender, streams).await;
    Ended::Cut(reason)
}

/// How a transfer ended whose last message the writer took: sent where it wrote it, and cut where
/// the message dropped unwritten.
fn sent(written: Result<(), oneshot::error::RecvError>, streams: &Streams) -> Ended {
    match written {
        Ok(()) => Ended::Sent,
        Err(_) => Ended::Cut(streams.reason()),
    }
}

/// Queue the one SERVFAIL message that ends a transfer early: in the slot of the query where no
/// message spent it, else in a slot that frees within the write timeout. Where none does, close
/// the connection, so the client never waits on an ID that nothing ends.
async fn terminate(
    transfer: &Transfer,
    first: Option<mpsc::OwnedPermit<Outgoing>>,
    sender: Option<mpsc::Sender<Outgoing>>,
    streams: &Streams,
) {
    let slot = match (first, sender) {
        (Some(slot), _) => Some(slot),
        (None, Some(sender)) => tokio::time::timeout(streams.write, sender.reserve_owned())
            .await
            .ok()
            .and_then(Result::ok),
        (None, None) => None,
    };
    match slot {
        Some(slot) => {
            // A signed transfer signs its terminator as the next message that goes out, after the
            // messages that the writer skips.
            slot.send(Outgoing {
                message: transfer.terminator(Rcode::SERVFAIL),
                last: false,
                transfer: None,
                seal: transfer.seal().cloned(),
            });
        }
        None => streams.close_now(),
    }
}
