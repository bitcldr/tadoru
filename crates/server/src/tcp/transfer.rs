//! The messages of a zone transfer on one connection (`12-zone-replication/02-axfr.md`, ADR-193).
//!
//! The pipeline hands the task of a query a [`Transfer`], and the task queues its messages in the
//! channel of the connection, between the answers of the other queries. One transfer holds at most
//! [`QUEUED_PER_TRANSFER`] items there, so the other queries keep their place. Every item of a
//! transfer carries its [`Line`], which the task and the writer share: a transfer that ends early
//! cancels it, and the writer skips what it still queues, but never cuts a write it began.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use dns_proto::Rcode;
use pipeline::{ConnectionGate, CutReason, Ended, Stop, Transfer};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::time::Instant;

use super::{Outgoing, WRITE_TIMEOUT};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// How many messages of one transfer wait in the channel of its connection at most: about 128 KB.
pub(super) const QUEUED_PER_TRANSFER: usize = 8;

/// What the transfers of one connection share with its loop.
pub(super) struct Streams {
    /// The gate of the connection. A transfer that cannot end in order closes it.
    gate: Arc<ConnectionGate>,
    /// Wakes the reader of the connection, which then stops reading.
    closing: Arc<Notify>,
    /// The transfers in flight on the connection. The idle timer of its reader is off while this
    /// is above 0 (ADR-193 point 6).
    count: watch::Sender<usize>,
    /// The latest deadline of a transfer of the connection, which bounds a half-closed one.
    latest: std::sync::Mutex<Option<Instant>>,
}

impl Streams {
    pub(super) fn new(gate: Arc<ConnectionGate>, closing: Arc<Notify>) -> Self {
        Self {
            gate,
            closing,
            count: watch::Sender::new(0),
            latest: std::sync::Mutex::new(None),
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

    /// The count of the transfers in flight, which tells each change.
    pub(super) fn count(&self) -> watch::Receiver<usize> {
        self.count.subscribe()
    }

    /// End the connection as a drain does: no query is admitted again, the reader stops, and the
    /// connection is dropped at the hard bound of the drain.
    fn close_now(&self) {
        self.gate.close();
        self.closing.notify_one();
    }
}

/// The state of the messages of one transfer, which its task and the writer share.
///
/// Each change is one compare and swap away from [`LIVE`]: the writer takes the last message to
/// [`CLOSING`], and an end before it, at the deadline or a drain, cancels the line with its
/// reason. So the end of a transfer and the take of its last message are one step, and whichever
/// comes first decides: a take that wins writes the message whole, and a cancel that wins makes
/// the writer skip it (review AS-002). The first reason stays with the line (review R-AS2-001).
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
    /// The deadline of the transfer. The writer never takes the last message past it.
    deadline: Instant,
}

/// What an item of a transfer carries.
#[derive(Debug)]
pub(super) struct Queued {
    line: Arc<Line>,
    /// One of the places of the transfer in the channel. It comes back as the item drops: after
    /// the writer wrote it or skipped it, or with the channel.
    _place: OwnedSemaphorePermit,
    /// On the last message alone.
    last: Option<Last>,
}

impl Queued {
    /// Whether the writer writes this item. It skips an item of a transfer that ended early.
    ///
    /// The last message it takes by the compare and swap of [`Line`], so the transfer cannot end
    /// early once its write began, and the writer skips it where the transfer ended first. A
    /// writer that meets the last message past the deadline ends the transfer itself, by the same
    /// compare and swap, rather than wait for the task of the transfer to do it (review AS-002).
    pub(super) fn take(&self) -> bool {
        match &self.last {
            Some(last) => {
                if Instant::now() >= last.deadline {
                    self.line.cancel(CutReason::TimeLimit);
                }
                self.line.take()
            }
            None => self.line.cancelled().is_none(),
        }
    }

    /// The writer wrote the item.
    pub(super) fn written(&mut self) {
        if let Some(last) = self.last.take() {
            let _ = last.written.send(());
        }
    }
}

/// One transfer in flight on its connection. Dropped with no word, as a task that the connection
/// cancels is, it cancels its line and ends the transfer as cut.
struct Streaming {
    transfer: Option<Transfer>,
    line: Arc<Line>,
    /// Counts the transfer in flight on its connection, until it drops.
    _counted: Counted,
}

impl Streaming {
    fn new(transfer: Transfer, streams: &Arc<Streams>) -> Self {
        Self {
            transfer: Some(transfer),
            line: Arc::default(),
            _counted: Counted::new(streams),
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
            // A transfer that ended early keeps its own reason.
            let reason = self.line.cancel(CutReason::PeerClosed);
            transfer.end(Ended::Cut(reason.unwrap_or(CutReason::PeerClosed)));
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
    let streaming = Streaming::new(transfer, &streams);
    let ended = match &streaming.transfer {
        Some(transfer) => run(transfer, &streaming.line, slot, &streams).await,
        None => return,
    };
    streaming.end(ended);
}

/// How a wait of a transfer ended.
enum Waited<T> {
    Got(T),
    /// The deadline of the transfer passed.
    Late,
}

/// Wait for `wanted` until `deadline`. A deadline that passed wins over a value that is ready.
async fn until<T>(deadline: Instant, wanted: impl Future<Output = T>) -> Waited<T> {
    tokio::select! {
        biased;
        () = tokio::time::sleep_until(deadline) => Waited::Late,
        got = wanted => Waited::Got(got),
    }
}

/// How the messages of a transfer ended.
enum Queue {
    /// The last message is queued. The receiver hears when the writer wrote it.
    Whole(oneshot::Receiver<()>),
    /// The transfer ends early, for this reason, with a terminator.
    Cut(CutReason),
    /// The writer is gone, so nothing more can go out.
    Lost,
}

/// The body of [`stream`]: queue each message, then wait for the last one to go out, or end
/// early with one terminator or a close.
async fn run(
    transfer: &Transfer,
    line: &Arc<Line>,
    slot: mpsc::OwnedPermit<Outgoing>,
    streams: &Streams,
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
            let message = match messages.next() {
                Some(Ok(message)) => message,
                Some(Err(Stop::Oversized(_))) => break 'queue Queue::Cut(CutReason::Oversized),
                Some(Err(Stop::Octets)) => break 'queue Queue::Cut(CutReason::Octets),
                // The loop leaves after the last message, so the stream never runs dry here.
                None => break 'queue Queue::Lost,
            };
            let last = messages.peek().is_none();
            let reserved = until(deadline, async {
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
                Waited::Late => break 'queue Queue::Cut(CutReason::TimeLimit),
            };
            let (last, heard) = match last {
                true => {
                    let (written, heard) = oneshot::channel();
                    (Some(Last { written, deadline }), Some(heard))
                }
                false => (None, None),
            };
            sender = Some(slot.send(Outgoing {
                message,
                last: false,
                transfer: Some(Queued {
                    line: Arc::clone(line),
                    _place: place,
                    last,
                }),
            }));
            if let Some(heard) = heard {
                break 'queue Queue::Whole(heard);
            }
        }
    };
    let reason = match queue {
        // The last message waits behind the answers ahead of it. Until the writer takes it, the
        // deadline still cuts the transfer. Once the writer took it, it goes out whole, or the
        // writer fails: the write timeout bounds that wait.
        Queue::Whole(mut heard) => {
            let reason = tokio::select! {
                biased;
                written = &mut heard => match (written, line.cancelled()) {
                    (Ok(()), _) => return Ended::Sent,
                    // The transfer ended first, and the writer left the message.
                    (Err(_), Some(reason)) => reason,
                    (Err(_), None) => return Ended::Cut(CutReason::PeerClosed),
                },
                () = tokio::time::sleep_until(deadline) => CutReason::TimeLimit,
            };
            // The take and the cancel are one step: where the writer took the message first, it
            // goes out whole.
            match line.cancel(reason) {
                Some(reason) => reason,
                None => return sent(heard.await),
            }
        }
        Queue::Lost => return Ended::Cut(CutReason::PeerClosed),
        // The last message is not queued, so the writer cannot have taken it. An earlier cancel
        // keeps its reason.
        Queue::Cut(reason) => line.cancel(reason).unwrap_or(reason),
    };
    // The messages that still wait are skipped, so the terminator comes next.
    terminate(transfer, first, sender, streams).await;
    Ended::Cut(reason)
}

/// How a transfer ended whose last message the writer took: sent where it wrote it, and cut where
/// the message dropped unwritten.
fn sent(written: Result<(), oneshot::error::RecvError>) -> Ended {
    match written {
        Ok(()) => Ended::Sent,
        Err(_) => Ended::Cut(CutReason::PeerClosed),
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
        (None, Some(sender)) => tokio::time::timeout(WRITE_TIMEOUT, sender.reserve_owned())
            .await
            .ok()
            .and_then(Result::ok),
        (None, None) => None,
    };
    match slot {
        Some(slot) => {
            slot.send(Outgoing {
                message: transfer.terminator(Rcode::SERVFAIL),
                last: false,
                transfer: None,
            });
        }
        None => streams.close_now(),
    }
}
