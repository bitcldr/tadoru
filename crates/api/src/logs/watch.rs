//! The deadline of the delivery of a body that the server holds in memory, such as a page of the
//! log (`11-console-parity/04-logs-and-stats.md`, task 8b, decisions 473, 474 and 521).
//!
//! A page of `GET /api/logs`, which task 8b2 adds, holds a permit of the reads and up to 1.38 MiB.
//! A client that takes no byte of it, or a stream of HTTP/2 whose window stays shut, would hold
//! both for as long as its connection lives. So each connection of the two transports, the socket
//! and the doors, carries a [`Watch`] in the extensions of its requests. A route that answers such
//! a body gives the bytes to the watch of its connection, which hands back a [`Delivery`]: the body
//! of the answer, which reads the bytes from the watch in chunks. The task of the connection waits
//! on [`Watch::expired`] beside the connection itself.
//!
//! Where a body is still not sent at its deadline, the watch drops its bytes at once, so their
//! memory and anything they hold, such as a permit, go back. The body then ends with an error the
//! next time the transport asks it for more. The task of the connection closes it gracefully: a
//! GOAWAY on HTTP/2, so the streams in flight get up to the shutdown bound to finish, and the close
//! after the answer on HTTP/1.1. At the bound the connection drops, and a stream that has not
//! finished loses its answer. So a shared proxy of HTTP/2 keeps the answers of its other users
//! where it gives their streams credit (decision 521). A client that holds back the credit of its
//! whole connection can keep a stream from finishing, and the server cannot override that.

use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::body::{Bytes, Frame, SizeHint};
use tokio::sync::Notify;
use tokio::time::Instant;

/// How long a body may take to go out from the moment it is registered.
pub(crate) const DELIVERY: Duration = Duration::from_secs(30);

/// The most octets that one chunk of a [`Delivery`] copies out of its bytes.
const CHUNK: usize = 16 * 1024;

/// The bytes of one body, until they go out or the watch drops them.
type Payload = Box<dyn AsRef<[u8]> + Send>;

/// Where the bytes of one body wait: the watch and the body share it.
struct Slot {
    payload: Mutex<Option<Payload>>,
}

impl Slot {
    fn payload(&self) -> MutexGuard<'_, Option<Payload>> {
        self.payload.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the bytes still wait.
    fn waits(&self) -> bool {
        self.payload().is_some()
    }
}

/// The bodies of one connection that are not sent yet, each with its deadline. A clone is another
/// handle to the same connection's watch.
#[derive(Clone, Default)]
pub(crate) struct Watch(Arc<Inner>);

impl std::fmt::Debug for Watch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Watch")
            .field("bodies", &self.bodies().len())
            .finish()
    }
}

#[derive(Default)]
struct Inner {
    /// The slot of each body and its deadline. A body that went out, or whose bytes the watch
    /// dropped, leaves an entry that the next [`Watch::register_by`] or [`Watch::due`] prunes.
    bodies: Mutex<Vec<(Weak<Slot>, Instant)>>,
    /// Woken by each [`Watch::register_by`], so a wait that started before it reads the new
    /// deadline. `notify_one` keeps a permit where nobody waits, so a body registered between the
    /// read of the deadlines and the wait still wakes it.
    changed: Notify,
    /// A gate of a test in the gap between the read of the deadlines and the wait.
    #[cfg(test)]
    gap: Mutex<Option<tests::Gap>>,
}

impl Watch {
    /// The watch of a new connection, with no body.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Hold `payload` for its delivery, with the deadline of [`DELIVERY`] from now, and give the
    /// body that sends it.
    pub(crate) fn register(&self, payload: impl AsRef<[u8]> + Send + 'static) -> Delivery {
        self.register_by(payload, Instant::now() + DELIVERY)
    }

    /// Hold `payload` for its delivery, with the deadline `at`, and give the body that sends it.
    pub(crate) fn register_by(
        &self,
        payload: impl AsRef<[u8]> + Send + 'static,
        at: Instant,
    ) -> Delivery {
        let length = payload.as_ref().len();
        let slot = Arc::new(Slot {
            payload: Mutex::new(Some(Box::new(payload))),
        });
        {
            let mut bodies = self.bodies();
            prune(&mut bodies);
            bodies.push((Arc::downgrade(&slot), at));
        }
        self.0.changed.notify_one();
        Delivery {
            slot,
            sent: 0,
            length,
        }
    }

    /// The earliest deadline of a body that is not sent yet. The others are pruned.
    pub(crate) fn due(&self) -> Option<Instant> {
        let mut bodies = self.bodies();
        prune(&mut bodies);
        bodies.iter().map(|(_, at)| *at).min()
    }

    /// Whether a body that is not sent yet has its deadline at `now` or before.
    pub(crate) fn overdue(&self, now: Instant) -> bool {
        self.bodies()
            .iter()
            .any(|(slot, at)| *at <= now && slot.upgrade().is_some_and(|slot| slot.waits()))
    }

    /// Drop the bytes of each body that is not sent at its deadline, which is `now` or before, and
    /// say how many there were. Each such body ends with an error the next time the transport asks
    /// it for more.
    pub(crate) fn drop_overdue(&self, now: Instant) -> usize {
        let overdue: Vec<Arc<Slot>> = self
            .bodies()
            .iter()
            .filter(|(_, at)| *at <= now)
            .filter_map(|(slot, _)| slot.upgrade())
            .collect();
        // Outside the lock of the list, because a payload can be large to drop.
        overdue
            .iter()
            .filter(|slot| slot.payload().take().is_some())
            .count()
    }

    /// Resolves once a body that is not sent yet passes its deadline, and never where every body
    /// goes out in time. A connection waits on it beside its own future. It can be dropped and made
    /// again at any moment.
    pub(crate) async fn expired(&self) {
        loop {
            match self.due() {
                None => {
                    #[cfg(test)]
                    tests::gap(self);
                    self.0.changed.notified().await;
                }
                Some(at) => {
                    tokio::select! {
                        () = tokio::time::sleep_until(at) => {
                            if self.overdue(Instant::now()) {
                                return;
                            }
                        }
                        () = self.0.changed.notified() => {}
                    }
                }
            }
        }
    }

    /// The list of bodies. A panic while it was held leaves `Weak`s and instants, which are whole,
    /// so the lock is taken back.
    fn bodies(&self) -> MutexGuard<'_, Vec<(Weak<Slot>, Instant)>> {
        self.0.bodies.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Take out of `bodies` each entry whose body went out or whose bytes the watch dropped.
fn prune(bodies: &mut Vec<(Weak<Slot>, Instant)>) {
    bodies.retain(|(slot, _)| slot.upgrade().is_some_and(|slot| slot.waits()));
}

/// The body of an answer whose bytes a [`Watch`] holds. It copies them out in chunks of 16 KiB,
/// so the transport keeps copies of a few chunks and never the bytes themselves. The bytes, and
/// what they hold, drop when the last chunk is out, when the body drops, or when the watch drops
/// them at their deadline. A body whose bytes the watch dropped ends with [`NotTaken`].
pub(crate) struct Delivery {
    slot: Arc<Slot>,
    /// The octets already given to the transport.
    sent: usize,
    length: usize,
}

impl std::fmt::Debug for Delivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Delivery")
            .field("sent", &self.sent)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

/// The end of a body that was not taken within its deadline.
#[derive(Debug, thiserror::Error)]
#[error("the body was not taken within its deadline, so its bytes were dropped")]
pub(crate) struct NotTaken;

impl hyper::body::Body for Delivery {
    type Data = Bytes;
    type Error = NotTaken;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, NotTaken>>> {
        if self.sent >= self.length {
            return Poll::Ready(None);
        }
        let sent = self.sent;
        let slot = Arc::clone(&self.slot);
        let mut payload = slot.payload();
        let (chunk, end, last) = {
            let Some(held) = payload.as_ref() else {
                return Poll::Ready(Some(Err(NotTaken)));
            };
            let bytes: &[u8] = (**held).as_ref();
            let end = bytes.len().min(sent.saturating_add(CHUNK));
            let chunk = Bytes::copy_from_slice(bytes.get(sent..end).unwrap_or_default());
            (chunk, end, end >= bytes.len())
        };
        if last {
            // The last chunk: the bytes, and what they hold, go now.
            drop(payload.take());
        }
        drop(payload);
        self.sent = end;
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.sent >= self.length
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(u64::try_from(self.length - self.sent).unwrap_or(u64::MAX))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
