//! The deadline of the delivery of a body that the server holds in memory, such as a page of the
//! log.
//!
//! A page of `GET /api/logs` holds a permit of the reads and up to 1.38 MiB. A client that takes no
//! byte of it, or a stream of HTTP/2 whose window stays shut, would hold both for as long as its
//! connection lives. So each connection of the two transports, the socket and the doors, carries a
//! [`Watch`] in the extensions of its requests. A route that answers such a body gives the bytes to
//! the watch of its connection, which hands back a [`Delivery`]: the body of the answer, which
//! reads the bytes from the watch in chunks. The task of the connection waits on [`Watch::expired`]
//! beside the connection itself.
//!
//! Where a body is still not sent at its deadline, the watch drops its bytes at once, so their
//! memory and anything they hold, such as a permit, go back. The body then ends with an error the
//! next time the transport asks it for more. The task of the connection closes it gracefully: a
//! GOAWAY on HTTP/2, so the streams in flight get up to the shutdown bound to finish, and the close
//! after the answer on HTTP/1.1. At the bound the connection drops, and a stream that has not
//! finished loses its answer. So a shared proxy of HTTP/2 keeps the answers of its other users
//! where it gives their streams credit. A client that holds back the credit of its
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

/// The deadline of a leased body from its answer. The connection closes at it, and drops at
/// most the shutdown bound of a door later, which drops every chunk that the transport holds. So
/// the last share of the lease of a read goes by [`DELIVERY`] from the answer.
pub(crate) const LEASED_DELIVERY: Duration = DELIVERY.saturating_sub(crate::tcp::SHUTDOWN_BOUND);

const _: () = assert!(
    LEASED_DELIVERY.as_nanos() + crate::tcp::SHUTDOWN_BOUND.as_nanos() == DELIVERY.as_nanos()
);

/// The bytes of one body, until they go out or the watch drops them.
type Payload = Box<dyn AsRef<[u8]> + Send>;

/// The chunks of one leased body, made on demand: each holds a share of the lease of its read.
type Source = Box<dyn FnMut() -> Option<query_log::BodyChunk> + Send>;

/// What a slot holds: whole bytes that the body copies out, or a source of leased chunks.
enum Held {
    Bytes(Payload),
    Leased(Source),
}

/// Where the bytes of one body wait: the watch and the body share it.
struct Slot {
    payload: Mutex<Option<Held>>,
    /// The leased chunks that the transport still holds.
    out: Arc<std::sync::atomic::AtomicUsize>,
    /// Whether the watch passed the deadline of this body once. A slot fires its expiry once.
    expired: std::sync::atomic::AtomicBool,
    /// A share of the lease of a leased body, apart from its chunks: it stays until the transport
    /// has no byte of the body left ([`Slot::settle`]), or until the connection drops.
    hold: Mutex<Option<query_log::BodyHold>>,
    /// The body dropped.
    done: std::sync::atomic::AtomicBool,
    /// The count of the flushes of the transport that had ended when the last leased chunk
    /// dropped.
    last_out: std::sync::atomic::AtomicU64,
    /// The hold waits for a flush of the transport.
    parked: std::sync::atomic::AtomicBool,
    /// The flushes of the transport of the connection.
    flushes: Arc<Flushes>,
}

impl Slot {
    fn new(held: Held, flushes: Arc<Flushes>) -> Self {
        Self {
            payload: Mutex::new(Some(held)),
            out: Arc::default(),
            expired: std::sync::atomic::AtomicBool::new(false),
            hold: Mutex::new(None),
            done: std::sync::atomic::AtomicBool::new(false),
            last_out: std::sync::atomic::AtomicU64::new(0),
            parked: std::sync::atomic::AtomicBool::new(false),
            flushes,
        }
    }

    fn payload(&self) -> MutexGuard<'_, Option<Held>> {
        self.payload.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn hold(&self) -> MutexGuard<'_, Option<query_log::BodyHold>> {
        self.hold.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the body is still out: its bytes or its source wait, the transport holds a leased
    /// chunk of it, or the hold of its lease is there, as while it waits for a flush of the
    /// transport. The hold stays from the first chunk until it goes back, so no moment between
    /// the drop of the body and its wait for a flush shows the body as done. A body whose deadline
    /// passed is done, so its expiry fires once.
    fn waits(&self) -> bool {
        !self.expired.load(std::sync::atomic::Ordering::SeqCst)
            && (self.payload().is_some()
                || self.out.load(std::sync::atomic::Ordering::SeqCst) > 0
                || self.hold().is_some())
    }

    /// Give the hold of the lease back once the body dropped and the transport holds no chunk of
    /// it: at once where no transport counts its flushes, or where a flush of the transport
    /// ended after the last chunk dropped. Else the hold waits for the next flush that ends, or
    /// for the drop of the transport. A flush that ends writes out each byte that the transport
    /// took before it, the bytes of a buffer of TLS too.
    fn settle(self: &Arc<Self>) {
        if !self.done.load(std::sync::atomic::Ordering::SeqCst)
            || self.out.load(std::sync::atomic::Ordering::SeqCst) > 0
        {
            return;
        }
        let mut parked = self.flushes.parked();
        if self.hold().is_none() || self.parked.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let ended = self.flushes.ended.load(std::sync::atomic::Ordering::SeqCst);
        let last = self.last_out.load(std::sync::atomic::Ordering::SeqCst);
        match self
            .flushes
            .attached
            .load(std::sync::atomic::Ordering::SeqCst)
            && ended <= last
        {
            true => {
                self.parked.store(true, std::sync::atomic::Ordering::SeqCst);
                parked.push(Arc::clone(self));
            }
            false => {
                drop(parked);
                drop(self.hold().take());
            }
        }
    }

    /// The hold of the lease goes back, and the slot no longer waits for a flush.
    fn release(&self) {
        drop(self.hold().take());
        self.parked
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The flushes of the transport of one connection, which [`Flushed`] counts: the slots whose
/// hold of a lease waits for the next flush that ends.
#[derive(Default)]
struct Flushes {
    /// A transport counts its flushes here. Else a body gives its lease back as it drops.
    attached: std::sync::atomic::AtomicBool,
    /// The flushes that ended.
    ended: std::sync::atomic::AtomicU64,
    parked: Mutex<Vec<Arc<Slot>>>,
}

impl Flushes {
    fn parked(&self) -> MutexGuard<'_, Vec<Arc<Slot>>> {
        self.parked.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A flush of the transport ended: each hold that waits goes back. Under the lock of the
    /// list, so a slot that parks at the same time either sees the count or is in the list.
    fn flushed(&self) {
        let released = {
            let mut parked = self.parked();
            self.ended.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::mem::take(&mut *parked)
        };
        for slot in released {
            slot.release();
        }
    }

    /// The transport dropped: no byte of a body is left in it, so each hold goes back, and each
    /// later one goes back as its body drops.
    fn detach(&self) {
        let released = {
            let mut parked = self.parked();
            self.attached
                .store(false, std::sync::atomic::Ordering::SeqCst);
            std::mem::take(&mut *parked)
        };
        for slot in released {
            slot.release();
        }
    }
}

/// The transport of a connection, which counts its flushes that end for the [`Watch`] of the
/// connection, so a leased body keeps its lease until its last bytes left the process. Its drop
/// gives back each hold that waits.
pub(crate) struct Flushed<T> {
    io: T,
    flushes: Arc<Flushes>,
}

impl<T> Drop for Flushed<T> {
    fn drop(&mut self) {
        self.flushes.detach();
    }
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Flushed<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Flushed<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let flushed = Pin::new(&mut self.io).poll_flush(cx);
        if matches!(flushed, Poll::Ready(Ok(()))) {
            self.flushes.flushed();
        }
        flushed
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let shut = Pin::new(&mut self.io).poll_shutdown(cx);
        if matches!(shut, Poll::Ready(Ok(()))) {
            self.flushes.flushed();
        }
        shut
    }
}

/// A leased chunk that the transport holds: it keeps its slot in the watch, also once the body
/// dropped, and counts out of it as it drops.
struct Owned {
    chunk: query_log::BodyChunk,
    out: Arc<std::sync::atomic::AtomicUsize>,
    /// The slot, held so that the watch still sees the body while the transport holds a chunk
    /// of it after the body ended.
    slot: Arc<Slot>,
}

impl AsRef<[u8]> for Owned {
    fn as_ref(&self) -> &[u8] {
        self.chunk.bytes()
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        let ended = self
            .slot
            .flushes
            .ended
            .load(std::sync::atomic::Ordering::SeqCst);
        self.slot
            .last_out
            .fetch_max(ended, std::sync::atomic::Ordering::SeqCst);
        self.out.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        self.slot.settle();
    }
}

/// The bodies of one connection that are not sent yet, each with its deadline. A clone is another
/// handle to the same connection's watch.
#[derive(Clone)]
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
    /// How long a leased body of this connection may take to go out, from [`Watch::leasing`].
    leased: Duration,
    /// The flushes of the transport of the connection, where one counts them.
    flushes: Arc<Flushes>,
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
        Self::leasing(LEASED_DELIVERY)
    }

    /// The same, where a leased body has `leased` to go out, in place of [`LEASED_DELIVERY`].
    pub(crate) fn leasing(leased: Duration) -> Self {
        Self(Arc::new(Inner {
            leased,
            ..Inner::default()
        }))
    }

    /// The transport `io` of the connection, which counts its flushes for this watch: a leased
    /// body keeps its lease until a flush that ended after its last chunk dropped, or until `io`
    /// drops.
    pub(crate) fn io<T>(&self, io: T) -> Flushed<T> {
        self.0
            .flushes
            .attached
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Flushed {
            io,
            flushes: Arc::clone(&self.0.flushes),
        }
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
        let slot = Arc::new(Slot::new(
            Held::Bytes(Box::new(payload)),
            Arc::clone(&self.0.flushes),
        ));
        self.hold(&slot, at);
        Delivery {
            slot,
            sent: 0,
            length: Some(length),
        }
    }

    /// Hold the leased chunks of `next` for their delivery, with the deadline that this connection
    /// gives a leased body from now, and give the body that sends them. The body asks for one chunk
    /// at each poll of the transport, and the transport holds the chunk, with its share of the
    /// lease, until it drops it. The body stays out while the transport holds a chunk.
    pub(crate) fn register_leased(
        &self,
        next: impl FnMut() -> Option<query_log::BodyChunk> + Send + 'static,
    ) -> Delivery {
        self.register_leased_by(next, Instant::now() + self.0.leased)
    }

    /// [`Self::register_leased`] with the deadline `at`.
    pub(crate) fn register_leased_by(
        &self,
        next: impl FnMut() -> Option<query_log::BodyChunk> + Send + 'static,
        at: Instant,
    ) -> Delivery {
        let slot = Arc::new(Slot::new(
            Held::Leased(Box::new(next)),
            Arc::clone(&self.0.flushes),
        ));
        self.hold(&slot, at);
        Delivery {
            slot,
            sent: 0,
            length: None,
        }
    }

    fn hold(&self, slot: &Arc<Slot>, at: Instant) {
        {
            let mut bodies = self.bodies();
            prune(&mut bodies);
            bodies.push((Arc::downgrade(slot), at));
        }
        self.0.changed.notify_one();
    }

    /// The earliest deadline of a body that is not sent yet. The others are pruned.
    pub(crate) fn due(&self) -> Option<Instant> {
        let mut bodies = self.bodies();
        prune(&mut bodies);
        bodies.iter().map(|(_, at)| *at).min()
    }

    /// The earliest deadline, at `now` or before, of a body that is not sent yet: the instant from
    /// which the close of its connection counts its bound.
    pub(crate) fn overdue_since(&self, now: Instant) -> Option<Instant> {
        self.bodies()
            .iter()
            .filter(|(slot, at)| *at <= now && slot.upgrade().is_some_and(|slot| slot.waits()))
            .map(|(_, at)| *at)
            .min()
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
        // Outside the lock of the list, because a payload can be large to drop. A slot fires its
        // expiry once: from here it no longer waits, also while the transport holds a chunk of
        // it or the hold of its lease waits for a flush. The close of the connection drops both,
        // by the shutdown bound from the deadline.
        overdue
            .iter()
            .filter(|slot| {
                let fired = !slot.expired.swap(true, std::sync::atomic::Ordering::SeqCst);
                let held = slot.payload().take().is_some();
                fired
                    && (held
                        || slot.out.load(std::sync::atomic::Ordering::SeqCst) > 0
                        || slot.hold().is_some())
            })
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
    /// The octets of whole bytes, or none for leased chunks.
    length: Option<usize>,
}

impl Drop for Delivery {
    /// The bytes, or the source of the chunks, go with the body. The hold of the lease of a
    /// leased body goes once the transport has no byte of it ([`Slot::settle`]).
    fn drop(&mut self) {
        drop(self.slot.payload().take());
        #[cfg(test)]
        tests::in_drop();
        self.slot
            .done
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.slot.settle();
    }
}

impl std::fmt::Debug for Delivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Delivery")
            .field("sent", &self.sent)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

/// The mark of an answer whose body holds leased chunks: a transport that copies the bytes keeps
/// the body until the peer read it, or until its deadline.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Leased;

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
        let Some(length) = self.length else {
            return Poll::Ready(self.next_leased().map(|chunk| chunk.map(Frame::data)));
        };
        if self.sent >= length {
            return Poll::Ready(None);
        }
        let sent = self.sent;
        let slot = Arc::clone(&self.slot);
        let mut payload = slot.payload();
        let (chunk, end, last) = {
            let Some(Held::Bytes(held)) = payload.as_ref() else {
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
        self.length.is_some_and(|length| self.sent >= length)
    }

    fn size_hint(&self) -> SizeHint {
        match self.length {
            Some(length) => {
                SizeHint::with_exact(u64::try_from(length - self.sent).unwrap_or(u64::MAX))
            }
            None => SizeHint::default(),
        }
    }
}

impl Delivery {
    /// The next leased chunk, owned by the bytes that the transport holds, or the end. A body
    /// whose source the watch dropped at its deadline ends with [`NotTaken`].
    fn next_leased(&mut self) -> Option<Result<Bytes, NotTaken>> {
        let mut payload = self.slot.payload();
        let Some(Held::Leased(next)) = payload.as_mut() else {
            return self
                .slot
                .expired
                .load(std::sync::atomic::Ordering::SeqCst)
                .then_some(Err(NotTaken));
        };
        let Some(chunk) = next() else {
            // The hold of the lease stays past the end of the source, so a transport that still
            // sends the last bytes keeps the lease.
            return None;
        };
        drop(payload);
        // The share of the lease, which the source gives up with its last chunk.
        self.slot.hold().get_or_insert_with(|| chunk.hold());
        self.slot
            .out
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.sent = self.sent.saturating_add(chunk.bytes().len());
        Some(Ok(Bytes::from_owner(Owned {
            chunk,
            out: Arc::clone(&self.slot.out),
            slot: Arc::clone(&self.slot),
        })))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
