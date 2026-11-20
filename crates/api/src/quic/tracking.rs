//! A runtime of quinn that ties a value to the driver of each connection that an endpoint accepts,
//! so the value drops when quinn lets the connection go (task 20a of
//! `11-console-parity/07-web-service.md`, reviews HD-Y-101 to HD-Y-103).
//!
//! quinn 0.11 says nowhere that one connection drained: `Connection::closed` resolves at the close,
//! and a closed connection stays three probe timeouts more, which a slow peer stretches. What it
//! does give is the runtime of the endpoint. `Incoming::accept` inserts the connection and spawns
//! its driver with that runtime before it returns, and the driver ends only once the connection
//! drained. So [`Tracking::accept`] lends its value for the length of that call, and
//! [`Tracking`]'s `spawn` puts it beside the driver. Where an accept spawns no driver with it, the
//! caller learns so and fails closed. A test of `crate::quic` holds this reliance.
//!
//! It knows nothing of the doors, so the listeners of `server` can take it too (task 20b).

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

/// The runtime of tokio, with a value of type `T` tied to each connection that an accept starts.
pub(super) struct Tracking<T> {
    inner: Arc<dyn quinn::Runtime>,
    /// Held across one accept, so two loops on one endpoint never take each other's value.
    turn: Mutex<()>,
    /// The value of the accept that runs now.
    next: Mutex<Option<T>>,
    /// The drivers that hold a value now.
    live: Arc<AtomicUsize>,
    /// For a test: a spawn that takes no value, as a quinn would that spawns its driver elsewhere.
    #[cfg(test)]
    pub(super) skip: std::sync::atomic::AtomicBool,
}

/// What [`Tracking::accept`] made of an attempt.
pub(super) enum Accepted {
    /// The connection runs, and its driver holds the value.
    Tracked(quinn::Connecting),
    /// The connection runs, but no driver took the value, so nothing follows its drain.
    Untracked(quinn::Connecting),
    /// quinn refused the attempt and holds nothing of it.
    Failed(quinn::ConnectionError),
}

/// `mutex`, locked, also where a thread panicked while it held it.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl<T: Send + 'static> Tracking<T> {
    /// The runtime `inner`, with no value lent, and the drivers that hold a value counted in
    /// `live`.
    pub(super) fn new(inner: Arc<dyn quinn::Runtime>, live: Arc<AtomicUsize>) -> Self {
        Self {
            inner,
            turn: Mutex::new(()),
            next: Mutex::new(None),
            live,
            #[cfg(test)]
            skip: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Accept `incoming` on an endpoint that runs on this runtime, with `value` tied to the driver
    /// of its connection.
    pub(super) fn accept(&self, incoming: quinn::Incoming, value: T) -> Accepted {
        let _turn = lock(&self.turn);
        let lent = Lent::new(&self.next, value);
        let accepted = incoming.accept();
        let claimed = lent.claimed();
        match accepted {
            Ok(connecting) if claimed => Accepted::Tracked(connecting),
            Ok(connecting) => Accepted::Untracked(connecting),
            Err(error) => Accepted::Failed(error),
        }
    }

    /// The drivers that hold a value now.
    #[cfg(test)]
    pub(super) fn drivers(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }
}

/// A value lent to the next spawn, taken back when this drops, so a value that no spawn took
/// never waits for a later one, also where the accept panicked (review DB-P-007).
struct Lent<'a, T>(&'a Mutex<Option<T>>);

impl<'a, T> Lent<'a, T> {
    fn new(next: &'a Mutex<Option<T>>, value: T) -> Self {
        *lock(next) = Some(value);
        Self(next)
    }

    /// Whether a spawn took the value.
    fn claimed(&self) -> bool {
        lock(self.0).take().is_none()
    }
}

impl<T> Drop for Lent<'_, T> {
    fn drop(&mut self) {
        lock(self.0).take();
    }
}

/// The driver of one connection and the value tied to it. The fields drop in their order: the
/// driver first, with the state of the connection, then the count of the live drivers, then the
/// value, also where the runtime drops the future before its end (review DB-P-011).
struct Driven<T> {
    driver: Pin<Box<dyn Future<Output = ()> + Send>>,
    _alive: Alive,
    _value: T,
}

impl<T> Future for Driven<T> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        self.driver.as_mut().poll(context)
    }
}

// `Driven` holds its driver boxed, so it can move while pinned whatever `T` is.
impl<T> Unpin for Driven<T> {}

/// One driver in [`Tracking::live`] until this drops.
struct Alive(Arc<AtomicUsize>);

impl Alive {
    fn new(live: &Arc<AtomicUsize>) -> Self {
        live.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(live))
    }
}

impl Drop for Alive {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl<T: Send + 'static> quinn::Runtime for Tracking<T> {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        self.inner.new_timer(at)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        #[cfg(test)]
        if self.skip.load(Ordering::SeqCst) {
            self.inner.spawn(future);
            return;
        }
        match lock(&self.next).take() {
            Some(value) => self.inner.spawn(Box::pin(Driven {
                driver: future,
                _alive: Alive::new(&self.live),
                _value: value,
            })),
            // The driver of the endpoint, which `Endpoint::new` spawns.
            None => self.inner.spawn(future),
        }
    }

    fn wrap_udp_socket(
        &self,
        socket: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        self.inner.wrap_udp_socket(socket)
    }

    fn now(&self) -> Instant {
        self.inner.now()
    }
}

impl<T> fmt::Debug for Tracking<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Tracking")
            .field("inner", &self.inner)
            .field("live", &self.live.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A value lent to an accept that panicked is taken back, so the next spawn, such as the
    /// driver of an endpoint, takes none. Break: no `Drop` of `Lent`.
    #[test]
    fn a_value_lent_to_an_accept_that_panicked_comes_back() {
        let next = Mutex::new(None);
        let value = Arc::new(());
        let lending = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _lent = Lent::new(&next, Arc::clone(&value));
            panic!("the accept panicked");
        }));
        assert!(lending.is_err());
        assert!(lock(&next).is_none());
        assert_eq!(Arc::strong_count(&value), 1);
    }

    /// A value that a spawn took counts as claimed, and one that none took comes back when the
    /// loan ends. Break: `claimed` that reads without a take.
    #[test]
    fn a_loan_tells_a_taken_value_from_one_left() {
        let next = Mutex::new(None);
        let lent = Lent::new(&next, 1_u8);
        assert!(!lent.claimed());
        drop(lent);
        let lent = Lent::new(&next, 2_u8);
        assert_eq!(lock(&next).take(), Some(2));
        assert!(lent.claimed());
    }
}
