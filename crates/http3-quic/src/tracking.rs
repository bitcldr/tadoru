//! A runtime of quinn that ties a value to the driver of each connection that an endpoint accepts,
//! so the value drops when quinn lets the connection go.
//!
//! quinn 0.11 says nowhere that one connection drained: `Connection::closed` resolves at the close,
//! and a closed connection stays three probe timeouts more, which a slow peer stretches. What it
//! does give is the runtime of the endpoint. `Incoming::accept` inserts the connection and spawns
//! its driver with that runtime before it returns, and the driver ends only once the connection
//! drained. So [`Tracking::accept`] lends its value for the length of that call, and
//! [`Tracking`]'s `spawn` puts it beside the driver. Where an accept spawns no driver with it, the
//! caller learns so and fails closed. The tests of `api::quic` and `server::quic` hold this
//! reliance.
//!
//! It knows nothing of a door, a listener, a setting or a metric, so the UDP doors of `api` and the
//! DoQ and DoH3 listeners of `server` both run on it, and neither depends on the other.

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

/// The runtime of tokio, with a value of type `T` tied to each connection that an accept starts.
pub struct Tracking<T> {
    inner: Arc<dyn quinn::Runtime>,
    /// Held across one accept, so two loops on one endpoint never take each other's value.
    turn: Mutex<()>,
    /// The value of the accept that runs now.
    next: Mutex<Option<T>>,
    /// The drivers that hold a value now.
    drivers: Drivers,
    /// For a test: a spawn that takes no value, as a quinn would that spawns its driver elsewhere.
    /// A build without debug assertions holds no such hook, whatever its features.
    #[cfg(all(debug_assertions, feature = "test-support"))]
    pub skip: std::sync::atomic::AtomicBool,
    /// A twin of the name of the hook above, which makes a build fail to compile where its gate on
    /// debug assertions is lost.
    #[cfg(all(not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    skip: (),
}

/// The count of the drivers that hold a value, which several [`Tracking`]s can share, so a test
/// reads the drivers of several endpoints at one instant. It keeps the most it
/// ever held too, set where the count rises, so no rise slips between two reads.
#[derive(Debug, Clone, Default)]
pub struct Drivers {
    live: Arc<AtomicUsize>,
    most: Arc<AtomicUsize>,
}

impl Drivers {
    /// The drivers that hold a value now.
    #[must_use]
    pub fn now(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    /// The most drivers that held a value at once since this count was made.
    #[must_use]
    pub fn most(&self) -> usize {
        self.most.load(Ordering::SeqCst)
    }
}

impl From<Arc<AtomicUsize>> for Drivers {
    /// A count of drivers kept in `live`, which the caller reads too, with a most of its own.
    fn from(live: Arc<AtomicUsize>) -> Self {
        Self {
            live,
            most: Arc::default(),
        }
    }
}

/// What [`Tracking::accept`] made of an attempt.
#[derive(Debug)]
pub enum Accepted {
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
    /// `drivers`, which other endpoints can share.
    pub fn new(inner: Arc<dyn quinn::Runtime>, drivers: &Drivers) -> Self {
        Self {
            inner,
            turn: Mutex::new(()),
            next: Mutex::new(None),
            drivers: drivers.clone(),
            #[cfg(all(debug_assertions, feature = "test-support"))]
            skip: std::sync::atomic::AtomicBool::new(false),
            #[cfg(all(not(debug_assertions), feature = "test-support"))]
            skip: (),
        }
    }

    /// Accept `incoming` on an endpoint that runs on this runtime, with `value` tied to the driver
    /// of its connection.
    pub fn accept(&self, incoming: quinn::Incoming, value: T) -> Accepted {
        self.accept_by(value, || incoming.accept())
    }

    /// [`Tracking::accept`] on `config`, in place of the configuration that quinn kept at the first
    /// packet of the attempt. An endpoint whose configuration changed while the attempt waited in
    /// its queue then starts it on the configuration of now.
    pub fn accept_with(
        &self,
        incoming: quinn::Incoming,
        config: Arc<quinn::ServerConfig>,
        value: T,
    ) -> Accepted {
        self.accept_by(value, || incoming.accept_with(config))
    }

    /// The accept of `accept`, with `value` lent to the spawn of its driver.
    fn accept_by(
        &self,
        value: T,
        accept: impl FnOnce() -> Result<quinn::Connecting, quinn::ConnectionError>,
    ) -> Accepted {
        let _turn = lock(&self.turn);
        let lent = Lent::new(&self.next, value);
        let accepted = accept();
        let claimed = lent.claimed();
        match accepted {
            Ok(connecting) if claimed => Accepted::Tracked(connecting),
            Ok(connecting) => Accepted::Untracked(connecting),
            Err(error) => Accepted::Failed(error),
        }
    }

    /// The drivers that hold a value now.
    #[must_use]
    pub fn drivers(&self) -> usize {
        self.drivers.now()
    }
}

/// A value lent to the next spawn, taken back when this drops, so a value that no spawn took
/// never waits for a later one, also where the accept panicked.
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
/// value, also where the runtime drops the future before its end.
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

/// One driver in [`Drivers`] until this drops.
struct Alive(Drivers);

impl Alive {
    fn new(drivers: &Drivers) -> Self {
        let now = drivers.live.fetch_add(1, Ordering::SeqCst) + 1;
        drivers.most.fetch_max(now, Ordering::SeqCst);
        Self(drivers.clone())
    }
}

impl Drop for Alive {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::SeqCst);
    }
}

impl<T: Send + 'static> quinn::Runtime for Tracking<T> {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        self.inner.new_timer(at)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        #[cfg(all(debug_assertions, feature = "test-support"))]
        if self.skip.load(Ordering::SeqCst) {
            self.inner.spawn(future);
            return;
        }
        match lock(&self.next).take() {
            Some(value) => self.inner.spawn(Box::pin(Driven {
                driver: future,
                _alive: Alive::new(&self.drivers),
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
            .field("drivers", &self.drivers.now())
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

    /// A runtime of the test that keeps each future spawned on it, so the test polls and drops it.
    #[derive(Default)]
    struct Keeping {
        futures: Mutex<Vec<Pin<Box<dyn Future<Output = ()> + Send>>>>,
    }

    impl fmt::Debug for Keeping {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.debug_struct("Keeping").finish_non_exhaustive()
        }
    }

    impl Keeping {
        fn take(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
            lock(&self.futures).pop().expect("a spawned future")
        }
    }

    impl quinn::Runtime for Keeping {
        fn new_timer(&self, _at: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
            panic!("no timer in this test")
        }

        fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
            lock(&self.futures).push(future);
        }

        fn wrap_udp_socket(
            &self,
            _socket: std::net::UdpSocket,
        ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
            Err(io::Error::other("no socket in this test"))
        }
    }

    /// Spawn `future` on `tracking` with `value` lent, as `Incoming::accept` does inside
    /// [`Tracking::accept`], and say whether the spawn took the value.
    fn spawned<T: Send + 'static>(
        tracking: &Tracking<T>,
        value: T,
        future: impl Future<Output = ()> + Send + 'static,
    ) -> bool {
        let lent = Lent::new(&tracking.next, value);
        quinn::Runtime::spawn(tracking, Box::pin(future));
        lent.claimed()
    }

    /// Sets its flag when it drops.
    struct Marks(Arc<std::sync::atomic::AtomicBool>);

    impl Drop for Marks {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// Reads, when it drops, whether the state of the driver was gone and the driver uncounted.
    struct Checks {
        driver_gone: Arc<std::sync::atomic::AtomicBool>,
        drivers: Drivers,
        seen: Arc<Mutex<Option<(bool, usize)>>>,
    }

    impl Drop for Checks {
        fn drop(&mut self) {
            *lock(&self.seen) = Some((self.driver_gone.load(Ordering::SeqCst), self.drivers.now()));
        }
    }

    /// The value lent to the spawn of a driver lives while the driver runs, and drops after the
    /// driver and its count, once the runtime drops the driver that returned `Ready`. Break: a
    /// spawn that drops the value (the value is gone while the driver runs), or the value before
    /// the driver in `Driven` (the state of the driver is still there when the value drops).
    #[test]
    fn a_driver_holds_its_value_until_its_future_ends() {
        let keeping = Arc::new(Keeping::default());
        let drivers = Drivers::default();
        let tracking = Tracking::new(Arc::clone(&keeping) as Arc<dyn quinn::Runtime>, &drivers);
        let driver_gone = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(None));
        let value = Checks {
            driver_gone: Arc::clone(&driver_gone),
            drivers: drivers.clone(),
            seen: Arc::clone(&seen),
        };
        let (finish, finished) = tokio::sync::oneshot::channel::<()>();
        let state = Marks(Arc::clone(&driver_gone));
        assert!(spawned(&tracking, value, async move {
            let _state = state;
            let _ = finished.await;
        }));
        assert_eq!(drivers.now(), 1);
        let mut driver = keeping.take();
        let mut context = Context::from_waker(std::task::Waker::noop());
        assert!(driver.as_mut().poll(&mut context).is_pending());
        assert!(
            lock(&seen).is_none(),
            "the value dropped while its driver ran"
        );
        finish.send(()).unwrap();
        assert!(driver.as_mut().poll(&mut context).is_ready());
        drop(driver);
        assert_eq!(*lock(&seen), Some((true, 0)));
        assert_eq!(drivers.now(), 0);
    }

    /// A spawn with no value lent, as `Endpoint::new` spawns the driver of the endpoint, takes none
    /// and counts nowhere. Break: a count of every spawn.
    #[test]
    fn the_driver_of_the_endpoint_counts_nowhere() {
        let keeping = Arc::new(Keeping::default());
        let drivers = Drivers::default();
        let tracking: Tracking<()> =
            Tracking::new(Arc::clone(&keeping) as Arc<dyn quinn::Runtime>, &drivers);
        quinn::Runtime::spawn(&tracking, Box::pin(async {}));
        assert_eq!(drivers.now(), 0);
        assert_eq!(lock(&keeping.futures).len(), 1);
    }

    /// Two runtimes that share one count of drivers count in it together, and the most counts a
    /// rise that no read saw: two drivers start and end between two reads. Break: a count of its
    /// own in each runtime, or a most set only when it is read.
    #[test]
    fn one_count_covers_every_tracking_that_shares_it() {
        let keeping = Arc::new(Keeping::default());
        let drivers = Drivers::default();
        let first = Tracking::new(Arc::clone(&keeping) as Arc<dyn quinn::Runtime>, &drivers);
        let second = Tracking::new(Arc::clone(&keeping) as Arc<dyn quinn::Runtime>, &drivers);
        assert!(spawned(&first, 1_u8, async {}));
        assert!(spawned(&second, 2_u8, async {}));
        drop(keeping.take());
        drop(keeping.take());
        assert_eq!(drivers.now(), 0);
        assert_eq!(drivers.most(), 2);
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
