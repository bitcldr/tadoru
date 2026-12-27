//! The signals that stop the server: the thread that reads them, and what the start and the stop
//! ask it.

use std::sync::Arc;

use crate::test_holds::{held_for_tests, held_for_tests_async, marked_for_tests};
use crate::{failed_for_tests, logging};

/// The target of each log line here. The lines of a stop are those of the server itself, so a filter
/// and a reader of the log find them under its name.
const LOG_TARGET: &str = "tadoru";

/// The signals that mean "stop": `SIGTERM`, which a supervisor sends, and `SIGINT`, which a
/// terminal sends.
///
/// One collector reads them from [`Stops::listen`] on: one stream of each signal, which a thread of
/// its own with a runtime of its own waits on, so a signal is heard while a step of the start runs
/// and after the runtime of the server stopped. That thread makes the streams, so where it cannot
/// start, nothing listens and each signal keeps its default action. [`Stops::pending`] reads the
/// same streams with no wait for a signal, so a look does not wait for the thread to be scheduled.
/// Whichever of the two reads a signal takes it as a receipt, and counts and judges it under the
/// lock of the streams. So each signal that a stream gives is one receipt, whoever reads it, and a
/// signal that the one reader took is never read again by the other.
///
/// The first receipt is published under that lock, so the stop that it begins comes after it,
/// and it waits for [`Stops::pending`] or [`Stops::asked`]. Any later receipt ends the process at
/// once, with a warning, and so does the first one where the stop began with no signal
/// ([`Stops::begin_stop`]): a stop or a step that waits with no bound can still be ended without
/// SIGKILL. Two signals that come before either reads the stream are one receipt, as tokio gives
/// them, but the stop has not begun on either yet: it begins on them, and the next signal ends it.
/// A signal that this cannot listen for is never heard, so the server keeps running rather than
/// stopping for a reason nobody gave.
pub(super) struct Stops {
    /// The streams and their receipts, which the thread of the collector shares.
    collector: Arc<Collector>,
    /// The first receipt, as [`Collector::first`] publishes it.
    asked: tokio::sync::watch::Receiver<Option<&'static str>>,
}

/// Whether a second signal ended the stop. The receipt that ends the stop sets it, before the
/// drain of the log, and the exit of a stop that ends first gives status 1 for it, as the exit of
/// the collector does. It is the status of the process, so it is the process's alone.
static FORCED_STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The one collector of the signals: what its thread and [`Stops`] share.
pub(super) struct Collector {
    /// The first receipt.
    first: tokio::sync::watch::Sender<Option<&'static str>>,
    /// The streams and what they gave. One reader at a time holds it, and never across a wait.
    held: std::sync::Mutex<Collected>,
}

/// What the readers of [`Collector`] read and count under its lock.
#[derive(Default)]
pub(super) struct Collected {
    /// The one stream of each signal.
    pub(super) streams: Signals,
    /// The receipts so far, from either reader.
    receipts: u32,
    /// Whether the stop began, after which any receipt ends the process.
    ending: bool,
    /// The receipt that ends the stop, which the thread has yet to act on.
    forced: Option<&'static str>,
    /// The waker of the thread. A look reads with it, so the streams stay set to wake the thread,
    /// and it wakes the thread for each receipt that it took.
    waker: Option<std::task::Waker>,
}

/// What one read of [`Collector`] took.
#[derive(Default)]
pub(super) struct Read {
    /// The first receipt, where this read took it.
    pub(super) first: Option<&'static str>,
    /// Whether this read took any receipt.
    pub(super) took: bool,
}

impl Read {
    /// Say the first receipt in the log once, after the lock went.
    fn say(&self) {
        if let Some(signal) = self.first {
            tracing::info!(target: LOG_TARGET, %signal, "asked to stop, so the server stops after the step that runs");
        }
    }
}

impl Collector {
    /// A collector with no streams yet.
    pub(super) fn new(first: tokio::sync::watch::Sender<Option<&'static str>>) -> Self {
        Self {
            first,
            held: std::sync::Mutex::default(),
        }
    }

    /// The streams and their receipts. Nothing panics under the lock, and a poisoned one holds
    /// whole counts all the same.
    pub(super) fn held(&self) -> std::sync::MutexGuard<'_, Collected> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Take each receipt that the streams of `held` give, count it and judge it. The first one
    /// that nothing ends is published. A later one, or one after a stop that began with no
    /// signal, marks the stop as forced. The streams wait on `context` afterwards. `by` names the
    /// reader, for the marks of a test.
    fn read(&self, held: &mut Collected, context: &mut std::task::Context<'_>, by: &str) -> Read {
        let mut read = Read::default();
        while let std::task::Poll::Ready(signal) = held.streams.poll(context) {
            read.took = true;
            let again = held.receipts > 0 || held.ending;
            held.receipts = held.receipts.saturating_add(1);
            receipt_marked_for_tests(signal, again, by);
            if again {
                FORCED_STOP.store(true, std::sync::atomic::Ordering::SeqCst);
                held.forced.get_or_insert(signal);
            } else {
                self.first.send_replace(Some(signal));
                read.first = Some(signal);
            }
        }
        read
    }

    /// A look: read the streams once with the waker of the thread, so they stay set to wake it, and
    /// wake the thread where the look took a receipt, so it acts on one that ends the stop. Where
    /// the thread read before, the broadcast of tokio that marked the stream woke it already, and
    /// this second wake does not rest on that. The read runs outside the budget of tokio, so a look
    /// in a task that spent its budget still sees a marked stream. It waits for no signal, but it
    /// waits for the lock where the thread holds it.
    pub(super) fn look(&self) -> Read {
        let mut held = self.held();
        let waker = held
            .waker
            .clone()
            .unwrap_or_else(|| std::task::Waker::noop().clone());
        let read = {
            let mut look = std::pin::pin!(tokio::task::coop::unconstrained(std::future::poll_fn(
                |context| { std::task::Poll::Ready(self.read(&mut held, context, "look")) }
            )));
            match std::future::Future::poll(
                look.as_mut(),
                &mut std::task::Context::from_waker(&waker),
            ) {
                std::task::Poll::Ready(read) => read,
                std::task::Poll::Pending => Read::default(),
            }
        };
        drop(held);
        if read.took {
            waker.wake_by_ref();
        }
        read
    }

    /// The wait of the thread: the receipt that ends the stop, whichever reader took it.
    fn poll_forced(&self, context: &mut std::task::Context<'_>) -> std::task::Poll<&'static str> {
        let (read, forced) = {
            let mut held = self.held();
            match &mut held.waker {
                Some(waker) => waker.clone_from(context.waker()),
                None => held.waker = Some(context.waker().clone()),
            }
            let read = self.read(&mut held, context, "collector");
            (read, held.forced.take())
        };
        read.say();
        forced.map_or(std::task::Poll::Pending, std::task::Poll::Ready)
    }
}

impl Stops {
    /// Whether a second signal ended the stop, so the process ends with status 1.
    pub(super) fn forced() -> bool {
        FORCED_STOP.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Listen for both signals from now on, with the collector on a thread of its own, and wait
    /// until that thread made its streams. A second signal gives the queue of `log` half a second
    /// before the process ends.
    pub(super) fn listen(log: logging::Pipe) -> Self {
        let (first, asked) = tokio::sync::watch::channel(None);
        let collector = Arc::new(Collector::new(first));
        let stops = Self {
            collector: Arc::clone(&collector),
            asked,
        };
        observed_for_tests();
        let (ready, listening) = std::sync::mpsc::channel();
        let spawned = if failed_for_tests("TADORU_TEST_FAIL_SIGNALS_THREAD") {
            Err(std::io::Error::other(
                "a test asked the thread of the signals not to start",
            ))
        } else {
            std::thread::Builder::new()
                .name("signals".to_string())
                .spawn(move || collected(&collector, &log, ready))
        };
        match spawned {
            // The thread drops `ready` where it cannot make its streams too.
            Ok(_) => {
                let _ = listening.recv();
            }
            Err(error) => {
                tracing::warn!(target: LOG_TARGET, %error, "cannot listen for a signal to stop")
            }
        }
        stops
    }

    /// Wait for the signal that means "stop", and say which one it was.
    pub(super) async fn asked(&mut self) -> String {
        match self
            .asked
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|signal| *signal)
        {
            Some(signal) => signal.to_string(),
            None => std::future::pending().await,
        }
    }

    /// The signal that came since [`Stops::listen`], where one did. It reads the streams of the
    /// collector with no wait for a signal ([`Collector::look`]), so a signal that a driver marked
    /// counts here even where the thread has not run yet. It can wait for the lock of the
    /// streams, which the thread holds only for reads that never wait.
    pub(super) fn pending(&self) -> Option<String> {
        self.collector.look().say();
        (*self.asked.borrow()).map(str::to_string)
    }

    /// The stop begins, so the next receipt ends the process at once. The writer that the stop
    /// waits for is cut off, which the operator asked for by asking again.
    pub(super) fn begin_stop(&self) {
        self.collector.held().ending = true;
    }
}

/// The thread of the collector: make the streams on a runtime of its own and say so on `ready`,
/// wait for the receipt that ends the stop, drain the log for half a second, and end the process
/// with status 1. Where the runtime cannot start, the thread makes no stream and ends.
fn collected(collector: &Collector, log: &logging::Pipe, ready: std::sync::mpsc::Sender<()>) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::warn!(target: LOG_TARGET, %error, "cannot listen for a signal to stop");
            return;
        }
    };
    {
        let _runtime = runtime.enter();
        collector.held().streams = Signals::listen();
    }
    let _ = ready.send(());
    drop(ready);
    let signal = runtime.block_on(async {
        // A test holds the collector here, before its first read, so a look of the start reads
        // the first signal and the stop begins on it while the collector waits. The
        // hold waits on the runtime, whose driver marks the streams all the while, as it does
        // when the runtime of the server stopped.
        held_for_tests_async("TADORU_TEST_HOLD_COLLECTOR").await;
        let mut polled = false;
        std::future::poll_fn(|context| {
            let forced = collector.poll_forced(context);
            if forced.is_pending() {
                // Each read that found nothing to act on, for a test that waits for one.
                marked_for_tests("TADORU_TEST_MARK_POLLED");
                // A test holds the thread once after its first read, with its waker set in the
                // streams, so a look takes what comes next.
                if !polled {
                    polled = true;
                    held_for_tests("TADORU_TEST_HOLD_AFTER_POLL");
                }
            }
            forced
        })
        .await
    });
    tracing::warn!(target: LOG_TARGET, %signal, "asked again to stop, so the stop ends here");
    let _ = log.drain(logging::DRAIN_AGAIN);
    // A test holds this exit, so the stop ends first (`tests/log_stuck.rs`).
    held_for_tests("TADORU_TEST_HOLD_BEFORE_EXIT");
    std::process::exit(1);
}

/// The streams of the two signals.
#[derive(Default)]
pub(super) struct Signals {
    #[cfg(unix)]
    pub(super) terminate: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    pub(super) interrupt: Option<tokio::signal::unix::Signal>,
}

impl Signals {
    /// Listen for both signals from now on, and warn where one cannot be listened for. Needs a
    /// runtime to be entered. Tokio keeps its handler of each signal for the rest of the process,
    /// so a stream that nobody reads takes that signal from its default action.
    fn listen() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};

            let terminate = signal(SignalKind::terminate())
                .inspect_err(|error| {
                    tracing::warn!(target: LOG_TARGET, %error, "cannot listen for SIGTERM, so a stop will be abrupt");
                })
                .ok();
            let interrupt = signal(SignalKind::interrupt())
                .inspect_err(
                    |error| tracing::warn!(target: LOG_TARGET, %error, "cannot listen for SIGINT"),
                )
                .ok();
            Self {
                terminate,
                interrupt,
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    /// The next signal that a stream gives, by its name. Where none is there, each stream waits
    /// on `context`. The server builds for unix alone, so elsewhere no signal is heard.
    fn poll(&mut self, context: &mut std::task::Context<'_>) -> std::task::Poll<&'static str> {
        #[cfg(unix)]
        {
            let mut received = |signal: &mut Option<tokio::signal::unix::Signal>| {
                signal.as_mut().is_some_and(|signal| {
                    matches!(signal.poll_recv(context), std::task::Poll::Ready(Some(())))
                })
            };
            if received(&mut self.terminate) {
                return std::task::Poll::Ready("SIGTERM");
            }
            if received(&mut self.interrupt) {
                return std::task::Poll::Ready("SIGINT");
            }
        }
        #[cfg(not(unix))]
        let _ = context;
        std::task::Poll::Pending
    }
}

/// A second set of streams of the two signals, for a test of the built binary, in a debug build
/// alone. Where `TADORU_TEST_OBSERVE_SIGNALS` names a path, a thread of its own counts each
/// signal that tokio broadcast and writes the counts there, as `SIGTERM <n> SIGINT <m>`. A count
/// that a test waits for says that tokio marked the streams of the collector for that signal.
/// The streams of the collector are not touched. A test sends the next signal of a kind only
/// once the count of the last one came, so the counts merge nothing.
fn observed_for_tests() {
    #[cfg(all(debug_assertions, unix))]
    {
        let Some(path) = std::env::var_os("TADORU_TEST_OBSERVE_SIGNALS") else {
            return;
        };
        let path = std::path::PathBuf::from(path);
        let (ready, registered) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("signals-observer".to_string())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                let mut streams = {
                    let _runtime = runtime.enter();
                    Signals::listen()
                };
                let _ = ready.send(());
                let (mut terminate, mut interrupt) = (0u32, 0u32);
                runtime.block_on(async {
                    loop {
                        let signal = std::future::poll_fn(|context| streams.poll(context)).await;
                        if signal == "SIGTERM" {
                            terminate += 1;
                        } else {
                            interrupt += 1;
                        }
                        let next = path.with_extension("next");
                        let text = format!("SIGTERM {terminate} SIGINT {interrupt}");
                        if std::fs::write(&next, text).is_ok() {
                            let _ = std::fs::rename(&next, &path);
                        }
                    }
                });
            });
        if spawned.is_ok() {
            let _ = registered.recv();
        }
    }
}

/// A line for each receipt of the collector, for a test of the built binary, in a debug build
/// alone: where `TADORU_TEST_MARK_RECEIPTS` names a path, this appends `<signal> first <by>` or
/// `<signal> again <by>` to it, under the lock of the streams, so the lines keep the order of the
/// receipts.
#[cfg(debug_assertions)]
fn receipt_marked_for_tests(signal: &str, again: bool, by: &str) {
    use std::io::Write as _;

    let Some(path) = std::env::var_os("TADORU_TEST_MARK_RECEIPTS") else {
        return;
    };
    let judged = if again { "again" } else { "first" };
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(file, "{signal} {judged} {by}");
    }
}

#[cfg(not(debug_assertions))]
fn receipt_marked_for_tests(_signal: &str, _again: bool, _by: &str) {}
