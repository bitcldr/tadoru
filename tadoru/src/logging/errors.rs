//! The way from the last error line of a start that fails to standard error, with a bound on the
//! wait (`12-zone-replication/04-notify.md`, decision 129).
//!
//! The line was written with `eprintln!` after the drain of the log, so a reader of standard error
//! that stopped reading held the exit for good, and the status 1 that a supervisor waits for never
//! came. Here one thread, `errors`, writes a descriptor of its own, and the caller waits for its
//! write [`WAIT`] at most. No lock is held across a write.
//!
//! A message that standard error does not take within the bound stays in the queue, and is
//! written late while the process lives. The exit loses it.

use std::cell::Cell;
use std::collections::VecDeque;
use std::fmt::{self, Write as _};
use std::io::{self, Write};
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::pipe::Output;

/// How long the last line of a start waits for standard error.
pub(crate) const WAIT: Duration = Duration::from_secs(1);

/// The messages held at once: the one being written, those that wait, and those being formatted.
const SLOTS: usize = 9;

/// The bytes of one message, the mark of a cut included.
const MESSAGE: usize = 64 * 1024;

/// The end of a message that was cut at its bound.
const CUT: &str = "\n[the message was cut at 64 KiB]\n";

/// The bounds of one writer.
#[derive(Clone, Copy, Debug)]
pub(super) struct Bounds {
    pub(super) wait: Duration,
    pub(super) slots: usize,
    pub(super) message: usize,
}

/// What became of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sent {
    /// Standard error took all of it.
    Written,
    /// Standard error refused it, or took part of it and then refused the rest.
    Failed,
    /// The wait passed its bound. The message stays in the queue.
    TimedOut,
    /// Every slot was taken, so the message was never made.
    Dropped,
    /// The caller is the thread `errors` itself, which cannot wait for its own write.
    OnWriter,
    /// The thread `errors` ended.
    WriterGone,
}

/// Where a message stands, in [`Message::outcome`].
const PENDING: u8 = 0;
const WRITTEN: u8 = 1;
const FAILED: u8 = 2;

/// A flag that is set on the thread `errors`. Its type has a destructor, so a read with
/// `try_with` fails once the locals of the thread are being destroyed.
struct WriterFlag(Cell<bool>);

impl Drop for WriterFlag {
    fn drop(&mut self) {}
}

thread_local! {
    static ON_WRITER: WriterFlag = const { WriterFlag(Cell::new(false)) };
}

/// One message in the queue.
struct Message {
    bytes: Vec<u8>,
    outcome: Arc<AtomicU8>,
    _slot: Slot,
}

/// A slot taken for a message, given back at its drop.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct State {
    queue: VecDeque<Message>,
    /// The last handle dropped, so the thread ends once the queue is empty.
    closed: bool,
    /// The thread ended.
    gone: bool,
}

struct Shared {
    bounds: Bounds,
    state: Mutex<State>,
    /// A message is in the queue, or the last handle dropped.
    work: Condvar,
    /// A write ended, or the thread ended.
    ended: Condvar,
    slots: Arc<AtomicUsize>,
    /// The messages dropped for want of a slot since the last one that was made.
    dropped: AtomicU64,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn slot(&self) -> Option<Slot> {
        self.slots
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                (used < self.bounds.slots).then_some(used + 1)
            })
            .inspect_err(|_| {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            })
            .ok()
            .map(|_| Slot(Arc::clone(&self.slots)))
    }

    /// Say at the head of `out` how many messages were dropped since the last one that was made.
    fn note_dropped(&self, out: &mut Bounded) {
        let dropped = self.dropped.swap(0, Ordering::Relaxed);
        if dropped > 0 {
            let _ = writeln!(
                out,
                "[messages dropped before this one, because {} were held at once: {dropped}]",
                self.bounds.slots
            );
        }
    }
}

/// The last handle of a writer. Its drop lets the thread end once the queue is empty.
struct Handle(Arc<Shared>);

impl Drop for Handle {
    fn drop(&mut self) {
        self.0.lock().closed = true;
        self.0.work.notify_all();
    }
}

/// The writer of standard error.
#[derive(Clone)]
pub(crate) struct Errors {
    handle: Arc<Handle>,
}

impl Errors {
    /// Start the thread `errors` on a descriptor of its own for standard error.
    pub(crate) fn start() -> io::Result<Self> {
        #[cfg(debug_assertions)]
        if std::env::var_os("TADORU_TEST_FAIL_ERROR_WRITER").is_some() {
            return Err(io::Error::other(
                "a test asked the writer of standard error not to start",
            ));
        }
        Self::with_sink(
            Bounds {
                wait: WAIT,
                slots: SLOTS,
                message: MESSAGE,
            },
            Output::of_stderr()?,
        )
    }

    pub(super) fn with_sink<W: Write + Send + 'static>(
        bounds: Bounds,
        sink: W,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            bounds,
            state: Mutex::new(State {
                queue: VecDeque::with_capacity(bounds.slots),
                closed: false,
                gone: false,
            }),
            work: Condvar::new(),
            ended: Condvar::new(),
            slots: Arc::new(AtomicUsize::new(0)),
            dropped: AtomicU64::new(0),
        });
        let writing = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("errors".to_string())
            .spawn(move || write_messages(&writing, sink))?;
        Ok(Self {
            handle: Arc::new(Handle(shared)),
        })
    }

    fn shared(&self) -> &Shared {
        &self.handle.0
    }

    #[cfg(test)]
    pub(super) fn slots_used(&self) -> usize {
        self.shared().slots.load(Ordering::Acquire)
    }

    /// Write `text` to standard error, and wait until it is written or the bound passes. The last
    /// line of a start that fails takes this way. The text is formatted into the bound of the
    /// message, so a long one is never made whole.
    pub(crate) fn print(&self, text: fmt::Arguments<'_>) -> Sent {
        if ON_WRITER.try_with(|flag| flag.0.get()).unwrap_or(false) {
            return Sent::OnWriter;
        }
        let Some(slot) = self.shared().slot() else {
            return Sent::Dropped;
        };
        let mut out = Bounded::new(self.shared().bounds.message);
        self.shared().note_dropped(&mut out);
        let _ = out.write_fmt(text);
        self.send(out.finish(), slot)
    }

    /// Put `bytes` in the queue, and wait until they are written or the bound passes.
    fn send(&self, bytes: Vec<u8>, slot: Slot) -> Sent {
        let shared = self.shared();
        let outcome = Arc::new(AtomicU8::new(PENDING));
        let start = Instant::now();
        let deadline = start.checked_add(shared.bounds.wait).unwrap_or(start);
        let mut state = shared.lock();
        if state.gone {
            return Sent::WriterGone;
        }
        state.queue.push_back(Message {
            bytes,
            outcome: Arc::clone(&outcome),
            _slot: slot,
        });
        shared.work.notify_one();
        loop {
            match outcome.load(Ordering::Acquire) {
                WRITTEN => return Sent::Written,
                FAILED => return Sent::Failed,
                _ => {}
            }
            if state.gone {
                return Sent::WriterGone;
            }
            let now = Instant::now();
            if now >= deadline {
                return Sent::TimedOut;
            }
            state = shared
                .ended
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// The thread `errors`: one message at a time, in the order of the queue, each written whole with
/// no lock held.
fn write_messages<W: Write>(shared: &Shared, mut sink: W) {
    let _ = ON_WRITER.try_with(|flag| flag.0.set(true));
    let _gone = Gone(shared);
    loop {
        let message = {
            let mut state = shared.lock();
            loop {
                if let Some(message) = state.queue.pop_front() {
                    break message;
                }
                if state.closed {
                    return;
                }
                state = shared
                    .work
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        };
        let written = sink.write_all(&message.bytes).and_then(|()| sink.flush());
        let code = if written.is_ok() { WRITTEN } else { FAILED };
        message.outcome.store(code, Ordering::Release);
        // Through the lock, so a caller between its look at the outcome and its wait sees it.
        drop(shared.lock());
        drop(message);
        shared.ended.notify_all();
    }
}

/// Marks the end of the thread `errors`, by a return or by an unwind, and gives back the slots of
/// what still waits.
struct Gone<'a>(&'a Shared);

impl Drop for Gone<'_> {
    fn drop(&mut self) {
        let waiting = {
            let mut state = self.0.lock();
            state.gone = true;
            std::mem::take(&mut state.queue)
        };
        drop(waiting);
        self.0.ended.notify_all();
    }
}

/// A buffer that takes text up to its bound. Where a text does not fit, it keeps what fits with
/// room for the mark of the cut, cut on a character, and refuses the rest.
pub(super) struct Bounded {
    bytes: Vec<u8>,
    limit: usize,
    cut: bool,
}

impl Bounded {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(limit),
            limit,
            cut: false,
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.cut {
            let room = self.limit.saturating_sub(self.bytes.len());
            self.bytes.extend_from_slice(
                CUT.as_bytes()
                    .get(..room.min(CUT.len()))
                    .unwrap_or_default(),
            );
        }
        self.bytes
    }
}

impl fmt::Write for Bounded {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self.cut {
            return Err(fmt::Error);
        }
        if self.bytes.len() + text.len() <= self.limit {
            self.bytes.extend_from_slice(text.as_bytes());
            return Ok(());
        }
        let keep = self.limit.saturating_sub(CUT.len());
        if self.bytes.len() <= keep {
            let take = text.floor_char_boundary(keep - self.bytes.len());
            self.bytes
                .extend_from_slice(text.as_bytes().get(..take).unwrap_or_default());
        } else {
            // What the buffer holds is UTF-8, so the cut moves back over continuation bytes.
            let mut at = keep;
            while at > 0 && self.bytes.get(at).is_some_and(|byte| byte & 0xc0 == 0x80) {
                at -= 1;
            }
            self.bytes.truncate(at);
        }
        self.cut = true;
        Err(fmt::Error)
    }
}

#[cfg(test)]
mod tests;
