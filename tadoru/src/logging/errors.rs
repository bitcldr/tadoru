//! The way from a panic message, and from the last error line of a start that fails, to standard
//! error, with a bound on the wait (ADR-327).
//!
//! The default panic hook of std writes standard error on the thread that panics, before the
//! unwind, while that thread still holds every lock that it took, and it holds the backtrace lock
//! of std for the whole write. A reader of standard error that stops reading then held that thread,
//! its locks and every later panic for good, and the last line of a start that failed held the
//! exit. Here one thread, `errors`, writes a descriptor of its own, and the thread that has a
//! message waits for its write [`WAIT`] at most.
//!
//! The bound is on the wait for standard error, not on the whole hook. The hook still allocates its
//! message, captures and resolves a backtrace where `RUST_BACKTRACE` asks for one, under the
//! backtrace lock of std, and takes one mutex for a few steps. No lock is held across a write.
//!
//! A message that standard error does not take within the bound stays in the queue, and is
//! written late while the process lives. The exit loses it. Where the write in progress began the
//! bound ago or more, a panic does not wait at all, so a reader that stopped costs each thread
//! that panics no more than one bound.

use std::cell::Cell;
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fmt::{self, Write as _};
use std::io::{self, Write};
use std::panic::{Location, PanicHookInfo};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::pipe::Output;

/// How long a panic message, or the last line of a start, waits for standard error.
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
    /// A write held past the bound was in progress, so the caller did not wait. The message stays
    /// in the queue.
    Waiting,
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

/// Whether a panic message carries a backtrace, by `RUST_BACKTRACE`, as std reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Style {
    Off,
    Short,
    Full,
}

impl Style {
    /// Unset or `0` is off, `full` is full, and any other value is short.
    pub(super) fn of(value: Option<&OsStr>) -> Self {
        match value {
            None => Self::Off,
            Some(value) if value == "0" => Self::Off,
            Some(value) if value == "full" => Self::Full,
            Some(_) => Self::Short,
        }
    }
}

/// A flag that is set on the thread `errors`. Its type has a destructor, so a read with
/// `try_with` fails once the locals of the thread are being destroyed, and the hook then does not
/// call `std::thread::current`, which panics once std has dropped the handle of the thread. std
/// 1.98 drops it in `thread_cleanup`, after every destructor of a Rust thread-local
/// (`library/std/src/sys/thread_local/guard/key.rs`), so a flag that reads means a live handle. A
/// new toolchain can change that order: check it when `rust-toolchain.toml` moves.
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
    /// When the write in progress began.
    active_since: Option<Instant>,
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

    /// Whether the write in progress began the bound ago or more.
    fn stalled(&self, state: &State, now: Instant) -> bool {
        state
            .active_since
            .is_some_and(|since| now.saturating_duration_since(since) >= self.bounds.wait)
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

/// How long a caller waits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wait {
    /// Until its message is written, or the bound passes, or the write in progress has been held
    /// for the bound: a panic.
    UnlessStalled,
    /// Until its message is written, or the bound passes: the last line of a start.
    Always,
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
                active_since: None,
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

    /// Write `text` to standard error, and wait until it is written or the bound passes, whatever
    /// else waits. The last line of a start that fails takes this way. The text is formatted into
    /// the bound of the message, so a long one is never made whole.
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
        self.send(out.finish(), slot, Wait::Always)
    }

    /// The panic hook: the message, in the form of std, through the thread `errors`.
    pub(crate) fn hook(&self) -> impl Fn(&PanicHookInfo<'_>) + Send + Sync + 'static {
        let errors = self.clone();
        let style = Style::of(std::env::var_os("RUST_BACKTRACE").as_deref());
        let noted = AtomicBool::new(false);
        move |info| {
            let _ = errors.panicked(info, style, &noted);
        }
    }

    /// The work of the hook. The flag of the thread `errors` is read before anything is made, so
    /// a panic of that thread formats nothing and waits for nothing.
    fn panicked(&self, info: &PanicHookInfo<'_>, style: Style, noted: &AtomicBool) -> Sent {
        let alive = match ON_WRITER.try_with(|flag| flag.0.get()) {
            Ok(true) => return Sent::OnWriter,
            Ok(false) => true,
            Err(_) => false,
        };
        let Some(slot) = self.shared().slot() else {
            return Sent::Dropped;
        };
        let thread = alive.then(std::thread::current);
        let head = Head {
            name: thread
                .as_ref()
                .and_then(std::thread::Thread::name)
                .unwrap_or("<unnamed>"),
            tid: thread_id(),
            // The id of the task of tokio that panicked, which the log line of its end names, so
            // the two can be read together (task 8s, review LS3-A-007).
            task: tokio::task::try_id().and_then(|id| id.to_string().parse().ok()),
            location: info.location(),
            payload: info.payload_as_str().unwrap_or("Box<dyn Any>"),
        };
        let backtrace = (style != Style::Off).then(std::backtrace::Backtrace::force_capture);
        let tail = match (&backtrace, style) {
            (Some(backtrace), Style::Full) => Tail::Trace(&Full(backtrace), Style::Full),
            (Some(backtrace), _) => Tail::Trace(backtrace, Style::Short),
            (None, _) if !noted.swap(true, Ordering::Relaxed) => Tail::Note,
            (None, _) => Tail::Nothing,
        };
        let mut out = Bounded::new(self.shared().bounds.message);
        let _ = out.write_str("\n");
        self.shared().note_dropped(&mut out);
        let bytes = message(out, &head, &tail);
        self.send(bytes, slot, Wait::UnlessStalled)
    }

    /// Put `bytes` in the queue, and wait as `wait` says.
    fn send(&self, bytes: Vec<u8>, slot: Slot, wait: Wait) -> Sent {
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
        if wait == Wait::UnlessStalled && shared.stalled(&state, start) {
            return Sent::Waiting;
        }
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
            let mut until = deadline;
            if wait == Wait::UnlessStalled
                && let Some(held) = state
                    .active_since
                    .and_then(|since| since.checked_add(shared.bounds.wait))
            {
                until = until.min(held);
            }
            if now >= until {
                return Sent::TimedOut;
            }
            state = shared
                .ended
                .wait_timeout(state, until - now)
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
                    state.active_since = Some(Instant::now());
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
        // Under the lock, so a caller between its look at the outcome and its wait sees the change.
        shared.lock().active_since = None;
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
            state.active_since = None;
            std::mem::take(&mut state.queue)
        };
        drop(waiting);
        self.0.ended.notify_all();
    }
}

/// The first line of a panic message: the thread, its id, the task of tokio where there is one, the
/// place and the payload.
pub(super) struct Head<'a> {
    pub(super) name: &'a str,
    pub(super) tid: Option<u64>,
    pub(super) task: Option<u64>,
    pub(super) location: Option<&'a Location<'a>>,
    pub(super) payload: &'a str,
}

/// What follows the payload.
pub(super) enum Tail<'a> {
    /// The note of std that says how to see a backtrace, on the first panic.
    Note,
    Nothing,
    Trace(&'a dyn fmt::Display, Style),
}

/// A backtrace in its full form.
struct Full<'a>(&'a std::backtrace::Backtrace);

impl fmt::Display for Full<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:#}", self.0)
    }
}

/// The message of a panic, after what `out` holds, inside its bound. The head comes first, so a
/// long payload or a long backtrace is what is cut.
pub(super) fn message(mut out: Bounded, head: &Head<'_>, tail: &Tail<'_>) -> Vec<u8> {
    let _ = write!(out, "thread '{}'", head.name);
    if let Some(tid) = head.tid {
        let _ = write!(out, " ({tid})");
    }
    if let Some(task) = head.task {
        let _ = write!(out, " in the task {task}");
    }
    let _ = match head.location {
        Some(location) => write!(out, " panicked at {location}:\n{}\n", head.payload),
        None => write!(out, " panicked:\n{}\n", head.payload),
    };
    let _ = match tail {
        Tail::Note => out.write_str(
            "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n",
        ),
        Tail::Nothing => Ok(()),
        Tail::Trace(trace, Style::Short) => out
            .write_str("stack backtrace:\n")
            .and_then(|()| ShortFrames::new(&mut out).write_all(trace))
            .and_then(|()| {
                out.write_str(
                    "note: Some details are omitted, run with `RUST_BACKTRACE=full` for a \
                     verbose backtrace.\n",
                )
            }),
        Tail::Trace(trace, _) => write!(out, "stack backtrace:\n{trace}"),
    };
    out.finish()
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

/// The frames of a backtrace that its short form of std shows: those after the frame of
/// `__rust_end_short_backtrace`, where the panic machinery and this hook end, and before the frame
/// of `__rust_begin_short_backtrace`, where the code of the thread begins, numbered from 0. Where
/// the first mark is missing, nothing is shown, as std does.
struct ShortFrames<'a> {
    out: &'a mut Bounded,
    line: String,
    at: Frames,
    number: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Frames {
    /// Before the frame of the first mark.
    Before,
    /// In the frame of the first mark.
    Mark,
    Shown,
    /// At or past the frame of the second mark.
    Done,
}

/// The longest line of a backtrace that is kept, a frame name with its generics included.
const LINE: usize = 4096;

impl<'a> ShortFrames<'a> {
    fn new(out: &'a mut Bounded) -> Self {
        Self {
            out,
            line: String::new(),
            at: Frames::Before,
            number: 0,
        }
    }

    /// Write `trace` through the filter.
    fn write_all(mut self, trace: &dyn fmt::Display) -> fmt::Result {
        write!(self, "{trace}")?;
        if self.line.is_empty() {
            return Ok(());
        }
        self.take_line()
    }

    /// Show the line in `self.line` where it belongs to a shown frame, and empty it. A line that
    /// [`LINE`] cut, or the last one, still ends with a newline.
    fn take_line(&mut self) -> fmt::Result {
        let mut line = std::mem::take(&mut self.line);
        if !line.ends_with('\n') {
            line.push('\n');
        }
        let trimmed = line.trim_start();
        let digits = trimmed.len()
            - trimmed
                .trim_start_matches(|c: char| c.is_ascii_digit())
                .len();
        let rest = trimmed
            .get(digits..)
            .and_then(|rest| rest.strip_prefix(": "));
        let header = digits > 0 && rest.is_some();
        if self.at == Frames::Mark && header {
            self.at = Frames::Shown;
        }
        let result = match self.at {
            Frames::Before => {
                if line.contains("__rust_end_short_backtrace") {
                    self.at = Frames::Mark;
                }
                Ok(())
            }
            Frames::Mark | Frames::Done => Ok(()),
            Frames::Shown if line.contains("__rust_begin_short_backtrace") => {
                self.at = Frames::Done;
                Ok(())
            }
            Frames::Shown => match rest {
                Some(rest) if header => {
                    let number = self.number;
                    self.number += 1;
                    write!(self.out, "{number:4}: {rest}")
                }
                _ => self.out.write_str(&line),
            },
        };
        self.line = line;
        self.line.clear();
        result
    }
}

impl fmt::Write for ShortFrames<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let mut text = text;
        while let Some(end) = text.find('\n') {
            self.keep(text.get(..=end).unwrap_or_default());
            self.take_line()?;
            text = text.get(end + 1..).unwrap_or_default();
        }
        self.keep(text);
        Ok(())
    }
}

impl ShortFrames<'_> {
    /// Add `text` to the line, up to [`LINE`] bytes.
    fn keep(&mut self, text: &str) {
        let room = LINE.saturating_sub(self.line.len());
        self.line.push_str(
            text.get(..text.floor_char_boundary(room))
                .unwrap_or_default(),
        );
    }
}

/// The id of the thread in the system, as std prints it, where it is to be had.
fn thread_id() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        u64::try_from(rustix::thread::gettid().as_raw_nonzero().get()).ok()
    }
    #[cfg(not(target_os = "linux"))]
    None
}

#[cfg(test)]
mod tests;
