//! The way from a log line to standard output: a bounded queue in memory, and one thread that
//! writes it (ADR-326).
//!
//! Each thread that logs formats its line and puts the bytes in the queue. It never waits: where
//! the queue is full, the new line is dropped whole and counted. A reader of standard output that
//! stops reading, such as a log driver in its blocking mode or a paused terminal, then holds the
//! thread of the log alone, and the server, its stop and the thread of the signals go on.
//!
//! The bytes of a line are reserved before they are copied, so the lines in the queue, the line
//! that the thread writes and the copies being made stay inside [`BYTES`] together. The buffer in
//! which `tracing-subscriber` formats an event, one for each thread, is outside that bound, and so
//! are the slots of the queue, about 1.5 MiB. The target of an event, cut to [`TARGET`] bytes, is
//! reserved with its line.
//!
//! The thread writes a descriptor of its own, with no buffer in front of it, and never
//! `std::io::Stdout`. The buffer of `Stdout` then stays empty, so its flush at the exit of the
//! process has nothing to write and cannot wait on a full standard output.

use std::cell::RefCell;
use std::io::{self, Write};
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tracing::{Level, Metadata};
use tracing_subscriber::fmt::MakeWriter;

/// The lines that the queue holds.
const LINES: usize = 16_384;

/// The bytes that the lines of the queue, the line being written and the copies being made take
/// together.
const BYTES: usize = 8 * 1024 * 1024;

/// How long a stop gives the queue to reach standard output.
pub(crate) const DRAIN: Duration = Duration::from_secs(2);

/// How long a second signal gives the queue before the process ends.
pub(crate) const DRAIN_AGAIN: Duration = Duration::from_millis(500);

/// The bounds of one queue.
#[derive(Clone, Copy, Debug)]
pub(super) struct Bounds {
    pub(super) lines: usize,
    pub(super) bytes: usize,
}

/// Why a line never reached standard output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Loss {
    /// The queue had no room: its lines or its bytes were used up.
    QueueFull,
    /// The line alone needs more than the bytes of the queue, the moment that its buffer grows
    /// included.
    TooLarge,
    /// Standard output refused the write, or took part of it.
    WriteFailed,
    /// The thread of the log ended, after a panic: the lines that it held, those in the queue
    /// then, and those sent after.
    WriterGone,
}

impl Loss {
    const ALL: [Self; 4] = [
        Self::QueueFull,
        Self::TooLarge,
        Self::WriteFailed,
        Self::WriterGone,
    ];

    /// The word of the label `reason`.
    const fn word(self) -> &'static str {
        match self {
            Self::QueueFull => "queue_full",
            Self::TooLarge => "too_large",
            Self::WriteFailed => "write_failed",
            Self::WriterGone => "writer_gone",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// How a drain ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Drained {
    /// The thread wrote every line queued before the drain, and the warning of a loss, and
    /// flushed standard output.
    Written,
    /// The thread reached the drain, but since the last drain a line or the warning did not reach
    /// standard output, or the flush failed. Each lost line is counted.
    Failed,
    /// The bound passed first.
    TimedOut,
    /// The thread of the log ended.
    WriterGone,
}

/// The longest target of an event that the queue keeps, in bytes. A longer one is cut at a
/// character boundary, because the `log` crate lets a library name any target. The target of a
/// record of the `log` crate is its own, which the form hands over through [`with_log_target`].
const TARGET: usize = 128;

/// One item of the queue, of one of three kinds (ADR-339 point 1).
enum Piece {
    /// A line of the log, with the metadata of its event.
    Event(Event),
    /// Text that is no line of the log: the setup token. It has no level, no time and no target.
    Plain(Held),
    /// Write the warning of a loss, flush the sink, then answer whether all of it was written.
    Barrier(mpsc::Sender<bool>),
}

/// What a form knows of an event when it asks for a writer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Meta {
    /// The moment the writer was made, in milliseconds since 1970.
    pub(super) time: u64,
    pub(super) level: Level,
    /// The target, cut to [`TARGET`] bytes.
    pub(super) target: Box<str>,
}

/// A line of the log and the metadata of its event.
struct Event {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the distributor of task 5 reads the metadata")
    )]
    meta: Meta,
    line: Held,
}

/// What the thread of the log took from the queue, for a test to read.
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Seen {
    Event(Meta),
    Plain,
}

/// The budget of one queue: its bounds, and what it holds now.
pub(super) struct Budget {
    bounds: Bounds,
    /// The bytes reserved now, never past `bounds.bytes`.
    reserved: AtomicUsize,
    /// The lines in the queue now.
    queued: AtomicUsize,
    /// The most bytes ever reserved at once.
    #[cfg(test)]
    pub(super) high: AtomicUsize,
    /// The refusals where the bytes and not the lines were used up.
    #[cfg(test)]
    pub(super) full_bytes: AtomicU64,
}

impl Budget {
    fn new(bounds: Bounds) -> Self {
        Self {
            bounds,
            reserved: AtomicUsize::new(0),
            queued: AtomicUsize::new(0),
            #[cfg(test)]
            high: AtomicUsize::new(0),
            #[cfg(test)]
            full_bytes: AtomicU64::new(0),
        }
    }

    /// Reserve `more` bytes for a line that holds `held` already. The sum of the reservations never
    /// passes the bound, not even for a moment, so a refused line reserved nothing.
    fn reserve(&self, more: usize, held: usize) -> Result<(), Loss> {
        let bound = self.bounds.bytes;
        if held.saturating_add(more) > bound {
            return Err(Loss::TooLarge);
        }
        let mut now = self.reserved.load(Ordering::Relaxed);
        loop {
            if now + more > bound {
                #[cfg(test)]
                self.full_bytes.fetch_add(1, Ordering::Relaxed);
                return Err(Loss::QueueFull);
            }
            match self.reserved.compare_exchange_weak(
                now,
                now + more,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    #[cfg(test)]
                    self.high.fetch_max(now + more, Ordering::Relaxed);
                    return Ok(());
                }
                Err(seen) => now = seen,
            }
        }
    }

    fn release(&self, bytes: usize) {
        self.reserved.fetch_sub(bytes, Ordering::AcqRel);
    }

    /// The bytes reserved now.
    #[cfg(test)]
    pub(super) fn reserved(&self) -> usize {
        self.reserved.load(Ordering::Acquire)
    }

    /// Whether the queue holds under half of its lines and under half of its bytes.
    fn has_room(&self) -> bool {
        self.queued.load(Ordering::Relaxed) < self.bounds.lines / 2
            && self.reserved.load(Ordering::Relaxed) < self.bounds.bytes / 2
    }
}

/// What the producers and the thread of the log share.
pub(super) struct Shared {
    /// The budget of the pipe.
    pub(super) pipe: Budget,
    /// The lines lost since the last warning that was written, for each [`Loss`].
    pending: [AtomicU64; 4],
    /// The lines lost since the start, for each [`Loss`]. Never reset.
    total: [AtomicU64; 4],
    /// The subscriber of a test, which runs no global one.
    #[cfg(test)]
    pub(super) dispatch: std::sync::OnceLock<tracing::dispatcher::WeakDispatch>,
    /// The items that the thread of the log took, in order.
    #[cfg(test)]
    pub(super) seen: Mutex<Vec<Seen>>,
}

impl Shared {
    fn new(bounds: Bounds) -> Self {
        Self {
            pipe: Budget::new(bounds),
            pending: Default::default(),
            total: Default::default(),
            #[cfg(test)]
            dispatch: std::sync::OnceLock::new(),
            #[cfg(test)]
            seen: Mutex::new(Vec::new()),
        }
    }

    /// Count one line lost for `loss`.
    fn lose(&self, loss: Loss) {
        self.total[loss.index()].fetch_add(1, Ordering::Relaxed);
        // No thread is left to write the warning of a gone writer.
        if loss != Loss::WriterGone {
            self.pending[loss.index()].fetch_add(1, Ordering::Relaxed);
        }
    }

    fn has_pending(&self) -> bool {
        self.pending
            .iter()
            .any(|count| count.load(Ordering::Relaxed) > 0)
    }
}

/// The bytes of one line and their reservation, which goes back when this drops: after a failed
/// send, after the write, and on an unwind of the thread of the log.
struct Held {
    bytes: Vec<u8>,
    /// The bytes reserved for the buffer, which is its whole capacity.
    reserved: usize,
    /// The bytes reserved for the target of the event, which stay until this drops.
    target: usize,
    /// Whether the line was written or counted as lost. A line that drops unsettled was in the
    /// queue or in a write when the thread of the log ended in a panic.
    settled: bool,
    shared: Arc<Shared>,
}

impl Held {
    fn new(shared: &Arc<Shared>) -> Self {
        Self {
            bytes: Vec::new(),
            reserved: 0,
            target: 0,
            settled: false,
            shared: Arc::clone(shared),
        }
    }

    /// A line of an event of `metadata`: its target is reserved first, so the metadata is inside
    /// the bound with the bytes. A refusal is counted here, and no line is made.
    fn of_event(
        shared: &Arc<Shared>,
        metadata: &Metadata<'_>,
        target: &str,
    ) -> Result<(Self, Meta), Loss> {
        let mut end = target.len().min(TARGET);
        while !target.is_char_boundary(end) {
            end -= 1;
        }
        let target = target.get(..end).unwrap_or_default();
        shared
            .pipe
            .reserve(target.len(), 0)
            .inspect_err(|&loss| shared.lose(loss))?;
        let mut held = Self::new(shared);
        held.target = target.len();
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| {
                u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
            });
        let meta = Meta {
            time,
            level: *metadata.level(),
            target: target.into(),
        };
        Ok((held, meta))
    }

    /// Add `more` to the line. The bytes are reserved before the copy. A buffer that grows can
    /// move, and the old buffer and the new one exist together for the copy, so both are reserved
    /// for that moment.
    fn extend(&mut self, more: &[u8]) -> Result<(), Loss> {
        let need = self.bytes.len().saturating_add(more.len());
        if need > self.bytes.capacity() {
            self.shared
                .pipe
                .reserve(need, self.reserved + self.target)?;
            let old = self.reserved;
            self.reserved += need;
            self.bytes.reserve_exact(need - self.bytes.len());
            // `Vec` gives the capacity that it is asked for. Should it give more, the rest is
            // reserved too, or the line is refused.
            let capacity = self.bytes.capacity();
            if capacity > need {
                self.shared
                    .pipe
                    .reserve(capacity - need, self.reserved + self.target)?;
                self.reserved += capacity - need;
            }
            self.shared.pipe.release(old);
            self.reserved -= old;
        }
        self.bytes.extend_from_slice(more);
        Ok(())
    }

    /// The line was written, or is lost for `loss`, and is counted once.
    fn settle(mut self, loss: Option<Loss>) {
        if let Some(loss) = loss {
            self.shared.lose(loss);
        }
        self.settled = true;
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.shared.pipe.release(self.reserved + self.target);
        if !self.settled {
            self.shared.lose(Loss::WriterGone);
        }
    }
}

thread_local! {
    /// The target that a record of the `log` crate names, for the writer of the event being
    /// formatted on this thread. The event of the bridge has the target `log`.
    static LOG_TARGET: RefCell<Option<String>> = const { RefCell::new(None) };

    /// On the thread of the log, while it writes the warning of a loss: the bytes of that warning.
    /// A line made there goes here rather than into the queue, so the warning needs no room in it.
    static DIRECT: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

/// Run `format` with `target` as the target of the event that it writes, and clear it after, whether
/// or not a writer asked for it.
pub(super) fn with_log_target<T>(target: Option<String>, format: impl FnOnce() -> T) -> T {
    if target.is_none() {
        return format();
    }
    LOG_TARGET.with(|own| *own.borrow_mut() = target);
    let done = format();
    LOG_TARGET.with(|own| *own.borrow_mut() = None);
    done
}

/// The queue to standard output, which both forms of the log write to. A clone is another handle
/// to the same queue.
#[derive(Clone)]
pub(crate) struct Pipe {
    shared: Arc<Shared>,
    sender: SyncSender<Piece>,
}

impl Pipe {
    /// Start the thread of the log, which writes standard output. Where it cannot start, the start
    /// of the server fails, because a log that writes on the thread of each line is what this
    /// replaces.
    pub(crate) fn start() -> io::Result<Self> {
        #[cfg(debug_assertions)]
        if std::env::var_os("TADORU_TEST_FAIL_LOG_WRITER").is_some() {
            return Err(io::Error::other("a test asked the writer not to start"));
        }
        Self::with_bounds(
            Bounds {
                lines: LINES,
                bytes: BYTES,
            },
            Output::of_stdout()?,
        )
    }

    pub(super) fn with_bounds<W: Write + Send + 'static>(
        bounds: Bounds,
        sink: W,
    ) -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel(bounds.lines);
        let shared = Arc::new(Shared::new(bounds));
        let writing = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("log".to_string())
            .spawn(move || write_pieces(&receiver, &writing, sink))?;
        Ok(Self { shared, sender })
    }

    #[cfg(test)]
    pub(super) fn shared(&self) -> &Shared {
        &self.shared
    }

    /// Put `text` in the queue as it is, outside the log: no level, no time, no filter and no
    /// form. The setup token on a terminal takes this way, so it never enters the log, and the
    /// thread of the log stays the one writer of standard output. A full queue drops it, as it
    /// drops a line.
    pub(crate) fn print(&self, text: &str) {
        let mut line = self.make_writer();
        let _ = line.write_all(text.as_bytes());
    }

    /// Set `dns_log_dropped_total` to the lines lost since the start, for each reason, 0 included,
    /// so that `increase()` sees the first loss of a reason too. It logs nothing and waits on
    /// nothing, so it counts while standard output is blocked and while warnings are hidden, where
    /// the warning cannot.
    pub(crate) fn publish(&self) {
        for loss in Loss::ALL {
            let count = self.shared.total[loss.index()].load(Ordering::Relaxed);
            metrics::counter!(pipeline::telemetry::LOG_DROPPED, "reason" => loss.word())
                .absolute(count);
        }
    }

    /// A handle that drains this queue for at most `bound` when it drops.
    pub(crate) fn drain_at_drop(&self, bound: Duration) -> DrainAtDrop {
        DrainAtDrop {
            pipe: self.clone(),
            bound,
        }
    }

    /// Wait until the thread of the log wrote every line queued before this call, and the warning
    /// of a loss, or until `bound` passes. One deadline covers the wait for room in the queue and
    /// the wait for the answer. It never joins the thread, so a thread held in a write cannot hold
    /// it longer.
    pub(crate) fn drain(&self, bound: Duration) -> Drained {
        let deadline = Instant::now() + bound;
        let (ack, acked) = mpsc::channel();
        let mut piece = Piece::Barrier(ack);
        loop {
            match self.sender.try_send(piece) {
                Ok(()) => break,
                Err(TrySendError::Disconnected(_)) => return Drained::WriterGone,
                Err(TrySendError::Full(back)) => {
                    if Instant::now() >= deadline {
                        return Drained::TimedOut;
                    }
                    piece = back;
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        match acked.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(true) => Drained::Written,
            Ok(false) => Drained::Failed,
            Err(mpsc::RecvTimeoutError::Timeout) => Drained::TimedOut,
            Err(mpsc::RecvTimeoutError::Disconnected) => Drained::WriterGone,
        }
    }

    /// Hand the line in `held` to the thread of the log, or count it as lost. A `meta` makes it an
    /// event, and none makes it plain text.
    fn send(&self, held: Held, meta: Option<Meta>) {
        if held.bytes.is_empty() {
            return held.settle(None);
        }
        self.shared.pipe.queued.fetch_add(1, Ordering::Relaxed);
        let piece = match meta {
            Some(meta) => Piece::Event(Event { meta, line: held }),
            None => Piece::Plain(held),
        };
        let (piece, loss) = match self.sender.try_send(piece) {
            Ok(()) => return,
            Err(TrySendError::Full(piece)) => (piece, Loss::QueueFull),
            Err(TrySendError::Disconnected(piece)) => (piece, Loss::WriterGone),
        };
        self.shared.pipe.queued.fetch_sub(1, Ordering::Relaxed);
        if let Piece::Event(Event { line: held, .. }) | Piece::Plain(held) = piece {
            held.settle(Some(loss));
        }
    }
}

/// A [`Pipe`] that drains at its drop, for at most its bound, so each way out of the start writes
/// what waits in the queue: a return, an error and an unwind ([`Pipe::drain_at_drop`]).
pub(crate) struct DrainAtDrop {
    pipe: Pipe,
    bound: Duration,
}

impl Drop for DrainAtDrop {
    fn drop(&mut self) {
        let _ = self.pipe.drain(self.bound);
    }
}

/// The writer of one event.
pub(crate) struct Line<'a> {
    pipe: &'a Pipe,
    state: State,
}

enum State {
    /// A line for the thread of the log: the metadata of its event, or none for plain text.
    Queued(Held, Option<Meta>),
    /// On the thread of the log, while it writes the warning of a loss.
    Direct(Vec<u8>),
    /// Refused and counted, so the rest of the event is dropped too.
    Refused,
}

impl Pipe {
    /// Whether this thread is the thread of the log, writing the warning of a loss.
    fn is_direct() -> bool {
        DIRECT.with(|direct| direct.try_borrow().is_ok_and(|buffer| buffer.is_some()))
    }
}

impl<'a> MakeWriter<'a> for Pipe {
    type Writer = Line<'a>;

    /// A writer of plain text: no level, no time and no target.
    fn make_writer(&'a self) -> Self::Writer {
        let state = match Self::is_direct() {
            true => State::Direct(Vec::new()),
            false => State::Queued(Held::new(&self.shared), None),
        };
        Line { pipe: self, state }
    }

    /// A writer of an event: it takes the level and the target of `metadata` and the time of this
    /// moment, so no line is formatted twice.
    fn make_writer_for(&'a self, metadata: &Metadata<'_>) -> Self::Writer {
        let own = LOG_TARGET.with(|own| own.borrow_mut().take());
        if Self::is_direct() {
            return self.make_writer();
        }
        let target = own.as_deref().unwrap_or_else(|| metadata.target());
        let state = match Held::of_event(&self.shared, metadata, target) {
            Ok((held, meta)) => State::Queued(held, Some(meta)),
            Err(_) => State::Refused,
        };
        Line { pipe: self, state }
    }
}

impl Write for Line<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let refused = match &mut self.state {
            State::Queued(held, _) => held.extend(bytes).err(),
            State::Direct(buffer) => {
                buffer.extend_from_slice(bytes);
                None
            }
            State::Refused => None,
        };
        if let Some(loss) = refused
            && let State::Queued(held, _) = std::mem::replace(&mut self.state, State::Refused)
        {
            held.settle(Some(loss));
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Line<'_> {
    fn drop(&mut self) {
        match std::mem::replace(&mut self.state, State::Refused) {
            State::Queued(held, meta) => self.pipe.send(held, meta),
            State::Direct(bytes) => DIRECT.with(|direct| {
                if let Ok(mut direct) = direct.try_borrow_mut()
                    && let Some(buffer) = direct.as_mut()
                {
                    buffer.extend_from_slice(&bytes);
                }
            }),
            State::Refused => {}
        }
    }
}

/// Standard output as the thread of the log writes it, or standard error as the thread of
/// [`super::Errors`] writes it.
pub(super) enum Output {
    /// A descriptor of its own, written with no buffer.
    File(std::fs::File),
    /// The descriptor was closed at the start, so each write goes nowhere, as `Stdout` and
    /// `Stderr` take it.
    Closed,
    /// Where a descriptor of its own is not to be had.
    #[cfg(not(unix))]
    Stdout(io::Stdout),
    /// Where a descriptor of its own is not to be had.
    #[cfg(not(unix))]
    Stderr(io::Stderr),
}

impl Output {
    fn of_stdout() -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::fd::AsFd as _;
            Self::of(io::stdout().as_fd())
        }
        #[cfg(not(unix))]
        Ok(Self::Stdout(io::stdout()))
    }

    pub(super) fn of_stderr() -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::fd::AsFd as _;
            Self::of(io::stderr().as_fd())
        }
        #[cfg(not(unix))]
        Ok(Self::Stderr(io::stderr()))
    }

    #[cfg(unix)]
    fn of(descriptor: std::os::fd::BorrowedFd<'_>) -> io::Result<Self> {
        match descriptor.try_clone_to_owned() {
            Ok(descriptor) => Ok(Self::File(descriptor.into())),
            Err(error) if error.raw_os_error() == Some(rustix::io::Errno::BADF.raw_os_error()) => {
                Ok(Self::Closed)
            }
            Err(error) => Err(error),
        }
    }
}

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::File(file) => file.write(bytes),
            Self::Closed => Ok(bytes.len()),
            #[cfg(not(unix))]
            Self::Stdout(stdout) => stdout.write(bytes),
            #[cfg(not(unix))]
            Self::Stderr(stderr) => stderr.write(bytes),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::File(file) => file.flush(),
            Self::Closed => Ok(()),
            #[cfg(not(unix))]
            Self::Stdout(stdout) => stdout.flush(),
            #[cfg(not(unix))]
            Self::Stderr(stderr) => stderr.flush(),
        }
    }
}

/// The sink of the thread of the log, whether its last write stopped part way, and whether a write
/// failed since the last drain.
struct Out<W> {
    sink: W,
    cut: bool,
    failed: bool,
}

impl<W: Write> Out<W> {
    /// Write `bytes` whole. After a write that stopped part way, a newline goes first, so the cut
    /// line is one broken line and the next one is whole.
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let written = self.cut_ended().and_then(|()| self.whole(bytes));
        self.failed |= written.is_err();
        written
    }

    fn cut_ended(&mut self) -> io::Result<()> {
        if self.cut {
            self.whole(b"\n")?;
            self.cut = false;
        }
        Ok(())
    }

    fn whole(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        let mut started = false;
        while !bytes.is_empty() {
            match self.sink.write(bytes) {
                Ok(0) => {
                    self.cut |= started;
                    return Err(io::ErrorKind::WriteZero.into());
                }
                Ok(written) => {
                    started = true;
                    bytes = bytes.get(written..).unwrap_or_default();
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    self.cut |= started;
                    return Err(error);
                }
            }
        }
        Ok(())
    }
}

/// Write one line, and the warning of a loss where one waits and the queue has room.
fn write_line<W: Write>(shared: &Shared, out: &mut Out<W>, held: Held) {
    shared.pipe.queued.fetch_sub(1, Ordering::Relaxed);
    let failed = out.write(&held.bytes).is_err();
    held.settle(failed.then_some(Loss::WriteFailed));
    if shared.has_pending() && shared.pipe.has_room() {
        report(shared, out);
    }
}

#[cfg(test)]
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The thread of the log: write each piece in the order of the queue, until every handle is gone.
fn write_pieces<W: Write>(receiver: &Receiver<Piece>, shared: &Shared, sink: W) {
    let mut out = Out {
        sink,
        cut: false,
        failed: false,
    };
    while let Ok(piece) = receiver.recv() {
        match piece {
            Piece::Event(event) => {
                #[cfg(test)]
                lock(&shared.seen).push(Seen::Event(event.meta));
                write_line(shared, &mut out, event.line);
            }
            Piece::Plain(held) => {
                #[cfg(test)]
                lock(&shared.seen).push(Seen::Plain);
                write_line(shared, &mut out, held);
            }
            Piece::Barrier(ack) => {
                report(shared, &mut out);
                let flushed = out.sink.flush().is_ok();
                // Both are read, so a failure is said at one drain, the one after it.
                let failed = std::mem::take(&mut out.failed);
                let _ = ack.send(flushed && !failed);
            }
        }
    }
}

/// Write one warning with the lines lost since the last one, on this thread. The warning obeys
/// the level and the targets of the log. The count goes down only by what a written warning
/// names, so a warning that the filter hides or that fails to write leaves it for the next one.
fn report<W: Write>(shared: &Shared, out: &mut Out<W>) {
    let named = [Loss::QueueFull, Loss::TooLarge, Loss::WriteFailed];
    let counts = named.map(|loss| shared.pending[loss.index()].load(Ordering::Relaxed));
    if counts.iter().all(|&count| count == 0) {
        return;
    }
    DIRECT.with(|direct| {
        if let Ok(mut direct) = direct.try_borrow_mut() {
            *direct = Some(Vec::new());
        }
    });
    let warn = || {
        tracing::warn!(
            queue_full = counts[0],
            too_large = counts[1],
            write_failed = counts[2],
            "the log dropped lines, because standard output did not take them"
        );
    };
    // A test runs its subscriber on its own threads, and hands it to the queue.
    #[cfg(test)]
    {
        match shared
            .dispatch
            .get()
            .and_then(tracing::dispatcher::WeakDispatch::upgrade)
        {
            Some(dispatch) => tracing::dispatcher::with_default(&dispatch, warn),
            None => warn(),
        }
    }
    #[cfg(not(test))]
    warn();
    let written = DIRECT
        .with(|direct| {
            direct
                .try_borrow_mut()
                .ok()
                .and_then(|mut direct| direct.take())
        })
        .unwrap_or_default();
    if written.is_empty() || out.write(&written).is_err() {
        return;
    }
    for (loss, count) in named.into_iter().zip(counts) {
        shared.pending[loss.index()].fetch_sub(count, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests;
