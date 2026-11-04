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
//! are the slots of the queue, about 1 MiB.
//!
//! The thread writes a descriptor of its own, with no buffer in front of it, and never
//! `std::io::Stdout`. The buffer of `Stdout` then stays empty, so its flush at the exit of the
//! process has nothing to write and cannot wait on a full standard output.

use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::time::{Duration, Instant};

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
    const fn index(self) -> usize {
        self as usize
    }
}

/// How a drain ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Drained {
    /// The thread wrote every line queued before the drain, and flushed standard output.
    Written,
    /// The thread reached the drain, but since the last drain a line did not reach standard
    /// output, or the flush failed. Each lost line is counted.
    Failed,
    /// The bound passed first.
    TimedOut,
    /// The thread of the log ended.
    WriterGone,
}

/// One piece of the queue.
enum Piece {
    Bytes(Held),
    /// Flush the sink, then answer whether all of it was written.
    Flush(mpsc::Sender<bool>),
}

/// What the producers and the thread of the log share.
pub(super) struct Shared {
    bounds: Bounds,
    /// The bytes reserved now, never past `bounds.bytes`.
    reserved: AtomicUsize,
    /// The lines lost since the start, for each [`Loss`]. Never reset.
    total: [AtomicU64; 4],
    /// The most bytes ever reserved at once.
    #[cfg(test)]
    pub(super) high: AtomicUsize,
    /// The losses of [`Loss::QueueFull`] where the bytes and not the lines were used up.
    #[cfg(test)]
    pub(super) full_bytes: AtomicU64,
}

impl Shared {
    fn new(bounds: Bounds) -> Self {
        Self {
            bounds,
            reserved: AtomicUsize::new(0),
            total: Default::default(),
            #[cfg(test)]
            high: AtomicUsize::new(0),
            #[cfg(test)]
            full_bytes: AtomicU64::new(0),
        }
    }

    /// Count one line lost for `loss`.
    fn lose(&self, loss: Loss) {
        self.total[loss.index()].fetch_add(1, Ordering::Relaxed);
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
}

/// The bytes of one line and their reservation, which goes back when this drops: after a failed
/// send, after the write, and on an unwind of the thread of the log.
struct Held {
    bytes: Vec<u8>,
    /// The bytes reserved for the buffer, which is its whole capacity.
    reserved: usize,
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
            settled: false,
            shared: Arc::clone(shared),
        }
    }

    /// Add `more` to the line. The bytes are reserved before the copy. A buffer that grows can
    /// move, and the old buffer and the new one exist together for the copy, so both are reserved
    /// for that moment.
    fn extend(&mut self, more: &[u8]) -> Result<(), Loss> {
        let need = self.bytes.len().saturating_add(more.len());
        if need > self.bytes.capacity() {
            self.shared.reserve(need, self.reserved)?;
            let old = self.reserved;
            self.reserved += need;
            self.bytes.reserve_exact(need - self.bytes.len());
            // `Vec` gives the capacity that it is asked for. Should it give more, the rest is
            // reserved too, or the line is refused.
            let capacity = self.bytes.capacity();
            if capacity > need {
                self.shared.reserve(capacity - need, self.reserved)?;
                self.reserved += capacity - need;
            }
            self.shared.release(old);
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
        self.shared.release(self.reserved);
        if !self.settled {
            self.shared.lose(Loss::WriterGone);
        }
    }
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
        std::thread::Builder::new()
            .name("log".to_string())
            .spawn(move || write_pieces(&receiver, sink))?;
        Ok(Self { shared, sender })
    }

    #[cfg(test)]
    pub(super) fn shared(&self) -> &Shared {
        &self.shared
    }

    /// A handle that drains this queue for at most `bound` when it drops.
    pub(crate) fn drain_at_drop(&self, bound: Duration) -> DrainAtDrop {
        DrainAtDrop {
            pipe: self.clone(),
            bound,
        }
    }

    /// Wait until the thread of the log wrote every line queued before this call, or until `bound`
    /// passes. One deadline covers the wait for room in the queue and
    /// the wait for the answer. It never joins the thread, so a thread held in a write cannot hold
    /// it longer.
    pub(crate) fn drain(&self, bound: Duration) -> Drained {
        let deadline = Instant::now() + bound;
        let (ack, acked) = mpsc::channel();
        let mut piece = Piece::Flush(ack);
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

    /// Hand the line in `held` to the thread of the log, or count it as lost.
    fn send(&self, held: Held) {
        if held.bytes.is_empty() {
            return held.settle(None);
        }
        let (piece, loss) = match self.sender.try_send(Piece::Bytes(held)) {
            Ok(()) => return,
            Err(TrySendError::Full(piece)) => (piece, Loss::QueueFull),
            Err(TrySendError::Disconnected(piece)) => (piece, Loss::WriterGone),
        };
        if let Piece::Bytes(held) = piece {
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
    Queued(Held),
    /// Refused and counted, so the rest of the event is dropped too.
    Refused,
}

impl<'a> MakeWriter<'a> for Pipe {
    type Writer = Line<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        let state = State::Queued(Held::new(&self.shared));
        Line { pipe: self, state }
    }
}

impl Write for Line<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let refused = match &mut self.state {
            State::Queued(held) => held.extend(bytes).err(),
            State::Refused => None,
        };
        if let Some(loss) = refused
            && let State::Queued(held) = std::mem::replace(&mut self.state, State::Refused)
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
            State::Queued(held) => self.pipe.send(held),
            State::Refused => {}
        }
    }
}

/// Standard output as the thread of the log writes it.
enum Output {
    /// A descriptor of its own, written with no buffer.
    File(std::fs::File),
    /// Standard output was closed at the start, so each line goes nowhere, as `Stdout` takes it.
    Closed,
    /// Where a descriptor of its own is not to be had.
    #[cfg(not(unix))]
    Stdout(io::Stdout),
}

impl Output {
    fn of_stdout() -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::fd::AsFd as _;
            match io::stdout().as_fd().try_clone_to_owned() {
                Ok(descriptor) => Ok(Self::File(descriptor.into())),
                Err(error)
                    if error.raw_os_error() == Some(rustix::io::Errno::BADF.raw_os_error()) =>
                {
                    Ok(Self::Closed)
                }
                Err(error) => Err(error),
            }
        }
        #[cfg(not(unix))]
        Ok(Self::Stdout(io::stdout()))
    }
}

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::File(file) => file.write(bytes),
            Self::Closed => Ok(bytes.len()),
            #[cfg(not(unix))]
            Self::Stdout(stdout) => stdout.write(bytes),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::File(file) => file.flush(),
            Self::Closed => Ok(()),
            #[cfg(not(unix))]
            Self::Stdout(stdout) => stdout.flush(),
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

/// The thread of the log: write each piece in the order of the queue, until every handle is gone.
fn write_pieces<W: Write>(receiver: &Receiver<Piece>, sink: W) {
    let mut out = Out {
        sink,
        cut: false,
        failed: false,
    };
    while let Ok(piece) = receiver.recv() {
        match piece {
            Piece::Bytes(held) => {
                let failed = out.write(&held.bytes).is_err();
                held.settle(failed.then_some(Loss::WriteFailed));
            }
            Piece::Flush(ack) => {
                let flushed = out.sink.flush().is_ok();
                // Both are read, so a failure is said at one drain, the one after it.
                let failed = std::mem::take(&mut out.failed);
                let _ = ack.send(flushed && !failed);
            }
        }
    }
}

#[cfg(test)]
mod tests;
