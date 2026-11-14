//! The way from a log line to standard output: a bounded queue in memory, the pipe, which the
//! thread `log` distributes to a queue of each sink, and the thread `log-out`, which writes its
//! queue to standard output (ADR-326, ADR-339).
//!
//! Each thread that logs formats its line and puts the bytes in the pipe. It never waits: where
//! the pipe is full, the new line is dropped whole and counted. The thread `log` takes each item of
//! the pipe and hands it to the queue of `log-out` with `try_send`, so it never waits either. A
//! reader of standard output that stops reading, such as a log driver in its blocking mode or a
//! paused terminal, then holds the thread `log-out` alone: its queue fills, and its lines are
//! dropped for standard output alone and counted as `stdout_full`. The pipe, the server, its stop
//! and the thread of the signals go on.
//!
//! Each queue has a budget of bytes. The bytes of a line are reserved in the budget of the pipe
//! before they are copied, so the lines in the pipe, the line that `log` hands over and the copies
//! being made stay inside its bound together. `log` moves the bytes into one shared buffer, with
//! no copy, reserves them in the budget of the queue of `log-out`, and only then gives back the
//! reservation of the pipe. So a stalled sink holds the bytes of its own queue, never those of the
//! pipe. A holder frees its buffer, or drops its handle of the shared one, before it gives back
//! the reservation, so a budget never holds less than the buffers that are alive. The buffer in
//! which `tracing-subscriber` formats an event, one for each thread, is outside the bounds, and so
//! are the slots of the queues and the header of the shared buffer of each line, a few dozen
//! bytes. The target of an event, cut to [`TARGET`] bytes, is reserved with its line in the pipe.
//!
//! The thread `log-out` writes a descriptor of its own, with no buffer in front of it, and never
//! `std::io::Stdout`. The buffer of `Stdout` then stays empty, so its flush at the exit of the
//! process has nothing to write and cannot wait on a full standard output.
//!
//! The thread `log` also puts each event into the ring of recent lines, `api::logs::Ring`, which
//! `GET /api/logs` reads. It only tries the lock of the ring. Where a reader holds it, the line waits
//! in the backlog of the ring, and `log` tries again before each item that it takes and at least
//! every [`RETRY`], so the line reaches the ring on a quiet log too. A line past the backlog is lost
//! for the ring alone, as `ring_busy`. The ring counts apart each event that never reached it, which
//! the route gives as `lost` (ADR-339 points 2 and 4).
//!
//! A stop drains the queues through a barrier, which passes each queue after the items before it
//! and which each sink answers once it wrote them. Each queue keeps a few slots for barriers beside
//! its lines, so a queue full of lines still takes one. The stop waits for the answers until one
//! deadline, and never joins a thread (ADR-339 point 3).

use std::cell::RefCell;
use std::io::{self, Write};
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use api::logs;

use super::file::{self, Command, Commands, FileItem, Lined, Wish};
use tracing::{Level, Metadata};
use tracing_subscriber::fmt::MakeWriter;

/// The lines that the pipe holds.
const LINES: usize = 16_384;

/// The bytes that the lines of the pipe, the line being handed over and the copies being made take
/// together.
const BYTES: usize = 8 * 1024 * 1024;

/// The lines that the queue of `log-out` holds.
const OUT_LINES: usize = 16_384;

/// The bytes that the lines of the queue of `log-out` and the line being written take together.
const OUT_BYTES: usize = 8 * 1024 * 1024;

/// The seqs that [`Sent`] keeps at most: the lines of the ring, so the set is never larger than
/// what a replay can read.
const SENT_MOST: usize = logs::Ring::LINES;

/// The lines that the queue of `log-file` holds (`11-console-parity/04-logs-and-stats.md`, the
/// table of the bytes).
const FILE_LINES: usize = 4_096;

/// The bytes that the lines of the queue of `log-file` take together.
const FILE_BYTES: usize = 4 * 1024 * 1024;

/// The barriers that can be alive at once. Each queue keeps this many slots for them, beside its
/// lines, so a queue full of lines still takes a barrier.
const CONTROL: usize = 4;

/// How long a stop gives the queue to reach standard output.
pub(crate) const DRAIN: Duration = Duration::from_secs(2);

/// How long a line waits in the backlog of the ring at most, on a quiet log, before the thread
/// `log` tries the ring again (review LG-A-007).
const RETRY: Duration = Duration::from_millis(100);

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
    /// The pipe had no room: its lines or its bytes were used up, because the thread `log` did not
    /// take them as fast as they came.
    QueueFull,
    /// The line alone needs more than the bytes of the pipe, the moment that its buffer grows
    /// included.
    TooLarge,
    /// Standard output refused the write, or took part of it.
    WriteFailed,
    /// The thread `log` or the thread `log-out` ended, after a panic: the lines that it held,
    /// those in its queue then, and those sent after. The lines that waited in the backlog of the
    /// ring when `log` ended count here too, for the ring.
    WriterGone,
    /// The queue of `log-out` had no room, its lines or its bytes, because standard output took
    /// the lines slower than the log made them.
    StdoutFull,
    /// A read of the ring held its lock, and the backlog of the ring had no room, so the line is
    /// lost for the ring alone. Standard output still gets it, so no warning there names it.
    RingBusy,
    /// The log file took no line: a stop of its cap, of the floor of free room or of unknown
    /// sizes, or a line larger than the room above the floor (task 10, decision 540). The file
    /// alone loses it.
    FileFull,
    /// A write to the log file failed, or the file of the day was refused (decision 546).
    FileWriteFailed,
    /// The queue of `log-file` had no room, its lines or its bytes, so the line is lost for the
    /// file alone (decisions 531 and 546).
    FileQueueFull,
}

/// The number of reasons of a loss.
const LOSSES: usize = Loss::ALL.len();

impl Loss {
    const ALL: [Self; 9] = [
        Self::QueueFull,
        Self::TooLarge,
        Self::WriteFailed,
        Self::WriterGone,
        Self::StdoutFull,
        Self::RingBusy,
        Self::FileFull,
        Self::FileWriteFailed,
        Self::FileQueueFull,
    ];

    /// The word of the label `reason`.
    const fn word(self) -> &'static str {
        match self {
            Self::QueueFull => "queue_full",
            Self::TooLarge => "too_large",
            Self::WriteFailed => "write_failed",
            Self::WriterGone => "writer_gone",
            Self::StdoutFull => "stdout_full",
            Self::RingBusy => "ring_busy",
            Self::FileFull => "file_full",
            Self::FileWriteFailed => "file_write_failed",
            Self::FileQueueFull => "file_queue_full",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// How a drain ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Drained {
    /// Each sink that answered wrote every line queued before the drain that reached its queue,
    /// and the warning of a loss, and flushed. The sink now is the thread `log-out` alone.
    Written,
    /// A sink reached the drain, but since the last drain a line or the warning did not reach it,
    /// or the flush failed. Each lost line is counted.
    Failed,
    /// The deadline passed before each answer came, or before a slot for the barrier was free.
    TimedOut,
    /// No sink answered, because the thread `log` or each sink ended.
    WriterGone,
}

/// The longest target of an event that the queue keeps, in bytes. A longer one is cut at a
/// character boundary, because the `log` crate lets a library name any target. The target of a
/// record of the `log` crate is its own, which the form hands over through [`with_event`].
const TARGET: usize = 128;

/// One item of the pipe, of one of three kinds (ADR-339 point 1).
enum Piece {
    /// A line of the log, with the metadata of its event.
    Event(Event),
    /// Text that is no line of the log: the setup token. It has no level, no time and no target.
    /// It goes to standard output alone.
    Plain(Held),
    /// Pass to each sink after the items before it. The sink writes the warning of a loss,
    /// flushes, then answers whether all of it was written.
    Barrier(Barrier),
    /// Read the state of the log file that the latest revision wants, in [`Shared::wanted`]. At
    /// most one waits in the pipe, in a slot of its own (task 11, review LF11-P-003).
    #[cfg_attr(not(test), allow(dead_code))]
    Wake,
}

/// One item of the queue of a sink.
enum SinkItem {
    /// The bytes of a line, or of the setup token.
    Line(Share),
    /// The barrier of a drain, as in [`Piece::Barrier`].
    Barrier(Barrier),
}

/// The barrier of one drain: where each sink answers, and the control slot that it holds in each
/// queue that it passes. A sink answers, then lets go of it. A thread that ends in a panic lets go
/// of it with no answer, so the drain hears that each holder is gone and does not wait for it.
pub(super) struct Barrier {
    /// Held for its drop alone, which gives the slot back once each copy dropped. Declared before
    /// `answer`, so the slot is back before the drain sees the end of the channel of answers
    /// (review LS-A-002).
    _slot: Arc<Slot>,
    answer: mpsc::Sender<bool>,
}

impl Barrier {
    /// Say whether every line before the barrier was written, and let go of it.
    pub(super) fn answer(self, written: bool) {
        let _ = self.answer.send(written);
    }

    /// A copy for one more sink. The drain waits for the answer of each copy, and the slot goes
    /// back when the last copy drops (task 11).
    fn copy(&self) -> Self {
        Self {
            _slot: Arc::clone(&self._slot),
            answer: self.answer.clone(),
        }
    }
}

/// One of the [`CONTROL`] slots, which goes back when the barrier that holds it drops.
struct Slot(Arc<Shared>);

impl Slot {
    /// Take a free slot, where one is free.
    fn claim(shared: &Arc<Shared>) -> Option<Self> {
        shared
            .control
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |taken| {
                (taken < CONTROL).then_some(taken + 1)
            })
            .ok()
            .map(|_| Self(Arc::clone(shared)))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        #[cfg(test)]
        if self.0.slow_slot.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(100));
        }
        self.0.control.fetch_sub(1, Ordering::SeqCst);
    }
}

/// What the latest revision wants of the log file (task 11). A later revision takes the place of
/// an earlier one, and the distributor applies the newest that it reads (review LF11-P-003).
pub(super) struct Wanted {
    pub(super) revision: u64,
    pub(super) file: Want,
}

/// The log file, on or off.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) enum Want {
    Off,
    On {
        link: FileLink,
        limits: file::Limits,
    },
}

/// The way from the distributor to the worker of the file: its queue, and the cell of its
/// commands.
#[derive(Clone)]
pub(super) struct FileLink {
    sender: SyncSender<FileItem>,
    commands: Arc<Commands>,
}

impl FileLink {
    /// Put `wish` of `revision` in the cell of the worker, and an item that reads it into its
    /// queue, after the lines before it, where none waits. The queue keeps a slot for that item.
    fn command(&self, revision: u64, wish: Wish) {
        if self.commands.want(Command { revision, wish })
            && self
                .sender
                .try_send(FileItem::Command(Arc::clone(&self.commands)))
                .is_err()
        {
            self.commands.unqueue();
        }
    }
}

/// Start the worker of the log file, with the queue of `log-file`: its lines, the slots of the
/// barriers, and one slot for a command. The budget of its bytes is in the pipe.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn start_file(
    state_root: std::path::PathBuf,
    limits: file::Limits,
) -> io::Result<(FileLink, file::FileWorker)> {
    // The lines, the barriers, one command and one replay.
    let (sender, receiver) = mpsc::sync_channel(FILE_LINES + CONTROL + 2);
    let worker = file::spawn_file(state_root, receiver, file::Today::system(), limits)?;
    Ok((
        FileLink {
            sender,
            commands: Arc::default(),
        },
        worker,
    ))
}

/// What the distributor holds of the log file.
enum FileSide {
    /// No worker yet.
    Absent,
    /// A worker that takes no new line. It still gets the barriers, so a drain waits for the lines
    /// before the Off (review LF11-P-005). `from` is the first seq that the file did not get, which
    /// the replay of a later On starts at, so no line is in the file twice (review LF11-P-001).
    /// `sent` keeps the seq of each live line that a pending time already handed to the worker,
    /// so a later replay leaves each of them out (decision 550, reviews LF11-001 and LF11-C-001).
    Off {
        link: FileLink,
        from: Option<logs::Seq>,
        sent: Sent,
    },
    /// The file turned on, and the replay of the ring waits for its lock. The lines of the ring
    /// from `from` and below `before` are the replay. Each later event and barrier waits in `held`,
    /// inside the budget of the queue, and goes to the worker after the replay, so the file never
    /// depends on the ring for its live lines (review LF11-P-004).
    Pending {
        link: FileLink,
        from: Option<logs::Seq>,
        before: logs::Seq,
        /// The seq of each live line that an earlier pending time already handed to the worker,
        /// from a Pending that an Off cut short (decision 550). The replay leaves each of them
        /// out, so none is written twice (review LF11-C-001).
        sent: Sent,
        /// The lines and barriers of this pending time, with the ring seq of each line where it
        /// got one. A barrier and a line that the ring never took have none, so they add nothing
        /// to `sent` (review LF11-C-001).
        held: std::collections::VecDeque<(FileItem, Option<logs::Seq>)>,
    },
    /// Each event goes to the queue of the worker too.
    On(FileLink),
}

/// The seqs of the live lines that the file already got while a replay was unfinished. A later
/// replay leaves each of them out, so no line is in the file twice (reviews LF11-C-001 and
/// LF11-C-002).
///
/// It is bounded at [`SENT_MOST`] seqs, which is the lines of the ring. Past that bound the lowest
/// seqs go first: they are the oldest, which the ring itself has almost surely pushed out, so a
/// replay cannot reach them anyway. Where it still holds one, that line goes into the file twice.
/// The "As built" of the feature file says so.
#[derive(Debug, Default)]
pub(super) struct Sent(std::collections::BTreeSet<u64>);

impl Sent {
    /// Record the seq of a line that the file got.
    fn add(&mut self, seq: logs::Seq) {
        self.0.insert(seq.value());
        while self.0.len() > SENT_MOST {
            let Some(&lowest) = self.0.iter().next() else {
                break;
            };
            self.0.remove(&lowest);
        }
    }

    /// Forget each seq below `from`: a replay starts at `from`, so a lower one can never be
    /// written again.
    fn forget_below(&mut self, from: Option<logs::Seq>) {
        if let Some(from) = from {
            self.0 = self.0.split_off(&from.value());
        }
    }

    fn seqs(&self) -> &std::collections::BTreeSet<u64> {
        &self.0
    }
}

/// Where the distributor hands a line of the file.
enum Target<'a> {
    None,
    Send(&'a FileLink),
    Hold(&'a mut std::collections::VecDeque<(FileItem, Option<logs::Seq>)>),
}

/// The log file as the distributor applies it, with the revision that it last applied.
struct FileState {
    side: FileSide,
    applied: u64,
}

impl FileState {
    /// Read the wanted state, and apply it where its revision is newer.
    fn wake(&mut self, shared: &Arc<Shared>, ring: &mut RingSink) {
        // The flag goes first, so a revision written after this read sends a wake of its own.
        shared.wake_queued.store(false, Ordering::SeqCst);
        let Some(wanted) = shared.wanted.load_full() else {
            return;
        };
        if wanted.revision <= self.applied {
            return;
        }
        self.applied = wanted.revision;
        let next = ring.writer().map(|writer| writer.next_seq());
        let side = std::mem::replace(&mut self.side, FileSide::Absent);
        self.side = match (&wanted.file, side) {
            (Want::On { link, limits }, side) => {
                link.command(wanted.revision, Wish::Open(*limits));
                let link = link.clone();
                match (side, next) {
                    (side @ (FileSide::Pending { .. } | FileSide::On(_)), _) => side,
                    (FileSide::Absent, Some(before)) => FileSide::Pending {
                        link,
                        from: None,
                        before,
                        sent: Sent::default(),
                        held: std::collections::VecDeque::new(),
                    },
                    (FileSide::Off { from, mut sent, .. }, Some(before)) => {
                        // A replay starts at `from`, so a seq below it can never come again.
                        sent.forget_below(from);
                        FileSide::Pending {
                            link,
                            from,
                            before,
                            sent,
                            held: std::collections::VecDeque::new(),
                        }
                    }
                    // A ring that is gone has nothing to replay.
                    (FileSide::Absent | FileSide::Off { .. }, None) => FileSide::On(link),
                }
            }
            (Want::Off, FileSide::On(link)) => {
                link.command(wanted.revision, Wish::Closed { kept: None });
                FileSide::Off {
                    link,
                    from: next,
                    sent: Sent::default(),
                }
            }
            (Want::Off, pending @ FileSide::Pending { .. }) => {
                // The replay gets one more try. Where the ring is still held, the lines held for
                // the file still go, and the unfinished replay range is kept, so a later On
                // replays it with the lines of the time off (decision 550, review LF11-001).
                self.side = pending;
                self.flush(shared, ring);
                let side = std::mem::replace(&mut self.side, FileSide::Absent);
                let (link, keep_from, keep_sent) = match side {
                    FileSide::Pending {
                        link,
                        held,
                        from,
                        mut sent,
                        ..
                    } => {
                        // Each live line of this pending time that the ring gave a seq reaches the
                        // worker now, so a later replay leaves exactly those seqs out. A barrier,
                        // and a line that the ring never took, has none and adds nothing (review
                        // LF11-C-001). Every seq stays until a replay covers it or the set reaches
                        // its bound (review LF11-C-002).
                        for seq in held.iter().filter_map(|(_, seq)| *seq) {
                            sent.add(seq);
                        }
                        send_held(&link, held);
                        (link, from, sent)
                    }
                    FileSide::On(link) => (link, next, Sent::default()),
                    FileSide::Off { link, from, sent } => (link, from, sent),
                    FileSide::Absent => return,
                };
                link.command(wanted.revision, Wish::Closed { kept: None });
                FileSide::Off {
                    link,
                    from: keep_from,
                    sent: keep_sent,
                }
            }
            (Want::Off, side @ (FileSide::Off { .. } | FileSide::Absent)) => side,
        };
        self.flush(shared, ring);
    }

    /// Whether the replay waits for the lock of the ring.
    const fn pending(&self) -> bool {
        matches!(self.side, FileSide::Pending { .. })
    }

    /// Where the replay waits, try it: where the lock of the ring is free, send the replay, then
    /// the lines and barriers that waited for it, in order, and turn on (review LF11-P-006).
    fn flush(&mut self, shared: &Arc<Shared>, ring: &mut RingSink) {
        let FileSide::Pending {
            from, before, sent, ..
        } = &self.side
        else {
            return;
        };
        let room = logs::Room {
            lines: shared
                .file
                .bounds
                .lines
                .saturating_sub(shared.file.queued.load(Ordering::SeqCst)),
            bytes: shared
                .file
                .bounds
                .bytes
                .saturating_sub(shared.file.reserved.load(Ordering::Acquire)),
        };
        let replay = match ring.writer() {
            Some(writer) => match writer.replay_without(*from, *before, sent.seqs(), room) {
                Some(replay) => replay,
                None => return,
            },
            None => logs::Replay {
                lines: Vec::new(),
                unavailable: 0,
                excluded: 0,
            },
        };
        let FileSide::Pending {
            link, from, held, ..
        } = std::mem::replace(&mut self.side, FileSide::Absent)
        else {
            return;
        };
        let _ = from;
        if let Some(replayed) = replayed_of(shared, replay, from.is_some())
            && let Err(TrySendError::Full(FileItem::Replay(replayed))) =
                link.sender.try_send(FileItem::Replay(replayed))
        {
            // The replay holds a line of the count of the queue at least, so a slot of the channel
            // is free for it. Were it not, each line is lost for the file, counted once.
            for line in replayed.lines {
                line.settle(Some(Loss::FileQueueFull));
            }
        }
        send_held(&link, held);
        self.side = FileSide::On(link);
    }

    /// Where a line of the file goes now.
    fn target(&mut self) -> Target<'_> {
        match &mut self.side {
            FileSide::On(link) => Target::Send(link),
            FileSide::Pending { held, .. } => Target::Hold(held),
            FileSide::Off { .. } | FileSide::Absent => Target::None,
        }
    }

    /// Pass a copy of `barrier` to the file: to a worker that is on or off, after the lines before
    /// it, or into the lines held for the replay (review LF11-P-005).
    fn barrier(&mut self, barrier: &Barrier, #[cfg(test)] shared: &Shared) {
        let copy = FileItem::Barrier(file::Answer::Barrier(barrier.copy()));
        match &mut self.side {
            FileSide::On(link) | FileSide::Off { link, .. } => {
                let _ = link.sender.try_send(copy);
            }
            FileSide::Pending { held, .. } => {
                // A barrier has no seq, so it adds nothing to `sent` (review LF11-C-001).
                held.push_back((copy, None));
                #[cfg(test)]
                shared.pending_held.fetch_add(1, Ordering::Relaxed);
            }
            FileSide::Absent => {}
        }
    }
}

/// The lines of `replay` with their claims in the budget of the queue of `log-file`. The room was
/// read before, and only the worker changes the budget meanwhile, by giving bytes back, so each
/// claim fits. One that does not is lost for the file, as is each line that the room left out.
///
/// The replay takes one slot of the channel, so it holds one line of the count of the queue at
/// least: its first line, or, with no line, a count of its own for the summary. A replay with no
/// line and nothing missing is not sent. So each item of the channel that is no control item holds
/// a line of the count, and the channel never fills.
fn replayed_of(
    shared: &Arc<Shared>,
    replay: logs::Replay,
    since_off: bool,
) -> Option<file::Replayed> {
    let mut excluded = replay.excluded;
    let mut lines = Vec::with_capacity(replay.lines.len());
    for entry in replay.lines {
        let cost = entry.cost();
        match Permit::admit(shared, Side::File) {
            Some(permit) if shared.file.reserve(cost, 0).is_ok() => lines.push(ReplayLine {
                entry,
                claim: Claim {
                    side: Side::File,
                    bytes: cost,
                    settled: false,
                    shared: Arc::clone(shared),
                },
                permit: Some(permit),
            }),
            _ => excluded += 1,
        }
    }
    for _ in 0..excluded {
        shared.lose(Loss::FileQueueFull);
    }
    let summary = match (lines.is_empty(), replay.unavailable + excluded) {
        (false, _) => None,
        (true, 0) => return None,
        (true, _) => Some(Permit::admit(shared, Side::File)?),
    };
    Some(file::Replayed {
        lines,
        unavailable: replay.unavailable,
        excluded,
        since_off,
        _summary: summary,
    })
}

/// Send the lines and barriers that waited for the replay, in order. Each line is already in the
/// budget of the queue, so a send fails only where the worker is gone.
fn send_held(link: &FileLink, held: std::collections::VecDeque<(FileItem, Option<logs::Seq>)>) {
    for (item, _) in held {
        match link.sender.try_send(item) {
            Ok(()) => {}
            Err(TrySendError::Full(FileItem::Line(Lined::Shared(share)))) => {
                share.settle(Some(Loss::FileQueueFull));
            }
            Err(TrySendError::Disconnected(FileItem::Line(Lined::Shared(share)))) => {
                share.settle(Some(Loss::WriterGone));
            }
            Err(_) => {}
        }
    }
}

/// A line of the ring in a replay to the file, and its claim in the budget of the queue of
/// `log-file`. The handle of the entry drops before the claim gives back its bytes.
pub(super) struct ReplayLine {
    entry: Arc<logs::Entry>,
    claim: Claim,
    permit: Option<Permit>,
}

impl ReplayLine {
    pub(super) fn line(&self) -> &[u8] {
        self.entry.line()
    }

    pub(super) fn received(&mut self) {
        drop(self.permit.take());
    }

    pub(super) fn settle(self, loss: Option<Loss>) {
        let Self {
            entry,
            claim,
            permit,
        } = self;
        drop(permit);
        drop(entry);
        claim.settle(loss);
    }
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
    meta: Meta,
    line: Held,
}

/// What the thread `log` took from the pipe, for a test to read.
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
    /// The lines in the queue now, and those on their way into it, never past `bounds.lines`. This
    /// count and not the size of the channel bounds the lines, so the slots of the barriers stay
    /// free for them.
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

    /// Count one more line in the queue, where it has a line free, before the line is sent. Its
    /// channel has [`CONTROL`] slots more than lines, which no line can take.
    fn admit(&self) -> bool {
        // `SeqCst`, as the channel moves its ends, so a line counted out here after its receipt
        // is a slot that a later send sees free.
        self.queued
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |queued| {
                (queued < self.bounds.lines).then_some(queued + 1)
            })
            .is_ok()
    }

    /// Count one line out of the queue, as its [`Permit`] drops.
    fn leave(&self) {
        self.queued.fetch_sub(1, Ordering::SeqCst);
    }

    /// The capacity of the channel of this queue: its lines and the slots of the barriers.
    const fn capacity(&self) -> usize {
        self.bounds.lines + CONTROL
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

/// One of the three queues: the pipe, the queue of `log-out`, or the queue of `log-file`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Side {
    Pipe,
    Out,
    File,
}

/// One line counted in the bound of the lines of a queue. The count goes back once, when this
/// drops: at the receipt of the line, after a failed send, or where the channel throws its items
/// away because the thread that read it ended in a panic. So a queue whose reader is gone holds no
/// count, and a later line is lost as `writer_gone` (review LS-C-001).
pub(super) struct Permit {
    side: Side,
    shared: Arc<Shared>,
}

impl Permit {
    /// Count one more line in the queue `side`, where it has a line free.
    fn admit(shared: &Arc<Shared>, side: Side) -> Option<Self> {
        shared.budget(side).admit().then(|| Self {
            side,
            shared: Arc::clone(shared),
        })
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.shared.budget(self.side).leave();
    }
}

/// A test holds the disposal of one line here, right after its bytes went back, to look at what
/// is alive then.
#[cfg(test)]
#[derive(Default)]
pub(super) struct Pause {
    /// The release to hold, by its budget and its bytes, and whether one is held now.
    state: Mutex<(Option<(Side, usize)>, bool)>,
    turned: std::sync::Condvar,
}

#[cfg(test)]
impl Pause {
    /// Hold the next release of `bytes` in the budget `side`.
    pub(super) fn arm(&self, side: Side, bytes: usize) {
        lock(&self.state).0 = Some((side, bytes));
    }

    /// Wait, for 10 seconds at most, until a release is held, and say whether one is.
    pub(super) fn held(&self) -> bool {
        let state = lock(&self.state);
        let (state, _) = self
            .turned
            .wait_timeout_while(state, Duration::from_secs(10), |state| !state.1)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.1
    }

    /// Let the held release go on.
    pub(super) fn resume(&self) {
        lock(&self.state).1 = false;
        self.turned.notify_all();
    }

    /// Where armed for this release, hold it until the test resumes it, for 10 seconds at most.
    fn hold(&self, side: Side, bytes: usize) {
        let mut state = lock(&self.state);
        if state.0 != Some((side, bytes)) {
            return;
        }
        *state = (None, true);
        self.turned.notify_all();
        let _ = self
            .turned
            .wait_timeout_while(state, Duration::from_secs(10), |state| state.1);
    }
}

/// What the producers, the thread `log` and the thread `log-out` share.
pub(super) struct Shared {
    /// The budget of the pipe.
    pub(super) pipe: Budget,
    /// The budget of the queue of `log-out`.
    pub(super) out: Budget,
    /// The budget of the queue of `log-file`.
    pub(super) file: Budget,
    /// The state of the log file that the latest revision wants, which the distributor reads at a
    /// [`Piece::Wake`]. A later revision takes the place of an earlier one (review LF11-P-003).
    wanted: arc_swap::ArcSwapOption<Wanted>,
    /// Whether a [`Piece::Wake`] waits in the pipe, so at most one does.
    wake_queued: std::sync::atomic::AtomicBool,
    /// The lines lost since the last warning that was written, for each [`Loss`].
    pending: [AtomicU64; LOSSES],
    /// The lines lost since the start, for each [`Loss`]. Never reset.
    total: [AtomicU64; LOSSES],
    /// The barriers alive now, never past [`CONTROL`].
    control: AtomicUsize,
    /// Where an event that never reached the ring is counted, for the field `lost` of the route.
    ring_lost: logs::Lost,
    /// How long a line waits in the backlog of the ring at most, in milliseconds, which a test
    /// sets.
    #[cfg(test)]
    pub(super) retry_ms: AtomicU64,
    /// The times that the thread `log` tried the ring because the wait for an item ended.
    #[cfg(test)]
    pub(super) retried: AtomicUsize,
    /// The subscriber of a test, which runs no global one.
    #[cfg(test)]
    pub(super) dispatch: std::sync::OnceLock<tracing::dispatcher::WeakDispatch>,
    /// The items that the thread `log` took, in order.
    #[cfg(test)]
    pub(super) seen: Mutex<Vec<Seen>>,
    /// The barriers that the pipe took.
    #[cfg(test)]
    pub(super) entered: AtomicUsize,
    /// The barriers that the thread `log` put into the queue of `log-out`.
    #[cfg(test)]
    pub(super) passed: AtomicUsize,
    /// Whether the thread `log` panics at the next item that it takes.
    #[cfg(test)]
    pub(super) crash: std::sync::atomic::AtomicBool,
    /// Whether a slot waits 100 ms before it goes back.
    #[cfg(test)]
    pub(super) slow_slot: std::sync::atomic::AtomicBool,
    /// Each line that the thread `log` handed on, and the bytes of its buffer, to count the
    /// buffers that are alive.
    #[cfg(test)]
    lines: Mutex<Vec<(std::sync::Weak<Vec<u8>>, usize)>>,
    /// The moments of a hand-over at which the line was not inside the two budgets together.
    #[cfg(test)]
    pub(super) uncovered: AtomicU64,
    /// Items that the distributor pushed to Pending.held so far: the live lines and the barriers
    /// of the time between On and the end of the replay (reviews LF11-001 and LF11-005).
    #[cfg(test)]
    pub(super) pending_held: AtomicUsize,
    /// Where a test holds the disposal of a line.
    #[cfg(test)]
    pub(super) pause: Pause,
}

impl Shared {
    fn new(pipe: Bounds, out: Bounds, file: Bounds, ring_lost: logs::Lost) -> Self {
        Self {
            pipe: Budget::new(pipe),
            out: Budget::new(out),
            file: Budget::new(file),
            wanted: arc_swap::ArcSwapOption::empty(),
            wake_queued: std::sync::atomic::AtomicBool::new(false),
            pending: Default::default(),
            total: Default::default(),
            control: AtomicUsize::new(0),
            ring_lost,
            #[cfg(test)]
            retry_ms: AtomicU64::new(u64::try_from(RETRY.as_millis()).unwrap_or(u64::MAX)),
            #[cfg(test)]
            retried: AtomicUsize::new(0),
            #[cfg(test)]
            dispatch: std::sync::OnceLock::new(),
            #[cfg(test)]
            seen: Mutex::new(Vec::new()),
            #[cfg(test)]
            entered: AtomicUsize::new(0),
            #[cfg(test)]
            passed: AtomicUsize::new(0),
            #[cfg(test)]
            crash: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            slow_slot: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            lines: Mutex::new(Vec::new()),
            #[cfg(test)]
            uncovered: AtomicU64::new(0),
            #[cfg(test)]
            pending_held: AtomicUsize::new(0),
            #[cfg(test)]
            pause: Pause::default(),
        }
    }

    const fn budget(&self, side: Side) -> &Budget {
        match side {
            Side::Pipe => &self.pipe,
            Side::Out => &self.out,
            Side::File => &self.file,
        }
    }

    /// Keep a handle of `line`, of `bytes`, that does not keep it alive.
    #[cfg(test)]
    fn track(&self, line: &Arc<Vec<u8>>, bytes: usize) {
        lock(&self.lines).push((Arc::downgrade(line), bytes));
    }

    /// The bytes of the buffers of the lines that are alive now.
    #[cfg(test)]
    pub(super) fn live(&self) -> usize {
        lock(&self.lines)
            .iter()
            .filter(|(line, _)| line.strong_count() > 0)
            .map(|&(_, bytes)| bytes)
            .sum()
    }

    /// Count a moment of a hand-over at which the two budgets hold less than the `bytes` of the
    /// line.
    #[cfg(test)]
    fn cover(&self, bytes: usize) {
        // The pipe is read first: a line moves from the pipe to the queue of `log-out`.
        let held = self.pipe.reserved() + self.out.reserved();
        if held < bytes {
            self.uncovered.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Count one line lost for `loss`.
    fn lose(&self, loss: Loss) {
        self.total[loss.index()].fetch_add(1, Ordering::Relaxed);
        // No thread is left to write the warning of a gone writer, and a line lost for the ring
        // reached standard output, where the warning goes (decision 459). A line lost for the file
        // reached standard output too, and the file has warnings of its own (task 11).
        if !matches!(
            loss,
            Loss::WriterGone
                | Loss::RingBusy
                | Loss::FileFull
                | Loss::FileWriteFailed
                | Loss::FileQueueFull
        ) {
            self.pending[loss.index()].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The bytes reserved now, in the pipe and in the queue of `log-out` together.
    #[cfg(test)]
    pub(super) fn reserved(&self) -> usize {
        self.pipe.reserved() + self.out.reserved()
    }

    fn has_pending(&self) -> bool {
        self.pending
            .iter()
            .any(|count| count.load(Ordering::Relaxed) > 0)
    }
}

/// The bytes of one line in the pipe and their reservation, which goes back when this drops: after
/// a failed send, after the hand-over to the sinks, and on an unwind of the thread `log`.
struct Held {
    bytes: Vec<u8>,
    /// The bytes reserved for the buffer, which is its whole capacity.
    reserved: usize,
    /// The bytes reserved for the target of the event, which stay until this drops.
    target: usize,
    /// Whether the line was handed over or counted as lost. A line that drops unsettled was in the
    /// pipe when the thread `log` ended in a panic.
    settled: bool,
    /// Whether the line is an event that the ring was not offered yet. A loss of such a line also
    /// counts in the `lost` of the ring.
    ring: bool,
    /// The count of the line in the pipe, from its send until its receipt.
    permit: Option<Permit>,
    shared: Arc<Shared>,
}

impl Held {
    fn new(shared: &Arc<Shared>) -> Self {
        Self {
            bytes: Vec::new(),
            reserved: 0,
            target: 0,
            settled: false,
            ring: false,
            permit: None,
            shared: Arc::clone(shared),
        }
    }

    /// A line of an event of `metadata`: its target is reserved first, so the metadata is inside
    /// the bound with the bytes. A refusal is counted here, and no line is made.
    fn of_event(
        shared: &Arc<Shared>,
        metadata: &Metadata<'_>,
        target: &str,
        ring: bool,
    ) -> Result<(Self, Meta), Loss> {
        let mut end = target.len().min(TARGET);
        while !target.is_char_boundary(end) {
            end -= 1;
        }
        let target = target.get(..end).unwrap_or_default();
        shared.pipe.reserve(target.len(), 0).inspect_err(|&loss| {
            shared.lose(loss);
            if ring {
                shared.ring_lost.count();
            }
        })?;
        let mut held = Self::new(shared);
        held.target = target.len();
        // An event that the ring does not take is no line of the ring, and its loss is not one.
        held.ring = ring;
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

    /// The line was handed over, or is lost for `loss`, and is counted once.
    fn settle(mut self, loss: Option<Loss>) {
        if let Some(loss) = loss {
            self.shared.lose(loss);
            if self.ring {
                self.shared.ring_lost.count();
            }
        }
        self.settled = true;
    }
}

impl Drop for Held {
    /// The buffer goes first and the count of a loss next, so the budget never holds less than
    /// the buffers that are alive, and a reader that sees the bytes back sees the count too.
    fn drop(&mut self) {
        drop(std::mem::take(&mut self.bytes));
        if !self.settled {
            self.shared.lose(Loss::WriterGone);
            if self.ring {
                self.shared.ring_lost.count();
            }
        }
        self.shared.pipe.release(self.reserved + self.target);
        #[cfg(test)]
        self.shared
            .pause
            .hold(Side::Pipe, self.reserved + self.target);
    }
}

/// A line in the queue of `log-out` or of `log-file`, and its reservation in the budget of that
/// queue. The bytes are shared, so each sink holds the same line with no copy. The handle of the
/// line is declared first, so it drops before the claim gives back its bytes.
pub(super) struct Share {
    line: Arc<Vec<u8>>,
    claim: Claim,
    /// The count of the line in the queue of `log-out`, until its receipt.
    permit: Option<Permit>,
}

impl Share {
    /// The bytes of the line.
    pub(super) fn line(&self) -> &[u8] {
        &self.line
    }

    /// The line leaves the count of its queue at its receipt, before its write.
    pub(super) fn received(&mut self) {
        drop(self.permit.take());
    }

    /// The line is written, or lost for `loss`: it leaves the count of the queue, its handle
    /// drops, then it is counted once and its bytes go back.
    pub(super) fn settle(self, loss: Option<Loss>) {
        let Self {
            line,
            claim,
            permit,
        } = self;
        drop(permit);
        drop(line);
        claim.settle(loss);
    }
}

/// The bytes that a line holds in the budget of its queue, which go back when this drops: after
/// the write, after a refused send, and on an unwind of the thread of the sink.
struct Claim {
    side: Side,
    bytes: usize,
    /// Whether the line was written or counted as lost. A line that drops unsettled was in the
    /// queue or in a write when `log-out` ended in a panic.
    settled: bool,
    shared: Arc<Shared>,
}

impl Claim {
    fn settle(mut self, loss: Option<Loss>) {
        if let Some(loss) = loss {
            self.shared.lose(loss);
        }
        self.settled = true;
    }
}

impl Drop for Claim {
    /// The count of a loss comes before the bytes go back.
    fn drop(&mut self) {
        if !self.settled {
            self.shared.lose(Loss::WriterGone);
        }
        self.shared.budget(self.side).release(self.bytes);
        #[cfg(test)]
        self.shared.pause.hold(self.side, self.bytes);
    }
}

thread_local! {
    /// The target that a record of the `log` crate names, for the writer of the event being
    /// formatted on this thread. The event of the bridge has the target `log`.
    static LOG_TARGET: RefCell<Option<String>> = const { RefCell::new(None) };

    /// Whether the ring takes the event being formatted on this thread, as the layer of the forms
    /// decided (task 8s, kind K7). `None` outside that layer: the ring then refuses the event, and
    /// a test of the pipe alone writes into it (review LS4-A-003).
    static RING_TAKES: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };

    /// On the thread `log-out`, while it writes the warning of a loss: the bytes of that warning.
    /// A line made there goes here rather than into the queue, so the warning needs no room in it.
    static DIRECT: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

/// Run `format` with `target` as the target of the event that it writes, and `ring` as whether the
/// ring takes it, and put back after the marks that were there, whether or not a writer asked for
/// them, and on a panic too. An event logged while the fields of another are formatted, such as
/// in a `Debug` of a field, sets its own marks and leaves those of the outer event as they were
/// (review LS4-A-003).
pub(super) fn with_event<T>(target: Option<String>, ring: bool, format: impl FnOnce() -> T) -> T {
    let _outer = Marks::set(target, ring);
    format()
}

/// The marks of the event that a [`with_event`] around this one set, put back when this one ends.
struct Marks {
    target: Option<String>,
    ring: Option<bool>,
}

impl Marks {
    /// Set the marks of an event, and keep those that were there.
    fn set(target: Option<String>, ring: bool) -> Self {
        Self {
            target: LOG_TARGET.with(|own| own.replace(target)),
            ring: RING_TAKES.with(|takes| takes.replace(Some(ring))),
        }
    }
}

impl Drop for Marks {
    fn drop(&mut self) {
        let target = self.target.take();
        LOG_TARGET.with(|own| *own.borrow_mut() = target);
        RING_TAKES.with(|takes| takes.set(self.ring));
    }
}

/// The pipe of the log, which both forms of the log write to. A clone is another handle to the
/// same pipe.
#[derive(Clone)]
pub(crate) struct Pipe {
    shared: Arc<Shared>,
    sender: SyncSender<Piece>,
    /// The end of the ring of recent lines that the route reads.
    logs: logs::Reader,
}

impl Pipe {
    /// Start the thread `log`, which distributes the pipe, and the thread `log-out`, which writes
    /// standard output. Where either cannot start, the start of the server fails, because a log
    /// that writes on the thread of each line is what this replaces.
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
            Bounds {
                lines: OUT_LINES,
                bytes: OUT_BYTES,
            },
            Output::of_stdout()?,
        )
    }

    pub(super) fn with_bounds<W: Write + Send + 'static>(
        pipe: Bounds,
        out: Bounds,
        sink: W,
    ) -> io::Result<Self> {
        let (this, receiver, ring) = Self::unstarted(pipe, out);
        this.spawn(receiver, ring, sink)?;
        Ok(this)
    }

    /// The same, with a queue of `log-file` of `file`.
    #[cfg(test)]
    pub(super) fn with_file_bounds<W: Write + Send + 'static>(
        pipe: Bounds,
        out: Bounds,
        file: Bounds,
        sink: W,
    ) -> io::Result<Self> {
        let (this, receiver, ring) = Self::unstarted_with(pipe, out, file);
        this.spawn(receiver, ring, sink)?;
        Ok(this)
    }

    /// The pipe with no thread to take its items yet, the end that [`Pipe::spawn`] reads, and the
    /// writer of the ring, which the thread `log` holds.
    fn unstarted(pipe: Bounds, out: Bounds) -> (Self, Receiver<Piece>, logs::Writer) {
        Self::unstarted_with(
            pipe,
            out,
            Bounds {
                lines: FILE_LINES,
                bytes: FILE_BYTES,
            },
        )
    }

    fn unstarted_with(
        pipe: Bounds,
        out: Bounds,
        file: Bounds,
    ) -> (Self, Receiver<Piece>, logs::Writer) {
        let (ring, logs) = logs::Ring::open(epoch());
        let shared = Arc::new(Shared::new(pipe, out, file, ring.lost()));
        // One slot more than the lines and the barriers, for the one wake that can wait.
        let (sender, receiver) = mpsc::sync_channel(shared.pipe.capacity() + 1);
        (
            Self {
                shared,
                sender,
                logs,
            },
            receiver,
            ring,
        )
    }

    /// The end of the ring of recent lines that `GET /api/logs` reads.
    pub(crate) fn logs(&self) -> logs::Reader {
        self.logs.clone()
    }

    /// Start `log-out`, which writes `sink`, then `log`, which takes the items of `receiver` and
    /// writes `ring`. Where `log` cannot start, the end of the queue of `log-out` drops with it,
    /// and `log-out` ends.
    fn spawn<W: Write + Send + 'static>(
        &self,
        receiver: Receiver<Piece>,
        ring: logs::Writer,
        sink: W,
    ) -> io::Result<()> {
        let (handing, taking) = mpsc::sync_channel(self.shared.out.capacity());
        let writing = Arc::clone(&self.shared);
        std::thread::Builder::new()
            .name("log-out".to_string())
            .spawn(move || write_out(&taking, &writing, sink))?;
        let distributing = Arc::clone(&self.shared);
        let ring = RingSink {
            writer: Some(ring),
            shared: Arc::clone(&self.shared),
        };
        std::thread::Builder::new()
            .name("log".to_string())
            .spawn(move || distribute(&receiver, &distributing, &handing, ring))?;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn shared(&self) -> &Shared {
        &self.shared
    }

    /// Put `text` in the pipe as it is, outside the log: no level, no time, no filter and no
    /// form. The setup token on a terminal takes this way, so it never enters the log, and the
    /// thread `log-out` stays the one writer of standard output. The thread `log` hands it to
    /// standard output alone. A full queue drops it, as it drops a line.
    pub(crate) fn print(&self, text: &str) {
        let mut line = self.make_writer();
        let _ = line.write_all(text.as_bytes());
    }

    /// Say what the log file of a revision wants, and wake the distributor to read it. It never
    /// waits: one wake at most waits in the pipe, in a slot of its own, and a later revision only
    /// writes the cell, which the distributor reads when it takes that wake (review LF11-P-003).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn want_file(&self, wanted: Wanted) {
        self.shared.wanted.store(Some(Arc::new(wanted)));
        if !self.shared.wake_queued.swap(true, Ordering::SeqCst)
            && self.sender.try_send(Piece::Wake).is_err()
        {
            self.shared.wake_queued.store(false, Ordering::SeqCst);
        }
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

    /// Wait until each sink wrote every line queued before this call, and the warning of a loss,
    /// or until `bound` passes (ADR-339 point 3). A barrier goes through the pipe and each queue
    /// after the items before it, in a slot that the queue keeps for it, so a full queue still
    /// takes it. One absolute deadline covers the wait for a slot, for room in the pipe and for
    /// each answer. A second drain, such as that of a second signal, has a deadline of its own. It
    /// never joins a thread, so a thread held in a write cannot hold it longer, and a thread that
    /// is gone gives no answer and is not waited for.
    pub(crate) fn drain(&self, bound: Duration) -> Drained {
        let deadline = Instant::now() + bound;
        // The slots are few, and a barrier that a sink held past the deadline of its drain keeps
        // its slot until the sink lets go of it.
        let slot = loop {
            if let Some(slot) = Slot::claim(&self.shared) {
                break slot;
            }
            if Instant::now() >= deadline {
                return Drained::TimedOut;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        let (answer, answers) = mpsc::channel();
        let mut piece = Piece::Barrier(Barrier {
            _slot: Arc::new(slot),
            answer,
        });
        loop {
            match self.sender.try_send(piece) {
                Ok(()) => break,
                Err(TrySendError::Disconnected(_)) => return Drained::WriterGone,
                // The pipe keeps a slot for each barrier, so it is full for a moment at most.
                Err(TrySendError::Full(back)) => {
                    if Instant::now() >= deadline {
                        return Drained::TimedOut;
                    }
                    piece = back;
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        #[cfg(test)]
        self.shared.entered.fetch_add(1, Ordering::Relaxed);
        barrier_marked("in");
        let drained = answered(&answers, deadline);
        barrier_marked("out");
        drained
    }

    /// Hand the line in `held` to the thread `log`, or count it as lost. A `meta` makes it an
    /// event, and none makes it plain text.
    fn send(&self, mut held: Held, meta: Option<Meta>) {
        if held.bytes.is_empty() {
            return held.settle(None);
        }
        let Some(permit) = Permit::admit(&self.shared, Side::Pipe) else {
            return held.settle(Some(Loss::QueueFull));
        };
        held.permit = Some(permit);
        let piece = match meta {
            Some(meta) => Piece::Event(Event { meta, line: held }),
            None => Piece::Plain(held),
        };
        let (piece, loss) = match self.sender.try_send(piece) {
            Ok(()) => return,
            Err(TrySendError::Full(piece)) => (piece, Loss::QueueFull),
            Err(TrySendError::Disconnected(piece)) => (piece, Loss::WriterGone),
        };
        if let Piece::Event(Event { line: held, .. }) | Piece::Plain(held) = piece {
            held.settle(Some(loss));
        }
    }
}

/// Read the answers to a barrier until each holder let go of it, or until `deadline`. Each answer
/// comes before its sink lets go, so the end of the channel comes after the last answer.
fn answered(answers: &Receiver<bool>, deadline: Instant) -> Drained {
    let mut drained = Drained::WriterGone;
    loop {
        match answers.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(written) => {
                drained = match (drained, written) {
                    (Drained::Failed, _) | (_, false) => Drained::Failed,
                    _ => Drained::Written,
                };
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return drained,
            Err(mpsc::RecvTimeoutError::Timeout) => return Drained::TimedOut,
        }
    }
}

/// A mark for a test of the built binary, in a debug build alone: where `TADORU_TEST_MARK_BARRIERS`
/// names a file, a drain adds the line `in` to it once its barrier is in the pipe, and `out` once
/// it ends. So a test sees whether two drains wait at once (`tests/log_stuck.rs`).
#[cfg(debug_assertions)]
fn barrier_marked(word: &str) {
    if let Some(path) = std::env::var_os("TADORU_TEST_MARK_BARRIERS")
        && let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
    {
        let _ = writeln!(file, "{word}");
    }
}

#[cfg(not(debug_assertions))]
fn barrier_marked(_word: &str) {}

/// A [`Pipe`] that drains at its drop, for at most its bound, so each way out of the start writes
/// what waits in the queues: a return, an error and an unwind ([`Pipe::drain_at_drop`]).
pub(crate) struct DrainAtDrop {
    pipe: Pipe,
    bound: Duration,
}

impl Drop for DrainAtDrop {
    fn drop(&mut self) {
        // A mark for a test of the built binary, in a debug build alone: the drain of the stop
        // begins (`tests/log_stuck.rs`).
        #[cfg(debug_assertions)]
        if let Some(path) = std::env::var_os("TADORU_TEST_MARK_DRAIN") {
            let _ = std::fs::write(path, b"marked");
        }
        let _ = self.pipe.drain(self.bound);
    }
}

/// The writer of one event.
pub(crate) struct Line<'a> {
    pipe: &'a Pipe,
    state: State,
}

enum State {
    /// A line for the thread `log`: the metadata of its event, or none for plain text.
    Queued(Held, Option<Meta>),
    /// On the thread `log-out`, while it writes the warning of a loss.
    Direct(Vec<u8>),
    /// Refused and counted, so the rest of the event is dropped too.
    Refused,
}

impl Pipe {
    /// Whether this thread is the thread `log-out`, writing the warning of a loss.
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
        // Outside the layer of the forms, an event fails closed for the ring. A test of the pipe
        // alone writes events with no layer, so a test build takes them.
        let ring = RING_TAKES.with(|takes| takes.take()).unwrap_or(cfg!(test));
        if Self::is_direct() {
            return self.make_writer();
        }
        let target = own.as_deref().unwrap_or_else(|| metadata.target());
        let state = match Held::of_event(&self.shared, metadata, target, ring) {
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

/// Standard output as the thread `log-out` writes it, or standard error as the thread of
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

/// The sink of the thread `log-out` or of the thread `log-file`, whether its last write stopped
/// part way, and whether a write failed since the last drain.
pub(super) struct Out<W> {
    pub(super) sink: W,
    /// The next write starts with a line end: the last one stopped part way, or the file of the
    /// day ended with no line end when it opened.
    pub(super) cut: bool,
    pub(super) failed: bool,
}

impl<W: Write> Out<W> {
    /// Write `bytes` whole. After a write that stopped part way, a newline goes first, so the cut
    /// line is one broken line and the next one is whole.
    pub(super) fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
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

#[cfg(test)]
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The epoch of this run of the ring: a random number of the system. Where the system gives none,
/// the nanoseconds of the clock mixed with the process id. Two runs with the same process id at
/// the same nanosecond, such as a restored snapshot of a machine, then share the epoch, and a
/// cursor of the old run reads as one of this run (review LR-P-011).
fn epoch() -> logs::Epoch {
    use ring::rand::SecureRandom as _;
    let mut octets = [0_u8; 8];
    if ring::rand::SystemRandom::new().fill(&mut octets).is_ok() {
        return logs::Epoch::new(u64::from_be_bytes(octets));
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    let low = u64::try_from(nanos & u128::from(u64::MAX)).unwrap_or(0);
    logs::Epoch::new(low ^ (u64::from(std::process::id()) << 32))
}

/// When the thread `log` last tried the ring. While the backlog of the ring holds lines, the next
/// try comes one interval after this at most, whatever items come in between (review LR-P-002).
#[derive(Clone, Copy, Debug)]
pub(super) struct Retry {
    pub(super) last: Instant,
}

impl Retry {
    /// How long the thread `log` waits for the next item at `now`.
    pub(super) fn wait(self, now: Instant, interval: Duration) -> Duration {
        self.last
            .checked_add(interval)
            .map_or(interval, |at| at.saturating_duration_since(now))
    }
}

/// The writer of the ring, as the thread `log` holds it. Its drop closes the writer, and counts
/// each line of the backlog that never reached the ring as `writer_gone`, as the ring counts it
/// in its `lost` (review LR-P-004).
struct RingSink {
    writer: Option<logs::Writer>,
    shared: Arc<Shared>,
}

impl RingSink {
    fn writer(&mut self) -> Option<&mut logs::Writer> {
        self.writer.as_mut()
    }

    fn backlog(&self) -> usize {
        self.writer.as_ref().map_or(0, logs::Writer::backlog)
    }

    /// Move the backlog into the ring, where no reader holds it.
    fn retry(&mut self) {
        if let Some(writer) = self.writer.as_mut() {
            writer.retry();
        }
    }
}

impl Drop for RingSink {
    fn drop(&mut self) {
        if let Some(writer) = self.writer.take() {
            let closed = writer.close();
            for _ in 0..closed.discarded {
                self.shared.lose(Loss::WriterGone);
            }
        }
    }
}

/// The thread `log`: hand each item of the pipe to its sinks, in the order of the pipe, until
/// every handle is gone. It never waits on a sink: a sink queue that is full drops the line for
/// that sink alone, and it takes a barrier in a slot of its own (ADR-339 points 2 and 3). It only
/// tries the lock of the ring, before each item while the backlog of the ring holds lines, and at
/// the end of each wait of one interval.
fn distribute(
    receiver: &Receiver<Piece>,
    shared: &Arc<Shared>,
    out: &SyncSender<SinkItem>,
    mut ring: RingSink,
) {
    let mut retry = Retry {
        last: Instant::now(),
    };
    let mut file = FileState {
        side: FileSide::Absent,
        applied: 0,
    };
    loop {
        #[cfg(test)]
        let interval = Duration::from_millis(shared.retry_ms.load(Ordering::Relaxed));
        #[cfg(not(test))]
        let interval = RETRY;
        let piece = if ring.backlog() > 0 || file.pending() {
            match receiver.recv_timeout(retry.wait(Instant::now(), interval)) {
                Ok(piece) => piece,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    ring.retry();
                    file.flush(shared, &mut ring);
                    retry.last = Instant::now();
                    #[cfg(test)]
                    shared.retried.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        } else {
            match receiver.recv() {
                Ok(piece) => piece,
                Err(_) => break,
            }
        };
        // Each item tries the ring first, so a backlog waits one interval at most, also where only
        // plain text or barriers come.
        if ring.backlog() > 0 {
            ring.retry();
            retry.last = Instant::now();
        }
        if file.pending() {
            file.flush(shared, &mut ring);
            retry.last = Instant::now();
        }
        #[cfg(test)]
        assert!(
            !shared.crash.load(Ordering::Relaxed),
            "a test asked the thread log to panic"
        );
        match piece {
            Piece::Event(event) => {
                #[cfg(test)]
                lock(&shared.seen).push(Seen::Event(event.meta.clone()));
                let meta = event.meta;
                hand(
                    shared,
                    out,
                    event.line,
                    ring.writer().map(|writer| (writer, meta)),
                    file.target(),
                );
                retry.last = Instant::now();
            }
            Piece::Plain(held) => {
                #[cfg(test)]
                lock(&shared.seen).push(Seen::Plain);
                hand(shared, out, held, None, Target::None);
            }
            Piece::Wake => file.wake(shared, &mut ring),
            Piece::Barrier(barrier) => {
                // The queue of the file keeps a slot for each barrier too. A worker that is gone
                // gives its copy back, and it drops with no answer.
                file.barrier(
                    &barrier,
                    #[cfg(test)]
                    shared,
                );
                // The queue of `log-out` keeps a slot for each barrier that is alive, so it takes
                // the barrier after the lines before it, when it is full of lines too. A queue
                // whose sink is gone gives it back, and it drops here with no answer.
                let passed = out.try_send(SinkItem::Barrier(barrier));
                #[cfg(test)]
                if passed.is_ok() {
                    shared.passed.fetch_add(1, Ordering::Relaxed);
                }
                drop(passed);
            }
        }
    }
}

/// Hand the line of `held` to the ring, where it is an event and `ring` has its writer, to the
/// queue of `log-out`, and to the queue of `log-file` where `file` is on, then give back its
/// reservation in the pipe. The bytes move into a shared buffer, with no copy, and are reserved in
/// the budget of each queue first. Where a queue has no line or no bytes free, the line is lost for
/// that sink alone: `stdout_full`, or `file_queue_full`. Where the ring and its backlog have no
/// room, it is lost for the ring, as `ring_busy`.
fn hand(
    shared: &Arc<Shared>,
    out: &SyncSender<SinkItem>,
    mut held: Held,
    ring: Option<(&mut logs::Writer, Meta)>,
    file: Target<'_>,
) {
    // The line leaves the count of the pipe at its receipt.
    drop(held.permit.take());
    let bytes = std::mem::take(&mut held.bytes);
    let size = bytes.capacity();
    let line = Arc::new(bytes);
    #[cfg(test)]
    {
        shared.track(&line, size);
        shared.cover(size);
    }
    // The seq that the ring gave this line, where it took it. A line that the ring never took, or
    // that it lost as `ring_busy`, has none, so a replay cannot name it (review LF11-C-001).
    let mut seq = None;
    if held.ring
        && let Some((writer, meta)) = ring
    {
        let pushed = writer.push(logs::NewLine {
            at_ms: meta.time,
            level: meta.level.into(),
            target: meta.target,
            line: Arc::clone(&line),
        });
        match pushed {
            logs::Pushed::Ring(got) | logs::Pushed::Backlog(got) => seq = Some(got),
            logs::Pushed::Busy => shared.lose(Loss::RingBusy),
        }
        held.ring = false;
    }
    match file {
        Target::None => {}
        Target::Send(link) => hand_file(shared, link, Arc::clone(&line), size),
        Target::Hold(held) => match share_of(shared, Side::File, Arc::clone(&line), size) {
            Some(share) => {
                held.push_back((FileItem::Line(Lined::Shared(share)), seq));
                #[cfg(test)]
                shared.pending_held.fetch_add(1, Ordering::Relaxed);
            }
            // A line that the file queue refused keeps its gap in the replay: it is not in
            // `sent`, so a later replay can still write it (review LF11-C-001).
            None => shared.lose(Loss::FileQueueFull),
        },
    }
    match share_of(shared, Side::Out, line, size) {
        Some(share) => {
            #[cfg(test)]
            shared.cover(size);
            match out.try_send(SinkItem::Line(share)) {
                Ok(()) => {}
                Err(TrySendError::Full(SinkItem::Line(share))) => {
                    share.settle(Some(Loss::StdoutFull));
                }
                Err(TrySendError::Disconnected(SinkItem::Line(share))) => {
                    share.settle(Some(Loss::WriterGone));
                }
                Err(_) => {}
            }
        }
        None => shared.lose(Loss::StdoutFull),
    }
    // Each sink has the line or its refusal, so the reservation of the pipe goes back.
    held.settle(None);
}

/// The line as one item of the queue `side`, with a line and the bytes of `size` reserved in its
/// budget, or `None` where the queue has no line or no bytes free. The handle drops before the
/// caller counts the refusal.
fn share_of(shared: &Arc<Shared>, side: Side, line: Arc<Vec<u8>>, size: usize) -> Option<Share> {
    let permit = Permit::admit(shared, side)?;
    // A permit that the bytes refuse drops here, with the handle of the line.
    shared.budget(side).reserve(size, 0).ok()?;
    Some(Share {
        line,
        claim: Claim {
            side,
            bytes: size,
            settled: false,
            shared: Arc::clone(shared),
        },
        permit: Some(permit),
    })
}

/// Hand a line to the queue of `log-file`, or count it as lost for the file alone.
fn hand_file(shared: &Arc<Shared>, file: &FileLink, line: Arc<Vec<u8>>, size: usize) {
    let Some(share) = share_of(shared, Side::File, line, size) else {
        return shared.lose(Loss::FileQueueFull);
    };
    match file.sender.try_send(FileItem::Line(Lined::Shared(share))) {
        Ok(()) => {}
        Err(TrySendError::Full(FileItem::Line(Lined::Shared(share)))) => {
            share.settle(Some(Loss::FileQueueFull));
        }
        Err(TrySendError::Disconnected(FileItem::Line(Lined::Shared(share)))) => {
            share.settle(Some(Loss::WriterGone));
        }
        Err(_) => {}
    }
}

/// Write one line, and the warning of a loss where one waits and the queue has room.
fn write_line<W: Write>(shared: &Shared, out: &mut Out<W>, mut share: Share) {
    // The line leaves the count of the queue at its receipt, before its write.
    drop(share.permit.take());
    // `share` keeps the line and the claim through the write, so a write that panics drops them
    // in the order of their fields: the buffer before the bytes go back (review LS-C2-001).
    let failed = out.write(&share.line).is_err();
    share.settle(failed.then_some(Loss::WriteFailed));
    if shared.has_pending() && shared.out.has_room() {
        report(shared, out);
    }
}

/// The thread `log-out`: write each item of its queue to standard output, in order, until the
/// thread `log` is gone.
fn write_out<W: Write>(receiver: &Receiver<SinkItem>, shared: &Shared, sink: W) {
    let mut out = Out {
        sink,
        cut: false,
        failed: false,
    };
    while let Ok(item) = receiver.recv() {
        match item {
            SinkItem::Line(share) => write_line(shared, &mut out, share),
            SinkItem::Barrier(barrier) => {
                report(shared, &mut out);
                let flushed = out.sink.flush().is_ok();
                // Both are read, so a failure is said at one drain, the one after it.
                let failed = std::mem::take(&mut out.failed);
                barrier.answer(flushed && !failed);
            }
        }
    }
}

/// Write one warning with the lines lost since the last one, on this thread. The warning obeys
/// the level and the targets of the log. The count goes down only by what a written warning
/// names, so a warning that the filter hides or that fails to write leaves it for the next one.
fn report<W: Write>(shared: &Shared, out: &mut Out<W>) {
    let named = [
        Loss::StdoutFull,
        Loss::QueueFull,
        Loss::TooLarge,
        Loss::WriteFailed,
    ];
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
            stdout_full = counts[0],
            queue_full = counts[1],
            too_large = counts[2],
            write_failed = counts[3],
            "the log dropped lines, because standard output did not take them"
        );
    };
    // A test runs its subscriber on its own threads, and hands it to the pipe. A test with no
    // subscriber writes no warning. A warning sent there, on a thread with no subscriber, can
    // register its callsite while `tracing` keeps one subscriber alone, which caches the callsite
    // as never enabled and hides the warning of the tests after it.
    #[cfg(test)]
    {
        if let Some(dispatch) = shared
            .dispatch
            .get()
            .and_then(tracing::dispatcher::WeakDispatch::upgrade)
        {
            tracing::dispatcher::with_default(&dispatch, warn);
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

/// A budget of the queue of `log-file` with nothing else around it, for a test of the worker that
/// sends it lines with their claims and reads the reasons that they settle with.
#[cfg(test)]
pub(super) struct Counted(Arc<Shared>);

#[cfg(test)]
#[allow(clippy::expect_used)]
impl Counted {
    pub(super) fn new() -> Self {
        let (ring, _reader) = logs::Ring::open(epoch());
        let bounds = Bounds {
            lines: FILE_LINES,
            bytes: FILE_BYTES,
        };
        Self(Arc::new(Shared::new(bounds, bounds, bounds, ring.lost())))
    }

    /// `text` as a line of the queue of `log-file`, with its claim.
    pub(super) fn share(&self, text: &str) -> Share {
        let line = Arc::new(text.as_bytes().to_vec());
        let size = line.capacity();
        share_of(&self.0, Side::File, line, size).expect("the budget has room")
    }

    pub(super) fn lost(&self, loss: Loss) -> u64 {
        self.0.total[loss.index()].load(Ordering::Relaxed)
    }

    pub(super) fn reserved(&self) -> usize {
        self.0.file.reserved()
    }

    pub(super) fn queued(&self) -> usize {
        self.0.file.queued.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests;
