//! The ring of the recent lines of the log: 10,000 lines or 4 MiB, in memory, which the thread
//! `log` of the binary writes and `GET /api/logs` reads.
//!
//! The binary keeps the formats of a line and the threads of its sinks. This module keeps the
//! lines, their order and their bounds.
//!
//! The writer never waits. It only tries the lock of the ring. Where a reader holds it, the line
//! waits in a short backlog of the writer, inside the same 4 MiB, and moves into the ring at the
//! next push or retry that finds the lock free. A line past the backlog is lost for the ring and
//! counted.
//!
//! Every line follows one protocol, so no copy exists before its octets are reserved: predict its
//! cost with no allocation, try the lock, drain the backlog, evict, reserve, allocate, publish. A
//! line longer than 64 KiB is held as a copy of its first 64 KiB, cut on a character, with a
//! mark, so the ring never pins a long line that the other sinks wrote. A copy is a boxed slice
//! of exactly its length, so the octets reserved for it are the octets that it takes.
//!
//! A mutation that a panic stops can leave the counts of octets above what the deques hold, never
//! below. A poisoned lock and the close of the writer count them again from the deques.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

use tadoru_core::UnixMillis;

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod hooks;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use hooks::{Hold, Seen};
mod page;
mod places;
mod read;
pub(crate) mod route;
mod watch;
pub(crate) use page::counted;
pub use page::{
    CursorParameter, LogLevel, LogLine, LogPage, LogsQuery, LogsQueryError, Miscounted, PAGE_BYTES,
    Paged, TimeParameter, decode, page,
};
pub use places::{LogPlace, Placed, WarningText, Warnings};
pub use read::{Anchor, Cursor, Limit, Query, Snapshot, Source, Text};
pub use route::Served;
#[cfg(all(test, debug_assertions))]
pub(crate) use watch::LEASED_DELIVERY;
pub(crate) use watch::{Delivery, Leased, Watch};

/// The end of a line that the ring cut, after its first octets.
const MARK: &[u8] = b" [cut at 64 KiB]\n";

/// The level of a line, from the most severe to the least.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl From<tracing::Level> for Level {
    fn from(level: tracing::Level) -> Self {
        match level {
            tracing::Level::ERROR => Self::Error,
            tracing::Level::WARN => Self::Warn,
            tracing::Level::INFO => Self::Info,
            tracing::Level::DEBUG => Self::Debug,
            _ => Self::Trace,
        }
    }
}

/// The random number of one run of the server. A cursor of another run has another epoch, so it
/// is never read as a place in this run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Epoch(u64);

impl Epoch {
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }
}

/// The place of a line in the order of the ring: 1 for the first line that the ring accepted in
/// this run, and one more for each line after it. A line that the ring lost has none, so the seqs
/// that the ring holds have no hole.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Seq(u64);

impl Seq {
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }
}

/// The time of `millis` since 1970 for a line, saturated at `i64::MAX`.
#[must_use]
pub fn saturating_millis(millis: u64) -> UnixMillis {
    crate::unsigned::unsigned_millis(millis)
}

/// Where the source of the server logs an event. The compiler wrote both, so they hold nothing of an
/// operator, and each event of one place shares the text of the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place {
    /// The path of the source file from the root of the repository.
    pub file: &'static str,
    /// The line in it.
    pub line: u32,
}

/// A line that the binary offers to the ring.
#[derive(Debug)]
pub struct NewLine {
    /// The time of the event, in milliseconds since 1970. A bare number is not one:
    ///
    /// ```compile_fail
    /// let _ = api::logs::NewLine {
    ///     at_ms: 1_789_134_000_123_u64,
    ///     level: api::logs::Level::Info,
    ///     target: "".into(),
    ///     place: None,
    ///     line: std::sync::Arc::new(Vec::new()),
    /// };
    /// ```
    ///
    /// The same line with `saturating_millis` builds:
    ///
    /// ```
    /// let _ = api::logs::NewLine {
    ///     at_ms: api::logs::saturating_millis(1_789_134_000_123),
    ///     level: api::logs::Level::Info,
    ///     target: "".into(),
    ///     place: None,
    ///     line: std::sync::Arc::new(Vec::new()),
    /// };
    /// ```
    pub at_ms: UnixMillis,
    pub level: Level,
    /// The target of the event. The pipe of the binary cuts it to 128 octets, and the ring counts
    /// whatever length it gets.
    pub target: Box<str>,
    /// The place of the event, or `None` for a record of the `log` crate, whose event names no place,
    /// and for a file whose path is absolute. The ring counts no octets for it, because the text is a constant of the program and
    /// no line has a copy of it.
    pub place: Option<Place>,
    /// The octets of the line as the log wrote it, with its line end. A line of 64 KiB or less is
    /// shared with the other sinks.
    pub line: Arc<Vec<u8>>,
}

/// A line in the ring.
#[derive(Debug)]
pub struct Entry {
    seq: Seq,
    at_ms: u64,
    level: Level,
    target: Box<str>,
    place: Option<Place>,
    line: Octets,
    /// The octets of the allocation of the line and the length of the target, which the bound of
    /// the ring counts.
    cost: usize,
}

/// The octets of a line in the ring.
#[derive(Debug)]
enum Octets {
    /// The allocation of the pipe, shared with the other sinks. It counts its whole capacity.
    Shared(Arc<Vec<u8>>),
    /// A copy that the ring made, in an allocation of exactly its length.
    Owned(Owned),
}

impl Octets {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Shared(line) => line,
            Self::Owned(owned) => &owned.octets,
        }
    }
}

/// A copy of a line that the ring made. A boxed slice has the layout of its length alone, so its
/// cost is known before it is made.
#[derive(Debug)]
struct Owned {
    octets: Box<[u8]>,
    /// The octets of the copies that are alive, which a test reads.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    live: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
impl Drop for Owned {
    fn drop(&mut self) {
        self.live.fetch_sub(self.octets.len(), Ordering::Relaxed);
    }
}

impl Entry {
    #[must_use]
    pub const fn seq(&self) -> Seq {
        self.seq
    }

    #[must_use]
    pub const fn at_ms(&self) -> u64 {
        self.at_ms
    }

    #[must_use]
    pub const fn level(&self) -> Level {
        self.level
    }

    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The place in the source that logged the line.
    #[must_use]
    pub const fn place(&self) -> Option<Place> {
        self.place
    }

    #[must_use]
    pub fn line(&self) -> &[u8] {
        self.line.as_slice()
    }

    #[must_use]
    pub const fn cost(&self) -> usize {
        self.cost
    }
}

/// What [`Writer::push`] did with a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pushed {
    /// The line is in the ring.
    Ring(Seq),
    /// A reader held the ring, and the line waits in the backlog.
    Backlog(Seq),
    /// A reader held the ring and the backlog had no room, so the line is lost for the ring and
    /// counted.
    Busy,
}

/// A step of the protocol of a line, which a test of a debug build can see.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The octets of a line are reserved.
    Reserved,
    /// The octets of a line are allocated, or shared where the line needs no copy.
    Allocated,
    /// The oldest entry left the ring.
    Evicted,
}

/// The room that a replay can take: the lines and the octets left in the budget of the sink that
/// gets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    pub lines: usize,
    pub bytes: usize,
}

/// The lines of a replay, oldest first, and the lines of its range that it does not hold.
#[derive(Debug)]
pub struct Replay {
    /// The entries of the range that fit the room, the newest kept. Each counts its
    /// [`Entry::cost`].
    pub lines: Vec<Arc<Entry>>,
    /// The seqs of the range that the ring no longer holds.
    pub unavailable: u64,
    /// The entries of the range that the room left out.
    pub excluded: u64,
}

/// What [`Writer::close`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed {
    /// The lines of the backlog that a reader kept out of the ring at the close. Each is counted
    /// in [`Reader::lost`].
    pub discarded: u64,
}

/// The bounds of a ring.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bounds {
    /// The lines of the ring.
    pub(crate) lines: usize,
    /// The octets of the ring and its backlog together.
    pub(crate) bytes: usize,
    /// The octets that an eviction keeps free for the backlog.
    pub(crate) headroom: usize,
    /// The lines of the backlog.
    pub(crate) backlog: usize,
    /// The largest allocation of a line that the ring makes, its mark included.
    pub(crate) cut: usize,
}

impl Bounds {
    /// The most octets that the ring holds after an eviction, and the most that one line costs.
    const fn room(&self) -> usize {
        self.bytes.saturating_sub(self.headroom)
    }
}

/// The lines in the ring, under its lock.
#[derive(Debug)]
pub(crate) struct Lines {
    entries: VecDeque<Arc<Entry>>,
    /// The costs of `entries` together. A panic can leave it higher than they are, never lower.
    bytes: usize,
}

impl Lines {
    /// Count the octets again from the entries, after a panic under the lock.
    fn repair(&mut self) {
        self.bytes = self
            .entries
            .iter()
            .fold(0, |sum, entry| sum.saturating_add(entry.cost));
    }
}

/// The recent lines of the log, which [`Writer`] fills and [`Reader`] reads.
#[derive(Debug)]
pub struct Ring {
    epoch: Epoch,
    bounds: Bounds,
    lines: Mutex<Lines>,
    /// The lines that never reached the ring: those that the backlog had no room for, those that
    /// the binary lost before it offered them, and those that the close discarded.
    lost: AtomicU64,
    /// Whether the writer ended in a panic.
    stopped: AtomicBool,
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    hooks: hooks::Hooks,
}

impl Ring {
    /// The lines of the ring.
    pub const LINES: usize = 10_000;
    /// The octets of the ring and its backlog together.
    pub const BYTES: usize = 4 * 1024 * 1024;
    /// The octets that the ring keeps free for its backlog, inside [`Ring::BYTES`].
    pub const HEADROOM: usize = 256 * 1024;
    /// The lines of the backlog.
    pub const BACKLOG: usize = 256;
    /// The largest allocation of a line that the ring makes: a longer line is cut.
    pub const CUT: usize = 64 * 1024;

    /// A ring of the bounds of the server, and its two ends.
    #[must_use]
    pub fn open(epoch: Epoch) -> (Writer, Reader) {
        Self::with_bounds(
            epoch,
            Bounds {
                lines: Self::LINES,
                bytes: Self::BYTES,
                headroom: Self::HEADROOM,
                backlog: Self::BACKLOG,
                cut: Self::CUT,
            },
        )
    }

    pub(crate) fn with_bounds(epoch: Epoch, bounds: Bounds) -> (Writer, Reader) {
        let ring = Arc::new(Self {
            epoch,
            bounds,
            lines: Mutex::new(Lines {
                entries: VecDeque::with_capacity(bounds.lines),
                bytes: 0,
            }),
            lost: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            hooks: hooks::Hooks::default(),
        });
        let writer = Writer {
            ring: Arc::clone(&ring),
            backlog: VecDeque::with_capacity(bounds.backlog),
            backlog_bytes: 0,
            held: 0,
            next: 1,
            published: 0,
            closed: false,
            #[cfg(test)]
            fail_at: None,
        };
        (writer, Reader { ring })
    }

    /// The lock of the lines, where nobody holds it. A lock that a panic poisoned is taken back
    /// with the octets counted again.
    fn take(&self) -> Option<MutexGuard<'_, Lines>> {
        match self.lines.try_lock() {
            Ok(lines) => Some(lines),
            Err(TryLockError::Poisoned(poisoned)) => {
                let mut lines = poisoned.into_inner();
                lines.repair();
                self.lines.clear_poison();
                Some(lines)
            }
            Err(TryLockError::WouldBlock) => None,
        }
    }

    fn lose(&self, lines: u64) {
        self.lost.fetch_add(lines, Ordering::Relaxed);
    }
}

/// How the ring holds the octets of a line, chosen before any allocation.
#[derive(Clone, Copy, Debug)]
enum Shape {
    /// The allocation of the pipe, shared with the other sinks.
    Share,
    /// A copy of all of the octets, where the buffer is larger than the cut but the octets are
    /// not.
    Copy(usize),
    /// A copy of this many octets and the mark.
    Cut(usize),
}

impl Shape {
    fn of(line: &Vec<u8>, cut: usize) -> Self {
        if line.capacity() <= cut {
            return Self::Share;
        }
        if line.len() <= cut {
            return Self::Copy(line.len());
        }
        // A continuation octet of UTF-8 is `0b10xx_xxxx`, and a character has three of them at
        // most. A line that is not UTF-8 is cut where the steps end, and never panics.
        let mut kept = cut.saturating_sub(MARK.len());
        for _ in 0..3 {
            match line.get(kept) {
                Some(&octet) if octet & 0xc0 == 0x80 && kept > 0 => kept -= 1,
                _ => break,
            }
        }
        Self::Cut(kept)
    }

    /// The octets of the allocation that the ring will own, before it makes it.
    fn size(self, line: &Vec<u8>) -> usize {
        match self {
            Self::Share => line.capacity(),
            Self::Copy(len) => len,
            Self::Cut(kept) => kept + MARK.len(),
        }
    }

    /// The octets for the ring: the shared line, or a copy of exactly [`Shape::size`] octets. A
    /// test sees the moment of each, with the octets `accounted` then.
    fn made(self, line: Arc<Vec<u8>>, ring: &Ring, accounted: usize) -> Octets {
        let (kept, mark) = match self {
            Self::Share => {
                #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
                ring.hooks.seen(Step::Allocated, accounted);
                #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
                let _ = (ring, accounted);
                return Octets::Shared(line);
            }
            Self::Copy(len) => (len, &[][..]),
            Self::Cut(kept) => (kept, MARK),
        };
        let mut copy = Vec::with_capacity(kept + mark.len());
        copy.extend_from_slice(line.get(..kept).unwrap_or_default());
        copy.extend_from_slice(mark);
        let octets = copy.into_boxed_slice();
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        ring.hooks.live.fetch_add(octets.len(), Ordering::Relaxed);
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        ring.hooks.seen(Step::Allocated, accounted);
        #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
        let _ = (ring, accounted);
        Octets::Owned(Owned {
            octets,
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            live: Arc::clone(&ring.hooks.live),
        })
    }
}

/// A place where a test stops the writer with a panic, between two steps of a mutation.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Point {
    /// An entry left the ring, and its octets are still counted.
    Evicted,
    /// The octets of a line are reserved, and it has no allocation yet.
    Reserved,
    /// The line has its allocation, and no seq yet.
    Allocated,
    /// A line of the backlog is in the ring, and still in the backlog.
    Moved,
}

/// The end of the ring that the thread `log` holds. It is the one writer of the ring.
#[derive(Debug)]
pub struct Writer {
    ring: Arc<Ring>,
    /// The lines that waited while a reader held the ring, oldest first.
    backlog: VecDeque<Arc<Entry>>,
    /// The costs of `backlog` together, and the reservation of a line on its way into it.
    backlog_bytes: usize,
    /// The octets of the ring when the writer last held its lock. Only the writer changes the ring,
    /// so this is what the ring holds. It takes each octet that comes into the ring at once, before
    /// any later step can panic, so it is never below what the ring holds, also after a panic that
    /// a caller caught.
    held: usize,
    /// The seq of the next line that the ring accepts.
    next: u64,
    /// The seq of the last line that the writer put into the ring. It is set right after the push,
    /// so a line that a panic left in the ring and in the backlog is never counted as lost.
    published: u64,
    /// Whether [`Writer::close`] ran. The close records no step for a test.
    closed: bool,
    #[cfg(test)]
    pub(crate) fail_at: Option<Point>,
}

impl Writer {
    /// Put `line` into the ring, or into the backlog where a reader holds the ring, or count it as
    /// lost. It never waits.
    pub fn push(&mut self, line: NewLine) -> Pushed {
        let ring = Arc::clone(&self.ring);
        let shape = Shape::of(&line.line, ring.bounds.cut);
        let want = shape.size(&line.line).saturating_add(line.target.len());
        match ring.take() {
            Some(mut lines) => {
                self.drain(&mut lines);
                let pushed = self.publish(&mut lines, line, shape, want);
                self.held = lines.bytes;
                pushed
            }
            None => self.aside(line, shape, want),
        }
    }

    /// Move the backlog into the ring, where no reader holds it. It never waits.
    pub fn retry(&mut self) {
        if self.backlog.is_empty() {
            return;
        }
        let ring = Arc::clone(&self.ring);
        if let Some(mut lines) = ring.take() {
            self.drain(&mut lines);
            self.held = lines.bytes;
        }
    }

    /// The lines that wait in the backlog.
    #[must_use]
    pub fn backlog(&self) -> usize {
        self.backlog.len()
    }

    /// The seq that the next line will get. Each line that the ring or its backlog took has a
    /// lower one, so a sink that turns on now draws its boundary at the seq before it. It takes no
    /// lock.
    #[must_use]
    pub const fn next_seq(&self) -> Seq {
        Seq(self.next)
    }

    /// The handles of the lines with a seq from `from`, or from the first where it is `None`, and
    /// below `before`, oldest first, within `room`, with the newest kept, for a sink that turns on.
    /// It tries the lock alone, and gives `None` where a reader holds it. Under
    /// the lock the backlog goes into the ring first, since its lines came before the boundary.
    pub fn replay(&mut self, from: Option<Seq>, before: Seq, room: Room) -> Option<Replay> {
        self.replay_without(from, before, &std::collections::BTreeSet::new(), room)
    }

    /// Like [`Writer::replay`], but leave out each seq of `sent`, which belongs to a live line that
    /// the sink already got. None of them counts as `unavailable`.
    pub fn replay_without(
        &mut self,
        from: Option<Seq>,
        before: Seq,
        sent: &std::collections::BTreeSet<u64>,
        room: Room,
    ) -> Option<Replay> {
        let ring = Arc::clone(&self.ring);
        let mut lines = ring.take()?;
        self.drain(&mut lines);
        self.held = lines.bytes;
        let from = from.map_or(1, Seq::value);
        let range = |entry: &&Arc<Entry>| {
            let v = entry.seq.0;
            (from..before.0).contains(&v) && !sent.contains(&v)
        };
        let mut kept = Vec::new();
        let (mut bytes, mut held, mut excluded) = (0_usize, 0_u64, 0_u64);
        for entry in lines.entries.iter().rev().filter(range) {
            held += 1;
            let more = bytes.saturating_add(entry.cost);
            // The first line past the room ends the replay, so it holds the newest lines with no
            // hole among them.
            if excluded == 0 && kept.len() < room.lines && more <= room.bytes {
                bytes = more;
                kept.push(Arc::clone(entry));
            } else {
                excluded += 1;
            }
        }
        drop(lines);
        kept.reverse();
        // Each seq of `sent` inside the range is no loss: the sink has that line.
        let skipped = u64::try_from(sent.range(from..before.0).count()).unwrap_or(u64::MAX);
        Some(Replay {
            lines: kept,
            unavailable: before
                .0
                .saturating_sub(from)
                .saturating_sub(skipped)
                .saturating_sub(held),
            excluded,
        })
    }

    /// A handle with which a producer of the binary counts a line that never reached the ring.
    #[must_use]
    pub fn lost(&self) -> Lost {
        Lost(Arc::clone(&self.ring))
    }

    /// End the writer: move the backlog into the ring where no reader holds it, and count the
    /// rest as lost. Where the thread ends in a panic, the ring says that it stopped. A drop does
    /// the same where nobody called this.
    pub fn close(mut self) -> Closed {
        self.finish()
    }

    /// Where `point` is the place that a test asked for, panic there.
    #[cfg(test)]
    fn fail(&self, point: Point) {
        assert!(
            self.fail_at != Some(point),
            "a test stopped the writer at {point:?}"
        );
    }

    /// Put a line into the ring, under its lock: evict, reserve, allocate, publish.
    fn publish(&mut self, lines: &mut Lines, line: NewLine, shape: Shape, want: usize) -> Pushed {
        if want > self.ring.bounds.room() {
            return self.busy();
        }
        self.evict(lines, want);
        lines.bytes = lines.bytes.saturating_add(want);
        self.held = self.held.max(lines.bytes);
        let accounted = lines.bytes + self.backlog_bytes;
        let entry = self.entry(line, shape, want, accounted);
        let seq = entry.seq;
        lines.entries.push_back(entry);
        self.published = seq.value();
        Pushed::Ring(seq)
    }

    /// Put a line into the backlog, while a reader holds the ring: admit, reserve, allocate,
    /// publish.
    fn aside(&mut self, line: NewLine, shape: Shape, want: usize) -> Pushed {
        let bounds = self.ring.bounds;
        if want > bounds.room()
            || self.backlog.len() >= bounds.backlog
            || self
                .held
                .saturating_add(self.backlog_bytes)
                .saturating_add(want)
                > bounds.bytes
        {
            return self.busy();
        }
        self.backlog_bytes += want;
        let accounted = self.held + self.backlog_bytes;
        let entry = self.entry(line, shape, want, accounted);
        let seq = entry.seq;
        self.backlog.push_back(entry);
        self.mirror();
        Pushed::Backlog(seq)
    }

    /// The entry of `line`, whose `cost` octets are reserved and `accounted` with the rest: the
    /// copy is made, then the seq is given.
    fn entry(&mut self, line: NewLine, shape: Shape, cost: usize, accounted: usize) -> Arc<Entry> {
        self.seen(Step::Reserved, accounted);
        #[cfg(test)]
        self.fail(Point::Reserved);
        let octets = shape.made(line.line, &self.ring, accounted);
        #[cfg(test)]
        self.fail(Point::Allocated);
        let seq = self.accept();
        Arc::new(Entry {
            seq,
            at_ms: u64::try_from(line.at_ms.value()).unwrap_or(0),
            level: line.level,
            target: line.target,
            place: line.place,
            line: octets,
            cost,
        })
    }

    /// The seq of the line that the ring accepts now.
    fn accept(&mut self) -> Seq {
        let seq = Seq(self.next);
        self.next = self.next.saturating_add(1);
        seq
    }

    /// Drop the oldest entries until the ring has a line free and room for `want` within the
    /// headroom.
    fn evict(&self, lines: &mut Lines, want: usize) {
        let bounds = self.ring.bounds;
        while lines.entries.len() >= bounds.lines
            || lines.bytes.saturating_add(want) > bounds.room()
        {
            let Some(oldest) = lines.entries.pop_front() else {
                break;
            };
            let cost = oldest.cost;
            #[cfg(test)]
            self.fail(Point::Evicted);
            drop(oldest);
            lines.bytes = lines.bytes.saturating_sub(cost);
            self.seen(Step::Evicted, lines.bytes + self.backlog_bytes);
        }
    }

    /// Move each line of the backlog into the ring, oldest first. A line at or below the last seq
    /// put into the ring is one that a panic left in both, and it leaves the backlog with no count.
    fn drain(&mut self, lines: &mut Lines) {
        while let Some(front) = self.backlog.front().map(Arc::clone) {
            let cost = front.cost;
            if front.seq.value() > self.published {
                let seq = front.seq.value();
                self.evict(lines, cost);
                lines.bytes = lines.bytes.saturating_add(cost);
                self.held = self.held.max(lines.bytes);
                lines.entries.push_back(front);
                self.published = seq;
                #[cfg(test)]
                self.fail(Point::Moved);
            }
            self.backlog.pop_front();
            self.backlog_bytes = self.backlog_bytes.saturating_sub(cost);
        }
        self.mirror();
    }

    fn busy(&self) -> Pushed {
        self.ring.lose(1);
        Pushed::Busy
    }

    fn finish(&mut self) -> Closed {
        if self.closed {
            return Closed { discarded: 0 };
        }
        self.closed = true;
        #[cfg(test)]
        {
            self.fail_at = None;
        }
        // A line that a panic left in the ring and in the backlog is in the ring, whether or not a
        // reader holds the lock now.
        while self
            .backlog
            .front()
            .is_some_and(|entry| entry.seq.value() <= self.published)
        {
            self.backlog.pop_front();
        }
        // A panic can have stopped a change of the backlog, so its octets are counted again.
        self.backlog_bytes = self
            .backlog
            .iter()
            .fold(0, |sum, entry| sum.saturating_add(entry.cost));
        let ring = Arc::clone(&self.ring);
        if let Some(mut lines) = ring.take() {
            self.drain(&mut lines);
            self.held = lines.bytes;
        }
        let discarded = u64::try_from(self.backlog.len()).unwrap_or(u64::MAX);
        self.backlog.clear();
        self.backlog_bytes = 0;
        self.mirror();
        ring.lose(discarded);
        if std::thread::panicking() {
            ring.stopped.store(true, Ordering::Release);
        }
        Closed { discarded }
    }

    /// Show a test how long the backlog is.
    fn mirror(&self) {
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        self.ring.hooks.waiting(self.backlog.len());
    }

    /// Record a step of the protocol for a test, with the octets counted then.
    fn seen(&self, step: Step, accounted: usize) {
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if !self.closed {
            self.ring.hooks.seen(step, accounted);
        }
        #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
        let _ = (step, accounted);
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

/// A handle that counts a line that never reached the ring, such as one that the pipe of the
/// binary had no room for.
#[derive(Clone, Debug)]
pub struct Lost(Arc<Ring>);

impl Lost {
    /// Count one line.
    pub fn count(&self) {
        self.0.lose(1);
    }
}

/// The end of the ring that the route reads.
#[derive(Clone, Debug)]
pub struct Reader {
    ring: Arc<Ring>,
}

impl Reader {
    #[must_use]
    pub fn epoch(&self) -> Epoch {
        self.ring.epoch
    }

    /// The lines that never reached the ring since the start.
    #[must_use]
    pub fn lost(&self) -> u64 {
        self.ring.lost.load(Ordering::Relaxed)
    }

    /// Whether the writer ended in a panic, so that no new line comes.
    #[must_use]
    pub fn stopped(&self) -> bool {
        self.ring.stopped.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests;
