//! The read of the ring: the lines that match a level, a span of time, a source, a text and a
//! cursor, newest first or oldest first, within a bound of lines and of octets.
//!
//! A read holds the lock of the ring while it scans the entries and copies the handles of those
//! that match, and lets go before the caller writes any JSON. It allocates nothing under the lock:
//! the search of a text lowers each line into a buffer that the read makes before the lock, of the
//! largest line that the ring holds.
//! A cursor is checked against the seqs that the ring holds before any arithmetic on it, so a
//! cursor that a client made up, such as seq 0 or `u64::MAX`, reads as any other.

use std::sync::{Arc, PoisonError};

use tadoru_core::UnixMillis;

use super::{Entry, Epoch, Level, Reader, Ring, Seq};
use crate::unsigned::unsigned_millis;

/// A place in the log of one run: the epoch of the run and the seq of a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cursor {
    epoch: Epoch,
    seq: Seq,
}

impl Cursor {
    #[must_use]
    pub const fn new(epoch: Epoch, seq: Seq) -> Self {
        Self { epoch, seq }
    }

    #[must_use]
    pub const fn epoch(self) -> Epoch {
        self.epoch
    }

    #[must_use]
    pub const fn seq(self) -> Seq {
        self.seq
    }

    /// The text of the cursor: the epoch as 16 lower-case hex digits, `-`, and the seq in decimal
    /// with no leading zero. Each cursor has this one text.
    #[must_use]
    pub fn text(self) -> String {
        format!("{:016x}-{}", self.epoch.value(), self.seq.value())
    }

    /// The cursor whose text is `text`, where it is one: exactly the form of [`Cursor::text`], with
    /// a seq of 1 or more. It reads octets with `get`, allocates nothing and never panics.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let octets = text.as_bytes();
        if octets.len() > CURSOR_TEXT {
            return None;
        }
        let (epoch, rest) = (octets.get(..16)?, octets.get(16..)?);
        let (&dash, digits) = rest.split_first()?;
        // A seq has no leading zero, so `0` alone, which is no seq, is refused too.
        if dash != b'-' || digits.is_empty() || digits.len() > 20 || digits.first() == Some(&b'0') {
            return None;
        }
        let mut value = 0_u64;
        for &octet in epoch {
            let digit = match octet {
                b'0'..=b'9' => octet - b'0',
                b'a'..=b'f' => octet - b'a' + 10,
                _ => return None,
            };
            value = (value << 4) | u64::from(digit);
        }
        let mut seq = 0_u64;
        for &octet in digits {
            if !octet.is_ascii_digit() {
                return None;
            }
            seq = seq.checked_mul(10)?.checked_add(u64::from(octet - b'0'))?;
        }
        Some(Self::new(Epoch::new(value), Seq::new(seq)))
    }
}

/// The longest text of a cursor: 16 hex digits, `-` and the 20 digits of `u64::MAX`.
const CURSOR_TEXT: usize = 37;

/// Where a read starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchor {
    /// The newest lines, newest first.
    Newest,
    /// The lines older than the cursor, newest first: a page of the past.
    Before(Cursor),
    /// The lines newer than the cursor, oldest first: a poll.
    After(Cursor),
}

/// The most lines of one read, from 1 to [`Limit::MAX`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit(u16);

impl Limit {
    pub const MAX: u16 = 1000;

    /// The limit of `lines`, where it is from 1 to [`Limit::MAX`].
    #[must_use]
    pub const fn new(lines: u16) -> Option<Self> {
        match lines {
            1..=Self::MAX => Some(Self(lines)),
            _ => None,
        }
    }

    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }
}

/// A text that a read keeps the lines of: the text that the query gave, with each letter of A to Z
/// in lower case. Only [`Text::new`] makes one, so it is in lower case and never empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Text(Box<str>);

impl Text {
    /// The text of `asked`, or `None` for an empty text, which keeps every line.
    #[must_use]
    pub fn new(asked: &str) -> Option<Self> {
        (!asked.is_empty()).then(|| Self(asked.to_ascii_lowercase().into_boxed_str()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `line`, with no line end, holds this text, with no case for the letters A to Z.
    /// Every other octet matches only itself. The line goes into `scratch` in lower case first, so
    /// a `scratch` with room for the line never grows. A line that is not UTF-8 is searched in each
    /// of its valid runs, so a match never spans an octet that the page shows as U+FFFD. Each
    /// search is the two-way search of the standard library, linear in the line and the text, and
    /// a line shorter than the text is passed over before any copy.
    pub(crate) fn found(&self, line: &[u8], scratch: &mut Vec<u8>) -> bool {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        if line.len() < self.0.len() {
            return false;
        }
        scratch.clear();
        scratch.extend(line.iter().map(u8::to_ascii_lowercase));
        match std::str::from_utf8(scratch) {
            Ok(text) => text.contains(&*self.0),
            Err(_) => scratch
                .utf8_chunks()
                .any(|chunk| chunk.valid().contains(&*self.0)),
        }
    }
}

/// A part of the server that a read keeps the lines of: a target, which keeps the lines of that
/// target and of each target under it at `::`. So `tadoru` keeps `tadoru` and `tadoru::listeners`,
/// and not `tadoru_core`. Case counts, as a target has one spelling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source(Box<str>);

impl Source {
    /// The source of `asked`, or `None` for an empty one, which keeps every line.
    #[must_use]
    pub fn new(asked: &str) -> Option<Self> {
        (!asked.is_empty()).then(|| Self(asked.into()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `target` is this source or a target under it.
    #[must_use]
    pub fn holds(&self, target: &str) -> bool {
        target
            .strip_prefix(&*self.0)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
    }
}

/// What a read asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    /// The quietest level to give: `Warn` gives warnings and errors.
    pub level: Level,
    /// The oldest time to give, in milliseconds since 1970. A bare number is not one:
    ///
    /// ```compile_fail
    /// use api::logs::{Anchor, Level, Limit, Query};
    /// let _ = Query {
    ///     level: Level::Info,
    ///     since_ms: Some(1_000_u64),
    ///     until_ms: None,
    ///     anchor: Anchor::Newest,
    ///     limit: Limit::new(1).unwrap(),
    ///     source: None,
    ///     text: None,
    /// };
    /// ```
    ///
    /// The same query with `UnixMillis` builds:
    ///
    /// ```
    /// use api::logs::{Anchor, Level, Limit, Query};
    /// let _ = Query {
    ///     level: Level::Info,
    ///     since_ms: Some(tadoru_core::UnixMillis::new(1_000)),
    ///     until_ms: None,
    ///     anchor: Anchor::Newest,
    ///     limit: Limit::new(1).unwrap(),
    ///     source: None,
    ///     text: None,
    /// };
    /// ```
    pub since_ms: Option<UnixMillis>,
    /// The newest time to give, in milliseconds since 1970, and not that time itself.
    pub until_ms: Option<UnixMillis>,
    pub anchor: Anchor,
    pub limit: Limit,
    /// The part of the server to give the lines of, or every part.
    pub source: Option<Source>,
    /// The text that each line to give holds, or none.
    pub text: Option<Text>,
}

impl Query {
    /// Whether `entry` matches, with `scratch` for the search of the text: the level, the time and
    /// the source first, and the text, the dearest, last.
    fn matches(&self, entry: &Entry, scratch: &mut Vec<u8>) -> bool {
        entry.level <= self.level
            && self
                .since_ms
                .is_none_or(|since| unsigned_millis(entry.at_ms) >= since)
            && self
                .until_ms
                .is_none_or(|until| unsigned_millis(entry.at_ms) < until)
            && self
                .source
                .as_ref()
                .is_none_or(|source| source.holds(&entry.target))
            && self
                .text
                .as_ref()
                .is_none_or(|text| text.found(entry.line(), scratch))
    }
}

/// What a read found. It holds the handles of its lines, so a line that the ring pushes out after
/// the read stays alive until the snapshot drops, and counts in the bound of the read.
#[derive(Clone, Debug)]
pub struct Snapshot {
    lines: Vec<Arc<Entry>>,
    more: bool,
    newest: Option<Seq>,
    oldest: Option<(Seq, u64)>,
    reset: bool,
    gap: u64,
    lost: u64,
    stopped: bool,
    epoch: Epoch,
    /// The anchor that the read used: `Newest` for a cursor of another epoch.
    anchor: Anchor,
}

impl Snapshot {
    /// The lines, in the order of the read: newest first for [`Anchor::Newest`] and
    /// [`Anchor::Before`], oldest first for [`Anchor::After`].
    #[must_use]
    pub fn lines(&self) -> &[Arc<Entry>] {
        &self.lines
    }

    /// Whether more lines match past the last one, in the direction of the read.
    #[must_use]
    pub const fn more(&self) -> bool {
        self.more
    }

    /// The newest seq that the ring held at the read. A read of [`Anchor::Newest`], and one of
    /// [`Anchor::After`] that found no more lines, looked at each line up to it, matched or not. A
    /// read of [`Anchor::Before`] did not.
    #[must_use]
    pub const fn newest(&self) -> Option<Seq> {
        self.newest
    }

    /// The seq to send in `after` at the next poll, so that the poll starts past each line that
    /// this read looked at, matched or not. After a cursor: the newest line of the page where more
    /// lines match, else the newest line of the ring, and never below the cursor. The newest lines:
    /// the newest line of the ring. Before a cursor: the newest line of the page. `None` where the
    /// ring and the page are empty. A page that the route cuts shorter takes the newest line that
    /// it writes instead.
    #[must_use]
    pub fn newer(&self) -> Option<Seq> {
        match self.anchor {
            Anchor::After(_) if self.more => self.lines.last().map(|entry| entry.seq),
            Anchor::After(cursor) => self.newest.max(Some(cursor.seq)),
            Anchor::Newest => self.newest,
            Anchor::Before(_) => self.lines.first().map(|entry| entry.seq),
        }
    }

    /// The seq and the time of the oldest line that the ring held at the read.
    #[must_use]
    pub const fn oldest(&self) -> Option<(Seq, u64)> {
        self.oldest
    }

    /// Whether the cursor was of another run, so the read gave the newest lines.
    #[must_use]
    pub const fn reset(&self) -> bool {
        self.reset
    }

    /// For [`Anchor::After`]: the lines that left the ring between the cursor and the oldest line
    /// that it still holds.
    #[must_use]
    pub const fn gap(&self) -> u64 {
        self.gap
    }

    /// The lines that never reached the ring since the start.
    #[must_use]
    pub const fn lost(&self) -> u64 {
        self.lost
    }

    /// Whether the writer ended in a panic. The read takes it before the lock, and the writer sets
    /// it after its last change under the lock, so a read that says so holds each line that the
    /// ring will ever hold.
    #[must_use]
    pub const fn stopped(&self) -> bool {
        self.stopped
    }

    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// The anchor that the read used: [`Anchor::Newest`] for a cursor of another epoch, whose
    /// page takes the rules of the newest page.
    #[must_use]
    pub const fn anchor(&self) -> Anchor {
        self.anchor
    }
}

impl Ring {
    /// The octets of the lines of one read, by their cost. The line that crosses the bound is the
    /// last one copied, so a read holds less than this and one line more.
    pub const SNAPSHOT_BYTES: usize = 1024 * 1024;
}

/// The entries of a read, by their index in the ring, and their direction.
struct Range {
    start: usize,
    end: usize,
    upward: bool,
    gap: u64,
}

impl Range {
    /// The entries that `anchor` names, of a ring of `len` entries with the seqs `oldest` to
    /// `newest`. Each cursor is compared with the two before any arithmetic, and each difference
    /// that the arithmetic takes is then below `len`.
    fn of(anchor: Anchor, len: usize, held: Option<(u64, u64)>) -> Self {
        let none = Self {
            start: 0,
            end: 0,
            upward: true,
            gap: 0,
        };
        let Some((oldest, newest)) = held else {
            return none;
        };
        debug_assert_eq!(
            usize::try_from(newest - oldest + 1).ok(),
            Some(len),
            "the seqs of the ring have a hole"
        );
        let index = |seq: u64| usize::try_from(seq - oldest).unwrap_or(len).min(len);
        match anchor {
            Anchor::Newest => Self {
                end: len,
                upward: false,
                ..none
            },
            Anchor::After(cursor) => {
                let seq = cursor.seq.value();
                if seq >= newest {
                    none
                } else if seq < oldest {
                    Self {
                        end: len,
                        gap: oldest - 1 - seq,
                        ..none
                    }
                } else {
                    Self {
                        start: index(seq).saturating_add(1).min(len),
                        end: len,
                        ..none
                    }
                }
            }
            Anchor::Before(cursor) => {
                let seq = cursor.seq.value();
                if seq <= oldest {
                    none
                } else if seq > newest {
                    Self {
                        end: len,
                        upward: false,
                        ..none
                    }
                } else {
                    Self {
                        end: index(seq),
                        upward: false,
                        ..none
                    }
                }
            }
        }
    }
}

impl Reader {
    /// Read the lines that `query` asks for, within its limit and 1 MiB of octets and one line
    /// more. It holds the lock of the ring only for the scan, and never writes JSON under it.
    #[must_use]
    pub fn read(&self, query: &Query) -> Snapshot {
        self.read_within(query, Ring::SNAPSHOT_BYTES)
    }

    /// [`Reader::read`] with a bound of octets of its own, for a test.
    pub(crate) fn read_within(&self, query: &Query, bound: usize) -> Snapshot {
        let ring = &self.ring;
        let (anchor, reset) = match query.anchor {
            Anchor::Before(cursor) | Anchor::After(cursor) if cursor.epoch != ring.epoch => {
                (Anchor::Newest, true)
            }
            anchor => (anchor, false),
        };
        let limit = usize::from(query.limit.value());
        // Made before the lock, so the read allocates nothing under it.
        let mut lines = Vec::with_capacity(limit);
        // The buffer of the search of a text: no line of the ring is longer than the cut, so it
        // never grows under the lock.
        let mut scratch = match query.text {
            Some(_) => Vec::with_capacity(ring.bounds.cut),
            None => Vec::new(),
        };
        #[cfg(test)]
        let room = scratch.capacity();
        // Before the lock: the writer sets it after its last change under the lock.
        let stopped = ring.stopped.load(std::sync::atomic::Ordering::Acquire);
        let held = ring.lines.lock().unwrap_or_else(PoisonError::into_inner);
        let entries = &held.entries;
        let newest = entries.back().map(|entry| entry.seq);
        let oldest = entries.front().map(|entry| (entry.seq, entry.at_ms));
        let range = Range::of(
            anchor,
            entries.len(),
            oldest.zip(newest).map(|((old, _), new)| (old.0, new.0)),
        );
        let span = entries
            .range(range.start..range.end.max(range.start))
            .filter(|entry| query.matches(entry, &mut scratch));
        let more = match range.upward {
            true => copied(span, limit, bound, &mut lines),
            false => copied(span.rev(), limit, bound, &mut lines),
        };
        drop(held);
        #[cfg(test)]
        tests::SCRATCH.set(Some((room, scratch.capacity())));
        Snapshot {
            lines,
            more,
            newest,
            oldest,
            reset,
            gap: range.gap,
            lost: ring.lost.load(std::sync::atomic::Ordering::Relaxed),
            stopped,
            epoch: ring.epoch,
            anchor,
        }
    }
}

/// Copy the handles of `found` into `lines` while they hold fewer than `limit` lines and fewer
/// than `bound` octets, and say whether one more line was found past them.
fn copied<'a>(
    found: impl Iterator<Item = &'a Arc<Entry>>,
    limit: usize,
    bound: usize,
    lines: &mut Vec<Arc<Entry>>,
) -> bool {
    let mut octets = 0_usize;
    for entry in found {
        if lines.len() >= limit || octets >= bound {
            return true;
        }
        octets = octets.saturating_add(entry.cost);
        lines.push(Arc::clone(entry));
    }
    false
}

#[cfg(test)]
mod tests;
