//! The open segment: its open with its head, its appends with the room of `fallocate`, its syncs,
//! and its seal with the trailer parts and the footer.
//!
//! Only the writer thread holds an open segment, so nothing here takes a lock. Each write goes
//! through the durable layer: the open is form 4 for the file and each folder above it, and each
//! append is form 3, a frame written at the end of the data and then an `fdatasync`.

use std::collections::HashSet;

use super::read::Scan;
use super::{MAX_INDEX_BYTES, MAX_SPAN_MS, Place, ROOM_STEP, Rule, name_bloom_add};
use crate::Column;
use crate::bands::{BANDS, band_of};
use crate::durable::{Appending, DurableError, Room, Tree};
use crate::frame::{
    self, Begin, Body, Head, HeadBound, IndexEntry, Kind, MAX_ENTRIES, MAX_NAME_BYTES, MAX_NAMES,
    MAX_PARTS, NAME_BLOOM_BYTES, Position, Read, Unwritable,
};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::segment::open";

/// What failed in a segment.
#[derive(Debug, thiserror::Error)]
pub enum SegmentError {
    #[error(transparent)]
    Durable(#[from] DurableError),
    #[error("a frame of the segment could not be written: {0}")]
    Unwritable(#[from] Unwritable),
    /// The hold that keeps a backup out could not be tried.
    #[error(transparent)]
    Store(#[from] crate::StoreError),
    /// An earlier write or sync of the segment failed, so the state of its end is not known.
    #[error("the segment {0} takes no more writes, because a write or a sync of it failed")]
    Broken(String),
    /// The head of a new segment found no room twice: the file stands under its number with no
    /// head, and [`HeadWaits::retry`] writes the head into the same file once room comes back.
    #[error("{0}")]
    HeadWaits(Box<HeadWaits>),
    /// A backup holds the lock that a segment written whole needs: the one record of a loss waits
    /// for it, and the start can be tried again once the backup ends.
    #[error("{0}")]
    BackupsHold(String),
    /// A read of a file of the log failed.
    #[error("a read of {} failed: {source}", path.display())]
    Read {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// The clock names a day that no path of the log can name.
    #[error("the clock at {0} ms names no day that a folder of the log can hold")]
    Clock(i64),
    /// The trailer did not hold together before a byte of it was written.
    #[error("the trailer of the segment {path} does not hold: {refusal}")]
    Trailer {
        path: String,
        refusal: frame::Refusal,
    },
}

impl SegmentError {
    /// Whether a step found no room, so nothing was written: the account of the log refused it,
    /// or the file system refused the room of a `fallocate` for want of room or of quota.
    #[must_use]
    pub fn is_no_room(&self) -> bool {
        matches!(self, Self::Durable(error) if finds_no_room(error))
    }
}

/// Why an append wrote nothing.
#[derive(Debug, thiserror::Error)]
pub enum AppendError {
    /// The segment cannot take the frame by a rule of the seal: the caller seals it, and appends
    /// the frame to the next segment.
    #[error("the segment seals first: {0:?}")]
    SealFirst(Rule),
    /// A frame of rows whose own rows span more than 24 hours of `at`: the caller splits it, as no
    /// segment can take it.
    #[error("the rows of the frame span {0} ms of their time, past 24 hours")]
    Span(i64),
    /// A frame of rows whose first id is not past the last id of the rows of the segment, which no
    /// scan reads as valid.
    #[error("the first id {first} of the frame is not past the last id {last} of the segment")]
    Ids { first: u64, last: u64 },
    #[error(transparent)]
    Segment(#[from] SegmentError),
}

/// The names of the rows of the open segment, with their bytes.
#[derive(Debug, Default)]
pub(crate) struct Names {
    pub(crate) set: HashSet<Box<str>>,
    pub(crate) bytes: usize,
}

impl Names {
    /// The names of `rows` that the set does not hold yet, and their bytes.
    fn new_of<'r>(&self, rows: &'r [frame::Row<'_>]) -> (HashSet<&'r str>, usize) {
        let mut fresh = HashSet::new();
        let mut bytes = 0;
        for name in rows.iter().filter_map(|row| row.name) {
            if !self.set.contains(name) && fresh.insert(name) {
                bytes += name.len();
            }
        }
        (fresh, bytes)
    }

    pub(crate) fn add(&mut self, name: &str) {
        if !self.set.contains(name) {
            self.bytes += name.len();
            self.set.insert(name.into());
        }
    }

    /// Add `name` where the names stay within the bounds of a trailer. Whether they do.
    pub(crate) fn try_add(&mut self, name: &str) -> bool {
        let fits = self.set.contains(name)
            || (self.set.len() < MAX_NAMES && self.bytes + name.len() <= MAX_NAME_BYTES);
        if fits {
            self.add(name);
        }
        fits
    }

    pub(crate) fn len(&self) -> usize {
        self.set.len()
    }

    /// The names in their order, as the trailer holds them.
    pub(crate) fn sorted(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.set.iter().map(AsRef::as_ref).collect();
        names.sort_unstable();
        names
    }
}

/// The step of the segment that failed last, which [`OpenSegment::repair`] undoes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failed {
    /// A write, whole or short: the bytes past `written_end` are not known.
    Write,
    /// A sync: the bytes past `durable_end` are not known.
    Sync,
    /// A cut, or a step of a repair: nothing brings the segment back.
    Lost,
}

/// What the open segment knows of its rows: their span of `at`, and their last id.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Rows {
    pub(crate) span: Option<(i64, i64)>,
    pub(crate) last_id: Option<u64>,
}

/// Whether `error` says that the room ran out and nothing changed: the account of the log refused
/// the step, or the file system refused the room of a `fallocate` for want of room or of quota. A
/// write that failed so can have written a part, so it is no such refusal.
fn finds_no_room(error: &DurableError) -> bool {
    match error {
        DurableError::NoRoom { .. } => true,
        DurableError::Failed {
            step: crate::durable::Step::Allocate,
            source,
            ..
        } => source.raw_os_error().is_some_and(|code| {
            code == rustix::io::Errno::NOSPC.raw_os_error()
                || code == rustix::io::Errno::DQUOT.raw_os_error()
        }),
        _ => false,
    }
}

/// A new segment whose head found no room: its file stands under its number, with no head, until
/// [`Self::retry`] writes the head into it.
#[derive(Debug)]
pub struct HeadWaits {
    segment: OpenSegment,
    head: Body<'static>,
    error: DurableError,
}

impl std::fmt::Display for HeadWaits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the head of {} waits for room: {}",
            self.segment.place.path(),
            self.error
        )
    }
}

impl HeadWaits {
    /// The number of the segment.
    #[must_use]
    pub(crate) const fn number(&self) -> u64 {
        self.segment.number
    }

    /// Write the head into the same file again: the segment, or the wait again where it still
    /// finds no room.
    ///
    /// # Errors
    ///
    /// [`SegmentError::HeadWaits`] where the head still finds no room, and else
    /// [`SegmentError::Broken`].
    pub(crate) fn retry(self) -> Result<OpenSegment, SegmentError> {
        let Self { segment, head, .. } = self;
        segment.head_again(head)
    }
}

/// The segment that the writer appends to.
#[derive(Debug)]
pub struct OpenSegment {
    pub(crate) place: Place,
    pub(crate) number: u64,
    pub(crate) opened_at: i64,
    /// The bound of its head.
    pub(crate) bound: HeadBound,
    pub(crate) file: Appending,
    pub(crate) written_end: u64,
    pub(crate) durable_end: u64,
    /// The end of the room that `fallocate` gave, or `None` where the file system has no such call.
    pub(crate) room_end: Option<u64>,
    pub(crate) next_frame: u32,
    pub(crate) entries: Vec<IndexEntry>,
    pub(crate) names: Names,
    pub(crate) rows: Rows,
    pub(crate) size_bound: u64,
    pub(crate) broken: bool,
    /// The step that broke the segment.
    pub(crate) failed: Option<Failed>,
    /// The bytes of the frames from `durable_end` to `written_end`, which a repair after a sync
    /// that failed writes again. Empty where they are not known, as for a segment that a start
    /// took up again before its first sync.
    pub(crate) tail: Vec<u8>,
}

impl OpenSegment {
    /// Open the segment `place` as the segment `number` of the store `store`, at `now`: the file
    /// and each folder above it by form 4, room for its first frames, and its head, synced. No
    /// append counts before this returns. `size_bound` is the size at which it seals, in bytes.
    ///
    /// # Errors
    ///
    /// The step of the durable layer that failed, such as a name that stands already. Where the
    /// file stands and its head failed twice, [`SegmentError::Broken`].
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn open(
        tree: &Tree,
        place: Place,
        number: u64,
        store: [u8; 16],
        now: i64,
        size_bound: u64,
    ) -> Result<Self, SegmentError> {
        Self::open_with(
            tree,
            place,
            number,
            store,
            (now, size_bound),
            HeadBound::Unknown,
        )
    }

    /// [`Self::open`], with `bound` in its head, at `now` and with the size bound of the pair.
    ///
    /// # Errors
    ///
    /// As [`Self::open`]: a head that found no room twice is [`SegmentError::Broken`] too.
    pub fn open_with(
        tree: &Tree,
        place: Place,
        number: u64,
        store: [u8; 16],
        at: (i64, u64),
        bound: HeadBound,
    ) -> Result<Self, SegmentError> {
        Self::open_or_wait(tree, place, number, store, at, bound).map_err(|error| match error {
            SegmentError::HeadWaits(waits) => SegmentError::Broken(format!(
                "{}: the head: {}",
                waits.segment.place.path(),
                waits.error
            )),
            error => error,
        })
    }

    /// [`Self::open_with`], where a head that finds no room twice gives
    /// [`SegmentError::HeadWaits`]: the file stands under its number, and the caller writes its
    /// head again once room comes back, so no second file takes the number.
    ///
    /// # Errors
    ///
    /// As [`Self::open_with`], and [`SegmentError::HeadWaits`].
    pub(crate) fn open_or_wait(
        tree: &Tree,
        place: Place,
        number: u64,
        store: [u8; 16],
        (now, size_bound): (i64, u64),
        bound: HeadBound,
    ) -> Result<Self, SegmentError> {
        let head = Body::Head(Head {
            store,
            segment: number,
            opened_at: now,
            bound,
        });
        // The room of the head before the file is made, so a refusal leaves no file.
        let head_len = frame::write(0, &head).map_or(0, |bytes| bytes.len() as u64);
        tree.fits_new(&place.path(), head_len)?;
        let file = tree.create(&place.path())?;
        let mut segment = Self {
            place,
            number,
            opened_at: now,
            bound,
            file,
            written_end: 0,
            durable_end: 0,
            room_end: Some(0),
            next_frame: 0,
            entries: Vec::new(),
            names: Names::default(),
            rows: Rows::default(),
            size_bound,
            broken: false,
            failed: None,
            tail: Vec::new(),
        };
        // The file stands from here on: a head that failed is repaired once, and a second failure
        // is `Broken`, so the caller never makes a second file of the same number. A second
        // failure for room keeps the file and its number for a later try of the same head.
        if let Err(error) = segment.append(&head) {
            tracing::warn!(target: TARGET, segment = %place.path(), %error, "the write of the head of a segment failed, and goes again");
            return segment.head_again(head);
        }
        segment.sync_head()
    }

    /// The broken segment of a head that failed with `error`.
    fn broken_head(&self, error: &dyn std::fmt::Display) -> SegmentError {
        SegmentError::Broken(format!("{}: the head: {error}", self.place.path()))
    }

    /// Repair the file of a head that failed, and write `head` again: a failure for room keeps
    /// the file, with its number, as [`SegmentError::HeadWaits`], and any other is `Broken`.
    fn head_again(mut self, head: Body<'static>) -> Result<Self, SegmentError> {
        if let Err(again) = self.repair() {
            return Err(self.broken_head(&again));
        }
        match self.append(&head) {
            Ok(_) => self.sync_head(),
            Err(AppendError::Segment(SegmentError::Durable(error))) if finds_no_room(&error) => {
                tracing::warn!(target: TARGET, segment = %self.place.path(), %error, "the head of a segment found no room, and waits for room");
                if let Err(again) = self.repair() {
                    return Err(self.broken_head(&again));
                }
                Err(SegmentError::HeadWaits(Box::new(HeadWaits {
                    segment: self,
                    head,
                    error,
                })))
            }
            Err(again) => Err(self.broken_head(&again)),
        }
    }

    /// Sync the head that the segment holds: a sync that fails is repaired once.
    fn sync_head(mut self) -> Result<Self, SegmentError> {
        if let Err(error) = self.sync() {
            tracing::warn!(target: TARGET, segment = %self.place.path(), %error, "the sync of the head of a segment failed, and goes again");
            if let Err(again) = self.repair() {
                return Err(self.broken_head(&again));
            }
        }
        tracing::debug!(target: TARGET, segment = %self.place.path(), number = self.number, "a segment opened");
        Ok(self)
    }

    /// When the writer opened the segment, from its head.
    #[must_use]
    #[cfg_attr(
        not(feature = "bench-internals"),
        allow(dead_code, reason = "the benches read it")
    )]
    pub const fn opened_at(&self) -> i64 {
        self.opened_at
    }

    /// The bound of its head.
    #[must_use]
    pub const fn bound(&self) -> HeadBound {
        self.bound
    }

    /// Its head, which names the store `store`.
    #[must_use]
    pub const fn head(&self, store: [u8; 16]) -> Head {
        Head {
            store,
            segment: self.number,
            opened_at: self.opened_at,
            bound: self.bound,
        }
    }

    /// The newest segment of a start, which takes the appends again: its head, its file, the end
    /// of its last valid frame, and what its scan found. Its next frame takes a number from
    /// `floor`, past each frame that a seal counted.
    pub(crate) fn resume(
        place: Place,
        head: Head,
        file: Appending,
        written_end: u64,
        scan: Scan,
        floor: u32,
        size_bound: u64,
    ) -> Self {
        Self {
            place,
            number: head.segment,
            opened_at: head.opened_at,
            bound: head.bound,
            file,
            written_end,
            durable_end: 0,
            room_end: Some(written_end),
            next_frame: floor.max(scan.next_frame),
            entries: scan.entries,
            names: scan.names,
            rows: scan.rows,
            size_bound,
            broken: false,
            failed: None,
            tail: Vec::new(),
        }
    }

    #[must_use]
    pub const fn place(&self) -> Place {
        self.place
    }

    /// The number of the segment in the log, from its head.
    #[must_use]
    pub const fn number(&self) -> u64 {
        self.number
    }

    /// The end of the last frame that a sync covered.
    #[must_use]
    pub const fn durable_end(&self) -> u64 {
        self.durable_end
    }

    /// The index of the frames written so far, the head first.
    #[must_use]
    pub fn entries(&self) -> &[IndexEntry] {
        &self.entries
    }

    /// The last id of the rows of the segment.
    #[must_use]
    pub const fn last_id(&self) -> Option<u64> {
        self.rows.last_id
    }

    /// Whether the segment holds a frame past its head.
    fn holds_more_than_its_head(&self) -> bool {
        self.entries.iter().any(|entry| entry.kind != Kind::Head)
    }

    /// Rule 1: the UTC day of `now` is later than the day of the segment. A step back of the clock
    /// never seals by it.
    #[must_use]
    pub fn due(&self, now: i64) -> Option<Rule> {
        (now >= self.place.day_start().saturating_add(super::DAY_MS)).then_some(Rule::Day)
    }

    /// Whether a row of `at` keeps the span of `at` of the rows of the segment within 24 hours, so
    /// a writer can end a frame of rows before the row that would pass it.
    #[must_use]
    pub fn span_takes(&self, at: i64) -> bool {
        match self.rows.span {
            None => true,
            Some((least, most)) => {
                i128::from(most.max(at)) - i128::from(least.min(at)) <= i128::from(MAX_SPAN_MS)
            }
        }
    }

    /// Whether the segment takes each of `bodies`, which hold no rows, as its next frames, by
    /// every rule of the seal, so a start can choose before it writes any of them.
    pub(crate) fn takes(&self, bodies: &[Body<'_>]) -> bool {
        let mut end = self.written_end;
        let mut entries = self.entries.len();
        let mut more = self.holds_more_than_its_head();
        let mut number = self.next_frame;
        for body in bodies {
            let Ok(len) = frame::write(number, body).map(|bytes| bytes.len() as u64) else {
                return false;
            };
            entries += 1;
            let index = entries > MAX_ENTRIES
                || entries * std::mem::size_of::<IndexEntry>() > MAX_INDEX_BYTES;
            let size = more && end.saturating_add(len) > self.size_bound;
            let Some(next) = number.checked_add(1 + MAX_PARTS) else {
                return false;
            };
            if index || size || self.broken {
                return false;
            }
            end += len;
            more = true;
            number = next - MAX_PARTS;
        }
        true
    }

    /// The rule by which the segment cannot take `body` as its next frame, if any: the numbers of
    /// its frames, its size, its index, the span of its rows, or its dictionary of names. None also
    /// for a body that cannot be written, which an append refuses on its own.
    pub(crate) fn seal_rule(&self, body: &Body<'_>) -> Option<Rule> {
        if self.next_frame.checked_add(1 + MAX_PARTS).is_none() {
            return Some(Rule::Index);
        }
        let len = frame::write(self.next_frame, body).ok()?.len() as u64;
        self.refuses(body, len)
    }

    /// The least time of the rows of the segment, where it holds a row.
    #[must_use]
    pub(crate) fn least_at(&self) -> Option<i64> {
        self.rows.span.map(|(least, _)| least)
    }

    /// The rule by which the segment cannot take `body`, a frame of `len` bytes, if any: its size,
    /// its index, the span of its rows, or its dictionary of names. A segment of its head alone
    /// takes any frame by its size and its names, and one with no row takes any frame of rows that
    /// spans 24 hours at most.
    fn refuses(&self, body: &Body<'_>, len: u64) -> Option<Rule> {
        let more = self.holds_more_than_its_head();
        if more && self.written_end.saturating_add(len) > self.size_bound {
            return Some(Rule::Size);
        }
        let entries = self.entries.len() + 1;
        if entries > MAX_ENTRIES || entries * std::mem::size_of::<IndexEntry>() > MAX_INDEX_BYTES {
            return Some(Rule::Index);
        }
        let Body::Rows(rows) = body else {
            return None;
        };
        let least = rows.iter().map(|row| row.at).min().unwrap_or(0);
        let most = rows.iter().map(|row| row.at).max().unwrap_or(0);
        if !(self.span_takes(least) && self.span_takes(most)) {
            return Some(Rule::Span);
        }
        let (fresh, bytes) = self.names.new_of(rows);
        if self.names.len() + fresh.len() > MAX_NAMES
            || self.names.bytes.saturating_add(bytes) > MAX_NAME_BYTES
        {
            return Some(Rule::Dictionary);
        }
        None
    }

    pub(super) fn live(&self) -> Result<(), SegmentError> {
        match self.broken {
            true => Err(SegmentError::Broken(self.place.path())),
            false => Ok(()),
        }
    }

    /// Append `body` as the next frame, at the end of the data, with no sync: form 3 before its
    /// sync. The room of `fallocate` grows first, a step of 8 MiB at a time, where the frame passes
    /// it. Where a rule of the seal refuses the frame, or the room cannot grow, nothing is written.
    /// The position of the frame in the log.
    ///
    /// # Errors
    ///
    /// [`AppendError::SealFirst`] with its rule, a frame of rows whose ids do not follow the rows of
    /// the segment, a body that cannot be written, or the write that failed: the segment then
    /// takes no more writes.
    pub fn append(&mut self, body: &Body<'_>) -> Result<Position, AppendError> {
        #[cfg(test)]
        let appended = self.append_with(body, || true, || {});
        #[cfg(not(test))]
        let appended = self.append_with(body, || true);
        appended?.ok_or_else(|| AppendError::Segment(SegmentError::Broken(self.place.path())))
    }

    /// [`Self::append`], where `accept` says yes once the frame is encoded and the rules of the
    /// seal let it in, before any room is taken or any byte is written. Where it says no, nothing
    /// is written, and the answer is `None`. A test build runs `encoded` right after the encode.
    ///
    /// # Errors
    ///
    /// As [`Self::append`].
    pub(crate) fn append_with(
        &mut self,
        body: &Body<'_>,
        accept: impl FnOnce() -> bool,
        #[cfg(test)] encoded: impl FnOnce(),
    ) -> Result<Option<Position>, AppendError> {
        self.live()?;
        // The trailer takes numbers after the frames: a segment whose numbers run out seals.
        let Some(next) = self.next_frame.checked_add(1 + MAX_PARTS) else {
            return Err(AppendError::SealFirst(Rule::Index));
        };
        let bytes = frame::write(self.next_frame, body).map_err(SegmentError::from)?;
        #[cfg(test)]
        encoded();
        let len = bytes.len() as u64;
        if let Body::Rows(rows) = body {
            let least = rows.iter().map(|row| row.at).min().unwrap_or(0);
            let most = rows.iter().map(|row| row.at).max().unwrap_or(0);
            let span = most.saturating_sub(least);
            if span > MAX_SPAN_MS {
                return Err(AppendError::Span(span));
            }
        }
        if let Some(rule) = self.refuses(body, len) {
            return Err(AppendError::SealFirst(rule));
        }
        let entry = self.entry_of(&bytes)?;
        if let (Kind::Rows, Some(last)) = (entry.kind, self.rows.last_id)
            && entry.first_id <= last
        {
            return Err(AppendError::Ids {
                first: entry.first_id,
                last,
            });
        }
        if !accept() {
            return Ok(None);
        }
        self.grow(len)?;
        if let Err(error) = self.file.write_at(self.written_end, &bytes) {
            // A refusal for room wrote nothing, also one of the file system at the `fallocate` of
            // the write: the segment stays live, by the same rule as [`SegmentError::is_no_room`].
            if !finds_no_room(&error) {
                self.break_at(Failed::Write);
            }
            return Err(SegmentError::from(error).into());
        }
        if self.durable_end + self.tail.len() as u64 == self.written_end {
            self.tail.extend_from_slice(&bytes);
        }
        self.written_end += len;
        self.add(entry, body);
        let position = Position {
            segment: self.number,
            frame: self.next_frame,
        };
        self.next_frame = next - MAX_PARTS;
        Ok(Some(position))
    }

    /// The room of `fallocate` for `len` bytes more, where the file system gives it.
    fn grow(&mut self, len: u64) -> Result<(), SegmentError> {
        let Some(room_end) = self.room_end else {
            return Ok(());
        };
        let end = self.written_end.saturating_add(len);
        if end <= room_end {
            return Ok(());
        }
        let steps = (end - room_end).div_ceil(ROOM_STEP);
        let more = steps.saturating_mul(ROOM_STEP);
        // A step of room that would leave no room for the frame is not taken: the write allocates
        // the frame alone.
        if !self
            .file
            .fits_room(room_end.saturating_add(more), self.written_end, len)
        {
            return Ok(());
        }
        self.room_end = match self.file.allocate(room_end, more) {
            Ok(Room::Given) => Some(room_end.saturating_add(more)),
            Ok(Room::Unsupported) => None,
            // At the bound the step does not fit: the write allocates the frame alone.
            Err(error) if error.is_no_room() => Some(room_end),
            Err(error) => return Err(error.into()),
        };
        Ok(())
    }

    /// The entry of the index of the frame `bytes`, as the frame reads back.
    fn entry_of(&self, bytes: &[u8]) -> Result<IndexEntry, SegmentError> {
        let mut unpacked = Vec::new();
        let read = frame::read(bytes, 0, frame::Before::default(), &mut unpacked);
        match read {
            Ok(Read::Valid { header, body }) => Ok(entry(self.written_end, &header, &body)),
            Ok(Read::Unsupported(_)) => Err(SegmentError::Unwritable(Unwritable::Differs)),
            Err(refusal) => Err(SegmentError::Unwritable(Unwritable::Refused(refusal))),
        }
    }

    /// Count the frame of `entry` and `body` into what the segment holds.
    fn add(&mut self, entry: IndexEntry, body: &Body<'_>) {
        if let Body::Rows(rows) = body {
            for name in rows.iter().filter_map(|row| row.name) {
                self.names.add(name);
            }
            self.rows.span = Some(match self.rows.span {
                None => (entry.min_at, entry.max_at),
                Some((least, most)) => (least.min(entry.min_at), most.max(entry.max_at)),
            });
            self.rows.last_id = Some(entry.last_id);
        }
        self.entries.push(entry);
    }

    /// Append `body` where the scan of a start found a torn tail, at the end of the last valid
    /// frame, then cut the file after it and sync once. A cut of the power before the sync leaves
    /// the torn tail, which the next start repairs again, or the frame: never neither.
    ///
    /// # Errors
    ///
    /// As [`OpenSegment::append`], or the cut or the sync that failed.
    pub(crate) fn append_over_tail(&mut self, body: &Body<'_>) -> Result<Position, AppendError> {
        let position = self.append(body)?;
        self.cut_tail()?;
        Ok(position)
    }

    /// Cut the file at the end of the last frame written, and sync it. The cut frees the room of
    /// `fallocate` past it, so the next frame grows the room again from there.
    ///
    /// # Errors
    ///
    /// The cut or the sync that failed: the segment then takes no more writes.
    pub(crate) fn cut_tail(&mut self) -> Result<(), SegmentError> {
        self.live()?;
        if let Err(error) = self.file.cut(self.written_end) {
            self.break_at(Failed::Lost);
            return Err(error.into());
        }
        if self.room_end.is_some() {
            self.room_end = Some(self.written_end);
        }
        self.sync()
    }

    /// Append the start of a run of the process, whose first id is `first_id`, at `at`, and sync
    /// it, so that it is on the disk before this returns. The writer calls it before the intake
    /// gives the first id of a run, so a start finds the ids of a run that crashed before any of
    /// its rows reached the disk.
    ///
    /// # Errors
    ///
    /// As [`OpenSegment::append`] and [`OpenSegment::sync`].
    pub fn append_start(&mut self, first_id: u64, at: i64) -> Result<Position, AppendError> {
        let position = self.append(&Body::Start(Begin { first_id, at }))?;
        self.sync()?;
        Ok(position)
    }

    /// Put every frame written so far on the disk, with `fdatasync`: the end of form 3.
    ///
    /// # Errors
    ///
    /// The sync that failed: the segment then takes no more writes.
    pub fn sync(&mut self) -> Result<(), SegmentError> {
        self.live()?;
        if let Err(error) = self.file.sync_data() {
            self.break_at(Failed::Sync);
            return Err(error.into());
        }
        self.durable_end = self.written_end;
        self.tail.clear();
        Ok(())
    }

    /// The segment takes no more writes, after `failed`, until a repair.
    pub(crate) fn break_at(&mut self, failed: Failed) {
        self.broken = true;
        self.failed = Some(match self.failed {
            Some(Failed::Lost) => Failed::Lost,
            _ => failed,
        });
    }

    /// The bytes of the frames that no sync covers, which the segment keeps for a repair.
    #[must_use]
    pub fn unsynced_bytes(&self) -> usize {
        self.tail.len()
    }

    /// Bring the segment back after the write or the sync that failed, so it takes writes again.
    /// After a write, whole or short, it cuts the file back to the end of the last frame written:
    /// the caller writes that frame again. After a sync, the state of the bytes since the last
    /// sync is not known: it cuts the file back to that sync, writes every frame since then again
    /// from memory at the same place, and syncs again. A segment that is not broken changes
    /// nothing.
    ///
    /// # Errors
    ///
    /// The cut, the write or the second sync that failed, or a segment whose frames since its last
    /// sync are not in memory: the segment then takes no write again.
    pub fn repair(&mut self) -> Result<(), SegmentError> {
        if !self.broken {
            return Ok(());
        }
        let (back_to, synced) = match self.failed {
            Some(Failed::Write) => (self.written_end, false),
            Some(Failed::Sync) if self.durable_end + self.tail.len() as u64 == self.written_end => {
                (self.durable_end, true)
            }
            _ => return Err(SegmentError::Broken(self.place.path())),
        };
        let mut repaired = self.file.cut(back_to);
        if synced {
            repaired = repaired
                .and_then(|()| match self.tail.is_empty() {
                    true => Ok(()),
                    false => self.file.write_at(back_to, &self.tail),
                })
                .and_then(|()| self.file.sync_data());
        }
        if let Err(error) = repaired {
            self.break_at(Failed::Lost);
            return Err(error.into());
        }
        if self.room_end.is_some() {
            self.room_end = Some(self.written_end);
        }
        if synced {
            self.durable_end = self.written_end;
            self.tail.clear();
        }
        self.broken = false;
        self.failed = None;
        tracing::warn!(target: TARGET, segment = %self.place.path(), at = back_to,
            "a write or a sync of the query log failed, and the segment was cut back and written again");
        Ok(())
    }
}

/// The entry of the index of a frame at `offset` that reads as `header` and `body`.
pub(crate) fn entry(offset: u64, header: &frame::Header, body: &Body<'_>) -> IndexEntry {
    let mut entry = IndexEntry {
        kind: header.kind,
        number: header.number,
        offset,
        length: header.frame_len() as u32,
        first_id: 0,
        last_id: 0,
        min_at: 0,
        max_at: 0,
        min_elapsed_us: 0,
        max_elapsed_us: 0,
        rows: 0,
        with_name: 0,
        with_client: 0,
        name_bloom: [0; NAME_BLOOM_BYTES],
        client_bloom: [0; frame::BLOOM_BYTES],
        bands: [0; BANDS],
    };
    if let Body::Rows(rows) = body {
        entry.first_id = header.first_id;
        entry.last_id = header.last_id;
        entry.min_at = header.min_at;
        entry.max_at = header.max_at;
        entry.min_elapsed_us = header.min_elapsed_us;
        entry.max_elapsed_us = header.max_elapsed_us;
        entry.rows = header.rows;
        entry.client_bloom = header.client_bloom;
        for row in rows {
            if let Some(name) = row.name {
                name_bloom_add(&mut entry.name_bloom, name);
            }
            entry.with_name += u32::from(holds(row, Column::Name));
            entry.with_client += u32::from(holds(row, Column::Client));
            entry.bands[band_of(row.elapsed_us.into())] += 1;
        }
    }
    entry
}

/// Whether `row` holds a field of `column`. The name is the name, the upstream, the rule and the
/// name of a block, the chain and the path. The client is the client with its address, its name
/// and its group, the address it came through, the group of a block and the transport. Every
/// other field, the list of a block too, is of neither.
pub(crate) const fn holds(row: &frame::Row<'_>, column: Column) -> bool {
    match column {
        Column::Name => {
            row.name.is_some()
                || row.upstream.is_some()
                || row.block_rule.is_some()
                || row.block_name.is_some()
                || row.chain.is_some()
                || row.path.is_some()
        }
        Column::Client => {
            row.client.is_some()
                || row.via.is_some()
                || row.block_group.is_some()
                || row.transport.is_some()
        }
    }
}

/// Empty each field of `column` in `row`, as [`holds`] names them. Whether it held one.
pub(crate) fn clear_column(row: &mut frame::Row<'_>, column: Column) -> bool {
    let held = holds(row, column);
    match column {
        Column::Name => {
            row.name = None;
            row.upstream = None;
            row.block_rule = None;
            row.block_name = None;
            row.chain = None;
            row.path = None;
        }
        Column::Client => {
            row.client = None;
            row.via = None;
            row.block_group = None;
            row.transport = None;
        }
    }
    held
}
