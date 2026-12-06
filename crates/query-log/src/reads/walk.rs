//! What a page holds while it walks the log: its snapshot, its copy of the first level of the
//! index, its one descriptor of a segment, and its counts. Also the decode of a frame and of a chunk.

use std::io;
use std::time::Instant;

use super::owned::{Owned, Texts};
use super::trailer::sealed_entries;
use super::{Ask, Bounds, Busy, Published, ReadError, Reads, View};
use crate::durable::DurableError;
use crate::frame::{self, Before, Body, Envelope, FIXED_BYTES, IndexEntry, Kind, MAX_FRAME, Read};
use crate::index::{CacheFull, Copied, SegmentEntry};
use crate::page::Direction;
use crate::segment::{First, Footing, Reading, SegmentError, entry, first, footing};

/// Why a walk stopped short of its page.
#[derive(Debug)]
pub(super) enum Fault {
    /// A segment of the copy went before the walk opened it: its file is gone, or names another
    /// segment.
    Gone,
    /// The head of a segment does not read: the walk counts its rows as unreadable.
    Headless,
    /// The budget of the page ended inside the walk of the frames of a segment, which gives no
    /// index.
    Interrupted,
    Read(ReadError),
}

/// What the walks of one page spent: a walk that starts again goes on from it.
#[derive(Debug)]
pub(super) struct Spent {
    started: Instant,
    /// The rows that the page examined.
    examined: usize,
    /// The frames and chunks that it decoded.
    decodes: usize,
}

impl Spent {
    pub(super) fn new() -> Self {
        Self {
            started: Instant::now(),
            examined: 0,
            decodes: 0,
        }
    }

    /// Whether a bound of `bounds` stops the page before its next decode: its rows, or its time,
    /// checked between frames once one frame decoded.
    fn reached(&self, bounds: &Bounds) -> bool {
        self.examined >= bounds.examined || self.out_of_time(bounds)
    }

    /// Whether the time of `bounds` is up, checked once one frame decoded.
    fn out_of_time(&self, bounds: &Bounds) -> bool {
        self.decodes > 0 && self.started.elapsed() >= bounds.time
    }
}

impl From<ReadError> for Fault {
    fn from(error: ReadError) -> Self {
        Self::Read(error)
    }
}

impl From<SegmentError> for Fault {
    fn from(error: SegmentError) -> Self {
        Self::Read(error.into())
    }
}

impl From<DurableError> for Fault {
    fn from(error: DurableError) -> Self {
        Self::Read(SegmentError::from(error).into())
    }
}

impl From<CacheFull> for Fault {
    fn from(_: CacheFull) -> Self {
        Self::Read(ReadError::Busy(Busy::Cache))
    }
}

/// A frame of rows that the walk can decode: its segment, its place in the file and its ranges.
#[derive(Debug, Clone, Copy)]
pub(super) struct FrameRef {
    pub(super) segment: u64,
    number: u32,
    offset: u64,
    length: u32,
    pub(super) first_id: u64,
    pub(super) last_id: u64,
    pub(super) min_at: i64,
    pub(super) max_at: i64,
    rows: u32,
}

impl FrameRef {
    pub(super) const fn of(segment: u64, entry: &IndexEntry) -> Self {
        Self {
            segment,
            number: entry.number,
            offset: entry.offset,
            length: entry.length,
            first_id: entry.first_id,
            last_id: entry.last_id,
            min_at: entry.min_at,
            max_at: entry.max_at,
            rows: entry.rows,
        }
    }
}

/// The ranges of a chunk of rows that wait.
#[derive(Debug, Clone, Copy)]
pub(super) struct ChunkRef {
    pub(super) at: usize,
    pub(super) first_id: u64,
    pub(super) last_id: u64,
    pub(super) min_at: i64,
    pub(super) max_at: i64,
}

/// The rank of the place `(at, id)` in the order of `way`: a larger rank comes first in the walk.
pub(super) const fn rank(way: Direction, at: i64, id: i64) -> u128 {
    let bits = ((((at as u64) ^ (1 << 63)) as u128) << 64) | (((id as u64) ^ (1 << 63)) as u128);
    match way {
        Direction::Descending => bits,
        Direction::Ascending => !bits,
    }
}

/// The place `(at, id)` of a rank in the order of `way`.
pub(super) const fn place(way: Direction, rank: u128) -> (i64, i64) {
    let bits = match way {
        Direction::Descending => rank,
        Direction::Ascending => !rank,
    };
    (
        (((bits >> 64) as u64) ^ (1 << 63)) as i64,
        ((bits as u64) ^ (1 << 63)) as i64,
    )
}

/// A page that walks the log.
pub(super) struct Walk<'w, C> {
    reads: &'w Reads,
    published: &'w Published<C>,
    view: &'w View<'w, C>,
    pub(super) ask: &'w Ask<'w>,
    pub(super) bounds: Bounds,
    pass_gone: bool,
    pub(super) copied: Copied,
    /// The last id of the snapshot: the walk holds no row past it.
    pub(super) ceiling: u64,
    /// The largest id that the log gave a row, which never falls: a cursor past it is of
    /// another log.
    pub(super) issued: u64,
    /// The one descriptor of a segment that the walk holds, with its number and its head.
    reading: Option<(u64, Reading, First)>,
    spent: &'w mut Spent,
    pub(super) unreadable: u64,
}

impl<'w, C> Walk<'w, C> {
    /// The walk of `ask` on `published`, with a copy of the segments of its range that the
    /// snapshot does not hold. Where `pass_gone`, a segment that went is passed over. The walk
    /// goes on from what the page `spent` before it.
    pub(super) fn new(
        reads: &'w Reads,
        published: &'w Published<C>,
        view: &'w View<'w, C>,
        ask: &'w Ask<'w>,
        bounds: Bounds,
        pass_gone: bool,
        spent: &'w mut Spent,
    ) -> Self {
        let (from, to) = (ask.from, ask.to);
        let open = published.open;
        let copied = reads.catalog.copy(open, |segment| {
            open.is_none_or(|open| segment.number < open)
                && segment.max_at >= from
                && segment.min_at <= to
        });
        let waiting = published
            .chunks
            .last()
            .and_then(|chunk| view(chunk).last().map(|row| row.id));
        let ceiling = waiting.max(published.synced).unwrap_or(0);
        Self {
            reads,
            published,
            view,
            ask,
            bounds,
            pass_gone,
            copied,
            ceiling,
            issued: published.issued.max(ceiling),
            reading: None,
            spent,
            unreadable: 0,
        }
    }

    pub(super) const fn published(&self) -> &'w Published<C> {
        self.published
    }

    /// Whether a bound stops the walk before its next decode: its rows, or its time, checked
    /// between frames once one frame decoded.
    pub(super) fn bound_reached(&self) -> bool {
        self.spent.reached(&self.bounds)
    }

    /// The chunks of rows that wait, with their ranges, past the synced id.
    pub(super) fn chunks(&self) -> Vec<ChunkRef> {
        let synced = self.published.synced;
        let mut refs = Vec::new();
        for (at, chunk) in self.published.chunks.iter().enumerate() {
            let rows = (self.view)(chunk);
            let mut kept = rows
                .iter()
                .filter(|row| synced.is_none_or(|synced| row.id > synced));
            let Some(row) = kept.next() else {
                continue;
            };
            let mut range = ChunkRef {
                at,
                first_id: row.id,
                last_id: row.id,
                min_at: row.at,
                max_at: row.at,
            };
            for row in kept {
                range.first_id = range.first_id.min(row.id);
                range.last_id = range.last_id.max(row.id);
                range.min_at = range.min_at.min(row.at);
                range.max_at = range.max_at.max(row.at);
            }
            refs.push(range);
        }
        refs
    }

    /// The frames of rows of the open segment of the snapshot.
    pub(super) fn open_frames(&self) -> Vec<FrameRef> {
        let Some(open) = self.published.open else {
            return Vec::new();
        };
        self.published
            .frames
            .iter()
            .flat_map(|frames| frames.iter())
            .filter(|entry| entry.kind == Kind::Rows)
            .map(|entry| FrameRef::of(open, entry))
            .collect()
    }

    /// `Ok(None)` for a segment that went, where the walk passes such a segment over.
    fn passed<T>(&self, result: Result<T, Fault>) -> Result<Option<T>, Fault> {
        match result {
            Err(Fault::Gone) if self.pass_gone => Ok(None),
            other => other.map(Some),
        }
    }

    /// The descriptor of the segment `number`, which closes the one before it, and the head of
    /// its file. A segment whose file is gone, or whose head names another number, went. A head
    /// that does not read is [`Fault::Headless`].
    fn open(&mut self, number: u64) -> Result<(&Reading, First), Fault> {
        if self
            .reading
            .as_ref()
            .is_none_or(|(held, _, _)| *held != number)
        {
            self.reading = None;
            let place = self.copied.place_of(number).ok_or(Fault::Gone)?;
            let reading = Reading::open(&self.reads.tree, &place.path())?.ok_or(Fault::Gone)?;
            let head = first(&reading)?;
            match head {
                First::Head(head, _) if head.segment == number => {}
                First::Head(..) => return Err(Fault::Gone),
                First::Later | First::Nothing => return Err(Fault::Headless),
            }
            self.reading = Some((number, reading, head));
        }
        match &self.reading {
            Some((_, reading, head)) => Ok((reading, *head)),
            None => Err(Fault::Gone),
        }
    }

    /// The frames of rows of the sealed segment `segment`, from the cache of the index. `None`
    /// where it went and the walk passes it over, or where its head does not read, which counts
    /// its rows as unreadable. [`Fault::Interrupted`] where the budget of the page ended in a
    /// walk of its frames.
    pub(super) fn frames_of(
        &mut self,
        segment: &SegmentEntry,
    ) -> Result<Option<Vec<FrameRef>>, Fault> {
        let reads = self.reads;
        let bounds = self.bounds;
        let loaded = reads.cache.get(segment.number, || {
            let (_, head) = self.open(segment.number)?;
            let reading = match &self.reading {
                Some((_, reading, _)) => reading,
                None => return Err(Fault::Gone),
            };
            index_of(reading, head, segment.sealed, self.spent, &bounds)
        });
        let loaded = match loaded {
            Err(Fault::Headless) => {
                self.unreadable += segment.rows;
                return Ok(None);
            }
            other => other,
        };
        let Some(index) = self.passed(loaded)? else {
            return Ok(None);
        };
        Ok(Some(
            index
                .entries()
                .iter()
                .filter(|entry| entry.kind == Kind::Rows)
                .map(|entry| FrameRef::of(segment.number, entry))
                .collect(),
        ))
    }

    /// Whether `row` is of the range, under the ceiling, of the part of the snapshot that it was
    /// read from, and of the filters of the page.
    fn kept(&self, row: &frame::Row<'_>, on_disk: bool) -> bool {
        let synced = self.published.synced;
        let place = match on_disk {
            true => synced.is_some_and(|synced| row.id <= synced),
            false => synced.is_none_or(|synced| row.id > synced),
        };
        place
            && row.id <= self.ceiling
            && (self.ask.from..=self.ask.to).contains(&row.at)
            && (self.ask.keep)(row)
    }

    /// The rows of `frame` that the walk keeps, each with its rank by `ranked`, sorted by it. A
    /// frame that does not read counts its rows as unreadable and gives none. `None` where its
    /// segment went and the walk passes it over.
    pub(super) fn decode(
        &mut self,
        frame: &FrameRef,
        ranked: &dyn Fn(&frame::Row<'_>) -> Option<u128>,
    ) -> Result<Option<Vec<(u128, Owned)>>, Fault> {
        self.spent.decodes += 1;
        self.spent.examined += frame.rows as usize;
        let read = self.open(frame.segment).and_then(|(reading, _)| {
            match reading.read(frame.offset, frame.length as usize) {
                Err(SegmentError::Read { source, .. })
                    if source.kind() == io::ErrorKind::UnexpectedEof =>
                {
                    Ok(None)
                }
                other => Ok(Some(other?)),
            }
        });
        // The head of a segment whose index the cache held stopped reading: its frame counts as
        // unreadable.
        let read = match read {
            Err(Fault::Headless) => {
                self.unreadable += u64::from(frame.rows);
                return Ok(Some(Vec::new()));
            }
            other => other,
        };
        let Some(bytes) = self.passed(read)? else {
            return Ok(None);
        };
        let mut unpacked = Vec::new();
        let rows = match bytes
            .as_deref()
            .map(|bytes| frame::read(bytes, 0, Before::default(), &mut unpacked))
        {
            Some(Ok(Read::Valid {
                header,
                body: Body::Rows(rows),
            })) if header.number == frame.number
                && header.first_id == frame.first_id
                && header.last_id == frame.last_id =>
            {
                rows
            }
            _ => {
                self.unreadable += u64::from(frame.rows);
                return Ok(Some(Vec::new()));
            }
        };
        Ok(Some(self.owned(&rows, true, ranked)))
    }

    /// The rows of the chunk `chunk` that the walk keeps, ranked and sorted as by
    /// [`Walk::decode`].
    pub(super) fn decode_chunk(
        &mut self,
        chunk: &ChunkRef,
        ranked: &dyn Fn(&frame::Row<'_>) -> Option<u128>,
    ) -> Vec<(u128, Owned)> {
        self.spent.decodes += 1;
        let rows = (self.view)(&self.published.chunks[chunk.at]);
        self.spent.examined += rows.len();
        self.owned(&rows, false, ranked)
    }

    fn owned<'u>(
        &self,
        rows: &[frame::Row<'u>],
        on_disk: bool,
        ranked: &dyn Fn(&frame::Row<'_>) -> Option<u128>,
    ) -> Vec<(u128, Owned)> {
        let mut texts = Texts::default();
        let mut kept: Vec<(u128, Owned)> = rows
            .iter()
            .filter(|row| self.kept(row, on_disk))
            .filter_map(|row| Some((ranked(row)?, Owned::of(row, &mut texts))))
            .collect();
        kept.sort_unstable_by_key(|(rank, _)| *rank);
        kept
    }
}

/// The index of the frames of the segment of `reading`, whose head is `head`: from its trailer
/// where it is sealed and its trailer reads, and else from a walk of its frames from the head,
/// charged to the page.
fn index_of(
    reading: &Reading,
    head: First,
    sealed: bool,
    spent: &mut Spent,
    bounds: &Bounds,
) -> Result<Vec<IndexEntry>, Fault> {
    if sealed
        && let Footing::Valid(footer) = footing(reading)?
        && let Some(entries) = sealed_entries(reading, footer, head)?
    {
        return Ok(entries);
    }
    walk_frames(reading, spent, bounds)
}

/// The entries of the valid frames of the file of `reading`, in their order from its head, up to
/// the first frame that does not read or the trailer. One frame at a time is in memory. Its rows
/// do not count against the rows of the page, as the walk reads at most [`frame::MAX_ENTRIES`]
/// frames of one segment and the index that it gives is cached once. Its time does: where the time
/// of the page ends before the walk does, checked between frames, it gives
/// [`Fault::Interrupted`] and no index.
fn walk_frames(
    reading: &Reading,
    spent: &mut Spent,
    bounds: &Bounds,
) -> Result<Vec<IndexEntry>, Fault> {
    let size = reading.size();
    let mut entries = Vec::new();
    let mut at = 0u64;
    let mut before = Before::default();
    let mut unpacked = Vec::new();
    while entries.len() < frame::MAX_ENTRIES && at + FIXED_BYTES as u64 <= size {
        if spent.out_of_time(bounds) {
            return Err(Fault::Interrupted);
        }
        let fixed = reading.read(at, FIXED_BYTES)?;
        let Ok(envelope) = Envelope::parse(&fixed) else {
            break;
        };
        let len = envelope.frame_len();
        if len > MAX_FRAME || at + len as u64 > size {
            break;
        }
        let bytes = reading.read(at, len)?;
        let Ok(Read::Valid { header, body }) = frame::read(&bytes, 0, before, &mut unpacked) else {
            break;
        };
        if header.kind == Kind::TrailerPart {
            break;
        }
        before.number = Some(header.number);
        if header.kind == Kind::Rows {
            before.last_id = Some(header.last_id);
            spent.decodes += 1;
        }
        entries.push(entry(at, &header, &body));
        at += len as u64;
    }
    Ok(entries)
}
