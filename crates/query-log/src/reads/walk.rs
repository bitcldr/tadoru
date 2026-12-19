//! What a page holds while it walks the log: its snapshot, its copy of the first level of the
//! index, its one descriptor of a segment, and its counts. Also the decode of a frame and of a chunk.

use std::io;
use std::sync::Arc;
use std::time::Instant;

use super::hooks;
use super::owned::{Owned, Texts};
use super::rank::Rank;
use super::trailer::sealed_index;
use super::{Ask, Bounds, Busy, Published, ReadError, Reads, View};
use crate::durable::DurableError;
use crate::filter::Names;
use crate::frame::{self, Before, Body, Envelope, FIXED_BYTES, IndexEntry, Kind, MAX_FRAME, Read};
use crate::index::{CacheFull, Copied, Loaded, SegmentEntry, SegmentIndex};
use crate::segment::{
    Evidence, First, Footing, Reading, SegmentError, entry, first, footing, min_head_len,
};

/// The frames whose blooms a read checks between two checks of the time of the page.
const CHECK_STEP: usize = 64;

/// Why a walk stopped short of its page.
#[derive(Debug)]
pub(super) enum Fault {
    /// A segment of the copy went before the walk opened it: its file is gone, or names another
    /// segment.
    Gone,
    /// The head of a segment does not read: the walk counts its rows as unreadable, and the sink
    /// takes the head as damage of the file at `path`, whose device and inode are `file`. A file
    /// shorter than the least head is a cut, and no damage: then `cut`.
    Headless {
        path: String,
        file: Option<(u64, u64)>,
        cut: bool,
    },
    /// The head of a segment is of a later version than this build reads: the walk counts its
    /// rows as unreadable, and it is no damage.
    Later,
    /// The time of the page ended before a segment, or inside the walk of its frames, the search
    /// of its dictionary or the checks of its blooms: nothing of the segment is known.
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
    /// Whether the page loaded an index from the disk, or its filters searched a dictionary or
    /// checked blooms, which counts against its time as a decode does.
    worked: bool,
    /// Whether a walk after the first runs: its time counts at each step of its work.
    again: bool,
}

impl Spent {
    pub(super) fn new() -> Self {
        Self {
            started: Instant::now(),
            examined: 0,
            decodes: 0,
            worked: false,
            again: false,
        }
    }

    /// A walk after the first starts: the time of the page counts from now on, whatever it did.
    pub(super) fn again(&mut self) {
        self.again = true;
    }

    /// Whether a bound of `bounds` stops the page before its next decode: its rows, or its time,
    /// checked between frames once one frame decoded.
    pub(super) fn reached(&self, bounds: &Bounds) -> bool {
        self.examined >= bounds.examined || self.out_of_time(bounds)
    }

    /// Whether the time of `bounds` is up, whatever the page did: a second walk of a page starts
    /// only within it.
    pub(super) fn time_up(&self, bounds: &Bounds) -> bool {
        self.started.elapsed() >= bounds.time
    }

    /// Whether the time of `bounds` is up, checked once one frame decoded, an index loaded from
    /// the disk, or the filters did a step of their work, and at each step of a walk after the
    /// first.
    fn out_of_time(&self, bounds: &Bounds) -> bool {
        (self.decodes > 0 || self.worked || self.again) && self.started.elapsed() >= bounds.time
    }

    /// [`Spent::out_of_time`] after a step of the work of the filters.
    fn worked_out(&mut self, bounds: &Bounds) -> bool {
        self.worked = true;
        self.out_of_time(bounds)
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
    /// The device and the inode of the file that the index of the frame was read from, where
    /// they are known. None for a frame of the open segment.
    file: Option<(u64, u64)>,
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
    pub(super) const fn of(segment: u64, file: Option<(u64, u64)>, entry: &IndexEntry) -> Self {
        Self {
            segment,
            file,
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
    pub(super) min_elapsed_us: u32,
    pub(super) max_elapsed_us: u32,
}

/// The frames of a sealed segment that can hold a row of the filters: its index, and the place of
/// each such frame in it.
pub(super) struct Kept {
    pub(super) index: Arc<SegmentIndex>,
    pub(super) frames: Vec<usize>,
}

impl Kept {
    /// The entries of the frames kept, in their order.
    pub(super) fn entries(&self) -> impl Iterator<Item = &IndexEntry> {
        self.frames.iter().map(|at| &self.index.entries()[*at])
    }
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

    /// The chunks of rows that wait, with their ranges, past the synced id. In the first walk,
    /// the view of each chunk does not start the time of the page, so a page makes progress before
    /// its time ends. The time it takes counts before a walk after the first, and in that walk.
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
                min_elapsed_us: row.elapsed_us,
                max_elapsed_us: row.elapsed_us,
            };
            for row in kept {
                range.first_id = range.first_id.min(row.id);
                range.last_id = range.last_id.max(row.id);
                range.min_at = range.min_at.min(row.at);
                range.max_at = range.max_at.max(row.at);
                range.min_elapsed_us = range.min_elapsed_us.min(row.elapsed_us);
                range.max_elapsed_us = range.max_elapsed_us.max(row.elapsed_us);
            }
            refs.push(range);
        }
        refs
    }

    /// The frames of rows of the open segment of the snapshot that can hold a row of the filters,
    /// by their blooms and the dictionary of the names of the segment, where the snapshot holds
    /// it. Each step of its scan counts as work of the filters. A search that the time of the
    /// page stops leaves the frames to their blooms, so it never says that no name matches, and
    /// the bound of the page then ends it before its next decode. With no dictionary, only a name
    /// alone gives its candidate, and every other filter of the name keeps each frame.
    pub(super) fn open_frames(&mut self) -> Vec<(FrameRef, &'w IndexEntry)> {
        let published = self.published;
        let Some(open) = published.open else {
            return Vec::new();
        };
        let filter = self.ask.filter;
        let names = match &published.names {
            Some(names) => {
                let bounds = self.bounds;
                let spent = &mut *self.spent;
                filter
                    .names_of_parts(Some(names.parts()), &mut || spent.worked_out(&bounds))
                    .unwrap_or(Names::Unknown)
            }
            None => filter
                .names_of(None, &mut || false)
                .unwrap_or(Names::Unknown),
        };
        published
            .frames
            .iter()
            .flat_map(|frames| frames.iter())
            .filter(|entry| entry.kind == Kind::Rows && filter.frame_holds(entry, &names))
            .map(|entry| (FrameRef::of(open, None, entry), entry))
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
    /// that does not read is [`Fault::Headless`], and a head of a later version [`Fault::Later`].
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
                First::Later => return Err(Fault::Later),
                First::Nothing => {
                    return Err(Fault::Headless {
                        path: place.path(),
                        file: identity(&reading),
                        cut: reading.size() < min_head_len() as u64,
                    });
                }
            }
            self.reading = Some((number, reading, head));
        }
        match &self.reading {
            Some((_, reading, head)) => Ok((reading, *head)),
            None => Err(Fault::Gone),
        }
    }

    /// Whether the sealed segment `segment` can hold a row of the client filter, by the union of
    /// the client blooms of its frames. A segment passed over counts as work of the filters, and
    /// [`Fault::Interrupted`] where the time of the page ended before the check.
    pub(super) fn segment_holds(&mut self, segment: &SegmentEntry) -> Result<bool, Fault> {
        if self.spent.out_of_time(&self.bounds) {
            return Err(Fault::Interrupted);
        }
        let holds = self.ask.filter.segment_holds(segment);
        self.spent.worked |= !holds;
        Ok(holds)
    }

    /// The frames of rows of the sealed segment `segment` that can hold a row of the filters,
    /// from the cache of the index, by their blooms and the dictionary of the names of the
    /// segment. `None` where it went and the walk passes it over, or where its head does not read,
    /// which counts its rows as unreadable. [`Fault::Interrupted`] where the time of the page
    /// ended in a walk of its frames, in the search of its dictionary or in the checks of its
    /// blooms: then nothing of the segment is known.
    pub(super) fn frames_of(&mut self, segment: &SegmentEntry) -> Result<Option<Kept>, Fault> {
        let reads = self.reads;
        let bounds = self.bounds;
        let mut missed = false;
        let cache = reads.cache();
        let loaded = cache.get(segment.number, || {
            missed = true;
            let (_, head) = self.open(segment.number)?;
            let reading = match &self.reading {
                Some((_, reading, _)) => reading,
                None => return Err(Fault::Gone),
            };
            index_of(reading, head, segment.sealed, self.spent, &bounds)
        });
        // A load of an index from the disk counts against the time of the page, as a decode does,
        // so a walk that loads indexes and decodes nothing still ends at its time.
        self.spent.worked |= missed;
        let loaded = match loaded {
            // The walk read the file that it just opened, so its identity is the one of the load.
            Err(Fault::Headless { path, cut, .. }) => {
                self.unreadable += segment.rows;
                if !cut {
                    let at = Evidence::Frame { at: 0 };
                    reads
                        .damaged()
                        .record(&path, Some(segment.number), at, Some(segment.rows));
                }
                return Ok(None);
            }
            Err(Fault::Later) => {
                self.unreadable += segment.rows;
                return Ok(None);
            }
            other => other,
        };
        let Some(index) = self.passed(loaded)? else {
            return Ok(None);
        };
        let filter = self.ask.filter;
        let spent = &mut *self.spent;
        let names = filter
            .names_of(index.names(), &mut || spent.worked_out(&bounds))
            .map_err(|_| Fault::Interrupted)?;
        let checked = names != Names::Every || filter.client.is_some();
        let mut frames = Vec::new();
        for (at, entry) in index.entries().iter().enumerate() {
            if entry.kind != Kind::Rows {
                continue;
            }
            if checked && at > 0 && at % CHECK_STEP == 0 && self.spent.worked_out(&bounds) {
                return Err(Fault::Interrupted);
            }
            if filter.frame_holds(entry, &names) {
                frames.push(at);
            }
        }
        // The checks of the filters count against the time of the page from here.
        self.spent.worked |= checked;
        Ok(Some(Kept { index, frames }))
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
            && self.ask.filter.matches(row)
            && hooks::keeps(row)
    }

    /// The rows of `frame` that the walk keeps, each with its rank by `ranked`, sorted by it. A
    /// frame that does not read counts its rows as unreadable and gives none. `None` where its
    /// segment went and the walk passes it over.
    pub(super) fn decode(
        &mut self,
        frame: &FrameRef,
        ranked: &dyn Fn(&frame::Row<'_>) -> Option<Rank>,
    ) -> Result<Option<Vec<(Rank, Owned)>>, Fault> {
        hooks::decoded(self.reads.tree.path(), frame.segment, frame.number);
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
        // unreadable. The head is damage where the file is still the one of the index.
        let read = match read {
            Err(Fault::Headless { path, file, cut }) => {
                self.unreadable += u64::from(frame.rows);
                if !cut && file.is_some() && file == frame.file {
                    let at = Evidence::Frame { at: 0 };
                    self.reads
                        .damaged()
                        .record(&path, Some(frame.segment), at, None);
                }
                return Ok(Some(Vec::new()));
            }
            Err(Fault::Later) => {
                self.unreadable += u64::from(frame.rows);
                return Ok(Some(Vec::new()));
            }
            other => other,
        };
        let Some(bytes) = self.passed(read)? else {
            return Ok(None);
        };
        let mut unpacked = Vec::new();
        let filter = self.ask.filter;
        // A filter of the client reads the dictionary of clients of the frame first, and its rows
        // decode only where it holds such a client. A frame that is not the one of the index, or
        // whose dictionary does not read, goes on to the whole decode, which counts it as
        // unreadable.
        let wanted = |header: &frame::Header, unpacked: &[u8]| {
            !filter.reads_clients()
                || header.number != frame.number
                || header.first_id != frame.first_id
                || header.last_id != frame.last_id
                || frame::clients_of(header, unpacked)
                    .map_or(true, |clients| filter.clients_hold(&clients))
        };
        let read = bytes
            .as_deref()
            .map(|bytes| frame::read_where(bytes, 0, Before::default(), &mut unpacked, &wanted));
        // Only bytes that do not read as a frame are damage, and only in the file of the index:
        // a valid frame of another place, or a place past the end, is of a file written again.
        let damaged = matches!(read, Some(Err(_)));
        let rows = match read {
            Some(Ok(None)) => return Ok(Some(Vec::new())),
            Some(Ok(Some(Read::Valid {
                header,
                body: Body::Rows(rows),
            }))) if header.number == frame.number
                && header.first_id == frame.first_id
                && header.last_id == frame.last_id =>
            {
                rows
            }
            _ => {
                self.unreadable += u64::from(frame.rows);
                if damaged {
                    self.record_frame(frame);
                }
                return Ok(Some(Vec::new()));
            }
        };
        Ok(Some(self.owned(&rows, true, ranked)))
    }

    /// Record `frame`, whose bytes do not read as a frame, as damage of its segment, where the
    /// file that the walk holds is the one that its index was read from.
    fn record_frame(&self, frame: &FrameRef) {
        let Some((number, reading, _)) = &self.reading else {
            return;
        };
        if *number != frame.segment || frame.file.is_none() || identity(reading) != frame.file {
            return;
        }
        let Some(place) = self.copied.place_of(frame.segment) else {
            return;
        };
        let at = Evidence::Frame { at: frame.offset };
        let rows = Some(u64::from(frame.rows));
        self.reads
            .damaged()
            .record(&place.path(), Some(frame.segment), at, rows);
    }

    /// The rows of the chunk `chunk` that the walk keeps, ranked and sorted as by
    /// [`Walk::decode`].
    pub(super) fn decode_chunk(
        &mut self,
        chunk: &ChunkRef,
        ranked: &dyn Fn(&frame::Row<'_>) -> Option<Rank>,
    ) -> Vec<(Rank, Owned)> {
        self.spent.decodes += 1;
        let rows = (self.view)(&self.published.chunks[chunk.at]);
        self.spent.examined += rows.len();
        self.owned(&rows, false, ranked)
    }

    fn owned<'u>(
        &self,
        rows: &[frame::Row<'u>],
        on_disk: bool,
        ranked: &dyn Fn(&frame::Row<'_>) -> Option<Rank>,
    ) -> Vec<(Rank, Owned)> {
        let mut texts = Texts::default();
        let mut kept: Vec<(Rank, Owned)> = rows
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
pub(super) fn index_of(
    reading: &Reading,
    head: First,
    sealed: bool,
    spent: &mut Spent,
    bounds: &Bounds,
) -> Result<Loaded, Fault> {
    let file = identity(reading);
    if sealed
        && let Footing::Valid(footer) = footing(reading)?
        && let Some(loaded) = sealed_index(reading, footer, head)?
    {
        return Ok(Loaded { file, ..loaded });
    }
    let loaded = walk_frames(reading, spent, bounds).map(Loaded::from)?;
    Ok(Loaded { file, ..loaded })
}

/// The device and the inode of the file of `reading`, where its stat reads.
fn identity(reading: &Reading) -> Option<(u64, u64)> {
    reading
        .stat()
        .ok()
        .map(|(device, inode, _)| (device, inode))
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
