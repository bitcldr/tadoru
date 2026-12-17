//! The start of the log: each segment read by the rules of a start, and the open segment that the
//! writer goes on with.
//!
//! The start first deletes each `.new` of a segment that a cut left, and changes nothing else
//! before it reads. Then it reads the head of each segment, and orders the segments by the number
//! in their heads. A sealed segment gives its index from its trailer, and no other frame. A
//! segment with no footer that reads is scanned, and one that is not the newest is then sealed
//! again by form 2. The newest one takes the appends again after its torn tail is cut, unless a
//! seal covers a frame past its end, or it is of a later build.
//!
//! The start never cuts a file at an unsupported frame, at a corrupt frame that an intact frame
//! follows, or where the budget of its scan ran out. It never writes a file that holds a frame of a
//! later version, and never writes a frame at a number that a seal covers.
//!
//! A segment with no valid frame, which holds bytes that are no cut of its head, moves into
//! `set-aside/` by form 5 under the hold of a backup, and keeps its bytes there. A head that a cut
//! stopped held no input, and is deleted as an empty file is. The start records each piece of
//! evidence of damage that it finds into a sink, before any seal again.

use super::damaged::{Aside, Damaged, Evidence, Stayed};
use super::folders::{self, Source};
use super::newest::{gap_of, last_at, lost, newest_segment, open_with, own_last, put_gap};
use super::open::{Names, OpenSegment};
use super::read::{self, End, First, Footing, Reading, Scan, Trailing};
use super::seal::{tiles, trailer};
use super::{Place, SegmentError, files, segment_number, two_digits, year_of};
use crate::durable::Tree;
use crate::frame::{
    BLOOM_BYTES, FOOTER_BYTES, Gap, GapCause, Head, HeadBound, IndexEntry, Kind, Position,
};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::segment::start";

/// What a start needs to know that the files of the log do not hold.
#[derive(Debug, Clone, Copy)]
pub struct Start {
    /// The id of the store, for the head of a new segment.
    pub store: [u8; 16],
    /// The wall clock, in milliseconds since the Unix epoch.
    pub now: i64,
    /// The position that the last valid seal covers, if a seal holds one.
    pub covered: Option<Position>,
    /// The size at which a segment seals, in bytes.
    pub size_bound: u64,
    /// The bound of each head that the start opens, from the seals and the frames on the disk
    /// before the start: `Unknown` where the caller knows none.
    pub bound: HeadBound,
}

/// Why a segment stays as it is, and takes no write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// It holds a frame, a footer or a head of a later version.
    Later,
    /// The budget of its scan ran out: nothing past that place is known.
    Unknown,
    /// Its head does not read, so its number in the log is not known.
    NoHead,
    /// It holds no byte: a head that was cut before its write, whose delete a backup held back.
    /// It holds no input, so a count reads it in full, and the prune takes it as a file with no
    /// number.
    Empty,
    /// Its frames pass a bound of the index or of the names of a segment.
    Bounds,
    /// A seal covers frame numbers past any that it can still write.
    Covered,
}

/// The shape of a segment after the start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    Sealed,
    /// The segment that the writer goes on with.
    #[cfg_attr(
        not(feature = "bench-internals"),
        allow(dead_code, reason = "the benches read it")
    )]
    Open,
    /// Not sealed, because a backup held the lock of its rewrite. The next start seals it.
    Unsealed,
    Kept(Kept),
}

/// What the store keeps in memory of a segment: its place, its number, its ranges and its counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub place: Place,
    /// The number of the segment in the log, where its head reads.
    pub number: Option<u64>,
    pub store: Option<[u8; 16]>,
    pub opened_at: Option<i64>,
    /// The bound of its head, where its head reads.
    pub bound: Option<HeadBound>,
    pub shape: Shape,
    pub first_id: Option<u64>,
    pub last_id: Option<u64>,
    pub min_at: Option<i64>,
    pub max_at: Option<i64>,
    pub min_elapsed_us: Option<u32>,
    pub max_elapsed_us: Option<u32>,
    /// The union of the client blooms of its frames.
    pub client_bloom: [u8; BLOOM_BYTES],
    pub rows: u64,
    pub with_name: u64,
    pub with_client: u64,
    /// The damaged bytes between valid frames that its scan found, from and to.
    pub damaged: Vec<(u64, u64)>,
    /// The number after the largest number of a frame of its index, where it has one. For a
    /// trailer that reads, the number of its first part where that is larger: the trailer of a
    /// segment that a redaction wrote as parts keeps the numbers of the frames that moved.
    pub next_frame: Option<u32>,
    /// Each valid gap frame that it holds, with its number: so a start writes no gap of a lost seal
    /// twice, though the segment that holds it is no longer the newest.
    pub(crate) gaps: Vec<(u32, Gap)>,
    /// Every frame of the file has a place in the order of its numbers that this build knows: its
    /// trailer reads, or its scan reached the end of its data with no torn tail of rows. Where it
    /// does not, a scan cannot prove that no input is past where it ended, and retention never
    /// deletes the segment.
    pub input_known: bool,
    /// The largest number of a frame of rows or counts that reads. Where the segment holds damaged
    /// bytes, which can be input of any number, it is [`DAMAGED_INPUT`].
    pub last_input: Option<u32>,
    /// A split of a redaction owns the segment, as its source or one of its parts, until the job
    /// moves its cursor past the source: no prune takes it meanwhile.
    pub held: bool,
}

impl Known {
    /// Whether the seals cover each frame of input of the segment, where `floor` is the last
    /// position that they cover for a start: a delete takes no frame that no seal counted.
    #[must_use]
    pub fn covered(&self, floor: Option<Position>) -> bool {
        if !self.input_known {
            return false;
        }
        let (Some(number), Some(frame)) = (self.number, self.last_input) else {
            return self.last_input.is_none();
        };
        floor.is_some_and(|floor| {
            Position {
                segment: number,
                frame,
            } <= floor
        })
    }
}

/// What the start did to the files of the log.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Each torn tail cut: the path, the place of the cut, and the bytes that went.
    pub cut: Vec<(String, u64, u64)>,
    /// The damaged bytes between valid frames that each scan found: the path, from and to.
    pub damaged: Vec<(String, u64, u64)>,
    /// Each segment sealed again by form 2.
    pub resealed: Vec<String>,
    /// Each `.new` deleted, and each left because a backup held the lock.
    pub new_files_deleted: Vec<String>,
    pub new_files_left: Vec<String>,
    /// Each empty segment file deleted: a cut came before its head.
    pub empty_deleted: Vec<String>,
    /// The names under `log/` that are no segment, which the start never touches.
    pub not_segments: Vec<String>,
    /// Each segment with no valid frame that moved into `set-aside/`: its path and its new name.
    pub set_aside: Vec<(String, String)>,
    /// The gaps that the start wrote, in their order.
    pub gaps: Vec<Gap>,
    /// The last id of the rows of the newest frame of rows that reads.
    pub last_id: Option<u64>,
    /// The largest first id of a start of a run that reads.
    pub start_id: Option<u64>,
    /// The store of the newest head that reads.
    pub store: Option<[u8; 16]>,
}

impl Report {
    /// The newest id that the log names: the larger of the last id of its rows and the first id
    /// of its newest start of a run. A run that crashed before any of its rows reached the disk
    /// still gave ids from that first id on.
    #[must_use]
    pub fn newest(&self) -> Option<u64> {
        self.last_id.max(self.start_id)
    }
}

/// The log after a start.
#[derive(Debug)]
pub struct Log {
    /// Each segment but the open one, in the order of the log, those with no number last.
    pub segments: Vec<Known>,
    pub open: OpenSegment,
    pub report: Report,
}

/// A segment file that the list found.
pub(super) struct Found {
    pub(super) place: Place,
    pub(super) reading: Reading,
    pub(super) first: First,
}

/// Each segment and each `.new` of a segment under `log/`, with the names that are no segment.
pub(super) fn list(
    tree: &Tree,
    report: &mut Report,
) -> Result<(Vec<Place>, Vec<Place>), SegmentError> {
    let mut segments = Vec::new();
    let mut news = Vec::new();
    let mut odd = |path: String| report.not_segments.push(path);
    for (year, kind) in files::list(tree, "log")? {
        let at = format!("log/{year}");
        if kind != files::Entry::Folder || year_of(&year).is_none() {
            odd(at);
            continue;
        }
        for (month, kind) in files::list(tree, &at)? {
            let at = format!("{at}/{month}");
            if kind != files::Entry::Folder || two_digits(&month).is_none() {
                odd(at);
                continue;
            }
            for (day, kind) in files::list(tree, &at)? {
                let at = format!("{at}/{day}");
                if kind != files::Entry::Folder || two_digits(&day).is_none() {
                    odd(at);
                    continue;
                }
                for (name, kind) in files::list(tree, &at)? {
                    let path = format!("{at}/{name}");
                    let new = path.strip_suffix(crate::durable::NEW);
                    match (kind, Place::parse(new.unwrap_or(&path)), new) {
                        (files::Entry::File, Some(place), None) => segments.push(place),
                        (files::Entry::File, Some(place), Some(_)) => news.push(place),
                        _ => odd(path),
                    }
                }
            }
        }
    }
    Ok((segments, news))
}

/// The last input of a segment that holds damaged bytes, by its trailer mark or by its scan: every
/// number, as the damage can be input of any number, past the entries of its index too. Such a
/// segment goes once the seals cover a frame of a later segment.
pub const DAMAGED_INPUT: u32 = u32::MAX;

/// The summary of a segment from the entries of its frames. `damaged` says that the segment holds
/// damaged bytes, so its input runs to [`DAMAGED_INPUT`].
pub(super) fn known(
    place: Place,
    first: First,
    shape: Shape,
    entries: &[IndexEntry],
    damaged: bool,
) -> Known {
    let (number, store, opened_at, bound) = match first {
        First::Head(head, _) => (
            Some(head.segment),
            Some(head.store),
            Some(head.opened_at),
            Some(head.bound),
        ),
        First::Later | First::Nothing => (None, None, None, None),
    };
    let mut known = Known {
        place,
        number,
        store,
        opened_at,
        bound,
        shape,
        first_id: None,
        last_id: None,
        min_at: None,
        max_at: None,
        min_elapsed_us: None,
        max_elapsed_us: None,
        client_bloom: [0; BLOOM_BYTES],
        rows: 0,
        with_name: 0,
        with_client: 0,
        damaged: Vec::new(),
        next_frame: entries
            .iter()
            .map(|entry| entry.number.saturating_add(1))
            .max(),
        gaps: Vec::new(),
        input_known: !matches!(
            shape,
            Shape::Kept(Kept::Later | Kept::Unknown | Kept::NoHead)
        ),
        last_input: entries
            .iter()
            .filter(|entry| matches!(entry.kind, Kind::Rows | Kind::Counts))
            .map(|entry| entry.number)
            .max(),
        held: false,
    };
    if damaged {
        known.last_input = Some(DAMAGED_INPUT);
    }
    for entry in entries.iter().filter(|entry| entry.kind == Kind::Rows) {
        known.first_id = least(known.first_id, entry.first_id);
        known.last_id = most(known.last_id, entry.last_id);
        known.min_at = least(known.min_at, entry.min_at);
        known.max_at = most(known.max_at, entry.max_at);
        known.min_elapsed_us = least(known.min_elapsed_us, entry.min_elapsed_us);
        known.max_elapsed_us = most(known.max_elapsed_us, entry.max_elapsed_us);
        for (bit, byte) in known.client_bloom.iter_mut().zip(entry.client_bloom) {
            *bit |= byte;
        }
        known.rows += u64::from(entry.rows);
        known.with_name += u64::from(entry.with_name);
        known.with_client += u64::from(entry.with_client);
    }
    known
}

/// Whether the bytes of `scan` that a seal again keeps hold a range that no entry of its index
/// covers, as damaged bytes between valid frames or before the trailer that a cut stopped. The
/// trailer of that seal marks it so.
pub(super) fn untiled(scan: &Scan) -> bool {
    !tiles(&scan.entries, scan.kept_end())
}

/// The least of `one`, where it is some, and `two`.
fn least<T: Ord + Copy>(one: Option<T>, two: T) -> Option<T> {
    Some(one.map_or(two, |one| one.min(two)))
}

/// The largest of `one`, where it is some, and `two`.
fn most<T: Ord + Copy>(one: Option<T>, two: T) -> Option<T> {
    Some(one.map_or(two, |one| one.max(two)))
}

/// What the read of one segment found.
pub(super) enum Read {
    Empty,
    /// A trailer that reads: its index, whether its footer marks damaged bytes, and the number of
    /// the first part of the trailer.
    Sealed(Vec<IndexEntry>, bool, u32),
    Kept(Kept, Option<Scan>),
    /// No footer that reads: the open segment, or a seal that a cut stopped.
    Scanned(Scan, Vec<u8>),
    /// A footer that reads, with a trailer that does not: a sealed segment whose trailer is
    /// damaged. Its scan has no torn tail, as a seal synced each of its frames first.
    Broken(Scan, Vec<u8>),
}

/// Read the segment of `found`: its trailer where its footer and its trailer read, else a scan.
pub(super) fn read_one(found: &Found) -> Result<Read, SegmentError> {
    if found.reading.size() == 0 {
        return Ok(Read::Empty);
    }
    let footing = read::footing(&found.reading)?;
    if let Footing::Valid(footer) = footing {
        match read::trailing(&found.reading, footer, found.first)? {
            Trailing::Sealed(sealed) => {
                return Ok(Read::Sealed(
                    sealed.entries,
                    sealed.damaged,
                    sealed.next_frame,
                ));
            }
            Trailing::Later => return Ok(Read::Kept(Kept::Later, None)),
            Trailing::Broken => {}
        }
    }
    let bytes = found.reading.all()?;
    let scan = read::scan(&bytes);
    let kept = match (found.first, footing, scan.end) {
        (First::Later, ..) | (_, Footing::Later, _) | (_, _, End::Later(_)) => Some(Kept::Later),
        (_, _, End::Unknown(_)) => Some(Kept::Unknown),
        (First::Nothing, ..) => Some(Kept::NoHead),
        _ if scan.past_bounds => Some(Kept::Bounds),
        _ => None,
    };
    Ok(match (kept, footing) {
        (Some(kept), _) => Read::Kept(kept, Some(scan)),
        (None, Footing::Valid(footer)) => {
            let mut scan = scan;
            scan.sealed_by(footer, &bytes);
            Read::Broken(scan, bytes)
        }
        (None, _) => Read::Scanned(scan, bytes),
    })
}

/// The least number that a new frame of the segment `number` may take, past the frames that the
/// seal of `covered` counted. `None` where no number is left for a gap and a trailer after it.
pub(super) fn floor_of(covered: Option<Position>, number: u64, next_frame: u32) -> Option<u32> {
    match covered {
        Some(covered) if covered.segment == number => {
            let floor = next_frame.max(covered.frame.checked_add(1)?);
            // Room for a gap and the parts of a trailer after it.
            floor.checked_add(1 + crate::frame::MAX_PARTS)?;
            Some(floor)
        }
        _ => Some(next_frame),
    }
}

/// Seal the segment at `path` again by form 2: its `bytes` up to `kept_end`, as they are, then a
/// new trailer of `entries` and `names` whose parts take numbers from `floor`. Where `entries` do
/// not cover those bytes one after the other, its footer marks them as damaged. `false` where a
/// backup holds the lock, so the next start seals it.
pub(super) fn reseal(
    tree: &Tree,
    path: &str,
    bytes: &[u8],
    entries: &[IndexEntry],
    names: &Names,
    kept_end: u64,
    floor: u32,
) -> Result<bool, SegmentError> {
    let damaged = !tiles(entries, kept_end);
    let tail = trailer(path, entries, &names.sorted(), floor, (kept_end, damaged))?;
    let Some(out) = tree.backups_out()? else {
        return Ok(false);
    };
    let kept = &bytes[..usize::try_from(kept_end).unwrap_or(bytes.len())];
    // A copy that finds no room leaves the segment unsealed, as a backup that holds the lock does:
    // the next start seals it.
    let copy = format!("{path}{}", crate::durable::NEW);
    let len = (kept.len() + tail.len()) as u64;
    if let Err(error) = tree.fits_new(&copy, len) {
        tracing::warn!(target: TARGET, segment = %path, %error, "a segment with no trailer that reads stays unsealed, as the log has no room for its copy");
        return Ok(false);
    }
    let mut rewrite = tree.rewrite(path)?;
    let written = rewrite.write(kept).and_then(|()| rewrite.write(&tail));
    match written {
        Err(error) if error.is_no_room() => return Ok(false),
        written => written?,
    }
    rewrite.finish(&out)?;
    tracing::info!(
        target: TARGET,
        segment = %path,
        frames = entries.len(),
        "a segment of the query log with no trailer that reads is sealed again"
    );
    Ok(true)
}

/// Seal `found` again by form 2 where a seal leaves it a number: sealed, or unsealed while a backup
/// holds the lock, or kept where no number is left. Its bytes go up to the trailer that a cut
/// stopped, or else up to its last valid frame that is no trailer part.
pub(super) fn reseal_shape(
    tree: &Tree,
    start: &Start,
    found: &Found,
    bytes: &[u8],
    scan: &Scan,
    report: &mut Report,
) -> Result<Shape, SegmentError> {
    let number = match found.first {
        First::Head(head, _) => head.segment,
        First::Later | First::Nothing => 0,
    };
    let Some(floor) = floor_of(start.covered, number, scan.next_frame) else {
        warn_kept(&found.place.path(), Kept::Covered);
        return Ok(Shape::Kept(Kept::Covered));
    };
    let path = found.place.path();
    let sealed = reseal(
        tree,
        &path,
        bytes,
        &scan.entries,
        &scan.names,
        scan.kept_end(),
        floor,
    )?;
    Ok(match sealed {
        true => {
            report.resealed.push(path);
            Shape::Sealed
        }
        false => Shape::Unsealed,
    })
}

/// Start the log in `tree`, by each rule of a start, with a sink of damage of its own.
///
/// # Errors
///
/// As [`start_into`].
#[cfg_attr(
    not(any(test, feature = "bench-internals")),
    allow(dead_code, reason = "the tests and the benches read it")
)]
pub fn start(tree: &Tree, start: &Start) -> Result<Log, SegmentError> {
    start_into(tree, start, &Damaged::new())
}

/// Start the log in `tree`, by each rule of a start, and record into `sink` each piece of evidence
/// of damage and each set aside that it finds. A start that tries again on the same sink lists
/// nothing twice.
///
/// # Errors
///
/// A folder or a file that the layer does not trust, or a read or a step of the durable layer
/// that failed. The files that the start changed before the error are in their durable forms.
pub fn start_into(tree: &Tree, start: &Start, sink: &Damaged) -> Result<Log, SegmentError> {
    let mut report = Report::default();
    let (places, news) = list(tree, &mut report)?;
    if let Some(first) = report.not_segments.first() {
        tracing::warn!(
            target: TARGET,
            count = report.not_segments.len(),
            first = %first,
            "names under log/ of the query log are no segment, and the store never touches them"
        );
    }
    delete_new_files(tree, &news, &mut report)?;
    let mut found = Vec::new();
    for place in places {
        if let Some(reading) = Reading::open(tree, &place.path())? {
            let first = read::first(&reading)?;
            found.push(Found {
                place,
                reading,
                first,
            });
        }
    }
    let number = |found: &Found| match found.first {
        First::Head(head, _) => Some(head.segment),
        First::Later | First::Nothing => None,
    };
    found.sort_by_key(|found| (number(found).is_none(), number(found), found.place));
    let newest = found
        .iter()
        .filter_map(|found| number(found).map(|number| (number, found.place)))
        .max();
    // With no head that reads, each segment that an earlier start set aside stands for the log
    // before it. The file did the same in `log/` before its move. So a start that stopped between the
    // move and its new head leaves the next start the same evidence and the same next number.
    let aside = match newest {
        None => folders::segments_aside(tree)?,
        Some(_) => 0,
    };
    let mut segments = Vec::new();
    let mut headless = 0u64;
    let mut newest_found = None;
    // Each segment that is not the newest and has a torn tail of rows, with the place of its
    // summary in `segments`. The summary counts in the gaps that the newest owes, and the segment
    // is sealed again only after the gap of its tail is on the disk.
    let mut torn = Vec::new();
    for one in found {
        if newest.is_some_and(|(_, place)| place == one.place) {
            newest_found = Some(one);
            continue;
        }
        // A file with bytes and no number can be the newest segment with a damaged head, so the
        // next number passes it too. A count past the true one only leaves numbers unused.
        if number(&one).is_none() && one.reading.size() > 0 {
            headless += 1;
        }
        let read = read_one(&one)?;
        if let Some(scan) = torn_scan(&read) {
            let mut summary = known(
                one.place,
                one.first,
                Shape::Unsealed,
                &scan.entries,
                untiled(scan),
            );
            summary.gaps.clone_from(&scan.gaps);
            // The gap of its torn tail is not on the disk yet.
            summary.input_known = false;
            torn.push((segments.len(), one));
            segments.push(summary);
            continue;
        }
        if let Some(known) = settle(tree, start, &one, read, sink, &mut report)? {
            segments.push(known);
        }
    }
    // A new head takes the store of the newest head that reads, so every head of the log names
    // one store, and the store of the caller only where no head reads.
    let store = match newest_found.as_ref().map(|found| found.first) {
        Some(First::Head(head, _)) => head.store,
        _ => start.store,
    };
    let start = &Start { store, ..*start };
    let largest = newest.map_or(0, |(number, _)| number);
    let covered = start.covered.map_or(0, |covered| covered.segment);
    let next_number = largest.max(covered) + 1 + headless + aside;
    // A new store has no file of a segment, and no seal that covers a position. Nothing in it is set
    // aside, now or before, cut, or deleted as empty. So no frame before its first segment holds a
    // question.
    let fresh = newest_found.is_none()
        && segments.is_empty()
        && headless == 0
        && aside == 0
        && start.covered.is_none()
        && report.set_aside.is_empty()
        && report.cut.is_empty()
        && report.empty_deleted.is_empty();
    let mut open = match newest_found {
        None if fresh => open_new_with(tree, start, next_number, HeadBound::Empty)?,
        None => {
            let gap = lost(start.covered, &segments, None)
                .then(|| gap_of(GapCause::Lost, last_at(&segments, None), start.now));
            // No segment with a number stands, so the gap is the one record of the loss.
            open_with(tree, start, next_number, gap.as_slice(), true, &mut report)?
        }
        Some(newest) => newest_segment(
            tree,
            start,
            newest,
            next_number,
            sink,
            &mut segments,
            &mut report,
        )?,
    };
    // A gap names no segment, so a gap that a segment holds cannot say which tear it is of. Each
    // torn tail gets its gap again, though an earlier start wrote it before a cut stopped its
    // reseal: a second record of a loss is better than none.
    for (at, one) in torn {
        let read = read_one(&one)?;
        if let Some(scan) = torn_scan(&read) {
            let gap = gap_of(GapCause::Torn, own_last(scan, one.first), start.now);
            put_gap(
                tree,
                start,
                &mut open,
                &gap,
                next_number,
                &mut segments,
                &mut report,
            )?;
        }
        if let Some(known) = settle(tree, start, &one, read, sink, &mut report)? {
            segments[at] = known;
        }
    }
    report.last_id = report.last_id.max(open.last_id());
    segments.sort_by_key(|known| (known.number.is_none(), known.number, known.place));
    Ok(Log {
        segments,
        open,
        report,
    })
}

/// What a start finds of each segment of the log, read with no write: no delete, no seal and no
/// gap. The newest one, which a start takes up again, is in it too, and so is each file with no
/// number, after the others. Each descriptor closes before this returns, so a prune after it holds
/// none.
///
/// # Errors
///
/// A folder or a file that the layer does not trust, or a read that failed.
pub fn survey(tree: &Tree) -> Result<Vec<Known>, SegmentError> {
    let mut report = Report::default();
    let (places, _) = list(tree, &mut report)?;
    let mut surveyed = Vec::new();
    for place in places {
        let Some(reading) = Reading::open(tree, &place.path())? else {
            continue;
        };
        let first = read::first(&reading)?;
        let found = Found {
            place,
            reading,
            first,
        };
        let read = read_one(&found)?;
        let torn = torn_scan(&read).is_some();
        let facts = scan_facts(&read);
        let trailer_next = trailer_next(&read);
        let (shape, entries, damaged, marked) = match read {
            Read::Empty => (Shape::Kept(Kept::Empty), Vec::new(), Vec::new(), false),
            Read::Sealed(entries, marked, _) => (Shape::Sealed, entries, Vec::new(), marked),
            Read::Kept(kept, scan) => {
                let (entries, damaged) =
                    scan.map_or_else(Default::default, |scan| (scan.entries, scan.damaged));
                let marked = !damaged.is_empty();
                (Shape::Kept(kept), entries, damaged, marked)
            }
            Read::Scanned(scan, _) | Read::Broken(scan, _) => {
                let marked = untiled(&scan);
                (Shape::Unsealed, scan.entries, scan.damaged, marked)
            }
        };
        let mut known = known(place, first, shape, &entries, marked);
        known.next_frame = known.next_frame.max(trailer_next);
        with_scan(&mut known, facts);
        known.input_known &= !torn;
        known.damaged = damaged;
        surveyed.push(known);
    }
    surveyed.sort_by_key(|known| (known.number.is_none(), known.number, known.place));
    Ok(surveyed)
}

/// What the scan of a read says past the index that it keeps.
#[derive(Debug, Clone, Copy, Default)]
struct ScanFacts {
    /// Whether the read has a scan: a trailer that reads says nothing more.
    scanned: bool,
    /// The number of its last valid frame of rows or counts.
    last_input: Option<u32>,
    /// The latest time of its valid frames of rows.
    max_at: Option<i64>,
    /// It read the whole file, with no torn tail, no frame of a later version, no end of its budget
    /// and no damage.
    whole: bool,
    /// It ends at a torn tail of rows, whose loss no gap records yet.
    torn: bool,
}

/// What the scan of `read` says past the index that it keeps.
fn scan_facts(read: &Read) -> ScanFacts {
    match read {
        Read::Kept(_, Some(scan)) | Read::Scanned(scan, _) | Read::Broken(scan, _) => ScanFacts {
            scanned: true,
            last_input: scan.last_input,
            max_at: scan.max_at,
            whole: matches!(scan.end, End::File) && scan.damaged.is_empty(),
            torn: scan.torn_rows().is_some(),
        },
        _ => ScanFacts::default(),
    }
}

/// The input of `known` by the facts of its scan, apart from the index that it keeps: its last
/// frame of input and its latest time of rows. Damage that the scan found comes to `known` as its
/// mark, by [`known`]. A kept segment whose scan ends at a torn tail of rows does not know its input,
/// since no gap records that loss. A file with no head whose whole scan read and holds no input
/// counts as one whose input is known. A head that does not read leaves no number, so such a file
/// has no place in the order.
fn with_scan(known: &mut Known, facts: ScanFacts) {
    if !facts.scanned {
        return;
    }
    known.last_input = known.last_input.max(facts.last_input);
    known.max_at = known.max_at.max(facts.max_at);
    match known.shape {
        Shape::Kept(Kept::NoHead) => {
            known.input_known = facts.whole && known.last_input.is_none();
        }
        Shape::Kept(_) => known.input_known &= !facts.torn,
        _ => {}
    }
}

/// The number of the first part of the trailer of `read`, where its trailer reads. Each frame
/// that the segment held has a lower number: a redaction that moved frames into a part of their
/// own keeps the numbers of its trailer past them, so a seal that names one of them does not read
/// as a seal of frames that the log lost.
pub(super) const fn trailer_next(read: &Read) -> Option<u32> {
    match read {
        Read::Sealed(_, _, next) => Some(*next),
        _ => None,
    }
}

/// The scan of `read` where it ends at a torn tail of rows.
fn torn_scan(read: &Read) -> Option<&Scan> {
    match read {
        Read::Scanned(scan, _) | Read::Broken(scan, _) if scan.torn_rows().is_some() => Some(scan),
        _ => None,
    }
}

/// Delete each `.new` of a segment by form 5, or leave each one where a backup holds the lock.
fn delete_new_files(tree: &Tree, news: &[Place], report: &mut Report) -> Result<(), SegmentError> {
    if news.is_empty() {
        return Ok(());
    }
    let paths = news
        .iter()
        .map(|place| format!("{}{}", place.path(), crate::durable::NEW));
    match tree.backups_out()? {
        Some(out) => {
            for path in paths {
                tree.remove(&out, &path)?;
                tracing::info!(target: TARGET, file = %path, "a file of a rewrite that a cut stopped is deleted");
                report.new_files_deleted.push(path);
            }
        }
        None => report.new_files_left.extend(paths),
    }
    Ok(())
}

/// Whether `read` is of a file that holds bytes and no valid frame, which are no cut of its head:
/// no head reads, no intact frame stands, and the scan read to the end of the file or to a torn
/// tail. Such a file moves into `set-aside/`.
pub(super) fn no_valid_frame(read: &Read) -> bool {
    match read {
        Read::Kept(Kept::NoHead, Some(scan)) => {
            !scan.intact
                && scan.valid_end == 0
                && !scan.head_cut
                && matches!(scan.end, End::File | End::Torn(_))
        }
        _ => false,
    }
}

/// Whether `read` is of a head that a cut stopped, with no valid frame: it held no input, and goes
/// as an empty file goes.
fn cut_head(read: &Read) -> bool {
    matches!(read, Read::Kept(Kept::NoHead, Some(scan)) if !scan.intact && scan.valid_end == 0 && scan.head_cut)
}

/// Record into `sink` the evidence of damage of `read`, of the file at `path`: before any seal
/// again, so a start that stops after the seal still lists what it found.
fn record(sink: &Damaged, path: &str, segment: Option<u64>, read: &Read) {
    match read {
        Read::Sealed(_, true, _) => {
            sink.record_footer(path, segment);
        }
        Read::Kept(_, Some(scan)) | Read::Scanned(scan, _) | Read::Broken(scan, _) => {
            for (from, to) in &scan.damaged {
                let evidence = Evidence::Bytes {
                    from: *from,
                    to: *to,
                };
                sink.record(path, segment, evidence, None);
            }
            if let Read::Broken(_, bytes) = read {
                let footer = bytes.len().saturating_sub(FOOTER_BYTES) as u64;
                sink.record(path, segment, Evidence::Trailer { footer }, None);
            }
        }
        _ => {}
    }
}

/// What the set aside of a segment did.
enum Moved {
    /// It left `log/`.
    Out,
    /// It stays, and a warning said why.
    Stays,
    /// A backup holds the lock: nothing moved, and the next start tries again.
    Held,
}

/// Set aside the segment of `found`, which holds no valid frame, under a hold of a backup. With no
/// hold, or where it stays, it is kept as it is.
fn set_aside(
    tree: &Tree,
    start: &Start,
    found: &Found,
    sink: &Damaged,
    report: &mut Report,
) -> Result<Moved, SegmentError> {
    let Some(out) = tree.backups_out()? else {
        return Ok(Moved::Held);
    };
    let path = found.place.path();
    let bytes = tree
        .account()
        .map(|account| folders::set_aside_bytes(account.policy().limit));
    let source = match found.reading.fstat() {
        Ok(stat) => Source::of(&stat),
        Err(error) => {
            tracing::warn!(target: TARGET, segment = %path, %error, "a segment of the query log with no valid frame stays in log/, as its stat failed");
            sink.aside(Aside {
                path,
                to: None,
                stayed: Some(Stayed::Failed(error.to_string())),
            });
            return Ok(Moved::Stays);
        }
    };
    let aside = folders::set_aside(tree, &out, &path, source, start.now, bytes, sink)?;
    match aside.to {
        Some(to) if aside.stayed.is_none() => {
            report.set_aside.push((path, to));
            Ok(Moved::Out)
        }
        _ => Ok(Moved::Stays),
    }
}

/// The shape of a segment that is not the newest, with its reseal where it needs one. `None` for
/// an empty file, which is deleted, and for a file with no valid frame that moved into
/// `set-aside/`.
pub(super) fn settle(
    tree: &Tree,
    start: &Start,
    found: &Found,
    read: Read,
    sink: &Damaged,
    report: &mut Report,
) -> Result<Option<Known>, SegmentError> {
    let path = found.place.path();
    let read = if cut_head(&read) { Read::Empty } else { read };
    let segment = match &found.first {
        First::Head(head, _) => Some(head.segment),
        _ => None,
    };
    record(sink, &path, segment, &read);
    // A set aside that keeps the file warns itself: the kept file needs no second warning.
    let mut warned = false;
    if no_valid_frame(&read) {
        match set_aside(tree, start, found, sink, report)? {
            Moved::Out => return Ok(None),
            Moved::Stays => warned = true,
            Moved::Held => {}
        }
    }
    let facts = scan_facts(&read);
    let trailer_next = trailer_next(&read);
    let (shape, entries, damaged, gaps, marked) = match read {
        Read::Empty => {
            if let Some(out) = tree.backups_out()? {
                tree.remove(&out, &path)?;
                tracing::info!(target: TARGET, segment = %path, "an empty segment, cut before its head, is deleted");
                report.empty_deleted.push(path);
                return Ok(None);
            }
            (
                Shape::Kept(Kept::Empty),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                false,
            )
        }
        Read::Sealed(entries, marked, _) => {
            let gaps = read::gaps(&found.reading, &entries)?;
            report.start_id = report
                .start_id
                .max(read::start_id(&found.reading, &entries)?);
            (Shape::Sealed, entries, Vec::new(), gaps, marked)
        }
        Read::Kept(kept, scan) => {
            if !warned {
                warn_kept(&path, kept);
            }
            match scan {
                Some(scan) => {
                    report.start_id = report.start_id.max(scan.start_id);
                    let marked = !scan.damaged.is_empty();
                    (
                        Shape::Kept(kept),
                        scan.entries,
                        scan.damaged,
                        scan.gaps,
                        marked,
                    )
                }
                None => (Shape::Kept(kept), Vec::new(), Vec::new(), Vec::new(), false),
            }
        }
        Read::Scanned(scan, bytes) | Read::Broken(scan, bytes) => {
            if let Some(at) = scan.torn_rows() {
                let dropped = found.reading.size().saturating_sub(at);
                report.cut.push((path.clone(), at, dropped));
            }
            let shape = reseal_shape(tree, start, found, &bytes, &scan, report)?;
            report.start_id = report.start_id.max(scan.start_id);
            // The mark that the seal again wrote, so a start after this one finds the same input.
            let marked = untiled(&scan);
            (shape, scan.entries, scan.damaged, scan.gaps, marked)
        }
    };
    report
        .damaged
        .extend(damaged.iter().map(|(from, to)| (path.clone(), *from, *to)));
    let mut known = known(found.place, found.first, shape, &entries, marked);
    known.next_frame = known.next_frame.max(trailer_next);
    with_scan(&mut known, facts);
    known.damaged = damaged;
    known.gaps = gaps;
    report.last_id = report.last_id.max(known.last_id);
    Ok(Some(known))
}

/// What the store keeps of a segment that the writer sealed: `sealed`, whose head is `head`.
#[must_use]
pub fn of_sealed(sealed: &super::Sealed, head: Head) -> Known {
    known(
        sealed.place,
        First::Head(head, 0),
        Shape::Sealed,
        &sealed.entries,
        sealed.damaged,
    )
}

pub(super) fn warn_kept(path: &str, kept: Kept) {
    tracing::warn!(
        target: TARGET,
        segment = %path,
        why = ?kept,
        "a segment of the query log stays as it is and takes no write"
    );
}

/// The place of a new segment: the next number in the folder of the day of the clock.
pub(super) fn new_place(tree: &Tree, start: &Start) -> Result<Place, SegmentError> {
    new_place_beside(tree, start, &[])
}

/// [`new_place`], past each place of `taken` in the same folder too: the places that a split of
/// a redaction named for its parts before it wrote them.
fn new_place_beside(tree: &Tree, start: &Start, taken: &[Place]) -> Result<Place, SegmentError> {
    let day = Place::of_day(start.now, 1).ok_or(SegmentError::Clock(start.now))?;
    let slots = free_slots(tree, day, taken, 1)?;
    Ok(slots[0])
}

/// `count` places of new segments in the folder of `day`, each past every name of that folder, a
/// `.new` too, and past each place of `taken` in it, the one after the other.
///
/// # Errors
///
/// A folder that the layer does not trust, or its list that failed.
pub(crate) fn free_slots(
    tree: &Tree,
    day: Place,
    taken: &[Place],
    count: usize,
) -> Result<Vec<Place>, SegmentError> {
    let folder = day.folder();
    let listed = files::list(tree, &folder)?
        .into_iter()
        .filter_map(|(name, _)| {
            let name = name
                .strip_suffix(crate::durable::NEW)
                .unwrap_or(&name)
                .to_owned();
            segment_number(&name)
        })
        .max()
        .unwrap_or(0);
    let held = taken
        .iter()
        .filter(|place| place.folder() == folder)
        .map(|place| place.number)
        .max()
        .unwrap_or(0);
    let past = listed.max(held);
    (1..=count)
        .map(|n| {
            let number = u32::try_from(n)
                .ok()
                .and_then(|n| past.checked_add(n))
                .ok_or(SegmentError::Clock(day.day_start()))?;
            Ok(Place { number, ..day })
        })
        .collect()
}

/// Open the segment `number` of the store `store` after the open one was sealed: in the folder of
/// the UTC day of `now`, under the next number of that day, with its head synced. Its head knows
/// no bound.
///
/// # Errors
///
/// A clock that names no day of a folder, or the step of the durable layer that failed.
pub fn open_next(
    tree: &Tree,
    store: [u8; 16],
    number: u64,
    now: i64,
    size_bound: u64,
) -> Result<OpenSegment, SegmentError> {
    open_next_with(tree, store, number, (now, size_bound), HeadBound::Unknown)
}

/// [`open_next`], with `bound` in the head, at `now` and with the size bound of the pair.
///
/// # Errors
///
/// As [`open_next`].
pub fn open_next_with(
    tree: &Tree,
    store: [u8; 16],
    number: u64,
    at: (i64, u64),
    bound: HeadBound,
) -> Result<OpenSegment, SegmentError> {
    open_next_beside(tree, store, number, at, bound, &[])
}

/// [`open_next_with`], at a place past each place of `taken` in the folder of its day too: the
/// places that a split of a redaction named for its parts and did not write yet.
///
/// # Errors
///
/// As [`open_next`].
pub(crate) fn open_next_beside(
    tree: &Tree,
    store: [u8; 16],
    number: u64,
    (now, size_bound): (i64, u64),
    bound: HeadBound,
    taken: &[Place],
) -> Result<OpenSegment, SegmentError> {
    let start = Start {
        store,
        now,
        covered: None,
        size_bound,
        bound,
    };
    let place = new_place_beside(tree, &start, taken)?;
    OpenSegment::open_with(
        tree,
        place,
        number,
        start.store,
        (start.now, start.size_bound),
        bound,
    )
}

/// [`open_next_beside`], where a head that finds no room twice gives
/// [`SegmentError::HeadWaits`]: its file stands under `number`, and the caller writes its head
/// again once room comes back, through [`super::HeadWaits::retry`].
///
/// # Errors
///
/// As [`open_next`], and [`SegmentError::HeadWaits`].
pub(crate) fn open_next_or_wait(
    tree: &Tree,
    store: [u8; 16],
    number: u64,
    (now, size_bound): (i64, u64),
    bound: HeadBound,
    taken: &[Place],
) -> Result<OpenSegment, SegmentError> {
    let start = Start {
        store,
        now,
        covered: None,
        size_bound,
        bound,
    };
    let place = new_place_beside(tree, &start, taken)?;
    OpenSegment::open_or_wait(
        tree,
        place,
        number,
        start.store,
        (start.now, start.size_bound),
        bound,
    )
}

/// Open a new segment of number `number` in the folder of the day of the clock. A start opens it
/// before the rollups of its run count, so its head takes the bound that the caller of the start
/// read from the seals and the frames on the disk.
pub(super) fn open_new(
    tree: &Tree,
    start: &Start,
    number: u64,
) -> Result<OpenSegment, SegmentError> {
    open_new_with(tree, start, number, start.bound)
}

/// [`open_new`], with `bound` in the head.
pub(super) fn open_new_with(
    tree: &Tree,
    start: &Start,
    number: u64,
    bound: HeadBound,
) -> Result<OpenSegment, SegmentError> {
    let place = new_place(tree, start)?;
    OpenSegment::open_with(
        tree,
        place,
        number,
        start.store,
        (start.now, start.size_bound),
        bound,
    )
}
