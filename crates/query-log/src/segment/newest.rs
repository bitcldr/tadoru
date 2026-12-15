//! The newest segment at a start: the segment that the writer goes on with, and the gaps of what a
//! cut of the power took.
//!
//! The newest segment takes the appends again where it can: its torn tail is cut by the gap that
//! takes its place, in one sync. Where it must seal, as on a later UTC day, after a seal that a
//! cut stopped, where the last seal covers frames past its end, or where it cannot take its gaps,
//! the next segment opens first and takes the gaps, and the newest one is then sealed again by
//! form 2. So a cut of the power never leaves a torn trailer in a segment that is not the newest,
//! and never loses a gap whose tail is gone.

use super::damaged::{Damaged, Evidence};
use super::open::{AppendError, OpenSegment};
use super::read::{self, First, Reading, Scan};
use super::start::{
    Found, Kept, Known, Read, Report, Shape, Start, floor_of, known, new_place, open_new, read_one,
    reseal, settle, untiled, warn_kept,
};
use super::{Rule, SegmentError};
use crate::durable::Tree;
use crate::frame::{self, Body, Gap, GapCause, Head, Position};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::segment::newest";

/// The open segment that the writer goes on with, from the newest segment of the log.
pub(super) fn newest_segment(
    tree: &Tree,
    start: &Start,
    newest: Found,
    next_number: u64,
    sink: &Damaged,
    segments: &mut Vec<Known>,
    report: &mut Report,
) -> Result<OpenSegment, SegmentError> {
    let path = newest.place.path();
    let First::Head(head, _) = newest.first else {
        return open_owing(tree, start, next_number, segments, report);
    };
    report.store = Some(head.store);
    let (scan, bytes) = match read_one(&newest)? {
        Read::Scanned(scan, bytes) => (scan, bytes),
        Read::Sealed(entries, marked, next) => {
            if marked {
                sink.record_footer(&path, Some(head.segment));
            }
            let file = tree.reopen(&path)?;
            file.cut(newest.reading.size())?;
            file.sync_data()?;
            let mut known = known(newest.place, newest.first, Shape::Sealed, &entries, marked);
            known.next_frame = known.next_frame.max(Some(next));
            known.gaps = read::gaps(&newest.reading, &entries)?;
            report.start_id = report
                .start_id
                .max(read::start_id(&newest.reading, &entries)?);
            return settled(tree, start, known, next_number, segments, report);
        }
        // A damaged trailer, which a seal wrote after it synced each frame, so no tail is torn; or
        // a segment that takes no write. Each is sealed again by form 2 where it can be, as a
        // segment that is not the newest, and takes no append.
        other => {
            let Some(known) = settle(tree, start, &newest, other, sink, report)? else {
                return open_owing(tree, start, next_number, segments, report);
            };
            return settled(tree, start, known, next_number, segments, report);
        }
    };
    report.last_id = report.last_id.max(scan.rows.last_id);
    report.start_id = report.start_id.max(scan.start_id);
    for (from, to) in &scan.damaged {
        let evidence = Evidence::Bytes {
            from: *from,
            to: *to,
        };
        sink.record(&path, Some(head.segment), evidence, None);
    }
    report.damaged.extend(
        scan.damaged
            .iter()
            .map(|(from, to)| (path.clone(), *from, *to)),
    );
    let own = scan.rows.span.map(|(_, most)| most);
    let at = last_at(segments, own).or(Some(head.opened_at));
    let covered_past = past(start.covered, head.segment, scan.next_frame);
    let own_lost = read::lost_gap(&scan.gaps);
    let lost = lost(
        start.covered,
        segments,
        Some((head.segment, scan.next_frame)),
    ) && !lost_written(
        start.covered,
        carriers(segments).chain([(head.segment, own_lost)]),
    );
    let Some(floor) = floor_of(start.covered, head.segment, scan.next_frame) else {
        warn_kept(&path, Kept::Covered);
        let mut known = known(
            newest.place,
            newest.first,
            Shape::Kept(Kept::Covered),
            &scan.entries,
            untiled(&scan),
        );
        known.gaps = scan.gaps;
        known.damaged = scan.damaged;
        return settled(tree, start, known, next_number, segments, report);
    };
    let torn = scan.torn_rows();
    let stopped_seal = scan.trailer_start;
    let kept_end = scan.kept_end();
    let mut gaps = Vec::new();
    if torn.is_some() {
        gaps.push(gap_of(
            GapCause::Torn,
            own.or(Some(head.opened_at)),
            start.now,
        ));
    }
    // A torn tail and the frames that a seal counted past the end are two facts, and each has its
    // gap.
    if lost {
        gaps.push(gap_of(GapCause::Lost, at, start.now));
    }
    // A panic of the flow wrote the first gap of its loss, and the process ended before the second
    // one: it goes here, from the end of the first to now.
    if let Some(first) = read::open_panic(panic_gaps(segments, &scan.gaps)) {
        gaps.push(read::after_panic(&first, start.now));
    }
    let own_gaps = scan.gaps.clone();
    let damaged = scan.damaged.clone();
    let file = tree.reopen(&path)?;
    let written = torn.unwrap_or(scan.valid_end);
    let mut open = OpenSegment::resume(
        newest.place,
        head,
        file,
        written,
        scan,
        floor,
        start.size_bound,
    );
    let bodies: Vec<Body<'_>> = gaps.iter().map(|gap| Body::Gap(*gap)).collect();
    let seal = stopped_seal.is_some()
        || covered_past
        || open.due(start.now).is_some()
        || !open.takes(&bodies);
    if let Some(at) = torn.or(stopped_seal) {
        let dropped = newest.reading.size().saturating_sub(at);
        tracing::info!(target: TARGET, segment = %path, at, dropped, "the torn tail of the newest segment is cut");
        report.cut.push((path.clone(), at, dropped));
    }
    if !seal {
        // The frames that the start read can be in the cache of pages of the system alone, as a
        // process that ended with no sync leaves them, so they reach the disk before any frame
        // after them counts. A gap of a torn tail goes where the tail was, in one sync with its
        // cut.
        open.sync()?;
        for (n, gap) in gaps.iter().enumerate() {
            if let Written::Refused(_) =
                write_gap(&mut open, gap, n == 0 && torn.is_some(), report)?
            {
                return Err(SegmentError::Broken(format!("{path}: a gap that it takes")));
            }
        }
        return Ok(open);
    }
    // The seal of a start: the next segment opens first and takes each gap, then this one is
    // sealed again by form 2, so a cut of the power never leaves a torn trailer, and never loses a
    // gap whose tail is gone.
    let next = open_with(tree, start, next_number, &gaps, false, report)?;
    let entries = std::mem::take(&mut open.entries);
    let names = std::mem::take(&mut open.names);
    drop(open);
    let marked = !super::seal::tiles(&entries, kept_end);
    let shape = match reseal(tree, &path, &bytes, &entries, &names, kept_end, floor)? {
        true => {
            report.resealed.push(path);
            Shape::Sealed
        }
        false => Shape::Unsealed,
    };
    // The mark that the seal again wrote, so the input is the same after a restart.
    let mut known = known(newest.place, newest.first, shape, &entries, marked);
    known.gaps = own_gaps;
    known.damaged = damaged;
    segments.push(known);
    Ok(next)
}

/// The last time of the rows of a scanned segment, or when it opened.
pub(super) fn own_last(scan: &Scan, first: First) -> Option<i64> {
    scan.rows.span.map(|(_, most)| most).or(match first {
        First::Head(head, _) => Some(head.opened_at),
        First::Later | First::Nothing => None,
    })
}

/// A newest segment that takes no appends, as `known` says: a new segment opens, with the gap of
/// the frames that a seal counted and the log no longer holds, where it owes one.
pub(super) fn settled(
    tree: &Tree,
    start: &Start,
    known: Known,
    next_number: u64,
    segments: &mut Vec<Known>,
    report: &mut Report,
) -> Result<OpenSegment, SegmentError> {
    report.last_id = report.last_id.max(known.last_id);
    let at = last_at(segments, known.max_at).or(known.opened_at);
    let newest = known.number.zip(Some(known.next_frame.unwrap_or(0)));
    let owed = lost(start.covered, segments, newest)
        && !lost_written(
            start.covered,
            carriers(segments).chain(carriers(std::slice::from_ref(&known))),
        );
    segments.push(known);
    let mut gaps: Vec<Gap> = owed
        .then(|| gap_of(GapCause::Lost, at, start.now))
        .into_iter()
        .collect();
    // A seal can close the segment of the first gap of a panic before its second gap: the new
    // segment takes the second one.
    if let Some(first) = read::open_panic(panic_gaps(segments, &[])) {
        gaps.push(read::after_panic(&first, start.now));
    }
    open_with(tree, start, next_number, &gaps, false, report)
}

/// A new segment of number `number` where the newest one holds nothing: with the second gap of a
/// panic that the segments before it hold with no second gap.
fn open_owing(
    tree: &Tree,
    start: &Start,
    number: u64,
    segments: &[Known],
    report: &mut Report,
) -> Result<OpenSegment, SegmentError> {
    let owed: Vec<Gap> = read::open_panic(panic_gaps(segments, &[]))
        .map(|first| read::after_panic(&first, start.now))
        .into_iter()
        .collect();
    open_with(tree, start, number, &owed, false, report)
}

/// The gaps of `segments` that have a number, in their order, then `own`, those of the newest
/// segment: the gaps that a start reads for a panic with no second gap.
fn panic_gaps<'g>(segments: &'g [Known], own: &'g [(u32, Gap)]) -> impl Iterator<Item = &'g Gap> {
    segments
        .iter()
        .filter(|known| known.number.is_some())
        .flat_map(|known| known.gaps.iter())
        .chain(own)
        .map(|(_, gap)| gap)
}

/// Whether the seal of `covered` counted a frame of the segment `number` at or past `next_frame`,
/// or a segment past it: frames that the log no longer holds.
pub(super) fn past(covered: Option<Position>, number: u64, next_frame: u32) -> bool {
    covered.is_some_and(|covered| {
        covered.segment > number || (covered.segment == number && covered.frame >= next_frame)
    })
}

/// Whether the seal of `covered` counted frames that the log no longer holds: frames past the end
/// of the segment that it names, or a segment past the newest one. `newest` is the number of the
/// newest segment and its next frame, and `segments` are the others.
///
/// Retention removes the oldest segments first. So a segment that `covered` names and no file
/// holds went by retention, once a seal covered it, only where no segment before it stands. Where
/// one does, as after a restore of a part whose seal is newer than the files, its frames are lost.
pub(super) fn lost(
    covered: Option<Position>,
    segments: &[Known],
    newest: Option<(u64, u32)>,
) -> bool {
    let Some(covered) = covered else {
        return false;
    };
    match newest {
        None => true,
        Some((number, next)) if covered.segment == number => covered.frame >= next,
        Some((number, _)) if covered.segment > number => true,
        Some(_) => match segments
            .iter()
            .find(|known| known.number == Some(covered.segment))
        {
            Some(known) => known.next_frame.is_none_or(|next| covered.frame >= next),
            None => segments
                .iter()
                .any(|known| known.number.is_some_and(|number| number < covered.segment)),
        },
    }
}

/// The number of each segment of `segments` that has one, with the largest number of a gap of the
/// cause `Lost` that it holds.
pub(super) fn carriers(segments: &[Known]) -> impl Iterator<Item = (u64, Option<u32>)> + '_ {
    segments.iter().filter_map(|known| {
        known
            .number
            .map(|number| (number, read::lost_gap(&known.gaps)))
    })
}

/// Whether a segment of `carriers` holds a gap of the frames that `covered` counted already, as an
/// earlier start wrote it: a gap of the cause `Lost` at a place past `covered`, which only a start
/// after that seal wrote. Each carrier is the number of a segment and the largest number of such
/// a gap in it, so the gap counts though its segment is no longer the newest.
pub(super) fn lost_written(
    covered: Option<Position>,
    carriers: impl IntoIterator<Item = (u64, Option<u32>)>,
) -> bool {
    let Some(covered) = covered else {
        return false;
    };
    carriers.into_iter().any(|(number, gap)| {
        gap.is_some_and(|gap| {
            number > covered.segment || (number == covered.segment && gap > covered.frame)
        })
    })
}

/// The largest `at` of a row of `segments` and of `own`, the last row of the newest segment.
pub(super) fn last_at(segments: &[Known], own: Option<i64>) -> Option<i64> {
    segments
        .iter()
        .filter_map(|known| known.max_at)
        .chain(own)
        .max()
}

/// A gap of an unknown count from `last`, the last time that the log holds, to the clock. The
/// range is the least and the largest of the two, so a step back of the clock still gives one.
pub(super) fn gap_of(cause: GapCause, last: Option<i64>, now: i64) -> Gap {
    let last = last.unwrap_or(now);
    Gap {
        from_at: last.min(now),
        to_at: last.max(now),
        rows: None,
        cause,
    }
}

/// A new segment of number `number`, with `gaps` in it. A segment that owes gaps is written whole
/// before it has its name, by form 1: its head and its gaps go into its `.new`, which is synced and
/// then renamed, and its folder synced. So a cut of the power leaves it whole or not at all, and
/// never a head whose gap is gone, which would read as a segment that a loss never touched.
///
/// The rename waits for the lock of the backups. Where a backup holds it, the head and the gaps go
/// in the order of a normal open, as `alone` is false: another segment then still holds what tells
/// the next start of the loss. Where `alone`, the gap is the one record of a loss, and the start
/// fails rather than lose it; the next start tries again.
pub(super) fn open_with(
    tree: &Tree,
    start: &Start,
    number: u64,
    gaps: &[Gap],
    alone: bool,
    report: &mut Report,
) -> Result<OpenSegment, SegmentError> {
    if gaps.is_empty() {
        return open_new(tree, start, number);
    }
    let Some(out) = tree.backups_out()? else {
        if alone {
            return Err(SegmentError::BackupsHold(format!(
                "{}: a backup holds the lock, and the gap of a loss that no other segment records \
                 goes only into a segment written whole",
                new_place(tree, start)?.path()
            )));
        }
        let mut open = open_new(tree, start, number)?;
        for gap in gaps {
            write_fresh(&mut open, gap, report)?;
        }
        return Ok(open);
    };
    let place = new_place(tree, start)?;
    let path = place.path();
    // A start opens it before the rollups of its run count, so its head takes the bound that the
    // caller of the start read from the disk.
    let head = Head {
        store: start.store,
        segment: number,
        opened_at: start.now,
        bound: start.bound,
    };
    let mut bytes = frame::write(0, &Body::Head(head))?;
    for (n, gap) in (1u32..).zip(gaps) {
        bytes.extend_from_slice(&frame::write(n, &Body::Gap(*gap))?);
    }
    tree.make_folders(&place.folder())?;
    let mut rewrite = tree.rewrite(&path)?;
    rewrite.write(&bytes)?;
    rewrite.finish(&out)?;
    drop(out);
    report.gaps.extend_from_slice(gaps);
    tracing::debug!(target: TARGET, segment = %path, number, gaps = gaps.len(), "a segment opened whole with its gaps");
    let scan = read::scan(&bytes);
    let (end, next) = (scan.valid_end, scan.next_frame);
    let mut open = OpenSegment::resume(
        place,
        head,
        tree.reopen(&path)?,
        end,
        scan,
        next,
        start.size_bound,
    );
    open.sync()?;
    Ok(open)
}

/// Whether a gap went into the open segment.
pub(super) enum Written {
    Yes,
    /// A rule of the seal refuses it, and nothing is written.
    Refused(Rule),
}

/// Write `gap` into `open`, and sync it. `over_tail` writes it where the torn tail was, and cuts
/// the file after it in the same sync.
pub(super) fn write_gap(
    open: &mut OpenSegment,
    gap: &Gap,
    over_tail: bool,
    report: &mut Report,
) -> Result<Written, SegmentError> {
    let body = Body::Gap(*gap);
    let written = match over_tail {
        true => open.append_over_tail(&body).map(drop),
        false => open
            .append(&body)
            .map(drop)
            .and_then(|()| open.sync().map_err(Into::into)),
    };
    match written {
        Ok(()) => {
            report.gaps.push(*gap);
            Ok(Written::Yes)
        }
        Err(AppendError::SealFirst(rule)) => Ok(Written::Refused(rule)),
        Err(AppendError::Segment(error)) => Err(error),
        Err(other) => Err(SegmentError::Broken(format!(
            "{}: {other}",
            open.place().path()
        ))),
    }
}

/// Write `gap` into `open`, a new segment that holds a few gaps after its head at most, which no
/// rule of the seal refuses.
fn write_fresh(open: &mut OpenSegment, gap: &Gap, report: &mut Report) -> Result<(), SegmentError> {
    match write_gap(open, gap, false, report)? {
        Written::Yes => Ok(()),
        Written::Refused(rule) => Err(SegmentError::Broken(format!(
            "{}: a new segment refuses a gap by {rule:?}",
            open.place().path()
        ))),
    }
}

/// Write `gap` into `open`, and sync it, before the reseal that drops the torn tail of another
/// segment. Where a rule of the seal refuses it, `open` is sealed, and the next segment, numbered
/// from `next_number`, opens in its place and takes the gap. So the gap of a tail is always on the
/// disk before the tail goes. The summary of the segment sealed goes into `segments`.
pub(super) fn put_gap(
    tree: &Tree,
    start: &Start,
    open: &mut OpenSegment,
    gap: &Gap,
    next_number: u64,
    segments: &mut Vec<Known>,
    report: &mut Report,
) -> Result<(), SegmentError> {
    let Written::Refused(rule) = write_gap(open, gap, false, report)? else {
        return Ok(());
    };
    let number = next_number.max(open.number().saturating_add(1));
    let next = open_new(tree, start, number)?;
    let full = std::mem::replace(open, next);
    let sealed = full.seal(rule)?;
    let path = sealed.place.path();
    tracing::info!(target: TARGET, segment = %path, rule = ?rule, "the open segment takes no gap of a torn tail, and is sealed");
    let reading = Reading::open(tree, &path)?
        .ok_or_else(|| SegmentError::Broken(format!("{path}: gone after its seal")))?;
    let mut known = known(
        sealed.place,
        read::first(&reading)?,
        Shape::Sealed,
        &sealed.entries,
        sealed.damaged,
    );
    known.gaps = read::gaps(&reading, &sealed.entries)?;
    report.last_id = report.last_id.max(known.last_id);
    segments.push(known);
    write_fresh(open, gap, report)
}
