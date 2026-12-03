//! The newest segment at a start: the segment that the writer goes on with, and the gaps of what a
//! cut of the power took.
//!
//! The newest segment takes the appends again where it can: its torn tail is cut by the gap that
//! takes its place, in one sync. Where it must seal, as on a later UTC day, after a seal that a
//! cut stopped, where the last seal covers frames past its end, or where it cannot take its gaps,
//! the next segment opens first and takes the gaps, and the newest one is then sealed again by
//! form 2. So a cut of the power never leaves a torn trailer in a segment that is not the newest,
//! and never loses a gap whose tail is gone.

use super::SegmentError;
use super::open::OpenSegment;
use super::read::{self, First, Scan};
use super::start::{
    Found, Kept, Known, Read, Report, Shape, Start, floor_of, known, open_new, read_one, reseal,
    reseal_shape, settle, warn_kept,
};
use crate::durable::Tree;
use crate::frame::{Body, Gap, GapCause, Position};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::segment::newest";

/// The open segment that the writer goes on with, from the newest segment of the log, and the gaps
/// that it held before the start.
pub(super) fn newest_segment(
    tree: &Tree,
    start: &Start,
    newest: Found,
    next_number: u64,
    segments: &mut Vec<Known>,
    report: &mut Report,
) -> Result<(OpenSegment, Vec<Gap>), SegmentError> {
    let path = newest.place.path();
    let First::Head(head, _) = newest.first else {
        return Ok((open_new(tree, start, next_number)?, Vec::new()));
    };
    report.store = Some(head.store);
    let none = |open| Ok((open, Vec::new()));
    let (scan, bytes) = match read_one(&newest)? {
        Read::Scanned(scan, bytes) => (scan, bytes),
        Read::Sealed(entries) => {
            let file = tree.reopen(&path)?;
            file.cut(newest.reading.size())?;
            file.sync_data()?;
            let mut known = known(newest.place, newest.first, Shape::Sealed, &entries);
            known.lost_gap = read::lost_gap(&read::gaps(&newest.reading, &entries)?);
            report.start_id = report
                .start_id
                .max(read::start_id(&newest.reading, &entries)?);
            return none(settled(tree, start, known, next_number, segments, report)?);
        }
        Read::Broken(scan, bytes) => {
            let shape = reseal_shape(tree, start, &newest, &bytes, &scan, report)?;
            let mut known = known(newest.place, newest.first, shape, &scan.entries);
            known.lost_gap = read::lost_gap(&scan.gaps);
            report.start_id = report.start_id.max(scan.start_id);
            return none(settled(tree, start, known, next_number, segments, report)?);
        }
        other => {
            let Some(known) = settle(tree, start, &newest, other, report)? else {
                return none(open_new(tree, start, next_number)?);
            };
            return none(settled(tree, start, known, next_number, segments, report)?);
        }
    };
    report.last_id = report.last_id.max(scan.rows.last_id);
    report.start_id = report.start_id.max(scan.start_id);
    report.damaged.extend(
        scan.damaged
            .iter()
            .map(|(from, to)| (path.clone(), *from, *to)),
    );
    let own = scan.rows.span.map(|(_, most)| most);
    let at = last_at(segments, own).or(Some(head.opened_at));
    let covered_past = past(start.covered, head.segment, scan.next_frame);
    let lost = lost(
        start.covered,
        segments,
        Some((head.segment, scan.next_frame)),
    ) && !gap_written(start.covered, head.segment, read::lost_gap(&scan.gaps));
    let Some(floor) = floor_of(start.covered, head.segment, scan.next_frame) else {
        warn_kept(&path, Kept::Covered);
        let known = known(
            newest.place,
            newest.first,
            Shape::Kept(Kept::Covered),
            &scan.entries,
        );
        return none(settled(tree, start, known, next_number, segments, report)?);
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
    let held: Vec<Gap> = scan.gaps.iter().map(|(_, gap)| *gap).collect();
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
            if !write_gap(&mut open, gap, n == 0 && torn.is_some(), report)? {
                return Err(SegmentError::Broken(format!("{path}: a gap that it takes")));
            }
        }
        return Ok((open, held));
    }
    // The seal of a start: the next segment opens first and takes each gap, then this one is
    // sealed again by form 2, so a cut of the power never leaves a torn trailer, and never loses a
    // gap whose tail is gone.
    let mut next = open_new(tree, start, next_number)?;
    for gap in &gaps {
        write_gap(&mut next, gap, false, report)?;
    }
    let entries = std::mem::take(&mut open.entries);
    let names = std::mem::take(&mut open.names);
    drop(open);
    let shape = match reseal(tree, &path, &bytes, &entries, &names, kept_end, floor)? {
        true => {
            report.resealed.push(path);
            Shape::Sealed
        }
        false => Shape::Unsealed,
    };
    segments.push(known(newest.place, newest.first, shape, &entries));
    Ok((next, Vec::new()))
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
        && !known
            .number
            .is_some_and(|number| gap_written(start.covered, number, known.lost_gap));
    segments.push(known);
    let gap = owed.then(|| gap_of(GapCause::Lost, at, start.now));
    open_with(tree, start, next_number, gap, report)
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
/// newest segment and its next frame, and `segments` are the others. A segment that `covered`
/// names and no file holds, before the newest one, went by retention, once a seal covered it.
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
        Some(_) => segments
            .iter()
            .find(|known| known.number == Some(covered.segment))
            .is_some_and(|known| known.next_frame.is_none_or(|next| covered.frame >= next)),
    }
}

/// Whether the newest segment `number` holds a gap of the frames that `covered` counted already,
/// as an earlier start wrote it: its largest such gap is `lost_gap`, and is past `covered`.
pub(super) fn gap_written(covered: Option<Position>, number: u64, lost_gap: Option<u32>) -> bool {
    match (covered, lost_gap) {
        (Some(covered), Some(gap)) => {
            number > covered.segment || (number == covered.segment && gap > covered.frame)
        }
        _ => false,
    }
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

/// A new segment, with `gap` in it where one is owed.
pub(super) fn open_with(
    tree: &Tree,
    start: &Start,
    number: u64,
    gap: Option<Gap>,
    report: &mut Report,
) -> Result<OpenSegment, SegmentError> {
    let mut open = open_new(tree, start, number)?;
    if let Some(gap) = gap {
        write_gap(&mut open, &gap, false, report)?;
    }
    Ok(open)
}

/// Write `gap` into `open`, and sync it. `over_tail` writes it where the torn tail was, and cuts
/// the file after it in the same sync. `false` where a rule of the seal refuses it, and nothing is
/// written.
pub(super) fn write_gap(
    open: &mut OpenSegment,
    gap: &Gap,
    over_tail: bool,
    report: &mut Report,
) -> Result<bool, SegmentError> {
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
            Ok(true)
        }
        Err(super::AppendError::SealFirst(_)) => Ok(false),
        Err(super::AppendError::Segment(error)) => Err(error),
        Err(other) => Err(SegmentError::Broken(format!(
            "{}: {other}",
            open.place().path()
        ))),
    }
}
