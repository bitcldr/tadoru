//! The frames of the log that the rollups read: each frame of a segment from its first, for a
//! start that counts them again, and the hourly lists that a seal names. A segment file is read a
//! frame at a time, so the read holds two frames at most, never the file. The read of the bytes
//! of a whole file judges each frame alike.
//!
//! A frame that does not read is passed over where an intact frame follows it, as the scan of a
//! segment does. The read ends at a torn tail. It also ends at a frame of a later version and
//! where the place of the next frame is not known, and then says that the scan is not whole: the
//! frames past that place can hold questions that it did not count.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::ops::ControlFlow;

use crate::durable::Tree;
use crate::frame::{self, After, Before, Body, Budget, Kind, Magic, Position, State};
use crate::segment::{Frames, SegmentError};

use super::lists::OwnedLists;

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::rollup::frames";

/// A segment of the log: its number in the log and its path below the root of the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub number: u64,
    pub path: String,
}

/// How far the read of a segment went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scan {
    /// The file is not there.
    Missing,
    /// Every frame of the file was read, up to its end or a torn tail.
    Whole,
    /// The read ended before the end of the file, for this reason.
    Incomplete(&'static str),
    /// The caller ended the read at a frame, and the frames after it were not read.
    Stopped,
}

/// How a read of [`frames_checked`] went: how far, the frames that it passed over as not valid,
/// and whether a torn tail ended it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub scan: Scan,
    pub passed: u32,
    pub torn: bool,
}

/// The states of the frames of one file, by their place: from the bytes of the whole file, or a
/// frame at a time from the file itself. Both judge each place alike.
trait States {
    type Error;

    /// The length of the file.
    fn len(&self) -> usize;

    /// The state of the frame at `at`, as [`frame::state`] judges it.
    fn state<'u>(
        &mut self,
        at: usize,
        before: Before,
        unpacked: &'u mut Vec<u8>,
        budget: &mut Budget,
    ) -> Result<State<'u>, Self::Error>;
}

/// The bytes of a whole file.
#[cfg_attr(
    not(any(test, feature = "bench-internals")),
    allow(dead_code, reason = "the tests and the benches read it")
)]
struct Whole<'f>(&'f [u8]);

impl States for Whole<'_> {
    type Error = Infallible;

    fn len(&self) -> usize {
        self.0.len()
    }

    fn state<'u>(
        &mut self,
        at: usize,
        before: Before,
        unpacked: &'u mut Vec<u8>,
        budget: &mut Budget,
    ) -> Result<State<'u>, Infallible> {
        Ok(frame::state(self.0, at, before, unpacked, budget))
    }
}

impl States for Frames {
    type Error = SegmentError;

    fn len(&self) -> usize {
        self.size()
    }

    fn state<'u>(
        &mut self,
        at: usize,
        before: Before,
        unpacked: &'u mut Vec<u8>,
        budget: &mut Budget,
    ) -> Result<State<'u>, SegmentError> {
        Frames::state(self, at, before, unpacked, budget)
    }
}

/// Give each valid frame of the log in the segment bytes `file` to `each`, with its number, in
/// the order of the file. How far the read went.
#[cfg_attr(
    not(feature = "bench-internals"),
    allow(dead_code, reason = "the benches read it")
)]
pub fn frames_of(file: &[u8], each: &mut dyn FnMut(u32, &Body<'_>)) -> Scan {
    frames_checked(file, each).scan
}

/// [`frames_of`], with the frames that the read passed over and whether a torn tail ended it.
#[cfg_attr(
    not(any(test, feature = "bench-internals")),
    allow(dead_code, reason = "the tests and the benches read it")
)]
pub fn frames_checked(file: &[u8], each: &mut dyn FnMut(u32, &Body<'_>)) -> Checked {
    let Ok(checked) = walk(&mut Whole(file), &mut |number, body| {
        each(number, body);
        ControlFlow::Continue(())
    });
    checked
}

/// Give each valid frame of the log in the segment file at `path` to `each`, with its number, in
/// the order of the file, a frame at a time: the file is never held whole. The read ends early
/// where `each` breaks, as [`Scan::Stopped`]. How the read went, or none where the file is not
/// there.
///
/// # Errors
///
/// A folder or a file that the layer does not trust, or a read that failed. The frames before
/// the failed read were given to `each`.
pub(crate) fn frames_read(
    tree: &Tree,
    path: &str,
    each: &mut dyn FnMut(u32, &Body<'_>) -> ControlFlow<()>,
) -> Result<Option<Checked>, SegmentError> {
    match Frames::open(tree, path)? {
        Some(mut frames) => walk_frames(&mut frames, each).map(Some),
        None => Ok(None),
    }
}

/// [`frames_read`] of a file that the caller opened: so the caller holds no borrow of its tree
/// while `each` runs.
///
/// # Errors
///
/// A read that failed. The frames before it were given to `each`.
pub(crate) fn walk_frames(
    frames: &mut Frames,
    each: &mut dyn FnMut(u32, &Body<'_>) -> ControlFlow<()>,
) -> Result<Checked, SegmentError> {
    walk(frames, each)
}

/// The read of every frame of `states` from the first, with one budget for the file.
///
/// A frame that does not read is passed over where an intact frame follows it, as the scan of a
/// segment does. The read ends at a torn tail. It also ends at a frame of a later version and
/// where the place of the next frame is not known, and then says that the scan is not whole.
fn walk<S: States>(
    states: &mut S,
    each: &mut dyn FnMut(u32, &Body<'_>) -> ControlFlow<()>,
) -> Result<Checked, S::Error> {
    let (mut passed, mut torn) = (0u32, false);
    let len = states.len();
    let mut budget = Budget::of_len(len);
    let mut before = Before::default();
    let mut at = 0;
    while at < len {
        let mut unpacked = Vec::new();
        match states.state(at, before, &mut unpacked, &mut budget)? {
            State::Valid { header, body } => {
                before.number = Some(header.number);
                if header.kind == Kind::Rows {
                    before.last_id = Some(header.last_id);
                }
                if header.kind.magic() == Magic::Log
                    && header.kind != Kind::TrailerPart
                    && each(header.number, &body).is_break()
                {
                    let scan = Scan::Stopped;
                    return Ok(Checked { scan, passed, torn });
                }
                at += header.frame_len();
            }
            State::Corrupt {
                after: After::Frame(next),
                ..
            } => {
                passed = passed.saturating_add(1);
                at = next;
            }
            State::Unsupported(_) => {
                let scan = Scan::Incomplete("it holds a frame of a later version");
                return Ok(Checked { scan, passed, torn });
            }
            State::Corrupt {
                after: After::Unknown,
                ..
            } => {
                let scan = Scan::Incomplete("it holds frames past the budget of its scan");
                return Ok(Checked { scan, passed, torn });
            }
            State::TornTail => {
                torn = true;
                break;
            }
            State::Corrupt { .. } => {
                passed = passed.saturating_add(1);
                break;
            }
        }
    }
    Ok(Checked {
        scan: Scan::Whole,
        passed,
        torn,
    })
}

/// Give each valid frame of the log in the segment file at `path` to `each`, as
/// [`frames_of`] does, a frame at a time. How far the read went.
///
/// # Errors
///
/// A folder or a file that the layer does not trust, or a read that failed.
pub fn each_frame(
    tree: &Tree,
    path: &str,
    each: &mut dyn FnMut(u32, &Body<'_>),
) -> Result<Scan, SegmentError> {
    let read = frames_read(tree, path, &mut |number, body| {
        each(number, body);
        ControlFlow::Continue(())
    })?;
    Ok(read.map_or(Scan::Missing, |checked| checked.scan))
}

/// The hourly lists of each of `wanted`, a position and the hour that its lists hold, that the
/// segments of `segments` still hold, by their position: each segment read once. An hour of more
/// than one seal has one list for each of them. A list that is gone, or whose frame holds another
/// hour, is missing from the answer. Where `tolerant`, a segment that does not read
/// is passed over, and its lists are missing too.
///
/// # Errors
///
/// A folder or a file that the layer does not trust, or a read that failed, where not
/// `tolerant`.
pub fn hourly_lists(
    tree: &Tree,
    segments: &[Segment],
    wanted: &[(Position, i64)],
    tolerant: bool,
) -> Result<BTreeMap<Position, OwnedLists>, SegmentError> {
    let mut by_segment: BTreeMap<u64, Vec<(u32, i64)>> = BTreeMap::new();
    for (at, hour) in wanted {
        by_segment
            .entry(at.segment)
            .or_default()
            .push((at.frame, *hour));
    }
    let mut found = BTreeMap::new();
    for (number, frames) in by_segment {
        let Some(segment) = segments.iter().find(|segment| segment.number == number) else {
            continue;
        };
        // The lists of a segment join the answer only where its read ends: a read that fails
        // after some of them leaves them all missing, as a segment that did not read at all.
        let mut of_segment = BTreeMap::new();
        let read = each_frame(tree, &segment.path, &mut |at, body| {
            if let Body::HourlyLists(lists) = body
                && frames.contains(&(at, lists.hour))
            {
                let at = Position {
                    segment: number,
                    frame: at,
                };
                of_segment.insert(at, OwnedLists::of(&lists.lists));
            }
        });
        match read {
            Err(error) if !tolerant => return Err(error),
            Err(error) => {
                tracing::warn!(target: TARGET, segment = number, %error, "a segment of the hourly lists of a day did not read, and its hours miss their lists");
            }
            Ok(_) => found.append(&mut of_segment),
        }
    }
    Ok(found)
}
