//! The frames of the log that the rollups read: each frame of a segment from its first, for a
//! start that counts them again, and the hourly lists that a seal names.
//!
//! A frame that does not read is passed over where an intact frame follows it, as the scan of a
//! segment does. The read ends at a torn tail. It also ends at a frame of a later version and
//! where the place of the next frame is not known, and then says that the scan is not whole: the
//! frames past that place can hold questions that it did not count.

use std::collections::BTreeMap;

use crate::durable::Tree;
use crate::frame::{self, After, Before, Body, Budget, Kind, Magic, Position, State};
use crate::segment::{Reading, SegmentError};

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
}

/// The bytes of the segment file at `path`, or none where it is not there.
///
/// # Errors
///
/// A folder or a file that the layer does not trust, or a read that failed.
pub fn load(tree: &Tree, path: &str) -> Result<Option<Vec<u8>>, SegmentError> {
    match Reading::open(tree, path)? {
        Some(reading) => Ok(Some(reading.all()?)),
        None => Ok(None),
    }
}

/// How a read of [`frames_checked`] went: how far, the frames that it passed over as not valid,
/// and whether a torn tail ended it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub scan: Scan,
    pub passed: u32,
    pub torn: bool,
}

/// Give each valid frame of the log in the segment bytes `file` to `each`, with its number, in
/// the order of the file. How far the read went.
pub fn frames_of(file: &[u8], each: &mut dyn FnMut(u32, &Body<'_>)) -> Scan {
    frames_checked(file, each).scan
}

/// [`frames_of`], with the frames that the read passed over and whether a torn tail ended it.
pub fn frames_checked(file: &[u8], each: &mut dyn FnMut(u32, &Body<'_>)) -> Checked {
    let (mut passed, mut torn) = (0u32, false);
    let mut budget = Budget::of_file(file);
    let mut before = Before::default();
    let mut at = 0;
    while at < file.len() {
        let mut unpacked = Vec::new();
        match frame::state(file, at, before, &mut unpacked, &mut budget) {
            State::Valid { header, body } => {
                before.number = Some(header.number);
                if header.kind == Kind::Rows {
                    before.last_id = Some(header.last_id);
                }
                if header.kind.magic() == Magic::Log && header.kind != Kind::TrailerPart {
                    each(header.number, &body);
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
                return Checked { scan, passed, torn };
            }
            State::Corrupt {
                after: After::Unknown,
                ..
            } => {
                let scan = Scan::Incomplete("it holds frames past the budget of its scan");
                return Checked { scan, passed, torn };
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
    Checked {
        scan: Scan::Whole,
        passed,
        torn,
    }
}

/// Give each valid frame of the log in the segment file at `path` to `each`, as
/// [`frames_of`] does. How far the read went.
///
/// # Errors
///
/// A folder or a file that the layer does not trust, or a read that failed.
pub fn each_frame(
    tree: &Tree,
    path: &str,
    each: &mut dyn FnMut(u32, &Body<'_>),
) -> Result<Scan, SegmentError> {
    Ok(match load(tree, path)? {
        Some(file) => frames_of(&file, each),
        None => Scan::Missing,
    })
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
        let read = each_frame(tree, &segment.path, &mut |at, body| {
            if let Body::HourlyLists(lists) = body
                && frames.contains(&(at, lists.hour))
            {
                let at = Position {
                    segment: number,
                    frame: at,
                };
                found.insert(at, OwnedLists::of(&lists.lists));
            }
        });
        match read {
            Err(error) if !tolerant => return Err(error),
            Err(error) => {
                tracing::warn!(target: TARGET, segment = number, %error, "a segment of the hourly lists of a day did not read, and its hours miss their lists");
            }
            Ok(_) => {}
        }
    }
    Ok(found)
}
