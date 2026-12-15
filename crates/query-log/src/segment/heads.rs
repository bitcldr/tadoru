//! The heads of the segments of the log, read alone: what the bound of a start takes from the
//! files before the start of the log writes any of them.

use super::read::{First, Reading, first};
use super::start::{Report, list};
use super::{SET_ASIDE, SegmentError, files};
use crate::durable::Tree;
use crate::frame::HeadBound;

/// The head of one segment that reads, with the path of its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadOf {
    pub number: u64,
    pub path: String,
    pub bound: HeadBound,
}

/// The heads of the log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Heads {
    /// Each head that reads, in the order of the numbers.
    pub heads: Vec<HeadOf>,
    /// The files of segments with no head that reads: empty, cut, damaged or of a later version.
    pub headless: usize,
    /// Whether `set-aside/` holds a file.
    pub aside: bool,
}

/// The head of each segment file under `log/`, read alone: no trailer, and no scan. A `.new`
/// file is no segment here, as the start deletes it.
///
/// # Errors
///
/// A folder or a file that the layer does not trust, or a read that failed.
pub fn heads(tree: &Tree) -> Result<Heads, SegmentError> {
    let mut report = Report::default();
    let (places, _) = list(tree, &mut report)?;
    let mut found = Heads {
        aside: !files::list(tree, SET_ASIDE)?.is_empty(),
        ..Heads::default()
    };
    for place in places {
        let path = place.path();
        let Some(reading) = Reading::open(tree, &path)? else {
            continue;
        };
        match first(&reading)? {
            First::Head(head, _) => found.heads.push(HeadOf {
                number: head.segment,
                path,
                bound: head.bound,
            }),
            First::Later | First::Nothing => found.headless += 1,
        }
    }
    found.heads.sort_by_key(|head| head.number);
    Ok(found)
}
