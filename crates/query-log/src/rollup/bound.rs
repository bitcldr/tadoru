//! The bound of a start from the data: the bound that the head of each segment that a start opens
//! takes, read from the seals and the frames on the disk before any count.
//!
//! The head of a segment bounds the questions of the frames before it: each question of such a
//! frame, of a version that the writer of the head reads, that goes into the count of its own hour
//! has an hour of the bound and the hour after it at most. A question that goes into a correction,
//! or drops as late, needs no bound, as the close writes the mark of its day before its seal.
//!
//! Let E be the latest open hour after a valid seal, by `open_after`, and L the latest hour of a
//! question of a frame past the position that the last valid seal covers. A frame at or before that
//! position was counted before that seal, with an open hour of E at most, so it counted into hours
//! of E and the hour after it at most. That holds for a full seal of a run of hours and for an early
//! seal, which keeps its hour open. A frame past that position counts each question into the hour of
//! that question, whenever a run counts it. So the start can write `max(E, L - 1 h)`, with no reading
//! of the clock.
//!
//! Where the start meets a hole, the frames before the gap went. The first head past the gap
//! whose bound is known bounds them: an `Open` of O joins O to the base, with its mark of the
//! policy, and an `Empty` adds nothing. Where no head past the gap holds a bound, the start has
//! none, and the start of the rollups takes its bound from the clock. The start reads the log as
//! its prunes left it, as the start of the rollups does. A log with no head that reads, but with a
//! file that names an earlier log or a position that the seals cover, opens its first head past a
//! hole, so it has no bound either. A file with no head, a file in `set-aside/` or a missing number
//! can hide questions: with no seal and no head that bounds them, the start has no base.
//!
//! A frame of a later version, one past the budget of a scan, and damaged bytes never count in a
//! build, so the read passes over them and goes on to the next segment. Only a read that fails
//! leaves the bound unknown.

use std::ops::ControlFlow;

use crate::durable::Tree;
use crate::frame::{Gone, HeadBound, Position};
use crate::segment::{Frames, Heads, SegmentError};

use super::HOUR_MS;
use super::frames::walk_frames;
use super::start::{Found, gap_of_numbers, hours_of};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::rollup::bound";

/// The latest hour of a question of the frames of the log past the position that the last valid
/// seal covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Latest {
    /// A read failed, or no bound was read: no head takes a bound from the data.
    Unknown,
    /// The frames read hold no question.
    None,
    /// The latest hour of a question.
    At(i64),
}

/// The earliest start of an hour that an `i64` of milliseconds holds: a head holds only the start
/// of an hour, so the hour before the earliest one stays at it.
pub const EARLIEST_HOUR: i64 = i64::MIN + (HOUR_MS - i64::MIN.rem_euclid(HOUR_MS)) % HOUR_MS;

impl Latest {
    /// The latest of `self` and the hour `hour` of a question that a frame appends.
    #[must_use]
    pub fn with(self, hour: Option<i64>) -> Self {
        match (self, hour) {
            (Self::Unknown, _) | (_, None) => self,
            (Self::None, Some(hour)) => Self::At(hour),
            (Self::At(at), Some(hour)) => Self::At(at.max(hour)),
        }
    }

    /// The bound of a head over the base hour `base`, with the mark `policy`: `None` where L is
    /// not known, or where neither L nor the base gives an hour.
    #[must_use]
    pub fn bound(self, base: Option<i64>, policy: bool) -> Option<HeadBound> {
        let latest = match self {
            Self::Unknown => return None,
            Self::None => None,
            Self::At(hour) => Some(
                hour.checked_sub(HOUR_MS)
                    .map_or(EARLIEST_HOUR, |before| before.max(EARLIEST_HOUR)),
            ),
        };
        let hour = base.max(latest)?;
        Some(HeadBound::Open { hour, policy })
    }
}

/// The base of the bound of the run: the hour that the seals and a head past a gap give, where
/// they give one, and the mark of the policy that the head past the gap holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Base {
    pub hour: Option<i64>,
    pub policy: bool,
}

/// The bound of a start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartBound {
    /// The bound of each head that the start opens.
    pub head: HeadBound,
    /// The base, where the start has a bound from the data. It is none after a read that failed,
    /// at a hole where no head past the gap holds a bound, in a log with no head that reads, in a
    /// log with no seal that holds a file with no head, a file in `set-aside/` or a missing number
    /// that no head of `Empty` explains, and at a month file of a later version.
    pub base: Option<Base>,
    /// L, which each frame that the writer appends raises.
    pub latest: Latest,
}

impl StartBound {
    /// No bound: each head is `Unknown`.
    pub const UNKNOWN: Self = Self {
        head: HeadBound::Unknown,
        base: None,
        latest: Latest::Unknown,
    };
}

/// The bound of a start of the log of `tree`, with the month files `found` and the heads `heads`,
/// read before the start of the log writes anything.
#[must_use]
pub fn start_bound(tree: &Tree, found: &Found, heads: &Heads) -> StartBound {
    #[cfg(test)]
    hooks::count(tree);
    if found.kept().is_some() {
        return StartBound::UNKNOWN;
    }
    let ends = found.seal_ends();
    let sealed = ends.iter().map(|(end, _)| *end).max();
    let skip = Found::floor_rule(ends, sealed.unwrap_or(i64::MIN));
    let numbers: Vec<u64> = heads.heads.iter().map(|head| head.number).collect();
    // A log with no head that reads opens its first head past each file that names an earlier log,
    // and past what the seals cover: a hole for the start of the rollups, with no head past it that
    // holds a bound.
    if numbers.is_empty() && (heads.headless > 0 || heads.aside || found.covered.is_some()) {
        return StartBound {
            head: HeadBound::Unknown,
            base: None,
            latest: Latest::Unknown,
        };
    }
    let gap = gap_of_numbers(skip, &numbers);
    // Where the start meets a hole, the walk starts past the gap, and the first head there whose
    // bound is known bounds the frames before it. Else it starts at the segment that holds the
    // position that the last seal covers. The numbers that a head of `Empty` follows need no
    // account: no frame before it holds a question. So the numbers must run with no gap from 1, or
    // from that head.
    let first = gap.and_then(|at| {
        heads.heads[at..]
            .iter()
            .position(|head| head.bound.is_known())
            .map(|known| at + known)
    });
    let numbers_run = match (gap, first) {
        (None, _) => from_one(&numbers),
        (Some(_), Some(at)) if heads.heads[at].bound == HeadBound::Empty => {
            numbers[at..].windows(2).all(|pair| pair[1] == pair[0] + 1)
        }
        (Some(_), _) => false,
    };
    // A file with no head that reads, a file in `set-aside/` or a missing number can each hide
    // questions. With no seal and no head before them that bounds them, no base holds.
    let evidence = heads.headless > 0 || heads.aside || !numbers_run;
    let (from, base) = match gap {
        Some(at) => {
            let first = first.map(|known| heads.heads[known].bound);
            let base = match first {
                Some(HeadBound::Open { hour, policy }) => Some(Base {
                    hour: sealed.max(Some(hour)),
                    policy,
                }),
                Some(HeadBound::Empty) => Some(Base {
                    hour: sealed,
                    policy: false,
                }),
                Some(HeadBound::Unknown) | None => None,
            };
            (at, base)
        }
        None => {
            let from = found.covered.map_or(0, |covered| {
                numbers.partition_point(|number| *number < covered.segment)
            });
            let base = Base {
                hour: sealed,
                policy: false,
            };
            (from, Some(base))
        }
    };
    let base = base.filter(|base| base.hour.is_some() || !evidence);
    let latest = match latest_past(tree, &heads.heads[from..], found.covered) {
        Ok(latest) => latest,
        Err(error) => {
            tracing::warn!(target: TARGET, %error, "the frames of the log past the seals did not read, so the heads of the start hold no bound");
            return StartBound::UNKNOWN;
        }
    };
    // The files that a job of a redaction deleted: their questions are in no frame on the disk,
    // so the record of the job raises L by the latest hour of each entry past the floor. An entry
    // whose hours are not known in full leaves L unknown.
    let latest = with_gone(latest, &found.gone, skip);
    let head = match base {
        None => HeadBound::Unknown,
        Some(base) => latest.bound(base.hour, base.policy).unwrap_or_else(|| {
            match sealed.is_none() && latest == Latest::None && !evidence {
                true => HeadBound::Empty,
                false => HeadBound::Unknown,
            }
        }),
    };
    StartBound { head, base, latest }
}

/// `latest` raised by the latest hour of each entry of `gone`, the record of a job of a redaction,
/// whose numbers are not all below the floor `skip`. `Unknown` where such an entry has a question
/// past its hours.
#[must_use]
pub fn with_gone(latest: Latest, gone: &[Gone], skip: Option<Position>) -> Latest {
    gone.iter()
        .filter(|entry| skip.is_none_or(|floor| floor.segment <= entry.last))
        .fold(latest, |latest, entry| match entry.unknown {
            true => Latest::Unknown,
            false => latest.with(entry.hours.map(|(_, latest)| latest)),
        })
}

/// Whether `numbers`, the numbers of the heads of the log in their order, run from 1 with no gap.
/// Only a log of no seal, no question and such numbers, with no file that names an earlier log,
/// establishes no history, so that a head says that no frame before it holds a question.
fn from_one(numbers: &[u64]) -> bool {
    numbers.iter().zip(1u64..).all(|(number, at)| *number == at)
}

/// The latest hour of a question in the frames of `heads` past `covered`, by a read that passes
/// over each frame that does not read and goes on to the next segment.
fn latest_past(
    tree: &Tree,
    heads: &[crate::segment::HeadOf],
    covered: Option<Position>,
) -> Result<Latest, SegmentError> {
    #[cfg(test)]
    hooks::fail_read(tree)?;
    let mut latest = Latest::None;
    for head in heads {
        let Some(mut frames) = Frames::open(tree, &head.path)? else {
            continue;
        };
        walk_frames(&mut frames, &mut |frame, body| {
            let at = Position {
                segment: head.number,
                frame,
            };
            if Some(at) > covered || covered.is_none() {
                latest = latest.with(hours_of(body).map(|(_, most)| most));
            }
            ControlFlow::Continue(())
        })?;
    }
    Ok(latest)
}

/// The latest hour of a question of `body`, for a frame that the writer appends: none for a frame
/// that holds no question.
#[must_use]
pub fn latest_of(body: &crate::frame::Body<'_>) -> Option<i64> {
    hours_of(body).map(|(_, most)| most)
}

/// A read of the bound that fails, for the tests.
#[cfg(test)]
pub(crate) mod hooks {
    use std::path::PathBuf;
    use std::sync::Mutex;

    use crate::durable::Tree;
    use crate::segment::SegmentError;

    /// The roots of the trees whose next read of the bound fails, once each.
    pub(crate) static FAIL_ONCE: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    /// The root of the tree of each read of the bound, in order.
    pub(crate) static READS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    /// Count a read of the bound of `tree`.
    pub(super) fn count(tree: &Tree) {
        READS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(tree.path().to_path_buf());
    }

    /// The root of the tree of each try of a start of the log, in order.
    pub(crate) static TRIES: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    /// Count a try of the start of the log of `tree`.
    pub(crate) fn note_try(tree: &Tree) {
        TRIES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(tree.path().to_path_buf());
    }

    /// The tries of a start of the log of the tree at `root` so far.
    pub(crate) fn tries_of(root: &std::path::Path) -> usize {
        TRIES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|tried| tried.as_path() == root)
            .count()
    }

    /// The reads of the bound of the tree at `root` so far.
    pub(crate) fn reads_of(root: &std::path::Path) -> usize {
        READS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|read| read.as_path() == root)
            .count()
    }

    /// Fail this read where a test asked for it for `tree`.
    pub(super) fn fail_read(tree: &Tree) -> Result<(), SegmentError> {
        let mut roots = FAIL_ONCE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match roots.iter().position(|root| root == tree.path()) {
            Some(at) => {
                roots.remove(at);
                Err(SegmentError::Broken(
                    "a test fails the read of the bound".to_owned(),
                ))
            }
            None => Ok(()),
        }
    }
}
