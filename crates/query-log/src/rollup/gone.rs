//! The segments that a job of a redaction deletes with a number, whose input no seal can hold in
//! full: the hours of their questions, read just before the delete, for the record of the job.
//!
//! A start of the rollups that reads the log after such a delete cannot tell the number that went
//! from a number that a start skipped. So the job keeps a record of the segments in its file, and a
//! start that meets it leaves the hours of their questions dark and marks the days of their
//! corrections.

use std::collections::BTreeSet;
use std::ops::ControlFlow;

use crate::durable::Tree;
use crate::frame::Gone;
use crate::segment::SegmentError;

use super::frames::frames_read;
use super::start::hours_of;

/// What a read of the hours of a file found.
#[derive(Debug, Default)]
pub(crate) struct Hours {
    /// The least and the latest hour of a question that fits an entry.
    pub hours: Option<(i64, i64)>,
    /// A question of an hour that no entry can hold: past the bound of the hours of an entry.
    pub past_bound: bool,
    /// The read failed after the frames that gave `hours`.
    pub error: Option<SegmentError>,
}

impl Hours {
    /// The entry of the file `number`, where the read found a question or failed.
    #[must_use]
    pub(crate) fn entry(&self, number: u64) -> Option<Gone> {
        let unknown = self.past_bound || self.error.is_some();
        (self.hours.is_some() || unknown).then(|| Gone::of(number, self.hours, unknown))
    }
}

/// The least and the latest hour of a question of the frames of the file at `path`, as the read of
/// the rollups walks them. The walk passes over a frame that does not read where an intact frame
/// follows. It ends at a torn tail, at a frame of a later version, and where the place of the next
/// frame is not known: each question past that end counts in no build of this version, so it needs
/// no hour. A file that is not there gives nothing. A read that fails keeps the hours of the frames
/// before it.
pub(crate) fn question_hours(tree: &Tree, path: &str) -> Hours {
    let mut found = Hours::default();
    #[cfg(test)]
    if let Err(error) = hooks::fail_read(&tree.path().join(path)) {
        found.error = Some(error);
        return found;
    }
    let mut hours: Option<(i64, i64)> = None;
    let mut past_bound = false;
    let read = frames_read(tree, path, &mut |_, body| {
        if let Some((least, latest)) = hours_of(body) {
            match Gone::hour_fits(least) && Gone::hour_fits(latest) {
                true => {
                    hours = Some(match hours {
                        None => (least, latest),
                        Some((one, two)) => (one.min(least), two.max(latest)),
                    });
                }
                false => past_bound = true,
            }
        }
        ControlFlow::Continue(())
    });
    found.hours = hours;
    found.past_bound = past_bound;
    found.error = read.err();
    found
}

/// An entry of the record that the rollups hold: they took it live at their start, or they had
/// counted its files in full before their delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeldEntry {
    /// The entry as the rollups took it: its numbers, its hours and its flag.
    pub entry: Gone,
    /// The hour that a seal must pass: the end of the dark range of the entry, or its latest hour.
    pub hour: i64,
    /// The entry came from the record at the start, so its dark hours and its marks are in the
    /// counting.
    pub live: bool,
    /// A seal that the rollups committed after they took the entry passed `hour`.
    pub passed: bool,
    /// The months of the first and the last day that its marks took at the start, where they took
    /// any. A prune by room keeps their files: a later month that it deleted and a close made
    /// again would read as exact, and the mark is all that says what the loss took.
    pub marks: Option<((i32, u8), (i32, u8))>,
}

/// Whether `held` accounts for `entry`: it holds each of its numbers and each of its hours, and
/// `unknown` where `entry` has it. An entry of the record that a merge or a later delete grew is
/// not one that the rollups accounted for.
fn covers(held: &Gone, entry: &Gone) -> bool {
    let numbers = held.first <= entry.first && entry.last <= held.last;
    let hours = match (held.hours, entry.hours) {
        (_, None) => true,
        (Some((least, latest)), Some((first, last))) => least <= first && last <= latest,
        (None, Some(_)) => false,
    };
    numbers && hours && (held.unknown || !entry.unknown)
}

/// The entries of the record of the job that the rollups of a run hold.
#[derive(Debug, Clone, Default)]
pub(crate) struct Held {
    entries: Vec<HeldEntry>,
    /// The entries whose numbers were below the floor of the start: no start reads near them, so
    /// their loss needs nothing more.
    below: Vec<(u64, u64)>,
}

impl Held {
    /// The rollups took `entry` live at their start, with the hour `hour` that a seal must pass,
    /// and the months `marks` of the days that it marks. Where `passed`, the loss needs no seal of
    /// this run: a valid seal on the disk passed that hour, and the entry adds no mark of a day
    /// that the counting must write.
    pub(super) fn take_live(
        &mut self,
        entry: &Gone,
        hour: i64,
        passed: bool,
        marks: Option<((i32, u8), (i32, u8))>,
    ) {
        self.hold(entry, hour, true);
        if let Some(held) = self.entries.last_mut() {
            held.passed = passed;
            held.marks = join_marks(held.marks, marks);
        }
    }

    /// The entry `entry` was below the floor of the start.
    pub(super) fn below_floor(&mut self, entry: &Gone) {
        self.below.push((entry.first, entry.last));
    }

    /// The rollups hold `entry` with the hour `hour`, in place of each entry that they hold of
    /// its numbers. A seal must pass that hour after now, so each mark that the counting holds for
    /// the entry is on the disk before it settles.
    pub(super) fn hold(&mut self, entry: &Gone, hour: i64, live: bool) {
        let within =
            |held: &HeldEntry| entry.first <= held.entry.first && held.entry.last <= entry.last;
        let hour = self
            .entries
            .iter()
            .filter(|held| within(held))
            .map(|held| held.hour)
            .fold(hour, i64::max);
        let marks = self
            .entries
            .iter()
            .filter(|held| within(held))
            .fold(None, |marks, held| join_marks(marks, held.marks));
        self.entries.retain(|held| !within(held));
        self.entries.push(HeldEntry {
            entry: *entry,
            hour,
            live,
            passed: false,
            marks,
        });
    }

    /// The months of the files that hold the marks of the entries, from `from` on.
    pub(super) fn mark_months(&self, from: (i32, u8)) -> BTreeSet<(i32, u8)> {
        self.entries
            .iter()
            .filter_map(|held| held.marks)
            .flat_map(|(first, last)| [first, last])
            .filter(|month| *month >= from)
            .collect()
    }

    /// Each entry that the rollups hold, with the hour that a seal must pass.
    pub(super) fn hours(&self) -> Vec<(Gone, i64)> {
        self.entries
            .iter()
            .map(|held| (held.entry, held.hour))
            .collect()
    }

    /// The rollups of a start again take the hours `old` that the rollups before them held: an
    /// entry that holds the numbers of one of them takes the later hour, and a seal of this run
    /// must pass it.
    pub(super) fn carry(&mut self, old: &[(Gone, i64)]) {
        for held in &mut self.entries {
            let hour = old
                .iter()
                .filter(|(entry, _)| {
                    held.entry.first <= entry.first && entry.last <= held.entry.last
                })
                .map(|(_, hour)| *hour)
                .fold(held.hour, i64::max);
            if hour > held.hour {
                held.hour = hour;
                held.passed = false;
            }
        }
    }

    /// Whether these rollups account for `entry`: it was below the floor of their start, or an
    /// entry that they hold covers it.
    #[must_use]
    pub(super) fn accounts(&self, entry: &Gone) -> bool {
        self.below_covers(entry) || self.entries.iter().any(|held| covers(&held.entry, entry))
    }

    fn below_covers(&self, entry: &Gone) -> bool {
        self.below
            .iter()
            .any(|&(first, last)| first <= entry.first && entry.last <= last)
    }

    /// The rollups committed a seal whose open hour after it is `end`.
    pub(super) fn sealed(&mut self, end: i64) {
        for held in &mut self.entries {
            held.passed |= end > held.hour;
        }
    }

    /// Whether the loss of `entry` is durable for these rollups: it was below the floor of their
    /// start, or an entry that they hold covers it and a seal that they committed since passed
    /// its hour.
    #[must_use]
    pub(super) fn settled(&self, entry: &Gone) -> bool {
        self.below_covers(entry)
            || self
                .entries
                .iter()
                .any(|held| held.passed && covers(&held.entry, entry))
    }
}

/// The months of the marks of two entries as one: the first of the first months and the last of
/// the last ones.
fn join_marks(
    one: Option<((i32, u8), (i32, u8))>,
    two: Option<((i32, u8), (i32, u8))>,
) -> Option<((i32, u8), (i32, u8))> {
    match (one, two) {
        (Some((a, b)), Some((c, d))) => Some((a.min(c), b.max(d))),
        (one, two) => one.or(two),
    }
}

/// A test hook: the read of the hours of a file fails.
#[cfg(test)]
pub(crate) mod hooks {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use crate::segment::SegmentError;

    /// The files whose next read of the hours fails, once each.
    static FAILS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    /// The next read of the hours of the file `file` fails.
    pub(crate) fn fail_once(file: &Path) {
        FAILS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(file.to_path_buf());
    }

    pub(super) fn fail_read(file: &Path) -> Result<(), SegmentError> {
        let mut fails = FAILS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match fails.iter().position(|one| one == file) {
            Some(at) => {
                fails.remove(at);
                Err(SegmentError::Read {
                    path: file.to_path_buf(),
                    source: std::io::Error::other("a test fails the read of the hours"),
                })
            }
            None => Ok(()),
        }
    }
}
