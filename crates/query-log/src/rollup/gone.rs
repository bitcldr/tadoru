//! The segments that a job of a redaction deletes with a number, whose input no seal can hold in
//! full: the hours of their questions, read just before the delete, for the record of the job.
//!
//! A start of the rollups that reads the log after such a delete cannot tell the number that went
//! from a number that a start skipped. So the job keeps a record of the segments in its file, and a
//! start that meets it leaves the hours of their questions dark and marks the days of their
//! corrections.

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
