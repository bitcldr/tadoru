//! Step 4 of a redaction for the segments: each segment up to the boundary, one in each turn of
//! the writer, under one hold of the backups, by rising number past the cursor.
//!
//! The file in work of the job file goes first, as after a cut. Its clear is the same at each
//! try, so the file is right whether its rename took place or not, and its counts come from the
//! job file. The next write of a `.new` cuts the `.new` that a cut left, so a start trusts no
//! `.new`. This build cannot clear a segment with a frame of a later version, or one that no
//! build can read in full: it is deleted in its turn before the cursor moves past it. Each write
//! on a segment is its own operation of the rule of tries. After the segments, a job that purges
//! goes on with the month files.

use super::{Batch, Held, Operation, Step, Work, Write, lasting, list_batch, purge_columns};
use crate::Column;
use crate::durable::{DurableError, NEW, Tree};
use crate::flow::redact::clear::{Refused, clear_segment};
use crate::flow::writer::Writer;
use crate::frame::{Cursor, Head, Job, Phase};
use crate::segment::{Place, Reading, Sealed, SegmentError, of_sealed};

/// The target of the events here.
const TARGET: &str = "state::telemetry::flow::writer::redact::rewrite";

/// A write on a file of step 4 that failed: which write, why, and whether no try clears it.
pub(super) struct Failed {
    pub(super) write: Write,
    pub(super) why: String,
    pub(super) lasting: bool,
}

impl Failed {
    fn durable(write: Write, error: &DurableError) -> Self {
        let (why, lasting) = (error.to_string(), lasting(error));
        Self {
            write,
            why,
            lasting,
        }
    }

    fn segment(write: Write, error: &SegmentError) -> Self {
        let lasting = matches!(error, SegmentError::Durable(error) if lasting(error));
        let why = error.to_string();
        Self {
            write,
            why,
            lasting,
        }
    }
}

/// What step 4 did with one segment.
enum Done {
    /// It is written again, with the rows that it cleared of the name and of the client.
    Written(u64, u64),
    /// It is gone, or its path names another file.
    Gone,
    /// This build cannot clear it, as it holds a frame of a later version or no build can read
    /// it in full, and it is deleted.
    Passed,
}

impl Writer {
    /// Step 4: the next segment past the cursor, from its read to the move of the cursor. A
    /// segment that is gone counts as done, with the counts of the job file where the job file
    /// names it as the file in work, else with 0. Past the last segment, the month files come.
    pub(super) fn step_rewrite(&mut self) {
        let Some(file) = self.redaction.work.as_ref().map(|work| work.file.clone()) else {
            return;
        };
        let Some(boundary) = file.boundary else {
            return self.stall("step 4 of a redaction found no boundary in its job".to_owned());
        };
        let Some((place, number)) = self.segment_due(&file, boundary.segment) else {
            return self.step_months(&file);
        };
        match self.take_hold() {
            Held::Taken => self.try_done(Operation::Segment(number, Write::Hold)),
            Held::Busy => return self.look_later(),
            Held::Failed(why) => {
                return self.failed_try(Operation::Segment(number, Write::Hold), &why, false);
            }
        }
        let done =
            match place.map(|place| self.rewrite_segment(&file, place, number, boundary.line)) {
                None => Ok(Done::Gone),
                Some(done) => done,
            };
        let done = match done {
            Ok(done) => done,
            Err(failed) => {
                let operation = Operation::Segment(number, failed.write);
                return self.failed_try(operation, &failed.why, failed.lasting);
            }
        };
        let Some(mut next) = self.redaction.work.as_ref().map(|work| work.file.clone()) else {
            return;
        };
        // The counts of the file in work come from the job file as this turn left it: a try after
        // its rename finds nothing left to clear, and a segment found replaced at the check counts
        // the same with or without a cut.
        let named = next
            .in_work
            .filter(|work| (work.phase, work.number) == (Phase::Segments, number));
        let counts = match (named, &done) {
            (Some(work), _) => (work.name_rows, work.client_rows),
            (None, Done::Written(name_rows, client_rows)) => (*name_rows, *client_rows),
            (None, Done::Gone | Done::Passed) => (0, 0),
        };
        let (name_rows, client_rows) = next
            .cursor
            .map_or((0, 0), |cursor| (cursor.name_rows, cursor.client_rows));
        next.cursor = Some(Cursor {
            phase: Phase::Segments,
            number,
            name_rows: name_rows.saturating_add(counts.0),
            client_rows: client_rows.saturating_add(counts.1),
        });
        next.in_work = None;
        if let Err(error) = self.write_job(next) {
            let operation = Operation::Segment(number, Write::Cursor);
            return self.failed_try(operation, &error.to_string(), error.lasting());
        }
        self.redaction.held = None;
        if let Some(work) = self.redaction.work.as_mut() {
            work.tries
                .retain(|(of, _)| !matches!(of, Operation::Segment(at, _) if *at == number));
        }
        self.go_to(Step::Rewrite);
    }

    /// The segment of step 4 that comes next in `file`, up to the segment `through`: the file in
    /// work first, then the least number past the cursor. Its place, where retention knows it.
    /// None once the cursor is in the month files, as its number is then the number of a month.
    fn segment_due(&self, file: &Job, through: u64) -> Option<(Option<Place>, u64)> {
        if let Some(work) = file.in_work.filter(|work| work.phase == Phase::Segments) {
            return Some((self.retain.place_of(work.number), work.number));
        }
        if file
            .cursor
            .is_some_and(|cursor| cursor.phase == Phase::Months)
        {
            return None;
        }
        let after = file.cursor.map(|cursor| cursor.number);
        self.retain
            .next_segment(after, through)
            .map(|(place, number)| (Some(place), number))
    }

    /// Write the segment `number` at `place` again, under the hold of the job. Read it, clear it
    /// in memory, and write the job file with it as the file in work. Then write its `.new`, and
    /// rename the `.new` over the file where the path still names the file that was read. A
    /// segment with a frame of a later version, or one that no build can read in full, goes into
    /// the job file as the file in work, then is deleted by form 5. Each write that works clears
    /// the count of its own operation, and of no other.
    fn rewrite_segment(
        &mut self,
        file: &Job,
        place: Place,
        number: u64,
        line: u64,
    ) -> Result<Done, Failed> {
        let path = place.path();
        let done = |work: &mut Option<Work>, write| {
            if let Some(work) = work.as_mut() {
                work.tries
                    .retain(|(of, _)| *of != Operation::Segment(number, write));
            }
        };
        let Some(old) = Reading::open(&self.tree, &path)
            .map_err(|error| Failed::durable(Write::Read, &error))?
        else {
            return Ok(Done::Gone);
        };
        let bytes = old
            .all()
            .map_err(|error| Failed::segment(Write::Read, &error))?;
        done(&mut self.redaction.work, Write::Read);
        let (columns, purge) = (job_columns(file), purge_columns(file));
        let of = (self.store, number);
        let cleared = match clear_segment(&path, &bytes, of, line, &columns, &purge) {
            Ok(cleared) => cleared,
            Err(Refused::Other) => return Ok(Done::Gone),
            Err(Refused::Later) => {
                drop(bytes);
                self.name_in_work(file, number, (0, 0), Some(&path))?;
                return self.remove_passed(
                    old,
                    &path,
                    number,
                    "it holds a frame of a later version",
                );
            }
            Err(Refused::Damaged(why)) => {
                drop(bytes);
                self.name_in_work(file, number, (0, 0), Some(&path))?;
                return self.remove_passed(old, &path, number, &why);
            }
            // No try changes the bytes of the file.
            Err(Refused::Failed(why)) => {
                let (write, lasting) = (Write::Clear, true);
                return Err(Failed {
                    write,
                    why,
                    lasting,
                });
            }
        };
        drop(bytes);
        // A segment that one trailer cannot hold needs parts, which this build does not write
        // yet: its first part alone would lose the rows of the others.
        if !cleared.rest.is_empty() {
            return Err(Failed {
                write: Write::Clear,
                why: format!(
                    "{path}: the segment needs parts past its first, which this build does not write"
                ),
                lasting: true,
            });
        }
        done(&mut self.redaction.work, Write::Clear);
        let counts = (cleared.name_rows, cleared.client_rows);
        self.name_in_work(file, number, counts, None)?;
        let mut rewrite = self
            .tree
            .rewrite(&path)
            .map_err(|error| Failed::durable(Write::New, &error))?;
        rewrite
            .write(&cleared.bytes)
            .map_err(|error| Failed::durable(Write::New, &error))?;
        done(&mut self.redaction.work, Write::New);
        #[cfg(test)]
        self.shared.redaction_hooks.before_check.run();
        let still = still_at(&self.tree, old, &path)?;
        // The check worked, whatever it found.
        done(&mut self.redaction.work, Write::Check);
        let Some(out) = self.redaction.held.as_ref() else {
            let why = "the job holds no hold of the backups".to_owned();
            return Err(Failed {
                write: Write::Hold,
                why,
                lasting: false,
            });
        };
        if !still {
            drop(rewrite);
            self.tree
                .remove(out, &format!("{path}{NEW}"))
                .map_err(|error| Failed::durable(Write::Delete, &error))?;
            tracing::warn!(target: TARGET, segment = %path, number, "step 4 of a redaction found another file at the path of a segment, and counts the segment as gone");
            return Ok(Done::Gone);
        }
        rewrite
            .finish(out)
            .map_err(|error| Failed::durable(Write::Rename, &error))?;
        done(&mut self.redaction.work, Write::Rename);
        let sealed = Sealed {
            place,
            number,
            entries: cleared.entries,
            size: u64::try_from(cleared.bytes.len()).unwrap_or(u64::MAX),
            damaged: false,
        };
        self.retain.rewritten(of_sealed(
            &sealed,
            Head {
                store: self.store,
                segment: number,
                opened_at: cleared.opened_at,
                bound: cleared.bound,
            },
        ));
        tracing::info!(target: TARGET, segment = %path, number, "step 4 of a redaction wrote a segment again");
        Ok(Done::Written(cleared.name_rows, cleared.client_rows))
    }

    /// Write the job file `file` with the segment `number` as the file in work, with its `counts`
    /// of the name and of the client, where it does not name it yet. A segment that step 4 deletes
    /// goes into the list of the deleted names too, as `deleted` says. The list is only a record:
    /// the file in work brings the turn back after a cut.
    fn name_in_work(
        &mut self,
        file: &Job,
        number: u64,
        counts: (u64, u64),
        deleted: Option<&str>,
    ) -> Result<(), Failed> {
        if file
            .in_work
            .is_some_and(|work| (work.phase, work.number) == (Phase::Segments, number))
        {
            return Ok(());
        }
        let mut job = file.clone();
        job.in_work = Some(Cursor {
            phase: Phase::Segments,
            number,
            name_rows: counts.0,
            client_rows: counts.1,
        });
        if let Some(path) = deleted {
            list_batch(
                &mut job.deleted,
                &[path.to_owned()],
                Batch::Four('s', number),
            );
        }
        self.write_job(job).map_err(|error| Failed {
            write: Write::InWork,
            why: error.to_string(),
            lasting: error.lasting(),
        })?;
        self.try_done(Operation::Segment(number, Write::InWork));
        Ok(())
    }

    /// Delete the segment `number` at `path`, read as `old`, by form 5, under the hold of the job:
    /// this build cannot clear it, for the reason `why`. Retention and the rollups forget it, and
    /// where the rollups are off, they start again. Where the path names another file now, that
    /// file stays, and the segment counts as done. The cursor moves past it only after this, so a
    /// cut before the delete brings the turn back.
    fn remove_passed(
        &mut self,
        old: Reading,
        path: &str,
        number: u64,
        why: &str,
    ) -> Result<Done, Failed> {
        #[cfg(test)]
        self.shared.redaction_hooks.before_remove.run();
        let still = still_at(&self.tree, old, path)?;
        self.try_done(Operation::Segment(number, Write::Check));
        if !still {
            tracing::warn!(target: TARGET, segment = %path, number, "step 4 of a redaction found another file at the path of a segment that it cannot clear, and counts the segment as gone");
            return Ok(Done::Gone);
        }
        let Some(out) = self.redaction.held.as_ref() else {
            let why = "the job holds no hold of the backups".to_owned();
            return Err(Failed {
                write: Write::Hold,
                why,
                lasting: false,
            });
        };
        self.tree
            .remove(out, path)
            .map_err(|error| Failed::durable(Write::Remove, &error))?;
        self.try_done(Operation::Segment(number, Write::Remove));
        self.segment_gone(path, Some(number));
        tracing::warn!(target: TARGET, segment = %path, number, why, "step 4 of a redaction deleted a segment that this build cannot clear");
        Ok(Done::Passed)
    }
}

/// Whether `path` of `tree` still names the file `old` that was read: the same device and the
/// same inode. The open and the stat are the check of the path.
pub(super) fn still_at(tree: &Tree, old: Reading, path: &str) -> Result<bool, Failed> {
    let was = old
        .stat()
        .map_err(|error| Failed::segment(Write::Check, &error))?;
    drop(old);
    let now = Reading::open(tree, path)
        .map_err(|error| Failed::durable(Write::Check, &error))?
        .map(|now| now.stat())
        .transpose()
        .map_err(|error| Failed::segment(Write::Check, &error))?;
    Ok(now.is_some_and(|now| (now.0, now.1) == (was.0, was.1)))
}

/// The columns that the requests of `job` clear, each once.
fn job_columns(job: &Job) -> Vec<Column> {
    let mut columns: Vec<Column> = Vec::new();
    for request in &job.requests {
        if !columns.contains(&request.column) {
            columns.push(request.column);
        }
    }
    columns
}
