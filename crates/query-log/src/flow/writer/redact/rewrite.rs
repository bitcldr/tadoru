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
//!
//! A segment whose cleared frames one trailer cannot hold is written as parts (`clear`). The
//! first part keeps its number. The others take numbers that one roll of the writer reserves past
//! its open segment, for every such segment up to the boundary at once, each exactly as many as
//! its clear needs: the reserve. The roll comes before the job names the numbers, so the newest
//! number on the disk is past them, and no start opens one. The parts are written only once the
//! floor of the seals is past their numbers, so no start counts their frames again, or once the
//! rollups are off or 6 hours passed since the roll, by the wall clock or by a bound of the
//! monotonic clock in the run. Then one turn writes each part at the place that the job names for
//! it, then the first part over the segment. Each part is durable before the segment loses its
//! rows. Until that, the parts are staged: no read counts them, and the count of the rows that
//! carry a value counts each as a file that it does not read in full.

use std::time::Duration;

use super::{Batch, Held, Operation, Step, Work, Write, lasting, list_batch, purge_columns};
use crate::Column;
use crate::durable::{DurableError, NEW, Tree};
use crate::flow::redact::clear::{Cleared, Refused, clear_segment};
use crate::flow::writer::{Fault, Writer};
use crate::frame::{Cursor, Head, HeadBound, JOB_SPLITS, Job, Phase, SPLIT_PARTS, Split};
use crate::retention::NoRoom;
use crate::segment::{self, First, Place, Reading, Rule, Sealed, SegmentError, of_sealed};

/// How long the parts of a split wait at most for the floor of the seals after the roll of their
/// reserve, before they are written all the same.
pub(super) const SPLIT_WAIT: Duration = Duration::from_secs(6 * 3_600);

/// How often a split whose parts wait, or that waits for room, looks again.
pub(super) const SPLIT_LOOK: Duration = Duration::from_secs(60);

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
    /// It is written as parts, and waits: the reserve of their numbers was made, or made again,
    /// or the floor of the seals is not past them yet.
    Waits,
}

/// Whether the parts of a split are due.
pub(super) enum Wait {
    Due,
    /// They wait: the job looks again at this time of the monotonic clock.
    Until(Duration),
    /// The wall clock is before the roll of the reserve, at this time.
    Rewind(i64),
}

/// What stands at the place of a part of a split.
enum AtPlace {
    /// No file.
    Nothing,
    /// A segment whose head names the store and the number of the part: a part of an earlier try,
    /// of this charge in the account, which its rename over frees.
    Part(u64),
    /// Another file, which the part never takes.
    Other,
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
            // A `.new` whose delete failed, of a segment that is gone since, goes under a hold of
            // its own before the month files.
            if self
                .redaction
                .work
                .as_ref()
                .is_some_and(|work| !work.stale_news.is_empty())
            {
                let operation = Operation::Segment(boundary.segment, Write::Delete);
                match self.take_hold() {
                    Held::Taken => {}
                    Held::Busy => return self.look_later(),
                    Held::Failed(why) => return self.failed_try(operation, &why, false),
                }
                let removed = self.remove_stale_news();
                self.redaction.held = None;
                if let Err(failed) = removed {
                    return self.failed_try(operation, &failed.why, failed.lasting);
                }
            }
            return self.step_months(&file);
        };
        // The wait of the parts of a split goes by the job and the clocks alone: no hold and no
        // read of the segment while they wait.
        let wait = file
            .split
            .iter()
            .find(|split| split.segment == number)
            .map(|split| self.split_wait(number, split));
        if let Some(Wait::Until(look)) = wait {
            self.redaction.next_look = look;
            return;
        }
        // A segment or its parts that wait for room by a saved need look at the account first,
        // with no hold and no read.
        if self.room_waits(number) {
            self.redaction.next_look = self.shared.clock.mono() + SPLIT_LOOK;
            return;
        }
        match self.take_hold() {
            Held::Taken => self.try_done(Operation::Segment(number, Write::Hold)),
            Held::Busy => return self.look_later(),
            Held::Failed(why) => {
                return self.failed_try(Operation::Segment(number, Write::Hold), &why, false);
            }
        }
        if let Err(failed) = self.remove_stale_news() {
            let operation = Operation::Segment(number, failed.write);
            return self.failed_try(operation, &failed.why, failed.lasting);
        }
        if let Some(Wait::Rewind(wall)) = wait {
            if let Err(failed) = self.rewind_split(number, wall) {
                let operation = Operation::Segment(number, failed.write);
                return self.failed_try(operation, &failed.why, failed.lasting);
            }
            self.redaction.held = None;
            return self.look_later();
        }
        let done = match place {
            Some(place) => self.rewrite_segment(&file, place, number, boundary.line),
            None => self.drop_parts(&file, number, true).map(|()| Done::Gone),
        };
        let done = match done {
            Ok(Done::Waits) => {
                self.redaction.held = None;
                self.redaction.next_look = self.shared.clock.mono() + SPLIT_LOOK;
                return;
            }
            Ok(done) => done,
            // A lack of room at a write, past the check, waits for room with no saved need: the
            // next look is a whole try, which takes its need again from the files that stand.
            Err(failed) if failed.write == Write::Room => {
                let parts = file.split.iter().any(|split| split.segment == number);
                self.room_wait(number, None, &failed.why, parts);
                self.redaction.held = None;
                self.redaction.next_look = self.shared.clock.mono() + SPLIT_LOOK;
                return;
            }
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
            (None, Done::Gone | Done::Passed | Done::Waits) => (0, 0),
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
        next.split.retain(|split| split.segment != number);
        if let Err(error) = self.write_job(next) {
            let operation = Operation::Segment(number, Write::Cursor);
            return self.failed_try(operation, &error.to_string(), error.lasting());
        }
        self.retain.release(number);
        self.redaction.held = None;
        self.shared.set_redaction_waits(None);
        if let Some(work) = self.redaction.work.as_mut() {
            work.room_need = None;
            work.room_waiting = false;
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
        #[cfg(test)]
        self.shared
            .redaction_hooks
            .segment_reads
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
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
            Err(Refused::Other) => {
                self.drop_parts(file, number, true)?;
                return Ok(Done::Gone);
            }
            // The parts go first, each with its entry, then the source with its own: the job file
            // as the record of the parts left it.
            Err(Refused::Later) => {
                drop(bytes);
                self.drop_parts(file, number, true)?;
                let file = self.job_now()?;
                self.name_in_work(&file, number, (0, 0), Some(&path))?;
                return self.remove_passed(
                    old,
                    &path,
                    number,
                    "it holds a frame of a later version",
                );
            }
            Err(Refused::Damaged(why)) => {
                drop(bytes);
                self.drop_parts(file, number, true)?;
                let file = self.job_now()?;
                self.name_in_work(&file, number, (0, 0), Some(&path))?;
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
        // A clear that changes no byte of what it read, of a segment whose job names a split: its
        // first part stands over it already, as after a cursor write that failed past its rename.
        let unchanged = cleared.rest.is_empty() && cleared.bytes[..] == bytes[..];
        drop(bytes);
        done(&mut self.redaction.work, Write::Clear);
        // A part of an earlier split of this segment that no job owns any more goes first, also
        // where the segment now fits one trailer, as after a job that did not read.
        if !file.split.iter().any(|split| split.segment == number)
            && let Some(ids) = cleared.ids
        {
            self.remove_orphans(number, cleared.opened_at, ids)?;
        }
        if !cleared.rest.is_empty() {
            return match file.split.iter().find(|split| split.segment == number) {
                None => self.reserve_parts(file, number, &cleared, line),
                Some(split) => {
                    let split = split.clone();
                    self.write_split(file, (place, number), &cleared, &split, old)
                }
            };
        }
        // The first part of a split stands over the segment: no `.new` and no room. Its staged
        // parts join it, so their rows read, and the cursor moves.
        if unchanged && let Some(split) = file.split.iter().find(|split| split.segment == number) {
            let known = self.first_part(&cleared, place, number);
            self.retain.split(known, split.first..=split.last());
            tracing::info!(target: TARGET, segment = %path, number, "step 4 of a redaction found the first part of a split over its segment, and its parts join it");
            return Ok(Done::Written(cleared.name_rows, cleared.client_rows));
        }
        let counts = (cleared.name_rows, cleared.client_rows);
        self.name_in_work(file, number, counts, None)?;
        // A `.new` of an earlier try goes first, so its charge does not count against this copy.
        self.remove_new(&path)?;
        let need = (
            self.retain
                .account
                .write_charge(0, 0, cleared.bytes.len() as u64),
            0,
        );
        match self.room_fits(need) {
            Ok(()) => self.room_passed(),
            Err(refused) if refused.waits => {
                return Ok(self.room_wait(number, Some(need), &refused.why, false));
            }
            Err(refused) => {
                return Err(Failed {
                    write: Write::New,
                    why: refused.why,
                    lasting: false,
                });
            }
        }
        #[cfg(test)]
        {
            let hooks = &self.shared.redaction_hooks;
            hooks
                .last_need
                .store(need.0, std::sync::atomic::Ordering::Release);
            hooks.before_new.run();
        }
        let rewrite = match write_new(&self.tree, &path, &cleared.bytes) {
            Ok(rewrite) => rewrite,
            Err(error) => return Err(self.new_failed(&path, Write::New, &error)),
        };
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
            self.drop_parts(file, number, true)?;
            return Ok(Done::Gone);
        }
        if let Err(error) = rewrite.finish(out) {
            return Err(self.new_failed(&path, Write::Rename, &error));
        }
        done(&mut self.redaction.work, Write::Rename);
        let known = self.first_part(&cleared, place, number);
        // A segment that a cut stopped after the rename of its first part: its staged parts
        // join it now.
        match file.split.iter().find(|split| split.segment == number) {
            Some(split) => self.retain.split(known, split.first..=split.last()),
            None => self.retain.rewritten(known),
        }
        tracing::info!(target: TARGET, segment = %path, number, "step 4 of a redaction wrote a segment again");
        Ok(Done::Written(cleared.name_rows, cleared.client_rows))
    }

    /// What retention keeps of the segment `number` at `place`, written again as `cleared`. Its
    /// next frame is the first number of its trailer, past each frame that moved to a part.
    fn first_part(&self, cleared: &Cleared, place: Place, number: u64) -> segment::Known {
        let sealed = Sealed {
            place,
            number,
            entries: cleared.entries.clone(),
            size: u64::try_from(cleared.bytes.len()).unwrap_or(u64::MAX),
            damaged: false,
        };
        let mut known = of_sealed(
            &sealed,
            Head {
                store: self.store,
                segment: number,
                opened_at: cleared.opened_at,
                bound: cleared.bound,
            },
        );
        known.next_frame = known.next_frame.max(Some(cleared.next_frame));
        known
    }

    /// The reserve of the splits of step 4, at the first segment `number` that one trailer cannot
    /// hold, as `cleared`. Under the hold, each other segment past the bounds of an index up to the
    /// boundary is cleared too, so the reserve is exact: as many numbers as the parts of each need.
    /// A part of a split that no job owns any more, whose rows lie inside the ids of its segment,
    /// goes by form 5 first. Then one roll leaves the numbers, and one write of the job names them,
    /// with `number` in work and the counts of its clear.
    fn reserve_parts(
        &mut self,
        file: &Job,
        number: u64,
        cleared: &Cleared,
        line: u64,
    ) -> Result<Done, Failed> {
        let parts = cleared.rest.len();
        if parts > SPLIT_PARTS as usize {
            return Err(Failed {
                write: Write::Reserve,
                why: format!(
                    "the segment needs {parts} parts past its first, past the most of a split, {SPLIT_PARTS}"
                ),
                lasting: true,
            });
        }
        let mut wanted = vec![(number, parts, cleared.opened_at, cleared.ids)];
        let through = file.boundary.map_or(number, |boundary| boundary.segment);
        let (columns, purge) = (job_columns(file), purge_columns(file));
        for (place, other) in self.retain.past_bounds(number, through) {
            if wanted.len() + file.split.len() >= JOB_SPLITS
                || file.split.iter().any(|split| split.segment == other)
            {
                continue;
            }
            let Some(reading) = Reading::open(&self.tree, &place.path())
                .map_err(|error| Failed::durable(Write::Reserve, &error))?
            else {
                continue;
            };
            let bytes = reading
                .all()
                .map_err(|error| Failed::segment(Write::Reserve, &error))?;
            let of = (self.store, other);
            if let Ok(cleared) = clear_segment(&place.path(), &bytes, of, line, &columns, &purge)
                && !cleared.rest.is_empty()
                && cleared.rest.len() <= SPLIT_PARTS as usize
            {
                wanted.push((other, cleared.rest.len(), cleared.opened_at, cleared.ids));
            }
        }
        for (segment, _, opened_at, ids) in &wanted {
            if let Some(ids) = ids {
                self.remove_orphans(*segment, *opened_at, *ids)?;
            }
        }
        let total: u64 = wanted.iter().map(|(_, parts, _, _)| *parts as u64).sum();
        let first = self.roll_reserve(total)?;
        let rolled_at = self.shared.clock.wall_ms();
        let mut job = file.clone();
        let mut at = first;
        for (segment, parts, day, _) in wanted {
            job.split.push(Split {
                segment,
                first: at,
                count: u32::try_from(parts).unwrap_or(SPLIT_PARTS),
                rolled_at,
                day,
                slots: vec![None; parts],
            });
            at += parts as u64;
        }
        job.in_work = Some(Cursor {
            phase: Phase::Segments,
            number,
            name_rows: cleared.name_rows,
            client_rows: cleared.client_rows,
        });
        self.write_job(job).map_err(|error| Failed {
            write: Write::Reserve,
            why: error.to_string(),
            lasting: error.lasting(),
        })?;
        self.try_done(Operation::Segment(number, Write::Reserve));
        self.set_split_deadlines();
        #[cfg(test)]
        self.shared.redaction_hooks.after_reserve.run();
        tracing::info!(target: TARGET, number, total, first, "step 4 of a redaction reserved the numbers of the parts of the segments that one trailer cannot hold");
        Ok(Done::Waits)
    }

    /// Roll the open segment past `total` numbers for parts: the first of them. The open segment
    /// that follows them is on the disk before the job names them.
    fn roll_reserve(&mut self, total: u64) -> Result<u64, Failed> {
        let failed = |why: String, lasting| Failed {
            write: Write::Reserve,
            why,
            lasting,
        };
        // A wait for room spends no try: the step goes again, as a part that finds no room does.
        let room = |why: String| Failed {
            write: Write::Room,
            why,
            lasting: false,
        };
        // A roll whose head past the reserve waited for room reserved its numbers already. The
        // rule holds while that head is the one that waits, or the open segment, where a flush
        // opened it meanwhile: the head goes again where it waits, and the numbers stand where
        // the roll of the same total put them. Any other head means a later roll: the record is
        // stale, and goes.
        if let Some((next, reserved)) = self.reserve_waits.take() {
            let open_now = self.open.as_ref().map(segment::OpenSegment::number);
            let waiting = self.head_waits.as_ref().map(|waits| waits.number());
            if open_now == Some(next) || waiting == Some(next) {
                if reserved != total {
                    return Err(failed(
                        "the reserve that waited for room has another total".to_owned(),
                        false,
                    ));
                }
                if open_now != Some(next) {
                    match self.open_next() {
                        Ok(()) => {}
                        Err(Fault::NoRoom) => {
                            self.reserve_waits = Some((next, reserved));
                            return Err(room(String::from(
                                "the head of the segment past the reserve waits for room",
                            )));
                        }
                        Err(Fault::Stop(why)) => {
                            self.redaction.held = None;
                            self.stop(why.clone());
                            return Err(failed(why, true));
                        }
                        Err(Fault::Lasting(why)) => return Err(failed(why, true)),
                        Err(fault) => {
                            return Err(failed(
                                format!("the open past the reserve: {fault:?}"),
                                false,
                            ));
                        }
                    }
                }
                return Ok(next - total);
            }
        }
        let Some(open) = self.open.as_ref().map(segment::OpenSegment::number) else {
            return Err(failed("no segment is open".to_owned(), false));
        };
        #[cfg(test)]
        self.shared.redaction_hooks.before_roll.run();
        match self.roll_past(Rule::Redaction, total) {
            Ok(()) => {}
            Err(Fault::Stop(why)) => {
                self.redaction.held = None;
                self.stop(why.clone());
                return Err(failed(why, true));
            }
            Err(Fault::Lasting(why)) => return Err(failed(why, true)),
            // The seal ended and the numbers are reserved; the head past them waits for room.
            Err(Fault::NoRoom) if self.open.is_none() => {
                self.reserve_waits = Some((open + total + 1, total));
                return Err(room(String::from(
                    "the head of the segment past the reserve waits for room",
                )));
            }
            Err(fault) => return Err(failed(format!("the roll: {fault:?}"), false)),
        }
        match self.open.as_ref().map(segment::OpenSegment::number) {
            Some(next) if next == open + total + 1 => Ok(open + 1),
            _ => Err(failed(
                "the segment past the reserve did not open".to_owned(),
                false,
            )),
        }
    }

    /// Delete by form 5 each part of an earlier split of the segment `number`, opened at
    /// `opened_at`, that no job owns any more (`Retain::orphans`), whose rows lie inside the ids
    /// `ids` of its rows. Its rows are in `number`.
    fn remove_orphans(
        &mut self,
        number: u64,
        opened_at: i64,
        ids: (u64, u64),
    ) -> Result<(), Failed> {
        let Some(day) = Place::of_day(opened_at, 1).map(|place| place.folder()) else {
            return Ok(());
        };
        for (path, other) in self.retain.orphans(number, (opened_at, &day), ids) {
            let Some(out) = self.redaction.held.as_ref() else {
                return Err(no_hold());
            };
            self.tree
                .remove(out, &path)
                .map_err(|error| Failed::durable(Write::Unstage, &error))?;
            tracing::warn!(target: TARGET, segment = %path, other, number, "step 4 of a redaction deleted a part of an earlier split that no job owns, whose rows its segment holds");
            self.segment_gone(&path, Some(other));
        }
        Ok(())
    }

    /// The turn of a segment with a reserve: once the floor is past its parts, write each part at
    /// its place, then the first part over the segment. The reserve is made again where it no
    /// longer holds: where the open segment is not past it, or the clear needs more parts.
    fn write_split(
        &mut self,
        file: &Job,
        (place, number): (Place, u64),
        cleared: &Cleared,
        split: &Split,
        old: Reading,
    ) -> Result<Done, Failed> {
        let counts = (cleared.name_rows, cleared.client_rows);
        self.name_in_work(file, number, counts, None)?;
        let split = split.clone();
        let needed = cleared.rest.len();
        let open = self
            .open
            .as_ref()
            .map_or(self.next_number, segment::OpenSegment::number);
        if !reserve_holds(open, &split, needed) {
            return self.reserve_again(number, needed, &split);
        }
        let path = place.path();
        let parts = cleared
            .parts(&path, self.store, split.first..)
            .map_err(|why| Failed {
                write: Write::Clear,
                why,
                lasting: true,
            })?;
        // The places of the parts: one that holds another file is never a part, and takes a new
        // place.
        let mut slots = split.slots.clone();
        let mut standing: Vec<Option<u64>> = Vec::with_capacity(needed);
        for (i, slot) in slots.iter_mut().enumerate().take(needed) {
            let number = split.first + i as u64;
            let at = slot.and_then(|slot| Place::of_day(split.day, slot));
            match at.map(|at| self.at_place(at, number)).transpose()? {
                Some(AtPlace::Part(charged)) => {
                    standing.push(Some(charged));
                    continue;
                }
                Some(AtPlace::Other) => *slot = None,
                Some(AtPlace::Nothing) | None => {}
            }
            standing.push(None);
        }
        // The source stands unsplit, so no part of it is in place yet: the hold of the start
        // goes, so the prune can take the source while the job waits for room. It comes again at
        // the rename of the first part. A `.new` of an earlier try at the source or at a place of
        // a part goes first, so its charge does not count against the copies.
        self.retain.release(number);
        self.remove_new(&path)?;
        for slot in slots.iter().take(needed) {
            if let Some(at) = slot.and_then(|slot| Place::of_day(split.day, slot)) {
                self.remove_new(&at.path())?;
            }
        }
        let fresh = standing.iter().filter(|len| len.is_none()).count() as u64;
        // The room of the parts, and their slots of the count, as one check: no part is written
        // where all of them do not fit. The bytes are the most that the rewrite adds at any one
        // time, in its order, by the charge of the blocks of each file: each part, a part of an
        // earlier try in place of its new copy, then the first part beside the segment that it
        // replaces. The job waits for room, as the prune and the days free it, with no count of a
        // try: the segment keeps its rows and its values meanwhile, and no read runs.
        let account = &self.retain.account;
        let charge = |len: u64| account.write_charge(0, 0, len);
        let lens: Vec<u64> = parts.iter().map(|part| part.bytes.len() as u64).collect();
        let need = (
            peak_charge(&lens, &standing, cleared.bytes.len() as u64, &charge),
            fresh,
        );
        match self.room_fits(need) {
            Ok(()) => self.room_passed(),
            Err(refused) if refused.waits => {
                return Ok(self.room_wait(number, Some(need), &refused.why, true));
            }
            Err(refused) => {
                return Err(Failed {
                    write: Write::Part,
                    why: refused.why,
                    lasting: false,
                });
            }
        }
        let split = self.name_slots(number, &split, slots, needed)?;
        #[cfg(test)]
        self.shared.redaction_hooks.before_parts.run();
        self.write_parts(number, &split, &parts, cleared.opened_at)?;
        let rewrite = match write_new(&self.tree, &path, &cleared.bytes) {
            Ok(rewrite) => rewrite,
            Err(error) => return Err(self.new_failed(&path, Write::New, &error)),
        };
        done_try(
            &mut self.redaction.work,
            Operation::Segment(number, Write::New),
        );
        #[cfg(test)]
        self.shared.redaction_hooks.before_check.run();
        let still = still_at(&self.tree, old, &path)?;
        done_try(
            &mut self.redaction.work,
            Operation::Segment(number, Write::Check),
        );
        let Some(out) = self.redaction.held.as_ref() else {
            return Err(no_hold());
        };
        if !still {
            drop(rewrite);
            self.tree
                .remove(out, &format!("{path}{NEW}"))
                .map_err(|error| Failed::durable(Write::Delete, &error))?;
            tracing::warn!(target: TARGET, segment = %path, number, "step 4 of a redaction found another file at the path of a segment that it writes as parts, and counts the segment as gone");
            let file = self.job_now()?;
            self.drop_parts(&file, number, true)?;
            return Ok(Done::Gone);
        }
        if let Err(error) = rewrite.finish(out) {
            return Err(self.new_failed(&path, Write::Rename, &error));
        }
        self.try_done(Operation::Segment(number, Write::Rename));
        // From the rename of the first part to the move of the cursor, the split holds its source
        // and its parts against the prune: a cursor write that fails leaves it whole.
        self.retain.hold(&split);
        let known = self.first_part(cleared, place, number);
        self.retain.split(known, split.first..=split.last());
        #[cfg(test)]
        self.shared.redaction_hooks.after_first.run();
        if cleared.moved_lists > 0 {
            tracing::warn!(target: TARGET, segment = %path, number, lists = cleared.moved_lists, "step 4 of a redaction moved hourly lists of a segment into a later part: the seals that name them do not find them, and their top lists are lost");
        }
        tracing::info!(target: TARGET, segment = %path, number, parts = needed + 1, "step 4 of a redaction wrote a segment again as parts");
        Ok(Done::Written(counts.0, counts.1))
    }

    /// Write each part of `parts` of the split `split` of the segment `number` at the place that
    /// the job names for it, by form 2, and stage it: each is durable before the segment loses its
    /// rows.
    fn write_parts(
        &mut self,
        number: u64,
        split: &Split,
        parts: &[crate::flow::redact::clear::Part],
        opened_at: i64,
    ) -> Result<(), Failed> {
        for (i, part) in parts.iter().enumerate() {
            let part_number = split.first + i as u64;
            let Some(at) = split.slots[i].and_then(|slot| Place::of_day(split.day, slot)) else {
                return Err(Failed {
                    write: Write::Slots,
                    why: "a part has no place".to_owned(),
                    lasting: true,
                });
            };
            let Some(out) = self.redaction.held.as_ref() else {
                return Err(no_hold());
            };
            let at_path = at.path();
            let finished = write_new(&self.tree, &at_path, &part.bytes)
                .and_then(|rewrite| rewrite.finish(out));
            if let Err(error) = finished {
                return Err(self.new_failed(&at_path, Write::Part, &error));
            }
            let sealed = Sealed {
                place: at,
                number: part_number,
                entries: part.entries.clone(),
                size: part.bytes.len() as u64,
                damaged: false,
            };
            self.retain.stage_part(of_sealed(
                &sealed,
                Head {
                    store: self.store,
                    segment: part_number,
                    opened_at,
                    bound: HeadBound::Unknown,
                },
            ));
            #[cfg(test)]
            self.shared.redaction_hooks.after_part.run();
        }
        self.try_done(Operation::Segment(number, Write::Part));
        Ok(())
    }

    /// Whether the log holds `need` more now: bytes, and slots of the count of segment files.
    fn room_fits(&self, (bytes, slots): (u64, u64)) -> Result<(), NoRoomNow> {
        let (usage, policy) = (self.retain.account.usage(), self.retain.account.policy());
        if usage
            .segments
            .checked_add(slots)
            .is_none_or(|segments| segments > policy.max_segments)
        {
            return Err(NoRoomNow {
                why: format!("{slots} more segment files than the log holds"),
                waits: true,
            });
        }
        self.retain.account.fits(bytes).map_err(|why| NoRoomNow {
            why: why.to_string(),
            waits: prune_ends(why),
        })
    }

    /// Delete the `.new` of `path` under the hold of the job, where the account knows one: a copy
    /// of an earlier try, or one that a refusal of room cut short. Its blocks go back to the disk
    /// and to the account.
    fn remove_new(&self, path: &str) -> Result<(), Failed> {
        let new = format!("{path}{NEW}");
        if self.retain.account.generation(&new).is_none() {
            return Ok(());
        }
        let Some(out) = self.redaction.held.as_ref() else {
            return Err(no_hold());
        };
        self.tree
            .remove(out, &new)
            .map_err(|error| Failed::durable(Write::Delete, &error))
    }

    /// The failure of a write of the `.new` of `path`, by [`part_failed`]. Where it is a lack of
    /// room, the `.new` goes before the wait, so the copy that the refusal cut short frees its
    /// blocks. A delete that fails is the failure, with its own lasting flag, as a sync of a folder
    /// that failed stops the root, and the job keeps the path to delete at a later turn, also where
    /// retention takes the segment meanwhile.
    fn new_failed(&mut self, path: &str, write: Write, error: &DurableError) -> Failed {
        let failed = part_failed(write, error);
        if failed.write != Write::Room {
            return failed;
        }
        match self.remove_new(path) {
            Ok(()) => failed,
            Err(gone) => {
                if let Some(work) = self.redaction.work.as_mut()
                    && !work.stale_news.iter().any(|stale| stale == path)
                {
                    work.stale_news.push(path.to_owned());
                }
                gone
            }
        }
    }

    /// Delete each `.new` that a delete after a lack of room left, under the hold of the job, as
    /// the first act of a turn of step 4. Each one that goes leaves the list.
    fn remove_stale_news(&mut self) -> Result<(), Failed> {
        let stale = self
            .redaction
            .work
            .as_ref()
            .map(|work| work.stale_news.clone())
            .unwrap_or_default();
        for path in stale {
            self.remove_new(&path)?;
            if let Some(work) = self.redaction.work.as_mut() {
                work.stale_news.retain(|other| *other != path);
            }
        }
        Ok(())
    }

    /// The segment `number`, or its parts where `parts`, wait for room, for `why`: no try counts,
    /// the health says why, and the log warns once for the segment. With `need`, the job looks
    /// again each minute with no hold and no read until the account holds it. With none, as after
    /// a refusal at a write, it looks again each minute with a whole try.
    fn room_wait(&mut self, number: u64, need: Option<(u64, u64)>, why: &str, parts: bool) -> Done {
        let operation = Operation::Segment(number, Write::Room);
        let waits = match parts {
            true => format!("the parts of segment {number} wait for room: {why}"),
            false => format!("segment {number} of the query log waits for room: {why}"),
        };
        self.shared.set_redaction_waits(Some(waits));
        if let Some(work) = self.redaction.work.as_mut() {
            work.room_need = need.map(|need| (number, need));
            work.room_waiting = true;
            if !work.room_warned.contains(&number) {
                work.room_warned.push(number);
                #[cfg(test)]
                self.shared
                    .redaction_hooks
                    .room_warnings
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(number);
                match parts {
                    true => {
                        tracing::warn!(target: TARGET, %operation, why, "the parts of a split of a redaction wait for room");
                    }
                    false => {
                        tracing::warn!(target: TARGET, %operation, why, "step 4 of a redaction waits for room in the log");
                    }
                }
            }
        }
        // The mark of the tests comes once the health says why, so a test that sees it reads the
        // health of the wait.
        #[cfg(test)]
        {
            let hooks = &self.shared.redaction_hooks;
            if let Some(why) = self.shared.redaction_waits() {
                hooks
                    .room_reasons
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(why);
            }
            hooks
                .tries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(operation.to_string());
        }
        Done::Waits
    }

    /// The check of the room of a segment or of the parts of a split found that it fits: no wait
    /// stands.
    fn room_passed(&mut self) {
        if let Some(work) = self.redaction.work.as_mut() {
            work.room_need = None;
            work.room_waiting = false;
        }
        self.shared.set_redaction_waits(None);
    }

    /// Whether the segment `number`, or its parts, still wait for the room that their last check
    /// needed, by the account alone, with no hold and no read.
    fn room_waits(&self, number: u64) -> bool {
        self.redaction
            .work
            .as_ref()
            .and_then(|work| work.room_need)
            .is_some_and(|(of, need)| {
                // A segment that retention took goes on to its turn, which counts it as gone, and
                // a refusal that no prune ends goes on to the whole try, which counts it.
                of == number
                    && self.retain.place_of(number).is_some()
                    && self.room_fits(need).is_err_and(|refused| refused.waits)
            })
    }

    /// Whether the parts of the split `split` of the segment `number` are due, from the job and the
    /// clocks alone, with no hold and no read: the floor is past their numbers, the rollups are
    /// off, or 6 hours passed since the roll of the reserve, by the wall clock or by the bound of
    /// the monotonic clock that the reserve or the resume of the job set. A wall clock before the
    /// roll asks for a write of the time of the roll again as now, so a step of the clock back
    /// holds no wait across starts past 6 hours of the clock.
    pub(super) fn split_wait(&mut self, number: u64, split: &Split) -> Wait {
        if self
            .retain
            .floor()
            .is_some_and(|floor| floor.segment > split.last())
        {
            return self.due();
        }
        let wall = self.shared.clock.wall_ms();
        if wall < split.rolled_at {
            return Wait::Rewind(wall);
        }
        self.set_split_deadlines();
        let mono = self.shared.clock.mono();
        let waited = Duration::from_millis(u64::try_from(wall - split.rolled_at).unwrap_or(0));
        let Some(work) = self.redaction.work.as_mut() else {
            return Wait::Due;
        };
        let deadline = work
            .split_deadlines
            .iter()
            .find(|(of, _)| *of == number)
            .map_or(mono, |(_, deadline)| *deadline);
        let off = self.rollups.is_none() && !self.closing;
        if mono >= deadline || waited >= SPLIT_WAIT || off {
            if !work.split_warned.contains(&number) {
                work.split_warned.push(number);
                let why = if off {
                    "the rollups are off"
                } else {
                    "6 hours passed since the roll of its reserve"
                };
                tracing::warn!(target: TARGET, number, why, "step 4 of a redaction writes the parts of a segment before the floor of the seals is past them: a later start can count their questions twice in the stats of their hours");
            }
            return self.due();
        }
        self.shared.set_redaction_waits(Some(format!(
            "the parts of segment {number} wait for the floor of the seals to pass them"
        )));
        Wait::Until(deadline.min(mono + SPLIT_LOOK))
    }

    /// The parts are due: the wait for the floor ends. A wait for room keeps its reason.
    fn due(&self) -> Wait {
        let room = self
            .redaction
            .work
            .as_ref()
            .is_some_and(|work| work.room_waiting);
        if !room {
            self.shared.set_redaction_waits(None);
        }
        Wait::Due
    }

    /// Set the bound of the monotonic clock of each split of the job that has none in this run:
    /// now, plus what is left of 6 hours since the roll of its reserve by the wall clock. A
    /// reserve made again keeps the bound of its first roll.
    pub(super) fn set_split_deadlines(&mut self) {
        let wall = self.shared.clock.wall_ms();
        let mono = self.shared.clock.mono();
        let Some(work) = self.redaction.work.as_mut() else {
            return;
        };
        for split in &work.file.split {
            if work
                .split_deadlines
                .iter()
                .any(|(of, _)| *of == split.segment)
            {
                continue;
            }
            let waited = Duration::from_millis(u64::try_from(wall - split.rolled_at).unwrap_or(0));
            work.split_deadlines
                .push((split.segment, mono + SPLIT_WAIT.saturating_sub(waited)));
        }
    }

    /// Write the time of the roll of the split of the segment `number` again as `wall`, the wall
    /// clock now, under the hold of the job.
    fn rewind_split(&mut self, number: u64, wall: i64) -> Result<(), Failed> {
        let mut job = self.job_now()?;
        if let Some(entry) = job.split.iter_mut().find(|entry| entry.segment == number) {
            entry.rolled_at = wall;
        }
        self.write_job(job).map_err(|error| Failed {
            write: Write::Reserve,
            why: error.to_string(),
            lasting: error.lasting(),
        })
    }

    /// Make the reserve of the split of the segment `number` again, for `needed` parts: each part
    /// of the old one that stands goes by form 5, one roll leaves new numbers, and the job names
    /// them with the time of the old roll, so the deadline of the parts holds.
    fn reserve_again(&mut self, number: u64, needed: usize, split: &Split) -> Result<Done, Failed> {
        if needed > SPLIT_PARTS as usize {
            return Err(Failed {
                write: Write::Reserve,
                why: format!(
                    "the segment needs {needed} parts past its first, past the most of a split, {SPLIT_PARTS}"
                ),
                lasting: true,
            });
        }
        let file = self.job_now()?;
        // The source stands, read whole for its reserve: its parts hold copies of its rows.
        self.drop_parts(&file, number, false)?;
        let first = self.roll_reserve(needed as u64)?;
        let mut job = self.job_now()?;
        if let Some(entry) = job.split.iter_mut().find(|entry| entry.segment == number) {
            *entry = Split {
                segment: number,
                first,
                count: u32::try_from(needed).unwrap_or(SPLIT_PARTS),
                rolled_at: split.rolled_at,
                day: split.day,
                slots: vec![None; needed],
            };
        }
        self.write_job(job).map_err(|error| Failed {
            write: Write::Reserve,
            why: error.to_string(),
            lasting: error.lasting(),
        })?;
        self.set_split_deadlines();
        tracing::info!(target: TARGET, number, needed, first, "step 4 of a redaction reserved the numbers of the parts of a segment again");
        Ok(Done::Waits)
    }

    /// Name a place for each of the first `needed` parts of `split` that `slots` leaves with
    /// none, past every name of the folder of its day and every place that the job names, and
    /// write them into the job by form 1 before any part is written. The split as the job holds
    /// it then.
    fn name_slots(
        &mut self,
        number: u64,
        split: &Split,
        mut slots: Vec<Option<u32>>,
        needed: usize,
    ) -> Result<Split, Failed> {
        let missing = slots
            .iter()
            .take(needed)
            .filter(|slot| slot.is_none())
            .count();
        let mut named = split.clone();
        if missing == 0 && slots == split.slots {
            return Ok(named);
        }
        let failed = |why: String| Failed {
            write: Write::Slots,
            why,
            lasting: false,
        };
        if missing > 0 {
            let day = Place::of_day(split.day, 1)
                .ok_or_else(|| failed("its day has no folder".to_owned()))?;
            let taken = self.redaction.split_places();
            let free = segment::free_slots(&self.tree, day, &taken, missing)
                .map_err(|error| failed(error.to_string()))?;
            let mut free = free.into_iter();
            for slot in slots.iter_mut().take(needed).filter(|slot| slot.is_none()) {
                *slot = free.next().map(|place| place.number);
            }
        }
        named.slots = slots;
        let mut job = self.job_now()?;
        if let Some(entry) = job.split.iter_mut().find(|entry| entry.segment == number) {
            entry.slots.clone_from(&named.slots);
        }
        self.write_job(job).map_err(|error| Failed {
            write: Write::Slots,
            why: error.to_string(),
            lasting: error.lasting(),
        })?;
        self.try_done(Operation::Segment(number, Write::Slots));
        Ok(named)
    }

    /// What stands at `at`, the place of the part `number` of a split.
    fn at_place(&self, at: Place, number: u64) -> Result<AtPlace, Failed> {
        let Some(reading) = Reading::open(&self.tree, &at.path())
            .map_err(|error| Failed::durable(Write::Check, &error))?
        else {
            return Ok(AtPlace::Nothing);
        };
        let first =
            segment::first(&reading).map_err(|error| Failed::segment(Write::Check, &error))?;
        Ok(match first {
            First::Head(head, _) if (head.store, head.segment) == (self.store, number) => {
                AtPlace::Part(self.retain.account.charge_of(&at.path()).unwrap_or(0))
            }
            _ => AtPlace::Other,
        })
    }

    /// Delete by form 5 each part of the split of the segment `number` that `file` names, where
    /// one stands: at its place, a file whose head names the store and the number of the part. A
    /// file of another head at that place stays. Where `record`, the segment goes or is gone, so a
    /// part can hold rows that no other file holds: the entry of each part that stands goes into
    /// the record of the job, in one write of the job file before the first delete.
    fn drop_parts(&mut self, file: &Job, number: u64, record: bool) -> Result<(), Failed> {
        let Some(split) = file
            .split
            .iter()
            .find(|split| split.segment == number)
            .cloned()
        else {
            return Ok(());
        };
        let mut standing = Vec::new();
        for i in 0..u64::from(split.count) {
            let part = split.first + i;
            let at = self.retain.staged_place(part).or_else(|| {
                split.slots[usize::try_from(i).unwrap_or(usize::MAX)]
                    .and_then(|slot| Place::of_day(split.day, slot))
            });
            let Some(at) = at else {
                continue;
            };
            if !matches!(self.at_place(at, part)?, AtPlace::Part(_)) {
                self.retain.unstage(part);
                continue;
            }
            standing.push((part, at));
        }
        if record {
            self.record_parts(number, &standing)?;
        }
        for (part, at) in standing {
            let Some(out) = self.redaction.held.as_ref() else {
                return Err(no_hold());
            };
            let removed = self.tree.remove(out, &at.path());
            // A part that goes as its source goes or is gone is a loss of its own, also where its
            // unlink went and the sync of its folder failed.
            match (record, removed.is_ok()) {
                (true, true) => self.segment_gone(&at.path(), Some(part)),
                (true, false) => self.gone_at(&at.path(), Some(part)),
                (false, _) => {}
            }
            removed.map_err(|error| Failed::durable(Write::Unstage, &error))?;
            self.retain.unstage(part);
            tracing::info!(target: TARGET, segment = %at.path(), part, number, "step 4 of a redaction deleted a part of a split that goes again");
        }
        self.try_done(Operation::Segment(number, Write::Unstage));
        Ok(())
    }

    /// The entries of the parts `standing` of the split of the segment `number`, each by its own
    /// number, into the record of the job, by one write of the job file where they change it.
    fn record_parts(&mut self, number: u64, standing: &[(u64, Place)]) -> Result<(), Failed> {
        let mut job = self.job_now()?;
        let before = job.gone.clone();
        for (part, at) in standing {
            if let Some(entry) = self.gone_one(&at.path(), *part) {
                crate::frame::Gone::add(&mut job.gone, entry);
            }
        }
        if job.gone == before {
            return Ok(());
        }
        self.write_job(job).map_err(|error| Failed {
            write: Write::InWork,
            why: error.to_string(),
            lasting: error.lasting(),
        })?;
        self.try_done(Operation::Segment(number, Write::InWork));
        Ok(())
    }

    /// The job as the job file holds it now.
    fn job_now(&self) -> Result<Job, Failed> {
        self.redaction
            .work
            .as_ref()
            .map(|work| work.file.clone())
            .ok_or_else(|| Failed {
                write: Write::InWork,
                why: "no job is in work".to_owned(),
                lasting: false,
            })
    }

    /// Write the job file `file` with the segment `number` as the file in work, with its `counts`
    /// of the name and of the client, where it does not name it yet. A segment that step 4 deletes
    /// goes into the list of the deleted names too, as `deleted` says. The list is only a record:
    /// the file in work brings the turn back after a cut. Such a segment also joins the record of
    /// the gone segments, before its delete, also where the file names it in work already.
    fn name_in_work(
        &mut self,
        file: &Job,
        number: u64,
        counts: (u64, u64),
        deleted: Option<&str>,
    ) -> Result<(), Failed> {
        let mut gone = file.gone.clone();
        if let Some(entry) = deleted.and_then(|path| self.gone_one(path, number)) {
            crate::frame::Gone::add(&mut gone, entry);
        }
        let named = file
            .in_work
            .is_some_and(|work| (work.phase, work.number) == (Phase::Segments, number));
        if named && gone == file.gone {
            return Ok(());
        }
        let mut job = file.clone();
        job.gone = gone;
        if !named {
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
        if let Err(error) = self.tree.remove(out, path) {
            self.gone_at(path, Some(number));
            return Err(Failed::durable(Write::Remove, &error));
        }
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

/// Whether the reserve of `split` still holds for `needed` parts, with the open segment `open`:
/// the open segment is past its numbers, so no segment took one, and it has a number for each part.
/// Else it is made again, as after a restore of a backup made before its roll.
fn reserve_holds(open: u64, split: &Split, needed: usize) -> bool {
    open > split.last() && needed <= split.count as usize
}

/// The most bytes that a rewrite of a split adds to the account at any one time, by `charge` of
/// the bytes of a new file: each part of `lens` in its order, where `standing` gives the charge of a
/// part of an earlier try at its place, which the rename of its new copy frees, then the first part
/// of `first` bytes beside the segment until its rename.
fn peak_charge(
    lens: &[u64],
    standing: &[Option<u64>],
    first: u64,
    charge: &dyn Fn(u64) -> u64,
) -> u64 {
    let (mut held, mut peak) = (0i128, 0i128);
    for (len, old) in lens.iter().zip(standing) {
        let new = i128::from(charge(*len));
        peak = peak.max(held + new);
        held += new - old.map_or(0, i128::from);
    }
    peak = peak.max(held + i128::from(charge(first)));
    u64::try_from(peak.max(0)).unwrap_or(u64::MAX)
}

/// The failure of a write of a part or of the first part of a split: a lack of room in the log or
/// on the disk is a wait for room, which counts no try, and every other failure is a try of `write`.
fn part_failed(write: Write, error: &DurableError) -> Failed {
    let full = match error {
        DurableError::NoRoom { why, .. } => prune_ends(*why),
        // A full disk or quota, but never a sync of a folder, which stops the root.
        DurableError::Failed { source, .. } => {
            !lasting(error)
                && matches!(
                    source.kind(),
                    std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
                )
        }
        _ => false,
    };
    match full {
        true => Failed {
            write: Write::Room,
            why: error.to_string(),
            lasting: false,
        },
        false => Failed::durable(write, error),
    }
}

/// Write `bytes` as the `.new` of `path` in `tree`, cut first where one stands.
fn write_new<'t>(
    tree: &'t Tree,
    path: &str,
    bytes: &[u8],
) -> Result<crate::durable::Rewrite<'t>, DurableError> {
    let mut rewrite = tree.rewrite(path)?;
    rewrite.write(bytes)?;
    Ok(rewrite)
}

/// Whether a prune can end the refusal `why` of the account: the bound, the count, or the blocks
/// past their charge. A measure that failed, or a file that left the account, is a try.
const fn prune_ends(why: NoRoom) -> bool {
    matches!(why, NoRoom::Bound | NoRoom::Count | NoRoom::Overrun)
}

/// Why the room of a write of step 4 is not there, and whether the job waits for it.
pub(super) struct NoRoomNow {
    why: String,
    waits: bool,
}

/// `operation` ended well: the count of its failed tries goes, as [`Writer::try_done`] does, with
/// no borrow of the writer.
fn done_try(work: &mut Option<Work>, operation: Operation) {
    if let Some(work) = work.as_mut() {
        work.tries.retain(|(of, _)| *of != operation);
    }
}

/// The error of a write that found no hold of the job.
fn no_hold() -> Failed {
    Failed {
        write: Write::Hold,
        why: "the job holds no hold of the backups".to_owned(),
        lasting: false,
    }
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

#[cfg(test)]
mod tests {
    use super::reserve_holds;
    use crate::frame::Split;

    /// The reserve of 2 numbers from 10 holds only where the open segment is past 11, and for 2
    /// parts at most. Break: the check leaves out the open segment.
    #[test]
    fn a_reserve_holds_only_past_the_open_segment_and_for_its_parts() {
        let split = Split {
            segment: 3,
            first: 10,
            count: 2,
            rolled_at: 0,
            day: 0,
            slots: vec![None; 2],
        };
        assert!(reserve_holds(12, &split, 2));
        assert!(reserve_holds(12, &split, 1));
        assert!(
            !reserve_holds(11, &split, 2),
            "the open segment takes a number of it"
        );
        assert!(
            !reserve_holds(5, &split, 2),
            "a restore of a backup before the roll"
        );
        assert!(!reserve_holds(12, &split, 3), "more parts than numbers");
    }
}
