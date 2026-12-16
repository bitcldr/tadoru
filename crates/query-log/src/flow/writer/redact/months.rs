//! Step 4 of a redaction for the month files, and the daily lists that the purge of the job held,
//! after step 4.
//!
//! A job that purges writes each month file again after its segments, one in each turn of the
//! writer, under one hold of the backups, by rising year and month past the cursor. With the
//! rollups on, they write it, as their file of the month can take appends. With them off, no file
//! of them is open, and the file is written again alone. A file of a later version is passed over
//! for step 5. A file past the budget of its scan can hold keys that no build can clear: it is
//! listed in the job, then deleted by form 5, and the rollups start again from the disk with the
//! purge, so no frame of the deleted file stays in their memory. The cursor moves after the
//! rename or the delete, so a cut brings the same month back. A month file has no counts, so the
//! job file names no month file in work.
//!
//! The purge held the daily lists. Once step 4 ends, the job owes them: each turn past step 4
//! ends the purge of the rollups and writes the days that wait, by the rule of tries, until a pass
//! writes every owed day.
//!
//! The health says which past days owe their lists, and whether a purge holds them. A job that
//! stops or stalls while its purge holds them keeps them held until the next start, and the log
//! warns of it.

use std::sync::atomic::Ordering;
use std::time::Duration;

use super::rewrite::still_at;
use super::{Batch, Held, Operation, Step, TICK, Write, lasting, list_batch, purge_columns};
use crate::flow::writer::Writer;
use crate::frame::{Cursor, Job, Phase};
use crate::rollup::{
    AloneRoom, Left, MonthError, Owing, Rewritten, Rollups, month_path, months, rewrite_alone,
};
use crate::segment::{Reading, SegmentError};

/// The target of the events here.
const TARGET: &str = "state::telemetry::flow::writer::redact::months";

/// The number of the month file of `month` in the cursor of a job: `year * 12 + month - 1`.
fn number_of((year, month): (i32, u8)) -> u64 {
    u64::try_from(i64::from(year) * 12 + i64::from(month) - 1).unwrap_or(0)
}

/// Whether no try clears `error` of a month file: an error of the layer of files that no try
/// clears, or a frame that cannot be written again.
pub(super) fn month_lasting(error: &MonthError) -> bool {
    match error {
        MonthError::Durable(error) | MonthError::Read(SegmentError::Durable(error)) => {
            lasting(error)
        }
        MonthError::Unwritable(_) => true,
        _ => false,
    }
}

impl Writer {
    /// Step 4 for the month files: the next month past the cursor, from its rewrite or delete to
    /// the move of the cursor. A job with no purge has no month phase. Past the last month, step 4
    /// ends.
    pub(super) fn step_months(&mut self, file: &Job) {
        let columns = purge_columns(file);
        if columns.is_empty() {
            return self.leave_step_4(file, false);
        }
        let month = match self.month_due(file) {
            Ok(Some(month)) => month,
            Ok(None) => return self.leave_step_4(file, true),
            Err(error) => {
                let lasting = month_lasting(&error);
                return self.failed_try(Operation::Months, &error.to_string(), lasting);
            }
        };
        self.try_done(Operation::Months);
        let number = number_of(month);
        let operation = |write| Operation::Month(number, write);
        match self.take_hold() {
            Held::Taken => self.try_done(operation(Write::Hold)),
            Held::Busy => return self.look_later(),
            Held::Failed(why) => return self.failed_try(operation(Write::Hold), &why, false),
        }
        let path = month_path(month.0, month.1);
        // The file as the read finds it, for the check of the path before a delete.
        let old = match Reading::open(&self.tree, &path) {
            Ok(old) => old,
            Err(error) => {
                let lasting = lasting(&error);
                return self.failed_try(operation(Write::Read), &error.to_string(), lasting);
            }
        };
        self.try_done(operation(Write::Read));
        #[cfg(test)]
        self.shared.redaction_hooks.before_month.run();
        let Some(out) = self.redaction.held.as_ref() else {
            let why = "the job holds no hold of the backups";
            return self.failed_try(operation(Write::Hold), why, false);
        };
        let (hold, now) = (self.hold_now(), self.shared.clock.wall_ms());
        let newest = match (self.rollups.is_none(), self.room.is_some()) {
            (true, true) => self.newest_month(),
            _ => Ok(None),
        };
        let mut kept_from = None;
        let rewritten = newest.and_then(|newest| match self.rollups.as_mut() {
            Some(rollups) => {
                rollups.set_hold(hold, now);
                let rewritten = rollups.rewrite_month(&self.tree, out, month, &columns);
                kept_from = rollups.kept_from();
                rewritten
            }
            None => {
                let mut alone = self.room.as_deref().map(|room| AloneRoom {
                    room,
                    newest,
                    kept_from: None,
                });
                let rewritten = rewrite_alone(&self.tree, out, month, &columns, alone.as_mut());
                kept_from = alone.and_then(|alone| alone.kept_from);
                rewritten
            }
        });
        self.shared.set_rollups_from(kept_from);
        let rewritten = match rewritten {
            Ok(rewritten) => rewritten,
            Err(error) => {
                let lasting = month_lasting(&error);
                return self.failed_try(operation(Write::Rewrite), &error.to_string(), lasting);
            }
        };
        match rewritten {
            Rewritten::Grew => {
                let why = "the month file holds a frame that the rollups did not write";
                return self.failed_try(operation(Write::Grew), why, false);
            }
            Rewritten::Damaged => {
                if let Err(failed) = self.remove_month(old, &path, number) {
                    let operation = operation(failed.write);
                    return self.failed_try(operation, &failed.why, failed.lasting);
                }
            }
            Rewritten::Later => {
                tracing::warn!(target: TARGET, path, "step 4 of a redaction passed over a month file of a later version, for step 5");
            }
            Rewritten::Done => {
                tracing::info!(target: TARGET, path, "step 4 of a redaction wrote a month file again");
            }
            Rewritten::Gone => {}
        }
        self.try_done(operation(Write::Rewrite));
        self.try_done(operation(Write::Grew));
        self.month_cursor(number);
    }

    /// The month of step 4 that comes next in `file`: the least month file past the cursor where
    /// the cursor is in the month files, else the least month file.
    fn month_due(&self, file: &Job) -> Result<Option<(i32, u8)>, MonthError> {
        let after = file
            .cursor
            .filter(|cursor| cursor.phase == Phase::Months)
            .map(|cursor| cursor.number);
        Ok(months(&self.tree)?
            .into_iter()
            .find(|month| after.is_none_or(|after| number_of(*month) > after)))
    }

    /// Delete the month file `number` at `path`, read as `old`, by form 5 under the hold of the
    /// job: no build can read it in full. Its name goes into the list of the job first. Where the
    /// path names another file now, that file stays, and the month counts as done. Then the
    /// rollups start again from the disk with the purge of the job.
    fn remove_month(
        &mut self,
        old: Option<Reading>,
        path: &str,
        number: u64,
    ) -> Result<(), super::rewrite::Failed> {
        let failed = |write, why: String, lasting| super::rewrite::Failed {
            write,
            why,
            lasting,
        };
        let Some(mut job) = self.redaction.work.as_ref().map(|work| work.file.clone()) else {
            return Ok(());
        };
        list_batch(
            &mut job.deleted,
            &[path.to_owned()],
            Batch::Four('m', number),
        );
        if let Err(error) = self.write_job(job) {
            return Err(failed(Write::List, error.to_string(), error.lasting()));
        }
        self.try_done(Operation::Month(number, Write::List));
        #[cfg(test)]
        self.shared.redaction_hooks.before_remove.run();
        let still = match old {
            Some(old) => still_at(&self.tree, old, path)?,
            None => false,
        };
        self.try_done(Operation::Month(number, Write::Check));
        if !still {
            tracing::warn!(target: TARGET, path, "step 4 of a redaction found another file at the path of a damaged month file, and counts the month as done");
            return Ok(());
        }
        let Some(out) = self.redaction.held.as_ref() else {
            let why = "the job holds no hold of the backups".to_owned();
            return Err(failed(Write::Hold, why, false));
        };
        #[cfg(test)]
        crate::flow::redact::damaged_tests::SETTLED_AT_REMOVE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((
                self.tree.path().to_path_buf(),
                self.rollups
                    .as_ref()
                    .map(crate::rollup::Rollups::settled_months)
                    .unwrap_or_default(),
            ));
        self.retire(path)
            .and_then(|()| self.tree.remove(out, path))
            .map_err(|error| failed(Write::Remove, error.to_string(), lasting(&error)))?;
        self.try_done(Operation::Month(number, Write::Remove));
        tracing::warn!(target: TARGET, path, "step 4 of a redaction deleted a month file past the budget of its scan, which no build can clear");
        self.rollups_from_disk("a damaged month file");
        Ok(())
    }

    /// The rollups start again from the disk with the purge of the job, at the next turn: the
    /// rollups that run, where they do, go with every frame of a deleted month file that they
    /// hold, its file, its frame in doubt, its settled frame and a seal that waits for it. The
    /// health says why: the job deleted `why`.
    pub(super) fn rollups_from_disk(&mut self, why: &str) {
        // The next start takes the hours that these rollups held for the record, as its own
        // bounds can be earlier.
        if let (Some(rollups), Some(work)) = (self.rollups.as_ref(), self.redaction.work.as_mut()) {
            work.gone_hours.extend(rollups.gone_hours());
        }
        if self.rollups.is_some() {
            self.set_rollups(None);
            self.seal_waits = None;
            self.busy_again = None;
            self.shared.seal_waits.store(false, Ordering::Release);
            self.shared.set_rollups_waits(None);
        }
        self.shared.restop_rollups(format!(
            "a redaction deleted {why}, and the rollups start again"
        ));
        if let Some(work) = self.redaction.work.as_mut() {
            work.rollups_owed = true;
            work.owed_tries = 0;
            work.owed_next = Duration::ZERO;
        }
    }

    /// Move the cursor past the month file `number`, by form 1, with the counts of the cursor
    /// before. Then the hold drops, and the counts of that month go.
    fn month_cursor(&mut self, number: u64) {
        let Some(mut next) = self.redaction.work.as_ref().map(|work| work.file.clone()) else {
            return;
        };
        let (name_rows, client_rows) = next
            .cursor
            .map_or((0, 0), |cursor| (cursor.name_rows, cursor.client_rows));
        next.cursor = Some(Cursor {
            phase: Phase::Months,
            number,
            name_rows,
            client_rows,
        });
        if let Err(error) = self.write_job(next) {
            let operation = Operation::Month(number, Write::Cursor);
            return self.failed_try(operation, &error.to_string(), error.lasting());
        }
        self.redaction.held = None;
        if let Some(work) = self.redaction.work.as_mut() {
            work.tries
                .retain(|(of, _)| !matches!(of, Operation::Month(at, _) if *at == number));
        }
        self.go_to(Step::Rewrite);
    }

    /// Step 4 ends. A job that purges owes the daily lists that the purge held.
    fn leave_step_4(&mut self, file: &Job, purges: bool) {
        tracing::info!(target: TARGET, job = file.id, "step 4 of a redaction ended");
        if let Some(work) = self.redaction.work.as_mut() {
            work.lists_owed |= purges;
        }
        self.go_to(Step::Strays);
    }

    /// The daily lists that the purge of the job held, at a turn past step 4: where the rollups
    /// purge, the job owes them, and while it owes them, the purge of the rollups ends and the
    /// days that wait are written. Only a pass that wrote every owed day clears the debt. With the
    /// rollups off, no daily lists can be written, so the debt goes: a later start of the rollups
    /// with the purge sets it again. A backup or a seal that waits counts no try, except a seal
    /// whose close stalled because the lock of the month files does not open. Whether the debt
    /// took the turn. A day that ended with no close yet waits for the close of a flush.
    pub(super) fn pay_lists(&mut self) -> bool {
        // The hold changes in the steps of the job: the checks of these lists take it now.
        let (hold, now) = (self.hold_now(), self.shared.clock.wall_ms());
        let Some(rollups) = self.rollups.as_mut() else {
            if let Some(work) = self.redaction.work.as_mut() {
                work.lists_owed = false;
            }
            return false;
        };
        let purging = rollups.purging();
        let Some(work) = self.redaction.work.as_mut() else {
            return false;
        };
        work.lists_owed |= purging;
        if !work.lists_owed {
            return false;
        }
        // A day that ended and that no close has seen yet owes lists that the rollups do not know
        // of. The next flush closes it, under the purge, after it wrote the rows that wait, so the
        // pass looks again later. A close that stalled because the lock of the month files does
        // not open counts a try: the stall of an earlier pass of the lists alone does not.
        if rollups.day_unclosed(self.shared.clock.wall_ms()) {
            let closed = self.seal_waits.is_some() || self.busy_again.is_some();
            match rollups.lock_failed().filter(|_| closed).map(str::to_owned) {
                Some(why) => self.failed_try(Operation::Lists, &why, false),
                None => {
                    // A flush comes at the next turn, after the gap of a sync: it writes what
                    // waits, then closes the day. A close that stalled keeps its own wait, and
                    // rows that the intake still holds come first, as they wake a flush of their
                    // own.
                    if !closed && self.shared.pending() == 0 {
                        self.more = true;
                    }
                    self.look_later();
                }
            }
            return true;
        }
        #[cfg(test)]
        self.shared.redaction_hooks.before_lists.run();
        rollups.set_hold(hold, now);
        let owing = rollups.purged_under(&self.tree, self.redaction.held.as_ref());
        #[cfg(test)]
        self.shared
            .redaction_hooks
            .lists_paid
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(matches!(owing, Owing::Written));
        match owing {
            Owing::Written => {
                if let Some(work) = self.redaction.work.as_mut() {
                    work.lists_owed = false;
                }
                self.try_done(Operation::Lists);
                tracing::info!(target: TARGET, "the daily lists that a purge held are written");
            }
            Owing::Backup => self.look_later(),
            Owing::Waits | Owing::Purging => self.lists_wait(),
            Owing::Left(left) => {
                let lasting = match &left {
                    Left::Write(error) => month_lasting(error),
                    Left::Lock(_) | Left::Read(_) => false,
                };
                self.failed_try(Operation::Lists, &left.to_string(), lasting);
            }
        }
        true
    }

    /// The daily lists wait for a seal that waits, or for frames of the start: no try counts.
    /// A turn of the job comes before a flush, so where the next try of the seal is due, the close
    /// runs here, as a flush runs it. The next look is always past now, so the flush that tries the
    /// seal also gets its turn.
    fn lists_wait(&mut self) {
        let now = self.shared.clock.mono();
        let passed = |at: Option<Duration>| at.is_none_or(|at| now >= at);
        if passed(self.seal_waits) && passed(self.busy_again) && !self.shared.is_stopping() {
            self.close(self.shared.clock.wall_ms(), None);
        }
        let now = self.shared.clock.mono();
        self.redaction.next_look = self.seal_waits.filter(|at| *at > now).unwrap_or(now + TICK);
    }

    /// Publish what the daily lists owe now into the health, None where the rollups are off, and
    /// warn of a hold of a job that stopped or stalled.
    pub(in crate::flow::writer) fn publish_lists(&mut self) {
        let owed = self.rollups.as_ref().and_then(Rollups::owed_lists);
        self.shared.set_lists_owed(owed);
        self.warn_held();
    }

    /// Where the job stopped or stalled while the rollups hold the daily lists, the log warns of
    /// it once for the job, as no day that ends gets its lists before the next start. A later
    /// warning names the first held day where the first named none. So each job warns at most
    /// twice. The rollups can hold the lists from a later start in the run, as the owed start of
    /// a stopped job, so the look comes at each publish and not only at the stop.
    pub(super) fn warn_held(&mut self) {
        let (Some(rollups), Some(work)) = (self.rollups.as_ref(), self.redaction.work.as_mut())
        else {
            return;
        };
        if !matches!(work.step, Step::Stopped | Step::Stalled) || !rollups.holds_lists() {
            return;
        }
        let owed = rollups.owed_lists().filter(|owed| owed.held);
        let tree = self.tree.path().display();
        if !work.hold_warned {
            work.hold_warned = true;
            work.lists_warned = owed.is_some();
            let (days, first_day) = owed.map(|owed| (owed.days, owed.first_day)).unzip();
            tracing::warn!(target: TARGET, %tree, job = work.file.id, days, first_day, "the job of a redaction stopped while its purge holds the daily lists. Each day that ends waits for the next start, and retention can delete the hours of its segments meanwhile");
            return;
        }
        if let Some(owed) = owed
            && !work.lists_warned
        {
            work.lists_warned = true;
            tracing::warn!(target: TARGET, %tree, job = work.file.id, days = owed.days, first_day = owed.first_day, "a day ended while a stopped job of a redaction holds the daily lists: its lists wait for the next start");
        }
    }
}
