//! Steps 5 and 6 of a redaction: the files that no build can clear, deleted once more, then the
//! record and the change-over to the next job or to none.
//!
//! Each turn of either step pays the debts of the job first: the owed start of the rollups, and
//! the daily lists that its purge held. A step runs only once both are paid, so a month file that
//! step 5 deletes has its daily lists written before the end.
//!
//! Step 5 scans as step 1 does, and adds each month file of a later version. It lists the names
//! in the job file by form 1, then deletes each file by form 5. It scans again at its next turn,
//! and ends at a scan that finds nothing. Step 6 scans once more under its hold, as a start of the
//! rollups between the two steps can leave the `.new` of a repair that failed: a file sends the
//! job back to step 5. Then, in the same turn and under the same hold, the record and the
//! change-over. The results and the tickets change only after the change-over is on the disk, in
//! one lock of the state, so a waiter never finds a ticket that is neither pending nor done.

use std::sync::atomic::Ordering;
use std::time::Duration;

use super::months::month_lasting;
use super::rewrite::Failed;
use super::{
    AGAIN, Batch, Held, JobError, Operation, Step, Stray, Work, Write, close_five, lasting,
    list_batch, pending_of, record_names,
};
use crate::Column;
use crate::flow::redact::{Cleared, JOB_FILE, Ticket, job_bytes};
use crate::flow::writer::Writer;
use crate::frame::{Gone, Job};
use crate::part::Redaction;
use crate::rollup::Months;

/// The target of the events here.
const TARGET: &str = "state::telemetry::flow::writer::redact::finish";

/// The writes of the record of a job that fail in a row, at which the job ends with the record
/// lost. The store is clean by then, so a lost record loses history, and no value.
const RECORD_TRIES: u32 = 3;

/// The longest that step 6 of a job waits in one run for the rollups to make the loss of its gone
/// files durable, by the monotonic clock.
pub(crate) const GONE_WAIT: Duration = Duration::from_secs(6 * 3_600);

/// The latest next look of step 6 while it waits for the rollups.
const GONE_LOOK: Duration = Duration::from_secs(60);

/// The FNV-1a hash of 64 bits of `path`: the operation of the delete of a file of step 5.
fn hash_of(path: &str) -> u64 {
    path.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

impl Writer {
    /// Pay the debts of steps 5 and 6: the owed start of the rollups ran before this, at the
    /// start of the turn, and the daily lists go now. Whether the step can run: no debt stands.
    /// Else the job looks again when its debt is due.
    fn debts_paid(&mut self) -> bool {
        let paying = self.pay_lists();
        let Some(work) = self.redaction.work.as_ref() else {
            return false;
        };
        if work.rollups_owed {
            self.redaction.next_look = match paying {
                true => self.redaction.next_look.min(work.owed_next),
                false => work.owed_next,
            };
        }
        !work.owes()
    }

    /// The files that no build can clear, and the stray `.new` files, as step 1 finds them, with
    /// each month file of a later version.
    fn strays_now(&self) -> Result<Vec<Stray>, Failed> {
        let mut strays = self.stray_files().map_err(|error| Failed {
            write: Write::Read,
            why: error.to_string(),
            lasting: lasting(&error),
        })?;
        let months = Months::summary(&self.tree).map_err(|error| Failed {
            write: Write::Read,
            why: error.to_string(),
            lasting: month_lasting(&error),
        })?;
        for file in months.files.iter().filter(|file| file.later) {
            if !strays.iter().any(|stray| stray.found == file.path) {
                let mut stray = Stray::of(file.path.clone(), None);
                stray.month = true;
                strays.push(stray);
            }
        }
        Ok(strays)
    }

    /// Step 5: under one hold, list the files of the scan in the job by form 1, then delete each
    /// by form 5, by the raw bytes of its path. A segment goes from retention and the rollups. A
    /// month file of a later version starts the rollups again from the disk with the purge of the
    /// job. Each delete is its own operation of the rule of tries. The job stays in step 5 until a
    /// scan finds nothing.
    pub(super) fn step_strays(&mut self) {
        if !self.debts_paid() {
            return;
        }
        #[cfg(test)]
        {
            let gated = super::gate_closed(&self.shared);
            if let Some(work) = self.redaction.work.as_mut() {
                work.gated = gated;
            }
            if gated {
                return;
            }
        }
        match self.take_hold() {
            Held::Taken => self.try_done(Operation::Strays(Write::Hold)),
            Held::Busy => return self.look_later(),
            Held::Failed(why) => {
                return self.failed_try(Operation::Strays(Write::Hold), &why, false);
            }
        }
        let strays = match self.strays_now() {
            Ok(strays) => strays,
            Err(failed) => {
                let operation = Operation::Strays(failed.write);
                return self.failed_try(operation, &failed.why, failed.lasting);
            }
        };
        self.try_done(Operation::Strays(Write::Read));
        if strays.is_empty() {
            self.redaction.held = None;
            return self.go_to(Step::Finish);
        }
        let Some(mut file) = self.redaction.work.as_ref().map(|work| work.file.clone()) else {
            return;
        };
        let listed: Vec<String> = strays.iter().map(|stray| stray.listed.clone()).collect();
        list_batch(&mut file.deleted, &listed, Batch::Five);
        for entry in self.gone_of(&strays) {
            crate::frame::Gone::add(&mut file.gone, entry);
        }
        if let Err(error) = self.write_job(file) {
            let operation = Operation::Strays(Write::List);
            return self.failed_try(operation, &error.to_string(), error.lasting());
        }
        self.try_done(Operation::Strays(Write::List));
        for stray in &strays {
            let operation = Operation::Stray(hash_of(&stray.found));
            let Some(out) = self.redaction.held.as_ref() else {
                return self.failed_try(operation, "the job holds no hold of the backups", false);
            };
            if let Err(error) = self.retire(&stray.found) {
                let why = format!("{}: {error}", stray.listed);
                return self.failed_try(operation, &why, lasting(&error));
            }
            if let Err(error) = self.tree.remove_raw(out, &stray.parts, &stray.found) {
                self.gone_anyway(stray);
                let why = format!("{}: {error}", stray.listed);
                return self.failed_try(operation, &why, lasting(&error));
            }
            self.try_done(operation);
            tracing::warn!(target: TARGET, path = %stray.listed, "step 5 of a redaction deleted a file that no build can clear");
            if let Some(number) = stray.segment {
                self.segment_gone(&stray.found, number);
            }
            if stray.month {
                self.rollups_from_disk("a month file of a later version");
            }
        }
        // The batch ended: its count of the names left out stays apart from a later batch.
        if let Some(mut file) = self.redaction.work.as_ref().map(|work| work.file.clone())
            && close_five(&mut file.deleted)
            && let Err(error) = self.write_job(file)
        {
            let operation = Operation::Strays(Write::Count);
            return self.failed_try(operation, &error.to_string(), error.lasting());
        }
        self.try_done(Operation::Strays(Write::Count));
        self.redaction.held = None;
        if let Some(work) = self.redaction.work.as_mut() {
            work.tries
                .retain(|(of, _)| !matches!(of, Operation::Stray(_)));
        }
        self.go_to(Step::Strays);
    }

    /// Step 6: under one hold, the last scan, the record and the change-over. A scan that finds a
    /// file sends the job back to step 5. A record that fails tries again after [`AGAIN`], and the
    /// job ends with the record lost at [`RECORD_TRIES`] in a row. The change-over goes by the
    /// rule of tries.
    pub(super) fn step_finish(&mut self) {
        if self.gone_waits() {
            return;
        }
        if !self.debts_paid() {
            return;
        }
        #[cfg(test)]
        self.shared.redaction_hooks.before_finish.run();
        match self.take_hold() {
            Held::Taken => self.try_done(Operation::Finish(Write::Hold)),
            Held::Busy => return self.look_later(),
            Held::Failed(why) => {
                return self.failed_try(Operation::Finish(Write::Hold), &why, false);
            }
        }
        match self.strays_now() {
            Ok(strays) if strays.is_empty() => self.try_done(Operation::Finish(Write::Read)),
            Ok(strays) => {
                tracing::info!(target: TARGET, files = strays.len(), "step 6 of a redaction found files that no build can clear, and goes back to step 5");
                self.redaction.held = None;
                if let Some(work) = self.redaction.work.as_mut() {
                    work.recorded = None;
                    work.record_tries = 0;
                }
                return self.go_to(Step::Strays);
            }
            Err(failed) => {
                let operation = Operation::Finish(failed.write);
                return self.failed_try(operation, &failed.why, failed.lasting);
            }
        }
        if !self.record() {
            return;
        }
        let next = match self.change_over() {
            Ok(next) => next,
            Err(error) => {
                let lasting = error.lasting();
                return self.failed_try(Operation::ChangeOver, &error.to_string(), lasting);
            }
        };
        self.job_ended(next);
    }

    /// The entries of the record of the job that are not settled. An entry whose files all stand
    /// drops, as the job deleted none of them, and so does an entry that the rollups made durable.
    pub(super) fn gone_open(&self) -> Vec<Gone> {
        let Some(work) = self.redaction.work.as_ref() else {
            return Vec::new();
        };
        work.file
            .gone
            .iter()
            .filter(|entry| {
                let stands =
                    (entry.first..=entry.last).all(|number| self.retain.place_of(number).is_some());
                let settled = self
                    .rollups
                    .as_ref()
                    .is_some_and(|rollups| rollups.gone_settled(entry));
                !stands && !settled
            })
            .copied()
            .collect()
    }

    /// The wait of step 6 for the rollups, before its hold, with no hold and no read of a file, so
    /// a backup can take the lock meanwhile. With no next job, the job waits while an entry of its
    /// record is not settled and the rollups run, up to [`GONE_WAIT`] from its first look in the
    /// run. A next job takes the entries at the change-over instead. Where the rollups are off,
    /// or the bound passed, the wait ends with one warning, and the entries go with the job file.
    /// At the bound, rollups whose close waits, as for a mark that does not write, stop for the
    /// run, so the log goes on. Whether the job waits now.
    fn gone_waits(&mut self) -> bool {
        let now = self.shared.clock.mono();
        let open = self.gone_open();
        let rollups_on = self.rollups.is_some();
        let Some(work) = self.redaction.work.as_mut() else {
            return false;
        };
        if work.gone_done || open.is_empty() || work.file.next.is_some() || work.rollups_owed {
            return self.gone_wait_ends();
        }
        if !rollups_on {
            tracing::warn!(target: TARGET, entries = open.len(), "the rollups are off at step 6 of a redaction, so the record of the files that it deleted goes with the job, and a later start counts their hours as the files that stand give them");
            work.gone_done = true;
            return self.gone_wait_ends();
        }
        let since = *work.gone_since.get_or_insert(now);
        let deadline = since + GONE_WAIT;
        if now >= deadline {
            tracing::warn!(target: TARGET, entries = open.len(), "step 6 of a redaction waited 6 hours for a seal past the hours of the files that it deleted, so their record goes with the job");
            work.gone_done = true;
            if self.seal_waits.is_some() {
                self.gone_rollups_off();
            }
            return self.gone_wait_ends();
        }
        work.gone_waiting = true;
        self.shared.set_redaction_waits(Some(format!(
            "step 6 waits for a seal past the hours of {} files that the job deleted",
            open.len()
        )));
        self.redaction.next_look = (now + GONE_LOOK).min(deadline);
        true
    }

    /// The wait of step 6 ends, or does not begin: its reason leaves the health. False, as the
    /// turn goes on.
    fn gone_wait_ends(&mut self) -> bool {
        if let Some(work) = self.redaction.work.as_mut()
            && std::mem::take(&mut work.gone_waiting)
        {
            self.shared.set_redaction_waits(None);
        }
        false
    }

    /// At the bound of the wait of step 6, rollups whose close still waits stop for the run with
    /// the reason in the health: the marks of the deleted files cannot be written, and the log
    /// goes on with the rollups off.
    fn gone_rollups_off(&mut self) {
        let why = "a close of the rollups could not write the marks of the files that a redaction deleted within 6 hours".to_owned();
        tracing::warn!(target: TARGET, %why, "the rollups write nothing more in this run");
        self.shared.stop_rollups(why);
        self.set_rollups(None);
        self.seal_waits = None;
        self.busy_again = None;
        self.shared.seal_waits.store(false, Ordering::Release);
        self.shared.set_rollups_waits(None);
    }

    /// The record of the job, where this run has not written it yet: one row for each request,
    /// in one transaction. Whether the job goes on to its change-over: the record is written, or
    /// lost after [`RECORD_TRIES`] writes that failed in a row.
    fn record(&mut self) -> bool {
        let Some(work) = self.redaction.work.as_ref() else {
            return false;
        };
        if work.recorded.is_some() {
            return true;
        }
        let rows = records_of(&work.file);
        let written = self.part.record_job(&rows);
        let Some(work) = self.redaction.work.as_mut() else {
            return false;
        };
        match written {
            Ok(()) => {
                work.recorded = Some(false);
                work.record_tries = 0;
                true
            }
            Err(error) => {
                work.record_tries = work.record_tries.saturating_add(1);
                let tries = work.record_tries;
                if tries >= RECORD_TRIES {
                    tracing::error!(target: TARGET, %error, tries, "the record of a redaction is lost, and the job ends without it");
                    work.recorded = Some(true);
                    return true;
                }
                tracing::warn!(target: TARGET, %error, tries, "the record of a redaction failed, and is tried again");
                self.redaction.held = None;
                self.redaction.next_look = self.shared.clock.mono() + AGAIN;
                false
            }
        }
    }

    /// The change-over, under the hold of the job, with nothing published: the next job in place
    /// of the job by form 1, or the delete of the job file by form 5. The next job keeps its id,
    /// so its tickets stay true, and starts at step 1 with its own line. The job, where one is
    /// next.
    fn change_over(&mut self) -> Result<Option<Job>, JobError> {
        let Some(out) = self.redaction.held.as_ref() else {
            return Err(JobError::NoHold);
        };
        let carried = self.gone_open();
        let Some(work) = self.redaction.work.as_ref() else {
            return Ok(None);
        };
        let Some(next) = work.file.next.as_ref() else {
            self.tree.remove(out, JOB_FILE)?;
            return Ok(None);
        };
        let job = Job {
            id: next.id,
            started_at: self.shared.clock.wall_ms(),
            requests: next.requests.clone(),
            deleted: Vec::new(),
            boundary: None,
            cursor: None,
            in_work: None,
            starts: 0,
            next: None,
            room: None,
            split: Vec::new(),
            // The entries that the rollups have not made durable yet stay with the next job.
            gone: carried,
        };
        let bytes = job_bytes(&job).map_err(|error| JobError::Frame(error.to_string()))?;
        self.tree.replace(out, JOB_FILE, &bytes)?;
        Ok(Some(job))
    }

    /// The job ended, with its change-over on the disk: in one lock of the state, each request
    /// gets its result, "after step 2" clears, and the tickets of `next`, or of none, are pending.
    /// Then the next job, where one waits, goes on from step 1 at once.
    fn job_ended(&mut self, next: Option<Job>) {
        let Some(work) = self.redaction.work.take() else {
            return;
        };
        #[cfg(test)]
        self.shared.redaction_hooks.before_publish.run();
        // The job file is gone where no job is next: the reads go on before the results publish,
        // so a caller that sees its result reads at once.
        if next.is_none() {
            self.shared.barrier().open_after_job();
        }
        let cleared = Cleared {
            record_lost: work.recorded.unwrap_or(true),
        };
        let (name_rows, client_rows) = work
            .file
            .cursor
            .map_or((0, 0), |cursor| (cursor.name_rows, cursor.client_rows));
        let starts = next.as_ref().map_or(0, |job| job.starts);
        {
            let mut state = self.shared.lock();
            for request in &work.file.requests {
                let ticket = Ticket {
                    job: work.file.id,
                    request: request.number,
                };
                // The rows of the record of the request, as `records_of` writes them.
                let rows = match request.column {
                    Column::Name => name_rows,
                    Column::Client => client_rows,
                };
                state.redaction.finished_with(ticket, cleared, rows);
            }
            state.redaction.after_step_2 = false;
            state.redaction.pending = pending_of(next.as_ref());
            self.shared
                .redaction_starts
                .store(starts, Ordering::Release);
        }
        self.shared.turned.notify_all();
        #[cfg(test)]
        self.shared.redaction_hooks.after_publish.run();
        self.redaction.held = None;
        tracing::info!(target: TARGET, job = work.file.id, record_lost = cleared.record_lost, next = next.as_ref().map(|job| job.id), "the job of a redaction ended");
        self.redaction.work = next.map(|job| Work::new(job, Step::Files, false));
        self.redaction.next_look = Duration::ZERO;
    }
}

/// The records of the requests of `job`: one for each, with the rows of its column that the job
/// cleared, and the names of the deleted files on the record of the first request alone.
fn records_of(job: &Job) -> Vec<Redaction> {
    let (name_rows, client_rows) = job
        .cursor
        .map_or((0, 0), |cursor| (cursor.name_rows, cursor.client_rows));
    let names = record_names(&job.deleted);
    job.requests
        .iter()
        .enumerate()
        .map(|(at, request)| Redaction {
            job: job.id,
            request: request.number,
            at_ms: request.at,
            column: request.column,
            rows: match request.column {
                Column::Name => name_rows,
                Column::Client => client_rows,
            },
            who: request.who.clone(),
            deleted: (at == 0).then(|| names.clone()),
        })
        .collect()
}
