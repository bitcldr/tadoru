//! The room of the purges of the redaction in memory mode: what the holds of the purges keep at
//! each check of the month files, the admission of a purge, and the account of the tries of the
//! window of the purge of the job.
//!
//! A purge holds room from its admission until its step 3.8 ends: K for the seals and the marks
//! of one try of its window, and Kr for one recovery try. The window of a purge is its step 3.3 to
//! 3.6, the write of its boundary and each try of its 3.8. At the start of each try of step 3, the
//! job file gets P, what the files that the prune by room cannot take then take, so a go-back or a
//! restart can count what the try wrote into them. A growth that a prune of an old file freed
//! again still counts. That growth adds to the field `spent` of the job file, and outside the
//! window the job keeps K less `spent`. Where a restart leaves the start of the rollups frames to
//! count, steps 3.1 and 3.8 run its closes as tries of the job too, with the same account. A store
//! on the disk has no room: no hold, no admission, no pin of the closes and no room in the job
//! file.

use std::collections::BTreeSet;

use crate::durable::DurableError;
use crate::flow::redact::RedactError;
use crate::frame::{Job, JobRoom};
use crate::rollup::{
    Hold, MONTH_FOLDER, MonthError, MonthRoom, Rollups, admits_alone, month_of, months,
    protected_taken,
};

use super::{Held, Operation, STEP_THREE_FLUSHES, Step, Writer, purge_columns};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::flow::writer::redact::room";

/// Whether the hold of the purge of a job at `step` stands: from its admission to the end of its
/// step 3.8. A job that stopped at step 1 or stalled has no turn in the run.
const fn hold_stands(step: Step) -> bool {
    matches!(
        step,
        Step::Files
            | Step::Epoch
            | Step::Drain(_)
            | Step::Hold
            | Step::Pausing
            | Step::Sealed(_)
            | Step::Close(_)
    )
}

/// Whether the job that waits for `file` to end holds a purge request.
fn next_purges(file: &Job) -> bool {
    file.next
        .as_ref()
        .is_some_and(|next| next.requests.iter().any(|request| request.purge))
}

/// The holds of purges that stand for the job file `file` with the job at `step`.
fn holds_of(file: &Job, step: Step) -> u64 {
    let current = hold_stands(step) && !purge_columns(file).is_empty();
    u64::from(current) + u64::from(next_purges(file))
}

impl Writer {
    /// K and Kr of the room, with the days of the stats of the run.
    fn hold_sizes(&self, room: &MonthRoom) -> (u64, u64) {
        let flushes = u64::try_from(STEP_THREE_FLUSHES).unwrap_or(u64::MAX);
        (
            room.hold(flushes, self.stats_days),
            room.recovery(self.stats_days),
        )
    }

    /// What the holds of the purges keep now, from the job in memory. None on the disk.
    pub(in crate::flow::writer) fn hold_now(&self) -> Hold {
        let (Some(room), Some(work)) = (self.room.as_deref(), self.redaction.work.as_ref()) else {
            return Hold::default();
        };
        let (hold, recovery) = self.hold_sizes(room);
        let kept = work.file.room.unwrap_or_default();
        let current = (hold_stands(work.step) && !purge_columns(&work.file).is_empty())
            .then_some((self.window || self.replay_try, kept.spent, kept.before));
        let mut held = MonthRoom::hold_of(hold, recovery, current, next_purges(&work.file));
        held.files = kept.files;
        held
    }

    /// The admission of the job file `file` that a request writes, where it makes one more hold
    /// of a purge stand: `P + k * (K + Kr) + R* <= H`, with k the holds once it is in. A request
    /// that adds no hold, and a store on the disk, pass.
    ///
    /// # Errors
    ///
    /// [`RedactError::NoRoom`] where the room refuses, or a measure of the month files that
    /// failed.
    pub(super) fn admit(&self, file: &Job) -> Result<(), RedactError> {
        let Some(room) = self.room.as_deref() else {
            return Ok(());
        };
        let (before, step) = match self.redaction.work.as_ref() {
            Some(work) => (holds_of(&work.file, work.step), work.step),
            None => (0, Step::Files),
        };
        let holds = holds_of(file, step);
        if holds <= before {
            return Ok(());
        }
        let (hold, recovery) = self.hold_sizes(room);
        let per = hold.saturating_add(recovery);
        let now = self.shared.clock.wall_ms();
        let admitted = match self.rollups.as_ref() {
            Some(rollups) => rollups.admits_purge(&self.tree, now, holds, per),
            None => self
                .newest_month()
                .and_then(|newest| admits_alone(room, &self.tree, now, newest, holds, per)),
        };
        match admitted {
            Ok(true) => Ok(()),
            Ok(false) => {
                tracing::info!(target: TARGET, holds, "the room of the month files refused a purge");
                Err(RedactError::NoRoom)
            }
            Err(error) => Err(RedactError::Failed(error.to_string())),
        }
    }

    /// The file of the newest seal, where the rollups are off: the prune by room keeps it. It is
    /// the file that the start found it in, and the rollups keep it while they run. Where no
    /// seal reads, as in a file of a later version, it is the newest month file.
    ///
    /// # Errors
    ///
    /// A list of the month files that failed.
    pub(super) fn newest_month(&self) -> Result<Option<(i32, u8)>, MonthError> {
        match self.newest_seal_file() {
            Some(month) => Ok(Some(month)),
            None => Ok(months(&self.tree)?.last().copied()),
        }
    }

    /// The month of the file of the newest seal: from the rollups while they run, else as the
    /// start or the last close found it.
    fn newest_seal_file(&self) -> Option<(i32, u8)> {
        self.rollups
            .as_ref()
            .map_or(self.last_sealed_file, Rollups::last_sealed_file)
    }

    /// A try of the window begins: no close of it goes past the days that K counts. On the disk
    /// nothing is pinned.
    pub(super) fn begin_window(&mut self) {
        if self.room.is_none() {
            return;
        }
        self.window = true;
        if let Some(rollups) = self.rollups.as_mut() {
            rollups.begin_try();
        }
    }

    /// The try of the window that ran ended, or went back.
    pub(super) fn end_window(&mut self) {
        if !self.window {
            return;
        }
        self.window = false;
        if let Some(rollups) = self.rollups.as_mut() {
            rollups.end_try();
        }
    }

    /// The files that a try of the window writes and that the prune by room cannot take, now.
    fn try_files(&self) -> BTreeSet<(i32, u8)> {
        let now = self.shared.clock.wall_ms();
        match self.rollups.as_ref() {
            Some(rollups) => rollups.try_protected(now),
            None => {
                let mut files = BTreeSet::from([month_of(now)]);
                files.extend(self.last_sealed_file);
                files
            }
        }
    }

    /// P now, in memory mode: what [`Self::try_files`] and the files of `also` take, with the
    /// retired files, the charges and the `.new` names.
    fn taken_now(&self, also: &[Option<(i32, u8)>]) -> Option<Result<u64, DurableError>> {
        let room = self.room.as_deref()?;
        let mut files = self.try_files();
        files.extend(also.iter().flatten());
        Some(protected_taken(room, &self.tree, &files))
    }

    /// Whether step 3.1 or 3.8 of the job runs the closes of the frames that the start of the
    /// rollups still counts, as a try: in memory mode, for a job that purges. A clear, and a store
    /// on the disk, go on as the flushes count them.
    pub(super) fn waits_for_replay(&self) -> bool {
        self.room.is_some()
            && self
                .redaction
                .work
                .as_ref()
                .is_some_and(|work| !purge_columns(&work.file).is_empty())
            && self.rollups.as_ref().is_some_and(Rollups::replaying)
    }

    /// The closes of the start of the rollups, for a job that purges at its step 3.1 or 3.8 in
    /// memory mode, run as a try of the job. At its start the job file gets P, the closes are
    /// pinned as in a try of the window, the current job keeps neither its K nor its Kr, and the
    /// closes go at once. The try ends where the start counted every frame, where its closes
    /// reached the pin, or where a seal waits: what it grew then adds to `spent`. A seal that
    /// waits for room, or a job file that does not take P, counts a failed try, so a start that
    /// never fits stalls the job by the rule of tries. A backup that holds the lock counts none.
    /// Whether the job waits at this turn. On the disk, and for a clear, the job never waits here.
    pub(super) fn replay_turn(&mut self) -> bool {
        if !self.replay_try {
            if !self.waits_for_replay() {
                self.try_done(Operation::Replay);
                return false;
            }
            // The write of P takes the hold of the job, where it holds none, for this write alone.
            let took = self.redaction.held.is_none();
            match self.take_hold() {
                Held::Taken => {}
                Held::Busy => {
                    self.look_later();
                    return true;
                }
                Held::Failed(why) => {
                    self.failed_try(Operation::Replay, &why, false);
                    return true;
                }
            }
            let began = self.try_begins();
            if took {
                self.redaction.held = None;
            }
            if let Err(why) = began {
                self.failed_try(Operation::Replay, &why, false);
                return true;
            }
            self.replay_try = true;
            if let Some(rollups) = self.rollups.as_mut() {
                rollups.begin_try();
            }
            // A seal that waited before the try goes again now, under the room of the try.
            let now = self.shared.clock.mono();
            if self.busy_again.is_none_or(|at| now >= at) && !self.shared.is_stopping() {
                self.close(self.shared.clock.wall_ms(), None);
            }
        }
        let waits = self.waits_for_replay();
        let reached = self.rollups.as_ref().is_some_and(Rollups::try_reached);
        let seal = self.seal_waits.is_some();
        if waits && !reached && !seal {
            self.look_later();
            return true;
        }
        self.end_replay_try();
        if waits && seal {
            let rollups = self.rollups.as_ref();
            if rollups.is_some_and(Rollups::waits_for_backup) {
                self.look_later();
                return true;
            }
            let lasting = rollups
                .and_then(Rollups::waits_on_files)
                .is_some_and(super::lasting);
            self.failed_try(
                Operation::Replay,
                "a close of the start of the rollups waits",
                lasting,
            );
            return true;
        }
        self.try_done(Operation::Replay);
        if waits {
            // The closes reached the pin: the next turn begins the next try.
            self.look_later();
        }
        waits
    }

    /// The try of the closes of the start ended: the pin goes, and its growth adds to `spent`,
    /// in the job file under the hold of the job, which it takes for this write where it holds
    /// none. Where a backup holds the lock, the growth stays in memory until the next write.
    fn end_replay_try(&mut self) {
        self.replay_try = false;
        if let Some(rollups) = self.rollups.as_mut() {
            rollups.end_try();
        }
        let took = self.redaction.held.is_none();
        let held = matches!(self.take_hold(), Held::Taken);
        self.try_spent(held);
        if took && held {
            self.redaction.held = None;
        }
    }

    /// The start of a try of step 3, under the hold: the job file gets P, so that a go-back or a
    /// restart counts what the try wrote into the files that the prune cannot take. Where P is
    /// not known, or the write fails, the try does not run. On the disk, and where the rollups
    /// are off and no try writes a month file, it passes.
    ///
    /// # Errors
    ///
    /// Why the try does not run.
    pub(super) fn try_begins(&mut self) -> Result<(), String> {
        if self.rollups.is_none() {
            return Ok(());
        }
        let Some(used) = self.taken_now(&[]) else {
            return Ok(());
        };
        let used = used.map_err(|error| format!("the measure of the month files: {error}"))?;
        let Some(mut file) = self.redaction.work.as_ref().map(|work| work.file.clone()) else {
            return Ok(());
        };
        let kept = file.room.unwrap_or_default();
        let mut files = [None; 2];
        for (slot, month) in files.iter_mut().zip(self.try_files()) {
            *slot = Some(month);
        }
        file.room = Some(JobRoom {
            before: Some(used),
            spent: kept.spent,
            files,
        });
        self.write_job(file)
            .map_err(|error| format!("the write of the room of the job: {error}"))
    }

    /// A try of step 3 went back, under the hold, or a restart cut it: the growth of P since its
    /// start adds to `spent`, in memory first, then in the job file where `write`. A prune by
    /// room of an old file in the try frees room elsewhere, so the growth does not hide. A write
    /// that fails leaves it in memory, and the next write of the job file takes it. Where P is not
    /// known, the whole of K counts as spent.
    pub(super) fn try_spent(&mut self, write: bool) {
        let Some(JobRoom {
            before: Some(before),
            files,
            ..
        }) = self.redaction.work.as_ref().and_then(|work| work.file.room)
        else {
            return;
        };
        // The files of the try and the files that the prune cannot take now: a file that left the
        // protected set since, as the clock went on, still counts its growth.
        let grew = match self.taken_now(&files) {
            Some(Ok(used)) => used.saturating_sub(before),
            Some(Err(error)) => {
                tracing::warn!(target: TARGET, %error, "the measure of the month files after a try of a purge failed, and the try counts its whole hold as spent");
                u64::MAX
            }
            None => return,
        };
        let Some(work) = self.redaction.work.as_mut() else {
            return;
        };
        let kept = work.file.room.unwrap_or_default();
        work.file.room = Some(JobRoom {
            before: None,
            spent: kept.spent.saturating_add(grew).min(u64::MAX - 1),
            files: [None; 2],
        });
        let file = work.file.clone();
        if write && let Err(error) = self.write_job(file) {
            tracing::warn!(target: TARGET, %error, "the room that a try of a purge spent stays in memory until the next write of the job file");
        }
    }

    /// Retire the file at `path` before a delete or a rename of it, in memory mode: a reader that
    /// still holds it keeps its blocks in the account. Only the files of the month files count.
    ///
    /// # Errors
    ///
    /// A stat of the file that failed.
    pub(super) fn retire(&self, path: &str) -> Result<(), DurableError> {
        match self.room.as_deref() {
            Some(room)
                if path
                    .strip_prefix(MONTH_FOLDER)
                    .is_some_and(|rest| rest.starts_with('/'))
                    && !path.contains('\0') =>
            {
                room.retire(&self.tree, path)
            }
            _ => Ok(()),
        }
    }
}
