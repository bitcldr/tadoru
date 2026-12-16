//! The checks of the room of the month files in memory mode, as the rollups run them, and the
//! prune by room. On the disk the rollups keep no room, and every check here passes.
//!
//! The protected set of a check is the file of the step-3 seal while a hold of a purge stands, the
//! target of an append, the file of a seal that waits, and the file of the newest seal. An old
//! target of a rewrite is not protected for its own prune. The prune by room deletes the oldest
//! month file outside that set, by the order of the names, one at a time until the check fits. It
//! first deletes each stray `.new` of the folder. A repair of a month file that the room refuses
//! runs the same prune, with that file kept. It never passes the half: where only protected files
//! are left, the step refuses.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::durable::{BackupsOut, NEW, Tree};

use super::HOUR_MS;
use super::close::{BACKUP_HOLDS, Rollups};
use super::month::{MonthError, month_of, month_path};
use super::room::{Hold, Measure, MonthRoom, taken_of};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::rollup::fit";

/// What one step of the prune by room did.
enum Pruned {
    /// It deleted a stray `.new` or a month file: the check goes again.
    Freed,
    /// Only protected files are left.
    Nothing,
    /// A backup holds the lock, and a file that the prune could take stays.
    Kept,
    /// The hold that keeps a backup out did not open, or a delete failed.
    Failed(MonthError),
}

impl Rollups {
    /// A try of the window of a purge begins: until [`Self::end_try`], no close goes past
    /// [`super::Counting::try_target`].
    pub fn begin_try(&mut self) {
        self.counting.begin_try();
    }

    /// The try of the window that ran ended, or went back.
    pub fn end_try(&mut self) {
        self.counting.end_try();
    }

    /// What the holds of the purges keep now, at the wall clock `now`, for a write of the month
    /// files that no close runs: the daily lists that a purge held, and a step 4.
    pub fn set_hold(&mut self, hold: Hold, now: i64) {
        self.hold = hold;
        self.now = now;
    }

    /// Whether a try of the window pins the closes, and the open hour reached that pin: the
    /// closes of the try did all that they can.
    #[must_use]
    pub fn try_reached(&self) -> bool {
        self.counting
            .try_target()
            .is_some_and(|most| self.counting.open().start() >= most)
    }

    /// The oldest month file that is kept after a prune by room in this run, where one ran.
    #[must_use]
    pub const fn kept_from(&self) -> Option<(i32, u8)> {
        self.kept_from
    }

    /// The file of the step-3 seal: the file of the seal that waits, else the month of the clock.
    pub(super) fn step3(&self) -> (i32, u8) {
        self.pending
            .as_ref()
            .map_or_else(|| month_of(self.now), |pending| pending.month)
    }

    /// The files that a try of the window of a purge at `now` writes and that the prune by room
    /// cannot take while its hold stands: the file of the step-3 seal, the file of a seal that
    /// waits, and the file of the newest seal. What they take is the base of the room that the
    /// try spends.
    #[must_use]
    pub fn try_protected(&self, now: i64) -> BTreeSet<(i32, u8)> {
        let step3 = self
            .pending
            .as_ref()
            .map_or_else(|| month_of(now), |pending| pending.month);
        let mut protected = BTreeSet::from([step3]);
        protected.extend(self.last_sealed_file);
        protected
    }

    /// The month of the file that holds the newest seal of the log.
    #[must_use]
    pub const fn last_sealed_file(&self) -> Option<(i32, u8)> {
        self.last_sealed_file
    }

    /// The protected set of a check whose target is `target`.
    pub(super) fn protected(&self, target: Option<(i32, u8)>) -> BTreeSet<(i32, u8)> {
        let mut protected = BTreeSet::new();
        if self.hold.stands() {
            protected.insert(self.step3());
        }
        protected.extend(target);
        protected.extend(self.pending.as_ref().map(|pending| pending.month));
        protected.extend(self.last_sealed_file);
        // The files of the marks of the record of a redaction, from the month of the open hour
        // on. A later month that a prune deleted, and a close made again, would read as exact.
        protected.extend(
            self.gone
                .mark_months(month_of(self.counting.open().start())),
        );
        protected
    }

    /// J of a check: what the holds keep, and the growth of R* past `reserve_after`, R'. Where
    /// the holds keep nothing, J is 0: inside the window of the current job alone, its hold and
    /// the growth of its reserve are free. The retry of a seal that waits, outside the window of
    /// the current job, takes the W that K keeps for it, from what the job still keeps of K
    /// alone: never from Kr, nor from the hold of a queued purge. While the closes of the start
    /// run, the current job keeps no Kr, and a queued purge keeps its hold: a restart that cut a
    /// try first needs those closes. After the first start, each later run of them is a try of
    /// the job, as the writer runs it.
    pub(super) fn held(
        &self,
        room: &MonthRoom,
        measure: &Measure,
        protected: &BTreeSet<(i32, u8)>,
        reserve_after: u64,
        retry: bool,
    ) -> u64 {
        let mut hold = self.hold;
        if self.replay_runs {
            hold.recovery = 0;
        }
        let mut base = self.protected(None);
        base.extend(hold.files.iter().flatten());
        let taken = taken_of(measure, &base);
        let keeps = hold.keeps(taken);
        if keeps == 0 {
            return 0;
        }
        let star = room.protected_reserve(&measure.files, protected, Some(self.step3()), keeps);
        let held = keeps.saturating_add(star.saturating_sub(reserve_after));
        match retry && hold.current && !hold.inside {
            true => held.saturating_sub(room.seal().min(hold.left_now(taken))),
            false => held,
        }
    }

    /// The check of an append of `frame` octets to the file of `month`, before it: `U + g + R' + J
    /// <= H`. Where it does not fit, the prune by room runs under `out`, or under a hold of its own
    /// with no wait, and the check goes again. `retry` says that the append is the commit of a
    /// seal that waits. A refusal is [`MonthError::NoRoom`], or [`MonthError::Kept`] where a
    /// backup holds the lock and a file that the prune could take stays.
    ///
    /// # Errors
    ///
    /// A refusal, or a measure or a delete that failed.
    pub(super) fn fits_append(
        &mut self,
        tree: &Tree,
        out: Option<&BackupsOut>,
        month: (i32, u8),
        frame: u64,
        retry: bool,
    ) -> Result<(), MonthError> {
        let Some(room) = self.room.clone() else {
            return Ok(());
        };
        let path = month_path(month.0, month.1);
        let protected = self.protected(Some(month));
        loop {
            let measure = room.measure(tree)?;
            let end = self
                .months
                .get(&month)
                .map_or(0, super::month::MonthFile::written_end);
            let blocks = measure.files.get(&month).map_or(0, |sizes| sizes.blocks);
            let growth = room.growth(end, frame, blocks);
            let mut lens: Vec<u64> = measure
                .files
                .iter()
                .filter(|(of, _)| **of != month)
                .map(|(_, sizes)| sizes.len)
                .collect();
            lens.push(end.saturating_add(frame));
            let reserve_after = room.reserve(&lens, true);
            let held = self.held(&room, &measure, &protected, reserve_after, retry);
            let Err(refused) = room.append_fits(&path, &measure, growth, reserve_after, held)
            else {
                return Ok(());
            };
            match self.prune_step(tree, out, &room, &measure, &protected) {
                Pruned::Freed => {}
                Pruned::Nothing => return Err(refused),
                Pruned::Kept => return Err(MonthError::Kept(path, BACKUP_HOLDS)),
                Pruned::Failed(error) => return Err(error),
            }
        }
    }

    /// One step of the prune by room for a write to the file of `month` that the room refused
    /// with `refused`, as in a repair: Ok where it freed room, so the write goes again.
    ///
    /// # Errors
    ///
    /// `refused` where only protected files are left, [`MonthError::Kept`] where a backup holds
    /// the lock, or a measure or a delete that failed.
    pub(super) fn prune_for(
        &mut self,
        tree: &Tree,
        out: Option<&BackupsOut>,
        month: (i32, u8),
        refused: MonthError,
    ) -> Result<(), MonthError> {
        let Some(room) = self.room.clone() else {
            return Err(refused);
        };
        let protected = self.protected(Some(month));
        let measure = room.measure(tree)?;
        match self.prune_step(tree, out, &room, &measure, &protected) {
            Pruned::Freed => Ok(()),
            Pruned::Nothing => Err(refused),
            Pruned::Kept => Err(MonthError::Kept(month_path(month.0, month.1), BACKUP_HOLDS)),
            Pruned::Failed(error) => Err(error),
        }
    }

    /// One step of the prune by room: each stray `.new` first, then the oldest month file outside
    /// `protected`, under `out` or a hold of its own with no wait.
    fn prune_step(
        &mut self,
        tree: &Tree,
        out: Option<&BackupsOut>,
        room: &Arc<MonthRoom>,
        measure: &Measure,
        protected: &BTreeSet<(i32, u8)>,
    ) -> Pruned {
        let strays: Vec<String> = measure.news.keys().cloned().collect();
        let oldest = super::room::oldest_outside(measure, protected);
        if strays.is_empty() && oldest.is_none() {
            return Pruned::Nothing;
        }
        let own;
        let out = match out {
            Some(out) => out,
            None => match tree.backups_out() {
                Ok(Some(taken)) => {
                    own = taken;
                    &own
                }
                Ok(None) => return Pruned::Kept,
                Err(error) => return Pruned::Failed(MonthError::Backups(error.to_string())),
            },
        };
        if !strays.is_empty() {
            for stray in &strays {
                if let Err(error) = tree.remove(out, stray) {
                    tracing::warn!(target: TARGET, path = stray, %error, "a stray .new of the rollups did not go for room");
                    return Pruned::Failed(error.into());
                }
                tracing::info!(target: TARGET, path = stray, "a stray .new of the rollups went for room");
            }
            return Pruned::Freed;
        }
        let Some(month) = oldest else {
            return Pruned::Nothing;
        };
        let path = month_path(month.0, month.1);
        if let Err(error) = room
            .retire(tree, &path)
            .and_then(|()| room.retire(tree, &format!("{path}{NEW}")))
        {
            return Pruned::Failed(error.into());
        }
        let deleted = self.delete_month(tree, out, month);
        if let Some(error) = deleted.error
            && !deleted.gone
        {
            tracing::warn!(target: TARGET, path, %error, "a month file of the rollups did not go for room");
            return Pruned::Failed(error.into());
        }
        tracing::info!(target: TARGET, path, "the oldest month file of the rollups went for room");
        self.pruned_through = self.pruned_through.max(Some(month));
        self.kept_from = super::room::months_held(tree)
            .ok()
            .and_then(|months| months.first().copied());
        Pruned::Freed
    }

    /// The check of the room of the purge of the month file of `month`, whose valid frames end at
    /// `valid`, under `out`, the hold of the job: `U - S(name) + c <= H`. A target outside the
    /// files of the step-3 seal, of a seal that waits and of the newest seal is an old target. Its
    /// rewrite also checks the room after its rename, `U + m + Rp' <= H`, where Rp' is R with no
    /// floor over the protected files after it that the purge still writes again. Where a check
    /// fails, the prune by room runs, and the checks go again. For that prune an old target is not
    /// protected, so it goes only where it is the oldest file that the prune can take. The charge
    /// of the rewrite is placed once the checks pass. Whether the prune deleted the target.
    ///
    /// # Errors
    ///
    /// A refusal as [`Self::fits_append`] gives it, or a measure or a delete that failed.
    pub(super) fn fits_rewrite(
        &mut self,
        tree: &Tree,
        out: &BackupsOut,
        month: (i32, u8),
        valid: u64,
    ) -> Result<bool, MonthError> {
        let Some(room) = self.room.clone() else {
            return Ok(false);
        };
        let path = month_path(month.0, month.1);
        let others = self.protected(None);
        let old = !others.contains(&month);
        let mut protected = others.clone();
        if !old {
            protected.insert(month);
        }
        let charge = room.rewrite_charge(valid);
        loop {
            let measure = room.measure(tree)?;
            if !measure.files.contains_key(&month) {
                return Ok(true);
            }
            let after: Vec<u64> = others
                .iter()
                .filter(|other| **other > month)
                .filter_map(|other| measure.files.get(other).map(|sizes| sizes.len))
                .collect();
            let fits = room
                .rewrite_fits(&path, &measure, charge)
                .and_then(|()| match old {
                    true => room.old_target_fits(&path, &measure, room.reserve(&after, false)),
                    false => Ok(()),
                });
            let Err(refused) = fits else {
                room.charge(&path, charge);
                return Ok(false);
            };
            match self.prune_step(tree, Some(out), &room, &measure, &protected) {
                Pruned::Freed => {}
                Pruned::Nothing => return Err(refused),
                Pruned::Kept => return Err(MonthError::Kept(path, BACKUP_HOLDS)),
                Pruned::Failed(error) => return Err(error),
            }
        }
    }

    /// The admission of a purge at `now`, with `holds` holds of purges that stand once it is in,
    /// each of `per` octets, K and Kr: `P + holds * per + R* <= H`. P is what the protected
    /// files take, with the file of the step-3 seal among them, and R* their reserve with that
    /// file grown by the holds. It reads the account and deletes nothing, as the prune by room can
    /// free each other file. On the disk it admits.
    ///
    /// # Errors
    ///
    /// A measure that failed.
    pub fn admits_purge(
        &self,
        tree: &Tree,
        now: i64,
        holds: u64,
        per: u64,
    ) -> Result<bool, MonthError> {
        let Some(room) = self.room.as_deref() else {
            return Ok(true);
        };
        let step3 = self
            .pending
            .as_ref()
            .map_or_else(|| month_of(now), |pending| pending.month);
        let mut protected = self.protected(None);
        protected.insert(step3);
        admits(room, tree, &protected, step3, holds, per)
    }

    /// Whether an append for the month `month` is cut off: the month has no file, and a prune by
    /// room in this run deleted it or a later month. Only a late question and daily lists are cut
    /// off, never a seal or its marks.
    pub(super) fn cut_off(&self, tree: &Tree, month: (i32, u8)) -> bool {
        self.pruned_through.is_some_and(|through| month <= through)
            && !self.months.contains_key(&month)
            && matches!(
                super::room::stat_of(tree, &month_path(month.0, month.1)),
                Ok(None)
            )
    }

    /// Whether the month file of `month`, which an open makes or finds with no valid frame, takes
    /// a mark of its whole month first: the store holds a month file of a later month, or the
    /// month is at or before the month of the last hour of the newest seal. Only in memory mode.
    pub(super) fn made_takes_mark(&self, tree: &Tree, month: (i32, u8)) -> bool {
        if self.room.is_none() {
            return false;
        }
        let newest = self
            .last_sealed
            .as_ref()
            .map(|key| month_of(key.end.saturating_sub(HOUR_MS)));
        if newest.is_some_and(|newest| month <= newest) {
            return true;
        }
        super::room::months_held(tree)
            .map_or(true, |months| months.iter().any(|held| *held > month))
    }
}

/// The admission of a purge with the rollups off, as [`Rollups::admits_purge`]: the protected
/// files are the file of the month of `now` and `newest`, the file of the newest seal that the
/// writer keeps.
///
/// # Errors
///
/// A measure that failed.
pub fn admits_alone(
    room: &MonthRoom,
    tree: &Tree,
    now: i64,
    newest: Option<(i32, u8)>,
    holds: u64,
    per: u64,
) -> Result<bool, MonthError> {
    let step3 = month_of(now);
    let mut protected: BTreeSet<(i32, u8)> = newest.into_iter().collect();
    protected.insert(step3);
    admits(room, tree, &protected, step3, holds, per)
}

fn admits(
    room: &MonthRoom,
    tree: &Tree,
    protected: &BTreeSet<(i32, u8)>,
    step3: (i32, u8),
    holds: u64,
    per: u64,
) -> Result<bool, MonthError> {
    let (taken, star) = admission_terms(room, tree, protected, step3, holds.saturating_mul(per))?;
    Ok(room.admits(taken, holds, per, star))
}

/// P and R* of an admission whose holds keep `grow` octets: what the protected files take, and
/// their reserve with the file of the step-3 seal `step3` grown by `grow`.
fn admission_terms(
    room: &MonthRoom,
    tree: &Tree,
    protected: &BTreeSet<(i32, u8)>,
    step3: (i32, u8),
    grow: u64,
) -> Result<(u64, u64), MonthError> {
    let measure = room.measure(tree)?;
    let taken = taken_of(&measure, protected);
    let star = room.protected_reserve(&measure.files, protected, Some(step3), grow);
    Ok((taken, star))
}

/// The least half at which [`admits_alone`] admits now: `P + holds * per + R*`.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) fn admission_need(
    room: &MonthRoom,
    tree: &Tree,
    now: i64,
    newest: Option<(i32, u8)>,
    holds: u64,
    per: u64,
) -> u64 {
    let step3 = month_of(now);
    let mut protected: BTreeSet<(i32, u8)> = newest.into_iter().collect();
    protected.insert(step3);
    let grow = holds * per;
    let (taken, star) = admission_terms(room, tree, &protected, step3, grow).unwrap();
    taken + grow + star
}
