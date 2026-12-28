//! The end of the time that the audit keeps an entry: an old act goes, and an old change of the
//! configuration loses who made it, from where, why and which values it changed. An old override of the
//! signing of a zone loses who asked for it and from where.
//!
//! The row of such a change stays, with its number, its state and its record. The recovery of a start,
//! the signing of a zone and the answer to a repeat read rows of any age, so to delete one is not safe.

use std::time::Instant;

use rusqlite::{OptionalExtension, Transaction, params};
use tadoru_core::{Acting, Revision, UnixSeconds};

use super::write::Length;
use super::{ActAction, ControlStore, Facts};
use crate::error::StoreError;

#[cfg(test)]
mod tests;

/// Migration 30 of the ledger. The index holds the rows that can still lose their words, by the time
/// that they ended, and its condition is the one of [`CANDIDATES`]. A change of records has a rule of
/// its own.
pub(super) const MIGRATION_30: &str = "
    ALTER TABLE commands ADD COLUMN cleared_at INTEGER;
    CREATE INDEX commands_words ON commands (COALESCE(finished_at, received_at), id)
      WHERE cleared_at IS NULL
        AND state IN ('activated', 'failed')
        AND (revision IS NOT NULL OR origin = 'api')
        AND id NOT GLOB 'records:*';
    -- The pages of the audit and of the history, and the newest refusal, pass over no cleared row.
    CREATE INDEX commands_words_by_row ON commands (cleared_at) WHERE cleared_at IS NULL;
    CREATE INDEX commands_words_by_revision ON commands (revision)
      WHERE cleared_at IS NULL AND revision IS NOT NULL;
    DROP INDEX commands_refused_changes;
    CREATE INDEX commands_refused_changes ON commands (state, received_at, revision)
      WHERE revision IS NOT NULL AND cleared_at IS NULL;
    CREATE INDEX acts_by_action ON acts (action, seq);
    -- One row: when a clean-up last looked at the clock, and how many seconds the server ran since with
    -- no jump of it.
    CREATE TABLE audit_clock (
        one     INTEGER PRIMARY KEY CHECK (one = 1),
        seen_at INTEGER NOT NULL,
        waited  INTEGER NOT NULL CHECK (waited >= 0)
    ) STRICT;
";

/// The commands that ended before `?1`, the oldest first, at most `?2`.
const CANDIDATES: &str = "
    SELECT id, revision FROM commands INDEXED BY commands_words
     WHERE cleared_at IS NULL
       AND state IN ('activated', 'failed')
       AND (revision IS NOT NULL OR origin = 'api')
       AND id NOT GLOB 'records:*'
       AND COALESCE(finished_at, received_at) < ?1
     ORDER BY COALESCE(finished_at, received_at), id
     LIMIT ?2";

/// What the row of a refused change says in place of its reason once it is cleared. A repeat of the
/// change answers with it.
pub const REASON_GONE: &str = "it was refused, and the server no longer keeps the reason, because the change is older than the \
     days that the audit keeps";

/// What stands in the column of the actor of an override once the row is cleared. The table takes no empty
/// text there.
pub(super) const NOBODY: &str = "-";

/// The most commands that one batch clears, and the most overrides. A cleared row leaves an index and its values go, and the
/// batch holds the lock of the applier.
pub const CLEAR_BATCH: usize = 100;

/// The most rows of the acts that one batch deletes.
pub const ACTS_BATCH: usize = 1_000;

/// The most acts of one kind that stay, whatever their age. So a flood of one kind, such as flushes of
/// the cache, takes no row of another.
pub const ACTS_OF_A_KIND: usize = 20_000;

/// How long the server runs with a steady clock before a clean-up takes anything: after the upgrade,
/// and after each jump of the clock.
pub const STEADY_SECONDS: i64 = 86_400;

/// How far the wall clock and the monotonic clock of a process can come apart before that is a jump.
const DRIFT_SECONDS: i64 = 3_600;

/// How long a server can be off before its next start counts as a jump of the clock.
const OFF_SECONDS: i64 = 2 * 86_400;

/// The clock of the clean-ups of one process. It trusts the wall clock only after the server ran a day
/// with no jump of it, because a wrong clock would make each entry old at once.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuditClock {
    base: Option<Base>,
}

/// The wall time and the instant that the clock compares with, and what the server had waited then.
#[derive(Debug, Clone, Copy)]
struct Base {
    wall: i64,
    at: Instant,
    waited: i64,
}

impl AuditClock {
    /// The seconds that the server ran with a steady clock, at the wall time `now` and the instant `at`.
    /// `stored` is what the ledger holds, which the first look of a process goes on from.
    fn waited(&mut self, stored: Option<(i64, i64)>, now: i64, at: Instant) -> i64 {
        let Some(base) = self.base else {
            let steady = stored.filter(|(seen, _)| {
                now >= seen.saturating_sub(DRIFT_SECONDS) && now <= seen.saturating_add(OFF_SECONDS)
            });
            let waited = steady.map_or(0, |(_, waited)| waited);
            self.base = Some(Base {
                wall: now,
                at,
                waited,
            });
            return waited;
        };
        let ran = at.saturating_duration_since(base.at).as_secs();
        let ran = i64::try_from(ran).unwrap_or(i64::MAX);
        let expected = base.wall.saturating_add(ran);
        if now.abs_diff(expected) > DRIFT_SECONDS.unsigned_abs() {
            self.base = Some(Base {
                wall: now,
                at,
                waited: 0,
            });
            return 0;
        }
        base.waited.saturating_add(ran)
    }
}

/// What one batch did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Cleaned {
    /// The changes that lost their words, and the overrides of a signing that lost who asked.
    pub cleared: usize,
    /// The acts that went.
    pub acts: usize,
    /// Whether more rows can wait.
    pub more: bool,
    /// Whether the clock was steady for long enough. `false` means that nothing went.
    pub steady: bool,
}

impl ControlStore {
    /// Whether the clock is steady for long enough. A batch of another store asks it, because the clock
    /// can jump after the last batch of the ledger. `false` where no batch of the ledger looked yet. A
    /// jump goes to the ledger at once, so a restart does not forget it. The next batch of the ledger
    /// saves the time that the server ran, so a look with no jump writes nothing.
    pub fn is_steady(
        &self,
        clock: &mut AuditClock,
        (now, at): (UnixSeconds, Instant),
    ) -> Result<bool, StoreError> {
        if clock.base.is_none() {
            return Ok(false);
        }
        let mut next = *clock;
        let waited = next.waited(None, now.value(), at);
        // Only a jump begins the day again at zero.
        if waited > 0 {
            return Ok(waited >= STEADY_SECONDS);
        }
        self.queued(Length::Short, |transaction| {
            save_clock(transaction, now.value(), waited)
        })?;
        *clock = next;
        Ok(false)
    }

    /// One batch of the clean-up at the time `now`, with `days` of the running configuration and the
    /// generations `kept` on the disk. A kept one keeps its words, so the list of what a person can go
    /// back to says who made each. The row that says what went is in the same transaction.
    pub fn clean_audit(
        &self,
        clock: &mut AuditClock,
        (now, at): (UnixSeconds, Instant),
        days: u32,
        kept: &[Revision],
    ) -> Result<Cleaned, StoreError> {
        let mut next = *clock;
        let done = self.queued(Length::Long, |transaction| {
            let stored = stored_clock(transaction)?;
            let waited = next.waited(stored, now.value(), at);
            save_clock(transaction, now.value(), waited)?;
            if waited < STEADY_SECONDS {
                return Ok(Cleaned::default());
            }
            let before = now
                .value()
                .saturating_sub(i64::from(days).saturating_mul(86_400));
            let (changes, more_commands) = clear_commands(transaction, now, before, kept)?;
            let overrides = clear_overrides(transaction, before)?;
            let cleared = changes + overrides;
            let (old, old_receipts) = old_acts(transaction, before)?;
            let (extra, extra_receipts) = extra_acts(transaction, ACTS_BATCH.saturating_sub(old))?;
            let receipts = old_receipts + extra_receipts;
            let acts = old + extra;
            // The end of a row that says what went is no news, so it makes no row of its own.
            if cleared + acts > receipts {
                let detail = format!(
                    "older than {days} days: {changes} changes lost their words and {old} acts went; \
                     past {ACTS_OF_A_KIND} of a kind: {extra} acts went; {overrides} overrides of a \
                     signing lost who asked"
                );
                receipt(transaction, now, &detail)?;
            }
            Ok(Cleaned {
                cleared,
                acts,
                more: more_commands || overrides == CLEAR_BATCH || acts >= ACTS_BATCH,
                steady: true,
            })
        })?;
        // After the commit, so a batch that rolled back moves nothing.
        *clock = next;
        Ok(done)
    }
}

fn stored_clock(transaction: &Transaction<'_>) -> Result<Option<(i64, i64)>, StoreError> {
    transaction
        .query_row("SELECT seen_at, waited FROM audit_clock", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()
        .map_err(|error| StoreError::failed("reading the clock of the audit", &error))
}

fn save_clock(transaction: &Transaction<'_>, now: i64, waited: i64) -> Result<(), StoreError> {
    transaction
        .execute(
            "INSERT INTO audit_clock (one, seen_at, waited) VALUES (1, ?1, ?2)
             ON CONFLICT (one) DO UPDATE SET seen_at = ?1, waited = ?2",
            params![now, waited],
        )
        .map(drop)
        .map_err(|error| StoreError::failed("writing the clock of the audit", &error))
}

/// Take the words of the changes that ended before `before`, and say whether more can wait.
fn clear_commands(
    transaction: &Transaction<'_>,
    now: UnixSeconds,
    before: i64,
    kept: &[Revision],
) -> Result<(usize, bool), StoreError> {
    let failed = |error| StoreError::failed("clearing the old changes", &error);
    // The kept ones stay in the index and come first in time, so the read passes over all of them.
    let most = i64::try_from(CLEAR_BATCH + kept.len()).unwrap_or(i64::MAX);
    let mut statement = transaction.prepare(CANDIDATES).map_err(failed)?;
    let found = statement
        .query_map(params![before, most], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?))
        })
        .map_err(failed)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(failed)?;
    let stays = |revision: Option<i64>| {
        revision
            .and_then(|revision| u64::try_from(revision).ok())
            .is_some_and(|revision| kept.contains(&Revision::new(revision)))
    };
    let mut cleared = 0;
    for (id, revision) in found {
        if stays(revision) {
            continue;
        }
        if cleared == CLEAR_BATCH {
            return Ok((cleared, true));
        }
        clear(transaction, &id, now)?;
        cleared += 1;
    }
    Ok((cleared, cleared == CLEAR_BATCH))
}

/// Take the words of command `id`.
///
/// The columns of the person go for each origin. `actor` and `problem` go only for a person or an edit of
/// the files: another origin holds a zone in `actor`, and the pace of a catalog reads `problem`. The
/// `summary` goes where they made a revision, because the repeat of a freeze or of a checkpoint reads a
/// serial or a revision in it. An empty `actor` still reads as the origin `api`.
fn clear(transaction: &Transaction<'_>, id: &str, now: UnixSeconds) -> Result<(), StoreError> {
    let failed = |error| StoreError::failed("clearing an old change", &error);
    transaction
        .execute(
            "UPDATE commands SET
               actor = CASE WHEN origin = 'api' THEN '' ELSE actor END,
               summary = CASE WHEN revision IS NOT NULL AND origin IN ('api', 'filesystem')
                              THEN '' ELSE summary END,
               problem = CASE WHEN origin NOT IN ('api', 'filesystem') THEN problem
                              WHEN state = 'failed' THEN ?3 END,
               actor_id = NULL, actor_name = NULL, how = NULL, credential = NULL, client = NULL,
               cleared_at = ?2
             WHERE id = ?1",
            params![id, now.value(), REASON_GONE],
        )
        .map_err(failed)?;
    transaction
        .execute("DELETE FROM command_values WHERE command = ?1", params![id])
        .map_err(failed)?;
    // The copy of the name beside the statement of a freeze. The schema refuses an empty one.
    transaction
        .execute(
            "UPDATE freeze_statements SET actor = '-' WHERE command = ?1",
            params![id],
        )
        .map(drop)
        .map_err(failed)
}

/// Take who asked out of the overrides of a signing that ended before `before`, and say how many there
/// were. The rest of the row stays: it says what a person decided about the signing, and a start, a
/// `resume` and a restore read rows of any age by their id, their apex and their way. A row with no end
/// has no `settled_at`, so it keeps all.
fn clear_overrides(transaction: &Transaction<'_>, before: i64) -> Result<usize, StoreError> {
    let most = i64::try_from(CLEAR_BATCH).unwrap_or(i64::MAX);
    transaction
        .execute(
            "UPDATE signing_overrides SET
               actor = ?3, actor_id = NULL, actor_name = NULL, how = NULL, credential = NULL,
               client = NULL
             WHERE rowid IN
               (SELECT rowid FROM signing_overrides
                 WHERE settled_at < ?1 AND actor <> ?3
                 ORDER BY settled_at, rowid LIMIT ?2)",
            params![before, most, NOBODY],
        )
        .map_err(|error| StoreError::failed("clearing the old overrides", &error))
}

/// Delete the acts from before `before`, the oldest first: how many went, and how many of them say what
/// an earlier clean-up took. A row at `started` goes too, because no act runs for a month.
fn old_acts(transaction: &Transaction<'_>, before: i64) -> Result<(usize, usize), StoreError> {
    let failed = |error| StoreError::failed("deleting the old acts", &error);
    let most = i64::try_from(ACTS_BATCH).unwrap_or(i64::MAX);
    let mut statement = transaction
        .prepare(
            "DELETE FROM acts WHERE seq IN
               (SELECT seq FROM acts WHERE at < ?1 ORDER BY at, seq LIMIT ?2)
             RETURNING action",
        )
        .map_err(failed)?;
    let went = statement
        .query_map(params![before, most], |row| row.get::<_, String>(0))
        .map_err(failed)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(failed)?;
    let receipts = went
        .iter()
        .filter(|action| *action == ActAction::AuditPruned.label())
        .count();
    Ok((went.len(), receipts))
}

/// Delete at most `most` acts of the kinds that have more than [`ACTS_OF_A_KIND`], the oldest first: how
/// many went, and how many of them say what an earlier clean-up took. A row at `started` stays, because
/// the end of its act can still come.
fn extra_acts(transaction: &Transaction<'_>, most: usize) -> Result<(usize, usize), StoreError> {
    let failed = |error| StoreError::failed("deleting the acts past their bound", &error);
    let keep = i64::try_from(ACTS_OF_A_KIND).unwrap_or(i64::MAX);
    let (mut went, mut receipts) = (0, 0);
    for action in ActAction::ALL {
        let newest_extra: Option<i64> = transaction
            .query_row(
                "SELECT seq FROM acts INDEXED BY acts_by_action WHERE action = ?1
                 ORDER BY seq DESC LIMIT 1 OFFSET ?2",
                params![action.label(), keep],
                |row| row.get(0),
            )
            .optional()
            .map_err(failed)?;
        let Some(newest_extra) = newest_extra else {
            continue;
        };
        let left = i64::try_from(most.saturating_sub(went)).unwrap_or(i64::MAX);
        let of_kind = transaction
            .execute(
                "DELETE FROM acts WHERE seq IN
                   (SELECT seq FROM acts WHERE action = ?1 AND seq <= ?2 AND outcome <> 'started'
                    ORDER BY seq LIMIT ?3)",
                params![action.label(), newest_extra, left],
            )
            .map_err(failed)?;
        went += of_kind;
        if action == ActAction::AuditPruned {
            receipts = of_kind;
        }
    }
    Ok((went, receipts))
}

/// The row that says what a batch took, with its end.
fn receipt(
    transaction: &Transaction<'_>,
    now: UnixSeconds,
    detail: &str,
) -> Result<(), StoreError> {
    let by = Acting::server();
    let facts = Facts::of(&by)?;
    transaction
        .execute(
            "INSERT INTO acts (at, action, detail, outcome, finished_at, actor, actor_name, how)
             VALUES (?1, ?2, ?3, 'done', ?1, ?4, ?5, ?6)",
            params![
                now.value(),
                ActAction::AuditPruned.label(),
                detail,
                facts.id,
                facts.name,
                facts.how
            ],
        )
        .map(drop)
        .map_err(|error| StoreError::failed("recording a clean-up of the audit", &error))
}
