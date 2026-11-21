//! One pass of the prune of the query log: the hourly counts, the share of their lists, then the
//! rows, all from one reading of its limits (`03-config-store-and-api/11-query-log.md`,
//! `10-web-console/07-hourly-stats.md`).
//!
//! One reading, so a change of the configuration in the middle of a pass never gives it an old
//! bound for one step and a new one for the next. The pass that read the old bounds ends with
//! them, and the next pass reads the new ones.
//!
//! The lists go before the rows. The rows give way by size only after a measure has found the
//! lists within their share, so a row never goes to make room for lists past it (ADR-320). The
//! one exception is a measure or a cut that failed: the rows then give way by size, because the
//! size protects the machine, and the lists are tried again a minute later.

use std::path::Path;
use std::time::Instant;

use rusqlite::Connection;

#[cfg(test)]
use super::Limits;
use super::recount::Recount;
use super::room::{self, Checkpointed};
use super::share::{self, Lists};
use super::upkeep::{self, Deadline, NoWait};
use super::{
    PRUNE_EVERY, Retention, checkpoint_without_waiting, prune_buckets, prune_within, wal_bytes,
};

/// The target of the events here. It is fixed, so that a move of the module keeps the target that
/// `manual/observability.md` names.
const TARGET: &str = "state::telemetry::prune";

/// The write-ahead log that the snapshot of a fold holds (ADR-325, decision 141): its smallest
/// size in the pass, and how much of its growth from there the prune by size does not count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct HeldLog {
    pub(super) wal_low: u64,
    pub(super) allowance: u64,
}

/// What a pass left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Pruned {
    /// Every bound holds.
    Under,
    /// Still over a bound, and the pass stopped at the most it removes at once. The next pass
    /// follows at once.
    Over,
    /// The lists were cut, and no measure has found them within their share since, so the rows
    /// waited to give way by size. The next pass follows at once and measures them.
    Lists,
    /// The count of the pages of the lists was not known, and a measure on a snapshot of its own
    /// runs, so the rows waited to give way by size. The next pass comes at its minute, or when
    /// the measure ends (ADR-323).
    Counting,
    /// Still over the size, with no row and no gap record left to remove. What is left is the
    /// hourly counts, their lists and the write-ahead log, so another pass at once removes
    /// nothing more.
    Spent,
    /// Still over the size, and a delete failed. The next pass tries at its minute, rather than at
    /// once on every turn of the writer.
    Failed,
}

/// What a prune of the rows did: what it left, whether it ran a `VACUUM`, and the data that it
/// counted at its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Swept {
    pub(super) pruned: Pruned,
    pub(super) vacuumed: bool,
    pub(super) data: u64,
    /// The budget, the cap or the room ended the prune by age with old rows or gap records left.
    pub(super) age_left: bool,
    pub(super) removed: upkeep::Removed,
}

/// The upkeep of one pass, which the prune of the rows and the give-back share (ADR-364): its
/// budget, the data that the last pass ended with where it ended over its size, and the give-back
/// that goes on across passes.
#[derive(Debug)]
pub(super) struct Upkeep<'a> {
    pub(super) deadline: &'a Deadline,
    pub(super) catch_up: Option<u64>,
    pub(super) give_backs: &'a mut GiveBacks,
}

/// A give-back of free pages across passes of the writer: the pages that it gave back so far, and
/// when it may try again after a reader held the log or a checkpoint failed (review LS-P-005).
#[derive(Debug, Default)]
pub(super) struct GiveBacks {
    freed: Option<u64>,
    retry_at: Option<Instant>,
}

impl GiveBacks {
    /// The give-back that the open began, which gave `freed` pages back before its budget paused
    /// it.
    pub(super) fn paused_at(freed: Option<u64>) -> Self {
        Self {
            freed,
            retry_at: None,
        }
    }

    /// The pages that the give-back that goes on gave back so far, if one goes on.
    pub(super) const fn freed(&self) -> Option<u64> {
        self.freed
    }

    /// Whether a give-back may try now: no retry waits, or its time has come.
    pub(super) fn may_try(&self, now: Instant) -> bool {
        self.retry_at.is_none_or(|at| now >= at)
    }

    /// Whether a give-back goes on at the next pass, with no retry to wait for.
    pub(super) const fn owed(&self) -> bool {
        self.freed.is_some() && self.retry_at.is_none()
    }

    /// After a give-back that has given `freed` pages back in all ended as `gave`, at `now`.
    pub(super) fn after(&mut self, gave: room::GaveBack, freed: u64, now: Instant) {
        use room::GaveBack;
        match gave {
            GaveBack::Paused { .. } => {
                self.freed = Some(freed);
                self.retry_at = None;
            }
            GaveBack::Held { .. } | GaveBack::Unfolded { .. } | GaveBack::Failed { .. } => {
                self.freed = Some(freed);
                self.retry_at = Some(now + PRUNE_EVERY);
            }
            GaveBack::NotNeeded
            | GaveBack::Skipped
            | GaveBack::Done { .. }
            | GaveBack::Stopped { .. } => *self = Self::default(),
        }
    }
}

/// What the prune knows of the lists of the hours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Known {
    /// Not measured since they changed, since a cut, or since a measure or a cut failed. The next
    /// pass that needs the room measures them.
    Unmeasured,
    /// Measured within the share of a pass, which was this many bytes, and not changed since. A
    /// pass with another share measures them again: a reload of a smaller `retention_mib` leaves
    /// lists that the old share held (review R-RET-001).
    Within { share: u64 },
}

/// What a pass did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Passed {
    pub(super) pruned: Pruned,
    pub(super) lists: Known,
    /// The measure or the cut of the lists failed, so the next try waits its minute.
    pub(super) lists_failed: bool,
    /// The size bound that the pass read.
    pub(super) max_bytes: u64,
    /// The data that the prune of the rows counted at its end.
    pub(super) data: u64,
    /// Old rows or gap records are left for the prune by age.
    pub(super) age_left: bool,
    /// The rows that the prune removed by age and by size.
    pub(super) removed: upkeep::Removed,
}

/// Prune with the bounds that the running generation gave, read once.
///
/// `None` where no generation has given bounds yet. Nothing is deleted then: the bounds that the
/// store opened with stand in for the configuration, and a larger configured bound keeps what they
/// would delete (plan pass RET-P-002).
///
/// `lists` is what the last pass knew of the lists. They are measured before the rows give way
/// by size, whatever the room: a shortcut that skipped the measure while the data looked roomy
/// let the rows give way once the prune by age had grown the write-ahead log (review R-RET2-002,
/// the maintainer's decision 124). `may_try_lists` is false while a failed measure or cut waits
/// its minute. Then the rows give way by size without a measure, as after a failure. `recount`
/// measures the lists where their count is not known. `held` is the log that a fold holds.
/// `upkeep` is the budget of the pass and what it carries from the last (`prune_within`, ADR-364).
#[allow(clippy::too_many_arguments)]
pub(super) fn pass(
    connection: &Connection,
    bounds: Option<Retention>,
    path: &Path,
    lists: Known,
    may_try_lists: bool,
    recount: &mut Recount,
    held: Option<HeldLog>,
    upkeep: &mut Upkeep<'_>,
) -> Option<Passed> {
    let retention = bounds?;
    #[cfg(test)]
    in_a_pass::run();
    match prune_buckets(connection, retention, path) {
        Ok(0) => {}
        // The write-ahead log of the delete folded in before the size is read. It counts against
        // the size, and a large prune of the buckets left in it made recent rows give way to a
        // log that a checkpoint empties (review R-RET-004). One that does not wait: a reader that
        // pins the log held the only writer of the query log for the busy wait of five seconds,
        // and rows waited in the queue meanwhile (review R-RET2-003). A log that a reader holds
        // counts as it is, as in the prune of the rows.
        Ok(_) => checkpoint_without_waiting(connection, path),
        Err(error) => tracing::warn!(target: TARGET, %error, "could not prune the hourly buckets"),
    }

    let share = retention.share();
    let mut lists_failed = false;
    let mut counting = false;
    let (mut lists, rows_may_go) = if lists == (Known::Within { share }) || !may_try_lists {
        (lists, true)
    } else if !super::admit::steps::may_run(connection, path) {
        // In memory, a cut of the lists with no room for its step waits for the next turn, and
        // the rows wait with it, as for a measure (review SR-A-003).
        (Known::Unmeasured, false)
    } else {
        match share::hold_lists(connection, retention, path, recount) {
            Ok(Lists::Within) => (Known::Within { share }, true),
            Ok(Lists::Cut) => (Known::Unmeasured, false),
            // In memory no row of the oldest hour has room for its cut now: the rows give way by
            // size, which gives the room back that the cut needs (review SR-K-002).
            Ok(Lists::Refused) => (Known::Unmeasured, true),
            // Not yet measured, and not failed: the rows wait, as for any measure (ADR-323).
            Ok(Lists::Counting) => {
                counting = true;
                (Known::Unmeasured, false)
            }
            // Measured again at its own deadline, the next minute, and not with the catch-up of
            // the rows: an `Over` of the rows ran the failed step again at once, on every turn of
            // the writer (reviews R-RET-003 and R-RET2-001). The rows still give way by size,
            // because the size protects the machine.
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "could not hold the lists of the hours to their share");
                lists_failed = true;
                (Known::Unmeasured, true)
            }
        }
    };

    // By age the rows go as ever. By size they wait for the next measure where they may not go,
    // and go a little sooner where a publication of the fold waits for room (Zeus decision 690).
    let swept = prune_within(
        connection,
        if rows_may_go {
            Retention {
                max_bytes: super::admit::writer::data_aim()
                    .map_or(retention.max_bytes, |aim| aim.min(retention.max_bytes)),
                ..retention
            }
        } else {
            Retention {
                max_bytes: u64::MAX,
                ..retention
            }
        },
        path,
        held,
        upkeep,
    );
    if swept.vacuumed {
        // A measure that runs can hold the pages before the `VACUUM`, and the forget after it can
        // have failed: give the measure up, and measure again (review R-LM2-001).
        recount.give_up();
        lists = Known::Unmeasured;
    }
    let pruned = if rows_may_go {
        swept.pruned
    } else if counting {
        Pruned::Counting
    } else {
        Pruned::Lists
    };
    Some(Passed {
        pruned,
        lists,
        lists_failed,
        max_bytes: retention.max_bytes,
        data: swept.data,
        age_left: swept.age_left,
        removed: swept.removed,
    })
}

/// When the writer prunes, and what it said about a store that cannot get under its size.
#[derive(Debug)]
pub(super) struct Pruning {
    last: Instant,
    /// The last pass stopped with more to remove.
    over: bool,
    /// The last pass found nothing left to remove while still over. It is said once, when it
    /// starts, and not once a minute.
    spent: bool,
    /// What the last pass knew of the lists.
    lists: Known,
    /// Where the measure or the cut of the lists failed, the moment from which a pass tries again.
    lists_retry: Option<Instant>,
    /// The measure of the lists where their count is not known.
    recount: Recount,
    /// What the log last said about a write-ahead log that stays large.
    wal: WalSaid,
    /// The data that the last pass over its size ended with, so the next pass never ends with more
    /// (ADR-364 point 4). It stays through a pass that fails or waits for the lists, and goes when
    /// the data is under its size or nothing is left to remove (review LS-A-004).
    catch_up: Option<u64>,
    /// The last pass left old rows or gap records for the prune by age, so the next follows at once
    /// (review LS-A-001).
    age_left: bool,
    /// The give-back of free pages that goes on across passes.
    give_backs: GiveBacks,
    /// What the last pass removed, for the line of a slow turn.
    removed: upkeep::Removed,
}

impl Pruning {
    pub(super) fn new() -> Self {
        Self {
            last: Instant::now(),
            over: false,
            spent: false,
            lists: Known::Unmeasured,
            lists_retry: None,
            recount: Recount::new(),
            wal: WalSaid::default(),
            catch_up: None,
            age_left: false,
            give_backs: GiveBacks::default(),
            removed: upkeep::Removed::default(),
        }
    }

    /// What the last pass removed by age and by size.
    pub(super) const fn removed(&self) -> upkeep::Removed {
        self.removed
    }

    /// This pruning, with the give-back that the budget of the open paused, if it did.
    pub(super) fn giving_back(mut self, freed: Option<u64>) -> Self {
        self.give_backs = GiveBacks::paused_at(freed);
        self
    }

    /// This pruning, with its recount reading `file`, the store with its held directory.
    pub(super) fn holding(mut self, file: super::mount::StoreFile) -> Self {
        self.recount = self.recount.holding(file);
        self
    }

    /// [`Self::new`], with `recount` in place of the one it makes, so a test can hold its thread.
    #[cfg(test)]
    pub(super) fn with_recount(recount: Recount) -> Self {
        Self {
            recount,
            ..Self::new()
        }
    }

    /// A fold or a redaction changed the lists, so the next pass that needs the room measures
    /// them. It does not make a pass due: the lists grow at a fold, every five minutes, and the
    /// pass of the next minute is soon enough.
    pub(super) fn lists_changed(&mut self) {
        self.lists = Known::Unmeasured;
    }

    /// Whether the store is over its size with nothing left to remove, as the log last said.
    #[cfg(test)]
    pub(super) fn is_spent(&self) -> bool {
        self.spent
    }

    /// The minute that a failed step of the lists waits, as if it had gone by.
    #[cfg(test)]
    pub(super) fn end_the_wait_of_the_lists(&mut self) {
        if self.lists_retry.is_some() {
            self.lists_retry = Some(Instant::now());
        }
    }

    /// Whether a pass is due: once a minute, and at once while the last one stopped with more to
    /// remove. A store that is spent waits the minute, rather than running a pass that removes
    /// nothing on every turn of the writer (plan pass RET-P-001).
    ///
    /// And when the minute of a failed step of the lists has gone by. The catch-up of the rows
    /// sets back the minute of the passes, so without this the retry waited for a pass up to a
    /// minute past its own deadline (review R-RET3-002).
    ///
    /// And when a measure of the lists on its own snapshot ended, so the rows that waited for it
    /// give way without a minute more (ADR-323). Not while a failed step of the lists waits its
    /// minute: the pass would not take the answer, and would run on every turn of the writer
    /// (review A-LM-003).
    pub(super) fn due(&self) -> bool {
        let may_try_lists = self.lists_retry.is_none_or(|retry| Instant::now() >= retry);
        self.over
            || self.age_left
            || self.give_backs.owed()
            || (self.recount.ended() && may_try_lists)
            || self.last.elapsed() >= PRUNE_EVERY
            || self
                .lists_retry
                .is_some_and(|retry| Instant::now() >= retry)
    }

    #[cfg(test)]
    pub(super) fn run(&mut self, connection: &Connection, limits: &Limits, path: &Path) {
        self.run_beside(connection, limits, path, None);
    }

    /// [`Self::run`] beside the log that the snapshot of a fold holds, for a test that prunes by
    /// hand.
    #[cfg(test)]
    pub(super) fn run_beside(
        &mut self,
        connection: &Connection,
        limits: &Limits,
        path: &Path,
        held: Option<HeldLog>,
    ) {
        self.run_with(connection, limits.for_a_pass(), path, held);
    }

    /// [`Self::run_beside`] with the bounds of the pass that the writer read once, for its check
    /// of the counts and for this prune (review QP-P-002). `None` while no generation gave any.
    pub(super) fn run_with(
        &mut self,
        connection: &Connection,
        bounds: Option<Retention>,
        path: &Path,
        held: Option<HeldLog>,
    ) {
        let may_try_lists = self.lists_retry.is_none_or(|retry| Instant::now() >= retry);
        // The upkeep waits for no lock of another writer, and has its budget (ADR-364).
        let _no_wait = NoWait::on(connection);
        let deadline = Deadline::after(upkeep::UPKEEP_BUDGET, path);
        let passed = pass(
            connection,
            bounds,
            path,
            self.lists,
            may_try_lists,
            &mut self.recount,
            held,
            &mut Upkeep {
                deadline: &deadline,
                catch_up: self.catch_up,
                give_backs: &mut self.give_backs,
            },
        );
        if let Some(passed) = passed {
            self.catch_up = match passed.pruned {
                Pruned::Over => Some(
                    self.catch_up
                        .map_or(passed.data, |kept| kept.min(passed.data)),
                ),
                Pruned::Under | Pruned::Spent => None,
                Pruned::Failed | Pruned::Lists | Pruned::Counting => self.catch_up,
            };
        }
        self.age_left = passed.is_some_and(|passed| passed.age_left);
        self.removed = passed.map(|passed| passed.removed).unwrap_or_default();
        let pruned = passed.map(|passed| passed.pruned);
        // On the disk the prune does not count the log (ADR-364), so its size is said here. In
        // memory the room of the mount says it.
        if let Some(passed) = passed
            && !super::admit::steps::in_memory()
        {
            let server_holds = held.is_some() || self.recount.holds_the_log();
            self.wal
                .look(connection, path, passed.max_bytes, server_holds);
        }
        if let Some(passed) = passed {
            self.lists = passed.lists;
            if passed.lists_failed {
                self.lists_retry = Some(Instant::now() + PRUNE_EVERY);
            } else if may_try_lists {
                self.lists_retry = None;
            }
        }
        self.over = matches!(pruned, Some(Pruned::Over | Pruned::Lists));
        match pruned {
            Some(Pruned::Spent) if !self.spent => {
                self.spent = true;
                tracing::warn!(target: TARGET,
                    "the query log is over its size limit and has no row left to remove, so its \
                     hourly counts and their lists take the room"
                );
            }
            Some(Pruned::Under | Pruned::Over) if self.spent => {
                self.spent = false;
                tracing::info!(target: TARGET, "the query log has room for its rows again");
            }
            _ => {}
        }
        self.last = Instant::now();
    }
}

/// What the log said about a write-ahead log that stays large: the size and the cause of its last
/// warning.
///
/// A connection can hold the log for hours, and while it does the log grows with every write, with
/// no bound (decision 733). No row goes for it. The log says so once the log passes the larger of
/// an eighth of the size bound and the allowance of a fold, and again each time it doubles or its
/// cause changes. The cause is what a checkpoint finds: another connection holds it, or the
/// checkpoint failed (ADR-364). Nothing is said while a fold or a recount of the lists of the
/// server holds the log: a fold has its allowance and its cancel (ADR-325), a recount ends with its
/// read, and neither is another program (reviews LS-A-006 and LS-Y-001).
#[derive(Debug, Default)]
pub(super) struct WalSaid {
    warned: Option<(u64, WalCause)>,
}

/// Why a write-ahead log stays large.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WalCause {
    /// A checkpoint found another connection that holds the log.
    Held,
    /// The checkpoint failed.
    Unfolded,
}

impl WalSaid {
    /// Look at the log at the end of a prune pass whose size bound is `max_bytes`. `server_holds`
    /// says that a fold or a recount of the server holds the log now.
    pub(super) fn look(
        &mut self,
        connection: &Connection,
        path: &Path,
        max_bytes: u64,
        server_holds: bool,
    ) {
        if server_holds {
            return;
        }
        let large = (max_bytes / 8).max(super::folding::GROWTH_FLOOR.max(max_bytes / 16));
        if wal_bytes(path) <= large {
            self.back_under(wal_bytes(path));
            return;
        }
        let (wal_bytes, cause) = match room::checkpoint_now(connection, path) {
            Checkpointed::Truncated => {
                self.back_under(0);
                return;
            }
            Checkpointed::Held { wal_bytes } => (wal_bytes, WalCause::Held),
            Checkpointed::Failed { wal_bytes } => (wal_bytes, WalCause::Unfolded),
        };
        if self
            .warned
            .is_some_and(|(warned, said)| said == cause && wal_bytes < warned.saturating_mul(2))
        {
            return;
        }
        match cause {
            WalCause::Held => tracing::warn!(target: TARGET,
                wal_bytes,
                "another connection holds the query log's write-ahead log, so its space stays \
                 until it lets go"
            ),
            WalCause::Unfolded => tracing::warn!(target: TARGET,
                wal_bytes,
                "could not fold the query log's write-ahead log into its file, so its space stays"
            ),
        }
        self.warned = Some((wal_bytes, cause));
    }

    fn back_under(&mut self, wal_bytes: u64) {
        if self.warned.take().is_some() {
            tracing::info!(target: TARGET,
                wal_bytes,
                "the query log's write-ahead log is back to a size that needs no warning"
            );
        }
    }
}

/// A hook of the tests between the read of the limits, which the caller of [`pass`] made, and its
/// first step, so a test can change the limits there and show that the pass keeps the ones read.
#[cfg(test)]
pub(super) mod in_a_pass {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn Fn()>>> = RefCell::new(None);
    }

    /// Run `hook` at the point, on this thread, until [`clear`].
    pub(crate) fn set(hook: impl Fn() + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn clear() {
        HOOK.with(|slot| *slot.borrow_mut() = None);
    }

    pub(super) fn run() {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow().as_ref() {
                hook();
            }
        });
    }
}
