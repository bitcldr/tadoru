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

use super::share::{self, Lists};
use super::{Limits, PRUNE_EVERY, Retention, checkpoint_without_waiting, prune, prune_buckets};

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
    /// Still over the size, with no row and no gap record left to remove. What is left is the
    /// hourly counts, their lists and the write-ahead log, so another pass at once removes
    /// nothing more.
    Spent,
    /// Still over the size, and a delete failed. The next pass tries at its minute, rather than at
    /// once on every turn of the writer.
    Failed,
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
/// its minute. Then the rows give way by size without a measure, as after a failure.
pub(super) fn pass(
    connection: &Connection,
    limits: &Limits,
    path: &Path,
    lists: Known,
    may_try_lists: bool,
) -> Option<Passed> {
    let retention = limits.for_a_pass()?;
    #[cfg(test)]
    in_a_pass::run();
    match prune_buckets(connection, retention) {
        Ok(0) => {}
        // The write-ahead log of the delete folded in before the size is read. It counts against
        // the size, and a large prune of the buckets left in it made recent rows give way to a
        // log that a checkpoint empties (review R-RET-004). One that does not wait: a reader that
        // pins the log held the only writer of the query log for the busy wait of five seconds,
        // and rows waited in the queue meanwhile (review R-RET2-003). A log that a reader holds
        // counts as it is, as in the prune of the rows.
        Ok(_) => checkpoint_without_waiting(connection, path),
        Err(error) => tracing::warn!(%error, "could not prune the hourly buckets"),
    }

    let share = retention.share();
    let mut lists_failed = false;
    let (lists, rows_may_go) = if lists == (Known::Within { share }) || !may_try_lists {
        (lists, true)
    } else {
        match share::hold_lists(connection, retention, path) {
            Ok(Lists::Within) => (Known::Within { share }, true),
            Ok(Lists::Cut) => (Known::Unmeasured, false),
            // Measured again at its own deadline, the next minute, and not with the catch-up of
            // the rows: an `Over` of the rows ran the failed step again at once, on every turn of
            // the writer (reviews R-RET-003 and R-RET2-001). The rows still give way by size,
            // because the size protects the machine.
            Err(error) => {
                tracing::warn!(%error, "could not hold the lists of the hours to their share");
                lists_failed = true;
                (Known::Unmeasured, true)
            }
        }
    };

    let pruned = if rows_may_go {
        prune(connection, retention, path)
    } else {
        // By age the rows go as ever. By size they wait for the next measure.
        prune(
            connection,
            Retention {
                max_bytes: u64::MAX,
                ..retention
            },
            path,
        );
        Pruned::Lists
    };
    Some(Passed {
        pruned,
        lists,
        lists_failed,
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
}

impl Pruning {
    pub(super) fn new() -> Self {
        Self {
            last: Instant::now(),
            over: false,
            spent: false,
            lists: Known::Unmeasured,
            lists_retry: None,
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
    pub(super) fn due(&self) -> bool {
        self.over
            || self.last.elapsed() >= PRUNE_EVERY
            || self
                .lists_retry
                .is_some_and(|retry| Instant::now() >= retry)
    }

    pub(super) fn run(&mut self, connection: &Connection, limits: &Limits, path: &Path) {
        let may_try_lists = self.lists_retry.is_none_or(|retry| Instant::now() >= retry);
        let passed = pass(connection, limits, path, self.lists, may_try_lists);
        let pruned = passed.map(|passed| passed.pruned);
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
                tracing::warn!(
                    "the query log is over its size limit and has no row left to remove, so its \
                     hourly counts and their lists take the room"
                );
            }
            Some(Pruned::Under | Pruned::Over) if self.spent => {
                self.spent = false;
                tracing::info!("the query log has room for its rows again");
            }
            _ => {}
        }
        self.last = Instant::now();
    }
}

/// A hook of the tests between the read of the limits and the first step of [`pass`], so a test
/// can change the limits there and show that the pass keeps the ones it read.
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
