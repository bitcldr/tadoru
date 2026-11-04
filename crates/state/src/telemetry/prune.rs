//! One pass of the prune of the query log: the hourly counts, then the rows, all from one reading
//! of its limits (`03-config-store-and-api/11-query-log.md`, `10-web-console/07-hourly-stats.md`).
//!
//! One reading, so a change of the configuration in the middle of a pass never gives it an old
//! bound for one step and a new one for the next. The pass that read the old bounds ends with
//! them, and the next pass reads the new ones.

use std::path::Path;
use std::time::Instant;

use rusqlite::Connection;

use super::{Limits, PRUNE_EVERY, checkpoint_without_waiting, prune, prune_buckets};

/// What a pass left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Pruned {
    /// Every bound holds.
    Under,
    /// Still over a bound, and the pass stopped at the most it removes at once. The next pass
    /// follows at once.
    Over,
    /// Still over the size, with no row and no gap record left to remove. What is left is the
    /// hourly counts, their lists and the write-ahead log, so another pass at once removes
    /// nothing more.
    Spent,
    /// Still over the size, and a delete failed. The next pass tries at its minute, rather than at
    /// once on every turn of the writer.
    Failed,
}

/// Prune with the bounds that the running generation gave, read once.
///
/// `None` where no generation has given bounds yet. Nothing is deleted then: the bounds that the
/// store opened with stand in for the configuration, and a larger configured bound keeps what they
/// would delete (plan pass RET-P-002).
pub(super) fn pass(connection: &Connection, limits: &Limits, path: &Path) -> Option<Pruned> {
    let retention = limits.for_a_pass()?;
    #[cfg(test)]
    in_a_pass::run();
    match prune_buckets(connection) {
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
    Some(prune(connection, retention, path))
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
}

impl Pruning {
    pub(super) fn new() -> Self {
        Self {
            last: Instant::now(),
            over: false,
            spent: false,
        }
    }

    /// Whether a pass is due: once a minute, and at once while the last one stopped with more to
    /// remove. A store that is spent waits the minute, rather than running a pass that removes
    /// nothing on every turn of the writer (plan pass RET-P-001).
    pub(super) fn due(&self) -> bool {
        self.over || self.last.elapsed() >= PRUNE_EVERY
    }

    pub(super) fn run(&mut self, connection: &Connection, limits: &Limits, path: &Path) {
        let pruned = pass(connection, limits, path);
        self.over = pruned == Some(Pruned::Over);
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
