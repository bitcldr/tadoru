//! What a redaction of the query log does to the bytes of the file, past the values.
//!
//! The values go in the redaction's own transaction. [`Redacting`] runs it with
//! `secure_delete = ON`, so the cells that it drops and the pages that it frees are zeroed in that
//! commit, and with `synchronous = FULL`, so a power failure cannot take back a redaction that
//! answered. Every other write of the log runs with `secure_delete = FAST` (`open.rs`, `Freed`).
//!
//! What stays after the commit is the scrub's: the free pages that earlier deletions left with
//! their bytes, and older copies of pages in the main file and in the write-ahead log. [`Scrub`]
//! gives back the free pages in chunks and folds and cuts the write-ahead log, on the writer,
//! between the batches of rows. It is owed after every redaction and at every start, which covers a
//! crash between the commit and the end of the scrub. The unused space inside pages still in use is
//! out of its reach.
//!
//! No page moves unless a checkpoint without a wait has just cut the log, here, in the prune, in
//! the give-back and before the `VACUUM` of a file without auto-vacuum ([`room::held_now`]): a
//! moved page is a frame that a reader keeps in the log, and the size prune counts the log. A read
//! that begins on a log that was just cut does not stop that checkpoint, so one chunk can move; the
//! checkpoint after it is held, and no page moves after that until the read ends.

use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::Connection;

use super::room::{self, Checkpointed};
use super::{StoreError, gate, telemetry};

/// The target of the events here. It is fixed, so that a move of the module keeps the target that
/// `manual/server/observability.md` names.
const TARGET: &str = "state::telemetry::scrub";

/// The pages that one chunk of the scrub gives back: 4 MiB at the page of 4 KiB, the chunk of the
/// prune.
pub(super) const SCRUB_PAGES: u64 = 1024;

/// The chunk of a scrub. The tests take chunks of 16 pages, so a small log spans many.
#[cfg(not(test))]
const CHUNK: u64 = SCRUB_PAGES;
#[cfg(test)]
pub(super) const CHUNK: u64 = 16;

/// How long a scrub that is owed holds back the start of a fold on a snapshot of its own. A read of
/// a route that holds the log keeps the scrub owed, and the fold starts after this all the same.
const HOLDS_THE_FOLD: Duration = Duration::from_secs(60);

/// How long one pass of the writer spends on the scrub at most. A chunk that runs past it ends the
/// pass, so on a slow disk a pass does one chunk, and the rows wait in the queue that long.
const SCRUB_BUDGET: Duration = Duration::from_millis(100);

/// How long a step that failed waits before the next one: a full disk does not spin.
#[cfg(not(test))]
const RETRY_AFTER: Duration = super::PRUNE_EVERY;
#[cfg(test)]
pub(super) const RETRY_AFTER: Duration = Duration::from_millis(300);

/// How a scrub ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ended {
    /// The file has no free page, and the write-ahead log is cut: no free page and no older copy in
    /// the log keeps what the log cleared or deleted. The unused space inside pages still in use
    /// can keep copies.
    Complete,
    /// The file has no auto-vacuum, so its free pages cannot be given back and keep what earlier
    /// deletions left. The write-ahead log is cut. Only a rewrite of the file clears the rest.
    Limited,
}

impl Ended {
    const fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Limited => "limited",
        }
    }
}

/// What one step of the scrub did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stepped {
    /// No scrub is owed, or a failed step still waits.
    Idle,
    /// A chunk went back, and free pages are left.
    More,
    /// A reader holds the write-ahead log, so no page moved.
    Held,
    /// The step failed, and the next waits [`RETRY_AFTER`].
    Failed,
    /// The scrub ended.
    Ended(Ended),
}

/// The scrub that the writer owes, in memory.
#[derive(Debug)]
pub(super) struct Scrub {
    owed: bool,
    /// Since when the scrub is owed.
    owed_since: Instant,
    /// The pages of one chunk.
    chunk: u64,
    /// Whether this scrub has said that a reader holds it, so it says it once.
    told_held: bool,
    /// When a failed step may try again.
    retry_at: Option<Instant>,
}

impl Scrub {
    /// The scrub of a start: owed, because a crash or a stop can have left the write-ahead log of
    /// a redaction, and an upgrade or a restore free pages with bytes in them.
    pub(super) fn owed_at_start() -> Self {
        Self::owed_in_chunks_of(CHUNK)
    }

    /// [`Scrub::owed_at_start`] with chunks of `chunk` pages, for the measure of the tests at the
    /// chunk of a server.
    pub(super) fn owed_in_chunks_of(chunk: u64) -> Self {
        Self {
            owed: true,
            owed_since: Instant::now(),
            chunk,
            told_held: false,
            retry_at: None,
        }
    }

    /// Owe a scrub, after a redaction that committed or failed: a failed one can leave a large
    /// write-ahead log of the frames that it rolled back.
    ///
    /// The gauge goes to 1 here, before the redaction answers: a scrub that ended set it to 0, and
    /// the next pass comes after the answer.
    pub(super) fn owe(&mut self) {
        self.owed_since = Instant::now();
        self.owed = true;
        self.publish();
    }

    /// Whether the scrub keeps a fold from starting a snapshot: it is owed, it does not wait after
    /// a failed step, and it has been owed for less than [`HOLDS_THE_FOLD`]. A snapshot taken now
    /// would hold the log that the scrub must cut, for the whole pass.
    pub(super) fn holds_the_fold(&self) -> bool {
        self.owed && self.retry_at.is_none() && self.owed_since.elapsed() < HOLDS_THE_FOLD
    }

    /// Whether a scrub is owed.
    #[cfg(test)]
    pub(super) const fn owed(&self) -> bool {
        self.owed
    }

    /// The steps of one pass of the writer: while free pages are left, up to [`SCRUB_BUDGET`].
    ///
    /// The gauge is set at each pass, not once at the start, because the server installs its
    /// recorder after the writer starts, and a value set before it is lost. It is set before the
    /// steps too, so a recorder that missed the debt reads 1 while they run.
    pub(super) fn run(&mut self, connection: &Connection, path: &Path) {
        self.publish();
        let began = Instant::now();
        while self.step(connection, path) == Stepped::More && began.elapsed() < SCRUB_BUDGET {}
        self.publish();
    }

    /// Leave the scrub of a store that turns off at a pass to the next start, which owes a scrub in
    /// any case, and set the gauge to 0, since nothing scrubs a store that is off. No step runs
    /// here: a step has no deadline of its own, and the writer must let its connection go and
    /// answer its queue.
    pub(super) fn leave_at_off(&mut self, path: &Path) {
        #[cfg(test)]
        left_at_off::record(path, self.owed);
        #[cfg(not(test))]
        let _ = path;
        self.owed = false;
        self.publish();
    }

    /// Set the gauge to whether a scrub is owed.
    fn publish(&self) {
        metrics::gauge!(telemetry::SCRUB_PENDING).set(if self.owed { 1.0 } else { 0.0 });
    }

    /// One step: a checkpoint, and a chunk of free pages and a checkpoint where the first cut the
    /// log.
    pub(super) fn step(&mut self, connection: &Connection, path: &Path) -> Stepped {
        if !self.owed || self.retry_at.is_some_and(|at| Instant::now() < at) {
            return Stepped::Idle;
        }
        self.retry_at = None;
        match self.try_step(connection, path) {
            Ok(Stepped::Ended(ended)) => {
                self.end(ended, connection);
                gate::reach(gate::Point::Scrubbed, path);
                Stepped::Ended(ended)
            }
            Ok(Stepped::Held) => {
                if !self.told_held {
                    self.told_held = true;
                    tracing::info!(target: TARGET,
                        "a reader holds the query log's write-ahead log, so the bytes that a \
                         redaction cleared can stay in its files until that reader ends"
                    );
                }
                Stepped::Held
            }
            Ok(stepped) => stepped,
            Err(error) => {
                self.retry_at = Some(Instant::now() + RETRY_AFTER);
                tracing::warn!(target: TARGET,
                    %error,
                    stays_bytes = stays_bytes(connection),
                    "could not scrub the query log, so the bytes that its deletions left stay in \
                     its files until the next try"
                );
                Stepped::Failed
            }
        }
    }

    fn try_step(&self, connection: &Connection, path: &Path) -> Result<Stepped, StoreError> {
        // No page moves unless the log was just cut.
        if !cut(connection, path)? {
            return Ok(Stepped::Held);
        }
        #[cfg(test)]
        points::run(points::Point::Cut);
        // 0 is a file made without auto-vacuum, where `incremental_vacuum` frees nothing. 1 gives
        // its pages back at each commit, so its free list is empty, and 2 is every file this server
        // made (`open.rs`).
        if pragma(connection, "auto_vacuum")? == 0 {
            return Ok(Stepped::Ended(Ended::Limited));
        }
        let before = pragma(connection, "freelist_count")?;
        if before == 0 {
            return Ok(Stepped::Ended(Ended::Complete));
        }
        fail_a_chunk::run()?;
        // In memory each chunk is admitted against a fresh measure. The cut above
        // folded the log in.
        if super::admit::steps::in_memory()
            && !super::admit::steps::may_move_pages(connection, path)
        {
            return Ok(Stepped::Held);
        }
        room::incremental_vacuum(
            connection,
            self.chunk.min(super::admit::writer::budget().pages),
        )
        .map_err(|error| StoreError::failed("giving back free pages", &error))?;
        #[cfg(test)]
        points::run(points::Point::Chunk);
        gate::reach(gate::Point::ScrubChunk, path);
        fail_a_read::run()?;
        let left = pragma(connection, "freelist_count")?;
        if left >= before {
            return Err(StoreError::Failed {
                operation: "giving back free pages",
                problem: format!("a chunk gave back no page, and {left} stay free"),
            });
        }
        Ok(match (cut(connection, path)?, left) {
            (true, 0) => Stepped::Ended(Ended::Complete),
            (true, _) => Stepped::More,
            (false, _) => Stepped::Held,
        })
    }

    fn end(&mut self, ended: Ended, connection: &Connection) {
        self.owed = false;
        self.told_held = false;
        self.publish();
        metrics::counter!(telemetry::SCRUBS, telemetry::OUTCOME => ended.label()).increment(1);
        match ended {
            Ended::Complete => tracing::info!(target: TARGET,
                "the query log gave back its free pages and cut its write-ahead log, so no free \
                 page and no older copy in the log keeps what a redaction cleared"
            ),
            Ended::Limited => tracing::warn!(target: TARGET,
                stays_bytes = stays_bytes(connection),
                "the query log was made without auto-vacuum, so its free pages keep what earlier \
                 deletions left. Only a rewrite of the file clears them"
            ),
        }
    }
}

/// Fold the write-ahead log in and cut it, without a wait: true where it is cut, false where a
/// reader holds it.
fn cut(connection: &Connection, path: &Path) -> Result<bool, StoreError> {
    match room::checkpoint_now(connection, path) {
        Checkpointed::Truncated => Ok(true),
        Checkpointed::Held { .. } => Ok(false),
        Checkpointed::Failed { wal_bytes } => Err(StoreError::Failed {
            operation: "folding the write-ahead log of the query log",
            problem: format!("the checkpoint did not run, and the log keeps {wal_bytes} bytes"),
        }),
    }
}

/// A number from a pragma, or the error. Never 0 for a read that failed: a free list read as empty
/// would end the scrub as complete.
pub(super) fn pragma(connection: &Connection, name: &'static str) -> Result<u64, StoreError> {
    let value: i64 = connection
        .query_row(&format!("PRAGMA {name}"), [], |row| row.get(0))
        .map_err(|error| StoreError::failed("reading the pages of the query log", &error))?;
    u64::try_from(value)
        .map_err(|error| StoreError::failed("reading the pages of the query log", &error))
}

/// The bytes of the free pages, which stay in the file, for a log line. 0 where it cannot be read.
fn stays_bytes(connection: &Connection) -> u64 {
    super::pragma_number(connection, "freelist_count")
        .saturating_mul(super::pragma_number(connection, "page_size"))
}

/// The settings of the transaction of a redaction, until this is dropped: `secure_delete = ON`, so
/// the cells that the redaction drops and the pages that it frees are zeroed in its commit, and
/// `synchronous = FULL`, so its commit is on the disk when it answers.
///
/// Begun before the `BEGIN`, because SQLite refuses a change of `synchronous` inside a
/// transaction. The drop sets back the two settings that the connection had before, on every exit,
/// so a writer that runs at `ON` for every write keeps it.
pub(super) struct Redacting<'c> {
    connection: &'c mut Connection,
    /// `secure_delete` and `synchronous` before, as SQLite reads them back.
    before: (i64, i64),
}

impl<'c> Redacting<'c> {
    pub(super) fn begin(connection: &'c mut Connection) -> Result<Self, StoreError> {
        let read = |connection: &Connection, name: &str| -> Result<i64, StoreError> {
            connection
                .query_row(&format!("PRAGMA {name}"), [], |row| row.get(0))
                .map_err(|error| StoreError::failed("setting up a redaction", &error))
        };
        let before = (
            read(connection, "secure_delete")?,
            read(connection, "synchronous")?,
        );
        // Made before the first change, so a setting that fails half way is set back by the drop.
        let guard = Self { connection, before };
        let zeroing: i64 = guard
            .connection
            .query_row("PRAGMA secure_delete = ON", [], |row| row.get(0))
            .map_err(|error| StoreError::failed("zeroing what a redaction frees", &error))?;
        guard
            .connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(|error| StoreError::failed("syncing the commit of a redaction", &error))?;
        let synchronous = read(guard.connection, "synchronous")?;
        // 1 is `ON`, and 2 is `FULL`.
        if zeroing != 1 || synchronous != 2 {
            return Err(StoreError::Failed {
                operation: "setting up a redaction",
                problem: format!(
                    "secure_delete reads {zeroing} and synchronous {synchronous}, not 1 and 2"
                ),
            });
        }
        Ok(guard)
    }

    /// The connection, for the statements of the redaction. It is borrowed mutably, as the
    /// measure of the room puts a handler on it.
    pub(super) fn connection(&mut self) -> &mut Connection {
        self.connection
    }
}

impl Drop for Redacting<'_> {
    fn drop(&mut self) {
        let (zeroing, synchronous) = self.before;
        // By its word: SQLite reads a number here as a boolean, so 2 would set `ON`, not `FAST`.
        let zeroing = match zeroing {
            0 => "OFF",
            2 => "FAST",
            _ => "ON",
        };
        let zeroed =
            self.connection
                .query_row(&format!("PRAGMA secure_delete = {zeroing}"), [], |row| {
                    row.get::<_, i64>(0)
                });
        let synced = self
            .connection
            .pragma_update(None, "synchronous", synchronous);
        // Left at `ON` or `FULL`, the writer zeroes and syncs more than it needs: safe, and slower.
        if zeroed.is_err() || synced.is_err() {
            tracing::warn!(target: TARGET,
                "could not set the query log back to its settings after a redaction, so its \
                 writes zero and sync more than they need until it opens again"
            );
        }
    }
}

/// The hooks of the tests that fail the next chunk of a scrub, or its read of the free list after
/// the chunk, on this thread.
#[cfg(test)]
pub(super) mod fail_a_chunk {
    use std::cell::Cell;

    use crate::error::StoreError;

    thread_local! {
        static FAIL: Cell<u32> = const { Cell::new(0) };
    }

    /// Fail the next `chunks` chunks of a scrub on this thread.
    pub(crate) fn set(chunks: u32) {
        FAIL.with(|fail| fail.set(chunks));
    }

    pub(super) fn run() -> Result<(), StoreError> {
        super::fail_once(&FAIL, "giving back free pages")
    }
}

#[cfg(test)]
pub(super) mod fail_a_read {
    use std::cell::Cell;

    use crate::error::StoreError;

    thread_local! {
        static FAIL: Cell<u32> = const { Cell::new(0) };
    }

    /// Fail the next `reads` reads of the free list after a chunk on this thread.
    pub(crate) fn set(reads: u32) {
        FAIL.with(|fail| fail.set(reads));
    }

    pub(super) fn run() -> Result<(), StoreError> {
        super::fail_once(&FAIL, "reading the pages of the query log")
    }
}

#[cfg(test)]
fn fail_once(
    fail: &'static std::thread::LocalKey<std::cell::Cell<u32>>,
    operation: &'static str,
) -> Result<(), StoreError> {
    fail.with(|fail| match fail.get() {
        0 => Ok(()),
        left => {
            fail.set(left - 1);
            Err(StoreError::Failed {
                operation,
                problem: String::from("a test fails it"),
            })
        }
    })
}

#[cfg(not(test))]
mod fail_a_chunk {
    #[allow(
        clippy::unnecessary_wraps,
        reason = "the same shape as the hook of the tests, which can fail"
    )]
    pub(super) const fn run() -> Result<(), super::StoreError> {
        Ok(())
    }
}

#[cfg(not(test))]
use fail_a_chunk as fail_a_read;

/// The points of a step of the scrub that a test watches: after the cut that begins it, and after
/// its chunk, before the cut that ends it, the peak of the room that a redaction takes.
#[cfg(test)]
pub(crate) mod points {
    use std::cell::RefCell;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Point {
        Cut,
        Chunk,
    }

    type Hook = Box<dyn Fn(Point)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
    }

    pub(crate) fn set(hook: impl Fn(Point) + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn clear() {
        HOOK.with(|slot| *slot.borrow_mut() = None);
    }

    pub(super) fn run(point: Point) {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow().as_ref() {
                hook(point);
            }
        });
    }
}

/// What [`Scrub::leave_at_off`] found, by the file of the store, for the tests of the move off: the
/// writer runs on a thread of its own, whose gauge a recorder of a test does not see.
#[cfg(test)]
pub(super) mod left_at_off {
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    static LEFT: Mutex<Vec<(PathBuf, bool)>> = Mutex::new(Vec::new());

    pub(super) fn record(path: &Path, owed: bool) {
        LEFT.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((path.to_path_buf(), owed));
    }

    /// Whether the scrub of the store at `path` was owed where the move off left it.
    pub(crate) fn take(path: &Path) -> Option<bool> {
        let mut left = LEFT.lock().unwrap_or_else(PoisonError::into_inner);
        let at = left.iter().position(|(of, _)| of == path)?;
        Some(left.swap_remove(at).1)
    }
}
