//! What bounds the memory that a store in memory takes past its files.
//!
//! With `temp_store = MEMORY`, SQLite sorts in the heap of the process, and does not spill to a
//! file as it does with a temporary directory: its sorter has no bound then, and `cache_size` does
//! not bound it. SQLite has no limit of memory for one connection, and its limit of the heap is one
//! for the whole process, which would fail the writes of `control.sqlite` and `auth.sqlite` too.
//! So two bounds of its own:
//!
//! - **A guard per statement.** A progress handler reads the resident size of the process from
//!   `/proc/self/status`, and interrupts a statement of the store whose growth of that size passes a
//!   quarter of the room. The measure is of the whole process: a growth elsewhere in the server,
//!   such as a busy cache, can interrupt a read of telemetry. That fails safe, and only telemetry
//!   pays.
//! - **At most [`READERS`] readers at once**: the routes, the fold and the recount. A reader past
//!   them waits [`READ_WAIT`], then is refused.
//!
//! So the heap that the sorts of telemetry take is about one room at most. The disk has neither
//! bound, as before.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use super::Room;
use crate::error::StoreError;

/// The target of the events here. It is fixed, so that a move of the module keeps the target that
/// `manual/server/observability.md` names.
const TARGET: &str = "state::telemetry::guard";

/// The steps of the machine of SQLite between two calls of the handler of the guard.
pub(crate) const STEPS: i32 = 100_000;

/// The readers of a store in memory at once.
pub(crate) const READERS: usize = 4;

/// How long a reader past [`READERS`] waits for a place.
#[cfg(not(test))]
pub(crate) const READ_WAIT: Duration = Duration::from_secs(2);
#[cfg(test)]
pub(crate) const READ_WAIT: Duration = Duration::from_secs(3);

/// The growth of the resident size that one statement may cause: a quarter of the room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Guard {
    limit: u64,
}

impl Guard {
    pub(crate) fn of(room: Room) -> Self {
        #[cfg(test)]
        if let Some(limit) = limit_for_tests::get() {
            return Self { limit };
        }
        Self {
            limit: room.bytes() / 4,
        }
    }

    /// A watch for one connection, from the resident size now. Where it does not read, the first
    /// check takes it.
    pub(crate) fn watch(self) -> Watch {
        Watch {
            limit: self.limit,
            baseline: Arc::new(AtomicU64::new(resident().unwrap_or(UNKNOWN))),
            fired: Arc::default(),
        }
    }
}

/// A baseline that did not read.
const UNKNOWN: u64 = u64::MAX;

/// The guard of one connection: its baseline, which the writer moves at each of its passes, and
/// its limit.
#[derive(Debug, Clone)]
pub(crate) struct Watch {
    limit: u64,
    baseline: Arc<AtomicU64>,
    /// Whether the guard stopped a statement of this connection.
    fired: Arc<std::sync::atomic::AtomicBool>,
}

impl Watch {
    /// Take the resident size now as the baseline, before the statements of a new pass.
    pub(crate) fn rebase(&self) {
        if let Some(now) = resident() {
            self.baseline.store(now, Ordering::Relaxed);
        }
    }

    /// Whether the resident size grew past the limit since the baseline, or cannot be measured.
    /// A baseline that did not read is taken now. A size that does not read stops the statement,
    /// with a warning: the guard fails safe, and only telemetry pays.
    pub(crate) fn passed(&self) -> bool {
        let Some(now) = resident() else {
            tracing::warn!(target: TARGET,
                "the guard of the memory of the query log in memory cannot read the resident size \
                 of the process, so it stops the statement"
            );
            return true;
        };
        let baseline = self.baseline.load(Ordering::Relaxed);
        if baseline == UNKNOWN {
            self.baseline.store(now, Ordering::Relaxed);
            return false;
        }
        let grown = now.saturating_sub(baseline);
        let passed = grown > self.limit;
        if passed {
            self.fired.store(true, Ordering::Relaxed);
            tracing::warn!(target: TARGET,
                grown,
                limit = self.limit,
                "a statement of the query log in memory passed its guard of memory, and is stopped"
            );
        }
        passed
    }

    /// Whether the guard stopped a statement of this connection.
    pub(crate) fn fired(&self) -> bool {
        self.fired.load(Ordering::Relaxed)
    }

    /// Put the guard on `connection` as its progress handler ([`put_handler`]).
    pub(crate) fn install(&self, connection: &mut rusqlite::Connection) -> rusqlite::Result<()> {
        let watch = self.clone();
        put_handler(connection, STEPS, move || watch.passed())
    }
}

/// Put `handler` on `connection` as its progress handler, called every `steps` steps of SQLite.
///
/// SQLite keeps the closure as data of the connection under one name, and the put fails only where
/// that name has no entry yet and SQLite has no memory for one. rusqlite has set the callback then
/// already, and SQLite has freed the closure that it reads, so a later statement would call freed
/// memory. So a put that fails takes the callback off again at once; taking it off allocates
/// nothing, and cannot fail. A put over an entry that is there replaces it: SQLite allocates
/// nothing then, and the `Box` of the closure that rusqlite makes ends the process where Rust has
/// no memory for it, as every allocation of Rust does.
pub(crate) fn put_handler<F>(
    connection: &mut rusqlite::Connection,
    steps: i32,
    handler: F,
) -> rusqlite::Result<()>
where
    F: FnMut() -> bool + Send + 'static,
{
    let put = connection.progress_handler(steps, Some(handler));
    #[cfg(test)]
    let put = put.and_then(|()| failed_put::take());
    if put.is_err() {
        let _ = connection.progress_handler(0, None::<fn() -> bool>);
    }
    put
}

/// The next put of a handler on this thread fails after its callback is set, as a put fails where
/// SQLite has no memory for its entry.
#[cfg(test)]
pub(crate) mod failed_put {
    use std::cell::Cell;

    thread_local! {
        static LEFT: Cell<u32> = const { Cell::new(0) };
    }

    /// One more of the next puts fails.
    pub(crate) fn arm() {
        LEFT.with(|left| left.set(left.get() + 1));
    }

    pub(super) fn take() -> rusqlite::Result<()> {
        match LEFT.with(|left| left.replace(left.get().saturating_sub(1))) {
            0 => Ok(()),
            _ => Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_NOMEM),
                None,
            )),
        }
    }
}

/// The resident size of the process, in octets, from the line `VmRSS` of `/proc/self/status`,
/// which the kernel gives in KiB.
fn resident() -> Option<u64> {
    #[cfg(test)]
    if let Some(given) = resident_for_tests::take() {
        return given;
    }
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = text.lines().find_map(|line| line.strip_prefix("VmRSS:"))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kib.checked_mul(1024)
}

/// The places of the readers of a store in memory.
#[derive(Debug, Default)]
pub(crate) struct Readers {
    taken: Mutex<usize>,
    freed: Condvar,
}

/// One place of a reader, given back when it drops.
#[derive(Debug)]
pub(crate) struct Place {
    readers: Arc<Readers>,
}

impl Readers {
    /// Take a place, waiting [`READ_WAIT`] at most.
    pub(crate) fn take(readers: &Arc<Readers>) -> Result<Place, StoreError> {
        let taken = readers
            .taken
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (mut taken, _) = readers
            .freed
            .wait_timeout_while(taken, READ_WAIT, |taken| *taken >= READERS)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *taken >= READERS {
            return Err(StoreError::Failed {
                operation: "opening a read of the query log",
                problem: format!(
                    "{READERS} reads of the query log in memory run already, and none ended \
                     within {READ_WAIT:?}"
                ),
            });
        }
        *taken += 1;
        Ok(Place {
            readers: Arc::clone(readers),
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut taken = self
            .readers
            .taken
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *taken = taken.saturating_sub(1);
        self.readers.freed.notify_one();
    }
}

/// The watch of the writer's connection, on the writer's thread alone, so a step of the writer
/// that sets a progress handler of its own, such as the measure of a redaction, puts the guard
/// back after it.
pub(crate) mod writer {
    use std::cell::RefCell;

    use super::Watch;

    thread_local! {
        static WATCH: RefCell<Option<Watch>> = const { RefCell::new(None) };
        /// Why the guard is no longer on the connection of this thread's writer, which turns the
        /// log off before its next statement.
        static LOST: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    pub(crate) fn set(watch: Watch) {
        WATCH.with(|slot| *slot.borrow_mut() = Some(watch));
    }

    /// Forget the watch of this thread's writer: its store turned off.
    pub(crate) fn let_go() {
        WATCH.with(|slot| *slot.borrow_mut() = None);
        LOST.with(|slot| *slot.borrow_mut() = None);
    }

    /// The guard could not be put back on the connection of this thread's writer, for `problem`.
    pub(crate) fn lose(problem: String) {
        LOST.with(|slot| *slot.borrow_mut() = Some(problem));
    }

    /// Why the guard is off the connection of this thread's writer, once.
    pub(crate) fn take_lost() -> Option<String> {
        LOST.with(|slot| slot.borrow_mut().take())
    }

    /// The watch of this thread's writer, where its store is in memory.
    pub(crate) fn get() -> Option<Watch> {
        WATCH.with(|slot| slot.borrow().clone())
    }

    /// Move the baseline before a pass of the writer.
    pub(crate) fn rebase() {
        WATCH.with(|slot| {
            if let Some(watch) = slot.borrow().as_ref() {
                watch.rebase();
            }
        });
    }
}

/// The answers that a test gives in place of the resident size, on this thread, one by one.
#[cfg(test)]
pub(crate) mod resident_for_tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    thread_local! {
        static GIVEN: RefCell<VecDeque<Option<u64>>> = const { RefCell::new(VecDeque::new()) };
    }

    pub(crate) fn give(answers: impl IntoIterator<Item = Option<u64>>) {
        GIVEN.with(|given| given.borrow_mut().extend(answers));
    }

    pub(super) fn take() -> Option<Option<u64>> {
        GIVEN.with(|given| given.borrow_mut().pop_front())
    }
}

/// A limit that a test gives in place of a quarter of the room, for the whole process. Only the
/// test that runs alone in a child process sets it.
#[cfg(test)]
pub(crate) mod limit_for_tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    static LIMIT: AtomicU64 = AtomicU64::new(0);

    pub(crate) fn set(limit: u64) {
        LIMIT.store(limit, Ordering::Relaxed);
    }

    pub(super) fn get() -> Option<u64> {
        match LIMIT.load(Ordering::Relaxed) {
            0 => None,
            limit => Some(limit),
        }
    }
}
