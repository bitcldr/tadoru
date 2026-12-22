//! The hooks of the tests of a load and a check: a failure at a step of the writes, a crash after
//! one, a revision that lands before the lock, and the count of the digests under the lock. Also
//! the hooks of the start: a read of a copy that panics, on whatever thread reads it, the count of
//! workers, and the refusals of a set that name no copy. Only a test of this crate builds it, and
//! `copies.rs` holds the fallbacks of every other build, which give what a load, a check and a
//! start do alone.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Duration;

use super::LoadRefused;

/// A step of a load that writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Step {
    /// Step 4, the rename of the copy into place.
    Source,
    /// Step 5, `secondary.checked`.
    Check,
    /// Step 6, the row of the witness.
    Row,
}

thread_local! {
    /// The step at which the next load of this thread fails, before it writes.
    static FAIL_AT: Cell<Option<Step>> = const { Cell::new(None) };
    /// The step after which the next load of this thread stops, as a crash there does.
    static CRASH_AFTER: Cell<Option<Step>> = const { Cell::new(None) };
}

/// Make the next load of this thread fail at `step`, before it writes.
pub(in crate::command) fn fail_next_load_at(step: Step) {
    FAIL_AT.with(|fail| fail.set(Some(step)));
}

/// Make the next load of this thread stop after `step`, as a crash there does.
pub(in crate::command) fn crash_next_load_after(step: Step) {
    CRASH_AFTER.with(|crash| crash.set(Some(step)));
}

/// The failure of `step` that a test asked for, which it spends.
pub(in crate::command) fn fail_at(
    step: Step,
) -> Result<(), zone_store::secondary_copies::PlaceError> {
    match FAIL_AT.with(|fail| fail.get()) {
        Some(at) if at == step => {
            FAIL_AT.with(|fail| fail.set(None));
            Err(zone_store::secondary_copies::PlaceError::Io {
                path: std::path::PathBuf::from(format!("{step:?}")),
                source: std::io::Error::other("the test fails this step"),
            })
        }
        _ => Ok(()),
    }
}

/// The failure of `step` that a test asked for, as a failed write of the row of a copy of the
/// root, which it spends.
pub(in crate::command) fn row_fails_at(step: Step) -> Result<(), LoadRefused> {
    fail_at(step).map_err(|_| {
        LoadRefused::Row(state::StoreError::Failed {
            operation: "writing the serial witness of a copy of the root",
            problem: String::from("the test fails this step"),
        })
    })
}

/// Whether a test stops the load after `step`. The crash is spent.
pub(in crate::command) fn crashes_after(step: Step) -> bool {
    match CRASH_AFTER.with(|crash| crash.get()) {
        Some(at) if at == step => {
            CRASH_AFTER.with(|crash| crash.set(None));
            true
        }
        _ => false,
    }
}

/// What a test runs before the lock of a load or a check, with the manager.
type BeforeLock = Box<dyn FnOnce(&crate::command::ConfigManager)>;

thread_local! {
    /// What the next load or check of this thread runs between its read of the published set and
    /// its hold of the lock, as a revision that lands there.
    static BEFORE_LOCK: std::cell::RefCell<Option<BeforeLock>> = const { std::cell::RefCell::new(None) };
    /// How many digests of the zone in force this thread computed under the lock of the applier.
    pub(in crate::command) static DIGESTS_UNDER_LOCK: Cell<usize> = const { Cell::new(0) };
}

/// Run `before` in the next load or check of this thread, between its read of the published set
/// and its hold of the lock.
pub(in crate::command) fn before_next_lock(
    before: impl FnOnce(&crate::command::ConfigManager) + 'static,
) {
    BEFORE_LOCK.with(|hook| *hook.borrow_mut() = Some(Box::new(before)));
}

/// Run what a test asked to run before the lock, which it spends.
pub(in crate::command) fn before_lock(manager: &crate::command::ConfigManager) {
    if let Some(before) = BEFORE_LOCK.with(|hook| hook.borrow_mut().take()) {
        before(manager);
    }
}

/// Count a digest of the zone in force under the lock.
pub(in crate::command) fn digest_under_lock() {
    DIGESTS_UNDER_LOCK.with(|count| count.set(count.get() + 1));
}

/// The digests of the zone in force that this thread computed under the lock.
pub(in crate::command) fn digests_under_lock() -> usize {
    DIGESTS_UNDER_LOCK.with(Cell::get)
}

/// The state roots whose next read of a copy panics.
static PANICS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// The state roots whose calling thread holds its first read until a spawned thread verified a
/// saved copy, each with whether one did.
static HOLDS: Mutex<Vec<(PathBuf, bool)>> = Mutex::new(Vec::new());

/// Told each time a spawned thread verifies a copy under a state root of [`HOLDS`].
static TAKEN: Condvar = Condvar::new();

thread_local! {
    /// The workers of the starts of this thread, in place of the parallelism of the system.
    static WORKERS: Cell<Option<usize>> = const { Cell::new(None) };
    /// Whether a refusal of the set of a start names no copy, so the copies go in one at a time.
    static NAMES_NOTHING: Cell<bool> = const { Cell::new(false) };
}

/// Make the starts of this thread spread their copies over `workers`, or over the parallelism of
/// the system where `None`.
pub(in crate::command) fn set_workers(workers: Option<usize>) {
    WORKERS.with(|cell| cell.set(workers));
}

/// The workers that a test set for the starts of this thread.
pub(in crate::command) fn workers() -> Option<usize> {
    WORKERS.with(Cell::get)
}

/// Make the next read of a copy under `state_root` panic, on whatever thread reads it.
pub(in crate::command) fn panic_next_read(state_root: &Path) {
    PANICS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(state_root.to_owned());
}

/// Make the calling thread of the next start under `state_root` hold its first read until a
/// spawned thread verified a saved copy, so that a verification runs on a spawned thread for
/// certain.
pub(in crate::command) fn hold_the_caller_until_a_spawn_verifies(state_root: &Path) {
    HOLDS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push((state_root.to_owned(), false));
}

/// A read of a copy under `state_root` comes next. It panics where a test asked for it. Where a
/// test asked for a hold, the calling thread waits once, for 20 seconds at most, until a spawned
/// thread verified a copy.
pub(in crate::command) fn at_read(state_root: &Path) {
    let mut panics = PANICS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(at) = panics.iter().position(|root| root == state_root) {
        panics.remove(at);
        drop(panics);
        panic!("a test makes the read of a copy at the start panic");
    }
    drop(panics);
    if spawned() {
        return;
    }
    let holds = HOLDS.lock().unwrap_or_else(PoisonError::into_inner);
    if !holds.iter().any(|(root, _)| root == state_root) {
        return;
    }
    let (mut holds, waited) = TAKEN
        .wait_timeout_while(holds, Duration::from_secs(20), |holds| {
            !holds.iter().any(|(root, done)| root == state_root && *done)
        })
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(at) = holds.iter().position(|(root, _)| root == state_root) {
        holds.remove(at);
    }
    drop(holds);
    assert!(!waited.timed_out(), "no spawned thread verified a copy");
}

/// A thread of the start verified a copy under `state_root`. A spawned thread tells a calling
/// thread that holds for it.
pub(in crate::command) fn at_verified(state_root: &Path) {
    if !spawned() {
        return;
    }
    let mut holds = HOLDS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(at) = holds.iter().position(|(root, _)| root == state_root) {
        holds[at].1 = true;
        TAKEN.notify_all();
    }
}

/// Whether this thread is one that a start spawned.
fn spawned() -> bool {
    std::thread::current().name() == Some(super::start::workers::THREAD)
}

/// Make the refusals of the sets of the starts of this thread name no copy where `nothing`.
pub(in crate::command) fn refusals_name_nothing(nothing: bool) {
    NAMES_NOTHING.with(|cell| cell.set(nothing));
}

/// Whether a test made the refusals of the sets of the starts of this thread name no copy.
pub(in crate::command) fn names_nothing() -> bool {
    NAMES_NOTHING.with(Cell::get)
}
