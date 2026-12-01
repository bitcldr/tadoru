//! The hooks of the tests of a load and a check: a failure at a step of the writes, a crash after
//! one, a revision that lands before the lock, and the count of the digests under the lock.

use std::cell::Cell;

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
