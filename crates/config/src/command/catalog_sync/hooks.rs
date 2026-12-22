//! The hooks of a test of the sync from another crate, behind debug assertions and
//! `test-support`: the rows of the serial witness that a plan reads, a check that refuses the next
//! syncs after their row, a write of `activated` that fails after the publish, and reads of the
//! syncs of the ledger that fail. Each is a free
//! function, so the manager keeps its count of public methods. The hooks of the tests of this crate
//! alone sit here too, each with its fallback for a debug build with the feature: a step before the
//! lock of a sync, the rows of one page of a read, and the faults of the deletion of the copy of a
//! fresh member and of the mark of the row after the deletions. `catalog_sync.rs` holds the
//! fallbacks of a build without the module, which give what the sync does alone.

#[cfg(test)]
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use dns_proto::Name;
#[cfg(test)]
use zone::ZoneId;

use super::super::{CommandError, ConfigManager};
use settings::error::ConfigError;

/// A step of a test with the manager.
#[cfg(test)]
pub(in crate::command) type SyncStep = Box<dyn FnOnce(&ConfigManager)>;

#[cfg(test)]
thread_local! {
    /// A step of a test right before the sync takes the lock of the applier, such as a revision
    /// that lands first.
    pub(in crate::command) static BEFORE_SYNC_LOCK: RefCell<Option<SyncStep>> =
        const { RefCell::new(None) };
    /// The rows of one page of a read, where a test sets it.
    pub(in crate::command) static PAGE: Cell<Option<usize>> = const { Cell::new(None) };
    /// The fresh member whose deletion of its copy fails in the next sync on this thread.
    pub(in crate::command) static FAIL_REMOVAL: RefCell<Option<ZoneId>> = const { RefCell::new(None) };
    /// Whether the next sync on this thread fails right after its deletions, as a failure of the
    /// mark of its row fails it.
    pub(in crate::command) static FAIL_AFTER_REMOVAL: Cell<bool> = const { Cell::new(false) };
}

/// Run the step that a test set before the lock of a sync of `manager`, once.
#[cfg(test)]
pub(super) fn before_sync_lock(manager: &ConfigManager) {
    if let Some(step) = BEFORE_SYNC_LOCK.with(|step| step.borrow_mut().take()) {
        step(manager);
    }
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn before_sync_lock(_: &ConfigManager) {}

/// The rows of one page of a read: those that a test set, or `rows`.
#[cfg(test)]
pub(super) fn page(rows: usize) -> usize {
    PAGE.with(Cell::get).unwrap_or(rows)
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn page(rows: usize) -> usize {
    rows
}

/// The words of the failure of the deletion of the copy of the fresh member `id`, where a test
/// asked for it.
#[cfg(test)]
pub(super) fn removal_fails(id: &ZoneId) -> Option<&'static str> {
    FAIL_REMOVAL
        .with(|fail| fail.borrow().as_ref() == Some(id))
        .then_some("a test fails this deletion")
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn removal_fails(_: &zone::ZoneId) -> Option<&'static str> {
    None
}

/// The failure that a test asks for right after the deletions, before the mark of the row, which
/// it spends.
#[cfg(test)]
pub(super) fn after_removal() -> Result<(), CommandError> {
    match FAIL_AFTER_REMOVAL.with(|fail| fail.replace(false)) {
        true => Err(CommandError::Storage(state::StoreError::Failed {
            operation: "marking a command staged",
            problem: String::from("a test fails the mark"),
        })),
        false => Ok(()),
    }
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn after_removal() -> Result<(), CommandError> {
    Ok(())
}

/// The config roots whose next syncs a check refuses, each with the count left.
static REFUSED: Mutex<Vec<(PathBuf, usize)>> = Mutex::new(Vec::new());

/// The config roots whose next reads of the syncs fail, each with the count left.
static UNREAD: Mutex<Vec<(PathBuf, usize)>> = Mutex::new(Vec::new());

/// The cache of the rows of the serial witness that the plans of `manager` read, as a witness of
/// `good` good rows, the rows that it holds among them. The cache is what a plan reads, and the
/// next change of the rows replaces it, as the load of a zone does. So a test keeps its members
/// unloaded, and seeds again after a load of a catalog zone.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn seed_witness_rows_for_tests(manager: &ConfigManager, good: usize) {
    let Some(held) = manager.witness_serials.load_full() else {
        return;
    };
    let mut serials: crate::command::witness::Serials = (*held).clone();
    let filler = b"\x06filler\x04test\x00".to_vec();
    serials.retain(|key, _| !key.ends_with(&filler));
    let Some((pair, witnessed)) = serials
        .values()
        .find_map(|(pair, row)| row.map(|row| (*pair, row)))
    else {
        return;
    };
    let have = serials.values().filter(|(_, row)| row.is_some()).count();
    for at in 0..good.saturating_sub(have) {
        let Some(name) = Name::from_text(&format!("f{at}.filler.test.")) else {
            continue;
        };
        serials.insert(name.wire().to_ascii_lowercase(), (pair, Some(witnessed)));
    }
    manager.witness_serials.store(Some(Arc::new(serials)));
}

/// A check refuses the next `count` syncs of `manager` after their row, as a check of a revision
/// refuses one. Each row says `failed`.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn refuse_catalog_syncs_for_tests(manager: &ConfigManager, count: usize) {
    let mut refused = REFUSED.lock().unwrap_or_else(PoisonError::into_inner);
    refused.retain(|(root, _)| *root != manager.roots.config.path);
    refused.push((manager.roots.config.path.clone(), count));
}

/// The next `count` reads of the syncs of the catalog zones of `manager` fail, as a ledger that
/// does not read fails them.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn fail_catalog_reads_for_tests(manager: &ConfigManager, count: usize) {
    let mut unread = UNREAD.lock().unwrap_or_else(PoisonError::into_inner);
    unread.retain(|(root, _)| *root != manager.roots.config.path);
    unread.push((manager.roots.config.path.clone(), count));
}

/// The next write of `activated` of `manager` fails, after the revision of its command is in
/// force: the row stays `staged`, and the command answers an error. The hook of `state` that it
/// calls is in a build with debug assertions alone.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub fn fail_next_activation_for_tests(manager: &ConfigManager) {
    manager.control.fail_next_activation_for_tests();
}

/// The refusal that [`refuse_catalog_syncs_for_tests`] asked for, for a sync of `manager`.
pub(super) fn refused(manager: &ConfigManager) -> Result<(), CommandError> {
    taken(&REFUSED, manager, "a test refuses this sync")
}

/// The failed read that [`fail_catalog_reads_for_tests`] asked for, for a read of `manager`.
pub(super) fn unread(manager: &ConfigManager) -> Result<(), CommandError> {
    taken(&UNREAD, manager, "a test fails this read of the ledger")
}

/// One of the counts of `counts` for `manager`, as an error that says `words`.
fn taken(
    counts: &Mutex<Vec<(PathBuf, usize)>>,
    manager: &ConfigManager,
    words: &str,
) -> Result<(), CommandError> {
    let mut counts = counts.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(left) = counts
        .iter_mut()
        .find(|(root, _)| *root == manager.roots.config.path)
        .map(|(_, left)| left)
        .filter(|left| **left > 0)
    else {
        return Ok(());
    };
    *left -= 1;
    Err(CommandError::Invalid(ConfigError::invalid(
        &manager.roots.config.path,
        "zones",
        words,
    )))
}
