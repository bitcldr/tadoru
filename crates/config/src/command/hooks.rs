//! The hooks of the manager that a test of another crate sets. Each is behind debug assertions
//! and `test-support`, so no release binary holds one, and each has a twin of its name that makes
//! a release build with the feature fail where its gate is lost.

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
use super::ConfigManager;

/// Publish `view` in place of the one the applier of `manager` built, for the tests of a reader.
/// The next writer builds its own again.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn publish_view_for_tests(manager: &ConfigManager, view: super::view::ZoneView) {
    manager.view.store(Some(std::sync::Arc::new(view)));
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn publish_view_for_tests() {}

/// Note that zone `zone` is due for a checkpoint now in `manager`, for a test of the binary, which
/// cannot send a thousand updates.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn note_due_for_tests(manager: &ConfigManager, zone: &zone::ZoneId) {
    use super::zone_files::checkpoint::{Due, Why};
    let place = manager.journal_head(zone).map_or(
        state::JournalPlace {
            journal: [0; 16],
            sequence: 0,
        },
        |head| state::JournalPlace {
            journal: head.journal,
            sequence: head.sequence,
        },
    );
    manager
        .checkpoints
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .due
        .insert(
            zone.clone(),
            Due {
                place,
                since: std::time::Instant::now(),
                why: Why::Limit,
            },
        );
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn note_due_for_tests() {}

/// Make the limits of the triggers of the checkpoints of `manager` `transactions` and `bytes`, for
/// a test that cannot send a thousand updates.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn set_checkpoint_limits_for_tests(manager: &ConfigManager, transactions: u64, bytes: u64) {
    let mut checkpoints = manager
        .checkpoints
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    checkpoints.limits.transactions = transactions;
    checkpoints.limits.bytes = bytes;
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn set_checkpoint_limits_for_tests() {}

/// Hold the lock of the witness of `manager` until the value goes, as a writer holds it through
/// its sync, for a test of a reader that must not wait for it.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn hold_witness_for_tests(manager: &ConfigManager) -> impl Sized + '_ {
    manager.witness_lock()
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn hold_witness_for_tests() {}

/// Hold the lock of the command applier of `manager` until the value goes, as a load, a check or a
/// publish holds it, for a test of a reader that must not wait for it. `None` where the applier is
/// closed.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn hold_applier_for_tests(manager: &ConfigManager) -> Option<impl Sized + '_> {
    manager.hold_applying().ok()
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn hold_applier_for_tests() {}

/// Make `manager` write a file under a name the walk skips, or a new name outside ASCII or in
/// another case, while `on`, as a build before those refusals did, so a test can make the revision
/// such a build left behind. Only in a test build with debug assertions: `cargo build --release
/// --all-targets` turns `test-support` on for the binary as well, and the release binary must not
/// hold a way past the refusal.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub fn older_build_for_tests(manager: &ConfigManager, on: bool) {
    manager
        .older_build
        .store(on, std::sync::atomic::Ordering::SeqCst);
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn older_build_for_tests() {}

/// Make `manager` take a revision that holds a local root, for a test of another crate that makes
/// one. A manager refuses such a revision unless this or a builder of the crate turns it on, and
/// the server does not turn it on yet.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[must_use]
pub fn take_local_roots_for_tests(mut manager: ConfigManager) -> ConfigManager {
    manager.takes.local_roots = true;
    manager
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn take_local_roots_for_tests() {}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// The count of files of a new set on this thread, where a test gave one in place of
    /// [`super::MAX_FILES`].
    static FILE_LIMIT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Make a new set on this thread hold `limit` files at most in place of [`super::MAX_FILES`], in
/// the judgment of a command and in a restore, until it is `None` again. A test of a set past the
/// count then writes a set of a few files, not thousands. The count of a set already recorded does
/// not change.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn limit_files_for_tests(limit: Option<usize>) {
    FILE_LIMIT.with(|held| held.set(limit));
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn limit_files_for_tests() {}

/// How many files a new set may hold: [`super::MAX_FILES`], or the count that a test gave on this
/// thread. Each check of the count of a new set reads it here.
pub(super) fn max_files() -> usize {
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    if let Some(limit) = FILE_LIMIT.with(std::cell::Cell::get) {
        return limit;
    }
    super::MAX_FILES
}

/// Skip the check of a hand edit on this thread, for the rest of a test of another crate that
/// edits the `zone.toml` of a local root, which the check refuses as a zone of another kind. The
/// commands of the test run on the thread that calls this.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn uncheck_hand_edits_for_tests() {
    super::hand_edit::uncheck_hand_edits();
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn uncheck_hand_edits_for_tests() {}
