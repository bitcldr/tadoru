//! The test hooks of the writes of the files of a zone: a step of a test in a freeze between its
//! two locks and in a checkpoint with the server stopped before its lock, a staging that panics,
//! the faults of the append of a thaw and of the read of the running thaws, the journal of a test
//! put in place before the append of a thaw, the counts of the reads and the builds that a test
//! holds to a bound, and the setters of the clock, the limits and the caps of a test. The module is
//! behind `cfg(test)` or debug assertions with `test-support`, so no release binary holds one.
//! `zone_files.rs` holds the fallbacks of a build without it, which give what the writes do alone.
//! A hook of the tests of this crate alone has its fallback here too, for a debug build with the
//! feature.

use std::cell::Cell;
#[cfg(test)]
use std::cell::RefCell;

use crate::command::ConfigManager;

#[cfg(test)]
thread_local! {
    /// How many times a checkpoint on this thread replayed its journal, for the tests that hold
    /// it to the zone served at the head.
    pub(in crate::command) static CHECKPOINT_REPLAYS: Cell<usize> = const { Cell::new(0) };
    /// How many times a checkpoint on this thread built its files.
    pub(in crate::command) static CHECKPOINT_BUILDS: Cell<usize> = const { Cell::new(0) };
    /// How many times a trigger on this thread counted the records of a zone one by one.
    pub(in crate::command) static RECORD_COUNTS: Cell<usize> = const { Cell::new(0) };
    /// Whether the next staging of a checkpoint on this thread panics before it takes the build.
    pub(in crate::command) static PANIC_BEFORE_STAGING: Cell<bool> = const { Cell::new(false) };
    /// What a test runs once in a checkpoint with the server stopped on this thread, after its
    /// first check that no server runs and before it takes the lock of the applier.
    pub(in crate::command) static BEFORE_STOPPED_LOCK: RefCell<Option<Box<dyn FnOnce()>>> =
        const { RefCell::new(None) };
    /// How many times the tick on this thread read a zone for its trigger.
    pub(in crate::command) static TRIGGER_READS: Cell<usize> = const { Cell::new(0) };
    /// How many times this thread read a journal file for the gauge, for a test.
    pub(in crate::command) static GAUGE_READS: Cell<u64> = const { Cell::new(0) };
    /// What a test runs once in a freeze, between its two locks of the applier.
    pub(in crate::command) static BETWEEN_LOCKS: RefCell<Option<BetweenLocks>> =
        const { RefCell::new(None) };
    /// How many times this thread read a journal for [`ConfigManager::files_held`], for a test.
    pub(crate) static JOURNAL_READS: Cell<u64> = const { Cell::new(0) };
    /// How many times this thread counted the bound of a zone record by record.
    pub(in crate::command) static TEXT_COUNTS: Cell<usize> = const { Cell::new(0) };
    /// How many times this thread warned that a rollback or a restore passes the room of the set.
    pub(in crate::command) static ROOM_WARNINGS: Cell<usize> = const { Cell::new(0) };
    /// Set by a test to put another journal of the zone, with the same transactions and another
    /// id, in place of its journal before the next append of a thaw.
    pub(in crate::command) static REPLACE_BEFORE_THAW_APPEND: Cell<bool> =
        const { Cell::new(false) };
    /// Whether the next read of the running generation before the scan of the recovery fails on
    /// this thread, as a read error of a moment fails it, for a test.
    pub(in crate::command) static FAIL_RUNNING_THAWS: Cell<bool> = const { Cell::new(false) };
}

thread_local! {
    /// Set by a test to fail the next append of a thaw.
    pub(in crate::command) static FAIL_THAW_APPEND: Cell<bool> = const { Cell::new(false) };
}

/// The work of [`BETWEEN_LOCKS`].
#[cfg(test)]
pub(in crate::command) type BetweenLocks = Box<dyn FnOnce(&ConfigManager)>;

/// Add one to the count of `cell`.
#[cfg(test)]
fn count<T: Copy + std::ops::Add<Output = T> + From<u8>>(
    cell: &'static std::thread::LocalKey<Cell<T>>,
) {
    cell.with(|count| count.set(count.get() + T::from(1)));
}

/// Run what a test asked to run in a checkpoint with the server stopped before its lock.
#[cfg(test)]
pub(super) fn before_stopped_lock() {
    if let Some(hook) = BEFORE_STOPPED_LOCK.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn before_stopped_lock() {}

/// Panic where a test asked the next staging of a checkpoint to panic before it takes the build.
#[cfg(test)]
pub(super) fn before_staging() {
    if PANIC_BEFORE_STAGING.with(|panic| panic.replace(false)) {
        panic!("a staging that panics before it takes the build, for a test");
    }
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn before_staging() {}

/// Count a build of the files of a checkpoint.
#[cfg(test)]
pub(super) fn checkpoint_built() {
    count(&CHECKPOINT_BUILDS);
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn checkpoint_built() {}

/// Count a replay of the journal of a checkpoint.
#[cfg(test)]
pub(super) fn checkpoint_replayed() {
    count(&CHECKPOINT_REPLAYS);
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn checkpoint_replayed() {}

/// Count a count of the records of a zone one by one.
#[cfg(test)]
pub(super) fn records_counted() {
    count(&RECORD_COUNTS);
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn records_counted() {}

/// Count a read of a zone for its trigger.
#[cfg(test)]
pub(super) fn trigger_read() {
    count(&TRIGGER_READS);
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn trigger_read() {}

/// Count a read of a journal file for the gauge.
#[cfg(test)]
pub(super) fn gauge_read() {
    count(&GAUGE_READS);
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn gauge_read() {}

/// Run what a test asked to run in a freeze of `manager` between its two locks.
#[cfg(test)]
pub(super) fn between_locks(manager: &ConfigManager) {
    if let Some(between) = BETWEEN_LOCKS.with(|hook| hook.borrow_mut().take()) {
        between(manager);
    }
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn between_locks(_: &ConfigManager) {}

/// Count a read of a journal for [`ConfigManager::files_held`].
#[cfg(test)]
pub(super) fn journal_read() {
    count(&JOURNAL_READS);
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn journal_read() {}

/// Count a count of the bound of a zone record by record.
#[cfg(test)]
pub(super) fn text_counted() {
    count(&TEXT_COUNTS);
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn text_counted() {}

/// Count a warning that a rollback or a restore passes the room of the set.
#[cfg(test)]
pub(super) fn room_warned() {
    count(&ROOM_WARNINGS);
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn room_warned() {}

/// Whether a test fails the next read of the running generation before the scan of the
/// recovery ([`FAIL_RUNNING_THAWS`]), which it spends.
#[cfg(test)]
pub(super) fn running_thaws_fail() -> bool {
    FAIL_RUNNING_THAWS.with(|fail| fail.replace(false))
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn running_thaws_fail() -> bool {
    false
}

/// The error of the next append of a thaw, where a test asked for it to fail
/// ([`fail_next_thaw_append_for_tests`]), which it spends.
pub(super) fn thaw_append_fails() -> Option<String> {
    FAIL_THAW_APPEND
        .with(|fail| fail.replace(false))
        .then(|| String::from("a write that fails, for a test"))
}

/// Put another journal of zone `zone` in place of its journal before the append of a thaw, where a
/// test asked for it ([`REPLACE_BEFORE_THAW_APPEND`]), which it spends.
#[cfg(test)]
pub(super) fn before_thaw_append(manager: &ConfigManager, zone: &zone::ZoneId) {
    if REPLACE_BEFORE_THAW_APPEND.with(|replace| replace.replace(false)) {
        replace_journal_for_a_test(&manager.journal_path(zone));
    }
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn before_thaw_append(_: &ConfigManager, _: &zone::ZoneId) {}

/// Fail the next append of a thaw on this thread, for a test of the binary, which cannot fill a
/// disk.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn fail_next_thaw_append_for_tests() {
    FAIL_THAW_APPEND.with(|fail| fail.set(true));
}

/// The journal at `path` written again with another id, for a test.
#[cfg(test)]
pub(in crate::command) fn replace_journal_for_a_test(path: &std::path::Path) {
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let Ok(reading) = zone::journal::read(&bytes) else {
        return;
    };
    let mut out = Vec::new();
    zone::journal::Header {
        id: zone::journal::JournalId::new([0x55; 16]),
        ..reading.header
    }
    .write(&mut out);
    for (transaction, _) in &reading.transactions {
        if transaction.write(&mut out).is_err() {
            return;
        }
    }
    let _ = std::fs::write(path, out);
}

#[cfg(test)]
impl ConfigManager {
    /// Make the wall clock of the quiet triggers `wall`, for a test.
    #[cfg(test)]
    pub(in crate::command) fn set_wall_clock_for_tests(&self, wall: fn() -> i64) {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .wall = wall;
    }

    /// Make the bound that a read of the gauge settles past `settle`, for a test that counts the
    /// reads of samples a few milliseconds apart.
    #[cfg(test)]
    pub(in crate::command) fn set_gauge_settle_for_tests(&self, settle: std::time::Duration) {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .gauge_settle = settle;
    }

    /// Make the limit of the replay `replay`, for a test whose zone holds a few records.
    #[cfg(test)]
    pub(in crate::command) fn set_checkpoint_replay_for_tests(&self, replay: u64) {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .limits
            .replay = replay;
    }

    /// Make the caps of the room `file` and `set`, for a test whose zones hold a few records.
    #[cfg(test)]
    pub(in crate::command) fn set_room_for_tests(&self, file: u64, set: u64) {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .caps = super::room::Caps { file, set };
    }

    /// The bound of the text of zone `id` that this process keeps, for a test.
    pub(in crate::command) fn kept_text_bound(&self, id: &zone::ZoneId) -> Option<u64> {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .texts
            .get(id)
            .map(|kept| kept.octets)
    }

    /// The digest of the journal in the key of the bound of `id` that this process keeps, for a
    /// test.
    pub(in crate::command) fn kept_history(&self, id: &zone::ZoneId) -> Option<[u8; 32]> {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .texts
            .get(id)
            .and_then(|kept| kept.key.place)
            .map(|(_, history)| history)
    }

    /// Keep `octets` as the bound of `id` at its head and its files, for a test that makes the
    /// kept bound drift.
    #[cfg(test)]
    pub(in crate::command) fn set_text_bound_for_tests(&self, id: &zone::ZoneId, octets: u64) {
        if let Some(kept) = self
            .checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .texts
            .get_mut(id)
        {
            kept.octets = octets;
        }
    }
}

#[cfg(test)]
impl super::room::Carried {
    /// The bound that the change carries, for a test.
    pub(in crate::command) fn octets(&self) -> u64 {
        self.octets
    }
}
