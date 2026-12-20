//! The hooks of the serial witness, which only a test build and a debug build with the feature
//! `test-support` hold. A build without them has the fallbacks of `witness.rs`, which fail nothing
//! and count nothing.
//!
//! A test of this crate or of `config` can fail the next write of a store before or after its
//! commit, fail its next read, fail the next settle of an entry of `applied` on its thread, count
//! the writes of the zones of a whole set, write a row as a hand edit leaves it, and take the
//! connection of a store. A test of this crate can also note the begin of each batch, count the
//! batches of a prune, and fail the next rollback of a write that keeps nothing.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};

use rusqlite::Connection;

use super::{SerialWitness, WitnessRow};
use crate::error::StoreError;

/// The seams of one store, which its setters arm and its next write or read spends.
#[derive(Debug, Default)]
pub(super) struct Seams {
    /// The seam of a failed write: the next [`SerialWitness::record`] fails before its commit. A
    /// test of this crate and of `config` reaches the refusal of a failed write through it on every
    /// platform, as root too.
    fail_next: AtomicBool,
    /// The seam of a write that fails after its commit, as a failed sync can: the next
    /// [`SerialWitness::record`] commits and then gives an error, so a test of `config` meets a
    /// write whose rows are on the disk though the caller was told that it failed.
    fail_after_commit: AtomicBool,
    /// The seam of a read that fails: the next [`SerialWitness::read_all`] fails, so a test of
    /// `config` meets a failed write whose rows do not read back after it.
    fail_read: AtomicBool,
}

/// The seams of a new store, none armed.
pub(super) fn seams() -> Seams {
    Seams::default()
}

/// Whether the seam of a failed write of `seams` is armed. It is spent whatever the answer.
pub(super) fn fails_next_write(seams: &Seams) -> bool {
    seams.fail_next.swap(false, Ordering::SeqCst)
}

/// The commit of a batch that spent an armed seam of a failed write fails, so nothing of the
/// batch is written. The words of the fault sit here, so a build without the hooks holds none.
pub(super) fn commit_fails(fail: bool) -> Result<(), StoreError> {
    match fail {
        true => Err(StoreError::failed(
            "committing the serial witness",
            &"the test seam failed this write",
        )),
        false => Ok(()),
    }
}

/// Whether the seam of a write that fails after its commit is armed. It is spent whatever the
/// answer.
pub(super) fn fails_after_commit(seams: &Seams) -> bool {
    seams.fail_after_commit.swap(false, Ordering::SeqCst)
}

/// Whether the seam of a failed read is armed. It is spent whatever the answer.
pub(super) fn fails_next_read(seams: &Seams) -> bool {
    seams.fail_read.swap(false, Ordering::SeqCst)
}

thread_local! {
    /// The writes of the zones of a whole set that this thread asked for.
    static WHOLE_SET_WRITES: Cell<usize> = const { Cell::new(0) };
    /// The seam of a failed settle of an entry, for this thread.
    static FAIL_NEXT_SETTLE: Cell<bool> = const { Cell::new(false) };
}

/// This thread asked for a write of the zones of a whole set.
pub(super) fn whole_set_write() {
    WHOLE_SET_WRITES.with(|count| count.set(count.get() + 1));
}

/// How many times this thread called [`SerialWitness::record_long`], so a test of `config` proves
/// that the seed and the gates take the long slot. It builds as
/// [`SerialWitness::fail_next_write`] does.
#[cfg(any(test, all(feature = "test-support", debug_assertions)))]
#[must_use]
pub fn whole_set_writes_for_tests() -> usize {
    WHOLE_SET_WRITES.with(Cell::get)
}

/// Whether a test asked the next settle of an entry on this thread to fail, once.
pub(super) fn fails_next_settle() -> bool {
    FAIL_NEXT_SETTLE.with(|fail| fail.replace(false))
}

/// Make the next [`SerialWitness::settle_applied`] of this thread fail before it writes, so a test
/// of `config` reaches a settle at a start that fails after another settle stood. It builds as
/// [`SerialWitness::fail_next_write`] does.
#[cfg(any(test, all(feature = "test-support", debug_assertions)))]
pub fn fail_next_settle_for_tests() {
    FAIL_NEXT_SETTLE.with(|fail| fail.set(true));
}

/// A batch of the witness on this thread began its transaction.
#[cfg(test)]
pub(super) fn write_began() {
    super::tests::began();
}

/// Outside the tests of this crate, nothing notes the begin of a batch.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn write_began() {}

/// A batch of a prune on this thread committed.
#[cfg(test)]
pub(super) fn pruned_a_batch() {
    super::tests::pruned_a_batch();
}

/// Outside the tests of this crate, nothing counts the batches of a prune.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn pruned_a_batch() {}

/// Whether a test asked the next rollback of a write that keeps nothing on this thread to fail,
/// once.
#[cfg(test)]
pub(super) fn fails_next_undo() -> bool {
    super::tests::FAIL_UNDO.with(|fail| fail.replace(false))
}

/// Outside the tests of this crate, no rollback fails for a test.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn fails_next_undo() -> bool {
    false
}

impl SerialWitness {
    /// Make the next [`SerialWitness::record`] fail before its commit, so nothing of it is written.
    /// It builds for the tests of this crate, and with the feature `test-support` in a build with
    /// debug assertions alone, so no release build holds it, `--all-features` included.
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    pub fn fail_next_write(&self) {
        self.hooks.fail_next.store(true, Ordering::SeqCst);
    }

    /// Make the next [`SerialWitness::record`] commit and then fail, as a sync that fails after a
    /// commit does: its rows are on the disk, and the caller hears of an error. It builds as
    /// [`SerialWitness::fail_next_write`] does.
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    pub fn fail_next_write_after_commit(&self) {
        self.hooks.fail_after_commit.store(true, Ordering::SeqCst);
    }

    /// Make the next [`SerialWitness::read_all`] or [`SerialWitness::quarantine_of`] fail, as a
    /// read of a disk that fails does. It builds as [`SerialWitness::fail_next_write`] does.
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    pub fn fail_next_read(&self) {
        self.hooks.fail_read.store(true, Ordering::SeqCst);
    }

    /// Write `row` as it is, with no rule of the table of transitions and no check of the bound,
    /// as a hand edit or a damaged write would leave it. No write of this store makes a row past
    /// the bound, so a test of `config` makes one here to show the stop of its zone. It builds as
    /// [`SerialWitness::fail_next_write`] does.
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    pub fn write_row_as_is(&self, row: &WitnessRow) -> Result<(), StoreError> {
        self.short(|transaction| super::upsert(transaction, row))
    }

    /// The connection, for a test that has to write an entry of `applied` that this API cannot:
    /// a table filled to its limit, or an entry whose fingerprint another intent gave. It builds
    /// as [`SerialWitness::fail_next_write`] does.
    ///
    /// A test can hold it beside the connection of another store of the same part, such as a
    /// second connection of the file that watches the writer lock, so it takes the mutex by the
    /// way in of a copy. A second take of the same store still panics.
    #[doc(hidden)]
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    pub fn lock_for_tests(&self) -> impl std::ops::DerefMut<Target = Connection> + '_ {
        self.connection.take_beside_a_copy()
    }

    /// Each table and column that this build reads, after the migrations, as
    /// [`super::schema_stands`].
    #[cfg(test)]
    pub(super) fn check_schema(&self) -> Result<(), StoreError> {
        super::schema_stands(&self.lock())
    }
}
