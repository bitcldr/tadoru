//! The count of the files that the guard reads of a parent and of its looks for the witness on the
//! disk, for the tests of its cost, and the pass
//! of a generation that this build refuses, for the tests of what a later build leaves.

use std::cell::Cell;

thread_local! {
    /// How many files of a parent the guard read on this thread.
    pub(super) static PARENT_READS: Cell<usize> = const { Cell::new(0) };
    /// How many times the guard looked for the witness on the disk on this thread.
    pub(in crate::command) static WITNESS_LOOKS: Cell<usize> = const { Cell::new(0) };
    /// Whether the guard passes each generation of this thread.
    static PASSES: Cell<bool> = const { Cell::new(false) };
}

/// Run `make`, whose generations can sign a zone that has a history, as a later build does.
#[cfg(debug_assertions)]
pub(in crate::command) fn with_later_build<T>(make: impl FnOnce() -> T) -> T {
    PASSES.with(|passes| passes.set(true));
    let made = make();
    PASSES.with(|passes| passes.set(false));
    made
}

/// Whether the guard passes this generation.
pub(super) fn passes() -> bool {
    PASSES.with(Cell::get)
}

/// Count one look for the witness on the disk.
pub(super) fn witness_looked() {
    WITNESS_LOOKS.with(|looks| looks.set(looks.get() + 1));
}

/// Count one read.
pub(super) fn parent_read() {
    PARENT_READS.with(|reads| reads.set(reads.get() + 1));
}
