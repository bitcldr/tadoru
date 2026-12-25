//! The count of the files that the guard reads of a parent, for the test of its cost.

use std::cell::Cell;

thread_local! {
    /// How many files of a parent the guard read on this thread.
    pub(super) static PARENT_READS: Cell<usize> = const { Cell::new(0) };
}

/// Count one read.
pub(super) fn parent_read() {
    PARENT_READS.with(|reads| reads.set(reads.get() + 1));
}
