//! The count of the files that the guard reads of a parent and of its looks for the witness on the
//! disk, for the tests of its cost, and the pass
//! of a generation that this build refuses, for the tests of what a later build leaves.

use std::cell::Cell;

thread_local! {
    /// How many files of a parent the guard read on this thread.
    pub(super) static PARENT_READS: Cell<usize> = const { Cell::new(0) };
    /// How many times the guard compared the files of all zones on this thread.
    pub(in crate::command::signing) static ZONES_COMPARED: Cell<usize> = const { Cell::new(0) };
    /// How many times the guard looked for the witness on the disk on this thread.
    pub(in crate::command) static WITNESS_LOOKS: Cell<usize> = const { Cell::new(0) };
    /// Set by a test to make the next look of the guard for the witness on this thread fail.
    pub(in crate::command) static FAIL_NEXT_LOOK: Cell<bool> = const { Cell::new(false) };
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
pub(in crate::command::signing) fn passes() -> bool {
    PASSES.with(Cell::get)
}

/// Count one look for the witness on the disk, and give its error where a test asked for one.
pub(in crate::command::signing) fn witness_looked() -> Result<(), String> {
    WITNESS_LOOKS.with(|looks| looks.set(looks.get() + 1));
    match FAIL_NEXT_LOOK.replace(false) {
        true => Err(String::from("a look that fails, for a test")),
        false => Ok(()),
    }
}

/// Count one read.
pub(super) fn parent_read() {
    PARENT_READS.with(|reads| reads.set(reads.get() + 1));
}

/// Count one comparison of the files of all zones.
pub(in crate::command::signing) fn zones_compared() {
    ZONES_COMPARED.with(|count| count.set(count.get() + 1));
}
