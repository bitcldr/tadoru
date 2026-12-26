//! What a test does inside a rewrite on its own thread: hold it at a gate, record its steps, make a
//! system call of a step fail, and give the free space. A test build of the binary can also make a
//! step fail and give another user, through the environment, for the tests of the start. Only a
//! test build and a debug build with the feature `test-support` hold them. A build without them
//! has the fallbacks of `rewrite.rs`, which do nothing.

#[cfg(test)]
use std::cell::{Cell, RefCell};
use std::path::Path;

use super::{Fault, Gate};

/// What a test runs at a gate, given the gate and the state root.
#[cfg(test)]
pub(crate) type AtGate = Box<dyn FnMut(Gate, &Path)>;

#[cfg(test)]
thread_local! {
    static AT: RefCell<Option<AtGate>> = const { RefCell::new(None) };
    static STEPS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    static FAULT: Cell<Option<Fault>> = const { Cell::new(None) };
    static FREE: Cell<Option<Option<u64>>> = const { Cell::new(None) };
    static EUID: Cell<Option<u32>> = const { Cell::new(None) };
    static HELD_PRAGMAS: Cell<Option<[i64; 3]>> = const { Cell::new(None) };
}

/// Run `at` at each gate of the rewrites on this thread, until [`clear`].
#[cfg(test)]
pub(crate) fn at(at: impl FnMut(Gate, &Path) + 'static) {
    AT.with(|slot| *slot.borrow_mut() = Some(Box::new(at)));
}

/// Make the system call of `fault` fail on this thread, until [`clear`].
#[cfg(test)]
pub(crate) fn fail(fault: Fault) {
    FAULT.with(|slot| slot.set(Some(fault)));
}

/// Give `free` as the free space of the state root on this thread, until [`clear`].
#[cfg(test)]
pub(crate) fn give_free(free: u64) {
    FREE.with(|slot| slot.set(Some(Some(free))));
}

/// Make the read of the free space of the state root fail on this thread, until [`clear`].
#[cfg(test)]
pub(crate) fn fail_free() {
    FREE.with(|slot| slot.set(Some(None)));
}

/// Give `euid` as the effective user of this process on this thread, until [`clear`].
#[cfg(test)]
pub(crate) fn give_euid(euid: u32) {
    EUID.with(|slot| slot.set(Some(euid)));
}

/// `PRAGMA temp_store`, `synchronous` and `fullfsync`, as the last hold on this thread read them at its
/// gate `Held`.
#[cfg(test)]
pub(crate) fn pragmas() -> Option<[i64; 3]> {
    HELD_PRAGMAS.with(Cell::get)
}

/// The steps that the rewrites on this thread took since the last call, in order.
#[cfg(test)]
pub(crate) fn steps() -> Vec<&'static str> {
    STEPS.with(|steps| std::mem::take(&mut *steps.borrow_mut()))
}

/// Take back every hook of this thread.
#[cfg(test)]
pub(crate) fn clear() {
    AT.with(|slot| *slot.borrow_mut() = None);
    FAULT.with(|slot| slot.set(None));
    FREE.with(|slot| slot.set(None));
    EUID.with(|slot| slot.set(None));
    HELD_PRAGMAS.with(|slot| slot.set(None));
    STEPS.with(|steps| steps.borrow_mut().clear());
}

#[cfg(test)]
pub(super) fn reach(gate: Gate, root: &Path) {
    // Taken out while it runs, so a hook that rewrites again does not borrow it twice.
    let taken = AT.with(|slot| slot.borrow_mut().take());
    if let Some(mut run) = taken {
        run(gate, root);
        AT.with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.is_none() {
                *slot = Some(run);
            }
        });
    }
}

/// Outside the tests of this crate, no rewrite holds at a gate.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn reach(_: Gate, _: &Path) {}

#[cfg(test)]
pub(super) fn record(step: &'static str) {
    STEPS.with(|steps| steps.borrow_mut().push(step));
}

/// Outside the tests of this crate, nothing records the steps.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn record(_: &'static str) {}

/// Whether the system call of `fault` fails: where a test of this crate asked for it on this
/// thread, or else, in a test build of the binary, for the tests of the start, where
/// `TADORU_TEST_REWRITE_FAULT` names the step, as `PutBack`.
pub(super) fn fails(fault: Fault) -> bool {
    fails_in_this_test(fault) || named_by_the_environment(fault)
}

#[cfg(test)]
fn fails_in_this_test(fault: Fault) -> bool {
    FAULT.with(|slot| slot.get() == Some(fault))
}

#[cfg(not(test))]
fn fails_in_this_test(_: Fault) -> bool {
    false
}

#[cfg(all(debug_assertions, feature = "test-support"))]
fn named_by_the_environment(fault: Fault) -> bool {
    std::env::var("TADORU_TEST_REWRITE_FAULT").is_ok_and(|name| name == format!("{fault:?}"))
}

#[cfg(not(all(debug_assertions, feature = "test-support")))]
fn named_by_the_environment(_: Fault) -> bool {
    false
}

/// The free space that a test gives: `Some(None)` where it makes the read fail.
#[cfg(test)]
pub(super) fn free() -> Option<Option<u64>> {
    FREE.with(Cell::get)
}

/// Outside the tests of this crate, the free space is the one that the system gives.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn free() -> Option<Option<u64>> {
    None
}

/// The effective user that a test gives: a test of this crate on this thread, or else, in a test
/// build of the binary, `TADORU_TEST_REWRITE_EUID`.
pub(super) fn euid() -> Option<u32> {
    euid_of_this_test().or_else(euid_of_the_environment)
}

#[cfg(test)]
fn euid_of_this_test() -> Option<u32> {
    EUID.with(Cell::get)
}

#[cfg(not(test))]
fn euid_of_this_test() -> Option<u32> {
    None
}

#[cfg(all(debug_assertions, feature = "test-support"))]
fn euid_of_the_environment() -> Option<u32> {
    std::env::var("TADORU_TEST_REWRITE_EUID")
        .ok()
        .and_then(|text| text.parse().ok())
}

#[cfg(not(all(debug_assertions, feature = "test-support")))]
fn euid_of_the_environment() -> Option<u32> {
    None
}

/// The hold took the file: the pragmas of `connection`, for [`pragmas`].
#[cfg(test)]
pub(super) fn held_temp_store(connection: &rusqlite::Connection) {
    let read = ["temp_store", "synchronous", "fullfsync"].map(|pragma| {
        connection
            .query_row(&format!("PRAGMA {pragma}"), [], |row| row.get(0))
            .unwrap_or(-1)
    });
    HELD_PRAGMAS.with(|slot| slot.set(Some(read)));
}

/// Outside the tests of this crate, the hold reads no pragma for a test.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn held_temp_store(_: &rusqlite::Connection) {}

/// [`super::aside_name`], with the digest of the file at `copy_path`, for the tests of the start
/// of the binary, which make the files that a publication that stopped leaves. Only a test build
/// has it.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub fn aside_name_for_tests(
    file: &str,
    source: (u64, u64),
    copy: (u64, u64),
    copy_path: &Path,
) -> std::io::Result<String> {
    let digest = blake3::hash(&std::fs::read(copy_path)?)
        .to_hex()
        .to_string();
    Ok(super::aside_name(file, source, copy, &digest))
}
