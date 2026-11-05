//! What a test does inside a rewrite on its own thread: hold it at a gate, record its steps, make a
//! system call of a step fail, and give the free space.

use std::cell::{Cell, RefCell};
use std::path::Path;

use super::{Fault, Gate};

/// What a test runs at a gate, given the gate and the state root.
pub(crate) type AtGate = Box<dyn FnMut(Gate, &Path)>;

thread_local! {
    static AT: RefCell<Option<AtGate>> = const { RefCell::new(None) };
    static STEPS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    static FAULT: Cell<Option<Fault>> = const { Cell::new(None) };
    static FREE: Cell<Option<Option<u64>>> = const { Cell::new(None) };
    static EUID: Cell<Option<u32>> = const { Cell::new(None) };
    static TEMP_STORE: Cell<Option<i64>> = const { Cell::new(None) };
}

/// Run `at` at each gate of the rewrites on this thread, until [`clear`].
pub(crate) fn at(at: impl FnMut(Gate, &Path) + 'static) {
    AT.with(|slot| *slot.borrow_mut() = Some(Box::new(at)));
}

/// Make the system call of `fault` fail on this thread, until [`clear`].
pub(crate) fn fail(fault: Fault) {
    FAULT.with(|slot| slot.set(Some(fault)));
}

/// Give `free` as the free space of the state root on this thread, until [`clear`].
pub(crate) fn give_free(free: u64) {
    FREE.with(|slot| slot.set(Some(Some(free))));
}

/// Make the read of the free space of the state root fail on this thread, until [`clear`].
pub(crate) fn fail_free() {
    FREE.with(|slot| slot.set(Some(None)));
}

/// Give `euid` as the effective user of this process on this thread, until [`clear`].
pub(crate) fn give_euid(euid: u32) {
    EUID.with(|slot| slot.set(Some(euid)));
}

/// The `PRAGMA temp_store` that the last hold on this thread read at its gate `Held`.
pub(crate) fn temp_store() -> Option<i64> {
    TEMP_STORE.with(Cell::get)
}

/// The steps that the rewrites on this thread took since the last call, in order.
pub(crate) fn steps() -> Vec<&'static str> {
    STEPS.with(|steps| std::mem::take(&mut *steps.borrow_mut()))
}

/// Take back every hook of this thread.
pub(crate) fn clear() {
    AT.with(|slot| *slot.borrow_mut() = None);
    FAULT.with(|slot| slot.set(None));
    FREE.with(|slot| slot.set(None));
    EUID.with(|slot| slot.set(None));
    TEMP_STORE.with(|slot| slot.set(None));
    STEPS.with(|steps| steps.borrow_mut().clear());
}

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

pub(super) fn record(step: &'static str) {
    STEPS.with(|steps| steps.borrow_mut().push(step));
}

pub(super) fn fails(fault: Fault) -> bool {
    FAULT.with(|slot| slot.get() == Some(fault))
}

/// The free space that a test gives: `Some(None)` where it makes the read fail.
pub(super) fn free() -> Option<Option<u64>> {
    FREE.with(Cell::get)
}

pub(super) fn euid() -> Option<u32> {
    EUID.with(Cell::get)
}

pub(super) fn held_temp_store(value: i64) {
    TEMP_STORE.with(|slot| slot.set(Some(value)));
}
