//! The hooks of a change of records: the zone that a change planned, the steps of a test before
//! the admission of a row, before the start of a landing and after its version, the crash or the
//! panic after a step of a landing, an append moved one place past its row, a version that is not
//! known, and the faults of a settlement and of the witness of an owed `applied`.

use std::cell::{Cell, RefCell};

use state::JournalPlace;

use crate::command::ConfigManager;
use crate::command::journal::record_submit::LandStep;

/// What a test runs once under the lock at a step of a change, as another writer of the ledger
/// would.
pub(in crate::command) type BeforeAdmission = Box<dyn FnOnce(&ConfigManager)>;

/// A fault that a test puts in the next settlement of its thread.
#[derive(Debug, Clone, Copy)]
pub(in crate::command) enum Fault {
    /// The first settlement commits, and its call answers with an error.
    AfterCommit,
    /// The first settlement does not reach the ledger. The second does.
    FirstFails,
    /// Neither settlement reaches the ledger.
    BothFail,
}

thread_local! {
    /// The zone that the last change of this thread planned, so a test reads what the engine
    /// made of the settings before the append.
    pub(in crate::command) static PLANNED: RefCell<Option<zone::Zone>> = const { RefCell::new(None) };
    /// What a test runs once under the lock, after the bases of the journals and before the
    /// admission of the row, or before the start of a row that writes no journal, as another
    /// writer of the ledger would.
    pub(in crate::command) static BEFORE_ADMISSION: RefCell<Option<BeforeAdmission>> =
        const { RefCell::new(None) };
    /// Set by a test to move the next append of a change one place past its row, which the
    /// journal refuses as no check before the row foresaw.
    pub(in crate::command) static APPEND_ASTRAY: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to make the next version after a change not known.
    pub(in crate::command) static NO_VERSION: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to end the next landing right after a step, as a crash of the process
    /// leaves it: nothing after the step is written, and the test drops the manager.
    pub(in crate::command) static CRASH_AFTER: Cell<Option<LandStep>> = const { Cell::new(None) };
    /// Set by a test to make the next landing panic right after a step, as a defect of this build
    /// would, so the test sees what the catch of the change holds.
    pub(in crate::command) static PANIC_AFTER: Cell<Option<LandStep>> = const { Cell::new(None) };
    /// What a test runs once after the version of a landing is read and before its settlement,
    /// under the lock, as a reader of the view would see the zone then.
    pub(in crate::command) static AFTER_VERSION: RefCell<Option<BeforeAdmission>> =
        const { RefCell::new(None) };
    /// What a test runs once after the journal of a landing is made and before its start, as
    /// another writer of the ledger would.
    pub(in crate::command) static BEFORE_START: RefCell<Option<BeforeAdmission>> =
        const { RefCell::new(None) };
    /// The fault of the next settlement of this thread.
    pub(in crate::command) static FAULT: Cell<Option<Fault>> = const { Cell::new(None) };
    /// Set by a test to make the next witness of an owed `applied` fail.
    pub(in crate::command) static FAULT_WITNESS: Cell<bool> = const { Cell::new(false) };
}

/// Keep `zone`, the zone that a change planned, for a test ([`PLANNED`]).
pub(in crate::command) fn planned(zone: &zone::Zone) {
    PLANNED.with(|planned| planned.replace(Some(zone.clone())));
}

/// Run what a test asked to run before the admission of a row in `manager` ([`BEFORE_ADMISSION`]).
pub(in crate::command) fn before_admission(manager: &ConfigManager) {
    if let Some(before) = BEFORE_ADMISSION.with(|hook| hook.borrow_mut().take()) {
        before(manager);
    }
}

/// Run what a test asked to run before the start of a landing in `manager` ([`BEFORE_START`]).
pub(in crate::command) fn before_start(manager: &ConfigManager) {
    if let Some(before_start) = BEFORE_START.with(|hook| hook.borrow_mut().take()) {
        before_start(manager);
    }
}

/// Run what a test asked to run after the version of a landing in `manager` ([`AFTER_VERSION`]).
pub(in crate::command) fn after_version(manager: &ConfigManager) {
    if let Some(after_version) = AFTER_VERSION.with(|hook| hook.borrow_mut().take()) {
        after_version(manager);
    }
}

/// The detail of a landing that a test crashes after `step` ([`CRASH_AFTER`]), which it spends. A
/// landing that a test asked to panic there ([`PANIC_AFTER`]) panics.
pub(in crate::command) fn crash_after(step: LandStep) -> Option<&'static str> {
    if PANIC_AFTER.with(|panic| panic.get() == Some(step)) {
        PANIC_AFTER.with(|panic| panic.set(None));
        panic!("a panic of a test after {step:?}");
    }
    CRASH_AFTER.with(|crash| {
        let now = crash.get() == Some(step);
        if now {
            crash.set(None);
        }
        now.then_some("a crash of a test")
    })
}

/// The place that the append of a change aims at: `intended`, or the place after it where a test
/// moves the append astray ([`APPEND_ASTRAY`]).
pub(in crate::command) fn aimed(intended: JournalPlace) -> JournalPlace {
    let mut aimed = intended;
    if APPEND_ASTRAY.with(|astray| astray.replace(false)) {
        aimed.sequence += 1;
    }
    aimed
}

/// Whether the version after a change stays known, which a test turns off once
/// ([`NO_VERSION`]).
pub(in crate::command) fn version_kept() -> bool {
    !NO_VERSION.with(|none| none.replace(false))
}

/// The error of a fault of a test.
pub(in crate::command) fn fault_error() -> state::StoreError {
    state::StoreError::Failed {
        operation: "settling a record change",
        problem: String::from("a fault of a test"),
    }
}

/// The fault of one settlement, taken once for both of its calls ([`FAULT`]).
#[derive(Debug, Clone, Copy)]
pub(in crate::command) struct Planted(Option<Fault>);

/// The fault that a test puts in the next settlement, which it spends.
pub(in crate::command) fn fault() -> Planted {
    Planted(FAULT.with(Cell::take))
}

/// The error of the `first` or the second call of a settlement that the fault keeps from the
/// ledger.
pub(in crate::command) fn fails_before(
    fault: Planted,
    first: bool,
) -> Result<(), state::StoreError> {
    match (fault.0, first) {
        (Some(Fault::FirstFails), true) | (Some(Fault::BothFail), _) => Err(fault_error()),
        _ => Ok(()),
    }
}

/// The error of the first call of a settlement that committed as `settled`, where the fault
/// answers it with an error.
pub(in crate::command) fn fails_after<T>(
    fault: Planted,
    first: bool,
    settled: &Result<T, state::StoreError>,
) -> Result<(), state::StoreError> {
    match (fault.0, first, settled) {
        (Some(Fault::AfterCommit), true, Ok(_)) => Err(fault_error()),
        _ => Ok(()),
    }
}

/// The error of the witness of an owed `applied` that a test fails ([`FAULT_WITNESS`]).
pub(in crate::command) fn witness_fails() -> Result<(), state::StoreError> {
    match FAULT_WITNESS.with(|fault| fault.replace(false)) {
        true => Err(fault_error()),
        false => Ok(()),
    }
}
