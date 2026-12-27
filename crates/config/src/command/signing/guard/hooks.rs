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

thread_local! {
    /// What permits each name to leave the signed state on this thread, for a test of the end of
    /// signing.
    static PERMITTED: std::cell::RefCell<Vec<(dns_proto::Name<'static>, state::Permission)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Permit `name` to leave the signed state on this thread by `permission`, or by nothing.
#[cfg(debug_assertions)]
pub(in crate::command::signing) fn permit(
    name: &dns_proto::Name<'static>,
    permission: Option<state::Permission>,
) {
    PERMITTED.with_borrow_mut(|all| {
        all.retain(|(other, _)| other != name);
        all.extend(permission.map(|permission| (name.clone(), permission)));
    });
}

/// What permits `name` to leave the signed state.
pub(in crate::command::signing) fn permitted(
    name: &dns_proto::Name<'_>,
) -> Option<state::Permission> {
    PERMITTED.with_borrow(|all| {
        let own = all.iter().find(|(other, _)| other == name);
        own.map(|(_, permission)| permission.clone())
    })
}

thread_local! {
    /// What a test does right after the looks permit a name to leave the signed state.
    static JUDGED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Call `f` once, right after the looks permit a name to leave the signed state on this thread.
#[cfg(debug_assertions)]
pub(in crate::command::signing) fn after_judged(f: impl FnOnce() + 'static) {
    JUDGED.set(Some(Box::new(f)));
}

/// The looks permit a name to leave the signed state.
pub(in crate::command::signing) fn judged() {
    if let Some(f) = JUDGED.take() {
        f();
    }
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
