//! The test hooks of the serial witness: the stops of an audited command of `tadoru zone witness`,
//! the lock that the listing takes and the point after its last read, the faults of the seed of a
//! first start, the bounds that a moved text meets, the counts and the refusal of a publish of the
//! lists, the faults of the steps of a restore, and the crashes of a journal writer and of a move
//! of a serial. The module is behind `cfg(test)` or debug assertions with `test-support`, so no
//! release binary holds one. `witness.rs` holds the fallbacks of a build without it, which give
//! what the witness does alone. A hook of the tests of this crate alone has its fallback here too,
//! for a debug build with the feature.

use std::cell::Cell;
#[cfg(test)]
use std::cell::RefCell;
use std::path::Path;

use state::{Owner, SerialWitness, StoreError};

use super::super::CommandError;
#[cfg(all(test, debug_assertions))]
use super::super::ConfigManager;
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub use super::command::WitnessCommandStop;
use super::command::{WitnessCommandError, WitnessCommandStop as Stop};
use super::restore::Step;
use super::serial_move::{MoveCrash, MoveOutcome};
use super::writer::WriterCrash;

/// What the witness of a process holds for the hooks of its seed. Each field is behind the gate of
/// its hook.
#[derive(Default)]
pub(super) struct Seed {
    /// Stop the seed before the mark, as a crash there leaves it.
    #[cfg(test)]
    pub(in crate::command) crash_before_mark: bool,
    /// Fail the write of this batch of the seed, counted from 0, as a disk that fails part way
    /// through the seed fails it.
    #[cfg(all(test, debug_assertions))]
    pub(in crate::command) fail_seed_batch: Option<usize>,
}

/// The hooks of the seed of a witness that opens: none set.
pub(super) fn seed() -> Seed {
    Seed::default()
}

/// Lose the row at `apex` from what `held` holds, as after a reset of it in the store.
#[cfg(all(test, debug_assertions))]
pub(in crate::command) fn forget_row(held: &mut super::Held, apex: &[u8]) {
    held.rows.remove(apex);
}

/// Make the write of the batch of the seed that a test named fail before its commit, through
/// `store`, and count the batches before it.
#[cfg(all(test, debug_assertions))]
pub(super) fn seed_batch_fails(seed: &mut Seed, store: &SerialWitness) {
    match seed.fail_seed_batch {
        Some(0) => store.fail_next_write(),
        Some(left) => seed.fail_seed_batch = Some(left - 1),
        None => {}
    }
}

#[cfg(not(all(test, debug_assertions)))]
#[inline(always)]
pub(super) fn seed_batch_fails(_: &mut Seed, _: &SerialWitness) {}

/// The refusal of a seed that a test stops before its mark.
#[cfg(test)]
pub(super) fn stops_before_mark(seed: &Seed) -> Option<CommandError> {
    seed.crash_before_mark.then(|| {
        CommandError::Storage(StoreError::Refused {
            problem: String::from("the test stops the start before the mark"),
        })
    })
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn stops_before_mark(_: &Seed) -> Option<CommandError> {
    None
}

/// Make the next write of the witness that `manager` holds fail before its commit, for a test
/// outside this module.
#[cfg(all(test, debug_assertions))]
pub(in crate::command) fn fail_next_witness_write_for_tests(manager: &ConfigManager) {
    if let Some(held) = manager.witness_lock().as_ref() {
        held.store.fail_next_write();
    }
}

#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
thread_local! {
    /// The stop of the next audited command of this thread.
    static STOP: Cell<Option<Stop>> = const { Cell::new(None) };
}

/// Stop the next audited command of this thread at `stop`. Only in a build with debug
/// assertions, for the tests of this crate and of the binary: `cargo build --release
/// --all-targets` turns `test-support` on for the binary as well.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub fn stop_next_witness_command_for_tests(stop: Stop) {
    STOP.with(|next| next.set(Some(stop)));
}

/// The stop that the test set for this point, taken.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
fn stop_here(point: Stop) -> bool {
    STOP.with(|next| {
        let here = next.get() == Some(point);
        if here {
            next.set(None);
        }
        here
    })
}

/// The refusal of a crash point that the test set, taken: the command returns it at once, and
/// writes nothing past the point.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub(super) fn crash_here(point: Stop) -> Result<(), WitnessCommandError> {
    match stop_here(point) {
        true => Err(WitnessCommandError::Refused(format!(
            "the test stops the command at {point:?}, as a crash there does"
        ))),
        false => Ok(()),
    }
}

#[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
#[inline(always)]
#[allow(clippy::unnecessary_wraps)]
pub(super) fn crash_here(_: Stop) -> Result<(), WitnessCommandError> {
    Ok(())
}

/// Make the next write of `store` fail before its commit, where a test set the stop `point`.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub(super) fn write_fails_at(store: &SerialWitness, point: Stop) {
    if stop_here(point) {
        store.fail_next_write();
    }
}

#[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
#[inline(always)]
pub(super) fn write_fails_at(_: &SerialWitness, _: Stop) {}

/// Make the next write of `store` commit and then fail, where a test set the stop `point`, and say
/// whether it set it.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub(super) fn fails_after_commit_at(store: &SerialWitness, point: Stop) -> bool {
    let here = stop_here(point);
    if here {
        store.fail_next_write_after_commit();
    }
    here
}

#[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
#[inline(always)]
pub(super) fn fails_after_commit_at(_: &SerialWitness, _: Stop) -> bool {
    false
}

/// Make the next read of `store` fail, where a test set the stop `point`.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub(super) fn read_fails_at(store: &SerialWitness, point: Stop) {
    if stop_here(point) {
        store.fail_next_read();
    }
}

#[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
#[inline(always)]
pub(super) fn read_fails_at(_: &SerialWitness, _: Stop) {}

/// The words of a delete of the copy of a secondary that a test makes fail at the stop `point`, as
/// a full or a read-only disk does.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub(super) fn copy_cleanup_fails(point: Stop) -> Option<String> {
    stop_here(point)
        .then(|| String::from("the test makes the delete fail, as a full or a read-only disk does"))
}

#[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
#[inline(always)]
pub(super) fn copy_cleanup_fails(_: Stop) -> Option<String> {
    None
}

/// The take of the lock of `state_root` by the listing in a test build, in place of the plain
/// take: it tries again for a moment, because a child that another test forks holds the lock
/// until it runs its program.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub(super) fn take_existing(state_root: &Path) -> Option<Result<Owner, StoreError>> {
    Some(state::owner::testing::take_existing(state_root))
}

#[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
#[inline(always)]
pub(super) fn take_existing(_: &Path) -> Option<Result<Owner, StoreError>> {
    None
}

#[cfg(test)]
type AtLastRead = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
thread_local! {
    /// What the next listing of this thread runs after its last read of the stores, with the lock
    /// of the state root still held.
    static AT_LAST_READ: RefCell<Option<AtLastRead>> = const { RefCell::new(None) };
}

/// Run `then` in the next listing of this thread after its last read of the stores, with the state
/// root that it reads.
#[cfg(all(test, debug_assertions))]
pub(in crate::command) fn at_last_read_of_the_listing(then: impl FnOnce(&Path) + 'static) {
    AT_LAST_READ.with(|at| *at.borrow_mut() = Some(Box::new(then)));
}

/// The point after the last read of the stores of a listing of `state_root`, which runs what a
/// test set there, taken.
#[cfg(test)]
pub(super) fn listed(state_root: &Path) {
    if let Some(then) = AT_LAST_READ.with(|at| at.borrow_mut().take()) {
        then(state_root);
    }
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn listed(_: &Path) {}

#[cfg(test)]
thread_local! {
    /// The bound of a file and of the set that the moves of this thread meet, where a test
    /// lowers one.
    pub(in crate::command) static LOWERED: Cell<(Option<u64>, Option<u64>)> =
        const { Cell::new((None, None)) };
}

/// The bound of a file that a test lowered, in place of the bound of the file.
#[cfg(test)]
pub(super) fn lowered_file_bound() -> Option<u64> {
    LOWERED.with(Cell::get).0
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn lowered_file_bound() -> Option<u64> {
    None
}

/// The bound of the set that a test lowered, in place of the bound of the set.
#[cfg(test)]
pub(super) fn lowered_total_bound() -> Option<u64> {
    LOWERED.with(Cell::get).1
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn lowered_total_bound() -> Option<u64> {
    None
}

#[cfg(test)]
thread_local! {
    /// How many times this thread built the owners of a change or of a copy for a publish, so a
    /// test holds that a manager that keeps no list builds none, and that a copy walks its owners.
    pub(in crate::command) static OWNERS_BUILT: Cell<usize> = const { Cell::new(0) };
}

/// Count a build of the owners of a change or of a copy for a publish.
#[cfg(test)]
pub(super) fn owners_built() {
    OWNERS_BUILT.with(|count| count.set(count.get() + 1));
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn owners_built() {}

#[cfg(test)]
thread_local! {
    /// Whether the next publish of lists on this thread is refused, as `Zones::with_published`
    /// refuses a publish that names a zone twice, so a test reaches the way out of a refused
    /// publish.
    pub(in crate::command) static REFUSE_NEXT_PUBLISH: Cell<bool> = const { Cell::new(false) };
}

/// The refusal of the next publish of `named` that a test asked for, taken, as
/// `Zones::with_published` refuses a publish that names its first zone twice.
#[cfg(test)]
pub(super) fn publish_refused(named: &[zone::Published<'_>]) -> Option<zone::PublishError> {
    let refused = REFUSE_NEXT_PUBLISH.with(|refuse| refuse.replace(false));
    named
        .first()
        .filter(|_| refused)
        .map(|first| zone::PublishError::Twice(first.id.clone()))
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn publish_refused(_: &[zone::Published<'_>]) -> Option<zone::PublishError> {
    None
}

/// How the write of a step of a restore fails, each with a real error: a write to `/dev/full`, a
/// database of one page that cannot grow, and an error of the disk that is not a lack of room.
#[cfg(all(test, debug_assertions))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    NoSpace,
    SqliteFull,
    Other,
}

#[cfg(all(test, debug_assertions))]
thread_local! {
    /// Set by a test to make the next write of a step of a restore fail as the fault says.
    pub(super) static FAULT_AT: Cell<Option<(Step, Fault)>> = const { Cell::new(None) };
}

/// The fault that a test set for the step `step` of a restore, as the error of its write, taken.
#[cfg(all(test, debug_assertions))]
pub(super) fn fault(step: Step) -> Result<(), StoreError> {
    use std::io::Write as _;
    let Some((at, how)) = FAULT_AT.with(Cell::get) else {
        return Ok(());
    };
    if at != step {
        return Ok(());
    }
    FAULT_AT.with(|fault| fault.set(None));
    let problem = match how {
        Fault::NoSpace => std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .and_then(|mut full| full.write_all(b"x").and_then(|()| full.flush()))
            .err()
            .map(|error| error.to_string()),
        Fault::SqliteFull => rusqlite::Connection::open_in_memory()
            .and_then(|connection| {
                connection.execute_batch(
                    "PRAGMA max_page_count = 1; CREATE TABLE a (b); CREATE TABLE c (d);",
                )
            })
            .err()
            .map(|error| error.to_string()),
        Fault::Other => Some(std::io::Error::from_raw_os_error(5).to_string()),
    };
    Err(StoreError::Failed {
        operation: "a write of the tests",
        problem: problem.unwrap_or_default(),
    })
}

#[cfg(not(all(test, debug_assertions)))]
#[inline(always)]
#[allow(clippy::unnecessary_wraps)]
pub(super) fn fault(_: Step) -> Result<(), StoreError> {
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Set by a test to stop the next update of this thread after a step, as a crash there does.
    pub(in crate::command) static WRITER_CRASH: Cell<Option<WriterCrash>> =
        const { Cell::new(None) };
}

/// Whether a test stops the update after `step`. The crash is spent.
#[cfg(test)]
pub(in crate::command) fn writer_crashes_after(step: WriterCrash) -> bool {
    WRITER_CRASH.with(|crash| match crash.get() {
        Some(at) if at == step => {
            crash.set(None);
            true
        }
        _ => false,
    })
}

#[cfg(not(test))]
#[inline(always)]
pub(in crate::command) fn writer_crashes_after(_: WriterCrash) -> bool {
    false
}

#[cfg(test)]
thread_local! {
    /// Set by a test to stop the next move of this thread after a step, as a crash there does.
    pub(in crate::command) static CRASH: Cell<Option<MoveCrash>> = const { Cell::new(None) };
}

/// The outcome of a move that a test crashes after `step`, where it does. The crash is spent.
#[cfg(test)]
pub(super) fn move_crashes(step: MoveCrash) -> Option<MoveOutcome> {
    CRASH.with(|crash| match crash.get() {
        Some(at) if at == step => {
            crash.set(None);
            Some(MoveOutcome::Failed(String::from("a test crashes the move")))
        }
        _ => None,
    })
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn move_crashes(_: MoveCrash) -> Option<MoveOutcome> {
    None
}
