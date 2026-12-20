//! The hooks of the tests in a write of the clock, which only a test build and a debug build with
//! the feature `test-support` hold. A build without them has the fallbacks of `file.rs`, which fail
//! nothing.
//!
//! A test of another crate fails a step of the next write in a state root, on any thread. A test of
//! this crate fails steps on its thread, or stops the process after a step, as a crash there does.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use file_io::file_error::FileError;

use super::WriteStep;

/// The steps that fail next, by state root, on any thread.
static FAILS: Mutex<Vec<(PathBuf, WriteStep)>> = Mutex::new(Vec::new());

/// Make `step` of the next write in `state_root` fail, on any thread.
pub(in crate::zone_clock) fn arm(state_root: &Path, step: WriteStep) {
    if let Ok(mut fails) = FAILS.lock() {
        fails.push((state_root.to_path_buf(), step));
    }
}

/// Whether the next failure armed for `state_root` is `step`, which takes it.
fn take(state_root: &Path, step: WriteStep) -> bool {
    let Ok(mut fails) = FAILS.lock() else {
        return false;
    };
    let Some(at) = fails.iter().position(|(root, _)| root == state_root) else {
        return false;
    };
    let fails_here = fails.get(at).is_some_and(|(_, waiting)| *waiting == step);
    if fails_here {
        fails.remove(at);
    }
    fails_here
}

/// `step` of a write in `state_root` comes next: it fails where a test armed it for that root.
pub(super) fn by_root(state_root: &Path, step: WriteStep) -> std::io::Result<()> {
    match take(state_root, step) {
        true => Err(std::io::Error::other("a step failed in a test")),
        false => Ok(()),
    }
}

/// The failures armed for `state_root` that no write met yet.
pub(in crate::zone_clock) fn left(state_root: &Path) -> usize {
    FAILS.lock().map_or(0, |fails| {
        fails.iter().filter(|(root, _)| root == state_root).count()
    })
}

#[cfg(test)]
thread_local! {
    static FAIL: std::cell::RefCell<std::collections::VecDeque<WriteStep>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
    static STOP: std::cell::Cell<Option<WriteStep>> = const { std::cell::Cell::new(None) };
    static SKIP: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static PASS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static PASSING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static DEAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn fail(steps: &[WriteStep]) {
    FAIL.with(|fail| fail.borrow_mut().extend(steps));
}

#[cfg(test)]
pub(crate) fn crash_after(step: WriteStep) {
    crash_after_skipping(step, 0);
}

#[cfg(test)]
pub(crate) fn crash_after_skipping(step: WriteStep, skip: u32) {
    SKIP.with(|left| left.set(skip));
    STOP.with(|stop| stop.set(Some(step)));
}

#[cfg(test)]
pub(crate) fn fail_after(writes: u32, steps: &[WriteStep]) {
    PASS.with(|pass| pass.set(writes));
    fail(steps);
}

#[cfg(test)]
pub(crate) fn fails_left() -> usize {
    FAIL.with(|fail| fail.borrow().len())
}

#[cfg(test)]
pub(crate) fn revive() {
    STOP.with(|stop| stop.set(None));
    DEAD.with(|dead| dead.set(false));
}

#[cfg(test)]
pub(crate) fn crashed() -> bool {
    DEAD.with(std::cell::Cell::get)
}

/// Outside the tests of this crate, no process crashed in a test.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn crashed() -> bool {
    false
}

#[cfg(test)]
fn refused(path: &Path, why: &str) -> FileError {
    FileError::unwritable(path, &std::io::Error::other(why.to_owned()))
}

/// `step` of a write comes next: it fails where a test of this thread asked for it.
#[cfg(test)]
pub(super) fn io(step: WriteStep) -> std::io::Result<()> {
    if crashed() {
        return Err(std::io::Error::other("the process crashed in a test"));
    }
    // Each write starts at the step `Write`, and a move aside at `Aside`.
    match step {
        WriteStep::Write => {
            let passes = PASS.with(|pass| pass.replace(pass.get().saturating_sub(1))) > 0;
            PASSING.with(|passing| passing.set(passes));
        }
        WriteStep::Aside => PASSING.with(|passing| passing.set(false)),
        _ => {}
    }
    if PASSING.with(std::cell::Cell::get) {
        return Ok(());
    }
    let fails = FAIL.with(|fail| {
        let mut fail = fail.borrow_mut();
        let fails = fail.front() == Some(&step);
        if fails {
            fail.pop_front();
        }
        fails
    });
    match fails {
        true => Err(std::io::Error::other("a step failed in a test")),
        false => Ok(()),
    }
}

/// Outside the tests of this crate, no step fails on this thread.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn io(_: WriteStep) -> std::io::Result<()> {
    Ok(())
}

/// `step` of a write at `path` is done: the process stops here where a test asked for it.
#[cfg(test)]
pub(super) fn after(step: WriteStep, path: &Path) -> Result<(), FileError> {
    if STOP.with(std::cell::Cell::get) == Some(step)
        && SKIP.with(|left| left.replace(left.get().saturating_sub(1))) > 0
    {
        return Ok(());
    }
    if STOP.with(std::cell::Cell::get) == Some(step) {
        DEAD.with(|dead| dead.set(true));
        return Err(refused(path, "the process crashed in a test"));
    }
    Ok(())
}

/// Outside the tests of this crate, no step stops the process.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn after(_: WriteStep, _: &Path) -> Result<(), FileError> {
    Ok(())
}
