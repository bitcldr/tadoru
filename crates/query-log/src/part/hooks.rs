//! The faults that the tests of the part give it, on the thread of the test: the next read of a
//! row that fails with a code of SQLite, and the next commit that fails. And by the path of a part,
//! for the writer of a flow: the records whose commit fails, the steps around the commit of a
//! record, the rows that a read of the records decoded, and a step at the take-up of a job.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use rusqlite::Connection;

thread_local! {
    static READ: Cell<Option<i32>> = const { Cell::new(None) };
    static COMMIT: Cell<bool> = const { Cell::new(false) };
    static IN_WRITE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `step` inside the next write of the part on this thread, where the thread holds the mark of
/// the part. Its one test runs only in a build with debug assertions, which stops the fault.
#[cfg(debug_assertions)]
pub(crate) fn inside_the_next_write(step: impl FnOnce() + 'static) {
    IN_WRITE.with(|slot| *slot.borrow_mut() = Some(Box::new(step)));
}

/// The step that a test runs inside a write of the part, once.
pub(super) fn in_write() {
    if let Some(step) = IN_WRITE.with(|slot| slot.borrow_mut().take()) {
        step();
    }
}

/// Make the next read of the rows of the part fail with `code`.
pub(crate) fn fail_next_read(code: i32) {
    READ.set(Some(code));
}

/// Make the commit of the next write of the part fail, so SQLite rolls it back.
pub(crate) fn fail_next_commit() {
    COMMIT.set(true);
}

/// The fault of a read, where a test gave one.
pub(super) fn read() -> rusqlite::Result<()> {
    match READ.take() {
        Some(code) => Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(code),
            None,
        )),
        None => Ok(()),
    }
}

/// Put the fault of a commit on `connection` for its next write, or take it off.
pub(super) fn arm(connection: &mut Connection) -> rusqlite::Result<()> {
    match COMMIT.take() {
        true => connection.commit_hook(Some(|| true)),
        false => connection.commit_hook(None::<fn() -> bool>),
    }
}

/// A step that runs at a record of the part at a path.
type Around = Box<dyn FnMut() + Send>;

/// The faults and the steps of the records of the parts at their paths. The writer runs its
/// records on its own thread, so a fault of the thread of the test does not reach them.
#[derive(Default)]
struct Records {
    /// The steps before and after the commit of each record, by the path of the part.
    around: Vec<(PathBuf, Around, Around)>,
    /// The rows that the last read of the records decoded, by the path of the part.
    decoded: Vec<(PathBuf, usize)>,
    /// The steps at the start of the take-up of a job by the writer, by the path of the part.
    resumes: Vec<(PathBuf, Around)>,
    /// The steps at each ask of a write of the part in the write queue, by the path of the part.
    asks: Vec<(PathBuf, Around)>,
    /// The steps after each write of the part that committed, by the path of the part.
    commits: Vec<(PathBuf, Committed)>,
}

/// A step that runs after a write of the part committed, with the name of the write.
type Committed = Box<dyn FnMut(&str) + Send>;

static RECORDS: Mutex<Option<Records>> = Mutex::new(None);

/// The key of the file at `path`: its path with each link resolved, as SQLite names the file
/// that it opened, or `path` where it does not resolve.
fn key(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn records<T>(each: impl FnOnce(&mut Records) -> T) -> T {
    let mut records = RECORDS.lock().unwrap_or_else(PoisonError::into_inner);
    each(records.get_or_insert_with(Records::default))
}

/// Make the next `count` records of the part at `path` fail.
pub(crate) fn fail_records(path: &Path, count: u32) {
    super::record_faults::fail(path, count);
}

/// Run `before` just before and `after` just after the commit of each record of the part at
/// `path`.
pub(crate) fn around_record(
    path: &Path,
    before: impl FnMut() + Send + 'static,
    after: impl FnMut() + Send + 'static,
) {
    let path = &key(path);
    records(|records| {
        records.around.retain(|(at, _, _)| at != path);
        records
            .around
            .push((path.to_path_buf(), Box::new(before), Box::new(after)));
    });
}

/// The rows that the last read of the records of the part at `path` decoded.
pub(crate) fn decoded_rows(path: &Path) -> Option<usize> {
    let path = &key(path);
    records(|records| {
        records
            .decoded
            .iter()
            .find(|(at, _)| at == path)
            .map(|(_, rows)| *rows)
    })
}

/// Run the step before the commit of a record of the part at `path`, where a test gave one.
pub(super) fn before_record(path: &Path) {
    run_around(path, true);
}

/// Run the step after the commit of a record of the part at `path`, where a test gave one.
pub(super) fn after_record(path: &Path) {
    run_around(path, false);
}

fn run_around(path: &Path, before: bool) {
    let path = &key(path);
    // The step runs with no lock held, so it can read the part.
    let taken = records(|records| {
        let at = records.around.iter().position(|(at, _, _)| at == path)?;
        Some(records.around.swap_remove(at))
    });
    if let Some((at, mut first, mut second)) = taken {
        match before {
            true => first(),
            false => second(),
        }
        records(|records| records.around.push((at, first, second)));
    }
}

/// Keep the rows that a read of the records of the part at `path` decoded.
pub(super) fn decoded(path: &Path, rows: usize) {
    let path = &key(path);
    records(|records| {
        records.decoded.retain(|(at, _)| at != path);
        records.decoded.push((path.to_path_buf(), rows));
    });
}

/// Run `step` at the start of the next take-up of a job by the writer of the part at `path`,
/// before the writer publishes anything of the job.
pub(crate) fn at_resume(path: &Path, step: impl FnMut() + Send + 'static) {
    let path = &key(path);
    records(|records| {
        records.resumes.retain(|(at, _)| at != path);
        records.resumes.push((path.to_path_buf(), Box::new(step)));
    });
}

/// Run the step of the take-up of a job by the writer of the part at `path`, once, where a test
/// gave one.
pub(crate) fn resumed(path: &Path) {
    let path = &key(path);
    let taken = records(|records| {
        let at = records.resumes.iter().position(|(at, _)| at == path)?;
        Some(records.resumes.swap_remove(at))
    });
    if let Some((_, mut step)) = taken {
        step();
    }
}

/// Run `step` at each ask of a write of the part at `path` in the write queue, before the write
/// takes its place there.
pub(crate) fn at_each_ask(path: &Path, step: impl FnMut() + Send + 'static) {
    let path = &key(path);
    records(|records| {
        records.asks.retain(|(at, _)| at != path);
        records.asks.push((path.to_path_buf(), Box::new(step)));
    });
}

/// Run the step of an ask of a write of the part at `path`, where a test gave one.
pub(super) fn asked(path: &Path) {
    let path = &key(path);
    let taken = records(|records| {
        let at = records.asks.iter().position(|(at, _)| at == path)?;
        Some(records.asks.swap_remove(at))
    });
    if let Some((at, mut step)) = taken {
        step();
        records(|records| records.asks.push((at, step)));
    }
}

/// Run `step` after each write of the part at `path` that committed, with the name of the write:
/// `begin`, `reserve` or `record`. It runs on the thread of the write, with no lock held.
pub(crate) fn at_each_commit(path: &Path, step: impl FnMut(&str) + Send + 'static) {
    let path = &key(path);
    records(|records| {
        records.commits.retain(|(at, _)| at != path);
        records.commits.push((path.to_path_buf(), Box::new(step)));
    });
}

/// Run the step of a commit of the write `label` of the part at `path`, where a test gave one.
pub(super) fn committed(path: &Path, label: &str) {
    let path = &key(path);
    let taken = records(|records| {
        let at = records.commits.iter().position(|(at, _)| at == path)?;
        Some(records.commits.swap_remove(at))
    });
    if let Some((at, mut step)) = taken {
        step(label);
        records(|records| records.commits.push((at, step)));
    }
}
