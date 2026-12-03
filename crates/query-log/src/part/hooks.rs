//! The faults that the tests of the part give it, on the thread of the test: the next read of a
//! row that fails with a code of SQLite, and the next commit that fails.

use std::cell::Cell;

use rusqlite::Connection;

thread_local! {
    static READ: Cell<Option<i32>> = const { Cell::new(None) };
    static COMMIT: Cell<bool> = const { Cell::new(false) };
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
