//! A file that ends inside a page: the one error of SQLite that names the disk and is damage of
//! the file.
//!
//! SQLite gives `SQLITE_IOERR_SHORT_READ` where a direct read of a page reaches the end of the file
//! before the length that it asked for, as the read of a whole overflow page in the middle of a
//! chain does. The header of such a file counts a page that the file holds only in part, so each
//! direct read of that page gives the same answer at every retry. A read through the page cache
//! fills the rest of the page with zeros and goes on, so `integrity_check` can pass over such a
//! file. Every other I/O error, such as a read that the disk fails, says nothing of the file, and
//! a retry can read it.

/// The words of a file that ends inside a page, in place of those of SQLite, which name the disk.
pub(crate) const CUT: &str = "the file ends before the pages that its header counts";

/// Whether `error` is a read that reached the end of a file that its header counts as longer.
pub(crate) fn is_cut(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(failure, _)
            if failure.extended_code == rusqlite::ffi::SQLITE_IOERR_SHORT_READ
    )
}

/// The words of `error`: [`CUT`] for a file that ends inside a page, else those of SQLite.
pub(crate) fn words(error: &rusqlite::Error) -> String {
    match is_cut(error) {
        true => String::from(CUT),
        false => error.to_string(),
    }
}

/// The end of a read transaction on `connection`, after a read that took every row where `whole`.
/// Then the error of its `COMMIT` is the error of the read. Where the read failed, or found damage,
/// the answer of the read wins: an I/O error such as a file that ends inside a page can end the
/// transaction itself, and the `COMMIT` then fails with no transaction, which says nothing of the
/// file. The transaction ends either way, so the next read begins its own.
pub(crate) fn read_ended(connection: &rusqlite::Connection, whole: bool) -> rusqlite::Result<()> {
    if whole {
        return connection.execute_batch("COMMIT");
    }
    if !connection.is_autocommit() {
        // Only a read transaction ends: nothing of the file changes, so its error says nothing.
        let _ = connection.execute_batch("ROLLBACK");
    }
    Ok(())
}

/// The failure of a read that a test asks for: of this crate, and of the binary, which cannot make
/// a disk fail.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub(crate) mod hooks {
    use std::cell::RefCell;

    use rusqlite::Connection;
    use sqlite_base::part::Part;

    thread_local! {
        /// The name of a schema and the extended code of SQLite with which the next attach of a
        /// database under that name fails.
        static ATTACH_FAILS: RefCell<Option<(String, i32)>> = const { RefCell::new(None) };
        /// The name of the part and the extended code of SQLite with which the next read of the
        /// rows of that part from a state file fails.
        static READ_FAILS: RefCell<Option<(String, i32)>> = const { RefCell::new(None) };
    }

    /// Make the next read of the rows of the part named `part` on this thread, from a state file
    /// or a copy of one for a check or a build, fail once with the extended code `code` of SQLite,
    /// as a disk that fails a read makes it fail. A read of a part of an archive, or of a copy of
    /// one in the stage of a restore, is left alone.
    pub(crate) fn fail_the_next_read_of_rows(part: &str, code: i32) {
        READ_FAILS.with(|fails| *fails.borrow_mut() = Some((part.to_owned(), code)));
    }

    /// Make the next attach on this thread of a database under the schema `name` fail once with
    /// the extended code `code` of SQLite, as a disk that fails the read of its header makes it
    /// fail.
    pub(crate) fn fail_the_next_attach(name: &str, code: i32) {
        ATTACH_FAILS.with(|fails| *fails.borrow_mut() = Some((name.to_owned(), code)));
    }

    /// The point before an attach under the schema `name`: the failure that a test asked for, once.
    pub(crate) fn attaching(name: &str) -> rusqlite::Result<()> {
        let failing = ATTACH_FAILS.with(|fails| {
            let mut fails = fails.borrow_mut();
            match fails.as_ref() {
                Some((failing, _)) if failing == name => fails.take(),
                _ => None,
            }
        });
        match failing {
            Some((_, code)) => Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(code),
                None,
            )),
            None => Ok(()),
        }
    }

    /// The point before a read of the rows of `part` from the schema `from` of `connection`: the
    /// failure that a test asked for, once.
    pub(crate) fn reading_rows(
        connection: &Connection,
        part: Part,
        from: &str,
    ) -> rusqlite::Result<()> {
        let Some((failing, code)) = READ_FAILS.with(|fails| fails.borrow().clone()) else {
            return Ok(());
        };
        // The connection of a store runs under an authorizer that refuses the pragma, and its
        // file is the main one.
        let file: String = match from {
            "main" => connection.path().unwrap_or_default().to_owned(),
            _ => connection.query_row(
                "SELECT file FROM pragma_database_list WHERE name = ?1",
                [from],
                |row| row.get(0),
            )?,
        };
        // The file of the node, or a copy of it for a check or a build, and not a part of the
        // archive, which a restore stages, with the copy of its witness, in a folder of its own.
        let of_the_node = !std::path::Path::new(&file).components().any(|part| {
            part.as_os_str()
                .to_string_lossy()
                .starts_with(crate::backup::staging::RESTORE_PREFIX)
        });
        if failing != part.name() || !of_the_node {
            return Ok(());
        }
        READ_FAILS.with(|fails| fails.borrow_mut().take());
        Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(code),
            None,
        ))
    }
}

/// A build without the hooks of the tests: each read goes to SQLite.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
pub(crate) mod hooks {
    #[inline(always)]
    pub(crate) fn attaching(_: &str) -> rusqlite::Result<()> {
        Ok(())
    }

    #[inline(always)]
    pub(crate) fn reading_rows(
        _: &rusqlite::Connection,
        _: sqlite_base::part::Part,
        _: &str,
    ) -> rusqlite::Result<()> {
        Ok(())
    }
}
