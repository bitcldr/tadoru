//! The hold of a store, its copy, the check of the copy and its rename (ADR-330, the steps of
//! `08-state-stores.md`, "The rewrite with the server stopped").

use std::os::fd::OwnedFd;

use rusqlite::{Connection, OpenFlags};
use rustix::fs::OFlags;

use super::check::{check, live_bytes, schema};
use super::{
    COPY_SUFFIX, Fault, Flush, Gate, Left, Look, Rewritten, Root, Spec, aside_name, copy_needed,
    digest_of, fault, gate, identity_of, refusal, size_in_words, step, untouched,
};
use crate::error::StoreError;
use crate::open::{DATABASE_MODE, rustix_mode};

/// Whether SQLite answered that another connection holds the file.
pub(super) fn busy(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}

/// The words of a failure of SQLite while the store is held.
fn sqlite_words(what: &str, error: &rusqlite::Error) -> String {
    match busy(error) {
        true => String::from(
            "something else has it open, such as the sqlite3 shell or another program. Close \
             it, and run this again",
        ),
        false => format!("{what}: {error}"),
    }
}

/// The refusal of a failure of the first read of `file`, which `what` did: unchanged where another
/// connection holds the file, which SQLite answers before it changes a byte, and the same rows for
/// any other failure, which can come after the fold began.
fn first_read(file: &'static str, what: &str, error: &rusqlite::Error) -> StoreError {
    let left = match busy(error) {
        true => Left::Unchanged,
        false => Left::SameRows,
    };
    refusal(file, left, sqlite_words(what, error))
}

/// The copy, from its make to its rename. Dropped before the rename, it deletes the copy where the
/// name still names it, and its journal.
struct Output<'r> {
    root: &'r Root,
    name: String,
    handle: OwnedFd,
    identity: (u64, u64),
}

impl Output<'_> {
    /// Whether the name of the copy names the file that this rewrite made.
    fn named(&self) -> Result<bool, String> {
        Ok(self.root.identity_at(&self.name)? == Some(self.identity))
    }
}

impl Drop for Output<'_> {
    fn drop(&mut self) {
        if self.named().unwrap_or(false) {
            let _ = self.root.unlink(&self.name);
        }
        let _ = self.root.unlink(&format!("{}-journal", self.name));
    }
}

/// Rewrite the store of `spec`, which `look` looked at, under the claim of the state root.
pub(crate) fn rewrite_spec(root: &Root, spec: &Spec, look: &Look) -> Result<Rewritten, StoreError> {
    let file = spec.file;
    let unchanged = |problem: String| refusal(file, Left::Unchanged, problem);
    let same = |problem: String| refusal(file, Left::SameRows, problem);

    // The root and the file are the ones that the look saw.
    root.still().map_err(unchanged)?;
    if root.identity_at(file).map_err(unchanged)? != Some(look.identity) {
        return Err(unchanged(String::from(
            "it was replaced since the rewrite looked at it",
        )));
    }

    // The hold. No create, and no link at the name.
    let source = root.sqlite_path(file).map_err(unchanged)?;
    let connection = Connection::open_with_flags(
        &source,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|error| unchanged(format!("opening it: {error}")))?;
    // Before the first read, which the setting of `synchronous` makes: the exclusive locking mode
    // of the main file alone, so the first read takes the lock of the file and keeps it. `main.`
    // keeps it off the copy that `VACUUM INTO` and `ATTACH` open, whose journal then goes at each
    // commit. No temporary file of SQLite, and each write of the fold flushed.
    connection
        .execute_batch(
            "PRAGMA main.locking_mode = EXCLUSIVE;
             PRAGMA temp_store = MEMORY;
             PRAGMA main.synchronous = FULL;",
        )
        .and_then(|()| connection.busy_timeout(std::time::Duration::ZERO))
        .map_err(|error| first_read(file, "setting up the connection", &error))?;
    step("fold");
    let mode: String = connection
        .query_row("PRAGMA main.journal_mode = TRUNCATE", [], |row| row.get(0))
        .map_err(|error| first_read(file, "leaving write-ahead logging", &error))?;
    if !mode.eq_ignore_ascii_case("truncate") {
        return Err(same(format!(
            "it would not leave write-ahead logging, and reports {mode:?}. Something else may \
             have it open. Close it, and run this again"
        )));
    }
    // A file that was in rollback-journal mode already holds a shared lock now, and this takes the
    // exclusive one, which the exclusive locking mode keeps after the commit.
    connection
        .execute_batch("BEGIN EXCLUSIVE; COMMIT;")
        .map_err(|error| same(sqlite_words("taking the file", &error)))?;
    // The mode of auto-vacuum that `VACUUM INTO` gives the copy. Where the source has pointer maps
    // already, SQLite writes the mode into the source too, so this comes before its journal goes.
    connection
        .execute_batch("PRAGMA main.auto_vacuum = INCREMENTAL")
        .map_err(|error| same(sqlite_words("asking for auto-vacuum", &error)))?;
    #[cfg(test)]
    if let Ok(store) = connection.query_row("PRAGMA temp_store", [], |row| row.get(0)) {
        super::hooks::held_temp_store(store);
    }
    gate(Gate::Held, root);
    root.still().map_err(same)?;
    if root.identity_at(file).map_err(same)? != Some(look.identity) {
        return Err(same(String::from(
            "it was replaced while the rewrite took it",
        )));
    }
    // Nothing else can open a log or a journal of the file while it is held. The journal is the
    // one of this connection, of 0 bytes, and it goes now, so no file with its name stands at the
    // rename (see the module).
    for side in ["-shm", "-journal"] {
        root.unlink(&format!("{file}{side}")).map_err(same)?;
    }
    if root.stat(&format!("{file}-wal")).map_err(same)?.is_some() {
        return Err(same(String::from(
            "its write-ahead log is still there after the fold",
        )));
    }
    // SQLite deleted the log with no flush of the directory, and its own flush at the make of the
    // journal ignores a failure. A log that a power cut brought back beside the new file would be
    // read over it, so the unlinks are on the disk before the copy can take the name (RW-004).
    root.flush(Flush::Source).map_err(same)?;

    // The schema of this build, and the store that the name says.
    schema(&connection, spec).map_err(same)?;

    // The room, with the figures of now.
    let live = live_bytes(&connection, "main").map_err(same)?;
    let needed = copy_needed(live);
    let free = root.free_bytes().map_err(|error| same(error.to_string()))?;
    if needed > free {
        return Err(same(room_words(root, needed, free)));
    }

    // The copy, made empty here at 0600, and its handle kept to the rename.
    let name = format!("{file}{COPY_SUFFIX}");
    if root.stat(&name).map_err(same)?.is_some() {
        return Err(same(format!("{name} came while the rewrite ran")));
    }
    let handle = rustix::fs::openat(
        &root.handle,
        name.as_str(),
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        rustix_mode(DATABASE_MODE),
    )
    .map_err(|error| same(format!("making {name}: {}", std::io::Error::from(error))))?;
    rustix::fs::fchmod(&handle, rustix_mode(DATABASE_MODE))
        .map_err(|error| same(format!("narrowing {name}: {}", std::io::Error::from(error))))?;
    let identity = rustix::fs::fstat(&handle)
        .map(|stat| identity_of(&stat))
        .map_err(|error| same(format!("reading {name}: {}", std::io::Error::from(error))))?;
    let mut copy = Output {
        root,
        name,
        handle,
        identity,
    };
    let output = root.sqlite_path(&copy.name).map_err(same)?;
    let unswapped = |copy: &Output<'_>| -> Result<(), StoreError> {
        root.still().map_err(same)?;
        match copy.named().map_err(same)? {
            true => Ok(()),
            false => Err(same(format!(
                "{} was replaced while the rewrite ran",
                copy.name
            ))),
        }
    };

    // The copy, with auto-vacuum.
    step("copy");
    connection
        .execute("VACUUM main INTO ?1", [&output])
        .map(drop)
        .map_err(|error| match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DiskFull) => same(room_words(root, needed, free)),
            _ => same(sqlite_words("copying it", &error)),
        })?;
    gate(Gate::Copied, root);
    unswapped(&copy)?;

    // The copy, attached to the held connection, and what the copy forgets.
    connection
        .execute("ATTACH ?1 AS out", [&output])
        .map_err(|error| same(sqlite_words("opening the copy", &error)))?;
    let checked = (|| {
        unswapped(&copy)?;
        step("prepare");
        if spec.lists {
            let forgot = connection
                .execute(
                    "UPDATE out.stats_lists_pages SET known = 0, epoch = epoch + 1 WHERE id = 1",
                    [],
                )
                .map_err(|error| same(sqlite_words("preparing the copy", &error)))?;
            if forgot != 1 {
                return Err(same(String::from(
                    "the copy holds no count of the pages of the lists",
                )));
            }
        }
        // The check, on the held connection, which alone can read the source.
        step("check");
        check(&connection, spec).map_err(|problem| {
            same(format!(
                "the copy did not pass its check ({problem}), so it is deleted"
            ))
        })
    })();
    let detached = connection.execute_batch("DETACH out");
    checked?;
    detached.map_err(|error| same(sqlite_words("closing the copy", &error)))?;
    if root
        .stat(&format!("{}-journal", copy.name))
        .map_err(same)?
        .is_some()
    {
        return Err(same(String::from("the journal of the copy is still there")));
    }
    gate(Gate::Checked, root);

    // The copy is on the disk before its name can be the store's.
    fault(Fault::SyncOutput)
        .and_then(|()| {
            step("sync-output");
            rustix::fs::fsync(&copy.handle)
        })
        .map_err(|error| {
            same(format!(
                "flushing the copy: {}",
                std::io::Error::from(error)
            ))
        })?;
    gate(Gate::Synced, root);

    // The publication. The name of the store still names the held file, and no side file of it
    // stands. Another process can still put a file at the name between this check and the
    // rename, so the copy takes the name by an exchange: the file that had the name is held aside,
    // and goes only where it is the held file. A file of another process goes back to its name,
    // with its rows (RW-001, RW-R2-001).
    unswapped(&copy)?;
    if root.identity_at(file).map_err(same)? != Some(look.identity) {
        return Err(same(String::from(
            "it was replaced while the rewrite ran, so the copy does not take its name",
        )));
    }
    for side in ["-wal", "-shm", "-journal"] {
        if root.stat(&format!("{file}{side}")).map_err(same)?.is_some() {
            return Err(same(format!("{file}{side} came while the rewrite ran")));
        }
    }
    // The digest of the copy as it was checked and flushed, which the aside name keeps, so the
    // copy is discarded later only where nobody wrote it since (RW-R3-002).
    let digest = digest_of(&copy.handle).map_err(same)?;
    gate(Gate::Publishing, root);
    // The copy first takes the aside name, which names the held file and the copy, so a sweep
    // after a crash at any step below tells the three files apart. A name that something else
    // took is not replaced (RW-R3-004).
    let aside = aside_name(file, look.identity, copy.identity, &digest);
    step("aside");
    rustix::fs::renameat_with(
        &root.handle,
        copy.name.as_str(),
        &root.handle,
        aside.as_str(),
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(|error| match error {
        rustix::io::Errno::EXIST => same(format!(
            "{aside} is there already, which this rewrite did not make, so the copy does not take \
             that name"
        )),
        error => same(format!(
            "moving the copy aside: {}",
            std::io::Error::from(error)
        )),
    })?;
    copy.name = aside;
    fault(Fault::Rename)
        .and_then(|()| {
            step("rename");
            rustix::fs::renameat_with(
                &root.handle,
                copy.name.as_str(),
                &root.handle,
                file,
                rustix::fs::RenameFlags::EXCHANGE,
            )
        })
        .map_err(|error| {
            same(format!(
                "exchanging the copy with the store: {}",
                std::io::Error::from(error)
            ))
        })?;
    gate(Gate::Exchanged, root);
    let published = fault(Fault::StatAfterRename)
        .map_err(|error| format!("{file}: {}", std::io::Error::from(error)))
        .and_then(|()| Ok((root.identity_at(file)?, root.identity_at(&copy.name)?)));
    let after_bytes = rustix::fs::fstat(&copy.handle)
        .map(|stat| u64::try_from(stat.st_size).unwrap_or(0))
        .unwrap_or(0);
    match published {
        Ok((Some(named), Some(displaced)))
            if named == copy.identity && displaced == look.identity =>
        {
            // The old file, which this connection still holds: it goes with the close.
            root.unlink(&copy.name)
                .map_err(|problem| refusal(file, Left::Unknown, problem))?;
        }
        Ok((Some(named), Some(_))) if named == copy.identity => {
            // A file of another process had the name. It goes back only where the copy, which had
            // the name since the exchange, still holds what was checked, under a lock of SQLite
            // that lasts until the copy is deleted (RW-R3-002). Otherwise both files stay.
            let lock = match untouched(root, file, &digest) {
                Ok(Some(lock)) => lock,
                Ok(None) | Err(_) => {
                    let _ = root.flush(Flush::Rename);
                    return Err(refusal(
                        file,
                        Left::Unknown,
                        format!(
                            "it was replaced while the rewrite ran, and the copy that took its \
                             name since may hold changes, so both are kept: the copy as {file}, \
                             and the file that replaced it as {}. Look at both, keep the one \
                             that holds the rows you need under the name {file}, and delete \
                             the other",
                            copy.name
                        ),
                    ));
                }
            };
            let put_back = fault(Fault::PutBack).and_then(|()| {
                rustix::fs::renameat_with(
                    &root.handle,
                    copy.name.as_str(),
                    &root.handle,
                    file,
                    rustix::fs::RenameFlags::EXCHANGE,
                )
            });
            if put_back.is_ok() && copy.named().unwrap_or(false) {
                let _ = root.unlink(&copy.name);
            }
            drop(lock);
            let _ = root.flush(Flush::Rename);
            return Err(match put_back {
                Ok(()) => same(String::from(
                    "it was replaced while the rewrite ran, and the file that replaced it is \
                     back at its name, with its rows",
                )),
                Err(error) => refusal(
                    file,
                    Left::Unknown,
                    format!(
                        "it was replaced while the rewrite ran, and putting that file back \
                         failed ({}). It is {}. Run the rewrite again, which puts it back",
                        std::io::Error::from(error),
                        copy.name
                    ),
                ),
            });
        }
        Ok(_) => {
            let _ = root.flush(Flush::Rename);
            return Err(refusal(
                file,
                Left::Unchecked,
                "after the exchange, its name does not point at the checked copy",
            ));
        }
        // The exchange ran, so the flush of the directory is still owed, whatever the read said.
        Err(problem) => {
            let _ = root.flush(Flush::Rename);
            return Err(refusal(
                file,
                Left::Unknown,
                format!("reading its name after the exchange: {problem}"),
            ));
        }
    }
    gate(Gate::Renamed, root);

    // The rename outlives a power cut, then the old file goes with its lock.
    root.flush(Flush::Rename)
        .map_err(|problem| refusal(file, Left::Unflushed, problem))?;
    step("close");
    drop(connection);
    drop(copy);
    Ok(Rewritten {
        file,
        before_bytes: look.main_bytes.saturating_add(look.wal_bytes),
        after_bytes,
        auto_vacuum: look.auto_vacuum,
    })
}

/// The refusal for want of room, with both figures, which are estimates.
fn room_words(root: &Root, needed: u64, free: u64) -> String {
    format!(
        "the rewrite needs about {} free in {}, and {} is free. Free some space, or leave this \
         store out with --only",
        size_in_words(needed),
        root.path.display(),
        size_in_words(free)
    )
}
