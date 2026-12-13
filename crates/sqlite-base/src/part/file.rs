//! The make of the state file, the open of a part, and the migration of a part.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension as _};

use super::{
    APPLICATION_ID, FILE, JOURNAL_SIZE_LIMIT, MARKER, MARKER_NEW, PAGE_SIZE, Part, SCHEMA_PARTS,
    header,
};
use crate::error::StoreError;
use crate::open::{Durability, MIGRATION_CACHE_KIB, MIGRATION_WAIT, Migration, flags, resolved};

/// The target of the events here.
const TARGET: &str = "state::open";

/// The statements of the make of `schema_parts`.
const SCHEMA_PARTS_TABLE: &str = "CREATE TABLE schema_parts (
        part    TEXT PRIMARY KEY NOT NULL CHECK (length(part) BETWEEN 1 AND 32),
        version INTEGER NOT NULL CHECK (version >= 1)
    ) STRICT, WITHOUT ROWID";

/// How a connection of a part waits for the write lock of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    /// With no busy timeout: each write of the server installs a busy handler of its own deadline
    /// for its length, and a change of the busy timeout would clear that handler.
    Handled,
    /// With the busy timeout of SQLite, for a command of a person beside the server.
    Timeout(Duration),
}

/// Make a new state file at `path`, with the pragmas of the file and an empty `schema_parts`, and
/// give its connection, which reaches every part as an administrator.
///
/// For the start of the server and the build of a restore alone, each under a name of its own
/// that its publication then puts in place. The file is made with mode 0600, and never over a file
/// that stands: an existing name is refused. It stays in rollback-journal mode, so it has no
/// write-ahead log beside it when it is published. Its page size, its `auto_vacuum` and its
/// application id are set here, before its first table, and never again.
///
/// # Errors
///
/// [`StoreError::Unopenable`] where a file stands at `path`, where the directory refuses, or
/// where SQLite does not take a setting. A file that this call made stays for its caller, which
/// deletes its staging files.
pub fn make(path: &Path) -> Result<Connection, StoreError> {
    use rustix::fs::{Mode, OFlags};

    let opened = resolved(path)?;
    let _opening = opening();
    let unopenable =
        |error: rustix::io::Errno| StoreError::unopenable(path, &std::io::Error::from(error));
    drop(
        rustix::fs::open(
            &opened,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(unopenable)?,
    );
    let connection = Connection::open_with_flags(&opened, flags() - OpenFlags::SQLITE_OPEN_CREATE)
        .map_err(|error| StoreError::unopenable(path, &error))?;
    let failed = |error: rusqlite::Error| StoreError::unopenable(path, &error);

    connection
        .execute_batch(&format!(
            "PRAGMA page_size = {PAGE_SIZE}; PRAGMA auto_vacuum = INCREMENTAL"
        ))
        .map_err(failed)?;
    let mode: String = connection
        .query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))
        .map_err(failed)?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err(refusal(
            path,
            format!("would not use a rollback journal, and reports {mode:?}"),
        ));
    }
    set_connection(&connection, path, Durability::Flush)?;
    connection
        .execute_batch(&format!(
            "BEGIN IMMEDIATE;
             PRAGMA application_id = {APPLICATION_ID};
             {SCHEMA_PARTS_TABLE};
             COMMIT"
        ))
        .map_err(failed)?;

    let read = |pragma: &str| -> Result<i64, StoreError> {
        connection
            .query_row(&format!("PRAGMA {pragma}"), [], |row| row.get(0))
            .map_err(failed)
    };
    let found = (
        read("page_size")?,
        read("auto_vacuum")?,
        read("application_id")?,
    );
    if found != (PAGE_SIZE, 2, i64::from(APPLICATION_ID)) {
        return Err(refusal(
            path,
            format!(
                "would not take the settings of a new state file, and reports a page of {} \
                 bytes, auto_vacuum {} and the application id {:#x}",
                found.0, found.1, found.2
            ),
        ));
    }
    Ok(connection)
}

/// The opens of the state file in this process, one at a time.
static OPENING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The hold of the opens of the state file in this process, which every opener of the file takes
/// from before its look at the descriptors of the process to after the open of SQLite. So the look
/// and the read of the header through a descriptor of its own are one step against another open,
/// whose connection the close of that descriptor would rob of its locks.
pub(crate) fn opening() -> std::sync::MutexGuard<'static, ()> {
    OPENING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What a refusal says where the open changed nothing of the file.
const NOTHING_CHANGED: &str = "Nothing was changed";

/// What a refusal after the first read of SQLite says, where the open narrowed the modes first.
const READ_BY_SQLITE: &str = "Its mode and the modes of its side files are now 0600, and SQLite \
                              read it, so it may have rolled back its journal or folded in its log";

/// What a refusal says after SQLite set write-ahead logging.
const SET_TO_LOG: &str = "SQLite set write-ahead logging in it, and its mode is 0600";

/// What a refusal of an open to read alone says after the first read of SQLite, where the open
/// narrowed the modes first. SQLite writes no page of a file that it opens to read alone.
const READ_ALONE: &str = "Its mode and the modes of its side files are now 0600, and no page of it \
                          was changed";

/// How long a connection that reads alone waits for a lock of the file, which a writer holds only
/// for its commit or the recovery of its log.
const READ_WAIT: Duration = Duration::from_secs(5);

/// How [`open_checked`] has SQLite open the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    /// To read and write: a part and an administrator.
    Write,
    /// To read alone: [`open_part_read_only`].
    Read,
}

impl Access {
    /// The flags of the open of SQLite, which never makes the file.
    fn flags(self) -> OpenFlags {
        match self {
            Self::Write => flags() - OpenFlags::SQLITE_OPEN_CREATE,
            Self::Read => {
                (flags() - OpenFlags::SQLITE_OPEN_READ_WRITE - OpenFlags::SQLITE_OPEN_CREATE)
                    | OpenFlags::SQLITE_OPEN_READ_ONLY
            }
        }
    }

    /// The error of a statement on a connection of this access to the file at `path`. To read
    /// alone, a file that SQLite reads only after the recovery of a writer refuses, with the way
    /// back: a hot journal to roll back, a log whose index it cannot build, or a side file that it
    /// cannot make. `early` is whether the open narrowed the modes before SQLite opened the file.
    fn failed(self, path: &Path, error: &rusqlite::Error, early: bool) -> StoreError {
        if self == Self::Read && needs_a_writer(error) {
            let left = match early {
                true => READ_ALONE,
                false => NOTHING_CHANGED,
            };
            return refusal(
                path,
                format!(
                    "SQLite does not read it alone: {error}. Its journal or its log waits for the \
                     recovery that a writer runs, or a side file of it cannot be made. Start the \
                     server once, which recovers it, then run this again. {left}"
                ),
            );
        }
        StoreError::unopenable(path, error)
    }
}

/// Whether `error` says that SQLite reads the file only after a writer recovers it: a hot journal
/// that a connection to read alone does not roll back, a log whose index it cannot build or lock,
/// or a side file that it cannot open.
fn needs_a_writer(error: &rusqlite::Error) -> bool {
    use rusqlite::ffi;

    error.sqlite_error().is_some_and(|error| {
        matches!(
            error.extended_code,
            ffi::SQLITE_READONLY_ROLLBACK
                | ffi::SQLITE_READONLY_RECOVERY
                | ffi::SQLITE_READONLY_CANTINIT
                | ffi::SQLITE_READONLY_CANTLOCK
        ) || error.code == rusqlite::ErrorCode::CannotOpen
    })
}

/// A refusal of a file that is not the state file after the open of SQLite, with what the open left
/// of the file. Where the open narrowed the modes before SQLite opened it, they stay narrowed, and
/// the read of SQLite may have rolled back a journal or folded in a log. Else SQLite read a file in
/// rollback-journal mode with no side file, which changes nothing.
fn refused_after_the_open(error: StoreError, early: bool, access: Access) -> StoreError {
    let left = match (early, access) {
        (true, Access::Write) => READ_BY_SQLITE,
        (true, Access::Read) => READ_ALONE,
        (false, _) => NOTHING_CHANGED,
    };
    match error {
        StoreError::NotTheStateFile { path, problem } => StoreError::NotTheStateFile {
            path,
            problem: format!("{problem}. {left}"),
        },
        other => other,
    }
}

/// Open the part `part` of the state file of the state root `root`, bring the part to the newest
/// of `migrations`, and give its connection, which reaches the tables of the part alone.
///
/// It opens a file that stands, and never makes one. In order, it:
///
/// 1. Refuses a missing state root, and a state root where the marker of a publication stands,
///    [`MARKER`] or [`MARKER_NEW`]: the file that the publication stages could replace what this
///    open writes. The caller checks under the lock that it holds against a publisher, so the check
///    and the open are one step.
/// 2. Looks at the name with no descriptor opened, and refuses a missing file and a file that is
///    not regular.
/// 3. Where no descriptor of this process holds the file, reads the header that SQLite would read:
///    the one of the main file, the page 1 that an ordinary hot journal puts back, or the last
///    whole commit of page 1 in the write-ahead log. It refuses a file that is not a database with
///    the application id of the state file. Such a refusal comes before SQLite opens the file, and
///    leaves it as it was: no log recovered, no journal replayed, no side file made and no mode
///    changed. Where only the recovery of SQLite can tell the header, as with a journal that names
///    a super-journal or a side file past the limit of the read, SQLite opens the file and can
///    change it before the check of step 5 refuses. Where a descriptor of this process holds the
///    file, that open checked it, and the close of a descriptor of its own would let the locks of
///    that connection go, so it reads nothing.
/// 4. Narrows the file and each side file to 0600 before SQLite opens it, where SQLite could make a
///    side file at its first read. SQLite gives a side file that it makes the mode of the file.
/// 5. Opens the file in SQLite with no link followed and no create, checks that the name still
///    names the file that it looked at, reads the application id again through SQLite, and refuses
///    a file with no `schema_parts`. Then it narrows the modes, where step 4 did not.
/// 6. Sets write-ahead logging and reads it back, so a file that a rewrite, a restore or a salvage
///    left in rollback-journal mode goes back to it, and narrows the side files that it made.
/// 7. Sets the pragmas of the connection: `synchronous` by the part, `secure_delete = ON`, the
///    limit of the log, `foreign_keys = ON`, and the wait of `busy`.
/// 8. Migrates the part ([`migrate_part`]), with no authorizer: its steps are code of the build.
/// 9. Refuses a connection that sees a temporary object or another database after the migration,
///    which could stand in for a table of the part, and installs the authorizer.
///
/// Every open of the state file in a process goes through this module, so no other code closes a
/// descriptor of the file that the look here missed.
///
/// # Errors
///
/// [`StoreError::PublicationPending`], [`StoreError::NoStateFile`],
/// [`StoreError::NotTheStateFile`], [`StoreError::PartFromTheFuture`], the errors of
/// [`migrate_part`], and [`StoreError::Unopenable`] or [`StoreError::NotADatabase`] where the
/// file does not open or does not take a setting.
pub fn open_part(
    root: &Path,
    part: Part,
    migrations: &[Migration],
    busy: Busy,
) -> Result<Connection, StoreError> {
    opened_part(
        open_checked(root, Access::Write)?,
        part,
        migrations,
        (busy, Steps::Run),
    )
}

/// Open the part `part` of the state file of the state root `root`, which a start of the server
/// brought to the newest of `migrations` already, and give its connection, as [`open_part`] does.
/// It runs no step: only the step of the start makes or migrates a part, under the locks of the
/// start, and a writer of the part opens it only after that step.
///
/// It decides with no writer open. It reads the version of the part first through
/// [`open_part_read_only`], so a refusal recovers no journal and folds no log: the file, its
/// `-wal` and its `-journal` keep each byte, and only the `-shm` can take the marks of that read.
/// That read can leave an empty `-wal` beside a file in write-ahead logging. Where it refuses and
/// the log holds no frame, an open to write and its close take that `-wal` away again, as
/// [`log_left_empty_closed`] says. A part below the newest of `migrations` refuses, and so does a
/// file that SQLite reads only after the recovery of a writer. Then it opens as [`open_part`]
/// does, with the steps of its migration left out, and refuses where the version moved between
/// the two opens.
///
/// # Errors
///
/// The errors of [`open_part_read_only`], [`StoreError::Refused`] where the part stands below the
/// newest of `migrations`, and the errors of steps 1 to 7 and 9 of [`open_part`].
pub fn open_part_made(
    root: &Path,
    part: Part,
    migrations: &[Migration],
    busy: Busy,
) -> Result<Connection, StoreError> {
    let decided = open_part_read_only(root, part, migrations).and_then(|(reader, version)| {
        drop(reader);
        stands_made(&root.join(FILE), part, migrations, version)
    });
    if let Err(refusal) = decided {
        log_left_empty_closed(root);
        return Err(refusal);
    }
    opened_part(
        open_checked(root, Access::Write)?,
        part,
        migrations,
        (busy, Steps::Stand),
    )
}

/// After a refusal of a read alone: where the state file of `root` is in write-ahead logging by
/// its header, and its `-wal` stands empty, an open to write runs steps 1 to 5 of [`open_part`]
/// and closes. It sets no mode and writes no page, and with no frame in the log it folds nothing.
/// Its close as the last connection takes the empty `-wal` away, so the refusal leaves the files
/// as they were, but for the `-shm`. SQLite deletes it only where no other connection holds the
/// file. An empty `-wal` that stood before the read goes too, and it held no byte. A refusal of
/// that open, or anything that does not read, leaves the files alone.
fn log_left_empty_closed(root: &Path) {
    use std::io::Read as _;
    let path = root.join(FILE);
    let mut header = [0_u8; 20];
    let in_wal = std::fs::File::open(&path)
        .and_then(|mut opened| opened.read_exact(&mut header))
        .is_ok_and(|()| header[18] == 2 && header[19] == 2);
    let wal = PathBuf::from(format!("{}-wal", path.display()));
    let empty =
        std::fs::symlink_metadata(&wal).is_ok_and(|found| found.is_file() && found.len() == 0);
    if in_wal && empty {
        drop(open_checked(root, Access::Write));
    }
}

/// What [`opened_part`] does with the steps of the part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Steps {
    /// Run them: [`open_part`].
    Run,
    /// Run none, and refuse a part below the newest: [`open_part_made`].
    Stand,
}

/// The refusal of a part at `version` other than the newest of `migrations`: below it, which only a
/// start makes or migrates, and past it.
fn stands_made(
    path: &Path,
    part: Part,
    migrations: &[Migration],
    version: u32,
) -> Result<(), StoreError> {
    let newest = migrations.iter().map(|m| m.version).max().unwrap_or(0);
    match version.cmp(&newest) {
        std::cmp::Ordering::Equal => Ok(()),
        std::cmp::Ordering::Greater => Err(StoreError::PartFromTheFuture {
            path: path.to_path_buf(),
            part: part.name(),
            found: version,
            known: newest,
        }),
        std::cmp::Ordering::Less => Err(StoreError::Refused {
            problem: format!(
                "{}: the state file holds the part {} at version {version}, and this build needs \
                 version {newest}. Nothing was changed. Start the server once, which makes it",
                path.display(),
                part.name()
            ),
        }),
    }
}

/// Open the part `part` of the state file of the state root `root` to read alone, and give its
/// connection with the version of the part, 0 where the file holds none. For a command that reads a
/// part while the server is stopped, so the read never makes, migrates or recovers a part.
///
/// Steps 1 to 5 of [`open_part`] run as there, with SQLite opening the file to read alone. Then it
/// sets the pragmas of a connection and `query_only`, refuses a part past the newest of
/// `migrations`, and runs step 9. It sets no journal mode and runs no step of a migration, so it
/// writes no page of the file, and a file in rollback-journal mode stays in it. Beside a file in
/// write-ahead logging, SQLite can make an empty `-wal` and a `-shm` with the mode of the file, or
/// build the `-shm` of a log whose index is gone, and leave them. It can change the bytes of a
/// `-shm` that stands, where it takes its marks of a read. The file and its `-wal` keep each byte.
///
/// Where SQLite reads the file only after the recovery of a writer, such as a hot journal, or a log
/// with no index in a directory where it cannot make one, the open refuses and says to start the
/// server once.
///
/// # Errors
///
/// As steps 1 to 5 of [`open_part`], [`StoreError::PartFromTheFuture`] for a part past the newest
/// of `migrations`, and [`StoreError::Unopenable`] where SQLite does not read the file alone or
/// the connection does not take a setting.
pub fn open_part_read_only(
    root: &Path,
    part: Part,
    migrations: &[Migration],
) -> Result<(Connection, u32), StoreError> {
    let (mut connection, path, _) = open_checked(root, Access::Read)?;
    // The open narrowed the modes by now, before or after the first read of SQLite.
    let failed = |error: rusqlite::Error| Access::Read.failed(&path, &error, true);
    set_connection(&connection, &path, part.durability())?;
    connection
        .pragma_update(None, "query_only", "ON")
        .and_then(|()| connection.busy_timeout(READ_WAIT))
        .map_err(failed)?;
    let version = version_of(&connection, &path, part)?;
    let known = migrations.iter().map(|m| m.version).max().unwrap_or(0);
    if version > known {
        return Err(StoreError::PartFromTheFuture {
            path: path.clone(),
            part: part.name(),
            found: version,
            known,
        });
    }
    sees_the_file_alone(&connection, &path, part)?;

    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    crate::open::seen::record_named(part.name().to_owned(), &connection);

    part.guard(&mut connection).map_err(failed)?;
    Ok((connection, version))
}

/// Open the state file of the state root `root` as an administrator, for the open of the file at a
/// start: steps 1 to 5 of [`open_part`] alone. So the marker of a publication, a missing or foreign
/// name and the id of the header refuse before SQLite opens the file, as for a part. Then it sets
/// the pragmas of a connection, with `synchronous = FULL` and the wait of a migration.
///
/// It sets no write-ahead logging, so a file in rollback-journal mode stays in it, installs no
/// authorizer and migrates no part: the connection reaches every part, and its caller checks each
/// part at the version that the file holds before it runs the steps of the part
/// ([`migrate_part`]). Only the start opens it, while no part of its process has a connection.
///
/// # Errors
///
/// As steps 1 to 5 of [`open_part`]: [`StoreError::PublicationPending`],
/// [`StoreError::NoStateFile`], [`StoreError::NotTheStateFile`], and [`StoreError::Unopenable`]
/// or [`StoreError::NotADatabase`] where the file does not open or does not take a setting.
pub fn open_administrator(root: &Path) -> Result<Connection, StoreError> {
    let (connection, path, _) = open_checked(root, Access::Write)?;
    set_connection(&connection, &path, Durability::Flush)?;
    connection
        .busy_timeout(MIGRATION_WAIT)
        .map_err(|error| StoreError::unopenable(&path, &error))?;
    Ok(connection)
}

/// Steps 1 to 5 of [`open_part`], which [`open_administrator`] shares: the refusals before SQLite
/// opens the file, the open of SQLite, and the checks of the name, the id and `schema_parts` after
/// it. Gives the connection, the path of the file, and the name that SQLite opened. `access` says
/// how SQLite opens the file.
fn open_checked(root: &Path, access: Access) -> Result<(Connection, PathBuf, PathBuf), StoreError> {
    let path = root.join(FILE);
    match std::fs::metadata(root) {
        Ok(found) if found.is_dir() => {}
        Ok(_) => return Err(refusal(root, String::from("is not a directory"))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::NoStateFile { path });
        }
        Err(error) => return Err(StoreError::unopenable(root, &error)),
    }
    for marker in [MARKER, MARKER_NEW] {
        let marker = root.join(marker);
        match std::fs::symlink_metadata(&marker) {
            Ok(_) => return Err(StoreError::PublicationPending { marker }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(StoreError::unopenable(&marker, &error)),
        }
    }

    let opened = resolved(&path)?;
    let opening = opening();
    let looked = header::look(&path, &opened)?;
    let read = match looked.held {
        true => None,
        false => Some(header::check(&path, &opened, &looked)?),
    };
    let early = header::makes_sides(&opened, read.as_ref());
    if early {
        header::narrow(&path, &opened, NOTHING_CHANGED)?;
    }
    #[cfg(test)]
    tests::between_the_opens();

    let connection = Connection::open_with_flags(&opened, access.flags())
        .map_err(|error| access.failed(&path, &error, early))?;
    drop(opening);
    let failed = |error: rusqlite::Error| access.failed(&path, &error, early);
    // The file that SQLite opened is the file that the look found, unless the name changed between
    // the two, which only another writer of the state root does.
    let named = rustix::fs::lstat(&opened)
        .map_err(|error| StoreError::unopenable(&path, &std::io::Error::from(error)))?;
    if crate::open::identity_of(&named) != looked.identity {
        return Err(refused_after_the_open(
            StoreError::NotTheStateFile {
                path,
                problem: String::from("its name named another file while it opened"),
            },
            early,
            access,
        ));
    }

    // This check runs on every open, whatever the read before SQLite found: that read is a guard
    // for the crash images that it reads as SQLite does, the last commit of the log and an ordinary
    // hot journal, and proves nothing where only the recovery of SQLite can tell the header, such
    // as a journal that names a super-journal, records past the size of the file, a zero size of a
    // page in the header of a journal, or a side file past the limit of the read. There SQLite
    // recovers first, and this check refuses after it, with words that say so.
    let id: i64 = connection
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .map_err(failed)?;
    if id != i64::from(APPLICATION_ID) {
        return Err(refused_after_the_open(
            StoreError::NotTheStateFile {
                path,
                problem: format!("its application id is {id:#x}"),
            },
            early,
            access,
        ));
    }
    versions_stand(&connection, &path)
        .map_err(|error| refused_after_the_open(error, early, access))?;
    #[cfg(test)]
    tests::after_the_first_read(&opened);
    if !early {
        header::narrow(&path, &opened, NOTHING_CHANGED)?;
    }
    Ok((connection, path, opened))
}

/// Refuse a file that holds no `schema_parts`.
fn versions_stand(connection: &Connection, path: &Path) -> Result<(), StoreError> {
    let table: Option<i64> = connection
        .query_row(
            "SELECT 1 FROM main.sqlite_master WHERE type = 'table' AND name = ?1",
            [SCHEMA_PARTS],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::unopenable(path, &error))?;
    match table {
        Some(_) => Ok(()),
        None => Err(StoreError::NotTheStateFile {
            path: path.to_path_buf(),
            problem: format!("it holds no table {SCHEMA_PARTS}"),
        }),
    }
}

/// Steps 6 to 9 of [`open_part`], on the connection of [`open_checked`].
fn opened_part(
    (mut connection, path, opened): (Connection, PathBuf, PathBuf),
    part: Part,
    migrations: &[Migration],
    (busy, steps): (Busy, Steps),
) -> Result<Connection, StoreError> {
    let failed = |error: rusqlite::Error| StoreError::unopenable(&path, &error);
    let mode: String = connection
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .map_err(failed)?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(refusal(
            &path,
            format!("would not use write-ahead logging, and reports {mode:?}"),
        ));
    }
    header::narrow(&path, &opened, SET_TO_LOG)?;

    set_connection(&connection, &path, part.durability())?;
    let wait = match busy {
        Busy::Handled => Duration::ZERO,
        Busy::Timeout(wait) => wait,
    };
    connection.busy_timeout(wait).map_err(failed)?;

    match steps {
        Steps::Run => {
            migrate_part(&connection, &path, part, migrations)?;
        }
        Steps::Stand => {
            let version = version_of(&connection, &path, part)?;
            stands_made(&path, part, migrations, version)?;
        }
    }
    sees_the_file_alone(&connection, &path, part)?;

    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    crate::open::seen::record_named(part.name().to_owned(), &connection);

    part.guard(&mut connection).map_err(failed)?;
    Ok(connection)
}

/// Step 9 of [`open_part`] before the authorizer: refuse a connection that sees a temporary object
/// or another database, which could stand in for a table of the part.
fn sees_the_file_alone(connection: &Connection, path: &Path, part: Part) -> Result<(), StoreError> {
    let failed = |error: rusqlite::Error| StoreError::unopenable(path, &error);
    let temporary: i64 = connection
        .query_row("SELECT count(*) FROM temp.sqlite_master", [], |row| {
            row.get(0)
        })
        .map_err(failed)?;
    let mut statement = connection
        .prepare("SELECT name FROM pragma_database_list")
        .map_err(failed)?;
    let databases = statement
        .query_map([], |row| row.get::<_, String>(0))
        .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
        .map_err(failed)?;
    drop(statement);
    if temporary != 0
        || databases
            .iter()
            .any(|name| name != "main" && name != "temp")
    {
        return Err(refusal(
            path,
            format!(
                "the connection of the part {part} sees {temporary} temporary objects and the \
                 databases {databases:?}, which could stand in for its tables"
            ),
        ));
    }
    Ok(())
}

/// The version of `part` in `schema_parts`: 0 where the part has no row yet.
///
/// # Errors
///
/// [`StoreError::NotTheStateFile`] where the file holds no `schema_parts`, and
/// [`StoreError::Unopenable`] where the read fails.
pub fn version_of(connection: &Connection, path: &Path, part: Part) -> Result<u32, StoreError> {
    let failed = |error: rusqlite::Error| StoreError::unopenable(path, &error);
    versions_stand(connection, path)?;
    let version: Option<u32> = connection
        .query_row(
            "SELECT version FROM main.schema_parts WHERE part = ?1",
            [part.name()],
            |row| row.get(0),
        )
        .optional()
        .map_err(failed)?;
    Ok(version.unwrap_or(0))
}

/// Bring `part` of the state file open on `connection` forward to the newest of `migrations`, one
/// transaction for each step with the row of the part in `schema_parts`, and give the version that
/// it held before.
///
/// The connection holds no authorizer: the steps are code of the build, not input. Forward only:
/// a part at a version that this build does not know is refused, and the other parts of the file
/// are not looked at. Each step runs in `BEGIN IMMEDIATE`, reads the version again under the lock,
/// and checks the foreign keys of the tables of the part alone, so a fault in another part does
/// not stop this one.
///
/// # Errors
///
/// [`StoreError::PartFromTheFuture`], [`StoreError::MigrationFailed`] with `schema` where a step
/// meets another schema than its version names, and [`StoreError::NotTheStateFile`] where the file
/// holds no `schema_parts`.
pub fn migrate_part(
    connection: &Connection,
    path: &Path,
    part: Part,
    migrations: &[Migration],
) -> Result<u32, StoreError> {
    let current = version_of(connection, path, part)?;
    let known = migrations.iter().map(|m| m.version).max().unwrap_or(0);
    let future = |found: u32| StoreError::PartFromTheFuture {
        path: path.to_path_buf(),
        part: part.name(),
        found,
        known,
    };
    if current > known {
        return Err(future(current));
    }
    let steps: Vec<&Migration> = migrations.iter().filter(|m| m.version > current).collect();
    if steps.is_empty() {
        return Ok(current);
    }

    // A larger cache and a longer wait while the steps run, as the open of each store has, set back
    // after them.
    let failed = |error: rusqlite::Error| StoreError::unopenable(path, &error);
    let cache: i64 = connection
        .query_row("PRAGMA cache_size", [], |row| row.get(0))
        .map_err(failed)?;
    let wait: u64 = connection
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
        .map_err(failed)?;
    connection
        .pragma_update(None, "cache_size", MIGRATION_CACHE_KIB)
        .and_then(|()| connection.busy_timeout(MIGRATION_WAIT))
        .map_err(failed)?;
    let mut before = None;
    let stepped = steps.iter().try_for_each(|step| {
        let found = apply_step(connection, path, part, step, known)?;
        before.get_or_insert(found);
        // Another process can take the part past this build while the steps run, and finding the
        // work done must not become a way around the refusal above.
        let reached = version_of(connection, path, part)?;
        match reached > known {
            true => Err(future(reached)),
            false => Ok(()),
        }
    });
    let restored = connection
        .pragma_update(None, "cache_size", cache)
        .and_then(|()| connection.busy_timeout(Duration::from_millis(wait)));
    stepped?;
    restored.map_err(failed)?;
    Ok(before.unwrap_or(current))
}

/// Apply one step of `part` in its own transaction, and give the version that it found under its
/// lock. Foreign keys are off while it runs, because SQLite rebuilds a table to change a column,
/// and the drop of the old table would delete the rows of each table that cascades from it. The
/// pragma does nothing inside a transaction, so it is set before `BEGIN` and set back after.
fn apply_step(
    connection: &Connection,
    path: &Path,
    part: Part,
    step: &Migration,
    known: u32,
) -> Result<u32, StoreError> {
    // `Ok(Err(found))` is a version past the build that another process wrote before this step
    // took the lock: the step writes nothing, and the open refuses.
    let apply = || -> rusqlite::Result<Result<u32, u32>> {
        connection.execute_batch("BEGIN IMMEDIATE")?;
        let applied: u32 = connection
            .query_row(
                "SELECT version FROM main.schema_parts WHERE part = ?1",
                [part.name()],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0);
        if applied > known {
            connection.execute_batch("ROLLBACK")?;
            return Ok(Err(applied));
        }
        // Another opener ran the step between the read of the version and this lock.
        if applied >= step.version {
            connection.execute_batch("COMMIT")?;
            return Ok(Ok(applied));
        }
        connection.execute_batch(step.statements)?;
        if let Some((table, parent)) = broken_key(connection, part)? {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY),
                Some(format!(
                    "a row of {table} names a row of {parent} that is not there"
                )),
            ));
        }
        connection.execute(
            "INSERT INTO main.schema_parts (part, version) VALUES (?1, ?2)
             ON CONFLICT (part) DO UPDATE SET version = excluded.version",
            rusqlite::params![part.name(), step.version],
        )?;
        connection.execute_batch("COMMIT")?;
        Ok(Ok(applied))
    };

    tracing::info!(target: TARGET,
        database = %path.display(),
        part = part.name(),
        version = step.version,
        "migrating"
    );
    connection
        .pragma_update(None, "foreign_keys", "OFF")
        .map_err(|error| StoreError::unopenable(path, &error))?;
    let applied = apply();
    if applied.is_err() {
        let _ = connection.execute_batch("ROLLBACK");
    }
    let keys_on = connection.pragma_update(None, "foreign_keys", "ON");
    let found = applied.map_err(|error| {
        let schema = match &error {
            rusqlite::Error::SqliteFailure(error, _)
            | rusqlite::Error::SqlInputError { error, .. } => {
                error.extended_code == rusqlite::ffi::SQLITE_ERROR
            }
            _ => false,
        };
        StoreError::MigrationFailed {
            path: path.to_path_buf(),
            version: step.version,
            problem: format!("the part {part}: {error}"),
            schema,
        }
    })?;
    keys_on.map_err(|error| StoreError::unopenable(path, &error))?;
    let found = found.map_err(|found| StoreError::PartFromTheFuture {
        path: path.to_path_buf(),
        part: part.name(),
        found,
        known,
    })?;
    tracing::info!(target: TARGET,
        database = %path.display(),
        part = part.name(),
        version = step.version,
        "migrated"
    );
    Ok(found)
}

/// The first row of a table of `part` whose foreign key names a row that is not there: the table
/// and the parent. Only the tables of the part that stand are checked.
fn broken_key(connection: &Connection, part: Part) -> rusqlite::Result<Option<(String, String)>> {
    for table in part.tables() {
        let stands: Option<i64> = connection
            .query_row(
                "SELECT 1 FROM main.sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |row| row.get(0),
            )
            .optional()?;
        if stands.is_none() {
            continue;
        }
        let broken = connection
            .query_row(
                r#"SELECT "table", parent FROM pragma_foreign_key_check(?1, 'main') LIMIT 1"#,
                [table],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if broken.is_some() {
            return Ok(broken);
        }
    }
    Ok(None)
}

/// Set the pragmas that every connection of the state file sets: `synchronous` by `durability`,
/// `secure_delete = ON`, the limit of the log and `foreign_keys = ON`. Each that SQLite answers is
/// read back, and a connection that does not take one is refused.
///
/// `secure_delete = ON` on every connection: the part `auth` needs it, and a delete of a row of
/// `auth` by any connection must zero the cells and the pages that it frees. One value is a rule
/// that no new path can miss.
fn set_connection(
    connection: &Connection,
    path: &Path,
    durability: Durability,
) -> Result<(), StoreError> {
    let failed = |error: rusqlite::Error| StoreError::unopenable(path, &error);
    connection
        .pragma_update(None, "synchronous", durability.setting())
        .map_err(failed)?;
    let zeroed: i64 = connection
        .query_row("PRAGMA secure_delete = ON", [], |row| row.get(0))
        .map_err(failed)?;
    if zeroed != 1 {
        return Err(refusal(
            path,
            format!("would not zero what it deletes, and reports {zeroed}"),
        ));
    }
    let limit: i64 = connection
        .query_row(
            &format!("PRAGMA journal_size_limit = {JOURNAL_SIZE_LIMIT}"),
            [],
            |row| row.get(0),
        )
        .map_err(failed)?;
    if limit != JOURNAL_SIZE_LIMIT {
        return Err(refusal(
            path,
            format!("would not limit its log to {JOURNAL_SIZE_LIMIT} bytes, and reports {limit}"),
        ));
    }
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(failed)
}

fn refusal(path: &Path, problem: String) -> StoreError {
    StoreError::Unopenable {
        path: PathBuf::from(path),
        problem,
    }
}

#[cfg(test)]
mod tests;
