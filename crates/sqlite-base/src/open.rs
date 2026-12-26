//! Opening a database the way every store here opens one.
//!
//! Write-ahead logging on all of them, a durability setting per database, and
//! forward-only migrations. The parts that differ between the four are
//! arguments; the parts that do not are here once.

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags, OptionalExtension as _};

use crate::error::StoreError;

/// The target of the events here. It is fixed, so that a move of the module keeps the target that
/// `docs/server/observability.md` names.
const TARGET: &str = "state::open";

/// The value of `PRAGMA auto_vacuum` for the mode `INCREMENTAL`.
const INCREMENTAL: i64 = 2;

/// How long a writer waits for another writer before it gives up.
///
/// Long enough for a transaction that is running, and short enough that a stuck one is
/// reported rather than waited on for ever. Every write to these databases is a few
/// statements inside one transaction.
pub const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// How much a database is willing to lose in a power failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// Flush on every commit. For the databases where losing the last write
    /// means a wrong answer rather than a missing note: a lost revision
    /// allocation is a generation directory nothing knows about, a lost lease
    /// is two machines told to use one address.
    Flush,
    /// Let the operating system decide when. For the times of records, which are
    /// derived and which the next start mends or drops, and for the query
    /// log, where a lost row after a power failure costs a line in a log and the
    /// volume makes flushing on every batch expensive.
    Relaxed,
}

impl Durability {
    /// Set how `connection` syncs. Every connection that chooses a `synchronous` takes it from here,
    /// so none on macOS keeps the plain `fsync` of SQLite, which leaves a commit in the cache of the
    /// disk.
    ///
    /// # Errors
    ///
    /// The error of SQLite, where the connection does not take a pragma.
    pub fn set(self, connection: &Connection) -> rusqlite::Result<()> {
        self.pragmas(cfg!(target_vendor = "apple"))
            .iter()
            .try_for_each(|(pragma, value)| connection.pragma_update(None, pragma, value))
    }

    /// The pragmas of [`Self::set`] and their values, on macOS where `apple` is true.
    ///
    /// `fullfsync` makes each sync of a commit and of a checkpoint a full one. A relaxed connection
    /// syncs no commit, but its checkpoint moves the commits of every connection of the file out of
    /// the log, those of a part that flushes too, and the log is then written over. So its
    /// checkpoints are full.
    fn pragmas(self, apple: bool) -> &'static [(&'static str, &'static str)] {
        match (self, apple) {
            (Self::Flush, true) => &[("synchronous", "FULL"), ("fullfsync", "ON")],
            (Self::Flush, false) => &[("synchronous", "FULL")],
            (Self::Relaxed, true) => &[("synchronous", "NORMAL"), ("checkpoint_fullfsync", "ON")],
            (Self::Relaxed, false) => &[("synchronous", "NORMAL")],
        }
    }
}

/// What a deletion does to the bytes that it frees.
///
/// SQLite leaves them in the free space of the file until the space is reused, so a backup, a copy
/// of the file or its write-ahead log can still hold what a row held. Not stored in the file: each
/// open sets it again. Neither setting clears the unused space inside a page
/// that stays in use, which only a rewrite of the file clears.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freed {
    /// SQLite's default: the bytes stay until the space is reused. No store asks for it: [`open`]
    /// gives it, for the fixtures of the tests that write a file as an older build did.
    Left,
    /// Zeroed where that costs no write of its own (`PRAGMA secure_delete = FAST`): what a delete
    /// or an update frees inside a page that stays in use. A page that goes to the free list keeps
    /// its bytes. No store asks for it now: each part of the state file sets `secure_delete = ON`
    /// itself, in `set_connection` of `part/file.rs`. The test
    /// `only_a_store_that_asks_zeroes_what_it_deletes` holds it.
    ZeroedInPlace,
    /// Zeroed whatever it costs (`PRAGMA secure_delete = ON`): the cells that a delete drops, and
    /// each page that it frees, at one more write for each freed page. No store asks for it here
    /// now: each part of the state file sets it itself, in `set_connection` of `part/file.rs`.
    Zeroed,
}

impl Freed {
    /// The value of `PRAGMA secure_delete` that asks for this, and the value that SQLite answers
    /// once it holds: 1 for `ON`, 2 for `FAST`. `None` for the default, which no open sets.
    fn setting(self) -> Option<(&'static str, i64)> {
        match self {
            Self::Left => None,
            Self::ZeroedInPlace => Some(("FAST", 2)),
            Self::Zeroed => Some(("ON", 1)),
        }
    }
}

/// The mode a state database is created with.
///
/// Readable by the service account and nobody else. These hold what the server
/// manages rather than what a person edits, and `auth` holds credential
/// verifiers, so the whole set takes 0600, the mode of a secret, rather than
/// 0640, the mode of a config file.
pub const DATABASE_MODE: u32 = 0o600;

/// `mode` as the type that rustix takes. `mode_t` is a `u32` on Linux and a `u16` on macOS, and
/// the modes here are permission bits, which fit in 12 bits, so the mask makes the cast exact.
#[allow(clippy::unnecessary_cast)]
pub fn rustix_mode(mode: u32) -> rustix::fs::Mode {
    rustix::fs::Mode::from_raw_mode((mode & 0o7777) as rustix::fs::RawMode)
}

/// The mode of a stat from rustix, as the `u32` of the standard library.
#[allow(clippy::unnecessary_cast)]
pub fn std_mode(mode: rustix::fs::RawMode) -> u32 {
    mode as u32
}

/// One migration: the version it produces and the statements that get there.
pub struct Migration {
    pub version: u32,
    pub statements: &'static str,
}

/// The flags of every open of a store: those of `Connection::open`, and no link followed at the
/// name of the database. A link there is refused at the open itself, whatever a caller checked of
/// the name before, so no store writes, migrates or narrows a file outside its directory through a
/// link put at its name. Review found the restore following one.
pub fn flags() -> OpenFlags {
    OpenFlags::default() | OpenFlags::SQLITE_OPEN_NOFOLLOW
}

/// The path that an open with [`flags`] takes for `path`: its directory resolved to the path with
/// no link in it, and the name of the file. SQLite refuses a link in any part of the path under
/// `SQLITE_OPEN_NOFOLLOW`, and a state root may sit under a directory that is a link, so the
/// directory is resolved first, and only the name of the file is held to no link. Messages keep the
/// path that the operator gave. Review found the start refused under a linked directory.
pub fn resolved(path: &Path) -> Result<PathBuf, StoreError> {
    let (Some(directory), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(StoreError::Unopenable {
            path: path.to_path_buf(),
            problem: String::from("names no file"),
        });
    };
    let directory = match directory.as_os_str().is_empty() {
        true => Path::new("."),
        false => directory,
    };
    let directory =
        std::fs::canonicalize(directory).map_err(|error| StoreError::unopenable(path, &error))?;
    Ok(directory.join(name))
}

/// What the name of a copy adds to the name of its store.
pub const COPY_SUFFIX: &str = ".rewrite";

/// Copy a live database, consistently.
///
/// SQLite's own backup interface, not a file copy. With write-ahead logging, the
/// file on disk is missing whatever is in the log, so a copy of it opens and is
/// wrong.
///
/// Every page goes in one step, inside one read transaction of the source that lasts until the
/// copy commits, so the copy is one state of the database. A copy in many small steps starts
/// again from its first page each time another connection commits between two steps, so beside
/// a server that writes more often than one pass takes, it never ended. A writer of the source
/// goes on during the copy: a read in write-ahead logging takes no write lock. A checkpoint
/// during the copy folds in only the frames up to the snapshot of the copy, so the log of the
/// source grows by what is written meanwhile, until the next checkpoint after the copy.
///
/// The copy keeps the page layout, the free pages and the header of the source, so it opens in
/// write-ahead logging as the source does. The commit of the copy sets the counters of its
/// header, such as its change counter.
///
/// # Errors
///
/// [`StoreError::Unopenable`] where either file does not open, and [`StoreError::Failed`] where
/// the copy does not finish: the source or the destination stayed busy or locked through the wait
/// of its connection, or SQLite failed, as on a full disk or a directory that the copy cannot
/// write. SQLite does not say which side held the lock or failed, so the refusal names both paths.
/// The copy is then never a backup: its unfinished transaction is rolled back, and the file stays
/// for the caller to remove.
pub fn online_backup(from: &Path, to: &Path) -> Result<(), StoreError> {
    copy_waiting(from, to, BUSY_TIMEOUT)
}

/// [`online_backup`] with `wait` as the wait of each lock, so that a test can hold a lock for
/// longer than [`BUSY_TIMEOUT`] without a slow machine making the copy give up.
fn copy_waiting(from: &Path, to: &Path, wait: std::time::Duration) -> Result<(), StoreError> {
    let source = Connection::open_with_flags(
        resolved(from)?,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_URI
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|error| StoreError::unopenable(from, &error))?;
    let mut destination = Connection::open_with_flags(resolved(to)?, flags())
        .map_err(|error| StoreError::unopenable(to, &error))?;
    // The wait of each lock, named here rather than left to the default of the library.
    source
        .busy_timeout(wait)
        .and_then(|()| destination.busy_timeout(wait))
        .map_err(|error| StoreError::failed("copying a database", &error))?;

    let backup = rusqlite::backup::Backup::new(&source, &mut destination)
        .map_err(|error| StoreError::failed("starting a database backup", &error))?;
    // One try: a person runs the backup again, and a loop would hide a store that somebody holds.
    copied(from, to, backup.step(-1))
}

/// What a lock that the copy did not get says, after the two paths.
const HELD: &str = "the database or its copy was busy or locked, so the backup did not finish. \
                    Run it again once nothing else holds the database";

/// The answer of one step of every page from `from` to `to`. A lock comes as the step result
/// `Busy` or `Locked`, or as an error with an extended code of either, such as a busy recovery of
/// the write-ahead log; each is the refusal of a held lock. Anything but done is refused rather
/// than taken for a copy.
fn copied(
    from: &Path,
    to: &Path,
    step: rusqlite::Result<rusqlite::backup::StepResult>,
) -> Result<(), StoreError> {
    let failed = |problem: String| StoreError::Failed {
        operation: "copying a database",
        problem: format!("{} to {}: {problem}", from.display(), to.display()),
    };
    match step {
        Ok(rusqlite::backup::StepResult::Done) => Ok(()),
        Ok(rusqlite::backup::StepResult::Busy | rusqlite::backup::StepResult::Locked) => {
            Err(failed(String::from(HELD)))
        }
        Err(rusqlite::Error::SqliteFailure(error, message))
            if matches!(
                error.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            ) =>
        {
            let said = message.unwrap_or_else(|| error.to_string());
            Err(failed(format!("{HELD} ({said})")))
        }
        // One step of every page ends done, held or in an error, so a step that stopped part way
        // is no copy.
        Ok(_) => Err(failed(String::from("the copy stopped part way"))),
        Err(error) => Err(failed(error.to_string())),
    }
}

/// The device and the inode of a file.
#[allow(
    clippy::unnecessary_cast,
    reason = "the types differ between platforms"
)]
pub fn identity_of(stat: &rustix::fs::Stat) -> (u64, u64) {
    (stat.st_dev as u64, stat.st_ino as u64)
}

/// Whether this process holds open the file of `identity` (its device and its inode), as the
/// directory of the descriptors of the process lists the open files.
pub fn process_holds(identity: (u64, u64)) -> Result<bool, String> {
    holders(identity, true).map(|found| !found.is_empty())
}

/// The numbers of the descriptors of this process that hold open the file of `identity`, as the
/// directory of the descriptors lists them. For `tadoru secret`, which proves with it that the
/// connection of the lock that it took is a new descriptor of the lock file of the state root that
/// it checked, and not one that it held before.
pub fn descriptors_of(identity: (u64, u64)) -> Result<Vec<u32>, String> {
    holders(identity, false)
}

/// The directory that lists the open descriptors of this process: `/proc/self/fd` on Linux, and
/// `/dev/fd` on macOS, where it lists them the same way.
#[cfg(target_os = "linux")]
const DESCRIPTORS: &str = "/proc/self/fd";
#[cfg(not(target_os = "linux"))]
const DESCRIPTORS: &str = "/dev/fd";

/// The descriptors of `identity`, or the first one alone with `first`.
fn holders(identity: (u64, u64), first: bool) -> Result<Vec<u32>, String> {
    use rustix::fs::{Mode, OFlags};

    let listed = |error: rustix::io::Errno| {
        format!("listing the open files: {}", std::io::Error::from(error))
    };
    let directory = rustix::fs::open(
        DESCRIPTORS,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(listed)?;
    let mut found = Vec::new();
    for entry in rustix::fs::Dir::read_from(&directory).map_err(listed)? {
        let entry = entry.map_err(listed)?;
        match identity_at(&directory, entry.file_name()) {
            Ok(open) if open == identity => {
                // `.` and `..` are no descriptors, and they are no file of `identity` either.
                if let Some(number) = entry
                    .file_name()
                    .to_str()
                    .ok()
                    .and_then(|name| name.parse().ok())
                {
                    found.push(number);
                }
                if first {
                    return Ok(found);
                }
            }
            Ok(_) => {}
            // A descriptor that another thread closed between the listing and the look. Any other
            // refusal means that the list is not complete, and "not held" would be a guess.
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::BADF) => {}
            Err(error) => {
                return Err(format!(
                    "reading descriptor {} of this process in {DESCRIPTORS}: {}",
                    entry.file_name().to_string_lossy(),
                    std::io::Error::from(error)
                ));
            }
        }
    }
    Ok(found)
}

/// The device and the inode of the file that the descriptor `name` of `directory` holds. On Linux
/// through `statx` with `AT_STATX_DONT_SYNC`, so a file on a network file system answers from what
/// the kernel holds, with no round trip to its server. A kernel with no `statx`, before 4.11, or a
/// filter of system calls that refuses it, answers `ENOSYS` or `EPERM`: then `stat` of the name of
/// the descriptor, as before `statx`. Any other refusal stays the answer.
#[cfg(target_os = "linux")]
fn identity_at(
    directory: &rustix::fd::OwnedFd,
    name: &std::ffi::CStr,
) -> Result<(u64, u64), rustix::io::Errno> {
    match statx_identity(directory, name) {
        Err(rustix::io::Errno::NOSYS | rustix::io::Errno::PERM) => {
            rustix::fs::statat(directory, name, rustix::fs::AtFlags::empty())
                .map(|open| identity_of(&open))
        }
        answer => answer,
    }
}

/// The device and the inode of the descriptor `name` of `directory` by `statx`, or the error that
/// a test puts in its place.
#[cfg(target_os = "linux")]
fn statx_identity(
    directory: &rustix::fd::OwnedFd,
    name: &std::ffi::CStr,
) -> Result<(u64, u64), rustix::io::Errno> {
    use rustix::fs::{AtFlags, StatxFlags};

    #[cfg(test)]
    if let Some(error) = STATX_ANSWERS.with(std::cell::Cell::get) {
        return Err(error);
    }
    let found = rustix::fs::statx(directory, name, AtFlags::STATX_DONT_SYNC, StatxFlags::INO)?;
    let device = rustix::fs::makedev(found.stx_dev_major, found.stx_dev_minor);
    #[allow(
        clippy::unnecessary_cast,
        reason = "the type of a device differs between platforms"
    )]
    Ok((device as u64, found.stx_ino))
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    /// The error that `statx` answers on this thread, in place of the call, for a test.
    static STATX_ANSWERS: std::cell::Cell<Option<rustix::io::Errno>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(not(target_os = "linux"))]
fn identity_at(
    directory: &rustix::fd::OwnedFd,
    name: &std::ffi::CStr,
) -> Result<(u64, u64), rustix::io::Errno> {
    rustix::fs::statat(directory, name, rustix::fs::AtFlags::empty()).map(|open| identity_of(&open))
}

/// Open a database, set it up, and bring it to the newest schema, with what its deletes leave as
/// SQLite's default. For the fixtures of the tests that write a file as an older build did: a
/// store opens with [`open_as`], which names its setting. A build of the tests has it. It
/// changes no path of production, so a release build of the tests has it too.
#[cfg(any(test, feature = "test-support"))]
pub fn open(
    path: &Path,
    durability: Durability,
    migrations: &[Migration],
) -> Result<Connection, StoreError> {
    open_as(path, durability, Freed::Left, migrations)
}

/// [`open`], with `freed` for what its deletes leave.
pub fn open_as(
    path: &Path,
    durability: Durability,
    freed: Freed,
    migrations: &[Migration],
) -> Result<Connection, StoreError> {
    open_versioned(path, durability, freed, migrations).map(|(connection, _)| connection)
}

/// [`open_as`], with the schema version that the database held before this open migrated it: 0 for
/// a database that this open made, a missing file and an empty one included. The version is read
/// under the lock of the first migration that this open applies, so of two openers only the one
/// that applied a migration sees the older version.
pub fn open_versioned(
    path: &Path,
    durability: Durability,
    freed: Freed,
    migrations: &[Migration],
) -> Result<(Connection, u32), StoreError> {
    open_with(
        path,
        durability,
        freed,
        migrations,
        &Steps {
            prepare: &|_, _| Ok(()),
            commit: &|commit| commit(),
        },
    )
}

/// How a step of a migration commits: it is given the `COMMIT` of the step, and runs it.
type CommitStep<'a> = &'a dyn Fn(&dyn Fn() -> rusqlite::Result<()>) -> rusqlite::Result<()>;

/// What runs before a step of a migration begins, given the version that the step makes. An
/// error stops the open there, with nothing of the step written.
type PrepareStep<'a> = &'a dyn Fn(&Connection, u32) -> Result<(), StoreError>;

/// The hooks of the steps of an open. [`open_versioned`] gives a prepare that does nothing and a
/// commit that commits. Only the tests of this file give others, as the hook of
/// `a_step_that_its_prepare_refuses_writes_nothing`.
struct Steps<'a> {
    prepare: PrepareStep<'a>,
    commit: CommitStep<'a>,
}

/// The open behind [`open_versioned`]: the connection, and the schema version that the database
/// held before this open migrated it.
fn open_with(
    path: &Path,
    durability: Durability,
    freed: Freed,
    migrations: &[Migration],
    steps: &Steps<'_>,
) -> Result<(Connection, u32), StoreError> {
    let opened = resolved(path)?;
    let connection = Connection::open_with_flags(&opened, flags())
        .map_err(|error| StoreError::unopenable(path, &error))?;

    narrow_mode(path, &opened)?;

    // Space a deletion frees goes back to the filesystem rather than staying in
    // the file as free pages. It only takes effect on a database with no tables
    // yet, which is why it is here and not where a store deletes: a store that
    // pruned by file size without it would never see the file shrink, and would
    // delete every row trying to make it. Found by review.
    //
    // `execute_batch`, because this pragma returns nothing. Only where the file holds another
    // mode: SQLite writes each set of it as a change of the header of the file, its change counter
    // among them, so an open that set it each time changed a file that it then refused.
    let vacuum: i64 = connection
        .query_row("PRAGMA auto_vacuum", [], |row| row.get(0))
        .map_err(|error| StoreError::unopenable(path, &error))?;
    if vacuum != INCREMENTAL {
        connection
            .execute_batch("PRAGMA auto_vacuum = INCREMENTAL")
            .map_err(|error| StoreError::unopenable(path, &error))?;
    }

    // Write-ahead logging, so a reader does not block the writer. This is a
    // property of the database file and survives closing it, but setting it
    // every time costs nothing and means a file restored from a backup gets it.
    let mode: String = connection
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .map_err(|error| StoreError::unopenable(path, &error))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(StoreError::Unopenable {
            path: path.to_path_buf(),
            problem: format!("would not use write-ahead logging, and reports {mode:?}"),
        });
    }

    durability
        .set(&connection)
        .map_err(|error| StoreError::unopenable(path, &error))?;

    // Before the migrations, so a step that rewrites rows zeroes what it frees too. A store that
    // asks for it and does not get it is not opened: its deletes would leave what it says they
    // zero. SQLite answers the new setting.
    if let Some((asked, answer)) = freed.setting() {
        let set: i64 = connection
            .query_row(&format!("PRAGMA secure_delete = {asked}"), [], |row| {
                row.get(0)
            })
            .map_err(|error| StoreError::unopenable(path, &error))?;
        if set != answer {
            return Err(StoreError::Unopenable {
                path: path.to_path_buf(),
                problem: format!("would not zero what it deletes, and reports {set}"),
            });
        }
    }

    // Referential integrity is off by default in SQLite, and a foreign key that
    // is not enforced is documentation.
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(|error| StoreError::unopenable(path, &error))?;

    // Wait for another writer rather than failing at once. Two processes write these
    // databases: the server, and the command line beside it. Without this the loser of
    // a race reads `database is locked` in the same millisecond, which is a refusal
    // about timing rather than about anything somebody did. A write here is one small
    // transaction, so the wait is milliseconds and the timeout is only a bound on how
    // wrong things can be.
    connection
        .busy_timeout(BUSY_TIMEOUT)
        .map_err(|error| StoreError::unopenable(path, &error))?;

    let before = migrate(&connection, path, migrations, steps)?;
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    seen::record(path, &connection);
    Ok((connection, before))
}

/// What `docs/server/databases.md` says of each store, read from the connection that its constructor
/// configured, so a change of `Durability` or `Freed` in a store fails `page_tests`.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub mod seen {
    use std::cell::RefCell;
    use std::path::Path;

    use rusqlite::Connection;

    thread_local! {
        /// The file name, or the name of the part, `PRAGMA synchronous` and `PRAGMA secure_delete`
        /// of each open on this thread, in order.
        pub static OPENED: RefCell<Vec<(String, i64, i64)>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn record(path: &Path, connection: &Connection) {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        record_named(name, connection);
    }

    /// [`record`] under `name`: the name of a part of the state file, which all share one file.
    pub(crate) fn record_named(name: String, connection: &Connection) {
        let read = |pragma: &str| -> i64 {
            connection
                .query_row(&format!("PRAGMA {pragma}"), [], |row| row.get(0))
                .unwrap_or(-1)
        };
        let seen = (name, read("synchronous"), read("secure_delete"));
        OPENED.with(|opened| opened.borrow_mut().push(seen));
    }
}

/// A build without debug assertions holds no module above. A twin of its name makes such a build fail
/// to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
mod seen {}

/// Bring a database forward to the newest migration, one transaction each, and give the version
/// that it held before.
///
/// Forward only. A database at a version this binary does not know is a refusal
/// to start naming both versions, because an older binary reading a newer
/// schema misreads columns and says nothing.
fn migrate(
    connection: &Connection,
    path: &Path,
    migrations: &[Migration],
    hooks: &Steps<'_>,
) -> Result<u32, StoreError> {
    connection
        .execute_batch("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
        .map_err(|error| StoreError::unopenable(path, &error))?;

    let current: Option<u32> = connection
        .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
            row.get(0)
        })
        .map_err(|error| StoreError::unopenable(path, &error))?;
    let current = current.unwrap_or(0);

    let known = migrations.iter().map(|m| m.version).max().unwrap_or(0);
    if current > known {
        return Err(StoreError::SchemaFromTheFuture {
            path: path.to_path_buf(),
            found: current,
            known,
        });
    }

    let steps: Vec<&Migration> = migrations.iter().filter(|m| m.version > current).collect();
    if steps.is_empty() {
        return Ok(current);
    }
    // While the steps run, a larger page cache and a longer wait for the lock, and the size and
    // the wait the connection had after them.
    //
    // The cache: a step ends with a check of every foreign key, which looks up the parent of each
    // row by its index. The ids of updates and ACME records are random, so on a large ledger each
    // lookup reads another page, and with the default cache of 2 MiB the check of 1,000,000
    // commands took about 10 s against about 2 s with this one.
    // SQLite also takes the memory of the sort of a
    // `CREATE INDEX` from this size, so a step can hold up to the cache and as much again for its
    // sort. The cache takes memory only as pages are read, and it goes back to its size before
    // the open answers.
    //
    // The wait: a second opener, such as the command line beside a server that migrates, waits at
    // `BEGIN IMMEDIATE` for the step of the first to commit, and then finds the work done. A step
    // can take longer than the wait of a write ([`BUSY_TIMEOUT`]), on a large ledger or a slow
    // disk, so the second opener waits up to [`MIGRATION_WAIT`] instead.
    let cache: i64 = connection
        .query_row("PRAGMA cache_size", [], |row| row.get(0))
        .map_err(|error| StoreError::unopenable(path, &error))?;
    let wait: u64 = connection
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
        .map_err(|error| StoreError::unopenable(path, &error))?;
    connection
        .pragma_update(None, "cache_size", MIGRATION_CACHE_KIB)
        .and_then(|()| connection.busy_timeout(MIGRATION_WAIT))
        .map_err(|error| StoreError::unopenable(path, &error))?;
    let stepped = apply_steps(connection, path, &steps, known, hooks);
    let restored = connection
        .pragma_update(None, "cache_size", cache)
        .and_then(|()| connection.busy_timeout(std::time::Duration::from_millis(wait)));
    let before = stepped?;
    restored.map_err(|error| StoreError::unopenable(path, &error))?;
    Ok(before.unwrap_or(current))
}

/// The page cache of a connection while its migrations run, as `PRAGMA cache_size` takes it: a
/// negative number is a size in KiB, here 128 MiB.
pub const MIGRATION_CACHE_KIB: i64 = -131_072;

/// How long a connection whose migrations are due waits for the lock of another that migrates.
/// Longer than a step of a large ledger on a slow disk, so the second opener does not fail while
/// the first works.
pub const MIGRATION_WAIT: std::time::Duration = std::time::Duration::from_secs(600);

/// Apply `steps` in order, each in one transaction, and stop at the first that fails. Give the
/// version that the first step found under its lock.
fn apply_steps(
    connection: &Connection,
    path: &Path,
    steps: &[&Migration],
    known: u32,
    hooks: &Steps<'_>,
) -> Result<Option<u32>, StoreError> {
    let mut before = None;
    for migration in steps {
        // One transaction per migration, so an interrupted upgrade leaves the
        // database at the version it was rather than halfway to the next.
        //
        // `BEGIN IMMEDIATE`, and the version read again inside it. Two processes open
        // these databases: the server, and the command line beside it. Both reading the
        // version and then both applying the same migration is one of them failing on a
        // table that already exists. Taking the write lock first, and looking again with
        // it held, makes the second one find the work done. Found while making the
        // account commands work beside a running server.
        //
        // Foreign keys are off while a migration runs, and every key is checked before the
        // commit. SQLite rebuilds a table to change a column, and with the keys on, dropping the
        // old table deletes the rows of every table that cascades from it. The pragma does nothing
        // inside a transaction, so it is set before `BEGIN` and set back after the end.
        let apply = || -> rusqlite::Result<u32> {
            connection.execute_batch("BEGIN IMMEDIATE")?;
            let applied: Option<u32> =
                connection.query_row("SELECT MAX(version) FROM schema_version", [], |row| {
                    row.get(0)
                })?;
            let applied = applied.unwrap_or(0);
            if applied >= migration.version {
                connection.execute_batch("COMMIT")?;
                return Ok(applied);
            }
            connection.execute_batch(migration.statements)?;
            // The whole database, not only what this migration touched: a key that an edit by
            // hand broke before is found here too, and the migration waits until it is mended.
            let broken: Option<(String, String)> = connection
                .query_row(
                    r#"SELECT "table", parent FROM pragma_foreign_key_check LIMIT 1"#,
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((table, parent)) = broken {
                return Err(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY),
                    Some(format!(
                        "a row of {table} names a row of {parent} that is not there"
                    )),
                ));
            }
            connection.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                [migration.version],
            )?;
            (hooks.commit)(&|| connection.execute_batch("COMMIT"))?;
            Ok(applied)
        };
        // Before the transaction: a refusal writes nothing of the step, and the database stays at
        // the version before it.
        (hooks.prepare)(connection, migration.version)?;
        // A step can read every row of a table, so a first start after an upgrade can take a
        // while on a large database, and this line says what it waits for.
        tracing::info!(target: TARGET,
            database = %path.display(),
            version = migration.version,
            "migrating"
        );
        connection
            .pragma_update(None, "foreign_keys", "OFF")
            .map_err(|error| StoreError::unopenable(path, &error))?;
        let applied = apply();
        if applied.is_err() {
            let _ = connection.execute_batch("ROLLBACK");
        }
        // The keys go back on before either answer, and the failed migration is the answer that
        // names the cause.
        let keys_on = connection.pragma_update(None, "foreign_keys", "ON");
        let found = match applied {
            Ok(found) => found,
            Err(error) => {
                let schema = match &error {
                    rusqlite::Error::SqliteFailure(error, _)
                    | rusqlite::Error::SqlInputError { error, .. } => {
                        error.extended_code == rusqlite::ffi::SQLITE_ERROR
                    }
                    _ => false,
                };
                return Err(StoreError::MigrationFailed {
                    path: path.to_path_buf(),
                    version: migration.version,
                    problem: error.to_string(),
                    schema,
                });
            }
        };
        keys_on.map_err(|error| StoreError::unopenable(path, &error))?;
        before.get_or_insert(found);

        // Another process can have taken the database past this build while this loop
        // ran. Reading a schema from the future is what the check above the loop refuses,
        // and finding the work already done must not become a way around it: an older
        // binary would otherwise skip its own migration, see a version it does not know,
        // and carry on. Found by review.
        let reached: Option<u32> = connection
            .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
                row.get(0)
            })
            .map_err(|error| StoreError::unopenable(path, &error))?;
        let reached = reached.unwrap_or(0);
        if reached > known {
            return Err(StoreError::SchemaFromTheFuture {
                path: path.to_path_buf(),
                found: reached,
                known,
            });
        }

        tracing::info!(target: TARGET,
            database = %path.display(),
            version = migration.version,
            "migrated"
        );
    }
    Ok(before)
}

/// Narrow a database file to the mode the layout asks for.
///
/// Narrowing only, the same rule the config root follows: a file somebody made
/// stricter stays stricter, and one left readable by an unset umask does not.
///
/// Through a descriptor opened with no link followed, so the mode read and the mode set are of the
/// one file, and a link put at the name after the open of the database is refused rather than
/// followed.
#[cfg(unix)]
fn narrow_mode(path: &Path, opened: &Path) -> Result<(), StoreError> {
    use rustix::fs::{Mode, OFlags};

    let unopenable = |error: rustix::io::Errno| {
        StoreError::unopenable(
            path,
            &std::io::Error::from_raw_os_error(error.raw_os_error()),
        )
    };
    let file = rustix::fs::open(
        opened,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(unopenable)?;
    let current = std_mode(rustix::fs::fstat(&file).map_err(unopenable)?.st_mode) & 0o777;
    let narrowed = current & DATABASE_MODE;
    if narrowed == current {
        return Ok(());
    }
    rustix::fs::fchmod(&file, rustix_mode(narrowed)).map_err(unopenable)
}

#[cfg(not(unix))]
fn narrow_mode(_path: &Path, _opened: &Path) -> Result<(), StoreError> {
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A kernel with no `statx`, and a filter that refuses it, leave the look at the descriptors of
    /// the process to `stat`, which still finds a file that the process holds. Another refusal of
    /// `statx` refuses the look, and names the descriptor. Break: take every refusal for a kernel
    /// with no `statx`, or none.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_kernel_with_no_statx_falls_back_to_stat() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("held");
        let held = std::fs::File::create(&path).unwrap();
        let identity = identity_of(&rustix::fs::stat(&path).unwrap());
        for error in [rustix::io::Errno::NOSYS, rustix::io::Errno::PERM] {
            STATX_ANSWERS.with(|answers| answers.set(Some(error)));
            let found = process_holds(identity);
            STATX_ANSWERS.with(|answers| answers.set(None));
            assert_eq!(found, Ok(true), "{error:?}");
        }
        STATX_ANSWERS.with(|answers| answers.set(Some(rustix::io::Errno::IO)));
        let found = process_holds(identity);
        STATX_ANSWERS.with(|answers| answers.set(None));
        let refused = found.unwrap_err();
        assert!(refused.starts_with("reading descriptor "), "{refused}");
        assert_eq!(process_holds(identity), Ok(true));
        drop(held);
    }

    /// Each setting of what a delete leaves reads back on the connection that asked for it, and
    /// the default of SQLite sets nothing. Break: send `Zeroed` to `FAST`.
    #[test]
    fn each_setting_of_what_a_delete_leaves_reads_back() {
        for (freed, expected) in [
            (Freed::Left, 0),
            (Freed::ZeroedInPlace, 2),
            (Freed::Zeroed, 1),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("a.sqlite");
            let connection = open_as(&path, Durability::Flush, freed, &[]).unwrap();
            let set: i64 = connection
                .query_row("PRAGMA secure_delete", [], |row| row.get(0))
                .unwrap();
            assert_eq!(set, expected, "{freed:?}");
        }
    }

    const ONE: &[Migration] = &[Migration {
        version: 1,
        statements: "CREATE TABLE thing (a INTEGER)",
    }];

    const TWO: &[Migration] = &[
        Migration {
            version: 1,
            statements: "CREATE TABLE thing (a INTEGER)",
        },
        Migration {
            version: 2,
            statements: "ALTER TABLE thing ADD COLUMN b TEXT",
        },
    ];

    fn version(connection: &Connection) -> u32 {
        connection
            .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    /// A store that asks for `secure_delete = FAST` gets it before its migrations, and a store
    /// that asks for nothing opens as SQLite leaves it. Breaks: no pragma, and the store that asks
    /// reads 0; the pragma on every store, and the other reads 2.
    #[test]
    fn only_a_store_that_asks_zeroes_what_it_deletes() {
        for (freed, expected) in [(Freed::Left, 0), (Freed::ZeroedInPlace, 2)] {
            let dir = tempfile::tempdir().unwrap();
            let seen = std::cell::Cell::new(-1);
            let steps: &[Migration] = &[Migration {
                version: 1,
                statements: "CREATE TABLE thing (a INTEGER)",
            }];
            let (connection, _) = open_with(
                &dir.path().join("t.sqlite"),
                Durability::Flush,
                freed,
                steps,
                &Steps {
                    prepare: &|connection, _| {
                        seen.set(
                            connection
                                .query_row("PRAGMA secure_delete", [], |row| row.get(0))
                                .unwrap(),
                        );
                        Ok(())
                    },
                    commit: &|commit| commit(),
                },
            )
            .unwrap();
            let set: i64 = connection
                .query_row("PRAGMA secure_delete", [], |row| row.get(0))
                .unwrap();
            assert_eq!((set, seen.get()), (expected, expected), "{freed:?}");
        }
    }

    /// A step that its prepare refuses writes nothing: the open answers the error of the prepare as
    /// it is, and the database stays at the step before, without the table of the refused step.
    /// Break: call the prepare after the step has run and committed, and the version reads 2.
    #[test]
    fn a_step_that_its_prepare_refuses_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let steps: &[Migration] = &[
            Migration {
                version: 1,
                statements: "CREATE TABLE thing (a INTEGER)",
            },
            Migration {
                version: 2,
                statements: "CREATE TABLE other (b INTEGER)",
            },
        ];
        let refused = open_with(
            &path,
            Durability::Flush,
            Freed::Left,
            steps,
            &Steps {
                prepare: &|_, version| match version {
                    2 => Err(StoreError::Refused {
                        problem: String::from("not step 2"),
                    }),
                    _ => Ok(()),
                },
                commit: &|commit| commit(),
            },
        );
        assert!(
            matches!(&refused, Err(StoreError::Refused { problem }) if problem == "not step 2"),
            "{refused:?}"
        );

        let connection = Connection::open(&path).unwrap();
        assert_eq!(version(&connection), 1);
        let other: bool = connection
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'other')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!other);
    }

    #[test]
    fn a_new_database_runs_every_migration() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let connection = open(&path, Durability::Flush, TWO).unwrap();
        assert_eq!(version(&connection), 2);
    }

    /// Forward only, and only the ones that are missing.
    #[test]
    fn an_old_database_is_brought_forward_and_no_further() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");

        let connection = open(&path, Durability::Flush, ONE).unwrap();
        assert_eq!(version(&connection), 1);
        connection
            .execute("INSERT INTO thing (a) VALUES (1)", [])
            .unwrap();
        drop(connection);

        let connection = open(&path, Durability::Flush, TWO).unwrap();
        assert_eq!(version(&connection), 2);
        // The row that was there before is still there: a migration adds, it
        // does not rebuild.
        let rows: i64 = connection
            .query_row("SELECT COUNT(*) FROM thing", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1);
    }

    /// A database written by a newer build stops this one, naming both
    /// versions. Reading a newer schema with an older binary misreads columns
    /// and says nothing, which is worse than not starting.
    #[test]
    fn a_schema_from_the_future_is_refused_and_the_message_names_both() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        drop(open(&path, Durability::Flush, TWO).unwrap());

        let error = open(&path, Durability::Flush, ONE).expect_err("2 is newer than 1");
        let text = error.to_string();
        assert!(text.contains('2'), "{text}");
        assert!(text.contains('1'), "{text}");
        assert!(matches!(error, StoreError::SchemaFromTheFuture { .. }));
    }

    /// A migration that makes a table again keeps the rows of the tables that point at it, because
    /// foreign keys are off while it runs. They are on again after it, and a migration that leaves
    /// a key broken is refused whole.
    #[test]
    fn a_migration_runs_with_foreign_keys_off_and_checked() {
        const PARENT: Migration = Migration {
            version: 1,
            statements: "
                CREATE TABLE parent (id TEXT PRIMARY KEY, n INTEGER NOT NULL);
                CREATE TABLE child (
                    parent TEXT NOT NULL REFERENCES parent (id) ON DELETE CASCADE
                );
            ",
        };
        const REBUILT: &[Migration] = &[
            PARENT,
            Migration {
                version: 2,
                statements: "
                    CREATE TABLE parent_new (id TEXT PRIMARY KEY, n INTEGER);
                    INSERT INTO parent_new (id, n) SELECT id, n FROM parent;
                    DROP TABLE parent;
                    ALTER TABLE parent_new RENAME TO parent;
                ",
            },
        ];
        const BROKEN: &[Migration] = &[
            PARENT,
            Migration {
                version: 2,
                statements: "INSERT INTO child (parent) VALUES ('nobody')",
            },
        ];

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let connection = open(&path, Durability::Flush, &[PARENT]).unwrap();
        connection
            .execute_batch("INSERT INTO parent VALUES ('a', 1); INSERT INTO child VALUES ('a');")
            .unwrap();
        drop(connection);
        let connection = open(&path, Durability::Flush, REBUILT).unwrap();
        let children: i64 = connection
            .query_row("SELECT COUNT(*) FROM child", [], |row| row.get(0))
            .unwrap();
        assert_eq!(children, 1, "the rebuild cascaded into the child");
        let on: bool = connection
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .unwrap();
        assert!(on, "foreign keys are off after the migration");
        drop(connection);

        let other = dir.path().join("broken.sqlite");
        drop(open(&other, Durability::Flush, &[PARENT]).unwrap());
        let error = open(&other, Durability::Flush, BROKEN).expect_err("a key is broken");
        assert!(
            matches!(
                &error,
                StoreError::MigrationFailed { version: 2, problem, .. }
                    if problem.contains("a row of child names a row of parent")
            ),
            "{error}"
        );
        let connection = open(&other, Durability::Flush, &[PARENT]).unwrap();
        assert_eq!(version(&connection), 1, "the version moved anyway");
    }

    /// A migration that fails undoes the part that had worked.
    ///
    /// Its first two statements succeed before the third fails, so this fails
    /// if the `BEGIN` and `ROLLBACK` are removed: the new table and the new row
    /// would survive. A migration whose first statement fails proves nothing,
    /// which is what the first version of this test did. Found by review.
    #[test]
    fn a_migration_that_fails_undoes_the_part_that_worked() {
        const BROKEN: &[Migration] = &[
            Migration {
                version: 1,
                statements: "CREATE TABLE thing (a INTEGER)",
            },
            Migration {
                version: 2,
                statements: "
                    CREATE TABLE another (b TEXT);
                    INSERT INTO thing (a) VALUES (99);
                    CREATE TABLE thing (a INTEGER);
                ",
            },
        ];

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let error = open(&path, Durability::Flush, BROKEN).expect_err("thing exists already");
        assert!(matches!(
            error,
            StoreError::MigrationFailed { version: 2, .. }
        ));

        let connection = open(&path, Durability::Flush, ONE).unwrap();
        assert_eq!(version(&connection), 1, "the version moved anyway");

        let half_done: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'another'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(half_done, 0, "a table the failed migration made survived");

        let rows: i64 = connection
            .query_row("SELECT COUNT(*) FROM thing", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 0, "a row the failed migration wrote survived");
    }

    /// The steps run with the page cache of [`MIGRATION_CACHE_KIB`] and the wait of
    /// [`MIGRATION_WAIT`], and the open gives the connection back with the cache and the wait it
    /// had: after steps that ran, after steps that failed, and where no step was due. Breaks: no
    /// larger cache or wait, or a cache or a wait left as it was for the steps.
    #[test]
    fn the_steps_run_with_a_larger_cache_and_wait_and_the_open_gives_them_back() {
        const SEEN: &str = "CREATE TABLE seen AS SELECT cache_size FROM pragma_cache_size;
                            CREATE TABLE waited AS SELECT * FROM pragma_busy_timeout";
        const SEES: &[Migration] = &[
            Migration {
                version: 1,
                statements: "CREATE TABLE thing (a INTEGER)",
            },
            Migration {
                version: 2,
                statements: SEEN,
            },
        ];
        const FAILS: &[Migration] = &[
            Migration {
                version: 1,
                statements: "CREATE TABLE thing (a INTEGER)",
            },
            Migration {
                version: 2,
                statements: SEEN,
            },
            Migration {
                version: 3,
                statements: "CREATE TABLE thing (a INTEGER)",
            },
        ];
        let read = |connection: &Connection, sql: &str| -> i64 {
            connection.query_row(sql, [], |row| row.get(0)).unwrap()
        };
        let settings = |connection: &Connection| {
            (
                read(connection, "PRAGMA cache_size"),
                read(connection, "PRAGMA busy_timeout"),
            )
        };
        let cache = read(&Connection::open_in_memory().unwrap(), "PRAGMA cache_size");
        assert_ne!(cache, MIGRATION_CACHE_KIB);
        let normal = (cache, i64::try_from(BUSY_TIMEOUT.as_millis()).unwrap());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");

        let connection = open(&path, Durability::Flush, SEES).unwrap();
        assert_eq!(read(&connection, "SELECT * FROM seen"), MIGRATION_CACHE_KIB);
        let waited = i64::try_from(MIGRATION_WAIT.as_millis()).unwrap();
        assert_eq!(read(&connection, "SELECT * FROM waited"), waited);
        assert_eq!(settings(&connection), normal, "after steps that ran");
        drop(connection);

        let connection = open(&path, Durability::Flush, SEES).unwrap();
        assert_eq!(settings(&connection), normal, "with no step due");
        drop(connection);

        let connection = Connection::open(&path).unwrap();
        let had = settings(&connection);
        let error = migrate(
            &connection,
            &path,
            FAILS,
            &Steps {
                prepare: &|_, _| Ok(()),
                commit: &|commit| commit(),
            },
        )
        .expect_err("thing exists already");
        assert!(matches!(
            error,
            StoreError::MigrationFailed { version: 3, .. }
        ));
        assert_eq!(settings(&connection), had, "after a step that failed");
    }

    /// A second opener whose steps are due waits for the lock that another connection holds, and
    /// runs its steps once that connection commits, rather than failing.
    #[test]
    fn a_second_opener_waits_for_the_lock_and_then_migrates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        drop(open(&path, Durability::Flush, ONE).unwrap());
        let holder = Connection::open(&path).unwrap();
        holder.execute_batch("BEGIN IMMEDIATE").unwrap();
        let opener = {
            let path = path.clone();
            std::thread::spawn(move || open(&path, Durability::Flush, TWO).map(|c| version(&c)))
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!opener.is_finished(), "the opener waits for the lock");
        holder.execute_batch("COMMIT").unwrap();
        assert_eq!(opener.join().unwrap().unwrap(), 2);
    }

    #[test]
    fn a_database_uses_write_ahead_logging_and_the_durability_it_was_given() {
        let dir = tempfile::tempdir().unwrap();
        for (name, durability, expected) in [
            ("flush.sqlite", Durability::Flush, 2),
            ("relaxed.sqlite", Durability::Relaxed, 1),
        ] {
            let path = dir.path().join(name);
            let connection = open(&path, durability, ONE).unwrap();

            let mode: String = connection
                .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                .unwrap();
            assert!(mode.eq_ignore_ascii_case("wal"), "{name}: {mode}");

            // 2 is FULL and 1 is NORMAL, which is what SQLite reports back.
            let synchronous: i64 = connection
                .query_row("PRAGMA synchronous", [], |row| row.get(0))
                .unwrap();
            assert_eq!(synchronous, expected, "{name}");

            // On macOS alone: a full sync of each commit, or of each checkpoint.
            let apple = i64::from(cfg!(target_vendor = "apple"));
            let full = ["fullfsync", "checkpoint_fullfsync"].map(|pragma| {
                connection
                    .query_row(&format!("PRAGMA {pragma}"), [], |row| row.get::<_, i64>(0))
                    .unwrap()
            });
            let expected = match durability {
                Durability::Flush => [apple, 0],
                Durability::Relaxed => [0, apple],
            };
            assert_eq!(full, expected, "{name}");
        }
    }

    /// The pragmas for macOS, which only a Mac sets, read back in SQLite on any system. Breaks: the
    /// name of one misspelt, which SQLite ignores; no `fullfsync` for `Flush`.
    #[test]
    fn a_durability_on_macos_asks_for_full_syncs() {
        for (durability, expected) in [
            (Durability::Flush, [2, 1, 0]),
            (Durability::Relaxed, [1, 0, 1]),
        ] {
            let connection = Connection::open_in_memory().unwrap();
            for (pragma, value) in durability.pragmas(true) {
                connection.pragma_update(None, pragma, value).unwrap();
            }
            let read = ["synchronous", "fullfsync", "checkpoint_fullfsync"].map(|pragma| {
                connection
                    .query_row(&format!("PRAGMA {pragma}"), [], |row| row.get::<_, i64>(0))
                    .unwrap()
            });
            assert_eq!(read, expected, "{durability:?}");
            assert_eq!(
                durability.pragmas(false),
                &durability.pragmas(true)[..1],
                "no other system sets more than `synchronous`"
            );
        }
    }

    /// A link at the name of a database is refused at the open, to a database elsewhere and to
    /// nothing: the target is not made, written, migrated or narrowed. Review found a link followed
    /// by an open after a check of the name.
    #[cfg(unix)]
    #[test]
    fn a_link_at_the_name_of_a_database_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let target = elsewhere.join("t.sqlite");
        drop(open(&target, Durability::Flush, ONE).unwrap());
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let before = std::fs::read(&target).unwrap();
        let listed = |at: &Path| {
            let mut names: Vec<_> = std::fs::read_dir(at)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let files = listed(&elsewhere);
        let linked = dir.path().join("linked.sqlite");
        std::os::unix::fs::symlink(&target, &linked).unwrap();
        let refused = open(&linked, Durability::Flush, TWO);
        assert!(
            matches!(refused, Err(StoreError::Unopenable { .. })),
            "{refused:?}"
        );
        assert_eq!(std::fs::read(&target).unwrap(), before);
        assert_eq!(listed(&elsewhere), files, "a side file was made");
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "the target was narrowed");

        let dangling = dir.path().join("dangling.sqlite");
        let nowhere = elsewhere.join("nowhere.sqlite");
        std::os::unix::fs::symlink(&nowhere, &dangling).unwrap();
        let refused = open(&dangling, Durability::Flush, ONE);
        assert!(
            matches!(refused, Err(StoreError::Unopenable { .. })),
            "{refused:?}"
        );
        assert!(!nowhere.exists(), "the open made the target of the link");
        assert_eq!(listed(&elsewhere), files);
    }

    /// The narrowing of the mode follows no link at the name either.
    #[cfg(unix)]
    #[test]
    fn the_narrowing_follows_no_link() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"x").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let linked = dir.path().join("linked");
        std::os::unix::fs::symlink(&target, &linked).unwrap();
        assert!(narrow_mode(&linked, &linked).is_err());
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        narrow_mode(&target, &target).unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn a_database_is_not_readable_by_anybody_else() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        drop(open(&path, Durability::Flush, ONE).unwrap());

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "somebody else can read it: {mode:o}");
    }

    /// Each event of the open names its target, `state::open`, which `docs/server/observability.md` covers
    /// under `state`, so a move of this file keeps the target. The scan reads the file by its place
    /// under `src/`, which the move keeps. Break: drop `target: TARGET,` from the line `migrating`.
    #[test]
    fn each_event_of_the_open_names_its_target() {
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/open.rs"))
                .unwrap();
        let production = text.split("\nmod tests {").next().unwrap();
        let mut named = 0;
        for level in ["trace", "debug", "info", "warn", "error"] {
            let call = format!("tracing::{level}!(");
            for (start, _) in production.match_indices(&call) {
                let rest = production[start + call.len()..].trim_start();
                assert!(
                    rest.starts_with("target: TARGET,"),
                    "an event names no target: {}",
                    &production[start..start + 60]
                );
                named += 1;
            }
        }
        assert!(named >= 2, "the scan found {named} events");
        assert_eq!(TARGET, "state::open");
    }
}

/// The copy of a live database beside a writer: one snapshot, a writer that goes on, an end, and
/// a refusal that frees the source.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod copy_tests {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, Instant};

    use super::*;

    /// The rows that every writer transaction changes, spread through the store.
    const MARKERS: i64 = 64;

    /// The outer limit of each wait. It only stops a test that hangs.
    const OUTER: Duration = Duration::from_secs(60);

    /// The variable that hands the two paths of a copy to [`copy_in_a_child`].
    const CHILD: &str = "SQLITE_BASE_COPY_IN_A_CHILD";

    /// A store in write-ahead logging with `rows` rows of filler, each of about one page, and a
    /// row of `generation`. Each writer transaction sets the generation and every marker to one
    /// new value, so the store holds one value wherever it is read, and a copy that mixes two
    /// states of it holds two. No checkpoint runs by itself.
    fn store(dir: &Path, rows: i64) -> PathBuf {
        let path = dir.join("store.sqlite");
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
                 CREATE TABLE filler (id INTEGER PRIMARY KEY, g INTEGER NOT NULL, pad BLOB NOT NULL);
                 CREATE TABLE generation (g INTEGER NOT NULL);
                 INSERT INTO generation VALUES (0);",
            )
            .unwrap();
        connection
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
                 INSERT INTO filler SELECT i, 0, zeroblob(3000) FROM n",
                [rows],
            )
            .unwrap();
        connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
        path
    }

    /// The ids of the markers of a store of `rows` rows, from its start to its end.
    fn markers(rows: i64) -> impl Iterator<Item = i64> {
        (1..=MARKERS).map(move |marker| marker * rows / MARKERS)
    }

    /// A writer of the store that waits for no lock, so a lock that it meets is an error, that
    /// runs no checkpoint by itself, and that does not wait for the disk at a commit, so a slow
    /// disk does not stretch a test.
    fn writer(path: &Path) -> Connection {
        let connection = Connection::open(path).unwrap();
        connection.busy_timeout(Duration::ZERO).unwrap();
        connection
            .execute_batch("PRAGMA synchronous = OFF")
            .unwrap();
        connection
            .query_row("PRAGMA wal_autocheckpoint = 0", [], |_| Ok(()))
            .unwrap();
        connection
    }

    /// One writer transaction: the generation `g` in `generation` and in every marker.
    fn commit(connection: &Connection, rows: i64, g: i64) -> rusqlite::Result<()> {
        let transaction = connection.unchecked_transaction()?;
        transaction.execute("UPDATE generation SET g = ?1", [g])?;
        for id in markers(rows) {
            transaction.execute("UPDATE filler SET g = ?1 WHERE id = ?2", [g, id])?;
        }
        transaction.commit()
    }

    /// The generations that the store at `path` holds, in `generation` and in its markers.
    fn generations(path: &Path, rows: i64) -> BTreeSet<i64> {
        let connection = Connection::open(path).unwrap();
        let mut found: BTreeSet<i64> = BTreeSet::new();
        found.insert(
            connection
                .query_row("SELECT g FROM generation", [], |row| row.get(0))
                .unwrap(),
        );
        for id in markers(rows) {
            found.insert(
                connection
                    .query_row("SELECT g FROM filler WHERE id = ?1", [id], |row| row.get(0))
                    .unwrap(),
            );
        }
        found
    }

    fn integrity(path: &Path) -> String {
        Connection::open(path)
            .unwrap()
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap()
    }

    /// `PRAGMA wal_checkpoint(TRUNCATE)` with no wait: whether a reader kept it from the end.
    fn checkpoint_busy(connection: &Connection) -> i64 {
        connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
            .unwrap()
    }

    /// A copy holds the snapshot from its start while a writer commits and a checkpoint runs. The
    /// test holds a read of the destination. The copy begins its read of the source, which fixes
    /// its snapshot, and then waits for the destination before it copies a page; a probe sees it
    /// hold the destination for writing. Meanwhile the writer commits twice with no wait, and
    /// between them a checkpoint answers busy and lets the write lock go. Then the test lets the
    /// destination go, and the copy holds the generation from before, in write-ahead logging as
    /// its source. The copy waits for a lock up to the outer limit of the test rather than the
    /// 5 s of a backup, so a slow machine does not make it give up, and the test checks that it
    /// let the destination go within that wait. Break: copy in steps of 64 pages again, and the
    /// commits after the first step start the copy again, so it ends with a later generation.
    #[test]
    fn a_copy_holds_its_snapshot_while_a_writer_and_a_checkpoint_go_on() {
        const ROWS: i64 = 400;
        let dir = tempfile::tempdir().unwrap();
        let path = store(dir.path(), ROWS);
        let writer = writer(&path);
        commit(&writer, ROWS, 1).unwrap();
        let copy = dir.path().join("copy.sqlite");
        let held = Connection::open(&copy).unwrap();
        held.execute_batch("BEGIN").unwrap();
        let _: i64 = held
            .query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))
            .unwrap();

        let (done, copied) = mpsc::channel();
        let (from, to) = (path.clone(), copy.clone());
        std::thread::spawn(move || {
            let _ = done.send(copy_waiting(&from, &to, OUTER));
        });
        let probe = Connection::open(&copy).unwrap();
        probe.busy_timeout(Duration::ZERO).unwrap();
        let began = Instant::now();
        loop {
            match probe.execute_batch("BEGIN IMMEDIATE") {
                Ok(()) => probe.execute_batch("ROLLBACK").unwrap(),
                Err(rusqlite::Error::SqliteFailure(error, _))
                    if error.code == rusqlite::ErrorCode::DatabaseBusy =>
                {
                    break;
                }
                Err(error) => panic!("the probe of the destination: {error}"),
            }
            if let Ok(result) = copied.try_recv() {
                panic!("the copy ended before it held the destination: {result:?}");
            }
            assert!(
                began.elapsed() < OUTER,
                "the copy never held the destination"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let holding = Instant::now();

        commit(&writer, ROWS, 2).expect("a writer commits while the copy holds its snapshot");
        assert_eq!(
            checkpoint_busy(&writer),
            1,
            "the snapshot of the copy holds the log"
        );
        commit(&writer, ROWS, 3).expect("the checkpoint let the write lock go");
        held.execute_batch("COMMIT").unwrap();
        drop(held);
        let waited = holding.elapsed();
        assert!(
            waited < OUTER,
            "the test let the destination go after {waited:?}, past the wait of the copy"
        );
        copied
            .recv_timeout(OUTER)
            .expect("the copy ends")
            .expect("the copy works");

        assert_eq!(generations(&copy, ROWS), BTreeSet::from([1]));
        assert_eq!(integrity(&copy), "ok");
        let mode: String = Connection::open(&copy)
            .unwrap()
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal", "the copy keeps the header of its source");
        assert_eq!(generations(&path, ROWS), BTreeSet::from([3]));
    }

    /// The copy of [`a_copy_beside_a_writer_of_five_commits_a_second_ends`], in a child process
    /// that the test can kill. It does nothing where the test did not start it.
    #[test]
    #[ignore = "a child process of a_copy_beside_a_writer_of_five_commits_a_second_ends"]
    fn copy_in_a_child() {
        let Ok(paths) = std::env::var(CHILD) else {
            return;
        };
        let (from, to) = paths.split_once('\n').unwrap();
        online_backup(Path::new(from), Path::new(to)).unwrap();
    }

    /// A store of 12,800 pages, about 50 MB, copied in a child process while a writer commits a
    /// generation every 200 ms. The copy ends with one generation, and no commit of the writer
    /// failed. The writer commits once before the copy starts, and stops on every way out of the
    /// test and at its own deadline. A copy in one step can end before the next commit, so the
    /// test does not hold that a commit falls inside the copy; it holds that the copy ends beside
    /// the writer. Break: copy in steps of 64 pages with a pause of 10 ms again. A pass then takes
    /// 2 s, each commit starts it again, and the test kills the child at its limit and fails. A
    /// writer that stops for a whole pass lets that break pass, so the test of the snapshot above
    /// is the one that holds the order of the commits and the copy.
    #[test]
    fn a_copy_beside_a_writer_of_five_commits_a_second_ends() {
        const ROWS: i64 = 12_800;
        let dir = tempfile::tempdir().unwrap();
        let path = store(dir.path(), ROWS);
        let copy = dir.path().join("copy.sqlite");

        let stop = Arc::new(AtomicBool::new(false));
        let (ready, started) = mpsc::channel();
        let writing = {
            let (stop, path) = (Arc::clone(&stop), path.clone());
            std::thread::spawn(move || {
                let writer = writer(&path);
                let mut failures = Vec::new();
                let mut g = 1;
                if let Err(error) = commit(&writer, ROWS, g) {
                    failures.push(error.to_string());
                }
                let _ = ready.send(());
                let began = Instant::now();
                while !stop.load(Ordering::Relaxed) && began.elapsed() < OUTER * 2 {
                    std::thread::sleep(Duration::from_millis(200));
                    g += 1;
                    if let Err(error) = commit(&writer, ROWS, g) {
                        failures.push(error.to_string());
                    }
                }
                failures
            })
        };
        /// Stops the writer on every way out of the test.
        struct Stop(Arc<AtomicBool>);
        impl Drop for Stop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let stopping = Stop(Arc::clone(&stop));
        started.recv_timeout(OUTER).expect("the writer starts");

        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "open::copy_tests::copy_in_a_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env(CHILD, format!("{}\n{}", path.display(), copy.display()))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let began = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if began.elapsed() > OUTER {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the copy beside the writer did not end in {OUTER:?}");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let mut said = String::new();
        if let Some(mut stderr) = child.stderr.take() {
            let _ = std::io::Read::read_to_string(&mut stderr, &mut said);
        }
        drop(stopping);
        let failures = writing.join().unwrap();
        assert!(status.success(), "the copy failed: {said}");
        assert!(failures.is_empty(), "the writer failed: {failures:?}");
        assert_eq!(generations(&copy, ROWS).len(), 1);
        assert_eq!(integrity(&copy), "ok");
    }

    /// A source that another connection holds in exclusive locking mode is refused after the
    /// wait of the copy, with the paths of the source and of the copy, and nothing of it is
    /// copied. Once the holder closes, the
    /// copy works. Break: retry a busy step without end, and the copy never answers.
    #[test]
    fn a_source_that_stays_locked_is_refused_after_its_wait() {
        const ROWS: i64 = 100;
        let dir = tempfile::tempdir().unwrap();
        let path = store(dir.path(), ROWS);
        let holder = Connection::open(&path).unwrap();
        holder
            .execute_batch("PRAGMA locking_mode = EXCLUSIVE; UPDATE generation SET g = 1;")
            .unwrap();
        let copy = dir.path().join("copy.sqlite");

        let (done, copied) = mpsc::channel();
        let (from, to) = (path.clone(), copy.clone());
        let began = Instant::now();
        std::thread::spawn(move || {
            let _ = done.send(online_backup(&from, &to));
        });
        let refused = copied
            .recv_timeout(Duration::from_secs(30))
            .expect("the copy answers");
        let waited = began.elapsed();
        let Err(StoreError::Failed { problem, .. }) = refused else {
            panic!("a locked source is refused, not {refused:?}");
        };
        assert!(problem.contains("was busy or locked"), "{problem}");
        assert!(problem.contains(&path.display().to_string()), "{problem}");
        assert!(problem.contains(&copy.display().to_string()), "{problem}");
        assert!(
            waited >= BUSY_TIMEOUT - Duration::from_secs(1),
            "the copy waited {waited:?} for the lock"
        );
        let tables: i64 = Connection::open(&copy)
            .unwrap()
            .query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))
            .unwrap();
        assert_eq!(tables, 0, "nothing of the source was copied");

        drop(holder);
        std::fs::remove_file(&copy).unwrap();
        online_backup(&path, &copy).unwrap();
        assert_eq!(generations(&copy, ROWS), BTreeSet::from([0, 1]));
        assert_eq!(integrity(&copy), "ok");
    }

    /// A copy whose destination cannot be written, in a directory made read-only, is refused
    /// with the paths of the source and of the copy, as SQLite does not say which side failed,
    /// and leaves the source free: a writer commits with no wait,
    /// a checkpoint folds in the whole log, and the source reads whole. A user that writes into
    /// a read-only directory anyway, as root does, cannot meet the failure, so the test says so
    /// and stops there.
    #[test]
    fn a_copy_whose_destination_fails_is_refused_and_frees_the_source() {
        use std::os::unix::fs::PermissionsExt as _;
        const ROWS: i64 = 400;
        let dir = tempfile::tempdir().unwrap();
        let path = store(dir.path(), ROWS);
        let writer = writer(&path);
        commit(&writer, ROWS, 1).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let copy = out.join("copy.sqlite");
        std::fs::File::create(&copy).unwrap();
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::File::create(out.join("probe")).is_ok() {
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o700)).unwrap();
            eprintln!("this user writes into a read-only directory, so no copy fails there");
            return;
        }
        let refused = online_backup(&path, &copy);
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o700)).unwrap();
        let Err(StoreError::Failed { problem, .. }) = refused else {
            panic!("a destination that cannot be written is refused, not {refused:?}");
        };
        assert!(problem.contains(&path.display().to_string()), "{problem}");
        assert!(problem.contains(&copy.display().to_string()), "{problem}");
        assert!(!problem.contains("busy or locked"), "{problem}");

        commit(&writer, ROWS, 2).expect("the source is free for a writer");
        assert_eq!(checkpoint_busy(&writer), 0, "no reader holds the log");
        assert_eq!(integrity(&path), "ok");
        assert_eq!(generations(&path, ROWS), BTreeSet::from([2]));
    }

    /// Each answer of the step but done is refused with both paths. A held lock says so, whether
    /// it comes as the step result `Busy` or `Locked` or as an error with any extended code of
    /// either, such as a busy recovery of the log, and no other failure says so. Break: read only
    /// the step results as a held lock, and the extended codes come out as other failures.
    #[test]
    fn each_refusal_of_a_copy_names_both_paths_and_a_lock_by_any_code() {
        use rusqlite::backup::StepResult;
        use rusqlite::ffi;
        let (from, to) = (
            Path::new("/state/state.sqlite"),
            Path::new("/stage/state.sqlite"),
        );
        let error = |code| Err(rusqlite::Error::SqliteFailure(ffi::Error::new(code), None));
        let refusal = |step| match copied(from, to, step) {
            Err(StoreError::Failed { operation, problem }) => {
                assert_eq!(operation, "copying a database");
                assert!(
                    problem.starts_with("/state/state.sqlite to /stage/state.sqlite: "),
                    "{problem}"
                );
                problem
            }
            other => panic!("a step that is not done is refused, not {other:?}"),
        };

        assert!(copied(from, to, Ok(StepResult::Done)).is_ok());
        let held = [
            Ok(StepResult::Busy),
            Ok(StepResult::Locked),
            error(ffi::SQLITE_BUSY),
            error(ffi::SQLITE_BUSY_RECOVERY),
            error(ffi::SQLITE_BUSY_SNAPSHOT),
            error(ffi::SQLITE_LOCKED),
            error(ffi::SQLITE_LOCKED_SHAREDCACHE),
        ];
        for step in held {
            let problem = refusal(step);
            assert!(problem.contains("was busy or locked"), "{problem}");
        }
        let other = [
            Ok(StepResult::More),
            error(ffi::SQLITE_FULL),
            error(ffi::SQLITE_CANTOPEN),
            error(ffi::SQLITE_IOERR_WRITE),
            error(ffi::SQLITE_READONLY),
        ];
        for step in other {
            let problem = refusal(step);
            assert!(!problem.contains("busy or locked"), "{problem}");
        }
    }
}
