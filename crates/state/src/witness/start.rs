//! The open of `serials.sqlite` at a start (ADR-194 Decisions 11 and 12,
//! `docs/12-zone-replication/01-serial-witness.md`, "The start" and "A lost or damaged witness").
//!
//! The mark `witness_since` of `control.sqlite` says that the witness exists. Beside it, the start
//! finds one of five things: no mark and no store, which is the first start of this build. No mark
//! and a store, which is a first start that stopped before its mark. The mark and a store. The mark
//! and no store, which is a lost witness. Or a file that does not read, which is a lost witness
//! too, whatever the mark says, because a store existed.
//!
//! A lost witness fails closed. The file that does not read moves aside, and the start makes a new
//! store whose mark of a lost history is set from its first commit: it builds the store under
//! [`NEW_FILE`] and renames it into place. So no file under [`super::FILE`] ever lacks the mark
//! after a loss, and a crash at any step reads as the same loss at the next start.

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};

use super::{
    COLUMNS, FILE, MAX_APPLIED, MAX_QUARANTINE_ROWS, MAX_WITNESS_ROWS, MIGRATIONS, SerialWitness,
    WitnessRows, applied, quarantine, uncovered,
};
use crate::ControlStore;
use crate::error::StoreError;
use crate::open::{Durability, Freed, flags, open_versioned, resolved};

/// The name of the new store that a start makes after a loss, before it moves into place. A start
/// deletes one that it finds: a crash left it, and no reader trusted it.
pub const NEW_FILE: &str = "serials.sqlite.new";

/// The name under which a start moves aside a file that does not read, with its `-wal` and its
/// `-shm`. A second such file is `serials.sqlite.damaged.2`, and on. The server never reads it.
pub const DAMAGED_FILE: &str = "serials.sqlite.damaged";

/// The file that names the name aside that a start chose, from before its first move until after
/// its last. A start that a crash cut short moves the rest to the same name, so a file and its log
/// stay together.
pub const ASIDE_FILE: &str = "serials.sqlite.aside";

/// The most octets that the file and its `-wal` hold together: room for [`MAX_WITNESS_ROWS`]
/// witness rows and [`MAX_QUARANTINE_ROWS`] quarantine rows, each of 2 KiB with its index, and
/// [`MAX_APPLIED`] entries of 512 octets. The longest witness row holds the apex and its text, a
/// digest and a zone id, and the longest quarantine row the apex, its text and an id, each well
/// under that. A larger file is damage, which the start reads with no integrity check, so the
/// check of a start has a bound.
pub const MAX_FILE_BYTES: u64 =
    (MAX_WITNESS_ROWS + MAX_QUARANTINE_ROWS) as u64 * 2048 + MAX_APPLIED as u64 * 512;

/// How many names of [`DAMAGED_FILE`] a start tries before it refuses.
const MAX_DAMAGED: usize = 1000;

/// What a start found of the witness, beside the mark `witness_since`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessFound {
    /// No mark, and no store: no file, or a database with no schema. The open made the store with
    /// a new lineage. This is the first start of this build.
    First,
    /// No mark, and a store that reads: a first start that stopped before its mark. The start
    /// keeps each row, seeds the rows that are missing, and writes the mark.
    Unmarked,
    /// The mark, and a store that reads.
    Marked,
    /// The mark, and no store. The start made a new store with the mark of a lost history.
    /// `moved` names each file that this start moved aside: a database with no schema, the `-wal`
    /// and `-shm` of a file that is gone, or what a start that a crash cut short left.
    Lost { moved: Vec<PathBuf> },
    /// A file that does not read, moved aside with its `-wal` and `-shm` where they remain:
    /// SQLite drops a `-wal` that it cannot read as it closes the file. `moved` names each file
    /// that this start moved aside. The start made a new store with the mark of a lost history,
    /// and wrote the mark `witness_since` first where none stood.
    Damaged {
        moved: Vec<PathBuf>,
        problem: String,
    },
    /// No mark and no store, and a restore that brings the copy of an archive: the node has no
    /// witness of its own (SWC-002, ADR-317). The restore wrote the mark `witness_since` first,
    /// moved aside what stood under the names of the store, and made a new store with the mark of
    /// a lost history at `now`, so the merge fences each row that the copy brings. `moved` names
    /// each file that it moved aside, such as an empty file.
    Unowned { moved: Vec<PathBuf> },
}

/// The store that a start opened, what it found, and the rows that it read.
#[derive(Debug)]
pub struct WitnessStart {
    pub store: SerialWitness,
    pub found: WitnessFound,
    pub rows: WitnessRows,
}

/// What stands under the name of the store, as a read that writes no schema finds it.
pub(super) enum Probe {
    Absent,
    /// No file, and a `-wal` or a `-shm` of one: a store existed. An open would make a new file
    /// beside an old log, which SQLite can replay into it.
    Orphans,
    /// A database with no schema of a store: an empty file, or a first open cut short before its
    /// first migration.
    NoSchema,
    Holds,
    Damaged(String),
}

/// Why a start makes the store again.
enum Loss {
    Gone,
    Damaged(String),
    /// No mark and no store, beside the copy of an archive that a restore merges.
    Unowned,
}

/// What an open does where neither the mark nor a store stands.
#[derive(Clone, Copy)]
enum NoStore {
    /// A start makes the store with a new lineage: the first start of this build.
    Make,
    /// A restore that brings no copy makes nothing, and leaves the next start to decide.
    Leave,
    /// A restore that brings a copy makes the store with the mark of a lost history.
    Unowned,
}

/// A step of the remake of a lost store, which names a failure, and where a test stops a start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    /// The name aside is chosen and recorded in [`ASIDE_FILE`].
    Chosen,
    /// The file moved aside, and the directory synced.
    File,
    /// The `-wal` moved aside, and the directory synced.
    Wal,
    /// The `-shm` moved aside, and the directory synced.
    Shm,
    /// The new store is whole under [`NEW_FILE`], before its rename.
    Built,
    /// The new store is renamed into place, before the directory syncs.
    Renamed,
    /// The new store is in place, before the start opens it.
    Opened,
}

impl Step {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Chosen => "choosing a name aside",
            Self::File => "moving the file aside",
            Self::Wal => "moving its -wal aside",
            Self::Shm => "moving its -shm aside",
            Self::Built => "making the new store",
            Self::Renamed => "putting the new store in place",
            Self::Opened => "opening the new store",
        }
    }
}

#[cfg(test)]
thread_local! {
    /// The step after which a test stops the remake, as a crash there leaves it.
    pub(super) static STOP_AFTER: std::cell::Cell<Option<Step>> = const { std::cell::Cell::new(None) };
    /// What a test puts under the names of the store after the probe and before the moves, as a
    /// `-wal` and a `-shm` that a crash leaves beside a file.
    static BEFORE_MOVE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// The step `step` is done. A test can stop the remake here, as a crash does.
fn reached(step: Step) -> Result<(), String> {
    #[cfg(test)]
    if STOP_AFTER.with(|stop| stop.get() == Some(step)) {
        STOP_AFTER.with(|stop| stop.set(None));
        return Err(String::from("the test stops the start here"));
    }
    let _ = step;
    Ok(())
}

impl SerialWitness {
    /// Open the witness under `state_root` for a start, with the mark `witness_since` of
    /// `control`, at `now`. Where the witness is lost, it moves aside what does not read and makes
    /// a new store with the mark of a lost history at `now`. It settles no command: the caller
    /// runs [`super::settle_witness_commands`] next.
    ///
    /// # Errors
    ///
    /// Each error that is no damage: the file cannot be read for a cause such as its permissions
    /// or the disk, its schema is from a newer build, or its migration fails. Such an error moves
    /// nothing, so the history stays where a fix of the cause brings it back. The start then
    /// refuses. [`StoreError::WitnessRemake`] where a remake fails after a loss, with each file
    /// that it moved aside.
    pub fn open_at_start(
        state_root: &Path,
        control: &ControlStore,
        now: i64,
    ) -> Result<WitnessStart, StoreError> {
        Self::opened_at(state_root, control, now, NoStore::Make)?
            .ok_or_else(|| StoreError::failed("opening the serial witness", &"no store was made"))
    }

    /// Open the witness under `state_root` for the merge of a restore, after the restore put its
    /// files in place, with the mark `witness_since` of `control`, the ledger that now stands, at
    /// `now` (ADR-317). `copy` says whether the archive carries a copy of the witness.
    ///
    /// It opens as [`SerialWitness::open_at_start`] does, a loss included: the mark first where
    /// none stands, then the move aside, then the new store with the mark of a lost history. A
    /// `-wal` or a `-shm` with no file is such a loss (W17P-002). Where neither the mark nor a
    /// store stands, it makes no store and gives `None` when the archive carries no copy, and it
    /// takes the path of a loss when it does, as [`WitnessFound::Unowned`]. It checks the three
    /// names of the store first ([`SerialWitness::check_names`]).
    ///
    /// # Errors
    ///
    /// The errors of [`SerialWitness::open_at_start`], and [`StoreError::WitnessNotPlain`].
    pub fn open_at_restore(
        state_root: &Path,
        control: &ControlStore,
        now: i64,
        copy: bool,
    ) -> Result<Option<WitnessStart>, StoreError> {
        Self::check_names(state_root)?;
        let absent = match copy {
            true => NoStore::Unowned,
            false => NoStore::Leave,
        };
        Self::opened_at(state_root, control, now, absent)
    }

    fn opened_at(
        state_root: &Path,
        control: &ControlStore,
        now: i64,
        absent: NoStore,
    ) -> Result<Option<WitnessStart>, StoreError> {
        let path = state_root.join(FILE);
        let marked = control.witness_since()?.is_some();
        let loss = match probe(&path)? {
            Probe::Absent | Probe::NoSchema if !marked && matches!(absent, NoStore::Leave) => {
                return Ok(None);
            }
            Probe::Absent | Probe::NoSchema if !marked && matches!(absent, NoStore::Unowned) => {
                Loss::Unowned
            }
            Probe::Absent | Probe::NoSchema if !marked => {
                let (store, _) = Self::open(state_root)?;
                let rows = store.read_all()?;
                return Ok(Some(WitnessStart {
                    store,
                    found: WitnessFound::First,
                    rows,
                }));
            }
            Probe::Absent | Probe::NoSchema | Probe::Orphans => Loss::Gone,
            Probe::Damaged(problem) => Loss::Damaged(problem),
            Probe::Holds => match reads(state_root) {
                Ok((store, rows)) => {
                    // A record of the name aside beside a store with the mark of a lost history:
                    // a start made it again and stopped before its report. Report it now.
                    let finished = recorded_aside(state_root)
                        .filter(|_| store.file().is_ok_and(|file| file.history_lost.is_some()));
                    let found = match (finished, marked) {
                        (Some(base), _) => WitnessFound::Lost {
                            moved: standing(&base),
                        },
                        (None, true) => WitnessFound::Marked,
                        (None, false) => WitnessFound::Unmarked,
                    };
                    clear_record(state_root);
                    return Ok(Some(WitnessStart { store, found, rows }));
                }
                // A migration that meets another schema than its version names, such as a table
                // that is gone, is damage too (R5AA-004). Any other failure of it moves nothing.
                Err(
                    error @ (StoreError::Unreadable { .. }
                    | StoreError::MigrationFailed { schema: true, .. }),
                ) => Loss::Damaged(error.to_string()),
                Err(error) => return Err(error),
            },
        };
        // A store existed, so a crash from here on must read as a loss and never as a first start.
        // A restore onto a node with no witness of its own writes the mark first too, so a crash
        // after it reads as the same loss.
        if !marked {
            control.mark_witness_since(now)?;
        }
        // The name aside stays recorded until the new store opens, so a start that a crash cut
        // short reports each file of the group, those that an earlier start moved too.
        let mut chosen = None;
        let remade = move_aside(state_root, &mut chosen)
            .and_then(|()| make_lost(state_root, now))
            .and_then(|()| reached(Step::Opened).map_err(|problem| (Step::Opened, problem)))
            .and_then(|()| {
                let (store, _) =
                    Self::open(state_root).map_err(|error| (Step::Opened, error.to_string()))?;
                let rows = store
                    .read_all()
                    .map_err(|error| (Step::Opened, error.to_string()))?;
                Ok((store, rows))
            });
        let moved = chosen.as_deref().map(standing).unwrap_or_default();
        let (store, rows) = remade.map_err(|(step, problem)| StoreError::WitnessRemake {
            step: step.label(),
            moved: moved.clone(),
            problem,
        })?;
        clear_record(state_root);
        let found = match loss {
            Loss::Damaged(problem) => WitnessFound::Damaged { moved, problem },
            Loss::Gone => WitnessFound::Lost { moved },
            Loss::Unowned => WitnessFound::Unowned { moved },
        };
        Ok(Some(WitnessStart { store, found, rows }))
    }
}

/// What `tadoru zone witness list` finds under the name of the store, read with no write of a
/// schema and no remake (ADR-312).
#[derive(Debug)]
pub enum WitnessLook {
    /// No file, and no log of one.
    Absent,
    /// A `-wal` or a `-shm` with no file: a store existed, and is gone.
    Orphans,
    /// A database with no schema of a store: an empty file, or a first open cut short.
    NoSchema,
    /// A store of an older build, which the next open brings to this build.
    Older { version: u32 },
    /// A `-wal` with frames beside the file, which the next start or command folds in. A reader
    /// that changes nothing cannot read the rows that it holds.
    Pending,
    /// A file that does not read, for `problem`.
    Damaged { problem: String },
    /// A store that reads, with its store row and every row.
    Store {
        file: super::WitnessFile,
        rows: WitnessRows,
    },
}

impl SerialWitness {
    /// What stands under the name of the store under `state_root`, for a reader that must change
    /// nothing: no schema is written, nothing is moved, no store is made, and no octet or name of
    /// the store changes. The file is read as immutable, and a `-wal` with frames that a crash
    /// left beside it is [`WitnessLook::Pending`] (R-W13-001).
    ///
    /// # Errors
    ///
    /// The errors of the probe of a start that are no damage, and
    /// [`StoreError::SchemaFromTheFuture`] for a store of a newer build.
    pub fn look(state_root: &Path) -> Result<WitnessLook, StoreError> {
        let path = state_root.join(FILE);
        let [_, wal, shm] = sides(&path);
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(match stands(&wal) || stands(&shm) {
                    true => WitnessLook::Orphans,
                    false => WitnessLook::Absent,
                });
            }
            Err(error) => return Err(StoreError::unopenable(&path, &error)),
            Ok(_) => {}
        }
        // A log with frames in it is folded in by its next writer. A reader that changes nothing
        // cannot read it, so it says that the log waits (R-W13-001).
        let size = |at: &Path| std::fs::symlink_metadata(at).map_or(0, |found| found.len());
        if size(&wal) > 0 {
            return Ok(WitnessLook::Pending);
        }
        if size(&path) > MAX_FILE_BYTES {
            return Ok(WitnessLook::Damaged {
                problem: format!(
                    "it holds {} octets, more than the {MAX_FILE_BYTES} that the limits of its \
                     rows and entries allow",
                    size(&path)
                ),
            });
        }
        // Immutable: SQLite takes no lock, opens no log and makes no `-shm`, so no octet and no
        // name of the store changes.
        let opened = resolved(&path)?;
        let uri = format!(
            "file:{}?immutable=1",
            opened
                .to_string_lossy()
                .replace('%', "%25")
                .replace('?', "%3f")
                .replace('#', "%23")
        );
        let connection = Connection::open_with_flags(
            &uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )
        .map_err(|error| StoreError::unopenable(&path, &error))?;
        match read_header(&connection) {
            Ok(Ok(0)) => return Ok(WitnessLook::NoSchema),
            Ok(Ok(_)) => {}
            Ok(Err(problem)) => return Ok(WitnessLook::Damaged { problem }),
            Err(rusqlite::Error::SqliteFailure(error, message))
                if matches!(
                    error.code,
                    rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt
                ) =>
            {
                return Ok(WitnessLook::Damaged {
                    problem: message.unwrap_or_else(|| error.to_string()),
                });
            }
            Err(error) => return Err(StoreError::unopenable(&path, &error)),
        }
        let version: u32 = connection
            .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
                row.get(0)
            })
            .map_err(|error| StoreError::unopenable(&path, &error))?;
        let known = u32::try_from(MIGRATIONS.len()).unwrap_or(u32::MAX);
        if version > known {
            return Err(StoreError::SchemaFromTheFuture {
                path,
                found: version,
                known,
            });
        }
        if version < known {
            return Ok(WitnessLook::Older { version });
        }
        let store = SerialWitness::of_connection(connection, path);
        let read = store
            .file()
            .and_then(|file| store.check_schema().map(|()| file))
            .and_then(|file| store.read_all().map(|rows| (file, rows)));
        match read {
            Ok((file, rows)) => Ok(WitnessLook::Store { file, rows }),
            Err(error @ StoreError::Unreadable { .. }) => Ok(WitnessLook::Damaged {
                problem: error.to_string(),
            }),
            Err(error) => Err(error),
        }
    }
}

/// The integrity check of `connection` and its schema version: `Ok(Ok(0))` for no schema, and
/// `Ok(Err(problem))` for a fault that the check or the version finds.
fn read_header(connection: &Connection) -> rusqlite::Result<Result<u32, String>> {
    // The whole check, and not the quick one: it holds each index to its table, so a damaged
    // index of the apexes cannot hide a row from the read.
    let mut statement = connection.prepare("PRAGMA integrity_check")?;
    let found: Vec<String> = statement
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    if found != ["ok"] {
        return Ok(Err(format!(
            "its integrity check finds: {}",
            found.join("; ")
        )));
    }
    let versioned: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table'
           AND name = 'schema_version')",
        [],
        |row| row.get(0),
    )?;
    if !versioned {
        return Ok(Ok(0));
    }
    let version: rusqlite::types::Value =
        connection.query_row("SELECT MAX(version) FROM schema_version", [], |row| {
            row.get(0)
        })?;
    Ok(match version {
        rusqlite::types::Value::Null => Ok(0),
        rusqlite::types::Value::Integer(version) => u32::try_from(version)
            .map_err(|_| format!("its schema version {version} is out of range")),
        other => Err(format!("its schema version reads as {other:?}")),
    })
}

/// What stands at `path`, read with no write of a schema. A database that SQLite reads as no
/// database or as malformed, whose integrity check fails, or whose schema version does not read,
/// is damaged. Any other failure to read it is an error, and moves nothing. The connection closes
/// before this returns, so nothing holds the file when it moves.
pub(super) fn probe(path: &Path) -> Result<Probe, StoreError> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let [_, wal, shm] = sides(path);
            return Ok(match stands(&wal) || stands(&shm) {
                true => Probe::Orphans,
                false => Probe::Absent,
            });
        }
        Err(error) => return Err(StoreError::unopenable(path, &error)),
        Ok(_) => {}
    }
    let size = |at: &Path| std::fs::symlink_metadata(at).map_or(0, |found| found.len());
    let octets = size(path).saturating_add(size(&with_suffix(path, "-wal")));
    if octets > MAX_FILE_BYTES {
        return Ok(Probe::Damaged(format!(
            "it holds {octets} octets with its -wal, more than the {MAX_FILE_BYTES} that the \
             limits of its rows and entries allow"
        )));
    }
    let opened = resolved(path)?;
    // Read and write, with no create: a store whose last rows sit in its `-wal` reads them, which
    // a read with no write of the log would not.
    let connection =
        Connection::open_with_flags(&opened, flags().difference(OpenFlags::SQLITE_OPEN_CREATE))
            .map_err(|error| StoreError::unopenable(path, &error))?;
    let read = read_header(&connection);
    drop(connection);
    match read {
        Ok(Ok(0)) => Ok(Probe::NoSchema),
        Ok(Ok(_)) => Ok(Probe::Holds),
        Ok(Err(problem)) => Ok(Probe::Damaged(problem)),
        Err(rusqlite::Error::SqliteFailure(error, message))
            if matches!(
                error.code,
                rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt
            ) =>
        {
            Ok(Probe::Damaged(message.unwrap_or_else(|| error.to_string())))
        }
        Err(error) => Err(StoreError::unopenable(path, &error)),
    }
}

/// The store under `state_root` and its rows, where it reads whole. The open brings the schema to
/// this build first, so the check of each table and column reads the schema of this build, and an
/// older file is held to the columns that its migrations give it.
pub(super) fn reads(state_root: &Path) -> Result<(SerialWitness, WitnessRows), StoreError> {
    let (store, _) = SerialWitness::open(state_root)?;
    store.file()?;
    store.check_schema()?;
    let rows = store.read_all()?;
    Ok((store, rows))
}

impl SerialWitness {
    /// Each table and column that this build reads, after the migrations. A missing one is
    /// [`StoreError::Unreadable`]: SQLITE_ERROR at a prepare is no such table or column.
    fn check_schema(&self) -> Result<(), StoreError> {
        let connection = self.lock();
        let reads = [
            format!("SELECT {COLUMNS} FROM witness"),
            String::from("SELECT made_at, lineage, history_lost FROM store"),
            format!("SELECT {} FROM applied", applied::COLUMNS),
            format!("SELECT {} FROM quarantine", quarantine::SCHEMA),
            format!("SELECT {} FROM uncovered", uncovered::SCHEMA),
        ];
        for read in reads {
            let lacks = match connection.prepare(&read) {
                Ok(_) => continue,
                Err(rusqlite::Error::SqliteFailure(error, message))
                    if error.extended_code == rusqlite::ffi::SQLITE_ERROR =>
                {
                    message.unwrap_or_else(|| error.to_string())
                }
                Err(rusqlite::Error::SqlInputError { error, msg, .. })
                    if error.extended_code == rusqlite::ffi::SQLITE_ERROR =>
                {
                    msg
                }
                Err(error) => return Err(StoreError::failed("reading the schema", &error)),
            };
            return Err(StoreError::unreadable(
                "schema",
                FILE,
                format!("a part of its schema is missing: {lacks}"),
            ));
        }
        Ok(())
    }
}

/// `path` with `suffix` after its name, as SQLite names the `-wal` and the `-shm` of a database.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// Whether anything stands at `path`, a link included. A name that cannot be read counts as taken.
fn stands(path: &Path) -> bool {
    !matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

/// The three names of the database at `path`: the file, its `-wal` and its `-shm`.
pub(super) fn sides(path: &Path) -> [PathBuf; 3] {
    [
        path.to_path_buf(),
        with_suffix(path, "-wal"),
        with_suffix(path, "-shm"),
    ]
}

/// The name aside that [`ASIDE_FILE`] records, where it records one of [`DAMAGED_FILE`]. A record
/// of any other name is passed over.
fn recorded_aside(state_root: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt as _;
    // A record that is no regular file of one name is no record: a link would read another file.
    let record = state_root.join(ASIDE_FILE);
    let found = std::fs::symlink_metadata(&record).ok()?;
    if !found.file_type().is_file() || found.nlink() != 1 {
        return None;
    }
    let text = std::fs::read_to_string(&record).ok()?;
    let name = text.trim();
    let valid = name == DAMAGED_FILE
        || name
            .strip_prefix(DAMAGED_FILE)
            .and_then(|rest| rest.strip_prefix('.'))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|octet| octet.is_ascii_digit()));
    valid.then(|| state_root.join(name))
}

/// Move aside what stands under the names of the store: the file first, then its `-wal` and its
/// `-shm`, each under one name of [`DAMAGED_FILE`] with a sync of the directory after it. The file
/// goes first: a crash after the move of its `-wal` alone would leave the file without its last
/// transactions, and that file reads as good. The name aside is recorded in [`ASIDE_FILE`] before
/// the first move and deleted after the last, so a start that a crash cut short moves the rest to
/// the same name. A rename moves a link as a link, and no move takes a name that stands. The name
/// aside goes into `chosen`, and stays recorded: the caller clears the record once the new store
/// opens ([`clear_record`]).
fn move_aside(state_root: &Path, chosen: &mut Option<PathBuf>) -> Result<(), (Step, String)> {
    #[cfg(test)]
    BEFORE_MOVE.with(|before| before.take().map(|run| run()));
    let from = sides(&state_root.join(FILE));
    let marker = state_root.join(ASIDE_FILE);
    // The recorded name serves where each file that still stands has its place free there: a
    // start that a crash cut short moved the file first. Else it is stale, and a new name serves.
    let recorded = recorded_aside(state_root).filter(|base| {
        from.iter()
            .zip(sides(base))
            .all(|(from, to)| !stands(from) || !stands(&to))
    });
    let base = match recorded {
        Some(base) => base,
        None if !from.iter().any(|path| stands(path)) => return Ok(()),
        None => {
            let base = (1..=MAX_DAMAGED)
                .map(|n| match n {
                    1 => state_root.join(DAMAGED_FILE),
                    n => state_root.join(format!("{DAMAGED_FILE}.{n}")),
                })
                .find(|base| !sides(base).iter().any(|path| stands(path)))
                .ok_or_else(|| {
                    (
                        Step::Chosen,
                        format!("{MAX_DAMAGED} names of {DAMAGED_FILE} are taken"),
                    )
                })?;
            let name = base
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            write_synced(&marker, name.as_bytes()).map_err(|problem| (Step::Chosen, problem))?;
            flush_directory(state_root).map_err(|problem| (Step::Chosen, problem))?;
            *chosen = Some(base.clone());
            reached(Step::Chosen).map_err(|problem| (Step::Chosen, problem))?;
            base
        }
    };
    *chosen = Some(base.clone());
    for ((from, to), step) in from
        .iter()
        .zip(sides(&base))
        .zip([Step::File, Step::Wal, Step::Shm])
    {
        if !stands(from) {
            continue;
        }
        if stands(&to) {
            return Err((step, format!("{} is taken", to.display())));
        }
        std::fs::rename(from, &to).map_err(|error| {
            (
                step,
                format!("{} to {}: {error}", from.display(), to.display()),
            )
        })?;
        flush_directory(state_root).map_err(|problem| (step, problem))?;
        reached(step).map_err(|problem| (step, problem))?;
    }
    Ok(())
}

/// Each file of the group aside at `base` that stands: the file, its `-wal` and its `-shm`.
fn standing(base: &Path) -> Vec<PathBuf> {
    sides(base)
        .into_iter()
        .filter(|path| stands(path))
        .collect()
}

/// Delete the record of the name aside, once the new store opened. A record that stays is
/// harmless: a later start reads it as stale where its place is taken, and a new name serves.
fn clear_record(state_root: &Path) {
    if std::fs::remove_file(state_root.join(ASIDE_FILE)).is_ok() {
        let _ = flush_directory(state_root);
    }
}

/// Make the store again after a loss: a new lineage, and the mark of a lost history at `now` from
/// before the file takes its name. It builds the store under [`NEW_FILE`]. It then takes the store
/// out of write-ahead logging, which writes the whole log into the file and deletes it, reads the
/// mark back from the file alone, flushes it, and renames it into place. The next open takes
/// write-ahead logging again. Nothing stands under the names of the store: the caller moved it
/// aside.
pub(super) fn make_lost(state_root: &Path, now: i64) -> Result<(), (Step, String)> {
    let built = |problem: String| (Step::Built, problem);
    let new = state_root.join(NEW_FILE);
    for path in sides(&new)
        .into_iter()
        .chain([with_suffix(&new, "-journal")])
    {
        match std::fs::remove_file(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(built(format!("{}: {error}", path.display())));
            }
            _ => {}
        }
    }
    {
        let (connection, _) =
            open_versioned(&new, Durability::Flush, Freed::ZeroedInPlace, MIGRATIONS)
                .map_err(|error| built(error.to_string()))?;
        connection
            .execute(
                "UPDATE store SET history_lost = ?1 WHERE one = 1",
                rusqlite::params![now],
            )
            .map_err(|error| built(format!("marking a lost history: {error}")))?;
        let mode: String = connection
            .query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))
            .map_err(|error| built(format!("closing its log: {error}")))?;
        if !mode.eq_ignore_ascii_case("delete") {
            return Err(built(format!(
                "the store stays in the journal mode {mode:?}"
            )));
        }
    }
    // The read back takes the path with no link in its directory, as every open of a store does,
    // so a state root under a linked directory reads its own file.
    let opened = resolved(&new).map_err(|error| built(error.to_string()))?;
    let marked: Option<i64> = Connection::open_with_flags(
        &opened,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .and_then(|check| {
        check.query_row("SELECT history_lost FROM store WHERE one = 1", [], |row| {
            row.get(0)
        })
    })
    .map_err(|error| built(format!("reading the new store back: {error}")))?;
    if marked != Some(now) {
        return Err(built(String::from(
            "the new store does not hold the mark of a lost history",
        )));
    }
    std::fs::File::open(&new)
        .and_then(|file| file.sync_all())
        .map_err(|error| built(format!("flushing the new store: {error}")))?;
    reached(Step::Built).map_err(built)?;
    std::fs::rename(&new, state_root.join(FILE))
        .map_err(|error| (Step::Renamed, error.to_string()))?;
    reached(Step::Renamed).map_err(|problem| (Step::Renamed, problem))?;
    flush_directory(state_root).map_err(|problem| (Step::Renamed, problem))
}

/// Write `octets` to `path` and sync the file.
///
/// Whatever stands at `path` goes first, a link as a link, and the file is made new, so no write
/// follows a link or reaches a file of a second name (R-W17-001).
fn write_synced(path: &Path, octets: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("{}: {error}", path.display()));
        }
        _ => {}
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| {
            file.write_all(octets)?;
            file.sync_all()
        })
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// Flush the entries of `directory`, so a rename in it lasts.
fn flush_directory(directory: &Path) -> Result<(), String> {
    std::fs::File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("flushing {}: {error}", directory.display()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
