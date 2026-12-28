//! The build of the state file of a restore: a new file made part by part in a private folder,
//! before the mark of the restore, from the parts of the archive and of the node, then checked,
//! folded to rollback-journal mode and renamed to `state.sqlite.restore` for its publication.
//!
//! The build never opens the file of the node. It copies the file and its `-wal` and `-journal`
//! into its own folder, as the check of a restore copies them, and recovers the copy there. So a
//! hot journal or a log rolls back or folds in the copy, and each name beside the node stays the
//! same byte for byte. The parts are read from that copy alone, through the copy of a part, which
//! attaches it to read alone. A build that fails goes with its folder.

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use sqlite_base::part::{self, Part};

use super::check::{self, Checked, NoWitness, Reach};
use super::query_log::{self, QueryLogHow, QueryLogMade};
use super::restore_check::{copied, leftovers_removed};
use super::serials::{self, Serials};
use super::{
    AccountsRestored, PARTS, RestoreWitness, StateFileError, WitnessRestored, copied_accounts,
    end_mark, side_names, stands, witness_restored,
};
use crate::auth::second_factor::{SealedFactor, all_on};
use crate::error::StoreError;
use crate::part_copy::Source;
use crate::publish;

/// The first part of the name of the private folder of a build, under its target.
pub const BUILD_PREFIX: &str = ".state-build-";

/// Where the parts of a build come from, beside `record_times`, which is always empty.
#[derive(Debug, Clone, Copy)]
pub struct BuildSources<'a> {
    /// The database of the part `auth` alone that the archive carries and that the run opened,
    /// whose sessions end. `None`: the part of the node, with its sessions, or an empty part where
    /// no file of the node stands.
    pub accounts: Option<&'a Path>,
    /// What the restore does with the serial witness of the node.
    pub witness: RestoreWitness,
    /// Where the part `query_log` comes from.
    pub query_log: QueryLogSource<'a>,
}

/// Where the build of a restore takes the part `query_log` from. The caller picks it by whether
/// the restore places the tree of the query log of the archive, never by the place of the log, so
/// the part and the tree always come from the same side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryLogSource<'a> {
    /// The database of the part alone that the archive carries, beside the tree that it places.
    Archive(&'a Path),
    /// The archive places a tree and carries no part: the part comes empty, by its steps.
    Empty,
    /// The part of the node, copied whole from the copy of the node file, or empty by its steps
    /// where no node file stands.
    Node,
}

/// A build of the state file of a restore, closed, in its private folder, before its checks.
#[derive(Debug)]
pub struct Build {
    folder: tempfile::TempDir,
    target: PathBuf,
    /// Where the accounts of the build came from.
    pub accounts: AccountsRestored,
    /// What the build did with the witness. No name moved aside yet: the publication moves them.
    pub witness: WitnessRestored,
}

impl Build {
    /// The state file of the build, `state.sqlite` in its private folder.
    pub fn file(&self) -> PathBuf {
        self.folder.path().join(part::FILE)
    }

    /// The private folder of the build, which holds only its state file.
    pub fn folder(&self) -> &Path {
        self.folder.path()
    }
}

/// Make the build of the state file of a restore in a private folder [`BUILD_PREFIX`] and a
/// random part, mode 0700, under `target`: the state root for a run, and the staging directory for
/// a dry run. First it deletes each folder of a build that a stopped run left in `target`: the
/// caller holds the claim of the state root, so no other build runs. Each part of the build comes
/// from its source in `sources`, and the part of the node from a copy of the state file of
/// `node_root`, which can be absent, valid or damaged:
///
/// - Absent: the accounts that the build keeps from the node are an empty part, and the witness
///   comes back as a node with no witness of its own: with the mark of a lost history where the
///   restore read one or decided a loss, and no part where it decided none.
/// - Valid: each part that the build keeps comes from it. A witness that the restore found lost
///   and that reads keeps its rows and its lineage, with its first mark where it holds one, and
///   with the mark of this restore where it holds none.
/// - Damaged: accounts of the node that do not read refuse the build, with the part and the
///   reason. A witness that does not read comes back with the mark of a lost history. A part that
///   the archive replaces needs no read.
///
/// The build is closed when this returns, with no connection of this process to it, and the copy
/// of the node is gone from its folder.
///
/// # Errors
///
/// [`StateFileError::PartDamaged`] where the accounts of their source do not copy whole,
/// [`StoreError::PartFromTheFuture`] where the accounts or the witness of the node are past the
/// build, which a later build wrote, and the errors of the folder, of the copy of the node, of the
/// make, of the steps and of a copy of a part that are no damage. The folder goes on each error.
pub fn restore_build(
    target: &Path,
    node_root: &Path,
    sources: &BuildSources<'_>,
) -> Result<Build, StateFileError> {
    leftovers_removed(target, BUILD_PREFIX)?;
    let folder = tempfile::Builder::new()
        .prefix(BUILD_PREFIX)
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in(target)
        .map_err(|error| StoreError::failed("making the folder of a build", &error))?;
    let new = folder.path().join(part::FILE);
    let node = node_root.join(part::FILE);
    let node_stands = stands(&node)?;
    let copy = folder.path().join(NODE_COPY);
    let recovery = match node_stands {
        true => node_copied(&node, &copy)?,
        false => None,
    };
    let read = copy.join(part::FILE);
    let serials = match (sources.witness, node_stands) {
        (RestoreWitness::Unmade, _) => Serials::Left,
        (RestoreWitness::Lost { at }, false) => Serials::Marked {
            at: at.value(),
            existed: true,
        },
        (RestoreWitness::Unowned { at }, false) => Serials::Marked {
            at: at.value(),
            existed: false,
        },
        (RestoreWitness::Lost { at }, true) => Serials::LostKept {
            from: read.clone(),
            at: at.value(),
            existed: true,
        },
        (RestoreWitness::Unowned { at }, true) => Serials::LostKept {
            from: read.clone(),
            at: at.value(),
            existed: false,
        },
        // A part that the restore read and that is gone with the file now is a loss.
        (RestoreWitness::Kept, false) => Serials::Marked {
            at: serials::now(),
            existed: true,
        },
        (RestoreWitness::Kept, true) => Serials::Copied {
            from: read.clone(),
            at: serials::now(),
            mark: true,
        },
    };
    let connection = part::make(&new)?;
    let made = parts(
        &connection,
        &new,
        (&read, &node),
        node_stands,
        sources,
        &serials,
    );
    let closed = connection
        .close()
        .map_err(|(_, error)| StoreError::unopenable(&new, &error));
    let made = made.map_err(|error| named(error, &read, &node, recovery.as_deref()))?;
    closed?;
    if node_stands {
        std::fs::remove_dir_all(&copy)
            .map_err(|error| StoreError::failed("deleting the copy of the node file", &error))?;
    }
    let accounts = match (sources.accounts, node_stands) {
        (Some(_), true) => AccountsRestored::Put,
        (Some(_), false) => AccountsRestored::Made,
        (None, _) => AccountsRestored::Kept,
    };
    Ok(Build {
        folder,
        target: target.to_path_buf(),
        accounts,
        witness: witness_restored(made, Vec::new()),
    })
}

/// The name of the folder of the copy of the node file, in the folder of a build.
const NODE_COPY: &str = "node";

/// Copy the node file `node` and its `-wal` and `-journal` into the new folder `copy`, and
/// recover the copy there with a connection of its own: a hot journal rolls back and a log folds
/// into the copy, which ends in rollback-journal mode with no side file. A copy that does not
/// recover is left as it is, and the copy of a part finds its damage: this gives the error of the
/// recovery, for the words of that refusal.
pub(super) fn node_copied(node: &Path, copy: &Path) -> Result<Option<String>, StateFileError> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(copy)
        .map_err(|error| StoreError::failed("making the folder of the copy of the node", &error))?;
    copied(node, true, copy)?;
    let file = copy.join(part::FILE);
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
        | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW;
    if hooks::recovery_fails() {
        return Ok(Some(String::from(hooks::RECOVERY_FAILED)));
    }
    let recovering = match Connection::open_with_flags(&file, flags) {
        Ok(recovering) => recovering,
        Err(error) => return Ok(Some(error.to_string())),
    };
    // The first read rolls a hot journal back, and the change of the journal mode folds a log.
    // Nothing here runs text of the copy: the schema is parsed, never run.
    let recovered = recovering.execute_batch(
        "PRAGMA trusted_schema = OFF; SELECT count(*) FROM sqlite_master; \
         PRAGMA journal_mode = DELETE;",
    );
    let closed = recovering.close().map_err(|(_, error)| error);
    Ok(recovered.and(closed).err().map(|error| error.to_string()))
}

/// `error` with the copy `read` of the node file named as the node file `node`, which a person
/// knows: the copy goes with the build. A refusal of the open of the copy keeps the error of its
/// recovery, `recovery`, where it failed.
fn named(
    error: StateFileError,
    read: &Path,
    node: &Path,
    recovery: Option<&str>,
) -> StateFileError {
    let problem = |problem: String| match recovery {
        Some(recovery) => {
            format!("{problem}. The recovery of a copy of it failed first: {recovery}")
        }
        None => problem,
    };
    match error {
        StateFileError::Store(StoreError::Unopenable {
            path,
            problem: words,
        }) if path == read => StateFileError::Store(StoreError::Unopenable {
            path: node.to_path_buf(),
            problem: problem(words),
        }),
        StateFileError::Store(StoreError::NotADatabase {
            path,
            problem: words,
        }) if path == read => StateFileError::Store(StoreError::NotADatabase {
            path: node.to_path_buf(),
            problem: problem(words),
        }),
        StateFileError::PartDamaged {
            path,
            part,
            problem,
        } if path == read => StateFileError::PartDamaged {
            path: node.to_path_buf(),
            part,
            problem,
        },
        StateFileError::Store(StoreError::PartFromTheFuture {
            path,
            part,
            found,
            known,
        }) if path == read => StateFileError::Store(StoreError::PartFromTheFuture {
            path: node.to_path_buf(),
            part,
            found,
            known,
        }),
        error => error,
    }
}

/// Each part of [`PARTS`] in the build `new`, open on `connection`, from its source. The parts of
/// the node come from `read`, the copy of the node file `node`.
fn parts(
    connection: &Connection,
    new: &Path,
    (read, node): (&Path, &Path),
    node_stands: bool,
    sources: &BuildSources<'_>,
    serials: &Serials,
) -> Result<serials::SerialsMade, StateFileError> {
    let mut witness = serials::SerialsMade::Left;
    for (part, steps) in PARTS {
        hooks::building(part)?;
        match (part, sources.accounts) {
            (Part::Auth, Some(archive)) => {
                copied_accounts(connection, new, archive, Source::Alone)?
            }
            (Part::Auth, None) if node_stands => node_accounts(connection, new, read, node)?,
            (Part::Serials, _) => witness = serials::made(connection, new, serials)?,
            // The ledger joins the build at its check, once the restore wrote and closed it.
            (Part::Control, _) => {}
            (Part::QueryLog, _) => match sources.query_log {
                QueryLogSource::Archive(archive) => archive_query_log(connection, new, archive)?,
                QueryLogSource::Node if node_stands => {
                    node_query_log(connection, new, read, node)?;
                }
                QueryLogSource::Node | QueryLogSource::Empty => {
                    part::migrate_part(connection, new, part, steps)?;
                }
            },
            _ => {
                part::migrate_part(connection, new, part, steps)?;
            }
        }
    }
    Ok(witness)
}

/// The accounts of the node, copied whole with their sessions from `read`, the copy of its state
/// file `node`. The mark of a provider goes, because the restore brings other settings. A header or
/// a schema that does not read refuses as damage of the accounts, and a part past the build refuses
/// as a part that a later build wrote.
fn node_accounts(
    connection: &Connection,
    new: &Path,
    read: &Path,
    node: &Path,
) -> Result<(), StateFileError> {
    match copied_accounts(connection, new, read, Source::Whole) {
        Err(StateFileError::Store(StoreError::NotADatabase { problem, .. })) => {
            Err(StateFileError::PartDamaged {
                path: node.to_path_buf(),
                part: Part::Auth,
                problem,
            })
        }
        copied => copied.and_then(|()| end_mark(connection)),
    }
}

/// The part `query_log` of the node, copied whole from `read`, the copy of its state file `node`.
/// A part that the restore keeps and that does not read refuses, as the accounts do: the build
/// never puts an empty part in place of one that it was given. The refusal says whether a start
/// salvages the node file, which makes the part again. A copy that holds no part makes it empty, as
/// the next start makes it in a file of an earlier build.
fn node_query_log(
    connection: &Connection,
    new: &Path,
    read: &Path,
    node: &Path,
) -> Result<(), StateFileError> {
    let how = QueryLogHow::Copied {
        from: read.to_path_buf(),
        source: Source::Whole,
    };
    match query_log::made(connection, new, &how, query_log::Unread::Left)? {
        QueryLogMade::Unread { problem } => Err(StateFileError::KeptQueryLogDamaged {
            path: node.to_path_buf(),
            problem,
            salvaged: salvaged(new, read)?,
        }),
        QueryLogMade::Copied | QueryLogMade::Steps => Ok(()),
    }
}

/// Whether a start salvages the node file whose copy is `read`: its accounts and its ledger copy
/// whole, as the salvage copies them, into a scratch file in a folder of its own beside the build
/// `new`, which goes when this returns. A page that the parts share and that does not read fails
/// both copies. The errors of a copy that are no damage of a part are errors here.
fn salvaged(new: &Path, read: &Path) -> Result<bool, StateFileError> {
    let folder = tempfile::Builder::new()
        .prefix(".salvage-check-")
        .tempdir_in(new.parent().unwrap_or(Path::new(".")))
        .map_err(|error| StoreError::failed("making a folder to check a salvage", &error))?;
    let scratch = folder.path().join(part::FILE);
    let connection = part::make(&scratch)?;
    let copied = match super::accounts::attached_copy(&connection, &scratch, read, Source::Whole) {
        Ok(_) => super::ledger::copied_ledger(&connection, &scratch, read, Source::Whole).map(drop),
        Err(error) => Err(error),
    };
    let closed = connection
        .close()
        .map_err(|(_, error)| StoreError::unopenable(&scratch, &error));
    let salvaged = match copied {
        Ok(()) => true,
        Err(
            StateFileError::PartDamaged { .. }
            | StateFileError::Store(StoreError::NotADatabase { .. }),
        ) => false,
        Err(error) => return Err(error),
    };
    closed?;
    Ok(salvaged)
}

/// The part `query_log` of the archive, copied whole from the database of the part alone at
/// `archive`. A part that does not read refuses the build: the build never puts an empty part in
/// place of one that it was given. A copy that holds no part makes it empty.
fn archive_query_log(
    connection: &Connection,
    new: &Path,
    archive: &Path,
) -> Result<(), StateFileError> {
    let how = QueryLogHow::Copied {
        from: archive.to_path_buf(),
        source: Source::Alone,
    };
    match query_log::made(connection, new, &how, query_log::Unread::Left)? {
        QueryLogMade::Unread { problem } => Err(StoreError::Failed {
            operation: "checking the archive",
            problem: format!(
                "{}, the part query_log of the archive, does not read: {problem}. A restore never \
                 puts an empty part in place of the one that an archive gives, so this archive is \
                 not one to restore. Restore another archive, or make a new backup",
                archive.display()
            ),
        }
        .into()),
        QueryLogMade::Copied | QueryLogMade::Steps => Ok(()),
    }
}

/// What [`restore_built`] put in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    /// The checked build, at `state.sqlite.restore` in the target.
    pub file: PathBuf,
    pub accounts: AccountsRestored,
    pub witness: WitnessRestored,
    /// The second factors that are on in the build, with their seeds sealed.
    factors: Vec<SealedFactor>,
}

impl Built {
    /// How many accounts of the build have their second factor on.
    pub fn factors_on(&self) -> usize {
        self.factors.len()
    }

    /// The names of the accounts whose second factor is on and whose seed `key` does not open, in order. With no key
    /// no seed opens. A seed that waits for its first code does not count, because no login asks for it.
    pub fn factors_that_do_not_open(&self, key: Option<&crate::SealKey>) -> Vec<&str> {
        self.factors
            .iter()
            .filter(|factor| !factor.opens(key))
            .map(|factor| &*factor.name)
            .collect()
    }
}

/// Copy the part `control` whole from `ledger`, the state file of the ledger that the restore put
/// together and closed, into the build. Then make sure that no connection of this process holds the
/// build, and check it with `integrity_check` of the whole file and the checks of each part at a
/// start. Fold it to rollback-journal mode, make sure that it has no side file and that no
/// connection holds it still, rename it to `state.sqlite.restore` in its target, and sync the
/// directory. The private folder goes. A build that does not check refuses, and goes with its
/// folder.
///
/// # Errors
///
/// [`StateFileError::PartDamaged`] where the ledger does not copy whole or the build does not
/// check, with the part where one is named, [`StoreError::NotADatabase`] where `integrity_check`
/// fails, [`StoreError::Refused`] where a connection of this process holds the build or where
/// `state.sqlite.restore` stands in the target, and the errors of the open, the fold, the rename
/// and the sync.
pub fn restore_built(build: Build, ledger: &Path) -> Result<Built, StateFileError> {
    let file = build.file();
    let damaged = |part: Part, problem: String| StateFileError::PartDamaged {
        path: file.clone(),
        part,
        problem,
    };
    unheld(&file)?;
    ledger_joined(build.folder(), ledger)?;
    let mut no_witness = |_: bool| Ok(NoWitness::Leave);
    match check::parts(build.folder(), Reach::Rows, &mut no_witness)? {
        Checked::Whole { .. } => {}
        Checked::Damaged { part, problem } => return Err(damaged(part, problem)),
        Checked::WitnessLost => {
            return Err(damaged(
                Part::Serials,
                String::from("the build holds no serial witness"),
            ));
        }
    }
    super::hooks::count_a_writer_open();
    let connection = part::open_administrator(build.folder())?;
    let failed = |error: rusqlite::Error| StoreError::unopenable(&file, &error);
    let checked: String = connection
        .query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))
        .map_err(failed)?;
    if checked != "ok" {
        return Err(StoreError::NotADatabase {
            path: file,
            problem: format!("the build does not pass integrity_check: {checked}"),
        }
        .into());
    }
    let factors = all_on(&connection)?;
    let mode: String = connection
        .query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))
        .map_err(failed)?;
    connection
        .close()
        .map_err(|(_, error)| StoreError::unopenable(&file, &error))?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err(refused(
            &file,
            &format!("the fold left it in the journal mode {mode}"),
        )
        .into());
    }
    no_sides(&file)?;
    unheld(&file)?;
    let to = build.target.join(publish::RESTORE_FILE);
    if stands(&to)? {
        return Err(refused(&to, "a build stands here already, which a stopped run left").into());
    }
    std::fs::rename(&file, &to).map_err(|error| StoreError::failed("placing a build", &error))?;
    rustix::fs::open(
        &build.target,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .and_then(|directory| file_io::sync::full(&directory))
    .map_err(|error| {
        StoreError::failed(
            "syncing the target of a build",
            &std::io::Error::from(error),
        )
    })?;
    Ok(Built {
        file: to,
        accounts: build.accounts,
        witness: build.witness,
        factors,
    })
}

/// Copy the part `control` of the state file `ledger` whole into the build in `folder`, which holds
/// none, through a connection of an administrator that closes before this returns.
fn ledger_joined(folder: &Path, ledger: &Path) -> Result<(), StateFileError> {
    super::hooks::count_a_writer_open();
    let connection = part::open_administrator(folder)?;
    let file = folder.join(part::FILE);
    let copied = super::ledger::copied_ledger(&connection, &file, ledger, Source::Whole);
    connection
        .close()
        .map_err(|(_, error)| StoreError::unopenable(&file, &error))?;
    copied.map(drop)
}

/// Refuse a build with a side file after its fold.
fn no_sides(file: &Path) -> Result<(), StoreError> {
    for side in side_names(file) {
        if stands(&side)? {
            return Err(refused(
                &side,
                "a side file of the build stands after its fold",
            ));
        }
    }
    Ok(())
}

/// Refuse a build that a descriptor of this process holds: such a connection writes into the file
/// after its publication, or holds its fold.
fn unheld(file: &Path) -> Result<(), StoreError> {
    let found = rustix::fs::lstat(file)
        .map_err(|error| StoreError::unopenable(file, &std::io::Error::from(error)))?;
    let held = sqlite_base::open::process_holds(sqlite_base::open::identity_of(&found)).map_err(
        |problem| StoreError::Failed {
            operation: "looking at the open files of this process",
            problem,
        },
    )?;
    match held {
        true => Err(refused(
            file,
            "a connection of this process holds the build, and every connection closes first",
        )),
        false => Ok(()),
    }
}

fn refused(path: &Path, problem: &str) -> StoreError {
    StoreError::Refused {
        problem: format!("{}: {problem}", path.display()),
    }
}

/// A failure of the build at a part, for the tests: the build fails as a disk that fails there.
#[cfg(test)]
pub(super) mod hooks {
    use std::cell::Cell;

    use sqlite_base::part::Part;

    use crate::error::StoreError;

    thread_local! {
        static FAIL: Cell<Option<Part>> = const { Cell::new(None) };
    }

    /// The words of the failure that a test asks for.
    pub(crate) const FAILED: &str = "the test fails the build here";

    thread_local! {
        static NO_RECOVERY: Cell<bool> = const { Cell::new(false) };
    }

    /// The words of the failed recovery of a copy that a test asks for.
    pub(crate) const RECOVERY_FAILED: &str = "the test fails the recovery of the copy";

    /// Fail the recovery of the next copy of a node file on this thread once: the copy stays as
    /// the node left it.
    pub(crate) fn fail_recovery() {
        NO_RECOVERY.with(|skip| skip.set(true));
    }

    pub(super) fn recovery_fails() -> bool {
        NO_RECOVERY.with(|skip| skip.replace(false))
    }

    /// Fail the next build of this thread once, at the part `part`.
    pub(crate) fn fail_at(part: Option<Part>) {
        FAIL.with(|fail| fail.set(part));
    }

    pub(super) fn building(part: Part) -> Result<(), StoreError> {
        match FAIL.with(|fail| fail.get()) == Some(part) {
            true => {
                FAIL.with(|fail| fail.set(None));
                Err(StoreError::Failed {
                    operation: "building",
                    problem: String::from(FAILED),
                })
            }
            false => Ok(()),
        }
    }
}

/// Outside the tests of this crate, the build fails nowhere and each recovery runs.
#[cfg(not(test))]
mod hooks {
    use sqlite_base::part::Part;

    use crate::error::StoreError;

    pub(super) const RECOVERY_FAILED: &str = "";

    #[inline(always)]
    pub(super) fn recovery_fails() -> bool {
        false
    }

    #[inline(always)]
    pub(super) fn building(_: Part) -> Result<(), StoreError> {
        Ok(())
    }
}
