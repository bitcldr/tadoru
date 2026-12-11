//! The check of a restore before its mark: what the empty of the part `record_times` after the mark
//! does, found on a copy of the state file, so a restore that would stop under its mark refuses
//! while nothing is replaced, and the preview says what the run does.
//!
//! The copy is in a folder of its own inside the state root, made with mode 0700 under a name with
//! a random part. Only the user of the service writes the state root, so no other user can put a
//! link at the name of the folder, and every open of the copy goes through its path in the state
//! root. A copy that a crash left goes at the next check.

use std::path::{Path, PathBuf};

use sqlite_base::part;

use super::{RestoreWitness, StateFileError, check, side_names, stands};
use crate::backup::PinnedRoot;
use crate::error::StoreError;
use crate::publish::{self, Kind};
use crate::witness::{SerialWitness, WitnessHere, WitnessLook};

/// The start of the name of the folder of the copy, in the state root.
pub const SCRATCH_PREFIX: &str = ".state-check-";

/// What a restore does with the part `record_times`, as [`restore_can_empty`] finds it before the
/// mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Emptying {
    /// No state file stands and no publication waits. Where the archive carries the accounts, or
    /// where the witness comes back with the mark of a lost history, the restore makes the file,
    /// with those accounts and that witness. Else it makes none, and the next start makes it with
    /// every part empty.
    NoFile,
    /// The file reads: the restore deletes every point and row of the part in `file`, in place.
    InPlace { file: PathBuf },
    /// The part of `file`, or a page that the parts share, does not read, for the reason of
    /// `problem`: a new file with the part empty takes its place, and the old one goes aside.
    /// `of_witness` says that the cause is the serial witness, which comes back in the new file
    /// with the mark of a lost history, and not the times of records.
    Salvage {
        file: PathBuf,
        problem: String,
        of_witness: bool,
    },
    /// The archive puts its accounts in place: a new file with them and no time takes the place of
    /// `file`, which goes aside. `witness` is the decision for the serial witness: the part of
    /// `file` is copied into the new file where it stays, and else nothing of `file` is read.
    Replaced {
        file: PathBuf,
        witness: RestoreWitness,
    },
}

impl Emptying {
    /// Whether `self` and `other` plan the same act on the same file, with no regard to the words
    /// of a problem or to the time of a mark: two reads of one damage can name it in other words,
    /// such as the file that each read, and the lines of a restore say the act and its file.
    #[must_use]
    pub fn same_act(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::NoFile, Self::NoFile) => true,
            (Self::InPlace { file }, Self::InPlace { file: other }) => file == other,
            (
                Self::Salvage {
                    file, of_witness, ..
                },
                Self::Salvage {
                    file: other,
                    of_witness: other_witness,
                    ..
                },
            ) => file == other && of_witness == other_witness,
            (
                Self::Replaced { file, witness },
                Self::Replaced {
                    file: other,
                    witness: other_witness,
                },
            ) => {
                file == other
                    && std::mem::discriminant(witness) == std::mem::discriminant(other_witness)
            }
            _ => false,
        }
    }
}

/// A publication of a start or a salvage that a stop cut short, which the restore finishes before
/// it empties the part: it moves `moved` aside to `aside`, and puts `new` at the name of the state
/// file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finishing {
    pub new: PathBuf,
    /// The state file and each of its side files that stands, in the order of the moves.
    pub moved: Vec<PathBuf>,
    pub aside: PathBuf,
}

/// What [`restore_can_empty`] found: the publication that the restore finishes first, if one
/// waits with its new file, and the empty after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    pub finishing: Option<Finishing>,
    pub emptying: Emptying,
}

/// What a restore does with the part `record_times` in the state file of `state_root`, asked before
/// its mark, so a restore that would stop after the mark refuses while nothing is replaced, and the
/// preview says what the run does. It changes no file of the state root but its own folder: it
/// deletes each folder of a copy that a crash left, looks at the owner and the mode of each file
/// that the empty writes, reads the file that the empty would meet into a new folder, with its
/// `-wal` and its `-journal`, and runs the checks of the empty there, steps 5 to 7 of a start, as an
/// administrator. That file is the one that stands, or the new file that a publication of a start or
/// a salvage puts in place when the empty finishes it, by the checks of that finish.
///
/// The caller holds the claim of the state root `pinned` and the hold of the accounts, as a restore
/// does from its claim to its end, so no writer changes the file while it is read. The acts go by
/// the path of the root, and each group of them runs only where that path still names the root
/// that `pinned` holds open, and no link. A swap of the path between that look and an act is the
/// one gap left: only a user who can write the parent of the state root can make it.
///
/// # Errors
///
/// [`StateFileError::Store`] with [`StoreError::NotTheStateFile`] where a file of another program,
/// or a file that is no database, stands at the name, and with [`StoreError::Unopenable`] where
/// this user could not write a file that the empty writes. [`StateFileError::PartOfAnotherBuild`]
/// where the file holds a part that this build does not keep in it,
/// [`StateFileError::RestoreBegun`] where a marker of a restore stands, [`StateFileError::Publish`]
/// where the finish of another marker would refuse, and the errors of a look, of the copy and of
/// the checks for a cause that is no damage. Each names the file of the state root, not the copy.
///
/// `accounts` says whether the archive replaces the accounts of the node. Where it does, the restore
/// makes a new file with them and reads no page of the accounts of the node, so damage of them, or
/// of a page that the parts share, is no refusal. Where it does not, the accounts of the node
/// stay, and a salvage after the mark must copy them whole: where the times do not read, where a
/// page that the parts share does not, or where the empty in place meets a damaged page that no
/// check read. So the copy of the accounts runs here for every file, and accounts that do not copy
/// refuse with [`StateFileError::PartDamaged`], with the part named. A page that the parts share
/// that does not read plans a salvage where they copy.
///
/// `witness` is the decision of the restore for the serial witness, which the preflight took from
/// the node: where it is a loss, a part with no mark yet, or a file with no part, plans a salvage,
/// as the run makes the part again in a new file.
pub fn restore_can_empty(
    pinned: &PinnedRoot,
    accounts: bool,
    witness: RestoreWitness,
) -> Result<Planned, StateFileError> {
    planned(pinned, accounts, Mode::Run(witness)).map(|(planned, _)| planned)
}

/// Delete each folder of a check of a restore that a crash left in the state root of `pinned`,
/// before a run with `--yes` makes its own copies: those folders hold copies of the accounts, the
/// password hashes and the sessions of the node. A dry run deletes none of them.
///
/// # Errors
///
/// A state root that is no longer at its path, and a folder that cannot be deleted.
pub fn restore_leftovers_removed(pinned: &PinnedRoot) -> Result<(), StateFileError> {
    pinned.still_at_its_path()?;
    leftovers_removed(pinned.path(), SCRATCH_PREFIX)?;
    Ok(())
}

/// [`restore_can_empty`] for the dry run of a restore, which reads the witness of the node from
/// the same copy of the file, and never from the file of the node. Where no file stands, it sorts
/// the node by its names alone: a `-wal`, a `-shm` or a `-journal` reads as a lost witness, as in
/// the run. Where the copy holds a part that reads, the part is copied alone into a state file in a
/// new folder under `staging`, which the caller holds, so the preview of the merge reads it.
/// `marked` says whether the mark `witness_since` stands in the copy of the ledger, and `decide`
/// gives the decision of the restore from what the copy holds. The dry run removes no folder of a
/// copy that a stop left: only the run does.
///
/// # Errors
///
/// As [`restore_can_empty`], and the errors of the read of the witness of the copy that are no
/// damage, such as a part of a newer build, or a folder under `staging` that cannot be made.
pub fn restore_preview(
    pinned: &PinnedRoot,
    accounts: bool,
    staging: &Path,
    marked: bool,
    decide: &dyn Fn(&WitnessHere) -> RestoreWitness,
) -> Result<(Planned, WitnessHere), StateFileError> {
    let mode = Mode::Preview {
        staging,
        marked,
        decide,
    };
    let (planned, here) = planned(pinned, accounts, mode)?;
    let here = here.ok_or_else(|| StoreError::Failed {
        operation: "reading the serial witness of the dry run",
        problem: String::from("the check gave no witness"),
    })?;
    Ok((planned, here))
}

/// The run or the dry run of [`planned`].
enum Mode<'a> {
    Run(RestoreWitness),
    Preview {
        staging: &'a Path,
        marked: bool,
        decide: &'a dyn Fn(&WitnessHere) -> RestoreWitness,
    },
}

/// What the dry run reads of the witness where no state file stands, by the names in `state_root`
/// alone: no file is opened.
fn here_by_names(state_root: &Path, marked: bool) -> Result<WitnessHere, StoreError> {
    Ok(match SerialWitness::look(state_root)? {
        WitnessLook::Orphans => WitnessHere::Lost {
            problem: String::from(
                "a -wal, a -shm or a -journal stands with no state file beside it",
            ),
        },
        _ if marked => WitnessHere::Lost {
            problem: String::from("the mark says that the witness exists, and no part stands"),
        },
        _ => WitnessHere::Absent,
    })
}

/// What the dry run reads of the witness in the copy of the file under `scratch`. A part that reads
/// is copied alone into a state file in a new folder under `staging`. Damage that the copy proves
/// after the steps of an older part is a loss, as in the run.
fn preview_here(scratch: &Path, staging: &Path, marked: bool) -> Result<WitnessHere, StoreError> {
    let older = match SerialWitness::look(scratch)? {
        WitnessLook::Absent | WitnessLook::Orphans if marked => {
            return Ok(WitnessHere::Lost {
                problem: String::from("the mark says that the witness exists, and no part stands"),
            });
        }
        WitnessLook::Absent | WitnessLook::Orphans => return Ok(WitnessHere::Absent),
        WitnessLook::Damaged { problem } => return Ok(WitnessHere::Lost { problem }),
        WitnessLook::Older { .. } => true,
        WitnessLook::Store { .. } => false,
    };
    let folder = staging.join(HERE_FOLDER);
    std::fs::create_dir(&folder).map_err(|error| {
        StoreError::failed(
            "making a folder for the serial witness of the dry run",
            &error,
        )
    })?;
    let whole = super::Scratch::Whole(scratch.join(part::FILE));
    match super::scratch_witness(&folder, &whole) {
        Ok(()) => {}
        Err(StoreError::WitnessCopyDamaged { problem }) if older => {
            return Ok(WitnessHere::Lost { problem });
        }
        // The part read whole at the build in the look, so a copy that does not read is a read that
        // changed between two reads, and claims no loss.
        Err(StoreError::WitnessCopyDamaged { problem }) => {
            return Err(StoreError::Failed {
                operation: "reading the serial witness of the dry run",
                problem: format!("it read whole and then did not: {problem}"),
            });
        }
        Err(error) => return Err(error),
    }
    let store = SerialWitness::open(&folder)?;
    let rows = store.read_all()?;
    Ok(WitnessHere::Store {
        store: Box::new(store),
        rows,
    })
}

/// The folder under the staging directory of a dry run that holds the copy of the witness of the
/// node.
pub const HERE_FOLDER: &str = "witness-here";

/// The checks of [`restore_can_empty`] and [`restore_preview`].
fn planned(
    pinned: &PinnedRoot,
    accounts: bool,
    mode: Mode<'_>,
) -> Result<(Planned, Option<WitnessHere>), StateFileError> {
    let state_root = pinned.path();
    // Each act below goes by the path of the state root, so first the path names the root that the
    // restore holds, and no link to another.
    pinned.still_at_its_path()?;
    // Only the run removes the folders of a copy that a stop left: the dry run changes no name of
    // the state root but the folder that it makes and removes.
    if matches!(mode, Mode::Run(_)) {
        leftovers_removed(state_root, SCRATCH_PREFIX)?;
    }
    let file = state_root.join(part::FILE);
    let (source, sides, finishing) = match publish::pending(state_root)? {
        Some(marker) => {
            if let Kind::Restore(_) = marker.kind() {
                return Err(StateFileError::RestoreBegun {
                    marker: state_root.join(publish::MARKER),
                    new: state_root.join(publish::RESTORE_FILE),
                });
            }
            // The finish puts this file at the name with no side file of its own.
            let source = publish::finishes(state_root, &marker)?;
            let finishing = match source != file {
                true => Some(Finishing {
                    new: source.clone(),
                    moved: moved_names(&file)?,
                    aside: state_root.join(marker.aside()),
                }),
                false => None,
            };
            (source, false, finishing)
        }
        None if stands(&file)? => (file.clone(), true, None),
        None => {
            // The dry run sorts the node by its names alone where no file stands: a side file is
            // evidence of a lost witness, as the run reads it, and no copy is made.
            let here = match &mode {
                Mode::Run(_) => None,
                Mode::Preview { marked, .. } => Some(here_by_names(state_root, *marked)?),
            };
            return Ok((
                Planned {
                    finishing: None,
                    emptying: Emptying::NoFile,
                },
                here,
            ));
        }
    };
    writable(state_root, &source, sides)?;
    pinned.still_at_its_path()?;
    let scratch = {
        use std::os::unix::fs::PermissionsExt as _;
        tempfile::Builder::new()
            .prefix(SCRATCH_PREFIX)
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(state_root)
    }
    .map_err(|error| StoreError::failed("making a folder to check the state file", &error))?;
    copied(&source, sides, scratch.path())?;
    let names = Names {
        scratch: scratch.path(),
        source: &source,
        state_root,
    };
    // The dry run reads the witness from the copy, as the run reads it from the node, and decides.
    // A refusal of that read, such as a file of another program, names the file of the node.
    let (witness, here) = match &mode {
        Mode::Run(witness) => (*witness, None),
        Mode::Preview {
            staging,
            marked,
            decide,
        } => {
            // The words of a loss name the file that the copy is of, as the line of the preview
            // says them, and never the copy.
            let here = match preview_here(scratch.path(), staging, *marked)
                .map_err(|error| names.error(StateFileError::Store(error)))?
            {
                WitnessHere::Lost { problem } => WitnessHere::Lost {
                    problem: names.words(&problem),
                },
                here => here,
            };
            (decide(&here), Some(here))
        }
    };
    #[cfg(test)]
    tests::copied(scratch.path());
    let mut no_witness = |_: bool| {
        Ok(match witness {
            // A part that the preflight read and that the file no longer holds is a loss.
            RestoreWitness::Lost { .. } | RestoreWitness::Kept => check::NoWitness::Lost,
            RestoreWitness::Unmade => check::NoWitness::Leave,
        })
    };
    let emptying = match check::parts(scratch.path(), check::Reach::Migrated, &mut no_witness) {
        // The checks still refuse a file of another program or of a later build, whose name a
        // restore must not take.
        Ok(_)
        | Err(
            StateFileError::Store(StoreError::NotADatabase { .. })
            | StateFileError::PartDamaged { .. },
        ) if accounts => Emptying::Replaced { file, witness },
        // The accounts of the node stay. A salvage after the mark copies them whole, where the
        // times or a shared page do not read, and also where the empty in place meets a page that
        // no check read, such as one of the free list. So the same copy runs here for each file,
        // from the copy of the file into a new file of the folder: accounts that do not copy
        // refuse before the mark, and the salvage after it does not stop on them at each run.
        // A lost witness whose part holds no mark yet, and a file with no part beside a loss: the
        // run makes the part again with the mark in a new file, by a salvage.
        Ok(check::Checked::Whole {
            witness: Some((found, _)),
            ..
        }) if matches!(witness, RestoreWitness::Lost { .. }) && found.history_lost.is_none() => {
            accounts_copy(scratch.path()).map_err(|error| names.error(error))?;
            Emptying::Salvage {
                file,
                problem: String::from(super::LOST_HERE),
                of_witness: true,
            }
        }
        Ok(check::Checked::WitnessLost) => {
            accounts_copy(scratch.path()).map_err(|error| names.error(error))?;
            Emptying::Salvage {
                file,
                problem: String::from(match witness {
                    RestoreWitness::Kept => super::GONE_HERE,
                    RestoreWitness::Lost { .. } | RestoreWitness::Unmade => super::NO_WITNESS,
                }),
                of_witness: true,
            }
        }
        Ok(check::Checked::Whole { .. }) => {
            accounts_copy(scratch.path()).map_err(|error| names.error(error))?;
            Emptying::InPlace { file }
        }
        Ok(check::Checked::Damaged { part, problem }) => {
            accounts_copy(scratch.path()).map_err(|error| names.error(error))?;
            Emptying::Salvage {
                file,
                problem: names.words(&problem),
                of_witness: part == part::Part::Serials,
            }
        }
        // A page that the parts share: the start refuses it, and the salvage is the way back
        // where the accounts still copy.
        Err(StateFileError::Store(error @ StoreError::NotADatabase { .. })) => {
            // The refusal names the damage of the shared page too, which is its cause.
            accounts_copy(scratch.path()).map_err(|copy| {
                names.error(match copy {
                    StateFileError::PartDamaged {
                        path,
                        part,
                        problem,
                    } => StateFileError::PartDamaged {
                        path,
                        part,
                        problem: format!("{error}, so {problem}"),
                    },
                    copy => copy,
                })
            })?;
            Emptying::Salvage {
                file,
                problem: names.words(&error.to_string()),
                of_witness: false,
            }
        }
        Err(error) => return Err(names.error(error)),
    };
    Ok((
        Planned {
            finishing,
            emptying,
        },
        here,
    ))
}

/// The copy of the accounts of the state file in `scratch` that a salvage runs, into a new file in
/// a folder of its own inside `scratch`, which goes with it. Each error of the copy is
/// [`StateFileError::PartDamaged`] of the accounts, since the salvage would stop on it under the
/// mark at each run.
fn accounts_copy(scratch: &Path) -> Result<(), StateFileError> {
    let folder = scratch.join("salvage");
    std::fs::create_dir(&folder)
        .map_err(|error| StoreError::failed("making a folder to check the accounts", &error))?;
    let new = folder.join(part::FILE);
    let connection = part::make(&new)?;
    super::accounts::attached_copy(
        &connection,
        &new,
        &scratch.join(part::FILE),
        crate::part_copy::Source::Whole,
    )
    .map_err(|error| match error {
        error @ StateFileError::PartDamaged { .. } => error,
        error => StateFileError::PartDamaged {
            path: scratch.join(part::FILE),
            part: part::Part::Auth,
            problem: error.to_string(),
        },
    })?;
    connection
        .close()
        .map_err(|(_, error)| StoreError::unopenable(&new, &error))?;
    Ok(())
}

/// The state file `file` and each of its side files that stands, in the order in which the steps
/// of a publication move them aside: the side files first.
fn moved_names(file: &Path) -> Result<Vec<PathBuf>, StoreError> {
    let mut moved = Vec::new();
    for name in side_names(file)
        .into_iter()
        .chain(std::iter::once(file.to_path_buf()))
    {
        if stands(&name)? {
            moved.push(name);
        }
    }
    Ok(moved)
}

/// Delete each folder of a copy or of a build, or anything else whose name starts with `prefix`,
/// that a check or a build left in `state_root` when a crash cut it short. A link goes as a link:
/// nothing that it names is read.
pub(super) fn leftovers_removed(state_root: &Path, prefix: &str) -> Result<(), StoreError> {
    let failed = |error: std::io::Error| {
        StoreError::failed(
            "deleting a copy or a build of the state file that a stopped run left",
            &error,
        )
    };
    for entry in std::fs::read_dir(state_root).map_err(failed)? {
        let entry = entry.map_err(failed)?;
        if !entry.file_name().to_string_lossy().starts_with(prefix) {
            continue;
        }
        let path = entry.path();
        match std::fs::symlink_metadata(&path).map_err(failed)?.is_dir() {
            true => std::fs::remove_dir_all(&path),
            false => std::fs::remove_file(&path),
        }
        .map_err(failed)?;
    }
    Ok(())
}

/// Refuse where this user could not write a file that the empty after the mark writes: the state
/// root, which takes a new side file and the files of a salvage, the file `source`, and each side
/// file of it that stands where `sides`. A file with a second name refuses too: the empty changes
/// it in place, so it would change the file under the other name. Each open narrows the mode of a file to 0600, which only
/// its owner can do, so a file with a wider mode refuses where another user owns it.
fn writable(state_root: &Path, source: &Path, sides: bool) -> Result<(), StoreError> {
    use rustix::fs::{Access, AtFlags, CWD};
    let refused = |path: &Path, problem: String| StoreError::Unopenable {
        path: path.to_path_buf(),
        problem: format!(
            "{problem}, and the empty of the times of records writes it. Nothing was changed"
        ),
    };
    if rustix::fs::accessat(
        CWD,
        state_root,
        Access::WRITE_OK | Access::EXEC_OK,
        AtFlags::EACCESS,
    )
    .is_err()
    {
        return Err(refused(
            state_root,
            String::from("this user cannot make a file in it"),
        ));
    }
    let names = std::iter::once((source.to_path_buf(), true)).chain(
        side_names(source)
            .into_iter()
            .filter(|_| sides)
            .map(|side| (side, false)),
    );
    let user = rustix::process::geteuid().as_raw();
    for (path, required) in names {
        let stat = match rustix::fs::lstat(&path) {
            Ok(stat) => stat,
            Err(rustix::io::Errno::NOENT) if !required => continue,
            Err(error) => return Err(StoreError::unopenable(&path, &std::io::Error::from(error))),
        };
        if stat.st_nlink > 1 {
            return Err(StoreError::Unopenable {
                path: path.clone(),
                problem: format!(
                    "it has {} names, and the empty of the times of records would change the file \
                     under each of them. Nothing was changed. Give it one name: copy it to a file of \
                     its own where you keep the other name, then delete that name",
                    stat.st_nlink
                ),
            });
        }
        let mode = stat.st_mode & 0o7777;
        let owner = stat.st_uid;
        let problem = || format!("its mode is {mode:04o}, and its owner is the user {owner}");
        if rustix::fs::accessat(
            CWD,
            &path,
            Access::READ_OK | Access::WRITE_OK,
            AtFlags::EACCESS,
        )
        .is_err()
        {
            return Err(refused(
                &path,
                format!("this user cannot write it: {}", problem()),
            ));
        }
        if mode & !0o600 != 0 && owner != user {
            return Err(refused(
                &path,
                format!(
                    "this user cannot narrow its mode to 0600, as every open does: {}",
                    problem()
                ),
            ));
        }
    }
    Ok(())
}

/// Copy the file at `source` into `scratch` as the state file, with its `-wal` and its `-journal`
/// where `sides` and they stand, each read with no link followed. The `-shm` stays: SQLite makes it
/// again from the log.
pub(super) fn copied(source: &Path, sides: bool, scratch: &Path) -> Result<(), StateFileError> {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::OpenOptionsExt as _;
    let side = |suffix: &str| {
        let mut name = source.as_os_str().to_owned();
        name.push(suffix);
        (
            PathBuf::from(name),
            scratch.join(format!("{}{suffix}", part::FILE)),
        )
    };
    let names = std::iter::once((source.to_path_buf(), scratch.join(part::FILE))).chain(
        sides
            .then(|| [side("-wal"), side("-journal")])
            .into_iter()
            .flatten(),
    );
    let unwritten = |to: &Path, error: std::io::Error| {
        StoreError::failed(
            "copying the state file to check it",
            &format!("{}: {error}", to.display()),
        )
    };
    for (number, (from, to)) in names.enumerate() {
        let opened = rustix::fs::open(
            &from,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::NOCTTY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        );
        let mut reader = match opened {
            Ok(opened) => std::fs::File::from(opened),
            Err(rustix::io::Errno::NOENT) if number > 0 => continue,
            Err(error) => {
                return Err(StoreError::unopenable(&from, &std::io::Error::from(error)).into());
            }
        };
        let regular = reader
            .metadata()
            .map_err(|error| StoreError::unopenable(&from, &error))?
            .is_file();
        if !regular {
            return Err(StoreError::NotTheStateFile {
                path: from,
                problem: String::from("it is not a regular file. Nothing was changed"),
            }
            .into());
        }
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&to)
            .map_err(|error| unwritten(&to, error))?;
        let mut block = vec![0u8; 1 << 16];
        loop {
            let read = reader
                .read(&mut block)
                .map_err(|error| StoreError::unopenable(&from, &error))?;
            if read == 0 {
                break;
            }
            writer
                .write_all(&block[..read])
                .map_err(|error| unwritten(&to, error))?;
        }
    }
    Ok(())
}

/// The names of a check: the folder of the copy, the file that it copied, and the state root. The
/// words of a check of the copy name the file that it copied, and its side files, in place of the
/// copy.
struct Names<'a> {
    scratch: &'a Path,
    source: &'a Path,
    state_root: &'a Path,
}

impl Names<'_> {
    /// `path`, a name in the folder of the copy, as the name that it copies.
    fn path(&self, path: PathBuf) -> PathBuf {
        let Ok(rest) = path.strip_prefix(self.scratch) else {
            return path;
        };
        match rest.to_str().and_then(|rest| rest.strip_prefix(part::FILE)) {
            Some(suffix) => {
                let mut name = self.source.as_os_str().to_owned();
                name.push(suffix);
                PathBuf::from(name)
            }
            None => self.state_root.join(rest),
        }
    }

    /// `problem` with each name of the copy naming what it copies.
    fn words(&self, problem: &str) -> String {
        let mut words = problem.to_string();
        let mut scratches = vec![self.scratch.to_path_buf()];
        if let Ok(resolved) = std::fs::canonicalize(self.scratch) {
            scratches.push(resolved);
        }
        for scratch in scratches {
            words = words.replace(
                &scratch.join(part::FILE).display().to_string(),
                &self.source.display().to_string(),
            );
            words = words.replace(
                &scratch.display().to_string(),
                &self.state_root.display().to_string(),
            );
        }
        words
    }

    /// `error` of a check of the copy, with each path and word that names the copy naming what it
    /// copies.
    fn error(&self, error: StateFileError) -> StateFileError {
        let path = |found: PathBuf| self.path(found);
        let words = |problem: String| self.words(&problem);
        match error {
            StateFileError::Store(error) => StateFileError::Store(match error {
                StoreError::Unopenable {
                    path: found,
                    problem,
                } => StoreError::Unopenable {
                    path: path(found),
                    problem: words(problem),
                },
                StoreError::NotADatabase {
                    path: found,
                    problem,
                } => StoreError::NotADatabase {
                    path: path(found),
                    problem: words(problem),
                },
                StoreError::NotTheStateFile {
                    path: found,
                    problem,
                } => StoreError::NotTheStateFile {
                    path: path(found),
                    problem: words(problem),
                },
                StoreError::MigrationFailed {
                    path: found,
                    version,
                    problem,
                    schema,
                } => StoreError::MigrationFailed {
                    path: path(found),
                    version,
                    problem: words(problem),
                    schema,
                },
                StoreError::PartFromTheFuture {
                    path: found,
                    part,
                    found: version,
                    known,
                } => StoreError::PartFromTheFuture {
                    path: path(found),
                    part,
                    found: version,
                    known,
                },
                StoreError::NoStateFile { path: found } => {
                    StoreError::NoStateFile { path: path(found) }
                }
                StoreError::Failed { operation, problem } => StoreError::Failed {
                    operation,
                    problem: words(problem),
                },
                other => other,
            }),
            StateFileError::PartOfAnotherBuild { path: found, part } => {
                StateFileError::PartOfAnotherBuild {
                    path: path(found),
                    part,
                }
            }
            StateFileError::PartDamaged {
                path: found,
                part,
                problem,
            } => StateFileError::PartDamaged {
                path: path(found),
                part,
                problem: words(problem),
            },
            other => other,
        }
    }
}

/// The hook of the tests: a look at the copy, once it is made and before it is checked.
#[cfg(test)]
pub(super) mod tests {
    use std::cell::RefCell;
    use std::path::Path;

    type Look = Box<dyn FnOnce(&Path)>;

    thread_local! {
        static LOOK: RefCell<Option<Look>> = RefCell::new(None);
    }

    /// Run `look` on the folder of the next copy of this thread, once.
    pub(crate) fn look_at_the_copy(look: impl FnOnce(&Path) + 'static) {
        LOOK.with(|hook| *hook.borrow_mut() = Some(Box::new(look)));
    }

    pub(super) fn copied(scratch: &Path) {
        if let Some(look) = LOOK.with(|hook| hook.borrow_mut().take()) {
            look(scratch);
        }
    }
}
