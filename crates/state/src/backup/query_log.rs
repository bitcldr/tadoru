//! The query log of an archive at a restore: it goes only into the state root.
//!
//! The plan reads the state root before the mark and writes nothing. Under the mark the restore
//! writes `telemetry.place` for the state root first, where the plan moves the place or the file is
//! missing, and then puts the files in place. So a run of the same archive after a crash reads the
//! state root as the place that ran, and finds no move and no old copy to refuse.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use super::{Message, PinnedRoot, Staged, StoreError};
use ::query_log::backup::{ROLLUPS_LOCK, TREE};
use ::query_log::place_file::{self, Cleanup, PLACE_FILE_NEW, PlaceFile, Recorded};
use ::query_log::placing::{Runs, boot_at, old_copy_of, pending_record};
use ::query_log::{OldCopy, Place, Root, Storage, StoreId};

/// What a restore does with the query log of an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "a restore makes one plan, so a box would save nothing"
)]
pub enum QueryLogPlan {
    /// The archive carries none: the query log here and `telemetry.place` stay as they are.
    NotCarried,
    /// Left out, with why: the query log here and `telemetry.place` stay as they are.
    LeftOut(String),
    /// Into the state root with the other files. `place` is the `telemetry.place` that the run
    /// writes before the files, where the file is missing or names the runtime root. `old_copy` is
    /// what the next start reports of the store in memory that the move leaves, by the same look:
    /// the copy, or an old place that does not read, such as a runtime root swapped in this boot.
    /// `unkept` is an older copy whose record the move ends, since the record keeps one
    /// old copy only, so the server no longer reports it.
    StateRoot {
        place: Option<Recorded>,
        old_copy: Option<OldCopy>,
        unkept: Option<Cleanup>,
    },
}

/// Where the restored configuration keeps the query log, `storage`, decides the plan, with the
/// state root of `root`, before the mark, and a refusal of the whole restore where the state root
/// is not one to take the log, each with a way out. It reads, and writes nothing in the state root.
/// Where the plan leaves the log of the archive out, it holds it back in `staged`, so no step of the
/// restore reads, probes or puts it in place. `telemetry.sqlite`, the query log of an older build,
/// is no part of the plan: the stage holds it back ([`Staged::holds_old_log`]), and the files of the
/// old store here, `telemetry.sqlite` with its copies and its side files, stay as they are.
///
/// 1. No tree in the archive: [`QueryLogPlan::NotCarried`].
/// 2. A configuration that keeps the log in memory: left out, and the log here stays as it is.
/// 3. A `telemetry.place` that does not read: left out, and the file is not written over.
/// 4. A move from memory to the state root, where `telemetry.place` names the runtime root: the
///    state root must hold no file of the tree, which would be an old copy.
///    And the store in memory must not be, hold or sit inside the state root, by the identities of
///    the directories on both canonical paths, since its old copy could then never be reported.
///    A record of the runtime root that is not
///    bound to this state root keeps the first refusal, and then takes a new id with no pending
///    record and no old copy, since that store is of another state root.
/// 5. Where the run writes `telemetry.place`, a `telemetry.place.new` that is no file would stop
///    that write after the mark at each run, so it refuses now.
///
/// The old copy and the older copy that the record cannot keep come from the look of the start, on
/// the record that the plan writes, so the restore says what the next start reports.
pub fn plan_query_log(
    staged: &mut Staged,
    root: &PinnedRoot,
    runtime_root: &Path,
    storage: Storage,
) -> Result<QueryLogPlan, StoreError> {
    let plan = plan_for(staged, root, runtime_root, storage)?;
    if matches!(plan, QueryLogPlan::LeftOut(_)) {
        staged.hold_back_query_log();
    }
    Ok(plan)
}

fn plan_for(
    staged: &Staged,
    root: &PinnedRoot,
    runtime_root: &Path,
    storage: Storage,
) -> Result<QueryLogPlan, StoreError> {
    // Any entry of the tree. The file of the old log is held back on its own.
    let carried = staged
        .manifest
        .entries
        .iter()
        .any(|entry| entry.path.starts_with(TREE) && !staged.sealed.contains(&entry.path));
    if !carried {
        return Ok(QueryLogPlan::NotCarried);
    }
    if storage == Storage::Memory {
        return Ok(QueryLogPlan::LeftOut(String::from(
            "the restored configuration keeps the query log in memory, so the restore leaves the \
             query log here as it is",
        )));
    }
    let state_root = root.path();
    let found = match place_file::read(state_root) {
        PlaceFile::Missing => None,
        PlaceFile::Read(recorded) => Some(recorded),
        PlaceFile::Unread(unread) => {
            return Ok(QueryLogPlan::LeftOut(format!(
                "{unread}, so where the query log is cannot be known, and the restore leaves the \
                 query log here as it is"
            )));
        }
    };
    let identity = identity_of(state_root)?;
    let boot = boot_at(state_root);
    let anew = || QueryLogPlan::StateRoot {
        place: Some(Recorded {
            place: Place::new(Root::State, StoreId::random()),
            identity,
            boot,
            cleanup: None,
            runtime_root: None,
            state_root: None,
        }),
        old_copy: None,
        unkept: None,
    };
    let plan = match found {
        None => anew(),
        Some(found) if found.place.root() == Root::State => QueryLogPlan::StateRoot {
            place: None,
            old_copy: None,
            unkept: None,
        },
        Some(found) => {
            let old = old_tree_files(state_root)?;
            if !old.is_empty() {
                let total: u64 = old.iter().map(|(_, octets)| octets).sum();
                let files: Vec<String> = old
                    .iter()
                    .map(|(name, octets)| format!("{name} ({octets} octets)"))
                    .collect();
                return Err(refused(format!(
                    "the state root {} holds an old copy of the query log: {}, {total} octets in \
                     all. The query log ran in memory, and a restore that puts the log of the \
                     archive in the state root does not write over an old copy. Remove those \
                     files by hand, and run the restore again",
                    state_root.display(),
                    files.join(", ")
                )));
            }
            // A record of the runtime root that is not bound to this state root names the store of
            // another state root, such as the original of a copy, or one of a development build.
            // The refusal above stays for it, so no restore writes over rows
            // on the disk. The state root then takes a new id, with no pending
            // record and no old copy: that store is never reported, so where it sits does not
            // matter.
            if !found.is_bound_to(identity) {
                return checked(anew(), state_root);
            }
            let memory = found.place.directory(state_root, runtime_root);
            if sits_with(&memory, state_root)? {
                return Err(refused(format!(
                    "the query log in memory at {} is, holds or sits inside the state root, so \
                     after this restore the server could not report it as an old copy. Move the \
                     runtime root out of the state root, or remove that store by hand, and run the \
                     restore again",
                    memory.display()
                )));
            }
            let pending = pending_record(
                Some(&found),
                &Runs {
                    root: Root::State,
                    id: found.place.id(),
                    memory: None,
                    boot,
                },
            );
            let place = Recorded {
                place: Place::new(Root::State, found.place.id()),
                identity,
                boot,
                cleanup: pending.cleanup,
                runtime_root: None,
                state_root: None,
            };
            // What the next start reports, by its look: a copy that a reboot took, another
            // directory at its name under the same runtime root, or a directory that holds nothing
            // is no copy, and a runtime root that is missing, another mount or
            // another directory in this boot keeps it as an old place that does not read (task
            // 17f). An older copy that the record cannot keep is said only where a look still finds
            // it or cannot read it.
            let old_copy = old_copy_of(state_root, runtime_root, place, None);
            let unkept = pending.unkept.filter(|unkept| {
                old_copy_of(
                    state_root,
                    runtime_root,
                    Recorded {
                        cleanup: Some(*unkept),
                        ..place
                    },
                    None,
                )
                .is_some()
            });
            QueryLogPlan::StateRoot {
                place: Some(place),
                old_copy,
                unkept,
            }
        }
    };
    checked(plan, state_root)
}

/// The plan, or a refusal where it writes `telemetry.place` and a `telemetry.place.new` stands as
/// no file, which would stop that write after the mark at each run.
fn checked(plan: QueryLogPlan, state_root: &Path) -> Result<QueryLogPlan, StoreError> {
    if let QueryLogPlan::StateRoot { place: Some(_), .. } = &plan {
        match std::fs::symlink_metadata(state_root.join(PLACE_FILE_NEW)) {
            Ok(metadata) if metadata.is_file() || metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(refused(format!(
                    "{} is no file, so the restore could not write telemetry.place after its mark. \
                     Remove it by hand, and run the restore again",
                    state_root.join(PLACE_FILE_NEW).display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(StoreError::unopenable(
                    &state_root.join(PLACE_FILE_NEW),
                    &error,
                ));
            }
        }
    }
    Ok(plan)
}

/// Write `telemetry.place` that `plan` names, under the mark and before the files, through the
/// descriptor of the pinned root, each step relative to it, and the sync of that descriptor: a
/// root moved or swapped after the check takes no write. Nothing for another
/// plan.
pub fn write_query_log_place(plan: &QueryLogPlan, root: &PinnedRoot) -> Result<(), StoreError> {
    let QueryLogPlan::StateRoot {
        place: Some(place), ..
    } = plan
    else {
        return Ok(());
    };
    root.still_at_its_path()?;
    hooks::before_the_write();
    super::hooks::stops::abort_at("before the place");
    place_file::write_through(root.handle(), root.path(), place).map_err(|unwritten| {
        StoreError::Failed {
            operation: "writing telemetry.place for the restored query log",
            problem: unwritten.problem,
        }
    })?;
    super::hooks::stops::abort_at("after the place");
    Ok(())
}

/// Why `path` of an archive is refused where it lies below `telemetry.sqlite`, in any case: an
/// archive of an older build holds that name as one file, and a path below it would make the
/// restore put a directory at the name of the file of the node.
pub(super) fn below_old_log(path: &Path) -> Option<&'static str> {
    let mut parts = path.components();
    let first = parts
        .next()?
        .as_os_str()
        .to_string_lossy()
        .to_ascii_lowercase();
    (first == ::query_log::FILE && parts.next().is_some()).then_some(super::OLD_LOG_REFUSAL)
}

/// Why an entry that `tar` unpacked at the top of the state root, `name` of the kind `kind`, is
/// refused where it has the name `telemetry.sqlite`, in any case, and is no regular file.
pub(super) fn old_log_kind(name: &str, kind: rustix::fs::FileType) -> Option<&'static str> {
    (name.eq_ignore_ascii_case(::query_log::FILE) && kind != rustix::fs::FileType::RegularFile)
        .then_some(super::OLD_LOG_REFUSAL)
}

/// The entry `telemetry.sqlite` of `manifest`, the query log of an older build, where it holds one:
/// the stage holds it back from the start, so no put in place writes it.
pub(super) fn old_log_held(manifest: &super::Manifest) -> Vec<PathBuf> {
    manifest
        .entries
        .iter()
        .filter(|entry| entry.path == Path::new(::query_log::FILE))
        .map(|entry| entry.path.clone())
        .collect()
}

/// The path of `telemetry.sqlite`, the query log of an older build, where `what` asks for the
/// query log and the file stands in the state root, with a warning: the archive never carries it.
pub(super) fn old_log_left_out(what: &super::What) -> Option<PathBuf> {
    let old_log = what.state_root.join(::query_log::FILE);
    (what.telemetry && std::fs::symlink_metadata(&old_log).is_ok()).then(|| {
        tracing::warn!(
            path = %old_log.display(),
            "the archive carries no copy of the query log of an older build, which no store of \
             this build reads"
        );
        old_log
    })
}

fn refused(problem: String) -> StoreError {
    StoreError::failed("planning the query log of the restore", &Message(problem))
}

fn identity_of(directory: &Path) -> Result<(u64, u64), StoreError> {
    if let Some(given) = hooks::identity_of(directory) {
        return Ok(given);
    }
    std::fs::metadata(directory)
        .map(|metadata| (metadata.dev(), metadata.ino()))
        .map_err(|error| StoreError::unopenable(directory, &error))
}

/// The files of the tree in the state root, `telemetry/`, by a walk with no link followed, and the
/// octets of each, but `rollups.lock` and the names of the part of the query log of an earlier
/// build, its file, its side files and its make, which hold no row of the log. The part of this
/// build is in the state file of the state root in both modes. Each other file is an old copy of
/// the tree, from before the log moved to memory. A link or anything else that is no folder counts
/// as a file.
fn old_tree_files(state_root: &Path) -> Result<Vec<(String, u64)>, StoreError> {
    let part = sqlite_base::part::FILE;
    let mut stays: Vec<String> = [
        part.to_owned(),
        format!("{part}.make"),
        ROLLUPS_LOCK.to_owned(),
    ]
    .into_iter()
    .collect();
    stays.extend(super::SIDE_FILES.iter().map(|side| format!("{part}{side}")));
    let mut found = Vec::new();
    let mut waiting = vec![PathBuf::from(TREE)];
    while let Some(next) = waiting.pop() {
        let entries = match std::fs::read_dir(state_root.join(&next)) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(StoreError::unopenable(&state_root.join(&next), &error)),
        };
        for entry in entries {
            let entry =
                entry.map_err(|error| StoreError::unopenable(&state_root.join(&next), &error))?;
            let relative = next.join(entry.file_name());
            let metadata = std::fs::symlink_metadata(entry.path())
                .map_err(|error| StoreError::unopenable(&entry.path(), &error))?;
            if metadata.is_dir() {
                waiting.push(relative);
            } else if next != Path::new(TREE)
                || !stays.iter().any(|name| entry.file_name() == name.as_str())
            {
                found.push((relative.display().to_string(), metadata.len()));
            }
        }
    }
    found.sort();
    Ok(found)
}

/// Whether `memory`, the directory of a store in memory, is, holds or sits inside `state_root`: by
/// the identities of each directory on the canonical path of each, as the look of an old copy
/// judges it (`old_copy::Watch::overlaps`), so a bind mount that gives one directory two paths is
/// found too. A directory that is not there holds no store to report. Any other
/// failure of the look refuses, with its reason.
fn sits_with(memory: &Path, state_root: &Path) -> Result<bool, StoreError> {
    let memory = match std::fs::canonicalize(memory) {
        Ok(memory) => memory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(StoreError::unopenable(memory, &error)),
    };
    let state_root = std::fs::canonicalize(state_root)
        .map_err(|error| StoreError::unopenable(state_root, &error))?;
    let up = |path: &Path| -> Result<Vec<(u64, u64)>, StoreError> {
        path.ancestors().map(identity_of).collect()
    };
    let memory_up = up(&memory)?;
    let state_up = up(&state_root)?;
    let memory_inside = state_up
        .first()
        .is_some_and(|state| memory_up.contains(state));
    let state_inside = memory_up
        .first()
        .is_some_and(|memory| state_up.contains(memory));
    Ok(memory_inside || state_inside)
}

#[cfg(not(test))]
mod hooks {
    #[inline(always)]
    pub(super) fn before_the_write() {}

    #[inline(always)]
    pub(super) fn identity_of(_: &std::path::Path) -> Option<(u64, u64)> {
        None
    }
}

#[cfg(test)]
pub(super) use hooks::{BEFORE_THE_WRITE, identities_for_tests};

/// The points of the plan of the query log where a test steps in: before the write of
/// `telemetry.place`, and the identities that it gives some paths. Outside the tests nothing runs
/// there, and each path has the identity of the file system.
#[cfg(test)]
mod hooks {
    thread_local! {
        /// What a test runs right before the write of `telemetry.place`, after the check of the
        /// root.
        pub(in crate::backup) static BEFORE_THE_WRITE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn before_the_write() {
        BEFORE_THE_WRITE.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
    }

    pub(super) fn identity_of(directory: &std::path::Path) -> Option<(u64, u64)> {
        identities_for_tests::get(directory)
    }

    /// The identities that a test gives some paths in place of the file system's, as a bind mount of a
    /// directory gives it two paths.
    pub(in crate::backup) mod identities_for_tests {
        use std::cell::RefCell;
        use std::path::{Path, PathBuf};

        thread_local! {
            static GIVEN: RefCell<Vec<(PathBuf, (u64, u64))>> = const { RefCell::new(Vec::new()) };
        }

        /// Give `path` the identity `identity` for the looks of this thread.
        pub(in crate::backup) fn set(path: &Path, identity: (u64, u64)) {
            GIVEN.with(|given| given.borrow_mut().push((path.to_path_buf(), identity)));
        }

        pub(in crate::backup) fn get(path: &Path) -> Option<(u64, u64)> {
            GIVEN.with(|given| {
                given
                    .borrow()
                    .iter()
                    .find(|(at, _)| at == path)
                    .map(|(_, identity)| *identity)
            })
        }
    }
}
