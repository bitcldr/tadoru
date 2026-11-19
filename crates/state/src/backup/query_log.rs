//! The query log of an archive at a restore: it goes only into the state root (task 18c of
//! `11-console-parity/04-logs-and-stats.md`, decisions 717, 720 and 722, ADR-368).
//!
//! The plan reads the state root before the mark and writes nothing. Under the mark the restore
//! writes `telemetry.place` for the state root first, where the plan moves the place or the file is
//! missing, and then puts the files in place. So a run of the same archive after a crash reads the
//! state root as the place that ran, and finds no move and no old copy to refuse.

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use super::{Message, PinnedRoot, Staged, StoreError};
use crate::telemetry::place_file::{self, Cleanup, PLACE_FILE_NEW, PlaceFile, Recorded};
use crate::telemetry::placing::{Runs, boot_at, old_copy_of, pending_record};
use crate::telemetry::{OldCopy, Place, Root, Storage, StoreId};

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
    /// the copy, or an old place that does not read, such as a runtime root swapped in this boot
    /// (task 17f). `unkept` is an older copy whose record the move ends, since the record keeps one
    /// old copy only, so the server no longer reports it (task 17e, review RE-P-002).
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
/// restore reads, probes or puts it in place (review PB-A-210).
///
/// 1. No log in the archive: [`QueryLogPlan::NotCarried`].
/// 2. A configuration that keeps the log in memory: left out, and the log here stays as it is
///    (decision 722).
/// 3. A `telemetry.place` that does not read: left out, and the file is not written over.
/// 4. A file that a rewrite of the query log held aside in the state root: refused, since the
///    restored file would stand beside a publication that no sweep can prove (review PB-Q-003).
/// 5. A move from memory to the state root, where `telemetry.place` names the runtime root: the
///    state root must hold no file of the query log, which would be an old copy (decision 717).
///    And the store in memory must not be, hold or sit inside the state root, by the identities of
///    the directories on both canonical paths, since its old copy could then never be reported
///    (ADR-363 point 2, reviews PB-R-006 and PB-X-202). A record of the runtime root that is not
///    bound to this state root keeps the first refusal, and then takes a new id with no pending
///    record and no old copy, since that store is of another state root (task 19a, ADR-371).
/// 6. Where the run writes `telemetry.place`, a `telemetry.place.new` that is no file would stop
///    that write after the mark at each run, so it refuses now (review PB-X-201).
///
/// The old copy and the older copy that the record cannot keep come from the look of the start, on
/// the record that the plan writes, so the restore says what the next start reports (task 17f).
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
    let carried = staged.manifest.entries.iter().any(|entry| {
        entry.path == Path::new(crate::telemetry::FILE) && !staged.sealed.contains(&entry.path)
    });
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
    let in_memory = found.filter(|found| found.place.root() == Root::Runtime);
    let asides = crate::rewrite::asides(state_root, crate::rewrite::Store::Telemetry)?;
    if !asides.is_empty() {
        let way_out = match in_memory {
            // The query log runs in memory, so no start sweeps the state root and no rewrite takes
            // it: these files belong to the old copy there (review PB-A-204).
            Some(_) => {
                "They belong to an old copy of the query log, since it runs in memory. \
                        Remove them by hand, and run the restore again"
            }
            None => {
                "Start the server once, which sorts them out or names the file to keep, or \
                     run tadoru rewrite --only telemetry, then run the restore again"
            }
        };
        return Err(refused(format!(
            "the state root holds {}, which a rewrite of the query log left. {way_out}",
            asides.join(", ")
        )));
    }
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
            let old = old_copy_files(state_root)?;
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
            // another state root, such as the original of a copy, or one of a development build
            // (task 19a, ADR-371). The refusal above stays for it, so no restore writes over rows
            // on the disk (review SB-P-002). The state root then takes a new id, with no pending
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
            // is no copy (review PB-Y-203), and a runtime root that is missing, another mount or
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
/// no file, which would stop that write after the mark at each run (review PB-X-201).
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

#[cfg(test)]
thread_local! {
    /// What a test runs right before the write of `telemetry.place`, after the check of the root.
    pub(super) static BEFORE_THE_WRITE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Write `telemetry.place` that `plan` names, under the mark and before the files, through the
/// descriptor of the pinned root, each step relative to it, and the sync of that descriptor: a
/// root moved or swapped after the check takes no write (review PB-X-203). Nothing for another
/// plan.
pub fn write_query_log_place(plan: &QueryLogPlan, root: &PinnedRoot) -> Result<(), StoreError> {
    let QueryLogPlan::StateRoot {
        place: Some(place), ..
    } = plan
    else {
        return Ok(());
    };
    root.still_at_its_path()?;
    #[cfg(test)]
    BEFORE_THE_WRITE.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    super::stops::abort_at("before the place");
    place_file::write_through(root.handle(), root.path(), place).map_err(|unwritten| {
        StoreError::Failed {
            operation: "writing telemetry.place for the restored query log",
            problem: unwritten.problem,
        }
    })?;
    super::stops::abort_at("after the place");
    Ok(())
}

fn refused(problem: String) -> StoreError {
    StoreError::failed("planning the query log of the restore", &Message(problem))
}

fn identity_of(directory: &Path) -> Result<(u64, u64), StoreError> {
    #[cfg(test)]
    if let Some(given) = identities_for_tests::get(directory) {
        return Ok(given);
    }
    std::fs::metadata(directory)
        .map(|metadata| (metadata.dev(), metadata.ino()))
        .map_err(|error| StoreError::unopenable(directory, &error))
}

/// The names of the query log in the state root, with no link followed, and the octets of each that
/// stands: the store, its side files, and the copy of a rewrite with its side files. Anything that
/// stands at one of those names counts, a link, a directory or a side file with no main file among
/// them (review PB-Q-006).
fn old_copy_files(state_root: &Path) -> Result<Vec<(String, u64)>, StoreError> {
    let rewrite = format!("{}{}", crate::telemetry::FILE, crate::rewrite::COPY_SUFFIX);
    let mut names = Vec::new();
    for base in [crate::telemetry::FILE, rewrite.as_str()] {
        names.push(base.to_string());
        for side in super::SIDE_FILES {
            names.push(format!("{base}{side}"));
        }
    }
    let mut found = Vec::new();
    for name in names {
        match std::fs::symlink_metadata(state_root.join(&name)) {
            Ok(metadata) => found.push((name, metadata.len())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(StoreError::unopenable(&state_root.join(&name), &error)),
        }
    }
    Ok(found)
}

/// Whether `memory`, the directory of a store in memory, is, holds or sits inside `state_root`: by
/// the identities of each directory on the canonical path of each, as the look of an old copy
/// judges it (`old_copy::Watch::overlaps`), so a bind mount that gives one directory two paths is
/// found too (review PB-X-202). A directory that is not there holds no store to report. Any other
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

/// The identities that a test gives some paths in place of the file system's, as a bind mount of a
/// directory gives it two paths (review PB-X-202).
#[cfg(test)]
pub(super) mod identities_for_tests {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        static GIVEN: RefCell<Vec<(PathBuf, (u64, u64))>> = const { RefCell::new(Vec::new()) };
    }

    /// Give `path` the identity `identity` for the looks of this thread.
    pub(in crate::backup) fn set(path: &Path, identity: (u64, u64)) {
        GIVEN.with(|given| given.borrow_mut().push((path.to_path_buf(), identity)));
    }

    pub(super) fn get(path: &Path) -> Option<(u64, u64)> {
        GIVEN.with(|given| {
            given
                .borrow()
                .iter()
                .find(|(at, _)| at == path)
                .map(|(_, identity)| *identity)
        })
    }
}
