//! The start of the store at the place that `telemetry.place` records, the requested place and the
//! effective one: the id of the directory in memory, a missing file at an upgrade, a damaged file,
//! a reboot, and a change of place, which records the cleanup of its old place and deletes nothing.
//! The look at the old copy that a change leaves is in `old_copy.rs`.
//!
//! A change of the place takes these steps, which the comments of this crate name by number:
//!
//! 1. Take the lock of the state root, as every start does.
//! 2. Read the requested place from the active generation.
//! 3. Read `telemetry.place`. Where it does not read, nothing is written.
//! 4. Check the new place, and open the store there. Where that fails, the log is off, and the
//!    record stays as it was.
//! 5. Write `telemetry.place` for the new place, with the pending record of the old place.
//! 6. Look at the old place, and only read it.
//! 7. Where the old copy is gone, write `telemetry.place` again, with no pending record.
//! 8. Where it is there, the warning of the start names it, and the writer looks at it again once
//!    a minute while the server runs.
//!
//! It all runs on the writer thread, after the gate point `settle`, so no read or write of the file
//! holds the start. The server holds the lock of the state root for its whole run, so it is the one
//! writer of the file while it runs.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use super::mount::{Asked, IdFrom, Off, Placed};
use super::old_copy::{self, OldCopy, Watch};
use super::place_file::{self, BootId, Cleanup, Identity, PlaceFile, PlaceUnwritten, Recorded};
use super::{Place, Root, Storage, StoreId};

/// The target of the events here. It is fixed, so that a move of the module keeps the target that
/// `manual/server/observability.md` names.
const TARGET: &str = "state::telemetry::placing";

/// The place that settled, as the record of `telemetry.place` needs it: the held directory in
/// memory, the directory of the store, and whether this start made it. A place of the database
/// of the log and a place of the tree of the segment log both give one.
#[derive(Debug, Clone, Copy)]
pub(crate) struct At<'a> {
    pub(crate) held: Option<&'a super::mount::Held>,
    pub(crate) directory: &'a Path,
    pub(crate) made: bool,
}

impl Placed {
    /// The view of the place for [`record`].
    pub(crate) fn at(&self) -> At<'_> {
        At {
            held: self.file.held(),
            directory: self.file.directory(),
            made: self.made,
        }
    }
}

/// What the start read of the file, for the write after the open.
#[derive(Debug)]
pub(crate) struct Keeping {
    state_root: PathBuf,
    runtime_root: PathBuf,
    storage: Storage,
    id: StoreId,
    /// What the file holds now, or `None` where it is missing, or not bound to this state root, and
    /// could not be written. Never a record of another state root.
    found: Option<Recorded>,
}

/// The place asked, with the id that the file gives, and what the start keeps for its write.
#[derive(Debug)]
pub(crate) struct Prepared {
    pub(crate) asked: Asked,
    pub(crate) keeping: Option<Keeping>,
    pub(crate) old_copy: Option<OldCopy>,
    /// The pending record that the file holds, of the other root than the one asked, for a look
    /// before the open: so a start whose store does not open still reports the old copy.
    pub(crate) watch: Option<Watch>,
}

/// Read `telemetry.place` where `asked` keeps one, and give the id that the store in memory takes,
/// or why telemetry is off.
///
/// - A `.new` that a crash left is removed first.
/// - A missing file is the state root, at an upgrade. A new id is drawn and written at once, before
///   any directory is made, so the id of a directory in memory is on the disk first. Where that
///   write fails, the disk runs, and memory is off: a directory made with an id that nothing
///   records is left behind at each start.
/// - A file that does not read deletes nothing and is not written over. The disk runs in the state
///   root, and memory is off, since it has no id.
/// - A file that is not bound to this state root, by the identity of the state root
///   ([`Recorded::is_bound_to`]), is read as a missing file: it was written for another state root,
///   such as the original of a copy, or by a development build before the binding. Nothing of the
///   runtime root that it names is kept, neither its id, nor its store, nor the pending record of
///   a copy there, so this state root never takes or reports the store in memory of another, and
///   nothing of that store is touched. Only the new record of the state root goes on. Where its
///   write fails, memory is off, and so is the disk where the file named the runtime root, before
///   the rename and after a rename whose sync failed, since the durable file can still name it.
/// - A state root whose device and inode do not read writes nothing: the disk runs in the state
///   root with the old copy not known, and memory is off.
pub(crate) fn prepare(asked: &Asked) -> Result<Prepared, Off> {
    if asked.id != IdFrom::PlaceFile {
        return Ok(Prepared {
            asked: asked.clone(),
            keeping: None,
            old_copy: None,
            watch: None,
        });
    }
    let state_root = &asked.state_root;
    match place_file::remove_leftover(state_root) {
        Ok(true) => {
            tracing::info!(target: TARGET, "removed telemetry.place.new, which a stop left half written")
        }
        Ok(false) => {}
        Err(error) => {
            tracing::warn!(target: TARGET, %error, "telemetry.place.new, which a stop left, could not be removed")
        }
    }
    let (id, found) = match place_file::read(state_root) {
        PlaceFile::Read(recorded) => {
            // A write before this start may have taken its rename and not the sync of the state
            // root, and this start may write nothing, so the state root is synced here once. A sync
            // that fails leaves the file not durable, and a loss of power could bring back the one
            // before it, so the log is off at this start.
            if let Err(error) = sync_root(state_root) {
                return Err(Off::PlaceUnrecorded {
                    problem: format!(
                        "the state root could not be synced after telemetry.place was read: {error}"
                    ),
                });
            }
            let now = match identity_of(state_root) {
                Ok(now) => now,
                Err(unwritten) => return identity_unread(asked, &unwritten.problem),
            };
            match recorded.is_bound_to(now) {
                true => (recorded.place.id(), Some(recorded)),
                false => {
                    say_foreign(&recorded, asked);
                    anew(asked, Some(recorded.place.root()))?
                }
            }
        }
        PlaceFile::Missing => anew(asked, None)?,
        PlaceFile::Unread(unread) => {
            let problem = unread.to_string();
            tracing::warn!(target: TARGET,
                reason = %problem,
                directories = %directories_of_this_user(&asked.runtime_root),
                "telemetry.place does not read, so where an older copy of the query log is cannot \
                 be known, and nothing is deleted. The directories are those of this user in the \
                 runtime root"
            );
            return not_known(asked, problem);
        }
    };
    // A pending record of the root that is asked is dropped by the record after the open, since
    // that place holds the store: no look reports it.
    let watch = found
        .filter(|recorded| {
            recorded
                .cleanup
                .is_some_and(|cleanup| cleanup.place.root() != Root::of(asked.storage))
        })
        .map(|recorded| Watch {
            state_root: state_root.clone(),
            runtime_root: asked.runtime_root.clone(),
            recorded,
            running: None,
        });
    Ok(Prepared {
        asked: Asked {
            id: IdFrom::Given(id),
            ..asked.clone()
        },
        keeping: Some(Keeping {
            state_root: state_root.clone(),
            runtime_root: asked.runtime_root.clone(),
            storage: asked.storage,
            id,
            found,
        }),
        old_copy: None,
        watch,
    })
}

/// A start whose place is not known: the disk runs in the state root, with the old copy not known,
/// and memory is off, since it has no id.
fn not_known(asked: &Asked, problem: String) -> Result<Prepared, Off> {
    match asked.storage {
        Storage::Disk => Ok(Prepared {
            asked: Asked {
                id: IdFrom::None,
                ..asked.clone()
            },
            keeping: None,
            old_copy: Some(OldCopy::Unknown { problem }),
            watch: None,
        }),
        Storage::Memory => Err(Off::PlaceUnread { problem }),
    }
}

/// A start whose state root gives no identity, so it cannot tell whether `telemetry.place` is its
/// own. Nothing is written. The disk runs in the state root, with the old copy
/// not known, and memory is off, as where the place is not recorded: the next start tries again.
/// The reason names the failure, and never asks a person to delete the file, which is not damaged.
fn identity_unread(asked: &Asked, failure: &str) -> Result<Prepared, Off> {
    let problem = format!(
        "the device and the inode of the state root, which bind telemetry.place to it, could not \
         be read: {failure}"
    );
    tracing::warn!(target: TARGET,
        reason = %problem,
        "this start cannot tell whether telemetry.place is the record of this state root, so it \
         writes nothing. The query log on the disk runs in the state root, and one in memory is off"
    );
    match asked.storage {
        Storage::Disk => not_known(asked, problem),
        Storage::Memory => Err(Off::PlaceUnrecorded { problem }),
    }
}

/// The line of a file that is not bound to this state root. A warning names the directory of the
/// store in memory that it leaves, where that is a directory in the runtime root of this start, in
/// a boot that can be the one of the record: its owner is not known, so a person checks it before a
/// deletion. Otherwise an info line.
fn say_foreign(recorded: &Recorded, asked: &Asked) {
    let boot = boot_at(&asked.state_root);
    let left = [
        Some((recorded.place, recorded.boot)),
        recorded
            .cleanup
            .map(|cleanup| (cleanup.place, cleanup.boot)),
    ]
    .into_iter()
    .flatten()
    .filter(|(place, at)| {
        place.root() == Root::Runtime && !(at.is_some() && boot.is_some() && *at != boot)
    })
    .map(|(place, _)| place.directory(&asked.state_root, &asked.runtime_root))
    .find(|directory| std::fs::symlink_metadata(directory).is_ok_and(|metadata| metadata.is_dir()));
    match left {
        Some(directory) => tracing::warn!(target: TARGET,
            directory = %directory.display(),
            "telemetry.place was written for another state root, or by a development build, so \
             this start leaves the query log in memory that it names as it is, and gives this \
             state root its own with a new id. The directory can be the store of another server, \
             such as the one whose state root this one was copied from: check that no server uses \
             it before you delete it"
        ),
        None => tracing::info!(target: TARGET,
            "telemetry.place was written for another state root, so this state root takes a new id. \
             Nothing is deleted"
        ),
    }
}

/// A new id for a start with no file, or with one that is not bound to this state root, written at
/// once in a record of the state root, before any directory is made, so the id of a directory in
/// memory is on the disk first. `found` is the root that the file named, `None` where it is missing.
/// Where the write fails, memory is off, and the disk runs only where the file as it stays names
/// the state root or is missing.
fn anew(asked: &Asked, found: Option<Root>) -> Result<(StoreId, Option<Recorded>), Off> {
    let state_root = &asked.state_root;
    let id = StoreId::random();
    let written = identity_of(state_root).and_then(|identity| {
        let recorded = Recorded {
            place: Place::new(Root::State, id),
            identity,
            boot: boot_at(state_root),
            runtime_root: None,
            state_root: None,
            cleanup: None,
        };
        place_file::write(state_root, &recorded).map(|()| recorded)
    });
    match written {
        Ok(recorded) => Ok((id, Some(recorded))),
        Err(unwritten) => {
            warn_unwritten(&unwritten);
            // On the disk a missing file, or one that names the state root, names the store that
            // runs, so the disk runs whatever the write left, and keeps no record that it did not
            // write. A file that still names the runtime root of another state root, or could come
            // back with a loss of power, does not, so the log is off as in memory and no command
            // reads the store of the state root as the log. In memory the id of the directory must
            // be durable first: a rename whose sync failed can go with a loss of power, and a start
            // after it would make a new id.
            let disk_runs = asked.storage == Storage::Disk && found != Some(Root::Runtime);
            match (unwritten.renamed, disk_runs) {
                (true, true) => Ok((
                    id,
                    place_file::read(state_root)
                        .into_read()
                        .filter(|recorded| recorded.place.id() == id),
                )),
                (false, true) => Ok((id, None)),
                (true, false) => Err(Off::PlaceUnrecorded {
                    problem: unwritten.problem,
                }),
                (false, false) => Err(Off::PlaceUnwritten {
                    problem: unwritten.problem,
                }),
            }
        }
    }
}

/// Write the place where the store opened, once it opened and its directory passed its last
/// check, and before the log is ready (step 5 of a change of the place). Gives the pending
/// record of the old copy that a change leaves, for the look of step 6, whether or not the write
/// took: a write that failed leaves the old record, and the old copy is still there.
///
/// - The same place and identity write nothing, so a restart costs no sync.
/// - In memory, a directory that this start made where the file named the runtime root went with
///   a reboot: there is nothing to delete, and the line says so.
/// - A change records the old place and its identity as the cleanup, and deletes nothing. A cleanup
///   that names the store that runs now is dropped: that place holds the store.
/// - In memory, under a runtime root that replaced the one of the file in this boot, the store
///   under the old root is the cleanup, and the record takes the new root. The record
///   keeps one old copy: one that it cannot keep is said once.
/// - A write that fails where the file as found does not name the store that runs, by its root, and
///   in memory by its id, the identity of its directory and its boot, keeps the log off at this
///   start: [`Record::off`]. The next start reads the file again and takes the same steps, with
///   the same id, so no row is lost, and the commands that read the file never read an old copy as
///   the store. A write whose rename took and whose sync failed leaves
///   the new record in the file, with its pending record, so its look still reports the old copy
///   while the log is off.
/// - A write that changes no more than the file as found names, such as the pending record alone,
///   and fails, is a warning, and the store runs: the file still names it. A
///   file of version 1 or 2 that names the runtime root never comes here: it is not bound to the
///   state root, so the start read it as a missing file.
/// - A place in the runtime root records the identity of the state root that the file as found was
///   bound to, which is the state root of this start.
pub(crate) fn record(keeping: &Keeping, placed: At<'_>) -> Record {
    let root = Root::of(keeping.storage);
    let identity = match placed.held {
        Some(held) => held.identity(),
        None => match identity_of(&keeping.state_root) {
            Ok(identity) => identity,
            Err(unwritten) => {
                return Record {
                    watch: None,
                    off: Some(Off::PlaceUnrecorded {
                        problem: unwritten.problem,
                    }),
                };
            }
        },
    };
    let found = keeping.found.as_ref();
    let boot = boot_at(&keeping.state_root);
    let runs = Runs {
        root,
        id: keeping.id,
        memory: placed.held.map(|held| HeldAt {
            directory: held.identity(),
            runtime_root: held.runtime_root(),
        }),
        boot,
    };
    let pending = pending_record(found, &runs);
    let cleanup = pending.cleanup;
    // The runtime root as the checks held it, so a later change carries it into the cleanup, and
    // the look tells it from another directory at its path.
    let runtime_root = placed.held.map(super::mount::Held::runtime_root);
    let recorded = Recorded {
        place: Place::new(root, keeping.id),
        identity,
        boot,
        runtime_root,
        state_root: match root {
            Root::Runtime => found.and_then(Recorded::state_root_identity),
            Root::State => None,
        },
        cleanup,
    };
    let watch = |recorded: Recorded| {
        cleanup.map(|_| Watch {
            state_root: keeping.state_root.clone(),
            runtime_root: keeping.runtime_root.clone(),
            recorded,
            running: Some(placed.directory.to_path_buf()),
        })
    };
    let written = match found == Some(&recorded) {
        true => Ok(()),
        false => place_file::write(&keeping.state_root, &recorded),
    };
    // The lines of the old copies come once the file holds the new record, where its rename took:
    // before that the file is as it was found, and the next start takes the same steps and says
    // them.
    say_pending(
        keeping,
        placed,
        found,
        &pending,
        written
            .as_ref()
            .map_or_else(|unwritten| unwritten.renamed, |()| true),
    );
    if let Err(unwritten) = written {
        if !names_the_store(found, &recorded) {
            return Record {
                // The file holds the new record where its rename took, so its pending record is the
                // old copy that this start reports. Where it did not, the file is as it was found.
                watch: match unwritten.renamed {
                    true => watch(recorded),
                    false => None,
                },
                off: Some(Off::PlaceUnrecorded {
                    problem: unwritten.problem,
                }),
            };
        }
        warn_unwritten(&unwritten);
    }
    Record {
        watch: watch(recorded),
        off: None,
    }
}

/// What a record of the place after the open gives the start: the look of the old copy to run, and
/// why the log is off, where the file does not durably name the store.
#[derive(Debug)]
pub(crate) struct Record {
    pub(crate) watch: Option<Watch>,
    pub(crate) off: Option<Off>,
}

/// The store that a record of the place is for: its root, in memory the identities of its
/// directory and of the runtime root as the checks held them, and the boot of now. A restore into
/// the state root holds no directory in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Runs {
    pub root: Root,
    /// The id of the store that runs.
    pub id: StoreId,
    pub memory: Option<HeldAt>,
    pub boot: Option<BootId>,
}

/// The identities of the directory of a store in memory and of its runtime root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldAt {
    pub(crate) directory: Identity,
    pub(crate) runtime_root: Identity,
}

/// What a record of the place keeps of the old copies that the file as found names.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pending {
    /// The pending record that the new record keeps.
    pub cleanup: Option<Cleanup>,
    /// An old copy that the record cannot keep, since it keeps one only: its record ends here,
    /// and the server says so, since it reports that copy no more.
    pub unkept: Option<Cleanup>,
    /// The runtime root of the store in memory is not the one that held it in this boot, and the
    /// directory of the store that runs is not the one that the file names.
    pub(crate) replaced: bool,
}

impl Runs {
    /// Whether `cleanup` names the store that runs: the state root for a store in the state root,
    /// and in memory the directory that the checks held, or the path of that directory, where the
    /// cleanup has its id and the runtime root that holds it. The copy at that path is then gone,
    /// since the store that runs stands there, and no look could report it: its first look would
    /// end the record as an overlap.
    fn holds(&self, cleanup: &Cleanup) -> bool {
        match (cleanup.place.root(), self.root, self.memory) {
            (Root::State, Root::State, _) => true,
            (Root::Runtime, Root::Runtime, Some(held)) => {
                cleanup.identity == held.directory
                    || (cleanup.place.id() == self.id
                        && cleanup.runtime_root == Some(held.runtime_root))
            }
            _ => false,
        }
    }

    /// Whether `cleanup` is a copy in memory of another boot, which went with the reboot.
    fn rebooted(&self, cleanup: &Cleanup) -> bool {
        cleanup.place.root() == Root::Runtime
            && cleanup.boot.is_some()
            && self.boot.is_some()
            && cleanup.boot != self.boot
    }

    /// Whether `found`, a place in memory, was held by another runtime root than the one that holds
    /// the store now, in this boot, and named another directory than the one that runs.
    /// Where a boot is not known on either side, the root is not compared, as the look does not
    /// compare it: no reboot could then end the record.
    fn replaced(&self, found: &Recorded) -> bool {
        let Some(held) = self.memory else {
            return false;
        };
        self.root == Root::Runtime
            && found.place.root() == Root::Runtime
            && found.boot.is_some()
            && found.boot == self.boot
            && found
                .runtime_root
                .is_some_and(|old| old != held.runtime_root)
            && found.identity != held.directory
    }
}

/// The pending record that a record of the place for `runs` keeps, from the file as it was found.
/// One rule for a start and for a restore. The record keeps one old copy only.
///
/// - Where the root changes: the place of before, with the identity, the boot and the runtime root
///   that the file held for it. The runtime root is the one that held the store while it ran, never
///   the one of this start. A pending record of before that is still an old copy, not
///   the store that runs and not gone with a reboot, is unkept.
/// - Where a store in memory runs under a runtime root that replaced the one of the file, in this
///   boot, in another directory: the place of before, so the store under the old root stays
///   reported. Where the file keeps an old copy already, that one stays, and the place of
///   before is unkept.
/// - Otherwise the pending record of before, unless it names the store that runs.
pub fn pending_record(found: Option<&Recorded>, runs: &Runs) -> Pending {
    let Some(found) = found else {
        return Pending::default();
    };
    let before = Cleanup {
        place: found.place,
        identity: found.identity,
        boot: found.boot,
        runtime_root: found.runtime_root,
    };
    let still = found
        .cleanup
        .filter(|cleanup| !runs.holds(cleanup) && !runs.rebooted(cleanup));
    if found.place.root() != runs.root {
        return Pending {
            cleanup: Some(before),
            unkept: still,
            replaced: false,
        };
    }
    if runs.replaced(found) {
        return match still {
            Some(older) => Pending {
                cleanup: Some(older),
                unkept: Some(before),
                replaced: true,
            },
            None => Pending {
                cleanup: Some(before),
                unkept: None,
                replaced: true,
            },
        };
    }
    Pending {
        cleanup: found.cleanup.filter(|cleanup| !runs.holds(cleanup)),
        unkept: None,
        replaced: false,
    }
}

/// What a look at the pending record of `recorded` finds, for a report that the writer does not
/// keep: the plan of a restore, or an old copy that a record cannot keep. `running` is the
/// directory of the store that runs, where one does. It reads, and writes nothing.
pub fn old_copy_of(
    state_root: &Path,
    runtime_root: &Path,
    recorded: Recorded,
    running: Option<PathBuf>,
) -> Option<OldCopy> {
    let looked = Watch {
        state_root: state_root.to_path_buf(),
        runtime_root: runtime_root.to_path_buf(),
        recorded,
        running,
    }
    .look();
    old_copy::kept(&looked)
}

/// The lines of a record of the place about the store of before: a reboot, a directory gone in this
/// boot, a runtime root replaced in this boot, and an old copy that the record cannot
/// keep, where a look still finds it or cannot read it. The last two come only
/// where the file `held` the new record, and the line of a replaced root only where the record
/// keeps the store under the old root.
fn say_pending(
    keeping: &Keeping,
    placed: At<'_>,
    found: Option<&Recorded>,
    pending: &Pending,
    held: bool,
) {
    let root = Root::of(keeping.storage);
    // A reboot shows by the directory that this start made where the file named the runtime root,
    // and by the boot that the file recorded, never by the identity alone: a new tmpfs can give a
    // new directory the device and the inode of the old one.
    if pending.replaced {
        if held && pending.unkept.is_none() {
            tracing::warn!(target: TARGET,
                directory_name = %keeping.id.directory_name(),
                starts_empty = placed.made,
                "{REPLACED}"
            );
        }
    } else if root == Root::Runtime
        && placed.made
        && let Some(found) = found.filter(|found| found.place.root() == Root::Runtime)
    {
        match found.boot.is_some() && found.boot == boot_at(&keeping.state_root) {
            false => tracing::info!(target: TARGET,
                directory = %placed.directory.display(),
                "the query log in memory went with a reboot, so it starts empty. Nothing is deleted"
            ),
            true => tracing::warn!(target: TARGET,
                directory = %placed.directory.display(),
                "the directory of the query log in memory was gone in this boot, so it starts \
                 empty. Nothing is deleted"
            ),
        }
    }
    let (Some(unkept), Some(found), true) = (pending.unkept, found, held) else {
        return;
    };
    let looked = old_copy_of(
        &keeping.state_root,
        &keeping.runtime_root,
        Recorded {
            cleanup: Some(unkept),
            ..*found
        },
        Some(placed.directory.to_path_buf()),
    );
    if looked.is_some() {
        tracing::warn!(target: TARGET,
            directory_name = %unkept.place.id().directory_name(),
            root = %unkept.place.root().word(),
            "{UNKEPT}"
        );
    }
}

/// The warning of a start in memory under a runtime root that replaced the one of its store in
/// this boot, where the record keeps the store under the old root.
const REPLACED: &str = "the runtime root is another directory than the one that held \
     the query log in memory in this boot, so the store that it held can still be under the old \
     runtime root, or went with it. The server reports it as an old copy that it cannot read until \
     a reboot, and never deletes it";

/// The warning of an old copy whose record ends since the record keeps one old copy only.
const UNKEPT: &str = "the record of the query log keeps one old copy only, so the \
     server no longer reports this other copy of the query log, which can still be at its old \
     place, such as an old runtime root. Check for its directory there by hand";

/// Whether the file as the start found it, `found`, durably names the store of `recorded`. On the
/// disk the root alone counts: a command finds the store by the state root that it is given, and the
/// identity and the boot of the state root prove nothing. In memory
/// the place, the identity of the directory and the boot count, since a command finds the store by
/// them. The runtime root does not count: a command finds the store by its path, and the
/// root only serves the look at an old copy. A missing file names the state root.
fn names_the_store(found: Option<&Recorded>, recorded: &Recorded) -> bool {
    match (found, recorded.place.root()) {
        (None, root) => root == Root::State,
        (Some(found), Root::State) => found.place.root() == Root::State,
        (Some(found), Root::Runtime) => {
            found.place == recorded.place
                && found.identity == recorded.identity
                && found.boot == recorded.boot
        }
    }
}

/// Sync the directory `state_root`, so a rename in it is durable.
fn sync_root(state_root: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if sync_fails_for_tests::get(state_root) {
        return Err(std::io::Error::other("a test made the sync fail"));
    }
    std::fs::File::open(state_root).and_then(|root| root.sync_all())
}

/// The state roots whose sync after the read of `telemetry.place` fails, for a test.
#[cfg(test)]
pub(crate) mod sync_fails_for_tests {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static FAILING: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    /// Make the sync after the read fail under `state_root`, or work again.
    pub(crate) fn set(state_root: &Path, fails: bool) {
        let mut failing = FAILING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        failing.retain(|root| root != state_root);
        if fails {
            failing.push(state_root.to_path_buf());
        }
    }

    pub(super) fn get(state_root: &Path) -> bool {
        FAILING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|root| root == state_root)
    }
}

/// The device and the inode of `directory`, links followed, as a root is, or the one that a test
/// gives it.
fn identity_of(directory: &Path) -> Result<Identity, PlaceUnwritten> {
    #[cfg(test)]
    if let Some(given) = identity_for_tests::get(directory) {
        return given.ok_or_else(|| PlaceUnwritten {
            renamed: false,
            problem: format!("reading {}: a test fails this read", directory.display()),
        });
    }
    std::fs::metadata(directory)
        .map(|metadata| (metadata.dev(), metadata.ino()))
        .map_err(|error| PlaceUnwritten {
            renamed: false,
            problem: format!("reading {}: {error}", directory.display()),
        })
}

fn warn_unwritten(unwritten: &PlaceUnwritten) {
    tracing::warn!(target: TARGET,
        error = %unwritten.problem,
        renamed = unwritten.renamed,
        "telemetry.place could not be written, so the next start writes or syncs it again"
    );
}

/// The names of the directories `telemetry-<id>` in `runtime_root` that this user owns, for a
/// person who resets a damaged file. A listing alone: it opens and deletes nothing.
fn directories_of_this_user(runtime_root: &Path) -> String {
    let euid = rustix::process::geteuid().as_raw();
    let Ok(entries) = std::fs::read_dir(runtime_root) else {
        return String::from("none could be listed");
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            name.strip_prefix("telemetry-")?.parse::<StoreId>().ok()?;
            let metadata = entry.path().symlink_metadata().ok()?;
            (metadata.is_dir() && metadata.uid() == euid).then_some(name)
        })
        .collect();
    names.sort();
    match names.is_empty() {
        true => String::from("none"),
        false => names.join(", "),
    }
}

impl PlaceFile {
    /// The record of a file that reads.
    fn into_read(self) -> Option<Recorded> {
        match self {
            Self::Read(recorded) => Some(recorded),
            Self::Missing | Self::Unread(_) => None,
        }
    }
}

/// The reads of an old place that a test fails, for the tests of a restore.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[cfg_attr(
    any(not(test), not(debug_assertions)),
    allow(unused_imports, reason = "only the tests of a debug build call it")
)]
pub use super::old_copy::{Read, hook as read_hook};

/// The identity that a test gives a state root in place of the file system's, for the whole
/// process, as the system can give the identity of a removed directory to a later one.
#[cfg(test)]
pub(crate) mod identity_for_tests {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use super::Identity;

    /// The identity of each path, or `None` where its read fails.
    static GIVEN: Mutex<Vec<(PathBuf, Option<Identity>)>> = Mutex::new(Vec::new());

    /// Give `directory` the identity `identity`, or a read that fails where it is `None`.
    pub(crate) fn set(directory: &Path, identity: Option<Identity>) {
        let mut given = GIVEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        given.retain(|(at, _)| at != directory);
        given.push((directory.to_path_buf(), identity));
    }

    pub(super) fn get(directory: &Path) -> Option<Option<Identity>> {
        GIVEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|(at, _)| at == directory)
            .map(|(_, identity)| *identity)
    }
}

/// The boot that a start of the store under `state_root` records: the kernel's, or the one that a
/// test gives that state root.
pub fn boot_at(state_root: &Path) -> Option<BootId> {
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    if let Some(given) = boot_for_tests::get(state_root) {
        return given;
    }
    let _ = state_root;
    BootId::current()
}

/// The boot that a test gives in place of the kernel's, for the whole process. Only a test that
/// stands for a reboot sets it.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[cfg_attr(not(test), allow(dead_code, reason = "only the tests call it"))]
pub mod boot_for_tests {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use super::super::place_file::BootId;

    static GIVEN: Mutex<Vec<(PathBuf, Option<BootId>)>> = Mutex::new(Vec::new());

    /// Give the starts under `state_root` the boot `boot`, as after a reboot.
    pub fn set(state_root: &Path, boot: Option<BootId>) {
        let mut given = GIVEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        given.retain(|(root, _)| root != state_root);
        given.push((state_root.to_path_buf(), boot));
    }

    pub(super) fn get(state_root: &Path) -> Option<Option<BootId>> {
        GIVEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|(root, _)| root == state_root)
            .map(|(_, boot)| *boot)
    }
}

/// A build without debug assertions holds no module above. A twin of its name makes such a build fail
/// to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
mod boot_for_tests {}
