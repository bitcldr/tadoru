//! The old copy of the telemetry store after a change of place (task 17 of
//! `11-console-parity/04-logs-and-stats.md`, "A change of the place", ADR-363).
//!
//! The server never deletes, renames or writes a file at the old place (decision 702 of the
//! maintainer). It looks there, through `lstat`, `openat` with no link followed and `fstat`, and
//! says what stays: the absolute directory, the names of the files and their room. It gives no
//! command (decision 707): a person checks the directory and deletes the files by hand. The
//! pending record of `telemetry.place` (its cleanup) ends once the copy is gone.
//!
//! - An old copy in the state root is judged by the state root of this start. Its boot proves
//!   nothing about a disk directory, and its device number can change at a reboot (decision 701).
//! - An old copy in the runtime root is judged by the identity and the boot that the record keeps.
//!   It was on a tmpfs that the start checked before it ran there, so a reboot took it. In the same
//!   boot, a runtime root that is another directory than the one that held the copy keeps the
//!   record, so a root renamed aside or swapped on the same mount is not taken for the old one
//!   (task 17d, review PC-Y-002). A record of version 1 holds no such root, and keeps the rule of
//!   before: the device alone. A start in memory under a runtime root that replaced the one of its
//!   store keeps that store as its old copy, with the same id as the store that runs (task 17e), so
//!   a report names a directory in the runtime root only where the look proved it the one of the
//!   record, apart from the store that runs (review RE-P-001).
//! - The look never reports an old place that is, holds, or sits inside the state root or the
//!   directory of the store that runs (reviews PC-X-001 and PC-A-005).
//! - Only a name that is not found is absent. Any other refusal of the system is a place that does
//!   not read, and the record stays (reviews PC-X-004 and PC-A-007).

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Mode, OFlags};

use super::place_file::{self, BootId, Cleanup, Identity, PlaceFile, Recorded};
use super::{Place, Root};

/// The target of the events here. It is fixed, so that a move of the module keeps the target that
/// `manual/observability.md` names.
const TARGET: &str = "state::telemetry::old_copy";

/// The names of a store in the state root, which a look there counts with the leftovers of a
/// rewrite of it ([`is_store_name`]).
const STORE_FILES: [&str; 4] = [
    super::FILE,
    "telemetry.sqlite-wal",
    "telemetry.sqlite-shm",
    "telemetry.sqlite-journal",
];

/// Whether `name` in the state root belongs to the telemetry store: one of [`STORE_FILES`], the
/// copy of a rewrite, its side files, or a file that a rewrite held aside. The start sweeps those
/// only at the effective place (review PC-X-008), so at an old place they are part of the copy.
pub(crate) fn is_store_name(name: &str) -> bool {
    let rewrite = format!("{}{}", super::FILE, crate::open::COPY_SUFFIX);
    STORE_FILES.contains(&name)
        || name == rewrite
        || name
            .strip_prefix(&rewrite)
            .is_some_and(|rest| rest.starts_with('-'))
}

/// Why a copy of the store may be at another place than the one that runs. The health of task 19
/// gives it as `old_copy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OldCopy {
    /// `telemetry.place` does not read, so where an older copy is cannot be known. Nothing is
    /// written.
    Unknown { problem: String },
    /// A change of place left the copy at its old place, which the server does not use and never
    /// deletes.
    Left(Left),
    /// The old place does not read, so the server cannot tell whether its copy is there. The
    /// pending record stays.
    Unread {
        place: Place,
        /// The old directory, or `None` where the runtime root is not the one that held the copy:
        /// the path under it is then known not to be the copy, and could even sit inside the state
        /// root, so no report names it for a person to delete (task 17d, review PI-A-102). In the
        /// runtime root it is named only where the look read the directory of the record there,
        /// apart from the store that runs and the state root, since the store that runs can have
        /// the same id (task 17e, review RE-P-001).
        directory: Option<PathBuf>,
        problem: String,
    },
}

/// What stays at the old place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Left {
    pub place: Place,
    /// The directory, as an absolute path that follows no link (`std::path::absolute`).
    pub directory: PathBuf,
    /// Each name there: in the state root the names of the store, in the runtime root every entry.
    pub files: Vec<LeftFile>,
    /// The room that the regular files take, in octets.
    pub bytes: u64,
    /// A boot is not known, so the server cannot show that this is the copy that it left.
    pub boot_unknown: bool,
}

/// One name at the old place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftFile {
    pub name: String,
    /// The room of a regular file, or `None` for anything else at the name.
    pub bytes: Option<u64>,
}

/// What a look found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Looked {
    /// Nothing of the copy is there, for this reason. The record ends.
    Gone(Gone),
    /// The old place is, holds, or sits inside the state root or the directory of the store that
    /// runs, so the look reports nothing there. The record ends.
    Overlaps,
    Left(Left),
    /// The old place does not read. The record stays. A directory only where the look proved it
    /// the one of the copy ([`OldCopy::Unread`]).
    Unread {
        place: Place,
        directory: Option<PathBuf>,
        problem: String,
    },
}

/// Why there is no old copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gone {
    /// No name of the store is there, or the directory is missing or empty.
    Missing,
    /// Something that is no directory has the name of the old directory.
    NotDirectory,
    /// Another directory has the name: the old one went with its files.
    OtherIdentity,
    /// The copy was in memory in another boot.
    Rebooted,
}

impl std::fmt::Display for Gone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Missing => "its files are gone",
            Self::NotDirectory => "something that is no directory has its name",
            Self::OtherIdentity => "another directory has its name, so the old one went",
            Self::Rebooted => "it was in memory, and the machine started again since",
        })
    }
}

/// What a look at the runtime root found of the root itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuntimeRoot {
    Missing,
    /// It is there, with this device and inode.
    On(Identity),
}

/// What a look at the runtime root found at the name of the old directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AtName {
    Missing,
    NotDirectory,
    Directory {
        identity: Identity,
        empty: bool,
        /// It is, holds, or sits inside the state root or the directory of the store that runs.
        overlaps: bool,
    },
}

/// The facts that [`judge`] decides from, read first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Facts {
    /// An old copy in the state root.
    State {
        /// Whether a name of the store is there.
        any: bool,
        /// The state root is, holds, or sits inside the directory of the store that runs.
        overlaps: bool,
    },
    Runtime {
        root: RuntimeRoot,
        at_name: AtName,
        recorded: Identity,
        /// The runtime root that held the copy, where the record keeps it (version 2).
        recorded_root: Option<Identity>,
        recorded_boot: Option<BootId>,
        boot: Option<BootId>,
    },
}

/// What the facts say, with no call to the file system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Gone(Gone),
    Overlaps,
    /// The copy is there. `boot_unknown` where a boot is not known on either side.
    Left {
        boot_unknown: bool,
    },
    /// The runtime root is missing, or is not the one that held the copy, in the same boot: the
    /// copy can still be at the old path, which the server no longer finds (review PC-A-008).
    RootMoved(Moved),
}

/// How the runtime root is not the one that held the copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Moved {
    Missing,
    /// It is on another device than the directory of the copy, in the same boot.
    OtherMount,
    /// It is another directory on the same device (task 17d).
    OtherDirectory,
}

impl Moved {
    fn problem(self) -> &'static str {
        match self {
            Self::Missing => {
                "the runtime root is missing, so the copy can still be at its old path"
            }
            Self::OtherMount => {
                "the runtime root is another mount than the one that held the copy, so the copy \
                 can still be at its old path"
            }
            Self::OtherDirectory => {
                "the runtime root is another directory than the one that held the copy, so the \
                 copy can still be at its old path"
            }
        }
    }
}

pub(crate) fn judge(facts: &Facts) -> Verdict {
    match facts {
        Facts::State { overlaps: true, .. } => Verdict::Overlaps,
        Facts::State { any: true, .. } => Verdict::Left {
            boot_unknown: false,
        },
        Facts::State { any: false, .. } => Verdict::Gone(Gone::Missing),
        Facts::Runtime {
            root,
            at_name,
            recorded,
            recorded_root,
            recorded_boot,
            boot,
        } => {
            let boots_known = recorded_boot.is_some() && boot.is_some();
            // A reboot empties every tmpfs, the runtime root too, whatever is at the name now.
            if boots_known && recorded_boot != boot {
                return Verdict::Gone(Gone::Rebooted);
            }
            let RuntimeRoot::On(root) = root else {
                return Verdict::RootMoved(Moved::Missing);
            };
            // The runtime root is the tmpfs that held the directory, so in the same boot its
            // device is the one that the record keeps.
            if boots_known && root.0 != recorded.0 {
                return Verdict::RootMoved(Moved::OtherMount);
            }
            // The directory that the record keeps is judged where it is found, whatever root
            // holds it now: it can be moved there by hand.
            if let AtName::Directory {
                identity,
                empty,
                overlaps,
            } = at_name
                && identity == recorded
            {
                return match (overlaps, empty) {
                    (true, _) => Verdict::Overlaps,
                    (false, true) => Verdict::Gone(Gone::Missing),
                    (false, false) => Verdict::Left {
                        boot_unknown: !boots_known,
                    },
                };
            }
            // Anything else at the name says nothing of a copy under another root, so a root that
            // is another directory than the one that held the copy keeps the record, before an
            // overlap of what is at the name ends it (task 17d, review PI-P-001). Where a boot is
            // not known, the root is not compared, as the device is not: no reboot could end the
            // record then.
            if boots_known && recorded_root.is_some_and(|held| held != *root) {
                return Verdict::RootMoved(Moved::OtherDirectory);
            }
            match at_name {
                AtName::Missing => Verdict::Gone(Gone::Missing),
                AtName::NotDirectory => Verdict::Gone(Gone::NotDirectory),
                AtName::Directory { overlaps: true, .. } => Verdict::Overlaps,
                AtName::Directory { .. } => Verdict::Gone(Gone::OtherIdentity),
            }
        }
    }
}

/// The pending record of a start, and what a look needs beside it.
#[derive(Debug, Clone)]
pub(crate) struct Watch {
    pub(crate) state_root: PathBuf,
    pub(crate) runtime_root: PathBuf,
    /// The record of the place that runs, with the cleanup of the old one.
    pub(crate) recorded: Recorded,
    /// The directory of the store that runs, once it opened.
    pub(crate) running: Option<PathBuf>,
}

impl Watch {
    fn cleanup(&self) -> Option<Cleanup> {
        self.recorded.cleanup
    }

    /// Look at the old place. It reads, and writes nothing.
    pub(crate) fn look(&self) -> Looked {
        let Some(cleanup) = self.cleanup() else {
            return Looked::Gone(Gone::Missing);
        };
        let given = cleanup
            .place
            .directory(&self.state_root, &self.runtime_root);
        // Absolute, with no link followed, so the path names the same directory from anywhere
        // (reviews PC-X-002 and PC-A-006).
        let directory = std::path::absolute(&given).unwrap_or(given);
        let read = match cleanup.place.root() {
            Root::State => self.state_facts(&directory).map_err(|problem| Unreadable {
                problem,
                named: true,
            }),
            Root::Runtime => self.runtime_facts(&cleanup),
        };
        let (facts, files) = match read {
            Ok(read) => read,
            Err(Unreadable { problem, named }) => {
                return Looked::Unread {
                    place: cleanup.place,
                    directory: named.then_some(directory),
                    problem,
                };
            }
        };
        match judge(&facts) {
            Verdict::Gone(gone) => Looked::Gone(gone),
            Verdict::Overlaps => Looked::Overlaps,
            // The path under the runtime root of now is not where the copy was, so the report
            // names none (review PI-A-102).
            Verdict::RootMoved(moved) => Looked::Unread {
                place: cleanup.place,
                directory: None,
                problem: String::from(moved.problem()),
            },
            Verdict::Left { boot_unknown } => Looked::Left(Left {
                place: cleanup.place,
                directory,
                bytes: files
                    .iter()
                    .filter_map(|found| found.bytes)
                    .fold(0, u64::saturating_add),
                files: files
                    .into_iter()
                    .map(|found| LeftFile {
                        name: found.name,
                        bytes: found.bytes,
                    })
                    .collect(),
                boot_unknown,
            }),
        }
    }

    fn state_facts(&self, directory: &Path) -> Result<(Facts, Vec<Found>), String> {
        let shown = |error: std::io::Error| format!("{}: {error}", directory.display());
        let mut files = Vec::new();
        for entry in std::fs::read_dir(directory).map_err(shown)? {
            let entry = entry.map_err(shown)?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !is_store_name(&name) {
                continue;
            }
            hook::fail_at(&directory.join(&name), Read::Entry).map_err(shown)?;
            match std::fs::symlink_metadata(directory.join(&name)) {
                Ok(metadata) => files.push(Found::of(&name, &metadata)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(shown(error)),
            }
        }
        files.sort_by(|a, b| a.name.cmp(&b.name));
        let state_root = identity_of(directory).map_err(shown)?;
        // The state root is the old place itself, so only the directory of the store that runs
        // counts here (review PC-Y-001).
        let overlaps = self.overlaps(directory, state_root, false)?;
        Ok((
            Facts::State {
                any: !files.is_empty(),
                overlaps,
            },
            files,
        ))
    }

    /// The facts of an old copy in the runtime root. A read that fails names the directory at the
    /// name only where the look proved it the directory that the record keeps, and apart from the
    /// store that runs and the state root: that store can have the same id under another runtime
    /// root, so a failure before that proof never offers its directory to a person to delete
    /// (task 17e, review RE-P-001).
    fn runtime_facts(&self, cleanup: &Cleanup) -> Result<(Facts, Vec<Found>), Unreadable> {
        let name = cleanup.place.id().directory_name();
        let unnamed = |problem: String| Unreadable {
            problem,
            named: false,
        };
        let shown = |error: rustix::io::Errno| std::io::Error::from(error).to_string();
        let boot = super::placing::boot_at(&self.state_root);
        let facts = |root, at_name| Facts::Runtime {
            root,
            at_name,
            recorded: cleanup.identity,
            recorded_root: cleanup.runtime_root,
            recorded_boot: cleanup.boot,
            boot,
        };
        // A reboot emptied every tmpfs, so a copy of another boot is judged gone before any read:
        // no failure of a read, and no identity that the system gave again, can name a directory
        // of this boot as that copy (review RE-X-101).
        if cleanup.boot.is_some() && boot.is_some() && cleanup.boot != boot {
            return Ok((facts(RuntimeRoot::Missing, AtName::Missing), Vec::new()));
        }
        let runtime = match rustix::fs::open(
            &self.runtime_root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => {
                return Ok((facts(RuntimeRoot::Missing, AtName::Missing), Vec::new()));
            }
            Err(error) => {
                return Err(unnamed(format!(
                    "{}: {}",
                    self.runtime_root.display(),
                    shown(error)
                )));
            }
        };
        let root = rustix::fs::fstat(&runtime)
            .map(|stat| RuntimeRoot::On(super::mount::identity_of(&stat)))
            .map_err(|error| {
                unnamed(format!("{}: {}", self.runtime_root.display(), shown(error)))
            })?;
        let directory = self.runtime_root.join(&name);
        hook::fail_at(&directory, Read::Open)
            .map_err(|error| unnamed(format!("{name}: {error}")))?;
        let held = match rustix::fs::openat(
            &runtime,
            name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => {
                return Ok((facts(root, AtName::Missing), Vec::new()));
            }
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                return Ok((facts(root, AtName::NotDirectory), Vec::new()));
            }
            Err(error) => return Err(unnamed(format!("{name}: {}", shown(error)))),
        };
        let stat = rustix::fs::fstat(&held)
            .map_err(|error| unnamed(format!("{name}: {}", shown(error))))?;
        let identity = super::mount::identity_of(&stat);
        let overlaps = self.overlaps(&directory, identity, true).map_err(unnamed)?;
        // Another directory at the name, or one that overlaps, is judged with no listing: what it
        // holds says nothing of the copy (review RE-P-001).
        if identity != cleanup.identity || overlaps {
            return Ok((
                facts(
                    root,
                    AtName::Directory {
                        identity,
                        empty: false,
                        overlaps,
                    },
                ),
                Vec::new(),
            ));
        }
        // The directory of the record, apart from the store that runs and the state root: a read
        // that fails now names it.
        let named = |problem: String| Unreadable {
            problem,
            named: true,
        };
        let mut files = Vec::new();
        let listing = rustix::fs::Dir::read_from(&held)
            .map_err(|error| named(format!("listing {name}: {}", shown(error))))?;
        for entry in listing {
            let entry =
                entry.map_err(|error| named(format!("listing {name}: {}", shown(error))))?;
            let entry_name = entry.file_name().to_string_lossy().into_owned();
            if entry_name == "." || entry_name == ".." {
                continue;
            }
            hook::fail_at(&directory.join(&entry_name), Read::Entry).map_err(|error| {
                named(format!(
                    "{}: {error}",
                    directory.join(&entry_name).display()
                ))
            })?;
            match rustix::fs::statat(&held, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => files.push(Found::of_stat(&entry_name, &stat)),
                Err(rustix::io::Errno::NOENT) => {}
                Err(error) => {
                    return Err(named(format!(
                        "{}: {}",
                        directory.join(&entry_name).display(),
                        shown(error)
                    )));
                }
            }
        }
        files.sort_by(|a, b| a.name.cmp(&b.name));
        Ok((
            facts(
                root,
                AtName::Directory {
                    identity,
                    empty: files.is_empty(),
                    overlaps: false,
                },
            ),
            files,
        ))
    }

    /// Whether the old directory `old`, of `identity`, is, holds, or sits inside the directory of
    /// the store that runs, and the state root where `with_state_root`, compared by the identities
    /// of each directory on their canonical paths.
    fn overlaps(
        &self,
        old: &Path,
        identity: Identity,
        with_state_root: bool,
    ) -> Result<bool, String> {
        let canonical = |path: &Path| {
            hook::fail_at(path, Read::Overlap)
                .and_then(|()| std::fs::canonicalize(path))
                .map_err(|error| format!("{}: {error}", path.display()))
        };
        let up = |path: &Path| -> Result<Vec<Identity>, String> {
            path.ancestors()
                .map(|at| identity_of(at).map_err(|error| format!("{}: {error}", at.display())))
                .collect()
        };
        let old_up = up(&canonical(old)?)?;
        let mut kept = Vec::new();
        if with_state_root {
            kept.push(canonical(&self.state_root)?);
        }
        if let Some(running) = &self.running {
            kept.push(canonical(running)?);
        }
        for path in kept {
            let kept_up = up(&path)?;
            let is_or_inside = kept_up.first().is_some_and(|own| old_up.contains(own));
            if is_or_inside || kept_up.contains(&identity) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// End the pending record: write `telemetry.place` again with no cleanup, where it holds the
    /// place that runs with a cleanup. Where it holds that place with no cleanup already, as after
    /// a write whose rename took and whose sync failed, the state root is synced again. Whether the
    /// record is ended and durable. A file that names another place, or that does not read, is
    /// left as it is, and counts as ended: the next start takes it.
    pub(crate) fn end(&self) -> bool {
        let PlaceFile::Read(found) = place_file::read(&self.state_root) else {
            return true;
        };
        if found.place != self.recorded.place {
            return true;
        }
        if found.cleanup.is_none() {
            return match std::fs::File::open(&self.state_root).and_then(|root| root.sync_all()) {
                Ok(()) => true,
                Err(error) => {
                    tracing::warn!(target: TARGET, %error, "the state root could not be synced, so the end of the record of the old copy is tried again");
                    false
                }
            };
        }
        let ended = Recorded {
            cleanup: None,
            ..found
        };
        match place_file::write(&self.state_root, &ended) {
            Ok(()) => true,
            Err(unwritten) => {
                tracing::warn!(target: TARGET,
                    error = %unwritten.problem,
                    renamed = unwritten.renamed,
                    "telemetry.place could not be written, so the end of the record of the old \
                     copy is tried again in a minute"
                );
                false
            }
        }
    }
}

/// A name found at the old place.
#[derive(Debug, Clone)]
pub(crate) struct Found {
    name: String,
    bytes: Option<u64>,
}

impl Found {
    fn of(name: &str, metadata: &std::fs::Metadata) -> Self {
        Self {
            name: name.to_owned(),
            bytes: metadata
                .file_type()
                .is_file()
                .then(|| metadata.blocks().saturating_mul(512)),
        }
    }

    #[allow(
        clippy::unnecessary_cast,
        reason = "the type of the field differs between platforms"
    )]
    fn of_stat(name: &str, stat: &rustix::fs::Stat) -> Self {
        let regular =
            rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::RegularFile;
        Self {
            name: name.to_owned(),
            bytes: regular.then(|| (stat.st_blocks as u64).saturating_mul(512)),
        }
    }
}

/// A read of an old place that failed: why, and whether the directory that the look read is proved
/// to be the one of the copy, apart from the store that runs, so a report can name it.
struct Unreadable {
    problem: String,
    named: bool,
}

/// The read of an old place that a test can fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Read {
    /// The open of the directory at the name, in the runtime root.
    Open,
    /// A name in the old place: a name of the store in the state root, or an entry in the runtime
    /// root.
    Entry,
    /// The canonical path of a directory, for the check of an overlap.
    Overlap,
}

/// The device and the inode of `directory`, links followed, as a root is.
fn identity_of(directory: &Path) -> std::io::Result<Identity> {
    std::fs::metadata(directory).map(|metadata| (metadata.dev(), metadata.ino()))
}

/// The words of the warning of an old place that does not read.
const UNREAD: &str = "the old place of the query log does not read, so the server cannot tell \
                      whether its old copy is there, and keeps the record of it";

/// The words of the line of an old copy that is gone.
const GONE: &str = "the old copy of the query log is gone";

/// Say what changed between two reports: the warning of a copy that is there, or of an old place
/// that does not read, where it changed, and the end once it is gone. Each value is given for
/// display, so no path is escaped (reviews PC-X-003 and PC-A-001).
pub(crate) fn tell(before: Option<&OldCopy>, now: &Looked) {
    match now {
        Looked::Left(left) if before != Some(&OldCopy::Left(left.clone())) => {
            #[cfg(test)]
            look_now::warned(&left.directory);
            let files: Vec<String> = left
                .files
                .iter()
                .map(|file| match file.bytes {
                    Some(bytes) => format!("{} ({bytes} octets)", file.name),
                    None => format!("{} (no regular file)", file.name),
                })
                .collect();
            tracing::warn!(target: TARGET,
                directory = %left.directory.display(),
                files = %files.join(", "),
                bytes = left.bytes,
                boot_unknown = left.boot_unknown,
                "the old copy of the query log is still at its old place. The server does not use \
                 it and never deletes it. Check the directory, and delete the files named by hand"
            );
        }
        Looked::Unread {
            directory, problem, ..
        } if !matches!(before, Some(OldCopy::Unread { problem: told, .. }) if told == problem) => {
            match directory {
                Some(directory) => tracing::warn!(target: TARGET,
                    directory = %directory.display(),
                    reason = %problem,
                    "{UNREAD}"
                ),
                None => tracing::warn!(target: TARGET, reason = %problem, "{UNREAD}"),
            }
        }
        Looked::Left(_) | Looked::Unread { .. } => {}
        Looked::Gone(gone) => match before {
            Some(
                OldCopy::Left(Left { directory, .. })
                | OldCopy::Unread {
                    directory: Some(directory),
                    ..
                },
            ) => tracing::info!(target: TARGET,
                directory = %directory.display(),
                reason = %gone,
                "{GONE}"
            ),
            Some(OldCopy::Unread {
                directory: None, ..
            }) => tracing::info!(target: TARGET, reason = %gone, "{GONE}"),
            Some(OldCopy::Unknown { .. }) | None => {}
        },
        Looked::Overlaps => tracing::warn!(target: TARGET,
            "the old place of the query log is, holds or sits inside the state root or the \
             directory of the store that runs, so the server reports nothing there, and the record \
             of an old copy ends"
        ),
    }
}

/// The old copy that a look gives the health.
pub(crate) fn kept(looked: &Looked) -> Option<OldCopy> {
    match looked {
        Looked::Left(left) => Some(OldCopy::Left(left.clone())),
        Looked::Unread {
            place,
            directory,
            problem,
        } => Some(OldCopy::Unread {
            place: *place,
            directory: directory.clone(),
            problem: problem.clone(),
        }),
        Looked::Gone(_) | Looked::Overlaps => None,
    }
}

/// A read of the old place that a test fails, keyed by the path and the read, so a test shows that
/// a refusal of the system is no absent name.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[cfg_attr(not(test), allow(dead_code, reason = "only the tests call it"))]
pub(crate) mod hook {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use super::Read;

    static FAILED: Mutex<Vec<(PathBuf, Read)>> = Mutex::new(Vec::new());

    fn failed() -> std::sync::MutexGuard<'static, Vec<(PathBuf, Read)>> {
        FAILED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Fail the read of the name `path` in a listing.
    pub(crate) fn fail_read(path: &Path) {
        fail_read_at(path, Read::Entry);
    }

    /// Fail the read `read` of `path`, until [`clear`].
    pub(crate) fn fail_read_at(path: &Path, read: Read) {
        failed().push((path.to_path_buf(), read));
    }

    /// Every read of `path` works again.
    pub(crate) fn clear(path: &Path) {
        failed().retain(|(armed, _)| armed != path);
    }

    pub(super) fn fail_at(path: &Path, read: Read) -> std::io::Result<()> {
        match failed()
            .iter()
            .any(|(armed, at)| armed == path && *at == read)
        {
            true => Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            false => Ok(()),
        }
    }
}

/// Outside the tests no read of the old place fails on purpose.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hook {
    #[allow(
        clippy::unnecessary_wraps,
        reason = "the same shape as the hook of the tests, which can fail"
    )]
    pub(super) fn fail_at(_: &std::path::Path, _: super::Read) -> std::io::Result<()> {
        Ok(())
    }
}

/// A test asks the next pass of the writer of a state root to look again at its old copy, and
/// waits for that look, so no test waits for [`super::OLD_COPY_EVERY`]. It also counts the warnings
/// of a report, by the directory of the copy.
#[cfg(test)]
pub(crate) mod look_now {
    use std::path::{Path, PathBuf};
    use std::sync::{Condvar, Mutex};
    use std::time::Duration;

    #[derive(Default)]
    struct Asks {
        asked: Vec<PathBuf>,
        looked: Vec<(PathBuf, u64)>,
        warned: Vec<(PathBuf, u64)>,
    }

    static ASKS: Mutex<Asks> = Mutex::new(Asks {
        asked: Vec::new(),
        looked: Vec::new(),
        warned: Vec::new(),
    });
    static MOVED: Condvar = Condvar::new();

    fn asks() -> std::sync::MutexGuard<'static, Asks> {
        ASKS.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn count(counts: &[(PathBuf, u64)], key: &Path) -> u64 {
        counts
            .iter()
            .find(|(root, _)| root == key)
            .map_or(0, |(_, count)| *count)
    }

    fn bump(counts: &mut Vec<(PathBuf, u64)>, key: &Path) {
        match counts.iter_mut().find(|(root, _)| root == key) {
            Some((_, count)) => *count += 1,
            None => counts.push((key.to_path_buf(), 1)),
        }
    }

    /// Ask the writer of `state_root` to look at its next pass, and wait for that look, up to
    /// `limit`. False if it did not come.
    pub(crate) fn ask_and_wait(state_root: &Path, limit: Duration) -> bool {
        let mut asks = asks();
        let before = count(&asks.looked, state_root);
        asks.asked.push(state_root.to_path_buf());
        let (asks, _) = MOVED
            .wait_timeout_while(asks, limit, |asks| {
                count(&asks.looked, state_root) == before
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        count(&asks.looked, state_root) > before
    }

    pub(crate) fn take(state_root: &Path) -> bool {
        let mut asks = asks();
        match asks.asked.iter().position(|root| root == state_root) {
            Some(at) => {
                asks.asked.remove(at);
                true
            }
            None => false,
        }
    }

    /// A look that a test asked for is done.
    pub(crate) fn looked(state_root: &Path) {
        bump(&mut asks().looked, state_root);
        MOVED.notify_all();
    }

    /// The warning of a report of the copy in `directory` was given.
    pub(crate) fn warned(directory: &Path) {
        bump(&mut asks().warned, directory);
    }

    /// How many warnings the reports of the copy in `directory` gave.
    pub(crate) fn warnings(directory: &Path) -> u64 {
        count(&asks().warned, directory)
    }
}
