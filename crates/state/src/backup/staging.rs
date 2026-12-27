//! The staging folders of a backup and of a restore: where each goes, its mode, its claim, the
//! look at it by descriptor, the removal of stale ones, the room that it needs, and the partial
//! archive of a backup.
//!
//! A backup stages beside its archive only where the walk of a safe path passes on the folder of
//! the archive: no other user can then rename or replace a part of its path, so the writes by path
//! into the staging folder stay there. Else it stages in a private folder in `TMPDIR`, whose path
//! must pass the same walk. A restore stages in the state root.
//!
//! A staging folder of a backup holds a claim, `.tadoru-staging`: made empty, then locked with
//! `flock`, then given its line, which names the folder by its device and inode, the host and the
//! boot. A later backup removes a folder of the prefix only where the claim proves it stale: its
//! user, its modes, its line, its host, and a free lock. A staging folder of a restore holds no
//! claim. The restore and the start of the server hold the claim of the state root, so no other
//! run of this user stages there, and the state root is no folder where another user can put a
//! name.

use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags, Stat};
use rustix::io::Errno;

use super::inputs::Spared;
use super::safe_path::safe_path;
use super::{Message, StoreError, failed_at};

/// The start of the name of the staging folder of a backup.
pub const BACKUP_PREFIX: &str = ".tadoru-backup-";

/// The start of the name of the staging folder of a restore, in the state root.
pub const RESTORE_PREFIX: &str = ".restore-stage-";

/// The start of the name of a partial archive in the folder of the archive, where the backup
/// stages in `TMPDIR`.
pub const ARCHIVE_PREFIX: &str = ".tadoru-archive-";

/// The prefixes of the names that a staging makes, which no archive holds.
pub const PREFIXES: [&str; 3] = [BACKUP_PREFIX, RESTORE_PREFIX, ARCHIVE_PREFIX];

/// The claim file of the staging folder of a backup.
pub const CLAIM: &str = ".tadoru-staging";

/// The first word of the line of a claim.
const TAG: &str = "tadoru-staging-1";

/// The name of the partial archive inside the staging folder of a backup beside its archive.
const PARTIAL: &str = "archive.partial";

/// The room that each place keeps free beyond what a run writes there.
pub const SLACK: u64 = 64 * 1024 * 1024;

/// The open of a folder that a run lists, reads or syncs.
const FOLDER: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The place of a staging folder: a folder whose real path passed the walk of a safe path.
#[derive(Debug)]
pub struct Place {
    /// The folder, as the walk opened it.
    folder: OwnedFd,
    /// Its real path.
    path: PathBuf,
    /// Why the folder of the archive was not safe, where the backup stages in `TMPDIR`.
    fell_back: Option<String>,
}

impl Place {
    /// The place of the staging of a backup to an archive in the folder `archive_folder`: that
    /// folder where its real path is safe, else `TMPDIR`, else a refusal that names the part of each
    /// path that failed.
    pub fn for_backup(archive_folder: &Path) -> Result<Self, StoreError> {
        hooks::placing();
        let first = match walked(archive_folder) {
            Ok((folder, path)) => {
                return Ok(Self {
                    folder,
                    path,
                    fell_back: None,
                });
            }
            Err(first) => first,
        };
        let temporary = temp_dir();
        match walked(&temporary) {
            Ok((folder, path)) => Ok(Self {
                folder,
                path,
                fell_back: Some(first),
            }),
            Err(second) => Err(StoreError::failed(
                "choosing a place to stage the backup",
                &format!(
                    "the folder of the archive is not safe: {first}. TMPDIR, {}, is not safe \
                     either: {second}. Write the archive into a folder that only this user and \
                     root can change, or give TMPDIR such a folder",
                    temporary.display()
                ),
            )),
        }
    }

    /// The place of the staging of a restore or of a stage for a test: `TMPDIR`.
    pub fn temporary() -> Result<Self, StoreError> {
        let temporary = temp_dir();
        walked(&temporary)
            .map(|(folder, path)| Self {
                folder,
                path,
                fell_back: None,
            })
            .map_err(|problem| {
                StoreError::failed(
                    "choosing a place to stage the archive",
                    &format!("TMPDIR, {}, is not safe: {problem}", temporary.display()),
                )
            })
    }

    /// The real path of the place.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Why the folder of the archive was not safe, where the backup stages in `TMPDIR`.
    pub fn fell_back(&self) -> Option<&str> {
        self.fell_back.as_deref()
    }

    /// What a look at the staging of a backup to `archive` names in its refusal.
    fn holds<'a>(&'a self, archive: &'a Path) -> Within<'a> {
        match self.beside() {
            true => Within::Archive(archive),
            false => Within::Temporary(&self.path),
        }
    }

    /// Whether the staging of a backup is in the folder of its archive.
    pub fn beside(&self) -> bool {
        self.fell_back.is_none()
    }

    /// The folder, opened again to list, read its room and sync.
    fn listing(&self) -> Result<OwnedFd, StoreError> {
        rustix::fs::openat(&self.folder, ".", FOLDER, Mode::empty())
            .map_err(|error| failed_at("opening the place of the staging", &self.path, error))
    }

    /// Whether the folder at `path` is on the file system of the place: the two have one device.
    pub fn shares_file_system(&self, path: &Path) -> Result<bool, StoreError> {
        if hooks::apart() {
            return Ok(false);
        }
        let other = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        );
        let failed = |at: &Path, error| failed_at("reading the file system of a folder", at, error);
        let there = other
            .and_then(rustix::fs::fstat)
            .map_err(|error| failed(path, error))?;
        let here = rustix::fs::fstat(self.listing()?).map_err(|error| failed(&self.path, error))?;
        Ok(id(&here).0 == id(&there).0)
    }

    /// Refuse where the place has less than `needed` bytes free, with `what` the run writes there.
    pub fn room(&self, needed: u64, what: &str) -> Result<(), StoreError> {
        roomy(&self.listing()?, &self.path, needed, what)
    }
}

/// Refuse where the folder at `path` has less than `needed` bytes free, with `what` the run writes
/// there.
pub fn room_at(path: &Path, needed: u64, what: &str) -> Result<(), StoreError> {
    let folder = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| failed_at("reading the room of a folder", path, error))?;
    roomy(&folder, path, needed, what)
}

/// The refusal of [`room_at`] for the open folder `folder`.
fn roomy(folder: &OwnedFd, path: &Path, needed: u64, what: &str) -> Result<(), StoreError> {
    let free = free_in(folder, path)?;
    match free >= needed {
        true => Ok(()),
        false => Err(StoreError::failed(
            "checking the room of the staging",
            &format!(
                "{} has {free} bytes free, and {what} needs {needed} bytes there, {SLACK} of them \
                 to spare. Nothing was written. Free some room there, and run it again",
                path.display()
            ),
        )),
    }
}

/// The bytes free for this user in the file system of the open folder `folder`, which `path` names.
fn free_in(folder: &OwnedFd, path: &Path) -> Result<u64, StoreError> {
    if let Some(free) = hooks::free_of(path) {
        return Ok(free);
    }
    let stat = rustix::fs::fstatvfs(folder)
        .map_err(|error| failed_at("reading the room of a folder", path, error))?;
    Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
}

/// What a backup says while it runs, each event as it happens, so a line stands on the screen or in
/// a file while the backup waits, and after a kill.
pub trait Report {
    /// A change of the certificate that the node makes holds its store at the lock `lock`, and the
    /// backup waits for it.
    fn certificate_waits(&mut self, lock: &Path) {
        let _ = lock;
    }
    /// A writer of the query log holds `lock`, `rollups.lock`, and the backup waits for the cut of
    /// the month files.
    fn months_wait(&mut self, lock: &Path) {
        let _ = lock;
    }
    /// Judge `octets`, the key file of the signed zone `zone`: the archive carries it only where
    /// they read as the keys of that zone, and an error says why it does not. A caller with no
    /// judge takes no key file.
    fn key_file(&mut self, zone: &str, octets: &[u8]) -> Result<(), String> {
        let _ = (zone, octets);
        Err(String::from("nothing here reads a key file"))
    }
    /// A folder of the prefix of the staging that the backup removed or kept before it made its
    /// own.
    fn stale(&mut self, stale: &Stale) {
        let _ = stale;
    }
    /// The staging folder, right after its make and its claim: `fell_back` says why the folder of
    /// the archive was not safe where the backup stages in `TMPDIR`, and `unclaimed` why its claim
    /// holds no line.
    fn staging(&mut self, folder: &Path, fell_back: Option<&str>, unclaimed: Option<&str>) {
        let _ = (folder, fell_back, unclaimed);
    }
    /// The partial archive in the folder of the archive, right after its make, where the backup
    /// stages in `TMPDIR`.
    fn partial(&mut self, path: &Path) {
        let _ = path;
    }
    /// Another account can possibly read or change the archive, by `how`, on macOS. `archive` takes
    /// its name like that.
    fn archive_opened(&mut self, archive: &Path, how: &crate::access_lists::Exposed) {
        let _ = (archive, how);
    }
    /// The archive of `manifest` is whole. Here the caller does its own last reads of the state
    /// root, and the backup reads nothing of it after them.
    fn ready(&mut self, manifest: &super::Manifest) {
        let _ = manifest;
    }
    /// The last step before the archive takes its name, where the caller looks whether the state
    /// root moved. An error leaves no archive, and the file at the output path as it was.
    fn last(&mut self) -> Result<(), StoreError> {
        Ok(())
    }
}

/// The real path that the walk of a safe path gives for `path`, made absolute first, or why it
/// fails, as text. On macOS, a folder on a volume that ignores owners fails too, and so does one
/// that gives its new files an entry which opens them.
fn walked(path: &Path) -> Result<(OwnedFd, PathBuf), String> {
    let path = std::path::absolute(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let found = match hooks::walker() {
        Some(me) => super::safe_path::walk(&path, me),
        None => safe_path(&path),
    };
    // The walk found that no other user can change the folder or a name above it, so its real path
    // names it in this look too.
    found
        .and_then(|(folder, path)| {
            crate::access_lists::place(folder.as_fd(), &path)?;
            Ok((folder, path))
        })
        .map_err(|error| error.to_string())
}

/// `TMPDIR`, or the folder of a test.
fn temp_dir() -> PathBuf {
    if let Some(temporary) = hooks::temporary() {
        return temporary;
    }
    std::env::temp_dir()
}

/// What a run found of a folder of its prefix in its place, before it made its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stale {
    /// A stale folder that it removed.
    Removed(PathBuf),
    /// A folder that it kept, with the test that kept it.
    Kept(PathBuf, String),
}

impl std::fmt::Display for Stale {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Removed(path) => write!(
                formatter,
                "removed {}, a staging folder that a run which stopped left",
                path.display()
            ),
            Self::Kept(path, why) => write!(
                formatter,
                "kept {}: {why}. Remove it by hand where no run uses it",
                path.display()
            ),
        }
    }
}

/// A staging folder that this run made: its parent, its name, its descriptor, and its device and
/// inode at the make. Its files go by its path. It goes at [`Folder::remove`], or at its drop.
#[derive(Debug)]
pub struct Folder {
    parent: OwnedFd,
    name: OsString,
    path: PathBuf,
    folder: OwnedFd,
    made: (u64, u64),
    /// The claim, locked, where the folder has one that holds its lock.
    _claim: Option<OwnedFd>,
    /// Why the claim holds no line: its lock failed, or the host has no name.
    unclaimed: Option<String>,
    gone: bool,
}

impl Folder {
    /// Make a staging folder in `place`, with the prefix `prefix`, mode 0700 whatever the umask,
    /// and with `claim`, its claim.
    pub fn make(place: &Place, prefix: &str, claim: bool) -> Result<Self, StoreError> {
        let parent = rustix::io::fcntl_dupfd_cloexec(&place.folder, 0)
            .map_err(|error| failed_at("opening the place of the staging", &place.path, error))?;
        let mut tries = 0;
        let name = loop {
            let name = OsString::from(format!("{prefix}{:016x}", rand::random::<u64>()));
            match rustix::fs::mkdirat(&parent, name.as_os_str(), Mode::from_raw_mode(0o700)) {
                Ok(()) => break name,
                Err(Errno::EXIST) if tries < 8 => tries += 1,
                Err(error) => {
                    return Err(failed_at(
                        "making the staging folder",
                        &place.path.join(&name),
                        error,
                    ));
                }
            }
        };
        let path = place.path.join(&name);
        let failed = |error: Errno| failed_at("making the staging folder", &path, error);
        let folder = rustix::fs::openat(&parent, name.as_os_str(), FOLDER, Mode::empty());
        let folder = folder.map_err(failed)?;
        // A default access control list of the parent ignores the umask, so the mode is set again.
        rustix::fs::fchmod(&folder, Mode::from_raw_mode(0o700)).map_err(failed)?;
        let stat = rustix::fs::fstat(&folder).map_err(failed)?;
        let made = id(&stat);
        let mut made_folder = Self {
            parent,
            name,
            path,
            folder,
            made,
            _claim: None,
            unclaimed: None,
            gone: false,
        };
        if claim {
            made_folder.claimed()?;
        }
        Ok(made_folder)
    }

    /// The claim of the folder: made empty, locked, then given its line and synced. A file system
    /// that takes no lock, or a host with no name, leaves the claim empty, which proves nothing, so
    /// no later run removes the folder.
    fn claimed(&mut self) -> Result<(), StoreError> {
        let shown = self.path.join(CLAIM);
        let failed = |error: Errno| failed_at("claiming the staging folder", &shown, error);
        let claim = rustix::fs::openat(
            &self.folder,
            CLAIM,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(failed)?;
        rustix::fs::fchmod(&claim, Mode::from_raw_mode(0o600)).map_err(failed)?;
        match lock(&claim) {
            Ok(()) => {}
            Err(Errno::BADF | Errno::NOLCK | Errno::OPNOTSUPP) => {
                self.unclaimed = Some(format!(
                    "the file system of {} takes no lock, so no later backup can prove this \
                     folder stale. Where this backup stops, remove it by hand",
                    self.path.display()
                ));
                return Ok(());
            }
            Err(error) => return Err(failed(error)),
        }
        let Some(host) = claimed_host() else {
            self.unclaimed = Some(format!(
                "this host has no name that a claim can hold, so no later backup can prove {} \
                 stale. Where this backup stops, remove it by hand",
                self.path.display()
            ));
            self._claim = Some(claim);
            return Ok(());
        };
        let line = format!(
            "{TAG} {} {} {host} {}\n",
            self.made.0,
            self.made.1,
            boot_id()
        );
        let mut file = std::fs::File::from(claim);
        file.write_all(line.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|error| StoreError::failed("claiming the staging folder", &error))?;
        self._claim = Some(file.into());
        Ok(())
    }

    /// The path of the folder, for the writes by path into it.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Why the claim holds no line: the file system took no lock, or the host has no name.
    pub fn unclaimed(&self) -> Option<&str> {
        self.unclaimed.as_deref()
    }

    /// The descriptor of the folder.
    pub(crate) fn descriptor(&self) -> &OwnedFd {
        &self.folder
    }

    /// Refuse where the name of the folder in its parent no longer names the folder that this run
    /// made: read with no link followed.
    pub fn look(&self) -> Result<(), StoreError> {
        match named(&self.parent, &self.name) {
            Some(found) if found == self.made => Ok(()),
            _ => Err(StoreError::failed(
                "checking the staging folder",
                &format!(
                    "{} is no longer the staging folder that this run made, so the run stops. \
                     Nothing was written",
                    self.path.display()
                ),
            )),
        }
    }

    /// Remove the folder, through its descriptors with no link followed, and its name last, where
    /// it still names the folder that this run made.
    pub fn remove(mut self) -> Result<(), StoreError> {
        self.gone = true;
        removed(
            &self.parent,
            &self.name,
            &self.folder,
            self.made,
            &self.path,
            &mut Spared::default(),
        )
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        if !self.gone {
            let _ = removed(
                &self.parent,
                &self.name,
                &self.folder,
                self.made,
                &self.path,
                &mut Spared::default(),
            );
        }
    }
}

/// The device and inode that `name` in `parent` names, with no link followed.
fn named(parent: &OwnedFd, name: &OsStr) -> Option<(u64, u64)> {
    rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
        .ok()
        .map(|stat| id(&stat))
}

/// The device and the inode of `stat`, which name one file while it is held.
// The types of `st_dev` and `st_ino` differ between the backends of rustix.
#[allow(clippy::unnecessary_cast)]
fn id(stat: &Stat) -> (u64, u64) {
    (stat.st_dev as u64, stat.st_ino as u64)
}

/// The lock of a claim, exclusive with no wait.
fn lock(claim: impl std::os::fd::AsFd) -> Result<(), Errno> {
    if let Some(error) = hooks::lock_fails() {
        return Err(error);
    }
    rustix::fs::flock(claim, FlockOperation::NonBlockingLockExclusive)
}

/// Remove the folder `folder` at `name` of `parent`: its entries through its descriptor, then its
/// name, where `name` still gives `made`. A swap of the name after the last look can only meet an
/// `rmdir`, which refuses a folder that is not empty.
fn removed(
    parent: &OwnedFd,
    name: &OsStr,
    folder: &OwnedFd,
    made: (u64, u64),
    path: &Path,
    spared: &mut Spared<'_>,
) -> Result<(), StoreError> {
    hooks::removing(path)?;
    emptied(folder, path, spared)?;
    if named(parent, name) != Some(made) {
        return Err(StoreError::failed(
            "removing a staging folder",
            &format!(
                "{} is no longer the folder that the run emptied, so it stays",
                path.display()
            ),
        ));
    }
    rustix::fs::unlinkat(parent, name, AtFlags::REMOVEDIR)
        .map_err(|error| failed_at("removing a staging folder", path, error))
}

/// Remove each entry of the open folder `folder`, which `path` names: each file and each link by
/// `unlinkat`, each folder by its own descriptor, opened with no link followed, then `rmdir`. It
/// stops at an input of `spared`.
fn emptied(folder: &OwnedFd, path: &Path, spared: &mut Spared<'_>) -> Result<(), StoreError> {
    let listing = rustix::fs::Dir::read_from(folder)
        .map_err(|error| failed_at("reading a staging folder", path, error))?;
    let mut names = Vec::new();
    for entry in listing {
        let entry = entry.map_err(|error| failed_at("reading a staging folder", path, error))?;
        let bytes = entry.file_name().to_bytes();
        if bytes != b"." && bytes != b".." {
            names.push(OsString::from_vec(bytes.to_vec()));
        }
    }
    for name in names {
        let shown = path.join(&name);
        let stat = rustix::fs::statat(folder, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|error| failed_at("reading a staging folder", &shown, error))?;
        if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
            let child = rustix::fs::openat(folder, name.as_os_str(), FOLDER, Mode::empty())
                .map_err(|error| failed_at("opening a staging folder", &shown, error))?;
            emptied(&child, &shown, spared)?;
            rustix::fs::unlinkat(folder, name.as_os_str(), AtFlags::REMOVEDIR)
                .map_err(|error| failed_at("removing a staging folder", &shown, error))?;
        } else if spared.keeps(&stat, &shown) {
            return Err(StoreError::failed("removing a staged file", &INPUT));
        } else {
            rustix::fs::unlinkat(folder, name.as_os_str(), AtFlags::empty())
                .map_err(|error| failed_at("removing a staged file", &shown, error))?;
        }
        spared.count_removed();
    }
    Ok(())
}

/// Why an entry stays that is an input of the restore. [`Spared::after`] has the words for the user.
const INPUT: &str = "it is an input of this restore";

/// The stale staging folders of a restore in its state root `place`, removed as [`stale`] removes
/// them, but for the inputs of the restore that runs.
///
/// # Errors
///
/// An input that lies there now. The sweep stops before it, and the words name what went until then.
pub fn stale_beside(
    place: &Place,
    inputs: &super::inputs::Inputs,
) -> Result<Vec<Stale>, StoreError> {
    swept(place, RESTORE_PREFIX, false, &mut Spared::of(inputs))
}

/// The stale folders of `prefix` in `place`, before a run makes its own. With `claim`, the folders
/// of a backup: each goes only where its claim proves it stale ([`claimed_stale`]), and each other
/// stays, with the test that kept it. Without, the folders of a restore in the state root, which
/// the caller holds by its claim: each entry of the prefix goes, a link as a link.
pub fn stale(place: &Place, prefix: &str, claim: bool) -> Result<Vec<Stale>, StoreError> {
    swept(place, prefix, claim, &mut Spared::default())
}

fn swept(
    place: &Place,
    prefix: &str,
    claim: bool,
    spared: &mut Spared<'_>,
) -> Result<Vec<Stale>, StoreError> {
    let listing = place.listing()?;
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(&listing)
        .map_err(|error| failed_at("reading the place of the staging", &place.path, error))?
    {
        let entry = entry
            .map_err(|error| failed_at("reading the place of the staging", &place.path, error))?;
        let bytes = entry.file_name().to_bytes();
        if bytes.starts_with(prefix.as_bytes()) {
            names.push(OsString::from_vec(bytes.to_vec()));
        }
    }
    names.sort();
    let mut found = Vec::new();
    for name in names {
        let path = place.path.join(&name);
        let swept = match claim {
            true => claimed_stale(&listing, &name, &path),
            false => unclaimed_swept(&listing, &name, &path, spared),
        };
        spared
            .after(&path, swept.is_ok())
            .map_err(|why| StoreError::failed("removing a stale staging folder", &why))?;
        found.push(match swept {
            Ok(()) => Stale::Removed(path),
            Err(why) => Stale::Kept(path, why),
        });
    }
    Ok(found)
}

/// Remove the folder `name` of the place `listing` where each test of a stale staging folder of a
/// backup passes, all by descriptor, or give the first test that fails:
///
/// 1. it opens as a folder with no link followed;
/// 2. it is a folder of this user with mode 0700;
/// 3. it holds a claim, a regular file of this user with mode 0600 and one name;
/// 4. the line of the claim has the tag, and names this folder by its device and inode;
/// 5. the claim names this host;
/// 6. the lock of the claim is free.
fn claimed_stale(listing: &OwnedFd, name: &OsStr, path: &Path) -> Result<(), String> {
    let folder = rustix::fs::openat(listing, name, FOLDER, Mode::empty())
        .map_err(|_| String::from("it is a link or no folder"))?;
    let me = rustix::process::geteuid().as_raw();
    let stat = rustix::fs::fstat(&folder).map_err(|error| error.to_string())?;
    if stat.st_uid != me || stat.st_mode & 0o7777 != 0o700 {
        return Err(format!(
            "it is no folder of this user with mode 0700 (user {}, mode {:04o})",
            stat.st_uid,
            stat.st_mode & 0o7777
        ));
    }
    let made = id(&stat);
    let claim = rustix::fs::openat(
        &folder,
        CLAIM,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| format!("it holds no claim {CLAIM} that opens"))?;
    let held = rustix::fs::fstat(&claim).map_err(|error| error.to_string())?;
    if FileType::from_raw_mode(held.st_mode) != FileType::RegularFile
        || held.st_uid != me
        || held.st_mode & 0o7777 != 0o600
        || held.st_nlink != 1
    {
        return Err(String::from(
            "its claim is no regular file of this user with mode 0600 and one name",
        ));
    }
    let mut text = String::new();
    let mut file = std::fs::File::from(claim);
    std::io::Read::by_ref(&mut file)
        .take(512)
        .read_to_string(&mut text)
        .map_err(|error| error.to_string())?;
    let words: Vec<&str> = text.split_whitespace().collect();
    let [tag, device, inode, host, boot] = words[..] else {
        return Err(String::from(
            "its claim is empty or does not read, as where a file system took no lock",
        ));
    };
    if tag != TAG || (device.parse(), inode.parse()) != (Ok(made.0), Ok(made.1)) {
        return Err(String::from("its claim names another folder"));
    }
    if host != host_name() {
        return Err(format!("its claim is of the host {host}"));
    }
    // The lock holds until the file drops, after the removal.
    match lock(&file) {
        Ok(()) => {}
        Err(Errno::WOULDBLOCK) => return Err(String::from("a backup that runs holds its claim")),
        Err(error) => {
            return Err(format!(
                "its claim does not lock ({}), so nothing proves it stale (boot {boot})",
                std::io::Error::from(error)
            ));
        }
    }
    let none = &mut Spared::default();
    removed(listing, name, &folder, made, path, none).map_err(|error| error.to_string())
}

/// Remove the entry `name` of the state root `listing`, a stale staging folder of a restore: a
/// folder through its descriptor with no link followed, and anything else, a link too, by
/// `unlinkat`. An input of `spared` stays.
fn unclaimed_swept(
    listing: &OwnedFd,
    name: &OsStr,
    path: &Path,
    spared: &mut Spared<'_>,
) -> Result<(), String> {
    let stat = rustix::fs::statat(listing, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|error| error.to_string())?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        if spared.keeps(&stat, path) {
            return Err(String::from(INPUT));
        }
        return rustix::fs::unlinkat(listing, name, AtFlags::empty())
            .map_err(|error| std::io::Error::from(error).to_string());
    }
    let folder = rustix::fs::openat(listing, name, FOLDER, Mode::empty())
        .map_err(|error| std::io::Error::from(error).to_string())?;
    let opened = rustix::fs::fstat(&folder).map_err(|error| error.to_string())?;
    let made = id(&opened);
    if made != id(&stat) {
        return Err(String::from("it changed while the run looked at it"));
    }
    removed(listing, name, &folder, made, path, spared).map_err(|error| error.to_string())
}

/// The name of this host, by `uname`, which needs no `/proc` and holds on macOS too. It can be
/// empty, where nobody named the host.
pub fn host_name() -> String {
    if let Some(name) = hooks::host() {
        return name;
    }
    rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .trim()
        .to_owned()
}

/// The name of this host where a claim and a manifest can hold it: not empty, and with no white
/// space, which would split the words of the line of a claim.
pub fn claimed_host() -> Option<String> {
    Some(host_name()).filter(|name| !name.is_empty() && !name.contains(char::is_whitespace))
}

/// The id of this boot of the host, from `/proc` on Linux, for the output alone.
fn boot_id() -> String {
    let proc = PathBuf::from("/proc");
    let proc = hooks::proc().unwrap_or(proc);
    std::fs::read_to_string(proc.join("sys/kernel/random/boot_id"))
        .map(|id| id.trim().to_owned())
        .ok()
        .filter(|id| !id.is_empty())
        .unwrap_or_else(|| String::from("unknown"))
}

/// The partial archive of a backup, made fresh with mode 0600, written through its descriptor, and
/// published by a rename onto the name of the archive.
#[derive(Debug)]
pub struct Partial {
    /// The folder that holds it.
    folder: OwnedFd,
    name: OsString,
    path: PathBuf,
    /// The open file.
    file: Option<std::fs::File>,
    /// The folder of the archive, opened, and the name of the archive in it.
    archive_folder: OwnedFd,
    archive_name: OsString,
    archive: PathBuf,
    published: bool,
}

impl Partial {
    /// Make the partial archive of a backup to `archive`: inside the staging folder `staging` where
    /// the place is beside the archive, else in the folder of the archive, under a name of its
    /// prefix. The folder of the archive that this opens must be outside the state root `root`.
    pub fn make(
        (place, staging): (&Place, &Folder),
        archive: &Path,
        root: &HeldRoot<'_>,
    ) -> Result<Self, StoreError> {
        let Some(archive_name) = archive.file_name().map(OsStr::to_os_string) else {
            return Err(StoreError::failed(
                "writing the backup",
                &format!("{} names no file", archive.display()),
            ));
        };
        let archive_folder = match archive.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let (folder, name, path, archive_folder) = match place.beside() {
            true => (
                rustix::io::fcntl_dupfd_cloexec(staging.descriptor(), 0)
                    .map_err(|error| failed_at("making the archive", staging.path(), error))?,
                OsString::from(PARTIAL),
                staging.path().join(PARTIAL),
                rustix::io::fcntl_dupfd_cloexec(&place.folder, 0)
                    .map_err(|error| failed_at("making the archive", &place.path, error))?,
            ),
            false => {
                let opened = rustix::fs::open(
                    &archive_folder,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|error| {
                    failed_at("opening the folder of the archive", &archive_folder, error)
                })?;
                root.outside(&opened, Within::Archive(archive))?;
                let name =
                    OsString::from(format!("{ARCHIVE_PREFIX}{:016x}", rand::random::<u64>()));
                let again = rustix::io::fcntl_dupfd_cloexec(&opened, 0).map_err(|error| {
                    failed_at("opening the folder of the archive", &archive_folder, error)
                })?;
                (opened, name.clone(), archive_folder.join(&name), again)
            }
        };
        let file = rustix::fs::openat(
            &folder,
            name.as_os_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|error| failed_at("creating the archive", &path, error))?;
        rustix::fs::fchmod(&file, Mode::from_raw_mode(0o600))
            .map_err(|error| failed_at("creating the archive", &path, error))?;
        Ok(Self {
            folder,
            name,
            path,
            file: Some(std::fs::File::from(file)),
            archive_folder,
            archive_name,
            archive: archive.to_path_buf(),
            published: false,
        })
    }

    /// The path of the partial archive.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// What lets another account at the partial archive, before a byte of it is written.
    pub(super) fn exposed(&self) -> Vec<crate::access_lists::Exposed> {
        self.file.as_ref().map_or_else(Vec::new, |file| {
            crate::access_lists::exposed(file.as_fd(), &self.path)
        })
    }

    /// The file to write, once.
    pub fn take_file(&mut self) -> Option<std::fs::File> {
        self.file.take()
    }

    /// Publish the written and synced file `file`. The order holds the reads that take time before
    /// the looks, and each look close to the rename:
    ///
    /// 1. The caller does its last reads ([`Report::ready`]).
    /// 2. The last look of the backup, `look`, which can refuse. It walks directories, so each look
    ///    below comes after it.
    /// 3. The folder of the archive and `staging`, the staging folder in `place`, are still outside
    ///    the state root `root`.
    /// 4. The name of the file still names it.
    /// 5. The caller looks whether the state root moved ([`Report::last`]).
    /// 6. The rename onto the archive, and the sync of the folder of the archive.
    pub fn publish(
        &mut self,
        file: &std::fs::File,
        (place, staging, root): (&Place, &Folder, &HeldRoot<'_>),
        (report, manifest): (&mut dyn Report, &super::Manifest),
        look: impl FnOnce() -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        hooks::publishing(&self.path)?;
        report.ready(manifest);
        look()?;
        hooks::looked();
        root.outside(&self.archive_folder, Within::Archive(&self.archive))?;
        root.outside(staging.descriptor(), place.holds(&self.archive))?;
        let opened = rustix::fs::fstat(file)
            .map_err(|error| failed_at("publishing the archive", &self.path, error))?;
        if named(&self.folder, &self.name) != Some(id(&opened)) {
            return Err(StoreError::failed(
                "publishing the archive",
                &format!(
                    "{} is no longer the archive that this backup wrote, so it is not published",
                    self.path.display()
                ),
            ));
        }
        report.last()?;
        rustix::fs::renameat(
            &self.folder,
            self.name.as_os_str(),
            &self.archive_folder,
            self.archive_name.as_os_str(),
        )
        .map_err(|error| failed_at("publishing the archive", &self.archive, error))?;
        self.published = true;
        let synced = rustix::fs::openat(&self.archive_folder, ".", FOLDER, Mode::empty())
            .and_then(file_io::sync::full);
        synced
            .map_err(|error| failed_at("flushing the folder of the archive", &self.archive, error))
    }

    /// Remove the partial archive where it was not published, with why it stays where the removal
    /// fails.
    pub fn remove(mut self) -> Result<(), StoreError> {
        self.published = true;
        drop(self.file.take());
        match rustix::fs::unlinkat(&self.folder, self.name.as_os_str(), AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(failed_at("removing the partial archive", &self.path, error)),
        }
    }
}

impl Drop for Partial {
    fn drop(&mut self) {
        if !self.published {
            let _ = rustix::fs::unlinkat(&self.folder, self.name.as_os_str(), AtFlags::empty());
        }
    }
}

/// Refuse an archive whose directory is in the state root. A file renamed into place there can
/// take the name of a file that the server holds, such as `prune.lock`, whose lock holds its inode
/// and not its name. This look by the path refuses before anything is written. The path can name
/// another directory later, so [`HeldRoot::outside`] looks again at each directory as it is opened.
pub(super) fn outside(state_root: &Path, archive: &Path) -> Result<(), StoreError> {
    let parent = match archive.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let (Ok(root), Ok(directory)) = (state_root.canonicalize(), parent.canonicalize()) else {
        // A directory that does not resolve fails at the write, with its own reason.
        return Ok(());
    };
    if directory.starts_with(&root) {
        return Err(Within::Archive(archive).refused(state_root));
    }
    Ok(())
}

/// What a backup writes in a folder that it looks at, for the words of a refusal.
#[derive(Debug, Clone, Copy)]
pub(super) enum Within<'a> {
    /// The archive at this path, alone or with the staging beside it.
    Archive(&'a Path),
    /// The staging in `TMPDIR`, whose path this is.
    Temporary(&'a Path),
}

impl Within<'_> {
    /// The refusal of a folder in the state root at `state_root`.
    fn refused(self, state_root: &Path) -> StoreError {
        let (what, way_on) = match self {
            Self::Archive(archive) => (
                archive.display().to_string(),
                "Write the archive somewhere else",
            ),
            Self::Temporary(folder) => (
                format!("TMPDIR, {},", folder.display()),
                "Give TMPDIR a folder outside it",
            ),
        };
        StoreError::failed(
            "writing the backup",
            &Message(format!(
                "{what} is in the state root {}, which holds the files that the server runs on. \
                 {way_on}",
                state_root.display()
            )),
        )
    }

    /// The refusal of a folder that can be in the state root, since `error` stopped the look.
    fn unknown(self, state_root: &Path, error: &std::io::Error) -> StoreError {
        let (what, folder) = match self {
            Self::Archive(archive) => (archive.display().to_string(), "for the archive"),
            Self::Temporary(folder) => (format!("TMPDIR, {},", folder.display()), "in TMPDIR"),
        };
        StoreError::failed(
            "writing the backup",
            &Message(format!(
                "whether {what} is in the state root {} is not known, because {error}. Choose a \
                 folder {folder} below directories that this user can pass",
                state_root.display()
            )),
        )
    }
}

/// The state root of a backup, held open, so its device and its inode name no other directory
/// while the backup runs. It is the state root whose lock the run holds.
///
/// A look tells what is true at that moment. A folder that moves into the state root after the last
/// look, right before the rename, is not found, and the archive can then replace a file of the
/// server.
#[derive(Debug)]
pub struct HeldRoot<'a> {
    folder: OwnedFd,
    path: &'a Path,
    identity: (u64, u64),
}

impl<'a> HeldRoot<'a> {
    /// The state root at `path`. It must be `locked`, the one whose lock the run holds: where that
    /// one moved away, the backup would read a directory that no lock holds still, and the looks
    /// below would not keep the archive out of the locked one.
    pub(super) fn open(path: &'a Path, locked: Option<(u64, u64)>) -> Result<Self, StoreError> {
        let folder = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| failed_at("opening the state root", path, error))?;
        let stat = rustix::fs::fstat(&folder)
            .map_err(|error| failed_at("reading the state root", path, error))?;
        let identity = id(&stat);
        if locked.is_some_and(|locked| locked != identity) {
            return Err(StoreError::failed(
                "writing the backup",
                &Message(format!(
                    "{} is not the directory whose lock this backup holds, because the state root \
                     was moved. Nothing was written. Make sure that the right directory is at that \
                     path, and run the backup again",
                    path.display()
                )),
            ));
        }
        Ok(Self {
            folder,
            path,
            identity,
        })
    }

    /// The directory that was opened, whatever the path names by now.
    pub(super) fn folder(&self) -> &OwnedFd {
        &self.folder
    }

    /// Refuse `folder`, a directory that the backup opened to write `within` in it, where it is the
    /// state root or lies in it, or where that is not known, since this user cannot pass a directory
    /// above it.
    pub(super) fn outside(&self, folder: &OwnedFd, within: Within<'_>) -> Result<(), StoreError> {
        match crate::above::first_of(folder, &[self.identity]) {
            Ok(None) if !self.shows(folder) => Ok(()),
            Ok(_) => Err(within.refused(self.path)),
            Err(error) => Err(within.unknown(self.path, &error)),
        }
    }

    /// Whether `folder` is a directory of the state root that a bind mount shows somewhere else. A
    /// walk up from it never comes to the state root.
    ///
    /// The answer comes from the mount table of Linux and needs a kernel of 5.8 or later. Where the
    /// table does not tell, the answer is no, so a backup on an older kernel, in a `chroot` or with
    /// no `/proc` still runs. Nor does it find a file system that is mounted in the state root and
    /// at a second place too. An archive written through such a mount can replace a file of the
    /// server.
    #[cfg(target_os = "linux")]
    fn shows(&self, folder: &OwnedFd) -> bool {
        use std::os::fd::AsFd as _;
        super::mounts::lies_in(folder.as_fd(), self.folder.as_fd()).unwrap_or(false)
    }

    /// macOS has no bind mounts.
    #[cfg(not(target_os = "linux"))]
    fn shows(&self, _: &OwnedFd) -> bool {
        false
    }

    /// [`HeldRoot::outside`] for the place of the staging of a backup to `archive`, before anything
    /// is removed or made there. Where that is not the folder of the archive, that folder is not
    /// open yet, and [`Partial::make`] looks at it.
    pub(super) fn outside_place(&self, place: &Place, archive: &Path) -> Result<(), StoreError> {
        self.outside(&place.folder, place.holds(archive))
    }
}

mod restore;
pub(super) use restore::for_restore;
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use restore::hooks::free_room;
pub use restore::{left_in, restore_staging_swept, room_before_mark};

/// Outside the tests, each point of the staging gives what the real code would do alone.
#[cfg(not(test))]
pub(super) mod hooks {
    use std::path::{Path, PathBuf};

    use rustix::io::Errno;

    use crate::error::StoreError;

    #[inline(always)]
    pub(super) fn placing() {}

    #[inline(always)]
    pub(super) fn looked() {}

    #[inline(always)]
    pub(super) fn walker() -> Option<u32> {
        None
    }

    #[inline(always)]
    pub(super) fn temporary() -> Option<PathBuf> {
        None
    }

    #[inline(always)]
    pub(super) fn free_of(_: &Path) -> Option<u64> {
        None
    }

    #[inline(always)]
    pub(super) fn host() -> Option<String> {
        None
    }

    #[inline(always)]
    pub(super) fn proc() -> Option<PathBuf> {
        None
    }

    #[inline(always)]
    pub(super) fn apart() -> bool {
        false
    }

    #[inline(always)]
    pub(super) fn lock_fails() -> Option<Errno> {
        None
    }

    #[inline(always)]
    pub(super) fn removing(_: &Path) -> Result<(), StoreError> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn publishing(_: &Path) -> Result<(), StoreError> {
        Ok(())
    }
}

/// The points where a test steps into the staging. Nothing happens at them outside the tests.
#[cfg(test)]
pub(super) mod hooks {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    use rustix::io::Errno;

    use crate::error::StoreError;

    type Run = Box<dyn FnMut(&Path) -> Result<(), StoreError>>;

    thread_local! {
        /// The user that the walk of a safe path takes as this user.
        pub(in crate::backup) static WALKER: RefCell<Option<u32>> = const { RefCell::new(None) };
        /// The folder that stands for `TMPDIR`.
        pub(in crate::backup) static TEMPORARY: RefCell<Option<PathBuf>> =
            const { RefCell::new(None) };
        /// The bytes free in a place, by its real path.
        pub(in crate::backup) static FREE: RefCell<Vec<(PathBuf, u64)>> =
            const { RefCell::new(Vec::new()) };
        /// The error of each lock of a claim.
        pub(in crate::backup) static LOCK_FAILS: RefCell<Option<Errno>> =
            const { RefCell::new(None) };
        /// The name of the host, in place of the name that `uname` gives.
        pub(in crate::backup) static HOST: RefCell<Option<String>> = const { RefCell::new(None) };
        /// The folder that stands for `/proc`, as an empty one on a host with no `/proc`.
        pub(in crate::backup) static PROC: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
        /// Whether the place and the folder of the archive count as two file systems.
        pub(in crate::backup) static APART: RefCell<bool> = const { RefCell::new(false) };
        /// What runs once before a backup opens the folder of its archive.
        pub(in crate::backup) static PLACING: RefCell<Option<Box<dyn FnOnce()>>> =
            RefCell::new(None);
        /// What runs before the removal of a staging folder, which then stays whole where it fails.
        pub(in crate::backup) static REMOVING: RefCell<Option<Run>> = RefCell::new(None);
        /// What runs before the rename of a partial archive onto the archive, with its path.
        pub(in crate::backup) static PUBLISHING: RefCell<Option<Run>> = RefCell::new(None);
        /// What runs once after the last look of the backup, before the looks at the folders.
        pub(in crate::backup) static LOOKED: RefCell<Option<Box<dyn FnOnce()>>> =
            RefCell::new(None);
    }

    pub(super) fn looked() {
        if let Some(run) = LOOKED.with(|run| run.borrow_mut().take()) {
            run();
        }
    }

    pub(super) fn placing() {
        if let Some(run) = PLACING.with(|run| run.borrow_mut().take()) {
            run();
        }
    }

    pub(super) fn walker() -> Option<u32> {
        WALKER.with(|me| *me.borrow())
    }

    pub(super) fn temporary() -> Option<PathBuf> {
        TEMPORARY.with(|temporary| temporary.borrow().clone())
    }

    pub(super) fn free_of(path: &Path) -> Option<u64> {
        FREE.with(|free| {
            free.borrow()
                .iter()
                .find(|(at, _)| at == path)
                .map(|(_, free)| *free)
        })
    }

    pub(super) fn host() -> Option<String> {
        HOST.with(|name| name.borrow().clone())
    }

    pub(super) fn proc() -> Option<PathBuf> {
        PROC.with(|proc| proc.borrow().clone())
    }

    pub(super) fn apart() -> bool {
        APART.with(|apart| *apart.borrow())
    }

    pub(super) fn lock_fails() -> Option<Errno> {
        LOCK_FAILS.with(|fails| *fails.borrow())
    }

    pub(super) fn removing(path: &Path) -> Result<(), StoreError> {
        REMOVING.with(|run| match run.borrow_mut().as_mut() {
            Some(run) => run(path),
            None => Ok(()),
        })
    }

    pub(super) fn publishing(path: &Path) -> Result<(), StoreError> {
        PUBLISHING.with(|run| match run.borrow_mut().as_mut() {
            Some(run) => run(path),
            None => Ok(()),
        })
    }
}
