//! The copy of the ACME store, `pki/acme/`, for a backup (task 16b of
//! `11-console-parity/07-web-service.md`, review BL-Y-003).
//!
//! The server writes the store, in `acme::Store`, with no lock that a backup could share. Its
//! writes follow one protocol: each file goes in whole, as a temporary file beside it, written and
//! synced, then a rename over the name; a new certificate writes its whole directory before the
//! rename of `current` names it; and a prune, after that rename, removes only directories that
//! `current` does not name. No directory of the store is ever renamed. So a backup does not stop
//! the writer. It copies the store in tries, and keeps a try only where two things hold:
//!
//! - each file that the archive holds is the published file that its name named when the copy
//!   read it: at the end of the try, the name still names the file opened, which is unchanged;
//! - `current` names a certificate directory whose three files the archive holds.
//!
//! Both hold against that protocol alone. Something other than the server that renames a directory
//! of the store aside, puts another in its place, and puts the first back before the end of the
//! try can go unseen, and the manual says that only the server writes `pki/` (review AB-X-102).
//! This is also less than the whole store at one moment: a file that the writer adds while a try
//! runs can be missing from it, as a backup that ran a moment sooner would miss it.
//!
//! A try that finds a name changed goes again after a pause. After the last try, a store that
//! changed on each try refuses the backup. Where a try held still with a `current` at no whole
//! certificate, the archive takes the last such try as it is, and the caller says so: the store
//! stood so when that try read it, which the node may have mended since, and a refusal would leave
//! the node with no backup at all (review AB-Y-004).
//!
//! The temporary files of a write are never carried: the writer still writes one in place, and
//! nothing reads one but its rename (`config::atomic::write_bytes`).

use std::ffi::{OsStr, OsString};
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::fs::{FileType, Stat};

use super::self_signed::{Each, Opened, open_regular, opens, same};
use crate::error::StoreError;

/// The directory of the store, in `pki/` of the state root.
pub const DIRECTORY: &str = "acme";

/// How many tries a copy makes before it gives up on a store that keeps changing.
pub const TRIES: u32 = 5;

/// The pause after each try that did not hold, but the last. A renewal writes a handful of files,
/// so the next try finds it done.
const PAUSES: [Duration; TRIES as usize - 1] = [
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(200),
    Duration::from_millis(400),
];

/// The files of a certificate directory, which `current` names.
const CERTIFICATE: [&str; 3] = ["chain.pem", "key.pem", "order.toml"];

/// A directory of the store, as a try opened it.
struct Directory {
    handle: OwnedFd,
    parent: Option<usize>,
    name: OsString,
    relative: PathBuf,
}

/// A published file of the store, as a try found it, opened, and read.
struct File {
    directory: usize,
    name: OsString,
    relative: PathBuf,
    opened: std::fs::File,
    found: Stat,
    bytes: Vec<u8>,
}

/// How a try ended, where nothing failed.
enum Try {
    /// Each file is the one that its name named, and `current` names a whole certificate.
    Held(Vec<File>),
    /// Each file is the one that its name named, and `current` names no certificate that the copy
    /// holds whole.
    Unserved(Vec<File>),
    /// The name at this path of the archive changed while the try ran.
    Changed(PathBuf),
}

/// What [`walk`] stops on: a change, which a new try can get past, or a failure, which it cannot.
enum Stop {
    Changed(PathBuf),
    Failed(StoreError),
}

impl From<StoreError> for Stop {
    fn from(error: StoreError) -> Self {
        Self::Failed(error)
    }
}

/// Whether `name`, which the listing of `pki/` found at its top as a directory with `stat`, is the
/// store: the name spells `acme` in some case, and `pki/acme` names that directory now, with no link
/// followed. So the exact name is always the store, and a name in another case is the store only
/// on a volume that ignores case. The walk of `pki/` skips the store, and [`copy`] copies it
/// (review AB-X-101).
pub(super) fn is_store(
    pki: &OwnedFd,
    name: &OsStr,
    stat: &Stat,
    shown: &Path,
) -> Result<bool, StoreError> {
    if !name.as_bytes().eq_ignore_ascii_case(DIRECTORY.as_bytes()) {
        return Ok(false);
    }
    match rustix::fs::statat(pki, DIRECTORY, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(found) => Ok(same(&found, stat)),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(error) => Err(StoreError::unopenable(&shown.join(DIRECTORY), &error)),
    }
}

/// Copy the store, the directory `store` that the listing of `pki/` found: give `each` the path in
/// the archive and the bytes of each published file, in the order of their paths, from the first
/// try that holds. Where no try holds, the last try that held still with `current` at no whole
/// certificate goes in, and the answer is the path of `current`; with none, the backup is refused.
pub(super) fn copy(
    pki: &OwnedFd,
    store: &Stat,
    state_root: &Path,
    each: &mut Each<'_>,
) -> Result<Option<PathBuf>, StoreError> {
    let mut unserved = None;
    for at in 1..=TRIES {
        match one_try(pki, store, state_root, at)? {
            Try::Held(files) => {
                give(&files, each)?;
                return Ok(None);
            }
            Try::Unserved(files) => unserved = Some(files),
            Try::Changed(path) => {
                tracing::debug!(path = %path.display(), at, "pki/acme changed while a backup copied it");
            }
        }
        if let Some(pause) = PAUSES.get(at as usize - 1) {
            hooks::pausing(at, *pause);
        }
    }
    let top = state_root.join("pki").join(DIRECTORY);
    match unserved {
        Some(files) => {
            give(&files, each)?;
            Ok(Some(top.join("current")))
        }
        None => Err(kept_changing(&top)),
    }
}

/// Hand the files of a try that counts to `each`.
fn give(files: &[File], each: &mut Each<'_>) -> Result<(), StoreError> {
    for file in files {
        each(&file.relative, &file.bytes)?;
    }
    Ok(())
}

/// One try: open, read, then check what was read.
fn one_try(pki: &OwnedFd, store: &Stat, state_root: &Path, at: u32) -> Result<Try, StoreError> {
    let (directories, files) = match walk(pki, store, state_root, at) {
        Ok(walked) => walked,
        Err(Stop::Changed(path)) => return Ok(Try::Changed(path)),
        Err(Stop::Failed(error)) => return Err(error),
    };
    if let Some(path) = changed(pki, &directories, &files, state_root, at)? {
        return Ok(Try::Changed(path));
    }
    Ok(match served(&files) {
        true => Try::Held(files),
        false => Try::Unserved(files),
    })
}

/// Open the store and each directory and published file in it, through descriptors with no link
/// followed, and read each file through its descriptor. A name that is gone, a store that is not
/// the directory that the listing of `pki/` found, and a name whose kind changed since its `stat`
/// are changes. Any other error is a failure.
fn walk(
    pki: &OwnedFd,
    store: &Stat,
    state_root: &Path,
    at: u32,
) -> Result<(Vec<Directory>, Vec<File>), Stop> {
    let top = Path::new("pki").join(DIRECTORY);
    hooks::opening(at, &top);
    let handle = open_directory(pki, OsStr::new(DIRECTORY), &state_root.join(&top))?
        .filter(|handle| opens(handle, store))
        .ok_or_else(|| Stop::Changed(top.clone()))?;
    let mut directories = vec![Directory {
        handle,
        parent: None,
        name: OsString::from(DIRECTORY),
        relative: top,
    }];
    let mut files = Vec::new();
    let mut next = 0;
    while next < directories.len() {
        let shown = state_root.join(&directories[next].relative);
        let listed = |error: rustix::io::Errno| StoreError::unopenable(&shown, &error);
        let mut entries = Vec::new();
        for entry in rustix::fs::Dir::read_from(&directories[next].handle).map_err(listed)? {
            let name = OsStr::from_bytes(entry.map_err(listed)?.file_name().to_bytes()).to_owned();
            if name != "." && name != ".." && !temporary(&name) {
                entries.push(name);
            }
        }
        for name in entries {
            let relative = directories[next].relative.join(&name);
            let shown = state_root.join(&relative);
            hooks::collecting(at, &relative);
            let stat = match rustix::fs::statat(
                &directories[next].handle,
                name.as_os_str(),
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            ) {
                Ok(stat) => stat,
                Err(rustix::io::Errno::NOENT) => return Err(Stop::Changed(relative)),
                Err(error) => return Err(StoreError::unopenable(&shown, &error).into()),
            };
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => {
                    hooks::opening(at, &relative);
                    // The file that the open found, whatever the `stat` found before it: the end of
                    // the try checks that its name still names it, so a swap between the two
                    // only means that the try reads the newer file.
                    let opened = match open_regular(&directories[next].handle, &name, &shown) {
                        Ok(handle) => std::fs::File::from(handle),
                        Err(Opened::Link | Opened::Other) => return Err(Stop::Changed(relative)),
                        Err(Opened::Failed(error)) => return Err(error.into()),
                    };
                    let found = rustix::fs::fstat(&opened)
                        .map_err(|error| StoreError::unopenable(&shown, &error))?;
                    files.push(File {
                        directory: next,
                        name,
                        relative,
                        opened,
                        found,
                        bytes: Vec::new(),
                    });
                }
                FileType::Directory => {
                    hooks::opening(at, &relative);
                    // As for a file, the directory that the open found.
                    let handle = open_directory(&directories[next].handle, &name, &shown)?
                        .ok_or_else(|| Stop::Changed(relative.clone()))?;
                    directories.push(Directory {
                        handle,
                        parent: Some(next),
                        name,
                        relative,
                    });
                }
                _ => tracing::warn!(
                    path = %shown.display(),
                    "a link inside a storage root is skipped rather than followed"
                ),
            }
        }
        next += 1;
    }
    files.sort_by(|a, b| a.relative.cmp(&b.relative));
    for file in &mut files {
        hooks::reading(at, &file.relative);
        let shown = state_root.join(&file.relative);
        file.opened
            .read_to_end(&mut file.bytes)
            .map_err(|error| StoreError::unopenable(&shown, &error))?;
    }
    Ok((directories, files))
}

/// The directory `name` of `above`, opened with no link followed, or `None` where the name is gone,
/// is a link or is no directory now: each is a change since the `stat` that found a directory.
fn open_directory(above: &OwnedFd, name: &OsStr, shown: &Path) -> Result<Option<OwnedFd>, Stop> {
    use rustix::fs::{Mode, OFlags};
    match rustix::fs::openat(
        above,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(handle) => Ok(Some(handle)),
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
            Ok(None)
        }
        Err(error) => Err(StoreError::unopenable(shown, &error).into()),
    }
}

/// The path of the first name that no longer names what the try opened, or a file that changed
/// since its open: the store under `pki/`, each directory under its parent, each file under its
/// directory. A name that is gone is a change too. Any other error of a `stat` fails the backup,
/// rather than trying again (review AB-X-103).
fn changed(
    pki: &OwnedFd,
    directories: &[Directory],
    files: &[File],
    state_root: &Path,
    at: u32,
) -> Result<Option<PathBuf>, StoreError> {
    for directory in directories {
        hooks::verifying(at, &directory.relative);
        let above = match directory.parent {
            Some(parent) => &directories[parent].handle,
            None => pki,
        };
        let shown = state_root.join(&directory.relative);
        let held = rustix::fs::fstat(&directory.handle)
            .map_err(|error| StoreError::unopenable(&shown, &error))?;
        match named(above, &directory.name, &shown)? {
            Some(named) if same(&named, &held) => {}
            _ => return Ok(Some(directory.relative.clone())),
        }
    }
    for file in files {
        hooks::verifying(at, &file.relative);
        let shown = state_root.join(&file.relative);
        let now = rustix::fs::fstat(&file.opened)
            .map_err(|error| StoreError::unopenable(&shown, &error))?;
        match named(&directories[file.directory].handle, &file.name, &shown)? {
            Some(named) if same(&named, &now) && unchanged(&file.found, &now) => {}
            _ => return Ok(Some(file.relative.clone())),
        }
    }
    Ok(None)
}

/// The `stat` of `name` of `above`, with no link followed, or `None` where the name is gone.
fn named(above: &OwnedFd, name: &OsStr, shown: &Path) -> Result<Option<Stat>, StoreError> {
    match rustix::fs::statat(above, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(error) => Err(StoreError::unopenable(shown, &error)),
    }
}

/// Whether a file holds what it held at `found`: its size and the times of its last write and of
/// its last change. An append in place changes the size, and a rename over the name changes the
/// file, which [`same`] sees.
fn unchanged(found: &Stat, now: &Stat) -> bool {
    (found.st_size, found.st_mtime, found.st_mtime_nsec)
        == (now.st_size, now.st_mtime, now.st_mtime_nsec)
        && (found.st_ctime, found.st_ctime_nsec) == (now.st_ctime, now.st_ctime_nsec)
}

/// Whether `current`, where the copy holds it, names a certificate directory whose three files the
/// copy holds. A copy with no `current` serves nothing, and needs nothing.
fn served(files: &[File]) -> bool {
    let top = Path::new("pki").join(DIRECTORY);
    let current = top.join("current");
    let Some(pointer) = files.iter().find(|file| file.relative == current) else {
        return true;
    };
    // As `acme::Store::current` reads it: every newline at the end goes (review AB-X-104).
    let mut serial = &pointer.bytes[..];
    while let Some(shorter) = serial.strip_suffix(b"\n") {
        serial = shorter;
    }
    let named = !serial.is_empty()
        && serial
            .iter()
            .all(|octet| octet.is_ascii_hexdigit() || *octet == b'-');
    if !named {
        return false;
    }
    let directory = top.join("certificates").join(OsStr::from_bytes(serial));
    CERTIFICATE.iter().all(|name| {
        let wanted = directory.join(name);
        files.iter().any(|file| file.relative == wanted)
    })
}

/// Whether `name` is the temporary file of a write in progress, or one that a crash left:
/// `.<name>.<process>.<count>.tmp`, as `config::atomic::write_bytes` names it.
pub(super) fn temporary(name: &OsStr) -> bool {
    let Some(inner) = name
        .as_bytes()
        .strip_prefix(b".")
        .and_then(|name| name.strip_suffix(b".tmp"))
    else {
        return false;
    };
    let mut parts = inner.rsplitn(3, |octet| *octet == b'.');
    let digits = |part: Option<&[u8]>| {
        part.is_some_and(|part| !part.is_empty() && part.iter().all(u8::is_ascii_digit))
    };
    digits(parts.next())
        && digits(parts.next())
        && parts.next().is_some_and(|stem| !stem.is_empty())
}

/// The refusal where the store changed on each try.
fn kept_changing(path: &Path) -> StoreError {
    StoreError::Unopenable {
        path: path.to_path_buf(),
        problem: format!(
            "changed while the backup copied the ACME store, on each of its {TRIES} tries. The \
             server writes the store when it renews an ACME certificate and around each DNS-01 \
             challenge, and the archive takes it only from a try in which nothing that it read \
             changed, so none was written. Run the backup again"
        ),
    }
}

/// The points of the copy where a test of this crate or of `tadoru` runs something, on the thread
/// of the backup. Only a build with debug assertions and the tests, or the feature `test-support`,
/// has them.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub mod hooks {
    use std::cell::{Cell, RefCell};
    use std::path::Path;
    use std::time::Duration;

    /// A point of a try, with the number of the try, from 1.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Point<'a> {
        /// In the copy of `pki/`, after its open and before its listing finds the store: where the
        /// first version of this copy looked for the store, before the listing (review AB-Y-001).
        Walking,
        /// Right before the `stat` of the entry at this path of the archive.
        Collecting(u32, &'a Path),
        /// Right before the open of the entry at this path of the archive, after its `stat`. The
        /// store itself is opened at this point too, with no `stat` before it.
        Opening(u32, &'a Path),
        /// Right before the read of the file at this path of the archive, after the walk.
        Reading(u32, &'a Path),
        /// Right before the check of the entry at this path of the archive, after the reads.
        Verifying(u32, &'a Path),
        /// After a try that did not hold, before its pause.
        Pausing(u32),
    }

    /// What a test runs at each point.
    pub type Run = Box<dyn FnMut(Point<'_>)>;

    thread_local! {
        static RUN: RefCell<Option<Run>> = const { RefCell::new(None) };
        static PAUSE: Cell<bool> = const { Cell::new(true) };
    }

    /// Run `run` at each point of each copy on this thread, or nothing with `None`.
    pub fn run_at(run: Option<Run>) {
        RUN.with(|cell| *cell.borrow_mut() = run);
    }

    /// Whether the copies on this thread pause between tries, as they do unless a test says no.
    pub fn pause(pause: bool) {
        PAUSE.with(|cell| cell.set(pause));
    }

    fn reached(point: Point<'_>) {
        // Out of the cell while it runs, so a run that copies again does not borrow it twice.
        let Some(mut run) = RUN.with(|cell| cell.borrow_mut().take()) else {
            return;
        };
        run(point);
        RUN.with(|cell| {
            let mut cell = cell.borrow_mut();
            if cell.is_none() {
                *cell = Some(run);
            }
        });
    }

    pub(in crate::backup) fn walking() {
        reached(Point::Walking);
    }

    pub(super) fn collecting(at: u32, path: &Path) {
        reached(Point::Collecting(at, path));
    }

    pub(super) fn opening(at: u32, path: &Path) {
        reached(Point::Opening(at, path));
    }

    pub(super) fn reading(at: u32, path: &Path) {
        reached(Point::Reading(at, path));
    }

    pub(super) fn verifying(at: u32, path: &Path) {
        reached(Point::Verifying(at, path));
    }

    pub(super) fn pausing(at: u32, pause: Duration) {
        reached(Point::Pausing(at));
        if PAUSE.with(Cell::get) {
            std::thread::sleep(pause);
        }
    }
}

/// No points outside the builds of the tests, and a real pause.
#[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
pub(super) mod hooks {
    use std::path::Path;
    use std::time::Duration;

    pub(in crate::backup) fn walking() {}

    pub(super) fn collecting(_: u32, _: &Path) {}

    pub(super) fn opening(_: u32, _: &Path) {}

    pub(super) fn reading(_: u32, _: &Path) {}

    pub(super) fn verifying(_: u32, _: &Path) {}

    pub(super) fn pausing(_: u32, pause: Duration) {
        std::thread::sleep(pause);
    }
}
