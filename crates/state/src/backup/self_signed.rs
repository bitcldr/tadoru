//! The copy of `pki/` for a backup, through descriptors, with the store of the certificate that
//! the node makes, `pki/self-signed/`, under its lock held shared from its listing to its last
//! read. The store of the client identity of zone transfers, `pki/transfer-client/`, is copied
//! after it the same way, under its own lock. One store is held at a time, so a change of one never
//! waits for the copy of the other.
//!
//! The server writes the store, in `tadoru`, and holds the `flock` of its `lock` exclusive across
//! each change of the tree: a new generation, the rename of `current`, a prune. `state` cannot
//! depend on `tadoru`, so the names live here. While a backup holds the lock no change runs, so
//! the archive holds the store at one moment: `current` and each generation that it names.
//!
//! `pki/` is opened once, under the descriptor of the state root with no link followed, and every
//! directory below it under its parent the same way. Each list and each read goes through those
//! descriptors, so a link swapped in at any level after the open sends no read elsewhere. In the
//! store, the identity of each directory and file is kept from the listing: a file whose name
//! names another file at its read, a directory or a lock that moved, and `pki/` or the store
//! moved, each refuses the backup, which writes no archive.
//!
//! The ACME store, `pki/acme/`, is copied on its own, in tries, before the store of the certificate
//! that the node makes, so no pause between its tries falls under the lock of that store
//! ([`super::acme`]).

use std::ffi::{OsStr, OsString};
use std::io::Read as _;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::Stat;

use crate::error::StoreError;
use crate::flock::{Found, Hold, LockFile, Place};

/// The directory of the store, in `pki/` of the state root.
pub const DIRECTORY: &str = "self-signed";

/// The name of the lock file, at the top of the store. No archive holds it.
pub const LOCK: &str = "lock";

/// The directory of the store of the client identity of zone transfers, in `pki/`. Its lock has
/// the name [`LOCK`] too.
pub const TRANSFER_CLIENT: &str = "transfer-client";

/// A store of `pki/` that a backup copies under its lock: its directory, its lock file as the
/// shared `flock` code names it, and what it holds, as the refusals name it.
struct Held {
    directory: &'static str,
    lock: LockFile,
    noun: &'static str,
}

/// The stores that a backup copies under their locks, in their order.
const HELD: [Held; 2] = [
    Held {
        directory: DIRECTORY,
        lock: LockFile {
            name: LOCK,
            noun: "the lock of the certificate that the node makes",
            taking: "taking the lock of the certificate that the node makes",
            made_by: "only the server makes",
        },
        noun: "the certificate that the node makes",
    },
    Held {
        directory: TRANSFER_CLIENT,
        lock: LockFile {
            name: LOCK,
            noun: "the lock of the client identity of transfers",
            taking: "taking the lock of the client identity of transfers",
            made_by: "only the server makes",
        },
        noun: "the client identity of transfers",
    },
];

/// Whether a server can change the state root while the backup copies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Server {
    /// The backup runs beside a running server, which can change the store at any moment.
    Running,
    /// The backup holds the lock of the state root, so no server runs.
    Stopped,
}

/// What takes each file: its path in the archive and its bytes.
pub(super) type Each<'a> = dyn FnMut(&Path, &[u8]) -> Result<(), StoreError> + 'a;

/// A directory, opened: its descriptor, the directory it is in (`None` for the first), its name
/// there, and its path in the archive.
struct Directory {
    handle: OwnedFd,
    parent: Option<usize>,
    name: OsString,
    relative: PathBuf,
}

/// A regular file as the listing found it: the directory it is in, its name there, its path in the
/// archive, and, in the store, the file opened. The open file is kept until the copy counts, so
/// its inode cannot go to another file in the meantime, and the end of the copy can prove that
/// the name still names it.
struct File {
    directory: usize,
    name: OsString,
    relative: PathBuf,
    opened: Option<std::fs::File>,
}

/// How a listing treats what it finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Snapshot {
    /// The store: each directory and file is opened as the listing finds it and held, and one that
    /// is not the entry that the listing found refuses the backup.
    Kept,
    /// The rest of `pki/`: no lock orders it against its writers, so each file is read by its name
    /// when its turn comes, as it is then, as the backup always did.
    Loose,
}

/// What [`copy`] found that the caller tells the operator.
#[derive(Debug, Default)]
pub(super) struct Copied {
    /// The paths of the names in `pki/` that spell the store of the certificate that the node makes
    /// in another case and are not that store, which the archive does not carry.
    pub left_out: Vec<PathBuf>,
    /// The same for the store of the client identity of transfers. The copy logs each.
    pub transfer_client_left_out: Vec<PathBuf>,
    /// The path of `pki/acme/current` where the archive holds a copy of the ACME store in which it
    /// names no whole certificate ([`super::acme::copy`]).
    pub acme_unserved: Option<PathBuf>,
}

/// Copy `pki/` of `state_root`: give `each` the path in the archive and the bytes of each regular
/// file, those of the ACME store after the rest, and those of each held store last, in the order of
/// [`HELD`], with no file `lock` at the top of a store.
///
/// The lock of a store is held shared from before its listing to after its last read, waiting for
/// a change that holds it, and `waiting` runs once for each store, before its first wait. A store
/// with no lock file is refused beside a running server, and copied with no hold where the server
/// is stopped.
pub(super) fn copy(
    state_root: &Path,
    server: Server,
    waiting: &mut dyn FnMut(&Path),
    each: &mut Each<'_>,
) -> Result<Copied, StoreError> {
    let pki_path = state_root.join("pki");
    let root = crate::flock::directory(state_root)?;
    // The caller found `pki/`, so one that is gone now moved.
    let pki =
        open_directory(&root, OsStr::new("pki"), &pki_path)?.ok_or_else(|| pki_moved(&pki_path))?;
    hooks::pki();
    super::acme::hooks::walking();
    let mut secrets = vec![Directory {
        handle: pki,
        parent: None,
        name: OsString::from("pki"),
        relative: PathBuf::from("pki"),
    }];
    // The rest of `pki/` first. No lock holds it, so a file that a writer replaced since the
    // listing is read as it is now, as the backup always did.
    // The listing finds the ACME store, under any case of its name where the volume ignores case,
    // skips it, and [`super::acme::copy`] copies it once, as `pki/acme`.
    let mut acme = None;
    let tops = HELD.map(|held| held.directory);
    let (files, skipped) = list(
        &mut secrets,
        state_root,
        &tops,
        Some(&mut acme),
        Snapshot::Loose,
        HELD[0].noun,
    )?;
    for file in &files {
        let shown = state_root.join(&file.relative);
        let bytes = read(&secrets[file.directory].handle, &file.name, &shown)?;
        each(&file.relative, &bytes)?;
    }
    let pki = &secrets[0].handle;
    let acme_unserved = match &acme {
        Some(store) => super::acme::copy(pki, store, state_root, each)?,
        None => None,
    };
    hooks::store();
    let mut copied = Copied {
        acme_unserved,
        ..Copied::default()
    };
    for held in &HELD {
        let left_out = copy_held(
            &root, pki, state_root, &skipped, held, server, waiting, each,
        )?;
        match held.directory {
            DIRECTORY => copied.left_out = left_out,
            _ => {
                for path in &left_out {
                    tracing::warn!(
                        path = %path.display(),
                        "a name in pki is the name of the store of the client identity of \
                         transfers in another case, and is not that store, so the archive does \
                         not carry it"
                    );
                }
                copied.transfer_client_left_out = left_out;
            }
        }
    }
    Ok(copied)
}

/// Copy the store `held` of `pki`, where it is there, under its lock held shared from before its
/// listing to after its last read, and give the names of `skipped` that spell the store in another
/// case and are not the store.
#[allow(clippy::too_many_arguments)]
fn copy_held(
    root: &OwnedFd,
    pki: &OwnedFd,
    state_root: &Path,
    skipped: &[OsString],
    held: &Held,
    server: Server,
    waiting: &mut dyn FnMut(&Path),
    each: &mut Each<'_>,
) -> Result<Vec<PathBuf>, StoreError> {
    let pki_path = state_root.join("pki");
    let store_path = pki_path.join(held.directory);
    let spelled: Vec<&OsString> = skipped
        .iter()
        .filter(|name| {
            name.as_bytes()
                .eq_ignore_ascii_case(held.directory.as_bytes())
        })
        .collect();
    let store = match open_directory(pki, OsStr::new(held.directory), &store_path)? {
        Some(store) => Some(store),
        // The listing found the store under its own name, and it is gone now.
        None if spelled.iter().any(|name| *name == held.directory) => {
            return Err(moved(&store_path, held.noun));
        }
        None => None,
    };
    // A skipped name is the store where it is the same directory, as on a volume that ignores
    // case. Any other is a directory of its own, which the archive does not carry.
    let left_out: Vec<PathBuf> = spelled
        .iter()
        .filter(|name| !store.as_ref().is_some_and(|store| names(pki, name, store)))
        .map(|name| pki_path.join(name))
        .collect();
    let Some(store) = store else {
        // With no store, `pki/` is still the directory that the copy read, as on a node with ACME
        // alone.
        if !names(root, OsStr::new("pki"), pki) {
            return Err(pki_moved(&pki_path));
        }
        return Ok(left_out);
    };
    let lock_path = store_path.join(LOCK);
    let mut told = false;
    let hold = match crate::flock::hold_in(
        Place {
            directory: store.as_fd(),
            shown: &store_path,
        },
        held.lock,
        Hold::Shared,
        // A hold opens the name again where another file took it while it waited, and can wait
        // for that one too: one wait, so one word of it.
        &mut || {
            if !told {
                told = true;
                waiting(&lock_path);
            }
        },
    )? {
        Found::Held(file) => Some(file),
        Found::Missing if server == Server::Running => {
            return Err(missing(&lock_path, held.noun));
        }
        Found::Missing => None,
        // A hold that waits is never busy.
        Found::Busy => return Err(StoreError::Owned { path: lock_path }),
    };
    still(root, pki, &pki_path, &store, &store_path, held)?;
    hooks::listing();
    let mut directories = vec![Directory {
        handle: store,
        parent: None,
        name: OsString::from(held.directory),
        relative: Path::new("pki").join(held.directory),
    }];
    let (files, _locks) = list(
        &mut directories,
        state_root,
        &[LOCK],
        None,
        Snapshot::Kept,
        held.noun,
    )?;
    for file in &files {
        hooks::reading(&file.relative);
        // A lock that another file replaced holds no change off, so no read goes on past it.
        locked(&directories[0].handle, hold.as_ref(), &lock_path, held.noun)?;
        let shown = state_root.join(&file.relative);
        // The bytes of the file that the listing opened, whatever its name names now.
        let mut bytes = Vec::new();
        file.opened
            .as_ref()
            .ok_or_else(|| moved(&shown, held.noun))?
            .read_to_end(&mut bytes)
            .map_err(|error| StoreError::unopenable(&shown, &error))?;
        each(&file.relative, &bytes)?;
    }
    // Before the copy counts: the lock, `pki/`, the store, each directory and each file are still
    // what the listing found, so the archive holds one state of the store.
    locked(&directories[0].handle, hold.as_ref(), &lock_path, held.noun)?;
    still(
        root,
        pki,
        &pki_path,
        &directories[0].handle,
        &store_path,
        held,
    )?;
    for directory in &directories {
        if let Some(parent) = directory.parent
            && !names(
                &directories[parent].handle,
                &directory.name,
                &directory.handle,
            )
        {
            return Err(moved(&state_root.join(&directory.relative), held.noun));
        }
    }
    for file in &files {
        let named = statat(&directories[file.directory].handle, &file.name);
        let opened = file
            .opened
            .as_ref()
            .and_then(|opened| rustix::fs::fstat(opened).ok());
        if !matches!((named, opened), (Some(named), Some(opened)) if same(&named, &opened)) {
            return Err(moved(&state_root.join(&file.relative), held.noun));
        }
    }
    drop(hold);
    Ok(left_out)
}

/// Each regular file under `directories[0]`, sorted by its path, with the names at its top that
/// spell one of `tops` in any case, which are left out and not entered. Each directory found is
/// opened under its parent with no link followed and pushed onto `directories`. A link and an entry
/// that is neither a file nor a directory are skipped, as the walk of the other secrets skips them.
///
/// For `pki/`, `tops` are the held stores, which the caller copies under their locks. For a store,
/// it is the lock, because a volume that ignores case takes `LOCK` as the lock. A directory
/// at the top that is the ACME store ([`super::acme::is_store`]) is not entered either, and where
/// `acme` asks for it, its `stat` goes there. With
/// [`Snapshot::Kept`], each entry is opened as it is found, and an open that finds another entry
/// than the `stat` before it refuses.
fn list(
    directories: &mut Vec<Directory>,
    state_root: &Path,
    tops: &[&str],
    mut acme: Option<&mut Option<Stat>>,
    snapshot: Snapshot,
    noun: &str,
) -> Result<(Vec<File>, Vec<OsString>), StoreError> {
    use rustix::fs::FileType;
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    let mut next = 0;
    while next < directories.len() {
        let shown = state_root.join(&directories[next].relative);
        let listed = |error: rustix::io::Errno| StoreError::unopenable(&shown, &error);
        let mut found = Vec::new();
        for entry in rustix::fs::Dir::read_from(&directories[next].handle).map_err(listed)? {
            let entry = entry.map_err(listed)?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes()).to_os_string();
            if name == "." || name == ".." {
                continue;
            }
            if next == 0
                && tops
                    .iter()
                    .any(|top| name.as_bytes().eq_ignore_ascii_case(top.as_bytes()))
            {
                skipped.push(name);
                continue;
            }
            found.push(name);
        }
        for name in found {
            let relative = directories[next].relative.join(&name);
            let shown = state_root.join(&relative);
            let stat = rustix::fs::statat(
                &directories[next].handle,
                name.as_os_str(),
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|error| StoreError::unopenable(&shown, &error))?;
            let kind = FileType::from_raw_mode(stat.st_mode);
            if next == 0
                && kind == FileType::Directory
                && let Some(acme) = acme.as_deref_mut()
                && super::acme::is_store(
                    &directories[0].handle,
                    &name,
                    &stat,
                    &state_root.join(&directories[0].relative),
                )?
            {
                *acme = Some(stat);
                continue;
            }
            if snapshot == Snapshot::Kept {
                hooks::opening(&relative);
            }
            match kind {
                FileType::RegularFile => {
                    let opened = match snapshot {
                        Snapshot::Kept => Some(open_file(
                            &directories[next].handle,
                            &name,
                            &shown,
                            &stat,
                            noun,
                        )?),
                        Snapshot::Loose => None,
                    };
                    files.push(File {
                        directory: next,
                        name,
                        relative,
                        opened,
                    });
                }
                FileType::Directory => {
                    let handle = open_directory(&directories[next].handle, &name, &shown)?
                        .ok_or_else(|| moved(&shown, noun))?;
                    if snapshot == Snapshot::Kept && !opens(&handle, &stat) {
                        return Err(moved(&shown, noun));
                    }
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
    Ok((files, skipped))
}

/// The directory `name` of `above`, opened with no link followed. `None` where it is missing.
fn open_directory(
    above: &OwnedFd,
    name: &OsStr,
    shown: &Path,
) -> Result<Option<OwnedFd>, StoreError> {
    use rustix::fs::{Mode, OFlags};
    match rustix::fs::openat(
        above,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(handle) => Ok(Some(handle)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => Err(StoreError::Unopenable {
            path: shown.to_path_buf(),
            problem: String::from("is a link or no directory, and a backup follows no link"),
        }),
        Err(error) => Err(StoreError::unopenable(shown, &error)),
    }
}

/// The bytes of the regular file `name` of `directory`, opened with no link followed and no wait,
/// as it is now.
fn read(directory: &OwnedFd, name: &OsStr, shown: &Path) -> Result<Vec<u8>, StoreError> {
    let handle = open_regular(directory, name, shown).map_err(|error| match error {
        Opened::Link => StoreError::Unopenable {
            path: shown.to_path_buf(),
            problem: String::from("is a link, and a backup follows no link"),
        },
        Opened::Other => StoreError::Unopenable {
            path: shown.to_path_buf(),
            problem: String::from("is not a regular file, and a backup reads none other"),
        },
        Opened::Failed(error) => error,
    })?;
    let mut bytes = Vec::new();
    std::fs::File::from(handle)
        .read_to_end(&mut bytes)
        .map_err(|error| StoreError::unopenable(shown, &error))?;
    Ok(bytes)
}

/// The regular file `name` of `directory` in the store, opened, where it is the file of `found`,
/// the `stat` of the listing. Any other entry under the name is a change since.
fn open_file(
    directory: &OwnedFd,
    name: &OsStr,
    shown: &Path,
    found: &Stat,
    noun: &str,
) -> Result<std::fs::File, StoreError> {
    let handle = open_regular(directory, name, shown).map_err(|error| match error {
        Opened::Link | Opened::Other => moved(shown, noun),
        Opened::Failed(error) => error,
    })?;
    if !opens(&handle, found) {
        return Err(moved(shown, noun));
    }
    Ok(std::fs::File::from(handle))
}

/// Why [`open_regular`] gave no file.
pub(super) enum Opened {
    /// The name is a link, or nothing.
    Link,
    /// The name is not a regular file.
    Other,
    /// The open or its `fstat` failed.
    Failed(StoreError),
}

/// The regular file `name` of `directory`, opened with no link followed and no wait.
pub(super) fn open_regular(
    directory: &OwnedFd,
    name: &OsStr,
    shown: &Path,
) -> Result<OwnedFd, Opened> {
    use rustix::fs::{FileType, Mode, OFlags};
    let handle = rustix::fs::openat(
        directory,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| match error {
        rustix::io::Errno::LOOP | rustix::io::Errno::NOENT => Opened::Link,
        error => Opened::Failed(StoreError::unopenable(shown, &error)),
    })?;
    let stat = rustix::fs::fstat(&handle)
        .map_err(|error| Opened::Failed(StoreError::unopenable(shown, &error)))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(Opened::Other);
    }
    Ok(handle)
}

/// Whether the open `handle` is the file of `found`.
pub(super) fn opens(handle: &impl std::os::fd::AsFd, found: &Stat) -> bool {
    rustix::fs::fstat(handle).is_ok_and(|opened| same(&opened, found))
}

/// The `stat` of `name` of `directory`, with no link followed, or `None` where it fails.
pub(super) fn statat(directory: &OwnedFd, name: &OsStr) -> Option<Stat> {
    rustix::fs::statat(directory, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW).ok()
}

/// Whether two `stat`s are of one file.
pub(super) fn same(a: &Stat, b: &Stat) -> bool {
    (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
}

/// Whether `name` of `above`, with no link followed, is the open file `opened`.
pub(super) fn names(above: &OwnedFd, name: &OsStr, opened: &OwnedFd) -> bool {
    match (statat(above, name), rustix::fs::fstat(opened)) {
        (Some(named), Ok(held)) => same(&named, &held),
        _ => false,
    }
}

/// Refuse where the lock of `store` no longer names the file that `held` locked: a change can then
/// hold the new file and run while the copy goes on. Nothing to check with no hold.
fn locked(
    store: &OwnedFd,
    held: Option<&OwnedFd>,
    lock_path: &Path,
    noun: &str,
) -> Result<(), StoreError> {
    match held {
        Some(held) if !names(store, OsStr::new(LOCK), held) => Err(moved(lock_path, noun)),
        _ => Ok(()),
    }
}

/// Refuse where `pki` of the state root, or the store in it, is no longer the directory opened.
fn still(
    root: &OwnedFd,
    pki: &OwnedFd,
    pki_path: &Path,
    store: &OwnedFd,
    store_path: &Path,
    held: &Held,
) -> Result<(), StoreError> {
    if !names(root, OsStr::new("pki"), pki) {
        return Err(pki_moved(pki_path));
    }
    if !names(pki, OsStr::new(held.directory), store) {
        return Err(moved(store_path, held.noun));
    }
    Ok(())
}

/// The refusal where something of the store moved while the backup copied it.
fn moved(path: &Path, noun: &str) -> StoreError {
    StoreError::Unopenable {
        path: path.to_path_buf(),
        problem: format!(
            "changed while the backup copied {noun}, and only the server changes it, under its \
             lock. The archive would not hold one state of the store, so none was written. Run \
             the backup again"
        ),
    }
}

/// The refusal where `pki/` itself is no longer the directory that the backup opened, with the
/// store of the certificate that the node makes or without it.
fn pki_moved(path: &Path) -> StoreError {
    StoreError::Unopenable {
        path: path.to_path_buf(),
        problem: String::from(
            "changed while the backup copied it: pki/ under the state root is no longer the \
             directory that the backup opened, and only the server changes what is in it. The \
             archive would hold part of one directory and part of another, so none was written. \
             Run the backup again",
        ),
    }
}

/// The refusal where the store has no lock file beside a running server.
fn missing(path: &Path, noun: &str) -> StoreError {
    StoreError::Unopenable {
        path: path.to_path_buf(),
        problem: format!(
            "is missing, so nothing holds the store of {noun} still while a backup beside the \
             running server copies it. The server makes the file when it changes the store. Run \
             the backup again, and where the file is still missing, stop the server and run the \
             backup then"
        ),
    }
}

/// The points of the copy where a test of this crate or of `tadoru` runs something, on the thread
/// of the backup. Only a build with debug assertions and the tests, or the feature `test-support`,
/// has them.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub mod hooks {
    use std::cell::RefCell;
    use std::path::Path;

    /// A point of the copy.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Point<'a> {
        /// Right after the open of `pki/`, before its listing.
        Pki,
        /// Right after the rest of `pki/` is read, before the open of the store.
        Store,
        /// Right before the listing of the store, after the hold of the lock.
        Listing,
        /// Right before the read of the file of the store at this path of the archive.
        Reading(&'a Path),
        /// In the listing of the store, between the `stat` of the entry at this path of the archive
        /// and its open.
        Opening(&'a Path),
    }

    /// What a test runs at each point.
    pub type Run = Box<dyn FnMut(Point<'_>)>;

    thread_local! {
        static RUN: RefCell<Option<Run>> = const { RefCell::new(None) };
    }

    /// Run `run` at each point of each copy on this thread, or nothing with `None`.
    pub fn run_at(run: Option<Run>) {
        RUN.with(|cell| *cell.borrow_mut() = run);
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

    pub(super) fn pki() {
        reached(Point::Pki);
    }

    pub(super) fn store() {
        reached(Point::Store);
    }

    pub(super) fn listing() {
        reached(Point::Listing);
    }

    pub(super) fn reading(path: &Path) {
        reached(Point::Reading(path));
    }

    pub(super) fn opening(path: &Path) {
        reached(Point::Opening(path));
    }
}

/// No points outside the builds of the tests.
#[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
mod hooks {
    pub(super) fn pki() {}

    pub(super) fn store() {}

    pub(super) fn listing() {}

    pub(super) fn reading(_: &std::path::Path) {}

    pub(super) fn opening(_: &std::path::Path) {}
}

// Its tests run the points of the copy, which only a build with debug assertions has.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "transfer_client_tests.rs"]
mod transfer_client_tests;
