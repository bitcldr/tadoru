//! The parts of the build that touch the disk: the walk of the console that `just build-console` built
//! and the writer of `files.rs` (`docs/10-web-console/01-console-listener.md`). `build.rs` takes this file with
//! `#[path]`, as it takes `check.rs`, and the library compiles it only for its tests.
//!
//! The walk lists every entry before it reads a body. It holds the bounds of `check` on that list:
//! 4096 files and directories together, and 64 MiB by the sizes of the metadata. It keeps a list of
//! the directories still to read, so a deep tree cannot overflow the stack.
//!
//! On Unix it follows no link at any step (ADR-030). It holds the root open, and opens each
//! directory and each file relative to the directory above it, with `O_NOFOLLOW`. A file opens
//! with `O_NONBLOCK` too, so a pipe swapped in never makes it wait. Besides the root, it holds at
//! most three directories open at once, so a wide tree cannot use up the descriptors. It opens each
//! directory again from the root when it reads it. A path under the root is at most 512 bytes, as
//! `check` wants it, which bounds the depth.
//!
//! Three limits of ADR-030 stay. The path of the root is resolved once, and `O_NOFOLLOW` covers
//! only its last part, so a link above it points the walk elsewhere. A hard link reads its target,
//! because it is that file under a second name. A mount under the root redirects the walk.

use std::ffi::OsString;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

use crate::check::{Checked, MAX_BYTES, MAX_FILES, MAX_NAME, Refusal};

/// One directory of the listing: the names from the root down to it, and its path under the root.
struct Directory {
    names: Vec<OsString>,
    path: Vec<u8>,
}

/// One regular file of the listing, before its body is read.
struct Found {
    directory: usize,
    name: OsString,
    /// The path under the root, with `/` between segments, as the bytes of the file system.
    path: Vec<u8>,
    len: u64,
    id: os::Id,
}

/// What `list` saw under the root, and the root, held open until `read` is done.
pub struct Listing {
    root: os::Handle,
    shown: String,
    directories: Vec<Directory>,
    files: Vec<Found>,
}

impl Listing {
    /// How many files the listing holds.
    pub fn count(&self) -> usize {
        self.files.len()
    }
}

/// The kind of one entry, as the listing saw it, without following a link.
enum Kind {
    File(u64, os::Id),
    Directory,
    Link,
    Other,
}

/// Why one step of the walk did not open.
enum Fail {
    Missing,
    Link,
    NotDirectory,
    /// More names than the bound has room for.
    Entries,
    Io(String),
}

/// Takes at most `room` names, and fails at the first one past it, so a huge directory is never
/// read whole.
fn take(
    names: impl Iterator<Item = Result<OsString, Fail>>,
    room: usize,
) -> Result<Vec<OsString>, Fail> {
    let mut taken = Vec::new();
    for name in names {
        if taken.len() == room {
            return Err(Fail::Entries);
        }
        taken.push(name?);
    }
    Ok(taken)
}

/// The directory that `TADORU_CONSOLE_DIR` names, or `console/out/` of the repository where it is
/// unset or empty. The repository is the directory two levels above the crate, `manifest`. It is
/// found by its parents, not by `../..`, because `list` refuses a root with a `..` segment. A
/// relative `TADORU_CONSOLE_DIR` is refused, because cargo runs the build script in the directory
/// of the crate, where nobody expects it to count from.
pub fn console_dir(manifest: &Path, named: Option<OsString>) -> Result<PathBuf, Refusal> {
    match named {
        Some(dir) if !dir.is_empty() => {
            let dir = PathBuf::from(dir);
            match dir.is_absolute() {
                true => Ok(dir),
                false => Err(Refusal::Relative {
                    named: dir.to_string_lossy().into_owned(),
                }),
            }
        }
        _ => match manifest.parent().and_then(Path::parent) {
            Some(repository) => Ok(repository.join("console").join("out")),
            None => Err(Refusal::Read {
                path: manifest.to_string_lossy().into_owned(),
                error: "CARGO_MANIFEST_DIR has no directory two levels above it".to_owned(),
            }),
        },
    }
}

/// Lists the files under `root`. A link, or anything that is not a regular file or a directory,
/// fails, and so does a count or a size past the bounds.
pub fn list(root: &Path) -> Result<Listing, Refusal> {
    let shown = root.to_string_lossy().into_owned();
    let Some(text) = root.to_str() else {
        return Err(Refusal::Name {
            path: shown,
            rule: "is not UTF-8",
        });
    };
    // The parts drop a `.` after the first segment and each trailing `/`, so `link/.` opens the
    // link itself, which `O_NOFOLLOW` refuses. A `..` makes the kernel resolve the segment before
    // it, which `O_NOFOLLOW` on the last segment does not cover, so a root with one is refused.
    if root.components().any(|part| part == Component::ParentDir) {
        return Err(Refusal::Name {
            path: shown,
            rule: "has a `..` segment, which the build does not resolve",
        });
    }
    if text.is_empty() {
        return Err(Refusal::NoDirectory { path: shown });
    }
    let parts: PathBuf = root.components().collect();
    let root = os::open_root(&parts).map_err(|fail| match fail {
        Fail::Missing | Fail::NotDirectory => Refusal::NoDirectory {
            path: shown.clone(),
        },
        Fail::Entries => Refusal::Entries,
        Fail::Link => Refusal::Link {
            path: shown.clone(),
        },
        Fail::Io(error) => Refusal::Read {
            path: shown.clone(),
            error,
        },
    })?;
    let mut listing = Listing {
        root,
        shown,
        directories: vec![Directory {
            names: Vec::new(),
            path: Vec::new(),
        }],
        files: Vec::new(),
    };
    let (mut entries, mut bytes) = (0usize, 0u64);
    let mut at = 0;
    while at < listing.directories.len() {
        let opened = listing.open(at)?;
        let handle = opened.as_ref().unwrap_or(&listing.root);
        let mut names =
            os::names(handle, MAX_FILES - entries).map_err(|e| listing.refuse(at, None, e))?;
        entries += names.len();
        // Vite writes no empty directory. An empty one is a directory that was removed while the
        // walk read it, as macOS lists it, or one that was emptied by hand.
        if at > 0 && names.is_empty() {
            return Err(Refusal::Empty {
                path: String::from_utf8_lossy(&listing.directories[at].path).into_owned(),
            });
        }
        names.sort();
        for name in names {
            let directory = &listing.directories[at];
            let mut path = directory.path.clone();
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(name.as_encoded_bytes());
            let shown = String::from_utf8_lossy(&path).into_owned();
            if path.len() > MAX_NAME {
                return Err(Refusal::Name {
                    path: shown,
                    rule: "is longer than 512 bytes",
                });
            }
            match os::kind(handle, &name).map_err(|e| listing.refuse(at, Some(&name), e))? {
                Kind::Link => return Err(Refusal::Link { path: shown }),
                Kind::Other => return Err(Refusal::Special { path: shown }),
                Kind::Directory => {
                    let mut names = directory.names.clone();
                    names.push(name);
                    listing.directories.push(Directory { names, path });
                }
                Kind::File(len, id) => {
                    bytes = bytes.saturating_add(len);
                    if bytes > MAX_BYTES as u64 {
                        let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
                        return Err(Refusal::TooLarge { bytes });
                    }
                    listing.files.push(Found {
                        directory: at,
                        name,
                        path,
                        len,
                        id,
                    });
                }
            }
        }
        at += 1;
    }
    Ok(listing)
}

impl Listing {
    /// Opens directory `at` again from the root, one name at a time. `None` is the root itself.
    fn open(&self, at: usize) -> Result<Option<os::Handle>, Refusal> {
        let names = &self.directories[at].names;
        let mut opened: Option<os::Handle> = None;
        for (step, name) in names.iter().enumerate() {
            let above = opened.as_ref().unwrap_or(&self.root);
            let next = os::open_under(above, name).map_err(|fail| {
                let path = names[..=step].join(std::ffi::OsStr::new("/"));
                let path = path.to_string_lossy().into_owned();
                match fail {
                    Fail::Link => Refusal::Link { path },
                    Fail::Io(error) => Refusal::Read { path, error },
                    Fail::Entries => Refusal::Entries,
                    Fail::Missing | Fail::NotDirectory => Refusal::Unstable { path },
                }
            })?;
            opened = Some(next);
        }
        Ok(opened)
    }

    /// The refusal of a failed step in directory `at`, or of its entry `name`.
    fn refuse(&self, at: usize, name: Option<&OsString>, fail: Fail) -> Refusal {
        let mut path = self.directories[at].path.clone();
        if let Some(name) = name {
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(name.as_encoded_bytes());
        }
        let path = match path.is_empty() {
            true => self.shown.clone(),
            false => String::from_utf8_lossy(&path).into_owned(),
        };
        match fail {
            Fail::Link => Refusal::Link { path },
            Fail::Io(error) => Refusal::Read { path, error },
            Fail::Entries => Refusal::Entries,
            Fail::Missing | Fail::NotDirectory => Refusal::Unstable { path },
        }
    }
}

/// Each file that the walk read: its path under the root, as bytes, and its body.
pub type Bodies = Vec<(Vec<u8>, Vec<u8>)>;

/// Reads the body of each file, no more bytes than its metadata gave. A file that is no longer the
/// one the listing saw, whose size changed, or whose times of change moved during the read, fails.
/// So a rewrite of the same length fails too, where the clock of the file system tells the two
/// times apart. A file system with coarse times can miss a rewrite within one tick.
pub fn read(listing: Listing) -> Result<Bodies, Refusal> {
    let mut bodies = Vec::with_capacity(listing.files.len());
    let mut held: Option<(usize, Option<os::Handle>)> = None;
    for found in &listing.files {
        if held.as_ref().is_none_or(|(at, _)| *at != found.directory) {
            held = Some((found.directory, listing.open(found.directory)?));
        }
        let handle = match &held {
            Some((_, Some(handle))) => handle,
            _ => &listing.root,
        };
        let file = os::open_file(handle, &found.name, &found.id)
            .map_err(|fail| listing.refuse(found.directory, Some(&found.name), fail))?;
        bodies.push((found.path.clone(), read_open(&file, found)?));
    }
    Ok(bodies)
}

/// Reads the body of one open file. It compares the file with the listing again after the read,
/// so a write between the open and the end of the read fails too.
fn read_open(file: &fs::File, found: &Found) -> Result<Vec<u8>, Refusal> {
    let shown = || String::from_utf8_lossy(&found.path).into_owned();
    let mut body = Vec::with_capacity(usize::try_from(found.len).unwrap_or(0));
    file.take(found.len.saturating_add(1))
        .read_to_end(&mut body)
        .map_err(|e| read_error(&shown(), &e))?;
    if body.len() as u64 != found.len || !os::unchanged(file, &found.id) {
        return Err(Refusal::Unstable { path: shown() });
    }
    Ok(body)
}

#[cfg(unix)]
mod os {
    use std::ffi::{OsStr, OsString};
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;

    use super::{Fail, Kind};

    pub type Handle = OwnedFd;
    /// The device and the inode, which name one file, and its times of change: the seconds and
    /// the nanoseconds of the last write, and of the last change of its inode.
    pub type Id = (rustix::fs::Dev, u64, [i64; 4]);

    const DIRECTORY: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    fn fail(errno: Errno) -> Fail {
        match errno {
            Errno::NOENT => Fail::Missing,
            Errno::LOOP => Fail::Link,
            Errno::NOTDIR => Fail::NotDirectory,
            other => Fail::Io(std::io::Error::from(other).to_string()),
        }
    }

    // The types of `st_ino` and of the times differ between the backends of rustix.
    #[allow(clippy::unnecessary_cast)]
    fn id(stat: &rustix::fs::Stat) -> Id {
        let times = [
            stat.st_mtime as i64,
            stat.st_mtime_nsec as i64,
            stat.st_ctime as i64,
            stat.st_ctime_nsec as i64,
        ];
        (stat.st_dev, stat.st_ino as u64, times)
    }

    /// A directory that did not open as one. With `O_DIRECTORY`, macOS answers `ENOTDIR` for a
    /// link, so a second look without following it tells a link from a file.
    fn not_directory<Fd: rustix::fd::AsFd>(above: Fd, name: &OsStr, errno: Errno) -> Fail {
        match errno {
            Errno::NOTDIR | Errno::LOOP => {
                match rustix::fs::statat(above, name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => {
                        Fail::Link
                    }
                    _ => Fail::NotDirectory,
                }
            }
            other => fail(other),
        }
    }

    pub fn open_root(root: &Path) -> Result<Handle, Fail> {
        rustix::fs::open(root, DIRECTORY, Mode::empty())
            .map_err(|errno| not_directory(rustix::fs::CWD, root.as_os_str(), errno))
    }

    pub fn open_under(above: &Handle, name: &OsStr) -> Result<Handle, Fail> {
        rustix::fs::openat(above, name, DIRECTORY, Mode::empty())
            .map_err(|errno| not_directory(above, name, errno))
    }

    /// The names of a directory, at most `room` of them: one more fails at once, so a huge
    /// directory is never read whole. On macOS, a directory removed after it was opened can list
    /// as empty where Linux fails. `list` refuses an empty directory under the root, so such a
    /// directory fails the build rather than drop its files without a word.
    pub fn names(directory: &Handle, room: usize) -> Result<Vec<OsString>, Fail> {
        let entries = rustix::fs::Dir::read_from(directory).map_err(fail)?;
        let names = entries.filter_map(|entry| match entry {
            Err(errno) => Some(Err(fail(errno))),
            Ok(entry) => {
                let name = OsStr::from_bytes(entry.file_name().to_bytes());
                (name != "." && name != "..").then(|| Ok(name.to_os_string()))
            }
        });
        super::take(names, room)
    }

    pub fn kind(directory: &Handle, name: &OsStr) -> Result<Kind, Fail> {
        let stat = rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW).map_err(fail)?;
        Ok(match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => {
                Kind::File(u64::try_from(stat.st_size).unwrap_or(0), id(&stat))
            }
            FileType::Directory => Kind::Directory,
            FileType::Symlink => Kind::Link,
            _ => Kind::Other,
        })
    }

    /// Opens a file that must still be the regular file the listing saw.
    pub fn open_file(directory: &Handle, name: &OsStr, listed: &Id) -> Result<std::fs::File, Fail> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = rustix::fs::openat(directory, name, flags, Mode::empty()).map_err(fail)?;
        let stat = rustix::fs::fstat(&fd).map_err(fail)?;
        match FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile && id(&stat) == *listed
        {
            true => Ok(std::fs::File::from(fd)),
            false => Err(Fail::Missing),
        }
    }

    /// Whether the open file is still the one the listing saw, with the same times of change.
    pub fn unchanged(file: &std::fs::File, listed: &Id) -> bool {
        rustix::fs::fstat(file).is_ok_and(|stat| id(&stat) == *listed)
    }
}

/// Without the calls of ADR-030 this walk checks each entry by path and then opens it by path, so
/// a link swapped in between the two is followed. The server is built for Unix, and this says so
/// rather than pretending.
#[cfg(not(unix))]
mod os {
    use std::ffi::{OsStr, OsString};
    use std::path::{Path, PathBuf};

    use super::{Fail, Kind};

    pub type Handle = PathBuf;
    pub type Id = ();

    fn fail(error: std::io::Error) -> Fail {
        match error.kind() {
            std::io::ErrorKind::NotFound => Fail::Missing,
            _ => Fail::Io(error.to_string()),
        }
    }

    fn directory(path: PathBuf) -> Result<Handle, Fail> {
        match std::fs::symlink_metadata(&path).map_err(fail)? {
            found if found.file_type().is_symlink() => Err(Fail::Link),
            found if found.is_dir() => Ok(path),
            _ => Err(Fail::NotDirectory),
        }
    }

    pub fn open_root(root: &Path) -> Result<Handle, Fail> {
        directory(root.to_path_buf())
    }

    pub fn open_under(above: &Handle, name: &OsStr) -> Result<Handle, Fail> {
        directory(above.join(name))
    }

    pub fn names(directory: &Handle, room: usize) -> Result<Vec<OsString>, Fail> {
        let entries = std::fs::read_dir(directory).map_err(fail)?;
        super::take(
            entries.map(|entry| entry.map(|entry| entry.file_name()).map_err(fail)),
            room,
        )
    }

    pub fn kind(directory: &Handle, name: &OsStr) -> Result<Kind, Fail> {
        let found = std::fs::symlink_metadata(directory.join(name)).map_err(fail)?;
        let kind = found.file_type();
        Ok(match () {
            () if kind.is_symlink() => Kind::Link,
            () if kind.is_dir() => Kind::Directory,
            () if kind.is_file() => Kind::File(found.len(), ()),
            () => Kind::Other,
        })
    }

    pub fn open_file(
        directory: &Handle,
        name: &OsStr,
        _listed: &Id,
    ) -> Result<std::fs::File, Fail> {
        let file = std::fs::File::open(directory.join(name)).map_err(fail)?;
        match file.metadata().map_err(fail)?.is_file() {
            true => Ok(file),
            false => Err(Fail::Missing),
        }
    }

    pub fn unchanged(_file: &std::fs::File, _listed: &Id) -> bool {
        true
    }
}

/// The line that `build.rs` prints for a refusal of the console at `root`. A refusal that names a
/// path under the root gets the root in front, so the line says which console it is about. The
/// two that name the root or the variable already say it.
pub fn in_root(root: &Path, refusal: &Refusal) -> String {
    match refusal {
        Refusal::NoDirectory { .. } | Refusal::Relative { .. } => refusal.to_string(),
        _ => format!("the console in {:?}: {refusal}", root.to_string_lossy()),
    }
}

fn read_error(path: &str, error: &std::io::Error) -> Refusal {
    Refusal::Read {
        path: path.to_owned(),
        error: error.to_string(),
    }
}

fn write_error(path: &Path, error: &std::io::Error) -> Refusal {
    Refusal::Write {
        path: path.to_string_lossy().into_owned(),
        error: error.to_string(),
    }
}

/// Writes each checked body to `<out>/console/<index>` and `files.rs` beside it. `files.rs`
/// embeds the copies, not the files of the console directory, so a file that changes after the
/// check cannot reach the binary.
pub fn write(checked: &Checked<'_>, out: &Path) -> Result<(), Refusal> {
    let copies = out.join("console");
    let Some(text) = copies.to_str() else {
        return Err(Refusal::Name {
            path: copies.to_string_lossy().into_owned(),
            rule: "is not UTF-8",
        });
    };
    match fs::remove_dir_all(&copies) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(write_error(&copies, &e)),
        _ => {}
    }
    fs::create_dir_all(&copies).map_err(|e| write_error(&copies, &e))?;
    for (index, file) in checked.files.iter().enumerate() {
        let copy = copies.join(index.to_string());
        fs::write(&copy, file.body).map_err(|e| write_error(&copy, &e))?;
    }
    let files = out.join("files.rs");
    fs::write(&files, table(checked, text)).map_err(|e| write_error(&files, &e))
}

/// The text of `files.rs`: the policy, the digest of the set, and one `File` per file in the order
/// of `checked`, which is by path, as `Files::new` needs it. A row is the path, the body, the type and the tag. The
/// tag is the first 16 hex digits of the SHA-256, in double quotes, as the value of `ETag`. The
/// debug format of a `str` is a valid string literal of Rust, so each value goes in with `{:?}`.
pub fn table(checked: &Checked<'_>, copies: &str) -> String {
    let mut text = String::from("// Written by build.rs from the checked console files.\n");
    text.push_str(&format!(
        "pub(crate) const POLICY: &str = {:?};\n",
        checked.policy.as_str()
    ));
    text.push_str(&format!(
        "pub(crate) const DIGEST: &str = {:?};\n",
        hex(&checked.digest)
    ));
    text.push_str("pub(crate) const FILES: &[crate::File] = &[\n");
    for (index, file) in checked.files.iter().enumerate() {
        text.push_str(&format!(
            "    crate::File {{ path: {:?}, body: include_bytes!({:?}), content_type: {:?}, \
             etag: {:?} }},\n",
            file.path,
            format!("{copies}/{index}"),
            file.content_type,
            format!("\"{}\"", hex(&file.sha256[..8])),
        ));
    }
    text.push_str("];\n");
    text
}

/// Lower case hexadecimal digits, two for each byte.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::check::check;

    /// Whether the tests run as root, which reads a file of mode 000. The test is then skipped, or
    /// fails under `TADORU_REQUIRE_WALK_TESTS=1`, as CI sets it.
    fn skipped_as_root() -> bool {
        if !rustix::process::geteuid().is_root() {
            return false;
        }
        let required = std::env::var("TADORU_REQUIRE_WALK_TESTS").is_ok_and(|v| v == "1");
        assert!(
            !required,
            "the test cannot make a file that root cannot read"
        );
        eprintln!("skipped: the test cannot make a file that root cannot read");
        true
    }

    fn walk(root: &Path) -> Result<Vec<(String, Vec<u8>)>, Refusal> {
        let mut files: Vec<(String, Vec<u8>)> = read(list(root)?)?
            .into_iter()
            .map(|(path, body)| (String::from_utf8(path).expect("UTF-8"), body))
            .collect();
        files.sort();
        Ok(files)
    }

    fn put(root: &Path, path: &str, body: &[u8]) {
        let full = root.join(path);
        fs::create_dir_all(full.parent().expect("a parent")).expect("the directories");
        fs::write(full, body).expect("the file");
    }

    /// A checked set of four files, one with `"` and `'` in its name.
    fn small() -> Checked<'static> {
        let hashes: &'static [u8] = br#"{"script-src": [], "style-src": []}"#;
        let files: [(&'static [u8], &'static [u8]); 4] = [
            (b"index.html", b"home"),
            (b"404.html", b"lost"),
            (b"csp-hashes.json", hashes),
            (b"a\"b'.js", b"js"),
        ];
        check(&files).expect("the files pass")
    }

    #[test]
    fn a_nested_tree_reads_into_names_under_the_root() {
        let root = tempfile::tempdir().expect("a directory");
        put(root.path(), "index.html", b"home");
        put(root.path(), "_next/static/x.js", b"js");
        put(root.path(), "ja/ページ/index.html", b"ja");
        assert_eq!(
            walk(root.path()),
            Ok(vec![
                ("_next/static/x.js".to_owned(), b"js".to_vec()),
                ("index.html".to_owned(), b"home".to_vec()),
                ("ja/ページ/index.html".to_owned(), b"ja".to_vec()),
            ])
        );
    }

    #[test]
    fn a_link_or_a_socket_fails_and_a_missing_root_names_the_command() {
        let root = tempfile::tempdir().expect("a directory");
        put(root.path(), "a/index.html", b"home");
        std::os::unix::fs::symlink("index.html", root.path().join("a/link.html")).expect("a link");
        assert_eq!(
            walk(root.path()),
            Err(Refusal::Link {
                path: "a/link.html".to_owned()
            })
        );
        fs::remove_file(root.path().join("a/link.html")).expect("the link goes");
        assert!(walk(root.path()).is_ok_and(|files| files.len() == 1));

        let _socket = std::os::unix::net::UnixListener::bind(root.path().join("s")).expect("bind");
        assert_eq!(
            walk(root.path()),
            Err(Refusal::Special {
                path: "s".to_owned()
            })
        );

        let missing = root.path().join("none");
        let error = walk(&missing).expect_err("no directory");
        assert_eq!(
            error,
            Refusal::NoDirectory {
                path: missing.to_string_lossy().into_owned()
            }
        );
        assert_eq!(
            error.to_string(),
            format!(
                "{:?} holds no console. Build it with `just build-console`, or name a built console in \
                 TADORU_CONSOLE_DIR",
                missing.to_string_lossy()
            )
        );
    }

    /// A file of mode 000 does not open, except for root. Each bound must fail with its own
    /// refusal, and not with that of the read, so the walk stops before it opens a body.
    #[test]
    fn the_bounds_stop_the_walk_before_it_reads_a_body() {
        if skipped_as_root() {
            return;
        }
        let root = tempfile::tempdir().expect("a directory");
        put(root.path(), "locked.js", b"x");
        let locked = root.path().join("locked.js");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("mode 000");
        // The file of mode 000, 4093 more, the directory and one file in it: 4096 entries.
        for n in 1..MAX_FILES - 2 {
            put(root.path(), &format!("f{n}.js"), b"");
        }
        put(root.path(), "d/last.js", b"");
        assert!(list(root.path()).is_ok_and(|found| found.count() == MAX_FILES - 1));
        put(root.path(), "d/past.js", b"");
        assert_eq!(list(root.path()).map(|_| ()), Err(Refusal::Entries));

        let root = tempfile::tempdir().expect("a directory");
        put(root.path(), "locked.js", b"x");
        let locked = root.path().join("locked.js");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("mode 000");
        let big = fs::File::create(root.path().join("big.js")).expect("a file");
        big.set_len(MAX_BYTES as u64 - 1).expect("a sparse file");
        assert!(list(root.path()).is_ok_and(|found| found.count() == 2));
        big.set_len(MAX_BYTES as u64).expect("one byte more");
        assert_eq!(
            list(root.path()).map(|_| ()),
            Err(Refusal::TooLarge {
                bytes: 64 * 1024 * 1024 + 1
            })
        );
    }

    #[test]
    fn a_file_that_changes_after_the_listing_fails() {
        let root = tempfile::tempdir().expect("a directory");
        put(root.path(), "a.js", b"one");
        let found = list(root.path()).expect("the listing");
        fs::write(root.path().join("a.js"), b"one two").expect("it grows");
        let grew = || Refusal::Unstable {
            path: "a.js".to_owned(),
        };
        assert_eq!(read(found).map(|_| ()), Err(grew()));

        let found = list(root.path()).expect("the listing");
        fs::write(root.path().join("a.js"), b"one").expect("it shrinks");
        assert_eq!(read(found).map(|_| ()), Err(grew()));

        let found = list(root.path()).expect("the listing");
        // Of the same size, so only the identity of the file tells.
        put(root.path(), "b.js", b"two");
        fs::rename(root.path().join("b.js"), root.path().join("a.js")).expect("another file");
        assert_eq!(read(found).map(|_| ()), Err(grew()));

        let found = list(root.path()).expect("the listing");
        assert_eq!(read(found), Ok(vec![(b"a.js".to_vec(), b"two".to_vec())]));
    }

    /// Runs `read` on a thread, so a read that waits for a writer fails the test, not hangs it.
    fn read_soon(listing: Listing) -> Result<(), Refusal> {
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || send.send(read(listing).map(|_| ())));
        receive
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the read does not wait")
    }

    #[test]
    fn a_pipe_or_a_link_swapped_in_after_the_listing_fails_at_once() {
        let unstable = |path: &str| Refusal::Unstable {
            path: path.to_owned(),
        };
        let link = |path: &str| Refusal::Link {
            path: path.to_owned(),
        };
        let root = tempfile::tempdir().expect("a directory");
        put(root.path(), "a.js", b"one");
        let listing = list(root.path()).expect("the listing");
        fs::remove_file(root.path().join("a.js")).expect("the file goes");
        // rustix has no `mkfifoat` on macOS, so the tool makes the pipe.
        let made = std::process::Command::new("mkfifo")
            .arg(root.path().join("a.js"))
            .status()
            .expect("mkfifo runs");
        assert!(made.success(), "mkfifo makes a pipe");
        assert_eq!(read_soon(listing), Err(unstable("a.js")));

        // The same file, by a link: only `O_NOFOLLOW` tells.
        let root = tempfile::tempdir().expect("a directory");
        put(root.path(), "a.js", b"one");
        let listing = list(root.path()).expect("the listing");
        fs::rename(root.path().join("a.js"), root.path().join("b.js")).expect("it moves");
        std::os::unix::fs::symlink("b.js", root.path().join("a.js")).expect("a link");
        assert_eq!(read_soon(listing), Err(link("a.js")));

        // A directory that the read opens again, now a link to the same directory.
        let root = tempfile::tempdir().expect("a directory");
        put(root.path(), "d/x.js", b"x");
        let listing = list(root.path()).expect("the listing");
        fs::rename(root.path().join("d"), root.path().join("e")).expect("it moves");
        std::os::unix::fs::symlink("e", root.path().join("d")).expect("a link");
        assert_eq!(read_soon(listing), Err(link("d")));
        fs::remove_file(root.path().join("d")).expect("the link goes");
        fs::rename(root.path().join("e"), root.path().join("d")).expect("it moves back");
        let listing = list(root.path()).expect("the listing");
        assert_eq!(read_soon(listing), Ok(()));
    }

    #[test]
    fn a_root_that_is_a_link_fails_with_or_without_a_slash() {
        let root = tempfile::tempdir().expect("a directory");
        put(root.path(), "real/index.html", b"home");
        std::os::unix::fs::symlink("real", root.path().join("link")).expect("a link");
        assert!(walk(&root.path().join("real")).is_ok_and(|files| files.len() == 1));
        for name in ["link", "link/", "link//", "link/.", "./link/./"] {
            let path = format!("{}/{name}", root.path().to_string_lossy());
            assert_eq!(walk(Path::new(&path)), Err(Refusal::Link { path }));
        }
        let path = format!("{}/link/../real", root.path().to_string_lossy());
        let rule = "has a `..` segment, which the build does not resolve";
        assert_eq!(walk(Path::new(&path)), Err(Refusal::Name { path, rule }));
        let path = String::new();
        assert_eq!(walk(Path::new("")), Err(Refusal::NoDirectory { path }));
    }

    /// The bounds test ends in `Entries` whether `names` stops early or reads a whole directory
    /// first, so this asks `names` itself.
    #[test]
    fn a_directory_past_the_room_left_stops_at_the_name_past_it() {
        let root = tempfile::tempdir().expect("a directory");
        for n in 0..5 {
            put(root.path(), &format!("f{n}.js"), b"");
        }
        let Ok(handle) = os::open_root(root.path()) else {
            panic!("the root opens");
        };
        assert!(matches!(os::names(&handle, 4), Err(Fail::Entries)));
        assert!(matches!(os::names(&handle, 5), Ok(names) if names.len() == 5));
    }

    /// An endless directory, which panics when it is read two names past the room. A version of
    /// `take` that reads all names before it counts them never ends, and panics here.
    #[test]
    fn take_reads_one_name_past_the_room_and_no_more() {
        let room = 3;
        let pulled = std::cell::Cell::new(0);
        let names = (0..).map(|n: usize| {
            assert!(n <= room, "read past the name that fails");
            pulled.set(n + 1);
            Ok(OsString::from(format!("f{n}.js")))
        });
        assert!(matches!(take(names, room), Err(Fail::Entries)));
        assert_eq!(pulled.get(), room + 1);
        let names = (0..room).map(|n| Ok(OsString::from(format!("f{n}.js"))));
        assert!(matches!(take(names, room), Ok(taken) if taken.len() == room));
    }

    #[test]
    fn a_path_past_512_bytes_stops_the_walk() {
        let root = tempfile::tempdir().expect("a directory");
        // 25 segments of 19 bytes with their `/` make 499 bytes, and the 26th makes 519.
        let deep: Vec<String> = (0..26).map(|n| format!("{n:019}")).collect();
        put(root.path(), &format!("{}/x.js", deep[..25].join("/")), b"");
        assert!(list(root.path()).is_ok_and(|found| found.count() == 1));
        put(root.path(), &format!("{}/x.js", deep.join("/")), b"");
        let path = deep.join("/");
        let rule = "is longer than 512 bytes";
        assert_eq!(
            list(root.path()).map(|_| ()),
            Err(Refusal::Name { path, rule })
        );
    }

    #[test]
    fn a_root_that_does_not_read_names_the_root() {
        if skipped_as_root() {
            return;
        }
        let root = tempfile::tempdir().expect("a directory");
        let locked = root.path().join("locked");
        fs::create_dir(&locked).expect("a directory");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("mode 000");
        let result = walk(&locked);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).expect("mode 700");
        let shown = locked.to_string_lossy().into_owned();
        assert!(matches!(result, Err(Refusal::Read { path, .. }) if path == shown));
    }

    #[test]
    fn a_name_that_is_not_utf8_reaches_the_rules_of_a_name() {
        use std::os::unix::ffi::OsStrExt;
        let root = tempfile::tempdir().expect("a directory");
        let name = std::ffi::OsStr::from_bytes(b"\xff.js");
        if let Err(error) = fs::write(root.path().join(name), b"x") {
            // APFS refuses such a name with EILSEQ. Linux takes it.
            eprintln!("skipped: the file system refuses a name that is not UTF-8: {error}");
            return;
        }
        let bodies = read(list(root.path()).expect("the listing")).expect("the bodies");
        assert_eq!(bodies, [(b"\xff.js".to_vec(), b"x".to_vec())]);
        let files: Vec<(&[u8], &[u8])> = bodies
            .iter()
            .map(|(path, body)| (path.as_slice(), body.as_slice()))
            .collect();
        assert_eq!(
            check(&files).map(|_| ()),
            Err(Refusal::Name {
                path: "\u{FFFD}.js".to_owned(),
                rule: "is not UTF-8"
            })
        );
    }

    #[test]
    fn the_console_is_console_out_of_the_repository() {
        let manifest = Path::new("/r/crates/console-files");
        let dir = |named: Option<&str>| console_dir(manifest, named.map(OsString::from));
        assert_eq!(dir(None), Ok(PathBuf::from("/r/console/out")));
        assert_eq!(dir(Some("")), Ok(PathBuf::from("/r/console/out")));
        assert_eq!(dir(Some("/c/out")), Ok(PathBuf::from("/c/out")));
        for relative in ["out", "console/out", "./out", "../out"] {
            assert_eq!(
                dir(Some(relative)),
                Err(Refusal::Relative {
                    named: relative.to_owned()
                }),
                "{relative}"
            );
        }
        assert_eq!(
            Refusal::Relative {
                named: "out".to_owned()
            }
            .to_string(),
            r#"TADORU_CONSOLE_DIR is "out", and it takes an absolute directory"#
        );
        // The root of the repository has no parent, and the crate two levels below it has one.
        for short in ["/", "/r"] {
            assert!(
                matches!(
                    console_dir(Path::new(short), None),
                    Err(Refusal::Read { path, .. }) if path == short
                ),
                "{short}"
            );
        }
        assert_eq!(
            console_dir(Path::new("/r/c"), None),
            Ok(PathBuf::from("/console/out"))
        );
        // The default root holds no `..`, so the walk takes it.
        let repository = tempfile::tempdir().expect("a directory");
        put(repository.path(), "crates/console-files/Cargo.toml", b"");
        put(repository.path(), "console/out/index.html", b"home");
        let root = console_dir(&repository.path().join("crates/console-files"), None)
            .expect("the default root");
        assert_eq!(
            walk(&root),
            Ok(vec![("index.html".to_owned(), b"home".to_vec())])
        );
    }

    /// A file rewritten with bytes of the same length, after the listing, keeps its inode and its
    /// size. Only its times of change tell. The test sets the time of the last write into the past
    /// first, so the rewrite moves it on any clock of a file system.
    #[test]
    fn a_rewrite_of_the_same_length_fails() {
        let past = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(946_684_800);
        let root = tempfile::tempdir().expect("a directory");
        put(root.path(), "a.js", b"one");
        let aged = || {
            fs::File::options()
                .write(true)
                .open(root.path().join("a.js"))
                .and_then(|file| file.set_modified(past))
                .expect("an old time");
        };
        aged();
        let found = list(root.path()).expect("the listing");
        assert_eq!(read(found), Ok(vec![(b"a.js".to_vec(), b"one".to_vec())]));

        aged();
        let found = list(root.path()).expect("the listing");
        fs::write(root.path().join("a.js"), b"two").expect("the same length");
        assert_eq!(
            read(found).map(|_| ()),
            Err(Refusal::Unstable {
                path: "a.js".to_owned()
            })
        );
    }

    /// The real read of an open file, with a write between the open and the read: the open passed,
    /// so only the compare after the read can tell. The time of the last write is set into the past
    /// first, so the rewrite moves it on any clock of a file system.
    #[test]
    fn a_rewrite_after_the_open_fails_the_read() {
        let past = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(946_684_800);
        let root = tempfile::tempdir().expect("a directory");
        put(root.path(), "a.js", b"one");
        let path = root.path().join("a.js");
        fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_modified(past))
            .expect("an old time");
        let listing = list(root.path()).expect("the listing");
        let found = &listing.files[0];
        let open = |listing: &Listing| {
            os::open_file(&listing.root, &found.name, &found.id).unwrap_or_else(|_| panic!("open"))
        };
        assert_eq!(read_open(&open(&listing), found), Ok(b"one".to_vec()));

        let file = open(&listing);
        fs::write(&path, b"two").expect("a second handle writes the same length");
        assert_eq!(
            read_open(&file, found),
            Err(Refusal::Unstable {
                path: "a.js".to_owned()
            })
        );
    }

    /// An empty directory under the root fails, at any depth. An empty root is no case here: it
    /// lacks the files that every console has, which `check` refuses.
    #[test]
    fn an_empty_directory_under_the_root_fails() {
        let root = tempfile::tempdir().expect("a directory");
        put(root.path(), "index.html", b"home");
        fs::create_dir(root.path().join("assets")).expect("a directory");
        assert_eq!(
            walk(root.path()),
            Err(Refusal::Empty {
                path: "assets".to_owned()
            })
        );
        put(root.path(), "assets/a.js", b"a");
        fs::create_dir_all(root.path().join("assets/b/c")).expect("directories");
        assert_eq!(
            walk(root.path()),
            Err(Refusal::Empty {
                path: "assets/b/c".to_owned()
            })
        );
        put(root.path(), "assets/b/c/d.js", b"d");
        assert!(walk(root.path()).is_ok_and(|files| files.len() == 3));
        let empty = tempfile::tempdir().expect("a directory");
        assert_eq!(walk(empty.path()), Ok(Vec::new()));
        assert_eq!(
            Refusal::Empty {
                path: "assets".to_owned()
            }
            .to_string(),
            r#""assets" is an empty directory, and no console build writes one"#
        );
    }

    /// A refusal under the root names the root. The two that name the root or the variable do not
    /// repeat it.
    #[test]
    fn a_refusal_of_the_build_names_its_console() {
        let root = Path::new("/r/console/out");
        let lacks = Refusal::Required {
            path: "csp-hashes.json".to_owned(),
        };
        assert_eq!(
            in_root(root, &lacks),
            format!("the console in \"/r/console/out\": {lacks}")
        );
        for alone in [
            Refusal::NoDirectory {
                path: "/r/console/out".to_owned(),
            },
            Refusal::Relative {
                named: "out".to_owned(),
            },
        ] {
            assert_eq!(in_root(root, &alone), alone.to_string());
        }
    }

    /// The compare after the read: a write to the open file moves its times, so the file is no
    /// longer the one of the listing. The read itself is too quick for a test to write during it,
    /// so this asks `unchanged` alone.
    #[test]
    fn a_write_to_the_open_file_is_seen() {
        let past = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(946_684_800);
        let root = tempfile::tempdir().expect("a directory");
        put(root.path(), "a.js", b"one");
        let path = root.path().join("a.js");
        let open = fs::File::options()
            .read(true)
            .write(true)
            .open(&path)
            .expect("the file");
        open.set_modified(past).expect("an old time");
        let Ok(handle) = os::open_root(root.path()) else {
            panic!("the root opens");
        };
        let Ok(Kind::File(_, id)) = os::kind(&handle, std::ffi::OsStr::new("a.js")) else {
            panic!("a file");
        };
        assert!(os::unchanged(&open, &id));
        fs::write(&path, b"two").expect("the same length");
        assert!(!os::unchanged(&open, &id));
    }

    /// The build script prints the lines of a feature it lacks, so a plain build depends on no
    /// console path and no variable (ADR-351). Cargo keeps what the script printed beside
    /// `OUT_DIR`: in `run/stdout` on 1.100, and in `output` on 1.98. That is a layout of cargo: if
    /// cargo moves the file again, this test fails and says where it looked.
    #[cfg(not(feature = "embed"))]
    #[test]
    fn a_build_without_embed_names_no_console() {
        let out = Path::new(env!("OUT_DIR"));
        let output = out
            .parent()
            .expect("a parent of OUT_DIR")
            .join("run/stdout");
        let printed = fs::read_to_string(&output).unwrap_or_else(|error| {
            panic!(
                "{}: {error}. The test reads what the build script printed there",
                output.display()
            )
        });
        assert_eq!(printed, "cargo:rerun-if-changed=build.rs\n");
        let written: Vec<_> = fs::read_dir(out)
            .expect("OUT_DIR reads")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert!(written.is_empty(), "{written:?}");
    }

    /// `build.rs` starts no program: no pnpm, no node, no shell (decision 462). A tripwire on the
    /// text of the code that the build runs, before the tests of each file.
    #[test]
    fn the_build_starts_no_program() {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        for file in ["build.rs", "src/check.rs", "src/walk.rs"] {
            let text = fs::read_to_string(crate_dir.join(file)).expect("the source");
            let code = text.split("\n#[cfg(test)]").next().unwrap_or(&text);
            for word in ["Command", "spawn", "exec", "pnpm", "node_modules"] {
                assert!(!code.contains(word), "{file} names {word}");
            }
        }
    }

    #[test]
    fn a_write_that_fails_names_what_it_writes() {
        let checked = small();
        let out = tempfile::tempdir().expect("a directory");
        put(out.path(), "console", b"a file where the copies go");
        let copies = out.path().join("console").to_string_lossy().into_owned();
        assert!(
            matches!(write(&checked, out.path()), Err(Refusal::Write { path, .. }) if path == copies)
        );
        let out = tempfile::tempdir().expect("a directory");
        fs::create_dir(out.path().join("files.rs")).expect("a directory where the table goes");
        let table = out.path().join("files.rs").to_string_lossy().into_owned();
        assert!(
            matches!(write(&checked, out.path()), Err(Refusal::Write { path, .. }) if path == table)
        );
    }

    #[test]
    fn the_writer_copies_each_body_beside_the_table() {
        let checked = small();
        let out = tempfile::tempdir().expect("a directory");
        put(out.path(), "console/9", b"stale");
        write(&checked, out.path()).expect("the copies");
        let copies = out.path().join("console");
        let mut names: Vec<_> = fs::read_dir(&copies)
            .expect("the copies")
            .map(|item| item.expect("an entry").file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["0", "1", "2", "3"]);
        assert_eq!(fs::read(copies.join("1")).expect("a copy"), b"js");
        let text = fs::read_to_string(out.path().join("files.rs")).expect("the table");
        assert_eq!(text, table(&checked, &copies.to_string_lossy()));
    }

    #[test]
    fn the_table_escapes_each_value_and_sorts_the_rows() {
        let checked = small();
        // `printf '%s' home | shasum -a 256`, and the same for each body.
        let expected = r#"// Written by build.rs from the checked console files.
pub(crate) const POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
pub(crate) const DIGEST: &str = "26768b9b598678aedbfd61fa7d52e56c11818da3aedb76554bb559e3f3eeeaeb";
pub(crate) const FILES: &[crate::File] = &[
    crate::File { path: "404.html", body: include_bytes!("/o\"u\\t/0"), content_type: "text/html; charset=utf-8", etag: "\"76f75e6129fe3013\"" },
    crate::File { path: "a\"b'.js", body: include_bytes!("/o\"u\\t/1"), content_type: "text/javascript; charset=utf-8", etag: "\"16cedf80ade01c62\"" },
    crate::File { path: "csp-hashes.json", body: include_bytes!("/o\"u\\t/2"), content_type: "application/json", etag: "\"144d246594572afa\"" },
    crate::File { path: "index.html", body: include_bytes!("/o\"u\\t/3"), content_type: "text/html; charset=utf-8", etag: "\"4ea140588150773c\"" },
];
"#;
        assert_eq!(table(&checked, "/o\"u\\t"), expected);
    }
}
