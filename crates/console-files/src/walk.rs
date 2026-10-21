//! The parts of the build that touch the disk: the walk of the unpacked console and the writer of
//! `files.rs` (`docs/10-web-console/01-console-listener.md`). `build.rs` takes this file with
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

/// The longest pin. `scripts/fetch-console.sh` writes 1120 bytes for a file at most: 18 before
/// the path, 512 bytes of `"` escaped to 1024, and 78 for the digest. 4096 of them are 4.4 MiB.
const MAX_PIN: u64 = 8 * 1024 * 1024;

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

/// The directory that `TADORU_CONSOLE_DIR` names, or `unpacked/` where it is unset or empty. A
/// relative directory is read from the directory of the crate, where cargo runs the build script.
pub fn console_dir(manifest: &Path, named: Option<OsString>) -> PathBuf {
    match named {
        Some(dir) if !dir.is_empty() => manifest.join(dir),
        _ => manifest.join("unpacked"),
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
/// one the listing saw, or whose size changed, fails.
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
        let shown = String::from_utf8_lossy(&found.path).into_owned();
        let file = os::open_file(handle, &found.name, &found.id)
            .map_err(|fail| listing.refuse(found.directory, Some(&found.name), fail))?;
        let mut body = Vec::with_capacity(usize::try_from(found.len).unwrap_or(0));
        file.take(found.len.saturating_add(1))
            .read_to_end(&mut body)
            .map_err(|e| read_error(&shown, &e))?;
        if body.len() as u64 != found.len {
            return Err(Refusal::Unstable { path: shown });
        }
        bodies.push((found.path.clone(), body));
    }
    Ok(bodies)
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
    /// The device and the inode, which name one file.
    pub type Id = (rustix::fs::Dev, u64);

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

    // The type of `st_ino` differs between the backends of rustix.
    #[allow(clippy::unnecessary_cast)]
    fn id(stat: &rustix::fs::Stat) -> Id {
        (stat.st_dev, stat.st_ino as u64)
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
    /// as empty where Linux fails. `check` then refuses the pinned files that are missing.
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
}

/// Reads the text of `console.toml`, at most 8 MiB. A missing pin names the script that writes one.
pub fn read_pin(path: &Path) -> Result<String, Refusal> {
    let shown = path.to_string_lossy().into_owned();
    let file = fs::File::open(path).map_err(|e| match e.kind() {
        ErrorKind::NotFound => Refusal::NoPin {
            path: shown.clone(),
            error: e.to_string(),
        },
        _ => read_error(&shown, &e),
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_PIN + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| read_error(&shown, &e))?;
    if bytes.len() as u64 > MAX_PIN {
        return Err(Refusal::PinTooLarge { path: shown });
    }
    String::from_utf8(bytes).map_err(|_| Refusal::PinSyntax("it is not UTF-8".to_owned()))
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
/// embeds the copies, not the files of the unpacked directory, so a file that changes after the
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

/// The text of `files.rs`: the policy, and one `File` per file in the order of `checked`, which
/// is by path, as `Files::new` needs it. A row is the path, the body, the type and the tag. The
/// tag is the first 16 hex digits of the SHA-256, in double quotes, as the value of `ETag`. The
/// debug format of a `str` is a valid string literal of Rust, so each value goes in with `{:?}`.
pub fn table(checked: &Checked<'_>, copies: &str) -> String {
    let mut text = String::from("// Written by build.rs from the checked console files.\n");
    text.push_str(&format!(
        "pub(crate) const POLICY: &str = {:?};\n",
        checked.policy.as_str()
    ));
    text.push_str("pub(crate) const FILES: &[crate::File] = &[\n");
    for (index, file) in checked.files.iter().enumerate() {
        let hex: String = file.sha256[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        text.push_str(&format!(
            "    crate::File {{ path: {:?}, body: include_bytes!({:?}), content_type: {:?}, \
             etag: {:?} }},\n",
            file.path,
            format!("{copies}/{index}"),
            file.content_type,
            format!("\"{hex}\""),
        ));
    }
    text.push_str("];\n");
    text
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use sha2::{Digest, Sha256};

    use super::*;
    use crate::check::{Pin, check};

    /// Whether the tests run as root, which reads a file of mode 000. The test is then skipped, or
    /// fails under `TADORU_REQUIRE_FETCH_TESTS=1`, as the tests of `fetch.rs` do.
    fn skipped_as_root() -> bool {
        if !rustix::process::geteuid().is_root() {
            return false;
        }
        let required = std::env::var("TADORU_REQUIRE_FETCH_TESTS").is_ok_and(|v| v == "1");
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
        let pin = pin(&files);
        check(&pin, &files).expect("the files pass")
    }

    /// The pin that lists these files with their digests.
    fn pin(files: &[(&[u8], &[u8])]) -> Pin {
        let mut pin = String::from(
            "version = \"0.1.0\"\nsha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n\
             url = \"https://github.com/TadoruDNS/tadoru-console/releases/download/v0.1.0/tadoru-console-0.1.0.zip\"\n",
        );
        for (path, body) in files {
            let hex: String = Sha256::digest(body)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let path = std::str::from_utf8(path)
                .expect("UTF-8")
                .replace('"', "\\\"");
            pin.push_str(&format!(
                "[[file]]\npath = \"{path}\"\nsha256 = \"{hex}\"\n"
            ));
        }
        Pin::read(&pin).expect("the pin reads")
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
    fn a_link_or_a_socket_fails_and_a_missing_root_names_the_script() {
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
        let message = error.to_string();
        assert!(
            message.contains("scripts/fetch-console.sh") && message.contains("TADORU_CONSOLE_DIR")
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
        let pin = pin(&[
            (b"index.html", b""),
            (b"404.html", b""),
            (b"csp-hashes.json", b""),
        ]);
        assert_eq!(
            check(&pin, &files).map(|_| ()),
            Err(Refusal::Name {
                path: "\u{FFFD}.js".to_owned(),
                rule: "is not UTF-8"
            })
        );
    }

    #[test]
    fn an_empty_console_dir_is_unset() {
        let manifest = Path::new("/m");
        let dir = |named: Option<&str>| console_dir(manifest, named.map(OsString::from));
        assert_eq!(dir(None), Path::new("/m/unpacked"));
        assert_eq!(dir(Some("")), Path::new("/m/unpacked"));
        assert_eq!(dir(Some("console")), Path::new("/m/console"));
        assert_eq!(dir(Some("/c")), Path::new("/c"));
    }

    #[test]
    fn a_pin_past_8_mib_is_refused_before_it_is_parsed() {
        let root = tempfile::tempdir().expect("a directory");
        let pin = root.path().join("console.toml");
        // The longest pin that `scripts/fetch-console.sh` writes: 4096 names of 512 bytes, nearly
        // all `"`, each escaped to `\"` as the script does.
        let mut longest = String::from("version = \"0.1.0\"\n");
        for n in 0..4096 {
            let path = format!("{}{n:04}.js", "\"".repeat(505)).replace('"', "\\\"");
            let digest = "0".repeat(64);
            longest.push_str(&format!(
                "\n[[file]]\npath = \"{path}\"\nsha256 = \"{digest}\"\n"
            ));
        }
        assert!(longest.len() > 4 * 1024 * 1024);
        fs::write(&pin, &longest).expect("a pin");
        assert_eq!(read_pin(&pin), Ok(longest));
        fs::write(&pin, "#".repeat(8 * 1024 * 1024)).expect("a pin");
        assert!(read_pin(&pin).is_ok_and(|text| text.len() == 8 * 1024 * 1024));
        fs::write(&pin, "#".repeat(8 * 1024 * 1024 + 1)).expect("a pin");
        let path = pin.to_string_lossy().into_owned();
        assert_eq!(read_pin(&pin), Err(Refusal::PinTooLarge { path }));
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
    fn a_missing_pin_names_the_script_that_writes_one() {
        let root = tempfile::tempdir().expect("a directory");
        let pin = root.path().join("console.toml");
        let error = read_pin(&pin).expect_err("no pin");
        assert!(matches!(&error, Refusal::NoPin { path, .. } if *path == pin.to_string_lossy()));
        assert!(
            error
                .to_string()
                .contains("`scripts/fetch-console.sh --pin VERSION`")
        );
        fs::write(&pin, "version = 1").expect("a pin");
        assert_eq!(read_pin(&pin), Ok("version = 1".to_owned()));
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
