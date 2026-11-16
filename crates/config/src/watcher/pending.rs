//! The record of the lists of bytes that a pass of the watcher owes, `pending-lists.toml` in the
//! state root (task 10d of `11-console-parity/02-allow-and-block-lists.md`, decision 644).
//!
//! It holds the path and the SHA-256 of each list, and the place in the history of the
//! configuration where it was written: a revision, and the id of the command of that revision in
//! the ledger. [`Record::read`] reads a regular file alone, with no link followed and no wait on a
//! special file, and keeps a record that does not read apart from one that cannot be read now.
//! The write comes with task 10d2 of `11-console-parity/02-allow-and-block-lists.md`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The file name in the state root.
pub const FILE: &str = state::backup::PENDING_LISTS;

/// The largest record that is written or read: 4 MiB.
pub(crate) const MAX_BYTES: u64 = 4 * 1024 * 1024;

/// The most lists that one record holds, as many as a config root holds files.
pub(crate) const MAX_LISTS: usize = 10_000;

/// The version of the form below.
const VERSION: u32 = 1;

/// The lists that a pass owes: the path from the config root, as `projected.toml` spells it, and
/// the SHA-256 of the bytes that the pass read.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Pending {
    lists: BTreeMap<String, [u8; 32]>,
}

impl Pending {
    /// Owe the list at `path`, with the bytes of digest `digest`.
    pub(crate) fn owe(&mut self, path: &Path, digest: [u8; 32]) {
        self.lists.insert(key(path), digest);
    }

    /// The digest that the record owes for `path`, where it owes one.
    pub(crate) fn digest_of(&self, path: &Path) -> Option<&[u8; 32]> {
        self.lists.get(&key(path))
    }

    /// Whether the record owes the list at `path` with the bytes of digest `digest`.
    pub(crate) fn owes(&self, path: &Path, digest: &[u8; 32]) -> bool {
        self.digest_of(path) == Some(digest)
    }

    /// Each path the record owes, with its digest.
    pub(crate) fn lists(&self) -> impl Iterator<Item = (PathBuf, &[u8; 32])> {
        self.lists
            .iter()
            .map(|(path, digest)| (PathBuf::from(path), digest))
    }

    /// Keep the lists for which `keep` says yes.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&Path, &[u8; 32]) -> bool) {
        self.lists
            .retain(|path, digest| keep(Path::new(path), digest));
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.lists.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.lists.len()
    }
}

/// Where in the history of the configuration a record was written: the revision that ran, and the
/// id of the command of that revision in the ledger, where the ledger still held its row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Written {
    pub(crate) revision: u64,
    pub(crate) command: Option<String>,
}

/// What the record says, or why it says nothing. A record that does not read is kept apart from no
/// record, as for `projected.toml`, and from a read that fails now, which a later pass can redo.
#[derive(Debug)]
pub(crate) enum Record {
    /// No file.
    Absent,
    /// Read: where it was written, and the lists.
    Kept(Written, Pending),
    /// A file is there and is no record: its form, its version, its size or its kind. The
    /// reason, which quotes no line of the file.
    Unusable(String),
    /// The state root or the file could not be read now, such as for too many open files or an
    /// error of the disk. Nothing is known of the record.
    Unreadable(String),
}

/// The form of the file.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Form {
    version: u32,
    revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    command: Option<String>,
    #[serde(default)]
    lists: BTreeMap<String, String>,
}

impl Record {
    /// Read the record of `state_root`: a regular file alone, with no link followed and no wait on
    /// a special file, at most [`MAX_BYTES`].
    pub(crate) fn read(state_root: &Path) -> Self {
        let bytes = match os::read(state_root) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Self::Absent,
            Err(Failed::Unusable(why)) => return Self::Unusable(why),
            Err(Failed::Unreadable(why)) => return Self::Unreadable(why),
        };
        let Ok(text) = String::from_utf8(bytes) else {
            return Self::Unusable(String::from("it is not text"));
        };
        let Ok(form) = toml::from_str::<Form>(&text) else {
            return Self::Unusable(String::from("it is not a record of this form"));
        };
        if form.version != VERSION {
            return Self::Unusable(format!("its version is {}, not {VERSION}", form.version));
        }
        if form.lists.len() > MAX_LISTS {
            return Self::Unusable(format!("it holds more than {MAX_LISTS} lists"));
        }
        let mut pending = Pending::default();
        for (path, digest) in form.lists {
            let Some(digest) = unhex(&digest) else {
                return Self::Unusable(String::from(
                    "a digest in it is not 64 lowercase hex digits",
                ));
            };
            pending.lists.insert(path, digest);
        }
        let written = Written {
            revision: form.revision,
            command: form.command,
        };
        Self::Kept(written, pending)
    }
}

/// One spelling of a path, as `projected.toml` spells it.
fn key(path: &Path) -> String {
    path.components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut digest = [0u8; 32];
    for (at, [high, low]) in bytes.as_chunks::<2>().0.iter().enumerate() {
        digest[at] = digit(*high)? << 4 | digit(*low)?;
    }
    Some(digest)
}

#[cfg(test)]
thread_local! {
    /// Whether the next read of the record on this thread fails, as a state root fails to open
    /// with too many files open.
    pub(crate) static FAIL_NEXT_READ: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether a test asked for the next read to fail.
fn read_fails() -> bool {
    #[cfg(test)]
    {
        FAIL_NEXT_READ.with(|fail| fail.replace(false))
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// Why a read of the record failed.
enum Failed {
    /// Something is at the name that is no record.
    Unusable(String),
    /// It could not be read now.
    Unreadable(String),
}

#[cfg(unix)]
mod os {
    use std::io::Read as _;
    use std::os::fd::OwnedFd;
    use std::path::Path;

    use rustix::fs::{FileType, Mode, OFlags};
    use rustix::io::Errno;

    use super::{FILE, Failed, MAX_BYTES, read_fails};

    fn root(state_root: &Path) -> Result<OwnedFd, String> {
        rustix::fs::open(
            state_root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| format!("the state root does not open: {error}"))
    }

    pub(super) fn read(state_root: &Path) -> Result<Option<Vec<u8>>, Failed> {
        if read_fails() {
            return Err(Failed::Unreadable(String::from(
                "the state root does not open (a failure of a test)",
            )));
        }
        let root = root(state_root).map_err(Failed::Unreadable)?;
        let file = match rustix::fs::openat(
            &root,
            FILE,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
            Mode::empty(),
        ) {
            Ok(file) => file,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) => return Err(Failed::Unusable(String::from("it is a link"))),
            Err(error) => return Err(Failed::Unreadable(format!("it does not open: {error}"))),
        };
        let stat = rustix::fs::fstat(&file)
            .map_err(|error| Failed::Unreadable(format!("it does not read: {error}")))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(Failed::Unusable(String::from("it is not a regular file")));
        }
        let mut bytes = Vec::new();
        std::fs::File::from(file)
            .take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| Failed::Unreadable(format!("it does not read: {error}")))?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(Failed::Unusable(format!(
                "it is larger than {MAX_BYTES} bytes"
            )));
        }
        Ok(Some(bytes))
    }
}
