//! The record of the lists of bytes that a pass of the watcher owes, `pending-lists.toml` in the
//! state root (task 10d of `11-console-parity/02-allow-and-block-lists.md`, decision 644).
//!
//! It holds the path and the SHA-256 of each list, and the place in the history of the
//! configuration where it was written: a revision, and the id of the command of that revision in
//! the ledger. [`Record::read`] reads a regular file alone, with no link followed and no wait on a
//! special file, and keeps a record that does not read apart from one that cannot be read now.
//! [`publish`] writes a record, or deletes it, and flushes the state root, and an error of that
//! flush is an error, so a caller knows that what readers see can be lost.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// The file name in the state root.
pub const FILE: &str = state::backup::PENDING_LISTS;

/// The name of the record before its rename into place.
const NEW: &str = state::backup::PENDING_LISTS_NEW;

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

/// Why [`publish`] or [`confirm`] failed.
#[derive(Debug)]
pub(crate) enum Unpublished {
    /// Nothing changed: readers see the record that was there.
    NotWritten(ConfigError),
    /// Readers see the new record, or its delete, and the flush of the state root failed, so
    /// whether it lasts is not known.
    Unconfirmed(ConfigError),
}

impl std::fmt::Display for Unpublished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotWritten(error) | Self::Unconfirmed(error) => error.fmt(f),
        }
    }
}

/// Make the record say `pending`, written at `written`, and flush the state root: written where it
/// owes a list, and deleted where it owes none.
pub(crate) fn publish(
    state_root: &Path,
    written: &Written,
    pending: &Pending,
) -> Result<(), Unpublished> {
    let path = state_root.join(FILE);
    let invalid = |why: String| ConfigError::invalid(&path, "pending", why);
    #[cfg(test)]
    if FAIL_NEXT_PUBLISH.with(|fail| fail.replace(false)) {
        return Err(Unpublished::NotWritten(invalid(String::from(
            "the write failed before it changed anything (a failure of a test)",
        ))));
    }
    if pending.is_empty() {
        return os::remove(state_root).map_err(|failed| failed.into(invalid));
    }
    if pending.len() > MAX_LISTS {
        return Err(Unpublished::NotWritten(invalid(format!(
            "would owe {} lists, and it holds {MAX_LISTS}",
            pending.len()
        ))));
    }
    let form = Form {
        version: VERSION,
        revision: written.revision,
        command: written.command.clone(),
        lists: pending
            .lists
            .iter()
            .map(|(path, digest)| (path.clone(), hex(digest)))
            .collect(),
    };
    let text = toml::to_string(&form)
        .map_err(|error| Unpublished::NotWritten(invalid(format!("cannot be written: {error}"))))?;
    let text =
        format!("# Written by tadoru: the lists of a pass of the watcher not applied yet.\n{text}");
    if text.len() as u64 > MAX_BYTES {
        return Err(Unpublished::NotWritten(invalid(format!(
            "would be {} bytes, and it holds {MAX_BYTES}",
            text.len()
        ))));
    }
    os::write(state_root, text.as_bytes()).map_err(|failed| failed.into(invalid))
}

/// Flush the state root, so a record or a delete that readers see lasts.
pub(crate) fn confirm(state_root: &Path) -> Result<(), ConfigError> {
    let path = state_root.join(FILE);
    os::confirm(state_root).map_err(|why| ConfigError::invalid(&path, "pending", why))
}

/// Move the record of `state_root` aside under a name with the time `now`, in seconds since 1970
/// in UTC, and flush the state root: the way out of a record that does not read. The new name, or
/// `None` where there is no record.
pub fn set_aside(state_root: &Path, now: i64) -> Result<Option<PathBuf>, ConfigError> {
    let path = state_root.join(FILE);
    let stamp = stamp(now);
    for at in 0..1000u32 {
        let name = match at {
            0 => format!("{FILE}.set-aside-{stamp}"),
            at => format!("{FILE}.set-aside-{stamp}.{at}"),
        };
        match os::rename_new(state_root, &name) {
            os::Moved::Done => return Ok(Some(state_root.join(name))),
            os::Moved::Missing => return Ok(None),
            os::Moved::Taken => continue,
            os::Moved::Failed(why) => return Err(ConfigError::invalid(&path, "pending", why)),
        }
    }
    Err(ConfigError::invalid(
        &path,
        "pending",
        "a thousand copies set aside at this second are there already",
    ))
}

/// `now` as `YYYYMMDDTHHMMSSZ`.
fn stamp(now: i64) -> String {
    let days = now.div_euclid(86_400);
    let second = now.rem_euclid(86_400);
    let (year, month, day) = tadoru_core::retry::civil_from_days(days);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        second / 3600,
        second / 60 % 60,
        second % 60
    )
}

/// One spelling of a path, as `projected.toml` spells it.
fn key(path: &Path) -> String {
    path.components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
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
    /// Whether the next write or delete of the record on this thread fails before it changes
    /// anything, as a state root that cannot be written fails it.
    pub(crate) static FAIL_NEXT_PUBLISH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Whether the next flush of the state root on this thread, after a write or a delete of the
    /// record or alone, fails, as a flush that the disk refuses fails.
    pub(crate) static FAIL_NEXT_FLUSH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Whether the next read of the record on this thread fails, as a state root fails to open
    /// with too many files open.
    pub(crate) static FAIL_NEXT_READ: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// How many flushes of the state root for the record succeeded on this thread.
    pub(crate) static FLUSHES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Whether a test asked for the next flush to fail, and the count of the ones that do not.
fn flush_fails() -> bool {
    #[cfg(test)]
    {
        FAIL_NEXT_FLUSH.with(|fail| fail.replace(false))
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// Count a flush that succeeded, for a test.
fn flushed() {
    #[cfg(test)]
    FLUSHES.with(|count| count.set(count.get() + 1));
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

/// Why a write or a delete failed: before it changed anything, or past it, at the flush.
enum Failure {
    Before(String),
    Unflushed(String),
}

impl Failure {
    fn into(self, invalid: impl Fn(String) -> ConfigError) -> Unpublished {
        match self {
            Self::Before(why) => Unpublished::NotWritten(invalid(why)),
            Self::Unflushed(why) => Unpublished::Unconfirmed(invalid(why)),
        }
    }
}

#[cfg(unix)]
mod os {
    use std::io::{Read as _, Write as _};
    use std::os::fd::OwnedFd;
    use std::path::Path;

    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;

    use super::{FILE, Failed, Failure, MAX_BYTES, NEW, flush_fails, flushed, read_fails};

    /// What a move aside did.
    pub(super) enum Moved {
        Done,
        /// There is no record.
        Missing,
        /// An entry has the name already.
        Taken,
        Failed(String),
    }

    fn root(state_root: &Path) -> Result<OwnedFd, String> {
        rustix::fs::open(
            state_root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| format!("the state root does not open: {error}"))
    }

    fn flush(root: &OwnedFd) -> Result<(), String> {
        if flush_fails() {
            return Err(String::from(
                "the state root was not flushed (a failure of a test), so whether the change \
                 lasts is not known",
            ));
        }
        rustix::fs::fsync(root).map_err(|error| {
            format!(
                "the state root was not flushed ({error}), so whether the change lasts is not known"
            )
        })?;
        flushed();
        Ok(())
    }

    pub(super) fn confirm(state_root: &Path) -> Result<(), String> {
        flush(&root(state_root)?)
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

    pub(super) fn write(state_root: &Path, bytes: &[u8]) -> Result<(), Failure> {
        let root = root(state_root).map_err(Failure::Before)?;
        let fail = |step: &str, error: Errno| Failure::Before(format!("{step} failed: {error}"));
        let mode = Mode::from_raw_mode(crate::CONFIG_FILE_MODE as rustix::fs::RawMode);
        let file = rustix::fs::openat(
            &root,
            NEW,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode,
        )
        .map_err(|error| fail("the open of the new record", error))?;
        rustix::fs::fchmod(&file, mode)
            .map_err(|error| fail("the mode of the new record", error))?;
        let mut file = std::fs::File::from(file);
        file.write_all(bytes).map_err(|error| {
            Failure::Before(format!("the write of the new record failed: {error}"))
        })?;
        file.sync_all().map_err(|error| {
            Failure::Before(format!("the flush of the new record failed: {error}"))
        })?;
        drop(file);
        rustix::fs::renameat(&root, NEW, &root, FILE)
            .map_err(|error| fail("the rename of the new record", error))?;
        flush(&root).map_err(Failure::Unflushed)
    }

    pub(super) fn remove(state_root: &Path) -> Result<(), Failure> {
        let root = root(state_root).map_err(Failure::Before)?;
        match rustix::fs::unlinkat(&root, FILE, AtFlags::empty()) {
            Ok(()) => flush(&root).map_err(Failure::Unflushed),
            Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(Failure::Before(format!("the delete failed: {error}"))),
        }
    }

    /// Rename the record, whatever kind of entry it is, to `name` where no entry has that name, and
    /// flush. The caller owns the state root, so nothing makes the name in between.
    pub(super) fn rename_new(state_root: &Path, name: &str) -> Moved {
        let root = match root(state_root) {
            Ok(root) => root,
            Err(why) => return Moved::Failed(why),
        };
        match rustix::fs::statat(&root, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => {}
            Ok(_) => return Moved::Taken,
            Err(error) => return Moved::Failed(format!("the name aside does not read: {error}")),
        }
        match rustix::fs::renameat(&root, FILE, &root, name) {
            Ok(()) => match flush(&root) {
                Ok(()) => Moved::Done,
                Err(why) => Moved::Failed(why),
            },
            Err(Errno::NOENT) => Moved::Missing,
            Err(error) => Moved::Failed(format!("the move aside failed: {error}")),
        }
    }
}

#[cfg(not(unix))]
mod os {
    use std::path::Path;

    use super::{FILE, Failed, Failure, MAX_BYTES, NEW, flush_fails, flushed, read_fails};

    pub(super) enum Moved {
        Done,
        Missing,
        Taken,
        Failed(String),
    }

    pub(super) fn confirm(_: &Path) -> Result<(), String> {
        match flush_fails() {
            true => Err(String::from("the state root was not flushed")),
            false => {
                flushed();
                Ok(())
            }
        }
    }

    pub(super) fn read(state_root: &Path) -> Result<Option<Vec<u8>>, Failed> {
        if read_fails() {
            return Err(Failed::Unreadable(String::from(
                "the state root does not open",
            )));
        }
        let path = state_root.join(FILE);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(Failed::Unusable(String::from("it is a link")));
            }
            Ok(meta) if !meta.is_file() => {
                return Err(Failed::Unusable(String::from("it is not a regular file")));
            }
            Ok(meta) if meta.len() > MAX_BYTES => {
                return Err(Failed::Unusable(format!(
                    "it is larger than {MAX_BYTES} bytes"
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Failed::Unreadable(format!("it does not read: {error}"))),
        }
        std::fs::read(&path)
            .map(Some)
            .map_err(|error| Failed::Unreadable(format!("it does not read: {error}")))
    }

    pub(super) fn write(state_root: &Path, bytes: &[u8]) -> Result<(), Failure> {
        let new = state_root.join(NEW);
        std::fs::write(&new, bytes)
            .map_err(|error| Failure::Before(format!("the write failed: {error}")))?;
        std::fs::rename(&new, state_root.join(FILE))
            .map_err(|error| Failure::Before(format!("the rename failed: {error}")))?;
        confirm(state_root).map_err(Failure::Unflushed)
    }

    pub(super) fn remove(state_root: &Path) -> Result<(), Failure> {
        match std::fs::remove_file(state_root.join(FILE)) {
            Ok(()) => confirm(state_root).map_err(Failure::Unflushed),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(Failure::Before(format!("the delete failed: {error}"))),
        }
    }

    pub(super) fn rename_new(state_root: &Path, name: &str) -> Moved {
        if std::fs::symlink_metadata(state_root.join(name)).is_ok() {
            return Moved::Taken;
        }
        match std::fs::rename(state_root.join(FILE), state_root.join(name)) {
            Ok(()) => Moved::Done,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Moved::Missing,
            Err(error) => Moved::Failed(format!("the move aside failed: {error}")),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
