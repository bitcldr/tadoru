//! The kept list of a restore: the lines that name the redactions of the target, whose values the
//! restore of a tree of the query log brings back, kept beside the mark in the state root. A run
//! again after a crash past the mark no longer sees the redactions of the target, because the part
//! in place is then the part of the archive, so it prints this list in place of a new read.
//!
//! The list is written whole and durable before the first change of a run: a fresh temporary of
//! mode 0600, its sync, its rename, and the sync of the state root. It goes only after the durable
//! removal of the mark, or where no mark stands, so no cut leaves a mark without it. A file that
//! does not read is an error, not an empty list. Only a file of no bytes, which a person writes on
//! purpose and the server never makes, reads as a list that a person gave up.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

use super::{Message, PinnedRoot, StoreError, UNFINISHED, failed_at};

/// The name of the kept list, beside the mark.
pub const KEPT_LIST: &str = "restore-unfinished.redactions";

/// The name of the kept list before its rename.
const KEPT_LIST_NEW: &str = "restore-unfinished.redactions.new";

/// The first line of a kept list.
const TAG: &str = "tadoru-kept-redactions-1";

/// The most bytes of a kept list that a run reads: the store holds 10,000 records at most, and 64
/// requests in each of two jobs, each line under 2 KiB.
const MOST_BYTES: u64 = 32 * 1024 * 1024;

/// What a run again reads of the kept list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept {
    /// The lines of the list, as the first run printed them.
    Lines(Vec<String>),
    /// A file of no bytes, which a person wrote in place of a list that was lost.
    GivenUp,
}

/// The path of the kept list in the state root `state_root`.
pub fn path(state_root: &Path) -> PathBuf {
    state_root.join(KEPT_LIST)
}

/// Write `lines` as the kept list of the restore in `root`, whole and durable, in place of a list
/// that stands. A line holds no line break.
pub fn keep(root: &PinnedRoot, lines: &[String]) -> Result<(), StoreError> {
    let shown = path(root.path());
    let failed = |error| failed_at("keeping the list of the redactions", &shown, error);
    match rustix::fs::unlinkat(root.handle(), KEPT_LIST_NEW, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(failed(error)),
    }
    let fresh = rustix::fs::openat(
        root.handle(),
        KEPT_LIST_NEW,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(failed)?;
    rustix::fs::fchmod(&fresh, Mode::from_raw_mode(0o600)).map_err(failed)?;
    let mut text = format!("{TAG}\n");
    for line in lines {
        text.push_str(&line.replace(['\n', '\r'], " "));
        text.push('\n');
    }
    let mut fresh = std::fs::File::from(fresh);
    fresh
        .write_all(text.as_bytes())
        .and_then(|()| fresh.sync_all())
        .map_err(|error| StoreError::failed("keeping the list of the redactions", &error))?;
    drop(fresh);
    hooks::stops::reached(hooks::stops::BEFORE_RENAME)?;
    rustix::fs::renameat(root.handle(), KEPT_LIST_NEW, root.handle(), KEPT_LIST).map_err(failed)?;
    rustix::fs::fsync(root.handle()).map_err(failed)
}

/// Read the kept list of the restore in `root`. A list that is missing, is no regular file, or
/// does not read, is an error that names it.
pub fn read(root: &PinnedRoot) -> Result<Kept, StoreError> {
    let shown = path(root.path());
    let unread = |why: String| {
        StoreError::failed(
            "reading the kept list of the redactions",
            &Message(format!("{}: {why}", shown.display())),
        )
    };
    let opened = rustix::fs::openat(
        root.handle(),
        KEPT_LIST,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| unread(std::io::Error::from(error).to_string()))?;
    let stat = rustix::fs::fstat(&opened)
        .map_err(|error| unread(std::io::Error::from(error).to_string()))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(unread(String::from("it is no regular file")));
    }
    let mut bytes = Vec::new();
    std::fs::File::from(opened)
        .take(MOST_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| unread(error.to_string()))?;
    if bytes.is_empty() {
        return Ok(Kept::GivenUp);
    }
    if bytes.len() as u64 > MOST_BYTES {
        return Err(unread(format!("it holds more than {MOST_BYTES} bytes")));
    }
    let text = String::from_utf8(bytes).map_err(|_| unread(String::from("it is no text")))?;
    let mut lines = text.split_terminator('\n');
    if lines.next() != Some(TAG) || !text.ends_with('\n') {
        return Err(unread(String::from(
            "it is no whole list that a restore wrote",
        )));
    }
    Ok(Kept::Lines(lines.map(str::to_owned).collect()))
}

/// Remove the kept list of `root` and its temporary, durably. Whether a list stood.
pub fn removed(root: &PinnedRoot) -> Result<bool, StoreError> {
    let shown = path(root.path());
    let failed = |error| failed_at("removing the kept list of the redactions", &shown, error);
    let mut stood = false;
    for name in [KEPT_LIST_NEW, KEPT_LIST] {
        match rustix::fs::unlinkat(root.handle(), name, AtFlags::empty()) {
            Ok(()) => stood |= name == KEPT_LIST,
            Err(rustix::io::Errno::NOENT) => {}
            Err(error) => return Err(failed(error)),
        }
    }
    rustix::fs::fsync(root.handle()).map_err(failed)?;
    Ok(stood)
}

/// The end of a restore: the mark goes, durably, and only then the kept list, durably. A cut
/// between them leaves a list with no mark, which the next run with `--yes` and the next start
/// remove.
pub(super) fn finished(root: &PinnedRoot) -> Result<(), StoreError> {
    let shown = super::unfinished_path(root.path());
    let failed = |error| failed_at("clearing the mark a restore left", &shown, error);
    match rustix::fs::unlinkat(root.handle(), UNFINISHED, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(failed(error)),
    }
    rustix::fs::fsync(root.handle()).map_err(failed)?;
    hooks::stops::reached(hooks::stops::MARK_GONE)?;
    removed(root)?;
    hooks::stops::reached(hooks::stops::LIST_GONE)
}

/// The stops of a restore at the steps of the kept list, which a test of the binary sets.
mod hooks {
    /// The points where a test of another crate stops the kept list, as a crash would there. Only the
    /// feature `test-support` builds them, and only in a build with debug assertions.
    #[cfg(all(debug_assertions, feature = "test-support"))]
    pub mod stops {
        use std::cell::Cell;

        use super::super::{Message, StoreError};

        /// Before the rename of a new kept list onto its name.
        pub const BEFORE_RENAME: &str = "before the rename of the kept list";
        /// After the durable removal of the mark, before the removal of the kept list.
        pub const MARK_GONE: &str = "after the removal of the mark";
        /// After the durable removal of the kept list.
        pub const LIST_GONE: &str = "after the removal of the kept list";

        thread_local! {
            static AT: Cell<Option<&'static str>> = const { Cell::new(None) };
        }

        /// Stop each restore on this thread at `step`, one of the steps above, or nowhere with `None`.
        pub fn stop_at(step: Option<&'static str>) {
            AT.with(|at| at.set(step));
        }

        pub(in crate::backup::kept_list) fn reached(step: &'static str) -> Result<(), StoreError> {
            match AT.with(Cell::get) == Some(step) {
                true => Err(StoreError::failed(
                    "restoring a file",
                    &Message(format!("a test stopped the restore {step}")),
                )),
                false => Ok(()),
            }
        }
    }

    /// Outside the feature `test-support`, or in a build without debug assertions, no step stops.
    #[cfg(not(all(debug_assertions, feature = "test-support")))]
    pub(in crate::backup::kept_list) mod stops {
        use super::super::StoreError;

        pub(in crate::backup::kept_list) const BEFORE_RENAME: &str = "";
        pub(in crate::backup::kept_list) const MARK_GONE: &str = "";
        pub(in crate::backup::kept_list) const LIST_GONE: &str = "";

        pub(in crate::backup::kept_list) fn reached(_: &'static str) -> Result<(), StoreError> {
            Ok(())
        }
    }
}

#[cfg(all(debug_assertions, feature = "test-support"))]
pub use hooks::stops;
