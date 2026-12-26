//! The kept list of a restore: the lines that name the redactions of the target, whose values the
//! restore of a tree of the query log brings back, kept beside the mark in the state root. A run
//! again after a crash past the mark no longer sees the redactions of the target, because the part
//! in place is then the part of the archive, so it prints this list in place of a new read.
//!
//! This build keeps the list inside the mark ([`super::MarkList`]), written with it by one rename,
//! as the bytes of a list of the form of this file ([`encoded`]). The file is the list of a mark of
//! an older form, which a build before this one wrote beside the mark before the first change of
//! its run. This build reads that file only under such a mark, and never writes one. Under a mark of
//! the fourth form, and where no mark stands, a file that stands is a leftover, which goes only
//! after a sync of the state root that worked and that made the state that allows it durable: the
//! new mark, its removal, or a look that found none. A file that does not read is an error, not an
//! empty list. Only a file of no bytes, which a person writes on purpose and the server never
//! makes, reads as a list that a person gave up.

use std::io::Read as _;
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
pub const MOST_BYTES: u64 = 32 * 1024 * 1024;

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

/// The bytes of a list of the form of this file that holds `lines`: the tag, then each line, each
/// ended by a line break. A line break inside a line is written as a space.
pub fn encoded(lines: &[String]) -> Vec<u8> {
    let mut text = format!("{TAG}\n");
    for line in lines {
        text.push_str(&line.replace(['\n', '\r'], " "));
        text.push('\n');
    }
    text.into_bytes()
}

/// Whether `bytes` are a whole list of the form of this file, with no line in it read out: at most
/// [`MOST_BYTES`], text, the tag on its first line, and a line break at the end. A list of no bytes
/// is no such list.
///
/// # Errors
///
/// Why it is no such list.
pub fn framed(bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() {
        return Err(String::from("it holds no byte"));
    }
    if bytes.len() as u64 > MOST_BYTES {
        return Err(format!("it holds more than {MOST_BYTES} bytes"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| String::from("it is no text"))?;
    match text
        .strip_prefix(TAG)
        .is_some_and(|rest| rest.starts_with('\n'))
        && text.ends_with('\n')
    {
        true => Ok(()),
        false => Err(String::from("it is no whole list that a restore wrote")),
    }
}

/// The lines of the whole list `bytes` ([`framed`]), borrowed from it, after the tag: no line is
/// copied, so a list of many short lines takes no more room than its bytes.
///
/// # Errors
///
/// Why it is no whole list.
pub fn lines(bytes: &[u8]) -> Result<impl Iterator<Item = &str>, String> {
    framed(bytes)?;
    let text = std::str::from_utf8(bytes).map_err(|_| String::from("it is no text"))?;
    Ok(text.split_terminator('\n').skip(1))
}

/// The list in `bytes`, of the form of this file, or why it does not read.
///
/// # Errors
///
/// Where it holds more than [`MOST_BYTES`], is no text, or is no whole list that a restore wrote.
pub fn parse(bytes: &[u8]) -> Result<Kept, String> {
    if bytes.is_empty() {
        return Ok(Kept::GivenUp);
    }
    Ok(Kept::Lines(lines(bytes)?.map(str::to_owned).collect()))
}

/// The bytes of the list beside a mark of an older form in `root`, as they stand: `None` where no
/// file stands at its name, and no bytes for a list that a person gave up. A list of bytes is a
/// whole list ([`framed`]).
///
/// # Errors
///
/// Where a file stands there and does not read, is no regular file, or is no whole list.
pub fn seen_bytes(root: &PinnedRoot) -> Result<Option<Vec<u8>>, StoreError> {
    let shown = path(root.path());
    let unread = |why: String| {
        StoreError::failed(
            "reading the kept list of the redactions",
            &Message(format!("{}: {why}", shown.display())),
        )
    };
    let opened = match rustix::fs::openat(
        root.handle(),
        KEPT_LIST,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(opened) => opened,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(unread(std::io::Error::from(error).to_string())),
    };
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
    if !bytes.is_empty() {
        framed(&bytes).map_err(unread)?;
    }
    Ok(Some(bytes))
}

/// The list beside a mark of an older form in `root`: `None` where no file stands at its name.
///
/// # Errors
///
/// Where a file stands there and does not read, or is no regular file.
pub fn seen(root: &PinnedRoot) -> Result<Option<Kept>, StoreError> {
    match read_or_missing(root)? {
        Ok(kept) => Ok(Some(kept)),
        Err(_) => Ok(None),
    }
}

/// Read the kept list of the restore in `root`. A list that is missing, is no regular file, or
/// does not read, is an error that names it.
pub fn read(root: &PinnedRoot) -> Result<Kept, StoreError> {
    read_or_missing(root)?
}

/// The list in `root`, or the error of a list that is missing, as an inner error.
fn read_or_missing(root: &PinnedRoot) -> Result<Result<Kept, StoreError>, StoreError> {
    let shown = path(root.path());
    let unread = |why: String| {
        StoreError::failed(
            "reading the kept list of the redactions",
            &Message(format!("{}: {why}", shown.display())),
        )
    };
    let opened = match rustix::fs::openat(
        root.handle(),
        KEPT_LIST,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(opened) => opened,
        Err(rustix::io::Errno::NOENT) => {
            return Ok(Err(unread(
                std::io::Error::from(rustix::io::Errno::NOENT).to_string(),
            )));
        }
        Err(error) => return Err(unread(std::io::Error::from(error).to_string())),
    };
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
    parse(&bytes).map(Ok).map_err(unread)
}

/// Remove the kept list of `root` and its temporary, durably. Whether a list stood.
pub fn removed(root: &PinnedRoot) -> Result<bool, StoreError> {
    let mut stood = false;
    let mut removed_any = false;
    for name in [KEPT_LIST_NEW, KEPT_LIST] {
        match rustix::fs::unlinkat(root.handle(), name, AtFlags::empty()) {
            Ok(()) => {
                reached("the list removed");
                stood |= name == KEPT_LIST;
            }
            Err(rustix::io::Errno::NOENT) => continue,
            // The error names the file that stays, the list or its temporary.
            Err(error) => {
                let shown = root.path().join(name);
                return Err(failed_at(
                    "removing the kept list of the redactions",
                    &shown,
                    error,
                ));
            }
        }
        removed_any = true;
    }
    // A sync where nothing went would only add a way to fail.
    if removed_any {
        let shown = path(root.path());
        file_io::sync::full(root.handle()).map_err(|error| {
            failed_at("removing the kept list of the redactions", &shown, error)
        })?;
        reached("the list removal synced");
    }
    Ok(stood)
}

/// [`removed`] where no mark stands in `root`: first a sync of the root, so the removal of a mark
/// that a cut left not durable is durable before its list goes. A mark that stands keeps its list.
///
/// # Errors
///
/// Where the look at the mark, the sync, a removal or the sync after it fails.
pub fn removed_with_no_mark(root: &PinnedRoot) -> Result<bool, StoreError> {
    let shown = path(root.path());
    let failed = |error| failed_at("removing the kept list of the redactions", &shown, error);
    match rustix::fs::statat(root.handle(), UNFINISHED, AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => {}
        Ok(_) => return Ok(false),
        Err(error) => return Err(failed(error)),
    }
    before_the_sync(root)
        .and_then(|()| file_io::sync::full(root.handle()))
        .map_err(failed)?;
    removed(root)
}

/// The end of a restore: the mark goes, durably, and only then a kept list of an older form beside
/// it. The answer tells the two apart. An error is a mark that this run could not clear. `Some`
/// words are a restore that finished, whose mark is gone for good, and a list that stays: a later
/// run or start removes it.
///
/// # Errors
///
/// Where the removal of the mark or the sync after it fails.
pub(super) fn finished(root: &PinnedRoot) -> Result<Option<String>, StoreError> {
    let shown = super::unfinished_path(root.path());
    let failed = |error| failed_at("clearing the mark a restore left", &shown, error);
    match rustix::fs::unlinkat(root.handle(), UNFINISHED, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(failed(error)),
    }
    super::hooks::stops::abort_at("finished:unlinked");
    before_the_sync(root)
        .and_then(|()| file_io::sync::full(root.handle()))
        .map_err(failed)?;
    reached("the mark removal synced");
    hooks::stops::reached(hooks::stops::MARK_GONE)?;
    if let Err(error) = removed(root) {
        return Ok(Some(format!(
            "the list of the redactions of an older form beside the mark was not removed, or its \
             removal may not be durable: {error}. A later run or start removes it"
        )));
    }
    hooks::stops::reached(hooks::stops::LIST_GONE)?;
    Ok(None)
}

/// The stops of a restore at the steps of the kept list, which a test of the binary sets.
mod hooks {
    /// The points where a test of another crate stops the kept list, as a crash would there. Only the
    /// feature `test-support` builds them, and only in a build with debug assertions.
    #[cfg(all(debug_assertions, feature = "test-support"))]
    pub mod stops {
        use std::cell::Cell;

        use super::super::{Message, StoreError};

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

        pub(in crate::backup::kept_list) const MARK_GONE: &str = "";
        pub(in crate::backup::kept_list) const LIST_GONE: &str = "";

        pub(in crate::backup::kept_list) fn reached(_: &'static str) -> Result<(), StoreError> {
            Ok(())
        }
    }

    /// The seams of the tests at the syncs of the root that come before a removal of a kept list: a
    /// record of each sync and each removal, in order, and a sync that fails. Only the tests and the
    /// feature `test-support` build them, and only in a build with debug assertions.
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    pub mod stops_of_the_mark {
        use std::cell::{Cell, RefCell};

        use super::super::PinnedRoot;

        thread_local! {
            static EVENTS: RefCell<Option<Vec<&'static str>>> = const { RefCell::new(None) };
            static FAILS: Cell<bool> = const { Cell::new(false) };
        }

        /// Record each sync and each removal on this thread from now, or stop with `false`.
        pub fn recording(on: bool) {
            EVENTS.with(|events| *events.borrow_mut() = on.then(Vec::new));
        }

        /// What was recorded since [`recording`].
        pub fn events() -> Vec<&'static str> {
            EVENTS.with(|events| events.borrow().clone().unwrap_or_default())
        }

        /// Fail each sync of the root before a removal of a kept list on this thread, or none.
        pub fn fail_the_sync(fails: bool) {
            FAILS.with(|cell| cell.set(fails));
        }

        pub(in crate::backup) fn record(event: &'static str) {
            EVENTS.with(|events| {
                if let Some(events) = events.borrow_mut().as_mut() {
                    events.push(event);
                }
            });
        }

        pub(in crate::backup) fn synced(_: &PinnedRoot) -> rustix::io::Result<()> {
            match FAILS.with(Cell::get) {
                true => Err(rustix::io::Errno::IO),
                false => Ok(()),
            }
        }
    }

    /// Outside the tests and the feature `test-support`, or in a build without debug assertions, the
    /// seams do nothing.
    #[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
    pub(in crate::backup) mod stops_of_the_mark {
        use super::super::PinnedRoot;

        #[inline(always)]
        pub(in crate::backup) fn record(_: &'static str) {}

        #[inline(always)]
        pub(in crate::backup) fn synced(_: &PinnedRoot) -> rustix::io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(all(debug_assertions, feature = "test-support"))]
pub use hooks::stops;
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub use hooks::stops_of_the_mark;

/// The seam of the tests before a sync of the root that the removal of a kept list waits for.
pub(super) fn before_the_sync(root: &PinnedRoot) -> rustix::io::Result<()> {
    hooks::stops_of_the_mark::synced(root)
}

/// The record of the tests of a step that the removal of a kept list waits for.
pub(super) fn reached(event: &'static str) {
    hooks::stops_of_the_mark::record(event);
}
