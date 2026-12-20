//! The line of the mark of a restore that holds the decision of its first preflight about the
//! serial witness of the node, the selection of a restore, and the publication of its build.

use std::path::PathBuf;

use tadoru_core::UnixSeconds;

use super::{Message, PinnedRoot, Staged, StoreError, UNFINISHED, failed_at};
use crate::control::NodeMark;

/// The start of the third line of the mark, which holds the node mark of the first preflight.
pub(super) const NODE_WITNESS: &str = "node witness: ";

/// The third line of the mark for the node mark `mark`: `first start`, `unknown`, or `since` and
/// the seconds of the mark.
pub(super) fn line(mark: NodeMark) -> String {
    match mark {
        NodeMark::Known(None) => format!("{NODE_WITNESS}first start"),
        NodeMark::Unknown => format!("{NODE_WITNESS}unknown"),
        NodeMark::Known(Some(at)) => format!("{NODE_WITNESS}since {}", at.value()),
    }
}

/// The node mark that the first preflight of the restore under `root` wrote into its mark, for a
/// run again of the same archive. `None` where no mark stands, and where the mark comes from a
/// build that wrote no such line: a run then takes the mark of a new look.
///
/// # Errors
///
/// [`StoreError::Failed`] where the mark does not read, or holds the line with a value that this
/// build does not know.
pub fn marked_node_witness(root: &PinnedRoot) -> Result<Option<NodeMark>, StoreError> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read as _;
    let shown = root.path().join(UNFINISHED);
    let opened = match rustix::fs::openat(
        root.handle(),
        UNFINISHED,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(opened) => opened,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(failed_at("reading the mark a restore left", &shown, error)),
    };
    let mut text = String::new();
    std::fs::File::from(opened)
        .read_to_string(&mut text)
        .map_err(|error| StoreError::failed("reading the mark a restore left", &error))?;
    let Some(value) = text
        .lines()
        .nth(2)
        .and_then(|line| line.strip_prefix(NODE_WITNESS))
    else {
        return Ok(None);
    };
    let since = value.strip_prefix("since ").map(str::parse::<i64>);
    match (value, since) {
        ("first start", _) => Ok(Some(NodeMark::Known(None))),
        ("unknown", _) => Ok(Some(NodeMark::Unknown)),
        (_, Some(Ok(at))) => Ok(Some(NodeMark::Known(Some(UnixSeconds::new(at))))),
        _ => Err(StoreError::failed(
            "reading the mark a restore left",
            &Message(format!(
                "{} names the witness of the node as {value:?}, which this build does not read",
                shown.display()
            )),
        )),
    }
}

/// The text of the mark of an unfinished restore in `root`, read through the pinned root with no
/// link followed and no wait: `None` where no mark stands, where it is no regular file, such as a
/// FIFO planted at its name, or where it does not read. For the words of a refusal under a mark.
fn mark_text(root: &PinnedRoot) -> Option<String> {
    use rustix::fs::{FileType, Mode, OFlags};
    use std::io::Read as _;
    let opened = rustix::fs::openat(
        root.handle(),
        UNFINISHED,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let stat = rustix::fs::fstat(&opened).ok()?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return None;
    }
    let mut text = String::new();
    std::fs::File::from(opened)
        .take(MARK_MOST_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

/// The archive that the mark of an unfinished restore in `root` names, as a hint for the words of
/// a refusal under that mark: the path as the first run showed it. `None` where the mark does not
/// read ([`mark_text`]), where it has no whole line `A restore of <archive> started and did not
/// finish.`, or where that path is relative, since a relative path can name another archive from
/// another working directory. A path with a line break gives no whole line.
pub fn unfinished_archive(root: &PinnedRoot) -> Option<PathBuf> {
    let text = mark_text(root)?;
    let archive = text.lines().find_map(|line| {
        line.strip_prefix("A restore of ")?
            .strip_suffix(" started and did not finish.")
    })?;
    let archive = PathBuf::from(archive);
    archive.is_absolute().then_some(archive)
}

/// The fingerprint of the archive whose restore left the mark in `root`, its first line, where the
/// mark reads ([`mark_text`]).
pub fn unfinished_fingerprint(root: &PinnedRoot) -> Option<String> {
    let text = mark_text(root)?;
    let first = text.lines().next()?.trim();
    (!first.is_empty()).then(|| first.to_owned())
}

/// The most bytes of a mark that [`mark_text`] reads: a mark holds a fingerprint, a list of sealed
/// files and a path.
const MARK_MOST_BYTES: u64 = 4 * 1024 * 1024;

impl Staged {
    /// The entries of the archive that this run opens and places, sorted: each entry less those
    /// that it leaves in the archive. The marker of the publication of the restore holds it, so a
    /// run of the same archive with another selection builds again.
    pub fn selection(&self) -> Vec<String> {
        let mut placed: Vec<String> = self
            .manifest
            .entries
            .iter()
            .filter(|entry| !self.left_in_archive(&entry.path))
            .map(|entry| entry.path.to_string_lossy().into_owned())
            .collect();
        placed.sort();
        placed
    }
}

/// Publish the build of a restore, `state.sqlite.restore` in the pinned root, at `state.sqlite`, of
/// the kind "a restore" with the archive and the selection of `restored`, after the other files of
/// the archive are in place. `held` is the hold of the accounts that the restore took. The steps go
/// by the path, so they run only where that path still names the root.
///
/// # Errors
///
/// The errors of the publication, and a path that no longer names the root.
pub fn publish_restore(
    root: &PinnedRoot,
    held: &crate::auth_lock::AuthLock,
    restored: crate::publish::Restored,
) -> Result<crate::publish::Published, crate::state_file::StateFileError> {
    root.still_at_its_path()?;
    let kind = crate::publish::Kind::Restore(restored);
    Ok(crate::publish::publish(root.path(), kind, held)?)
}
