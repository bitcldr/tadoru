//! The line of the mark of a restore that holds the decision of its first preflight about the
//! serial witness of the node, the selection of a restore, and the publication of its build.

use std::path::{Path, PathBuf};

use tadoru_core::UnixSeconds;

use super::{Mark, Message, PinnedRoot, Staged, StoreError, UNFINISHED};
use crate::control::NodeMark;
use crate::witness::RanPointer;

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

/// The start of the line of the mark after the node line, which holds the pointer of the node from
/// before the restore placed a file.
pub(super) const NODE_POINTER: &str = "node pointer: ";

/// What a mark holds of the node from before the restore: the node mark of the first preflight, and
/// the revision that the pointer of the node named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkedNode {
    pub mark: NodeMark,
    pub pointer: RanPointer,
}

impl From<NodeMark> for MarkedNode {
    /// `mark` where nothing says which revision the pointer named.
    fn from(mark: NodeMark) -> Self {
        Self {
            mark,
            pointer: RanPointer::Unknown,
        }
    }
}

/// The line of the mark for `pointer`: `none`, `unknown`, or `revision` and its number.
pub(super) fn pointer_line(pointer: RanPointer) -> String {
    match pointer {
        RanPointer::At(None) => format!("{NODE_POINTER}none"),
        RanPointer::Unknown => format!("{NODE_POINTER}unknown"),
        RanPointer::At(Some(revision)) => format!("{NODE_POINTER}revision {revision}"),
    }
}

/// The pointer of `value`, the text of the line after [`NODE_POINTER`]. `None` for a text that
/// [`pointer_line`] does not write.
pub(super) fn pointer_of(value: &str) -> Option<RanPointer> {
    match value {
        "none" => Some(RanPointer::At(None)),
        "unknown" => Some(RanPointer::Unknown),
        _ => {
            let revision = value.strip_prefix("revision ")?.parse().ok()?;
            Some(RanPointer::At(Some(revision)))
        }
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
    match Mark::read(root)? {
        Some(mark) => mark.node_mark(root),
        None => Ok(None),
    }
}

impl Mark {
    /// [`marked_node_witness`] of this mark, read already, of the state root `root`.
    ///
    /// # Errors
    ///
    /// As [`marked_node_witness`].
    pub fn node_mark(&self, root: &PinnedRoot) -> Result<Option<NodeMark>, StoreError> {
        let shown = root.path().join(UNFINISHED);
        let Some(value) = self.node() else {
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
}

/// The archive that the mark of an unfinished restore in `root` names, as a hint for the words of
/// a refusal under that mark ([`Mark::hint`]). `None` where no mark stands or where it does not
/// read.
pub fn unfinished_archive(root: &PinnedRoot) -> Option<PathBuf> {
    Mark::read(root)
        .ok()
        .flatten()
        .and_then(|mark| mark.hint().map(Path::to_path_buf))
}

/// The fingerprint of the archive whose restore left the mark in `root`, its first line, where the
/// mark reads.
pub fn unfinished_fingerprint(root: &PinnedRoot) -> Option<String> {
    let mark = Mark::read(root).ok().flatten()?;
    let first = mark.fingerprint();
    (!first.is_empty()).then(|| first.to_owned())
}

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
/// the archive are in place. `held` is the hold of the accounts that the restore took. The name
/// that the old state file gets is chosen below the pinned root. The steps go by the path, so they
/// run only where that path still names the root, and where a watch of the root saw no move: the
/// marker then says that every other file of the archive is in this root, which a run again rests
/// on.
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
    Ok(crate::publish::publish_below(
        Some(root.descriptor()),
        root.path(),
        kind,
        held,
    )?)
}
