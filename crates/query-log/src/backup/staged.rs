//! What a restore says of the segments of a staged archive: whether the newest one ends in a torn
//! tail, and which hold a frame of a later version. It reads the heads and the trailers of the
//! segments, and gives paths and a mark alone: no id, no bloom, no count and no row.

use std::path::Path;
use std::sync::Arc;

use super::TREE;
use crate::durable::Tree;
use crate::keep_out::{Hold, KeepBackupsOut};
use crate::segment::{self, Kept, Shape};

/// What a restore says of the segments of the tree of a staged archive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StagedSegments {
    /// The newest segment with a number was not sealed, and its input is not known in full: it
    /// ends in half of a frame that the backup caught while it was written.
    pub torn_newest: bool,
    /// The path of each segment below the tree that holds a frame of a later version, in the order
    /// of the log.
    pub later: Vec<String>,
}

/// The segments of the tree of the query log in `state_root`, a state folder of a staged archive,
/// read with no write: no delete, no seal and no gap. The tree is made where it is missing, as the
/// start of a server makes it, and it then holds no segment.
///
/// # Errors
///
/// The words of a folder or a file that does not read or that the layer does not trust.
pub fn staged_segments(state_root: &Path) -> Result<StagedSegments, String> {
    // A staging folder of a restore holds no writer, and no backup takes it: no hold is needed.
    let out: Arc<dyn KeepBackupsOut> = Arc::new(|| Ok(Some(Box::new(()) as Hold)));
    let tree = Tree::make(state_root, TREE, out).map_err(|error| error.to_string())?;
    let segments = segment::survey(&tree).map_err(|error| error.to_string())?;
    let newest = segments.iter().rev().find(|known| known.number.is_some());
    Ok(StagedSegments {
        torn_newest: newest
            .is_some_and(|known| known.shape == Shape::Unsealed && !known.input_known),
        later: segments
            .iter()
            .filter(|known| known.shape == Shape::Kept(Kept::Later))
            .map(|known| known.place.path())
            .collect(),
    })
}
