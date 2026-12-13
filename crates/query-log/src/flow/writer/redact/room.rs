//! The room of the month files in memory mode, on the side of the writer: the file of the
//! newest seal, which the prune by room keeps also with the rollups off, and the retire of a
//! month file before a delete or a rename of it. A store on the disk has no room.

use crate::durable::DurableError;
use crate::rollup::{Hold, MONTH_FOLDER, MonthError, Rollups, months};

use super::Writer;

impl Writer {
    /// What the holds of the purges keep now: nothing yet, as no purge holds room.
    #[allow(clippy::unused_self)]
    pub(in crate::flow::writer) fn hold_now(&self) -> Hold {
        Hold::default()
    }

    /// The file of the newest seal, where the rollups are off: the prune by room keeps it. It is
    /// the file that the start found it in, and the rollups keep it while they run. Where no
    /// seal reads, as in a file of a later version, it is the newest month file.
    ///
    /// # Errors
    ///
    /// A list of the month files that failed.
    pub(super) fn newest_month(&self) -> Result<Option<(i32, u8)>, MonthError> {
        match self.newest_seal_file() {
            Some(month) => Ok(Some(month)),
            None => Ok(months(&self.tree)?.last().copied()),
        }
    }

    /// The month of the file of the newest seal: from the rollups while they run, else as the
    /// start or the last close found it.
    fn newest_seal_file(&self) -> Option<(i32, u8)> {
        self.rollups
            .as_ref()
            .map_or(self.last_sealed_file, Rollups::last_sealed_file)
    }

    /// Retire the file at `path` before a delete or a rename of it, in memory mode: a reader that
    /// still holds it keeps its blocks in the account. Only the files of the month files count.
    ///
    /// # Errors
    ///
    /// A stat of the file that failed.
    pub(super) fn retire(&self, path: &str) -> Result<(), DurableError> {
        match self.room.as_deref() {
            Some(room)
                if path
                    .strip_prefix(MONTH_FOLDER)
                    .is_some_and(|rest| rest.starts_with('/'))
                    && !path.contains('\0') =>
            {
                room.retire(&self.tree, path)
            }
            _ => Ok(()),
        }
    }
}
