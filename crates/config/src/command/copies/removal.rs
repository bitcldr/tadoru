//! The deletion of the files of the copy of a zone that is no longer a secondary, under the lock
//! of the applier, so it never races a load.

use zone::ZoneId;
use zone_store::secondary_copies::PlaceError;

use crate::command::{ConfigManager, ZonesHandle};

/// What [`ZonesHandle::remove_copy_files`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyFiles {
    /// The applier holds no copy of the zone, so its files are gone. Whether any file went.
    Removed(bool),
    /// The applier holds a copy of the zone, which a load put in place for the zone of the
    /// revision in force, so its files stay.
    Held,
    /// The applier is closed for a stop of the server, so nothing was deleted.
    Stopping,
}

impl ZonesHandle<'_> {
    /// Delete the copy of zone `id`, its `secondary.checked` and its temporary files, under the
    /// lock of the applier, where the applier holds no copy at the id. A load takes the same
    /// lock, so the files of a copy that the applier holds never go, and a copy that a load puts
    /// in place after the deletion is held.
    ///
    /// # Errors
    ///
    /// A deletion of a file that failed.
    pub fn remove_copy_files(self, id: &ZoneId) -> Result<CopyFiles, PlaceError> {
        let Ok(applying) = self.manager.hold_applying() else {
            return Ok(CopyFiles::Stopping);
        };
        let locked = applying.locked();
        if locked.held_copy(id).is_some() || locked.holds_root_at(id) {
            return Ok(CopyFiles::Held);
        }
        zone_store::secondary_copies::remove(&self.manager.roots.state.path, id)
            .map(CopyFiles::Removed)
    }
}

impl ConfigManager {
    /// Delete the copy of zone `id`, its `secondary.checked` and its temporary files, which an
    /// earlier secondary at the id left, for a convert that makes a secondary there. The caller
    /// holds the lock of the applier and calls it before the stage of the revision, so no start
    /// ever reads that copy for the new secondary. Whether any file went.
    ///
    /// # Errors
    ///
    /// A deletion of a file that failed.
    pub(in crate::command) fn remove_left_copy(&self, id: &ZoneId) -> Result<bool, PlaceError> {
        zone_store::secondary_copies::remove(&self.roots.state.path, id)
    }
}
