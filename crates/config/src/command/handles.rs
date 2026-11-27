//! The handles that file the methods of the manager by aggregate. The order of the commands and
//! the generations stay on [`ConfigManager`]. Each other aggregate has a handle: a borrow of the
//! manager with nothing of its own, which takes no lock and holds nothing past the call of one of
//! its methods.

use super::ConfigManager;

/// The zones of a manager: their journals, with the checkpoints, the freezes and the thaws, the
/// updates and the changes of records that the journals take, the view of the zones and the times
/// of their records. What runs with the server stopped is not here.
#[derive(Clone, Copy)]
pub struct ZonesHandle<'a> {
    pub(in crate::command) manager: &'a ConfigManager,
}

impl ConfigManager {
    /// The zones of this manager.
    pub const fn zones(&self) -> ZonesHandle<'_> {
        ZonesHandle { manager: self }
    }
}

// Each handle is one borrow, so a call through it costs what a call on the manager costs.
const _: () = assert!(size_of::<ZonesHandle<'static>>() == size_of::<&ConfigManager>());
