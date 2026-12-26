//! The handles that file the methods of the manager by aggregate. The order of the commands and
//! the generations stay on [`ConfigManager`]. Each other aggregate has a handle: a borrow of the
//! manager with nothing of its own, which takes no lock and holds nothing past the call of one of
//! its methods.

use super::ConfigManager;

/// The zones of a manager: their journals, with the checkpoints, the freezes and the thaws, the
/// updates and the changes of records that the journals take, the view of the zones and the times
/// of their records. What runs with the server stopped is behind [`StoppedHandle`].
#[derive(Clone, Copy)]
pub struct ZonesHandle<'a> {
    pub(in crate::command) manager: &'a ConfigManager,
}

/// The serial witness of a manager: its open at the start, the serials that it holds, the moves of
/// the serials that wait, and its commands. The commands run with the server stopped. A method that
/// runs with the server stopped is filed with the server stopped, except the commands of the
/// witness, which are here.
#[derive(Clone, Copy)]
pub struct WitnessHandle<'a> {
    pub(in crate::command) manager: &'a ConfigManager,
}

/// What runs with the server stopped, under the lock of the state root: the cut, the remake and the
/// statement of a zone, a checkpoint, and the reads of a restore. A method that runs with the server
/// stopped is filed here, except the commands of the witness, which are behind [`WitnessHandle`].
#[derive(Clone, Copy)]
pub struct StoppedHandle<'a> {
    pub(in crate::command) manager: &'a ConfigManager,
}

/// The signing of the zones of a manager.
#[derive(Clone, Copy)]
pub struct SigningHandle<'a> {
    pub(in crate::command) manager: &'a ConfigManager,
}

/// The rows of the acts that are no command. It writes no revision and takes no lock of the applier.
#[derive(Clone, Copy)]
pub struct ActsHandle<'a> {
    pub(in crate::command) manager: &'a ConfigManager,
}

impl ActsHandle<'_> {
    /// [`ControlStore::begin_act`]: where it gives an error, the act must not run.
    pub fn begin(self, act: &state::NewAct<'_>) -> Result<Option<state::ActId>, state::StoreError> {
        self.manager.control.begin_act(act)
    }

    /// [`ControlStore::end_act`]: the end of an act that is known to have ended.
    pub fn end(
        self,
        id: state::ActId,
        ended: Result<Option<&str>, &str>,
        now: tadoru_core::UnixSeconds,
    ) -> Result<(), state::StoreError> {
        self.manager.control.end_act(id, ended, now)
    }

    /// The acts, newest first, at most `limit`.
    pub fn recent(self, limit: usize) -> Result<Vec<state::Act>, state::StoreError> {
        self.manager.control.acts(limit)
    }
}

impl<'a> ZonesHandle<'a> {
    /// The signing of the zones.
    pub const fn signing(self) -> SigningHandle<'a> {
        SigningHandle {
            manager: self.manager,
        }
    }
}

impl ConfigManager {
    /// The zones of this manager.
    pub const fn zones(&self) -> ZonesHandle<'_> {
        ZonesHandle { manager: self }
    }

    /// The serial witness of this manager.
    pub const fn witness(&self) -> WitnessHandle<'_> {
        WitnessHandle { manager: self }
    }

    /// The rows of the acts that are no command, such as a flush of the cache.
    pub const fn acts(&self) -> ActsHandle<'_> {
        ActsHandle { manager: self }
    }

    /// What runs on this manager with the server stopped.
    pub const fn stopped(&self) -> StoppedHandle<'_> {
        StoppedHandle { manager: self }
    }
}

// Each handle is one borrow, so a call through it costs what a call on the manager costs.
const _: () = assert!(size_of::<ZonesHandle<'static>>() == size_of::<&ConfigManager>());
const _: () = assert!(size_of::<WitnessHandle<'static>>() == size_of::<&ConfigManager>());
const _: () = assert!(size_of::<SigningHandle<'static>>() == size_of::<&ConfigManager>());
const _: () = assert!(size_of::<ActsHandle<'static>>() == size_of::<&ConfigManager>());
const _: () = assert!(size_of::<StoppedHandle<'static>>() == size_of::<&ConfigManager>());
