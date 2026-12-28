//! The handles that file the methods of the manager by aggregate. The order of the commands and
//! the generations stay on [`ConfigManager`]. Each other aggregate has a handle: a borrow of the
//! manager with nothing of its own, which takes no lock and holds nothing past the call of one of
//! its methods.

use state::StoreError;
use tadoru_core::{CommandId, Revision};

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

/// What a person reads of the audit, the rows of the acts that are no command, and the clean-up of both.
/// It writes no revision. The clean-up alone takes the lock of the applier.
#[derive(Clone, Copy)]
pub struct ActsHandle<'a> {
    pub(in crate::command) manager: &'a ConfigManager,
}

/// What a route asks before it submits a command: whether the ledger has the answer already, and which word
/// of the person the command needs. It applies nothing.
#[derive(Clone, Copy)]
pub struct EarlyHandle<'a> {
    pub(in crate::command) manager: &'a ConfigManager,
}

impl ActsHandle<'_> {
    /// [`ControlStore::begin_act`]: where it gives an error, the act must not run.
    pub fn begin(self, act: &state::NewAct<'_>) -> Result<Option<state::ActId>, StoreError> {
        self.manager.control.begin_act(act)
    }

    /// The acts below the row `below`, the newest write first, and with `only` those actions alone.
    pub fn page(
        self,
        below: i64,
        limit: usize,
        only: Option<&[state::ActAction]>,
    ) -> Result<Vec<state::Act>, StoreError> {
        self.manager.control.acts_page(Some(below), limit, only)
    }

    /// The commands below the place `below`, the newest write first, for the same list, and with
    /// `revisions` those that made a revision alone.
    pub fn commands(
        self,
        below: i64,
        limit: usize,
        revisions: bool,
    ) -> Result<Vec<state::CommandRow>, StoreError> {
        self.manager
            .control
            .commands_page(Some(below), limit, revisions)
    }

    /// [`ConfigManager::revisions`] without those that lost their words: what a person sees.
    pub fn history(
        self,
        before: Option<Revision>,
        limit: usize,
    ) -> Result<Vec<state::Recorded>, StoreError> {
        self.manager.control.history(before, limit)
    }

    /// The overrides of the signing below the place `below`, the newest write first, for the same
    /// list.
    pub fn overrides(
        self,
        below: i64,
        limit: usize,
    ) -> Result<Vec<state::OverrideListed>, StoreError> {
        self.manager.control.overrides_page(below, limit)
    }

    /// [`ControlStore::override_seen`].
    pub fn override_seen(
        self,
        id: &CommandId,
    ) -> Result<Option<(state::OverrideListed, state::OverrideSeen)>, StoreError> {
        self.manager.control.override_seen(id)
    }

    /// The command `id`, as the list has it.
    pub fn command(self, id: &CommandId) -> Result<Option<state::CommandRow>, StoreError> {
        self.manager.control.command_row(id)
    }

    /// The command that made `revision`, as the list has it.
    pub fn command_of(self, revision: Revision) -> Result<Option<state::CommandRow>, StoreError> {
        self.manager.control.command_row_of(revision)
    }

    /// [`state::ControlStore::changes_of`].
    pub fn changes_of(self, id: &CommandId) -> Result<Option<String>, StoreError> {
        self.manager.control.changes_of(id)
    }

    /// The zones whose records or keys the command `id` changed, in name order.
    pub fn zones_of(self, id: &CommandId) -> Result<Vec<String>, StoreError> {
        self.manager.control.zones_of(id)
    }

    /// [`state::ControlStore::values_of`].
    pub fn values_of(self, id: &CommandId) -> Result<Option<String>, StoreError> {
        self.manager.control.values_of(id)
    }

    /// [`ControlStore::end_act`]: the end of an act that is known to have ended.
    pub fn end(
        self,
        id: state::ActId,
        ended: Result<Option<&str>, &str>,
        now: tadoru_core::UnixSeconds,
    ) -> Result<(), StoreError> {
        self.manager.control.end_act(id, ended, now)
    }

    /// The acts, newest first, at most `limit`.
    pub fn recent(self, limit: usize) -> Result<Vec<state::Act>, StoreError> {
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

    /// What a route asks before it submits a command to this manager.
    pub const fn early(&self) -> EarlyHandle<'_> {
        EarlyHandle { manager: self }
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
const _: () = assert!(size_of::<EarlyHandle<'static>>() == size_of::<&ConfigManager>());
const _: () = assert!(size_of::<StoppedHandle<'static>>() == size_of::<&ConfigManager>());
