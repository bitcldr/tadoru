//! What the replay of the journals of a generation gives, and why it gives none.

use std::sync::Arc;

use zone::ZoneId;

use super::Head;
use crate::command::CommandError;
use crate::command::witness;

/// What the check of a generation replayed ([`ConfigManager::replay_for_generation`]).
#[derive(Debug, Default)]
pub(in crate::command) struct GenerationReplay {
    /// The head of each replayed zone, set once the generation is published.
    pub(super) heads: Vec<(ZoneId, Head)>,
    /// The zones that the start would stop for their journal, published stopped with the reason.
    pub(super) stopped: Vec<(ZoneId, Arc<str>)>,
    /// The zones of `stopped` whose journal differs from what this process wrote, with the reason,
    /// which stay held for that cause once the generation is published.
    pub(super) differing: Vec<(ZoneId, Arc<str>)>,
    /// The zones whose journal was read and is proven wrong, those held stopped included. A later
    /// reading of the same octets gives the same.
    pub(super) damaged: Vec<ZoneId>,
    /// The zones whose journal ends in a freeze that stands, with the freeze, published frozen.
    pub(super) frozen: Vec<(ZoneId, zone::journal::Frozen)>,
    /// The zones that the generation serves at their files: the reading replayed no journal of
    /// them, and this process holds none of them stopped. A zone whose journal holds no frame past
    /// the base that the generation marks is one of them, because its files hold every transaction
    /// of it: the serve gate moves its serial in its text.
    pub(super) at_files: Vec<ZoneId>,
    /// Each zone that the reading read under an id that this process had not read, with the
    /// doubt of its freeze state where it found one.
    pub(in crate::command) fresh: Vec<(ZoneId, Option<witness::FreezeDoubt>)>,
    /// The copies of the secondaries that the generation keeps.
    pub(super) copies: crate::command::copies::kept::KeptCopies,
}

/// Why the replay of a generation gives no set. The caller that tries it later asks which one it is.
#[derive(Debug)]
pub(in crate::command) enum Unreplayed {
    /// A journal or the ledger did not read, so nothing is known.
    Unread(CommandError),
    /// The set breaks a rule, or a zone that changes has a journal in its way.
    Refused(CommandError),
}

impl From<Unreplayed> for CommandError {
    fn from(why: Unreplayed) -> Self {
        match why {
            Unreplayed::Unread(error) | Unreplayed::Refused(error) => error,
        }
    }
}

/// What the replay of a generation says of the records of a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Records {
    /// The set holds them: the files, with the journal where one goes on top.
    Read,
    /// The journal is proven wrong, so no later reading gives them.
    Damaged,
    /// This reading says nothing of them.
    Unknown,
}

impl GenerationReplay {
    /// What the reading says of the records of zone `id`.
    pub(in crate::command) fn records_of(&self, id: &ZoneId) -> Records {
        match self.head_of(id).is_some() || self.serves_files_of(id) {
            true => Records::Read,
            false if self.damaged.contains(id) => Records::Damaged,
            false => Records::Unknown,
        }
    }

    /// The head that the replay of the generation gives zone `id`, where it replayed the zone.
    pub(in crate::command) fn head_of(&self, id: &ZoneId) -> Option<Head> {
        self.heads
            .iter()
            .find(|(zone, _)| zone == id)
            .map(|(_, head)| *head)
    }

    /// Whether the generation serves zone `id` at its files: the reading replayed no journal of
    /// it, and this process holds it not stopped.
    pub(in crate::command) fn serves_files_of(&self, id: &ZoneId) -> bool {
        self.at_files.contains(id)
    }

    /// The freeze that the journal of zone `id` ends in, where one stands.
    pub(in crate::command) fn frozen_of(&self, id: &ZoneId) -> Option<zone::journal::Frozen> {
        self.frozen
            .iter()
            .find(|(zone, _)| zone == id)
            .map(|(_, frozen)| *frozen)
    }
}
