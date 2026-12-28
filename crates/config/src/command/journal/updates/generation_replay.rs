//! What the replay of the journals of a generation gives, and why it gives none.

use std::sync::Arc;

use zone::ZoneId;

use super::{Head, OneReplay, Stop};
use crate::command::witness;
use crate::command::{CommandError, ConfigManager};

/// What the check of a generation replayed ([`ConfigManager::replay_for_generation`]).
#[derive(Debug, Default, Clone)]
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
    /// The zones that the reading stopped for their journal, those held stopped before included. It
    /// does not say whether one of them is frozen.
    pub(super) unread: Vec<ZoneId>,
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

impl ConfigManager {
    /// Whether a generation takes the doubt of the freeze state that `reading` gives zone `id`: where
    /// this process did not read the id before, or where it knows a freeze of the zone and the journal
    /// is gone. A gone journal is no reading that works, so it is no end of the freeze.
    pub(super) fn takes_doubt_of(&self, id: &ZoneId, reading: &Result<OneReplay, Stop>) -> bool {
        let gone = matches!(reading, Ok(one) if one.gone);
        !self.freeze_state_read(id) || (gone && self.knows_freeze_of(id))
    }
}

impl GenerationReplay {
    /// The head that the replay of the generation gives zone `id`, where it replayed the zone.
    pub(in crate::command) fn head_of(&self, id: &ZoneId) -> Option<Head> {
        self.heads
            .iter()
            .find(|(zone, _)| zone == id)
            .map(|(_, head)| *head)
    }

    /// Set the head of zone `id`, whose journal grew after the replay.
    pub(in crate::command) fn ends_at(&mut self, id: &ZoneId, head: Head) {
        self.heads.retain(|(zone, _)| zone != id);
        self.heads.push((id.clone(), head));
    }

    /// Take the end and the freeze of the journal of zone `id` from a later read, with no `head` for a
    /// zone at its files.
    pub(in crate::command) fn read_again(
        &mut self,
        id: &ZoneId,
        head: Option<Head>,
        frozen: Option<zone::journal::Frozen>,
    ) {
        if let Some(head) = head {
            self.ends_at(id, head);
            self.at_files.retain(|zone| zone != id);
        }
        self.frozen.retain(|(zone, _)| zone != id);
        self.frozen
            .extend(frozen.map(|frozen| (id.clone(), frozen)));
    }

    /// The place in its journal up to which zone `id` was replayed, with the digest of the journal
    /// up to there. `Some(None)` is a zone at its files, and `None` one of which nothing says it.
    pub(in crate::command) fn replayed_to(
        &self,
        id: &ZoneId,
    ) -> Option<Option<(state::JournalPlace, [u8; 32])>> {
        match self.heads.iter().find(|(zone, _)| zone == id) {
            Some((_, Head::At { place, history, .. })) => Some(Some((*place, *history))),
            Some(_) => None,
            None => self.serves_files_of(id).then_some(None),
        }
    }

    /// Whether the reading stopped a zone for its journal that this process did not hold stopped.
    pub(in crate::command) fn stops_a_zone(&self) -> bool {
        !self.stopped.is_empty()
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
