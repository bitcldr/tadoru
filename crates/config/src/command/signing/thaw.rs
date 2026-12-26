//! The thaw of a signed zone: what it may change, and the head of its journal around the frame.

use state::JournalPlace;
use tadoru_core::Revision;
use zone::{Zone, ZoneId};

use super::guard::{Candidate, Protected};
use super::source::NoSource;
use crate::command::journal::updates::{Head, history_of};
use crate::command::{CommandError, ConfigManager};

impl Protected {
    /// Whether the hold of its name is all that stops the signed zone `candidate`. Facts that are
    /// lost can hide another stop, so the answer is no then.
    pub(in crate::command) fn is_held_alone(&self, candidate: &Zone) -> bool {
        Candidate::Zone(candidate).is_signed()
            && self.is_held(candidate.apex())
            && self.knows_each_name()
    }
}

impl ConfigManager {
    /// Refuse the thaw of `zone` where no decision can take it: with the server stopped, and for a
    /// name that was served signed and has no signing policy. A running server decides the thaw of a
    /// zone with a policy, and the guard of its generation judges the edit.
    ///
    /// # Errors
    ///
    /// As [`ConfigManager::signing_refusal`].
    pub(in crate::command) fn thaw_refusal(&self, zone: &ZoneId) -> Result<(), CommandError> {
        let served = self.served_zone(zone).filter(|_| self.serves_a_set());
        match served.is_some_and(|served| served.policy.is_some()) {
            true => Ok(()),
            false => self.signing_refusal(zone),
        }
    }

    /// Note that the journal of `zone` gets a frame after `place`, whose end nobody knows until
    /// [`ConfigManager::head_moves`]. A start has no head to note, because its replay makes each one.
    pub(super) fn head_waits(&self, zone: &ZoneId, place: JournalPlace) {
        if self.serves_a_set() {
            self.set_head(zone, Head::Unsettled { known: place });
        }
    }

    /// Note that the journal of `zone` holds `octets`, synced, and that the zone of `revision` holds
    /// each transaction of it.
    pub(super) fn head_moves(
        &self,
        zone: &ZoneId,
        octets: &[u8],
        place: JournalPlace,
        revision: Revision,
    ) -> Result<(), NoSource> {
        if !self.serves_a_set() {
            return Ok(());
        }
        let reading = zone::journal::outline(octets)
            .map_err(|error| NoSource::Unknown(format!("its journal does not read: {error}")))?;
        self.set_head(
            zone,
            Head::At {
                place,
                history: history_of(&reading),
                revision: revision.value(),
                header_base: reading.header.base,
            },
        );
        Ok(())
    }
}
