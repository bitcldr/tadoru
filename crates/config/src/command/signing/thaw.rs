//! The thaw of a signed zone: what it may change, and the head of its journal around the frame.

use state::JournalPlace;
use zone::{Zone, ZoneId};

use super::guard::{Candidate, Kind, Named, Protected};
use crate::command::journal::updates::Head;
use crate::command::{CommandError, ConfigManager};
use settings::error::ConfigError;

impl Protected {
    /// Whether the hold of its name is all that stops the primary `candidate`, with a policy or with
    /// none. Facts that are lost can hide another stop, so the answer is no then.
    pub(in crate::command) fn is_held_alone(&self, candidate: &Zone) -> bool {
        Candidate::Zone(candidate).is_primary()
            && self.is_held(candidate.apex())
            && self.knows_each_name()
    }
}

impl ConfigManager {
    /// Refuse the freeze, the thaw or the checkpoint of `zone` where the signing does not take it:
    /// with the server stopped, and for a name that was served signed, is not held and has no signing
    /// policy. A running server takes a zone with a policy and a held primary: a freeze changes no
    /// record, and the guard of the generation of a thaw judges the edit.
    ///
    /// # Errors
    ///
    /// As [`ConfigManager::signing_refusal`]. With the server stopped, the words say to start it, where
    /// the running server takes the zone.
    pub(in crate::command) fn frozen_refusal(&self, zone: &ZoneId) -> Result<(), CommandError> {
        if !self.serves_a_set() {
            // The same question as below. A server that lost the facts takes no name for its hold.
            let is_held = || self.is_held(zone) && self.protected().knows_each_name();
            return self.signing_refusal(zone).map_err(|refused| {
                match self.has_policy_on_disk(zone) || is_held() {
                    true => CommandError::Invalid(ConfigError::invalid(
                        &self.roots.config.path,
                        "signing",
                        format!(
                            "zone {zone} is signed or held, and only a running server freezes, \
                             thaws or checkpoints it. Start the server, then run this again"
                        ),
                    )),
                    false => refused,
                }
            });
        }
        let served = self.served_zone(zone);
        let takes = |served: Named| {
            let is_held = || {
                let protected = self.protected();
                protected.knows_each_name() && protected.is_held(&served.apex)
            };
            served.kind == Kind::Primary && (served.policy.is_some() || is_held())
        };
        match served.is_some_and(takes) {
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

    /// Note `head`, the end of the journal of `zone` once its frame is synced. The zone that is next to
    /// serve holds each transaction of that journal.
    pub(super) fn head_moves(&self, zone: &ZoneId, head: Head) {
        if self.serves_a_set() {
            self.set_head(zone, head);
        }
    }
}
