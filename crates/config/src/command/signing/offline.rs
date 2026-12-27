//! What a change of a key file asks and reads with the server stopped.
//!
//! No start ran in this process, so nothing in memory says what an earlier change of the zone left. The
//! store and the ledger say it, and only a start ends it. The caller holds the lock of the state root,
//! so no server and no other command changes them meanwhile.

use std::sync::Arc;

use dns_proto::Name;
use state::Cleanup;
use tadoru_core::Revision;
use zone::{Zone, ZoneId};

use super::on::SignOnError;
use super::run::SourceKey;
use super::source_at::Records;
use crate::command::hand_edit::frozen;
use crate::command::witness::apex_key;
use crate::command::{CommandError, ConfigManager, Locked, Payload};

impl Locked<'_> {
    /// Hold the serial witness, and refuse where a start has something to end first for the zone `id` at
    /// `apex`. It is asked before the row of a change and before each look at the key files.
    ///
    /// # Errors
    ///
    /// That refusal, or a store that does not read.
    pub(super) fn nothing_for_a_start(
        &self,
        id: &ZoneId,
        apex: &Name<'_>,
    ) -> Result<(), SignOnError> {
        let start_first = || Err(SignOnError::StartFirst(id.clone()));
        self.hold_witness_stopped().map_err(CommandError::from)?;
        let protected = self.protected();
        if !protected.knows_each_name() {
            return Err(SignOnError::FactsLost(id.clone()));
        }
        let key = apex_key(apex);
        for head in protected.decisions() {
            let Some(decision) = self.decision_of(&head.command)? else {
                continue;
            };
            let targets = &decision.targets;
            // The record of an ended signing whose key file stays says that this key is out of use. No
            // start takes such a record away, so none of its zones waits for one.
            let is_kept = targets
                .iter()
                .any(|stored| stored.cleanup == Cleanup::Stays);
            let is_here = targets.iter().any(|stored| {
                let target = &stored.target;
                target.apex == key || target.zone_id.as_deref() == Some(id.as_str())
            });
            if is_here && (head.end.is_none() || !is_kept) {
                return start_first();
            }
        }
        let overrides = self.control.received_overrides()?;
        if overrides.iter().any(|row| row.apex == key) {
            return start_first();
        }
        for command in self.control.unfinished()? {
            let zones = self.control.zones_of(&command.id)?;
            let is_here = zones.is_empty() || zones.iter().any(|zone| zone == id.as_str());
            if command.revision.is_some() || is_here {
                return start_first();
            }
        }
        Ok(())
    }

    /// Refuse a change of the files of a zone whose key file alone waits for its place, because only a
    /// start ends that. The guard has no cause to stop such a zone, so it says nothing here. A change of
    /// another zone goes on: a rollback can be what lets the server start.
    ///
    /// # Errors
    ///
    /// [`CommandError::NotSettled`] with the command of that key file.
    pub(super) fn waits_for_a_start(&self, payload: &Payload) -> Result<(), CommandError> {
        for (command, zone) in self.protected().keys_alone() {
            // One with no id that reads names no zone, and then each change waits.
            if ZoneId::new(zone)
                .ok()
                .is_none_or(|id| self.changes_zone(payload, &id))
            {
                return Err(CommandError::NotSettled {
                    command: command.clone(),
                });
            }
        }
        Ok(())
    }
}

impl ConfigManager {
    /// The zone `id` at `apex` as the next start serves it from `revision`, and what its records were made
    /// from. The journal is read as that start reads it.
    ///
    /// # Errors
    ///
    /// Why that start does not serve it as it is here: a thaw that it appends first, a freeze, records that
    /// do not read, or a stop by its row of the serial witness. The row does not count where the name is
    /// held, because the hold stops it anyway.
    pub(super) fn zone_of_a_start(
        &self,
        id: &ZoneId,
        apex: &Name<'_>,
        revision: Revision,
    ) -> Result<(Arc<Zone>, SourceKey), SignOnError> {
        let stopped = |reason: String| SignOnError::Stopped {
            zone: id.clone(),
            reason,
        };
        let named = self.named_at(apex, revision).map_err(stopped)?;
        let named = named.filter(|(named, _)| named == id);
        let named = named.ok_or_else(|| stopped(format!("another zone has the name {apex}")))?;
        // The read below gives such a zone as thawed, and only a start makes that true.
        if self.owes_thaw(id, revision)? {
            return Err(SignOnError::StartFirst(id.clone()));
        }
        let (zone, key) = match self.records_of(&named, revision) {
            Records::Read { frozen: true, .. } => {
                let why = format!("zone {id} is frozen. Thaw it first, with tadoru zone thaw {id}");
                return Err(frozen(self, id, &why).into());
            }
            Records::Read { zone, key, .. } => (zone, key),
            Records::Off => return Err(SignOnError::Off(id.clone())),
            Records::NotPrimary => return Err(SignOnError::NeverSigned(id.clone())),
            Records::InDoubt(why) | Records::Damaged(why) | Records::NotRead(why) => {
                return Err(stopped(why));
            }
        };
        if !self.protected().is_held(apex)
            && let Some(reason) = self.row_stop_of(&zone)
        {
            return Err(stopped(reason));
        }
        Ok((zone, key))
    }
}
