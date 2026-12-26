//! The end of a command whose frame is in the journal of a signed zone: it comes after the
//! publication of the version that has the change, and never at the frame.
//!
//! A frame of such a zone alone serves nothing. So the start leaves its command as it is, and asks
//! here again once it published.

use std::collections::{BTreeMap, HashSet};

use tadoru_core::{CommandId, CommandState, UnixSeconds};
use zone::{ZoneId, Zones};

use super::guard::Candidate;
use crate::command::journal::updates::{Replayed, Scan, Source, row_digest};
use crate::command::{ConfigManager, Locked};
use state::{JournalPlace, StoreError};

/// The journal of each signed zone whose published version has every change of it, with the last
/// sequence or the base, by the zone.
#[derive(Debug, Default)]
pub(in crate::command) struct Published(BTreeMap<ZoneId, ([u8; 16], u64)>);

impl Published {
    /// What `zones`, the set that the start published, serves of the journals that `replayed`
    /// proved.
    pub(in crate::command) fn of(replayed: &Replayed, zones: &Zones) -> Self {
        let zones = zones
            .iter()
            .filter(|zone| Candidate::Zone(zone).is_signed() && zone.stopped().is_none());
        let ends = zones.filter_map(|zone| match replayed.source_of(zone.id()) {
            Source::Accepted {
                journal,
                end,
                source,
            } if zone.source_digest() == *source => {
                Some((zone.id().clone(), (*journal, end.sequence)))
            }
            _ => None,
        });
        Self(ends.collect())
    }

    /// Whether the zone `id` serves a version of the whole journal that the start proved.
    pub(in crate::command) fn serves(&self, id: &ZoneId) -> bool {
        self.0.contains_key(id)
    }

    /// Whether the version that the zone `id` serves has the frame at `place`.
    pub(in crate::command) fn has(&self, id: &ZoneId, place: JournalPlace) -> bool {
        self.0
            .get(id)
            .is_some_and(|(journal, last)| *journal == place.journal && place.sequence <= *last)
    }
}

/// Whether `start` proved the end of the journal of each zone of `zones`, and `scan`, which found no
/// frame of a command, read each one up to that end.
fn is_absent(start: &Replayed, zones: &[String], scan: &Scan) -> bool {
    let ends = |zone: &String| {
        let source = ZoneId::new(zone).map(|id| start.source_of(&id));
        let Ok(Source::Accepted { journal, end, .. }) = source else {
            return false;
        };
        let end = JournalPlace {
            journal: *journal,
            sequence: end.sequence,
        };
        scan.journals.get(zone) == Some(&end)
    };
    !zones.is_empty() && zones.iter().all(ends)
}

impl Locked<'_> {
    /// End each command that waits and whose every frame is in a version of `published`. A change
    /// of records is none of them, because its answer goes with its own row. Where the ledger does
    /// not read or does not take it, the command stays, and the next try of the open work ends it.
    ///
    /// `start` is what the replay of a start proved. It ends each update in doubt that no journal has,
    /// where its own take-back worked and the earlier one did not. Where the ledger does not take that
    /// end, the command waits for the next start: a later try does not have the proof, because the
    /// journal can change after it.
    pub(in crate::command) fn end_commands(
        &self,
        published: &Published,
        start: Option<&Replayed>,
        now: UnixSeconds,
    ) {
        if published.0.is_empty() && start.is_none() {
            return;
        }
        if let Err(error) = self.end_each(published, start, now) {
            tracing::error!(
                error = error.to_string(),
                "a command of a signed zone waits, because the ledger failed: a later try ends it where \
                 the zone serves it, and the next start where no journal holds it"
            );
            self.unsettled().ends_again(true);
        }
    }

    /// [`Self::end_commands`] with what the replay of the start proved, and the end of each override
    /// that a cut left with none.
    pub(in crate::command) fn end_at_start(
        &self,
        published: &Published,
        start: Option<&Replayed>,
        now: UnixSeconds,
    ) {
        self.end_commands(published, start, now);
        self.settle_overrides(now);
    }

    fn end_each(
        &self,
        published: &Published,
        start: Option<&Replayed>,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        let waits: Vec<_> = self
            .control
            .unfinished()?
            .into_iter()
            .filter(|command| command.revision.is_none() && command.state == CommandState::Received)
            .collect();
        let ids: Vec<CommandId> = waits.iter().map(|command| command.id.clone()).collect();
        let records = self.control.record_change_commands(&ids)?;
        let mut digests = BTreeMap::new();
        for command in waits {
            if !records.contains(&command.id) && !command.id.as_str().starts_with("records:") {
                let digest = row_digest(&self.control, &command)?;
                digests.insert(command.id, digest);
            }
        }
        if digests.is_empty() {
            return Ok(());
        }
        let scan = self.scan_journals(&digests.values().copied().collect::<HashSet<_>>());
        for (command, digest) in digests {
            let zones = self.control.zones_of(&command)?;
            let found = scan.places.get(&digest).map_or(&[][..], Vec::as_slice);
            let is_served = |(zone, place): &(String, JournalPlace)| {
                ZoneId::new(zone).is_ok_and(|id| published.has(&id, *place))
            };
            let places = scan.places_in(&digest, &zones);
            if !scan.complete_for(&zones) {
                // A read that failed is no answer. The scan logged its cause.
                let served =
                    |zone: &String| ZoneId::new(zone).is_ok_and(|id| published.serves(&id));
                if zones.is_empty() || zones.iter().any(served) {
                    self.unsettled().ends_again(true);
                }
                continue;
            }
            if found.is_empty()
                && self.unsettled().is_in_doubt(&command)
                && start.is_some_and(|start| is_absent(start, &zones, &scan))
            {
                let reason = "the last run stopped before this finished, and no journal holds its \
                              transaction";
                self.control.fail_unwritten(&command, reason, now)?;
                self.unsettled().end_doubt(&command);
                continue;
            }
            if places.is_empty() || !found.iter().all(is_served) {
                continue;
            }
            self.finish_placed(&command, &places, now)?;
            self.unsettled().end_doubt(&command);
        }
        Ok(())
    }
}

impl ConfigManager {
    /// End `command`, whose frames are at `places`, as done. `Some` is the reason where another
    /// command holds a place, which only a journal changed by hand makes: `command` then ends as
    /// failed.
    ///
    /// # Errors
    ///
    /// Any other failure of the ledger. The frame is on the disk, so the command stays.
    pub(in crate::command) fn finish_placed(
        &self,
        command: &CommandId,
        places: &[JournalPlace],
        now: UnixSeconds,
    ) -> Result<Option<String>, StoreError> {
        let activated = CommandState::Activated;
        let done = self
            .control
            .finish_in_journals(command, activated, None, now, places);
        match done {
            Ok(()) => {
                tracing::warn!(
                    command = command.as_str(),
                    places = places.len(),
                    "finished a command whose transaction the last run wrote to a journal"
                );
                Ok(None)
            }
            Err(error @ StoreError::PlaceHeld { .. }) => {
                let reason = error.to_string();
                self.control
                    .set_state(command, CommandState::Failed, Some(&reason), now)?;
                tracing::error!(
                    command = command.as_str(),
                    reason,
                    "a command found in a journal could not be finished"
                );
                Ok(Some(reason))
            }
            Err(error) => Err(error),
        }
    }
}
