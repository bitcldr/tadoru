//! The states of the zones that the expiry sweep passes over, for its scheduler (task 22 of
//! `11-console-parity/01-zone-editing.md`, "What blocks a sweep").

use super::super::ConfigManager;
use super::super::updates::{ZoneState, marked_at_head};
use super::PassedOver;

impl ConfigManager {
    /// Each zone of `snapshot` that the expiry sweep passes over for a state that the manager
    /// knows, with that state: the states of [`ConfigManager::zone_states`], with a zone that the
    /// record of the revision lists at its files named `Listed` rather than `AtFiles`. A record
    /// that does not read names no listed zone, as for the health report.
    pub fn expiry_states(
        &self,
        snapshot: &crate::live::Snapshot,
    ) -> Vec<(zone::ZoneId, PassedOver)> {
        let read = self
            .recorded_generation(snapshot.revision)
            .and_then(|record| {
                record
                    .map(|record| {
                        let listed = self.listed_in(&record, snapshot.revision, false)?;
                        Ok((listed, marked_at_head(&record)))
                    })
                    .transpose()
            });
        let (listed, at_head) = match read {
            Ok(Some(read)) => read,
            Ok(None) | Err(_) => (Vec::new(), Default::default()),
        };
        self.states_of(snapshot, &listed, &at_head)
            .into_iter()
            .map(|(id, state, _)| {
                let passed = match state {
                    ZoneState::Off => PassedOver::Off,
                    ZoneState::Stopped => PassedOver::Stopped,
                    ZoneState::AtFiles if listed.iter().any(|(listed, _)| *listed == id) => {
                        PassedOver::Listed
                    }
                    ZoneState::AtFiles => PassedOver::AtFiles,
                    ZoneState::Unsettled => PassedOver::Unsettled,
                };
                (id, passed)
            })
            .collect()
    }
}
