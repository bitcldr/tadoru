//! The states of the zones that the expiry sweep passes over, for its scheduler.

use super::super::updates::{ZoneState, marked_at_head};
use super::PassedOver;
use crate::command::ZonesHandle;

impl ZonesHandle<'_> {
    /// Each zone of `snapshot` that the expiry sweep passes over for a state that the manager
    /// knows, with that state: the states of [`ZonesHandle::zone_states`], with a zone that the
    /// record of the revision lists at its files named `Listed` rather than `AtFiles`. A record
    /// that does not read names no listed zone, as for the health report.
    pub fn expiry_states(
        self,
        snapshot: &settings::live::Snapshot,
    ) -> Vec<(zone::ZoneId, PassedOver)> {
        let read = self
            .manager
            .recorded_generation(snapshot.revision)
            .and_then(|record| {
                record
                    .map(|record| {
                        let listed =
                            self.manager
                                .listed_in(&record, snapshot.revision.value(), false)?;
                        Ok((listed, marked_at_head(&record)))
                    })
                    .transpose()
            });
        let (listed, at_head) = match read {
            Ok(Some(read)) => read,
            Ok(None) | Err(_) => (Vec::new(), Default::default()),
        };
        self.manager
            .states_of(snapshot, &listed, &at_head)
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
