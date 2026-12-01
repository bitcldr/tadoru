//! The stops of a start for the changes of records: a zone whose row and journal disagree, and
//! every zone where the ledger cannot list the rows or one row does not read. Nothing is published
//! at `recover`, so a stop goes into the stops of the process, which every generation keeps, and
//! into the stops that the replay of the start adds to what it publishes.

use std::sync::Arc;

impl crate::command::Locked<'_> {
    /// Stop zone `id` for `reason` at a start: it answers SERVFAIL and takes no change until the
    /// process ends, as a zone that the replay of the start stops. A zone stopped already keeps
    /// its first reason.
    pub(in crate::command) fn stop_at_start(&self, id: &zone::ZoneId, reason: &str) {
        let reason: Arc<str> = Arc::from(reason);
        tracing::error!(zone = %id, %reason, "the start stops the zone");
        self.zone_book().stop_at_start(id, &reason);
    }

    /// Stop every zone of an operator for `reason` at a start, the zones that a generation of this
    /// process adds too, until the process ends. The first reason stays.
    pub(in crate::command) fn stop_every_zone_at_start(&self, reason: &str) {
        if self.zone_book().stop_every_zone_at_start(reason) {
            tracing::error!(%reason, "the start stops every zone");
        }
    }

    /// The stops of the start that `zones` must carry, each zone of an operator once, with its
    /// first reason: each zone that the recovery stopped and `zones` holds, and every zone of an
    /// operator where the recovery stopped every zone.
    pub(in crate::command) fn start_stops_of(
        &self,
        zones: &zone::Zones,
    ) -> Vec<(zone::ZoneId, Arc<str>)> {
        self.zone_book().start_stops_of(zones)
    }

    /// The reason that every zone stops, where the recovery of the start stopped every zone.
    pub(in crate::command) fn every_zone_stopped(&self) -> Option<Arc<str>> {
        self.zone_book().every_zone_stopped()
    }
}
