//! The stops of a start for the changes of records: a zone whose row and journal disagree, and
//! every zone where the ledger cannot list the rows or one row does not read. Nothing is published
//! at `recover`, so a stop goes into the stops of the process, which every generation keeps, and
//! into the stops that the replay of the start adds to what it publishes.

use std::sync::Arc;

use zone::Origin;

/// The stops that the recovery of a start made, for the replay of the start.
#[derive(Debug, Default)]
pub(in crate::command) struct StartStops {
    /// The zones, each with the reason, in the order the recovery stopped them.
    zones: Vec<(zone::ZoneId, Arc<str>)>,
    /// The reason that every zone of an operator stops, until the process ends, where the
    /// recovery could not tell which zone a row of a change of records can change.
    every: Option<Arc<str>>,
}

impl crate::command::Locked<'_> {
    /// Stop zone `id` for `reason` at a start: it answers SERVFAIL and takes no change until the
    /// process ends, as a zone that the replay of the start stops. A zone stopped already keeps
    /// its first reason.
    pub(in crate::command) fn stop_at_start(&self, id: &zone::ZoneId, reason: &str) {
        let reason: Arc<str> = Arc::from(reason);
        tracing::error!(zone = %id, %reason, "the start stops the zone");
        self.zone_book()
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(id.clone())
            .or_insert_with(|| Arc::clone(&reason));
        self.zone_book()
            .start_stops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .zones
            .push((id.clone(), reason));
    }

    /// Stop every zone of an operator for `reason` at a start, the zones that a generation of this
    /// process adds too, until the process ends. The first reason stays.
    pub(in crate::command) fn stop_every_zone_at_start(&self, reason: &str) {
        let mut stops = self
            .zone_book()
            .start_stops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if stops.every.is_none() {
            tracing::error!(%reason, "the start stops every zone");
            stops.every = Some(Arc::from(reason));
        }
    }

    /// The stops of the start that `zones` must carry, each zone of an operator once, with its
    /// first reason: each zone that the recovery stopped and `zones` holds, and every zone of an
    /// operator where the recovery stopped every zone.
    pub(in crate::command) fn start_stops_of(
        &self,
        zones: &zone::Zones,
    ) -> Vec<(zone::ZoneId, Arc<str>)> {
        let stops = self
            .zone_book()
            .start_stops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let operators: Vec<&zone::ZoneId> = zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator)
            .map(zone::Zone::id)
            .collect();
        let mut out: Vec<(zone::ZoneId, Arc<str>)> = Vec::new();
        let mut add = |id: &zone::ZoneId, reason: &Arc<str>| {
            let known = out.iter().any(|(zone, _)| zone == id);
            if !known && operators.contains(&id) {
                out.push((id.clone(), Arc::clone(reason)));
            }
        };
        for (id, reason) in &stops.zones {
            add(id, reason);
        }
        if let Some(reason) = &stops.every {
            for id in operators.clone() {
                add(id, reason);
            }
        }
        out
    }

    /// The reason that every zone stops, where the recovery of the start stopped every zone.
    pub(in crate::command) fn every_zone_stopped(&self) -> Option<Arc<str>> {
        self.zone_book()
            .start_stops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .every
            .clone()
    }
}
