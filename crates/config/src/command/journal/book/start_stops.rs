//! The stops of a start in the book of the zones: a zone that the recovery stopped, and every zone
//! where the recovery could not tell which zone a row of a change of records can change. Each
//! method takes the lock of the stops for the length of its own body and lets no guard out.

use std::sync::Arc;

use zone::Origin;

use super::ZoneBook;

/// The stops that the recovery of a start made, for the replay of the start.
#[derive(Debug, Default)]
pub(super) struct StartStops {
    /// The zones, each with the reason, in the order the recovery stopped them.
    zones: Vec<(zone::ZoneId, Arc<str>)>,
    /// The reason that every zone of an operator stops, until the process ends, where the
    /// recovery could not tell which zone a row of a change of records can change.
    every: Option<Arc<str>>,
}

impl ZoneBook {
    /// Stop `id` for `reason` at a start, as [`ZoneBook::stop_first`] does, and note it for the
    /// replay of the start. A zone stopped already keeps its first reason in the stops of the
    /// process.
    pub(in crate::command) fn stop_at_start(&self, id: &zone::ZoneId, reason: &Arc<str>) {
        self.stop_first(id, reason);
        self.start_stops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .zones
            .push((id.clone(), Arc::clone(reason)));
    }

    /// Stop every zone of an operator for `reason` at a start. The first reason stays. Returns
    /// whether this call set it.
    pub(in crate::command) fn stop_every_zone_at_start(&self, reason: &str) -> bool {
        let mut stops = self
            .start_stops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if stops.every.is_some() {
            return false;
        }
        stops.every = Some(Arc::from(reason));
        true
    }

    /// The stops of the start that `zones` must carry, each zone of an operator once, with its
    /// first reason: each zone that the recovery stopped and `zones` holds, and every zone of an
    /// operator where the recovery stopped every zone.
    pub(in crate::command) fn start_stops_of(
        &self,
        zones: &zone::Zones,
    ) -> Vec<(zone::ZoneId, Arc<str>)> {
        let stops = self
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
        self.start_stops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .every
            .clone()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn id(name: &str) -> zone::ZoneId {
        zone::ZoneId::new(name).expect("a zone id")
    }

    #[test]
    fn a_stop_of_every_zone_keeps_its_first_reason() {
        let book = ZoneBook::default();
        assert_eq!(book.every_zone_stopped(), None);
        assert!(book.stop_every_zone_at_start("first"));
        assert!(!book.stop_every_zone_at_start("second"));
        assert_eq!(book.every_zone_stopped().as_deref(), Some("first"));
    }

    /// Zones of an operator named `names`, each at the apex `<name>.test`.
    fn operators(names: &[&str]) -> zone::Zones {
        let text = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                    ns IN A 127.0.0.1\n";
        let zones = names
            .iter()
            .map(|name| {
                let apex = dns_proto::Name::from_text(&format!("{name}.test")).expect("an apex");
                zone::Zone::read(id(name), apex, text).expect("a zone")
            })
            .collect();
        zone::Zones::new(zones, zone::Served::Upstream).expect("zones")
    }

    fn reasons(stops: Vec<(zone::ZoneId, Arc<str>)>) -> Vec<(zone::ZoneId, String)> {
        stops
            .into_iter()
            .map(|(id, r)| (id, r.to_string()))
            .collect()
    }

    #[test]
    fn a_zone_stopped_twice_keeps_its_first_reason_in_the_book_and_the_stops() {
        let book = ZoneBook::default();
        book.stop_at_start(&id("a-test"), &Arc::from("first"));
        book.stop_at_start(&id("a-test"), &Arc::from("second"));
        let stopped = book.stopped.lock().expect("lock");
        assert_eq!(stopped.get(&id("a-test")).map(|r| &**r), Some("first"));
        drop(stopped);
        let zones = operators(&["a-test"]);
        assert_eq!(
            reasons(book.start_stops_of(&zones)),
            [(id("a-test"), "first".to_owned())]
        );
    }

    #[test]
    fn a_stop_of_every_zone_gives_a_zone_with_no_stop_of_its_own_the_every_reason() {
        let book = ZoneBook::default();
        book.stop_at_start(&id("a-test"), &Arc::from("first"));
        book.stop_every_zone_at_start("every");
        let zones = operators(&["a-test", "b-test"]);
        assert_eq!(
            reasons(book.start_stops_of(&zones)),
            [
                (id("a-test"), "first".to_owned()),
                (id("b-test"), "every".to_owned())
            ]
        );
    }
}
