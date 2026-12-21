//! The set of zones with one zone in place, checked as the next generation reads it: with the held
//! zones whose journals replay. An update and the load of the copy of a secondary build their sets
//! this way, because neither makes a generation that would run the checks.

use std::sync::Arc;

use zone::ZoneId;

use super::Held;
use crate::command::ConfigManager;
use settings::error::ConfigError;
use settings::live::Snapshot;

/// Why the set with a zone in place is refused.
#[derive(Debug, thiserror::Error)]
pub(in crate::command) enum SetRefused {
    /// A rule of a set of zones.
    #[error(transparent)]
    Zones(zone::ZoneError),
    /// A rule across the files of the configuration.
    #[error(transparent)]
    Files(ConfigError),
}

impl ConfigManager {
    /// The set of `published` with `zone` in place of its zone, checked across zones and across
    /// files, with the held zones of `held`.
    ///
    /// Every check across the zones of a set, and every check across the files that a generation
    /// runs, on the set with the new zone in it. A held zone whose journal replays counts with its
    /// replay too, as the check of the next generation reads it, and a held zone that the reading
    /// stops counts stopped. The set published keeps the copy it serves: the set given holds the
    /// zones that `published` serves, with `zone` in place. A refusal that the replays give without
    /// `zone` is none of its own, and the set published decides then.
    pub(in crate::command) fn set_with_held(
        &self,
        published: &Snapshot,
        held: Held,
        zone: impl Into<Arc<zone::Zone>>,
    ) -> Result<zone::Zones, SetRefused> {
        let check = |zones: &zone::Zones| {
            settings::cross_file::check(
                &self.roots.config.path,
                &published.blocking,
                &published.clients,
                Some(&published.node),
                &published.server,
                zones,
                &published.stubs,
            )
            .map_err(SetRefused::Files)
        };
        let Held { replays, stops } = held;
        let mut replayed: Vec<ZoneId> = replays.iter().map(|zone| zone.id().clone()).collect();
        replayed.extend(stops.iter().map(|(id, _)| id.clone()));
        // Each set comes from the one before and shares its zones: the replays and the stops, the
        // zone in it, then the zones served put back by their `Arc`. No zone is copied.
        let base = (!replayed.is_empty())
            .then(|| published.zones.with_stopped(&stops).with_zones(replays))
            .and_then(Result::ok)
            .filter(|base| check(base).is_ok());
        let zones = match base {
            Some(base) => {
                let with = base.with_zone(zone).map_err(SetRefused::Zones)?;
                check(&with)?;
                with.with_zones_from(&published.zones, &replayed)
                    .map_err(SetRefused::Zones)?
            }
            None => published.zones.with_zone(zone).map_err(SetRefused::Zones)?,
        };
        check(&zones)?;
        Ok(zones)
    }

    /// The base of [`ConfigManager::set_with_held`] for the copy of a local root, which is in no
    /// set: the set of `published` with the replays and the stops of `held` in place, where it
    /// builds and passes the checks across the files. The base takes a cell of its own at 0, so
    /// the copy of the root that the book holds does not count in it, and the load counts its
    /// new records beside it. `None` where no zone is held, or where the held zones are refused
    /// with no copy of the root: that refusal is none of the copy, as for the load of a
    /// secondary, and the set of `published` decides alone.
    pub(in crate::command) fn base_with_held(
        &self,
        published: &Snapshot,
        held: Held,
    ) -> Option<zone::Zones> {
        let Held { replays, stops } = held;
        if replays.is_empty() && stops.is_empty() {
            return None;
        }
        published
            .zones
            .with_reserve(&zone::RecordReserve::new())
            .with_stopped(&stops)
            .with_zones(replays)
            .ok()
            .filter(|base| {
                settings::cross_file::check(
                    &self.roots.config.path,
                    &published.blocking,
                    &published.clients,
                    Some(&published.node),
                    &published.server,
                    base,
                    &published.stubs,
                )
                .is_ok()
            })
    }
}
