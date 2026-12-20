//! The lists of differences of each publish of zones.
//!
//! A list changes only with its zone, in [`zone::Zones::with_published`]. Each caller that
//! publishes zones names what its publish is ([`PublishedAs`]), and
//! [`ConfigManager::with_lists`] names a [`zone::Publish`] for every operator's zone of the set
//! after and decides the lists against the set that serves now. Every publish of zones holds the
//! lock of the applier, so the set that serves now is the set that the publish replaces.
//!
//! A manager keeps no list until [`ConfigManager::with_difference_lists`] turns them on. The
//! binary does that with the gate of the pipeline, so nothing pays for a list that no answer
//! reads.
//!
//! An apex inside its whole-zone time, after `reset`, `accept`, `raise` or a rekey, publishes
//! `Fresh(WholeZoneTime)` at every publish, whatever else the publish is. It is inside it until its
//! `until` passed and both the zone before the publish and the zone after it serve a serial ahead
//! of the arc of old serials of its quarantine row, so no difference starts or ends at a serial of
//! the arc. The manager keeps the `until` and the arc of each quarantine row that the start read
//! ([`ConfigManager::hold_whole_zone_times`]). Every writer of the table runs with the server
//! stopped but one. The load of the copy of a secondary whose new TSIG key moved its witness row
//! (a rekey) writes the quarantine row of the old serials in the batch of the row. Under the lock
//! of the applier, before the publish of the copy, the load puts that row in the map too, so the
//! publish of the copy is already in its whole-zone time.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use dns_proto::{Name, Serial};
use zone::{Emptied, Fresh, Origin, Publish, Published, Zone, ZoneId, Zones};

use crate::command::ConfigManager;
use crate::command::witness::{apex_shown, hex, utc_text};

// The tests apply each list strictly through `zone::testing`, which a build without debug
// assertions does not hold.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(in crate::command) mod tests;

/// Whether a manager keeps the differences of each zone beside it, for the incremental answers of
/// IXFR. `Off` by default: the binary keeps them where it answers IXFR with them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DifferenceLists {
    /// No list: every publish keeps the set that its setters built, which holds none.
    #[default]
    Off,
    /// Each publish decides the list of each zone (`Zones::with_published`).
    Kept,
}

/// What one publish of zones is, for the lists of its zones.
#[derive(Debug, Clone, Copy)]
pub(in crate::command) enum PublishedAs<'a> {
    /// A journal command onto zone `id`: an update, the record of an ACME challenge, a change of
    /// records. `base` is the zone that its change was applied to, and `change` is its change,
    /// whose owners the journal publish walks.
    Journal {
        id: &'a ZoneId,
        base: &'a Zone,
        change: &'a zone::Change,
    },
    /// A generation of the configuration: a hand edit, `PATCH`, an import, a thaw, a rollback, a
    /// checkpoint. Every zone takes the difference over every owner. The first publish of a
    /// process, which the reconcile of the start makes, is the start.
    Generation,
    /// The start: every zone starts its list empty, because the lists are memory alone.
    Start,
    /// One fresh zone `id`, whose list starts empty for `fresh`: a `SerialMove` that lands
    /// (`Fresh::Move`), whose middle serials never served, or the lift of a wait
    /// (`Fresh::ServedNothing`), whose zone was stopped before it.
    Fresh { id: &'a ZoneId, fresh: Fresh },
    /// The load of an incremental copy of the secondary `id`: `base` is the zone that the copy
    /// before it served, and `owners` are the owners of the differences of its transfer, which
    /// the publish walks as it walks those of a journal command.
    Copy {
        id: &'a ZoneId,
        base: &'a Zone,
        owners: &'a [Name<'static>],
    },
}

#[cfg(test)]
thread_local! {
    /// How many times this thread built the owners of a change or of a copy for a publish, so a
    /// test holds that a manager that keeps no list builds none, and that a copy walks its owners.
    pub(in crate::command) static OWNERS_BUILT: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

impl PublishedAs<'_> {
    /// How `zone`, an operator's zone of the set after, publishes, where `before` serves now, and
    /// `owners` are the owners of the change of a journal command.
    ///
    /// The zone of a journal command publishes as a journal publish only where the zone that
    /// serves is the very zone that its change was applied to: the owners of the change cover the
    /// difference from that zone alone. Else it takes the difference over every owner, which is
    /// exact for any two versions. Under the lock of the applier the two are always one.
    ///
    /// A fresh zone starts its list empty for its reason, whatever the zone before.
    ///
    /// Every other zone publishes as a generation. It is the zone that serves, the same
    /// `Arc`, so rule 3 keeps its list for two SOA records compared, and no digest. A setter that
    /// put it back from the set that serves, such as `Zones::with_zones_from`, dropped its list.
    fn of<'o>(&self, zone: &Zone, before: &Zones, owners: &'o [Name<'static>]) -> Publish<'o> {
        match *self {
            Self::Journal { id, base, .. } | Self::Copy { id, base, .. } if zone.id() == id => {
                let serves_base = before.iter().any(|held| {
                    held.origin() == Origin::Operator && held.id() == id && std::ptr::eq(held, base)
                });
                match serves_base {
                    true => Publish::Journal { owners },
                    false => Publish::Generation,
                }
            }
            Self::Fresh { id, fresh } if zone.id() == id => Publish::Fresh(fresh),
            Self::Journal { .. } | Self::Copy { .. } | Self::Fresh { .. } | Self::Generation => {
                Publish::Generation
            }
            Self::Start => Publish::Fresh(Fresh::Start),
        }
    }

    /// The owners of the change of a journal command ([`zone::Change::owners`]), which
    /// [`ConfigManager::with_lists`] builds only once it knows that it decides lists.
    fn owners(&self) -> Vec<Name<'static>> {
        match self {
            Self::Journal { change, .. } => {
                #[cfg(test)]
                OWNERS_BUILT.with(|count| count.set(count.get() + 1));
                change.owners()
            }
            Self::Copy { owners, .. } => {
                #[cfg(test)]
                OWNERS_BUILT.with(|count| count.set(count.get() + 1));
                owners.to_vec()
            }
            Self::Generation | Self::Start | Self::Fresh { .. } => Vec::new(),
        }
    }
}

/// The set that a publish puts in force, with the list of each zone, and the lines of the lists
/// that start empty, which the caller logs once the set is published.
#[derive(Debug)]
pub(in crate::command) struct Listed {
    pub(in crate::command) zones: Zones,
    pub(in crate::command) emptied: EmptiedLists,
}

/// The apexes whose new history the process said, in lowercased wire form, so the line of each
/// goes out once: at the first publish that lands inside its whole-zone time.
pub(in crate::command) type Said = Arc<Mutex<BTreeSet<Vec<u8>>>>;

/// The lists of a publish that start empty, each with its zone, its apex, its serial and its
/// reason, and the quarantine rows of the apexes that the publish puts inside their whole-zone
/// time. [`EmptiedLists::log`] writes their lines and counts them. The caller calls it once its
/// publish landed, so a publish that fails after its lists were decided, at the row, the journal,
/// the append or a hook, says nothing of lists that never served, and marks no new history as said.
#[derive(Debug, Default)]
pub(in crate::command) struct EmptiedLists {
    lists: Vec<(ZoneId, Name<'static>, Serial, Emptied)>,
    histories: Vec<state::QuarantineRow>,
}

impl EmptiedLists {
    /// The lists of `zones` that `emptied` names, and the rows of `histories`, which
    /// [`EmptiedLists::log`] says once each.
    fn of(
        zones: &Zones,
        emptied: Vec<(ZoneId, Emptied)>,
        histories: Vec<state::QuarantineRow>,
    ) -> Self {
        let lists = emptied
            .into_iter()
            .filter_map(|(id, reason)| {
                let zone = zones
                    .iter()
                    .find(|zone| zone.origin() == Origin::Operator && zone.id() == &id)?;
                Some((id, zone.apex().clone(), zone.held_soa()?.serial, reason))
            })
            .collect();
        Self { lists, histories }
    }

    /// The line of each list that started empty: a debug line for each reason, and a warning for
    /// another content at the serial of the list, which the serial witness never lets through.
    /// Each counts in `dns_zone_differences_emptied_total`. Then the
    /// line of each new history that the process did not say yet, as the book of the witness of
    /// `locked` holds what it said.
    pub(in crate::command) fn log(&self, locked: crate::command::Locked<'_>) {
        for (id, apex, serial, reason) in &self.lists {
            metrics::counter!(crate::telemetry::DIFFERENCES_EMPTIED, "reason" => reason.label())
                .increment(1);
            match reason {
                Emptied::Digest => tracing::warn!(
                    zone = %id,
                    %apex,
                    serial = serial.value(),
                    "a zone published another content at its serial"
                ),
                _ => tracing::debug!(
                    zone = %id,
                    %apex,
                    serial = serial.value(),
                    reason = reason.label(),
                    "the differences of a zone start empty"
                ),
            }
        }
        if self.histories.is_empty() {
            return;
        }
        for row in &self.histories {
            if locked.witness_book().say_history(&row.apex) {
                history_line(row);
            }
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Whether the next publish of lists on this thread is refused, as `Zones::with_published`
    /// refuses a publish that names a zone twice, so a test reaches the way out of a refused
    /// publish.
    pub(in crate::command) static REFUSE_NEXT_PUBLISH: core::cell::Cell<bool> =
        const { core::cell::Cell::new(false) };
}

/// [`Zones::with_published`], which a test can refuse once.
fn published(
    after: &Zones,
    before: &Zones,
    named: &[Published<'_>],
) -> Result<zone::Publishing, zone::PublishError> {
    #[cfg(test)]
    if REFUSE_NEXT_PUBLISH.with(|refuse| refuse.replace(false))
        && let Some(first) = named.first()
    {
        return Err(zone::PublishError::Twice(first.id.clone()));
    }
    after.with_published(before, named)
}

/// The line of a new history of an apex, which sends whole zones. Where no serial passes
/// its arc of old serials, the wait ends only once `raise` states them.
fn history_line(row: &state::QuarantineRow) {
    let apex = apex_shown(&row.apex);
    let (until, command) = (utc_text(row.until.value()), hex(&row.command));
    let (old_first, old_last) = (row.old.first().value(), row.old.last().value());
    match row.old.ahead() {
        Some(_) => tracing::info!(%apex, %until, old_first, old_last, %command,
            "an apex sends whole zones after a new history"),
        None => tracing::info!(%apex, %until, old_first, old_last, %command,
            way_out = %format!("tadoru zone witness raise {apex} <serial> --old-serials A..B, \
                with the serials that its secondaries can hold, since no serial is ahead of \
                {}", row.old),
            "an apex sends whole zones after a new history"),
    }
}

impl crate::command::Locked<'_> {
    /// Keep `rows`, the quarantine rows that the start read, as the deadline and the arc of old
    /// serials of each apex: the whole map is replaced, once `open_witness` has opened the witness.
    pub(in crate::command) fn hold_whole_zone_times(&self, rows: &[state::QuarantineRow]) {
        let deadlines = rows
            .iter()
            .map(|row| (row.apex.clone(), row.clone()))
            .collect();
        self.witness_book().hold_whole_zone_times(deadlines);
    }
}

impl ConfigManager {
    /// Keep the differences of each zone beside it, or not.
    #[must_use]
    pub fn with_difference_lists(mut self, lists: DifferenceLists) -> Self {
        self.difference_lists = lists;
        self
    }
}

impl crate::command::Locked<'_> {
    /// `after`, the set that a publish puts in force, with the list of each operator's zone
    /// decided against the set that serves now, as `how` names the publish, and the lines of the
    /// lists that start empty. `None` where this manager keeps no list or publishes nowhere, and
    /// where the publish is refused: the caller then publishes `after` as its setters built it,
    /// whose replaced zones hold no list. Nothing of a change is built before those checks.
    ///
    /// The caller holds the lock of the applier, which every publish of zones holds, so no other
    /// publish comes between this read of the set that serves and the publish of the set that it
    /// gives.
    pub(in crate::command) fn with_lists(
        &self,
        after: &Zones,
        how: PublishedAs<'_>,
    ) -> Option<Listed> {
        if self.difference_lists == DifferenceLists::Off {
            return None;
        }
        let before = self.live.as_ref()?.snapshot();
        // Nothing serves before the first publish of a process, which is part of its start.
        let how = match how {
            PublishedAs::Generation
                if before.revision == settings::live::Live::NOTHING_PUBLISHED =>
            {
                PublishedAs::Start
            }
            how => how,
        };
        let owners = how.owners();
        // The clock first, which takes the lock of the checkpoints, then the leaf lock of the
        // deadlines. An apex inside its whole-zone time publishes `Fresh(WholeZoneTime)` before
        // every other `Publish`, `Move` included: only that reason sends the whole zone to a client
        // at the serial of the zone, which a new history can reuse. It is inside it before its
        // `until`, and while the zone after the publish, or the operator's zone of its id and apex
        // before it, serves a serial that is not ahead of the arc of old serials. The check is
        // pairwise, so it reads no history.
        let now = self.wall_now();
        let waits = |deadlines: &BTreeMap<Vec<u8>, state::QuarantineRow>, zone: &Zone| {
            if deadlines.is_empty() {
                return false;
            }
            // A zone with no SOA of its own, a secondary with no copy, holds no list to wait with.
            let Some(soa) = zone.held_soa() else {
                return false;
            };
            let apex = zone.apex().wire().to_ascii_lowercase();
            deadlines.get(&apex).is_some_and(|row| {
                now < row.until.value()
                    || !row.old.is_behind(soa.serial)
                    || before.zones.iter().any(|served| {
                        served.origin() == Origin::Operator
                            && served.id() == zone.id()
                            && served.apex().wire().eq_ignore_ascii_case(&apex)
                            && served
                                .held_soa()
                                .is_some_and(|served| !row.old.is_behind(served.serial))
                    })
            })
        };
        // Each zone that waits, for a publish that its lists cannot take.
        let mut waiting = Vec::new();
        // A zone that serves already, the same `Arc`, with its list inside the whole-zone time,
        // keeps that list through its own `Publish`: rule 3 keeps it with no walk, and no line says
        // again that it starts empty.
        let named: Vec<Published<'_>> = self.witness_book().with_whole_zone_times(|deadlines| {
            after
                .iter()
                .filter(|zone| zone.origin() == Origin::Operator)
                .map(|zone| {
                    let waits = waits(deadlines, zone);
                    if waits {
                        waiting.push(zone.id());
                    }
                    Published {
                        id: zone.id(),
                        how: match waits && !before.zones.in_whole_zone_time(zone) {
                            true => Publish::Fresh(Fresh::WholeZoneTime),
                            false => how.of(zone, &before.zones, &owners),
                        },
                    }
                })
                .collect()
        });
        let publishing = match published(after, &before.zones, &named) {
            Ok(publishing) => publishing,
            // The names come from the set after, each zone once, so no publish is refused. Where
            // one is all the same, the zones that wait still start their lists empty for their
            // whole-zone time, so none of them sends differences, nor the SOA to a client at its
            // serial, and every other zone keeps what the set after holds for it.
            Err(error) => {
                tracing::error!(%error, "the differences of a publish were refused, and its zones publish without them");
                let named: Vec<Published<'_>> = waiting
                    .into_iter()
                    .map(|id| Published {
                        id,
                        how: Publish::Fresh(Fresh::WholeZoneTime),
                    })
                    .collect();
                match after.with_published(&before.zones, &named) {
                    Ok(publishing) => publishing,
                    // No path reaches it: the names come from the set after, one for each zone
                    // that waits. Where one did, the set would go in force with no list.
                    Err(error) => {
                        tracing::error!(%error, "the whole-zone times of a publish were refused too");
                        return None;
                    }
                }
            }
        };
        // The line of each apex that serves inside its whole-zone time after this publish, read
        // from the set that it puts in force, where a stopped zone or one turned off holds no list:
        // such a zone sends nothing, so it says nothing yet.
        let histories = self.witness_book().with_whole_zone_times(|deadlines| {
            publishing
                .zones
                .iter()
                .filter(|zone| {
                    zone.origin() == Origin::Operator && publishing.zones.in_whole_zone_time(zone)
                })
                .filter_map(|zone| {
                    deadlines
                        .get(&zone.apex().wire().to_ascii_lowercase())
                        .cloned()
                })
                .collect()
        });
        let emptied = EmptiedLists::of(&publishing.zones, publishing.emptied, histories);
        Some(Listed {
            zones: publishing.zones,
            emptied,
        })
    }

    /// [`ConfigManager::with_lists`] for a caller that publishes `after` either way: the set to
    /// publish, and the lines to log once it is published.
    pub(in crate::command) fn listed(
        &self,
        after: Zones,
        how: PublishedAs<'_>,
    ) -> (Zones, EmptiedLists) {
        match self.with_lists(&after, how) {
            Some(Listed { zones, emptied }) => (zones, emptied),
            None => (after, EmptiedLists::default()),
        }
    }
}
