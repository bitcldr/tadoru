//! A copy among the zones of a set: the zone that the copy and the set share, the charge of its
//! memory, and the alias rule of a target between the copy and the other zones of the set.
//!
//! A set takes the zone of a copy by its `Arc` ([`Copy::shared_zone`]), so the copy and the set
//! hold one zone. The zone that a set serves carries the values that `config` sets from
//! `zone.toml`, and [`Copy::with_values_of`] gives them to the zone of the copy before the set
//! takes it.
//!
//! The alias rule of a target holds a zone file of this server in a set: an NS, MX, SRV or PTR
//! record whose target is an alias in a zone of the set refuses the set. A copy is no file of this
//! server, and its records are its primary's, so a set refuses no copy for its own targets. It
//! warns ([`Zones::copy_warnings`]). A zone file whose target is an alias in a copy still refuses
//! the set, because that record is the operator's.

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;
use std::sync::Arc;

use dns_proto::{Record, heap_block};

use super::{Copy, CopyDeadline, Records};
use crate::footprint::{items, sum};
use crate::{
    Origin, RecordKey, UncheckedZones, Zone, ZoneError, ZoneId, ZoneWarning, Zones,
    alias_target_faults,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

impl Copy {
    /// The zone that the copy answers from, behind the `Arc` that a set of zones takes
    /// ([`Zones::with_zone`]), so the set and the copy hold one zone.
    pub fn shared_zone(&self) -> &Arc<Zone> {
        &self.zone
    }

    /// This copy with the values that `config` sets on `served` from its `zone.toml`, the zone
    /// that a set serves at the id: its policy, whether it is on, and its overrides, such as
    /// `query_from` and `notify`. The records stay, and so does the digest of the zone, which no
    /// value is part of. Where the zone of the copy holds those values already, the copy is the
    /// same, its zone the same `Arc`. Else the zone is changed in place where nothing else holds
    /// it, as the copy of a new transfer, and cloned where a set or another copy shares it.
    pub fn with_values_of(self, served: &Zone) -> Self {
        let same = self.zone.policy == served.policy
            && self.zone.enabled == served.enabled
            && self.zone.overrides == served.overrides;
        if same {
            return self;
        }
        let zone = Arc::unwrap_or_clone(self.zone)
            .with_policy(served.policy.clone())
            .with_enabled(served.enabled)
            .with_overrides(served.overrides.clone());
        Self {
            zone: Arc::new(zone),
            received: self.received,
        }
    }

    /// This copy with `deadline` as the deadline that its zone answers by
    /// ([`Zone::copy_deadline`]). `config` gives each copy that it puts in a set a cell of its
    /// own, so a reader that still holds the zone of the copy before reads the deadline of that
    /// copy. Where the zone holds this very cell already, the copy is the same. Else the zone is
    /// changed in place where nothing else holds it, and cloned where a set or another copy
    /// shares it, as [`Copy::with_values_of`] does.
    pub fn with_deadline(self, deadline: &CopyDeadline) -> Self {
        if self.zone.deadline.as_ref() == Some(deadline) {
            return self;
        }
        let mut zone = Arc::unwrap_or_clone(self.zone);
        zone.deadline = Some(deadline.clone());
        Self {
            zone: Arc::new(zone),
            received: self.received,
        }
    }

    /// The octets that the copy holds, as an estimate: the zone that it answers from
    /// ([`crate::Zone::footprint`]), counted once though a set shares it, and each record as its
    /// primary sent it ([`Copy::received`]), with its key and the block of the `Arc` that holds
    /// them. The room of the nodes of the map of the records counts as twice the entries, and one
    /// node more, which the nodes of a standard B-tree hold.
    pub fn footprint(&self) -> usize {
        sum([self.zone.footprint(), self.received.footprint()])
    }
}

impl Records {
    /// The octets that the records hold, as an estimate: each record with its key, the room of
    /// the nodes of the map, and the block of the `Arc` that holds them.
    pub(crate) fn footprint(&self) -> usize {
        let held = &self.held;
        let entries = items::<(RecordKey, Record<'static>)>(
            held.len().saturating_mul(2).saturating_add(NODE),
        );
        let records = sum(held.iter().map(|((name, _, data), record)| {
            sum([
                heap_block(name.capacity()),
                heap_block(data.capacity()),
                record.heap_bound(),
            ])
        }));
        let block = heap_block(16 + size_of::<Records>());
        sum([block, entries, records])
    }
}

/// The most entries of one node of the map of a standard B-tree.
const NODE: usize = 11;

impl Zone {
    /// The deadline of the copy that this zone serves, where it is the zone of a copy that
    /// `config` gave its deadline ([`Copy::with_deadline`]). `None` for every other zone, a
    /// stopped one included.
    pub fn copy_deadline(&self) -> Option<&CopyDeadline> {
        self.deadline.as_ref()
    }
}

impl UncheckedZones {
    /// [`UncheckedZones::with_zones`] with each zone behind an `Arc` that the caller shares, which
    /// the set then holds itself, as [`Zones::with_shared_zones`] does.
    pub fn with_shared_zones(&self, zones: Vec<Arc<Zone>>) -> Result<Self, ZoneError> {
        let held = self.0.replaced(zones)?;
        Zones::check_count(&held)?;
        let mut set = Zones::named(held, self.0.served)?;
        set.reserve = self.0.reserve.clone();
        set.withhold(self.0.withheld.clone());
        Ok(Self(set))
    }
}

impl Zones {
    /// [`Zones::with_zones`] with each zone behind an `Arc` that the caller shares, which the set
    /// then holds itself: the zone of a copy ([`Copy::shared_zone`]), so the set and the copy hold
    /// one zone.
    pub fn with_shared_zones(&self, zones: Vec<Arc<Zone>>) -> Result<Self, ZoneError> {
        let ids: HashSet<ZoneId> = zones.iter().map(|zone| zone.id.clone()).collect();
        let mut set = self.derived(self.replaced(zones)?)?;
        set.lists = self.lists.without(|held| ids.contains(held));
        Ok(set)
    }

    /// The zones of an operator of this set, in their order, with each of `zones` in place of the
    /// zone of the same id, found by an index of the ids, so the cost grows with the zones and not
    /// with their square. A zone this build serves itself, or one whose id the set does not hold,
    /// is refused (`ZoneError::NotHeld`). [`Zones::with_shared_zones`] and
    /// [`UncheckedZones::with_shared_zones`] both build on this.
    fn replaced(&self, zones: Vec<Arc<Zone>>) -> Result<Vec<Arc<Zone>>, ZoneError> {
        let mut held: Vec<Arc<Zone>> = self
            .zones
            .iter()
            .filter(|held| held.origin == Origin::Operator)
            .cloned()
            .collect();
        let places: HashMap<ZoneId, usize> = held
            .iter()
            .enumerate()
            .map(|(at, zone)| (zone.id.clone(), at))
            .collect();
        for zone in zones {
            match (zone.origin, places.get(&zone.id)) {
                (Origin::Operator, Some(&at)) => held[at] = zone,
                _ => {
                    return Err(ZoneError::NotHeld {
                        id: zone.id.clone(),
                    });
                }
            }
        }
        Ok(held)
    }

    /// The warnings of the alias rule of a target for the copy `id` in this set: an NS, MX, SRV or
    /// PTR record of the copy whose target is an alias in another zone of the set, or lies below a
    /// DNAME owner of one. The first [`Copy::MAX_WARNINGS`] of them, in the order of the rule, and
    /// a count of the rest. A target that is an alias inside the copy itself is a warning of the
    /// build of the copy ([`Copy::whole`]), and does not come again. Nothing for a zone that the
    /// set does not hold as a copy of an operator that answers.
    pub fn copy_warnings(&self, id: &ZoneId) -> Vec<ZoneWarning> {
        let Some(copy) = self
            .answering()
            .find(|zone| zone.origin == Origin::Operator && zone.id == *id && zone.copied)
        else {
            return Vec::new();
        };
        let mut warnings = Vec::new();
        let mut more = 0usize;
        alias_target_faults(
            copy,
            |target| self.covering_query(target),
            |fault| {
                let target = match &fault {
                    ZoneError::TargetIsAlias { target, .. }
                    | ZoneError::TargetBelowDname { target, .. } => Some(target),
                    _ => None,
                };
                let inside = target
                    .and_then(|target| self.covering_query(target))
                    .is_some_and(|holder| holder.apex == copy.apex);
                if !inside && let Ok(warning) = ZoneWarning::of_copy(fault) {
                    match warnings.len() < Copy::MAX_WARNINGS {
                        true => warnings.push(warning),
                        false => more += 1,
                    }
                }
                ControlFlow::Continue(())
            },
        );
        if more > 0 {
            warnings.push(ZoneWarning::More {
                id: id.clone(),
                count: more,
            });
        }
        warnings
    }
}
