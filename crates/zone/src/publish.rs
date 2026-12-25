//! The publish of a set of zones with the list of each zone that it names.
//!
//! The set after is built by any setter of [`Zones`] and checked. [`Zones::with_published`] then
//! decides the list of each zone that the publish names, from the zone and the list that the set
//! before holds at its id, by the rules of precedence below, and computes the digest of each zone
//! after itself rather than take one from its caller.

use std::collections::HashSet;
use std::sync::Arc;

use dns_proto::Name;

use crate::difference::Owners;
use crate::differences::{Differences, Unfit, whole_octets_of};
use crate::digest::wire_form;
use crate::{DIFFERENCES_BUDGET, DifferenceError, Origin, Zone, ZoneId, Zones, key_of};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod budget;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// One zone of a publish: its id in the set after, and how it publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Published<'a> {
    pub id: &'a ZoneId,
    pub how: Publish<'a>,
}

/// How a zone publishes, which `config` names at each publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Publish<'a> {
    /// The publish of a journal command onto a zone that serves: an update, a change of records,
    /// an ACME record, the aging sweep. `owners` are the owners of the records of its frames.
    /// Where the zone before or after is signed, every owner is compared, as for a generation.
    Journal { owners: &'a [Name<'static>] },
    /// A generation that changes the zone: a hand edit, a `PATCH`, an import, a thaw, a rollback.
    Generation,
    /// A publish that starts the list empty, whatever the zone before.
    Fresh(Fresh),
}

/// Why a publish starts the list of a zone empty, whatever the zone before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fresh {
    /// The serve gate at the start.
    Start,
    /// The zone before served nothing: it was turned off, stopped, or owed a result.
    ServedNothing,
    /// A `SerialMove` landed. Its middle serials never served.
    Move,
    /// The apex is inside its whole-zone time, after a new history.
    WholeZoneTime,
}

/// Why the list of a zone started empty at a publish: the reason of the log line and of the
/// counter `dns_zone_differences_emptied_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Emptied {
    Start,
    ServedNothing,
    Move,
    /// The zone before is at another apex.
    Apex,
    WholeZoneTime,
    /// The difference does not fit the octets of a whole answer.
    Bound,
    /// The total budget of the lists took every difference of the list.
    Budget,
    /// `Zone::difference` refused, or the difference does not start where the list ends.
    Refused,
    /// The zone after has the serial of the list with another SOA record or another content,
    /// which the serial witness never lets through.
    Digest,
}

impl Emptied {
    /// The reason as the log line and the counter name it.
    pub fn label(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::ServedNothing => "served-nothing",
            Self::Move => "move",
            Self::Apex => "apex",
            Self::WholeZoneTime => "whole-zone-time",
            Self::Bound => "bound",
            Self::Budget => "budget",
            Self::Refused => "refused",
            Self::Digest => "digest",
        }
    }
}

impl From<Fresh> for Emptied {
    fn from(fresh: Fresh) -> Self {
        match fresh {
            Fresh::Start => Self::Start,
            Fresh::ServedNothing => Self::ServedNothing,
            Fresh::Move => Self::Move,
            Fresh::WholeZoneTime => Self::WholeZoneTime,
        }
    }
}

/// What [`Zones::with_published`] gives: the set with its lists, and each list that started
/// empty, by its zone, in the order of the publish.
#[derive(Debug)]
pub struct Publishing {
    pub zones: Zones,
    pub emptied: Vec<(ZoneId, Emptied)>,
}

/// Why [`Zones::with_published`] refused a publish whole, before any list changed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PublishError {
    /// The set after holds no operator's zone of this id.
    #[error("the set holds no zone {0} of an operator to publish")]
    NotHeld(ZoneId),
    /// The publish names this zone twice. Two entries of one zone could let the order of the list
    /// pass over the precedence of a fresh list.
    #[error("the publish names the zone {0} twice")]
    Twice(ZoneId),
}

impl Zones {
    /// This set, the set after, with the list of each zone that `published` names decided from the
    /// zone and the list that `before`, the set that serves now, holds at its id. Every other zone
    /// keeps what this set holds for it. The first rule that matches decides:
    ///
    /// 0. The zone after does not serve, stopped or turned off: no list.
    /// 1. `Fresh`: an empty list, for the reason of the fresh publish.
    /// 2. No zone before, one that does not serve, or no list before: an empty list
    ///    (`ServedNothing`). A zone before at another apex: an empty list (`Apex`).
    /// 3. The same SOA record as the list in exact form, and the same digest: the list as it is.
    /// 4. The serial of the list with another SOA record or digest: an empty list (`Digest`).
    /// 5. `Journal`: the list with the difference of the zone before and after at the owners.
    ///    Where either version is signed, over every owner, as `Generation` compares them.
    /// 6. `Generation`: the list with the difference over every owner.
    /// 7. A difference past the room of the list: an empty list (`Bound`). Any other refusal of
    ///    the difference: an empty list (`Refused`).
    ///
    /// The digest of each zone after is computed here ([`Zone::digest`]), but where the zone after
    /// is the zone before, the same `Arc`. The limit of a difference is the room of a list that
    /// holds it alone: the octets of a whole answer of the zone after, less its SOA twice.
    ///
    /// Then the lists of the whole set keep within [`DIFFERENCES_BUDGET`]: while they pass it, the
    /// oldest differences of the largest list go first, and each list that loses every difference
    /// is named with `Budget`.
    ///
    /// A publish that names a zone that the set does not hold as an operator's zone, or one zone
    /// twice, is refused whole, before any list changes.
    pub fn with_published(
        &self,
        before: &Zones,
        published: &[Published<'_>],
    ) -> Result<Publishing, PublishError> {
        self.with_published_under(before, published, DIFFERENCES_BUDGET)
    }

    /// [`Zones::with_published`] under `budget` in place of [`DIFFERENCES_BUDGET`], so a test
    /// holds the eviction without 64 MiB of differences.
    pub(crate) fn with_published_under(
        &self,
        before: &Zones,
        published: &[Published<'_>],
        budget: usize,
    ) -> Result<Publishing, PublishError> {
        let mut seen = HashSet::new();
        for entry in published {
            if self.operator(entry.id).is_none() {
                return Err(PublishError::NotHeld(entry.id.clone()));
            }
            if !seen.insert(entry.id) {
                return Err(PublishError::Twice(entry.id.clone()));
            }
        }
        let mut zones = self.clone();
        let mut emptied = Vec::new();
        for entry in published {
            let Some(after) = self.operator(entry.id) else {
                continue;
            };
            let (list, reason) = decide(before, after, entry.id, entry.how);
            match list {
                Some(list) => zones.lists.set(entry.id.clone(), list),
                None => zones.lists.remove(entry.id),
            }
            if let Some(reason) = reason {
                emptied.push((entry.id.clone(), reason));
            }
        }
        let evicted = zones.lists.evict(budget);
        emptied.extend(evicted.into_iter().map(|id| (id, Emptied::Budget)));
        Ok(Publishing { zones, emptied })
    }

    /// The operator's zone `id` of this set.
    fn operator(&self, id: &ZoneId) -> Option<&Arc<Zone>> {
        self.zones
            .iter()
            .find(|zone| zone.origin == Origin::Operator && zone.id == *id)
    }
}

impl Zone {
    /// Whether the zone answers: turned on and not stopped. A frozen zone serves.
    fn serves(&self) -> bool {
        self.enabled && self.stopped().is_none()
    }
}

/// The list of the zone `after` at its publish, and the reason where it starts empty.
fn decide(
    before: &Zones,
    after: &Arc<Zone>,
    id: &ZoneId,
    how: Publish<'_>,
) -> (Option<Arc<Differences>>, Option<Emptied>) {
    if !after.serves() {
        return (None, None);
    }
    let zone_before = before.operator(id);
    let list_before = before.lists.get(id);
    let digest = match (zone_before, list_before) {
        (Some(zone), Some(list)) if Arc::ptr_eq(zone, after) => list.digest(),
        _ => after.digest(),
    };
    let empty = |reason: Emptied| {
        (
            Differences::empty(after, digest).map(|list| Arc::new(list.started_for(reason))),
            Some(reason),
        )
    };
    let owners = match how {
        Publish::Fresh(fresh) => return empty(fresh.into()),
        Publish::Journal { owners } => Some(owners),
        Publish::Generation => None,
    };
    let Some(zone_before) = zone_before.filter(|zone| zone.serves()) else {
        return empty(Emptied::ServedNothing);
    };
    // A signed zone is compared whole, so the octets of the whole answer are counted whole too.
    let owners = owners.filter(|_| !zone_before.compares_whole_with(after));
    if zone_before.apex != after.apex {
        return empty(Emptied::Apex);
    }
    let (Some(list), Some(soa)) = (list_before, after.soa_record()) else {
        return empty(Emptied::ServedNothing);
    };
    if wire_form(soa) == wire_form(list.soa()) && digest == list.digest() {
        return (Some(Arc::clone(list)), None);
    }
    let serial_of_list = match &list.soa().rdata {
        dns_proto::RData::Soa(listed) => Some(listed.serial),
        _ => None,
    };
    if serial_of_list == Some(after.served_soa().serial) {
        return empty(Emptied::Digest);
    }
    let whole = match owners {
        Some(owners) => {
            let mut keys: Vec<Vec<u8>> = owners.iter().map(key_of).collect();
            keys.push(key_of(&after.apex));
            keys.sort_unstable();
            keys.dedup();
            let octets = |zone: &Zone| {
                crate::footprint::sum(keys.iter().flat_map(|key| {
                    zone.parts_at(key, true)
                        .iter()
                        .map(dns_proto::Record::wire_len)
                }))
            };
            let old_soa = list.soa().wire_len();
            crate::footprint::sum([list.whole_octets(), octets(after), soa.wire_len()])
                .saturating_sub(octets(zone_before))
                .saturating_sub(old_soa)
        }
        None => whole_octets_of(after).unwrap_or_default(),
    };
    let limit = whole.saturating_sub(soa.wire_len().saturating_mul(2));
    let walked = match owners {
        Some(owners) => zone_before.difference(after, Owners::Of(owners), limit),
        None => zone_before.difference(after, Owners::All, limit),
    };
    match walked {
        Err(DifferenceError::TooLarge) => empty(Emptied::Bound),
        Err(_) => empty(Emptied::Refused),
        Ok(difference) => match list.with_difference(difference, digest) {
            Ok(list) => (Some(Arc::new(list)), None),
            Err(Unfit::Bound { whole_octets }) => (
                Some(Arc::new(
                    Differences::empty_at(soa.clone(), digest, whole_octets)
                        .started_for(Emptied::Bound),
                )),
                Some(Emptied::Bound),
            ),
            Err(Unfit::Unchained) => empty(Emptied::Refused),
        },
    }
}
