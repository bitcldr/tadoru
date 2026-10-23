//! The sweep of aging (ADR-156 point 8): which timed records of a zone are stale, and which of them
//! a sweep never removes (`09-authoritative-zones/05-dynamic-updates.md`, the aging tasks of
//! `10-dynamic-updates-later.md`).
//!
//! Pure: the zone, the intervals of its aging and one time of the clock of aging in, the stale
//! groups out. The clock, the graces and the writer of the sweep are other tasks (A6a to A6c).

use std::collections::{BTreeMap, HashMap};

use dns_proto::{Record, RecordType};

use crate::{Aging, RecordKey, Refreshed, Zone, canonical_order, key_of, record_key};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The group that a record ages with (ADR-156 point 7 and 8): the A, AAAA, PTR and DHCID records at
/// one owner are one group, as RFC 4703 keeps them together, and every record of another type is a
/// group of its own, by its identity. The refresh of an update (A3) and the sweep read this one
/// key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum GroupKey {
    /// The records of RFC 4703 at the owner of this key, in any case.
    Rfc4703(Vec<u8>),
    /// A record of any other type, alone.
    Alone(RecordKey),
}

/// The group of `record`.
pub(crate) fn group_of(record: &Record<'_>) -> GroupKey {
    match record.record_type() {
        RecordType::A | RecordType::AAAA | RecordType::PTR | RecordType::DHCID => {
            GroupKey::Rfc4703(key_of(&record.name))
        }
        _ => GroupKey::Alone(record_key(record)),
    }
}

/// Why a sweep keeps a record (ADR-156 point 8, the reasons of `dns_aging_kept`). A record that two
/// rules protect takes the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Protection {
    /// An NS record of the apex, or an address of a server that one names inside the zone.
    NsAddress,
    /// An NS record of a cut, or an address of a server that one names inside the zone: glue
    /// below a cut, or an address elsewhere in the zone. A sweep removes no part of a delegation.
    Glue,
}

/// The deadline of a record of time `time`: the time past both intervals, in seconds since 1970,
/// or `None` where it overflows, which is a deadline never reached (ADR-156 point 6).
pub(crate) fn deadline(time: u64, no_refresh: u64, refresh: u64) -> Option<u64> {
    time.checked_add(no_refresh)?.checked_add(refresh)
}

/// One stale group: the newest time of its timed members, the timed members that a sweep removes,
/// and the timed members that a protection keeps. A static member is in neither list: it never
/// ages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stale {
    pub(crate) newest: Refreshed,
    /// In canonical DNS order.
    pub(crate) removes: Vec<Record<'static>>,
    /// In canonical DNS order.
    pub(crate) kept: Vec<(Record<'static>, Protection)>,
}

impl Zone {
    /// The protection of each record that a sweep never removes, by its identity, judged on this
    /// zone, the zone before the sweep (ADR-156 point 8). The SOA never has a time, so it needs no
    /// entry. The NS records of the apex, and the A and AAAA records at the owner of a server that
    /// one of them names inside the zone, are `NsAddress`. The NS records of each cut, and the
    /// address records of a server that one of them names inside the zone, glue or not, are `Glue`
    /// where no other rule took them. The DS records of a cut are not protected: they can age
    /// (ADR-164). Review found that removing an NS record of a cut can leave its glue below no cut,
    /// which the zone refuses, so every sweep after it failed (A4P-001).
    pub(crate) fn protection(&self) -> HashMap<RecordKey, Protection> {
        let mut protected: HashMap<RecordKey, Protection> = HashMap::new();
        let mut protect = |records: &mut dyn Iterator<Item = &Record<'static>>, why: Protection| {
            for record in records {
                protected.entry(record_key(record)).or_insert(why);
            }
        };
        let apex_ns: Vec<&Record<'static>> = self
            .held_at(&self.apex)
            .filter(|record| record.record_type() == RecordType::NS)
            .collect();
        let mut cut_ns: Vec<&Record<'static>> =
            self.cuts.values().flat_map(|cut| cut.ns.iter()).collect();
        cut_ns.sort_by(|one, other| canonical_order(one, other));
        for (servers, why) in [
            (&apex_ns, Protection::NsAddress),
            (&cut_ns, Protection::Glue),
        ] {
            protect(&mut servers.iter().copied(), why);
            for ns in servers {
                let dns_proto::RData::Ns(server) = &ns.rdata else {
                    continue;
                };
                protect(
                    &mut self.held_at(server).filter(|record| {
                        matches!(record.record_type(), RecordType::A | RecordType::AAAA)
                    }),
                    why,
                );
            }
        }
        protected
    }

    /// The stale groups of this zone at `now`, by the intervals of `aging` (ADR-156 points 6 and
    /// 8), in the order of their keys. A group is stale where `now` is at or past the deadline of
    /// its newest timed member, the protected members included: so a fresh member that a sweep
    /// keeps keeps its group too. A time in the future, and a deadline that overflows, are never
    /// stale. A stale group removes its timed members that no protection keeps.
    pub(crate) fn stale(&self, aging: &Aging, now: Refreshed) -> Vec<Stale> {
        if self.times.is_empty() {
            return Vec::new();
        }
        let protected = self.protection();
        let (no_refresh, refresh) = (
            aging.no_refresh_interval().as_secs(),
            aging.refresh_interval().as_secs(),
        );
        let mut groups: BTreeMap<GroupKey, Vec<(&Record<'static>, Refreshed)>> = BTreeMap::new();
        for (record, time) in self.times() {
            groups
                .entry(group_of(record))
                .or_default()
                .push((record, time));
        }
        groups
            .into_values()
            .filter_map(|members| {
                let newest = members.iter().map(|(_, time)| *time).max()?;
                let due = deadline(newest.get(), no_refresh, refresh)?;
                if now.get() < due {
                    return None;
                }
                let (mut removes, mut kept) = (Vec::new(), Vec::new());
                for (record, _) in members {
                    match protected.get(&record_key(record)) {
                        Some(why) => kept.push((record.clone(), *why)),
                        None => removes.push(record.clone()),
                    }
                }
                Some(Stale {
                    newest,
                    removes,
                    kept,
                })
            })
            .collect()
    }
}
