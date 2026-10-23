//! The sweep of aging (ADR-156 point 8): which timed records of a zone are stale, and which of them
//! a sweep never removes (`09-authoritative-zones/05-dynamic-updates.md`, the aging tasks of
//! `10-dynamic-updates-later.md`).
//!
//! Pure: the zone, the intervals of its aging and one time of the clock of aging in, the stale
//! groups and the change of one sweep out ([`Zone::expire`]). The clock, the graces and the
//! writer of the sweep are other tasks (A6a to A6c).

use std::collections::{BTreeMap, HashMap};
use std::time::SystemTime;

use dns_proto::{RData, Record, RecordType};

use crate::update::Replaying;
use crate::{
    Aging, Change, Origin, RecordKey, Refreshed, SerialScheme, Zone, ZoneError, canonical_data,
    canonical_order, key_of, record_key,
};

/// What one sweep of a zone does ([`Zone::expire`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sweep {
    pub outcome: SweepOutcome,
    /// The stale records that the sweep keeps, by reason.
    pub kept: Kept,
}

/// The change of a sweep, or why it has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SweepOutcome {
    /// No stale record that the sweep can remove.
    Nothing,
    /// The removals, with the SOA before and after, and the zone after them.
    Removes { change: Change, zone: Box<Zone> },
    /// The zone after the removals breaks a rule of a zone, so the sweep removes nothing (ADR-156
    /// point 8, all or nothing). `change` is the change that it meant to make, the SOA before and
    /// after included: the writer counts its other records as kept for the reason `rule`. Review
    /// found the counts lost in an error (A4P-003), and a refusal that a test could not tell from
    /// another (A4C-004).
    Refused { error: ZoneError, change: Change },
}

/// The stale records that a sweep keeps, each in one reason (ADR-156 point 18,
/// `dns_aging_kept`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Kept {
    /// An NS record of the apex, or an address of a server that one names inside the zone.
    pub ns_address: usize,
    /// An NS record of a cut, or an address of a server that one names inside the zone.
    pub glue: usize,
}

/// A zone that no sweep takes. The scheduler passes over each of these too (ADR-156 point 14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum NotSwept {
    #[error("this server makes the zone itself, and it takes no sweep")]
    BuiltIn,
    #[error("the zone is turned off")]
    Off,
    #[error("the zone is stopped")]
    Stopped,
    #[error("the zone is frozen")]
    Frozen,
    /// The change of the sweep does not replay onto the zone: a removal or the SOA after does not
    /// take. Every record comes from the zone, so this is a defect of this build, as
    /// `UpdateError::Unreplayable` is for an update. Review found it caught by a debug assertion
    /// alone (A4N-002).
    #[error("the change of the sweep does not replay onto the zone, a defect of this build")]
    Unreplayable,
}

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
    /// One sweep of aging of this zone at `now`, a time of the running clock of aging, with the
    /// intervals of `aging` (ADR-156 point 8). The stale groups go whole. Their bound lands in
    /// A4b2, and so does the public entry: a sweep with no bound could take a whole zone in one
    /// frame (A4C-002).
    ///
    /// The change removes the SOA as the zone holds it and adds it with its serial moved once by
    /// `scheme` at `serial_now`, then removes the records taken, in the order of the zone (the key
    /// of the owner, the type, the canonical data), so the frame does not depend on their ages.
    /// Where the zone after breaks a rule of a zone, the sweep removes nothing
    /// ([`SweepOutcome::Refused`]). The graces, a held clock and the check across files are the
    /// caller's (A6b).
    pub(crate) fn expire(
        &self,
        aging: &Aging,
        now: Refreshed,
        scheme: SerialScheme,
        serial_now: SystemTime,
    ) -> Result<Sweep, NotSwept> {
        if self.origin != Origin::Operator {
            return Err(NotSwept::BuiltIn);
        }
        if !self.enabled {
            return Err(NotSwept::Off);
        }
        if self.stopped.is_some() {
            return Err(NotSwept::Stopped);
        }
        if self.frozen.is_some() {
            return Err(NotSwept::Frozen);
        }
        let mut kept = Kept::default();
        let mut taken: Vec<Record<'static>> = Vec::new();
        for group in self.stale(aging, now) {
            for (_, why) in &group.kept {
                match why {
                    Protection::NsAddress => kept.ns_address += 1,
                    Protection::Glue => kept.glue += 1,
                }
            }
            taken.extend(group.removes);
        }
        if taken.is_empty() {
            return Ok(Sweep {
                outcome: SweepOutcome::Nothing,
                kept,
            });
        }
        let Some(soa) = self
            .holds()
            .find(|record| record.record_type() == RecordType::SOA)
            .cloned()
        else {
            return Ok(Sweep {
                outcome: SweepOutcome::Nothing,
                kept,
            });
        };
        let mut after_soa = soa.clone();
        if let RData::Soa(numbers) = &mut after_soa.rdata {
            numbers.serial = scheme.next(numbers.serial, serial_now);
        }
        taken.sort_by(|one, other| {
            (
                key_of(&one.name),
                one.record_type().value(),
                canonical_data(&one.rdata),
            )
                .cmp(&(
                    key_of(&other.name),
                    other.record_type().value(),
                    canonical_data(&other.rdata),
                ))
        });
        let mut replaying = Replaying::of_zone(self);
        let mut removed = vec![soa];
        removed.extend(taken);
        // Each record is one that the zone holds as written, so each removal takes, and the SOA
        // after has another serial, so it is new. One that does not take is a defect.
        for record in &removed {
            if !replaying.remove_as_written(record) {
                return Err(NotSwept::Unreplayable);
            }
        }
        if !replaying.insert_new(after_soa.clone()) {
            return Err(NotSwept::Unreplayable);
        }
        let (records, times) = replaying.into_parts();
        let change = Change {
            removed,
            added: vec![after_soa],
            ..Change::default()
        };
        let outcome = match self.with_records(records, times) {
            Ok(zone) => SweepOutcome::Removes {
                change,
                zone: Box::new(zone),
            },
            Err(error) => SweepOutcome::Refused { error, change },
        };
        Ok(Sweep { outcome, kept })
    }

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
