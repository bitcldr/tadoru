//! The sweep of aging (ADR-156 point 8): which timed records of a zone are stale, and which of them
//! a sweep never removes (`09-authoritative-zones/05-dynamic-updates.md`, the aging tasks of
//! `10-dynamic-updates-later.md`).
//!
//! Pure: the zone, the intervals of its aging and one time of the clock of aging in, the stale
//! groups and the bounded change of one sweep out ([`Zone::expire`]). The clock, the graces and the
//! writer of the sweep are other tasks (A6a to A6c).

use std::collections::{BTreeMap, HashMap};
use std::time::SystemTime;

use dns_proto::{RData, Record, RecordType};

use crate::update::Replaying;
use crate::{
    Aging, Change, Origin, RecordKey, Refreshed, SerialScheme, Zone, ZoneError, canonical_data,
    canonical_order, key_of, record_key,
};

/// The bounds of one sweep: the bound of ADR-156 point 8, 1,000 removed records and 1 MiB of the
/// frame, its header and the SOA before and after included, and the hard limit of a journal frame.
/// The journal format holds a count of a u32, and the writer holds a whole frame to
/// [`crate::journal::MAX_FRAME`], its length and the check of its length included. So a group past
/// what the writer takes is kept as `bound`, and never selected for a frame that the append then
/// refuses (review SW-002 of task 20 of `11-console-parity/01-zone-editing.md`, in place of the
/// limit of a u32 that review A4P-002 chose). The tests give a smaller limit, which no zone of this
/// build reaches (A4N-007).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    records: usize,
    octets: u64,
    format_records: u64,
    format_length: u64,
}

/// The bounds of every sweep, of aging and of expiry.
pub(crate) const LIMITS: Limits = Limits {
    records: 1_000,
    octets: 1 << 20,
    format_records: 4_294_967_295,
    format_length: FRAME_LIMIT,
};

/// The most octets of a frame past its length and the check of its length, which the writer
/// takes: [`crate::journal::MAX_FRAME`] less those 8 octets.
const FRAME_LIMIT: u64 = (crate::journal::MAX_FRAME - 8) as u64;

/// What a frame of the journal holds past its records: the length and its check, the kind, the
/// sequence, the two serials, the time, the command, the two counts and the checksum
/// (`journal::Transaction::write`).
pub(crate) const FRAME_FIXED: u64 = 4 + 4 + 1 + 8 + 4 + 4 + 8 + 16 + 4 + 4 + 32;

/// What one sweep of a zone does ([`Zone::expire`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sweep {
    pub outcome: SweepOutcome,
    /// The stale records that the sweep keeps, by reason.
    pub kept: Kept,
}

/// The change of a sweep, of aging ([`Zone::expire`]) or of expiry ([`Zone::remove_expired`]), or
/// why it has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SweepOutcome {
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
/// `dns_aging_kept`). `bound` and `left` together are the reason `bound` of the gauge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Kept {
    /// An NS record of the apex, or an address of a server that one names inside the zone.
    pub ns_address: usize,
    /// An NS record of a cut, or an address of a server that one names inside the zone.
    pub glue: usize,
    /// The records of a group past what the journal format can hold in one frame.
    pub bound: usize,
    /// The records of the groups past the bound of this sweep, which a later sweep takes.
    pub left: usize,
}

/// A zone that no sweep takes, of aging or of expiry. The scheduler passes over each of these too
/// (ADR-156 point 14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotSwept {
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
    /// The zone does not turn its expiry times on (`record_expiry`), so no record of it goes at
    /// its expiry time, whatever a replay left it (ADR-334 point 2). Only
    /// [`Zone::remove_expired`] gives it.
    #[error("the zone does not turn its expiry times on")]
    ExpiryOff,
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

/// One stale group: the newest time of its timed members, its least timed member in canonical DNS
/// order, the timed members that a sweep removes, and the timed members that a protection keeps.
/// A static member is in neither list: it never ages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stale {
    pub(crate) newest: Refreshed,
    /// The least timed member, protected or not, which orders groups of one age (ADR-156 point 8).
    pub(crate) least: Record<'static>,
    /// In canonical DNS order.
    pub(crate) removes: Vec<Record<'static>>,
    /// In canonical DNS order.
    pub(crate) kept: Vec<(Record<'static>, Protection)>,
}

/// The octets of `record` in a frame of the journal, as its wire form with every name written out,
/// or `None` where it has no wire form.
pub(crate) fn record_octets(record: &Record<'_>) -> Option<u64> {
    let mut out = Vec::new();
    record.write(&mut out).ok()?;
    u64::try_from(out.len()).ok()
}

impl Limits {
    /// Whether `records` removed records in a frame of `octets` octets fit the bound of one sweep,
    /// both bounds taken in (A4P-013).
    fn within(self, records: usize, octets: u64) -> bool {
        records <= self.records && octets <= self.octets
    }

    /// Whether the journal format holds a frame of `removed` removed records and `octets` octets
    /// (ADR-156 point 8, "the hard limit of a journal frame").
    fn representable(self, removed: usize, octets: u64) -> bool {
        u64::try_from(removed).is_ok_and(|removed| removed <= self.format_records)
            && octets
                .checked_sub(8)
                .is_some_and(|length| length <= self.format_length)
    }
}

/// What a sweep takes of its stale groups: the places of the groups that it takes, in the order
/// given, the records of the groups that the format cannot hold even alone (`Kept::bound`), and
/// the records of the groups that wait for a later sweep (`Kept::left`).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Selection {
    pub(crate) taken: Vec<usize>,
    pub(crate) bound: usize,
    pub(crate) left: usize,
}

/// The selection of one sweep from `groups`, each its count of records and their octets in the
/// frame, in the order of the sweep, where `base` is the octets of the frame with no group. A
/// group that the format cannot hold in a frame of its own is kept, and the sweep goes on: the
/// check comes before the bound, so such a group never stops the groups after it (A4C-005). The
/// groups go whole while the bound holds. The first that does not fit waits, with every group
/// after it, but where it is the first group taken it goes alone, in a sweep of its own.
pub(crate) fn select(groups: &[(usize, u64)], base: u64, limits: Limits) -> Selection {
    let mut selection = Selection::default();
    let (mut records, mut octets, mut done) = (0usize, base, false);
    for (at, &(count, size)) in groups.iter().enumerate() {
        if done {
            selection.left += count;
            continue;
        }
        if !limits.representable(count.saturating_add(1), base.saturating_add(size)) {
            selection.bound += count;
            continue;
        }
        let with = octets.saturating_add(size);
        let fits = limits.within(records.saturating_add(count), with);
        if !fits && !selection.taken.is_empty() {
            selection.left += count;
            done = true;
            continue;
        }
        selection.taken.push(at);
        records = records.saturating_add(count);
        octets = with;
        // The first group, alone past the bound: a sweep of its own.
        done = !fits;
    }
    selection
}

impl Zone {
    /// One sweep of aging of this zone at `now`, a time of the running clock of aging, with the
    /// intervals of `aging` (ADR-156 point 8). The stale groups go whole, the oldest first by their
    /// newest member, then in canonical DNS order, while the records that the sweep removes stay
    /// within 1,000 and its frame within 1 MiB. The first group that does not fit waits, with every
    /// group after it, for a later sweep (`Kept::left`). A first group that alone passes the bound
    /// goes alone, where the journal format can hold it, and a group that the format cannot hold is
    /// kept (`Kept::bound`) while the sweep goes on.
    ///
    /// The change removes the SOA as the zone holds it and adds it with its serial moved once by
    /// `scheme` at `serial_now`, then removes the records taken, in the order of the zone (the key
    /// of the owner, the type, the canonical data), so the frame does not depend on their ages.
    /// Where the zone after breaks a rule of a zone, the sweep removes nothing
    /// ([`SweepOutcome::Refused`]). The graces, a held clock and the check across files are the
    /// caller's (A6b).
    pub fn expire(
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
        let mut candidates: Vec<Stale> = Vec::new();
        for group in self.stale(aging, now) {
            for (_, why) in &group.kept {
                match why {
                    Protection::NsAddress => kept.ns_address += 1,
                    Protection::Glue => kept.glue += 1,
                }
            }
            if !group.removes.is_empty() {
                candidates.push(group);
            }
        }
        // The oldest first by the newest member, then by the least record of the whole group,
        // its protected members included (ADR-156 point 8). Review found the least record that the
        // group removes taken in its place (A4C-003).
        candidates.sort_by(|one, other| {
            one.newest
                .cmp(&other.newest)
                .then_with(|| canonical_order(&one.least, &other.least))
        });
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
        let octets = |record: &Record<'_>| record_octets(record).unwrap_or(u64::MAX);
        let base = FRAME_FIXED
            .saturating_add(octets(&soa).saturating_add(1))
            .saturating_add(octets(&after_soa).saturating_add(9));
        let sizes: Vec<(usize, u64)> = candidates
            .iter()
            .map(|group| {
                let size = group
                    .removes
                    .iter()
                    .map(|record| octets(record).saturating_add(1))
                    .fold(0u64, u64::saturating_add);
                (group.removes.len(), size)
            })
            .collect();
        let selection = select(&sizes, base, LIMITS);
        kept.bound = selection.bound;
        kept.left = selection.left;
        let mut taken: Vec<Record<'static>> = candidates
            .into_iter()
            .enumerate()
            .filter(|(at, _)| selection.taken.binary_search(at).is_ok())
            .flat_map(|(_, group)| group.removes)
            .collect();
        if taken.is_empty() {
            return Ok(Sweep {
                outcome: SweepOutcome::Nothing,
                kept,
            });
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
                // `times` gives the members in canonical DNS order, so the first is the least.
                let least = members.first().map(|(record, _)| (*record).clone())?;
                let (mut removes, mut kept) = (Vec::new(), Vec::new());
                for (record, _) in members {
                    match protected.get(&record_key(record)) {
                        Some(why) => kept.push((record.clone(), *why)),
                        None => removes.push(record.clone()),
                    }
                }
                Some(Stale {
                    newest,
                    least,
                    removes,
                    kept,
                })
            })
            .collect()
    }
}
