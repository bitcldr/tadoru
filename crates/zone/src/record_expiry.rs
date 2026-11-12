//! The expiry sweep (ADR-334, "The expiry sweep" of `11-console-parity/01-zone-editing.md`): which
//! records of a zone are past their expiry time, and the bounded change of one sweep that removes
//! them ([`Zone::remove_expired`]).
//!
//! Pure: the zone, a limit and the time of the serial in, the change of one sweep out. The zone
//! clock, the writer of the sweep and its scheduler are tasks 16 to 21.

use std::collections::{BTreeMap, HashMap, hash_map::Entry};
use std::time::SystemTime;

use dns_proto::{RData, Record, RecordType};

use crate::expire::{FRAME_FIXED, LIMITS, record_octets, select};
use crate::update::Replaying;
use crate::{
    Change, Expiry, NotSwept, Origin, RecordKey, SerialScheme, SweepOutcome, Zone, ZoneError,
    canonical_data, canonical_order, key_of, record_key,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// What one expiry sweep of a zone does ([`Zone::remove_expired`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpirySweep {
    pub outcome: SweepOutcome,
    /// The due records of the groups past the bound of this sweep, which the next sweep takes.
    pub left: usize,
    /// The due records of the groups that the journal format cannot hold in one frame, which no
    /// sweep takes, as `Kept::bound` of aging.
    pub bound: usize,
}

/// A group of records that one sweep removes whole, or not at all: the timed records of one
/// delegation, or one record alone (decision 496).
#[derive(Debug)]
struct Due {
    /// The latest expiry time of its members, at or before the limit.
    time: Expiry,
    /// Its least member in canonical DNS order, which orders groups of one time.
    least: Record<'static>,
    served: Vec<Record<'static>>,
    off: Vec<Record<'static>>,
}

impl Due {
    /// The records of the group, served then off.
    fn members(&self) -> impl Iterator<Item = &Record<'static>> {
        self.served.iter().chain(&self.off)
    }

    fn count(&self) -> usize {
        self.served.len() + self.off.len()
    }
}

/// The order of the zone, in which a frame lists the records that a sweep removes: the key of the
/// owner, the type, the canonical data. The sweep of aging writes the same order.
fn zone_order(one: &Record<'_>, other: &Record<'_>) -> std::cmp::Ordering {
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
}

/// The root of `at` in the forest `parent`, with each step on the way pointed at its grandparent.
fn root(parent: &mut [usize], mut at: usize) -> usize {
    while let Some(&up) = parent.get(at) {
        if up == at {
            break;
        }
        let grand = parent.get(up).copied().unwrap_or(up);
        if let Some(slot) = parent.get_mut(at) {
            *slot = grand;
        }
        at = up;
    }
    at
}

/// Join the trees of `one` and `other`, under the lesser root, so the roots do not depend on the
/// order of the joins.
fn join(parent: &mut [usize], one: usize, other: usize) {
    let (one, other) = (root(parent, one), root(parent, other));
    let (low, high) = (one.min(other), one.max(other));
    if let Some(slot) = parent.get_mut(high) {
        *slot = low;
    }
}

impl Zone {
    /// One expiry sweep of this zone: the records, served or turned off, whose expiry time is at
    /// or before `limit`, within the bound of one sweep (ADR-334, the bound of ADR-156 point 8).
    /// The caller gives now, or the last time of the zone clock while the outage rule holds the
    /// records after it.
    ///
    /// The records go in groups, and a group goes whole or waits (decision 496). The timed records
    /// of one delegation are one group: the NS and DS records of its cuts and their glue
    /// ([`Zone::delegations`]). The group is due at the latest expiry time of its members, so the
    /// glue of a cut that expires before its NS waits for it. Every other record is a group alone.
    /// The groups go oldest first, then by their least member in canonical DNS order, while the
    /// records stay within 1,000 and the frame within 1 MiB. The first group that does not fit
    /// waits, with each group after it (`left`), and a first group that alone passes the bound
    /// goes alone. A group that the journal format cannot hold is passed over (`bound`).
    ///
    /// The change removes the SOA as the zone holds it and adds it with its serial moved once by
    /// `scheme` at `serial_now`. It removes the served records taken, and the records turned off
    /// taken (`off_removed`), each in the order of the zone, so the frame does not depend on the
    /// times. It holds no note and no time: a record that leaves loses both. Where the zone after
    /// breaks a rule of a zone and the bound left groups, a rule can tie a group taken to one left,
    /// so the longest shorter prefix of the groups that passes goes in its place (decisions 503 and
    /// 507), and `left` counts the groups that it gives back. Where no prefix passes, or where
    /// every due group fits, the sweep removes nothing ([`SweepOutcome::Refused`]), with the change
    /// and the error of the whole prefix. The check across files is the writer's (task 20).
    pub fn remove_expired(
        &self,
        limit: Expiry,
        scheme: SerialScheme,
        serial_now: SystemTime,
    ) -> Result<ExpirySweep, NotSwept> {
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
        if !self.record_expiry {
            return Err(NotSwept::ExpiryOff);
        }
        let nothing = |left: usize, bound: usize| ExpirySweep {
            outcome: SweepOutcome::Nothing,
            left,
            bound,
        };
        let mut groups = self.groups();
        groups.retain(|group| group.time <= limit);
        if groups.is_empty() {
            return Ok(nothing(0, 0));
        }
        groups.sort_by(|one, other| {
            one.time
                .cmp(&other.time)
                .then_with(|| canonical_order(&one.least, &other.least))
        });
        let Some(soa) = self
            .holds()
            .find(|record| record.record_type() == RecordType::SOA)
            .cloned()
        else {
            return Ok(nothing(0, 0));
        };
        let mut after_soa = soa.clone();
        if let RData::Soa(numbers) = &mut after_soa.rdata {
            numbers.serial = scheme.next(numbers.serial, serial_now);
        }
        let octets = |record: &Record<'_>| record_octets(record).unwrap_or(u64::MAX);
        let base = FRAME_FIXED
            .saturating_add(octets(&soa).saturating_add(1))
            .saturating_add(octets(&after_soa).saturating_add(9));
        let sizes: Vec<(usize, u64)> = groups
            .iter()
            .map(|group| {
                let size = group
                    .members()
                    .map(|record| octets(record).saturating_add(1))
                    .fold(0u64, u64::saturating_add);
                (group.count(), size)
            })
            .collect();
        let selection = select(&sizes, base, LIMITS);
        let (mut left, bound) = (selection.left, selection.bound);
        let taken: Vec<&Due> = selection
            .taken
            .iter()
            .filter_map(|at| groups.get(*at))
            .collect();
        if taken.is_empty() {
            return Ok(nothing(left, bound));
        }
        let soas = (&soa, &after_soa);
        let (change, after) = self.removal(&taken, soas)?;
        let outcome = match after {
            Ok(zone) => SweepOutcome::Removes {
                change,
                zone: Box::new(zone),
            },
            // Every due group fits: the zone as the operator timed it breaks the rule.
            Err(error) if left == 0 => SweepOutcome::Refused { error, change },
            // The bound left groups, and a rule can tie a group taken to one left (decisions 503
            // and 507). The sweep scans the shorter prefixes of its groups, the longest first, and
            // takes the first that passes every rule of a zone in the rebuild. Whether a prefix
            // passes is not monotone in its length, so a search that skips a prefix can miss every
            // one that passes (review ZE-F-001). The scan costs up to 999 rebuilds more, once per
            // try, and only where the bound left groups and the whole prefix breaks a rule.
            Err(error) => {
                let mut found = None;
                for count in (1..taken.len()).rev() {
                    let (shorter, after) = self.removal(taken.get(..count).unwrap_or(&[]), soas)?;
                    if let Ok(zone) = after {
                        found = Some((count, shorter, zone));
                        break;
                    }
                }
                match found {
                    Some((count, shorter, zone)) => {
                        left += taken
                            .iter()
                            .skip(count)
                            .map(|group| group.count())
                            .sum::<usize>();
                        SweepOutcome::Removes {
                            change: shorter,
                            zone: Box::new(zone),
                        }
                    }
                    None => SweepOutcome::Refused { error, change },
                }
            }
        };
        Ok(ExpirySweep {
            outcome,
            left,
            bound,
        })
    }

    /// The earliest time at which a group of this zone is due, by the groups of
    /// [`Zone::remove_expired`]: a record alone at its expiry time, and the timed records of a
    /// delegation at the latest of their times (decision 496). So the scheduler of the sweep and
    /// the read of `next_at` wake for a sweep that removes something (review ZE-A-002). `None`
    /// where no record has an expiry time, and in a zone without `record_expiry`, which no sweep
    /// takes. The other states of a zone that no sweep takes are the caller's.
    pub fn next_expiry(&self) -> Option<Expiry> {
        if !self.record_expiry {
            return None;
        }
        self.groups().iter().map(|group| group.time).min()
    }

    /// The change that removes the records of `groups`, with the SOA before and after of `soas`,
    /// and the zone after it, or the rule that the zone after breaks.
    fn removal(
        &self,
        groups: &[&Due],
        (soa, after_soa): (&Record<'static>, &Record<'static>),
    ) -> Result<(Change, Result<Zone, ZoneError>), NotSwept> {
        let mut served: Vec<Record<'static>> = groups
            .iter()
            .flat_map(|group| group.served.iter().cloned())
            .collect();
        let mut off_taken: Vec<Record<'static>> = groups
            .iter()
            .flat_map(|group| group.off.iter().cloned())
            .collect();
        served.sort_by(|one, other| zone_order(one, other));
        off_taken.sort_by(|one, other| zone_order(one, other));
        let mut replaying = Replaying::of_zone(self);
        let mut removed = vec![soa.clone()];
        removed.extend(served);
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
        let mut off = self.off.clone();
        for record in &off_taken {
            let Some(at) = off.iter().position(|held| held == record) else {
                return Err(NotSwept::Unreplayable);
            };
            off.remove(at);
        }
        let (records, times) = replaying.into_parts();
        let change = Change {
            removed,
            added: vec![after_soa.clone()],
            off_removed: off_taken,
            ..Change::default()
        };
        let after = self.with_records_and_off(records, off, times);
        Ok((change, after))
    }

    /// The groups of this zone, in no order: each timed record alone, served or off, and the
    /// timed records of each delegation together, due at the latest of their times. A member of a
    /// delegation with no time stays, and holds back none.
    fn groups(&self) -> Vec<Due> {
        if self.notes.is_empty() {
            return Vec::new();
        }
        let delegations = self.delegations();
        let alone = |record: &Record<'static>, time: Expiry, off: bool| {
            let (served, off) = match off {
                true => (Vec::new(), vec![record.clone()]),
                false => (vec![record.clone()], Vec::new()),
            };
            Due {
                time,
                least: record.clone(),
                served,
                off,
            }
        };
        let mut groups = Vec::new();
        let mut joined: BTreeMap<usize, (Expiry, Vec<Record<'static>>)> = BTreeMap::new();
        for record in self.holds() {
            let Some(time) = self.expiry_of(record) else {
                continue;
            };
            match delegations.get(&record_key(record)) {
                Some(&at) => {
                    let (latest, members) = joined.entry(at).or_insert((time, Vec::new()));
                    *latest = (*latest).max(time);
                    members.push(record.clone());
                }
                None => groups.push(alone(record, time, false)),
            }
        }
        for record in &self.off {
            if let Some(time) = self.expiry_of(record) {
                groups.push(alone(record, time, true));
            }
        }
        for (time, members) in joined.into_values() {
            let Some(least) = members
                .iter()
                .min_by(|one, other| canonical_order(one, other))
                .cloned()
            else {
                continue;
            };
            groups.push(Due {
                time,
                least,
                served: members,
                off: Vec::new(),
            });
        }
        groups
    }

    /// The delegation of each record of a cut, by its identity: the NS and DS records of each cut,
    /// and each glue record. Two cuts are one delegation where one glue record ties them: their NS
    /// records name it, or it sits below the one and the NS records of the other name it. So a
    /// sweep that takes a delegation whole keeps the rules of a cut that tie it by its records:
    /// `DsPlace`, `BelowCut` and `NoGlue` (decision 496). Cuts whose servers sit below each other
    /// with no glue are not tied here, and neither is the target of an MX: the shrink of decision
    /// 503 meets those (reviews ZE-001 and ZE-A-001). A delegation is named by the least key of its
    /// cuts, so the names do not depend on the order of a map.
    fn delegations(&self) -> HashMap<RecordKey, usize> {
        if self.cuts.is_empty() {
            return HashMap::new();
        }
        let mut keys: Vec<&Vec<u8>> = self.cuts.keys().collect();
        keys.sort();
        let place: HashMap<&[u8], usize> = keys
            .iter()
            .enumerate()
            .map(|(at, key)| (key.as_slice(), at))
            .collect();
        let mut parent: Vec<usize> = (0..keys.len()).collect();
        // A cut of each glue owner: the first whose NS records name it, and every other cut that
        // names it, or that it sits below, joins that one.
        let mut glue_cut: HashMap<Vec<u8>, usize> = HashMap::new();
        for (at, key) in keys.iter().enumerate() {
            let Some(cut) = self.cuts.get(*key) else {
                continue;
            };
            for set in cut.in_domain.iter().chain(&cut.sibling) {
                let Some(first) = set.first() else {
                    continue;
                };
                match glue_cut.entry(key_of(&first.name)) {
                    Entry::Occupied(seen) => join(&mut parent, *seen.get(), at),
                    Entry::Vacant(slot) => {
                        slot.insert(at);
                    }
                }
            }
        }
        for owner in self.glue.keys() {
            let Some(above) = cut_above(owner, &place) else {
                continue;
            };
            match glue_cut.get(owner) {
                Some(&at) => join(&mut parent, at, above),
                None => {
                    glue_cut.insert(owner.clone(), above);
                }
            }
        }
        let mut of: HashMap<RecordKey, usize> = HashMap::new();
        for (at, key) in keys.iter().enumerate() {
            let Some(cut) = self.cuts.get(*key) else {
                continue;
            };
            let delegation = root(&mut parent, at);
            for record in cut.ns.iter().chain(&cut.ds) {
                of.insert(record_key(record), delegation);
            }
        }
        for (owner, set) in &self.glue {
            let Some(&at) = glue_cut.get(owner) else {
                continue;
            };
            let delegation = root(&mut parent, at);
            for record in set.iter() {
                of.insert(record_key(record), delegation);
            }
        }
        of
    }
}

/// The place in `cuts` of the nearest cut at or above the name of the key `owner`: the longest
/// suffix of the key, on a boundary of its labels, that names a cut.
fn cut_above(owner: &[u8], cuts: &HashMap<&[u8], usize>) -> Option<usize> {
    let mut at = 0usize;
    while let Some(rest) = owner.get(at..).filter(|rest| !rest.is_empty()) {
        if let Some(&cut) = cuts.get(rest) {
            return Some(cut);
        }
        let length = usize::from(*rest.first()?);
        at = at.checked_add(1 + length)?;
    }
    None
}
