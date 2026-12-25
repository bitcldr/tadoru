//! The octets that one version of a zone holds, for the budget of the versions that transfers keep
//! after the live set moved on.
//!
//! The charge is by structure, and conservative. Each heap block that the zone owns counts at its
//! capacity, rounded the way an allocator rounds it ([`dns_proto::heap_block`]), and each hash
//! table counts its buckets. A record counts by [`Record::heap_bound`], which walks its nested
//! parts. `tests/footprint.rs` holds the charge to the resident memory of a process.
//!
//! It is the charge of one logical version, and no marginal cost: a zone that
//! [`crate::Zones::with_frozen`] copies shares its glue with the zone before, and each is charged
//! whole.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use dns_proto::{Name, Record, heap_block};

use crate::{AnameOwner, Cut, Held, Notes, Overrides, RecordKey, Refreshed, Zone, ZoneWarning};

#[cfg(test)]
mod tests;

/// The share of the blocks of a version that the charge adds for the room that glibc keeps between
/// them: one 32nd. The blocks alone read up to 0.6 percent below the rise of resident memory of a
/// version in the benchmarks, for zones of cuts and of times, so the blocks alone would undercount.
const SLACK: usize = 32;

impl Zone {
    /// The octets that this version of the zone holds, as a charge that does not undercount: its
    /// records, its names and their maps, its cuts and its glue, its DNAME copies, its ANAMEs, the
    /// records turned off, the times, the notes, the warnings, the policy, the values of its `zone.toml`, the
    /// reason of a stop, and the block of the `Arc` that holds it, and one 32nd more for the room
    /// that the allocator keeps between the blocks.
    ///
    /// The cost grows with what the zone holds: each record and each part of one is read once. The
    /// pipeline calls it once for each version that a transfer retains, after its cheap limits.
    pub fn footprint(&self) -> usize {
        let parts = [
            heap_block(16 + size_of::<Zone>()),
            heap_block(self.id.0.capacity()),
            self.apex.heap_bound(),
            self.soa.mname.heap_bound(),
            self.soa.rname.heap_bound(),
            self.signed.as_deref().map_or(0, signed),
            map(&self.names, |held: &Held| {
                sum([held.name.heap_bound(), records(&held.records)])
            }),
            set(&self.empty),
            map(&self.cuts, cut),
            map(&self.dnames, Record::heap_bound),
            map(&self.glue, |set: &Arc<[Record<'static>]>| {
                sum([
                    heap_block(
                        set.len()
                            .saturating_mul(size_of::<Record<'static>>())
                            .saturating_add(16),
                    ),
                    sum(set.iter().map(Record::heap_bound)),
                ])
            }),
            sum([
                items::<ZoneWarning>(self.warnings.capacity()),
                sum(self.warnings.iter().map(warning)),
            ]),
            map(&self.anames, aname),
            self.policy
                .as_ref()
                .map_or(0, crate::UpdatePolicy::heap_bound),
            self.stopped
                .as_ref()
                .map_or(0, |reason| heap_block(reason.len().saturating_add(16))),
            records(&self.off),
            overrides(&self.overrides),
            table::<(RecordKey, Refreshed)>(self.times.capacity()),
            sum(self.times.keys().map(|(name, _, data)| {
                sum([heap_block(name.capacity()), heap_block(data.capacity())])
            })),
            table::<(RecordKey, Notes)>(self.notes.capacity()),
            sum(self.notes.iter().map(|((name, _, data), notes)| {
                sum([
                    heap_block(name.capacity()),
                    heap_block(data.capacity()),
                    notes.heap_bound(),
                ])
            })),
            self.soa_comment
                .as_ref()
                .map_or(0, |comment| heap_block(comment.len())),
            // The cell of the last check of a copy, which every clone of its stamp shares.
            self.stamp
                .as_ref()
                .map_or(0, |_| heap_block(16 + size_of::<u64>())),
        ];
        let held = sum(parts);
        held.saturating_add(held / SLACK)
    }
}

impl Zone {
    /// Shrink every map of the zone to the fewest buckets that hold its entries, which also drops
    /// the tombstones that removals leave. A map that took removals can report a capacity below the
    /// buckets that it holds, and [`Zone::footprint`] reads the capacity, so it would undercount.
    /// `compile` calls it on each zone that it builds, and `keep_times` settles the times.
    pub(crate) fn settle_maps(&mut self) {
        self.names.shrink_to_fit();
        self.empty.shrink_to_fit();
        self.cuts.shrink_to_fit();
        self.dnames.shrink_to_fit();
        self.glue.shrink_to_fit();
        self.anames.shrink_to_fit();
        self.times.shrink_to_fit();
        self.notes.shrink_to_fit();
    }
}

/// The overlay of a signed zone, with the block of its `Arc`.
fn signed(signed: &crate::Signed) -> usize {
    sum([
        heap_block(16 + size_of::<crate::Signed>()),
        signed.soa.heap_bound(),
        signed.fields.mname.heap_bound(),
        signed.fields.rname.heap_bound(),
        map(&signed.owners, records),
        records(&signed.apex_any),
        signed.index_heap_bound(),
    ])
}

/// The parts of one cut: its name, its NS and DS sets, and the two lists of the glue that it
/// shares. The glue itself is the zone's, and counts once there.
fn cut(cut: &Cut) -> usize {
    sum([
        cut.name.heap_bound(),
        records(&cut.ns),
        records(&cut.ds),
        items::<Arc<[Record<'static>]>>(cut.in_domain.capacity()),
        items::<Arc<[Record<'static>]>>(cut.sibling.capacity()),
    ])
}

fn aname(owner: &AnameOwner) -> usize {
    sum([
        owner.name.heap_bound(),
        items::<Name<'static>>(owner.targets.capacity()),
        sum(owner.targets.iter().map(Name::heap_bound)),
    ])
}

fn overrides(overrides: &Overrides) -> usize {
    let networks = overrides
        .query_from
        .as_ref()
        .map_or(0, |list| items::<dns_proto::IpNet>(list.capacity()));
    let transfer = overrides
        .transfer
        .as_ref()
        .map_or(0, crate::TransferRules::heap_bound);
    let notify = overrides
        .notify
        .as_ref()
        .map_or(0, crate::NotifyTargets::heap_bound);
    let notifiers = overrides
        .notifiers
        .as_ref()
        .map_or(0, crate::Notifiers::heap_bound);
    let member = overrides
        .member
        .as_ref()
        .map_or(0, crate::Member::heap_bound);
    let consumer = overrides
        .consumer
        .as_ref()
        .map_or(0, crate::Consumer::heap_bound);
    let notify_key = overrides.notify_key.as_ref().map_or(0, Name::heap_bound);
    let forward = overrides
        .update_forward
        .as_ref()
        .map_or(0, crate::UpdateForward::heap_bound);
    let signing = overrides.signing.as_ref().map_or(0, |_| {
        heap_block(2 * size_of::<usize>() + size_of::<crate::SigningPolicy>())
    });
    sum([
        networks, transfer, notify, notify_key, notifiers, member, consumer, forward, signing,
    ])
}

/// The names that a warning holds.
fn warning(warning: &ZoneWarning) -> usize {
    let id = |id: &crate::ZoneId| heap_block(id.0.capacity());
    match warning {
        ZoneWarning::Unreachable {
            id: zone,
            cut,
            server,
        } => sum([id(zone), cut.heap_bound(), server.heap_bound()]),
        ZoneWarning::AliasKeys {
            id: zone, owner, ..
        } => sum([id(zone), owner.heap_bound()]),
        ZoneWarning::Unread { id: zone, file }
        | ZoneWarning::DanglingEscape { id: zone, file, .. }
        | ZoneWarning::EscapedCrlf { id: zone, file, .. } => {
            sum([id(zone), heap_block(file.capacity())])
        }
        ZoneWarning::ZonemdMismatch { id: zone, .. } => id(zone),
        ZoneWarning::MixedLifetimes { id: zone, name, .. } => sum([id(zone), name.heap_bound()]),
        ZoneWarning::NoGlue { id: zone, cut } => sum([id(zone), cut.heap_bound()]),
        ZoneWarning::NullMxBeside { id: zone, name }
        | ZoneWarning::AliasModeBeside { id: zone, name, .. }
        | ZoneWarning::DsDigestLength { id: zone, name, .. } => sum([id(zone), name.heap_bound()]),
        ZoneWarning::More { id: zone, .. } | ZoneWarning::KeysUnsigned { id: zone } => id(zone),
        ZoneWarning::SetUnsigned { id: zone, name, .. }
        | ZoneWarning::BitmapDiffers { id: zone, name, .. } => sum([id(zone), name.heap_bound()]),
        ZoneWarning::TargetIsAlias {
            id: zone,
            name,
            target,
            ..
        } => sum([id(zone), name.heap_bound(), target.heap_bound()]),
        ZoneWarning::TargetBelowDname {
            id: zone,
            name,
            target,
            dname,
            ..
        } => sum([
            id(zone),
            name.heap_bound(),
            target.heap_bound(),
            dname.heap_bound(),
        ]),
    }
}

/// A vector of records at its capacity, and what each record holds. It takes the vector, because
/// the capacity is part of the charge.
#[allow(clippy::ptr_arg)]
pub(crate) fn records(records: &Vec<Record<'static>>) -> usize {
    sum([
        items::<Record<'static>>(records.capacity()),
        sum(records.iter().map(Record::heap_bound)),
    ])
}

/// A map keyed by the wire of a name: its table, each key at its capacity, and what `value` gives
/// for each value.
fn map<V>(map: &HashMap<Vec<u8>, V>, value: impl Fn(&V) -> usize) -> usize {
    sum([
        table::<(Vec<u8>, V)>(map.capacity()),
        sum(map
            .iter()
            .map(|(key, held)| sum([heap_block(key.capacity()), value(held)]))),
    ])
}

fn set(set: &HashSet<Vec<u8>>) -> usize {
    sum([
        table::<Vec<u8>>(set.capacity()),
        sum(set.iter().map(|key| heap_block(key.capacity()))),
    ])
}

/// The block of a vector of `capacity` items of `T`.
pub(crate) fn items<T>(capacity: usize) -> usize {
    heap_block(capacity.saturating_mul(size_of::<T>()))
}

/// The block of a hash table of std that reports `capacity` entries of `T`: a power of two of
/// buckets, each a slot and a control octet, and 16 control octets more. A table of at least 4
/// buckets reports one less than them below 8, and 7/8 of them from 8 on.
///
/// Removals leave tombstones, and then a table can report less than its buckets hold. So every
/// map of a zone is settled ([`Zone::settle_maps`]) before the zone is stored: a settled table has
/// the fewest buckets for its entries, and any capacity that it reports gives at least those.
pub(crate) fn table<T>(capacity: usize) -> usize {
    if capacity == 0 {
        return 0;
    }
    let wanted = match capacity {
        1..4 => 4,
        4..8 => 8,
        _ => capacity.saturating_mul(8).div_ceil(7),
    };
    let buckets = wanted.checked_next_power_of_two().unwrap_or(usize::MAX);
    heap_block(
        buckets
            .saturating_mul(size_of::<T>().saturating_add(1))
            .saturating_add(16),
    )
}

/// The sum of `parts`, which stops at `usize::MAX` rather than wrap.
pub(crate) fn sum(parts: impl IntoIterator<Item = usize>) -> usize {
    parts.into_iter().fold(0, usize::saturating_add)
}
