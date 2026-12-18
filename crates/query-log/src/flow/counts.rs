//! The questions that the log keeps no row of, in one group of counters for each hour that they
//! meet, by their `at`, and the split of the groups into counts frames within the bounds of a frame.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::QueryCount;
use crate::bands::band_of;
use crate::frame::{CountGroup, Counters, MAX_GROUPS, MAX_KEYS, MAX_RCODES, MAX_TYPES};
use crate::{HOUR_MS, Source};

/// The bytes of a key of the types or the codes of a set of counters, in memory.
const KEY_BYTES: usize = std::mem::size_of::<(u16, u64)>();

/// The groups of the items that wait, by the start of their hour.
#[derive(Debug, Default)]
pub(crate) struct Counts {
    groups: BTreeMap<i64, Counters>,
    bytes: usize,
    /// When the intake took the oldest item of the groups, by the monotonic clock.
    oldest: Option<Duration>,
    /// The count of the offs of `store_clients` at which the transports of the groups were last
    /// checked. A later off finds them older, and they go.
    offs: u64,
}

impl Counts {
    /// Count `count`, which the intake took at `taken` and checked at the count of the offs
    /// `offs`. Where an off came since the groups were checked, their transports go first. The
    /// bytes that the groups grew by.
    pub(crate) fn add(&mut self, count: &QueryCount, taken: Duration, offs: u64) -> usize {
        if offs > self.offs {
            self.forget_transports();
            self.offs = offs;
        }
        let hour = count.at().div_euclid(HOUR_MS).saturating_mul(HOUR_MS);
        let mut grew = 0;
        let counters = self.groups.entry(hour).or_insert_with(|| {
            grew += std::mem::size_of::<CountGroup>();
            Counters::default()
        });
        let keys = counters.types.capacity() + counters.rcodes.capacity();
        add(counters, count);
        grew += (counters.types.capacity() + counters.rcodes.capacity() - keys) * KEY_BYTES;
        self.bytes += grew;
        self.oldest = Some(self.oldest.map_or(taken, |oldest| oldest.min(taken)));
        grew
    }

    /// Every group, the hours rising, with their bytes, when the oldest item was taken, and the
    /// count of the offs at which their transports were checked. The counts are then empty.
    pub(crate) fn take(&mut self) -> (Vec<CountGroup>, usize, Option<Duration>, u64) {
        let groups = std::mem::take(&mut self.groups)
            .into_iter()
            .map(|(hour, counters)| CountGroup { hour, counters })
            .collect();
        let taken = (groups, self.bytes, self.oldest, self.offs);
        self.bytes = 0;
        self.oldest = None;
        taken
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// Put `groups`, checked at the count of the offs `offs`, back, each merged into the group of
    /// its hour, as the writer hands back what it did not write. Their bytes stay where the writer
    /// counted them.
    pub(crate) fn put_back(&mut self, groups: Vec<CountGroup>, offs: u64) {
        merge_checked(&mut self.groups, &mut self.offs, groups, offs);
    }

    /// Zero the transports of every group. Every other counter stays.
    pub(crate) fn forget_transports(&mut self) {
        self.groups.values_mut().for_each(forget_transports);
    }

    /// The questions of every group by transport, summed, for the tests.
    #[cfg(test)]
    pub(crate) fn transports(&self) -> u64 {
        self.groups
            .values()
            .flat_map(|counters| counters.transports)
            .sum()
    }

    /// The questions of every group, by its hour.
    pub(crate) fn queries(&self) -> impl Iterator<Item = (i64, u64)> + '_ {
        self.groups
            .iter()
            .map(|(hour, counters)| (*hour, counters.queries))
    }

    pub(crate) const fn oldest(&self) -> Option<Duration> {
        self.oldest
    }
}

/// Add one question to `counters`: its counters of today, its source, its transport, its type and
/// code, and its band of time with its sum.
fn add(counters: &mut Counters, count: &QueryCount) {
    let one = |value: &mut u64| *value = value.saturating_add(1);
    let rcode = count.rcode.value();
    one(&mut counters.queries);
    if count.source == Source::Blocked {
        one(&mut counters.blocked);
    }
    if count.source == Source::Cache {
        one(&mut counters.cached);
    }
    if rcode == 2 {
        one(&mut counters.failed);
    }
    if count.source != Source::Blocked && !matches!(rcode, 0 | 3) {
        one(&mut counters.failures);
    }
    // As today: an answer of a zone of this server, with the AA bit.
    if count.authoritative && count.source == Source::Local {
        one(&mut counters.authoritative);
    }
    one(counters.source_mut(count.source));
    if let Some(transport) = count.transport {
        one(counters.transport_mut(transport));
    }
    let qtype = count.qtype.map_or(0, dns_proto::RecordType::value);
    bump(
        &mut counters.types,
        &mut counters.other_types,
        qtype,
        MAX_TYPES,
    );
    bump(
        &mut counters.rcodes,
        &mut counters.other_rcodes,
        rcode,
        MAX_RCODES,
    );
    let micros = u64::try_from(count.elapsed.as_micros()).unwrap_or(u64::MAX);
    let band = band_of(i64::try_from(micros).unwrap_or(i64::MAX));
    one(&mut counters.bands[band]);
    counters.band_sums[band] = counters.band_sums[band].saturating_add(micros);
}

/// Count `key` in `keys`, which rise, or in `rest` where `keys` holds `most` other keys.
fn bump(keys: &mut Vec<(u16, u64)>, rest: &mut u64, key: u16, most: usize) {
    bump_by(keys, rest, key, 1, most);
}

/// Count `key` `by` times, as [`bump`] counts it once.
fn bump_by(keys: &mut Vec<(u16, u64)>, rest: &mut u64, key: u16, by: u64, most: usize) {
    match keys.binary_search_by_key(&key, |(key, _)| *key) {
        Ok(at) => keys[at].1 = keys[at].1.saturating_add(by),
        Err(_) if keys.len() >= most => *rest = rest.saturating_add(by),
        Err(at) => keys.insert(at, (key, by)),
    }
}

/// Zero the transports of `counters`. Every other counter stays, so the question still counts.
pub(crate) fn forget_transports(counters: &mut Counters) {
    counters.transports = Default::default();
}

/// Merge `groups`, checked at the count of the offs `offs`, into `into`, checked at `into_offs`.
/// The transports of the side checked before an off that the other side saw go first, and
/// `into_offs` takes the later count.
pub(crate) fn merge_checked(
    into: &mut BTreeMap<i64, Counters>,
    into_offs: &mut u64,
    mut groups: Vec<CountGroup>,
    offs: u64,
) {
    if offs < *into_offs {
        for group in &mut groups {
            forget_transports(&mut group.counters);
        }
    } else if offs > *into_offs {
        into.values_mut().for_each(forget_transports);
        *into_offs = offs;
    }
    merge_groups(into, groups);
}

/// Merge `groups` into `into`, each into the group of its hour, so the hours of `into` stay
/// unique and rising.
pub(crate) fn merge_groups(
    into: &mut BTreeMap<i64, Counters>,
    groups: impl IntoIterator<Item = CountGroup>,
) {
    for group in groups {
        match into.entry(group.hour) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(group.counters);
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                merge(entry.get_mut(), group.counters);
            }
        }
    }
}

/// Add the counters of `from` to `into`, within the bounds of the types and the codes.
fn merge(into: &mut Counters, from: Counters) {
    let sum = |into: &mut u64, from: u64| *into = into.saturating_add(from);
    sum(&mut into.queries, from.queries);
    sum(&mut into.blocked, from.blocked);
    sum(&mut into.cached, from.cached);
    sum(&mut into.failed, from.failed);
    sum(&mut into.failures, from.failures);
    sum(&mut into.authoritative, from.authoritative);
    sum(&mut into.other_types, from.other_types);
    sum(&mut into.other_rcodes, from.other_rcodes);
    for (into, from) in into.sources.iter_mut().zip(from.sources) {
        sum(into, from);
    }
    for (into, from) in into.transports.iter_mut().zip(from.transports) {
        sum(into, from);
    }
    for (into, from) in into.bands.iter_mut().zip(from.bands) {
        sum(into, from);
    }
    for (into, from) in into.band_sums.iter_mut().zip(from.band_sums) {
        sum(into, from);
    }
    for (key, by) in from.types {
        bump_by(&mut into.types, &mut into.other_types, key, by, MAX_TYPES);
    }
    for (key, by) in from.rcodes {
        bump_by(
            &mut into.rcodes,
            &mut into.other_rcodes,
            key,
            by,
            MAX_RCODES,
        );
    }
}

/// An upper bound of the bytes of a counts frame of `groups`, past its header.
pub(crate) fn frame_bound(groups: &[CountGroup]) -> usize {
    groups
        .iter()
        .map(|group| {
            GROUP_BOUND + KEY_BOUND * (group.counters.types.len() + group.counters.rcodes.len())
        })
        .sum()
}

/// An upper bound of the bytes of a group in a counts frame, past its keys: its hour and its 105
/// counters and sums at 10 bytes a varint, with room.
const GROUP_BOUND: usize = 2_048;

/// An upper bound of the bytes of one type or code with its count in a counts frame.
const KEY_BOUND: usize = 16;

/// `groups` in counts frames, each of at most [`MAX_GROUPS`] groups and [`MAX_KEYS`] types and
/// codes, the hours rising in each. A group holds at most 320 keys and about 1 KB more, so a frame
/// within those two bounds unpacks to about 2 MB at most, within the bound of a body.
pub(crate) fn split(groups: Vec<CountGroup>) -> Vec<Vec<CountGroup>> {
    let mut frames: Vec<Vec<CountGroup>> = Vec::new();
    let mut keys = 0;
    for group in groups {
        let more = group.counters.types.len() + group.counters.rcodes.len();
        let fits = frames
            .last()
            .is_some_and(|frame| frame.len() < MAX_GROUPS && keys + more <= MAX_KEYS);
        if !fits {
            frames.push(Vec::new());
            keys = 0;
        }
        keys += more;
        if let Some(frame) = frames.last_mut() {
            frame.push(group);
        }
    }
    frames
}
