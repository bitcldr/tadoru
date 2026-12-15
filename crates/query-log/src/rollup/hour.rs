//! The counters of one hour, from the frames of the log: the rows of its questions and the counts
//! groups of its hour.
//!
//! An hour counts every question: its counters of today, its sources, its transports, its record
//! types and codes, and its bands of time with their sums. It also keeps, each within its bound,
//! the devices of its rows, the time taken of each row for its percentiles, and three maps of its
//! names, its clients and its blocked names for the top lists. Past a bound, the count of the
//! devices stops, the percentiles come from the bands, and a new key of a map goes to `other`.
//! The hour then says so, and its figures are estimates.
//!
//! Each name and each client of a map also keeps the weight of its blocked questions. A list holds
//! every key of its hour only where every question of the hour is under a key: a question with no
//! name leaves the names, and the blocked names where it was blocked, not whole, and a question
//! with no client the clients. The hour also keeps how its questions were kept: the N of its
//! sampled rows, and whether a counts group held questions.
//!
//! Only a question counts: a row of a dynamic update is not one.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};

use tadoru_core::ClientName;

use super::lists::{LIST_KEYS, OwnedList, OwnedLists};
use super::runs::is_transfer;
use crate::bands::{BANDS, band_of, nearest_rank};
use crate::frame::{Counters, MAX_RCODES, MAX_TYPES, Row, Sampling};
use crate::{Column, Kind, Source};

/// The most keys of each map of the top lists of an hour.
pub const TOP_KEYS: usize = 262_144;

/// The most bytes of the three maps of the top lists of an hour, counted as twice the bytes of
/// each key and 64 bytes an entry.
pub const TOP_BYTES: usize = 32 << 20;

/// The most devices that an hour counts.
pub const MAX_DEVICES: usize = 65_536;

/// The most bytes of the devices of an hour, counted as the maps are.
pub const DEVICE_BYTES: usize = 8 << 20;

/// The most times taken that an hour keeps for its percentiles: 4 MiB.
pub const MAX_TIMES: usize = 1 << 20;

/// The bytes that an entry of a map or of the devices costs past twice its key.
const ENTRY_BYTES: usize = 64;

/// The shares of the three percentiles of an hour.
const SHARES: [u64; 3] = [50, 95, 99];

/// The bounds of the memory of an hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    pub top_keys: usize,
    pub top_bytes: usize,
    pub devices: usize,
    pub device_bytes: usize,
    pub times: usize,
}

/// The bounds of the open hour.
pub const OPEN_HOUR: Bounds = Bounds {
    top_keys: TOP_KEYS,
    top_bytes: TOP_BYTES,
    devices: MAX_DEVICES,
    device_bytes: DEVICE_BYTES,
    times: MAX_TIMES,
};

/// One map of the top lists: each key with its weight and its blocked weight, the weight of the
/// keys that found no room, whether a key found no room, and whether a question had no key.
#[derive(Debug, Default)]
struct Top {
    keys: HashMap<Box<str>, (u64, u64)>,
    other: u64,
    past: bool,
    unkeyed: bool,
}

/// What the seal of an hour holds of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Figures {
    pub counters: Counters,
    pub devices: u64,
    pub percentiles: Option<[u32; 3]>,
    /// The devices passed their bound, so `devices` counts part of them.
    pub devices_estimated: bool,
    /// The times passed their bound, so the percentiles come from the bands.
    pub times_estimated: bool,
    pub sampling: Sampling,
}

/// What an hour holds against its bounds: the keys of each map of the top lists (the names, the
/// clients and the blocked names) and the weight of each map in `other`, the bytes of the maps,
/// the devices and their bytes, and the times taken.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Holding {
    pub(crate) keys: [usize; 3],
    pub(crate) past: [u64; 3],
    pub(crate) top_bytes: usize,
    pub(crate) devices: usize,
    pub(crate) device_bytes: usize,
    pub(crate) times: usize,
}

/// The counters of one hour.
#[derive(Debug)]
pub struct Hour {
    start: i64,
    bounds: Bounds,
    counters: Counters,
    /// The questions of the counts groups alone, in each band, with the sum of their times: the
    /// hour places each at the mean time of its band, as today.
    counted: [(u64, u64); BANDS],
    devices: HashSet<Box<[u8]>>,
    device_bytes: usize,
    devices_past: bool,
    /// The devices that the hour counted before a purge of the clients emptied `devices`: a device
    /// of both sides of the purge counts twice, so the count is then an estimate.
    devices_base: u64,
    times: Vec<u32>,
    times_past: bool,
    /// The names, the clients and the blocked names.
    tops: [Top; 3],
    top_bytes: usize,
    /// A row weighed more than one question, or a counts group held questions, so no list holds
    /// every key of its questions.
    sampled: bool,
    sampling: Sampling,
}

impl Hour {
    /// An hour with no question yet, from `start`, within `bounds`.
    #[must_use]
    pub fn new(start: i64, bounds: Bounds) -> Self {
        Self {
            start,
            bounds,
            counters: Counters::default(),
            counted: [(0, 0); BANDS],
            devices: HashSet::new(),
            device_bytes: 0,
            devices_past: false,
            devices_base: 0,
            times: Vec::new(),
            times_past: false,
            tops: Default::default(),
            top_bytes: 0,
            sampled: false,
            sampling: Sampling::default(),
        }
    }

    /// The start of the hour, in milliseconds since the Unix epoch.
    #[must_use]
    pub const fn start(&self) -> i64 {
        self.start
    }

    /// Whether the hour counted no question.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.counters.queries == 0
    }

    /// The counters of every question of the hour.
    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub const fn counters(&self) -> &Counters {
        &self.counters
    }

    /// Count `row`, which weighs `weight` questions in the top lists, as the sample that kept it
    /// says. A row that is not of a question counts nothing.
    pub fn count_row(&mut self, row: &Row<'_>, weight: u64) {
        if row.kind != Kind::Query {
            return;
        }
        add_row(&mut self.counters, row);
        if let Some(device) = device_of(row) {
            self.add_device(device);
        }
        match self.times.len() < self.bounds.times {
            true => self.times.push(row.elapsed_us),
            false => self.times_past = true,
        }
        let weight = weight.max(1);
        self.sampled |= weight > 1;
        if !is_transfer(row.qtype) {
            self.sampling
                .add_n(u32::try_from(weight).unwrap_or(u32::MAX));
        }
        let blocked = row.source == Source::Blocked;
        let blocked_weight = if blocked { weight } else { 0 };
        match row.name {
            Some(name) => {
                self.add_key(0, name, weight, blocked_weight);
                if blocked {
                    self.add_key(2, name, weight, weight);
                }
            }
            None => {
                self.tops[0].unkeyed = true;
                self.tops[2].unkeyed |= blocked;
            }
        }
        match row.client.and_then(|client| client.address) {
            Some(address) => self.add_key(1, &address.to_string(), weight, blocked_weight),
            None => self.tops[1].unkeyed = true,
        }
    }

    /// Count the questions of a counts group of this hour. Its questions are in no top list, so
    /// no list of the hour holds every key once a group holds a question.
    pub fn count_group(&mut self, counters: &Counters) {
        add_counters(&mut self.counters, counters);
        self.sampled |= counters.queries > 0;
        self.sampling.counts |= counters.queries > 0;
        for (slot, (count, sum)) in self
            .counted
            .iter_mut()
            .zip(counters.bands.iter().zip(counters.band_sums.iter()))
        {
            slot.0 = slot.0.saturating_add(*count);
            slot.1 = slot.1.saturating_add(*sum);
        }
    }

    fn add_device(&mut self, device: Box<[u8]>) {
        if self.devices_past || self.devices.contains(&device) {
            return;
        }
        let cost = 2 * device.len() + ENTRY_BYTES;
        if self.devices.len() >= self.bounds.devices
            || self.device_bytes + cost > self.bounds.device_bytes
        {
            self.devices_past = true;
            return;
        }
        self.device_bytes += cost;
        self.devices.insert(device);
    }

    fn add_key(&mut self, map: usize, key: &str, weight: u64, blocked: u64) {
        let top = &mut self.tops[map];
        if let Some((count, blocked_count)) = top.keys.get_mut(key) {
            *count = count.saturating_add(weight);
            *blocked_count = blocked_count.saturating_add(blocked);
            return;
        }
        let cost = 2 * key.len() + ENTRY_BYTES;
        if top.keys.len() >= self.bounds.top_keys || self.top_bytes + cost > self.bounds.top_bytes {
            top.other = top.other.saturating_add(weight);
            top.past = true;
            return;
        }
        self.top_bytes += cost;
        top.keys.insert(key.into(), (weight, blocked));
    }

    /// What the seal of the hour holds of it: its counters, its devices and its percentiles.
    #[must_use]
    pub fn figures(&mut self) -> Figures {
        let percentiles = match self.times_past {
            true => banded(&self.counters),
            false => {
                self.times.sort_unstable();
                exact(&self.times, &self.counted)
            }
        };
        Figures {
            counters: self.counters.clone(),
            devices: self.devices_base.saturating_add(self.devices.len() as u64),
            percentiles,
            devices_estimated: self.devices_past || self.devices_base > 0,
            times_estimated: self.times_past,
            sampling: self.sampling,
        }
    }

    /// Take the keys of `column` out of the hour, as a purge does: the names and the blocked
    /// names, or the clients and the devices. Each key leaves its weight in `other`, and its list
    /// no longer holds every key. The count of the devices stays, and every counter too.
    pub fn purge(&mut self, column: Column) {
        let maps: &[usize] = match column {
            Column::Name => &[0, 2],
            Column::Client => &[1],
        };
        for map in maps {
            let top = &mut self.tops[*map];
            for (key, (count, _)) in top.keys.drain() {
                top.other = top.other.saturating_add(count);
                self.top_bytes = self.top_bytes.saturating_sub(2 * key.len() + ENTRY_BYTES);
                top.past = true;
            }
        }
        if column == Column::Client {
            self.devices_base = self.devices_base.saturating_add(self.devices.len() as u64);
            self.devices = HashSet::new();
            self.device_bytes = 0;
        }
    }

    /// Whether the hour holds a key of a device, which a purge of the clients takes out.
    #[cfg(test)]
    pub(super) fn holds_devices(&self) -> bool {
        !self.devices.is_empty() || self.device_bytes > 0
    }

    /// What the hour holds against its bounds, for the tests of the bounds of memory.
    #[cfg(test)]
    pub(crate) fn held(&self) -> Holding {
        Holding {
            keys: self.tops.each_ref().map(|top| top.keys.len()),
            past: self.tops.each_ref().map(|top| top.other),
            top_bytes: self.top_bytes,
            devices: self.devices.len(),
            device_bytes: self.device_bytes,
            times: self.times.len(),
        }
    }

    /// How the questions of the hour were kept.
    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub const fn sampling(&self) -> Sampling {
        self.sampling
    }

    /// The top lists of the hour: in each, up to [`LIST_KEYS`] keys by their weight, the weight of
    /// the rest in `other`, and whether it held every key of its questions. The keys come by a
    /// bounded selection, so its scratch holds [`LIST_KEYS`] references and not the whole map.
    #[must_use]
    pub fn lists(&self) -> OwnedLists {
        let [names, clients, blocked] = &self.tops;
        let list = |top: &Top| {
            let (picked, total) = top_of(&top.keys, LIST_KEYS);
            let listed = picked
                .iter()
                .fold(0u64, |sum, (_, count, _)| sum.saturating_add(*count));
            OwnedList {
                other: top.other.saturating_add(total.saturating_sub(listed)),
                whole: !top.past && picked.len() == top.keys.len() && !self.sampled && !top.unkeyed,
                entries: picked,
            }
        };
        OwnedLists {
            names: list(names),
            clients: list(clients),
            blocked: list(blocked),
        }
    }
}

/// The `most` keys of `keys` with the largest weight, ties by key, in that order, each with its
/// weights, and the sum of the weights of every key. A heap holds the `most` best so far, its
/// worst on top.
fn top_of(keys: &HashMap<Box<str>, (u64, u64)>, most: usize) -> (Vec<(Box<str>, u64, u64)>, u64) {
    let mut heap: BinaryHeap<(Reverse<u64>, &str)> = BinaryHeap::with_capacity(most + 1);
    let mut total = 0u64;
    for (key, (count, _)) in keys {
        total = total.saturating_add(*count);
        heap.push((Reverse(*count), key));
        if heap.len() > most {
            heap.pop();
        }
    }
    let picked = heap
        .into_sorted_vec()
        .into_iter()
        .map(|(Reverse(count), key)| {
            let blocked = keys.get(key).map_or(0, |(_, blocked)| *blocked);
            (Box::from(key), count, blocked)
        })
        .collect();
    (picked, total)
}

/// The device of a row by the rule of today: a client that `clients.toml` names is one device
/// whatever its addresses, and a client with no name is one device for each address. The two
/// carry a mark each, so a client named `192.0.2.7` and the address 192.0.2.7 are two devices.
fn device_of(row: &Row<'_>) -> Option<Box<[u8]>> {
    let client = row.client?;
    let mut key = Vec::new();
    match client.name.filter(|name| *name != ClientName::FALLBACK) {
        Some(name) => {
            key.push(b'n');
            key.extend_from_slice(name.as_bytes());
        }
        None => {
            key.push(b'a');
            match client.address? {
                std::net::IpAddr::V4(address) => key.extend_from_slice(&address.octets()),
                std::net::IpAddr::V6(address) => key.extend_from_slice(&address.octets()),
            }
        }
    }
    Some(key.into())
}

/// Add one question of `row` to `counters`, by the rules of today: `failures` is not blocked and
/// a code other than NOERROR and NXDOMAIN, and `authoritative` is a local answer with the AA bit.
pub(super) fn add_row(counters: &mut Counters, row: &Row<'_>) {
    let one = |value: &mut u64| *value = value.saturating_add(1);
    one(&mut counters.queries);
    match row.source {
        Source::Blocked => one(&mut counters.blocked),
        Source::Cache => one(&mut counters.cached),
        _ => {}
    }
    if row.rcode == 2 {
        one(&mut counters.failed);
    }
    if row.source != Source::Blocked && !matches!(row.rcode, 0 | 3) {
        one(&mut counters.failures);
    }
    if row.source == Source::Local && row.authoritative == Some(true) {
        one(&mut counters.authoritative);
    }
    one(counters.source_mut(row.source));
    if let Some(transport) = row.transport {
        one(counters.transport_mut(transport));
    }
    bump(
        &mut counters.types,
        &mut counters.other_types,
        row.qtype,
        1,
        MAX_TYPES,
    );
    bump(
        &mut counters.rcodes,
        &mut counters.other_rcodes,
        row.rcode,
        1,
        MAX_RCODES,
    );
    let band = band_of(i64::from(row.elapsed_us));
    one(&mut counters.bands[band]);
    counters.band_sums[band] = counters.band_sums[band].saturating_add(row.elapsed_us.into());
}

/// Add the counters of `from` to `into`, within the bounds of the types and the codes.
pub fn add_counters(into: &mut Counters, from: &Counters) {
    let sum = |into: &mut u64, from: u64| *into = into.saturating_add(from);
    sum(&mut into.queries, from.queries);
    sum(&mut into.blocked, from.blocked);
    sum(&mut into.cached, from.cached);
    sum(&mut into.failed, from.failed);
    sum(&mut into.failures, from.failures);
    sum(&mut into.authoritative, from.authoritative);
    sum(&mut into.other_types, from.other_types);
    sum(&mut into.other_rcodes, from.other_rcodes);
    let pairs = [
        (&mut into.sources[..], &from.sources[..]),
        (&mut into.transports[..], &from.transports[..]),
        (&mut into.bands[..], &from.bands[..]),
        (&mut into.band_sums[..], &from.band_sums[..]),
    ];
    for (into, from) in pairs {
        for (into, from) in into.iter_mut().zip(from) {
            sum(into, *from);
        }
    }
    for (key, by) in &from.types {
        bump(&mut into.types, &mut into.other_types, *key, *by, MAX_TYPES);
    }
    for (key, by) in &from.rcodes {
        bump(
            &mut into.rcodes,
            &mut into.other_rcodes,
            *key,
            *by,
            MAX_RCODES,
        );
    }
}

/// Count `key` `by` times in `keys`, which rise, or in `rest` where `keys` holds `most` other keys.
fn bump(keys: &mut Vec<(u16, u64)>, rest: &mut u64, key: u16, by: u64, most: usize) {
    match keys.binary_search_by_key(&key, |(key, _)| *key) {
        Ok(at) => keys[at].1 = keys[at].1.saturating_add(by),
        Err(_) if keys.len() >= most => *rest = rest.saturating_add(by),
        Err(at) => keys.insert(at, (key, by)),
    }
}

/// The nearest-rank percentiles of the times of the rows, `times` sorted, with each question of
/// the counts at the mean time of its band. `None` where the hour has no question.
fn exact(times: &[u32], counted: &[(u64, u64); BANDS]) -> Option<[u32; 3]> {
    let mut means: Vec<(u32, u64)> = counted
        .iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, sum)| (u32::try_from(sum / count).unwrap_or(u32::MAX), *count))
        .collect();
    means.sort_unstable();
    let total = times.len() as u128
        + means
            .iter()
            .map(|(_, count)| u128::from(*count))
            .sum::<u128>();
    let mut found = [0; 3];
    for (slot, share) in found.iter_mut().zip(SHARES) {
        let rank = nearest_rank(total, share)?;
        *slot = at_rank(times, &means, rank);
    }
    Some(found)
}

/// The value of `rank`, counted from 1, among `times` and `means`, each sorted, a mean standing
/// for its count of values.
fn at_rank(times: &[u32], means: &[(u32, u64)], rank: u128) -> u32 {
    let (mut row, mut mean, mut under) = (0, 0, 0u128);
    loop {
        let next_row = times.get(row).copied();
        let next_mean = means.get(mean).copied();
        let (value, count) = match (next_row, next_mean) {
            (Some(time), Some((at, _))) if time <= at => {
                row += 1;
                (time, 1)
            }
            (_, Some((at, count))) => {
                mean += 1;
                (at, u128::from(count))
            }
            (Some(time), None) => {
                row += 1;
                (time, 1)
            }
            (None, None) => return u32::MAX,
        };
        under += count;
        if under >= rank {
            return value;
        }
    }
}

/// The percentiles of an hour from its bands alone: each the mean time of the questions of the
/// band that holds its rank.
fn banded(counters: &Counters) -> Option<[u32; 3]> {
    let total: u128 = counters.bands.iter().map(|count| u128::from(*count)).sum();
    let mut found = [0; 3];
    for (slot, share) in found.iter_mut().zip(SHARES) {
        let rank = nearest_rank(total, share)?;
        let mut under = 0u128;
        let band = counters
            .bands
            .iter()
            .position(|count| {
                under += u128::from(*count);
                under >= rank
            })
            .unwrap_or(BANDS - 1);
        let count = counters.bands[band].max(1);
        *slot = u32::try_from(counters.band_sums[band] / count).unwrap_or(u32::MAX);
    }
    Some(found)
}
