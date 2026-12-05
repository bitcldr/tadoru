//! The questions that the log keeps no row of, in one group of counters for each hour that they
//! meet, by their `at`, and the split of the groups into counts frames within the bounds of a frame.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::bands::band_of;
use crate::counted::QueryCount;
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
}

impl Counts {
    /// Count `count`, which the intake took at `taken`. The bytes that the groups grew by.
    pub(crate) fn add(&mut self, count: &QueryCount, taken: Duration) -> usize {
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

    /// Every group, the hours rising, with their bytes, and when the oldest item was taken. The
    /// counts are then empty.
    pub(crate) fn take(&mut self) -> (Vec<CountGroup>, usize, Option<Duration>) {
        let groups = std::mem::take(&mut self.groups)
            .into_iter()
            .map(|(hour, counters)| CountGroup { hour, counters })
            .collect();
        let taken = (groups, self.bytes, self.oldest);
        self.bytes = 0;
        self.oldest = None;
        taken
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.groups.is_empty()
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
    if count.authoritative {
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
    match keys.binary_search_by_key(&key, |(key, _)| *key) {
        Ok(at) => keys[at].1 = keys[at].1.saturating_add(1),
        Err(_) if keys.len() >= most => *rest = rest.saturating_add(1),
        Err(at) => keys.insert(at, (key, 1)),
    }
}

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
