//! The merge of a top read: one map of the keys of the days that the read took, and one of the
//! day that it reads, within [`MERGE_BYTES`] for all that they hold at once.
//!
//! The bound counts the key of each entry rounded up to its block of the allocator, and the table
//! of each map with its control bytes. A map that grows holds its old table until the move ends,
//! so the bound counts the old table of each map too. The map of the days taken grows to hold the
//! keys of the day, while the day still holds them. The answer takes the best keys out of the map
//! into a heap of its rows, so the bound counts one row for each key as well.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};

use super::top::ListKind;
use crate::OTHER;

/// The most bytes of the merge of a top read, with the rows of its answer.
pub const MERGE_BYTES: usize = 16 << 20;

/// The bytes of one slot of a map of the merge: its key and its counts.
const SLOT_BYTES: usize = size_of::<(Box<str>, (u64, u64))>();
/// The control bytes past the last bucket of a table.
const GROUP_BYTES: usize = 16;
/// The block of the allocator that a key takes, and the bytes past it that the allocator keeps.
const KEY_BLOCK: usize = 16;

/// The buckets that a map of `keys` keys can have at most, as it grows.
const fn buckets(keys: usize) -> usize {
    if keys == 0 {
        return 0;
    }
    let wanted = keys.saturating_add(1).saturating_mul(8) / 7;
    let buckets = match wanted.checked_next_power_of_two() {
        Some(buckets) => buckets,
        None => usize::MAX,
    };
    if buckets < 4 { 4 } else { buckets }
}

/// The bytes of the table of `buckets` buckets, and of the table half its size that it grew
/// from.
const fn grown(buckets: usize) -> usize {
    table(buckets).saturating_add(table(buckets / 2))
}

/// The bytes of a table of `buckets` buckets: its slots, a control byte for each, and the group
/// of control bytes past them.
const fn table(buckets: usize) -> usize {
    match buckets {
        0 => 0,
        _ => buckets
            .saturating_mul(SLOT_BYTES + 1)
            .saturating_add(GROUP_BYTES),
    }
}

/// The bytes that a key of `len` bytes takes.
pub(super) const fn key_bytes(len: usize) -> usize {
    len.div_ceil(KEY_BLOCK)
        .saturating_add(1)
        .saturating_mul(KEY_BLOCK)
}

/// A row of an answer: its key, the count that ranks it, and the blocked questions of that
/// count. A worse row orders as greater, so the heap of the best rows drops its worst first.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Pick {
    pub(super) count: u64,
    pub(super) key: Box<str>,
    pub(super) blocked: u64,
}

impl Ord for Pick {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .count
            .cmp(&self.count)
            .then_with(|| self.key.cmp(&other.key))
    }
}

impl PartialOrd for Pick {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The bytes that the answer takes for each key: its pick, then its row of the answer.
pub(super) const ROW_BYTES: usize = size_of::<Pick>() + size_of::<crate::Ranked>();

/// What one list of a period gave the merge.
#[derive(Debug, Clone, Copy)]
pub(super) struct Seen {
    /// It held every key of its period, and no rest.
    pub(super) whole: bool,
    /// The sum of the counts of its entries.
    pub(super) sum: u64,
    /// It names a key.
    pub(super) named: bool,
}

impl Seen {
    /// Whether it is the whole list of a part of `blocked` blocked questions, for `kind`.
    pub(super) fn exact(self, kind: ListKind, blocked: u64) -> bool {
        self.whole && (kind != ListKind::Blocked || self.sum == blocked)
    }
}

/// The keys that a top read merged: those of the days taken, and those of the day being read.
#[derive(Debug)]
pub(super) struct Merger {
    kept: HashMap<Box<str>, (u64, u64)>,
    day: HashMap<Box<str>, (u64, u64)>,
    /// The bytes of the keys of both maps.
    text: usize,
    bound: usize,
    /// A key of the days taken went to `other` at the bound.
    over_kept: bool,
    /// A key of the day being read went to `other` at the bound.
    over_day: bool,
}

impl Merger {
    pub(super) fn new(bound: usize) -> Self {
        Self {
            kept: HashMap::new(),
            day: HashMap::new(),
            text: 0,
            bound,
            over_kept: false,
            over_day: false,
        }
    }

    /// A key went to `other` at the bound, in the days taken or the day being read.
    pub(super) const fn over(&self) -> bool {
        self.over_kept || self.over_day
    }

    /// The most bytes that the merge and the answer can reach with `more` keys of the day and
    /// `text` bytes of keys more.
    fn reach(&self, more: usize, text: usize) -> usize {
        let day = self.day.len().saturating_add(more);
        let keys = self.kept.len().saturating_add(day);
        self.text
            .saturating_add(text)
            .saturating_add(grown(buckets(day)))
            .saturating_add(grown(buckets(keys)))
            .saturating_add(keys.saturating_mul(ROW_BYTES))
    }

    fn add(&mut self, key: &str, count: u64, blocked: u64) {
        if key == OTHER {
            return;
        }
        if let Some(sum) = self.day.get_mut(key) {
            sum.0 = sum.0.saturating_add(count);
            sum.1 = sum.1.saturating_add(blocked);
            return;
        }
        let bytes = key_bytes(key.len());
        if self.reach(1, bytes) > self.bound {
            self.over_day = true;
            return;
        }
        self.text += bytes;
        self.day.insert(key.into(), (count, blocked));
    }

    /// Merge the entries of a list, its rest `other` and whether it was `whole`, of `kind`.
    pub(super) fn list<'k>(
        &mut self,
        kind: ListKind,
        entries: impl Iterator<Item = (&'k str, u64, u64)>,
        other: u64,
        whole: bool,
    ) -> Seen {
        let mut seen = Seen {
            whole: whole && other == 0,
            sum: 0,
            named: false,
        };
        for (key, count, blocked) in entries {
            // Every question of an entry of the blocked names was blocked.
            let blocked = match kind {
                ListKind::Blocked => count,
                ListKind::Names | ListKind::Clients => blocked,
            };
            seen.sum = seen.sum.saturating_add(count);
            seen.named |= key != OTHER;
            self.add(key, count, blocked);
        }
        seen
    }

    /// The keys of the day go to the days taken.
    pub(super) fn keep_day(&mut self) {
        self.over_kept |= std::mem::take(&mut self.over_day);
        for (key, (count, blocked)) in std::mem::take(&mut self.day) {
            match self.kept.get_mut(&key) {
                Some(sum) => {
                    sum.0 = sum.0.saturating_add(count);
                    sum.1 = sum.1.saturating_add(blocked);
                    self.text -= key_bytes(key.len());
                }
                None => {
                    self.kept.insert(key, (count, blocked));
                }
            }
        }
    }

    /// The keys of the day go, as the day takes its daily lists, and the keys that its bound
    /// sent to `other` with them.
    pub(super) fn drop_day(&mut self) {
        self.over_day = false;
        self.text -= self
            .day
            .keys()
            .map(|key| key_bytes(key.len()))
            .sum::<usize>();
        self.day = HashMap::new();
    }

    /// The most bytes that the map of the day can reach, with its keys, as it grows.
    #[cfg(test)]
    pub(super) fn day_reach(&self) -> usize {
        self.text + grown(buckets(self.day.len()))
    }

    /// The bytes of the keys of both maps.
    #[cfg(test)]
    pub(super) const fn text(&self) -> usize {
        self.text
    }

    /// The keys of the days taken.
    #[cfg(test)]
    pub(super) fn keys(&self) -> usize {
        self.kept.len()
    }

    /// The best `limit` keys of the days taken, the best first, by the count that `rank` takes of
    /// their counts: the map empties into a heap of at most `limit` rows.
    pub(super) fn best(self, limit: usize, rank: impl Fn((u64, u64)) -> u64) -> Vec<Pick> {
        let mut heap = BinaryHeap::with_capacity(limit.min(self.kept.len()).saturating_add(1));
        for (key, counts) in self.kept {
            if limit == 0 {
                break;
            }
            heap.push(Pick {
                count: rank(counts),
                key,
                blocked: counts.1,
            });
            if heap.len() > limit {
                heap.pop();
            }
        }
        heap.into_sorted_vec()
    }
}
