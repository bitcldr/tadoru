//! One slice of the cache, with its own lock and its own share of the budget.
//!
//! A shard owns whole names. Every type at a name lives in one entry, so the
//! shard is chosen by the name and a write that touches two types touches one
//! lock. `02-l1-cache.md` says why that matters, and
//! `03-negative-caching.md` is what needs it.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use ariadne_core::{CacheKey, RecordSet};
use dns_proto::{RecordType, Ttl};
use metrics::counter;

use crate::{Cached, NameEntry, telemetry};

/// How many entries an eviction looks at before choosing one.
///
/// Eight is enough to be close to least-recently-used and small enough to be a
/// constant cost. The true oldest would need a global order, which is a global
/// lock, which is what sharding removes.
const SAMPLE: usize = 8;

/// How much of a shard one name may occupy, as a divisor of its budget.
///
/// One answer displacing a large part of a shard is a denial of service with
/// extra steps: ask for a name whose record set is enormous, and everything
/// else goes.
const LARGEST_SHARE: usize = 16;

/// One shard's names.
///
/// The entries' total is kept here rather than computed, because eviction reads
/// it on every insert and walking the map would make an insert cost the size of
/// the shard.
///
/// `sample` holds the same keys as `names`, so eviction can reach an entry
/// without walking to it. A `HashMap` offers no other way, and walking is the
/// cost this design exists to avoid. The keys are shared rather than copied, so
/// a name is stored once however many lists it appears in, and each entry
/// records where in the list its key sits so that removing one costs nothing.
#[derive(Debug)]
pub(crate) struct Shard {
    names: HashMap<Arc<CacheKey>, Held>,
    sample: Vec<Arc<CacheKey>>,
    /// What the entries account for. The tables are measured on demand and
    /// added in [`Shard::accounted_bytes`].
    entry_bytes: usize,
    budget: usize,
}

/// One name, and where its key sits in the sample list.
///
/// The two must agree at all times. A list that could name an entry the map no
/// longer holds would grow without bound and keep the name's bytes alive where
/// the accounting could not see them, which is what an earlier version did.
#[derive(Debug)]
struct Held {
    entry: NameEntry,
    slot: usize,
}

impl Shard {
    pub(crate) fn new(budget: usize) -> Self {
        Self {
            names: HashMap::new(),
            sample: Vec::new(),
            entry_bytes: 0,
            budget,
        }
    }

    /// Store a set, then bring the shard back inside its budget.
    ///
    /// Returns false when the name was refused for being too large. The answer
    /// is still served to the client; it is simply not remembered.
    pub(crate) fn insert(
        &mut self,
        key: CacheKey,
        set: RecordSet,
        ttl: Ttl,
        expires_at: Instant,
        now: Instant,
        tick: u64,
    ) -> bool {
        let key_bytes = key.heap_size();
        // The key is shared with the sample list, so a name already held keeps
        // the one copy of itself that exists.
        let (key, fresh) = match self.names.get_key_value(&key) {
            Some((held, _)) => (Arc::clone(held), false),
            None => (Arc::new(key), true),
        };

        if fresh {
            // Pushed before the entry exists, so the slot is known when the
            // entry is built. A refusal below takes it out again.
            self.sample.push(Arc::clone(&key));
        }
        let slot = if fresh {
            self.sample.len() - 1
        } else {
            self.names.get(&key).map_or(0, |held| held.slot)
        };

        let held = self.names.entry(Arc::clone(&key)).or_insert_with(|| Held {
            entry: NameEntry::default(),
            slot,
        });
        let before = held.entry.heap_size();

        // Only this name is swept, not the shard. A sweep here would put the
        // size of the shard under its write lock, so filling one would cost the
        // square of its size. What reclaims the dead entries of other names is
        // eviction, below.
        held.entry.expire(now);
        held.entry.insert(set, ttl, expires_at, tick);
        let after = held.entry.heap_size();

        // The **whole** name entry is measured, not the set that was just
        // added. A name already in the cache can grow past the limit one type
        // at a time, and a rule that looked only at newcomers would never see
        // it happen.
        if after + key_bytes > self.largest_entry() {
            if !fresh {
                self.entry_bytes = self.entry_bytes.saturating_sub(before + key_bytes);
            }
            self.forget(&key);
            counter!(telemetry::REFUSED).increment(1);
            return false;
        }

        // Saturating, because the two sides are separate estimates: an entry
        // that shrank between the two calls would otherwise wrap this to an
        // enormous number and the bound would never fire again.
        self.entry_bytes = self
            .entry_bytes
            .saturating_add(after)
            .saturating_sub(before);
        if fresh {
            self.entry_bytes = self.entry_bytes.saturating_add(key_bytes);
        }

        self.evict_to_budget(tick);
        true
    }

    pub(crate) fn get(
        &self,
        key: &CacheKey,
        rtype: RecordType,
        now: Instant,
        tick: u64,
    ) -> Option<&Cached> {
        self.names.get(key)?.entry.get(rtype, now, tick)
    }

    pub(crate) fn len(&self) -> usize {
        self.names.len()
    }

    /// What this shard holds, entries and tables together.
    ///
    /// The tables are measured rather than tracked, because a rehash changes
    /// capacity without any entry changing size, and a `HashMap` does not
    /// report that it happened.
    pub(crate) fn accounted_bytes(&self) -> usize {
        self.entry_bytes.saturating_add(self.table_bytes())
    }

    /// The allocations the shard owns aside from its entries: every bucket the
    /// map has, filled or spare, and the list eviction samples from.
    fn table_bytes(&self) -> usize {
        self.names.capacity() * (size_of::<Arc<CacheKey>>() + size_of::<Held>())
            + self.sample.capacity() * size_of::<Arc<CacheKey>>()
    }

    /// The largest a single name entry may be.
    fn largest_entry(&self) -> usize {
        (self.budget / LARGEST_SHARE).max(1)
    }

    /// Drop names until the shard fits, the oldest of a sample first.
    fn evict_to_budget(&mut self, tick: u64) {
        while self.accounted_bytes() > self.budget {
            let Some(victim) = self.victim(tick) else {
                // Nothing left to drop, so what is over the budget is the
                // tables' own allocation. Dropping entries cannot shrink it.
                return;
            };
            self.remove(&victim);
            counter!(telemetry::EVICTIONS).increment(1);
        }
    }

    /// The least recently used of a sample of names.
    ///
    /// Every key in the list names an entry that is there, so a draw always
    /// lands on something. Eight draws can collide, which makes the sample
    /// smaller than eight and the choice slightly worse; it never makes it
    /// wrong, and paying for distinct draws would cost more than the accuracy
    /// is worth.
    fn victim(&self, tick: u64) -> Option<Arc<CacheKey>> {
        if self.sample.is_empty() {
            return None;
        }

        let mut oldest: Option<(u64, &Arc<CacheKey>)> = None;
        for draw in 0..SAMPLE {
            let index = self.draw(tick, draw) % self.sample.len();
            let key = &self.sample[index];
            let Some(held) = self.names.get(key) else {
                continue; // Cannot happen: the two are kept in step.
            };

            let used = held.entry.last_used();
            if oldest.as_ref().is_none_or(|(seen, _)| used < *seen) {
                oldest = Some((used, key));
            }
        }

        oldest.map(|(_, key)| Arc::clone(key))
    }

    /// A number to index the sample list with.
    ///
    /// Not from a random generator. The list is private, its order comes from
    /// insertion, and nothing outside can see or steer where a draw lands, so
    /// asking the operating system for randomness would buy nothing. This mixes
    /// the tick with the draw number, which spreads eight draws over the list.
    fn draw(&self, tick: u64, draw: usize) -> usize {
        let mut state = tick
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(draw as u64)
            .wrapping_add(self.names.len() as u64);
        state ^= state >> 33;
        state = state.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        state ^= state >> 29;
        state as usize
    }

    /// Drop a name and give its bytes back.
    fn remove(&mut self, key: &Arc<CacheKey>) {
        let Some(held) = self.names.get(key) else {
            return;
        };
        let bytes = held.entry.heap_size() + key.heap_size();
        self.entry_bytes = self.entry_bytes.saturating_sub(bytes);
        self.forget(key);
    }

    /// Take a name out of the map and out of the sample list.
    ///
    /// The list is compacted by moving its last key into the gap, so the
    /// entry that moved is told where it went. Leaving the list alone would let
    /// it name entries that are gone, and those keys would hold their names in
    /// memory where the accounting cannot see them.
    fn forget(&mut self, key: &Arc<CacheKey>) {
        let Some(held) = self.names.remove(key) else {
            return;
        };
        self.sample.swap_remove(held.slot);
        if let Some(moved) = self.sample.get(held.slot).map(Arc::clone)
            && let Some(moved) = self.names.get_mut(&moved)
        {
            moved.slot = held.slot;
        }
    }
}
