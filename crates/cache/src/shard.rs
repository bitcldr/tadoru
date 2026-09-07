//! One slice of the cache, with its own lock.
//!
//! A shard owns whole names. Every type at a name lives in one entry, so the
//! shard is chosen by the name and a write that touches two types touches one
//! lock. `02-l1-cache.md` says why that matters, and
//! `03-negative-caching.md` is what needs it.

use std::collections::HashMap;
use std::time::Instant;

use ariadne_core::{CacheKey, RecordSet};
use dns_proto::{RecordType, Ttl};

use crate::{Cached, NameEntry};

/// One shard's names.
///
/// The entries' total is kept here rather than computed, because eviction reads
/// it on every insert and walking the map would make an insert cost the size of
/// the shard.
#[derive(Debug, Default)]
pub(crate) struct Shard {
    names: HashMap<CacheKey, NameEntry>,
    /// What the entries account for. The map's own table is measured on demand
    /// and added in [`Shard::accounted_bytes`].
    entry_bytes: usize,
}

impl Shard {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn insert(
        &mut self,
        key: CacheKey,
        set: RecordSet,
        ttl: Ttl,
        expires_at: Instant,
        now: Instant,
    ) {
        let key_bytes = key.heap_size();
        let entry = self.names.entry(key).or_default();
        let before = entry.heap_size();

        // Only this name is swept, not the shard. A sweep here would make an
        // insert cost the size of the shard, under its write lock, so filling a
        // shard would cost the square of its size. What reclaims the other dead
        // names is eviction, which the next slice adds; until then a dead entry
        // is absent to a lookup and costs memory.
        entry.expire(now);
        entry.insert(set, ttl, expires_at);
        let after = entry.heap_size();

        // Saturating, because the two sides are separate estimates: an entry
        // that shrank between the two calls would otherwise wrap this to an
        // enormous number and the bound would never fire again.
        self.entry_bytes = self
            .entry_bytes
            .saturating_add(after)
            .saturating_sub(before);
        if before == 0 {
            self.entry_bytes = self.entry_bytes.saturating_add(key_bytes);
        }
    }

    pub(crate) fn get(&self, key: &CacheKey, rtype: RecordType, now: Instant) -> Option<&Cached> {
        self.names.get(key)?.get(rtype, now)
    }

    pub(crate) fn len(&self) -> usize {
        self.names.len()
    }

    /// What this shard holds, entries and table together.
    ///
    /// The table is measured rather than tracked, because a rehash changes its
    /// capacity without any entry changing size. Tracking it incrementally
    /// would mean noticing every rehash, which a `HashMap` does not report.
    pub(crate) fn accounted_bytes(&self) -> usize {
        self.entry_bytes.saturating_add(self.table_bytes())
    }

    /// The map's own allocation: every bucket it has, filled or spare.
    fn table_bytes(&self) -> usize {
        self.names.capacity() * (size_of::<CacheKey>() + size_of::<NameEntry>())
    }
}
