//! The second level of the index: the index of the frames of a sealed segment and the dictionary
//! of its names, read from its trailer on demand and kept in a cache of a bounded size, the least
//! used out first.
//!
//! Each index is an `Arc`. Its bytes count against the bound from its load until its last holder
//! lets it go, the cache or a read, so an index that left the cache while a read holds it still
//! counts. A read holds one at a time. The bytes are those of its allocations, the entries and the
//! dictionary: a load gives back their spare room before the charge.
//!
//! A load runs outside the lock of the cache. A delete of its segment during the load cancels the
//! load in the cache: the read that loaded it still gets the index, and the cache keeps none.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::Dictionary;
use crate::frame::IndexEntry;

/// What a load of an index gives: the entries of its frames, and the dictionary of its names
/// where its trailer holds one.
#[derive(Debug, Default)]
pub struct Loaded {
    pub entries: Vec<IndexEntry>,
    pub names: Option<Dictionary>,
    /// The device and the inode of the file that the load read, where they are known: a frame
    /// of the index that does not read is damage only in that file.
    pub file: Option<(u64, u64)>,
}

impl From<Vec<IndexEntry>> for Loaded {
    fn from(entries: Vec<IndexEntry>) -> Self {
        Self {
            entries,
            names: None,
            file: None,
        }
    }
}

/// The index of a sealed segment, as a read holds it.
#[derive(Debug)]
pub struct SegmentIndex {
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    number: u64,
    entries: Vec<IndexEntry>,
    names: Option<Dictionary>,
    file: Option<(u64, u64)>,
    bytes: usize,
    charged: Arc<AtomicUsize>,
}

impl SegmentIndex {
    /// The device and the inode of the file that it was read from, where they are known.
    #[must_use]
    pub const fn file(&self) -> Option<(u64, u64)> {
        self.file
    }

    /// The number of its segment.
    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub const fn number(&self) -> u64 {
        self.number
    }

    /// The entries of its frames, in their order.
    #[must_use]
    pub fn entries(&self) -> &[IndexEntry] {
        &self.entries
    }

    /// The sorted dictionary of the names of its segment, where its trailer gave one. An index
    /// from a walk of the frames has none.
    #[must_use]
    pub const fn names(&self) -> Option<&Dictionary> {
        self.names.as_ref()
    }

    /// The bytes that it counts against the bound.
    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    /// The entries that its allocation has room for.
    #[cfg(test)]
    pub(crate) fn room(&self) -> usize {
        self.entries.capacity()
    }
}

impl Drop for SegmentIndex {
    fn drop(&mut self) {
        self.charged.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// The cache has no room for one more index: the read that asked is busy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the cache of the index of the segments is full")]
pub struct CacheFull;

#[derive(Debug, Default)]
struct Kept {
    indexes: HashMap<u64, (u64, Arc<SegmentIndex>)>,
    tick: u64,
    /// The loads under way of each segment, and whether a delete of the segment came since.
    loading: HashMap<u64, Loading>,
}

#[derive(Debug, Default)]
struct Loading {
    loads: usize,
    forgotten: bool,
}

/// A load under way, which ends at its drop where the load panicked.
struct Pending<'c> {
    kept: &'c Mutex<Kept>,
    number: u64,
    done: bool,
}

impl Pending<'_> {
    /// End the load: whether a delete of its segment came while it ran.
    fn end(mut self, kept: &mut Kept) -> bool {
        self.done = true;
        ended(kept, self.number)
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.done {
            let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
            ended(&mut kept, self.number);
        }
    }
}

/// Count one load of `number` as ended: whether a delete of its segment came while it ran.
fn ended(kept: &mut Kept, number: u64) -> bool {
    let Some(loading) = kept.loading.get_mut(&number) else {
        return false;
    };
    loading.loads = loading.loads.saturating_sub(1);
    let forgotten = loading.forgotten;
    if loading.loads == 0 {
        kept.loading.remove(&number);
    }
    forgotten
}

/// The cache of the indexes of sealed segments.
#[derive(Debug)]
pub struct Cache {
    kept: Mutex<Kept>,
    charged: Arc<AtomicUsize>,
    bound: usize,
}

impl Cache {
    /// A cache of `bound` bytes.
    #[must_use]
    pub fn new(bound: usize) -> Self {
        Self {
            kept: Mutex::new(Kept::default()),
            charged: Arc::new(AtomicUsize::new(0)),
            bound,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The bytes that the indexes hold, those that only a read still holds included.
    #[must_use]
    pub fn charged(&self) -> usize {
        self.charged.load(Ordering::Acquire)
    }

    /// The indexes in the cache.
    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn len(&self) -> usize {
        self.lock().indexes.len()
    }

    #[must_use]
    #[cfg_attr(
        not(feature = "bench-internals"),
        allow(dead_code, reason = "the benches read it")
    )]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The bytes of the indexes that the cache holds itself.
    #[cfg(test)]
    pub(crate) fn kept_bytes(&self) -> usize {
        self.lock()
            .indexes
            .values()
            .map(|(_, index)| index.bytes)
            .sum()
    }

    /// The segments with a load under way.
    #[cfg(test)]
    pub(crate) fn loading(&self) -> usize {
        self.lock().loading.len()
    }

    /// The index of the segment `number`, from the cache, or from `load` where the cache does not
    /// hold it. `load` runs outside the lock of the cache. Room for its index is made by putting
    /// out the least used indexes first.
    ///
    /// # Errors
    ///
    /// The error of `load`, or [`CacheFull`] where the indexes that reads hold leave no room.
    pub fn get<E: From<CacheFull>>(
        &self,
        number: u64,
        load: impl FnOnce() -> Result<Loaded, E>,
    ) -> Result<Arc<SegmentIndex>, E> {
        if let Some(index) = self.hit(number) {
            return Ok(index);
        }
        let pending = Pending {
            kept: &self.kept,
            number,
            done: false,
        };
        let loaded = load();
        let mut kept = self.lock();
        let forgotten = pending.end(&mut kept);
        let Loaded {
            mut entries,
            mut names,
            file,
        } = loaded?;
        entries.shrink_to_fit();
        if let Some(names) = &mut names {
            names.shrink_to_fit();
        }
        let bytes = entries.capacity() * std::mem::size_of::<IndexEntry>()
            + names.as_ref().map_or(0, Dictionary::bytes)
            + std::mem::size_of::<SegmentIndex>();
        kept.tick += 1;
        let tick = kept.tick;
        if let Some((used, index)) = kept.indexes.get_mut(&number) {
            *used = tick;
            return Ok(Arc::clone(index));
        }
        while self.charged().saturating_add(bytes) > self.bound {
            let Some(least) = kept
                .indexes
                .iter()
                .min_by_key(|(_, (used, _))| *used)
                .map(|(number, _)| *number)
            else {
                return Err(CacheFull.into());
            };
            kept.indexes.remove(&least);
        }
        self.charged.fetch_add(bytes, Ordering::AcqRel);
        let index = Arc::new(SegmentIndex {
            number,
            entries,
            names,
            file,
            bytes,
            charged: Arc::clone(&self.charged),
        });
        if !forgotten {
            kept.indexes.insert(number, (tick, Arc::clone(&index)));
        }
        Ok(index)
    }

    /// The index of `number` from the cache, or else a load of it under way.
    fn hit(&self, number: u64) -> Option<Arc<SegmentIndex>> {
        let mut kept = self.lock();
        kept.tick += 1;
        let tick = kept.tick;
        if let Some((used, index)) = kept.indexes.get_mut(&number) {
            *used = tick;
            return Some(Arc::clone(index));
        }
        kept.loading.entry(number).or_default().loads += 1;
        None
    }

    /// The segment `number` was deleted: its index leaves the cache, and a load of it under way
    /// puts none in. A read that holds it keeps it, and its bytes count until that read lets it
    /// go.
    pub fn forget(&self, number: u64) {
        let mut kept = self.lock();
        if let Some(loading) = kept.loading.get_mut(&number) {
            loading.forgotten = true;
        }
        let gone = kept.indexes.remove(&number);
        drop(kept);
        drop(gone);
    }
}
