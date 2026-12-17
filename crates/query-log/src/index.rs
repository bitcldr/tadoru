//! The index of the segment log, in two levels.
//!
//! The first level is always in memory: one small entry for each segment, with its place, its
//! ranges of ids, of `at` and of time taken, the union of the client blooms of its frames and the
//! count of its rows ([`Catalog`]). No snapshot holds it. A read copies the entries of the
//! segments of its range at its start, and frees them at its end, so the prune frees the entry of a
//! deleted segment at once, and a read that stalls holds only its own copy.
//!
//! The second level is read on demand: the index of the frames of a sealed segment and the
//! dictionary of its names, from its trailer, kept in a cache of [`INDEX_CACHE`] bytes, the least
//! used out first ([`Cache`]). Each index counts against the bound until the last read that holds
//! it lets it go, also after it left the cache. A read that needs one past the bound is refused as busy. The index of the open
//! segment and the dictionary of its names are not here: the writer publishes them with its
//! snapshot ([`OpenNames`]).

mod cache;
mod catalog;
mod names;

#[cfg(test)]
mod tests;

pub use cache::{Cache, CacheFull, Loaded, SegmentIndex};
pub(crate) use catalog::Uncounted;
pub use catalog::{Carried, Catalog, Copied, SegmentEntry};
pub(crate) use names::fresh_of;
pub use names::{Dictionary, OpenNames};

use crate::frame;

/// The most bytes that the indexes of sealed segments hold in memory, those that reads still
/// hold after they left the cache included.
pub const INDEX_CACHE: usize = 32 << 20;

/// The most bytes that one index of the cache holds: the most entries that a read takes from a
/// trailer or a walk of the frames, and the most names of a trailer with the end of each. The
/// writer keeps its own index within 2 MiB, so an index that it sealed holds less.
pub const INDEX_HELD: usize = frame::MAX_ENTRIES * std::mem::size_of::<frame::IndexEntry>()
    + frame::MAX_NAME_BYTES
    + frame::MAX_NAMES * std::mem::size_of::<u32>()
    + std::mem::size_of::<SegmentIndex>();

/// The most bytes of an entry of the first level.
pub const ENTRY_BYTES: usize = 200;

const _: () = assert!(std::mem::size_of::<SegmentEntry>() <= ENTRY_BYTES);
