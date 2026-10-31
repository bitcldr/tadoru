//! An upper bound on the heap that a value holds, for a budget that must not undercount, such as
//! the retained versions of a zone transfer (`docs/12-zone-replication/02-axfr.md`, "The retained
//! memory").
//!
//! `RData::heap_size` is the other reading: the octets that a payload points at, no more, for the
//! cache, which states its gap to resident memory apart. The bound here counts each block that a
//! value owns at its capacity, rounded the way an allocator rounds it.

use std::borrow::Cow;

/// The octets of the header that glibc keeps in front of a block on 64-bit Linux, and the step that
/// it rounds a chunk to.
const HEADER: usize = 8;
const STEP: usize = 16;
/// The smallest chunk that glibc hands out on 64-bit Linux.
const SMALLEST: usize = 32;
/// The chunk from which glibc maps a block of its own, in whole pages, by default.
const MAPPED: usize = 128 * 1024;
const PAGE: usize = 4096;

/// The octets that a heap block of `bytes` can take, as glibc on 64-bit Linux lays it out: a chunk
/// of `bytes` and a header of 8, rounded up to 16, and at least 32. A chunk of 128 KiB or more is
/// mapped on its own, and takes the chunk and a header of 8 more, rounded up to whole pages of 4
/// KiB. 0 for no block. Past the range of `usize`, `usize::MAX`.
pub fn heap_block(bytes: usize) -> usize {
    let round = |octets: usize, step: usize| {
        octets
            .checked_add(HEADER + step - 1)
            .map_or(usize::MAX, |end| end / step * step)
    };
    if bytes == 0 {
        return 0;
    }
    let chunk = round(bytes, STEP).max(SMALLEST);
    match chunk >= MAPPED {
        true => round(chunk, PAGE),
        false => chunk,
    }
}

/// The block of the octets of `bytes`, where it owns them. It takes the `Cow` itself, because
/// whether it owns its octets is the question.
#[allow(clippy::ptr_arg)]
pub(crate) fn bytes_bound(bytes: &Cow<'_, [u8]>) -> usize {
    match bytes {
        Cow::Owned(owned) => heap_block(owned.capacity()),
        Cow::Borrowed(_) => 0,
    }
}

/// The block of the text of `text`, where it owns it.
#[allow(clippy::ptr_arg)]
pub(crate) fn text_bound(text: &Cow<'_, str>) -> usize {
    match text {
        Cow::Owned(owned) => heap_block(owned.capacity()),
        Cow::Borrowed(_) => 0,
    }
}

/// The block of a vector of `capacity` items of `T`.
pub(crate) fn items_bound<T>(capacity: usize) -> usize {
    heap_block(capacity.saturating_mul(size_of::<T>()))
}

/// The sum of `parts`, which stops at `usize::MAX` rather than wrap.
pub(crate) fn sum(parts: impl IntoIterator<Item = usize>) -> usize {
    parts.into_iter().fold(0, usize::saturating_add)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bound of a block, written by hand from the rules of glibc on 64-bit Linux: a chunk of
    /// the octets and a header of 8, a step of 16 and a smallest chunk of 32, and a chunk of 128 KiB
    /// or more mapped with a header of 8 more in whole pages. 131,048 octets make the largest chunk
    /// below 128 KiB, and 131,049 to 131,064 make a chunk of exactly 128 KiB, which is mapped.
    /// 135,152 make a chunk of exactly 33 pages, and the header of the mapping takes a page more.
    #[test]
    fn a_block_takes_its_octets_a_header_and_its_rounding() {
        let cases = [
            (0, 0),
            (1, 32),
            (16, 32),
            (24, 32),
            (25, 48),
            (100, 112),
            (131_048, 131_056),
            (131_049, 135_168),
            (131_060, 135_168),
            (131_071, 135_168),
            (131_072, 135_168),
            (135_152, 139_264),
            (usize::MAX - 4, usize::MAX),
        ];
        for (bytes, block) in cases {
            assert_eq!(heap_block(bytes), block, "{bytes}");
        }
    }

    /// A sum stops at the top of `usize` rather than wrap, so a bound never comes out small.
    #[test]
    fn a_sum_of_bounds_stops_at_the_top() {
        assert_eq!(sum([usize::MAX, 1]), usize::MAX);
        assert_eq!(sum([2, 3]), 5);
        assert_eq!(items_bound::<u64>(usize::MAX), usize::MAX);
    }
}
