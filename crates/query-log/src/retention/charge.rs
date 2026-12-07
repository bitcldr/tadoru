//! The charge of one operation of growth: the blocks of data that it can take, and the blocks of
//! the map of extents of the file that it can add.
//!
//! The bound is proved for ext4 with no `bigalloc`, XFS with no extent size hint and no realtime
//! device, and tmpfs with `huge=never`, each with blocks of 1,024 bytes or more and no extent that
//! a file of the log shares with another file. It rests on these facts of those file systems:
//!
//! - An `fallocate` of a range allocates the blocks of that range at once, in blocks of the
//!   fundamental size of the file system, and nothing past it. A write into blocks that an
//!   `fallocate` gave takes no block of data.
//! - The map of the extents of a file is a tree of blocks. One block holds at most `E` entries:
//!   ext4 has a header of 12 bytes and entries of 12 bytes, and XFS a header of 72 bytes and
//!   entries of 16 bytes. The account takes the smaller `E` of the two.
//! - An insert into the tree adds a block only where it splits a full block, at most one at each
//!   level and one more for a new root. An insert at the right edge, as for an `fallocate` past the
//!   end of the file, then lands in a block with room for at least `r = (E - 1) / 2` more: ext4
//!   starts a new block with the entry alone, and XFS splits a full block in two halves.
//! - The depth of the tree is at most 5 on ext4. XFS keeps each block but the root at least half
//!   full, so the depth of its tree is at most one more than the levels of a tree of its extents
//!   whose blocks each hold `r`.
//! - A write that turns a range of unwritten extents into written data inserts at most two
//!   entries: the ends of the range split at most two extents.
//!
//! tmpfs counts pages and no map, so the charge is a bound there too.

/// The entries that one block of the map of extents holds, at the least of ext4 and XFS.
#[must_use]
pub const fn entries_of(block: u64) -> u64 {
    let ext4 = block.saturating_sub(12) / 12;
    let xfs = block.saturating_sub(72) / 16;
    if ext4 < xfs { ext4 } else { xfs }
}

/// The room that a block of the map has after a split, for inserts at the right edge.
const fn room_after_split(block: u64) -> u64 {
    let room = entries_of(block).saturating_sub(1) / 2;
    if room == 0 { 1 } else { room }
}

/// The depth of the map of a file of `extents` extents at most, for the charge: the levels of a
/// tree whose blocks hold `r` each, one more, and 5 at the least.
#[must_use]
pub const fn depth(block: u64, extents: u64) -> u64 {
    let room = room_after_split(block);
    let mut levels = 1;
    let mut holds = room;
    while holds < extents {
        holds = holds.saturating_mul(room);
        levels += 1;
    }
    let depth = levels + 1;
    if depth < 5 { 5 } else { depth }
}

/// The blocks that an `fallocate` of `k` blocks can add to a map of depth `depth`: at each level
/// one block for each `r` inserts and one more, and a new root.
#[must_use]
pub const fn map_blocks(block: u64, k: u64, depth: u64) -> u64 {
    let room = room_after_split(block);
    let mut inserts = k;
    let mut total = 0u64;
    let mut level = 0;
    while level <= depth {
        let added = inserts.div_ceil(room).saturating_add(1);
        total = total.saturating_add(added);
        inserts = added;
        level += 1;
    }
    total
}

/// The blocks that a write into allocated blocks can add to a map of depth `depth`: two inserts,
/// each with a split at each level and a new root.
#[must_use]
pub const fn split_blocks(depth: u64) -> u64 {
    2 * (depth + 1)
}

/// The blocks of data of the range from `from` to `to`, in blocks of `block` bytes: the end
/// rounded up, less the start rounded down.
#[must_use]
pub const fn data_blocks(block: u64, from: u64, to: u64) -> u64 {
    if to <= from {
        return 0;
    }
    to.div_ceil(block).saturating_sub(from / block)
}

/// The blocks that the `fallocate` of the range from `from` to `to` of a file can take, data and
/// map. The file ends at `to` at most after it.
#[must_use]
pub const fn allocation_blocks(block: u64, from: u64, to: u64) -> u64 {
    let k = data_blocks(block, from, to);
    if k == 0 {
        return 0;
    }
    let extents = to.div_ceil(block).saturating_add(2);
    k.saturating_add(map_blocks(block, k, depth(block, extents)))
}

/// The bytes of the charge of a write from `at` for `len` bytes to a file whose allocated blocks
/// end at `end`: the allocation of the range past `end`, where the write passes it, and the split
/// of the write.
#[must_use]
pub const fn write_bytes(block: u64, end: u64, at: u64, len: u64) -> u64 {
    let to = at.saturating_add(len);
    let extents = to.div_ceil(block).saturating_add(2);
    let split = split_blocks(depth(block, extents));
    let blocks = match to > end {
        true => allocation_blocks(block, end, to),
        false => 0,
    };
    blocks.saturating_add(split).saturating_mul(block)
}
