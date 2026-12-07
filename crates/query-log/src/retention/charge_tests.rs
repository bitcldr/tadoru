//! The tests of the charge: a worked bound at the smallest block of the proved configurations, and
//! a model of the map of extents that checks the bound against each split of ext4 and of XFS.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::charge::{
    allocation_blocks, data_blocks, depth, entries_of, map_blocks, split_blocks, write_bytes,
};

/// At blocks of 1,024 bytes, an ext4 block holds 84 entries and an XFS block 59. An `fallocate` of
/// 8 MiB that the file system gives as 8,192 extents of one block needs 98 leaves at the least on
/// ext4, and 139 on XFS, before any block of an index.
#[test]
fn the_charge_of_eight_mib_at_blocks_of_1024_bytes_holds_every_leaf_and_index() {
    assert_eq!(entries_of(1024), 59);
    assert_eq!(entries_of(4096), 251);
    let k = data_blocks(1024, 0, 8 << 20);
    assert_eq!(k, 8192);
    let charged = allocation_blocks(1024, 0, 8 << 20);
    let map = charged - k;
    // XFS: 8,192 entries at 59 a block, and an index of 3 blocks over the 139 leaves.
    let xfs_least = 8192u64.div_ceil(59) + 139u64.div_ceil(59) + 1;
    assert!(map >= xfs_least, "{map} map blocks against {xfs_least}");
    // The same 8,192 entries in blocks that a split left half full, as XFS can leave them.
    let half = 8192u64.div_ceil(29) + 283u64.div_ceil(29) + 10u64.div_ceil(29) + 1;
    assert!(map >= half, "{map} map blocks against {half} at half full");
    // The worked figure: 284, 11, then 2 at each of the 4 levels above, at depth 5.
    assert_eq!(depth(1024, 8194), 5);
    assert_eq!(map, 303);
    // The bound of the round that the review refused: 68 blocks.
    assert!(map > 8192u64.div_ceil(128) + 4);
}

#[test]
fn a_write_into_allocated_blocks_charges_two_splits_at_each_level() {
    assert_eq!(split_blocks(5), 12);
    // Within the allocated blocks: the split alone.
    assert_eq!(write_bytes(4096, 8 << 20, 0, 4096), 12 * 4096);
    // Past them: the allocation of the range past the end, and the split.
    let past = write_bytes(4096, 0, 0, 4096);
    assert_eq!(
        past,
        (allocation_blocks(4096, 0, 4096) + 12) * 4096,
        "{past}"
    );
    assert_eq!(data_blocks(4096, 4095, 4097), 2);
    assert_eq!(data_blocks(4096, 10, 10), 0);
    // One extent: two blocks at each of the six levels, more than the split of each level and a
    // new root.
    assert_eq!(map_blocks(4096, 1, 5), 12);
}

/// The policy of a split of a full block.
#[derive(Clone, Copy, Debug)]
enum Split {
    /// ext4: the entries after the insert move to a new block, and an insert at the end starts a
    /// new block with the entry alone.
    Edge,
    /// XFS: the block splits in two halves.
    Half,
}

/// A block of the map, with the entries below it.
#[derive(Debug)]
enum Node {
    Leaf(usize),
    Index(Vec<(usize, Node)>),
}

impl Node {
    fn size(&self) -> usize {
        match self {
            Self::Leaf(n) => *n,
            Self::Index(children) => children.iter().map(|(size, _)| size).sum(),
        }
    }

    fn blocks(&self) -> usize {
        match self {
            Self::Leaf(_) => 1,
            Self::Index(children) => 1 + children.iter().map(|(_, c)| c.blocks()).sum::<usize>(),
        }
    }

    fn depth(&self) -> usize {
        match self {
            Self::Leaf(_) => 1,
            Self::Index(children) => 1 + children.first().map_or(0, |(_, c)| c.depth()),
        }
    }
}

/// Where a split of `n` entries at the insert `at` cuts: the entries that stay.
fn cut(policy: Split, n: usize, at: usize) -> usize {
    match policy {
        Split::Half => n / 2,
        Split::Edge if at + 1 >= n => n - 1,
        Split::Edge => at + 1,
    }
}

/// Insert one entry at `at` into `node`, a block of `cap` entries. The block that a split gives.
fn insert(node: &mut Node, at: usize, cap: usize, policy: Split) -> Option<Node> {
    match node {
        Node::Leaf(n) => {
            *n += 1;
            if *n <= cap {
                return None;
            }
            let stays = cut(policy, *n, at);
            let moved = *n - stays;
            *n = stays;
            Some(Node::Leaf(moved))
        }
        Node::Index(children) => {
            let mut before = 0;
            let mut slot = children.len() - 1;
            for (i, (size, _)) in children.iter().enumerate() {
                if at <= before + size {
                    slot = i;
                    break;
                }
                before += size;
            }
            let (size, child) = &mut children[slot];
            let split = insert(child, at - before, cap, policy);
            *size = child.size();
            if let Some(split) = split {
                children.insert(slot + 1, (split.size(), split));
            }
            if children.len() <= cap {
                return None;
            }
            let stays = cut(policy, children.len(), slot + 1);
            let moved = children.split_off(stays);
            Some(Node::Index(moved))
        }
    }
}

/// The map of one file: a root in the inode, of `root` entries, and the blocks below it.
struct Map {
    root: Node,
    cap: usize,
    root_cap: usize,
    policy: Split,
}

impl Map {
    fn new(block: u64, policy: Split) -> Self {
        Self {
            root: Node::Leaf(0),
            cap: usize::try_from(entries_of(block)).unwrap(),
            root_cap: 4,
            policy,
        }
    }

    /// The blocks of the map: each node but the root, which the inode holds.
    fn blocks(&self) -> usize {
        self.root.blocks() - 1
    }

    fn insert(&mut self, at: usize) {
        // The root grows in depth first where it is full: its entries move to a new block.
        let full = match &self.root {
            Node::Leaf(n) => *n >= self.root_cap,
            Node::Index(children) => children.len() >= self.root_cap,
        };
        if full {
            let old = std::mem::replace(&mut self.root, Node::Index(Vec::new()));
            let size = old.size();
            self.root = Node::Index(vec![(size, old)]);
        }
        let (cap, policy) = (self.cap, self.policy);
        let split = match &mut self.root {
            Node::Leaf(n) => {
                *n += 1;
                None
            }
            Node::Index(children) => {
                let mut before = 0;
                let mut slot = children.len() - 1;
                for (i, (size, _)) in children.iter().enumerate() {
                    if at <= before + size {
                        slot = i;
                        break;
                    }
                    before += size;
                }
                let (size, child) = &mut children[slot];
                let split = insert(child, at - before, cap, policy);
                *size = child.size();
                split.map(|split| (slot, split))
            }
        };
        if let (Some((slot, split)), Node::Index(children)) = (split, &mut self.root) {
            children.insert(slot + 1, (split.size(), split));
        }
    }
}

/// A small generator of numbers, so the test runs the same each time.
struct Steps(u64);

impl Steps {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// An `fallocate` of `k` blocks of one extent each, at the end of a map of `n` extents, adds no more
/// blocks than its charge, by each split, at blocks of 1,024 and 4,096 bytes.
#[test]
fn the_map_charge_bounds_every_allocation_of_the_model() {
    let mut steps = Steps(0x9e37_79b9_7f4a_7c15);
    for block in [1024u64, 4096] {
        for policy in [Split::Edge, Split::Half] {
            let mut map = Map::new(block, policy);
            let mut extents = 0usize;
            for _ in 0..12 {
                let k = usize::try_from(steps.next() % 8192 + 1).unwrap();
                let before = map.blocks();
                for _ in 0..k {
                    map.insert(extents);
                    extents += 1;
                }
                let added = u64::try_from(map.blocks() - before).unwrap();
                let total = u64::try_from(extents).unwrap() + 2;
                let charge = map_blocks(block, u64::try_from(k).unwrap(), depth(block, total));
                assert!(
                    added <= charge,
                    "{policy:?} at {block}: {added} blocks for {k} extents against {charge}"
                );
                assert!(u64::try_from(map.root.depth()).unwrap() <= depth(block, total));
            }
        }
    }
}

/// A write into allocated blocks splits at most two extents, and adds no more blocks than its
/// charge, by each split, at blocks of 1,024 and 4,096 bytes.
#[test]
fn the_split_charge_bounds_every_write_of_the_model() {
    let mut steps = Steps(0x2545_f491_4f6c_dd1d);
    for block in [1024u64, 4096] {
        for policy in [Split::Edge, Split::Half] {
            let mut map = Map::new(block, policy);
            let mut extents = 0usize;
            for _ in 0..4096 {
                map.insert(extents);
                extents += 1;
            }
            for _ in 0..3000 {
                let before = map.blocks();
                for _ in 0..2 {
                    let at =
                        usize::try_from(steps.next() % u64::try_from(extents).unwrap()).unwrap();
                    map.insert(at);
                    extents += 1;
                }
                let added = u64::try_from(map.blocks() - before).unwrap();
                let total = u64::try_from(extents).unwrap() + 2;
                let charge = split_blocks(depth(block, total));
                assert!(
                    added <= charge,
                    "{policy:?} at {block}: {added} against {charge}"
                );
            }
        }
    }
}
