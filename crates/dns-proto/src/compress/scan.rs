//! The scan that the table of offsets was first built as: a vector of the
//! offsets of every suffix written, scanned in order for each suffix of a name.
//!
//! It stays to hold the table to it. The table must write the same bytes as
//! this scan for every sequence of names, and the tests check that.

use super::{Comparisons, MAX_CHAIN, MAX_ENTRIES, NameOffsets, matches_at, wire};
use crate::Name;

/// One suffix already written, and what it costs to point at it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Entry {
    /// Where the suffix starts, counted from the start of the message.
    pub(super) offset: u16,
    /// How many pointers a reader follows to read it.
    pub(super) chain: u8,
}

/// Where the scan and the buffer stood between two names.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ScanCheckpoint {
    out_len: usize,
    entries: usize,
}

/// The offsets of every suffix written, in the order they were written.
#[derive(Debug)]
pub(crate) struct ScanOffsets {
    pub(super) entries: Vec<Entry>,
    pub(super) origin: usize,
    /// What the scan compared.
    pub(super) comparisons: Comparisons,
}

impl ScanOffsets {
    /// A scan for a message that starts at `origin` in the output buffer.
    pub(crate) fn new(origin: usize) -> Self {
        Self {
            entries: Vec::new(),
            origin,
            comparisons: Comparisons::default(),
        }
    }

    /// Append `name`, as a pointer to the first copy of its longest suffix that
    /// the scan finds.
    pub(crate) fn write_compressed(&mut self, out: &mut Vec<u8>, name: &Name<'_>) {
        let wire = name.wire();
        let added = self.entries.len();
        let mut pos = 0;
        while pos < wire.len() {
            let suffix = &wire[pos..];
            if suffix == [0] {
                out.push(0);
                break;
            }
            if let Some((at, chain)) = self.find(out, suffix) {
                out.extend_from_slice(&NameOffsets::pointer(at));
                self.set_chain_from(added, chain + 1);
                return;
            }
            self.record(out.len());
            let end = pos + 1 + usize::from(wire[pos]);
            out.extend_from_slice(&wire[pos..end]);
            pos = end;
        }
        self.set_chain_from(added, 0);
    }

    /// Append `name` in full, and record where its labels landed.
    pub(crate) fn write_uncompressed(&mut self, out: &mut Vec<u8>, name: &Name<'_>) {
        let wire = name.wire();
        let added = self.entries.len();
        let mut pos = 0;
        while pos + 1 < wire.len() {
            self.record(out.len() + pos);
            pos += 1 + usize::from(wire[pos]);
        }
        self.set_chain_from(added, 0);
        out.extend_from_slice(wire);
    }

    /// How many suffixes the scan holds.
    pub(crate) fn suffix_count(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn checkpoint(&self, out: &[u8]) -> ScanCheckpoint {
        ScanCheckpoint {
            out_len: out.len(),
            entries: self.entries.len(),
        }
    }

    pub(crate) fn rewind(&mut self, out: &mut Vec<u8>, checkpoint: ScanCheckpoint) {
        out.truncate(checkpoint.out_len);
        self.entries.truncate(checkpoint.entries);
    }

    /// The offset and the chain depth of the first entry below the chain limit
    /// that holds `suffix`.
    pub(super) fn find(&self, out: &[u8], suffix: &[u8]) -> Option<(u16, u8)> {
        let message = out.get(self.origin..)?;
        self.entries
            .iter()
            .find(|entry| {
                entry.chain < MAX_CHAIN
                    && matches_at(
                        message,
                        usize::from(entry.offset),
                        suffix,
                        &self.comparisons,
                    )
            })
            .map(|entry| (entry.offset, entry.chain))
    }

    /// Remember that a suffix starts at `out_len`, unless the scan is full or
    /// no pointer can reach the offset.
    pub(super) fn record(&mut self, out_len: usize) {
        let offset = out_len - self.origin;
        if self.entries.len() < MAX_ENTRIES && offset <= wire::MAX_OFFSET {
            self.entries.push(Entry {
                offset: offset as u16,
                chain: 0,
            });
        }
    }

    fn set_chain_from(&mut self, first: usize, chain: u8) {
        let first = first.min(self.entries.len());
        for entry in &mut self.entries[first..] {
            entry.chain = chain;
        }
    }
}

/// The table against the scan: the same bytes for every sequence of names.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::compress::Checkpoint;

    /// xorshift64, from fixed seeds, so that a failure repeats.
    struct Random(u64);

    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }
    }

    /// Labels that repeat, differ in case, share leading octets, and fill 63.
    fn palette() -> Vec<Vec<u8>> {
        let long = |last: u8| [vec![b'x'; 62], vec![last]].concat();
        let mut labels: Vec<Vec<u8>> = [&b"a"[..], b"b", b"A", b"ab", b"c"]
            .iter()
            .map(|label| label.to_vec())
            .collect();
        labels.extend([long(b'y'), long(b'z'), vec![b'x'; 63]]);
        labels
    }

    /// A name from labels, in wire form, in front of `suffix`, which ends in the root.
    fn wire_of(labels: &[Vec<u8>], suffix: &[u8]) -> Vec<u8> {
        let mut wire = Vec::new();
        for label in labels {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label);
        }
        wire.extend_from_slice(suffix);
        wire
    }

    fn name_of(wire: &[u8]) -> Name<'static> {
        Name::parse(wire, 0).unwrap().0.into_owned()
    }

    /// The table and the scan, each with a buffer of its own, driven through the same steps.
    struct Pair {
        table: NameOffsets,
        table_out: Vec<u8>,
        scan: ScanOffsets,
        scan_out: Vec<u8>,
        origin: usize,
        checkpoints: Vec<(Checkpoint, ScanCheckpoint)>,
        /// Every name written, and where it starts in the buffer.
        written: Vec<(usize, Name<'static>)>,
    }

    impl Pair {
        fn new(origin: usize) -> Self {
            Self {
                table: NameOffsets::new(origin),
                table_out: vec![0xAB; origin],
                scan: ScanOffsets::new(origin),
                scan_out: vec![0xAB; origin],
                origin,
                checkpoints: Vec::new(),
                written: Vec::new(),
            }
        }

        fn compressed(&mut self, name: &Name<'_>) {
            self.written
                .push((self.table_out.len(), name.clone().into_owned()));
            self.table.write_compressed(&mut self.table_out, name);
            self.scan.write_compressed(&mut self.scan_out, name);
            self.same(name);
        }

        fn uncompressed(&mut self, name: &Name<'_>) {
            self.written
                .push((self.table_out.len(), name.clone().into_owned()));
            self.table.write_uncompressed(&mut self.table_out, name);
            self.scan.write_uncompressed(&mut self.scan_out, name);
            self.same(name);
        }

        /// Octets that are not a name, such as the type, class and lifetime of a record.
        fn filler(&mut self, len: usize) {
            self.table_out.resize(self.table_out.len() + len, 0xEE);
            self.scan_out.resize(self.scan_out.len() + len, 0xEE);
        }

        fn checkpoint(&mut self) {
            self.checkpoints.push((
                self.table.checkpoint(&self.table_out),
                self.scan.checkpoint(&self.scan_out),
            ));
        }

        fn rewind(&mut self) {
            let Some((table, scan)) = self.checkpoints.pop() else {
                return;
            };
            self.table.rewind(&mut self.table_out, table);
            self.scan.rewind(&mut self.scan_out, scan);
            let end = self.table_out.len();
            self.written.retain(|(at, _)| *at < end);
            self.checkpoints.retain(|(table, _)| table.out_len <= end);
            assert_eq!(self.table_out, self.scan_out, "after a rewind");
            assert_eq!(
                self.table.suffix_count(),
                self.scan.suffix_count(),
                "after a rewind"
            );
        }

        fn same(&self, name: &Name<'_>) {
            assert!(
                self.table_out == self.scan_out,
                "the table and the scan wrote {name} differently, at {} octets",
                self.scan_out.len()
            );
            assert_eq!(
                self.table.suffix_count(),
                self.scan.suffix_count(),
                "after {name}"
            );
        }

        /// Every name written reads back as itself, case included.
        fn reads_back(&self) {
            let message = &self.table_out[self.origin..];
            for (at, name) in &self.written {
                let (read, _) = Name::parse(message, at - self.origin).unwrap();
                assert!(read.eq_exact(name), "{read} read back for {name}");
            }
        }
    }

    /// Random sequences: names built from a palette in front of suffixes of earlier names, written
    /// with and without pointers, octets between them that push offsets past 16383, and
    /// checkpoints and rewinds. The chain limit, the full table and the offset limit all come up.
    #[test]
    fn the_table_writes_what_the_scan_writes() {
        let labels = palette();
        let (mut long_runs, mut full_runs) = (0, 0);
        for seed in 1..=400u64 {
            let mut random = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let mut pair = Pair::new(random.below(3));
            let mut pool: Vec<Vec<u8>> = vec![vec![0]];
            for _ in 0..120 {
                if pair.table_out.len() > 24_000 {
                    break;
                }
                match random.below(20) {
                    0 => pair.filler(random.below(9_000)),
                    1 | 2 => pair.filler(random.below(16)),
                    3 => pair.checkpoint(),
                    4 => pair.rewind(),
                    pick => {
                        // A suffix of an earlier name, at a label boundary, and labels in front.
                        let base = &pool[random.below(pool.len())];
                        let mut starts = vec![];
                        let mut pos = 0;
                        while base[pos] != 0 {
                            starts.push(pos);
                            pos += 1 + usize::from(base[pos]);
                        }
                        starts.push(pos);
                        let suffix = base[starts[random.below(starts.len())]..].to_vec();
                        let count = match random.below(10) {
                            0 => 1 + random.below(126),
                            1 | 2 => 1 + random.below(12),
                            _ => random.below(3),
                        };
                        // A name of many labels takes short ones, or it would stop at four.
                        let choices = if count > 12 { 5 } else { labels.len() };
                        let mut front = vec![];
                        let mut len = suffix.len();
                        for _ in 0..count {
                            let label = &labels[random.below(choices)];
                            if len + 1 + label.len() > Name::MAX_WIRE {
                                break;
                            }
                            len += 1 + label.len();
                            front.push(label.clone());
                        }
                        let wire = wire_of(&front, &suffix);
                        if wire.len() == 1 {
                            continue;
                        }
                        long_runs += usize::from(front.len() > 60);
                        let name = name_of(&wire);
                        if pick == 5 {
                            pair.uncompressed(&name);
                        } else {
                            pair.compressed(&name);
                        }
                        pool.push(wire);
                    }
                }
            }
            pair.reads_back();
            full_runs += usize::from(pair.scan.suffix_count() == MAX_ENTRIES);
        }
        assert!(long_runs > 20, "only {long_runs} names of many labels");
        assert!(full_runs > 20, "only {full_runs} runs filled the table");
    }

    /// `a.`, then `a.a.` up to 66 labels, which reaches the chain limit many times over, then the
    /// same names again, a copy of `a^9` in full, and names in front of it.
    #[test]
    fn the_table_follows_the_scan_through_the_chain_limit() {
        let mut pair = Pair::new(2);
        let a = |count: usize| name_of(&wire_of(&vec![b"a".to_vec(); count], &[0]));
        for count in (1..=66).chain(1..=66) {
            pair.compressed(&a(count));
        }
        pair.uncompressed(&a(9));
        for front in [&b"x"[..], b"y", b"a"] {
            pair.compressed(&name_of(&wire_of(&[front.to_vec()], a(9).wire())));
        }
        pair.reads_back();
    }

    /// `a^9` sits at the chain limit until a copy in full gives it a target. A rewind takes that
    /// copy back and `b.` takes its bytes, so `x.a^9` must point at `a^8` again, as the scan does.
    #[test]
    fn the_table_follows_the_scan_through_a_rewound_target() {
        let mut pair = Pair::new(0);
        let a = |count: usize| name_of(&wire_of(&vec![b"a".to_vec(); count], &[0]));
        for count in 1..=9 {
            pair.compressed(&a(count));
        }
        pair.checkpoint();
        pair.uncompressed(&a(9));
        pair.rewind();
        pair.compressed(&Name::from_text("b.").unwrap());
        pair.compressed(&name_of(&wire_of(&[b"x".to_vec()], a(9).wire())));
        assert_eq!(pair.table_out[38..], *b"\x01x\x01a\xC0\x1B");
        pair.reads_back();
    }

    /// The table fills inside a name of five labels, then offset 16383 passes inside another.
    /// Between them a rewind takes back a name and the next one writes over its bytes.
    #[test]
    fn the_table_follows_the_scan_across_both_limits() {
        let mut pair = Pair::new(0);
        for n in 0..MAX_ENTRIES - 2 {
            pair.compressed(&Name::from_text(&format!("x{n:03}.")).unwrap());
        }
        let five = Name::from_text("p.q.r.s.t.").unwrap();
        pair.checkpoint();
        pair.compressed(&Name::from_text("m.n.").unwrap());
        pair.rewind();
        for text in ["p.q.r.s.t.", "o.p.q.r.s.t.", "q.r.s.t.", "s.t."] {
            pair.compressed(&Name::from_text(text).unwrap());
        }
        pair.compressed(&five);
        assert_eq!(pair.scan.suffix_count(), MAX_ENTRIES);

        let mut pair = Pair::new(1);
        pair.filler(0x3FFF - 4);
        for text in [
            "p.q.r.s.t.",
            "p.q.r.s.t.",
            "q.r.s.t.",
            "r.s.t.",
            "o.p.q.r.s.t.",
        ] {
            pair.compressed(&Name::from_text(text).unwrap());
        }
        pair.reads_back();
    }
}
