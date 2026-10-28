//! The table of names already written to a message.
//!
//! A name the message already carries can be written a second time as a
//! two-byte pointer to the first copy (RFC 1035 section 4.1.4). The saving is
//! large, because a response repeats the question's name in every record that
//! answers it.
//!
//! Only [`crate::Message`] can own this table, because only the message writer
//! knows where the message begins and what has gone into it. Every other writer
//! takes the table as an argument.

use crate::Name;

#[cfg(test)]
mod scan;

/// Wire layout of a compression pointer.
mod wire {
    /// The two bits that mark a pointer.
    pub const POINTER_TAG: u16 = 0xC000;
    /// The two high bits of a length byte, which select what it means.
    pub const KIND_MASK: u8 = 0b1100_0000;
    /// Those bits set: the byte starts a pointer.
    pub const POINTER: u8 = 0b1100_0000;
    /// Those bits clear: the byte is a plain label length.
    pub const PLAIN: u8 = 0b0000_0000;
    /// Offset bits of the first pointer byte.
    pub const OFFSET_MASK: u8 = 0b0011_1111;
    /// The highest offset a pointer can name. Two of its sixteen bits go to the
    /// tag, so fourteen remain.
    pub const MAX_OFFSET: usize = 0x3FFF;
}

/// How many pointers a name we write is allowed to chain through.
///
/// Compression can build a chain: a name ends in a pointer to a name that
/// itself ends in a pointer. Every reader walks that chain and every reader
/// puts a limit on it, ours included ([`crate::Name::parse`] allows 64 jumps).
/// A writer that ignores the depth can therefore produce a message its own
/// parser rejects.
///
/// Real names do not need a deep chain. Eight is far inside every limit we know
/// of, and a name that would need more is written in full instead, which is
/// larger and always correct.
const MAX_CHAIN: u8 = 8;

/// How many suffixes the table holds.
///
/// A lookup is a linear scan, so an unbounded table makes a large message cost
/// quadratic time to write. The count is of suffixes, not of names: a name of
/// `n` labels contributes up to `n` entries, so a few names with very many
/// labels can fill the table on their own. Past the limit a name is written in
/// full, which is larger and always correct.
const MAX_ENTRIES: usize = 256;

/// Where the table and the buffer stood between two names
/// ([`NameOffsets::checkpoint`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Checkpoint {
    /// The length of the output buffer.
    out_len: usize,
    /// How many entries the table held.
    entries: usize,
}

/// One name already written, and what it costs to point at it.
#[derive(Debug, Clone, Copy)]
struct Entry {
    /// Where the name starts, counted from the start of the message.
    offset: u16,
    /// How many pointers a reader follows to resolve the name written here.
    /// Zero means the name is written in full.
    chain: u8,
}

/// Where the names already written to the message start.
///
/// The table holds offsets, not name bytes, so it allocates nothing per name. A
/// lookup compares the candidate against the bytes already in the output
/// buffer.
///
/// Offsets are stored relative to the start of the message, which is what a
/// pointer names. The buffer can begin earlier, because TCP puts a two-byte
/// length in front of the message.
#[derive(Debug)]
pub struct NameOffsets {
    /// Names and their suffixes, in the order they were written, so the offsets
    /// only rise. That is what lets [`NameOffsets::rewind`] drop a range by
    /// truncation instead of a search.
    entries: Vec<Entry>,
    /// Where the message starts inside the output buffer.
    origin: usize,
    /// When false the table records nothing and matches nothing, so every name
    /// is written in full.
    enabled: bool,
}

impl NameOffsets {
    /// A table for a message that starts at `origin` in the output buffer.
    pub(crate) fn new(origin: usize) -> Self {
        Self {
            entries: Vec::new(),
            origin,
            enabled: true,
        }
    }

    /// A table that never compresses.
    ///
    /// A writer with no message around it uses this, such as one that writes a
    /// single record for a test. It keeps one code path for both cases instead
    /// of a second set of writers.
    pub(crate) fn disabled() -> Self {
        Self {
            entries: Vec::new(),
            origin: 0,
            enabled: false,
        }
    }

    /// Append `name`, as a pointer to an earlier copy where there is one.
    ///
    /// The name is walked one label at a time. At each label the rest of the
    /// name is a name in its own right, so the table is asked for it. The first
    /// suffix the message already holds becomes a pointer and ends the name;
    /// every label before it is written out and recorded.
    ///
    /// The root is never a pointer. It is one byte, and a pointer is two.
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
                out.extend_from_slice(&Self::pointer(at));
                // Every label of this name that we wrote out ends in this
                // pointer, so reading any of them costs one jump more than
                // reading the name it points at.
                self.set_chain_from(added, chain + 1);
                return;
            }

            self.record(out.len());
            let end = pos + 1 + usize::from(wire[pos]);
            out.extend_from_slice(&wire[pos..end]);
            pos = end;
        }
        // The name ended at the root, so no reader has to jump to read it.
        self.set_chain_from(added, 0);
    }

    /// Append `name` in full, and record where its labels landed.
    ///
    /// A payload that a receiver cannot be assumed to understand must not hold a
    /// pointer (RFC 3597 section 4). The name in it is still a name in the
    /// message, so a later name that a pointer is allowed in can aim at it.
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

    /// How many suffixes the table holds. Only tests ask.
    #[cfg(test)]
    pub(crate) fn suffix_count(&self) -> usize {
        self.entries.len()
    }

    /// The state of the table and the end of `out`, taken between two names, so
    /// that [`NameOffsets::rewind`] can return to it.
    pub(crate) fn checkpoint(&self, out: &[u8]) -> Checkpoint {
        Checkpoint {
            out_len: out.len(),
            entries: self.entries.len(),
        }
    }

    /// Remove from `out` every byte written since `checkpoint`, and forget every
    /// name in those bytes.
    ///
    /// A pointer into removed bytes aims at whatever takes their place. A
    /// checkpoint is only taken between names, so the cut never falls inside
    /// one.
    pub(crate) fn rewind(&mut self, out: &mut Vec<u8>, checkpoint: Checkpoint) {
        out.truncate(checkpoint.out_len);
        self.entries.truncate(checkpoint.entries);
    }

    /// The offset of an earlier copy of `suffix`, and the chain depth of that
    /// copy, if the message holds one worth pointing at.
    ///
    /// A copy already at the chain limit is not offered, because a pointer to it
    /// would make a chain one deeper than a reader is required to follow.
    ///
    /// `out` is the whole output buffer, including anything written before the
    /// message.
    fn find(&self, out: &[u8], suffix: &[u8]) -> Option<(u16, u8)> {
        if !self.enabled {
            return None;
        }
        let message = out.get(self.origin..)?;
        self.entries
            .iter()
            .find(|entry| {
                entry.chain < MAX_CHAIN && matches_at(message, usize::from(entry.offset), suffix)
            })
            .map(|entry| (entry.offset, entry.chain))
    }

    /// Remember that a name starts at `out_len`, the current end of the buffer.
    ///
    /// The chain depth starts at zero and the writer sets the true value with
    /// [`NameOffsets::set_chain_from`] once it knows how the name ended.
    fn record(&mut self, out_len: usize) {
        if !self.enabled || self.entries.len() >= MAX_ENTRIES {
            return;
        }
        let offset = out_len - self.origin;
        // An offset a pointer cannot name is not recorded, so a later lookup
        // cannot find something it has no way to reach.
        if offset <= wire::MAX_OFFSET {
            self.entries.push(Entry {
                offset: offset as u16,
                chain: 0,
            });
        }
    }

    /// Set the chain depth of every entry added since the table held `first`
    /// entries.
    ///
    /// Every suffix of one name that was written out in full ends in the same
    /// pointer, or in no pointer, so they all share one depth.
    fn set_chain_from(&mut self, first: usize, chain: u8) {
        let first = first.min(self.entries.len());
        for entry in &mut self.entries[first..] {
            entry.chain = chain;
        }
    }

    /// The two bytes that point at `offset`.
    pub(crate) fn pointer(offset: u16) -> [u8; 2] {
        (wire::POINTER_TAG | offset).to_be_bytes()
    }
}

/// Is the name that starts at `at` in `message` the same name as `suffix`?
///
/// The name in the buffer can itself end in a pointer, so this follows one.
///
/// The walk always ends. A run of pointers strictly decreases `at`, because a
/// pointer that does not go backwards is treated as no match rather than
/// followed. Between pointers at least one label is consumed, which advances
/// `want` through a candidate of fixed length. So either `at` falls to zero or
/// `want` runs off the end of `suffix`.
fn matches_at(message: &[u8], mut at: usize, suffix: &[u8]) -> bool {
    let mut want = 0;
    loop {
        let Some(&byte) = message.get(at) else {
            return false;
        };
        match byte & wire::KIND_MASK {
            wire::POINTER => {
                let Some(&low) = message.get(at + 1) else {
                    return false;
                };
                let target = usize::from(u16::from_be_bytes([byte & wire::OFFSET_MASK, low]));
                if target >= at {
                    return false;
                }
                at = target;
            }
            wire::PLAIN => {
                let len = usize::from(byte);
                let (Some(written), Some(candidate)) = (
                    message.get(at..at + 1 + len),
                    suffix.get(want..want + 1 + len),
                ) else {
                    return false;
                };
                if written != candidate {
                    return false;
                }
                if len == 0 {
                    // Both reached the root. A name ends there, so the candidate
                    // must end there too, or it is a different, longer name.
                    return want + 1 == suffix.len();
                }
                at += 1 + len;
                want += 1 + len;
            }
            _ => return false,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// `example.com` root-terminated, as it goes on the wire.
    const EXAMPLE_COM: &[u8] = b"\x07example\x03com\x00";

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    /// `a.` repeated `labels` times: `a.`, `a.a.`, and so on.
    fn a_times(labels: usize) -> Name<'static> {
        name(&"a.".repeat(labels))
    }

    /// Write `texts` one after the other into `out`, each through the table.
    fn write_all(offsets: &mut NameOffsets, out: &mut Vec<u8>, texts: &[&str]) {
        for text in texts {
            offsets.write_compressed(out, &name(text));
        }
    }

    #[test]
    fn a_name_written_twice_is_a_pointer_the_second_time() {
        let (mut offsets, mut out) = (NameOffsets::new(0), Vec::new());
        write_all(&mut offsets, &mut out, &["example.com.", "example.com."]);
        assert_eq!(out, [EXAMPLE_COM, b"\xC0\x00"].concat());
    }

    /// A suffix is a name in its own right, so `com` inside `example.com` can be
    /// pointed at.
    #[test]
    fn a_suffix_is_a_target_at_its_own_offset() {
        let (mut offsets, mut out) = (NameOffsets::new(0), Vec::new());
        write_all(&mut offsets, &mut out, &["example.com.", "com."]);
        assert_eq!(out, [EXAMPLE_COM, b"\xC0\x08"].concat());
    }

    /// A shorter name must not match the start of a longer one. Only a whole
    /// name, root byte included, is the same name.
    #[test]
    fn only_a_whole_name_is_a_target() {
        let (mut offsets, mut out) = (NameOffsets::new(0), Vec::new());
        write_all(
            &mut offsets,
            &mut out,
            &["example.com.", "example.", "www.example.com."],
        );
        let expected = [EXAMPLE_COM, b"\x07example\x00", b"\x03www\xC0\x00"].concat();
        assert_eq!(out, expected);
    }

    /// `www.example.com` is written as `www` and a pointer. A later copy of it
    /// still points at it, through that pointer.
    #[test]
    fn a_pointer_in_the_buffer_is_followed() {
        let (mut offsets, mut out) = (NameOffsets::new(0), Vec::new());
        let texts = ["example.com.", "www.example.com.", "www.example.com."];
        write_all(&mut offsets, &mut out, &texts);
        // `www.example.com` starts at 13, right after `example.com`.
        let expected = [EXAMPLE_COM, b"\x03www\xC0\x00", b"\xC0\x0D"].concat();
        assert_eq!(out, expected);
    }

    /// TCP puts a length in front of the message, so a pointer is not an index
    /// into the buffer.
    #[test]
    fn offsets_count_from_the_message_not_the_buffer() {
        let mut out = vec![0x00, 0x11]; // the TCP length prefix
        let mut offsets = NameOffsets::new(2);
        write_all(&mut offsets, &mut out, &["example.com.", "example.com."]);
        assert_eq!(out, [b"\x00\x11", EXAMPLE_COM, b"\xC0\x00"].concat());
    }

    #[test]
    fn a_disabled_table_writes_every_name_in_full() {
        let (mut offsets, mut out) = (NameOffsets::disabled(), Vec::new());
        write_all(&mut offsets, &mut out, &["example.com.", "example.com."]);
        assert_eq!(out, [EXAMPLE_COM, EXAMPLE_COM].concat());
        assert_eq!(offsets.suffix_count(), 0);
    }

    /// A pointer holds fourteen bits. The label that starts at 16383 is a
    /// target, and `com` after it, at 16391, is not.
    #[test]
    fn a_name_that_crosses_the_last_reachable_offset_records_its_first_label() {
        let mut out = vec![0; 0x3FFF];
        let mut offsets = NameOffsets::new(0);
        write_all(
            &mut offsets,
            &mut out,
            &["example.com.", "example.com.", "com."],
        );
        let expected = [EXAMPLE_COM, b"\xFF\xFF", b"\x03com\x00"].concat();
        assert_eq!(out[0x3FFF..], expected);
        assert_eq!(offsets.suffix_count(), 1);

        let mut out = vec![0; 0x4000];
        let mut offsets = NameOffsets::new(0);
        write_all(&mut offsets, &mut out, &["example.com.", "example.com."]);
        assert_eq!(out[0x4000..], [EXAMPLE_COM, EXAMPLE_COM].concat());
        assert_eq!(offsets.suffix_count(), 0);
    }

    /// `a.` in full at 0, then `a.a.` up to nine labels, each a label and a
    /// pointer to the one before. `a^9` lands at 31, at chain depth 8.
    fn chain_of_nine() -> (NameOffsets, Vec<u8>) {
        let (mut offsets, mut out) = (NameOffsets::new(0), Vec::new());
        for labels in 1..=9 {
            offsets.write_compressed(&mut out, &a_times(labels));
        }
        let mut expected = b"\x01a\x00".to_vec();
        for target in [0x00, 0x03, 0x07, 0x0B, 0x0F, 0x13, 0x17, 0x1B] {
            expected.extend_from_slice(&[0x01, b'a', 0xC0, target]);
        }
        assert_eq!(out, expected);
        (offsets, out)
    }

    /// `a^9` is held only at the chain limit, so `a^10` points at `a^8`, at 27,
    /// the longest suffix that a pointer may still aim at.
    #[test]
    fn a_suffix_at_the_chain_limit_gives_way_to_a_shorter_one() {
        let (mut offsets, mut out) = chain_of_nine();
        offsets.write_compressed(&mut out, &a_times(10));
        assert_eq!(out[35..], *b"\x01a\x01a\xC0\x1B");
        let (read, _) = Name::parse(&out, 35).unwrap();
        assert!(read.eq_exact(&a_times(10)));
    }

    /// A copy at the chain limit gives way to a later copy of the same name that
    /// is not, here one written in full at 35. Two later names point at it.
    #[test]
    fn a_later_copy_below_the_chain_limit_is_the_target() {
        let (mut offsets, mut out) = chain_of_nine();
        offsets.write_uncompressed(&mut out, &a_times(9));
        let x = name(&format!("x.{}", "a.".repeat(9)));
        let y = name(&format!("y.{}", "a.".repeat(9)));
        offsets.write_compressed(&mut out, &x);
        offsets.write_compressed(&mut out, &y);
        let expected = [&b"\x01a".repeat(9), &b"\x00\x01x\xC0\x23\x01y\xC0\x23"[..]].concat();
        assert_eq!(out[35..], expected);
    }

    /// Two copies of one name: the first, at the lower offset, is the target.
    #[test]
    fn the_first_of_two_copies_is_the_target() {
        let (mut offsets, mut out) = (NameOffsets::new(0), Vec::new());
        offsets.write_uncompressed(&mut out, &name("example.com."));
        offsets.write_uncompressed(&mut out, &name("example.com."));
        offsets.write_compressed(&mut out, &name("www.example.com."));
        let expected = [EXAMPLE_COM, EXAMPLE_COM, b"\x03www\xC0\x00"].concat();
        assert_eq!(out, expected);
    }

    /// A name is not a target while it is being written, so `a.a.a.` goes out
    /// in full. The next name can point into it.
    #[test]
    fn a_name_never_points_into_itself() {
        let (mut offsets, mut out) = (NameOffsets::new(0), Vec::new());
        write_all(&mut offsets, &mut out, &["a.a.a.", "a.a."]);
        assert_eq!(out, b"\x01a\x01a\x01a\x00\xC0\x02");
    }

    /// 255 names of one label each fill all but one entry. `p.q.r.` records
    /// `p` alone, so a copy of it is a pointer to 1530 and `q.r.` is written in
    /// full.
    #[test]
    fn a_name_that_fills_the_table_records_only_its_first_labels() {
        let (mut offsets, mut out) = (NameOffsets::new(0), Vec::new());
        for n in 0..MAX_ENTRIES - 1 {
            offsets.write_compressed(&mut out, &name(&format!("x{n:03}.")));
        }
        assert_eq!(out.len(), 1530);
        write_all(&mut offsets, &mut out, &["p.q.r.", "p.q.r.", "q.r."]);
        let expected = b"\x01p\x01q\x01r\x00\xC5\xFA\x01q\x01r\x00";
        assert_eq!(out[1530..], *expected);
        assert_eq!(offsets.suffix_count(), MAX_ENTRIES);
    }

    /// Labels compare as bytes, so the case that the sender chose survives.
    #[test]
    fn names_that_differ_in_case_are_different_names() {
        let (mut offsets, mut out) = (NameOffsets::new(0), Vec::new());
        write_all(&mut offsets, &mut out, &["Example.com.", "example.com."]);
        let expected = b"\x07Example\x03com\x00\x07example\xC0\x08";
        assert_eq!(out, *expected);
    }

    /// A rewind removes the bytes and the names in them. `example.org` then
    /// goes out in full, and a copy of it points at the new bytes.
    #[test]
    fn a_rewind_forgets_the_names_it_removed() {
        let (mut offsets, mut out) = (NameOffsets::new(0), Vec::new());
        write_all(&mut offsets, &mut out, &["example.com."]);
        let checkpoint = offsets.checkpoint(&out);
        write_all(&mut offsets, &mut out, &["www.example.org."]);
        assert_eq!(offsets.suffix_count(), 5);

        offsets.rewind(&mut out, checkpoint);
        assert_eq!(out, EXAMPLE_COM);
        assert_eq!(offsets.suffix_count(), 2);

        write_all(&mut offsets, &mut out, &["example.org.", "example.org."]);
        let expected = [EXAMPLE_COM, b"\x07example\x03org\x00\xC0\x0D"].concat();
        assert_eq!(out, expected);
    }

    /// Hand-written from RFC 1035 section 4.1.4: the two high bits mark a
    /// pointer, the rest is the offset.
    #[test]
    fn a_pointer_carries_the_tag_and_the_offset() {
        assert_eq!(NameOffsets::pointer(12), [0xC0, 0x0C]);
        assert_eq!(NameOffsets::pointer(300), [0xC1, 0x2C]);
        assert_eq!(NameOffsets::pointer(0x3FFF), [0xFF, 0xFF]);
    }

    /// A forward pointer is not followed. Nothing we write makes one, and
    /// following one could loop.
    #[test]
    fn a_forward_pointer_does_not_match() {
        let mut out = Vec::new();
        out.extend_from_slice(&NameOffsets::pointer(8));
        out.extend_from_slice(b"\x00\x00\x00\x00\x00\x00");
        out.extend_from_slice(EXAMPLE_COM);

        assert!(!matches_at(&out, 0, EXAMPLE_COM));
    }

    /// A label followed by a pointer back to that same label cycles in the
    /// buffer. The walk still ends, because every pass through the label
    /// consumes bytes of the finite candidate.
    #[test]
    fn a_backwards_cycle_ends_the_walk() {
        let cycle = b"\x01a\xC0\x00";
        assert!(!matches_at(cycle, 0, b"\x01a\x00"));
        assert!(!matches_at(cycle, 0, &[b'a'; 300]));
    }
}

/// The measurement behind the table of offsets: a linear scan of offsets against a map keyed by the
/// bytes of a suffix. The result is in `docs/99-reference/benchmarks.md`.
///
/// Run it with
/// `cargo test --release -p dns-proto --lib -- --ignored measure_the_offsets_table --nocapture`.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod measure {
    use super::scan::ScanOffsets;
    use super::*;
    use crate::Name;
    use std::collections::HashMap;
    use std::hash::{BuildHasher, BuildHasherDefault, Hasher, RandomState};
    use std::hint::black_box;
    use std::time::Instant;

    /// FNV-1a, which a map of short keys can use in place of SipHash. Written here so the
    /// measurement adds no dependency.
    struct Fnv(u64);

    impl Default for Fnv {
        fn default() -> Self {
            Self(0xcbf2_9ce4_8422_2325)
        }
    }

    impl Hasher for Fnv {
        fn finish(&self) -> u64 {
            self.0
        }

        fn write(&mut self, bytes: &[u8]) {
            for byte in bytes {
                self.0 ^= u64::from(*byte);
                self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
    }

    /// The names already written, as a map from the bytes of a suffix to where it starts. Each
    /// key is an allocation of its own, because the map cannot read it from the output buffer.
    /// It stops learning at the same 256 entries as the table.
    struct ByteMap<S> {
        map: HashMap<Vec<u8>, u16, S>,
    }

    /// A structure that writes names against the targets it holds.
    trait Writer {
        /// Write one name the way the structure's own writer does.
        fn write(&mut self, out: &mut Vec<u8>, name: &Name<'_>);
    }

    /// What the walk of a name asks of a structure that is asked one suffix at a time. The
    /// table of the writer is only a [`Writer`]: it takes the whole name.
    trait Targets: Writer {
        fn find(&self, out: &[u8], suffix: &[u8]) -> Option<u16>;
        fn record(&mut self, out_len: usize, suffix: &[u8]);
    }

    impl Writer for NameOffsets {
        fn write(&mut self, out: &mut Vec<u8>, name: &Name<'_>) {
            self.write_compressed(out, name);
        }
    }

    impl Writer for ScanOffsets {
        fn write(&mut self, out: &mut Vec<u8>, name: &Name<'_>) {
            self.write_compressed(out, name);
        }
    }

    impl Targets for ScanOffsets {
        fn find(&self, out: &[u8], suffix: &[u8]) -> Option<u16> {
            ScanOffsets::find(self, out, suffix).map(|(offset, _)| offset)
        }

        fn record(&mut self, out_len: usize, _suffix: &[u8]) {
            ScanOffsets::record(self, out_len);
        }
    }

    impl<S: BuildHasher> Writer for ByteMap<S> {
        fn write(&mut self, out: &mut Vec<u8>, name: &Name<'_>) {
            write_walk(self, out, name.wire());
        }
    }

    impl<S: BuildHasher> Targets for ByteMap<S> {
        fn find(&self, _out: &[u8], suffix: &[u8]) -> Option<u16> {
            self.map.get(suffix).copied()
        }

        fn record(&mut self, out_len: usize, suffix: &[u8]) {
            if self.map.len() < MAX_ENTRIES && out_len <= wire::MAX_OFFSET {
                self.map.insert(suffix.to_vec(), out_len as u16);
            }
        }
    }

    /// The walk of `Name::write_compressed` without its chain depths, over either structure. The
    /// map side skips the depths, so it is measured a little cheaper than a real map table would be.
    fn write_walk(table: &mut impl Targets, out: &mut Vec<u8>, name: &[u8]) {
        let mut pos = 0;
        while pos < name.len() {
            let suffix = &name[pos..];
            if suffix == [0] {
                out.push(0);
                return;
            }
            if let Some(at) = table.find(out, suffix) {
                out.extend_from_slice(&NameOffsets::pointer(at));
                return;
            }
            table.record(out.len(), suffix);
            let end = pos + 1 + usize::from(name[pos]);
            out.extend_from_slice(&name[pos..end]);
            pos = end;
        }
    }

    /// A name from text. Every name is parsed once, before any timing, so that the two sides
    /// are timed on the walk and not on the parse.
    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    /// `n` hosts of 24 bytes under `example.com`. Any two of them share their first 20 bytes.
    fn hosts(n: usize) -> Vec<Name<'static>> {
        (0..n)
            .map(|n| name(&format!("mail-server-cluster-{n:04}.example.com.")))
            .collect()
    }

    /// `labels` labels of `letter`, then `last`: a name of `labels + 1` labels that shares its
    /// leading labels with every other made from the same letter.
    fn long(letter: &str, labels: usize, last: &str) -> Name<'static> {
        name(&format!("{}{last}.", format!("{letter}.").repeat(labels)))
    }

    /// 32 chains of 8 names, as a message writes them: `gNN.` in full, then `l.gNN.` as a label and
    /// a pointer to it, up to `l.l.l.l.l.l.l.gNN.`, whose pointer leads through 7 more. That is 256
    /// entries, and the chain depths run from 0 to 7. The last label is what tells chains apart.
    fn chains() -> Vec<Name<'static>> {
        (0..32)
            .flat_map(|g| (0..8).map(move |k| long("l", k, &format!("g{g:02}"))))
            .collect()
    }

    /// Two names of 127 labels, the most a name can hold, `a.a. ... a.a.` and `a.a. ... a.b.`, and
    /// two of one label: 256 entries. Every suffix of the long ones is a run of `a` that ends in
    /// `a` or `b`, so it shares its leading labels with `long("a", 126, _)` until it ends.
    fn long_names() -> Vec<Name<'static>> {
        vec![
            long("a", 126, "a"),
            long("a", 126, "b"),
            name("c."),
            name("d."),
        ]
    }

    /// The same 256 entries as [`long_names`], written as a message writes them when the longer
    /// names come after the shorter: a name of 120 labels in full, then each longer name as one
    /// label and a pointer to the one before it, up to 127 labels. The last seven entries of each
    /// long name are chains of 1 to 7 pointers, which is as deep as the chain limit offers.
    fn long_chain_names() -> Vec<Name<'static>> {
        let mut names = Vec::new();
        for last in ["a", "b"] {
            names.extend((119..=126).map(|labels| long("a", labels, last)));
        }
        names.extend([name("c."), name("d.")]);
        names
    }

    /// A table to look names up in, and the names to look up.
    struct Lookups {
        names: Vec<Name<'static>>,
        probes: Vec<(&'static str, Name<'static>)>,
        lookups: usize,
    }

    /// The header gap that a message has in front of its first name.
    const HEADER: usize = 12;

    /// A structure that holds `names`, written through the walk, and the buffer they went into.
    fn filled<T: Writer>(mut table: T, names: &[Name<'_>]) -> (T, Vec<u8>) {
        let mut out = vec![0u8; HEADER];
        for name in names {
            table.write(&mut out, name);
        }
        (table, out)
    }

    fn sip() -> ByteMap<RandomState> {
        ByteMap {
            map: HashMap::new(),
        }
    }

    fn fnv() -> ByteMap<BuildHasherDefault<Fnv>> {
        ByteMap {
            map: HashMap::default(),
        }
    }

    /// The median of `ROUNDS` runs of `body`, in nanoseconds per operation, where a run does `ops`.
    fn median_ns(ops: usize, mut body: impl FnMut()) -> f64 {
        const ROUNDS: usize = 7;
        let mut samples: Vec<f64> = (0..ROUNDS)
            .map(|_| {
                let start = Instant::now();
                body();
                start.elapsed().as_secs_f64() * 1e9 / ops as f64
            })
            .collect();
        samples.sort_by(f64::total_cmp);
        samples[ROUNDS / 2]
    }

    /// The map walk has to write the bytes that `Name::write_compressed` writes, and answer a
    /// lookup as the table does, or the numbers below compare two different jobs.
    #[test]
    fn the_map_walk_writes_what_the_table_writes() {
        // Twenty-five hosts, then the same twenty-five again, so a repeat is a pointer. Then the
        // chains, whose names end in pointers.
        let mut names: Vec<Name<'static>> = hosts(25);
        names.extend(hosts(25));
        // 27 entries for the hosts and 224 for 28 chains stay under the 256 of the table.
        names.extend(chains().into_iter().take(28 * 8));

        let mut real_out = vec![0u8; HEADER];
        let mut real = ScanOffsets::new(0);
        let (mut sip, mut sip_out) = (sip(), vec![0u8; HEADER]);
        let (mut fnv, mut fnv_out) = (fnv(), vec![0u8; HEADER]);
        for name in &names {
            real.write(&mut real_out, name);
            sip.write(&mut sip_out, name);
            fnv.write(&mut fnv_out, name);
        }

        // The first host writes its label, `example.com` and the root. The other 24 write their
        // label and a pointer to `example.com`. The 25 repeats are a pointer each. A chain name
        // of k labels is `k - 1` letters and `gNN`, each a label and a pointer to the one before.
        let hosts_bytes = (1 + 24 + "\x07example\x03com\x00".len()) + 24 * (1 + 24 + 2) + 25 * 2;
        let per_chain = 5 + 7 * (2 + 2); // `gNN` and the root, then 7 times a letter and a pointer
        assert_eq!(real_out.len(), HEADER + hosts_bytes + 28 * per_chain);
        assert!(
            sip_out == real_out,
            "the siphash walk differs from the table"
        );
        assert!(fnv_out == real_out, "the fnv walk differs from the table");

        let missing = name("mail-server-cluster-9999.example.com.");
        let present = name("mail-server-cluster-0007.example.com.");
        let deep_miss = long("l", 7, "zzz");
        for name in [&missing, &present, &deep_miss] {
            let found = Targets::find(&real, &real_out, name.wire());
            assert_eq!(Targets::find(&sip, &real_out, name.wire()), found);
            assert_eq!(Targets::find(&fnv, &real_out, name.wire()), found);
        }
        assert_eq!(Targets::find(&real, &real_out, missing.wire()), None);
        assert_eq!(Targets::find(&real, &real_out, deep_miss.wire()), None);
        assert!(Targets::find(&real, &real_out, present.wire()).is_some());
    }

    /// What the scan of the table does for one candidate: the labels it compares, the root of an
    /// entry counted as one, and the pointers it follows.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    struct Work {
        labels: usize,
        jumps: usize,
    }

    /// The walk of [`matches_at`] with a count. It is a copy, so it is held to the original: the
    /// caller checks that both give the same answer for every entry.
    fn counted_match(message: &[u8], mut at: usize, suffix: &[u8], work: &mut Work) -> bool {
        let mut want = 0;
        loop {
            let Some(&byte) = message.get(at) else {
                return false;
            };
            match byte & wire::KIND_MASK {
                wire::POINTER => {
                    let Some(&low) = message.get(at + 1) else {
                        return false;
                    };
                    let target = usize::from(u16::from_be_bytes([byte & wire::OFFSET_MASK, low]));
                    if target >= at {
                        return false;
                    }
                    work.jumps += 1;
                    at = target;
                }
                wire::PLAIN => {
                    work.labels += 1;
                    let len = usize::from(byte);
                    let (Some(written), Some(candidate)) = (
                        message.get(at..at + 1 + len),
                        suffix.get(want..want + 1 + len),
                    ) else {
                        return false;
                    };
                    if written != candidate {
                        return false;
                    }
                    if len == 0 {
                        return want + 1 == suffix.len();
                    }
                    at += 1 + len;
                    want += 1 + len;
                }
                _ => return false,
            }
        }
    }

    /// The work of looking up `suffix` where nothing matches: every entry the lookup offers.
    fn scan_work(table: &ScanOffsets, out: &[u8], suffix: &[u8]) -> Work {
        let message = &out[table.origin..];
        let mut work = Work::default();
        for entry in table.entries.iter().filter(|entry| entry.chain < MAX_CHAIN) {
            let at = usize::from(entry.offset);
            let counted = counted_match(message, at, suffix, &mut work);
            assert_eq!(counted, matches_at(message, at, suffix));
            assert!(!counted, "the candidate was to miss every entry");
        }
        work
    }

    /// The work of writing a name that misses at every label: one lookup for each suffix.
    fn write_work(table: &ScanOffsets, out: &[u8], name: &Name<'_>) -> Work {
        let wire = name.wire();
        let (mut work, mut pos) = (Work::default(), 0);
        while wire[pos] != 0 {
            let each = scan_work(table, out, &wire[pos..]);
            work.labels += each.labels;
            work.jumps += each.jumps;
            pos += 1 + usize::from(wire[pos]);
        }
        work
    }

    /// The cost of a miss on names of many labels, counted in the comparisons it makes, which do
    /// not move with the load of the machine. The table holds the two runs of `a` of 127 labels,
    /// one ending in `a` and one in `b`, and the candidate is a run of `a` that ends in `z`.
    ///
    /// Each entry costs one comparison for each label it shares with the candidate, and one more
    /// where it ends or differs. The entries are the suffixes of two names, so their lengths run
    /// from 127 down to 1, and a table of 256 entries cannot do much better than half of the
    /// bound of 256 entries of 127 labels, which is 32,512.
    #[test]
    fn a_miss_on_names_of_many_labels_compares_up_to_every_label_of_every_entry() {
        let candidate = long("a", 126, "z");
        let (plain, plain_out) = filled(ScanOffsets::new(0), &long_names());
        let (chained, chained_out) = filled(ScanOffsets::new(0), &long_chain_names());
        assert_eq!(plain.suffix_count(), MAX_ENTRIES);
        assert_eq!(chained.suffix_count(), MAX_ENTRIES);

        // The entry `a` x m ends in `a`: m labels and the root. The entry `a` x (m - 1) then `b`:
        // m labels, the last of them a difference. At 127 labels both end at the `z`. The two
        // single labels differ at once. Their sum is 8,254 + 8,128 + 2.
        let lookup = Work {
            labels: 16_384,
            jumps: 0,
        };
        assert_eq!(scan_work(&plain, &plain_out, candidate.wire()), lookup);
        // The same names written as a label and a pointer cost the same comparisons, and a jump
        // for each pointer: 1 to 7 for the seven longest names of each run.
        let chain = Work {
            jumps: 2 * (1 + 2 + 3 + 4 + 5 + 6 + 7),
            ..lookup
        };
        assert_eq!(scan_work(&chained, &chained_out, candidate.wire()), chain);

        // The count is of a copy of the walk, so the copy is held to the original on a hit too:
        // the one name of the table that is the candidate, and no other, matches in both.
        let message = &plain_out[plain.origin..];
        let hits = |walk: fn(&[u8], usize, &[u8]) -> bool| {
            let present = long("a", 126, "a");
            let at = plain.entries.iter().map(|entry| usize::from(entry.offset));
            at.filter(|at| walk(message, *at, present.wire())).count()
        };
        let counting = |message: &[u8], at: usize, suffix: &[u8]| {
            counted_match(message, at, suffix, &mut Work::default())
        };
        assert_eq!(hits(matches_at), 1);
        assert_eq!(hits(counting), 1);

        // A name of 127 labels that ends in `p` misses at each of its 127 suffixes, and a suffix
        // of `l` labels costs each entry `min(m, l)` comparisons, one more for an `a` run that
        // ends first. That is 1,390,015 for the name, against a bound of 256 x (1 + ... + 127).
        let late = long("a", 126, "p");
        let work = write_work(&plain, &plain_out, &late);
        assert_eq!(work.labels, 1_390_015);
        assert!(work.labels <= MAX_ENTRIES * (127 * 128 / 2));
        assert_eq!(
            write_work(&chained, &chained_out, &late).labels,
            work.labels
        );
    }

    /// Nanoseconds for one `find` of `wire`, over `lookups` calls a run.
    fn lookup_cost(table: &impl Targets, out: &[u8], wire: &[u8], lookups: usize) -> f64 {
        median_ns(lookups, || {
            for _ in 0..lookups {
                black_box(table.find(black_box(out), black_box(wire)));
            }
        })
    }

    /// Nanoseconds for one name written, in messages of `names` written from an empty start.
    fn message_cost<T: Writer>(new: impl Fn() -> T, names: &[Name<'_>]) -> f64 {
        const MESSAGES: usize = 20_000;
        median_ns(MESSAGES * names.len(), || {
            for _ in 0..MESSAGES {
                let (mut table, mut out) = (new(), vec![0u8; HEADER]);
                for name in names {
                    table.write(&mut out, name);
                }
                black_box(&out);
            }
        })
    }

    /// Nanoseconds for one name written, where `names` all miss in a full `table`, `repeats`
    /// times over. The table learns nothing, so one table serves every run.
    fn full_table_cost(
        table: &mut impl Writer,
        start: &[u8],
        names: &[Name<'_>],
        repeats: usize,
    ) -> f64 {
        median_ns(repeats * names.len(), || {
            for _ in 0..repeats {
                let mut out = start.to_vec();
                for name in names {
                    table.write(&mut out, name);
                }
                black_box(&out);
            }
        })
    }

    /// Prints the tables of the benchmark record.
    #[test]
    #[ignore = "a measurement for docs/99-reference/benchmarks.md, not a check"]
    fn measure_the_offsets_table() {
        println!("\nlookups, ns for one find, median of 7 runs");
        println!(
            "{:<44}{:>8}{:>10}{:>10}{:>10}",
            "case", "entries", "offsets", "siphash", "fnv"
        );
        let mut rows = vec![];
        for count in [14, 62, 254] {
            let names = hosts(count);
            rows.push(Lookups {
                probes: vec![
                    (
                        "miss, shares 20 bytes with every entry",
                        name("mail-server-cluster-9999.example.com."),
                    ),
                    (
                        "miss, differs in the first byte",
                        name("zzzz-server-cluster-0001.example.com."),
                    ),
                    ("hit on the first host", names[0].clone()),
                    ("hit on the last host", names[count - 1].clone()),
                ],
                names,
                lookups: 200_000,
            });
        }
        // Two names of 127 labels and two short ones: 256 entries, and every suffix of the long
        // ones shares its leading labels with the candidate. Then the same entries with the
        // longest names as chains of pointers.
        for names in [long_names(), long_chain_names()] {
            rows.push(Lookups {
                names,
                probes: vec![
                    (
                        "miss, 126 shared labels, last label differs",
                        long("a", 126, "z"),
                    ),
                    ("miss, first label differs", long("z", 126, "z")),
                ],
                lookups: 2_000,
            });
        }
        // Chains of 8, whose names end in pointers: the walk follows up to 7 per entry.
        rows.push(Lookups {
            names: chains(),
            probes: vec![(
                "miss, 7 shared labels, chains up to depth 7",
                long("l", 7, "zzz"),
            )],
            lookups: 20_000,
        });
        for Lookups {
            names,
            probes,
            lookups,
        } in &rows
        {
            let (real, out) = filled(ScanOffsets::new(0), names);
            let (sip, _) = filled(sip(), names);
            let (fnv, _) = filled(fnv(), names);
            for (label, candidate) in probes {
                let wire = candidate.wire();
                let found = Targets::find(&real, &out, wire);
                assert_eq!(Targets::find(&sip, &out, wire), found, "{label}");
                assert_eq!(Targets::find(&fnv, &out, wire), found, "{label}");
                println!(
                    "{label:<44}{:>8}{:>10.1}{:>10.1}{:>10.1}",
                    real.suffix_count(),
                    lookup_cost(&real, &out, wire, *lookups),
                    lookup_cost(&sip, &out, wire, *lookups),
                    lookup_cost(&fnv, &out, wire, *lookups),
                );
            }
        }

        println!("\nwriting names, ns for one name written, median of 7");
        println!(
            "{:<48}{:>10}{:>10}{:>10}",
            "case", "offsets", "siphash", "fnv"
        );

        // 30 writes over 10 hosts from an empty start, which is what a small answer costs.
        let ten = hosts(10);
        let small: Vec<Name<'static>> = (0..30).map(|n| ten[n % 10].clone()).collect();
        println!(
            "{:<48}{:>10.1}{:>10.1}{:>10.1}",
            "30 writes of 10 hosts, empty start",
            message_cost(|| ScanOffsets::new(0), &small),
            message_cost(self::sip, &small),
            message_cost(self::fnv, &small),
        );

        // A full table, then names that come too late to be recorded. Each write of one is a
        // miss that every entry has to refuse, and the table stays as it is.
        let all = hosts(5008);
        let late_hosts: Vec<Name<'static>> =
            (0..2_000).map(|n| all[5000 + n % 8].clone()).collect();
        let late_long: Vec<Name<'static>> = "pqrstuvw"
            .chars()
            .map(|last| long("a", 126, &last.to_string()))
            .collect();
        let late_chain: Vec<Name<'static>> =
            (0..8).map(|n| long("l", 7, &format!("z{n}"))).collect();
        let fills = [
            (
                "2,000 late hosts, full table of hosts",
                hosts(254),
                late_hosts,
                200,
            ),
            (
                "8 late names of 127 labels, full table of those",
                long_names(),
                late_long.clone(),
                5,
            ),
            (
                "the same, the longest names as chains",
                long_chain_names(),
                late_long,
                5,
            ),
            (
                "8 late names of 8 labels, full table of chains",
                chains(),
                late_chain,
                200,
            ),
        ];
        for (label, filler, late, repeats) in fills {
            let (mut real, start) = filled(ScanOffsets::new(0), &filler);
            let (mut sip, _) = filled(sip(), &filler);
            let (mut fnv, _) = filled(fnv(), &filler);
            assert_eq!(real.suffix_count(), MAX_ENTRIES);
            println!(
                "{label:<48}{:>10.1}{:>10.1}{:>10.1}",
                full_table_cost(&mut real, &start, &late, repeats),
                full_table_cost(&mut sip, &start, &late, repeats),
                full_table_cost(&mut fnv, &start, &late, repeats),
            );
            assert_eq!(
                real.suffix_count(),
                MAX_ENTRIES,
                "a full table learns nothing"
            );
        }

        // The whole truncating writer on an answer of those names: the two long names that fill
        // the table, and then names of 126 labels, each in a set of its own. The attempts of the
        // writer count: a datagram stops at its limit, a stream message at 65,535 bytes.
        println!("\nwrite_within of the answer, ms, median of 5");
        for (label, limit) in [("UDP, limit 1232", 1232), ("stream, limit 65535", 65_535)] {
            let ms = median_of(5, || {
                let answer = long_answer();
                let start = Instant::now();
                let mut out = Vec::new();
                let written = answer.write_within(&mut out, limit).unwrap();
                black_box((&out, written));
                start.elapsed().as_secs_f64() * 1e3
            });
            println!("{label:<48}{ms:>10.1}");
        }
    }

    /// The median of `rounds` calls of `time`.
    fn median_of(rounds: usize, mut time: impl FnMut() -> f64) -> f64 {
        let mut samples: Vec<f64> = (0..rounds).map(|_| time()).collect();
        samples.sort_by(f64::total_cmp);
        samples[rounds / 2]
    }

    /// An answer of 248 A records on names of 125 or 127 labels, which is more than 65,535 bytes:
    /// the names `long_names` holds, then 246 that each differ in their last label.
    fn long_answer() -> crate::Message<'static> {
        use crate::{Class, Edns, Message, Opcode, Question, RData, Record, RecordType, Ttl};
        let query = Message::query(
            0x1234,
            Opcode::QUERY,
            Question {
                name: name("q."),
                qtype: RecordType::A,
                qclass: Class::IN,
            },
        );
        let mut answer = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE).into_owned();
        let names = long_names().into_iter().take(2);
        let late = (0..246).map(|n| long("a", 124, &format!("n{n:03}")));
        for name in names.chain(late) {
            answer.answers.push(Record::new(
                name,
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::A(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            ));
        }
        answer
    }
}
