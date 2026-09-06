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
    /// only rise. That is what lets [`NameOffsets::forget_after`] drop a range
    /// by truncation instead of a search.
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

    /// The offset of an earlier copy of `suffix`, and the chain depth of that
    /// copy, if the message holds one worth pointing at.
    ///
    /// A copy already at the chain limit is not offered, because a pointer to it
    /// would make a chain one deeper than a reader is required to follow.
    ///
    /// `out` is the whole output buffer, including anything written before the
    /// message.
    pub(crate) fn find(&self, out: &[u8], suffix: &[u8]) -> Option<(u16, u8)> {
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

    /// How many entries the table holds, so a writer can name the ones it added.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Remember that a name starts at `out_len`, the current end of the buffer.
    ///
    /// The chain depth starts at zero and the writer sets the true value with
    /// [`NameOffsets::set_chain_from`] once it knows how the name ended.
    pub(crate) fn record(&mut self, out_len: usize) {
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
    pub(crate) fn set_chain_from(&mut self, first: usize, chain: u8) {
        let first = first.min(self.entries.len());
        for entry in &mut self.entries[first..] {
            entry.chain = chain;
        }
    }

    /// Forget every name that starts at or after `out_len`.
    ///
    /// Truncation removes bytes from the buffer, and a pointer into removed
    /// bytes aims at whatever takes their place. Offsets only rise, so the
    /// entries to drop are always the last ones.
    pub(crate) fn forget_after(&mut self, out_len: usize) {
        let offset = out_len.saturating_sub(self.origin);
        let keep = self
            .entries
            .iter()
            .position(|entry| usize::from(entry.offset) >= offset)
            .unwrap_or(self.entries.len());
        self.entries.truncate(keep);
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

    #[test]
    fn a_recorded_name_is_found_again() {
        let mut out = Vec::new();
        let mut offsets = NameOffsets::new(0);

        offsets.record(out.len());
        out.extend_from_slice(EXAMPLE_COM);

        assert_eq!(offsets.find(&out, EXAMPLE_COM), Some((0, 0)));
        assert_eq!(offsets.find(&out, b"\x07example\x03net\x00"), None);
    }

    /// A suffix is a name in its own right, so `com` inside `example.com` can be
    /// pointed at.
    #[test]
    fn a_suffix_is_found_at_its_own_offset() {
        let mut out = Vec::new();
        let mut offsets = NameOffsets::new(0);

        offsets.record(0);
        offsets.record(8); // where "com" starts inside "example.com"
        out.extend_from_slice(EXAMPLE_COM);

        assert_eq!(offsets.find(&out, b"\x03com\x00"), Some((8, 0)));
    }

    /// A shorter name must not match the tail of a longer one, and a longer one
    /// must not match a shorter. Only a whole name, root byte included, is the
    /// same name.
    #[test]
    fn only_a_whole_name_matches() {
        let mut out = Vec::new();
        let mut offsets = NameOffsets::new(0);
        offsets.record(0);
        out.extend_from_slice(EXAMPLE_COM);

        assert_eq!(offsets.find(&out, b"\x07example\x00"), None);
        assert_eq!(offsets.find(&out, b"\x03www\x07example\x03com\x00"), None);
    }

    /// A pointer to a name inside a longer name still resolves.
    #[test]
    fn a_lookup_follows_a_pointer_in_the_buffer() {
        let mut out = Vec::new();
        let mut offsets = NameOffsets::new(0);

        offsets.record(0);
        out.extend_from_slice(EXAMPLE_COM); // offsets 0..13

        // "www.example.com" written as "www" plus a pointer to offset 0.
        let www_at = out.len();
        offsets.record(www_at);
        out.extend_from_slice(b"\x03www");
        out.extend_from_slice(&NameOffsets::pointer(0));

        assert_eq!(
            offsets.find(&out, b"\x03www\x07example\x03com\x00"),
            Some((13, 0))
        );
    }

    /// TCP puts a length in front of the message, so a pointer is not an index
    /// into the buffer.
    #[test]
    fn offsets_are_relative_to_the_message_not_the_buffer() {
        let mut out = vec![0x00, 0x11]; // the TCP length prefix
        let mut offsets = NameOffsets::new(2);

        offsets.record(out.len());
        out.extend_from_slice(EXAMPLE_COM);

        assert_eq!(offsets.find(&out, EXAMPLE_COM), Some((0, 0)));
    }

    #[test]
    fn a_disabled_table_never_matches() {
        let mut out = Vec::new();
        let mut offsets = NameOffsets::disabled();
        offsets.record(0);
        out.extend_from_slice(EXAMPLE_COM);

        assert_eq!(offsets.find(&out, EXAMPLE_COM), None);
    }

    /// A pointer holds fourteen bits, so a name past that offset can never be
    /// reached and must not be offered.
    #[test]
    fn an_unreachable_offset_is_not_recorded() {
        let mut offsets = NameOffsets::new(0);
        offsets.record(wire::MAX_OFFSET);
        assert_eq!(offsets.len(), 1);

        let mut offsets = NameOffsets::new(0);
        offsets.record(wire::MAX_OFFSET + 1);
        assert_eq!(offsets.len(), 0);
    }

    /// A name at the chain limit is not offered as a target, so the chain the
    /// writer builds never grows past it.
    #[test]
    fn a_name_at_the_chain_limit_is_not_offered() {
        let mut out = Vec::new();
        let mut offsets = NameOffsets::new(0);
        offsets.record(0);
        out.extend_from_slice(EXAMPLE_COM);

        offsets.set_chain_from(0, MAX_CHAIN - 1);
        assert_eq!(offsets.find(&out, EXAMPLE_COM), Some((0, MAX_CHAIN - 1)));

        offsets.set_chain_from(0, MAX_CHAIN);
        assert_eq!(offsets.find(&out, EXAMPLE_COM), None);
    }

    /// Truncation removes bytes, and a pointer into removed bytes aims at
    /// whatever takes their place.
    #[test]
    fn truncation_forgets_the_names_it_removed() {
        let mut offsets = NameOffsets::new(0);
        offsets.record(12);
        offsets.record(40);
        offsets.record(80);

        offsets.forget_after(40);

        assert_eq!(offsets.len(), 1);
        assert_eq!(offsets.entries[0].offset, 12);
    }

    /// The scan is linear, so the table has a bound.
    #[test]
    fn the_table_stops_growing_at_the_limit() {
        let mut offsets = NameOffsets::new(0);
        for offset in 0..MAX_ENTRIES + 10 {
            offsets.record(offset);
        }
        assert_eq!(offsets.len(), MAX_ENTRIES);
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
