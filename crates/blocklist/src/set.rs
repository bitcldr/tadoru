//! One set of names: a byte buffer and the offsets into it.
//!
//! The names are encoded as `name.rs` describes, written into one buffer in sorted order.
//! The offset array carries one more value than there are names, holding the buffer
//! length, so name `i` is the bytes from `offsets[i]` to `offsets[i + 1]` and no name needs
//! a terminator or a length of its own.
//!
//! One allocation per set rather than one per name. A list of two million names costs about
//! 46 megabytes this way, at the 23.1 bytes per name measured against Hagezi's own files
//! (`docs/99-reference/benchmarks.md`). Two million `String` values cost their bytes again in
//! pointers and capacity.
//!
//! A search over the buffer is a binary search, and every comparison is a byte comparison
//! of whole labels. `02-atomic-list-compilation.md` bounds the bytes, and
//! `01-blocklist-engine.md` says why the buffer rather than a hash table.

use crate::BlocklistError;

/// The most bytes one set holds, which is what a `u32` offset addresses.
///
/// A gate refuses a source before this, rather than the type failing quietly at the edge
/// (`02-atomic-list-compilation.md`).
const MAX_BYTES: usize = u32::MAX as usize;

/// Names with reversed length-prefixed labels, in one buffer, sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Names {
    buffer: Box<[u8]>,
    /// One more than the number of names. The last is the buffer length.
    offsets: Box<[u32]>,
}

impl Names {
    /// A set holding nothing.
    ///
    /// The offsets still carry the sentinel, so every method here works the same way on it.
    pub fn empty() -> Self {
        Self {
            buffer: Box::from([].as_slice()),
            offsets: Box::from([0u32].as_slice()),
        }
    }

    /// How many names are in the set.
    pub fn len(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How many bytes the names and the offsets take, for the report an operator reads.
    pub fn bytes(&self) -> usize {
        self.buffer.len() + self.offsets.len() * size_of::<u32>()
    }

    /// One name, by position, or `None` past the end.
    pub fn get(&self, at: usize) -> Option<&[u8]> {
        let from = usize::try_from(*self.offsets.get(at)?).ok()?;
        let to = usize::try_from(*self.offsets.get(at + 1)?).ok()?;
        self.buffer.get(from..to)
    }

    /// Every name, in the order they are stored, which is sorted.
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        (0..self.len()).filter_map(|at| self.get(at))
    }

    /// How many names are in both sets.
    ///
    /// One merge over two sorted arrays, so it costs one pass over each rather than a search per
    /// name. The continuity gate is what needs it: how many of the rules a source had are still in
    /// the body that just arrived (`02-atomic-list-compilation.md`).
    pub fn overlap(&self, other: &Self) -> usize {
        let mut found = 0;
        let mut here = 0;
        let mut there = 0;
        while here < self.len() && there < other.len() {
            let (Some(one), Some(two)) = (self.get(here), other.get(there)) else {
                break;
            };
            match one.cmp(two) {
                core::cmp::Ordering::Equal => {
                    found += 1;
                    here += 1;
                    there += 1;
                }
                core::cmp::Ordering::Less => here += 1,
                core::cmp::Ordering::Greater => there += 1,
            }
        }
        found
    }

    /// The bytes and the offsets, for the artifact that writes them to a file.
    ///
    /// `pub(crate)` because a caller outside this crate has no use for them: the shape is this
    /// crate's business, and `iter` is what a reader wants.
    pub(crate) fn parts(&self) -> (&[u8], &[u32]) {
        (&self.buffer, &self.offsets)
    }

    /// A set from the bytes and the offsets an artifact held, checked.
    ///
    /// Every check the matcher's safety rests on happens here, because the file was on disk
    /// where anything can happen to it. A checksum that matches says this server wrote the file
    /// and says nothing about the shape inside it, so the shape is checked
    /// (`02-atomic-list-compilation.md`).
    ///
    /// The order of the entries is checked as well as the offsets. `find` is a binary search, so
    /// entries in another order answer "not listed" for a name that is listed. That is not a
    /// crash, it is a name that stops being blocked, which is worse to find out about.
    pub(crate) fn from_parts(
        buffer: Vec<u8>,
        offsets: Vec<u32>,
    ) -> Result<Self, crate::artifact::SetProblem> {
        use crate::artifact::SetProblem;

        let Some((last, rest)) = offsets.split_last() else {
            return Err(SetProblem::NoSentinel);
        };
        let bytes = buffer.len();
        // The first offset is where the first name starts, and that is the start of the buffer. A
        // set that begins later carries bytes no name claims, which an empty set with a buffer in
        // it is the plainest case of. Found by review.
        if offsets.first().is_some_and(|first| *first != 0) {
            return Err(SetProblem::NotAscending {
                at: 0,
                offset: offsets.first().copied().unwrap_or_default(),
                before: 0,
            });
        }
        if usize::try_from(*last).unwrap_or(usize::MAX) != bytes {
            return Err(SetProblem::ShortSentinel {
                offset: *last,
                bytes,
            });
        }

        // Ascending, and every one inside the buffer. A name of no bytes is not a name, so equal
        // offsets are refused as well as ones that go backwards.
        let mut before = None;
        for (at, offset) in offsets.iter().enumerate() {
            if usize::try_from(*offset).unwrap_or(usize::MAX) > bytes {
                return Err(SetProblem::OutOfBuffer {
                    at,
                    offset: *offset,
                    bytes,
                });
            }
            if let Some(before) = before
                && *offset <= before
            {
                return Err(SetProblem::NotAscending {
                    at,
                    offset: *offset,
                    before,
                });
            }
            before = Some(*offset);
        }

        // Every entry a run of length-prefixed labels that ends where the entry ends, and every
        // entry after the first sorting after the one before it.
        let mut previous: Option<&[u8]> = None;
        for (at, from) in rest.iter().enumerate() {
            let from = usize::try_from(*from).unwrap_or(usize::MAX);
            let to = usize::try_from(offsets[at + 1]).unwrap_or(usize::MAX);
            let entry = buffer.get(from..to).ok_or(SetProblem::OutOfBuffer {
                at,
                offset: offsets[at + 1],
                bytes,
            })?;
            // A name as this crate stores one, rather than only a run of labels. An entry with a
            // capital letter or a byte a name cannot hold is a rule nothing will ever match,
            // because a lookup builds its key by the same rules. Found by review.
            if !crate::name::is_stored_name(entry) {
                return Err(SetProblem::NotLabels { at });
            }
            if let Some(previous) = previous
                && entry <= previous
            {
                return Err(SetProblem::Unsorted { at });
            }
            previous = Some(entry);
        }

        Ok(Self {
            buffer: buffer.into_boxed_slice(),
            offsets: offsets.into_boxed_slice(),
        })
    }

    /// Where this encoded name is in the set, or `None` where it is not in it.
    ///
    /// One binary search. A caller asking the subtree question searches once per ancestor
    /// (`Key::ancestors`), because one search cannot answer it: a name sorts between two
    /// entries that are not its ancestors.
    ///
    /// The position rather than a `bool`, because a hit is reported to an operator and the
    /// report names the rule. Two searches for one hit was what this replaced.
    pub fn find(&self, encoded: &[u8]) -> Option<usize> {
        let mut low = 0;
        let mut high = self.len();
        while low < high {
            let middle = low + (high - low) / 2;
            match self.get(middle)?.cmp(encoded) {
                core::cmp::Ordering::Less => low = middle + 1,
                core::cmp::Ordering::Greater => high = middle,
                core::cmp::Ordering::Equal => return Some(middle),
            }
        }
        None
    }

    /// Whether the set holds this encoded name exactly.
    pub fn holds(&self, encoded: &[u8]) -> bool {
        self.find(encoded).is_some()
    }

    /// A set from encoded names, sorted and de-duplicated.
    ///
    /// The one public constructor. `Building` is crate-private, so nothing outside this
    /// crate builds a set from raw bytes without going through the compiler or this. Found
    /// by review, which was right that a public unchecked builder is a set a future artifact
    /// decoder fills with bytes nobody read.
    pub fn sorted<'a>(entries: impl IntoIterator<Item = &'a [u8]>) -> Result<Self, BlocklistError> {
        let mut building = Building::new();
        for encoded in entries {
            building.add(encoded)?;
        }
        Ok(building.build().0)
    }
}

/// Names on their way into a set.
///
/// It appends into one arena rather than allocating per name, and sorts at the end. A body
/// of two million lines is two million pushes and one sort.
///
/// Crate-private, because it takes raw encoded bytes. The compiler feeds it names it
/// checked, and `Names::sorted` is the checked door for anyone else.
#[derive(Debug, Default)]
pub(crate) struct Building {
    arena: Vec<u8>,
    /// Where each appended name ends in the arena. The starts need no array: the names are
    /// appended one after another.
    ends: Vec<u32>,
}

impl Building {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one encoded name.
    ///
    /// The bytes are copied, so the caller can reuse its own buffer. The refusal is the
    /// `u32` bound: past it an offset cannot address the name it points at.
    pub fn add(&mut self, encoded: &[u8]) -> Result<(), BlocklistError> {
        let end = self.arena.len() + encoded.len();
        let Ok(offset) = u32::try_from(end) else {
            return Err(BlocklistError::TooManyBytes {
                bytes: end,
                limit: MAX_BYTES,
            });
        };
        self.arena.extend_from_slice(encoded);
        self.ends.push(offset);
        Ok(())
    }

    /// Sort, drop the repeats, and say how many repeats there were.
    ///
    /// A list holding one name twice holds one rule, so the count of names is taken after
    /// this. The number of repeats is what an operator compares against the count the
    /// publisher declares (`01-blocklist-engine.md`).
    pub fn build(self) -> (Names, u32) {
        let (names, duplicates, _) = self.build_without(&Names::empty());
        (names, duplicates)
    }

    /// The same, without the names this set holds and something cancelled.
    ///
    /// The third number is how many names were taken out, which is not the same as how many
    /// cancellations there were: a cancellation can name a rule this source never held, and one name
    /// written twice is cancelled once (`03-abp-syntax.md`).
    ///
    /// The names go out during the sort rather than before it, because that is the one pass over the
    /// arena. A body of two million names is one sort and one lookup per name.
    pub fn build_without(self, cancelled: &Names) -> (Names, u32, u32) {
        let count = self.ends.len();
        let mut order: Vec<u32> = (0..count).filter_map(|at| u32::try_from(at).ok()).collect();
        order.sort_unstable_by(|left, right| self.entry(*left).cmp(self.entry(*right)));

        let mut buffer: Vec<u8> = Vec::with_capacity(self.arena.len());
        let mut offsets: Vec<u32> = Vec::with_capacity(count + 1);
        offsets.push(0);
        let mut duplicates: u32 = 0;
        let mut cut: u32 = 0;
        let mut previous: Option<u32> = None;
        for at in order {
            let entry = self.entry(at);
            if previous.is_some_and(|before| self.entry(before) == entry) {
                duplicates = duplicates.saturating_add(1);
                continue;
            }
            // A rule the same source cancelled. It is counted once, whatever the repeats were,
            // because one rule left the set.
            if !cancelled.is_empty() && cancelled.holds(entry) {
                cut = cut.saturating_add(1);
                previous = Some(at);
                continue;
            }
            buffer.extend_from_slice(entry);
            // The arena fits a `u32`, and this buffer holds a subset of it.
            match u32::try_from(buffer.len()) {
                Ok(offset) => offsets.push(offset),
                Err(_) => break,
            }
            previous = Some(at);
        }

        (
            Names {
                buffer: buffer.into_boxed_slice(),
                offsets: offsets.into_boxed_slice(),
            },
            duplicates,
            cut,
        )
    }

    /// One appended name, by position.
    fn entry(&self, at: u32) -> &[u8] {
        let at = at as usize;
        let from = match at {
            0 => 0,
            _ => self.ends.get(at - 1).map_or(0, |end| *end as usize),
        };
        let to = self.ends.get(at).map_or(from, |end| *end as usize);
        self.arena.get(from..to).unwrap_or_default()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::Name;

    fn set(names: &[&str]) -> (Names, u32) {
        let mut building = Building::new();
        for text in names {
            let name = Name::new(text.as_bytes()).expect("a name");
            building.add(name.encoded()).expect("room for it");
        }
        building.build()
    }

    #[test]
    fn an_empty_set_holds_nothing_and_still_answers() {
        let empty = Names::empty();
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());
        assert!(!empty.holds(b"\x03com"));
        assert_eq!(empty.get(0), None);
    }

    #[test]
    fn a_set_holds_what_went_in_and_nothing_else() {
        let (names, duplicates) = set(&["ads.example.com", "example.net", "com"]);
        assert_eq!(names.len(), 3);
        assert_eq!(duplicates, 0);
        assert!(names.holds(b"\x03com\x07example\x03ads"));
        assert!(names.holds(b"\x03net\x07example"));
        assert!(names.holds(b"\x03com"));
        assert!(!names.holds(b"\x03com\x07example"));
        assert!(!names.holds(b"\x03org"));
    }

    /// The names come out sorted, because the search depends on it.
    #[test]
    fn the_names_are_stored_in_order() {
        let (names, _) = set(&["zzz.example.com", "aaa.example.com", "example.com"]);
        let stored: Vec<Vec<u8>> = names.iter().map(<[u8]>::to_vec).collect();
        let mut sorted = stored.clone();
        sorted.sort();
        assert_eq!(stored, sorted);
        assert_eq!(stored.len(), 3);
    }

    /// One name twice is one rule, and the second one is counted.
    #[test]
    fn a_repeat_is_dropped_and_counted() {
        let (names, duplicates) = set(&["ads.example.com", "ads.example.com", "example.net"]);
        assert_eq!(names.len(), 2);
        assert_eq!(duplicates, 1);
        assert!(names.holds(b"\x03com\x07example\x03ads"));
    }

    /// The offsets carry the sentinel, so the last name has an end.
    #[test]
    fn the_last_name_has_an_end() {
        let (names, _) = set(&["a.com", "b.com"]);
        assert_eq!(names.get(1), Some(b"\x03com\x01b".as_slice()));
        assert_eq!(names.get(2), None);
    }

    /// A search over a set of many names finds each one and refuses the names between
    /// them. A binary search that is off by one fails this.
    #[test]
    fn every_name_in_a_large_set_is_found_and_no_other_is() {
        let mut building = Building::new();
        let mut wanted = Vec::new();
        for at in 0..5_000u32 {
            let text = format!("n{at:05}.example.com");
            let name = Name::new(text.as_bytes()).expect("a name");
            building.add(name.encoded()).expect("room for it");
            wanted.push(name);
        }
        let (names, duplicates) = building.build();
        assert_eq!(duplicates, 0);
        assert_eq!(names.len(), 5_000);

        for name in &wanted {
            assert!(names.holds(name.encoded()), "{name} is not in the set");
        }
        for at in 0..5_000u32 {
            let missing = format!("m{at:05}.example.com");
            let name = Name::new(missing.as_bytes()).expect("a name");
            assert!(!names.holds(name.encoded()), "{name} is in the set");
        }
    }

    #[test]
    fn the_bytes_are_reported_for_the_names_and_the_offsets() {
        let (names, _) = set(&["a.com"]);
        // `\x03com\x01a` is 6 bytes, and two offsets are 8.
        assert_eq!(names.bytes(), 6 + 8);
    }
}
