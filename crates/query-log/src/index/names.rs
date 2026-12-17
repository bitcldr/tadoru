//! The sorted dictionary of the names of a sealed segment, as a read holds it in the cache: the
//! names in one text, and the end of each, so a read searches it with no allocation of its own.
//! Also the dictionary of the names of the open segment, as the writer publishes it with each
//! snapshot: parts of the same form, which only grow.

use std::collections::HashSet;
use std::sync::Arc;

use crate::frame::{IndexEntry, Row};

/// The names of a sealed segment, each after the one before it, as its trailer holds them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Dictionary {
    text: String,
    /// The end of each name in `text`.
    ends: Vec<u32>,
}

impl Dictionary {
    /// Add `name` after the last one. The trailer that a read loads keeps the names in their
    /// order and within 4 MiB, so an end fits in 32 bits.
    pub(crate) fn push(&mut self, name: &str) {
        self.text.push_str(name);
        self.ends
            .push(u32::try_from(self.text.len()).unwrap_or(u32::MAX));
    }

    /// Give back the spare room of the allocations, before their bytes are charged.
    pub(crate) fn shrink_to_fit(&mut self) {
        self.text.shrink_to_fit();
        self.ends.shrink_to_fit();
    }

    /// The bytes of its allocations.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.text.capacity() + self.ends.capacity() * std::mem::size_of::<u32>()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// The name at `at`, from 0. An empty text past the end.
    #[must_use]
    pub fn get(&self, at: usize) -> &str {
        let start = match at {
            0 => 0,
            _ => self
                .ends
                .get(at - 1)
                .map_or(usize::MAX, |end| *end as usize),
        };
        let end = self.ends.get(at).map_or(0, |end| *end as usize);
        self.text.get(start..end).unwrap_or("")
    }

    /// Whether it holds `name`: a binary search, as the names rise.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        let (mut low, mut high) = (0, self.len());
        while low < high {
            let middle = low + (high - low) / 2;
            match self.get(middle).cmp(name) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return true,
            }
        }
        false
    }
}

/// The dictionary of the names of the open segment, as the writer publishes it with a snapshot:
/// one part for each sync that added names, each part sorted on its own, and the last frame whose
/// names the parts hold. A part never changes once it is published, and each later snapshot of the
/// segment shares it. So a snapshot copies no name, and a snapshot that outlives a seal keeps the
/// parts of its own segment until its read ends. The rule of the seal holds the names of a segment
/// within the bounds of a trailer, so the parts hold as much as one dictionary of the cache.
#[derive(Debug, Clone, Default)]
pub struct OpenNames {
    segment: Option<u64>,
    /// The number of the last frame of the segment whose names the parts hold, of any kind.
    through: Option<u32>,
    parts: Vec<Arc<Dictionary>>,
}

impl OpenNames {
    /// The names of the segment `segment`, which holds no frame yet.
    pub(crate) const fn opened(segment: u64) -> Self {
        Self {
            segment: Some(segment),
            through: None,
            parts: Vec::new(),
        }
    }

    /// The names `sorted` of the segment `segment`, whose last frame is `through`, as one part: a
    /// segment that a start took up again.
    pub(crate) fn whole(segment: u64, sorted: &[&str], through: Option<u32>) -> Self {
        let mut names = Self::opened(segment);
        names.through = through;
        names.push(sorted.iter().copied());
        names
    }

    /// Add `fresh`, the names that the frames up to the frame `through` added to the segment, as
    /// one part.
    pub(crate) fn add(&mut self, mut fresh: Vec<Box<str>>, through: u32) {
        fresh.sort_unstable();
        self.push(fresh.iter().map(AsRef::as_ref));
        self.through = Some(through);
    }

    fn push<'n>(&mut self, names: impl Iterator<Item = &'n str>) {
        let mut part = Dictionary::default();
        names.for_each(|name| part.push(name));
        if !part.is_empty() {
            part.shrink_to_fit();
            self.parts.push(Arc::new(part));
        }
    }

    /// These names, where they are of the segment `segment` and hold the names of its last frame
    /// in `frames`. Else none: a snapshot whose frames the names do not cover reads the frames of
    /// the open segment by their blooms alone.
    pub(crate) fn covering(
        &self,
        segment: Option<u64>,
        frames: &[Arc<[IndexEntry]>],
    ) -> Option<Self> {
        let last = frames
            .iter()
            .rev()
            .find_map(|frames| frames.last())
            .map(|entry| entry.number);
        (segment.is_some() && self.segment == segment && self.through == last).then(|| self.clone())
    }

    /// The parts, each sorted, in the order of their syncs. No name is in two parts.
    pub(crate) fn parts(&self) -> &[Arc<Dictionary>] {
        &self.parts
    }

    /// The count of the names.
    pub(crate) fn len(&self) -> usize {
        self.parts.iter().map(|part| part.len()).sum()
    }

    /// Whether a part holds `name`.
    #[cfg(test)]
    pub(crate) fn contains(&self, name: &str) -> bool {
        self.parts.iter().any(|part| part.contains(name))
    }
}

/// The names of `rows` that `held`, the names of a segment, does not hold, each once: those that a
/// frame of `rows` adds to the dictionary of its segment.
pub(crate) fn fresh_of(held: &HashSet<Box<str>>, rows: &[Row<'_>]) -> Vec<Box<str>> {
    let mut fresh: HashSet<&str> = HashSet::new();
    for name in rows.iter().filter_map(|row| row.name) {
        if !held.contains(name) {
            fresh.insert(name);
        }
    }
    fresh.into_iter().map(Box::from).collect()
}
