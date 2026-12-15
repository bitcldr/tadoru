//! The sorted dictionary of the names of a sealed segment, as a read holds it in the cache: the
//! names in one text, and the end of each, so a read searches it with no allocation of its own.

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
    #[cfg_attr(
        not(feature = "bench-internals"),
        allow(dead_code, reason = "the benches read it")
    )]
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
