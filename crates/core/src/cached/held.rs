//! What a list of cached names says of each name: its types, each with one word for its state. And
//! the search that makes such a list.

use super::Page;
use dns_proto::{Name, RecordType};
use std::fmt::Write as _;

/// The state of one type at a name, as a browse of the name shows its entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldState {
    /// Records, or a denial, inside the time to live.
    Live,
    /// Records, or a denial, past the time to live, and kept for serve-stale.
    Stale,
    /// Asking did not work (RFC 9520 section 3.2), and no stale value stands in for it.
    Failed,
}

/// One type at a name, and its state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldType {
    pub rtype: RecordType,
    pub state: HeldState,
}

/// What the answer cache holds at one name, with no record in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Held {
    /// One per type, in the order of the type number.
    pub types: Vec<HeldType>,
    /// The state of the denial of the whole name, live or stale, where the cache holds one.
    pub does_not_exist: Option<HeldState>,
}

impl Held {
    /// Whether one type of the name, or the denial of the whole name, has `state`.
    pub fn has(&self, state: HeldState) -> bool {
        self.does_not_exist == Some(state) || self.types.iter().any(|held| held.state == state)
    }

    /// Whether a type failed or something is stale: what the counts and the filter of a search
    /// read.
    pub fn is_troubled(&self) -> bool {
        self.has(HeldState::Failed) || self.has(HeldState::Stale)
    }

    pub fn is_empty(&self) -> bool {
        self.types.is_empty() && self.does_not_exist.is_none()
    }
}

/// How many names have a type that failed, and how many hold something stale. A name with both
/// counts in both, once in each.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HeldCounts {
    pub failed: usize,
    pub stale: usize,
}

impl HeldCounts {
    pub fn add(&mut self, held: &Held) {
        self.failed += usize::from(held.has(HeldState::Failed));
        self.stale += usize::from(held.has(HeldState::Stale));
    }
}

/// The state that a search keeps to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trouble {
    Failed,
    Stale,
}

impl Trouble {
    /// The state of a type that this keeps.
    pub fn state(self) -> HeldState {
        match self {
            Self::Failed => HeldState::Failed,
            Self::Stale => HeldState::Stale,
        }
    }
}

/// The text of a search, in lowercase. It is found anywhere in a name in the master file form,
/// which ends in a dot, so `example.com.` finds the names that end so.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchText(String);

impl SearchText {
    /// The most characters of a text: those of the longest name that needs no escape. A name of many
    /// escapes is longer, and a browse of that name shows it.
    pub const LONGEST: usize = 253;

    /// The text, or `None` where it is past [`Self::LONGEST`] or holds a character that the master
    /// file form never writes: a space, a control character, or one outside ASCII. The empty text
    /// is in every name.
    pub fn new(text: &str) -> Option<Self> {
        (text.len() <= Self::LONGEST && text.bytes().all(|byte| byte.is_ascii_graphic()))
            .then(|| Self(text.to_ascii_lowercase()))
    }

    /// Whether the text is in `name`. `buffer` takes the text of the name, so a walk over many
    /// names allocates once.
    pub fn matches(&self, name: &Name<'_>, buffer: &mut String) -> bool {
        if self.0.is_empty() {
            return true;
        }
        buffer.clear();
        // Writing to a `String` does not fail.
        let _ = write!(buffer, "{name}");
        buffer.make_ascii_lowercase();
        buffer.contains(&self.0)
    }
}

/// Which names a search lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Search {
    pub text: SearchText,
    /// Only the names that have this state. Every name that the text finds where it is `None`.
    pub state: Option<Trouble>,
    limit: usize,
    after: Option<Name<'static>>,
}

impl Search {
    /// A page of `limit` names after `after`, or `None` where `limit` is outside 1 to
    /// [`Page::MOST`].
    pub fn new(
        text: SearchText,
        state: Option<Trouble>,
        limit: usize,
        after: Option<Name<'static>>,
    ) -> Option<Self> {
        (1..=Page::MOST).contains(&limit).then_some(Self {
            text,
            state,
            limit,
            after,
        })
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// The name the page starts after, in the canonical order of names.
    pub fn after(&self) -> Option<&Name<'static>> {
        self.after.as_ref()
    }
}

/// One name of a list, and what the answer cache holds at it. A name that only the tailored answers
/// or the zone cuts hold is listed with nothing held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldName {
    pub name: Name<'static>,
    pub held: Held,
}

/// What a search found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    /// One page of the names, in the canonical order of RFC 4034 section 6.1, so the names of one
    /// zone stand together.
    pub names: Vec<HeldName>,
    /// The `after` of the next page, or `None` on the last page.
    pub more: Option<Name<'static>>,
    /// How many names the text finds and the state keeps, over every page.
    pub total: usize,
    /// The counts of the names that the text finds, whatever state the search keeps to.
    pub counts: HeldCounts,
    /// Whether `store_names` is off. Then nothing else is here, because even a count would say
    /// whether a text is in a name.
    pub names_hidden: bool,
}

#[cfg(test)]
#[path = "held_tests.rs"]
mod tests;
