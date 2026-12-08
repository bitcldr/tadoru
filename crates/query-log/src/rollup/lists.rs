//! The top lists of an hour and of a UTC day: their keys in their order, their bound of a frame,
//! and the merge of the hourly lists of a day into its daily lists.
//!
//! A list holds at most [`LIST_KEYS`] keys, and the frame of the three lists of a period at most
//! [`LIST_BYTES`], its header counted. Where the keys do not fit, the list holds the most that fit,
//! the rest go to `other`, and it no longer holds every key.

use std::collections::HashMap;

use crate::Column;
use crate::frame::{self, Body, DailyLists, Entry, HourlyLists, List, TopLists};

/// The most keys of a list.
pub const LIST_KEYS: usize = 1000;

/// The most bytes of a frame of lists, its header counted.
pub const LIST_BYTES: usize = 32 << 10;

/// A list that owns its keys: the keys by count down and then by key, each with its count and its
/// blocked count, the count of the rest, and whether it held every key of its period.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OwnedList {
    pub entries: Vec<(Box<str>, u64, u64)>,
    pub other: u64,
    pub whole: bool,
}

/// The three lists of a period, owned.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OwnedLists {
    pub names: OwnedList,
    pub clients: OwnedList,
    pub blocked: OwnedList,
}

impl OwnedList {
    /// The list as a frame holds it.
    #[must_use]
    pub fn view(&self) -> List<'_> {
        List {
            entries: self
                .entries
                .iter()
                .map(|(key, count, blocked)| Entry {
                    key,
                    count: *count,
                    blocked: *blocked,
                })
                .collect(),
            other: self.other,
            whole: self.whole,
        }
    }

    /// The list of a frame, owned.
    #[must_use]
    pub fn of(list: &List<'_>) -> Self {
        Self {
            entries: list
                .entries
                .iter()
                .map(|entry| (entry.key.into(), entry.count, entry.blocked))
                .collect(),
            other: list.other,
            whole: list.whole,
        }
    }

    /// Take every key out, as a purge does: their counts go to `other`, and the list no longer
    /// holds every key of its period. A list with no key stays as it is, as the purge of an hour
    /// does, so a day says the same whether its purge came before or after a seal.
    pub fn purge(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        let keys: u64 = self
            .entries
            .drain(..)
            .fold(0u64, |sum, (_, count, _)| sum.saturating_add(count));
        self.other = self.other.saturating_add(keys);
        self.whole = false;
    }

    /// Keep the first `keep` keys, and count the rest in `other`.
    fn cut(&mut self, keep: usize) {
        if self.entries.len() <= keep {
            return;
        }
        let rest: u64 = self.entries[keep..]
            .iter()
            .fold(0u64, |sum, (_, count, _)| sum.saturating_add(*count));
        self.entries.truncate(keep);
        self.other = self.other.saturating_add(rest);
        self.whole = false;
    }
}

impl OwnedLists {
    /// The lists as a frame holds them.
    #[must_use]
    pub fn view(&self) -> TopLists<'_> {
        TopLists {
            names: self.names.view(),
            clients: self.clients.view(),
            blocked: self.blocked.view(),
        }
    }

    /// The lists of a frame, owned.
    #[must_use]
    pub fn of(lists: &TopLists<'_>) -> Self {
        Self {
            names: OwnedList::of(&lists.names),
            clients: OwnedList::of(&lists.clients),
            blocked: OwnedList::of(&lists.blocked),
        }
    }

    /// Take the keys of `column` out, as a purge does: the names and the blocked names, or the
    /// clients.
    pub fn purge(&mut self, column: Column) {
        match column {
            Column::Name => {
                self.names.purge();
                self.blocked.purge();
            }
            Column::Client => self.clients.purge(),
        }
    }

    fn cut(&mut self, keep: usize) {
        for list in [&mut self.names, &mut self.clients, &mut self.blocked] {
            list.cut(keep);
        }
    }

    fn longest(&self) -> usize {
        [&self.names, &self.clients, &self.blocked]
            .iter()
            .map(|list| list.entries.len())
            .max()
            .unwrap_or(0)
    }
}

/// `lists` of the hour that starts at `hour`, cut to the most keys of each that fit in a frame of
/// [`LIST_BYTES`].
#[must_use]
pub fn fit_hourly(hour: i64, lists: OwnedLists) -> OwnedLists {
    fit(lists, |lists| {
        Body::HourlyLists(Box::new(HourlyLists {
            hour,
            lists: lists.view(),
        }))
    })
}

/// The hours of a day that its daily lists miss and that they name, and the first hour of the
/// store, as a daily lists frame holds them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DayHours {
    pub missing: u32,
    pub named: [u32; 3],
    pub origin: Option<i64>,
}

/// `lists` of the day that starts at `day`, with `hours`, cut as [`fit_hourly`] cuts them.
#[must_use]
pub fn fit_daily(day: i64, hours: DayHours, lists: OwnedLists) -> OwnedLists {
    fit(lists, |lists| daily_body(day, hours, lists))
}

/// The daily lists frame of `lists` of the day that starts at `day`, with `hours`.
#[must_use]
pub fn daily_body(day: i64, hours: DayHours, lists: &OwnedLists) -> Body<'_> {
    Body::DailyLists(Box::new(DailyLists {
        day,
        missing: hours.missing,
        named: hours.named,
        origin: hours.origin,
        lists: lists.view(),
    }))
}

/// `lists` with the most keys, the same count in each list at most, whose frame of `body` fits in
/// [`LIST_BYTES`]. A frame that cannot be written does not fit, and lists of no key always fit.
fn fit(lists: OwnedLists, body: impl for<'l> Fn(&'l OwnedLists) -> Body<'l>) -> OwnedLists {
    let fits = |lists: &OwnedLists| {
        frame::write(0, &body(lists)).is_ok_and(|frame| frame.len() <= LIST_BYTES)
    };
    if fits(&lists) {
        return lists;
    }
    // The size grows with the keys: find the most keys that fit, each try a cut of the whole.
    let (mut fit, mut over) = (0, lists.longest());
    while over - fit > 1 {
        let middle = fit + (over - fit) / 2;
        let mut tried = lists.clone();
        tried.cut(middle);
        match fits(&tried) {
            true => fit = middle,
            false => over = middle,
        }
    }
    let mut kept = lists;
    kept.cut(fit);
    kept
}

/// The daily lists of the hourly lists of a day: each key with the sum of its counts and of its
/// blocked counts, the rest in `other`, and whole where every hourly list was whole and no key was
/// cut.
#[must_use]
pub fn daily(hours: &[&OwnedLists]) -> OwnedLists {
    let merge = |pick: fn(&OwnedLists) -> &OwnedList| {
        let mut sums: HashMap<&str, (u64, u64)> = HashMap::new();
        let (mut other, mut whole) = (0u64, true);
        for lists in hours {
            let list = pick(lists);
            for (key, count, blocked) in &list.entries {
                let sum = sums.entry(key).or_default();
                sum.0 = sum.0.saturating_add(*count);
                sum.1 = sum.1.saturating_add(*blocked);
            }
            other = other.saturating_add(list.other);
            whole &= list.whole;
        }
        let mut entries: Vec<(Box<str>, u64, u64)> = sums
            .into_iter()
            .map(|(key, (count, blocked))| (key.into(), count, blocked))
            .collect();
        entries.sort_unstable_by(|one, two| two.1.cmp(&one.1).then_with(|| one.0.cmp(&two.0)));
        let mut list = OwnedList {
            entries,
            other,
            whole,
        };
        list.cut(LIST_KEYS);
        list
    };
    OwnedLists {
        names: merge(|lists| &lists.names),
        clients: merge(|lists| &lists.clients),
        blocked: merge(|lists| &lists.blocked),
    }
}
