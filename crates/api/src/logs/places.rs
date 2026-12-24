//! The warnings and the errors of the ring, for a report of a bug: the places in the source that
//! logged them, and their text. A place holds nothing of an operator, where the text of a line can.

use std::collections::HashMap;
use std::sync::{Arc, PoisonError};

use serde::Serialize;
use tadoru_core::UnixMillis;

use super::{Entry, Level, LogLevel, Place, Reader, counted};
use crate::unsigned::unsigned_millis;

/// One place that logged a warning or an error, and how often.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct LogPlace {
    /// `warn` or `error`.
    pub level: LogLevel,
    /// The part of the server, such as `tadoru::listeners`.
    pub target: String,
    /// The source file, from the root of the repository. Absent for a line that came through the
    /// `log` crate, and in a build outside of a checkout, such as `cargo install --git`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub file: Option<&'static str>,
    /// The line in `file`. Absent where `file` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub line: Option<u32>,
    /// How many lines of this place the ring holds.
    pub count: u64,
    /// The time of the first of them, in milliseconds since 1970.
    #[schema(value_type = u64)]
    pub first_at_ms: UnixMillis,
    /// The time of the last of them, in milliseconds since 1970.
    #[schema(value_type = u64)]
    pub last_at_ms: UnixMillis,
}

/// The places of the ring at one read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// The places, the one that logged last first.
    pub places: Vec<LogPlace>,
    /// The places that the bound left out, which logged before the others.
    pub left_out: usize,
    /// The time of the oldest line of the ring, of any level, in milliseconds since 1970.
    pub since_ms: Option<UnixMillis>,
}

/// The text of the warnings and the errors of the ring at one read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarningText {
    /// The lines as the log wrote them, with no line end, the oldest first.
    pub lines: Vec<String>,
    /// The lines that the bound left out, which are older than the others.
    pub left_out: usize,
}

/// The warnings and the errors that the ring held at one moment.
#[derive(Debug, Clone)]
pub struct Warnings {
    /// Oldest first.
    entries: Vec<Arc<Entry>>,
    since_ms: Option<u64>,
}

/// The level, the target and the place of a line.
type Key<'a> = (Level, &'a str, Option<Place>);

/// The count, the first and the last time of the lines of one place, and where its newest line is.
type Seen = (u64, u64, u64, usize);

impl Warnings {
    /// The places of these lines, in at most `bound` octets as JSON writes them.
    #[must_use]
    pub fn places(&self, bound: usize) -> Placed {
        let mut found: HashMap<Key<'_>, Seen> = HashMap::new();
        for (at, entry) in self.entries.iter().enumerate() {
            let key = (entry.level(), entry.target(), entry.place());
            let time = entry.at_ms();
            let (count, first, last, newest) = found.entry(key).or_insert((0, time, time, at));
            *count += 1;
            (*first, *last, *newest) = ((*first).min(time), (*last).max(time), at);
        }
        let mut found: Vec<_> = found.into_iter().collect();
        // The order of the ring and not the clock, which can go back. No two places share a line.
        found.sort_by_key(|(_, (.., newest))| std::cmp::Reverse(*newest));
        let all = found.len();
        // One bracket here. Each place counts one more octet, for a comma or the other bracket.
        let mut octets = 1_usize;
        let places: Vec<_> = found
            .into_iter()
            .map(
                |((level, target, place), (count, first, last, _))| LogPlace {
                    level: level.into(),
                    target: target.to_owned(),
                    file: place.map(|place| place.file),
                    line: place.map(|place| place.line),
                    count,
                    first_at_ms: unsigned_millis(first),
                    last_at_ms: unsigned_millis(last),
                },
            )
            .take_while(|place| {
                octets = octets.saturating_add(counted(place) + 1);
                octets <= bound
            })
            .collect();
        Placed {
            left_out: all - places.len(),
            places,
            since_ms: self.since_ms.map(unsigned_millis),
        }
    }

    /// The text of the newest of these lines, in at most `bound` octets as JSON writes them.
    #[must_use]
    pub fn text(&self, bound: usize) -> WarningText {
        // As for the places: one bracket here, and one more octet for each line.
        let mut octets = 1_usize;
        let mut lines: Vec<_> = self
            .entries
            .iter()
            .rev()
            .map(|entry| {
                let line = entry.line();
                String::from_utf8_lossy(line.strip_suffix(b"\n").unwrap_or(line)).into_owned()
            })
            .take_while(|line| {
                octets = octets.saturating_add(counted(line) + 1);
                octets <= bound
            })
            .collect();
        lines.reverse();
        WarningText {
            left_out: self.entries.len() - lines.len(),
            lines,
        }
    }
}

impl Reader {
    /// The warnings and the errors of the ring. It holds the lock of the ring only for the scan, and
    /// allocates nothing under it.
    #[must_use]
    pub fn warnings(&self) -> Warnings {
        // Made before the lock, for as many lines as the ring can hold.
        let mut entries = Vec::with_capacity(self.ring.bounds.lines);
        let held = self
            .ring
            .lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let since_ms = held.entries.front().map(|entry| entry.at_ms());
        entries.extend(
            held.entries
                .iter()
                .filter(|entry| entry.level() <= Level::Warn)
                .map(Arc::clone),
        );
        drop(held);
        Warnings { entries, since_ms }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
