//! The merge of the five ledgers into one list, and the place where a page ends.
//!
//! Inside one ledger the order is that of the writes. Between them the newest head goes first, so a
//! clock that jumped can put two rows of two ledgers in the wrong order, and never two rows of one.
//! A row that the caller cannot view is dropped before it becomes a head, so it moves no other row.

use std::collections::VecDeque;

#[cfg(test)]
mod tests;

/// How many ledgers there are.
pub(super) const LEDGERS: usize = 5;

/// A row as a ledger gives it. `row` is `None` where the caller cannot view it.
#[derive(Debug, Clone)]
pub(super) struct Read<T> {
    /// The place in the order of the writes, from 1.
    pub(super) place: i64,
    pub(super) at: i64,
    pub(super) row: Option<T>,
}

/// Where the next page starts: in each ledger, below this place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Places(pub(super) [i64; LEDGERS]);

impl Places {
    /// Above each row of each ledger.
    pub(super) const TOP: Self = Self([i64::MAX; LEDGERS]);
}

/// What one request can still do.
#[derive(Debug, Clone, Copy)]
pub(super) struct Work {
    /// The most rows that the page gives.
    pub(super) rows: usize,
    /// The most rows that it reads.
    pub(super) reads: usize,
    /// How many rows one read of a ledger takes. The time is looked at between two reads.
    pub(super) chunk: usize,
}

/// One page.
#[derive(Debug)]
pub(super) struct Page<T> {
    pub(super) rows: Vec<T>,
    /// `None` at the end of the audit.
    pub(super) next: Option<Places>,
}

/// One ledger inside a merge.
struct Lane<T> {
    heads: VecDeque<(i64, i64, T)>,
    /// Below this place, nothing was taken.
    taken: i64,
    /// Below this place, nothing was read.
    read: i64,
    ended: bool,
}

/// One page from `from` on. `read` gives at most so many rows of a ledger below a place, the newest
/// write first. `keeps` says which rows the request asks for, and `goes_on` whether there is time for
/// one more read.
///
/// The start of each ledger is fixed before any of them is read on, so a row that comes later stands
/// above each later page, also in a ledger that gave no row yet.
pub(super) fn page<T, E>(
    from: Places,
    work: Work,
    mut read: impl FnMut(usize, i64, usize) -> Result<Vec<Read<T>>, E>,
    keeps: impl Fn(&T) -> bool,
    mut goes_on: impl FnMut() -> bool,
) -> Result<Page<T>, E> {
    let mut lanes = from.0.map(|place| Lane {
        heads: VecDeque::new(),
        taken: place,
        read: place,
        ended: false,
    });
    for (ledger, lane) in lanes.iter_mut().enumerate() {
        if lane.read == i64::MAX {
            let top = read(ledger, lane.read, 1)?;
            lane.ended = top.is_empty();
            lane.read = top.first().map_or(1, |top| top.place.saturating_add(1));
            lane.taken = lane.read;
        }
    }
    let mut left = work.reads;
    let mut rows = Vec::new();
    // A page goes past one row at least, so the pages come to the end however small the work is.
    let mut moved = false;
    loop {
        for (ledger, lane) in lanes.iter_mut().enumerate() {
            while lane.heads.is_empty() && !lane.ended {
                if moved && (left == 0 || !goes_on()) {
                    return Ok(Page {
                        rows,
                        next: Some(places(&lanes)),
                    });
                }
                let wanted = work.chunk.min(left.max(1));
                let chunk = read(ledger, lane.read, wanted)?;
                left = left.saturating_sub(chunk.len());
                lane.ended = chunk.len() < wanted;
                for one in chunk {
                    lane.read = one.place;
                    match one.row {
                        Some(row) => lane.heads.push_back((one.place, one.at, row)),
                        // Nothing that waits stands above it, so the next page starts below it.
                        None if lane.heads.is_empty() => {
                            lane.taken = one.place;
                            moved = true;
                        }
                        None => {}
                    }
                }
            }
        }
        // The first of the newest, so two rows of one time have one order.
        let newest = lanes
            .iter_mut()
            .filter(|lane| !lane.heads.is_empty())
            .reduce(|best, lane| {
                let at = |lane: &Lane<T>| lane.heads.front().map(|(_, at, _)| *at);
                if at(lane) > at(best) { lane } else { best }
            });
        let Some(lane) = newest else {
            return Ok(Page { rows, next: None });
        };
        if rows.len() == work.rows {
            return Ok(Page {
                rows,
                next: Some(places(&lanes)),
            });
        }
        if let Some((place, _, row)) = lane.heads.pop_front() {
            lane.taken = place;
            moved = true;
            if keeps(&row) {
                rows.push(row);
            }
        }
    }
}

fn places<T>(lanes: &[Lane<T>; LEDGERS]) -> Places {
    Places(lanes.each_ref().map(|lane| lane.taken))
}

/// What a cursor was made for: this run of the server, and what the request asks and can view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Scope {
    pub(super) run: u64,
    pub(super) asked: u64,
}

/// Why a cursor is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BadCursor {
    /// It is no text of a cursor.
    Unread,
    /// An earlier run of the server made it.
    Old,
    /// It belongs to another request.
    Other,
}

/// The text of a cursor. It is opaque to a caller, which sends back what the server wrote.
pub(super) fn cursor_text(scope: Scope, places: Places) -> String {
    let places = places.0.map(|place| place.to_string()).join(".");
    format!("v1.{:016x}.{:016x}.{places}", scope.run, scope.asked)
}

/// The places of the cursor `text`, where it belongs to `scope`.
pub(super) fn cursor_of(text: &str, scope: Scope) -> Result<Places, BadCursor> {
    let parts: Vec<&str> = text.split('.').collect();
    let ["v1", run, asked, places @ ..] = parts.as_slice() else {
        return Err(BadCursor::Unread);
    };
    let number = |text: &str| u64::from_str_radix(text, 16).map_err(|_| BadCursor::Unread);
    let (run, asked) = (number(run)?, number(asked)?);
    // The one of an earlier build can have another number of places.
    if run != scope.run {
        return Err(BadCursor::Old);
    }
    let places: [&str; LEDGERS] = places.try_into().map_err(|_| BadCursor::Unread)?;
    let mut read = Places::TOP;
    for (place, text) in read.0.iter_mut().zip(places) {
        *place = text
            .parse()
            .ok()
            .filter(|place| (1..i64::MAX).contains(place))
            .ok_or(BadCursor::Unread)?;
    }
    if asked != scope.asked {
        return Err(BadCursor::Other);
    }
    Ok(read)
}
