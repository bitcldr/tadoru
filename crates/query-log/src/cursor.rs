//! The cursor of the reads of the log: where a page starts, the order of its walk, and what one
//! page answered.

use crate::{Filter, StoredRow};

/// The most rows that one page holds. A larger `limit` reads as this.
pub const MAX_PAGE: usize = 1000;

/// The most rows that one page reads along its index, whether they match or not.
pub const MAX_EXAMINED: usize = 65_536;

/// Where a page starts. One of three, so a read with both `before` and `after` cannot be asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cursor {
    /// A first read: the newest rows, under the ceiling that this read takes.
    Newest,
    /// An older read: the rows past this position, in the order of the walk.
    Before(Position),
    /// A newer read: the rows with an `id` past this one.
    ///
    /// The promise that each row comes once ends at a restore of the query log: a backup can hold
    /// a lower sequence, so a held `after` reads as from another log, and it can see rows of the
    /// restored log again.
    After(i64),
}

/// The column that a page sorts its rows by.
///
/// Each one has a key that orders every row once: `(at, id)` for `Time`, and
/// `(elapsed_us, at, id)` for `Duration`. Neither column changes after the write, so a row keeps
/// its place in the order across the pages of a walk. A column that a redaction clears could not
/// promise that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    /// The time the query arrived, along `queries_by_time`.
    Time,
    /// The time the answer took, along `queries_by_duration`.
    Duration,
}

/// Which way every part of the key of a [`Sort`] runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// The largest key first: the newest, or the slowest and then the newest.
    Descending,
    /// The smallest key first: the oldest, or the fastest and then the oldest.
    Ascending,
}

/// The order of a page. Every part of the key runs one way, so one index serves it with no sort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Order {
    pub sort: Sort,
    pub direction: Direction,
}

impl Order {
    /// The order of every page before the sort: the newest first.
    pub const NEWEST_FIRST: Self = Self {
        sort: Sort::Time,
        direction: Direction::Descending,
    };
}

/// Where a walk in one order stands: the last row that it gave or read, and its ceiling.
///
/// The walk goes in `order`, and holds `id <= ceiling` from its first page on. So a row written
/// since, whatever its key, is left to the newer reads. A page refuses a position of another
/// order, so a cursor is never read under an order that it was not made in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub order: Order,
    /// The value of the column of the sort: `elapsed_us` for [`Sort::Duration`], and `at` again
    /// for [`Sort::Time`], where a page reads `at` alone.
    pub value: i64,
    pub at: i64,
    pub id: i64,
    pub ceiling: i64,
}

impl Position {
    /// A position of the walk newest first, the walk of every page before the sort.
    pub const fn newest_first(at: i64, id: i64, ceiling: i64) -> Self {
        Self {
            order: Order::NEWEST_FIRST,
            value: at,
            at,
            id,
            ceiling,
        }
    }
}

/// A row as the log holds it, with the identifier that the database never gives twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logged {
    pub id: i64,
    pub row: StoredRow,
}

/// What one page answered. Its `Debug` gives the count of its rows and its cursors, never a row.
#[derive(Clone, PartialEq, Eq)]
pub struct Page {
    /// In the order that the page was asked for, a newer read too: newest first by `at` and then
    /// by `id` before the sort.
    pub rows: Vec<Logged>,
    /// Where the walk to older rows goes on. `None` where it reached `from`, and after a newer
    /// read.
    pub before: Option<Position>,
    /// Where the read of newer rows goes on.
    pub after: i64,
    /// Whether `after` is the newest row of the log at this read.
    pub caught_up: bool,
    /// The `limit` that the read used, from 1 to [`MAX_PAGE`].
    pub limit: usize,
    /// How many rows were dropped inside `from..=to`. The log of segments gives 0, and says what
    /// it lost in the gaps of its frames.
    pub dropped_in_range: u64,
    /// How many rows this page passed over because this build cannot read them, such as a row of
    /// a kind that a newer build wrote. The cursors still move past them.
    pub unreadable: u64,
}

impl std::fmt::Debug for Page {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Page")
            .field("rows", &self.rows.len())
            .field("before", &self.before)
            .field("after", &self.after)
            .field("caught_up", &self.caught_up)
            .field("limit", &self.limit)
            .field("dropped_in_range", &self.dropped_in_range)
            .field("unreadable", &self.unreadable)
            .finish()
    }
}

impl Filter {
    /// Whether a page of this filter, range, order and cursor can read many rows that it does
    /// not give, because a condition is outside the seek of its walk, or the walk sorts its range
    /// whole. The route gives such a read one of two places.
    ///
    /// | Cursor   | Sort     | No place where                                             |
    /// | -------- | -------- | ---------------------------------------------------------- |
    /// | none     | time     | the filter is empty                                        |
    /// | none     | duration | never                                                      |
    /// | `Before` | either   | never                                                      |
    /// | `After`  | either   | the filter is empty, `from` is 0 or less and `to` the most |
    ///
    /// The first page along time seeks its range in `queries_by_time`, in both directions, and
    /// checks every filter on each row, `name` and `client` too, since no index holds them. A
    /// `Before` comes from the caller, and its ceiling is checked on each row, not sought: a
    /// ceiling far below its place passes over every row above it. The walk by duration seeks no
    /// filter, and a small range is read whole and sorted. The newer walk seeks `id` alone, so it
    /// reads every other condition on the rows past `after`, and those can be every row: a cursor
    /// past the sequence starts again from the first, so its value says nothing. Only a damaged
    /// file holds a time below 0, so a `from` of 0 or less keeps every row. A deep page seeks its
    /// place inside the rows of one millisecond too.
    pub fn scans(&self, from: i64, to: i64, order: Order, cursor: Cursor) -> bool {
        match cursor {
            Cursor::After(_) => *self != Self::default() || from > 0 || to < i64::MAX,
            Cursor::Before(_) => true,
            Cursor::Newest => match order.sort {
                Sort::Time => self.beyond_key(),
                Sort::Duration => true,
            },
        }
    }
}
