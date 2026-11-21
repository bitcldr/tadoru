//! The cursor of the query log: pages that give each row once, in both directions
//! (`docs/10-web-console/06-query-log.md`, "The cursor").

use std::net::IpAddr;

use rusqlite::OptionalExtension;
use rusqlite::types::Value;

use super::filter::{Filter, Sql};
use super::{QueryRow, Reader, read_query_row};
use crate::error::StoreError;

/// The target of the events here. It is fixed, so that a move of the module keeps the target that
/// `manual/observability.md` names.
const TARGET: &str = "state::telemetry::page";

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

/// The column that a page sorts its rows by (`06-query-log.md`, "The sort").
///
/// Each one has a key that orders every row once: `(at, id)` for `Time`, and
/// `(elapsed_us, at, id)` for `Duration`. Neither column changes after the write, so a row keeps
/// its place in the order across the pages of a walk. A column that a redaction clears could not
/// promise that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    /// The time the query arrived, along the index of the filter.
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
    /// The order of [`Reader::filtered`] and of every page before the sort.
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

    /// The place before every row of `order`, under `ceiling`: the start of a first read.
    const fn first(order: Order, ceiling: i64) -> Self {
        let end = match order.direction {
            Direction::Descending => i64::MAX,
            Direction::Ascending => i64::MIN,
        };
        Self {
            order,
            value: end,
            at: end,
            id: end,
            ceiling,
        }
    }

    /// The same place, with a time sort's `value` read from `at`, so a caller's `value` there
    /// cannot move the walk.
    const fn canonical(self) -> Self {
        match self.order.sort {
            Sort::Time => Self {
                value: self.at,
                ..self
            },
            Sort::Duration => self,
        }
    }

    /// The position of `edge`, a row of this walk, in the same order and under the same ceiling.
    const fn at_edge(self, edge: Edge) -> Self {
        Self {
            value: edge.value,
            at: edge.at,
            id: edge.id,
            ..self
        }
    }
}

/// A row as the log holds it, with the identifier that the database never gives twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logged {
    pub id: i64,
    pub row: QueryRow,
}

/// What one page answered.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// How many rows were dropped inside `from..=to`, as [`Reader::between`] counts them.
    pub dropped_in_range: u64,
    /// How many rows this page passed over because this build cannot read them, such as a row of
    /// a kind that a newer build wrote. The cursors still move past them.
    pub unreadable: u64,
}

/// The columns of [`read_query_row`], and `id` after them.
const COLUMNS: &str = "at, client, name, qtype, rcode, answers, elapsed_us, source, upstream,
    dnssec, block_group, block_list, block_rule, block_name, chain, policy, client_name,
    block_origin, extended_errors, via, kind, client_group, path, transport, authoritative, id";

impl Filter {
    /// Whether a page of this filter, range, order and cursor can read many rows that it does
    /// not give, because a condition is outside the seek of its walk, or the walk sorts its range
    /// whole (`06-query-log.md`, "The filters"). The route gives such a read one of two places.
    ///
    /// | Cursor   | Sort     | No place where                                             |
    /// | -------- | -------- | ---------------------------------------------------------- |
    /// | none     | time     | the filter is empty, `name` alone or `client` alone        |
    /// | none     | duration | never                                                      |
    /// | `Before` | either   | never                                                      |
    /// | `After`  | either   | the filter is empty, `from` is 0 or less and `to` the most |
    ///
    /// The first page along time seeks its range and the key of its index, in both directions.
    /// A `Before` comes from the caller, and its ceiling is checked on each row, not sought: a
    /// ceiling far below its place passes over every row above it (review RL-A-001). The walk by
    /// duration seeks no filter, and a small range is read whole and sorted. The newer walk seeks
    /// `id` alone, so it reads every other condition on the rows past `after`, and those can be
    /// every row: a cursor past the sequence starts again from the first, so its value says
    /// nothing. Only a damaged file holds a time below 0, so a `from` of 0 or less keeps every
    /// row. A deep page seeks its place inside the rows of one millisecond too (task 22b of
    /// `04-logs-and-stats.md`).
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

impl Reader {
    /// One page of the rows of `from..=to`, for one client or every client, from `cursor`. The
    /// page of [`Reader::filtered`] with `client` as its one filter.
    pub fn page(
        &self,
        from: i64,
        to: i64,
        client: Option<IpAddr>,
        cursor: Cursor,
        limit: usize,
    ) -> Result<Page, StoreError> {
        let filter = Filter {
            client,
            ..Filter::default()
        };
        self.filtered(from, to, &filter, cursor, limit)
    }

    /// One page of the rows of `from..=to` that `filter` matches, from `cursor`.
    ///
    /// Each row comes once across the pages of one walk, while the writer adds rows and prunes
    /// them. The older walk holds `id <= ceiling`, and the newer reads take `id > after`, and no
    /// later row gets an `id` at or below a ceiling, because `AUTOINCREMENT` gives no `id` twice
    /// and the one writer commits its batches in order. A row that pruning removed between two
    /// reads is not in the second one.
    ///
    /// A cursor past the largest `id` that this log ever gave comes from another log: the log made
    /// again from nothing, or an older backup restored. No row of this log had that `id`, so the
    /// read starts again, as `Newest` for the older walk and from the first row for the newer one.
    /// `limit` reads as 1 to [`MAX_PAGE`], and counts the rows that this build cannot read too. A
    /// position whose row is gone still bounds the walk.
    ///
    /// One page reads at most [`MAX_EXAMINED`] rows along its index, matched or not. Where it
    /// stops there, it answers the rows it found and a cursor at the place it reached.
    pub fn filtered(
        &self,
        from: i64,
        to: i64,
        filter: &Filter,
        cursor: Cursor,
        limit: usize,
    ) -> Result<Page, StoreError> {
        self.sorted(from, to, filter, Order::NEWEST_FIRST, cursor, limit)
    }

    /// One page of the rows of `from..=to` that `filter` matches, in `order`, from `cursor`
    /// (`06-query-log.md`, "The sort"). The rules of [`Reader::filtered`] hold in every order.
    ///
    /// A `Before` position of another order is refused, because its place means nothing in this
    /// one. An `After` is an `id`, the same in every order: the newer read takes the rows past
    /// it, and only their order on the page follows `order`.
    ///
    /// A time sort walks the index of the filter. A duration sort reads a range whole and sorts
    /// it where the index of the filter holds half of [`MAX_EXAMINED`] entries of it or fewer,
    /// count included in the bound. A larger range walks `queries_by_duration`, and the range and
    /// every filter apply inside the walk. Its bound counts every entry that it reads, those
    /// outside the range too, so such a range in a larger log can give a page with few rows, or
    /// none, and a `before`. Each such page moves the walk past the entries that it read, so a
    /// walk of `before` cursors reaches every row and ends.
    pub fn sorted(
        &self,
        from: i64,
        to: i64,
        filter: &Filter,
        order: Order,
        cursor: Cursor,
        limit: usize,
    ) -> Result<Page, StoreError> {
        self.walked(Range { from, to }, filter, order, cursor, limit, BOUND)
    }

    /// The page of [`Reader::filtered`] under a bound of the test's own.
    #[cfg(test)]
    fn bounded(
        &self,
        from: i64,
        to: i64,
        filter: &Filter,
        cursor: Cursor,
        limit: usize,
        bound: Bound,
    ) -> Result<Page, StoreError> {
        let range = Range { from, to };
        self.walked(range, filter, Order::NEWEST_FIRST, cursor, limit, bound)
    }

    fn walked(
        &self,
        range: Range,
        filter: &Filter,
        order: Order,
        cursor: Cursor,
        limit: usize,
        bound: Bound,
    ) -> Result<Page, StoreError> {
        if let Cursor::Before(position) = cursor
            && position.order != order
        {
            return Err(StoreError::Refused {
                problem: String::from("the cursor is of another order: start again without it"),
            });
        }
        let Range { from, to } = range;
        let limit = limit.clamp(1, MAX_PAGE);
        // One snapshot for the ids, the rows and the drops, as `between` takes it.
        let snapshot = self
            .connection
            .unchecked_transaction()
            .map_err(|error| failed(&error))?;
        let (newest, given): (i64, i64) = self
            .connection
            .query_row(
                "SELECT COALESCE((SELECT MAX(id) FROM queries), 0),
                        COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'queries'), 0)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|error| failed(&error))?;
        // Where a table is copied by hand, the sequence can be behind its rows.
        let given = given.max(newest);

        let (mut read, before, after) = match cursor {
            Cursor::After(after) => {
                let after = if after > given { 0 } else { after };
                let (mut read, reached) =
                    self.walk(Walk::Newer { after }, range, filter, limit, bound)?;
                let after = match reached {
                    Reached::Full => {
                        read.truncate(limit);
                        read.last().map_or(after, |last| last.edge.id)
                    }
                    Reached::Bound(edge) => edge.id,
                    // Every row past `after` came, so the next read starts at the last id given.
                    Reached::End => given,
                };
                (read, None, after)
            }
            Cursor::Newest | Cursor::Before(_) => {
                let start = match cursor {
                    Cursor::Before(position) if position.ceiling <= given => position.canonical(),
                    _ => Position::first(order, given),
                };
                let (mut read, reached) =
                    self.walk(Walk::Older(start), range, filter, limit, bound)?;
                let before = match reached {
                    Reached::Full => {
                        read.truncate(limit);
                        read.last().map(|last| start.at_edge(last.edge))
                    }
                    Reached::Bound(edge) => Some(start.at_edge(edge)),
                    Reached::End => None,
                };
                (read, before, start.ceiling)
            }
        };
        let key = |entry: &Read| match order.sort {
            Sort::Time => (entry.edge.at, entry.edge.at, entry.edge.id),
            Sort::Duration => (entry.elapsed_us, entry.edge.at, entry.edge.id),
        };
        match order.direction {
            Direction::Descending => read.sort_by_key(|entry| std::cmp::Reverse(key(entry))),
            Direction::Ascending => read.sort_by_key(key),
        }
        let mut rows = Vec::with_capacity(read.len());
        let mut unreadable = 0;
        for Read { edge, row, .. } in read {
            let id = edge.id;
            match row {
                Ok(row) => rows.push(Logged { id, row }),
                Err(error) => {
                    tracing::debug!(target: TARGET, id, %error, "passed over a query log row");
                    unreadable += 1;
                }
            }
        }
        let dropped_in_range = super::dropped_in(&self.connection, from, to)?;
        drop(snapshot);
        Ok(Page {
            rows,
            before,
            after,
            caught_up: after >= newest,
            limit,
            dropped_in_range,
            unreadable,
        })
    }

    /// Up to `limit + 1` matching rows of one direction, so the caller knows whether more are
    /// left, in steps of up to `bound.step` rows and `bound.most` rows at most.
    ///
    /// The first step reads `limit + 1` rows, and `bound.first` at least, so a page that every row
    /// matches reads about its own rows. Each step after it is twice the one before, up to
    /// `bound.step`. A step first finds its far end with a read of the index alone: the row that
    /// many rows along. Then it reads the matching rows between its two ends. A `LIMIT` alone
    /// cannot bound the rows that SQLite reads for a filter that no index serves, and a progress
    /// handler that stops a statement cannot say where it stopped.
    fn walk(
        &self,
        mut walk: Walk,
        range: Range,
        filter: &Filter,
        limit: usize,
        bound: Bound,
    ) -> Result<(Vec<Read>, Reached), StoreError> {
        let mut found = Vec::new();
        let mut examined = 0;
        // A duration sort reads a small range whole first. The count is charged to the bound, so
        // the walk of the index past it has what is left.
        if let Walk::Older(start) = walk
            && start.order.sort == Sort::Duration
        {
            let counted = self.counted(range, filter, bound.window)?;
            if counted <= bound.window {
                return self.window(start, range, filter, limit, counted, bound);
            }
            examined = counted;
        }
        let mut size = (limit + 1).max(bound.first).min(bound.step);
        let sort = match walk {
            Walk::Older(position) => position.order.sort,
            Walk::Newer { .. } => Sort::Time,
        };
        loop {
            // One entry at least, so a page that the count left no room moves on.
            let step = size.min(bound.most.saturating_sub(examined)).max(1);
            size = size.saturating_mul(2).min(bound.step);
            let edge = edge(walk, range, filter, step);
            let edge = self
                .connection
                .prepare_cached(&edge.text)
                .and_then(|mut statement| {
                    statement
                        .query_row(rusqlite::params_from_iter(&edge.values), |row| {
                            Ok(match sort {
                                Sort::Time => Edge {
                                    value: row.get(0)?,
                                    at: row.get(0)?,
                                    id: row.get(1)?,
                                },
                                Sort::Duration => Edge {
                                    value: row.get(0)?,
                                    at: row.get(1)?,
                                    id: row.get(2)?,
                                },
                            })
                        })
                        .optional()
                })
                .map_err(|error| failed(&error))?;
            let between = rows(walk, edge, range, filter);
            let mut statement = self
                .connection
                .prepare_cached(&between.text)
                .map_err(|error| failed(&error))?;
            let mut matching = statement
                .query(rusqlite::params_from_iter(&between.values))
                .map_err(|error| failed(&error))?;
            while let Some(row) = matching.next().map_err(|error| failed(&error))? {
                if !filter.keeps(row).map_err(|error| failed(&error))? {
                    continue;
                }
                found.push(read_row(row, sort).map_err(|error| failed(&error))?);
                if found.len() > limit {
                    return Ok((found, Reached::Full));
                }
            }
            let Some(edge) = edge else {
                return Ok((found, Reached::End));
            };
            examined += step;
            if examined >= bound.most {
                return Ok((found, Reached::Bound(edge)));
            }
            walk = match walk {
                Walk::Older(position) => Walk::Older(position.at_edge(edge)),
                Walk::Newer { .. } => Walk::Newer { after: edge.id },
            };
        }
    }

    /// How many entries the index of the filter holds in the range, read from the index alone,
    /// and `window + 1` at most.
    fn counted(&self, range: Range, filter: &Filter, window: usize) -> Result<usize, StoreError> {
        let count = window_count(range, filter, window);
        let counted: i64 = self
            .connection
            .prepare_cached(&count.text)
            .and_then(|mut statement| {
                statement.query_row(rusqlite::params_from_iter(&count.values), |row| row.get(0))
            })
            .map_err(|error| failed(&error))?;
        Ok(usize::try_from(counted).unwrap_or(usize::MAX))
    }

    /// Up to `limit + 1` matching rows past `start` in a duration sort, from a range whose index
    /// holds `counted` entries, which SQLite reads whole and sorts. It keeps `limit + 1` rows in
    /// its sorter, so the memory is one page.
    ///
    /// Each run reads `counted` entries, charged to the bound beside the count. Where `subtree`
    /// passes over rows that SQL kept, the next run starts past the last row read. Where the
    /// bound leaves no room for one more run, the walk stops at that row, which every row before
    /// it in the order has passed.
    fn window(
        &self,
        mut start: Position,
        range: Range,
        filter: &Filter,
        limit: usize,
        counted: usize,
        bound: Bound,
    ) -> Result<(Vec<Read>, Reached), StoreError> {
        let mut found = Vec::new();
        let mut examined = counted;
        loop {
            examined += counted;
            let wanted = limit + 1 - found.len();
            let sorted = window_rows(start, range, filter, wanted);
            let mut statement = self
                .connection
                .prepare_cached(&sorted.text)
                .map_err(|error| failed(&error))?;
            let mut matching = statement
                .query(rusqlite::params_from_iter(&sorted.values))
                .map_err(|error| failed(&error))?;
            let (mut taken, mut last) = (0, None);
            while let Some(row) = matching.next().map_err(|error| failed(&error))? {
                taken += 1;
                let read = read_row(row, Sort::Duration).map_err(|error| failed(&error))?;
                last = Some(read.edge);
                if filter.keeps(row).map_err(|error| failed(&error))? {
                    found.push(read);
                    if found.len() > limit {
                        return Ok((found, Reached::Full));
                    }
                }
            }
            // Fewer than asked for: every row of the range past `start` came.
            let Some(last) = last.filter(|_| taken == wanted) else {
                return Ok((found, Reached::End));
            };
            if examined + counted > bound.most {
                return Ok((found, Reached::Bound(last)));
            }
            start = start.at_edge(last);
        }
    }
}

/// The count of a small range: its entries in the index of the filter, read from the index alone,
/// `window + 1` at most. The window reads the same entries, so the count bounds its read.
fn window_count(range: Range, filter: &Filter, window: usize) -> Sql {
    let along = filter.along();
    let mut sql = Sql::new(&format!(
        "SELECT COUNT(*) FROM (SELECT 1 FROM queries INDEXED BY {} WHERE at >= ? AND at <= ?",
        along.index()
    ));
    sql.values.extend([range.from, range.to].map(Value::from));
    if let Some((key, value)) = filter.key(along) {
        sql.and(key, [value]);
    }
    sql.push(" LIMIT ?)");
    sql.values.push(Value::from(
        i64::try_from(window).unwrap_or(i64::MAX).saturating_add(1),
    ));
    sql
}

/// The rows of a small range past `start` in a duration sort, along the index of the filter,
/// which SQLite sorts by the key, `wanted` at most.
fn window_rows(start: Position, range: Range, filter: &Filter, wanted: usize) -> Sql {
    let mut sql = Sql::new(&format!(
        "SELECT {COLUMNS} FROM queries INDEXED BY {} WHERE at >= ? AND at <= ? AND id <= ? AND {}",
        filter.along().index(),
        past(start)
    ));
    sql.values.extend(
        [
            range.from,
            range.to,
            start.ceiling,
            start.value,
            start.at,
            start.id,
        ]
        .map(Value::from),
    );
    filter.conditions(&mut sql);
    sql.push(&format!(" ORDER BY {} LIMIT ?", key_order(start.order)));
    sql.values
        .push(Value::from(i64::try_from(wanted).unwrap_or(i64::MAX)));
    sql
}

/// The far end of one step: the row `step` rows along the walk's index from where the step
/// starts, read from the index alone. Rows above the ceiling count, because they are read too.
///
/// The older walk names its index, so its order is the order of the index and no sort runs:
/// `queries_by_time` holds `(at, id)`, `queries_by_client` `(client, at, id)` and
/// `queries_by_name` `(name, at, id)`. Its upper end is one comparison of row values on
/// `(at, id)`, at the smaller of `to` and the position. With two upper ends, SQLite starts the
/// range at `to`, and a deep page reads every row above its position.
///
/// The newer walk reads the primary key from `after`, and says so: with a range of `at`, SQLite
/// takes `queries_by_time` and sorts the rows by `id`, which reads every row of the range for a
/// poll that wants the few written since.
fn edge(walk: Walk, range: Range, filter: &Filter, step: usize) -> Sql {
    let offset = Value::from(i64::try_from(step.saturating_sub(1)).unwrap_or(i64::MAX));
    match walk {
        Walk::Older(start) if start.order.sort == Sort::Duration => {
            let mut sql = Sql::new(&format!(
                "SELECT elapsed_us, at, id FROM queries INDEXED BY {DURATION_INDEX} WHERE {}",
                past(start)
            ));
            sql.values
                .extend([start.value, start.at, start.id].map(Value::from));
            sql.push(&format!(
                " ORDER BY {} LIMIT 1 OFFSET ?",
                key_order(start.order)
            ));
            sql.values.push(offset);
            sql
        }
        Walk::Older(start) if start.order.direction == Direction::Ascending => {
            let along = filter.along();
            let mut sql = Sql::new(&format!(
                "SELECT at, id FROM queries INDEXED BY {} WHERE at <= ?",
                along.index()
            ));
            sql.values.push(Value::from(range.to));
            newer_lower(&mut sql, start, range);
            if let Some((key, value)) = filter.key(along) {
                sql.and(key, [value]);
            }
            sql.push(" ORDER BY at, id LIMIT 1 OFFSET ?");
            sql.values.push(offset);
            sql
        }
        Walk::Older(start) => {
            let along = filter.along();
            let mut sql = Sql::new(&format!(
                "SELECT at, id FROM queries INDEXED BY {} WHERE at >= ?",
                along.index()
            ));
            sql.values.push(Value::from(range.from));
            older_upper(&mut sql, start, range);
            if let Some((key, value)) = filter.key(along) {
                sql.and(key, [value]);
            }
            sql.push(" ORDER BY at DESC, id DESC LIMIT 1 OFFSET ?");
            sql.values.push(offset);
            sql
        }
        Walk::Newer { after } => {
            let mut sql = Sql::new(
                "SELECT at, id FROM queries NOT INDEXED WHERE id > ? ORDER BY id LIMIT 1 OFFSET ?",
            );
            sql.values.extend([Value::from(after), offset]);
            sql
        }
    }
}

/// The matching rows of one step, between where it starts and its far end, or to the end of the
/// range where the step has no far end. Every filter is a fixed fragment with bound values.
fn rows(walk: Walk, edge: Option<Edge>, range: Range, filter: &Filter) -> Sql {
    match walk {
        Walk::Older(start) if start.order.sort == Sort::Duration => {
            let mut sql = Sql::new(&format!(
                "SELECT {COLUMNS} FROM queries INDEXED BY {DURATION_INDEX} WHERE {}",
                past(start)
            ));
            sql.values
                .extend([start.value, start.at, start.id].map(Value::from));
            // The far end is in the step. Without one, the step reads to the end of the index.
            if let Some(edge) = edge {
                let within = match start.order.direction {
                    Direction::Descending => ">=",
                    Direction::Ascending => "<=",
                };
                sql.and(
                    &format!("(elapsed_us, at, id) {within} (?, ?, {ID})"),
                    [edge.value, edge.at, edge.id].map(Value::from),
                );
            }
            sql.and(
                "at >= ? AND at <= ? AND id <= ?",
                [range.from, range.to, start.ceiling].map(Value::from),
            );
            filter.conditions(&mut sql);
            sql.push(&format!(" ORDER BY {}", key_order(start.order)));
            sql
        }
        Walk::Older(start) if start.order.direction == Direction::Ascending => {
            // The far end is in the step, and the place where the next step starts above it.
            let upper = edge.unwrap_or(Edge {
                value: range.to,
                at: range.to,
                id: i64::MAX,
            });
            // The far end is a comparison of row values too, so the step stops at it, and does
            // not pass over the rest of its millisecond.
            let mut sql = Sql::new(&format!(
                "SELECT {COLUMNS} FROM queries INDEXED BY {} WHERE (at, id) <= (?, {ID})",
                filter.along().index()
            ));
            sql.values.extend([upper.at, upper.id].map(Value::from));
            newer_lower(&mut sql, start, range);
            sql.and("id <= ?", [Value::from(start.ceiling)]);
            filter.conditions(&mut sql);
            sql.push(" ORDER BY at, id");
            sql
        }
        Walk::Older(start) => {
            // The far end is in the step, and the place where the next step starts below it.
            let lower = edge.unwrap_or(Edge {
                value: range.from,
                at: range.from,
                id: i64::MIN,
            });
            let mut sql = Sql::new(&format!(
                "SELECT {COLUMNS} FROM queries INDEXED BY {} WHERE (at, id) >= (?, {ID})",
                filter.along().index()
            ));
            sql.values.extend([lower.at, lower.id].map(Value::from));
            older_upper(&mut sql, start, range);
            sql.and("id <= ?", [Value::from(start.ceiling)]);
            filter.conditions(&mut sql);
            sql.push(" ORDER BY at DESC, id DESC");
            sql
        }
        Walk::Newer { after } => {
            let upper = edge.map_or(i64::MAX, |edge| edge.id);
            let mut sql = Sql::new(&format!(
                "SELECT {COLUMNS} FROM queries NOT INDEXED
                 WHERE id > ? AND id <= ? AND at >= ? AND at <= ?"
            ));
            sql.values
                .extend([after, upper, range.from, range.to].map(Value::from));
            filter.conditions(&mut sql);
            sql.push(" ORDER BY id");
            sql
        }
    }
}

/// The upper end of the older walk: strictly below its position, and at `to` at most. Within one
/// millisecond the order goes on by `id`. Below the position's millisecond, every `id` of `to`
/// comes.
///
/// It is one comparison of row values on `(at, id)`, the key of each index of the time walk, so
/// SQLite starts the range at the position itself. A bound on `at` alone, with `id` checked on
/// each entry, starts at the top of the position's millisecond, and a place inside many rows of
/// one millisecond passes over each row above it (task 22b of `04-logs-and-stats.md`).
fn older_upper(sql: &mut Sql, start: Position, range: Range) {
    let (upper, below) = if start.at <= range.to {
        (start.at, start.id)
    } else {
        (range.to, i64::MAX)
    };
    sql.and(
        &format!("(at, id) < (?, {ID})"),
        [upper, below].map(Value::from),
    );
}

/// The lower end of the walk oldest first: strictly above its position, and at `from` at least.
/// It mirrors [`older_upper`], with one comparison of row values, so SQLite starts the range at
/// the position.
fn newer_lower(sql: &mut Sql, start: Position, range: Range) {
    let (lower, above) = if start.at >= range.from {
        (start.at, start.id)
    } else {
        (range.from, i64::MIN)
    };
    sql.and(
        &format!("(at, id) > (?, {ID})"),
        [lower, above].map(Value::from),
    );
}

/// The index of the duration sort. It holds `(elapsed_us, at, id)`, the key of the sort, so the
/// walk reads it in order with no sort, and checks the range on `at` before it reads a row.
const DURATION_INDEX: &str = "queries_by_duration";

/// The rows strictly past `start` in the order of the duration sort, as one comparison of row
/// values, which SQLite reads as a range of the index.
fn past(start: Position) -> String {
    let past = match start.order.direction {
        Direction::Descending => "<",
        Direction::Ascending => ">",
    };
    format!("(elapsed_us, at, id) {past} (?, ?, {ID})")
}

/// The value of `id` in a comparison of row values whose last part is `id`, the rowid that ends
/// each index. The rowid has no collation of its own, and SQLite 3.50 makes the rowid part of the
/// seek only where the comparison names one. Without it, the seek stops at `at`, and reads each
/// entry of that millisecond to check its `id` (task 22b of `04-logs-and-stats.md`). Binary is
/// the collation of the rowid in every index, and it does not change how two integers compare.
const ID: &str = "? COLLATE BINARY";

/// The `ORDER BY` of the duration sort, every part of the key in one direction.
const fn key_order(order: Order) -> &'static str {
    match order.direction {
        Direction::Descending => "elapsed_us DESC, at DESC, id DESC",
        Direction::Ascending => "elapsed_us, at, id",
    }
}

/// How many rows one page reads along its index at most, and in steps of how many.
#[derive(Debug, Clone, Copy)]
struct Bound {
    /// The fewest rows of the first step.
    first: usize,
    /// The most rows of one step.
    step: usize,
    /// The most rows of one page.
    most: usize,
    /// The most entries of a range that a duration sort reads whole and sorts. Half of `most`, so
    /// the count and the read of the range stay within it.
    window: usize,
}

const BOUND: Bound = Bound {
    first: FIRST_STEP,
    step: STEP,
    most: MAX_EXAMINED,
    window: MAX_EXAMINED / 2,
};

/// The fewest rows that the first step of a walk reads.
const FIRST_STEP: usize = 64;

/// The most rows that one step of a walk reads.
const STEP: usize = 4096;

/// The range of `at` that a page asks for.
#[derive(Debug, Clone, Copy)]
struct Range {
    from: i64,
    to: i64,
}

/// The direction of a walk, and where it starts.
#[derive(Debug, Clone, Copy)]
enum Walk {
    Older(Position),
    Newer { after: i64 },
}

/// A row that a walk read along its index, by its place in the order of the walk. `value` is the
/// column of the sort, and `at` again for a time sort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Edge {
    value: i64,
    at: i64,
    id: i64,
}

/// Why a walk stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reached {
    /// More than `limit` rows matched.
    Full,
    /// The walk read every row of its range.
    End,
    /// The walk read [`MAX_EXAMINED`] rows. The cursor goes on from this row, the last that it read.
    Bound(Edge),
}

/// One row that a walk passed, read or not, with the place that the cursors move past.
struct Read {
    /// The place of the row in the walk that read it.
    edge: Edge,
    /// The column of the duration sort, for the order of a page of the newer read too, which
    /// walks `id`.
    elapsed_us: i64,
    row: Result<QueryRow, StoreError>,
}

/// One row of [`COLUMNS`]: `at` is column 0, `elapsed_us` column 6, and `id` column 25.
fn read_row(row: &rusqlite::Row<'_>, sort: Sort) -> rusqlite::Result<Read> {
    let at = row.get(0)?;
    let elapsed_us = row.get(6)?;
    let value = match sort {
        Sort::Time => at,
        Sort::Duration => elapsed_us,
    };
    Ok(Read {
        edge: Edge {
            value,
            at,
            id: row.get(25)?,
        },
        elapsed_us,
        row: read_query_row(row)?,
    })
}

fn failed(error: &rusqlite::Error) -> StoreError {
    StoreError::failed("reading the query log", error)
}

#[cfg(test)]
mod tests;
