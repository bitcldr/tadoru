//! The cursor of the query log: pages that give each row once, in both directions
//! (`docs/10-web-console/06-query-log.md`, "The cursor").

use std::net::IpAddr;

use rusqlite::OptionalExtension;
use rusqlite::types::Value;

use super::filter::{Filter, Sql};
use super::{QueryRow, Reader, read_query_row};
use crate::error::StoreError;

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

/// Where a walk to older rows stands: the last row that it gave, and its ceiling.
///
/// The walk goes newest first by `at` and then by `id`, and holds `id <= ceiling` from its first
/// page on. So a row written since, whatever its `at`, is left to the newer reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub at: i64,
    pub id: i64,
    pub ceiling: i64,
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
    /// Newest first by `at` and then by `id`, in every direction.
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
    block_origin, extended_errors, via, kind, client_group, id";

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
        self.bounded(from, to, filter, cursor, limit, BOUND)
    }

    fn bounded(
        &self,
        from: i64,
        to: i64,
        filter: &Filter,
        cursor: Cursor,
        limit: usize,
        bound: Bound,
    ) -> Result<Page, StoreError> {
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
        let range = Range { from, to };

        let (mut read, before, after) = match cursor {
            Cursor::After(after) => {
                let after = if after > given { 0 } else { after };
                let (mut read, reached) =
                    self.walk(Walk::Newer { after }, range, filter, limit, bound)?;
                let after = match reached {
                    Reached::Full => {
                        read.truncate(limit);
                        read.last().map_or(after, |last| last.id)
                    }
                    Reached::Bound(edge) => edge.id,
                    // Every row past `after` came, so the next read starts at the last id given.
                    Reached::End => given,
                };
                (read, None, after)
            }
            Cursor::Newest | Cursor::Before(_) => {
                let start = match cursor {
                    Cursor::Before(position) if position.ceiling <= given => position,
                    _ => Position {
                        at: i64::MAX,
                        id: i64::MAX,
                        ceiling: given,
                    },
                };
                let (mut read, reached) =
                    self.walk(Walk::Older(start), range, filter, limit, bound)?;
                let ceiling = start.ceiling;
                let before = match reached {
                    Reached::Full => {
                        read.truncate(limit);
                        read.last().map(|last| Position {
                            at: last.at,
                            id: last.id,
                            ceiling,
                        })
                    }
                    Reached::Bound(edge) => Some(Position {
                        at: edge.at,
                        id: edge.id,
                        ceiling,
                    }),
                    Reached::End => None,
                };
                (read, before, ceiling)
            }
        };
        read.sort_by_key(|entry| std::cmp::Reverse((entry.at, entry.id)));
        let mut rows = Vec::with_capacity(read.len());
        let mut unreadable = 0;
        for Read { id, row, .. } in read {
            match row {
                Ok(row) => rows.push(Logged { id, row }),
                Err(error) => {
                    tracing::debug!(id, %error, "passed over a query log row");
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
        let mut size = (limit + 1).max(bound.first).min(bound.step);
        loop {
            let step = size.min(bound.most - examined);
            size = size.saturating_mul(2).min(bound.step);
            let edge = edge(walk, range, filter, step);
            let edge = self
                .connection
                .prepare_cached(&edge.text)
                .and_then(|mut statement| {
                    statement
                        .query_row(rusqlite::params_from_iter(&edge.values), |row| {
                            Ok(Edge {
                                at: row.get(0)?,
                                id: row.get(1)?,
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
                found.push(read_row(row).map_err(|error| failed(&error))?);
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
                Walk::Older(position) => Walk::Older(Position {
                    at: edge.at,
                    id: edge.id,
                    ceiling: position.ceiling,
                }),
                Walk::Newer { .. } => Walk::Newer { after: edge.id },
            };
        }
    }
}

/// The far end of one step: the row `step` rows along the walk's index from where the step
/// starts, read from the index alone. Rows above the ceiling count, because they are read too.
///
/// The older walk names its index, so its order is the order of the index and no sort runs:
/// `queries_by_time` holds `(at, id)`, `queries_by_client` `(client, at, id)` and
/// `queries_by_name` `(name, at, id)`. Its upper end on `at` is one bound parameter, the smaller of
/// `to` and the position. With two, SQLite starts the range at `to`, and a deep page reads every
/// row above its position.
///
/// The newer walk reads the primary key from `after`, and says so: with a range of `at`, SQLite
/// takes `queries_by_time` and sorts the rows by `id`, which reads every row of the range for a
/// poll that wants the few written since.
fn edge(walk: Walk, range: Range, filter: &Filter, step: usize) -> Sql {
    let offset = Value::from(i64::try_from(step.saturating_sub(1)).unwrap_or(i64::MAX));
    match walk {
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
        Walk::Older(start) => {
            // The far end is in the step, and the place where the next step starts below it.
            let lower = edge.unwrap_or(Edge {
                at: range.from,
                id: i64::MIN,
            });
            let mut sql = Sql::new(&format!(
                "SELECT {COLUMNS} FROM queries INDEXED BY {} WHERE at >= ?",
                filter.along().index()
            ));
            sql.values.push(Value::from(lower.at));
            older_upper(&mut sql, start, range);
            sql.and(
                "(at > ? OR id >= ?) AND id <= ?",
                [lower.at, lower.id, start.ceiling].map(Value::from),
            );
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
fn older_upper(sql: &mut Sql, start: Position, range: Range) {
    let (upper, below) = if start.at <= range.to {
        (start.at, start.id)
    } else {
        (range.to, i64::MAX)
    };
    sql.and(
        "at <= ? AND (at < ? OR id < ?)",
        [upper, upper, below].map(Value::from),
    );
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
}

const BOUND: Bound = Bound {
    first: FIRST_STEP,
    step: STEP,
    most: MAX_EXAMINED,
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

/// A row that a walk read along its index, by its place in the order of the walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Edge {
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
    at: i64,
    id: i64,
    row: Result<QueryRow, StoreError>,
}

fn read_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Read> {
    Ok(Read {
        at: row.get(0)?,
        id: row.get(22)?,
        row: read_query_row(row)?,
    })
}

fn failed(error: &rusqlite::Error) -> StoreError {
    StoreError::failed("reading the query log", error)
}

#[cfg(test)]
mod tests;
