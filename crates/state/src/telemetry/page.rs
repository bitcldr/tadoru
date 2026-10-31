//! The cursor of the query log: pages that give each row once, in both directions
//! (`docs/10-web-console/06-query-log.md`, "The cursor").

use std::net::IpAddr;

use rusqlite::params;

use super::{QueryRow, Reader, read_query_row};
use crate::error::StoreError;

/// The most rows that one page holds. A larger `limit` reads as this.
pub const MAX_PAGE: usize = 1000;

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
    /// One page of the rows of `from..=to`, for one client or every client, from `cursor`.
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
    pub fn page(
        &self,
        from: i64,
        to: i64,
        client: Option<IpAddr>,
        cursor: Cursor,
        limit: usize,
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
        let client = client.map(|address| address.to_string());

        let (mut read, before, after) = match cursor {
            Cursor::After(after) => {
                let after = if after > given { 0 } else { after };
                let mut read = self.walk(Walk::Newer { after }, from, to, client, limit)?;
                let after = if read.len() > limit {
                    read.truncate(limit);
                    read.last().map_or(after, |last| last.id)
                } else {
                    // Every row past `after` came, so the next read starts at the last id given.
                    given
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
                let mut read = self.walk(Walk::Older(start), from, to, client, limit)?;
                let before = (read.len() > limit).then(|| {
                    read.truncate(limit);
                    read.last().map_or(start, |last| Position {
                        at: last.at,
                        id: last.id,
                        ceiling: start.ceiling,
                    })
                });
                (read, before, start.ceiling)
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

    /// Up to `limit + 1` rows of one direction, so the caller knows whether more are left.
    ///
    /// The older walk names its index, so its order is the order of the index and no sort runs:
    /// `queries_by_time` holds `(at, id)`, and `queries_by_client` holds `(client, at, id)`. Its
    /// upper end on `at` is one bound parameter, the smaller of `to` and the position. With two,
    /// SQLite starts the range at `to`, and a deep page reads every row above its position.
    ///
    /// The newer read walks the primary key from `after`, and says so: with a range of `at`,
    /// SQLite takes `queries_by_time` and sorts the rows by `id`, which reads every row of the
    /// range for a poll that wants the few written since.
    fn walk(
        &self,
        walk: Walk,
        from: i64,
        to: i64,
        client: Option<String>,
        limit: usize,
    ) -> Result<Vec<Read>, StoreError> {
        let count = i64::try_from(limit + 1).unwrap_or(i64::MAX);
        let mut statement = self
            .connection
            .prepare_cached(&statement(walk, client.is_some()))
            .map_err(|error| failed(&error))?;
        let found = match walk {
            Walk::Older(start) => {
                // Within one millisecond the order goes on by `id`. Below the position's
                // millisecond, every `id` of `to` comes.
                let (upper, below) = if start.at <= to {
                    (start.at, start.id)
                } else {
                    (to, i64::MAX)
                };
                statement.query_map(
                    params![from, upper, count, client, below, start.ceiling],
                    read_row,
                )
            }
            Walk::Newer { after } => {
                statement.query_map(params![from, to, count, client, after], read_row)
            }
        }
        .map_err(|error| failed(&error))?;
        let mut rows = Vec::new();
        for row in found {
            rows.push(row.map_err(|error| failed(&error))?);
        }
        Ok(rows)
    }
}

/// The statement of one walk, from fixed fragments. No text of a request goes into it.
fn statement(walk: Walk, client: bool) -> String {
    let client_test = if client { "client = ?4" } else { "?4 IS NULL" };
    match walk {
        Walk::Older(_) => {
            let index = if client {
                "queries_by_client"
            } else {
                "queries_by_time"
            };
            format!(
                "SELECT {COLUMNS} FROM queries INDEXED BY {index}
                 WHERE {client_test} AND at >= ?1 AND at <= ?2
                   AND (at < ?2 OR id < ?5) AND id <= ?6
                 ORDER BY at DESC, id DESC LIMIT ?3"
            )
        }
        Walk::Newer { .. } => format!(
            "SELECT {COLUMNS} FROM queries NOT INDEXED
             WHERE {client_test} AND at >= ?1 AND at <= ?2 AND id > ?5
             ORDER BY id LIMIT ?3"
        ),
    }
}

/// The direction of a walk, and where it starts.
#[derive(Debug, Clone, Copy)]
enum Walk {
    Older(Position),
    Newer { after: i64 },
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
