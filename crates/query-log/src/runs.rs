//! The runs of N of a sampled log: which rows were kept as one question in N, so the lists of an
//! hour weigh each row for the questions of its sample that no row holds.
//!
//! `sample_runs` holds the first id of each run of rows kept under one N. Only a question that the
//! query path sampled holds an N ([`super::QueryRow::kept_one_in`]). An update and a transfer
//! hold none, so they neither start a run nor end one, and runs change only where the setting
//! does. A row weighs the N of the run with the largest first id at or below its id, and 1 where no
//! run is that low: every row written before this table. A transfer, of type AXFR or IXFR, weighs
//! 1 whatever its run, so a zone that a secondary copies counts once.

use rusqlite::{Connection, OptionalExtension, params};

use super::{HOUR_MS, QueryRow, StoreError, hour_end};

/// What the writer knows of the runs within one batch.
#[derive(Debug, Default)]
pub(crate) struct Writing {
    /// The N of the newest run, read from the file at the first row of the batch that holds an N.
    /// The file says it again in the next batch, so a batch that rolls back leaves nothing wrong
    /// behind.
    current: Option<u32>,
    /// The hours that this batch marked in `stats_sampled`.
    sampled: Vec<i64>,
}

impl Writing {
    /// After the insert of `row`, inside the transaction of its batch: a run where its N differs
    /// from the newest one, and the mark of its hour where it was kept under N above 1.
    pub(crate) fn after(
        &mut self,
        connection: &Connection,
        row: &QueryRow,
    ) -> rusqlite::Result<()> {
        let Some(one_in) = row.one_in else {
            return Ok(());
        };
        let id = connection.last_insert_rowid();
        let n = one_in.get();
        let current = match self.current {
            Some(current) => current,
            None => newest(connection)?,
        };
        if n != current {
            connection
                .prepare_cached("INSERT INTO sample_runs (first_id, one_in) VALUES (?1, ?2)")?
                .execute(params![id, n])?;
        }
        self.current = Some(n);
        let hour = row.at().div_euclid(HOUR_MS).saturating_mul(HOUR_MS);
        if n > 1 && !self.sampled.contains(&hour) {
            connection
                .prepare_cached("INSERT OR IGNORE INTO stats_sampled (hour) VALUES (?1)")?
                .execute([hour])?;
            self.sampled.push(hour);
        }
        Ok(())
    }
}

/// The N of the newest run, 1 where there is none.
fn newest(connection: &Connection) -> rusqlite::Result<u32> {
    connection
        .prepare_cached("SELECT one_in FROM sample_runs ORDER BY first_id DESC LIMIT 1")?
        .query_row([], |row| row.get::<_, u32>(0))
        .optional()
        .map(|found| found.unwrap_or(1))
}

/// The weight of a row of `hour` in its lists, as an expression of SQL over a row of `queries`.
///
/// The runs that cover the span of ids of the hour decide it. Where one run covers the whole span,
/// every question weighs its N, a number in the expression. Else each row reads the N of its run
/// with one seek. The span comes from the time index, with no filter on the kind, so it costs the
/// same whatever the updates and transfers of the hour.
pub(crate) fn weight_of_hour(connection: &Connection, hour: i64) -> Result<String, StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("reading the runs of an hour", &error);
    // No run at all, as in a log that never sampled: every row weighs 1, and the time index of the
    // hour is not walked.
    let any: bool = connection
        .query_row("SELECT EXISTS (SELECT 1 FROM sample_runs)", [], |row| {
            row.get(0)
        })
        .map_err(failed)?;
    if !any {
        return Ok(String::from("1"));
    }
    let (first, last): (Option<i64>, Option<i64>) = connection
        .query_row(
            "SELECT MIN(id), MAX(id) FROM queries WHERE at >= ?1 AND at < ?2",
            params![hour, hour_end(hour)],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(failed)?;
    let (Some(first), Some(last)) = (first, last) else {
        return Ok(String::from("1"));
    };
    let below: i64 = connection
        .query_row(
            "SELECT one_in FROM sample_runs WHERE first_id <= ?1 ORDER BY first_id DESC LIMIT 1",
            [first],
            |row| row.get(0),
        )
        .optional()
        .map_err(failed)?
        .unwrap_or(1);
    let inside: bool = connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM sample_runs WHERE first_id > ?1 AND first_id <= ?2)",
            params![first, last],
            |row| row.get(0),
        )
        .map_err(failed)?;
    let run = match inside {
        false => below.max(1).to_string(),
        true => String::from(
            "COALESCE((SELECT one_in FROM sample_runs WHERE first_id <= queries.id
                        ORDER BY first_id DESC LIMIT 1), 1)",
        ),
    };
    Ok(format!(
        "(CASE WHEN qtype IN (251, 252) THEN 1 ELSE {run} END)"
    ))
}

/// Delete the runs that end before the oldest row that stays: every run before the one that covers
/// that row. The prune deletes by time, so after the clock steps back the rows that stay need not
/// be the newest ids, and the smallest id that stays is what decides. Where no row stays, no run
/// goes.
///
/// Then the oldest run left goes where its N is 1, as a row before every run weighs 1: so a log
/// that sampled and went back to one in 1 has no run once its sampled rows are gone, and its lists
/// read no weight again.
pub(crate) fn prune(connection: &Connection) -> Result<usize, StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("pruning the runs of N", &error);
    let before = connection
        .execute(
            "DELETE FROM sample_runs WHERE first_id <
                 (SELECT MAX(first_id) FROM sample_runs
                   WHERE first_id <= (SELECT MIN(id) FROM queries))",
            [],
        )
        .map_err(failed)?;
    let of_one = connection
        .execute(
            "DELETE FROM sample_runs
              WHERE first_id = (SELECT MIN(first_id) FROM sample_runs) AND one_in = 1",
            [],
        )
        .map_err(failed)?;
    Ok(before + of_one)
}

/// The smallest and the largest N of the rows with ids from `first` to `last`: the N of the run at
/// or below `first`, 1 where no run is that low, and the N of each run that starts after it, up to
/// `last`. Two seeks of the key of `sample_runs`.
///
/// For the question rows of an hour that can hold an N, which [`super::hour::bucket_of`] finds in
/// its walk of the hour. The span is by id, so after the clock steps back a run that rows of
/// another hour started can lie in it, and the hour reads two N: mixed, which says less than the
/// truth, never more. Read as `i64`, so an N past the bounds of the setting, which only an edited
/// file holds, reaches the rule of the hour, which reads it as mixed.
pub(crate) fn n_of_span(
    connection: &Connection,
    first: i64,
    last: i64,
) -> Result<(i64, i64), StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("reading the N of an hour", &error);
    let below: i64 = connection
        .prepare_cached(
            "SELECT one_in FROM sample_runs WHERE first_id <= ?1 ORDER BY first_id DESC LIMIT 1",
        )
        .and_then(|mut statement| statement.query_row([first], |row| row.get(0)).optional())
        .map_err(failed)?
        .unwrap_or(1);
    let (low, high): (Option<i64>, Option<i64>) = connection
        .prepare_cached(
            "SELECT MIN(one_in), MAX(one_in) FROM sample_runs WHERE first_id > ?1 AND first_id <= ?2",
        )
        .and_then(|mut statement| {
            statement.query_row(params![first, last], |row| Ok((row.get(0)?, row.get(1)?)))
        })
        .map_err(failed)?;
    Ok((
        low.map_or(below, |low| low.min(below)),
        high.map_or(below, |high| high.max(below)),
    ))
}
