//! The step of a pass of the prune that removes the hourly counts and their lists past their own
//! retention.

use std::path::Path;

use rusqlite::{Connection, params};

use crate::error::StoreError;
use crate::fold::{HourFold, fold_bound};
use crate::{Retention, admit, checkpoint_without_waiting, now_millis, pages, room, share};

/// Remove buckets past their own retention, [`Retention::stats_max_age`].
///
/// One transaction for every table, so a crash or an error never leaves the lists of an hour whose
/// bucket went, or a bucket whose lists went. A read of the blocked names would otherwise answer
/// the names of an hour that no longer counts.
pub(crate) fn prune_buckets(
    connection: &Connection,
    retention: Retention,
    path: &Path,
) -> Result<usize, StoreError> {
    let age = i64::try_from(retention.stats_max_age.as_millis()).unwrap_or(i64::MAX);
    let cutoff = now_millis().saturating_sub(age);
    if !admit::steps::in_memory() {
        return prune_buckets_before(connection, cutoff);
    }
    // In memory, one hour a step, oldest first, each admitted with the bound of the rows of that
    // hour that it deletes, with a measure before it, and folded in after it: a lower
    // `stats_retention_days` can let many hours go at once.
    let mut removed = 0;
    loop {
        let oldest: Option<i64> = connection
            .query_row(
                "SELECT MIN(hour) FROM (
                     SELECT MIN(hour) AS hour FROM stats_hourly UNION ALL
                     SELECT MIN(hour) FROM stats_kept UNION ALL
                     SELECT MIN(hour) FROM stats_qtypes UNION ALL
                     SELECT MIN(hour) FROM stats_rcodes UNION ALL
                     SELECT MIN(hour) FROM stats_domains UNION ALL
                     SELECT MIN(hour) FROM stats_clients UNION ALL
                     SELECT MIN(hour) FROM stats_blocked)",
                [],
                |row| row.get(0),
            )
            .map_err(|error| {
                StoreError::failed("finding the oldest hour of the buckets", &error)
            })?;
        let Some(hour) = oldest.filter(|&hour| hour < cutoff) else {
            break;
        };
        let bound = fold_bound(connection, &[HourFold::Empty { hour }])?;
        if !admit::steps::may_run_with(connection, path, Some(bound)) {
            break;
        }
        removed += prune_buckets_before(connection, hour.saturating_add(1).min(cutoff))?;
        step_back(connection, path);
    }
    Ok(removed)
}

/// Fold the log of a step into the file and give back its pages, so the next step is measured with
/// the room that this one left. In memory the pages move only after a checkpoint that cut the log,
/// and with a fresh measure that admits the chunk.
pub(crate) fn step_back(connection: &Connection, path: &Path) {
    if admit::steps::in_memory() && admit::steps::may_move_pages(connection, path) {
        let _ = room::incremental_vacuum(connection, admit::writer::budget().pages);
        checkpoint_without_waiting(connection, path);
    }
}

/// [`prune_buckets`] at a cutoff that the caller gives, so a test can choose it. Answers how many
/// rows of every table went.
pub(crate) fn prune_buckets_before(
    connection: &Connection,
    cutoff: i64,
) -> Result<usize, StoreError> {
    connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| StoreError::failed("starting the prune of the buckets", &error))?;
    let removed = prune_tables_before(connection, cutoff).inspect_err(|_| {
        let _ = connection.execute_batch("ROLLBACK");
    })?;
    connection.execute_batch("COMMIT").map_err(|error| {
        let _ = connection.execute_batch("ROLLBACK");
        StoreError::failed("finishing the prune of the buckets", &error)
    })?;
    Ok(removed)
}

/// The deletes of [`prune_buckets_before`], in its transaction. The lists count the pages they
/// give back.
fn prune_tables_before(connection: &Connection, cutoff: i64) -> Result<usize, StoreError> {
    let delete = |table: &str| {
        connection
            .execute(
                &format!("DELETE FROM {table} WHERE hour < ?1"),
                params![cutoff],
            )
            .map_err(|error| StoreError::failed("pruning the buckets", &error))
    };
    let mut removed = 0;
    for table in [
        "stats_hourly",
        "stats_kept",
        "stats_qtypes",
        "stats_rcodes",
        "stats_sampled",
    ] {
        removed += delete(table)?;
    }
    let mut pages = pages::ListPages::begin(connection)?;
    for table in share::LISTS {
        removed += pages.measure(connection, || delete(table))?;
    }
    pages.record(connection)?;
    Ok(removed)
}
