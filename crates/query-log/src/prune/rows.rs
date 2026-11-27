//! The step of a pass of the prune that removes the rows and the gap records past the limits.

use std::path::Path;

use rusqlite::{Connection, params};

use super::{self as prune};
use crate::prune::buckets::step_back;
use crate::{
    Retention, admit, checkpoint_without_waiting, counted, data_bytes, file_bytes, live_bytes,
    mostly_free, now_millis, pages, pragma_number, room, runs, telemetry, upkeep, wal_bytes,
};
#[cfg(test)]
use crate::{recount_tests, stall_tests};

/// The target of the events here: the target of `lib.rs`, which these events had before they moved
/// out of it, so that the lines keep the target that `manual/server/observability.md` names.
const TARGET: &str = "state::telemetry";

/// The test helper `prune` of `lib.rs`, beside the log that the snapshot of a fold holds, with no
/// budget of time.
///
/// On the disk the size is the pages in use alone, and the write-ahead log does not count.
/// A delete never makes a log that a reader holds smaller: it writes a frame for each page
/// that it touches. So a prune that counted the log removed rows for a size that removing rows could
/// not fix, ran its whole loop pass after pass while the console read, and held every row in the
/// queue meanwhile.
///
/// In memory the log takes room in the mount, so it counts there. The growth of the log in the pass
/// of a fold, up to its allowance, does not count against the size. The deletes grow that log too,
/// so the growth past the allowance counts only as far as this prune found it at its start, and
/// never the log of its own deletes.
#[cfg(test)]
pub(crate) fn prune_beside(
    connection: &Connection,
    retention: Retention,
    path: &Path,
    held: Option<prune::HeldLog>,
) -> prune::Swept {
    prune_within(
        connection,
        retention,
        path,
        held,
        &mut prune::Upkeep {
            deadline: &upkeep::Deadline::none(path),
            catch_up: None,
            ease_to: None,
            give_backs: &mut prune::GiveBacks::default(),
        },
    )
}

/// [`prune_beside`] within the budget of the upkeep of a pass of the writer.
///
/// The budget is read between the delete chunks, and the first chunk of the pass runs whatever it
/// is, so a spent budget never stops the prune for good. The give-back of free pages reads it too,
/// and goes on at the next pass. `catch_up` is the data that the last
/// prune pass ended with, where it ended over the size: the prune by size then runs past the budget
/// until the data is back to that, or to the size, so the data never grows from one pass to the
/// next while it is over. Where the deletes are slower than the inserts, the pass then takes the
/// time that this needs, and rows can wait in the queue: the disk comes first.
pub(crate) fn prune_within(
    connection: &Connection,
    retention: Retention,
    path: &Path,
    held: Option<prune::HeldLog>,
    upkeep: &mut prune::Upkeep<'_>,
) -> prune::Swept {
    let deadline = upkeep.deadline;
    let grown = |held: prune::HeldLog| wal_bytes(path).saturating_sub(held.wal_low);
    let excess = held.map_or(0, |held| grown(held).saturating_sub(held.allowance));
    let in_memory = admit::steps::in_memory();
    let counted = |connection: &Connection| -> u64 {
        if !in_memory {
            return data_bytes(connection);
        }
        let live = live_bytes(connection, path);
        held.map_or(live, |held| {
            live.saturating_sub(grown(held).saturating_sub(excess))
        })
    };
    let cutoff = now_millis()
        .saturating_sub(i64::try_from(retention.max_age.as_millis()).unwrap_or(i64::MAX));

    // Bounded per pass, both of them. The writer takes nothing off the queue
    // while it is deleting, so an unbounded delete on a database with a month of
    // rows in it is a stall the queue pays for. What is left goes on the next
    // pass, one minute later. Found by review.
    // In memory each delete takes the rows whose bound fits the reserve (`telemetry::admit`), and
    // runs as a step of its own, admitted with a measure before it, up to `PRUNE_ROWS` a pass.
    // On the disk too each delete takes `PRUNE_CHUNK`
    // rows at most, so the budget of the upkeep is read between them: one delete of
    // `PRUNE_ROWS` held the writer for seconds on a slow disk.
    let budget = admit::writer::budget();
    let chunk = budget.rows.min(PRUNE_CHUNK);
    // Whether old rows or old gap records are left where the budget or the cap ended the prune by
    // age, so the next pass follows at once rather than a minute later.
    let mut age_left = false;
    // The gap records by age first, one chunk a pass, outside the budget: a small table, and a
    // backlog of old rows by age must not take its turn pass after pass.
    if admit::steps::may_run(connection, path) {
        match connection.execute(
            "DELETE FROM drops WHERE rowid IN
                 (SELECT rowid FROM drops WHERE last_at < ?1 LIMIT ?2)",
            params![cutoff, chunk],
        ) {
            Ok(removed) => {
                if removed > 0 {
                    deadline.outside(upkeep::Step::DropsByAge);
                }
                age_left |= i64::try_from(removed).unwrap_or(0) >= chunk;
            }
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "could not prune the dropped rows")
            }
        }
        step_back(connection, path);
    }
    let mut aged = 0;
    let mut full = false;
    while aged < PRUNE_ROWS && deadline.may_go() && admit::steps::may_run(connection, path) {
        match connection.execute(
            "DELETE FROM queries WHERE id IN
                 (SELECT id FROM queries WHERE at < ?1 LIMIT ?2)",
            params![cutoff, chunk],
        ) {
            Ok(removed) => {
                let removed = i64::try_from(removed).unwrap_or(0);
                aged += removed;
                if removed > 0 {
                    deadline.stepped(upkeep::Step::AgeChunk);
                }
                full = removed >= chunk;
                if !full {
                    break;
                }
                step_back(connection, path);
            }
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "could not prune the query log by age");
                full = false;
                break;
            }
        }
    }
    // A last chunk that was full and no chunk after it: the budget, the cap or the room stopped
    // the prune by age with old rows likely left.
    age_left |= full;
    // The counts of the hours that the cutoff passed whole go with their rows, whole hours a step,
    // each step within its room and the budget, as the rows go.
    let mut counted_aged = 0;
    // Whether the loop ended by itself: no hour left, a failed delete, or the room. Only a loop
    // that the deadline or the cap stopped after a step leaves hours for the next pass at once,
    // so a lasting failure or a held store waits the interval of the prune.
    let mut ended = false;
    let mut stepped = false;
    while counted_aged < PRUNE_ROWS && deadline.may_go() {
        if !admit::steps::may_run(connection, path) {
            ended = true;
            break;
        }
        match counted::prune_by_age(connection, cutoff, chunk) {
            Ok(0) => {
                ended = true;
                break;
            }
            Ok(removed) => {
                stepped = true;
                counted_aged += i64::try_from(removed).unwrap_or(0);
                deadline.stepped(upkeep::Step::AgeChunk);
                step_back(connection, path);
            }
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "could not prune the counts of the query log by age");
                ended = true;
                break;
            }
        }
    }
    if stepped && !ended {
        age_left |= counted::left_by_age(connection, cutoff);
    }

    // By size, oldest first, and bounded the same way.
    //
    // Queries first, and the gap records only when there are no queries left to
    // remove. They are two tables with two clocks, and deleting from both at once
    // threw away recent gaps while old queries stayed, which leaves an interval
    // that has a hole in it looking complete. Found by review.
    let mut removed_total = 0;
    // Whether the size loop found nothing left to remove while still over, and whether a delete
    // failed. Only a delete that ran and removed nothing, from both tables, is nothing left: an
    // error read as zero rows said "spent" of a store full of rows.
    let mut spent = false;
    let mut failed = false;
    let catch_up_to = upkeep.catch_up.map(|data| data.max(retention.max_bytes));
    let ease_to = upkeep.ease_to.map(|data| data.max(retention.max_bytes));
    loop {
        let now = counted(connection);
        // The catch-up passes the budget and the cap of `PRUNE_ROWS`: the data must not end the
        // pass over what the last pass over its size ended with.
        // A delete that fails, no row left, and in memory a reader that holds the log end it
        // first (`may_run`).
        let catching_up = catch_up_to.is_some_and(|to| now > to);
        // After a wait for a fold, the data comes back to where it was: past the budget, but
        // within the cap of `PRUNE_ROWS`, so by one cap of rows a turn at most.
        let easing = ease_to.is_some_and(|to| now > to);
        if now <= retention.max_bytes
            || (removed_total >= PRUNE_ROWS && !catching_up)
            || !(deadline.may_go() || catching_up || easing)
            || !admit::steps::may_run(connection, path)
        {
            break;
        }
        // The counts of the hours older than every row first, as the oldest data, then the
        // rows, oldest first.
        let removed = match counted::prune_older_than_rows(connection, chunk) {
            Ok(0) => connection.execute(
                "DELETE FROM queries WHERE id IN
                     (SELECT id FROM queries ORDER BY at LIMIT ?1)",
                [chunk],
            ),
            other => other,
        };
        let removed = match removed {
            Ok(0) => connection.execute(
                "DELETE FROM drops WHERE rowid IN
                     (SELECT rowid FROM drops ORDER BY last_at LIMIT ?1)",
                [chunk],
            ),
            other => other,
        };
        let removed = match removed {
            Ok(0) => {
                spent = true;
                break;
            }
            Ok(removed) => removed,
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "could not prune the query log by size");
                failed = true;
                break;
            }
        };
        removed_total += i64::try_from(removed).unwrap_or(0);
        #[cfg(test)]
        stall_tests::in_a_chunk::run(path);

        // The log holds every deletion until it is folded back in, so a big prune without this
        // trades table space for log space. A reader holding a snapshot stops it, and then the log
        // stays until that reader finishes. Without a wait: one that waited spent the busy wait of
        // five seconds after each thousand rows while a reader pinned the log, and the writer took
        // no row meanwhile. The log that the reader holds still counts.
        //
        // Pages a deletion freed, back to the filesystem, only where no reader held the log at that
        // checkpoint: a page that moves while a reader holds it is a frame the reader keeps, which
        // counts against the size and takes more rows. This is what `auto_vacuum = INCREMENTAL` at
        // creation is for (`open.rs`), and it is bounded, unlike the rewrite below. Stepped to its
        // end: `pragma_update` stepped it once, which freed one page.
        if admit::steps::may_move_pages(connection, path) {
            if let Err(error) = room::incremental_vacuum(connection, budget.pages) {
                tracing::debug!(target: TARGET, %error, "could not give back the pages a prune freed");
            }
            checkpoint_without_waiting(connection, path);
        }
        deadline.stepped(upkeep::Step::SizeChunk);
    }

    // The runs of N that end before the oldest row that stays.
    if admit::steps::may_run(connection, path)
        && let Err(error) = runs::prune(connection)
    {
        tracing::warn!(target: TARGET, %error, "could not prune the runs of the query log");
    }

    // Space back to the filesystem, but only when there is a lot of it. A file that stopped growing
    // is doing what the limit asks, and reusing free pages costs nothing. What is worth giving back
    // is a file that is mostly holes, which is what lowering the limit leaves behind, or a
    // give-back after the copy of migration 10 that a reader cut short. A file with incremental
    // vacuum gives its pages back in chunks, as the open does. A full `VACUUM` there rewrote the
    // file on a disk the copy had just filled. `VACUUM` rewrites the database and needs room for a
    // second copy while it runs, so only a file without incremental vacuum takes it.
    //
    // A give-back that began goes on at the next pass within its budget, while a page is free, and
    // after a reader held the log or a checkpoint failed it waits a minute of its own, not every
    // pass that the rows make due.
    let mut vacuumed = false;
    let freed = upkeep.give_backs.freed();
    let may_give_back = upkeep.give_backs.may_try(upkeep::now(path));
    if room::incremental(connection) {
        if may_give_back && (freed.is_some() || mostly_free(connection)) {
            let begin = match freed {
                Some(freed) => room::Begin::Continue { freed },
                None => room::Begin::Start,
            };
            let pages = pragma_number(connection, "page_count");
            let gave = room::give_back_within(connection, path, &|| false, deadline, begin);
            let freed = freed
                .unwrap_or(0)
                .saturating_add(pages.saturating_sub(pragma_number(connection, "page_count")));
            upkeep.give_backs.after(gave, freed, upkeep::now(path));
        }
    } else if mostly_free(connection) {
        if room::held_now(connection, path) {
            // A `VACUUM` writes every page in use to the log, and a reader that holds the log keeps
            // those frames, which the size prune counts and takes rows for. So no rewrite while a
            // reader holds it, and the count stays known.
        } else {
            // A `VACUUM` repacks the trees of the lists into fewer pages, past what their count
            // says. So the count is forgotten first, and committed, and a crash in the `VACUUM`
            // leaves it to be measured again. Where it cannot be forgotten, no `VACUUM` runs. It is
            // forgotten again when the `VACUUM` returns, whether it worked or not, so a measure
            // taken between the two, of the pages before the `VACUUM`, is of an epoch that has
            // passed.
            match pages::forget(connection) {
                Err(error) => {
                    tracing::warn!(target: TARGET, %error, "could not give the query log's free space back");
                }
                // A read that began on a cut log does not stop the checkpoint above, which had
                // nothing to fold. The forget is a commit, so the read stops this one, and the
                // count stays forgotten until it is measured again.
                Ok(()) if room::held_now(connection, path) => {}
                Ok(()) => {
                    #[cfg(test)]
                    recount_tests::before_a_vacuum::run();
                    vacuumed = true;
                    if let Err(error) = connection.execute_batch("VACUUM") {
                        tracing::warn!(target: TARGET, %error, "could not give the query log's free space back");
                    }
                    if let Err(error) = pages::forget(connection) {
                        tracing::warn!(target: TARGET,
                            %error,
                            "could not forget the count of the hourly lists after a VACUUM"
                        );
                    }
                }
            }
            // Without waiting for a reader that pins the log, as after a prune of the rows: a
            // reader can hold its snapshot for minutes.
            checkpoint_without_waiting(connection, path);
        }
    }

    #[allow(clippy::cast_precision_loss)]
    metrics::gauge!(telemetry::BYTES).set(file_bytes(path) as f64);
    #[allow(clippy::cast_precision_loss)]
    metrics::gauge!(telemetry::WAL_BYTES).set(wal_bytes(path) as f64);

    let data = counted(connection);
    let pruned = if data <= retention.max_bytes {
        prune::Pruned::Under
    } else if spent {
        prune::Pruned::Spent
    } else if failed {
        prune::Pruned::Failed
    } else {
        prune::Pruned::Over
    };
    prune::Swept {
        pruned,
        vacuumed,
        data,
        age_left,
        removed: upkeep::Removed {
            by_age: aged,
            by_size: removed_total,
        },
    }
}

/// How many rows one pruning pass removes at most.
///
/// The writer is not taking rows off the queue while it prunes, so this is what
/// bounds that stall. What is left goes on the next pass.
pub(crate) const PRUNE_ROWS: i64 = 20_000;

/// How many rows one delete of the prune removes at most, by age or by size. The budget of the
/// upkeep is read between two of them.
const PRUNE_CHUNK: i64 = 1000;
