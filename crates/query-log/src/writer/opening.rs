//! How the writer thread gets its connection: it waits for the place of the store, opens it there,
//! or counts the rows that it loses while it has none.

use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rusqlite::Connection;

use crate::Emptied;
use crate::error::StoreError;
use crate::handle::{Dropped, Loss};
use crate::keep_out::KeepBackupsOut;
use crate::mount::Off;
use crate::old_copy::OldCopy;
use crate::open::{Durability, Freed, Steps, open_committing_with};
use crate::place::Room;
use crate::writer::{DRAIN_PASSES, Work};
use crate::{
    BATCH, BATCH_WAIT, FILE, Lifecycle, Limits, MIGRATIONS, Stage, admit, damage, gate, guard,
    keep_out, mount, placing, pragma_number, reset, room, upkeep,
};

/// The target of the events here: the target of `lib.rs`, which these events had before they moved
/// out of it, so that the lines keep the target that `manual/server/observability.md` names.
const TARGET: &str = "state::telemetry";

/// Wait for the place of the store, settle it, and open the store there, on the writer thread.
///
/// `None` is a place that did not settle, a database that did not open, or a stop that came
/// first: the stop drops the sender, so a writer that waits for its place ends at once. The
/// reason of each but the stop is kept for the health (`Stage::turn_off`).
pub(crate) fn place_in_thread(
    places: &std::sync::mpsc::Receiver<keep_out::Placing>,
    stage: &Stage,
    stopping: &std::sync::atomic::AtomicBool,
    limits: &Limits,
    file: &std::sync::OnceLock<mount::StoreFile>,
) -> Option<(Connection, mount::StoreFile)> {
    let Ok(keep_out::Placing { asked, keep_out }) = places.recv() else {
        stage.reach(Lifecycle::Failed);
        tracing::debug!(target: TARGET, "the stop came before the query log had its place, so it is not opened");
        return None;
    };
    gate::reach(gate::Point::Settle, &asked.state_root.join(FILE));
    if stopping.load(Ordering::Relaxed) {
        stage.reach(Lifecycle::Failed);
        return None;
    }
    // The id and the effective place from `telemetry.place`, where the server keeps one.
    let prepared = match placing::prepare(&asked) {
        Ok(prepared) => prepared,
        Err(off) => {
            // In memory a file that does not read leaves the place of an older copy not known,
            // as on the disk, where the store still runs.
            if let Off::PlaceUnread { problem } = &off {
                stage.keep_old_copy(Some(OldCopy::Unknown {
                    problem: problem.clone(),
                }));
            }
            turned_off(stage, off);
            return None;
        }
    };
    stage.keep_old_copy(prepared.old_copy.clone());
    // The old copy that the file records is reported before the open too, so a start whose store
    // does not open still says where it is.
    if let Some(watch) = prepared.watch.clone() {
        stage.look_at_old_copy(watch);
    }
    let placed = match mount::settle(&prepared.asked) {
        Ok(placed) => placed,
        Err(off) => {
            turned_off(stage, off);
            return None;
        }
    };
    // The bound of the data in memory, before the first pass, and kept through every reload.
    if let Some(room) = placed.room {
        limits.bound(room);
    }
    let _ = file.set(placed.file.clone());
    // The place is recorded after the last check of the directory, and before the log is ready
    // (step 5 of the steps that `placing.rs` lists). Then the start looks at the old copy that a
    // change left, and reports it, or ends its record where it is gone (steps 6 to 8). Nothing at
    // the old place is deleted. A record of the place, the identity or the boot that is not durable
    // keeps the log off, so `telemetry.place` always names the store that takes rows.
    let record = || {
        if let Some(keeping) = &prepared.keeping {
            let recorded = placing::record(keeping, placed.at());
            match (recorded.watch, recorded.off) {
                (Some(watch), off) => {
                    gate::reach(gate::Point::AfterRecord, &asked.state_root.join(FILE));
                    stage.look_at_old_copy(watch);
                    if let Some(off) = off {
                        return Err(off);
                    }
                }
                (None, None) => stage.no_old_copy(),
                // A record that failed and brings no watch of its own: the file is as it was
                // found, so the report and the watch of its pending record, which the look before
                // the open took, stay.
                (None, Some(off)) => return Err(off),
            }
        }
        Ok(())
    };
    open_in_thread(&placed.file, stage, stopping, &record, keep_out.as_deref())
        .map(|connection| (connection, placed.file))
}

/// Open the database of `file` on the writer thread, and say where it is then. `before_ready` runs
/// once the database opened and its directory passed its last check, before the log is ready: the
/// write of `telemetry.place`. Where it gives a reason, the log is off, and is never ready.
///
/// `None` is a database that did not open, a directory that moved, or a stop that came first.
/// The guard of the thread sets `Failed` for the last. Where a directory is held, nothing is
/// written before SQLite is shown to hold the file of that directory, and the log is `Ready`, and
/// says so, only after the directory is checked once more (`telemetry::mount`). `keep_out` is the
/// hold of the server that keeps a backup out while a damaged file moves aside.
fn open_in_thread(
    file: &mount::StoreFile,
    stage: &Stage,
    stopping: &std::sync::atomic::AtomicBool,
    before_ready: &dyn Fn() -> Result<(), Off>,
    keep_out: Option<&dyn KeepBackupsOut>,
) -> Option<Connection> {
    let path = file.path();
    let moved = || Off::Moved {
        path: path.parent().unwrap_or(path).to_path_buf(),
    };
    // In memory, a reset that a stop or a crash left is finished first, where its removals began,
    // and the empty file is made through the held directory, so SQLite opens it with no create.
    let mut emptied = None;
    if let Some(held) = file.held() {
        if held.check().is_err() {
            return turned_off(stage, moved());
        }
        let found = match reset::found(held) {
            Ok(found) => found,
            Err(problem) => {
                return turned_off(
                    stage,
                    Off::StoreFile {
                        path: held.path().join(FILE),
                        problem: format!(
                            "{problem}, so the start cannot tell whether a reset removed it, and \
                             keeps the marker and every file"
                        ),
                    },
                );
            }
        };
        if let Some(found) = found {
            match found.removal {
                // The store of before is whole: the open measures its migration again, and keeps
                // the rows where it fits now.
                reset::Removal::NotBegun => {
                    if let Err(problem) = reset::end(held) {
                        return turned_off(stage, reset::marker_stays(held, &problem));
                    }
                    tracing::info!(target: TARGET,
                        reason = %found.emptied,
                        "a reset of the query log in memory that a stop left had removed nothing, \
                         so the start measures the upgrade again"
                    );
                }
                reset::Removal::Begun | reset::Removal::NotKnown => {
                    if found.removal == reset::Removal::NotKnown {
                        tracing::warn!(target: TARGET,
                            reason = %found.emptied,
                            "the marker of a reset of the query log in memory cannot tell whether \
                             its removal began, so the start finishes the reset"
                        );
                    }
                    if let Err(stopped) = reset::removed_and_marked(stage, held, found.emptied) {
                        return reset_stopped(stage, held, stopped);
                    }
                    emptied = Some(found.emptied);
                }
            }
        }
        if let Err(stopped) = make_unless_given_up(stage, held) {
            return reset_stopped(stage, held, stopped);
        }
    }
    gate::reach(gate::Point::BeforeOpen, path);
    if stopping.load(Ordering::Relaxed) {
        // A stop before the open. On the disk no file is made for a log that stops anyway.
        stage.reach(Lifecycle::Failed);
        tracing::debug!(target: TARGET, "the stop came before the query log opened, so it is not opened");
        return None;
    }
    let began = Instant::now();
    // A test can hold the query log inside a step, before its commit, to show what a stop while it
    // opens leaves behind. Nothing outside a test holds it (`gate`).
    let commit_step = |commit: &dyn Fn() -> rusqlite::Result<()>| {
        gate::reach(gate::Point::InStep, path);
        stage.commit_unless_given_up(path, commit)
    };
    // In memory the writer's connection has its guard, from the open on: the migrations sort too.
    // It counts each step of a migration from the start of that step, not from the open, while
    // the rest of the server comes up.
    let watch = file.guard().map(guard::Guard::watch);
    let check = damage::Check::new(file.held().is_none());
    let prepare_step = |connection: &Connection, version: u32| {
        if let Some(watch) = &watch {
            watch.rebase();
        }
        let cancelled = || stage.cancelled.load(Ordering::Relaxed);
        check.before_step(connection, path, version, &cancelled)?;
        room::prepare(connection, path, version, &cancelled)
    };
    let steps = Steps {
        prepare: &prepare_step,
        commit: &commit_step,
    };
    // Whether the check right after the open of SQLite refused the file that it found.
    let elsewhere = std::cell::Cell::new(false);
    let within = |held: &mount::Held, connection: &mut Connection| {
        held.holds_file().map_err(|problem| {
            elsewhere.set(true);
            StoreError::Unopenable {
                path: path.to_path_buf(),
                problem,
            }
        })?;
        in_memory(connection, path, held.room(), watch.as_ref())
    };
    let open = || match file.held() {
        None => open_committing_with(
            path,
            Durability::Relaxed,
            Freed::ZeroedInPlace,
            MIGRATIONS,
            &steps,
        ),
        Some(held) => crate::open::open_committing_within(
            path,
            Durability::Relaxed,
            Freed::ZeroedInPlace,
            MIGRATIONS,
            &steps,
            &|connection| within(held, connection),
        ),
    };
    if file.held().is_none()
        && let Err(off) = damage::sweep(path)
    {
        return turned_off(stage, off);
    }
    let mut opened = open();
    // In memory, a migration that does not fit the room drops the store, which starts empty at the
    // new version. The connection that the step refused is closed already.
    if let (Some(held), Err(StoreError::NoRoom { needed, free, .. })) = (file.held(), &opened)
        && !stage.cancelled.load(Ordering::Relaxed)
    {
        let reason = Emptied::Room {
            migration: admit::writer::take_refused_step().unwrap_or(0),
            needed: *needed,
            free: *free,
        };
        // The marker, each removal and the new file each run under the lock that a stop takes to
        // give up, so none comes after a stop gave up.
        gate::reach(gate::Point::BeforeMarker, path);
        let begun = stage.remove_unless_given_up(&|| {
            reset::begin(held, reason).map_err(|problem| reset::Stopped::Refused {
                name: reset::MARKER,
                problem,
            })
        });
        if let Err(stopped) = begun {
            return reset_stopped(stage, held, stopped);
        }
        if let Err(stopped) = reset::removed_and_marked(stage, held, reason) {
            return reset_stopped(stage, held, stopped);
        }
        if let Err(stopped) = make_unless_given_up(stage, held) {
            return reset_stopped(stage, held, stopped);
        }
        emptied = Some(reason);
        opened = open();
    }
    // On the disk, a file that the check found damaged moves aside, and a new log opens in its
    // place, under the hold that keeps a backup out (`damage.rs`).
    if let Some(damage) = check
        .take_damaged()
        .filter(|_| !stage.cancelled.load(Ordering::Relaxed))
    {
        match damage::set_aside(stage, path, &damage, keep_out) {
            // The hold lasts until the new log has opened, past its first commit.
            damage::SetAside::Moved(hold) => {
                opened = open();
                drop(hold);
            }
            damage::SetAside::Off(off) => return turned_off(stage, off),
            damage::SetAside::GivenUp => return damage::given_up(stage),
        }
    }
    // The give-back runs before the log is ready, so the routes answer `query-log-starting` for
    // its time too. It has the budget of a
    // pass, because rows wait in the queue meanwhile, and the passes of the writer go on with the
    // rest.
    let opened = opened.inspect(|connection| {
        // No busy wait either, as for the upkeep of a pass.
        let _no_wait = upkeep::NoWait::on(connection);
        let pages = pragma_number(connection, "page_count");
        let gave = room::give_back_within(
            connection,
            path,
            &|| stage.cancelled.load(Ordering::Relaxed) || stopping.load(Ordering::Relaxed),
            &upkeep::Deadline::after(upkeep::UPKEEP_BUDGET, path),
            room::Begin::Start,
        );
        if matches!(gave, room::GaveBack::Paused { .. }) {
            room::paused_at_open(pages.saturating_sub(pragma_number(connection, "page_count")));
        }
    });
    // The last check of the directory, before `Ready` and before the line that says so.
    gate::reach(gate::Point::BeforeReady, path);
    if opened.is_ok() && file.check().is_err() {
        drop(opened);
        return turned_off(stage, moved());
    }
    if opened.is_ok() {
        if let (Some(held), Some(reason)) = (file.held(), emptied) {
            tracing::warn!(target: TARGET,
                reason = %reason,
                directory = %held.path().display(),
                "the query log in memory starts empty at the new version, and its rows and \
                 statistics are gone"
            );
            stage.keep_emptied(reason);
            // A store that reaches `Ready` never has a marker: the next start would drop the rows
            // that it took. So a marker that does not go turns telemetry off for this start.
            if let Err(problem) = reset::end(held) {
                drop(opened);
                return turned_off(stage, reset::marker_stays(held, &problem));
            }
        }
        if let Err(off) = before_ready() {
            drop(opened);
            return turned_off(stage, off);
        }
    }
    match opened {
        Ok(connection) if stage.reach_ready(file.effective()) => {
            tracing::info!(target: TARGET,
                took_ms = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX),
                directory = %path.parent().unwrap_or(path).display(),
                "the query log is open"
            );
            Some(connection)
        }
        Ok(_) => {
            tracing::debug!(target: TARGET, "the stop gave up on the open of the query log, so nothing is written");
            None
        }
        Err(error) => {
            if stage.cancelled.load(Ordering::Relaxed) {
                tracing::debug!(target: TARGET, %error, "the stop gave up on the open of the query log");
                stage.reach(Lifecycle::Failed);
            } else if elsewhere.get() || file.check().is_err() {
                // SQLite found a file that is not the one of the held directory, or the open met
                // another directory.
                turned_off(stage, moved());
            } else if watch.as_ref().is_some_and(guard::Watch::fired) {
                // The guard of the memory stopped a step of the upgrade.
                turned_off(
                    stage,
                    Off::Unopenable {
                        problem: format!(
                            "the guard of the memory of the query log stopped a step of its \
                             upgrade: {error}"
                        ),
                    },
                );
            } else if let Some(unmeasured) = admit::writer::take_unmeasured() {
                // In memory a measure that fails refuses the step, and deletes nothing.
                turned_off(
                    stage,
                    Off::Unmeasured {
                        problem: unmeasured.to_string(),
                    },
                );
            } else {
                tracing::error!(target: TARGET, %error, "the query log could not be opened, so nothing is recorded");
                stage.turn_off(Off::Unopenable {
                    problem: error.to_string(),
                });
            }
            None
        }
    }
}

/// Make the empty file of the store under the lock that a stop takes to give up, so no file is
/// made after a stop gave up on the open.
fn make_unless_given_up(stage: &Stage, held: &mount::Held) -> Result<(), reset::Stopped> {
    gate::reach(gate::Point::AfterRemovals, &held.path().join(FILE));
    stage.remove_unless_given_up(&|| {
        held.make_file().map_err(|problem| reset::Stopped::Refused {
            name: FILE,
            problem,
        })
    })
}

/// A reset that did not run to its end: a stop gave up, and nothing more is removed, or a file of
/// the store refused it, and the log is off with its reason. The marker stays, so the next start
/// finishes it.
fn reset_stopped(stage: &Stage, held: &mount::Held, stopped: reset::Stopped) -> Option<Connection> {
    match stopped {
        reset::Stopped::GivenUp => {
            tracing::debug!(target: TARGET, "the stop gave up on the open during a reset of the query log");
            stage.reach(Lifecycle::Failed);
            None
        }
        reset::Stopped::Refused { name, problem } => turned_off(
            stage,
            Off::StoreFile {
                path: held.path().join(name),
                problem,
            },
        ),
    }
}

/// The settings of the writer's connection of a store in memory, right after the check that SQLite
/// opened the held file, and before the migrations:
///
/// - `temp_store = MEMORY`, so a sort writes no temporary file on a disk;
/// - `journal_size_limit`, an eighth of the room, which cuts the write-ahead log to that after a
///   checkpoint;
/// - `wal_autocheckpoint`, the same eighth in pages, so the log is folded in at that size rather than
///   at 4 MiB, which is a quarter of the least room;
/// - the guard of the memory of its statements, which the writer keeps on its thread.
pub(crate) fn in_memory(
    connection: &mut Connection,
    path: &Path,
    room: Room,
    watch: Option<&guard::Watch>,
) -> Result<(), StoreError> {
    let failed = |error: rusqlite::Error| StoreError::unopenable(path, &error);
    mount::in_memory(connection, path)?;
    let limit = room.bytes() / 8;
    let page_size = connection
        .query_row("PRAGMA page_size", [], |row| row.get::<_, i64>(0))
        .map_err(failed)?
        .max(512);
    let pages = i64::try_from(limit).unwrap_or(i64::MAX) / page_size;
    connection
        .query_row(&format!("PRAGMA journal_size_limit = {limit}"), [], |_| {
            Ok(())
        })
        .map_err(failed)?;
    connection
        .query_row(&format!("PRAGMA wal_autocheckpoint = {pages}"), [], |_| {
            Ok(())
        })
        .map_err(failed)?;
    if let Some(watch) = watch {
        watch.install(connection).map_err(failed)?;
        guard::writer::set(watch.clone());
    }
    admit::writer::set(room);
    #[cfg(test)]
    memory_settings::record(path, connection);
    Ok(())
}

/// Turn the log off for `off`, with its line, and answer `None`.
fn turned_off(stage: &Stage, off: Off) -> Option<Connection> {
    tracing::error!(target: TARGET,
        reason = %off,
        "telemetry is off at this start, so no query and no statistic is recorded. DNS answers"
    );
    stage.turn_off(off);
    None
}

/// The writer of a log whose database did not open, or of a store in memory that turned off at a
/// pass: count each row as lost, until the stop.
///
/// The thread stays, and the queue with it. Closing the queue let a row go in between the last read
/// and the close, and the close then freed it with no count: every row has to be written or
/// counted. A fold or a redaction that raced the move to `Failed` is answered `Off`.
pub(crate) fn count_while_off(
    waiting: &std::sync::mpsc::Receiver<Work>,
    dropped: &Dropped,
    stopping: &std::sync::atomic::AtomicBool,
    stage: &Stage,
) {
    let lose = |work: Work| match work {
        Work::Row(row) => {
            dropped.record(row.at());
            Loss::LogOff.count(1);
        }
        Work::Count(count) => {
            dropped.record(count.at());
            Loss::LogOff.count(1);
        }
        Work::Fold { done } => {
            let _ = done.send(Err(StoreError::Off));
        }
        Work::Redact { done, .. } => {
            let _ = done.send(Err(StoreError::Off));
        }
    };
    loop {
        match waiting.recv_timeout(BATCH_WAIT) {
            Ok(work) => lose(work),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
        }
        // An old copy that the start reported before its open failed.
        stage.look_again_at_old_copy();
        if stopping.load(Ordering::Relaxed) {
            // What is on the queue now, and no more, as `drain` does: a sender that keeps
            // sending must not hold the stop open.
            for _ in 0..DRAIN_PASSES * BATCH {
                match waiting.try_recv() {
                    Ok(work) => lose(work),
                    Err(_) => return,
                }
            }
            return;
        }
    }
}

/// The settings that the writer's connection of a store in memory read back, by the path of the
/// store, for the tests of the settings of a store in memory.
#[cfg(test)]
pub(crate) mod memory_settings {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    /// `temp_store`, `journal_size_limit` and `wal_autocheckpoint`.
    pub(crate) type Settings = (i64, i64, i64);

    static SEEN: Mutex<Vec<(PathBuf, Settings)>> = Mutex::new(Vec::new());

    pub(super) fn record(path: &Path, connection: &rusqlite::Connection) {
        let read = |name: &str| {
            connection
                .query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, i64>(0))
                .unwrap_or(-2)
        };
        let settings = (
            read("temp_store"),
            read("journal_size_limit"),
            read("wal_autocheckpoint"),
        );
        SEEN.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((path.to_path_buf(), settings));
    }

    /// What the last writer of the store at `path` set.
    pub(crate) fn of(path: &Path) -> Option<Settings> {
        SEEN.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .rev()
            .find(|(seen, _)| seen == path)
            .map(|(_, settings)| *settings)
    }
}
