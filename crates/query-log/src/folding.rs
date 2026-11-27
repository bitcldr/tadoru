//! The fold of the hours on a snapshot of its own, off the writer thread.
//!
//! A pass of the fold reads every row of each hour that it rebuilds: 11 to 16 s for an hour of
//! 1,000,000 rows, and the writer takes no row off its queue while it reads. So every pass that the
//! writer starts goes to a thread of its own, with a read-only connection of its own. In one read
//! transaction, the thread looks for the hours that wait ([`pending`]) and reads each of them
//! ([`read_hour`]). The writer then writes what the thread read in one short transaction, the
//! publication, and stays the only writer of the log.
//!
//! The publication writes only what is still true of the file. Three checks, in the write
//! transaction: no redaction, purge or fold of the writer came after the start of the pass (the
//! generation); the watermark in the file is the one of the snapshot; and the switches are the
//! ones that the read followed. Where one fails, the answer is dropped and the next pass starts at
//! once. The watermark moves to the last row of the snapshot and never further, so a row written
//! after the snapshot waits for the next pass.
//!
//! A snapshot holds the write-ahead log, so the writer cancels a pass that holds it too long: at a
//! redaction, a purge or a fold of the writer, where the log grew past [`Folding::allowance`],
//! after [`TIME_CAP`], and at the stop. A cancel sets a flag that the thread reads before each
//! statement and, through a progress handler, inside each one, and it interrupts the statement that
//! runs. An interrupt alone is lost where no statement runs. No other pass starts until the thread
//! has ended, which proves that its snapshot is released. Then the writer cuts the log.
//!
//! While the snapshot holds the log, the prune by size does not count the growth of the log since
//! the start of the pass, up to the allowance ([`Folding::held_log`]): the deletes of the prune
//! grow that log too, so a prune that counted it removed rows for its own deletes.

#[cfg(test)]
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rusqlite::Connection;

#[cfg(test)]
use super::folding_tests::held::{self, Stop};
use super::{
    AGGREGATE_EVERY, Limits, Privacy, StoreError, Switches, checkpoint_without_waiting, prune,
    wal_bytes,
};
use crate::fold::{HourFold, Marks, marks_of, pending, read_hour, watermark_of, write_folds};

/// The target of the events here. It is fixed, so that a move of the module keeps the target that
/// `manual/server/observability.md` names.
const TARGET: &str = "state::telemetry::folding";

/// How often the progress handler of the thread reads the cancel: every this many steps of the
/// machine of SQLite, a few microseconds of work.
const CHECK_EVERY: i32 = 10_000;

/// The least growth of the write-ahead log that a pass may hold: [`Folding::allowance`]. The
/// tests take 64 KiB, so a test of the writer loop can pass it.
#[cfg(not(test))]
pub(super) const GROWTH_FLOOR: u64 = 16 * 1024 * 1024;
#[cfg(test)]
pub(super) const GROWTH_FLOOR: u64 = 64 * 1024;

/// How long a pass may hold its snapshot.
pub(super) const TIME_CAP: Duration = Duration::from_secs(10 * 60);

/// How long the stop of the writer waits for the thread of a pass to end after its cancel. The
/// tests wait 1 s, so a test of a thread that ends later is short.
#[cfg(not(test))]
const STOP_WAIT: Duration = Duration::from_secs(5);
#[cfg(test)]
const STOP_WAIT: Duration = Duration::from_secs(1);

/// How long rows wait with no pass written before the log warns.
const QUIET_FOR: Duration = Duration::from_secs(30 * 60);

/// How many passes from one watermark the log or the time cancels in a row before the log warns.
const CANCELLED_IN_A_ROW: u32 = 3;

/// Why the writer cancelled a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cancel {
    Redaction,
    Fold,
    /// The write-ahead log grew by this many bytes since the start of the pass.
    Growth(u64),
    Time,
    Stop,
    /// A store in memory has no room for a write that grows: the snapshot would pin
    /// the log that a checkpoint gives back.
    Room,
}

/// The fold of the writer: the pass that runs on its own thread, and when the next one is due.
#[derive(Debug)]
pub(super) struct Folding {
    /// The store, with its held directory where it is in memory.
    file: super::mount::StoreFile,
    state: State,
    /// One more at every redaction, purge and fold of the writer, whatever their answer. A pass
    /// that started at another generation is dropped: a value that a redaction cleared or a purge
    /// dropped can be in its snapshot, and a fold of the writer moved the watermark past it.
    generation: u64,
    /// When the last pass started or ended.
    last: Instant,
    /// The last pass stopped at its bound, or its answer was dropped: the next one starts at once.
    more: bool,
    /// The size of the log, for the allowance of the write-ahead log.
    limits: Arc<Limits>,
    /// [`GROWTH_FLOOR`], [`TIME_CAP`] and [`QUIET_FOR`], shorter in a test.
    bounds: (u64, Duration, Duration),
    /// Since when rows wait with no pass written, and whether the log said so.
    quiet: Option<Instant>,
    told_quiet: bool,
    /// The watermark of the last pass that the log or the time cancelled, how many in a row, and
    /// whether the log said so.
    cancelled: Option<(i64, u32)>,
    told_cancelled: bool,
    /// When the next pass is due once a cancelled thread has ended: at once, or after its interval.
    /// `None` keeps the schedule as it is.
    after_release: Option<bool>,
    /// The hours that a pass reads: [`HOURS_PER_PASS`], fewer in memory after a publication too
    /// large for the room.
    hours: usize,
    /// Whether the last publication was refused for the room in memory.
    refused_for_room: bool,
    /// What the last answer did, for the tests.
    #[cfg(test)]
    outcome: Option<&'static str>,
    /// Whether a redaction or a fold cancels the pass, for the tests of the checks.
    #[cfg(test)]
    cancels: bool,
}

#[derive(Debug)]
enum State {
    Idle,
    Reading(Running),
    /// Cancelled, until its thread has ended.
    Cancelling(Running),
}

/// A pass that runs on its own thread.
struct Running {
    pass: Pass,
    answer: Receiver<Result<Option<Read>, StoreError>>,
    thread: JoinHandle<()>,
    cancel: Arc<AtomicBool>,
    /// The interrupt of the thread's connection, once the thread has opened it.
    interrupt: Arc<Mutex<Option<rusqlite::InterruptHandle>>>,
    /// The smallest size of the write-ahead log seen in the pass, from its start: the growth of the
    /// log is counted from it.
    wal_low: u64,
    /// The answer, where a check of the bounds found it sent while the thread had not yet ended.
    answered: Option<Result<Option<Read>, StoreError>>,
}

impl std::fmt::Debug for Running {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Running")
            .field("pass", &self.pass)
            .field("cancel", &self.cancel)
            .field("wal_low", &self.wal_low)
            .finish_non_exhaustive()
    }
}

/// What the writer knew at the start of a pass.
#[derive(Debug, Clone, Copy)]
struct Pass {
    generation: u64,
    /// The switches that the thread reads with.
    reading: Privacy,
    started: Instant,
}

/// What the thread read, on one snapshot.
#[derive(Debug)]
pub(super) struct Read {
    /// The watermarks of the snapshot.
    watermark: Marks,
    /// The last row and the last counted row that the pass folds.
    newest: Marks,
    /// Rows wait past `newest`.
    more: bool,
    folds: Vec<HourFold>,
}

/// What a publication did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Published {
    Written,
    /// A check failed, and nothing was written.
    Dropped(&'static str),
}

impl Folding {
    /// The fold of a writer that starts: its first pass is due at once, so a restart catches up
    /// what the last run left.
    #[cfg(test)]
    pub(super) fn new(path: &Path, limits: Arc<Limits>) -> Self {
        Self::of(super::mount::StoreFile::at(path.to_path_buf()), limits)
    }

    /// [`Self::new`] for `file`, the store with its held directory, which each pass opens.
    pub(super) fn of(file: super::mount::StoreFile, limits: Arc<Limits>) -> Self {
        Self {
            file,
            state: State::Idle,
            generation: 0,
            last: Instant::now()
                .checked_sub(AGGREGATE_EVERY)
                .unwrap_or_else(Instant::now),
            more: true,
            limits,
            bounds: (GROWTH_FLOOR, TIME_CAP, QUIET_FOR),
            quiet: None,
            told_quiet: false,
            cancelled: None,
            told_cancelled: false,
            after_release: None,
            hours: crate::fold::HOURS_PER_PASS,
            refused_for_room: false,
            #[cfg(test)]
            outcome: None,
            #[cfg(test)]
            cancels: true,
        }
    }

    /// A redaction, a purge or a fold of the writer comes: no pass that started before it writes,
    /// and the pass that runs is cancelled, so its snapshot does not keep in the log what a
    /// redaction cleared. The redaction does not wait for its end; the scrub does.
    pub(super) fn moved(&mut self, why: Cancel) {
        self.generation = self.generation.wrapping_add(1);
        #[cfg(test)]
        if !self.cancels {
            return;
        }
        self.cancel(why);
    }

    /// A fold of the writer, `fold_now`, folded a pass: it is the pass that was due, so the next
    /// one waits its interval, or comes at once where `more` rows wait. The writer cuts the log
    /// after it, as after a pass on a snapshot. It is the latest word on when the next pass is due,
    /// so the end of a pass cancelled before it changes nothing.
    pub(super) fn folded_now(&mut self, more: bool) {
        self.last = Instant::now();
        self.more = more;
        self.after_release = None;
    }

    /// The growth of the write-ahead log that a pass may hold: a sixteenth of `retention_mib`,
    /// 16 MiB at least.
    pub(super) fn allowance(&self) -> u64 {
        let allowance = self.bounds.0.max(self.limits.get().max_bytes / 16);
        // In memory at most an eighth of the room, the size that `journal_size_limit` keeps: a
        // sixteenth of `retention_mib` with its floor of 16 MiB is the whole of the least room.
        match self.file.held() {
            Some(held) => allowance.min(held.room().bytes() / 8),
            None => allowance,
        }
    }

    /// The log that the snapshot of a pass holds, for the prune by size. While a thread reads, the
    /// prune does not count its growth up to the allowance; once the pass is cancelled, none of it,
    /// as the log is cut when the thread ends, within a statement.
    pub(super) fn held_log(&self) -> Option<prune::HeldLog> {
        match &self.state {
            State::Reading(running) => Some(prune::HeldLog {
                wal_low: running.wal_low,
                allowance: self.allowance(),
            }),
            State::Cancelling(running) => Some(prune::HeldLog {
                wal_low: running.wal_low,
                allowance: u64::MAX,
            }),
            State::Idle => None,
        }
    }

    /// The hours that the next pass reads, for the tests.
    #[cfg(test)]
    pub(super) fn hours_per_pass(&self) -> usize {
        self.hours
    }

    /// Whether a pass may start at the next turn, for the tests.
    #[cfg(test)]
    pub(super) fn is_due(&self) -> bool {
        matches!(self.state, State::Idle) && (self.more || self.last.elapsed() >= AGGREGATE_EVERY)
    }

    /// Make the next pass due, as its interval would, for the tests.
    #[cfg(test)]
    pub(super) fn make_due(&mut self) {
        self.last = Instant::now()
            .checked_sub(AGGREGATE_EVERY)
            .unwrap_or_else(Instant::now);
    }

    /// Cancel the pass that reads, while a store in memory has no room for a write that grows, so
    /// its snapshot does not pin the log that a checkpoint gives back.
    pub(super) fn cancel_for_room(&mut self) {
        if matches!(self.state, State::Reading(_)) {
            self.cancel(Cancel::Room);
        }
    }

    /// Cancel a pass that holds its snapshot past its allowance or its time. The writer calls this
    /// before each prune, so a prune meets a cancelled pass rather than one past its allowance. A
    /// pass whose thread has ended has answered, and its answer is taken, not cancelled.
    pub(super) fn bound(&mut self, connection: &Connection) {
        let allowance = self.allowance();
        let State::Reading(running) = &mut self.state else {
            return;
        };
        // A thread that has sent its answer has read its pass, whether or not it has ended: the
        // answer is kept for the publication, and not cancelled.
        if running.answered.is_none()
            && let Ok(answer) = running.answer.try_recv()
        {
            running.answered = Some(answer);
        }
        if running.answered.is_some() || running.thread.is_finished() {
            return;
        }
        let wal = wal_bytes(self.file.path());
        running.wal_low = running.wal_low.min(wal);
        let grown = wal.saturating_sub(running.wal_low);
        let why = if grown > allowance {
            Cancel::Growth(grown)
        } else if running.pass.started.elapsed() > self.bounds.1 {
            Cancel::Time
        } else {
            return;
        };
        self.cancel(why);
        self.count_cancel(watermark_of(connection).unwrap_or(-1));
    }

    /// [`Self::turn_if`] where a pass may start, for the tests.
    #[cfg(test)]
    pub(super) fn turn(&mut self, connection: &Connection, privacy: &Switches) -> bool {
        self.turn_if(connection, privacy, true)
    }

    /// One turn of the writer: end a cancel whose thread has ended, publish what a thread read,
    /// cancel a pass that holds its snapshot too long, and start the pass that is due where
    /// `may_start`. Says whether a publication wrote, so the prune measures the lists again.
    ///
    /// The writer passes false while a scrub is owed ([`super::scrub::Scrub::holds_the_fold`]): a
    /// new snapshot would hold the log that the scrub must cut, for the whole pass.
    pub(super) fn turn_if(
        &mut self,
        connection: &Connection,
        privacy: &Switches,
        may_start: bool,
    ) -> bool {
        self.release(connection);
        let written = self.take_answer(connection, privacy);
        self.bound(connection);
        self.say_quiet();
        if may_start
            && matches!(self.state, State::Idle)
            && (self.more || self.last.elapsed() >= AGGREGATE_EVERY)
        {
            self.start(privacy);
        }
        written
    }

    /// Cancel the pass that reads, if one does. Its answer is never read. A pass that is already
    /// cancelled keeps its thread, so the stop still waits for it and the prune still sees its log.
    fn cancel(&mut self, why: Cancel) {
        // When the next pass is due once the thread has ended, by the latest cancel: at once after
        // a redaction; after its interval where the log or the time ended it, so a store at its
        // size does not start and cancel a pass at every turn. A fold of the writer sets it itself.
        let after_release = match why {
            Cancel::Redaction => Some(true),
            Cancel::Growth(_) | Cancel::Time | Cancel::Room => Some(false),
            Cancel::Fold | Cancel::Stop => None,
        };
        let running = match std::mem::replace(&mut self.state, State::Idle) {
            State::Reading(running) => running,
            other => {
                if matches!(other, State::Cancelling(_)) && after_release.is_some() {
                    self.after_release = after_release;
                }
                self.state = other;
                return;
            }
        };
        self.after_release = after_release;
        running.cancel.store(true, Ordering::Release);
        if let Some(interrupt) = running
            .interrupt
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            interrupt.interrupt();
        }
        let held_ms = u64::try_from(running.pass.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match why {
            Cancel::Growth(grown) => tracing::info!(target: TARGET,
                wal_grown_bytes = grown,
                held_ms,
                "cancelled a fold of the query log, because its snapshot held a write-ahead log \
                 past its allowance; the next pass waits its interval"
            ),
            Cancel::Time => tracing::info!(target: TARGET,
                held_ms,
                "cancelled a fold of the query log, because its snapshot passed its time; the next \
                 pass waits its interval"
            ),
            Cancel::Redaction | Cancel::Fold | Cancel::Stop | Cancel::Room => {
                tracing::info!(target: TARGET,
                    held_ms,
                    why = ?why,
                    "cancelled a fold of the query log"
                )
            }
        }
        if why != Cancel::Stop {
            self.quiet.get_or_insert_with(Instant::now);
        }
        self.state = State::Cancelling(running);
    }

    /// End a cancel whose thread has ended. The snapshot is released then, so the log is cut at
    /// once rather than at the next prune.
    fn release(&mut self, connection: &Connection) {
        let State::Cancelling(running) = &self.state else {
            return;
        };
        if !running.thread.is_finished() {
            return;
        }
        let State::Cancelling(running) = std::mem::replace(&mut self.state, State::Idle) else {
            return;
        };
        let _ = running.thread.join();
        checkpoint_without_waiting(connection, self.file.path());
        // The latest word on the schedule, a cancel or a fold of the writer, stands.
        if let Some(more) = self.after_release.take() {
            self.last = Instant::now();
            self.more = more;
        }
    }

    /// Cancel the pass that runs, or take the one that was cancelled, and wait [`STOP_WAIT`] at
    /// most for its thread to end. A thread that has not ended by then is a warning: it holds a
    /// read-only connection alone and writes nothing, and it can outlive the stop.
    pub(super) fn stop(&mut self) {
        self.cancel(Cancel::Stop);
        let State::Cancelling(running) = std::mem::replace(&mut self.state, State::Idle) else {
            return;
        };
        let waited = Instant::now();
        while !running.thread.is_finished() && waited.elapsed() < STOP_WAIT {
            std::thread::sleep(Duration::from_millis(5));
        }
        if running.thread.is_finished() {
            let _ = running.thread.join();
        } else {
            tracing::warn!(target: TARGET,
                "the thread of a fold of the query log did not end at the stop; it holds a read \
                 connection alone, and writes nothing"
            );
        }
    }

    /// Warn once where rows wait with no pass written for [`QUIET_FOR`].
    fn say_quiet(&mut self) {
        if !self.told_quiet
            && self
                .quiet
                .is_some_and(|since| since.elapsed() >= self.bounds.2)
        {
            self.told_quiet = true;
            tracing::warn!(target: TARGET,
                "no fold of the query log was written for 30 minutes while rows wait, so the \
                 hourly counts fall behind; redactions, purges or a write-ahead log at its \
                 allowance cancel the passes"
            );
        }
    }

    /// Count a cancel for the log or the time from `watermark`, and warn once where the passes of
    /// one watermark are cancelled [`CANCELLED_IN_A_ROW`] times in a row: the hour is too large to
    /// read within the allowance at the rate of the rows.
    fn count_cancel(&mut self, watermark: i64) {
        let times = match self.cancelled {
            Some((at, times)) if at == watermark => times.saturating_add(1),
            _ => 1,
        };
        self.cancelled = Some((watermark, times));
        if times >= CANCELLED_IN_A_ROW && !self.told_cancelled {
            self.told_cancelled = true;
            tracing::warn!(target: TARGET,
                watermark,
                times,
                allowance_bytes = self.allowance(),
                "the passes of the fold of the query log from one watermark keep being cancelled, \
                 because they hold the write-ahead log past its allowance or read past their time, \
                 so the hourly counts of a busy hour wait until the rate of the rows falls; a \
                 larger retention_mib raises the allowance"
            );
        }
    }

    /// A pass was written, or found nothing to fold: no rows wait.
    fn went_on(&mut self) {
        self.quiet = None;
        self.cancelled = None;
        let told = std::mem::take(&mut self.told_cancelled);
        if std::mem::take(&mut self.told_quiet) || told {
            tracing::info!(target: TARGET, "a fold of the query log was written again");
        }
    }

    fn take_answer(&mut self, connection: &Connection, privacy: &Switches) -> bool {
        let State::Reading(running) = &mut self.state else {
            return false;
        };
        let answer = match running
            .answered
            .take()
            .map_or_else(|| running.answer.try_recv(), Ok)
        {
            Err(TryRecvError::Empty) => return false,
            Err(TryRecvError::Disconnected) => Err(StoreError::failed(
                "folding the query log on a snapshot",
                &"the thread of the fold stopped",
            )),
            Ok(answer) => answer,
        };
        let State::Reading(running) = std::mem::replace(&mut self.state, State::Idle) else {
            return false;
        };
        // The thread sends its answer last, after it closed its connection, so it ends now.
        let Running { pass, thread, .. } = running;
        let _ = thread.join();
        self.last = Instant::now();
        let written = match answer {
            Ok(Some(read)) => self.publish(connection, privacy, pass, &read),
            Ok(None) => {
                self.said("nothing");
                self.went_on();
                false
            }
            Err(error) => {
                self.said("failed");
                self.quiet.get_or_insert_with(Instant::now);
                tracing::warn!(target: TARGET, %error, "could not fold the query log on a snapshot");
                false
            }
        };
        // The snapshot is released, so the log that it held is cut now, not at the next prune.
        checkpoint_without_waiting(connection, self.file.path());
        written
    }

    fn publish(
        &mut self,
        connection: &Connection,
        privacy: &Switches,
        pass: Pass,
        read: &Read,
    ) -> bool {
        let took_ms = u64::try_from(pass.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let hours = read.folds.len();
        let written = match self.room_for(connection, read) {
            Some(why) => Ok(Published::Dropped(why)),
            None => self.write(connection, privacy, pass, read),
        };
        if matches!(written, Ok(Published::Written)) {
            self.hours = (self.hours * 2).min(crate::fold::HOURS_PER_PASS);
            super::admit::writer::clear_data_aim();
        }
        match written {
            Ok(Published::Written) => {
                self.said("written");
                self.went_on();
                self.more = read.more;
                tracing::info!(target: TARGET,
                    hours,
                    from_id = read.watermark.rows.saturating_add(1),
                    to_id = read.newest.rows,
                    to_counted_id = read.newest.counted,
                    took_ms,
                    "folded hours of the query log on a snapshot of their own"
                );
                true
            }
            Ok(Published::Dropped(why)) if std::mem::take(&mut self.refused_for_room) => {
                // Not at once: a pass read again at once would hold the log while the room is
                // short, and be refused again.
                self.said(why);
                self.quiet.get_or_insert_with(Instant::now);
                self.more = false;
                self.last = Instant::now();
                tracing::info!(target: TARGET,
                    hours,
                    next_hours = self.hours,
                    took_ms,
                    why,
                    "dropped a fold of the query log in memory, and the next pass, with fewer \
                     hours, waits its interval"
                );
                false
            }
            Ok(Published::Dropped(why)) => {
                self.said(why);
                self.quiet.get_or_insert_with(Instant::now);
                self.more = true;
                tracing::info!(target: TARGET,
                    hours,
                    took_ms,
                    why,
                    "dropped a fold of the query log, and the next pass starts at once"
                );
                false
            }
            Err(error) => {
                self.said("failed");
                self.quiet.get_or_insert_with(Instant::now);
                tracing::warn!(target: TARGET, %error, "could not write a fold of the query log");
                false
            }
        }
    }

    /// The checks and the write, in one transaction of the writer. The lists count their pages
    /// as the writer's file lays them out now.
    /// Why a store in memory has no room for the publication of `read` now, or `None` where it
    /// has. Its bound counts the rows that it deletes too. A refusal cuts the hours of the next
    /// pass to those that the room left can take, down to one, and the next pass waits its
    /// interval.
    fn room_for(&mut self, connection: &Connection, read: &Read) -> Option<&'static str> {
        let held = self.file.held()?;
        let room = held.room();
        let measured = super::admit::measure(held, connection);
        let bound = crate::fold::fold_bound(connection, &read.folds);
        let (measure, bound) = match (measured, bound) {
            (Ok(measure), Ok(bound)) => (measure, bound),
            _ => {
                self.refused_for_room = true;
                return Some("the room of the query log in memory could not be measured");
            }
        };
        if super::admit::admit(measure, bound, super::admit::Kind::Grows, room)
            == super::admit::Admission::Admitted
        {
            return None;
        }
        let left = room
            .bytes()
            .saturating_sub(super::admit::reserve(room))
            .saturating_sub(measure.taken);
        let read_hours = u64::try_from(read.folds.len().max(1)).unwrap_or(1);
        let fit = usize::try_from(read_hours.saturating_mul(left) / bound.max(1)).unwrap_or(1);
        self.hours = fit.min(self.hours.saturating_sub(1)).max(1);
        // Where not one hour fits, the prune frees what it lacks first.
        if fit == 0 {
            crate::checks::aim_for_a_fold(connection, held, bound / read_hours);
        }
        self.refused_for_room = true;
        Some("the query log in memory has no room for it now")
    }

    fn write(
        &self,
        connection: &Connection,
        privacy: &Switches,
        pass: Pass,
        read: &Read,
    ) -> Result<Published, StoreError> {
        if pass.generation != self.generation {
            return Ok(Published::Dropped(
                "a redaction or a fold came after the read",
            ));
        }
        connection
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|error| StoreError::failed("starting the write of a fold", &error))?;
        let written = (|| {
            if marks_of(connection)? != read.watermark {
                return Ok(Published::Dropped("the watermark moved after the read"));
            }
            // Read in the transaction: a reload after this comes after the publication.
            if !privacy.known() || privacy.reading() != pass.reading {
                return Ok(Published::Dropped(
                    "the privacy switches changed after the read",
                ));
            }
            write_folds(connection, &read.folds, read.newest)?;
            Ok(Published::Written)
        })();
        let ended = match written {
            Ok(Published::Written) => connection.execute_batch("COMMIT"),
            _ => connection.execute_batch("ROLLBACK"),
        };
        if let Err(error) = ended {
            let _ = connection.execute_batch("ROLLBACK");
            return Err(StoreError::failed("finishing the write of a fold", &error));
        }
        written
    }

    /// Start a pass on its own thread. A pass waits for a generation to say what may be folded,
    /// as [`super::aggregate`] does. A thread that cannot start is a warning, and the next pass
    /// tries again at the interval: the writer never runs the pass itself.
    fn start(&mut self, privacy: &Switches) {
        self.last = Instant::now();
        if !privacy.known() {
            self.more = true;
            return;
        }
        self.more = false;
        let reading = privacy.reading();
        let (sender, answer) = std::sync::mpsc::channel();
        let file = self.file.clone();
        let hours = self.hours;
        let cancel = Arc::new(AtomicBool::new(false));
        let interrupt = Arc::new(Mutex::new(None));
        let (stops, interrupts) = (Arc::clone(&cancel), Arc::clone(&interrupt));
        let wal_low = wal_bytes(self.file.path());
        #[cfg(test)]
        let points = held::take(self.file.path());
        let thread = std::thread::Builder::new().name("query-log-fold".to_owned());
        #[cfg(test)]
        let thread = held::fail_a_start().map_or(Ok(thread), Err);
        #[cfg(not(test))]
        let thread = std::io::Result::Ok(thread);
        let spawned = thread.and_then(|thread| {
            thread.spawn(move || {
                #[cfg(test)]
                held::install(points, Arc::clone(&stops));
                let read = read_pass(&file, reading, &stops, &interrupts, hours);
                #[cfg(test)]
                let worked = read.is_ok();
                // A writer that stopped needs no answer.
                let _ = sender.send(read);
                #[cfg(test)]
                held::stop(Stop::Sent);
                #[cfg(test)]
                held::finish(worked);
            })
        });
        match spawned {
            Ok(thread) => {
                self.state = State::Reading(Running {
                    pass: Pass {
                        generation: self.generation,
                        reading,
                        started: Instant::now(),
                    },
                    answer,
                    thread,
                    cancel,
                    interrupt,
                    wal_low,
                    answered: None,
                });
            }
            Err(error) => {
                self.quiet.get_or_insert_with(Instant::now);
                tracing::warn!(target: TARGET,
                    %error,
                    "could not start the thread of the fold of the query log, so the next pass \
                     tries again"
                );
            }
        }
    }

    /// Note what an answer did, for the tests.
    #[cfg_attr(not(test), allow(clippy::unused_self))]
    const fn said(&mut self, _outcome: &'static str) {
        #[cfg(test)]
        {
            self.outcome = Some(_outcome);
        }
    }

    /// What the last answer did, once.
    #[cfg(test)]
    pub(super) const fn take_outcome(&mut self) -> Option<&'static str> {
        self.outcome.take()
    }

    /// Whether a pass runs on its own thread.
    #[cfg(test)]
    pub(super) const fn reading(&self) -> bool {
        matches!(self.state, State::Reading(_))
    }

    /// Whether a pass still reads on its snapshot: it runs on its own thread, is not cancelled,
    /// has not answered and its thread has not ended. [`Self::bound`] takes an answer that came,
    /// so after it a pass that read to its end does not count. The writer reads this for the
    /// prune by size, before the turn of the fold publishes the pass and starts the next one.
    pub(super) fn reads_on_its_snapshot(&self) -> bool {
        match &self.state {
            State::Reading(running) => running.answered.is_none() && !running.thread.is_finished(),
            State::Idle | State::Cancelling(_) => false,
        }
    }

    /// Make the next pass due, as if its interval had gone by.
    #[cfg(test)]
    pub(super) const fn due_now(&mut self) {
        self.more = true;
    }

    /// Whether a cancelled pass waits for its thread to end.
    #[cfg(test)]
    pub(super) const fn cancelling(&self) -> bool {
        matches!(self.state, State::Cancelling(_))
    }

    /// Whether the log warned that no pass was written.
    #[cfg(test)]
    pub(super) const fn told_quiet(&self) -> bool {
        self.told_quiet
    }

    /// Whether the log warned that the passes of one watermark keep being cancelled.
    #[cfg(test)]
    pub(super) const fn told_cancelled(&self) -> bool {
        self.told_cancelled
    }

    /// A redaction and a fold of the writer cancel no pass, so a test can show what the checks of
    /// the publication do alone.
    #[cfg(test)]
    pub(super) const fn keep_reading(&mut self) {
        self.cancels = false;
    }

    /// [`GROWTH_FLOOR`], [`TIME_CAP`] and [`QUIET_FOR`] of a test.
    #[cfg(test)]
    pub(super) const fn with_bounds(mut self, floor: u64, cap: Duration, quiet: Duration) -> Self {
        self.bounds = (floor, cap, quiet);
        self
    }
}

impl Drop for Folding {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The error of a pass that the writer cancelled.
fn cancelled(cancel: &AtomicBool) -> Result<(), StoreError> {
    match cancel.load(Ordering::Acquire) {
        true => Err(StoreError::failed(
            "folding the query log on a snapshot",
            &"the writer cancelled the pass",
        )),
        false => Ok(()),
    }
}

/// Read one pass on a snapshot of its own connection. `None` where no hour waits.
///
/// The thread opens the connection, so the writer does no work of the pass. The connection is
/// closed before the answer goes, so an answer proves that the snapshot is released.
fn read_pass(
    file: &super::mount::StoreFile,
    reading: Privacy,
    cancel: &Arc<AtomicBool>,
    interrupt: &Mutex<Option<rusqlite::InterruptHandle>>,
    hours: usize,
) -> Result<Option<Read>, StoreError> {
    let mut connection = file.read_only()?;
    // A statement that runs when the cancel comes ends within `CHECK_EVERY` steps. In memory the
    // guard of its memory joins the check, every tenth call, as often as its own handler reads it
    // (`telemetry::guard`).
    let watching = Arc::clone(cancel);
    let guard = file.guard().map(super::guard::Guard::watch);
    let mut calls: u32 = 0;
    super::guard::put_handler(&mut connection, CHECK_EVERY, move || {
        calls = calls.wrapping_add(1);
        watching.load(Ordering::Acquire)
            || (calls.is_multiple_of(10) && guard.as_ref().is_some_and(super::guard::Watch::passed))
    })
    .map_err(|error| StoreError::failed("starting the read of a fold", &error))?;
    *interrupt.lock().unwrap_or_else(PoisonError::into_inner) =
        Some(connection.get_interrupt_handle());
    #[cfg(test)]
    held::stop(Stop::Opened);
    cancelled(cancel)?;
    connection
        .execute_batch("BEGIN")
        .map_err(|error| StoreError::failed("starting the read of a fold", &error))?;
    let read = read_hours(&connection, reading, cancel, hours);
    let _ = connection.execute_batch("COMMIT");
    drop(connection);
    #[cfg(test)]
    held::stop(Stop::Answer);
    read
}

/// The hours of the pass and the read of each, inside the read transaction: the first read takes
/// the snapshot, and every read after it sees that state of the file.
fn read_hours(
    connection: &Connection,
    reading: Privacy,
    cancel: &AtomicBool,
    hours: usize,
) -> Result<Option<Read>, StoreError> {
    let watermark = marks_of(connection)?;
    let (hours, newest, more) = pending(connection, hours)?;
    #[cfg(test)]
    held::stop(Stop::Pending);
    if hours.is_empty() {
        return Ok(None);
    }
    tracing::info!(target: TARGET,
        watermark = watermark.rows,
        counted_watermark = watermark.counted,
        hours = hours.len(),
        "folding the query log on a snapshot of its own"
    );
    let folds = hours
        .iter()
        .map(|&hour| {
            cancelled(cancel)?;
            read_hour(connection, hour, reading)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(Read {
        watermark,
        newest,
        more,
        folds,
    }))
}
