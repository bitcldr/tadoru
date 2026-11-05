//! The fold of the hours on a snapshot of its own, off the writer thread (ADR-325).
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

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::thread::JoinHandle;
use std::time::Instant;

use rusqlite::Connection;

#[cfg(test)]
use super::folding_tests::held::{self, Stop};
use super::{
    AGGREGATE_EVERY, HourFold, Privacy, Reading, StoreError, pending, read_hour, watermark_of,
    write_folds,
};

/// The fold of the writer: the pass that runs on its own thread, and when the next one is due.
#[derive(Debug)]
pub(super) struct Folding {
    path: PathBuf,
    state: State,
    /// One more at every redaction, purge and fold of the writer, whatever their answer. A pass
    /// that started at another generation is dropped: a value that a redaction cleared or a purge
    /// dropped can be in its snapshot, and a fold of the writer moved the watermark past it.
    generation: u64,
    /// When the last pass started or ended.
    last: Instant,
    /// The last pass stopped at its bound, or its answer was dropped: the next one starts at once.
    more: bool,
    /// What the last answer did, for the tests.
    #[cfg(test)]
    outcome: Option<&'static str>,
}

#[derive(Debug)]
enum State {
    Idle,
    Reading(Running),
}

/// A pass that runs on its own thread.
#[derive(Debug)]
struct Running {
    pass: Pass,
    answer: Receiver<Result<Option<Read>, StoreError>>,
    thread: JoinHandle<()>,
}

/// What the writer knew at the start of a pass.
#[derive(Debug, Clone, Copy)]
struct Pass {
    generation: u64,
    /// The switches that the thread reads with.
    reading: Reading,
    started: Instant,
}

/// What the thread read, on one snapshot.
#[derive(Debug)]
pub(super) struct Read {
    /// The watermark of the snapshot.
    watermark: i64,
    /// The last row that the pass folds.
    newest: i64,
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
    pub(super) fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            state: State::Idle,
            generation: 0,
            last: Instant::now()
                .checked_sub(AGGREGATE_EVERY)
                .unwrap_or_else(Instant::now),
            more: true,
            #[cfg(test)]
            outcome: None,
        }
    }

    /// A redaction, a purge or a fold of the writer comes: no pass that started before it writes.
    pub(super) const fn moved(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }

    /// One turn of the writer: publish what a thread read, and start the pass that is due. Says
    /// whether a publication wrote, so the prune measures the lists again.
    pub(super) fn turn(&mut self, connection: &Connection, privacy: &Privacy) -> bool {
        let written = self.take_answer(connection, privacy);
        if matches!(self.state, State::Idle)
            && (self.more || self.last.elapsed() >= AGGREGATE_EVERY)
        {
            self.start(privacy);
        }
        written
    }

    fn take_answer(&mut self, connection: &Connection, privacy: &Privacy) -> bool {
        let State::Reading(running) = &self.state else {
            return false;
        };
        let answer = match running.answer.try_recv() {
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
        match answer {
            Ok(Some(read)) => self.publish(connection, privacy, pass, &read),
            Ok(None) => {
                self.said("nothing");
                false
            }
            Err(error) => {
                self.said("failed");
                tracing::warn!(%error, "could not fold the query log on a snapshot");
                false
            }
        }
    }

    fn publish(
        &mut self,
        connection: &Connection,
        privacy: &Privacy,
        pass: Pass,
        read: &Read,
    ) -> bool {
        let took_ms = u64::try_from(pass.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let hours = read.folds.len();
        match self.write(connection, privacy, pass, read) {
            Ok(Published::Written) => {
                self.said("written");
                self.more = read.more;
                tracing::info!(
                    hours,
                    from_id = read.watermark.saturating_add(1),
                    to_id = read.newest,
                    took_ms,
                    "folded hours of the query log on a snapshot of their own"
                );
                true
            }
            Ok(Published::Dropped(why)) => {
                self.said(why);
                self.more = true;
                tracing::info!(
                    hours,
                    took_ms,
                    why,
                    "dropped a fold of the query log, and the next pass starts at once"
                );
                false
            }
            Err(error) => {
                self.said("failed");
                tracing::warn!(%error, "could not write a fold of the query log");
                false
            }
        }
    }

    /// The checks and the write, in one transaction of the writer. The lists count their pages
    /// as the writer's file lays them out now (ADR-323).
    fn write(
        &self,
        connection: &Connection,
        privacy: &Privacy,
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
            if watermark_of(connection)? != read.watermark {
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
    fn start(&mut self, privacy: &Privacy) {
        self.last = Instant::now();
        if !privacy.known() {
            self.more = true;
            return;
        }
        self.more = false;
        let reading = privacy.reading();
        let (sender, answer) = std::sync::mpsc::channel();
        let path = self.path.clone();
        #[cfg(test)]
        let points = held::take(&self.path);
        let thread = std::thread::Builder::new().name("query-log-fold".to_owned());
        #[cfg(test)]
        let thread = held::fail_a_start().map_or(Ok(thread), Err);
        #[cfg(not(test))]
        let thread = std::io::Result::Ok(thread);
        let spawned = thread.and_then(|thread| {
            thread.spawn(move || {
                #[cfg(test)]
                held::install(points);
                let read = read_pass(&path, reading);
                #[cfg(test)]
                held::finish(read.is_ok());
                // A writer that stopped needs no answer.
                let _ = sender.send(read);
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
                });
            }
            Err(error) => tracing::warn!(
                %error,
                "could not start the thread of the fold of the query log, so the next pass tries \
                 again"
            ),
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

    /// Make the next pass due, as if its interval had gone by.
    #[cfg(test)]
    pub(super) const fn due_now(&mut self) {
        self.more = true;
    }
}

/// Read one pass on a snapshot of its own connection. `None` where no hour waits.
///
/// The thread opens the connection, so the writer does no work of the pass. The connection is
/// closed before the answer goes, so an answer proves that the snapshot is released.
fn read_pass(path: &Path, reading: Reading) -> Result<Option<Read>, StoreError> {
    let connection = Connection::open_with_flags(
        crate::open::resolved(path)?,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_URI
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|error| StoreError::unopenable(path, &error))?;
    connection
        .busy_timeout(crate::open::BUSY_TIMEOUT)
        .map_err(|error| StoreError::unopenable(path, &error))?;
    #[cfg(test)]
    held::stop(Stop::Opened);
    connection
        .execute_batch("BEGIN")
        .map_err(|error| StoreError::failed("starting the read of a fold", &error))?;
    let read = read_hours(&connection, reading);
    let _ = connection.execute_batch("COMMIT");
    drop(connection);
    #[cfg(test)]
    held::stop(Stop::Answer);
    read
}

/// The hours of the pass and the read of each, inside the read transaction: the first read takes
/// the snapshot, and every read after it sees that state of the file.
fn read_hours(connection: &Connection, reading: Reading) -> Result<Option<Read>, StoreError> {
    let watermark = watermark_of(connection)?;
    let (hours, newest, more) = pending(connection)?;
    #[cfg(test)]
    held::stop(Stop::Pending);
    if hours.is_empty() {
        return Ok(None);
    }
    tracing::info!(
        watermark,
        hours = hours.len(),
        "folding the query log on a snapshot of its own"
    );
    let folds = hours
        .iter()
        .map(|&hour| read_hour(connection, hour, reading))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(Read {
        watermark,
        newest,
        more,
        folds,
    }))
}
