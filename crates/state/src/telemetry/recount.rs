//! The measure of the lists of the hours where their count is not known, off the writer thread
//! (ADR-323): after the migration that adds the count, after a `VACUUM`, and after a count that
//! fell below zero.
//!
//! `dbstat` reads every page of the lists, minutes of them at the top of `retention_mib`, and the
//! writer is the only writer of the query log. So a thread of its own measures them, on a read
//! snapshot that reads the count too. The writes go on meanwhile and add their pages to the
//! count, so the measure adds to it the difference that it found at the snapshot. A small file is
//! measured on the writer as before.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Instant, SystemTime};

use rusqlite::Connection;

use super::pages::{self, Count};
use super::share::{lists_bytes, lists_bytes_until};
use super::{StoreError, pragma_number};

/// The target of the events here. It is fixed, so that a move of the module keeps the target that
/// `manual/observability.md` names.
const TARGET: &str = "state::telemetry::recount";

/// The most live data a file holds for its lists to be measured on the writer: the lists are part
/// of it. `dbstat` read 552 MiB in 0.6 s from the cache of the system and in 6.2 s from the disk,
/// so 128 MiB takes about 0.1 s from the cache and about 1.5 s from the disk, once.
pub(super) const ON_THE_WRITER: u64 = 128 * 1024 * 1024;

/// What a recount found, at the snapshot where it read `at`.
#[derive(Debug)]
struct Measured {
    at: Count,
    pages: u64,
    bytes: u64,
}

/// A recount that runs on its own thread.
struct Running {
    answer: Receiver<Result<Measured, StoreError>>,
    /// Set by the thread before it answers, so the writer can make a pass due for it.
    ended: Arc<AtomicBool>,
    /// Set by the writer that stops. The thread reads it before each tree and every 1024 pages,
    /// so it ends there, and the interrupt ends the statement that runs.
    cancelled: Arc<AtomicBool>,
    interrupt: rusqlite::InterruptHandle,
    started: Instant,
    started_at: SystemTime,
}

impl std::fmt::Debug for Running {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Running")
            .field("ended", &self.ended)
            .field("cancelled", &self.cancelled)
            .field("started_at", &self.started_at)
            .finish_non_exhaustive()
    }
}

/// The measure of the lists where their count is not known, kept by the pruning of the writer.
#[derive(Debug)]
pub(super) struct Recount {
    running: Option<Running>,
    on_the_writer: u64,
    /// The store that a recount reads, with its held directory, where the writer gave one.
    file: Option<super::mount::StoreFile>,
    /// The points where a test holds the next thread.
    #[cfg(test)]
    held: Points,
}

impl Recount {
    pub(super) const fn new() -> Self {
        Self::up_to(ON_THE_WRITER)
    }

    /// A recount that measures on the writer up to `on_the_writer` bytes of live data.
    pub(super) const fn up_to(on_the_writer: u64) -> Self {
        Self {
            running: None,
            on_the_writer,
            file: None,
            #[cfg(test)]
            held: None,
        }
    }

    /// This recount, reading `file` in place of the path that it is given.
    pub(super) fn holding(mut self, file: super::mount::StoreFile) -> Self {
        self.file = Some(file);
        self
    }

    /// Whether a recount ended and waits for the writer to read it.
    pub(super) fn ended(&self) -> bool {
        self.running
            .as_ref()
            .is_some_and(|running| running.ended.load(Ordering::Acquire))
    }

    /// Whether a recount runs on its own thread.
    #[cfg(test)]
    pub(super) const fn running(&self) -> bool {
        self.running.is_some()
    }

    /// Whether a recount reads on its own thread now, so its snapshot holds the write-ahead log:
    /// it runs and has not ended (review LS-Y-001).
    pub(super) fn holds_the_log(&self) -> bool {
        self.running.is_some() && !self.ended()
    }

    /// Hold the next thread at the points of [`held::Held`].
    #[cfg(test)]
    pub(super) fn hold(&mut self) -> held::Held {
        let (held, points) = held::pair();
        self.held = Some(points);
        held
    }

    /// The pages of the lists: from a count that is known, or from a measure that sets it. `None`
    /// while a recount runs. An error where the recount failed, so the caller waits its minute.
    pub(super) fn pages(
        &mut self,
        connection: &Connection,
        path: &Path,
        page_size: u64,
    ) -> Result<Option<u64>, StoreError> {
        let count = Count::read(connection)?;
        if let Some(pages) = count.pages() {
            return Ok(Some(pages));
        }
        if let Some(running) = self.running.as_ref() {
            match running.answer.try_recv() {
                Err(TryRecvError::Empty) => return Ok(None),
                Err(TryRecvError::Disconnected) => {
                    self.running = None;
                    return Err(StoreError::failed(
                        "measuring the hourly lists on a snapshot",
                        &"the thread of the measure stopped",
                    ));
                }
                Ok(answer) => {
                    let running = self.running.take();
                    let measured = answer?;
                    if let Some(running) = running {
                        said(&running, measured.bytes);
                    }
                    if pages::settle(connection, measured.at, measured.pages)? {
                        return Ok(Count::read(connection)?.pages());
                    }
                    // Forgotten since the snapshot, as around a `VACUUM`: measured again below.
                }
            }
        }
        let count = Count::read(connection)?;
        let data = pragma_number(connection, "page_count")
            .saturating_sub(pragma_number(connection, "freelist_count"))
            .saturating_mul(page_size);
        if data > self.on_the_writer {
            self.start(path)?;
            return Ok(None);
        }
        let started = Instant::now();
        let started_at = SystemTime::now();
        #[cfg(test)]
        super::share::measures::add();
        let bytes = lists_bytes(connection)?;
        let measured = bytes / page_size.max(1);
        pages::settle(connection, count, measured)?;
        if started.elapsed().as_secs() >= 1 {
            tracing::info!(target: TARGET,
                started_ms = millis(started_at),
                took_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                bytes,
                "measured the pages of the hourly lists of the query log on the writer"
            );
        }
        Ok(Some(measured))
    }

    /// Give up the measure that runs, where one does. A `VACUUM` repacked the lists that its
    /// snapshot can hold, and the forget after it can have failed and left the epoch as it was
    /// (review R-LM2-001). Its answer is never read, and the next pass starts another. The thread
    /// ends at its next check.
    pub(super) fn give_up(&mut self) {
        if let Some(running) = self.running.take() {
            running.cancelled.store(true, Ordering::Release);
            running.interrupt.interrupt();
        }
    }

    /// Start a recount on its own thread and its own read-only connection.
    fn start(&mut self, path: &Path) -> Result<(), StoreError> {
        let connection = match &self.file {
            Some(file) => file.read_only()?,
            None => super::mount::StoreFile::at(path.to_path_buf()).read_only()?,
        };
        let interrupt = connection.get_interrupt_handle();
        let (sender, answer) = std::sync::mpsc::channel();
        let ended = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        let ends = Arc::clone(&ended);
        let stops = Arc::clone(&cancelled);
        #[cfg(test)]
        let points = self.held.take();
        #[cfg(not(test))]
        let points = ();
        std::thread::Builder::new()
            .name("query-log-recount".to_owned())
            .spawn(move || {
                let measured = measure(&connection, &stops, points);
                ends.store(true, Ordering::Release);
                // The writer that hung up has stopped, and needs no answer.
                let _ = sender.send(measured);
            })
            .map_err(|error| {
                StoreError::failed("starting the measure of the hourly lists", &error)
            })?;
        let started_at = SystemTime::now();
        tracing::info!(target: TARGET,
            started_ms = millis(started_at),
            "measuring the pages of the hourly lists of the query log on a snapshot of their own; \
             until it ends, rows give way by age and not by size"
        );
        self.running = Some(Running {
            answer,
            ended,
            cancelled,
            interrupt,
            started: Instant::now(),
            started_at,
        });
        Ok(())
    }
}

impl Drop for Recount {
    /// A writer that stops does not wait for the measure. It cancels it: the thread ends at its
    /// next check, before the next tree or within 1024 pages, and the statement that runs is
    /// interrupted. An interrupt alone is lost where no statement runs (review R-LM-003).
    fn drop(&mut self) {
        self.give_up();
    }
}

/// The points where a test holds the thread (`recount_tests.rs`).
#[cfg(test)]
use super::recount_tests::held;
#[cfg(test)]
type Points = Option<held::Points>;
#[cfg(not(test))]
type Points = ();

/// The count and the pages of the lists, on one read snapshot: the first read after `BEGIN` takes
/// it, and every read up to the `COMMIT` sees that state of the file.
fn measure(
    connection: &Connection,
    cancelled: &AtomicBool,
    points: Points,
) -> Result<Measured, StoreError> {
    let failed = |error: rusqlite::Error| {
        StoreError::failed("measuring the hourly lists on a snapshot", &error)
    };
    connection.execute_batch("BEGIN").map_err(failed)?;
    let measured = (|| {
        #[cfg(test)]
        held::before_the_read(points.as_ref())?;
        let at = Count::read(connection)?;
        #[cfg(test)]
        held::after_the_read(points.as_ref())?;
        let page_size = pages::number(connection, "page_size")
            .map_err(failed)?
            .max(1);
        let bytes = lists_bytes_until(connection, &|| {
            #[cfg(test)]
            held::checked(points.as_ref());
            cancelled.load(Ordering::Acquire)
        })?;
        Ok(Measured {
            at,
            pages: bytes / page_size,
            bytes,
        })
    })();
    let _ = connection.execute_batch("COMMIT");
    #[cfg(not(test))]
    let () = points;
    measured
}

/// The end of a recount, with what it took and found.
fn said(running: &Running, bytes: u64) {
    tracing::info!(target: TARGET,
        started_ms = millis(running.started_at),
        took_ms = u64::try_from(running.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        bytes,
        "measured the pages of the hourly lists of the query log on a snapshot of their own"
    );
}

fn millis(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}
