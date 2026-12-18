//! The redaction of the flow: the tickets that a request gives, the state of the requests behind
//! the lock of the state, and the job file `redaction.pending` of the tree.
//!
//! A caller hands its request to the writer and waits up to its limit. The writer takes the hold
//! that keeps a backup out, and in that one turn it matches the request, checks it, picks the job
//! or the next job, sets it written and writes it into the job file. So no step of the job comes
//! between the choice and the write. Each request has one state, and the first of the caller and
//! the writer that sets it wins: a request that gave up is never written, and a written request
//! always gets its ticket.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::shared::Shared;
use crate::Column;
use crate::durable::{DurableError, Tree};
use crate::frame::{self, Before, Body, Budget, Job, State as FrameState};
use crate::segment::Reading;

#[cfg(test)]
mod answer_tests;
pub(in crate::flow) mod clear;
#[cfg(test)]
mod clear_tests;
#[cfg(test)]
pub(in crate::flow) mod damaged_tests;
#[cfg(test)]
mod done_tests;
#[cfg(test)]
mod fault_tests;
#[cfg(test)]
mod finish_tests;
#[cfg(test)]
mod forget_tests;
#[cfg(test)]
mod gone_life_tests;
#[cfg(test)]
mod gone_tests;
#[cfg(test)]
mod head_tests;
#[cfg(test)]
mod held_tests;
#[cfg(test)]
mod lists_tests;
#[cfg(test)]
mod load_tests;
#[cfg(test)]
mod lock_tests;
#[cfg(test)]
mod months_tests;
#[cfg(test)]
mod ninth_tests;
#[cfg(test)]
mod owed_tests;
#[cfg(test)]
mod retention_tests;
#[cfg(test)]
mod rewrite_tests;
#[cfg(test)]
mod room_tests;
#[cfg(test)]
mod room_wait_tests;
#[cfg(test)]
mod room_wake_tests;
#[cfg(test)]
pub(in crate::flow) mod split_clear_tests;
#[cfg(test)]
mod split_hold_tests;
#[cfg(test)]
mod split_more_tests;
#[cfg(test)]
mod split_round_tests;
#[cfg(test)]
mod split_tests;
#[cfg(test)]
mod step_one_tests;
#[cfg(test)]
mod strays_tests;
#[cfg(test)]
mod tries_tests;
#[cfg(test)]
pub(in crate::flow) mod walk_tests;

/// The target of the events here. It is fixed, so that a move of the module keeps it.
const TARGET: &str = "state::telemetry::flow::redact";

/// The file of the job, at the root of the tree.
pub(crate) const JOB_FILE: &str = "redaction.pending";

/// The results that the flow keeps, the newest last.
pub(crate) const RESULTS: usize = 128;

/// The ticket of a request: the id of its job and its number in the job. It stays true across
/// the change-over of a next job into the job, as the next job keeps its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ticket {
    pub(crate) job: u64,
    pub(crate) request: u32,
}

impl Ticket {
    /// The id of the job of the ticket.
    #[must_use]
    pub const fn job(&self) -> u64 {
        self.job
    }

    /// The number of the request in its job.
    #[must_use]
    pub const fn request(&self) -> u32 {
        self.request
    }
}

/// What a request cleared, once its job ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cleared {
    /// The record of the job could not be written, so no row of the part says that it ran.
    pub record_lost: bool,
}

/// Where a ticket stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The ticket is in the job or the next job.
    Pending,
    /// The job of the ticket ended.
    Done(Cleared),
    /// The limit passed while the ticket was pending.
    TimedOut,
    /// The flow knows nothing of the ticket. A missing record never means cleared.
    Unknown,
}

/// Why a request got no ticket. Nothing was written for it, except for [`Self::Unsettled`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RedactError {
    /// `who` is empty or longer than 1,024 bytes.
    #[error("the asker of a redaction is empty or too long")]
    BadWho,
    /// A request of the clients came before the switches of privacy were read.
    #[error("the switches of privacy are not read yet")]
    PrivacyNotRead,
    /// The log has no room for the job.
    #[error("no room in the query log for a redaction")]
    NoRoom,
    /// The job or the next job holds 64 requests.
    #[error("too many requests of a redaction wait")]
    TooMany,
    /// A backup held the lock of the tree past the limit.
    #[error("a backup holds the query log")]
    Busy,
    /// The writes of the log stopped.
    #[error("the query log writes nothing more until a restart")]
    Stopped,
    /// A write of the job file failed.
    #[error("the job file of a redaction was not written: {0}")]
    Failed(String),
    /// The writer took the request before the limit, and its write of the job file did not end
    /// within it: the job file can hold the request under this ticket, or not. Unlike every other
    /// error, it does not say that nothing was written.
    #[error("the job file of a redaction was still being written at the limit")]
    Unsettled(Ticket),
}

/// The state of one request, behind the lock of the state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Asked {
    /// It waits for its turn of the writer.
    Waiting,
    /// Its caller passed its limit first: the writer writes nothing for it.
    GaveUp,
    /// The writer set it written, and writes it now, with this ticket where the write ends.
    Written(Ticket),
    /// The job file holds it.
    Ticket(Ticket),
    /// The writer refused it, or its write failed. Memory did not change.
    Refused(RedactError),
}

/// A request that waits for the writer.
#[derive(Clone)]
pub(crate) struct Ask {
    pub(crate) token: u64,
    pub(crate) who: String,
    pub(crate) at: i64,
    pub(crate) column: Column,
    pub(crate) purge: bool,
    pub(crate) state: Asked,
    /// The moment of the monotonic clock of the flow past which the writer writes nothing for it:
    /// the writer reads it under the lock that sets it written.
    pub(crate) deadline: Duration,
}

/// The `Debug` of a request holds no identity: only the size of `who`.
impl std::fmt::Debug for Ask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ask")
            .field("token", &self.token)
            .field("who_bytes", &self.who.len())
            .field("column", &self.column)
            .field("purge", &self.purge)
            .field("state", &self.state)
            .finish()
    }
}

/// The tickets of the job and of the next job, as the writer published them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Pending {
    pub(crate) job: Option<(u64, Vec<u32>)>,
    pub(crate) next: Option<(u64, Vec<u32>)>,
}

impl Pending {
    /// Whether `ticket` is in the job or the next job.
    pub(crate) fn holds(&self, ticket: Ticket) -> bool {
        [&self.job, &self.next]
            .into_iter()
            .flatten()
            .any(|(job, numbers)| *job == ticket.job && numbers.contains(&ticket.request))
    }
}

/// The redaction behind the lock of the state.
#[derive(Debug, Default)]
pub(crate) struct Board {
    /// The requests that wait for the writer, and those whose caller has not taken its answer.
    pub(crate) asks: Vec<Ask>,
    /// The token of the next request.
    pub(crate) next_token: u64,
    /// The job passed its step 2: a request matches into it no more. The writer sets it before it
    /// bumps the epoch, and the start sets it for a job that it resumes past step 2.
    pub(crate) after_step_2: bool,
    /// The tickets that are pending.
    pub(crate) pending: Pending,
    /// The last results, the newest last.
    pub(crate) results: VecDeque<(Ticket, Cleared)>,
    /// The rows that each of the last results cleared in the column of its request, as its
    /// record holds them, beside [`Self::results`].
    pub(crate) rows: VecDeque<(Ticket, u64)>,
    /// The state root of the state file that holds the part, whose records a wait reads for a
    /// ticket that the flow no longer holds. The start sets it.
    pub(crate) part: Option<PathBuf>,
}

impl Board {
    /// Whether a request waits for the writer.
    pub(crate) fn waiting(&self) -> bool {
        self.asks.iter().any(|ask| ask.state == Asked::Waiting)
    }

    /// Keep the result of `ticket`, and drop the oldest past [`RESULTS`].
    #[cfg(test)]
    pub(crate) fn finished(&mut self, ticket: Ticket, cleared: Cleared) {
        self.finished_with(ticket, cleared, 0);
    }

    /// Keep the result of `ticket` with the `rows` that it cleared, and drop the oldest past
    /// [`RESULTS`].
    pub(crate) fn finished_with(&mut self, ticket: Ticket, cleared: Cleared, rows: u64) {
        self.results.push_back((ticket, cleared));
        self.rows.push_back((ticket, rows));
        while self.results.len() > RESULTS {
            self.results.pop_front();
        }
        while self.rows.len() > RESULTS {
            self.rows.pop_front();
        }
    }

    /// The rows that the job of `ticket` cleared, where the flow keeps its result.
    fn rows_of(&self, ticket: Ticket) -> Option<u64> {
        self.rows
            .iter()
            .rev()
            .find(|(done, _)| *done == ticket)
            .map(|(_, rows)| *rows)
    }

    /// Where `ticket` stands now, with no wait.
    pub(crate) fn outcome(&self, ticket: Ticket) -> Option<Outcome> {
        if let Some((_, cleared)) = self.results.iter().rev().find(|(done, _)| *done == ticket) {
            return Some(Outcome::Done(*cleared));
        }
        self.pending.holds(ticket).then_some(Outcome::Pending)
    }
}

/// The bytes of `who` at most.
const WHO_BYTES: usize = crate::frame::WHO_BYTES;

/// Whether the writer can still answer a request: no stop of the writes, and the writer runs.
fn writer_gone(shared: &Shared) -> bool {
    shared.stopped.get().is_some() || shared.writer_ended.load(Ordering::Acquire)
}

/// Hand a request of `column` with `purge`, by `who` at `at`, to the writer, and wait up to
/// `limit` for its ticket. A request that waits for its turn past `limit` gives up first, so the
/// writer writes nothing for it. A request that the writer set written waits for its write up to
/// `limit` too, and past it gets [`RedactError::Unsettled`] with the ticket that the write gives
/// where it ends, unless the writer stops first.
pub(crate) fn ask(
    shared: &Shared,
    (column, purge): (Column, bool),
    (who, at): (&str, i64),
    limit: Duration,
) -> Result<Ticket, RedactError> {
    if who.is_empty() || who.len() > WHO_BYTES {
        return Err(RedactError::BadWho);
    }
    if writer_gone(shared) {
        return Err(RedactError::Stopped);
    }
    let deadline = shared.clock.mono().saturating_add(limit);
    let mut state = shared.lock();
    let token = state.redaction.next_token;
    state.redaction.next_token = token.wrapping_add(1);
    state.redaction.asks.push(Ask {
        token,
        who: who.to_owned(),
        at,
        column,
        purge,
        state: Asked::Waiting,
        deadline,
    });
    shared.turned.notify_all();
    loop {
        let Some(at) = state
            .redaction
            .asks
            .iter()
            .position(|ask| ask.token == token)
        else {
            return Err(RedactError::Stopped);
        };
        let now = shared.clock.mono();
        let answer = match &state.redaction.asks[at].state {
            Asked::Ticket(ticket) => Some(Ok(*ticket)),
            Asked::Refused(error) => Some(Err(error.clone())),
            Asked::GaveUp => Some(Err(RedactError::Busy)),
            Asked::Waiting if writer_gone(shared) => Some(Err(RedactError::Stopped)),
            Asked::Waiting if now >= deadline => {
                state.redaction.asks[at].state = Asked::GaveUp;
                Some(Err(RedactError::Busy))
            }
            // The job file can hold a request that the writer took, so a stop leaves its outcome
            // not known, with its ticket.
            Asked::Written(ticket) if writer_gone(shared) => {
                Some(Err(RedactError::Unsettled(*ticket)))
            }
            // The writer took it: past the limit, the caller learns that its outcome is unknown,
            // with the ticket that a write that ends gives it.
            Asked::Written(ticket) if now >= deadline => Some(Err(RedactError::Unsettled(*ticket))),
            Asked::Waiting | Asked::Written(_) => None,
        };
        if let Some(answer) = answer {
            state.redaction.asks.remove(at);
            return answer;
        }
        let wait = match state.redaction.asks[at].state {
            Asked::Written(_) => shared
                .clock
                .wait_for((now + super::writer::TICK).min(deadline)),
            _ => shared.clock.wait_for(deadline),
        };
        state = shared.wait(state, wait);
    }
}

/// Wait up to `limit` for the job of `ticket` to end, from the results that the flow keeps and
/// the tickets that the job file holds. A ticket that neither holds is looked for among the
/// records of the part, with the lock of the state let go.
pub(crate) fn wait(shared: &Shared, ticket: Ticket, limit: Duration) -> Outcome {
    match wait_done(shared, ticket, limit) {
        Ok((cleared, _)) => Outcome::Done(cleared),
        Err(outcome) => outcome,
    }
}

/// [`wait`], with the rows that the job of `ticket` cleared in the column of its request, read
/// with its end: from the result that the flow keeps, in the same lock, else from the records of
/// the part that say that it ended. `Err` with the outcome where the job did not end.
pub(crate) fn wait_done(
    shared: &Shared,
    ticket: Ticket,
    limit: Duration,
) -> Result<(Cleared, u64), Outcome> {
    let deadline = shared.clock.mono().saturating_add(limit);
    let mut state = shared.lock();
    loop {
        let outcome = state.redaction.outcome(ticket);
        let rows = state.redaction.rows_of(ticket);
        match (outcome, rows) {
            (Some(Outcome::Pending), _) => {}
            (Some(Outcome::Done(cleared)), Some(rows)) => return Ok((cleared, rows)),
            (Some(Outcome::Done(_)) | None, _) => {
                let part = state.redaction.part.clone();
                drop(state);
                return recorded(part.as_deref(), ticket);
            }
            (Some(outcome), _) => return Err(outcome),
        }
        let now = shared.clock.mono();
        if now >= deadline || writer_gone(shared) {
            return Err(Outcome::TimedOut);
        }
        #[cfg(test)]
        shared.redaction_hooks.waits.fetch_add(1, Ordering::AcqRel);
        state = shared.wait(state, shared.clock.wait_for(deadline));
    }
}

/// The rows that the job of `ticket` cleared in the column of its request: from the results
/// that the flow keeps, else from the record of the request in the part. None where the job did
/// not end, or no record of it reads.
pub(crate) fn cleared_rows(shared: &Shared, ticket: Ticket) -> Option<u64> {
    let part = {
        let state = shared.lock();
        if let Some(rows) = state.redaction.rows_of(ticket) {
            return Some(rows);
        }
        state.redaction.part.clone()
    }?;
    crate::part::read_redactions(&part, Some((ticket.job, ticket.request)))
        .ok()
        .filter(|records| !records.is_empty())
        .map(|records| records.iter().map(|record| record.rows).sum())
}

/// Where a ticket that the flow no longer holds stands, by the records of the part in the state
/// file of the state root `part`, with the rows that they hold: a record of its job and request
/// is `Done`, as it is written only once the store is clean. No record, or a read that fails, is
/// `Unknown`: a missing record never means cleared.
fn recorded(part: Option<&Path>, ticket: Ticket) -> Result<(Cleared, u64), Outcome> {
    let Some(part) = part else {
        return Err(Outcome::Unknown);
    };
    match crate::part::read_redactions(part, Some((ticket.job, ticket.request))) {
        Ok(records) if !records.is_empty() => Ok((
            Cleared { record_lost: false },
            records.iter().map(|record| record.rows).sum(),
        )),
        Ok(_) => Err(Outcome::Unknown),
        Err(error) => {
            tracing::warn!(target: TARGET, %error, "the records of the redactions did not read for a ticket");
            Err(Outcome::Unknown)
        }
    }
}

/// What the job file holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Found {
    /// No job.
    None,
    /// A job.
    Job(Box<Job>),
    /// A file that does not read: it counts as a job that does not read.
    Unreadable,
}

/// The bytes of the job file of `job`: one frame of the kind `Job`.
pub(crate) fn job_bytes(job: &Job) -> Result<Vec<u8>, frame::Unwritable> {
    frame::write(0, &Body::Job(Box::new(job.clone())))
}

/// Why the job file did not read: its open, or the read of its bytes.
#[derive(Debug, thiserror::Error)]
pub(crate) enum JobUnread {
    #[error(transparent)]
    Open(DurableError),
    #[error(transparent)]
    Read(crate::segment::SegmentError),
}

impl JobUnread {
    /// Whether a later try can read the file: an error of I/O that can pass. Not a file that the
    /// layer does not trust, a path that it refuses or a stopped tree, and not an error that no
    /// try clears: a symbolic link in its place, a folder, or a file with no right to read it.
    pub(crate) fn passes(&self) -> bool {
        let source = match self {
            Self::Open(DurableError::Failed { source, .. })
            | Self::Read(crate::segment::SegmentError::Read { source, .. }) => source,
            _ => return false,
        };
        let lasting = [
            rustix::io::Errno::LOOP,
            rustix::io::Errno::ACCESS,
            rustix::io::Errno::PERM,
            rustix::io::Errno::ISDIR,
        ];
        !lasting
            .iter()
            .any(|errno| source.raw_os_error() == Some(errno.raw_os_error()))
    }
}

/// Read the job file of `tree`.
///
/// # Errors
///
/// An open or a read of the file that failed: the start never takes it for a file that does not
/// read.
pub(crate) fn read_job(tree: &Tree) -> Result<Found, JobUnread> {
    #[cfg(test)]
    if let Some(failed) = job_read_fails(tree) {
        return Err(failed);
    }
    let Some(reading) = Reading::open(tree, JOB_FILE).map_err(JobUnread::Open)? else {
        return Ok(Found::None);
    };
    let bytes = reading.all().map_err(JobUnread::Read)?;
    Ok(job_of(&bytes))
}

/// For the tests: the root of a tree and the reads of its job file that fail next, for I/O.
#[cfg(test)]
pub(crate) static JOB_READ_FAILS: std::sync::Mutex<Vec<(std::path::PathBuf, usize)>> =
    std::sync::Mutex::new(Vec::new());

/// A failure for I/O of this read of the job file of `tree`, where a test set one.
#[cfg(test)]
fn job_read_fails(tree: &Tree) -> Option<JobUnread> {
    let mut fails = JOB_READ_FAILS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let left = fails
        .iter_mut()
        .find(|(root, left)| tree.path().starts_with(root) && *left > 0)?;
    left.1 -= 1;
    Some(JobUnread::Open(DurableError::Failed {
        path: tree.path().join(JOB_FILE),
        step: crate::durable::Step::Open,
        source: std::io::Error::from(rustix::io::Errno::IO),
    }))
}

/// The job of the bytes of a job file: one valid frame of the kind `Job`, and nothing after it.
pub(crate) fn job_of(bytes: &[u8]) -> Found {
    let mut unpacked = Vec::new();
    let mut budget = Budget::of_file(bytes);
    match frame::state(bytes, 0, Before::default(), &mut unpacked, &mut budget) {
        FrameState::Valid {
            header,
            body: Body::Job(job),
        } if header.frame_len() == bytes.len() => Found::Job(job),
        _ => Found::Unreadable,
    }
}
