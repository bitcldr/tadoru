//! The redaction in the writer: the job that the writer turns as a state machine, the turn of a
//! request, and the one hold of `prune.lock` that the job keeps.
//!
//! `prune.lock` cannot be taken twice in one process. So while the job holds it, each other path
//! of the writer that wants it takes the hold of the job through [`hold`], and never tries the
//! lock itself. The hold is a field of the writer alone: it is never in the shared state, in a
//! turn or in a request, so it drops at a stop, at the end of the job and at a panic of the
//! writer, as any field does.
//!
//! A request runs in one turn of the writer, under the hold: the match, the checks, the choice of
//! the job or the next job, "written", and the write of the job file by form 1. Memory changes
//! only after that write. The steps of the job run in turns of the writer too, so no step comes
//! between the choice of a request and its write.
//!
//! The steps here are 1 to 3. Step 1 deletes the files that no build can clear, and the stray
//! `.new` files. Step 2 sets "after step 2" under the lock of the state, then bumps the epoch, and
//! the job waits until each send of the old epoch is kept or counted. Step 3 takes the hold,
//! pauses the intake, reads the line at the ack, writes and counts what waits, reads the hour that
//! still needs a seal, purges, seals the open segment and writes the boundary. A step before the
//! seal that cannot end in its turn goes back to the take of the hold. After the seal, the job
//! seals again in the run only by the roll of the reserve of step 4, which leaves the numbers of
//! the parts of a segment that one trailer cannot hold.
//!
//! After the seal, each operation that stands between the job and a clean store goes by the rule
//! of tries: the boundary, with the open of the next segment, and the close of step 3.8. A try
//! that fails counts against that operation alone, and only its own success clears the count.
//! The next try of the boundary comes after [`AGAIN`]. The next try of the close comes when its
//! seal goes again, after `CLOSE_AGAIN` of the writer. At [`AGAIN_TRIES`] in a row the job stalls
//! in the run, with the reason in the health. An error that no try clears stalls it at once, at
//! the open, at the write of the boundary and at the close. A backup that holds the lock, also
//! for the repair of a month file in the close, is no failure.

use std::sync::mpsc::SyncSender;
use std::time::Duration;

use super::{Fault, Writer};
use crate::Column;
use crate::StoreError;
use crate::durable::{BackupsOut, DurableError, Tree};
use crate::flow::redact::{Ask, Asked, Found, JOB_FILE, Pending, RedactError, Ticket, job_bytes};
use crate::flow::{Item, What};
use crate::frame::{
    Boundary, DELETED_BYTES, DELETED_NAMES, Gone, JOB_ID_BITS, JOB_REQUESTS, Job, JobDue,
    NAME_BYTES, Next, Request,
};
use crate::rollup::{Closed, Due, hour_of};
use crate::segment::Rule;

#[cfg(test)]
mod barrier_tests;
mod finish;
mod months;
mod rewrite;
mod room;

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::flow::writer::redact";

/// The starts of a job from step 1 past which the log warns that it restarts in a loop.
const RESTARTS_IN_A_LOOP: u32 = 3;

/// How often a job or a request that waits looks again.
pub(crate) const TICK: Duration = Duration::from_millis(100);

/// The flushes that step 3 runs at most in one turn, for the frames that wait past the room of a
/// retry.
const STEP_THREE_FLUSHES: usize = 64;

/// The room that a request asks of the log past what it holds now: the frames of step 3 and the
/// largest file that the job writes, a segment, for each byte of the bound of a segment.
const ROOM_FRAMES: u64 = 64 * 1024;

/// The tries of step 1 in a row that end in a failed list, write of the job file or delete, at
/// which the job stops in the run, with the reason in the health.
const STEP_ONE_TRIES: u32 = 3;

/// How long a start of the rollups that step 1 owes waits after one that failed.
const OWED_AGAIN: Duration = Duration::from_secs(1);

/// The starts of the rollups that step 1 owes which fail in a row, past which the job gives the
/// start up: the rollups then stay off in the run, with the reason in the health.
const OWED_TRIES: u32 = 60;

/// The time between two tries of an operation after the seal of step 3.
const AGAIN: Duration = Duration::from_secs(1);

/// The failed tries in a row of one operation after the seal of step 3, at which the job stalls
/// in the run.
const AGAIN_TRIES: u32 = 60;

/// The rewrites in a row of one month file that found it grown, at which the job stalls in the
/// run. Each goes again at the next tick.
const GREW_TRIES: u32 = 10;

/// The names of deleted files that a job lists one by one. Past them, an item of each step counts
/// the rest.
const NAMED: usize = DELETED_NAMES - 3;

/// The state of the redaction in the writer.
#[derive(Default)]
pub(crate) struct Redaction {
    /// The hold of the job, from the take of a step that writes under it to its release.
    held: Option<BackupsOut>,
    /// The job, as its file holds it, with the step that comes next.
    work: Option<Work>,
    /// When the job looks again, by the monotonic clock of the flow.
    next_look: Duration,
    /// When a request that found the lock held by a backup tries again.
    ask_again: Duration,
    /// The sender of the queue, to wake the intake for a pause.
    waker: Option<SyncSender<Item>>,
}

/// The job that the writer turns.
struct Work {
    file: Job,
    step: Step,
    /// The job came from the job file at the start of this run, and goes on from step 1: its
    /// first write adds 1 to its starts.
    from_start: bool,
    /// The tries of step 1 in a row whose list, write of the job file or delete failed.
    failed_tries: u32,
    /// Step 1 deleted a segment while the rollups were off for it, so they start again. It holds
    /// across the tries of step 1 and the turns after it, until a start of the rollups worked or
    /// [`OWED_TRIES`] failed.
    rollups_owed: bool,
    /// The starts of the rollups that step 1 owes which failed in a row.
    owed_tries: u32,
    /// When the next start of the rollups that step 1 owes can run, by the monotonic clock.
    owed_next: Duration,
    /// The failed tries in a row of each operation after the seal that did not end yet.
    tries: Vec<(Operation, u32)>,
    /// The last take of the hold failed: the log warns once for a run of takes that fail.
    hold_failed: bool,
    /// The daily lists that the purge of the job held are owed: set where step 4 ends, and at a
    /// turn past step 4 where the rollups purge. Two things clear it: a pass that wrote every owed
    /// day, and a turn with the rollups off, as no daily lists can be written then.
    lists_owed: bool,
    /// The job stopped or stalled while the rollups held the daily lists, and the log warned of
    /// it, once for the job.
    hold_warned: bool,
    /// A warning of the hold named a past day that owes its lists, once for the job.
    lists_warned: bool,
    /// Step 6 wrote the record of the job in this run, or gave it up: whether it is lost. A
    /// return to step 5 clears it, as the list of the deleted files can grow there.
    recorded: Option<bool>,
    /// The writes of the record in a row that failed.
    record_tries: u32,
    /// The bound of the monotonic clock of this run past which the parts of the split of each
    /// segment are written, set at its first look in the run from the wall time of its roll.
    split_deadlines: Vec<(u64, Duration)>,
    /// The segments whose parts this run wrote before the floor passed them, and warned of once.
    split_warned: Vec<u64>,
    /// The segments whose parts wait for room in this run, and warned of once.
    room_warned: Vec<u64>,
    /// The first look of the wait of step 6 for the rollups in this run, by the monotonic clock.
    gone_since: Option<Duration>,
    /// The hours that the rollups held for the record before each start again in this run: the
    /// rollups of the next start wait for them too.
    gone_hours: Vec<(Gone, i64)>,
    /// The wait of step 6 ended in this run, as the rollups are off or its bound passed: the
    /// record goes with the job.
    gone_done: bool,
    /// The wait of step 6 set its reason in the health.
    gone_waiting: bool,
    /// The count of the failed closes of the writer (`Writer::close_failures`) that step 3.8 took
    /// into its tries, past the end of the hour of its due. None until its first look there.
    closes_seen: Option<u64>,
    /// The segment, or its parts, that wait for room, and the room that they need: bytes, and
    /// slots of the count. Each look checks it against the account before a hold or a read.
    room_need: Option<(u64, (u64, u64))>,
    /// Step 4 waits for room for a segment or its parts, by the account or by the disk: a prune
    /// after a sync that frees room wakes it.
    room_waiting: bool,
    /// The `.new` of each file whose delete after a lack of room failed, which a later turn of
    /// step 4 deletes under its hold.
    stale_news: Vec<String>,
    /// Step 5 waits at the gate of the tests, with no turn but its debts. It holds from the start
    /// of the job until a turn of step 5 finds the gate open, so a job that reaches step 5 with no
    /// debt and the gate shut has no look.
    #[cfg(test)]
    gated: bool,
}

impl Work {
    const fn new(file: Job, step: Step, from_start: bool) -> Self {
        Self {
            file,
            step,
            from_start,
            failed_tries: 0,
            rollups_owed: false,
            owed_tries: 0,
            owed_next: Duration::ZERO,
            tries: Vec::new(),
            hold_failed: false,
            lists_owed: false,
            hold_warned: false,
            lists_warned: false,
            recorded: None,
            record_tries: 0,
            split_deadlines: Vec::new(),
            gone_since: None,
            gone_hours: Vec::new(),
            gone_done: false,
            gone_waiting: false,
            closes_seen: None,
            split_warned: Vec::new(),
            room_warned: Vec::new(),
            room_need: None,
            room_waiting: false,
            stale_news: Vec::new(),
            #[cfg(test)]
            gated: true,
        }
    }

    /// Whether step 5 waits at the gate of the tests.
    #[cfg(test)]
    const fn gated(&self) -> bool {
        self.gated
    }

    /// A build of the server has no gate of the tests.
    #[cfg(not(test))]
    #[allow(clippy::unused_self)]
    const fn gated(&self) -> bool {
        false
    }

    /// Whether a debt of steps 5 and 6 stands: the owed start of the rollups, or the daily lists.
    const fn owes(&self) -> bool {
        self.rollups_owed || self.lists_owed
    }
}

/// Whether the gate of the tests holds a job at step 5: shut until a test lets the job finish.
#[cfg(test)]
fn gate_closed(shared: &crate::flow::shared::Shared) -> bool {
    !shared
        .redaction_hooks
        .let_finish
        .load(std::sync::atomic::Ordering::Acquire)
}

/// A build of the server has no gate of the tests.
#[cfg(not(test))]
const fn gate_closed(_: &crate::flow::shared::Shared) -> bool {
    false
}

/// The step of the job that comes next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Step 1: the files that no build can clear, and the stray `.new` files.
    Files,
    /// Step 2: "after step 2", then the bump of the epoch.
    Epoch,
    /// Step 2: the wait until each send of the old epoch is kept or counted.
    Drain(u64),
    /// Step 3.1: the hold. A day with no share of early seals waits at step 3.8, not here.
    Hold,
    /// Step 3.2: the pause, asked, until its ack.
    Pausing,
    /// The seal is done, and the boundary waits for its write.
    Sealed(Boundary),
    /// Step 3.8: the hour that still needs a seal.
    Close(JobDue),
    /// Step 4: the segments up to the boundary, one at a time past the cursor, by rising number,
    /// then with a purge each month file, by rising year and month.
    Rewrite,
    /// Step 5: the files that no build can clear, and the stray `.new` files, scanned again after
    /// the debts of the rollups, until a scan finds none.
    Strays,
    /// Step 6: the last scan, the record, and the change-over to the next job or to none.
    Finish,
    /// Step 1 could not end in this run: a folder that the layer does not trust, or a list, a
    /// write of the job file or a delete that failed in each try. The job goes on from step 1 at
    /// the next start.
    Stopped,
    /// An operation after the seal failed by the rule of tries. The job has no turn in this run,
    /// and the owed start of the rollups never runs in it, as its purge would take frames past
    /// the line where the boundary is not written. The next start goes on from the job file.
    Stalled,
}

/// An operation after the seal of step 3 that the rule of tries counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operation {
    /// The open of the next segment and the write of the boundary.
    Boundary,
    /// The close of step 3.8.
    Close,
    /// The closes of the start of the rollups, as a try of the job at its step 3.1 or 3.8.
    Replay,
    /// One write of step 4 on the segment of this number.
    Segment(u64, Write),
    /// The list of the month files in step 4.
    Months,
    /// One write of step 4 on the month file of this number, `year * 12 + month - 1`.
    Month(u64, Write),
    /// The daily lists that the purge held, after step 4.
    Lists,
    /// One write of step 5 that is not the delete of a file.
    Strays(Write),
    /// The delete of a file of step 5, by the hash of its path.
    Stray(u64),
    /// One write of step 6 before the change-over.
    Finish(Write),
    /// The change-over: the next job in place of the job, or the delete of the job file.
    ChangeOver,
}

/// A write of step 4 on one file, which the rule of tries counts apart from each other write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Write {
    Hold,
    Read,
    Clear,
    InWork,
    New,
    Check,
    Delete,
    Remove,
    Rename,
    Cursor,
    /// The rewrite of a month file, from its read to its rename.
    Rewrite,
    /// A rewrite of a month file that found it grown past what the rollups wrote.
    Grew,
    /// The name of a damaged month file in the list of the job.
    List,
    /// The count of the names that a batch of step 5 left out, once its deletes ended.
    Count,
    /// The reserve of a split: the clear of each segment past the bound of an index, the roll of
    /// the numbers of their parts, and its write into the job.
    Reserve,
    /// The room and the slots of the count for the parts of a split.
    Room,
    /// The write of the places of the parts of a split into the job.
    Slots,
    /// The write of a part of a split, from its `.new` to its rename.
    Part,
    /// The delete of a part of a split that goes again, or of a part that no job owns.
    Unstage,
}

impl std::fmt::Display for Operation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Boundary => "the write of the boundary",
            Self::Close => "the close of the hour of the boundary",
            Self::Replay => "the closes of the start of the rollups",
            Self::Months => "the list of the month files",
            Self::Lists => "the write of the daily lists",
            Self::Stray(_) => "the delete of a file of step 5",
            Self::ChangeOver => "the change-over of the job file",
            Self::Strays(write) => return write!(f, "{} of step 5", write.name()),
            Self::Finish(write) => return write!(f, "{} of step 6", write.name()),
            Self::Month(number, write) => {
                let (year, month) = (number / 12, number % 12 + 1);
                return write!(f, "{} of month file {year}-{month:02}", write.name());
            }
            Self::Segment(number, write) => {
                return write!(f, "{} of segment {number}", write.name());
            }
        })
    }
}

impl Write {
    /// The name of the write, for the log and the health.
    const fn name(self) -> &'static str {
        match self {
            Self::Hold => "the hold",
            Self::Read => "the read",
            Self::Clear => "the clear",
            Self::InWork => "the write of the file in work",
            Self::New => "the write of the .new",
            Self::Check => "the check of the path",
            Self::Delete => "the delete of the .new",
            Self::Remove => "the delete of the file",
            Self::Rename => "the rename",
            Self::Cursor => "the write of the cursor",
            Self::Rewrite => "the rewrite",
            Self::Grew => "the rewrite of a file that grew",
            Self::List => "the list of the file in the job",
            Self::Count => "the write of the count of the names left out",
            Self::Reserve => "the reserve of the parts of a split",
            Self::Room => "the wait for room",
            Self::Slots => "the write of the places of the parts of a split",
            Self::Part => "the write of a part of a split",
            Self::Unstage => "the delete of a part of a split",
        }
    }
}

/// What a take of the hold of the job came to.
enum Held {
    /// The job holds the hold.
    Taken,
    /// A backup holds the lock now: no failure.
    Busy,
    /// The lock could not be tried, for this reason.
    Failed(String),
}

/// Why a write of the job file failed.
#[derive(Debug, thiserror::Error)]
enum JobError {
    /// The job holds no hold of the backups.
    #[error("the job holds no hold of the backups")]
    NoHold,
    /// The job does not encode, which no try changes.
    #[error("the job file does not encode: {0}")]
    Frame(String),
    /// The layer of files refused the write.
    #[error(transparent)]
    Durable(#[from] DurableError),
}

impl JobError {
    /// Whether no later try can clear the error.
    fn lasting(&self) -> bool {
        match self {
            Self::NoHold => false,
            Self::Frame(_) => true,
            Self::Durable(error) => lasting(error),
        }
    }
}

/// Whether no later try can clear `error`: a folder that the layer does not trust, a root that
/// stopped, or a sync of a folder that failed, which stops the root. A sync of a `.new` that
/// failed stops nothing, and the next try writes and syncs the `.new` again.
pub(super) fn lasting(error: &DurableError) -> bool {
    match error {
        DurableError::Untrusted { .. } | DurableError::Stopped { .. } => true,
        DurableError::Failed {
            step: crate::durable::Step::Sync,
            path,
            ..
        } => !path
            .as_os_str()
            .as_encoded_bytes()
            .ends_with(crate::durable::NEW.as_bytes()),
        _ => false,
    }
}

impl std::fmt::Debug for Redaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Redaction")
            .field("held", &self.held.is_some())
            .field("job", &self.work.as_ref().map(|work| work.file.id))
            .field("step", &self.work.as_ref().map(|work| work.step))
            .finish_non_exhaustive()
    }
}

impl Redaction {
    /// The hour of the due of the job, where it waits at step 3.8 for the seal of that hour.
    pub(super) fn close_due(&self) -> Option<i64> {
        match self.work.as_ref()?.step {
            Step::Close(due) => Some(due.hour),
            _ => None,
        }
    }

    /// Whether the job stalled in this run.
    fn stalled(&self) -> bool {
        self.work
            .as_ref()
            .is_some_and(|work| work.step == Step::Stalled)
    }

    /// The hold of the job, where it holds one now.
    pub(crate) const fn held(&self) -> Option<&BackupsOut> {
        self.held.as_ref()
    }

    /// The sender that wakes the intake for a pause.
    pub(crate) fn wake_with(&mut self, waker: SyncSender<Item>) {
        self.waker = Some(waker);
    }

    /// Whether the job has a turn now, looked at under the lock of the state: so a wake that comes
    /// before the wait of the writer is never missed.
    pub(crate) fn job_due(
        &self,
        shared: &crate::flow::shared::Shared,
        acked: bool,
        now: Duration,
    ) -> bool {
        let Some(work) = &self.work else {
            return false;
        };
        match work.step {
            Step::Drain(old) => shared.epoch_drained(old) || now >= self.next_look,
            Step::Pausing => acked || now >= self.next_look,
            Step::Strays if gate_closed(shared) => work.owes() && now >= self.next_look,
            Step::Stopped => work.rollups_owed && now >= self.next_look,
            Step::Stalled => false,
            _ => now >= self.next_look,
        }
    }

    /// Whether a request that waits has a turn now.
    pub(crate) const fn asks_due(&self, waiting: bool, now: Duration) -> bool {
        waiting && now.as_nanos() >= self.ask_again.as_nanos()
    }

    /// The time of the next look of the job or of a request, where one waits for it.
    pub(crate) fn next_look(&self, waiting: bool) -> Option<Duration> {
        let job = self
            .work
            .as_ref()
            .filter(|work| match work.step {
                Step::Stalled => false,
                Step::Strays if work.gated() => work.owes(),
                Step::Stopped => work.rollups_owed,
                _ => true,
            })
            .map(|_| self.next_look);
        let ask = waiting.then_some(self.ask_again);
        job.into_iter().chain(ask).min()
    }

    /// The purge of the start: the columns that the job purges, and the segment of its boundary.
    pub(crate) fn start_purge(&self) -> Option<(Vec<Column>, Option<u64>)> {
        let file = &self.work.as_ref()?.file;
        let columns = purge_columns(file);
        (!columns.is_empty()).then(|| (columns, file.boundary.map(|boundary| boundary.segment)))
    }

    /// A close of the rollups ended, or a request joined the job: where step 6 waits for the
    /// rollups, it looks again at once, so a seal that settles the record or a next job to change
    /// over to is taken in the same turn.
    pub(crate) fn wake_finish(&mut self) {
        if self
            .work
            .as_ref()
            .is_some_and(|work| work.step == Step::Finish && work.gone_waiting)
        {
            self.next_look = Duration::ZERO;
        }
    }

    /// The prune after the sync of a flush freed room: where step 4 waits for room, it looks again
    /// at once, so its turn comes before the rows of the next flush take that room.
    pub(crate) fn room_freed(&mut self) {
        if self.work.as_ref().is_some_and(|work| work.room_waiting) {
            self.next_look = Duration::ZERO;
        }
    }

    /// The slots of the count that the parts of a split that waits for room need, with the number
    /// of its source, and none where no such wait stands.
    pub(crate) fn room_slots(&self) -> (u64, Option<u64>) {
        self.work
            .as_ref()
            .filter(|work| work.room_waiting)
            .and_then(|work| work.room_need)
            .filter(|(_, (_, slots))| *slots > 0)
            .map_or((0, None), |(source, (_, slots))| (slots, Some(source)))
    }

    /// The hours that the rollups held for the record before each start again of the job in
    /// this run.
    pub(crate) fn gone_hours(&self) -> &[(Gone, i64)] {
        self.work
            .as_ref()
            .map_or(&[], |work| work.gone_hours.as_slice())
    }

    /// The record of the files that the job in work deleted, for a start of the rollups.
    pub(crate) fn start_gone(&self) -> Vec<Gone> {
        self.work
            .as_ref()
            .map(|work| work.file.gone.clone())
            .unwrap_or_default()
    }

    /// Whether a job is in work. Its purge can still grow, and only its step 1 empties
    /// `set-aside/`, so a start of the rollups while it is in work keeps no copy there.
    pub(crate) const fn in_work(&self) -> bool {
        self.work.is_some()
    }

    /// The places that the splits of the job named for the parts of their segments: a new
    /// segment takes none of them.
    pub(crate) fn split_places(&self) -> Vec<crate::segment::Place> {
        self.work
            .iter()
            .flat_map(|work| &work.file.split)
            .flat_map(|split| {
                split
                    .slots
                    .iter()
                    .filter_map(|slot| crate::segment::Place::of_day(split.day, (*slot)?))
            })
            .collect()
    }
}

/// A hold of `prune.lock` for one step of the writer: the hold of the job, or one of its own.
pub(crate) enum Out<'a> {
    Job(&'a BackupsOut),
    Own(BackupsOut),
}

impl std::ops::Deref for Out<'_> {
    type Target = BackupsOut;

    fn deref(&self) -> &BackupsOut {
        match self {
            Self::Job(out) => out,
            Self::Own(out) => out,
        }
    }
}

/// The hold of the job where one exists, else a hold of its own of `tree`, with no wait. `Ok(None)`
/// where a backup holds the lock now, so the step waits for its next turn. Each path of the writer
/// that takes the lock goes through here.
///
/// # Errors
///
/// The refusal of the lock where it could not be tried.
pub(crate) fn hold<'a>(
    job: Option<&'a BackupsOut>,
    tree: &Tree,
) -> Result<Option<Out<'a>>, StoreError> {
    match job {
        Some(out) => Ok(Some(Out::Job(out))),
        None => Ok(tree.backups_out()?.map(Out::Own)),
    }
}

/// The columns that `job` purges, by the requests of the job alone: a stronger `purge` never goes
/// into a job past its step 2.
fn purge_columns(job: &Job) -> Vec<Column> {
    let mut columns: Vec<Column> = job
        .requests
        .iter()
        .filter(|request| request.purge)
        .map(|request| request.column)
        .collect();
    columns.sort_by_key(|column| matches!(column, Column::Client));
    columns.dedup();
    columns
}

/// A new id of a job: 63 random bits, never 0.
fn fresh_id() -> u64 {
    (rand::random::<u64>() >> (64 - JOB_ID_BITS)).max(1)
}

/// Whether a start of the rollups that step 1 owes can run at `step`: where the job has no line
/// yet, so its purge takes every frame, or once the job file holds its boundary. Never between
/// the pause and the write of the boundary, where the purge would take frames past the line.
const fn owed_start_runs(step: Step) -> bool {
    matches!(
        step,
        Step::Files
            | Step::Epoch
            | Step::Drain(_)
            | Step::Hold
            | Step::Close(_)
            | Step::Rewrite
            | Step::Strays
            | Step::Finish
            | Step::Stopped
    )
}

/// The bytes that the item of each step which counts the names left out takes at most: `+N` of
/// step 1, `+N@4:` with the kind and the number of the last file that step 4 counted, and `+N@5:N`
/// of step 5, each number of 20 digits at most.
const SUMMARY_BYTES: usize = 21 + 45 + 44;

const _: () = assert!(NAMED + 3 == DELETED_NAMES && SUMMARY_BYTES < DELETED_BYTES);

/// The step of a batch of names of deleted files, for the count of the names that the list leaves
/// out of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Batch {
    /// Step 1: one batch, which a cut runs again, so its count is the larger of the two.
    One,
    /// Step 4: one file, a segment (`'s'`) or a month file (`'m'`), by its number. Step 4 takes
    /// each file once, and a cut runs only the last one again, so each file counts once.
    Four(char, u64),
    /// Step 5: one batch, which a cut or a scan runs again until its deletes end, so its count is
    /// the larger of the two. Once they end, [`close_five`] adds it to the count of step 5.
    Five,
}

/// The names that the list of a job leaves out, by step, as its last items hold them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct LeftOut {
    /// Step 1.
    one: u64,
    /// Step 4, and the last file that it counted.
    four: u64,
    four_last: Option<String>,
    /// Step 5: the batches that ended, and the batch that runs now.
    five_done: u64,
    five: u64,
}

impl LeftOut {
    /// Take the items that count the names left out off the end of `deleted`. A list of an older
    /// build can hold more names than this build lists, in its bounds: the rest count in step 1.
    fn take(deleted: &mut Vec<String>) -> Self {
        let mut counts = Self::default();
        while let Some(item) = deleted.last().and_then(|item| item.strip_prefix('+')) {
            let number = |text: &str| text.parse::<u64>().unwrap_or(0);
            match item.split_once('@') {
                Some((count, four)) if four.starts_with("4:") => {
                    counts.four = number(count);
                    counts.four_last = Some(four[2..].to_owned());
                }
                Some((done, five)) if five.starts_with("5:") => {
                    counts.five_done = number(done);
                    counts.five = number(&five[2..]);
                }
                Some((count, _)) => counts.one = counts.one.saturating_add(number(count)),
                None => counts.one = counts.one.saturating_add(number(item)),
            }
            deleted.pop();
        }
        let mut bytes: usize = deleted.iter().map(String::len).sum();
        while deleted.len() > NAMED || bytes > DELETED_BYTES - SUMMARY_BYTES {
            let Some(name) = deleted.pop() else {
                break;
            };
            bytes -= name.len();
            counts.one = counts.one.saturating_add(1);
        }
        counts
    }

    /// Put the items of the counts that are not 0 at the end of `deleted`.
    fn put(&self, deleted: &mut Vec<String>) {
        if self.one > 0 {
            deleted.push(format!("+{}", self.one));
        }
        if let (true, Some(last)) = (self.four > 0, &self.four_last) {
            deleted.push(format!("+{}@4:{last}", self.four));
        }
        if self.five_done > 0 || self.five > 0 {
            deleted.push(format!("+{}@5:{}", self.five_done, self.five));
        }
    }
}

/// List the names of `batch` of the step `step` among the deleted names, each once, in the
/// bounds of the names: [`NAMED`] names, [`NAME_BYTES`] for each and [`DELETED_BYTES`] in all,
/// with room for an item of each step that counts the names left out. A batch that goes again
/// after a cut finds its names listed, and the count of its step does not add it twice. Two files
/// whose names are the same once lossy are two files: the second counts as left out.
fn list_batch(deleted: &mut Vec<String>, batch: &[String], step: Batch) {
    let mut counts = LeftOut::take(deleted);
    let mut bytes: usize = deleted.iter().map(String::len).sum();
    let mut left_out = 0u64;
    let mut seen = std::collections::HashSet::new();
    for name in batch {
        if !seen.insert(name.as_str()) {
            left_out += 1;
            continue;
        }
        if deleted.iter().any(|listed| listed == name) {
            continue;
        }
        let fits = deleted.len() < NAMED
            && name.len() <= NAME_BYTES
            && bytes.saturating_add(name.len()) <= DELETED_BYTES - SUMMARY_BYTES;
        match fits {
            true => {
                bytes += name.len();
                deleted.push(name.clone());
            }
            false => left_out += 1,
        }
    }
    match step {
        Batch::One => counts.one = counts.one.max(left_out),
        Batch::Five => counts.five = counts.five.max(left_out),
        Batch::Four(kind, number) => {
            let file = format!("{kind}{number}");
            if left_out > 0 && counts.four_last.as_deref() != Some(file.as_str()) {
                counts.four = counts.four.saturating_add(left_out);
                counts.four_last = Some(file);
            }
        }
    }
    counts.put(deleted);
}

/// The batch of step 5 ended, with each of its deletes: its count of the names left out goes to
/// the batches of step 5 that ended, so a later batch counts on its own. Whether `deleted`
/// changed.
fn close_five(deleted: &mut Vec<String>) -> bool {
    let mut counts = LeftOut::take(deleted);
    let open = counts.five;
    counts.five_done = counts.five_done.saturating_add(open);
    counts.five = 0;
    counts.put(deleted);
    open > 0
}

/// The names of the deleted files of `deleted` for the record of the job: each name, then one
/// item `+N` with the sum of the names that each step left out, where it left out any.
fn record_names(deleted: &[String]) -> Vec<String> {
    let mut names = deleted.to_vec();
    let counts = LeftOut::take(&mut names);
    let left_out = [counts.one, counts.four, counts.five_done, counts.five]
        .into_iter()
        .fold(0u64, u64::saturating_add);
    if left_out > 0 {
        names.push(format!("+{left_out}"));
    }
    names
}

/// The bytes of a name that is not UTF-8, from the leaf of a path that [`crate::segment::stat_files`]
/// gives for it: a NUL, then its bytes in hex.
fn raw_leaf(leaf: &str) -> Option<Vec<u8>> {
    let hex = leaf.strip_prefix('\0')?;
    (0..hex.len())
        .step_by(2)
        .map(|at| {
            hex.get(at..at + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect()
}

/// A file that step 1 deletes.
struct Stray {
    /// The path that the read of the folders gave, with each part that is not UTF-8 as a NUL and
    /// its bytes in hex: the account holds the file by it.
    found: String,
    /// The path that the job lists, with each part that is not UTF-8 lossy.
    listed: String,
    /// The raw bytes of each part of the path, by which the delete names the file.
    parts: Vec<Vec<u8>>,
    /// Where the file is a segment: its number, where it has one.
    segment: Option<Option<u64>>,
    /// The file is a month file of a later version, which step 5 deletes.
    month: bool,
}

impl Stray {
    /// The file at `found`, as [`crate::segment::stat_files`] gives it. No part of its path has
    /// to be a name that an op takes: each is deleted by its raw bytes. The job lists a part that
    /// is not UTF-8 lossy, then `#` and the hex of its bytes, so two files whose names are the
    /// same once lossy have two names in the list.
    fn of(found: String, segment: Option<Option<u64>>) -> Self {
        let mut parts = Vec::new();
        let mut listed = Vec::new();
        for part in found.split('/') {
            match raw_leaf(part) {
                Some(raw) => {
                    let hex = part.strip_prefix('\0').unwrap_or(part);
                    listed.push(format!("{}#{hex}", String::from_utf8_lossy(&raw)));
                    parts.push(raw);
                }
                None => {
                    listed.push(part.to_owned());
                    parts.push(part.as_bytes().to_vec());
                }
            }
        }
        let listed = listed.join("/");
        Self {
            found,
            listed,
            parts,
            segment,
            month: false,
        }
    }
}

/// The error of a request whose write of the job file failed.
fn refusal_of(error: &DurableError) -> RedactError {
    match error {
        error if error.is_no_room() => RedactError::NoRoom,
        DurableError::Stopped { .. } => RedactError::Stopped,
        error => RedactError::Failed(error.to_string()),
    }
}

/// What a request comes to in its turn, before its write.
enum Choice {
    /// A pending request of the same asker and column holds it, with no change.
    Same(Ticket),
    /// The job file with the request added, or with its stronger `purge`, and its ticket.
    Write(Box<Job>, Ticket),
}

/// The tickets of `job` and of its next job, as [`Pending`] holds them.
fn pending_of(job: Option<&Job>) -> Pending {
    let numbers = |requests: &[Request]| requests.iter().map(|request| request.number).collect();
    Pending {
        job: job.map(|job| (job.id, numbers(&job.requests))),
        next: job
            .and_then(|job| job.next.as_ref())
            .map(|next| (next.id, numbers(&next.requests))),
    }
}

impl Writer {
    /// Take up the job of the job file that the start read, before the first turn of the writer.
    /// A job with a boundary or a cursor of step 4 is past its step 2: "after step 2" is set under
    /// the lock of the state now, so each request goes to the next job. A job with no boundary
    /// goes on from step 1, and seals again. A file that does not read counts as a job that clears
    /// both columns with `purge`. A wait for a ticket of a job that ended in an earlier run looks
    /// at the records of the part, so the path of the part comes in the same lock as the tickets
    /// of the job: a wait never reads a record of the job before it holds the job.
    pub(in crate::flow) fn resume(&mut self, found: Found) {
        let now = self.shared.clock.wall_ms();
        let part = self.part.state_root().to_path_buf();
        #[cfg(test)]
        crate::part::hooks::resumed(self.part.file());
        let file = match found {
            Found::None => {
                self.shared.lock().redaction.part = Some(part);
                self.shared.barrier().open_unchanged();
                return;
            }
            Found::Job(job) => *job,
            Found::Unreadable => {
                tracing::warn!(target: TARGET, "the job file of a redaction does not read: the job clears names and clients from every file, with purge");
                let request = |number: u32, column| Request {
                    who: "start".to_owned(),
                    at: now,
                    number,
                    column,
                    purge: true,
                };
                Job {
                    id: fresh_id(),
                    started_at: now,
                    requests: vec![request(0, Column::Name), request(1, Column::Client)],
                    deleted: Vec::new(),
                    boundary: None,
                    cursor: None,
                    in_work: None,
                    starts: 0,
                    next: None,
                    room: None,
                    split: Vec::new(),
                    gone: Vec::new(),
                }
            }
        };
        // The start set the barrier, and it stays set until the job file is gone.
        self.shared.barrier().shut();
        let past_two = file.boundary.is_some() || file.cursor.is_some() || file.in_work.is_some();
        let step = match file.boundary {
            None => Step::Files,
            Some(_) if file.cursor.is_some() || file.in_work.is_some() => Step::Rewrite,
            Some(boundary) => boundary.due.map_or(Step::Rewrite, Step::Close),
        };
        // This start goes on from step 1 and counts itself: past 3, the job restarts in a loop.
        if step == Step::Files && file.starts >= RESTARTS_IN_A_LOOP {
            tracing::warn!(target: TARGET, starts = file.starts, "a job of a redaction restarts in a loop");
        }
        {
            let mut state = self.shared.lock();
            state.redaction.part = Some(part);
            state.redaction.after_step_2 = past_two;
            state.redaction.pending = pending_of(Some(&file));
        }
        self.shared
            .redaction_starts
            .store(file.starts, std::sync::atomic::Ordering::Release);
        let mut work = Work::new(file, step, step == Step::Files);
        // A job at step 3.8 counts each failed close of this run past the end of its hour.
        if matches!(step, Step::Close(_)) {
            work.closes_seen = Some(0);
        }
        self.redaction.work = Some(work);
        // Each split of the job takes the bound of its wait in this run now, from the time of its
        // roll.
        self.set_split_deadlines();
        // A try of step 3 that the restart cut: what it wrote counts as spent, and the next write
        // of the job file keeps it.
        self.try_spent(false);
    }

    /// One turn of the redaction: each request that waits, then the step of the job where it is
    /// due.
    pub(super) fn redaction_turn(&mut self) {
        let now = self.shared.clock.mono();
        let (waiting, job_due) = {
            let state = self.shared.lock();
            (
                self.redaction.asks_due(state.redaction.waiting(), now),
                self.redaction.job_due(&self.shared, state.pause.acked, now),
            )
        };
        if waiting {
            self.asks_turn();
        }
        if job_due {
            self.job_step();
        }
    }

    /// The turn of the requests that wait: the hold, then for each the match, the checks, the
    /// choice, "written" and the write.
    fn asks_turn(&mut self) {
        let asks: Vec<Ask> = {
            let state = self.shared.lock();
            state
                .redaction
                .asks
                .iter()
                .filter(|ask| ask.state == Asked::Waiting)
                .cloned()
                .collect()
        };
        if asks.is_empty() {
            return;
        }
        let own = match self.redaction.held {
            Some(_) => None,
            None => match self.tree.backups_out() {
                Ok(Some(out)) => Some(out),
                Ok(None) => {
                    self.redaction.ask_again = self.shared.clock.mono() + TICK;
                    return;
                }
                Err(error) => {
                    let refused = RedactError::Failed(error.to_string());
                    for ask in &asks {
                        self.answer(ask.token, Asked::Refused(refused.clone()));
                    }
                    return;
                }
            },
        };
        #[cfg(test)]
        self.shared.redaction_hooks.after_hold.run();
        for ask in &asks {
            self.ask_one(ask, own.as_ref());
        }
    }

    /// The match, the checks, the choice, "written", the write and the ticket of one request,
    /// under `own`, or under the hold of the job where `own` is none.
    fn ask_one(&mut self, ask: &Ask, own: Option<&BackupsOut>) {
        let after = self.shared.lock().redaction.after_step_2;
        let (file, ticket) = match self.choose(ask, after) {
            Err(refused) => return self.answer(ask.token, Asked::Refused(refused)),
            Ok(Choice::Same(ticket)) => return self.answer(ask.token, Asked::Ticket(ticket)),
            Ok(Choice::Write(file, ticket)) => (*file, ticket),
        };
        if let Err(refused) = self.admit(&file) {
            return self.answer(ask.token, Asked::Refused(refused));
        }
        {
            let mut state = self.shared.lock();
            let Some(entry) = state
                .redaction
                .asks
                .iter_mut()
                .find(|entry| entry.token == ask.token)
            else {
                return;
            };
            // The caller gave up first: nothing is written for it.
            if entry.state != Asked::Waiting {
                return;
            }
            // Its deadline passed, though its caller has not looked yet: it gives up now, under
            // the same lock, so nothing is written for it.
            if self.shared.clock.mono() >= entry.deadline {
                entry.state = Asked::GaveUp;
                drop(state);
                self.shared.turned.notify_all();
                return;
            }
            entry.state = Asked::Written(ticket);
        }
        #[cfg(test)]
        self.shared.redaction_hooks.before_write.run();
        crate::gate::reach(
            crate::gate::Point::RedactionWrite,
            &self.part.state_root().join(crate::FILE),
        );
        let Some(out) = own.or(self.redaction.held.as_ref()) else {
            return self.answer(ask.token, Asked::Refused(RedactError::Busy));
        };
        let bytes = match job_bytes(&file) {
            Ok(bytes) => bytes,
            Err(error) => {
                let refused = RedactError::Failed(error.to_string());
                return self.answer(ask.token, Asked::Refused(refused));
            }
        };
        // A new job sets the barrier before its file can exist, and the reads that run end
        // before its first step.
        let new_job = self.redaction.work.is_none();
        if new_job {
            self.shared.barrier().shut();
        }
        #[cfg(test)]
        self.shared.redaction_hooks.before_replace.run();
        if let Err(error) = self.tree.replace(out, JOB_FILE, &bytes) {
            // A replace can fail after its rename: the barrier opens only where no file is there.
            if new_job && crate::flow::begin::job_absent_in(&self.tree) {
                self.shared.barrier().open_unchanged();
            }
            #[cfg(test)]
            self.shared.redaction_hooks.after_failed_replace.run();
            return self.answer(ask.token, Asked::Refused(refusal_of(&error)));
        }
        self.redaction.wake_finish();
        match self.redaction.work.as_mut() {
            Some(work) => work.file = file,
            None => {
                self.redaction.work = Some(Work::new(file, Step::Files, false));
                self.redaction.next_look = Duration::ZERO;
            }
        }
        self.publish_pending();
        self.answer(ask.token, Asked::Ticket(ticket));
    }

    /// The choice of one request, with no write: the match first, by its asker and column, then
    /// the checks, then the job or the next job.
    fn choose(&self, ask: &Ask, after: bool) -> Result<Choice, RedactError> {
        let current = self.redaction.work.as_ref().map(|work| &work.file);
        let same = |request: &Request| request.who == ask.who && request.column == ask.column;
        if let Some(job) = current {
            if let Some(next) = &job.next
                && let Some(found) = next.requests.iter().find(|request| same(request))
            {
                let ticket = Ticket {
                    job: next.id,
                    request: found.number,
                };
                if !ask.purge || found.purge {
                    return Ok(Choice::Same(ticket));
                }
                let mut file = job.clone();
                if let Some(request) = file
                    .next
                    .as_mut()
                    .and_then(|next| next.requests.iter_mut().find(|request| same(request)))
                {
                    request.purge = true;
                }
                return Ok(Choice::Write(Box::new(file), ticket));
            }
            if !after && let Some(found) = job.requests.iter().find(|request| same(request)) {
                let ticket = Ticket {
                    job: job.id,
                    request: found.number,
                };
                if !ask.purge || found.purge {
                    return Ok(Choice::Same(ticket));
                }
                let mut file = job.clone();
                if let Some(request) = file.requests.iter_mut().find(|request| same(request)) {
                    request.purge = true;
                }
                return Ok(Choice::Write(Box::new(file), ticket));
            }
        }
        if ask.column == Column::Client && !self.shared.switches.known() {
            return Err(RedactError::PrivacyNotRead);
        }
        let room = self.size_bound.saturating_add(ROOM_FRAMES);
        if self.retain.account.fits(room).is_err() {
            return Err(RedactError::NoRoom);
        }
        let request = |number: usize| -> Result<Request, RedactError> {
            if number >= JOB_REQUESTS {
                return Err(RedactError::TooMany);
            }
            Ok(Request {
                who: ask.who.clone(),
                at: ask.at,
                number: u32::try_from(number).map_err(|_| RedactError::TooMany)?,
                column: ask.column,
                purge: ask.purge,
            })
        };
        match current {
            None => {
                let first = request(0)?;
                let id = fresh_id();
                let ticket = Ticket {
                    job: id,
                    request: first.number,
                };
                let file = Job {
                    id,
                    started_at: self.shared.clock.wall_ms(),
                    requests: vec![first],
                    deleted: Vec::new(),
                    boundary: None,
                    cursor: None,
                    in_work: None,
                    starts: 0,
                    next: None,
                    room: None,
                    split: Vec::new(),
                    gone: Vec::new(),
                };
                Ok(Choice::Write(Box::new(file), ticket))
            }
            Some(job) if !after => {
                let added = request(job.requests.len())?;
                let ticket = Ticket {
                    job: job.id,
                    request: added.number,
                };
                let mut file = job.clone();
                file.requests.push(added);
                Ok(Choice::Write(Box::new(file), ticket))
            }
            Some(job) => {
                let mut file = job.clone();
                let next = file.next.get_or_insert_with(|| Next {
                    id: fresh_id(),
                    requests: Vec::new(),
                });
                let added = request(next.requests.len())?;
                let ticket = Ticket {
                    job: next.id,
                    request: added.number,
                };
                next.requests.push(added);
                Ok(Choice::Write(Box::new(file), ticket))
            }
        }
    }

    /// Give the request of `token` its answer, and wake its caller.
    fn answer(&self, token: u64, answer: Asked) {
        let mut state = self.shared.lock();
        if let Some(entry) = state
            .redaction
            .asks
            .iter_mut()
            .find(|entry| entry.token == token)
        {
            entry.state = answer;
        }
        drop(state);
        self.shared.turned.notify_all();
    }

    /// Publish the tickets of the job and of the next job, as the job file holds them.
    fn publish_pending(&self) {
        let pending = pending_of(self.redaction.work.as_ref().map(|work| &work.file));
        let starts = self
            .redaction
            .work
            .as_ref()
            .map_or(0, |work| work.file.starts);
        self.shared
            .redaction_starts
            .store(starts, std::sync::atomic::Ordering::Release);
        let mut state = self.shared.lock();
        state.redaction.pending = pending;
        drop(state);
        self.shared.turned.notify_all();
    }

    /// The step of the job that is due.
    fn job_step(&mut self) {
        let Some(step) = self.redaction.work.as_ref().map(|work| work.step) else {
            return;
        };
        // The job writes nothing while a read holds a lease, and the writer never waits for one.
        if !self.shared.barrier().quiet() {
            #[cfg(test)]
            self.shared.redaction_hooks.lease_waits.run();
            return self.look_later();
        }
        if owed_start_runs(step) {
            self.rollups_again();
        }
        match step {
            Step::Files => self.step_files(),
            Step::Epoch => self.step_epoch(),
            Step::Drain(old) => match self.shared.epoch_drained(old) {
                true => self.go_to(Step::Hold),
                false => self.look_later(),
            },
            Step::Hold => self.step_hold(),
            Step::Pausing => self.step_pause(),
            Step::Sealed(boundary) => {
                self.begin_window();
                self.step_sealed(boundary);
                self.end_window();
            }
            Step::Close(due) => {
                self.begin_window();
                self.step_close(due);
                self.end_window();
            }
            Step::Rewrite => self.step_rewrite(),
            Step::Strays => self.step_strays(),
            Step::Finish => self.step_finish(),
            Step::Stopped => {
                if let Some(work) = self.redaction.work.as_ref()
                    && work.rollups_owed
                {
                    self.redaction.next_look = work.owed_next;
                }
            }
            Step::Stalled => {}
        }
    }

    /// Go on with `step` at once.
    fn go_to(&mut self, step: Step) {
        if let Some(work) = self.redaction.work.as_mut() {
            work.step = step;
        }
        self.redaction.next_look = Duration::ZERO;
    }

    /// Look again at the next tick.
    fn look_later(&mut self) {
        self.redaction.next_look = self.shared.clock.mono() + TICK;
    }

    /// Take the hold of the job, where it holds none: taken, busy where a backup holds the lock,
    /// or failed where the lock could not be tried. The log warns at the first take of a run of
    /// takes that fail.
    fn take_hold(&mut self) -> Held {
        if self.redaction.held.is_some() {
            return Held::Taken;
        }
        let taken = self.tree.backups_out();
        let failed = self
            .redaction
            .work
            .as_mut()
            .map(|work| std::mem::replace(&mut work.hold_failed, taken.is_err()));
        match taken {
            Ok(Some(out)) => {
                self.redaction.held = Some(out);
                Held::Taken
            }
            Ok(None) => Held::Busy,
            Err(error) => {
                match failed {
                    Some(true) => {
                        tracing::debug!(target: TARGET, %error, "the hold of the backups for a redaction failed again")
                    }
                    _ => {
                        tracing::warn!(target: TARGET, %error, "the hold of the backups for a redaction failed")
                    }
                }
                Held::Failed(format!("the hold of the backups: {error}"))
            }
        }
    }

    /// Write `file` as the job file by form 1, under the hold of the job. Memory takes it only
    /// after the write.
    fn write_job(&mut self, file: Job) -> Result<(), JobError> {
        let Some(out) = self.redaction.held.as_ref() else {
            return Err(JobError::NoHold);
        };
        let bytes = job_bytes(&file).map_err(|error| JobError::Frame(error.to_string()))?;
        self.tree.replace(out, JOB_FILE, &bytes)?;
        if let Some(work) = self.redaction.work.as_mut() {
            work.file = file;
        }
        self.publish_pending();
        Ok(())
    }

    /// Step 1: under one hold, write the names of the files that no build can clear and of the
    /// stray `.new` files into the job, then delete each by form 5, by the raw bytes of its path.
    /// These are the files of `set-aside/`, the segments with an input that is not known in full
    /// or with no number, a later version among them, and each `.new` under `log/` and
    /// `rollups/`. Where the rollups were off for such a segment, they start again. The barrier
    /// comes first, which is a no-op until the reads take it. A cut after the write of the names
    /// goes on with the same batch at the next start. The job never goes past a file that it did
    /// not delete: a folder that the layer does not trust stops it in the run, and so does a list,
    /// a write of the job file or a delete that fails in each of its tries.
    fn step_files(&mut self) {
        match self.take_hold() {
            Held::Taken => {}
            Held::Busy => return self.look_later(),
            Held::Failed(why) => return self.step_one_failed("the hold", &why, false),
        }
        let strays = match self.stray_files() {
            Ok(strays) => strays,
            Err(error) => {
                let lasting = matches!(error, DurableError::Untrusted { .. });
                return self.step_one_failed("the list of its files", &error.to_string(), lasting);
            }
        };
        let Some(work) = self.redaction.work.as_ref() else {
            return;
        };
        let mut file = work.file.clone();
        if work.from_start {
            file.starts = file.starts.saturating_add(1);
        }
        let listed: Vec<String> = strays.iter().map(|stray| stray.listed.clone()).collect();
        list_batch(&mut file.deleted, &listed, Batch::One);
        // The record of the segments that go comes in the same write as their names, before any
        // delete, and joins the record that a try before a cut wrote.
        for entry in self.gone_of(&strays) {
            Gone::add(&mut file.gone, entry);
        }
        if let Err(error) = self.write_job(file) {
            let lasting = error.lasting();
            return self.step_one_failed("the write of the job file", &error.to_string(), lasting);
        }
        if let Some(work) = self.redaction.work.as_mut() {
            work.from_start = false;
        }
        for stray in &strays {
            let Some(out) = self.redaction.held.as_ref() else {
                return;
            };
            if let Err(error) = self.retire(&stray.found) {
                return self.step_one_failed("a retire", &error.to_string(), lasting(&error));
            }
            if let Err(error) = self.tree.remove_raw(out, &stray.parts, &stray.found) {
                self.gone_anyway(stray);
                let lasting = matches!(error, DurableError::Untrusted { .. });
                return self.step_one_failed("a delete", &error.to_string(), lasting);
            }
            if let Some(number) = stray.segment {
                self.segment_gone(&stray.found, number);
            }
        }
        self.redaction.held = None;
        if let Some(work) = self.redaction.work.as_mut() {
            work.failed_tries = 0;
        }
        self.rollups_again();
        self.go_to(Step::Epoch);
    }

    /// A try of step 1 whose `what` failed with `error`: its list, its write of the job file, or a
    /// delete. The hold drops, and the job file stays. An error that no try clears (`lasting`), as
    /// a folder that the layer does not trust, stops the job at once. Another error tries again at
    /// the next tick, and stops the job at [`STEP_ONE_TRIES`] in a row.
    fn step_one_failed(&mut self, what: &str, error: &str, lasting: bool) {
        self.redaction.held = None;
        let tries = self.redaction.work.as_mut().map_or(0, |work| {
            work.failed_tries = work.failed_tries.saturating_add(1);
            work.failed_tries
        });
        if lasting || tries >= STEP_ONE_TRIES {
            return self.stop_job(format!(
                "step 1 of the job of a redaction did not end, at {what}: {error}"
            ));
        }
        tracing::warn!(target: TARGET, what, %error, "step 1 of a redaction failed, and is tried again");
        self.look_later();
    }

    /// The job stops in this run, before its step 2, with `why` in the health: it never goes past
    /// a file that it did not delete. The next start goes on with it from step 1.
    fn stop_job(&mut self, why: String) {
        self.redaction.held = None;
        tracing::error!(target: TARGET, %why, "the job of a redaction stops in this run");
        self.shared.stop_redaction(why);
        self.rollups_again();
        if let Some(work) = self.redaction.work.as_mut() {
            work.step = Step::Stopped;
        }
        self.held_at_end();
    }

    /// The entries of the segments with a number among `strays`, which a step deletes next: the
    /// hours of the questions of each, read now.
    fn gone_of(&self, strays: &[Stray]) -> Vec<Gone> {
        strays
            .iter()
            .filter_map(|stray| Some((stray.found.as_str(), stray.segment??)))
            .filter_map(|(path, number)| self.gone_one(path, number))
            .collect()
    }

    /// The entry of the file `number` at `path`, which a step deletes next. A file whose frames
    /// hold no question that this build reads gives none. A read that fails, or a question of an
    /// hour that no entry can hold, gives an entry with `unknown`, with a warning, and the delete
    /// goes on: a job never stops on a bound of the stats.
    fn gone_one(&self, path: &str, number: u64) -> Option<Gone> {
        let read = crate::rollup::question_hours(&self.tree, path);
        if let Some(error) = &read.error {
            tracing::warn!(target: TARGET, segment = %path, number, %error, "the hours of a file that a redaction deletes did not read in full, so a start darkens by the rule of a hole");
        } else if read.past_bound {
            tracing::warn!(target: TARGET, segment = %path, number, "a file that a redaction deletes holds a question of an hour past the bound of the record, so a start darkens by the rule of a hole");
        }
        read.entry(number)
    }

    /// A delete of the segment `stray` failed: where its file is gone all the same, as where the
    /// unlink went and the sync of its folder failed, retention and the rollups hear of it now. So
    /// no close and no move of a cursor passes the segment before they do.
    fn gone_anyway(&mut self, stray: &Stray) {
        if let Some(number) = stray.segment {
            self.gone_at(&stray.found, number);
        }
    }

    /// [`Self::segment_gone`] for the file at `path` of the tree, where it is not there now. A
    /// file whose look fails counts as there, so the next try of its delete decides.
    fn gone_at(&mut self, path: &str, number: Option<u64>) {
        let full = self.tree.path().join(path);
        let gone = std::fs::symlink_metadata(&full)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
        if gone {
            self.segment_gone(path, number);
        }
    }

    /// Step 1 or step 4 deleted the segment at `path`, with its number where it has one:
    /// retention and the rollups forget it, as a prune makes them do. Where the rollups are off,
    /// they start again once step 1 ends.
    fn segment_gone(&mut self, path: &str, number: Option<u64>) {
        self.retain.deleted(path);
        // Before the rollups forget it: whether they read the file in full.
        let counted = number.is_some_and(|number| {
            self.rollups
                .as_ref()
                .is_some_and(|rollups| !rollups.replaying() && rollups.reads_segment(number))
        });
        #[cfg(test)]
        let before = self
            .rollups
            .as_ref()
            .filter(|_| number.is_some())
            .map(crate::rollup::Rollups::segment_numbers);
        match (self.rollups.as_mut(), number) {
            (Some(rollups), Some(number)) => rollups.forget_segment(number),
            (None, Some(number)) if self.closing => self.forgotten.push(number),
            _ => {}
        }
        if let Some(number) = number {
            self.gone_counted(number, counted);
        }
        #[cfg(test)]
        if let (Some(before), Some(rollups)) = (before, self.rollups.as_ref()) {
            *self
                .shared
                .redaction_hooks
                .step_one_forgot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some((before, rollups.segment_numbers()));
        }
        if self.rollups.is_none()
            && let Some(work) = self.redaction.work.as_mut()
        {
            work.rollups_owed = true;
        }
    }

    /// A job deleted the file `number`: the rollups that run account for each entry of the record
    /// at each delete, also where the record did not grow. An entry counts as accounted for where
    /// the rollups took it live at their start, hold it, or found it below their floor, with each
    /// of its numbers and hours. Where the one entry that they do not account for is that of this
    /// file, and they read it in full, as `counted` says, they hold it with no dark hour: their
    /// replay is done and the file is one of theirs, and a replay that cannot read a file in full
    /// stops them. Where any other entry is new to them, as one that a merge past 64 entries made
    /// or that a delete grew, they start again from the disk, and that start takes the record.
    /// With the rollups off, the job owes their start, as [`Self::segment_gone`] says.
    fn gone_counted(&mut self, number: u64, counted: bool) {
        let (Some(work), Some(rollups)) = (self.redaction.work.as_ref(), self.rollups.as_ref())
        else {
            return;
        };
        // Each entry that a delete made, grew or merged, as past 64 entries, and that the rollups
        // do not account for. An entry whose files all stand waits for their delete.
        let open: Vec<Gone> = work
            .file
            .gone
            .iter()
            .filter(|entry| !rollups.accounts_gone(entry))
            .filter(|entry| {
                !(entry.first..=entry.last).all(|number| self.retain.place_of(number).is_some())
            })
            .copied()
            .collect();
        match open.as_slice() {
            [] => {}
            [one] if counted && one.first == number && one.last == number => {
                if let Some(rollups) = self.rollups.as_mut() {
                    rollups.hold_gone(one);
                }
            }
            _ => self.rollups_from_disk("a file whose input no seal holds"),
        }
    }

    /// The rollups start again, where step 1 deleted a segment while they were off for it: from
    /// the month files and the segments that stand, with the purge of the job. The need holds
    /// until a start worked, so a start that failed tries again after [`OWED_AGAIN`], at the next
    /// step where [`owed_start_runs`]. Month files that this build cannot write keep the rollups
    /// off for the run, as no try clears them.
    fn rollups_again(&mut self) {
        let now = self.shared.clock.mono();
        if !self
            .redaction
            .work
            .as_ref()
            .is_some_and(|work| work.rollups_owed && now >= work.owed_next)
        {
            return;
        }
        if self.rollups.is_some() || self.shared.rollups_stopped().is_none() {
            return self.rollups_done();
        }
        let found = match crate::rollup::Found::read(&self.tree) {
            Ok(found) => found,
            Err(error) => {
                return self.owed_failed(format!("the month files did not read: {error}"));
            }
        };
        if let Some(why) = found.kept() {
            tracing::warn!(target: TARGET, %why, "the rollups stay off, though a redaction deleted the file that held them off");
            self.shared.restop_rollups(why);
            return self.rollups_done();
        }
        let mut segments = self.retain.numbered();
        if let Some(open) = self.open.as_ref() {
            segments.push(crate::rollup::Segment {
                number: open.number(),
                path: open.place().path(),
            });
        }
        segments.sort_by_key(|segment| segment.number);
        tracing::info!(target: TARGET, "the rollups start again, as a redaction deleted the segment that held them off");
        // The reason stays in the health until the start worked.
        let purge = self.redaction.start_purge();
        #[cfg(test)]
        self.shared
            .redaction_hooks
            .owed_starts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(self.shared.rollups_stopped().is_some());
        #[cfg(test)]
        if crate::flow::redact::damaged_tests::FAILED_STARTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|root| root == self.tree.path())
        {
            return self.owed_failed("a test fails the start".to_owned());
        }
        self.start_rollups(found, segments, purge.as_ref());
        match self.rollups.is_some() {
            true => {
                self.shared.rollups_again();
                self.rollups_done();
            }
            false => {
                let why = self.shared.rollups_stopped().unwrap_or_default();
                self.owed_failed(why);
            }
        }
    }

    /// A start of the rollups that step 1 owed worked, or no try can make it work.
    fn rollups_done(&mut self) {
        if let Some(work) = self.redaction.work.as_mut() {
            work.rollups_owed = false;
            work.owed_tries = 0;
        }
    }

    /// A start of the rollups that step 1 owes failed for `why`: the health says so, and it tries
    /// again after [`OWED_AGAIN`], up to [`OWED_TRIES`] in a row.
    fn owed_failed(&mut self, why: String) {
        let now = self.shared.clock.mono();
        let why = format!("the start of the rollups after a redaction failed: {why}");
        self.shared.restop_rollups(why.clone());
        let Some(work) = self.redaction.work.as_mut() else {
            return;
        };
        work.owed_tries = work.owed_tries.saturating_add(1);
        work.owed_next = now + OWED_AGAIN;
        if work.owed_tries >= OWED_TRIES {
            tracing::warn!(target: TARGET, %why, "the rollups stay off in this run");
            return self.rollups_done();
        }
        tracing::warn!(target: TARGET, %why, "the rollups start again at a later turn");
    }

    /// The files of step 1, in the order of their paths.
    fn stray_files(&self) -> Result<Vec<Stray>, DurableError> {
        let mut strays = Vec::new();
        for (path, _) in crate::segment::stat_files(&self.tree, "set-aside")? {
            strays.push(Stray::of(path, None));
        }
        for folder in ["log", crate::rollup::MONTH_FOLDER] {
            for (path, _) in crate::segment::stat_files(&self.tree, folder)? {
                let new = path.ends_with(crate::durable::NEW)
                    || path
                        .rsplit_once('/')
                        .and_then(|(_, leaf)| raw_leaf(leaf))
                        .is_some_and(|raw| raw.ends_with(crate::durable::NEW.as_bytes()));
                if new {
                    strays.push(Stray::of(path, None));
                }
            }
        }
        for (path, number) in self.retain.unclearable() {
            if !strays.iter().any(|stray| stray.found == path) {
                strays.push(Stray::of(path, Some(number)));
            }
        }
        strays.sort_by(|one, two| one.found.cmp(&two.found));
        Ok(strays)
    }

    /// Step 2: "after step 2" under the lock of the state, then the bump of the epoch.
    fn step_epoch(&mut self) {
        {
            let mut state = self.shared.lock();
            state.redaction.after_step_2 = true;
        }
        let old = self.shared.bump_epoch();
        self.go_to(Step::Drain(old));
    }

    /// Step 3, up to the pause: the hold, then the ask of the pause. No pause comes before the
    /// hold. A lock that is busy or fails holds nothing and changes no file, so the job looks
    /// again at the next tick, with no count. A day with no share of early seals pauses at once
    /// too, and its line is the pause: step 3.8 then waits for the ordinary close of the hour of
    /// `due`. A wait here, before the pause, would follow the open hour from hour to hour where a
    /// flush counts a question of the next hour before the job looks.
    fn step_hold(&mut self) {
        // In memory mode, the frames of the start count first, in the flushes, as a try of the
        // job, so that no try of the window of a purge writes what the start still owes.
        if self.replay_turn() {
            return;
        }
        match self.take_hold() {
            Held::Taken => {}
            Held::Busy | Held::Failed(_) => return self.look_later(),
        }
        {
            let mut state = self.shared.lock();
            state.pause.asked = true;
            state.pause.acked = false;
        }
        self.shared.turned.notify_all();
        self.wake_intake();
        if let Some(work) = self.redaction.work.as_mut() {
            work.step = Step::Pausing;
        }
        self.look_later();
    }

    /// Wake the intake from its wait for an item.
    fn wake_intake(&self) {
        if let Some(waker) = &self.redaction.waker {
            let _ = waker.try_send(Item {
                what: What::Wake,
                stamp: 0,
                bytes: 0,
                epoch: 0,
            });
        }
    }

    /// Let the intake go.
    fn end_pause(&self) {
        let mut state = self.shared.lock();
        state.pause.asked = false;
        drop(state);
        self.shared.turned.notify_all();
    }

    /// Back to step 3.1 at the next tick: the intake goes, the hold drops, and no segment is
    /// sealed for the job.
    fn go_back(&mut self, why: &str) {
        tracing::debug!(target: TARGET, why, "step 3 of a redaction goes again");
        self.end_pause();
        // What the try wrote counts as spent, in the job file before the hold drops.
        self.try_spent(true);
        self.redaction.held = None;
        if let Some(work) = self.redaction.work.as_mut() {
            work.step = Step::Hold;
        }
        self.look_later();
    }

    /// Step 3.2 at the ack, then 3.3 to 3.6 in this turn.
    fn step_pause(&mut self) {
        let line = {
            let state = self.shared.lock();
            match state.pause.acked {
                true => state
                    .ids
                    .as_ref()
                    .map_or(0, |ids| ids.next().saturating_sub(1)),
                false => {
                    drop(state);
                    self.wake_intake();
                    return self.look_later();
                }
            }
        };
        self.step_three(line);
    }

    /// Steps 3.3 to 3.6 with the line `line`, under the hold and with the intake paused, as one
    /// try of the window of the purge: in memory mode, the job file first gets U.
    fn step_three(&mut self, line: u64) {
        if let Err(why) = self.try_begins() {
            return self.go_back(&why);
        }
        self.begin_window();
        self.step_three_try(line);
        self.end_window();
    }

    /// [`Self::step_three`] once its try began.
    fn step_three_try(&mut self, line: u64) {
        #[cfg(test)]
        self.shared.redaction_hooks.in_step_three.run();
        // 3.3: every frame that waits, with its count and its sync, and the closes that are due.
        for _ in 0..STEP_THREE_FLUSHES {
            self.flush_steps();
            if self.shared.stopped.get().is_some() {
                self.redaction.held = None;
                return self.end_pause();
            }
            if self.again || self.short || self.seal_waits.is_some() {
                return self.go_back("a flush of step 3 did not end");
            }
            if !self.more {
                break;
            }
        }
        let waits = {
            let state = self.shared.lock();
            state
                .chunks
                .iter()
                .flat_map(|chunk| chunk.rows.iter())
                .any(|row| row.id() <= line)
                || !state.counts.is_empty()
        };
        if waits || self.more || !self.counts.is_empty() {
            return self.go_back("frames of step 3 still wait");
        }
        let now = self.shared.clock.wall_ms();
        if self
            .rollups
            .as_ref()
            .is_some_and(|rollups| rollups.due(now))
        {
            return self.go_back("a close of step 3 waits");
        }
        // 3.4: now that every frame up to the line is counted. A day with no share left takes no
        // early seal, so the job waits for the ordinary close of the last hour that holds a question
        // up to the line: a question of the next hour that came before the clock passed into it
        // keeps its counts in a seal before step 4 clears its row.
        let due = self.rollups.as_ref().and_then(|rollups| {
            let open = rollups.seal_due();
            let day = open.or_else(|| rollups.seal_due_whole())?;
            match rollups.share_left(day.hour) {
                0 => rollups.seal_due_whole(),
                _ => open,
            }
        });
        // 3.5
        let columns = self
            .redaction
            .work
            .as_ref()
            .map(|work| purge_columns(&work.file))
            .unwrap_or_default();
        if !columns.is_empty()
            && let Some(rollups) = self.rollups.as_mut()
            && rollups.purge(&columns).is_err()
        {
            return self.go_back("a seal waits before the purge");
        }
        // Right after the purge: no view from before it stays in the slot.
        if !columns.is_empty() {
            self.publish_purged();
        }
        // 3.6: the room of the write of the job file, then the seal.
        let Some(number) = self.open.as_ref().map(crate::segment::OpenSegment::number) else {
            return self.go_back("no segment is open");
        };
        let size = self
            .redaction
            .work
            .as_ref()
            .and_then(|work| job_bytes(&work.file).ok())
            .map_or(0, |bytes| bytes.len() as u64);
        if self.retain.account.fits(size).is_err() {
            return self.go_back("no room for the job file");
        }
        // The segment is sealed only where it is no longer the open one: a seal that found no
        // room leaves it open and live, and the job goes back.
        let rolled = self.roll(Rule::Redaction);
        let sealed = self
            .open
            .as_ref()
            .is_none_or(|open| open.number() != number);
        #[cfg(test)]
        self.shared.redaction_hooks.after_seal.run();
        // An open of the next segment in the seal that no try clears stalls the job from that
        // error: no other open comes first.
        let lasting = match rolled {
            Err(Fault::Stop(why)) => {
                self.redaction.held = None;
                self.end_pause();
                return self.stop(why);
            }
            _ if !sealed => return self.go_back("the seal of step 3 did not end"),
            Err(Fault::Lasting(why)) => Some(why),
            _ => None,
        };
        let boundary = Boundary {
            line,
            due: due.map(|due| JobDue {
                hour: due.hour,
                covers: due.covers,
            }),
            segment: number,
        };
        if let Some(work) = self.redaction.work.as_mut() {
            work.step = Step::Sealed(boundary);
        }
        self.end_pause();
        if let Some(why) = lasting {
            let why = format!("the open of the next segment: {why}");
            return self.failed_try(Operation::Boundary, &why, true);
        }
        self.step_sealed(boundary);
    }

    /// The boundary after the seal: open the next segment where none is open, then write the
    /// boundary under the hold, with the same line, hour and number at each try. The intake runs
    /// meanwhile, and the job seals again in this run only by the roll of the reserve of step 4.
    /// The open and the write are one
    /// operation of the rule of tries. An open whose fault stops the writes stops them here too,
    /// and an open that no try clears stalls the job at once.
    fn step_sealed(&mut self, boundary: Boundary) {
        match self.take_hold() {
            Held::Taken => {}
            Held::Busy => return self.look_later(),
            Held::Failed(why) => return self.failed_try(Operation::Boundary, &why, false),
        }
        if self.open.is_none() {
            match self.open_next() {
                Ok(()) => {}
                Err(Fault::Stop(why)) => {
                    self.redaction.held = None;
                    return self.stop(why);
                }
                Err(Fault::Lasting(why)) => {
                    let why = format!("the open of the next segment: {why}");
                    return self.failed_try(Operation::Boundary, &why, true);
                }
                // The head of the next segment waits for room: the job waits with it, lets go of
                // the hold, and spends no try.
                Err(Fault::NoRoom) => {
                    self.redaction.held = None;
                    return self.look_later();
                }
                Err(fault) => {
                    let why = format!("the open of the next segment: {fault:?}");
                    return self.failed_try(Operation::Boundary, &why, false);
                }
            }
        }
        let Some(mut file) = self.redaction.work.as_ref().map(|work| work.file.clone()) else {
            return;
        };
        file.boundary = Some(boundary);
        if let Err(error) = self.write_job(file) {
            let lasting = error.lasting();
            return self.failed_try(Operation::Boundary, &error.to_string(), lasting);
        }
        self.redaction.held = None;
        self.try_done(Operation::Boundary);
        #[cfg(test)]
        self.shared.redaction_hooks.after_boundary.run();
        match boundary.due {
            Some(due) => {
                self.go_to(Step::Close(due));
                let failures = self.close_failures;
                if let Some(work) = self.redaction.work.as_mut() {
                    work.closes_seen = Some(failures);
                }
                self.step_close(due);
            }
            None => self.go_to(Step::Rewrite),
        }
    }

    /// Step 3.8: the hour of `due` seals early, or by its ordinary close once the day has no
    /// share left, so that a seal covers each question of the boundary. Each try is an early
    /// close, which first runs a seal that waits. Where the day has no share left, or the hour of
    /// `due` ended, each try is an ordinary close, so no early seal of the next hour is spent for
    /// nothing, as at midnight. Past the end of that hour, a close that failed in another turn of
    /// the writer, as a flush, counts one try too, once. A seal that waits counts a try whatever the
    /// share, and the next try comes when that seal goes again. A seal that waits for a backup,
    /// which holds the lock for the repair of a month file, counts none. An error of the layer of
    /// files that no try clears stalls the job at once. A day with no share left waits for the
    /// end of the hour with no count. Past that end, each look that no seal covers counts. With
    /// the rollups off, no seal is written in the run.
    fn step_close(&mut self, due: JobDue) {
        let due = Due {
            hour: due.hour,
            covers: due.covers,
        };
        let Some(rollups) = self.rollups.as_ref() else {
            return self.go_to(Step::Rewrite);
        };
        if rollups.sealed_through(due) {
            self.try_done(Operation::Close);
            return self.go_to(Step::Rewrite);
        }
        // In memory mode, the frames of the start count first, in the flushes, as a try of the
        // job.
        if self.replay_turn() {
            return;
        }
        let Some(rollups) = self.rollups.as_ref() else {
            return self.go_to(Step::Rewrite);
        };
        let now = self.shared.clock.wall_ms();
        // A due with no position is covered by an ordinary close alone, as on a day with no share
        // left.
        let no_share = rollups.share_left(due.hour) == 0 || due.covers.is_none();
        let past = hour_of(now) > due.hour;
        // Each close past the end of the hour of `due` that failed counts one try of the job,
        // whichever turn ran it: a flush can run the ordinary close of that hour before the job
        // looks, more than once between two looks. The writer counts each such close when it
        // fails, so a later step back of the clock does not hide it.
        let failures = self.close_failures;
        let fresh = self.redaction.work.as_mut().map_or(0, |work| {
            let seen = *work.closes_seen.get_or_insert(failures);
            work.closes_seen = Some(failures);
            failures.saturating_sub(seen)
        });
        if fresh > 0 {
            let lasting = self
                .rollups
                .as_ref()
                .and_then(crate::rollup::Rollups::waits_on_files)
                .is_some_and(lasting);
            for _ in 0..fresh {
                self.failed_try(
                    Operation::Close,
                    "the close of the hours of the rollups waits",
                    lasting,
                );
                if self.redaction.stalled() {
                    return;
                }
            }
            if let Some(again) = self.seal_waits {
                self.redaction.next_look = self.redaction.next_look.max(again);
            }
            return;
        }
        match self.seal_waits {
            // The seal goes again at this time, not before: the last try met this wait.
            Some(again) if self.shared.clock.mono() < again => {
                self.redaction.next_look = again;
                return;
            }
            None if no_share && hour_of(now) <= due.hour => {
                return self.look_later();
            }
            _ => {}
        }
        // Past the end of the hour, or with no share left, the close is the ordinary one: an
        // early close would seal the next hour early for nothing.
        let closed = if no_share || past {
            self.close_by(now, None, false)
        } else {
            self.close_early(now)
        };
        if let Some(work) = self.redaction.work.as_mut() {
            work.closes_seen = Some(self.close_failures);
        }
        if self
            .rollups
            .as_ref()
            .is_some_and(|rollups| rollups.sealed_through(due))
        {
            self.try_done(Operation::Close);
            return self.go_to(Step::Rewrite);
        }
        let waits = matches!(closed, Some(Closed::Waits(_)));
        let rollups = self.rollups.as_ref().filter(|_| waits);
        if rollups.is_some_and(crate::rollup::Rollups::waits_for_backup) {
            // A backup holds the lock that the repair of the month file needs: no try failed.
            self.redaction.next_look = self.seal_waits.unwrap_or(self.shared.clock.mono() + TICK);
            return;
        }
        let lasting = rollups
            .and_then(crate::rollup::Rollups::waits_on_files)
            .is_some_and(lasting);
        let why = match closed {
            Some(Closed::Done) | None => "no seal covers the hour of the boundary".to_owned(),
            Some(other) => format!("the close of the rollups: {other:?}"),
        };
        self.failed_try(Operation::Close, &why, lasting);
        if let Some(again) = self.seal_waits {
            self.redaction.next_look = self.redaction.next_look.max(again);
        }
    }

    /// A try of `operation` after the seal failed for `why`. The hold drops. An error that no try
    /// clears (`lasting`) stalls the job at once. Another counts one try of `operation` alone, and
    /// the next comes after [`AGAIN`]: at [`AGAIN_TRIES`] in a row, the job stalls. A month file
    /// that grew under its rewrite (`Write::Grew`) goes again at the next [`TICK`] instead, and
    /// stalls the job at [`GREW_TRIES`] in a row.
    fn failed_try(&mut self, operation: Operation, why: &str, lasting: bool) {
        self.redaction.held = None;
        // A whole try that failed for another cause ends a wait for room: the health names the
        // failure, and no prune wakes the job before its next try.
        if let Some(work) = self.redaction.work.as_mut()
            && matches!(operation, Operation::Segment(..))
            && work.room_waiting
        {
            work.room_waiting = false;
            work.room_need = None;
            self.shared.set_redaction_waits(None);
        }
        // The mark of the tests comes once the health is set, so a test that sees it reads the
        // health after the try.
        #[cfg(test)]
        self.shared
            .redaction_hooks
            .tries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(operation.to_string());
        let Some(work) = self.redaction.work.as_mut() else {
            return;
        };
        let tries = match work.tries.iter_mut().find(|(of, _)| *of == operation) {
            Some((_, tries)) => {
                *tries = tries.saturating_add(1);
                *tries
            }
            None => {
                work.tries.push((operation, 1));
                1
            }
        };
        // A month file that grew under its rewrite goes again at the next tick, 10 times at most.
        let (most, again) = match operation {
            Operation::Month(_, Write::Grew) => (GREW_TRIES, TICK),
            _ => (AGAIN_TRIES, AGAIN),
        };
        if lasting || tries >= most {
            return self.stall(format!(
                "the job of a redaction stalled after its seal, at {operation}, after {tries} tries: {why}"
            ));
        }
        tracing::warn!(target: TARGET, %operation, tries, why, "an operation of a redaction after its seal failed, and is tried again");
        self.redaction.next_look = self.shared.clock.mono() + again;
    }

    /// `operation` ended well: the count of its failed tries goes. Only this clears it.
    fn try_done(&mut self, operation: Operation) {
        if let Some(work) = self.redaction.work.as_mut() {
            work.tries.retain(|(of, _)| *of != operation);
        }
    }

    /// The job stalls in this run after its seal, with `why` in the health. It keeps "after step
    /// 2", so each request goes to the next job. It has no turn, and the owed start of the rollups
    /// never runs in it. The next start goes on from the job file.
    fn stall(&mut self, why: String) {
        self.redaction.held = None;
        // A job with no turn waits for nothing, and each split that holds is one unit for the
        // prune: its source can go, and its parts then go with it.
        self.retain.stalled();
        self.shared.set_redaction_waits(None);
        tracing::error!(target: TARGET, %why, "the job of a redaction stalls in this run");
        self.shared.stop_redaction(why);
        if let Some(work) = self.redaction.work.as_mut() {
            work.step = Step::Stalled;
        }
        self.held_at_end();
    }

    /// The job stopped or stalled: the rollups take the hold of the purges of its new step, as a
    /// hold of memory mode no longer stands for a job that does not go on, and the log warns
    /// where they still hold the daily lists.
    fn held_at_end(&mut self) {
        let (hold, now) = (self.hold_now(), self.shared.clock.wall_ms());
        if let Some(rollups) = self.rollups.as_mut() {
            rollups.set_hold(hold, now);
        }
        self.warn_held();
    }

    /// Give the rollups the hold of the purges of now, as a close gives it, for a test. Whether
    /// they then hold the daily lists.
    #[cfg(test)]
    pub(crate) fn take_hold_for_tests(&mut self) -> bool {
        let (hold, now) = (self.hold_now(), self.shared.clock.wall_ms());
        self.rollups.as_mut().is_some_and(|rollups| {
            rollups.set_hold(hold, now);
            rollups.holds_lists()
        })
    }

    /// Whether the rollups hold the daily lists now, for a test.
    #[cfg(test)]
    pub(crate) fn holds_lists_for_tests(&self) -> bool {
        self.rollups
            .as_ref()
            .is_some_and(crate::rollup::Rollups::holds_lists)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Batch, DELETED_BYTES, LeftOut, NAMED, Stray, list_batch};
    use crate::flow::redact::{Found, job_bytes, job_of};
    use crate::frame::{Job, NAME_BYTES};

    /// A batch of 300 names lists 254 and counts 46. The same batch after a cut, and the rest of
    /// it after the listed files went, find the names listed and count the 44 once. A batch of
    /// long names stops at the bound of the bytes, with room for the count. Break: add the count
    /// left out to the one that the list holds.
    #[test]
    fn a_batch_that_goes_again_counts_the_names_left_out_once() {
        let batch: Vec<String> = (0..300).map(|n| format!("set-aside/f{n:03}")).collect();
        let mut deleted = Vec::new();
        list_batch(&mut deleted, &batch, Batch::One);
        assert_eq!(deleted.len(), NAMED + 1);
        assert_eq!(deleted.last().map(String::as_str), Some("+46"));
        let first = deleted.clone();
        list_batch(&mut deleted, &batch, Batch::One);
        assert_eq!(deleted, first);
        list_batch(&mut deleted, &batch[NAMED..], Batch::One);
        assert_eq!(deleted, first);
        let long: Vec<String> = (0..40)
            .map(|n| format!("set-aside/{n:02}{}", "x".repeat(2_000)))
            .collect();
        let mut deleted = Vec::new();
        list_batch(&mut deleted, &long, Batch::One);
        let bytes: usize = deleted.iter().map(String::len).sum();
        assert!(bytes <= DELETED_BYTES, "{bytes}");
        assert_eq!(deleted.last().map(String::as_str), Some("+8"));
    }

    /// Two names in one batch that are the same: the list names the first and counts the second
    /// as left out, also when the batch goes again after a cut. Break: take the second for the
    /// first.
    #[test]
    fn two_names_that_are_the_same_in_a_batch_count_as_two_files() {
        let lossy = "set-aside/a\u{fffd}".to_owned();
        let batch = vec![lossy.clone(), lossy.clone(), "set-aside/b".to_owned()];
        let mut deleted = Vec::new();
        list_batch(&mut deleted, &batch, Batch::One);
        assert_eq!(
            deleted,
            [lossy.clone(), "set-aside/b".to_owned(), "+1".to_owned()]
        );
        list_batch(&mut deleted, &batch, Batch::One);
        assert_eq!(deleted, [lossy, "set-aside/b".to_owned(), "+1".to_owned()]);
    }

    /// Two files in `set-aside/` whose names are not UTF-8 and are the same once lossy, `a\xff`
    /// and `a\xfe`, one in each batch: each has a name of its own in the list, lossy then the hex
    /// of its bytes, so the second batch finds the first file listed and lists the second. Break:
    /// list such a name lossy alone.
    #[test]
    fn two_raw_names_with_one_lossy_form_are_both_listed() {
        let first = Stray::of("set-aside/\u{0}61ff".to_owned(), None);
        let second = Stray::of("set-aside/\u{0}61fe".to_owned(), None);
        assert_eq!(first.listed, "set-aside/a\u{fffd}#61ff");
        assert_eq!(second.parts, [b"set-aside".to_vec(), vec![0x61, 0xfe]]);
        let mut deleted = Vec::new();
        list_batch(
            &mut deleted,
            std::slice::from_ref(&first.listed),
            Batch::One,
        );
        list_batch(
            &mut deleted,
            &[first.listed.clone(), second.listed.clone()],
            Batch::One,
        );
        assert_eq!(deleted, [first.listed, second.listed]);
    }

    /// A full list of step 1, then a file of step 4 that the list leaves out, the same file again
    /// after a cut, and a second file: step 4 counts each file once, apart from step 1. A list of
    /// an older build with 256 names and its count moves the names past the bound into the count
    /// of step 1. Breaks: one count by the larger of two across the steps, and a step 4 count that
    /// adds the same file again.
    #[test]
    fn each_step_counts_the_names_that_it_leaves_out_apart() {
        let batch: Vec<String> = (0..300).map(|n| format!("set-aside/f{n:03}")).collect();
        let mut deleted = Vec::new();
        list_batch(&mut deleted, &batch, Batch::One);
        let segment = ["log/2026/12/03/007.seg".to_owned()];
        list_batch(&mut deleted, &segment, Batch::Four('s', 7));
        list_batch(&mut deleted, &segment, Batch::Four('s', 7));
        assert_eq!(&deleted[NAMED..], ["+46".to_owned(), "+1@4:s7".to_owned()]);
        let month = ["rollups/2026-12.month".to_owned()];
        list_batch(&mut deleted, &month, Batch::Four('m', 24_323));
        list_batch(&mut deleted, &batch, Batch::One);
        assert_eq!(
            &deleted[NAMED..],
            ["+46".to_owned(), "+2@4:m24323".to_owned()]
        );
        let mut older: Vec<String> = batch[..256].to_vec();
        older.push("+44".to_owned());
        let counts = LeftOut::take(&mut older);
        assert_eq!(older.len(), NAMED);
        assert_eq!((counts.one, counts.four, counts.five), (46, 0, 0));
    }

    /// The most names that a list holds, and an item of each step with the longest counts and
    /// file, encode into a job file that reads back: as many names as the list takes, and names
    /// up to the bound of the bytes. Break: room for one item alone, as before three steps.
    #[test]
    fn a_full_list_with_an_item_of_each_step_encodes() {
        let longest = LeftOut {
            one: u64::MAX,
            four: u64::MAX,
            four_last: Some(format!("s{}", u64::MAX)),
            five_done: u64::MAX,
            five: u64::MAX,
        };
        let many: Vec<String> = (0..300).map(|n| format!("set-aside/f{n:03}")).collect();
        let long: Vec<String> = (0..40)
            .map(|n| format!("set-aside/{n:02}{}", "x".repeat(NAME_BYTES - 12)))
            .collect();
        for batch in [many, long] {
            let mut deleted = Vec::new();
            list_batch(&mut deleted, &batch, Batch::One);
            LeftOut::take(&mut deleted);
            longest.put(&mut deleted);
            let job = Job {
                id: 1,
                started_at: 0,
                requests: Vec::new(),
                deleted,
                boundary: None,
                cursor: None,
                in_work: None,
                starts: 0,
                next: None,
                room: None,
                split: Vec::new(),
                gone: Vec::new(),
            };
            let bytes = job_bytes(&job).unwrap();
            assert!(matches!(job_of(&bytes), Found::Job(read) if *read == job));
        }
    }

    /// G-1: with the gate shut, a job in step 5 that owes nothing has no look and no turn, from
    /// its first look on: the writer waits for it, and does not turn at each look. A debt gives
    /// it both, and so does the gate once it opens. Break: step 5 with the gate shut takes the
    /// arms of the other steps.
    #[test]
    fn a_shut_gate_with_no_debt_gives_the_job_no_look_and_no_turn() {
        use super::{Redaction, Step, Work};
        use std::sync::atomic::Ordering;
        use std::time::Duration;

        let clock = crate::flow::clock::Clock::Manual(crate::flow::clock::Manual::at(0));
        let shared = crate::flow::shared::Shared::new(clock);
        let job = Job {
            id: 1,
            started_at: 0,
            requests: Vec::new(),
            deleted: Vec::new(),
            boundary: None,
            cursor: None,
            in_work: None,
            starts: 0,
            next: None,
            room: None,
            split: Vec::new(),
            gone: Vec::new(),
        };
        let mut redaction = Redaction {
            work: Some(Work::new(job, Step::Strays, false)),
            ..Redaction::default()
        };
        let later = Duration::from_secs(5);
        assert_eq!(redaction.next_look(false), None);
        assert!(!redaction.job_due(&shared, false, later));
        redaction.work.as_mut().unwrap().lists_owed = true;
        assert_eq!(redaction.next_look(false), Some(Duration::ZERO));
        assert!(redaction.job_due(&shared, false, later));
        redaction.work.as_mut().unwrap().lists_owed = false;
        shared
            .redaction_hooks
            .let_finish
            .store(true, Ordering::Release);
        assert!(redaction.job_due(&shared, false, later));
    }
}
