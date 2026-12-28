//! The write queue of a process, the deadline of each write, and the helper of maintenance.
//!
//! The parts of the state file share one write lock. The busy handler of SQLite sleeps and tries
//! again, so a writer that commits and begins again at once can keep the lock from a waiting writer
//! for many tries. So every act of the server that can take the write lock runs in one queue of the
//! process, first in first out: a write from before its `BEGIN IMMEDIATE` to after its `COMMIT` or
//! its rollback, with the automatic checkpoint inside that commit, and the acts of maintenance.
//!
//! The order of the waits of one write:
//!
//! 1. The ask gives the write its deadline, a time of the clock. A long write first takes the long
//!    slot, in the order of the asks, and waits for the time that the slot holds. Its deadline
//!    starts after that wait.
//! 2. The caller takes the mutex of its part by the deadline. A transaction of a part takes no
//!    mutex of another part, so a thread never waits for a mutex while it holds the write lock.
//! 3. [`Ask::write`] takes a place in the queue by the deadline.
//! 4. It puts a busy handler of the deadline on the connection, in place of the busy timeout of
//!    SQLite, which counts the sleeps that it asked for and not the time that passed. A guard
//!    removes it at the end, on a failure and a panic too, so no handler stays between writes.
//! 5. `BEGIN IMMEDIATE`. Right after it returns, the clock again: past the deadline, the write rolls
//!    back before its first statement. A write whose deadline passes writes nothing later.
//!
//! The long slot holds the duty cycle of the long writes of the process. After its commit or its
//! rollback, a long write sets the start of the next long write to its end plus its hold, the time
//! from the return of its `BEGIN IMMEDIATE` to its end. So every short write passes in that gap,
//! one long write at most is between the slot and its commit, and long writes hold the lock at
//! most half of the time. A write counts as long by its kind, not by its hold.
//!
//! The busy timeout of SQLite is never set on a connection of the server, because a change of it
//! clears a handler. The queue does not order another process, such as `tadoru accounts`.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::marker::PhantomData;
use std::num::NonZeroU32;
use std::ops::{Deref, DerefMut};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rusqlite::{Connection, Transaction, TransactionBehavior};

use crate::error::StoreError;
use crate::part::Part;

/// The longest wait of a write of the server, from its ask to its lock: through the mutex of its
/// part, its place in the queue and the lock of SQLite.
pub const WRITE_WAIT: Duration = Duration::from_secs(5);

/// The sleeps of the busy handler of a deadline, by the number of its call for one lock. The last
/// one repeats.
const STEPS: [Duration; 4] = [
    Duration::from_millis(1),
    Duration::from_millis(2),
    Duration::from_millis(5),
    Duration::from_millis(10),
];

/// A time of the clock by which a write must hold its lock, or give up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Deadline(Instant);

impl Deadline {
    /// The deadline `wait` from now. A wait past the range of the clock is a deadline of now, so it
    /// gives up at once rather than waiting without end.
    pub fn after(wait: Duration) -> Self {
        let now = Instant::now();
        Self(now.checked_add(wait).unwrap_or(now))
    }

    /// Whether the clock has passed the deadline.
    pub fn passed(self) -> bool {
        Instant::now() >= self.0
    }

    /// The time left until the deadline, or zero once it passed.
    pub fn left(self) -> Duration {
        self.0.saturating_duration_since(Instant::now())
    }

    /// The time of the clock of the deadline.
    pub fn at(self) -> Instant {
        self.0
    }
}

/// A line of waiters, first in first out. The waiter at its front holds what the line orders.
#[derive(Debug)]
struct Line {
    next: u64,
    waiting: VecDeque<u64>,
}

impl Line {
    const fn new() -> Self {
        Self {
            next: 0,
            waiting: VecDeque::new(),
        }
    }

    /// A new ticket at the back of the line.
    fn join(&mut self) -> u64 {
        let ticket = self.next;
        self.next = self.next.wrapping_add(1);
        self.waiting.push_back(ticket);
        ticket
    }

    fn holds(&self, ticket: u64) -> bool {
        self.waiting.front() == Some(&ticket)
    }

    /// Take `ticket` out of the line, wherever it stands, so no waiter behind it waits for a ticket
    /// that went.
    fn leave(&mut self, ticket: u64) {
        self.waiting.retain(|waiting| *waiting != ticket);
    }
}

/// The long slot: the line of the long writes, and the time from which the next one can start.
#[derive(Debug)]
struct Slot {
    line: Line,
    start: Option<Instant>,
}

/// The write queue of a process: the line of its writers, first in first out, and its long slot.
///
/// The server has one, [`WriteQueue::of_the_process`]. A test can make one of its own, so its
/// writers wait for no writer of another test.
#[derive(Debug)]
pub struct WriteQueue {
    line: Mutex<Line>,
    moved: Condvar,
    slot: Mutex<Slot>,
    slot_moved: Condvar,
    wait: Duration,
    #[cfg(test)]
    events: tests::Events,
}

/// The one queue of the server.
static PROCESS: WriteQueue = WriteQueue::new();

impl Default for WriteQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl WriteQueue {
    /// A queue whose writes wait at most [`WRITE_WAIT`].
    pub const fn new() -> Self {
        Self::waiting(WRITE_WAIT)
    }

    /// A queue whose writes wait at most `wait`.
    const fn waiting(wait: Duration) -> Self {
        Self {
            line: Mutex::new(Line::new()),
            moved: Condvar::new(),
            slot: Mutex::new(Slot {
                line: Line::new(),
                start: None,
            }),
            slot_moved: Condvar::new(),
            wait,
            #[cfg(test)]
            events: tests::Events::new(),
        }
    }

    /// The queue of the process, which orders every writer of the server.
    pub fn of_the_process() -> &'static Self {
        &PROCESS
    }

    /// The ask of a short write: its deadline starts now.
    pub fn ask(&self) -> Ask<'_> {
        self.note(Step::Asked, Instant::now());
        Ask {
            queue: self,
            deadline: Deadline::after(self.wait),
            turn: None,
        }
    }

    /// The ask of a long write: the whole write of the times, a batch of the prune of the ledger or
    /// of the record changes, or a step of `incremental_vacuum`. It takes the long slot in the
    /// order of the asks, and waits for the time that the slot holds, with no mutex and no place in
    /// the queue, so every short write passes meanwhile. Its deadline starts after that wait, which
    /// is at most the holds of the long writes that asked before it, each with its gap.
    ///
    /// # Panics
    ///
    /// In a build with debug assertions, where the thread holds the mutex of a part: the slot comes
    /// before the mutex.
    pub fn ask_long(&self) -> LongAsk<'_> {
        if let Some(part) = marked() {
            panic!(
                "a long write asks for the long slot on a thread that holds the mutex of {part}"
            );
        }
        self.note(Step::Asked, Instant::now());
        let mut slot = lock(&self.slot);
        let ticket = slot.line.join();
        while !slot.line.holds(ticket) {
            self.note(Step::SlotWaits, Instant::now());
            slot = self
                .slot_moved
                .wait(slot)
                .unwrap_or_else(PoisonError::into_inner);
        }
        let start = slot.start;
        drop(slot);
        // The turn stands before the wait, so an unwinding of the wait lets the slot go too.
        let turn = Turn {
            queue: self,
            ticket,
            locked: None,
        };
        self.note(Step::Slot, Instant::now());
        if let Some(wait) = start.and_then(|start| start.checked_duration_since(Instant::now())) {
            std::thread::sleep(wait);
        }
        LongAsk(Ask {
            queue: self,
            deadline: Deadline::after(self.wait),
            turn: Some(turn),
        })
    }

    /// Take a place in the queue by `deadline`. The clock comes before the grant, so a writer whose
    /// deadline passed never gets a place, even where the place is free. A writer that gives up
    /// leaves the line and wakes the others, as it can be at its front.
    fn enter(&self, deadline: Deadline) -> Result<Place<'_>, StoreError> {
        let mut line = lock(&self.line);
        let ticket = line.join();
        self.note(Step::Entered, Instant::now());
        loop {
            let left = deadline.left();
            if left.is_zero() {
                line.leave(ticket);
                drop(line);
                self.moved.notify_all();
                return Err(late("in the write queue"));
            }
            if line.holds(ticket) {
                return Ok(Place {
                    queue: self,
                    ticket,
                });
            }
            line = self
                .moved
                .wait_timeout(line, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            #[cfg(test)]
            {
                drop(line);
                tests::woke();
                line = lock(&self.line);
            }
        }
    }

    /// Note `step` of the calling thread at `at`, for the tests of the queue.
    #[cfg(test)]
    fn note(&self, step: Step, at: Instant) {
        self.events.note(step, at);
    }

    #[cfg(not(test))]
    fn note(&self, _step: Step, _at: Instant) {}
}

/// The ask of one write, with its deadline. The caller takes the mutex of its part by
/// [`Ask::deadline`], then writes through [`Ask::write`] or runs a checkpoint.
#[derive(Debug)]
#[must_use = "an ask that is dropped writes nothing"]
pub struct Ask<'q> {
    queue: &'q WriteQueue,
    deadline: Deadline,
    turn: Option<Turn<'q>>,
}

impl Ask<'_> {
    /// The deadline of the write, by which the caller takes the mutex of its part.
    pub fn deadline(&self) -> Deadline {
        self.deadline
    }

    /// Run `body` in one `BEGIN IMMEDIATE` on `connection`, the connection of a part under its
    /// mutex, inside the queue and by the deadline, and commit it. An error of `body` or a panic
    /// rolls it back.
    ///
    /// # Errors
    ///
    /// [`StoreError::Failed`] where the deadline passes in the queue of this process, or before the first
    /// statement. [`StoreError::Unwritten`] where it passes in the busy handler, because another
    /// connection holds the file. In each of these the body never ran, and the write writes nothing
    /// later. The error of `body`, and the error of SQLite where the begin or the commit fails:
    /// [`StoreError::Unwritten`] where the disk did not take it.
    pub fn write<T>(
        self,
        connection: &mut Connection,
        body: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        // Dropped in the reverse order: the transaction, the handler, the place, and last the turn
        // of the long slot, which measures its hold to the end.
        let mut turn = self.turn;
        let deadline = self.deadline;
        let _place = self.queue.enter(deadline)?;
        let mut armed = Armed::install(connection, deadline)?;
        let transaction = armed
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| StoreError::unwritten("beginning a write", &error))?;
        let locked = Instant::now();
        if let Some(turn) = turn.as_mut() {
            turn.locked = Some(locked);
        }
        self.queue.note(Step::Locked, locked);
        if deadline.passed() {
            drop(transaction);
            return Err(late("before its first statement"));
        }
        let value = body(&transaction)?;
        transaction
            .commit()
            .map_err(|error| StoreError::unwritten("committing a write", &error))?;
        Ok(value)
    }

    /// The checkpoint that cuts the write-ahead log, `TRUNCATE`, inside the queue. It runs with no
    /// busy handler at all, as a connection of the server holds none between its writes, so it
    /// answers at once where a reader or a writer of another process keeps it from folding every
    /// frame. A checkpoint that waits holds the write lock while it waits for the readers.
    ///
    /// # Errors
    ///
    /// [`StoreError::Failed`] where the deadline passes in the queue or before the checkpoint,
    /// where the connection holds a busy timeout, and where SQLite refuses the checkpoint, such as
    /// on a connection whose part runs no maintenance.
    pub fn checkpoint(self, connection: &Connection) -> Result<Checkpoint, StoreError> {
        // A busy timeout of SQLite waits, and holds the write lock while it waits for the readers.
        let wait: i64 = connection
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .map_err(|error| StoreError::failed("cutting the write-ahead log", &error))?;
        if wait != 0 {
            return Err(StoreError::Failed {
                operation: "cutting the write-ahead log",
                problem: format!(
                    "the connection waits {wait} ms on a busy lock, and a checkpoint of the helper \
                     never waits"
                ),
            });
        }
        let _place = self.queue.enter(self.deadline)?;
        #[cfg(test)]
        tests::in_checkpoint();
        // The place came by the deadline, and the work of a checkpoint grows with the log, so a
        // checkpoint that passed its deadline does not start.
        if self.deadline.passed() {
            return Err(late("before its checkpoint"));
        }
        let busy: i64 = connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
            .map_err(|error| StoreError::failed("cutting the write-ahead log", &error))?;
        Ok(match busy {
            0 => Checkpoint::Cut,
            _ => Checkpoint::Busy,
        })
    }
}

/// The ask of a long write, which holds the long slot from its ask to its end.
#[derive(Debug)]
#[must_use = "an ask that is dropped writes nothing"]
pub struct LongAsk<'q>(Ask<'q>);

impl LongAsk<'_> {
    /// The deadline of the write, by which the caller takes the mutex of its part.
    pub fn deadline(&self) -> Deadline {
        self.0.deadline
    }

    /// [`Ask::write`], as a long write.
    ///
    /// # Errors
    ///
    /// As [`Ask::write`].
    pub fn write<T>(
        self,
        connection: &mut Connection,
        body: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.0.write(connection, body)
    }

    /// One step of `incremental_vacuum`: give back up to `pages` free pages to the file system, in a
    /// write of its own. A caller that gives back more runs one step for each chunk.
    ///
    /// # Errors
    ///
    /// As [`Ask::write`], and where SQLite refuses the pragma, such as on a connection whose part
    /// runs no maintenance.
    pub fn give_back(
        self,
        connection: &mut Connection,
        pages: NonZeroU32,
    ) -> Result<(), StoreError> {
        let failed = |error: rusqlite::Error| StoreError::failed("giving back free pages", &error);
        self.write(connection, |transaction| {
            let mut statement = transaction
                .prepare(&format!("PRAGMA incremental_vacuum({pages})"))
                .map_err(failed)?;
            let mut rows = statement.query([]).map_err(failed)?;
            while rows.next().map_err(failed)?.is_some() {}
            Ok(())
        })
    }
}

/// What a checkpoint that cuts the write-ahead log did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checkpoint {
    /// Every frame is in the file, and the log is cut to zero bytes.
    Cut,
    /// A reader or another writer kept it from folding every frame. The log stays as it was.
    Busy,
}

/// The place of a writer at the front of the queue. Its drop lets the next writer in.
#[derive(Debug)]
struct Place<'q> {
    queue: &'q WriteQueue,
    ticket: u64,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.queue.note(Step::Left, Instant::now());
        lock(&self.queue.line).leave(self.ticket);
        self.queue.moved.notify_all();
    }
}

/// The hold of the long slot by one long write. Its drop sets the start of the next long write to
/// its end plus its hold, and lets the slot go.
#[derive(Debug)]
struct Turn<'q> {
    queue: &'q WriteQueue,
    ticket: u64,
    /// When its `BEGIN IMMEDIATE` returned, or `None` where it never took the lock.
    locked: Option<Instant>,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let end = Instant::now();
        let hold = self.locked.map_or(Duration::ZERO, |locked| {
            end.saturating_duration_since(locked)
        });
        let mut slot = lock(&self.queue.slot);
        slot.start = end.checked_add(hold);
        slot.line.leave(self.ticket);
        drop(slot);
        self.queue.note(Step::Ended, end);
        self.queue.slot_moved.notify_all();
    }
}

/// A step of a write, which the tests of the queue record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// An ask, short or long.
    Asked,
    /// A long write waits for the long slot, which another long write holds.
    SlotWaits,
    /// A long write took the long slot.
    Slot,
    /// A writer joined the line of the queue.
    Entered,
    /// A `BEGIN IMMEDIATE` returned.
    Locked,
    /// A writer left the front of the queue.
    Left,
    /// A long write let the slot go.
    Ended,
}

/// The busy handler of a deadline on a connection, for the length of one write. Its drop removes
/// it, so no handler stays between writes.
struct Armed<'c> {
    connection: &'c mut Connection,
}

impl<'c> Armed<'c> {
    fn install(connection: &'c mut Connection, deadline: Deadline) -> Result<Self, StoreError> {
        connection
            .busy_handler(Some(move |count: i32| wait_once(deadline, count)))
            .map_err(|error| StoreError::failed("arming the wait of a write", &error))?;
        Ok(Self { connection })
    }
}

impl Drop for Armed<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.connection.busy_handler(None::<fn(i32) -> bool>) {
            tracing::warn!(%error, "the busy handler of a write did not come off its connection");
        }
    }
}

impl Deref for Armed<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        self.connection
    }
}

impl DerefMut for Armed<'_> {
    fn deref_mut(&mut self) -> &mut Connection {
        self.connection
    }
}

/// One call of the busy handler of `deadline`, the `count`-th for one lock: give up once the clock
/// passed the deadline, else sleep a short step, never past the deadline, and try again.
fn wait_once(deadline: Deadline, count: i32) -> bool {
    #[cfg(test)]
    tests::handled(deadline);
    if deadline.passed() {
        return false;
    }
    #[cfg(test)]
    tests::after_the_check();
    let step = usize::try_from(count).unwrap_or(0).min(STEPS.len() - 1);
    std::thread::sleep(STEPS[step].min(deadline.left()));
    true
}

/// The error of a write whose deadline passed `at` a wait.
fn late(at: &str) -> StoreError {
    StoreError::Failed {
        operation: "waiting to write",
        problem: format!("the write passed its deadline {at}, and wrote nothing"),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A poisoned lock means a thread panicked holding it. Each holds it only to change the line, so
    // the line is whole.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

thread_local! {
    /// The mutexes of parts that this thread holds, each with its part and the identity of its
    /// lock, in the order of the takes. Only a build with debug assertions writes it.
    static HELD: RefCell<Vec<(Part, usize)>> = const { RefCell::new(Vec::new()) };
}

/// The mark of a thread that holds the mutex of a part, from the take to the release. Its drop,
/// also in a rollback and a panic, takes the mark off. It stays on the thread that took it.
#[derive(Debug)]
#[must_use = "the mark goes when it is dropped"]
pub struct Marked {
    part: Part,
    lock: usize,
    _thread: PhantomData<*const ()>,
}

/// How a take of the mutex of a part meets the mutexes that its thread holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Take {
    /// The thread holds no mutex of a part.
    Alone,
    /// The thread may hold the mutex of another copy of the same part, such as the witness of the
    /// node beside the witness of an archive. It holds no mutex of another part, and not this one.
    BesideACopy,
}

/// The check before the take of the mutex `lock` of `part`, before any wait for it. `lock` is the
/// identity of the mutex, such as its address.
///
/// # Panics
///
/// In a build with debug assertions: where the thread holds the mutex of another part, because a
/// transaction of a part takes no mutex of another part, or a thread can wait for a mutex while it
/// holds the write lock, and the holder of that mutex waits for the write lock. Where it holds
/// `lock` itself, which waits for itself. And for [`Take::Alone`], where it holds the mutex of
/// another copy of `part`.
pub fn taking(part: Part, lock: usize, take: Take) {
    if !cfg!(debug_assertions) {
        return;
    }
    let held = HELD.with(|held| held.borrow().clone());
    for (held, held_lock) in held {
        if held != part {
            panic!("a take of the mutex of {part} on a thread that holds the mutex of {held}");
        }
        if held_lock == lock {
            panic!("a second take of the mutex of {part} on the thread that holds it");
        }
        if take == Take::Alone {
            panic!(
                "a take of the mutex of {part} on a thread that holds the mutex of another copy of \
                 {part}, with no way in that names the copy"
            );
        }
    }
}

/// Mark the thread with the mutex `lock` of `part`, right after its take.
///
/// # Panics
///
/// As [`taking`].
pub fn mark(part: Part, lock: usize, take: Take) -> Marked {
    taking(part, lock, take);
    if cfg!(debug_assertions) {
        HELD.with(|held| held.borrow_mut().push((part, lock)));
    }
    Marked {
        part,
        lock,
        _thread: PhantomData,
    }
}

/// The part whose mutex this thread holds, or `None`. Always `None` in a build without debug
/// assertions.
pub fn marked() -> Option<Part> {
    HELD.with(|held| held.borrow().last().map(|(part, _)| *part))
}

impl Drop for Marked {
    fn drop(&mut self) {
        if cfg!(debug_assertions) {
            HELD.with(|held| {
                let mut held = held.borrow_mut();
                if let Some(at) = held
                    .iter()
                    .rposition(|held| *held == (self.part, self.lock))
                {
                    held.remove(at);
                }
            });
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
