//! The reads of the accounts, on blocking threads and a few at a time.
//!
//! The store has one connection under one lock. A write, the cut of its log, a slow
//! disk or a `tadoru accounts` command beside the server can hold that lock for seconds. A read
//! on a worker of the runtime then holds the worker too, and DNS answers on the same workers. So
//! every read of the store by the API goes through [`read`]: it waits for one of a few places,
//! runs on a blocking thread, and gives up when the budget of its request runs out.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use state::{AuthStore, StoreError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::ApiState;
use crate::problem::Problem;

/// The places of the reads of the accounts, and the budget of one request.
#[derive(Debug)]
pub struct Reads {
    places: Arc<Semaphore>,
    at_once: usize,
    budget: Duration,
    /// The reads that started on their blocking thread, for a test.
    #[cfg(test)]
    pub(crate) started: std::sync::atomic::AtomicUsize,
    /// Whether the reads run on the thread of the request ([`Reads::inline`]).
    #[cfg(test)]
    inline: bool,
    /// A gate of a test in front of the store call of the read of one number ([`Reads::stop_at`]).
    #[cfg(test)]
    gate: Mutex<Option<Gate>>,
}

/// The number of a read that a test stops, where that read says it arrived, and what it waits on.
#[cfg(test)]
type Gate = (
    usize,
    std::sync::mpsc::Sender<()>,
    std::sync::mpsc::Receiver<()>,
);

impl Reads {
    /// How many reads may be waiting for a blocking thread or running on one at once.
    ///
    /// Every read is one row or one short list, and all of them pass through the one lock of the
    /// store, so more places give no more reads a second, only more threads that wait.
    pub const AT_ONCE: usize = 16;

    /// How long the reads of one request may wait, all together.
    ///
    /// It fits with the body and the change in [`crate::REQUEST_TIMEOUT`].
    pub const BUDGET: Duration = Duration::from_secs(3);

    /// `at_once` places, and a budget of `budget` for the reads of one request.
    pub fn new(at_once: usize, budget: Duration) -> Self {
        Self {
            places: Arc::new(Semaphore::new(at_once)),
            at_once,
            budget,
            #[cfg(test)]
            started: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            inline: false,
            #[cfg(test)]
            gate: Mutex::new(None),
        }
    }

    /// Reads on the thread of the request, with no place and no budget, for a test whose clock is
    /// paused: tokio moves a paused clock to its next timer while a read runs on a thread of its
    /// own, and the timeout of the request then ends it.
    #[cfg(test)]
    pub(crate) fn inline() -> Self {
        Self {
            inline: true,
            ..Self::default()
        }
    }

    /// The budget of one request.
    pub fn budget(&self) -> Duration {
        self.budget
    }

    /// Stop the read of number `number`, counted as [`Reads::started`] counts, on its thread before
    /// it calls the store: it sends on the first channel when it arrives, and calls the store once
    /// the second one sends, or once its sender goes. For a test of what happens during one read.
    #[cfg(test)]
    pub(crate) fn stop_at(
        &self,
        number: usize,
    ) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (arrived, at) = std::sync::mpsc::channel();
        let (go, waiting) = std::sync::mpsc::channel();
        *self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((number, arrived, waiting));
        (at, go)
    }

    /// Wait at the gate of [`Reads::stop_at`], where it names the read of `number`.
    #[cfg(test)]
    fn wait_at(&self, number: usize) {
        let gate = {
            let mut gate = self
                .gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match gate.as_ref() {
                Some((at, _, _)) if *at == number => gate.take(),
                _ => None,
            }
        };
        if let Some((_, arrived, waiting)) = gate {
            let _ = arrived.send(());
            let _ = waiting.recv();
        }
    }

    /// The places that no read holds now, for a test.
    #[cfg(test)]
    pub(crate) fn free(&self) -> usize {
        self.places.available_permits()
    }

    /// How many reads hold a place now: those that wait for a thread or run on one.
    pub fn in_flight(&self) -> usize {
        self.at_once.saturating_sub(self.places.available_permits())
    }
}

impl Default for Reads {
    fn default() -> Self {
        Self::new(Self::AT_ONCE, Self::BUDGET)
    }
}

// The reads of a request wait 3 seconds in all, the body 10 and the change 20, so the problem
// document of a change that did not settle still comes 2 seconds before the bare 503 of the layer.
const _: () = assert!(
    Reads::BUDGET.as_secs()
        + crate::guard::BODY_WAIT.as_secs()
        + crate::WRITE_TIMEOUT.as_secs()
        + 2
        <= crate::REQUEST_TIMEOUT.as_secs()
);

tokio::task_local! {
    /// What is left of the budget of the reads of the request of this task. The guard of the role
    /// sets it around the request, so the reads of the guard and of the handler share it.
    static LEFT: Cell<Duration>;
}

/// Run `request` with one budget for all of its reads of the store.
pub(crate) async fn with_budget<F: std::future::Future>(budget: Duration, request: F) -> F::Output {
    LEFT.scope(Cell::new(budget), request).await
}

/// Run `work` to its end in a task of its own, with what is left of the budget of this request. A request that ends
/// first stops only the wait for it. So what `work` writes, counts and logs is one thing, and no request can end
/// between the parts of it.
///
/// It is for the part of a request after its try holds its place: a login, a proof and a write behind a proof. The
/// error is a panic of `work`.
pub(crate) async fn to_its_end<T: Send + 'static>(
    work: impl std::future::Future<Output = T> + Send + 'static,
) -> Result<T, tokio::task::JoinError> {
    let left = LEFT.try_with(Cell::get);
    let task = async move {
        let Ok(left) = left else {
            return (work.await, None);
        };
        let whole = async { (work.await, Some(LEFT.with(Cell::get))) };
        with_budget(left, whole).await
    };
    let (done, left) = tokio::spawn(task).await?;
    if let Some(left) = left {
        let _ = LEFT.try_with(|cell| cell.set(left));
    }
    Ok(done)
}

/// Where a read was when its request stopped waiting for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    /// It waited for one of the places.
    Place,
    /// It held a place and waited for a blocking thread.
    Thread,
    /// It ran on its thread, and the store did not answer.
    Read,
}

impl Stage {
    fn label(self) -> &'static str {
        match self {
            Self::Place => "place",
            Self::Thread => "thread",
            Self::Read => "read",
        }
    }

    fn waiting(self) -> &'static str {
        match self {
            Self::Place => "still waiting for a place among the reads",
            Self::Thread => "still waiting for a thread",
            Self::Read => "still reading",
        }
    }
}

/// The place of one read, until the read starts and takes it, or the request stops waiting and
/// gives it back. One of the two takes it out, under the lock, so a place is never given back
/// twice and never held by a read that never runs.
type Ticket = Arc<Mutex<Option<OwnedSemaphorePermit>>>;

fn take(ticket: &Ticket) -> Option<OwnedSemaphorePermit> {
    ticket
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
}

/// The handle of a submitted read, while its request waits for it. Dropped, which is the end of
/// the budget, a client that went away or the timeout of the layer, it gives the place back where
/// the read has not started, and aborts the task, so a read that has not started never does.
struct Waiting<T> {
    handle: tokio::task::JoinHandle<T>,
    ticket: Ticket,
}

impl<T> std::future::Future for Waiting<T> {
    type Output = Result<T, tokio::task::JoinError>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.handle).poll(cx)
    }
}

impl<T> Drop for Waiting<T> {
    fn drop(&mut self) {
        drop(take(&self.ticket));
        self.handle.abort();
    }
}

/// Read the store with `reading`, on a blocking thread, within what is left of the budget of
/// this request.
///
/// The outer error is the answer of the request: 503 `accounts-busy` where the budget ran out,
/// and 500 `storage` where the read stopped before its answer. The inner result is the store's,
/// so each caller keeps its own answer to a store that failed.
///
/// A read that started keeps its place until its call of the store ends, whatever its request
/// does, so no more than [`Reads::AT_ONCE`] threads ever wait on the store for the API.
pub(crate) async fn read<T, F>(
    state: &ApiState,
    reading: F,
) -> Result<Result<T, StoreError>, Problem>
where
    T: Send + 'static,
    F: FnOnce(&AuthStore) -> Result<T, StoreError> + Send + 'static,
{
    let reads = &state.auth_reads;
    #[cfg(test)]
    if reads.inline {
        reads.started.fetch_add(1, Ordering::SeqCst);
        return Ok(reading(&state.auth));
    }
    let left = LEFT.try_with(Cell::get).unwrap_or(reads.budget);
    let since = Instant::now();
    let placed = AtomicBool::new(false);
    let running = Arc::new(AtomicBool::new(false));
    let work = async {
        let place = Arc::clone(&reads.places)
            .acquire_owned()
            .await
            .map_err(|_| closed())?;
        placed.store(true, Ordering::SeqCst);
        let ticket: Ticket = Arc::new(Mutex::new(Some(place)));
        let held = Arc::clone(&ticket);
        let store = Arc::clone(&state.auth);
        let started = Arc::clone(&running);
        #[cfg(test)]
        let counted = Arc::clone(&state.auth_reads);
        let handle = tokio::task::spawn_blocking(move || {
            // The place is the read's from here to its end. Where the request already gave it
            // back, the read does not run.
            let _place = take(&held)?;
            started.store(true, Ordering::SeqCst);
            #[cfg(test)]
            {
                let number = counted.started.fetch_add(1, Ordering::SeqCst) + 1;
                counted.wait_at(number);
            }
            Some(reading(&store))
        });
        match (Waiting { handle, ticket }).await {
            Ok(Some(answer)) => Ok(answer),
            Ok(None) | Err(_) => Err(stopped()),
        }
    };
    let answer = tokio::time::timeout(left, work).await;
    let _ = LEFT.try_with(|cell| cell.set(cell.get().saturating_sub(since.elapsed())));
    match answer {
        Ok(answer) => answer,
        Err(_) => {
            let stage = if !placed.load(Ordering::SeqCst) {
                Stage::Place
            } else if running.load(Ordering::SeqCst) {
                Stage::Read
            } else {
                Stage::Thread
            };
            Err(late(stage, left))
        }
    }
}

/// The answer of a read whose budget ran out at `stage`, and its count.
fn late(stage: Stage, budget: Duration) -> Problem {
    metrics::counter!(crate::telemetry::AUTH_READS_LATE, "stage" => stage.label()).increment(1);
    noted(stage);
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "accounts-busy",
        "The accounts did not answer in time",
        format!(
            "a read of the accounts was {} after {:.1} seconds. Nothing changed. Try again in a \
             moment",
            stage.waiting(),
            budget.as_secs_f64()
        ),
    )
}

/// The reads that ran out of their budget since the last line, by stage, and when that line was.
struct Noted {
    since: Option<Instant>,
    late: [u64; 3],
}

static NOTED: Mutex<Noted> = Mutex::new(Noted {
    since: None,
    late: [0; 3],
});

/// How often the line of the late reads may be written.
const NOTED_EVERY: Duration = Duration::from_secs(60);

/// Count a late read at `stage`, and write the line where none was written in the last minute.
/// The line is written once the lock is dropped.
fn noted(stage: Stage) {
    let due = {
        let mut noted = NOTED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = match stage {
            Stage::Place => 0,
            Stage::Thread => 1,
            Stage::Read => 2,
        };
        noted.late[slot] = noted.late[slot].saturating_add(1);
        let due = noted
            .since
            .is_none_or(|since| since.elapsed() >= NOTED_EVERY);
        due.then(|| {
            noted.since = Some(Instant::now());
            std::mem::take(&mut noted.late)
        })
    };
    if let Some([place, thread, read]) = due {
        tracing::warn!(
            place,
            thread,
            read,
            "reads of the accounts ran past their budget, so their requests answered 503 \
             accounts-busy. Look for a tadoru accounts command that holds its write, a slow disk \
             or a cut of the log of the accounts"
        );
    }
}

/// The answer of a read that stopped on its thread before its answer, such as a panic.
fn stopped() -> Problem {
    Problem::storage(
        "The accounts could not be read",
        "the read of the accounts stopped before its answer",
    )
}

/// The answer where the places are closed, which nothing does.
fn closed() -> Problem {
    Problem::storage(
        "The accounts could not be read",
        "the reads of the accounts are closed",
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
