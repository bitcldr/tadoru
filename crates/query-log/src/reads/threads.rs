//! The threads of the reads. Each runs one read at a time, and a read that finds no thread free is
//! busy at once: it never waits for a thread that a read holds inside a stalled disk. A thread is
//! free again before its answer goes out, so a caller that has its answer finds the thread free.

use std::cell::Cell;
use std::panic::AssertUnwindSafe;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::Busy;

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::reads::threads";

/// The proof that a job runs on a thread of the reads: only that thread makes one.
#[derive(Debug)]
pub struct Slot(());

/// A job, with what frees its thread.
type Job = Box<dyn FnOnce(&Slot, &dyn Fn()) + Send>;

/// The threads, each with its own queue of one job, and the threads that wait for one.
#[derive(Debug)]
pub(super) struct Threads {
    senders: Vec<Sender<Job>>,
    idle: Arc<Mutex<Vec<usize>>>,
}

fn lock(idle: &Mutex<Vec<usize>>) -> MutexGuard<'_, Vec<usize>> {
    idle.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Threads {
    /// `count` threads, which end once the threads value goes.
    pub(super) fn new(count: usize) -> Self {
        let idle = Arc::new(Mutex::new(Vec::with_capacity(count)));
        let mut senders = Vec::with_capacity(count);
        for n in 0..count {
            let (sender, jobs) = channel::<Job>();
            let back = Arc::clone(&idle);
            let spawned = std::thread::Builder::new()
                .name(format!("query-log-read-{n}"))
                .spawn(move || work(n, &jobs, &back));
            match spawned {
                Ok(_) => {
                    lock(&idle).push(n);
                    senders.push(sender);
                }
                Err(error) => {
                    tracing::warn!(target: TARGET, %error, "a thread of the reads of the query log did not start");
                    senders.push(sender);
                }
            }
        }
        Self { senders, idle }
    }

    /// Run `job` on a free thread.
    pub(super) fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce(&Slot) -> T + Send + 'static,
    ) -> Result<Receiver<T>, Busy> {
        let Some(n) = lock(&self.idle).pop() else {
            return Err(Busy::Threads);
        };
        let (answer, answered) = channel();
        let job: Job = Box::new(move |slot, free| {
            let done = std::panic::catch_unwind(AssertUnwindSafe(|| job(slot)));
            free();
            match done {
                Ok(value) => {
                    let _ = answer.send(value);
                }
                Err(_) => {
                    tracing::warn!(target: TARGET, "a read of the query log panicked");
                }
            }
        });
        if self.senders[n].send(job).is_err() {
            return Err(Busy::Threads);
        }
        Ok(answered)
    }
}

/// The loop of thread `n`: each job, then back to the threads that wait, once. A job that panics
/// ends with no answer, and the thread goes on.
fn work(n: usize, jobs: &Receiver<Job>, idle: &Mutex<Vec<usize>>) {
    let slot = Slot(());
    while let Ok(job) = jobs.recv() {
        let freed = Cell::new(false);
        let free = || {
            if !freed.replace(true) {
                lock(idle).push(n);
            }
        };
        job(&slot, &free);
        free();
    }
}
