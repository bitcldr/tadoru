//! The threads of the reads. Each runs one read at a time, and a read that finds no thread free is
//! busy at once: it never waits for a thread that a read holds inside a stalled disk. A thread is
//! free again before its answer goes out, so a caller that has its answer finds the thread free.

use std::cell::Cell;
use std::panic::AssertUnwindSafe;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::Busy;
use super::barrier::Lease;

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::reads::threads";

/// The proof that a job runs on a thread of the reads: only that thread makes one, for that job
/// alone. It holds the lease of the job, where the barrier gave one.
#[derive(Debug)]
pub struct Slot {
    lease: Option<Lease>,
}

impl Slot {
    /// The lease of the job, where the barrier gave one.
    pub(crate) const fn lease(&self) -> Option<&Lease> {
        self.lease.as_ref()
    }
}

/// A job, with what frees its thread.
type Job = Box<dyn FnOnce(&dyn Fn()) + Send>;

/// The threads, each with its own queue of one job, and the threads that wait for one.
#[derive(Debug)]
pub(super) struct Threads {
    senders: Vec<Sender<Job>>,
    idle: Arc<Mutex<Vec<usize>>>,
    /// What a test runs at the points of each job.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(super) hooks: Hooks,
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
        Self {
            senders,
            idle,
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            hooks: Hooks::default(),
        }
    }

    /// Run `job` on a free thread, with `lease` in its slot. The slot, and so the lease, drops once
    /// the job returned or panicked: before the thread is free, and before the answer goes out. A
    /// job whose receiver dropped keeps its lease until it ends.
    pub(super) fn run<T: Send + 'static>(
        &self,
        lease: Option<Lease>,
        job: impl FnOnce(&Slot) -> T + Send + 'static,
    ) -> Result<Receiver<T>, Busy> {
        let Some(n) = lock(&self.idle).pop() else {
            return Err(Busy::Threads);
        };
        let (answer, answered) = channel();
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        let hooks = self.hooks.clone();
        let job: Job = Box::new(move |free| {
            let slot = Slot { lease };
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            hooks.run(ThreadPoint::Start);
            let done = std::panic::catch_unwind(AssertUnwindSafe(|| job(&slot)));
            drop(slot);
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            hooks.run(ThreadPoint::BeforeFree);
            free();
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            hooks.run(ThreadPoint::BeforeAnswer);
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
    while let Ok(job) = jobs.recv() {
        let freed = Cell::new(false);
        let free = || {
            if !freed.replace(true) {
                lock(idle).push(n);
            }
        };
        job(&free);
        free();
    }
}

/// A point of a job of the reads where a test runs its hook.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ThreadPoint {
    /// The job has its slot, with its lease, and has not begun: what it holds, such as the place
    /// of its caller among the reads that scan, it holds from here.
    Start,
    /// The job ended and its slot dropped, before its thread is free.
    BeforeFree,
    /// The thread is free, before the answer goes out.
    BeforeAnswer,
}

/// The hook of the tests at the points of each job of the reads.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[derive(Clone, Default)]
pub(crate) struct Hooks(Arc<Mutex<Option<Hook>>>);

/// The hook of a test at the points of a job.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
type Hook = Arc<dyn Fn(ThreadPoint) + Send + Sync>;

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
impl std::fmt::Debug for Hooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hooks")
    }
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
impl Hooks {
    /// Run `hook` at each point of each job, until [`Self::clear`].
    pub(crate) fn set(&self, hook: impl Fn(ThreadPoint) + Send + Sync + 'static) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(hook));
    }

    /// Take the hook away.
    pub(crate) fn clear(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn run(&self, point: ThreadPoint) {
        let hook = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook(point);
        }
    }
}
