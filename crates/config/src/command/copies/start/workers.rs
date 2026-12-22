//! The work of a start spread over threads: the read, the build and the ZONEMD verification of
//! each copy on the disk, at most one job of each thread at a time. The calling thread is one of
//! the workers, so a start of `w` workers spawns at most `w - 1` threads, and a thread that cannot
//! be spawned leaves its jobs to the others. The results come back in the order of the jobs, each
//! job run once. A panic of a job reaches the caller once every thread has ended, so the start
//! stops before its publish, as a panic of the read does on one thread.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The name of each thread that a start spawns for its jobs.
pub(in crate::command::copies) const THREAD: &str = "copy-start";

/// The most jobs that run at once: the parallelism that the system gives this process, and one
/// where it gives none.
pub(super) fn available() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
}

/// The result of `work` over each of `jobs`, in their order, on at most `workers` threads with the
/// calling thread among them. `may_spawn(n)` says whether the thread `n`, from 1, is tried: a test
/// makes a spawn fail with it, and the start passes one that always says yes. `None` where a job
/// gave no result, which only a job that never ran leaves, so the caller never takes it as a zone
/// with no copy.
pub(super) fn each<J, R>(
    jobs: &[J],
    workers: usize,
    work: &(dyn Fn(&J) -> R + Sync),
    may_spawn: &(dyn Fn(usize) -> bool + Sync),
) -> Option<Vec<R>>
where
    J: Sync,
    R: Send,
{
    let slots: Vec<Mutex<Option<R>>> = jobs.iter().map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    let run = || {
        while let Some((at, job)) = {
            let at = next.fetch_add(1, Ordering::Relaxed);
            jobs.get(at).map(|job| (at, job))
        } {
            let result = work(job);
            if let Some(slot) = slots.get(at) {
                *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
            }
        }
    };
    std::thread::scope(|scope| {
        let mut threads = Vec::new();
        for n in 1..workers.min(jobs.len()) {
            if !may_spawn(n) {
                continue;
            }
            let spawned = std::thread::Builder::new()
                .name(String::from(THREAD))
                .spawn_scoped(scope, run);
            match spawned {
                Ok(thread) => threads.push(thread),
                Err(error) => {
                    tracing::debug!(%error, "a thread of the read of the copies at a start could not be spawned, so the other threads take its jobs");
                }
            }
        }
        run();
        for thread in threads {
            if let Err(panic) = thread.join() {
                std::panic::resume_unwind(panic);
            }
        }
    });
    slots
        .into_iter()
        .map(|slot| slot.into_inner().unwrap_or_else(PoisonError::into_inner))
        .collect()
}
