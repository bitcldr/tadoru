//! The spread of the jobs of a start: each job once, the results in order, at most the workers at
//! once with the calling thread among them, a spawn that fails, and a job that panics.

use std::collections::HashSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::each;

/// What a run of [`each`] saw: the runs of each job, the most jobs at once, the threads that ran
/// jobs, and the spawns that it asked for.
struct Seen {
    runs: Vec<AtomicUsize>,
    active: AtomicUsize,
    most: AtomicUsize,
    threads: Mutex<HashSet<std::thread::ThreadId>>,
    asked: AtomicUsize,
}

impl Seen {
    fn new(jobs: usize) -> Self {
        Self {
            runs: (0..jobs).map(|_| AtomicUsize::new(0)).collect(),
            active: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
            threads: Mutex::new(HashSet::new()),
            asked: AtomicUsize::new(0),
        }
    }

    /// The job `at`: it counts its run and the jobs at once, waits a little so the others overlap
    /// it, and gives its place times ten.
    fn work(&self, at: usize) -> usize {
        self.runs[at].fetch_add(1, Ordering::SeqCst);
        let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.most.fetch_max(now, Ordering::SeqCst);
        self.threads
            .lock()
            .unwrap()
            .insert(std::thread::current().id());
        std::thread::sleep(Duration::from_millis(2));
        self.active.fetch_sub(1, Ordering::SeqCst);
        at * 10
    }

    fn each_ran_once(&self) {
        for (at, runs) in self.runs.iter().enumerate() {
            assert_eq!(runs.load(Ordering::SeqCst), 1, "job {at}");
        }
    }
}

/// With 1, 2, 3 and 16 workers over 9 jobs, each job runs once, the results come in the order of
/// the jobs, at most the workers run at once and on at most as many threads, and the start asks
/// for one spawn less than the workers, because the calling thread works too. One job asks for no
/// spawn. Break: a lost or doubled job of the queue, the results in the order they ended, or a
/// thread spawned for the calling thread.
#[test]
fn each_job_runs_once_in_order_within_the_workers() {
    let jobs: Vec<usize> = (0..9).collect();
    for workers in [1, 2, 3, 16] {
        let seen = Seen::new(jobs.len());
        let results = each(&jobs, workers, &|at: &usize| seen.work(*at), &|_| {
            seen.asked.fetch_add(1, Ordering::SeqCst);
            true
        })
        .unwrap();
        assert_eq!(results, (0..9).map(|at| at * 10).collect::<Vec<_>>());
        seen.each_ran_once();
        let limit = workers.min(jobs.len());
        assert!(seen.most.load(Ordering::SeqCst) <= limit, "{workers}");
        assert!(seen.threads.lock().unwrap().len() <= limit, "{workers}");
        assert_eq!(seen.asked.load(Ordering::SeqCst), limit - 1, "{workers}");
    }
    let one = Seen::new(1);
    let results = each(&[0_usize], 8, &|at: &usize| one.work(*at), &|_| {
        one.asked.fetch_add(1, Ordering::SeqCst);
        true
    });
    assert_eq!(results, Some(vec![0]));
    assert_eq!(one.asked.load(Ordering::SeqCst), 0);
}

/// A spawn that fails leaves its jobs to the others: with the second of four spawns failing, and
/// with every spawn failing, each job still runs once and the results are whole. With every spawn
/// failing, the calling thread runs every job alone. Break: a failed spawn that drops its share of
/// the jobs, or a start that fails for lack of a thread.
#[test]
fn a_spawn_that_fails_leaves_its_jobs_to_the_others() {
    let jobs: Vec<usize> = (0..12).collect();
    let seen = Seen::new(jobs.len());
    let results = each(&jobs, 5, &|at: &usize| seen.work(*at), &|n| n != 2).unwrap();
    assert_eq!(results, (0..12).map(|at| at * 10).collect::<Vec<_>>());
    seen.each_ran_once();
    assert!(seen.most.load(Ordering::SeqCst) <= 4);
    assert!(seen.threads.lock().unwrap().len() <= 4);

    let alone = Seen::new(jobs.len());
    let results = each(&jobs, 5, &|at: &usize| alone.work(*at), &|_| false).unwrap();
    assert_eq!(results, (0..12).map(|at| at * 10).collect::<Vec<_>>());
    alone.each_ran_once();
    assert_eq!(alone.most.load(Ordering::SeqCst), 1);
    assert_eq!(
        *alone.threads.lock().unwrap(),
        HashSet::from([std::thread::current().id()])
    );
}

/// A job that panics, on a spawned thread or on the calling one, reaches the caller once the
/// threads end, so a start stops before it publishes. The calling thread holds its first job until
/// a spawned thread took one, and each job of a spawned thread panics, so the panic is on a spawned
/// thread for certain. With no spawn, the calling thread panics. The control: the same jobs with no
/// panic give their results. Break: a panic of a spawned thread taken as a job with no result.
#[test]
fn a_job_that_panics_reaches_the_caller() {
    let jobs: Vec<usize> = (0..8).collect();
    let caller = std::thread::current().id();
    let spawned_took = std::sync::atomic::AtomicBool::new(false);
    let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        each(
            &jobs,
            4,
            &|at: &usize| {
                if std::thread::current().id() != caller {
                    spawned_took.store(true, Ordering::SeqCst);
                    panic!("a job of a spawned thread fails");
                }
                let end = std::time::Instant::now() + Duration::from_secs(20);
                while !spawned_took.load(Ordering::SeqCst) {
                    assert!(
                        std::time::Instant::now() < end,
                        "no spawned thread took a job"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
                *at
            },
            &|_| true,
        )
    }));
    let panic = ended.expect_err("the panic of a spawned thread reaches the caller");
    assert_eq!(
        panic.downcast_ref::<&str>(),
        Some(&"a job of a spawned thread fails")
    );

    let ended = std::panic::catch_unwind(|| {
        each(
            &jobs,
            4,
            &|at: &usize| match *at {
                5 => panic!("job five fails"),
                at => at,
            },
            &|_| false,
        )
    });
    let panic = ended.expect_err("the panic of the calling thread reaches the caller");
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"job five fails"));
    let whole = each(&jobs, 4, &|at: &usize| *at, &|_| true);
    assert_eq!(whole, Some((0..8).collect()));
}
