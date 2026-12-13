//! One barrier for each root: the claims of a root share one core and its count, the owner alone
//! opens, a shut of any barrier holds, a lease of a barrier that does not own refuses, a core lives
//! while a lease of it lives and goes after, it holds its root open, a claim refuses while the
//! owner before it is not released, and the count holds under many flows.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Barrier as Rendezvous};
use std::time::{Duration, Instant};

use super::{Barrier, TREES};
use crate::durable::Tree;
use crate::flow::testing::free;

/// The longest that a test waits for one of its threads.
const PATIENCE: Duration = Duration::from_secs(60);

/// A root of a test, and a new tree of it each time.
struct Root(tempfile::TempDir);

impl Root {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn tree(&self) -> Tree {
        Tree::make(self.0.path(), "telemetry", free()).unwrap()
    }

    fn path(&self) -> std::path::PathBuf {
        self.0.path().join("telemetry")
    }
}

/// A claim of `root` that the test owns.
fn claim(root: &Root) -> Arc<Barrier> {
    Arc::new(Barrier::claim(&root.tree()).unwrap())
}

/// A claim of `root` after `before` released.
fn after(before: &Barrier, root: &Root) -> Arc<Barrier> {
    before.release();
    claim(root)
}

/// The live entries of the registry for the root of `tree`.
fn entries_of(tree: &Tree) -> usize {
    let identity = tree.root_identity();
    TREES
        .lock()
        .unwrap()
        .iter()
        .filter(|(key, core)| *key == identity && core.strong_count() > 0)
        .count()
}

/// Whether two barriers are on one core.
fn same_core(one: &Barrier, two: &Barrier) -> bool {
    Arc::ptr_eq(&one.core, &two.core)
}

/// The answer of `from` within the patience of a test.
fn within<T>(from: &Receiver<T>, what: &str) -> T {
    from.recv_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("{what}: not within {PATIENCE:?}"))
}

/// Wait, for real, until `holds`, within the patience of a test.
fn until(what: &str, holds: impl Fn() -> bool) {
    let began = Instant::now();
    while !holds() {
        assert!(
            began.elapsed() < PATIENCE,
            "{what}: not within {PATIENCE:?}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Two claims of one root, on two trees of it, share one count: a lease of the first holds
/// the second from quiet, and its drain waits for it. Break: a claim makes a new core each time.
#[test]
fn two_claims_of_one_tree_share_the_count() {
    let root = Root::new();
    let one = claim(&root);
    one.open_unchanged();
    let lease = one.lease().unwrap();
    let two = after(&one, &root);
    assert!(same_core(&one, &two));
    assert!(!two.quiet(), "the second claim does not count the lease");
    assert!(!two.drain(Duration::from_millis(20)));
    let dropping = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        drop(lease);
    });
    assert!(two.drain(PATIENCE));
    dropping.join().unwrap();
}

/// A claim sets the bit: a lease of the new barrier refuses until its owner opens. Break:
/// a claim sets the owner and not the bit.
#[test]
fn a_claim_sets_the_bit() {
    let root = Root::new();
    let barrier = claim(&root);
    assert!(barrier.lease().is_none(), "a lease right after the claim");
    barrier.open_unchanged();
    assert!(barrier.lease().is_some());
}

/// A claim never gives the core of the barrier that no flow holds, and a barrier of a test
/// shares its core with none. Break: a claim with no entry takes the core of that barrier.
#[test]
fn the_unbound_barrier_is_of_no_tree() {
    let root = Root::new();
    let claimed = claim(&root);
    let unbound = Barrier::unbound();
    let alone = Barrier::new();
    assert!(!same_core(&claimed, &unbound));
    assert!(!same_core(&alone, &unbound));
    assert!(!same_core(&alone, &claimed));
    let tree = root.tree();
    assert_eq!(entries_of(&tree), 1);
}

/// An open of a barrier that does not own the bit does nothing: the bit stays set and the
/// generation as it was. Break: an open does not look at the owner.
#[test]
fn an_open_of_a_view_that_is_not_the_owner_does_nothing() {
    let root = Root::new();
    let stale = claim(&root);
    let owner = after(&stale, &root);
    let generation = owner.generation();
    stale.open_unchanged();
    assert!(owner.is_shut(), "a stale open cleared the bit");
    stale.open_after_job();
    assert!(owner.is_shut(), "a stale open after a job cleared the bit");
    assert_eq!(owner.generation(), generation);
    assert!(owner.lease().is_none());
}

/// A shut of a barrier that does not own the bit holds: the reads of the owner refuse until
/// the owner opens again. Break: only the owner shuts.
#[test]
fn a_shut_of_a_view_that_is_not_the_owner_holds() {
    let root = Root::new();
    let stale = claim(&root);
    let owner = after(&stale, &root);
    owner.open_unchanged();
    stale.shut();
    assert!(owner.lease().is_none(), "a lease after the stale shut");
    owner.open_unchanged();
    assert!(owner.lease().is_some());
}

/// The owner opens after its job: the generation moves once, and its reads go on. Break: an open
/// of the owner does nothing, so an open that does not look at the owner cannot pass the test of
/// a stale open by making every open do nothing.
#[test]
fn a_job_of_the_owner_opens_for_its_own_reads() {
    let root = Root::new();
    let owner = claim(&root);
    let generation = owner.generation();
    owner.shut();
    assert!(owner.quiet());
    owner.open_after_job();
    assert_eq!(owner.generation(), generation + 1);
    assert!(owner.lease().is_some());
}

/// A barrier that drops while a lease of another barrier of its core is out leaves the core
/// to the next claim: the lease of the first holds the third. Break: the drop of a barrier
/// removes the entry of its root.
#[test]
fn a_core_lives_while_a_lease_of_a_dropped_view_is_out() {
    let root = Root::new();
    let first = claim(&root);
    first.open_unchanged();
    let lease = first.lease().unwrap();
    first.release();
    drop(first);
    let second = claim(&root);
    second.release();
    drop(second);
    let third = claim(&root);
    assert!(
        !third.quiet(),
        "the third claim does not count the lease of the first"
    );
    drop(lease);
    assert!(third.quiet());
}

/// A core goes once nothing holds it: a lease keeps it after its barrier dropped, and its entry
/// stays while a later barrier of the core claims and drops. With the lease gone, the core goes
/// and its root has no live entry. The next claim makes a new core. Breaks: the registry keeps
/// each core; the drop of a barrier removes the entry of its root.
#[test]
fn a_core_goes_when_nothing_holds_it() {
    let root = Root::new();
    let tree = root.tree();
    let barrier = claim(&root);
    let watch = barrier.core_watch();
    barrier.open_unchanged();
    barrier.open_after_job();
    let lease = barrier.lease().unwrap();
    barrier.release();
    drop(barrier);
    assert!(watch.lives(), "the lease does not hold the core");
    assert_eq!(entries_of(&tree), 1);
    let later = claim(&root);
    later.release();
    drop(later);
    assert!(watch.lives());
    assert_eq!(
        entries_of(&tree),
        1,
        "the drop of a later barrier took the entry"
    );
    drop(lease);
    assert!(!watch.lives(), "a core that nothing holds lives");
    assert_eq!(entries_of(&tree), 0);
    let again = claim(&root);
    assert_eq!(again.generation(), 0);
    assert_eq!(entries_of(&tree), 1);
}

/// The descriptors of the process that name `path`.
#[cfg(target_os = "linux")]
fn descriptors_of(path: &std::path::Path) -> usize {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| std::fs::read_link(entry.path()).is_ok_and(|to| to == path))
        .count()
}

/// A core holds its root open after its tree dropped, so no new folder takes the inode while
/// the core lives, and lets it go with the core. Breaks: no pin; the core never goes.
#[cfg(target_os = "linux")]
#[test]
fn a_core_holds_its_root_open() {
    let root = Root::new();
    let tree = root.tree();
    let path = std::fs::canonicalize(root.path()).unwrap();
    let barrier = Arc::new(Barrier::claim(&tree).unwrap());
    drop(tree);
    assert!(descriptors_of(&path) >= 1, "no descriptor holds the root");
    drop(barrier);
    assert_eq!(descriptors_of(&path), 0, "the root is still held");
}

/// A claim refuses while the owner before it is not released, and changes nothing of the
/// core. A release lets the next claim go. Breaks: a claim does not look at the release; a
/// release does nothing.
#[test]
fn a_claim_refuses_until_the_owner_released() {
    let root = Root::new();
    let owner = claim(&root);
    owner.open_unchanged();
    let refused = Barrier::claim(&root.tree()).map(drop);
    let error = refused.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ResourceBusy);
    assert!(!owner.is_shut(), "a refused claim set the bit");
    assert!(owner.lease().is_some(), "a refused claim took the owner");
    owner.release();
    let next = claim(&root);
    assert!(same_core(&owner, &next));
    assert!(owner.lease().is_none());
}

/// What the job thread of the tests of a stale barrier asks of its helper threads.
enum Ask {
    /// Open the stale barrier, as a late writer of an earlier flow.
    StaleOpen,
    /// One lease of the owner, and whether it was refused.
    OwnerTry,
    /// One lease of the stale barrier, and whether it was refused.
    StaleTry,
    Stop,
}

/// The barriers, the flags and the counts that the threads of those tests share.
struct Shared {
    stale: Arc<Barrier>,
    owner: Arc<Barrier>,
    /// The job writes: no read is inside a lease.
    writing: AtomicBool,
    /// The reads inside a lease now.
    inside: AtomicUsize,
    /// The reads that took a lease.
    reads: AtomicU64,
    stop: AtomicBool,
}

/// The readers of the owner: each takes a lease in a loop, and holds that no job writes while it
/// is inside.
fn readers(shared: &Arc<Shared>, count: usize) -> Vec<std::thread::JoinHandle<()>> {
    (0..count)
        .map(|_| {
            let shared = Arc::clone(shared);
            std::thread::spawn(move || {
                while !shared.stop.load(Ordering::SeqCst) {
                    if let Some(lease) = shared.owner.lease() {
                        shared.inside.fetch_add(1, Ordering::SeqCst);
                        assert!(
                            !shared.writing.load(Ordering::SeqCst),
                            "a read inside its lease while the job writes"
                        );
                        std::hint::spin_loop();
                        shared.inside.fetch_sub(1, Ordering::SeqCst);
                        shared.reads.fetch_add(1, Ordering::SeqCst);
                        drop(lease);
                    }
                    std::thread::yield_now();
                }
            })
        })
        .collect()
}

/// The helper of those tests: it runs each ask of the job thread, and answers when done.
fn helper(shared: &Arc<Shared>) -> (Sender<Ask>, Receiver<bool>, std::thread::JoinHandle<()>) {
    let (ask, asked) = channel::<Ask>();
    let (answer, answers) = channel::<bool>();
    let shared = Arc::clone(shared);
    let thread = std::thread::spawn(move || {
        while let Ok(what) = asked.recv() {
            let answered = match what {
                Ask::StaleOpen => {
                    shared.stale.open_unchanged();
                    true
                }
                Ask::OwnerTry => shared.owner.lease().is_none(),
                Ask::StaleTry => shared.stale.lease().is_none(),
                Ask::Stop => return,
            };
            answer.send(answered).unwrap();
        }
    });
    (ask, answers, thread)
}

/// Wait until the readers counted a read past `seen`, and give the count.
fn a_read_past(shared: &Shared, seen: u64) -> u64 {
    until("a read of the owner", || {
        shared.reads.load(Ordering::SeqCst) > seen
    });
    shared.reads.load(Ordering::SeqCst)
}

/// 50 jobs of the owner, each with a stale open inside its window and one lease try
/// of the owner there, and one lease try of the stale barrier after its open. Each wait has a
/// bound, and the readers give a read before each job.
fn jobs_with_a_stale_view(stale_try: bool) {
    let root = Root::new();
    let stale = claim(&root);
    stale.open_unchanged();
    let owner = after(&stale, &root);
    owner.open_unchanged();
    let shared = Arc::new(Shared {
        stale,
        owner,
        writing: AtomicBool::new(false),
        inside: AtomicUsize::new(0),
        reads: AtomicU64::new(0),
        stop: AtomicBool::new(false),
    });
    let readers = readers(&shared, 4);
    let (ask, answers, helper) = helper(&shared);
    let mut seen = a_read_past(&shared, 0);
    for job in 0..50 {
        shared.owner.shut();
        until("no lease out", || shared.owner.quiet());
        shared.writing.store(true, Ordering::SeqCst);
        assert_eq!(shared.inside.load(Ordering::SeqCst), 0, "job {job}");
        ask.send(Ask::StaleOpen).unwrap();
        assert!(within(&answers, "the stale open"));
        ask.send(Ask::OwnerTry).unwrap();
        assert!(
            within(&answers, "the lease try of the owner"),
            "job {job}: a lease of the owner granted after the stale open"
        );
        assert!(
            shared.owner.is_shut(),
            "job {job}: the stale open cleared the bit"
        );
        assert_eq!(shared.inside.load(Ordering::SeqCst), 0, "job {job}");
        shared.writing.store(false, Ordering::SeqCst);
        match job % 2 {
            0 => shared.owner.open_after_job(),
            _ => shared.owner.open_unchanged(),
        }
        if stale_try {
            assert!(!shared.owner.is_shut(), "job {job}: the owner did not open");
            ask.send(Ask::StaleTry).unwrap();
            assert!(
                within(&answers, "the lease try of the stale barrier"),
                "job {job}: a lease of the stale barrier granted after the owner opened"
            );
        }
        seen = a_read_past(&shared, seen);
    }
    shared.stop.store(true, Ordering::SeqCst);
    ask.send(Ask::Stop).unwrap();
    helper.join().unwrap();
    for reader in readers {
        reader.join().unwrap();
    }
    assert!(shared.reads.load(Ordering::SeqCst) >= 51);
    assert_eq!(shared.owner.generation(), 25);
}

/// A stale open inside the window of a job leaves the bit set: a lease of the owner there
/// refuses, and no read of the owner is inside its lease. Break: an open does not look at the
/// owner.
#[test]
fn a_stale_open_inside_the_window_of_a_job_leaves_the_bit_set() {
    jobs_with_a_stale_view(false);
}

/// A lease of a stale barrier refuses after the owner opened, with the bit clear. Break: a
/// lease does not look at the owner.
#[test]
fn a_lease_of_a_stale_view_after_the_owner_opened_refuses() {
    jobs_with_a_stale_view(true);
}

/// A step of a run of a seed: a small generator with no crate of its own.
fn next(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *state >> 33
}

/// A soak run, extra coverage alone, with no break of its own: 8 readers on 3 barriers of
/// one root, while jobs of the owner and a thread of stale opens and shuts run at random. No read
/// of the owner is inside its lease while a job writes, and no lease of a stale barrier is granted.
#[test]
fn the_count_holds_under_many_flows() {
    for seed in [1_u64, 7, 42, 1_000_003] {
        let root = Root::new();
        let first = claim(&root);
        first.open_unchanged();
        let second = after(&first, &root);
        second.open_unchanged();
        let owner = after(&second, &root);
        owner.open_unchanged();
        let views = Arc::new([first, second, Arc::clone(&owner)]);
        let writing = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let start = Arc::new(Rendezvous::new(10));
        let mut threads = Vec::new();
        for reader in 0..8_u64 {
            let (views, writing, stop, start) = (
                Arc::clone(&views),
                Arc::clone(&writing),
                Arc::clone(&stop),
                Arc::clone(&start),
            );
            threads.push(std::thread::spawn(move || {
                let mut state = seed ^ reader;
                start.wait();
                while !stop.load(Ordering::SeqCst) {
                    let which = usize::try_from(next(&mut state) % 3).unwrap();
                    if let Some(lease) = views[which].lease() {
                        assert_eq!(which, 2, "a lease of a stale barrier");
                        assert!(!writing.load(Ordering::SeqCst), "a read while a job writes");
                        drop(lease);
                    }
                }
            }));
        }
        {
            let (views, stop, start) = (Arc::clone(&views), Arc::clone(&stop), Arc::clone(&start));
            threads.push(std::thread::spawn(move || {
                let mut state = seed.rotate_left(17);
                start.wait();
                while !stop.load(Ordering::SeqCst) {
                    let which = usize::try_from(next(&mut state) % 2).unwrap();
                    match next(&mut state) % 3 {
                        0 => views[which].open_unchanged(),
                        1 => views[which].open_after_job(),
                        _ => views[which].shut(),
                    }
                }
            }));
        }
        start.wait();
        let mut state = seed;
        for _ in 0..200 {
            owner.shut();
            until("no lease out", || owner.quiet());
            writing.store(true, Ordering::SeqCst);
            for _ in 0..next(&mut state) % 64 {
                std::hint::spin_loop();
            }
            writing.store(false, Ordering::SeqCst);
            owner.open_after_job();
        }
        stop.store(true, Ordering::SeqCst);
        for thread in threads {
            thread.join().unwrap();
        }
    }
}
