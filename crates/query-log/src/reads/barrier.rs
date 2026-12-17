//! The barrier of the reads and of a redaction: one word that holds a bit for the job and the
//! count of the leases of the reads.
//!
//! A read takes a lease for all that it reads: it adds 1 to the count, and then looks at the bit
//! in the value that its add gave. Where the bit is set, the read takes its 1 back and refuses. A
//! job sets the bit, and writes no file while the count holds a lease. A lease whose add came
//! before the bit is granted, and the job waits for its drop: the count holds it. Each change of
//! the word is one operation on the one word, with `SeqCst`, so an add and the set of the bit
//! always come in one order.
//!
//! The word is of the root of a tree, not of one flow: each flow of the tree in the process holds a
//! barrier of its own on one core of the root, which holds the word. So a job of a later flow
//! waits for each lease of an earlier one, with no time bound, as it waits for its own. The flow
//! that claimed the core last owns its bit: an open of another flow does nothing, and a lease of
//! another flow refuses. A shut of any flow sets the bit, as a shut fails safe. A flow that stops
//! releases the core once its threads ended. A claim refuses while the owner before it is not
//! released, so two writers never run on one root. After a stop that did not end, or a flow that
//! dropped with no stop, the refusal lasts until every thread, feed, lease and body of that flow is
//! gone, as each of them holds the core. For a flow dropped with no stop, that is a new process.
//!
//! The generation counts the jobs that ended. It moves only at the open after a job, once no lease
//! is out, so a cache of the reads that holds indexes of an older generation goes before its next
//! read.
//!
//! The stop of a flow drains its barrier: it waits, within a bound, until no lease is out. Each
//! take back of a lease that leaves the count at zero wakes that wait.

use std::os::fd::OwnedFd;
#[cfg(any(test, feature = "bench-internals"))]
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use crate::durable::Tree;

#[cfg(test)]
mod tree_tests;

/// The bit of the job in the word.
const SHUT: u64 = 1 << 63;

/// The bits of the count of the leases in the word.
const COUNT: u64 = SHUT - 1;

/// The next epoch: each barrier takes one, so no two barriers of the process have the same.
static EPOCHS: AtomicU64 = AtomicU64::new(1);

/// The cores of the roots of the process, by the device and the inode of each root. An entry
/// holds no core: a core lives while a barrier or a lease of it lives, and a claim drops the
/// entries whose core went.
static TREES: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

/// An entry of the registry: the device and the inode of a root, and its core.
type Entry = ((u64, u64), Weak<Core>);

/// The word of the barriers of one root: the bit, the count, the generation and the owner.
struct Core {
    word: AtomicU64,
    generation: AtomicU64,
    /// The epoch of the barrier that owns the bit: the last that claimed the core.
    owner: AtomicU64,
    /// Whether the owner ended, or no barrier claimed the core yet: a claim needs it. Its lock
    /// also holds each claim and each open in one order.
    released: Mutex<bool>,
    /// The lock of the wait of a drain, and its wake when the count comes to zero.
    drain: Mutex<()>,
    quiet: Condvar,
    /// The descriptor of the root, so its inode stays while the core lives, and no new folder
    /// takes its number: one key names one root.
    _root: Option<Arc<OwnedFd>>,
}

impl Core {
    fn new(owner: u64, root: Option<Arc<OwnedFd>>) -> Self {
        Self {
            word: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            owner: AtomicU64::new(owner),
            released: Mutex::new(true),
            drain: Mutex::new(()),
            quiet: Condvar::new(),
            _root: root,
        }
    }

    fn quiet(&self) -> bool {
        self.word.load(Ordering::SeqCst) & COUNT == 0
    }

    /// Take one lease back from the count, and wake a drain where the count comes to zero.
    fn take_back(&self) {
        let before = self.word.fetch_sub(1, Ordering::SeqCst);
        if before & COUNT == 1 {
            let _drain = self.drain.lock().unwrap_or_else(PoisonError::into_inner);
            self.quiet.notify_all();
        }
    }

    fn released(&self) -> std::sync::MutexGuard<'_, bool> {
        self.released.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The barrier of the reads of one flow, on the core of its root.
pub(crate) struct Barrier {
    core: Arc<Core>,
    epoch: u64,
    /// Whether the flow of this barrier stopped: no open clears the bit after it. Set and read
    /// under the lock of `released`, as each open is, so no open comes between the stop and the
    /// bit.
    stopped: std::sync::atomic::AtomicBool,
    /// What a test runs in a lease, at each point of it.
    #[cfg(test)]
    hook: std::sync::Mutex<Option<Hook>>,
}

/// The hook of a test at the points of a lease.
#[cfg(test)]
type Hook = Arc<dyn Fn(Point) + Send + Sync>;

/// A point of a lease where a test runs its hook.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Point {
    /// Before the add of the lease.
    BeforeAdd,
    /// After the add of the lease, before the look at the value that it gave.
    AfterAdd,
    /// A drain found a lease out, before it waits.
    Drains,
}

/// The barrier that no flow holds: the reads made with no flow share it, and no job sets it. Only
/// the tests and the benches make reads with no flow.
#[cfg(any(test, feature = "bench-internals"))]
static UNBOUND: LazyLock<Arc<Barrier>> = LazyLock::new(|| Arc::new(Barrier::new()));

/// The `Debug` of the barrier gives its bit, its count and its generation.
impl std::fmt::Debug for Barrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let word = self.core.word.load(Ordering::SeqCst);
        f.debug_struct("Barrier")
            .field("shut", &(word & SHUT != 0))
            .field("leases", &(word & COUNT))
            .field("generation", &self.core.generation.load(Ordering::SeqCst))
            .field("epoch", &self.epoch)
            .field("owner", &self.core.owner.load(Ordering::SeqCst))
            .field("released", &*self.core.released())
            .finish()
    }
}

impl Barrier {
    /// An open barrier with no lease, on a core of its own that no root names.
    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn new() -> Self {
        let epoch = EPOCHS.fetch_add(1, Ordering::SeqCst);
        Self::on(Arc::new(Core::new(epoch, None)), epoch)
    }

    /// A barrier that is shut for good and owns no root: no epoch owns its core, so no open
    /// clears its bit and no lease is granted. A flow that has not claimed its root yet reads
    /// through it, so it fails closed.
    pub(crate) fn closed() -> Self {
        let core = Core::new(0, None);
        core.word.store(SHUT, Ordering::SeqCst);
        Self::on(Arc::new(core), EPOCHS.fetch_add(1, Ordering::SeqCst))
    }

    fn on(core: Arc<Core>, epoch: u64) -> Self {
        Self {
            core,
            epoch,
            stopped: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            hook: std::sync::Mutex::new(None),
        }
    }

    /// The barrier of a new flow on `tree`, on the one core of its root in the process, with the
    /// bit set. It owns the bit from here.
    ///
    /// # Errors
    ///
    /// [`std::io::ErrorKind::ResourceBusy`] where the owner before it is not released and its core
    /// still lives: an earlier flow on the root did not end its stop, or dropped with no stop.
    pub(crate) fn claim(tree: &Tree) -> std::io::Result<Self> {
        let identity = tree.root_identity();
        let epoch = EPOCHS.fetch_add(1, Ordering::SeqCst);
        let core = {
            let mut trees = TREES.lock().unwrap_or_else(PoisonError::into_inner);
            trees.retain(|(_, core)| core.strong_count() > 0);
            let found = trees
                .iter()
                .filter(|(key, _)| *key == identity)
                .find_map(|(_, core)| core.upgrade());
            found.unwrap_or_else(|| {
                let core = Arc::new(Core::new(0, Some(tree.root_held())));
                trees.push((identity, Arc::downgrade(&core)));
                core
            })
        };
        {
            let mut released = core.released();
            if !*released {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ResourceBusy,
                    "the tree of the query log is still held by an earlier run that did not end its stop: it is free once every thread, feed, lease and body of that run is gone",
                ));
            }
            *released = false;
            core.owner.store(epoch, Ordering::SeqCst);
            core.word.fetch_or(SHUT, Ordering::SeqCst);
        }
        Ok(Self::on(core, epoch))
    }

    /// Say that the flow of this barrier ended, both its threads: a later claim of the root may
    /// go on. Only the owner releases.
    pub(crate) fn release(&self) {
        let mut released = self.core.released();
        if self.owns() {
            *released = true;
        }
    }

    /// Whether this barrier owns the bit of its core.
    fn owns(&self) -> bool {
        self.core.owner.load(Ordering::SeqCst) == self.epoch
    }

    /// The barrier of the reads that no flow holds. No job sets it.
    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn unbound() -> Arc<Self> {
        Arc::clone(&UNBOUND)
    }

    /// A lease of the reads, or none where a job set the bit.
    pub(crate) fn lease(self: &Arc<Self>) -> Option<Lease> {
        #[cfg(test)]
        self.run_hook(Point::BeforeAdd);
        let before = self.core.word.fetch_add(1, Ordering::SeqCst);
        #[cfg(test)]
        self.run_hook(Point::AfterAdd);
        // A barrier that no longer owns the bit refuses: a later flow claimed the root.
        if before & SHUT != 0 || !self.owns() {
            self.core.take_back();
            return None;
        }
        Some(Lease(Arc::clone(self)))
    }

    /// Set the bit: from here no lease is granted. The leases that are out stay out until they
    /// drop. Any barrier of the core sets it, the owner or not, as a shut fails safe.
    pub(crate) fn shut(&self) {
        #[cfg(any(test, feature = "bench-internals"))]
        debug_assert!(
            !std::ptr::eq(self, Arc::as_ptr(&UNBOUND)),
            "no job sets the barrier that no flow holds"
        );
        self.core.word.fetch_or(SHUT, Ordering::SeqCst);
    }

    /// Set the bit for good: the flow of this barrier stops, and no open of it clears the bit
    /// again, also one of a writer that goes on after the stop. The leases that are out stay out
    /// until they drop.
    pub(crate) fn stop_reads(&self) {
        let _released = self.core.released();
        self.stopped.store(true, Ordering::SeqCst);
        self.core.word.fetch_or(SHUT, Ordering::SeqCst);
    }

    /// Whether this barrier may clear the bit: it owns it, and its flow did not stop. Under the
    /// lock of `released`.
    fn may_open(&self) -> bool {
        self.owns() && !self.stopped.load(Ordering::SeqCst)
    }

    /// Clear the bit after a job that may have changed files: the generation moves first, so the
    /// next read drops the indexes of before. The job saw no lease out, and none was granted
    /// since. A barrier that does not own the bit, or whose flow stopped, does nothing.
    pub(crate) fn open_after_job(&self) {
        let _released = self.core.released();
        if self.may_open() {
            self.core.generation.fetch_add(1, Ordering::SeqCst);
            self.core.word.fetch_and(!SHUT, Ordering::SeqCst);
        }
    }

    /// Clear the bit where no job changed a file: the generation stays. A barrier that does not
    /// own the bit, or whose flow stopped, does nothing.
    pub(crate) fn open_unchanged(&self) {
        let _released = self.core.released();
        if self.may_open() {
            self.core.word.fetch_and(!SHUT, Ordering::SeqCst);
        }
    }

    /// Whether no lease of the root is out, of any flow.
    pub(crate) fn quiet(&self) -> bool {
        self.core.quiet()
    }

    /// Wait until no lease is out, for `limit` at most. Whether no lease was out at the end. The
    /// wait looks at the count under the lock of the drain, and a take back that leaves the count
    /// at zero wakes it under that lock, so no wake is lost.
    pub(crate) fn drain(&self, limit: Duration) -> bool {
        if self.quiet() {
            return true;
        }
        #[cfg(test)]
        self.run_hook(Point::Drains);
        let deadline = Instant::now() + limit;
        let core = &self.core;
        let mut drain = core.drain.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if core.quiet() {
                return true;
            }
            let Some(left) = deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
            else {
                return false;
            };
            drain = core
                .quiet
                .wait_timeout(drain, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Whether the bit is set.
    #[cfg(test)]
    pub(crate) fn is_shut(&self) -> bool {
        self.core.word.load(Ordering::SeqCst) & SHUT != 0
    }

    /// The count of the leases, with those that a refused lease holds between its add and its
    /// sub.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) fn leases(&self) -> u64 {
        self.core.word.load(Ordering::SeqCst) & COUNT
    }

    /// The count of the jobs that ended.
    pub(crate) fn generation(&self) -> u64 {
        self.core.generation.load(Ordering::SeqCst)
    }

    /// A look at the core of this barrier that does not keep it, for a test that waits until the
    /// core went.
    #[cfg(test)]
    pub(crate) fn core_watch(&self) -> CoreWatch {
        CoreWatch(Arc::downgrade(&self.core))
    }

    /// Run `hook` at each point of each lease, until [`Self::clear_hook`].
    #[cfg(test)]
    pub(crate) fn set_hook(&self, hook: impl Fn(Point) + Send + Sync + 'static) {
        *self
            .hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(hook));
    }

    /// Take the hook of a test away.
    #[cfg(test)]
    pub(crate) fn clear_hook(&self) {
        *self
            .hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    #[cfg(test)]
    fn run_hook(&self, point: Point) {
        let hook = self
            .hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook(point);
        }
    }
}

/// A lease of the reads: a job writes nothing while one is out.
pub(crate) struct Lease(Arc<Barrier>);

impl Lease {
    /// Whether the lease is of `barrier`.
    pub(crate) fn of(&self, barrier: &Arc<Barrier>) -> bool {
        Arc::ptr_eq(&self.0, barrier)
    }

    /// A second lease of the same barrier, for the answer of a read that outlives the job of its
    /// thread. It adds 1 with no look at the bit: this lease is out, so the count is not 0 from
    /// before the add to after it, and no step of a job runs meanwhile.
    pub(crate) fn share(&self) -> Self {
        self.0.core.word.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(&self.0))
    }
}

/// The `Debug` of a lease gives its kind alone.
impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Lease")
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.core.take_back();
    }
}

/// A look at a core that does not keep it.
#[cfg(test)]
pub(crate) struct CoreWatch(Weak<Core>);

#[cfg(test)]
impl CoreWatch {
    /// Whether the core still lives.
    pub(crate) fn lives(&self) -> bool {
        self.0.upgrade().is_some()
    }
}
