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
//! The generation counts the jobs that ended. It moves only at the open after a job, once no lease
//! is out, so a cache of the reads that holds indexes of an older generation goes before its next
//! read.
//!
//! The stop of a flow drains its barrier: it waits, within a bound, until no lease is out. Each
//! take back of a lease that leaves the count at zero wakes that wait.

#[cfg(any(test, feature = "bench-internals"))]
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The bit of the job in the word.
const SHUT: u64 = 1 << 63;

/// The bits of the count of the leases in the word.
const COUNT: u64 = SHUT - 1;

/// The barrier of the reads of one flow.
pub(crate) struct Barrier {
    word: AtomicU64,
    generation: AtomicU64,
    /// The lock of the wait of a drain, and its wake when the count comes to zero.
    drain: Mutex<()>,
    quiet: Condvar,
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
        let word = self.word.load(Ordering::SeqCst);
        f.debug_struct("Barrier")
            .field("shut", &(word & SHUT != 0))
            .field("leases", &(word & COUNT))
            .field("generation", &self.generation.load(Ordering::SeqCst))
            .finish()
    }
}

impl Barrier {
    /// An open barrier with no lease.
    pub(crate) fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            drain: Mutex::new(()),
            quiet: Condvar::new(),
            #[cfg(test)]
            hook: std::sync::Mutex::new(None),
        }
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
        let before = self.word.fetch_add(1, Ordering::SeqCst);
        #[cfg(test)]
        self.run_hook(Point::AfterAdd);
        if before & SHUT != 0 {
            self.take_back();
            return None;
        }
        Some(Lease(Arc::clone(self)))
    }

    /// Set the bit: from here no lease is granted. The leases that are out stay out until they
    /// drop.
    pub(crate) fn shut(&self) {
        #[cfg(any(test, feature = "bench-internals"))]
        debug_assert!(
            !std::ptr::eq(self, Arc::as_ptr(&UNBOUND)),
            "no job sets the barrier that no flow holds"
        );
        self.word.fetch_or(SHUT, Ordering::SeqCst);
    }

    /// Clear the bit after a job that may have changed files: the generation moves first, so the
    /// next read drops the indexes of before. The job saw no lease out, and none was granted
    /// since.
    pub(crate) fn open_after_job(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.word.fetch_and(!SHUT, Ordering::SeqCst);
    }

    /// Clear the bit where no job changed a file: the generation stays.
    pub(crate) fn open_unchanged(&self) {
        self.word.fetch_and(!SHUT, Ordering::SeqCst);
    }

    /// Whether no lease is out.
    pub(crate) fn quiet(&self) -> bool {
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
        let mut drain = self.drain.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if self.quiet() {
                return true;
            }
            let Some(left) = deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
            else {
                return false;
            };
            drain = self
                .quiet
                .wait_timeout(drain, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Whether the bit is set.
    #[cfg(test)]
    pub(crate) fn is_shut(&self) -> bool {
        self.word.load(Ordering::SeqCst) & SHUT != 0
    }

    /// The count of the leases, with those that a refused lease holds between its add and its
    /// sub.
    #[cfg(test)]
    pub(crate) fn leases(&self) -> u64 {
        self.word.load(Ordering::SeqCst) & COUNT
    }

    /// The count of the jobs that ended.
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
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
        self.0.word.fetch_add(1, Ordering::SeqCst);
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
        self.0.take_back();
    }
}
