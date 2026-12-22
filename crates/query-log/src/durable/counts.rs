//! The counts of the ops of the layer, for the bench of the crate: each op by its step, the bytes of
//! each write, and the time that each op took, in buckets of powers of two of microseconds.
//!
//! Only a test, or a build with debug assertions and the feature `test-support`, counts. Every other
//! build has a guard that does nothing and holds nothing, so the path of each op is the same as with
//! no count. A test, or a build of the door of the bench, can also hold back each sync of the files
//! under one folder for a set time, while a guard lives, so the bench can check that a slow writer
//! leaves the same frames.

#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
use super::Op;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub(super) use counting::Counted;
// The benches read the counts through their door. The tests of the crate read the module itself.
#[cfg(all(
    feature = "bench-internals",
    any(test, all(debug_assertions, feature = "test-support"))
))]
pub use counting::{AtMost, BUCKETS, Counts, Of, SyncDelay, counts, delay_syncs_for_tests};
// The tests of other crates hold the syncs of a folder through the crate root.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use counting::{SyncHold, hold_syncs_for_tests};

/// The guard of an op in a build that does not count: it holds nothing and does nothing.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
pub(super) struct Counted;

#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
impl Counted {
    pub(super) const fn of(_: &Op<'_>) -> Self {
        Self
    }
}

/// A build without debug assertions counts no op and holds no sync back. A twin of each name makes
/// such a build fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn counts() {}

#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn delay_syncs_for_tests() {}

#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn hold_syncs_for_tests() {}

// A build of `test-support` without the door counts each op, and only the benches read the counts.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod counting {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex, PoisonError};
    use std::time::{Duration, Instant};

    use crate::durable::Op;
    use crate::durable::Step;

    /// The buckets of the time of an op: bucket `k` holds the ops of less than `2^k` microseconds,
    /// and the last one every op past that.
    pub const BUCKETS: usize = 24;

    /// The steps, in the order of their counts.
    #[cfg(test)]
    const STEPS: [Step; 14] = [
        Step::MakeFolder,
        Step::Create,
        Step::Open,
        Step::Stat,
        Step::Write,
        Step::SyncData,
        Step::Sync,
        Step::SyncAll,
        Step::Cut,
        Step::Allocate,
        Step::Rename,
        Step::Link,
        Step::Unlink,
        Step::RemoveFolder,
    ];

    const fn index(step: Step) -> usize {
        match step {
            Step::MakeFolder => 0,
            Step::Create => 1,
            Step::Open => 2,
            Step::Stat => 3,
            Step::Write => 4,
            Step::SyncData => 5,
            Step::Sync => 6,
            Step::SyncAll => 7,
            Step::Cut => 8,
            Step::Allocate => 9,
            Step::Rename => 10,
            Step::Link => 11,
            Step::Unlink => 12,
            Step::RemoveFolder => 13,
        }
    }

    /// The ops of one step.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct Of {
        pub count: u64,
        /// The time that the ops took, in nanoseconds.
        pub nanos: u64,
        pub buckets: [u64; BUCKETS],
    }

    /// The bound of the bucket of an op: below a number of microseconds, or in the last bucket,
    /// which has no bound, at that number or past it.
    #[cfg(any(test, feature = "bench-internals"))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AtMost {
        Below(u64),
        From(u64),
    }

    #[cfg(any(test, feature = "bench-internals"))]
    impl std::fmt::Display for AtMost {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Below(micros) => write!(f, "below {micros} us"),
                Self::From(micros) => write!(f, "{micros} us or more"),
            }
        }
    }

    impl Of {
        /// The bound of the bucket that holds the op at `share` of the ops, from 0 to 1: the p50
        /// at 0.5. None where no op ran.
        #[cfg(any(test, feature = "bench-internals"))]
        #[must_use]
        pub fn at_most(&self, share: f64) -> Option<AtMost> {
            if self.count == 0 {
                return None;
            }
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                clippy::cast_precision_loss,
                reason = "a rank of a count of ops"
            )]
            let rank = ((self.count as f64) * share.clamp(0.0, 1.0))
                .ceil()
                .max(1.0) as u64;
            let bucket = self
                .buckets
                .iter()
                .scan(0, |seen, count| {
                    *seen += count;
                    Some(*seen)
                })
                .position(|seen| seen >= rank)
                .unwrap_or(BUCKETS - 1);
            Some(match bucket {
                last if last == BUCKETS - 1 => AtMost::From(1 << (BUCKETS - 2)),
                bucket => AtMost::Below(1 << bucket),
            })
        }
    }

    /// The ops of the layer, by step, and the bytes that its writes wrote.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct Counts {
        steps: [Of; 14],
        pub written: u64,
    }

    impl Counts {
        /// The ops of `step`.
        #[cfg(any(test, feature = "bench-internals"))]
        #[must_use]
        pub const fn of(&self, step: Step) -> &Of {
            &self.steps[index(step)]
        }

        /// What ran after `before`, a copy taken earlier.
        #[cfg(any(test, feature = "bench-internals"))]
        #[must_use]
        pub fn since(&self, before: &Self) -> Self {
            let mut since = *self;
            for (now, then) in since.steps.iter_mut().zip(&before.steps) {
                now.count -= then.count;
                now.nanos -= then.nanos;
                for (bucket, earlier) in now.buckets.iter_mut().zip(&then.buckets) {
                    *bucket -= earlier;
                }
            }
            since.written -= before.written;
            since
        }

        fn add(&mut self, step: usize, bytes: u64, nanos: u64, bucket: usize) {
            let of = &mut self.steps[step];
            of.count += 1;
            of.nanos += nanos;
            of.buckets[bucket] += 1;
            self.written += bytes;
        }
    }

    #[allow(
        clippy::declare_interior_mutable_const,
        reason = "the seed of each static"
    )]
    const ZERO: AtomicU64 = AtomicU64::new(0);
    #[allow(
        clippy::declare_interior_mutable_const,
        reason = "the seed of each static"
    )]
    const NO_BUCKETS: [AtomicU64; BUCKETS] = [ZERO; BUCKETS];
    static COUNT: [AtomicU64; 14] = [ZERO; 14];
    static NANOS: [AtomicU64; 14] = [ZERO; 14];
    static BUCKET: [[AtomicU64; BUCKETS]; 14] = [NO_BUCKETS; 14];
    static WRITTEN: AtomicU64 = ZERO;
    /// The folders whose syncs are held back, and their count, which the path of an op reads
    /// first so that it takes no lock while none is held back.
    #[cfg(any(test, feature = "bench-internals"))]
    static DELAYS: Mutex<Vec<Delay>> = Mutex::new(Vec::new());
    #[cfg(any(test, feature = "bench-internals"))]
    static DELAYED: AtomicUsize = AtomicUsize::new(0);
    static NEXT_DELAY: AtomicU64 = ZERO;
    /// The folders whose syncs wait until their hold drops, and their count, read first as the
    /// count of the delays is.
    static HOLDS: Mutex<Vec<Held>> = Mutex::new(Vec::new());
    static HOLDING: AtomicUsize = AtomicUsize::new(0);

    /// The longest that a sync waits at a hold, so a test that forgets its hold cannot hang.
    const HOLD_LIMIT: Duration = Duration::from_secs(60);

    thread_local! {
        /// The ops of this thread alone, so a test can count its own ops exactly.
        static THREAD: RefCell<Counts> = RefCell::new(Counts::default());
    }

    /// The ops of every thread of the process since its start.
    #[cfg_attr(
        not(feature = "bench-internals"),
        allow(dead_code, reason = "the benches read it")
    )]
    #[must_use]
    pub fn counts() -> Counts {
        let mut counts = Counts::default();
        for (step, of) in counts.steps.iter_mut().enumerate() {
            of.count = COUNT[step].load(Ordering::Relaxed);
            of.nanos = NANOS[step].load(Ordering::Relaxed);
            for (bucket, count) in of.buckets.iter_mut().enumerate() {
                *count = BUCKET[step][bucket].load(Ordering::Relaxed);
            }
        }
        counts.written = WRITTEN.load(Ordering::Relaxed);
        counts
    }

    /// The syncs of the files under one folder that are held back.
    #[cfg(any(test, feature = "bench-internals"))]
    struct Delay {
        id: u64,
        folder: PathBuf,
        by: Duration,
        held: Arc<AtomicU64>,
    }

    /// While it lives, each sync of a file or a folder under its folder is held back. It ends
    /// the delay as it drops.
    #[derive(Debug)]
    #[cfg(any(test, feature = "bench-internals"))]
    pub struct SyncDelay {
        id: u64,
        held: Arc<AtomicU64>,
    }

    #[cfg(any(test, feature = "bench-internals"))]
    impl SyncDelay {
        /// The syncs that the delay held back.
        #[must_use]
        pub fn held(&self) -> u64 {
            self.held.load(Ordering::Acquire)
        }
    }

    #[cfg(any(test, feature = "bench-internals"))]
    impl Drop for SyncDelay {
        fn drop(&mut self) {
            let mut delays = DELAYS.lock().unwrap_or_else(PoisonError::into_inner);
            delays.retain(|delay| delay.id != self.id);
            DELAYED.store(delays.len(), Ordering::Release);
        }
    }

    /// Hold each sync of a file or a folder under `folder` back by `by` before it runs, with the
    /// thread busy and not asleep, as a slow disk holds the writer, until the guard drops. The
    /// syncs of every other folder run as before. Only Linux names the file of a descriptor, so
    /// elsewhere no sync is held back.
    ///
    /// # Errors
    ///
    /// The folder does not resolve to a path.
    #[cfg(any(test, feature = "bench-internals"))]
    pub fn delay_syncs_for_tests(folder: &Path, by: Duration) -> std::io::Result<SyncDelay> {
        let folder = folder.canonicalize()?;
        let id = NEXT_DELAY.fetch_add(1, Ordering::AcqRel);
        let held = Arc::new(AtomicU64::new(0));
        let mut delays = DELAYS.lock().unwrap_or_else(PoisonError::into_inner);
        delays.push(Delay {
            id,
            folder,
            by,
            held: Arc::clone(&held),
        });
        DELAYED.store(delays.len(), Ordering::Release);
        Ok(SyncDelay { id, held })
    }

    /// The syncs of the files under one folder that wait at a hold.
    struct Held {
        id: u64,
        folder: PathBuf,
        gate: Arc<Gate>,
    }

    /// The gate of a hold: the syncs that wait at it, whether it opened, and its wake.
    #[derive(Debug, Default)]
    struct Gate {
        state: Mutex<(usize, bool)>,
        moved: Condvar,
    }

    impl Gate {
        /// Wait until the gate opens, for [`HOLD_LIMIT`] at most.
        fn pass(&self) {
            let deadline = Instant::now() + HOLD_LIMIT;
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.0 += 1;
            self.moved.notify_all();
            while !state.1 {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                state = self
                    .moved
                    .wait_timeout(state, left)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            state.0 -= 1;
            self.moved.notify_all();
        }
    }

    /// While it lives, each sync of a file or a folder under its folder waits before it runs,
    /// for a minute at most. Its drop lets each sync go.
    #[derive(Debug)]
    pub struct SyncHold {
        id: u64,
        gate: Arc<Gate>,
    }

    impl SyncHold {
        /// Wait up to `within` until `syncs` syncs wait at the hold. Whether they do.
        #[must_use]
        pub fn until_waiting(&self, syncs: usize, within: Duration) -> bool {
            let deadline = Instant::now() + within;
            let mut state = self
                .gate
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            while state.0 < syncs {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return false;
                }
                state = self
                    .gate
                    .moved
                    .wait_timeout(state, left)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            true
        }
    }

    impl Drop for SyncHold {
        fn drop(&mut self) {
            {
                let mut holds = HOLDS.lock().unwrap_or_else(PoisonError::into_inner);
                holds.retain(|held| held.id != self.id);
                HOLDING.store(holds.len(), Ordering::Release);
            }
            self.gate
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .1 = true;
            self.gate.moved.notify_all();
        }
    }

    /// Make each sync of a file or a folder under `folder` wait before it runs, as a disk that
    /// stalls holds the writer inside its sync, until the guard drops or a minute passed. The
    /// syncs of every other folder run as before. Only Linux names the file of a descriptor, so
    /// elsewhere no sync waits.
    ///
    /// # Errors
    ///
    /// The folder does not resolve to a path.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn hold_syncs_for_tests(folder: &Path) -> std::io::Result<SyncHold> {
        let folder = folder.canonicalize()?;
        let id = NEXT_DELAY.fetch_add(1, Ordering::AcqRel);
        let gate = Arc::new(Gate::default());
        let mut holds = HOLDS.lock().unwrap_or_else(PoisonError::into_inner);
        holds.push(Held {
            id,
            folder,
            gate: Arc::clone(&gate),
        });
        HOLDING.store(holds.len(), Ordering::Release);
        Ok(SyncHold { id, gate })
    }

    /// The gate of a sync of `file`, where a hold holds its folder.
    fn hold_of(file: std::os::fd::BorrowedFd<'_>) -> Option<Arc<Gate>> {
        use std::os::fd::AsRawFd;
        if HOLDING.load(Ordering::Acquire) == 0 {
            return None;
        }
        let path = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()?;
        let holds = HOLDS.lock().unwrap_or_else(PoisonError::into_inner);
        holds
            .iter()
            .find(|held| path.starts_with(&held.folder))
            .map(|held| Arc::clone(&held.gate))
    }

    /// The delay of a sync of `file`, where a delay holds its folder.
    #[cfg(any(test, feature = "bench-internals"))]
    fn delay_of(file: std::os::fd::BorrowedFd<'_>) -> Option<Duration> {
        use std::os::fd::AsRawFd;
        if DELAYED.load(Ordering::Acquire) == 0 {
            return None;
        }
        let path = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()?;
        let delays = DELAYS.lock().unwrap_or_else(PoisonError::into_inner);
        let delay = delays
            .iter()
            .find(|delay| path.starts_with(&delay.folder))?;
        delay.held.fetch_add(1, Ordering::AcqRel);
        Some(delay.by)
    }

    /// Only the tests and the benches hold a sync back by a delay.
    #[cfg(not(any(test, feature = "bench-internals")))]
    const fn delay_of(_: std::os::fd::BorrowedFd<'_>) -> Option<Duration> {
        None
    }

    /// The delays that live now.
    #[cfg(test)]
    fn delays() -> usize {
        DELAYED.load(Ordering::Acquire)
    }

    /// The ops of this thread since its start.
    #[cfg(test)]
    pub(in crate::durable) fn thread_counts() -> Counts {
        THREAD.with(|counts| *counts.borrow())
    }

    /// The guard of one op: it counts the op as it drops, with the time since it was made.
    pub(in crate::durable) struct Counted {
        step: usize,
        bytes: u64,
        began: Instant,
    }

    impl Counted {
        pub(in crate::durable) fn of(op: &Op<'_>) -> Self {
            let bytes = match op {
                Op::Write(_, _, bytes) => bytes.len() as u64,
                _ => 0,
            };
            let step = op.step();
            if let Op::SyncData(file) | Op::Sync(file) | Op::SyncAll(file) = op {
                if let Some(gate) = hold_of(*file) {
                    gate.pass();
                }
                if let Some(delay) = delay_of(*file) {
                    let held = Instant::now();
                    while held.elapsed() < delay {
                        std::hint::spin_loop();
                    }
                }
            }
            Self {
                step: index(step),
                bytes,
                began: Instant::now(),
            }
        }
    }

    impl Drop for Counted {
        fn drop(&mut self) {
            let nanos = u64::try_from(self.began.elapsed().as_nanos()).unwrap_or(u64::MAX);
            let micros = nanos / 1_000;
            let bucket = usize::try_from(u64::BITS - micros.leading_zeros())
                .unwrap_or(BUCKETS)
                .min(BUCKETS - 1);
            COUNT[self.step].fetch_add(1, Ordering::Relaxed);
            NANOS[self.step].fetch_add(nanos, Ordering::Relaxed);
            BUCKET[self.step][bucket].fetch_add(1, Ordering::Relaxed);
            WRITTEN.fetch_add(self.bytes, Ordering::Relaxed);
            THREAD.with(|counts| {
                counts
                    .borrow_mut()
                    .add(self.step, self.bytes, nanos, bucket);
            });
        }
    }

    #[cfg(test)]
    mod tests {
        #![allow(clippy::unwrap_used)]

        use std::sync::Arc;
        use std::time::Duration;

        use super::{
            AtMost, BUCKETS, Counts, Of, STEPS, delay_syncs_for_tests, index, thread_counts,
        };
        use crate::durable::{Step, Tree};
        use crate::keep_out::{Hold, KeepBackupsOut};

        fn free() -> Arc<dyn KeepBackupsOut> {
            Arc::new(|| Ok(Some(Box::new(()) as Hold)))
        }

        #[test]
        fn each_step_has_its_own_count() {
            for (at, step) in STEPS.iter().enumerate() {
                assert_eq!(index(*step), at, "{step}");
            }
        }

        /// A hold of the syncs of a folder keeps a sync of a file under it waiting, and lets it go
        /// as it drops, while a sync of another folder runs. The test ends far within the limit
        /// of a hold, so no sync passes by the limit alone. Breaks: find no hold for a sync; make
        /// the file under the hold, whose create syncs its folder and waits for the limit.
        #[test]
        fn a_hold_keeps_the_syncs_of_its_folder_until_it_drops() {
            let began = std::time::Instant::now();
            let (held, free_root) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let tree = Tree::make(held.path(), "telemetry", free()).unwrap();
            let other = Tree::make(free_root.path(), "telemetry", free()).unwrap();
            // The create syncs the folder of the file, so it comes before the hold.
            let file = tree.create("one").unwrap();
            let hold: crate::durable::counts::SyncHold =
                super::hold_syncs_for_tests(held.path()).unwrap();
            other.create("free").unwrap().sync_data().unwrap();
            let (done, synced) = std::sync::mpsc::channel();
            let thread = std::thread::spawn(move || {
                file.sync_data().unwrap();
                done.send(()).unwrap();
            });
            assert!(hold.until_waiting(1, Duration::from_secs(10)));
            assert!(synced.recv_timeout(Duration::from_millis(200)).is_err());
            drop(hold);
            synced.recv_timeout(Duration::from_secs(10)).unwrap();
            thread.join().unwrap();
            assert!(
                began.elapsed() < Duration::from_secs(10),
                "the test took {:?}: a sync passed by the limit of the hold",
                began.elapsed()
            );
        }

        #[test]
        fn a_create_a_write_and_a_sync_count_once_each_with_their_bytes() {
            let root = tempfile::tempdir().unwrap();
            let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
            let before = thread_counts();
            let file = tree.create("one").unwrap();
            file.write_at(0, b"twelve bytes").unwrap();
            file.sync_data().unwrap();
            let ran = thread_counts().since(&before);
            assert_eq!(ran.of(Step::Create).count, 1);
            assert_eq!(ran.of(Step::Write).count, 1);
            assert_eq!(ran.of(Step::SyncData).count, 1);
            assert_eq!(ran.written, 12);
            let sync = ran.of(Step::SyncData);
            assert_eq!(sync.buckets.iter().sum::<u64>(), 1);
            assert!(matches!(sync.at_most(0.5), Some(AtMost::Below(_))));
            assert_eq!(Counts::default().of(Step::Write).at_most(0.5), None);
        }

        #[test]
        fn an_op_past_the_last_bound_has_no_upper_bound() {
            let mut of = Of {
                count: 2,
                ..Of::default()
            };
            of.buckets[3] = 1;
            of.buckets[BUCKETS - 1] = 1;
            assert_eq!(of.at_most(0.5), Some(AtMost::Below(8)));
            // An op of 10 s is in the last bucket, from 2^22 microseconds on, with no upper bound.
            assert_eq!(of.at_most(1.0), Some(AtMost::From(1 << (BUCKETS - 2))));
            assert_eq!(of.at_most(1.0).unwrap().to_string(), "4194304 us or more");
        }

        #[test]
        fn a_delay_holds_back_the_syncs_of_its_folder_alone_and_ends_as_it_drops() {
            let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let slow = Tree::make(one.path(), "telemetry", free()).unwrap();
            let other = Tree::make(two.path(), "telemetry", free()).unwrap();
            let (file, other_file) = (slow.create("one").unwrap(), other.create("one").unwrap());
            file.write_at(0, b"bytes").unwrap();
            other_file.write_at(0, b"bytes").unwrap();
            let by = Duration::from_millis(20);
            let delay = delay_syncs_for_tests(one.path(), by).unwrap();
            other_file.sync_data().unwrap();
            assert_eq!(delay.held(), 0, "a sync of another folder was held back");
            let began = std::time::Instant::now();
            let before = thread_counts();
            file.sync_data().unwrap();
            let ran = thread_counts().since(&before);
            let took = began.elapsed();
            assert_eq!(delay.held(), 1);
            assert!(took >= by);
            // The time of the op is the time of the sync alone, without the delay.
            assert_eq!(ran.of(Step::SyncData).count, 1);
            assert!(u128::from(ran.of(Step::SyncData).nanos) <= (took - by).as_nanos());
            // Only this test makes a delay, so none lives once it drops.
            drop(delay);
            assert_eq!(super::delays(), 0);
        }
    }
}
