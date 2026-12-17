//! The clock of the flow: the wall clock for the times that the frames hold, and a monotonic clock
//! for the timers of the intake and of the writer. A test, or the bench of the crate in a build with
//! debug assertions, steps a manual clock in its place.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The longest that a thread waits for real before it reads a manual clock again, so a step of
/// the test is seen soon.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
const MANUAL_TICK: Duration = Duration::from_millis(2);

/// Where the flow reads the time.
#[derive(Debug, Clone)]
pub(crate) enum Clock {
    /// The clocks of the system. `began` is the zero of the monotonic clock of the flow.
    System { began: Instant },
    /// A clock that only a test or the bench moves: the tests of the crate, of the routes and the
    /// benches.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    Manual(std::sync::Arc<Manual>),
}

impl Clock {
    pub(crate) fn system() -> Self {
        Self::System {
            began: Instant::now(),
        }
    }

    /// The wall clock, in milliseconds since the Unix epoch.
    pub(crate) fn wall_ms(&self) -> i64 {
        match self {
            Self::System { .. } => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| {
                    i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
                }),
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            Self::Manual(manual) => manual.wall_ms(),
        }
    }

    /// The monotonic clock, from the start of the flow.
    pub(crate) fn mono(&self) -> Duration {
        match self {
            Self::System { began } => began.elapsed(),
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            Self::Manual(manual) => manual.mono(),
        }
    }

    /// How long a thread waits for real for the moment `at` of the monotonic clock. A manual
    /// clock moves only by a step of the test, so a thread looks at it again after a short tick.
    pub(crate) fn wait_for(&self, at: Duration) -> Duration {
        let left = at.saturating_sub(self.mono());
        match self {
            Self::System { .. } => left,
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            Self::Manual(_) => left.min(MANUAL_TICK),
        }
    }

    /// The intake published its open rows at its tick at `now` of the monotonic clock. A manual
    /// clock keeps it for its caller.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) fn intake_published(&self, now: Duration) {
        if let Self::Manual(manual) = self {
            let micros = u64::try_from(now.as_micros()).unwrap_or(u64::MAX);
            manual
                .intake_published
                .fetch_max(micros, std::sync::atomic::Ordering::AcqRel);
        }
    }

    /// The writer waits at `now` of the monotonic clock with no turn due: it ended every turn
    /// that the clock up to `now` asked for. A manual clock keeps it for its caller.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) fn writer_waits(&self, now: Duration) {
        if let Self::Manual(manual) = self {
            let micros = u64::try_from(now.as_micros()).unwrap_or(u64::MAX);
            manual
                .writer_waits
                .fetch_max(micros, std::sync::atomic::Ordering::AcqRel);
        }
    }
}

/// The time of a manual clock, which a test or the bench steps. Both clocks come from one count
/// of the microseconds since the start, so a step moves them at once: a thread that reads the
/// monotonic clock after a step reads the wall clock of that step or of a later one. A step of
/// the wall clock alone moves an offset of its own.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[derive(Debug)]
pub struct Manual {
    /// The wall clock at the start, in milliseconds.
    start: i64,
    /// The steps of the wall clock alone, in milliseconds.
    offset: std::sync::atomic::AtomicI64,
    /// The microseconds since the start.
    elapsed: std::sync::atomic::AtomicU64,
    /// The latest moment of the monotonic clock, in microseconds, at which the writer of a flow
    /// on this clock waited with no turn due.
    writer_waits: std::sync::atomic::AtomicU64,
    /// The latest moment of the monotonic clock, in microseconds, at which the intake of a flow
    /// on this clock published its open rows at its tick.
    intake_published: std::sync::atomic::AtomicU64,
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
impl Manual {
    /// A clock whose wall reads `wall_ms`, and whose monotonic clock reads zero.
    #[must_use]
    pub fn at(wall_ms: i64) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            start: wall_ms,
            offset: std::sync::atomic::AtomicI64::new(0),
            elapsed: std::sync::atomic::AtomicU64::new(0),
            writer_waits: std::sync::atomic::AtomicU64::new(0),
            intake_published: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Move both clocks by `by`, in one store.
    pub fn step(&self, by: Duration) {
        let micros = u64::try_from(by.as_micros()).unwrap_or(u64::MAX);
        self.elapsed
            .fetch_add(micros, std::sync::atomic::Ordering::AcqRel);
    }

    /// Move the wall clock alone by `by_ms`, forward or back, as a step of the clock of the system.
    pub fn step_wall(&self, by_ms: i64) {
        self.offset
            .fetch_add(by_ms, std::sync::atomic::Ordering::AcqRel);
    }

    /// The monotonic clock.
    #[must_use]
    pub fn mono(&self) -> Duration {
        Duration::from_micros(self.elapsed.load(std::sync::atomic::Ordering::Acquire))
    }

    /// The wall clock, in milliseconds since the Unix epoch.
    #[must_use]
    pub fn wall_ms(&self) -> i64 {
        let elapsed = self.elapsed.load(std::sync::atomic::Ordering::Acquire) / 1_000;
        let offset = self.offset.load(std::sync::atomic::Ordering::Acquire);
        self.start
            .saturating_add(i64::try_from(elapsed).unwrap_or(i64::MAX))
            .saturating_add(offset)
    }

    /// The latest moment of the monotonic clock at which the writer of a flow on this clock waited
    /// with no turn due: past each step to that moment, the writer ended its whole turn, the
    /// close of the hours, the bound roll and the prune too.
    #[must_use]
    pub fn writer_waits(&self) -> Duration {
        Duration::from_micros(self.writer_waits.load(std::sync::atomic::Ordering::Acquire))
    }

    /// The latest moment of the monotonic clock at which the intake of a flow on this clock
    /// published its open rows at its tick: each row that the intake took before the clock read
    /// that moment is in the snapshot of the flow.
    #[must_use]
    pub fn intake_published(&self) -> Duration {
        Duration::from_micros(
            self.intake_published
                .load(std::sync::atomic::Ordering::Acquire),
        )
    }
}

/// A build without debug assertions holds no manual clock. A twin of its name makes such a build fail
/// to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
pub struct Manual;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::Manual;
    use crate::Privacy;
    use crate::flow::FLUSH_EVERY;
    use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, send, shown, taken};

    #[test]
    fn both_clocks_move_by_one_count_so_a_reader_never_sees_a_step_of_one_alone() {
        let clock = Manual::at(NOW);
        // A thread steps while another reads the monotonic clock and then the wall clock: each
        // read of the wall comes from the same step or a later one, at every place a step can be
        // when the reader looks, the place between the two clocks of a step of the old form too.
        // The stepper does half of its steps, then waits for the first look of the reader before
        // the rest, so on any schedule the reader looks at least once before the stepper ends.
        let (done, looked) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let stepper = {
            let (clock, done, looked) =
                (Arc::clone(&clock), Arc::clone(&done), Arc::clone(&looked));
            std::thread::spawn(move || {
                for step in 0..200_000 {
                    if step == 100_000 {
                        let began = std::time::Instant::now();
                        while !looked.load(Ordering::Acquire) {
                            assert!(began.elapsed() < PATIENCE, "no look within {PATIENCE:?}");
                            std::thread::yield_now();
                        }
                    }
                    clock.step(Duration::from_millis(1));
                }
                done.store(true, Ordering::Release);
            })
        };
        while !done.load(Ordering::Acquire) {
            let mono = clock.mono();
            let wall = clock.wall_ms();
            let from_mono = i64::try_from(mono.as_millis()).unwrap();
            assert!(
                wall >= NOW + from_mono,
                "the wall {wall} is behind the step {mono:?}"
            );
            looked.store(true, Ordering::Release);
        }
        stepper.join().unwrap();
        assert!(looked.load(Ordering::Acquire));
        assert_eq!(clock.wall_ms(), NOW + 200_000);
        // Steps of less than a millisecond add up on the wall clock as on the monotonic one.
        clock.step(Duration::from_micros(1_500));
        clock.step(Duration::from_micros(1_500));
        assert_eq!(clock.wall_ms(), NOW + 200_003);
        clock.step_wall(-10);
        assert_eq!(clock.wall_ms(), NOW + 199_993);
    }

    #[test]
    fn the_writer_waits_at_a_moment_only_once_its_whole_turn_there_ended() {
        let run = Run::started();
        // An empty minute: the flush of no input is a turn too.
        run.step(FLUSH_EVERY);
        let empty = run.clock.mono();
        crate::flow::testing::until("the writer waits after an empty flush", || {
            run.clock.writer_waits() >= empty
        });
        send(&run, 0, 10, NOW + 61_000);
        taken(&run);
        shown(&run, 10);
        let last = run
            .flow()
            .snapshot()
            .waiting()
            .last()
            .unwrap()
            .view(Privacy::STORE_ALL)
            .id;
        // The disk holds still from the first op after the publish of the sync: the close of the
        // hour, the bound roll and the prune of the turn wait.
        let shared = Arc::clone(run.flow().shared());
        let still = Arc::new(Mutex::new(None));
        {
            let (recorder, still) = (Arc::clone(&run.recorder), Arc::clone(&still));
            run.recorder.after_each(Some(Arc::new(move || {
                if shared.snapshot().synced() == Some(last) {
                    let mut still = still.lock().unwrap();
                    if still.is_none() {
                        *still = Some(recorder.hold());
                    }
                }
            })));
        }
        // One step to the end of the hour: its flush syncs the rows and closes the hour.
        run.clock
            .step(Duration::from_millis(u64::try_from(HOUR).unwrap()) - FLUSH_EVERY);
        let hour = run.clock.mono();
        assert!(
            run.recorder.until_waiting(1, PATIENCE),
            "the turn holds at the disk"
        );
        assert_eq!(
            run.flow().snapshot().synced(),
            Some(last),
            "the sync is published"
        );
        assert!(
            run.clock.writer_waits() < hour,
            "the writer waits at {:?} while its turn of {hour:?} holds",
            run.clock.writer_waits()
        );
        run.recorder.after_each(None);
        drop(still.lock().unwrap().take());
        crate::flow::testing::until("the writer waits after the close", || {
            run.clock.writer_waits() >= hour
        });
    }
}
