//! The clock of the flow: the wall clock for the times that the frames hold, and a monotonic clock
//! for the timers of the intake and of the writer. A test steps a manual clock in its place.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The longest that a thread waits for real before it reads a manual clock again, so a step of
/// the test is seen soon.
#[cfg(test)]
const MANUAL_TICK: Duration = Duration::from_millis(2);

/// Where the flow reads the time.
#[derive(Debug, Clone)]
pub(crate) enum Clock {
    /// The clocks of the system. `began` is the zero of the monotonic clock of the flow.
    System { began: Instant },
    /// A clock that only a test moves.
    #[cfg(test)]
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
            #[cfg(test)]
            Self::Manual(manual) => manual.wall.load(std::sync::atomic::Ordering::Acquire),
        }
    }

    /// The monotonic clock, from the start of the flow.
    pub(crate) fn mono(&self) -> Duration {
        match self {
            Self::System { began } => began.elapsed(),
            #[cfg(test)]
            Self::Manual(manual) => {
                Duration::from_micros(manual.mono.load(std::sync::atomic::Ordering::Acquire))
            }
        }
    }

    /// How long a thread waits for real for the moment `at` of the monotonic clock. A manual
    /// clock moves only by a step of the test, so a thread looks at it again after a short tick.
    pub(crate) fn wait_for(&self, at: Duration) -> Duration {
        let left = at.saturating_sub(self.mono());
        match self {
            Self::System { .. } => left,
            #[cfg(test)]
            Self::Manual(_) => left.min(MANUAL_TICK),
        }
    }
}

/// The time of a manual clock, which a test steps.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Manual {
    wall: std::sync::atomic::AtomicI64,
    /// In microseconds.
    mono: std::sync::atomic::AtomicU64,
}

#[cfg(test)]
impl Manual {
    /// A clock whose wall reads `wall_ms`, and whose monotonic clock reads zero.
    pub(crate) fn at(wall_ms: i64) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            wall: std::sync::atomic::AtomicI64::new(wall_ms),
            mono: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Move both clocks by `by`.
    pub(crate) fn step(&self, by: Duration) {
        use std::sync::atomic::Ordering;
        let micros = u64::try_from(by.as_micros()).unwrap_or(u64::MAX);
        self.mono.fetch_add(micros, Ordering::AcqRel);
        let millis = i64::try_from(by.as_millis()).unwrap_or(i64::MAX);
        self.wall.fetch_add(millis, Ordering::AcqRel);
    }

    /// Move the wall clock alone by `by_ms`, forward or back, as a step of the clock of the system.
    pub(crate) fn step_wall(&self, by_ms: i64) {
        self.wall
            .fetch_add(by_ms, std::sync::atomic::Ordering::AcqRel);
    }
}
