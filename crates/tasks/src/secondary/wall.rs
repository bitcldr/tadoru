//! The wall clock of the task of the secondary zones: the system clock, and in a test a clock that
//! runs with the paused clock of tokio, which a test can move.

use std::time::SystemTime;
#[cfg(test)]
use std::{
    sync::{Mutex, PoisonError},
    time::Duration,
};

/// The wall clock of the task: the system clock, or in a test a clock that runs with the paused
/// clock of tokio from a start.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Wall {
    #[cfg(test)]
    pub(super) paused: Option<(SystemTime, tokio::time::Instant)>,
}

impl Wall {
    pub(super) fn now(self) -> SystemTime {
        #[cfg(test)]
        if let Some((wall, at)) = self.paused {
            return shifted(wall + at.elapsed(), at);
        }
        SystemTime::now()
    }
}

/// The shifts of the paused wall clocks of the tests, each by the start of its clock, in seconds.
#[cfg(test)]
static SHIFTS: Mutex<Vec<(tokio::time::Instant, i64)>> = Mutex::new(Vec::new());

/// `wall` moved by the shift that a test gave the paused wall clock that started at `at`.
#[cfg(test)]
fn shifted(wall: SystemTime, at: tokio::time::Instant) -> SystemTime {
    let shift = SHIFTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|(start, _)| *start == at)
        .map(|(_, seconds)| *seconds)
        .sum::<i64>();
    let by = Duration::from_secs(shift.unsigned_abs());
    match shift >= 0 {
        true => wall + by,
        false => wall.checked_sub(by).unwrap_or(wall),
    }
}

// The tests of the catalog zones alone move the wall clock, in a build with debug assertions.
#[cfg(all(test, debug_assertions))]
impl Wall {
    /// Move the paused wall clock by `seconds`, as a wall clock that jumps does.
    pub(super) fn shift(self, seconds: i64) {
        if let Some((_, at)) = self.paused {
            SHIFTS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((at, seconds));
        }
    }
}
