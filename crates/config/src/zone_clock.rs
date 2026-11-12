//! The zone clock: the clock that the expiry sweep of a record reads, and later the sweep of aging
//! (ADR-156 points 9 and 10, ADR-334 point 7, `docs/11-console-parity/01-zone-editing.md`).
//!
//! A restart or a jump of the wall clock must not make records go early. So the clock follows the
//! boot-time clock of the host from a trusted wall reading, and its state is on the disk in
//! `STATE_ROOT/aging.clock`. This module holds the two host clocks ([`Reading`], [`Sample`])
//! and the file ([`read`], [`write`]).

mod boot;
mod file;

use std::time::{Duration, SystemTime};

pub use boot::COUNTS_SUSPEND;
pub use file::{ClockFile, ClockUnread, FILE, Hold, HoldEnd, NEW, Stored, read, write};

/// One reading of the wall clock and the boot-time clock, taken together.
///
/// The rules of the clock take a reading as an argument and read no clock themselves, so a test
/// and the fake clock of a scheduler give any pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    wall: SystemTime,
    boot: Duration,
}

impl Reading {
    /// The longest time between the two reads of the boot clock around the read of the wall
    /// clock. A sample that takes longer had a pause or a suspend inside it.
    pub const BRACKET: Duration = Duration::from_secs(1);
    /// The tries of [`Reading::sample`] before it gives up.
    pub const TRIES: u32 = 3;

    /// The two clocks of the host now.
    pub fn now() -> Sample {
        Self::sample(boot::now, SystemTime::now)
    }

    /// A sample of `wall` between two reads of `boot`, tried up to [`Reading::TRIES`] times
    /// (review ZC-001). The reading pairs the wall time with the later read of the boot clock. So
    /// a pause before the read of the wall moves both, and a pause after it puts the clock behind
    /// the wall, never ahead of it.
    pub fn sample(
        mut boot: impl FnMut() -> Duration,
        mut wall: impl FnMut() -> SystemTime,
    ) -> Sample {
        let mut tries = 0;
        loop {
            let before = boot();
            let at = wall();
            let after = boot();
            let reading = Self {
                wall: at,
                boot: after,
            };
            tries += 1;
            if after.saturating_sub(before) <= Self::BRACKET {
                return Sample::Coherent(reading);
            }
            if tries >= Self::TRIES {
                return Sample::Incoherent(reading);
            }
        }
    }

    /// A reading of the wall time `wall` at the boot time `boot`.
    pub fn new(wall: SystemTime, boot: Duration) -> Self {
        Self { wall, boot }
    }

    /// The wall time of the reading.
    pub fn wall(&self) -> SystemTime {
        self.wall
    }

    /// The boot time of the reading: the time since the host started, a suspend included where
    /// [`COUNTS_SUSPEND`] says so.
    pub fn boot(&self) -> Duration {
        self.boot
    }
}

/// A reading of the host, and whether its two reads of the boot clock came close enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sample {
    /// The wall clock was read between two reads of the boot clock at most
    /// [`Reading::BRACKET`] apart.
    Coherent(Reading),
    /// No try came that close: a pause fell inside each one. The reading puts the clock behind
    /// the wall, and the clock holds on it.
    Incoherent(Reading),
}

impl Sample {
    /// The reading, coherent or not.
    pub fn reading(&self) -> Reading {
        match self {
            Self::Coherent(reading) | Self::Incoherent(reading) => *reading,
        }
    }
}

impl From<Reading> for Sample {
    fn from(reading: Reading) -> Self {
        Self::Coherent(reading)
    }
}
