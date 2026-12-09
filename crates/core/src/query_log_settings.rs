//! The values of the settings of the query log: where `node.toml` asks the store to run
//! (`telemetry_storage`), the room of a store in memory (`telemetry_memory_mib`), how long a row is
//! kept and how much room the log takes (`retention_days`, `retention_mib` and
//! `stats_retention_days`), and why the counts of a store in memory do not fit its room.
//!
//! Values alone, with `std` alone. `config` reads them from the files, and `query-log` places and
//! bounds the store by them and re-exports them at its paths of before.

use std::fmt;
use std::time::Duration;

/// A mebibyte, the unit of [`Room`].
const MIB: u64 = 1024 * 1024;

/// The octets of the share of the counts that one MiB of [`Room`] gives: three quarters of the MiB
/// for the data, and a quarter of that for the counts. Exact,
/// because a MiB divides by 16.
const COUNTS_SHARE_PER_MIB: u64 = MIB / 4 * 3 / 4;

/// Where `node.toml` asks the store to run: the value of `telemetry_storage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Storage {
    /// `telemetry.sqlite` in the state root, as before a store could live in memory.
    #[default]
    Disk,
    /// `telemetry.sqlite` in `RUNTIME_ROOT/telemetry-<id>/`, on a memory mount that the start
    /// verifies.
    Memory,
}

impl Storage {
    /// The word of the setting: `disk` or `memory`.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Disk => "disk",
            Self::Memory => "memory",
        }
    }

    /// The storage that `word` names, in lowercase alone.
    pub fn from_word(word: &str) -> Option<Self> {
        match word {
            "disk" => Some(Self::Disk),
            "memory" => Some(Self::Memory),
            _ => None,
        }
    }
}

/// The room of the mount that a store in memory may take: `telemetry_memory_mib`, its file, its
/// `-wal`, its `-shm` and its free pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room(u32);

impl Room {
    /// The least room, in MiB.
    pub const LEAST: u32 = 16;
    /// The most room, in MiB.
    pub const MOST: u32 = 4096;
    /// The room where `node.toml` names none.
    pub const DEFAULT: Self = Self(64);
    /// The least room of a store in memory, in MiB, that the write path takes for a change of the
    /// place. The log takes half of the room, and that half holds the reserve of five segments of
    /// the least size and two segments of rows.
    pub const LEAST_IN_MEMORY: u32 = 128;

    /// The room of `mib` MiB, where it is from [`Self::LEAST`] to [`Self::MOST`].
    pub const fn new(mib: u32) -> Option<Self> {
        match mib >= Self::LEAST && mib <= Self::MOST {
            true => Some(Self(mib)),
            false => None,
        }
    }

    /// The room in MiB.
    pub const fn mib(self) -> u32 {
        self.0
    }

    /// The room in octets.
    pub const fn bytes(self) -> u64 {
        self.0 as u64 * MIB
    }

    /// Three quarters of the room: what the data that the prune keeps may take. The quarter left
    /// is for the `-wal`, the `-shm` and the free pages.
    pub const fn data_bytes(self) -> u64 {
        self.bytes() / 4 * 3
    }

    /// The half of the room that the month files of the rollups of the segment log take, in
    /// octets.
    pub const fn rollups_bytes(self) -> u64 {
        self.bytes() / 2
    }

    /// The bytes that the files of the segment log take in memory: the other half of the room, or
    /// `retention_mib` where that is less.
    pub const fn log_bytes(self, retention_mib: u64) -> u64 {
        let half = self.bytes() - self.rollups_bytes();
        let retention = retention_mib.saturating_mul(MIB);
        if retention < half { retention } else { half }
    }
}

impl Default for Room {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// How long a row is kept, and how much room the query log may take.
///
/// Age alone is not a bound, because a busy network fills a disk in a week. Size
/// alone loses "what happened last month" on a quiet one. The size limit is the
/// one that protects the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    pub max_age: Duration,
    /// The room of the data of the file: the rows, the gap records, the hourly counts and their
    /// lists. Free pages that SQLite reuses do not count. On the disk the write-ahead log does not
    /// count either, and in memory it does.
    pub max_bytes: u64,
    /// How long the hourly counts and their lists are kept. Their own age, because a bucket
    /// outlives the rows it came from, which is what makes a question about last year
    /// answerable. The lists can go before it, to their share of the size.
    pub stats_max_age: Duration,
}

/// The part of [`Retention::max_bytes`] that the lists take at most, and the counts: one in four.
const SHARE_OF: u64 = 4;

impl Retention {
    /// About the most that the hourly counts of one day take: 24 buckets with their types and
    /// codes, at about 2.5 KiB an hour.
    pub const COUNTS_PER_DAY: u64 = 60 * 1024;

    /// A quarter of [`Self::max_bytes`]: the most that the three lists of the hours take
    /// together, and the most that the hourly counts may take. So the rows keep at least half,
    /// which is what an operator reads to find out why a name failed.
    pub const fn share(&self) -> u64 {
        self.max_bytes / SHARE_OF
    }

    /// The days of [`Self::stats_max_age`], each part of a day counted as a day, to the
    /// nanosecond: a day and one nanosecond is two days.
    pub const fn stats_days(&self) -> u64 {
        const DAY: u64 = 24 * 60 * 60;
        let seconds = self.stats_max_age.as_secs();
        let part = !seconds.is_multiple_of(DAY) || self.stats_max_age.subsec_nanos() != 0;
        seconds / DAY + part as u64
    }

    /// What the counts of [`Self::stats_max_age`] take at most, at [`Self::COUNTS_PER_DAY`] for
    /// each day or part of one ([`Self::stats_days`]).
    pub const fn counts_bytes(&self) -> u64 {
        self.stats_days().saturating_mul(Self::COUNTS_PER_DAY)
    }

    /// Whether the counts fit their share. The configuration refuses bounds where they do not,
    /// because the counts are pruned by age alone.
    pub const fn counts_fit(&self) -> bool {
        self.counts_bytes() <= self.share()
    }

    /// The least [`Self::max_bytes`] whose share holds the counts of [`Self::stats_max_age`].
    pub const fn least_bytes_for_counts(&self) -> u64 {
        self.counts_bytes().saturating_mul(SHARE_OF)
    }

    /// The most whole days of counts that the share of [`Self::max_bytes`] holds.
    pub const fn most_days_of_counts(&self) -> u64 {
        self.share() / Self::COUNTS_PER_DAY
    }
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            max_age: Duration::from_secs(30 * 24 * 60 * 60),
            max_bytes: 512 * 1024 * 1024,
            // Five years. A bucket is about 2.5 KiB at most, so five years of them fit a quarter
            // of the default size.
            stats_max_age: Duration::from_secs(1826 * 24 * 60 * 60),
        }
    }
}

impl Retention {
    /// The retention of a store at `storage`, with `room` for a store in memory.
    ///
    /// On the disk it is `self`. In memory, `max_bytes` is the smaller of itself and three quarters
    /// of the room, and the counts of [`Self::stats_max_age`] must fit a quarter of that bound,
    /// or the answer is why they do not. `config` refuses a
    /// `retention_mib` too small for the counts, so only the room refuses here in practice.
    pub fn at(self, storage: Storage, room: Room) -> Result<Self, Unfit> {
        if storage == Storage::Disk {
            return Ok(self);
        }
        let bounded = Self {
            max_bytes: self.max_bytes.min(room.data_bytes()),
            ..self
        };
        match bounded.counts_fit() {
            true => Ok(bounded),
            false => Err(Unfit {
                days: bounded.stats_days(),
                room,
                days_that_fit: bounded.most_days_of_counts(),
            }),
        }
    }
}

/// Why the counts of a store in memory do not fit its room: the reason that a node gives where its
/// telemetry is off for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unfit {
    days: u64,
    room: Room,
    days_that_fit: u64,
}

impl Unfit {
    /// The days of counts asked for, each part of a day counted as a day
    /// ([`Retention::stats_days`]).
    pub const fn days(self) -> u64 {
        self.days
    }

    /// The room that they do not fit.
    pub const fn room(self) -> Room {
        self.room
    }

    /// The most whole days of counts that the room holds.
    pub const fn days_that_fit(self) -> u64 {
        self.days_that_fit
    }

    /// The least room, in MiB, whose data holds the counts of [`Self::days`]. Computed from the
    /// days in 128 bits with one division that rounds up, so no product is cut short. It can pass
    /// [`Room::MOST`].
    pub fn room_needed_mib(self) -> u64 {
        let counts = u128::from(self.days) * u128::from(Retention::COUNTS_PER_DAY);
        let needed = counts.div_ceil(u128::from(COUNTS_SHARE_PER_MIB));
        u64::try_from(needed).unwrap_or(u64::MAX)
    }
}

impl fmt::Display for Unfit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{days} days of hourly counts do not fit a store in memory of {room} MiB: its data \
             takes three quarters of the room, and the counts a quarter of that, at 60 KiB a day. \
             {fit} days fit, and {days} days need {needed} MiB",
            days = self.days,
            room = self.room.mib(),
            fit = self.days_that_fit,
            needed = self.room_needed_mib(),
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "query_log_settings_tests.rs"]
mod tests;
