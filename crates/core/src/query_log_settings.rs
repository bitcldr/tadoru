//! The values of the settings of the query log: where `node.toml` asks the store to run
//! (`telemetry_storage`), the room of a store in memory (`telemetry_memory_mib`), how long a row is
//! kept and how much room the log takes (`retention_days`, `retention_mib` and
//! `stats_retention_days`), and the figures of `Unfit`, the reason `unfit` that the health gives.
//!
//! Values alone, with `std` alone. `config` reads them from the files, and `query-log` places and
//! bounds the store by them and re-exports them at its paths of before.

use std::fmt;
use std::time::Duration;

/// A mebibyte, the unit of [`Room`].
const MIB: u64 = 1024 * 1024;

/// Where `node.toml` asks the store to run: the value of `telemetry_storage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Storage {
    /// The tree of the log, `telemetry/`, in the state root.
    #[default]
    Disk,
    /// The tree of the log is `RUNTIME_ROOT/telemetry-<id>/`, on a memory mount that the start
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

/// The room of the mount that a store in memory may take, `telemetry_memory_mib`: the month files
/// of the rollups take one half ([`Self::rollups_bytes`]), and the files of the log the other
/// ([`Self::log_bytes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room(u32);

impl Room {
    /// The least room, in MiB, that a stored `node.toml` may hold. A change on the write path takes
    /// [`Self::LEAST_IN_MEMORY`] at least.
    pub const LEAST: u32 = 16;
    /// The most room, in MiB.
    pub const MOST: u32 = 4096;
    /// The room where `node.toml` names none.
    pub const DEFAULT: Self = Self(256);
    /// The least room, in MiB, that the write path takes for a change of the room, in either
    /// storage, or for a change to memory. The log takes half of the room, and that half holds the
    /// reserve of five segments of the least size and two segments of rows.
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
    /// The most room that the files of the log take on their disk, by their blocks
    /// (`retention_mib`): its segments, the files set aside, and the files that a prune deleted
    /// while a read still holds them. In memory, the half of the room for the log bounds it too
    /// ([`Room::log_bytes`]).
    pub max_bytes: u64,
    /// How long the hourly counts and their lists are kept. Their own age, because a bucket
    /// outlives the rows it came from, which is what makes a question about last year
    /// answerable. The lists can go before it.
    pub stats_max_age: Duration,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            max_age: Duration::from_secs(30 * 24 * 60 * 60),
            max_bytes: 1024 * 1024 * 1024,
            // Five years.
            stats_max_age: Duration::from_secs(1826 * 24 * 60 * 60),
        }
    }
}

/// Why the counts of a store in memory do not fit its room: the reason that a node gives where its
/// telemetry is off for it. It holds its figures as data. The store of before judged them, and the
/// log of segments, which keeps the counts apart from the rows, judges none, so no build gives
/// this reason now. The health keeps its shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unfit {
    days: u64,
    room: Room,
    days_that_fit: u64,
    room_needed_mib: u64,
}

impl Unfit {
    /// The reason that `days` days of counts do not fit `room`, where `days_that_fit` days fit,
    /// and `days` need `room_needed_mib` MiB.
    pub const fn new(days: u64, room: Room, days_that_fit: u64, room_needed_mib: u64) -> Self {
        Self {
            days,
            room,
            days_that_fit,
            room_needed_mib,
        }
    }

    /// The days of counts asked for, each part of a day counted as a day.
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

    /// The least room, in MiB, that holds the counts of [`Self::days`]. It can pass
    /// [`Room::MOST`].
    pub const fn room_needed_mib(self) -> u64 {
        self.room_needed_mib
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
            needed = self.room_needed_mib,
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "query_log_settings_tests.rs"]
mod tests;
