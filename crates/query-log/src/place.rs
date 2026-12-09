//! Where the telemetry store runs: the place that `node.toml` asks for, the place where the store
//! is, and the bound of its data in memory.
//!
//! Values alone. The checks of a mount and the start of the store at its place are in `mount.rs`,
//! and read these. The file `telemetry.place` is in `place_file.rs`.

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use super::Retention;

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

/// The least segment of the log, in octets, and what its half of the least room in memory must
/// hold: the reserve of five segments and two segments of rows.
const LEAST_SEGMENT: u64 = crate::segment::segment_bytes(0);
const _: () = assert!(
    Room::LEAST_IN_MEMORY as u64 * MIB / 2 >= 7 * LEAST_SEGMENT,
    "the half of the least room in memory holds the reserve of the log and two segments of rows"
);
const _: () = assert!(Room::LEAST_IN_MEMORY >= Room::LEAST && Room::LEAST_IN_MEMORY <= Room::MOST);

impl Default for Room {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Which root holds the store: the word of `telemetry.place`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Root {
    State,
    Runtime,
}

impl Root {
    /// The word of the file: `state` or `runtime`.
    pub const fn word(self) -> &'static str {
        match self {
            Self::State => "state",
            Self::Runtime => "runtime",
        }
    }

    /// The root that `word` names, in lowercase alone.
    pub fn from_word(word: &str) -> Option<Self> {
        match word {
            "state" => Some(Self::State),
            "runtime" => Some(Self::Runtime),
            _ => None,
        }
    }

    /// The root that a requested storage puts the store in.
    pub const fn of(storage: Storage) -> Self {
        match storage {
            Storage::Disk => Self::State,
            Storage::Memory => Self::Runtime,
        }
    }
}

/// The random number of 128 bits that names the directory of the store in the runtime root, so two
/// state roots on one runtime root never share or delete one store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreId([u8; 16]);

impl StoreId {
    /// The id of these 16 octets. The start draws them at random.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// A new id, drawn at random, for a state root that has none yet.
    pub fn random() -> Self {
        Self(rand::random())
    }

    /// The 16 octets of the id.
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0
    }

    /// The name of the directory of the store in the runtime root: `telemetry-` and the id.
    pub fn directory_name(self) -> String {
        format!("telemetry-{self}")
    }
}

impl fmt::Display for StoreId {
    /// 32 lowercase hexadecimal digits, so one id has one text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// A text that is not the text of a [`StoreId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadStoreId;

impl fmt::Display for BadStoreId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("is not 32 lowercase hexadecimal digits")
    }
}

impl std::error::Error for BadStoreId {}

impl FromStr for StoreId {
    type Err = BadStoreId;

    /// Exactly 32 digits of `0-9` and `a-f`. Anything else is refused, an uppercase digit too, so
    /// the text that reads is the text that [`fmt::Display`] writes.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let digits = text.as_bytes();
        if digits.len() != 32 {
            return Err(BadStoreId);
        }
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(BadStoreId),
        };
        let mut bytes = [0; 16];
        let (pairs, _) = digits.as_chunks::<2>();
        for (byte, &[high, low]) in bytes.iter_mut().zip(pairs) {
            *byte = digit(high)? << 4 | digit(low)?;
        }
        Ok(Self(bytes))
    }
}

/// Where the store runs: its root and the id of its directory, the place that `telemetry.place`
/// records. The identity of the directory and a pending cleanup are the file's,
/// beside this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    root: Root,
    id: StoreId,
}

impl Place {
    pub const fn new(root: Root, id: StoreId) -> Self {
        Self { root, id }
    }

    pub const fn root(self) -> Root {
        self.root
    }

    pub const fn id(self) -> StoreId {
        self.id
    }

    /// The directory that holds `telemetry.sqlite`: the state root itself, or
    /// `runtime_root/telemetry-<id>`.
    pub fn directory(self, state_root: &Path, runtime_root: &Path) -> PathBuf {
        match self.root {
            Root::State => state_root.to_path_buf(),
            Root::Runtime => runtime_root.join(self.id.directory_name()),
        }
    }
}

/// Where the store that reached `Ready` runs at this start: the health gives it as the effective
/// place. It is set in the
/// same step as `Ready`, so a store that never got there has none, and it stays after the store
/// turns off at a prune. A store in memory keeps its room, which only a restart changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effective {
    /// In the state root, `directory`.
    Disk { directory: PathBuf },
    /// In `directory`, `RUNTIME_ROOT/telemetry-<id>`, with `room`.
    Memory { directory: PathBuf, room: Room },
}

impl Effective {
    /// The storage that holds the store.
    pub const fn storage(&self) -> Storage {
        match self {
            Self::Disk { .. } => Storage::Disk,
            Self::Memory { .. } => Storage::Memory,
        }
    }

    /// The directory of `telemetry.sqlite`.
    pub fn directory(&self) -> &Path {
        match self {
            Self::Disk { directory } | Self::Memory { directory, .. } => directory,
        }
    }

    /// The room of a store in memory.
    pub const fn room(&self) -> Option<Room> {
        match self {
            Self::Disk { .. } => None,
            Self::Memory { room, .. } => Some(*room),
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
mod room_tests;
