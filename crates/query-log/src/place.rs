//! Where the telemetry store runs: the place that `node.toml` asks for, the place where the store
//! is, and the bound of its data in memory.
//!
//! Values alone. The checks of a mount and the start of the store at its place are in `mount.rs`,
//! and read these. The file `telemetry.place` is in `place_file.rs`.

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

// The values of the settings live in `tadoru-core`, so that `config` reads them with no edge to
// this crate. Their paths here stay as they were.
pub use tadoru_core::query_log_settings::{Room, Storage, Unfit};

/// A mebibyte, the unit of [`Room`].
const MIB: u64 = 1024 * 1024;

/// The least segment of the log, in octets, and what its half of the least room in memory must
/// hold: the reserve of five segments and two segments of rows.
const LEAST_SEGMENT: u64 = crate::segment::segment_bytes(0);
const _: () = assert!(
    Room::LEAST_IN_MEMORY as u64 * MIB / 2 >= 7 * LEAST_SEGMENT,
    "the half of the least room in memory holds the reserve of the log and two segments of rows"
);
const _: () = assert!(Room::LEAST_IN_MEMORY >= Room::LEAST && Room::LEAST_IN_MEMORY <= Room::MOST);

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

    /// The directory of the place: the state root itself, or `runtime_root/telemetry-<id>`.
    pub fn directory(self, state_root: &Path, runtime_root: &Path) -> PathBuf {
        match self.root {
            Root::State => state_root.to_path_buf(),
            Root::Runtime => runtime_root.join(self.id.directory_name()),
        }
    }
}

/// Where the store runs at this start: the health gives it as the effective place. The start sets
/// it once the place is recorded and the flow is published, as [`crate::Reports::effective`]
/// says, so the flow can still be `Opening` then, and a run that ends before its ids leaves it set
/// beside `Failed`. A start that never got that far has none, and it stays once set. A store in
/// memory keeps its room, which only a restart changes.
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

    /// The folder of the tree of the log.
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod room_tests;
