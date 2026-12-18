//! The reasons of the health of a store in memory of the store of before: one that was full or
//! could not measure its room, and one that started empty. `GET /api/health` gives them in the field
//! `telemetry`. No build gives them now: the log of segments has a reason of its own for a log with
//! no room. They stay so that the health keeps its shape for a client.

use crate::Room;

/// Why the writer of a store in memory of the store of before wrote no row: the field `telemetry` of
/// the health gives it as `full`. No build gives one now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Full {
    /// The files of the store, the growth that a checkpoint owes and the write would pass the
    /// room. `files` holds the pending growth.
    Allowance { files: u64, room: Room },
    /// The mount has less free room than the write needs.
    Mount { free: u64 },
    /// SQLite answered that the mount is full.
    Sqlite,
    /// The checkpoint of a store that wrote no row failed, so the log of `wal_bytes` octets stayed
    /// in the measure until one worked. The schema of the health and the console still name it.
    Checkpoint { wal_bytes: u64 },
}

impl std::fmt::Display for Full {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Allowance { files, room } => write!(
                f,
                "the store takes {files} octets of its room of {} MiB, with what a checkpoint owes",
                room.mib()
            ),
            Self::Mount { free } => write!(f, "the mount has {free} octets free"),
            Self::Sqlite => f.write_str("SQLite found the mount full"),
            Self::Checkpoint { wal_bytes } => write!(
                f,
                "its checkpoint failed, and its write-ahead log keeps {wal_bytes} octets"
            ),
        }
    }
}

/// A measure of the store of before that failed: which call, and its error. The field `telemetry`
/// of the health gives it as `unmeasured`. No build gives one now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unmeasured {
    pub call: &'static str,
    pub problem: String,
}

impl std::fmt::Display for Unmeasured {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} failed: {}", self.call, self.problem)
    }
}

/// Why a store in memory of the store of before started empty at its start: the field `telemetry`
/// of the health gives it as `emptied`. No build gives one now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Emptied {
    /// The migration that did not fit, the octets that it needed, and those that the room had.
    Room {
        migration: u32,
        needed: u64,
        free: u64,
    },
    /// A reset that a stop or a crash left, whose marker did not read: its figures are not known.
    MarkerUnread,
}

impl std::fmt::Display for Emptied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Room {
                migration,
                needed,
                free,
            } => write!(
                f,
                "the upgrade of the query log in memory to version {migration} needs {needed} \
                 octets, and the room has {free}"
            ),
            Self::MarkerUnread => f.write_str(
                "a reset of the query log in memory that a stop left, whose figures did not read",
            ),
        }
    }
}
