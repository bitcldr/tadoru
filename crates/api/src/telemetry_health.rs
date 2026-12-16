//! The field `telemetry` of the full health: where the query log is asked to run, where it runs,
//! and why it is off, full, unmeasured, started empty or beside an old copy.
//!
//! Words of closed sets for a program, and the text of the store for a person. A directory is a
//! path of this machine, which the full report gives as it gives the file of a certificate: to the
//! socket and to a caller with a credential of any role, never to the answer of liveness.

use query_log::{Emptied, Full, Off, OldCopy, Reports, Root, Storage};
use serde::Serialize;

/// The state of the telemetry store.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TelemetryHealth {
    /// What `node.toml` of the running revision asks for. A change waits for a restart, so it can
    /// differ from `effective`.
    pub requested: RequestedPlace,
    /// Where the store runs, once it was ready at this start. It stays after the store turns off
    /// at a pass. Absent while it opens, and where it never got ready.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub effective: Option<EffectivePlace>,
    /// Why no query and no statistic is recorded. Absent while the store runs or opens.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub off: Option<TelemetryOff>,
    /// Why a store in memory writes no row now, for want of room. It ends once a checkpoint
    /// gives the room back.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub full: Option<TelemetryFull>,
    /// Why a store in memory could not measure its room, and so writes no row now.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub unmeasured: Option<TelemetryUnmeasured>,
    /// Why a store in memory started empty at this start.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub emptied: Option<TelemetryEmptied>,
    /// A copy of the store at another place than the one that runs, which the server never
    /// deletes, or the reason why where one is cannot be known.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub old_copy: Option<OldCopyHealth>,
}

/// Where a store lives. The set is closed.
/// A client that meets a word that it does not know, from a later build, shows it as other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryStorage {
    /// In the state root.
    Disk,
    /// On a tmpfs of the runtime root.
    Memory,
}

impl From<Storage> for TelemetryStorage {
    fn from(storage: Storage) -> Self {
        match storage {
            Storage::Disk => Self::Disk,
            Storage::Memory => Self::Memory,
        }
    }
}

impl From<Root> for TelemetryStorage {
    fn from(root: Root) -> Self {
        match root {
            Root::State => Self::Disk,
            Root::Runtime => Self::Memory,
        }
    }
}

/// What `node.toml` asks for.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RequestedPlace {
    /// `telemetry_storage`.
    pub storage: TelemetryStorage,
    /// `telemetry_memory_mib`.
    pub memory_mib: u32,
}

/// Where the store runs.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct EffectivePlace {
    pub storage: TelemetryStorage,
    /// The directory of `telemetry.sqlite`: a path of this server for a person to read, not for a
    /// program to parse.
    pub directory: String,
    /// The room of a store in memory, which only a restart changes. Absent on the disk.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub memory_mib: Option<u32>,
}

/// Why telemetry is off.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TelemetryOff {
    pub reason: OffReason,
    /// What went wrong, for a person.
    pub problem: String,
    /// Where the reason is `unfit`: the days of counts that are asked for, the most that fit, and
    /// the room in MiB that the days need.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub unfit: Option<UnfitHealth>,
}

/// The figures of counts that do not fit the room of a store in memory.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct UnfitHealth {
    /// The days of hourly counts that `stats_retention_days` asks for.
    pub days: u64,
    /// The most whole days of counts that the room holds.
    pub days_that_fit: u64,
    /// The room in MiB whose data holds the counts of `days`, and 128 at least: a change to memory,
    /// or of the room in memory, takes no smaller room. It can pass 4096.
    pub room_needed_mib: u64,
}

/// One declaration of the reasons of `off`, which makes the enum and its list together, so the list
/// holds every reason by construction.
macro_rules! off_reasons {
    ($($(#[$doc:meta])* $reason:ident,)*) => {
        /// Why telemetry is off. The set is closed.
        /// A client that meets a word that it does not know, from a later build, shows it as other.
        /// `store_file` also names a store in memory whose writer could not put the guard of its
        /// memory back after the measure of a redaction.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
        #[serde(rename_all = "snake_case")]
        pub enum OffReason {
            $($(#[$doc])* $reason,)*
        }

        impl OffReason {
            /// Every reason, in the order of the enum, for a client of this build that keeps its
            /// words, such as `tadoru health`.
            pub const ALL: &'static [Self] = &[$(Self::$reason,)*];
        }
    };
}

off_reasons! {
    /// A store in memory needs the tmpfs of Linux.
    NotLinux,
    /// A store in memory was given no id of its directory.
    NoStoreId,
    /// `telemetry.place` does not read. Nothing is made or deleted.
    PlaceUnread,
    /// `telemetry.place` was missing and could not be written.
    PlaceUnwritten,
    /// `telemetry.place` could not record where the store runs.
    PlaceUnrecorded,
    /// The days of counts do not fit the room of a store in memory.
    Unfit,
    /// A root did not open, or a call that reads it failed.
    Unreachable,
    /// The runtime root is not on a tmpfs.
    NotMemory,
    /// The runtime root is on ramfs, which has no size.
    Ramfs,
    /// The tmpfs of the runtime root has no size limit.
    Unbounded,
    /// The store would be in the state root.
    OneDirectory,
    /// A directory on the path to the runtime root can be changed by another user.
    OpenPath,
    /// The directory of the store is not one that the server can use.
    Directory,
    /// A file of the store is not one that the server can count or use.
    StoreFile,
    /// The tmpfs does not have the room of `telemetry_memory_mib`.
    NoRoom,
    /// The directory of the store moved during the start.
    Moved,
    /// The store did not open.
    Unopenable,
    /// The room of a step of an upgrade could not be measured.
    Unmeasured,
    /// The writer did not start.
    NoThread,
    /// The writer panicked before the store opened.
    Panicked,
    /// The room of a store in memory is under the least that the log needs.
    BelowLeast,
    /// The tree is still held by an earlier run in this process.
    Busy,
}

impl From<&Off> for OffReason {
    fn from(off: &Off) -> Self {
        match off {
            Off::NotLinux => Self::NotLinux,
            Off::NoStoreId => Self::NoStoreId,
            Off::PlaceUnread { .. } => Self::PlaceUnread,
            Off::PlaceUnwritten { .. } => Self::PlaceUnwritten,
            Off::PlaceUnrecorded { .. } => Self::PlaceUnrecorded,
            Off::Unfit(_) => Self::Unfit,
            Off::Unreachable { .. } => Self::Unreachable,
            Off::NotMemory { .. } => Self::NotMemory,
            Off::Ramfs { .. } => Self::Ramfs,
            Off::Unbounded { .. } => Self::Unbounded,
            Off::OneDirectory { .. } => Self::OneDirectory,
            Off::OpenPath { .. } => Self::OpenPath,
            Off::Directory { .. } => Self::Directory,
            Off::StoreFile { .. } => Self::StoreFile,
            Off::NoRoom { .. } => Self::NoRoom,
            Off::Moved { .. } => Self::Moved,
            Off::Unopenable { .. } => Self::Unopenable,
            Off::Unmeasured { .. } => Self::Unmeasured,
            Off::NoThread { .. } => Self::NoThread,
            Off::Panicked => Self::Panicked,
            Off::BelowLeast { .. } => Self::BelowLeast,
            Off::Busy { .. } => Self::Busy,
        }
    }
}

/// Why a store in memory writes no row now.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TelemetryFull {
    pub reason: FullReason,
    /// What the store measured, for a person.
    pub problem: String,
}

/// Why a store in memory is full. The set is closed.
/// A client that meets a word that it does not know, from a later build, shows it as other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FullReason {
    /// The store, with what a checkpoint owes, would pass `telemetry_memory_mib`.
    Allowance,
    /// The tmpfs has less free room than the write needs.
    Mount,
    /// SQLite found the tmpfs full.
    Sqlite,
    /// A checkpoint failed, and its write-ahead log keeps its room.
    Checkpoint,
}

impl From<&Full> for FullReason {
    fn from(full: &Full) -> Self {
        match full {
            Full::Allowance { .. } => Self::Allowance,
            Full::Mount { .. } => Self::Mount,
            Full::Sqlite => Self::Sqlite,
            Full::Checkpoint { .. } => Self::Checkpoint,
        }
    }
}

/// A measure of the room that failed.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TelemetryUnmeasured {
    /// The call that failed.
    pub call: String,
    /// Its error, for a person.
    pub problem: String,
}

/// Why a store in memory started empty.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TelemetryEmptied {
    pub reason: EmptiedReason,
    /// The figures of the upgrade that did not fit, for a person.
    pub problem: String,
}

/// Why a store in memory started empty. The set is closed.
/// A client that meets a word that it does not know, from a later build, shows it as other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EmptiedReason {
    /// An upgrade did not fit the room.
    Room,
    /// A reset that a stop left, whose figures did not read.
    MarkerUnread,
}

impl From<Emptied> for EmptiedReason {
    fn from(emptied: Emptied) -> Self {
        match emptied {
            Emptied::Room { .. } => Self::Room,
            Emptied::MarkerUnread => Self::MarkerUnread,
        }
    }
}

/// A copy of the store at another place.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct OldCopyHealth {
    pub state: OldCopyState,
    /// Where the old place is: the disk or memory. Absent where it is not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub storage: Option<TelemetryStorage>,
    /// The absolute directory of the old place: a path of this server for a person to read, not
    /// for a program to parse. Absent where it is not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub directory: Option<String>,
    /// Where the state is `left`: how many names are there. The log names each file.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub files: Option<usize>,
    /// Where the state is `left`: the octets that its regular files take.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub bytes: Option<u64>,
    /// Where the state is `left`: a boot is not known, so the server cannot show that this is
    /// the copy that it left. Check the directory before you delete it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub boot_unknown: bool,
    /// Where the state is `unknown` or `unread`: what went wrong, for a person.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub problem: Option<String>,
}

/// What is known of an old copy. The set is closed.
/// A client that meets a word that it does not know, from a later build, shows it as other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OldCopyState {
    /// `telemetry.place` does not read, so where an older copy is cannot be known.
    Unknown,
    /// A change of place left the copy at its old place.
    Left,
    /// The old place does not read, so the server cannot tell whether the copy is there.
    Unread,
}

impl From<&OldCopy> for OldCopyHealth {
    fn from(old_copy: &OldCopy) -> Self {
        let none = Self {
            state: OldCopyState::Unknown,
            storage: None,
            directory: None,
            files: None,
            bytes: None,
            boot_unknown: false,
            problem: None,
        };
        match old_copy {
            OldCopy::Unknown { problem } => Self {
                problem: Some(problem.clone()),
                ..none
            },
            OldCopy::Left(left) => Self {
                state: OldCopyState::Left,
                storage: Some(left.place.root().into()),
                directory: Some(left.directory.display().to_string()),
                files: Some(left.files.len()),
                bytes: Some(left.bytes),
                boot_unknown: left.boot_unknown,
                ..none
            },
            OldCopy::Unread {
                place,
                directory,
                problem,
            } => Self {
                state: OldCopyState::Unread,
                storage: Some(place.root().into()),
                directory: directory
                    .as_ref()
                    .map(|directory| directory.display().to_string()),
                problem: Some(problem.clone()),
                ..none
            },
        }
    }
}

impl TelemetryHealth {
    /// The field for `node` of the running revision and the reports of its store, read in one step
    /// ([`query_log::TelemetryStore::reports`]).
    pub(crate) fn of(node: &config::Node, reports: &Reports) -> Self {
        Self {
            requested: RequestedPlace {
                storage: node.telemetry_storage().into(),
                memory_mib: node.telemetry_memory_mib().mib(),
            },
            effective: reports.effective.as_ref().map(|effective| EffectivePlace {
                storage: effective.storage().into(),
                directory: effective.directory().display().to_string(),
                memory_mib: effective.room().map(query_log::Room::mib),
            }),
            off: reports.off.as_ref().map(|off| TelemetryOff {
                reason: off.into(),
                problem: off.to_string(),
                unfit: match off {
                    Off::Unfit(unfit) => Some(UnfitHealth {
                        days: unfit.days(),
                        days_that_fit: unfit.days_that_fit(),
                        room_needed_mib: unfit
                            .room_needed_mib()
                            .max(u64::from(query_log::Room::LEAST_IN_MEMORY)),
                    }),
                    _ => None,
                },
            }),
            full: reports.full.as_ref().map(|full| TelemetryFull {
                reason: full.into(),
                problem: full.to_string(),
            }),
            unmeasured: reports
                .unmeasured
                .as_ref()
                .map(|unmeasured| TelemetryUnmeasured {
                    call: unmeasured.call.to_owned(),
                    problem: unmeasured.problem.clone(),
                }),
            emptied: reports.emptied.map(|emptied| TelemetryEmptied {
                reason: emptied.into(),
                problem: emptied.to_string(),
            }),
            old_copy: reports.old_copy.as_ref().map(OldCopyHealth::from),
        }
    }
}
