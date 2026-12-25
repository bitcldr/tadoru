//! The field `telemetry` of the full health: where the query log is asked to run, where it runs,
//! and why it is off, full, unmeasured, started empty or beside an old copy. With the health of
//! its flow: what retention bounds, the damage and the set asides that its starts and reads found,
//! the hours that a start left without a count, and how far its writes are behind.
//!
//! Words of closed sets for a program, and the text of the store for a person. A directory is a
//! path of this machine, which the full report gives as it gives the file of a certificate: to the
//! socket and to a caller with a credential with the right to view the node, never to the answer of liveness.

use query_log::flow::{AsideRoom, Bound, DarkBound, Evidence, Health, Stayed};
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
    /// Why the log lacks room (`log_room`): its input is refused for room, its start waits for
    /// room, or the last close of its counts found no room for a seal or for daily lists. The
    /// questions drop and count while the input is refused or a seal waits. Where only the daily
    /// lists found no room, the rows go on, and the lists wait in `lists_owed`. It ends once the
    /// room comes back.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub full: Option<TelemetryFull>,
    /// Why a store in memory could not measure its room, and so writes no row now. The log of
    /// this build never sets it: it stays for a client of an earlier build.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub unmeasured: Option<TelemetryUnmeasured>,
    /// Why a store in memory started empty at this start. The log of this build never sets it: it
    /// stays for a client of an earlier build.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub emptied: Option<TelemetryEmptied>,
    /// A copy of the store at another place than the one that runs, which the server never
    /// deletes, or the reason why where one is cannot be known.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub old_copy: Option<OldCopyHealth>,
    /// The bound of the last delete of retention in this run, and the oldest row that the log
    /// still holds. Absent before the first delete of the run.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub retention: Option<RetentionHealth>,
    /// Each piece of evidence of damage that the starts and the reads of the run found in a file
    /// of the log or of its counts, once each, in the order of its record: 64 at most.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub damaged: Vec<DamagedHealth>,
    /// The evidence past the list of `damaged`. Absent where the list holds every entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub damaged_more: Option<DamagedMore>,
    /// Each file of the log that a start of the run set aside in `set-aside/`, or kept in place
    /// with its reason: 32 at most.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub set_aside: Vec<SetAsideHealth>,
    /// What the start did with `set-aside/` past its bound. Absent where the start found it
    /// within its bound.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub set_aside_room: Option<SetAsideRoomHealth>,
    /// The hours that the start of the run left without a count. Absent where it left none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub uncounted: Option<UncountedHealth>,
    /// The age in seconds of the oldest row that no sync covers yet, where it is more than twice
    /// the gap of a sync. Absent where the writes keep up.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub writes_behind: Option<u64>,
    /// Why the log writes nothing more until a restart. Absent while it writes.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub writes_stopped: Option<TelemetryProblem>,
    /// The age in seconds of the oldest question that waits in the queue of the log, where it is
    /// past the bound of a lag. Absent where the queue keeps up.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub lag: Option<u64>,
    /// The past UTC days whose daily lists are not written yet. Absent where none is owed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub lists_owed: Option<ListsOwedHealth>,
    /// Why the job of a redaction waits now, and goes on by itself. Absent where none waits.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub redaction_waits: Option<TelemetryProblem>,
    /// Why the job of a redaction stopped or stalled in this run. The routes of the log and of
    /// the stats answer 503 `still-clearing` until a restart, which goes on with the job. Absent
    /// where no job stopped.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub redaction_stopped: Option<TelemetryProblem>,
    /// The starts of the server that went on with the job of a redaction from its first step,
    /// where they passed 3: the job restarts in a loop, and each start can cost a segment of the
    /// log. Absent where they did not pass 3.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub redaction_restarts: Option<u32>,
    /// Why a seal of the counts waits now. While it waits, every question drops and counts.
    /// Absent where no seal waits.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub rollups_waits: Option<TelemetryProblem>,
    /// Why the counts write nothing in this run, as for a month file of a later version. Absent
    /// while the counts run.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub rollups_stopped: Option<TelemetryProblem>,
    /// In memory, the oldest month, `YYYY-MM` in UTC, that the counts still reach back to after
    /// a delete of month files for room in this run. Absent where no such delete ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, example = "2026-11")]
    pub rollups_from: Option<String>,
}

/// What went wrong or what waits, for a person.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TelemetryProblem {
    pub problem: String,
}

/// What retention bounds.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RetentionHealth {
    /// The bound of the last delete: the days of `retention_days`, the size of `retention_mib`,
    /// or the most segment files of the log, 32,768.
    pub bound: RetentionBound,
    /// The time of the oldest row that the log holds, in milliseconds since the Unix epoch.
    /// Absent where it holds none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub oldest: Option<i64>,
}

/// The bound of a delete of retention. The set is closed.
/// A client that meets a word that it does not know, from a later build, shows it as other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RetentionBound {
    Days,
    Size,
    Count,
}

impl From<Bound> for RetentionBound {
    fn from(bound: Bound) -> Self {
        match bound {
            Bound::Days => Self::Days,
            Bound::Size => Self::Size,
            Bound::Count => Self::Count,
        }
    }
}

/// One piece of evidence of damage.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DamagedHealth {
    /// The path of the file under `telemetry/`, for a person.
    pub path: String,
    pub kind: DamageKind,
    /// The place of the damage in the file, in octets: of a frame or of a footer.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub place: Option<u64>,
    /// The range of the damage in the file, in octets: of damaged bytes or of a frame of a month
    /// file.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub range: Option<OctetRange>,
    /// The rows that the damage lost, where an index names them.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub rows: Option<u64>,
}

/// A range of octets of a file, from its first to its end.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct OctetRange {
    pub from: u64,
    pub to: u64,
}

/// What was found damaged. The set is closed.
/// A client that meets a word that it does not know, from a later build, shows it as other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DamageKind {
    /// A frame that an index names, or a head, that does not read.
    Frame,
    /// Damaged bytes between valid frames.
    Bytes,
    /// A trailer that does not read behind a footer that reads.
    Trailer,
    /// A footer that marks damaged bytes, which an earlier start sealed.
    Footer,
    /// A frame of a month file of the counts that does not read.
    MonthFrame,
}

impl From<&query_log::flow::Damage> for DamagedHealth {
    fn from(damage: &query_log::flow::Damage) -> Self {
        let (kind, place, range) = match damage.evidence {
            Evidence::Frame { at } => (DamageKind::Frame, Some(at), None),
            Evidence::Bytes { from, to } => {
                (DamageKind::Bytes, None, Some(OctetRange { from, to }))
            }
            Evidence::Trailer { footer } => (DamageKind::Trailer, Some(footer), None),
            Evidence::Footer => (DamageKind::Footer, None, None),
            Evidence::MonthFrame { from, to } => {
                (DamageKind::MonthFrame, None, Some(OctetRange { from, to }))
            }
        };
        Self {
            path: damage.path.clone(),
            kind,
            place,
            range,
            rows: damage.rows,
        }
    }
}

/// The evidence past the list.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DamagedMore {
    /// The sightings of evidence that the list does not hold.
    pub count: u64,
    /// Whether one piece of evidence can count more than once.
    pub may_repeat: bool,
}

/// A file of the log that a start set aside, or kept in place.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SetAsideHealth {
    /// The path of the file under `telemetry/`, for a person.
    pub path: String,
    /// The name in `set-aside/` that it took, or that the move tried last.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub new_name: Option<String>,
    /// Why it stayed in place. Absent where the move ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub reason: Option<AsideReason>,
    /// Where the reason is `failed`: the error, for a person.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub problem: Option<String>,
}

/// Why a file stayed in place. The set is closed.
/// A client that meets a word that it does not know, from a later build, shows it as other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AsideReason {
    /// `set-aside/` holds the most files.
    Full,
    /// The file takes `set-aside/` past its bound of octets.
    Bytes,
    /// Each name of the file in `set-aside/` for that second is taken.
    Names,
    /// The move began, and its end is not known: the file can have both names.
    Unfinished,
    /// A step of the move failed.
    Failed,
}

impl From<&query_log::flow::Aside> for SetAsideHealth {
    fn from(aside: &query_log::flow::Aside) -> Self {
        let (reason, problem) = match &aside.stayed {
            None => (None, None),
            Some(Stayed::Full) => (Some(AsideReason::Full), None),
            Some(Stayed::Bytes) => (Some(AsideReason::Bytes), None),
            Some(Stayed::Names) => (Some(AsideReason::Names), None),
            Some(Stayed::Unfinished) => (Some(AsideReason::Unfinished), None),
            Some(Stayed::Failed(problem)) => (Some(AsideReason::Failed), Some(problem.clone())),
        };
        Self {
            path: aside.path.clone(),
            new_name: aside.to.clone(),
            reason,
            problem,
        }
    }
}

/// What a start did with `set-aside/` past its bound.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SetAsideRoomHealth {
    pub state: AsideRoomState,
    /// Where the state is `unlisted`: why the list failed, for a person.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub problem: Option<String>,
    /// Where the state is `unlisted`: the octets that the account charges for the folder, the
    /// most that it may hold.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub charged: Option<u64>,
    /// Where the state is `trimmed`: the octets that the folder held, past its bound.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub held: Option<u64>,
    /// Where the state is `trimmed`: the octets that stayed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub left: Option<u64>,
    /// Where the state is `trimmed`: the bound of the folder, in octets.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub bound: Option<u64>,
    /// Where the state is `trimmed`: the paths of the oldest files that the trim deleted.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub deleted: Vec<String>,
    /// Where the state is `trimmed`: the paths of the files whose delete failed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<String>,
    /// Where the state is `trimmed`: a backup held the folder, so nothing went yet.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(value_type = Option<bool>, nullable = false)]
    pub busy: bool,
}

/// What a start did with `set-aside/`. The set is closed.
/// A client that meets a word that it does not know, from a later build, shows it as other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AsideRoomState {
    /// The list of the folder failed, and the account charges its bound.
    Unlisted,
    /// The start deleted the oldest files of the folder down to its bound.
    Trimmed,
}

impl From<&AsideRoom> for SetAsideRoomHealth {
    fn from(room: &AsideRoom) -> Self {
        let none = Self {
            state: AsideRoomState::Unlisted,
            problem: None,
            charged: None,
            held: None,
            left: None,
            bound: None,
            deleted: Vec::new(),
            failed: Vec::new(),
            busy: false,
        };
        match room {
            AsideRoom::Unlisted { problem, charged } => Self {
                problem: Some(problem.clone()),
                charged: Some(*charged),
                ..none
            },
            AsideRoom::Trimmed {
                held,
                left,
                bound,
                deleted,
                failed,
                busy,
            } => Self {
                state: AsideRoomState::Trimmed,
                held: Some(*held),
                left: Some(*left),
                bound: Some(*bound),
                deleted: deleted.clone(),
                failed: failed.clone(),
                busy: *busy,
                ..none
            },
        }
    }
}

/// The hours that a start left without a count: retention deleted frames that only a lost seal
/// covered. They read as missing in the routes of the stats. Where `through` is before `from`,
/// no hour is dark.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct UncountedHealth {
    /// The first hour with no count, in milliseconds since the Unix epoch.
    pub from: i64,
    /// The last hour with no count, in milliseconds since the Unix epoch.
    pub through: i64,
    /// The questions of those hours that the run took.
    pub questions: u64,
    /// Where `through` came from.
    pub bound: UncountedBound,
}

/// Where the last hour with no count came from. The set is closed.
/// A client that meets a word that it does not know, from a later build, shows it as other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UncountedBound {
    /// A head of the log past the gap.
    Head,
    /// The clock: a question of a later hour can still hide there.
    Clock,
    /// A head of a run whose own bound came from the clock.
    ClockBefore,
    /// The latest hour of a question of the files that a job of a redaction deleted, from the
    /// record of the job.
    Deleted,
}

impl From<DarkBound> for UncountedBound {
    fn from(bound: DarkBound) -> Self {
        match bound {
            DarkBound::Head => Self::Head,
            DarkBound::Clock => Self::Clock,
            DarkBound::ClockBefore => Self::ClockBefore,
            DarkBound::Deleted => Self::Deleted,
        }
    }
}

/// The past UTC days whose daily lists are not written yet.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ListsOwedHealth {
    /// How many days.
    pub days: u32,
    /// The start of the first of them, in milliseconds since the Unix epoch.
    pub first_day: i64,
    /// A purge of a redaction holds them back until its job ends.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(value_type = Option<bool>, nullable = false)]
    pub held: bool,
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
    /// The folder of the tree of the log: `telemetry` in the state root, or `telemetry-<id>` in
    /// the runtime root. A path of this server for a person to read, not for a program to parse.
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

/// Why the log lacks room. With `log_room`, the reason of this build: questions drop and count
/// while its input is refused or a seal of its counts waits, on the disk and in memory. Where only
/// the daily lists found no room, the rows go on.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TelemetryFull {
    pub reason: FullReason,
    /// What the log found, for a person.
    pub problem: String,
}

/// Why the log lacks room. The set is closed. This build sets `log_room` alone: the other words
/// are those of the store of an earlier build, in memory.
/// A client that meets a word that it does not know, from a later build, shows it as other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FullReason {
    /// The store of before, with what a checkpoint owed, would pass `telemetry_memory_mib`. No
    /// build gives it now.
    Allowance,
    /// The tmpfs had less free room than a write of the store of before needed. No build gives it
    /// now.
    Mount,
    /// SQLite found the tmpfs of the store of before full. No build gives it now.
    Sqlite,
    /// A checkpoint of the store of before failed, and its write-ahead log kept its room. No build
    /// gives it now.
    Checkpoint,
    /// The log refuses its input for room, its start waits for room, or the last close of its
    /// counts found no room for a seal or for daily lists. Questions drop and count while the
    /// input is refused or a seal waits. Where only the daily lists found no room, the rows go on.
    /// The only reason that this build sets.
    LogRoom,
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
    /// Where the state is `left`: how many names are there, each file of a tree of the log
    /// with its path. The warning of the log names the first 64 of them and counts the rest.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub files: Option<u64>,
    /// Where the state is `left`: the octets that its regular files of this user take.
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
                files: Some(left.count),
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

/// The words of `full` where the flow says that the log has no room.
const LOG_ROOM: &str = "the query log has no room: it refuses its input, its start waits for \
                        room, or the last close of its counts found no room for a seal or for \
                        daily lists. Questions drop and count while the input is refused or a \
                        seal waits. Where only the daily lists found no room, the rows go on";

/// Whole seconds of `age`.
fn seconds(age: std::time::Duration) -> u64 {
    age.as_secs()
}

impl TelemetryHealth {
    /// The field for `node` of the running revision, the reports of its store and the health of
    /// its flow where one runs, read in one step ([`query_log::LogStore::reports`]).
    pub(crate) fn of(node: &settings::Node, reports: &Reports, health: Option<&Health>) -> Self {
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
            full: match (health, reports.full.as_ref()) {
                (Some(health), _) if health.full => Some(TelemetryFull {
                    reason: FullReason::LogRoom,
                    problem: String::from(LOG_ROOM),
                }),
                (_, full) => full.map(|full| TelemetryFull {
                    reason: full.into(),
                    problem: full.to_string(),
                }),
            },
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
            retention: health
                .and_then(|health| health.retention)
                .map(|retained| RetentionHealth {
                    bound: retained.bound.into(),
                    oldest: retained.oldest_at,
                }),
            damaged: health.map_or_else(Vec::new, |health| {
                health.damaged.iter().map(DamagedHealth::from).collect()
            }),
            damaged_more: health
                .and_then(|health| health.damaged_more)
                .map(|more| DamagedMore {
                    count: more.count,
                    may_repeat: more.may_repeat,
                }),
            set_aside: health.map_or_else(Vec::new, |health| {
                health.set_aside.iter().map(SetAsideHealth::from).collect()
            }),
            set_aside_room: health
                .and_then(|health| health.set_aside_room.as_ref())
                .map(SetAsideRoomHealth::from),
            uncounted: health.and_then(|health| health.uncounted).map(|uncounted| {
                UncountedHealth {
                    from: uncounted.from,
                    through: uncounted.through,
                    questions: uncounted.questions,
                    bound: uncounted.bound.into(),
                }
            }),
            writes_behind: health.and_then(|health| health.writes_behind).map(seconds),
            writes_stopped: health
                .and_then(|health| health.writes_stopped.clone())
                .map(|problem| TelemetryProblem { problem }),
            lag: health.and_then(|health| health.lag).map(seconds),
            lists_owed: health
                .and_then(|health| health.lists_owed)
                .map(|owed| ListsOwedHealth {
                    days: owed.days,
                    first_day: owed.first_day,
                    held: owed.held,
                }),
            redaction_waits: health
                .and_then(|health| health.redaction_waits.clone())
                .map(|problem| TelemetryProblem { problem }),
            redaction_stopped: health
                .and_then(|health| health.redaction_stopped.clone())
                .map(|problem| TelemetryProblem { problem }),
            redaction_restarts: health.and_then(|health| health.redaction_restarts),
            rollups_waits: health
                .and_then(|health| health.rollups_waits.clone())
                .map(|problem| TelemetryProblem { problem }),
            rollups_stopped: health
                .and_then(|health| health.rollups_stopped.clone())
                .map(|problem| TelemetryProblem { problem }),
            rollups_from: health
                .and_then(|health| health.rollups_from)
                .map(|(year, month)| format!("{year:04}-{month:02}")),
        }
    }
}
