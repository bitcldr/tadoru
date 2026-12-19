//! The part `serials` of the state file `state.sqlite`: the serial witness of the zones.
//!
//! A row per apex holds F, the first serial that the apex served, W, the last one, and the digest
//! of the records served with W. The store row holds the lineage of the file and the mark of a lost
//! history. The part belongs to this node and is not replicated. `config` is its one writer.
//!
//! The judgment lives in `zone::Witnessed`. This store holds the rules a second time, below every
//! writer: each write names its kind, and only the changes of the table of transitions pass. So a
//! writer that passes a wrong row fails here, before its source, rather than writing a row that
//! goes back. This store knows little of DNS: an apex is the octets of a lowercased name, and a
//! serial is a `dns_proto::Serial` compared by `Serial::is_ahead_of`, the one rule of RFC 1982 in
//! the server. A read holds each row to the bound, so a row past it reads as damaged and never as
//! absent. A row whose apex is no lowercased name fails the read of the whole file, because it can
//! hide the row of a name.
//!
//! The table `quarantine` holds the deadline of each apex after a new history, before IXFR sends
//! differences of it again. Each audited command writes it in the transaction of its
//! rows.
//!
//! One writer. `synchronous=FULL`, because a lost write here is a serial that can go back.

use std::path::{Path, PathBuf};
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use rusqlite::{Connection, OptionalExtension as _, Transaction, params};
use sqlite_base::part::Part;

use crate::error::StoreError;
use crate::open::Migration;
use crate::part_lock::{PartLock, Taken};
use sqlite_base::write::WriteQueue;

mod applied;
mod audit;
mod intent;
mod merge;
mod old_serials;
mod pending;
mod quarantine;
mod restore;
mod start;
mod uncovered;

/// The names of the metrics of this store, the part `serials`.
/// They follow the rule
/// that `pipeline::telemetry` sets, and `telemetry_tests.rs` holds them to it.
pub mod names {
    /// Each write of the serial witness that failed: a batch of a writer or of an audited command
    /// that did not commit, or that gave an error after its commit.
    pub const WITNESS_FAILURES: &str = "dns_zone_witness_failures_total";
    /// The time of each write of the serial witness that reaches its commit, in seconds, from the
    /// start of its transaction to the end of its commit, the sync included.
    pub const WITNESS_SYNC: &str = "dns_zone_witness_sync_seconds";
    /// The bucket edges of [`WITNESS_SYNC`], in seconds: a sync of a flash disk takes about a
    /// millisecond, and one of a busy disk or an SD card can take seconds.
    pub const WITNESS_SYNC_BUCKETS: &[f64] = &[
        0.000_5, 0.001, 0.002_5, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
    ];
    /// The rows of the serial witness, past the bound included, at its last read or write.
    pub const WITNESS_ROWS: &str = "dns_zone_witness_rows";
}

pub use intent::{
    IntendedQuarantine, IntendedRow, IntentVersion, QuarantineContent, WitnessCommandKind,
    WitnessContent, WitnessIntent, new_command_id,
};
pub use merge::{MergeKind, MergedRow, WitnessMerge};
pub use old_serials::OldSerials;
use quarantine::OldWrite;
pub use quarantine::{MAX_QUARANTINE_ROWS, QuarantineRow, UNKNOWN_EXPIRE};
pub use restore::WitnessHere;
pub(crate) use start::schema_stands;
pub use start::{WitnessFound, WitnessLook, WitnessStart};

#[cfg(any(test, all(feature = "test-support", debug_assertions)))]
pub use applied::fail_next_settle_for_tests;
pub use applied::{
    APPLIED_KEEP_SECONDS, AppliedCommand, AppliedEntry, AppliedState, MAX_APPLIED,
    MAX_RESTORED_APPLIED,
};
pub(crate) use audit::summary;
pub use audit::{
    AuditState, MAX_SUMMARY, SettledCommand, WitnessAudit, settle_of,
    settle_restored_witness_commands, settle_witness_commands, settle_witness_commands_into,
};

/// How many rows the witness holds. A row stays after its zone goes, so a zone made again at the
/// apex counts from it. A row is about 120 octets. The quarantine has a limit of its own
/// ([`MAX_QUARANTINE_ROWS`]), so a reset of an apex with no zone frees a place here at once.
pub const MAX_WITNESS_ROWS: usize = 100_000;

/// The time that a mark of a spent history reads as where its column does not read as an integer.
/// The mark stands, so the zone stops, and the row reads, so no other apex loses its
/// history. No write uses this time: a writer marks at the time of its process.
pub const UNREAD_SPENT_AT: i64 = 0;

#[cfg(any(test, all(feature = "test-support", debug_assertions)))]
thread_local! {
    /// The writes of the zones of a whole set that this thread asked for.
    static WHOLE_SET_WRITES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many times this thread called [`SerialWitness::record_long`], so a test of `config` proves
/// that the seed and the gates take the long slot. It builds as
/// [`SerialWitness::fail_next_write`] does.
#[cfg(any(test, all(feature = "test-support", debug_assertions)))]
#[must_use]
pub fn whole_set_writes_for_tests() -> usize {
    WHOLE_SET_WRITES.with(std::cell::Cell::get)
}

/// The twin of [`whole_set_writes_for_tests`], as for the hook of a failed write.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn whole_set_writes_for_tests() {}

/// Every migration, in order. Append only; never edit one that has shipped.
pub(crate) const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        statements: "
        -- A row per apex, keyed by the apex, so a delete, a new id and a change of `name` all
        -- meet the same row. The bound of W from F is held by the code, on each write and each
        -- read, so a row past it reads as damaged rather than as absent.
        CREATE TABLE witness (
            -- The apex in lowercased wire form.
            apex           BLOB    PRIMARY KEY,
            -- The apex as text, for a person.
            name           TEXT    NOT NULL,
            first          INTEGER NOT NULL CHECK (first BETWEEN 0 AND 4294967295),
            serial         INTEGER NOT NULL CHECK (serial BETWEEN 0 AND 4294967295),
            -- 32 octets, or NULL for a row that `raise` wrote.
            digest         BLOB    CHECK (digest IS NULL OR length(digest) = 32),
            digest_version INTEGER NOT NULL CHECK (digest_version BETWEEN 0 AND 65535),
            state          TEXT    NOT NULL CHECK (state IN ('served', 'fenced')),
            -- The id of the zone that served it last, for a person.
            zone_id        TEXT,
            -- Seconds since 1970, for a person.
            served_at      INTEGER NOT NULL
        ) STRICT;

        -- One row. The lineage tells this file from one made again after a loss, and `history_lost`
        -- stays set for good once a loss is found.
        CREATE TABLE store (
            one          INTEGER PRIMARY KEY CHECK (one = 1),
            made_at      INTEGER NOT NULL,
            lineage      BLOB    NOT NULL CHECK (length(lineage) = 16),
            history_lost INTEGER
        ) STRICT;

        -- The store row comes in the transaction of the tables, so no file holds the tables
        -- without it. `randomblob` takes its octets from the randomness of the operating system.
        INSERT INTO store (one, made_at, lineage, history_lost)
            VALUES (1, unixepoch(), randomblob(16), NULL);
    ",
    },
    // The entries of the audited commands.
    Migration {
        version: 2,
        statements: applied::MIGRATION_2,
    },
    // The largest EXPIRE served, and the deadline of an apex after a new history.
    Migration {
        version: 3,
        statements: quarantine::MIGRATION_3,
    },
    // The mark of a history that a journal writer found spent.
    Migration {
        version: 4,
        statements: "
        -- Seconds since 1970 when a journal writer found no next serial inside the bound, or
        -- NULL. Only a write of the kind `spend` sets it, and a reset clears it.
        ALTER TABLE witness ADD COLUMN spent_at INTEGER CHECK (spent_at IS NULL OR spent_at >= 0);
    ",
    },
    // The apexes whose old serials no quarantine row holds.
    Migration {
        version: 5,
        statements: uncovered::MIGRATION_5,
    },
    // The old serials of each quarantine row.
    Migration {
        version: 6,
        statements: quarantine::MIGRATION_6,
    },
    // The apexes whose copy of a secondary is in a rekey that its batch has not written yet.
    Migration {
        version: 7,
        statements: pending::MIGRATION_7,
    },
];

/// Whether a row says what this node served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessState {
    /// The row says what this node served.
    Served,
    /// The row came from an archive onto a node with no witness of its own, or two histories of
    /// the apex met in a restore. The zone stops until `accept`, `raise` or `reset` names it.
    Fenced,
}

impl WitnessState {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Served => "served",
            Self::Fenced => "fenced",
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        match label {
            "served" => Some(Self::Served),
            "fenced" => Some(Self::Fenced),
            _ => None,
        }
    }
}

/// What the witness holds for one apex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessRow {
    /// The apex in lowercased wire form: labels, each after its length, and the root octet. The
    /// store writes the text of the column `name` from it, for a person.
    pub apex: Vec<u8>,
    /// F, the first serial of the history of the apex.
    pub first: Serial,
    /// W, the last serial that the apex served. It lies less than 2^31 ahead of F.
    pub serial: Serial,
    /// The digest of the records served with W, or `None` for a row that `raise` wrote.
    pub digest: Option<[u8; 32]>,
    /// The version of the rules of the digest.
    pub digest_version: u16,
    pub state: WitnessState,
    /// The id of the zone that served W, for a person.
    pub zone_id: Option<String>,
    /// When W served, in seconds since 1970, for a person.
    pub served_at: UnixSeconds,
    /// The largest SOA EXPIRE that the apex served, in seconds, or `None` for a row from before
    /// migration 3 that no serve raised since. No write lowers it: the store keeps the larger of
    /// the stored value and the value of a write. A serve carries the EXPIRE of the SOA that it
    /// serves.
    pub max_expire: Option<u32>,
    /// When a journal writer found the history of the apex spent, in seconds since 1970: no
    /// serial lies one step past W inside the bound. The store keeps it: a write of
    /// `serve`, `accept` or `raise` keeps the stored mark where W stays and drops it where W
    /// moves, whatever the row of the write says. Only a [`WitnessWrite::Spend`] sets it, a
    /// [`WitnessWrite::Import`] carries it with its W, and a reset clears it. A row with a mark
    /// and room for a next serial is one that only a hand edit makes.
    pub spent_at: Option<UnixSeconds>,
}

/// A stored row whose W lies at or past the bound from its F. No write makes one, so it is
/// damaged, and the zone of its apex stops with `witness-bound` until a reset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PastBoundRow {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub first: Serial,
    pub serial: Serial,
}

/// Every row of the witness, in the order of the apex: the good ones, those past the bound, and
/// the quarantine rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WitnessRows {
    pub rows: Vec<WitnessRow>,
    pub past_bound: Vec<PastBoundRow>,
    /// The deadline of each apex before IXFR sends differences again, with or without a row of
    /// the witness.
    pub quarantine: Vec<QuarantineRow>,
    /// Each apex whose old serials no quarantine row holds, in order: the table `uncovered`.
    /// A restore merges them, and a reset of such an apex counts every serial.
    pub uncovered: Vec<Vec<u8>>,
    /// Each apex whose copy of a secondary is in a rekey that its batch has not written yet, in
    /// order: the table `rekey_pending`. A start holds the copy of such an apex with no key. A
    /// restore takes none of an archive: the marks name copies of this node.
    pub rekey_pending: Vec<Vec<u8>>,
}

/// The store row of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessFile {
    /// When the file was made, in seconds since 1970.
    pub made_at: UnixSeconds,
    /// 16 random octets, made with the file.
    pub lineage: [u8; 16],
    /// When a loss of the witness was found, in seconds since 1970, or `None`.
    pub history_lost: Option<UnixSeconds>,
}

/// One write of a batch, named by its kind of the table of transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessWrite {
    /// A writer, or a start, serves the row: a new row with F and W at its serial, or W ahead of
    /// the old W inside the bound, or W equal with an equal digest of the same version. Its
    /// `max_expire` is the EXPIRE of the SOA that it serves, and the row keeps the larger of that
    /// and the one stored.
    Serve(WitnessRow),
    /// The first start of the witness serves the row of a zone that served before the witness
    /// existed, by the rules of [`WitnessWrite::Serve`], and marks its apex uncovered: the zone
    /// served serials before it that no row holds.
    Seed(WitnessRow),
    /// A restore merges the row ([`SerialWitness::merge`] computes it). F never changes, W never
    /// goes back, a `Fenced` row stays `Fenced`, and at an equal W the digest and its version
    /// stay. In a store with a lost history, each row that the import adds or changes is `Fenced`.
    /// The row keeps the larger `max_expire` of the two.
    Import(WitnessRow),
    /// `accept` writes the row of a zone that serves now, from its serial and its digest: a new
    /// row with F and W at the serial, or W ahead of the old W inside the bound, or W equal with an
    /// equal digest of the same version. F never changes, and the row becomes `Served`. `head` is
    /// the freeze of the zone: frozen at H, W stays less than 2^31 - 1 ahead of H, and a new row
    /// takes H itself. `stated_expire` is the largest EXPIRE that a secondary can hold, as the
    /// operator states it with `--max-expire`: the quarantine row holds it, and its deadline counts
    /// it. The row keeps the largest EXPIRE that it served, so `row.max_expire` is
    /// `None`, which keeps it, or the stored one, and a row that holds none needs a stated EXPIRE.
    /// An audited command writes it ([`SerialWitness::record_command`]).
    Accept {
        row: WitnessRow,
        head: FreezeHead,
        stated_expire: Option<u32>,
    },
    /// `raise` writes a serial and no digest: a new row with F and W at the serial, or W ahead of
    /// the old W with W plus 1 still inside the bound, so the move past W has room. F never
    /// changes, and the row becomes `Served`. `head`, `stated_expire` and `row.max_expire` are as
    /// for `accept`. `stated_old` is the arc of every serial that a secondary of the apex can still
    /// hold, as the operator states it with `--old-serials`: the quarantine row holds it in place
    /// of its arc, and `None` writes every serial. An audited command writes it.
    Raise {
        row: WitnessRow,
        head: FreezeHead,
        stated_expire: Option<u32>,
        stated_old: Option<OldSerials>,
    },
    /// `reset` of an apex with a zone: F becomes W, and the row becomes `Served`. An audited
    /// command writes it.
    Reset { apex: Vec<u8> },
    /// `reset` of an apex with no zone: the row goes, and its place with it, and its quarantine row
    /// stays, so a zone made again at the apex still waits for the deadline. An audited command
    /// writes it.
    Forget { apex: Vec<u8> },
    /// A journal writer found no serial one step past W inside the bound, at `at`: the
    /// mark of a spent history. Only a row whose W plus 1 passes the bound takes it, and a mark
    /// that stands keeps its first time.
    Spend { apex: Vec<u8>, at: UnixSeconds },
    /// The load of the copy of a secondary at W writes the digest of the copy into a row that
    /// cannot compare it: a row with no digest, which `raise` wrote, or a row with a digest of
    /// another version of the rules. F, W and the state stay, and the row takes the digest, its
    /// version and the larger EXPIRE, as a serve does. A row with a digest of the version of the
    /// write refuses it: that row compares, so a serve at its digest is the one write it takes.
    AdoptDigest(WitnessRow),
    /// The first whole copy of a secondary under a TSIG key of the primaries that did not sign
    /// the copy before: the copy that the row covered came unsigned or under another key, so its
    /// history proves nothing. The row moves to the serial and the digest of the signed copy, also
    /// behind W or at W with another digest, and F becomes that serial. Where F moves, the batch
    /// writes the quarantine row of the old serials of the row, from the old F to the old W, so no
    /// IXFR answer sends a difference across the change. A fenced row refuses it, and so does a
    /// store whose history is lost where it holds no row.
    Rekey(WitnessRow),
    /// The load of a rekey marks its apex before it puts its copy in place, so a start after a
    /// crash before the batch of the rekey tells that the copy on the disk proves nothing yet. The
    /// batch of the rekey takes the mark out ([`WitnessWrite::Rekey`]). It writes no witness row.
    RekeyPending { apex: Vec<u8> },
    /// The load of a zone whose copy the key did not sign yet takes the mark of its apex out, in
    /// the batch of the row that it writes, or in a batch of its own where it writes none. So a
    /// copy that a later whole transfer proved holds no mark. It writes no witness row.
    RekeyCleared { apex: Vec<u8> },
}

impl WitnessWrite {
    fn kind(&self) -> &'static str {
        match self {
            Self::Serve(_) => "serve",
            Self::Seed(_) => "seed",
            Self::Import(_) => "import",
            Self::Accept { .. } => "accept",
            Self::Raise { .. } => "raise",
            Self::Reset { .. } | Self::Forget { .. } => "reset",
            Self::Spend { .. } => "spend",
            Self::AdoptDigest(_) => "adopt-digest",
            Self::Rekey(_) => "rekey",
            Self::RekeyPending { .. } => "rekey-pending",
            Self::RekeyCleared { .. } => "rekey-cleared",
        }
    }

    /// The audited command that writes it, with its entry in `applied`, or `None` for a write of
    /// a writer or a restore.
    fn command_kind(&self) -> Option<WitnessCommandKind> {
        match self {
            Self::Serve(_)
            | Self::Seed(_)
            | Self::Import(_)
            | Self::Spend { .. }
            | Self::AdoptDigest(_)
            | Self::Rekey(_)
            | Self::RekeyPending { .. }
            | Self::RekeyCleared { .. } => None,
            Self::Accept { .. } => Some(WitnessCommandKind::Accept),
            Self::Raise { .. } => Some(WitnessCommandKind::Raise),
            Self::Reset { .. } | Self::Forget { .. } => Some(WitnessCommandKind::Reset),
        }
    }

    /// The EXPIRE that the operator states for the deadline, where the kind takes one.
    fn stated_expire(&self) -> Option<u32> {
        match self {
            Self::Accept { stated_expire, .. } | Self::Raise { stated_expire, .. } => {
                *stated_expire
            }
            Self::Serve(_)
            | Self::Seed(_)
            | Self::Import(_)
            | Self::Reset { .. }
            | Self::Forget { .. }
            | Self::Spend { .. }
            | Self::AdoptDigest(_)
            | Self::Rekey(_)
            | Self::RekeyPending { .. }
            | Self::RekeyCleared { .. } => None,
        }
    }

    /// The arc of old serials that the command states, or `None`.
    fn stated_old(&self) -> Option<OldSerials> {
        match self {
            Self::Raise { stated_old, .. } => *stated_old,
            _ => None,
        }
    }

    /// How the command writes the old serials of the quarantine row of its apex, where `old` is the
    /// row before it and `covered` says whether the apex is out of the table `uncovered`.
    /// A reset of a covered `Served` row takes its first and its last serial
    /// with the arc that stands, and of any other row every serial. `accept`, and `raise` with no
    /// statement, write every serial: their row lifts a fence or a lost history, whose old serials
    /// this node does not know. A statement writes its arc.
    fn old_serials(&self, old: Option<&WitnessRow>, covered: bool) -> OldWrite {
        match self {
            Self::Reset { .. } | Self::Forget { .. } => match old {
                Some(row) if covered && row.state == WitnessState::Served => {
                    OldWrite::Take(OldSerials::new(row.first, row.serial))
                }
                _ => OldWrite::Take(OldSerials::EVERY),
            },
            Self::Raise { stated_old, .. } => {
                OldWrite::Replace(stated_old.unwrap_or(OldSerials::EVERY))
            }
            Self::Accept { .. }
            | Self::Serve(_)
            | Self::Seed(_)
            | Self::Import(_)
            | Self::Spend { .. }
            | Self::AdoptDigest(_)
            | Self::Rekey(_)
            | Self::RekeyPending { .. }
            | Self::RekeyCleared { .. } => OldWrite::Replace(OldSerials::EVERY),
        }
    }

    fn apex(&self) -> &[u8] {
        match self {
            Self::Serve(row)
            | Self::Seed(row)
            | Self::Import(row)
            | Self::Accept { row, .. }
            | Self::Raise { row, .. }
            | Self::AdoptDigest(row)
            | Self::Rekey(row) => &row.apex,
            Self::Reset { apex }
            | Self::Forget { apex }
            | Self::Spend { apex, .. }
            | Self::RekeyPending { apex }
            | Self::RekeyCleared { apex } => apex,
        }
    }
}

/// The freeze of the zone of an `accept` or a `raise`, as the command reads it from its journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreezeHead {
    /// The zone is not frozen, and its freeze state is certain.
    NotFrozen,
    /// The zone is frozen or `freeze-uncertain`, and H, the serial at the head of its journal,
    /// reads.
    FrozenAt(Serial),
    /// The zone is `freeze-uncertain`, and the head of its journal does not read. Each write is
    /// refused.
    Unknown,
}

/// What a batch is: the writes of a writer or a restore, the step 2 of an audited command, or the
/// read of the intent of a command, which keeps nothing.
#[derive(Clone, Copy)]
enum Batch<'a> {
    Writer,
    Command(&'a AppliedCommand, UnixSeconds),
    Intent(WitnessCommandKind, UnixSeconds),
}

/// The serial witness: one row per apex, and the store row.
#[derive(Debug)]
pub struct SerialWitness {
    /// One connection behind its mutex rather than a pool, as for the other stores: one writer,
    /// short operations.
    connection: PartLock,
    path: PathBuf,
    /// The seam of a failed write: the next [`SerialWitness::record`] fails before its commit. A
    /// test of this crate and of `config` reaches the refusal of a failed write through it on every
    /// platform, as root too.
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    fail_next: std::sync::atomic::AtomicBool,
    /// The seam of a write that fails after its commit, as a failed sync can: the next
    /// [`SerialWitness::record`] commits and then gives an error, so a test of `config` meets a
    /// write whose rows are on the disk though the caller was told that it failed.
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    fail_after_commit: std::sync::atomic::AtomicBool,
    /// The seam of a read that fails: the next [`SerialWitness::read_all`] fails, so a test of
    /// `config` meets a failed write whose rows do not read back after it.
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    fail_read: std::sync::atomic::AtomicBool,
}

impl SerialWitness {
    /// Open the part `serials` of the state file under the state root for the server, whose writes
    /// go through the write queue of the process, each by its own deadline. The open migrates a
    /// part of an older build, and makes the part where the file holds none, so only the step of
    /// the state file calls it at a start, after its decision, and a caller with the server stopped
    /// only after [`SerialWitness::look`] found the part ([`SerialWitness::open_existing`]).
    /// Migration 1 makes the store row with the tables, so a part that has its schema and no store
    /// row lost it, and is refused.
    pub(crate) fn open(state_root: &Path) -> Result<Self, StoreError> {
        let path = crate::state_file::file_in(state_root);
        #[cfg(test)]
        crate::state_file::count_a_writer_open();
        let connection = sqlite_base::part::open_part(
            state_root,
            Part::Serials,
            MIGRATIONS,
            sqlite_base::part::Busy::Handled,
        )?;
        if read_file(&connection)?.is_none() {
            return Err(StoreError::unreadable(
                "store",
                "1",
                "no row, though the part holds its schema: the mark of a lost history and the \
                 lineage of the witness are gone",
            ));
        }
        Ok(Self::of_connection(connection, path))
    }

    /// Open the part `serials` that a start made, for a command with the server stopped. It looks
    /// first with [`SerialWitness::look`], which writes no page, and opens the part as a writer only
    /// where it stands, at the build or below. So no command ever makes the part.
    ///
    /// # Errors
    ///
    /// [`StoreError::Refused`] where no part stands, where side files alone stand, or where the
    /// part does not read: a start decides each of those. The errors of the look and of the open.
    pub fn open_existing(state_root: &Path) -> Result<Self, StoreError> {
        match Self::look(state_root)? {
            WitnessLook::Store { .. } | WitnessLook::Older { .. } => Self::open(state_root),
            WitnessLook::Absent | WitnessLook::Orphans => Err(StoreError::Refused {
                problem: String::from(
                    "the state file holds no serial witness: start the server once, which makes it",
                ),
            }),
            WitnessLook::Damaged { problem } => Err(StoreError::Refused {
                problem: format!(
                    "the serial witness does not read: {problem}. Start the server once, which \
                     makes it again with the mark of a lost history"
                ),
            }),
        }
    }

    /// The store over `connection`, the database at `path`.
    fn of_connection(connection: Connection, path: PathBuf) -> Self {
        Self {
            connection: PartLock::new(Part::Serials, connection),
            path,
            #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
            fail_next: std::sync::atomic::AtomicBool::new(false),
            #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
            fail_after_commit: std::sync::atomic::AtomicBool::new(false),
            #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
            fail_read: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The store row: the lineage and the mark of a lost history.
    pub fn file(&self) -> Result<WitnessFile, StoreError> {
        let connection = self.lock();
        read_file(&connection)?.ok_or_else(|| StoreError::unreadable("store", "1", "no row"))
    }

    /// Every row, in the order of the apex, and every quarantine row, from one snapshot. A row
    /// past the bound goes in [`WitnessRows::past_bound`], so the other rows still read and the
    /// zone of that apex alone stops.
    ///
    /// It reads [`MAX_WITNESS_ROWS`] rows of each table at most, the limit of every write, and one
    /// more to find a file past it. So a file that a hand edit filled costs no more memory than a
    /// full one.
    ///
    /// # Errors
    ///
    /// [`StoreError::Unreadable`] for a row of either table whose apex is no lowercased name in
    /// wire form, or whose columns do not read. Such a row can stand for the row of a name, so the
    /// whole file does not read. The same for a table of more rows than the limit, which no write
    /// makes.
    /// The quarantine row of `apex`, in lowercased wire form, or `None`: the row that a write of a
    /// rekey left, which the manager keeps as the whole-zone time of the apex.
    ///
    /// # Errors
    ///
    /// A read that failed, or a row that does not read.
    pub fn quarantine_of(&self, apex: &[u8]) -> Result<Option<QuarantineRow>, StoreError> {
        #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
        if self
            .fail_read
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::failed(
                "reading the quarantine",
                &"the test seam failed this read",
            ));
        }
        let mut connection = self.lock();
        let transaction = connection
            .transaction()
            .map_err(|error| StoreError::failed("beginning a transaction", &error))?;
        quarantine::stored(&transaction, apex)
    }

    pub fn read_all(&self) -> Result<WitnessRows, StoreError> {
        #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
        if self
            .fail_read
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::failed(
                "reading the serial witness",
                &"the test seam failed this read",
            ));
        }
        let mut connection = self.lock();
        let connection = connection
            .transaction()
            .map_err(|error| StoreError::failed("beginning a transaction", &error))?;
        let read = read_rows(&connection)?;
        set_rows(read.rows.len() + read.past_bound.len());
        Ok(read)
    }

    /// Write `writes` in one transaction: each one whole, or none of them. Each write is held to
    /// the table of transitions against the row as the batch leaves it so far, and the batch to
    /// [`MAX_WITNESS_ROWS`].
    ///
    /// # Errors
    ///
    /// [`StoreError::WitnessRefused`] for a change that the table does not allow,
    /// [`StoreError::WitnessPastBound`] for a stored row past the bound that a write other than a
    /// reset meets, and [`StoreError::WitnessFull`] for a batch that adds a row past the limit.
    pub fn record(&self, writes: &[WitnessWrite]) -> Result<(), StoreError> {
        counted(self.write_batch(Batch::Writer, writes, Length::Short)).map(|_| ())
    }

    /// [`SerialWitness::record`] as a long write of the write queue of the process: the writes of
    /// the zones of a whole set at once, the seed of a first start and the gates of a start and of
    /// a generation, each with a row at most for each zone that the operator writes. It takes the
    /// long slot first, so every short write of the server passes in the gap after it, and two of
    /// them never follow each other at once. It stays one transaction: each write whole, or none of them.
    ///
    /// # Errors
    ///
    /// As [`SerialWitness::record`].
    pub fn record_long(&self, writes: &[WitnessWrite]) -> Result<(), StoreError> {
        #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
        WHOLE_SET_WRITES.with(|count| count.set(count.get() + 1));
        counted(self.write_batch(Batch::Writer, writes, Length::Long)).map(|_| ())
    }

    /// Write the rows of the audited command `command`, `writes`, with its entry in `applied`, in
    /// one transaction (step 2 of the audit). Each write is of the kind of the command. The entry
    /// opens at `now`. Before it, the batch prunes `applied`, and where the table is full, the
    /// oldest settled entries give way. The batch prunes the quarantine rows whose deadline passed
    /// too. Then the batch computes the intent from the rows that it meets and writes, and refuses
    /// it where its fingerprint is not the fingerprint of the audit row. The audit row of the
    /// command settles the entry later ([`SerialWitness::settle_applied`]).
    ///
    /// Each apex whose row a write adds, changes or deletes gets its quarantine row in the same
    /// transaction: no difference before `now` plus the largest of the EXPIRE of the
    /// row, the stated EXPIRE of the write and the EXPIRE of a quarantine row that stands, or plus
    /// [`UNKNOWN_EXPIRE`] where none holds one. A quarantine row that stands keeps the later
    /// deadline and the larger EXPIRE. The intent is of version 2, so its fingerprint covers the
    /// quarantine row and the stated EXPIRE: a quarantine row that changed since step 1 refuses
    /// the batch.
    ///
    /// # Errors
    ///
    /// The errors of [`SerialWitness::record`], and [`StoreError::WitnessLineage`] where the store
    /// has another lineage than the command recorded, [`StoreError::WitnessHistoryChanged`] where
    /// its mark of a lost history changed since, [`StoreError::WitnessCommandOpen`] where an entry
    /// of another command is open, [`StoreError::WitnessCommandTaken`] for an id that `applied`
    /// holds, and [`StoreError::WitnessIntentMismatch`] for rows that are not the rows of the
    /// fingerprint, and [`StoreError::QuarantineFull`] for a new quarantine row past
    /// [`MAX_QUARANTINE_ROWS`]. Each writes nothing.
    pub fn record_command(
        &self,
        command: &AppliedCommand,
        writes: &[WitnessWrite],
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        counted(self.write_batch(Batch::Command(command, now), writes, Length::Short)).map(|_| ())
    }

    /// The intent of `writes` as a command of kind `kind` at `now`, from a transaction that is
    /// rolled back.
    fn intend(
        &self,
        kind: WitnessCommandKind,
        writes: &[WitnessWrite],
        now: UnixSeconds,
    ) -> Result<WitnessIntent, StoreError> {
        self.write_batch(Batch::Intent(kind, now), writes, Length::Short)?
            .ok_or_else(|| StoreError::failed("reading an intent", &"no intent"))
    }

    /// The transaction of [`SerialWitness::record`], of [`SerialWitness::record_command`] and of
    /// [`SerialWitness::intent_of`], one write of `length` in the write queue of the process. It
    /// gives the intent of a batch of a command. The read of an intent runs in a savepoint that
    /// rolls back, so it keeps nothing. A batch that reaches its commit records its time in
    /// [`names::WITNESS_SYNC`], from its first statement to the end of its commit, and one that
    /// commits sets [`names::WITNESS_ROWS`].
    fn write_batch(
        &self,
        batch: Batch<'_>,
        writes: &[WitnessWrite],
        length: Length,
    ) -> Result<Option<WitnessIntent>, StoreError> {
        // The seam is spent by this batch, whatever it does. The read of an intent writes nothing,
        // so it leaves the seam for the next write.
        #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
        let fail = match batch {
            Batch::Intent(..) => false,
            Batch::Writer | Batch::Command(..) => self
                .fail_next
                .swap(false, std::sync::atomic::Ordering::SeqCst),
        };
        let begun = std::cell::Cell::new(None);
        let reached = std::cell::Cell::new(false);
        let written = self.queued(length, |transaction| {
            begun.set(Some(std::time::Instant::now()));
            // An intent is read, and nothing of it is kept.
            if let Batch::Intent(..) = batch {
                return rolled_back(transaction, |transaction| {
                    Self::batched(transaction, batch, writes)
                })
                .map(|(intent, _)| (intent, None));
            }
            let (intent, rows) = Self::batched(transaction, batch, writes)?;
            if let (Batch::Command(command, _), Some(intent)) = (batch, &intent)
                && intent.fingerprint() != command.fingerprint
            {
                return Err(StoreError::WitnessIntentMismatch {
                    command: hex(&command.command),
                });
            }
            #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
            if fail {
                return Err(StoreError::failed(
                    "committing the serial witness",
                    &"the test seam failed this write",
                ));
            }
            reached.set(true);
            Ok((intent, Some(rows)))
        });
        if reached.get()
            && let Some(begun) = begun.get()
        {
            metrics::histogram!(names::WITNESS_SYNC).record(begun.elapsed().as_secs_f64());
        }
        let (intent, rows) = written?;
        if let Some(Ok(rows)) = rows {
            set_rows(rows);
        }
        // The seam fails a write after its commit. The read of an intent commits nothing, so it
        // leaves the seam for the next write.
        #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
        if matches!(batch, Batch::Writer | Batch::Command(..))
            && self
                .fail_after_commit
                .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::failed(
                "syncing the serial witness",
                &"the test seam failed this write after its commit",
            ));
        }
        Ok(intent)
    }

    /// The statements of one batch of [`SerialWitness::write_batch`] in `transaction`, up to its
    /// commit: the intent of a batch of a command, and the count of the rows after it, which the
    /// gauge takes where the batch commits.
    fn batched(
        transaction: &Transaction<'_>,
        batch: Batch<'_>,
        writes: &[WitnessWrite],
    ) -> Result<(Option<WitnessIntent>, rusqlite::Result<usize>), StoreError> {
        let file = read_file(transaction)?
            .ok_or_else(|| StoreError::unreadable("store", "1", "no row"))?;
        let lost = file.history_lost.is_some();
        let kind = match batch {
            Batch::Writer => None,
            Batch::Command(command, _) => Some(command.kind),
            Batch::Intent(kind, _) => Some(kind),
        };
        if let Some(write) = writes.iter().find(|write| write.command_kind() != kind) {
            return Err(StoreError::WitnessRefused {
                apex: apex_text(write.apex()).unwrap_or_default(),
                kind: write.kind(),
                problem: String::from(match (write.command_kind(), kind) {
                    (Some(_), None) => "an audited command writes it, with its entry in applied",
                    (None, _) => "a writer or a restore writes it, and no audited command",
                    _ => "a command writes the rows of its own kind alone",
                }),
            });
        }
        // A command, and the read of its intent, which is rolled back, prune the passed quarantine
        // rows first, so no passed row counts against the limit of the quarantine.
        let command = match batch {
            Batch::Writer => None,
            Batch::Command(command, now) => {
                applied::open_entry(transaction, &file, command, now)?;
                Some((command.command, now))
            }
            // The read of an intent keeps nothing, so its quarantine rows name no command.
            Batch::Intent(_, now) => Some(([0; 16], now)),
        };
        if let Some((_, now)) = command {
            quarantine::prune(transaction, now)?;
        }
        let mut added = false;
        let mut rows = Vec::new();
        for write in writes {
            let old = stored(transaction, write.apex())?;
            added |= apply(transaction, write, lost)?;
            if kind.is_none() {
                rekey_quarantine(transaction, write, old.as_ref())?;
                continue;
            }
            let new = stored(transaction, write.apex())?;
            let (old_content, new_content) = (
                old.as_ref().map(WitnessRow::content),
                new.as_ref().map(WitnessRow::content),
            );
            // A new history of the apex: each row that the command adds, changes or deletes.
            let mut written = None;
            if let Some((id, now)) = command
                && old_content != new_content
            {
                let counted = [old.as_ref(), new.as_ref()]
                    .into_iter()
                    .flatten()
                    .map(|row| row.max_expire)
                    .fold(write.stated_expire(), Option::max);
                let covered = !uncovered::is_uncovered(transaction, write.apex())?;
                let old_serials = write.old_serials(old.as_ref(), covered);
                let (old, new) =
                    quarantine::write(transaction, write.apex(), counted, old_serials, id, now)?;
                // The quarantine row holds what lies before the first serial of the apex now.
                uncovered::cover(transaction, write.apex())?;
                written = Some(IntendedQuarantine { old, new });
            }
            rows.push(IntendedRow {
                apex: write.apex().to_vec(),
                old: old_content,
                new: new_content,
                stated: write.stated_expire(),
                quarantine: written,
                stated_old: write.stated_old(),
            });
        }
        let intent = kind.map(|kind| WitnessIntent {
            kind,
            rows,
            version: IntentVersion::Three,
        });
        // Counted after every batch, as a reset deletes rows, so the gauge of the rows follows
        // each commit. A count that fails refuses a batch that adds a row alone, as before the
        // gauge: the limit needs it. For any other batch it leaves the gauge as it was.
        let rows = transaction
            .query_row("SELECT COUNT(*) FROM witness", [], |row| {
                row.get::<_, i64>(0)
            })
            .map(|rows| usize::try_from(rows).unwrap_or(usize::MAX));
        if added {
            let rows = rows
                .as_ref()
                .map_err(|error| StoreError::failed("counting the witness", error))?;
            if *rows > MAX_WITNESS_ROWS {
                return Err(StoreError::WitnessFull {
                    rows: *rows,
                    limit: MAX_WITNESS_ROWS,
                });
            }
        }
        Ok((intent, rows))
    }

    /// Make the next [`SerialWitness::record`] fail before its commit, so nothing of it is written.
    /// It builds for the tests of this crate, and with the feature `test-support` in a build with
    /// debug assertions alone, so no release build holds it, `--all-features` included.
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    pub fn fail_next_write(&self) {
        self.fail_next
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// A build without debug assertions holds no hook above. A twin of its name makes such a build
    /// fail to compile where the gate is lost.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn fail_next_write(&self) {}

    /// Make the next [`SerialWitness::record`] commit and then fail, as a sync that fails after a
    /// commit does: its rows are on the disk, and the caller hears of an error. It builds as
    /// [`SerialWitness::fail_next_write`] does.
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    pub fn fail_next_write_after_commit(&self) {
        self.fail_after_commit
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// The twin of [`SerialWitness::fail_next_write_after_commit`] for a build with no hook.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn fail_next_write_after_commit(&self) {}

    /// Make the next [`SerialWitness::read_all`] or [`SerialWitness::quarantine_of`] fail, as a
    /// read of a disk that fails does. It builds as [`SerialWitness::fail_next_write`] does.
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    pub fn fail_next_read(&self) {
        self.fail_read
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// The twin of [`SerialWitness::fail_next_read`] for a build with no hook.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn fail_next_read(&self) {}

    /// Write `row` as it is, with no rule of the table of transitions and no check of the bound,
    /// as a hand edit or a damaged write would leave it. No write of this store makes a row past
    /// the bound, so a test of `config` makes one here to show the stop of its zone. It builds as
    /// [`SerialWitness::fail_next_write`] does.
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    pub fn write_row_as_is(&self, row: &WitnessRow) -> Result<(), StoreError> {
        self.short(|transaction| upsert(transaction, row))
    }

    /// The twin of [`SerialWitness::write_row_as_is`], as for the hook above.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn write_row_as_is(&self) {}

    /// The connection, for a test that has to write an entry of `applied` that this API cannot:
    /// a table filled to its limit, or an entry whose fingerprint another intent gave. It builds
    /// as [`SerialWitness::fail_next_write`] does.
    ///
    /// A test can hold it beside the connection of another store of the same part, such as a
    /// second connection of the file that watches the writer lock, so it takes the mutex by the
    /// way in of a copy. A second take of the same store still panics.
    #[doc(hidden)]
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    pub fn lock_for_tests(&self) -> impl std::ops::DerefMut<Target = Connection> + '_ {
        self.connection.take_beside_a_copy()
    }

    /// The twin of [`SerialWitness::lock_for_tests`], as for the hook above.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn lock_for_tests(&self) {}

    /// The mutex of the part, for a read.
    fn lock(&self) -> Taken<'_> {
        self.connection.take()
    }

    /// Run `body` as one short write of the part, in the write queue of the process.
    fn short<T>(
        &self,
        body: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.queued(Length::Short, body)
    }

    /// Run `body` as one long write of the part, in the write queue of the process.
    fn long<T>(
        &self,
        body: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.queued(Length::Long, body)
    }

    /// Run `batch`, the deletes of a prune, [`PRUNE_BATCH`] at most, as long writes one after
    /// another until one deletes fewer, and give how many went in all. A batch that fails stops the
    /// prune, and the batches before it stay: a row that a prune deletes goes for good, so the next
    /// prune takes the rest.
    fn pruned(
        &self,
        batch: impl Fn(&Transaction<'_>, usize) -> Result<usize, StoreError>,
    ) -> Result<usize, StoreError> {
        let mut gone = 0_usize;
        loop {
            let went = self.long(|transaction| batch(transaction, PRUNE_BATCH))?;
            #[cfg(test)]
            tests::pruned_a_batch();
            gone = gone.saturating_add(went);
            if went < PRUNE_BATCH {
                return Ok(gone);
            }
        }
    }

    /// Run `body` as one write of `length` of the part, in the write queue of the process: a long
    /// write first takes the long slot, then each takes the mutex of the part by the deadline of
    /// the write, then its place in the queue, then one transaction that commits where `body`
    /// gives `Ok` and rolls back where it gives an error.
    fn queued<T>(
        &self,
        length: Length,
        body: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let body = |transaction: &Transaction<'_>| {
            #[cfg(test)]
            tests::began();
            body(transaction)
        };
        match length {
            Length::Short => {
                let ask = WriteQueue::of_the_process().ask();
                let mut connection = self.connection.take_by(ask.deadline())?;
                ask.write(&mut connection, body)
            }
            Length::Long => {
                let ask = WriteQueue::of_the_process().ask_long();
                let mut connection = self.connection.take_by(ask.deadline())?;
                ask.write(&mut connection, body)
            }
        }
    }
}

/// How a write of the witness runs in the write queue of the process. A write counts as long by
/// its kind, not by its hold: the writes of the zones of a whole set, a batch of a prune, and a
/// merge of a restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Length {
    Short,
    Long,
}

/// The rows that one write of a prune deletes at most, so no prune holds the write lock long.
const PRUNE_BATCH: usize = 10_000;

/// The name of the savepoint of [`rolled_back`].
const KEPT_NOTHING: &str = "kept_nothing";

/// The operation of a rollback of [`rolled_back`] that fails.
const UNDOING: &str = "rolling back a write that keeps nothing";

/// Run `body` in a savepoint of `transaction` that always rolls back, for a write whose answer is
/// read and never kept: the read of an intent and the preview of a merge. The answer of `body`
/// comes back once the savepoint rolled back. An error of `body` or of the rollback goes back to
/// the caller, so the write around it commits nothing. Where the rollback fails, its error comes
/// first, with the error of `body` where that failed too.
fn rolled_back<T>(
    transaction: &Transaction<'_>,
    body: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    transaction
        .execute_batch(&format!("SAVEPOINT {KEPT_NOTHING}"))
        .map_err(|error| StoreError::failed("beginning a write that keeps nothing", &error))?;
    let answer = body(transaction);
    let Err(undone) = undo(transaction) else {
        return answer;
    };
    let problem = match answer {
        Ok(_) => undone,
        Err(error) => format!("{undone}, after the write that it undoes failed: {error}"),
    };
    Err(StoreError::Failed {
        operation: UNDOING,
        problem,
    })
}

/// The rollback of the savepoint of [`rolled_back`], and its release, or the problem of either.
fn undo(transaction: &Transaction<'_>) -> Result<(), String> {
    #[cfg(test)]
    if tests::FAIL_UNDO.with(|fail| fail.replace(false)) {
        return Err(String::from("the test seam failed this rollback"));
    }
    transaction
        .execute_batch(&format!(
            "ROLLBACK TO {KEPT_NOTHING}; RELEASE {KEPT_NOTHING}"
        ))
        .map_err(|error| error.to_string())
}

const COLUMNS: &str = "apex, name, first, serial, digest, digest_version, state, zone_id, \
                       served_at, max_expire, spent_at";

/// Whether `serial` lies less than 2^31 ahead of `first`, as `zone::is_inside_bound` reads it.
fn is_inside_bound(serial: Serial, first: Serial) -> bool {
    serial.distance_from(first) < 1 << 31
}

/// Every row of the witness, in the order of the apex, and every row of the quarantine and of
/// `uncovered`, on any connection to the part, with the bounds and the rules of
/// [`SerialWitness::read_all`]. The caller holds the read transaction, so the rows come from one
/// snapshot.
pub(crate) fn read_rows(connection: &Connection) -> Result<WitnessRows, StoreError> {
    let mut statement = connection
        .prepare(&format!(
            "SELECT {COLUMNS} FROM witness ORDER BY apex LIMIT {}",
            MAX_WITNESS_ROWS + 1
        ))
        .map_err(|error| StoreError::failed("reading the witness", &error))?;
    let rows = statement
        .query_map([], read_row)
        .map_err(|error| StoreError::failed("reading the witness", &error))?;
    let mut read = WitnessRows::default();
    for (count, row) in rows.enumerate() {
        if count == MAX_WITNESS_ROWS {
            return Err(StoreError::unreadable(
                "witness",
                format!("{}", count + 1),
                format!("a row past the limit of {MAX_WITNESS_ROWS}, which no write makes"),
            ));
        }
        let row = row.map_err(|error| StoreError::failed("reading the witness", &error))??;
        if row.spent_at == Some(UnixSeconds::new(UNREAD_SPENT_AT)) {
            tracing::warn!(
                apex = apex_text(&row.apex).unwrap_or_default(),
                "the mark of a spent history in the serial witness does not read as a time, \
                 so it reads as a mark: the zone of the apex stops until a reset"
            );
        }
        if is_inside_bound(row.serial, row.first) {
            read.rows.push(row);
        } else {
            read.past_bound.push(PastBoundRow {
                apex: row.apex,
                first: row.first,
                serial: row.serial,
            });
        }
    }
    drop(statement);
    read.quarantine = quarantine::read(connection)?;
    read.uncovered = uncovered::read(connection)?;
    read.rekey_pending = pending::read(connection)?;
    Ok(read)
}

/// The store row, or `None` where the file has none.
pub(crate) fn read_file(connection: &Connection) -> Result<Option<WitnessFile>, StoreError> {
    let found: Option<(i64, Vec<u8>, Option<i64>)> = connection
        .query_row(
            "SELECT made_at, lineage, history_lost FROM store WHERE one = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|error| StoreError::failed("reading the store row", &error))?;
    found
        .map(|(made_at, lineage, history_lost)| {
            let lineage = <[u8; 16]>::try_from(lineage.as_slice())
                .map_err(|_| StoreError::unreadable("store", "1", "a lineage of another size"))?;
            Ok(WitnessFile {
                made_at: UnixSeconds::new(made_at),
                lineage,
                history_lost: history_lost.map(UnixSeconds::new),
            })
        })
        .transpose()
}

/// One row of [`COLUMNS`], with no check of the bound. The column `name` is for a person, and
/// the read takes nothing from it.
fn read_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<WitnessRow, StoreError>> {
    let apex: Vec<u8> = row.get(0)?;
    let digest: Option<Vec<u8>> = row.get(4)?;
    let state: String = row.get(6)?;
    let (first, serial, version): (i64, i64, i64) = (row.get(2)?, row.get(3)?, row.get(5)?);
    let max_expire: Option<i64> = row.get(9)?;
    let Some(text) = apex_text(&apex) else {
        return Ok(Err(StoreError::unreadable(
            "witness",
            hex(&apex),
            "an apex that is no lowercased name in wire form",
        )));
    };
    let unreadable = |problem: &str| StoreError::unreadable("witness", text.clone(), problem);
    let built = (|| {
        Ok(WitnessRow {
            first: u32::try_from(first)
                .map(Serial::new)
                .map_err(|_| unreadable("a first serial out of range"))?,
            serial: u32::try_from(serial)
                .map(Serial::new)
                .map_err(|_| unreadable("a serial out of range"))?,
            digest: digest
                .map(|digest| <[u8; 32]>::try_from(digest.as_slice()))
                .transpose()
                .map_err(|_| unreadable("a digest of another size"))?,
            digest_version: u16::try_from(version)
                .map_err(|_| unreadable("a digest version out of range"))?,
            state: WitnessState::from_label(&state)
                .ok_or_else(|| unreadable("an unknown state"))?,
            zone_id: row.get(7).map_err(|error| unreadable(&error.to_string()))?,
            served_at: UnixSeconds::new(
                row.get(8).map_err(|error| unreadable(&error.to_string()))?,
            ),
            max_expire: max_expire
                .map(u32::try_from)
                .transpose()
                .map_err(|_| unreadable("an EXPIRE out of range"))?,
            // A mark that does not read is still a mark.
            spent_at: row
                .get::<_, Option<i64>>(10)
                .unwrap_or(Some(UNREAD_SPENT_AT))
                .map(UnixSeconds::new),
            apex: apex.clone(),
        })
    })();
    Ok(built)
}

/// `result`, the result of a write of rows, counted in [`names::WITNESS_FAILURES`] where it
/// failed.
fn counted<T>(result: Result<T, StoreError>) -> Result<T, StoreError> {
    if result.is_err() {
        metrics::counter!(names::WITNESS_FAILURES).increment(1);
    }
    result
}

/// Set [`names::WITNESS_ROWS`] to `rows`, the rows of the table `witness`.
fn set_rows(rows: usize) {
    metrics::gauge!(names::WITNESS_ROWS).set(f64::from(u32::try_from(rows).unwrap_or(u32::MAX)));
}

/// The octets in hexadecimal, for an apex that has no text.
fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

/// The apex as text with its root dot, or `None` where `apex` is no name in lowercased wire
/// form: labels of 1 to 63 octets, each after its length, the root octet last, 255 octets at most,
/// and no capital letter.
fn apex_text(apex: &[u8]) -> Option<String> {
    if apex.len() > 255 || apex.iter().any(u8::is_ascii_uppercase) {
        return None;
    }
    let mut text = String::new();
    let mut rest = apex;
    loop {
        let (&length, tail) = rest.split_first()?;
        if length == 0 {
            return tail.is_empty().then(|| {
                if text.is_empty() {
                    String::from(".")
                } else {
                    text
                }
            });
        }
        let label = tail.get(..usize::from(length)).filter(|_| length <= 63)?;
        for &octet in label {
            match octet {
                b'.' | b'\\' => text.push_str(&format!("\\{}", octet as char)),
                0x21..=0x7e => text.push(octet as char),
                _ => text.push_str(&format!("\\{octet:03}")),
            }
        }
        text.push('.');
        rest = tail.get(usize::from(length)..)?;
    }
}

/// `row`, or [`StoreError::WitnessPastBound`] where its W lies at or past the bound from its F.
fn inside_bound(row: WitnessRow) -> Result<WitnessRow, StoreError> {
    if is_inside_bound(row.serial, row.first) {
        return Ok(row);
    }
    Err(StoreError::WitnessPastBound {
        apex: apex_text(&row.apex).unwrap_or_default(),
        wire: row.apex,
        first: row.first.value(),
        serial: row.serial.value(),
    })
}

/// The row of `apex` as stored, with no check of the bound.
fn stored(transaction: &Transaction<'_>, apex: &[u8]) -> Result<Option<WitnessRow>, StoreError> {
    transaction
        .query_row(
            &format!("SELECT {COLUMNS} FROM witness WHERE apex = ?1"),
            params![apex],
            read_row,
        )
        .optional()
        .map_err(|error| StoreError::failed("reading a row of the witness", &error))?
        .transpose()
}

/// Apply one write after its check, and say whether it added a row.
fn apply(
    transaction: &Transaction<'_>,
    write: &WitnessWrite,
    lost: bool,
) -> Result<bool, StoreError> {
    let refused = |problem: &str| StoreError::WitnessRefused {
        apex: apex_text(write.apex()).unwrap_or_else(|| String::from("an apex that is no name")),
        kind: write.kind(),
        problem: problem.to_string(),
    };
    if apex_text(write.apex()).is_none() {
        return Err(refused("the apex is no name in lowercased wire form"));
    }
    let old = stored(transaction, write.apex())?;
    match write {
        WitnessWrite::Serve(new)
        | WitnessWrite::Seed(new)
        | WitnessWrite::Import(new)
        | WitnessWrite::Accept { row: new, .. }
        | WitnessWrite::Raise { row: new, .. }
        | WitnessWrite::AdoptDigest(new)
        | WitnessWrite::Rekey(new) => {
            let old = old.map(inside_bound).transpose()?;
            // The arc of the quarantine row that a statement of `raise` meets.
            let standing = match write.stated_old() {
                Some(_) => quarantine::old_serials_of(transaction, write.apex())?,
                None => None,
            };
            let allowed = match write {
                WitnessWrite::Serve(_) | WitnessWrite::Seed(_) => {
                    serve_allows(old.as_ref(), new, lost)
                }
                WitnessWrite::Accept { head, .. } => accept_allows(old.as_ref(), new, *head)
                    .and_then(|()| expire_kept(old.as_ref(), new, write.stated_expire())),
                WitnessWrite::Raise { head, .. } => raise_allows(old.as_ref(), new, *head)
                    .and_then(|()| expire_kept(old.as_ref(), new, write.stated_expire()))
                    .and_then(|()| stated_old_fits(old.as_ref(), standing, write.stated_old())),
                WitnessWrite::AdoptDigest(_) => adopt_allows(old.as_ref(), new),
                WitnessWrite::Rekey(_) => rekey_allows(old.as_ref(), new, lost),
                _ => import_allows(old.as_ref(), new, lost),
            };
            allowed.map_err(refused)?;
            // No write lowers the largest EXPIRE served. `None` is below every value.
            let max_expire = old
                .as_ref()
                .and_then(|old| old.max_expire)
                .max(new.max_expire);
            let spent_at = spent_mark(old.as_ref(), new, write);
            match &old {
                // A write that changes no serial, digest, version or state writes nothing else, so
                // the time and the zone of the row stay as they were. A rekey that moves F alone
                // writes its row: its history starts at its serial.
                Some(old)
                    if content(old) == content(new)
                        && (old.first == new.first || !matches!(write, WitnessWrite::Rekey(_))) =>
                {
                    if (max_expire, spent_at) != (old.max_expire, old.spent_at) {
                        transaction
                            .execute(
                                "UPDATE witness SET max_expire = ?1, spent_at = ?2 WHERE apex = ?3",
                                params![max_expire, spent_at.map(UnixSeconds::value), new.apex],
                            )
                            .map_err(|error| {
                                StoreError::failed(
                                    "updating the EXPIRE or the mark of the witness",
                                    &error,
                                )
                            })?;
                    }
                }
                _ => {
                    upsert(
                        transaction,
                        &WitnessRow {
                            max_expire,
                            spent_at,
                            ..new.clone()
                        },
                    )?;
                    // A row that an import adds or changes brings a history of another store, and
                    // a seed one that served before the witness: no quarantine row here holds the
                    // serials before its first serial.
                    if matches!(write, WitnessWrite::Import(_) | WitnessWrite::Seed(_)) {
                        uncovered::uncover(transaction, &new.apex)?;
                    }
                }
            }
            Ok(old.is_none())
        }
        WitnessWrite::Reset { apex } => {
            if old.is_none() {
                return Err(refused("the witness holds no row of the apex"));
            }
            transaction
                .execute(
                    "UPDATE witness SET first = serial, state = 'served', spent_at = NULL
                     WHERE apex = ?1",
                    params![apex],
                )
                .map_err(|error| StoreError::failed("resetting a row of the witness", &error))?;
            // A reset starts the history again on purpose, so a mark of a rekey goes with it.
            pending::clear(transaction, apex)?;
            Ok(false)
        }
        WitnessWrite::Forget { apex } => {
            if old.is_none() {
                return Err(refused("the witness holds no row of the apex"));
            }
            transaction
                .execute("DELETE FROM witness WHERE apex = ?1", params![apex])
                .map_err(|error| StoreError::failed("dropping a row of the witness", &error))?;
            // A mark of an apex with no zone names no copy, so it goes with the row, and no
            // mark of a zone that is gone builds up.
            pending::clear(transaction, apex)?;
            Ok(false)
        }
        WitnessWrite::Spend { apex, at } => {
            let Some(old) = old.map(inside_bound).transpose()? else {
                return Err(refused("the witness holds no row of the apex"));
            };
            if !is_spent(&old) {
                return Err(refused(
                    "a serial one step past the last serial served lies inside 2^31 from the \
                     first serial, so the history is not spent",
                ));
            }
            if old.spent_at.is_none() {
                transaction
                    .execute(
                        "UPDATE witness SET spent_at = ?1 WHERE apex = ?2",
                        params![at.value(), apex],
                    )
                    .map_err(|error| {
                        StoreError::failed("marking a spent history in the witness", &error)
                    })?;
            }
            Ok(false)
        }
        WitnessWrite::RekeyPending { apex } => {
            pending::mark(transaction, apex)?;
            Ok(false)
        }
        WitnessWrite::RekeyCleared { apex } => {
            pending::clear(transaction, apex)?;
            Ok(false)
        }
    }
}

/// Whether W plus 1 of `row` passes the bound from its F, so no next serial is left.
fn is_spent(row: &WitnessRow) -> bool {
    !is_inside_bound(row.serial.plus(1), row.first)
}

/// The mark of a spent history that a write of `new` over `old` leaves. A write of a
/// writer or a command keeps the stored mark where W stays, and drops it where W moves: only a
/// row with room moves. An import never changes a mark that the store holds, and takes the mark
/// of the copy only where the row has none and W is the last serial from the F of the row
/// ([`merged_mark`]).
fn spent_mark(
    old: Option<&WitnessRow>,
    new: &WitnessRow,
    write: &WitnessWrite,
) -> Option<UnixSeconds> {
    match write {
        WitnessWrite::Import(_) => merged_mark(old.and_then(|old| old.spent_at), new.spent_at, new),
        _ => old
            .filter(|old| old.serial == new.serial)
            .and_then(|old| old.spent_at),
    }
}

/// The mark of the row `merged` that a restore writes, where the local row holds `local` and the
/// copy `copy`. The local mark stays as it is, whatever W
/// wins: a merge never changes it. The mark of the copy comes only where the local row has none,
/// and the W of `merged` is the last serial inside the bound from the F of `merged`. The same
/// rule holds for a new apex, one F or two, an equal W, and a copy ahead.
pub(super) fn merged_mark(
    local: Option<UnixSeconds>,
    copy: Option<UnixSeconds>,
    merged: &WitnessRow,
) -> Option<UnixSeconds> {
    local.or(copy.filter(|_| is_spent(merged)))
}

/// The rule of a `serve` write of `new` over `old`.
fn serve_allows(
    old: Option<&WitnessRow>,
    new: &WitnessRow,
    lost: bool,
) -> Result<(), &'static str> {
    if new.state != WitnessState::Served {
        return Err("a writer serves no fenced row");
    }
    if new.digest.is_none() {
        return Err("a writer serves records, so its row holds their digest");
    }
    if new.max_expire.is_none() {
        return Err("a writer serves an SOA, so its row holds the EXPIRE of it");
    }
    if !is_inside_bound(new.serial, new.first) {
        return Err("the serial lies at or past 2^31 from the first serial");
    }
    let Some(old) = old else {
        if lost {
            return Err(
                "the history of the witness is lost, and only accept or raise starts a row",
            );
        }
        if new.first != new.serial {
            return Err("a new row starts its history at its serial");
        }
        return Ok(());
    };
    if old.state == WitnessState::Fenced {
        return Err("the row is fenced, and only accept, raise or reset lifts it");
    }
    if new.first != old.first {
        return Err("only reset moves the first serial");
    }
    if new.serial == old.serial {
        if (new.digest, new.digest_version) != (old.digest, old.digest_version) {
            return Err(
                "the serial served already names other records, or a digest of another version",
            );
        }
        return Ok(());
    }
    if !new.serial.is_ahead_of(old.serial) {
        return Err("the serial is not ahead of the last serial served");
    }
    Ok(())
}

/// The rule of an `adopt-digest` write of `new` over `old`: a served row at the F and the W of
/// `old` with a digest and an EXPIRE, over a served row that holds no digest or a digest of
/// another version than `new`.
fn adopt_allows(old: Option<&WitnessRow>, new: &WitnessRow) -> Result<(), &'static str> {
    if new.state != WitnessState::Served || new.digest.is_none() || new.max_expire.is_none() {
        return Err("a load writes a served row with the digest and the EXPIRE of its copy");
    }
    let Some(old) = old else {
        return Err("the witness holds no row of the apex");
    };
    if old.state == WitnessState::Fenced {
        return Err("the row is fenced, and only accept, raise or reset lifts it");
    }
    if (new.first, new.serial) != (old.first, old.serial) {
        return Err("a load takes the digest at the first and the last serial of the row");
    }
    if old.digest.is_some() && old.digest_version == new.digest_version {
        return Err(
            "the row holds a digest of the same version, which a load compares and never replaces",
        );
    }
    Ok(())
}

/// The quarantine row that a `rekey` write leaves in its batch, where a row stood: the old serials from the first serial of `old` to its last, or every serial where the apex
/// is uncovered or the row was not served, until the time of the row plus the largest EXPIRE. So
/// no IXFR answer sends a difference across the change, to a secondary of this one that holds a
/// serial of the old history. A writer batch writes no other quarantine row. The row names no
/// audited command: its id is all zeros.
fn rekey_quarantine(
    transaction: &Transaction<'_>,
    write: &WitnessWrite,
    old: Option<&WitnessRow>,
) -> Result<(), StoreError> {
    let WitnessWrite::Rekey(new) = write else {
        return Ok(());
    };
    // The batch of the rekey ends the mark that its load set before it put the copy in place.
    pending::clear(transaction, write.apex())?;
    let Some(old) = old else {
        return Ok(());
    };
    let covered = !uncovered::is_uncovered(transaction, write.apex())?;
    let old_serials = match covered && old.state == WitnessState::Served {
        true => OldWrite::Take(OldSerials::new(old.first, old.serial)),
        false => OldWrite::Take(OldSerials::EVERY),
    };
    let counted = old.max_expire.max(new.max_expire);
    quarantine::write(
        transaction,
        write.apex(),
        counted,
        old_serials,
        [0; 16],
        new.served_at,
    )?;
    uncovered::cover(transaction, write.apex())
}

/// The rule of a `rekey` write of `new` over `old`: a served row with a digest and an EXPIRE whose
/// F is its W, over a row that is not fenced, at any serial. With no row, a store whose history is
/// lost refuses it, as it refuses a serve.
fn rekey_allows(
    old: Option<&WitnessRow>,
    new: &WitnessRow,
    lost: bool,
) -> Result<(), &'static str> {
    if new.state != WitnessState::Served || new.digest.is_none() || new.max_expire.is_none() {
        return Err("a load writes a served row with the digest and the EXPIRE of its copy");
    }
    if new.first != new.serial {
        return Err("a rekey starts the history of its row at its serial");
    }
    match old {
        None if lost => {
            Err("the history of the witness is lost, and only accept or raise starts a row")
        }
        Some(old) if old.state == WitnessState::Fenced => {
            Err("the row is fenced, and only accept, raise or reset lifts it")
        }
        _ => Ok(()),
    }
}

/// The bound from H: on a zone that is frozen or `freeze-uncertain`, W stays less than 2^31 - 1
/// ahead of H, so W plus 1 is one step ahead of H and the thaw stays one frame. The way out past it
/// is the thaw, never a reset, which keeps W. A zone that can be frozen with no head that reads is
/// refused, because no bound can hold.
fn head_allows(serial: Serial, head: FreezeHead) -> Result<(), &'static str> {
    match head {
        FreezeHead::NotFrozen => Ok(()),
        FreezeHead::FrozenAt(head) if serial.distance_from(head) >= (1 << 31) - 1 => Err(
            "the zone is frozen, and the serial lies 2^31 - 1 or more past the head of its \
             journal: thaw the zone first, then raise",
        ),
        FreezeHead::FrozenAt(_) => Ok(()),
        FreezeHead::Unknown => Err(
            "the zone can be frozen, and the head of its journal does not read: cut or remake the \
             journal first",
        ),
    }
}

/// The rule of the largest EXPIRE for an `accept` or a `raise` of `new` over `old`, with the stated
/// EXPIRE `stated`. The row keeps the EXPIRE that it served, so `new` carries `None`, which keeps
/// it, or the stored one. The deadline of the quarantine row needs an EXPIRE, so a row with none
/// needs a stated one: only a reset of an older row meets the fallback of 2^32 - 1.
fn expire_kept(
    old: Option<&WitnessRow>,
    new: &WitnessRow,
    stated: Option<u32>,
) -> Result<(), &'static str> {
    let kept = old.and_then(|old| old.max_expire);
    if new.max_expire.is_some() && new.max_expire != kept {
        return Err(
            "accept and raise keep the largest EXPIRE that the row served, and the stated EXPIRE \
             goes into the quarantine row",
        );
    }
    if kept.is_none() && stated.is_none() {
        return Err(
            "the row holds no EXPIRE, so the command states the largest EXPIRE that a secondary \
             can hold",
        );
    }
    Ok(())
}

/// The rule of an `accept` write of `new` over `old`, with H `head` where the zone is frozen.
fn accept_allows(
    old: Option<&WitnessRow>,
    new: &WitnessRow,
    head: FreezeHead,
) -> Result<(), &'static str> {
    if new.state != WitnessState::Served || new.digest.is_none() {
        return Err("an accept writes a served row with the digest of the zone");
    }
    if !is_inside_bound(new.serial, new.first) {
        return Err("the serial lies at or past 2^31 from the first serial");
    }
    head_allows(new.serial, head)?;
    let Some(old) = old else {
        if new.first != new.serial {
            return Err("a new row starts its history at its serial");
        }
        if matches!(head, FreezeHead::FrozenAt(head) if head != new.serial) {
            return Err("a frozen zone with no row is accepted at the head of its journal");
        }
        return Ok(());
    };
    if new.first != old.first {
        return Err("only reset moves the first serial");
    }
    if new.serial == old.serial {
        if (new.digest, new.digest_version) != (old.digest, old.digest_version) {
            return Err(
                "the serial served already names other records: raise to a serial ahead, or reset",
            );
        }
        return Ok(());
    }
    if !new.serial.is_ahead_of(old.serial) {
        return Err("the serial is not ahead of the last serial served");
    }
    Ok(())
}

/// The rule of a `raise` write of `new` over `old`, with H `head` where the zone is frozen.
fn raise_allows(
    old: Option<&WitnessRow>,
    new: &WitnessRow,
    head: FreezeHead,
) -> Result<(), &'static str> {
    if new.state != WitnessState::Served || new.digest.is_some() {
        return Err("a raise writes a served row with a serial and no digest");
    }
    head_allows(new.serial, head)?;
    let Some(old) = old else {
        if new.first != new.serial {
            return Err("a new row starts its history at its serial");
        }
        return Ok(());
    };
    if new.first != old.first {
        return Err("only reset moves the first serial");
    }
    if !new.serial.is_ahead_of(old.serial) {
        return Err("the serial is not ahead of the last serial served");
    }
    if !is_inside_bound(new.serial.plus(1), new.first) {
        return Err(
            "the serial leaves no room for one more step inside 2^31 from the first serial",
        );
    }
    Ok(())
}

/// The rule of the arc of old serials that a `raise` states, over the row `old` and the arc
/// `standing` of the quarantine row of its apex: it spans fewer than 2^31 - 1 steps, since no
/// serial is ahead of a longer one; it holds the last serial of a row that stands, which a node
/// served; and it holds both ends of a standing arc that some serial passes, which is known, so a
/// statement never drops a serial of it. A standing arc that no serial passes, every serial among
/// them, is what a statement exists to replace.
fn stated_old_fits(
    old: Option<&WitnessRow>,
    standing: Option<OldSerials>,
    stated: Option<OldSerials>,
) -> Result<(), &'static str> {
    let Some(stated) = stated else {
        return Ok(());
    };
    if !stated.is_passable() {
        return Err(
            "the old serials that it states span 2^31 - 1 steps or more, so no serial is ahead of \
             them",
        );
    }
    if old.is_some_and(|old| !stated.holds(old.serial)) {
        return Err(
            "the old serials that it states do not hold the last serial of the row, which a node \
             served",
        );
    }
    if standing.is_some_and(|arc| {
        arc.is_passable() && !(stated.holds(arc.first()) && stated.holds(arc.last()))
    }) {
        return Err(
            "the old serials that it states leave out an end of the old serials of the quarantine \
             row, which are known",
        );
    }
    Ok(())
}

/// What a row says: W, the digest, its version and the state. The zone and the time are for a
/// person.
fn content(row: &WitnessRow) -> (Serial, Option<[u8; 32]>, u16, WitnessState) {
    (row.serial, row.digest, row.digest_version, row.state)
}

/// The rule of an `import` write of `new` over `old`.
fn import_allows(
    old: Option<&WitnessRow>,
    new: &WitnessRow,
    lost: bool,
) -> Result<(), &'static str> {
    if !is_inside_bound(new.serial, new.first) {
        return Err("the serial lies at or past 2^31 from the first serial");
    }
    let fenced_if_lost = || {
        if lost && new.state != WitnessState::Fenced {
            return Err(
                "the history of the witness is lost, so each row that a restore brings is fenced",
            );
        }
        Ok(())
    };
    let Some(old) = old else {
        return fenced_if_lost();
    };
    if new.first != old.first {
        return Err("a restore keeps the first serial of the row");
    }
    if new.serial != old.serial && !new.serial.is_ahead_of(old.serial) {
        return Err("the serial is not ahead of the last serial served");
    }
    if new.serial == old.serial
        && (new.digest, new.digest_version) != (old.digest, old.digest_version)
    {
        return Err("at the serial served, the digest of the row stays");
    }
    if old.state == WitnessState::Fenced && new.state != WitnessState::Fenced {
        return Err("a restore never lifts a fence");
    }
    if content(new) != content(old) {
        fenced_if_lost()?;
    }
    Ok(())
}

/// Write `row`, with the column `name` written from its apex, which [`apply`] checked.
fn upsert(transaction: &Transaction<'_>, row: &WitnessRow) -> Result<(), StoreError> {
    transaction
        .execute(
            &format!(
                "INSERT INTO witness ({COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT (apex) DO UPDATE SET name = ?2, first = ?3, serial = ?4, digest = ?5,
                   digest_version = ?6, state = ?7, zone_id = ?8, served_at = ?9,
                   max_expire = ?10, spent_at = ?11"
            ),
            params![
                row.apex,
                apex_text(&row.apex).unwrap_or_default(),
                row.first.value(),
                row.serial.value(),
                row.digest.as_ref().map(<[u8; 32]>::as_slice),
                row.digest_version,
                row.state.label(),
                row.zone_id,
                row.served_at.value(),
                row.max_expire,
                row.spent_at.map(UnixSeconds::value),
            ],
        )
        .map(|_| ())
        .map_err(|error| StoreError::failed("writing a row of the witness", &error))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod command_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod spent_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod adopt_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod rekey_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod telemetry_tests;
