//! The SQLite state stores.
//!
//! One database per concern, each with its own schema, its own durability and
//! its own writer. A busy or damaged telemetry database must never be able to
//! stop a DHCP lease from being written, and the way to guarantee that is to
//! not share a file with it.
//!
//! There is no shared `Store` trait. ADR-006 asks for a second implementation
//! before a trait, and these have nothing in common but the word "store": a
//! trait over them would be the union of unrelated APIs and wrong for most of
//! them.

pub mod auth;
pub mod auth_lock;
pub mod backup;
pub mod control;
pub use sqlite_base::error;
mod flock;
/// How a database is opened and migrated.
///
/// Crate-private on purpose. It returns a `rusqlite::Connection`, and a caller
/// holding one could delete the rows a revision number is derived from, or read
/// any table without going through the type that owns it. The architecture asks
/// for public APIs that speak domain types; a connection is the opposite of
/// that. Found by review.
use sqlite_base::open;
pub mod owner;
#[cfg(test)]
mod page_tests;
pub mod prune_lock;
pub mod record_times;
/// The rewrite of each state store with the server stopped.
pub mod rewrite;
// The query log has a crate of its own. Its callers move to that crate one at a time, and until the
// last of them has moved, this name keeps the old path.
pub use query_log as telemetry;
pub mod witness;

pub use auth::{
    Account, AccountChange, Actor, AuthStore, Change, Changed, LogCut, Removed, Replaced, Session,
    SetUp, Token, TokenKind,
};
pub use control::{
    AcmeAction, AcmeEntry, AcmeTxt, Attempt, ControlStore, FreezeRead, FreezeStatement,
    FreezeStating, HeldAdd, JournalCommand, JournalPlace, JournalRow, LEDGER_BATCH, LEDGER_DELETES,
    LEDGER_HOLD, LEDGER_KEEP_SECONDS, LEDGER_MARGIN_SECONDS, LedgerCounts, LedgerFrame,
    MAX_AUDIT_ROWS, MAX_CHANGES_BYTES, MAX_GENERATION_BYTES, MAX_TEXT, Outcome, Recorded,
    Replacement, Stated, StatedOn, UnmatchedJournal, ZoneJournal,
};
pub use control::{
    AnswerBody, Excerpt, JournalBases, JournalSpan, LinePlace, MAX_ANSWER, MAX_EXCERPT,
    MAX_PRUNE_ROWS, MAX_RECORD_LINES, PlacedRecordChange, PlacedResult, ProblemStatus,
    RECORD_CHANGE_WINDOW, RecordAdmission, RecordBound, RecordChange, RecordClass, RecordCounts,
    RecordKey, RecordKind, RecordLimits, RecordList, RecordOutcome, RecordOutcomes,
    RecordOverQuota, RecordPlace, RecordQuota, RecordRefusal, RecordRequest, RecordResult,
    RecordSettled, RecordSettlement, RecordStart, RecordStarted, RecordsVersion, RefusedLine,
    SettledRecordChange,
};
pub use error::StoreError;
pub use open::DATABASE_MODE;
pub use open::descriptors_of;
pub use owner::Owner;
pub use record_times::{
    RecordTimes, Timed, TimedRow, TimesFound, TimesHead, TimesPoint, TimesStart, TimesWrite,
    ZoneTimes,
};
pub use telemetry::{
    Answered, Breakdown, Cursor, Filter, Folded, Hourly, Latency, Logged, NameFilter, NamePart,
    Page, Position, QueryLog, QueryRow, Ranked, Retention, Source, Tallied, TelemetryStore, Top,
    Transports, Values,
};
pub use witness::{
    APPLIED_KEEP_SECONDS, AppliedCommand, AppliedEntry, AppliedState, AuditState, FreezeHead,
    IntendedQuarantine, IntendedRow, IntentVersion, MAX_APPLIED, MAX_QUARANTINE_ROWS,
    MAX_RESTORED_APPLIED, MAX_SUMMARY, MAX_WITNESS_ROWS, MergeKind, MergedRow, OldSerials,
    PastBoundRow, QuarantineContent, QuarantineRow, SerialWitness, SettledCommand, UNKNOWN_EXPIRE,
    WitnessAudit, WitnessCommandKind, WitnessContent, WitnessFile, WitnessFound, WitnessHere,
    WitnessIntent, WitnessLook, WitnessMerge, WitnessOpened, WitnessRow, WitnessRows, WitnessStart,
    WitnessState, WitnessWrite, new_command_id, settle_of, settle_restored_witness_commands,
    settle_witness_commands, settle_witness_commands_into,
};
