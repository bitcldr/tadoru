//! The SQLite state stores.
//!
//! One database per concern, each with its own schema, its own durability and
//! its own writer. A busy or damaged telemetry database must never be able to
//! stop the history of changes or the accounts from being written, and the way
//! to guarantee that is to not share a file with it.
//!
//! There is no shared `Store` trait. A trait waits for a second real implementation, and these have
//! nothing in common but the word "store": a trait over them would be the union of unrelated APIs
//! and wrong for most of them.

mod above;
mod access_lists;
/// The answer of a check of the access lists in a test of another crate.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use access_lists::hooks::elsewhere::{set_key_look_for_tests, set_opened_for_tests};
pub use access_lists::{Exposed, KeyLook, check_key};
pub mod auth;
pub mod auth_lock;
pub mod backup;
pub mod control;
pub mod debug_archive;
pub use sqlite_base::error;
mod flock;
#[cfg(test)]
mod free_lock;
/// How a database is opened and migrated.
///
/// Crate-private on purpose. It returns a `rusqlite::Connection`, and a caller
/// holding one could delete the rows a revision number is derived from, or read
/// any table without going through the type that owns it. The architecture asks
/// for public APIs that speak domain types; a connection is the opposite of
/// that. Found by review.
use sqlite_base::open;
pub mod older_build;
pub mod owner;
#[cfg(test)]
mod page_tests;
/// The copy of a part of the state file, for the backup, the restore and the salvage.
pub mod part_copy;
mod part_lock;
#[cfg(test)]
mod part_steps_tests;
pub mod prune_lock;
/// The publication of a new state file at its name, for the start, the salvage and the restore.
pub mod publish;
pub mod record_times;
/// The rewrite of each state store with the server stopped.
pub mod rewrite;
/// The watch of the state root for a move, for one run of a command.
pub mod root_watch;
mod short_read;
/// The sync of a descriptor that reaches the storage, for a crate that does not name `file-io`.
pub use file_io::sync;
pub use state_file::STATE_FILE;
/// The open of the state file at a start, before any part has a connection.
pub mod state_file;
/// What the tests of another crate need of the state file: its make as a start makes it.
#[cfg(feature = "test-support")]
pub use state_file::testing;
pub mod witness;

pub use auth::groups::{
    AccountGroup, AccountRights, Behind, GrantProblem, Grants, GroupChanged, GroupLabel, GroupMade,
    GroupMember, Holder, MAX_GROUPS, MAX_GROUPS_OF_ACCOUNT, MAX_ZONE_RIGHTS, MAX_ZONES_OF_HOLDER,
    MemberAdded, RightsSet, WholeGroup,
};
pub use auth::{
    Account, AccountAction, AccountChange, AccountCredential, AccountMark, AdministratorLogin,
    AnswersBefore, Asker, AuthStore, Change, Changed, CodeChecked, CodeVerdict, CodesRenewed,
    Confirming, Factor, FactorBegun, FactorConfirmed, FactorId, FactorOn, FactorRemoved,
    FactorTaken, FactorsRemoved, GroupMap, LinkRemoved, ListedSession, ListedToken, LogCut,
    LoginFrom, LoginStands, MAX_ISSUERS_WITH_LINES, MAX_LINES_OF_ISSUER, MapLine, MapSet,
    MapVersion, MappedLine, NewFactor, NewSession, NoRandom, NoSeed, NotOpened, NotRedeemed,
    NotSealed, OutsideLoggedIn, OutsideLogin, PasswordChecked, PasswordWrite, PersonProved,
    ProvedBy, RecoveryCodes, Removed, Replaced, SESSION_ACTS_OF_AN_ACCOUNT, SESSIONS_OF_AN_ACCOUNT,
    SealKey, SealedSeed, SealingKey, SecondFactor, SeedChecked, SeedWaiting, Session, SessionAct,
    SessionAction, SessionsEnded, SetUp, Stood, Switched, Token, TokenInUse, TokenKind, TokenMade,
    TokenRevoked, TokensResting, Unproved, Vouch, WaitingSeed, recovery_verifier,
};
/// The guards of the hooks of a test build that damage the ledger.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use control::hooks::{LostTable, OnOpen};
pub use control::{
    AcmeAction, AcmeEntry, AcmeTxt, Attempt, CatalogMarks, ControlStore, EndsMark, FreezeRead,
    FreezeStatement, FreezeStating, Given, HeldAdd, JournalCommand, JournalPlace, JournalRow,
    LEDGER_BATCH, LEDGER_DELETES, LEDGER_HOLD, LEDGER_KEEP_SECONDS, LEDGER_MARGIN_SECONDS,
    LedgerCounts, LedgerFrame, MAX_AUDIT_ROWS, MAX_CHANGES_BYTES, MAX_GENERATION_BYTES, MAX_TEXT,
    NewOverride, NodeCopy, NodeLedger, NodeMark, OpenEnds, Outcome, OverrideEnd, OverrideRow,
    OverrideWay, Recorded, Replacement, Stated, StatedOn, UnmatchedJournal, ZoneJournal,
};
pub use control::{Act, ActAction, ActId, ActOutcome, CommandRow, MAX_VALUES_BYTES, NewAct};
pub use control::{
    AnswerBody, Excerpt, JournalBases, JournalSpan, LinePlace, MAX_ANSWER, MAX_EXCERPT,
    MAX_PRUNE_ROWS, MAX_RECORD_LINES, PlacedRecordChange, PlacedResult, ProblemStatus,
    RECORD_CHANGE_WINDOW, RecordAdmission, RecordBound, RecordChange, RecordClass, RecordCounts,
    RecordKey, RecordKind, RecordLimits, RecordList, RecordOutcome, RecordOutcomes,
    RecordOverQuota, RecordPlace, RecordQuota, RecordRefusal, RecordRequest, RecordResult,
    RecordSettled, RecordSettlement, RecordStart, RecordStarted, RecordsVersion, RefusedLine,
    SettledRecordChange,
};
pub use control::{ApexText, KeysKind, KeysRow};
pub use control::{AuditClock, CLEAR_BATCH, Cleaned, REASON_GONE};
pub use control::{OverrideListed, OverrideSeen};
pub use error::StoreError;
pub use open::DATABASE_MODE;
pub use open::descriptors_of;
pub use owner::Owner;
pub use record_times::{
    RecordTimes, Switch, Timed, TimedRow, TimesFound, TimesHead, TimesPoint, TimesStart,
    TimesWrite, ZoneTimes,
};
pub use witness::{
    APPLIED_KEEP_SECONDS, AppliedCommand, AppliedEntry, AppliedState, AuditState,
    CLEANUP_CANCELLED, FreezeHead, IntendedQuarantine, IntendedRow, IntentVersion, MAX_APPLIED,
    MAX_QUARANTINE_ROWS, MAX_RESTORED_APPLIED, MAX_SUMMARY, MAX_WITNESS_ROWS, MergeKind, MergedRow,
    OldSerials, PastBoundRow, QuarantineContent, QuarantineRow, SerialWitness, SettledCommand,
    UNKNOWN_EXPIRE, WitnessAudit, WitnessCommandKind, WitnessContent, WitnessFile, WitnessFound,
    WitnessHere, WitnessIntent, WitnessLook, WitnessMerge, WitnessRow, WitnessRows, WitnessStart,
    WitnessState, WitnessWrite, new_command_id, settle_of, settle_restored_overrides,
    settle_restored_witness_commands, settle_witness_commands, settle_witness_commands_into,
};
pub use witness::{
    ActiveZsk, ApexSeen, BaseRow, Cleanup, DECISIONS_SINCE, DebtEnd, DecisionEnd, DecisionHead,
    DecisionKind, DecisionResult, DecisionSide, DsReady, DsTtlSeen, EndedDecision, EndedLine,
    Frames, FramesOf, GoalChoice, HoldCause, HoldWord, JournalEnd, KeyBrought, KeyStood, LookWrite,
    MAX_SERVER_ROWS, MAX_SERVERS_OF_APEX, NewDecision, NewHold, NewRow, NewSource, ParentLook,
    Permission, PermissionEvidence, RanBefore, RanPointer, RestoreId, RestoreSigning,
    RestoredSigning, RestsOn, RunningWait, SaidFact, SaidStep, ServedKey, ServedSigned, Settled,
    SignedFact, SignedServe, SigningBasis, SigningDecision, SigningFact, SigningHold,
    SigningParent, SigningRelease, SigningRollover, SigningRows, SigningServer, SigningTarget,
    SigningWait, StatedList, StepRests, StoredTarget, TargetLine, TargetRollover, TargetRow,
    TargetState, WaitKind,
};
