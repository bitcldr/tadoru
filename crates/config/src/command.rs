//! The one write path. Every change to the configuration comes through here.
//!
//! Four things want to change the configuration and they arrive at different
//! times from different directions: the API, the command-line interface, the
//! file watcher, and later the cluster. Letting each write files directly gives
//! four places to get atomicity wrong, four audit stories, and a race whenever
//! two arrive together.
//!
//! One writer removes the race by construction rather than by locking carefully
//! in four places. It also gives every change one shape, which is what makes an
//! audit log worth reading: "who changed the forwarders and when" has one answer
//! because there is one way for it to have happened.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sha2::Digest;
use state::{ControlStore, Recorded, StoreError};
use tadoru_core::{Again, ChangeOrigin, CommandId, CommandState};

use crate::error::ConfigError;
use crate::generation::{ConfigGeneration, FileSet, Generations, KEEP, Ownership, Scope};
use crate::live::{Live, Snapshot};
use crate::projected::{Projection, Record};
use crate::roots::Roots;

/// One change, as it was asked for.
#[derive(Debug, Clone)]
pub struct Command {
    /// Chosen by whoever submits it, and what makes a retry safe.
    pub id: CommandId,
    pub origin: ChangeOrigin,
    /// What the submitter was looking at, or `None` for "whatever is current". `None` is a
    /// choice rather than an accident.
    pub revision: Option<Against>,
    pub payload: Payload,
}

/// A revision and the record of that revision, as the entity tag of a read names them.
/// A restore can bring a revision number back for other files, and the record of that number then
/// has another nonce, so the record tells the two apart where the number does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordTag {
    pub revision: u64,
    /// The first 16 bytes of the identity of the record ([`ConfigGeneration::identity`]).
    pub record: [u8; 16],
}

impl RecordTag {
    /// The tag of `revision`, whose record has the identity `identity`.
    pub fn of(revision: u64, identity: &[u8; 32]) -> Self {
        let mut record = [0; 16];
        record.copy_from_slice(&identity[..16]);
        Self { revision, record }
    }
}

/// The tag of the record that `row` holds, where the row is staged or activated and its record reads
/// and names the revision of the row: the tag that a read of that revision carries, from the same identity
/// ([`ConfigGeneration::identity`], [`ConfigManager::record_identity`]). For a list of revisions,
/// so a client sends the tag of a row back as it sends the tag of a read.
pub fn record_tag_of(row: &Recorded) -> Option<RecordTag> {
    // A generation of a change that was refused after its stage holds a record and never ran, so
    // its row has no tag (ETC2-004).
    if !matches!(row.state, CommandState::Staged | CommandState::Activated) {
        return None;
    }
    let revision = row.revision?;
    let bytes = row.generation.as_ref()?;
    let generation = ConfigGeneration::from_bytes(bytes).ok()?;
    (generation.revision == revision).then(|| RecordTag::of(revision, &generation.identity(bytes)))
}

/// The refusal of a rollback to the revision that `generation` records, where its record names a
/// file under a name that the walk of the config root skips (`watcher::skipped`), which a build
/// before the write path refused such a name could write. The rollback refuses it, and the list of
/// revisions and the difference of the revision say so too. The file is named under the state
/// root, as `generations/<revision>/<path>`, so the words show no directory of the machine.
pub(crate) fn skipped_in_record(generation: &ConfigGeneration) -> Option<ConfigError> {
    generation.manifest.iter().find_map(|entry| {
        let skipped = crate::watcher::skipped(&entry.path)?;
        Some(ConfigError::invalid(
            &Path::new("generations")
                .join(generation.revision.to_string())
                .join(&entry.path),
            "generation",
            format!(
                "{skipped}, and the walk of the config root skips such a name. Revision {} was \
                 recorded with the file, so a rollback cannot put back all that it held. Choose \
                 another revision",
                generation.revision
            ),
        ))
    })
}

/// The refusal of a rollback to the revision of `row` for a file under a skipped name in its record
/// ([`skipped_in_record`]), or `None` where the record names none or does not read.
pub fn skipped_record_refusal(row: &Recorded) -> Option<ConfigError> {
    let generation = ConfigGeneration::from_bytes(row.generation.as_ref()?).ok()?;
    skipped_in_record(&generation)
}

/// Whether `row` holds a record of a generation that reads and names the revision of the row: what
/// a rollback to that revision reads first ([`ConfigManager::recorded_generation`]). For the
/// `restorable` of a list of revisions, with no filter of the state, which the caller applies.
pub fn holds_record(row: &Recorded) -> bool {
    let (Some(revision), Some(bytes)) = (row.revision, row.generation.as_ref()) else {
        return false;
    };
    ConfigGeneration::from_bytes(bytes).is_ok_and(|generation| generation.revision == revision)
}

/// What a submitter read before it wrote: the entity tags of its `If-Match` that name a revision
/// and its record. The change applies where one of them is the tag of the running
/// revision, which the applier checks under its lock. With none, nothing matches, as for a tag of a
/// revision alone, a weak tag or an empty list. `said` names what was sent, for the answer of a
/// refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Against {
    pub tags: Vec<RecordTag>,
    pub said: String,
}

impl Against {
    /// The revision that the first tag names, for the identifier of a command without a key.
    pub fn revision(&self) -> Option<u64> {
        self.tags.first().map(|tag| tag.revision)
    }
}

/// What a command changes.
///
/// A change, not a file, except `ZoneUpdate`, which changes the records of a zone through its
/// journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    /// Change one setting and leave the rest of the file exactly as it is.
    ///
    /// This is what the API and the command line send for a single value, and it
    /// goes through `toml_edit`, so the comments and the layout somebody wrote
    /// survive a program changing one number. Replacing
    /// the file with a serialized struct would lose them, and the comments are
    /// the reason to open the file at all.
    ///
    /// `value` is TOML text, not a string: `3`, `true`, `["1.1.1.1"]`. What a
    /// setting holds is the file's business, so this carries the value the way
    /// the file spells it rather than a type this enum would have to enumerate.
    Set {
        path: PathBuf,
        /// The setting's name, as it appears in the file.
        setting: String,
        /// The value, as TOML text.
        value: String,
    },
    /// Take one setting out of a file, so its default applies, and leave the rest of the file
    /// exactly as it is: the comment lines above the setting stay where they were. A file that
    /// does not hold the setting stays as it is, so the change is the configuration that runs.
    ///
    /// The `null` of a `PATCH` body (RFC 7396 section 2), and a change like any other: it goes
    /// through the command write path as a [`Payload::Set`] does, and can be a member of a batch.
    Unset {
        path: PathBuf,
        /// The setting's name, as it appears in the file.
        setting: String,
    },
    /// Replace one file with this content, which is what a hand edit produces:
    /// a person editing a file has already made the whole content, and there is
    /// no smaller change to describe.
    ReplaceFile { path: PathBuf, content: String },
    /// Add a file the configuration did not have. A zone, mostly, and phase 04
    /// needs it on its first day for local records.
    ///
    /// No scope here. It comes from the name, the same way it does when a file
    /// set is read back, so a file cannot be local in the generation that
    /// created it and shared in the next one. Found by review.
    CreateFile { path: PathBuf, content: String },
    /// [`Payload::ReplaceFile`] with bytes that need not be text: the watcher's edit of a list file
    /// that is not UTF-8, where a `path` source names it. It replaces a file that the
    /// set holds, and refuses a path that the set does not hold, whatever its name.
    ReplaceBytes { path: PathBuf, content: Vec<u8> },
    /// [`Payload::CreateFile`] with bytes that need not be text, for the same file added by hand.
    CreateBytes { path: PathBuf, content: Vec<u8> },
    /// Remove one, which becomes a `deletions` entry in the generation.
    DeleteFile { path: PathBuf },
    /// Several changes that become one revision, all or none. This is what
    /// makes "add a zone" one revision rather than two: a `zone.toml` and a
    /// `records.zone` appear together or not at all.
    Batch(Vec<Payload>),
    /// Restore the content of an earlier revision, as a new revision.
    Rollback { to: u64 },
    /// Write the zone at `head` of its journal into its `records.zone`, and make `head` both the
    /// base and the head of the zone. [`ConfigManager::checkpoint`] makes it, and the
    /// applier builds the file from the journal under its lock.
    Checkpoint {
        zone: zone::ZoneId,
        head: crate::generation::JournalMark,
    },
    /// Thaw frozen zone `zone` with the files of its directory in the config root:
    /// `files` changes them, each a `CreateFile`, a
    /// `ReplaceFile` or a `DeleteFile` under `zones/<zone>/`, and the generation commits `thaw`, which
    /// the applier appends to the journal after the flip. [`ConfigManager::thaw`] makes it.
    Thaw {
        zone: zone::ZoneId,
        files: Vec<Payload>,
        thaw: crate::generation::ThawRecord,
    },
    /// Take the config root as it stands, unchanged.
    ///
    /// How the first generation comes to exist. Nothing else can make one: a
    /// generation is built by changing the one before it, and on a first boot
    /// there is none to change. Without this the store stays empty for ever and
    /// the watcher has nothing to compare against, which is what running the
    /// server showed.
    ///
    /// It goes through the command path like everything else, so the audit log
    /// says where the configuration came from rather than it appearing from
    /// nowhere.
    Adopt,
    /// Change the records of one zone with an RFC 2136 update. It appends one transaction to the
    /// journal of the zone and makes no generation and no revision, so it goes
    /// through [`ConfigManager::submit_update`] and no other entry point.
    ZoneUpdate {
        zone: zone::ZoneId,
        update: dns_proto::Update<'static>,
        /// The client of the query, as the policy of the query path read it. The command applier
        /// holds the update to the policy again, under its lock, with this sender.
        sender: std::net::IpAddr,
        /// The transport the update came over, which the policy reads too: UDP needs a rule that
        /// takes it, and DNS over HTTPS is refused.
        transport: tadoru_core::Transport,
    },
    /// Add or remove the record of an ACME DNS-01 challenge: a command of its own kind, which no
    /// update policy reads, and which [`ConfigManager::submit_acme_record`] alone takes.
    /// It writes the journal of its zone, as an update does, and makes no revision.
    AcmeRecord(acme::AcmeRecord),
    /// Change the records of one zone through the API: the desired-state edit of ADR-095. It
    /// writes the journal of its zone, as an update does, makes no revision, and goes through
    /// `submit_record_change` alone.
    RecordChange(record_change::RecordChange),
    /// Move the serial of zone `zone` past the serial that its apex served, as the serve gate
    /// asks: the eighth writer of a journal. The target, the plan and the candidate are
    /// decided under the lock of the applier, so a queued move never writes a stale plan. It goes
    /// through `submit_serial_move` alone, and makes no revision.
    SerialMove { zone: zone::ZoneId },
    /// Remove the records of zone `zone` whose expiry time is at or before `through`, `removed`
    /// of them, as the expiry sweep decided under the lock of the applier. It
    /// goes through `submit_record_expiry` alone, and makes no revision.
    RecordExpiry {
        zone: zone::ZoneId,
        through: zone::Expiry,
        removed: u32,
    },
}

/// The files of one revision under a name that the walk of the config root skips
/// ([`ConfigManager::skipped_in_current`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedFiles {
    pub revision: u64,
    /// Each path, from the config root, in the order of the record.
    pub paths: Vec<PathBuf>,
}

/// What one command in a batch did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandOutcome {
    Applied(Applied),
    /// Already answered, and the answer was yes. Nothing happened and nothing
    /// went wrong: the file has not changed since it was applied.
    Unchanged(CommandId),
    /// Refused now, with the text of the refusal and the summary that a log line shows.
    Refused(CommandId, String, crate::error::Logged),
    /// Refused before, and the ledger answers with that refusal again rather than judge it: the
    /// newest attempt of the id was refused, and the caller asked for no new attempt or its bound
    /// is reached.
    RefusedBefore(CommandId, String),
}

/// What a command did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub id: CommandId,
    /// The revision it produced.
    pub revision: u64,
}

/// What a dry run of a change found ([`ConfigManager::check`]).
#[derive(Debug, Clone)]
pub enum CheckedChange {
    /// What the change writes already runs as `revision`, so a save without a key changes nothing.
    Unchanged { revision: u64 },
    /// The change passed every check of a save that binds nothing, against the running revision
    /// `revision`, which is `None` where none runs. `node` is the `node.toml` that it would run.
    Passed {
        revision: Option<u64>,
        node: Box<crate::Node>,
        /// What the change gives that only an admin may give, judged against `revision` under the
        /// same lock ([`crate::grants`]). The caller refuses a role that does not give it.
        grants: crate::grants::Grants,
    },
}

/// What [`ConfigManager::grants_of`] judged: what a change gives that only an admin may give, and
/// the revision it judged against.
///
/// A save that follows is pinned to `revision` ([`ConfigManager::submit_on`]), so the change it
/// applies is the change that was judged. `None` where nothing runs, or where the payload can give
/// nothing, and then nothing pins the save.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Granting {
    pub revision: Option<u64>,
    pub grants: crate::grants::Grants,
}

/// What [`ConfigManager::check`] answers: the outcome, and whether the save could answer otherwise.
#[derive(Debug)]
pub struct DryRun {
    /// What the save of the change would answer, as far as a check without the try can tell.
    pub outcome: Result<CheckedChange, CommandError>,
    /// Whether the check judged the change while a zone owes a result of a change of records that
    /// the try of the save can settle ([`ConfigManager::owes_a_try`]). The try comes first in the
    /// save, and it can turn a pass into a refusal or a refusal into a pass. False where the check
    /// answered before it judged anything: an unchanged change, a repeat of the ledger, a thaw
    /// that waits, or a manager that is stopping.
    pub results_owed: bool,
}

/// Why a command did not happen, or why it did not happen again.
#[derive(Debug, thiserror::Error)]
pub enum CommandError {
    /// The change did not parse, did not validate, or asked for something the
    /// file set cannot express.
    #[error("{0}")]
    Invalid(#[from] ConfigError),

    /// The change touches a file of a frozen zone, or deletes the zone, or rolls back over it.
    /// The applier decides it under its lock (`command/hand_edit.rs`). A frozen zone takes its
    /// edits in the configuration root and its thaw imports them, so the change waits for the
    /// thaw: a conflict with the state of the zone, not a configuration that does not validate.
    #[error("{0}")]
    Frozen(ConfigError),

    /// The zone is in a state that a later change or the next start settles, so the change waits:
    /// this process holds it stopped, or its last update did not settle. A conflict with the state
    /// of the zone, as [`CommandError::Frozen`] is, and not a configuration that does not
    /// validate.
    #[error("{0}")]
    ZoneState(ConfigError),

    /// The revision that runs is not the one that the caller checked the change against, and
    /// nothing was recorded ([`ConfigManager::submit_on`], [`ConfigManager::refuse_on`]). The caller
    /// reads the configuration again and checks again.
    #[error(
        "the configuration moved past revision {base} while the change was checked, and nothing \
         was recorded. Send it again"
    )]
    Moved { base: u64 },

    /// The change creates a file that the configuration holds already. A route that makes a whole
    /// zone answers it as a zone that exists.
    #[error("{0}")]
    Exists(ConfigError),

    /// The change deletes a file that the configuration does not hold. A route that deletes a
    /// whole zone answers it as a zone that is not there.
    #[error("{0}")]
    Missing(ConfigError),

    /// Submitted against a revision that is no longer current, or against a record of its number
    /// that does not run, as from before a restore. `submitted` names what was sent.
    ///
    /// Applying it would discard whatever the revisions in between did, without
    /// saying so. A submitter that meant to overwrite sends `None`.
    #[error(
        "submitted against {submitted}, and the current revision is {current}. The change was \
         written against a configuration that does not run here. Send no revision to mean \
         whatever is current"
    )]
    Stale { submitted: String, current: String },

    /// Recorded, applied, and already answered.
    ///
    /// Not an error in the usual sense. It is here because the caller has to
    /// tell it from a fresh application, and it carries the original outcome so
    /// a retry gets the same answer as the attempt it is retrying.
    #[error("command {} was already applied, as revision {}", .0.id, .0.revision)]
    AlreadyApplied(Applied),

    /// This identifier was used before and that attempt failed.
    ///
    /// A retry gets the answer the first attempt got, and that answer was no.
    /// The first version returned `AlreadyApplied` for every identifier it had
    /// seen, so retrying a refused command reported success. Found by review.
    #[error("command {id} was already refused: {problem}")]
    AlreadyFailed { id: CommandId, problem: String },

    /// This identifier was used before and that attempt has not finished.
    ///
    /// Usually an earlier run: `submit` holds the lock for a whole command, so
    /// nothing else is part-way through while one is being applied. It also
    /// happens inside one run when step 5 fails, which leaves a row at `staged`
    /// with its generation already running. Either way recovery settles it, and
    /// the retry after that gets an answer.
    #[error("command {id} is at {state}, and recovery has not settled it yet")]
    Unfinished { id: CommandId, state: CommandState },

    /// This identifier names a command that made no revision, a change of the records of a zone
    /// such as an RFC 2136 update, and this one is a change of the configuration. One identifier
    /// names one command.
    #[error(
        "command {id} names a change of the records of a zone, which makes no revision. Send \
         the change with an identifier of its own"
    )]
    NotARevision { id: CommandId },

    /// A write to the control database failed.
    ///
    /// What is running depends on where it failed. Before the pointer moved,
    /// the previous generation is still running. After it, the new one is, and
    /// the command's row stays at `staged` for recovery to settle.
    #[error("{0}")]
    Storage(#[from] StoreError),

    /// The server is stopping, and [`ConfigManager::close`] closed the applier. Nothing was read
    /// or written for the command: no row, no file, no publish. So a retry once the server is back
    /// gets an answer of its own.
    #[error("the server is stopping, and takes no change")]
    Stopping,
}

impl CommandError {
    /// This error as a log line shows it: the summary of a refusal of a file, and the code's own
    /// words for the rest, never a value that a file or a request held.
    #[must_use]
    pub fn logged(&self) -> crate::error::Logged {
        match self {
            Self::Invalid(error)
            | Self::Frozen(error)
            | Self::ZoneState(error)
            | Self::Exists(error)
            | Self::Missing(error) => error.logged(),
            Self::Stale { .. } => crate::error::Logged::new(
                "the change was made against a revision that is no longer the current one",
            ),
            Self::AlreadyFailed { id, .. } => {
                crate::error::Logged::new(format!("command {id} was already refused"))
            }
            Self::Moved { .. }
            | Self::AlreadyApplied(_)
            | Self::Unfinished { .. }
            | Self::NotARevision { .. }
            | Self::Storage(_)
            | Self::Stopping => crate::error::Logged::new(self.to_string()),
        }
    }
}

/// Whether the command applier still takes commands. Behind its lock, so a writer reads it under
/// the lock it is about to write with, and [`ConfigManager::close`] closes it when no writer holds
/// the lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gate {
    Open,
    Closed,
}

/// The applier is closed ([`ConfigManager::close`]). Each writer turns it into its own refusal.
#[derive(Debug)]
struct Closed;

impl From<Closed> for CommandError {
    fn from(_: Closed) -> Self {
        CommandError::Stopping
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod absent_files;
pub mod acme;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod attempts;
mod audit_prune;
mod blocks;
mod checkpoint;
mod cut;
mod escapes;
mod expiry_sweep;
pub mod export;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod file_limit;
mod freeze;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod grants_tests;
pub(crate) mod hand_edit;
#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod held_generation;
#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod held_projection;
#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod held_rescue;
#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod held_walk;
mod journal_prune;
mod ledger_prune;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod list_digests;
mod lists;
mod owed_lists;
pub(crate) use owed_lists::{OwedLists, lists_of};
mod prune_rounds;
pub mod record_answer;
pub mod record_change;
mod record_expiry;
mod record_prune;
mod record_recovery;
pub mod record_submit;
pub mod record_times;
mod remake;
mod rollback;
mod room;
mod row_changes;
mod set_names;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod skipped_names;
mod statement;
mod stub_restore;
mod stub_trace;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod telemetry_place;
mod thaw;
mod updates;
pub mod view;
mod witness;
pub use audit_prune::AUDIT_BATCH;
pub use checkpoint::JournalCount;
pub use checkpoint::{
    CHECKPOINT_BYTES, CHECKPOINT_RETRY_SECONDS, CHECKPOINT_RETRY_TRANSACTIONS,
    CHECKPOINT_TRANSACTIONS, CHECKPOINT_WAIT_SECONDS, Checkpointed, HandCheckpoint,
    StoppedCheckpoint,
};
pub use cut::{Cut, CutDecision};
pub use expiry_sweep::{
    ClockBlock, ExpiryOutcome, PassedOver, SweepCheck, SweepFinished, SweepRecorded,
};
pub use freeze::Freeze;
#[cfg(test)]
pub(crate) use freeze::JOURNAL_READS;
pub(crate) use freeze::{Held, Waiting};
pub use journal_prune::Pruned;
pub use lists::DifferenceLists;
pub use prune_rounds::{
    HoldPhase, Marked, PruneEvent, PruneFailure, PruneKind, ROUND_BATCHES, ROUND_TIME, Rounds,
    RoundsEnd,
};
pub use record_prune::WINDOW_BATCH;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use remake::fail_journal_step_for_tests;
pub use remake::{Gone, JournalCommandError, Remake, RemakeDecision};
pub use set_names::check_set_names;
pub use statement::{
    NextStart, Stated, Statement, StatementDecision, StatementMade, stated_from_flags,
    statement_finished_line,
};
pub use stub_restore::StubAtRestore;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use thaw::fail_next_thaw_append_for_tests;
pub use thaw::{Thaw, ThawSerial};
pub use updates::{Replayed, UpdateDone, UpdateFailed, ZoneState, update_command};
pub use witness::{
    FrozenPastRestore, RestoreJudgment, RestoreOutcome, RestoreStage, RestoredRow, RunningKind,
    WitnessHereKind, WitnessPreflight, WitnessRestore, WitnessRestoreError, WitnessRestoreRefused,
    WitnessRestored, frozen_past_restore, restore_holds_witness, restore_judgments,
    restore_settle_line,
};
pub use witness::{
    MoveOutcome, OpenedWitness, STOP_BOUND, STOP_FENCED, STOP_FREEZE_UNCERTAIN, STOP_HISTORY_LOST,
    STOP_WAITS, WitnessAccepted, WitnessCommandDone, WitnessCommandError, WitnessListing,
    WitnessStartError, WitnessStarted, command_settle_line, witness_list,
};
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub use witness::{WitnessCommandStop, stop_next_witness_command_for_tests};

/// The one writer of every config file.
pub struct ConfigManager {
    roots: Roots,
    generations: Generations,
    control: ControlStore,
    /// Serializes application, and is held across the whole of one command.
    ///
    /// That looks heavy-handed next to everything else in this server, and it
    /// is right here: a configuration change is rare, it takes milliseconds,
    /// and the alternative is a carefully argued interleaving that nobody will
    /// re-derive in two years.
    applying: Mutex<Gate>,
    /// Set by [`ConfigManager::close`] before it waits for the lock, so a writer that queued on
    /// the lock before the close, and gets it first, refuses all the same. The gate alone let the
    /// writers that waited ahead of the close write one after another. Review found it.
    closing: std::sync::atomic::AtomicBool,
    /// Where an activated generation is published, when the server is running.
    ///
    /// `None` for a command-line tool that only writes files: nothing is serving,
    /// so there is nothing to publish to.
    live: Option<Arc<Live>>,
    /// What has to succeed before a generation becomes current.
    ///
    /// Binding a listener is the case this exists for. It fails for reasons that
    /// are facts about the machine rather than about the configuration, and it
    /// must fail **before** anything is published: a snapshot promising a
    /// listener that does not exist is worse than a change that did not happen.
    ///
    /// A closure rather than a trait, because there is one implementation and it
    /// lives in the binary. `config` cannot call `server` (the crate map runs the
    /// other way), so the binary hands the check in.
    preflight: Option<Preflight>,
    /// What a dry run checks of a generation beside the checks of its set: every refusal of the
    /// preflight that binds nothing. The save never runs
    /// it, because the preflight runs each of those refusals itself.
    check: Option<Check>,
    /// Write a file under a name the walk skips, or a new name outside ASCII, as a build before
    /// those refusals did, so a test can make the revision such a build left behind
    /// ([`ConfigManager::older_build_for_tests`]).
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    older_build: std::sync::atomic::AtomicBool,
    /// The place of the telemetry store that a `node.toml` asks for, in the tests of the write path
    /// before the keys of task 19 exist ([`ConfigManager::places_for_tests`]).
    #[cfg(test)]
    places_for_tests: std::sync::OnceLock<PlaceOfText>,
    /// What makes the new generation the one being served.
    ///
    /// Called with the lock still held, **before** the publish. That is what makes
    /// the whole change one step: preflight, commit, publish, in order, with
    /// nothing else applying in between. Doing it from a task woken by the `watch`
    /// channel instead let two commands both preflight before either committed,
    /// and the second one then decided against listeners that the first was about
    /// to change. Found by review.
    ///
    /// The hook is given the snapshot as an argument and must not read `Live` to
    /// find it: the published pointer still holds the generation before this one
    /// until the hook returns. That order is deliberate, so that a revision a
    /// reader can see is a revision the query path is already running.
    commit: Option<Committed>,
    /// What makes the zones of an RFC 2136 update the ones being served, when the server is
    /// running. A second hook beside `commit`, because an update changes the zones alone: the
    /// commit of a generation reloads every part of the server and needs its preflight first.
    /// Review found an update that ran it without the preflight emptying the served certificate
    /// of an ACME source.
    zones_commit: Option<ZonesCommitted>,
    /// What a freeze asks of the updates that the query path let in and the applier has not
    /// answered, so it waits for them first. `None` for the command line
    /// offline: no server, so no queue, and a freeze waits for nothing.
    updates_waiting: Option<UpdatesWaiting>,
    /// Where the journal of each zone stood after the last transaction this process appended,
    /// or that an append did not settle. Under the lock of the applier
    /// (`command/updates.rs`).
    heads: view::Counted<std::collections::HashMap<zone::ZoneId, updates::Head>>,
    /// The zones that the replay of the start stopped, with the reason, which every generation of
    /// this process keeps stopped (`command/updates.rs`).
    stopped: Mutex<std::collections::HashMap<zone::ZoneId, Arc<str>>>,
    /// The zones of [`ConfigManager::stopped`] that this process stopped because their journal
    /// differs from what it wrote, with the reason. Each generation that changes and
    /// marks one is refused with that reason, and each goes with its stop.
    differing: Mutex<std::collections::HashMap<zone::ZoneId, Arc<str>>>,
    /// The zones that owe the result of a change of records, one each at most, which no writer of
    /// the zone's journal passes (ADR-095 Decision 6, [`ConfigManager::owed_barrier`]). `None`
    /// holds every zone: a command whose zone the ledger does not give.
    owed: Mutex<std::collections::BTreeMap<Option<zone::ZoneId>, Owed>>,
    /// The zones that the recovery of the start stopped, and whether it stopped every zone, which
    /// the replay of the start and every generation keep ([`record_recovery::StartStops`]).
    start_stops: Mutex<record_recovery::StartStops>,
    /// The zones that the replay of the start left serving their files, or whose missing journal an
    /// update could not make again, with the reason: one source of the zones the health report
    /// names at their files. A zone leaves it when the check of a remake passes, when `bound`
    /// accepts it for an update, or when a generation deletes it (`command/updates.rs`).
    at_files: view::Counted<std::collections::HashMap<zone::ZoneId, Arc<str>>>,
    /// The freeze that stands of each zone, read from its journal at the start and kept for each
    /// generation.
    frozen: Mutex<std::collections::HashMap<zone::ZoneId, zone::journal::Frozen>>,
    /// The state of each zone with the live snapshot, which the applier publishes as it lets its
    /// lock go, so a reader of the zones takes no lock (`command/view.rs`).
    view: arc_swap::ArcSwapOption<view::ZoneView>,
    /// The view that a writer under the lock built last, published or not, so the next build of
    /// the same state takes it up rather than build it again (`command/view.rs`).
    view_prepared: arc_swap::ArcSwapOption<view::ZoneView>,
    /// The store of the times of the records, what this process knows of each zone, and the queue
    /// of the lock that runs (ADR-307, `command/record_times.rs`). Counted, so each change builds a
    /// new view.
    times: view::Counted<record_times::TimesState>,
    /// Whether a replay filled [`ConfigManager::frozen`]: the replay of the start, or the check of
    /// a generation. From then on the map is what a writer of the files of a zone reads, rather
    /// than the journal (`command/freeze.rs`).
    frozen_read: std::sync::atomic::AtomicBool,
    /// Each wait of the files of a zone that a pass of the watcher logged, by the zone and what
    /// they wait for: the sequence of a freeze, a journal that did not say, or a doubt of the
    /// freeze state. Shared by every reconciler of the process, so one wait is logged once
    /// (`watcher.rs`).
    logged_waiting: Mutex<std::collections::BTreeSet<(zone::ZoneId, freeze::WaitKey)>>,
    /// Each new zone that a pass of the watcher logged as waiting for a vanished frozen directory,
    /// with that zone.
    logged_moves: Mutex<std::collections::BTreeSet<(zone::ZoneId, zone::ZoneId)>>,
    /// Why the last append of a thaw failed, by its zone, for the answer of the thaw that made it
    /// (`command/thaw.rs`). The hold of the thaw comes from the journal, not from this.
    thaw_problem: Mutex<Option<(zone::ZoneId, String)>>,
    /// The zones due for a checkpoint, the checkpoints that failed, and the limits of the triggers
    /// (`command/checkpoint.rs`).
    checkpoints: Mutex<checkpoint::Checkpoints>,
    /// The zones due for the prune of their journal, with the moment each became due
    /// (`command/journal_prune.rs`, ADR-151).
    prunes: Mutex<journal_prune::Prunes>,
    /// The clock gate of the process, for the write-path refusal of a negative trust anchor.
    ///
    /// `None` where nobody handed one in, and then the refusal reads the bounds of `until` alone.
    /// The binary hands in the gate the query path reads, so both agree on the clock.
    clock: Option<Arc<tadoru_core::ClockGate>>,
    /// The frame of the ledger arm of the prunes for this process (ADR-166 point 2,
    /// `command/ledger_prune.rs`), set at its first batch, under the lock of the applier.
    ledger_frame: Mutex<Option<state::LedgerFrame>>,
    /// The serial witness and its rows, from [`ConfigManager::open_witness`] at the start of the
    /// server (ADR-194, `command/witness.rs`). `None` for the command line, which never opens it.
    witness: Mutex<Option<witness::Held>>,
    /// The copy of the first and the last serial of each row of the witness, which the witness
    /// stores again at each change of its rows, so a reader takes no lock of the witness.
    /// `None` until [`ConfigManager::open_witness`].
    witness_serials: std::sync::Arc<arc_swap::ArcSwapOption<witness::Serials>>,
    /// Each quarantine row, with its `until`, its arc of old serials and its command, by apex in
    /// lowercased wire form, which [`ConfigManager::open_witness`] reads at the start. A leaf lock
    /// of its own, so a publish takes no lock of the witness (`command/lists.rs`, `03-ixfr.md`
    /// tasks 11a, 14b5 and 15a2).
    whole_zone_times: Mutex<std::collections::BTreeMap<Vec<u8>, state::QuarantineRow>>,
    /// The apexes whose new history this process said, so each says it once (`command/lists.rs`).
    histories_said: lists::Said,
    /// What the start and the generations of this process found of the freeze state of each zone
    /// that they read (ADR-309, `command/witness/freeze.rs`).
    freeze_doubts: Mutex<witness::FreezeDoubts>,
    /// Whether each publish keeps the differences of its zones (`command/lists.rs`, `03-ixfr.md`).
    difference_lists: DifferenceLists,
    /// The commands that this process refused where the ledger did not take the write of `failed`,
    /// so their rows still say `staged` or `received`. Their revisions never ran, so a rollback
    /// and its difference refuse them as they refuse a row that says `failed`
    /// ([`ConfigManager::row_failed`]). The applier also deletes the generation of each, so the
    /// next start writes the row off, and this set is what refuses in this process until then.
    /// Written under the lock of the applier. It holds one id for each refusal whose write of
    /// `failed` failed too, for the life of the process, and nothing prunes it: the ledger
    /// refuses the record of a change before it refuses that write, so it grows only on a ledger
    /// that fails between two writes.
    unwritten_failures: Mutex<std::collections::BTreeSet<CommandId>>,
    /// The lists of `pending-lists.toml` whose command this process judged where the write that
    /// takes them out of the record failed, by path and digest (task 10d of
    /// `11-console-parity/02-allow-and-block-lists.md`). A walk takes them as owed no more, so a
    /// judged list is not judged again while the record still names it. The next write of the
    /// record that holds clears the set.
    spent_lists: Mutex<std::collections::BTreeSet<(PathBuf, [u8; 32])>>,
    /// Whether readers can see a record of owed lists, or its delete, that no flush of the state
    /// root has confirmed: a flush that failed after its rename, or a record that an earlier
    /// process wrote. The next pass flushes before its first command, and only a flush that
    /// succeeds clears it (review PL10-A-002). True at the open.
    owed_unconfirmed: std::sync::atomic::AtomicBool,
}

/// Run before the zones of an RFC 2136 update are published, to make them the ones being served.
///
/// An update changes the zones and nothing else, and it makes no revision. So this
/// reloads the zones alone. Called with the config manager's lock held, under the same two rules as
/// [`Committed`].
pub type ZonesCommitted = Box<dyn Fn(&Arc<zone::Zones>) + Send + Sync>;

/// The queue of updates of the query path, as a freeze reads it: how many updates of a zone the
/// query path let in that the command applier has not answered, and how long one of them waits at
/// most, which is the deadline of its query.
///
/// A hook beside `commit` and `zones_commit`, because `config` never depends on the query path.
/// The binary hands it in from its queue. A freeze waits until the queue of its zone is empty, at
/// most for that deadline, before it takes the lock of the applier, so an update that the query
/// path let in before the freeze applies before it rather than meeting it
/// ([`ConfigManager::freeze`]). Without the hook, as for the command line offline, there is no
/// queue and the freeze waits for nothing.
pub struct UpdatesWaiting {
    /// How many updates of a zone wait for the command applier.
    pub waiting: Box<dyn Fn(&zone::ZoneId) -> usize + Send + Sync>,
    /// The longest that a freeze of a zone waits for its queue from now: until the latest
    /// deadline of an update of the zone that holds a place, as its query took it.
    pub longest: Box<dyn Fn(&zone::ZoneId) -> std::time::Duration + Send + Sync>,
    /// Close the queue of a zone for a freeze that begins, so it takes no new update from then on
    /// and its count can only fall. The query path refuses such an update as an update of a frozen
    /// zone. Without it, an update let in after the count read zero would meet the freeze though
    /// the query path let it in while the zone was thawed. Review found that.
    pub close: Box<dyn Fn(&zone::ZoneId) + Send + Sync>,
    /// End one `close` of the queue of a zone, whatever the freeze came to.
    pub open: Box<dyn Fn(&zone::ZoneId) + Send + Sync>,
}

/// Checked after validation and before anything is written.
///
/// `Ok` means the change can be served. `Err` carries what to tell the operator,
/// and the command is refused with it in the audit log.
///
/// Called with the config manager's lock held, so the same two rules as
/// [`Committed`] apply: do not call back into the manager, and do not be slow.
pub type Preflight = Box<dyn Fn(&Snapshot) -> Result<(), String> + Send + Sync>;

/// The half of a [`Preflight`] that binds nothing, for a dry run, which holds no port.
///
/// `Ok` means the change can be served as far as a check that binds nothing can say. `Err`
/// carries what to tell the operator. Called with the config manager's lock held, under the
/// rules of [`Preflight`].
pub type Check = Box<dyn Fn(&Snapshot) -> Result<(), String> + Send + Sync>;

/// Run before the generation is published, to make it the one being served.
///
/// It returns nothing, because there is nothing it can refuse: what could fail
/// was done by the preflight, and everything here is a pointer write or handing
/// an already-bound socket to a task.
///
/// The snapshot arrives as the argument, and reading `Live` instead would find the
/// generation before this one: the publish follows this, so that a revision a
/// reader can see is a revision the query path is already running.
///
/// Called with the config manager's lock held. So it must not submit a command or
/// reconcile, which would wait for a lock its own caller holds, and it must not
/// do anything slow: a configuration change is rare, and this is the window in
/// which no other change can be applied.
pub type Committed = Box<dyn Fn(&Snapshot) + Send + Sync>;

impl ConfigManager {
    /// Open the store and the generations under the roots, as their owner.
    ///
    /// For a process holding the state root's lock, which is the server and a command
    /// line with no server running.
    pub fn open(roots: &Roots) -> Result<Self, CommandError> {
        Self::opened(roots, Ownership::Owner)
    }

    /// Open them beside a server that owns the state root.
    ///
    /// Two things the owner does are skipped. The sweep of interrupted staging
    /// directories, because a `.staging.` directory is how a change is being written
    /// right now, and deleting one makes the owner's change fail. And recording a first
    /// boot, because what this server wrote into the config root is the owner's record to
    /// keep. Found by a test that ran a change and a backup together.
    ///
    /// This is a reader by intent rather than by type. `submit` on the value this returns
    /// still writes, and a caller that does that is writing a state root somebody else
    /// owns.
    ///
    /// What it does write is the databases opening: SQLite makes its own side files, and a
    /// migration takes the write lock and applies. That is the case ADR-026 covers, where
    /// two processes open one database and the second finds the work done.
    pub fn open_beside(roots: &Roots) -> Result<Self, CommandError> {
        Self::opened(roots, Ownership::Reader)
    }

    /// [`ConfigManager::open_beside`] over the generations, the journals and the config root of
    /// `roots`, with the ledger of the directory `ledger` in place of the one of the state root:
    /// for the dry run of a restore, which judges the frozen journals of the node as the run
    /// judges them, from the scratch copy of the ledger that it settled, and opens no database of
    /// the node. It is a reader by intent,
    /// as `open_beside` is.
    pub fn open_beside_ledger_at(roots: &Roots, ledger: &Path) -> Result<Self, CommandError> {
        let generations = Generations::new(&roots.state.path);
        generations.prepare(Ownership::Reader)?;
        let control = ControlStore::open(ledger)?;
        Ok(Self::of_store(roots, generations, control))
    }

    fn opened(roots: &Roots, ownership: Ownership) -> Result<Self, CommandError> {
        let generations = Generations::new(&roots.state.path);
        generations.prepare(ownership)?;
        let control = ControlStore::open(&roots.state.path)?;
        let manager = Self::of_store(roots, generations, control);
        if ownership == Ownership::Owner {
            manager.record_a_first_boot()?;
        }
        Ok(manager)
    }

    /// A manager over `generations` and `control` as they are, which does nothing at its opening.
    fn of_store(roots: &Roots, generations: Generations, control: ControlStore) -> Self {
        Self {
            roots: roots.clone(),
            generations,
            control,
            applying: Mutex::new(Gate::Open),
            closing: std::sync::atomic::AtomicBool::new(false),
            live: None,
            preflight: None,
            check: None,
            #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
            older_build: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            places_for_tests: std::sync::OnceLock::new(),
            commit: None,
            zones_commit: None,
            updates_waiting: None,
            heads: view::Counted::default(),
            stopped: Mutex::default(),
            differing: Mutex::default(),
            owed: Mutex::default(),
            start_stops: Mutex::default(),
            at_files: view::Counted::default(),
            frozen: Mutex::default(),
            view: arc_swap::ArcSwapOption::empty(),
            view_prepared: arc_swap::ArcSwapOption::empty(),
            times: view::Counted::default(),
            frozen_read: std::sync::atomic::AtomicBool::new(false),
            logged_waiting: Mutex::default(),
            logged_moves: Mutex::default(),
            thaw_problem: Mutex::default(),
            checkpoints: Mutex::default(),
            prunes: Mutex::default(),
            clock: None,
            ledger_frame: Mutex::default(),
            witness: Mutex::default(),
            witness_serials: std::sync::Arc::default(),
            whole_zone_times: Mutex::default(),
            histories_said: lists::Said::default(),
            freeze_doubts: Mutex::default(),
            difference_lists: DifferenceLists::Off,
            unwritten_failures: Mutex::default(),
            spent_lists: Mutex::default(),
            owed_unconfirmed: std::sync::atomic::AtomicBool::new(true),
        }
    }

    /// Publish every activated generation here.
    #[must_use]
    pub fn with_live(mut self, live: Arc<Live>) -> Self {
        self.live = Some(live);
        self
    }

    /// Check this before a generation becomes current, and refuse the command
    /// when it fails.
    #[must_use]
    pub fn with_preflight(mut self, preflight: Preflight) -> Self {
        self.preflight = Some(preflight);
        self
    }

    /// Check this in a dry run, in place of the preflight, and refuse the change when it fails.
    #[must_use]
    pub fn with_check(mut self, check: Check) -> Self {
        self.check = Some(check);
        self
    }

    /// Write a file under a name the walk skips, or a new name outside ASCII or in another case,
    /// while `on`, as a build before those refusals did, so a test can make the revision such a
    /// build left behind. Only in a test build with debug
    /// assertions: `cargo build --release --all-targets` turns `test-support` on for the binary as
    /// well, and the release binary must not hold a way past the refusal.
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    pub fn older_build_for_tests(&self, on: bool) {
        self.older_build
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// A build without debug assertions holds no hook above. A twin of its name makes such a build
    /// fail to compile where the gate is lost.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn older_build_for_tests(&self) {}

    /// Read the place of the telemetry store that a `node.toml` asks for through `place`, in the
    /// running revision and in the revision that a command makes, as the keys of task 19 will.
    /// `None` from it is a file whose place does not
    /// read. Only in the tests of this crate, so no build of the server holds it.
    #[cfg(test)]
    pub(crate) fn places_for_tests(&self, place: PlaceOfText) {
        assert!(
            self.places_for_tests.set(place).is_ok(),
            "one reader of the place for each manager"
        );
    }

    /// Read this gate before a new or changed negative trust anchor is written.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<tadoru_core::ClockGate>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Run this after a generation is published, to start serving it.
    #[must_use]
    pub fn with_commit(mut self, commit: Committed) -> Self {
        self.commit = Some(commit);
        self
    }

    /// Hand in what makes the zones of an RFC 2136 update the ones being served.
    pub fn with_zones_commit(mut self, zones_commit: ZonesCommitted) -> Self {
        self.zones_commit = Some(zones_commit);
        self
    }

    /// Hand in the queue of updates of the query path, which a freeze waits for
    /// ([`UpdatesWaiting`]).
    #[must_use]
    pub fn with_updates_waiting(mut self, updates_waiting: UpdatesWaiting) -> Self {
        self.updates_waiting = Some(updates_waiting);
        self
    }

    /// What is running, when a snapshot has been published.
    pub fn live(&self) -> Option<&Arc<Live>> {
        self.live.as_ref()
    }

    /// What running one revision means, read from the generation itself.
    ///
    /// The generation is the truth and the config root is a copy of it,
    /// so this is what a start publishes. Reading the
    /// config root instead would run the server on a copy that a half-finished
    /// projection or an unimported edit can differ from.
    ///
    /// The zones are at their files and unchecked ([`crate::Unserved`]): neither the rules of
    /// their records nor the checks of the zones across the files have run on them. The start
    /// runs those on the zones it serves ([`ConfigManager::replay_and_publish`]).
    pub fn snapshot_of(&self, revision: u64) -> Result<crate::Unserved, CommandError> {
        let files = self.files_of(revision)?;
        validate(
            &files,
            &self.roots,
            revision,
            crate::cross_file::Judged::Running,
        )
    }

    /// On a first boot, take the config root as the starting point.
    ///
    /// Everything in it is recorded, not only what `prepare` wrote: a config
    /// root somebody filled in before the first start is the configuration they
    /// meant, and there is no earlier state for it to be an edit against.
    /// Without this the record is empty, every file looks like somebody's, and
    /// the first command keeps a copy of every one of them. Found by review:
    /// the first generation had no baseline at all.
    ///
    /// An empty record with a generation already running is a different thing:
    /// the record was lost. Everything then looks edited, which leaves it alone
    /// and hands the question to the reconcile. That is the cautious direction,
    /// and it is deliberate.
    fn record_a_first_boot(&self) -> Result<(), CommandError> {
        let state = &self.roots.state.path;
        let record = Record::read(state);
        if record.usable().is_some() {
            return Ok(());
        }
        if self
            .generations
            .current()
            .map_err(CommandError::Invalid)?
            .is_some()
        {
            // The record was lost. Nothing here guesses what that means: the
            // pass in `05-file-watcher.md` decides, and what it decides is to
            // judge nothing until the record can be trusted again.
            tracing::error!(
                "there is no record this server can use of what it wrote into \
                 the config root"
            );
            return Ok(());
        }
        let files = read_set(&self.roots.config.path)?;
        self.record_files(&files)
    }

    /// Record a file set as this server's own work.
    ///
    /// One caller, the first boot above: the config root **is** the configuration
    /// somebody meant, so there is no earlier state for any of it to be an edit
    /// against. Where the record is lost and the config root is exactly the
    /// running generation, the pass of the watcher rebuilds the record itself,
    /// from the bytes it compared, one file at a time
    /// (`watcher::without_a_record`).
    ///
    /// The **caller's** file set, not a fresh read of the directory. A save that
    /// lands between the caller's read and this write would otherwise be
    /// recorded as this server's own work, and the next pass would write the
    /// generation over it without keeping a copy. Recording the bytes the
    /// decision was made on leaves that save looking like what it is.
    pub(crate) fn record_files(&self, files: &FileSet) -> Result<(), CommandError> {
        let mut record = Projection::default();
        for (path, (contents, _)) in files {
            record.set(path, contents);
        }
        record.write(&self.roots.state.path)?;
        Ok(())
    }

    pub fn roots(&self) -> &Roots {
        &self.roots
    }

    pub fn generations(&self) -> &Generations {
        &self.generations
    }

    /// The digest of each file of one revision, by its path, from the manifest that was recorded
    /// for it, which a pass of the watcher compares the config root with.
    ///
    /// The manifest rather than a fresh hash of the files of the generation. The record of what
    /// this server wrote names the same digests, so the watcher and the projection judge a file
    /// by one answer. A generation file damaged on disk then leaves the config root looking
    /// edited, rather than looking like what is running, and the command that edit makes meets
    /// [`ConfigManager::verified_base`], which refuses the damaged revision with its way out.
    /// So trusting the manifest trusts nothing that a command does not check first. With no
    /// record of the revision, the pass judges nothing, as a command applies nothing.
    ///
    /// The import of a zone reads it too: the files of the zone and the digest of its
    /// `records.zone`, from the record alone, so the prune of the generation of a revision that
    /// stopped running does not fail the import.
    pub fn recorded_digests(
        &self,
        revision: u64,
    ) -> Result<crate::generation::Digests, CommandError> {
        let Some(generation) = self.recorded_generation(revision)? else {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &self.generations.directory(revision),
                "generation",
                format!(
                    "there is no record of revision {revision} to compare the config root \
                     with. Roll back to a revision that verifies, or restore from a backup"
                ),
            )));
        };
        Ok(generation
            .manifest
            .into_iter()
            .map(|entry| (entry.path, entry.digest))
            .collect())
    }

    /// The files that the record of the running revision names under a name that the walk of the
    /// config root skips (`watcher::skipped`), with that revision, or `None` where it names none. A
    /// build before the write path refused such a name could write one. The walk never reads it,
    /// so the next change leaves it out and a rollback to the revision is refused. The start and
    /// the restore say so, before they adopt anything.
    pub fn skipped_in_current(&self) -> Result<Option<SkippedFiles>, CommandError> {
        let Some(revision) = self.generations.current().map_err(CommandError::Invalid)? else {
            return Ok(None);
        };
        let Some(record) = self.recorded_generation(revision)? else {
            return Ok(None);
        };
        let paths: Vec<PathBuf> = record
            .manifest
            .iter()
            .filter(|entry| crate::watcher::skipped(&entry.path).is_some())
            .map(|entry| entry.path.clone())
            .collect();
        Ok((!paths.is_empty()).then_some(SkippedFiles { revision, paths }))
    }

    /// The refusal of a rollback to `revision` where its record names a file under a name that
    /// the walk of the config root skips ([`skipped_record_refusal`]), or `None` where it names
    /// none or no record of the revision reads. For a backup, which carries such a revision with
    /// its history and says that a restore of it cannot roll back to it.
    pub fn skipped_refusal(&self, revision: u64) -> Result<Option<ConfigError>, CommandError> {
        Ok(self
            .control
            .by_revision(revision)?
            .and_then(|row| skipped_record_refusal(&row)))
    }

    /// What one revision holds, as a file set.
    pub fn files_of(&self, revision: u64) -> Result<FileSet, CommandError> {
        read_set(&self.generations.directory(revision)).map_err(CommandError::Invalid)
    }

    /// One file of a revision, read alone, as the manifest recorded for the revision holds it.
    ///
    /// `None` where the revision holds no file at `path`. The read follows no link, waits on no
    /// pipe, stops at the bound of the file's kind, and refuses bytes other than the recorded
    /// ones ([`read_recorded`]). A revision with no record is refused, because there is nothing to
    /// hold its file to, and so is a file in the generation that its manifest does not name: that
    /// is a generation nobody recorded, which [`Generations::verify`] refuses as well. For a
    /// caller that wants one file of a generation that can hold `MAX_TOTAL_BYTES`:
    /// [`ConfigManager::files_of`] reads the whole of it.
    ///
    /// The problem of each refusal says what is wrong with the file and not where the state root
    /// is, so a caller can show it without the path.
    pub fn file_of(
        &self,
        revision: u64,
        path: &std::path::Path,
    ) -> Result<Option<Vec<u8>>, CommandError> {
        let directory = self.generations.directory(revision);
        let Some(generation) = self.recorded_generation(revision)? else {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &directory.join(path),
                "generation",
                "has no record of its revision to hold it to",
            )));
        };
        // A name the walk skips is not a file of the revision to [`ConfigManager::files_of`]
        // either, so the two agree about what a revision holds.
        // Nor is a path that is not one inside the generation: absolute, empty, or with a `..`.
        // The look at the disk below must not step outside it.
        let inside = path.components().next().is_some()
            && path
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)));
        if !inside || crate::watcher::skipped(path).is_some() {
            return Ok(None);
        }
        if let Some(entry) = generation.manifest.iter().find(|entry| entry.path == path) {
            return read_recorded(&directory, entry)
                .map(Some)
                .map_err(CommandError::Invalid);
        }
        // Not in the manifest, and so not in the revision, unless it is on the disk anyway.
        // Answering "no such file" for one that is there hid the damage. Review found it.
        let there = directory.join(path);
        match std::fs::symlink_metadata(&there) {
            Ok(_) => Err(CommandError::Invalid(ConfigError::invalid(
                &there,
                "generation",
                "is in the generation and not in what was recorded for it",
            ))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(CommandError::Invalid(ConfigError::unreadable(
                &there, &error,
            ))),
        }
    }

    /// The files of zone `id` in the generation that `record` describes, read alone, as
    /// [`ConfigManager::files_of`] would hold them: keyed and scoped by their path, with a name the
    /// walk skips left out.
    ///
    /// The files are the ones in `zones/<id>/`, which is where a zone's `zone.toml`, its
    /// `records.zone` and every file it includes sit (`crate::zones::placement_of`). Each is read
    /// as the manifest records it ([`read_recorded`]), and a file in that directory that the
    /// manifest does not name is refused, as [`ConfigManager::file_of`] refuses one. An empty set
    /// is a zone the revision does not hold. For a caller that needs one zone of a generation
    /// that can hold `MAX_TOTAL_BYTES`: the reader of the whole set held all of it for one zone.
    pub(crate) fn zone_files_in(
        &self,
        record: &ConfigGeneration,
        id: &zone::ZoneId,
    ) -> Result<FileSet, CommandError> {
        let directory = self.generations.directory(record.revision);
        let inside = Path::new(crate::zones::DIR).join(id.as_str());
        // The directory of the zone, each step opened relative to the one before it with no link
        // followed. A link in place of `zones` or of the zone's own directory would be followed by
        // reads by the path, and the walk of the whole set refuses one. Review found the reader
        // following it, and the plan pass of the walk through held directories the window
        // between a look at each step and the reads by path.
        let zones_name = std::ffi::OsStr::new(crate::zones::DIR);
        let zone_name = std::ffi::OsStr::new(id.as_str());
        let opened = crate::walk::Directory::root(&directory).and_then(|top| {
            let zones = top.open(zones_name)?;
            let zone = zones.open(zone_name)?;
            Ok((top, zones, zone))
        });
        let chain = match opened {
            Ok(chain) => Some(chain),
            Err(crate::walk::Refused::Missing(_)) => None,
            Err(refused) => {
                return Err(CommandError::Invalid(refused.into_config("configuration")));
            }
        };
        let held = chain.as_ref().map(|(_, _, zone)| zone);
        let mut files = FileSet::new();
        for entry in &record.manifest {
            let path: PathBuf = entry.path.components().collect();
            let of_this_zone =
                path.parent() == Some(inside.as_path()) && path.components().count() == 3;
            if !of_this_zone || crate::watcher::skipped(&path).is_some() {
                continue;
            }
            let read = match (&held, path.file_name()) {
                (Some(held), Some(name)) => held
                    .read_file(name, max_bytes_of(&path))
                    .map_err(|refused| refused.into_config("configuration"))
                    .and_then(|contents| held_to_record(&directory.join(&path), contents, entry)),
                _ => read_recorded(&directory, entry),
            };
            let contents = read.map_err(CommandError::Invalid)?;
            let scope = scope_of(&path);
            files.insert(path, (contents, scope));
        }
        // The directory once, for a file that is there and not recorded: a generation nobody
        // recorded, which `verify` refuses as well.
        let Some((top, zones, held)) = &chain else {
            return Ok(files);
        };
        let unlisted = |refused: crate::walk::Refused| {
            CommandError::Invalid(refused.into_config("generation"))
        };
        for name in held.names().map_err(unlisted)? {
            let path = inside.join(name.map_err(unlisted)?);
            if crate::watcher::skipped(&path).is_some() || files.contains_key(&path) {
                continue;
            }
            return Err(CommandError::Invalid(ConfigError::invalid(
                &directory.join(&path),
                "generation",
                "is in the generation and not in what was recorded for it",
            )));
        }
        // The names still name the directories that were read: a zone directory replaced after
        // its open was answered from the one moved away. Found by review of the walk through held
        // directories.
        held.still_named(zones, zone_name).map_err(unlisted)?;
        zones.still_named(top, zones_name).map_err(unlisted)?;
        Ok(files)
    }

    /// What a directory holds, as a file set, with the same bounds and the same
    /// refusals the rest of this crate applies.
    pub fn files_in(&self, directory: &std::path::Path) -> Result<FileSet, CommandError> {
        read_set(directory).map_err(CommandError::Invalid)
    }

    /// The answer that a repeat of command `id` gets, where the ledger holds it, as
    /// [`ConfigManager::submit`] gives it: [`CommandError::AlreadyApplied`] and the other repeats.
    /// `None` where the ledger holds no command of that id.
    ///
    /// For a route that checks the state of the server before it submits. A repeat of a command
    /// that landed must get its first answer, whatever the state is now, so the route reads this
    /// first. Review found a retry of a creation refused because the defaults moved after it.
    pub fn repeat_of(&self, id: &CommandId) -> Result<Option<CommandError>, CommandError> {
        Ok(self.control.newest_attempt(id)?.map(repeat_answer))
    }

    /// Apply `command` where revision `base` still runs: the revision that the caller checked
    /// the state of the zones against. For a route that checks before it submits, such as that a
    /// zone of this id is a primary. Under the lock of the applier, a repeat of an id that the
    /// ledger holds gets its first answer, whatever runs. Where another revision runs, nothing is
    /// recorded, and the answer is [`CommandError::Moved`], so the caller checks again and a retry
    /// of its key is not refused for a revision it never wrote against. With `if_changed`, as
    /// [`ConfigManager::submit_if_changed`].
    pub fn submit_on(
        &self,
        command: Command,
        base: u64,
        if_changed: bool,
        now: i64,
    ) -> Result<Applied, CommandError> {
        self.submit_on_with(command, base, if_changed, Again::Never, now)
    }

    /// Apply `command`, a change of an API request sent with no key, where its id is derived from
    /// the change: [`ConfigManager::submit_on`] where the route gives a `base`, and else
    /// [`ConfigManager::submit_if_changed`]. A repeat of a change that landed gets its first
    /// answer. A repeat of a change that was refused is judged again as a new attempt,
    /// `<id>#<revision>`, because a refusal can come from the machine, the build or a stop of the
    /// server rather than from the change. The lookup runs under the lock, so a repeat
    /// that waited behind an attempt gets its answer where it landed, and is judged again where it
    /// was refused.
    pub fn submit_without_key(
        &self,
        command: Command,
        base: Option<u64>,
        now: i64,
    ) -> Result<Applied, CommandError> {
        match base {
            Some(base) => self.submit_on_with(command, base, true, Again::Always, now),
            None => self.submit_if_changed_with(command, Again::Always, now),
        }
    }

    /// [`ConfigManager::submit_on`], with what a refused newest attempt of the id means.
    fn submit_on_with(
        &self,
        command: Command,
        base: u64,
        if_changed: bool,
        again: Again,
        now: i64,
    ) -> Result<Applied, CommandError> {
        // A payload that makes no revision is refused by its name first, whatever the base and the
        // ledger say, so neither a stale base nor a repeat answers for it.
        refuse_no_revision(&command.payload, &self.roots)?;
        let mut tried = self.hold_applying_tried()?;
        if let Some(recorded) = self.control.answer_of(&command.id, again)? {
            return Err(repeat_answer(recorded));
        }
        if self.generations.current().map_err(CommandError::Invalid)? != Some(base) {
            return Err(CommandError::Moved { base });
        }
        if if_changed && let Some(applied) = self.already_running(&command)? {
            return Err(CommandError::AlreadyApplied(applied));
        }
        self.apply_locked(tried.generation(), command, again, now)
    }

    /// Refuse a request with `problem`, where revision `base` still runs, without applying anything.
    /// For a route that refuses a request by what it checked against `base`, such as a zone that is
    /// not there. Under the lock of the applier, in this order:
    ///
    /// - A repeat of an id that the ledger holds gets its first answer.
    /// - Where another revision than `base` runs, nothing is recorded ([`CommandError::Moved`]),
    ///   and the route checks again.
    /// - Where `against`, the revision that the request names in `If-Match`, is not the one that
    ///   runs, the answer is [`CommandError::Stale`], as for any change written against an older
    ///   revision, and a `keyed` command records it as its refusal.
    /// - Otherwise a `keyed` command is recorded as refused with `problem`, under `summary` where
    ///   it is given and else the words of its payload, so a retry of the key
    ///   after the zone changed is refused rather than applied. A request without a key records
    ///   nothing.
    ///
    /// `Ok` means that `problem` is the answer. Review found a keyed deletion of a missing zone
    /// applied by its retry once the zone was made, and a refusal that passed over a stale
    /// `If-Match`.
    pub fn refuse_on(
        &self,
        keyed: Option<&Command>,
        summary: Option<&str>,
        against: Option<&Against>,
        problem: &str,
        base: u64,
        now: i64,
    ) -> Result<(), CommandError> {
        // A change of the records of a zone keeps its own row, which no refusal of this path
        // writes.
        if let Some(command) = keyed {
            refuse_no_revision(&command.payload, &self.roots)?;
        }
        let _applying = self.hold_applying()?;
        if let Some(command) = keyed
            && let Some(recorded) = self.control.newest_attempt(&command.id)?
        {
            return Err(repeat_answer(recorded));
        }
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        if current != Some(base) {
            return Err(CommandError::Moved { base });
        }
        let stale = match against {
            Some(against) => self.stale_against(against, current)?,
            None => None,
        };
        let Some(command) = keyed else {
            return stale.map_or(Ok(()), Err);
        };
        let problem = stale
            .as_ref()
            .map_or_else(|| problem.to_owned(), ToString::to_string);
        // The words of the audit row: those of the caller where it names the change, such as a
        // freeze, whose payload here only names the command.
        let summary = summary.map_or_else(|| summarize(&command.payload), str::to_owned);
        match self
            .control
            .record(&command.id, &command.origin, &summary, now)?
        {
            state::Outcome::Recorded(_) => {
                self.control
                    .set_state(&command.id, CommandState::Failed, Some(&problem), now)?;
                stale.map_or(Ok(()), Err)
            }
            state::Outcome::AlreadyRecorded(recorded) => Err(repeat_answer(recorded)),
        }
    }

    /// The row of command `id` in the ledger, where it holds one. For a route that answers a repeat
    /// of a command whose answer the ledger does not hold in the form of a revision, such as a
    /// freeze, which makes none.
    pub fn command_of(&self, id: &CommandId) -> Result<Option<Recorded>, CommandError> {
        Ok(self.control.get(id)?)
    }

    /// The audit trail, newest first.
    ///
    /// A read, not the store. Handing out `&ControlStore` would hand out its
    /// write methods with it, and the single-writer rule would then rest on
    /// everybody choosing not to call them. Found by review.
    pub fn audit(&self, since: i64, limit: usize) -> Result<Vec<Recorded>, CommandError> {
        self.control.audit(since, limit).map_err(CommandError::from)
    }

    /// Every command that made a revision, newest first, one page below `before`, as
    /// [`ControlStore::revisions`] reads them.
    pub fn revisions(
        &self,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<Recorded>, CommandError> {
        self.control
            .revisions(before, limit)
            .map_err(CommandError::from)
    }

    /// The revisions whose directory is under `generations/` now, smallest first, from one listing
    /// of the store ([`Generations::try_revisions`]). A store, an entry or a metadata read that
    /// fails is an error, not an empty list, so damage does not read as "nothing kept". It reads
    /// no file of a generation, and a prune can delete one right after, so it is a fact of the
    /// moment of the read: a rollback still checks the directory against its record.
    pub fn kept(&self) -> Result<Vec<u64>, CommandError> {
        self.generations
            .try_revisions()
            .map_err(CommandError::Invalid)
    }

    /// The newest change of the configuration that was refused, for `/health` to report.
    pub fn last_failure(&self) -> Result<Option<Recorded>, CommandError> {
        self.control.last_failure().map_err(CommandError::from)
    }

    /// Apply a list of changes, deciding and applying under one lock.
    ///
    /// `decide` is given the revision that is running and returns the commands
    /// to apply, together with whatever else it worked out. It runs inside the
    /// lock, so what it read is still true when the commands go in.
    ///
    /// The second half of that pair is why this is generic. The caller needs
    /// what its own decision found, and a closure cannot return it any other
    /// way: passing values out through a `Mutex` per finding is what this
    /// replaced, and a third finding was one mutex too many.
    pub fn apply_all<F, T>(
        &self,
        decide: F,
        now: i64,
    ) -> Result<(Vec<CommandOutcome>, T), CommandError>
    where
        F: FnOnce(u64) -> Result<(Vec<Command>, T), CommandError>,
        T: Default,
    {
        self.apply_all_with(decide, Again::Never, now)
    }

    /// [`ConfigManager::apply_all`], where `again` says what a command whose newest attempt was
    /// refused gets: the reconcile at a start judges such an edit again. A refusal that
    /// the ledger answers again is [`CommandOutcome::RefusedBefore`].
    pub fn apply_all_with<F, T>(
        &self,
        decide: F,
        again: Again,
        now: i64,
    ) -> Result<(Vec<CommandOutcome>, T), CommandError>
    where
        F: FnOnce(u64) -> Result<(Vec<Command>, T), CommandError>,
        T: Default,
    {
        // The try of every owed result comes with the lock, before `decide` reads anything, and
        // each command after the first tries again.
        let mut tried = self.hold_applying_tried()?;

        let Some(revision) = self.generations.current().map_err(CommandError::Invalid)? else {
            // Nothing is running, so there is nothing to compare against.
            return Ok((Vec::new(), T::default()));
        };

        let (commands, found) = decide(revision)?;
        // The projection after one command of this pass leaves the files of every other command
        // of it, which that command decides (task 10c of
        // `11-console-parity/02-allow-and-block-lists.md`).
        let files = PassFiles::of(&commands);
        // The lists that the pass owes, which `decide` wrote before this. Each leaves
        // the record once its command has an outcome, so a stop before that outcome leaves it
        // owed, and a list that has one is not judged again.
        let mut owed = self.owed_lists_of(&commands);
        let mut outcomes = Vec::new();
        for (at, command) in commands.into_iter().enumerate() {
            #[cfg(test)]
            before_command(at);
            let carried = Carried {
                files: Some(&files),
                at,
                held: false,
            };
            let lists = owed.as_ref().map(|_| {
                let mut lists = Vec::new();
                owed_lists::lists_of(&command.payload, &mut lists);
                lists
            });
            let id = command.id.clone();
            // A refusal names the row that holds it: a new attempt of the id has a name of its
            // own, and a refusal that the ledger answered names its newest attempt (DI-A04).
            let mut named = None;
            outcomes.push(
                match self.apply_named(tried.generation(), command, again, carried, now, &mut named)
                {
                    Ok(applied) => CommandOutcome::Applied(applied),
                    Err(CommandError::AlreadyApplied(_)) => CommandOutcome::Unchanged(id),
                    Err(CommandError::AlreadyFailed {
                        id: recorded,
                        problem,
                    }) => {
                        let reason = CommandError::AlreadyFailed {
                            id: recorded.clone(),
                            problem,
                        }
                        .to_string();
                        CommandOutcome::RefusedBefore(recorded, reason)
                    }
                    Err(error) => CommandOutcome::Refused(
                        named.unwrap_or(id),
                        error.to_string(),
                        error.logged(),
                    ),
                },
            );
            #[cfg(test)]
            after_command(at);
            if let (Some(owed), Some(lists)) = (owed.as_mut(), lists) {
                self.settle_owed_lists(owed, lists);
            }
        }
        Ok((outcomes, found))
    }

    /// Write the running generation back into the config root.
    ///
    /// For the reconcile, which finds files this server wrote and did not
    /// finish writing. It takes the lock, because a projection and a command
    /// must not run at once.
    pub fn reproject(&self) -> Result<Projected, CommandError> {
        let _applying = self.hold_applying()?;

        let Some(revision) = self.generations.current().map_err(CommandError::Invalid)? else {
            return Ok(Projected::default());
        };
        let Some(generation) = self.recorded_generation(revision)? else {
            return Ok(Projected::default());
        };
        // What this puts back is what the **record** says this server wrote, so
        // with no record there is nothing here to put back. The pass refuses
        // before it gets this far, and this refuses too rather than depend on
        // that: a file the config root is missing reads as an unfinished write
        // when nothing has heard of it, and writing it back would undo a
        // deletion nobody judged.
        if Record::read(&self.roots.state.path).usable().is_none() {
            tracing::error!(
                "asked to put back what this server wrote with no record of what \
                 that is, so nothing is put back"
            );
            return Ok(Projected::default());
        }
        // The edits are somebody's and the reconcile has just turned them into
        // commands, so only what this server wrote is put back here.
        Ok(self.project(&generation, Overwrite::NotEdits)?)
    }

    /// Put back a file the config root is missing that the generation has.
    ///
    /// For a deletion that was refused. A refused **edit** keeps the person's
    /// text, so they can fix it; a refused **deletion** leaves the config root
    /// without a file the server needs, and nothing else puts it back. Falling
    /// through to the default file instead replaced the operator's settings
    /// with the shipped ones, and the next pass then imported those as an edit.
    /// Found by review.
    /// `wanted` names the paths to put back, and nothing else is touched. A
    /// scan for everything missing put back a file somebody deleted **after**
    /// the pass read the directory, undoing a deletion that was never judged.
    /// Found by review.
    ///
    /// Each file is read once from the generation and held to the digest that was recorded for it
    /// ([`read_recorded`]). A damaged one is put back nowhere, and `damaged` names it. Review found a
    /// deleted file put back from a damaged generation.
    pub fn restore_missing(&self, wanted: &[PathBuf]) -> Result<Projected, CommandError> {
        let mut projected = Projected::default();
        if wanted.is_empty() {
            return Ok(projected);
        }
        let _applying = self.hold_applying()?;

        let Some(revision) = self.generations.current().map_err(CommandError::Invalid)? else {
            return Ok(projected);
        };
        // Nothing is put back from a revision that has no record to hold its files to.
        let Some(generation) = self.recorded_generation(revision)? else {
            return Ok(projected);
        };
        let source = self.generations.directory(revision);
        let root = &self.roots.config.path;
        // Only a record that can be read is added to. Writing one that names
        // just the files this put back would say every other file was never
        // written by this server, and a later deletion of one of those would
        // then read as this server's own unfinished write rather than as
        // somebody's change: `Projection::matches` answers "nothing to
        // disagree about" for a path it has never heard of that is not there.
        // So the file this restores goes unrecorded, which costs nothing,
        // because it holds exactly what the generation holds and a pass
        // compares those two first. Found by review.
        let mut written = Record::read(&self.roots.state.path).usable();
        if written.is_none() {
            tracing::warn!(
                "putting back a file with no record of what this server wrote, \
                 so the record is left for the config root and the generation \
                 to agree on"
            );
        }
        // The lock was let go after the pass that refused the deletion, so the zone of a file can
        // be frozen since. Its deletion then waits for the thaw.
        let digests: crate::generation::Digests = generation
            .manifest
            .iter()
            .map(|entry| (entry.path.clone(), entry.digest))
            .collect();
        let mut waiting = Waiting::new(self, &digests, revision);
        for entry in &generation.manifest {
            let path = &entry.path;
            if !wanted.contains(path) {
                continue;
            }
            // Through held directories, so a link on the way is neither followed nor taken for the
            // file. A step that cannot be looked at puts nothing back.
            if crate::walk::there_below(root, path).map_err(in_root)? {
                continue;
            }
            if waiting.waits(path).is_some() {
                projected.frozen.push(path.clone());
                continue;
            }
            let contents = match read_recorded(&source, entry) {
                Ok(contents) => contents,
                Err(problem) => {
                    projected.damaged.push((path.clone(), problem.logged()));
                    continue;
                }
            };
            write_in_root(root, path, &contents)?;
            if let Some(written) = &mut written {
                written.set(path, &contents);
            }
            projected.written.push(path.clone());
        }
        if let Some(written) = &written
            && !projected.written.is_empty()
        {
            written.write(&self.roots.state.path)?;
        }
        Ok(projected)
    }

    /// Take the config root as the first generation, if there is none.
    ///
    /// Returns the revision it made, or `None` when something was already
    /// running. Called once at startup, before the watcher: a generation is
    /// built by changing the one before it, so the first one has to come from
    /// somewhere else. The caller owns the state root (`config::Owner`), as the start does, so
    /// no other process records a revision between the read of the next number and its record.
    ///
    /// Each call judges the files again, and a refusal is never replayed. The command
    /// is named by the revision it takes as well as by the files, and a refused or interrupted
    /// attempt spends its number, so the next start has a name of its own. A name of the files
    /// alone replayed a refusal that came from the build, the machine or a stop of the last start
    /// for ever: a build without the console refused `console_listen`, and a build with it then
    /// got the same answer. The maintainer found it on 2026-10-31.
    ///
    /// What keeps the adoption once-only is the test of the pointer, under the lock of the
    /// applier with the read of the number, and not the name.
    pub fn adopt(&self, now: i64) -> Result<Option<u64>, CommandError> {
        let mut tried = self.hold_applying_tried()?;
        if self
            .generations
            .current()
            .map_err(CommandError::Invalid)?
            .is_some()
        {
            return Ok(None);
        }
        let next = self.control.next_revision()?;
        // The set goes before the command reads its own, so an adoption holds one set of up to
        // `MAX_TOTAL_BYTES` and not two.
        let id = adopt_id(&self.current_files(None)?, next).ok_or_else(|| {
            CommandError::Invalid(ConfigError::invalid(
                &self.roots.config.path,
                "command",
                "could not name the command that adopts the configuration",
            ))
        })?;
        let command = Command {
            id,
            origin: ChangeOrigin::Filesystem,
            revision: None,
            payload: Payload::Adopt,
        };
        // No repeat is an answer here. The name holds a number past every row, so a row of that
        // name is one that somebody wrote by hand, and its answer would say that a revision runs
        // where none does, or replay a refusal (review AP-03).
        self.apply_locked(tried.generation(), command, Again::Never, now)
            .map(|applied| Some(applied.revision))
    }

    /// Whether the generations on the disk, with no pointer, are what a first start left part
    /// way: each directory of a revision has a row that never activated, and no revision of the
    /// ledger ever ran. A start then lets the recovery settle them rather than refuse a lost
    /// pointer, and the recovery finishes a staged one or writes the rest off.
    ///
    /// A row at `failed` counts as an attempt as well as one at `received` or `staged`. It is what
    /// the recovery leaves of a row at `received`, and what a refused attempt leaves, so a start
    /// that refused it again would stop for ever, the fault that ADR-199 removes. No revision ever
    /// ran, so no history is lost by adopting over it.
    ///
    /// `false` where a pointer names a revision, where the store holds no directory of a revision,
    /// where one cannot be listed, where an entry named like a revision is no directory that the
    /// list holds (a file, a link, `01`), where a directory has no row or a row that activated,
    /// and where any revision ever ran. Each of those is damage or a history, which the start
    /// refuses.
    pub fn first_start_unfinished(&self) -> Result<bool, CommandError> {
        if self
            .generations
            .current()
            .map_err(CommandError::Invalid)?
            .is_some()
            || self.control.last_activated()?.is_some()
        {
            return Ok(false);
        }
        if !self.generations.holds_only_revision_directories() {
            return Ok(false);
        }
        let Ok(on_disk) = self.generations.revisions_strict() else {
            return Ok(false);
        };
        if on_disk.is_empty() {
            return Ok(false);
        }
        for revision in on_disk {
            match self.control.by_revision(revision)? {
                Some(row) if row.state != CommandState::Activated => {}
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Apply one command, or say why not.
    ///
    /// The order of the writes is what makes a crash recoverable, and it is the
    /// order below. Applying a command is **not** one transaction and cannot
    /// be: a SQLite transaction, a directory of files and a pointer rename are
    /// three durability domains. So each step writes where it got to.
    pub fn submit(&self, command: Command, now: i64) -> Result<Applied, CommandError> {
        // Held for the whole command, which is what makes the ordering true.
        let mut tried = self.hold_applying_tried()?;
        self.apply_locked(tried.generation(), command, Again::Never, now)
    }

    /// Apply this command unless what it would write is already running.
    ///
    /// For a caller whose command means "make the configuration this", where writing
    /// what is already there is not a change worth a revision number. It answers
    /// [`CommandError::AlreadyApplied`] with the revision that holds the content, and
    /// records nothing.
    ///
    /// Under the lock, which is the whole point of it being here. The command line used
    /// to compare the text before sending, and a change from somebody else landing
    /// between that read and that write made "unchanged" a statement about a
    /// configuration it had never looked at. Found by review.
    ///
    /// Three callers do **not** want this, which is why it is asked for rather than
    /// applied to everything. A command carrying a key the caller chose promises exact
    /// replay, and a command that is never recorded cannot keep that promise. A rollback
    /// promises a revision of its own, even one holding content that matches,
    /// and it is the way out of a running generation this must not read. `Adopt` does
    /// work even when the content matches, because its work is to make the config root
    /// and the generation agree. All three were found by review or by a test.
    pub fn submit_if_changed(&self, command: Command, now: i64) -> Result<Applied, CommandError> {
        self.submit_if_changed_with(command, Again::Never, now)
    }

    /// [`ConfigManager::submit_if_changed`], with what a refused newest attempt of the id means.
    fn submit_if_changed_with(
        &self,
        command: Command,
        again: Again,
        now: i64,
    ) -> Result<Applied, CommandError> {
        // A payload that makes no revision is no change of files that a revision can hold already.
        refuse_no_revision(&command.payload, &self.roots)?;
        let mut tried = self.hold_applying_tried()?;
        if let Some(applied) = self.already_running(&command)? {
            return Err(CommandError::AlreadyApplied(applied));
        }
        self.apply_locked(tried.generation(), command, again, now)
    }

    /// Check `command` as a save of it checks it, and keep nothing: the dry run of
    /// `10-web-console/03-settings-forms.md`.
    ///
    /// Under the lock of the applier, it runs the steps of a save up to the preflight: the test of
    /// [`ConfigManager::submit_if_changed`], the refusal of a thaw that waits, [`Self::next_set`],
    /// [`Self::judge`] for the number that the save gets, and the hook of [`Self::with_check`] in
    /// place of the preflight. It records no row, takes no revision number, stages nothing, writes
    /// no file and binds nothing. It notes no zone due for room and keeps no bound of a text. So
    /// the refusals of a save that it cannot give are a bind of a listener and those that follow
    /// the try of an owed result.
    ///
    /// It checks a hand edit alone, as `PATCH` and `PUT` make it. Any other payload is refused:
    /// the build of a checkpoint notes what it counts, and a rollback or a thaw has routes of its
    /// own. It does not try the results of zone updates that this process owes, which a save tries
    /// first, because a try settles them in the ledger. So it answers for the state that it found,
    /// and the try of the save can change the answer both ways. A ledger that disagrees stops a
    /// zone that is still there, so the save can refuse what the dry run passed. A ledger that
    /// holds the settlement puts the head of the zone back, so the zone no longer counts a whole
    /// file in the room of the set, and the save can pass what the dry run refused. `If-Match` on
    /// the save refuses a change that lands in between.
    ///
    /// `if_changed` speaks for a save without a key, [`ConfigManager::submit_if_changed`]: a change
    /// that writes what runs is [`CheckedChange::Unchanged`]. Without
    /// it, the check speaks for a save with a key, [`ConfigManager::submit`]: where the ledger holds
    /// the command, the answer is the one its repeat gets, such as
    /// [`CommandError::AlreadyApplied`], and otherwise every check runs, though the change writes
    /// what runs. Either way the ledger is read for the command after the thaw that waits, where
    /// the record of the save meets its repeat: the repeat of a change that a save without a key
    /// refused gets that refusal again, as its save does. The check records nothing, so a key
    /// stays free for the save.
    pub fn check(&self, command: &Command, if_changed: bool, now: i64) -> DryRun {
        self.check_with(command, if_changed, Again::Never, now)
    }

    /// [`ConfigManager::check`] of a change sent with no key, as
    /// [`ConfigManager::submit_without_key`] saves it: a repeat of a change that was refused is
    /// checked again, and a repeat of one that landed or has not settled gets its first answer.
    pub fn check_without_key(&self, command: &Command, now: i64) -> DryRun {
        self.check_with(command, true, Again::Always, now)
    }

    /// [`ConfigManager::check`], with what a refused newest attempt of the id means.
    fn check_with(&self, command: &Command, if_changed: bool, again: Again, now: i64) -> DryRun {
        let mut results_owed = false;
        let outcome = self.check_held(command, if_changed, again, now, &mut results_owed);
        DryRun {
            outcome,
            results_owed,
        }
    }

    /// [`ConfigManager::check`], which sets `results_owed` under the lock, before it judges.
    fn check_held(
        &self,
        command: &Command,
        if_changed: bool,
        again: Again,
        now: i64,
        results_owed: &mut bool,
    ) -> Result<CheckedChange, CommandError> {
        // A payload that makes no revision meets the words that its save meets.
        refuse_no_revision(&command.payload, &self.roots)?;
        if !is_hand_edit(&command.payload) {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &self.roots.config.path,
                "payload",
                "a dry run checks a change of the files, and this change is not one",
            )));
        }
        let _applying = self.hold_applying()?;
        if if_changed && let Some(applied) = self.already_running(command)? {
            return Ok(CheckedChange::Unchanged {
                revision: applied.revision,
            });
        }
        self.no_waiting_thaw()?;
        // A save meets its repeat in the record of its command, after the thaw that waits
        // (`apply_locked`), with a key and without. This reads the ledger and writes nothing.
        if let Some(recorded) = self.control.answer_of(&command.id, again)? {
            return Err(repeat_answer(recorded));
        }
        *results_owed = self.owes_a_try();
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        let mut next = self.next_set(command, current, now)?;
        // The number that the save of this change gets, which a refusal before it moved past the
        // number after the running revision.
        let revision = self.control.next_revision()?;
        let judged = self.judge(command, revision, current, &mut next, now, Run::Dry)?;
        self.check_judged(&judged)?;
        let grants = self.grants_between(current, &judged.snapshot.blocking, &judged.snapshot.node);
        Ok(CheckedChange::Passed {
            revision: current,
            node: Box::new(judged.snapshot.node),
            grants,
        })
    }

    /// What `command` gives that only an admin may give ([`crate::grants`]), judged under the lock
    /// of the applier against the revision that runs, and that revision, so the save of the change
    /// is pinned to it.
    ///
    /// `keyed` says how the save takes the command, as [`ConfigManager::check`] and
    /// [`ConfigManager::check_without_key`] do: a repeat that the ledger answers gives nothing, and
    /// without a key a change that writes what runs gives nothing. A hand edit is judged as its dry
    /// run judges it, and so is a rollback, by the configuration that it makes. A payload that names
    /// neither `blocking.toml` nor `node.toml`, and is not a rollback, gives nothing and takes no
    /// lock. A change that the judge refuses gives nothing, pinned to the revision it judged: the
    /// save refuses it the same way and records the refusal.
    pub fn grants_of(
        &self,
        command: &Command,
        keyed: bool,
        now: i64,
    ) -> Result<Granting, CommandError> {
        if !may_grant(&command.payload) {
            return Ok(Granting::default());
        }
        let again = match keyed {
            true => Again::Never,
            false => Again::Always,
        };
        let _applying = self.hold_applying()?;
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        let nothing = Granting {
            revision: current,
            grants: crate::grants::Grants::default(),
        };
        if self.control.answer_of(&command.id, again)?.is_some() {
            return Ok(nothing);
        }
        if !keyed && self.already_running(command)?.is_some() {
            return Ok(nothing);
        }
        // A hand edit and a rollback alike, by the configuration that the change makes: the judge
        // of a rollback builds the whole target revision, so its routes are the routes it brings.
        //
        // A change that the judge refuses gives no grant, pinned to the revision it judged. The save
        // that follows judges it again, refuses it the same way and records the refusal under its
        // command, so a retry of the key answers `already-refused` and the row says `failed`.
        // The refusal is dropped here: the save gives
        // its own.
        let Ok(mut next) = self.next_set(command, current, now) else {
            return Ok(nothing);
        };
        let revision = self.control.next_revision()?;
        let Ok(judged) = self.judge(command, revision, current, &mut next, now, Run::Dry) else {
            return Ok(nothing);
        };
        Ok(Granting {
            revision: current,
            grants: self.grants_between(current, &judged.snapshot.blocking, &judged.snapshot.node),
        })
    }

    /// The blocking and node settings of revision `current`: the live snapshot where it is of that
    /// revision, else the record of the revision. `None` where none runs or the record does not
    /// read.
    fn running_snapshot(&self, current: Option<u64>) -> Option<RunningSides> {
        let revision = current?;
        if let Some(snapshot) = self
            .live
            .as_ref()
            .map(|live| live.snapshot())
            .filter(|snapshot| snapshot.revision == revision)
        {
            return Some(RunningSides {
                blocking: snapshot.blocking.clone(),
                node: snapshot.node.clone(),
            });
        }
        self.snapshot_of(revision)
            .ok()
            .map(|unserved| RunningSides {
                blocking: unserved.blocking,
                node: unserved.node,
            })
    }

    /// What the change from revision `current` to `blocking` and `node` gives. A revision that runs
    /// and does not read counts as none, so every grant is new: that fails closed.
    fn grants_between(
        &self,
        current: Option<u64>,
        blocking: &crate::Blocking,
        node: &crate::Node,
    ) -> crate::grants::Grants {
        let running = self.running_snapshot(current);
        crate::grants::needed(
            running.as_ref().map(|sides| (&sides.blocking, &sides.node)),
            (blocking, node),
        )
    }

    /// The revision already holding what this command would write, when there is one.
    ///
    /// `None` means this is a change: the content differs, there is nothing running yet,
    /// or the payload cannot be built on what is running. Anything unreadable is a
    /// change as well, because the ordinary path is what records the real reason: a
    /// refusal nobody recorded is a change that silently did not happen.
    ///
    /// One read of the running files, used for both sides of the comparison. Reading
    /// them twice let the second read see something the first did not. Found by review.
    ///
    /// Only the files the payload names ([`touched_paths`]), read from the running generation as
    /// its manifest records them ([`read_recorded`]). A payload reads and writes the files it names
    /// and no other, so the rest of the set is equal on both sides, and the answer is the one a
    /// comparison of the whole set gives. The whole set was read and copied once, which held two
    /// sets of up to `MAX_TOTAL_BYTES` for every command. Review found it.
    fn already_running(&self, command: &Command) -> Result<Option<Applied>, CommandError> {
        // A new text of a `.zone` file with a backslash right before a CRLF line end, or that ends
        // in a backslash that escapes nothing, is a change, whatever runs, so the ordinary path
        // refuses it and records why. The same text again is no
        // answer of no change: the operator wrote it again.
        if escapes::refuse_escapes(&command.payload, &self.roots.config.path).is_err() {
            return Ok(None);
        }
        let Some(revision) = self.generations.current().map_err(CommandError::Invalid)? else {
            return Ok(None);
        };
        // A stale revision is a conflict rather than a no-op, and the ordinary path says
        // so with the revision that is running.
        if self.check_not_stale(command, Some(revision)).is_err() {
            return Ok(None);
        }
        // The same check a command's file set is built on: a running generation that
        // does not match its record is refused rather than compared against. The record it
        // checked is the one read below, so the two cannot disagree.
        let Ok(generation) = self.verified_base(revision) else {
            return Ok(None);
        };
        // A change of the settings of a stub that holds a trace of a journal is refused whether it
        // changes the files or not, so it takes the ordinary path, which refuses it (decision 14,
        // review R-SN-001).
        if self.meets_a_stub_trace(&command.payload, &generation) {
            return Ok(None);
        }
        let mut touched = BTreeSet::new();
        touched_paths(&command.payload, &mut touched);
        let source = self.generations.directory(revision);
        // The small set the way the walk builds the whole one: a name the walk skips is not in
        // it, and each file is keyed and scoped by its path as the walk spells it. Review found
        // an editor's leaving in a manifest answered otherwise than the whole set.
        let mut running = FileSet::new();
        for entry in &generation.manifest {
            let path: PathBuf = entry.path.components().collect();
            if crate::watcher::skipped(&path).is_some() || !touched.contains(&path) {
                continue;
            }
            let Ok(contents) = read_recorded(&source, entry) else {
                return Ok(None);
            };
            let scope = scope_of(&path);
            running.insert(path, (contents, scope));
        }
        let mut next = running.clone();
        if apply_payload(&command.payload, &mut next, &self.roots).is_err() {
            return Ok(None);
        }
        if next != running {
            return Ok(None);
        }
        Ok(Some(Applied {
            id: command.id.clone(),
            revision,
        }))
    }

    /// Everything `submit` does, with the lock already held.
    ///
    /// The reconcile in `05-file-watcher.md` needs to read the config root,
    /// decide what changed and apply it without a command landing in between:
    /// reading outside the lock let it compare against one revision and submit
    /// against another, so a projection could be read as an edit and older text
    /// written over a newer command. Found by review.
    ///
    /// `tried` is the try of every owed result for this generation, under the lock of this
    /// manager, which it takes up, so the next generation tries again.
    fn apply_locked(
        &self,
        tried: updates::Tried<'_>,
        command: Command,
        again: Again,
        now: i64,
    ) -> Result<Applied, CommandError> {
        self.apply_named(tried, command, again, Carried::NONE, now, &mut None)
    }

    /// [`ConfigManager::apply_locked`], which puts in `named` the name that the command was
    /// recorded under, where it was recorded: its id, or the name of a new attempt of it. So a
    /// refusal is reported under the row that holds it (review DI-A04). `carried` holds the files
    /// of the other commands of the pass of the watcher that this command is one of, which its
    /// projection leaves ([`ConfigManager::apply_all_with`]). It is [`Carried::NONE`] for any
    /// other command.
    fn apply_named(
        &self,
        tried: updates::Tried<'_>,
        mut command: Command,
        again: Again,
        carried: Carried<'_>,
        now: i64,
        named: &mut Option<CommandId>,
    ) -> Result<Applied, CommandError> {
        // Every build checks it: a generation of another manager would run with neither its lock
        // nor its try.
        assert!(
            tried.names(self),
            "the try of a generation was made under the lock of another manager"
        );
        // An update of a zone makes no revision, so it is refused before one is spent. Review
        // found a `ZoneUpdate` sent here taking revision 2 and leaving a refused row with it. A
        // batch and a thaw are read through, and the refusal names the entry point.
        refuse_no_revision(&command.payload, &self.roots)?;
        // A rollback over a frozen zone meets the freeze first, even where the record of the running
        // revision does not read and the gate below refuses for that: the blind check of
        // `command/hand_edit.rs`. Review found such a rollback answered as a record that does not
        // read.
        if let Payload::Rollback { .. } = command.payload {
            let current = self.generations.current().map_err(CommandError::Invalid)?;
            if let Some(running) = current
                && self.recorded_generation(running).is_err()
            {
                self.check_frozen_touched(&command.payload, current)?;
            }
        }
        // A thaw that the running generation commits and its journal does not hold holds every
        // generation back until a start appends it, from the record of that generation, whatever
        // process made the thaw (`command/thaw.rs`). The revision of a restore passes one whose
        // zone has no journal here.
        self.no_waiting_thaw_for(&command.payload)?;
        #[cfg(test)]
        crash_point(CrashBefore::Record);
        // 1. Record it and allocate its revision, in one transaction. A
        //    repeated identifier stops here with the answer it got before, unless `again` asks
        //    for a new attempt of a refused one, which goes on under the name of that attempt.
        let summary = summarize(&command.payload);
        let revision =
            match self
                .control
                .record_attempt(&command.id, &command.origin, &summary, again, now)?
            {
                state::Outcome::Recorded(attempt) => {
                    *named = Some(attempt.id.clone());
                    command.id = attempt.id;
                    attempt.revision
                }
                // The answer the first attempt got, which is not always yes.
                state::Outcome::AlreadyRecorded(recorded) => return Err(repeat_answer(recorded)),
            };

        // Everything up to the flip can fail, and a failure has to be written
        // down as well as returned. A refusal nobody recorded is a change that
        // silently did not happen.
        //
        // Past the flip it must not be written down as a failure. The pointer
        // has moved and the generation is running, so a `failed` row would say
        // the opposite of what the server is doing, and recovery would walk
        // past it. The row stays at `staged`, which is exactly what recovery
        // knows how to finish, and finishing it writes the pointer the value it
        // already holds. Found by review.
        match self.stage_and_flip(&command, revision, now) {
            Err(error) => {
                let written = self.control.set_state(
                    &command.id,
                    CommandState::Failed,
                    Some(&self.recorded_words(&error)),
                    now,
                );
                // A row left at `staged` reads as a change that a crash interrupted, which the
                // next start finishes and a rollback reaches. This one never ran: every error of
                // `stage_and_flip` comes before the rename of the pointer. So its generation is
                // deleted, and the next start writes the row off, as it writes off one whose
                // directory is gone. The process keeps it as failed too, so a rollback and its
                // difference answer that it failed until then. Where the deletion fails as well,
                // that is all that stops a rollback, and the next start can still finish it.
                if let Err(unwritten) = written {
                    self.unwritten_failures
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(command.id.clone());
                    match self.generations.discard(revision) {
                        Ok(()) => tracing::error!(
                            command = %command.id,
                            revision,
                            error = %unwritten,
                            "the refusal of a change could not be written to the ledger, so its \
                             row stays staged. Its generation was deleted, so a rollback refuses \
                             it, and the next start writes it off"
                        ),
                        Err(kept) => tracing::error!(
                            command = %command.id,
                            revision,
                            error = %unwritten,
                            deletion = %kept,
                            "the refusal of a change could not be written to the ledger, and its \
                             generation could not be deleted. A rollback refuses it until the \
                             server stops, and the next start can finish it. Delete the directory \
                             of the revision under generations before a restart"
                        ),
                    }
                }
                Err(error)
            }
            Ok(Flipped {
                generation,
                mut snapshot,
                replay,
                gate,
            }) => {
                // The view before this generation, for the versions that say which zones it kept.
                // Built only where the times are written.
                let view_before = self.times_ready().then(|| self.built_view()).flatten();
                // The waits and the stops of the serve gate, before the stops of the process are
                // kept on the snapshot, which publishes them.
                self.hold_generation_gate(gate);
                // The thaw goes into the journal after the flip and before the publish. A zone
                // whose thaw could not be appended is stopped, which `keep_stops` below publishes.
                if let Payload::Thaw { zone, thaw, .. } = &command.payload {
                    self.finish_thaw(zone, thaw, &generation);
                }
                // A zone that this process stopped stays stopped, though the check of this
                // generation read its journal.
                self.keep_stops(&mut snapshot);
                // Served before the row is written, and before the config root
                // is. The pointer has moved, so this generation is what the
                // server runs, and a failure to write the audit row must not
                // leave the server answering under the generation before it.
                // The row stays at `staged`, which recovery finishes.
                // Found by review.
                //
                // The commit runs before the publish, so a reader that sees the
                // published revision sees one the query path is already using.
                // The other order let `/health` report a revision the pipeline
                // had not loaded yet. Both are inside the lock, so no other
                // command interleaves either way. Found by review.
                //
                // And both inside `publish_after`, which holds the publishing
                // lock over the pair. The query path starts answering under the
                // new revision inside the commit, so a second writer reading
                // `Live` between the commit and the swap read a revision that
                // was already over.
                // Found by review.
                // The snapshot that this generation replaces, for the zones whose update policy
                // it takes away.
                let before = self.live.as_ref().map(|live| live.snapshot());
                // The list of each zone, decided against the zones that serve now, after the
                // stops of the process took the zones that they hold (`command/lists.rs`).
                let mut emptied = lists::EmptiedLists::default();
                if let Some(listed) =
                    self.with_lists(&snapshot.zones, lists::PublishedAs::Generation)
                {
                    snapshot.zones = Arc::new(listed.zones);
                    emptied = listed.emptied;
                }
                match (&self.commit, &self.live) {
                    (commit, Some(live)) => {
                        live.publish_after(snapshot.clone(), |snapshot| {
                            if let Some(commit) = commit {
                                commit(snapshot);
                            }
                        });
                    }
                    (Some(commit), None) => commit(&snapshot),
                    (None, None) => {}
                }
                // The lists that started empty, now that the generation serves.
                emptied.log();

                // The head of the journal of a zone that this generation no longer holds goes
                // with the zone, so a zone made again is another zone (`command/updates.rs`).
                // After the publish: a commit hook that panics leaves the snapshot before served,
                // and the heads of its zones must stay. Review found the heads dropped before the
                // publish, and a missing journal of a zone still served made again at zero. The
                // stops and the reasons at the files go the same way.
                self.forget_gone_zones(&snapshot);
                self.note_quiet_zones(before.as_deref(), &snapshot);
                self.heads
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .retain(|id, _| {
                        snapshot
                            .zones
                            .iter()
                            .any(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
                    });
                // The zones that the check replayed are served at the head of this generation.
                self.settle_generation(&replay);
                // What the generation did to the times of the records, at `received_at` of its
                // command, which `record_attempt` wrote from `now` (ADR-307 Decision 2, review
                // RT3-P-005). The pointer moved, so this is after the commit.
                if self.times_ready() {
                    let view_after = self.built_view();
                    self.times_queue_generation(
                        (before.as_deref(), &snapshot),
                        (view_before.as_deref(), view_after.as_deref()),
                        now,
                    );
                }

                #[cfg(not(test))]
                let finished_at = now;
                #[cfg(test)]
                let finished_at = now + record_times::FINISHED_LATER.with(std::cell::Cell::get);
                self.control
                    .set_state(&command.id, CommandState::Activated, None, finished_at)?;

                // A command that is no part of a pass spends the lists that a pass owes, which the
                // ledger says from its row. Where the record of them cannot be used, its projection
                // leaves every file that can be such a list.
                let carried = match carried.files {
                    None if self.owed_lists_held(generation.revision) => Carried {
                        held: true,
                        ..carried
                    },
                    _ => carried,
                };

                // The config root follows the generation. A failure here leaves
                // the two out of step and does not fail the command: the
                // generation is what the server runs, and the copy a person
                // reads is caught up by the next reconcile.
                #[cfg(test)]
                crash_point(CrashBefore::Projection);
                match self.project_carrying(&generation, Overwrite::Edits, carried) {
                    Ok(projected) if !projected.is_empty() => tracing::debug!(
                        written = projected.written.len(),
                        removed = projected.removed.len(),
                        rescued = projected.rescued.len(),
                        carried = projected.carried.len(),
                        "projected the running configuration into the config root"
                    ),
                    Ok(_) => {}
                    Err(error) => tracing::error!(
                        %error,
                        "could not write the running configuration into the config \
                         root; the two are out of step until the next reconcile"
                    ),
                }

                self.prune(generation.revision);
                Ok(Applied {
                    id: command.id.clone(),
                    revision,
                })
            }
        }
    }

    /// Steps 2 to 4, with the command already recorded.
    ///
    /// Everything here is undoable by not having happened: a failure leaves the
    /// pointer where it was. Step 5 is the caller's, because a failure there is
    /// a different thing.
    ///
    /// Three steps, in this order: the next set
    /// ([`ConfigManager::next_set`]), its judgment ([`ConfigManager::judge`]), and then the
    /// preflight, the stage and the flip here. The first two write nothing. A dry run runs them, then
    /// [`ConfigManager::check_judged`] in place of the preflight.
    fn stage_and_flip(
        &self,
        command: &Command,
        revision: u64,
        now: i64,
    ) -> Result<Flipped, CommandError> {
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        let mut next = self.next_set(command, current, now)?;
        // What the set changes goes into the row of the command once, after the checks: the set
        // as the serve gate left it, with each serial that it moved, or the set as the command
        // asked for it where a check refuses it, so a refusal keeps it (`04-revision-history.md`,
        // W9-001). A dry run never comes here.
        #[cfg(test)]
        crash_point(CrashBefore::Changes);
        let requested = self.changes_for(command, current, &next.files, &[]);
        #[cfg(test)]
        crash_point(CrashBefore::Judge);
        let judged = self.judge(command, revision, current, &mut next, now, Run::Save);
        let Judged {
            snapshot,
            replay,
            marks,
            unmoved,
            expiring,
            gate,
        } = match judged {
            Ok(judged) => judged,
            Err(error) => {
                self.store_changes(&command.id, requested);
                return Err(error);
            }
        };
        let changes = match gate.moves.is_empty() {
            true => requested,
            false => {
                let moved: Vec<PathBuf> = gate
                    .moves
                    .iter()
                    .map(|moved| {
                        Path::new(crate::zones::DIR)
                            .join(&moved.zone)
                            .join(crate::zones::RECORDS)
                    })
                    .collect();
                self.changes_for(command, current, &next.files, &moved)
            }
        };
        self.store_changes(&command.id, changes);
        let NextSet {
            files,
            deletions,
            serial_notes,
            ..
        } = next;

        // What cannot be published, checked before anything moves, on the set that the generation
        // serves, as the recovery runs it. A listener that cannot bind is a fact about the
        // machine, and it fails here rather than after a snapshot has promised it.
        if let Some(preflight) = &self.preflight
            && let Err(problem) = preflight(&snapshot)
        {
            return Err(self.hook_refusal(problem));
        }
        let staged = self
            .generations
            .stage_with_marks(revision, current, &files, deletions, marks)?;
        let generation = staged.generation().clone();
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        crash_point(CrashBefore::Mark);

        // 3. Mark it staged, with what was staged, so a restart can finish it.
        self.control.stage(&command.id, &generation.to_bytes()?)?;
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        crash_point(CrashBefore::Rows);
        // The rows of the serial witness, after the stage and before the flip: the row moves
        // before the source, and a crash after the stage leaves a command that the start finishes.
        // A failed write refuses the generation.
        self.write_generation_rows(&gate)?;
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        crash_point(CrashBefore::Flip);

        // 4. Flip the pointer. This is the point of no return. A crash between
        //    here and step 5 leaves a generation active and a command reading
        //    `staged`. The recovery sees that the pointer already names the
        //    revision, and finishes the command as activated, without the checks.
        // The warnings of the serials of a rollback come first, because a recovery that finishes
        // the command after a crash past the flip does not make them again. Review found them lost.
        for note in &serial_notes {
            note.log();
        }
        for line in &gate.lines {
            line.log();
        }
        self.generations.activate(staged)?;
        #[cfg(test)]
        crash_point(CrashBefore::UnmovedWarning);
        for (zone, before, after) in unmoved {
            tracing::warn!(
                zone = %zone,
                serial = after,
                before,
                "the records of the zone changed and its serial did not move forward, so a \
                 secondary keeps the old records. Raise the serial in the SOA record"
            );
        }
        for zone in &expiring {
            zone.log();
        }
        Ok(Flipped {
            generation,
            snapshot,
            replay,
            gate,
        })
    }

    /// Run the hook of [`ConfigManager::with_check`] on the snapshot of a set that
    /// [`ConfigManager::judge`] passed, for a dry run. A refusal reads as a refusal of the
    /// preflight.
    fn check_judged(&self, judged: &Judged) -> Result<(), CommandError> {
        match &self.check {
            Some(check) => check(&judged.snapshot).map_err(|problem| self.hook_refusal(problem)),
            None => Ok(()),
        }
    }

    /// The words that the ledger keeps of a refusal, `error`, with no root of the server in them.
    /// A route answers a keyed repeat with them, also after
    /// the data directory moved to another place, and the history of the revisions shows them. So a
    /// file under the config root is named by its path inside it, and a refusal of the check of the
    /// binary ([`ConfigManager::hook_refusal`]), whose file is the config root itself, is named
    /// `configuration`. Every other path under a root loses the root. The words of the check stay,
    /// so the history keeps the reason, and nothing is logged: a log line never quotes them (task
    /// 8s). A route that must not show them, such as the delete of a list file, puts its own words
    /// in its answer.
    fn recorded_words(&self, error: &CommandError) -> String {
        let mut words = match error {
            CommandError::Invalid(invalid) => {
                let file = match invalid.file.strip_prefix(&self.roots.config.path) {
                    Ok(inside) if inside.as_os_str().is_empty() => {
                        Some(PathBuf::from("configuration"))
                    }
                    Ok(inside) => Some(inside.to_path_buf()),
                    Err(_) => None,
                };
                match file {
                    Some(file) => crate::error::ConfigError {
                        file,
                        setting: invalid.setting.clone(),
                        line: invalid.line,
                        problem: invalid.problem.clone(),
                        rule: invalid.rule,
                    }
                    .to_string(),
                    None => error.to_string(),
                }
            }
            _ => error.to_string(),
        };
        for (root, name) in [
            (&self.roots.config.path, "the config root"),
            (&self.roots.state.path, "the state root"),
            (&self.roots.runtime.path, "the runtime root"),
        ] {
            words = unrooted(&words, root, name);
        }
        words
    }

    /// The refusal of a change by the problem that a hook of the binary gave, the preflight or the
    /// check.
    fn hook_refusal(&self, problem: String) -> CommandError {
        CommandError::Invalid(ConfigError::invalid(
            &self.roots.config.path,
            "configuration",
            problem,
        ))
    }

    /// The first step of a save: the file set that `command` makes from revision `current`, with
    /// what it deletes. A command written against a revision that is not `current` is refused
    /// first. It writes nothing. A checkpoint takes the build that
    /// [`ConfigManager::checkpoint`] prepared under this lock, so a second call builds again.
    fn next_set(
        &self,
        command: &Command,
        current: Option<u64>,
        now: i64,
    ) -> Result<NextSet, CommandError> {
        self.check_not_stale(command, current)?;

        // 2. Build the new file set, check that it is a configuration this
        //    server can run on, and stage it.
        //
        //    Staging compares bytes and hashes, which says the directory holds
        //    what was meant to be written and nothing about whether it parses.
        //    Without this, `ReplaceFile` with a broken `server.toml` activated
        //    and the next start refused to come up. Found by review.
        // A checkpoint builds its file from the journal of its zone, which no payload carries.
        let (files, checkpoint, serial_notes, put_back_stops, base_node) = match &command.payload {
            Payload::Checkpoint { zone, head } => {
                let built = self.checkpointed(zone, *head, current)?;
                (
                    built.files,
                    Some((built.zone, built.head)),
                    Vec::new(),
                    Vec::new(),
                    BaseNode::NotBuilt,
                )
            }
            // A change of a frozen zone meets the freeze first, even where its files do not build,
            // such as a `Set` of a key that the file cannot hold. Review found
            // such a change answered as a configuration that does not validate.
            _ => match self.next_files(command, current, now) {
                Ok((files, notes, stops, base_node)) => (files, None, notes, stops, base_node),
                Err(error) => {
                    self.check_frozen_touched(&command.payload, current)?;
                    return Err(error);
                }
            },
        };
        // What the older revision does not have, for a rollback. The manifest
        // needs it, because an absent file is otherwise indistinguishable from one
        // that failed to copy.
        //
        // From the **record** of what is running, not from its directory. A rollback is
        // the way out of a generation whose directory is damaged, gone, or replaced by a
        // link, and reading that directory here made the recovery depend on the thing it
        // recovers from. The record is what the server wrote, so it names the same files.
        // Found by review.
        let rolled_back_deletions = match command.payload {
            Payload::Rollback { .. } => match current {
                Some(revision) => self
                    .recorded_generation(revision)?
                    .map(|generation| {
                        generation
                            .manifest
                            .iter()
                            .map(|entry| entry.path.clone())
                            .filter(|path| !files.contains_key(path))
                            .collect()
                    })
                    .unwrap_or_default(),
                None => Vec::new(),
            },
            _ => Vec::new(),
        };
        let mut deletions = deletions_in(&command.payload);
        deletions.extend(rolled_back_deletions);
        Ok(NextSet {
            files,
            deletions,
            checkpoint,
            serial_notes,
            put_back_stops,
            base_node,
        })
    }

    /// Whether a command may stage the set `files` by its count ([`MAX_FILES`]). A set past it
    /// is admitted where it holds no more files than the generation `current` records in the
    /// ledger: a server that an older build left with more keeps its size or shrinks, so its
    /// checkpoints, its moves of serials and its edits by hand go on, and it never grows (decision
    /// 683). A rollback has the same room (decision 696, which replaces the strict rollback of
    /// 683): the count of the running generation comes from its record, which a damaged directory
    /// does not change, so a rollback stays the way out of such a server. The record is read only
    /// for a set past the count.
    fn admit_files(
        &self,
        payload: &Payload,
        current: Option<u64>,
        files: &FileSet,
    ) -> Result<(), CommandError> {
        let count = files.len();
        if count <= MAX_FILES || as_an_older_build() {
            return Ok(());
        }
        let running = match current {
            Some(revision) => self
                .recorded_generation(revision)?
                .map(|generation| generation.manifest.len()),
            None => None,
        };
        if running.is_some_and(|running| count <= running) {
            return Ok(());
        }
        let problem = match (payload, running) {
            (Payload::Rollback { to }, _) => format!(
                "revision {to} holds {count} files, more than the files that run now, and a \
                 configuration holds {MAX_FILES} at most, so a rollback cannot put it back"
            ),
            (_, Some(running)) if running > MAX_FILES => format!(
                "would hold {count} files, and a configuration holds {MAX_FILES} at most. The \
                 {running} files that run now can keep their count or shrink: remove files until \
                 fewer than {MAX_FILES} are left"
            ),
            _ => format!("would hold {count} files, and a configuration holds {MAX_FILES} at most"),
        };
        Err(CommandError::Invalid(ConfigError::invalid(
            &self.roots.config.path,
            "configuration",
            problem,
        )))
    }

    /// The second step of a save: whether the set `next`, made from revision `current`, is one
    /// that this server can run as revision `revision`, and the snapshot that it serves. It runs
    /// every refusal of the set: the freeze of a zone, `validate`, the rule of a new negative
    /// trust anchor, the rule of a hand edit, the replay of the journals and the room of the set.
    /// It writes nothing, and reads the journals as the next start does.
    ///
    /// For a save it keeps what the save keeps in memory: the room check notes each zone due for
    /// room where it refuses or warns, and keeps the bound of each text that it counts. A dry run
    /// keeps neither. The preflight is the save's, after this. A dry run runs
    /// [`ConfigManager::check_judged`] in its place.
    fn judge(
        &self,
        command: &Command,
        revision: u64,
        current: Option<u64>,
        next: &mut NextSet,
        now: i64,
        run: Run,
    ) -> Result<Judged, CommandError> {
        let NextSet {
            files,
            deletions,
            checkpoint,
            put_back_stops,
            base_node,
            ..
        } = next;
        // Validating **is** building what the server will run. A generation that
        // validated can therefore always be published, because the value was
        // already made here. Building it after activation instead left the
        // generation current with the previous snapshot serving, so the running
        // revision and the reported one disagreed.
        // A command that changes a file of a frozen zone, and a rollback over one, are refused
        // before the files are checked, so a broken edit of a frozen zone meets the freeze first.
        self.check_frozen(&command.payload, current, files)?;
        // A backslash right before a line end, a CRLF or an LF, or at the very end, of a new text
        // of a `.zone` file. Before the reader, which takes a CRLF case of an
        // earlier line with a warning and refuses an LF case of a later one, so the first such line
        // is the one named (review RECC-001).
        escapes::refuse_escapes(&command.payload, &self.roots.config.path)?;
        // The count of a new set, before the checks that read it: lower than the count that a
        // recorded set holds, which `validate` applies.
        self.admit_files(&command.payload, current, files)?;
        // An adoption over a generation that already runs takes that generation as it is: the
        // record of a restore, which reads it as the generation that runs. Every
        // other command, and the adoption of a first start, makes a new generation.
        let judged = match (&command.payload, current) {
            (Payload::Adopt, Some(_)) => crate::cross_file::Judged::Running,
            _ => crate::cross_file::Judged::New,
        };
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut checked = validate(files, &self.roots, revision, judged)?;
        #[cfg(test)]
        if let Some(place) = self.places_for_tests.get()
            && let Some((contents, _)) = files.get(Path::new(crate::node::FILE))
            && let Some((storage, room)) = place(contents)
        {
            checked.node = checked.node.with_telemetry(storage, room);
        }
        // The refusals that read the clock. `Adopt`
        // takes what a start or a restore finds, and a start that refused it takes DNS down. A
        // rollback is the way out of a bad revision. The NTA task publishes no entry while the
        // gate does not trust the clock. An entry this test took ends at most a week after its
        // write, which is less than a week after now.
        if !matches!(command.payload, Payload::Adopt | Payload::Rollback { .. }) {
            // A time past what `SystemTime` holds reads as 1970, which refuses every new entry.
            let wall = std::time::UNIX_EPOCH
                .checked_add(std::time::Duration::from_secs(
                    u64::try_from(now).unwrap_or(0),
                ))
                .unwrap_or(std::time::UNIX_EPOCH);
            let clock = self
                .clock
                .as_ref()
                .map(|gate| gate.clock(wall, std::time::Instant::now()));
            crate::server::check_written_anchors(
                &self.running_anchors(current),
                checked.server.negative_anchors(),
                wall,
                clock,
                &self.roots.config.path.join(crate::server::FILE),
            )
            .map_err(CommandError::Invalid)?;
        }
        // The counts of `stats_retention_days` in the room of a store in memory, judged on the node
        // where the command changes the place that `node.toml` asks for. Not for
        // `Adopt` and a rollback, for the reasons of the anchors above: the start will judge the
        // place of such a revision, and turn telemetry off where it does not fit. A
        // rollback builds no set on the running one (`BaseNode::NotBuilt`), so `running_place`
        // passes it.
        if !matches!(command.payload, Payload::Adopt)
            && let Some(running) = self.running_place(base_node, files)
        {
            crate::cross_file::telemetry_counts_fit(
                &self.roots.config.path,
                running,
                &checked.node,
                &checked.server,
            )
            .map_err(CommandError::Invalid)?;
        }
        // The zones of an operator, whose journals the generation marks.
        let zone_ids: Vec<zone::ZoneId> = checked
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator)
            .map(|zone| zone.id().clone())
            .collect();

        // Where the journal of each zone stands, with the base of the parent generation where the
        // journal is the same one.
        // The marks of the parent, read through the guard that the record names its revision.
        let parent = match current {
            Some(current) => {
                let parent = self.recorded_generation(current)?;
                if parent.is_none() {
                    tracing::warn!(
                        revision = current,
                        "the record of the running generation cannot be read, so the new one \
                         marks no journal"
                    );
                }
                parent
            }
            None => None,
        };
        // A hand edit of a dynamic zone is refused.
        self.check_hand_edit(&command.payload, parent.as_ref(), files)?;
        // Such a backslash in a file that the command makes its zone read for the first time;
        // the files that it writes met the check before the reader. A file that
        // runs keeps loading.
        self.check_newly_read(&command.payload, &checked, parent.as_ref())?;
        // The zones whose `record_expiry` the command turns on or off, judged at their heads once
        // the journals replay below.
        let expiry_turns = self.expiry_turns(&command.payload, &checked, parent.as_ref(), files)?;
        let zones_dir = self.roots.state.path.join(crate::zones::DIR);
        // A rollback and a restore put back the files of another generation, so neither lets a
        // journal with history be marked, the parent's lists still hold, and a zone whose journal
        // is lost under the parent is listed too. A restore submits `Payload::Adopt`
        // over the generation it put back. Review found both taking the marks of the files, and
        // then both dropping the parent's lists.
        let put_back = matches!(command.payload, Payload::Rollback { .. } | Payload::Adopt);
        // Asked for each zone before the marks. Where the marks follow the parent, they read the
        // answer, and a zone counted as changed loses its marks. So a parent that cannot answer
        // refuses there. A rollback and a restore mark nothing from it. Their one reader refuses a
        // marked zone that changes and whose journal stops, so a changed zone is the cautious
        // side, and a rollback off a damaged generation still works.
        let unchanged_zones = zone_ids
            .iter()
            .map(|zone| {
                let unchanged = match self.zone_unchanged(parent.as_ref(), files, zone) {
                    Ok(unchanged) => unchanged,
                    Err(UnverifiedParent(error)) if !put_back => return Err(error),
                    Err(UnverifiedParent(error)) => {
                        tracing::warn!(
                            zone = %zone,
                            error = %error.logged(),
                            "the zone.toml of the running generation does not verify, so the \
                             zone counts as changed"
                        );
                        false
                    }
                };
                Ok((zone.clone(), unchanged))
            })
            .collect::<Result<std::collections::BTreeMap<zone::ZoneId, bool>, CommandError>>()?;
        let unchanged = |zone: &zone::ZoneId| unchanged_zones.get(zone).copied().unwrap_or(false);
        // A hand edit of a static zone whose records changed and whose serial is not ahead is
        // taken, as in phase 04, with a warning once the generation is active: a secondary keeps
        // the old records.
        let unmoved = if is_hand_edit(&command.payload) {
            self.unmoved_serials(&checked, parent.as_ref(), &unchanged)
        } else {
            Vec::new()
        };
        // A first revision that cannot be read is not known, so the journal is not marked.
        let first_revision = |journal: [u8; 16]| {
            self.control
                .first_revision(journal)
                .inspect_err(|error| {
                    let journal: String =
                        journal.iter().map(|octet| format!("{octet:02x}")).collect();
                    tracing::warn!(
                        %error,
                        journal,
                        "the first revision of a journal cannot be read"
                    );
                })
                .ok()
                .flatten()
        };
        // The chain of a zone under the parent, for `generation::marks::marks`: `None`
        // where the zone has no anchor, and the reason where the ledger cannot answer.
        let parent_revision = parent.as_ref().map(|parent| parent.revision);
        let chain_of = |zone: &zone::ZoneId,
                        marks: Option<&crate::generation::ZoneMarks>,
                        listed: bool,
                        header: Option<&zone::journal::Header>| {
            let revision = parent_revision.ok_or_else(|| "no generation runs".to_string())?;
            let Some((chain, journals)) = self
                .chain_of_zone(zone, revision, marks, listed, header)
                .map_err(|error| format!("the ledger cannot give the chain: {error}"))?
            else {
                return Ok(None);
            };
            let pairs = self
                .known_pairs(zone, &chain, &journals, marks)
                .map_err(|error| {
                    format!("the ledger cannot say where the journal ends: {error}")
                })?;
            let in_place = journals
                .iter()
                .any(|journal| journal.journal == chain.current() && journal.row.in_place);
            Ok(Some(crate::generation::marks::ChainReading {
                chain,
                pairs,
                known: crate::journal::lost::Known {
                    in_place,
                    waiting: self.waiting_names(zone),
                },
            }))
        };
        let lineage = match &parent {
            // No generation runs, or its record cannot be read. The second reaches here only
            // through a rollback, because the check of the base refuses every other command first.
            None => crate::generation::marks::Lineage::Unknown,
            Some(parent) if put_back => crate::generation::marks::Lineage::PutBack {
                parent,
                chain_of: &chain_of,
            },
            Some(parent) => crate::generation::marks::Lineage::Follow {
                parent,
                unchanged: &unchanged,
                first_revision: &first_revision,
                chain_of: &chain_of,
            },
        };
        let behind = |journal: [u8; 16], last: u64| self.knows_past(journal, last);
        let mut marks = crate::generation::marks::marks(&zones_dir, &zone_ids, lineage, &behind);
        // The file of a checkpoint holds the zone at its head, so the head is its base too, and
        // the zone is no longer listed.
        if let Some((zone, head)) = checkpoint {
            marks.unmarked.retain(|listed| listed != zone.as_str());
            let checkpointed = crate::generation::ZoneMarks {
                zone: zone.as_str().to_string(),
                base: *head,
                head: *head,
            };
            match marks
                .zones
                .iter_mut()
                .find(|marks| marks.zone == zone.as_str())
            {
                Some(marks) => *marks = checkpointed,
                None => marks.zones.push(checkpointed),
            }
        }
        // The thaw makes its own mark the base and the head of its zone, the zone is no longer
        // listed, and the generation commits the thaw.
        if let Payload::Thaw { zone, thaw, .. } = &command.payload {
            self.check_thaw(zone, thaw, files, (current, &command.id))?;
            let journal = self.journal_outline(zone)?.header.id.octets();
            let mark = thaw.mark(journal).map_err(|error| {
                CommandError::Invalid(ConfigError::invalid(
                    &self.roots.config.path,
                    "payload",
                    format!("the thaw of zone {zone} does not write: {error}"),
                ))
            })?;
            marks.unmarked.retain(|listed| listed != zone.as_str());
            marks.zones.retain(|marks| marks.zone != zone.as_str());
            marks.zones.push(crate::generation::ZoneMarks {
                zone: zone.as_str().to_string(),
                base: mark,
                head: mark,
            });
            marks.thaws = vec![thaw.clone()];
        }
        // Each zone as its file with its journal replayed to the head that this generation
        // records, checked as a set, before anything is staged. A check of the files alone lets
        // through a `[[forward]]` at a cut that an update already removed.
        // The rules of a set run here alone, on the set that this generation serves: a rule that
        // the files break and a journal mends refuses nothing.
        let (mut snapshot, replay) =
            self.replay_for_generation(checked, &marks, &|zone| !unchanged(zone), run)?;
        // The verdict of the clock gate, for a turn on that judges a time against `now`, as the
        // check of the negative trust anchors above reads it.
        let clock = self.clock.as_ref().map(|gate| {
            let wall = std::time::UNIX_EPOCH
                .checked_add(std::time::Duration::from_secs(
                    u64::try_from(now).unwrap_or(0),
                ))
                .unwrap_or(std::time::UNIX_EPOCH);
            gate.clock(wall, std::time::Instant::now())
        });
        let expiring =
            self.judge_expiry_turns(expiry_turns, (&snapshot, &marks), revision, (now, clock))?;
        // The serve gate of the generation: each zone that it brings to serving with new content,
        // judged against the row of its apex, before anything is staged.
        let gate = self.judge_generation(
            &command.payload,
            (&mut snapshot, &replay),
            (files, &unchanged),
            put_back_stops,
            now,
        )?;
        // Each text that it moved goes with the record, so the projection writes over the edit
        // that the move replaced (`MoveRecord`). So does each move of the running generation that
        // no projection has landed yet, where this one stages the same text for it: a projection
        // that failed leaves the edit in the root, and an unrelated generation must not drop the
        // binding of it (R-W9-001).
        marks.moves = gate.moves.clone();
        marks
            .moves
            .extend(self.unprojected_moves(parent.as_ref(), files, &gate.moves));
        // The witness says what a judged zone serves, and moves a zone that waits for it, so the
        // warning of a serial that stays is for a zone that it neither judged nor holds a wait
        // of (R-W9A-006).
        let unmoved: Vec<_> = unmoved
            .into_iter()
            .filter(|(zone, ..)| {
                !gate.judged.contains(zone)
                    && !gate.waits.iter().any(|(waiting, _)| waiting == zone)
                    && self.witness_wait_of(zone).is_none()
            })
            .collect();
        // The record that the stage writes, at its bound, with the marks it records: a dry run
        // refuses what the save refuses, before anything is written.
        let bound = crate::generation::record_bound(
            revision,
            current,
            crate::generation::manifest_of(files),
            deletions,
            &marks,
        )?;
        crate::generation::admit_record(
            &self.roots.state.path.join(crate::generation::DIRECTORY),
            bound,
        )?;
        // The room of the set once each zone with updates is checkpointed, on the files and the
        // zones that this generation serves.
        let room = match run {
            Run::Save => room::Check::Write(&command.payload),
            Run::Dry => room::Check::Dry,
        };
        self.check_generation_room(
            room,
            (files, &marks),
            (&snapshot, &replay),
            (parent.as_ref(), &unchanged),
        )?;

        Ok(Judged {
            snapshot,
            replay,
            marks,
            unmoved,
            expiring,
            gate,
        })
    }

    /// Each zone of `checked` with no update policy whose records differ from those of the
    /// generation `parent` that runs while its serial is not ahead of the serial there by RFC 1982,
    /// with the serial before and after. A secondary transfers a zone only where the serial is
    /// ahead, so it keeps the old records. Phase 12 makes it a refusal for a zone that a secondary
    /// transfers. A zone that `unchanged` reads as unchanged, a zone new to this revision and a
    /// zone of the parent that does not read are passed over, and so is every zone where no
    /// parent is recorded. Only the files of each zone that can warn are read from the parent.
    fn unmoved_serials(
        &self,
        checked: &crate::Unserved,
        parent: Option<&ConfigGeneration>,
        unchanged: &dyn Fn(&zone::ZoneId) -> bool,
    ) -> Vec<(zone::ZoneId, u32, u32)> {
        let Some(parent) = parent else {
            return Vec::new();
        };
        let candidates: Vec<&zone::Zone> = checked
            .zones
            .iter()
            .filter(|zone| {
                zone.origin() == zone::Origin::Operator
                    && zone.policy().is_none()
                    && !unchanged(zone.id())
            })
            .collect();
        let root = &self.roots.config.path;
        let mut unmoved = Vec::new();
        for zone in candidates {
            let id = zone.id();
            let Ok(files) = self.zone_files_in(parent, id) else {
                continue;
            };
            let Some(before) = crate::zones::parts_in_set(root, &files, id)
                .ok()
                .filter(|parts| parts.meta.is_some())
                .and_then(|parts| crate::zones::one(root, id, &parts).ok())
            else {
                continue;
            };
            let (old, new) = (before.soa().serial, zone.soa().serial);
            if !zone::is_ahead(new, old) && !crate::zones::same_records(zone, &before) {
                unmoved.push((id.clone(), old, new));
            }
        }
        unmoved
    }

    /// Whether the records and the apex of `zone` in `files` match those of `parent`, so a
    /// journal made since the parent applies to them. The rest of `zone.toml`, such as the update
    /// policy, changes no record. Review found a comment in `zone.toml` that made a zone unmarked.
    /// `record_expiry` changes how a `;expires=` mark of the records reads, as a time or as the
    /// text of a comment, and not which records they hold, so the journal still applies: it
    /// states the notes of each record that it names, and the replay keeps the notes of the files
    /// for every other record. The bound of the text does change with it, so the room of a
    /// generation keys that bound by the `zone.toml` as staged (`room.rs`, RE-C-001).
    /// With no parent, every zone has changed, and so has a zone that only one of the two holds.
    /// The write path and the recovery of a staged generation both ask this.
    ///
    /// A `zone.toml` with the digest that the parent records keeps the apex, and no file is read.
    /// Otherwise the apex of the parent comes from its generation, where the bytes match that
    /// digest. Where they do not, or the file cannot be read, nothing says whether the apex
    /// changed, and the answer is [`UnverifiedParent`]. Each caller decides what that means.
    fn zone_unchanged(
        &self,
        parent: Option<&ConfigGeneration>,
        files: &FileSet,
        zone: &zone::ZoneId,
    ) -> Result<bool, UnverifiedParent> {
        let Some(parent) = parent else {
            return Ok(false);
        };
        let directory = Path::new(crate::zones::DIR).join(zone.as_str());
        let meta = directory.join(crate::zones::META);
        let in_records = |path: &Path| path.starts_with(&directory) && path != meta;
        // Maps, so the compare does not lean on the order of the manifest.
        let before: std::collections::BTreeMap<&Path, [u8; 32]> = parent
            .manifest
            .iter()
            .filter(|entry| in_records(&entry.path))
            .map(|entry| (entry.path.as_path(), entry.digest))
            .collect();
        let after: std::collections::BTreeMap<&Path, [u8; 32]> = files
            .iter()
            .filter(|(path, _)| in_records(path))
            .map(|(path, (bytes, _))| (path.as_path(), crate::generation::digest_of(bytes)))
            .collect();
        let recorded = parent
            .manifest
            .iter()
            .find(|entry| entry.path == meta)
            .map(|entry| entry.digest);
        let (Some(recorded), Some((staged, _))) = (recorded, files.get(&meta)) else {
            return Ok(false);
        };
        if before != after {
            return Ok(false);
        }
        if crate::generation::digest_of(staged) == recorded {
            return Ok(true);
        }
        let apex_of = |bytes: &[u8]| {
            let text = std::str::from_utf8(bytes).ok()?;
            let raw: crate::raw::Zone = toml::from_str(text).ok()?;
            dns_proto::Name::from_text(raw.name.as_deref()?)
        };
        // The parent's apex comes from its generation, because the config root can already hold
        // the edit. Only bytes with the digest of its manifest count. Review found a file
        // rewritten on the disk that hid a new apex.
        let generation = self.generations.directory(parent.revision);
        let path = generation.join(&meta);
        let unverified = |problem: String| {
            UnverifiedParent(CommandError::Invalid(ConfigError::invalid(
                &path,
                "generation",
                problem,
            )))
        };
        // Through held directories, bounded, and without waiting on a pipe.
        let read = crate::walk::read_below(&generation, &meta, max_bytes_of(&meta));
        let bytes = read.map_err(|refused| {
            let error = refused.into_config("generation").problem;
            unverified(format!(
                "the zone.toml of the running generation of zone {zone} cannot be read: {error}. \
                 Give the server read access to it, or look at the disk, then submit the change \
                 again"
            ))
        })?;
        if crate::generation::digest_of(&bytes) != recorded {
            return Err(unverified(format!(
                "the zone.toml of the running generation of zone {zone} changed on the disk \
                 during this change, so nothing says whether the change keeps the name of the \
                 zone. Submit the change again. If the server then says that the revision does \
                 not match what was recorded, roll back or restore from a backup"
            )));
        }
        Ok(matches!(
            (apex_of(&bytes), apex_of(staged)),
            (Some(old), Some(new)) if old == new
        ))
    }

    /// Refuse a command written against a configuration that has moved on.
    fn check_not_stale(&self, command: &Command, current: Option<u64>) -> Result<(), CommandError> {
        match &command.revision {
            Some(against) => self.stale_against(against, current)?.map_or(Ok(()), Err),
            None => Ok(()),
        }
    }

    /// The refusal of a change written against `against` where revision `current` runs, or
    /// `None` where one of its tags is the tag of `current`. Under the lock of the
    /// applier, so the record that is compared is the record that runs. A record that does not read
    /// is a failure of the store, not a stale tag: the tag cannot be checked.
    fn stale_against(
        &self,
        against: &Against,
        current: Option<u64>,
    ) -> Result<Option<CommandError>, CommandError> {
        let running = match current {
            Some(revision) if against.tags.iter().any(|tag| tag.revision == revision) => {
                let identity = self.recorded_identity(revision).map_err(|error| {
                    CommandError::Storage(StoreError::Unreadable {
                        table: "commands",
                        id: format!("revision {revision}"),
                        problem: format!(
                            "the record of the running revision does not read, so the entity tag \
                             of a change cannot be checked: {error}"
                        ),
                    })
                })?;
                // The running revision has a record, or nothing runs. A row that is gone, a record
                // that holds no generation, or one that names another revision cannot check the tag,
                // so it is a failure of the store too (ETC2-001).
                let identity = identity.ok_or_else(|| {
                    CommandError::Storage(StoreError::Unreadable {
                        table: "commands",
                        id: format!("revision {revision}"),
                        problem: String::from(
                            "the running revision has no record that names it, so the entity tag \
                             of a change cannot be checked",
                        ),
                    })
                })?;
                Some(RecordTag::of(revision, &identity))
            }
            _ => None,
        };
        if running.is_some_and(|running| against.tags.contains(&running)) {
            return Ok(None);
        }
        Ok(Some(CommandError::Stale {
            submitted: against.said.clone(),
            current: current.map_or_else(|| "none yet".to_string(), |r| r.to_string()),
        }))
    }

    /// The file set this command produces, and what a rollback logs of the serials that it moved
    /// or kept, once its generation is active.
    fn next_files(
        &self,
        command: &Command,
        current: Option<u64>,
        now: i64,
    ) -> Result<NextFiles, CommandError> {
        if let Payload::Rollback { to } = command.payload {
            // The content of an older revision, as a **new** one. The history
            // stays append-only, so the audit log can say "revision 9 restored
            // the content of revision 6" rather than a number going backwards.
            //
            // Read from that generation's directory and checked against what the
            // command log recorded for it, so a directory somebody edited by hand
            // cannot become the configuration by being rolled back to.
            if Some(to) == current {
                return Err(CommandError::Invalid(ConfigError::invalid(
                    &self.roots.config.path,
                    "payload",
                    format!("revision {to} is already running"),
                )));
            }
            let generation = self.rollback_target(to)?;
            // A name the walk skips, which a build before the write path refused one could write,
            // before the directory is read or held to the record. The rollback is refused whatever
            // the directory holds, so it says this first, as the difference of the revision does,
            // which reads no directory: an extra file there would otherwise answer first here.
            if let Some(refused) = skipped_in_record(&generation) {
                return Err(CommandError::Invalid(refused));
            }
            let files = self.files_of(to)?;
            verify_against(&generation, &files, &self.generations.directory(to))?;
            // A source whose `path` the walk skips, which a build before this one took. Its file is
            // in no revision, so the words say to choose another revision rather than to rename.
            if let Some(refused) = crate::blocking::rollback_refusal(&files, to) {
                return Err(CommandError::Invalid(refused));
            }
            // The serial of each zone goes forward from the serials that it served, so a secondary
            // takes the zone that the rollback puts back.
            let (files, notes, stops) = self.rollback_serials(files, current, now);
            return Ok((files, notes, stops, BaseNode::NotBuilt));
        }

        // A name that the walk of the config root skips, before the base is read: the stage would
        // write it and the manifest record it, and the next command, which reads the set by the
        // walk, would drop it.
        #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
        let older_build = self.older_build.load(std::sync::atomic::Ordering::SeqCst);
        #[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
        let older_build = false;
        if !older_build {
            refuse_skipped_names(&command.payload, &self.roots)?;
        }

        // This command's content is the current generation's content plus a change, so
        // the current one has to be what was recorded for it. Without this check, a
        // command on a server whose running generation was damaged copied the damage
        // forward under a manifest of its own, which makes the corruption part of the
        // history. A start already refuses to serve such a generation: it stops until a
        // rollback or a restore ([`ConfigManager::verified_current`]). The way out is a
        // rollback, whose content comes from a generation that verifies, so a rollback is
        // not checked here. Found by review.
        if let Some(revision) = current {
            self.verified_base(revision)?;
        }

        let mut files = self.current_files(current)?;
        // The paths of the running revision, before the payload changes the set. With no revision
        // running, the set is the config root of a first boot, and no path is held.
        let held: Vec<PathBuf> = match current {
            Some(_) => files.keys().cloned().collect(),
            None => Vec::new(),
        };
        // The `node.toml` of the base, kept here, for the place of the telemetry store.
        let base_node = match current {
            Some(_) => BaseNode::Running(
                files
                    .get(Path::new(crate::node::FILE))
                    .map(|(contents, _)| contents.clone()),
            ),
            None => BaseNode::NoRevision,
        };
        apply_payload(&command.payload, &mut files, &self.roots)?;
        // No new name that a volume can take for another, over the whole set that the stage would
        // write. After the record of the
        // command and the read of its base, so a refusal is a failed row with its revision spent,
        // and before the stage, so no generation is written.
        if !older_build {
            check_set_names(
                &self.roots.config.path,
                held.iter().map(PathBuf::as_path),
                files.keys().map(PathBuf::as_path),
            )
            .map_err(CommandError::Invalid)?;
        }
        Ok((files, Vec::new(), Vec::new(), base_node))
    }

    /// The place of the telemetry store that the running revision asks for, which the set `files`
    /// built on `base` is compared with (`cross_file::telemetry_counts_fit`). `None` where the
    /// command changes no place to judge: a set not built on the running one, or a `node.toml`
    /// that holds the bytes of the base. It reads nothing more than the base that was read.
    fn running_place(
        &self,
        base: &BaseNode,
        files: &FileSet,
    ) -> Option<crate::cross_file::RunningPlace> {
        use crate::cross_file::RunningPlace;
        let ran = match base {
            BaseNode::NotBuilt => return None,
            BaseNode::NoRevision => return Some(RunningPlace::NoRevision),
            BaseNode::Running(ran) => ran.as_deref(),
        };
        let next = files
            .get(Path::new(crate::node::FILE))
            .map(|(contents, _)| contents.as_slice());
        if ran == next {
            return None;
        }
        Some(match ran.and_then(|text| self.place_asked_by(text)) {
            Some((storage, room)) => RunningPlace::Asked(storage, room),
            None => RunningPlace::Unknown,
        })
    }

    /// The place of the telemetry store that the bytes of a `node.toml` ask for, where they read as
    /// the TOML of `node.toml`, and where `telemetry_storage` and `telemetry_memory_mib` validate.
    /// Another value of the file that does not validate leaves the place known, and one of the two
    /// that does not makes it not known.
    fn place_asked_by(
        &self,
        text: &[u8],
    ) -> Option<(state::telemetry::Storage, state::telemetry::Room)> {
        #[cfg(test)]
        if let Some(place) = self.places_for_tests.get() {
            return place(text);
        }
        let text = std::str::from_utf8(text).ok()?;
        let raw: crate::raw::Node = toml::from_str(text).ok()?;
        crate::node::requested_place(&raw, Path::new(crate::node::FILE)).ok()
    }

    /// Refuse a generation that is not what was recorded for it.
    ///
    /// Two callers, one rule: a start checks the generation it is about to serve, and a
    /// command checks the one it builds on. It returns the record it checked, for a caller that
    /// reads the generation by it.
    fn verified_base(&self, revision: u64) -> Result<ConfigGeneration, CommandError> {
        let directory = self.generations.directory(revision);
        let Some(generation) = self.recorded_generation(revision)? else {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &directory,
                "generation",
                format!(
                    "there is no record of revision {revision} to check it against. \
                     Roll back to a revision that verifies, or restore from a backup"
                ),
            )));
        };
        self.generations.verify(&generation).map_err(|problem| {
            CommandError::Invalid(ConfigError::invalid(
                &directory,
                "generation",
                format!(
                    "revision {revision} does not match what was recorded for it: \
                     {problem}. Roll back to a revision that verifies, or restore \
                     from a backup"
                ),
            ))
        })?;
        Ok(generation)
    }

    /// The negative trust anchors of the running revision, which the write path compares a new
    /// file with.
    ///
    /// Only `server.toml` is read. A revision this build cannot read counts as no entry, so each
    /// entry of the new file is tested: that refuses more, and never less. With no revision
    /// running there is nothing to compare, and each entry is new. The routes of its forwarders
    /// are left to the check of its set, which no anchor depends on, and it is judged as the
    /// history is, which passes a listed forwarder under `onion` that an older build took with no
    /// warning: this reads the anchors and serves nothing. So a named forwarder under a SOCKS5
    /// proxy, and such an entry, keep the anchors of the generation.
    fn running_anchors(&self, current: Option<u64>) -> tadoru_core::NegativeAnchors {
        let Some(revision) = current else {
            return tadoru_core::NegativeAnchors::default();
        };
        let generation = self.generations.directory(revision);
        let path = generation.join(crate::server::FILE);
        let file = std::path::Path::new(crate::server::FILE);
        crate::walk::read_below(&generation, file, max_bytes_of(file))
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|text| toml::from_str::<crate::raw::Server>(&text).ok())
            .and_then(|raw| {
                crate::server::Server::validate_deferred(
                    raw,
                    &path,
                    crate::cross_file::Judged::History,
                )
                .ok()
            })
            .map(|server| server.negative_anchors().clone())
            .unwrap_or_default()
    }

    /// What is running now, as a file set.
    ///
    /// From the active generation when there is one, and from the config root
    /// on a first boot, which is what `prepare` has just written. The
    /// generation is the truth and the config root is a projection of it,
    /// and on a first boot there is no generation yet,
    /// so the projection is all there is.
    fn current_files(&self, current: Option<u64>) -> Result<FileSet, CommandError> {
        let directory = match current {
            Some(revision) => self.generations.directory(revision),
            None => self.roots.config.path.clone(),
        };
        read_set(&directory).map_err(CommandError::Invalid)
    }
}

/// How deep a configuration tree is allowed to be.
///
/// `zones/<zone-id>/records.zone` is three, and nothing in the storage layout
/// is deeper. The bound is here because this walks a directory an operator
/// writes into, and a mistake there must not become an unbounded walk.
const MAX_DEPTH: usize = 4;

/// How many files a new configuration may hold: the set that a command is about to stage, and the
/// set that a restore makes active.
/// The record of a generation names each file, and the ledger holds 1 MiB of it
/// (`state::MAX_GENERATION_BYTES`). What is measured is this: 2,000 files whose paths are 71
/// bytes or less with no character that TOML escapes, at most as many deletions, and 200 zones at
/// their most marks, hold there. A longer path takes more of the record, a list file that a source
/// names with a long `path` or a file of a zone with a long name too, and then the bound of the
/// record decides ([`crate::generation::record_bound`]), so a set of fewer files can be refused.
///
/// A set that an older build recorded with more is read by [`MAX_FILES_READ`], and a command may
/// keep its size or shrink it, and never grow it ([`ConfigManager::admit_files`], decisions 683
/// and 696).
pub const MAX_FILES: usize = 2_000;

/// How many files a set that is already recorded may hold, as the walk, a start, a recovery and the
/// read-back of a stage read it, and as a restore takes a set that the record of its archive holds.
/// An older build admitted 10,000, and a server that runs such a set must still start (decisions
/// 681 and 696).
const MAX_FILES_READ: usize = 10_000;

/// How large it may be in total: 256 MiB. A command and a start read a generation into memory
/// whole, so this is a bound on memory. It holds one million records of about 50 octets each, with
/// room for the rest of the configuration, and sixteen
/// master files of a zone or list files at their own bound. A pass of the watcher holds one file of
/// the config root at a time and the digests of the running set, not two whole sets. The stage
/// step links an unchanged master file or list file, so kept generations share a zone or a list
/// that did not change.
///
/// Public because a restore reads a staged generation into memory as well, one at a time, and it
/// must hold the same bound (`tadoru::cli::usable`).
pub const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

/// How large one file in it may be, from the crate root so every reader uses one rule.
use crate::{kind_of_file, max_bytes_of};

/// The four bounds of a config root, applied to a set somebody else read.
///
/// [`collect_into`] applies them while it walks a directory, because a walk must stop before it
/// reads too much. A command applies them to the set it is about to write, and a restore applies
/// them to a generation it is about to serve (`tadoru::cli::usable`). All three refuse the same
/// sets, or one of them installs a config root that the next pass cannot read. A restore that
/// checked only the bytes accepted an archive of twenty thousand files, and then every change an
/// operator made was refused. Review found it.
///
/// The count here is that of a set already recorded ([`MAX_FILES_READ`]). A new set meets the
/// lower count of [`MAX_FILES`] as well: in the judgment of a command
/// ([`ConfigManager::admit_files`]), and in a restore ([`admit_restored`]), with the room that
/// decisions 683 and 696 give a set that an older build recorded.
///
/// `size` is the file's length rather than its content, so a caller can answer from a directory
/// entry and refuse before it reads anything.
pub fn set_within_bounds<'a>(
    root: &std::path::Path,
    files: impl IntoIterator<Item = (&'a std::path::Path, u64)>,
) -> Result<(), ConfigError> {
    let mut total = 0u64;
    let mut count = 0usize;
    for (path, size) in files {
        count += 1;
        if count > MAX_FILES_READ {
            return Err(ConfigError::invalid(
                root,
                "configuration",
                format!("would hold more than {MAX_FILES_READ} files"),
            ));
        }
        if path.components().count() > MAX_DEPTH {
            return Err(ConfigError::invalid(
                &root.join(path),
                "configuration",
                format!("would be more than {MAX_DEPTH} directories deep"),
            ));
        }
        // One file's own size, as well as the total. Phase 03 left this for the first file
        // that can hold thousands of entries, which is `blocking.toml`.
        // Without it one file could be the
        // whole of the total on its own, and every generation check would read it.
        let limit = max_bytes_of(path);
        if size > limit {
            return Err(ConfigError::invalid(
                &root.join(path),
                "configuration",
                format!(
                    "would be {size} bytes, and {} holds {limit}",
                    kind_of_file(path)
                ),
            ));
        }
        total = total.saturating_add(size);
        if total > MAX_TOTAL_BYTES {
            return Err(ConfigError::invalid(
                root,
                "configuration",
                format!("would be larger than {MAX_TOTAL_BYTES} bytes in total"),
            ));
        }
    }
    Ok(())
}

/// The revision `revision` in the generation directory `directory`, read as
/// [`ConfigManager::snapshot_of`] reads one, with no manager: for a restore, which judges the
/// revision that it puts back from its staged generation before anything is replaced (task 17e1 of
/// `12-zone-replication/01-serial-witness.md`). `roots` names the config root of the messages.
///
/// # Errors
///
/// A generation that does not read, and one that the checks of a revision refuse.
pub fn snapshot_in(
    directory: &std::path::Path,
    roots: &Roots,
    revision: u64,
) -> Result<crate::Unserved, CommandError> {
    let files = read_set(directory).map_err(CommandError::Invalid)?;
    // As the generation that runs, which the start after the restore reads it as.
    validate(&files, roots, revision, crate::cross_file::Judged::Running)
}

/// Whether a restore may make `files` the active set, before it replaces anything. `name` is the
/// generation in the archive, such as `generations/7`, which the words name, and `record` is what
/// the ledger of the archive records for it, where the archive carries a ledger whose record reads.
///
/// The count: [`MAX_FILES`], or [`MAX_FILES_READ`] where `record` names each file of the set, as a
/// start takes a set that an older build recorded. The caller checks that the
/// generation matches its record before anything is replaced.
///
/// The record of the adoption that follows, at its bound. The adoption reads the marks of the
/// journals only once the files are in place, so the bound counts each zone of the set at its
/// most: the longest marks of a journal and one move of its serial by the gate. It also carries
/// each move of `record` that no projection here has landed, so the bound counts every move of
/// `record` too. An adoption commits no thaw and deletes nothing, and its
/// revision and its parent are counted at the longest number. So this can refuse a restore whose
/// record fits, and it never admits one whose record does not.
///
/// # Errors
///
/// A set past its count, a record past the ledger's bound, and a record that TOML cannot write.
pub fn admit_restored(
    name: &Path,
    files: &FileSet,
    record: Option<&ConfigGeneration>,
) -> Result<(), ConfigError> {
    let count = files.len();
    let recorded = record.is_some_and(|record| {
        let named: BTreeSet<&Path> = record
            .manifest
            .iter()
            .map(|entry| entry.path.as_path())
            .collect();
        files.keys().all(|path| named.contains(path.as_path()))
    });
    if count > MAX_FILES && !recorded {
        return Err(ConfigError::invalid(
            name,
            "configuration",
            format!(
                "holds {count} files, and a restored configuration holds {MAX_FILES} at most where \
                 the ledger of the archive does not record them"
            ),
        ));
    }
    let most = crate::generation::JournalMark {
        journal: [u8::MAX; 16],
        sequence: u64::MAX,
        checksum: [u8::MAX; 32],
    };
    let zones: BTreeSet<String> = files
        .keys()
        .filter_map(|path| {
            let mut parts = path.components();
            match (parts.next(), parts.next(), parts.next()) {
                (
                    Some(std::path::Component::Normal(top)),
                    Some(std::path::Component::Normal(zone)),
                    Some(_),
                ) if top == crate::zones::DIR => zone.to_str().map(str::to_string),
                _ => None,
            }
        })
        .collect();
    let mut moves: Vec<crate::generation::MoveRecord> = zones
        .iter()
        .map(|zone| crate::generation::MoveRecord {
            zone: zone.clone(),
            serial_before: u32::MAX,
            serial_after: u32::MAX,
            replaced: [u8::MAX; 32],
        })
        .collect();
    if let Some(record) = record {
        moves.extend(record.moves.iter().cloned());
    }
    let marks = crate::generation::Marks {
        zones: zones
            .iter()
            .map(|zone| crate::generation::ZoneMarks {
                zone: zone.clone(),
                base: most,
                head: most,
            })
            .collect(),
        unmarked: Vec::new(),
        thaws: Vec::new(),
        moves,
    };
    let bound = crate::generation::record_bound(
        u64::MAX,
        Some(u64::MAX),
        crate::generation::manifest_of(files),
        &[],
        &marks,
    )?;
    crate::generation::admit_record(name, bound)
}

/// Read a directory tree into a file set.
///
/// Bounded in depth, count and bytes, because this reads a directory a person
/// writes into. Found by review: the first version walked without a limit, and
/// its comment claimed a depth it did not enforce.
///
/// Public because a restore checks a staged generation with it (`tadoru::cli::usable`). The
/// files on disk rather than the archive's own list of them: the two can disagree, and what the
/// server reads after the restore is the disk.
pub fn read_set(directory: &std::path::Path) -> Result<FileSet, ConfigError> {
    let mut files = FileSet::new();
    walk_set(directory, |path, contents, scope| {
        files.insert(path, (contents, scope));
        Ok(())
    })?;
    Ok(files)
}

/// Walk a directory as [`read_set`] reads it, with its bounds and its refusals, and hand each file
/// to `visit` as it is read: its path relative to the directory, its bytes and its scope. So a
/// caller that needs a digest of each file, or the bytes of a few, holds one file at a time rather
/// than the whole set.
///
/// A refusal can come after `visit` has seen files: a later file past a bound, or the bounds over
/// the whole set at the end. So a visitor collects, and acts on what it collected only once this
/// returns `Ok`.
pub(crate) fn walk_set(
    directory: &std::path::Path,
    visit: impl FnMut(PathBuf, Vec<u8>, Scope) -> Result<(), ConfigError>,
) -> Result<(), ConfigError> {
    walk_set_seeing(directory, |_| {}, visit)
}

/// [`walk_set`], and `saw` called with the path of each directory that the walk read whole, an
/// empty one too, once its name was looked at again. For a caller that must know the directories
/// of the same walk as the files, rather than of a listing of its own before it: a directory
/// renamed between the two was seen twice under two names. Found by review of the walk through
/// held directories.
pub(crate) fn walk_set_seeing(
    directory: &std::path::Path,
    mut saw: impl FnMut(&std::path::Path),
    mut visit: impl FnMut(PathBuf, Vec<u8>, Scope) -> Result<(), ConfigError>,
) -> Result<(), ConfigError> {
    let mut total = 0u64;
    let mut sizes: Vec<(PathBuf, u64)> = Vec::new();
    let mut count = 0usize;
    let root = crate::walk::Directory::root(directory)
        .map_err(|refused| refused.into_config("configuration"))?;
    collect_into(
        directory,
        &root,
        std::path::Path::new(""),
        0,
        (&mut total, &mut count),
        &mut saw,
        &mut |path, contents, scope| {
            sizes.push((path.clone(), contents.len() as u64));
            visit(path, contents, scope)
        },
    )?;
    // The root has no parent to look it up in, so its times alone say whether an entry of it
    // changed while the walk read it.
    root.still_listed()
        .map_err(|refused| refused.into_config("configuration"))?;
    // The bounds again, over the set that came back, because the walk answers from a directory
    // entry and this answers from the bytes it read. A file that grows between the two is the
    // race that makes the walk's own numbers a guess, and the walk counted the entry's length
    // while the set holds the read length. Review found the two disagreeing. The walk keeps its
    // copy of the rules because it must stop before it reads too much, and this is the answer
    // the caller gets.
    set_within_bounds(
        directory,
        sizes.iter().map(|(path, size)| (path.as_path(), *size)),
    )
}

/// What [`collect_into`] hands each file to: its relative path, its bytes and its scope.
type Visit<'v> = dyn FnMut(PathBuf, Vec<u8>, Scope) -> Result<(), ConfigError> + 'v;

/// One directory of a walk, held open, and everything below it.
///
/// Every step opens relative to the directory above it, with `O_NOFOLLOW`. A by-path
/// walk resolved each path again at each step, so a directory swapped for a link between the look
/// and the listing, or between the listing and the open of a file in it, was followed out of the
/// root, and the walk read what the link led to. Review found the second window, and the plan pass
/// the first. `within` is the path of `directory` under `root`.
fn collect_into(
    root: &std::path::Path,
    directory: &crate::walk::Directory,
    within: &std::path::Path,
    depth: usize,
    (total, count): (&mut u64, &mut usize),
    saw: &mut dyn FnMut(&std::path::Path),
    visit: &mut Visit<'_>,
) -> Result<(), ConfigError> {
    use crate::walk::Kind;

    if depth >= MAX_DEPTH {
        return Err(ConfigError::invalid(
            &root.join(within),
            "configuration",
            format!("is more than {MAX_DEPTH} directories deep"),
        ));
    }
    let refused = |refused: crate::walk::Refused| refused.into_config("configuration");

    for name in directory.names().map_err(refused)? {
        let name = name.map_err(refused)?;
        let relative = within.join(&name);
        let path = root.join(&relative);

        // An editor's leavings are skipped before anything else looks at
        // them. Emacs writes its lock as a **symbolic link** called `.#name`,
        // and refusing symbolic links without checking this first stopped every
        // pass over the configuration for as long as a file was open in an
        // editor. Found by review.
        if crate::watcher::skipped(&relative).is_some() {
            continue;
        }

        // The kind without following a link. What a link leads to is outside what this server
        // manages, and a generation refuses one anyway.
        let len = match directory.kind(&name).map_err(refused)? {
            // Refused rather than skipped. Skipping it quietly dropped a file
            // out of the next generation, which is a change nobody asked for.
            Kind::Link => {
                return Err(ConfigError::invalid(
                    &path,
                    "configuration",
                    crate::walk::LINK,
                ));
            }
            Kind::Directory => {
                // Where a directory can be, which only the walk can judge: an empty one carries no
                // file, so the rule over a file set never saw it. Without this an empty
                // `zones/home-arpa/junk/` committed and the next start refused to read the config
                // root. Found by review.
                crate::zones::directory_allowed(&relative)?;
                let below = directory.open(&name).map_err(refused)?;
                collect_into(
                    root,
                    &below,
                    &relative,
                    depth + 1,
                    (&mut *total, &mut *count),
                    &mut *saw,
                    visit,
                )?;
                // The name still names the directory that was read, and its times are those of the
                // moment its listing began. A directory moved, removed or replaced while it was
                // read gave files under a name they no longer have, and the same files again under
                // the new one: a set that never stood on the disk. An entry added, removed or
                // renamed in it while it was read is the same set that never stood.
                below.still_named(directory, &name).map_err(refused)?;
                saw(&relative);
                continue;
            }
            // A socket or a pipe. Reading one can block for as long as nobody
            // writes to it, and this runs holding the one lock there is.
            Kind::Other => {
                return Err(ConfigError::invalid(
                    &path,
                    "configuration",
                    "is not a regular file",
                ));
            }
            Kind::File(len) => len,
        };

        if *count >= MAX_FILES_READ {
            return Err(ConfigError::invalid(
                root,
                "configuration",
                format!("holds more than {MAX_FILES_READ} files"),
            ));
        }
        // Before the read below, from the size the directory entry already knows. One file
        // past the bound was read into memory whole and refused afterwards.
        let limit = max_bytes_of(&relative);
        if len > limit {
            return Err(ConfigError::invalid(
                &path,
                "configuration",
                format!(
                    "is {len} bytes, and {} holds {limit}",
                    kind_of_file(&relative)
                ),
            ));
        }
        // Opened relative to the held directory without following a link, and judged by the
        // descriptor rather than by the name: a regular file at the look and a link or a pipe at
        // the open is refused, and a pipe does not make the open wait.
        let opened = directory.open_file(&name).map_err(refused)?;
        let held = opened
            .metadata()
            .map_err(|error| ConfigError::unreadable(&path, &error))?;
        if held.len() > limit {
            return Err(ConfigError::invalid(
                &path,
                "configuration",
                format!(
                    "is {} bytes, and {} holds {limit}",
                    held.len(),
                    kind_of_file(&relative)
                ),
            ));
        }
        // The total from the same descriptor as the file's own bound, before the read, so a set
        // past it stops before the file is in memory. It read the earlier stat's size, so the two
        // disagreed about a file that changed between the look and the open. Found by review.
        let past = || {
            ConfigError::invalid(
                root,
                "configuration",
                format!("is larger than {MAX_TOTAL_BYTES} bytes in total"),
            )
        };
        if total.saturating_add(held.len()) > MAX_TOTAL_BYTES {
            return Err(past());
        }
        // Bounded as it reads, not only by the size above. A file that grows between the two
        // is the race that makes a metadata check on its own a suggestion.
        let contents = read_open(opened, &path, limit)?;
        // The total counts the bytes read, which is what the visitor holds.
        *total = total.saturating_add(contents.len() as u64);
        if *total > MAX_TOTAL_BYTES {
            return Err(past());
        }
        *count += 1;
        visit(relative.clone(), contents, scope_of(&relative))?;
    }
    Ok(())
}

/// One file, opened without following a link at the last step.
///
/// `O_NOFOLLOW` refuses a link at the name itself, and not one at a directory above it. The walk of
/// the config root holds each directory instead ([`collect_into`]). The readers that still come
/// here by a path move onto that walk one by one.
#[cfg(unix)]
fn open_without_following(path: &std::path::Path) -> Result<std::fs::File, ConfigError> {
    use rustix::fs::{Mode, OFlags};

    // `O_NONBLOCK` as well, because the kind is read from the descriptor and an open has to
    // happen first. A regular file that became a pipe between the entry and this call would
    // otherwise wait here for a writer, holding the one lock there is, and the check below would
    // never run. The flag does nothing to a regular file. Found by review.
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(|error| ConfigError::unreadable(path, &std::io::Error::from(error)))
}

/// Where the flag does not exist. Nothing ships on such a platform, and a development build
/// there reads the file the ordinary way.
#[cfg(not(unix))]
fn open_without_following(path: &std::path::Path) -> Result<std::fs::File, ConfigError> {
    std::fs::File::open(path).map_err(|error| ConfigError::unreadable(path, &error))
}

/// One regular file, opened without following a link and refused past `limit`.
///
/// For a reader that looked at the path first, for a clear message about a link. The look and the
/// open are two looks at a name that can change between them, so the kind is read again from the
/// descriptor. Review found the reader of a zone directory opening by path after its look.
pub(crate) fn read_regular(path: &std::path::Path, limit: u64) -> Result<Vec<u8>, ConfigError> {
    let opened = open_without_following(path)?;
    let held = opened
        .metadata()
        .map_err(|error| ConfigError::unreadable(path, &error))?;
    if !held.is_file() {
        return Err(ConfigError::invalid(
            path,
            "configuration",
            "is not a regular file",
        ));
    }
    read_open(opened, path, limit)
}

/// One file, from a descriptor somebody already opened, refused past `limit` rather than read past
/// it.
///
/// One byte more than the limit is read, so a file exactly at the limit is accepted and one
/// over it is refused with the difference known.
fn read_open(
    file: std::fs::File,
    path: &std::path::Path,
    limit: u64,
) -> Result<Vec<u8>, ConfigError> {
    use std::io::Read as _;

    let mut contents = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut contents)
        .map_err(|error| ConfigError::unreadable(path, &error))?;
    if contents.len() as u64 > limit {
        return Err(ConfigError::invalid(
            path,
            "configuration",
            format!("is larger than {limit} bytes, the most that a file of its kind holds"),
        ));
    }
    Ok(contents)
}

/// One file of a generation, read once for a write into the config root, and only where it is the
/// file that the manifest of the generation records.
///
/// Opened without following a link and without blocking, judged by the descriptor, and read to at
/// most the bound of its kind and one byte more ([`read_regular`]), then held to its recorded
/// digest. The caller writes these bytes and reads the file no second time. Every refusal means
/// the file is damaged: a link, a pipe or anything else that is no regular file, a file past its
/// bound, a read that fails, or other bytes than were recorded. The caller then writes nothing.
fn read_recorded(
    source: &std::path::Path,
    entry: &crate::generation::FileEntry,
) -> Result<Vec<u8>, ConfigError> {
    let path = source.join(&entry.path);
    let contents = crate::walk::read_below(source, &entry.path, max_bytes_of(&entry.path))
        .map_err(|refused| refused.into_config("configuration"))?;
    held_to_record(&path, contents, entry)
}

/// `contents`, read from `path`, where they are the bytes that `entry` records.
fn held_to_record(
    path: &std::path::Path,
    contents: Vec<u8>,
    entry: &crate::generation::FileEntry,
) -> Result<Vec<u8>, ConfigError> {
    if crate::generation::digest_of(&contents) != entry.digest {
        return Err(ConfigError::invalid(
            path,
            "generation",
            "does not match what was recorded for it",
        ));
    }
    Ok(contents)
}

/// `words` with each whole path `root` taken out (reviews LD-G-001, LD-H-002, LD-H-003, LD-I-001,
/// LD-I-002, LD-J-001 and LD-J-002).
///
/// The root is compared by its components, as [`std::path::Path::components`] reads them, so
/// `/srv//state`, `/srv/./state` and `/srv/state/` are the root `/srv/state`. The words are read
/// the same way: a `/` and any run of `/` and `./` after it is one step, so `/srv//state/cert.pem`
/// and `/srv/./state/cert.pem` hold the root too, and the rest of the words keeps its own spelling.
/// A `..` is a component in the root and in the words. A relative root, such as `./data` of a
/// flag, starts with its first component and no `/`.
///
/// A path token starts at the start of the words, after white space, or after an opening mark
/// (`" ' ( [ < \``), as the original words say: a match ends no earlier token, so a root that
/// repeats inside a longer path, as in `/x/srv/state/srv/state/cert.pem`, stays. A token ends at the
/// end, at white space, or at a run of closing marks (`, ; : . ) ] > " ' \``) that the end or white
/// space follows. Where a token is the root and a `/` and more, the root and its
/// `/` go and the rest stays, as `x` of `<root>/x`. Where the token is the root alone, with a `/`
/// at its end or none, the name of the root takes its place, such as "the state root". Any other
/// token that holds the root stays whole, a sibling such as `<root>+old`, `<root>@backup` or
/// `<root>.old` among them.
///
/// The root is read only where a token starts, so the scan stays linear in the length of the words,
/// even for a long run of `/`.
fn unrooted(words: &str, root: &std::path::Path, name: &str) -> String {
    unrooted_counting(words, root, name).0
}

/// [`unrooted`], and how many steps its scan took, so a test can hold the scan to linear growth.
fn unrooted_counting(words: &str, root: &std::path::Path, name: &str) -> (String, usize) {
    use std::path::Component;
    let work = std::cell::Cell::new(0_usize);
    let parts: Vec<String> = root
        .components()
        .filter_map(|part| match part {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            Component::CurDir => Some(String::from(".")),
            Component::ParentDir => Some(String::from("..")),
            Component::RootDir | Component::Prefix(_) => None,
        })
        .collect();
    if parts.is_empty() {
        return (String::from(words), 0);
    }
    let rooted = root.has_root();
    let opens = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '[' | '<' | '`');
    let closes = |c: char| {
        matches!(
            c,
            ',' | ';' | ':' | '.' | ')' | ']' | '>' | '"' | '\'' | '`'
        )
    };
    // Whether a token ends where `rest` starts: at the end, at white space, or at a run of closing
    // marks that the end or white space follows, so the `..` of `../c.pem` is no end.
    let ends = |rest: &str| {
        let after = rest.trim_start_matches(closes);
        work.set(work.get() + rest.len() - after.len());
        after.chars().next().is_none_or(char::is_whitespace)
    };
    // How many bytes of `rest` one step between two components takes: a `/`, then any run of `/`
    // and `./`, as `Path::components` reads a path. A `..` is not a step but a component.
    let step = |rest: &str| {
        let bytes = rest.as_bytes();
        let mut at = 0;
        if bytes.first() == Some(&b'/') {
            at = 1;
            loop {
                match (bytes.get(at), bytes.get(at + 1)) {
                    (Some(b'/'), _) => at += 1,
                    (Some(b'.'), Some(b'/')) => at += 2,
                    _ => break,
                }
            }
        }
        work.set(work.get() + at + 1);
        at
    };
    // How many bytes of `rest` the root takes: each component after a step, and the first one of a
    // relative root after none.
    let root_of = |rest: &str| {
        let mut at = 0;
        for (index, part) in parts.iter().enumerate() {
            let run = step(&rest[at..]);
            let steps = match index == 0 && !rooted {
                true => run == 0,
                false => run > 0,
            };
            work.set(work.get() + part.len());
            if !steps || !rest[at + run..].starts_with(part.as_str()) {
                return None;
            }
            at += run + part.len();
        }
        Some(at)
    };
    let mut out = String::with_capacity(words.len());
    let mut at = 0;
    while at < words.len() {
        work.set(work.get() + 1);
        let rest = &words[at..];
        // The start first: the root is read only where a token starts.
        let starts = words[..at].chars().next_back().is_none_or(opens);
        if let Some(taken) = starts.then(|| root_of(rest)).flatten() {
            let after = &rest[taken..];
            let run = step(after);
            if ends(after) || (run > 0 && ends(&after[run..])) {
                out.push_str(name);
                at += taken + run;
                continue;
            }
            if run > 0 {
                at += taken + run;
                continue;
            }
        }
        let Some(c) = rest.chars().next() else {
            break;
        };
        out.push(c);
        at += c.len_utf8();
    }
    (out, work.get())
}

/// Which side of the cluster boundary a file is on.
///
/// By name, because `02-config-files.md` makes the boundary a file rather than
/// a per-setting flag: a setting is replicated because of which file it is in,
/// which is a question anybody can answer by looking.
fn scope_of(relative: &std::path::Path) -> Scope {
    match relative.to_str() {
        Some("node.toml" | "bootstrap.toml") => Scope::Local,
        _ => Scope::Shared,
    }
}

/// Whether a file that the set does not hold reads as the empty file for a [`Payload::Set`] and a
/// [`Payload::ReplaceFile`], and is already at every default for a [`Payload::Unset`]:
/// `blocking.toml` and `clients.toml`, whose absence means every default.
/// Every other path that the set does not hold is refused, so
/// a zone file still needs [`Payload::CreateFile`] and a mistake in a path is still refused.
///
/// The exact spelling, and not `Path` equality, which compares components: `blocking.toml/` equals
/// `blocking.toml` there, and the set would then hold the file under the spelling it was sent with.
/// `node.toml` and `server.toml` are not here, because `validate` refuses a set without them.
fn reads_empty_when_absent(relative: &std::path::Path) -> bool {
    matches!(
        relative.to_str(),
        Some(crate::blocking::FILE | crate::clients::FILE)
    )
}

/// Why [`ConfigManager::zone_unchanged`] cannot answer: the `zone.toml` of the parent does not
/// read, or does not match its manifest. Where the marks follow the parent, it refuses the
/// generation. A rollback, a restore and the recovery count the zone as changed instead.
#[derive(Debug)]
struct UnverifiedParent(CommandError);

/// A generation that flipped, and what the server runs because of it.
struct Flipped {
    generation: ConfigGeneration,
    /// Built while validating, so publishing it cannot fail.
    snapshot: Snapshot,
    /// What the check replayed, settled once the snapshot is published.
    replay: updates::GenerationReplay,
    /// The waits and the stops of the serve gate, held once the generation flipped.
    gate: witness::GenerationGate,
}

/// The set that a command makes, from [`ConfigManager::next_set`]: what a revision would hold,
/// before anything judges it. [`ConfigManager::judge`] takes it by reference, so the judgment is of
/// this set.
struct NextSet {
    files: FileSet,
    /// Each path the generation deletes: those of the payload, then each file of the running
    /// revision that a rollback's older revision does not hold.
    deletions: Vec<PathBuf>,
    /// The zone of a checkpoint and the head that its file holds.
    checkpoint: Option<(zone::ZoneId, crate::generation::JournalMark)>,
    /// What a rollback logs of the serials that it moved or kept, once its generation is active.
    serial_notes: Vec<rollback::SerialNote>,
    /// Each zone that a rollback stops, with the reason, because it cannot choose a serial past
    /// what the apex served, or its text cannot take it. The serve gate of
    /// the generation holds it, where no stronger stop holds the zone.
    put_back_stops: Vec<(zone::ZoneId, String)>,
    /// The `node.toml` that the set was built on, for the place of the telemetry store.
    base_node: BaseNode,
}

/// The `node.toml` that a command builds its set on, from the base that
/// [`ConfigManager::next_files`] read. The place of the telemetry store of the running revision is
/// read from it, and a set whose `node.toml` holds the same bytes changes no place.
#[derive(Debug)]
enum BaseNode {
    /// No revision runs, and the set is the config root of a first boot.
    NoRevision,
    /// The bytes of `node.toml` of the running revision, `None` where it holds none.
    Running(Option<Vec<u8>>),
    /// The set is not built on the running one: a rollback, which passes the rule of the place,
    /// and a checkpoint, which writes a zone file alone.
    NotBuilt,
}

/// What reads the place of the telemetry store from the bytes of a `node.toml`, in a test.
#[cfg(test)]
pub(crate) type PlaceOfText =
    fn(&[u8]) -> Option<(state::telemetry::Storage, state::telemetry::Room)>;

/// The file set of a command, what a rollback logs of the serials, each zone that it stops, and
/// the `node.toml` that the set was built on ([`NextSet`]).
type NextFiles = (
    FileSet,
    Vec<rollback::SerialNote>,
    Vec<(zone::ZoneId, String)>,
    BaseNode,
);

/// Whether [`ConfigManager::judge`] judges for a save or for a dry run, which keeps nothing in
/// memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Run {
    Save,
    Dry,
}

/// A set that [`ConfigManager::judge`] passed, and what the server would run on it.
struct Judged {
    /// Built while validating, so publishing it cannot fail.
    snapshot: Snapshot,
    /// What the check replayed, settled once the snapshot is published.
    replay: updates::GenerationReplay,
    /// Where the journal of each zone stands under the generation.
    marks: crate::generation::Marks,
    /// Each zone of a hand edit whose records changed and whose serial is not ahead, with the
    /// serial before and after, warned of once the generation is active.
    unmoved: Vec<(zone::ZoneId, u32, u32)>,
    /// Each zone that the generation turns `record_expiry` on for, with the records that then
    /// leave it at their expiry times, warned of once the generation is active.
    expiring: Vec<record_expiry::Expiring>,
    /// What the serve gate of the generation judged.
    gate: witness::GenerationGate,
}

/// Check that a file set is a configuration this server can run on, and return
/// what running on it means.
///
/// Only the files this crate knows how to read. A zone file is the zone
/// engine's to validate, and a file no version knows about is somebody's note.
/// What this catches is the mistake that stops the server: a `node.toml` or a
/// `server.toml` that does not parse or holds a value out of range, a required
/// file somebody deleted, and a group that names what another file does not hold
/// (`cross_file::check_groups`). The checks of the zones across the files are the
/// caller's, on the zones as they are served (`cross_file::check_zones`).
///
/// It returns the checked values rather than `()`, which is what makes "a
/// generation that validated can be published" true by construction rather than
/// by a second parse that could disagree with this one.
///
/// `judged` is [`crate::cross_file::Judged::Running`] for the generation that runs, read again
/// from its directory, and for the one that a restore makes active, and `New` for every generation
/// that a change or a rollback makes.
fn validate(
    files: &FileSet,
    roots: &Roots,
    revision: u64,
    judged: crate::cross_file::Judged,
) -> Result<crate::Unserved, CommandError> {
    // The files the server cannot start without. Deleting one passed every
    // other check and left a configuration the next start refused to load,
    // because validation looked only at what was there. Found by review.
    for required in [crate::node::FILE, crate::server::FILE] {
        if !files.contains_key(&PathBuf::from(required)) {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &roots.config.path.join(required),
                "configuration",
                "is not there, and the server cannot start without it",
            )));
        }
    }

    // The same bounds the reader applies, against the set this command would
    // produce. Checking only on the way in let a command write a generation
    // that the next command could not read back, including the command that
    // would have removed it. Found by review.
    set_within_bounds(
        &roots.config.path,
        files
            .iter()
            .map(|(path, (contents, _))| (path.as_path(), contents.len() as u64)),
    )
    .map_err(CommandError::Invalid)?;

    // Both are in the set: the loop above refuses a set without them. They are
    // options here only until the loop below fills them, and the check after it
    // turns "the loop did not" into an error rather than a default nobody asked
    // for.
    let mut node = None;
    let mut server = None;
    // Absent is not an error. A generation written before this build has no `blocking.toml`,
    // and it has to start: no sources and no entries block nothing.
    let mut blocking = crate::Blocking::default();
    // The same for `clients.toml`, and also for a generation that never had one: naming no
    // client means every query is the default client.
    let mut clients = crate::clients::Checked::default();
    // The files of each zone, gathered as the loop meets them and built after it. A zone is
    // the pair, so neither half can be checked where it is found.
    let mut zone_parts = std::collections::BTreeMap::new();

    for (path, (contents, _)) in files {
        // Where this path sits, before the bytes are looked at and before the path is read as
        // text. A path under `zones/` that is not a file of a zone is refused whatever
        // is in it, and a zone file that is not text is refused below with the files that must
        // parse. This came before the line under it because a path that is not text used to skip
        // the whole rule, which review found.
        let placed = crate::zones::placement_of(path)?;
        let is_zone_file = matches!(placed, crate::zones::Placement::Part(..));
        let Some(name) = path.to_str() else { continue };
        let text = match std::str::from_utf8(contents) {
            Ok(text) => text,
            // Not text, so not a file anybody reads. Only the files that must be read are
            // refused for it; anything else is not this crate's to judge.
            Err(_)
                if name == crate::node::FILE
                    || name == crate::server::FILE
                    || name == crate::blocking::FILE
                    || name == crate::clients::FILE
                    || is_zone_file =>
            {
                return Err(CommandError::Invalid(ConfigError::invalid(
                    &roots.config.path.join(path),
                    "content",
                    "is not text, so it cannot be a configuration file",
                )));
            }
            Err(_) => continue,
        };

        let full = roots.config.path.join(path);
        if name == crate::node::FILE {
            let raw: crate::raw::Node = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(&full, &error, text))?;
            node = Some(crate::node::Node::validate(raw, &full)?);
        } else if name == crate::server::FILE {
            let raw: crate::raw::Server = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(&full, &error, text))?;
            server = Some(crate::server::Server::validate_unrouted(raw, &full)?);
        } else if name == crate::blocking::FILE {
            let raw: crate::raw::Blocking = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(&full, &error, text))?;
            blocking = crate::Blocking::validate(raw, &full)?;
        } else if name == crate::clients::FILE {
            let raw: crate::raw::Clients = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(&full, &error, text))?;
            clients = crate::clients::validate(raw, &full)?;
        } else {
            crate::zones::put(&placed, text, &mut zone_parts);
        }
    }

    // Not `unwrap_or_default`. A default here would run the server on settings
    // nobody wrote because a file the set was checked for went missing between
    // the two loops, which cannot happen and must not be papered over if it
    // ever does.
    let missing_file = |name: &str| {
        CommandError::Invalid(ConfigError::invalid(
            &roots.config.path.join(name),
            "configuration",
            "was in the file set and did not reach the reader",
        ))
    };
    let node = node.ok_or_else(|| missing_file(crate::node::FILE))?;
    // The forwarders of `server.toml` on the routes of `node.toml`, the first check across the
    // files, because the `Server` holds the routes of its forwarders.
    let server = crate::cross_file::routed(
        server.ok_or_else(|| missing_file(crate::server::FILE))?,
        node.routes(),
        judged,
    )?;
    // The zones of this set, built here because building them can fail and the commit
    // path cannot. Two zones with one name, a master file that does not read, and each of
    // the limits refuse the revision rather than the start after it. `local_zones` says
    // whether the reverse zones this server answers itself are in the set, so the settings are
    // read first. The four special names are in it whatever that setting says. The rules of the
    // names run here, and those of the records on the set that the caller serves.
    let (stubs, stub_rules) = crate::zones::stubs_in(&roots.config.path, &zone_parts)?;
    let zones =
        crate::zones::assemble_unchecked(&roots.config.path, zone_parts, server.local_zones())?;
    // The stub zones against each other and against `server.toml` here, and against the zones
    // where the zones are checked, as they are served, with the journals replayed, as the
    // checks of a `[[forward]]` against them are. An update can add the cut that a stub needs, so
    // the zones at their files refuse a checkpoint of the state that serves.
    let stubs = zone::Stubs::without_zones(stubs)
        .map_err(|error| crate::zones::stub_set_refused(&roots.config.path, &error))?;
    crate::cross_file::check_stubs(&roots.config.path, &server, &stubs)?;
    // The digest of each list file, from the set itself, so a change of the file alone is a change
    // of the snapshot.
    blocking.record_list_digests(files, &roots.config.path.join(crate::blocking::FILE))?;
    let mut config = crate::Unserved {
        revision,
        node,
        server,
        blocking,
        clients,
        patterns: std::collections::BTreeMap::new(),
        zones,
        stubs: std::sync::Arc::new(stubs),
        stub_rules,
    };

    // The files against each other, last, because each one has to be a file before it can
    // disagree with another. This is the check phase 03 left for the phase where two files
    // first refer to each other. It runs on the
    // set this command would produce, so a group naming a source that a second edit deleted
    // is refused before the flip rather than found at the next start.
    //
    // The groups alone. The checks of the zones run on the zones as they are served, with the
    // journals replayed. That is in the check of a generation, in the recovery and at the start.
    // The files alone refuse a `[[forward]]` at a cut that an update added.
    crate::cross_file::check_groups(&roots.config.path, &config.blocking, &config.clients)?;

    // The pattern rules, compiled, after the names in them are known to be real. This is the
    // last step of `validate` that can refuse a revision, and it is the only one that builds
    // something the query path reads: the commit path cannot fail, so a set that the engine calls
    // too large must stop the revision here.
    // The rules of the records of the zones run after it, in the caller, on the set it serves. So
    // a revision that breaks both is refused for its patterns.
    config.patterns =
        crate::patterns::compile(&roots.config.path, &config.blocking, &config.clients)?;
    Ok(config)
}

/// Whether a payload changes files as a person does: a file, a setting, or a batch of them.
///
/// A batch is a hand edit only where every member is one. The writers of files, the watcher, the
/// command line and the API, send batches of files alone. A batch that holds a payload of the
/// server, such as a rollback or an update of a zone, warns of no serial: the warning is about
/// what a person wrote, and the server moves the serials of its own changes.
/// The settings of a revision that [`crate::grants`] reads.
struct RunningSides {
    blocking: crate::Blocking,
    node: crate::Node,
}

/// Whether `payload` can give what only an admin may give: a rollback, or a change that names
/// `blocking.toml` or `node.toml` ([`crate::grants`]).
fn may_grant(payload: &Payload) -> bool {
    if matches!(payload, Payload::Rollback { .. }) {
        return true;
    }
    let mut paths = Vec::new();
    touched_paths(payload, &mut paths);
    paths.iter().any(|path| {
        path == Path::new(crate::blocking::FILE) || path == Path::new(crate::node::FILE)
    })
}

fn is_hand_edit(payload: &Payload) -> bool {
    // Every variant is named, so a new one says here whether a person makes it.
    match payload {
        Payload::ReplaceFile { .. }
        | Payload::CreateFile { .. }
        | Payload::ReplaceBytes { .. }
        | Payload::CreateBytes { .. }
        | Payload::DeleteFile { .. }
        | Payload::Set { .. }
        | Payload::Unset { .. } => true,
        Payload::Batch(members) => members.iter().all(is_hand_edit),
        Payload::Rollback { .. }
        | Payload::Checkpoint { .. }
        | Payload::Thaw { .. }
        | Payload::Adopt
        | Payload::ZoneUpdate { .. }
        | Payload::AcmeRecord(_)
        | Payload::RecordChange(_)
        | Payload::SerialMove { .. }
        | Payload::RecordExpiry { .. } => false,
    }
}

/// Why a payload makes no revision, where it is, or holds in a batch or a thaw, a change of the
/// records of a zone through its journal: an update, the record of an ACME challenge, or a change
/// of records through the API. Each names its own entry point. `None` for a payload that makes a
/// revision.
fn no_revision_reason(payload: &Payload) -> Option<&'static str> {
    match payload {
        Payload::ZoneUpdate { .. } => Some(
            "an update of a zone changes no file, and is sent as an update, not as a change of \
             the configuration",
        ),
        Payload::AcmeRecord(_) => Some(
            "the record of an ACME challenge changes no file, and goes through submit_acme_record",
        ),
        Payload::RecordChange(_) => Some(
            "a change of records through the API changes no file, and goes through \
             submit_record_change",
        ),
        Payload::SerialMove { .. } => Some(
            "a move of the serial of a zone changes no file, and goes through submit_serial_move",
        ),
        Payload::RecordExpiry { .. } => {
            Some("an expiry sweep changes no file, and goes through submit_record_expiry")
        }
        Payload::Batch(members) | Payload::Thaw { files: members, .. } => {
            members.iter().find_map(no_revision_reason)
        }
        _ => None,
    }
}

/// The refusal of a payload that makes no revision ([`no_revision_reason`]), before any row or
/// revision is spent on it.
fn refuse_no_revision(payload: &Payload, roots: &Roots) -> Result<(), CommandError> {
    match no_revision_reason(payload) {
        Some(reason) => Err(CommandError::Invalid(ConfigError::invalid(
            &roots.config.path,
            "payload",
            reason,
        ))),
        None => Ok(()),
    }
}

/// The files a payload reads or writes, into `paths`: the path of each change, and of each change
/// in a batch. [`apply_payload`] touches no other entry of a set, which is what lets
/// [`ConfigManager::already_running`] compare these alone. Every variant is named, so a new one
/// says which files it touches here or does not build.
fn touched_paths(payload: &Payload, paths: &mut impl Extend<PathBuf>) {
    match payload {
        Payload::ReplaceFile { path, .. }
        | Payload::Set { path, .. }
        | Payload::Unset { path, .. }
        | Payload::CreateFile { path, .. }
        | Payload::ReplaceBytes { path, .. }
        | Payload::CreateBytes { path, .. }
        | Payload::DeleteFile { path } => {
            paths.extend([path.clone()]);
        }
        Payload::Batch(members) | Payload::Thaw { files: members, .. } => {
            for member in members {
                touched_paths(member, paths);
            }
        }
        // No file of the set: an adoption changes nothing in it, and the rest are refused by
        // `apply_payload` whatever the set holds.
        Payload::Adopt
        | Payload::Checkpoint { .. }
        | Payload::ZoneUpdate { .. }
        | Payload::AcmeRecord(_)
        | Payload::RecordChange(_)
        | Payload::SerialMove { .. }
        | Payload::RecordExpiry { .. }
        | Payload::Rollback { .. } => {}
    }
}

/// [`touched_paths`] into a list, for the watcher.
pub(crate) fn touched_paths_of(payload: &Payload, paths: &mut Vec<PathBuf>) {
    touched_paths(payload, paths);
}

/// Refuse a payload that names a file under a name that the walk of the config root skips
/// ([`crate::watcher::skipped`]): a name that starts with `.`, or ends with `~` or `.tmp`, or
/// `bootstrap.toml` at the top. The walk, the watcher and the readers of a revision skip such a
/// name, so a revision that held one would lose it at the next command, and a rollback could not
/// put it back.
///
/// Each path is first held to the rule of a path of a file set (`generation::stays_inside`), so a
/// path that leaves the config root, or starts with `./`, keeps the words it had. Every payload is
/// read through [`touched_paths`], which names the paths of every variant.
fn refuse_skipped_names(payload: &Payload, roots: &Roots) -> Result<(), CommandError> {
    // In the order of the payload, so the first member of a batch that is refused is the one
    // named.
    let mut paths = Vec::new();
    touched_paths(payload, &mut paths);
    for path in &paths {
        crate::generation::stays_inside(path).map_err(CommandError::Invalid)?;
        if let Some(skipped) = crate::watcher::skipped(path) {
            return Err(CommandError::Invalid(skipped_name_refusal(
                &roots.config.path,
                path,
                skipped,
            )));
        }
    }
    Ok(())
}

/// The refusal of `path`, under the config root `root`, whose name the walk skips.
pub(crate) fn skipped_name_refusal(
    root: &Path,
    path: &Path,
    skipped: crate::watcher::Skipped,
) -> ConfigError {
    ConfigError::invalid(
        &root.join(path),
        "payload",
        format!(
            "{skipped}, and the walk of the config root skips such a name, so a command cannot \
             write this path. Choose another name"
        ),
    )
}

/// Whether this server reads the file at `path`, inside the config root, as text: a settings file
/// of the config root, a file of a zone, or a path that the zones directory does not permit. Such a
/// file takes no bytes that need not be text, whether a source names it or not (decision 419,
/// review LY-A-001).
pub(crate) fn read_as_text(path: &Path) -> bool {
    crate::ConfigFile::ALL
        .iter()
        .any(|file| Path::new(file.name()) == path)
        || matches!(
            crate::zones::placement_of(path),
            Ok(crate::zones::Placement::Part(..)) | Err(_)
        )
}

/// Refuse bytes for a file that this server reads as text ([`read_as_text`]). Only a list file, or
/// a note that nothing reads, takes bytes that need not be text, so the checks that read text, such
/// as the escapes of a zone file, see every text that a command writes.
fn refuse_bytes_of_text(path: &Path, roots: &Roots) -> Result<(), CommandError> {
    match read_as_text(path) {
        true => Err(CommandError::Invalid(ConfigError::invalid(
            &roots.config.path.join(path),
            "payload",
            "is a file that this server reads as text, so a change of it is text",
        ))),
        false => Ok(()),
    }
}

/// Change a file set the way a payload says.
fn apply_payload(
    payload: &Payload,
    files: &mut FileSet,
    roots: &Roots,
) -> Result<(), CommandError> {
    match payload {
        Payload::ReplaceFile { path, content } => {
            if !files.contains_key(path) && !reads_empty_when_absent(path) {
                return Err(missing(roots, path, "replaced"));
            }
            let scope = scope_of(path);
            files.insert(path.clone(), (content.clone().into_bytes(), scope));
        }
        Payload::ReplaceBytes { path, content } => {
            refuse_bytes_of_text(path, roots)?;
            if !files.contains_key(path) {
                return Err(missing(roots, path, "replaced"));
            }
            files.insert(path.clone(), (content.clone(), scope_of(path)));
        }
        Payload::CreateBytes { path, content } => {
            refuse_bytes_of_text(path, roots)?;
            if files.contains_key(path) {
                return Err(CommandError::Exists(ConfigError::invalid(
                    &roots.config.path.join(path),
                    "payload",
                    "already exists, and creating it would replace it silently",
                )));
            }
            files.insert(path.clone(), (content.clone(), scope_of(path)));
        }
        Payload::Set { path, .. } => {
            let (current, scope) = match files.get(path) {
                Some((current, scope)) => (current.as_slice(), *scope),
                // The empty file, which is what an absent file of these two names means.
                None if reads_empty_when_absent(path) => (&[][..], scope_of(path)),
                None => return Err(missing(roots, path, "changed")),
            };
            let text = std::str::from_utf8(current).map_err(|_| {
                CommandError::Invalid(ConfigError::invalid(
                    &roots.config.path.join(path),
                    "content",
                    "is not text, so a setting cannot be changed in it",
                ))
            })?;
            let changed = edit_text(&roots.config.path.join(path), text, payload)?;
            // An absent file that the change leaves empty, such as `client = []`, stays absent, as
            // for an `Unset`: the empty file is what it already means, and a revision of an empty
            // file joining the set changes nothing. A replace with the empty text still adds one.
            if changed.is_empty() && !files.contains_key(path) {
                return Ok(());
            }
            files.insert(path.clone(), (changed.into_bytes(), scope));
        }
        Payload::Unset { path, .. } => {
            let Some((current, scope)) = files.get(path) else {
                // Every setting of an absent file of these two names is at its default already, so
                // there is nothing to take out, and no file joins the set. The edit of the empty
                // file still runs for its refusals alone, so a key that the file does not take is
                // refused as on the present file.
                if reads_empty_when_absent(path) {
                    edit_text(&roots.config.path.join(path), "", payload)?;
                    return Ok(());
                }
                return Err(missing(roots, path, "changed"));
            };
            let text = std::str::from_utf8(current).map_err(|_| {
                CommandError::Invalid(ConfigError::invalid(
                    &roots.config.path.join(path),
                    "content",
                    "is not text, so a setting cannot be taken out of it",
                ))
            })?;
            let changed = edit_text(&roots.config.path.join(path), text, payload)?;
            files.insert(path.clone(), (changed.into_bytes(), *scope));
        }
        Payload::CreateFile { path, content } => {
            if files.contains_key(path) {
                return Err(CommandError::Exists(ConfigError::invalid(
                    &roots.config.path.join(path),
                    "payload",
                    "already exists, and creating it would replace it silently",
                )));
            }
            files.insert(path.clone(), (content.clone().into_bytes(), scope_of(path)));
        }
        Payload::DeleteFile { path } => {
            if files.remove(path).is_none() {
                return Err(match missing(roots, path, "deleted") {
                    CommandError::Invalid(error) => CommandError::Missing(error),
                    other => other,
                });
            }
        }
        // Nothing to change. The file set is already what the config root
        // holds, which is the whole of what this means.
        Payload::Adopt => {}
        // Its file comes from the journal, which the applier reads under its lock.
        Payload::Checkpoint { zone, .. } => {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &roots.config.path,
                "payload",
                format!(
                    "the checkpoint of zone {zone} is built by the applier, and is no member of \
                     a batch"
                ),
            )));
        }
        // It changes no file, and `submit_update` is its only way in. A member of a batch would
        // make a generation that holds no change.
        Payload::ZoneUpdate { zone, .. } => {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &roots.config.path,
                "payload",
                format!(
                    "an update of zone {zone} changes no file, and is sent as an update, not as \
                     a change of the configuration"
                ),
            )));
        }
        // The same for the record of a challenge, which `submit_acme_record` alone takes.
        Payload::AcmeRecord(record) => {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &roots.config.path,
                "payload",
                format!(
                    "the record of an ACME challenge in zone {} changes no file, and goes \
                     through submit_acme_record",
                    record.zone()
                ),
            )));
        }
        // And for a change of records through the API, which `submit_record_change` alone takes.
        Payload::RecordChange(change) => {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &roots.config.path,
                "payload",
                format!(
                    "a change of the records of zone {} changes no file, and goes through \
                     submit_record_change",
                    change.zone()
                ),
            )));
        }
        // And for a move of a serial, which the serve gate alone asks for.
        Payload::SerialMove { zone } => {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &roots.config.path,
                "payload",
                format!(
                    "a move of the serial of zone {zone} changes no file, and goes through \
                     submit_serial_move"
                ),
            )));
        }
        // And for an expiry sweep, which the server alone decides.
        Payload::RecordExpiry { zone, .. } => {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &roots.config.path,
                "payload",
                format!(
                    "an expiry sweep of zone {zone} changes no file, and goes through \
                     submit_record_expiry"
                ),
            )));
        }
        Payload::Batch(members) => {
            if members.is_empty() {
                return Err(CommandError::Invalid(ConfigError::invalid(
                    &roots.config.path,
                    "payload",
                    "a batch with nothing in it changes nothing",
                )));
            }
            // Straight into the set, which is all or nothing because of where
            // the set comes from: `next_files` builds a fresh one and returns
            // it, so an error there discards the whole thing and nothing
            // reaches a generation. A copy per batch was written here first for
            // safety it did not add, and review showed no test could tell the
            // difference. If this is ever called with a set somebody else is
            // holding, that changes and the copy comes back.
            for member in members {
                if matches!(member, Payload::Batch(_)) {
                    return Err(CommandError::Invalid(ConfigError::invalid(
                        &roots.config.path,
                        "payload",
                        "a batch inside a batch describes nothing a flat one cannot",
                    )));
                }
                if let Payload::Thaw { zone, .. } = member {
                    return Err(CommandError::Invalid(ConfigError::invalid(
                        &roots.config.path,
                        "payload",
                        format!(
                            "the thaw of zone {zone} commits a transaction of its journal, so it \
                             is a command on its own rather than a member of a batch"
                        ),
                    )));
                }
                apply_payload(member, files, roots)?;
            }
        }
        // The files of the zone alone, each a whole file, as a hand edit makes them.
        Payload::Thaw {
            zone,
            files: members,
            ..
        } => {
            let directory = Path::new(crate::zones::DIR).join(zone.as_str());
            for member in members {
                let path = match member {
                    Payload::ReplaceFile { path, .. }
                    | Payload::CreateFile { path, .. }
                    | Payload::DeleteFile { path } => path,
                    _ => {
                        return Err(CommandError::Invalid(ConfigError::invalid(
                            &roots.config.path,
                            "payload",
                            format!(
                                "the thaw of zone {zone} changes whole files of the zone, and \
                                 nothing else"
                            ),
                        )));
                    }
                };
                if !path.starts_with(&directory) {
                    return Err(CommandError::Invalid(ConfigError::invalid(
                        &roots.config.path.join(path),
                        "payload",
                        format!("is no file of zone {zone}, so its thaw changes it not"),
                    )));
                }
                apply_payload(member, files, roots)?;
            }
        }
        // Not `unreachable!`. `next_files` checks the payload it was given,
        // and a rollback nested in a batch reached here and panicked on input
        // that arrives from an API. Found by review.
        Payload::Rollback { to } => {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &roots.config.path,
                "payload",
                format!(
                    "a rollback to revision {to} replaces the whole file set, so \
                     it is a command on its own rather than a member of a batch"
                ),
            )));
        }
    }
    Ok(())
}

/// The most parts of the dotted name of a setting of any file: `update.aging.refresh_interval` of
/// `zone.toml`. `edit_text` refuses a deeper name before any edit, because a `Set` makes one table
/// per part, and `toml_edit` writes and drops a document by recursion per level. Its parser stops
/// a key at 81 parts today, and a name of 100 000 parts fits in a body of 8 MiB, so the bound is
/// ours rather than a limit of a dependency. A test holds it to the raw types.
const MOST_SETTING_PARTS: usize = 3;

/// The number of parts of the dotted name `setting`: one more than its dots outside quotes. It
/// counts before `toml_edit::Key::parse`, which refuses 81 parts or more with words that echo the
/// whole name. A name that does not read as a key is refused later, by the edit.
fn parts_of(setting: &str) -> usize {
    let mut parts = 1;
    let mut quote = None;
    let mut escaped = false;
    for c in setting.chars() {
        match quote {
            Some('"') if escaped => escaped = false,
            Some('"') if c == '\\' => escaped = true,
            Some(open) if c == open => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '.' => parts += 1,
            None => {}
        }
    }
    parts
}

/// The refusal of a setting of `parts` parts, which names its start alone, so a long name is not
/// sent back whole.
fn too_deep(file: &Path, setting: &str, parts: usize) -> CommandError {
    let mut end = setting.len().min(64);
    while !setting.is_char_boundary(end) {
        end -= 1;
    }
    let shown = if end < setting.len() {
        format!("{}...", &setting[..end])
    } else {
        setting.to_string()
    };
    CommandError::Invalid(ConfigError::invalid(
        file,
        &shown,
        format!(
            "has {parts} parts, and no setting of a file has more than {MOST_SETTING_PARTS}, so it \
             is not a setting this file can hold"
        ),
    ))
}

/// The text of a file after a change of one setting, a [`Payload::Set`] or a [`Payload::Unset`],
/// with the rest of the text left alone. `apply_payload` writes each of the two with it, and the
/// fuzz target `setting_write` runs it. The path of the payload, inside the config root, chooses
/// the rules of the file, and `file` names the file in a refusal. Any other payload is refused,
/// because it is not a change of one setting.
pub fn edit_text(file: &Path, text: &str, payload: &Payload) -> Result<String, CommandError> {
    if let Payload::Set { setting, .. } | Payload::Unset { setting, .. } = payload {
        let parts = parts_of(setting);
        if parts > MOST_SETTING_PARTS {
            return Err(too_deep(file, setting, parts));
        }
    }
    match payload {
        Payload::Set {
            path,
            setting,
            value,
        } => match blocks::array_of(path, setting) {
            // A list of tables replaces every block of an array of tables.
            Some(array) => blocks::replace_blocks(file, text, array, Some(value)),
            // A notify list that checks to the one of the file keeps the text.
            None => set_in_text(file, text, setting, value)
                .map(|changed| crate::notify::kept(file, path, setting, text, changed)),
        },
        Payload::Unset { path, setting } => {
            // An array of tables goes whole: every block of it leaves the file.
            if let Some(array) = blocks::array_of(path, setting) {
                return blocks::replace_blocks(file, text, array, None);
            }
            if names_a_table(path, setting) {
                return Err(CommandError::Invalid(ConfigError::invalid(
                    file,
                    setting,
                    "is a table of this file, and a table is not put back to its default whole. \
                     Send each key of it by its dotted name, or the whole file",
                )));
            }
            // The default text of a file that a first boot writes, where its settings are named.
            let documented = crate::defaults::ConfigFile::ALL
                .iter()
                .find(|known| known.names_its_settings() && Path::new(known.name()) == path)
                .map(|known| known.default_text());
            let changed = unset_in_text(file, text, setting, documented)?;
            if changed == text {
                check_known(file, path, setting)?;
            }
            Ok(changed)
        }
        Payload::ReplaceFile { .. }
        | Payload::CreateFile { .. }
        | Payload::ReplaceBytes { .. }
        | Payload::CreateBytes { .. }
        | Payload::DeleteFile { .. }
        | Payload::Batch(_)
        | Payload::Rollback { .. }
        | Payload::Checkpoint { .. }
        | Payload::Thaw { .. }
        | Payload::Adopt
        | Payload::ZoneUpdate { .. }
        | Payload::AcmeRecord(_)
        | Payload::RecordChange(_)
        | Payload::SerialMove { .. }
        | Payload::RecordExpiry { .. } => Err(CommandError::Invalid(ConfigError::invalid(
            file,
            "payload",
            "is not a change of one setting, so it does not edit the text of a file",
        ))),
    }
}

/// One setting changed in a file's text, with everything else left alone.
///
/// `toml_edit` keeps a document tree with the comments and the whitespace in it,
/// so what comes back is the operator's file with one value different. A setting
/// that is not there yet is added at the end of the table, uncommented, which is
/// what "set it" means for a file whose defaults are all commented out.
fn set_in_text(
    file: &std::path::Path,
    text: &str,
    setting: &str,
    value: &str,
) -> Result<String, CommandError> {
    // Each read goes through `toml_text`, whose strict read keeps a text that `toml_edit` cannot
    // recover from away from it.
    let mut document = crate::toml_text::editable(text)
        .map_err(|error| ConfigError::invalid(file, "content", error.to_string()))?;

    // The value is parsed as TOML rather than taken as a string, so `3` is a
    // number and `"3"` is text, exactly as the file spells them. A caller that
    // sends nonsense finds out here rather than at the next start.
    let parsed = crate::toml_text::editable(&format!("value = {value}")).map_err(|error| {
        ConfigError::invalid(
            file,
            setting,
            format!("{value} is not a value this file can hold: {error}"),
        )
    })?;
    // One value, and nothing after it. `4\nmax_udp_payload = 512` parses as two settings
    // here, and reading the first quietly accepted a payload that asked for two changes
    // while the audit row named one. It also let the write below build a line with a second
    // setting after it. A caller that sends that finds out here. Found by review.
    if parsed.as_table().len() != 1 {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!("{value:?} is more than one value, and a change carries one"),
        )
        .into());
    }
    let item = parsed
        .get("value")
        .ok_or_else(|| ConfigError::invalid(file, setting, "has no value"))?
        .clone();

    // The setting is a TOML key path, parsed the way TOML parses one rather than
    // split on every dot. A name can hold a dot, and `user."first.last".role` is
    // three keys and not four. Splitting on the character wrote a table whose name
    // was the quotation marks. Found by a test that added a user.
    let path = toml_edit::Key::parse(setting).map_err(|error| {
        ConfigError::invalid(
            file,
            setting,
            format!("is not a setting this file can hold: {error}"),
        )
    })?;
    let path: Vec<String> = path.into_iter().map(|key| key.get().to_string()).collect();

    // A default file is prose and commented-out settings, so the first change to
    // one has nowhere to go: the document has no keys at all, and a new key lands
    // above the file's own banner while the commented default stays below saying
    // something else. Uncommenting the line the setting is documented at puts the
    // value where a person would have put it. Found by reading the file the API
    // had just edited.
    if path.len() == 1
        && document.get(setting).is_none()
        && let Some(uncommented) = uncomment_default(text, setting, value)
        && let Ok(parsed) = crate::toml_text::editable(&uncommented)
        && parsed.get(setting).is_some()
        && only_this_setting_arrived(&document, &parsed, setting)
    {
        return Ok(uncommented);
    }

    // A setting with no default of its own, such as `forwarder_timeout_ms`, has no commented line,
    // and only prose documents it. Its line goes under the one paragraph that names it, as the line
    // of such a key of a table does. The document edit below wrote it above the banner of a file of
    // comments, and it stays the way where no one paragraph names the setting.
    if path.len() == 1
        && document.get(setting).is_none()
        && let Some(placed) = under_prose(text, setting, value)
        && let Ok(parsed) = crate::toml_text::editable(&placed)
        && parsed.get(setting).is_some()
        && only_this_setting_arrived(&document, &parsed, setting)
    {
        return Ok(placed);
    }

    // A key of a table the file does not hold yet, such as `zones.default_ttl` in the file as it
    // ships: the commented `# [zones]` header and the one commented line of the key are brought to
    // life in place. A table added by the document edit below lands above the banner of a file of
    // comments, and every setting written after it then falls under the table. Review found it.
    // Where the file has no such header to bring to life, or the result holds more than the file
    // and this one key, the change is refused rather than written somewhere else.
    if let [parent, key] = path.as_slice()
        && document.get(parent).is_none()
    {
        if let Some(uncommented) = uncomment_table_default(text, parent, key, value, false)
            && let Ok(parsed) = crate::toml_text::editable(&uncommented)
            && only_this_table_key_arrived(&document, &parsed, parent, key)
        {
            return Ok(uncommented);
        }
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "names a key of [{parent}], and this file has no table {parent} and no commented \
                 `# [{parent}]` that {key} can be written under. Write the table in the file and \
                 send the whole file"
            ),
        )
        .into());
    }

    // A table with no header of its own, which holds only tables: the header of a list of tables
    // under it made it, as `[[zones.transfer.allow]]` makes `zones` in the file as it ships. Where
    // the file documents the table with a commented header and the commented line of the key,
    // both come to life in place, as for a table that the file does not hold. Where it does not,
    // the header and the key go right above the first block of the table. The edit of the
    // document below wrote the header of the table above the banner. Review found it (A-ZRP-001,
    // R-ZRP2-001).
    if let [parent, key] = path.as_slice()
        && document.get(parent).is_some_and(holds_only_tables)
    {
        let in_place = uncomment_table_default(text, parent, key, value, false);
        let beside = || header_above_blocks(text, parent, key, value);
        for written in [in_place, beside()].into_iter().flatten() {
            if let Ok(parsed) = crate::toml_text::editable(&written)
                && only_this_table_key_arrived(&document, &parsed, parent, key)
            {
                return Ok(written);
            }
        }
    }

    // A key that the live table does not hold yet, where the file documents it in a commented
    // line under the table: that line comes to life in place too. The edit of the document below
    // left the commented default standing, and wrote a bare line end into a file of CRLF. Review
    // found it.
    if let [parent, key] = path.as_slice()
        && let Some(live) = document.get(parent).and_then(toml_edit::Item::as_table)
        && live.get(key).is_none()
        && let Some(uncommented) = uncomment_table_default(text, parent, key, value, true)
        && let Ok(parsed) = crate::toml_text::editable(&uncommented)
        && one_key_joined(live, &document, &parsed, parent, key)
    {
        return Ok(uncommented);
    }

    // A dotted setting reaches into a table, which the files of this phase do not
    // have and later ones do. One level at a time, and a name that is not a table
    // is refused rather than replaced.
    let mut table = document.as_table_mut();
    let (last, parents) = path
        .split_last()
        .ok_or_else(|| ConfigError::invalid(file, setting, "is not a setting"))?;
    for parent in parents {
        table = table
            .entry(parent.as_str())
            .or_insert(toml_edit::Item::Table(toml_edit::Table::new()))
            .as_table_mut()
            .ok_or_else(|| {
                ConfigError::invalid(
                    file,
                    setting,
                    format!("{parent} is a value in this file, not a group of settings"),
                )
            })?;
        // An intermediate table with nothing of its own in it is not written out.
        // Setting `user."alice".role` otherwise produced an empty `[user]` header
        // above the entry, which is noise in a file people read. A table that does
        // hold values of its own still prints its header.
        table.set_implicit(true);
    }
    // The comment above a setting is the **key's** decoration, so replacing the
    // pair takes the comment with it. Kept and put back, which is the whole point
    // of editing the document rather than writing the file out again. Found by a
    // test that asserted the comments survived and watched them go.
    let last = last.as_str();
    let decor = table.key(last).map(|key| key.leaf_decor().clone());
    // And the comment **after** a value is the value's own decoration, so a
    // setting written `max_retries = 3 # why` loses the why unless this carries
    // it across too. Found by review.
    let after = table
        .get(last)
        .and_then(toml_edit::Item::as_value)
        .map(|value| value.decor().clone());
    table.insert(last, item);
    if let Some(decor) = decor
        && let Some(mut key) = table.key_mut(last)
    {
        *key.leaf_decor_mut() = decor;
    }
    if let Some(after) = after
        && let Some(value) = table.get_mut(last).and_then(toml_edit::Item::as_value_mut)
    {
        *value.decor_mut() = after;
    }

    Ok(document.to_string())
}

/// One setting taken out of a file's text, with everything else left alone, so its default
/// applies.
///
/// The lines of the setting go, from the start of its key to the end of the line where its value
/// ends, with the comment after the value. The comment lines above it stay, because they are lines
/// of their own: the text is cut by the place that the parser gives the key and the value, rather
/// than written out again from a document, whose comment above a key goes with the key. Where
/// `documented`, the default text of the file, comments out the setting in one line, that line
/// comes back in the place of the setting, unless the file still holds such a line of its own.
///
/// A setting at the top of the file, or a key of one `[table]` by its dotted name. The header of
/// the table stays, also where the table is then empty. A file that does not hold the setting
/// comes back as it is. A setting that is a table itself, a key of a table that the file writes
/// as dotted keys, as an inline table or as an array of tables, and a key deeper than one table
/// are refused.
fn unset_in_text(
    file: &Path,
    text: &str,
    setting: &str,
    documented: Option<&str>,
) -> Result<String, CommandError> {
    let document = crate::toml_text::spanned(text)
        .map_err(|error| ConfigError::invalid(file, "content", error.to_string()))?;
    let path = toml_edit::Key::parse(setting).map_err(|error| {
        ConfigError::invalid(
            file,
            setting,
            format!("is not a setting this file can hold: {error}"),
        )
    })?;
    let names: Vec<&str> = path.iter().map(toml_edit::Key::get).collect();
    let refused = |why: &str| -> CommandError { ConfigError::invalid(file, setting, why).into() };
    let (table, key) = match names.as_slice() {
        [key] => (document.as_table(), *key),
        [parent, key] => match document.as_table().get(parent) {
            None => return Ok(text.to_string()),
            Some(toml_edit::Item::Table(table)) if !table.is_dotted() => (table, *key),
            Some(_) => {
                return Err(refused(&format!(
                    "names a key of {parent}, which this file does not write as one [{parent}] \
                     table, so the key cannot be taken out alone"
                )));
            }
        },
        _ => {
            return Err(refused(
                "names a key deeper than one table, and only a setting at the top of a file or of \
                 one table can be put back to its default",
            ));
        }
    };
    let Some((found, item)) = table.get_key_value(key) else {
        return Ok(text.to_string());
    };
    if !item.is_value() {
        return Err(refused(
            "is a table, and only a value can be put back to its default",
        ));
    }
    let (Some(key_span), Some(value_span)) = (found.span(), item.span()) else {
        return Err(refused("has no place in the file that the parser gave"));
    };
    // From the start of the line of the key. Nothing but blanks stands before a key of a table,
    // which the check says rather than trusts.
    let mut start = text[..key_span.start].rfind('\n').map_or(0, |at| at + 1);
    // To the end of the line where the value ends. Nothing but blanks and a comment stands after a
    // value.
    let end = text[value_span.end..]
        .find('\n')
        .map_or(text.len(), |at| value_span.end + at + 1);
    // A byte order mark in front of the first line belongs to the file, not to the line, so it
    // stays.
    if start == 0 && text.starts_with('\u{feff}') {
        start = '\u{feff}'.len_utf8();
    }
    let before = &text[start..key_span.start];
    let after = text[value_span.end..end].trim();
    if !before.chars().all(|c| c == ' ' || c == '\t')
        || !(after.is_empty() || after.starts_with('#'))
    {
        return Err(refused(
            "shares its line with something else, so it cannot be taken out alone",
        ));
    }
    let line_end = if text[..end].ends_with("\r\n") {
        "\r\n"
    } else if text[..end].ends_with('\n') {
        "\n"
    } else {
        ""
    };
    let mut changed = format!("{}{}", &text[..start], &text[end..]);
    // The commented lines of the default file, a value over several lines whole, where the file
    // does not hold such a line of its own: two would leave the next `Set` no one line to bring to
    // life. A file with no line end after the setting takes the one it has elsewhere.
    if let Some(documented) = documented
        && let [Some(block)] = commented_blocks(documented, &names).as_slice()
        && commented_blocks(&changed, &names).is_empty()
    {
        let between = match (line_end, text.contains("\r\n")) {
            ("", true) => "\r\n",
            ("", false) => "\n",
            (end, _) => end,
        };
        changed.insert_str(start, &format!("{}{line_end}", block.join(between)));
    }
    // What is left reads, and its table holds every other setting and none of this one.
    let left = crate::toml_text::spanned(changed.as_str())
        .map_err(|error| ConfigError::invalid(file, "content", error.to_string()))?;
    let left_table = match names.as_slice() {
        [_] => Some(left.as_table()),
        [parent, _] => left.get(parent).and_then(toml_edit::Item::as_table),
        _ => None,
    };
    if !left_table.is_some_and(|left| !left.contains_key(key) && left.len() + 1 == table.len())
        || left.as_table().len() + usize::from(names.len() == 1) != document.as_table().len()
    {
        return Err(refused(
            "could not be taken out alone, and the file is left as it is",
        ));
    }
    Ok(changed)
}

/// Each place in `text` that comments out the setting at `path` as a default file writes it,
/// `# key = value`: at the top of the file, before the first header, for one key, and under the
/// header of the table, live or commented, for a key of a table. A key under `[[name]]` belongs to
/// no table. Each place is the block of its lines, a value over several lines whole, or `None`
/// where the commented value does not end in a value that reads.
fn commented_blocks<'t>(text: &'t str, path: &[&str]) -> Vec<Option<Vec<&'t str>>> {
    let (table, key) = match path {
        [key] => (None, *key),
        [table, key] => (Some(*table), *key),
        _ => return Vec::new(),
    };
    let lines: Vec<&str> = text.lines().collect();
    let mut under: Option<&str> = None;
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        if let Some(name) = header_of(line) {
            under = Some(name);
            continue;
        }
        if under == table && comments_out(line, key) {
            found.push(commented_block(&lines[at..], key));
        }
    }
    found
}

/// The lines from the first of `lines` that hold the commented value of `key`, up to the line
/// where the value, with the `#` of each line taken off, reads as TOML. `None` where a line on the
/// way is not a comment, or where 64 lines do not end it.
fn commented_block<'t>(lines: &[&'t str], key: &str) -> Option<Vec<&'t str>> {
    let mut value = String::new();
    for (count, line) in lines.iter().take(64).enumerate() {
        let bare = line.trim_start_matches('\u{feff}').trim_start();
        value.push_str(bare.strip_prefix('#')?);
        value.push('\n');
        // Through the strict read too: the text of comments is any text at all, and two lines such
        // as `# a = =` and `# a.b = 1` panicked `toml_edit` 0.23.10 (`toml_text`).
        if crate::toml_text::spanned(value.as_str()).is_ok_and(|read| read.contains_key(key)) {
            return Some(lines[..=count].to_vec());
        }
    }
    None
}

/// Whether `line` comments out `key` as a default file writes it: `#`, blanks, the key, blanks
/// and `=`. The prose of a default file starts with `#:`, so it never does.
fn comments_out(line: &str, key: &str) -> bool {
    line.trim_start_matches('\u{feff}')
        .trim_start()
        .strip_prefix('#')
        .and_then(|rest| rest.trim_start().strip_prefix(key))
        .is_some_and(|after| after.trim_start().starts_with('='))
}

/// The table that `line` heads, live or commented: `zones` for `[zones]` and for `# [zones]`, and
/// `[forward]` for `[[forward]]`. A line of a list, such as `[1, 2]`, heads none.
fn header_of(line: &str) -> Option<&str> {
    let bare = line.trim_start_matches('\u{feff}').trim();
    let bare = bare.strip_prefix('#').map_or(bare, str::trim_start);
    let name = bare.strip_prefix('[')?.strip_suffix(']')?;
    let inner = name.trim_matches(['[', ']']);
    (!inner.is_empty()
        && inner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ' ' | '"' | '\'')))
    .then_some(name)
}

/// Whether `setting` is a table or an array of tables of the file at `path`, whatever the file
/// holds: a setting whose rule is `Limit::Tables`, such as `forward`, or one whose rules name keys
/// under it, such as `zones` of `server.toml`, and `update` of `zone.toml`, which has no rules.
/// `apply_payload` sends an `Unset` of an array of tables to `blocks` before it asks this.
fn names_a_table(path: &Path, setting: &str) -> bool {
    let Ok(keys) = toml_edit::Key::parse(setting) else {
        return false;
    };
    let name = keys
        .iter()
        .map(toml_edit::Key::get)
        .collect::<Vec<_>>()
        .join(".");
    let rules: &[&[crate::rules::Rule]] = match path.file_name().and_then(std::ffi::OsStr::to_str) {
        Some(crate::server::FILE) => &[crate::server::Server::RULES, crate::zone_defaults::RULES],
        Some(crate::node::FILE) => &[crate::node::Node::RULES],
        Some(crate::blocking::FILE) => &[crate::blocking::Blocking::RULES],
        Some(crate::clients::FILE) => &[crate::clients::RULES],
        // The `[update]` table of `raw::Zone`, with its `[[update.allow]]`.
        Some(crate::zones::META) => return name == "update" || name.starts_with("update."),
        _ => return false,
    };
    let under = format!("{name}.");
    rules.iter().flat_map(|rules| rules.iter()).any(|rule| {
        rule.setting.starts_with(&under)
            || (rule.setting == name
                && rule
                    .limits
                    .iter()
                    .any(|limit| matches!(limit, crate::rules::Limit::Tables(_))))
    })
}

/// Refuse an `Unset` of `setting` that the file at `path` does not hold, where the file is one
/// whose settings this build reads and `setting` is none of them: the refusal that a `Set` of it
/// meets when the file is checked. The file is read with the setting alone in it, through the
/// same `deny_unknown_fields`, and only that refusal counts. A value of another type says the
/// setting is known.
fn check_known(file: &Path, path: &Path, setting: &str) -> Result<(), CommandError> {
    let Ok(keys) = toml_edit::Key::parse(setting) else {
        return Ok(());
    };
    let mut probe = toml_edit::Table::new();
    probe.set_implicit(true);
    let mut item = toml_edit::value(0);
    for key in keys.iter().skip(1).rev() {
        let mut table = toml_edit::Table::new();
        table.insert(key.get(), item);
        item = toml_edit::Item::Table(table);
    }
    if let Some(first) = keys.first() {
        probe.insert(first.get(), item);
    }
    let text = toml_edit::DocumentMut::from(probe).to_string();
    let name = path.file_name().and_then(std::ffi::OsStr::to_str);
    let refused = match name {
        Some(crate::node::FILE) => toml::from_str::<crate::raw::Node>(&text).err(),
        Some(crate::server::FILE) => toml::from_str::<crate::raw::Server>(&text).err(),
        Some(crate::blocking::FILE) => toml::from_str::<crate::raw::Blocking>(&text).err(),
        Some(crate::clients::FILE) => toml::from_str::<crate::raw::Clients>(&text).err(),
        Some(crate::zones::META) => toml::from_str::<crate::raw::Zone>(&text).err(),
        _ => None,
    };
    match refused {
        // The words of serde's refusal of a key that `deny_unknown_fields` does not know.
        Some(error) if error.message().starts_with("unknown field") => {
            Err(ConfigError::invalid(file, setting, error.message()).into())
        }
        _ => Ok(()),
    }
}

/// What a repeat of the command of `recorded` answers.
///
/// An identifier of a command that made no revision names another kind of command, whatever its
/// state. Review found a failed update answering a change of the configuration with the reason the
/// update failed.
fn repeat_answer(recorded: Recorded) -> CommandError {
    let Some(revision) = recorded.revision else {
        return CommandError::NotARevision { id: recorded.id };
    };
    match recorded.state {
        CommandState::Activated => CommandError::AlreadyApplied(Applied {
            id: recorded.id,
            revision,
        }),
        CommandState::Failed => CommandError::AlreadyFailed {
            id: recorded.id,
            problem: recorded
                .problem
                .unwrap_or_else(|| "no reason was recorded".to_string()),
        },
        state => CommandError::Unfinished {
            id: recorded.id,
            state,
        },
    }
}

fn missing(roots: &Roots, path: &std::path::Path, verb: &str) -> CommandError {
    CommandError::Invalid(ConfigError::invalid(
        &roots.config.path.join(path),
        "payload",
        format!("is not in the configuration, so it cannot be {verb}"),
    ))
}

/// The files a payload removes, which the generation records.
///
/// An absent file is otherwise indistinguishable from one that failed to copy.
fn deletions_in(payload: &Payload) -> Vec<PathBuf> {
    match payload {
        Payload::DeleteFile { path } => vec![path.clone()],
        Payload::Batch(members) | Payload::Thaw { files: members, .. } => {
            members.iter().flat_map(deletions_in).collect()
        }
        // A rollback's deletions are whatever the older revision does not have,
        // which the caller computes from the two file sets: this function sees the
        // payload alone.
        _ => Vec::new(),
    }
}

/// The commented default line for a setting, turned into the setting itself.
///
/// `None` unless exactly one line before the first table header comments out this
/// setting. One line, because two would make the choice a guess. Before the first
/// header, because a commented line under `[a_table]` documents a setting in that
/// table and not this one. The caller parses the result and edits the document
/// instead when it does not hold.
fn uncomment_default(text: &str, setting: &str, value: &str) -> Option<String> {
    let mut found = None;
    for (number, line) in text.split_inclusive('\n').enumerate() {
        // A header, live or commented, ends the top of the file.
        if header_of(line).is_some() {
            break;
        }
        // `#:` is a default file's prose, and `# key = ...` is a setting it wrote
        // out commented. Only the second is a line to bring to life.
        if !comments_out(line, setting) {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some(number);
    }

    let number = found?;
    let mut written = String::with_capacity(text.len() + value.len());
    // `split_inclusive` keeps each line's ending, so a file written with CRLF stays
    // that way and a file with no last newline does not grow one. Rebuilding from
    // `lines()` rewrote every ending in the file. Found by review.
    for (at, line) in text.split_inclusive('\n').enumerate() {
        if at == number {
            written.push_str(setting);
            written.push_str(" = ");
            written.push_str(value);
            written.push_str(ending(line));
        } else {
            written.push_str(line);
        }
    }
    Some(written)
}

/// The commented `# [table]` header and the commented `# key = ...` under it, turned into the table
/// and the key, in place.
///
/// `None` unless exactly one line holds the header, and at most one line between it and the next
/// header, live or commented, comments out the key. With `live`, the header is the live `[table]`
/// of a table the file holds already, and only the line of the key changes. A key with no default
/// of its own, such as `ns_ttl`, has no commented line, and only prose documents it: then the line
/// of the key goes where [`prose_place`] says, under the header that comes to life. Each line keeps the
/// ending it had, so a file written with CRLF stays that way. The caller parses the result and
/// refuses it where it holds more than the file and this one key.
fn uncomment_table_default(
    text: &str,
    table: &str,
    key: &str,
    value: &str,
    live: bool,
) -> Option<String> {
    let header = format!("[{table}]");
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    fn commented(line: &str) -> Option<&str> {
        line.trim_start().strip_prefix('#').map(str::trim)
    }
    // A comment after a commented header, as in `# [zones] # defaults`, is not part of it.
    fn without_comment(line: &str) -> &str {
        line.split_once('#')
            .map_or(line, |(before, _)| before)
            .trim()
    }
    // The header as it stands: commented where the table is not live yet, and live where it is.
    let mut headers = lines.iter().enumerate().filter(|(_, line)| match live {
        false => commented(line).map(without_comment) == Some(header.as_str()),
        true => line.trim() == header,
    });
    let (at, _) = headers.next()?;
    if headers.next().is_some() {
        return None;
    }
    let mut found = None;
    for (number, line) in lines.iter().enumerate().skip(at + 1) {
        if header_of(line).is_some() {
            break;
        }
        if !comments_out(line, key) {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some(number);
    }
    // In place of the line at `number`, or as a new line before the line at `number`.
    let (number, insert) = match found {
        Some(number) => (number, false),
        None if !live => (prose_place(&lines, at, key), true),
        None => return None,
    };
    let end = match ending(lines[at]) {
        "" => "\n",
        end => end,
    };
    let mut written = String::with_capacity(text.len() + key.len() + value.len() + 4);
    let new_line = |written: &mut String, next: Option<&&str>| {
        if !written.is_empty() && !written.ends_with('\n') {
            written.push_str(end);
        }
        written.push_str(&format!("{key} = {value}{end}"));
        // A blank line keeps the key apart from the prose below it, as the file sets each
        // setting apart.
        if next.is_some_and(|next| !next.trim().is_empty()) {
            written.push_str(end);
        }
    };
    for (line_at, line) in lines.iter().enumerate() {
        if insert && line_at == number {
            new_line(&mut written, Some(line));
        }
        if line_at == at && !live {
            // The header comes to life with the comment after it, if it has one.
            let bare = line.trim_start().strip_prefix('#').unwrap_or(line);
            written.push_str(bare.trim_start());
        } else if line_at == number && !insert {
            written.push_str(key);
            written.push_str(" = ");
            written.push_str(value);
            written.push_str(ending(line));
        } else {
            written.push_str(line);
        }
    }
    if insert && number == lines.len() {
        new_line(&mut written, None);
    }
    Some(written)
}

/// Where the new line of `key` goes in the table whose commented header is line `at` of `lines`,
/// where no commented line documents the key: after the one `#:` paragraph of the table that names
/// `key = ` and the blank line under it, as the file sets out every setting, and else right under
/// the header. A paragraph is a run of `#:` lines, so one that names the key on two of its lines
/// is one paragraph. A key named by two paragraphs, or by none, goes under the header.
fn prose_place(lines: &[&str], at: usize, key: &str) -> usize {
    let Some((after, end)) = paragraph_end(lines, at + 1, key) else {
        return at + 1;
    };
    match lines.get(after) {
        Some(blank) if after < end && blank.trim().is_empty() => after + 1,
        _ => after,
    }
}

/// The line right after the one `#:` paragraph that names `key = ` among the lines from `from` to
/// the next header, live or commented, and the line of that header, or the end. `None` where two
/// paragraphs name the key, or none. [`prose_place`] reads it for a table, from the line under its
/// header, and [`under_prose`] for the top of a file, from its first line.
fn paragraph_end(lines: &[&str], from: usize, key: &str) -> Option<(usize, usize)> {
    let end = lines
        .iter()
        .enumerate()
        .skip(from)
        .find(|(_, line)| header_of(line).is_some())
        .map_or(lines.len(), |(number, _)| number);
    let prose = |number: &usize| lines[*number].starts_with("#:");
    // The first line of the paragraph of each line that names the key.
    let mut starts: Vec<usize> = (from..end)
        .filter(|number| names_in_prose(lines[*number], key))
        .map(|number| {
            (from..=number)
                .rev()
                .take_while(prose)
                .last()
                .unwrap_or(number)
        })
        .collect();
    starts.dedup();
    let [start] = starts[..] else {
        return None;
    };
    Some((
        (start..end).find(|number| !prose(number)).unwrap_or(end),
        end,
    ))
}

/// The text with the line `setting = value` right under the one `#:` paragraph before the first
/// header that names `setting = `, for a setting at the top of the file that only prose documents,
/// such as `forwarder_timeout_ms` of the file as it ships. No blank line is added, so a `null` of
/// the setting, which cuts its line and nothing else, gives back the file as it was. The line takes
/// the ending of the paragraph, so a file written with CRLF stays that way. `None` where no one
/// paragraph names the setting, or where the paragraph ends the file with no line end: the caller
/// then edits the document. The caller parses the result
/// and refuses it where it holds more than the file and this one setting.
fn under_prose(text: &str, setting: &str, value: &str) -> Option<String> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let (number, _) = paragraph_end(&lines, 0, setting)?;
    let end = match number.checked_sub(1).map(|above| ending(lines[above])) {
        Some(end) if !end.is_empty() => end,
        _ => "\n",
    };
    // A paragraph that ends the file with no line end would need one added, and a `null` would
    // leave it there. The document edit takes that case, as it did before (FT-C2-001).
    if number
        .checked_sub(1)
        .is_some_and(|above| ending(lines[above]).is_empty())
    {
        return None;
    }
    let mut written = String::with_capacity(text.len() + setting.len() + value.len() + 4);
    for line in &lines[..number] {
        written.push_str(line);
    }
    written.push_str(&format!("{setting} = {value}{end}"));
    for line in &lines[number..] {
        written.push_str(line);
    }
    Some(written)
}

/// Whether `line` is prose of a default file, `#:`, that names `key = ` as a whole key: the sign
/// before it is none of those a key holds, so `old-ns_ttl = 60` does not name `ns_ttl`.
fn names_in_prose(line: &str, key: &str) -> bool {
    let Some(prose) = line.strip_prefix("#:") else {
        return false;
    };
    let pattern = format!("{key} = ");
    prose.match_indices(&pattern).any(|(found, _)| {
        prose[..found].chars().next_back().is_none_or(|before| {
            !(before.is_ascii_alphanumeric() || matches!(before, '_' | '-' | '.'))
        })
    })
}

/// Whether the rewritten file holds what it held, plus the table `table` with the one key `key`.
/// The check of [`uncomment_table_default`], for the reason [`only_this_setting_arrived`] gives:
/// a setting that the uncommented header takes from the top level shows here as a missing key.
/// Where the file held `table` with no header, for the tables under it (see [`holds_only_tables`]),
/// the table now holds those tables and the key.
fn only_this_table_key_arrived(
    before: &toml_edit::DocumentMut,
    after: &toml_edit::DocumentMut,
    table: &str,
    key: &str,
) -> bool {
    if let Some(held) = before.get(table).and_then(toml_edit::Item::as_table) {
        return one_key_joined(held, before, after, table, key);
    }
    only_this_setting_arrived(before, after, table)
        && after
            .get(table)
            .and_then(toml_edit::Item::as_table)
            .is_some_and(|inner| inner.len() == 1 && inner.get(key).is_some())
}

/// The text with a header of `table` and the line `key = value` right above the first live block
/// of a table or a list of tables under `table`, such as `[[zones.transfer.allow]]`, and a blank
/// line between. The text above the block stays as it is, a banner included. `None` where no live
/// header of the file names a table under `table`. The caller parses the result and refuses it
/// where it holds more than the file and this one key.
fn header_above_blocks(text: &str, table: &str, key: &str, value: &str) -> Option<String> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let at = lines.iter().position(|line| {
        !line.trim_start().starts_with('#')
            && header_of(line)
                .map(|name| name.trim_matches(['[', ']']))
                .and_then(|name| toml_edit::Key::parse(name).ok())
                .is_some_and(|keys| keys.len() > 1 && keys[0].get() == table)
    })?;
    let end = match ending(lines[at]) {
        "" => "\n",
        end => end,
    };
    let mut written = String::with_capacity(text.len() + table.len() + key.len() + value.len() + 8);
    for line in &lines[..at] {
        written.push_str(line);
    }
    written.push_str(&format!("[{table}]{end}{key} = {value}{end}{end}"));
    for line in &lines[at..] {
        written.push_str(line);
    }
    Some(written)
}

/// Whether `item` is a table with no header of its own that holds only tables and lists of
/// tables, such as `zones` in a file whose only line of it is `[[zones.transfer.allow]]`.
fn holds_only_tables(item: &toml_edit::Item) -> bool {
    item.as_table().is_some_and(|table| {
        table.is_implicit()
            && table
                .iter()
                .all(|(_, inner)| inner.is_table() || inner.is_array_of_tables())
    })
}

/// Whether the rewritten file holds what it held, with the one key `key` added to the live table
/// `table`, which held `live` before.
fn one_key_joined(
    live: &toml_edit::Table,
    before: &toml_edit::DocumentMut,
    after: &toml_edit::DocumentMut,
    table: &str,
    key: &str,
) -> bool {
    let same_top = after.as_table().len() == before.as_table().len()
        && after
            .as_table()
            .iter()
            .all(|(name, _)| before.get(name).is_some());
    same_top
        && after
            .get(table)
            .and_then(toml_edit::Item::as_table)
            .is_some_and(|inner| {
                inner.len() == live.len() + 1
                    && inner.get(key).is_some()
                    && live.iter().all(|(name, _)| inner.get(name).is_some())
            })
}

/// Whether the rewritten file holds what it held, plus this one setting.
///
/// The check on the one write that builds text rather than editing a document. Text can
/// hold anything, and a document edit cannot: a line break in the middle of what is written
/// puts a second setting, or a table header, on the next line.
///
/// The value check in [`set_in_text`] refuses every payload that reaches this today, which
/// review pointed out. This is here for the writing rather than for the payload, so a later
/// change to what gets written cannot quietly add a key. Its own test calls it directly, so
/// it is not an arm nobody exercises.
///
/// The keys and not the values, because a value is what the change is there to alter. The
/// top level alone, because [`uncomment_default`] writes above the first table header, so
/// anything it splices arrives there.
fn only_this_setting_arrived(
    before: &toml_edit::DocumentMut,
    after: &toml_edit::DocumentMut,
    setting: &str,
) -> bool {
    after.as_table().len() == before.as_table().len() + 1
        && after
            .as_table()
            .iter()
            .all(|(key, _)| key == setting || before.get(key).is_some())
}

/// What a line ends with, which is nothing at the end of a file.
fn ending(line: &str) -> &'static str {
    if line.ends_with("\r\n") {
        "\r\n"
    } else if line.ends_with('\n') {
        "\n"
    } else {
        ""
    }
}

/// Check a file set against what a generation was recorded as holding.
///
/// A rollback reads a directory, and a directory can be edited. The manifest in
/// the command log is what says which bytes that revision had, so a rollback
/// carries the recorded hashes rather than trusting the files it found.
fn verify_against(
    generation: &ConfigGeneration,
    files: &FileSet,
    directory: &std::path::Path,
) -> Result<(), CommandError> {
    use sha2::Digest as _;

    // A file the manifest does not name. Every manifest entry being present does
    // not say the set holds nothing else, and a generation restored with an extra
    // file is a generation that is not what was recorded. Found by review.
    //
    // A file that is **missing** is left to the loop below, which names it. The
    // first version of this compared counts and then guessed at "a file", which
    // told an operator the opposite of what was wrong. Found by review.
    let named: BTreeSet<_> = generation
        .manifest
        .iter()
        .map(|entry| &entry.path)
        .collect();
    if let Some(extra) = files.keys().find(|path| !named.contains(path)) {
        return Err(CommandError::Invalid(ConfigError::invalid(
            directory,
            "generation",
            format!(
                "holds {}, which this revision was not recorded as holding",
                extra.display()
            ),
        )));
    }

    for entry in &generation.manifest {
        let Some((contents, _)) = files.get(&entry.path) else {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &directory.join(&entry.path),
                "generation",
                "is in what this revision was recorded as holding and is not there",
            )));
        };
        if <[u8; 32]>::from(sha2::Sha256::digest(contents)) != entry.digest {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &directory.join(&entry.path),
                "generation",
                "is not what this revision was recorded as holding",
            )));
        }
    }
    Ok(())
}

/// An identifier for a command, from what it carries and what is running.
///
/// Derived rather than chosen, for the submitters that have nothing to choose
/// from: the file watcher, and an API request with no key. The command line with the server
/// stopped puts the moment of its run in place of the revision, so each run is its own command.
/// Two properties matter and both come from what goes into it. Submitting the same change twice at the same
/// revision is one command, so a retry after a timeout is answered rather than
/// applied again. And the same content at a **later** revision is a different
/// command, so saving A, then B, then A again applies all three.
///
/// `prefix` says which submitter it was, which is what keeps the two from
/// colliding on one identifier for one change.
///
/// A refusal of such a command can come from the machine rather than the change, so a submitter
/// can ask for it to be judged again as an attempt of the same identifier.
pub fn command_id(prefix: &str, payload: &Payload, revision: u64) -> CommandId {
    use sha2::Digest as _;

    let mut hasher = sha2::Sha256::new();
    hasher.update(revision.to_le_bytes());
    hash_payload(payload, &mut hasher);
    named(prefix, hasher)
}

/// The identifier of a change without a key, written against `against`: the change and every tag
/// it names, with the words of what was sent. A change against the tag of revision 12 with one
/// record is another command than the same change against revision 12 with another record, so a
/// refusal of a tag from before a restore does not answer the change against the tag of a new read.
/// A bare retry with the same tags is still one command.
pub fn command_id_against(prefix: &str, payload: &Payload, against: &Against) -> CommandId {
    use sha2::Digest as _;

    let mut hasher = sha2::Sha256::new();
    hasher.update(b"tadoru/command-against/1");
    hasher.update(
        u64::try_from(against.tags.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    for tag in &against.tags {
        hasher.update(tag.revision.to_le_bytes());
        hasher.update(tag.record);
    }
    hasher.update(
        u64::try_from(against.said.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(against.said.as_bytes());
    hash_payload(payload, &mut hasher);
    named(prefix, hasher)
}

/// A hash, as the identifier a submitter is known by.
fn named(prefix: &str, hasher: sha2::Sha256) -> CommandId {
    use sha2::Digest as _;

    let digest: [u8; 32] = hasher.finalize().into();
    let hex: String = digest[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    CommandId::new(format!("{prefix}:{hex}")).unwrap_or_else(|| {
        // The format above is never empty and never long, so this cannot run. It
        // is here because the alternative is `expect`, which the workspace lints
        // deny outside tests.
        CommandId::new("derived").unwrap_or_else(|| unreachable!("seven characters"))
    })
}

/// An identifier from a key the client chose and the change it asked for.
///
/// The key alone would let one key answer for two different changes: a client
/// that reuses a key by mistake would be told its second change was applied when
/// the first one was. The revision is deliberately **not** in here. A client
/// retrying after a timeout does not know whether its first attempt moved the
/// revision, and an identifier that changed with it would apply the change twice.
/// Found by review.
pub fn command_id_for_key(prefix: &str, key: &str, payload: &Payload) -> CommandId {
    use sha2::Digest as _;

    let mut hasher = sha2::Sha256::new();
    hasher.update(b"keyed");
    field(key.as_bytes(), &mut hasher);
    hash_payload(payload, &mut hasher);
    named(prefix, hasher)
}

/// Everything a payload carries, into a hash.
///
/// Paths go in as **bytes** rather than through `Display`, which is lossy: two
/// different paths can display the same, and two different changes would then
/// share an identifier and one of them would be answered as a repeat of the
/// other. Every member of a batch goes in with its content, for the same reason.
/// Found by review.
fn hash_payload(payload: &Payload, hasher: &mut sha2::Sha256) {
    use sha2::Digest as _;

    match payload {
        Payload::Set {
            path,
            setting,
            value,
        } => {
            hasher.update(b"set");
            field(path.as_os_str().as_encoded_bytes(), hasher);
            field(setting.as_bytes(), hasher);
            field(value.as_bytes(), hasher);
        }
        // Its own tag, which no other tag starts with or is the start of, so an `Unset` is never
        // the same command as a `Set` or any other change.
        Payload::Unset { path, setting } => {
            hasher.update(b"unset");
            field(path.as_os_str().as_encoded_bytes(), hasher);
            field(setting.as_bytes(), hasher);
        }
        Payload::ReplaceFile { path, content } => {
            hasher.update(b"replace");
            field(path.as_os_str().as_encoded_bytes(), hasher);
            field(content.as_bytes(), hasher);
        }
        Payload::CreateFile { path, content } => {
            hasher.update(b"create");
            field(path.as_os_str().as_encoded_bytes(), hasher);
            field(content.as_bytes(), hasher);
        }
        // Tags of their own, which no other tag starts with or is the start of: the bytes variants
        // refuse what their text twins take, so the same bytes are never the same command (review
        // LY-P-003).
        Payload::ReplaceBytes { path, content } => {
            hasher.update(b"bytes-replace");
            field(path.as_os_str().as_encoded_bytes(), hasher);
            field(content, hasher);
        }
        Payload::CreateBytes { path, content } => {
            hasher.update(b"bytes-create");
            field(path.as_os_str().as_encoded_bytes(), hasher);
            field(content, hasher);
        }
        Payload::DeleteFile { path } => {
            hasher.update(b"delete");
            field(path.as_os_str().as_encoded_bytes(), hasher);
        }
        Payload::Batch(members) => {
            hasher.update(b"batch");
            hasher.update((members.len() as u64).to_le_bytes());
            for member in members {
                hash_payload(member, hasher);
            }
        }
        Payload::Rollback { to } => {
            hasher.update(b"rollback");
            hasher.update(to.to_le_bytes());
        }
        Payload::Adopt => hasher.update(b"adopt"),
        Payload::Checkpoint { zone, head } => {
            hasher.update(b"checkpoint");
            field(zone.as_str().as_bytes(), hasher);
            hasher.update(head.journal);
            hasher.update(head.sequence.to_le_bytes());
            hasher.update(head.checksum);
        }
        // The files and every field of the thaw, so a thaw of other files or at another serial
        // is another command.
        Payload::Thaw { zone, files, thaw } => {
            hasher.update(b"thaw");
            field(zone.as_str().as_bytes(), hasher);
            hasher.update((files.len() as u64).to_le_bytes());
            for member in files {
                hash_payload(member, hasher);
            }
            hasher.update(thaw.sequence.to_le_bytes());
            hasher.update(thaw.serial_before.to_le_bytes());
            hasher.update(thaw.serial_after.to_le_bytes());
            hasher.update(thaw.time.to_le_bytes());
            hasher.update(thaw.command);
        }
        // Every part of the update, so two different updates of one zone never share an
        // identifier. Review found the zone alone hashed, and a second update answered as the
        // first. An update makes no revision, so the salt of a revision does not tell them apart.
        Payload::ZoneUpdate {
            zone,
            update,
            sender,
            transport,
        } => {
            hasher.update(b"zone-update");
            field(zone.as_str().as_bytes(), hasher);
            hash_update(update, hasher);
            field(sender.to_canonical().to_string().as_bytes(), hasher);
            field(transport.label().as_bytes(), hasher);
        }
        Payload::AcmeRecord(record) => record.hash(hasher),
        Payload::RecordChange(change) => change.hash(hasher),
        Payload::SerialMove { zone } => {
            hasher.update(b"serial-move");
            field(zone.as_str().as_bytes(), hasher);
        }
        Payload::RecordExpiry {
            zone,
            through,
            removed,
        } => {
            hasher.update(b"record-expiry");
            field(zone.as_str().as_bytes(), hasher);
            field(&through.get().to_be_bytes(), hasher);
            field(&removed.to_be_bytes(), hasher);
        }
    }
}

/// The zone section, the prerequisites and the update records of an update, into a hash. Each
/// part with a tag and its fields in a fixed order, and each name and record in its wire form.
fn hash_update(update: &dns_proto::Update<'_>, hasher: &mut sha2::Sha256) {
    use dns_proto::{Prerequisite, UpdateRecord};
    let name = |name: &dns_proto::Name<'_>, hasher: &mut sha2::Sha256| {
        let mut bytes = Vec::new();
        name.write(&mut bytes);
        field(&bytes, hasher);
    };
    let record = |record: &dns_proto::Record<'_>, hasher: &mut sha2::Sha256| {
        let mut bytes = Vec::new();
        // A record that does not write is hashed by its debug form, which still differs where
        // the records do. `Update::parse` read each one, so none fails today.
        match record.write(&mut bytes) {
            Ok(()) => field(&bytes, hasher),
            Err(_) => field(format!("{record:?}").as_bytes(), hasher),
        }
    };
    let zone = update.zone();
    name(&zone.name, hasher);
    hasher.update(zone.qtype.value().to_le_bytes());
    hasher.update(zone.qclass.value().to_le_bytes());
    hasher.update((update.prerequisites().len() as u64).to_le_bytes());
    for condition in update.prerequisites() {
        match condition {
            Prerequisite::InUse(owner) => {
                hasher.update(b"in-use");
                name(owner, hasher);
            }
            Prerequisite::Exists { name: owner, rtype } => {
                hasher.update(b"exists");
                name(owner, hasher);
                hasher.update(rtype.value().to_le_bytes());
            }
            Prerequisite::NotInUse(owner) => {
                hasher.update(b"not-in-use");
                name(owner, hasher);
            }
            Prerequisite::Absent { name: owner, rtype } => {
                hasher.update(b"absent");
                name(owner, hasher);
                hasher.update(rtype.value().to_le_bytes());
            }
            Prerequisite::Holds(held) => {
                hasher.update(b"holds");
                record(held, hasher);
            }
        }
    }
    hasher.update((update.updates().len() as u64).to_le_bytes());
    for change in update.updates() {
        match change {
            UpdateRecord::Add(added) => {
                hasher.update(b"add");
                record(added, hasher);
            }
            UpdateRecord::DeleteName(owner) => {
                hasher.update(b"delete-name");
                name(owner, hasher);
            }
            UpdateRecord::DeleteSet { name: owner, rtype } => {
                hasher.update(b"delete-set");
                name(owner, hasher);
                hasher.update(rtype.value().to_le_bytes());
            }
            UpdateRecord::DeleteRecord(deleted) => {
                hasher.update(b"delete-record");
                record(deleted, hasher);
            }
        }
    }
}

/// The name of the adoption of `files` as revision `next`.
///
/// Bytes and lengths, not `to_string_lossy` and a separator. Two config roots that differ only
/// outside UTF-8, or whose names and contents happen to line up across the separator, would
/// otherwise share a name. Found by review. The number is in it so that a refused attempt does not
/// name the next one.
fn adopt_id(files: &FileSet, next: u64) -> Option<CommandId> {
    use sha2::Digest as _;

    let mut hasher = sha2::Sha256::new();
    hasher.update(b"tadoru/adopt/2");
    hasher.update(next.to_le_bytes());
    for (path, (contents, _)) in files {
        field(path.as_os_str().as_encoded_bytes(), &mut hasher);
        field(contents, &mut hasher);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let hex: String = digest[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    CommandId::new(format!("adopt:{hex}"))
}

/// One field into a hash, with its length in front.
///
/// A separator byte is not enough, because a field can contain that byte: review
/// showed two different payload lists producing one byte stream that way. A
/// length cannot be forged by the content that follows it, and it is written as a
/// fixed eight bytes so a 32-bit build hashes the same as a 64-bit one.
fn field(bytes: &[u8], hasher: &mut sha2::Sha256) {
    use sha2::Digest as _;

    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// How many members of a batch the audit row names before the count takes over.
const SUMMARY_SHOWN: usize = 10;

/// How many bytes of member names the audit row holds before the count takes over.
///
/// A count of members is not a bound on length: a path holds 255 bytes per component, so ten of
/// them pass `state::control::MAX_TEXT` on their own and the row is cut mid-path again. Review
/// found the count alone. Well under that limit, because the row also carries the words around
/// the list.
const SUMMARY_BYTES: usize = 1024;

/// What the audit log shows for a payload.
fn summarize(payload: &Payload) -> String {
    match payload {
        Payload::Set {
            path,
            setting,
            value,
        } => format!("set {setting} to {value} in {}", path.display()),
        Payload::Unset { path, setting } => {
            format!("put {setting} back to its default in {}", path.display())
        }
        Payload::ReplaceFile { path, .. } => format!("replace {}", path.display()),
        Payload::CreateFile { path, .. } => format!("create {}", path.display()),
        Payload::ReplaceBytes { path, .. } => format!("replace {} with bytes", path.display()),
        Payload::CreateBytes { path, .. } => format!("create {} with bytes", path.display()),
        Payload::DeleteFile { path } => format!("delete {}", path.display()),
        Payload::Batch(members) => {
            // The first few, by count and by length, and then a count of the rest. The first
            // member is always named, because a row that names nothing says less than a row that
            // is long. A whole list is cut at `state::control::MAX_TEXT`
            // on the way into the audit row, and the cut lands wherever it lands: one save that
            // changes fifty zones left a row ending in half a path. Review found it. What the
            // revision changed is in the generation either way, so the row is a pointer rather
            // than the record.
            let mut inner: Vec<String> = Vec::new();
            let mut bytes = 0usize;
            for member in members.iter().take(SUMMARY_SHOWN) {
                let text = summarize(member);
                bytes += text.len();
                if bytes > SUMMARY_BYTES && !inner.is_empty() {
                    break;
                }
                inner.push(text);
            }
            let rest = members.len().saturating_sub(inner.len());
            let shown = inner.join(", ");
            if rest == 0 {
                format!("batch of {}: {shown}", members.len())
            } else {
                format!("batch of {}: {shown} and {rest} more", members.len())
            }
        }
        Payload::Rollback { to } => format!("roll back to revision {to}"),
        Payload::Adopt => "adopt the configuration files as they are".to_string(),
        Payload::Checkpoint { zone, head } => {
            format!("checkpoint zone {zone} at update {}", head.sequence)
        }
        Payload::Thaw { zone, files, thaw } => format!(
            "thaw zone {zone} at serial {}, from the freeze at serial {}, with {} files changed",
            thaw.serial_after,
            thaw.serial_before,
            files.len()
        ),
        // With one digest of the update and the transport, so the row of a command says which
        // change it was, and a repeated identifier with other content or another transport is
        // told apart (`command/updates.rs`). The sender stays out, even of the digest: the row is
        // kept, backed up and listed by the audit, and an IPv4 address in a digest is found by
        // trying each of the 2^32, which would reach a backup where `store_clients` is off
        // (`manual/server/query-log.md`). An update id is random and made by the server, so no sender
        // reuses one. Nothing reads the summary back but that comparison.
        Payload::ZoneUpdate {
            zone,
            update,
            transport,
            ..
        } => {
            let mut hasher = sha2::Sha256::new();
            hash_update(update, &mut hasher);
            field(transport.label().as_bytes(), &mut hasher);
            let digest: String = hasher.finalize()[..8]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            format!("update the records of zone {zone} ({digest})")
        }
        Payload::AcmeRecord(record) => record.summary(),
        Payload::RecordChange(change) => change.summary(),
        Payload::SerialMove { zone } => {
            format!("move the serial of zone {zone} past the serial that it served")
        }
        Payload::RecordExpiry {
            zone,
            through,
            removed,
        } => format!(
            "remove {removed} {} of zone {zone} whose expiry time is at or before {}",
            if *removed == 1 { "record" } else { "records" },
            crate::moment::to_datetime(
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(through.get())
            )
        ),
    }
}

/// What a restart did about the commands it found unfinished.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Recovered {
    /// Commands that were staged and are now activated.
    pub finished: Vec<CommandId>,
    /// Commands recorded and never staged, or changes of records that no journal holds, now
    /// marked failed.
    ///
    /// A retry needs a **new** identifier. The old one is settled now, and
    /// submitting it again answers with the refusal rather than trying afresh,
    /// which is what makes a retry safe everywhere else.
    pub discarded: Vec<CommandId>,
    /// Commands that were staged and could not be finished, and changes of records whose place
    /// in a journal another command holds, with the reason. Marked failed, because the
    /// alternative is a server that will not start over one row.
    pub unfinishable: Vec<(CommandId, String)>,
    /// Commands left staged that a later revision has already replaced. Marked
    /// failed, because activating one would put an older configuration back
    /// over a newer one.
    pub superseded: Vec<CommandId>,
    /// Commands without a revision left at `received` whose transaction is in the journal of a
    /// zone, now activated with its place. The append is the commit of an update, so a crash
    /// after it and before the outcome leaves a change that was made.
    pub journaled: Vec<CommandId>,
    /// Commands without a revision left at `received` where the scan of a zone they name is
    /// incomplete, for example because its journal is lost or does not read, or where the
    /// ledger cannot give their zones. A command that names no zone waits for every zone. The zones
    /// not listed whole, or marks that are not known, keep every such command. They stay at
    /// `received`, because a discard would deny a change that can be on disk, and a later start
    /// whose scan is complete decides them. A command of a change of records with no row whose
    /// frame a journal holds waits too, with its zones stopped, because no answer of it is stored
    /// (task 8a5e).
    pub waiting: Vec<CommandId>,
    /// Zones whose thaw the running generation commits and whose journal did not hold it, now
    /// appended: the last run activated the generation of the thaw and stopped before its append.
    pub thawed: Vec<zone::ZoneId>,
    /// Commands at `received` that a row of a record change names, which the generic recovery
    /// passes over and the recovery of the rows did not settle. Each stays
    /// at `received` after `recover`, its row as it is, and its zone owes its result. The replay
    /// of the same start can still settle one whose row waits for it: a whole frame of the change
    /// or a torn frame at its place. Where the ledger cannot say which commands rows
    /// name, none is here: every command at `received` with no revision goes to `waiting`
    /// instead, as [`Owed::Undecided`], and holds every zone until a start reads the ledger.
    pub owed_records: Vec<CommandId>,
    /// Commands of changes of records whose row settled and which stayed at `received`, now moved
    /// to the state that follows the result, where the journal of the zone agrees with the row
    /// (ADR-095 Decision 6, task 8a4e).
    pub repaired: Vec<CommandId>,
    /// Zones that the start stops, each with the reason, where a row of a change of records and
    /// the journal of its zone disagree (task 8a4d), or a change of records with no row has a frame
    /// in the journal (task 8a5e). They answer SERVFAIL until the process ends.
    pub stopped: Vec<(zone::ZoneId, String)>,
    /// Commands of pending changes of records that the start settled from the journal of their
    /// zone: `failed` where no frame of the change is at its place, and `unknown` where a cut below
    /// it or a remake replaced its journal (ADR-095 Decision 6, ADR-170, task 8a5a).
    pub settled: Vec<CommandId>,
    /// Why the start stops every zone, where the ledger cannot say which journal a change of
    /// records can change (task 8a4f). Every zone answers SERVFAIL until the process ends.
    pub stopped_every: Option<String>,
}

/// A result of a change of records that the ledger does not hold yet, which holds its zone back
/// from every writer of its journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum Owed {
    /// A pending row that a start left, or that another writer of the ledger started. A start
    /// decides it: the next one once its cause is gone, or a later build, as `until` says.
    Started { command: CommandId, until: Until },
    /// A command at `received` that the start could not tell from a change of records, because
    /// the ledger did not say which commands its rows name. A start that reads the ledger decides
    /// it.
    Undecided { command: CommandId },
    /// A result of a change of records of this process, which only the steps of the change make
    /// ([`record_submit::OwedResult`]).
    Result(Box<record_submit::OwedResult>),
    /// A pending row that the recovery of this start left for its replay: a whole frame of the
    /// change at its place, or a torn frame there ([`record_recovery::Recovering`], task 8b). The
    /// replay of the start settles it, or makes it [`Owed::Started`].
    Recovering(Box<record_recovery::Recovering>),
    /// A row of `record_changes`, named `row` as the store names it, that a lookup under the lock
    /// found and could not read, such as a row whose command has no zone or two: nothing says
    /// which journal it can change, so it holds every zone until a start reads the ledger (task
    /// 6b4d).
    Unread { row: String },
}

#[cfg(test)]
thread_local! {
    /// Whether the next read of the commands that rows of changes of records name fails in
    /// `recover`, for a test.
    pub(in crate::command) static FAIL_RECORD_COMMANDS: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// What decides a pending row of a change of records that a start leaves owed (R8BA-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Until {
    /// The next start of this build decides it, once its cause is gone: a ledger that failed for a
    /// moment, a journal that does not read, a cut that failed, or a stop of its zone that a cut
    /// or a remake clears.
    NextStart,
    /// Only the recovery of a later build decides it, because the running revision does not read
    /// its journal.
    LaterBuild,
}

impl Owed {
    /// A pending row that a start left, which `until` decides.
    pub(in crate::command) fn started(command: CommandId, until: Until) -> Self {
        Owed::Started { command, until }
    }

    /// The command whose result is owed, where it is known.
    pub(in crate::command) fn command(&self) -> Option<&CommandId> {
        match self {
            Owed::Started { command, .. } | Owed::Undecided { command } => Some(command),
            Owed::Result(result) => Some(result.command()),
            Owed::Recovering(row) => Some(row.command()),
            Owed::Unread { .. } => None,
        }
    }
}

impl ConfigManager {
    /// Why zone `id` takes no change of its journal now, where it owes the result of a change of
    /// records, or where a command whose zone the ledger does not give holds every zone. Each
    /// writer of the journal asks right after it takes the lock of the applier, before any row and
    /// any read of the snapshot: a client update, an ACME record, a change of records, a
    /// checkpoint by hand and by the tick, a freeze, a thaw and a prune of the journal. A refusal
    /// of it is for now, so no writer keeps it under a key. An entry of every zone comes before the
    /// zone's own, because no try of the zone's own clears it.
    pub(crate) fn owed_barrier(&self, id: &zone::ZoneId) -> Option<(Option<CommandId>, String)> {
        let owed = self
            .owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = owed.get(&None).or_else(|| owed.get(&Some(id.clone())))?;
        let command = entry.command().cloned();
        let named = command
            .as_ref()
            .map_or_else(String::new, ToString::to_string);
        let command_text = named.as_str();
        let reason = match entry {
            Owed::Unread { row } => format!(
                "zone {id} waits, because the row {row} of a change of records does not read, and \
                 nothing says which journal it can change, so the zone takes no change of its \
                 journal until a start reads the ledger"
            ),
            Owed::Started {
                until: Until::NextStart,
                ..
            } => format!(
                "zone {id} owes the result of the change of records {command_text}, which the next \
                 start decides once its cause is gone, so the zone takes no change of its journal \
                 until then"
            ),
            Owed::Started {
                until: Until::LaterBuild,
                ..
            } => format!(
                "zone {id} owes the result of the change of records {command_text}, which waits for \
                 the recovery of a later build, so the zone takes no change of its journal until \
                 then"
            ),
            Owed::Recovering(_) => format!(
                "zone {id} owes the result of the change of records {command_text}, which the start \
                 settles after its replay, so the zone takes no change of its journal until then"
            ),
            Owed::Undecided { .. } => format!(
                "zone {id} waits for command {command_text}, which the start could not tell from a \
                 change of records because the ledger did not say, so the zone takes no change \
                 of its journal until a start reads the ledger"
            ),
            Owed::Result(result) => format!(
                "zone {id} owes the result of the change of records {command_text}, {}, so the zone \
                 takes no change of its journal until the recovery of a later build settles it",
                result.what()
            ),
        };
        Some((command, reason))
    }

    /// Whether a command whose zone the ledger does not give holds every zone, so a writer of
    /// every journal meets the barrier.
    pub(crate) fn owes_for_every_zone(&self) -> bool {
        self.owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&None)
    }

    /// Whether the try of a generation can settle a result that a zone owes, and so change what
    /// the generation meets: a zone owes a result of its own that the try settles, and no entry of
    /// every zone holds the try back. The gate of `try_owed`: an entry of every zone, a row that a
    /// start left and an append that did not settle stay held whatever the try does.
    pub(crate) fn owes_a_try(&self) -> bool {
        let owed = self
            .owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        !owed.contains_key(&None)
            && owed
                .values()
                .any(|entry| matches!(entry, Owed::Result(result) if result.tries()))
    }

    /// The zones that owe the result of a change of records, each of its own, in the order of
    /// their ids.
    pub(crate) fn owed_zones(&self) -> Vec<zone::ZoneId> {
        self.owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .flatten()
            .cloned()
            .collect()
    }

    /// The barrier of [`ConfigManager::owed_barrier`] as the refusal of a writer of the
    /// configuration of the zone: the state of the zone is in the way, for now.
    pub(crate) fn owed_refusal(&self, id: &zone::ZoneId) -> Result<(), CommandError> {
        match self.owed_barrier(id) {
            None => Ok(()),
            Some((_, reason)) => Err(self.refusal_in_the_way(id, reason)),
        }
    }

    /// [`ConfigManager::owed_refusal`] after the try of what zone `id` owes, at the wall clock of
    /// the checkpoints, for a writer of its journal right after it takes the lock of the applier.
    /// A zone that the try stopped goes on to the answer of the writer for a stopped
    /// zone, which comes before it reads the zone, and is kept under its key as that answer is.
    pub(crate) fn tried_refusal(&self, id: &zone::ZoneId) -> Result<(), CommandError> {
        match self.tried_barrier(id, &|| self.wall_now()) {
            record_submit::Barrier::Open | record_submit::Barrier::Stopped { .. } => Ok(()),
            record_submit::Barrier::Owed { reason, .. } => Err(self.refusal_in_the_way(id, reason)),
        }
    }

    /// The refusal of a writer of zone `id` that a result owed is in the way of, as `reason` says.
    fn refusal_in_the_way(&self, id: &zone::ZoneId, reason: String) -> CommandError {
        CommandError::ZoneState(ConfigError::invalid(
            &self
                .roots
                .config
                .path
                .join(crate::zones::DIR)
                .join(id.as_str()),
            "zone",
            reason,
        ))
    }

    /// Hold the head of each zone that owes a result `Unsettled` at the place that it serves, so
    /// a generation holds the zone, the health report names it and it has no version (ADR-095
    /// Decision 6). An entry of every zone holds every zone with a head. Called after the replay
    /// of the start and after each generation sets its heads.
    pub(super) fn hold_owed_heads(&self) {
        let owed: Vec<Option<zone::ZoneId>> = self
            .owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        if owed.is_empty() {
            return;
        }
        let ids: Vec<zone::ZoneId> = match owed.contains(&None) {
            true => self
                .heads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .keys()
                .cloned()
                .collect(),
            false => owed.into_iter().flatten().collect(),
        };
        for id in ids {
            if let Some(updates::Head::At { place, .. }) = self.head(&id) {
                self.set_head(&id, updates::Head::Unsettled { known: place });
            }
        }
    }
}

impl ConfigManager {
    /// Hold the zone of `command`, which a start leaves at `received`, as owing `owed`. `journal`
    /// is the journal of the place of its row, where the row reads. Only one zone is held, and
    /// only where the ledger gives exactly that zone for the command and the journal of the row is
    /// of it. Anything else holds every zone: a zone that the ledger does not give, a list of none
    /// or of two, a name that is no zone id, a row that does not read, and a journal of another
    /// zone or of none known. A wrong zone would let a writer change the
    /// journal whose result is owed.
    fn owe_from_start(&self, command: &CommandId, owed: Owed, journal: Option<[u8; 16]>) {
        let zones = self.control.zones_of(command);
        let held_zone = match (&zones, journal) {
            (Ok(zones), Some(journal)) => match zones.as_slice() {
                [zone] => zone::ZoneId::new(zone)
                    .ok()
                    .filter(|id| self.journal_is_of(journal, id)),
                _ => None,
            },
            _ => None,
        };
        let key = match held_zone {
            Some(id) => Some(id),
            None => {
                tracing::error!(%command, zones = ?zones, "the ledger does not give the one zone of the journal of a change of records that waits, so it holds every zone");
                None
            }
        };
        self.owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(key)
            .or_insert(owed);
    }

    /// Whether `journal` is a journal of zone `id`: by its row in the ledger, or, where the
    /// ledger gives it no zone, by the header of the journal file of the zone, which names both.
    pub(in crate::command) fn journal_is_of(&self, journal: [u8; 16], id: &zone::ZoneId) -> bool {
        self.journal_of_zone(journal, id).unwrap_or(false)
    }

    /// [`ConfigManager::journal_is_of`], or the error where the ledger cannot say.
    pub(in crate::command) fn journal_of_zone(
        &self,
        journal: [u8; 16],
        id: &zone::ZoneId,
    ) -> Result<bool, StoreError> {
        Ok(match self.control.journal(journal)? {
            Some(state::JournalRow {
                zone: Some(zone), ..
            }) => zone == id.as_str(),
            _ => {
                let path = self
                    .roots
                    .state
                    .path
                    .join(crate::zones::DIR)
                    .join(id.as_str())
                    .join(crate::journal::FILE);
                journal_prune::read_header(&path).is_some_and(|header| {
                    header.zone == *id && header.id == zone::journal::JournalId::new(journal)
                })
            }
        })
    }
}

impl Recovered {
    pub fn is_empty(&self) -> bool {
        self.owed_records.is_empty()
            && self.repaired.is_empty()
            && self.stopped.is_empty()
            && self.settled.is_empty()
            && self.stopped_every.is_none()
            && self.finished.is_empty()
            && self.discarded.is_empty()
            && self.unfinishable.is_empty()
            && self.superseded.is_empty()
            && self.journaled.is_empty()
            && self.waiting.is_empty()
            && self.thawed.is_empty()
    }
}

impl ConfigManager {
    /// Finish what the last run left half done, before anything else writes.
    ///
    /// `staged` means the directory is written and verified, so the command is
    /// finished by activating it. Where the pointer already names its revision,
    /// the crash fell after the flip. The command is then finished as activated,
    /// without the checks.
    ///
    /// A command with a revision at `received` means the revision was allocated and the command
    /// never got as far as saying it had staged one. There may be a complete generation directory
    /// carrying that number, because the crash can fall between the staging and the record of it;
    /// that directory is one nothing points at, which is the state a stage nobody activated is
    /// already in. The command is marked failed, which keeps its row and its number: the number
    /// stays spent, which is what keeps the next allocation unique, and the operator who asks what
    /// happened to their change gets an answer.
    ///
    /// A command without a revision at `received` is a change of the records of a zone. While the
    /// scan of a zone that it names is not complete (`updates::Scan::complete_for`), it stays at
    /// `received` for a later start. A command of another zone is decided. Where its transaction is
    /// in a journal, the append was its commit, and it finishes `activated` with its places. Where
    /// no journal holds it, it is discarded.
    pub fn recover(&self, now: i64) -> Result<Recovered, CommandError> {
        let _applying = self.hold_applying()?;

        let mut recovered = Recovered::default();
        let unfinished = self.control.unfinished()?;
        // The commands that a row of a record change names, by the rows themselves, so a row that
        // does not read counts too. The generic recovery would move such a
        // command without its result, which the triggers of the ledger refuse, and the start with
        // it. Where the read fails, every command at `received` with no revision is passed over,
        // and none of them is decided here.
        let without: Vec<CommandId> = unfinished
            .iter()
            .filter(|command| command.revision.is_none() && command.state == CommandState::Received)
            .map(|command| command.id.clone())
            .collect();
        let read = self.control.record_change_commands(&without);
        #[cfg(test)]
        let read = match FAIL_RECORD_COMMANDS.with(|fail| fail.replace(false)) {
            true => Err(StoreError::Refused {
                problem: String::from("the commands of the rows do not read, for a test"),
            }),
            false => read,
        };
        let (records, undecided) = match read {
            Ok(records) => (records, std::collections::HashSet::new()),
            Err(error) => {
                tracing::error!(
                    %error,
                    "the ledger cannot say which commands are changes of records, so every \
                     command without a revision at received waits"
                );
                (
                    std::collections::HashSet::new(),
                    without.iter().cloned().collect(),
                )
            }
        };
        // The journals are read only where a command without a revision is left at `received`, the
        // one kind a journal can finish, and only for those commands.
        let wanted: std::collections::HashSet<[u8; 16]> = unfinished
            .iter()
            .filter(|command| command.revision.is_none() && command.state == CommandState::Received)
            .filter(|command| !records.contains(&command.id) && !undecided.contains(&command.id))
            .map(|command| updates::row_digest(&self.control, command))
            .collect::<Result<_, _>>()?;
        // Built when the first command without a revision comes up. `unfinished` gives every
        // command with a revision first, so a staged one is settled before the marks of the
        // running generation are read. Review found the scan reading the marks before that.
        let mut scan: Option<updates::Scan> = None;
        // The steps between the commands with a revision and the rest, which run once, before the
        // first command without a revision or after the last command (plan 3 of tasks 8a and 8b,
        // section 1): the running generation is read again, the thaws that it commits go into
        // the journals, a new journal of each zone of a change of records is finished, and every
        // row of a change of records with a place is checked or held. So the scan and the rows
        // read the journals as the start serves them. A settled row is repaired only where the
        // ledger said which commands rows name.
        let decides = undecided.is_empty();
        let mut between: Option<(Vec<zone::ZoneId>, record_recovery::RecordsRecovered)> = None;
        for command in unfinished {
            if command.revision.is_none() && between.is_none() {
                between = Some(self.between_passes(now, decides));
            }
            match command.state {
                CommandState::Staged => match self.finish(&command) {
                    Ok(Finished::Activated) => {
                        self.control
                            .set_state(&command.id, CommandState::Activated, None, now)?;
                        tracing::warn!(
                            command = %command.id,
                            revision = command.revision,
                            "finished a command the last run left staged"
                        );
                        recovered.finished.push(command.id);
                    }
                    // Staged by the last run and not servable now. The pointer
                    // stays where it is, so the server starts on what it was
                    // running, and the row says why this one did not land.
                    Ok(Finished::Unservable(problem)) => {
                        self.control.set_state(
                            &command.id,
                            CommandState::Failed,
                            Some(&problem),
                            now,
                        )?;
                        // The problem of the preflight can quote a value of a file, so the
                        // line names the command, and the ledger keeps the problem.
                        tracing::error!(
                            command = %command.id,
                            revision = command.revision,
                            "a command left staged cannot be served now, so it was \
                             written off rather than activated. The ledger keeps the reason"
                        );
                        recovered.unfinishable.push((command.id, problem));
                    }
                    // It reached the pointer and something newer replaced it
                    // since. Activating it now would put the older
                    // configuration back over the newer one.
                    Ok(Finished::Superseded) => {
                        self.control.set_state(
                            &command.id,
                            CommandState::Failed,
                            Some("a later revision is running, so this one was overtaken"),
                            now,
                        )?;
                        tracing::warn!(
                            command = %command.id,
                            revision = command.revision,
                            "a command left staged was overtaken by a later one"
                        );
                        recovered.superseded.push(command.id);
                    }
                    // One command that cannot be finished must not stop the
                    // rest, and must not stop the server. It is written down
                    // as failed with the reason, which is what an operator
                    // reads afterwards.
                    Err(error) => {
                        let reason = error.to_string();
                        self.control.set_state(
                            &command.id,
                            CommandState::Failed,
                            Some(&reason),
                            now,
                        )?;
                        tracing::error!(
                            command = %command.id,
                            revision = command.revision,
                            reason = %error.logged(),
                            "a command left staged could not be finished"
                        );
                        recovered.unfinishable.push((command.id, reason));
                    }
                },
                // A command without a revision is decided only where the scan of each zone it
                // names is complete (`updates::Scan::complete_for`), or of every zone where it
                // names none: a discard would deny a change that can be on disk. It waits for a
                // start whose scan is complete. Then a transaction in a journal is its commit,
                // which the design in `09-authoritative-zones/05-dynamic-updates.md` sets out.
                // The recovery of the rows checked, repaired or held each command of a row that
                // reads (`between_passes`). A command whose row it could not read holds every
                // zone.
                CommandState::Received
                    if command.revision.is_none() && records.contains(&command.id) =>
                {
                    let handled = between
                        .as_ref()
                        .is_some_and(|(_, rows)| rows.handled(&command.id));
                    if !handled {
                        tracing::warn!(
                            command = %command.id,
                            "a change of records waits for the next start, and its zone takes \
                             no change of its journal until then"
                        );
                        // A start that reads its row decides it.
                        let owed = Owed::started(command.id.clone(), Until::NextStart);
                        self.owe_from_start(&command.id, owed, None);
                        recovered.owed_records.push(command.id);
                    }
                }
                CommandState::Received
                    if command.revision.is_none() && undecided.contains(&command.id) =>
                {
                    // No row is known, so nothing says which journal the command can change.
                    let owed = Owed::Undecided {
                        command: command.id.clone(),
                    };
                    self.owe_from_start(&command.id, owed, None);
                    recovered.waiting.push(command.id);
                }
                CommandState::Received if command.revision.is_none() => {
                    // The scan counts the marks of the running generation, and the head of a
                    // thaw generation is its thaw. So a thaw that the last run committed and did
                    // not append went into the journal before this command (`between_passes`),
                    // or the scan would read the journal as lost and the command would wait for
                    // one more start.
                    let scan = scan.get_or_insert_with(|| self.scan_journals(&wanted));
                    let digest = updates::row_digest(&self.control, &command)?;
                    // Where the ledger cannot give the zones of the command, it waits, as a
                    // decision waits on any other failure of the ledger here.
                    let zones = match self.control.zones_of(&command.id) {
                        Ok(zones) => Some(zones),
                        Err(error) => {
                            tracing::error!(
                                command = %command.id,
                                %error,
                                "the ledger cannot give the zones of a command"
                            );
                            None
                        }
                    };
                    // A change of records with no row can have its frame in any journal, so it waits
                    // for the scan of every zone (R8A-005).
                    let records = command.id.as_str().starts_with("records:");
                    let zones = match zones {
                        Some(zones) if records && scan.complete_for(&[]) => Ok(zones),
                        Some(zones) if !records && scan.complete_for(&zones) => Ok(zones),
                        zones => Err(zones),
                    };
                    let Ok(zones) = zones else {
                        tracing::error!(
                            command = %command.id,
                            zones = ?zones,
                            unread = ?scan.unread,
                            unlisted = scan.unlisted,
                            marks_unknown = scan.marks_unknown,
                            "a command waits, because the scan of a zone it names is incomplete, \
                             or its zones are not known, so it stays undecided"
                        );
                        recovered.waiting.push(command.id);
                        continue;
                    };
                    // A change of records with no row has no stored answer, so its frame in a
                    // journal would serve a change that no repeat of its key can answer. Every zone
                    // whose journal holds it stops, whatever zone the ledger gives the command, and
                    // it stays at `received` (R8P-003, R8A-005).
                    let found = scan.zones_in(&digest, &[]);
                    if records && !found.is_empty() {
                        for zone in found.iter().filter_map(|zone| zone::ZoneId::new(zone).ok()) {
                            let reason = record_recovery::stop_reason(
                                &command.id,
                                "it has no row, and the journal holds its frame",
                            );
                            self.stop_at_start(&zone, &reason);
                            recovered.stopped.push((zone, reason));
                        }
                        recovered.waiting.push(command.id);
                        continue;
                    }
                    if let places @ [_, ..] = &scan.places_in(&digest, &zones)[..] {
                        match self.control.finish_in_journals(
                            &command.id,
                            CommandState::Activated,
                            None,
                            now,
                            places,
                        ) {
                            Ok(()) => {
                                tracing::warn!(
                                    command = %command.id,
                                    places = places.len(),
                                    "finished a command whose transaction the last run wrote to \
                                     a journal"
                                );
                                recovered.journaled.push(command.id);
                            }
                            // Its place is another command's, which only a journal changed by
                            // hand can make. It is written off with the reason.
                            Err(error @ StoreError::PlaceHeld { .. }) => {
                                let reason = error.to_string();
                                self.control.set_state(
                                    &command.id,
                                    CommandState::Failed,
                                    Some(&reason),
                                    now,
                                )?;
                                tracing::error!(
                                    command = %command.id,
                                    %reason,
                                    "a command found in a journal could not be finished"
                                );
                                recovered.unfinishable.push((command.id, reason));
                            }
                            // Any other failure of the ledger leaves the command at `received`
                            // for the next start: the transaction is on disk, and a write-off
                            // would deny a change that was made. Review found a transient error
                            // writing one off.
                            Err(error) => return Err(error.into()),
                        }
                    } else {
                        let reason = "the last run stopped before this finished, and no journal \
                                      holds its transaction";
                        // Only a change of records takes the prefix, and its row went: the ledger
                        // is out of step with itself. No journal holds it, so it wrote nothing.
                        if command.id.as_str().starts_with("records:") {
                            tracing::error!(
                                command = %command.id,
                                "a command of a change of records has no row of a record change, \
                                 and no journal holds it, so it is discarded"
                            );
                        }
                        // It wrote nothing, so the add of a challenge lets itself go.
                        self.control.fail_unwritten(&command.id, reason, now)?;
                        tracing::warn!(
                            command = %command.id,
                            reason,
                            "discarding a command the last run did not finish"
                        );
                        recovered.discarded.push(command.id);
                    }
                }
                CommandState::Received => {
                    let reason = "the server stopped before this was staged";
                    self.control
                        .set_state(&command.id, CommandState::Failed, Some(reason), now)?;
                    tracing::warn!(
                        command = %command.id,
                        revision = command.revision,
                        reason,
                        "discarding a command the last run did not finish"
                    );
                    recovered.discarded.push(command.id);
                }
                // `unfinished` returns only these two. A state that is neither
                // was refused when the row was read.
                other => {
                    return Err(CommandError::Invalid(ConfigError::invalid(
                        self.control.path(),
                        "command",
                        format!("{} is not a state that needs recovery", other.label()),
                    )));
                }
            }
        }

        let (thawed, rows) = match between {
            Some(between) => between,
            None => self.between_passes(now, decides),
        };
        recovered.thawed = thawed;
        recovered.repaired = rows.repaired;
        recovered.settled = rows.settled;
        recovered.owed_records.extend(rows.held);
        recovered.stopped.extend(rows.stopped);
        recovered.stopped_every = self.every_zone_stopped().map(|reason| reason.to_string());

        // Whatever the last run left, the config root now follows what is
        // running. A projection interrupted by the crash is finished here, and
        // one that was already finished costs a hash per file.
        if let Some(revision) = self.generations.current().map_err(CommandError::Invalid)?
            && let Some(generation) = self.recorded_generation(revision)?
        {
            // Recovery activates, so recovery prunes. Only the ordinary path pruned
            // before this, so a run of crashes past the pointer flip left every
            // generation each of them wrote. Found by review.
            self.prune(revision);

            // A thaw that the generation commits goes into the journal before anything reads the
            // journal, the watcher pass and the replay included. The thaws
            // went in before the scan and the rows of the changes of records, above. They are
            // tried again here all the same: a thaw in the journal is left alone, so a second try
            // changes nothing, and a read of the generation that failed before does not skip the
            // append. Review found the second try skipped (RON1-01).
            recovered.thawed.extend(self.finish_thaws(&generation));

            // No usable record with a generation running means the record was
            // lost. Every file that is there then looks like somebody's and
            // every file that is absent looks like nothing, so a projection
            // would leave the edits and recreate the deletions: half of one
            // answer and half of the other. Doing nothing is the whole of one.
            // Found by review.
            if Record::read(&self.roots.state.path).usable().is_none() {
                tracing::error!(
                    "there is no record this server can use of what it wrote \
                     into the config root, so it is left exactly as it is, but for the edit \
                     that a bumped thaw or a moved serial took"
                );
                // The texts that the generation itself names as this server's: the edit that a
                // bumped thaw or a moved serial took, which its projection writes over. Every
                // other path stays.
                if self.generations.verify(&generation).is_ok() {
                    self.project_bound(&generation);
                }
                return Ok(recovered);
            }

            // Nor out of a generation whose files do not match what was recorded for
            // it. The bytes written would be the damage, and the next pass over the
            // config root would offer them back as somebody's edit. The start then
            // stops until a rollback or a restore ([`ConfigManager::verified_current`]).
            // Found by review.
            if let Err(problem) = self.generations.verify(&generation) {
                tracing::error!(
                    revision,
                    problem = %problem.logged(),
                    "the running generation does not match what was recorded for it, \
                     so the config root is left exactly as it is"
                );
                return Ok(recovered);
            }

            match self.project(&generation, Overwrite::NotEdits) {
                Ok(projected) if !projected.is_empty() => tracing::warn!(
                    written = projected.written.len(),
                    removed = projected.removed.len(),
                    rescued = projected.rescued.len(),
                    left = projected.left.len(),
                    "the config root did not match what is running"
                ),
                Ok(_) => {}
                Err(error) => tracing::error!(
                    %error,
                    "could not bring the config root into step with what is running"
                ),
            }
        }

        Ok(recovered)
    }

    /// The active revision, checked against what was recorded for it.
    ///
    /// `current` alone trusts the disk: the pointer names a directory, and the
    /// directory's files are read without their hashes, so silent damage was served
    /// as configuration.
    ///
    /// A generation that does not match its record is an error and not a fallback.
    /// The first version walked back to the newest intact ancestor and served that,
    /// which left the server running one revision while the pointer named another:
    /// two answers to "what is current", and a write path, a backup and an audit that
    /// each had to pick one. One marker decides, so a damaged marker
    /// stops the server and the way out is a rollback or a restore. Found by review,
    /// which was right that the fallback cost more than the outage it prevented.
    ///
    /// `Ok(None)` means there is no pointer at all, which is a state root nothing has
    /// adopted yet.
    pub fn verified_current(&self) -> Result<Option<u64>, CommandError> {
        let Some(revision) = self.generations.current().map_err(CommandError::Invalid)? else {
            return Ok(None);
        };
        self.verified_base(revision)?;
        Ok(Some(revision))
    }

    /// Every revision on disk whose content is what was recorded for it.
    ///
    /// For a backup taken beside a running server, which cannot hold anything still. A
    /// generation that is being staged is on disk and not recorded yet, and one the
    /// server refused is recorded and not intact. Neither belongs in an archive: a
    /// restore checks a generation against its record, so carrying one that does not
    /// match is carrying something a restore will refuse.
    ///
    /// Sorted, oldest first. A revision this leaves out is one a rollback cannot reach,
    /// which is why the caller says how many it left. One whose record names a file
    /// under a name the walk of the config root skips verifies and is carried with its
    /// history, and a rollback to it is still refused ([`ConfigManager::skipped_refusal`]),
    /// so the caller says that of it too.
    pub fn verified_revisions(&self) -> Result<Vec<u64>, CommandError> {
        let mut carried = Vec::new();
        for revision in self.generations.revisions() {
            let Some(recorded) = self.recorded_generation(revision)? else {
                continue;
            };
            if self.generations.verify(&recorded).is_ok() {
                carried.push(revision);
            }
        }
        Ok(carried)
    }

    /// The files a revision was recorded as holding, relative to its directory.
    ///
    /// For a backup taken beside a running server. A generation goes into an archive
    /// whole or not at all, and what "whole" means is the record rather than the
    /// directory: pruning deletes a directory file by file, so a reader can find the same
    /// subset twice and take it for the whole thing. `None` where no record names that
    /// revision. Found by review.
    pub fn recorded_files(&self, revision: u64) -> Result<Option<Vec<PathBuf>>, CommandError> {
        Ok(self.recorded_generation(revision)?.map(|generation| {
            generation
                .manifest
                .into_iter()
                .map(|entry| entry.path)
                .collect()
        }))
    }

    /// What a revision was recorded as holding, from the command that made it.
    ///
    /// `None` when no command in the log claims that revision, which is a
    /// generation staged by a run that never recorded getting that far.
    ///
    /// A record whose manifest names a different revision is `None` as well. It would
    /// otherwise check one directory and answer about another: a row for revision 8
    /// carrying revision 7's manifest verified directory 7 and reported 8 as intact.
    /// Found by review.
    fn recorded_generation(&self, revision: u64) -> Result<Option<ConfigGeneration>, CommandError> {
        Ok(self
            .recorded_with_bytes(revision)?
            .map(|(generation, _)| generation))
    }

    /// What names the record of `revision` ([`ConfigGeneration::identity`]), for the version of
    /// the records of a zone and the entity tag of a read, or `None` where
    /// [`ConfigManager::recorded_generation`] gives no record. The last zone view holds it for its
    /// revision, so a read of the running revision reads no ledger. Any other revision is read from
    /// the ledger.
    ///
    /// The record of a revision does not change while the server runs. The ledger writes it once,
    /// when the command is staged, a rollback is a revision of its own, and a restore replaces the
    /// ledger only with the server stopped, under the lock of the state root.
    pub fn record_identity(&self, revision: u64) -> Result<Option<[u8; 32]>, CommandError> {
        match self.viewed_identity(revision) {
            Some(identity) => Ok(Some(identity)),
            None => self.recorded_identity(revision),
        }
    }

    /// What names the record of `revision`, from the last zone view alone, with no read: `None`
    /// where the view is of another revision or its record did not read. For an async caller,
    /// which reads the ledger on a blocking thread where this gives nothing.
    pub fn viewed_identity(&self, revision: u64) -> Option<[u8; 32]> {
        let view = self.view.load();
        let view = view.as_ref()?;
        (view.snapshot.revision == revision)
            .then(|| view.identity())
            .flatten()
    }

    /// What names the record of `revision`, read from the ledger ([`ConfigManager::record_identity`]).
    pub(super) fn recorded_identity(
        &self,
        revision: u64,
    ) -> Result<Option<[u8; 32]>, CommandError> {
        Ok(self
            .recorded_with_bytes(revision)?
            .map(|(generation, bytes)| generation.identity(&bytes)))
    }

    /// The record of `revision` and its bytes in the ledger, as
    /// [`ConfigManager::recorded_generation`] reads it.
    fn recorded_with_bytes(
        &self,
        revision: u64,
    ) -> Result<Option<(ConfigGeneration, Vec<u8>)>, CommandError> {
        match self.control.by_revision(revision)? {
            Some(row) => Self::record_in(revision, row),
            None => Ok(None),
        }
    }

    /// The record of `to` for a rollback to it, read from its row, or the refusal of a revision
    /// that is not one to go back to. A row that says `failed` is refused before its record is
    /// read. Its change was refused, often after the check of it passed and a later step, such as
    /// the write of the pointer, failed. Or, rarely, recovery found that a later change overtook it,
    /// which can be a revision that ran once and whose `activated` was not written. The row cannot
    /// tell the two apart, so the words claim neither. It is the
    /// rule 4 of `restorable` in `GET /api/revisions`, so the field and the rollback agree. So is a
    /// row that this process refused and could not write as `failed`, which still says `staged`
    /// ([`ConfigManager::row_failed`]). Any other row at `staged` or `received` is a change that a
    /// crash interrupted, or one that ran and whose `activated` was not written, and recovery
    /// finishes or supersedes it, so it is read as before.
    fn rollback_target(&self, to: u64) -> Result<ConfigGeneration, CommandError> {
        let directory = self.generations.directory(to);
        let refused = |problem: String| {
            CommandError::Invalid(ConfigError::invalid(&directory, "payload", problem))
        };
        let row = self.control.by_revision(to)?;
        if row.as_ref().is_some_and(|row| self.row_failed(row)) {
            return Err(CommandError::Invalid(Self::failed_refusal(to)));
        }
        let record = match row {
            Some(row) => Self::record_in(to, row)?,
            None => None,
        };
        record.map(|(generation, _)| generation).ok_or_else(|| {
            refused(format!(
                "there is no revision {to} in the command log, so there is nothing to roll \
                 back to"
            ))
        })
    }

    /// Whether the change of `row` failed: its row says `failed`, or this process refused it past
    /// its stage and the ledger did not take the write of `failed`, so its row still says
    /// `staged`. A rollback refuses such a row, and `restorable` and the difference of a rollback
    /// read it the same way. For a row of another
    /// process, such as one that a dead run left at `staged`, only the state decides.
    pub fn row_failed(&self, row: &Recorded) -> bool {
        row.state == CommandState::Failed
            || self
                .unwritten_failures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&row.id)
    }

    /// The refusal of a rollback to `to`, whose change failed ([`ConfigManager::row_failed`]). The
    /// difference of a rollback answers it too, so the two give one answer.
    /// Its
    /// `file` is the directory of the revision relative to the state root, `generations/<to>`,
    /// so a reader of any role never learns where the state root is.
    pub fn failed_refusal(to: u64) -> ConfigError {
        ConfigError::invalid(
            &Path::new(crate::generation::DIRECTORY).join(to.to_string()),
            "payload",
            format!("revision {to} failed, so a rollback cannot reach it"),
        )
    }

    /// The record that `row` holds, where it reads and names `revision`, with its bytes
    /// ([`ConfigManager::recorded_generation`]).
    fn record_in(
        revision: u64,
        row: Recorded,
    ) -> Result<Option<(ConfigGeneration, Vec<u8>)>, CommandError> {
        let Some(bytes) = row.generation else {
            return Ok(None);
        };
        let generation = ConfigGeneration::from_bytes(&bytes)?;
        if generation.revision != revision {
            tracing::error!(
                revision,
                recorded = generation.revision,
                "the record of a revision names a different one, so it says nothing \
                 about that revision"
            );
            return Ok(None);
        }
        Ok(Some((generation, bytes)))
    }

    /// Delete the old generations, keeping the count and the parent chain of the
    /// revision that is running.
    ///
    /// Nothing here fails the caller. The pointer has moved and the change is
    /// running, so a directory that was not deleted costs kilobytes and the next
    /// change tries again. Every way of not knowing what to keep ends the same way,
    /// which is that nothing is deleted this time.
    fn prune(&self, active: u64) {
        match self.ancestors(active) {
            Ok(Chain::Whole(ancestors)) => {
                if let Err(error) = self.generations.prune(&ancestors) {
                    tracing::warn!(%error, "could not delete the old generations");
                }
            }
            Ok(Chain::Broken) => tracing::warn!(
                revision = active,
                "the parent chain of the running generation stops before it reaches \
                 the first revision, so which generations a rollback can reach is \
                 unknown and none was deleted"
            ),
            Err(error) => tracing::warn!(
                error = %error.logged(),
                "could not read the parent chain of the running generation, so no \
                 old generation was deleted"
            ),
        }
    }

    /// The revisions the running generation was built from, at most [`KEEP`] of them.
    ///
    /// The walk is here and the count is in `Generations`, because a parent is in the
    /// record of a generation and the record is in the command log. The store holds
    /// directories, and a directory does not say what it came from.
    ///
    /// Capped, because the chain reaches back to the first revision and keeping all of
    /// it is the growth pruning exists to stop. The cap is the same number as the count,
    /// so a rollback reaches the [`KEEP`] generations before the one running, whatever
    /// else took a number.
    ///
    /// A chain that stops early is [`Chain::Broken`] rather than a shorter set, and the
    /// caller then deletes nothing. A partial chain says nothing about what is below
    /// where it stopped, and pruning on it deletes the reach this walk exists to keep.
    /// Found by review, which was right that a short answer here fails open.
    ///
    /// A parent is allocated before its child, so every step is a smaller number. A
    /// record naming a parent that is not smaller is a record this server did not write,
    /// and taking it as broken is also what makes the walk end. A record naming a
    /// smaller revision that is not the real parent reads like a right one, and this
    /// follows it: the record is the only thing that says what a generation came from.
    fn ancestors(&self, active: u64) -> Result<Chain, CommandError> {
        let mut chain = BTreeSet::new();
        let mut at = active;
        loop {
            let Some(recorded) = self.recorded_generation(at)? else {
                return Ok(Chain::Broken);
            };
            // No parent is the first revision, which is a chain that is all there.
            let Some(parent) = recorded.parent_revision else {
                return Ok(Chain::Whole(chain));
            };
            if parent >= at {
                return Ok(Chain::Broken);
            }
            chain.insert(parent);
            if chain.len() == KEEP {
                return Ok(Chain::Whole(chain));
            }
            at = parent;
        }
    }

    /// Activate what a command staged, unless something newer is running.
    ///
    /// Everything that can go wrong here is returned rather than logged, so
    /// the caller writes one failure row and carries on to the next command.
    ///
    /// The revision check is the important part. A command can be left at
    /// `staged` with its pointer already moved, and a later command can then
    /// succeed on top of it; activating the older one at the next start would
    /// throw away the newer configuration. Comparing against what is running is
    /// what tells "not activated yet" from "activated and then overtaken".
    /// Found by review.
    ///
    /// It activates with no try of what is owed, and that is safe: a start finishes
    /// its staged rows before this process makes any change of records, so it owes no result yet.
    fn finish(&self, command: &state::Recorded) -> Result<Finished, CommandError> {
        debug_assert!(
            !self
                .owed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .values()
                .any(|owed| matches!(owed, Owed::Result(_))),
            "a start finishes a staged generation before this process owes any result"
        );
        // A staged row must carry what was staged. `stage` always writes it, so
        // a row without it came from somewhere else, and guessing from the
        // directory would prove the directory matches itself and nothing about
        // what was meant to be in it.
        let Some(bytes) = &command.generation else {
            return Err(CommandError::Invalid(ConfigError::invalid(
                self.control.path(),
                "command",
                "was staged without recording what it staged, so there is \
                 nothing to activate",
            )));
        };

        let generation = ConfigGeneration::from_bytes(bytes)?;
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        if current.is_some_and(|running| running > generation.revision) {
            return Ok(Finished::Superseded);
        }
        // The pointer already names this revision: the crash fell between the flip and the
        // record of it. The revision is running, so nothing below can take it back. A check that
        // fails now would write off a command whose revision the server serves. Review found that.
        if current == Some(generation.revision) {
            return Ok(Finished::Activated);
        }

        let staged = self.generations.reopen(&generation)?;

        // The preflight, before the pointer moves. A generation staged by the last
        // run may be one this machine cannot serve now: a port it listens on can have
        // been taken while the server was down. Activating it anyway advanced the
        // pointer to a revision the next start refuses to run, and an operator was
        // then left editing files to get back to a server that starts. Found by
        // review.
        //
        // The files are validated whether or not there is a preflight, because a build
        // before this one staged generations under rules this one adds. The cross-file
        // check is such a rule: a generation staged then can name a source nothing
        // defines, and activating it moves the pointer to a revision the next start
        // refuses. Found by review.
        let files = self.generations.files(generation.revision)?;
        let checked = validate(
            &files,
            &self.roots,
            generation.revision,
            crate::cross_file::Judged::New,
        )?;
        // The checks of the zones, with the journals replayed to the marks that the generation
        // records, as its own check ran them. The start publishes and sets the heads, so the heads
        // go. A zone that the reading stops is stopped there, where the generation does not change
        // it: the start stops it too. A journal or a ledger that cannot be read refuses. The
        // command can then be submitted again. The commands that the last run left at `received`
        // are still waiting here. So the lost reading counts them, which can stop a zone.
        //
        // A zone that the generation changes and the reading stops refuses it, as the write path
        // refuses it. The parent is the one that the generation names, which the write path staged
        // against. The test of a change is the write path's own (`zone_unchanged`). A record of
        // the parent that is missing or names another revision counts every zone as changed. One
        // that cannot be read refuses, as in the write path. A `zone.toml` of the parent that does
        // not verify counts its zone as changed, as in a rollback: the recovery computes no marks.
        // Review found the recovery activating such a change after the journal was damaged on the
        // disk.
        //
        // It differs from the start on purpose: a set that breaks a check is refused here, where
        // the start would stop a zone and serve the rest. It differs from `stage_and_flip` in two
        // ways. A preflight that fails gives `Finished::Unservable` rather than a refusal, and in a
        // fresh process no zone is held stopped yet.
        let parent = match generation.parent_revision {
            Some(parent) => self.recorded_generation(parent)?,
            None => None,
        };
        let changed_zones: std::collections::BTreeSet<zone::ZoneId> = checked
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator)
            .filter(|zone| {
                !self
                    .zone_unchanged(parent.as_ref(), &files, zone.id())
                    .unwrap_or_else(|UnverifiedParent(error)| {
                        tracing::warn!(
                            zone = %zone.id(),
                            error = %error.logged(),
                            "the zone.toml of the parent of a staged generation does not verify, \
                             so the zone counts as changed"
                        );
                        false
                    })
            })
            .map(|zone| zone.id().clone())
            .collect();
        let changed = |zone: &zone::ZoneId| changed_zones.contains(zone);
        let marks = crate::generation::Marks {
            zones: generation.journals.clone(),
            unmarked: generation.unmarked.clone(),
            thaws: generation.thaws.clone(),
            moves: generation.moves.clone(),
        };
        let (snapshot, replay) =
            self.replay_for_generation(checked, &marks, &changed, Run::Save)?;
        // The room of the set, which a build before this check never counted for a staged
        // revision. The recovery only warns, so a start never fails on it.
        let unchanged = |zone: &zone::ZoneId| !changed(zone);
        self.check_generation_room(
            room::Check::Recovery,
            (&files, &marks),
            (&snapshot, &replay),
            (parent.as_ref(), &unchanged),
        )?;
        if let Some(preflight) = &self.preflight
            && let Err(problem) = preflight(&snapshot)
        {
            return Ok(Finished::Unservable(problem));
        }

        self.generations.activate(staged)?;
        Ok(Finished::Activated)
    }
}

/// The parent chain of the running generation, as far as it can be read.
///
/// Two states rather than a set, so a caller cannot take a chain that stopped early
/// for a chain that is all there. The two mean opposite things for pruning: a whole
/// chain says which generations a rollback can reach, and a broken one says nobody
/// knows. Found by review.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Chain {
    /// Every ancestor back to the first revision, or the newest `KEEP` of them.
    Whole(BTreeSet<u64>),
    /// The walk stopped at a record this server cannot use.
    Broken,
}

/// What recovery did with one staged command.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Finished {
    /// Its generation is now the running one.
    Activated,
    /// Something newer is running, so this one is history rather than work.
    Superseded,
    /// This machine cannot serve it now, and it carries the reason.
    Unservable(String),
}

/// The text of `records.zone` that each bumped thaw of `generation` replaced, and each serial that
/// its serve gate moved in a text replaced, by its path (`ThawRecord::bumped_from`,
/// `MoveRecord::replaced`). That text in the config root is the edit that the thaw or the move
/// took, and the projection writes the generation's text over it with no copy. The binding is
/// one-shot: it holds only while `record`, what this server last wrote, does not hold the text of
/// the generation for that path. Once it does, the old text that comes back is an edit again.
/// Without a record the binding holds. A path can bind more than one text: a zone moved again
/// while the projection of its earlier move has not landed binds the edit of each (R-W92-002).
pub(crate) fn bound_by_writes(
    generation: &ConfigGeneration,
    record: Option<&crate::projected::Projection>,
) -> BoundWrites {
    let thaws = generation
        .thaws
        .iter()
        .filter_map(|thaw| Some((thaw.zone.as_str(), thaw.bumped_from?)));
    let moves = generation
        .moves
        .iter()
        .map(|moved| (moved.zone.as_str(), moved.replaced));
    thaws
        .chain(moves)
        .filter_map(|(zone, replaced)| {
            let path = Path::new(crate::zones::DIR)
                .join(zone)
                .join(crate::zones::RECORDS);
            let written = generation
                .manifest
                .iter()
                .find(|entry| entry.path == path)?
                .digest;
            if record.is_some_and(|record| record.holds(&path, &written)) {
                return None;
            }
            Some((path, replaced))
        })
        .fold(BoundWrites::default(), |mut bound, (path, replaced)| {
            bound.0.entry(path).or_default().insert(replaced);
            bound
        })
}

/// The texts of `records.zone` that a generation binds as this server's, by path
/// ([`bound_by_writes`]).
#[derive(Debug, Default)]
pub(crate) struct BoundWrites(std::collections::BTreeMap<PathBuf, BTreeSet<[u8; 32]>>);

impl BoundWrites {
    /// Whether the text with the SHA-256 digest `digest` at `path` is bound.
    pub(crate) fn binds(&self, path: &Path, digest: &[u8; 32]) -> bool {
        self.0
            .get(path)
            .is_some_and(|digests| digests.contains(digest))
    }
}

impl ConfigManager {
    /// Each move of `parent`, the running generation, whose moved text the record of what this
    /// server wrote into the config root does not hold yet, and that `files` stages unchanged or
    /// that `moved` moves again. The root then still holds the edit that the move replaced, so a
    /// move again binds it beside its own (R-W92-002). With no record to read, each such move.
    fn unprojected_moves(
        &self,
        parent: Option<&ConfigGeneration>,
        files: &FileSet,
        moved: &[crate::generation::MoveRecord],
    ) -> Vec<crate::generation::MoveRecord> {
        let Some(parent) = parent else {
            return Vec::new();
        };
        let record = Record::read(&self.roots.state.path).usable();
        parent
            .moves
            .iter()
            .filter(|ancestor| {
                let again = moved.iter().any(|move_| move_.zone == ancestor.zone);
                let path = Path::new(crate::zones::DIR)
                    .join(&ancestor.zone)
                    .join(crate::zones::RECORDS);
                let Some(staged) = parent
                    .manifest
                    .iter()
                    .find(|entry| entry.path == path)
                    .map(|entry| entry.digest)
                else {
                    return false;
                };
                let unchanged = files.get(&path).is_some_and(|(bytes, _)| {
                    <[u8; 32]>::from(sha2::Sha256::digest(bytes)) == staged
                });
                (unchanged || again)
                    && !record
                        .as_ref()
                        .is_some_and(|record| record.holds(&path, &staged))
            })
            .cloned()
            .collect()
    }

    /// [`bound_by_writes`] of the generation of `revision`, for the pass of the watcher: a file
    /// whose text is bound is this server's unfinished write, not an edit. Nothing where the
    /// revision has no record.
    pub(crate) fn bound_at(
        &self,
        revision: u64,
        record: &crate::projected::Projection,
    ) -> Result<BoundWrites, CommandError> {
        Ok(self
            .recorded_generation(revision)?
            .map(|generation| bound_by_writes(&generation, Some(record)))
            .unwrap_or_default())
    }

    /// Write the text of each bumped thaw and each moved serial of `generation` over the edit that
    /// it took, where the config root holds that edit, and nothing else: for a start with no record of what this
    /// server wrote, which leaves every other path. A file that does not read or write is logged.
    fn project_bound(&self, generation: &ConfigGeneration) {
        let root = &self.roots.config.path;
        let source = self.generations.directory(generation.revision);
        for (path, replaced) in bound_by_writes(generation, None).0 {
            // As every write into the root: through held directories, no link at any step and no
            // file that is not regular, read with its bound, so a link cannot take the read and
            // the write out of the root, and a pipe cannot hold the start. Review found the path
            // read and written as it stood.
            let bytes = crate::walk::read_below(root, &path, max_bytes_of(&path)).map_err(in_root);
            let bytes = match bytes {
                Ok(bytes) => bytes,
                Err(error) => {
                    tracing::error!(
                        file = %path.display(),
                        %error,
                        "the edit that a bumped thaw or a moved serial took is not a file this \
                         server writes over"
                    );
                    continue;
                }
            };
            if !replaced.contains(&<[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest(
                &bytes,
            ))) {
                continue;
            }
            let Some(entry) = generation.manifest.iter().find(|entry| entry.path == path) else {
                continue;
            };
            let written = read_recorded(&source, entry)
                .and_then(|contents| write_in_root(root, &path, &contents));
            match written {
                Ok(()) => tracing::info!(
                    file = %path.display(),
                    "wrote the serial of a bumped thaw or a moved serial over the edit that it took"
                ),
                Err(error) => tracing::error!(
                    file = %path.display(),
                    %error,
                    "could not write the serial of a bumped thaw or a moved serial over the edit \
                     that it took"
                ),
            }
        }
    }
}

/// Where a test stops the applier as a crash stops it: before the record of the command, before
/// the flip of its generation, or after the flip and before the projection into the config root.
/// A test of the binary reaches two of them, through [`crash_next_stage_for_tests`].
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CrashBefore {
    Record,
    /// Past the set of files, before what it changes is read.
    Changes,
    /// Past that read, before the checks of the set and the write of what it changes.
    Judge,
    /// Past the stage of the directory, before the row says `staged`.
    Mark,
    /// Past the stage, before the rows of the serial witness.
    Rows,
    /// Past the rows of the serial witness, before the flip.
    Flip,
    /// Past the flip, before the warnings of a hand edit whose serial did not move.
    UnmovedWarning,
    Projection,
}

/// A step of a test, given the place of the command that comes next ([`BEFORE_COMMAND`]).
#[cfg(test)]
pub(crate) type Step = Box<dyn FnMut(usize)>;

#[cfg(test)]
thread_local! {
    /// A step of a test before the command at each place of an `apply_all` on this thread, after
    /// every command before it, with its projection and its prune: a save of a person in the middle
    /// of a pass of the watcher, or a panic, which is what a crash there leaves.
    pub(crate) static BEFORE_COMMAND: std::cell::RefCell<Option<Step>> =
        const { std::cell::RefCell::new(None) };
}

/// Run the step of [`BEFORE_COMMAND`] before the command at place `at`, where a test set one.
#[cfg(test)]
fn before_command(at: usize) {
    let step = BEFORE_COMMAND.with(|step| step.borrow_mut().take());
    if let Some(mut step) = step {
        step(at);
        BEFORE_COMMAND.with(|kept| *kept.borrow_mut() = Some(step));
    }
}

#[cfg(test)]
thread_local! {
    /// A step of a test after the outcome of the command at each place of an `apply_all` on this
    /// thread, before its lists leave the record of what the pass owes.
    pub(crate) static AFTER_COMMAND: std::cell::RefCell<Option<Step>> =
        const { std::cell::RefCell::new(None) };
}

/// Run the step of [`AFTER_COMMAND`] after the outcome of the command at place `at`.
#[cfg(test)]
fn after_command(at: usize) {
    let step = AFTER_COMMAND.with(|step| step.borrow_mut().take());
    if let Some(mut step) = step {
        step(at);
        AFTER_COMMAND.with(|kept| *kept.borrow_mut() = Some(step));
    }
}

#[cfg(test)]
thread_local! {
    /// Whether the next projection on this thread fails before it writes anything, as a full
    /// disk or a directory that cannot be written fails it.
    pub(crate) static FAIL_NEXT_PROJECTION: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// Whether the judgment of a command on this thread admits a set of any count, as a build before
    /// task 10e did, so a test can make the larger set that such a build left behind.
    static AS_AN_OLDER_BUILD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Make the judgment of each command on this thread admit a set of any count, as a build before
/// [`MAX_FILES`] did, while `on` holds. For a test of a server, a recovery or an archive that such a
/// build left with more files.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn admit_any_count_for_tests(on: bool) {
    AS_AN_OLDER_BUILD.with(|older| older.set(on));
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn admit_any_count_for_tests() {}

/// Whether a test asked for the count of an older build on this thread.
fn as_an_older_build() -> bool {
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    return AS_AN_OLDER_BUILD.with(std::cell::Cell::get);
    #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
    false
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// The point of the next crash that a test asked for on this thread.
    pub(crate) static CRASH_BEFORE: std::cell::Cell<Option<CrashBefore>> = const {
        std::cell::Cell::new(None)
    };
}

/// A panic at `at`, where a test asked for one there, so nothing after it is written: what a crash
/// leaves. The test catches it and opens the roots again, as a start does.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
fn crash_point(at: CrashBefore) {
    if CRASH_BEFORE.with(|crash| crash.get()) == Some(at) {
        CRASH_BEFORE.with(|crash| crash.set(None));
        panic!("a crash before the {at:?}, for a test");
    }
}

/// Make the next save of this thread panic past the stage of its generation: before the row says
/// `staged` where `marked` is false, and before the flip where it is true. For a test of a start
/// after a first adoption that stopped there (ADR-199, review AD-02).
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn crash_next_stage_for_tests(marked: bool) {
    let at = match marked {
        true => CrashBefore::Flip,
        false => CrashBefore::Mark,
    };
    CRASH_BEFORE.with(|crash| crash.set(Some(at)));
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn crash_next_stage_for_tests() {}

#[cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::roots::{Decided, Source};

    /// A zone that reads, as the two files of it. The write path builds a zone out of the pair, so
    /// a test about a zone needs both halves to be real. The `zone.toml` of `example.test`, whose
    /// policy lets 192.0.2.1 change every type at every name of the zone, so the updates of the
    /// tests pass the policy under the lock. The zone answers every address, as every zone did
    /// before the default narrowed, so that sender is inside its `query_from`.
    pub(super) const ZONE_META: &str = "name = \"example.test\"\nkind = \"primary\"\n\
                                        query_from = [\"0.0.0.0/0\", \"::/0\"]\n\
                                        [[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
                                        names = [\"example.test\", \"*.example.test\"]\n\
                                        types = [\"*\"]\n";
    pub(super) const ZONE_RECORDS: &str = "$TTL 300\n\
         @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.example.test.\n\
         ns IN A   192.0.2.1\n";

    /// The snapshot of `revision` with its zones at their files and checked, as a start built it
    /// before it replayed the journals.
    pub(super) fn served_of(manager: &ConfigManager, revision: u64) -> Snapshot {
        let unserved = manager.snapshot_of(revision).unwrap();
        let zones = unserved.zones.clone().check().unwrap();
        unserved.serve(Arc::new(zones))
    }

    pub(super) fn manager() -> (tempfile::TempDir, ConfigManager) {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_of(&dir);
        crate::prepare(&roots).unwrap();
        let manager = ConfigManager::open(&roots).unwrap();
        (dir, manager)
    }

    /// The roots of a test under `dir`, as `manager` lays them out.
    pub(super) fn roots_of(dir: &tempfile::TempDir) -> Roots {
        roots_of_path(dir.path())
    }

    /// The origin of a checkpoint by hand in a test: a person on the command line.
    pub(super) fn by_hand() -> tadoru_core::ChangeOrigin {
        tadoru_core::ChangeOrigin::Api {
            user: "operator".to_string(),
        }
    }

    /// [`roots_of`] for a path, for a test that hands the roots to another thread.
    pub(super) fn roots_of_path(dir: &std::path::Path) -> Roots {
        let decided = |name: &str| Decided {
            path: dir.join(name),
            source: Source::Flag,
        };
        Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        }
    }

    pub(super) fn id(text: &str) -> CommandId {
        CommandId::new(text)
            .unwrap_or_else(|| panic!("{text:?} is not an identifier of the rule of CommandId"))
    }

    /// The record of what this server wrote, for a test that reads it.
    ///
    /// Panics when there is none to read, because a test that means to inspect
    /// the record and finds nothing has already failed.
    fn record(state_root: &Path) -> Projection {
        Record::read(state_root)
            .usable()
            .expect("there is a record to read")
    }

    /// The record is built from the file set the caller decided on, and not from
    /// a fresh read of the directory. The caller is the first boot, which reads the
    /// config root and records it.
    ///
    /// A save landing between the caller's read and this write would otherwise
    /// be recorded as this server's own work. The next pass would then take it
    /// for an unfinished projection and write the generation over it, keeping no
    /// copy, because a file that matches the record is not an edit.
    ///
    /// The window is inside one lock, so a single thread cannot arrange it. This
    /// asks the method what it records instead. Found by review of this change.
    #[test]
    fn the_record_is_built_from_the_set_it_was_given() {
        let (_dir, manager) = manager();
        let root = manager.roots.config.path.clone();
        let file = PathBuf::from("server.toml");

        // What the caller read and made its decision on.
        let decided = manager.files_in(&root).unwrap();
        let before = decided
            .get(&file)
            .expect("the defaults were written")
            .0
            .clone();

        // Somebody saves in the window, and then the record is written.
        std::fs::write(root.join(&file), "# saved in the window\n").unwrap();
        manager.record_files(&decided).unwrap();

        let after = record(&manager.roots.state.path);
        assert!(
            after.matches(&file, Some(&before)),
            "the record does not name the bytes the decision was made on"
        );
        assert!(
            !after.matches(&file, Some(b"# saved in the window\n")),
            "a save made after the decision was recorded as this server's own work"
        );
    }

    fn api() -> ChangeOrigin {
        ChangeOrigin::Api {
            user: "dfisenko".into(),
        }
    }

    pub(super) fn command(name: &str, payload: Payload) -> Command {
        Command {
            id: id(name),
            origin: api(),
            revision: None,
            payload,
        }
    }

    pub(super) fn replace(path: &str, content: &str) -> Payload {
        Payload::ReplaceFile {
            path: PathBuf::from(path),
            content: content.to_string(),
        }
    }

    /// A command applied to a manager that publishes what it activates.
    ///
    /// The snapshot is built while validating, so what is published is what the
    /// files say rather than a second reading of them.
    #[test]
    fn an_applied_command_publishes_what_the_files_say() {
        let (_dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let manager = manager.with_live(Arc::clone(&live));
        assert_eq!(live.revision(), Live::NOTHING_PUBLISHED);

        manager
            .submit(
                command("c1", replace("server.toml", "max_retries = 7\n")),
                100,
            )
            .unwrap();

        let published = live.snapshot();
        assert_eq!(published.revision, 1);
        assert_eq!(
            published.server.max_retries(),
            7,
            "the published snapshot is not what the command wrote"
        );
    }

    /// `local_zones` in the committed files decides the zone set the server runs on.
    ///
    /// Both paths that build a set from a generation. A commit publishes what it validated, and a
    /// restart reads the generation again through [`Manager::snapshot_of`]. Review found the
    /// `load` test alone, which reads the editable checkout, so a `validate` that read the default
    /// here went unseen. Review then found the published snapshot alone, which a `snapshot_of`
    /// that built no zones at all still passed.
    #[test]
    fn local_zones_in_a_command_decides_the_published_zone_set() {
        let private = dns_proto::Name::from_text("5.0.0.10.in-addr.arpa").unwrap();
        let loopback = dns_proto::Name::from_text("db.localhost").unwrap();
        let (_dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let manager = manager.with_live(Arc::clone(&live));

        manager
            .submit(command("c1", replace("server.toml", "# nothing\n")), 100)
            .unwrap();
        let published = live.snapshot();
        assert!(
            published.zones.covering(&private).is_some(),
            "on by default"
        );
        assert!(published.zones.covering(&loopback).is_some());
        // The restart path, which reads the generation rather than what the commit published.
        let restarted = served_of(&manager, published.revision);
        assert!(
            restarted.zones.covering(&private).is_some(),
            "on by default"
        );
        assert!(restarted.zones.covering(&loopback).is_some());

        manager
            .submit(
                command("c2", replace("server.toml", "local_zones = false\n")),
                200,
            )
            .unwrap();
        let published = live.snapshot();
        assert!(
            published.zones.covering(&private).is_none(),
            "the reverse zones go upstream"
        );
        let restarted = served_of(&manager, published.revision);
        assert!(
            restarted.zones.covering(&private).is_none(),
            "a restart reads the setting too"
        );
        assert!(restarted.zones.covering(&loopback).is_some());
        // The special names of RFC 6761 stay, because no upstream holds a true answer for them.
        assert!(published.zones.covering(&loopback).is_some());
    }

    /// The write path refuses a `[[forward]]` for a name one of this server's own zones holds.
    ///
    /// One batch, because the zone and the setting have to arrive together or the first half is
    /// refused on its own. Review found the cross-file check tested through `load` and `check_set`
    /// alone: removing the call from this path left both of those green.
    #[test]
    fn a_forward_landing_in_a_zone_is_refused_by_the_write_path() {
        let (_dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let manager = manager.with_live(Arc::clone(&live));
        let records = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                       @ IN A 192.168.1.5\n";
        let zone = |suffix: &str| {
            Payload::Batch(vec![
                Payload::CreateFile {
                    path: PathBuf::from("zones/home/zone.toml"),
                    content: String::from("name = \"home.arpa\"\n"),
                },
                Payload::CreateFile {
                    path: PathBuf::from("zones/home/records.zone"),
                    content: String::from(records),
                },
                replace(
                    "server.toml",
                    &format!("[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.168.1.1\"]\n"),
                ),
            ])
        };

        let refused = manager
            .submit(command("c1", zone("iot.home.arpa")), 100)
            .expect_err("the zone holds every name under home.arpa");
        let said = refused.to_string();
        assert!(said.contains("forward[0].suffix"), "{said}");
        assert!(said.contains("home"), "{said} names the zone");
        assert_eq!(
            live.revision(),
            Live::NOTHING_PUBLISHED,
            "a refused command publishes nothing"
        );

        // The same batch with a suffix the zone says nothing about is applied.
        manager
            .submit(command("c2", zone("1.168.192.in-addr.arpa")), 200)
            .expect("a reverse suffix outside the zone");
        let published = live.snapshot();
        assert_eq!(published.server.forwards().len(), 1);

        // A cut at `iot` hands the names below it to another server, so the forward that was
        // refused above is applied.
        manager
            .submit(
                command(
                    "c3",
                    Payload::Batch(vec![
                        replace(
                            "zones/home/records.zone",
                            &format!("{records}iot IN NS ns.iot\nns.iot IN A 192.168.1.9\n"),
                        ),
                        replace(
                            "server.toml",
                            "[[forward]]\nsuffix = \"iot.home.arpa\"\nto = [\"192.168.1.1\"]\n",
                        ),
                    ]),
                ),
                300,
            )
            .expect("a forward at a cut of the zone");
        let published = live.snapshot();
        assert_eq!(
            published
                .server
                .forwards()
                .iter()
                .next()
                .map(|forward| forward.suffix().to_string()),
            Some(String::from("iot.home.arpa."))
        );
    }

    /// The write path serves a stub that learns its servers, from `zone.toml` alone, with its
    /// primaries. The refresh task learns the servers.
    #[test]
    fn a_learned_stub_is_served_by_the_write_path() {
        let (_dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let manager = manager.with_live(Arc::clone(&live));
        let stub = Payload::CreateFile {
            path: PathBuf::from("zones/lab/zone.toml"),
            content: String::from(
                "name = \"lab.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n",
            ),
        };
        manager
            .submit(command("c1", stub), 100)
            .expect("a learned stub");
        let published = live.snapshot();
        let primaries: Vec<std::net::SocketAddr> = published
            .stubs
            .iter()
            .filter_map(|stub| match stub.source() {
                zone::StubSource::Learned { primaries } => Some(primaries.clone()),
                zone::StubSource::Static(_) => None,
            })
            .flatten()
            .collect();
        assert_eq!(primaries, ["192.0.2.9:53".parse().unwrap()]);
    }

    /// The write path serves a static stub, and a restart reads it the same. It refuses a forward
    /// and a zone at the name of the stub, which would be a second answer for its names.
    #[test]
    fn a_static_stub_is_served_by_the_write_path() {
        let (_dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let manager = manager.with_live(Arc::clone(&live));
        let stub = Payload::Batch(vec![
            Payload::CreateFile {
                path: PathBuf::from("zones/lab/zone.toml"),
                content: String::from("name = \"lab.example\"\nkind = \"stub\"\n"),
            },
            Payload::CreateFile {
                path: PathBuf::from("zones/lab/records.zone"),
                content: String::from(
                    "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.9\n",
                ),
            },
        ]);
        manager
            .submit(command("c1", stub), 100)
            .expect("a static stub");
        let apex = dns_proto::Name::from_text("lab.example").unwrap();
        let apexes = |snapshot: &Snapshot| -> Vec<dns_proto::Name<'static>> {
            snapshot
                .stubs
                .iter()
                .map(|stub| stub.apex().clone())
                .collect()
        };
        let published = live.snapshot();
        assert_eq!(apexes(&published), std::slice::from_ref(&apex));
        assert_eq!(published.stub_rules.len(), 1);
        let restarted = served_of(&manager, published.revision);
        assert_eq!(apexes(&restarted), [apex]);
        assert_eq!(restarted.stub_rules, published.stub_rules);

        let forward = replace(
            "server.toml",
            "[[forward]]\nsuffix = \"lab.example\"\nto = [\"192.168.1.1\"]\n",
        );
        let refused = manager
            .submit(command("c2", forward), 200)
            .expect_err("a forward and a stub for one name");
        assert!(
            refused.to_string().contains("forward[0].suffix"),
            "{refused}"
        );
        let zone = Payload::Batch(vec![
            Payload::CreateFile {
                path: PathBuf::from("zones/records/zone.toml"),
                content: String::from("name = \"lab.example\"\n"),
            },
            Payload::CreateFile {
                path: PathBuf::from("zones/records/records.zone"),
                content: String::from(
                    "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                     ns IN A 192.0.2.9\n",
                ),
            },
        ]);
        let refused = manager
            .submit(command("c3", zone), 300)
            .expect_err("a zone and a stub for one name");
        assert!(
            refused.to_string().contains("the zone records"),
            "{refused}"
        );
        assert_eq!(
            live.revision(),
            published.revision,
            "a refusal publishes nothing"
        );
    }

    /// A preflight that refuses stops the change before anything moves.
    ///
    /// This is what a listener that cannot bind does. Nothing is staged, the
    /// pointer does not move, no snapshot is published, and the reason is in the
    /// audit log.
    #[test]
    fn a_preflight_that_fails_refuses_the_command_before_anything_moves() {
        let (_dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let manager = manager
            .with_live(Arc::clone(&live))
            .with_preflight(Box::new(|_snapshot| {
                Err("127.0.0.1:53 is held by something else".to_string())
            }));

        let error = manager
            .submit(command("c1", replace("server.toml", "# fine\n")), 100)
            .expect_err("the preflight refused it");
        assert!(
            error.to_string().contains("held by something else"),
            "{error}"
        );

        assert_eq!(manager.generations.current().unwrap(), None, "it activated");
        assert!(
            !manager.generations.directory(1).exists(),
            "a generation was staged for a change that was refused"
        );
        assert_eq!(live.revision(), Live::NOTHING_PUBLISHED, "it published");

        let audit = manager.control.audit(0, 10).unwrap();
        assert!(
            audit
                .iter()
                .any(|row| row.problem.as_deref().is_some_and(|p| p.contains("held"))),
            "the refusal is not in the audit log: {audit:?}"
        );
    }

    /// A root comes out of words only where it is a whole path: at their start or after a character
    /// that is not of a path, and before a `/`, their end, or such a character.
    #[test]
    fn a_root_comes_out_of_words_only_as_a_whole_path() {
        let root = "/srv/state";
        for (words, kept) in [
            (
                "/srv/state/blocklists/x.bin, refused",
                "blocklists/x.bin, refused",
            ),
            (
                "names /srv/state, which is not",
                "names the state root, which is not",
            ),
            ("names \"/srv/state\".", "names \"the state root\"."),
            ("ends at /srv/state", "ends at the state root"),
            (
                "/srv/state-old/cert.pem and /srv/states",
                "/srv/state-old/cert.pem and /srv/states",
            ),
            ("/x/srv/state/cert.pem", "/x/srv/state/cert.pem"),
            ("/srv/state/a and /srv/state", "a and the state root"),
            // Siblings whose names hold characters that a file name can hold.
            ("/srv/state+old/cert.pem", "/srv/state+old/cert.pem"),
            (
                "/srv/state@backup and /srv/state.old",
                "/srv/state@backup and /srv/state.old",
            ),
            ("(/srv/state:x)", "(/srv/state:x)"),
            // The root with a `/` at its end, alone.
            ("names /srv/state/, which", "names the state root, which"),
            ("names /srv/state/.", "names the state root."),
            // Doubled slashes in the words, and the rest kept as it is spelled.
            ("/srv//state/cert.pem", "cert.pem"),
            ("/srv/state//a//b.pem", "a//b.pem"),
            ("names //srv/state//, which", "names the state root, which"),
            // A root that repeats inside a longer path.
            (
                "/x/srv/state/srv/state/cert.pem",
                "/x/srv/state/srv/state/cert.pem",
            ),
            (
                "/srv/state+old/srv/state/cert.pem",
                "/srv/state+old/srv/state/cert.pem",
            ),
            // A `./` in the words is a step, as `Path::components` reads it, and a `..` or a name
            // that starts with `.` is a component.
            ("/srv/./state/cert.pem", "cert.pem"),
            ("/./srv/state/./a/./b.pem", "a/./b.pem"),
            ("/srv/state/.hidden", ".hidden"),
            ("/srv/../srv/state/c.pem", "/srv/../srv/state/c.pem"),
            ("/srv/.state/c.pem", "/srv/.state/c.pem"),
            ("/srv/state/../c.pem", "../c.pem"),
        ] {
            assert_eq!(
                unrooted(words, std::path::Path::new(root), "the state root"),
                kept,
                "{words}"
            );
        }
        // A root that is spelled with a `/` at its end, with one twice, or with a `.`, is the same
        // root.
        for spelled in [
            "/srv/state/",
            "/srv//state",
            "//srv/state//",
            "/srv/./state/.",
        ] {
            assert_eq!(
                unrooted(
                    "/srv//state/cert.pem and /srv/state",
                    std::path::Path::new(spelled),
                    "the state root"
                ),
                "cert.pem and the state root",
                "{spelled}"
            );
        }
        assert_eq!(
            unrooted("/srv/x", std::path::Path::new("/"), "the root"),
            "/srv/x"
        );
        // A `..` of the root is a component, so the root `/srv/../state` is not `/srv/state`.
        assert_eq!(
            unrooted(
                "/srv/state/a.pem and /srv/../state/b.pem",
                std::path::Path::new("/srv/../state"),
                "the state root"
            ),
            "/srv/state/a.pem and b.pem"
        );
        // A relative root, as a flag can give it, starts with no `/`, and an absolute path or a
        // longer name that holds it stays.
        for (spelled, words, kept) in [
            (
                "./data",
                "./data/cert.pem, /x/./data/a, ./data",
                "cert.pem, /x/./data/a, the state root",
            ),
            (
                "data",
                "data/cert.pem /data/b metadata/c",
                "cert.pem /data/b metadata/c",
            ),
            ("./data", "././data/./cert.pem", "cert.pem"),
        ] {
            assert_eq!(
                unrooted(words, std::path::Path::new(spelled), "the state root"),
                kept,
                "{spelled}"
            );
        }
    }

    /// A root that the roots spell with doubled slashes comes out of the stored words of a
    /// refusal that names a file under it with doubled slashes too. Break:
    /// compare the root as it is spelled.
    #[test]
    fn a_root_spelled_with_doubled_slashes_comes_out_of_the_stored_words() {
        let dir = tempfile::tempdir().unwrap();
        let doubled = |name: &str| Decided {
            path: PathBuf::from(format!("{}//{name}", dir.path().display())),
            source: Source::Flag,
        };
        let roots = Roots {
            config: doubled("config"),
            state: doubled("state"),
            runtime: doubled("run"),
        };
        crate::prepare(&roots).unwrap();
        let certificate = format!("{}/cert.pem", roots.state.path.display());
        assert!(certificate.contains("//state/cert.pem"), "{certificate}");
        let words = format!("the certificate file {certificate} does not read");
        let manager = ConfigManager::open(&roots)
            .unwrap()
            .with_preflight(Box::new(move |snapshot| {
                match snapshot.server.max_retries() == 7 {
                    true => Err(words.clone()),
                    false => Ok(()),
                }
            }));
        manager.adopt(100).unwrap();
        manager
            .submit(
                command("doubled", replace("server.toml", "max_retries = 7\n")),
                200,
            )
            .expect_err("the check refuses it");
        let Some(CommandError::AlreadyFailed { problem, .. }) =
            manager.repeat_of(&id("doubled")).unwrap()
        else {
            panic!("a refusal");
        };
        assert_eq!(
            problem,
            "configuration, setting configuration: the certificate file cert.pem does not read"
        );
    }

    /// The scan of the words grows with their length and no faster, so a refusal that names a path
    /// with a long run of `/` does not stall the submission that records it.
    /// Break: read the root at each byte before the start of a token is checked.
    #[test]
    fn the_scan_of_the_words_grows_linearly_with_a_run_of_slashes() {
        let root = std::path::Path::new("/srv/state");
        // A run of `/` that no root follows stays, and a run of `/./` before the root is one step.
        let shapes = [("/", "", ""), ("/./", "srv/state/", "names cert.pem")];
        for (run, then, stored) in shapes {
            let mut before: Option<usize> = None;
            for length in [1_000, 10_000, 100_000] {
                let words = format!("names {}{then}cert.pem", run.repeat(length));
                let (kept, work) = unrooted_counting(&words, root, "the state root");
                assert!(work <= 4 * words.len(), "{length}: {work} steps");
                if let Some(before) = before {
                    assert!(work <= 11 * before, "{length}: {work} after {before}");
                }
                before = Some(work);
                match stored.is_empty() {
                    true => assert_eq!(kept, words, "{length}"),
                    false => assert_eq!(kept, stored, "{length}"),
                }
            }
        }
    }

    /// A root that the roots spell with a `.` in it comes out of the stored words of a refusal that
    /// names a file under it with the same `.`. Break: read a `./` of the words
    /// as a component.
    #[test]
    fn a_root_spelled_with_a_dot_comes_out_of_the_stored_words() {
        let dir = tempfile::tempdir().unwrap();
        let dotted = |name: &str| Decided {
            path: PathBuf::from(format!("{}/./{name}", dir.path().display())),
            source: Source::Flag,
        };
        let roots = Roots {
            config: dotted("config"),
            state: dotted("state"),
            runtime: dotted("run"),
        };
        crate::prepare(&roots).unwrap();
        let certificate = format!("{}/cert.pem", roots.state.path.display());
        assert!(certificate.contains("/./state/cert.pem"), "{certificate}");
        let words = format!("the certificate file {certificate} does not read");
        let manager = ConfigManager::open(&roots)
            .unwrap()
            .with_preflight(Box::new(move |snapshot| {
                match snapshot.server.max_retries() == 7 {
                    true => Err(words.clone()),
                    false => Ok(()),
                }
            }));
        manager.adopt(100).unwrap();
        manager
            .submit(
                command("dotted", replace("server.toml", "max_retries = 7\n")),
                200,
            )
            .expect_err("the check refuses it");
        let Some(CommandError::AlreadyFailed { problem, .. }) =
            manager.repeat_of(&id("dotted")).unwrap()
        else {
            panic!("a refusal");
        };
        assert_eq!(
            problem,
            "configuration, setting configuration: the certificate file cert.pem does not read"
        );
    }

    /// A root that the roots spell with a `/` at its end comes out of the stored words of a
    /// refusal of a file under it as well. Break: match the root as it is spelled.
    #[test]
    fn a_root_spelled_with_a_slash_at_its_end_comes_out_of_the_stored_words() {
        let dir = tempfile::tempdir().unwrap();
        let spelled = |name: &str| Decided {
            path: PathBuf::from(format!("{}/", dir.path().join(name).display())),
            source: Source::Flag,
        };
        let roots = Roots {
            config: spelled("config"),
            state: spelled("state"),
            runtime: spelled("run"),
        };
        crate::prepare(&roots).unwrap();
        let certificate = format!("{}cert.pem", roots.state.path.display());
        let words = format!("the certificate file {certificate} does not read");
        let manager = ConfigManager::open(&roots)
            .unwrap()
            .with_preflight(Box::new(move |snapshot| {
                match snapshot.server.max_retries() == 7 {
                    true => Err(words.clone()),
                    false => Ok(()),
                }
            }));
        manager.adopt(100).unwrap();
        manager
            .submit(
                command("slashed", replace("server.toml", "max_retries = 7\n")),
                200,
            )
            .expect_err("the check refuses it");
        let Some(CommandError::AlreadyFailed { problem, .. }) =
            manager.repeat_of(&id("slashed")).unwrap()
        else {
            panic!("a refusal");
        };
        assert_eq!(
            problem,
            "configuration, setting configuration: the certificate file cert.pem does not read"
        );
        assert!(
            !problem.contains(&dir.path().display().to_string()),
            "{problem}"
        );
    }

    /// The words that the ledger keeps of a refused change name no root of the server, so a keyed
    /// repeat after the data directory moved names no old path (decisions 534 and 539, review
    /// LD-F-003). A refusal of the check keeps its own words under the file `configuration`, so the
    /// history keeps the reason, and each root that those words name alone becomes its name, while
    /// a sibling of a root stays. A refusal of a file names it inside the config
    /// root. Breaks: record `error.to_string()`; take out `<root>/` alone.
    #[test]
    fn the_stored_words_of_a_refusal_name_no_root_after_the_data_moves() {
        let dir = tempfile::tempdir().unwrap();
        let before = dir.path().join("before");
        std::fs::create_dir_all(&before).unwrap();
        let roots = roots_of_path(&before);
        crate::prepare(&roots).unwrap();
        // The words of the check of the binary for certificate settings that name each root
        // itself, and a sibling of a root, as `tadoru/src/certificates.rs` words them.
        let named = [
            roots.config.path.display().to_string(),
            roots.state.path.display().to_string(),
            roots.runtime.path.display().to_string(),
        ];
        let sibling = format!("{}+old/cert.pem and {}@backup", named[1], named[2]);
        let rooted = format!(
            "node.toml: tls_certificate_file names {}, which is not a regular file; \
             tls_private_key_file names {}, which is not a regular file; acme names {}; \
             tls_ca_file names {sibling}",
            named[0], named[1], named[2]
        );
        {
            let words = rooted.clone();
            let manager = ConfigManager::open(&roots)
                .unwrap()
                .with_preflight(Box::new(move |snapshot| {
                    match snapshot.server.max_retries() {
                        7 => Err(String::from(
                            "the certificate file /etc/tadoru/cert.pem does not read",
                        )),
                        8 => Err(words.clone()),
                        _ => Ok(()),
                    }
                }));
            manager.adopt(100).unwrap();
            manager
                .submit(
                    command("checked", replace("server.toml", "max_retries = 7\n")),
                    200,
                )
                .expect_err("the check refuses it");
            manager
                .submit(
                    command("rooted", replace("server.toml", "max_retries = 8\n")),
                    250,
                )
                .expect_err("the check refuses it");
            manager
                .submit(
                    command(
                        "grouped",
                        replace(
                            crate::clients::FILE,
                            "[[group]]\nname = \"kids\"\nsources = [\"nothing\"]\n",
                        ),
                    ),
                    300,
                )
                .expect_err("no source is called nothing");
        }
        let after = dir.path().join("after");
        std::fs::rename(&before, &after).unwrap();
        let manager = ConfigManager::open(&roots_of_path(&after)).unwrap();
        let stored = |name: &str| match manager.repeat_of(&id(name)).unwrap() {
            Some(CommandError::AlreadyFailed { problem, .. }) => problem,
            other => panic!("a refusal, and not {other:?}"),
        };
        let checked = stored("checked");
        assert_eq!(
            checked,
            "configuration, setting configuration: the certificate file /etc/tadoru/cert.pem does \
             not read"
        );
        let grouped = stored("grouped");
        assert!(
            grouped.starts_with("clients.toml, setting group.kids.sources:"),
            "{grouped}"
        );
        // Each root that the words name alone becomes its name, and the sibling of a root stays
        // whole.
        let kept = stored("rooted");
        assert_eq!(
            kept,
            format!(
                "configuration, setting configuration: node.toml: tls_certificate_file names the \
                 config root, which is not a regular file; tls_private_key_file names the state \
                 root, which is not a regular file; acme names the runtime root; tls_ca_file names \
                 {sibling}"
            )
        );
        for words in [&checked, &grouped] {
            assert!(!words.contains(&before.display().to_string()), "{words}");
            assert!(
                !words.contains(&dir.path().display().to_string()),
                "{words}"
            );
        }
    }

    /// A command that writes an `until` more than a week ahead is refused before anything moves.
    /// The adopt of a start takes an entry that ended, and an edit of another setting beside it is
    /// not refused. A rollback is not refused either, although the entry it restores ended. While
    /// the gate does not trust the clock, a new entry is refused.
    #[test]
    fn the_write_path_holds_a_negative_anchor_to_a_week() {
        use std::time::{Duration, Instant, UNIX_EPOCH};
        use tadoru_core::ClockGate;
        let now: i64 = 1_790_877_600;
        let entry = |suffix: &str, until: &str| {
            format!("[[negative_trust_anchor]]\nsuffix = \"{suffix}\"\nuntil = {until}\n")
        };
        let ended = entry("old.example", "2026-09-30T18:00:00Z");
        let fresh = entry("x.example", "2026-10-01T19:00:00Z");
        let far = entry("x.example", "2026-10-09T18:00:00Z");

        let (_dir, manager) = manager();
        let trusted = ClockGate::new(UNIX_EPOCH, Instant::now(), Duration::ZERO);
        let manager = manager.with_clock(Arc::new(trusted));
        std::fs::write(manager.roots.config.path.join("server.toml"), &ended).unwrap();
        assert!(manager.adopt(now).unwrap().is_some(), "a start takes it");
        let other = format!("max_retries = 7\n{ended}");
        manager
            .submit(command("c1", replace("server.toml", &other)), now)
            .expect("an entry that ended and did not change refuses nothing");

        let running = manager.generations.current().unwrap();
        let error = manager
            .submit(
                command("c2", replace("server.toml", &format!("{ended}{far}"))),
                now,
            )
            .expect_err("more than a week ahead");
        assert!(error.to_string().contains("at most 7 days"), "{error}");
        assert_eq!(manager.generations.current().unwrap(), running, "it moved");

        let with = manager
            .submit(
                command("c3", replace("server.toml", &format!("{ended}{fresh}"))),
                now,
            )
            .expect("an hour ahead");
        manager
            .submit(command("c4", replace("server.toml", &ended)), now)
            .unwrap();
        let rollback = Payload::Rollback { to: with.revision };
        manager
            .submit(command("c5", rollback), now + 7_200)
            .expect("a rollback restores an entry that ended");

        let (_other, manager) = self::manager();
        let untrusted = ClockGate::new(UNIX_EPOCH, Instant::now(), Duration::from_secs(3_600));
        let manager = manager.with_clock(Arc::new(untrusted));
        let error = manager
            .submit(command("c1", replace("server.toml", &fresh)), now)
            .expect_err("an untrusted clock");
        assert!(error.to_string().contains("is unconfirmed"), "{error}");
    }

    /// The preflight sees the revision it is being asked to bind for.
    ///
    /// The reconciler that binds has to match sockets to the revision it will
    /// serve, so a preflight without the number could bind for one generation
    /// and serve under another.
    #[test]
    fn the_preflight_sees_the_snapshot_it_will_serve() {
        let (_dir, manager) = manager();
        let seen: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let manager = manager.with_preflight(Box::new(move |snapshot| {
            if let Ok(mut seen) = recorder.lock() {
                seen.push(snapshot.revision);
            }
            Ok(())
        }));

        manager
            .submit(command("c1", replace("server.toml", "# one\n")), 100)
            .unwrap();
        manager
            .submit(command("c2", replace("server.toml", "# two\n")), 200)
            .unwrap();

        assert_eq!(*seen.lock().unwrap(), vec![1, 2]);
    }

    /// The hook of `with_check` sees the snapshot that `judge` gives, and a save never calls it.
    /// The first two steps of a save write nothing: no row, no revision, no generation, and the
    /// pointer stays. A refusal of the hook reads as a
    /// refusal of the preflight.
    #[test]
    fn a_check_hook_sees_the_judged_set_and_a_save_never_calls_it() {
        let (_dir, manager) = manager();
        let checked: Arc<Mutex<Vec<(u64, usize)>>> = Arc::new(Mutex::new(Vec::new()));
        let preflights = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (recorder, counter, refusing) = (
            Arc::clone(&checked),
            Arc::clone(&preflights),
            Arc::clone(&refuse),
        );
        let manager = manager
            .with_preflight(Box::new(move |_snapshot| {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }))
            .with_check(Box::new(move |snapshot| {
                if let Ok(mut checked) = recorder.lock() {
                    checked.push((snapshot.revision, snapshot.server.max_retries()));
                }
                if refusing.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err("the certificate does not read".to_string());
                }
                Ok(())
            }));
        let set = |value: &str| Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: "max_retries".into(),
            value: value.into(),
        };
        manager.submit(command("c1", set("4")), 100).unwrap();
        assert_eq!(
            preflights.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the save ran no preflight"
        );
        assert!(checked.lock().unwrap().is_empty(), "the save ran the check");

        let dry = command("c2", set("5"));
        let judged = {
            let _held = manager.hold_applying().unwrap();
            let current = manager.generations.current().unwrap();
            assert_eq!(current, Some(1));
            let mut next = manager.next_set(&dry, current, 200).unwrap();
            let judged = manager
                .judge(&dry, 2, current, &mut next, 200, Run::Dry)
                .unwrap();
            manager.check_judged(&judged).unwrap();
            judged
        };
        assert_eq!(*checked.lock().unwrap(), vec![(2, 5)]);
        assert_eq!(judged.snapshot.revision, 2);
        assert_eq!(judged.snapshot.server.max_retries(), 5);
        assert_eq!(manager.generations.current().unwrap(), Some(1));
        assert!(!manager.generations.directory(2).exists(), "it staged");
        assert!(
            manager.control.get(&id("c2")).unwrap().is_none(),
            "it recorded"
        );
        assert!(running(&manager, "server.toml").contains("max_retries = 4"));
        assert_eq!(preflights.load(std::sync::atomic::Ordering::SeqCst), 1);

        refuse.store(true, std::sync::atomic::Ordering::SeqCst);
        let error = manager
            .check_judged(&judged)
            .expect_err("the check refused");
        match error {
            CommandError::Invalid(error) => {
                let text = error.to_string();
                assert!(text.contains("configuration"), "{text}");
                assert!(text.contains("the certificate does not read"), "{text}");
            }
            other => panic!("not a refusal of the configuration: {other:?}"),
        }
        // The next revision is still 2: the steps took no number.
        let applied = manager.submit(command("c3", set("6")), 300).unwrap();
        assert_eq!(applied.revision, 2);
    }

    /// A setting changed through `Set` keeps the comments and the layout around
    /// it, which is the whole reason the write path has `Set` and not only
    /// `ReplaceFile`.
    #[test]
    fn setting_one_value_keeps_the_rest_of_the_file() {
        let (_dir, manager) = manager();
        let written = "# what this file is for\n\n# max_retries = 2\nlatency_alpha = 20\n";
        manager
            .submit(command("c1", replace("server.toml", written)), 100)
            .unwrap();

        manager
            .submit(
                command(
                    "c2",
                    Payload::Set {
                        path: PathBuf::from("server.toml"),
                        setting: "latency_alpha".into(),
                        value: "35".into(),
                    },
                ),
                200,
            )
            .unwrap();

        let after = running(&manager, "server.toml");
        assert!(after.contains("# what this file is for"), "{after}");
        assert!(after.contains("# max_retries = 2"), "{after}");
        assert!(after.contains("latency_alpha = 35"), "{after}");
        assert!(!after.contains("latency_alpha = 20"), "{after}");
    }

    /// A setting that is not in the file yet is added, which is what "set it"
    /// means for a file whose defaults are all commented out.
    #[test]
    fn setting_a_value_that_is_not_there_adds_it() {
        let (_dir, manager) = manager();
        manager
            .submit(
                command(
                    "c1",
                    Payload::Set {
                        path: PathBuf::from("server.toml"),
                        setting: "max_retries".into(),
                        value: "4".into(),
                    },
                ),
                100,
            )
            .unwrap();

        assert!(running(&manager, "server.toml").contains("max_retries = 4"));
    }

    /// A value that is not TOML, and a value the file refuses, are both refused
    /// before anything is written.
    #[test]
    fn a_value_the_file_cannot_hold_is_refused() {
        let (_dir, manager) = manager();
        let set = |name: &str, setting: &str, value: &str| {
            manager.submit(
                command(
                    name,
                    Payload::Set {
                        path: PathBuf::from("server.toml"),
                        setting: setting.into(),
                        value: value.into(),
                    },
                ),
                100,
            )
        };

        let error = set("c1", "max_retries", "not a value").expect_err("that is not TOML");
        assert!(error.to_string().contains("max_retries"), "{error}");

        let error = set("c2", "max_retries", "900").expect_err("900 is outside the range");
        assert!(error.to_string().contains("max_retries"), "{error}");
        assert_eq!(
            manager.generations.current().unwrap(),
            None,
            "a refused setting became a revision"
        );
    }

    /// What is in the running generation, as text.
    /// `tadoru config show` reads `forwarder_timeout_ms` and `forwarder_retries` as the value a
    /// forwarder takes, in text and in JSON, through each step of their life: absent, after a
    /// change of the setting they fall back to, set, and taken out with the `null` of a PATCH.
    /// Review found `show` calling them no such setting where the file names none.
    /// Breaks: drop the case of each key in `setting_value_of`, and the first read is refused.
    #[test]
    fn show_reads_the_wait_and_the_retries_of_a_forwarder_through_their_life() {
        let (_dir, manager) = manager();
        let shown = |manager: &ConfigManager| {
            let text = running(manager, "server.toml");
            ["forwarder_timeout_ms", "forwarder_retries"].map(|key| {
                let printed = crate::setting_of("server.toml", &text, key).unwrap();
                let value = crate::setting_value_of("server.toml", &text, key).unwrap();
                let json = serde_json::to_string(&value).unwrap();
                assert_eq!(printed, json, "{key}: the two readers differ");
                printed
            })
        };
        let set = |name: &str, setting: &str, value: &str| {
            command(
                name,
                Payload::Set {
                    path: PathBuf::from("server.toml"),
                    setting: setting.into(),
                    value: value.into(),
                },
            )
        };
        manager
            .submit(command("c1", replace("server.toml", "# mine\n")), 100)
            .unwrap();
        assert_eq!(shown(&manager), ["2000", "2"]);
        manager
            .submit(set("c2", "upstream_timeout_ms", "1500"), 200)
            .unwrap();
        manager.submit(set("c3", "max_retries", "4"), 300).unwrap();
        assert_eq!(shown(&manager), ["1500", "4"]);
        manager
            .submit(set("c4", "forwarder_timeout_ms", "700"), 400)
            .unwrap();
        manager
            .submit(set("c5", "forwarder_retries", "0"), 500)
            .unwrap();
        assert_eq!(shown(&manager), ["700", "0"]);
        for (name, setting) in [("c6", "forwarder_timeout_ms"), ("c7", "forwarder_retries")] {
            let unset = Payload::Unset {
                path: PathBuf::from("server.toml"),
                setting: setting.into(),
            };
            manager.submit(command(name, unset), 600).unwrap();
        }
        let text = running(&manager, "server.toml");
        assert!(!text.contains("forwarder_"), "{text}");
        assert_eq!(shown(&manager), ["1500", "4"]);
    }

    /// A PATCH of `resolution_deadline_ms` alone is refused where a `forwarder_timeout_ms` that the
    /// file holds would outlive it, and the refusal names `forwarder_timeout_ms`. The revision does
    /// not move. Its control: the same change passes once the wait fits.
    #[test]
    fn a_shorter_deadline_alone_is_refused_for_the_wait_of_a_forwarder() {
        let (_dir, manager) = manager();
        let written = "upstream_timeout_ms = 500\nforwarder_timeout_ms = 2000\n";
        manager
            .submit(command("c1", replace("server.toml", written)), 100)
            .unwrap();
        let deadline = |name: &str| {
            command(
                name,
                Payload::Set {
                    path: PathBuf::from("server.toml"),
                    setting: "resolution_deadline_ms".into(),
                    value: "1000".into(),
                },
            )
        };
        match manager.submit(deadline("c2"), 200) {
            Err(CommandError::Invalid(error)) => {
                assert_eq!(
                    error.setting.as_deref(),
                    Some("forwarder_timeout_ms"),
                    "{error}"
                );
                let text = error.to_string();
                assert!(text.contains("resolution_deadline_ms"), "{text}");
                assert!(text.contains("1000"), "{text}");
            }
            other => panic!("not a refusal of forwarder_timeout_ms: {other:?}"),
        }
        assert_eq!(manager.generations.current().unwrap(), Some(1));
        let fits = Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: "forwarder_timeout_ms".into(),
            value: "800".into(),
        };
        manager.submit(command("c3", fits), 300).unwrap();
        manager.submit(deadline("c4"), 400).unwrap();
        let text = running(&manager, "server.toml");
        assert!(text.contains("resolution_deadline_ms = 1000"), "{text}");
    }

    fn running(manager: &ConfigManager, path: &str) -> String {
        let revision = manager.generations.current().unwrap().expect("a revision");
        let file = manager.generations.directory(revision).join(path);
        std::fs::read_to_string(file).unwrap()
    }

    #[test]
    fn a_command_becomes_a_revision() {
        let (_dir, manager) = manager();
        let applied = manager
            .submit(command("c1", replace("server.toml", "# mine\n")), 100)
            .unwrap();

        assert_eq!(applied.revision, 1);
        assert_eq!(manager.generations.current().unwrap(), Some(1));
        assert_eq!(running(&manager, "server.toml"), "# mine\n");
        // And the file it did not touch is still there, because a generation
        // is the whole file set.
        assert!(running(&manager, "node.toml").contains("listen"));
    }

    #[test]
    fn commands_apply_in_order_and_the_log_shows_it() {
        let (_dir, manager) = manager();
        for n in 1..=3 {
            manager
                .submit(
                    command(
                        &format!("c{n}"),
                        replace("server.toml", &format!("# {n}\n")),
                    ),
                    100 + n,
                )
                .unwrap();
        }

        assert_eq!(manager.generations.current().unwrap(), Some(3));
        assert_eq!(running(&manager, "server.toml"), "# 3\n");

        let audit = manager.control.audit(0, 100).unwrap();
        let revisions: Vec<u64> = audit.iter().filter_map(|row| row.revision).collect();
        assert_eq!(revisions, vec![3, 2, 1], "the log is not newest first");
        assert!(audit.iter().all(|row| row.state == CommandState::Activated));
    }

    /// A start checks the generation the pointer names against what was recorded for
    /// it, and a mismatch is a refusal rather than a fallback. Serving an ancestor
    /// instead left the pointer naming one revision and the server running another, so
    /// "what is current" had two answers. Found by review, twice: the check was missing
    /// first, and the fallback was wrong second.
    #[test]
    fn a_damaged_running_generation_stops_the_start() {
        let (_dir, manager) = manager();
        for n in 1..=2 {
            manager
                .submit(
                    command(
                        &format!("c{n}"),
                        replace("server.toml", &format!("# {n}\n")),
                    ),
                    100 + n,
                )
                .unwrap();
        }
        assert_eq!(manager.verified_current().unwrap(), Some(2));

        // One byte of the running generation, changed behind the server's back.
        let damaged = manager.generations.directory(2).join("server.toml");
        std::fs::write(&damaged, "# not what was recorded\n").unwrap();

        let refused = manager
            .verified_current()
            .expect_err("it served damage as configuration");
        assert!(
            refused
                .to_string()
                .contains("does not match what was recorded"),
            "{refused}"
        );
        assert!(refused.to_string().contains("Roll back"), "{refused}");
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(2),
            "the check moved the pointer"
        );
    }

    /// A file added to the running generation stops the start as well. Checking every
    /// recorded file says nothing about what else is in the directory, and the loader
    /// reads the whole directory, so an unrecorded file could become configuration that
    /// no command adopted. Found by review.
    #[test]
    fn a_file_nobody_recorded_stops_the_start() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# mine\n")), 100)
            .unwrap();
        std::fs::write(
            manager.generations.directory(1).join("blocking.toml"),
            "# a file no command applied\n",
        )
        .unwrap();

        let refused = manager
            .verified_current()
            .expect_err("it served a file nobody recorded");
        assert!(refused.to_string().contains("blocking.toml"), "{refused}");
    }

    /// A record has to be about the revision it is filed under. Two revisions holding
    /// the same content make revision 1's record verify against revision 2's directory,
    /// so without the check a start would verify one generation and serve another.
    /// Found by review.
    #[cfg(debug_assertions)]
    #[test]
    fn a_record_about_another_revision_says_nothing_about_this_one() {
        let (_dir, manager) = manager();
        // Two revisions with one content, which takes three commands now: the same
        // content twice in a row is not a change and makes no second revision.
        for (n, text) in [(1, "# same\n"), (2, "# other\n"), (3, "# same\n")] {
            manager
                .submit(
                    command(&format!("c{n}"), replace("server.toml", text)),
                    100 + n,
                )
                .unwrap();
        }
        let first = manager
            .control
            .by_revision(1)
            .unwrap()
            .expect("revision 1 is in the log")
            .generation
            .expect("it recorded what it staged");

        // Revision 3's row, carrying revision 1's manifest. The two hold the same
        // content, so the manifest matches the directory and only the revision it is
        // filed under says otherwise.
        manager.control.stage_again_for_tests(&id("c3"), &first);

        let refused = manager
            .verified_current()
            .expect_err("it verified another revision's manifest");
        assert!(
            refused.to_string().contains("no record of revision 3"),
            "{refused}"
        );
    }

    /// A command is refused while the running generation does not match its record.
    /// Copying damage forward and giving it a fresh manifest is how corruption becomes
    /// history. Found by review.
    #[test]
    fn a_command_is_refused_on_top_of_a_damaged_generation() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# mine\n")), 100)
            .unwrap();
        std::fs::write(
            manager.generations.directory(1).join("server.toml"),
            "# not what was recorded\n",
        )
        .unwrap();

        let refused = manager
            .submit(command("c2", replace("server.toml", "# next\n")), 200)
            .expect_err("the base does not verify");
        assert!(
            refused
                .to_string()
                .contains("does not match what was recorded"),
            "{refused}"
        );
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(1),
            "the refused command left a revision behind"
        );
    }

    /// A rollback is the way out of that state, so it is not refused with it. Its
    /// content comes from a generation that verifies, not from the damaged one.
    #[test]
    fn a_rollback_is_the_way_off_a_damaged_generation() {
        let (_dir, manager) = manager();
        for (id, text) in [("c1", "# the first\n"), ("c2", "# the second\n")] {
            manager
                .submit(command(id, replace("server.toml", text)), 100)
                .unwrap();
        }
        std::fs::write(
            manager.generations.directory(2).join("server.toml"),
            "# not what was recorded\n",
        )
        .unwrap();

        let applied = manager
            .submit(command("c3", Payload::Rollback { to: 1 }), 300)
            .expect("a rollback reads revision 1, which verifies");
        assert_eq!(applied.revision, 3);
        assert_eq!(running(&manager, "server.toml"), "# the first\n");
        assert_eq!(
            manager.verified_current().unwrap(),
            Some(3),
            "the rollback left a head that does not verify"
        );
    }

    /// A rollback works when the running generation's directory is gone, not only when
    /// its files disagree with the record. It is the recovery path, so it must not read
    /// what it recovers from. Found by review.
    #[test]
    fn a_rollback_works_with_the_running_directory_gone() {
        let (_dir, manager) = manager();
        for (id, text) in [("c1", "# the first\n"), ("c2", "# the second\n")] {
            manager
                .submit(command(id, replace("server.toml", text)), 100)
                .unwrap();
        }
        std::fs::remove_dir_all(manager.generations.directory(2)).unwrap();

        let applied = manager
            .submit(command("c3", Payload::Rollback { to: 1 }), 300)
            .expect("a rollback reads revision 1 and its own record");
        assert_eq!(applied.revision, 3);
        assert_eq!(running(&manager, "server.toml"), "# the first\n");
        assert_eq!(manager.verified_current().unwrap(), Some(3));
    }

    /// The problem of a refused rollback, where it is the refusal of a target.
    fn refused_target(error: CommandError) -> ConfigError {
        match error {
            CommandError::Invalid(invalid) => invalid,
            other => panic!("not the refusal of a target: {other:?}"),
        }
    }

    /// A command that fails after its stage, with a pointer that cannot be written, leaves a row
    /// that says `failed` beside a record and a directory. A rollback to it is refused, and nothing
    /// moves. Control: an applied revision of the same content rolls
    /// back, and so does the same row once it says `received`, so the state alone decides.
    #[test]
    fn a_rollback_to_a_revision_that_failed_is_refused() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();
        let store = manager
            .generations
            .directory(1)
            .parent()
            .unwrap()
            .to_owned();
        drop(manager);
        // The preflight runs before the stage. Armed, it puts a directory where the pointer is,
        // so the stage goes through and the write of the pointer fails.
        let armed = Arc::new(AtomicBool::new(false));
        let arm = Arc::clone(&armed);
        let pointer = store.join("current");
        let manager = ConfigManager::open(&roots_of(&dir))
            .unwrap()
            .with_preflight(Box::new(move |_snapshot| {
                if arm.swap(false, Ordering::SeqCst) {
                    std::fs::remove_file(&pointer).unwrap();
                    std::fs::create_dir_all(pointer.join("in-the-way")).unwrap();
                }
                Ok(())
            }));
        armed.store(true, Ordering::SeqCst);
        manager
            .submit(command("c2", replace("server.toml", "# second\n")), 200)
            .expect_err("the pointer cannot be written");
        std::fs::remove_dir_all(store.join("current")).unwrap();
        std::fs::write(store.join("current"), "1\n").unwrap();
        let row = manager.control.by_revision(2).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
        assert!(row.generation.is_some(), "the stage recorded it");
        assert!(
            manager.generations.directory(2).is_dir(),
            "the stage kept it"
        );

        let error = manager
            .submit(command("back", Payload::Rollback { to: 2 }), 300)
            .expect_err("revision 2 failed");
        let refused = refused_target(error);
        assert_eq!(
            refused.problem,
            "revision 2 failed, so a rollback cannot reach it"
        );
        assert_eq!(
            refused.file,
            Path::new("generations/2"),
            "relative to the state root"
        );
        assert_eq!(refused.setting.as_deref(), Some("payload"));
        assert_eq!(manager.generations.current().unwrap(), Some(1));
        assert_eq!(running(&manager, "server.toml"), "# first\n");

        // Control: the same content, applied, rolls back.
        let applied = manager
            .submit(command("c4", replace("server.toml", "# second\n")), 400)
            .unwrap();
        manager
            .submit(command("c5", replace("server.toml", "# third\n")), 500)
            .unwrap();
        manager
            .submit(
                command(
                    "back-4",
                    Payload::Rollback {
                        to: applied.revision,
                    },
                ),
                600,
            )
            .expect("an applied revision rolls back");
        assert_eq!(running(&manager, "server.toml"), "# second\n");

        // Control: the row of revision 2 at `received`, with its record, rolls back.
        manager
            .control
            .set_state(&id("c2"), CommandState::Received, None, 700)
            .unwrap();
        manager
            .submit(command("c8", replace("server.toml", "# fourth\n")), 700)
            .unwrap();
        manager
            .submit(command("back-2", Payload::Rollback { to: 2 }), 800)
            .expect("a row that does not say failed is read as before");
        assert_eq!(running(&manager, "server.toml"), "# second\n");
    }

    /// A change refused before its stage has a row and no record. A rollback to it says that it
    /// failed, not that the log holds no such revision: its row is there.
    #[test]
    fn a_rollback_to_a_change_refused_before_its_stage_says_it_failed() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();
        manager
            .submit(command("c2", replace("nothing.toml", "x")), 200)
            .expect_err("there is no such file");
        let row = manager.control.by_revision(2).unwrap().unwrap();
        assert_eq!((row.state, row.generation), (CommandState::Failed, None));
        let error = manager
            .submit(command("back", Payload::Rollback { to: 2 }), 300)
            .expect_err("revision 2 failed");
        assert_eq!(
            refused_target(error).problem,
            "revision 2 failed, so a rollback cannot reach it"
        );
        // Control: a revision with no row at all keeps its own words.
        let error = manager
            .submit(command("back-9", Payload::Rollback { to: 9 }), 400)
            .expect_err("there is no revision 9");
        assert!(
            refused_target(error)
                .problem
                .contains("no revision 9 in the command log"),
            "control"
        );
    }

    /// A change that took a number, staged, and was refused.
    ///
    /// A number is allocated before a change is staged, so a refusal past the staging
    /// step leaves a numbered directory nothing ran. That is what used to crowd the
    /// ancestors a rollback needs out of the store.
    fn refused_stage(manager: &ConfigManager, name: &str) -> u64 {
        let refused = id(name);
        let files = manager.files_in(&manager.roots.config.path).unwrap();
        let state::Outcome::Recorded(revision) = manager
            .control
            .record(&refused, &api(), "refused", 100)
            .unwrap()
        else {
            panic!("a fresh identifier is recorded");
        };
        // The parent a refused command records is whatever is running, which is not
        // the number below its own when the change before it was refused as well.
        let parent = manager.generations.current().unwrap();
        manager
            .generations
            .stage(revision, parent, &files, Vec::new())
            .unwrap();
        manager
            .control
            .set_state(&refused, CommandState::Failed, Some("refused"), 100)
            .unwrap();
        revision
    }

    /// Three changes that were applied, and `refusals` that were not.
    fn ran_and_refused(refusals: usize) -> (tempfile::TempDir, ConfigManager) {
        let (dir, manager) = manager();
        for n in 1..=3 {
            manager
                .submit(
                    command(
                        &format!("c{n}"),
                        replace("server.toml", &format!("# {n}\n")),
                    ),
                    100 + n,
                )
                .unwrap();
        }
        for n in 1..=refusals {
            refused_stage(&manager, &format!("r{n}"));
        }
        (dir, manager)
    }

    /// Pruning keeps the revisions the server ran, not the newest numbers.
    ///
    /// Pruning by number alone counted the numbers the refused changes took, so twelve
    /// of them deleted every generation a rollback could name while the audit row for
    /// each one stayed. The parent chain is what tells a number that ran from a number
    /// that was allocated. Found by review.
    #[test]
    fn pruning_keeps_the_generations_the_server_ran() {
        let (_dir, manager) = ran_and_refused(12);

        // The fourth change that is applied, which is what prunes.
        let applied = manager
            .submit(command("c4", replace("server.toml", "# 4\n")), 200)
            .unwrap();
        assert_eq!(
            applied.revision, 16,
            "the refusals took the numbers between"
        );

        for revision in [1, 2, 3, 16] {
            assert!(
                manager.generations.directory(revision).is_dir(),
                "pruning deleted revision {revision}, which the server ran"
            );
        }
        assert!(
            !manager.generations.directory(4).is_dir(),
            "nothing was pruned, so the count is not bounding the directory"
        );

        // Which is the point of keeping them: revision 1 can still be rolled back to.
        manager
            .submit(command("c5", Payload::Rollback { to: 1 }), 300)
            .expect("revision 1 is still on disk and still verifies");
        assert_eq!(running(&manager, "server.toml"), "# 1\n");
    }

    /// The chain is capped at `KEEP`, so the store stays bounded.
    ///
    /// An uncapped chain reaches the first revision, and keeping all of it is the
    /// growth pruning exists to stop. The count keeps the newest ten and the chain
    /// keeps ten ancestors, and the two overlap by all but one.
    #[test]
    fn pruning_bounds_the_store_at_eleven_generations() {
        let (_dir, manager) = manager();
        for n in 1..=25 {
            manager
                .submit(
                    command(
                        &format!("c{n}"),
                        replace("server.toml", &format!("# {n}\n")),
                    ),
                    100 + n,
                )
                .unwrap();
        }

        assert_eq!(
            manager.generations.revisions(),
            (15..=25).collect::<Vec<u64>>(),
            "the store is not the active revision plus ten ancestors"
        );
    }

    /// A chain that cannot be walked stops pruning rather than pruning on the part of
    /// it that could be read.
    ///
    /// A partial chain says nothing about what is below where it stopped, so pruning on
    /// it deletes the reach the walk exists to keep. Growth while a record is unusable
    /// is kilobytes, and the log says what happened. Found by review.
    ///
    /// Both ways a record stops the walk, because the code paths differ: one record
    /// names a parent that is not a smaller number, and one says nothing about the
    /// revision it is filed under.
    #[cfg(debug_assertions)]
    #[test]
    fn a_broken_parent_chain_stops_pruning() {
        // A parent is allocated before its child, so only a record this server did not
        // write says a revision is its own parent. A record naming another revision says
        // nothing about this one, which `recorded_generation` already refuses.
        for break_it in [
            |generation: &mut ConfigGeneration| generation.parent_revision = Some(2),
            |generation: &mut ConfigGeneration| generation.revision = 9,
        ] {
            let (_dir, manager) = ran_and_refused(12);
            let mut broken = manager
                .recorded_generation(2)
                .unwrap()
                .expect("revision 2 is recorded");
            break_it(&mut broken);
            manager
                .control
                .stage_again_for_tests(&id("c2"), &broken.to_bytes().unwrap());

            manager
                .submit(command("c4", replace("server.toml", "# 4\n")), 200)
                .unwrap();

            assert!(
                manager.generations.directory(4).is_dir(),
                "it pruned on a chain it could not walk to the end"
            );
            assert_eq!(
                manager.generations.revisions().len(),
                16,
                "something was deleted while the reach of a rollback was unknown"
            );
        }
    }

    /// A rollback past the content that is kept is refused, and names what is missing.
    ///
    /// `manual/server/cli.md` says a rollback reaches the last ten revisions the server ran, so
    /// the answer beyond that has to be one a person can read. The audit row stays, so
    /// the log offers a revision whose files are gone.
    #[test]
    fn a_rollback_to_content_that_is_gone_names_the_directory() {
        let (_dir, manager) = manager();
        for n in 1..=2 {
            manager
                .submit(
                    command(
                        &format!("c{n}"),
                        replace("server.toml", &format!("# {n}\n")),
                    ),
                    100 + n,
                )
                .unwrap();
        }
        let gone = manager.generations.directory(1);
        std::fs::remove_dir_all(&gone).unwrap();

        let error = manager
            .submit(command("c3", Payload::Rollback { to: 1 }), 300)
            .expect_err("revision 1's content is gone");
        let text = error.to_string();
        assert!(text.contains(&gone.display().to_string()), "{text}");
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(2),
            "the refusal moved the pointer"
        );
    }

    /// The identifier is what makes a retry safe.
    #[test]
    fn a_repeated_identifier_applies_once() {
        let (_dir, manager) = manager();
        let first = manager
            .submit(command("c1", replace("server.toml", "# once\n")), 100)
            .unwrap();

        let again = manager
            .submit(command("c1", replace("server.toml", "# twice\n")), 200)
            .expect_err("the same identifier");
        match again {
            CommandError::AlreadyApplied(applied) => assert_eq!(applied, first),
            other => panic!("it applied again: {other}"),
        }

        assert_eq!(manager.generations.current().unwrap(), Some(1));
        assert_eq!(running(&manager, "server.toml"), "# once\n");
    }

    /// A command written against a configuration that has moved on is refused,
    /// and the refusal says which revision is current.
    #[test]
    fn a_stale_revision_is_refused_and_names_the_current_one() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();

        let mut stale = command("c2", replace("server.toml", "# stale\n"));
        stale.revision = Some(against(&manager, 99));
        let error = manager.submit(stale, 200).expect_err("99 is not current");
        let text = error.to_string();
        assert!(text.contains("99"), "{text}");
        assert!(text.contains('1'), "{text}");

        assert_eq!(running(&manager, "server.toml"), "# first\n");
        assert_eq!(manager.generations.current().unwrap(), Some(1));
    }

    /// What a read of `revision` of `manager` names, as the entity tag of the read gives it: the
    /// revision and its record, or a record of zeros where the revision has none.
    pub(crate) fn against(manager: &ConfigManager, revision: u64) -> Against {
        let identity = manager
            .recorded_identity(revision)
            .unwrap()
            .unwrap_or([0; 32]);
        Against {
            tags: vec![RecordTag::of(revision, &identity)],
            said: format!("revision {revision}"),
        }
    }

    /// The record is checked under the lock with the revision. The tag of the running
    /// revision with another record is stale, as from before a restore, and so is a set of tags
    /// that names no record. Each refusal is recorded under its key, and a repeat of a key that
    /// applied gets its first answer, whatever it sends now (ET1-001).
    #[test]
    fn a_tag_of_another_record_is_stale_under_the_lock() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();
        let mut other = against(&manager, 1);
        other.tags[0].record[0] ^= 1;
        let none = Against {
            tags: Vec::new(),
            said: String::from("\"1\", a revision and no record"),
        };
        for (name, sent) in [("c2", other.clone()), ("c3", none)] {
            let mut stale = command(name, replace("server.toml", "# stale\n"));
            stale.revision = Some(sent);
            let error = manager.submit(stale, 200).expect_err("another record");
            assert!(matches!(error, CommandError::Stale { .. }), "{error}");
            let row = manager.control.get(&id(name)).unwrap().unwrap();
            assert_eq!(row.state, CommandState::Failed, "{name}");
        }
        assert_eq!(running(&manager, "server.toml"), "# first\n");

        let refused = manager
            .refuse_on(None, None, Some(&other), "no zone x", 1, 300)
            .expect_err("another record");
        assert!(matches!(refused, CommandError::Stale { .. }), "{refused}");
        let keyed = command("c4", replace("server.toml", "# keyed\n"));
        let refused = manager
            .refuse_on(Some(&keyed), None, Some(&other), "no zone x", 1, 310)
            .expect_err("another record, with a key");
        assert!(matches!(refused, CommandError::Stale { .. }), "{refused}");
        assert_eq!(
            manager.control.get(&id("c4")).unwrap().unwrap().state,
            CommandState::Failed
        );

        // A key that applied gets its first answer, whatever tag its repeat sends.
        let mut right = command("c5", replace("server.toml", "# right\n"));
        right.revision = Some(against(&manager, 1));
        let applied = manager.submit(right.clone(), 400).unwrap();
        right.revision = Some(other);
        let again = manager.submit(right, 410).expect_err("a repeat");
        assert!(
            matches!(&again, CommandError::AlreadyApplied(first) if *first == applied),
            "{again}"
        );
    }

    /// A record of the running revision that does not read is a failure of the store, not a stale
    /// tag: the tag cannot be checked (ET1-007).
    #[cfg(debug_assertions)]
    #[test]
    fn a_record_that_does_not_read_is_no_stale_tag() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();
        let sent = against(&manager, 1);
        manager
            .control
            .lock_for_tests()
            .execute(
                "UPDATE commands SET generation = ?1 WHERE revision = 1",
                [b"not a generation".to_vec()],
            )
            .unwrap();
        let mut change = command("c2", replace("server.toml", "# second\n"));
        change.revision = Some(sent.clone());
        let error = manager
            .submit(change, 200)
            .expect_err("a record that does not read");
        assert!(!matches!(error, CommandError::Stale { .. }), "{error}");
        let error = manager
            .refuse_on(None, None, Some(&sent), "no zone x", 1, 300)
            .expect_err("a record that does not read");
        assert!(matches!(error, CommandError::Storage(_)), "{error}");
    }

    /// A running revision whose row is gone, whose row holds no generation, or whose record names
    /// another revision cannot check a tag: each is a failure of the store, and not a stale tag
    /// (ETC2-001).
    #[cfg(debug_assertions)]
    #[test]
    fn a_running_revision_with_no_record_is_no_stale_tag() {
        let cases = [
            "DELETE FROM commands WHERE revision = 1",
            "UPDATE commands SET generation = NULL WHERE revision = 1",
            "",
        ];
        for case in cases {
            let (_dir, manager) = manager();
            manager
                .submit(command("c1", replace("server.toml", "# first\n")), 100)
                .unwrap();
            let sent = against(&manager, 1);
            if case.is_empty() {
                // A record that names another revision.
                let mut record = manager.recorded_generation(1).unwrap().unwrap();
                record.revision = 7;
                manager
                    .control
                    .stage_again_for_tests(&id("c1"), &record.to_bytes().unwrap());
            } else {
                manager.control.lock_for_tests().execute(case, []).unwrap();
            }
            let error = manager
                .refuse_on(None, None, Some(&sent), "no zone x", 1, 300)
                .expect_err("a record that does not name the running revision");
            assert!(
                matches!(error, CommandError::Storage(_)),
                "{case:?}: {error}"
            );
        }
    }

    /// A row tags its revision only where it is staged or activated: a change refused after its
    /// stage holds a record that never ran (ETC2-004).
    #[test]
    fn a_refused_row_has_no_tag() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();
        let row = manager.control.by_revision(1).unwrap().unwrap();
        assert!(record_tag_of(&row).is_some());
        manager
            .control
            .set_state(
                &id("c1"),
                CommandState::Failed,
                Some("after its stage"),
                110,
            )
            .unwrap();
        let row = manager.control.by_revision(1).unwrap().unwrap();
        assert!(row.generation.is_some());
        assert_eq!(record_tag_of(&row), None);
    }

    /// Saying nothing means "whatever is current", which is a choice rather
    /// than an accident.
    #[test]
    fn no_revision_means_whatever_is_current() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();

        // No revision, against a current one that has moved on.
        let mut second = command("c2", replace("server.toml", "# second\n"));
        second.revision = None;
        manager.submit(second, 200).unwrap();
        assert_eq!(running(&manager, "server.toml"), "# second\n");

        // And naming the revision that is current is accepted too, which is
        // what tells this apart from the check being absent. The first version
        // only did this half, so it passed without the check at all.
        // Found by review.
        let mut third = command("c3", replace("server.toml", "# third\n"));
        third.revision = Some(against(&manager, 2));
        manager.submit(third, 300).unwrap();
        assert_eq!(running(&manager, "server.toml"), "# third\n");
    }

    /// A refusal is in the log with its reason. A log holding only what worked
    /// cannot answer "why did my change not happen".
    #[test]
    fn a_refusal_is_recorded_with_its_reason() {
        let (_dir, manager) = manager();
        let error = manager
            .submit(command("c1", replace("nothing.toml", "x")), 100)
            .expect_err("there is no such file");

        let row = manager.control.get(&id("c1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
        assert!(
            row.problem.unwrap().contains("nothing.toml"),
            "the reason does not name the file"
        );
        assert!(error.to_string().contains("cannot be replaced"), "{error}");
        // Nothing was activated, so the revision number is spent and skipped.
        assert_eq!(manager.generations.current().unwrap(), None);
    }

    /// A hand edit and an API edit are the same shape, differing in origin.
    #[test]
    fn a_hand_edit_and_an_api_edit_differ_only_in_origin() {
        let (_dir, manager) = manager();
        let mut by_hand = command("by-hand", replace("server.toml", "# typed\n"));
        by_hand.origin = ChangeOrigin::Filesystem;
        manager.submit(by_hand, 100).unwrap();
        manager
            .submit(command("by-api", replace("server.toml", "# posted\n")), 101)
            .unwrap();

        let hand = manager.control.get(&id("by-hand")).unwrap().unwrap();
        let posted = manager.control.get(&id("by-api")).unwrap().unwrap();
        assert_eq!(hand.origin, ChangeOrigin::Filesystem);
        assert_eq!(posted.origin, api());
        assert_eq!(hand.summary, posted.summary);
        assert_eq!(hand.state, posted.state);
    }

    #[test]
    fn creating_and_deleting_a_file_each_make_one_revision() {
        let (_dir, manager) = manager();

        manager
            .submit(
                command(
                    "add",
                    Payload::CreateFile {
                        path: PathBuf::from("notes/example.md"),
                        content: "# a note\n".into(),
                    },
                ),
                100,
            )
            .unwrap();
        assert_eq!(running(&manager, "notes/example.md"), "# a note\n");

        let applied = manager
            .submit(
                command(
                    "remove",
                    Payload::DeleteFile {
                        path: PathBuf::from("notes/example.md"),
                    },
                ),
                200,
            )
            .unwrap();

        let directory = manager.generations.directory(applied.revision);
        assert!(!directory.join("notes/example.md").exists());
        // The deletion is recorded, because an absent file is otherwise the
        // same as one that failed to copy.
        let staged = manager.control.get(&id("remove")).unwrap().unwrap();
        let generation = ConfigGeneration::from_bytes(&staged.generation.unwrap()).unwrap();
        assert_eq!(
            generation.deletions,
            vec![PathBuf::from("notes/example.md")]
        );
    }

    /// A batch is all or nothing: a zone.toml and a records.zone appear
    /// together or not at all.
    ///
    /// A zone is the one change that has to be a batch. Either file alone is refused,
    /// because the records are read against the name the other one declares.
    #[test]
    fn a_batch_is_one_revision() {
        let (_dir, manager) = manager();
        manager
            .submit(
                command(
                    "add-zone",
                    Payload::Batch(vec![
                        Payload::CreateFile {
                            path: PathBuf::from("zones/example-test/zone.toml"),
                            content: ZONE_META.into(),
                        },
                        Payload::CreateFile {
                            path: PathBuf::from("zones/example-test/records.zone"),
                            content: ZONE_RECORDS.into(),
                        },
                    ]),
                ),
                100,
            )
            .unwrap();

        assert_eq!(manager.generations.current().unwrap(), Some(1));
        assert!(!running(&manager, "zones/example-test/zone.toml").is_empty());
        assert!(!running(&manager, "zones/example-test/records.zone").is_empty());
    }

    /// A generation marks the journal of a zone that was made and written since the parent, onto
    /// the parent's records, as an update does between generations, and an edit of `zone.toml`
    /// that keeps the apex keeps that rule. A rollback lists a zone whose journal holds history as
    /// unmarked, and so do the generations after it, but it marks an empty journal of a zone that
    /// the parent holds. A journal with history is unmarked too under records that changed, an
    /// included file that changed, an apex that changed (also where the config root already holds
    /// the new apex), files a restore puts back, and a zone made again over a kept journal. A
    /// rollback over a running record that cannot be read lists even an empty journal.
    #[cfg(debug_assertions)]
    #[test]
    fn a_generation_records_the_marks_of_each_journal() {
        // The marks of the journal across a hand edit of a dynamic zone.
        crate::command::hand_edit::uncheck_hand_edits();
        use crate::journal::{Journal, new_id};
        use zone::journal::{Header, Kind, Transaction};
        let zone_files = || {
            Payload::Batch(vec![
                Payload::CreateFile {
                    path: PathBuf::from("zones/example-test/zone.toml"),
                    content: ZONE_META.into(),
                },
                Payload::CreateFile {
                    path: PathBuf::from("zones/example-test/records.zone"),
                    content: format!("{ZONE_RECORDS}$INCLUDE extra.zone\n"),
                },
                Payload::CreateFile {
                    path: PathBuf::from("zones/example-test/extra.zone"),
                    content: "extra IN A 192.0.2.7\n".into(),
                },
            ])
        };
        // A journal with the ledger's record of the revision it was made under, recorded before
        // the file exists. The applier records the revision of the live snapshot. This
        // fixture has no live snapshot, so the pointer's revision stands for it. Where the live
        // snapshot has kept up with the pointer, the two are the same.
        let write_journal = |manager: &ConfigManager, state: &Path| {
            let header = Header {
                zone: zone::ZoneId::new("example-test").unwrap(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                replacement: None,
            };
            let served = manager.generations.current().unwrap().unwrap();
            manager
                .control
                .record_journal(header.id.octets(), "example-test", 0, [0; 32], served)
                .unwrap();
            let zones_dir = state.join(crate::zones::DIR);
            let mut journal = Journal::create(&zones_dir, &header).unwrap();
            manager.control.record_in_place(header.id.octets()).unwrap();
            journal
                .append(&Transaction {
                    kind: Kind::Freeze,
                    sequence: 1,
                    serial_before: 1,
                    serial_after: 1,
                    time: 1,
                    command: [1; 16],
                    removed: Vec::new(),
                    added: Vec::new(),
                    noted: Vec::new(),
                })
                .unwrap()
        };
        let note = |name: &str| Payload::CreateFile {
            path: PathBuf::from(format!("notes/{name}.md")),
            content: "marks\n".into(),
        };

        let (dir, manager) = manager();
        manager
            .submit(command("add-zone", zone_files()), 100)
            .unwrap();
        let head = write_journal(&manager, &dir.path().join("state"));
        manager
            .submit(command("first", note("first")), 200)
            .unwrap();
        let second = manager.recorded_generation(2).unwrap().unwrap();
        assert_eq!(
            second.journals.len(),
            1,
            "made since the parent, onto its files"
        );
        assert_eq!(second.journals[0].zone, "example-test");
        assert_eq!(
            (
                second.journals[0].base.sequence,
                second.journals[0].head.sequence
            ),
            (0, 1)
        );
        assert_eq!(second.journals[0].head.checksum, head);

        manager
            .submit(command("back", Payload::Rollback { to: 1 }), 300)
            .unwrap();
        let third = manager.recorded_generation(3).unwrap().unwrap();
        assert!(third.journals.is_empty());
        assert_eq!(third.unmarked, ["example-test"], "a rollback marks nothing");
        manager
            .submit(command("after", note("after")), 400)
            .unwrap();
        let fourth = manager.recorded_generation(4).unwrap().unwrap();
        assert_eq!(fourth.unmarked, ["example-test"], "and nothing after it");

        // One edit after the journal was written, on a manager of its own.
        let after = |edits: Vec<Payload>| {
            let (dir, manager) = super::tests::manager();
            manager
                .submit(command("add-zone", zone_files()), 100)
                .unwrap();
            write_journal(&manager, &dir.path().join("state"));
            for (at, edit) in edits.into_iter().enumerate() {
                manager
                    .submit(command(&format!("edit-{at}"), edit), 200 + at as i64)
                    .unwrap();
            }
            let current = manager.generations.current().unwrap().unwrap();
            manager.recorded_generation(current).unwrap().unwrap()
        };
        let meta = |content: String| Payload::ReplaceFile {
            path: PathBuf::from("zones/example-test/zone.toml"),
            content,
        };
        let marked = after(vec![meta(format!("{ZONE_META}# a comment\n"))]);
        assert_eq!(
            (marked.journals.len(), marked.unmarked.len()),
            (1, 0),
            "zone.toml changed, and the records and the apex did not"
        );
        let delete = Payload::Batch(vec![
            Payload::DeleteFile {
                path: PathBuf::from("zones/example-test/zone.toml"),
            },
            Payload::DeleteFile {
                path: PathBuf::from("zones/example-test/records.zone"),
            },
            Payload::DeleteFile {
                path: PathBuf::from("zones/example-test/extra.zone"),
            },
        ]);
        for (edits, why) in [
            (
                vec![Payload::ReplaceFile {
                    path: PathBuf::from("zones/example-test/records.zone"),
                    content: format!("{ZONE_RECORDS}$INCLUDE extra.zone\nedited IN A 192.0.2.99\n"),
                }],
                "the records changed under the journal",
            ),
            (
                vec![Payload::ReplaceFile {
                    path: PathBuf::from("zones/example-test/extra.zone"),
                    content: "extra IN A 192.0.2.8\n".into(),
                }],
                "an included file changed under the journal",
            ),
            (
                vec![meta(ZONE_META.replace("example.test", "other.test"))],
                "the apex changed under the journal",
            ),
            (vec![Payload::Adopt], "a restore puts back other files"),
            (
                vec![delete, zone_files()],
                "a zone made again over a kept journal",
            ),
        ] {
            let generation = after(edits);
            assert!(generation.journals.is_empty(), "{why}");
            assert_eq!(generation.unmarked, ["example-test"], "{why}");
        }

        // A rollback over a running record that cannot be read lists even an empty journal, which
        // can be the old journal cut short.
        let (dir, manager) = super::tests::manager();
        manager
            .submit(command("add-zone", zone_files()), 100)
            .unwrap();
        manager
            .submit(command("first", note("first")), 200)
            .unwrap();
        let header = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        let mut broken = manager.recorded_generation(2).unwrap().unwrap();
        broken.revision = 9;
        manager
            .control
            .stage_again_for_tests(&id("first"), &broken.to_bytes().unwrap());
        manager
            .submit(command("back", Payload::Rollback { to: 1 }), 300)
            .unwrap();
        let generation = manager.recorded_generation(3).unwrap().unwrap();
        assert!(generation.journals.is_empty());
        assert_eq!(
            generation.unmarked,
            ["example-test"],
            "a rollback over a record that cannot be read"
        );

        // A rollback over a readable record marks an empty journal of a zone the parent holds and
        // did not mark: it replays nothing.
        let (dir, manager) = super::tests::manager();
        manager
            .submit(command("add-zone", zone_files()), 100)
            .unwrap();
        manager
            .submit(command("first", note("first")), 200)
            .unwrap();
        Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header).unwrap();
        manager
            .submit(command("back", Payload::Rollback { to: 1 }), 300)
            .unwrap();
        let generation = manager.recorded_generation(3).unwrap().unwrap();
        assert!(
            generation.unmarked.is_empty(),
            "an empty journal, rolled back"
        );
        assert_eq!(
            generation
                .journals
                .iter()
                .map(|marks| (marks.base.sequence, marks.head.sequence))
                .collect::<Vec<_>>(),
            [(0, 0)]
        );

        // The parent's apex comes from its generation. The config root already holds the new
        // apex when the watcher sends the edit, so a read of the root would see no change.
        let (dir, manager) = super::tests::manager();
        manager
            .submit(command("add-zone", zone_files()), 100)
            .unwrap();
        write_journal(&manager, &dir.path().join("state"));
        let renamed = ZONE_META.replace("example.test", "other.test");
        std::fs::write(
            manager
                .roots
                .config
                .path
                .join("zones/example-test/zone.toml"),
            &renamed,
        )
        .unwrap();
        manager
            .submit(command("rename", meta(renamed)), 200)
            .unwrap();
        let generation = manager.recorded_generation(2).unwrap().unwrap();
        assert_eq!(
            generation.unmarked,
            ["example-test"],
            "the apex changed in the root first"
        );
    }

    /// A long batch names the first few and then counts the rest, so the audit
    /// row cannot end in half a path when `state::control::MAX_TEXT` cuts it.
    #[test]
    fn a_long_batch_names_a_few_members_and_counts_the_rest() {
        let (_dir, manager) = manager();
        let members: Vec<Payload> = (0..SUMMARY_SHOWN + 5)
            .map(|at| Payload::CreateFile {
                path: PathBuf::from(format!("notes/note-{at:02}.md")),
                content: String::from("# a note\n"),
            })
            .collect();
        manager
            .submit(command("many-notes", Payload::Batch(members)), 100)
            .unwrap();

        let audit = manager.control.audit(0, 10).unwrap();
        let summary = &audit[0].summary;
        assert!(
            summary.starts_with(&format!("batch of {}: ", SUMMARY_SHOWN + 5)),
            "{summary}"
        );
        assert!(summary.contains("create notes/note-09.md"), "{summary}");
        assert!(!summary.contains("note-10.md"), "{summary}");
        assert!(summary.ends_with("and 5 more"), "{summary}");
        assert!(
            summary.len() < state::control::MAX_TEXT,
            "a summary that the audit row cuts: {} bytes",
            summary.len()
        );
    }

    /// Long paths cut the list short, because ten of them pass the audit row's own limit.
    ///
    /// A count of members bounds nothing: one path holds 255 bytes per component. Review found
    /// the count alone, and the numbers here are what a real config root can hold.
    #[test]
    fn a_batch_of_long_paths_is_cut_by_length_rather_than_by_count() {
        let (_dir, manager) = manager();
        let long = "n".repeat(200);
        let members: Vec<Payload> = (0..SUMMARY_SHOWN)
            .map(|at| Payload::CreateFile {
                path: PathBuf::from(format!("notes/{long}/{long}/note-{at:02}.md")),
                content: String::from("# a note\n"),
            })
            .collect();
        manager
            .submit(command("long-notes", Payload::Batch(members)), 100)
            .unwrap();

        let audit = manager.control.audit(0, 10).unwrap();
        let summary = &audit[0].summary;
        assert!(
            summary.len() < state::control::MAX_TEXT,
            "a summary the audit row cuts: {} bytes",
            summary.len()
        );
        assert!(summary.ends_with("more"), "{summary}");
        // The first member is always named, because a row naming nothing says less than a long
        // one, and one member cannot reach the limit on its own.
        assert!(summary.contains("note-00.md"), "the first member is named");
    }

    /// Half a zone is refused, so no revision holds a zone that cannot answer.
    #[test]
    fn one_file_of_a_zone_is_not_a_revision() {
        let (_dir, manager) = manager();
        let error = manager
            .submit(
                command(
                    "half-a-zone",
                    Payload::CreateFile {
                        path: PathBuf::from("zones/example-test/zone.toml"),
                        content: ZONE_META.into(),
                    },
                ),
                100,
            )
            .expect_err("a zone with no records");
        assert!(error.to_string().contains("records.zone"), "{error}");
        assert_eq!(manager.generations.current().unwrap(), None);
    }

    /// A master file that does not read is refused, with the line that stopped it.
    #[test]
    fn a_zone_whose_records_do_not_read_is_refused() {
        let (_dir, manager) = manager();
        let error = manager
            .submit(
                command(
                    "bad-records",
                    Payload::Batch(vec![
                        Payload::CreateFile {
                            path: PathBuf::from("zones/example-test/zone.toml"),
                            content: ZONE_META.into(),
                        },
                        Payload::CreateFile {
                            path: PathBuf::from("zones/example-test/records.zone"),
                            content: format!("{ZONE_RECORDS}www IN A not-an-address\n"),
                        },
                    ]),
                ),
                100,
            )
            .expect_err("an address that is not one");
        assert!(error.to_string().contains("line 5"), "{error}");
        assert_eq!(manager.generations.current().unwrap(), None);
    }

    /// A file under `zones/` that is not a file of a zone is refused.
    ///
    /// Stricter than the top level of the config root, where a note beside `server.toml`
    /// costs nobody an answer. A file under `zones/` looks like a zone this server answers
    /// for, and it is not one.
    #[test]
    fn a_file_under_zones_that_is_not_a_zone_file_is_refused() {
        let (_dir, manager) = manager();
        let error = manager
            .submit(
                command(
                    "a-note",
                    Payload::CreateFile {
                        path: PathBuf::from("zones/example-test/notes.md"),
                        content: "# not a zone\n".into(),
                    },
                ),
                100,
            )
            .expect_err("a file no zone reads");
        assert!(error.to_string().contains("notes.md"), "{error}");
        assert_eq!(manager.generations.current().unwrap(), None);
    }

    /// One member failing leaves nothing changed and no revision made.
    ///
    /// The first two members change the set and the third fails, so the two
    /// that worked are the ones this checks are gone. What makes that true is
    /// where the set comes from rather than a copy inside the batch:
    /// `next_files` builds a fresh one and an error discards the whole thing.
    /// A copy was written here first for safety it did not add, and review
    /// showed no test could tell the difference, so it went.
    #[test]
    fn a_batch_whose_last_member_fails_changes_nothing() {
        let (_dir, manager) = manager();
        let error = manager
            .submit(
                command(
                    "half",
                    Payload::Batch(vec![
                        replace("server.toml", "# changed\n"),
                        Payload::CreateFile {
                            path: PathBuf::from("notes/example.md"),
                            content: "# a note\n".into(),
                        },
                        Payload::DeleteFile {
                            path: PathBuf::from("nothing.toml"),
                        },
                    ]),
                ),
                100,
            )
            .expect_err("the last member names no file");
        assert!(error.to_string().contains("nothing.toml"), "{error}");

        assert_eq!(
            manager.generations.current().unwrap(),
            None,
            "a revision was made from a batch that failed"
        );
        assert!(manager.generations.revisions().is_empty());

        // The config root, which is what the next command reads, still holds
        // what it did: neither the change nor the new file.
        let files = manager.current_files(None).unwrap();
        assert!(!files.contains_key(&PathBuf::from("notes/example.md")));
        let (server, _) = &files[&PathBuf::from("server.toml")];
        assert_ne!(server, b"# changed\n", "a member of a failed batch stuck");
    }

    #[test]
    fn a_batch_with_nothing_in_it_is_refused() {
        let (_dir, manager) = manager();
        let error = manager
            .submit(command("empty", Payload::Batch(Vec::new())), 100)
            .expect_err("a batch of nothing");
        assert!(error.to_string().contains("changes nothing"), "{error}");
    }

    /// Creating a file that is there would replace it without saying so.
    #[test]
    fn creating_a_file_that_exists_is_refused() {
        let (_dir, manager) = manager();
        let error = manager
            .submit(
                command(
                    "again",
                    Payload::CreateFile {
                        path: PathBuf::from("server.toml"),
                        content: "# mine\n".into(),
                    },
                ),
                100,
            )
            .expect_err("server.toml is already there");
        assert!(error.to_string().contains("already exists"), "{error}");
    }

    /// Every file carries its scope, and the scope comes from the name.
    #[test]
    fn node_toml_is_local_and_everything_else_is_shared() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# mine\n")), 100)
            .unwrap();

        let staged = manager.control.get(&id("c1")).unwrap().unwrap();
        let generation = ConfigGeneration::from_bytes(&staged.generation.unwrap()).unwrap();
        for entry in &generation.manifest {
            let expected = if entry.path == std::path::Path::new("node.toml") {
                Scope::Local
            } else {
                Scope::Shared
            };
            assert_eq!(entry.scope, expected, "{}", entry.path.display());
        }
    }

    /// A crash between the flip and the record is finished at startup, and
    /// nothing is applied twice.
    #[cfg(debug_assertions)]
    #[test]
    fn a_command_left_staged_is_finished_at_startup() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();

        // What a crash between step 3 and step 4 leaves: staged, recorded as
        // staged, and the pointer not moved. The first version activated it
        // during setup, so it passed even when `finish` stopped activating.
        // Found by review.
        let mut files = manager.current_files(Some(1)).unwrap();
        files.insert(
            PathBuf::from("server.toml"),
            (b"# recovered\n".to_vec(), Scope::Shared),
        );
        let staged = manager
            .generations
            .stage(2, Some(1), &files, Vec::new())
            .unwrap();
        let generation = staged.generation().clone();
        drop(staged);
        manager
            .control
            .record(&id("c2"), &api(), "replace server.toml", 200)
            .unwrap();
        manager
            .control
            .stage_again_for_tests(&id("c2"), &generation.to_bytes().unwrap());
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(1),
            "the setup activated it, so this would prove nothing"
        );

        let recovered = manager.recover(300).unwrap();
        assert_eq!(recovered.finished, vec![id("c2")]);
        assert!(recovered.discarded.is_empty());

        assert_eq!(manager.generations.current().unwrap(), Some(2));
        assert_eq!(running(&manager, "server.toml"), "# recovered\n");
        assert_eq!(
            manager.control.get(&id("c2")).unwrap().unwrap().state,
            CommandState::Activated
        );
        // Running it again is nothing to do, which is what makes recovery safe
        // to repeat.
        assert!(manager.recover(400).unwrap().is_empty());
    }

    /// A crash between the flip and the record leaves the command staged with its revision
    /// running. The recovery finishes it as activated, without the checks. A preflight that refuses
    /// now cannot write off a revision that the server serves. Review found the checks running
    /// there. The preflight stands for every check, because the generation holds no journal.
    #[cfg(debug_assertions)]
    #[test]
    fn a_command_staged_after_its_flip_skips_the_preflight() {
        let (dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();
        let mut files = manager.current_files(Some(1)).unwrap();
        files.insert(
            PathBuf::from("server.toml"),
            (b"# flipped\n".to_vec(), Scope::Shared),
        );
        manager
            .control
            .record(&id("c2"), &api(), "replace server.toml", 200)
            .unwrap();
        let staged = manager
            .generations
            .stage(2, Some(1), &files, Vec::new())
            .unwrap();
        let bytes = staged.generation().to_bytes().unwrap();
        manager.control.stage_again_for_tests(&id("c2"), &bytes);
        manager.generations.activate(staged).unwrap();
        drop(manager);

        let manager = ConfigManager::open(&roots_of(&dir))
            .unwrap()
            .with_preflight(Box::new(|_snapshot| Err("the port is taken".to_string())));
        let recovered = manager.recover(300).unwrap();
        assert_eq!(recovered.finished, vec![id("c2")]);
        assert!(recovered.unfinishable.is_empty(), "{recovered:?}");
        assert_eq!(manager.generations.current().unwrap(), Some(2));
        assert_eq!(
            manager.control.get(&id("c2")).unwrap().unwrap().state,
            CommandState::Activated
        );
    }

    /// `zone_unchanged` reads no file where the staged `zone.toml` has the digest that the parent
    /// records, so a parent file rewritten on the disk changes nothing there. Where the staged file
    /// differs, the parent file must read and match its manifest. A rewrite to the staged apex,
    /// which hid a new apex, cannot answer, and neither can a file that is gone. Review found that
    /// spoof.
    #[test]
    fn a_rewritten_zone_toml_of_the_parent_is_held_to_its_manifest() {
        let (_dir, manager) = manager();
        let create = |name: &str, content: &str| Payload::CreateFile {
            path: PathBuf::from(format!("zones/example-test/{name}")),
            content: content.into(),
        };
        let zone_files = Payload::Batch(vec![
            create("zone.toml", ZONE_META),
            create("records.zone", ZONE_RECORDS),
        ]);
        manager.submit(command("zone", zone_files), 100).unwrap();
        let running = manager.generations.current().unwrap().unwrap();
        let parent = manager.recorded_generation(running).unwrap().unwrap();
        let mut files = manager.current_files(Some(running)).unwrap();
        let id = zone::ZoneId::new("example-test").unwrap();
        let unchanged = |files: &FileSet| manager.zone_unchanged(Some(&parent), files, &id);
        assert!(unchanged(&files).unwrap());
        let renamed = "name = \"renamed.test\"\nkind = \"primary\"\n";
        let meta = PathBuf::from("zones/example-test/zone.toml");
        let on_disk = manager.generations.directory(running).join(&meta);
        std::fs::remove_file(&on_disk).unwrap();
        std::fs::write(&on_disk, renamed).unwrap();
        assert!(
            unchanged(&files).unwrap(),
            "the staged file is the recorded one"
        );
        files.insert(meta, (renamed.as_bytes().to_vec(), Scope::Shared));
        let UnverifiedParent(error) =
            unchanged(&files).expect_err("the parent file does not match");
        assert!(error.to_string().contains("changed on the disk"), "{error}");
        std::fs::remove_file(&on_disk).unwrap();
        let UnverifiedParent(error) = unchanged(&files).expect_err("the parent file is gone");
        assert!(error.to_string().contains("cannot be read"), "{error}");
    }

    /// An identifier that names a change of the records of a zone, which made no revision, is
    /// refused for a change of the configuration in every state, rather than answered with the
    /// outcome of the other command.
    #[test]
    fn an_identifier_without_a_revision_is_refused_for_a_change() {
        for (at, state) in [
            CommandState::Received,
            CommandState::Failed,
            CommandState::Activated,
        ]
        .into_iter()
        .enumerate()
        {
            let (_dir, manager) = manager();
            let update = ChangeOrigin::DynamicUpdate {
                zone: "home-arpa".into(),
            };
            manager
                .control
                .record_without_revision(&id("u1"), &update, "update", &["example-test"], 100)
                .unwrap();
            if state != CommandState::Received {
                manager
                    .control
                    .set_state(&id("u1"), state, Some("prerequisite failed"), 110)
                    .unwrap();
            }
            let error = manager
                .submit(
                    command("u1", replace("server.toml", &format!("# {at}\n"))),
                    120,
                )
                .expect_err("the identifier names an update");
            assert!(
                matches!(&error, CommandError::NotARevision { id: found } if *found == id("u1")),
                "{state:?}: {error}"
            );
            assert_eq!(manager.generations.current().unwrap(), None);
        }
    }

    /// A crash before staging discards the command, and its revision number is
    /// skipped rather than reused.
    #[test]
    fn a_command_left_received_is_discarded_and_its_number_is_spent() {
        let (_dir, manager) = manager();
        manager
            .control
            .record(&id("c1"), &api(), "replace server.toml", 100)
            .unwrap();

        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.discarded, vec![id("c1")]);

        let row = manager.control.get(&id("c1")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
        assert_eq!(row.revision, Some(1));

        // The next command gets 2, not 1.
        let applied = manager
            .submit(command("c2", replace("server.toml", "# next\n")), 300)
            .unwrap();
        assert_eq!(applied.revision, 2, "a spent revision was handed out again");
    }

    /// A staged command whose record cannot be read is failed with the reason,
    /// and does not stop the commands after it or the server.
    #[cfg(debug_assertions)]
    #[test]
    fn a_staged_command_that_cannot_be_finished_is_failed_and_does_not_block() {
        let (_dir, manager) = manager();

        // One that cannot be read back, and one that can.
        manager
            .control
            .record(&id("broken"), &api(), "replace server.toml", 100)
            .unwrap();
        manager
            .control
            .stage_again_for_tests(&id("broken"), b"this is not a generation");

        let files = manager.current_files(None).unwrap();
        let staged = manager
            .generations
            .stage(2, None, &files, Vec::new())
            .unwrap();
        let generation = staged.generation().clone();
        drop(staged);
        manager
            .control
            .record(&id("good"), &api(), "replace server.toml", 101)
            .unwrap();
        manager
            .control
            .stage_again_for_tests(&id("good"), &generation.to_bytes().unwrap());

        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.unfinishable.len(), 1);
        assert_eq!(recovered.unfinishable[0].0, id("broken"));
        assert_eq!(
            recovered.finished,
            vec![id("good")],
            "one bad command stopped the next"
        );

        let row = manager.control.get(&id("broken")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
        assert!(row.problem.unwrap().contains("read back"));
        assert_eq!(manager.generations.current().unwrap(), Some(2));
    }

    /// Two threads submitting at once produce two revisions, one after the
    /// other, because the lock is held for the whole of one command.
    #[test]
    fn two_commands_at_once_produce_two_revisions() {
        let (_dir, manager) = manager();
        let writers = 8;

        std::thread::scope(|scope| {
            for n in 0..writers {
                let manager = &manager;
                scope.spawn(move || {
                    manager
                        .submit(
                            command(
                                &format!("c{n}"),
                                replace("server.toml", &format!("# {n}\n")),
                            ),
                            100,
                        )
                        .expect("a command failed under contention");
                });
            }
        });

        let mut revisions: Vec<u64> = manager.generations.revisions();
        revisions.sort_unstable();
        assert_eq!(revisions, (1..=writers as u64).collect::<Vec<_>>());
        assert_eq!(manager.generations.current().unwrap(), Some(writers as u64));
    }

    /// A retry of a command that was refused gets the answer the first attempt
    /// got, and that answer was no.
    ///
    /// The first version answered `AlreadyApplied` for every identifier it had
    /// seen, so a retry of a refused command reported success. Found by review.
    #[test]
    fn a_retry_of_a_refused_command_is_still_a_refusal() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("nothing.toml", "x")), 100)
            .expect_err("there is no such file");

        let again = manager
            .submit(command("c1", replace("server.toml", "# valid now\n")), 200)
            .expect_err("the same identifier");
        match again {
            CommandError::AlreadyFailed { id, problem } => {
                assert_eq!(id, self::id("c1"));
                assert!(problem.contains("nothing.toml"), "{problem}");
            }
            other => panic!("a refused command was reported as applied: {other}"),
        }
        assert_eq!(manager.generations.current().unwrap(), None);
    }

    /// A command left unfinished by an earlier run is neither applied nor
    /// refused until recovery has settled it.
    #[test]
    fn a_retry_before_recovery_says_the_command_is_unsettled() {
        let (_dir, manager) = manager();
        manager
            .control
            .record(&id("c1"), &api(), "replace server.toml", 100)
            .unwrap();

        let error = manager
            .submit(command("c1", replace("server.toml", "# again\n")), 200)
            .expect_err("it has not finished");
        match error {
            CommandError::Unfinished { state, .. } => {
                assert_eq!(state, CommandState::Received);
            }
            other => panic!("an unfinished command was answered: {other}"),
        }
    }

    /// A change that would leave a configuration the server cannot read is
    /// refused before it is staged.
    ///
    /// Staging compares bytes and hashes, which says the directory holds what
    /// was meant to be written and nothing about whether it parses. Without
    /// this, a broken server.toml activated and the next start refused to come
    /// up. Found by review.
    #[test]
    fn a_change_that_would_not_parse_is_refused_before_it_is_staged() {
        let (_dir, manager) = manager();

        for (name, content, expected) in [
            ("broken", "forwarders = ", "server.toml"),
            ("out-of-range", "latency_alpha = 500\n", "latency_alpha"),
            ("unknown-key", "forwardrs = []\n", "forwardrs"),
        ] {
            let error = manager
                .submit(command(name, replace("server.toml", content)), 100)
                .err()
                .unwrap_or_else(|| panic!("{name} was accepted"));
            assert!(
                error.to_string().contains(expected),
                "{name}: the message does not name {expected}: {error}"
            );
        }

        // And nothing was staged, so no revision was made from any of them.
        assert_eq!(manager.generations.current().unwrap(), None);
        assert!(manager.generations.revisions().is_empty());
    }

    /// A rollback nested in a batch is refused rather than reaching an
    /// unreachable branch. It arrived from an API, and it panicked.
    /// Found by review.
    #[test]
    fn a_rollback_inside_a_batch_is_refused_rather_than_panicking() {
        let (_dir, manager) = manager();
        let error = manager
            .submit(
                command(
                    "nested",
                    Payload::Batch(vec![
                        replace("server.toml", "# changed\n"),
                        Payload::Rollback { to: 1 },
                    ]),
                ),
                100,
            )
            .expect_err("a rollback is not a member of a batch");
        assert!(error.to_string().contains("command on its own"), "{error}");
    }

    /// A configuration tree is bounded in depth, so a directory an operator
    /// writes into cannot become an unbounded walk.
    #[test]
    fn a_configuration_deeper_than_the_limit_is_refused() {
        let (dir, manager) = manager();
        let mut deep = dir.path().join("config");
        for _ in 0..(MAX_DEPTH + 1) {
            deep = deep.join("down");
        }
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("a.toml"), "x").unwrap();

        let error = manager
            .submit(command("c1", replace("server.toml", "# mine\n")), 100)
            .expect_err("the tree is too deep");
        assert!(error.to_string().contains("deep"), "{error}");
    }

    /// A link in the config root is refused rather than quietly dropped, since
    /// dropping it removes a file from the next generation.
    #[cfg(unix)]
    #[test]
    fn a_link_in_the_config_root_is_refused() {
        let (dir, manager) = manager();
        let config = dir.path().join("config");
        std::fs::write(dir.path().join("elsewhere.toml"), "# elsewhere\n").unwrap();
        std::os::unix::fs::symlink(
            dir.path().join("elsewhere.toml"),
            config.join("linked.toml"),
        )
        .unwrap();

        let error = manager
            .submit(command("c1", replace("server.toml", "# mine\n")), 100)
            .expect_err("there is a link in the config root");
        assert!(error.to_string().contains("symbolic link"), "{error}");
    }

    /// A file the walk reads is opened without following a link.
    ///
    /// The entry said regular file and the open used to follow the name, so a link that arrived
    /// between the two was read from wherever it pointed. `O_NOFOLLOW` closes that, which is
    /// ADR-030's guarantee for a `path` source brought here. Found by review.
    ///
    /// This holds the flag for the readers that open by a path. The window of the walk itself is
    /// tested with a hook in `held_walk`.
    #[cfg(unix)]
    #[test]
    fn a_file_is_opened_without_following_a_link() {
        let (dir, _manager) = manager();
        let config = dir.path().join("config");
        std::fs::write(dir.path().join("outside.toml"), "# outside\n").unwrap();
        let linked = config.join("linked.toml");
        std::os::unix::fs::symlink(dir.path().join("outside.toml"), &linked).unwrap();

        let refused = super::open_without_following(&linked)
            .expect_err("a link is not a file this walk reads");
        assert!(refused.to_string().contains("linked.toml"), "{refused}");

        // The real file beside it opens and reads.
        let plain = config.join("server.toml");
        std::fs::write(&plain, "# mine\n").unwrap();
        let file = super::open_without_following(&plain).expect("a plain file");
        let bytes = super::read_open(file, &plain, 64).expect("it reads");
        assert_eq!(bytes, b"# mine\n");
    }

    /// Two threads submitting at once produce two revisions, one after the
    /// other, and each one is built on what the one before it left.
    ///
    /// Every command appends a line, so the final file has all of them. Without
    /// the lock two commands read the same file set and one overwrites the
    /// other, which unique revision numbers alone would not show.
    /// Found by review.
    #[test]
    fn commands_are_applied_one_at_a_time_and_none_is_lost() {
        let (_dir, manager) = manager();
        let writers = 8usize;

        std::thread::scope(|scope| {
            for n in 0..writers {
                let manager = &manager;
                scope.spawn(move || {
                    // Read, change, submit. The read has to happen inside the
                    // lock or two threads see the same starting point.
                    for attempt in 0..50 {
                        let name = format!("c{n}-{attempt}");
                        let outcome = manager.submit(
                            command(
                                &name,
                                Payload::CreateFile {
                                    path: PathBuf::from(format!("notes/z{n}.md")),
                                    content: format!("# {n}\n"),
                                },
                            ),
                            100,
                        );
                        if outcome.is_ok() {
                            return;
                        }
                    }
                    panic!("thread {n} never got its command through");
                });
            }
        });

        // Every thread's file is there, so no command was lost to another.
        let revision = manager.generations.current().unwrap().unwrap();
        let directory = manager.generations.directory(revision);
        for n in 0..writers {
            let path = directory.join(format!("notes/z{n}.md"));
            assert!(path.is_file(), "thread {n}'s file is not in the generation");
        }
        assert_eq!(
            manager.generations.revisions().len(),
            writers,
            "a command did not become a revision"
        );
    }

    /// A command left staged that a later revision has already replaced is not
    /// activated at the next start.
    ///
    /// Command A flips and its step 5 fails, so its row stays `staged`.
    /// Command B then succeeds. Activating A at the next start would put A's
    /// configuration back over B's. Found by review.
    #[cfg(debug_assertions)]
    #[test]
    fn recovery_does_not_put_an_overtaken_command_back() {
        let (_dir, manager) = manager();
        manager
            .submit(command("a", replace("server.toml", "# from a\n")), 100)
            .unwrap();

        // What A's step-5 failure leaves: revision 1 is running and its row
        // still reads `staged`.
        manager
            .control
            .lock_for_tests()
            .execute(
                "UPDATE commands SET state = 'staged', finished_at = NULL WHERE id = 'a'",
                [],
            )
            .unwrap();

        // B lands on top of it.
        manager
            .submit(command("b", replace("server.toml", "# from b\n")), 200)
            .unwrap();
        assert_eq!(manager.generations.current().unwrap(), Some(2));

        let recovered = manager.recover(300).unwrap();
        assert_eq!(recovered.superseded, vec![id("a")]);
        assert!(recovered.finished.is_empty());

        assert_eq!(
            manager.generations.current().unwrap(),
            Some(2),
            "recovery put the older configuration back"
        );
        assert_eq!(running(&manager, "server.toml"), "# from b\n");
        assert_eq!(
            manager.control.get(&id("a")).unwrap().unwrap().state,
            CommandState::Failed
        );
    }

    /// Deleting a file the server cannot start without is refused.
    ///
    /// It passed every other check, because validation looked only at what was
    /// in the set rather than at what had to be. Found by review.
    #[test]
    fn deleting_a_file_the_server_needs_is_refused() {
        let (_dir, manager) = manager();

        for required in ["node.toml", "server.toml"] {
            let error = manager
                .submit(
                    command(
                        required,
                        Payload::DeleteFile {
                            path: PathBuf::from(required),
                        },
                    ),
                    100,
                )
                .err()
                .unwrap_or_else(|| panic!("{required} was deleted"));
            assert!(
                error.to_string().contains("cannot start without"),
                "{error}"
            );
        }

        assert_eq!(manager.generations.current().unwrap(), None);
    }

    /// A command cannot make a generation that the next command could not read
    /// back, including the command that would have removed the offending file.
    #[test]
    fn a_command_cannot_write_what_the_next_one_could_not_read() {
        let (_dir, manager) = manager();

        // Deeper than the reader walks.
        let mut deep = PathBuf::from("a");
        for _ in 0..MAX_DEPTH {
            deep = deep.join("down");
        }
        let error = manager
            .submit(
                command(
                    "deep",
                    Payload::CreateFile {
                        path: deep.join("note.toml"),
                        content: "# far down\n".into(),
                    },
                ),
                100,
            )
            .expect_err("that is deeper than the reader goes");
        assert!(error.to_string().contains("deep"), "{error}");

        // Larger than one file holds. `blocking.toml` is the file that can carry thousands
        // of entries, so one file has its own bound as well as the set.
        let error = manager
            .submit(
                command(
                    "big",
                    Payload::CreateFile {
                        path: PathBuf::from("big.toml"),
                        content: "x".repeat(crate::MAX_FILE_BYTES as usize + 1),
                    },
                ),
                200,
            )
            .expect_err("that is larger than one file holds");
        assert!(
            error.to_string().contains("one configuration file holds"),
            "{error}"
        );

        // Larger than the reader holds in total is the test below, at the edge.
        assert_eq!(manager.generations.current().unwrap(), None);
    }

    /// A generation of exactly `MAX_TOTAL_BYTES` commits through a command, and a command that
    /// adds one byte to it is refused, so nothing past the bound is written that the next command
    /// could not read back. The files are notes, which nothing parses, written into the config
    /// root from one buffer and adopted, so the test holds no payload of that size. The command of
    /// one byte more builds on the generation at the bound.
    #[test]
    fn a_generation_at_its_bound_commits_and_one_byte_more_does_not() {
        // The bound `09-authoritative-zones/04-zone-files.md` names, so a change of it is a
        // change of this line and of that file.
        assert_eq!(MAX_TOTAL_BYTES, 256 * 1024 * 1024);
        let (dir, manager) = manager();
        let root = dir.path().join("config");
        let base: u64 = read_set(&root)
            .unwrap()
            .values()
            .map(|(contents, _)| contents.len() as u64)
            .sum();
        let fill = vec![b'#'; usize::try_from(crate::MAX_FILE_BYTES).unwrap()];
        let notes = root.join("notes");
        std::fs::create_dir_all(&notes).unwrap();
        let mut left = MAX_TOTAL_BYTES - base;
        for at in 0.. {
            if left == 0 {
                break;
            }
            let size = left.min(crate::MAX_FILE_BYTES);
            let part = &fill[..usize::try_from(size).unwrap()];
            std::fs::write(notes.join(format!("fill-{at}.md")), part).unwrap();
            left -= size;
        }

        let revision = manager
            .adopt(100)
            .expect("a generation at its bound")
            .expect("it was adopted");
        let generation = manager.recorded_generation(revision).unwrap().unwrap();
        let total: u64 = generation.manifest.iter().map(|entry| entry.bytes).sum();
        assert_eq!(total, MAX_TOTAL_BYTES);

        let one_more = Payload::CreateFile {
            path: PathBuf::from("notes/one-more.md"),
            content: "#".into(),
        };
        let error = manager
            .submit(command("one-more", one_more), 200)
            .expect_err("one byte past the bound");
        assert!(
            error
                .to_string()
                .contains(&format!("would be larger than {MAX_TOTAL_BYTES} bytes")),
            "{error}"
        );
        assert_eq!(manager.generations.current().unwrap(), Some(revision));
    }

    /// A master file of exactly 16 MiB commits through a command and reads back from the config
    /// root, and one byte more is refused by the command.
    #[test]
    fn a_zone_file_at_its_bound_commits_and_one_past_it_does_not() {
        let (dir, manager) = manager();
        let at_bound = padded(ZONE_RECORDS, crate::MAX_ZONE_FILE_BYTES);
        let zone = |records: String| {
            Payload::Batch(vec![
                Payload::CreateFile {
                    path: PathBuf::from("zones/example-test/zone.toml"),
                    content: ZONE_META.into(),
                },
                Payload::CreateFile {
                    path: PathBuf::from("zones/example-test/records.zone"),
                    content: records,
                },
            ])
        };
        let error = manager
            .submit(command("over", zone(format!("{at_bound};"))), 100)
            .expect_err("one byte past the bound of a master file");
        assert!(error.to_string().contains("one zone file holds"), "{error}");
        manager
            .submit(command("at", zone(at_bound.clone())), 200)
            .expect("a master file at its bound");
        let read = read_set(&dir.path().join("config")).expect("the config root");
        assert_eq!(
            read[Path::new("zones/example-test/records.zone")].0.len() as u64,
            crate::MAX_ZONE_FILE_BYTES
        );
    }

    /// A list file of exactly 16 MiB under `blocklists/` commits through a command and reads back
    /// from the config root, and one byte more is refused by the command. Then a change
    /// of `server.toml` makes a second generation beside the list, and an edit of the checkout in
    /// place leaves the list of each kept generation as it was: the stage links the list only
    /// between generations, and the projection writes the checkout as a copy.
    #[test]
    fn a_list_file_at_its_bound_commits_and_an_edit_of_the_checkout_reaches_no_generation() {
        let (dir, manager) = manager();
        let list = "#".repeat(usize::try_from(crate::MAX_LIST_FILE_BYTES).unwrap());
        let create = |content: String| Payload::CreateFile {
            path: PathBuf::from("blocklists/ours.txt"),
            content,
        };
        let error = manager
            .submit(command("over", create(format!("{list}#"))), 100)
            .expect_err("one byte past the bound of a list file");
        let limit = crate::MAX_LIST_FILE_BYTES;
        assert!(
            error
                .to_string()
                .contains(&format!("one list file holds {limit}")),
            "{error}"
        );
        let first = manager
            .submit(command("at", create(list.clone())), 200)
            .expect("a list file at its bound")
            .revision;
        let checkout = dir.path().join("config/blocklists/ours.txt");
        assert_eq!(std::fs::read(&checkout).unwrap(), list.as_bytes());

        let second = manager
            .submit(command("server", replace("server.toml", "# two\n")), 300)
            .expect("a change beside the list")
            .revision;
        {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&checkout)
                .unwrap();
            file.write_all(b"edited.example\n").unwrap();
        }
        for revision in [first, second] {
            let generation = manager.recorded_generation(revision).unwrap().unwrap();
            manager.generations.verify(&generation).unwrap();
            let kept = manager
                .generations
                .directory(revision)
                .join("blocklists/ours.txt");
            assert_eq!(
                std::fs::read(&kept).unwrap(),
                list.as_bytes(),
                "revision {revision}"
            );
        }
    }

    /// `text` with one comment line after it, so the whole is `size` bytes and still reads.
    fn padded(text: &str, size: u64) -> String {
        let mut padded = String::from(text);
        padded.push(';');
        let fill = usize::try_from(size).unwrap() - padded.len() - 1;
        padded.push_str(&"x".repeat(fill));
        padded.push('\n');
        assert_eq!(padded.len() as u64, size);
        padded
    }

    /// The bounds read sizes alone, so a test at their edges needs no file of that size. A master
    /// file of a zone holds 16 MiB, every other file 4 MiB, and the whole set 256 MiB. The sets
    /// here are bytes and paths alone: whether a set is a whole configuration is another check.
    #[test]
    fn the_bounds_hold_at_their_edges() {
        use crate::{MAX_FILE_BYTES, MAX_ZONE_FILE_BYTES};
        let root = Path::new("/config");
        let zone = Path::new("zones/home-arpa/records.zone");
        let other = Path::new("blocking.toml");
        assert!(set_within_bounds(root, [(zone, MAX_ZONE_FILE_BYTES)]).is_ok());
        let error = set_within_bounds(root, [(zone, MAX_ZONE_FILE_BYTES + 1)]).unwrap_err();
        assert!(error.to_string().contains("one zone file holds"), "{error}");
        assert!(set_within_bounds(root, [(other, MAX_FILE_BYTES)]).is_ok());
        let error = set_within_bounds(root, [(other, MAX_FILE_BYTES + 1)]).unwrap_err();
        assert!(
            error.to_string().contains("one configuration file holds"),
            "{error}"
        );
        // A `.zone` name outside a zone directory is no master file, and keeps the bound of
        // every other file.
        let loose = Path::new("records.zone");
        assert!(set_within_bounds(root, [(loose, MAX_FILE_BYTES + 1)]).is_err());

        // Zone files at their bound that fill the whole set, and one byte more is past it.
        let count = MAX_TOTAL_BYTES / MAX_ZONE_FILE_BYTES;
        assert_eq!(MAX_ZONE_FILE_BYTES * count, MAX_TOTAL_BYTES);
        let zones: Vec<PathBuf> = (0..count)
            .map(|at| PathBuf::from(format!("zones/z{at}/records.zone")))
            .collect();
        let full = || {
            zones
                .iter()
                .map(|path| (path.as_path(), MAX_ZONE_FILE_BYTES))
        };
        assert!(set_within_bounds(root, full()).is_ok());
        let error = set_within_bounds(root, full().chain([(other, 1)])).unwrap_err();
        assert!(error.to_string().contains("larger than"), "{error}");
    }

    /// The walk of a config root reads a zone file past the bound of other files and within its
    /// own, and refuses another file of the same size.
    #[test]
    fn the_walk_reads_a_zone_file_past_the_bound_of_other_files() {
        let dir = tempfile::tempdir().unwrap();
        let zone = dir.path().join("zones/home-arpa");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("zone.toml"), ZONE_META).unwrap();
        let mut records = String::from(ZONE_RECORDS);
        while records.len() as u64 <= crate::MAX_FILE_BYTES {
            records.push_str("; a comment nobody reads\n");
        }
        std::fs::write(zone.join("records.zone"), &records).unwrap();
        let read = read_set(dir.path()).expect("a zone file within its own bound");
        assert_eq!(
            read[Path::new("zones/home-arpa/records.zone")].0.len(),
            records.len()
        );

        std::fs::write(dir.path().join("big.toml"), &records).unwrap();
        let error = read_set(dir.path()).expect_err("another file of that size");
        assert!(
            error.to_string().contains("one configuration file holds"),
            "{error}"
        );
    }

    /// A file under `blocklists/`, at any depth, holds 16 MiB, and a file of 5 MiB at another
    /// place is still refused, with the words of its own kind. Sixteen list files at their bound
    /// fill the whole set, and one byte more is past it. The sets here are bytes and paths alone.
    #[test]
    fn a_list_file_has_the_bound_of_its_place() {
        use crate::{MAX_FILE_BYTES, MAX_LIST_FILE_BYTES};
        // The bound that `11-console-parity/02-allow-and-block-lists.md` names.
        assert_eq!(MAX_LIST_FILE_BYTES, 16 * 1024 * 1024);
        let root = Path::new("/config");
        for list in ["blocklists/ours.txt", "blocklists/somebody/list.txt"] {
            let list = Path::new(list);
            assert_eq!(crate::max_bytes_of(list), MAX_LIST_FILE_BYTES, "{list:?}");
            assert!(set_within_bounds(root, [(list, MAX_LIST_FILE_BYTES)]).is_ok());
            let error = set_within_bounds(root, [(list, MAX_LIST_FILE_BYTES + 1)]).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&format!("one list file holds {MAX_LIST_FILE_BYTES}")),
                "{error}"
            );
        }
        // A list file at another place, a file named like the directory, and the directory spelled
        // another way keep the bound of every other file.
        let five = 5 * 1024 * 1024;
        for other in [
            "lists/ours.txt",
            "notes/blocklists/ours.txt",
            "blocklists.txt",
            "blocklists",
            "Blocklists/ours.txt",
            "./blocklists/ours.txt",
            "blocklists/../server.toml",
        ] {
            let other = Path::new(other);
            assert_eq!(crate::max_bytes_of(other), MAX_FILE_BYTES, "{other:?}");
            let error = set_within_bounds(root, [(other, five)]).unwrap_err();
            assert!(
                error.to_string().contains("one configuration file holds"),
                "{error}"
            );
        }

        let count = MAX_TOTAL_BYTES / MAX_LIST_FILE_BYTES;
        assert_eq!(MAX_LIST_FILE_BYTES * count, MAX_TOTAL_BYTES);
        let lists: Vec<PathBuf> = (0..count)
            .map(|at| PathBuf::from(format!("blocklists/l{at}.txt")))
            .collect();
        let full = || {
            lists
                .iter()
                .map(|path| (path.as_path(), MAX_LIST_FILE_BYTES))
        };
        assert!(set_within_bounds(root, full()).is_ok());
        let one = Path::new("server.toml");
        let error = set_within_bounds(root, full().chain([(one, 1)])).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("larger than {MAX_TOTAL_BYTES} bytes in total")),
            "{error}"
        );
    }

    /// The walk of a config root reads a list file of 16 MiB under `blocklists/` and refuses one
    /// byte more, before it reads the file, and refuses a file of 5 MiB at another place.
    #[test]
    fn the_walk_reads_a_list_file_at_its_bound_and_not_past_it() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("blocklists")).unwrap();
        let path = dir.path().join("blocklists/ours.txt");
        let bound = usize::try_from(crate::MAX_LIST_FILE_BYTES).unwrap();
        std::fs::write(&path, vec![b'#'; bound]).unwrap();
        let read = read_set(dir.path()).expect("a list file at its bound");
        assert_eq!(read[Path::new("blocklists/ours.txt")].0.len(), bound);

        std::fs::write(&path, vec![b'#'; bound + 1]).unwrap();
        let error = read_set(dir.path()).expect_err("one byte past the bound");
        assert!(
            error
                .to_string()
                .contains(&format!("one list file holds {bound}")),
            "{error}"
        );

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(dir.path().join("lists")).unwrap();
        std::fs::write(
            dir.path().join("lists/ours.txt"),
            vec![b'#'; 5 * 1024 * 1024],
        )
        .unwrap();
        let error = read_set(dir.path()).expect_err("a list of 5 MiB at another place");
        assert!(
            error.to_string().contains("one configuration file holds"),
            "{error}"
        );
    }

    /// The walk hands each file over as it reads it, and can still refuse the whole directory
    /// after: here the file past `MAX_FILES_READ`, after it handed over `MAX_FILES_READ` of them.
    /// So a visitor acts only on `Ok`, and `read_set` gives no set. A directory at the bound walks.
    #[test]
    fn the_walk_can_refuse_after_it_handed_files_over() {
        let dir = tempfile::tempdir().unwrap();
        let blocklists = dir.path().join("blocklists");
        std::fs::create_dir_all(&blocklists).unwrap();
        for at in 0..MAX_FILES_READ {
            std::fs::write(blocklists.join(format!("l{at}.txt")), "").unwrap();
        }
        let mut seen = 0usize;
        walk_set(dir.path(), |_, _, _| {
            seen += 1;
            Ok(())
        })
        .expect("a directory at the bound");
        assert_eq!(seen, MAX_FILES_READ);

        std::fs::write(blocklists.join("one-more.txt"), "").unwrap();
        let mut seen = 0usize;
        let error = walk_set(dir.path(), |_, _, _| {
            seen += 1;
            Ok(())
        })
        .expect_err("one file past the bound");
        assert_eq!(
            seen, MAX_FILES_READ,
            "the files it handed over before it refused"
        );
        assert!(error.to_string().contains("holds more than"), "{error}");
        assert!(read_set(dir.path()).is_err());
    }

    /// A file of a generation is read for the config root only where it is the regular file, within
    /// its bound, that its manifest records. Each entry here records the digest of the bytes the
    /// file holds, or that its target holds, so each refusal is the one its case names, not a
    /// mismatch. A pipe is the test of the pass in the watcher, which waits with a bound.
    #[test]
    fn a_generation_file_is_read_only_as_it_was_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let entry = |name: &str, contents: &[u8]| crate::generation::FileEntry {
            path: PathBuf::from(name),
            bytes: contents.len() as u64,
            digest: crate::generation::digest_of(contents),
            scope: crate::generation::Scope::Shared,
        };
        let refusal = |entry: &crate::generation::FileEntry| {
            read_recorded(dir.path(), entry)
                .expect_err("it is refused")
                .to_string()
        };

        let bound = usize::try_from(crate::MAX_FILE_BYTES).unwrap();
        let at_the_bound = vec![b'#'; bound];
        std::fs::write(dir.path().join("server.toml"), &at_the_bound).unwrap();
        let read = read_recorded(dir.path(), &entry("server.toml", &at_the_bound)).unwrap();
        assert_eq!(read, at_the_bound, "a file at its bound, as recorded");

        let past_the_bound = vec![b'#'; bound + 1];
        std::fs::write(dir.path().join("server.toml"), &past_the_bound).unwrap();
        let why = refusal(&entry("server.toml", &past_the_bound));
        assert!(why.contains("is larger than"), "{why}");

        std::fs::write(dir.path().join("server.toml"), "# damaged\n").unwrap();
        let why = refusal(&entry("server.toml", b"# recorded\n"));
        assert!(why.contains("does not match what was recorded"), "{why}");

        std::fs::write(dir.path().join("target.toml"), "# recorded\n").unwrap();
        std::os::unix::fs::symlink("target.toml", dir.path().join("linked.toml")).unwrap();
        let why = refusal(&entry("linked.toml", b"# recorded\n"));
        assert!(why.contains("linked.toml"), "{why}");
    }

    /// A command that changes nothing is found running, with the revision that holds its content,
    /// and a command that changes something is applied. The check reads only the files the payload
    /// names, so a change it names nothing of, and a batch that undoes itself, are the cases where
    /// a check of fewer files could answer otherwise than a check of the whole set.
    #[test]
    fn a_command_that_changes_nothing_is_found_running_and_a_change_is_not() {
        let (_dir, manager) = manager();
        let first = manager
            .submit(command("c1", replace("server.toml", "# one\n")), 100)
            .unwrap();

        let unchanged = |name: &str, payload: Payload| match manager
            .submit_if_changed(command(name, payload), 200)
        {
            Err(CommandError::AlreadyApplied(applied)) => {
                assert_eq!(applied.revision, first.revision, "{name}");
            }
            other => panic!("{name} was not found running: {other:?}"),
        };
        unchanged("same", replace("server.toml", "# one\n"));
        let note = PathBuf::from("notes/passing.md");
        unchanged(
            "undone",
            Payload::Batch(vec![
                Payload::CreateFile {
                    path: note.clone(),
                    content: "# here and gone\n".into(),
                },
                Payload::DeleteFile { path: note.clone() },
            ]),
        );

        let missing = manager
            .submit_if_changed(command("missing", Payload::DeleteFile { path: note }), 300)
            .expect_err("there is no such file");
        assert!(
            !matches!(missing, CommandError::AlreadyApplied(_)),
            "{missing:?}"
        );
        let changed = manager
            .submit_if_changed(command("c2", replace("server.toml", "# two\n")), 400)
            .expect("a change");
        // A refused command spends a number too, so the change is past it.
        assert!(changed.revision > first.revision, "{changed:?}");
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(changed.revision)
        );
    }

    /// The check of the files a payload names gives the answer a comparison of the whole running
    /// set gives, which is what it replaced. Each payload is judged both ways on one running
    /// revision: its content left alone, changed, named twice, set to what it holds, deleted and
    /// made again, naming a file that is not there, naming a file of the scope of this node, or
    /// naming a file the walk skips. Review found the last two answered otherwise.
    #[test]
    fn the_check_of_touched_files_answers_as_the_whole_set_does() {
        let (_dir, manager) = manager();
        manager
            .submit(
                command("c1", replace("server.toml", "max_retries = 2\n")),
                100,
            )
            .unwrap();
        manager
            .submit(
                command(
                    "c2",
                    replace("node.toml", "listen = [\"127.0.0.1:5353\"]\n"),
                ),
                110,
            )
            .unwrap();
        let revision = manager.generations.current().unwrap().unwrap();
        let node_text = String::from_utf8(
            manager.files_of(revision).unwrap()[Path::new("node.toml")]
                .0
                .clone(),
        )
        .unwrap();
        let update = {
            let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
            bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
            bytes.extend_from_slice(b"\x03new\x07example\x04test\x00");
            bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 9]);
            dns_proto::Update::parse(&bytes).unwrap().into_owned()
        };
        let set = |value: &str| Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: "max_retries".into(),
            value: value.into(),
        };
        let unset = |path: &str, setting: &str| Payload::Unset {
            path: PathBuf::from(path),
            setting: setting.into(),
        };
        let note = |content: &str| Payload::CreateFile {
            path: PathBuf::from("notes/a.md"),
            content: content.into(),
        };
        let delete = |path: &str| Payload::DeleteFile {
            path: PathBuf::from(path),
        };
        let payloads = [
            replace("server.toml", "max_retries = 2\n"),
            replace("server.toml", "max_retries = 3\n"),
            replace("missing.toml", "x\n"),
            set("2"),
            set("3"),
            unset("server.toml", "max_retries"),
            unset("server.toml", "minimum_ttl"),
            unset("missing.toml", "max_retries"),
            Payload::Batch(vec![set("3"), unset("server.toml", "max_retries")]),
            note("# a\n"),
            delete("notes/a.md"),
            delete("server.toml"),
            Payload::Batch(vec![note("# a\n"), delete("notes/a.md")]),
            Payload::Batch(vec![
                replace("server.toml", "max_retries = 3\n"),
                replace("server.toml", "max_retries = 2\n"),
            ]),
            Payload::Batch(vec![set("3"), replace("node.toml", "# changed\n")]),
            Payload::Batch(vec![]),
            Payload::Adopt,
            Payload::Rollback { to: revision },
            Payload::Batch(vec![
                delete("server.toml"),
                Payload::CreateFile {
                    path: PathBuf::from("server.toml"),
                    content: "max_retries = 2\n".into(),
                },
            ]),
            replace("node.toml", &node_text),
            Payload::Set {
                path: PathBuf::from("node.toml"),
                setting: "listen".into(),
                value: "[\"127.0.0.1:5353\"]".into(),
            },
            replace("notes/draft.md~", "# left behind\n"),
            Payload::Checkpoint {
                zone: zone::ZoneId::new("example-test").unwrap(),
                head: crate::generation::JournalMark {
                    journal: [0; 16],
                    sequence: 1,
                    checksum: [0; 32],
                },
            },
            Payload::ZoneUpdate {
                zone: zone::ZoneId::new("example-test").unwrap(),
                update,
                sender: std::net::IpAddr::from([192, 0, 2, 1]),
                transport: tadoru_core::Transport::Udp,
            },
            Payload::Batch(vec![Payload::Adopt]),
            Payload::Batch(vec![Payload::Batch(vec![replace(
                "server.toml",
                "max_retries = 2\n",
            )])]),
            Payload::Batch(vec![Payload::Rollback { to: revision }]),
        ];
        for (at, payload) in payloads.into_iter().enumerate() {
            let running = manager.files_of(revision).unwrap();
            let mut next = running.clone();
            let whole =
                apply_payload(&payload, &mut next, &manager.roots).is_ok() && next == running;
            let found = manager
                .already_running(&command(&format!("p{at}"), payload.clone()))
                .unwrap()
                .is_some();
            assert_eq!(found, whole, "{payload:?}");
        }
    }

    /// The close of the applier waits for the writer that holds its lock, and that writer finishes.
    /// A command stops in its preflight, under the lock, and the close does not return until the
    /// command goes on. The command then lands, and the next one is refused.
    #[test]
    fn close_waits_for_the_writer_that_holds_the_lock() {
        use std::sync::mpsc;
        let (_dir, manager) = manager();
        let (entered, inside) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let manager = Arc::new(manager.with_preflight(Box::new(move |_| {
            let _ = entered.send(());
            let _ = released
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .recv();
            Ok(())
        })));

        let writing = Arc::clone(&manager);
        let writer = std::thread::spawn(move || {
            writing.submit(command("held", replace("server.toml", "# held\n")), 100)
        });
        inside
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the command reached its preflight");
        let (closed, done) = mpsc::channel();
        let closing = Arc::clone(&manager);
        let closer = std::thread::spawn(move || {
            closing.close();
            let _ = closed.send(());
        });
        assert!(
            done.recv_timeout(std::time::Duration::from_millis(100))
                .is_err(),
            "the close returned while a command held the lock"
        );
        release.send(()).unwrap();
        done.recv_timeout(std::time::Duration::from_secs(10))
            .expect("the close returned once the command finished");
        closer.join().unwrap();

        let applied = writer
            .join()
            .unwrap()
            .expect("the command that held the lock landed");
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(applied.revision)
        );
        let refused = manager
            .submit(command("after", replace("server.toml", "# after\n")), 200)
            .expect_err("a command after the close");
        assert!(matches!(refused, CommandError::Stopping), "{refused:?}");
    }

    /// Each writer of a closed applier refuses before it reads or writes anything: no row, no
    /// revision, no file of the config root and no record of what this server wrote.
    #[test]
    fn a_closed_manager_writes_nothing() {
        let (dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# one\n")), 100)
            .unwrap();
        let revision = manager.generations.current().unwrap();
        let unserved = manager.snapshot_of(revision.unwrap()).unwrap();
        let rows = manager.audit(0, 1_000).unwrap().len();
        let root = dir.path().join("config/server.toml");
        let text = std::fs::read(&root).unwrap();
        let state = dir.path().join("state").join(crate::projected::FILE);
        let record = std::fs::read(&state).unwrap();
        manager.close();

        let stopping = |site: &str, outcome: Result<(), CommandError>| {
            assert!(
                matches!(outcome, Err(CommandError::Stopping)),
                "{site}: {outcome:?}"
            );
        };
        let zone = zone::ZoneId::new("example-test").unwrap();
        stopping(
            "submit",
            manager
                .submit(command("s", replace("server.toml", "# s\n")), 200)
                .map(drop),
        );
        stopping(
            "submit_if_changed",
            manager
                .submit_if_changed(command("i", replace("server.toml", "# i\n")), 200)
                .map(drop),
        );
        stopping(
            "apply_all",
            manager
                .apply_all(
                    |_| -> Result<(Vec<Command>, ()), CommandError> {
                        panic!("a closed applier decided")
                    },
                    200,
                )
                .map(drop),
        );
        stopping("reproject", manager.reproject().map(drop));
        stopping(
            "restore_missing",
            manager
                .restore_missing(&[PathBuf::from("server.toml")])
                .map(drop),
        );
        stopping("recover", manager.recover(200).map(drop));
        stopping(
            "checkpoint",
            manager.checkpoint(&zone, by_hand(), 200).map(drop),
        );
        stopping(
            "replay_and_publish",
            manager
                .replay_and_publish(unserved, |_| -> Result<(), CommandError> {
                    panic!("a closed applier published")
                })
                .map(drop),
        );
        let update = manager.submit_update_while(
            command("u", replace("server.toml", "# u\n")),
            200,
            &|| true,
            &|| 200,
        );
        assert!(
            matches!(&update, Err(UpdateFailed::Command(CommandError::Stopping))),
            "{update:?}"
        );
        assert_eq!(update.unwrap_err().rcode(), dns_proto::Rcode::SERVFAIL);
        manager.note_due_for_tests(&zone);
        assert!(
            manager
                .run_one_due_checkpoint(200, std::time::Instant::now(), false)
                .is_none()
        );

        assert_eq!(
            manager.audit(0, 1_000).unwrap().len(),
            rows,
            "a row was written"
        );
        assert_eq!(manager.generations.current().unwrap(), revision);
        assert_eq!(std::fs::read(&root).unwrap(), text);
        assert_eq!(std::fs::read(&state).unwrap(), record);
    }

    /// A writer that queued on the lock before the close, behind the writer that held it, refuses
    /// too, even where it gets the lock before the close does. Writer A stops in its preflight
    /// with the lock, writer B waits for the lock, and then the close begins. Once A goes on, A
    /// lands and B answers `Stopping`. The gate alone let B write after A. Review found it.
    #[test]
    fn a_writer_queued_before_the_close_refuses() {
        use std::sync::mpsc;
        use std::time::Duration;
        let (_dir, manager) = manager();
        let (entered, inside) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let manager = Arc::new(manager.with_preflight(Box::new(move |_| {
            let _ = entered.send(());
            let _ = released
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .recv_timeout(Duration::from_secs(10));
            Ok(())
        })));
        let submit = |name: &'static str, text: &'static str| {
            let writing = Arc::clone(&manager);
            std::thread::spawn(move || {
                writing.submit(command(name, replace("server.toml", text)), 100)
            })
        };

        let a = submit("a", "# a\n");
        inside
            .recv_timeout(Duration::from_secs(10))
            .expect("A reached its preflight");
        let b = submit("b", "# b\n");
        // Time for B to queue on the lock, then for the close to begin and queue behind it.
        std::thread::sleep(Duration::from_millis(200));
        let closing = Arc::clone(&manager);
        let closer = std::thread::spawn(move || closing.close());
        std::thread::sleep(Duration::from_millis(200));
        release.send(()).unwrap();
        // B can reach a preflight where it was not refused, and it is let go there too.
        let _ = release.send(());

        let landed = a.join().unwrap().expect("A held the lock first, and lands");
        let refused = b.join().unwrap().expect_err("B queued before the close");
        assert!(matches!(refused, CommandError::Stopping), "{refused:?}");
        closer.join().unwrap();
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(landed.revision)
        );
    }

    /// A second close changes nothing, and nothing opens the applier again.
    #[test]
    fn close_is_idempotent_and_stays_closed() {
        let (_dir, manager) = manager();
        manager.close();
        manager.close();
        let refused = manager
            .submit(command("c1", replace("server.toml", "# one\n")), 100)
            .expect_err("a closed applier");
        assert!(matches!(refused, CommandError::Stopping), "{refused:?}");
        assert_eq!(manager.generations.current().unwrap(), None);
    }

    /// A name the walk skips is no file of a revision to the reader of one file, as it is none to
    /// the reader of the whole set, even where such a file sits in the directory of the revision.
    /// A command cannot write one any more, so the test puts it there.
    #[test]
    fn a_file_of_a_revision_is_none_where_the_walk_skips_its_name() {
        let (_dir, manager) = manager();
        let revision = manager.adopt(100).unwrap().unwrap();
        let draft = PathBuf::from("draft.md~");
        let there = manager.generations.directory(revision).join(&draft);
        let directory = manager.generations.directory(revision);
        let mode = std::fs::metadata(&directory).unwrap().permissions();
        let mut open = mode.clone();
        #[allow(clippy::permissions_set_readonly_false)]
        open.set_readonly(false);
        std::fs::set_permissions(&directory, open).unwrap();
        std::fs::write(&there, "# left behind\n").unwrap();
        std::fs::set_permissions(&directory, mode).unwrap();
        assert!(!manager.files_of(revision).unwrap().contains_key(&draft));
        assert_eq!(manager.file_of(revision, &draft).unwrap(), None);
    }

    /// One file of a revision is read alone, as its manifest records it: the bytes of a file the
    /// revision holds, `None` for a path it does not hold, and a refusal for a damaged copy and for
    /// a revision with no record.
    #[test]
    fn a_file_of_a_revision_is_read_alone_as_recorded() {
        let (_dir, manager) = manager();
        let applied = manager
            .submit(command("c1", replace("server.toml", "# one\n")), 100)
            .unwrap();
        let revision = applied.revision;
        let server = Path::new("server.toml");
        assert_eq!(
            manager.file_of(revision, server).unwrap().as_deref(),
            Some(&b"# one\n"[..])
        );
        assert_eq!(
            manager.file_of(revision, Path::new("absent.toml")).unwrap(),
            None
        );
        let error = manager.file_of(revision + 1, server).unwrap_err();
        assert!(error.to_string().contains("no record"), "{error}");
        for outside in [
            "../server.toml",
            "/etc/hostname",
            "",
            "notes/../server.toml",
        ] {
            assert_eq!(
                manager.file_of(revision, Path::new(outside)).unwrap(),
                None,
                "{outside:?}"
            );
        }

        // A file the manifest does not name, standing in the generation anyway, is damage
        // rather than a file that is not there.
        let unrecorded = manager
            .generations
            .directory(revision)
            .join("unrecorded.toml");
        std::fs::write(&unrecorded, "# not recorded\n").unwrap();
        let error = manager
            .file_of(revision, Path::new("unrecorded.toml"))
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("is in the generation and not in what was recorded for it"),
            "{error}"
        );
        std::fs::remove_file(&unrecorded).unwrap();

        let copy = manager.generations.directory(revision).join("server.toml");
        let mut permissions = std::fs::metadata(&copy).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&copy, permissions).unwrap();
        std::fs::write(&copy, "# damaged on disk\n").unwrap();
        let error = manager.file_of(revision, server).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not match what was recorded"),
            "{error}"
        );
    }

    /// The files of one zone, read from the manifest, are the files of that zone in the whole
    /// running set: its `zone.toml`, its `records.zone` and the file it includes, and nothing of
    /// another zone, whose id here starts with the first one's. A zone the revision does not hold
    /// has no files.
    #[test]
    fn the_files_of_a_zone_are_those_of_the_whole_set() {
        let (_dir, manager) = manager();
        let files = |zone: &str, name: &str, content: &str| Payload::CreateFile {
            path: PathBuf::from(format!("zones/{zone}/{name}")),
            content: content.into(),
        };
        let other_meta = ZONE_META.replace("example.test", "example.test.other");
        let other_records = ZONE_RECORDS.replace("example.test", "example.test.other");
        manager
            .submit(
                command(
                    "zones",
                    Payload::Batch(vec![
                        files("example-test", "zone.toml", ZONE_META),
                        files(
                            "example-test",
                            "records.zone",
                            &format!("{ZONE_RECORDS}$INCLUDE more.zone\n"),
                        ),
                        files("example-test", "more.zone", "more IN A 192.0.2.7\n"),
                        files("example-test-other", "zone.toml", &other_meta),
                        files("example-test-other", "records.zone", &other_records),
                        Payload::CreateFile {
                            path: PathBuf::from("notes/a.md"),
                            content: "# a note\n".into(),
                        },
                    ]),
                ),
                100,
            )
            .unwrap();
        let revision = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        let whole = manager.files_of(revision).unwrap();
        for zone in ["example-test", "example-test-other", "absent-test"] {
            let id = zone::ZoneId::new(zone).unwrap();
            let inside = Path::new("zones").join(zone);
            let expected: FileSet = whole
                .iter()
                .filter(|(path, _)| path.parent() == Some(inside.as_path()))
                .map(|(path, entry)| (path.clone(), entry.clone()))
                .collect();
            let read = manager.zone_files_in(&record, &id).unwrap();
            assert_eq!(read, expected, "{zone}");
        }
        let id = zone::ZoneId::new("example-test").unwrap();
        assert_eq!(manager.zone_files_in(&record, &id).unwrap().len(), 3);

        // An editor's leaving in the directory is no file of the zone, as the walk skips it.
        let directory = manager.generations.directory(revision);
        std::fs::write(
            directory.join("zones/example-test/records.zone~"),
            "; old\n",
        )
        .unwrap();
        assert_eq!(manager.zone_files_in(&record, &id).unwrap().len(), 3);
    }

    /// With no record to use, a projection rebuilds the record only where it left the config root
    /// holding the whole generation. A damaged file is not written, so the config root does not
    /// hold it, and a record rebuilt then names bytes this server never wrote there. Review found
    /// the rebuild looking only at the files that were left as edits.
    #[test]
    fn a_damaged_file_keeps_a_lost_record_from_being_rebuilt() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");
        let state = dir.path().join("state");
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();
        let revision = manager.generations.current().unwrap().unwrap();
        let generation = manager.recorded_generation(revision).unwrap().unwrap();

        std::fs::remove_file(state.join(crate::projected::FILE)).unwrap();
        std::fs::remove_file(root.join("server.toml")).unwrap();
        let copy = manager.generations.directory(revision).join("server.toml");
        let mut permissions = std::fs::metadata(&copy).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&copy, permissions).unwrap();
        std::fs::write(&copy, "# damaged on disk\n").unwrap();

        let done = manager.project(&generation, Overwrite::NotEdits).unwrap();
        assert_eq!(done.damaged.len(), 1, "{done:?}");
        assert_eq!(done.left, Vec::<PathBuf>::new(), "{done:?}");
        assert!(!root.join("server.toml").exists());
        assert!(
            Record::read(&state).usable().is_none(),
            "it rebuilt the record over a file it did not write"
        );
    }

    /// The config root follows what is running, so a person reading it sees the
    /// configuration the server is on.
    #[test]
    fn the_config_root_follows_the_generation() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");

        manager
            .submit(
                command("c1", replace("server.toml", "# from a command\n")),
                100,
            )
            .unwrap();

        assert_eq!(
            std::fs::read_to_string(root.join("server.toml")).unwrap(),
            "# from a command\n"
        );
        // And what the command did not touch is untouched.
        assert!(
            std::fs::read_to_string(root.join("node.toml"))
                .unwrap()
                .contains("listen")
        );
    }

    /// A file the generation does not have leaves the config root too, or the
    /// next reconcile reads it as a file somebody added.
    #[test]
    fn a_deleted_file_leaves_the_config_root() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");

        manager
            .submit(
                command(
                    "add",
                    Payload::CreateFile {
                        path: PathBuf::from("notes/example.md"),
                        content: "# a note\n".into(),
                    },
                ),
                100,
            )
            .unwrap();
        assert!(root.join("notes/example.md").is_file());

        manager
            .submit(
                command(
                    "remove",
                    Payload::DeleteFile {
                        path: PathBuf::from("notes/example.md"),
                    },
                ),
                200,
            )
            .unwrap();
        assert!(!root.join("notes/example.md").exists());
    }

    /// Only what differs is written. A projection that touched every file on
    /// every command would make the watcher see its own work as a new edit.
    #[test]
    fn projecting_writes_only_what_differs() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");

        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();
        let untouched = std::fs::metadata(root.join("node.toml"))
            .unwrap()
            .modified()
            .unwrap();

        let revision = manager.generations.current().unwrap().unwrap();
        let generation = manager.recorded_generation(revision).unwrap().unwrap();

        // Running it again over a finished projection does nothing at all.
        let again = manager.project(&generation, Overwrite::Edits).unwrap();
        assert!(
            again.is_empty(),
            "a second projection wrote something: {again:?}"
        );
        assert_eq!(
            std::fs::metadata(root.join("node.toml"))
                .unwrap()
                .modified()
                .unwrap(),
            untouched,
            "a file that did not change was rewritten"
        );
    }

    /// An edit that arrives while a command is being applied is overwritten,
    /// because an editor holds no lock. What it must not do is lose the text.
    #[test]
    fn an_edit_the_projection_overwrites_is_kept() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");

        manager
            .submit(
                command("c1", replace("server.toml", "# from a command\n")),
                100,
            )
            .unwrap();

        // Somebody saves. Nothing records it: the watcher is not what this test
        // is about, and this is exactly the window where it would not have.
        std::fs::write(root.join("server.toml"), "# typed by a person\n").unwrap();

        // A second command lands, and its projection overwrites that save.
        manager
            .submit(command("c2", replace("node.toml", "# and node too\n")), 200)
            .unwrap();

        let kept: Vec<PathBuf> = std::fs::read_dir(dir.path().join("state").join(RESCUED))
            .expect("nothing was kept at all")
            .flatten()
            .map(|entry| entry.path())
            .collect();
        assert_eq!(kept.len(), 1, "the edit was not kept: {kept:?}");
        assert_eq!(
            std::fs::read_to_string(&kept[0]).unwrap(),
            "# typed by a person\n"
        );
        assert!(
            kept[0].to_string_lossy().contains("server.toml"),
            "the copy does not say which file it was: {}",
            kept[0].display()
        );

        // And the config root is back to what is running.
        assert_eq!(
            std::fs::read_to_string(root.join("server.toml")).unwrap(),
            "# from a command\n"
        );
    }

    /// Two edits of one file that are both overwritten become two copies, not
    /// one written over the other.
    #[test]
    fn two_overwritten_edits_are_two_copies() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");
        manager
            .submit(command("c1", replace("server.toml", "# running\n")), 100)
            .unwrap();

        for (n, text) in ["# first save\n", "# second save\n"].iter().enumerate() {
            std::fs::write(root.join("server.toml"), text).unwrap();
            manager
                .submit(
                    command(
                        &format!("c{}", n + 2),
                        replace("node.toml", &format!("# {n}\n")),
                    ),
                    200,
                )
                .unwrap();
        }

        let kept: Vec<PathBuf> = std::fs::read_dir(dir.path().join("state").join(RESCUED))
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .collect();
        assert_eq!(kept.len(), 2, "one copy overwrote the other: {kept:?}");

        let mut texts: Vec<String> = kept
            .iter()
            .map(|path| std::fs::read_to_string(path).unwrap())
            .collect();
        texts.sort();
        assert_eq!(texts, vec!["# first save\n", "# second save\n"]);
    }

    /// A file that matches the previous generation was nobody's edit, so
    /// overwriting it keeps no copy. Otherwise every command through the API
    /// would leave one.
    #[test]
    fn an_ordinary_overwrite_keeps_no_copy() {
        let (dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();
        manager
            .submit(command("c2", replace("server.toml", "# second\n")), 200)
            .unwrap();

        let rescued = dir.path().join("state").join(RESCUED);
        assert!(
            !rescued.exists() || std::fs::read_dir(&rescued).unwrap().next().is_none(),
            "an ordinary command left a copy behind"
        );
    }

    /// A projection interrupted by a crash is finished at the next start.
    ///
    /// What that leaves is a config root still holding the **previous**
    /// generation's text, which is how it is told apart from a save.
    #[test]
    fn a_projection_left_half_done_is_finished_at_startup() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();
        manager
            .submit(command("c2", replace("server.toml", "# second\n")), 200)
            .unwrap();

        // What a crash between the flip and the projection leaves: the config
        // root still holds revision 1's text, and the record still says so,
        // because it is written as each file lands.
        let previous = std::fs::read(manager.generations.directory(1).join("server.toml")).unwrap();
        std::fs::write(root.join("server.toml"), &previous).unwrap();
        let mut written = record(&manager.roots.state.path);
        written.set(Path::new("server.toml"), &previous);
        written.write(&manager.roots.state.path).unwrap();

        manager.recover(300).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("server.toml")).unwrap(),
            "# second\n",
            "the config root was left out of step"
        );
    }

    /// An edit made while the server was stopped is left for the reconcile.
    ///
    /// The spec promises the reconcile picks it up and turns it into a
    /// command. Projecting over it at startup would throw the save away before
    /// anything could. Found by review.
    #[test]
    fn an_edit_made_while_stopped_is_left_for_the_reconcile() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();
        manager
            .submit(command("c2", replace("server.toml", "# second\n")), 200)
            .unwrap();

        // Somebody edits while it is not running. This matches no generation.
        std::fs::write(root.join("server.toml"), "# typed while it was down\n").unwrap();

        manager.recover(300).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("server.toml")).unwrap(),
            "# typed while it was down\n",
            "startup wrote over an edit the reconcile was going to pick up"
        );

        // And no copy was kept, because nothing was lost.
        let rescued = dir.path().join("state").join(RESCUED);
        assert!(
            !rescued.exists() || std::fs::read_dir(&rescued).unwrap().next().is_none(),
            "an edit that was left alone was also copied"
        );
    }

    /// A save that races a command is overwritten and kept; one made while the
    /// server was down is left alone. Same predicate, opposite action.
    #[test]
    fn the_two_projections_differ_only_in_what_they_do_about_an_edit() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();

        let revision = manager.generations.current().unwrap().unwrap();
        let generation = manager.recorded_generation(revision).unwrap().unwrap();

        std::fs::write(root.join("server.toml"), "# a save\n").unwrap();
        let left = manager.project(&generation, Overwrite::NotEdits).unwrap();
        assert_eq!(left.left, vec![PathBuf::from("server.toml")]);
        assert!(left.written.is_empty());
        assert_eq!(
            std::fs::read_to_string(root.join("server.toml")).unwrap(),
            "# a save\n"
        );

        let taken = manager.project(&generation, Overwrite::Edits).unwrap();
        assert_eq!(taken.rescued.len(), 1);
        assert_eq!(taken.written, vec![PathBuf::from("server.toml")]);
        assert_eq!(
            std::fs::read_to_string(root.join("server.toml")).unwrap(),
            "# first\n"
        );
    }

    /// The projection will not read or write through anything but a plain file
    /// in plain directories.
    ///
    /// A pipe blocks the writer for as long as nobody writes to it, and this
    /// runs holding the one lock there is, so it would stop every command. A
    /// link is followed out of the config root and then written through.
    /// Found by review.
    #[cfg(unix)]
    #[test]
    fn the_projection_refuses_a_path_it_should_not_write_through() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");
        manager
            .submit(command("c1", replace("server.toml", "# running\n")), 100)
            .unwrap();

        let revision = manager.generations.current().unwrap().unwrap();
        let generation = manager.recorded_generation(revision).unwrap().unwrap();

        // A link where the file should be, pointing outside the root.
        let elsewhere = dir.path().join("elsewhere.toml");
        std::fs::write(&elsewhere, "# not the config root\n").unwrap();
        std::fs::remove_file(root.join("server.toml")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join("server.toml")).unwrap();

        let error = manager
            .project(&generation, Overwrite::Edits)
            .expect_err("that is a link");
        assert!(error.to_string().contains("symbolic link"), "{error}");
        assert_eq!(
            std::fs::read_to_string(&elsewhere).unwrap(),
            "# not the config root\n",
            "it wrote through the link"
        );
    }

    /// A directory standing where a file belongs is refused rather than read.
    #[test]
    fn the_projection_refuses_something_that_is_not_a_file() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");
        manager
            .submit(command("c1", replace("server.toml", "# running\n")), 100)
            .unwrap();

        let revision = manager.generations.current().unwrap().unwrap();
        let generation = manager.recorded_generation(revision).unwrap().unwrap();

        std::fs::remove_file(root.join("server.toml")).unwrap();
        std::fs::create_dir(root.join("server.toml")).unwrap();

        let error = manager
            .project(&generation, Overwrite::Edits)
            .expect_err("that is a directory");
        assert!(error.to_string().contains("regular file"), "{error}");
    }

    /// A save that races a file being deleted is kept too. Removing the file
    /// takes its text with it.
    #[test]
    fn an_edit_removed_by_a_deletion_is_kept() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");

        manager
            .submit(
                command(
                    "add",
                    Payload::CreateFile {
                        path: PathBuf::from("notes/example.md"),
                        content: "# a note\n".into(),
                    },
                ),
                100,
            )
            .unwrap();

        // Somebody edits the zone while a delete is on its way.
        std::fs::write(root.join("notes/example.md"), "# edited before it went\n").unwrap();

        manager
            .submit(
                command(
                    "remove",
                    Payload::DeleteFile {
                        path: PathBuf::from("notes/example.md"),
                    },
                ),
                200,
            )
            .unwrap();

        let kept: Vec<PathBuf> = std::fs::read_dir(dir.path().join("state").join(RESCUED))
            .expect("nothing was kept")
            .flatten()
            .map(|entry| entry.path())
            .collect();
        assert_eq!(kept.len(), 1, "the edit went with the file: {kept:?}");
        assert_eq!(
            std::fs::read_to_string(&kept[0]).unwrap(),
            "# edited before it went\n"
        );
        assert!(!root.join("notes/example.md").exists());
    }

    /// Two projections that fail in a row leave the config root further back
    /// than the parent of what is running. Comparing against the parent then
    /// reads that stale text as somebody's edit, and the reconcile puts an old
    /// configuration back. The marker is what stops it. Found by review.
    #[test]
    fn a_run_of_failed_projections_does_not_turn_stale_text_into_an_edit() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");

        manager
            .submit(command("c1", replace("server.toml", "# a\n")), 100)
            .unwrap();

        // Two more revisions land, and neither projection reaches the disk.
        for (n, text) in [(2, "# b\n"), (3, "# c\n")] {
            manager
                .submit(command(&format!("c{n}"), replace("server.toml", text)), 100)
                .unwrap();
        }
        // What the failures leave: revision 1's text, and a record saying this
        // server wrote it.
        std::fs::write(root.join("server.toml"), "# a\n").unwrap();
        let mut written = record(&manager.roots.state.path);
        written.set(Path::new("server.toml"), b"# a\n");
        written.write(&manager.roots.state.path).unwrap();

        manager.recover(200).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("server.toml")).unwrap(),
            "# c\n",
            "stale text was read as an edit and left"
        );
    }

    /// The record names what each file holds, and moves as each one lands.
    #[test]
    fn the_record_says_what_this_server_wrote() {
        let (_dir, manager) = manager();
        // A first boot records what `prepare` wrote, so the defaults are known
        // to be this server's own work before any command runs.
        let start = record(&manager.roots.state.path);
        assert!(!start.is_empty());
        assert!(start.matches(
            Path::new("node.toml"),
            Some(&std::fs::read(manager.roots.config.path.join("node.toml")).unwrap())
        ));

        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();
        let written = record(&manager.roots.state.path);
        assert!(written.matches(Path::new("server.toml"), Some(b"# first\n")));
        assert!(!written.matches(Path::new("server.toml"), Some(b"# somebody\n")));

        manager
            .submit(command("c2", replace("server.toml", "# second\n")), 200)
            .unwrap();
        assert!(
            record(&manager.roots.state.path)
                .matches(Path::new("server.toml"), Some(b"# second\n"))
        );
    }

    #[cfg(debug_assertions)]
    /// Apply `# two`, refused at the write of the pointer, past its stage, while the ledger refuses
    /// the write of `failed`, after an applied `# one`. Gives the revision of each, the pointer back
    /// on the first.
    fn refused_and_not_written(dir: &tempfile::TempDir, manager: &ConfigManager) -> (u64, u64) {
        let first = manager
            .submit(command("one", replace("server.toml", "# one\n")), 100)
            .unwrap()
            .revision;
        let pointer = dir.path().join("state/generations/current");
        let in_the_way = pointer.clone();
        crate::generation::BEFORE_POINTER.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |_| {
                std::fs::remove_file(&in_the_way).unwrap();
                std::fs::create_dir_all(in_the_way.join("in-the-way")).unwrap();
            }));
        });
        manager
            .control
            .lock_for_tests()
            .execute(
                "CREATE TRIGGER refuse_failed BEFORE UPDATE OF state ON commands \
                 WHEN NEW.state = 'failed' \
                 BEGIN SELECT RAISE(ABORT, 'the write of failed fails, for a test'); END",
                [],
            )
            .unwrap();
        let refused = manager.submit(command("two", replace("server.toml", "# two\n")), 110);
        crate::generation::BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
        manager
            .control
            .lock_for_tests()
            .execute("DROP TRIGGER refuse_failed", [])
            .unwrap();
        assert!(
            refused.is_err(),
            "the pointer cannot be written: {refused:?}"
        );
        std::fs::remove_dir_all(&pointer).unwrap();
        std::fs::write(&pointer, format!("{first}\n")).unwrap();
        let second = manager.control.by_revision(first + 1).unwrap().unwrap();
        assert_eq!(
            second.state,
            CommandState::Staged,
            "the write of failed failed"
        );
        assert!(second.generation.is_some(), "the stage recorded it");
        (first, first + 1)
    }

    #[cfg(debug_assertions)]
    /// A change refused after its stage, whose `failed` the ledger did not take, leaves its row at
    /// `staged` and deletes its generation, which never ran. So a manager opened again with no
    /// recovery, as the command line opens one with the server stopped, refuses a rollback to it,
    /// and the next start writes the row off and leaves the pointer where it was. Break: keep the
    /// directory, and the rollback applies the change that was refused.
    #[test]
    fn a_refusal_that_was_not_written_leaves_nothing_to_finish() {
        let (dir, manager) = manager();
        let (first, refused) = refused_and_not_written(&dir, &manager);
        assert!(
            !manager.generations.directory(refused).exists(),
            "the generation that never ran is deleted"
        );
        let row = manager.control.by_revision(refused).unwrap().unwrap();
        assert!(manager.row_failed(&row), "this process keeps it as failed");
        drop(manager);

        let reopened = ConfigManager::open(&roots_of(&dir)).unwrap();
        let back = reopened.submit(command("back", Payload::Rollback { to: refused }), 200);
        assert!(back.is_err(), "{back:?}");
        assert_eq!(reopened.generations.current().unwrap(), Some(first));

        reopened.recover(300).unwrap();
        let row = reopened.control.by_revision(refused).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed, "{row:?}");
        assert_eq!(reopened.generations.current().unwrap(), Some(first));
        assert!(!reopened.kept().unwrap().contains(&refused));
    }

    #[cfg(debug_assertions)]
    /// A discard whose deletion fails after the rename leaves no `generations/<revision>`: the
    /// tree waits under `.staging.discard.<revision>`, which no listing reads as a revision. The
    /// next start deletes it and writes the row off, with the pointer where it was. Break: delete
    /// before the rename, and the generation stays under its own name.
    #[test]
    fn a_discard_left_half_done_is_swept_at_the_next_start() {
        let (dir, manager) = manager();
        crate::generation::FAIL_DISCARD_REMOVAL.with(|fail| fail.set(true));
        let (first, refused) = refused_and_not_written(&dir, &manager);
        crate::generation::FAIL_DISCARD_REMOVAL.with(|fail| fail.set(false));
        let store = dir.path().join("state/generations");
        let aside = store.join(format!(".staging.discard.{refused}"));
        assert!(aside.is_dir(), "the deletion failed after the rename");
        assert!(!manager.generations.directory(refused).exists());
        assert_eq!(manager.kept().unwrap(), [first], "no listing reads it");
        assert_eq!(manager.generations.revisions(), [first]);
        drop(manager);

        let reopened = ConfigManager::open(&roots_of(&dir)).unwrap();
        assert!(!aside.exists(), "the start deletes it");
        reopened.recover(300).unwrap();
        let row = reopened.control.by_revision(refused).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed, "{row:?}");
        assert_eq!(reopened.generations.current().unwrap(), Some(first));
        assert_eq!(reopened.kept().unwrap(), [first]);
    }

    #[cfg(debug_assertions)]
    /// Where the generation of such a refusal cannot be deleted either, the process keeps the row
    /// as failed: a rollback to it answers that it failed, and the directory stays. Break: drop the
    /// id from the set, and the rollback applies the change that was refused.
    #[test]
    fn a_refusal_whose_generation_stays_is_refused_by_the_process() {
        let (dir, manager) = manager();
        crate::generation::FAIL_DISCARD.with(|fail| fail.set(true));
        let (_, refused) = refused_and_not_written(&dir, &manager);
        crate::generation::FAIL_DISCARD.with(|fail| fail.set(false));
        assert!(
            manager.generations.directory(refused).is_dir(),
            "the deletion failed"
        );
        let back = manager.submit(command("back", Payload::Rollback { to: refused }), 200);
        let Err(CommandError::Invalid(error)) = back else {
            panic!("the rollback is refused: {back:?}");
        };
        assert!(
            error.to_string().contains(&format!(
                "revision {refused} failed, so a rollback cannot reach it"
            )),
            "{error}"
        );
    }

    /// `kept` lists the generation directories on disk now, and a store that does not list is an
    /// error, never an empty list: an entry whose metadata does not read, and a store that is not
    /// there. Control: `revisions_strict` takes the missing store as empty, for the journal prune.
    #[test]
    fn kept_is_an_error_where_the_store_does_not_list() {
        let (_dir, manager) = manager();
        let applied: Vec<u64> = ["# one\n", "# two\n", "# three\n"]
            .iter()
            .enumerate()
            .map(|(at, text)| {
                let id = format!("k{at}");
                let applied = manager.submit(command(&id, replace("server.toml", text)), 100);
                applied.unwrap().revision
            })
            .collect();
        assert_eq!(manager.kept().unwrap(), applied);
        std::fs::remove_dir_all(manager.generations.directory(applied[1])).unwrap();
        assert_eq!(manager.kept().unwrap(), [applied[0], applied[2]]);

        // A directory that a prune deletes between the read of the store and the read of its
        // metadata is not kept, and the listing still reads.
        use crate::generation::{FAIL_LISTING, ListingHook, VANISH_LISTING, VANISH_STORE};
        let hook = ListingHook::set(&VANISH_LISTING, applied[2]);
        let vanished = manager.kept();
        drop(hook);
        assert_eq!(vanished.unwrap(), [applied[0]]);

        let hook = ListingHook::set(&FAIL_LISTING, applied[0]);
        let failed = manager.kept();
        drop(hook);
        assert!(
            matches!(failed, Err(CommandError::Invalid(_))),
            "{failed:?}"
        );

        // A store that goes while it is listed is an error too, not the short list of the entries
        // read before it went.
        let hook = ListingHook::set(&VANISH_STORE, applied[0]);
        let gone = manager.kept();
        drop(hook);
        assert!(matches!(gone, Err(CommandError::Invalid(_))), "{gone:?}");

        let missing = manager.kept();
        assert!(
            matches!(missing, Err(CommandError::Invalid(_))),
            "{missing:?}"
        );
        assert_eq!(
            manager.generations.revisions_strict().unwrap(),
            Vec::<u64>::new()
        );
    }

    /// A file that cannot be read is not a file that is not there. Treating a
    /// permission error as absence replaced an unreadable edit without keeping
    /// a copy, which is the one thing this is for. Found by review.
    ///
    /// Skipped when the test runs as root, which can read anything, rather than
    /// passing without asserting.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_file_is_an_error_rather_than_an_absent_one() {
        use std::os::unix::fs::PermissionsExt;

        let (dir, manager) = manager();
        let root = dir.path().join("config");
        manager
            .submit(command("c1", replace("server.toml", "# running\n")), 100)
            .unwrap();

        let target = root.join("server.toml");
        std::fs::write(&target, "# an edit nobody can read\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o000)).unwrap();

        if std::fs::read(&target).is_ok() {
            // Running as root. Nothing here can be asserted.
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
            return;
        }

        let revision = manager.generations.current().unwrap().unwrap();
        let generation = manager.recorded_generation(revision).unwrap().unwrap();
        let error = manager
            .project(&generation, Overwrite::Edits)
            .expect_err("it could not read the file");
        assert!(error.to_string().contains("server.toml"), "{error}");

        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "# an edit nobody can read\n",
            "it replaced a file it could not read"
        );
    }

    /// A file somebody made stricter stays stricter. Writing the layout's mode
    /// over a 0600 file widens it, which the storage layout forbids.
    #[cfg(unix)]
    #[test]
    fn projecting_does_not_widen_a_file_somebody_made_stricter() {
        use std::os::unix::fs::PermissionsExt;

        let (dir, manager) = manager();
        let root = dir.path().join("config");
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();

        std::fs::set_permissions(
            root.join("server.toml"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();

        manager
            .submit(command("c2", replace("server.toml", "# second\n")), 200)
            .unwrap();

        let mode = std::fs::metadata(root.join("server.toml"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the projection widened it: {mode:o}");
    }

    /// A file deliberately deleted while the server was stopped is left
    /// deleted, for the reconcile to turn into a command.
    ///
    /// Absence is not agreement: a path this server wrote and that is now gone
    /// is somebody's deletion. Reading `None` as "nothing to compare" put the
    /// file back before anything could notice. Found by review.
    #[test]
    fn a_file_deleted_while_stopped_stays_deleted_until_the_reconcile() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");

        manager
            .submit(
                command(
                    "add",
                    Payload::CreateFile {
                        path: PathBuf::from("notes/example.md"),
                        content: "# a note\n".into(),
                    },
                ),
                100,
            )
            .unwrap();

        std::fs::remove_file(root.join("notes/example.md")).unwrap();

        manager.recover(200).unwrap();
        assert!(
            !root.join("notes/example.md").exists(),
            "startup put back a file somebody deleted"
        );
    }

    /// A projection that wrote some files and not others is recorded that way,
    /// so the next start writes only the ones that never landed.
    ///
    /// A revision number could not say this: it names a whole generation, and
    /// half of one describes neither what is there nor what should be.
    /// Found by review.
    #[test]
    fn a_half_written_projection_is_recorded_file_by_file() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");
        manager
            .submit(
                command(
                    "c1",
                    Payload::Batch(vec![
                        replace("server.toml", "# server\n"),
                        replace("node.toml", "# node\n"),
                    ]),
                ),
                100,
            )
            .unwrap();

        // What a projection that stopped between the two files leaves. This
        // is manufactured rather than interrupted, because nothing here can
        // stop a projection part way; what it pins is that the next start
        // reads the record file by file rather than as one revision.
        std::fs::write(root.join("node.toml"), "# an older node\n").unwrap();
        let mut written = record(&manager.roots.state.path);
        written.set(Path::new("node.toml"), b"# an older node\n");
        written.write(&manager.roots.state.path).unwrap();

        manager.recover(200).unwrap();

        assert_eq!(
            std::fs::read_to_string(root.join("node.toml")).unwrap(),
            "# node\n",
            "the file that never landed was left"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("server.toml")).unwrap(),
            "# server\n",
            "the file that had landed was disturbed"
        );

        // Neither file was mistaken for a save, which is what the record is
        // for. Without it, `server.toml` looks like somebody's and is left
        // alone rather than confirmed, and nothing here would say so.
        let after = record(&manager.roots.state.path);
        assert!(after.matches(Path::new("server.toml"), Some(b"# server\n")));
        assert!(after.matches(Path::new("node.toml"), Some(b"# node\n")));
        let rescued = dir.path().join("state").join(RESCUED);
        assert!(
            !rescued.exists() || std::fs::read_dir(&rescued).unwrap().next().is_none(),
            "a file this server wrote was kept as though it were an edit"
        );
    }

    /// A file the projection did not have to write is still recorded as this
    /// server's own work.
    ///
    /// An edit that became a command arrives here: the generation already holds
    /// the person's text, so there is nothing to write. Without recording it,
    /// the record still names the text from before, and putting that older text
    /// back afterwards reads as this server's own work and is silently replaced.
    /// Found by review.
    #[test]
    fn a_file_that_needed_no_write_is_still_recorded_as_ours() {
        let (dir, manager) = manager();
        let root = dir.path().join("config");

        manager
            .submit(command("c1", replace("server.toml", "# A\n")), 100)
            .unwrap();

        // Somebody saves B, and the watcher turns it into a command. The
        // projection that follows has nothing to write: the config root already
        // holds B.
        std::fs::write(root.join("server.toml"), "# B\n").unwrap();
        let mut edit = command("c2", replace("server.toml", "# B\n"));
        edit.origin = ChangeOrigin::Filesystem;
        manager.submit(edit, 200).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("server.toml")).unwrap(),
            "# B\n"
        );
        assert!(
            record(&manager.roots.state.path).matches(Path::new("server.toml"), Some(b"# B\n")),
            "the record still names the text from before the edit"
        );

        // Now somebody puts A back while the server is stopped. That is a save,
        // and the next start must leave it for the reconcile.
        std::fs::write(root.join("server.toml"), "# A\n").unwrap();
        manager.recover(300).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("server.toml")).unwrap(),
            "# A\n",
            "a save was read as this server's own work and replaced"
        );
    }

    /// The config root as it stands becomes the first generation.
    ///
    /// Nothing else can make one: a generation is built by changing the one
    /// before it, and on a first boot there is none. Running the server is what
    /// showed this, because the watcher had nothing to compare against and sat
    /// there doing nothing for ever.
    #[test]
    fn the_config_root_becomes_the_first_generation() {
        let (dir, manager) = manager();
        assert_eq!(manager.generations.current().unwrap(), None);

        let revision = manager.adopt(100).unwrap();
        assert_eq!(revision, Some(1));
        assert_eq!(manager.generations.current().unwrap(), Some(1));

        // It holds what the config root held, unchanged.
        let running = manager.files_of(1).unwrap();
        let on_disk = manager.files_in(&dir.path().join("config")).unwrap();
        assert_eq!(running, on_disk);
        assert!(running.contains_key(&PathBuf::from("server.toml")));

        // And the audit log says where it came from.
        let audit = manager.control.audit(0, 10).unwrap();
        assert_eq!(audit[0].origin, ChangeOrigin::Filesystem);
        assert!(audit[0].summary.contains("adopt"), "{}", audit[0].summary);
    }

    /// Adopting when something is already running does nothing at all.
    #[test]
    fn adopting_twice_makes_one_generation() {
        let (_dir, manager) = manager();
        assert_eq!(manager.adopt(100).unwrap(), Some(1));
        assert_eq!(manager.adopt(200).unwrap(), None);
        assert_eq!(manager.adopt(300).unwrap(), None);
        assert_eq!(manager.generations.revisions(), vec![1]);
    }

    /// A config root that will not validate is refused rather than adopted, so
    /// a broken file cannot become the configuration by being there first.
    #[test]
    fn a_config_root_that_does_not_validate_is_not_adopted() {
        let (dir, manager) = manager();
        std::fs::write(dir.path().join("config/server.toml"), "forwarders = ").unwrap();

        let error = manager.adopt(100).expect_err("it does not parse");
        assert!(error.to_string().contains("server.toml"), "{error}");
        assert_eq!(manager.generations.current().unwrap(), None);

        // Put right, the same root is adopted, as the revision after the refused one.
        std::fs::write(dir.path().join("config/server.toml"), "max_retries = 3\n").unwrap();
        assert_eq!(manager.adopt(200).unwrap(), Some(2));
        assert_eq!(manager.generations.current().unwrap(), Some(2));
    }

    /// Each row of the history as (revision, state), newest first, and the names of the rows.
    fn adoption_rows(manager: &ConfigManager) -> (Vec<(Option<u64>, CommandState)>, Vec<String>) {
        let rows = manager.control.revisions(None, 10).unwrap();
        let states = rows.iter().map(|row| (row.revision, row.state)).collect();
        let ids = rows.iter().map(|row| row.id.as_str().to_string()).collect();
        (states, ids)
    }

    /// An adoption that a fact outside the files refused, such as a build without the console, is
    /// judged again by the next adopt, which the same files then pass. The name of the
    /// files alone replayed the refusal for ever.
    #[test]
    fn a_refused_adoption_is_judged_again_at_the_next_adopt() {
        let (_dir, manager) = manager();
        let refusing = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let refuses = Arc::clone(&refusing);
        let manager = manager.with_preflight(Box::new(move |_snapshot| {
            match refuses.load(std::sync::atomic::Ordering::SeqCst) {
                true => Err("this build holds no console".to_string()),
                false => Ok(()),
            }
        }));

        let refused = manager.adopt(100).expect_err("the preflight refuses");
        assert!(
            refused.to_string().contains("holds no console"),
            "{refused}"
        );
        assert!(
            !refused.to_string().contains("already refused"),
            "{refused}"
        );
        assert_eq!(manager.generations.current().unwrap(), None);

        // The same files, and a build or a machine that takes them.
        refusing.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(manager.adopt(200).unwrap(), Some(2));
        assert_eq!(manager.generations.current().unwrap(), Some(2));
        assert_eq!(manager.generations.revisions(), vec![2]);
        let (states, ids) = adoption_rows(&manager);
        assert_eq!(
            states,
            vec![
                (Some(2), CommandState::Activated),
                (Some(1), CommandState::Failed)
            ]
        );
        assert_ne!(ids[0], ids[1], "two attempts share a name");
        assert!(ids.iter().all(|id| id.starts_with("adopt:")), "{ids:?}");
        let rows = manager.control.revisions(None, 10).unwrap();
        assert!(
            rows[1]
                .problem
                .as_deref()
                .is_some_and(|problem| problem.contains("holds no console")),
            "{:?}",
            rows[1].problem
        );
        assert_eq!(manager.adopt(300).unwrap(), None);
    }

    /// An adoption that the last run left part way is written off by the recovery, and the next
    /// adopt takes the files as a revision of its own. Before, it answered "already refused: the
    /// server stopped before this was staged" at every start.
    #[test]
    fn an_adoption_the_last_run_did_not_finish_is_tried_again() {
        let (dir, manager) = manager();
        CRASH_BEFORE.with(|crash| crash.set(Some(CrashBefore::Judge)));
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| manager.adopt(100)));
        CRASH_BEFORE.with(|crash| crash.set(None));
        assert!(crashed.is_err(), "the crash came");
        drop(manager);

        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.discarded.len(), 1, "{recovered:?}");
        assert_eq!(manager.generations.current().unwrap(), None);

        assert_eq!(manager.adopt(300).unwrap(), Some(2));
        assert_eq!(manager.generations.current().unwrap(), Some(2));
        let (states, ids) = adoption_rows(&manager);
        assert_eq!(
            states,
            vec![
                (Some(2), CommandState::Activated),
                (Some(1), CommandState::Failed)
            ]
        );
        assert_ne!(ids[0], ids[1]);
    }

    /// A ledger that an older build left with its adoption refused, under the name of the files
    /// alone, as the maintainer's data directory holds one: the next adopt passes it by.
    #[test]
    fn a_ledger_with_a_refusal_of_an_older_build_adopts() {
        let (_dir, manager) = manager();
        // The name the older build gave: the files alone.
        let old = {
            let mut hasher = sha2::Sha256::new();
            for (path, (contents, _)) in &manager.current_files(None).unwrap() {
                field(path.as_os_str().as_encoded_bytes(), &mut hasher);
                field(contents, &mut hasher);
            }
            let digest: [u8; 32] = hasher.finalize().into();
            let hex: String = digest[..12]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            CommandId::new(format!("adopt:{hex}")).unwrap()
        };
        let problem = "console_listen names 127.0.0.1:5343, and this build holds no console";
        manager
            .control
            .record(&old, &ChangeOrigin::Filesystem, "adopt", 100)
            .unwrap();
        manager
            .control
            .set_state(&old, CommandState::Failed, Some(problem), 100)
            .unwrap();

        assert_eq!(manager.adopt(200).unwrap(), Some(2));
        assert_eq!(manager.generations.current().unwrap(), Some(2));
        let (states, ids) = adoption_rows(&manager);
        assert_eq!(
            states,
            vec![
                (Some(2), CommandState::Activated),
                (Some(1), CommandState::Failed)
            ]
        );
        assert_eq!(ids[1], old.as_str());
    }

    /// A row that holds the name of this adoption is no answer that a revision runs: only a hand
    /// can write one, because the name holds a number past every row. Review AP-03.
    #[cfg(debug_assertions)]
    #[test]
    fn a_row_of_the_name_of_an_adoption_reports_no_success() {
        let (_dir, manager) = manager();
        let id = adopt_id(&manager.current_files(None).unwrap(), 1).unwrap();
        manager
            .control
            .lock_for_tests()
            .execute(
                "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                 VALUES (?1, NULL, ?2, 'adopt', 'activated', 100)",
                rusqlite::params![id.as_str(), ChangeOrigin::Filesystem.label()],
            )
            .unwrap();

        let refused = manager.adopt(200).expect_err("no revision runs");
        assert!(refused.to_string().contains(id.as_str()), "{refused}");
        assert_eq!(manager.generations.current().unwrap(), None);
        assert!(manager.generations.revisions().is_empty());
    }

    /// The manager of a start after a crash at `at` in the first adoption, before its recovery.
    fn after_a_first_crash(at: CrashBefore) -> (tempfile::TempDir, ConfigManager) {
        let (dir, manager) = manager();
        CRASH_BEFORE.with(|crash| crash.set(Some(at)));
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| manager.adopt(100)));
        CRASH_BEFORE.with(|crash| crash.set(None));
        assert!(crashed.is_err(), "the crash came");
        drop(manager);
        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        assert_eq!(manager.generations.current().unwrap(), None);
        assert!(
            manager.generations.holds_revision().unwrap(),
            "nothing was staged"
        );
        (dir, manager)
    }

    /// A first start that stopped past the mark of its stage and before the flip is no lost
    /// pointer: the recovery finishes it, and the next adopt finds it running.
    #[test]
    fn a_first_start_that_stopped_before_its_flip_is_finished() {
        let (_dir, manager) = after_a_first_crash(CrashBefore::Flip);
        assert!(manager.first_start_unfinished().unwrap());

        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.finished.len(), 1, "{recovered:?}");
        assert_eq!(manager.generations.current().unwrap(), Some(1));
        assert_eq!(manager.adopt(300).unwrap(), None);
        let (states, _) = adoption_rows(&manager);
        assert_eq!(states, vec![(Some(1), CommandState::Activated)]);
        assert!(!manager.first_start_unfinished().unwrap());
    }

    /// One that stopped between the stage and its mark leaves a directory and a row at `received`.
    /// The recovery writes the row off, and the next adopt takes revision 2.
    #[test]
    fn a_first_start_that_stopped_before_its_mark_is_tried_again() {
        let (_dir, manager) = after_a_first_crash(CrashBefore::Mark);
        assert!(manager.first_start_unfinished().unwrap());

        let recovered = manager.recover(200).unwrap();
        assert_eq!(recovered.discarded.len(), 1, "{recovered:?}");
        assert!(
            manager.first_start_unfinished().unwrap(),
            "a failed row is still an attempt"
        );
        assert_eq!(manager.adopt(300).unwrap(), Some(2));
        assert_eq!(manager.generations.current().unwrap(), Some(2));
        let (states, _) = adoption_rows(&manager);
        assert_eq!(
            states,
            vec![
                (Some(2), CommandState::Activated),
                (Some(1), CommandState::Failed)
            ]
        );
    }

    /// A directory of a revision with a row at `failed`, no pointer, and no revision that ever ran,
    /// as a start after a write-off finds it, is a first start: the next adopt takes the files as
    /// the next revision. Refusing it would bring the stuck start back (review AD-01, rejected).
    #[test]
    fn a_revision_with_a_failed_row_and_no_pointer_is_a_first_start() {
        let (dir, manager) = after_a_first_crash(CrashBefore::Mark);
        manager.recover(200).unwrap();
        drop(manager);

        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        let (states, _) = adoption_rows(&manager);
        assert_eq!(states, vec![(Some(1), CommandState::Failed)]);
        assert!(manager.generations.directory(1).is_dir());
        assert!(manager.first_start_unfinished().unwrap());
        assert!(manager.recover(300).unwrap().is_empty());
        assert_eq!(manager.adopt(400).unwrap(), Some(2));
        assert_eq!(manager.generations.current().unwrap(), Some(2));
    }

    /// An entry named like a revision that is no directory the list holds, beside the directory
    /// of a first start, is damage: a file, a link, and a name such as `01` (review AT-01).
    #[test]
    fn an_entry_like_a_revision_that_is_no_directory_is_no_first_start() {
        let (_dir, manager) = after_a_first_crash(CrashBefore::Flip);
        assert!(manager.first_start_unfinished().unwrap());
        let store = manager
            .generations
            .directory(1)
            .parent()
            .unwrap()
            .to_path_buf();

        std::fs::write(store.join("2"), b"").unwrap();
        assert!(!manager.first_start_unfinished().unwrap(), "a file");
        std::fs::remove_file(store.join("2")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(store.join("1"), store.join("3")).unwrap();
            assert!(!manager.first_start_unfinished().unwrap(), "a link");
            std::fs::remove_file(store.join("3")).unwrap();
        }
        std::fs::create_dir(store.join("01")).unwrap();
        assert!(!manager.first_start_unfinished().unwrap(), "a name like 01");
        std::fs::remove_dir(store.join("01")).unwrap();
        assert!(manager.first_start_unfinished().unwrap());
    }

    /// A pointer that is gone after a revision ran, and a directory of a revision that the ledger
    /// does not hold, are no first start: the start refuses them as before.
    #[test]
    fn a_lost_pointer_is_no_unfinished_first_start() {
        let (dir, manager) = manager();
        assert!(!manager.first_start_unfinished().unwrap(), "an empty store");
        std::fs::create_dir_all(manager.generations.directory(7)).unwrap();
        assert!(
            !manager.first_start_unfinished().unwrap(),
            "a directory with no row"
        );
        std::fs::remove_dir_all(manager.generations.directory(7)).unwrap();

        assert_eq!(manager.adopt(100).unwrap(), Some(1));
        assert!(!manager.first_start_unfinished().unwrap(), "a pointer");
        drop(manager);
        std::fs::remove_file(dir.path().join("state/generations/current")).unwrap();
        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        assert_eq!(manager.generations.current().unwrap(), None);
        assert!(!manager.first_start_unfinished().unwrap(), "a revision ran");
    }

    /// Two adopts at once make one generation: the second waits for the lock of the applier, and
    /// then finds the pointer of the first. The test of the pointer and the read of the number are
    /// under that lock, so a second adoption cannot take the next number.
    ///
    /// The first adoption holds the lock, inside its preflight, until the second thread has called
    /// `adopt`, and then a little longer, so a read of the pointer outside the lock runs while the
    /// first holds it, and takes the preflight a second time. A test cannot see a thread wait on
    /// a lock, so that last wait is time, bounded and short.
    #[test]
    fn two_adopts_at_once_make_one_generation() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let (_dir, manager) = manager();
        let entered = Arc::new(AtomicUsize::new(0));
        let called = Arc::new(AtomicBool::new(false));
        let (counting, waiting) = (Arc::clone(&entered), Arc::clone(&called));
        let manager = Arc::new(manager.with_preflight(Box::new(move |_snapshot| {
            if counting.fetch_add(1, Ordering::SeqCst) == 0 {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while !waiting.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                    std::thread::yield_now();
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Ok(())
        })));

        let second = {
            let manager = Arc::clone(&manager);
            let called = Arc::clone(&called);
            let entered = Arc::clone(&entered);
            std::thread::spawn(move || {
                // Only once the first is inside its preflight, with the lock held.
                while entered.load(Ordering::SeqCst) == 0 {
                    std::thread::yield_now();
                }
                called.store(true, Ordering::SeqCst);
                manager.adopt(200)
            })
        };
        let first = manager.adopt(100).unwrap();
        let second = second.join().unwrap().unwrap();

        assert!(called.load(Ordering::SeqCst), "the second never called");
        assert_eq!((first, second), (Some(1), None));
        assert_eq!(entered.load(Ordering::SeqCst), 1, "a second adoption ran");
        assert_eq!(manager.generations.current().unwrap(), Some(1));
        assert_eq!(manager.generations.revisions(), vec![1]);
        let (states, _) = adoption_rows(&manager);
        assert_eq!(states, vec![(Some(1), CommandState::Activated)]);
    }

    /// A rollback is a new revision with an older one's content, so the history
    /// stays append-only and the audit log can say what happened.
    #[test]
    fn a_rollback_is_a_new_revision_with_the_old_content() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# the first\n")), 100)
            .unwrap();
        manager
            .submit(command("c2", replace("server.toml", "# the second\n")), 200)
            .unwrap();

        let applied = manager
            .submit(command("c3", Payload::Rollback { to: 1 }), 300)
            .expect("revision 1 is in the log");

        assert_eq!(applied.revision, 3, "a rollback moved a number backwards");
        assert_eq!(running(&manager, "server.toml"), "# the first\n");

        let audit = manager.control.audit(0, 10).unwrap();
        assert!(
            audit
                .iter()
                .any(|row| row.revision == Some(3)
                    && row.summary.contains("roll back to revision 1")),
            "the audit log does not say what happened: {audit:?}"
        );
    }

    /// A revision the command log does not know is not something to roll back to.
    /// A directory that happens to be there proves nothing about what was in it.
    #[test]
    fn a_rollback_to_a_revision_that_was_never_recorded_is_refused() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# the first\n")), 100)
            .unwrap();

        let error = manager
            .submit(command("c2", Payload::Rollback { to: 7 }), 200)
            .expect_err("there is no revision 7");
        assert!(
            error.to_string().contains("nothing to roll back to"),
            "{error}"
        );
    }

    /// The files of the revision being restored are checked against what it was
    /// recorded as holding, so a directory somebody edited cannot become the
    /// configuration by being rolled back to.
    #[test]
    fn a_rollback_refuses_a_generation_that_was_changed_on_disk() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# the first\n")), 100)
            .unwrap();
        manager
            .submit(command("c2", replace("server.toml", "# the second\n")), 200)
            .unwrap();

        std::fs::write(
            manager.generations.directory(1).join("server.toml"),
            "# somebody edited the history\n",
        )
        .unwrap();

        let error = manager
            .submit(command("c3", Payload::Rollback { to: 1 }), 300)
            .expect_err("that generation is not what it was");
        assert!(error.to_string().contains("recorded as holding"), "{error}");
        // The words that `manual/server/troubleshooting.md` quotes for a rollback to such a directory.
        assert_eq!(
            refused_target(error).problem,
            "is not what this revision was recorded as holding"
        );
        assert_eq!(running(&manager, "server.toml"), "# the second\n");
    }

    /// A generation that grew a file it was never recorded as holding is refused
    /// too. Checking every recorded file says nothing about what else is there,
    /// and rolling that back would run a configuration nobody applied.
    #[test]
    fn a_rollback_refuses_a_generation_that_grew_a_file() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# the first\n")), 100)
            .unwrap();
        manager
            .submit(command("c2", replace("server.toml", "# the second\n")), 200)
            .unwrap();

        std::fs::write(
            manager.generations.directory(1).join("blocking.toml"),
            "# a file that was never applied\n",
        )
        .unwrap();

        let error = manager
            .submit(command("c3", Payload::Rollback { to: 1 }), 300)
            .expect_err("that generation holds more than it was recorded as holding");
        assert!(error.to_string().contains("blocking.toml"), "{error}");
        assert_eq!(running(&manager, "server.toml"), "# the second\n");
    }

    /// `clients.toml` comes and goes across revisions, and every one of them builds.
    ///
    /// The file is optional, so three shapes have to work: a generation without it, the
    /// generation that adds it, and the generation that takes it away again. A generation
    /// written before this build has no `clients.toml`, and it has to start with every query
    /// as the default client. Review
    /// asked for this case, because the unit tests read one file and never a revision.
    ///
    /// What it reads is each revision's own directory, through `files_of`, and not the set
    /// the command was built from. What it does not reach is publication. A `Snapshot` carries
    /// the whole checked value, and this test is about what a revision's own files say.
    #[test]
    fn clients_toml_can_be_absent_then_added_then_deleted() {
        let (_dir, manager) = manager();
        let file = PathBuf::from(crate::clients::FILE);

        // One query from the tablet's address, to one of this server's own addresses.
        let port =
            |text: &str, port| std::net::SocketAddr::new(text.parse().expect("an address"), port);
        let asked = tadoru_core::Observed {
            client: tadoru_core::PeerAddress::new(port("192.168.1.42", 53535)).expect("not mapped"),
            arrived_on: port("10.0.5.53", 53),
            transport: tadoru_core::Transport::Udp,
        };
        // What one revision's own files answer for that query.
        let who = |revision: u64| {
            let files = manager.files_of(revision).expect("that revision is there");
            let config = validate(
                &files,
                &manager.roots,
                revision,
                crate::cross_file::Judged::New,
            )
            .expect("that revision builds");
            let table = config.clients.clients();
            table
                .name(table.of(&asked))
                .expect("an id from this table has a name")
                .to_string()
        };

        // Revision 1 takes it away. `prepare` writes the shipped file, so this is the shape
        // of a config root that never had one.
        manager
            .submit(
                command("c1", Payload::DeleteFile { path: file.clone() }),
                100,
            )
            .unwrap();
        assert!(
            !manager.generations.directory(1).join(&file).exists(),
            "the deleted file is still in the generation directory"
        );
        assert!(
            !manager.files_of(1).unwrap().contains_key(&file),
            "the deleted file is still in the generation"
        );
        assert_eq!(who(1), "default", "no file, so every query is the fallback");

        // Revision 2 adds it back with one client in it.
        manager
            .submit(
                command(
                    "c2",
                    Payload::CreateFile {
                        path: file.clone(),
                        content:
                            "[[client]]\nname = \"kids-tablet\"\naddresses = [\"192.168.1.42\"]\n"
                                .to_string(),
                    },
                ),
                200,
            )
            .unwrap();
        assert_eq!(
            who(2),
            "kids-tablet",
            "the added file did not reach the reader"
        );

        // And revision 3 takes it away again, which is back to the fallback rather than to
        // the client revision 2 named.
        manager
            .submit(
                command("c3", Payload::DeleteFile { path: file.clone() }),
                300,
            )
            .unwrap();
        assert_eq!(who(3), "default", "the client outlived its own file");
        assert_eq!(who(2), "kids-tablet", "revision 2 changed underneath");
    }

    /// A group naming a source `blocking.toml` does not define is refused before the flip.
    ///
    /// This is the cross-file check, and the write path is where it earns its place: the
    /// revision never becomes current, so the typo never reaches the query path.
    #[test]
    fn a_group_naming_a_source_that_is_not_defined_is_refused() {
        let (_dir, manager) = manager();
        manager
            .submit(
                command(
                    "c1",
                    replace(
                        crate::blocking::FILE,
                        "[[source]]\nid = \"ads\"\nurl = \"https://example.com/l\"\n",
                    ),
                ),
                100,
            )
            .expect("one source is a valid file");

        let refused = manager
            .submit(
                command(
                    "c2",
                    replace(
                        crate::clients::FILE,
                        "[[group]]\nname = \"kids\"\nsources = [\"add\"]\n",
                    ),
                ),
                200,
            )
            .expect_err("no source is called `add`");

        let said = refused.to_string();
        assert!(said.contains("group.kids.sources"), "{said}");
        assert!(said.contains("add"), "{said}");
        assert!(said.contains(crate::blocking::FILE), "{said}");
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(1),
            "the refused revision became current anyway"
        );
    }

    /// Renaming a source is one revision, and one revision passes the check.
    ///
    /// The two edits cross each other: after this command no group names the old id and no
    /// source carries it. Done as two commands, the one in the middle is a revision that
    /// fails the check, which is why the manual gives the order to do it by hand.
    #[test]
    fn renaming_a_source_in_one_batch_is_accepted() {
        let (_dir, manager) = manager();
        manager
            .submit(
                command(
                    "c1",
                    Payload::Batch(vec![
                        replace(
                            crate::blocking::FILE,
                            "[[source]]\nid = \"ads\"\nurl = \"https://example.com/l\"\n",
                        ),
                        replace(
                            crate::clients::FILE,
                            "[[group]]\nname = \"kids\"\nsources = [\"ads\"]\n",
                        ),
                    ]),
                ),
                100,
            )
            .expect("both files agree");

        let renamed = manager.submit(
            command(
                "c2",
                Payload::Batch(vec![
                    replace(
                        crate::blocking::FILE,
                        "[[source]]\nid = \"adverts\"\nurl = \"https://example.com/l\"\n",
                    ),
                    replace(
                        crate::clients::FILE,
                        "[[group]]\nname = \"kids\"\nsources = [\"adverts\"]\n",
                    ),
                ]),
            ),
            200,
        );
        assert!(
            renamed.is_ok(),
            "one revision renamed a source: {renamed:?}"
        );

        // Half of it alone is the refusal. This is the intermediate revision an operator
        // makes by saving one file at a time.
        let half = manager
            .submit(
                command(
                    "c3",
                    replace(
                        crate::blocking::FILE,
                        "[[source]]\nid = \"ads\"\nurl = \"https://example.com/l\"\n",
                    ),
                ),
                300,
            )
            .expect_err("the group still names `adverts`");
        assert!(half.to_string().contains("adverts"), "{half}");
    }

    /// Deleting `blocking.toml` takes every source away, so a group naming one is refused.
    ///
    /// The check runs on the set the command would produce, and an absent file stands in as
    /// the default the same way the reader does. Deleting both files together is accepted,
    /// because the `default` group names no id. Review asked for both halves.
    #[test]
    fn deleting_blocking_toml_under_a_group_that_names_a_source_is_refused() {
        let (_dir, manager) = manager();
        manager
            .submit(
                command(
                    "c1",
                    Payload::Batch(vec![
                        replace(
                            crate::blocking::FILE,
                            "[[source]]\nid = \"ads\"\nurl = \"https://example.com/l\"\n",
                        ),
                        replace(
                            crate::clients::FILE,
                            "[[group]]\nname = \"kids\"\nsources = [\"ads\"]\n",
                        ),
                    ]),
                ),
                100,
            )
            .expect("both files agree");

        let gone = manager
            .submit(
                command(
                    "c2",
                    Payload::DeleteFile {
                        path: PathBuf::from(crate::blocking::FILE),
                    },
                ),
                200,
            )
            .expect_err("the group names a source nothing defines any more");
        let said = gone.to_string();
        assert!(said.contains("group.kids.sources"), "{said}");
        assert!(said.contains("no sources at all"), "{said}");
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(1),
            "the refused revision became current anyway"
        );

        // Both files at once is a configuration with no group and no source.
        manager
            .submit(
                command(
                    "c3",
                    Payload::Batch(vec![
                        Payload::DeleteFile {
                            path: PathBuf::from(crate::blocking::FILE),
                        },
                        Payload::DeleteFile {
                            path: PathBuf::from(crate::clients::FILE),
                        },
                    ]),
                ),
                300,
            )
            .expect("nothing left to disagree");
    }

    /// A file written with CRLF stays that way, and a file with no last newline
    /// does not grow one. An edit that rewrote every line ending in the file would
    /// show up as a change to every line in whatever the operator diffs it with.
    #[test]
    fn an_edit_keeps_the_line_endings_the_file_had() {
        let crlf = "#: prose\r\n\r\n# max_retries = 2\r\n";
        let after = set_in_text(
            std::path::Path::new("server.toml"),
            crlf,
            "max_retries",
            "4",
        )
        .unwrap();
        assert_eq!(
            after,
            "#: prose\r\n\r\n max_retries = 4\r\n".replace(" max", "max")
        );

        let no_last_newline = "# max_retries = 2";
        let after = set_in_text(
            std::path::Path::new("server.toml"),
            no_last_newline,
            "max_retries",
            "4",
        )
        .unwrap();
        assert_eq!(after, "max_retries = 4");
    }

    /// `edit_text` edits the text for a `Set` and an `Unset` alone, by the rules of the path of
    /// the payload, and names `file` in a refusal.
    #[test]
    fn edit_text_takes_a_change_of_one_setting_alone() {
        let file = std::path::Path::new("/root/server.toml");
        let set = |setting: &str, value: &str| Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: setting.to_string(),
            value: value.to_string(),
        };
        let text = "# max_retries = 2\n";
        assert_eq!(
            edit_text(file, text, &set("max_retries", "4")).unwrap(),
            "max_retries = 4\n"
        );
        let forward = set("forward", "[{ suffix = \"lan\", to = [\"192.168.1.1\"] }]");
        assert_eq!(
            edit_text(file, text, &forward).unwrap(),
            "# max_retries = 2\n\n[[forward]]\nsuffix = \"lan\"\nto = [\"192.168.1.1\"]\n"
        );
        let unset = Payload::Unset {
            path: PathBuf::from("server.toml"),
            setting: "zones".to_string(),
        };
        let why = edit_text(file, text, &unset).unwrap_err().to_string();
        assert!(why.contains("is a table of this file"), "{why}");
        let whole = Payload::ReplaceFile {
            path: PathBuf::from("server.toml"),
            content: String::new(),
        };
        let why = edit_text(file, text, &whole).unwrap_err().to_string();
        assert!(
            why.contains("/root/server.toml") && why.contains("not a change of one setting"),
            "{why}"
        );
    }

    /// A setting of more parts than any file has is refused before the edit, for a `Set` and an
    /// `Unset`, with its number of parts and the start of its name alone, on a stack of 2 MiB.
    /// Without the refusal, the parser of `toml_edit` refuses a name of 81 parts or more with the
    /// whole name in its words, and a `Set` of 80 parts writes 80 nested tables.
    #[test]
    fn a_setting_deeper_than_any_file_is_refused_before_the_edit() {
        let setting = vec!["a"; 100_000].join(".");
        let refusals = std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || {
                let file = std::path::Path::new("server.toml");
                let path = PathBuf::from("server.toml");
                [
                    Payload::Set {
                        path: path.clone(),
                        setting: setting.clone(),
                        value: "1".to_string(),
                    },
                    Payload::Unset { path, setting },
                ]
                .map(|payload| edit_text(file, "", &payload).unwrap_err().to_string())
            })
            .unwrap()
            .join()
            .unwrap();
        for why in refusals {
            assert!(why.contains("has 100000 parts"), "{why}");
            assert!(
                why.len() < 400,
                "the whole name is sent back: {} bytes",
                why.len()
            );
        }
        assert_eq!(parts_of("zones.retry"), 2);
        assert_eq!(parts_of("user.\"first.last\".role"), 3);
        assert_eq!(parts_of("'a.b'.c"), 2);
        assert_eq!(parts_of("\"a\\\".b\".c"), 2);
        let three = Payload::Set {
            path: PathBuf::from("zones/home/zone.toml"),
            setting: "update.aging.refresh_interval".to_string(),
            value: "\"7d\"".to_string(),
        };
        let file = std::path::Path::new("zones/home/zone.toml");
        let text = "name = \"home.arpa\"\n";
        assert!(edit_text(file, text, &three).is_ok());
    }

    /// `MOST_SETTING_PARTS` is the most parts of a setting that a raw type of a file holds, by
    /// its schema, nested tables followed and arrays not, and the rules hold none deeper. So a
    /// deeper key that a file gains fails here rather than being refused at run time.
    #[test]
    fn most_setting_parts_is_the_deepest_setting_of_a_file() {
        use std::collections::BTreeMap;
        type Schemas = BTreeMap<String, serde_json::Value>;
        fn inner(value: &serde_json::Value, all: &Schemas) -> usize {
            if value.get("properties").is_some() {
                return depth(value, all);
            }
            if let Some(name) = value.get("$ref").and_then(serde_json::Value::as_str) {
                let name = name.trim_start_matches("#/components/schemas/");
                return all.get(name).map_or(0, |schema| depth(schema, all));
            }
            ["oneOf", "anyOf", "allOf"]
                .iter()
                .filter_map(|key| value.get(key).and_then(serde_json::Value::as_array))
                .flatten()
                .map(|value| inner(value, all))
                .max()
                .unwrap_or(0)
        }
        fn depth(schema: &serde_json::Value, all: &Schemas) -> usize {
            schema["properties"]
                .as_object()
                .into_iter()
                .flat_map(|properties| properties.values())
                .map(|property| 1 + inner(property, all))
                .max()
                .unwrap_or(0)
        }
        fn deepest<T: utoipa::ToSchema>() -> usize {
            let mut found = Vec::new();
            T::schemas(&mut found);
            let all: Schemas = found
                .into_iter()
                .map(|(name, schema)| (name, serde_json::to_value(schema).unwrap()))
                .collect();
            depth(&serde_json::to_value(T::schema()).unwrap(), &all)
        }
        let deepest = [
            deepest::<crate::raw::Server>(),
            deepest::<crate::raw::Node>(),
            deepest::<crate::raw::Blocking>(),
            deepest::<crate::raw::Zone>(),
            deepest::<crate::raw::Clients>(),
        ];
        assert_eq!(
            deepest.iter().max(),
            Some(&MOST_SETTING_PARTS),
            "{deepest:?}"
        );
        for rules in [
            crate::server::Server::RULES,
            crate::zone_defaults::RULES,
            crate::node::Node::RULES,
            crate::blocking::Blocking::RULES,
        ] {
            for rule in rules {
                let parts = toml_edit::Key::parse(rule.setting).unwrap().len();
                assert!(parts <= MOST_SETTING_PARTS, "{}", rule.setting);
            }
        }
    }

    /// `unset_in_text` takes the lines of the setting out and nothing else: the comment lines
    /// above it stay, the comment after its value goes with it, and a value over several lines
    /// goes whole. A setting at the top and at the bottom of a file, and a file of CRLF or with no
    /// last newline, keep every other byte.
    #[test]
    fn an_unset_takes_out_the_lines_of_the_setting_alone() {
        let file = std::path::Path::new("server.toml");
        let unset = |text: &str, setting: &str| unset_in_text(file, text, setting, None).unwrap();
        // Comments above, and a comment after the value.
        assert_eq!(
            unset(
                "#: prose\n# why four\nmax_retries = 4 # tuned\nminimum_ttl = 60\n",
                "max_retries"
            ),
            "#: prose\n# why four\nminimum_ttl = 60\n"
        );
        // At the top of the file.
        assert_eq!(
            unset(
                "max_retries = 4\n# a note\nminimum_ttl = 60\n",
                "max_retries"
            ),
            "# a note\nminimum_ttl = 60\n"
        );
        // At the bottom, with and without a last newline, and before a table.
        assert_eq!(
            unset("# a note\nmax_retries = 4\n", "max_retries"),
            "# a note\n"
        );
        assert_eq!(
            unset("# a note\nmax_retries = 4", "max_retries"),
            "# a note\n"
        );
        assert_eq!(
            unset("max_retries = 4\n\n[zones]\nretry = 60\n", "max_retries"),
            "\n[zones]\nretry = 60\n"
        );
        // A value over several lines, CRLF, and a quoted key.
        assert_eq!(
            unset(
                "forwarders = [\n  \"1.1.1.1\", # one\n]\nmax_retries = 4\n",
                "forwarders"
            ),
            "max_retries = 4\n"
        );
        assert_eq!(
            unset("# c\r\n\"max_retries\" = 4\r\nb = 1\r\n", "max_retries"),
            "# c\r\nb = 1\r\n"
        );
        // A byte order mark in front of the first key stays.
        assert_eq!(
            unset("\u{feff}max_retries = 4\nb = 1\n", "max_retries"),
            "\u{feff}b = 1\n"
        );
        // A documented value over several lines comes back whole, and a commented line of the
        // file's own, spelt `#key =`, keeps the documented one out.
        let file_of = |text: &str, setting: &str, documented: &str| {
            unset_in_text(file, text, setting, Some(documented)).unwrap()
        };
        assert_eq!(
            file_of("a = [2]\n", "a", "# a = [\n#   1,\n# ]\n"),
            "# a = [\n#   1,\n# ]\n"
        );
        assert_eq!(
            file_of(
                "#max_retries = 2\nmax_retries = 4\n",
                "max_retries",
                "# max_retries = 2\n"
            ),
            "#max_retries = 2\n"
        );
        // A key of the same name in a table is not the key at the top, and stays.
        assert_eq!(unset("a = 1\n[x]\na = 2\n", "a"), "[x]\na = 2\n");
    }

    /// A file that does not hold the setting comes back byte for byte, also where a comment names
    /// the setting: the default applies already, so the change is the configuration that runs. A
    /// key of a table, a setting that is a table, and a file that does not read are refused, and
    /// the file is not touched.
    #[test]
    fn an_unset_of_a_setting_that_is_not_there_or_not_a_value() {
        let file = std::path::Path::new("server.toml");
        for text in [
            "",
            "#: prose\n\n# max_retries = 2\n",
            "[zones]\nmax_retries = 4\n",
            "t = { max_retries = 4 }\n",
        ] {
            assert_eq!(
                unset_in_text(file, text, "max_retries", None).unwrap(),
                text
            );
        }
        for (text, setting, why) in [
            (
                "zones = { retry = 60 }\n",
                "zones.retry",
                "one [zones] table",
            ),
            ("zones.retry = 60\n", "zones.retry", "one [zones] table"),
            (
                "[[zones]]\nretry = 60\n",
                "zones.retry",
                "one [zones] table",
            ),
            ("[a.b]\nc = 1\n", "a.b.c", "deeper than one table"),
            ("[zones]\nretry = 60\n", "zones", "is a table"),
            ("[[forward]]\nsuffix = \"lan\"\n", "forward", "is a table"),
            ("zones.retry = 60\n", "zones", "is a table"),
            ("max_retries = \n", "max_retries", "content"),
        ] {
            let error = unset_in_text(file, text, setting, None).expect_err(setting);
            assert!(error.to_string().contains(why), "{setting}: {error}");
        }
    }

    /// The property of `unset_in_text` over many files made from a seed: lines of prose, comments,
    /// blanks and settings, values on one line and on several, comments after values, CRLF or LF,
    /// with and without a last newline, a byte order mark, and a `[t]` table at the end, with a
    /// default text that comments out some of the settings. Taking out each setting gives the text
    /// with the lines of that setting cut out, and the commented line of the default text in their
    /// place where the file has none of its own. It reads as the old file without that one setting,
    /// and taking out a setting the file never held changes nothing.
    #[test]
    fn an_unset_of_any_setting_cuts_its_lines_and_nothing_else() {
        let file = std::path::Path::new("server.toml");
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        let values = [
            "4",
            "\"a # not a comment\"",
            "true",
            "[1, 2]",
            "{ a = 1, b = \"x\" }",
            "[{nl}\t\"1.1.1.1\", # one{nl}\t\"9.9.9.9\",{nl}]",
            "\"\"\"{nl}two{nl}lines\"\"\"",
            "2026-10-21T08:00:00Z",
        ];
        // A setting: its key path, the byte range of its lines, and whether the default text
        // comments it out where the file does not.
        struct Setting {
            path: Vec<String>,
            range: std::ops::Range<usize>,
            put_back: Option<Vec<String>>,
        }
        for _ in 0..800 {
            let nl = if next(2) == 0 { "\n" } else { "\r\n" };
            let mut text = String::new();
            if next(5) == 0 {
                text.push('\u{feff}');
            }
            let (mut documented, mut documented_table) =
                (String::from("#: prose\n"), String::new());
            let mut settings: Vec<Setting> = Vec::new();
            let table = next(3) == 0;
            for part in [None, Some("t")].into_iter().take(1 + usize::from(table)) {
                if let Some(name) = part {
                    text.push_str(&format!("{nl}[{name}]{nl}"));
                }
                for line in 0..next(8) + 1 {
                    match next(4) {
                        0 => text.push_str(&format!("# note {line}{nl}")),
                        1 => text.push_str(&format!("#: prose {line}{nl}")),
                        2 => text.push_str(nl),
                        _ => {
                            let key = format!("{}{line}", part.unwrap_or("k"));
                            let own = next(4) == 0;
                            if own {
                                text.push_str(&format!("# {key} = 9{nl}"));
                            }
                            let commented = next(2) == 0;
                            // One line, or a list over three.
                            let block = match next(2) {
                                0 => vec![format!("# {key} = 0")],
                                _ => vec![
                                    format!("# {key} = ["),
                                    String::from("#\t1,"),
                                    String::from("# ]"),
                                ],
                            };
                            if commented {
                                let into = if part.is_some() {
                                    &mut documented_table
                                } else {
                                    &mut documented
                                };
                                into.push_str(&format!("#: why\n{}\n", block.join("\n")));
                            }
                            let start = text.len();
                            let value =
                                values[next(values.len() as u64) as usize].replace("{nl}", nl);
                            let indent = if next(3) == 0 { "  " } else { "" };
                            let after = if next(2) == 0 { " # why" } else { "" };
                            text.push_str(&format!("{indent}{key} = {value}{after}{nl}"));
                            let path = part.map(String::from).into_iter().chain([key]).collect();
                            settings.push(Setting {
                                path,
                                range: start..text.len(),
                                put_back: (commented && !own).then_some(block),
                            });
                        }
                    }
                }
            }
            if next(2) == 0
                && let Some(last) = settings.last_mut()
                && last.range.end == text.len()
            {
                // No last newline after the last setting: the cut keeps the line end before it.
                text.truncate(text.len() - nl.len());
                last.range.end = text.len();
            }
            let documented = format!("{documented}\n# [t]\n\n{documented_table}");
            let before: toml::Table = toml::from_str(&text).unwrap();
            for setting in &settings {
                let name = setting.path.join(".");
                let line_end = if setting.range.end == text.len() && !text.ends_with('\n') {
                    ""
                } else {
                    nl
                };
                let between = match (line_end, text.contains("\r\n")) {
                    ("", true) => "\r\n",
                    ("", false) => "\n",
                    (end, _) => end,
                };
                let back = setting
                    .put_back
                    .as_ref()
                    .map(|block| format!("{}{line_end}", block.join(between)))
                    .unwrap_or_default();
                let expected = format!(
                    "{}{back}{}",
                    &text[..setting.range.start],
                    &text[setting.range.end..]
                );
                let after = unset_in_text(file, &text, &name, Some(&documented)).unwrap();
                assert_eq!(after, expected, "{name} of {text:?}");
                let mut left = before.clone();
                match setting.path.as_slice() {
                    [key] => left.remove(key),
                    [table, key] => left[table].as_table_mut().unwrap().remove(key),
                    _ => unreachable!(),
                };
                assert_eq!(
                    toml::from_str::<toml::Table>(&after).unwrap(),
                    left,
                    "{text:?}"
                );
            }
            for absent in ["never_held", "t.never_held", "never.held"] {
                assert_eq!(
                    unset_in_text(file, &text, absent, Some(&documented)).unwrap(),
                    text
                );
            }
        }
    }

    /// An `Unset` is another command than every other change, on any input: its tag starts no other
    /// tag, so no `Set` of any value, no change of a whole file and no batch hashes as it does. Its
    /// path and its setting both go into its identifier, and its audit row says what it does.
    #[test]
    fn an_unset_is_its_own_command() {
        let unset = |path: &str, setting: &str| Payload::Unset {
            path: PathBuf::from(path),
            setting: setting.into(),
        };
        let one = unset("server.toml", "max_retries");
        let id = |payload: &Payload| command_id("api", payload, 4);
        let mut others = vec![
            unset("node.toml", "max_retries"),
            unset("server.toml", "minimum_ttl"),
            unset("server.tomlmax_retries", ""),
            Payload::Batch(vec![one.clone()]),
            Payload::DeleteFile {
                path: PathBuf::from("server.toml"),
            },
        ];
        for value in ["", "max_retries", "2", "\"\""] {
            others.push(Payload::Set {
                path: PathBuf::from("server.toml"),
                setting: "max_retries".into(),
                value: value.into(),
            });
            others.push(replace("server.toml", value));
            others.push(Payload::CreateFile {
                path: PathBuf::from("server.toml"),
                content: value.into(),
            });
        }
        for other in &others {
            assert_ne!(id(&one), id(other), "{other:?}");
        }
        assert_eq!(id(&one), id(&one.clone()));
        assert_eq!(
            summarize(&one),
            "put max_retries back to its default in server.toml"
        );
        // A person makes it, and it edits its file, so the checks of a zone read its path.
        assert!(is_hand_edit(&one));
        assert!(is_hand_edit(&Payload::Batch(vec![one.clone()])));
        let mut paths = BTreeSet::new();
        touched_paths(&one, &mut paths);
        assert_eq!(paths, BTreeSet::from([PathBuf::from("server.toml")]));
    }

    /// An `Unset` through a command takes the setting out of the running file, keeps the comment
    /// lines above it, and puts the commented line of the default file back, and the default runs.
    /// A second one finds no setting, so `submit_if_changed` answers that it runs already and
    /// spends no revision.
    #[test]
    fn an_unset_through_a_command_puts_the_default_back() {
        let (_dir, manager) = manager();
        let set = Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: "max_retries".into(),
            value: "4".into(),
        };
        let shipped =
            std::fs::read_to_string(manager.roots.config.path.join("server.toml")).unwrap();
        manager.submit(command("set", set), 100).unwrap();
        let unset = Payload::Unset {
            path: PathBuf::from("server.toml"),
            setting: "max_retries".into(),
        };
        let applied = manager
            .submit(command("unset", unset.clone()), 110)
            .unwrap();
        let text = running(&manager, "server.toml");
        // The documented line is back where the setting was, so the file is the one that shipped.
        assert_eq!(text, shipped);
        let snapshot = manager.snapshot_of(applied.revision).unwrap();
        assert_eq!(snapshot.server.max_retries(), 2);
        let again = manager
            .submit_if_changed(command("again", unset), 120)
            .expect_err("nothing to take out");
        assert!(
            matches!(&again, CommandError::AlreadyApplied(at) if at.revision == applied.revision),
            "{again:?}"
        );
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(applied.revision)
        );
    }

    /// A valid `server.toml` whose comments hold `# max_retries = =` and `# max_retries.a = 1`,
    /// adopted from the config root, takes an `Unset` of `max_retries`: the revision activates
    /// with both comments kept, and the next command lands on it. The comments, read as TOML,
    /// panicked `toml_edit` 0.23.10 in the write path, with the row left at `received`
    /// (`toml_text`).
    #[test]
    fn an_unset_beside_comments_that_do_not_read_activates() {
        let (_dir, manager) = manager();
        let comments = "# max_retries = =\n# max_retries.a = 1\n";
        std::fs::write(
            manager.roots.config.path.join("server.toml"),
            format!("max_retries = 3\n{comments}"),
        )
        .unwrap();
        let adopted = manager.adopt(100).unwrap().expect("a revision");
        let unset = Payload::Unset {
            path: PathBuf::from("server.toml"),
            setting: "max_retries".into(),
        };
        let applied = manager.submit(command("unset", unset), 110).unwrap();
        assert_eq!(applied.revision, adopted + 1);
        assert_eq!(running(&manager, "server.toml"), comments);
        let row = manager
            .control
            .by_revision(applied.revision)
            .unwrap()
            .unwrap();
        assert_eq!(row.state, CommandState::Activated);
        assert_eq!(
            manager
                .snapshot_of(applied.revision)
                .unwrap()
                .server
                .max_retries(),
            2
        );
        let set = Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: "max_retries".into(),
            value: "4".into(),
        };
        let next = manager.submit(command("set", set), 120).unwrap();
        assert_eq!(
            running(&manager, "server.toml"),
            "max_retries = 4\n# max_retries.a = 1\n"
        );
        assert_eq!(manager.generations.current().unwrap(), Some(next.revision));
    }

    /// A broken text that reaches the edit is refused and recorded as `failed`: a value whose
    /// dotted key reaches over a broken value, and a batch that writes a broken file and then sets
    /// a key of it. The running revision stays, and the next command lands. Each panicked
    /// `toml_edit` 0.23.10 before the strict read of `toml_text`.
    #[test]
    fn a_broken_text_in_a_command_is_a_failed_row_and_the_next_command_lands() {
        let (_dir, manager) = manager();
        let running_before = manager.adopt(100).unwrap().expect("a revision");
        let set = |value: &str| Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: "max_retries".into(),
            value: value.into(),
        };
        let cases = [
            ("value", set("=\nvalue.a = 1"), "max_retries"),
            (
                "batch",
                Payload::Batch(vec![replace("server.toml", "==\n.="), set("4")]),
                "content",
            ),
        ];
        for (name, payload, field) in cases {
            let refused = manager
                .submit(command(name, payload), 110)
                .expect_err("a broken text");
            match &refused {
                CommandError::Invalid(error) => {
                    assert_eq!(error.setting.as_deref(), Some(field), "{name}");
                }
                other => panic!("{name}: {other:?}"),
            }
            let row = manager.command_of(&id(name)).unwrap().expect("a row");
            assert_eq!(row.state, CommandState::Failed, "{name}");
            assert_eq!(manager.generations.current().unwrap(), Some(running_before));
        }
        let next = manager.submit(command("next", set("4")), 120).unwrap();
        assert_eq!(manager.generations.current().unwrap(), Some(next.revision));
        assert!(running(&manager, "server.toml").contains("\nmax_retries = 4\n"));
    }

    /// An `Unset` of a key of `[zones]` takes the key out of the table and puts its commented line
    /// back under the header, which stays. An `Unset` of a setting that the file does not hold and
    /// that `server.toml` cannot hold meets the refusal of a `Set` of it, and one that the file can
    /// hold is no change. An `Unset` of a table of the file is refused, whether the file holds it
    /// or not.
    #[test]
    fn an_unset_reaches_a_key_of_a_table_and_refuses_an_unknown_key() {
        let (_dir, manager) = manager();
        let path = PathBuf::from("server.toml");
        let set = Payload::Set {
            path: path.clone(),
            setting: "zones.retry".into(),
            value: "60".into(),
        };
        manager.submit(command("set", set), 100).unwrap();
        let unset = |setting: &str| Payload::Unset {
            path: path.clone(),
            setting: setting.into(),
        };
        let applied = manager
            .submit(command("unset", unset("zones.retry")), 110)
            .unwrap();
        let text = running(&manager, "server.toml");
        assert!(text.contains("\n[zones]\n"), "{text}");
        assert!(text.contains("\n# retry = 900\n"), "{text}");
        assert!(!text.contains("retry = 60"), "{text}");
        let snapshot = manager.snapshot_of(applied.revision).unwrap();
        assert_eq!(snapshot.server.zone_defaults().soa_times()[2], 900);
        for setting in ["nosuch", "zones.nosuch"] {
            let error = manager
                .submit_if_changed(command(setting, unset(setting)), 120)
                .expect_err("not a setting of server.toml");
            assert!(matches!(&error, CommandError::Invalid(_)), "{error}");
            assert!(error.to_string().contains("unknown field"), "{error}");
        }
        // A table of the file, held or not, is refused whole. An array of tables that the file
        // does not hold has no block to take out.
        let error = manager
            .submit_if_changed(command("zones", unset("zones")), 125)
            .expect_err("a table of server.toml");
        assert!(error.to_string().contains("is a table"), "{error}");
        for setting in ["forward", "negative_trust_anchor"] {
            let error = manager
                .submit_if_changed(command(setting, unset(setting)), 125)
                .expect_err("no block to take out");
            assert!(
                matches!(error, CommandError::AlreadyApplied(_)),
                "{error:?}"
            );
        }
        let again = manager
            .submit_if_changed(command("again", unset("zones.expire")), 130)
            .expect_err("nothing to take out");
        assert!(
            matches!(again, CommandError::AlreadyApplied(_)),
            "{again:?}"
        );
    }

    /// An `Unset` is a member of a batch like any other change: a `Set` of one setting and an
    /// `Unset` of another make one revision. Where the `Set` is refused, neither lands, and the
    /// file stays as it was.
    #[test]
    fn an_unset_in_a_batch_is_one_revision_with_the_rest() {
        let (_dir, manager) = manager();
        let set = |setting: &str, value: &str| Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: setting.into(),
            value: value.into(),
        };
        manager
            .submit(command("ttl", set("minimum_ttl", "60")), 100)
            .unwrap();
        let unset = Payload::Unset {
            path: PathBuf::from("server.toml"),
            setting: "minimum_ttl".into(),
        };
        let before = running(&manager, "server.toml");
        assert!(before.contains("\nminimum_ttl = 60\n"), "{before}");
        let refused = Payload::Batch(vec![set("max_retries", "99"), unset.clone()]);
        manager
            .submit(command("refused", refused), 110)
            .expect_err("max_retries is out of its range");
        assert_eq!(running(&manager, "server.toml"), before);
        let batch = Payload::Batch(vec![set("max_retries", "4"), unset]);
        let applied = manager.submit(command("batch", batch), 120).unwrap();
        let text = running(&manager, "server.toml");
        assert!(text.contains("\nmax_retries = 4\n"), "{text}");
        assert!(!text.contains("\nminimum_ttl = "), "{text}");
        let snapshot = manager.snapshot_of(applied.revision).unwrap();
        assert_eq!(snapshot.server.max_retries(), 4);
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(applied.revision)
        );
    }

    /// A `Set` of a list of tables replaces every `[[forward]]` block of `server.toml` through a
    /// `Command`, and the snapshot serves the list sent. The same list again is no change, and an
    /// `Unset` takes every block out and keeps the comment above the first. In a batch with a
    /// scalar, the list is one revision with it, and a bad entry refuses both.
    #[test]
    fn a_list_of_tables_replaces_the_blocks_through_a_command() {
        let (_dir, manager) = manager();
        let text = "max_retries = 4\n\n# home\n[[forward]]\nsuffix = \"a.lan\"\n\
                    to = [\"192.0.2.1\"]\n";
        manager
            .submit(command("file", replace("server.toml", text)), 100)
            .unwrap();
        let set = |value: &str| Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: "forward".into(),
            value: value.into(),
        };
        let scalar = Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: "max_retries".into(),
            value: "5".into(),
        };
        let two = r#"[{ to = ["192.0.2.2"], suffix = "b.lan", dnssec = "validate" }, { suffix = "c.lan", to = ["192.0.2.3"], rebind_protection = false }]"#;
        let bad = r#"[{ suffix = "b.lan", to = ["192.0.2.2"], nosuch = 1 }]"#;
        let held = running(&manager, "server.toml");
        let refused = Payload::Batch(vec![scalar.clone(), set(bad)]);
        let error = manager
            .submit(command("bad", refused), 110)
            .expect_err("an unknown key of a forward");
        assert!(error.to_string().contains("nosuch"), "{error}");
        assert_eq!(running(&manager, "server.toml"), held);
        let batch = Payload::Batch(vec![scalar, set(two)]);
        let applied = manager.submit(command("two", batch), 120).unwrap();
        assert_eq!(
            running(&manager, "server.toml"),
            "max_retries = 5\n\n# home\n[[forward]]\nsuffix = \"b.lan\"\nto = [\"192.0.2.2\"]\n\n\
             [[forward]]\nsuffix = \"c.lan\"\nto = [\"192.0.2.3\"]\nrebind_protection = false\n"
        );
        let snapshot = manager.snapshot_of(applied.revision).unwrap();
        let suffixes: Vec<String> = snapshot
            .server
            .forwards()
            .iter()
            .map(|forward| forward.suffix().to_string())
            .collect();
        assert_eq!(suffixes, ["b.lan.", "c.lan."]);
        let same = r#"[{ suffix = "b.lan", to = ["192.0.2.2:53"] }, { suffix = "c.lan", to = ["192.0.2.3"], rebind_protection = false, dnssec = "validate" }]"#;
        let again = manager
            .submit_if_changed(command("same", set(same)), 130)
            .expect_err("the list of the file");
        assert!(
            matches!(again, CommandError::AlreadyApplied(_)),
            "{again:?}"
        );
        let unset = Payload::Unset {
            path: PathBuf::from("server.toml"),
            setting: "forward".into(),
        };
        let gone = manager.submit(command("unset", unset), 140).unwrap();
        assert_eq!(
            running(&manager, "server.toml"),
            "max_retries = 5\n\n# home\n"
        );
        let snapshot = manager.snapshot_of(gone.revision).unwrap();
        assert!(snapshot.server.forwards().iter().next().is_none());
    }

    /// A dotted setting writes the table it names and no empty header above it.
    /// A key may hold a dot, and the path is parsed the way TOML parses one. No file
    /// today needs that, and `clients.toml` and the zone files will.
    #[test]
    fn a_dotted_setting_writes_one_table() {
        let after = set_in_text(
            std::path::Path::new("clients.toml"),
            "",
            "group.\"the.kids\".block",
            "\"strict\"",
        )
        .unwrap();

        assert_eq!(after, "[group.\"the.kids\"]\nblock = \"strict\"\n");
        let document: toml_edit::DocumentMut = after.parse().unwrap();
        assert_eq!(
            document["group"]["the.kids"]["block"].as_str(),
            Some("strict"),
            "{after}"
        );
    }

    /// A key of a table that the file documents and leaves commented brings the commented header
    /// and the commented line of the key to life in place. The banner stays the first line, the
    /// table stands where the file documents it, and the other settings stay at the top level. A
    /// table added by the document edit landed above the banner of a file of comments, and every
    /// setting after it fell under the table. Review found it.
    #[test]
    fn a_key_of_a_commented_table_is_written_in_place() {
        let documented = concat!(
            "#: banner\n",
            "\n",
            "# max_retries = 2\n",
            "\n",
            "# [zones]\n",
            "\n",
            "#: prose\n",
            "# default_ttl = 3600\n",
            "# retry = 900\n",
        );
        let path = std::path::Path::new("server.toml");
        let after = set_in_text(path, documented, "zones.default_ttl", "600").unwrap();
        assert_eq!(
            after,
            documented
                .replace("# [zones]", "[zones]")
                .replace("# default_ttl = 3600", "default_ttl = 600")
        );
        let later = set_in_text(path, &after, "max_retries", "4").unwrap();
        let document: toml_edit::DocumentMut = later.parse().unwrap();
        assert_eq!(document["max_retries"].as_integer(), Some(4), "{later}");
        assert_eq!(
            document["zones"]["default_ttl"].as_integer(),
            Some(600),
            "{later}"
        );
        assert!(later.starts_with("#: banner\n"), "{later}");
        let another = set_in_text(path, &later, "zones.retry", "60").unwrap();
        let document: toml_edit::DocumentMut = another.parse().unwrap();
        assert_eq!(
            document["zones"]["retry"].as_integer(),
            Some(60),
            "{another}"
        );
    }

    /// Two keys of a commented table in a row, on a file written with CRLF: the first brings the
    /// header and its line to life, and the second brings its own commented line to life under
    /// the table that is live now. No commented default stays beside its key, and every line keeps
    /// its CRLF. The second key went through the edit of the document, which left `# retry = 900`
    /// and wrote a bare LF. Review found it.
    #[test]
    fn two_keys_of_a_commented_table_keep_the_file_as_it_was() {
        let documented = "#: banner\r\n# [zones]\r\n# default_ttl = 3600\r\n# retry = 900\r\n";
        let path = std::path::Path::new("server.toml");
        let first = set_in_text(path, documented, "zones.default_ttl", "600").unwrap();
        let second = set_in_text(path, &first, "zones.retry", "60").unwrap();
        assert_eq!(
            second,
            "#: banner\r\n[zones]\r\ndefault_ttl = 600\r\nretry = 60\r\n"
        );
        assert!(!second.replace("\r\n", "").contains('\n'), "{second:?}");
    }

    /// A key of `[zones]` on the file as it ships brings the commented `# [zones]` and the commented
    /// line of the key to life in place. The banner stays the first line, the table stands where
    /// the file documents it, the file reads with the value, and a later change of another setting
    /// still reads. A table added by the document edit landed above the banner, and every setting
    /// after it fell under the table. Review found it.
    #[test]
    fn a_key_of_zones_is_written_in_place_in_the_shipped_file() {
        let shipped = crate::ConfigFile::Server.default_text();
        let path = std::path::Path::new("server.toml");
        let after = set_in_text(path, shipped, "zones.default_ttl", "600").unwrap();

        let before: Vec<&str> = shipped.lines().collect();
        let lines: Vec<&str> = after.lines().collect();
        assert_eq!(lines.len(), before.len());
        assert_eq!(lines[0], before[0], "the banner moved");
        let header = before
            .iter()
            .position(|line| *line == "# [zones]")
            .expect("the file documents the table");
        assert_eq!(lines[header], "[zones]");
        let key = lines
            .iter()
            .position(|line| line.starts_with("default_ttl"))
            .expect("the key is written");
        assert!(key > header && lines[key] == "default_ttl = 600", "{after}");

        let read = |text: &str| {
            let raw: crate::raw::Server = toml::from_str(text).unwrap();
            crate::Server::validate(raw, path).unwrap()
        };
        assert_eq!(read(&after).zone_defaults().default_ttl(), 600);
        let later = set_in_text(path, &after, "store_names", "false").unwrap();
        let server = read(&later);
        assert!(!server.store_names());
        assert_eq!(server.zone_defaults().default_ttl(), 600);
        let another = set_in_text(path, &later, "zones.retry", "60").unwrap();
        assert_eq!(read(&another).zone_defaults().soa_times()[2], 60);
    }

    /// A key of `[zones]` that the file as it ships documents in prose alone, with no commented
    /// line, because it has no default: `ns_ttl` and `name_server`. The commented `# [zones]`
    /// comes to life in place, and the key goes under the paragraph that names it, set apart by a
    /// blank line. The banner stays first, the file grows by those two lines alone, and it reads
    /// with the value. A key of the live table after it still lands. The change was refused before,
    /// because no commented `# ns_ttl =` line stood under the header. Review found it.
    #[test]
    fn a_key_documented_in_prose_alone_is_written_under_its_paragraph() {
        let shipped = crate::ConfigFile::Server.default_text();
        let path = std::path::Path::new("server.toml");
        let read = |text: &str| {
            let raw: crate::raw::Server = toml::from_str(text).unwrap();
            crate::Server::validate(raw, path).unwrap()
        };
        let before: Vec<&str> = shipped.lines().collect();
        let header = before
            .iter()
            .position(|line| *line == "# [zones]")
            .expect("the file documents the table");
        for (key, value, named) in [
            ("ns_ttl", "86400", "such as ns_ttl = 86400"),
            (
                "name_server",
                "\"ns1.example.net\"",
                "such as name_server = \"ns1.example.net\"",
            ),
        ] {
            let after = set_in_text(path, shipped, &format!("zones.{key}"), value).unwrap();
            let lines: Vec<&str> = after.lines().collect();
            assert_eq!(lines.len(), before.len() + 2, "{key}:\n{after}");
            assert_eq!(lines[0], before[0], "{key}: the banner moved");
            assert_eq!(lines[header], "[zones]", "{key}");
            let paragraph = before
                .iter()
                .position(|line| line.starts_with("#:") && line.contains(named))
                .expect("the paragraph that names the key");
            let end = (paragraph..before.len())
                .find(|at| !before[*at].starts_with("#:"))
                .unwrap();
            // The paragraph, its blank line, the key, and a new blank line before the next.
            assert_eq!(before[end], "", "{key}");
            assert_eq!(lines[end], "", "{key}");
            assert_eq!(lines[end + 1], format!("{key} = {value}"), "{key}");
            assert_eq!(lines[end + 2], "", "{key}");
            assert_eq!(lines[end + 3], before[end + 1], "{key}");
            let server = read(&after);
            match key {
                "ns_ttl" => assert_eq!(server.zone_defaults().ns_ttl(), Some(86400)),
                _ => assert_eq!(
                    server
                        .zone_defaults()
                        .name_server()
                        .map(ToString::to_string),
                    Some(String::from("ns1.example.net."))
                ),
            }
            let later = set_in_text(path, &after, "zones.default_ttl", "600").unwrap();
            assert_eq!(read(&later).zone_defaults().default_ttl(), 600, "{key}");
        }
        // One paragraph that names the key on two of its lines is one paragraph, and the key goes
        // after it. A key with a sign of a key before it, as `old-ns_ttl = 60`, names another key.
        let twice = "#: banner\n\n# [zones]\n\n#: Use ns_ttl = 60 for a test,\n\
                     #: or ns_ttl = 86400 to keep.\n\n#: The next.\n\n# retry = 900\n";
        assert_eq!(
            set_in_text(path, twice, "zones.ns_ttl", "60").unwrap(),
            "#: banner\n\n[zones]\n\n#: Use ns_ttl = 60 for a test,\n#: or ns_ttl = 86400 to \
             keep.\n\nns_ttl = 60\n\n#: The next.\n\n# retry = 900\n"
        );
        let other = "#: banner\n\n# [zones]\n\n#: Such as old-ns_ttl = 60.\n\n# retry = 900\n";
        assert_eq!(
            set_in_text(path, other, "zones.ns_ttl", "60").unwrap(),
            "#: banner\n\n[zones]\nns_ttl = 60\n\n#: Such as old-ns_ttl = 60.\n\n\
             # retry = 900\n"
        );
        // A key that no paragraph names goes right under the header that comes to life.
        let bare = "#: banner\n\n# [zones]\n\n#: prose\n\n# retry = 900\n";
        assert_eq!(
            set_in_text(path, bare, "zones.ns_ttl", "60").unwrap(),
            "#: banner\n\n[zones]\nns_ttl = 60\n\n#: prose\n\n# retry = 900\n"
        );
    }

    /// A setting at the top of the file that the file as it ships documents in prose alone, with no
    /// commented line, because it has no default of its own: `forwarder_timeout_ms` and
    /// `forwarder_retries`. A first change writes the key right under the paragraph that names it.
    /// The banner stays the first line, the file grows by that line alone, it reads with the value,
    /// and a later change of another setting keeps it. A `null` of it gives back the file as it shipped. The document edit wrote
    /// the key above the banner. Where no one paragraph names the setting, the document
    /// edit still writes it, and the file reads.
    #[test]
    fn a_setting_documented_in_prose_alone_is_written_under_its_paragraph() {
        let shipped = crate::ConfigFile::Server.default_text();
        let path = std::path::Path::new("server.toml");
        let read = |text: &str| {
            let raw: crate::raw::Server = toml::from_str(text).unwrap();
            crate::Server::validate(raw, path).unwrap()
        };
        let before: Vec<&str> = shipped.lines().collect();
        for (key, value) in [("forwarder_timeout_ms", "500"), ("forwarder_retries", "1")] {
            let after = set_in_text(path, shipped, key, value).unwrap();
            let lines: Vec<&str> = after.lines().collect();
            assert_eq!(lines.len(), before.len() + 1, "{key}:\n{after}");
            assert_eq!(lines[0], before[0], "{key}: the banner moved");
            let named = format!("{key} = {value}");
            let paragraph = before
                .iter()
                .position(|line| line.starts_with("#:") && line.contains(&named))
                .expect("the paragraph that names the key with this example");
            let end = (paragraph..before.len())
                .find(|at| !before[*at].starts_with("#:"))
                .unwrap();
            // The paragraph, the key right under it, and the blank line of the paragraph.
            assert_eq!(before[end], "", "{key}");
            assert_eq!(lines[..end], before[..end], "{key}");
            assert_eq!(lines[end], named, "{key}");
            assert_eq!(lines[end + 1..], before[end..], "{key}");
            // A `null` then gives the file back as it shipped.
            let unset = Payload::Unset {
                path: std::path::PathBuf::from("server.toml"),
                setting: key.into(),
            };
            assert_eq!(edit_text(path, &after, &unset).unwrap(), shipped, "{key}");
            let later = set_in_text(path, &after, "store_names", "false").unwrap();
            assert_eq!(
                read(&later),
                read(&format!("{key} = {value}\nstore_names = false\n")),
                "{key}"
            );
        }
        // A file written with CRLF stays that way.
        let crlf = "#: banner\r\n\r\n#: as forwarder_retries = 1\r\n\r\n# max_retries = 2\r\n";
        assert_eq!(
            set_in_text(path, crlf, "forwarder_retries", "3").unwrap(),
            "#: banner\r\n\r\n#: as forwarder_retries = 1\r\nforwarder_retries = 3\r\n\r\n\
             # max_retries = 2\r\n"
        );
        // A paragraph that ends the file with no line end: the document edit, so a `null` after
        // the change gives back the same bytes (FT-C2-001).
        let unterminated = "#: forwarder_retries = 1";
        let written = set_in_text(path, unterminated, "forwarder_retries", "3").unwrap();
        assert_eq!(written, "forwarder_retries = 3\n#: forwarder_retries = 1");
        let unset = Payload::Unset {
            path: std::path::PathBuf::from("server.toml"),
            setting: String::from("forwarder_retries"),
        };
        assert_eq!(edit_text(path, &written, &unset).unwrap(), unterminated);
        // Two paragraphs that name it, or none: the document edit, and the file reads.
        for text in [
            "#: banner\n\n#: as forwarder_retries = 1\n\n#: or forwarder_retries = 2\n",
            "#: banner\n\n#: prose\n\n# max_retries = 2\n",
        ] {
            let written = set_in_text(path, text, "forwarder_retries", "3").unwrap();
            assert_eq!(
                written,
                format!("forwarder_retries = 3\n{text}"),
                "{text:?}"
            );
            assert_eq!(read(&written).forwarder_retries(), 3);
        }
    }

    /// A list of rules of transfers in the file as it ships writes `[[zones.transfer.allow]]` at the
    /// end, so `zones` is a table with no header of its own. A key of `[zones]` after it brings the
    /// commented `# [zones]` and the line of the key to life in place, as in the file with no list.
    /// The edit of the document wrote `[zones]` above the banner (review A-ZRP-001). The files with
    /// no usable commented header are in the next test.
    #[test]
    fn a_key_of_zones_after_the_rules_of_transfers_is_written_in_place() {
        let shipped = crate::ConfigFile::Server.default_text();
        let path = std::path::Path::new("server.toml");
        let set = |text: &str, setting: &str, value: &str| {
            let payload = Payload::Set {
                path: std::path::PathBuf::from("server.toml"),
                setting: setting.to_owned(),
                value: value.to_owned(),
            };
            edit_text(path, text, &payload).unwrap()
        };
        let rules = set(
            shipped,
            "zones.transfer.allow",
            r#"[{ from = ["192.0.2.53"] }]"#,
        );
        assert!(
            rules.starts_with(shipped),
            "the rules go at the end: {rules}"
        );
        let after = set(&rules, "zones.default_ttl", "600");

        let before: Vec<&str> = rules.lines().collect();
        let lines: Vec<&str> = after.lines().collect();
        assert_eq!(lines.len(), before.len(), "{after}");
        let header = before
            .iter()
            .position(|line| *line == "# [zones]")
            .expect("the file documents the table");
        assert_eq!(
            lines[..header],
            before[..header],
            "the text above the table moved"
        );
        assert_eq!(lines[header], "[zones]");
        let key = lines
            .iter()
            .position(|line| line.starts_with("default_ttl"))
            .expect("the key is written");
        assert!(key > header && lines[key] == "default_ttl = 600", "{after}");

        let read = |text: &str| {
            let raw: crate::raw::Server = toml::from_str(text).unwrap();
            crate::Server::validate(raw, path).unwrap()
        };
        let networks = |server: &crate::Server| -> Vec<Vec<String>> {
            let rules = server.zone_defaults().transfer().rules();
            rules
                .iter()
                .map(|rule| rule.networks().iter().map(ToString::to_string).collect())
                .collect()
        };
        let server = read(&after);
        assert_eq!(server.zone_defaults().default_ttl(), 600);
        assert_eq!(networks(&server), [vec!["192.0.2.53"]]);
        let another = set(&after, "zones.retry", "60");
        let server = read(&another);
        assert_eq!(server.zone_defaults().soa_times()[2], 60);
        assert_eq!(server.zone_defaults().default_ttl(), 600);
        assert_eq!(networks(&server), [vec!["192.0.2.53"]]);
        assert!(another.starts_with(&shipped[..shipped.find("# [zones]").unwrap()]));
    }

    /// Where `zones` stands only in the headers of its blocks, a key of `[zones]` keeps the order of
    /// the text (review R-ZRP2-001). With no commented `# [zones]`, the header and the key go right
    /// above the first block, below a banner or any other text. A commented header with a comment
    /// after it comes to life with its comment. The edit of the document wrote `[zones]` above the
    /// banner in both. Breaks: no header above the blocks, and a commented header matched only
    /// without a comment.
    #[test]
    fn a_key_of_zones_beside_its_blocks_keeps_the_order_of_the_text() {
        let path = std::path::Path::new("server.toml");
        let blocks = "[[zones.transfer.allow]]\nfrom = [\"192.0.2.53\"]\n";
        for (before, after) in [
            (
                format!("#: server banner\n{blocks}"),
                format!("#: server banner\n[zones]\ndefault_ttl = 600\n\n{blocks}"),
            ),
            (
                format!("max_retries = 4\n\n# the rack\n{blocks}"),
                format!("max_retries = 4\n\n# the rack\n[zones]\ndefault_ttl = 600\n\n{blocks}"),
            ),
            (
                format!("#: banner\n\n# [zones] # defaults\n\n# default_ttl = 3600\n\n{blocks}"),
                format!("#: banner\n\n[zones] # defaults\n\ndefault_ttl = 600\n\n{blocks}"),
            ),
            (
                format!("#: banner\r\n{}", blocks.replace('\n', "\r\n")),
                format!(
                    "#: banner\r\n[zones]\r\ndefault_ttl = 600\r\n\r\n{}",
                    blocks.replace('\n', "\r\n")
                ),
            ),
        ] {
            let written = set_in_text(path, &before, "zones.default_ttl", "600").unwrap();
            assert_eq!(written, after, "{before:?}");
            let raw: crate::raw::Server = toml::from_str(&written).unwrap();
            let server = crate::Server::validate(raw, path).unwrap();
            assert_eq!(server.zone_defaults().default_ttl(), 600);
            assert_eq!(server.zone_defaults().transfer().rules().len(), 1);
        }
    }

    /// A key of a table that the file neither holds nor documents is refused, and so is one whose
    /// commented header would take a setting written below it into the table.
    #[test]
    fn a_key_of_a_table_with_nowhere_to_go_is_refused() {
        let path = std::path::Path::new("server.toml");
        let why = set_in_text(path, "#: prose\n\n# max_retries = 2\n", "zones.retry", "60")
            .unwrap_err()
            .to_string();
        assert!(why.contains("no commented `# [zones]`"), "{why}");
        let taken = "#: prose\n# [zones]\n# retry = 900\nmax_retries = 4\n";
        let why = set_in_text(path, taken, "zones.retry", "60")
            .unwrap_err()
            .to_string();
        assert!(why.contains("zones.retry"), "{why}");
    }

    /// A setting the file documents and leaves commented is brought to life where
    /// it is documented, rather than added above the file's own banner.
    #[test]
    fn a_first_change_replaces_the_commented_default() {
        let text = concat!(
            "#: server.toml - how this server resolves.\n",
            "\n",
            "#: How many times to ask again.\n",
            "\n",
            "# max_retries = 2\n",
        );
        let after = set_in_text(
            std::path::Path::new("server.toml"),
            text,
            "max_retries",
            "4",
        )
        .unwrap();

        assert_eq!(
            after,
            concat!(
                "#: server.toml - how this server resolves.\n",
                "\n",
                "#: How many times to ask again.\n",
                "\n",
                "max_retries = 4\n",
            )
        );
    }

    /// A setting that is already written is edited in place, and the commented
    /// line somewhere else in the file is left alone. Two candidates make the
    /// choice a guess, so the document edit takes it.
    #[test]
    fn a_setting_that_is_written_is_not_looked_for_in_the_comments() {
        let text = "# max_retries = 2\nmax_retries = 3\n";
        let after = set_in_text(
            std::path::Path::new("server.toml"),
            text,
            "max_retries",
            "4",
        )
        .unwrap();
        assert_eq!(after, "# max_retries = 2\nmax_retries = 4\n");

        let twice = "# max_retries = 2\n# max_retries = 5\n";
        let after = set_in_text(
            std::path::Path::new("server.toml"),
            twice,
            "max_retries",
            "4",
        )
        .unwrap();
        assert!(after.contains("max_retries = 4"), "{after}");
        assert!(after.contains("# max_retries = 2"), "{after}");
    }

    /// A commented setting under a table header documents that table's setting,
    /// not the one being changed, so it is left alone.
    #[test]
    fn a_commented_line_inside_a_table_is_not_the_one_to_uncomment() {
        let text = "[somewhere]\n# max_retries = 2\n";
        let after = set_in_text(
            std::path::Path::new("server.toml"),
            text,
            "max_retries",
            "4",
        )
        .unwrap();

        assert!(after.contains("# max_retries = 2"), "{after}");
        let document: toml_edit::DocumentMut = after.parse().unwrap();
        assert!(document.get("max_retries").is_some(), "{after}");
    }

    /// A value that carries a line break is refused rather than cut down to its first line.
    ///
    /// Uncommenting builds text rather than editing a document, so whatever follows the break
    /// used to land on its own line: a second setting, or a table header and a table under it.
    /// Both are legal TOML, so the file validated and the change landed while the audit row
    /// named one setting. Reading the first value alone was the other outcome, and it accepted
    /// a payload asking for two changes. Found by review.
    #[test]
    fn a_value_that_is_more_than_one_value_is_refused() {
        let text = "# max_retries = 2\n# cache_bytes = 67108864\n";
        for value in [
            "4\nmax_udp_payload = 512",
            "4\n[somewhere]\nkey = 1",
            "4 # a note\ncache_bytes = 1",
        ] {
            let refused = set_in_text(
                std::path::Path::new("server.toml"),
                text,
                "max_retries",
                value,
            )
            .expect_err("that is two settings");
            assert!(
                refused.to_string().contains("more than one value"),
                "{refused}"
            );
        }

        // The writing is held to the same promise, on its own. The value check above is what
        // refuses these payloads today, so this calls the check the write goes through
        // rather than reaching it through a payload. Review asked for that.
        let before: toml_edit::DocumentMut = "max_retries = 3\n".parse().expect("legal TOML");
        for after in [
            "max_retries = 4\nmax_udp_payload = 512\n",
            "max_retries = 4\n[somewhere]\nkey = 1\n",
        ] {
            let after: toml_edit::DocumentMut = after.parse().expect("legal TOML");
            assert!(
                !only_this_setting_arrived(&before, &after, "max_retries"),
                "a second key arrived with the one that was asked for"
            );
        }
        let after: toml_edit::DocumentMut = "max_retries = 3\ncache_bytes = 1\n"
            .parse()
            .expect("legal TOML");
        assert!(only_this_setting_arrived(&before, &after, "cache_bytes"));

        // And one value still lands, whichever way it is spelled. A multi-line array holds
        // its line breaks inside one value, so it is not what the refusal is about.
        let after = set_in_text(
            std::path::Path::new("server.toml"),
            "# forwarders = [\"1.1.1.1\"]\n",
            "forwarders",
            "[\n  \"1.1.1.1\",\n  \"9.9.9.9\",\n]",
        )
        .expect("one value, written over several lines");
        let document: toml_edit::DocumentMut = after.parse().expect("legal TOML");
        assert_eq!(document.as_table().len(), 1, "{after}");
        assert!(after.contains("9.9.9.9"), "{after}");
    }

    /// The commit runs before the publish, so a hook sees the generation before
    /// this one still published and a reader never sees a revision the query path
    /// is not running yet.
    #[test]
    fn the_commit_runs_before_the_snapshot_is_published() {
        let (_dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let seen = Arc::new(Mutex::new(Vec::new()));

        let manager = manager.with_live(Arc::clone(&live)).with_commit({
            let live = Arc::clone(&live);
            let seen = Arc::clone(&seen);
            Box::new(move |snapshot: &Snapshot| {
                seen.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((snapshot.revision, live.revision()));
            })
        });

        manager.adopt(100).unwrap();
        manager
            .submit(command("c1", replace("server.toml", "# a change\n")), 200)
            .unwrap();

        let seen = seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(
            seen,
            vec![(1, Live::NOTHING_PUBLISHED), (2, 1)],
            "the snapshot was published before the commit ran"
        );
        assert_eq!(live.revision(), 2);
    }

    /// A generation the last run staged is not activated when this machine cannot
    /// serve it now. The pointer stays where it is, so the server starts on what it
    /// was running, and the row says why.
    #[cfg(debug_assertions)]
    #[test]
    fn a_staged_generation_this_machine_cannot_serve_is_written_off() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();

        // Staged, recorded as staged, and the pointer not moved: what a crash
        // between the two leaves.
        let mut files = manager.current_files(Some(1)).unwrap();
        files.insert(
            PathBuf::from("server.toml"),
            (b"# staged\n".to_vec(), Scope::Shared),
        );
        let staged = manager
            .generations
            .stage(2, Some(1), &files, Vec::new())
            .unwrap();
        let generation = staged.generation().clone();
        drop(staged);
        manager
            .control
            .record(&id("c2"), &api(), "replace server.toml", 200)
            .unwrap();
        manager
            .control
            .stage_again_for_tests(&id("c2"), &generation.to_bytes().unwrap());

        // A preflight that refuses, which is what a port taken while the server was
        // down looks like.
        let manager = manager.with_preflight(Box::new(|_: &Snapshot| {
            Err(String::from("127.0.0.1:5300 is already in use"))
        }));
        let recovered = manager.recover(300).unwrap();

        assert_eq!(recovered.unfinishable.len(), 1, "{recovered:?}");
        assert!(
            recovered.unfinishable[0].1.contains("already in use"),
            "{recovered:?}"
        );
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(1),
            "the pointer moved to a generation nothing can serve"
        );
        let row = manager
            .audit(0, 10)
            .unwrap()
            .into_iter()
            .find(|row| row.id == id("c2"))
            .expect("the command is in the log");
        assert_eq!(row.state, CommandState::Failed);
        assert!(
            row.problem
                .as_deref()
                .unwrap_or_default()
                .contains("in use"),
            "{row:?}"
        );
    }

    /// A comment after a value belongs to the value, and an edit keeps it.
    #[test]
    fn an_inline_comment_survives_an_edit() {
        let text = "# above\nmax_retries = 3 # and why\nlatency_alpha = 20\n";
        let after = set_in_text(
            std::path::Path::new("server.toml"),
            text,
            "max_retries",
            "4",
        )
        .expect("4 is a number this file can hold");

        assert_eq!(
            after,
            "# above\nmax_retries = 4 # and why\nlatency_alpha = 20\n"
        );
    }

    /// Text this file cannot hold is refused with the setting named, and the file
    /// is not touched.
    #[test]
    fn a_value_that_is_not_toml_is_refused_by_the_edit() {
        let error = set_in_text(
            std::path::Path::new("server.toml"),
            "max_retries = 3\n",
            "max_retries",
            "= = =",
        )
        .expect_err("that is not a value");
        assert!(matches!(error, CommandError::Invalid(_)), "{error}");
    }

    /// A key the client chose answers for the change it was sent with, and for no
    /// other. The revision is not in it, so a retry after the revision moved is
    /// still the same command.
    #[test]
    fn a_client_key_is_bound_to_what_it_asked_for() {
        let set = |value: &str| Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: String::from("max_retries"),
            value: String::from(value),
        };

        assert_eq!(
            command_id_for_key("api", "k", &set("4")),
            command_id_for_key("api", "k", &set("4")),
            "a retry became a second command"
        );
        assert_ne!(
            command_id_for_key("api", "k", &set("4")),
            command_id_for_key("api", "k", &set("5")),
            "one key answered for two different changes"
        );
        assert_ne!(
            command_id_for_key("api", "k", &set("4")),
            command_id_for_key("api", "other", &set("4")),
        );
        // And a derived identifier is not a chosen one, whatever the revision.
        assert_ne!(
            command_id_for_key("api", "k", &set("4")),
            command_id("api", &set("4"), 0)
        );
    }
}

/// What projecting a generation into the config root did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Projected {
    /// Files written, because what was there was not what is running.
    pub written: Vec<PathBuf>,
    /// Files removed, because the generation does not have them.
    pub removed: Vec<PathBuf>,
    /// Files somebody edited that a startup projection left alone, for the
    /// reconcile to turn into commands.
    pub left: Vec<PathBuf>,
    /// Edits that were about to be lost, and where the copy went.
    ///
    /// An editor holds no lock, so somebody who saves at the moment a command
    /// is applied has their save overwritten by the projection that follows.
    /// ADR-014 says this race loses data; what it does not have to lose is the
    /// text, so it is kept and the log says where.
    ///
    /// One window stays open: a save that lands between the read below and the
    /// rename is neither seen nor kept. Nothing outside the filesystem closes
    /// it, and `tadoru config edit` is the path that takes the lock.
    pub rescued: Vec<(PathBuf, PathBuf)>,
    /// Files of the generation that are not what its manifest records, with the summary of why,
    /// which nothing was written for ([`read_recorded`]). The summary is what a log line shows.
    pub damaged: Vec<(PathBuf, crate::error::Logged)>,
    /// Files of a frozen zone that differ from the generation, which wait for its thaw, whoever
    /// wrote them. Nothing was written, removed or kept for them, and the record of each is as it
    /// was.
    pub frozen: Vec<PathBuf>,
    /// Files that another command of the same pass of the watcher carries, which this projection
    /// left for that command, whatever they hold. Nothing was written, removed or kept for them,
    /// and the record of each is as it was.
    pub carried: Vec<PathBuf>,
}

impl Projected {
    pub fn is_empty(&self) -> bool {
        self.written.is_empty()
            && self.removed.is_empty()
            && self.rescued.is_empty()
            && self.left.is_empty()
            && self.carried.is_empty()
    }
}

/// The files of the commands of one pass of the watcher, each with the places of the commands that
/// carry it, from [`touched_paths`]. One map for the pass, so a pass of many files costs one look
/// for each file of each projection.
#[derive(Debug, Default)]
struct PassFiles(std::collections::BTreeMap<PathBuf, Vec<usize>>);

impl PassFiles {
    fn of(commands: &[Command]) -> Self {
        let mut files = Self::default();
        for (at, command) in commands.iter().enumerate() {
            let mut paths = BTreeSet::new();
            touched_paths(&command.payload, &mut paths);
            for path in paths {
                files.0.entry(path).or_default().push(at);
            }
        }
        files
    }
}

/// The files that the projection after the command at place `at` of a pass leaves: each file that
/// another command of the pass carries and that this command does not. That command decides it.
/// Its own projection writes it where it applies, and a refusal keeps the text of the person, so a
/// stop between two commands loses no file of the pass, and the next start takes each file that it
/// still judges. A list of bytes whose source the pass took away is judged too, from the record of
/// what the pass owes. A command that is no part of a pass, of the API or the command
/// line, carries [`Carried::NONE`].
#[derive(Debug, Clone, Copy)]
struct Carried<'p> {
    files: Option<&'p PassFiles>,
    at: usize,
    /// Whether the record of the lists that a pass owes cannot be used, is of another history or
    /// cannot be read now, so the projection of a command that is no part of a pass leaves every
    /// file that this server does not read as text, where it differs: one of them can be a list
    /// that it owes.
    held: bool,
}

impl Carried<'_> {
    const NONE: Carried<'static> = Carried {
        files: None,
        at: 0,
        held: false,
    };

    fn holds(&self, path: &Path) -> bool {
        if self.held && !read_as_text(path) {
            return true;
        }
        self.files
            .and_then(|files| files.0.get(path))
            .is_some_and(|places| !places.contains(&self.at))
    }
}

/// What a projection does about a file somebody edited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overwrite {
    /// Write it, keeping a copy of what was there. This is what follows a
    /// command: the command is newer than the edit and wins, and ADR-014 says
    /// that race loses data. What it does not have to lose is the text.
    Edits,
    /// Leave it, and write only files that nobody edited.
    ///
    /// This is startup. An edit made while the server was stopped is a change
    /// the watcher is about to import, and overwriting it first would throw
    /// away a save that the reconcile in `05-file-watcher.md` promises to
    /// pick up. Found by review: recovery projected over it unconditionally.
    NotEdits,
}

impl ConfigManager {
    /// The files of the config root that hold an edit that `generation` does not hold, read as
    /// [`ConfigManager::project`] reads them, with nothing written. That is each file of the
    /// generation whose text differs from it and from what this server last wrote there, and each
    /// file that the generation does not hold and this server did not write. A file of a frozen
    /// zone waits for its thaw, and is none of them. With no record of what this server wrote,
    /// every file that differs is an edit. A command of the command line that writes a revision
    /// with the server stopped refuses such a root, because its projection would write over an edit
    /// that the next start imports (`tadoru zone checkpoint`).
    pub(super) fn edits_in_root(
        &self,
        generation: &ConfigGeneration,
    ) -> Result<Vec<PathBuf>, ConfigError> {
        let root = &self.roots.config.path;
        let usable = Record::read(&self.roots.state.path).usable();
        let bumped = bound_by_writes(generation, usable.as_ref());
        let written = usable.unwrap_or_default();
        let digests: crate::generation::Digests = generation
            .manifest
            .iter()
            .map(|entry| (entry.path.clone(), entry.digest))
            .collect();
        let mut waiting = Waiting::new(self, &digests, generation.revision);
        let mut wanted = BTreeSet::new();
        let mut edits = Vec::new();
        for entry in &generation.manifest {
            wanted.insert(entry.path.clone());
            let existing = read_in_root(root, &entry.path)?;
            let digest = existing
                .as_deref()
                .map(|bytes| <[u8; 32]>::from(sha2::Sha256::digest(bytes)));
            if digest == Some(entry.digest) || waiting.waits(&entry.path).is_some() {
                continue;
            }
            let replaced = digest.is_some_and(|digest| bumped.binds(&entry.path, &digest));
            if !replaced && !written.matches(&entry.path, existing.as_deref()) {
                edits.push(entry.path.clone());
            }
        }
        let on_disk = read_set(root)?;
        waiting.note_new(
            on_disk
                .iter()
                .filter(|(path, _)| !wanted.contains(*path))
                .map(|(path, (contents, _))| (path.as_path(), contents.as_slice())),
        );
        if waiting.has_new() {
            waiting
                .look_at_directories()
                .map_err(|error| ConfigError::unreadable(&root.join(crate::zones::DIR), &error))?;
        }
        for (path, (contents, _)) in on_disk {
            if wanted.contains(&path) {
                continue;
            }
            let owned = written.matches(&path, Some(&contents)) && !waiting.holds_path(&path);
            if !owned && waiting.waits(&path).is_some() {
                continue;
            }
            if !written.matches(&path, Some(&contents)) {
                edits.push(path);
            }
        }
        Ok(edits)
    }

    /// Write the running generation into the config root.
    ///
    /// The generation is what the server runs and the config root is a copy of
    /// it, kept in step so a person has something to read and edit.
    /// This is the direction that keeps it in step.
    ///
    /// Only files whose content differs are written, which is what stops a
    /// projection from touching every file on every command, and what stops the
    /// watcher seeing its own work as a new edit.
    ///
    /// A crash part-way leaves the two out of step, and the reconcile in
    /// `05-file-watcher.md` finishes it. Running it again is safe: it compares
    /// before it writes, so a second run over a finished projection does
    /// nothing.
    fn project(
        &self,
        generation: &ConfigGeneration,
        overwrite: Overwrite,
    ) -> Result<Projected, ConfigError> {
        self.project_carrying(generation, overwrite, Carried::NONE)
    }

    /// [`ConfigManager::project`], which leaves each file that `carried` holds: a file that
    /// another command of the same pass of the watcher carries. That command decides it. Its own
    /// projection writes it where it applies, and a refusal keeps the text of the person, so a
    /// stop between the two commands loses no file of the pass (task 10c of
    /// `11-console-parity/02-allow-and-block-lists.md`). A file whose bytes are the generation's is
    /// still recorded.
    fn project_carrying(
        &self,
        generation: &ConfigGeneration,
        overwrite: Overwrite,
        carried: Carried<'_>,
    ) -> Result<Projected, ConfigError> {
        #[cfg(test)]
        if FAIL_NEXT_PROJECTION.with(|fail| fail.replace(false)) {
            return Err(ConfigError::invalid(
                &self.roots.config.path,
                "projection",
                "a projection that fails, for a test",
            ));
        }
        let root = &self.roots.config.path;
        let state = &self.roots.state.path;
        let source = self.generations.directory(generation.revision);

        // What this server last wrote here, file by file. Anything on disk that
        // does not match its record is somebody's, and anything that does is
        // this server's own work, whether the projection that wrote it finished
        // or not. A revision number could not say that: a projection is per
        // file, so half of one describes neither what is there nor what should
        // be. Found by review, three times over.
        //
        // With no record to use, every file that differs is treated as
        // somebody's. Both directions of `overwrite` then keep text rather than
        // lose it: `Edits` copies what is there before writing over it, and
        // `NotEdits` writes nothing at all. What must not happen is a record
        // written from that guess, so the incremental writes below are held
        // back and the record is rebuilt at the end, and only if this
        // projection left the config root equal to the generation.
        let usable = Record::read(state).usable();
        let recording = usable.is_some();
        // The text of `records.zone` that a bumped thaw or a moved serial of this generation
        // replaced, by its path. That text in the root is the edit that the thaw or the move took,
        // so it is this server's to write over, and no copy of it is kept, until the record holds
        // the text of the generation (`bound_by_writes`).
        let bumped = bound_by_writes(generation, usable.as_ref());
        let mut written = usable.unwrap_or_default();

        let mut projected = Projected::default();
        let mut wanted = BTreeSet::new();
        // The bytes this projection leaves in each file, for the rebuild at the
        // end. Built as they are written rather than read back afterwards: a
        // save landing between the last write and a re-read would be recorded as
        // this server's own work, and the next pass would write over it without
        // keeping a copy.
        let mut rebuilt = Projection::default();
        // The files of a frozen zone wait for its thaw, which reads them, whatever the generation
        // holds and whoever wrote them.
        let digests: crate::generation::Digests = generation
            .manifest
            .iter()
            .map(|entry| (entry.path.clone(), entry.digest))
            .collect();
        let mut waiting = Waiting::new(self, &digests, generation.revision);
        for entry in &generation.manifest {
            wanted.insert(entry.path.clone());

            // What is there already, through held directories, before anything is written.
            // Reading a pipe blocks for as long as nobody writes to it, and this runs holding the
            // one lock there is, so it would stop every command. A link would be followed out of
            // the config root and then written through. Found by review. Equal means nothing to
            // do, which is the ordinary case and the reason this is cheap to run often.
            // Not `.ok()`. Treating a permission error as "nothing is there"
            // replaced an unreadable file without keeping a copy of it, which
            // is the one thing this is for. Only absence is absence.
            let existing = read_in_root(root, &entry.path)?;
            if let Some(bytes) = existing.as_deref()
                && <[u8; 32]>::from(sha2::Sha256::digest(bytes)) == entry.digest
            {
                // Nothing to write, and something to record. An edit that
                // became a command arrives here: the generation already holds
                // it, so no write happens, and without this the record still
                // names the text from before it. Restoring that older text
                // afterwards would then look like this server's own work.
                // Found by review.
                if recording && !written.matches(&entry.path, Some(bytes)) {
                    written.set(&entry.path, bytes);
                    written.write(state)?;
                }
                if !recording {
                    rebuilt.set(&entry.path, bytes);
                }
                continue;
            }

            // Different. A file of a frozen zone waits for the thaw, so this writes nothing over
            // it, keeps no copy and records nothing, whatever asked for the projection and whoever
            // wrote the file: an edit, a deletion by hand, or this server's own unfinished write.
            if waiting.waits(&entry.path).is_some() {
                projected.frozen.push(entry.path.clone());
                continue;
            }
            // Another command of the pass carries it, an edit, a deletion or a refused one of
            // them, and decides it.
            if carried.holds(&entry.path) {
                projected.carried.push(entry.path.clone());
                continue;
            }
            // About to be overwritten. Whether that loses anything depends on who put it there.
            let replaced = existing.as_deref().is_some_and(|bytes| {
                bumped.binds(&entry.path, &<[u8; 32]>::from(sha2::Sha256::digest(bytes)))
            });
            let edited = !replaced && !written.matches(&entry.path, existing.as_deref());
            if edited && overwrite == Overwrite::NotEdits {
                // Somebody's save, and the watcher is about to turn it into
                // a command. Writing over it here would lose it.
                tracing::info!(
                    file = %entry.path.display(),
                    "leaving an edit for the reconcile to pick up"
                );
                projected.left.push(entry.path.clone());
                continue;
            }

            // The bytes to write, read once and held to the manifest, and only for a file that is
            // written. A damaged file of the generation is written nowhere, and nothing is rescued
            // for it. Review found the damaged bytes copied into the config root on every pass.
            let contents = match read_recorded(&source, entry) {
                Ok(contents) => contents,
                Err(problem) => {
                    if overwrite == Overwrite::Edits {
                        tracing::error!(
                            file = %entry.path.display(),
                            problem = %problem.logged(),
                            "a file of the running revision is not what was recorded for it, so \
                             it is not written into the config root. Roll back to a revision \
                             that verifies, or restore from a backup"
                        );
                    }
                    projected
                        .damaged
                        .push((entry.path.clone(), problem.logged()));
                    continue;
                }
            };

            if edited {
                let bytes = existing.as_deref().unwrap_or_default();
                let kept = self.rescue(&entry.path, bytes)?;
                tracing::warn!(
                    file = %entry.path.display(),
                    copy = %kept.display(),
                    "an edit was overwritten by the configuration that is running; \
                     the text is kept"
                );
                projected.rescued.push((entry.path.clone(), kept));
            }

            // Through held directories, so a directory swapped for a link between the read above
            // and this write takes nothing out of the config root. The mode it already has,
            // narrowed to what the layout allows, rather than the layout's mode outright. A file
            // somebody made 0600 stays 0600: the storage layout says to preserve a restrictive
            // mode on rewrite, and writing 0640 over one widens it. Found by review.
            write_in_root(root, &entry.path, &contents)?;

            // Recorded as each file lands, not once at the end. A projection
            // that stops half way has written half the files, and the record
            // has to say which half, or the next start cannot tell them from
            // somebody's edits.
            if recording {
                written.set(&entry.path, &contents);
                written.write(state)?;
            }
            if !recording {
                rebuilt.set(&entry.path, &contents);
            }
            projected.written.push(entry.path.clone());
        }

        // Whatever the config root holds that the generation does not. A
        // deleted zone has to leave the directory a person reads, or the next
        // reconcile sees it as a file somebody added.
        let on_disk = read_set(root)?;
        // A zone that the generation does not hold, moved there from a frozen one, waits as a
        // whole.
        waiting.note_new(
            on_disk
                .iter()
                .filter(|(path, _)| !wanted.contains(*path))
                .map(|(path, (contents, _))| (path.as_path(), contents.as_slice())),
        );
        // Where a new zone is there, whether a frozen directory is gone, or why it cannot be said.
        if waiting.has_new() {
            waiting
                .look_at_directories()
                .map_err(|error| ConfigError::unreadable(&root.join(crate::zones::DIR), &error))?;
        }
        for (path, (contents, _)) in on_disk {
            if wanted.contains(&path) {
                continue;
            }
            // A file that this server wrote, of a zone that the generation no longer holds, is the
            // generation's to remove, before any rule of a frozen zone moved away reads it.
            let owned = written.matches(&path, Some(&contents)) && !waiting.holds_path(&path);
            if !owned && waiting.waits(&path).is_some() {
                projected.frozen.push(path);
                continue;
            }
            if carried.holds(&path) {
                projected.carried.push(path);
                continue;
            }
            // Removing it takes its text with it, so an edit goes the same way
            // an overwritten one does. Found by review: deleting never kept a
            // copy, so a save racing a delete vanished.
            if !written.matches(&path, Some(&contents)) {
                if overwrite == Overwrite::NotEdits {
                    projected.left.push(path);
                    continue;
                }
                let kept = self.rescue(&path, &contents)?;
                tracing::warn!(
                    file = %path.display(),
                    copy = %kept.display(),
                    "an edit was removed by the configuration that is running; \
                     the text is kept"
                );
                projected.rescued.push((path.clone(), kept));
            }

            crate::walk::remove_below(root, &path).map_err(in_root)?;
            if recording {
                written.remove(&path);
                written.write(state)?;
            }
            projected.removed.push(path);
        }

        // Entries for paths this generation does not have. A file removed by a
        // failed record update, or one whose deletion arrived some other way,
        // would otherwise keep its hash for ever, and a later recreation that
        // stopped before its projection would read as somebody's deletion.
        // Found by review.
        // The record of a file of a frozen zone stays, as the file does, until the thaw.
        let stale: Vec<PathBuf> = written
            .paths()
            .filter(|path| {
                // A path that cannot be looked at keeps its record, which forgets nothing.
                !wanted.contains(path) && !crate::walk::there_below(root, path).unwrap_or(true)
            })
            .collect::<Vec<_>>()
            .into_iter()
            .filter(|path| waiting.waits(path).is_none())
            .collect();
        if recording && !stale.is_empty() {
            for path in stale {
                written.remove(&path);
            }
            written.write(state)?;
        }

        // There was no record to add to, and now there is something honest to
        // write. Nothing was left behind, so every file in the config root
        // holds what the generation holds, and a record saying so guesses at
        // nothing. This is what ends the refusal in `05-file-watcher.md`: the
        // pass judges nothing while the record cannot be trusted, and one
        // command through this path puts the two in step and rebuilds it. A
        // damaged file was not written either, so the config root does not hold
        // it, and a record built then would name bytes nobody wrote. Found by
        // review.
        if !recording {
            if projected.left.is_empty()
                && projected.damaged.is_empty()
                && projected.frozen.is_empty()
                && projected.carried.is_empty()
            {
                rebuilt.write(state)?;
                tracing::warn!(
                    "rebuilt the record of what this server wrote into the \
                     config root, which now holds exactly what is running"
                );
            } else {
                tracing::error!(
                    left = projected.left.len(),
                    damaged = projected.damaged.len(),
                    frozen = projected.frozen.len(),
                    "there is no record this server can use of what it wrote, \
                     and the config root still differs from what is running, so \
                     no record is written"
                );
            }
        }

        Ok(projected)
    }

    /// Keep a copy of an edit that is about to be overwritten.
    fn rescue(&self, path: &std::path::Path, contents: &[u8]) -> Result<PathBuf, ConfigError> {
        keep_copy(&self.roots.state.path, path, contents, COPIES)
    }
}

/// Where a copy of an overwritten edit is kept, under the state root.
const RESCUED: &str = state::backup::COPIES;

/// How many copies of one file the state root keeps at most: the name and `.1` to `.9999`. Ten
/// thousand copies of one file is somebody's runaway loop. Past them no copy is kept, and the edit
/// stays in its file, because a copy written over another is the loss this prevents.
const COPIES: usize = 10_000;

/// Keep a copy of `contents`, the edit at `path` of the config root, in `overwritten` of the
/// state root `state`, and answer the path of the copy.
///
/// The state root survives a restart, an upgrade and a reboot, and no backup carries
/// `overwritten` and no restore sweeps it, so a copy stays until somebody deletes it. Through held
/// directories: the state root opens once and refuses a link at its own name, as every root does,
/// and `overwritten` opens below it and refuses a link. The state root is flushed after
/// that, and a flush that fails is a refusal, so a directory just made, by this writer or another,
/// is durable before the copy counts (R-RSC-001). The name is the path flattened, with `/` and `\`
/// each as `_`, so `zones/home-arpa/records.zone` needs no tree of its own, with `.1` and up for a
/// later copy of the same file, or of another that flattens to the same name. A copy never replaces a name, so two writers keep two copies. The directory is
/// looked at again once the copy is there, so the answer names where the copy is.
fn keep_copy(
    state: &std::path::Path,
    path: &std::path::Path,
    contents: &[u8],
    copies: usize,
) -> Result<PathBuf, ConfigError> {
    let held = crate::walk::Directory::root(state).map_err(in_state)?;
    let kept_in = held
        .open_or_make(std::ffi::OsStr::new(RESCUED))
        .map_err(in_state)?;
    held.sync().map_err(in_state)?;
    let flat = path.to_string_lossy().replace(['/', '\\'], "_");
    let names = (0..copies).map(|n| match n {
        0 => std::ffi::OsString::from(&flat),
        n => std::ffi::OsString::from(format!("{flat}.{n}")),
    });
    let Some(name) = kept_in
        .create_file(names, contents, crate::CONFIG_FILE_MODE)
        .map_err(in_state)?
    else {
        return Err(ConfigError::invalid(
            kept_in.path(),
            "copies of overwritten edits",
            format!(
                "holds {copies} copies of {flat} already, {STAYS}. Move the old copies away first"
            ),
        ));
    };
    kept_in
        .still_named(&held, std::ffi::OsStr::new(RESCUED))
        .map_err(in_state)?;
    Ok(state.join(RESCUED).join(name))
}

/// What the refusal of a copy of an edit adds to its reason: what follows at once. The edit stays
/// in its file, nothing is written after it, and the next pass takes it for a new change, which
/// undoes the change whose projection this was (R-RSC4-001).
const STAYS: &str = "so no copy of the edit can be kept. The edit stays in its file, and the next \
                     pass takes it for a new change, which undoes the change that was being \
                     written. Fix this, and send that change again";

/// What a copy of an edit says about a step of the state root that it will not use. Every reason
/// says what follows: the edit stays in its file, and the next pass takes it for a new change.
fn in_state(refused: crate::walk::Refused) -> ConfigError {
    use crate::walk::Refused;
    const SETTING: &str = "copies of overwritten edits";
    match refused {
        Refused::Link(path) => ConfigError::invalid(
            &path,
            SETTING,
            format!("is a symbolic link, and a copy is kept in the state root itself, {STAYS}"),
        ),
        Refused::NotDirectory(path) => {
            ConfigError::invalid(&path, SETTING, format!("is not a directory, {STAYS}"))
        }
        Refused::Missing(path) => {
            ConfigError::invalid(&path, SETTING, format!("is not there, {STAYS}"))
        }
        other => {
            let said = other.into_config(SETTING);
            ConfigError::invalid(&said.file, SETTING, format!("{}, {STAYS}", said.problem))
        }
    }
}

/// The bytes of `relative` in the config root, or `None` where nothing is there.
///
/// Read through held directories, with no link followed at any step, without waiting on a pipe,
/// and refused past the bound of its kind. A projection runs holding the one lock there is, so a
/// pipe here would stop every command, and a link would be followed out of the root. The look at
/// each step by its path that came before left the window between the look and the open.
fn read_in_root(
    root: &std::path::Path,
    relative: &std::path::Path,
) -> Result<Option<Vec<u8>>, ConfigError> {
    match crate::walk::read_below(root, relative, max_bytes_of(relative)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(crate::walk::Refused::Missing(_)) => Ok(None),
        Err(refused) => Err(in_root(refused)),
    }
}

/// Write `contents` to `relative` in the config root through held directories, with the mode of
/// the layout narrowed to the mode the file already has.
fn write_in_root(
    root: &std::path::Path,
    relative: &std::path::Path,
    contents: &[u8],
) -> Result<(), ConfigError> {
    crate::walk::write_below(root, relative, contents, crate::CONFIG_FILE_MODE).map_err(in_root)
}

/// What a projection says about a step of the config root that it will not read or write.
fn in_root(refused: crate::walk::Refused) -> ConfigError {
    use crate::walk::Refused;
    match refused {
        Refused::Link(path) => ConfigError::invalid(
            &path,
            "configuration",
            "is a symbolic link, and writing through one puts the configuration somewhere other \
             than the config root",
        ),
        Refused::NotRegular(path) => ConfigError::invalid(
            &path,
            "configuration",
            "is not a regular file, and this will not read or write it",
        ),
        Refused::NotDirectory(path) => ConfigError::invalid(
            &path,
            "configuration",
            "is not a directory, and a configuration file lives under it",
        ),
        other => other.into_config("configuration"),
    }
}
