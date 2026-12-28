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

use settings::read::read_open;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tadoru_core::query_log_settings::{Room, Storage};
use tadoru_core::{Revision, UnixSeconds};

use dns_proto::Serial;
use sha2::Digest;
use state::{ControlStore, Recorded, StoreError};
use tadoru_core::rights::{Authority, Touched};
use tadoru_core::{Acting, Again, ChangeOrigin, CommandId, CommandState};

use crate::command::applying::Purpose;
use crate::generation::{ConfigGeneration, FileSet, Generations, KEEP, Ownership, Scope};
use crate::projected::{Projection, Record};
use crate::roots::Roots;
use settings::edit::Edit;
use settings::live::{Live, Snapshot};
use settings::{error::ConfigError, kind_of_file, max_bytes_of};

/// One change, as it was asked for.
#[derive(Debug, Clone)]
pub struct Command {
    /// Chosen by whoever submits it, and what makes a retry safe.
    pub id: CommandId,
    pub origin: ChangeOrigin,
    /// On whose word the command changes the server. The applier asks it for each thing that the
    /// command touches, before anything is recorded (`command/touched.rs`).
    pub authority: Authority,
    /// Who gave the command, how and from where. The ledger keeps it with the row, and nothing
    /// decides by it.
    pub acting: Acting,
    /// What the submitter was looking at, or `None` for "whatever is current". `None` is a
    /// choice rather than an accident.
    pub revision: Option<Against>,
    pub payload: Payload,
}

/// Who asks for a change that makes its own command: where it comes from, on whose word, and who gave
/// it, as [`Command`] holds the three.
pub type By = (ChangeOrigin, Authority, Acting);

/// A revision and the record of that revision, as the entity tag of a read names them.
/// A restore can bring a revision number back for other files, and the record of that number then
/// has another nonce, so the record tells the two apart where the number does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordTag {
    pub revision: Revision,
    /// The first 16 bytes of the identity of the record ([`ConfigGeneration::identity`]).
    pub record: [u8; 16],
}

impl RecordTag {
    /// The tag of `revision`, whose record has the identity `identity`.
    pub fn of(revision: Revision, identity: &[u8; 32]) -> Self {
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
    // its row has no tag.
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

/// The refusal of a rollback to `to`, whose change failed ([`ConfigManager::row_failed`]). The
/// difference of a rollback answers it too, so the two give one answer. Its `file` is the directory
/// of the revision relative to the state root, `generations/<to>`, so a reader of any role never
/// learns where the state root is.
pub fn failed_refusal(to: Revision) -> ConfigError {
    ConfigError::invalid(
        &Path::new(crate::generation::DIRECTORY).join(to.to_string()),
        "payload",
        format!("revision {to} failed, so a rollback cannot reach it"),
    )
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
    /// Whether the submitter named a strong entity tag, also one that names no record of this
    /// server and so is not in `tags`. A change that weakens how a secondary asks its primaries
    /// needs one: a weak tag alone confirms nothing ([`CommandError::Downgrade`]).
    pub named_strong: bool,
}

impl Against {
    /// The revision that the first tag names, for the identifier of a command without a key.
    pub fn revision(&self) -> Option<Revision> {
        self.tags.first().map(|tag| tag.revision)
    }
}

/// The files of one revision under a name that the walk of the config root skips
/// ([`ConfigManager::skipped_in_current`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedFiles {
    pub revision: Revision,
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
    Refused(CommandId, String, settings::error::Logged),
    /// Refused before, and the ledger answers with that refusal again rather than judge it: the
    /// newest attempt of the id was refused, and the caller asked for no new attempt or its bound
    /// is reached.
    RefusedBefore(CommandId, String),
    /// Not judged: a change of signed zones, of an earlier command of the pass or of this one, is
    /// not at its end, the server stops, or the clock allows no signature. The ledger holds no answer
    /// of this pass, so it is no outcome for a list that the pass owes and no refusal of a deletion,
    /// and the next pass judges the file again.
    Deferred(CommandId),
}

/// What a command did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub id: CommandId,
    /// The revision it produced.
    pub revision: Revision,
    /// Each zone whose serial the command moved in its files, for a rollback and for the serve gate.
    /// A repeat of a command gives none.
    pub moved_serials: Vec<MovedSerial>,
}

/// The serial of one zone that a command moved in its `records.zone`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovedSerial {
    pub zone: zone::ZoneId,
    pub from: dns_proto::Serial,
    pub to: dns_proto::Serial,
}

/// What a dry run of a change found ([`ConfigManager::check`]).
#[derive(Debug, Clone)]
pub enum CheckedChange {
    /// What the change writes already runs as `revision`, so a save without a key changes nothing.
    /// `settings` are the `node.toml` and the `server.toml` of `revision`, read under the same lock,
    /// so what waits for a restart is judged on the revision that the check found, and not on one
    /// that a later save made. `None` where either does not read.
    Unchanged {
        revision: Revision,
        settings: Option<Box<(settings::Node, settings::Server)>>,
        /// The warnings of the revision that runs, read under the same lock
        /// ([`Live::warnings`]).
        warnings: Vec<settings::revision_warnings::RevisionWarning>,
    },
    /// The change passed every check of a save that binds nothing, against the running revision
    /// `revision`, which is `None` where none runs. `node` and `server` are the `node.toml` and
    /// the `server.toml` that it would run, as the same check judged them.
    Passed {
        revision: Option<Revision>,
        node: Box<settings::Node>,
        server: Box<settings::Server>,
        /// What the change gives that only an admin may give, judged against `revision` under the
        /// same lock ([`settings::grants`]). The caller refuses a role that does not give it.
        grants: settings::grants::Grants,
        /// The keys of the old `zone.toml` that a convert carries and drops, for a convert.
        convert: Option<convert::ConvertLists>,
        /// The warnings of the configuration that the change makes, as an answer lists them:
        /// judged against `revision` as the revision before, with the key set of the end of the
        /// check, built after the lock of the check drops.
        warnings: Vec<settings::revision_warnings::RevisionWarning>,
        /// Each zone that the save signs again. Its key file and its size passed, and the check made
        /// no signature.
        signs: Vec<zone::ZoneId>,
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
    pub revision: Option<Revision>,
    pub grants: settings::grants::Grants,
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
    Moved { base: Revision },

    /// The change creates a file that the configuration holds already. A route that makes a whole
    /// zone answers it as a zone that exists.
    #[error("{0}")]
    Exists(ConfigError),

    /// The change deletes a file that the configuration does not hold. A route that deletes a
    /// whole zone answers it as a zone that is not there.
    #[error("{0}")]
    Missing(ConfigError),

    /// The word that the command comes on does not allow a thing that the command touches. Nothing
    /// was recorded, and no key keeps the refusal, so a caller who gets the right sends the change
    /// again. `missing` is the thing. A caller must not read the name of a zone in it that they
    /// cannot see, so the words here name none. The one exception is a grant that only the save
    /// found ([`Locked::ask_grants`]): its row says `failed`, and its key keeps the refusal.
    #[error("{}", not_allowed(missing))]
    NotAllowed { missing: Touched },

    /// The change waited so long for the lock of the applier that its account can have lost a right
    /// since ([`RIGHTS_LAST`]). Nothing was recorded, and no key keeps the refusal, so the same
    /// change can come again with the rights of then.
    #[error(
        "the change waited {} seconds or longer for the write path, and the rights of its account \
         can be others by now. Nothing changed. Send it again",
        RIGHTS_LAST.as_secs()
    )]
    TooLate,

    /// The origin of the command does not come on the word that it carries, or no account sends a
    /// command of its kind: a fault of the code that made it. Nothing was recorded.
    #[error("a command of the origin {origin} does not come on this word")]
    NotFit { origin: &'static str },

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

    /// A change of the API that weakens how a secondary asks its primaries, from TLS or QUIC to
    /// plain DNS, or from pins to the chain of a certificate, with no strong entity tag of the
    /// running revision ([`ConfigManager::downgrade_gate`]). Nothing was recorded, so the same
    /// change with the same key and a current tag is judged again. `what` names the first zone.
    #[error(
        "{what}. Such a change needs a strong entity tag of the running revision: send it again \
         with If-Match of a read of the configuration"
    )]
    Downgrade { what: String },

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

    /// An earlier change, `command`, changes signed zones and is not at its end, so no other
    /// change starts. Nothing was recorded or written for this one, so the same change with the
    /// same identifier goes through once the earlier one ended.
    #[error(
        "the change {command} of signed zones has not settled, so this change waits and nothing \
         was recorded. Send it again. If it stays, restart the server"
    )]
    NotSettled { command: CommandId },

    /// Too many changes sign zones now, or other changes of the same signed zones came between each
    /// try of this one. Nothing was recorded or written for it, so the same change with the same
    /// identifier can go through later.
    #[error(
        "the server signs zones for other changes, so this change waits and nothing was recorded. \
         Send it again"
    )]
    Busy,
}

impl CommandError {
    /// This error as a log line shows it: the summary of a refusal of a file, and the code's own
    /// words for the rest, never a value that a file or a request held.
    #[must_use]
    pub fn logged(&self) -> settings::error::Logged {
        match self {
            Self::Invalid(error)
            | Self::Frozen(error)
            | Self::ZoneState(error)
            | Self::Exists(error)
            | Self::Missing(error) => error.logged(),
            Self::Stale { .. } => settings::error::Logged::new(
                "the change was made against a revision that is no longer the current one",
            ),
            Self::Downgrade { .. } => settings::error::Logged::new(
                "the change weakens how a secondary asks its primaries, and its request named no \
                 strong entity tag",
            ),
            Self::AlreadyFailed { id, .. } => {
                settings::error::Logged::new(format!("command {id} was already refused"))
            }
            Self::Moved { .. }
            | Self::NotAllowed { .. }
            | Self::TooLate
            | Self::NotFit { .. }
            | Self::AlreadyApplied(_)
            | Self::Unfinished { .. }
            | Self::NotARevision { .. }
            | Self::Storage(_)
            | Self::NotSettled { .. }
            | Self::Busy
            | Self::Stopping => settings::error::Logged::new(self.to_string()),
        }
    }
}

/// Why the gate of the applier let a writer in for nothing. Each writer turns it into its own
/// refusal.
#[derive(Debug)]
enum Shut {
    /// The applier is closed ([`ConfigManager::close`]).
    Stopping,
    /// The generation of `command` changes signed zones and is not at its end
    /// ([`applying::owner::Owner`]).
    NotSettled { command: CommandId },
}

impl From<Shut> for CommandError {
    fn from(shut: Shut) -> Self {
        match shut {
            Shut::Stopping => Self::Stopping,
            Shut::NotSettled { command } => Self::NotSettled { command },
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod absent_files;
mod applying;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod attempts;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod blocks_tests;
mod builders;
pub mod catalog_sync;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod check_hook_tests;
pub mod convert;
pub mod copies;
mod damaged_kind;
mod downgrade;
mod echo;
mod escapes;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod file_limit;
mod files;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod grants_tests;
pub(crate) mod hand_edit;
mod handles;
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
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub(crate) mod hooks;
mod ids;
mod journal;
mod judge;
#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod late_save_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod list_digests;
mod pair;
pub mod parts;
mod payload;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod projection_tests;
mod prune;
mod record_expiry;
pub mod record_times;
mod rollback;
mod row_changes;
mod row_values;
mod seams;
mod secondaries;
mod serving;
mod set_names;
mod signing;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod skipped_names;
mod stopped;
mod stub_restore;
mod stub_trace;
mod taken;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod telemetry_place;
mod touched;
pub use touched::{RIGHTS_LAST, apex_in, ask_in};
pub mod view;
mod withheld;
mod witness;
mod zone_files;
pub use crate::command::journal::book::ChannelTurn;
pub use crate::command::journal::expiry_sweep::{
    ClockBlock, ExpiryOutcome, PassedOver, SweepCheck, SweepFinished, SweepRecorded,
};
pub use crate::command::journal::updates::{
    Replayed, UpdateDone, UpdateFailed, ZoneState, update_command,
};
pub use crate::command::journal::{acme, record_answer, record_change, record_submit};
pub(in crate::command) use applying::Locked;
pub use builders::with_key_files;
pub(crate) use files::read_as_text;
use files::{check_sign_in_alone, has_other_sign_in, reads_empty_when_absent, scope_of};
pub use handles::{ActsHandle, SigningHandle, StoppedHandle, WitnessHandle, ZonesHandle};
pub use withheld::{WithheldRows, withheld_summary};
// The hooks that the tests of this crate name at the path of the applier.
#[cfg(test)]
pub(crate) use applying::owner::tests::disk;
#[cfg(test)]
pub(crate) use hooks::{
    AFTER_COMMAND, BEFORE_COMMAND, CRASH_BEFORE, CrashBefore, FAIL_NEXT_PROJECTION,
    FAIL_RECORD_COMMANDS, open_change_before,
};
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use hooks::{
    admit_any_count_for_tests, crash_next_stage_for_tests, hold_applier_for_tests,
    hold_every_zone_for_tests, hold_witness_for_tests, limit_files_for_tests, note_due_for_tests,
    open_change_for_tests, publish_view_for_tests, set_checkpoint_limits_for_tests,
    set_room_for_tests, stop_zone_for_tests, uncheck_hand_edits_for_tests,
};
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub use hooks::{older_build_for_tests, refuse_dry_judge_for_tests, sign_by_the_host_for_tests};
use ids::adopt_id;
pub(crate) use ids::summarize;
pub use ids::{command_id, command_id_against, command_id_for_key, command_id_salted};
pub use pair::{Facts, Pointer, Row, Transactions};
pub use payload::Payload;
pub use prune::audit_clean::CleanFailure;
pub use prune::audit_prune::AUDIT_BATCH;
pub use prune::journal_prune::Pruned;
pub use prune::prune_rounds::{
    HoldPhase, Marked, PruneEvent, PruneFailure, PruneKind, ROUND_BATCHES, ROUND_TIME, Rounds,
    RoundsEnd,
};
pub use prune::record_prune::WINDOW_BATCH;
pub use seams::{
    Check, Committed, DoubtShare, KeyCommit, KeyFileFault, KeyFileLook, KeyFiles, KeyRetirement,
    KeyStand, MachineRefusal, OpenKeyFiles, Preflight, RetiredFiles, RetiredName, SettingRefusal,
    UpdatesWaiting,
};
pub use set_names::check_set_names;
use settings::live::ZonesCommitted;
pub use signing::import::{FirstWrite, KeyImport, KeyImported};
pub use signing::import_read::{ImportError, KeyError};
pub use signing::looks::{LookKeyFault, LookNotWritten, LookRead, LookUnread, SignedZone};
pub use signing::on::{KeyOutcome, SignChoice, SignOn, SignOnError, TurnedOn};
pub use signing::preview::{OfferedWay, OverrideError, Preview};
pub use signing::renewals::{Renewal, RenewalDue, RenewalState, SeenVersions, TryAgain};
pub use signing::rollover::{
    NotRolled, OldMark, RolloverShown, RolloverWord, SayRefused, SayRollover, StageShown, StepAsk,
    start::{DsWaitsFor, LaterDs, RolloverStarted, StartRefused, StartRollover, StartedDs},
};
pub use signing::show::{
    DsState, DsTimes, DsWait, KeyFaultKind, LongExpire, ParentKind, PublicKey, ShowError,
    ShownState, SignWarning, SigningShown, SigningStop, StopReason, StopWait, shown_with_no_server,
};
pub use signing::{AskId, HostClock, NAMED_ENDS, OldDsWay, SourcesSeen};
pub use signing::{renew::NotRenewed, renew::Renewed, version::NotMade, write::Client};
pub use state::LookWrite;
pub use stopped::cut::{Cut, CutDecision};
pub use stopped::export;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use stopped::hooks::fail_journal_step_for_tests;
pub use stopped::remake::{Gone, JournalCommandError, Remake, RemakeDecision};
pub use stopped::statement::{
    NextStart, Stated, StatedFlagsError, Statement, StatementDecision, StatementMade,
    stated_from_flags, statement_finished_line,
};
pub use stub_restore::{StubAtRestore, UnjudgedStub};
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub use witness::hooks::{WitnessCommandStop, stop_next_witness_command_for_tests};
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use witness::key_file_for_tests;
pub use witness::lists::DifferenceLists;
pub(crate) use witness::owed_lists::{OwedLists, lists_of};
pub use witness::{
    Archived, HeldFacts, HeldRow, HeldSlot, HeldZone, PrintedCommand, RestoreKeys, hold_steps,
    journal_aside, key_file_reads,
};
pub use witness::{
    DryCopies, FrozenPastRestore, RestoreJudgment, RestoreOutcome, RestoredRow, RunningKind,
    WitnessHereKind, WitnessPreflight, WitnessRestore, WitnessRestoreError, WitnessRestoreRefused,
    WitnessRestored, decided_here, frozen_past_restore, restore_holds_witness, restore_judgments,
    restore_settle_line,
};
pub use witness::{
    MoveOutcome, OpenedWitness, STOP_BOUND, STOP_FENCED, STOP_FREEZE_UNCERTAIN, STOP_HISTORY_LOST,
    STOP_WAITS, WitnessAccepted, WitnessCommandDone, WitnessCommandError, WitnessListing,
    WitnessStartError, WitnessStarted, WitnessStop, command_settle_line, open_started,
    witness_list,
};
pub use zone_files::checkpoint::{
    CHECKPOINT_BYTES, CHECKPOINT_RETRY_SECONDS, CHECKPOINT_RETRY_TRANSACTIONS,
    CHECKPOINT_TRANSACTIONS, CHECKPOINT_WAIT_SECONDS, Checkpointed, HandCheckpoint, JournalCount,
    StoppedCheckpoint,
};
pub use zone_files::freeze::Freeze;
pub(crate) use zone_files::freeze::{Held, Waiting, zone_of_path};
#[cfg(test)]
pub(crate) use zone_files::hooks::JOURNAL_READS;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use zone_files::hooks::fail_next_thaw_append_for_tests;
pub use zone_files::thaw::{Thaw, ThawSerial, ThawWaits, UnheldThaw};

/// The one writer of every config file.
pub struct ConfigManager {
    roots: Roots,
    generations: Generations,
    control: ControlStore,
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
    /// A trait at the seam, because `config` cannot call `server` (the crate map runs the other
    /// way), so the binary hands the check in. The server and the command line each implement it.
    preflight: Option<Box<dyn Preflight>>,
    /// What a dry run checks of a generation beside the checks of its set: every refusal of the
    /// preflight that binds nothing. The save never runs
    /// it, because the preflight runs each of those refusals itself.
    check: Option<Box<dyn Check>>,
    /// What the hooks of a test hold: whether it writes as an older build did, and how a test
    /// reads the place of the telemetry store. Empty in a build without the hooks.
    hooks: hooks::Held,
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
    commit: Option<Box<dyn Committed>>,
    /// What makes the zones of an RFC 2136 update the ones being served, when the server is
    /// running. A second hook beside `commit`, because an update changes the zones alone: the
    /// commit of a generation reloads every part of the server and needs its preflight first.
    /// Review found an update that ran it without the preflight emptying the served certificate
    /// of an ACME source.
    zones_commit: Option<Box<dyn ZonesCommitted>>,
    /// What a freeze asks of the updates that the query path let in and the applier has not
    /// answered, so it waits for them first. `None` for the command line
    /// offline: no server, so no queue, and a freeze waits for nothing.
    updates_waiting: Option<Box<dyn UpdatesWaiting>>,
    /// Where the journal of each zone stood after the last transaction this process appended,
    /// or that an append did not settle. Under the lock of the applier
    /// (`command/journal/updates.rs`). It stays out of the book of the zones: the health report and
    /// the expiry sweep read it with no gate, through [`ZonesHandle::zone_states`] and
    /// [`ZonesHandle::expiry_states`].
    heads: view::Counted<
        std::collections::HashMap<zone::ZoneId, crate::command::journal::updates::Head>,
    >,
    /// The gate of the command applier, which serializes application and is held across the
    /// whole of one command, and behind it the books that a writer changes. The state of a book
    /// is reached only through a turn of the held gate.
    ///
    /// That looks heavy-handed next to everything else in this server, and it
    /// is right here: a configuration change is rare, it takes milliseconds,
    /// and the alternative is a carefully argued interleaving that nobody will
    /// re-derive in two years.
    applier: crate::gate::Gate<applying::Books>,
    /// The zones that owe the result of a change of records, one each at most, which no writer of
    /// the zone's journal passes ([`ConfigManager::owed_barrier`]). `None` holds every zone: a
    /// command whose zone the ledger does not give.
    /// It stays out of the book of the zones: the health report and the expiry sweep read it
    /// with no gate, through [`ConfigManager::owed_barrier`].
    owed: Mutex<std::collections::BTreeMap<Option<zone::ZoneId>, Owed>>,
    /// The zones that the replay of the start left serving their files, or whose missing journal an
    /// update could not make again, with the reason: one source of the zones the health report
    /// names at their files. A zone leaves it when the check of a remake passes, when `bound`
    /// accepts it for an update, or when a generation deletes it (`command/journal/updates.rs`).
    /// It stays out of the book of the zones: the health report and the expiry sweep read it
    /// with no gate, through [`ZonesHandle::zone_states`] and [`ZonesHandle::expiry_states`].
    at_files: view::Counted<std::collections::HashMap<zone::ZoneId, Arc<str>>>,
    /// The freeze that stands of each zone, read from its journal at the start and kept for each
    /// generation.
    /// It stays out of the book of the zones: the trace of a journal reaches it with no gate, in
    /// [`StoppedHandle::stubs_at_restore`] and in the read of a zone (`holds_journal_trace`).
    frozen: Mutex<zone_files::freeze::Freezes>,
    /// The state of each zone with the live snapshot, which the applier publishes as it lets its
    /// lock go, so a reader of the zones takes no lock (`command/view.rs`).
    /// It stays out of the book of the zones: its readers take no lock and no gate.
    view: arc_swap::ArcSwapOption<view::ZoneView>,
    /// Whether a replay filled [`ConfigManager::frozen`]: the replay of the start, or the check of
    /// a generation. From then on the map is what a writer of the files of a zone reads, rather
    /// than the journal (`command/zone_files/freeze.rs`).
    /// It stays out of the book of the zones: the trace of a journal reaches it with no gate, in
    /// [`StoppedHandle::stubs_at_restore`] and in the read of a zone (`holds_journal_trace`).
    frozen_read: std::sync::atomic::AtomicBool,
    /// Each wait of the files of a zone that a pass of the watcher logged, by the zone and what
    /// they wait for: the sequence of a freeze, a journal that did not say, or a doubt of the
    /// freeze state. Shared by every reconciler of the process, so one wait is logged once
    /// (`watcher.rs`).
    /// It stays out of the book of the zones: the pass of the watcher writes it after it lets the
    /// gate go.
    logged_waiting: Mutex<std::collections::BTreeSet<(zone::ZoneId, zone_files::freeze::WaitKey)>>,
    /// Each new zone that a pass of the watcher logged as waiting for a vanished frozen directory,
    /// with that zone.
    /// It stays out of the book of the zones: the pass of the watcher writes it after it lets the
    /// gate go.
    logged_moves: Mutex<std::collections::BTreeSet<(zone::ZoneId, zone::ZoneId)>>,
    /// The zones due for a checkpoint, the checkpoints that failed, and the limits of the triggers
    /// (`command/zone_files/checkpoint.rs`).
    /// It stays out of the book of the zones: the sampler of the metrics writes its gauge with no
    /// gate, through [`ZonesHandle::journal_transactions`].
    checkpoints: Mutex<zone_files::checkpoint::Checkpoints>,
    /// The sync of a secondary catalog zone that the applier prepared under its lock, which the
    /// stage of its revision takes (`command/catalog_sync.rs`). `None` outside that one step.
    catalog_sync: Mutex<Option<catalog_sync::Prepared>>,
    /// The zones due for the prune of their journal, with the moment each became due
    /// (`command/prune/journal_prune.rs`).
    /// It stays out of the book of the zones: the prune tick writes it after it lets the gate go,
    /// around the copy of a journal.
    prunes: Mutex<prune::journal_prune::Prunes>,
    /// The clock gate of the process, for the write-path refusal of a negative trust anchor.
    ///
    /// `None` where nobody handed one in, and then the refusal reads the bounds of `until` alone.
    /// The binary hands in the gate the query path reads, so both agree on the clock.
    clock: Option<Arc<tadoru_core::ClockGate>>,
    /// How this process opens the key files of the signed zones ([`with_key_files`]).
    key_files: Option<Box<seams::OpenKeyFiles>>,
    /// The clock of the zones, by which a save signs ([`ZonesHandle::sign_by`]).
    signing_clock: std::sync::OnceLock<Arc<zone_store::zone_clock::SharedClock>>,
    /// Who signs outside the lock of the applier ([`ConfigManager::in_turns`]).
    admission: signing::Admission,
    /// The large versions that a new one replaced and that go once no lock is held.
    gone_versions: Mutex<Vec<Arc<zone::Zone>>>,
    /// What the task of the renewals asks of the open work, with no gate.
    renewal_marks: signing::Marks,
    /// The zones whose edits by hand wait for that clock, from the last pass of the watcher.
    clock_waits: Mutex<std::collections::BTreeSet<zone::ZoneId>>,
    /// The frame of the ledger prunes of this process, from its first batch, under the lock of the applier.
    ledger_frame: Mutex<Option<state::LedgerFrame>>,
    /// The clock of the clean-ups of the audit of this process, taken under the lock of the applier.
    audit_clock: Mutex<state::AuditClock>,
    /// The serial witness and its rows, from [`WitnessHandle::open_witness`] at the start of the
    /// server (`command/witness.rs`). `None` for the command line, which never opens it. It stays
    /// out of the book of the witness: [`WitnessHandle::run_serial_moves`] reads its waits before it
    /// takes the gate for each move.
    witness: Mutex<Option<witness::Held>>,
    /// The copy of the first and the last serial of each row of the witness, which the witness
    /// stores again at each change of its rows, so a reader takes no lock of the witness. It stays
    /// out of the book of the witness, as the readers of the serials take no gate.
    /// `None` until [`WitnessHandle::open_witness`].
    witness_serials: std::sync::Arc<arc_swap::ArcSwapOption<witness::Serials>>,
    /// What the start and the generations of this process found of the freeze state of each zone
    /// that they read (`command/witness/freeze.rs`). It stays out of the book: the trace of a
    /// journal reaches it with no gate, in `stubs_at_restore` and in `holds_journal_trace`.
    freeze_doubts: Mutex<witness::FreezeDoubts>,
    /// Whether each publish keeps the differences of its zones (`command/witness/lists.rs`).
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
    /// takes them out of the record failed, by path and digest. A walk takes them as owed no more,
    /// so a judged list is not judged again while the record still names it. The next write of the
    /// record that holds clears the set.
    spent_lists: Mutex<std::collections::BTreeSet<(PathBuf, [u8; 32])>>,
    /// Whether readers can see a record of owed lists, or its delete, that no flush of the state
    /// root has confirmed: a flush that failed after its rename, or a record that an earlier
    /// process wrote. The next pass flushes before its first command, and only a flush that
    /// succeeds clears it. True at the open.
    owed_unconfirmed: std::sync::atomic::AtomicBool,
}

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
    /// migration takes the write lock and applies. That is the case where two processes open one
    /// database and the second finds the work done.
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
        hooks::state_file_of_a_test(&roots.state.path)?;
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
            closing: std::sync::atomic::AtomicBool::new(false),
            live: None,
            preflight: None,
            check: None,
            hooks: hooks::held(),
            commit: None,
            zones_commit: None,
            updates_waiting: None,
            heads: view::Counted::default(),
            applier: crate::gate::Gate::new(applying::Books::default()),
            owed: Mutex::default(),
            at_files: view::Counted::default(),
            frozen: Mutex::default(),
            view: arc_swap::ArcSwapOption::empty(),
            frozen_read: std::sync::atomic::AtomicBool::new(false),
            logged_waiting: Mutex::default(),
            logged_moves: Mutex::default(),
            checkpoints: Mutex::default(),
            catalog_sync: Mutex::default(),
            prunes: Mutex::default(),
            clock: None,
            key_files: None,
            signing_clock: std::sync::OnceLock::new(),
            admission: signing::Admission::new(),
            gone_versions: Mutex::default(),
            renewal_marks: signing::Marks::default(),
            clock_waits: Mutex::default(),
            ledger_frame: Mutex::default(),
            audit_clock: Mutex::default(),
            witness: Mutex::default(),
            witness_serials: std::sync::Arc::default(),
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
    pub fn with_preflight(mut self, preflight: Box<dyn Preflight>) -> Self {
        self.preflight = Some(preflight);
        self
    }

    /// Check this in a dry run, in place of the preflight, and refuse the change when it fails.
    #[must_use]
    pub fn with_check(mut self, check: Box<dyn Check>) -> Self {
        self.check = Some(check);
        self
    }

    /// Run this after a generation is published, to start serving it.
    #[must_use]
    pub fn with_commit(mut self, commit: Box<dyn Committed>) -> Self {
        self.commit = Some(commit);
        self
    }

    /// Hand in what makes the zones of an RFC 2136 update the ones being served.
    pub fn with_zones_commit(mut self, zones_commit: Box<dyn ZonesCommitted>) -> Self {
        self.zones_commit = Some(zones_commit);
        self
    }

    /// Hand in the queue of updates of the query path, which a freeze waits for
    /// ([`UpdatesWaiting`]).
    #[must_use]
    pub fn with_updates_waiting(mut self, updates_waiting: Box<dyn UpdatesWaiting>) -> Self {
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
    /// The zones are at their files and unchecked ([`settings::Unserved`]): neither the rules of
    /// their records nor the checks of the zones across the files have run on them. The start
    /// runs those on the zones it serves ([`ZonesHandle::replay_and_publish`]).
    pub fn snapshot_of(&self, revision: Revision) -> Result<settings::Unserved, CommandError> {
        let files = self.files_of(revision)?;
        let running = settings::cross_file::Judged::Running;
        validate(&files, &self.roots, revision, running, &self.rows())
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
            // The record was lost. Nothing here guesses what that means: the pass of the file
            // watcher decides, and what it decides is to judge nothing until the record can be
            // trusted again.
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
        revision: Revision,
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
    pub fn skipped_refusal(&self, revision: Revision) -> Result<Option<ConfigError>, CommandError> {
        Ok(self
            .control
            .by_revision(revision)?
            .and_then(|row| skipped_record_refusal(&row)))
    }

    /// The `node.toml` and the `server.toml` of `revision`, each read alone as its manifest records
    /// it, for what of them waits for a restart. `None` where either does not read or validate.
    fn settings_of(&self, revision: u64) -> Option<(settings::Node, settings::Server)> {
        let text = |file: &str| {
            let bytes = self
                .file_of(Revision::new(revision), Path::new(file))
                .ok()
                .flatten()?;
            String::from_utf8(bytes).ok()
        };
        let node_file = self.roots.config.path.join(settings::node::FILE);
        let server_file = self.roots.config.path.join(settings::server::FILE);
        let node: settings::raw::Node = toml::from_str(&text(settings::node::FILE)?).ok()?;
        let node = settings::Node::validate(node, &node_file).ok()?;
        let server: settings::raw::Server = toml::from_str(&text(settings::server::FILE)?).ok()?;
        // A reader of a value of a generation, as the anchors of the one that runs: it serves
        // nothing, so it warns of nothing.
        let server = settings::Server::validate_deferred(
            server,
            &server_file,
            settings::cross_file::Judged::History,
        )
        .ok()?;
        Some((node, server))
    }

    /// The names of the files that `revision` holds, for the check of a second spelling alone: by its
    /// record, or by its directory where the ledger has none. Who can make the change is asked apart from
    /// this. A record that does not read or is of another revision gives no name, and so does a directory
    /// that does not read. No name lets no second spelling in.
    fn names_held(&self, revision: Revision) -> BTreeSet<PathBuf> {
        let mut names = BTreeSet::new();
        match self.control.by_revision(revision) {
            Ok(Some(row)) if row.generation.is_some() => {
                if let Ok(Some((record, _))) = Self::record_in(revision, row) {
                    names.extend(record.manifest.into_iter().map(|entry| entry.path));
                }
            }
            Ok(_) => {
                let walked = walk_set(&self.generations.directory(revision), |path, _, _| {
                    names.insert(path);
                    Ok(())
                });
                if walked.is_err() {
                    names.clear();
                }
            }
            Err(_) => {}
        }
        names
    }

    /// What one revision holds, as a file set.
    pub fn files_of(&self, revision: Revision) -> Result<FileSet, CommandError> {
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
        revision: Revision,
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
    /// `records.zone` and every file it includes sit (`settings::zones::placement_of`). Each is read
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
        let inside = Path::new(crate::ZONES_DIR).join(id.as_str());
        // The directory of the zone, each step opened relative to the one before it with no link
        // followed. A link in place of `zones` or of the zone's own directory would be followed by
        // reads by the path, and the walk of the whole set refuses one. Review found the reader
        // following it, and the plan pass the window between a look at each step and the reads by
        // path.
        let zones_name = std::ffi::OsStr::new(crate::ZONES_DIR);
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

    /// The answer that a repeat of command `id` gets, where the ledger holds it, as
    /// [`ConfigManager::submit`] gives it: [`CommandError::AlreadyApplied`] and the other repeats.
    /// `None` where the ledger holds no command of that id.
    ///
    /// For a route that checks the state of the server before it submits. A repeat of a command
    /// that landed must get its first answer, whatever the state is now, so the route reads this
    /// first. Review found a retry of a creation refused because the defaults moved after it.
    ///
    /// The word of `command` is asked first, for what its names touch and for what the first try did
    /// (`command/touched.rs`), so a caller who lost the right gets no answer of before.
    pub fn repeat_of(&self, command: &Command) -> Result<Option<CommandError>, CommandError> {
        self.ask_names(command)?;
        let Some(recorded) = self.control.newest_attempt(&command.id)? else {
            return Ok(None);
        };
        self.ask_stored(&command.authority, &recorded, is_rollback(&command.payload))?;
        Ok(Some(repeat_answer(recorded)))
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
        base: Revision,
        if_changed: bool,
        now: UnixSeconds,
    ) -> Result<Applied, CommandError> {
        self.submit_on_with(command, base.value(), if_changed, Again::Never, now.value())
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
        base: Option<Revision>,
        now: UnixSeconds,
    ) -> Result<Applied, CommandError> {
        match base {
            Some(base) => {
                self.submit_on_with(command, base.value(), true, Again::Always, now.value())
            }
            None => self.submit_if_changed_with(command, Again::Always, now.value()),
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
        self.in_turns(|guard, turn| {
            let mut tried = self.hold_asked_with(guard, &command, again)?;
            if let Some(recorded) = self.control.answer_of(&command.id, again)? {
                self.ask_stored(&command.authority, &recorded, is_rollback(&command.payload))?;
                return Err(repeat_answer(recorded));
            }
            let current = self.generations.current().map_err(CommandError::Invalid)?;
            if current != Some(Revision::new(base)) {
                return Err(CommandError::Moved {
                    base: Revision::new(base),
                });
            }
            if if_changed && let Some(applied) = self.already_running(&command)? {
                return Err(CommandError::AlreadyApplied(applied));
            }
            self.apply_turn(tried.generation()?, command.clone(), again, now, turn)
        })
    }

    /// Refuse a request with `problem`, where revision `base` still runs, without applying anything.
    /// For a route that refuses a request by what it checked against `base`, such as a zone that is
    /// not there. Under the lock of the applier, in this order:
    ///
    /// - A repeat of an id that the ledger holds gets its first answer.
    /// - While a change of signed zones is not at its end, nothing is recorded
    ///   ([`CommandError::NotSettled`]).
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
        base: Revision,
        now: UnixSeconds,
    ) -> Result<(), CommandError> {
        // A change of the records of a zone keeps its own row, which no refusal of this path
        // writes.
        // A sync of a catalog zone is built under the lock by its own entry, so no refusal of
        // this path records one.
        if let Some(command) = keyed {
            refuse_no_revision(&command.payload, &self.roots)?;
            self.refuse_any_sync(&command.payload)?;
        }
        // Without a key nothing is recorded and no answer of before goes out.
        let applying = match keyed {
            Some(command) => {
                let repeat = Some((&command.id, Again::Never));
                self.hold_applying_by(Purpose::Command, &command.authority, repeat)?
            }
            None => self.hold_for(Purpose::Command)?,
        };
        if let Some(command) = keyed {
            self.ask_names(command)?;
            if let Some(recorded) = self.control.newest_attempt(&command.id)? {
                self.ask_stored(&command.authority, &recorded, is_rollback(&command.payload))?;
                return Err(repeat_answer(recorded));
            }
        }
        // The refusal of a new key is a row at its end, so it waits as a change does, and so does a
        // refusal without a key: the revision that it was judged on can still go.
        applying.locked().nothing_open()?;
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
        let summary = summary.map_or_else(|| withheld::summary_of(&command.payload), str::to_owned);
        match self
            .control
            .record(&command.id, &command.origin, &command.acting, &summary, now)?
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
    pub fn audit(&self, since: UnixSeconds, limit: usize) -> Result<Vec<Recorded>, CommandError> {
        self.control.audit(since, limit).map_err(CommandError::from)
    }

    /// Every command that made a revision, newest first, one page below `before`, as
    /// [`ControlStore::revisions`] reads them.
    pub fn revisions(
        &self,
        before: Option<Revision>,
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
    pub fn kept(&self) -> Result<Vec<Revision>, CommandError> {
        self.generations
            .try_revisions()
            .map_err(CommandError::Invalid)
    }

    /// The newest change of the configuration that was refused, for `/health` to report.
    pub fn last_failure(&self) -> Result<Option<Recorded>, CommandError> {
        self.control.last_failure().map_err(CommandError::from)
    }

    /// `apply_all`, which only the tests build, where `again` says what a command whose newest
    /// attempt was refused gets: the reconcile at a start judges such an edit again. A refusal that
    /// the ledger answers again is [`CommandOutcome::RefusedBefore`].
    ///
    /// A command that needs work with no lock is [`CommandOutcome::Deferred`], and `turn` asks for
    /// that work. So is one that the stop or the clock ended before its row. Each later command of the
    /// pass waits too, with no look at it, so the order of the files stays and no deletion among them
    /// is refused.
    pub(crate) fn apply_all_with<F, T>(
        &self,
        (held, turn): (signing::turn::Held<'_>, &signing::turn::Turn<'_>),
        decide: F,
        again: Again,
        now: i64,
    ) -> Result<(Vec<CommandOutcome>, T), CommandError>
    where
        F: FnOnce(Revision) -> Result<(Vec<Command>, T), CommandError>,
        T: Default,
    {
        // The try of every owed result comes with the lock, before `decide` reads anything, and
        // each command after the first tries again.
        let mut tried = self.hold_by(held, Purpose::Command)?.tried();
        // While a change of signed zones is not at its end, the pass judges no file.
        if let Err(shut) = tried.locked().nothing_open() {
            if let Shut::NotSettled { command } = &shut
                && tried.locked().owner().first_said(command)
            {
                tracing::info!(
                    %command,
                    "a change of signed zones has not settled, so no edit of the configuration \
                     root is taken until it does"
                );
            }
            return Err(shut.into());
        }

        let Some(revision) = self.generations.current().map_err(CommandError::Invalid)? else {
            // Nothing is running, so there is nothing to compare against.
            return Ok((Vec::new(), T::default()));
        };

        let (commands, found) = decide(revision)?;
        // The projection after one command of this pass leaves the files of every other command of
        // it, which that command decides.
        let files = PassFiles::of(&commands);
        // The lists that the pass owes, which `decide` wrote before this. Each leaves
        // the record once its command has an outcome, so a stop before that outcome leaves it
        // owed, and a list that has one is not judged again.
        let mut owed = self.owed_lists_of(&commands);
        let mut outcomes = Vec::new();
        for (at, command) in commands.into_iter().enumerate() {
            hooks::before_command(at, tried.locked());
            let carried = Carried {
                files: Some(&files),
                at,
                held: false,
            };
            let lists = owed.as_ref().map(|_| {
                let mut lists = Vec::new();
                witness::owed_lists::lists_of(&command.payload, &mut lists);
                lists
            });
            let id = command.id.clone();
            // A refusal names the row that holds it: a new attempt of the id has a name of its own,
            // and a refusal that the ledger answered names its newest attempt.
            let mut named = None;
            // The gate again for each command, before the try: an earlier one of this pass can have
            // opened a change of signed zones that is not at its end.
            let applied = match (turn.holds_the_rest(), tried.generation()) {
                (true, _) => Err(CommandError::Busy),
                (false, Ok(tried)) => {
                    self.apply_named((tried, turn), command, again, carried, now, &mut named)
                }
                (false, Err(shut)) => Err(shut.into()),
            };
            // A stop can also end the judgment after the row, where the clock stepped since the look
            // and a version is made again. That row holds the refusal.
            if matches!(applied, Err(CommandError::Stopping)) && named.is_none() {
                turn.ends();
            }
            // A stop and a clock that allows no signature say nothing of the edit. A refusal does, also
            // where the turn asks for work of the same command.
            let deferred = match &applied {
                Ok(_) => false,
                Err(CommandError::NotSettled { .. } | CommandError::Busy) => true,
                Err(_) => turn.has_ended(),
            };
            outcomes.push(match applied {
                Ok(applied) => CommandOutcome::Applied(applied),
                Err(_) if deferred => CommandOutcome::Deferred(id),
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
                Err(error) => {
                    CommandOutcome::Refused(named.unwrap_or(id), error.to_string(), error.logged())
                }
            });
            hooks::after_command(at);
            // A command that waits has no outcome, so its lists stay owed.
            if !deferred && let (Some(owed), Some(lists)) = (owed.as_mut(), lists) {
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
    pub(crate) fn reproject(&self) -> Result<Projected, CommandError> {
        let _applying = self.hold_for(Purpose::Write)?;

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
    pub(crate) fn restore_missing(&self, wanted: &[PathBuf]) -> Result<Projected, CommandError> {
        let mut projected = Projected::default();
        if wanted.is_empty() {
            return Ok(projected);
        }
        let _applying = self.hold_for(Purpose::Write)?;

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
            // Only where nothing is: a file that arrived since the look is somebody's, and the next
            // pass takes it.
            if !crate::walk::create_below(root, path, &contents, crate::CONFIG_FILE_MODE)
                .map_err(in_root)?
            {
                continue;
            }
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
    pub fn adopt(&self, now: UnixSeconds) -> Result<Option<Revision>, CommandError> {
        let mut tried = self.hold_for_tried(Purpose::Command)?;
        // The pointer before the gate of a change of signed zones: where a revision runs there is
        // nothing to adopt, so a start with such a change goes on.
        if self
            .generations
            .current()
            .map_err(CommandError::Invalid)?
            .is_some()
        {
            return Ok(None);
        }
        tried.locked().nothing_open()?;
        let next = self.control.next_revision()?;
        // The set goes before the command reads its own, so an adoption holds one set of up to
        // `MAX_TOTAL_BYTES` and not two.
        let id = adopt_id(&self.current_files(None)?, next.value()).ok_or_else(|| {
            CommandError::Invalid(ConfigError::invalid(
                &self.roots.config.path,
                "command",
                "could not name the command that adopts the configuration",
            ))
        })?;
        let command = Command {
            id,
            origin: ChangeOrigin::Filesystem,
            authority: Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::Adopt,
        };
        // No repeat is an answer here. The name holds a number past every row, so a row of that
        // name is one that somebody wrote by hand, and its answer would say that a revision runs
        // where none does, or replay a refusal.
        self.apply_locked(tried.generation()?, command, Again::Never, now.value())
            .map(|applied| Some(applied.revision))
    }

    /// Whether the generations on the disk, with no pointer, are what a first start left part
    /// way: each directory of a revision has a row that never activated, and no revision of the
    /// ledger ever ran. A start then lets the recovery settle them rather than refuse a lost
    /// pointer, and the recovery finishes a staged one or writes the rest off.
    ///
    /// A row at `failed` counts as an attempt as well as one at `received` or `staged`. It is what
    /// a refused attempt leaves, and what the recovery of an earlier version leaves of a row at
    /// `received`, so a start that refused it again would stop for ever, the fault that naming an
    /// adoption by its revision removes. No revision ever ran, so no history is lost by adopting over it.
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
    ///
    /// The time is a time of the wall clock, not a bare number:
    ///
    /// ```compile_fail
    /// fn save(manager: &config::ConfigManager, command: config::Command) {
    ///     let _ = manager.submit(command, 1_700_000_000_i64);
    /// }
    /// ```
    ///
    /// The same lines with a time build:
    ///
    /// ```
    /// fn save(manager: &config::ConfigManager, command: config::Command) {
    ///     let _ = manager.submit(command, tadoru_core::UnixSeconds::new(1_700_000_000));
    /// }
    /// ```
    pub fn submit(&self, command: Command, now: UnixSeconds) -> Result<Applied, CommandError> {
        // Held for the whole turn that applies the command, which is what makes the ordering true.
        self.in_turns(|guard, turn| {
            let mut tried = self.hold_asked_with(guard, &command, Again::Never)?;
            let tried = tried.generation()?;
            self.apply_turn(tried, command.clone(), Again::Never, now.value(), turn)
        })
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
    pub fn submit_if_changed(
        &self,
        command: Command,
        now: UnixSeconds,
    ) -> Result<Applied, CommandError> {
        self.submit_if_changed_with(command, Again::Never, now.value())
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
        self.in_turns(|guard, turn| {
            let mut tried = self.hold_asked_with(guard, &command, again)?;
            if let Some(applied) = self.already_running(&command)? {
                return Err(CommandError::AlreadyApplied(applied));
            }
            self.apply_turn(tried.generation()?, command.clone(), again, now, turn)
        })
    }

    /// Check `command` as a save of it checks it, and keep nothing: the dry run.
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
    pub fn check(&self, command: &Command, if_changed: bool, now: UnixSeconds) -> DryRun {
        self.check_with(command, if_changed, Again::Never, now.value())
    }

    /// [`ConfigManager::check`] of a change sent with no key, as
    /// [`ConfigManager::submit_without_key`] saves it: a repeat of a change that was refused is
    /// checked again, and a repeat of one that landed or has not settled gets its first answer.
    pub fn check_without_key(&self, command: &Command, now: UnixSeconds) -> DryRun {
        self.check_with(command, true, Again::Always, now.value())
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
        self.in_turns(|guard, turn| {
            self.check_turn((guard, turn), command, if_changed, again, now, results_owed)
        })
    }

    /// One turn of [`ConfigManager::check_held`], with the lock in `guard`. It asks `turn` for the look
    /// at a large source of a signed zone, which runs with no lock.
    fn check_turn(
        &self,
        (guard, turn): (signing::turn::Held<'_>, &signing::turn::Turn<'_>),
        command: &Command,
        if_changed: bool,
        again: Again,
        now: i64,
        results_owed: &mut bool,
    ) -> Result<CheckedChange, CommandError> {
        let applying = self.hold_by(guard, Purpose::Read)?;
        // The word of the command, before each answer that says something of the state.
        let asked = applying.locked().ask_rights(command, again, now)?;
        // While a change of signed zones has a step left, the pointer can name a revision that no
        // client has.
        let is_open = !applying.locked().owner().held().is_empty();
        if if_changed
            && !is_open
            && let Some(applied) = self.already_running(command)?
        {
            return Ok(CheckedChange::Unchanged {
                revision: applied.revision,
                settings: self.settings_of(applied.revision.value()).map(Box::new),
                warnings: self.running_warnings(),
            });
        }
        self.no_waiting_thaw()?;
        // A save meets its repeat in the record of its command, after the thaw that waits
        // (`apply_locked`), with a key and without. This reads the ledger and writes nothing.
        if let Some(recorded) = self.control.answer_of(&command.id, again)? {
            return Err(repeat_answer(recorded));
        }
        *results_owed = self.owes_a_try();
        // The gate of a weaker channel, before the check of a stale tag, as in a save. Its build,
        // a refusal included, is the one this judges.
        let built = self.downgrade_gate(&applying.locked(), command, again, now, asked)?;
        hooks::after_the_gate(&built);
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        let mut next = applying.locked().next_set(command, current, now, built)?;
        // The number that the save of this change gets, which a refusal before it moved past the
        // number after the running revision.
        let revision = self.control.next_revision()?;
        let locked = applying.locked();
        let judged = locked.judge(command, revision, current, &mut next, now, (Run::Dry, turn))?;
        self.check_judged(&judged)?;
        let changing = (&judged.changing, &*judged.snapshot.zones, &judged.gate);
        locked.refuse_kind(&command.payload, changing)?;
        let signs = locked.would_sign(&judged.changing, &judged.snapshot, current, turn)?;
        // Nothing that ends with the lock is kept past it.
        let Judged { snapshot, .. } = judged;
        let grants = self.grants_between(current, &snapshot.blocking, &snapshot.node);
        // The revision that the change was judged against, taken under the lock. The list is
        // built after the lock drops, so the check holds it no longer for the walk of the records.
        let before = self
            .live
            .as_ref()
            .map(|live| live.snapshot())
            .filter(|running| Some(running.revision) == current);
        drop(applying);
        let keys = self.live.as_ref().and_then(|live| live.tsig_keys());
        let warnings =
            settings::revision_warnings::answer_of(before.as_deref(), &snapshot, keys.as_deref());
        Ok(CheckedChange::Passed {
            revision: current,
            node: Box::new(snapshot.node),
            server: Box::new(snapshot.server),
            grants,
            convert: next.converted,
            warnings,
            signs,
        })
    }

    /// The warnings of the revision that runs, as an answer lists them ([`Live::warnings`]). None
    /// where nothing runs here.
    fn running_warnings(&self) -> Vec<settings::revision_warnings::RevisionWarning> {
        self.live
            .as_ref()
            .map(|live| live.warnings())
            .unwrap_or_default()
    }

    /// What `command` gives that only an admin may give ([`settings::grants`]), judged under the lock
    /// of the applier against the revision that runs, and that revision, so the save of the change
    /// is pinned to it.
    ///
    /// `keyed` says how the save takes the command, as [`ConfigManager::check`] and
    /// [`ConfigManager::check_without_key`] do: a repeat that the ledger answers gives nothing, and
    /// without a key a change that writes what runs gives nothing. A hand edit is judged as its dry
    /// run judges it, and so is a rollback, by the configuration that it makes. A payload that names
    /// neither `blocking.toml` nor `node.toml`, and is not a rollback, gives nothing and takes no
    /// lock.
    ///
    /// The save is the one that decides. A change that the judge refuses here gives nothing, pinned
    /// to the revision it judged: its save judges it again and records the refusal. Where that save
    /// passes all the same, it asks for the grants itself ([`Locked::ask_grants`]).
    ///
    /// # Errors
    ///
    /// A missing right, and a failed read.
    pub fn grants_of(
        &self,
        command: &Command,
        keyed: bool,
        now: UnixSeconds,
    ) -> Result<Granting, CommandError> {
        if !may_grant(&command.payload) {
            return Ok(Granting::default());
        }
        let again = match keyed {
            true => Again::Never,
            false => Again::Always,
        };
        self.in_turns(|guard, turn| self.grants_turn((guard, turn), command, keyed, again, now))
    }

    /// One turn of [`ConfigManager::grants_of`], with the lock in `guard`.
    fn grants_turn(
        &self,
        (guard, turn): (signing::turn::Held<'_>, &signing::turn::Turn<'_>),
        command: &Command,
        keyed: bool,
        again: Again,
        now: UnixSeconds,
    ) -> Result<Granting, CommandError> {
        let applying = self.hold_by(guard, Purpose::Read)?;
        // A caller who lacks a right on a part hears that, and not which list needs an admin.
        let asked = applying.locked().ask_rights(command, again, now.value())?;
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        let nothing = Granting {
            revision: current,
            grants: settings::grants::Grants::default(),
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
        // A change that the judge refuses gives nothing here, pinned to the revision it judged. The
        // save that follows is the one that decides: it judges the change again and records its own
        // refusal under its command, so a retry of the key answers `already-refused` and the row
        // says `failed`. Where it passes, it asks for the grants before it stages anything.
        let locked = applying.locked();
        let Ok(mut next) = locked.next_set(command, current, now.value(), asked) else {
            return Ok(nothing);
        };
        let revision = self.control.next_revision()?;
        let run = (Run::Dry, turn);
        let judged = match locked.judge(command, revision, current, &mut next, now.value(), run) {
            Ok(judged) => judged,
            // It judged nothing yet, so it is no refusal.
            Err(CommandError::Busy) => return Err(CommandError::Busy),
            Err(_) => return Ok(nothing),
        };
        Ok(Granting {
            revision: current,
            grants: self.grants_between(current, &judged.snapshot.blocking, &judged.snapshot.node),
        })
    }

    /// The blocking and node settings of revision `current`: the live snapshot where it is of that
    /// revision, else the record of the revision. `None` where none runs or the record does not
    /// read.
    fn running_snapshot(&self, current: Option<Revision>) -> Option<RunningSides> {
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
        current: Option<Revision>,
        blocking: &settings::Blocking,
        node: &settings::Node,
    ) -> settings::grants::Grants {
        let running = self.running_snapshot(current);
        settings::grants::needed(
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
        // changes the files or not, so it takes the ordinary path, which refuses it.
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
        // A row of a member sent back is judged on the running files of the zone and of its
        // catalog, as the save judges it on the whole set.
        let payload = match echo::may_echo(command) {
            true => {
                let Some(whole) = echo_files(&generation, &source, &touched) else {
                    return Ok(None);
                };
                // A refusal goes on to the ordinary path, which refuses and records it.
                let Ok(payload) = echo::without_echo(command, &whole, &self.roots.config.path)
                else {
                    return Ok(None);
                };
                payload.map(std::borrow::Cow::into_owned)
            }
            false => Some(command.payload.clone()),
        };
        let mut next = running.clone();
        if let Some(payload) = &payload
            && apply_payload(payload, &mut next, &self.roots).is_err()
        {
            return Ok(None);
        }
        if next != running {
            return Ok(None);
        }
        Ok(Some(Applied {
            id: command.id.clone(),
            revision,
            moved_serials: Vec::new(),
        }))
    }

    /// Everything `submit` does, with the lock already held.
    ///
    /// The reconcile of the file watcher needs to read the config root, decide what changed and
    /// apply it without a command landing in between: reading outside the lock let it compare
    /// against one revision and submit against another, so a projection could be read as an edit
    /// and older text written over a newer command. Found by review.
    ///
    /// `tried` is the try of every owed result for this generation, under the lock of this
    /// manager, which it takes up, so the next generation tries again.
    fn apply_locked(
        &self,
        tried: crate::command::applying::Tried<'_>,
        command: Command,
        again: Again,
        now: i64,
    ) -> Result<Applied, CommandError> {
        let mut hands = signing::turn::Hands::whole();
        let turn = signing::turn::Turn::new(&mut hands);
        self.apply_turn(tried, command, again, now, &turn)
    }

    /// [`ConfigManager::apply_locked`] as one turn of a caller that can come back: what is too long
    /// for the lock is asked of `turn`, and nothing of the command is recorded then.
    fn apply_turn(
        &self,
        tried: crate::command::applying::Tried<'_>,
        command: Command,
        again: Again,
        now: i64,
        turn: &signing::turn::Turn<'_>,
    ) -> Result<Applied, CommandError> {
        self.apply_named((tried, turn), command, again, Carried::NONE, now, &mut None)
    }

    /// [`ConfigManager::apply_locked`], which puts in `named` the name that the command was
    /// recorded under, where it was recorded: its id, or the name of a new attempt of it. So a
    /// refusal is reported under the row that holds it. `carried` holds the files of the other
    /// commands of the pass of the watcher that this command is one of, which its projection leaves
    /// ([`ConfigManager::apply_all_with`]). It is [`Carried::NONE`] for any other command.
    fn apply_named(
        &self,
        (tried, turn): (
            crate::command::applying::Tried<'_>,
            &signing::turn::Turn<'_>,
        ),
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
        // A sync of a catalog zone is built under the lock by its own entry, before any row.
        self.refuse_unprepared_sync(&command.payload)?;
        // Whether the word of the command allows each thing that it touches, before anything that a
        // zone or the ledger answers. A refusal has no row and no revision number, so a restart
        // finds nothing of it to finish. The build that was judged is the one that is staged.
        let asked = tried.locked().ask_rights(&command, again, now)?;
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
        // process made the thaw (`command/zone_files/thaw.rs`). The revision of a restore passes one whose
        // zone has no journal here.
        self.no_waiting_thaw_for(&command.payload)?;
        // The gate of a weaker channel, before the record, so its refusal records nothing. Its
        // build, a refusal included, is the one the stage takes.
        let built = self.downgrade_gate(&tried.locked(), &command, again, now, asked)?;
        hooks::after_the_gate(&built);
        // A renewal can still owe the row of a zone that this change signs again.
        tried.locked().settle_before(&command.payload)?;
        // Each signed version is there before the command has a row.
        let locked = tried.locked();
        let looked = locked.look(&command, again, now, built, turn)?;
        signing::turn::hooks::looked(self, turn);
        hooks::crash_before_in_tests(hooks::CrashBefore::Record);
        // 1. Record it and allocate its revision, in one transaction. A
        //    repeated identifier stops here with the answer it got before, unless `again` asks
        //    for a new attempt of a refused one, which goes on under the name of that attempt.
        // A change whose request names a setting of transfers over TLS names its file alone.
        let summary = turn.summary_of(&command.payload);
        let revision = match self.control.record_attempt(
            &command.id,
            &command.origin,
            &command.acting,
            &summary,
            again,
            UnixSeconds::new(now),
        )? {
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
        match tried
            .locked()
            .stage_and_flip(&command, revision, now, looked, turn)
        {
            // The change of signed zones wrote its own row, and a row that says `failed` can only be of
            // a change that never runs.
            Ok(Flip::Signed(ended)) => {
                let signing::generation::Ended {
                    generation,
                    moved_serials,
                    is_told,
                } = (*ended)?;
                tried
                    .locked()
                    .follow_generation(&generation, carried, Overwrite::Edits);
                // The clients have the set. The next try writes the row, and only then a success is
                // said.
                if !is_told {
                    return Err(CommandError::NotSettled {
                        command: command.id.clone(),
                    });
                }
                Ok(Applied {
                    id: command.id.clone(),
                    revision,
                    moved_serials,
                })
            }
            Err(error) => {
                // What it asked for before the refusal is for nothing too.
                turn.asks_no_more();
                let written = self.control.set_state(
                    &command.id,
                    CommandState::Failed,
                    Some(&self.recorded_words(&error)),
                    UnixSeconds::new(now),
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
                            revision = revision.value(),
                            error = %unwritten,
                            "the refusal of a change could not be written to the ledger, so its \
                             row stays staged. Its generation was deleted, so a rollback refuses \
                             it, and the next start writes it off"
                        ),
                        Err(kept) => tracing::error!(
                            command = %command.id,
                            revision = revision.value(),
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
            Ok(Flip::Flipped(flipped)) => {
                let flipped = *flipped;
                let generation = flipped.generation.clone();
                let moved_serials = flipped.moved_serials.clone();
                let thaw = match &command.payload {
                    Payload::Thaw { zone, thaw, .. } => Some((zone, thaw)),
                    _ => None,
                };
                tried.locked().serve_generation(flipped, thaw, now);

                let finished_at = self.finished_at(now) + hooks::finished_later();
                self.control.set_state(
                    &command.id,
                    CommandState::Activated,
                    None,
                    UnixSeconds::new(finished_at),
                )?;

                tried
                    .locked()
                    .follow_generation(&generation, carried, Overwrite::Edits);
                Ok(Applied {
                    id: command.id.clone(),
                    revision,
                    moved_serials,
                })
            }
        }
    }
}

impl crate::command::Locked<'_> {
    /// Refuse `command` where it gives what only an admin may give, and its word is not of an admin.
    /// [`ConfigManager::grants_of`] finds that before the save and names each source. This is for a
    /// change that it could not judge and that the save can: a file that did not read came back, the
    /// clock was set, or a zone reached another state in between.
    ///
    /// # Errors
    ///
    /// [`CommandError::NotAllowed`]. The row of the command says `failed` then.
    fn ask_grants(
        &self,
        command: &Command,
        current: Option<Revision>,
        judged: &Judged<'_>,
    ) -> Result<(), CommandError> {
        let admin = Touched::AdminOnly { proof: false };
        if command.authority.allows(&admin) || !may_grant(&command.payload) {
            return Ok(());
        }
        let (blocking, node) = (&judged.snapshot.blocking, &judged.snapshot.node);
        match self.grants_between(current, blocking, node).is_empty() {
            true => Ok(()),
            false => Err(CommandError::NotAllowed { missing: admin }),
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
        revision: Revision,
        now: i64,
        looked: Looked<'_>,
        turn: &signing::turn::Turn<'_>,
    ) -> Result<Flip, CommandError> {
        let Looked { built, judged } = looked;
        // A sync of a catalog zone is the batch of the files of its members from here on, so each
        // check of a revision reads those files. Its row keeps the summary of the sync.
        let lowered = match &command.payload {
            Payload::CatalogSync { .. } => Some(self.lowered_sync(command)?),
            _ => None,
        };
        let syncing = lowered.is_some();
        let asked = &command.payload;
        let command = lowered.as_ref().unwrap_or(command);
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        // The build of the gate of a weaker channel, where it built one: the set that this stages,
        // or the refusal that it got. A sync lowered here never meets the gate.
        let built = built.filter(|_| !syncing);
        let mut next = self.next_set(command, current, now, built)?;
        // What the set changes goes into the row of the command once, after the checks: the set as
        // the serve gate left it, with each serial that it moved, or the set as the command asked
        // for it where a check refuses it, so a refusal keeps it. A dry run never comes here.
        hooks::crash_before_in_tests(hooks::CrashBefore::Changes);
        let requested = self.changes_for(command, current, &next.files, &[]);
        hooks::crash_before_in_tests(hooks::CrashBefore::Judge);
        // The lock is the same one since the look, so its judgment holds. The repairs of the look move
        // files of an earlier version alone, which no judgment reads.
        let judged = match judged.filter(|one| one.1.snapshot.revision == revision) {
            Some(one) => {
                let judged;
                (next, judged) = *one;
                Ok(judged)
            }
            None => {
                let run = (Run::Save, turn);
                self.judge(command, revision, current, &mut next, now, run)
            }
        };
        let judged = judged
            .map_err(|error| match error {
                CommandError::Busy => self.asked_with_a_row(),
                error => error,
            })
            .and_then(|judged| self.ask_grants(command, current, &judged).map(|()| judged));
        let Judged {
            mut snapshot,
            replay,
            marks,
            unmoved,
            expiring,
            gate,
            salted,
            mut changing,
            says_less: _,
        } = match judged {
            Ok(judged) => judged,
            Err(error) => {
                self.store_changes(&command.id, requested);
                return Err(error);
            }
        };
        let moved: Vec<PathBuf> = gate
            .moves
            .iter()
            .map(|moved| {
                Path::new(crate::ZONES_DIR)
                    .join(&moved.zone)
                    .join(settings::zones::RECORDS)
            })
            .collect();
        let changes = match moved.is_empty() {
            true => requested,
            false => self.changes_for(command, current, &next.files, &moved),
        };
        // The lists of a convert go into its row before the stage, and the answer of a repeat reads
        // them there, so a failure to write them fails the convert.
        // Those of a change that brings keys wait for the version that the keys sign.
        let mut unwritten = None;
        match (&next.converted, turn.brings()) {
            (Some(lists), _) => self.store_converted(&command.id, changes, lists)?,
            (None, None) => self.store_changes(&command.id, changes),
            (None, Some(_)) => unwritten = Some(changes),
        }
        let NextSet {
            files,
            deletions,
            serial_notes,
            ..
        } = next;

        // The versions of the signed zones that the set changes, made before anything is written.
        let decides = self.decides(&changing, &gate);
        let mut planned = || {
            self.refuse_kind(asked, (&changing, &snapshot.zones, &gate))?;
            self.refuse_unused_keys(&changing, turn)?;
            if !decides {
                return Ok((None, None));
            }
            let set = (&mut snapshot, &gate);
            let plan = self.plan_versions(&command.id, &mut changing, set, current, turn)?;
            let keys = self.keys_row(&plan, turn)?;
            Ok::<_, CommandError>((Some(plan.with_thaws(&marks)), keys))
        };
        let plan = match (planned(), unwritten) {
            (Ok((plan, Some(keys))), Some(changes)) => {
                self.store_changes_with_keys(&command.id, changes, &keys)?;
                plan
            }
            (planned, unwritten) => {
                if let Some(changes) = unwritten {
                    self.store_changes(&command.id, changes);
                }
                planned?.0
            }
        };
        // What cannot be published, checked before anything moves, on the set that the generation
        // serves, as the recovery runs it. A listener that cannot bind is a fact about the
        // machine, and it fails here rather than after a snapshot has promised it.
        if let Some(preflight) = &self.preflight
            && let Err(problem) = preflight.preflight_for(&snapshot, &command.id)
        {
            return Err(self.hook_refusal(&problem));
        }
        // An adoption and a first generation pass over the guard, and they serve inside this call.
        if current.is_none() || matches!(command.payload, Payload::Adopt) {
            self.hold_for_adoption(&files, current, UnixSeconds::new(now));
        }
        self.left_copy_removed(&command.payload)?;
        // Before anything is staged: a start can finish what is staged, and the change then has its
        // values. A refusal from here on takes them away with the write of its state.
        self.store_values(command, current, &files, moved);
        hooks::crash_before_in_tests(hooks::CrashBefore::Stage);
        let staged = self
            .generations
            .stage_with_marks(revision, current, &files, deletions, marks)?;
        let generation = staged.generation().clone();
        let lines = UnmovedLines {
            unmoved,
            expiring,
            salted,
        };
        let moved_serials = gate.moved_serials(&serial_notes);
        if let Some(plan) = plan {
            serial_notes.iter().for_each(rollback::SerialNote::log);
            gate.lines.iter().for_each(|line| line.log());
            let flipped = Flipped {
                generation,
                snapshot,
                replay,
                moved_serials,
                gate,
                compared: Some(Vec::new()),
                fresh: Vec::new(),
            };
            let now = UnixSeconds::new(now);
            let ended = self.decide_change(&command.id, plan, (flipped, lines), now);
            return Ok(Flip::Signed(Box::new(ended)));
        }
        hooks::crash_before(hooks::CrashBefore::Mark);
        // The copies at the ids of the fresh members of a sync go before the mark: a start
        // activates a staged row, so no start can serve such a copy for the new member.
        if syncing {
            self.fresh_copies_removed()?;
        }

        // 3. Mark it staged, with what was staged, so a restart can finish it.
        self.control.stage(&command.id, &generation.to_bytes()?)?;
        hooks::crash_before(hooks::CrashBefore::Rows);
        // The rows of the serial witness, after the stage and before the flip: the row moves
        // before the source, and a crash after the stage leaves a command that the start finishes.
        // A failed write refuses the generation.
        self.write_generation_rows(&gate)?;
        hooks::crash_before(hooks::CrashBefore::Flip);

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
        // Before the publish, so a commit hook that panics cannot leave the old copy of a fresh
        // member in the book for the next revision to take.
        if syncing {
            self.fresh_copies_dropped(revision.value());
        }
        hooks::crash_before_in_tests(hooks::CrashBefore::UnmovedWarning);
        lines.log();
        Ok(Flip::Flipped(Box::new(Flipped {
            generation,
            snapshot,
            replay,
            moved_serials,
            gate,
            compared: Some(Vec::new()),
            fresh: Vec::new(),
        })))
    }

    /// The look before `command` has its row: whether this turn has the version of each signed zone
    /// that the command changes. It judges the command as its dry run does, under the lock that the
    /// save then goes on with, so both judge one state. It gives the set that it built and its
    /// judgment, for the save.
    ///
    /// A command with a stored answer gets that answer from the save, and a command that is refused
    /// gets its refusal there, with its row.
    ///
    /// # Errors
    ///
    /// [`CommandError::Busy`] where the turn asks for work with no lock, the stop, and a clock that
    /// allows no signature. The command has no row then.
    fn look(
        &self,
        command: &Command,
        again: Again,
        now: i64,
        built: downgrade::Built,
        turn: &signing::turn::Turn<'_>,
    ) -> Result<Looked<'_>, CommandError> {
        let alone = |built| Looked {
            built,
            judged: None,
        };
        // No sync changes a signed zone, and its set is the batch that its own entry prepared.
        if matches!(command.payload, Payload::CatalogSync { .. })
            || self.control.answer_of(&command.id, again)?.is_some()
        {
            return Ok(alone(built));
        }
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        let next = match self.next_set(command, current, now, built) {
            Ok(next) => next,
            Err(refused) => return Ok(alone(Some(Err(refused)))),
        };
        let thawed = match &command.payload {
            Payload::Thaw { zone, .. } => Some(zone),
            _ => None,
        };
        if !self.touches_a_signed_zone(&next.files, current, thawed) {
            return Ok(alone(Some(Ok(next))));
        }
        let attempt = self.control.next_attempt(&command.id)?;
        // The judgment can move a serial in the files, and a save that judges again moves it again.
        let mut judged_set = next.clone();
        let mut holds = None;
        let (revision, set) = (attempt.revision, &mut judged_set);
        match self.judge(command, revision, current, set, now, (Run::Look, turn)) {
            Err(CommandError::Busy) if turn.asks() => return Err(CommandError::Busy),
            Err(_) => {}
            Ok(judged) => {
                let set = (&judged.changing, &*judged.snapshot.zones, &judged.gate);
                if self.refuse_kind(&command.payload, set).is_ok() {
                    let (changing, snapshot) = (&judged.changing, &judged.snapshot);
                    let looked =
                        self.look_for_versions(&attempt.id, changing, snapshot, current, turn);
                    if let Err(error) = looked {
                        turn.ends();
                        return Err(error);
                    }
                }
                // A new attempt of a refused command has another name.
                if !judged.says_less && attempt.id == command.id {
                    holds = Some(Box::new((judged_set, judged)));
                }
            }
        }
        // The command gets its row now, and what was asked for one that is refused is for nothing.
        turn.asks_no_more();
        Ok(Looked {
            built: Some(Ok(next)),
            judged: holds,
        })
    }
}

impl ConfigManager {
    /// Run the hook of [`ConfigManager::with_check`] on the snapshot of a set that
    /// [`ConfigManager::judge`] passed, for a dry run. A refusal reads as a refusal of the
    /// preflight.
    fn check_judged(&self, judged: &Judged) -> Result<(), CommandError> {
        match &self.check {
            Some(check) => check
                .check(&judged.snapshot)
                .map_err(|problem| self.hook_refusal(&problem)),
            None => Ok(()),
        }
    }

    /// The words that the ledger keeps of a refusal, `error`, with no root of the server in them. A
    /// route answers a keyed repeat with them, also after the data directory moved to another
    /// place, and the history of the revisions shows them. So a file under the config root is named
    /// by its path inside it, such as `node.toml` for a bind that the check of the binary
    /// ([`ConfigManager::hook_refusal`]) refused, and a refusal of that check whose file is the
    /// config root itself is named `configuration`. Every other path under a root loses the root. The words of the check stay,
    /// so the history keeps the reason, and nothing is logged: a log line never quotes them. A
    /// route that must not show them, such as the delete of a list file, puts its own words in its
    /// answer.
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
                // A change whose request names a setting of transfers over TLS keeps its place by
                // the keys of the files and fixed words.
                let (setting, problem) = withheld::invalid_words(invalid);
                match (file, withheld::held()) {
                    (Some(file), _) => settings::error::ConfigError {
                        file,
                        setting,
                        line: invalid.line,
                        problem,
                        rule: invalid.rule,
                        reads: invalid.reads,
                    }
                    .to_string(),
                    (None, true) => settings::error::ConfigError {
                        file: invalid.file.clone(),
                        setting,
                        line: invalid.line,
                        problem,
                        rule: invalid.rule,
                        reads: invalid.reads,
                    }
                    .to_string(),
                    (None, false) => error.to_string(),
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
    /// check. A refusal of a certificate file, of a device or of a bind names `node.toml` and its
    /// setting. A rule of the node or across the files, and the trust store, name the config root
    /// and `configuration`.
    fn hook_refusal(&self, problem: &MachineRefusal) -> CommandError {
        let (file, setting) = match problem.setting() {
            Some(setting) => (self.roots.config.path.join(settings::node::FILE), setting),
            None => (self.roots.config.path.clone(), "configuration"),
        };
        let refused = ConfigError::invalid(&file, setting, problem.to_string());
        // One of a setting of the machine names that setting alone. One with no setting is a rule
        // across the files, or the trust store.
        CommandError::Invalid(match problem.setting() {
            Some(_) => refused.from_its_file(),
            None => refused,
        })
    }
}

impl crate::command::Locked<'_> {
    /// The first step of a save: the file set that `command` makes from revision `current`, with
    /// what it deletes. A command written against a revision that is not `current` is refused
    /// first. It writes nothing. A checkpoint takes the build that
    /// [`ZonesHandle::checkpoint`] prepared under this lock, so a second call builds again.
    ///
    /// `built` is what [`Locked::build_set`] gave for the same command under the same lock, as the
    /// check of the rights and the gate of a weaker channel build it: its set, or its refusal. Either
    /// is taken as it is, with no second build. The check of a stale tag comes first either way.
    fn next_set(
        &self,
        command: &Command,
        current: Option<Revision>,
        now: i64,
        built: downgrade::Built,
    ) -> Result<NextSet, CommandError> {
        self.check_not_stale(command, current)?;
        match built {
            Some(built) => built,
            None => self.build_set(command, current, now),
        }
    }

    /// The file set that `command` makes from revision `current`, with what it deletes, with no
    /// check of its tag. It writes nothing.
    fn build_set(
        &self,
        command: &Command,
        current: Option<Revision>,
        now: i64,
    ) -> Result<NextSet, CommandError> {
        // 2. Build the new file set, check that it is a configuration this
        //    server can run on, and stage it.
        //
        //    Staging compares bytes and hashes, which says the directory holds
        //    what was meant to be written and nothing about whether it parses.
        //    Without this, `ReplaceFile` with a broken `server.toml` activated
        //    and the next start refused to come up. Found by review.
        // A checkpoint builds its file from the journal of its zone, which no payload carries.
        let mut converted = None;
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
            // A convert builds its files from the running revision under this lock, and meets the
            // freeze of the zone in its own step, so it does not meet the check below.
            Payload::ConvertZone(convert) => {
                let (payload, lists) = self.convert_step(convert, current, self.zone_book())?;
                let lowered = Command {
                    payload,
                    ..command.clone()
                };
                let (files, notes, stops, base_node) = self.next_files(&lowered, current, now)?;
                converted = Some(lists);
                (files, None, notes, stops, base_node)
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
            converted,
        })
    }
}

impl ConfigManager {
    /// Whether a command may stage the set `files` by its count ([`MAX_FILES`]). A set past it is
    /// admitted where it holds no more files than the generation `current` records in the ledger: a
    /// server that an older build left with more keeps its size or shrinks, so its checkpoints, its
    /// moves of serials and its edits by hand go on, and it never grows. A rollback has the same
    /// room: the count of the running generation comes from its record, which a damaged directory
    /// does not change, so a rollback stays the way out of such a server. The record is read only
    /// for a set past the count.
    fn admit_files(
        &self,
        payload: &Payload,
        current: Option<Revision>,
        files: &FileSet,
    ) -> Result<(), CommandError> {
        let count = files.len();
        let limit = hooks::max_files();
        if count <= limit || hooks::as_an_older_build() {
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
                 configuration holds {limit} at most, so a rollback cannot put it back"
            ),
            (_, Some(running)) if running > limit => format!(
                "would hold {count} files, and a configuration holds {limit} at most. The \
                 {running} files that run now can keep their count or shrink: remove files until \
                 fewer than {limit} are left"
            ),
            _ => format!("would hold {count} files, and a configuration holds {limit} at most"),
        };
        Err(CommandError::Invalid(ConfigError::invalid(
            &self.roots.config.path,
            "configuration",
            problem,
        )))
    }
}

impl ConfigManager {
    /// Each zone of `checked` with no update policy whose records differ from those of the
    /// generation `parent` that runs while its serial is not ahead of the serial there by RFC 1982,
    /// with the serial before and after. A secondary transfers a zone only where the serial is
    /// ahead, so it keeps the old records. A zone that `unchanged` reads as unchanged, a zone new
    /// to this revision, a zone of the parent that does not read and a secondary with no copy on
    /// either side are passed over, and so is every zone where no parent is recorded. Only the
    /// files of each zone that can warn are read from the parent.
    fn unmoved_serials(
        &self,
        checked: &settings::Unserved,
        parent: Option<&ConfigGeneration>,
        unchanged: &dyn Fn(&zone::ZoneId) -> bool,
    ) -> Vec<(zone::ZoneId, Serial, Serial)> {
        let Some(parent) = parent else {
            return Vec::new();
        };
        let root = &self.roots.config.path;
        let mut unmoved = Vec::new();
        for zone in checked.zones.iter().filter(|zone| {
            zone.origin() == zone::Origin::Operator
                && zone.policy().is_none()
                && zone.held_soa().is_some()
                && !unchanged(zone.id())
        }) {
            let id = zone.id();
            let Ok(files) = self.zone_files_in(parent, id) else {
                continue;
            };
            let Some(before) = settings::zones::parts_in_set(root, &files, id)
                .ok()
                .filter(|parts| parts.meta.is_some())
                .and_then(|parts| settings::zones::one(root, id, &parts).ok())
                .filter(|before| before.held_soa().is_some())
            else {
                continue;
            };
            let (old, new) = (before.soa().serial, zone.soa().serial);
            if !new.is_ahead_of(old) && !settings::zones::same_records(zone, &before) {
                unmoved.push((id.clone(), old, new));
            }
        }
        unmoved
    }

    /// Whether the records and the apex of `zone` in `files` match those of `parent`, so a journal
    /// made since the parent applies to them. The rest of `zone.toml`, such as the update policy,
    /// changes no record. Review found a comment in `zone.toml` that made a zone unmarked.
    /// `record_expiry` changes how a `;expires=` mark of the records reads, as a time or as the
    /// text of a comment, and not which records they hold, so the journal still applies: it states
    /// the notes of each record that it names, and the replay keeps the notes of the files for
    /// every other record. The bound of the text does change with it, so the room of a generation
    /// keys that bound by the `zone.toml` as staged (`room.rs`). With no parent, every zone has
    /// changed, and so has a zone that only one of the two holds. The write path and the recovery
    /// of a staged generation both ask this.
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
        let directory = Path::new(crate::ZONES_DIR).join(zone.as_str());
        let meta = directory.join(settings::zones::META);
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
            let raw: settings::raw::Zone = toml::from_str(text).ok()?;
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
    fn check_not_stale(
        &self,
        command: &Command,
        current: Option<Revision>,
    ) -> Result<(), CommandError> {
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
        current: Option<Revision>,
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
                // that holds no generation, or one that names another revision cannot check the
                // tag, so it is a failure of the store too.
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
        current: Option<Revision>,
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
            let generation = self.rollback_target(to.value())?;
            // A name the walk skips, which a build before the write path refused one could write,
            // before the directory is read or held to the record. The rollback is refused whatever
            // the directory holds, so it says this first, as the difference of the revision does,
            // which reads no directory: an extra file there would otherwise answer first here.
            if let Some(refused) = skipped_in_record(&generation) {
                return Err(CommandError::Invalid(refused));
            }
            let files = self.files_of(to)?;
            verify_against(&generation, &files, &self.generations.directory(to))?;
            check_sign_in_alone(&self.roots.config.path, &files, || {
                current.map_or_else(BTreeSet::new, |current| self.names_held(current))
            })?;
            // A source whose `path` the walk skips, which a build before this one took. Its file is
            // in no revision, so the words say to choose another revision rather than to rename.
            if let Some(refused) = settings::blocking::rollback_refusal(&files, to) {
                return Err(CommandError::Invalid(refused));
            }
            // The serial of each zone goes forward from the serials that it served, so a secondary
            // takes the zone that the rollback puts back.
            let (files, notes, stops) =
                self.rollback_serials(files, current.map(Revision::value), now);
            return Ok((files, notes, stops, BaseNode::NotBuilt));
        }

        // A name that the walk of the config root skips, before the base is read: the stage would
        // write it and the manifest record it, and the next command, which reads the set by the
        // walk, would drop it.
        let older_build = hooks::older_build(&self.hooks);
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
                    .get(Path::new(settings::node::FILE))
                    .map(|(contents, _)| contents.clone()),
            ),
            None => BaseNode::NoRevision,
        };
        // A row of a member sent back with the primaries that it takes from its catalog changes
        // nothing, judged on the running files under this lock.
        if let Some(payload) = echo::without_echo(command, &files, &self.roots.config.path)? {
            apply_payload(&payload, &mut files, &self.roots)?;
        }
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
            check_sign_in_alone(&self.roots.config.path, &files, || {
                held.into_iter().collect()
            })?;
        }
        Ok((files, Vec::new(), Vec::new(), base_node))
    }

    /// The place of the telemetry store that the running revision asks for, which the set `files`
    /// built on `base` is compared with (`cross_file::telemetry_memory_holds_log`). `None` where the
    /// command changes no place to judge: a set not built on the running one, or a `node.toml`
    /// that holds the bytes of the base. It reads nothing more than the base that was read.
    fn running_place(
        &self,
        base: &BaseNode,
        files: &FileSet,
    ) -> Option<settings::cross_file::RunningPlace> {
        use settings::cross_file::RunningPlace;
        let ran = match base {
            BaseNode::NotBuilt => return None,
            BaseNode::NoRevision => return Some(RunningPlace::NoRevision),
            BaseNode::Running(ran) => ran.as_deref(),
        };
        let next = files
            .get(Path::new(settings::node::FILE))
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
    fn place_asked_by(&self, text: &[u8]) -> Option<(Storage, Room)> {
        if let Some(place) = hooks::place_read(&self.hooks, text) {
            return place;
        }
        let text = std::str::from_utf8(text).ok()?;
        let raw: settings::raw::Node = toml::from_str(text).ok()?;
        settings::node::requested_place(&raw, Path::new(settings::node::FILE)).ok()
    }

    /// Refuse a generation that is not what was recorded for it.
    ///
    /// Two callers, one rule: a start checks the generation it is about to serve, and a
    /// command checks the one it builds on. It returns the record it checked, for a caller that
    /// reads the generation by it.
    fn verified_base(&self, revision: Revision) -> Result<ConfigGeneration, CommandError> {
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
    fn running_anchors(&self, current: Option<Revision>) -> tadoru_core::NegativeAnchors {
        let Some(revision) = current else {
            return tadoru_core::NegativeAnchors::default();
        };
        let generation = self.generations.directory(revision);
        let path = generation.join(settings::server::FILE);
        let file = std::path::Path::new(settings::server::FILE);
        crate::walk::read_below(&generation, file, max_bytes_of(file))
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|text| toml::from_str::<settings::raw::Server>(&text).ok())
            .and_then(|raw| {
                settings::server::Server::validate_deferred(
                    raw,
                    &path,
                    settings::cross_file::Judged::History,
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
    fn current_files(&self, current: Option<Revision>) -> Result<FileSet, CommandError> {
        let directory = match current {
            Some(revision) => self.generations.directory(revision),
            None => self.roots.config.path.clone(),
        };
        read_set(&directory).map_err(CommandError::Invalid)
    }
}

/// How deep a configuration tree is allowed to be.
///
/// `zones/<zone-id>/records.zone` is three, and no file of the configuration
/// tree is deeper. The bound is here because this walks a directory an operator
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
/// keep its size or shrink it, and never grow it ([`ConfigManager::admit_files`]).
pub const MAX_FILES: usize = 2_000;

/// How many files a set that is already recorded may hold, as the walk, a start, a recovery and the
/// read-back of a stage read it, and as a restore takes a set that the record of its archive holds.
/// An older build admitted 10,000, and a server that runs such a set must still start.
pub(crate) const MAX_FILES_READ: usize = 10_000;

/// How large it may be in total: 256 MiB. A command and a start read a generation into memory
/// whole, so this is a bound on memory. It holds one million records of about 50 octets each, with
/// room for the rest of the configuration, and sixteen
/// master files of a zone or list files at their own bound. A pass of the watcher holds one file of
/// the config root at a time and the digests of the running set, not two whole sets. The stage
/// step links an unchanged master file or list file, so kept generations share a zone or a list
/// that did not change.
///
/// Public because a restore reads a staged generation into memory as well, one at a time, and it
/// must hold the same bound (`tadoru::cli::restore_usable::usable`).
pub const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

/// The four bounds of a config root, applied to a set somebody else read.
///
/// [`collect_into`] applies them while it walks a directory, because a walk must stop before it
/// reads too much. A command applies them to the set it is about to write, and a restore applies
/// them to a generation it is about to serve (`tadoru::cli::restore_usable::usable`). All three
/// refuse the same sets, or one of them installs a config root that the next pass cannot read. A
/// restore that checked only the bytes accepted an archive of twenty thousand files, and then every
/// change an operator made was refused. Review found it.
///
/// The count here is that of a set already recorded ([`MAX_FILES_READ`]). A new set meets the lower
/// count of [`MAX_FILES`] as well: in the judgment of a command ([`ConfigManager::admit_files`]),
/// and in a restore ([`admit_restored`]), with the room that a set that an older build recorded
/// has.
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
        // One file's own size, as well as the total. This is for the first file that can hold
        // thousands of entries, which is `blocking.toml`. Without it one file could be the whole of
        // the total on its own, and every generation check would read it.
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
/// revision that it puts back from its staged generation before anything is replaced. `roots` names
/// the config root of the messages, and `rows` the rows of the serial witness after the restore,
/// which a catalog zone takes its serial from.
///
/// # Errors
///
/// A generation that does not read, and one that the checks of a revision refuse.
pub fn snapshot_in(
    directory: &std::path::Path,
    roots: &Roots,
    revision: Revision,
    rows: settings::zones::Rows<'_>,
) -> Result<settings::Unserved, CommandError> {
    let files = read_set(directory).map_err(CommandError::Invalid)?;
    // As the generation that runs, which the start after the restore reads it as.
    let running = settings::cross_file::Judged::Running;
    validate(&files, roots, revision, running, rows)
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
    let limit = hooks::max_files();
    let recorded = record.is_some_and(|record| {
        let named: BTreeSet<&Path> = record
            .manifest
            .iter()
            .map(|entry| entry.path.as_path())
            .collect();
        files.keys().all(|path| named.contains(path.as_path()))
    });
    if count > limit && !recorded {
        return Err(ConfigError::invalid(
            name,
            "configuration",
            format!(
                "holds {count} files, and a restored configuration holds {limit} at most where \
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
                ) if top == crate::ZONES_DIR => zone.to_str().map(str::to_string),
                _ => None,
            }
        })
        .collect();
    let mut moves: Vec<crate::generation::MoveRecord> = zones
        .iter()
        .map(|zone| crate::generation::MoveRecord {
            zone: zone.clone(),
            serial_before: Serial::new(u32::MAX),
            serial_after: Serial::new(u32::MAX),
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
        catalogs: crate::generation::Catalogs::default(),
    };
    let bound = crate::generation::record_bound(
        Revision::new(u64::MAX),
        Some(Revision::new(u64::MAX)),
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
/// Public because a restore checks a staged generation with it
/// (`tadoru::cli::restore_usable::usable`). The files on disk rather than the archive's own list of
/// them: the two can disagree, and what the server reads after the restore is the disk.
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
/// Every step opens relative to the directory above it, with `O_NOFOLLOW`. A by-path walk resolved
/// each path again at each step, so a directory swapped for a link between the look and the
/// listing, or between the listing and the open of a file in it, was followed out of the root, and
/// the walk read what the link led to. The plan pass found the first window and review the second.
/// `within` is the path of `directory` under `root`.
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
                settings::zones::directory_allowed(&relative)?;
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

/// The running files that the echo of a change reads, from `generation` in its directory `source`,
/// each held to its record: the `zone.toml` of each zone of `touched`, and the `zone.toml` of the
/// catalog that a member names in `member_of`. No other file of the revision is read. `None`
/// where one of them does not read.
fn echo_files(
    generation: &ConfigGeneration,
    source: &std::path::Path,
    touched: &BTreeSet<PathBuf>,
) -> Option<FileSet> {
    let read = |path: &Path| -> Option<Option<Vec<u8>>> {
        let Some(entry) = generation
            .manifest
            .iter()
            .find(|entry| entry.path.components().collect::<PathBuf>() == path)
        else {
            return Some(None);
        };
        read_recorded(source, entry).ok().map(Some)
    };
    let mut files = FileSet::new();
    for path in touched {
        if !matches!(
            settings::zones::placement_of(path),
            Ok(settings::zones::Placement::Part(
                _,
                settings::zones::Part::Meta
            ))
        ) {
            continue;
        }
        let Some(meta) = read(path)? else {
            continue;
        };
        let catalog = std::str::from_utf8(&meta)
            .ok()
            .and_then(|text| toml::from_str::<toml::Table>(text).ok())
            .and_then(|table| {
                table
                    .get("member_of")
                    .and_then(toml::Value::as_str)
                    .and_then(|id| zone::ZoneId::new(id).ok())
            });
        files.insert(path.clone(), (meta, scope_of(path)));
        if let Some(catalog) = catalog {
            let at = Path::new(crate::ZONES_DIR)
                .join(catalog.as_str())
                .join(settings::zones::META);
            if let Some(text) = read(&at)? {
                files.insert(at.clone(), (text, scope_of(&at)));
            }
        }
    }
    Some(files)
}

/// One file of a generation, read once for a write into the config root, and only where it is the
/// file that the manifest of the generation records.
///
/// Opened without following a link and without blocking, judged by the descriptor, and read to at
/// most the bound of its kind and one byte more ([`settings::read::read_regular`]), then held to its
/// recorded digest. The caller writes these bytes and reads the file no second time. Every refusal
/// means the file is damaged: a link, a pipe or anything else that is no regular file, a file past
/// its bound, a read that fails, or other bytes than were recorded. The caller then writes nothing.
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

/// `words` with each whole path `root` taken out.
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

/// Why [`ConfigManager::zone_unchanged`] cannot answer: the `zone.toml` of the parent does not
/// read, or does not match its manifest. Where the marks follow the parent, it refuses the
/// generation. A rollback, a restore and the recovery count the zone as changed instead.
#[derive(Debug)]
struct UnverifiedParent(CommandError);

/// A generation that flipped, and what the server runs because of it.
#[derive(Clone)]
struct Flipped {
    generation: ConfigGeneration,
    /// Built while validating, so publishing it cannot fail.
    snapshot: Snapshot,
    /// What the check replayed, settled once the snapshot is published.
    replay: crate::command::journal::updates::GenerationReplay,
    /// The waits and the stops of the serve gate, held once the generation flipped.
    gate: witness::GenerationGate,
    /// What [`Applied::moved_serials`] gives.
    moved_serials: Vec<MovedSerial>,
    /// The difference of each new signed version from the zone that it replaces, or `None` where
    /// `snapshot` has the lists of its zones already.
    compared: Option<Vec<(zone::ZoneId, zone::Compared)>>,
    /// Each zone whose list of differences starts empty, because its signing ended. A secondary then
    /// takes the whole zone once.
    fresh: Vec<zone::ZoneId>,
}

/// How the steps of a save up to its flip ended.
enum Flip {
    Flipped(Box<Flipped>),
    /// It changes signed zones, and its decision took it to its end, or not. The clients have the
    /// set, and the row of the ledger is written or is owed.
    Signed(Box<Result<signing::generation::Ended, CommandError>>),
}

/// What a generation says in the log once it is active.
struct UnmovedLines {
    unmoved: Vec<(zone::ZoneId, Serial, Serial)>,
    expiring: Vec<record_expiry::Expiring>,
    salted: Vec<settings::zones::SaltedMember>,
}

/// The set that a command makes, from [`ConfigManager::next_set`]: what a revision would hold,
/// before anything judges it. [`ConfigManager::judge`] takes it by reference, so the judgment is of
/// this set.
#[derive(Clone)]
struct NextSet {
    files: FileSet,
    /// Each path the generation deletes: those of the payload, then each file of the running
    /// revision that a rollback's older revision does not hold.
    deletions: Vec<PathBuf>,
    /// The zone of a checkpoint and the head that its file holds.
    checkpoint: Option<(zone::ZoneId, crate::generation::JournalMark)>,
    /// What a rollback says of the serials that it moved or kept, once its generation is active.
    serial_notes: Vec<rollback::SerialNote>,
    /// Each zone that a rollback stops, with the reason, because it cannot choose a serial past
    /// what the apex served, or its text cannot take it. The serve gate of
    /// the generation holds it, where no stronger stop holds the zone.
    put_back_stops: Vec<(zone::ZoneId, String)>,
    /// The `node.toml` that the set was built on, for the place of the telemetry store.
    base_node: BaseNode,
    /// The keys that a convert carried and dropped, which its row keeps.
    converted: Option<convert::ConvertLists>,
}

/// The `node.toml` that a command builds its set on, from the base that
/// [`ConfigManager::next_files`] read. The place of the telemetry store of the running revision is
/// read from it, and a set whose `node.toml` holds the same bytes changes no place.
#[derive(Debug, Clone)]
enum BaseNode {
    /// No revision runs, and the set is the config root of a first boot.
    NoRevision,
    /// The bytes of `node.toml` of the running revision, `None` where it holds none.
    Running(Option<Vec<u8>>),
    /// The set is not built on the running one: a rollback, which passes the rule of the place,
    /// and a checkpoint, which writes a zone file alone.
    NotBuilt,
}

/// The file set of a command, what a rollback logs of the serials, each zone that it stops, and
/// the `node.toml` that the set was built on ([`NextSet`]).
type NextFiles = (
    FileSet,
    Vec<rollback::SerialNote>,
    Vec<(zone::ZoneId, String)>,
    BaseNode,
);

/// Whether [`ConfigManager::judge`] judges for a save, for the look of a save before its row, or for a
/// dry run, which keeps nothing in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Run {
    Save,
    Look,
    Dry,
}

/// What the look before the row of a save leaves for that save, which goes on under the same lock.
struct Looked<'a> {
    built: downgrade::Built,
    /// The set as it was judged and its judgment, where they are the ones of the save too.
    judged: Option<Box<(NextSet, Judged<'a>)>>,
}

/// A set that [`ConfigManager::judge`] passed, and what the server would run on it.
struct Judged<'a> {
    /// Built while validating, so publishing it cannot fail.
    snapshot: Snapshot,
    /// What the check replayed, settled once the snapshot is published.
    replay: crate::command::journal::updates::GenerationReplay,
    /// Where the journal of each zone stands under the generation.
    marks: crate::generation::Marks,
    /// Each zone of a hand edit whose records changed and whose serial is not ahead, with the
    /// serial before and after, warned of once the generation is active.
    unmoved: Vec<(zone::ZoneId, Serial, Serial)>,
    /// Each zone that the generation turns `record_expiry` on for, with the records that then
    /// leave it at their expiry times, warned of once the generation is active.
    expiring: Vec<record_expiry::Expiring>,
    /// What the serve gate of the generation judged.
    gate: witness::GenerationGate,
    /// Each member that the build of a catalog zone gave a salt, logged once the generation is active.
    salted: Vec<settings::zones::SaltedMember>,
    /// The signed zones that only a decision changes.
    changing: signing::generation::Changing<'a>,
    /// Whether the judgment of a save says or notes something that this one does not.
    says_less: bool,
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
/// `judged` is [`settings::cross_file::Judged::Running`] for the generation that runs, read again
/// from its directory, and for the one that a restore makes active, and `New` for every generation
/// that a change or a rollback makes.
fn validate(
    files: &FileSet,
    roots: &Roots,
    revision: Revision,
    judged: settings::cross_file::Judged,
    rows: settings::zones::Rows<'_>,
) -> Result<settings::Unserved, CommandError> {
    // The files the server cannot start without. Deleting one passed every
    // other check and left a configuration the next start refused to load,
    // because validation looked only at what was there. Found by review.
    for required in [settings::node::FILE, settings::server::FILE] {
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
    let mut blocking = settings::Blocking::default();
    // The same for `clients.toml`, and also for a generation that never had one: naming no
    // client means every query is the default client.
    let mut clients = settings::clients::Checked::default();
    let mut sign_in = settings::sign_in::SignInFile::default();
    // The files of each zone, gathered as the loop meets them and built after it. A zone is
    // the pair, so neither half can be checked where it is found.
    let mut zone_parts = std::collections::BTreeMap::new();

    for (path, (contents, _)) in files {
        // Where this path sits, before the bytes are looked at and before the path is read as
        // text. A path under `zones/` that is not a file of a zone is refused whatever
        // is in it, and a zone file that is not text is refused below with the files that must
        // parse. This came before the line under it because a path that is not text used to skip
        // the whole rule, which review found.
        let placed = settings::zones::placement_of(path)?;
        let Some(name) = path.to_str() else { continue };
        let text = match std::str::from_utf8(contents) {
            Ok(text) => text,
            // Not text, so not a file anybody reads. Only the files that must be read are
            // refused for it; anything else is not this crate's to judge.
            Err(_) if read_as_text(path) => {
                let refused = ConfigError::invalid(
                    &roots.config.path.join(path),
                    "content",
                    "is not text, so it cannot be a configuration file",
                );
                return Err(CommandError::Invalid(refused.from_its_file()));
            }
            Err(_) => continue,
        };

        let full = roots.config.path.join(path);
        if name == settings::node::FILE {
            let raw: settings::raw::Node = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(&full, &error, text).from_its_file())?;
            node = Some(
                settings::node::Node::validate(raw, &full).map_err(ConfigError::from_its_file)?,
            );
        } else if name == settings::server::FILE {
            let raw: settings::raw::Server = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(&full, &error, text).from_its_file())?;
            server = Some(
                settings::server::Server::validate_unrouted(raw, &full)
                    .map_err(ConfigError::from_its_file)?,
            );
        } else if name == settings::blocking::FILE {
            let raw: settings::raw::Blocking = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(&full, &error, text).from_its_file())?;
            blocking =
                settings::Blocking::validate(raw, &full).map_err(ConfigError::from_its_file)?;
        } else if name == settings::clients::FILE {
            let raw: settings::raw::Clients = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(&full, &error, text).from_its_file())?;
            clients =
                settings::clients::validate(raw, &full).map_err(ConfigError::from_its_file)?;
        } else if name == settings::sign_in::FILE {
            sign_in = settings::sign_in::SignInFile::from_text(text, &full)
                .map_err(ConfigError::from_its_file)?;
        } else {
            settings::zones::put(&placed, text, &mut zone_parts);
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
    let node = node.ok_or_else(|| missing_file(settings::node::FILE))?;
    // The forwarders of `server.toml` on the routes of `node.toml`, the first check across the
    // files, because the `Server` holds the routes of its forwarders.
    let server = settings::cross_file::routed(
        server.ok_or_else(|| missing_file(settings::server::FILE))?,
        node.routes(),
        judged,
    )?;
    // The zones of this set, built here because building them can fail and the commit
    // path cannot. Two zones with one name, a master file that does not read, and each of
    // the limits refuse the revision rather than the start after it. `local_zones` says
    // whether the reverse zones this server answers itself are in the set, so the settings are
    // read first. The four special names are in it whatever that setting says. The rules of the
    // names run here, and those of the records on the set that the caller serves.
    let (stubs, stub_rules) =
        settings::zones::stubs_in(&roots.config.path, &zone_parts, Some(server.forwards()))?;
    let secondaries = std::sync::Arc::new(settings::zones::secondary_ids(&zone_parts));
    let encrypted_secondaries = std::sync::Arc::new(settings::zones::encrypted_secondaries_in(
        &roots.config.path,
        &zone_parts,
    )?);
    let secondary_catalogs =
        settings::zones::secondary_catalogs_in(&roots.config.path, &zone_parts)?;
    let local_root = copies::root::root_part(&zone_parts);
    let catalogs = std::sync::Arc::new(
        settings::zones::catalog_ids(&zone_parts)
            .into_iter()
            .collect(),
    );
    let built = settings::zones::Catalogs::of(server.zone_defaults()).with_rows(rows);
    let root = &roots.config.path;
    let (zones, salted) =
        settings::zones::assemble_salted(root, zone_parts, server.local_zones(), &built)?;
    let local_root = copies::root::root_of(root, local_root.as_ref(), server.zone_defaults())?;
    // The stub zones against each other and against `server.toml` here, and against the zones
    // where the zones are checked, as they are served, with the journals replayed, as the
    // checks of a `[[forward]]` against them are. An update can add the cut that a stub needs, so
    // the zones at their files refuse a checkpoint of the state that serves.
    let stubs = zone::Stubs::without_zones(stubs)
        .map_err(|error| settings::zones::stub_set_refused(&roots.config.path, &error))?;
    settings::cross_file::check_stubs(&roots.config.path, &server, &stubs)?;
    // The digest of each list file, from the set itself, so a change of the file alone is a change
    // of the snapshot.
    blocking.record_list_digests(files, &roots.config.path.join(settings::blocking::FILE))?;
    let mut config = settings::Unserved {
        revision,
        node,
        server,
        blocking,
        clients,
        patterns: std::collections::BTreeMap::new(),
        zones,
        stubs: std::sync::Arc::new(stubs),
        stub_rules,
        secondaries,
        encrypted_secondaries,
        catalogs,
        secondary_catalogs,
        salted,
        local_root,
        sign_in: sign_in.beside_another_spelling(has_other_sign_in(files)),
    };

    // The files against each other, last, because each one has to be a file before it can disagree
    // with another. This is the check for two files that refer to each other. It runs on the set
    // this command would produce, so a group naming a source that a second edit deleted is refused
    // before the flip rather than found at the next start.
    //
    // The groups alone. The checks of the zones run on the zones as they are served, with the
    // journals replayed. That is in the check of a generation, in the recovery and at the start.
    // The files alone refuse a `[[forward]]` at a cut that an update added.
    settings::cross_file::check_groups(&roots.config.path, &config.blocking, &config.clients)?;

    // The pattern rules, compiled, after the names in them are known to be real. This is the
    // last step of `validate` that can refuse a revision, and it is the only one that builds
    // something the query path reads: the commit path cannot fail, so a set that the engine calls
    // too large must stop the revision here.
    // The rules of the records of the zones run after it, in the caller, on the set it serves. So
    // a revision that breaks both is refused for its patterns.
    config.patterns =
        settings::patterns::compile(&roots.config.path, &config.blocking, &config.clients)?;
    Ok(config)
}

/// Whether a payload changes files as a person does: a file, a setting, or a batch of them.
///
/// A batch is a hand edit only where every member is one. The writers of files, the watcher, the
/// command line and the API, send batches of files alone. A batch that holds a payload of the
/// server, such as a rollback or an update of a zone, warns of no serial: the warning is about
/// what a person wrote, and the server moves the serials of its own changes.
/// The settings of a revision that [`settings::grants`] reads.
struct RunningSides {
    blocking: settings::Blocking,
    node: settings::Node,
}

/// Whether `payload` can give what only an admin may give: a rollback, or a change that names
/// `blocking.toml` or `node.toml` ([`settings::grants`]).
fn may_grant(payload: &Payload) -> bool {
    if matches!(payload, Payload::Rollback { .. }) {
        return true;
    }
    let mut paths = Vec::new();
    touched_paths(payload, &mut paths);
    paths.iter().any(|path| {
        path == Path::new(settings::blocking::FILE) || path == Path::new(settings::node::FILE)
    })
}

/// Whether `payload` puts back an older revision, which names no file.
fn is_rollback(payload: &Payload) -> bool {
    matches!(payload, Payload::Rollback { .. })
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
        | Payload::Unset { .. }
        | Payload::ConvertZone(_) => true,
        Payload::Batch(members) => members.iter().all(is_hand_edit),
        Payload::Rollback { .. }
        | Payload::Checkpoint { .. }
        | Payload::Thaw { .. }
        | Payload::Adopt
        | Payload::ZoneUpdate { .. }
        | Payload::AcmeRecord(_)
        | Payload::RecordChange(_)
        | Payload::SerialMove { .. }
        | Payload::RecordExpiry { .. }
        | Payload::CatalogSync { .. } => false,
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
        Payload::ConvertZone(convert) => {
            paths.extend(convert.files.iter().cloned());
            paths.extend(convert.written());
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
        // Its files come from the plan under the lock, and the applier lowers it into a batch of
        // them before any reader of its paths runs.
        Payload::CatalogSync { .. } => {}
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
        // Its files come from the running revision, which the applier reads under its lock.
        Payload::ConvertZone(convert) => {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &roots.config.path,
                "payload",
                format!(
                    "the convert of zone {} is built by the applier, and is no member of a batch",
                    convert.zone
                ),
            )));
        }
        // The files of a sync come from the plan of the applier, which lowers it under its lock.
        Payload::CatalogSync { catalog, .. } => {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &roots.config.path,
                "payload",
                format!(
                    "the sync of the secondary catalog zone {catalog} is built by the applier, \
                     and goes through submit_catalog_sync"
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
            let directory = Path::new(crate::ZONES_DIR).join(zone.as_str());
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

/// The text of a file after a change of one setting, a [`Payload::Set`] or a [`Payload::Unset`],
/// with the rest of the text left alone. `apply_payload` writes each of the two with it, and the
/// fuzz target `setting_write` runs it. The path of the payload, inside the config root, chooses
/// the rules of the file, and `file` names the file in a refusal. Any other payload is refused,
/// because it is not a change of one setting.
///
/// The edit itself is `edit::edit_text`, which takes the change as an `edit::Edit`. Its refusal
/// comes back here as [`CommandError::Invalid`].
pub fn edit_text(file: &Path, text: &str, payload: &Payload) -> Result<String, CommandError> {
    let edit = match payload {
        Payload::Set {
            path,
            setting,
            value,
        } => Edit::Set {
            path,
            setting,
            value,
        },
        Payload::Unset { path, setting } => Edit::Unset { path, setting },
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
        | Payload::RecordExpiry { .. }
        | Payload::ConvertZone(_)
        | Payload::CatalogSync { .. } => {
            return Err(CommandError::Invalid(ConfigError::invalid(
                file,
                "payload",
                "is not a change of one setting, so it does not edit the text of a file",
            )));
        }
    };
    settings::edit::edit_text(file, text, &edit).map_err(CommandError::Invalid)
}

/// The words of a refusal for the right on `missing`, with no name of a zone.
fn not_allowed(missing: &Touched) -> String {
    match missing {
        Touched::Section(section, level) => format!(
            "this change needs the right `{}` on `{}`",
            level.label(),
            section.label()
        ),
        Touched::Zone(_, level) => format!(
            "this change needs the right `{}` on a zone that it touches",
            level.label()
        ),
        Touched::AdminOnly { proof: false } => String::from(
            "this change needs an admin: it changes a setting that an admin alone changes",
        ),
        Touched::AdminOnly { proof: true } => String::from(
            "this change needs an admin and a fresh proof of who they are: it changes a setting that \
             decides who gets in",
        ),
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
            moved_serials: Vec::new(),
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
        Payload::ConvertZone(convert) => convert.deleted(),
        // A rollback's deletions are whatever the older revision does not have,
        // which the caller computes from the two file sets: this function sees the
        // payload alone.
        _ => Vec::new(),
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
    /// incomplete, for example because its journal is lost or does not read, or where the ledger
    /// cannot give their zones. A command that names no zone waits for every zone. The zones not
    /// listed whole, or marks that are not known, keep every such command. They stay at `received`,
    /// because a discard would deny a change that can be on disk, and a later start whose scan is
    /// complete decides them. A command of a change of records with no row whose frame a journal
    /// holds waits too, with its zones stopped, because no answer of it is stored.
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
    /// to the state that follows the result, where the journal of the zone agrees with the row.
    pub repaired: Vec<CommandId>,
    /// Zones that the start stops, each with the reason, where a row of a change of records and the
    /// journal of its zone disagree, or a change of records with no row has a frame in the journal.
    /// They answer SERVFAIL until the process ends.
    pub stopped: Vec<(zone::ZoneId, String)>,
    /// Commands of pending changes of records that the start settled from the journal of their
    /// zone: `failed` where no frame of the change is at its place, and `unknown` where a cut below
    /// it or a remake replaced its journal.
    pub settled: Vec<CommandId>,
    /// Why the start stops every zone, where the ledger cannot say which journal a change of
    /// records can change. Every zone answers SERVFAIL until the process ends.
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
    Result(Box<crate::command::journal::record_submit::OwedResult>),
    /// The rows that the recovery of this start left for what the zone serves
    /// ([`crate::command::journal::record_recovery::RecoveringRows`]). The replay of the start
    /// settles each one, or makes it [`Owed::Started`]. In a signed zone that waits for its
    /// signature, a row stays until the server serves the signed version that has its change.
    Recovering(Box<crate::command::journal::record_recovery::RecoveringRows>),
    /// A row of `record_changes`, named `row` as the store names it, that a lookup under the lock
    /// found and could not read, such as a row whose command has no zone or two: nothing says which
    /// journal it can change, so it holds every zone until a start reads the ledger.
    Unread { row: String },
}

/// What decides a pending row of a change of records that a start leaves owed.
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
            Owed::Recovering(rows) => rows.command(),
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
                "zone {id} owes the result of the change of records {command_text}, which \
                 ends when the zone serves the change, for a signed zone with its next signed \
                 version, so the zone takes no change of its journal until then"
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
}

impl crate::command::Locked<'_> {
    /// [`ConfigManager::owed_refusal`] after the try of what zone `id` owes, at the wall clock of
    /// the checkpoints, for a writer of its journal right after it takes the lock of the applier.
    /// A zone that the try stopped, and a secondary zone, go on to the writer's own answer for
    /// such a zone, which comes before it reads the zone and is kept under its key.
    pub(crate) fn tried_refusal(&self, id: &zone::ZoneId) -> Result<(), CommandError> {
        use crate::command::journal::record_submit::Barrier;
        match self.tried_barrier(id, &|| self.wall_now()) {
            Barrier::Open | Barrier::Stopped { .. } | Barrier::Kind { .. } => Ok(()),
            Barrier::Owed { reason, .. } | Barrier::Waits { reason } => {
                Err(self.refusal_in_the_way(id, reason))
            }
        }
    }
}

impl ConfigManager {
    /// The refusal of a writer of zone `id` that a result owed is in the way of, as `reason` says.
    fn refusal_in_the_way(&self, id: &zone::ZoneId, reason: String) -> CommandError {
        let refused = ConfigError::invalid(
            &self
                .roots
                .config
                .path
                .join(crate::ZONES_DIR)
                .join(id.as_str()),
            "zone",
            reason,
        );
        // An entry that holds every zone names a command of any zone.
        CommandError::ZoneState(match self.owes_for_every_zone() {
            true => refused,
            false => refused.from_its_file(),
        })
    }

    /// Hold the head of each zone that owes a result `Unsettled` at the place that it serves, so a
    /// generation holds the zone, the health report names it and it has no version. An entry of
    /// every zone holds every zone with a head. Called after the replay of the start and after each
    /// generation sets its heads.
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
            if let Some(crate::command::journal::updates::Head::At { place, .. }) = self.head(&id) {
                self.set_head(
                    &id,
                    crate::command::journal::updates::Head::Unsettled { known: place },
                );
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
                let zones = self.roots.state.path.join(crate::ZONES_DIR);
                prune::journal_prune::read_header(&zones, id).is_some_and(|header| {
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
    pub fn recover(&self, now: UnixSeconds) -> Result<Recovered, CommandError> {
        let applying = self.hold_for(Purpose::Recovery)?;

        // Before anything else, because a step below can move the pointer or append to a journal
        // that a change of signed zones still needs as it is.
        applying.locked().signing_at_start(now)?;

        let mut recovered = Recovered::default();
        let mut unfinished = self.control.unfinished()?;
        // The decision of a change of keys gives its result, and no journal does. It can still be
        // open here, and then its row stays as it is. So does the row of a change with no decision
        // whose prepared key file did not go for certain.
        let decided = self.keys_open();
        unfinished.retain(|command| {
            let waits = command.revision.is_none()
                && (decided.contains(&command.id)
                    || (command.state == CommandState::Received
                        && !applying.locked().undecided_keys_went(&command.id, now)));
            if waits {
                recovered.waiting.push(command.id.clone());
            }
            !waits
        });
        let mut updates: Vec<CommandId> = (unfinished.iter())
            .filter(|command| matches!(command.origin, ChangeOrigin::DynamicUpdate { .. }))
            .map(|command| command.id.clone())
            .collect();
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
        let read = hooks::record_commands_fail().map_or(read, Err);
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
            .map(|command| crate::command::journal::updates::row_digest(&self.control, command))
            .collect::<Result<_, _>>()?;
        // Built when the first command without a revision comes up. `unfinished` gives every
        // command with a revision first, so a staged one is settled before the marks of the
        // running generation are read. Review found the scan reading the marks before that.
        let mut scan: Option<crate::command::journal::updates::Scan> = None;
        // The steps between the commands with a revision and the rest, which run once, before the
        // first command without a revision or after the last command: the running generation is
        // read again, the thaws that it commits go into the journals, a new journal of each zone of
        // a change of records is finished, and every row of a change of records with a place is
        // checked or held. So the scan and the rows read the journals as the start serves them. A
        // settled row is repaired only where the ledger said which commands rows name.
        let decides = undecided.is_empty();
        let mut between: Option<(
            Vec<zone::ZoneId>,
            crate::command::journal::record_recovery::RecordsRecovered,
        )> = None;
        // The zones that every later step leaves as they are. The commands with a revision come
        // first and ask for none, so each answer reads the generation that runs after them.
        let bars = self.start_bars();
        let mut absence = crate::command::journal::updates::Absence::new(self, &bars, &wanted);
        for command in unfinished {
            if command.revision.is_none() && between.is_none() {
                between = Some(
                    applying
                        .locked()
                        .between_passes(now.value(), decides, &bars),
                );
            }
            match command.state {
                // Only its owner ends the change of signed zones, and no other generation moves the
                // pointer while it has a step left. A start with no such change judges it.
                CommandState::Staged if applying.locked().owner().open().is_some() => {
                    tracing::warn!(
                        command = %command.id,
                        revision = command.revision.map(Revision::value),
                        "a staged command waits for the end of a change of signed zones"
                    );
                    recovered.waiting.push(command.id);
                }
                CommandState::Staged => match applying.locked().finish_with_keys(&command, now) {
                    Ok(Finished::Waits) => recovered.waiting.push(command.id),
                    Ok(Finished::Activated) => {
                        self.control.set_state(
                            &command.id,
                            CommandState::Activated,
                            catalog_sync::recovered(&command.origin),
                            now,
                        )?;
                        tracing::warn!(
                            command = %command.id,
                            revision = command.revision.map(Revision::value),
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
                            revision = command.revision.map(Revision::value),
                            "a command left staged cannot be served now, so it was \
                             written off rather than activated. The ledger keeps the reason"
                        );
                        recovered.unfinishable.push((command.id, problem));
                    }
                    // Only its own decision could move it on, and a power cut can have come
                    // before that. An edit by hand that is still in the config root comes again.
                    Ok(Finished::Undecided) => {
                        if applying.locked().write_off_at_start(&command.id, now) {
                            tracing::warn!(
                                command = %command.id,
                                revision = command.revision.map(Revision::value),
                                "discarding a command that changes a signed zone: the server \
                                 stopped before this was decided"
                            );
                            recovered.discarded.push(command.id);
                        } else {
                            recovered.waiting.push(command.id);
                        }
                    }
                    // It reached the pointer and something newer replaced it
                    // since. Activating it now would put the older
                    // configuration back over the newer one.
                    Ok(Finished::Superseded) => {
                        self.control.set_state(
                            &command.id,
                            CommandState::Failed,
                            Some(catalog_sync::OVERTAKEN),
                            now,
                        )?;
                        tracing::warn!(
                            command = %command.id,
                            revision = command.revision.map(Revision::value),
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
                            revision = command.revision.map(Revision::value),
                            reason = %error.logged(),
                            "a command left staged could not be finished"
                        );
                        recovered.unfinishable.push((command.id, reason));
                    }
                },
                // A command without a revision is decided only where the scan of each zone it names
                // is complete (`updates::Scan::complete_for`), or of every zone where it names
                // none: a discard would deny a change that can be on disk. It waits for a start
                // whose scan is complete. Then a transaction in a journal is its commit. The
                // recovery of the rows checked, repaired or held each command of a row that reads
                // (`between_passes`). A command whose row it could not read holds every zone.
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
                    match self.settle_statement_at_start(&command.id, &bars, now) {
                        Some(true) => {
                            recovered.journaled.push(command.id);
                            continue;
                        }
                        Some(false) => {
                            recovered.waiting.push(command.id);
                            continue;
                        }
                        None => {}
                    }
                    // The scan counts the marks of the running generation, and the head of a
                    // thaw generation is its thaw. So a thaw that the last run committed and did
                    // not append went into the journal before this command (`between_passes`),
                    // or the scan would read the journal as lost and the command would wait for
                    // one more start.
                    let scan = scan.get_or_insert_with(|| self.scan_journals(&wanted));
                    let digest =
                        crate::command::journal::updates::row_digest(&self.control, &command)?;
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
                    // A change of records with no row can have its frame in any journal, so it
                    // waits for the scan of every zone.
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
                    // it stays at `received`.
                    let found = scan.zones_in(&digest, &[]);
                    if records && !found.is_empty() {
                        for zone in found.iter().filter_map(|zone| zone::ZoneId::new(zone).ok()) {
                            let reason = crate::command::journal::record_recovery::stop_reason(
                                &command.id,
                                "it has no row, and the journal holds its frame",
                            );
                            applying.locked().stop_at_start(&zone, &reason);
                            recovered.stopped.push((zone, reason));
                        }
                        recovered.waiting.push(command.id);
                        continue;
                    }
                    // The change of a signed zone is served only with its signature, so its command
                    // stays as it is, but for the frame of a freeze. A command that no journal
                    // holds changed nothing, and ends below as that of any other zone.
                    let places = scan.places_in(&digest, &zones);
                    let barred = zones
                        .iter()
                        .chain(&found)
                        .filter(|_| !places.is_empty())
                        .filter_map(|zone| zone::ZoneId::new(zone).ok())
                        .find_map(|zone| bars.of(&zone));
                    if barred.is_some()
                        && !scan.changing.contains(&digest)
                        && found.iter().all(|zone| zones.contains(zone))
                        && self.ends_as_a_freeze(&command.id, &zones)
                    {
                        match self.finish_placed(&command.id, &places, now) {
                            Ok(None) => {
                                recovered.journaled.push(command.id);
                                continue;
                            }
                            Ok(Some(reason)) => {
                                recovered.unfinishable.push((command.id, reason));
                                continue;
                            }
                            Err(error) => tracing::error!(
                                command = command.id.as_str(),
                                error = error.to_string(),
                                "the ledger did not take the end of a freeze"
                            ),
                        }
                    }
                    if let Some(reason) = barred {
                        tracing::warn!(
                            command = command.id.as_str(),
                            reason,
                            "a command waits for the next start"
                        );
                        recovered.waiting.push(command.id);
                        continue;
                    }
                    if let places @ [_, ..] = &places[..] {
                        // A failure of the ledger leaves the command at `received` for the next
                        // start: the transaction is on disk, and a write-off would deny a change
                        // that was made. Review found a transient error writing one off.
                        match self.finish_placed(&command.id, places, now)? {
                            None => recovered.journaled.push(command.id),
                            Some(reason) => recovered.unfinishable.push((command.id, reason)),
                        }
                    } else {
                        // A change of records with no row can have its frame in any journal.
                        let named = if records { &[] } else { &zones[..] };
                        if let Err(why) = absence.of(&digest, named, scan) {
                            tracing::error!(
                                command = command.id.as_str(),
                                why,
                                "a command waits for the next start, because the disk does not \
                                 say that no journal holds it"
                            );
                            recovered.waiting.push(command.id);
                            continue;
                        }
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
                    if applying.locked().write_off_at_start(&command.id, now) {
                        tracing::warn!(
                            command = %command.id,
                            revision = command.revision.map(Revision::value),
                            "discarding a command the last run did not finish: the server stopped \
                             before this was staged"
                        );
                        recovered.discarded.push(command.id);
                    } else {
                        recovered.waiting.push(command.id);
                    }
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

        updates.retain(|update| recovered.waiting.contains(update));
        applying.locked().doubt_at_start(&updates, &bars)?;

        let (thawed, rows) = match between {
            Some(between) => between,
            None => applying
                .locked()
                .between_passes(now.value(), decides, &bars),
        };
        recovered.thawed = thawed;
        recovered.repaired = rows.repaired;
        recovered.settled = rows.settled;
        recovered.owed_records.extend(rows.held);
        recovered.stopped.extend(rows.stopped);
        recovered.stopped_every = applying
            .locked()
            .every_zone_stopped()
            .map(|reason| reason.to_string());

        // Whatever the last run left, the config root now follows what is
        // running. A projection interrupted by the crash is finished here, and
        // one that was already finished costs a hash per file.
        if let Some(revision) = self.generations.current().map_err(CommandError::Invalid)?
            && let Some(generation) = self.recorded_generation(revision)?
        {
            // Recovery activates, so recovery prunes. Only the ordinary path pruned
            // before this, so a run of crashes past the pointer flip left every
            // generation each of them wrote. Found by review.
            applying.locked().prune(revision);

            // Before the projection and the first pass, because neither sees a hidden name.
            self.settle_taken(&generation);

            // A thaw that the generation commits goes into the journal before anything reads the
            // journal, the watcher pass and the replay included. The thaws went in before the scan
            // and the rows of the changes of records, above. They are tried again here all the
            // same: a thaw in the journal is left alone, so a second try changes nothing, and a
            // read of the generation that failed before does not skip the append. Review found the
            // second try skipped.
            recovered
                .thawed
                .extend(self.finish_thaws(&generation, &bars));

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
                    revision = revision.value(),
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
    pub fn verified_current(&self) -> Result<Option<Revision>, CommandError> {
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
    pub fn verified_revisions(&self) -> Result<Vec<Revision>, CommandError> {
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
    pub fn recorded_files(&self, revision: Revision) -> Result<Option<Vec<PathBuf>>, CommandError> {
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
    fn recorded_generation(
        &self,
        revision: Revision,
    ) -> Result<Option<ConfigGeneration>, CommandError> {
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
    pub fn record_identity(&self, revision: Revision) -> Result<Option<[u8; 32]>, CommandError> {
        match self.zones().viewed_identity(revision) {
            Some(identity) => Ok(Some(identity)),
            None => self.recorded_identity(revision),
        }
    }

    /// What names the record of `revision`, read from the ledger ([`ConfigManager::record_identity`]).
    pub(super) fn recorded_identity(
        &self,
        revision: Revision,
    ) -> Result<Option<[u8; 32]>, CommandError> {
        Ok(self
            .recorded_with_bytes(revision)?
            .map(|(generation, bytes)| generation.identity(&bytes)))
    }

    /// The record of `revision` and its bytes in the ledger, as
    /// [`ConfigManager::recorded_generation`] reads it.
    fn recorded_with_bytes(
        &self,
        revision: Revision,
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
        let directory = self.generations.directory(Revision::new(to));
        let refused = |problem: String| {
            CommandError::Invalid(ConfigError::invalid(&directory, "payload", problem))
        };
        let row = self.control.by_revision(Revision::new(to))?;
        if row.as_ref().is_some_and(|row| self.row_failed(row)) {
            return Err(CommandError::Invalid(failed_refusal(Revision::new(to))));
        }
        let record = match row {
            Some(row) => Self::record_in(Revision::new(to), row)?,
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

    /// The record that `row` holds, where it reads and names `revision`, with its bytes
    /// ([`ConfigManager::recorded_generation`]).
    pub(in crate::command) fn record_in(
        revision: Revision,
        row: Recorded,
    ) -> Result<Option<(ConfigGeneration, Vec<u8>)>, CommandError> {
        let Some(bytes) = row.generation else {
            return Ok(None);
        };
        let generation = ConfigGeneration::from_bytes(&bytes)?;
        if generation.revision != revision {
            tracing::error!(
                revision = revision.value(),
                recorded = generation.revision.value(),
                "the record of a revision names a different one, so it says nothing \
                 about that revision"
            );
            return Ok(None);
        }
        Ok(Some((generation, bytes)))
    }
}

impl crate::command::Locked<'_> {
    /// Delete the old generations, keeping the count and the parent chain of the
    /// revision that is running.
    ///
    /// Nothing here fails the caller. The pointer has moved and the change is
    /// running, so a directory that was not deleted costs kilobytes and the next
    /// change tries again. Every way of not knowing what to keep ends the same way,
    /// which is that nothing is deleted this time.
    ///
    /// A backup beside the server holds `prune.lock` shared from its first look at the state root
    /// to its end, and reads the revisions that it found then. So the delete takes that lock with
    /// no wait, and skips this time where another holds it: the next change deletes them. A lock
    /// file that no start made is held by no backup, and only that answer lets the delete go on
    /// with no lock.
    fn prune(&self, active: Revision) {
        let _held = match state::prune_lock::PruneLock::try_take_if_made(&self.roots.state.path) {
            Ok(state::prune_lock::Taken::Held(held)) => Some(held),
            Ok(state::prune_lock::Taken::Busy) => {
                tracing::info!(
                    "prune.lock is busy, so no old generation was deleted; the next change \
                     deletes them"
                );
                return;
            }
            Ok(state::prune_lock::Taken::Missing) => None,
            Err(error) => {
                tracing::warn!(%error, "could not take prune.lock, so no old generation was deleted");
                return;
            }
        };
        self.prune_chain(active);
    }

    /// The delete of [`Locked::prune`], for a caller that holds `prune.lock` exclusive
    /// already, or that found it missing: each generation but `active`, its chain of [`KEEP`] and
    /// those that a change of signed zones needs ([`Locked::decided_revisions`]).
    /// It only warns, as the prune does.
    fn prune_chain(&self, active: Revision) {
        let decided = match self.decided_revisions() {
            Ok(decided) => decided,
            Err(problem) => {
                tracing::warn!(
                    problem,
                    "nothing says which generations a change of signed zones needs, so no old \
                     generation was deleted"
                );
                return;
            }
        };
        match self.ancestors(active) {
            Ok(Chain::Whole(mut ancestors)) => {
                ancestors.extend(decided);
                if let Err(error) = self.generations.prune(&ancestors) {
                    tracing::warn!(%error, "could not delete the old generations");
                }
            }
            Ok(Chain::Broken) => tracing::warn!(
                revision = active.value(),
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
}

impl ConfigManager {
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
    fn ancestors(&self, active: Revision) -> Result<Chain, CommandError> {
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
}

impl crate::command::Locked<'_> {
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
        let new = settings::cross_file::Judged::New;
        let checked = validate(&files, &self.roots, generation.revision, new, &self.rows())?;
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
        // Before the flip, because a pointer that moved cannot be refused any more.
        let named = generation.parent_revision.is_some();
        let before = signing::guard::Parent::of(named, parent.as_ref());
        match self.guard_signing(before, &checked.zones, &files, (&generation.thaws, None)) {
            Ok(found) if found.is_untouched() => {}
            Ok(_) => {
                tracing::warn!(
                    command = command.id.as_str(),
                    "a staged revision changes a signed zone, and no decision followed it"
                );
                return Ok(Finished::Undecided);
            }
            Err(signing::guard::GuardRefused::ServedSigned(error)) => {
                tracing::warn!(
                    command = %command.id,
                    reason = %error.logged(),
                    "a staged revision ends the signing of a zone, and no decision followed it"
                );
                return Ok(Finished::Undecided);
            }
            // It did not say that the revision needed a decision, so its files stay.
            Err(signing::guard::GuardRefused::Other(error)) => return Err(error),
        }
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
            catalogs: generation.catalogs.clone(),
        };
        let (snapshot, replay) =
            self.replay_for_generation(checked, &marks, &changed, Run::Save)?;
        // The room of the set, which a build before this check never counted for a staged
        // revision. The recovery only warns, so a start never fails on it.
        let unchanged = |zone: &zone::ZoneId| !changed(zone);
        self.check_generation_room(
            zone_files::room::Check::Recovery,
            (&files, &marks),
            (&snapshot, &replay),
            (parent.as_ref(), &unchanged),
        )?;
        if let Some(preflight) = &self.preflight
            && let Err(problem) = preflight.preflight_for(&snapshot, &command.id)
        {
            return Ok(Finished::Unservable(problem.to_string()));
        }
        // A member that a sync makes fresh takes no copy. The sync deleted the copy before the
        // row said `staged`, but the revision before can have run on since and installed one
        // again, so the start deletes it again before the flip. A start that the flip outlives
        // finds the pointer on the revision, and deletes nothing more.
        if catalog_sync::is_sync_summary(&command.summary) {
            self.staged_fresh_removed(
                generation.parent_revision.map(Revision::value),
                &files,
                &snapshot,
            )?;
        }

        self.generations.activate(staged)?;
        hooks::crash_before_in_tests(hooks::CrashBefore::Finished);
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
    Whole(BTreeSet<Revision>),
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
    /// It changes a signed zone, and the store holds no decision of it.
    Undecided,
    /// This machine cannot serve it now, and it carries the reason.
    Unservable(String),
    /// It does not run, and the key file that it prepared did not go yet.
    Waits,
}

/// The text of `records.zone` that each bumped thaw of `generation` replaced, and each serial that
/// its serve gate moved in a text replaced, by its path (`ThawRecord::bumped_from`,
/// `MoveRecord::replaced`). That text in the config root is the edit that the thaw or the move
/// took, and the projection writes the generation's text over it with no copy. The binding is
/// one-shot: it holds only while `record`, what this server last wrote, does not hold the text of
/// the generation for that path. Once it does, the old text that comes back is an edit again.
/// Without a record the binding holds. A path can bind more than one text: a zone moved again while
/// the projection of its earlier move has not landed binds the edit of each.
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
            let path = Path::new(crate::ZONES_DIR)
                .join(zone)
                .join(settings::zones::RECORDS);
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
    /// move again binds it beside its own. With no record to read, each such move.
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
                let path = Path::new(crate::ZONES_DIR)
                    .join(&ancestor.zone)
                    .join(settings::zones::RECORDS);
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
        revision: Revision,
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
                .and_then(|contents| self.write_back(&path, &contents, Some(&bytes)));
            match written {
                Ok(taken) => {
                    tracing::info!(
                        file = %path.display(),
                        "wrote the serial of a bumped thaw or a moved serial over the edit that \
                         it took"
                    );
                    if let Some(error) = taken.unkept {
                        tracing::error!(
                            file = %path.display(),
                            %error,
                            "a save that this write took away has no copy"
                        );
                    }
                }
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

/// A build without the hooks of the applier has their fallbacks, which give what the applier does
/// alone: no crash, no step between the commands of a pass, no fault of a projection or of a read
/// of the ledger, the place of the telemetry store that `node.toml` asks for, the state file that
/// a start made, the time and the batch of the seed as they are, and the limit of [`MAX_FILES`].
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    use std::path::Path;

    use settings::error::ConfigError;
    use state::StoreError;
    use tadoru_core::query_log_settings::{Room, Storage};

    use super::CommandError;
    use crate::generation::FileSet;

    /// A manager holds nothing for the hooks.
    pub(super) struct Held;

    #[inline(always)]
    pub(super) fn held() -> Held {
        Held
    }

    #[inline(always)]
    pub(super) fn older_build(_: &Held) -> bool {
        false
    }

    #[inline(always)]
    pub(super) fn dry_judge_refuses(_: &Held, _: super::Run) -> Result<(), CommandError> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn place_of_node(_: &Held, _: &FileSet) -> Option<(Storage, Room)> {
        None
    }

    #[inline(always)]
    pub(super) fn place_read(_: &Held, _: &[u8]) -> Option<Option<(Storage, Room)>> {
        None
    }

    /// The points of a crash of the real module, each a point that does nothing here.
    pub(super) enum CrashBefore {
        Record,
        Changes,
        Judge,
        Stage,
        Mark,
        Rows,
        Flip,
        UnmovedWarning,
        Projection,
        Finished,
    }

    #[inline(always)]
    pub(super) fn crash_before(_: CrashBefore) {}

    #[inline(always)]
    pub(super) fn crash_before_in_tests(_: CrashBefore) {}

    #[inline(always)]
    pub(super) fn gate_read(_: &Path) {}

    #[inline(always)]
    pub(super) fn after_the_gate(_: &super::downgrade::Built) {}

    #[inline(always)]
    pub(super) fn before_command(_: usize, _: super::applying::Locked<'_>) {}

    #[inline(always)]
    pub(super) fn after_command(_: usize) {}

    #[inline(always)]
    pub(super) fn projection_fails(_: &Path) -> Option<ConfigError> {
        None
    }

    #[inline(always)]
    pub(super) fn record_commands_fail() -> Option<StoreError> {
        None
    }

    #[inline(always)]
    pub(super) fn finished_later() -> i64 {
        0
    }

    #[inline(always)]
    pub(super) fn state_file_of_a_test(_: &Path) -> Result<(), CommandError> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn seed_batch(batch: usize) -> usize {
        batch
    }

    #[inline(always)]
    pub(super) fn as_an_older_build() -> bool {
        false
    }

    #[inline(always)]
    pub(super) fn max_files() -> usize {
        super::MAX_FILES
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tsig_uses_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod catalog_key_warnings_tests;

/// What projecting a generation into the config root did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Projected {
    /// Files written, because what was there was not what is running.
    pub written: Vec<PathBuf>,
    /// Files removed, because the generation does not have them.
    pub removed: Vec<PathBuf>,
    /// Files somebody edited that a startup projection, or the projection of
    /// a pass of the watcher, left alone, for the reconcile to turn into
    /// commands.
    pub left: Vec<PathBuf>,
    /// Edits that were about to be lost, and where the copy went.
    ///
    /// An editor holds no lock, so somebody who saves at the moment a command is applied has their
    /// save overwritten by the projection that follows. This race loses data; what it does not have
    /// to lose is the text, so it is kept and the log says where.
    ///
    /// A save that lands after the look and before the write counts too: the write and the removal
    /// keep the file that they really took away ([`ConfigManager::write_back`]). Two windows stay
    /// open. An editor that opened the file before can write into it after the server let it go. And
    /// a disk that cannot exchange two names loses a save between the last look and the rename.
    /// `tadoru config edit` is the path that takes the lock.
    pub rescued: Vec<(PathBuf, PathBuf)>,
    /// Files of the generation that are not what its manifest records, with the summary of why,
    /// which nothing was written for ([`read_recorded`]). The summary is what a log line shows.
    pub damaged: Vec<(PathBuf, settings::error::Logged)>,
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

    /// What the projection does with an edit of `path`, where `asked` is the rule of its caller. A
    /// command of a pass of the watcher overwrites an edit of its own files alone. Any other edit
    /// is a save that came after the walk of the pass, which the next pass takes, or a file that is
    /// not text and that no source names, which every pass leaves.
    ///
    /// `recording` says whether there is a record of what this server wrote. Without one, `asked`
    /// holds for every file: nothing tells a save from a write of this server, and a file left
    /// here keeps the record from being built again, so each later pass would judge nothing.
    fn overwrite_of(&self, path: &Path, asked: Overwrite, recording: bool) -> Overwrite {
        match self.files {
            Some(_) if recording && !self.owns(path) => Overwrite::NotEdits,
            _ => asked,
        }
    }

    /// Whether `path` is a file of this command of a pass. The pass made the command because the
    /// file did not hold what this server last wrote there. So where the file holds that now and
    /// differs from the revision, a person changed it again, and it is an edit.
    fn owns(&self, path: &Path) -> bool {
        self.files
            .and_then(|files| files.0.get(path))
            .is_some_and(|places| places.contains(&self.at))
    }
}

/// What a projection does about a file somebody edited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overwrite {
    /// Write it, keeping a copy of what was there. This is what follows a command: the command is
    /// newer than the edit and wins, and that race loses data. What it does not have to lose is the
    /// text. A command of a pass of the watcher does so for its own files alone
    /// ([`Carried::overwrite_of`]).
    Edits,
    /// Leave it, and write only files that nobody edited.
    ///
    /// This is startup. An edit made while the server was stopped is a change the watcher is about
    /// to import, and overwriting it first would throw away a save that the reconcile of the file
    /// watcher promises to pick up. Found by review: recovery projected over it unconditionally.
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
                .map_err(|error| ConfigError::unreadable(&root.join(crate::ZONES_DIR), &error))?;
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
    /// A crash part-way leaves the two out of step, and the reconcile of the file watcher finishes
    /// it. Running it again is safe: it compares before it writes, so a second run over a finished
    /// projection does nothing.
    fn project(
        &self,
        generation: &ConfigGeneration,
        overwrite: Overwrite,
    ) -> Result<Projected, ConfigError> {
        self.project_carrying(generation, overwrite, Carried::NONE)
    }

    /// [`ConfigManager::project`], which leaves each file that `carried` holds: a file that another
    /// command of the same pass of the watcher carries. That command decides it. Its own projection
    /// writes it where it applies, and a refusal keeps the text of the person, so a stop between
    /// the two commands loses no file of the pass. A file whose bytes are the generation's is still
    /// recorded. An edit of a file that no command of the pass carries stays too, whatever
    /// `overwrite` says, while there is a record to judge it by ([`Carried::overwrite_of`]).
    fn project_carrying(
        &self,
        generation: &ConfigGeneration,
        overwrite: Overwrite,
        carried: Carried<'_>,
    ) -> Result<Projected, ConfigError> {
        if let Some(error) = hooks::projection_fails(&self.roots.config.path) {
            return Err(error);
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
        // With no record, a missing file is somebody's deletion where the revision before held it,
        // and one that this generation adds where it did not. `None` is a revision that does not
        // read, and every missing file then counts as a deletion, which costs an empty copy.
        let before: Option<BTreeSet<PathBuf>> = match generation.parent_revision {
            Some(parent) if !recording => {
                self.recorded_generation(parent)
                    .ok()
                    .flatten()
                    .map(|before| {
                        before
                            .manifest
                            .into_iter()
                            .map(|entry| entry.path)
                            .collect()
                    })
            }
            _ => Some(BTreeSet::new()),
        };
        let held_before = |path: &Path| before.as_ref().is_none_or(|before| before.contains(path));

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
        // On a disk that ignores case, the old name of a file that was renamed in case alone still
        // finds the file. Its entry goes, or a rename back to it reads as this server's own text,
        // and the removal of the new name then takes the file with it. Before the rest, because a
        // step that fails leaves the record as it is by then.
        // The record of a file of a frozen zone stays, as the file does, until the thaw.
        let renamed: Vec<PathBuf> = written
            .paths()
            .filter(|path| renamed_in_case(root, path, &digests) && waiting.waits(path).is_none())
            .map(|path| path.to_path_buf())
            .collect();
        if recording && !renamed.is_empty() {
            for path in renamed {
                written.remove(&path);
            }
            written.write(state)?;
        }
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
            let never = recording && existing.is_none() && written.matches(&entry.path, None);
            if waiting.waits_in_root(&entry.path, never) {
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
            let edited = !replaced
                && (carried.owns(&entry.path)
                    || !written.matches(&entry.path, existing.as_deref())
                    || (existing.is_none() && held_before(&entry.path)));
            // An edit of a signed zone waits for the clock, whatever asked for the projection.
            if edited
                && (carried.overwrite_of(&entry.path, overwrite, recording) == Overwrite::NotEdits
                    || self.waits_for_clock(&entry.path))
            {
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

            let kept = match edited {
                true => Some(self.rescue(&entry.path, existing.as_deref().unwrap_or_default())?),
                false => None,
            };

            // Through held directories, so a directory swapped for a link between the read above
            // and this write takes nothing out of the config root. The mode it already has,
            // narrowed to 0640, the mode of a config file, rather than 0640 outright. A file
            // somebody made 0600 stays 0600: a rewrite keeps a narrower mode, and writing 0640
            // over one widens it. Found by review.
            let late = match self.write_back(&entry.path, &contents, existing.as_deref()) {
                Ok(late) => late,
                Err(error) => {
                    taken::copied_for_nothing(&entry.path, kept);
                    return Err(error);
                }
            };
            // Said once the write happened, or the line names a write that failed.
            if let Some(kept) = kept {
                tracing::warn!(
                    file = %entry.path.display(),
                    copy = %kept.display(),
                    "an edit was overwritten by the configuration that is running; \
                     the text is kept"
                );
                projected.rescued.push((entry.path.clone(), kept));
            }
            for copy in late.copies {
                projected.rescued.push((entry.path.clone(), copy));
            }

            // Recorded as each file lands, not once at the end. A projection
            // that stops half way has written half the files, and the record
            // has to say which half, or the next start cannot tell them from
            // somebody's edits.
            // Also where the save that it took has no copy: without its entry, a deletion of the
            // file by hand reads as a write that this server did not finish.
            let mut recorded = Ok(());
            if recording {
                written.set(&entry.path, &contents);
                recorded = written.write(state);
            }
            if !recording {
                rebuilt.set(&entry.path, &contents);
            }
            taken::ended(late.unkept, recorded)?;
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
                .map_err(|error| ConfigError::unreadable(&root.join(crate::ZONES_DIR), &error))?;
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
            let mut kept = None;
            if carried.owns(&path) || !written.matches(&path, Some(&contents)) {
                if carried.overwrite_of(&path, overwrite, recording) == Overwrite::NotEdits
                    || self.waits_for_clock(&path)
                {
                    projected.left.push(path);
                    continue;
                }
                kept = Some(self.rescue(&path, &contents)?);
            }

            let late = match self.take_away(&path, &contents) {
                Ok(late) => late,
                Err(error) => {
                    taken::copied_for_nothing(&path, kept);
                    return Err(error);
                }
            };
            if let Some(kept) = kept {
                tracing::warn!(
                    file = %path.display(),
                    copy = %kept.display(),
                    "an edit was removed by the configuration that is running; \
                     the text is kept"
                );
                projected.rescued.push((path.clone(), kept));
            }
            for copy in late.copies {
                projected.rescued.push((path.clone(), copy));
            }
            let mut recorded = Ok(());
            if recording {
                written.remove(&path);
                recorded = written.write(state);
            }
            taken::ended(late.unkept, recorded)?;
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
                // A path that cannot be looked at keeps its record, which forgets nothing. A file
                // can also be renamed in case alone while this projection runs.
                !wanted.contains(path)
                    && (!crate::walk::there_below(root, path).unwrap_or(true)
                        || renamed_in_case(root, path, &digests))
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

        // There was no record to add to, and now there is something honest to write. Nothing was
        // left behind, so every file in the config root holds what the generation holds, and a
        // record saying so guesses at nothing. This is what ends the refusal in the file watcher:
        // the pass judges nothing while the record cannot be trusted, and one command through this
        // path puts the two in step and rebuilds it. A damaged file was not written either, so the
        // config root does not hold it, and a record built then would name bytes nobody wrote.
        // Found by review.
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

/// Whether `path`, which this server recorded and the running generation does not hold, is the old
/// name of a file that was renamed in ASCII case alone: the generation holds the same path in
/// another case, and no entry of the disk has the name of `path` any more. A file that is still
/// there under its own name is no such one, and neither is a path that cannot be looked at.
fn renamed_in_case(
    root: &std::path::Path,
    path: &std::path::Path,
    held: &crate::generation::Digests,
) -> bool {
    !held.contains_key(path)
        && held
            .keys()
            .any(|other| other.as_os_str().eq_ignore_ascii_case(path))
        && !crate::walk::named_below(root, path).unwrap_or(true)
}

/// Keep a copy of `contents`, the edit at `path` of the config root, in `overwritten` of the
/// state root `state`, and answer the path of the copy.
///
/// The state root survives a restart, an upgrade and a reboot, and no backup carries `overwritten`
/// and no restore sweeps it, so a copy stays until somebody deletes it. Through held directories:
/// the state root opens once and refuses a link at its own name, as every root does, and
/// `overwritten` opens below it and refuses a link. The state root is flushed after that, and a
/// flush that fails is a refusal, so a directory just made, by this writer or another, is durable
/// before the copy counts. The name is the path flattened, with `/` and `\` each as `_`, so
/// `zones/home-arpa/records.zone` needs no tree of its own, with `.1` and up for a later copy of
/// the same file, or of another that flattens to the same name. A copy never replaces a name, so
/// two writers keep two copies. The directory is looked at again once the copy is there, so the
/// answer names where the copy is.
fn keep_copy(
    state: &std::path::Path,
    path: &std::path::Path,
    contents: &[u8],
    copies: usize,
) -> Result<PathBuf, ConfigError> {
    keep_copy_or(state, path, contents, copies, STAYS)
}

/// [`keep_copy`], where a refusal says with `then` what follows for the text.
fn keep_copy_or(
    state: &std::path::Path,
    path: &std::path::Path,
    contents: &[u8],
    copies: usize,
    then: &str,
) -> Result<PathBuf, ConfigError> {
    let in_state = |refused| in_state(refused, then);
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
                "holds {copies} copies of {flat} already, {then}. Move the old copies away first"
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
/// undoes the change whose projection this was.
const STAYS: &str = "so no copy of the edit can be kept. The edit stays in its file, and the next \
                     pass takes it for a new change, which undoes the change that was being \
                     written. Fix this, and send that change again";

/// What a copy of an edit says about a step of the state root that it will not use. Every reason
/// says what follows, `then`: for an edit that was looked at, [`STAYS`].
fn in_state(refused: crate::walk::Refused, then: &str) -> ConfigError {
    use crate::walk::Refused;
    const SETTING: &str = "copies of overwritten edits";
    match refused {
        Refused::Link(path) => ConfigError::invalid(
            &path,
            SETTING,
            format!("is a symbolic link, and a copy is kept in the state root itself, {then}"),
        ),
        Refused::NotDirectory(path) => {
            ConfigError::invalid(&path, SETTING, format!("is not a directory, {then}"))
        }
        Refused::Missing(path) => {
            ConfigError::invalid(&path, SETTING, format!("is not there, {then}"))
        }
        other => {
            let said = other.into_config(SETTING);
            ConfigError::invalid(&said.file, SETTING, format!("{}, {then}", said.problem))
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
