//! The configuration manager: where configuration lives, what it says, and the one write path
//! that changes it.
//!
//! This crate holds:
//!
//! - the two storage roots, the file set, and the reading and checking of each file;
//! - the generations, `projected.toml`, the lists that the watcher owes, and the watcher;
//! - the snapshot that the server runs, which is `live::Snapshot`;
//! - the command applier, which writes the config root and, until the writers move into
//!   `zone-store`, also the journal of each zone and the serial witness.
//!
//! It knows nothing about DNS: the types it produces are handed to whoever needs them.
//!
//! Some of what it once held lives in other crates now. `zone-store` holds the files of the zones
//! in the state root: the journals, the learned stubs and the zone clock. `file-io` holds the
//! write that no reader sees half of. `cert-files` reads the trust store and a PKCS #12 file.
//! `tasks` holds the tasks that run beside the server, such as the updates, the prune of records
//! and the cut of the write-ahead log of the account store. `tadoru-core` holds shared types such as the
//! revision and the words of an ACME record. `zone-store` never depends on this crate.

pub(crate) mod atomic;
pub mod blocking;
pub mod catalog;
pub mod certificate;
pub mod changes;
pub mod check;
pub mod clients;
pub mod command;
pub mod cross_file;
pub mod defaults;
pub(crate) mod edit;
pub mod error;
pub(crate) mod file_set;
pub mod gate;
pub mod generation;
pub mod grants;
pub mod list_import;
pub mod live;
pub mod logging;
pub mod node;
pub mod notify;
pub mod patterns;
pub mod projected;
pub mod raw;
pub(crate) mod read;
pub mod roots;
pub mod rules;
pub mod serial_number;
pub mod server;
pub(crate) mod skipped;
pub mod telemetry;
pub mod toml_text;
pub mod transfer;
pub mod tsig_uses;
mod walk;
pub mod watcher;
pub mod zone_defaults;
pub mod zone_import;
pub mod zone_root;
pub mod zonemd_check;
pub mod zones;
// How far a step raises the resident memory, for the tests that bound what a reader holds. The
// harness lives with the memory tests of `zone`, which `config` depends on.
#[cfg(all(test, target_os = "linux"))]
#[path = "../../zone/tests/support/peak.rs"]
mod peak;

use std::path::Path;

use tadoru_core::Routes;

// The two modes of a file, which `zone-store` holds. Every other item of it is named as
// `zone_store::` where it is used.
use zone_store::{CONFIG_FILE_MODE, DIRECTORY_MODE};

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use blocking::without_list_path_refusals;
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use command::admit_any_count_for_tests;
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use command::crash_next_stage_for_tests;
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use command::fail_journal_step_for_tests;
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use command::fail_next_thaw_append_for_tests;
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub use command::older_build_for_tests;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use command::secondary_catalogs_for_tests;
pub use command::{
    Against, Applied, CheckedChange, Checkpointed, Command, CommandError, CommandOutcome,
    ConfigManager, Cut, CutDecision, DifferenceLists, DryRun, Freeze, Gone, Granting,
    HandCheckpoint, JournalCommandError, JournalCount, MachineRefusal, MoveOutcome, NextStart,
    Overwrite, Payload, Projected, RecordTag, Remake, RemakeDecision, Replayed, SkippedFiles,
    Stated, StatedFlagsError, Statement, StatementDecision, StatementMade, StoppedCheckpoint,
    StoppedHandle, StubAtRestore, Thaw, ThawSerial, UnjudgedStub, UpdateDone, UpdateFailed,
    UpdatesWaiting, WitnessAccepted, WitnessCommandDone, WitnessCommandError, WitnessHandle,
    WitnessListing, ZoneState, ZonesHandle, check_set_names, command_id, command_id_against,
    command_id_for_key, command_settle_line, edit_text, holds_record, open_started, record_tag_of,
    skipped_record_refusal, snapshot_in, stated_from_flags, statement_finished_line, witness_list,
};
pub use command::{
    ClockBlock, ExpiryOutcome, PassedOver, SweepCheck, SweepFinished, SweepRecorded,
};
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use command::{
    hold_applier_for_tests, hold_witness_for_tests, limit_files_for_tests, note_due_for_tests,
    publish_view_for_tests, set_checkpoint_limits_for_tests, take_local_roots_for_tests,
    uncheck_hand_edits_for_tests,
};
// The change of the kind of a zone, which the routes of the API send.
pub use command::convert::{
    ConvertLists, ConvertZone, NoPair, Source as ConvertSource, Target, convert_lists,
    convert_source,
};
// The sync of a secondary catalog zone, which the task of a secondary calls.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub use command::catalog_sync::fail_next_activation_for_tests;
pub use command::catalog_sync::{
    PlanRead, Ran, SyncClock, SyncEnded, SyncRows, SyncSeen, SyncTry, Synced, Unplanned,
};
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use command::catalog_sync::{
    fail_catalog_reads_for_tests, refuse_catalog_syncs_for_tests, seed_witness_rows_for_tests,
};
// The deletion of the files of a copy, which the task of a secondary calls.
pub use command::copies::CopyFiles;
// The load and the check that the refresh task of a secondary asks for.
pub use command::copies::{AskHolds, CheckAsk, CopyAsk, SecondaryBook};
// The load, the check and the state of the copy of a local root, which the task of a local root
// and the slot of the resolver read.
pub use command::copies::root::{
    HeldRoot, LocalRootState, RootAside, RootCheck, RootGeneration, RootLoad, RootLoaded, RootUse,
};
// The load of the copy of a secondary zone, which the task of a secondary calls.
pub use command::copies::{
    CheckDone, CheckRefused, Committed, CopyExpired, CopyGone, CopyLoad, CopyLoaded, CopyTransfer,
    HeldCopy, LoadRefused, STOP_EXPIRED, STOP_SETTINGS_UNREAD, STOP_WITNESS_BEHIND, StartCheck,
};
pub use command::{
    DryCopies, FrozenPastRestore, RestoreJudgment, RestoreOutcome, RestoredRow, RunningKind,
    WitnessHereKind, WitnessPreflight, WitnessRestore, WitnessRestoreError, WitnessRestoreRefused,
    WitnessRestored, decided_here, frozen_past_restore, restore_holds_witness, restore_judgments,
    restore_settle_line,
};
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use command::{WitnessCommandStop, stop_next_witness_command_for_tests};
pub use cross_file::KeptOnion;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use cross_file::take_onion_as_an_older_build_for_tests;
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use node::without_whole_family_refusal;
// Re-exported so a caller that builds a command does not need `tadoru-core`
// for one enum. There stays one definition of it.
pub use blocking::Blocking;
pub use certificate::{Acme, AcmeChallenge, AcmeSettings, CertificateSource, ChallengeKind};
pub use defaults::ConfigFile;
pub use error::{ConfigError, Rule};
pub use generation::{ConfigGeneration, FileEntry, Generations, Ownership, Scope, Staged};
pub use live::{Live, Snapshot, Unserved};
pub use logging::{LogFormat, LogLevel};
pub use node::{Node, TlsFiles, Workers};
pub use roots::{Bootstrap, Decided, RootArgs, Roots, Source};
pub use tadoru_core::Clients;
pub use tadoru_core::{ChangeOrigin, CommandId, Forwarder};
// The state root's owner, re-exported so a caller that claims it does not need
// `state` for one type.
pub use server::{Ipv6, Minimization, RatePrefix, Resolving, Server, Sha1};
pub use state::Owner;

/// How large one configuration file may be.
///
/// A configuration file is text somebody edits. `blocking.toml` is the one that can hold thousands
/// of entries, and 10,000 allow entries with their notes is under a megabyte. Four mebibytes is
/// room for that and a bound on what every generation check has to parse. It is the bound for the
/// first file that could reach it.
///
/// The whole set has its own bound, which is larger. One file could be all of it before this. A
/// master file of a zone has a bound of its own, [`MAX_ZONE_FILE_BYTES`], and so has a file
/// under `blocklists/`, [`MAX_LIST_FILE_BYTES`].
pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// How large one master file of a zone may be: a `*.zone` file under `zones/`.
///
/// Room for 100,000 records with their comments, which is the record limit of one zone.
/// A zone from another server arrives as one file,
/// so the bound of every other configuration file is too small for it.
pub const MAX_ZONE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// How large one list file under `blocklists/` of the config root may be: the file of a
/// `[[source]]` with a `path`, such as an uploaded list.
///
/// The bound of a master file of a zone. A list holds about 25 octets a name, so this is about
/// 600,000 names. A larger published list stays a source with a `url`. A list file at another
/// place keeps [`MAX_FILE_BYTES`].
pub const MAX_LIST_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// The directory of the config root that holds the list files of the sources.
const LIST_DIR: &str = "blocklists";

/// Whether the file at `relative`, a path inside the config root, is a list file: a file at any
/// depth under `blocklists/`, named by plain parts alone. A path that starts with `.`, that holds
/// `..`, or that spells the directory in another case is not one, so it keeps the smaller bound
/// of every other file.
pub(crate) fn is_list_file(relative: &std::path::Path) -> bool {
    let mut parts = relative.components();
    matches!(parts.next(), Some(std::path::Component::Normal(first)) if first == LIST_DIR)
        && parts.next().is_some()
        && relative
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
}

/// How large the file at `relative`, a path inside the config root, may be. A file of a zone has
/// the bound of its part, a list file [`MAX_LIST_FILE_BYTES`], and every other file
/// [`MAX_FILE_BYTES`].
pub fn max_bytes_of(relative: &std::path::Path) -> u64 {
    match zones::placement_of(relative) {
        Ok(zones::Placement::Part(_, part)) => part.max_bytes(),
        _ if is_list_file(relative) => MAX_LIST_FILE_BYTES,
        _ => MAX_FILE_BYTES,
    }
}

/// The words that name the bound of the file at `relative` in a refusal.
fn kind_of_file(relative: &std::path::Path) -> &'static str {
    if zones::is_zone_file(relative) {
        "one zone file"
    } else if is_list_file(relative) {
        "one list file"
    } else {
        "one configuration file"
    }
}

/// Make the roots, write any config file that is missing, and say what happened.
///
/// A **missing** file is written with its documented defaults. An **existing**
/// file is left exactly as it is, whatever is in it: replacing one that will not
/// parse would destroy what somebody wrote, and the loss would look like the
/// server working. Reading and validating happens afterwards, and says which
/// file and which line.
pub fn prepare(roots: &Roots) -> Result<Prepared, ConfigError> {
    make_roots(roots)?;
    write_missing_defaults(roots)
}

/// Make the three roots, and nothing else.
///
/// Separate from writing the default files because the two happen at different
/// moments. Everything needs the directories before it can do anything; the
/// files are only written when there is no configuration yet.
pub fn make_roots(roots: &Roots) -> Result<(), ConfigError> {
    create_root(&roots.config)?;
    create_root(&roots.state)?;
    create_root(&roots.runtime)?;
    Ok(())
}

/// Write any config file that is not there, with its documented defaults.
///
/// For a first boot, and for a first boot only. Once a generation is running, the generation is
/// what the configuration is, and a file that is missing from the config root is a **deletion
/// somebody made**, which the reconcile of the file watcher turns into a command. Writing it back
/// first would undo that deletion before anything could notice it. Found by review.
pub fn write_missing_defaults(roots: &Roots) -> Result<Prepared, ConfigError> {
    let mut written = Vec::new();
    for file in ConfigFile::ALL {
        let path = roots.config.path.join(file.name());
        if path.exists() {
            continue;
        }
        atomic::write(&path, file.default_text(), CONFIG_FILE_MODE)?;
        written.push(*file);
    }

    Ok(Prepared { written })
}

/// Read and validate every config file this server runs on.
///
/// Call it after [`prepare`], which is what makes the files exist. The first
/// failure stops the read: a server that starts on half a configuration is
/// worse than one that does not start, because the half it took is invisible.
///
/// The files are checked against each other after each one is read on its own
/// (`cross_file`). A group naming a source that is not there is a mistake no
/// single file can see, and the write path refuses it for the same reason.
///
/// This reads the config root. A start reads the generation instead, through
/// `Manager::snapshot_of`, because the generation is the truth and the root is a copy
/// of it.
pub fn load(roots: &Roots) -> Result<Config, ConfigError> {
    // Read before the rest, because the zones this server answers itself are part of the set and
    // `local_zones` is what says whether the reverse ones are in it. The four special names
    // are in it whatever the setting says.
    let server = Server::read_unrouted(&roots.config.path.join(server::FILE))?;
    // The node next, because the forwarders take the routes of its proxy settings, and the zones
    // need `local_zones` of the `Server` that they make.
    let node = Node::read(&roots.config.path.join(node::FILE))?;
    let server = cross_file::routed(server, node.routes(), cross_file::Judged::New)?;
    let parts = zone_root::parts_under(&roots.config.path)?;
    let (stubs, stub_rules) = zones::stubs_in(&roots.config.path, &parts, Some(server.forwards()))?;
    // The bounds of each secondary against `[zones]`, the one check of a secondary across files.
    zones::secondaries_in(&roots.config.path, &parts, server.zone_defaults())?;
    let built = zones::Catalogs::of(server.zone_defaults());
    let zones = zones::assemble(&roots.config.path, parts, server.local_zones(), &built)?;
    // Against each other here, and against the zones in the check across the files.
    let stubs = zone::Stubs::without_zones(stubs)
        .map_err(|error| zones::stub_set_refused(&roots.config.path, &error))?;
    cross_file::check_stubs(&roots.config.path, &server, &stubs)?;
    let config = Config {
        node,
        server,
        blocking: Blocking::read(&roots.config.path.join(blocking::FILE))?,
        clients: clients::read(&roots.config.path.join(clients::FILE))?,
        patterns: std::collections::BTreeMap::new(),
        zones: std::sync::Arc::new(zones),
        stubs: std::sync::Arc::new(stubs),
        stub_rules,
    };
    cross_file::check(
        &roots.config.path,
        &config.blocking,
        &config.clients,
        Some(&config.node),
        &config.server,
        &config.zones,
        &config.stubs,
    )?;
    let patterns = patterns::compile(&roots.config.path, &config.blocking, &config.clients)?;
    Ok(Config { patterns, ..config })
}

/// Whether this build checks a file of that name.
///
/// [`check_file`] passes a name it does not know, because the write path carries files
/// this crate does not read: a zone file belongs to the zone engine. A command line
/// asking "is this file valid?" needs the other answer, or a renamed copy reads as
/// valid when nothing looked at it. Found by review.
pub fn checks_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    matches!(
        name.as_str(),
        node::FILE | server::FILE | blocking::FILE | clients::FILE | zones::META
    )
}

/// The files this build checks, for a message that names them.
pub fn checked_files() -> [&'static str; 5] {
    [
        node::FILE,
        server::FILE,
        blocking::FILE,
        clients::FILE,
        zones::META,
    ]
}

/// Refuse a path, from the config root `root`, that a command cannot write: one that is not a plain
/// relative path, or whose name the walk of the config root skips (a name that starts with `.`, or
/// ends with `~` or `.tmp`, or `bootstrap.toml` at the top). The same rule the write path applies
/// first, called by `tadoru config apply` and `edit` so the refusal
/// comes before a revision number is spent on it.
pub fn check_file_name(path: &Path, root: &Path) -> Result<(), ConfigError> {
    generation::stays_inside(path)?;
    match watcher::skipped(path) {
        Some(skipped) => Err(command::skipped_name_refusal(root, path, skipped)),
        None => Ok(()),
    }
}

/// Check one config file's text, the way the write path checks it.
///
/// By the file's **name**, because that is what says how to read it. A file this
/// crate does not know is not this crate's to judge: a zone file belongs to the
/// zone engine, and a file no version knows about is somebody's note.
///
/// The same rule the write path applies, called by
/// the command line so a mistake is found before a revision number is spent on
/// it.
///
/// One file is all it sees, so the `cross_file` checks are not in it. A group naming a
/// source that `blocking.toml` does not define passes here and is refused by the write
/// path, which has both files.
///
/// A `.zone` file of a zone, by its path under `zones/`, meets the one check of its text that the
/// write path makes alone, `zone::Zone::check_new_text`: a backslash right before a line end, a
/// CRLF or an LF, at its first such line, and a backslash at the very end that escapes
/// nothing. The rest of a zone needs its pair and its other files. `tadoru config apply` runs this before its own test
/// of no change, so the same text again is refused too.
///
/// The routes of the forwarders of `server.toml` need `node.toml`, so they are left to the check of
/// the set too: an encrypted entry with no list of addresses reads as the named form, which the set
/// holds to a SOCKS5 route. [`check_file_routed`] judges them against the routes of a `node.toml`.
pub fn check_file(path: &Path, text: &str) -> Result<(), ConfigError> {
    check_file_as(
        path,
        text,
        Held::Active,
        cross_file::Routing::Deferred,
        cross_file::Judged::New,
    )
}

/// [`check_file`], with the forwarders of `server.toml` held to `routes`, the routes of the
/// `node.toml` that the file pairs with, such as that of the active generation where
/// `tadoru config apply` runs with the server stopped. [`routes_of_node`] reads them.
pub fn check_file_routed(path: &Path, text: &str, routes: &Routes) -> Result<(), ConfigError> {
    check_file_as(
        path,
        text,
        Held::Active,
        cross_file::Routing::Node(routes),
        cross_file::Judged::New,
    )
}

/// The routes of the outbound proxy in `text`, the text of a `node.toml` at `path`, or those of
/// the defaults where `text` is `None`, for a set with no `node.toml`. A text that does not read,
/// or that its check refuses, is an error, and never the routes of the defaults: a direct route
/// takes a QUIC forwarder and a split that a proxy refuses.
pub fn routes_of_node(text: Option<&str>, path: &Path) -> Result<Routes, ConfigError> {
    let Some(text) = text else {
        return Ok(Node::default().routes().clone());
    };
    let raw: raw::Node =
        toml::from_str(text).map_err(|error| ConfigError::unparsable(path, &error, text))?;
    Ok(Node::validate_held(raw, path, Held::Active)?
        .routes()
        .clone())
}

/// [`check_file`] for a file of the generation that a restore makes active, which is read as the
/// generation that runs. A forwarder of `server.toml` under `onion` with addresses, which a build
/// from before the refusal of a listed `onion` forwarder took, is not refused, and logs the warning
/// that a start logs for it. Every other check of the file runs, as in [`check_file`], and the
/// routes of the forwarders are left to [`check_set_of_running`], which holds them to the
/// `node.toml` of the same generation.
pub fn check_file_of_running(path: &Path, text: &str) -> Result<(), ConfigError> {
    check_file_as(
        path,
        text,
        Held::Active,
        cross_file::Routing::Deferred,
        cross_file::Judged::Running,
    )
}

/// [`check_file`] for a file of a generation of the history, which a rollback can make active
/// again. A list of proxies whose allow entries hold a whole family, every public address of it,
/// is not refused, in `api_trust`, `http_trust` or `proxy_protocol_from`: an older build
/// took such a list, and a rollback to that generation refuses it. A forwarder of `server.toml`
/// under `onion` with addresses is not refused either, for the same reason.
/// Every other check of the file runs, and the routes of the forwarders are left to
/// [`check_set_of_history`], which holds them to the `node.toml` of the same generation.
pub fn check_file_of_history(path: &Path, text: &str) -> Result<(), ConfigError> {
    check_file_as(
        path,
        text,
        Held::History,
        cross_file::Routing::Deferred,
        cross_file::Judged::History,
    )
}

fn check_file_as(
    path: &Path,
    text: &str,
    held: Held,
    routing: cross_file::Routing<'_>,
    judged: cross_file::Judged,
) -> Result<(), ConfigError> {
    if let Ok(zones::Placement::Part(id, part)) = zones::placement_of(path) {
        let file = match part {
            zones::Part::Records => Some(zones::RECORDS.to_owned()),
            zones::Part::Included(name) => Some(name),
            zones::Part::Meta => None,
        };
        if let Some(file) = file {
            return zone::Zone::check_new_text(&id, &file, text)
                .map_err(|error| zones::refused(path, &error));
        }
    }
    let name = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    match name.as_str() {
        node::FILE => {
            let raw: raw::Node = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(path, &error, text))?;
            Node::validate_held(raw, path, held)?;
        }
        server::FILE => {
            let raw: raw::Server = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(path, &error, text))?;
            Server::validate_routed(raw, path, routing, judged)?;
        }
        blocking::FILE => {
            let raw: raw::Blocking = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(path, &error, text))?;
            let blocking = Blocking::validate_held(raw, path, held)?;
            // And the one program the pattern rules of this file build. Every pattern of the
            // revision is in it, so its size is the limit this file can pass on its own, and the
            // groups of `clients.toml` change nothing about it. Without this, the command accepted
            // a file the write path then refused. Review found that.
            //
            // The write path builds the program after the cross-file checks, and this has no
            // cross-file check to run. So a file with a group nothing defines and a program over
            // the limit is refused here for the program and there for the group. Both refuse it.
            patterns::program(path, &blocking)?;
        }
        clients::FILE => {
            let raw: raw::Clients = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(path, &error, text))?;
            clients::validate(raw, path)?;
        }
        // What a zone is called, what kind it is, and who can update it. The records beside it are
        // not read here, because a zone is the pair and this call has one file. `zone_root::check_one`
        // takes the directory and reads both, which is what the command line uses. A zone turned
        // off is refused once its records read, which this call does not do.
        zones::META => {
            let raw: raw::Zone = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(path, &error, text))?;
            let checked = zones::validate_meta(&raw, path)?;
            zones::policy_of(&raw, path, checked.apex())?;
            zones::overrides_of(&raw, &checked, path)?;
        }
        _ => {}
    }
    Ok(())
}

/// Check a set of config files against each other, from their names and their text.
///
/// [`check_file`] has one file, so it cannot see a group naming a source that is not
/// there. A caller holding a whole set and no directory to read needs the other half, and
/// a restore is that caller: it checks the staged copy before it replaces anything.
///
/// A name this build does not know is skipped, the same as in [`check_file`]. A name the
/// set does not carry stands in as the default, the same as an absent file in [`load`].
/// `root` is only what a refusal names.
pub fn check_set(root: &Path, files: &[(&str, &str)]) -> Result<(), ConfigError> {
    check_set_as(root, files, Held::Active, cross_file::Judged::New).map(|_| ())
}

/// [`check_set`] for the generation that a restore makes active, which is read as the generation
/// that runs. A forwarder under `onion` with addresses, which a build from before the refusal of a
/// listed `onion` forwarder took, passes with the warning that a start logs for it, and the next
/// change that keeps it is refused. Every other check runs, as in [`check_set`], and a local root
/// and a secondary catalog zone are refused ([`zones::refuse_unserved_kind`]): the start after a
/// restore does not judge the kind. A catalog zone passes, as the judge of a revision takes it.
///
/// It gives each such entry, so the restore, which runs before any log is open, prints the
/// warning in its report.
pub fn check_set_of_running(
    root: &Path,
    files: &[(&str, &str)],
) -> Result<Vec<cross_file::KeptOnion>, ConfigError> {
    check_set_as(root, files, Held::Active, cross_file::Judged::Running)
}

/// [`check_set`] for a generation of the history, which a rollback can make active again. The
/// stub zones are checked against each other and against `server.toml`, and not against the zones
/// at their files: a stub can sit at a cut that an update added, which the journal holds and the
/// files of that generation do not. A rollback runs the whole check against the zones as they are
/// served at its time. Review found a restore refused
/// for such a generation of its history.
///
/// A `[[forward]]` can sit at such a cut too. So a forward below the name of a zone passes where
/// the files of the zone lack a cut at or above it, and one at the name of a zone is still
/// refused. Every other check of the zones runs on every zone at its files
/// ([`cross_file::check_history`]). A rollback to the generation can still refuse it, because the
/// archive of a restore carries no journal.
///
/// A list of proxies whose allow entries hold a whole family passes too, as in
/// [`check_file_of_history`], and a rollback refuses it.
///
/// The forwarders of its `server.toml` take their routes from the `node.toml` of the same set, so a
/// generation whose two files disagree is refused, as an active one is. A forwarder under `onion`
/// with addresses passes, which a build from before the refusal of a listed `onion` forwarder took,
/// and a rollback refuses it. So does a stub or a `[[forward]]` at or below a member of a secondary
/// catalog zone.
pub fn check_set_of_history(root: &Path, files: &[(&str, &str)]) -> Result<(), ConfigError> {
    check_set_as(root, files, Held::History, cross_file::Judged::History).map(|_| ())
}

/// Check that each `path` source of the `blocking.toml` of `files`, the whole set of the generation
/// that a restore makes active, names its file as the set does: the refusal of a file of the set in
/// another case, which the check of a generation applies. [`check_set`] has
/// the texts alone, so a restore runs this too, before it replaces anything. A generation of the
/// history needs no such check: a rollback to it refuses it. A `blocking.toml` that does not read
/// is refused by the other checks, so it passes here. `file` is what a refusal names.
pub fn check_list_paths(file: &Path, files: &file_set::FileSet) -> Result<(), ConfigError> {
    let Some(text) = files
        .get(Path::new(blocking::FILE))
        .and_then(|(bytes, _)| std::str::from_utf8(bytes).ok())
    else {
        return Ok(());
    };
    let Ok(raw) = toml::from_str::<raw::Blocking>(text) else {
        return Ok(());
    };
    Blocking::validate_held(raw, file, Held::History)?.record_list_digests(files, file)
}

/// Which generation of a set [`check_set_as`] and [`check_file_as`] check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Held {
    /// The generation that the caller makes active.
    Active,
    /// A generation of the history.
    History,
}

fn check_set_as(
    root: &Path,
    files: &[(&str, &str)],
    held: Held,
    judged: cross_file::Judged,
) -> Result<Vec<cross_file::KeptOnion>, ConfigError> {
    let mut kept = Vec::new();
    let mut blocking = Blocking::default();
    let mut clients = clients::Checked::default();
    let mut server = None;
    let mut node = Node::default();
    let mut zone_parts = std::collections::BTreeMap::new();
    for (name, text) in files {
        match *name {
            blocking::FILE => {
                let path = root.join(name);
                let raw: raw::Blocking = toml::from_str(text)
                    .map_err(|error| ConfigError::unparsable(&path, &error, text))?;
                blocking = Blocking::validate_held(raw, &path, held)?;
            }
            clients::FILE => clients = clients::from_text(text, &root.join(name))?,
            // For `local_zones`, which decides which zones the set holds, and for the routes of
            // its forwarders below. Every other setting in this file is checked by `check_file`,
            // one file at a time.
            server::FILE => {
                let path = root.join(name);
                let raw: raw::Server = toml::from_str(text)
                    .map_err(|error| ConfigError::unparsable(&path, &error, text))?;
                server = Some(Server::validate_unrouted(raw, &path)?);
            }
            // For its recursion lists and its listeners, which the check of an ANAME behind a
            // forward reads.
            node::FILE => {
                let path = root.join(name);
                let raw: raw::Node = toml::from_str(text)
                    .map_err(|error| ConfigError::unparsable(&path, &error, text))?;
                node = Node::validate_held(raw, &path, held)?;
            }
            // Every other name, because a zone is a path rather than a name and the two
            // files of one are found by where they are. A path under `zones/` that is
            // neither of them is refused there.
            _ => zones::collect(Path::new(name), text, &mut zone_parts)?,
        }
    }
    // The forwarders on the routes of the `node.toml` of this set, a generation of the history
    // too: its two files must agree with each other, as they did at its time.
    let server = match server {
        Some(server) => cross_file::routed_noting(server, node.routes(), judged, &mut kept)?,
        None => Server::default(),
    };
    // The zones of the set, built and dropped. A restore checks a staged copy rather than
    // publishing it, and what this is here for is the refusal: a master file that does not
    // read, or two zones with one name, must stop the restore rather than the start after it.
    // `local_zones` from the set rather than the default, so a restore checks the zone set the
    // start after it will build. Review found the hard-coded value: the two agree today, because
    // the built-in zones add no refusal of their own, but a check that reads the setting stays
    // right when that stops being true.
    // A generation of the history skips the check of the stubs and the forwards against the
    // members: a build from before the refusal took such a set.
    let forwards = (held == Held::Active).then_some(server.forwards());
    let (stubs, _) = zones::stubs_in(root, &zone_parts, forwards)?;
    // The secondaries of the set, with the bounds of their timers beside `[zones]`.
    zones::secondaries_in(root, &zone_parts, server.zone_defaults())?;
    let local_roots = zones::local_root_ids(&zone_parts);
    let secondary_catalogs = zones::secondary_catalog_ids(&zone_parts);
    // Built with no witness: a check of a set judges no serial, so the serial of a catalog zone
    // never decides a refusal.
    let built = zones::Catalogs::of(server.zone_defaults());
    let zones = zones::assemble(root, zone_parts, server.local_zones(), &built)?;
    // A local root or a secondary catalog zone in the set that a restore makes active is refused
    // here, before the restore replaces anything: this build does not serve either, and the start
    // after it does not judge the kind. A generation of the history keeps it, and the judge of a
    // rollback to it refuses it.
    if held == Held::Active {
        let ids: Vec<&zone::ZoneId> = local_roots.iter().collect();
        zones::refuse_unserved_kind(root, zones::LOCAL_ROOT, &ids)?;
        let ids: Vec<&zone::ZoneId> = secondary_catalogs.iter().collect();
        zones::refuse_unserved_kind(root, zones::SECONDARY_CATALOG, &ids)?;
    }
    let stubs =
        zone::Stubs::without_zones(stubs).map_err(|error| zones::stub_set_refused(root, &error))?;
    cross_file::check_stubs(root, &server, &stubs)?;
    // A generation of the history is judged at its time, so the rule of the ANAMEs that reads
    // `node.toml` is left out for it, as its stubs are, and a forward below the name of a zone
    // passes without a cut at its files (`cross_file::check_history`). The routes of its
    // forwarders were read above, with its own `node.toml`.
    match held {
        Held::Active => {
            cross_file::check(
                root,
                &blocking,
                &clients,
                Some(&node),
                &server,
                &zones,
                &stubs,
            )?;
        }
        Held::History => cross_file::check_history(root, &blocking, &clients, &server, &zones)?,
    }
    // The value is dropped, because a restore checks a staged copy rather than publishing it.
    // What the compile is here for is the refusal: a set the engine calls too large must stop
    // the restore rather than the start that follows it.
    patterns::compile(root, &blocking, &clients).map(|_| kept)
}

/// One setting's value, as the text a person or a script reads.
///
/// From the checked value rather than from the file, so a setting nobody wrote
/// prints the default the server is using rather than nothing. TOML syntax,
/// because that is what the reader would type back in.
pub fn setting_of(name: &str, text: &str, key: &str) -> Result<String, ConfigError> {
    Ok(match setting_value_of(name, text, key)? {
        Some(value) => toml_text(&value),
        None => String::from(unset_text(key)),
    })
}

/// The comment that `setting_of` prints for a setting that [`setting_value_of`] gives as `None`:
/// what the server does in place of a value. `zones.ns_ttl` has no one value of its own, because a
/// zone can set `default_ttl` of its own. `outbound_proxy_user` not set asks the proxy for no user.
/// Every other such setting is `root_hints`.
fn unset_text(key: &str) -> &'static str {
    let keys: Vec<String> = toml_edit::Key::parse(key)
        .map(|keys| keys.iter().map(|key| key.get().to_string()).collect())
        .unwrap_or_default();
    match keys.as_slice() {
        [table, inner] if table == "zones" && inner == "ns_ttl" => {
            "# not set: an NS set takes default_ttl"
        }
        [key] if key == "outbound_proxy_user" => "# not set: the proxy is asked for no user",
        _ => "# not set: the list built into the server",
    }
}

/// One setting's value, as the checked value holds it, for a reader that writes it in another
/// form, such as `tadoru config show --json`. `key` is a TOML key path, so `zones.default_ttl`
/// reaches into the `[zones]` table, parsed the way the writer of a setting parses one. `None` for
/// `root_hints` where the file sets none: its default is the list built into the server, which has
/// no spelling in the file. `None` for `zones.ns_ttl` too, where the file sets none: an NS set then
/// takes the `default_ttl` of its zone, which is no one value. `None` for `outbound_proxy_user`
/// of `node.toml` where the file sets none: the proxy is asked for no user. `forwarder_timeout_ms` and
/// `forwarder_retries` where the file sets none give the value that a forwarder takes:
/// `upstream_timeout_ms` and `max_retries`. `rate_udp_queries_per_minute` where the file sets
/// none gives the bar that UDP takes, `rate_queries_per_minute`.
pub fn setting_value_of(
    name: &str,
    text: &str,
    key: &str,
) -> Result<Option<toml::Value>, ConfigError> {
    let path = Path::new(name);
    // The checked `server.toml`, for the settings whose value in use the file shape leaves out.
    let mut server = None;
    let table: toml::Table = match name {
        node::FILE => {
            let raw: raw::Node = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(path, &error, text))?;
            let checked = Node::validate(raw, path)?;
            as_table(path, &raw::Node::from(&checked))?
        }
        server::FILE => {
            let raw: raw::Server = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(path, &error, text))?;
            // A text of a generation that a write took with its `node.toml`: the value of a
            // setting depends on no route, and a forwarder under `onion` with addresses that an
            // older build took still shows. Judged as the history is, which passes that entry
            // with no warning, because this reads a value and serves nothing.
            let checked = Server::validate_deferred(raw, path, cross_file::Judged::History)?;
            let table = as_table(path, &raw::Server::from(&checked))?;
            server = Some(checked);
            table
        }
        // A file this crate does not read has no settings it can name, so the
        // whole text is the answer and the caller asked the wrong question.
        _ => {
            return Err(ConfigError::invalid(
                path,
                "setting",
                "this file has no settings this server reads one at a time",
            ));
        }
    };

    let missing = || {
        ConfigError::invalid(
            path,
            key,
            format!("there is no such setting. `tadoru config show {name}` lists what there is"),
        )
    };
    // The path first, so `"root_hints"` in quotes is the setting below, and a quoted key with a
    // dot in it is one key rather than two. Review found the quoted spelling missing the case.
    let keys = toml_edit::Key::parse(key).map_err(|_| missing())?;
    // The one setting whose default has no spelling in the file. Left out, `root_hints` is the
    // list built into the server, and the checked value writes nothing for it. A comment is TOML
    // that sets nothing, so a reader who types it back changes nothing. Review found `show`
    // calling it no such setting.
    if name == server::FILE
        && let [only] = keys.as_slice()
        && only.get() == "root_hints"
        && !table.contains_key("root_hints")
    {
        return Ok(None);
    }
    // The user of the proxy has no default either, and left out, the proxy is asked for no user.
    if name == node::FILE
        && let [only] = keys.as_slice()
        && only.get() == "outbound_proxy_user"
        && !table.contains_key("outbound_proxy_user")
    {
        return Ok(None);
    }
    // A key with no default of its own, which the shape of the file writes only where the file
    // names it, so a later change of the setting it falls back to still reaches it. Left out, it
    // prints what the server takes in its place. Review found `show` calling it no such setting.
    if let Some(server) = &server {
        let names: Vec<&str> = keys.iter().map(toml_edit::Key::get).collect();
        let held =
            |table: Option<&toml::Table>, key: &str| table.is_some_and(|t| t.contains_key(key));
        match names.as_slice() {
            ["forwarder_timeout_ms"] if !held(Some(&table), "forwarder_timeout_ms") => {
                let ms = i64::try_from(server.forwarder_timeout().as_millis()).unwrap_or(i64::MAX);
                return Ok(Some(toml::Value::Integer(ms)));
            }
            ["forwarder_retries"] if !held(Some(&table), "forwarder_retries") => {
                let retries = i64::try_from(server.forwarder_retries()).unwrap_or(i64::MAX);
                return Ok(Some(toml::Value::Integer(retries)));
            }
            ["rate_udp_queries_per_minute"]
                if !held(Some(&table), "rate_udp_queries_per_minute") =>
            {
                let rate = i64::from(server.rate_udp_queries_per_minute());
                return Ok(Some(toml::Value::Integer(rate)));
            }
            ["zones", "ns_ttl"]
                if !held(table.get("zones").and_then(toml::Value::as_table), "ns_ttl") =>
            {
                return Ok(None);
            }
            _ => {}
        }
    }
    let mut keys = keys.iter();
    let first = keys.next().ok_or_else(missing)?;
    let mut value = table.get(first.get()).ok_or_else(missing)?;
    for inner in keys {
        value = value
            .as_table()
            .and_then(|table| table.get(inner.get()))
            .ok_or_else(missing)?;
    }
    Ok(Some(value.clone()))
}

/// A serializable value as a TOML table.
fn as_table<T: serde::Serialize>(path: &Path, value: &T) -> Result<toml::Table, ConfigError> {
    let text = toml::to_string(value).map_err(|error| {
        ConfigError::invalid(path, "configuration", format!("cannot be written: {error}"))
    })?;
    toml::from_str(&text)
        .map_err(|error| ConfigError::invalid(path, "configuration", error.to_string()))
}

/// One value as the TOML a reader would type.
fn toml_text(value: &toml::Value) -> String {
    match value {
        toml::Value::String(text) => format!("{text:?}"),
        other => other.to_string(),
    }
}

/// Everything the files said, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub node: Node,
    pub server: Server,
    pub blocking: Blocking,
    pub clients: clients::Checked,
    /// The pattern rules of `blocking.toml`: one program for the revision, and the two rule lists
    /// of each group under the group's name.
    ///
    /// Part of the checked configuration rather than something a later step builds, because a
    /// compile can fail and the commit path cannot. Validating is building what the server will
    /// run (`command::validate`), so what a query reads is built here or nowhere.
    pub patterns: std::collections::BTreeMap<tadoru_core::GroupName, blocklist::GroupPatterns>,
    /// The names this server answers for itself, compiled from the files of each zone
    /// under `zones/`.
    ///
    /// Behind an `Arc` because a zone holds every record of itself, and a `Config` is cloned
    /// per revision while the records are the same in most of them. Equality stays what the
    /// records are, so a revision that changed a zone is not equal to the one before it.
    pub zones: std::sync::Arc<zone::Zones>,
    /// The stub zones under `zones/`, checked against the zones, and the rule of the route of each.
    pub stubs: std::sync::Arc<zone::Stubs>,
    pub stub_rules: Vec<tadoru_core::StubRule>,
}

/// What `prepare` did.
#[derive(Debug)]
pub struct Prepared {
    /// The files that were not there and now are. Empty on every boot after the
    /// first, which is what makes "this was a first boot" a fact rather than a
    /// guess.
    pub written: Vec<ConfigFile>,
}

impl Prepared {
    pub fn was_first_boot(&self) -> bool {
        !self.written.is_empty()
    }
}

/// Create a root that is missing, with mode 0750.
///
/// What is created depends on where the path came from, and the rule is: **we
/// make what we chose, and we refuse to invent what you named.**
///
/// A path this server picked, from the platform defaults or from `--data-dir`,
/// is made whole, parents and all. A checkout runs with `--data-dir ./data`,
/// and the default of a system that is neither Linux nor macOS is `./data`
/// too, both under the working directory. Refusing such a root because
/// `./data` is not there would mean a checkout could not be run.
///
/// A path an operator named, in a flag or in `bootstrap.toml`, is created only
/// when its parent is already there. A missing parent means the path is wrong
/// rather than that the directory has not been made yet, and quietly building
/// `/srv/tadoru/config` under a `/srv` that does not exist helps nobody.
///
/// A root that is a symbolic link is refused, whoever chose it. Following one
/// would write the configuration somewhere other than the root this server just
/// logged, and tighten the modes on that other place instead. Moving the roots
/// is what `--config-dir` and `bootstrap.toml` are for, and they say where
/// everything went. Found by review.
fn create_root(root: &Decided) -> Result<(), ConfigError> {
    let path = &root.path;
    refuse_a_symbolic_link(path)?;
    if path.is_dir() {
        return narrow_mode(path, DIRECTORY_MODE);
    }

    let ours = matches!(root.source, Source::Default | Source::DataDir);
    if ours {
        std::fs::create_dir_all(path).map_err(|e| ConfigError::unwritable(path, &e))?;
        return narrow_mode(path, DIRECTORY_MODE);
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        return Err(ConfigError::invalid(
            path,
            "directory",
            format!(
                "its parent {} does not exist, so this path is probably a typo",
                parent.display()
            ),
        ));
    }

    std::fs::create_dir(path).map_err(|e| ConfigError::unwritable(path, &e))?;
    narrow_mode(path, DIRECTORY_MODE)
}

/// Refuse a root that is a symbolic link, so nothing is written through one.
///
/// This looks at the last component alone, which is the one this server would
/// create or write into. A symbolic link higher up is the operator's own layout
/// and none of this crate's business.
fn refuse_a_symbolic_link(path: &Path) -> Result<(), ConfigError> {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        // Not there at all, which is the ordinary case on a first boot.
        return Ok(());
    };
    if !metadata.file_type().is_symlink() {
        return Ok(());
    }
    Err(ConfigError::invalid(
        path,
        "directory",
        "this root is a symbolic link. Writing through one would put the \
         configuration somewhere other than the path in the startup log. Name \
         the real directory with a flag or in bootstrap.toml instead",
    ))
}

/// Narrow a mode that is wider than `allowed`, and never widen one.
///
/// Narrowing is safe and widening is not: a directory somebody deliberately
/// made stricter must stay stricter, and one left world-readable by an unset
/// umask should not stay that way.
#[cfg(unix)]
fn narrow_mode(path: &Path, allowed: u32) -> Result<(), ConfigError> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = std::fs::metadata(path).map_err(|e| ConfigError::unreadable(path, &e))?;
    let current = metadata.permissions().mode() & 0o777;
    let narrowed = current & allowed;
    if narrowed == current {
        return Ok(());
    }

    tracing::info!(
        path = %path.display(),
        from = format!("{current:o}"),
        to = format!("{narrowed:o}"),
        "narrowed permissions"
    );
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(narrowed))
        .map_err(|e| ConfigError::unwritable(path, &e))
}

#[cfg(not(unix))]
fn narrow_mode(_path: &Path, _allowed: u32) -> Result<(), ConfigError> {
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn roots_in(base: &Path) -> Roots {
        let decided = |name: &str| Decided {
            path: base.join(name),
            source: Source::Flag,
        };
        Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        }
    }

    /// The check of a staged set reads its `node.toml` for an ANAME behind a forward: the same
    /// zone and forward pass with `allow_recursion` open to everybody, and are refused with the
    /// default list or with no `node.toml` in the set. The
    /// check of a generation of the history leaves the rule out.
    #[test]
    fn the_check_of_a_set_reads_its_node_toml() {
        let root = Path::new("/config");
        let server = "resolution = \"recurse\"\n[[forward]]\nsuffix = \"example.net\"\n\
                      to = [\"192.168.1.1\"]\n";
        let records = "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 300)\n\
                       @ IN NS ns.other.test.\nns IN A 192.0.2.2\n@ IN ANAME lb.example.net.\n";
        // Every address may ask the zone, which the default allow_recursion does not cover. The
        // default of `query_from` is that list, so the zone writes its own.
        let meta =
            "name = \"other.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";
        let set = |node: Option<&'static str>| {
            let mut files = vec![
                (server::FILE, server),
                ("zones/other-test/zone.toml", meta),
                ("zones/other-test/records.zone", records),
            ];
            files.extend(node.map(|node| (node::FILE, node)));
            check_set(root, &files)
        };
        assert!(set(Some("allow_recursion = [\"0.0.0.0/0\", \"::/0\"]\n")).is_ok());
        for node in [Some(""), None] {
            let error = set(node).expect_err("the default allow_recursion");
            assert!(
                error.to_string().contains("allow_recursion does not cover"),
                "{node:?}: {error}"
            );
        }
        // A generation of the history is judged at its time, so the rule is left out for it.
        let mut files = vec![
            (server::FILE, server),
            ("zones/other-test/zone.toml", meta),
            ("zones/other-test/records.zone", records),
        ];
        files.push((node::FILE, ""));
        assert!(check_set_of_history(root, &files).is_ok());
    }

    /// A generation of the history takes a list of proxies that holds every public address of a
    /// family, in each of the three lists, as an older build wrote it, where the generation that a
    /// restore makes active, and a rollback, refuse it. Another refusal of the same file
    /// still holds in the history.
    #[test]
    fn the_history_takes_a_list_of_proxies_that_holds_all_public() {
        let path = Path::new(node::FILE);
        for setting in ["api_trust", "http_trust", "proxy_protocol_from"] {
            for list in [
                r#"["2000::/4"]"#,
                r#"["2000::/3"]"#,
                r#"["0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/3"]"#,
                r#"["0.0.0.0/0"]"#,
            ] {
                let text = format!("{setting} = {list}\n");
                assert!(check_file_of_history(path, &text).is_ok(), "{text}");
                let refused = check_file(path, &text).expect_err(&text);
                assert!(
                    refused.problem.contains("together hold every"),
                    "{text}: {refused}"
                );
                let set = [(node::FILE, text.as_str()), (server::FILE, "")];
                assert!(check_set_of_history(Path::new("g"), &set).is_ok(), "{text}");
                assert!(check_set(Path::new("g"), &set).is_err(), "{text}");
            }
            let other = format!("{setting} = [\"2000::/3\", \"proxy.lan\"]\n");
            assert!(check_file_of_history(path, &other).is_err(), "{other}");
        }
    }

    /// The path in a staged set of the file `name` of zone `id`.
    fn zone_file(id: &str, name: &str) -> String {
        Path::new(zones::DIR)
            .join(id)
            .join(name)
            .to_string_lossy()
            .into_owned()
    }

    /// The records of a zone at its files, with `lines` after its SOA and NS: no cut at `lab`
    /// unless `lines` holds one.
    fn records_with(lines: &str) -> String {
        format!(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.168.1.5\n{lines}"
        )
    }

    /// The rules of a zone replace those of `[zones]` whole, from a config root read as a start
    /// reads it: a zone with no rules takes the rules of `[zones]`, a zone with its own takes those
    /// alone, and `allow = []` closes the zone. A is an address that only `[zones]` allows, and B
    /// one that only the rules of `own` allow. This is the config half of the rule. The decision
    /// itself is `Policy::may_transfer`, which the `tadoru` task holds to this table.
    #[test]
    fn the_rules_of_a_zone_replace_those_of_the_table_whole() {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        prepare(&roots).unwrap();
        std::fs::write(
            roots.config.path.join(server::FILE),
            "[[zones.transfer.allow]]\nfrom = [\"192.0.2.0/24\"]\n",
        )
        .unwrap();
        for (id, apex, rules) in [
            ("open", "open.example", ""),
            (
                "own",
                "own.example",
                "[[transfer.allow]]\nfrom = [\"198.51.100.0/24\"]\n",
            ),
            ("closed", "closed.example", "[transfer]\nallow = []\n"),
        ] {
            let directory = roots.config.path.join(zones::DIR).join(id);
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(
                directory.join(zones::META),
                format!("name = \"{apex}\"\n{rules}"),
            )
            .unwrap();
            std::fs::write(directory.join(zones::RECORDS), records_with("")).unwrap();
        }
        let config = load(&roots).unwrap();
        let defaults = config.server.zone_defaults().transfer();
        let a = zone::Requester::new("192.0.2.53".parse().unwrap());
        let b = zone::Requester::new("198.51.100.53".parse().unwrap());
        assert!(defaults.allows(&a) && !defaults.allows(&b));
        // Each zone, by hand: whether A, then B, can transfer it.
        for (apex, own, wanted) in [
            ("open.example", false, [true, false]),
            ("own.example", true, [false, true]),
            ("closed.example", true, [false, false]),
        ] {
            let held = config
                .zones
                .covering(&dns_proto::Name::from_text(apex).unwrap())
                .expect("the zone");
            assert_eq!(held.overrides().transfer().is_some(), own, "{apex}");
            // The rule that `Policy::may_transfer` holds: the rules of the zone where it names
            // them, else those of `[zones]`.
            let rules = held.overrides().transfer().unwrap_or(defaults);
            assert_eq!([rules.allows(&a), rules.allows(&b)], wanted, "{apex}");
        }
    }

    /// The notify list of a zone replaces that of `[zones]` whole, from a config root read as a
    /// start reads it. `[zones]` names A. A zone with no key notifies A, a zone that names
    /// B notifies B alone, and a zone with `notify = []` notifies nobody. The lists are written by
    /// hand.
    #[test]
    fn the_notify_list_of_a_zone_replaces_that_of_the_table_whole() {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        prepare(&roots).unwrap();
        std::fs::write(
            roots.config.path.join(server::FILE),
            "[zones]\nnotify = [\"192.0.2.53\"]\n",
        )
        .unwrap();
        for (id, apex, list) in [
            ("taken", "taken.example", ""),
            ("own", "own.example", "notify = [\"198.51.100.53:5300\"]\n"),
            ("nobody", "nobody.example", "notify = []\n"),
        ] {
            let directory = roots.config.path.join(zones::DIR).join(id);
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(
                directory.join(zones::META),
                format!("name = \"{apex}\"\n{list}"),
            )
            .unwrap();
            std::fs::write(directory.join(zones::RECORDS), records_with("")).unwrap();
        }
        let config = load(&roots).unwrap();
        let a: std::net::SocketAddr = "192.0.2.53:53".parse().unwrap();
        let b: std::net::SocketAddr = "198.51.100.53:5300".parse().unwrap();
        for (apex, wanted) in [
            ("taken.example", vec![a]),
            ("own.example", vec![b]),
            ("nobody.example", vec![]),
        ] {
            let held = config
                .zones
                .covering(&dns_proto::Name::from_text(apex).unwrap())
                .expect("the zone");
            let targets = notify::targets_of(held, config.server.zone_defaults());
            assert_eq!(targets.targets(), wanted.as_slice(), "{apex}");
        }
    }

    /// A forward at `suffix`.
    fn forward_at(suffix: &str) -> String {
        format!("[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.168.1.1\"]\n")
    }

    /// A set of `server.toml` and the zones `(id, zone.toml, records.zone)`, checked as the active
    /// generation and as one of the history.
    fn checked_both(
        server: &str,
        zones: &[(&str, &str, &str)],
    ) -> (Result<(), ConfigError>, Result<(), ConfigError>) {
        let root = Path::new("generations").join("7");
        let paths: Vec<(String, String)> = zones
            .iter()
            .map(|(id, _, _)| (zone_file(id, zones::META), zone_file(id, zones::RECORDS)))
            .collect();
        let mut set = vec![(server::FILE, server)];
        for ((meta, records), (_, meta_text, records_text)) in paths.iter().zip(zones) {
            set.push((meta.as_str(), *meta_text));
            set.push((records.as_str(), *records_text));
        }
        (check_set(&root, &set), check_set_of_history(&root, &set))
    }

    /// A generation of the history passes with a forward below the name of a zone whose files hold
    /// no cut there, because its journal can hold one. The generation that a restore makes active
    /// is refused for it, as the start after the restore would refuse it, because the archive
    /// carries no journal.
    #[test]
    fn a_forward_at_a_cut_that_only_the_journal_holds_passes_the_history() {
        let records = records_with("");
        let (active, history) = checked_both(
            &forward_at("lab.home.arpa"),
            &[("home", "name = \"home.arpa\"\n", &records)],
        );
        let error = active.expect_err("the active generation");
        assert_eq!(error.setting.as_deref(), Some("forward[0].suffix"));
        assert!(
            error.to_string().contains("inside the zone home"),
            "{error}"
        );
        history.expect("a generation of the history");
    }

    /// A generation of the history still refuses a forward at the name of a zone, because no
    /// update moves the name of a zone.
    #[test]
    fn the_history_still_refuses_a_forward_at_the_name_of_a_zone() {
        let records = records_with("");
        let (_, history) = checked_both(
            &forward_at("home.arpa"),
            &[("home", "name = \"home.arpa\"\n", &records)],
        );
        let error = history.expect_err("a forward at the name");
        assert_eq!(error.setting.as_deref(), Some("forward[0].suffix"));
        assert!(
            error.to_string().contains("is the name of the zone home"),
            "{error}"
        );
    }

    /// The zone that a forward is in keeps the checks of its ANAMEs in the history: an ANAME with no
    /// route is refused, where the files hold no cut at the forward and where they hold one.
    /// Review found the zone held by its name alone, which passed both.
    #[test]
    fn the_history_checks_the_anames_of_the_zone_that_a_forward_is_in() {
        for lines in [
            "@ IN ANAME lb.example.net.\n",
            "lab IN NS ns.lab\nns.lab IN A 192.168.1.7\nwww IN ANAME lb.example.net.\n",
        ] {
            let records = records_with(lines);
            let (_, history) = checked_both(
                &forward_at("lab.home.arpa"),
                &[("home", "name = \"home.arpa\"\n", &records)],
            );
            let error = history.expect_err("an ANAME with no route");
            assert!(
                error
                    .to_string()
                    .contains("No route reaches lb.example.net."),
                "{lines}: {error}"
            );
        }
    }

    /// An ANAME of a wide zone whose target is in a narrower zone, which holds a forward, is still
    /// refused in the history: the chain of the parent enters the child and is checked there.
    /// Review found the child held by its name alone, which ended the chain at it.
    #[test]
    fn the_history_follows_a_chain_into_the_zone_that_a_forward_is_in() {
        let parent = records_with("www IN ANAME host.lab.home.arpa.\n");
        let child = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                     ns IN A 192.168.1.5\nhost IN A 192.168.1.9\n";
        let zones = [
            (
                "home",
                "name = \"home.arpa\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
                parent.as_str(),
            ),
            (
                "lab",
                "name = \"lab.home.arpa\"\nquery_from = [\"192.168.1.0/24\"]\n",
                child,
            ),
        ];
        let (_, history) = checked_both(&forward_at("x.lab.home.arpa"), &zones);
        let error = history.expect_err("a target in a narrower zone");
        assert!(
            error
                .to_string()
                .contains("the query_from of zone lab does not cover the query_from of zone home"),
            "{error}"
        );
        // The same set with the child as wide as the parent passes, so the refusal is the rule of
        // the narrower zone and not the forward.
        let wide = "name = \"lab.home.arpa\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";
        let (_, history) = checked_both(
            &forward_at("x.lab.home.arpa"),
            &[zones[0], ("lab", wide, child)],
        );
        history.expect("the child as wide as the parent");
    }

    /// `root_hints` has no spelling for its default, so `show` says what an unset one means rather
    /// than calling it no such setting. Found by review.
    #[test]
    fn show_says_what_unset_root_hints_mean() {
        let unset = setting_of(server::FILE, "", "root_hints").unwrap();
        assert!(unset.contains("built into the server"), "{unset}");
        let set = setting_of(
            server::FILE,
            "root_hints = [\"192.0.2.53\"]\n",
            "root_hints",
        )
        .unwrap();
        assert!(set.contains("192.0.2.53"), "{set}");
        assert!(setting_of(server::FILE, "", "root_hint").is_err());
    }

    /// `zones.ns_ttl` has no one value where the file names none, because each zone can set its own
    /// `default_ttl`, so `show` says what it falls back to, and JSON says `null`. Set, it is the
    /// number. Review found it called no such setting.
    #[test]
    fn show_says_what_an_unset_ns_ttl_means() {
        assert_eq!(
            setting_of(server::FILE, "", "zones.ns_ttl").unwrap(),
            "# not set: an NS set takes default_ttl"
        );
        assert_eq!(
            setting_value_of(server::FILE, "", "zones.ns_ttl").unwrap(),
            None
        );
        let set = "[zones]\nns_ttl = 86400\n";
        assert_eq!(
            setting_of(server::FILE, set, "zones.ns_ttl").unwrap(),
            "86400"
        );
        assert!(setting_of(server::FILE, "", "zones.ns_tt").is_err());
    }

    #[test]
    fn a_first_boot_writes_the_whole_file_set() {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());

        let prepared = prepare(&roots).unwrap();
        assert!(prepared.was_first_boot());
        assert_eq!(prepared.written.len(), ConfigFile::ALL.len());

        for file in ConfigFile::ALL {
            let path = roots.config.path.join(file.name());
            assert!(path.is_file(), "{} was not written", file.name());
        }
    }

    /// The second boot changes nothing. This is the half that catches a writer
    /// rewriting on every start, which would undo an operator's edit.
    #[test]
    fn a_second_boot_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        prepare(&roots).unwrap();

        let path = roots.config.path.join(ConfigFile::Server.name());
        std::fs::write(&path, "# mine\nforwarders = [\"9.9.9.9\"]\n").unwrap();

        let prepared = prepare(&roots).unwrap();
        assert!(!prepared.was_first_boot());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "# mine\nforwarders = [\"9.9.9.9\"]\n",
            "a second boot overwrote an edit"
        );
    }

    /// An existing file that will not parse is never replaced. Replacing it
    /// would destroy what somebody wrote and look like the server working.
    #[test]
    fn a_damaged_file_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        prepare(&roots).unwrap();

        let path = roots.config.path.join(ConfigFile::Server.name());
        std::fs::write(&path, "forwarders = ").unwrap();

        prepare(&roots).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "forwarders = ");
    }

    #[test]
    fn the_roots_are_created() {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        prepare(&roots).unwrap();

        assert!(roots.config.path.is_dir());
        assert!(roots.state.path.is_dir());
        assert!(roots.runtime.path.is_dir());
    }

    /// A path this server chose is made whole, parents and all. A checkout's
    /// `--data-dir ./data`, and the default of a system that is neither Linux
    /// nor macOS, are under the working directory, and refusing one because
    /// its parent is not there would mean a checkout could not be run.
    #[test]
    fn a_root_we_chose_is_created_with_its_parents() {
        let dir = tempfile::tempdir().unwrap();
        let roots = Roots {
            config: Decided {
                path: dir.path().join("data/config"),
                source: Source::DataDir,
            },
            state: Decided {
                path: dir.path().join("data/state"),
                source: Source::DataDir,
            },
            runtime: Decided {
                path: dir.path().join("deeper/still/run"),
                source: Source::Default,
            },
        };

        prepare(&roots).unwrap();
        assert!(roots.config.path.is_dir());
        assert!(roots.runtime.path.is_dir());
    }

    /// A path an operator named is not invented. A missing parent means the
    /// path is wrong rather than unmade.
    #[test]
    fn a_missing_parent_is_refused_and_the_message_says_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let roots = Roots {
            config: Decided {
                path: dir.path().join("typo/deeper/config"),
                source: Source::Flag,
            },
            state: Decided {
                path: dir.path().join("state"),
                source: Source::Flag,
            },
            runtime: Decided {
                path: dir.path().join("run"),
                source: Source::Flag,
            },
        };

        let error = prepare(&roots).expect_err("the parent is not there");
        let text = error.to_string();
        assert!(text.contains("typo"), "{text}");
        assert!(text.contains("does not exist"), "{text}");
    }

    /// Following a symbolic link would write the configuration somewhere other
    /// than the root the startup log named, and narrow the modes there too.
    #[cfg(unix)]
    #[test]
    fn a_root_that_is_a_symbolic_link_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let roots = roots_in(dir.path());
        std::os::unix::fs::symlink(&elsewhere, &roots.config.path).unwrap();

        let error = prepare(&roots).expect_err("a symbolic link root is refused");
        assert!(error.to_string().contains("symbolic link"), "{error}");
        assert!(
            std::fs::read_dir(&elsewhere).unwrap().next().is_none(),
            "it wrote through the link anyway"
        );
    }

    /// A first boot writes the files, and reading them back gives exactly the
    /// defaults. This is the pair that matters: the writer and the reader agree.
    #[test]
    fn what_a_first_boot_writes_reads_back_as_the_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        prepare(&roots).unwrap();

        let config = load(&roots).unwrap();
        assert_eq!(config.node, Node::default());
        assert_eq!(config.server, Server::default());
    }

    /// `local_zones` in `server.toml` decides the zone set [`load`] builds.
    ///
    /// The whole way from the text to the zones, because the two are read by different halves of
    /// this function and an earlier version built the zones before it read the setting. A start
    /// reads the generation instead, and `command::validate` has its own test for that.
    #[test]
    fn local_zones_in_the_file_decides_the_zone_set() {
        let private = dns_proto::Name::from_text("5.0.0.10.in-addr.arpa").unwrap();
        let loopback = dns_proto::Name::from_text("db.localhost").unwrap();

        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        prepare(&roots).unwrap();
        let config = load(&roots).unwrap();
        assert!(config.zones.covering(&private).is_some(), "on by default");
        assert!(config.zones.covering(&loopback).is_some());

        std::fs::write(
            roots.config.path.join(server::FILE),
            "local_zones = false\n",
        )
        .unwrap();
        let config = load(&roots).unwrap();
        assert!(
            config.zones.covering(&private).is_none(),
            "the reverse zones go upstream"
        );
        // The special names of RFC 6761 stay, because no upstream holds a true answer for them.
        assert!(config.zones.covering(&loopback).is_some());
    }

    /// The first failure stops the read. A server running on half a
    /// configuration took the other half invisibly.
    #[test]
    fn a_damaged_file_stops_the_read_and_names_itself() {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        prepare(&roots).unwrap();
        std::fs::write(
            roots.config.path.join(server::FILE),
            "failure_ttl = 99999\n",
        )
        .unwrap();

        let error = load(&roots).expect_err("99999 seconds is past the range");
        let text = error.to_string();
        assert!(text.contains(server::FILE), "{text}");
        assert!(text.contains("failure_ttl"), "{text}");
    }

    /// The read checks the files against each other, not only one at a time.
    ///
    /// Both files here are valid on their own. What is wrong is the pair: the group names a
    /// source that `blocking.toml` does not define. A start that took this configuration
    /// would test that group against one list fewer than somebody wrote down.
    #[test]
    fn a_group_naming_a_source_that_is_not_defined_stops_the_read() {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        prepare(&roots).unwrap();
        std::fs::write(
            roots.config.path.join(blocking::FILE),
            "[[source]]\nid = \"ads\"\nurl = \"https://example.com/l\"\n",
        )
        .unwrap();
        std::fs::write(
            roots.config.path.join(clients::FILE),
            "[[group]]\nname = \"kids\"\nsources = [\"add\"]\n",
        )
        .unwrap();

        let error = load(&roots).expect_err("no source is called `add`");
        let text = error.to_string();
        assert!(text.contains(clients::FILE), "{text}");
        assert!(text.contains(blocking::FILE), "{text}");
        assert!(text.contains("group.kids.sources"), "{text}");

        // The same two files, agreeing, load.
        std::fs::write(
            roots.config.path.join(clients::FILE),
            "[[group]]\nname = \"kids\"\nsources = [\"ads\"]\n",
        )
        .unwrap();
        let config = load(&roots).expect("the group names the source that is there");
        assert_eq!(config.clients.groups().len(), 2, "default and kids");
    }

    /// The read refuses a `[[forward]]` for a name one of this server's own zones holds.
    ///
    /// `server.toml` and the zone are both valid alone, and the pair is the mistake. This is the
    /// test that holds the wiring: review found that a check nothing calls passes its own tests.
    #[test]
    fn a_forward_landing_in_a_zone_stops_the_read() {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        prepare(&roots).unwrap();
        let zone = roots.config.path.join(zones::DIR).join("home");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join(zones::META), "name = \"home.arpa\"\n").unwrap();
        std::fs::write(
            zone.join(zones::RECORDS),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
             @ IN A 192.168.1.5\n",
        )
        .unwrap();
        let forward =
            |suffix: &str| format!("[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.168.1.1\"]\n");

        std::fs::write(
            roots.config.path.join(server::FILE),
            forward("iot.home.arpa"),
        )
        .unwrap();
        let error = load(&roots).expect_err("the zone holds every name under home.arpa");
        let text = error.to_string();
        assert!(text.contains(server::FILE), "{text}");
        assert!(text.contains("forward[0].suffix"), "{text}");
        assert!(text.contains("home"), "{text} names the zone");

        // A suffix the zone does not hold loads, so the refusal is about the pair rather than
        // about having a forward at all.
        std::fs::write(
            roots.config.path.join(server::FILE),
            forward("1.168.192.in-addr.arpa"),
        )
        .unwrap();
        let config = load(&roots).expect("a reverse suffix the zone says nothing about");
        assert_eq!(config.server.forwards().len(), 1);

        // A cut at `iot` hands the names below it to another server, so the forward that was
        // refused above loads.
        std::fs::write(
            zone.join(zones::RECORDS),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
             @ IN A 192.168.1.5\niot IN NS ns.iot\nns.iot IN A 192.168.1.9\n",
        )
        .unwrap();
        std::fs::write(
            roots.config.path.join(server::FILE),
            forward("iot.home.arpa"),
        )
        .unwrap();
        let config = load(&roots).expect("a forward at a cut of the zone");
        assert_eq!(config.server.forwards().len(), 1);
    }

    /// `load` reads `node.toml` for an ANAME behind a forward: the zone and the forward are refused
    /// with the default `allow_recursion`, and load once it is open. Review found `load` untested.
    #[test]
    fn a_load_reads_node_toml_for_an_aname_behind_a_forward() {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        prepare(&roots).unwrap();
        let zone = roots.config.path.join(zones::DIR).join("other-test");
        std::fs::create_dir_all(&zone).unwrap();
        // Every address may ask the zone, as every zone let it before the default narrowed.
        std::fs::write(
            zone.join(zones::META),
            "name = \"other.test\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
        )
        .unwrap();
        std::fs::write(
            zone.join(zones::RECORDS),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.2\n@ IN ANAME lb.example.net.\n",
        )
        .unwrap();
        std::fs::write(
            roots.config.path.join(server::FILE),
            "resolution = \"recurse\"\n[[forward]]\nsuffix = \"example.net\"\nto = [\"192.168.1.1\"]\n",
        )
        .unwrap();
        std::fs::write(roots.config.path.join(node::FILE), "").unwrap();
        let error = load(&roots).expect_err("the default allow_recursion");
        assert!(
            error.to_string().contains("allow_recursion does not cover"),
            "{error}"
        );
        std::fs::write(
            roots.config.path.join(node::FILE),
            "allow_recursion = [\"0.0.0.0/0\", \"::/0\"]\n",
        )
        .unwrap();
        assert!(load(&roots).is_ok());
    }

    /// The same refusal from names and text, which is the path a restore takes.
    #[test]
    fn a_forward_landing_in_a_zone_stops_a_staged_set() {
        let root = Path::new("generations").join("7");
        let meta = Path::new(zones::DIR)
            .join("home")
            .join(zones::META)
            .to_string_lossy()
            .into_owned();
        let records = Path::new(zones::DIR)
            .join("home")
            .join(zones::RECORDS)
            .to_string_lossy()
            .into_owned();
        let zone = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                    @ IN A 192.168.1.5\n";

        let error = check_set(
            &root,
            &[
                (
                    server::FILE,
                    "[[forward]]\nsuffix = \"home.arpa\"\nto = [\"192.168.1.1\"]\n",
                ),
                (&meta, "name = \"home.arpa\"\n"),
                (&records, zone),
            ],
        )
        .expect_err("the forward and the zone are the same name");
        assert_eq!(error.setting.as_deref(), Some("forward[0].suffix"));
        assert!(error.to_string().contains("home"), "{error}");

        // The forward alone, with no zone in the set, is fine.
        assert!(
            check_set(
                &root,
                &[(
                    server::FILE,
                    "[[forward]]\nsuffix = \"home.arpa\"\nto = [\"192.168.1.1\"]\n",
                )],
            )
            .is_ok()
        );
    }

    /// The servers of a static stub, as `records.zone` of a stub holds them.
    const STUB_SERVERS: &str =
        "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.9\n";

    /// A static stub loads with the rule of its route, a forward at its name is refused, and so
    /// is a stub at the name of a zone.
    #[test]
    fn a_static_stub_loads_and_a_second_answer_for_its_name_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        prepare(&roots).unwrap();
        let stub = roots.config.path.join(zones::DIR).join("lab");
        std::fs::create_dir_all(&stub).unwrap();
        std::fs::write(
            stub.join(zones::META),
            "name = \"lab.example\"\nkind = \"stub\"\ndnssec = \"insecure\"\n",
        )
        .unwrap();
        std::fs::write(stub.join(zones::RECORDS), STUB_SERVERS).unwrap();
        let config = load(&roots).expect("a static stub");
        let apex = dns_proto::Name::from_text("lab.example").unwrap();
        let stubs: Vec<_> = config.stubs.iter().map(zone::StubZone::apex).collect();
        assert_eq!(stubs, [&apex]);
        assert_eq!(config.stub_rules.len(), 1);
        assert_eq!(config.stub_rules[0].apex(), &apex);
        let insecure = tadoru_core::Dnssec::Insecure { note: None };
        assert_eq!(config.stub_rules[0].dnssec(), &insecure);
        assert!(config.zones.covering(&apex).is_none(), "a stub is no zone");

        let forward = "[[forward]]\nsuffix = \"lab.example\"\nto = [\"192.168.1.1\"]\n";
        std::fs::write(roots.config.path.join(server::FILE), forward).unwrap();
        let error = load(&roots).expect_err("a forward and a stub for one name");
        assert_eq!(error.setting.as_deref(), Some("forward[0].suffix"));
        assert!(error.to_string().contains("stub zone lab"), "{error}");
        std::fs::write(roots.config.path.join(server::FILE), "").unwrap();

        let zone = roots.config.path.join(zones::DIR).join("records");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join(zones::META), "name = \"lab.example\"\n").unwrap();
        std::fs::write(
            zone.join(zones::RECORDS),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.9\n",
        )
        .unwrap();
        let error = load(&roots).expect_err("a stub and a zone for one name");
        assert_eq!(error.file, stub.join(zones::META), "{error}");
        assert_eq!(error.setting.as_deref(), Some("name"));
        assert!(error.to_string().contains("the zone records"), "{error}");
    }

    /// The same stub from names and text, which is the path a restore takes.
    #[test]
    fn a_static_stub_is_checked_in_a_staged_set() {
        let root = Path::new("generations").join("7");
        let file = |name: &str| {
            Path::new(zones::DIR)
                .join("lab")
                .join(name)
                .to_string_lossy()
                .into_owned()
        };
        let (meta, records) = (file(zones::META), file(zones::RECORDS));
        let stub = "name = \"lab.example\"\nkind = \"stub\"\n";
        check_set(&root, &[(&meta, stub), (&records, STUB_SERVERS)]).expect("a static stub");
        let forward = "[[forward]]\nsuffix = \"lab.example\"\nto = [\"192.168.1.1\"]\n";
        let error = check_set(
            &root,
            &[
                (server::FILE, forward),
                (&meta, stub),
                (&records, STUB_SERVERS),
            ],
        )
        .expect_err("a forward and a stub for one name");
        assert_eq!(error.setting.as_deref(), Some("forward[0].suffix"));
    }

    /// The same answer from names and text, with no directory to read.
    ///
    /// A restore holds a staged copy rather than a config root, and it has to refuse an
    /// archive before it replaces anything. Review found that this half was missing.
    #[test]
    fn a_set_of_texts_is_checked_against_itself() {
        let root = Path::new("generations").join("4");
        let sources = "[[source]]\nid = \"ads\"\nurl = \"https://example.com/l\"\n";

        let error = check_set(
            &root,
            &[
                (blocking::FILE, sources),
                (
                    clients::FILE,
                    "[[group]]\nname = \"kids\"\nsources = [\"add\"]\n",
                ),
            ],
        )
        .expect_err("no source is called `add`");
        let text = error.to_string();
        assert!(text.contains("generations/4"), "{text}");
        assert!(text.contains("group.kids.sources"), "{text}");

        check_set(
            &root,
            &[
                (blocking::FILE, sources),
                (
                    clients::FILE,
                    "[[group]]\nname = \"kids\"\nsources = [\"ads\"]\n",
                ),
            ],
        )
        .expect("the group names the source that is there");
    }

    /// A name the set does not carry is the default for that file, the same as an absent
    /// file. So a set holding only `clients.toml` is a set with no sources at all.
    #[test]
    fn a_set_missing_one_file_reads_it_as_the_default() {
        let root = Path::new("generations").join("4");
        let naming = "[[group]]\nname = \"kids\"\nsources = [\"ads\"]\n";

        let error = check_set(&root, &[(clients::FILE, naming)])
            .expect_err("no blocking.toml means no sources");
        assert!(error.to_string().contains("no sources at all"), "{error}");

        // And a set with neither file passes, because the default group names no id.
        check_set(&root, &[("zone.toml", "this is not read here")])
            .expect("no group and no source cannot disagree");
    }

    #[test]
    fn preparing_twice_is_the_same_as_preparing_once() {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        prepare(&roots).unwrap();
        prepare(&roots).unwrap();
        assert!(roots.config.path.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn a_root_wider_than_0750_is_narrowed_and_never_widened() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());

        // Wider than 0750: the world can read it.
        std::fs::create_dir_all(&roots.config.path).unwrap();
        std::fs::set_permissions(&roots.config.path, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        prepare(&roots).unwrap();
        let mode = std::fs::metadata(&roots.config.path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o750, "a wide directory was not narrowed");

        // Stricter than 0750: somebody meant that, so it stays.
        std::fs::set_permissions(&roots.state.path, std::fs::Permissions::from_mode(0o700))
            .unwrap();
        prepare(&roots).unwrap();
        let mode = std::fs::metadata(&roots.state.path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "a strict directory was widened");
    }

    #[cfg(unix)]
    #[test]
    fn a_written_config_file_is_not_world_readable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        prepare(&roots).unwrap();

        let path = roots.config.path.join(ConfigFile::Server.name());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o007, 0, "the world can read it: {mode:o}");
    }

    /// The whole point of the format: a fresh installation runs on the
    /// compiled-in defaults, and the file is documentation until somebody
    /// changes something.
    #[test]
    fn what_a_first_boot_writes_sets_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        prepare(&roots).unwrap();

        for file in ConfigFile::ALL {
            let text = std::fs::read_to_string(roots.config.path.join(file.name())).unwrap();
            let parsed: toml::Table = toml::from_str(&text).unwrap();
            assert!(parsed.is_empty(), "{} sets something", file.name());
        }
    }

    /// One file's check builds the program its pattern rules build, so it refuses what a commit
    /// refuses.
    ///
    /// The patterns of a revision all live in `blocking.toml`, so nothing about this answer needs
    /// `clients.toml`. Without it, `tadoru config validate blocking.toml` accepted a file the
    /// write path then refused, and the manual promises the same answer from both. Review found
    /// that.
    #[test]
    fn one_file_refuses_a_program_the_write_path_would_refuse() {
        let mut text = String::new();
        for at in 0..200 {
            text.push_str(&format!(
                "[[regex]]\npattern = \"^a{{4000}}b{at}$\"\naction = \"block\"\n"
            ));
        }
        let error = check_file(Path::new(blocking::FILE), &text)
            .expect_err("the program these rules build is over the limit");
        assert_eq!(error.setting.as_deref(), Some("regex"));
        assert_eq!(error.file, PathBuf::from(blocking::FILE));

        // The same answer as the step the write path runs, word for word. The two call one
        // function, and this is what says so. Review asked for the comparison rather than a claim.
        let path = Path::new(blocking::FILE);
        let blocking = Blocking::from_text(&text, path).expect("the file itself is fine");
        // An empty root, because this step takes the directory and names the file itself.
        let write_path = patterns::compile(Path::new(""), &blocking, &clients::Checked::default())
            .expect_err("the write path refuses it too");
        assert_eq!(error.to_string(), write_path.to_string());

        // And one rule of the same shape passes, so the refusal is the program's size rather than
        // the pattern's.
        let one = "[[regex]]\npattern = \"^a{4000}b0$\"\naction = \"block\"\n";
        check_file(Path::new(blocking::FILE), one).expect("one pattern of that size compiles");
    }

    #[test]
    fn a_relative_root_works_for_a_development_run() {
        let dir = tempfile::tempdir().unwrap();
        let previous = std::env::current_dir().unwrap();
        // Serialized against other tests by being the only one that does this.
        std::env::set_current_dir(dir.path()).unwrap();

        let outcome = std::panic::catch_unwind(|| {
            let roots = roots_in(&PathBuf::from("."));
            prepare(&roots).unwrap();
            assert!(PathBuf::from("./config").is_dir());
        });

        std::env::set_current_dir(previous).unwrap();
        outcome.unwrap();
    }
}
