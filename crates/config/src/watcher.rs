//! Noticing that somebody edited a config file, and turning it into a command.
//!
//! The promise is that these are text files you edit. A server that reads them
//! only at startup breaks that promise quietly: the edit looks like it worked
//! and the server keeps serving what it read hours ago. The other promise, that
//! you restart after editing, is worse for a DNS server than for most things,
//! because restarting drops the cache and every client pays for a change to one
//! setting.
//!
//! An event never decides anything. Editors write files in ways that differ:
//! `vim` writes beside the file and renames over it, some truncate and rewrite
//! in place, some write twice, network filesystems reorder. So an event means
//! "look at this again", and what decides is what is on disk when we look.
//!
//! See `docs/03-config-store-and-api/05-file-watcher.md`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tadoru_core::{Again, ChangeOrigin, CommandId};
use zone::ZoneId;

use crate::command::{
    Command, CommandError, CommandOutcome, ConfigManager, Held, OwedLists, Payload, Waiting,
};
use crate::generation::{Digests, digest_of};
use crate::projected::{Projection, Record};

pub mod pending;

/// How long a path must be quiet before it is read.
///
/// An editor's several writes become one read. It does not make a truncating
/// editor safe, and nothing outside the filesystem can: what it does is stop
/// the common case of reading between two writes.
pub const QUIET: Duration = Duration::from_millis(200);

/// How often the stop signal and the event queue are looked at.
///
/// Short, because it decides how long stopping takes. It costs one wakeup every
/// twenty milliseconds on a thread that does nothing else.
const POLL: Duration = Duration::from_millis(20);

/// How often everything is compared, whatever the events said.
///
/// Not belt and braces. It is the only thing that catches an edit made while
/// the server was stopped, an event dropped by a full queue, and a filesystem
/// that delivers no events at all, which is most network filesystems.
pub const RECONCILE_EVERY: Duration = Duration::from_secs(30);

/// How many refused attempts of one edit, at any pass, the reconcile at a start still judges again
/// past (ADR-200). A start judges a refused edit once more, because the refusal can have come from
/// the machine, the build or a stop of the last run rather than from the file. Once the edit was
/// refused this many times, by a start, a pass of the watcher or a write-off of the recovery, a
/// start answers with its newest refusal, so an edit that stays refused leaves this many failed rows
/// at most. The maintainer chose five on 2026-10-31.
pub const START_ATTEMPTS: u32 = 5;

/// How many differing paths a refusal names in the log.
///
/// The line of a stub zone over a journal that ends in a freeze whose files wait before the start
/// reads the journals: a stub takes no thaw, so the words name the start.
pub(crate) const STUB_WAITS: &str = "the zone is a stub zone over a journal that ends in a freeze, \
                                     and its files wait for the start to read the journals. A stub \
                                     takes no hand edit after it either: change it with PATCH, or \
                                     delete it and make it again";

/// A config root can hold ten thousand files, and this goes in one line.
const DIFFERING_SHOWN: usize = 10;

/// What one pass over the config root did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reconciled {
    /// Edits that became commands, and the revision each produced.
    pub applied: Vec<(CommandId, u64)>,
    /// Edits that were refused, with the reason. The previous configuration
    /// keeps serving and the operator's next save is another command.
    pub refused: Vec<(CommandId, String)>,
    /// Files this server wrote that are not what it wrote, so the projection
    /// has them to put back.
    pub restored: Vec<PathBuf>,
    /// Files of the running generation that do not match the digest recorded for them, where the
    /// projection would have put them back. Nothing is written for them, and each is logged once
    /// per revision with the way out.
    pub damaged: Vec<PathBuf>,
    /// The frozen zones whose files differ from what is running. No command comes from them: they
    /// wait for the thaw of the zone, which reads them (`09-authoritative-zones/06-freeze-thaw.md`).
    /// A zone whose journal does not say before the replay of the start waits too. The first pass
    /// of the process that sees a freeze logs it, and the later ones report it here only.
    pub waiting: Vec<ZoneId>,
    /// Why the pass judged nothing, when it judged nothing. Nothing was
    /// applied, refused or restored in that case, and what an operator has to
    /// do about it is in the message.
    pub unjudged: Option<Unjudged>,
}

impl Reconciled {
    /// Whether the pass changed anything. A pass that judged nothing changed
    /// nothing, so this is `true` and [`Reconciled::unjudged`] says why.
    pub fn is_empty(&self) -> bool {
        self.applied.is_empty() && self.refused.is_empty() && self.restored.is_empty()
    }
}

/// Why a pass judged nothing at all.
///
/// The record of what this server last wrote into the config root is what tells
/// a file somebody edited from a file this server wrote and did not finish
/// writing (`03-generations.md`). Without it the two are the same bytes on disk
/// with opposite meanings, and the pass makes no commands rather than guess.
///
/// Guessing was the first version, and it guessed "everything is somebody's
/// edit". An interrupted projection plus a lost record then imported this
/// server's own older text as an operator's save, so the running configuration
/// moved backwards and the audit log said a person did it. Found by review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unjudged {
    /// There is no record, and the config root is not what is running.
    NoRecord,
    /// The record is there and cannot be read or parsed.
    ///
    /// The problem as a sentence rather than the [`ConfigError`] it came from,
    /// so that [`Reconciled`] can be compared in a test. The error is logged
    /// where it is read, with the file and the line it has.
    RecordUnusable(String),
    /// The record of the lists of bytes that a pass owes (task 10d) is there and does not read,
    /// so no pass judges a file until `tadoru config recover-pending` sets it aside. Applying an
    /// edit could write over a list that it owes.
    PendingUnusable(String),
}

impl std::fmt::Display for Unjudged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoRecord => {
                f.write_str("there is no record of what this server wrote into the config root")
            }
            Self::RecordUnusable(problem) => write!(
                f,
                "the record of what this server wrote cannot be read: {problem}"
            ),
            Self::PendingUnusable(problem) => write!(
                f,
                "the record of the lists that a pass of the watcher owes, {}, does not read: \
                 {problem}. No edit of a file is applied until it is set aside: stop the server \
                 and run `tadoru config recover-pending`",
                pending::FILE
            ),
        }
    }
}

/// Compares the config root with what is running, and makes commands.
pub struct Reconciler {
    manager: Arc<ConfigManager>,
    /// The damaged files of a revision that a pass has logged already, so each is logged once
    /// rather than on every pass. Later passes still report them in [`Reconciled::damaged`].
    logged: std::sync::Mutex<std::collections::BTreeSet<(u64, PathBuf)>>,
}

impl Reconciler {
    pub fn new(manager: Arc<ConfigManager>) -> Self {
        Self {
            manager,
            logged: std::sync::Mutex::default(),
        }
    }

    /// Forget what was logged for any revision but `revision`, the one a pass compares with. The
    /// damage of a revision that no longer runs is no longer news, and keeping it grew the set
    /// with every damaged revision for as long as the server ran. Found by review.
    fn forget_logged_except(&self, revision: u64) {
        self.logged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(seen, _)| *seen == revision);
    }

    /// The damaged files of `revision` among `damaged` that no pass has logged yet. Each comes
    /// back once, and is noted as logged.
    fn first_seen<'d>(
        &self,
        revision: u64,
        damaged: &'d [(PathBuf, crate::error::Logged)],
    ) -> Vec<&'d (PathBuf, crate::error::Logged)> {
        let mut logged = self
            .logged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        damaged
            .iter()
            .filter(|(path, _)| logged.insert((revision, path.clone())))
            .collect()
    }

    /// Log the damaged files of `revision` that a put-back did not write and no pass logged
    /// before, and add each to `reconciled`. A damaged generation file is no work of this server's
    /// to put back: putting it back wrote the damaged bytes into the config root again on every
    /// pass, and nothing said so. Review found it, and then the same line logged on every pass.
    fn report_damaged(
        &self,
        revision: u64,
        damaged: Vec<(PathBuf, crate::error::Logged)>,
        reconciled: &mut Reconciled,
    ) {
        for (path, problem) in self.first_seen(revision, &damaged) {
            tracing::error!(
                file = %path.display(),
                revision,
                %problem,
                "the running revision does not hold this file as it was recorded, so it is not \
                 put back into the config root. Roll back to a revision that verifies, or \
                 restore from a backup"
            );
        }
        reconciled
            .damaged
            .extend(damaged.into_iter().map(|(path, _)| path));
    }

    /// Compare everything, and turn what a person changed into commands.
    ///
    /// The reading, the deciding and the applying happen under one lock. Doing
    /// the first two outside it let a command land in between, so a projection
    /// could be read as somebody's edit and older text written over a newer
    /// command. Found by review.
    ///
    /// One command per file, not one per batch. Two files edited together
    /// become two commands and two revisions, which sounds worse and is better:
    /// the two edits arrive at whatever moment the editor finished, so a batch
    /// boundary would be an accident of timing, and a failure in one file would
    /// reject the other.
    ///
    /// A zone is the exception, because a zone is several files and half of one
    /// is refused. [`grouped`] says why.
    pub fn reconcile(&self, now: i64) -> Result<Reconciled, CommandError> {
        self.reconcile_with(Again::Never, now)
    }

    /// [`Reconciler::reconcile`] for the pass of a start, before anything reads the
    /// configuration. An edit whose newest attempt was refused is judged again as a new attempt,
    /// while fewer than [`START_ATTEMPTS`] of its attempts were refused (ADR-200). Its refusal can
    /// have come from the machine, the build or a stop of the last run, which a start can have
    /// changed. Every later pass answers with the newest refusal, so no pass records a row of its
    /// own for an edit that stays refused.
    pub fn reconcile_at_start(&self, now: i64) -> Result<Reconciled, CommandError> {
        self.reconcile_with(Again::Below(START_ATTEMPTS), now)
    }

    /// A pass, where `again` says what an edit whose newest attempt was refused gets.
    fn reconcile_with(&self, again: Again, now: i64) -> Result<Reconciled, CommandError> {
        let root = self.manager.roots().config.path.clone();
        let manager = Arc::clone(&self.manager);

        let (outcomes, pass) = self.manager.apply_all_with(
            |revision| decide(&manager, &root, revision),
            again,
            now,
        )?;
        self.forget_logged_except(pass.revision);

        // Once for each freeze in the process, whichever reconciler sees it first: the one of the
        // start, or the one of the watcher.
        for (zone, held) in &pass.waiting {
            if !self.manager.first_wait(zone, held) {
                continue;
            }
            match held {
                // A stub takes no thaw: its files wait for the start, and a stub takes no hand edit
                // after it either (ADR-332, review SR-A-004).
                Held::Frozen(frozen) if self.manager.runs_as_stub_now(zone) => tracing::info!(
                    %zone,
                    serial = frozen.serial,
                    "{}",
                    STUB_WAITS
                ),
                Held::Frozen(frozen) => tracing::info!(
                    %zone,
                    serial = frozen.serial,
                    "the zone is frozen, and the files of the zone wait for its thaw"
                ),
                Held::Unread(why) => tracing::warn!(
                    %zone,
                    %why,
                    "the journal of the zone does not say whether it is frozen, so its files wait \
                     for the replay of the start"
                ),
                Held::Doubted(way_out) => tracing::warn!(
                    %zone,
                    %way_out,
                    "the freeze state of the zone is not certain, so its files wait for a \
                     statement of its freeze state and a start"
                ),
                Held::Free => {}
            }
        }
        // A frozen zone renamed and edited: its new directory waits, said once in the process for
        // each new zone and each vanished zone.
        let first = self.manager.first_moves(&pass.moves);
        // A vanished zone whose freeze state is in doubt waits for a statement, not a thaw, so it
        // gets a line of its own and stays out of the line of the frozen zones (A-006).
        let (doubted, first): (Vec<_>, Vec<_>) = first
            .into_iter()
            .partition(|(_, from)| matches!(pass.waiting.get(from), Some(Held::Doubted(_))));
        for (zone, from) in &doubted {
            if let Some(Held::Doubted(way_out)) = pass.waiting.get(from) {
                tracing::warn!(
                    %zone,
                    %from,
                    %way_out,
                    "the directory of a zone whose freeze state is not certain is gone and a new \
                     zone is there, so the new zone waits as that zone moved there, until a \
                     statement of its freeze state and a start"
                );
            }
        }
        if !first.is_empty() {
            let zones: std::collections::BTreeSet<&ZoneId> =
                first.iter().map(|(zone, _)| zone).collect();
            let from: std::collections::BTreeSet<&ZoneId> =
                first.iter().map(|(_, from)| from).collect();
            let list = |set: &std::collections::BTreeSet<&ZoneId>| {
                set.iter()
                    .map(|zone| zone.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let frozen =
                |vanished: &&ZoneId| !matches!(pass.waiting.get(*vanished), Some(Held::Doubted(_)));
            let gone_count = pass
                .moves
                .values()
                .flatten()
                .filter(frozen)
                .collect::<std::collections::BTreeSet<_>>()
                .len();
            let new_count = pass
                .moves
                .values()
                .filter(|from| from.iter().any(|vanished| frozen(&vanished)))
                .count();
            if gone_count == 1 && new_count == 1 {
                tracing::warn!(
                    zone = list(&zones),
                    from = list(&from),
                    "the directory of a frozen zone is gone and a new zone is there, so the new \
                     zone waits as the frozen zone moved there, until its thaw"
                );
            } else {
                let gone = match gone_count {
                    1 => "the directory of a frozen zone is gone",
                    _ => "the directories of frozen zones are gone",
                };
                let new = match new_count {
                    1 => "a new zone is there",
                    _ => "new zones are there",
                };
                let thawed = match gone_count {
                    1 => "that zone is thawed",
                    _ => "those zones are thawed",
                };
                tracing::warn!(
                    zones = list(&zones),
                    from = list(&from),
                    "{gone} and {new}, and it is not clear which moved where, so every new zone \
                     waits until {thawed}"
                );
            }
        }
        let mut reconciled = Reconciled {
            unjudged: pass.unjudged,
            waiting: pass.waiting.into_keys().collect(),
            ..Reconciled::default()
        };
        let deleted = pass.deleted;
        let touched = pass.paths;
        let mut refused_deletions = Vec::new();

        // Files this server wrote and did not finish writing. Noticing them was
        // not enough: nothing put them back until the next command or the next
        // start. Found by review.
        let stale = pass.stale;
        if !stale.is_empty() {
            match self.manager.reproject() {
                Ok(done) => {
                    tracing::info!(
                        files = done.written.len(),
                        "put back what this server wrote and did not finish writing"
                    );
                    reconciled.restored = done.written;
                    self.report_damaged(pass.revision, done.damaged, &mut reconciled);
                }
                Err(error) => tracing::error!(
                    error = %error.logged(),
                    "could not put back what this server wrote"
                ),
            }
        }
        for outcome in outcomes {
            let (id, reason, logged) = match outcome {
                CommandOutcome::Applied(applied) => {
                    tracing::info!(
                        command = %applied.id,
                        revision = applied.revision,
                        files = %files_of(&touched, &applied.id),
                        "an edit became a revision"
                    );
                    reconciled.applied.push((applied.id, applied.revision));
                    continue;
                }
                CommandOutcome::Unchanged(_) => continue,
                CommandOutcome::Refused(id, reason, logged) => (id, reason, Some(logged)),
                // The ledger keeps the text of the refusal alone, which can quote a value, so
                // its line names the command and no reason (task 8s).
                CommandOutcome::RefusedBefore(id, reason) => (id, reason, None),
            };
            let answered = logged.is_none();
            let logged = logged.map_or_else(
                || String::from("refused before, as the ledger says"),
                |logged| logged.to_string(),
            );
            // A refusal that the ledger answered under a bound is one that reached that bound,
            // the one this pass used, which says so with the way out (review DI-K02).
            if let (true, Again::Below(bound)) = (answered, again) {
                tracing::warn!(
                    command = %id,
                    reason = %logged,
                    files = %files_of(&touched, &id),
                    refused = bound,
                    "an edit was refused {bound} times, so a start no longer judges it again. \
                     Edit the file, or apply it with `tadoru config apply`"
                );
            } else {
                tracing::warn!(
                    command = %id,
                    reason = %logged,
                    files = %files_of(&touched, &id),
                    "an edit was refused; the configuration that was running \
                     keeps running. `tadoru config validate` of the file gives the reason"
                );
            }
            // Only a refused **deletion** leaves the config root without a file. A refused edit
            // keeps the person's text. A start that no longer judges a deletion puts the file
            // back too (review DI-A03).
            if let Some(paths) = of_command(&deleted, &id) {
                refused_deletions.extend(paths.iter().cloned());
            }
            reconciled.refused.push((id, reason));
        }
        // A refused deletion leaves the config root without a file that is
        // still running. The person's refused **edit** keeps their text, so
        // they can fix it; a file that is simply gone has no text to keep.
        if !refused_deletions.is_empty() {
            match self.manager.restore_missing(&refused_deletions) {
                Ok(done) => {
                    if !done.written.is_empty() {
                        tracing::warn!(
                            files = done.written.len(),
                            "put back files whose deletion was refused"
                        );
                    }
                    reconciled.restored.extend(done.written);
                    self.report_damaged(pass.revision, done.damaged, &mut reconciled);
                }
                Err(error) => tracing::error!(
                    error = %error.logged(),
                    "could not put back a file whose deletion was refused"
                ),
            }
        }

        Ok(reconciled)
    }
}

/// The file names a command touched, joined for a log line.
///
/// `decide()` puts every command it makes into `touched`, so `id` always has
/// an entry. The "unknown" fallback only guards a broken future edit to that
/// invariant, and a debug build panics on it instead of logging it quietly.
fn files_of(
    touched: &std::collections::HashMap<CommandId, Vec<PathBuf>>,
    id: &CommandId,
) -> String {
    match of_command(touched, id) {
        Some(paths) if !paths.is_empty() => paths
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", "),
        entry => {
            debug_assert!(entry.is_some(), "decide() did not record files for {id}");
            "unknown".to_string()
        }
    }
}

/// The entry of the command of `id` in a map of the pass. An attempt of a command that was refused
/// before has a name of its own (ADR-200), and the pass knows the command by the name it made.
fn of_command<'m, T>(
    map: &'m std::collections::HashMap<CommandId, T>,
    id: &CommandId,
) -> Option<&'m T> {
    map.get(id).or_else(|| {
        map.iter()
            .find_map(|(base, entry)| id.is_attempt_of(base).then_some(entry))
    })
}

/// What one pass worked out, beside the commands it made.
///
/// It travels out of the closure `apply_all` runs, because the caller needs it
/// and the commands are not the whole of what the pass learned.
#[derive(Debug, Default)]
struct Pass {
    /// Files this server wrote and did not finish writing.
    stale: Vec<PathBuf>,
    /// The running revision the pass compared with.
    revision: u64,
    /// Which commands are deletions, so a refused deletion can be told from a
    /// refused edit without guessing. A list per command, because one command
    /// can delete the files of a zone together.
    deleted: std::collections::HashMap<CommandId, Vec<PathBuf>>,
    /// Every file each command touches, so the log can name it instead of only
    /// the command's id. A list per command, because [`grouped`] puts every
    /// zone file of the pass into one command, not only the files of one zone.
    paths: std::collections::HashMap<CommandId, Vec<PathBuf>>,
    /// The frozen zones whose changed files make no command, and how each is held
    /// ([`Waiting`]).
    waiting: std::collections::BTreeMap<ZoneId, Held>,
    /// The new zones that wait because the directory of a frozen zone vanished, with those zones
    /// ([`Waiting::moves`]).
    moves: std::collections::BTreeMap<ZoneId, Vec<ZoneId>>,
    /// Why nothing was judged, when nothing was.
    unjudged: Option<Unjudged>,
}

/// Turn what is in the config root into the commands that make it the running
/// configuration.
fn decide(
    manager: &ConfigManager,
    root: &Path,
    revision: u64,
) -> Result<(Vec<Command>, Pass), CommandError> {
    // The digest of each running file from its recorded manifest, not its bytes. So this pass holds
    // one file of the config root at a time, and the text of the files a person changed, rather
    // than the running set and the set on disk whole. Applying the commands it makes is another
    // matter: each one still reads the running set to build the next, and holds the edits beside
    // it (`09-authoritative-zones/04-zone-files.md`).
    let running = manager.recorded_digests(revision)?;

    // The lists of bytes that a pass before a stop owes (task 10d). A record that does not read
    // holds every file: an applied edit writes the generation over the root, and over a list that
    // it owes with it. A read that fails now starts no command, and the next pass reads again.
    let state = &manager.roots().state.path;
    let (on_disk, owed) = match manager.owed_lists(revision)? {
        OwedLists::Absent => (None, pending::Pending::default()),
        OwedLists::Kept { on_disk, live, .. } => (Some(on_disk), live),
        OwedLists::Unusable(problem) => {
            let why = Unjudged::PendingUnusable(problem);
            tracing::warn!("{why}");
            return Ok((
                Vec::new(),
                Pass {
                    unjudged: Some(why),
                    ..Pass::default()
                },
            ));
        }
        OwedLists::Unreadable(problem) => {
            return Err(CommandError::Invalid(crate::error::ConfigError::invalid(
                &state.join(pending::FILE),
                "pending",
                problem,
            )));
        }
    };

    let record = match Record::read(&manager.roots().state.path) {
        Record::Kept(record) => record,
        Record::Absent => {
            return without_a_record(manager, root, &running, Unjudged::NoRecord);
        }
        Record::Unusable(error) => {
            return without_a_record(
                manager,
                root,
                &running,
                // The summary, which names the file and the line: the text of the parser can
                // quote a value of the record (review LS1-A-001).
                Unjudged::RecordUnusable(error.logged().to_string()),
            );
        }
    };

    let mut waiting = Waiting::new(manager, &running, revision);
    // The edit that a bumped thaw or a moved serial of the running generation took is this
    // server's to write over while its projection has not landed, so it is stale, not an edit
    // (`bound_by_writes`).
    let bound = manager.bound_at(revision, &record)?;
    let lists = || running_lists(manager, revision);
    let spent = |path: &Path, digest: &[u8; 32]| manager.list_spent(path, digest);
    let changes = changes(
        root,
        &running,
        &record,
        &bound,
        &mut waiting,
        &lists,
        (&owed, &spent),
    )?;
    let moves = std::mem::take(&mut waiting.moves);
    let waiting = waiting.zones;
    let mut commands = Vec::new();
    let mut deleted = std::collections::HashMap::new();
    let mut paths = std::collections::HashMap::new();
    for group in grouped(changes.changes) {
        let touched: Vec<PathBuf> = group
            .iter()
            .map(|change| change.path().to_path_buf())
            .collect();
        let removed: Vec<PathBuf> = group
            .iter()
            .filter(|change| matches!(change, Change::Removed(_)))
            .map(|change| change.path().to_path_buf())
            .collect();
        let command = command_of(group, revision);
        if !removed.is_empty() {
            deleted.insert(command.id.clone(), removed);
        }
        paths.insert(command.id.clone(), touched);
        commands.push(command);
    }
    // Before the first command, and durably: the lists of bytes that come after a change of
    // `blocking.toml`, which can take their source away, and those that the record still owes.
    let owes = owed_by(&commands, &changes.owed);
    let written = manager.written_at(revision)?;
    manager.publish_owed(&written, on_disk.as_ref(), &owes)?;
    manager.forget_spent_lists();
    // A list that enters only from the record, said once its command is made (review PL10-A-004).
    for path in &changes.entered {
        tracing::info!(
            file = %path.display(),
            "a list file that is not text enters, as the pass before a stop took it, though no \
             path source names it now"
        );
    }

    Ok((
        commands,
        Pass {
            revision,
            stale: changes.stale,
            deleted,
            paths,
            waiting,
            moves,
            unjudged: None,
        },
    ))
}

/// Whether the configuration root holds an edit of a file of zone `zone` that the pass of the next
/// start takes in against `revision`, by the comparison of [`decide`], with nothing written: the
/// answer of a statement that a zone is not frozen says so (ADR-315). `None` where no record of
/// the projection is kept, so the pass judges nothing.
pub(crate) fn edit_waits(
    manager: &ConfigManager,
    zone: &ZoneId,
    revision: u64,
) -> Result<Option<bool>, CommandError> {
    let root = manager.roots().config.path.clone();
    let running = manager.recorded_digests(revision)?;
    // A pass that a record of owed lists holds judges nothing, as a pass with no record.
    let owed = match manager.owed_lists(revision)? {
        OwedLists::Absent => pending::Pending::default(),
        OwedLists::Kept { live, .. } => live,
        OwedLists::Unusable(_) | OwedLists::Unreadable(_) => return Ok(None),
    };
    let Record::Kept(record) = Record::read(&manager.roots().state.path) else {
        return Ok(None);
    };
    let mut waiting = Waiting::new(manager, &running, revision);
    let bound = manager.bound_at(revision, &record)?;
    let lists = || running_lists(manager, revision);
    let spent = |path: &Path, digest: &[u8; 32]| manager.list_spent(path, digest);
    let changes = changes(
        &root,
        &running,
        &record,
        &bound,
        &mut waiting,
        &lists,
        (&owed, &spent),
    )?;
    let directory = Path::new(crate::zones::DIR).join(zone.as_str());
    Ok(Some(
        waiting.zones.contains_key(zone)
            || changes
                .changes
                .iter()
                .any(|change| change.path().starts_with(&directory)),
    ))
}

/// What a pass does when there is no record to judge with.
///
/// Two cases, and only one of them can be settled here. A config root that is
/// **exactly** what is running holds nothing that differs from what the server
/// has, so nothing in it is anybody's edit, and the record is rebuilt from it
/// with nothing guessed. That is the ordinary way this heals: somebody deleted
/// the state file, or it never survived a copy.
///
/// A config root that differs is the case that must not be guessed. The
/// difference is either a save somebody made or text this server wrote and did
/// not finish writing, the two want opposite treatment, and nothing on disk
/// tells them apart. So the pass judges nothing, says so, and leaves both the
/// config root and the running generation exactly as they are. One command
/// through the write path puts the two in step and the record comes back with
/// it (`ConfigManager::project`).
fn without_a_record(
    manager: &ConfigManager,
    root: &Path,
    running: &Digests,
    why: Unjudged,
) -> Result<(Vec<Command>, Pass), CommandError> {
    // One walk gives both the digests to compare and the record to write, so the record names the
    // bytes that were compared, not a later look at them.
    let mut on_disk = Digests::new();
    let mut rebuilt = Projection::default();
    crate::command::walk_set(root, |path, contents, _| {
        rebuilt.set(&path, &contents);
        on_disk.insert(path, digest_of(&contents));
        Ok(())
    })
    .map_err(CommandError::Invalid)?;
    if *running == on_disk {
        rebuilt
            .write(&manager.roots().state.path)
            .map_err(CommandError::Invalid)?;
        tracing::warn!(
            %why,
            "rebuilt it from the config root, which holds exactly what is running"
        );
        return Ok((Vec::new(), Pass::default()));
    }

    // Which files disagree, because a refusal an operator cannot act on is a
    // refusal that helps nobody. Bounded, since the list is a log line and a
    // config root can hold ten thousand files.
    let mut differing: Vec<String> = running
        .keys()
        .chain(on_disk.keys())
        .filter(|path| running.get(*path) != on_disk.get(*path))
        .map(|path| path.display().to_string())
        .collect();
    differing.sort_unstable();
    differing.dedup();
    let listed = differing.len().min(DIFFERING_SHOWN);

    tracing::error!(
        %why,
        files = differing.len(),
        differing = differing[..listed].join(", "),
        "and the config root is not what is running, so nothing can say which \
         files somebody edited and which this server wrote and did not finish. \
         No edit is imported until the two agree or a command puts them in step"
    );
    Ok((
        Vec::new(),
        Pass {
            unjudged: Some(why),
            ..Pass::default()
        },
    ))
}

/// Every file in the config root that differs from what is running, split into
/// what a person did and what this server did not finish, in the order of their paths.
struct Changes {
    /// What a person did: an edit, a file they added, or one they deleted.
    changes: Vec<Change>,
    /// Files this server wrote and did not finish writing.
    stale: Vec<PathBuf>,
    /// The lists that the record still owes: those whose file holds the bytes of the record, that
    /// are not the bytes of the running revision, and that this process did not judge (task 10d).
    owed: pending::Pending,
    /// The lists of `owed` that no source names, which enter from the record alone.
    entered: Vec<PathBuf>,
}

/// The lists that the record owes after a walk, and whether this process judged a list.
type Owed<'o> = (&'o pending::Pending, &'o dyn Fn(&Path, &[u8; 32]) -> bool);

/// The lists of bytes that the commands of a pass owe, in the order of the commands: each one in a
/// command after the first command that changes `blocking.toml`, in any case, and each one that
/// `still` owes, so a second stop keeps it. A list in the command of `blocking.toml` itself applies
/// with it, so nothing can stop between the two.
fn owed_by(commands: &[Command], still: &pending::Pending) -> pending::Pending {
    let blocking = |path: &Path| path.as_os_str().eq_ignore_ascii_case(crate::blocking::FILE);
    let first = commands.iter().position(|command| {
        let mut paths = Vec::new();
        crate::command::touched_paths_of(&command.payload, &mut paths);
        paths.iter().any(|path| blocking(path))
    });
    let mut owes = pending::Pending::default();
    for (at, command) in commands.iter().enumerate() {
        let mut lists = Vec::new();
        crate::command::lists_of(&command.payload, &mut lists);
        for (path, digest) in lists {
            if first.is_some_and(|first| at > first) || still.owes(&path, &digest) {
                owes.owe(&path, digest);
            }
        }
    }
    owes
}

/// The list files that the `path` sources of the `blocking.toml` of revision `revision` name, or none
/// where it does not read.
fn running_lists(manager: &ConfigManager, revision: u64) -> std::collections::BTreeSet<PathBuf> {
    match manager.file_of(revision, Path::new(crate::blocking::FILE)) {
        Ok(Some(bytes)) => crate::blocking::list_paths_in(&bytes),
        _ => std::collections::BTreeSet::new(),
    }
}

/// `running_lists` gives the list files that the `path` sources of the running `blocking.toml`
/// name. A pass asks for them only where it met a file that is not text.
fn changes(
    root: &Path,
    running: &Digests,
    record: &Projection,
    bound: &crate::command::BoundWrites,
    waiting: &mut Waiting<'_>,
    running_lists: &dyn Fn() -> std::collections::BTreeSet<PathBuf>,
    (owed, spent): Owed<'_>,
) -> Result<Changes, CommandError> {
    let mut found: std::collections::BTreeMap<PathBuf, Change> = std::collections::BTreeMap::new();
    let mut stale = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    // The files that are not text, with whether they are edited and their bytes, judged once the
    // walk is done.
    let mut not_text: Vec<(PathBuf, bool, Vec<u8>)> = Vec::new();
    // The directories of zones, an empty one too, for the rule of a frozen zone moved away, from
    // the same walk as the files. They are noted once the walk is done, which is before anything
    // decides that a frozen zone is gone (`Waiting::walked`).
    let mut directories: Vec<PathBuf> = Vec::new();
    // The digest of each file that the record owes, as the walk read it.
    let mut observed: std::collections::BTreeMap<PathBuf, [u8; 32]> =
        std::collections::BTreeMap::new();
    let saw = |seen: &Path| directories.push(seen.to_path_buf());
    // One file of the config root at a time. The bytes of a file that is what is running go as soon
    // as its digest says so, and only the text of a file a person changed stays.
    crate::command::walk_set_seeing(root, saw, |path, contents, _| {
        // The walk says which directories of zones are there, for the rule of a frozen zone moved
        // away (`Waiting::saw`).
        waiting.saw(&path);
        if skipped(&path).is_some() {
            return Ok(());
        }
        seen.insert(path.clone());
        let there = running.get(&path);
        let digest = digest_of(&contents);
        if owed.digest_of(&path).is_some() {
            observed.insert(path.clone(), digest);
        }
        if there == Some(&digest) {
            return Ok(());
        }
        // A file of a frozen zone waits for its thaw, whoever wrote it and whatever it holds, so it
        // is no edit, no unfinished write of this server and no file that is not text. A file of a
        // zone that the revision does not hold is noted first, every one, so a frozen zone moved
        // there waits with its files once the walk is done, decided on all of them.
        waiting.note_new([(path.as_path(), contents.as_slice())]);
        if waiting.waits(&path).is_some() {
            return Ok(());
        }
        // It differs. Whether it is a person's or this server's unfinished work
        // is the question `03-generations.md` answers, and the answer is the
        // record of what this server last wrote. A record that cannot answer it
        // never reaches here: the pass judges nothing instead.
        if record.matches(&path, Some(&contents)) || bound.binds(&path, &digest_of(&contents)) {
            // This server's. Nothing here turns it into a command, or the
            // server would keep undoing its own configuration. The projection
            // is what puts it back.
            stale.push(path);
            return Ok(());
        }
        match (String::from_utf8(contents), there) {
            (Ok(text), Some(_)) => {
                found.insert(path.clone(), Change::Edited(path, text));
            }
            (Ok(text), None) => {
                found.insert(path.clone(), Change::Added(path, text));
            }
            (Err(error), there) => not_text.push((path, there.is_some(), error.into_bytes())),
        }
        Ok(())
    })
    .map_err(CommandError::Invalid)?;
    for directory in &directories {
        waiting.saw_directory(directory);
    }
    waiting.walked();
    // A zone that came from a frozen one waits as a whole, whichever of its files said so.
    found.retain(|path, _| waiting.waits(path).is_none());
    stale.retain(|path| waiting.waits(path).is_none());
    not_text.retain(|(path, _, _)| waiting.waits(path).is_none());
    // A list stays owed while its file holds the bytes of the record, those are not the bytes that
    // run, and no outcome of its command came in this process. A walk that sees it gone, changed or
    // running retires it, so a later save of the same bytes is no list that a pass owes.
    let mut still = owed.clone();
    // The lists that no source names and that the record alone makes named.
    let mut from_record = std::collections::BTreeSet::new();
    still.retain(|path, digest| {
        observed.get(path) == Some(digest)
            && running.get(path) != Some(digest)
            && !spent(path, digest)
    });
    // A file that is not text enters a revision where a `path` source names it as its list
    // (decision 419): a source of the running `blocking.toml`, or of the one that this walk found
    // changed, whether its check takes it or not (decision 423). Both, so a refused `blocking.toml`
    // does not hide a list that the running source still reads. No other read of `blocking.toml`.
    let named = match not_text.is_empty() {
        true => std::collections::BTreeSet::new(),
        false => {
            let mut named = running_lists();
            if let Some(Change::Edited(_, text) | Change::Added(_, text)) =
                found.get(Path::new(crate::blocking::FILE))
            {
                named.extend(crate::blocking::list_paths_in(text.as_bytes()));
            }
            // A source can name a file of a zone or a settings file, which takes no bytes: it
            // keeps the warning, and a refused change of it holds back no other change of the pass
            // (review LY-A-001).
            named.retain(|path| !crate::command::read_as_text(path));
            // A list that a pass before a stop owes, which no source may name now (task 10d).
            for (path, _) in still.lists() {
                if !named.contains(&path) && !crate::command::read_as_text(&path) {
                    from_record.insert(path.clone());
                    named.insert(path);
                }
            }
            named
        }
    };
    let (lists, not_text): (Vec<_>, Vec<_>) = not_text
        .into_iter()
        .partition(|(path, _, _)| named.contains(path));
    // Only a list that becomes a change here enters, so a stale one is no list that enters (review
    // PL10-K-001).
    let entered: Vec<PathBuf> = lists
        .iter()
        .filter(|(path, _, _)| from_record.contains(path))
        .map(|(path, _, _)| path.clone())
        .collect();
    for (path, edited, bytes) in lists {
        let change = match edited {
            true => Change::EditedBytes(path.clone(), bytes),
            false => Change::AddedBytes(path.clone(), bytes),
        };
        found.insert(path, change);
    }
    // Said after the walk, which can still refuse the whole root after it handed a file over. A file
    // that this server reads as text keeps the words it had. Any other file is a list that no
    // source names, and a source that names it in another case is said on its own (review
    // LY-A-002, LY-A-003).
    for (path, edited, _) in not_text {
        let folded = path.to_string_lossy().to_ascii_lowercase();
        let in_another_case = named
            .iter()
            .find(|name| name.to_string_lossy().to_ascii_lowercase() == folded);
        match (crate::command::read_as_text(&path), in_another_case, edited) {
            (false, Some(name), _) => tracing::warn!(
                file = %path.display(),
                source_path = %name.display(),
                "a file is not text, and a path source names it in another case, so it is left \
                 alone. Change path to the name of the file"
            ),
            (true, _, true) => tracing::warn!(
                file = %path.display(),
                "an edited file is not text, so it is left alone"
            ),
            (true, _, false) => tracing::warn!(
                file = %path.display(),
                "a new file is not text, so it is left alone"
            ),
            (false, None, true) => tracing::warn!(
                file = %path.display(),
                "an edited file is not text and no path source names it, so it is left alone"
            ),
            (false, None, false) => tracing::warn!(
                file = %path.display(),
                "a new file is not text and no path source names it, so it is left alone"
            ),
        }
    }

    for path in running.keys() {
        if seen.contains(path) || skipped(path).is_some() || waiting.waits(path).is_some() {
            continue;
        }
        if record.matches(path, None) {
            stale.push(path.clone());
        } else {
            found.insert(path.clone(), Change::Removed(path.clone()));
        }
    }
    stale.sort_unstable();
    Ok(Changes {
        changes: found.into_values().collect(),
        stale,
        owed: still,
        entered,
    })
}

/// What a person did to one file.
enum Change {
    Edited(PathBuf, String),
    Added(PathBuf, String),
    /// A list file that is not text, edited, where a `path` source names it (decision 419).
    EditedBytes(PathBuf, Vec<u8>),
    /// The same file, added.
    AddedBytes(PathBuf, Vec<u8>),
    Removed(PathBuf),
}

impl Change {
    fn path(&self) -> &Path {
        match self {
            Self::Edited(path, _)
            | Self::Added(path, _)
            | Self::EditedBytes(path, _)
            | Self::AddedBytes(path, _)
            | Self::Removed(path) => path,
        }
    }

    fn into_payload(self) -> Payload {
        match self {
            Self::Edited(path, content) => Payload::ReplaceFile { path, content },
            Self::Added(path, content) => Payload::CreateFile { path, content },
            Self::EditedBytes(path, content) => Payload::ReplaceBytes { path, content },
            Self::AddedBytes(path, content) => Payload::CreateBytes { path, content },
            Self::Removed(path) => Payload::DeleteFile { path },
        }
    }
}

/// One command per file, except that every zone change of one pass makes one command, and so does
/// each rename of the pass that changes the case of a name alone.
///
/// A zone is `zone.toml` with `records.zone`, and half a zone is a refused revision
/// (`04-blocking-and-first-deploy/10-local-zone-lite.md`). A person who adds a zone by hand
/// creates both files, so one pass sees both changes. As two commands they refuse each other:
/// the first carries a name with no records and the second records with no name, and neither
/// ever applies. As one `Batch` the zone arrives whole, which is what that payload says it is
/// for. Deleting a zone is the same story backwards. Review found this.
///
/// A pass compares the whole config root against what is running, so "of the pass" is every zone
/// difference that is not applied yet rather than the last save. A broken zone stays a difference,
/// so it joins this group every time and holds up a zone change saved after it. The operator fixes
/// that zone or moves it out of `zones/`. Review asked for this to be said here rather than left
/// to the reader, and `a_broken_zone_holds_up_a_zone_change_saved_later` pins it.
///
/// The group is every zone of the pass rather than each zone on its own, because the zones
/// validate against each other: two of them cannot hold one apex name. Renaming a zone
/// directory is one removal and one addition, and as two commands the order decides the
/// outcome. Adding first is refused for the duplicate apex, removing first then takes the zone
/// away, so a rename lost the zone. Two zones trading names cannot pass at all. One command
/// carries the whole rename, and review found the hole.
///
/// A rename by hand that changes the case of a name alone is the same story. It is one removal
/// and one addition whose paths differ in ASCII case alone, and the write path refuses two such
/// paths in one set (task 17a3 of `12-zone-replication/01-serial-witness.md`). As two commands
/// the addition, which sorts first, meets the old name and is refused. So the removal and the
/// addition make one command. A rename is known by the first entry whose spelling changes, so a
/// directory renamed with all its files is one command, and a rename below it joins it. Two
/// renames that share no such entry are two commands, so a refused one does not hold up the other.
/// A rename with one side in a zone, such as `zones/` renamed to `Zones/`, goes with the zones,
/// so the zones are never removed without the other side.
///
/// Everything else keeps one command per file, for the reason [`Reconciler::reconcile`] gives:
/// two files edited together were edited at whatever moment the editor finished, so a batch
/// boundary drawn around them would be an accident of timing. A zone directory is not timing.
fn grouped(changes: Vec<Change>) -> Vec<Vec<Change>> {
    use std::collections::{BTreeMap, BTreeSet};
    let fold = |path: &Path| path.to_string_lossy().to_ascii_lowercase();
    // The spellings of each fold that a pass adds and removes.
    let mut sides: BTreeMap<String, (Vec<&Path>, Vec<&Path>)> = BTreeMap::new();
    for change in &changes {
        match change {
            Change::Added(path, _) | Change::AddedBytes(path, _) => {
                sides.entry(fold(path)).or_default().0.push(path);
            }
            Change::Removed(path) => sides.entry(fold(path)).or_default().1.push(path),
            Change::Edited(..) | Change::EditedBytes(..) => {}
        }
    }
    // A rename, an addition and a removal of one fold, by the fold of the first entry whose
    // spelling changes. The two spellings fold alike, so they have as many parts.
    let mut renames: BTreeMap<String, String> = BTreeMap::new();
    for (path, (added, removed)) in &sides {
        let mut first = usize::MAX;
        for new in added {
            for old in removed {
                let at = new
                    .components()
                    .zip(old.components())
                    .position(|(new, old)| new != old)
                    .unwrap_or(usize::MAX);
                first = first.min(at);
            }
        }
        if let Some(new) = added.first().filter(|_| first != usize::MAX) {
            let entry: PathBuf = new.components().take(first + 1).collect();
            renames.insert(path.clone(), fold(&entry));
        }
    }
    // A rename below another one joins it.
    let entries: BTreeSet<String> = renames.values().cloned().collect();
    for entry in renames.values_mut() {
        if let Some(above) = entries
            .iter()
            .filter(|above| Path::new(entry.as_str()).starts_with(above.as_str()))
            .min_by_key(|above| above.len())
        {
            *entry = above.clone();
        }
    }
    let rename_of = |change: &Change| match change {
        Change::Added(path, _) | Change::AddedBytes(path, _) | Change::Removed(path) => {
            renames.get(&fold(path)).cloned()
        }
        Change::Edited(..) | Change::EditedBytes(..) => None,
    };
    let with_the_zones: BTreeSet<String> = changes
        .iter()
        .filter(|change| in_a_zone(change.path()))
        .filter_map(&rename_of)
        .collect();

    let mut groups: Vec<Vec<Change>> = Vec::new();
    let mut zones: Option<usize> = None;
    let mut at_rename: BTreeMap<String, usize> = BTreeMap::new();
    for change in changes {
        let rename = rename_of(&change);
        let zone = in_a_zone(change.path())
            || rename
                .as_ref()
                .is_some_and(|entry| with_the_zones.contains(entry));
        let at = match (zone, rename) {
            (true, _) => &mut zones,
            (false, Some(entry)) => {
                let at = at_rename.entry(entry).or_insert(groups.len());
                match groups.get_mut(*at) {
                    Some(group) => group.push(change),
                    None => groups.push(vec![change]),
                }
                continue;
            }
            (false, None) => {
                groups.push(vec![change]);
                continue;
            }
        };
        match *at {
            Some(at) => groups[at].push(change),
            None => {
                *at = Some(groups.len());
                groups.push(vec![change]);
            }
        }
    }
    groups
}

/// Whether a path is a file of a zone.
///
/// A path under `zones/` that is not a zone's file is not one: the write path refuses it, and
/// grouping it with the zones would make their edit fail with it.
fn in_a_zone(path: &Path) -> bool {
    matches!(
        crate::zones::placement_of(path),
        Ok(crate::zones::Placement::Part(..))
    )
}

/// One group's command.
fn command_of(mut group: Vec<Change>, revision: u64) -> Command {
    let payload = if group.len() == 1 {
        group.remove(0).into_payload()
    } else {
        Payload::Batch(group.into_iter().map(Change::into_payload).collect())
    };
    Command {
        id: crate::command::command_id("fs", &payload, revision),
        origin: ChangeOrigin::Filesystem,
        // Whatever is current. The person edited a file, not a revision,
        // and there is nothing for them to have been looking at.
        revision: None,
        payload,
    }
}

/// Why the walk of the config root skips a path, where it does.
///
/// The walk, the watcher, the readers of a revision and the write path all ask [`skipped`], so a
/// command cannot write a file that the next read of the set drops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Skipped {
    /// `bootstrap.toml` at the top of the config root, or a path inside a directory of that name.
    Bootstrap,
    /// A name that starts with this entry of [`SKIPPED_STARTS`].
    Starts(&'static str),
    /// A name that ends with this entry of [`SKIPPED_ENDS`].
    Ends(&'static str),
}

impl std::fmt::Display for Skipped {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bootstrap => write!(
                out,
                "is {} or a path inside it, and that file says where the roots are and is no \
                 file of a revision",
                crate::Bootstrap::FILE
            ),
            Self::Starts(start) => write!(out, "has a name that starts with `{start}`"),
            Self::Ends(end) => write!(out, "has a name that ends with `{end}`"),
        }
    }
}

/// Why the walk of the config root skips `path`, a path from the config root, or `None` where the
/// walk reads it.
///
/// Anything beginning with a dot, which covers `.swp` files and `.#lock` links, plus the tilde
/// files editors leave and the temporary names this server's own atomic write uses.
pub(crate) fn skipped(path: &Path) -> Option<Skipped> {
    // `bootstrap.toml` says where everything lives and nothing else. It is
    // root-owned and read-only to the service account
    // (`00-project/05-storage-layout.md`), so it is not a file this server writes:
    // outside the generation model, no revision carries it, and a rollback or a
    // restore cannot move the roots underneath a running server. Found by review.
    // The first component, and not the whole path: the walk skips a top-level entry of that
    // name before it looks inside, so `bootstrap.toml/x` is skipped too. Review WN-001.
    let mut components = path.components();
    if components.next().map(|first| first.as_os_str())
        == Some(std::ffi::OsStr::new(crate::Bootstrap::FILE))
    {
        return Some(Skipped::Bootstrap);
    }
    path.components()
        .find_map(|component| skipped_name(component.as_os_str()))
}

/// Why one name is something an editor left behind, or `None` where it is not.
///
/// [`skipped`] takes a path from the config root, and this takes one name. A caller walking a
/// directory has the name and not the path, and the whole path is what the `bootstrap.toml` rule
/// above needs: that rule is about the top of the config root, so a zone directory holding a file
/// of that name must not skip it. Review found the two disagreeing.
pub(crate) fn skipped_name(name: &std::ffi::OsStr) -> Option<Skipped> {
    let name = name.to_string_lossy();
    SKIPPED_STARTS
        .iter()
        .find(|start| name.starts_with(*start))
        .map(|start| Skipped::Starts(start))
        .or_else(|| {
            SKIPPED_ENDS
                .iter()
                .find(|end| name.ends_with(*end))
                .map(|end| Skipped::Ends(end))
        })
}

/// How the name of a file an editor has not finished starts.
///
/// Two lists rather than a chain of calls, because `manual/zones.md` publishes this rule to
/// whoever writes a zone, and a test in [`crate::zones`] holds the page to these two names.
/// Review asked for it: the page promised a skip that nothing held the code to.
pub(crate) const SKIPPED_STARTS: [&str; 1] = ["."];

/// How the name of a file an editor left behind ends. Published the same way.
pub(crate) const SKIPPED_ENDS: [&str; 2] = ["~", ".tmp"];

/// Watches the config directory and reconciles when something happens.
///
/// A thread of its own rather than a tokio task, because everything it calls is
/// synchronous and takes the config manager's lock. Putting that on the async
/// runtime would block a worker for the length of a command.
pub struct Watcher {
    /// Dropping this stops the thread.
    stop: std::sync::mpsc::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Watcher {
    /// Start watching, and reconcile once now.
    ///
    /// The directory, not the files in it. Watching a file follows the old
    /// inode, and an editor that writes beside the file and renames over it
    /// leaves the watch on a file nobody will write again.
    ///
    /// A watch that cannot be set up is logged and not fatal: the timer alone
    /// still catches everything, more slowly. That is the same fallback a
    /// filesystem which delivers no events gets, and most network filesystems
    /// are one.
    pub fn start(manager: Arc<ConfigManager>, clock: fn() -> i64) -> Self {
        let (stop, stopped) = std::sync::mpsc::channel();
        let root = manager.roots().config.path.clone();

        let thread = std::thread::Builder::new()
            .name("config-watcher".into())
            .spawn(move || run(&manager, &root, &stopped, clock))
            .ok();

        if thread.is_none() {
            tracing::error!(
                "could not start the configuration watcher; edits to config files \
                 will not be noticed"
            );
        }
        Self { stop, thread }
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The loop: wait for an event or the timer, settle, then compare everything.
fn run(
    manager: &Arc<ConfigManager>,
    root: &Path,
    stopped: &std::sync::mpsc::Receiver<()>,
    clock: fn() -> i64,
) {
    use notify::Watcher as _;

    let reconciler = Reconciler::new(Arc::clone(manager));
    let (events, arrived) = std::sync::mpsc::channel();

    // Kept alive for as long as this loop runs. Dropping it stops the events.
    let watching = notify::recommended_watcher(move |event| {
        let _ = events.send(event);
    })
    .and_then(|mut watcher| {
        watcher.watch(root, notify::RecursiveMode::Recursive)?;
        Ok(watcher)
    });
    if let Err(error) = &watching {
        tracing::warn!(
            %error,
            directory = %root.display(),
            "cannot watch the configuration directory; falling back to the timer"
        );
    }

    // Once at startup, which is what catches an edit made while stopped. No
    // quiet period here, because this runs before anything reads the
    // configuration. A write that is in flight at this moment can be read
    // halfway, which is the bounded damage any in-place rewrite has.
    reconcile_once(&reconciler, clock);

    // Polled rather than waiting out the whole interval, so stopping is prompt.
    // Waiting on the events alone for `RECONCILE_EVERY` meant a shutdown took
    // up to thirty seconds, because nothing looked at the stop channel until
    // the timer came round.
    let mut last = std::time::Instant::now();
    let mut settle_at: Option<std::time::Instant> = None;

    loop {
        if stopped.recv_timeout(POLL).is_ok() {
            return;
        }

        // An event is a hint: it decides when to look, and nothing is read from
        // it. Several in a row push the moment back, which is what turns an
        // editor's repeated writes into one read.
        let mut woken = false;
        while arrived.try_recv().is_ok() {
            woken = true;
        }
        if woken {
            settle_at = Some(std::time::Instant::now() + QUIET);
        }

        let settled = settle_at.is_some_and(|at| std::time::Instant::now() >= at);
        let due = last.elapsed() >= RECONCILE_EVERY;
        if !settled && !due {
            continue;
        }

        settle_at = None;
        last = std::time::Instant::now();
        reconcile_once(&reconciler, clock);
    }
}

fn reconcile_once(reconciler: &Reconciler, clock: fn() -> i64) {
    match reconciler.reconcile(clock()) {
        Ok(done) if !done.is_empty() => tracing::info!(
            applied = done.applied.len(),
            refused = done.refused.len(),
            "the configuration files changed"
        ),
        Ok(_) => {}
        Err(error) => {
            tracing::error!(error = %error.logged(), "could not compare the configuration files")
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::roots::{Decided, Roots, Source};
    use tadoru_core::CommandState;

    /// The files of one pass, each left for its own command (task 10c).
    mod pass;

    /// A list of bytes whose source the save takes away survives a stop (task 10d).
    mod owed;

    fn setup() -> (tempfile::TempDir, Arc<ConfigManager>, Reconciler) {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        crate::prepare(&roots).unwrap();
        let manager = Arc::new(ConfigManager::open(&roots).unwrap());
        let reconciler = Reconciler::new(Arc::clone(&manager));
        (dir, manager, reconciler)
    }

    /// Something has to be running before an edit is a difference from
    /// anything, so every test starts by making a revision.
    fn first_revision(manager: &ConfigManager) {
        let command = Command {
            id: CommandId::new("start").unwrap(),
            origin: ChangeOrigin::Api {
                user: "test".into(),
            },
            revision: None,
            payload: Payload::ReplaceFile {
                path: PathBuf::from("server.toml"),
                content: "# the beginning\n".into(),
            },
        };
        manager.submit(command, 100).unwrap();
    }

    fn config(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("config")
    }

    /// Wait until something is true, and fail the test when it never is.
    ///
    /// The wait is well past the quiet period and under [`RECONCILE_EVERY`], so what
    /// passes here passed on the event path rather than on the fallback timer.
    ///
    /// Ten seconds was that, until a loaded machine said otherwise. Every test in this
    /// group runs in one binary with a watcher of its own, and two of them failed at
    /// random in a full run and passed alone. A wait is a bound on a property rather
    /// than a measurement of one, so it is generous.
    ///
    /// A timeout panics, naming what it waited for. Returning quietly let the
    /// test carry on and fail further down on something unrelated, which is a
    /// failure that sends the reader to the wrong place. Found by review.
    const WAIT_FOR_THE_WATCHER: Duration = Duration::from_secs(20);

    fn wait_until(what: &str, condition: impl Fn() -> bool) {
        let stop = std::time::Instant::now() + WAIT_FOR_THE_WATCHER;
        while std::time::Instant::now() < stop {
            if condition() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("waited {WAIT_FOR_THE_WATCHER:?} for {what}");
    }

    /// The record of what this server wrote, for a test that reads it.
    ///
    /// Panics when there is none, because a test that means to inspect the
    /// record and finds nothing has already failed.
    fn record(manager: &ConfigManager) -> Projection {
        Record::read(&manager.roots().state.path)
            .usable()
            .expect("there is a record to read")
    }

    /// Wait until this revision is the running one.
    fn wait_for(manager: &ConfigManager, revision: u64) {
        wait_until(&format!("revision {revision} to be running"), || {
            manager.generations().current().unwrap() == Some(revision)
        });
    }

    /// A removal and an addition whose paths differ in ASCII case alone make one command, and a
    /// directory renamed that way makes one command with all its files, and with a rename below it
    /// (A-A3-003 of task 17a3). Two renames that share no entry are two commands, so a refused one
    /// does not hold up the other (R-A3B-001). A rename whose one side is in a zone, `zones/`
    /// renamed to `Zones/`, goes with the zones, so the removal of the zone never lands without
    /// its other side. Other changes keep a command each. Break: one group for every rename of the
    /// pass, and `Notes.md` joins `Docs/`.
    #[test]
    fn a_rename_in_case_alone_makes_one_command() {
        let added = |path: &str| Change::Added(PathBuf::from(path), String::new());
        let removed = |path: &str| Change::Removed(PathBuf::from(path));
        let changes = vec![
            added("Docs/a.md"),
            added("Docs/b.md"),
            added("Docs/sub/c.md"),
            added("NOTES.md"),
            added("README.md"),
            added("Zones/a/zone.toml"),
            added("docs/SUB/d.md"),
            removed("docs/a.md"),
            removed("docs/b.md"),
            removed("docs/sub/c.md"),
            removed("docs/sub/d.md"),
            Change::Edited(PathBuf::from("server.toml"), String::new()),
            added("t.md"),
            removed("u.md"),
            removed("notes.md"),
            removed("readme.md"),
            removed("zones/a/zone.toml"),
        ];
        let paths: Vec<Vec<String>> = grouped(changes)
            .iter()
            .map(|group| {
                group
                    .iter()
                    .map(|change| change.path().display().to_string())
                    .collect()
            })
            .collect();
        assert_eq!(
            paths,
            [
                vec![
                    "Docs/a.md",
                    "Docs/b.md",
                    "Docs/sub/c.md",
                    "docs/SUB/d.md",
                    "docs/a.md",
                    "docs/b.md",
                    "docs/sub/c.md",
                    "docs/sub/d.md",
                ],
                vec!["NOTES.md", "notes.md"],
                vec!["README.md", "readme.md"],
                vec!["Zones/a/zone.toml", "zones/a/zone.toml"],
                vec!["server.toml"],
                vec!["t.md"],
                vec!["u.md"],
            ]
        );
    }

    #[test]
    fn an_edit_becomes_a_revision_with_origin_filesystem() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        std::fs::write(config(&dir).join("server.toml"), "# typed by hand\n").unwrap();
        let done = reconciler.reconcile(200).unwrap();

        assert_eq!(done.applied.len(), 1, "{done:?}");
        assert_eq!(manager.generations().current().unwrap(), Some(2));
        assert_eq!(
            std::fs::read_to_string(manager.generations().directory(2).join("server.toml"))
                .unwrap(),
            "# typed by hand\n"
        );

        let row = manager.audit(0, 10).unwrap();
        assert_eq!(row[0].origin, ChangeOrigin::Filesystem);
        assert_eq!(row[0].revision, Some(2));
    }

    /// Reading the same content again makes no second revision. The identifier
    /// comes from what is being applied, so a file that has not changed is the
    /// command that was already applied.
    #[test]
    fn an_unchanged_file_makes_no_revision() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        std::fs::write(config(&dir).join("server.toml"), "# typed by hand\n").unwrap();
        reconciler.reconcile(200).unwrap();
        assert_eq!(manager.generations().current().unwrap(), Some(2));

        // Again, over a config root that now matches what is running.
        let done = reconciler.reconcile(300).unwrap();
        assert!(done.is_empty(), "{done:?}");
        assert_eq!(manager.generations().current().unwrap(), Some(2));

        // And again after writing the identical bytes back, which is what an
        // editor that saves without changing anything does.
        std::fs::write(config(&dir).join("server.toml"), "# typed by hand\n").unwrap();
        assert!(reconciler.reconcile(400).unwrap().is_empty());
        assert_eq!(manager.generations().current().unwrap(), Some(2));
    }

    /// A rename over the file is what `vim` and `sed -i` do, and it is the case
    /// that matters most.
    #[test]
    fn a_rename_over_the_file_is_picked_up() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        let target = config(&dir).join("server.toml");
        let beside = config(&dir).join("server.toml.new");
        std::fs::write(&beside, "# written beside and renamed\n").unwrap();
        std::fs::rename(&beside, &target).unwrap();

        let done = reconciler.reconcile(200).unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
        assert_eq!(manager.generations().current().unwrap(), Some(2));
    }

    /// A damaged edit is refused, the reason is recorded, and what was running
    /// keeps running.
    #[test]
    fn a_damaged_edit_is_refused_and_the_old_configuration_keeps_serving() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        std::fs::write(config(&dir).join("server.toml"), "forwarders = \n").unwrap();
        let done = reconciler.reconcile(200).unwrap();

        assert_eq!(done.refused.len(), 1, "{done:?}");
        assert!(done.refused[0].1.contains("server.toml"), "{done:?}");
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(1),
            "a damaged edit became a revision"
        );

        // The reason is in the log, which is what an operator reads.
        let audit = manager.audit(0, 10).unwrap();
        assert!(
            audit.iter().any(|row| row.problem.is_some()),
            "the refusal was not recorded"
        );
    }

    /// A manager on the roots under `dir` whose preflight refuses while `refusing` holds, as a port
    /// in use or a certificate file not there yet refuses. A new one on the same roots is a start.
    fn started(
        dir: &tempfile::TempDir,
        refusing: &Arc<std::sync::atomic::AtomicBool>,
    ) -> Arc<ConfigManager> {
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        let refuses = Arc::clone(refusing);
        let manager = ConfigManager::open(&roots)
            .unwrap()
            .with_preflight(Box::new(move |_snapshot| {
                match refuses.load(std::sync::atomic::Ordering::SeqCst) {
                    true => Err("the port is in use".to_string()),
                    false => Ok(()),
                }
            }));
        manager.recover(50).unwrap();
        Arc::new(manager)
    }

    /// Each row of the history as (revision, state, name), newest first.
    fn history(manager: &ConfigManager) -> Vec<(Option<u64>, CommandState, String)> {
        manager
            .revisions(None, 20)
            .unwrap()
            .into_iter()
            .map(|row| (row.revision, row.state, row.id.as_str().to_string()))
            .collect()
    }

    /// An edit that the machine refused is judged again by the pass of the next start, and lands
    /// once the machine takes it. Before ADR-200 the start answered "already refused" with the old
    /// reason, for as long as the file and the revision stayed.
    #[test]
    fn a_refused_edit_is_judged_again_at_the_next_start() {
        let (dir, manager, _) = setup();
        first_revision(&manager);
        drop(manager);
        let refusing = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let manager = started(&dir, &refusing);
        let reconciler = Reconciler::new(Arc::clone(&manager));
        std::fs::write(config(&dir).join("server.toml"), "max_retries = 4\n").unwrap();
        assert_eq!(reconciler.reconcile(200).unwrap().refused.len(), 1);
        // A later pass of the same run answers with the refusal and records nothing.
        let rows = history(&manager);
        assert_eq!(reconciler.reconcile(210).unwrap().refused.len(), 1);
        assert_eq!(
            history(&manager),
            rows,
            "a pass recorded the refused edit again"
        );
        drop((reconciler, manager));

        refusing.store(false, std::sync::atomic::Ordering::SeqCst);
        let manager = started(&dir, &refusing);
        let mut done = None;
        let said = logged(|| {
            done = Some(Reconciler::new(Arc::clone(&manager)).reconcile_at_start(300));
        });
        let done = done.unwrap().unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
        // The log names the file of the attempt, which is known by the name the pass made.
        assert!(
            said.contains("server.toml") && !said.contains("unknown"),
            "{said}"
        );
        assert_eq!(manager.generations().current().unwrap(), Some(3));
        let rows = history(&manager);
        assert_eq!(
            (rows[0].0, rows[0].1),
            (Some(3), CommandState::Activated),
            "{rows:?}"
        );
        assert_eq!(
            (rows[1].0, rows[1].1),
            (Some(2), CommandState::Failed),
            "{rows:?}"
        );
        assert_eq!(rows[0].2, format!("{}#3", rows[1].2), "{rows:?}");
    }

    /// An edit that the last run recorded and did not finish is judged again at the next start.
    /// Before, the recovery wrote it off and the start answered "already refused: the server
    /// stopped before this was staged" for an edit nobody refused.
    #[test]
    fn an_edit_the_last_run_did_not_finish_is_judged_again() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        std::fs::write(config(&dir).join("server.toml"), "max_retries = 4\n").unwrap();
        crate::command::CRASH_BEFORE
            .with(|crash| crash.set(Some(crate::command::CrashBefore::Judge)));
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            reconciler.reconcile_at_start(200)
        }));
        crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
        assert!(crashed.is_err(), "the crash came");
        drop((reconciler, manager));

        let refusing = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let manager = started(&dir, &refusing);
        let done = Reconciler::new(Arc::clone(&manager))
            .reconcile_at_start(300)
            .unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
        assert!(done.refused.is_empty(), "{done:?}");
        assert_eq!(manager.generations().current().unwrap(), Some(3));
    }

    /// An edit that stays refused is judged again at a start until it was refused
    /// [`START_ATTEMPTS`] times, a refusal of a pass of the watcher counted too. The start after that
    /// answers with its newest refusal, records nothing and says the way out, and so does the
    /// watcher after the start pass. Each refusal names the row that holds it, an attempt with a
    /// name of its own after the first (reviews DI-A02 and DI-A04).
    #[test]
    fn a_lasting_refusal_stops_at_five_refusals() {
        let (dir, manager, _) = setup();
        first_revision(&manager);
        drop(manager);
        let refusing = Arc::new(std::sync::atomic::AtomicBool::new(true));
        std::fs::write(config(&dir).join("server.toml"), "max_retries = 4\n").unwrap();
        // The first refusal comes from a pass of the watcher, not from a start.
        {
            let manager = started(&dir, &refusing);
            Reconciler::new(Arc::clone(&manager))
                .reconcile(150)
                .unwrap();
            assert_eq!(history(&manager)[0].1, CommandState::Failed);
        }
        let mut last = String::new();
        for start in 0..START_ATTEMPTS + 1 {
            let manager = started(&dir, &refusing);
            let reconciler = Reconciler::new(Arc::clone(&manager));
            let mut done = None;
            last = logged(|| {
                done = Some(
                    reconciler
                        .reconcile_at_start(200 + i64::from(start))
                        .unwrap(),
                );
            });
            let done = done.unwrap();
            let newest = history(&manager)[0].2.clone();
            assert_eq!(done.refused.len(), 1, "start {start}: {done:?}");
            assert_eq!(
                done.refused[0].0.as_str(),
                newest,
                "start {start}: not the newest row"
            );
            // The pass of the watcher after the start pass records nothing more.
            let rows = history(&manager).len();
            reconciler.reconcile(400).unwrap();
            assert_eq!(history(&manager).len(), rows, "start {start}");
        }
        let manager = started(&dir, &refusing);
        let refused = history(&manager)
            .into_iter()
            .filter(|row| row.1 == CommandState::Failed)
            .count();
        assert_eq!(refused, START_ATTEMPTS as usize, "{:?}", history(&manager));
        assert!(last.contains("refused 5 times"), "{last}");
        assert!(last.contains("tadoru config apply"), "{last}");
    }

    /// The line of the bound names the bound that the pass used, not the bound of a start. Review
    /// DI-K02.
    #[test]
    fn the_line_of_the_bound_names_the_bound_of_the_pass() {
        let (dir, manager, _) = setup();
        first_revision(&manager);
        drop(manager);
        let refusing = Arc::new(std::sync::atomic::AtomicBool::new(true));
        std::fs::write(config(&dir).join("server.toml"), "max_retries = 4\n").unwrap();
        let manager = started(&dir, &refusing);
        let reconciler = Reconciler::new(Arc::clone(&manager));
        for at in 0..2 {
            reconciler
                .reconcile_with(Again::Below(2), 200 + at)
                .unwrap();
        }
        let said = logged(|| {
            reconciler.reconcile_with(Again::Below(2), 300).unwrap();
        });
        assert!(said.contains("refused 2 times"), "{said}");
        assert!(!said.contains("refused 5 times"), "{said}");
    }

    /// A refused deletion is put back at every start, the start that no longer judges it too.
    /// Review DI-A03 found the file left out of the config root once the bound was reached.
    #[test]
    fn a_refused_deletion_comes_back_once_it_is_no_longer_judged() {
        let (dir, manager, _) = setup();
        first_revision(&manager);
        drop(manager);
        let refusing = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let file = config(&dir).join("server.toml");
        for start in 0..START_ATTEMPTS + 1 {
            std::fs::remove_file(&file).unwrap();
            let manager = started(&dir, &refusing);
            let done = Reconciler::new(Arc::clone(&manager))
                .reconcile_at_start(200 + i64::from(start))
                .unwrap();
            assert_eq!(done.refused.len(), 1, "start {start}: {done:?}");
            assert!(
                file.exists(),
                "start {start}: the refused deletion was not put back"
            );
        }
    }

    /// A refused edit is not retried for ever. The identifier comes from the
    /// content, so the same broken file is the same command, and fixing it is a
    /// new one.
    #[test]
    fn a_refused_edit_is_not_retried_until_it_changes() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let target = config(&dir).join("server.toml");

        std::fs::write(&target, "forwarders = \n").unwrap();
        reconciler.reconcile(200).unwrap();
        let after_first = manager.audit(0, 100).unwrap().len();

        // The same broken content, again. No new command.
        reconciler.reconcile(300).unwrap();
        assert_eq!(
            manager.audit(0, 100).unwrap().len(),
            after_first,
            "the same broken file was recorded twice"
        );

        // Fixed, and it goes through. The refused attempt spent a revision
        // number, so this is 3 rather than 2: numbers are identifiers, not a
        // count of what is running (`04-command-write-path.md`).
        std::fs::write(&target, "# fixed\n").unwrap();
        let done = reconciler.reconcile(400).unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
        assert_eq!(manager.generations().current().unwrap(), Some(3));
        assert_eq!(
            std::fs::read_to_string(manager.generations().directory(3).join("server.toml"))
                .unwrap(),
            "# fixed\n"
        );
    }

    /// A file somebody adds becomes a revision that has it.
    #[test]
    fn a_new_file_is_picked_up() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        let notes = config(&dir).join("notes");
        std::fs::create_dir_all(&notes).unwrap();
        std::fs::write(notes.join("example.md"), "# a note somebody added\n").unwrap();

        let done = reconciler.reconcile(200).unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
        let revision = manager.generations().current().unwrap().unwrap();
        assert_eq!(
            std::fs::read_to_string(
                manager
                    .generations()
                    .directory(revision)
                    .join("notes/example.md")
            )
            .unwrap(),
            "# a note somebody added\n"
        );
    }

    /// A pass whose walk meets a directory swapped for a link makes no revision and reads nothing
    /// outside the config root. Once the directory is back, the next pass imports the edit. The
    /// hook swaps `notes` right before the open of the file in it, which a walk by path followed.
    #[cfg(unix)]
    #[test]
    fn a_pass_with_a_swapped_directory_makes_no_revision() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let before = manager.generations().current().unwrap();

        let notes = config(&dir).join("notes");
        std::fs::create_dir_all(&notes).unwrap();
        std::fs::write(notes.join("example.md"), "# a note somebody added\n").unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("example.md"), "outside\n").unwrap();
        let moved = dir.path().join("moved");

        let swapped = {
            let (notes, outside, moved) = (notes.clone(), outside.clone(), moved.clone());
            let mut once = true;
            crate::walk::hook(move |path, point| {
                if once && point == crate::walk::Point::File && path == notes.join("example.md") {
                    once = false;
                    std::fs::rename(&notes, &moved).unwrap();
                    std::os::unix::fs::symlink(&outside, &notes).unwrap();
                }
            })
        };
        let error = reconciler
            .reconcile(200)
            .expect_err("the link was followed");
        assert!(error.to_string().contains("symbolic link"), "{error}");
        assert_eq!(manager.generations().current().unwrap(), before);
        drop(swapped);

        // The directory back where it was, and the pass reads it.
        std::fs::remove_file(&notes).unwrap();
        std::fs::rename(&moved, &notes).unwrap();
        let done = reconciler.reconcile(300).unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
        let revision = manager.generations().current().unwrap().unwrap();
        assert_eq!(
            std::fs::read_to_string(
                manager
                    .generations()
                    .directory(revision)
                    .join("notes/example.md")
            )
            .unwrap(),
            "# a note somebody added\n"
        );
    }

    /// A zone somebody adds by hand becomes one revision, and deleting it becomes one more.
    ///
    /// Two commands cannot do it. A zone is `zone.toml` with `records.zone`, so the first
    /// command would carry a name with no records and the second records with no name, and the
    /// write path refuses both. The pass makes one `Batch` for the zone directory instead.
    /// Review found the two-command version, which made a zone impossible to add by hand.
    #[test]
    fn a_zone_added_by_hand_becomes_one_revision() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        let zone = config(&dir).join("zones").join("home-arpa");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("zone.toml"), "name = \"home.arpa\"\n").unwrap();
        std::fs::write(
            zone.join("records.zone"),
            "$TTL 300\n\
             @  IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
             @  IN NS  ns.home.arpa.\n\
             ns IN A   192.168.1.2\n",
        )
        .unwrap();

        let done = reconciler.reconcile(200).unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
        assert!(done.refused.is_empty(), "{done:?}");
        let revision = manager.generations().current().unwrap().unwrap();
        let generation = manager.generations().directory(revision);
        assert!(generation.join("zones/home-arpa/zone.toml").is_file());
        assert!(generation.join("zones/home-arpa/records.zone").is_file());

        // And the zone deleted, which is the same story backwards: one file at a time leaves
        // half a zone, and half a zone is refused.
        std::fs::remove_dir_all(&zone).unwrap();
        let done = reconciler.reconcile(300).unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
        assert!(done.refused.is_empty(), "{done:?}");
        let revision = manager.generations().current().unwrap().unwrap();
        assert!(
            !manager
                .generations()
                .directory(revision)
                .join("zones/home-arpa/zone.toml")
                .exists()
        );
    }

    /// A zone directory renamed by hand keeps the zone, in one revision.
    ///
    /// The rename is one removal and one addition. As one command per zone the order decided the
    /// outcome: the addition is refused, because the old directory still holds the same apex
    /// name, and the removal then takes the zone away. So a rename deleted the zone. Grouping
    /// every zone of the pass into one command carries the whole rename. Review found it.
    #[test]
    fn a_zone_renamed_by_hand_keeps_it() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        let records = "$TTL 300\n\
                       @  IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
                       @  IN NS  ns.home.arpa.\n\
                       ns IN A   192.168.1.2\n";
        let before = config(&dir).join("zones").join("home-arpa");
        std::fs::create_dir_all(&before).unwrap();
        std::fs::write(before.join("zone.toml"), "name = \"home.arpa\"\n").unwrap();
        std::fs::write(before.join("records.zone"), records).unwrap();
        let done = reconciler.reconcile(200).unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");

        // The same zone under a new identity, which is what ADR-022 says a rename is. The new
        // name sorts before the old one on purpose: a pass that judged each zone on its own
        // would judge the arrival first, see `home.arpa` twice and refuse it, and then apply
        // the departure and lose the zone.
        let after = config(&dir).join("zones").join("attic-arpa");
        std::fs::rename(&before, &after).unwrap();

        let done = reconciler.reconcile(300).unwrap();
        assert_eq!(
            done.applied.len(),
            1,
            "one command carries a rename: {done:?}"
        );
        assert!(done.refused.is_empty(), "{done:?}");
        let revision = manager.generations().current().unwrap().unwrap();
        let generation = manager.generations().directory(revision);
        assert!(
            generation.join("zones/attic-arpa/records.zone").is_file(),
            "the renamed zone is in the generation"
        );
        assert!(
            !generation.join("zones/home-arpa/zone.toml").exists(),
            "the old identity is gone"
        );
    }

    /// One broken zone refuses the other zone changes of the same save, and puts back what
    /// the save deleted.
    ///
    /// This is the cost of one command for every zone of the pass, and it is the cost this
    /// design accepts. A zone that does not read takes the whole group down with it, so a
    /// deletion saved beside it does not apply. The config root keeps the broken text, so the
    /// person can fix it, and the deleted zone comes back rather than staying half gone. The
    /// other order costs a zone: a command per zone loses a renamed zone outright, which
    /// `a_zone_renamed_by_hand_keeps_it` shows.
    #[test]
    fn a_broken_zone_refuses_the_zone_deleted_with_it() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        let records = |apex: &str| {
            format!(
                "$TTL 300\n\
                 @  IN SOA ns.{apex}. admin.{apex}. ( 1 3600 600 604800 300 )\n\
                 @  IN NS  ns.{apex}.\n\
                 ns IN A   192.168.1.2\n"
            )
        };
        let home = config(&dir).join("zones").join("home-arpa");
        let lab = config(&dir).join("zones").join("lab-arpa");
        for (zone, apex) in [(&home, "home.arpa"), (&lab, "lab.arpa")] {
            std::fs::create_dir_all(zone).unwrap();
            std::fs::write(zone.join("zone.toml"), format!("name = \"{apex}\"\n")).unwrap();
            std::fs::write(zone.join("records.zone"), records(apex)).unwrap();
        }
        let done = reconciler.reconcile(200).unwrap();
        assert!(done.refused.is_empty(), "{done:?}");
        let running = manager.generations().current().unwrap().unwrap();

        // One save: one zone broken, one zone deleted.
        std::fs::write(home.join("records.zone"), "@ IN SOA not a record at all\n").unwrap();
        std::fs::remove_dir_all(&lab).unwrap();

        let done = reconciler.reconcile(300).unwrap();
        assert!(done.applied.is_empty(), "{done:?}");
        assert_eq!(done.refused.len(), 1, "one group, one refusal: {done:?}");
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(running),
            "what was running keeps running"
        );

        // The broken text stays, because the person has to fix it.
        assert_eq!(
            std::fs::read_to_string(home.join("records.zone")).unwrap(),
            "@ IN SOA not a record at all\n"
        );
        // The zone they deleted is back, because a file that is gone has no text to keep.
        assert!(lab.join("zone.toml").is_file(), "{done:?}");
        assert!(lab.join("records.zone").is_file(), "{done:?}");

        // And with the broken file fixed, the edit applies. The text differs from what was
        // running, so this asserts a command rather than the absence of one: writing the original
        // bytes back would leave nothing to apply and pass either way. Review found that.
        let fixed = records("home.arpa").replace("( 1 3600", "( 2 3600");
        std::fs::write(home.join("records.zone"), &fixed).unwrap();
        let done = reconciler.reconcile(400).unwrap();
        assert!(done.refused.is_empty(), "{done:?}");
        assert_eq!(done.applied.len(), 1, "{done:?}");
        let revision = manager.generations().current().unwrap().unwrap();
        let generation = manager.generations().directory(revision);
        assert_eq!(
            std::fs::read_to_string(generation.join("zones/home-arpa/records.zone")).unwrap(),
            fixed
        );
        assert!(
            generation.join("zones/lab-arpa/zone.toml").is_file(),
            "the zone came back, so it is still running"
        );
    }

    /// A broken zone holds up a zone change saved after it, until somebody fixes the broken one.
    ///
    /// A pass compares the whole config root against what is running, so it sees every zone
    /// difference that is not applied yet rather than the last save. The broken zone stays a
    /// difference, so it joins the group every time. This is the cost of one command for every
    /// zone of the pass, and review asked for it in a test rather than in a sentence.
    #[test]
    fn a_broken_zone_holds_up_a_zone_change_saved_later() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        let records = |apex: &str| {
            format!(
                "$TTL 300\n\
                 @  IN SOA ns.{apex}. admin.{apex}. ( 1 3600 600 604800 300 )\n\
                 @  IN NS  ns.{apex}.\n\
                 ns IN A   192.168.1.2\n"
            )
        };
        let write_zone = |id: &str, apex: &str| {
            let zone = config(&dir).join("zones").join(id);
            std::fs::create_dir_all(&zone).unwrap();
            std::fs::write(zone.join("zone.toml"), format!("name = \"{apex}\"\n")).unwrap();
            std::fs::write(zone.join("records.zone"), records(apex)).unwrap();
            zone
        };
        let home = write_zone("home-arpa", "home.arpa");
        reconciler.reconcile(200).unwrap();

        // One zone broken, and refused on its own.
        std::fs::write(home.join("records.zone"), "@ IN SOA not a record at all\n").unwrap();
        let done = reconciler.reconcile(300).unwrap();
        assert_eq!(done.refused.len(), 1, "{done:?}");

        // A zone added later, which is valid on its own and refused with the broken one.
        write_zone("lab-arpa", "lab.arpa");
        let done = reconciler.reconcile(400).unwrap();
        assert!(done.applied.is_empty(), "the new zone waits: {done:?}");
        assert_eq!(done.refused.len(), 1, "one group, one refusal: {done:?}");

        // The broken zone taken out of `zones/` lets the new one through, which is the way out
        // an operator has besides fixing the file.
        std::fs::remove_dir_all(&home).unwrap();
        let done = reconciler.reconcile(500).unwrap();
        assert!(done.refused.is_empty(), "{done:?}");
        assert_eq!(done.applied.len(), 1, "{done:?}");
        let revision = manager.generations().current().unwrap().unwrap();
        let generation = manager.generations().directory(revision);
        assert!(generation.join("zones/lab-arpa/records.zone").is_file());
        assert!(!generation.join("zones/home-arpa/zone.toml").exists());
    }

    /// The records of a zone `id` at `apex`, with the serial `serial`.
    fn zone_records(apex: &str, serial: u32) -> String {
        format!(
            "$TTL 300\n\
             @  IN SOA ns.{apex}. admin.{apex}. ( {serial} 3600 600 604800 300 )\n\
             @  IN NS  ns.{apex}.\n\
             ns IN A   192.168.1.2\n"
        )
    }

    /// Write the two files of zone `id` at `apex` into the config root, and return its directory.
    fn write_zone(dir: &tempfile::TempDir, id: &str, apex: &str) -> PathBuf {
        let zone = config(dir).join("zones").join(id);
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("zone.toml"), format!("name = \"{apex}\"\n")).unwrap();
        std::fs::write(zone.join("records.zone"), zone_records(apex, 1)).unwrap();
        zone
    }

    /// A pass lists `zones/` once: the directories of zones that the rule of a frozen zone moved
    /// away needs come from the walk of the files. A listing of its own before the walk left a
    /// window between the two, where a frozen zone renamed and edited was seen under both names,
    /// so it was not gone and its new name did not wait. Two listings are that window, and one
    /// is none. Putting the listing before the walk back counts two.
    #[test]
    fn a_pass_lists_the_zones_directory_once() {
        let (dir, _manager, reconciler, _home) = frozen_beside_thawed();
        let zones = config(&dir).join("zones");
        let opens = std::rc::Rc::new(std::cell::Cell::new(0));
        let _hooked = {
            let opens = std::rc::Rc::clone(&opens);
            crate::walk::hook(move |path, point| {
                if point == crate::walk::Point::Directory && path == zones {
                    opens.set(opens.get() + 1);
                }
            })
        };
        let done = reconciler.reconcile(400).unwrap();
        assert!(done.applied.is_empty(), "{done:?}");
        assert_eq!(opens.get(), 1);
    }

    /// Zones `home-arpa`, frozen, and `lab-arpa`, not frozen, both in the running revision.
    fn frozen_beside_thawed() -> (tempfile::TempDir, Arc<ConfigManager>, Reconciler, PathBuf) {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let home = write_zone(&dir, "home-arpa", "home.arpa");
        write_zone(&dir, "lab-arpa", "lab.arpa");
        assert_eq!(reconciler.reconcile(200).unwrap().applied.len(), 1);
        manager
            .freeze(
                &ZoneId::new("home-arpa").unwrap(),
                CommandId::new("freeze-home").unwrap(),
                ChangeOrigin::Api {
                    user: "test".into(),
                },
                250,
            )
            .unwrap();
        (dir, manager, reconciler, home)
    }

    fn home_arpa() -> ZoneId {
        ZoneId::new("home-arpa").unwrap()
    }

    /// An edit of both files of a frozen zone makes no command: the files wait for its thaw, and
    /// the first pass logs the zone, the later ones not. The edit of a zone that is not frozen,
    /// saved later, and the edit of another file still become revisions.
    #[test]
    fn the_files_of_a_frozen_zone_wait_for_its_thaw() {
        let (dir, manager, reconciler, home) = frozen_beside_thawed();
        let revision = manager.generations().current().unwrap().unwrap();
        let generation = manager.generations().directory(revision);
        let records = std::fs::read(generation.join("zones/home-arpa/records.zone")).unwrap();
        std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
        std::fs::write(home.join("zone.toml"), "# by hand\nname = \"home.arpa\"\n").unwrap();

        let done = reconciler.reconcile(300).unwrap();
        assert!(done.is_empty(), "{done:?}");
        assert_eq!(done.waiting, [home_arpa()]);
        let Held::Frozen(frozen) = manager.files_held(&home_arpa()) else {
            panic!("the zone is frozen");
        };
        assert!(
            !manager.first_wait(&home_arpa(), &Held::Frozen(frozen)),
            "logged by the pass"
        );
        let done = reconciler.reconcile(400).unwrap();
        assert!(done.is_empty(), "{done:?}");
        assert_eq!(done.waiting, [home_arpa()]);
        assert_eq!(manager.generations().current().unwrap(), Some(revision));
        assert_eq!(
            std::fs::read_to_string(home.join("records.zone")).unwrap(),
            zone_records("home.arpa", 2),
            "the edit stays in the config root"
        );
        // A later freeze of the zone is another freeze, and is logged again.
        let later = zone::journal::Frozen {
            sequence: frozen.sequence + 2,
            ..frozen
        };
        assert!(manager.first_wait(&home_arpa(), &Held::Frozen(later)));

        let lab = config(&dir).join("zones/lab-arpa/records.zone");
        std::fs::write(&lab, zone_records("lab.arpa", 2)).unwrap();
        std::fs::write(config(&dir).join("server.toml"), "# typed by hand\n").unwrap();
        let done = reconciler.reconcile(500).unwrap();
        assert!(done.refused.is_empty(), "{done:?}");
        assert_eq!(
            done.applied.len(),
            2,
            "the server and the lab zone: {done:?}"
        );
        assert_eq!(done.waiting, [home_arpa()]);
        let now = manager.generations().current().unwrap().unwrap();
        let generation = manager.generations().directory(now);
        assert_eq!(
            std::fs::read(generation.join("zones/home-arpa/records.zone")).unwrap(),
            records,
            "the frozen zone keeps its files"
        );
        assert_eq!(
            std::fs::read_to_string(generation.join("zones/home-arpa/zone.toml")).unwrap(),
            "name = \"home.arpa\"\n"
        );
        assert_eq!(
            std::fs::read_to_string(generation.join("zones/lab-arpa/records.zone")).unwrap(),
            zone_records("lab.arpa", 2)
        );
    }

    /// Only a zone that the running revision holds waits. A zone removed by a command leaves the
    /// config root, and a zone added by hand over an old journal that ends in a freeze is added.
    #[test]
    fn a_zone_added_over_a_frozen_journal_is_added() {
        // A generation that changes the files of a frozen zone, which a restore still makes.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, reconciler, home) = frozen_beside_thawed();
        std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
        let file = |name: &str| PathBuf::from(format!("zones/home-arpa/{name}"));
        manager
            .submit(
                Command {
                    id: CommandId::new("remove-home").unwrap(),
                    origin: ChangeOrigin::Api {
                        user: "test".into(),
                    },
                    revision: None,
                    payload: Payload::Batch(vec![
                        Payload::DeleteFile {
                            path: file("zone.toml"),
                        },
                        Payload::DeleteFile {
                            path: file("records.zone"),
                        },
                    ]),
                },
                300,
            )
            .unwrap();
        let journal = manager
            .roots()
            .state
            .path
            .join(crate::zones::DIR)
            .join("home-arpa")
            .join(crate::journal::FILE);
        assert!(journal.is_file(), "the old journal stays");
        // The projection removes the files of a zone that the generation does not hold, an edit
        // of them kept as a copy, frozen or not.
        assert!(!home.join("records.zone").exists());
        assert!(!home.join("zone.toml").exists());
        assert_eq!(rescued(&dir), 1);
        let reading = zone::journal::outline(&std::fs::read(&journal).unwrap()).unwrap();
        assert!(
            reading.state().unwrap().frozen().is_some(),
            "the old journal ends in its freeze"
        );

        write_zone(&dir, "home-arpa", "home.arpa");
        let done = reconciler.reconcile(400).unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
        assert!(done.waiting.is_empty(), "{done:?}");
    }

    /// A command of the API on another file, in the way of the projection after its generation.
    fn api_edit(manager: &ConfigManager, id: &str, now: i64) {
        manager
            .submit(
                Command {
                    id: CommandId::new(id).unwrap(),
                    origin: ChangeOrigin::Api {
                        user: "test".into(),
                    },
                    revision: None,
                    payload: Payload::ReplaceFile {
                        path: PathBuf::from("server.toml"),
                        content: format!("# {id}\n"),
                    },
                },
                now,
            )
            .unwrap();
    }

    /// The copies of overwritten edits in the state root.
    fn rescued(dir: &tempfile::TempDir) -> usize {
        std::fs::read_dir(dir.path().join("state").join("overwritten")).map_or(0, Iterator::count)
    }

    /// The projection after a generation writes nothing over a file of a frozen zone that somebody
    /// edited or deleted, removes no file added to it, keeps no copy, and leaves the record at what this server wrote. The next
    /// pass still sees the edit wait. The edit of a zone that is not frozen is overwritten, and
    /// its copy kept.
    #[test]
    fn a_generation_leaves_the_files_of_a_frozen_zone() {
        let (dir, manager, reconciler, home) = frozen_beside_thawed();
        let records = std::fs::read(home.join("records.zone")).unwrap();
        let edited = zone_records("home.arpa", 2);
        std::fs::write(home.join("records.zone"), &edited).unwrap();
        std::fs::remove_file(home.join("zone.toml")).unwrap();
        std::fs::write(home.join("extra.zone"), "extra IN A 192.168.1.9\n").unwrap();
        let lab = config(&dir).join("zones/lab-arpa/records.zone");
        let lab_records = std::fs::read(&lab).unwrap();
        std::fs::write(&lab, zone_records("lab.arpa", 2)).unwrap();

        api_edit(&manager, "api-1", 300);
        assert_eq!(
            std::fs::read_to_string(home.join("records.zone")).unwrap(),
            edited
        );
        assert!(!home.join("zone.toml").exists(), "the deletion stays");
        assert!(home.join("extra.zone").exists(), "the added file stays");
        assert_eq!(std::fs::read(&lab).unwrap(), lab_records, "overwritten");
        assert_eq!(rescued(&dir), 1, "the lab edit alone is kept");
        let kept = record(&manager);
        assert!(kept.matches(Path::new("zones/home-arpa/records.zone"), Some(&records)));

        let done = reconciler.reconcile(400).unwrap();
        assert!(done.is_empty(), "{done:?}");
        assert_eq!(done.waiting, [home_arpa()]);
    }

    /// Say that this server wrote `bytes` at `path`, as a projection that stopped part way leaves
    /// the record, or that it never wrote the path, where `bytes` is `None`.
    fn record_as_ours(manager: &ConfigManager, path: &str, bytes: Option<&[u8]>) {
        let mut kept = record(manager);
        match bytes {
            Some(bytes) => kept.set(Path::new(path), bytes),
            None => kept.remove(Path::new(path)),
        }
        kept.write(&manager.roots().state.path).unwrap();
    }

    /// The projection of the start, and a put-back of what this server wrote, leave a file of a
    /// frozen zone that differs from the generation, even where the record says that this server
    /// wrote it: no projection writes the files of a frozen zone. Without the freeze, both write it.
    #[test]
    fn a_start_and_a_put_back_leave_the_files_of_a_frozen_zone() {
        let (dir, manager, _reconciler, home) = frozen_beside_thawed();
        let path = PathBuf::from("zones/home-arpa/records.zone");
        let ours = zone_records("home.arpa", 2);
        std::fs::write(home.join("records.zone"), &ours).unwrap();
        record_as_ours(
            &manager,
            "zones/home-arpa/records.zone",
            Some(ours.as_bytes()),
        );
        let done = manager.reproject().unwrap();
        assert_eq!(done.frozen, std::slice::from_ref(&path));
        assert!(done.written.is_empty(), "{done:?}");

        let roots = manager.roots().clone();
        drop(manager);
        let manager = ConfigManager::open(&roots).unwrap();
        manager.recover(500).unwrap();
        assert_eq!(
            std::fs::read_to_string(home.join("records.zone")).unwrap(),
            ours
        );
        let revision = manager.generations().current().unwrap().unwrap();
        assert_eq!(
            std::fs::read_to_string(manager.generations().directory(revision).join(&path)).unwrap(),
            zone_records("home.arpa", 1),
            "the zone serves its records of the freeze"
        );
        assert_eq!(rescued(&dir), 0);

        // The same file of a zone that is not frozen is put back.
        let lab = config(&dir).join("zones/lab-arpa/records.zone");
        let lab_ours = zone_records("lab.arpa", 2);
        std::fs::write(&lab, &lab_ours).unwrap();
        record_as_ours(
            &manager,
            "zones/lab-arpa/records.zone",
            Some(lab_ours.as_bytes()),
        );
        manager.recover(600).unwrap();
        assert_eq!(
            std::fs::read_to_string(&lab).unwrap(),
            zone_records("lab.arpa", 1)
        );
    }

    /// A file of a frozen zone waits whoever wrote it: a pass and a projection take none of these
    /// for this server's own unfinished work. A file that the record says this server wrote, a
    /// file gone that the record never named, and a file that the generation lacks and the record
    /// names, which a projection would remove. A file there that is no file of a zone waits too.
    #[test]
    fn the_files_of_a_frozen_zone_wait_whoever_wrote_them() {
        let (dir, manager, reconciler, home) = frozen_beside_thawed();
        let ours = zone_records("home.arpa", 2);
        std::fs::write(home.join("records.zone"), &ours).unwrap();
        record_as_ours(
            &manager,
            "zones/home-arpa/records.zone",
            Some(ours.as_bytes()),
        );
        std::fs::remove_file(home.join("zone.toml")).unwrap();
        record_as_ours(&manager, "zones/home-arpa/zone.toml", None);
        let extra = b"extra IN A 192.168.1.9\n";
        std::fs::write(home.join("extra.zone"), extra).unwrap();
        record_as_ours(&manager, "zones/home-arpa/extra.zone", Some(extra));
        std::fs::write(home.join("notes.txt"), "what I am changing\n").unwrap();

        let done = reconciler.reconcile(300).unwrap();
        assert!(done.is_empty(), "{done:?}");
        assert_eq!(done.waiting, [home_arpa()]);
        api_edit(&manager, "api-1", 400);
        let done = reconciler.reconcile(500).unwrap();
        assert!(done.is_empty(), "{done:?}");
        assert_eq!(
            std::fs::read_to_string(home.join("records.zone")).unwrap(),
            ours
        );
        assert!(!home.join("zone.toml").exists(), "not put back");
        assert_eq!(std::fs::read(home.join("extra.zone")).unwrap(), extra);
        assert!(home.join("notes.txt").exists());
        assert_eq!(rescued(&dir), 0);
    }

    /// A projection writes no file of a frozen zone that a generation changes, though nobody edited
    /// it: a rollback past an edit of the zone leaves the files of the freeze in the config root.
    /// The refusal of such a rollback is the task of the hand edit.
    #[test]
    fn a_rollback_leaves_the_files_of_a_frozen_zone() {
        // A generation that changes the files of a frozen zone, which a restore still makes.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let home = write_zone(&dir, "home-arpa", "home.arpa");
        reconciler.reconcile(200).unwrap();
        let before = manager.generations().current().unwrap().unwrap();
        std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
        assert_eq!(reconciler.reconcile(210).unwrap().applied.len(), 1);
        manager
            .freeze(
                &home_arpa(),
                CommandId::new("freeze-home").unwrap(),
                ChangeOrigin::Api {
                    user: "test".into(),
                },
                250,
            )
            .unwrap();
        manager
            .submit(
                Command {
                    id: CommandId::new("back").unwrap(),
                    origin: ChangeOrigin::Api {
                        user: "test".into(),
                    },
                    revision: None,
                    payload: Payload::Rollback { to: before },
                },
                300,
            )
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(home.join("records.zone")).unwrap(),
            zone_records("home.arpa", 2)
        );
        assert_eq!(rescued(&dir), 0);
    }

    /// A rollback to a revision without a file of a frozen zone that somebody deleted keeps the
    /// record of what this server wrote there, as it keeps every file of the zone, until the thaw.
    #[test]
    fn a_rollback_keeps_the_record_of_a_deleted_file_of_a_frozen_zone() {
        // A generation that changes the files of a frozen zone, which a restore still makes.
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let home = write_zone(&dir, "home-arpa", "home.arpa");
        reconciler.reconcile(200).unwrap();
        let before = manager.generations().current().unwrap().unwrap();
        std::fs::write(
            home.join("records.zone"),
            format!("{}$INCLUDE extra.zone\n", zone_records("home.arpa", 2)),
        )
        .unwrap();
        std::fs::write(home.join("extra.zone"), "extra IN A 192.168.1.9\n").unwrap();
        assert_eq!(reconciler.reconcile(210).unwrap().applied.len(), 1);
        manager
            .freeze(
                &home_arpa(),
                CommandId::new("freeze-home").unwrap(),
                ChangeOrigin::Api {
                    user: "test".into(),
                },
                250,
            )
            .unwrap();
        std::fs::remove_file(home.join("extra.zone")).unwrap();
        manager
            .submit(
                Command {
                    id: CommandId::new("back").unwrap(),
                    origin: ChangeOrigin::Api {
                        user: "test".into(),
                    },
                    revision: None,
                    payload: Payload::Rollback { to: before },
                },
                300,
            )
            .unwrap();
        assert!(
            record(&manager)
                .paths()
                .any(|path| path == Path::new("zones/home-arpa/extra.zone")),
            "the record keeps the file"
        );
        assert!(!home.join("extra.zone").exists());
    }

    /// After the thaw, the files of the zone take changes again: the watcher makes a revision of
    /// a later edit, and the projection after a command writes the zone's files, keeping a copy of
    /// an edit it overwrites.
    #[test]
    fn after_the_thaw_the_files_of_the_zone_take_changes_again() {
        let (dir, manager, reconciler, home) = frozen_beside_thawed();
        std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
        manager
            .thaw(
                &home_arpa(),
                CommandId::new("thaw-home").unwrap(),
                ChangeOrigin::Api {
                    user: "test".into(),
                },
                300,
                crate::ThawSerial::AsWritten,
            )
            .unwrap();
        assert_eq!(manager.files_held(&home_arpa()), Held::Free);
        std::fs::write(home.join("records.zone"), zone_records("home.arpa", 3)).unwrap();
        let done = reconciler.reconcile(400).unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
        assert!(done.waiting.is_empty(), "{done:?}");

        std::fs::write(home.join("records.zone"), zone_records("home.arpa", 4)).unwrap();
        api_edit(&manager, "api-1", 500);
        assert_eq!(
            std::fs::read_to_string(home.join("records.zone")).unwrap(),
            zone_records("home.arpa", 3),
            "the projection writes the zone again"
        );
        assert_eq!(rescued(&dir), 1);
    }

    /// A refused deletion is put back after the lock of its pass was let go, so the zone can be
    /// frozen in between. The put-back then leaves the file of the frozen zone gone.
    #[test]
    fn a_put_back_leaves_a_file_of_a_zone_frozen_since() {
        let (_dir, manager, _reconciler, home) = frozen_beside_thawed();
        std::fs::remove_file(home.join("records.zone")).unwrap();
        let path = PathBuf::from("zones/home-arpa/records.zone");
        let done = manager
            .restore_missing(std::slice::from_ref(&path))
            .unwrap();
        assert_eq!(done.frozen, std::slice::from_ref(&path));
        assert!(done.written.is_empty());
        assert!(!home.join("records.zone").exists());
    }

    /// A frozen zone moved to another directory waits as a whole, though it is no zone that the
    /// revision holds: a pass makes no zone of it, and a projection keeps its files, whichever
    /// comes first. Its edited records come with the `zone.toml` that names the apex.
    #[test]
    fn a_frozen_zone_moved_to_another_directory_waits() {
        let (dir, manager, reconciler, home) = frozen_beside_thawed();
        let moved = config(&dir).join("zones/home-moved");
        std::fs::rename(&home, &moved).unwrap();
        std::fs::write(moved.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
        let revision = manager.generations().current().unwrap();
        let done = reconciler.reconcile(300).unwrap();
        assert!(done.is_empty(), "{done:?}");
        assert_eq!(done.waiting, [home_arpa()]);
        assert_eq!(manager.generations().current().unwrap(), revision);

        api_edit(&manager, "api-1", 400);
        assert_eq!(
            std::fs::read_to_string(moved.join("records.zone")).unwrap(),
            zone_records("home.arpa", 2)
        );
        assert!(moved.join("zone.toml").exists());
        assert_eq!(rescued(&dir), 0);
        let done = reconciler.reconcile(500).unwrap();
        assert!(done.is_empty(), "{done:?}");
    }

    /// A projection that comes before any pass keeps a frozen zone moved to another directory too.
    #[test]
    fn a_projection_first_keeps_a_frozen_zone_moved_to_another_directory() {
        let (dir, manager, _reconciler, home) = frozen_beside_thawed();
        let moved = config(&dir).join("zones/home-moved");
        std::fs::rename(&home, &moved).unwrap();
        api_edit(&manager, "api-1", 300);
        assert!(moved.join("records.zone").exists());
        assert!(moved.join("zone.toml").exists());
        assert_eq!(rescued(&dir), 0);
    }

    /// A new zone that shares a file with a frozen zone, such as a records file of the same bytes,
    /// and names another apex, is no frozen zone moved: it is added.
    #[test]
    fn a_new_zone_that_shares_a_file_with_a_frozen_zone_is_added() {
        let (dir, _manager, reconciler, _home) = frozen_beside_thawed();
        let copy = config(&dir).join("zones/home-copy");
        std::fs::create_dir_all(&copy).unwrap();
        std::fs::write(copy.join("zone.toml"), "name = \"copy.arpa\"\n").unwrap();
        std::fs::write(copy.join("records.zone"), zone_records("home.arpa", 1)).unwrap();
        let done = reconciler.reconcile(300).unwrap();
        assert!(done.refused.is_empty(), "{done:?}");
        assert_eq!(done.applied.len(), 1, "{done:?}");
        assert!(done.waiting.is_empty(), "{done:?}");
    }

    /// Rename the directory of the frozen zone `home` to `zones/<to>/` and edit every file of it
    /// for the apex `apex`, and give the new directory.
    fn renamed(dir: &tempfile::TempDir, home: &Path, to: &str, apex: &str) -> PathBuf {
        let moved = config(dir).join("zones").join(to);
        std::fs::rename(home, &moved).unwrap();
        std::fs::write(moved.join("zone.toml"), format!("name = \"{apex}\"\n")).unwrap();
        std::fs::write(moved.join("records.zone"), zone_records(apex, 2)).unwrap();
        moved
    }

    /// A frozen zone whose directory is renamed, with a new apex and every file edited, is paired
    /// with its new directory, because its own directory is gone: a pass makes no zone of it, the
    /// log says so once in the process, and a projection keeps its files.
    #[test]
    fn a_frozen_zone_renamed_and_edited_waits_with_its_new_directory() {
        let (dir, manager, reconciler, home) = frozen_beside_thawed();
        let moved = renamed(&dir, &home, "new-arpa", "new.arpa");
        let revision = manager.generations().current().unwrap();
        let said = logged(|| {
            let done = reconciler.reconcile(300).unwrap();
            assert!(done.is_empty(), "{done:?}");
            assert_eq!(done.waiting, [home_arpa()]);
        });
        assert!(
            said.contains("the directory of a frozen zone is gone") && said.contains("new-arpa"),
            "{said}"
        );
        assert_eq!(manager.generations().current().unwrap(), revision);
        let again = logged(|| assert!(reconciler.reconcile(310).unwrap().is_empty()));
        assert!(!again.contains("is gone"), "logged once: {again}");
        api_edit(&manager, "api-1", 400);
        assert_eq!(
            std::fs::read_to_string(moved.join("records.zone")).unwrap(),
            zone_records("new.arpa", 2)
        );
        assert_eq!(rescued(&dir), 0);
    }

    /// A projection that comes before any pass keeps the directory of a frozen zone renamed and
    /// edited too: it removes nothing and keeps no copy.
    #[test]
    fn a_projection_first_keeps_a_frozen_zone_renamed_and_edited() {
        let (dir, manager, _reconciler, home) = frozen_beside_thawed();
        let moved = renamed(&dir, &home, "new-arpa", "new.arpa");
        api_edit(&manager, "api-1", 300);
        assert!(moved.join("records.zone").exists());
        assert!(moved.join("zone.toml").exists());
        assert_eq!(rescued(&dir), 0);
    }

    /// The pass of a start that finds a frozen zone renamed and edited while the server was stopped
    /// makes no zone of it either.
    #[test]
    fn a_start_keeps_a_frozen_zone_renamed_while_stopped() {
        let (dir, manager, reconciler, home) = frozen_beside_thawed();
        drop(reconciler);
        drop(manager);
        renamed(&dir, &home, "new-arpa", "new.arpa");
        let roots = Roots {
            config: Decided {
                path: config(&dir),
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
        let manager = Arc::new(ConfigManager::open(&roots).unwrap());
        manager.recover(300).unwrap();
        let revision = manager.generations().current().unwrap();
        let done = Reconciler::new(Arc::clone(&manager))
            .reconcile(310)
            .unwrap();
        assert!(done.applied.is_empty(), "{done:?}");
        assert_eq!(manager.generations().current().unwrap(), revision);
    }

    /// A copy beside a frozen zone, with a new apex and every file edited, is added: the directory
    /// of the frozen zone is still there, so nothing moved.
    #[test]
    fn an_edited_copy_beside_a_frozen_zone_is_added() {
        let (dir, _manager, reconciler, _home) = frozen_beside_thawed();
        let copy = config(&dir).join("zones/home-copy");
        std::fs::create_dir_all(&copy).unwrap();
        std::fs::write(copy.join("zone.toml"), "name = \"copy.arpa\"\n").unwrap();
        std::fs::write(copy.join("records.zone"), zone_records("copy.arpa", 1)).unwrap();
        let done = reconciler.reconcile(300).unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
        assert!(done.waiting.is_empty(), "{done:?}");
    }

    /// Where the directory of a frozen zone is gone and two new zones are there, it is not clear
    /// which moved, so both wait, and the log names the doubt once.
    #[test]
    fn two_new_zones_beside_a_vanished_frozen_zone_both_wait() {
        let (dir, manager, reconciler, home) = frozen_beside_thawed();
        renamed(&dir, &home, "new-arpa", "new.arpa");
        let other = config(&dir).join("zones/other-arpa");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("zone.toml"), "name = \"other.arpa\"\n").unwrap();
        std::fs::write(other.join("records.zone"), zone_records("other.arpa", 1)).unwrap();
        let revision = manager.generations().current().unwrap();
        let said = logged(|| {
            let done = reconciler.reconcile(300).unwrap();
            assert!(done.applied.is_empty(), "{done:?}");
            assert_eq!(done.waiting, [home_arpa()]);
        });
        assert!(
            said.contains("not clear which moved where")
                && said.contains("new-arpa")
                && said.contains("other-arpa"),
            "{said}"
        );
        assert_eq!(said.matches("not clear which moved where").count(), 1);
        assert!(said.contains("until that zone is thawed"), "{said}");
        assert_eq!(manager.generations().current().unwrap(), revision);
    }

    /// The thaw of a frozen zone renamed and edited is refused, names the new directory and the
    /// way back, and leaves the zone frozen. Moved back, the zone thaws, and a rename after the
    /// thaw is a deletion and a creation that the watcher takes.
    #[test]
    fn a_thaw_of_a_renamed_frozen_zone_names_the_move_back() {
        let (dir, manager, reconciler, home) = frozen_beside_thawed();
        let moved = renamed(&dir, &home, "new-arpa", "new.arpa");
        let origin = || ChangeOrigin::Api {
            user: "test".into(),
        };
        let thaw = |name: &str, now: i64| {
            manager.thaw(
                &home_arpa(),
                CommandId::new(name).unwrap(),
                origin(),
                now,
                crate::ThawSerial::AsWritten,
            )
        };
        let error = thaw("thaw-1", 300).expect_err("the directory is gone");
        let text = error.to_string();
        assert!(
            text.contains("zones/new-arpa/ looks like it moved there")
                && text.contains("Move it back to zones/home-arpa/"),
            "{text}"
        );
        assert!(manager.files_held(&home_arpa()).waits());

        std::fs::rename(&moved, &home).unwrap();
        thaw("thaw-2", 310).unwrap();
        assert_eq!(manager.files_held(&home_arpa()), Held::Free);
        std::fs::rename(&home, &moved).unwrap();
        let done = reconciler.reconcile(320).unwrap();
        assert!(done.refused.is_empty(), "{done:?}");
        assert_eq!(done.applied.len(), 1, "{done:?}");
        assert!(done.waiting.is_empty(), "{done:?}");
    }

    /// Zones `home-arpa` alone in a revision, then with `lab-arpa` in the next, and `home-arpa`
    /// frozen: the manager, its reconciler, the revision of `home-arpa` alone, and the directory
    /// of `home-arpa`.
    fn frozen_with_history() -> (
        tempfile::TempDir,
        Arc<ConfigManager>,
        Reconciler,
        u64,
        PathBuf,
    ) {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let home = write_zone(&dir, "home-arpa", "home.arpa");
        assert_eq!(reconciler.reconcile(200).unwrap().applied.len(), 1);
        let alone = manager.generations().current().unwrap().unwrap();
        write_zone(&dir, "lab-arpa", "lab.arpa");
        assert_eq!(reconciler.reconcile(210).unwrap().applied.len(), 1);
        manager
            .freeze(
                &home_arpa(),
                CommandId::new("freeze-home").unwrap(),
                ChangeOrigin::Api {
                    user: "test".into(),
                },
                250,
            )
            .unwrap();
        (dir, manager, reconciler, alone, home)
    }

    /// A command that makes a zone while the directory of a frozen zone is gone is refused and
    /// names the frozen zone: here a batch of files, as `zone import` sends it.
    #[test]
    fn a_command_that_makes_a_zone_while_a_frozen_directory_is_gone_is_refused() {
        let (dir, manager, _reconciler, _alone, home) = frozen_with_history();
        renamed(&dir, &home, "new-arpa", "new.arpa");
        let file = |name: &str, content: String| Payload::CreateFile {
            path: PathBuf::from(format!("zones/import-arpa/{name}")),
            content,
        };
        let import = Command {
            id: CommandId::new("import").unwrap(),
            origin: ChangeOrigin::Api {
                user: "test".into(),
            },
            revision: None,
            payload: Payload::Batch(vec![
                file("zone.toml", "name = \"import.arpa\"\n".into()),
                file("records.zone", zone_records("import.arpa", 1)),
            ]),
        };
        let error = manager
            .submit(import, 300)
            .expect_err("a zone can have moved");
        assert!(
            error
                .to_string()
                .contains("the directory of frozen zone home-arpa is gone"),
            "{error}"
        );
    }

    /// A rollback that makes a zone again, from a revision that ran, passes while the directory of
    /// a frozen zone is gone, where nothing of that zone is in the configuration root. A directory
    /// of it that this server did not write can be the frozen zone moved there, and refuses it.
    #[test]
    fn a_rollback_that_makes_a_zone_again_is_refused_only_over_a_directory_of_a_person() {
        let (dir, manager, reconciler, _alone, home) = frozen_with_history();
        let with_lab = manager.generations().current().unwrap().unwrap();
        let lab = config(&dir).join("zones/lab-arpa");
        std::fs::remove_dir_all(&lab).unwrap();
        assert_eq!(reconciler.reconcile(260).unwrap().applied.len(), 1);
        renamed(&dir, &home, "new-arpa", "new.arpa");
        let back = |name: &str| Command {
            id: CommandId::new(name).unwrap(),
            origin: ChangeOrigin::Api {
                user: "test".into(),
            },
            revision: None,
            payload: Payload::Rollback { to: with_lab },
        };
        std::fs::create_dir_all(&lab).unwrap();
        std::fs::write(lab.join("zone.toml"), "name = \"lab.arpa\"\n# by hand\n").unwrap();
        let error = manager
            .submit(back("back-1"), 300)
            .expect_err("a zone can have moved");
        assert!(
            error
                .to_string()
                .contains("the directory of frozen zone home-arpa is gone"),
            "{error}"
        );
        std::fs::remove_dir_all(&lab).unwrap();
        manager.submit(back("back-2"), 310).unwrap();
        assert!(lab.join("records.zone").exists());
    }

    /// A rollback that deletes a zone while the directory of a frozen zone is gone removes the
    /// files that the projection wrote for it: they are the generation's, not a zone moved.
    #[test]
    fn a_rollback_that_deletes_a_zone_removes_its_files_while_a_frozen_directory_is_gone() {
        let (dir, manager, _reconciler, alone, home) = frozen_with_history();
        renamed(&dir, &home, "new-arpa", "new.arpa");
        let back = Command {
            id: CommandId::new("back").unwrap(),
            origin: ChangeOrigin::Api {
                user: "test".into(),
            },
            revision: None,
            payload: Payload::Rollback { to: alone },
        };
        manager.submit(back, 300).unwrap();
        let lab = config(&dir).join("zones/lab-arpa");
        assert!(!lab.join("records.zone").exists());
        assert!(!lab.join("zone.toml").exists());
        assert!(config(&dir).join("zones/new-arpa/records.zone").exists());
    }

    /// A pass decides the rule of a vanished directory from what its walk saw: a frozen zone moved
    /// back after the walk passed its old place still holds the new directory of that walk.
    #[test]
    fn a_pass_decides_a_vanished_directory_from_its_walk() {
        let (dir, manager, _reconciler, home) = frozen_beside_thawed();
        let moved = renamed(&dir, &home, "new-arpa", "new.arpa");
        let revision = manager.generations().current().unwrap().unwrap();
        let running = manager.recorded_digests(revision).unwrap();
        let mut waiting = Waiting::new(&manager, &running, revision);
        crate::command::walk_set(&config(&dir), |path, contents, _| {
            waiting.saw(&path);
            waiting.note_new([(path.as_path(), contents.as_slice())]);
            Ok(())
        })
        .unwrap();
        // Moved back after the walk.
        std::fs::rename(&moved, &home).unwrap();
        waiting.walked();
        assert_eq!(
            waiting.waits(Path::new("zones/new-arpa/records.zone")),
            Some(home_arpa())
        );
    }

    /// A `zone.toml` of a frozen zone that an editor saves by a rename leaves its directory, so a
    /// new zone beside it is added rather than held.
    #[test]
    fn a_frozen_zone_toml_saved_by_a_rename_moves_nothing() {
        let (dir, _manager, reconciler, home) = frozen_beside_thawed();
        std::fs::remove_file(home.join("zone.toml")).unwrap();
        let other = config(&dir).join("zones/other-arpa");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("zone.toml"), "name = \"other.arpa\"\n").unwrap();
        std::fs::write(other.join("records.zone"), zone_records("other.arpa", 1)).unwrap();
        let done = reconciler.reconcile(300).unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
        assert_eq!(done.waiting, [home_arpa()]);
    }

    /// The log names each new zone once: a second zone in a later pass is named alone.
    #[test]
    fn a_later_new_zone_beside_a_vanished_directory_is_logged_alone() {
        let (dir, _manager, reconciler, home) = frozen_beside_thawed();
        renamed(&dir, &home, "new-arpa", "new.arpa");
        let first = logged(|| assert!(reconciler.reconcile(300).unwrap().applied.is_empty()));
        assert!(first.contains("new-arpa"), "{first}");
        let other = config(&dir).join("zones/other-arpa");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("zone.toml"), "name = \"other.arpa\"\n").unwrap();
        std::fs::write(other.join("records.zone"), zone_records("other.arpa", 1)).unwrap();
        let second = logged(|| assert!(reconciler.reconcile(310).unwrap().applied.is_empty()));
        assert!(
            second.contains("other-arpa")
                && !second.contains("new-arpa")
                && second
                    .contains("the directory of a frozen zone is gone and new zones are there"),
            "{second}"
        );
    }

    /// A new zone whose `zone.toml` names the apex of a frozen zone that is still there waits for
    /// that zone, though another frozen directory is gone, and the log names no move of it.
    #[test]
    fn a_new_zone_with_the_apex_of_a_frozen_zone_waits_for_that_zone() {
        let (dir, manager, reconciler, home) = frozen_beside_thawed();
        manager
            .freeze(
                &ZoneId::new("lab-arpa").unwrap(),
                CommandId::new("freeze-lab").unwrap(),
                ChangeOrigin::Api {
                    user: "test".into(),
                },
                260,
            )
            .unwrap();
        renamed(&dir, &home, "new-arpa", "new.arpa");
        let copy = config(&dir).join("zones/lab-copy");
        std::fs::create_dir_all(&copy).unwrap();
        std::fs::write(copy.join("zone.toml"), "name = \"lab.arpa\"\n").unwrap();
        std::fs::write(copy.join("records.zone"), zone_records("lab.arpa", 2)).unwrap();
        let said = logged(|| {
            let done = reconciler.reconcile(300).unwrap();
            assert!(done.applied.is_empty(), "{done:?}");
            assert_eq!(
                done.waiting,
                [home_arpa(), ZoneId::new("lab-arpa").unwrap()]
            );
        });
        assert!(!said.contains("lab-copy"), "{said}");
    }

    /// An empty directory of a frozen zone is still there, so a new zone beside it is added.
    #[test]
    fn an_empty_frozen_directory_moves_nothing() {
        let (dir, _manager, reconciler, home) = frozen_beside_thawed();
        std::fs::remove_file(home.join("zone.toml")).unwrap();
        std::fs::remove_file(home.join("records.zone")).unwrap();
        assert!(home.is_dir());
        let other = config(&dir).join("zones/other-arpa");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("zone.toml"), "name = \"other.arpa\"\n").unwrap();
        std::fs::write(other.join("records.zone"), zone_records("other.arpa", 1)).unwrap();
        let done = reconciler.reconcile(300).unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
        assert_eq!(done.waiting, [home_arpa()]);
    }

    /// A projection says why it cannot look at the directory of a frozen zone, rather than count
    /// it as gone and hold every new zone: here `zones` of the configuration root is a file.
    #[test]
    fn a_projection_that_cannot_look_at_a_frozen_directory_says_why() {
        let (dir, manager, _reconciler, _home) = frozen_beside_thawed();
        let zones = config(&dir).join("zones");
        std::fs::remove_dir_all(&zones).unwrap();
        std::fs::write(&zones, "not a directory\n").unwrap();
        let revision = manager.generations().current().unwrap().unwrap();
        let running = manager.recorded_digests(revision).unwrap();
        let mut waiting = Waiting::new(&manager, &running, revision);
        let error = waiting.look_at_directories().expect_err("zones is a file");
        assert_ne!(error.kind(), std::io::ErrorKind::NotFound, "{error}");
    }

    /// A new zone that waits for one vanished directory is named again when a second frozen
    /// directory vanishes: each pair of a new zone and a vanished zone is logged once.
    #[test]
    fn a_new_zone_is_named_again_for_a_second_vanished_directory() {
        let (dir, manager, reconciler, home) = frozen_beside_thawed();
        manager
            .freeze(
                &ZoneId::new("lab-arpa").unwrap(),
                CommandId::new("freeze-lab").unwrap(),
                ChangeOrigin::Api {
                    user: "test".into(),
                },
                260,
            )
            .unwrap();
        renamed(&dir, &home, "new-arpa", "new.arpa");
        let first = logged(|| assert!(reconciler.reconcile(300).unwrap().applied.is_empty()));
        assert!(first.contains("new-arpa"), "{first}");
        std::fs::remove_dir_all(config(&dir).join("zones/lab-arpa")).unwrap();
        let second = logged(|| assert!(reconciler.reconcile(310).unwrap().applied.is_empty()));
        assert!(
            second.contains("new-arpa")
                && second.contains("lab-arpa")
                && second
                    .contains("the directories of frozen zones are gone and a new zone is there")
                && second.contains("until those zones are thawed"),
            "{second}"
        );
    }

    /// The thaw takes only a directory that is not there as gone: a directory without its
    /// `zone.toml` keeps the refusal of a zone that does not read, and a directory that cannot be
    /// looked at says why.
    #[cfg(unix)]
    #[test]
    fn a_thaw_reads_only_a_missing_directory_as_moved() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, manager, _reconciler, home) = frozen_beside_thawed();
        let thaw = |name: &str| {
            manager
                .thaw(
                    &home_arpa(),
                    CommandId::new(name).unwrap(),
                    ChangeOrigin::Api {
                        user: "test".into(),
                    },
                    300,
                    crate::ThawSerial::AsWritten,
                )
                .expect_err("the thaw is refused")
                .to_string()
        };
        std::fs::remove_file(home.join("zone.toml")).unwrap();
        let other = config(&dir).join("zones/other-arpa");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("zone.toml"), "name = \"other.arpa\"\n").unwrap();
        let text = thaw("thaw-1");
        assert!(
            !text.contains("moved") && text.contains("no zone.toml"),
            "{text}"
        );

        let zones = config(&dir).join("zones");
        let mode = |mode| std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(&zones, mode(0o000)).unwrap();
        // A user that the mode does not stop, such as root, cannot run the rest.
        if std::fs::symlink_metadata(&home).is_ok() {
            std::fs::set_permissions(&zones, mode(0o755)).unwrap();
            return;
        }
        let text = thaw("thaw-2");
        std::fs::set_permissions(&zones, mode(0o755)).unwrap();
        assert!(text.contains("cannot be looked at"), "{text}");
    }

    /// The text of the log under `f`, at the info level and above.
    fn logged(f: impl FnOnce()) -> String {
        logged_as(false, f)
    }

    /// The log under `f`, at the info level and above, in the text form or the JSON form.
    fn logged_as(json: bool, f: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Kept {
            fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buffer);
                Ok(buffer.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
            type Writer = Self;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }
        // A second dispatcher for the whole binary, as `zones.rs` says, so a callsite that
        // another thread meets first still reads as wanted here.
        static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
        });
        std::sync::LazyLock::force(&SECOND);
        let kept = Kept::default();
        let builder = tracing_subscriber::fmt()
            .with_writer(kept.clone())
            .with_max_level(tracing::Level::INFO);
        match json {
            true => tracing::subscriber::with_default(builder.json().finish(), f),
            false => tracing::subscriber::with_default(builder.finish(), f),
        }
        String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned()
    }

    /// A refused edit is logged by its file, its setting and its rule, never by a value of the
    /// file (task 8s, review LR-8S-001): a level that is no level, a string where a boolean goes,
    /// and a source URL with a user, a password, a path and a query, each with its own sentinel.
    /// In both forms of the log the line of the refusal is there and names the file, and no
    /// sentinel is in the log. The reason that the pass gives back quotes the level and the string,
    /// so a line that logged it would show them; the reason of the URL quotes none of its parts
    /// (decision 478). Break: the reason logged in place of the summary.
    #[test]
    fn a_refused_edit_logs_no_value_of_the_file() {
        let edits = [
            (
                "node.toml",
                "log_level = \"hunter2-level\"\n",
                "hunter2-level",
                true,
                "node.toml, setting log_level: refused",
            ),
            (
                "node.toml",
                "acme_terms_agreed = \"hunter2-type\"\n",
                "hunter2-type",
                true,
                "node.toml, line 1: refused",
            ),
            (
                "blocking.toml",
                "[[source]]\nid = \"home\"\n\
                 url = \"ftp://user:hunter2-user@example.test/hunter2-path?t=hunter2-query\"\n",
                "hunter2",
                false,
                "blocking.toml, setting url: refused",
            ),
        ];
        for json in [false, true] {
            for (at, (file, text, sentinel, quoted, summary)) in edits.iter().enumerate() {
                let (dir, manager, reconciler) = setup();
                first_revision(&manager);
                std::fs::write(config(&dir).join(file), text).unwrap();
                let mut done = None;
                let said = logged_as(json, || {
                    done = Some(reconciler.reconcile(200 + i64::try_from(at).unwrap()));
                });
                let done = done.unwrap().unwrap();
                assert_eq!(done.refused.len(), 1, "{file}: {done:?}");
                assert_eq!(
                    done.refused[0].1.contains(sentinel),
                    *quoted,
                    "{file}: the reason is {:?}",
                    done.refused[0].1
                );
                assert!(
                    said.contains("an edit was refused"),
                    "{json} {file}: {said}"
                );
                assert!(said.contains(file), "{json} {file}: {said}");
                // The summary itself, in both forms (review LS1-A-006).
                assert!(said.contains(summary), "{json} {file}: {said}");
                assert!(!said.contains("hunter2"), "{json} {file}: {said}");
            }
        }
    }

    /// A save of `records.zone` of a zone with an update policy is refused, with the freeze in the
    /// reason. The file stays in the configuration root, and the zone serves what it served.
    #[test]
    fn a_save_of_a_zone_with_an_update_policy_is_refused() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let lab = write_zone(&dir, "lab-arpa", "lab.arpa");
        std::fs::write(
            lab.join("zone.toml"),
            "name = \"lab.arpa\"\n[[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
             names = [\"lab.arpa\"]\ntypes = [\"*\"]\n",
        )
        .unwrap();
        assert_eq!(reconciler.reconcile(200).unwrap().applied.len(), 1);
        let edit = format!("{}new IN A 192.168.1.9\n", zone_records("lab.arpa", 2));
        std::fs::write(lab.join("records.zone"), &edit).unwrap();
        let done = reconciler.reconcile(300).unwrap();
        assert!(done.applied.is_empty(), "{done:?}");
        assert_eq!(done.refused.len(), 1, "{done:?}");
        assert!(
            done.refused[0]
                .1
                .contains("freeze the zone first: tadoru zone freeze lab-arpa"),
            "{done:?}"
        );
        assert_eq!(
            std::fs::read_to_string(lab.join("records.zone")).unwrap(),
            edit
        );
    }

    /// A hand edit of a static zone whose records changed and whose serial did not move forward is
    /// taken, with a warning that names the zone: at the same serial, and at a lower one. A zone new
    /// to the revision, a raised serial, a change of the layout alone, a change of `zone.toml`
    /// alone, and a zone with an update policy give none.
    #[test]
    fn an_edit_of_a_static_zone_that_keeps_its_serial_warns() {
        const SAID: &str = "serial did not move forward";
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let home = write_zone(&dir, "home-arpa", "home.arpa");
        let added = logged(|| assert_eq!(reconciler.reconcile(200).unwrap().applied.len(), 1));
        assert!(!added.contains(SAID), "{added}");
        let added_at = crate::Generations::new(&dir.path().join("state"))
            .current()
            .unwrap()
            .unwrap();
        let edit = |records: String, now: i64| {
            logged(|| {
                std::fs::write(home.join("records.zone"), records).unwrap();
                assert_eq!(reconciler.reconcile(now).unwrap().applied.len(), 1);
            })
        };
        let kept = edit(
            format!("{}new IN A 192.168.1.9\n", zone_records("home.arpa", 1)),
            300,
        );
        assert!(
            kept.contains("WARN") && kept.contains(SAID) && kept.contains("home-arpa"),
            "{kept}"
        );
        // A rollback past the edit changes the records at the same serial, and is no hand edit.
        let rolled_back = logged(|| {
            manager
                .submit(
                    Command {
                        id: CommandId::new("back").unwrap(),
                        origin: ChangeOrigin::Api {
                            user: "test".into(),
                        },
                        revision: None,
                        payload: Payload::Rollback { to: added_at },
                    },
                    350,
                )
                .unwrap();
        });
        assert!(!rolled_back.contains(SAID), "{rolled_back}");
        let raised = edit(
            format!("{}new IN A 192.168.1.8\n", zone_records("home.arpa", 3)),
            400,
        );
        assert!(!raised.contains(SAID), "{raised}");
        let layout = edit(
            format!(
                "; a note\n{}new IN A 192.168.1.8\n",
                zone_records("home.arpa", 3)
            ),
            450,
        );
        assert!(!layout.contains(SAID), "{layout}");
        let lowered = edit(
            format!("{}new IN A 192.168.1.7\n", zone_records("home.arpa", 2)),
            470,
        );
        assert!(lowered.contains(SAID), "{lowered}");
        let meta = logged(|| {
            std::fs::write(home.join("zone.toml"), "# a note\nname = \"home.arpa\"\n").unwrap();
            assert_eq!(reconciler.reconcile(500).unwrap().applied.len(), 1);
        });
        assert!(!meta.contains(SAID), "{meta}");

        // A zone with an update policy is no static zone.
        let lab = write_zone(&dir, "lab-arpa", "lab.arpa");
        std::fs::write(
            lab.join("zone.toml"),
            "name = \"lab.arpa\"\n[[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
             names = [\"lab.arpa\"]\ntypes = [\"*\"]\n",
        )
        .unwrap();
        reconciler.reconcile(600).unwrap();
        let dynamic = logged(|| {
            std::fs::write(
                lab.join("records.zone"),
                format!("{}new IN A 192.168.1.9\n", zone_records("lab.arpa", 1)),
            )
            .unwrap();
            reconciler.reconcile(700).unwrap();
        });
        assert!(!dynamic.contains(SAID), "{dynamic}");

        // A thaw that changes the records is no hand edit either.
        let origin = || ChangeOrigin::Api {
            user: "test".into(),
        };
        manager
            .freeze(
                &home_arpa(),
                CommandId::new("freeze").unwrap(),
                origin(),
                800,
            )
            .unwrap();
        std::fs::write(
            home.join("records.zone"),
            format!("{}new IN A 192.168.1.6\n", zone_records("home.arpa", 4)),
        )
        .unwrap();
        let thawed = logged(|| {
            manager
                .thaw(
                    &home_arpa(),
                    CommandId::new("thaw").unwrap(),
                    origin(),
                    900,
                    crate::ThawSerial::AsWritten,
                )
                .unwrap();
        });
        assert!(!thawed.contains(SAID), "{thawed}");
    }

    /// A hand edit whose generation is refused after the check of its files, here by the
    /// preflight, gives no warning of its serial, because the edit is not taken. An edit taken
    /// later warns.
    #[test]
    fn a_refused_edit_gives_no_warning_of_its_serial() {
        let (dir, _manager, _reconciler) = setup();
        let roots = Roots {
            config: Decided {
                path: config(&dir),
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
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let failing = Arc::clone(&fail);
        let manager = Arc::new(
            ConfigManager::open(&roots)
                .unwrap()
                .with_preflight(Box::new(move |_snapshot| {
                    if failing.load(std::sync::atomic::Ordering::SeqCst) {
                        Err("refused for a test".into())
                    } else {
                        Ok(())
                    }
                })),
        );
        let reconciler = Reconciler::new(Arc::clone(&manager));
        first_revision(&manager);
        let home = write_zone(&dir, "home-arpa", "home.arpa");
        reconciler.reconcile(200).unwrap();
        fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let refused = logged(|| {
            std::fs::write(
                home.join("records.zone"),
                format!("{}new IN A 192.168.1.9\n", zone_records("home.arpa", 1)),
            )
            .unwrap();
            let pass = reconciler.reconcile(300).unwrap();
            assert!(pass.applied.is_empty(), "{pass:?}");
        });
        // The line names the refusal, and not the problem of the hook, which can quote a value of
        // a file that the server read (task 8s). The pass gives the problem back.
        assert!(refused.contains("an edit was refused"), "{refused}");
        assert!(!refused.contains("refused for a test"), "{refused}");
        assert!(!refused.contains("serial did not move"), "{refused}");
        fail.store(false, std::sync::atomic::Ordering::SeqCst);
        // The watcher does not take a refused edit again, so another edit at the same serial.
        let taken = logged(|| {
            std::fs::write(
                home.join("records.zone"),
                format!("{}new IN A 192.168.1.10\n", zone_records("home.arpa", 1)),
            )
            .unwrap();
            assert_eq!(reconciler.reconcile(400).unwrap().applied.len(), 1);
        });
        assert!(taken.contains("serial did not move"), "{taken}");
    }

    /// One freeze is logged once in the process, at the info level: by the reconciler of the
    /// start, and not again by the one of the watcher, nor by a later pass. A file of the zone
    /// that is not text waits with the rest, and is not logged as a file that is not text.
    #[test]
    fn a_freeze_is_logged_once_in_the_process() {
        let (_dir, manager, start, home) = frozen_beside_thawed();
        std::fs::write(home.join("records.zone"), [0xff, 0xfe, 0x00]).unwrap();
        std::fs::write(home.join("binary.zone"), [0xff, 0x00]).unwrap();
        let first = logged(|| {
            let done = start.reconcile(300).unwrap();
            assert_eq!(done.waiting, [home_arpa()]);
        });
        assert!(
            first.contains("INFO") && first.contains("wait for its thaw"),
            "{first}"
        );
        assert!(!first.contains("not text"), "{first}");
        let watcher = Reconciler::new(Arc::clone(&manager));
        let later = logged(|| {
            assert_eq!(watcher.reconcile(400).unwrap().waiting, [home_arpa()]);
            assert_eq!(start.reconcile(500).unwrap().waiting, [home_arpa()]);
        });
        assert!(!later.contains("wait for its thaw"), "{later}");
    }

    /// After a replay, the frozen state that it published says which files wait, so a pass and a
    /// projection read no journal. Before one, a pass reads the journal of each zone whose files
    /// differ once.
    #[test]
    fn a_pass_after_the_replay_reads_no_journal() {
        let (_dir, manager, reconciler, home) = frozen_beside_thawed();
        std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
        let reads = || crate::command::JOURNAL_READS.with(std::cell::Cell::get);
        let before = reads();
        for now in [300, 400, 500] {
            assert_eq!(reconciler.reconcile(now).unwrap().waiting, [home_arpa()]);
        }
        api_edit(&manager, "api-1", 600);
        assert_eq!(reads(), before, "no journal read");

        let roots = manager.roots().clone();
        drop(manager);
        let manager = Arc::new(ConfigManager::open(&roots).unwrap());
        let reconciler = Reconciler::new(Arc::clone(&manager));
        let before = reads();
        for now in [700, 800] {
            assert_eq!(reconciler.reconcile(now).unwrap().waiting, [home_arpa()]);
        }
        assert_eq!(reads(), before + 2, "one read for each pass");
    }

    /// After a replay, a journal that goes does not thaw the zone: its files still wait, as the
    /// frozen state that the replay published says, and the next start reads the journal as lost.
    #[test]
    fn a_journal_that_goes_keeps_the_files_waiting() {
        let (dir, manager, reconciler, home) = frozen_beside_thawed();
        let journal = manager
            .roots()
            .state
            .path
            .join("zones/home-arpa")
            .join(crate::journal::FILE);
        std::fs::rename(&journal, dir.path().join("aside.jnl")).unwrap();
        std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
        let done = reconciler.reconcile(300).unwrap();
        assert!(done.is_empty(), "{done:?}");
        assert_eq!(done.waiting, [home_arpa()]);
        let done = manager.reproject().unwrap();
        assert_eq!(done.frozen, [PathBuf::from("zones/home-arpa/records.zone")]);
        assert_eq!(
            std::fs::read_to_string(home.join("records.zone")).unwrap(),
            zone_records("home.arpa", 2)
        );
    }

    /// Before the replay, a journal that does not say whether the zone is frozen holds its files:
    /// one that does not read, one damaged after its freeze, one of another zone, and one whose
    /// marks are out of order. The replay says what the zone is.
    #[test]
    fn before_the_replay_a_journal_that_does_not_say_holds_the_files() {
        let frame = |transaction: zone::journal::Transaction| {
            let mut bytes = Vec::new();
            transaction.write(&mut bytes).unwrap();
            bytes
        };
        /// What a case does to the journal of the frozen zone.
        type Damage<'a> = &'a dyn Fn(&Path, &ConfigManager);
        let cases: [(&str, Damage<'_>); 4] = [
            ("does not read", &|journal, _| {
                std::fs::remove_file(journal).unwrap();
                std::fs::create_dir(journal).unwrap();
            }),
            ("damaged", &|journal, _| {
                let mut bytes = std::fs::read(journal).unwrap();
                let mut damaged = frame(zone::journal::Transaction::freeze(9, 1, 0, [0; 16]));
                let last = damaged.len() - 1;
                damaged[last] ^= 1;
                bytes.extend_from_slice(&damaged);
                std::fs::write(journal, bytes).unwrap();
            }),
            ("another zone", &|journal, manager| {
                manager
                    .freeze(
                        &ZoneId::new("lab-arpa").unwrap(),
                        CommandId::new("freeze-lab").unwrap(),
                        ChangeOrigin::Api {
                            user: "test".into(),
                        },
                        260,
                    )
                    .unwrap();
                let lab = journal
                    .parent()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .join("lab-arpa")
                    .join(crate::journal::FILE);
                std::fs::copy(lab, journal).unwrap();
            }),
            ("out of order", &|journal, _| {
                let mut bytes = std::fs::read(journal).unwrap();
                let reading = zone::journal::read(&bytes).unwrap();
                let (last, _) = reading.transactions.last().unwrap();
                bytes.extend_from_slice(&frame(zone::journal::Transaction::freeze(
                    last.sequence + 1,
                    last.serial_after,
                    0,
                    [0; 16],
                )));
                std::fs::write(journal, bytes).unwrap();
            }),
        ];
        for (case, damage) in cases {
            let (_dir, manager, _reconciler, home) = frozen_beside_thawed();
            let journal = manager
                .roots()
                .state
                .path
                .join("zones/home-arpa")
                .join(crate::journal::FILE);
            damage(&journal, &manager);
            let roots = manager.roots().clone();
            drop(manager);
            let manager = Arc::new(ConfigManager::open(&roots).unwrap());
            assert!(
                matches!(manager.files_held(&home_arpa()), Held::Unread(_)),
                "{case}"
            );
            let reconciler = Reconciler::new(Arc::clone(&manager));
            std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
            let done = reconciler.reconcile(300).unwrap();
            assert!(done.is_empty(), "{case}: {done:?}");
            assert_eq!(done.waiting, [home_arpa()], "{case}");
        }
    }

    /// With no record of what this server wrote, the projection after a generation writes none
    /// either while a file of a frozen zone differs. A record built then would name the file
    /// deleted by hand as never written, and the next pass would put it back as this server's own
    /// unfinished work.
    #[test]
    fn no_record_is_built_while_a_frozen_zone_waits() {
        let (dir, manager, reconciler, home) = frozen_beside_thawed();
        std::fs::remove_file(manager.roots().state.path.join(crate::projected::FILE)).unwrap();
        std::fs::remove_file(home.join("records.zone")).unwrap();
        api_edit(&manager, "api-1", 300);
        assert!(Record::read(&manager.roots().state.path).usable().is_none());
        reconciler.reconcile(400).unwrap();
        assert!(!home.join("records.zone").exists(), "the deletion stays");
        drop(dir);
    }

    /// A file of a frozen zone deleted by hand waits for the thaw too, and the revision keeps it.
    #[test]
    fn a_deletion_in_a_frozen_zone_waits_for_its_thaw() {
        let (_dir, manager, reconciler, home) = frozen_beside_thawed();
        let revision = manager.generations().current().unwrap();
        std::fs::remove_dir_all(&home).unwrap();
        let done = reconciler.reconcile(300).unwrap();
        assert!(done.is_empty(), "{done:?}");
        assert_eq!(done.waiting, [home_arpa()]);
        assert_eq!(manager.generations().current().unwrap(), revision);
    }

    /// A pass of a manager that has not replayed, as the pass at the start before the replay,
    /// reads the freeze from the journal, and makes no command of a frozen zone either.
    #[test]
    fn a_pass_before_the_replay_reads_the_freeze_from_the_journal() {
        let (dir, manager, _reconciler, home) = frozen_beside_thawed();
        let revision = manager.generations().current().unwrap();
        let roots = manager.roots().clone();
        drop(manager);
        let manager = Arc::new(ConfigManager::open(&roots).unwrap());
        let reconciler = Reconciler::new(Arc::clone(&manager));
        std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
        let done = reconciler.reconcile(300).unwrap();
        assert!(done.is_empty(), "{done:?}");
        assert_eq!(done.waiting, [home_arpa()]);
        assert_eq!(manager.generations().current().unwrap(), revision);
        drop(dir);
    }

    /// A file somebody deletes becomes a revision without it.
    #[test]
    fn a_deleted_file_is_picked_up() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        let notes = config(&dir).join("notes");
        std::fs::create_dir_all(&notes).unwrap();
        std::fs::write(notes.join("example.md"), "# a note\n").unwrap();
        reconciler.reconcile(200).unwrap();

        std::fs::remove_file(notes.join("example.md")).unwrap();
        let done = reconciler.reconcile(300).unwrap();

        assert_eq!(done.applied.len(), 1, "{done:?}");
        let revision = manager.generations().current().unwrap().unwrap();
        assert!(
            !manager
                .generations()
                .directory(revision)
                .join("notes/example.md")
                .exists()
        );
    }

    /// What this server wrote and did not finish writing is put back, not
    /// turned into a command. Otherwise the server would keep undoing itself.
    #[test]
    fn this_servers_own_unfinished_work_is_not_read_as_an_edit() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        // What an interrupted projection leaves: older text, and a record
        // saying this server wrote it.
        let target = config(&dir).join("server.toml");
        std::fs::write(&target, "# older\n").unwrap();
        let mut record = record(&manager);
        record.set(Path::new("server.toml"), b"# older\n");
        record.write(&manager.roots().state.path).unwrap();

        let done = reconciler.reconcile(200).unwrap();
        assert!(
            done.applied.is_empty(),
            "it made a command out of its own work"
        );
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(1),
            "a revision was made from stale text"
        );
    }

    /// What a pass makes of the config root against the digests of what is running, in the order
    /// of the paths: an edit and a new file with their text, a file gone, and nothing for a file
    /// that is what is running. A file that holds what this server last wrote is its own unfinished
    /// work, and so is a running file that is gone and that the record does not name, which the
    /// projection puts back.
    #[test]
    fn a_pass_compares_the_config_root_with_the_digests_of_what_is_running() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let write = |name: &str, text: &str| std::fs::write(root.join(name), text).unwrap();
        write("server.toml", "# running\n");
        write("blocking.toml", "# edited\n");
        write("clients.toml", "# new\n");
        write("node.toml", "# ours\n");
        let running: Digests = [
            ("server.toml", "# running\n"),
            ("blocking.toml", "# before\n"),
            ("gone.toml", "# deleted by a person\n"),
            ("lost.toml", "# never projected\n"),
            ("node.toml", "# older\n"),
        ]
        .into_iter()
        .map(|(path, text)| (PathBuf::from(path), digest_of(text.as_bytes())))
        .collect();
        let mut record = Projection::default();
        record.set(Path::new("node.toml"), b"# ours\n");
        record.set(Path::new("gone.toml"), b"# deleted by a person\n");
        let (_state, manager, _reconciler) = setup();
        let mut waiting = Waiting::new(&manager, &running, 1);
        let found = changes(
            root,
            &running,
            &record,
            &crate::command::BoundWrites::default(),
            &mut waiting,
            &std::collections::BTreeSet::new,
            (&pending::Pending::default(), &|_: &Path, _: &[u8; 32]| {
                false
            }),
        )
        .unwrap();
        let described: Vec<(&str, String, String)> = found
            .changes
            .iter()
            .map(|change| match change {
                Change::Edited(path, text) => ("edited", path.display().to_string(), text.clone()),
                Change::Added(path, text) => ("added", path.display().to_string(), text.clone()),
                Change::Removed(path) => ("removed", path.display().to_string(), String::new()),
                Change::EditedBytes(path, _) | Change::AddedBytes(path, _) => {
                    ("bytes", path.display().to_string(), String::new())
                }
            })
            .collect();
        let expected = [
            ("edited", "blocking.toml", "# edited\n"),
            ("added", "clients.toml", "# new\n"),
            ("removed", "gone.toml", ""),
        ]
        .map(|(kind, path, text)| (kind, String::from(path), String::from(text)));
        assert_eq!(described, expected);
        assert_eq!(
            found.stale,
            [PathBuf::from("lost.toml"), PathBuf::from("node.toml")]
        );
    }

    /// Editor droppings are not configuration.
    #[test]
    fn editor_droppings_are_ignored() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        for name in [".server.toml.swp", "server.toml~", ".#server.toml"] {
            std::fs::write(config(&dir).join(name), "not configuration\n").unwrap();
        }

        let done = reconciler.reconcile(200).unwrap();
        assert!(done.is_empty(), "{done:?}");
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// Two files edited together become two commands and two revisions. A batch
    /// boundary would be an accident of when the editor finished, and a failure
    /// in one file would reject the other.
    #[test]
    fn two_edits_become_two_revisions() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        std::fs::write(config(&dir).join("server.toml"), "# one\n").unwrap();
        std::fs::write(config(&dir).join("node.toml"), "# two\n").unwrap();

        let done = reconciler.reconcile(200).unwrap();
        assert_eq!(done.applied.len(), 2, "{done:?}");
        assert_eq!(manager.generations().current().unwrap(), Some(3));
    }

    /// One bad file does not stop a good one in the same pass.
    #[test]
    fn a_refused_edit_does_not_stop_the_next_file() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        std::fs::write(config(&dir).join("server.toml"), "forwarders = \n").unwrap();
        std::fs::write(config(&dir).join("node.toml"), "# fine\n").unwrap();

        let done = reconciler.reconcile(200).unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
        assert_eq!(done.refused.len(), 1, "{done:?}");
    }

    /// Nothing running means nothing to compare against, and the config root is
    /// what the first command will be built from anyway.
    #[test]
    fn nothing_happens_before_the_first_revision() {
        let (dir, manager, reconciler) = setup();
        std::fs::write(config(&dir).join("server.toml"), "# edited early\n").unwrap();

        assert!(reconciler.reconcile(100).unwrap().is_empty());
        assert_eq!(manager.generations().current().unwrap(), None);
    }

    /// Saving A, then B, then A again applies all three.
    ///
    /// With the identifier taken from the content alone, the third save had the
    /// identifier of the first, so it answered "already applied" and never
    /// applied: the generation stayed at B while the disk said A, and every
    /// pass afterwards saw a difference it would never act on. Found by review.
    #[test]
    fn saving_the_same_content_again_later_is_a_new_edit() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let target = config(&dir).join("server.toml");

        for text in ["# A\n", "# B\n", "# A\n"] {
            std::fs::write(&target, text).unwrap();
            reconciler.reconcile(200).unwrap();
        }

        let revision = manager.generations().current().unwrap().unwrap();
        assert_eq!(revision, 4, "one of the three saves was not applied");
        assert_eq!(
            std::fs::read_to_string(manager.generations().directory(4).join("server.toml"))
                .unwrap(),
            "# A\n",
            "the running configuration is not what the disk says"
        );

        // And a pass over an unchanged file still does nothing.
        assert!(reconciler.reconcile(300).unwrap().is_empty());
    }

    /// An editor's lock file does not stop the pass.
    ///
    /// Emacs writes `.#name` as a **symbolic link**, and the reader refuses a
    /// symbolic link. Refusing it before checking whether the name is ignored
    /// stopped every pass over the configuration for as long as a file was open
    /// in an editor. Found by review.
    #[cfg(unix)]
    #[test]
    fn an_editors_lock_file_does_not_stop_the_pass() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        // What emacs leaves while a file is open.
        std::os::unix::fs::symlink(
            "dfisenko@host.12345:1700000000",
            config(&dir).join(".#server.toml"),
        )
        .unwrap();

        // An unrelated edit still goes through.
        std::fs::write(config(&dir).join("node.toml"), "# edited\n").unwrap();
        let done = reconciler.reconcile(200).unwrap();

        assert_eq!(
            done.applied.len(),
            1,
            "the lock file stopped the pass: {done:?}"
        );
        assert_eq!(manager.generations().current().unwrap(), Some(2));
    }

    /// What this server wrote and did not finish writing is put back, rather
    /// than noticed and left until the next command. Found by review.
    #[test]
    fn unfinished_work_is_put_back_by_the_pass() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        // What an interrupted projection leaves.
        let target = config(&dir).join("server.toml");
        std::fs::write(&target, "# older\n").unwrap();
        let mut record = record(&manager);
        record.set(Path::new("server.toml"), b"# older\n");
        record.write(&manager.roots().state.path).unwrap();

        let done = reconciler.reconcile(200).unwrap();

        assert!(
            done.applied.is_empty(),
            "it made a command out of its own work"
        );
        assert_eq!(
            done.restored,
            vec![PathBuf::from("server.toml")],
            "it noticed and did nothing"
        );
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "# the beginning\n",
            "the config root was left holding text nothing is running"
        );
    }

    /// A refused deletion is undone from the running generation, with the
    /// operator's own content.
    ///
    /// Falling through to the shipped default replaced their settings and the
    /// next pass then imported those as an edit, so the configuration was gone
    /// two passes after somebody deleted one file. Found by review.
    #[test]
    fn a_refused_deletion_is_put_back_from_what_is_running() {
        let (dir, manager, reconciler) = setup();

        // The operator's own settings, not the shipped ones.
        let mine = "forwarders = [\"9.9.9.9\"]\n";
        std::fs::write(config(&dir).join("server.toml"), mine).unwrap();
        manager.adopt(100).unwrap();
        assert_eq!(manager.generations().current().unwrap(), Some(1));

        // Somebody deletes a file the server cannot start without.
        std::fs::remove_file(config(&dir).join("server.toml")).unwrap();
        let done = reconciler.reconcile(200).unwrap();

        assert_eq!(done.refused.len(), 1, "the deletion was applied: {done:?}");
        assert_eq!(
            std::fs::read_to_string(config(&dir).join("server.toml")).unwrap(),
            mine,
            "it came back as the shipped default rather than what was running"
        );

        // And the next pass makes no revision out of what it just put back.
        let again = reconciler.reconcile(300).unwrap();
        assert!(again.applied.is_empty(), "{again:?}");
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A refused edit keeps the person's text, so they can fix it. Only a
    /// deletion is undone.
    #[test]
    fn a_refused_edit_keeps_the_text_that_was_refused() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        std::fs::write(config(&dir).join("server.toml"), "forwarders = \n").unwrap();
        reconciler.reconcile(200).unwrap();

        assert_eq!(
            std::fs::read_to_string(config(&dir).join("server.toml")).unwrap(),
            "forwarders = \n",
            "it overwrote the text somebody was about to fix"
        );
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A config root that does not validate is refused, and correcting it is a
    /// new attempt rather than the refusal it got the first time.
    #[test]
    fn adoption_can_be_retried_after_it_was_refused() {
        let (dir, manager, _) = setup();
        std::fs::write(config(&dir).join("server.toml"), "forwarders = ").unwrap();

        manager.adopt(100).expect_err("it does not parse");
        assert_eq!(manager.generations().current().unwrap(), None);

        std::fs::write(config(&dir).join("server.toml"), "# fixed\n").unwrap();
        assert_eq!(
            manager.adopt(200).unwrap(),
            Some(2),
            "a corrected config root was refused with the first refusal"
        );
    }

    /// Only the paths whose own deletion was refused come back.
    ///
    /// Restoring every missing file whenever anything was refused put back a
    /// file deleted **after** the pass read the directory, so a deletion that
    /// was never judged was silently reversed. The window is between the read
    /// and the restore, which a single thread cannot arrange, so this asks the
    /// restore directly what it will and will not touch. Found by review.
    #[test]
    fn only_the_paths_whose_deletion_was_refused_come_back() {
        let (dir, manager, _) = setup();

        let notes = config(&dir).join("notes");
        std::fs::create_dir_all(&notes).unwrap();
        std::fs::write(notes.join("example.md"), "# a note\n").unwrap();
        manager.adopt(100).unwrap();

        // Both are gone from the config root and both are still running.
        std::fs::remove_file(config(&dir).join("server.toml")).unwrap();
        std::fs::remove_file(notes.join("example.md")).unwrap();

        // Only one of them was refused, so only that one comes back.
        let restored = manager
            .restore_missing(&[PathBuf::from("server.toml")])
            .unwrap();

        assert_eq!(restored.written, vec![PathBuf::from("server.toml")]);
        assert!(restored.damaged.is_empty());
        assert!(config(&dir).join("server.toml").is_file());
        assert!(
            !notes.join("example.md").exists(),
            "a deletion nobody judged was undone"
        );

        // And asking for nothing does nothing.
        assert!(manager.restore_missing(&[]).unwrap().is_empty());
    }

    /// Take the record away, which is what losing the state file looks like.
    fn lose_the_record(manager: &ConfigManager) {
        std::fs::remove_file(manager.roots().state.path.join(crate::projected::FILE)).unwrap();
        assert!(
            Record::read(&manager.roots().state.path).usable().is_none(),
            "the record is still there"
        );
    }

    /// With the record lost and the config root exactly what is running, the
    /// record is rebuilt and the pass carries on.
    ///
    /// Nothing in the config root differs from what the server has, so nothing
    /// in it is anybody's edit and nothing is guessed. This is the ordinary way
    /// a lost record heals, and it has to work, or the refusal below would be
    /// permanent for anybody whose state file went missing.
    #[test]
    fn a_lost_record_is_rebuilt_when_the_config_root_is_what_is_running() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        lose_the_record(&manager);

        let done = reconciler.reconcile(200).unwrap();
        assert!(done.is_empty(), "{done:?}");
        assert_eq!(done.unjudged, None, "it refused a config root that agrees");
        assert!(
            record(&manager).matches(Path::new("server.toml"), Some(b"# the beginning\n")),
            "the record was not rebuilt"
        );

        // And the next edit goes through, because the record is back.
        std::fs::write(config(&dir).join("server.toml"), "# after the rebuild\n").unwrap();
        assert_eq!(reconciler.reconcile(300).unwrap().applied.len(), 1);
        assert_eq!(manager.generations().current().unwrap(), Some(2));
    }

    /// The pass compares the config root with the recorded manifest of what is running, not with
    /// the files of the generation. A generation file damaged on disk, with the config root holding
    /// the same damaged bytes, is then an edit, and the command that it makes is refused because
    /// the running revision does not verify. A fresh hash of the generation would have called the
    /// damaged bytes what is running, and said nothing.
    #[test]
    fn a_damaged_generation_file_is_not_what_is_running() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let damaged = "# damaged on disk\n";
        let generation = manager.generations().directory(1).join("server.toml");
        set_writable(&generation);
        std::fs::write(&generation, damaged).unwrap();
        std::fs::write(config(&dir).join("server.toml"), damaged).unwrap();

        let done = reconciler.reconcile(200).unwrap();
        assert_eq!(done.applied, [], "{done:?}");
        let [(_, reason)] = done.refused.as_slice() else {
            panic!("one refused edit: {done:?}");
        };
        assert!(
            reason.contains("does not match what was recorded"),
            "{reason}"
        );
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A damaged generation file is not put back into the config root. Where the record names the
    /// bytes in the config root and the running copy is damaged, the projection would write the
    /// damaged copy there on every pass, and nothing said so. The pass puts back nothing, reports
    /// the file, and the next command meets the damage in the check of the revision it builds on.
    /// That holds where the config root and the record hold the damaged bytes already, and where
    /// they hold other bytes, which the damaged copy would have replaced.
    #[test]
    fn a_damaged_generation_file_is_not_put_back() {
        for root_holds in ["# damaged on disk\n", "# written by this server\n"] {
            let (dir, manager, reconciler) = setup();
            first_revision(&manager);
            let generation = manager.generations().directory(1).join("server.toml");
            set_writable(&generation);
            std::fs::write(&generation, "# damaged on disk\n").unwrap();
            let file = config(&dir).join("server.toml");
            std::fs::write(&file, root_holds).unwrap();
            let mut kept = record(&manager);
            kept.set(Path::new("server.toml"), root_holds.as_bytes());
            kept.write(&manager.roots().state.path).unwrap();

            let done = reconciler.reconcile(200).unwrap();
            assert_eq!(done.damaged, [PathBuf::from("server.toml")], "{done:?}");
            assert_eq!(done.restored, Vec::<PathBuf>::new(), "{root_holds:?}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), root_holds);

            std::fs::write(&file, "# an edit\n").unwrap();
            let done = reconciler.reconcile(300).unwrap();
            let [(_, reason)] = done.refused.as_slice() else {
                panic!("one refused edit: {done:?}");
            };
            assert!(
                reason.contains("does not match what was recorded"),
                "{reason}"
            );
        }
    }

    /// A file deleted from the config root, whose deletion is refused, is not put back from a
    /// damaged generation. Review found the put-back reading the running copy and writing it with
    /// no look at the manifest, so the damaged bytes came back as if they were what is running.
    #[test]
    fn a_refused_deletion_is_not_put_back_from_a_damaged_generation() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let generation = manager.generations().directory(1).join("server.toml");
        set_writable(&generation);
        std::fs::write(&generation, "# damaged on disk\n").unwrap();
        let file = config(&dir).join("server.toml");
        std::fs::remove_file(&file).unwrap();

        let done = reconciler.reconcile(200).unwrap();
        assert_eq!(done.refused.len(), 1, "the deletion was applied: {done:?}");
        assert_eq!(done.damaged, [PathBuf::from("server.toml")], "{done:?}");
        assert_eq!(done.restored, Vec::<PathBuf>::new(), "{done:?}");
        assert!(!file.exists(), "it put back the damaged copy");
    }

    /// Leave `server.toml` in the config root as this server wrote it before revision 1, so the
    /// next pass puts back what revision 1 holds.
    fn leave_unfinished(dir: &tempfile::TempDir, manager: &ConfigManager) -> PathBuf {
        let file = config(dir).join("server.toml");
        std::fs::write(&file, "# written by this server\n").unwrap();
        let mut kept = record(manager);
        kept.set(Path::new("server.toml"), b"# written by this server\n");
        kept.write(&manager.roots().state.path).unwrap();
        file
    }

    /// The projection reads a generation file only for a file that it writes. A person's edit
    /// stands over a damaged copy here, and the pass leaves the edit for its command, so the
    /// damaged copy is not read and the pass does not call the file damaged. The other file still
    /// comes back: only a damaged file is held back, not the whole pass.
    #[test]
    fn an_edit_over_a_damaged_generation_file_is_left_and_the_rest_comes_back() {
        let (dir, manager, reconciler) = setup();
        let notes = config(&dir).join("notes");
        std::fs::create_dir_all(&notes).unwrap();
        std::fs::write(notes.join("example.md"), "# a note\n").unwrap();
        manager.adopt(100).unwrap();
        let file = leave_unfinished(&dir, &manager);
        let generation = manager.generations().directory(1).join("notes/example.md");
        set_writable(&generation);
        std::fs::write(&generation, "# damaged on disk\n").unwrap();
        std::fs::write(notes.join("example.md"), "# my edit\n").unwrap();

        let done = reconciler.reconcile(200).unwrap();
        assert_eq!(done.damaged, Vec::<PathBuf>::new(), "{done:?}");
        assert_eq!(done.restored, [PathBuf::from("server.toml")], "{done:?}");
        assert_ne!(
            std::fs::read_to_string(&file).unwrap(),
            "# written by this server\n"
        );
        assert_eq!(
            std::fs::read_to_string(notes.join("example.md")).unwrap(),
            "# my edit\n",
            "it wrote over the edit"
        );
    }

    /// A link in place of a generation file is not followed. Its target holds what was recorded
    /// for the file, so a read through the link would pass the digest and write the target into
    /// the config root, wherever the link points.
    #[test]
    fn a_link_in_place_of_a_generation_file_is_not_followed() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let file = leave_unfinished(&dir, &manager);
        let target = dir.path().join("elsewhere.toml");
        std::fs::write(&target, "# the beginning\n").unwrap();
        let generation = manager.generations().directory(1).join("server.toml");
        std::fs::remove_file(&generation).unwrap();
        std::os::unix::fs::symlink(&target, &generation).unwrap();

        let done = reconciler.reconcile(200).unwrap();
        assert_eq!(done.damaged, [PathBuf::from("server.toml")], "{done:?}");
        assert_eq!(done.restored, Vec::<PathBuf>::new(), "{done:?}");
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "# written by this server\n",
            "it wrote what the link points at"
        );
    }

    /// A pipe in place of a generation file does not hold the pass. An open that waits for a
    /// writer would wait forever, holding the lock of the config manager. The pass runs on a thread
    /// of its own here so that a wait fails the test rather than hanging it.
    #[test]
    fn a_pipe_in_place_of_a_generation_file_does_not_hold_the_pass() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let file = leave_unfinished(&dir, &manager);
        let generation = manager.generations().directory(1).join("server.toml");
        std::fs::remove_file(&generation).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(&generation)
            .status()
            .expect("mkfifo runs on every Unix");
        assert!(made.success(), "mkfifo said {made}");

        let (send, receive) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _ = send.send(reconciler.reconcile(200));
        });
        let done = match receive.recv_timeout(Duration::from_secs(10)) {
            Ok(done) => done,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // A writer lets the waiting open go, so the worker ends and is joined.
                let _ = std::fs::OpenOptions::new().write(true).open(&generation);
                let _ = worker.join();
                panic!("the pass waited on the pipe");
            }
            // No answer and no wait: the worker panicked, so its panic is the failure.
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                std::panic::resume_unwind(worker.join().expect_err("the worker panicked"))
            }
        };
        worker.join().expect("the worker answered and ended");
        let done = done.unwrap();
        assert_eq!(done.damaged, [PathBuf::from("server.toml")], "{done:?}");
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "# written by this server\n"
        );
    }

    /// A damaged file is logged once per revision, not on every pass, and every pass still reports
    /// it. The pass runs every few seconds, and review found the same line logged on each one.
    #[test]
    fn a_damaged_file_is_logged_once_per_revision() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        leave_unfinished(&dir, &manager);
        let generation = manager.generations().directory(1).join("server.toml");
        set_writable(&generation);
        std::fs::write(&generation, "# damaged on disk\n").unwrap();

        for now in [200, 300] {
            let done = reconciler.reconcile(now).unwrap();
            assert_eq!(done.damaged, [PathBuf::from("server.toml")], "{done:?}");
        }
        let damaged = [(
            PathBuf::from("server.toml"),
            crate::error::Logged::new(String::new()),
        )];
        assert_eq!(
            reconciler.first_seen(1, &damaged),
            Vec::<&(PathBuf, crate::error::Logged)>::new(),
            "the passes did not note it as logged"
        );
        assert_eq!(
            reconciler.first_seen(2, &damaged).len(),
            1,
            "another revision is another damage"
        );

        // A pass over revision 1 forgets what was logged for revision 2.
        reconciler.reconcile(400).unwrap();
        let logged = reconciler.logged.lock().unwrap();
        assert!(
            logged.iter().all(|(revision, _)| *revision == 1),
            "it kept the damage of another revision: {logged:?}"
        );
    }

    /// Make a file of a generation writable, as damage would find it.
    fn set_writable(path: &Path) {
        let mut permissions = std::fs::metadata(path).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(path, permissions).unwrap();
    }

    /// With the record lost and the config root differing, the pass judges
    /// nothing at all.
    ///
    /// The difference is either a save somebody made or text this server wrote
    /// and did not finish writing. Nothing on disk tells those apart, and the
    /// two want opposite treatment. The first version guessed "somebody's
    /// edit", which imported this server's own older text and moved the running
    /// configuration backwards with an audit row saying a person did it. Found
    /// by review.
    #[test]
    fn a_lost_record_judges_nothing_while_the_config_root_differs() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let target = config(&dir).join("server.toml");

        // What an interrupted projection leaves behind, with no record to say
        // that this server wrote it.
        std::fs::write(&target, "# older, and this server wrote it\n").unwrap();
        lose_the_record(&manager);

        let done = reconciler.reconcile(200).unwrap();
        assert_eq!(done.unjudged, Some(Unjudged::NoRecord), "{done:?}");
        assert!(done.applied.is_empty(), "{done:?}");
        assert!(done.restored.is_empty(), "{done:?}");
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(1),
            "the running configuration moved on a guess"
        );
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "# older, and this server wrote it\n",
            "the config root was written over on a guess"
        );
    }

    /// A deletion is not judged either, while the record is lost.
    ///
    /// It reads exactly like a file whose projection never wrote it, and the
    /// answers are opposite: import the deletion, or put the file back. This
    /// used to import it, which is right for a deletion somebody made and wrong
    /// for the other case, and nothing here can tell which it is.
    #[test]
    fn a_deletion_is_not_judged_while_the_record_is_lost() {
        let (dir, manager, reconciler) = setup();

        let notes = config(&dir).join("notes");
        std::fs::create_dir_all(&notes).unwrap();
        std::fs::write(notes.join("example.md"), "# a note\n").unwrap();
        manager.adopt(100).unwrap();
        lose_the_record(&manager);

        std::fs::remove_file(notes.join("example.md")).unwrap();
        let done = reconciler.reconcile(200).unwrap();

        assert_eq!(done.unjudged, Some(Unjudged::NoRecord), "{done:?}");
        let revision = manager.generations().current().unwrap().unwrap();
        assert!(
            manager
                .files_of(revision)
                .unwrap()
                .contains_key(&PathBuf::from("notes/example.md")),
            "the deletion was applied on a guess"
        );
        assert!(
            !notes.join("example.md").exists(),
            "the file was put back on a guess"
        );
    }

    /// A record that is there and will not parse refuses the same way, and says
    /// which of the two it is.
    ///
    /// Absent and unusable are different states. A fresh record written over an
    /// unusable one throws away whatever it held, so the two are told apart
    /// rather than both read as "nothing was ever written".
    #[test]
    fn an_unusable_record_says_so_rather_than_reading_as_empty() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        std::fs::write(config(&dir).join("server.toml"), "# somebody typed this\n").unwrap();
        std::fs::write(
            manager.roots().state.path.join(crate::projected::FILE),
            "files = ",
        )
        .unwrap();

        let done = reconciler.reconcile(200).unwrap();
        let Some(Unjudged::RecordUnusable(problem)) = &done.unjudged else {
            panic!("an unusable record was not reported as one: {done:?}");
        };
        assert!(problem.contains(crate::projected::FILE), "{problem}");
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A record whose value is of the wrong type is named by its file and its line in the
    /// lines of the pass, in both forms of the log, and the value stays out, though the
    /// message of the parser quotes it (review LS1-A-001). Break: the text of the error kept
    /// in `Unjudged::RecordUnusable`.
    #[test]
    fn an_unusable_record_is_logged_with_no_value_of_it() {
        let text = "files = \"hunter2-files\"\n";
        let parsed = toml::from_str::<crate::projected::Projection>(text).unwrap_err();
        assert!(parsed.to_string().contains("hunter2"), "{parsed}");
        for json in [false, true] {
            let (dir, manager, reconciler) = setup();
            first_revision(&manager);
            std::fs::write(config(&dir).join("server.toml"), "# somebody typed this\n").unwrap();
            std::fs::write(
                manager.roots().state.path.join(crate::projected::FILE),
                text,
            )
            .unwrap();
            let mut done = None;
            let said = logged_as(json, || done = Some(reconciler.reconcile(200).unwrap()));
            let Some(Unjudged::RecordUnusable(problem)) = &done.unwrap().unjudged else {
                panic!("an unusable record was not reported as one");
            };
            assert!(problem.contains("line 1"), "{problem}");
            assert!(!problem.contains("hunter2"), "{problem}");
            assert!(
                said.contains("the record of what this server wrote cannot be read"),
                "{said}"
            );
            assert!(said.contains(crate::projected::FILE), "{said}");
            assert!(!said.contains("hunter2"), "{json}: {said}");
        }
    }

    /// One command puts the two in step and the record comes back with it.
    ///
    /// This is what ends the refusal. The projection that follows a command
    /// writes the running generation over the config root, keeping a copy of
    /// anything it overwrites, and afterwards the config root holds exactly what
    /// is running. A record saying so guesses at nothing.
    #[test]
    fn a_command_rebuilds_the_record_and_ends_the_refusal() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let target = config(&dir).join("server.toml");

        std::fs::write(&target, "# of unknown origin\n").unwrap();
        lose_the_record(&manager);
        assert!(reconciler.reconcile(200).unwrap().unjudged.is_some());

        // A command through the write path, which is what the API and the
        // command-line interface send.
        manager
            .submit(
                Command {
                    id: CommandId::new("api").unwrap(),
                    origin: ChangeOrigin::Api {
                        user: "test".into(),
                    },
                    revision: None,
                    payload: Payload::ReplaceFile {
                        path: PathBuf::from("node.toml"),
                        content: "# through the api\n".into(),
                    },
                },
                300,
            )
            .unwrap();

        // The text of unknown origin was kept rather than dropped.
        let rescued = dir.path().join("state").join("overwritten");
        assert!(rescued.is_dir(), "no copy was kept");

        let done = reconciler.reconcile(400).unwrap();
        assert_eq!(done.unjudged, None, "the refusal outlived the command");
        assert!(
            record(&manager).matches(Path::new("node.toml"), Some(b"# through the api\n")),
            "the record was not rebuilt"
        );
    }

    /// The whole thing, with real events: start it, save a file, and wait for a
    /// revision to appear.
    #[test]
    fn a_running_watcher_picks_up_a_save() {
        let (dir, manager, _) = setup();
        first_revision(&manager);

        let watcher = Watcher::start(Arc::clone(&manager), || 100);
        std::fs::write(config(&dir).join("server.toml"), "# saved while watching\n").unwrap();
        wait_for(&manager, 2);
        drop(watcher);

        assert_eq!(
            manager.generations().current().unwrap(),
            Some(2),
            "the watcher did not notice a save"
        );
        assert!(
            RECONCILE_EVERY > WAIT_FOR_THE_WATCHER,
            "the timer could have done it"
        );
    }

    /// An edit made while nothing was running is caught by the pass at startup.
    #[test]
    fn an_edit_made_while_stopped_is_caught_when_it_starts() {
        let (dir, manager, _) = setup();
        first_revision(&manager);

        // Nothing is watching. Somebody edits.
        std::fs::write(config(&dir).join("server.toml"), "# typed while down\n").unwrap();

        let watcher = Watcher::start(Arc::clone(&manager), || 200);
        wait_for(&manager, 2);
        drop(watcher);

        assert_eq!(
            manager.generations().current().unwrap(),
            Some(2),
            "the pass at startup did not catch it"
        );
        assert_eq!(
            std::fs::read_to_string(manager.generations().directory(2).join("server.toml"))
                .unwrap(),
            "# typed while down\n"
        );
    }

    /// A file written in two halves settles into one revision holding the
    /// whole of it, rather than one holding half.
    ///
    /// The wait before the two writes is what makes this measure the quiet
    /// period. The pass at startup has no quiet period, deliberately: it runs
    /// before anything reads the configuration, so an edit made while the
    /// server was stopped is a revision by the time the server loads it. That
    /// pass raced the two writes below and read the first of them, so the test
    /// failed on a race it was never written to measure.
    ///
    /// So the pass is given an edit of its own to apply, and the two writes
    /// wait for it to finish. Finished means the revision is running **and**
    /// the record names what was projected for this file: the record is written
    /// as each file lands, so past that point the projection of that revision
    /// cannot write over `server.toml` again.
    ///
    /// There is no sleep between the two writes. What is being measured is two
    /// writes inside one quiet period, and a sleep only widens the window in
    /// which this thread can be held off past that period, which would make the
    /// test flaky rather than realistic. Found by review.
    #[test]
    fn a_file_written_in_two_halves_settles() {
        let (dir, manager, _) = setup();
        first_revision(&manager);
        let target = config(&dir).join("server.toml");
        let before = "# before it started\n";

        std::fs::write(&target, before).unwrap();
        let watcher = Watcher::start(Arc::clone(&manager), || 100);
        wait_until("the pass at startup to apply the edit it was given", || {
            manager.generations().current().unwrap() == Some(2)
                && record(&manager).matches(Path::new("server.toml"), Some(before.as_bytes()))
        });

        // Two writes inside the quiet period, which is what an editor that
        // truncates and rewrites in place looks like.
        std::fs::write(&target, "# half").unwrap();
        std::fs::write(&target, "# the whole of it\n").unwrap();
        wait_for(&manager, 3);
        drop(watcher);

        assert_eq!(
            manager.generations().current().unwrap(),
            Some(3),
            "the two writes became more than one revision"
        );
        assert_eq!(
            std::fs::read_to_string(manager.generations().directory(3).join("server.toml"))
                .unwrap(),
            "# the whole of it\n",
            "it settled on half a file"
        );
    }

    /// Half a file read by one pass is not the end of it: the rest arrives with
    /// the next pass.
    ///
    /// The pass at startup has no quiet period, so this is the sequence an
    /// editor that truncates and rewrites in place produces there. Review said
    /// the behaviour was untested rather than absent, and that was right. This
    /// is the half that converges. `command.rs` covers the other half, where the
    /// projection writes over the second save and keeps a copy of it.
    ///
    /// The reconciler is synchronous, so the two passes are ordered here rather
    /// than raced.
    #[test]
    fn a_half_read_by_one_pass_is_finished_by_the_next() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let target = config(&dir).join("server.toml");

        // The editor has truncated the file and written half of it. A pass runs
        // at that moment, which is what a start does.
        std::fs::write(&target, "# half").unwrap();
        assert_eq!(reconciler.reconcile(200).unwrap().applied.len(), 1);
        assert_eq!(manager.generations().current().unwrap(), Some(2));

        // The editor finishes, and the next pass takes the whole of it.
        std::fs::write(&target, "# the whole of it\n").unwrap();
        assert_eq!(reconciler.reconcile(300).unwrap().applied.len(), 1);
        assert_eq!(
            std::fs::read_to_string(manager.generations().directory(3).join("server.toml"))
                .unwrap(),
            "# the whole of it\n",
            "the rest of the file never became the configuration"
        );
    }

    /// Stopping it stops it, and does not leave a thread behind.
    #[test]
    fn dropping_the_watcher_stops_it() {
        let (dir, manager, _) = setup();
        first_revision(&manager);

        let watcher = Watcher::start(Arc::clone(&manager), || 100);
        std::thread::sleep(Duration::from_millis(50));
        drop(watcher);

        // Nothing after this makes a revision.
        std::fs::write(config(&dir).join("server.toml"), "# after it stopped\n").unwrap();
        std::thread::sleep(QUIET * 3);
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(1),
            "it kept working after being dropped"
        );
    }

    /// The identifier follows the content **and** the revision that is
    /// running. Content alone made a save of A after a save of B look like the
    /// first save of A, so it was answered "already applied" and never applied.
    ///
    /// The watcher derives it with `command_id`, which the command line uses as
    /// well under its own prefix. This is where the property is pinned, because
    /// this is the submitter that depends on it.
    #[test]
    fn the_identifier_follows_the_content_and_the_revision() {
        let replace = |name: &str, content: &str| Payload::ReplaceFile {
            path: PathBuf::from(name),
            content: content.into(),
        };
        let id = |revision: u64, name: &str, content: &str| {
            crate::command::command_id("fs", &replace(name, content), revision)
        };

        assert_eq!(
            id(1, "server.toml", "a"),
            id(1, "server.toml", "a"),
            "the same edit at the same revision is not the same command"
        );
        assert_ne!(
            id(1, "server.toml", "a"),
            id(1, "server.toml", "b"),
            "two edits share one command"
        );
        assert_ne!(
            id(1, "server.toml", "a"),
            id(2, "server.toml", "a"),
            "the same content at two revisions shares one command, so saving \
             A then B then A would never apply the second A"
        );
        assert_ne!(
            id(1, "server.toml", "a"),
            id(1, "node.toml", "a"),
            "two files share one command"
        );
        assert_ne!(
            crate::command::command_id("fs", &replace("server.toml", "a"), 1),
            crate::command::command_id("cli", &replace("server.toml", "a"), 1),
            "two submitters share one command"
        );
    }

    /// Each rule by a literal name, so the lists and these cases cannot move together. The rule of
    /// `bootstrap.toml` is about the first component of a path, and a name alone never meets it.
    #[test]
    fn why_a_path_is_skipped() {
        let cases: [(&str, Option<Skipped>); 8] = [
            (".x", Some(Skipped::Starts("."))),
            ("x~", Some(Skipped::Ends("~"))),
            ("x.tmp", Some(Skipped::Ends(".tmp"))),
            ("bootstrap.toml", Some(Skipped::Bootstrap)),
            ("bootstrap.toml/x", Some(Skipped::Bootstrap)),
            ("notes/.x", Some(Skipped::Starts("."))),
            ("zones/a/bootstrap.toml", None),
            ("server.toml", None),
        ];
        for (path, why) in cases {
            assert_eq!(skipped(Path::new(path)), why, "{path}");
        }
        for (name, skip) in [
            (".x", true),
            ("x~", true),
            ("x.tmp", true),
            ("bootstrap.toml", false),
        ] {
            assert_eq!(
                skipped_name(std::ffi::OsStr::new(name)).is_some(),
                skip,
                "{name}"
            );
        }
    }

    #[test]
    fn what_is_ignored_and_what_is_not() {
        for name in [
            ".server.toml.swp",
            "server.toml~",
            ".#server.toml",
            ".hidden/zone.toml",
            "zones/.git/config",
            ".server.toml.123.4.tmp",
        ] {
            assert!(
                skipped(Path::new(name)).is_some(),
                "{name} should be ignored"
            );
        }
        for name in ["server.toml", "node.toml", "zones/home-arpa/zone.toml"] {
            assert!(
                skipped(Path::new(name)).is_none(),
                "{name} should not be ignored"
            );
        }
    }

    /// Every shape the two lists hold is skipped on its own.
    ///
    /// Each name here carries one shape and no other, so one rule cannot pass for the other. The
    /// test above cannot do that: each of its names either starts with a dot or ends with a tilde,
    /// so a build that read the first ending alone still passed it. Review found that.
    #[test]
    fn each_leftover_name_shape_is_skipped_on_its_own() {
        for start in SKIPPED_STARTS {
            let name = format!("{start}records.zone");
            assert!(
                skipped_name(std::ffi::OsStr::new(&name)).is_some(),
                "{name} is not skipped"
            );
        }
        for end in SKIPPED_ENDS {
            let name = format!("records.zone{end}");
            assert!(
                skipped_name(std::ffi::OsStr::new(&name)).is_some(),
                "{name} is not skipped"
            );
        }
        assert!(
            skipped_name(std::ffi::OsStr::new("records.zone")).is_none(),
            "a file somebody wrote is not skipped"
        );
    }

    /// A list in Latin-1: `café.example`, with the byte 0xe9, which is not UTF-8.
    const LATIN: &[u8] = b"caf\xe9.example\n";

    /// A manager with a first revision whose `blocking.toml` is `blocking`.
    fn reading(blocking: &str) -> (tempfile::TempDir, Arc<ConfigManager>, Reconciler) {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let command = Command {
            id: CommandId::new("blocking").unwrap(),
            origin: ChangeOrigin::Api {
                user: "test".into(),
            },
            revision: None,
            payload: Payload::ReplaceFile {
                path: PathBuf::from("blocking.toml"),
                content: blocking.into(),
            },
        };
        manager.submit(command, 150).unwrap();
        (dir, manager, reconciler)
    }

    /// A `blocking.toml` of one source `home` that reads `path`.
    fn source(path: &str) -> String {
        format!("[[source]]\nid = \"home\"\npath = \"{path}\"\n")
    }

    /// The bytes of the file at `path` of the running revision.
    fn running_file(manager: &ConfigManager, path: &str) -> Option<Vec<u8>> {
        let revision = manager.generations().current().unwrap().unwrap();
        manager.file_of(revision, Path::new(path)).unwrap()
    }

    /// A list added by hand after the first revision, with a byte that is not UTF-8, enters a
    /// revision where the running source names it, byte for byte, with its digest. An edit of it
    /// enters too, and the next pass finds nothing (decision 419).
    #[test]
    fn a_list_that_is_not_text_enters_a_revision_where_a_source_names_it() {
        let (dir, manager, reconciler) = reading(&source("blocklists/latin.txt"));
        let list = config(&dir).join("blocklists/latin.txt");
        std::fs::create_dir_all(list.parent().unwrap()).unwrap();
        std::fs::write(&list, LATIN).unwrap();
        let done = reconciler.reconcile(200).unwrap();
        assert_eq!(done.applied.len(), 1, "{:?}", done.refused);
        assert_eq!(
            running_file(&manager, "blocklists/latin.txt").unwrap(),
            LATIN
        );
        let revision = manager.generations().current().unwrap().unwrap();
        let snapshot = manager.snapshot_of(revision).unwrap();
        // The SHA-256 of `LATIN`, written out.
        let written: [u8; 32] = [
            0xd4, 0xe9, 0x48, 0x1c, 0xf7, 0x53, 0x2f, 0xb0, 0x3b, 0xf8, 0x52, 0x6c, 0x4c, 0xfd,
            0xee, 0x6b, 0xef, 0xc6, 0x6e, 0xa0, 0x0b, 0x25, 0x5d, 0x9e, 0xf5, 0x3b, 0x69, 0xa7,
            0xab, 0x08, 0x52, 0x2e,
        ];
        assert_eq!(snapshot.blocking.sources()[0].list_digest(), Some(written));

        let edited = b"caf\xe9.example\nb\xe4d.example\n";
        std::fs::write(&list, edited).unwrap();
        let done = reconciler.reconcile(300).unwrap();
        assert_eq!(done.applied.len(), 1, "{:?}", done.refused);
        assert_eq!(
            running_file(&manager, "blocklists/latin.txt").unwrap(),
            edited
        );
        assert_eq!(
            std::fs::read(&list).unwrap(),
            edited,
            "the checkout as written"
        );
        assert!(reconciler.reconcile(400).unwrap().applied.is_empty());
    }

    /// One pass that adds the source, as `./blocklists/latin.txt`, and its list: the change of
    /// `blocking.toml` that the walk found names the list, so both enter, in the order of the paths.
    /// The commands keep the order of their paths: the first revision of the pass holds the source
    /// and no list.
    #[test]
    fn a_source_and_its_list_that_is_not_text_enter_in_one_pass() {
        let (dir, manager, reconciler) = reading("");
        std::fs::write(
            config(&dir).join("blocking.toml"),
            source("./blocklists/latin.txt"),
        )
        .unwrap();
        std::fs::create_dir_all(config(&dir).join("blocklists")).unwrap();
        std::fs::write(config(&dir).join("blocklists/latin.txt"), LATIN).unwrap();
        let done = reconciler.reconcile(200).unwrap();
        assert_eq!(done.applied.len(), 2, "{:?}", done.refused);
        assert_eq!(
            running_file(&manager, "blocklists/latin.txt").unwrap(),
            LATIN
        );
        let revision = manager.generations().current().unwrap().unwrap();
        let snapshot = manager.snapshot_of(revision).unwrap();
        assert!(snapshot.blocking.sources()[0].list_digest().is_some());
        let first = revision - 1;
        assert_eq!(
            manager.file_of(first, Path::new("blocking.toml")).unwrap(),
            Some(source("./blocklists/latin.txt").into_bytes())
        );
        assert_eq!(
            manager
                .file_of(first, Path::new("blocklists/latin.txt"))
                .unwrap(),
            None
        );
    }

    /// A file that is not text and that no source names stays out, with its warning: a picture,
    /// and a file under `blocklists/` that no source reads.
    #[test]
    fn a_file_that_is_not_text_and_no_source_names_is_left_alone() {
        let (dir, manager, reconciler) = reading(&source("blocklists/latin.txt"));
        std::fs::create_dir_all(config(&dir).join("notes")).unwrap();
        std::fs::create_dir_all(config(&dir).join("blocklists")).unwrap();
        std::fs::write(config(&dir).join("notes/picture.png"), b"\x89PNG\r\n\x1a\n").unwrap();
        std::fs::write(config(&dir).join("blocklists/other.bin"), b"\xff\xfe").unwrap();
        let said = logged(|| {
            let done = reconciler.reconcile(200).unwrap();
            assert!(done.applied.is_empty(), "{:?}", done.applied);
        });
        for file in ["notes/picture.png", "blocklists/other.bin"] {
            assert!(said.contains(file), "{said}");
            assert_eq!(running_file(&manager, file), None, "{file}");
        }
        assert!(
            said.contains(
                "a new file is not text and no path source names it, so it is left alone"
            ),
            "{said}"
        );
    }

    /// The running source names `blocklists/p.txt`. One pass edits the list with bytes that are
    /// not UTF-8, and replaces `blocking.toml` with TOML that its check refuses and that names `p`
    /// no longer. The list still enters (decision 423). So does it where the `blocking.toml` of the
    /// checkout does not read as TOML at all.
    #[test]
    fn a_refused_blocking_toml_does_not_hide_a_list_that_the_running_source_reads() {
        for refused in [
            "[[source]]\nid = \"q\"\npath = \"blocklists/q.txt\"\n\
             [[source]]\nid = \"q\"\npath = \"blocklists/q.txt\"\n",
            "[[source\n",
        ] {
            let (dir, manager, reconciler) = reading(&source("blocklists/p.txt"));
            std::fs::create_dir_all(config(&dir).join("blocklists")).unwrap();
            std::fs::write(config(&dir).join("blocklists/p.txt"), b"ads.example\n").unwrap();
            assert_eq!(reconciler.reconcile(200).unwrap().applied.len(), 1);
            std::fs::write(config(&dir).join("blocking.toml"), refused).unwrap();
            std::fs::write(config(&dir).join("blocklists/p.txt"), LATIN).unwrap();
            let done = reconciler.reconcile(300).unwrap();
            assert_eq!(done.refused.len(), 1, "{refused}: {:?}", done.refused);
            assert_eq!(done.applied.len(), 1, "{refused}");
            assert_eq!(running_file(&manager, "blocklists/p.txt").unwrap(), LATIN);
            assert_eq!(
                running_file(&manager, "blocking.toml").unwrap(),
                source("blocklists/p.txt").as_bytes()
            );
            // The refused text stays for the person to fix (task 10c).
            assert_eq!(
                std::fs::read_to_string(config(&dir).join("blocking.toml")).unwrap(),
                refused
            );
            assert_eq!(rescued(&dir), 0, "{refused}");
        }
    }

    /// A rename of a list that changes its case alone, with its source, in one pass, cannot
    /// complete: each of its two commands meets the other spelling and is refused as a name in
    /// another case. Neither spelling is lost: the revision keeps the old one, and the config root
    /// the new one (review LY-P-004).
    #[test]
    fn a_rename_of_a_list_in_case_alone_with_its_source_is_refused_whole() {
        let (dir, manager, reconciler) = reading(&source("blocklists/latin.txt"));
        let root = config(&dir);
        std::fs::create_dir_all(root.join("blocklists")).unwrap();
        std::fs::write(root.join("blocklists/latin.txt"), LATIN).unwrap();
        assert_eq!(reconciler.reconcile(200).unwrap().applied.len(), 1);
        std::fs::rename(
            root.join("blocklists/latin.txt"),
            root.join("blocklists/Latin.txt"),
        )
        .unwrap();
        std::fs::write(root.join("blocking.toml"), source("blocklists/Latin.txt")).unwrap();
        let done = reconciler.reconcile(300).unwrap();
        assert!(done.applied.is_empty(), "{:?}", done.applied);
        assert_eq!(done.refused.len(), 2, "{:?}", done.refused);
        for (_, why) in &done.refused {
            assert!(why.contains("a name in another case"), "{why}");
        }
        assert_eq!(
            running_file(&manager, "blocklists/latin.txt").unwrap(),
            LATIN
        );
        assert_eq!(
            std::fs::read(root.join("blocklists/Latin.txt")).unwrap(),
            LATIN
        );
    }

    /// The running source names a file of a zone, which takes no bytes. One pass writes it with a
    /// byte that is not UTF-8 and makes a good edit of a second zone: the second edit applies, the
    /// file of the first zone stays as it runs, and the log keeps the warning of a file read as
    /// text (review LY-A-001).
    #[test]
    fn a_source_that_names_a_zone_file_holds_back_no_edit_of_another_zone() {
        let (dir, manager, reconciler) = reading(&source("zones/home-arpa/records.zone"));
        let home = write_zone(&dir, "home-arpa", "home.arpa");
        let lab = write_zone(&dir, "lab-arpa", "lab.arpa");
        assert_eq!(reconciler.reconcile(200).unwrap().applied.len(), 1);
        std::fs::write(home.join("records.zone"), b"@ IN TXT caf\xe9\n").unwrap();
        std::fs::write(lab.join("records.zone"), zone_records("lab.arpa", 2)).unwrap();
        let said = logged(|| {
            let done = reconciler.reconcile(300).unwrap();
            assert!(done.refused.is_empty(), "{:?}", done.refused);
            assert_eq!(done.applied.len(), 1, "{:?}", done.applied);
        });
        assert!(
            said.contains("an edited file is not text, so it is left alone")
                && said.contains("zones/home-arpa/records.zone"),
            "{said}"
        );
        assert_eq!(
            running_file(&manager, "zones/home-arpa/records.zone").unwrap(),
            zone_records("home.arpa", 1).as_bytes()
        );
        assert_eq!(
            running_file(&manager, "zones/lab-arpa/records.zone").unwrap(),
            zone_records("lab.arpa", 2).as_bytes()
        );
    }

    /// One save with a source whose path is `blocklists/Latin.txt` and the file
    /// `blocklists/latin.txt`, not text: the exact match stays, so the file is left alone, and the
    /// log says that a source names it in another case, with both spellings (review LY-A-002).
    #[test]
    fn a_list_that_a_source_names_in_another_case_is_said_on_its_own() {
        let (dir, manager, reconciler) = reading("");
        std::fs::write(
            config(&dir).join("blocking.toml"),
            source("blocklists/Latin.txt"),
        )
        .unwrap();
        std::fs::create_dir_all(config(&dir).join("blocklists")).unwrap();
        std::fs::write(config(&dir).join("blocklists/latin.txt"), LATIN).unwrap();
        let said = logged(|| {
            let done = reconciler.reconcile(200).unwrap();
            assert_eq!(
                done.applied.len(),
                1,
                "the blocking.toml alone: {:?}",
                done.refused
            );
        });
        assert!(
            said.contains("a path source names it in another case")
                && said.contains("blocklists/latin.txt")
                && said.contains("blocklists/Latin.txt"),
            "{said}"
        );
        assert!(!said.contains("no path source names it"), "{said}");
        assert_eq!(running_file(&manager, "blocklists/latin.txt"), None);
    }
}
