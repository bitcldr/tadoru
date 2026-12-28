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

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use tadoru_core::{Again, ChangeOrigin, CommandId};
use zone::ZoneId;

use crate::command::{
    Command, CommandError, CommandOutcome, ConfigManager, Held, OwedLists, Payload, Waiting,
};
use crate::generation::{Digests, digest_of};
use crate::projected::{Projection, Record};

// The rule of the names that the walk skips, which the checks of a file read too.
pub(crate) use settings::skipped::{Skipped, skipped};

mod clock_wait;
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
/// past. A start judges a refused edit once more, because the refusal can have come from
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
    pub applied: Vec<(CommandId, Revision)>,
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
    /// wait for the thaw of the zone, which reads them.
    /// A zone whose journal does not say before the replay of the start waits too. The first pass
    /// of the process that sees a freeze logs it, and the later ones report it here only.
    /// A signed zone whose files wait for the clock is here too, until the clock allows a
    /// signature.
    pub waiting: Vec<ZoneId>,
    /// Why the pass judged nothing, when it judged nothing. Nothing was
    /// applied, refused or restored in that case, and what an operator has to
    /// do about it is in the message.
    pub unjudged: Option<Unjudged>,
}

impl Reconciled {
    /// Take what the next pass did. What still waits is what that one says.
    fn add(&mut self, next: Self) {
        self.applied.extend(next.applied);
        self.refused.extend(next.refused);
        self.restored.extend(next.restored);
        self.damaged.extend(next.damaged);
        self.waiting = next.waiting;
        self.unjudged = next.unjudged;
    }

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
/// writing. Without it the two are the same bytes on disk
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
    /// The problem as a sentence rather than the [`settings::ConfigError`] it came from,
    /// so that [`Reconciled`] can be compared in a test. The error is logged
    /// where it is read, with the file and the line it has.
    RecordUnusable(String),
    /// The record of the lists of bytes that a pass owes is there and does not read,
    /// so no pass judges a file until `tadoru config recover-pending` sets it aside. Applying an
    /// edit could write over a list that it owes.
    PendingUnusable(String),
    /// The change of signed zones of this command is not at its end, so the revision that runs can
    /// still go forward or back, and no file is compared with it. The next pass after its end takes
    /// each edit that waited.
    NotSettled(CommandId),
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
            Self::NotSettled(command) => write!(
                f,
                "the change {command} of signed zones has not settled, so no edit of a file is \
                 taken until it does"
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
    /// The edits that got no signature, with how often that was in a row and when the next pass on
    /// the timer tries it.
    tries: std::sync::Mutex<Option<(usize, std::time::Instant)>>,
}

/// When an edit whose signature did not come is tried again, from the first time on. The last one
/// stays. An edit of a file is a try at once.
const TRY_AFTER: [Duration; 4] = [
    Duration::from_secs(60),
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
    Duration::from_secs(60 * 60),
];

impl Reconciler {
    pub fn new(manager: Arc<ConfigManager>) -> Self {
        Self {
            manager,
            logged: std::sync::Mutex::default(),
            tries: std::sync::Mutex::default(),
        }
    }

    fn tries(&self) -> std::sync::MutexGuard<'_, Option<(usize, std::time::Instant)>> {
        self.tries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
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
        damaged: &'d [(PathBuf, settings::error::Logged)],
    ) -> Vec<&'d (PathBuf, settings::error::Logged)> {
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
        damaged: Vec<(PathBuf, settings::error::Logged)>,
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
    pub fn reconcile(&self, now: UnixSeconds) -> Result<Reconciled, CommandError> {
        self.reconcile_with(Again::Never, now.value(), true)
    }

    /// [`Reconciler::reconcile`] on the timer, with no sign of a new edit. An edit that got no
    /// signature waits for its next try.
    pub(crate) fn reconcile_on_timer(&self, now: UnixSeconds) -> Result<Reconciled, CommandError> {
        let next = *self.tries();
        let is_due = next.is_none_or(|(_, at)| at <= std::time::Instant::now());
        self.reconcile_with(Again::Never, now.value(), is_due)
    }

    /// [`Reconciler::reconcile`] for the pass of a start, before anything reads the
    /// configuration. An edit whose newest attempt was refused is judged again as a new attempt,
    /// while fewer than [`START_ATTEMPTS`] of its attempts were refused. Its refusal can
    /// have come from the machine, the build or a stop of the last run, which a start can have
    /// changed. Every later pass answers with the newest refusal, so no pass records a row of its
    /// own for an edit that stays refused.
    pub fn reconcile_at_start(&self, now: UnixSeconds) -> Result<Reconciled, CommandError> {
        self.reconcile_with(Again::Below(START_ATTEMPTS), now.value(), false)
    }

    /// A pass, where `again` says what an edit whose newest attempt was refused gets. Where an edit
    /// needs a signature that is too long for the lock, that runs after the pass, and another pass
    /// follows at once. With no `can_run` the edit waits.
    fn reconcile_with(
        &self,
        again: Again,
        now: i64,
        can_run: bool,
    ) -> Result<Reconciled, CommandError> {
        let root = self.manager.roots().config.path.clone();
        let manager = &self.manager;
        let (mut all, mut failed) = (Reconciled::default(), None);
        let passed = manager.in_passes(
            can_run,
            |held, turn| {
                let decide = |revision: Revision| decide(manager, &root, revision.value());
                // An error of the pass is one of the judgment, and the turn needs none of it.
                Ok(manager.apply_all_with((held, turn), decide, again, now))
            },
            |judged| match self.after_pass(judged, again, now) {
                Ok(one) => all.add(one),
                Err(error) => failed = Some(error),
            },
        );
        let mut tries = self.tries();
        match passed {
            Ok(()) => *tries = None,
            Err(_) if !can_run => {}
            Err(CommandError::Stopping) => {}
            Err(error) => {
                let count = tries.map_or(0, |(count, _)| count + 1);
                let wait = TRY_AFTER[count.min(TRY_AFTER.len() - 1)];
                *tries = Some((count, std::time::Instant::now() + wait));
                tracing::warn!(
                    error = %error.logged(),
                    again_in_minutes = wait.as_secs() / 60,
                    "an edit of a signed zone has no new signatures yet, so it waits, with each \
                     edit that comes after it"
                );
            }
        }
        failed.map_or(Ok(all), Err)
    }

    /// What follows one pass, with the lock let go.
    fn after_pass(
        &self,
        judged: Result<(Vec<CommandOutcome>, Pass), CommandError>,
        again: Again,
        now: i64,
    ) -> Result<Reconciled, CommandError> {
        let (outcomes, pass) = match judged {
            // The applier said it in the log, once for each such change.
            Err(CommandError::NotSettled { command }) => {
                // The next pass goes on where its last write works now.
                self.manager.settle_signing(UnixSeconds::new(now));
                return Ok(Reconciled {
                    unjudged: Some(Unjudged::NotSettled(command)),
                    ..Reconciled::default()
                });
            }
            judged => judged?,
        };
        self.forget_logged_except(pass.revision);

        // Once for each freeze in the process, whichever reconciler sees it first: the one of the
        // start, or the one of the watcher.
        for (zone, held) in &pass.waiting {
            if !self.manager.first_wait(zone, held) {
                continue;
            }
            match held {
                // A stub takes no thaw: its files wait for the start, and a stub takes no hand edit
                // after it either.
                Held::Frozen(frozen) if self.manager.runs_as_stub_now(zone) => tracing::info!(
                    %zone,
                    serial = frozen.serial.value(),
                    "{}",
                    STUB_WAITS
                ),
                Held::Frozen(frozen) => tracing::info!(
                    %zone,
                    serial = frozen.serial.value(),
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
                Held::Stopped(frozen) => tracing::warn!(
                    %zone,
                    serial = frozen.serial.value(),
                    "a stopped zone was frozen before its stop, so its files wait until the stop ends \
                     and a thaw takes them"
                ),
                Held::Free => {}
            }
        }
        for (zone, why) in &pass.clock {
            if self.manager.first_clock_wait(zone) {
                tracing::info!(
                    zone = zone.as_str(),
                    why,
                    "the files of a signed zone wait, because the clock allows no signature yet"
                );
            }
        }
        // A frozen zone renamed and edited: its new directory waits, said once in the process for
        // each new zone and each vanished zone.
        let first = self.manager.first_moves(&pass.moves);
        // A vanished zone whose freeze state is in doubt waits for a statement, not a thaw, so it
        // gets a line of its own and stays out of the line of the frozen zones.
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
            waiting: pass
                .waiting
                .into_keys()
                .chain(pass.clock.into_keys())
                .collect(),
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
                Err(error @ CommandError::NotSettled { .. }) => tracing::info!(
                    error = %error.logged(),
                    "what this server wrote and did not finish writing is put back by a later pass"
                ),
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
                        revision = applied.revision.value(),
                        files = %files_of(&touched, &applied.id),
                        "an edit became a revision"
                    );
                    reconciled.applied.push((applied.id, applied.revision));
                    continue;
                }
                CommandOutcome::Unchanged(_) => continue,
                // No refusal, so a deletion that waits puts no file back, and the next pass judges
                // the files again.
                CommandOutcome::Deferred(id) => {
                    tracing::info!(
                        command = %id,
                        files = %files_of(&touched, &id),
                        "an edit waits for the signatures of a zone, for a change of signed \
                         zones that has not settled, or for the next start"
                    );
                    continue;
                }
                CommandOutcome::Refused(id, reason, logged) => (id, reason, Some(logged)),
                // The ledger keeps the text of the refusal alone, which can quote a value, so
                // its line names the command and no reason.
                CommandOutcome::RefusedBefore(id, reason) => (id, reason, None),
            };
            let answered = logged.is_none();
            let logged = logged.map_or_else(
                || String::from("refused before, as the ledger says"),
                |logged| logged.to_string(),
            );
            // A refusal that the ledger answered under a bound is one that reached that bound, the
            // one this pass used, which says so with the way out.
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
            // keeps the person's text. A start that no longer judges a deletion puts the file back
            // too.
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
                Err(error @ CommandError::NotSettled { .. }) => tracing::info!(
                    error = %error.logged(),
                    "a file whose deletion was refused is put back by a later pass"
                ),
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
/// before has a name of its own, and the pass knows the command by the name it made.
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
    /// The zones whose changed files wait for the clock, with why it allows no signature now
    /// ([`clock_wait`]).
    clock: std::collections::BTreeMap<ZoneId, String>,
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
    // it.
    let running = manager.recorded_digests(Revision::new(revision))?;

    // The lists of bytes that a pass before a stop owes. A record that does not read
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
            return Err(CommandError::Invalid(
                settings::error::ConfigError::invalid(
                    &state.join(pending::FILE),
                    "pending",
                    problem,
                ),
            ));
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
                // quote a value of the record.
                Unjudged::RecordUnusable(error.logged().to_string()),
            );
        }
    };

    let mut waiting = Waiting::new(manager, &running, Revision::new(revision));
    // The edit that a bumped thaw or a moved serial of the running generation took is this
    // server's to write over while its projection has not landed, so it is stale, not an edit
    // (`bound_by_writes`).
    let bound = manager.bound_at(Revision::new(revision), &record)?;
    let lists = || running_lists(manager, revision);
    let spent = |path: &Path, digest: &[u8; 32]| manager.list_spent(path, digest);
    let mut changes = changes(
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
    let clock = clock_wait::hold(manager, Revision::new(revision), &mut changes.changes);
    manager.wait_for_clock(clock.keys().cloned());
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
    // A list that enters only from the record, said once its command is made.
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
            clock,
            moves,
            unjudged: None,
        },
    ))
}

/// Whether the configuration root holds an edit of a file of zone `zone` that the pass of the next
/// start takes in against `revision`, by the comparison of [`decide`], with nothing written: the
/// answer of a statement that a zone is not frozen says so. `None` where no record of
/// the projection is kept, so the pass judges nothing.
pub(crate) fn edit_waits(
    manager: &ConfigManager,
    zone: &ZoneId,
    revision: u64,
) -> Result<Option<bool>, CommandError> {
    let root = manager.roots().config.path.clone();
    let running = manager.recorded_digests(Revision::new(revision))?;
    // A pass that a record of owed lists holds judges nothing, as a pass with no record.
    let owed = match manager.owed_lists(revision)? {
        OwedLists::Absent => pending::Pending::default(),
        OwedLists::Kept { live, .. } => live,
        OwedLists::Unusable(_) | OwedLists::Unreadable(_) => return Ok(None),
    };
    let Record::Kept(record) = Record::read(&manager.roots().state.path) else {
        return Ok(None);
    };
    let mut waiting = Waiting::new(manager, &running, Revision::new(revision));
    let bound = manager.bound_at(Revision::new(revision), &record)?;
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
    let directory = Path::new(crate::ZONES_DIR).join(zone.as_str());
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
         No edit is imported until the two agree. A change of the configuration puts them in \
         step, but it leaves the files of a zone that waits for the clock. Put those files back \
         as they were"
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
    /// are not the bytes of the running revision, and that this process did not judge.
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
    let blocking = |path: &Path| {
        path.as_os_str()
            .eq_ignore_ascii_case(settings::blocking::FILE)
    };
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
    match manager.file_of(Revision::new(revision), Path::new(settings::blocking::FILE)) {
        Ok(Some(bytes)) => settings::blocking::list_paths_in(&bytes),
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
        // It differs. Whether it is a person's or this server's unfinished work is a question that
        // the record answers: it is the record of what this server last wrote. A record that cannot
        // answer it never reaches here: the pass judges nothing instead.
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
    // A file that is not text enters a revision where a `path` source names it as its list:
    // a source of the running `blocking.toml`, or of the one that this walk found
    // changed, whether its check takes it or not. Both, so a refused `blocking.toml`
    // does not hide a list that the running source still reads. No other read of `blocking.toml`.
    let named = match not_text.is_empty() {
        true => std::collections::BTreeSet::new(),
        false => {
            let mut named = running_lists();
            if let Some(Change::Edited(_, text) | Change::Added(_, text)) =
                found.get(Path::new(settings::blocking::FILE))
            {
                named.extend(settings::blocking::list_paths_in(text.as_bytes()));
            }
            // A source can name a file of a zone or a settings file, which takes no bytes: it
            // keeps the warning, and a refused change of it holds back no other change of the pass.
            named.retain(|path| !crate::command::read_as_text(path));
            // A list that a pass before a stop owes, which no source may name now.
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
    // Only a list that becomes a change here enters, so a stale one is no list that enters.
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
    // Said after the walk, which can still refuse the whole root after it handed a file over. A
    // file that this server reads as text keeps the words it had. Any other file is a list that no
    // source names, and a source that names it in another case is said on its own.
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
    /// A list file that is not text, edited, where a `path` source names it.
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
/// A zone is `zone.toml` with `records.zone`, and half a zone is a refused revision.
/// A person who adds a zone by hand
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
/// paths in one set. As two commands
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
        settings::zones::placement_of(path),
        Ok(settings::zones::Placement::Part(..))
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
        id: crate::command::command_id("fs", &payload, Revision::new(revision)),
        origin: ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        // Whatever is current. The person edited a file, not a revision,
        // and there is nothing for them to have been looking at.
        revision: None,
        payload,
    }
}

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
    ///
    /// The clock gives a time of the wall clock, not a bare number:
    ///
    /// ```compile_fail
    /// fn watch(manager: std::sync::Arc<config::ConfigManager>) {
    ///     let _ = config::watcher::Watcher::start(manager, || 1_700_000_000_i64);
    /// }
    /// ```
    ///
    /// The same lines with a time build:
    ///
    /// ```
    /// fn watch(manager: std::sync::Arc<config::ConfigManager>) {
    ///     let _ = config::watcher::Watcher::start(manager, || {
    ///         tadoru_core::UnixSeconds::new(1_700_000_000)
    ///     });
    /// }
    /// ```
    pub fn start(manager: Arc<ConfigManager>, clock: fn() -> UnixSeconds) -> Self {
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
    clock: fn() -> UnixSeconds,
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
        match settled {
            true => reconcile_once(&reconciler, clock),
            false => log_pass(reconciler.reconcile_on_timer(clock())),
        }
    }
}

fn reconcile_once(reconciler: &Reconciler, clock: fn() -> UnixSeconds) {
    log_pass(reconciler.reconcile(clock()));
}

fn log_pass(pass: Result<Reconciled, CommandError>) {
    match pass {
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
mod tests;
