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

use ariadne_core::{ChangeOrigin, CommandId};
use sha2::{Digest, Sha256};

use crate::command::{Command, CommandError, CommandOutcome, ConfigManager, Payload};
use crate::projected::Projection;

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
}

impl Reconciled {
    pub fn is_empty(&self) -> bool {
        self.applied.is_empty() && self.refused.is_empty() && self.restored.is_empty()
    }
}

/// Compares the config root with what is running, and makes commands.
pub struct Reconciler {
    manager: Arc<ConfigManager>,
}

impl Reconciler {
    pub fn new(manager: Arc<ConfigManager>) -> Self {
        Self { manager }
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
    pub fn reconcile(&self, now: i64) -> Result<Reconciled, CommandError> {
        let root = self.manager.roots().config.path.clone();
        let manager = Arc::clone(&self.manager);

        // What the pass decided to do, so the caller can be told about the
        // files it left alone as well as the ones it changed.
        let stale = std::sync::Mutex::new(Vec::new());
        // Which commands were deletions, so a refusal can be told from a
        // refused edit without guessing.
        let deleted: std::sync::Mutex<std::collections::HashMap<CommandId, PathBuf>> =
            std::sync::Mutex::new(std::collections::HashMap::new());

        let outcomes = self.manager.apply_all(
            |revision| {
                let record = Projection::read(&manager.roots().state.path);
                let (changes, left) = changes(&manager, &root, revision, &record)?;
                if let Ok(mut stale) = stale.lock() {
                    *stale = left;
                }
                let mut commands = Vec::with_capacity(changes.len());
                for change in changes {
                    let removed = matches!(change, Change::Removed(_));
                    let path = change.path().to_path_buf();
                    let command = change.into_command(revision);
                    if removed && let Ok(mut deleted) = deleted.lock() {
                        deleted.insert(command.id.clone(), path);
                    }
                    commands.push(command);
                }
                Ok(commands)
            },
            now,
        )?;

        let mut reconciled = Reconciled::default();
        let deleted = deleted.into_inner().unwrap_or_default();
        let mut refused_deletions = Vec::new();

        // Files this server wrote and did not finish writing. Noticing them was
        // not enough: nothing put them back until the next command or the next
        // start. Found by review.
        let stale = stale.into_inner().unwrap_or_default();
        if !stale.is_empty() {
            match self.manager.reproject() {
                Ok(done) => {
                    tracing::info!(
                        files = done.written.len(),
                        "put back what this server wrote and did not finish writing"
                    );
                    reconciled.restored = done.written;
                }
                Err(error) => tracing::error!(
                    %error,
                    "could not put back what this server wrote"
                ),
            }
        }
        for outcome in outcomes {
            match outcome {
                CommandOutcome::Applied(applied) => {
                    tracing::info!(
                        command = %applied.id,
                        revision = applied.revision,
                        "an edit became a revision"
                    );
                    reconciled.applied.push((applied.id, applied.revision));
                }
                CommandOutcome::Unchanged(_) => {}
                CommandOutcome::Refused(id, reason) => {
                    tracing::warn!(
                        command = %id,
                        %reason,
                        "an edit was refused; the configuration that was running \
                         keeps running"
                    );
                    // Only a refused **deletion** leaves the config root
                    // without a file. A refused edit keeps the person's text.
                    if let Some(path) = deleted.get(&id) {
                        refused_deletions.push(path.clone());
                    }
                    reconciled.refused.push((id, reason));
                }
            }
        }
        // A refused deletion leaves the config root without a file that is
        // still running. The person's refused **edit** keeps their text, so
        // they can fix it; a file that is simply gone has no text to keep.
        if !refused_deletions.is_empty() {
            match self.manager.restore_missing(&refused_deletions) {
                Ok(paths) if !paths.is_empty() => {
                    tracing::warn!(
                        files = paths.len(),
                        "put back files whose deletion was refused"
                    );
                    reconciled.restored.extend(paths);
                }
                Ok(_) => {}
                Err(error) => tracing::error!(
                    %error,
                    "could not put back a file whose deletion was refused"
                ),
            }
        }

        Ok(reconciled)
    }
}

/// Every file in the config root that differs from what is running, split into
/// what a person did and what this server did not finish.
fn changes(
    manager: &ConfigManager,
    root: &Path,
    revision: u64,
    record: &Projection,
) -> Result<(Vec<Change>, Vec<PathBuf>), CommandError> {
    let running = manager.files_of(revision)?;
    let on_disk = manager.files_in(root)?;

    // A generation is running and nothing says what was written into the config
    // root. Every difference is then the person's, which is the same answer
    // `03-generations.md` gives: it is what they have, and it is recorded,
    // audited and reversible through the generation history.
    let lost = record.is_empty();
    if lost {
        tracing::error!(
            "there is no record of what was written into the config root, so \
             every difference is taken as somebody's own change"
        );
    }

    let mut changes = Vec::new();
    let mut stale = Vec::new();
    let mut paths: Vec<PathBuf> = running.keys().chain(on_disk.keys()).cloned().collect();
    paths.sort_unstable();
    paths.dedup();

    for path in paths {
        if ignored(&path) {
            continue;
        }
        let here = on_disk.get(&path).map(|(bytes, _)| bytes);
        let there = running.get(&path).map(|(bytes, _)| bytes);
        if here == there {
            continue;
        }

        // It differs. Whether it is a person's or this server's unfinished work
        // is the question `03-generations.md` answers, and the answer is the
        // record of what this server last wrote.
        //
        // A record that is lost answers nothing, so everything is the person's.
        // Consulting it anyway said a file nobody wrote and that is not there
        // is "nothing missing", which read a deletion as an unfinished write
        // and put the file back without judging it. Found by review.
        if !lost && record.matches(&path, here.map(|bytes| bytes.as_slice())) {
            // This server's. Nothing here turns it into a command, or the
            // server would keep undoing its own configuration. The projection
            // is what puts it back.
            stale.push(path);
            continue;
        }

        match (here, there) {
            (Some(bytes), Some(_)) => match String::from_utf8(bytes.clone()) {
                Ok(text) => changes.push(Change::Edited(path, text)),
                Err(_) => tracing::warn!(
                    file = %path.display(),
                    "an edited file is not text, so it is left alone"
                ),
            },
            (Some(bytes), None) => match String::from_utf8(bytes.clone()) {
                Ok(text) => changes.push(Change::Added(path, text)),
                Err(_) => tracing::warn!(
                    file = %path.display(),
                    "a new file is not text, so it is left alone"
                ),
            },
            (None, Some(_)) => changes.push(Change::Removed(path)),
            (None, None) => {}
        }
    }
    Ok((changes, stale))
}

/// What a person did to one file.
enum Change {
    Edited(PathBuf, String),
    Added(PathBuf, String),
    Removed(PathBuf),
}

impl Change {
    fn path(&self) -> &Path {
        match self {
            Self::Edited(path, _) | Self::Added(path, _) | Self::Removed(path) => path,
        }
    }

    fn into_command(self, revision: u64) -> Command {
        let (path, payload) = match self {
            Self::Edited(path, content) => (path.clone(), Payload::ReplaceFile { path, content }),
            Self::Added(path, content) => (path.clone(), Payload::CreateFile { path, content }),
            Self::Removed(path) => (path.clone(), Payload::DeleteFile { path }),
        };
        Command {
            id: identifier(revision, &path, &payload),
            origin: ChangeOrigin::Filesystem,
            // Whatever is current. The person edited a file, not a revision,
            // and there is nothing for them to have been looking at.
            revision: None,
            payload,
        }
    }
}

/// An identifier for a command, from the change it carries and what is running.
///
/// Content alone was wrong. Saving A, then B, then A again gave the third save
/// the identifier of the first, so it answered "already applied" and never
/// applied: the generation stayed at B while the disk said A, and every pass
/// afterwards saw a difference it would never act on. Found by review.
///
/// The revision that is running is in it as well, and that is what separates
/// the two saves of A: the revision moved when B landed. Within one revision
/// the identifier is still stable, which is what makes a pass that finds
/// nothing changed do nothing, and a refused edit stay refused: a refusal does
/// not move the revision that is running.
fn identifier(revision: u64, path: &Path, payload: &Payload) -> CommandId {
    let mut hasher = Sha256::new();
    hasher.update(revision.to_le_bytes());
    hasher.update(path.to_string_lossy().as_bytes());
    match payload {
        Payload::ReplaceFile { content, .. } | Payload::CreateFile { content, .. } => {
            hasher.update(b"=");
            hasher.update(content.as_bytes());
        }
        Payload::DeleteFile { .. } => hasher.update(b"-"),
        _ => hasher.update(b"?"),
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let hex: String = digest[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    CommandId::new(format!("fs:{hex}")).unwrap_or_else(|| {
        // The format above is never empty and never long, so this cannot run.
        // It is here because the alternative is `expect`, which the workspace
        // lints deny outside tests.
        CommandId::new("fs").unwrap_or_else(|| unreachable!("two characters"))
    })
}

/// Whether a path is something an editor left behind rather than a config file.
///
/// Anything beginning with a dot, which covers `.swp` files and `.#lock` links,
/// plus the tilde files editors leave and the temporary names this server's own
/// atomic write uses.
pub(crate) fn ignored(path: &Path) -> bool {
    path.components().any(|component| {
        let name = component.as_os_str().to_string_lossy();
        name.starts_with('.') || name.ends_with('~') || name.ends_with(".tmp")
    })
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
        Err(error) => tracing::error!(%error, "could not compare the configuration files"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::roots::{Decided, Roots, Source};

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
    /// Ten seconds is well past the quiet period and well under the timer, so
    /// what passes here passed on the event path rather than on the fallback.
    ///
    /// A timeout panics, naming what it waited for. Returning quietly let the
    /// test carry on and fail further down on something unrelated, which is a
    /// failure that sends the reader to the wrong place. Found by review.
    fn wait_until(what: &str, condition: impl Fn() -> bool) {
        let stop = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < stop {
            if condition() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("waited ten seconds for {what}");
    }

    /// Wait until this revision is the running one.
    fn wait_for(manager: &ConfigManager, revision: u64) {
        wait_until(&format!("revision {revision} to be running"), || {
            manager.generations().current().unwrap() == Some(revision)
        });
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

        let row = manager.control().audit(0, 10).unwrap();
        assert_eq!(row[0].origin, ChangeOrigin::Filesystem);
        assert_eq!(row[0].revision, 2);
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
        let audit = manager.control().audit(0, 10).unwrap();
        assert!(
            audit.iter().any(|row| row.problem.is_some()),
            "the refusal was not recorded"
        );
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
        let after_first = manager.control().audit(0, 100).unwrap().len();

        // The same broken content, again. No new command.
        reconciler.reconcile(300).unwrap();
        assert_eq!(
            manager.control().audit(0, 100).unwrap().len(),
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

        let zone = config(&dir).join("zones/example.test");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("zone.toml"), "# a zone somebody added\n").unwrap();

        let done = reconciler.reconcile(200).unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
        let revision = manager.generations().current().unwrap().unwrap();
        assert_eq!(
            std::fs::read_to_string(
                manager
                    .generations()
                    .directory(revision)
                    .join("zones/example.test/zone.toml")
            )
            .unwrap(),
            "# a zone somebody added\n"
        );
    }

    /// A file somebody deletes becomes a revision without it.
    #[test]
    fn a_deleted_file_is_picked_up() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);

        let zone = config(&dir).join("zones/example.test");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("zone.toml"), "# a zone\n").unwrap();
        reconciler.reconcile(200).unwrap();

        std::fs::remove_file(zone.join("zone.toml")).unwrap();
        let done = reconciler.reconcile(300).unwrap();

        assert_eq!(done.applied.len(), 1, "{done:?}");
        let revision = manager.generations().current().unwrap().unwrap();
        assert!(
            !manager
                .generations()
                .directory(revision)
                .join("zones/example.test/zone.toml")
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
        let mut record = Projection::read(&manager.roots().state.path);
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
        let mut record = Projection::read(&manager.roots().state.path);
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

        let zone = config(&dir).join("zones/example.test");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("zone.toml"), "# a zone\n").unwrap();
        manager.adopt(100).unwrap();

        // Both are gone from the config root and both are still running.
        std::fs::remove_file(config(&dir).join("server.toml")).unwrap();
        std::fs::remove_file(zone.join("zone.toml")).unwrap();

        // Only one of them was refused, so only that one comes back.
        let restored = manager
            .restore_missing(&[PathBuf::from("server.toml")])
            .unwrap();

        assert_eq!(restored, vec![PathBuf::from("server.toml")]);
        assert!(config(&dir).join("server.toml").is_file());
        assert!(
            !zone.join("zone.toml").exists(),
            "a deletion nobody judged was undone"
        );

        // And asking for nothing does nothing.
        assert!(manager.restore_missing(&[]).unwrap().is_empty());
    }

    /// With the record lost, a deleted file is still somebody's deletion.
    ///
    /// Consulting the record anyway said a path nobody wrote and that is not
    /// there is "nothing missing", so the pass read a deletion as an unfinished
    /// write and put the file back without ever judging it. Found by review.
    #[test]
    fn a_deletion_is_still_a_deletion_when_the_record_is_lost() {
        let (dir, manager, reconciler) = setup();

        let zone = config(&dir).join("zones/example.test");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("zone.toml"), "# a zone\n").unwrap();
        manager.adopt(100).unwrap();

        // The record goes, which is what a lost or unreadable file looks like.
        std::fs::remove_file(manager.roots().state.path.join(crate::projected::FILE)).unwrap();
        assert!(Projection::read(&manager.roots().state.path).is_empty());

        std::fs::remove_file(zone.join("zone.toml")).unwrap();
        let done = reconciler.reconcile(200).unwrap();

        assert_eq!(
            done.applied.len(),
            1,
            "the deletion was not judged: {done:?}"
        );
        assert!(
            !zone.join("zone.toml").exists(),
            "a deletion was undone rather than applied"
        );
        let revision = manager.generations().current().unwrap().unwrap();
        assert!(
            !manager
                .files_of(revision)
                .unwrap()
                .contains_key(&PathBuf::from("zones/example.test/zone.toml")),
            "the file is still in the running generation"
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
            RECONCILE_EVERY > Duration::from_secs(10),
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
                && Projection::read(&manager.roots().state.path)
                    .matches(Path::new("server.toml"), Some(before.as_bytes()))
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
    #[test]
    fn the_identifier_follows_the_content_and_the_revision() {
        let path = Path::new("server.toml");
        let replace = |content: &str| Payload::ReplaceFile {
            path: path.into(),
            content: content.into(),
        };

        assert_eq!(
            identifier(1, path, &replace("a")),
            identifier(1, path, &replace("a")),
            "the same edit at the same revision is not the same command"
        );
        assert_ne!(
            identifier(1, path, &replace("a")),
            identifier(1, path, &replace("b")),
            "two edits share one command"
        );
        assert_ne!(
            identifier(1, path, &replace("a")),
            identifier(2, path, &replace("a")),
            "the same content at two revisions shares one command, so saving \
             A then B then A would never apply the second A"
        );
        assert_ne!(
            identifier(1, path, &replace("a")),
            identifier(1, Path::new("node.toml"), &replace("a")),
            "two files share one command"
        );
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
            assert!(ignored(Path::new(name)), "{name} should be ignored");
        }
        for name in ["server.toml", "node.toml", "zones/example.test/zone.toml"] {
            assert!(!ignored(Path::new(name)), "{name} should not be ignored");
        }
    }
}
