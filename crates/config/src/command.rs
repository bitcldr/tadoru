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
//!
//! See `docs/03-config-store-and-api/04-command-write-path.md`.

use std::path::PathBuf;
use std::sync::Mutex;

use ariadne_core::{ChangeOrigin, CommandId, CommandState};
use state::{ControlStore, StoreError};

use crate::error::ConfigError;
use crate::generation::{ConfigGeneration, FileSet, Generations, Scope};
use crate::roots::Roots;

/// One change, as it was asked for.
#[derive(Debug, Clone)]
pub struct Command {
    /// Chosen by whoever submits it, and what makes a retry safe.
    pub id: CommandId,
    pub origin: ChangeOrigin,
    /// The revision the submitter was looking at, or `None` for "whatever is
    /// current". `None` is a choice rather than an accident.
    pub revision: Option<u64>,
    pub payload: Payload,
}

/// What a command changes.
///
/// A change, not a file. `Set` and `ZoneUpdate` are not here yet: `Set` needs
/// the `toml_edit` path from `02-config-files.md`, and `ZoneUpdate` needs the
/// zone engine and its journal marks from phase 09. The feature file says so
/// beside their tasks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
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
    /// Remove one, which becomes a `deletions` entry in the generation.
    DeleteFile { path: PathBuf },
    /// Several changes that become one revision, all or none. This is what
    /// makes "add a zone" one revision rather than two: a `zone.toml` and a
    /// `records.zone` appear together or not at all.
    Batch(Vec<Payload>),
    /// Restore the content of an earlier revision, as a new revision.
    Rollback { to: u64 },
}

/// What a command did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub id: CommandId,
    /// The revision it produced.
    pub revision: u64,
}

/// Why a command did not happen, or why it did not happen again.
#[derive(Debug, thiserror::Error)]
pub enum CommandError {
    /// The change did not parse, did not validate, or asked for something the
    /// file set cannot express.
    #[error("{0}")]
    Invalid(#[from] ConfigError),

    /// Submitted against a revision that is no longer current.
    ///
    /// Applying it would discard whatever the revisions in between did, without
    /// saying so. A submitter that meant to overwrite sends `None`.
    #[error(
        "submitted against revision {submitted}, and the current one is \
         {current}. The change was written against a configuration that no \
         longer exists. Send no revision to mean whatever is current"
    )]
    Stale { submitted: u64, current: String },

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

    /// A write to the control database failed.
    ///
    /// What is running depends on where it failed. Before the pointer moved,
    /// the previous generation is still running. After it, the new one is, and
    /// the command's row stays at `staged` for recovery to settle.
    #[error("{0}")]
    Storage(#[from] StoreError),
}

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
    applying: Mutex<()>,
}

impl ConfigManager {
    /// Open the store and the generations under the roots.
    pub fn open(roots: &Roots) -> Result<Self, CommandError> {
        let generations = Generations::new(&roots.state.path);
        generations.prepare()?;
        let control = ControlStore::open(&roots.state.path)?;

        Ok(Self {
            roots: roots.clone(),
            generations,
            control,
            applying: Mutex::new(()),
        })
    }

    pub fn generations(&self) -> &Generations {
        &self.generations
    }

    pub fn control(&self) -> &ControlStore {
        &self.control
    }

    /// Apply one command, or say why not.
    ///
    /// The order of the writes is what makes a crash recoverable, and it is the
    /// order below. Applying a command is **not** one transaction and cannot
    /// be: a SQLite transaction, a directory of files and a pointer rename are
    /// three durability domains. So each step writes where it got to.
    pub fn submit(&self, command: Command, now: i64) -> Result<Applied, CommandError> {
        // Held for the whole command, which is what makes the ordering true.
        let _applying = self
            .applying
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // 1. Record it and allocate its revision, in one transaction. A
        //    repeated identifier stops here with the answer it got before.
        let summary = summarize(&command.payload);
        let revision = match self
            .control
            .record(&command.id, &command.origin, &summary, now)?
        {
            state::Outcome::Recorded(revision) => revision,
            // The answer the first attempt got, which is not always yes.
            state::Outcome::AlreadyRecorded(recorded) => {
                return Err(match recorded.state {
                    CommandState::Activated => CommandError::AlreadyApplied(Applied {
                        id: recorded.id,
                        revision: recorded.revision,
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
                });
            }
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
        match self.stage_and_flip(&command, revision) {
            Err(error) => {
                let _ = self.control.set_state(
                    &command.id,
                    CommandState::Failed,
                    Some(&error.to_string()),
                    now,
                );
                Err(error)
            }
            Ok(()) => {
                self.control
                    .set_state(&command.id, CommandState::Activated, None, now)?;
                let _ = self.generations.prune();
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
    fn stage_and_flip(&self, command: &Command, revision: u64) -> Result<(), CommandError> {
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        self.check_not_stale(command, current)?;

        // 2. Build the new file set, check that it is a configuration this
        //    server can run on, and stage it.
        //
        //    Staging compares bytes and hashes, which says the directory holds
        //    what was meant to be written and nothing about whether it parses.
        //    Without this, `ReplaceFile` with a broken `server.toml` activated
        //    and the next start refused to come up. Found by review.
        let files = self.next_files(command, current)?;
        validate(&files, &self.roots)?;
        let deletions = deletions_in(&command.payload);
        let staged = self
            .generations
            .stage(revision, current, &files, deletions)?;
        let generation = staged.generation().clone();

        // 3. Mark it staged, with what was staged, so a restart can finish it.
        self.control.stage(&command.id, &generation.to_bytes()?)?;

        // 4. Flip the pointer. This is the point of no return. A crash between
        //    here and step 5 leaves a generation active and a command reading
        //    `staged`, which is why recovery for `staged` is "activate it":
        //    doing that again writes the pointer the value it already holds.
        self.generations.activate(staged)?;
        Ok(())
    }

    /// Refuse a command written against a configuration that has moved on.
    fn check_not_stale(&self, command: &Command, current: Option<u64>) -> Result<(), CommandError> {
        let Some(submitted) = command.revision else {
            return Ok(());
        };
        if Some(submitted) == current {
            return Ok(());
        }
        Err(CommandError::Stale {
            submitted,
            current: current.map_or_else(|| "none yet".to_string(), |r| r.to_string()),
        })
    }

    /// The file set this command produces.
    fn next_files(&self, command: &Command, current: Option<u64>) -> Result<FileSet, CommandError> {
        if let Payload::Rollback { to } = command.payload {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &self.roots.config.path,
                "payload",
                format!(
                    "rolling back to revision {to} needs the generation's manifest, \
                     which lives beside the command in the control database. \
                     That lookup is the next piece of work"
                ),
            )));
        }

        let mut files = self.current_files(current)?;
        apply_payload(&command.payload, &mut files, &self.roots)?;
        Ok(files)
    }

    /// What is running now, as a file set.
    ///
    /// From the active generation when there is one, and from the config root
    /// on a first boot, which is what `prepare` has just written. The
    /// generation is the truth and the config root is a projection of it
    /// (`03-generations.md`), and on a first boot there is no generation yet,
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

/// How many files a configuration may hold.
const MAX_FILES: usize = 10_000;

/// How large it may be in total. A generation is read into memory whole, so
/// this is a bound on memory. Far past any real installation and far below
/// anything that hurts.
const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

/// Read a directory tree into a file set.
///
/// Bounded in depth, count and bytes, because this reads a directory a person
/// writes into. Found by review: the first version walked without a limit, and
/// its comment claimed a depth it did not enforce.
fn read_set(directory: &std::path::Path) -> Result<FileSet, ConfigError> {
    let mut files = FileSet::new();
    let mut total = 0u64;
    collect_into(directory, directory, 0, &mut total, &mut files)?;
    Ok(files)
}

fn collect_into(
    root: &std::path::Path,
    directory: &std::path::Path,
    depth: usize,
    total: &mut u64,
    files: &mut FileSet,
) -> Result<(), ConfigError> {
    if depth >= MAX_DEPTH {
        return Err(ConfigError::invalid(
            directory,
            "configuration",
            format!("is more than {MAX_DEPTH} directories deep"),
        ));
    }

    let entries =
        std::fs::read_dir(directory).map_err(|error| ConfigError::unreadable(directory, &error))?;

    for entry in entries {
        let entry = entry.map_err(|error| ConfigError::unreadable(directory, &error))?;
        let path = entry.path();
        // `symlink_metadata`, so a link is not followed. What it leads to is
        // outside what this server manages, and a generation refuses one anyway
        // (`03-generations.md`).
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|error| ConfigError::unreadable(&path, &error))?;
        let kind = metadata.file_type();

        if kind.is_symlink() {
            // Refused rather than skipped. Skipping it quietly dropped a file
            // out of the next generation, which is a change nobody asked for.
            return Err(ConfigError::invalid(
                &path,
                "configuration",
                "is a symbolic link. A configuration file is one this server \
                 wrote or a person edited in place, not a pointer somewhere else",
            ));
        }
        if kind.is_dir() {
            collect_into(root, &path, depth + 1, total, files)?;
            continue;
        }
        if !kind.is_file() {
            // A socket or a pipe. Reading one can block for as long as nobody
            // writes to it, and this runs holding the one lock there is.
            return Err(ConfigError::invalid(
                &path,
                "configuration",
                "is not a regular file",
            ));
        }

        if files.len() >= MAX_FILES {
            return Err(ConfigError::invalid(
                root,
                "configuration",
                format!("holds more than {MAX_FILES} files"),
            ));
        }
        *total = total.saturating_add(metadata.len());
        if *total > MAX_TOTAL_BYTES {
            return Err(ConfigError::invalid(
                root,
                "configuration",
                format!("is larger than {MAX_TOTAL_BYTES} bytes in total"),
            ));
        }

        let Ok(relative) = path.strip_prefix(root) else {
            continue;
        };
        let contents =
            std::fs::read(&path).map_err(|error| ConfigError::unreadable(&path, &error))?;
        files.insert(relative.to_path_buf(), (contents, scope_of(relative)));
    }
    Ok(())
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

/// Check that a file set is a configuration this server can run on.
///
/// Only the files this crate knows how to read. A zone file is the zone
/// engine's to validate, and a file no version knows about is somebody's note.
/// What this catches is the one that stops the server: a `node.toml` or a
/// `server.toml` that does not parse or holds a value out of range.
fn validate(files: &FileSet, roots: &Roots) -> Result<(), CommandError> {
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
    let mut total = 0u64;
    if files.len() > MAX_FILES {
        return Err(CommandError::Invalid(ConfigError::invalid(
            &roots.config.path,
            "configuration",
            format!("would hold more than {MAX_FILES} files"),
        )));
    }
    for (path, (contents, _)) in files {
        let depth = path.components().count();
        if depth > MAX_DEPTH {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &roots.config.path.join(path),
                "configuration",
                format!("would be more than {MAX_DEPTH} directories deep"),
            )));
        }
        total = total.saturating_add(contents.len() as u64);
        if total > MAX_TOTAL_BYTES {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &roots.config.path,
                "configuration",
                format!("would be larger than {MAX_TOTAL_BYTES} bytes in total"),
            )));
        }
    }

    for (path, (contents, _)) in files {
        let Some(name) = path.to_str() else { continue };
        let text = match std::str::from_utf8(contents) {
            Ok(text) => text,
            // Not text, so not TOML. Only the files that must parse are
            // refused for it; anything else is not this crate's to judge.
            Err(_) if name == crate::node::FILE || name == crate::server::FILE => {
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
            crate::node::Node::validate(raw, &full)?;
        } else if name == crate::server::FILE {
            let raw: crate::raw::Server = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(&full, &error, text))?;
            crate::server::Server::validate(raw, &full)?;
        }
    }
    Ok(())
}

/// Change a file set the way a payload says.
fn apply_payload(
    payload: &Payload,
    files: &mut FileSet,
    roots: &Roots,
) -> Result<(), CommandError> {
    match payload {
        Payload::ReplaceFile { path, content } => {
            if !files.contains_key(path) {
                return Err(missing(roots, path, "replaced"));
            }
            let scope = scope_of(path);
            files.insert(path.clone(), (content.clone().into_bytes(), scope));
        }
        Payload::CreateFile { path, content } => {
            if files.contains_key(path) {
                return Err(CommandError::Invalid(ConfigError::invalid(
                    &roots.config.path.join(path),
                    "payload",
                    "already exists, and creating it would replace it silently",
                )));
            }
            files.insert(path.clone(), (content.clone().into_bytes(), scope_of(path)));
        }
        Payload::DeleteFile { path } => {
            if files.remove(path).is_none() {
                return Err(missing(roots, path, "deleted"));
            }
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

fn missing(roots: &Roots, path: &std::path::Path, verb: &str) -> CommandError {
    CommandError::Invalid(ConfigError::invalid(
        &roots.config.path.join(path),
        "payload",
        format!("is not in the configuration, so it cannot be {verb}"),
    ))
}

/// The files a payload removes, which the generation records.
///
/// An absent file is otherwise indistinguishable from one that failed to copy
/// (`03-generations.md`).
fn deletions_in(payload: &Payload) -> Vec<PathBuf> {
    match payload {
        Payload::DeleteFile { path } => vec![path.clone()],
        Payload::Batch(members) => members.iter().flat_map(deletions_in).collect(),
        _ => Vec::new(),
    }
}

/// What the audit log shows for a payload.
fn summarize(payload: &Payload) -> String {
    match payload {
        Payload::ReplaceFile { path, .. } => format!("replace {}", path.display()),
        Payload::CreateFile { path, .. } => format!("create {}", path.display()),
        Payload::DeleteFile { path } => format!("delete {}", path.display()),
        Payload::Batch(members) => {
            let inner: Vec<String> = members.iter().map(summarize).collect();
            format!("batch of {}: {}", members.len(), inner.join(", "))
        }
        Payload::Rollback { to } => format!("roll back to revision {to}"),
    }
}

/// What a restart did about the commands it found unfinished.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Recovered {
    /// Commands that were staged and are now activated.
    pub finished: Vec<CommandId>,
    /// Commands recorded and never staged, now marked failed.
    ///
    /// A retry needs a **new** identifier. The old one is settled now, and
    /// submitting it again answers with the refusal rather than trying afresh,
    /// which is what makes a retry safe everywhere else.
    pub discarded: Vec<CommandId>,
    /// Commands that were staged and could not be finished, with the reason.
    /// Marked failed, because the alternative is a server that will not start
    /// over one row.
    pub unfinishable: Vec<(CommandId, String)>,
    /// Commands left staged that a later revision has already replaced. Marked
    /// failed, because activating one would put an older configuration back
    /// over a newer one.
    pub superseded: Vec<CommandId>,
}

impl Recovered {
    pub fn is_empty(&self) -> bool {
        self.finished.is_empty()
            && self.discarded.is_empty()
            && self.unfinishable.is_empty()
            && self.superseded.is_empty()
    }
}

impl ConfigManager {
    /// Finish what the last run left half done, before anything else writes.
    ///
    /// `staged` means the directory is written and verified, so the command is
    /// finished by activating it. That is safe to repeat: activating a
    /// generation that is already active writes the pointer the value it
    /// already holds.
    ///
    /// `received` means a revision was allocated and the command never got as
    /// far as saying it had staged one. There may be a complete generation
    /// directory carrying that number, because the crash can fall between the
    /// staging and the record of it; that directory is one nothing points at,
    /// which is the state a stage nobody activated is already in. The command
    /// is marked failed, which keeps its row and its number: the number stays
    /// spent, which is what keeps the next allocation unique, and the operator
    /// who asks what happened to their change gets an answer.
    pub fn recover(&self, now: i64) -> Result<Recovered, CommandError> {
        let _applying = self
            .applying
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut recovered = Recovered::default();
        for command in self.control.unfinished()? {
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
                            %reason,
                            "a command left staged could not be finished"
                        );
                        recovered.unfinishable.push((command.id, reason));
                    }
                },
                CommandState::Received => {
                    self.control.set_state(
                        &command.id,
                        CommandState::Failed,
                        Some("the server stopped before this was staged"),
                        now,
                    )?;
                    tracing::warn!(
                        command = %command.id,
                        revision = command.revision,
                        "discarding a command that was never staged"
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
        Ok(recovered)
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
    fn finish(&self, command: &state::Recorded) -> Result<Finished, CommandError> {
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

        let staged = self.generations.reopen(&generation)?;
        self.generations.activate(staged)?;
        Ok(Finished::Activated)
    }
}

/// What recovery did with one staged command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Finished {
    /// Its generation is now the running one.
    Activated,
    /// Something newer is running, so this one is history rather than work.
    Superseded,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::roots::{Decided, Source};

    fn manager() -> (tempfile::TempDir, ConfigManager) {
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
        let manager = ConfigManager::open(&roots).unwrap();
        (dir, manager)
    }

    fn id(text: &str) -> CommandId {
        CommandId::new(text).expect("a test identifier is not empty")
    }

    fn api() -> ChangeOrigin {
        ChangeOrigin::Api {
            user: "dfisenko".into(),
        }
    }

    fn command(name: &str, payload: Payload) -> Command {
        Command {
            id: id(name),
            origin: api(),
            revision: None,
            payload,
        }
    }

    fn replace(path: &str, content: &str) -> Payload {
        Payload::ReplaceFile {
            path: PathBuf::from(path),
            content: content.to_string(),
        }
    }

    /// What is in the running generation, as text.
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
        let revisions: Vec<u64> = audit.iter().map(|row| row.revision).collect();
        assert_eq!(revisions, vec![3, 2, 1], "the log is not newest first");
        assert!(audit.iter().all(|row| row.state == CommandState::Activated));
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
        stale.revision = Some(99);
        let error = manager.submit(stale, 200).expect_err("99 is not current");
        let text = error.to_string();
        assert!(text.contains("99"), "{text}");
        assert!(text.contains('1'), "{text}");

        assert_eq!(running(&manager, "server.toml"), "# first\n");
        assert_eq!(manager.generations.current().unwrap(), Some(1));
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
        third.revision = Some(2);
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
                        path: PathBuf::from("zones/example.test/zone.toml"),
                        content: "# a zone\n".into(),
                    },
                ),
                100,
            )
            .unwrap();
        assert_eq!(
            running(&manager, "zones/example.test/zone.toml"),
            "# a zone\n"
        );

        let applied = manager
            .submit(
                command(
                    "remove",
                    Payload::DeleteFile {
                        path: PathBuf::from("zones/example.test/zone.toml"),
                    },
                ),
                200,
            )
            .unwrap();

        let directory = manager.generations.directory(applied.revision);
        assert!(!directory.join("zones/example.test/zone.toml").exists());
        // The deletion is recorded, because an absent file is otherwise the
        // same as one that failed to copy.
        let staged = manager.control.get(&id("remove")).unwrap().unwrap();
        let generation = ConfigGeneration::from_bytes(&staged.generation.unwrap()).unwrap();
        assert_eq!(
            generation.deletions,
            vec![PathBuf::from("zones/example.test/zone.toml")]
        );
    }

    /// A batch is all or nothing: a zone.toml and a records.zone appear
    /// together or not at all.
    #[test]
    fn a_batch_is_one_revision() {
        let (_dir, manager) = manager();
        manager
            .submit(
                command(
                    "add-zone",
                    Payload::Batch(vec![
                        Payload::CreateFile {
                            path: PathBuf::from("zones/example.test/zone.toml"),
                            content: "# a zone\n".into(),
                        },
                        Payload::CreateFile {
                            path: PathBuf::from("zones/example.test/records.zone"),
                            content: "; records\n".into(),
                        },
                    ]),
                ),
                100,
            )
            .unwrap();

        assert_eq!(manager.generations.current().unwrap(), Some(1));
        assert!(!running(&manager, "zones/example.test/zone.toml").is_empty());
        assert!(!running(&manager, "zones/example.test/records.zone").is_empty());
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
                            path: PathBuf::from("zones/example.test/zone.toml"),
                            content: "# a zone\n".into(),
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
        assert!(!files.contains_key(&PathBuf::from("zones/example.test/zone.toml")));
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
            .stage(&id("c2"), &generation.to_bytes().unwrap())
            .unwrap();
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
        assert_eq!(row.revision, 1);

        // The next command gets 2, not 1.
        let applied = manager
            .submit(command("c2", replace("server.toml", "# next\n")), 300)
            .unwrap();
        assert_eq!(applied.revision, 2, "a spent revision was handed out again");
    }

    /// A staged command whose record cannot be read is failed with the reason,
    /// and does not stop the commands after it or the server.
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
            .stage(&id("broken"), b"this is not a generation")
            .unwrap();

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
            .stage(&id("good"), &generation.to_bytes().unwrap())
            .unwrap();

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
                                    path: PathBuf::from(format!("zones/z{n}/zone.toml")),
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
            let path = directory.join(format!("zones/z{n}/zone.toml"));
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

        // Larger than the reader holds.
        let error = manager
            .submit(
                command(
                    "huge",
                    Payload::CreateFile {
                        path: PathBuf::from("big.toml"),
                        content: "x".repeat(MAX_TOTAL_BYTES as usize + 1),
                    },
                ),
                200,
            )
            .expect_err("that is larger than the reader holds");
        assert!(error.to_string().contains("larger than"), "{error}");

        assert_eq!(manager.generations.current().unwrap(), None);
    }

    /// Rollback needs the manifest of the revision being restored, which lives
    /// beside the command. Saying so beats a rollback that half works.
    #[test]
    fn rollback_says_what_it_still_needs() {
        let (_dir, manager) = manager();
        manager
            .submit(command("c1", replace("server.toml", "# first\n")), 100)
            .unwrap();

        let error = manager
            .submit(command("c2", Payload::Rollback { to: 1 }), 200)
            .expect_err("not built yet");
        assert!(error.to_string().contains("manifest"), "{error}");
        assert_eq!(manager.generations.current().unwrap(), Some(1));
    }
}
