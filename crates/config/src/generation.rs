//! Configuration as numbered, durable generations.
//!
//! A change is one event or it is nothing. The whole file set is written into a
//! new directory and flushed, and then one pointer moves. A reader sees the old
//! set or the new one, and a crash anywhere before the pointer moves leaves a
//! directory that nothing names.
//!
//! That is also what lets the cache key carry a generation number (ADR-004): an
//! entry made under an older configuration is stale by definition, so a lookup
//! misses instead of the cache being walked for entries to throw away.
//!
//! See `docs/03-config-store-and-api/03-generations.md`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::atomic;
use crate::error::ConfigError;

/// The directory under the state root that holds every generation.
pub const DIRECTORY: &str = "generations";

/// The file naming the active revision.
const POINTER: &str = "current";

/// The prefix a directory gets while it is being written.
///
/// A staged directory is renamed into place, so a name that cannot be a
/// revision marks the ones that were interrupted. The next start deletes them.
const STAGING_PREFIX: &str = ".staging.";

/// How many generations are kept, beyond the active one.
///
/// A generation is the whole file set, which is kilobytes. Keeping ten costs
/// nothing and keeping all of them is unbounded growth in a directory nobody
/// looks at.
pub const KEEP: usize = 10;

/// Whether a file travels with the node or with the cluster.
///
/// Every file carries this because a generation holds both. One holding only
/// shared files could not describe what this node runs, and one that travelled
/// whole would carry `node.toml` to a peer and tell it to listen on this node's
/// addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Stays on this machine. `node.toml` and `bootstrap.toml`.
    Local,
    /// Replicated to every node in a cluster. Everything else.
    Shared,
}

/// One file in a generation, with what it takes to know it is intact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// Relative to the generation's directory, so a generation can be moved.
    pub path: PathBuf,
    pub bytes: u64,
    /// SHA-256 of the contents.
    ///
    /// The feature file said BLAKE3. ADR-001 allows crypto primitives from
    /// ring and RustCrypto only, and the reference BLAKE3 crate is neither.
    /// The job here is noticing a file that a full disk truncated, which any
    /// modern hash does, and these files are kilobytes, so the speed BLAKE3
    /// would buy is speed nothing is waiting for.
    pub digest: [u8; 32],
    pub scope: Scope,
}

/// Everything one revision of the configuration is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigGeneration {
    pub revision: u64,
    /// What this was derived from, so the chain can be walked back.
    pub parent_revision: Option<u64>,
    /// Every file, not the ones that changed. Reading the running
    /// configuration is then reading one directory, and a generation means
    /// something on its own rather than only as a difference.
    pub manifest: Vec<FileEntry>,
    /// Files the parent had and this one does not. An absent file is otherwise
    /// indistinguishable from one that failed to copy.
    pub deletions: Vec<PathBuf>,
}

impl ConfigGeneration {
    /// Write this down for a restart to read back.
    ///
    /// TOML because this crate already reads and writes it, and because a
    /// person looking at a stuck command in the database can read what it was
    /// going to do. `state` keeps these bytes without knowing what they are.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ConfigError> {
        toml::to_string(self)
            .map(String::into_bytes)
            .map_err(|error| {
                ConfigError::invalid(
                    Path::new("generation"),
                    "generation",
                    format!("could not be written down: {error}"),
                )
            })
    }

    /// Read one back. A restart does this to finish a command left staged.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ConfigError> {
        let text = std::str::from_utf8(bytes).map_err(|error| {
            ConfigError::invalid(
                Path::new("generation"),
                "generation",
                format!("is not text: {error}"),
            )
        })?;
        toml::from_str(text).map_err(|error| {
            ConfigError::invalid(
                Path::new("generation"),
                "generation",
                format!("could not be read back: {error}"),
            )
        })
    }
}

/// The files a generation is made from: a relative path, its bytes, its scope.
pub type FileSet = BTreeMap<PathBuf, (Vec<u8>, Scope)>;

/// A generation written and verified, and not yet running.
///
/// Its own type so that "validated but not activated" is a state the compiler
/// knows about. [`Generations::activate`] takes it by value, so a caller cannot
/// hold one and keep activating it, and there is no way to activate a
/// generation that was never written. Asking for the same revision again is
/// [`Generations::reopen`], which recovery needs and which checks the files
/// afresh.
#[derive(Debug)]
pub struct Staged {
    generation: ConfigGeneration,
    directory: PathBuf,
    /// The store this came from. `activate` checks it, because staging in one
    /// store and activating in another would point a pointer at a directory
    /// under somewhere else. Found by review.
    store: PathBuf,
}

impl Staged {
    pub fn revision(&self) -> u64 {
        self.generation.revision
    }

    pub fn generation(&self) -> &ConfigGeneration {
        &self.generation
    }
}

/// The store of generations under the state root.
#[derive(Debug, Clone)]
pub struct Generations {
    root: PathBuf,
}

impl Generations {
    /// The store inside a state root, which must already exist.
    pub fn new(state_root: &Path) -> Self {
        Self {
            root: state_root.join(DIRECTORY),
        }
    }

    /// Make the directory, and remove anything a previous run left half-written.
    pub fn prepare(&self) -> Result<(), ConfigError> {
        std::fs::create_dir_all(&self.root)
            .map_err(|error| ConfigError::unwritable(&self.root, &error))?;
        set_mode(&self.root, crate::DIRECTORY_MODE)?;
        self.remove_interrupted_staging();
        Ok(())
    }

    /// What one revision holds, read from its directory.
    ///
    /// Here rather than on the config manager, so a reader does not have to open
    /// the manager to read. Opening it creates directories and migrates a
    /// database, which is more than `ariadne config show` should do
    /// (`06-config-cli.md`). Found by review.
    pub fn files(&self, revision: u64) -> Result<FileSet, ConfigError> {
        crate::command::read_set(&self.directory(revision))
    }

    /// The active revision, or `None` on a first boot.
    ///
    /// The pointer decides and nothing else. A generation that was staged and
    /// never activated must not become active because its number sorts last,
    /// and after a rollback the newest directory is deliberately not the
    /// running one.
    pub fn current(&self) -> Result<Option<u64>, ConfigError> {
        let path = self.root.join(POINTER);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(ConfigError::unreadable(&path, &error)),
        };
        text.trim().parse().map(Some).map_err(|_| {
            ConfigError::invalid(
                &path,
                "generation",
                format!("holds {:?}, which is not a revision number", text.trim()),
            )
        })
    }

    /// Where a revision's files live.
    pub fn directory(&self, revision: u64) -> PathBuf {
        self.root.join(revision.to_string())
    }

    /// Write a file set into a new generation and verify what was written.
    ///
    /// `revision` is supplied rather than allocated here. The feature file puts
    /// the number in `control.sqlite`, inside the transaction that records the
    /// command that caused the change, so that two writers cannot get the same
    /// one. That database is `08-state-stores.md`. Counting the directories
    /// instead would give a number that goes backwards after a restore, which
    /// is the thing the file rules out, so this takes the number from whoever
    /// allocated it.
    pub fn stage(
        &self,
        revision: u64,
        parent: Option<u64>,
        files: &FileSet,
        deletions: Vec<PathBuf>,
    ) -> Result<Staged, ConfigError> {
        // A generation is the whole file set, and `check` refuses a manifest
        // with nothing in it, so a generation staged from nothing could never be
        // activated or recovered. Refusing it here says so at the point where
        // somebody can still do something about it. Found by review.
        if files.is_empty() {
            return Err(ConfigError::invalid(
                &self.root,
                "generation",
                "would hold no files, and a generation is the whole file set",
            ));
        }

        let final_path = self.directory(revision);
        if final_path.exists() {
            return Err(ConfigError::invalid(
                &final_path,
                "revision",
                format!("revision {revision} already exists, and a revision is written once"),
            ));
        }

        // Under a name that cannot be a revision, so an interrupted stage
        // leaves a directory nothing points at and the next start deletes it.
        let staging = self.root.join(format!("{STAGING_PREFIX}{revision}"));
        let _ = std::fs::remove_dir_all(&staging);
        std::fs::create_dir(&staging).map_err(|error| ConfigError::unwritable(&staging, &error))?;
        set_mode(&staging, crate::DIRECTORY_MODE)?;

        // Everything happens under the staging name, including the read-back.
        // The rename is last, so a crash before it leaves a `.staging.`
        // directory, which `prepare` removes at the next start. A crash after
        // it leaves a complete, checked generation that nothing points at,
        // which is the same state as a stage nobody activated and is left
        // alone.
        //
        // The first version renamed and then read back. A crash in that gap
        // left a directory with a revision's number holding a generation
        // nobody had checked, and `stage` refuses a revision that already
        // exists, so that number could never be written again. Found by review.
        let staged = self.write_all(&staging, files).and_then(|manifest| {
            let generation = ConfigGeneration {
                revision,
                parent_revision: parent,
                manifest,
                deletions,
            };
            // Read back what was written. A full disk truncates without
            // saying so, and a generation checked only at startup is one
            // found to be broken at the worst moment.
            verify(&staging, &generation)?;
            Ok(generation)
        });

        let generation = match staged {
            Ok(generation) => generation,
            Err(error) => {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(error);
            }
        };

        std::fs::rename(&staging, &final_path).map_err(|error| {
            let _ = std::fs::remove_dir_all(&staging);
            ConfigError::unwritable(&final_path, &error)
        })?;
        sync_directory(&self.root);

        Ok(Staged {
            generation,
            directory: final_path,
            store: self.root.clone(),
        })
    }

    /// Stage a new revision holding an older one's content.
    ///
    /// A rollback moves **forward**. The history stays append-only, so the
    /// audit can say "revision 10 restored the content of revision 6" instead
    /// of the number going backwards and two different configurations sharing
    /// one number.
    ///
    /// The content is read from the old generation's directory and checked
    /// against what that revision was recorded as holding, so a rollback to a
    /// damaged generation is refused rather than restoring damage.
    /// `parent` is the generation this one follows, which is the one running
    /// now, and `restoring` is the older one whose content is wanted.
    ///
    /// The deletions are worked out from those two rather than copied from
    /// `restoring`. A generation's own deletions describe it against **its**
    /// parent, which is a different transition: if revision 1 held `a`, and
    /// revision 2 added `b`, then rolling 2 back to 1 has to record that `b`
    /// goes, and revision 1 recorded no deletions at all. Copying them lost
    /// every file the rollback was supposed to remove. Found by review.
    pub fn rollback(
        &self,
        revision: u64,
        parent: &ConfigGeneration,
        restoring: &ConfigGeneration,
    ) -> Result<Staged, ConfigError> {
        // The same rules recovery uses. Checking the files alone let an empty
        // manifest through, which would have staged a generation holding
        // nothing and recorded every one of the parent's files as deleted, and
        // let a manifest path outside the directory be read before staging
        // refused to write it back. Found by review.
        self.check(restoring)?;

        let directory = self.directory(restoring.revision);
        let mut files = FileSet::new();
        for entry in &restoring.manifest {
            let path = directory.join(&entry.path);
            let contents =
                std::fs::read(&path).map_err(|error| ConfigError::unreadable(&path, &error))?;
            files.insert(entry.path.clone(), (contents, entry.scope));
        }

        // What the parent has and the restored content does not.
        let deletions = parent
            .manifest
            .iter()
            .map(|entry| &entry.path)
            .filter(|path| !files.contains_key(*path))
            .cloned()
            .collect();

        self.stage(revision, Some(parent.revision), &files, deletions)
    }

    /// An existing revision, checked against what it was recorded as holding,
    /// ready to be activated.
    ///
    /// This is how recovery activates something. `stage` refuses a revision
    /// that already exists, so without this the answer from `newest_intact`
    /// could be found and never used. Found by review.
    pub fn reopen(&self, generation: &ConfigGeneration) -> Result<Staged, ConfigError> {
        self.check(generation)?;
        Ok(Staged {
            generation: generation.clone(),
            directory: self.directory(generation.revision),
            store: self.root.clone(),
        })
    }

    fn write_all(&self, staging: &Path, files: &FileSet) -> Result<Vec<FileEntry>, ConfigError> {
        // Every path first, before anything is written. A set with one bad path
        // in it writes nothing at all, rather than half of itself.
        for path in files.keys() {
            stays_inside(path)?;
        }

        let mut manifest = Vec::with_capacity(files.len());
        let mut directories = Vec::new();
        for (path, (contents, scope)) in files {
            let target = staging.join(path);
            if let Some(parent) = target.parent()
                && parent != staging
            {
                // Every level, not only the deepest. `zones/example.test` needs
                // `zones` flushed too, or a power failure can lose the entry
                // that names it. Found by review.
                directories.extend(make_directory(staging, parent)?);
            }
            write_and_flush(&target, contents)?;
            manifest.push(FileEntry {
                path: path.clone(),
                bytes: contents.len() as u64,
                digest: digest_of(contents),
                scope: *scope,
            });
        }

        // Every directory entry, deepest first, then the staging root. A file
        // that is flushed inside a directory that is not leaves the file's own
        // bytes on the disk and its name absent after a power failure. This is
        // before the pointer moves, so failing here is honest: nothing is
        // running that this would contradict. Found by review.
        directories.sort_unstable();
        directories.dedup();
        for directory in directories.iter().rev() {
            flush_directory(directory)?;
        }
        flush_directory(staging)?;

        Ok(manifest)
    }

    /// Move the pointer. The only function that changes what is running.
    ///
    /// The flip is the point of no return for a revision, so everything is
    /// checked once more first: the directory is a directory, and every file
    /// still matches what was recorded. `stage` read them back already, and
    /// this covers the gap between the two calls. It costs a re-read of a few
    /// kilobytes, at the one moment worth paying for it.
    pub fn activate(&self, staged: Staged) -> Result<u64, ConfigError> {
        if staged.store != self.root {
            return Err(ConfigError::invalid(
                &staged.directory,
                "generation",
                format!(
                    "was staged under {} and cannot be activated under {}",
                    staged.store.display(),
                    self.root.display()
                ),
            ));
        }
        // The whole check, not a glance at the directory. `is_dir` follows a
        // link and says nothing about the contents, so a generation whose files
        // were changed, or whose directory was replaced by a link, between
        // staging and this call would still be pointed at. The flip is the
        // point of no return, which is the place to pay for a re-read of a few
        // kilobytes. Found by review.
        self.check(&staged.generation)?;

        let revision = staged.generation.revision;
        atomic::write(
            &self.root.join(POINTER),
            &format!("{revision}\n"),
            crate::CONFIG_FILE_MODE,
        )?;
        Ok(revision)
    }

    /// Walk back from `from` along the recorded parents to the first
    /// generation whose files are all intact.
    ///
    /// The parents and not the numbers. A revision that was staged and never
    /// activated has a number and was never anybody's configuration, so
    /// choosing it because it sorts below the damaged one would apply work that
    /// was abandoned. The chain says what this server actually ran. The parent
    /// is read from the recorded manifest rather than from the directory, so
    /// damage to the files does not damage the chain. Found by review.
    ///
    /// `None` means nothing in the chain verifies, and the caller starts on the
    /// compiled-in defaults and says so loudly: a DNS server that refuses to
    /// answer because its configuration history is damaged has turned a
    /// recoverable problem into an outage.
    pub fn newest_intact(&self, from: u64, manifests: &ManifestsFor) -> Option<ConfigGeneration> {
        // No step count. A parent must be strictly below its child, which is
        // checked below, so the walk runs out of numbers and ends. The first
        // version bounded it by the number of directories on disk, which is a
        // different quantity: a chain of four whose middle two directories are
        // gone is a chain this must still walk to the end. Found by review.
        let mut revision = Some(from);

        while let Some(current) = revision {
            let Some(generation) = manifests(current) else {
                tracing::warn!(revision = current, "nothing was recorded for this revision");
                return None;
            };
            // The record must be about the revision it was asked for. Otherwise
            // the directory checked and the generation returned are two
            // different things, and `reopen` would go on to open the other one.
            // Found by review.
            if generation.revision != current {
                tracing::warn!(
                    asked = current,
                    found = generation.revision,
                    "a recorded generation is about a different revision"
                );
                return None;
            }
            match self.check(&generation) {
                Ok(()) => return Some(generation),
                Err(error) => {
                    tracing::warn!(
                        revision = current,
                        %error,
                        "a generation does not match what was recorded for it"
                    );
                    // A parent goes backwards. One that points forward is a
                    // damaged record, and following it would walk into a newer
                    // generation that this chain never ran through.
                    revision = match generation.parent_revision {
                        Some(parent) if parent >= current => {
                            tracing::warn!(
                                revision = current,
                                parent,
                                "a recorded parent does not go backwards"
                            );
                            return None;
                        }
                        other => other,
                    };
                }
            }
        }
        None
    }

    /// Read a generation back from disk and check every file against it.
    pub fn verify(&self, generation: &ConfigGeneration) -> Result<(), ConfigError> {
        self.check(generation)
    }

    /// Everything that has to be true before a generation on disk is usable.
    ///
    /// One function, so recovery and `reopen` cannot disagree about what
    /// "intact" means. The first version had `newest_intact` calling the file
    /// check alone, which accepted an empty manifest and a missing directory,
    /// and then `reopen` refused what recovery had chosen. Found by review.
    fn check(&self, generation: &ConfigGeneration) -> Result<(), ConfigError> {
        let directory = self.directory(generation.revision);
        usable_directory(&directory)?;

        // An empty manifest describes nothing, so the file check would pass
        // without reading a byte. A generation is the whole file set.
        if generation.manifest.is_empty() {
            return Err(ConfigError::invalid(
                &directory,
                "generation",
                "was recorded as holding no files, which no generation does",
            ));
        }
        for entry in &generation.manifest {
            stays_inside(&entry.path)?;
        }
        verify(&directory, generation)
    }

    /// Delete every staged directory, which by definition nothing points at.
    fn remove_interrupted_staging(&self) {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.starts_with(STAGING_PREFIX) {
                tracing::warn!(
                    directory = %entry.path().display(),
                    "removing a generation that was never finished"
                );
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }

    /// Every revision on disk, smallest first.
    pub fn revisions(&self) -> Vec<u64> {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return Vec::new();
        };
        let mut revisions: Vec<u64> = entries
            .flatten()
            // `symlink_metadata`, so a link named like a revision is not
            // followed and counted. `prune` deletes by rebuilding the path from
            // the number, so a name it cannot rebuild is a name it must ignore.
            .filter(|entry| std::fs::symlink_metadata(entry.path()).is_ok_and(|meta| meta.is_dir()))
            .filter_map(|entry| {
                let name = entry.file_name();
                let name = name.to_str()?;
                let revision: u64 = name.parse().ok()?;
                // `010` parses as 10 and is not the name `prune` would delete,
                // so it would be counted as a revision and left behind, and
                // the count would push a real revision past the cutoff.
                (revision.to_string() == name).then_some(revision)
            })
            .collect();
        revisions.sort_unstable();
        revisions
    }
    /// Delete all but the newest [`KEEP`], and never the active one.
    ///
    /// The active generation survives however old it is. Staging does not
    /// activate, so the pointer can name a revision far below the newest, and
    /// pruning by age alone would delete what is running.
    pub fn prune(&self) -> Result<(), ConfigError> {
        // Not `unwrap_or(None)`. A pointer that cannot be read means the active
        // revision is unknown, and pruning without knowing it can delete what is
        // running. Found by review.
        let active = self.current()?;
        let revisions = self.revisions();
        let Some(cutoff) = revisions.len().checked_sub(KEEP) else {
            return Ok(());
        };

        for revision in &revisions[..cutoff] {
            if Some(*revision) == active {
                continue;
            }
            let path = self.directory(*revision);
            if let Err(error) = std::fs::remove_dir_all(&path) {
                tracing::warn!(
                    directory = %path.display(),
                    %error,
                    "could not delete an old generation"
                );
            }
        }
        Ok(())
    }
}

/// How a caller looks up what a revision was recorded as holding.
///
/// The manifest lives beside the command that made the generation, in
/// `control.sqlite` (`08-state-stores.md`). Until that exists, whoever holds
/// the manifests passes a closure, which also keeps this module from deciding
/// where they are stored.
pub type ManifestsFor<'a> = dyn Fn(u64) -> Option<ConfigGeneration> + 'a;

/// A generation directory this store is willing to read.
///
/// It must be there, and it must be a directory rather than a link to one.
/// `revisions` uses `symlink_metadata` and so does not count a link, which
/// means `prune` does not protect what a link points at: with the pointer on a
/// revision whose directory is a link to another revision, pruning would delete
/// the directory that is actually running. Found by review.
fn usable_directory(path: &Path) -> Result<(), ConfigError> {
    let metadata =
        std::fs::symlink_metadata(path).map_err(|error| ConfigError::unreadable(path, &error))?;
    if metadata.file_type().is_symlink() {
        return Err(ConfigError::invalid(
            path,
            "generation",
            "is a symbolic link. A generation is a directory this server wrote, \
             and one that points somewhere else is not covered by the rules that \
             keep the running configuration from being deleted",
        ));
    }
    if !metadata.is_dir() {
        return Err(ConfigError::invalid(
            path,
            "generation",
            "is not a directory",
        ));
    }
    Ok(())
}

/// Refuse a link at any level between a generation's directory and one of its
/// files.
///
/// Checking only the last component leaves the levels above it. A generation
/// whose `zones` is a link into another revision verifies, and then pruning
/// deletes the revision the files are really in, because a link is not counted
/// as a revision.
fn no_links_below(directory: &Path, relative: &Path) -> Result<(), ConfigError> {
    let mut level = directory.to_path_buf();
    // The last component is the file, which the caller checks itself.
    let mut components: Vec<_> = relative.components().collect();
    components.pop();

    for component in components {
        level.push(component);
        let metadata = std::fs::symlink_metadata(&level)
            .map_err(|error| ConfigError::unreadable(&level, &error))?;
        if metadata.file_type().is_symlink() {
            return Err(ConfigError::invalid(
                &level,
                "generation",
                "is a symbolic link, so what is under it is not this generation's",
            ));
        }
    }
    Ok(())
}

/// Check every file in a generation against its manifest.
///
/// The length first, because it is one `stat` and it catches the common
/// failure. Then the hash, because a file that is the right length and the
/// wrong content is the failure that matters.
fn verify(directory: &Path, generation: &ConfigGeneration) -> Result<(), ConfigError> {
    for entry in &generation.manifest {
        let path = directory.join(&entry.path);
        // Every component below the generation's own directory, not only the
        // last one. A `zones` that is a link to another revision's `zones`
        // verifies perfectly and leaves `prune` free to delete the revision the
        // files actually live in, because `revisions` never saw a link.
        // Found by review.
        no_links_below(directory, &entry.path)?;

        // `symlink_metadata`, so a link standing where a file should be is
        // caught rather than followed to something the right length elsewhere.
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|error| ConfigError::unreadable(&path, &error))?;
        if !metadata.is_file() {
            return Err(ConfigError::invalid(
                &path,
                "generation",
                "is not a regular file",
            ));
        }
        if metadata.len() != entry.bytes {
            return Err(ConfigError::invalid(
                &path,
                "generation",
                format!(
                    "is {} bytes and the generation says {}",
                    metadata.len(),
                    entry.bytes
                ),
            ));
        }

        let contents =
            std::fs::read(&path).map_err(|error| ConfigError::unreadable(&path, &error))?;
        if digest_of(&contents) != entry.digest {
            return Err(ConfigError::invalid(
                &path,
                "generation",
                "does not match the hash the generation recorded",
            ));
        }
    }
    Ok(())
}

fn digest_of(contents: &[u8]) -> [u8; 32] {
    Sha256::digest(contents).into()
}

/// A path a file set is allowed to name.
///
/// Relative, and going nowhere but down. A `FileSet` is data: it arrives from a
/// command, and later from a peer in a cluster. An entry called `../current`
/// would write over the pointer that decides what is running, and `../1/node.toml`
/// would rewrite a generation that is meant to be immutable. Both would still
/// verify afterwards, because the manifest would describe what was written.
/// Found by review.
fn stays_inside(path: &Path) -> Result<(), ConfigError> {
    use std::path::Component;

    let mut components = path.components().peekable();
    if components.peek().is_none() {
        return Err(ConfigError::invalid(path, "generation", "names no file"));
    }

    for component in components {
        match component {
            Component::Normal(_) => {}
            // A leading `.` is refused. `./node.toml` and `node.toml` are two
            // keys in a `FileSet` and one file on disk, so a set could carry
            // two entries and two hashes for one file, and half the manifest
            // would describe something that is not there.
            //
            // Only a leading one can do that. `Path` compares by components and
            // `components` drops an internal `.`, so `zones/./zone.toml` and
            // `zones/zone.toml` are already the same key and cannot both be in
            // a set. A leading `.` survives normalization, which is what makes
            // it the one spelling worth refusing.
            Component::CurDir => {
                return Err(ConfigError::invalid(
                    path,
                    "generation",
                    "holds a `.` component. A file in a generation is named by \
                     one plain relative path, so that two names cannot mean one \
                     file",
                ));
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ConfigError::invalid(
                    path,
                    "generation",
                    "leaves the generation's own directory. A file in a \
                     generation is named by a relative path that goes nowhere \
                     but down",
                ));
            }
        }
    }
    Ok(())
}

/// Make a directory and every level below `under`, each with the layout's mode.
///
/// `create_dir_all` then one `set_permissions` was not enough, twice over.
/// It left every intermediate directory at whatever `create_dir_all` produced,
/// and the mode passed to `OpenOptions` or `create_dir` is filtered by the
/// umask, so a process with `umask 077` wrote 0600 files and one with
/// `umask 000` wrote 0777 directories. `set_permissions` is not filtered.
/// Found by review.
/// Returns every level it made or found, so the caller can flush them all.
fn make_directory(under: &Path, path: &Path) -> Result<Vec<PathBuf>, ConfigError> {
    // Not `unwrap_or(path)`. A path that is not under `under` would then have
    // its own root component reset `level`, and this would go on setting modes
    // outside the staging directory. Found by review.
    let relative = path.strip_prefix(under).map_err(|_| {
        ConfigError::invalid(
            path,
            "generation",
            format!("is not inside {}", under.display()),
        )
    })?;

    let mut made = Vec::new();
    let mut level = under.to_path_buf();
    for component in relative.components() {
        level.push(component);
        match std::fs::create_dir(&level) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(ConfigError::unwritable(&level, &error)),
        }
        set_mode(&level, crate::DIRECTORY_MODE)?;
        made.push(level.clone());
    }
    Ok(made)
}

/// Write one file and flush it, so the rename that follows publishes bytes that
/// are on the disk rather than in the page cache.
fn write_and_flush(path: &Path, contents: &[u8]) -> Result<(), ConfigError> {
    use std::io::Write;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(crate::CONFIG_FILE_MODE);
    }

    let mut file = options
        .open(path)
        .map_err(|error| ConfigError::unwritable(path, &error))?;
    file.write_all(contents)
        .map_err(|error| ConfigError::unwritable(path, &error))?;

    // Set through the handle and before the flush, so the permission is inside
    // the same durability the contents get. `OpenOptions::mode` is filtered by
    // the umask and this is not. Found by review.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(crate::CONFIG_FILE_MODE))
            .map_err(|error| ConfigError::unwritable(path, &error))?;
    }

    file.sync_all()
        .map_err(|error| ConfigError::unwritable(path, &error))
}

/// Set a mode on Unix, and do nothing elsewhere.
#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), ConfigError> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|error| ConfigError::unwritable(path, &error))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), ConfigError> {
    Ok(())
}

/// Flush a directory entry and report a failure.
///
/// Unlike the flush after a rename, this one runs before anything points at
/// what was written, so an error here says the staging did not happen, which is
/// true.
///
/// Unix only. Opening a directory as a file is a Unix idea; Windows needs a
/// handle asked for in a different way, and making every stage fail there
/// rather than saying so is worse than saying so. This server targets Linux and
/// macOS, and a Windows build gets a documented gap rather than a broken one.
/// Found by review.
#[cfg(unix)]
fn flush_directory(path: &Path) -> Result<(), ConfigError> {
    std::fs::File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| ConfigError::unwritable(path, &error))
}

#[cfg(not(unix))]
fn flush_directory(_path: &Path) -> Result<(), ConfigError> {
    Ok(())
}

/// Flush a directory entry, warning rather than failing.
///
/// The same reasoning as `atomic::write`: the rename has happened, so what is
/// left is whether it survives a power failure, and an error here would say the
/// write did not happen about something every reader can see.
fn sync_directory(parent: &Path) {
    if let Err(error) = std::fs::File::open(parent).and_then(|dir| dir.sync_all()) {
        tracing::warn!(
            directory = %parent.display(),
            %error,
            "could not flush the generations directory"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Generations) {
        let dir = tempfile::tempdir().unwrap();
        let store = Generations::new(dir.path());
        store.prepare().unwrap();
        (dir, store)
    }

    fn files(marker: &str) -> FileSet {
        let mut set = FileSet::new();
        set.insert(
            PathBuf::from("node.toml"),
            (format!("# {marker}\n").into_bytes(), Scope::Local),
        );
        set.insert(
            PathBuf::from("server.toml"),
            (format!("# {marker} shared\n").into_bytes(), Scope::Shared),
        );
        set
    }

    /// Stage and activate `count` revisions, returning what each was recorded
    /// as holding, which is what `control.sqlite` will hold later.
    fn make(store: &Generations, count: u64) -> Vec<ConfigGeneration> {
        let mut made = Vec::new();
        for revision in 1..=count {
            let parent = (revision > 1).then_some(revision - 1);
            let staged = store
                .stage(revision, parent, &files(&revision.to_string()), Vec::new())
                .unwrap();
            made.push(staged.generation().clone());
            store.activate(staged).unwrap();
        }
        made
    }

    #[test]
    fn a_first_boot_has_no_active_revision() {
        let (_dir, store) = store();
        assert_eq!(store.current().unwrap(), None);
        assert!(store.revisions().is_empty());
    }

    #[test]
    fn a_staged_generation_becomes_active_only_when_the_pointer_moves() {
        let (_dir, store) = store();
        let staged = store.stage(1, None, &files("one"), Vec::new()).unwrap();

        assert_eq!(store.current().unwrap(), None, "staging moved the pointer");
        assert!(store.directory(1).is_dir(), "the files were not written");

        assert_eq!(store.activate(staged).unwrap(), 1);
        assert_eq!(store.current().unwrap(), Some(1));
    }

    /// The pointer decides and nothing else, so a staged revision that sorts
    /// last does not become active by being newest.
    #[test]
    fn the_pointer_decides_and_not_the_sort_order() {
        let (_dir, store) = store();
        make(&store, 5);
        let _sixth = store.stage(6, Some(5), &files("six"), Vec::new()).unwrap();

        assert_eq!(store.revisions(), vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(
            store.current().unwrap(),
            Some(5),
            "the newest directory won"
        );
    }

    /// A stage that is interrupted leaves nothing running and nothing behind.
    #[test]
    fn an_interrupted_stage_is_deleted_at_the_next_start() {
        let (dir, store) = store();
        make(&store, 1);

        // What an interrupted stage leaves: a directory under the staging name.
        let staging = dir.path().join(DIRECTORY).join(".staging.2");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("node.toml"), "half").unwrap();

        Generations::new(dir.path()).prepare().unwrap();

        assert!(!staging.exists(), "the interrupted stage survived");
        assert_eq!(store.current().unwrap(), Some(1));
        assert_eq!(store.revisions(), vec![1]);
    }

    /// A file changed under a generation is caught, and the message says which.
    #[test]
    fn a_damaged_generation_does_not_verify_and_the_message_names_the_file() {
        let (_dir, store) = store();
        let recorded = make(&store, 1);

        let path = store.directory(1).join("server.toml");
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();

        let error = store.verify(&recorded[0]).expect_err("a byte was flipped");
        let text = error.to_string();
        assert!(text.contains("server.toml"), "{text}");
        assert!(text.contains("hash"), "{text}");
    }

    /// The length is checked before the hash, so a truncation says so plainly.
    #[test]
    fn a_truncated_file_is_reported_as_a_length() {
        let (_dir, store) = store();
        let recorded = make(&store, 1);

        std::fs::write(store.directory(1).join("node.toml"), "").unwrap();

        let error = store
            .verify(&recorded[0])
            .expect_err("the file was emptied");
        let text = error.to_string();
        assert!(text.contains("node.toml"), "{text}");
        assert!(text.contains("0 bytes"), "{text}");
    }

    /// A damaged newest generation is walked past, not started on.
    #[test]
    fn a_damaged_generation_walks_back_to_the_newest_intact_one() {
        let (_dir, store) = store();
        let recorded = make(&store, 4);
        let manifests = |revision: u64| {
            recorded
                .iter()
                .find(|generation| generation.revision == revision)
                .cloned()
        };

        // Break the two newest.
        for revision in [3, 4] {
            std::fs::write(store.directory(revision).join("node.toml"), "damaged").unwrap();
        }

        let found = store.newest_intact(4, &manifests).expect("2 is intact");
        assert_eq!(found.revision, 2);
    }

    /// Nothing intact is reported rather than refused. The caller falls back to
    /// the compiled-in defaults, because a server that will not answer over a
    /// damaged history has made a recoverable problem an outage.
    #[test]
    fn nothing_intact_is_reported_rather_than_refused() {
        let (_dir, store) = store();
        let recorded = make(&store, 2);
        let manifests = |revision: u64| {
            recorded
                .iter()
                .find(|generation| generation.revision == revision)
                .cloned()
        };

        for revision in [1, 2] {
            std::fs::write(store.directory(revision).join("node.toml"), "damaged").unwrap();
        }

        assert!(store.newest_intact(2, &manifests).is_none());
    }

    /// A revision is written once. Writing over one would change what an older
    /// generation is, which is the one thing the numbering promises it cannot.
    #[test]
    fn a_revision_that_exists_is_not_written_again() {
        let (_dir, store) = store();
        make(&store, 1);

        let error = store
            .stage(1, None, &files("again"), Vec::new())
            .expect_err("revision 1 is already there");
        assert!(error.to_string().contains("already exists"), "{error}");
    }

    #[test]
    fn every_file_carries_its_scope() {
        let (_dir, store) = store();
        let recorded = make(&store, 1);

        let scopes: Vec<(PathBuf, Scope)> = recorded[0]
            .manifest
            .iter()
            .map(|entry| (entry.path.clone(), entry.scope))
            .collect();
        assert!(scopes.contains(&(PathBuf::from("node.toml"), Scope::Local)));
        assert!(scopes.contains(&(PathBuf::from("server.toml"), Scope::Shared)));

        // Which is what lets the shared subset be taken without a second list.
        let shared: Vec<&FileEntry> = recorded[0]
            .manifest
            .iter()
            .filter(|entry| entry.scope == Scope::Shared)
            .collect();
        assert_eq!(shared.len(), 1);
        assert_eq!(shared[0].path, PathBuf::from("server.toml"));
    }

    #[test]
    fn pruning_keeps_the_newest_ten() {
        let (_dir, store) = store();
        make(&store, 15);
        store.prune().unwrap();

        assert_eq!(store.revisions(), (6..=15).collect::<Vec<_>>());
        assert_eq!(store.current().unwrap(), Some(15));
    }

    /// Delete all but the newest [`KEEP`], and never the active one.
    ///
    /// The active generation survives however old it is.
    ///
    /// Staging does not activate, so a run that stages many revisions and
    /// activates none leaves the pointer on an old number. Pruning by age alone
    /// would then delete the running configuration.
    #[test]
    fn pruning_keeps_the_active_generation_however_old() {
        let (_dir, store) = store();
        make(&store, 2);
        assert_eq!(store.current().unwrap(), Some(2));

        // Thirteen more staged and never activated.
        for revision in 3..=15 {
            store
                .stage(revision, Some(revision - 1), &files("staged"), Vec::new())
                .unwrap();
        }

        store.prune().unwrap();

        assert!(
            store.directory(2).is_dir(),
            "pruning deleted the running configuration"
        );
        assert_eq!(store.current().unwrap(), Some(2));
        assert!(!store.directory(1).is_dir(), "nothing was pruned at all");
    }

    /// A reader never sees half a pointer.
    ///
    /// The reader reads the raw file, so a partial write shows up as text that
    /// is not a revision rather than being parsed away. It reads until it has
    /// seen the new value, so the test cannot pass by finishing before the
    /// write happened, which is how the first version of it passed with the
    /// pointer write deleted. Found by review.
    #[test]
    fn the_pointer_is_never_read_half_written() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let (dir, store) = store();
        make(&store, 1);
        let pointer = dir.path().join(DIRECTORY).join(POINTER);
        let second = store.stage(2, Some(1), &files("two"), Vec::new()).unwrap();

        let flipped = AtomicBool::new(false);
        let seen = std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let mut seen = Vec::new();
                // Until the write has happened and been observed, with a
                // deadline so a failure is a failed test rather than a hang.
                let stop = std::time::Instant::now() + std::time::Duration::from_secs(2);
                while std::time::Instant::now() < stop {
                    // Every read must succeed. Ignoring the failures would let
                    // a writer that unlinks the pointer before renaming its
                    // replacement pass: every `NotFound` in the gap would
                    // disappear and only the two whole values would be seen.
                    // Found by review.
                    let text = std::fs::read_to_string(&pointer)
                        .expect("the pointer was not readable at some moment");
                    let done = text == "2\n";
                    seen.push(text);
                    if done && flipped.load(Ordering::Acquire) {
                        break;
                    }
                }
                seen
            });
            store.activate(second).unwrap();
            flipped.store(true, Ordering::Release);
            reader.join().unwrap()
        });

        // Every read is one of the two whole values. Anything else is a reader
        // that saw a write in progress.
        for text in &seen {
            assert!(
                text == "1\n" || text == "2\n",
                "a reader saw {text:?}, which was never a whole pointer"
            );
        }
        assert!(
            seen.iter().any(|text| text == "2\n"),
            "the reader never saw the new revision, so this proved nothing"
        );
    }

    /// Rollback writes a new revision holding an old one's content, so the
    /// history stays append-only and two configurations never share a number.
    #[test]
    fn a_rollback_moves_the_revision_forward() {
        let (_dir, store) = store();
        let recorded = make(&store, 3);

        let staged = store.rollback(4, &recorded[2], &recorded[0]).unwrap();
        let revision = store.activate(staged).unwrap();

        assert_eq!(revision, 4, "the number went backwards");
        assert_eq!(store.current().unwrap(), Some(4));
        assert_eq!(
            std::fs::read(store.directory(4).join("node.toml")).unwrap(),
            std::fs::read(store.directory(1).join("node.toml")).unwrap(),
            "the new revision does not hold the old content"
        );
        // The old one is untouched: a rollback copies rather than moving.
        assert!(store.directory(1).is_dir());
    }

    /// A rollback records what the generation it follows had and the restored
    /// content does not.
    ///
    /// The restored generation's own deletions describe a different transition,
    /// so copying them loses every file the rollback was meant to remove.
    #[test]
    fn a_rollback_records_what_the_new_revision_drops() {
        let (_dir, store) = store();

        // Revision 1 holds the usual pair.
        let staged = store.stage(1, None, &files("one"), Vec::new()).unwrap();
        let first = staged.generation().clone();
        store.activate(staged).unwrap();

        // Revision 2 adds a file.
        let mut more = files("two");
        more.insert(
            PathBuf::from("blocking.toml"),
            (b"# added\n".to_vec(), Scope::Shared),
        );
        let staged = store.stage(2, Some(1), &more, Vec::new()).unwrap();
        let second = staged.generation().clone();
        store.activate(staged).unwrap();

        // Going back to 1 has to say that the added file goes.
        let staged = store.rollback(3, &second, &first).unwrap();
        assert_eq!(
            staged.generation().deletions,
            vec![PathBuf::from("blocking.toml")],
            "the rollback did not record the file it drops"
        );
        assert_eq!(staged.generation().parent_revision, Some(2));
    }

    /// A rollback to a damaged generation is refused rather than copying the
    /// damage into a new revision and calling it a restore.
    #[test]
    fn a_rollback_to_a_damaged_generation_is_refused() {
        let (_dir, store) = store();
        let recorded = make(&store, 2);

        std::fs::write(store.directory(1).join("node.toml"), "damaged").unwrap();

        let error = store
            .rollback(3, &recorded[1], &recorded[0])
            .expect_err("revision 1 is damaged");
        assert!(error.to_string().contains("node.toml"), "{error}");
        assert!(!store.directory(3).exists(), "it staged the damage anyway");
    }

    /// A file set is data. It arrives from a command and later from a peer, so
    /// a path in it must not be able to name the pointer that decides what is
    /// running, or a generation that is meant to be immutable.
    #[test]
    fn a_path_that_leaves_the_generation_is_refused() {
        let (_dir, store) = store();
        make(&store, 1);
        let before = std::fs::read(store.directory(1).join("node.toml")).unwrap();

        for escape in [
            "../current",
            "../1/node.toml",
            "a/../../current",
            "/etc/passwd",
        ] {
            let mut set = FileSet::new();
            set.insert(PathBuf::from(escape), (b"owned\n".to_vec(), Scope::Local));

            let error = store
                .stage(2, Some(1), &set, Vec::new())
                .err()
                .unwrap_or_else(|| panic!("{escape} was accepted"));
            assert!(error.to_string().contains("leaves"), "{escape}: {error}");
        }

        assert_eq!(
            store.current().unwrap(),
            Some(1),
            "the pointer was written over"
        );
        assert_eq!(
            std::fs::read(store.directory(1).join("node.toml")).unwrap(),
            before,
            "an older generation was written over"
        );
    }

    /// A set with one bad path in it writes nothing, rather than half of itself.
    #[test]
    fn one_bad_path_stops_the_whole_set() {
        let (_dir, store) = store();
        let mut set = files("one");
        set.insert(PathBuf::from("../escape"), (b"no\n".to_vec(), Scope::Local));

        store
            .stage(1, None, &set, Vec::new())
            .expect_err("the set holds a path that leaves");
        assert!(!store.directory(1).exists(), "it wrote part of the set");
    }

    /// A directory named like a revision but not the name this store writes is
    /// ignored. `prune` deletes by rebuilding the path from the number, so a
    /// name it cannot rebuild is one it would count and never delete, pushing a
    /// real revision past the cutoff.
    #[test]
    fn a_name_that_is_not_a_canonical_revision_is_not_a_revision() {
        let (dir, store) = store();
        make(&store, 2);
        let root = dir.path().join(DIRECTORY);

        for name in ["010", "+3", "0001", "twelve"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
        }

        assert_eq!(
            store.revisions(),
            vec![1, 2],
            "a non-canonical name counted"
        );
    }

    /// A pointer that cannot be read is not the same as no pointer. Pruning
    /// without knowing what is active can delete what is running.
    #[test]
    fn an_unreadable_pointer_stops_pruning_rather_than_reading_as_a_first_boot() {
        let (dir, store) = store();
        make(&store, 1);
        std::fs::write(dir.path().join(DIRECTORY).join("current"), "nonsense\n").unwrap();

        let error = store.current().expect_err("that is not a revision");
        assert!(error.to_string().contains("not a revision"), "{error}");
        assert!(
            store.prune().is_err(),
            "it pruned without knowing what was running"
        );
    }

    /// Staging in one store and activating in another would point a pointer at
    /// a directory that is not under it.
    #[test]
    fn a_generation_cannot_be_activated_under_a_different_store() {
        let (_dir_a, a) = store();
        let (_dir_b, b) = store();
        let staged = a.stage(1, None, &files("one"), Vec::new()).unwrap();

        let error = b.activate(staged).expect_err("that is not b's generation");
        assert!(error.to_string().contains("cannot be activated"), "{error}");
        assert_eq!(b.current().unwrap(), None, "b's pointer moved");
    }

    /// Recovery follows the recorded parents, not the numbers.
    ///
    /// Revision 2 here was staged and abandoned: it has a number and it was
    /// never anybody's configuration. Walking by number would pick it when 3 is
    /// damaged, which would apply work that was thrown away.
    #[test]
    fn recovery_does_not_choose_a_generation_that_was_never_activated() {
        let (_dir, store) = store();
        let first = make(&store, 1);

        let abandoned = store
            .stage(2, Some(1), &files("abandoned"), Vec::new())
            .unwrap();
        let abandoned = abandoned.generation().clone();

        // 3 is the real successor of 1, which is what the parent says.
        let third = store
            .stage(3, Some(1), &files("three"), Vec::new())
            .unwrap();
        let third_generation = third.generation().clone();
        store.activate(third).unwrap();

        std::fs::write(store.directory(3).join("node.toml"), "damaged").unwrap();

        let recorded = [first[0].clone(), abandoned, third_generation];
        let manifests = |revision: u64| {
            recorded
                .iter()
                .find(|generation| generation.revision == revision)
                .cloned()
        };

        let found = store.newest_intact(3, &manifests).expect("1 is intact");
        assert_eq!(
            found.revision, 1,
            "recovery chose a generation that never ran"
        );
    }

    /// What recovery finds, it can activate. `stage` refuses a revision that
    /// already exists, so without `reopen` the answer could be found and never
    /// used.
    #[test]
    fn what_recovery_finds_can_be_activated() {
        let (_dir, store) = store();
        let recorded = make(&store, 3);
        std::fs::write(store.directory(3).join("node.toml"), "damaged").unwrap();

        let manifests = |revision: u64| {
            recorded
                .iter()
                .find(|generation| generation.revision == revision)
                .cloned()
        };
        let found = store.newest_intact(3, &manifests).expect("2 is intact");

        let staged = store.reopen(&found).unwrap();
        assert_eq!(store.activate(staged).unwrap(), 2);
        assert_eq!(store.current().unwrap(), Some(2));
    }

    /// `reopen` checks before it hands back something activatable, so a damaged
    /// generation cannot be made to run.
    #[test]
    fn reopening_a_damaged_generation_is_refused() {
        let (_dir, store) = store();
        let recorded = make(&store, 2);
        std::fs::write(store.directory(1).join("node.toml"), "damaged").unwrap();

        let error = store
            .reopen(&recorded[0])
            .expect_err("revision 1 is damaged");
        assert!(error.to_string().contains("node.toml"), "{error}");
    }

    /// A file in a subdirectory is written, and the manifest names it by the
    /// relative path, so a generation can be moved.
    ///
    /// The read-back inside `stage` has no test of its own, and that is a
    /// limit worth stating rather than hiding: the manifest is computed from
    /// the same bytes that were written, so nothing a test can arrange makes
    /// the two disagree. What it guards against is the filesystem returning
    /// success for a write that did not land, which needs a fault injected
    /// below this crate.
    #[test]
    fn a_file_in_a_subdirectory_is_written_and_named_relatively() {
        let (_dir, store) = store();

        let mut set = files("one");
        set.insert(
            PathBuf::from("zones/example.test/zone.toml"),
            (b"# a zone\n".to_vec(), Scope::Shared),
        );
        let staged = store.stage(1, None, &set, Vec::new()).unwrap();

        assert_eq!(staged.generation().manifest.len(), 3);
        assert!(
            store
                .directory(1)
                .join("zones/example.test/zone.toml")
                .is_file()
        );
        assert!(
            staged
                .generation()
                .manifest
                .iter()
                .all(|entry| entry.path.is_relative()),
            "a manifest entry is not relative"
        );
    }

    /// The files and directories a generation is made of get the modes the
    /// storage layout asks for, whatever the umask says.
    #[cfg(unix)]
    #[test]
    fn a_generation_is_written_with_the_modes_from_the_layout() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, store) = store();
        let mut set = files("one");
        set.insert(
            PathBuf::from("zones/example.test/zone.toml"),
            (b"# a zone\n".to_vec(), Scope::Shared),
        );
        store.stage(1, None, &set, Vec::new()).unwrap();

        let file = std::fs::metadata(store.directory(1).join("node.toml")).unwrap();
        assert_eq!(file.permissions().mode() & 0o777, crate::CONFIG_FILE_MODE);

        let nested = std::fs::metadata(store.directory(1).join("zones/example.test")).unwrap();
        assert_eq!(nested.permissions().mode() & 0o777, crate::DIRECTORY_MODE);
    }

    /// A record looked up for one revision must be about that revision. If it
    /// is not, the directory that was checked and the generation that comes
    /// back are two different things, and `reopen` would open the other one.
    #[test]
    fn a_record_about_a_different_revision_is_refused() {
        let (_dir, store) = store();

        // Both revisions hold identical content, so revision 1's record
        // verifies perfectly against revision 2's directory. Without the
        // identity guard this walks away with revision 1 after checking
        // revision 2, and `reopen` then opens revision 1. Damaging revision 2
        // instead would fail the file check first and prove nothing.
        let staged = store.stage(1, None, &files("same"), Vec::new()).unwrap();
        let first = staged.generation().clone();
        store.activate(staged).unwrap();
        let staged = store.stage(2, Some(1), &files("same"), Vec::new()).unwrap();
        store.activate(staged).unwrap();

        let lying = |_revision: u64| Some(first.clone());
        assert!(
            store.newest_intact(2, &lying).is_none(),
            "it accepted a record about another revision"
        );
    }

    /// A parent goes backwards. One that points forward is a damaged record,
    /// and following it walks into a generation this chain never ran through.
    #[test]
    fn a_parent_that_points_forward_is_refused() {
        let (_dir, store) = store();
        let mut recorded = make(&store, 3);

        // 2 is damaged and its record points **forward** at 3, which is intact.
        // Without the guard the walk goes to 3 and returns it, which is a
        // generation this chain never came through. Pointing it at itself would
        // be caught by anything that stops repeating, so it proves less.
        std::fs::write(store.directory(2).join("node.toml"), "damaged").unwrap();
        recorded[1].parent_revision = Some(3);

        let manifests = |revision: u64| {
            recorded
                .iter()
                .find(|generation| generation.revision == revision)
                .cloned()
        };
        assert!(
            store.newest_intact(2, &manifests).is_none(),
            "it followed a parent that points forward"
        );
    }

    /// An empty manifest describes nothing, so verifying it would pass without
    /// reading a byte. A generation is the whole file set.
    #[test]
    fn a_generation_recorded_as_holding_nothing_cannot_be_reopened() {
        let (_dir, store) = store();
        let recorded = make(&store, 1);

        let empty = ConfigGeneration {
            manifest: Vec::new(),
            ..recorded[0].clone()
        };
        let error = store.reopen(&empty).expect_err("nothing is not a file set");
        assert!(error.to_string().contains("no files"), "{error}");
    }

    /// A generation directory that is a link is refused.
    ///
    /// `revisions` does not count a link, so `prune` does not protect what it
    /// points at: with the pointer on a linked revision, pruning would delete
    /// the directory that is actually running.
    #[cfg(unix)]
    #[test]
    fn a_generation_directory_that_is_a_link_is_refused() {
        let (dir, store) = store();
        let recorded = make(&store, 1);
        let root = dir.path().join(DIRECTORY);

        std::os::unix::fs::symlink(store.directory(1), root.join("2")).unwrap();
        let linked = ConfigGeneration {
            revision: 2,
            ..recorded[0].clone()
        };

        let error = store.reopen(&linked).expect_err("2 is a link");
        assert!(error.to_string().contains("symbolic link"), "{error}");
        assert_eq!(
            store.revisions(),
            vec![1],
            "a link was counted as a revision"
        );
    }

    /// A file in a generation that is a link is refused rather than followed to
    /// something the right length somewhere else.
    #[cfg(unix)]
    #[test]
    fn a_file_that_is_a_link_does_not_verify() {
        let (dir, store) = store();
        let recorded = make(&store, 1);

        let elsewhere = dir.path().join("elsewhere.toml");
        std::fs::write(
            &elsewhere,
            std::fs::read(store.directory(1).join("node.toml")).unwrap(),
        )
        .unwrap();
        std::fs::remove_file(store.directory(1).join("node.toml")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, store.directory(1).join("node.toml")).unwrap();

        let error = store
            .verify(&recorded[0])
            .expect_err("a link is not a regular file");
        assert!(error.to_string().contains("regular file"), "{error}");
    }

    /// `make_directory` reports every level it made, because every level has to
    /// be flushed. Reporting only the deepest left the directory that names it
    /// unflushed, so a power failure could lose the entry.
    #[test]
    fn making_a_directory_reports_every_level() {
        let dir = tempfile::tempdir().unwrap();
        let under = dir.path();

        let made = make_directory(under, &under.join("zones/example.test")).unwrap();
        assert_eq!(
            made,
            vec![under.join("zones"), under.join("zones/example.test")],
            "a level was made and not reported"
        );

        // Again, over what is already there, still reports both.
        let made = make_directory(under, &under.join("zones/example.test")).unwrap();
        assert_eq!(made.len(), 2);
    }

    /// A path outside the directory it is supposed to be under is an error, not
    /// something to fall back on. Falling back let a root component reset the
    /// walk and set modes outside the staging directory.
    #[test]
    fn making_a_directory_outside_the_staging_root_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let error = make_directory(dir.path(), Path::new("/tmp/elsewhere"))
            .expect_err("that is not under the staging root");
        assert!(error.to_string().contains("is not inside"), "{error}");
        assert!(!Path::new("/tmp/elsewhere").exists());
    }

    /// A link at any level below a generation, not only at the last component.
    ///
    /// A `zones` that points into another revision verifies file by file,
    /// because the contents it leads to are right. What it costs is pruning:
    /// `revisions` does not count a link, so the revision the files really live
    /// in can be deleted while a newer generation still needs them.
    #[cfg(unix)]
    #[test]
    fn a_link_between_a_generation_and_its_files_is_refused() {
        let (_dir, store) = store();

        let mut set = files("one");
        set.insert(
            PathBuf::from("zones/example.test/zone.toml"),
            (b"# a zone\n".to_vec(), Scope::Shared),
        );
        let staged = store.stage(1, None, &set, Vec::new()).unwrap();
        let first = staged.generation().clone();
        store.activate(staged).unwrap();

        // Revision 2 is the same generation with its `zones` replaced by a link
        // into revision 1. Every file it names still reads correctly.
        let staged = store.stage(2, Some(1), &set, Vec::new()).unwrap();
        let second = staged.generation().clone();
        store.activate(staged).unwrap();
        std::fs::remove_dir_all(store.directory(2).join("zones")).unwrap();
        std::os::unix::fs::symlink(
            store.directory(1).join("zones"),
            store.directory(2).join("zones"),
        )
        .unwrap();

        let error = store
            .verify(&second)
            .expect_err("zones is a link into another revision");
        assert!(error.to_string().contains("symbolic link"), "{error}");

        // Revision 1 is untouched and still verifies, so the refusal is about
        // the link and not about the files it leads to.
        assert!(store.verify(&first).is_ok());
    }

    /// A stage that fails takes its revision number with it, so the number is
    /// still free afterwards.
    ///
    /// This is the path-check failing rather than the read-back. The read-back
    /// has no test of its own and cannot: the manifest is computed from the
    /// same bytes that were written, and the one input that used to make them
    /// disagree, two keys naming one file, is now refused before any write.
    /// What it guards is the filesystem reporting success for a write that did
    /// not land, which needs a fault below this crate.
    #[test]
    fn a_stage_that_fails_leaves_its_revision_number_free() {
        let (_dir, store) = store();
        let mut set = files("one");
        set.insert(PathBuf::from("../escape"), (b"no\n".to_vec(), Scope::Local));

        store
            .stage(1, None, &set, Vec::new())
            .expect_err("a bad path");

        assert!(!store.directory(1).exists(), "a revision number was taken");
        assert!(store.revisions().is_empty());
        // And the number is still free.
        assert!(store.stage(1, None, &files("one"), Vec::new()).is_ok());
    }

    /// Every file and every directory a generation is made of gets the mode the
    /// layout asks for, including the levels in between.
    ///
    /// This does not prove independence from the umask, and cannot: a test
    /// cannot change the mask of a process it shares with every other test. The
    /// code sets modes with `set_permissions`, which the mask does not filter,
    /// rather than through `create_dir` or `OpenOptions`, which it does. Under
    /// the usual mask of 022 both produce the same answer here, so this test
    /// covers the levels and not the mask. Review pointed that out.
    #[cfg(unix)]
    #[test]
    fn every_level_of_a_generation_gets_the_mode_from_the_layout() {
        use std::os::unix::fs::PermissionsExt;

        let (dir, store) = store();
        let mut set = files("one");
        set.insert(
            PathBuf::from("zones/example.test/zone.toml"),
            (b"# a zone\n".to_vec(), Scope::Shared),
        );
        store.stage(1, None, &set, Vec::new()).unwrap();

        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

        assert_eq!(mode(&dir.path().join(DIRECTORY)), crate::DIRECTORY_MODE);
        assert_eq!(mode(&store.directory(1)), crate::DIRECTORY_MODE);
        // The intermediate directory too, which `create_dir_all` used to leave
        // at whatever it produced.
        assert_eq!(
            mode(&store.directory(1).join("zones")),
            crate::DIRECTORY_MODE
        );
        assert_eq!(
            mode(&store.directory(1).join("zones/example.test")),
            crate::DIRECTORY_MODE
        );
        assert_eq!(
            mode(&store.directory(1).join("node.toml")),
            crate::CONFIG_FILE_MODE
        );
    }

    /// The flip is the point of no return, so everything is checked again
    /// there: the directory is still a directory, and the files still match.
    ///
    /// Glancing at the directory with `is_dir` was not enough. It follows a
    /// link and says nothing about the contents, so a generation changed
    /// between staging and activation would still have been pointed at.
    /// Found by review.
    #[test]
    fn a_generation_that_changed_before_the_flip_is_not_activated() {
        // Gone.
        let (_first, gone) = store();
        make(&gone, 1);
        let staged = gone.stage(2, Some(1), &files("two"), Vec::new()).unwrap();
        std::fs::remove_dir_all(gone.directory(2)).unwrap();
        gone.activate(staged).expect_err("it is not there");
        assert_eq!(gone.current().unwrap(), Some(1), "the pointer moved anyway");

        // Changed.
        let (_second, changed) = store();
        make(&changed, 1);
        let staged = changed
            .stage(2, Some(1), &files("two"), Vec::new())
            .unwrap();
        // Same length, different bytes, so this proves the hash is compared
        // and not only the length. Found by review.
        let path = changed.directory(2).join("node.toml");
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();
        let error = changed.activate(staged).expect_err("a file was changed");
        assert!(error.to_string().contains("node.toml"), "{error}");
        assert_eq!(
            changed.current().unwrap(),
            Some(1),
            "the pointer moved anyway"
        );

        // Replaced by a link, which `is_dir` would have accepted.
        #[cfg(unix)]
        {
            let (_third, linked) = store();
            make(&linked, 1);
            let staged = linked.stage(2, Some(1), &files("two"), Vec::new()).unwrap();
            std::fs::remove_dir_all(linked.directory(2)).unwrap();
            std::os::unix::fs::symlink(linked.directory(1), linked.directory(2)).unwrap();

            let error = linked.activate(staged).expect_err("2 is a link now");
            assert!(error.to_string().contains("symbolic link"), "{error}");
            assert_eq!(linked.current().unwrap(), Some(1));
        }
    }

    /// Two names for one file are refused, and only one spelling can produce
    /// them.
    ///
    /// `./node.toml` is a different key from `node.toml` and the same file, so
    /// it is refused. `zones/./zone.toml` is not a second key at all: `Path`
    /// compares by components and an internal `.` is dropped, so it and
    /// `zones/zone.toml` are one entry in the set. The second half of this test
    /// is what stops somebody adding a check for a case that cannot happen.
    #[test]
    fn a_leading_dot_is_refused_and_an_inner_one_is_not_a_second_name() {
        let (_dir, store) = store();

        let mut set = files("one");
        set.insert(
            PathBuf::from("./node.toml"),
            (b"# a second name\n".to_vec(), Scope::Local),
        );
        let error = store
            .stage(1, None, &set, Vec::new())
            .expect_err("./node.toml is a second name for node.toml");
        assert!(error.to_string().contains("`.` component"), "{error}");
        assert!(!store.directory(1).exists());

        // The inner one is the same key, so the set holds one entry for it.
        let mut set = files("one");
        set.insert(
            PathBuf::from("zones/zone.toml"),
            (b"# first\n".to_vec(), Scope::Shared),
        );
        set.insert(
            PathBuf::from("zones/./zone.toml"),
            (b"# second\n".to_vec(), Scope::Shared),
        );
        assert_eq!(set.len(), 3, "an inner dot made a second key");

        let staged = store.stage(1, None, &set, Vec::new()).unwrap();
        assert_eq!(staged.generation().manifest.len(), 3);
    }

    /// A rollback runs the same check as everything else, so a damaged or empty
    /// generation cannot be restored. Nothing else covers that call.
    #[test]
    fn a_rollback_will_not_restore_a_generation_that_holds_nothing() {
        let (_dir, store) = store();
        let recorded = make(&store, 2);

        let empty = ConfigGeneration {
            manifest: Vec::new(),
            ..recorded[0].clone()
        };
        let error = store
            .rollback(3, &recorded[1], &empty)
            .expect_err("nothing is not a file set");
        // The message from `check`, not the one `stage` would give for the empty
        // set it was handed. Both say "no files", so asserting that alone would
        // pass whether or not the rollback ran the check at all.
        assert!(
            error
                .to_string()
                .contains("was recorded as holding no files"),
            "refused somewhere other than the check: {error}"
        );
        assert!(!store.directory(3).exists());
    }

    /// A generation is the whole file set, and a file set is not nothing.
    /// Staging one from nothing would produce something `check` refuses, so it
    /// could never be activated or recovered.
    #[test]
    fn a_generation_cannot_be_staged_from_nothing() {
        let (_dir, store) = store();
        let error = store
            .stage(1, None, &FileSet::new(), Vec::new())
            .expect_err("nothing is not a file set");
        assert!(error.to_string().contains("no files"), "{error}");
        assert!(store.revisions().is_empty());
    }

    /// A `.` in a path is refused, because `./node.toml` and `node.toml` are
    /// two keys in a file set and one file on disk.
    #[test]
    fn two_names_for_one_file_are_refused() {
        let (_dir, store) = store();
        let mut set = files("one");
        set.insert(
            PathBuf::from("./node.toml"),
            (b"# a second name\n".to_vec(), Scope::Local),
        );

        let error = store
            .stage(1, None, &set, Vec::new())
            .expect_err("two names for one file");
        assert!(error.to_string().contains("`.` component"), "{error}");
        assert!(!store.directory(1).exists());
    }

    /// Deletions are recorded, because an absent file is otherwise the same as
    /// one that failed to copy.
    #[test]
    fn a_generation_records_what_the_parent_had_and_it_does_not() {
        let (_dir, store) = store();
        make(&store, 1);

        let gone = vec![PathBuf::from("zones/old.example/zone.toml")];
        let staged = store
            .stage(2, Some(1), &files("two"), gone.clone())
            .unwrap();
        assert_eq!(staged.generation().deletions, gone);
        assert_eq!(staged.generation().parent_revision, Some(1));
    }
}
