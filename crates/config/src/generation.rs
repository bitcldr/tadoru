//! Configuration as numbered, durable generations.
//!
//! A change is one event or it is nothing. The whole file set is written into a
//! new directory and flushed, and then one pointer moves. A reader sees the old
//! set or the new one, and a crash anywhere before the pointer moves leaves a
//! directory that nothing names.
//!
//! That is also what lets the cache key carry a generation number: an
//! entry made under an older configuration is stale by definition, so a lookup
//! misses instead of the cache being walked for entries to throw away.

pub mod marks;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use dns_proto::Serial;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::atomic;
use crate::error::ConfigError;
use zone_store::journal::exactly;
pub use zone_store::journal::{JournalMark, ZoneMarks};

/// The directory under the state root that holds every generation.
pub const DIRECTORY: &str = "generations";

/// The file naming the active revision.
const POINTER: &str = "current";

/// The prefix a directory gets while it is being written.
///
/// A staged directory is renamed into place, so a name that cannot be a
/// revision marks the ones that were interrupted. The next start deletes them.
/// A generation that never ran is renamed to `.staging.discard.<revision>` before
/// it is deleted ([`Generations::discard`]), so a deletion left half done is swept
/// the same way.
const STAGING_PREFIX: &str = ".staging.";

/// How many generations are kept, beyond the active one.
///
/// A generation is the whole file set: kilobytes without zones or list files,
/// and up to 256 MiB with them (`MAX_TOTAL_BYTES`). The stage links an unchanged
/// master file of a zone or list file to the one of the generation before it, so
/// the kept generations share a zone or a list that did not change. Keeping all
/// of them is unbounded growth in a directory nobody looks at.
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

/// Whether the process opening the store owns the state root.
///
/// Two answers, because two kinds of process open this store. The owner holds the state
/// root's lock, and it can say a `.staging.` directory is nobody's work. A reader runs
/// beside a server that owns it, where the same directory can be a change being written
/// this moment. Found by a test that ran a change and a backup together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ownership {
    /// Holds the state root's lock, so tidying up is its job.
    Owner,
    /// Reads beside a server that holds the lock, and changes nothing it finds.
    Reader,
}

/// One file in a generation, with what it takes to know it is intact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// Relative to the generation's directory, so a generation can be moved.
    pub path: PathBuf,
    pub bytes: u64,
    /// SHA-256 of the contents.
    ///
    /// BLAKE3 is not used here: crypto primitives come from ring and RustCrypto only, and the
    /// reference BLAKE3 crate is neither. The job here is noticing a file that a full disk
    /// truncated, which any modern hash does, and these files are kilobytes, so the speed BLAKE3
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
    /// Where the journal of each zone that has one stood when this generation was made.
    /// A generation written before
    /// journals existed reads with none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub journals: Vec<ZoneMarks>,
    /// The ids of the zones whose journal this generation cannot mark, for example a zone that the
    /// parent marked, after a rollback. A later generation does not mark them either,
    /// until a checkpoint, a thaw, a lost, cut or remade journal, or a rollback or a restore that
    /// records its own marks, binds the journal to the files again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmarked: Vec<String>,
    /// The thaw of each zone that this generation thaws.
    /// Activating the generation commits the thaw, and the thaw transaction is appended after it,
    /// so a start that finds the journal without it appends it from this. A generation written
    /// before thaws existed reads with none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub thaws: Vec<ThawRecord>,
    /// Each serial that this generation moved past the serial witness in the text of a
    /// `records.zone`. A generation written
    /// before the witness reads with none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub moves: Vec<MoveRecord>,
    /// 16 random bytes of this record alone, which the entity tag of a read of the configuration
    /// names. A restore rolls the count of revisions back, so a revision number can come
    /// again for other files, and its record then has another nonce. A record that an older build
    /// wrote has none, and the tag names it by the digest of its bytes instead
    /// ([`ConfigGeneration::identity`]). The version of the records of a zone names no nonce: it
    /// names the files and the journal of the zone. A value that is not 16 bytes does
    /// not read, so no record carries an empty or a short one.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "exactly_sixteen"
    )]
    pub nonce: Option<[u8; 16]>,
}

/// The thaw of one zone that a generation commits: every field of its journal transaction, so the
/// transaction can be made again with the same checksum (`Transaction::thaw`). Its sequence is the
/// freeze plus one, and both its serials are the serial of the freeze and the serial of the edited
/// file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThawRecord {
    /// The id of the zone, as its directory is named.
    pub zone: String,
    pub sequence: u64,
    /// The serial of the freeze.
    #[serde(with = "crate::serial_number")]
    pub serial_before: Serial,
    /// The serial of the edited file.
    #[serde(with = "crate::serial_number")]
    pub serial_after: Serial,
    /// Seconds since 1970 in UTC.
    pub time: u64,
    /// The first 16 octets of the `blake3` digest of the id of the thaw command, read at its
    /// length ([`exactly`]).
    #[serde(deserialize_with = "exactly")]
    pub command: [u8; 16],
    /// The SHA-256 digest of the text of `records.zone` that `--serial-bump` replaced, as the
    /// thaw read it from the configuration root. `None` where the thaw moved no serial. The
    /// projection of this generation takes a `records.zone` in the root with this digest as the
    /// text of this server, and writes the bumped text over it with no copy, so neither a crash
    /// before the projection nor the projection itself keeps the edit at its old serial.
    /// It is no field of the journal transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bumped_from: Option<[u8; 32]>,
}

/// A serial that a generation moved past the serial witness in the text of the `records.zone` of
/// one zone. The projection of the generation takes a
/// `records.zone` in the root with the digest `replaced` as the text of this server, and writes the
/// moved text over it with no copy, as it does for the text that a bumped thaw replaced. So a crash
/// before the projection does not leave the edit at its old serial to be read as a new edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveRecord {
    /// The id of the zone, as its directory is named.
    pub zone: String,
    /// The serial of the text that the move replaced.
    #[serde(with = "crate::serial_number")]
    pub serial_before: Serial,
    /// The serial that the generation serves.
    #[serde(with = "crate::serial_number")]
    pub serial_after: Serial,
    /// The SHA-256 digest of the text of `records.zone` that the move replaced, read at its length
    /// ([`exactly`]).
    #[serde(deserialize_with = "exactly")]
    pub replaced: [u8; 32],
}

impl ThawRecord {
    /// The thaw transaction of this record.
    pub fn transaction(&self) -> zone::journal::Transaction {
        zone::journal::Transaction::thaw(
            self.sequence,
            self.serial_before,
            self.serial_after,
            self.time,
            self.command,
        )
    }

    /// The mark of the thaw in journal `journal`: its sequence and the checksum of its frame. A
    /// thaw holds no record, so its frame always writes.
    pub fn mark(&self, journal: [u8; 16]) -> Result<JournalMark, zone::journal::JournalError> {
        let checksum = self.transaction().write(&mut Vec::new())?;
        Ok(JournalMark {
            journal,
            sequence: self.sequence,
            checksum,
        })
    }
}

/// The marks a new generation records: the marks of each zone it can mark, and the zones whose
/// journal it cannot mark ([`marks::marks`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Marks {
    pub zones: Vec<ZoneMarks>,
    pub unmarked: Vec<String>,
    /// The thaws that the generation commits ([`ConfigGeneration::thaws`]).
    pub thaws: Vec<ThawRecord>,
    /// The serials that the generation moved in its texts ([`ConfigGeneration::moves`]).
    pub moves: Vec<MoveRecord>,
}

/// A nonce as the record holds it: exactly 16 bytes ([`exactly`]).
fn exactly_sixteen<'de, D: serde::Deserializer<'de>>(
    reader: D,
) -> Result<Option<[u8; 16]>, D::Error> {
    exactly::<D, 16>(reader).map(Some)
}

/// A new nonce of a generation record: 16 random bytes.
fn new_nonce() -> [u8; 16] {
    rand::random()
}

impl ConfigGeneration {
    /// What names this record, `stored` as its bytes in the ledger: a digest of its nonce, or for
    /// a record with none, a digest of `stored`. A record with no nonce is one that an older build
    /// wrote, before an upgrade or after a downgrade. Its stored bytes hold its revision, its
    /// parent, the path and the digest of every file and the marks of the journals, and no code
    /// writes a stored record again. So two such records with one identity hold the same files
    /// under the same revision, from the same journal places. Review found the argument of the
    /// time of an upgrade, which a downgrade breaks.
    pub fn identity(&self, stored: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        match &self.nonce {
            Some(nonce) => {
                hasher.update(b"tadoru/record/nonce");
                hasher.update(nonce);
            }
            None => {
                hasher.update(b"tadoru/record/bytes");
                hasher.update(stored);
            }
        }
        hasher.finalize().into()
    }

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

/// The SHA-256 digest of each file of a set, by its path, as a manifest holds it.
pub type Digests = BTreeMap<PathBuf, [u8; 32]>;

#[cfg(test)]
thread_local! {
    /// Set by a test so that the metadata of each revision at or below it does not read in a
    /// strict listing of the revisions of this thread, as an entry that the disk cannot read.
    pub(crate) static FAIL_LISTING: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    /// Set by a test so that a listing of this thread deletes the directory of this revision after
    /// it read its name and before it reads its metadata, as a prune that runs beside it does.
    pub(crate) static VANISH_LISTING: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    /// Set by a test so that a listing of this thread deletes the whole store when it reaches the
    /// name of this revision, after the store was opened.
    pub(crate) static VANISH_STORE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// A hook that a test runs with the revision that a pointer is about to name.
#[cfg(test)]
pub(crate) type PointerHook = Box<dyn FnMut(u64)>;

#[cfg(test)]
thread_local! {
    /// Run by an activate of this thread right before the rename of the pointer, with the revision
    /// that it points at, so a test reads what is on the disk before the flip.
    pub(crate) static BEFORE_POINTER: std::cell::RefCell<Option<PointerHook>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
thread_local! {
    /// Set, the next [`Generations::discard`] of this thread fails before it renames anything.
    pub(crate) static FAIL_DISCARD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Set, the next [`Generations::discard`] of this thread fails at the deletion, after the
    /// rename and the flush.
    pub(crate) static FAIL_DISCARD_REMOVAL: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// A listing hook of this thread, set while this lives and cleared when it drops, a panic included,
/// so a test that fails cannot leave the hook to the next test of the thread.
#[cfg(test)]
pub(crate) struct ListingHook(&'static std::thread::LocalKey<std::cell::Cell<Option<u64>>>);

#[cfg(test)]
impl ListingHook {
    pub(crate) fn set(
        hook: &'static std::thread::LocalKey<std::cell::Cell<Option<u64>>>,
        revision: u64,
    ) -> Self {
        hook.with(|cell| cell.set(Some(revision)));
        Self(hook)
    }
}

#[cfg(test)]
impl Drop for ListingHook {
    fn drop(&mut self) {
        self.0.with(|cell| cell.set(None));
    }
}

/// What a listing does with an entry that is gone between the read of the directory and the read
/// of its metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Vanished {
    /// It fails the listing: the journal prune runs under the lock that the prune of generations
    /// takes, so an entry that goes then is not a prune.
    Fails,
    /// It is not kept: a reader lists outside that lock, and a prune can delete the entry then.
    Absent,
}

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

    /// Make the directory, and sweep what a previous run left half-written.
    ///
    /// A reader does neither. A staging directory a running server is writing right now
    /// looks exactly like one an interrupted run left behind, so a process that does not
    /// own the root must not delete either. Making the directory and setting its mode are
    /// the owner's as well: a reader has nothing to read from a store that is not there,
    /// and the mode of the owner's directory is the owner's business. Found by a test that
    /// ran a change and a backup together, and by review of the first fix for it.
    pub fn prepare(&self, ownership: Ownership) -> Result<(), ConfigError> {
        if ownership == Ownership::Reader {
            return Ok(());
        }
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
    /// database, which is more than `tadoru config show` should do.
    /// Found by review.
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
    /// `revision` is supplied rather than allocated here. The number is kept in `control.sqlite`,
    /// inside the transaction that records the command that caused the change, so that two writers
    /// cannot get the same one. Counting the directories instead would give a number that goes
    /// backwards after a restore, so this takes the number from whoever allocated it.
    pub fn stage(
        &self,
        revision: u64,
        parent: Option<u64>,
        files: &FileSet,
        deletions: Vec<PathBuf>,
    ) -> Result<Staged, ConfigError> {
        self.stage_with_marks(revision, parent, files, deletions, Marks::default())
    }

    /// The same as [`Generations::stage`], with the marks of the journals of the zones, which the
    /// command applier reads when it makes a generation ([`marks::marks`]).
    pub fn stage_with_marks(
        &self,
        revision: u64,
        parent: Option<u64>,
        files: &FileSet,
        deletions: Vec<PathBuf>,
        marks: Marks,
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
        let parent_directory = parent.map(|revision| self.directory(revision));
        let staged = self
            .write_all(&staging, files, parent_directory.as_deref())
            .and_then(|manifest| {
                let generation = ConfigGeneration {
                    revision,
                    parent_revision: parent,
                    manifest,
                    deletions,
                    journals: marks.zones,
                    unmarked: marks.unmarked,
                    thaws: marks.thaws,
                    moves: marks.moves,
                    nonce: Some(new_nonce()),
                };
                // Read back what was written. A full disk truncates without
                // saying so, and a generation checked only at startup is one
                // found to be broken at the worst moment.
                verify(&staging, &generation)?;
                // The record itself, before the rename, so a record that the ledger cannot hold
                // leaves no revision behind. The judgment of a command checked its bound already;
                // this holds every other stage, a test's too.
                admit_record(&self.root, generation.to_bytes()?.len())?;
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
        // Read again through held directories, each file to its recorded length and held to its
        // recorded hash, because the check above read the files once and they can change before
        // this reads them. A read by the path followed a link swapped in since and waited on a
        // pipe. Found by review of the walk through held directories.
        for entry in &restoring.manifest {
            let path = directory.join(&entry.path);
            let contents = crate::walk::read_below(&directory, &entry.path, entry.bytes).map_err(
                |refused| match refused {
                    crate::walk::Refused::TooLarge { path, limit } => ConfigError::invalid(
                        &path,
                        "generation",
                        format!("is longer than the {limit} bytes the generation says"),
                    ),
                    other => other.into_config("generation"),
                },
            )?;
            if digest_of(&contents) != entry.digest {
                return Err(ConfigError::invalid(
                    &path,
                    "generation",
                    "does not match the hash the generation recorded",
                ));
            }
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
    /// This is how a command left staged by the last run is finished. `stage` refuses
    /// a revision that already exists, so without this what was staged could be
    /// recorded and never activated. Found by review.
    pub fn reopen(&self, generation: &ConfigGeneration) -> Result<Staged, ConfigError> {
        self.check(generation)?;
        Ok(Staged {
            generation: generation.clone(),
            directory: self.directory(generation.revision),
            store: self.root.clone(),
        })
    }

    /// Write every file of the set under `staging`, and say what was written.
    ///
    /// A master file of a zone or a list file that `parent`, the directory of the generation this
    /// one follows, holds with the same bytes is a hard link to that file rather than a copy.
    /// A file of a generation is never written after
    /// its stage, so the link shares nothing that changes, and a change to `server.toml` no longer
    /// copies a zone or a list of 16 MiB. Every other file is a copy, as
    /// [`links_between_generations`] says why.
    fn write_all(
        &self,
        staging: &Path,
        files: &FileSet,
        parent: Option<&Path>,
    ) -> Result<Vec<FileEntry>, ConfigError> {
        // Every path first, before anything is written. A set with one bad path
        // in it writes nothing at all, rather than half of itself.
        for path in files.keys() {
            stays_inside(path)?;
        }

        let mut manifest = Vec::with_capacity(files.len());
        let mut directories = Vec::new();
        for (path, (contents, scope)) in files {
            let target = staging.join(path);
            if let Some(directory) = target.parent()
                && directory != staging
            {
                // Every level, not only the deepest. `zones/example-test` needs
                // `zones` flushed too, or a power failure can lose the entry
                // that names it. Found by review.
                directories.extend(make_directory(staging, directory)?);
            }
            let linked = links_between_generations(path)
                && parent.is_some_and(|parent| link_unchanged(parent, path, &target, contents));
            if !linked {
                write_and_flush(&target, contents)?;
            }
            manifest.push(entry_of(path, contents, *scope));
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
        #[cfg(test)]
        BEFORE_POINTER.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(revision);
            }
        });
        atomic::write(
            &self.root.join(POINTER),
            &format!("{revision}\n"),
            crate::CONFIG_FILE_MODE,
        )?;
        Ok(revision)
    }

    /// Delete the directory of `revision`, a generation that was staged and never ran, so that
    /// nothing can finish or restore it. The caller knows that its pointer never moved: an
    /// [`Generations::activate`] that fails, fails before the rename of the pointer. A pointer that
    /// names `revision` is refused all the same, and the directory stays. A directory that is not
    /// there is not an error.
    ///
    /// The directory is first renamed to a name under [`STAGING_PREFIX`], which no reader takes as
    /// a revision, and the store is flushed, so the rename survives a power failure. Only then is
    /// the tree deleted. A deletion that a crash or an error leaves half done leaves no part of the
    /// generation under its own name: the next start of the owner deletes it with every other
    /// entry under that prefix. A deletion straight from the name of the revision could leave part
    /// of the tree there after a power failure, and the next start could then finish the change.
    /// Found by review.
    pub(crate) fn discard(&self, revision: u64) -> Result<(), ConfigError> {
        let path = self.directory(revision);
        if matches!(self.current(), Ok(Some(running)) if running == revision) {
            return Err(ConfigError::invalid(
                &path,
                "generation",
                "is the one that the pointer names, so it is not deleted",
            ));
        }
        let aside = self
            .root
            .join(format!("{STAGING_PREFIX}discard.{revision}"));
        // One that an earlier run left, so the rename finds the name free.
        let _ = std::fs::remove_dir_all(&aside);
        #[cfg(test)]
        if FAIL_DISCARD.with(|fail| fail.replace(false)) {
            return Err(ConfigError::unwritable(
                &path,
                &std::io::Error::other("the rename fails, for a test"),
            ));
        }
        match std::fs::rename(&path, &aside) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(ConfigError::unwritable(&path, &error)),
        }
        flush_directory(&self.root).map_err(|_| {
            ConfigError::unwritable(
                &path,
                &std::io::Error::other(
                    "was moved aside, and the store could not be flushed, so a power failure can \
                     bring it back",
                ),
            )
        })?;
        #[cfg(test)]
        let removed = if FAIL_DISCARD_REMOVAL.with(|fail| fail.replace(false)) {
            Err(std::io::Error::other("the deletion fails, for a test"))
        } else {
            std::fs::remove_dir_all(&aside)
        };
        #[cfg(not(test))]
        let removed = std::fs::remove_dir_all(&aside);
        if let Err(error) = removed {
            tracing::warn!(
                directory = %aside.display(),
                %error,
                "could not delete a generation that never ran. It is moved aside, so nothing \
                 reads it, and the next start deletes it"
            );
        }
        Ok(())
    }

    /// Read a generation back from disk and check every file against it.
    pub fn verify(&self, generation: &ConfigGeneration) -> Result<(), ConfigError> {
        self.check(generation)
    }

    /// Everything that has to be true before a generation on disk is usable.
    ///
    /// One function, so a start, a command and `reopen` cannot disagree about what
    /// "intact" means. An earlier version checked the files alone in one place, which
    /// accepted an empty manifest and a missing directory, and refused them in
    /// another. Found by review.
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

    /// Whether an entry named like a revision is in the store, its kind aside. A store that cannot
    /// be listed is an error, not an empty store, whatever the cause: a listing that fails, a link
    /// to nothing, or a store that is not there. `prepare` makes the store when the owner opens
    /// it, so a store that is not there after that is a loss. The start and the recovery read a
    /// missing pointer as a first boot only where this is `false`, and `revisions` takes a failed
    /// listing as no revision. Review found a link to nothing above the store read as no store.
    pub fn holds_revision(&self) -> Result<bool, ConfigError> {
        let entries = std::fs::read_dir(&self.root)
            .map_err(|error| ConfigError::unreadable(&self.root, &error))?;
        for entry in entries {
            let entry = entry.map_err(|error| ConfigError::unreadable(&self.root, &error))?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.parse::<u64>().is_ok())
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether every entry of the store named like a revision, as [`Generations::holds_revision`]
    /// reads a name, is a directory that [`Generations::revisions_strict`] lists: no file, no
    /// link, and no name such as `01`. `false` where the store or an entry cannot be read.
    pub fn holds_only_revision_directories(&self) -> bool {
        let (Ok(entries), Ok(listed)) = (std::fs::read_dir(&self.root), self.revisions_strict())
        else {
            return false;
        };
        let mut named = 0usize;
        for entry in entries {
            let Ok(entry) = entry else {
                return false;
            };
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.parse::<u64>().is_ok())
            {
                named += 1;
            }
        }
        // The list is a part of the named entries, so the same count is the same set.
        named == listed.len()
    }

    /// Every revision on disk, smallest first, as [`Generations::revisions`] gives them, or the
    /// error where the store, an entry of it, or the metadata of a name like a revision does not
    /// read. For the prune of a journal, which keeps what every revision on the disk needs, so a
    /// revision that it cannot see deletes nothing. Review found the errors of the listing passed
    /// over, and the floor of the revision behind them lost with them.
    pub fn revisions_strict(&self) -> Result<Vec<u64>, ConfigError> {
        match std::fs::read_dir(&self.root) {
            Ok(entries) => self.revisions_in(entries, Vanished::Fails),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(ConfigError::unreadable(&self.root, &error)),
        }
    }

    /// Every revision on disk, smallest first, as [`Generations::revisions_strict`] gives them, or
    /// the error where the store is not there as well. For the revisions that a rollback can reach:
    /// `prepare` makes the store when the owner opens it,
    /// so a store that is not there is a loss, and it must not read as "nothing kept". It reads
    /// outside the lock of the applier, so an entry that a prune deletes between the read of the
    /// directory and the read of its metadata is not kept, and not an error.
    pub fn try_revisions(&self) -> Result<Vec<u64>, ConfigError> {
        let entries = std::fs::read_dir(&self.root)
            .map_err(|error| ConfigError::unreadable(&self.root, &error))?;
        self.revisions_in(entries, Vanished::Absent)
    }

    /// The revisions of a listing of the store, smallest first, or the first error of an entry or
    /// of the metadata of a name like a revision. `vanished` says what an entry that is gone by
    /// the read of its metadata is.
    fn revisions_in(
        &self,
        entries: std::fs::ReadDir,
        vanished: Vanished,
    ) -> Result<Vec<u64>, ConfigError> {
        let unreadable = |error: &std::io::Error| ConfigError::unreadable(&self.root, error);
        let mut revisions = Vec::new();
        let mut skipped = false;
        for entry in entries {
            let entry = entry.map_err(|error| unreadable(&error))?;
            let name = entry.file_name();
            let Some(revision) = name
                .to_str()
                .and_then(|name| name.parse::<u64>().ok().filter(|r| r.to_string() == name))
            else {
                continue;
            };
            #[cfg(test)]
            let fails = FAIL_LISTING
                .with(std::cell::Cell::get)
                .is_some_and(|at| revision <= at);
            #[cfg(not(test))]
            let fails = false;
            #[cfg(test)]
            if VANISH_LISTING.with(std::cell::Cell::get) == Some(revision) {
                let _ = std::fs::remove_dir_all(entry.path());
            }
            #[cfg(test)]
            if VANISH_STORE.with(std::cell::Cell::get) == Some(revision) {
                let _ = std::fs::remove_dir_all(&self.root);
            }
            let meta = if fails {
                Err(std::io::Error::other(
                    "an entry that does not read, for a test",
                ))
            } else {
                std::fs::symlink_metadata(entry.path())
            };
            let meta = match meta {
                Err(error)
                    if vanished == Vanished::Absent
                        && error.kind() == std::io::ErrorKind::NotFound =>
                {
                    skipped = true;
                    continue;
                }
                meta => meta.map_err(|error| unreadable(&error))?,
            };
            if meta.is_dir() {
                revisions.push(revision);
            }
        }
        // An entry that went is a prune only where the store is still there. A store that went
        // during the walk makes every later entry vanish, and the list would be short of them.
        if skipped {
            let store =
                std::fs::symlink_metadata(&self.root).map_err(|error| unreadable(&error))?;
            if !store.is_dir() {
                return Err(unreadable(&std::io::Error::other(
                    "the store stopped being a directory while it was listed",
                )));
            }
        }
        revisions.sort_unstable();
        Ok(revisions)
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

    /// Delete all but the newest [`KEEP`], the active one, and `ancestors`.
    ///
    /// Three rules, because each one protects what the others do not.
    ///
    /// The count bounds the directory. The active generation survives however
    /// old it is, because staging does not activate, so the pointer can name a
    /// revision far below the newest, and pruning by number alone would delete
    /// what is running.
    ///
    /// `ancestors` are revisions the active generation was built from, and only
    /// the caller knows them. A parent is in the **record** of a generation,
    /// which the command log holds, and this store holds directories. Without
    /// them the count counted every number a change took, including the numbers
    /// of the changes that were refused, so ten refusals pushed every revision
    /// the server had run past the cutoff and a rollback could reach none of
    /// them. Found by review.
    ///
    /// A revision named here that is not on disk costs nothing, so the caller
    /// walks the chain without checking the directories.
    pub fn prune(&self, ancestors: &BTreeSet<u64>) -> Result<(), ConfigError> {
        // Not `unwrap_or(None)`. A pointer that cannot be read means the active
        // revision is unknown, and pruning without knowing it can delete what is
        // running. Found by review.
        let active = self.current()?;
        let revisions = self.revisions();
        let Some(cutoff) = revisions.len().checked_sub(KEEP) else {
            return Ok(());
        };

        for revision in &revisions[..cutoff] {
            if Some(*revision) == active || ancestors.contains(revision) {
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

/// Check every file in a generation against its manifest.
///
/// One walk of the directory, the walk the loader uses, through held directories with no link
/// followed at any step. Each file it reads is held to its entry as it is read: the length, then
/// the hash, because a file that is the right length and the wrong content is the failure that
/// matters. So what is checked is what was read, once. A check of each entry first and a walk of
/// the names after it read two snapshots, and a directory replaced between them by one with the
/// same names and other bytes passed both. Found by review of the walk through held directories.
fn verify(directory: &Path, generation: &ConfigGeneration) -> Result<(), ConfigError> {
    // One entry for each path. A map of them took the last of two entries for one path, so a
    // wrong entry followed by a right one verified. Found by review of the walk through held
    // directories.
    let mut recorded: BTreeMap<&Path, (usize, &FileEntry)> = BTreeMap::new();
    for (index, entry) in generation.manifest.iter().enumerate() {
        if recorded
            .insert(entry.path.as_path(), (index, entry))
            .is_some()
        {
            return Err(ConfigError::invalid(
                &directory.join(&entry.path),
                "generation",
                "is recorded twice in what was recorded for the generation",
            ));
        }
    }
    let into = |refused: crate::walk::Refused| match refused {
        crate::walk::Refused::TooLarge { path, limit } => ConfigError::invalid(
            &path,
            "generation",
            format!("is longer than the {limit} bytes the generation says"),
        ),
        other => other.into_config("generation"),
    };
    // The entries under a name that the walk skips, which an older build recorded.
    // The walk never reads them, so their directories are held, and
    // their times taken, before the walk, and each is read from its held directory after it. The
    // times of those directories and of the root are looked at once all is read, so a file
    // renamed over another in them between the walk and these reads stops the check: the bytes
    // it holds must have stood together. Found by review of the walk through held directories.
    let top = crate::walk::Directory::root(directory).map_err(into)?;
    drop(top.names().map_err(into)?);
    let mut skipped = Vec::new();
    for entry in generation
        .manifest
        .iter()
        .filter(|entry| crate::watcher::skipped(&entry.path).is_some())
    {
        match crate::walk::parent_of(directory, &entry.path) {
            Ok((held, name)) => {
                drop(held.names().map_err(into)?);
                skipped.push((held, name, entry));
            }
            Err(crate::walk::Refused::Missing(_)) => {}
            Err(refused) => return Err(into(refused)),
        }
    }
    let mut seen = BTreeSet::new();
    let mut wrong: Option<(usize, ConfigError)> = None;
    // A file the manifest does not name. In order, as the set had them, so the refusal names the
    // lowest path rather than the first the directory happened to list. Review found the order
    // lost. Checking only the entries said nothing about a file somebody added, while what the
    // server loads is the whole directory, so an extra file makes it a set nobody recorded.
    let mut extra = BTreeSet::new();
    // The names alone are kept, one file held at a time, so the check of a generation at
    // `MAX_TOTAL_BYTES` does not hold the generation whole.
    crate::command::walk_set(directory, |path, contents, _| {
        let Some(&(index, entry)) = recorded.get(path.as_path()) else {
            extra.insert(path);
            return Ok(());
        };
        let at = directory.join(&path);
        let problem = if contents.len() as u64 != entry.bytes {
            Some(format!(
                "is {} bytes and the generation says {}",
                contents.len(),
                entry.bytes
            ))
        } else if digest_of(&contents) != entry.digest {
            Some(String::from(
                "does not match the hash the generation recorded",
            ))
        } else {
            None
        };
        // The first entry of the manifest that is wrong, as the check entry by entry named it.
        if let Some(problem) = problem
            && wrong.as_ref().is_none_or(|(first, _)| index < *first)
        {
            wrong = Some((index, ConfigError::invalid(&at, "generation", problem)));
        }
        seen.insert(path);
        Ok(())
    })?;
    if let Some((_, error)) = wrong {
        return Err(error);
    }
    for (held, name, entry) in &skipped {
        let path = directory.join(&entry.path);
        let contents = held.read_file(name, entry.bytes).map_err(into)?;
        if contents.len() as u64 != entry.bytes {
            return Err(ConfigError::invalid(
                &path,
                "generation",
                format!(
                    "is {} bytes and the generation says {}",
                    contents.len(),
                    entry.bytes
                ),
            ));
        }
        if digest_of(&contents) != entry.digest {
            return Err(ConfigError::invalid(
                &path,
                "generation",
                "does not match the hash the generation recorded",
            ));
        }
        seen.insert(entry.path.clone());
    }
    for (held, _, _) in &skipped {
        held.still_listed().map_err(into)?;
    }
    top.still_listed().map_err(into)?;
    // An entry that nothing met is a file that is gone.
    if let Some(entry) = generation
        .manifest
        .iter()
        .find(|entry| !seen.contains(&entry.path))
    {
        return Err(ConfigError::invalid(
            &directory.join(&entry.path),
            "generation",
            "is in what was recorded for the generation and not in the generation",
        ));
    }
    if let Some(path) = extra.first() {
        return Err(ConfigError::invalid(
            &directory.join(path),
            "generation",
            "is in the generation and not in what was recorded for it",
        ));
    }
    Ok(())
}

/// Whether the stage links the file at `path` to the same file of the parent generation, rather
/// than copy it: a master file of a zone, or a list file under `blocklists/`, of any size.
///
/// A link makes one file of two generations, so a file damaged on the disk is damaged in every
/// kept generation that links it, and a rollback to one of those is refused as well. The master
/// files of zones are what made a stage costly: 200 zones and 16 MiB each, against a few
/// configuration files of 4 MiB at most. A list file holds 16 MiB too, and changes far less often
/// than the settings beside it, so ten kept generations hold one copy of a list that did not
/// change. So both share, and each configuration file stays a copy of its own, which a
/// rollback can reach where one is damaged. A bound by size was the first version, and review
/// found that nothing changes at any one size.
fn links_between_generations(path: &Path) -> bool {
    crate::zones::is_zone_file(path) || crate::is_list_file(path)
}

/// Make `target` a hard link to the file at `path` in `parent`, where that is a regular file that
/// holds `contents`.
///
/// `false` where it is not, or where the link cannot be made, such as on another filesystem, and
/// the caller then writes the file. The bytes are compared rather than the record of the parent,
/// so a parent file damaged on the disk is never linked: the copy is written fresh, and the
/// read-back of the stage checks every file either way.
fn link_unchanged(parent: &Path, path: &Path, target: &Path, contents: &[u8]) -> bool {
    // The directory of the parent and every level below it must be a plain directory, or the link
    // would reach a file outside the store, as `verify` refuses for a generation of its own. Each
    // level opens relative to the one before it with no link followed, and the file opens without
    // waiting on a pipe, so no swap between a look and the open is followed. The link names the
    // file again, so it is checked to be the file that was opened and read.
    let Ok((held, name)) = crate::walk::parent_of(parent, path) else {
        return false;
    };
    let Ok(file) = held.open_file(&name) else {
        return false;
    };
    let Ok(metadata) = file.metadata() else {
        return false;
    };
    if metadata.len() != contents.len() as u64
        || !as_a_copy_would_be(&metadata, target)
        || has_access_acl(&file)
        || target.parent().is_none_or(has_default_acl)
    {
        return false;
    }
    let source = parent.join(path);
    let Ok(read) = file.try_clone().map_err(|_| ()).and_then(|copy| {
        crate::walk::read_bounded(copy, &source, contents.len() as u64).map_err(|_| ())
    }) else {
        return false;
    };
    if read != contents {
        return false;
    }
    match held.link_to(&name, &file, target) {
        Ok(()) => true,
        // A store on a filesystem that takes no link copies every time, and this says why.
        Err(refused) => {
            tracing::debug!(path = %source.display(), "a copy rather than a link: {refused:?}");
            false
        }
    }
}

/// Whether a file has the mode that a copy gets, and the owner and group of the directory it would
/// be linked into, which this process made. A link shares the inode, so a file whose mode was
/// widened or whose owner changed after its stage is copied rather than linked. Review found a
/// widened mode carried into the next generation.
#[cfg(unix)]
fn as_a_copy_would_be(metadata: &std::fs::Metadata, target: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let Some(directory) = target
        .parent()
        .and_then(|directory| std::fs::symlink_metadata(directory).ok())
    else {
        return false;
    };
    metadata.mode() & 0o7777 == crate::CONFIG_FILE_MODE
        && metadata.uid() == directory.uid()
        && metadata.gid() == directory.gid()
}

/// Where there is no mode, as a copy elsewhere has none either.
#[cfg(not(unix))]
fn as_a_copy_would_be(_: &std::fs::Metadata, _: &Path) -> bool {
    true
}

/// Whether a file has an access ACL, on Linux, where it is an extended attribute. The mode bits
/// do not show its named entries, and a link would carry them into the next generation, where a
/// copy gets the ACL of its directory. So a file with one is copied. Review found the ACL carried
/// by a link.
fn has_access_acl(file: &std::fs::File) -> bool {
    has_acl_of(file, "system.posix_acl_access")
}

/// Whether a directory has a default ACL, which a file copied into it takes and a link does not.
/// So a link into such a directory would miss a grant that a copy gets, and the file is copied.
/// Review found the default ACL of a store set after the stage of the parent.
fn has_default_acl(directory: &Path) -> bool {
    has_acl(directory, "system.posix_acl_default")
}

/// Whether the open `file` holds the ACL attribute `name`. An error other than "no such attribute"
/// or "not supported here" counts as one, so a doubt is a copy.
#[cfg(target_os = "linux")]
fn has_acl_of(file: &std::fs::File, name: &str) -> bool {
    !matches!(
        rustix::fs::fgetxattr(file, name, &mut [0_u8; 0][..]),
        Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP)
    )
}

/// [`has_acl_of`] where the ACL is not read ([`has_acl`]).
#[cfg(not(target_os = "linux"))]
fn has_acl_of(_: &std::fs::File, _: &str) -> bool {
    false
}

/// Whether `path` holds the ACL attribute `name`, by the path, for a directory this process made.
#[cfg(target_os = "linux")]
fn has_acl(path: &Path, name: &str) -> bool {
    !matches!(
        rustix::fs::lgetxattr(path, name, &mut [0_u8; 0][..]),
        Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP)
    )
}

/// Elsewhere the store reads the mode alone. macOS has ACLs too, and they are not read here: the
/// server ships for Linux, and the other targets are for development.
#[cfg(not(target_os = "linux"))]
fn has_acl(_: &Path, _: &str) -> bool {
    false
}

pub(crate) fn digest_of(contents: &[u8]) -> [u8; 32] {
    Sha256::digest(contents).into()
}

/// The entry of one file in the manifest of a generation, as the stage records it.
fn entry_of(path: &Path, contents: &[u8], scope: Scope) -> FileEntry {
    FileEntry {
        path: path.to_path_buf(),
        bytes: contents.len() as u64,
        digest: digest_of(contents),
        scope,
    }
}

/// The manifest that a stage of `files` records, with no file written: for the bound of a record
/// before the stage ([`record_bound`]).
pub(crate) fn manifest_of(files: &FileSet) -> Vec<FileEntry> {
    files
        .iter()
        .map(|(path, (contents, scope))| entry_of(path, contents, *scope))
        .collect()
}

/// The size of the record that a stage of revision `revision` after `parent` writes, with every
/// field as the stage fills it but the nonce, which is random. The nonce is counted at `[255; 16]`,
/// which TOML writes at its longest, so the bound is never below the record and at most 32 bytes
/// above it. A dry run and a save judge a set by it alike.
///
/// # Errors
///
/// A record that TOML cannot write, such as one of a path that is not text.
pub(crate) fn record_bound(
    revision: u64,
    parent: Option<u64>,
    manifest: Vec<FileEntry>,
    deletions: &[PathBuf],
    marks: &Marks,
) -> Result<usize, ConfigError> {
    let record = ConfigGeneration {
        revision,
        parent_revision: parent,
        manifest,
        deletions: deletions.to_vec(),
        journals: marks.zones.clone(),
        unmarked: marks.unmarked.clone(),
        thaws: marks.thaws.clone(),
        moves: marks.moves.clone(),
        nonce: Some([u8::MAX; 16]),
    };
    record.to_bytes().map(|bytes| bytes.len())
}

/// Whether a record of `bytes` fits the column of the ledger that holds it
/// (`state::MAX_GENERATION_BYTES`). `store` is the directory of the generations, which the words
/// name. The ledger refuses a longer record too, but only after the stage, as a fault of the store
/// rather than of the set.
pub(crate) fn admit_record(store: &Path, bytes: usize) -> Result<(), ConfigError> {
    if bytes <= state::MAX_GENERATION_BYTES {
        return Ok(());
    }
    Err(ConfigError::invalid(
        store,
        "generation",
        format!(
            "would need a record of up to {bytes} bytes, and the ledger records {} for one \
             revision at most. Hold fewer files, or give the files that the server does not read \
             shorter paths",
            state::MAX_GENERATION_BYTES
        ),
    ))
}

/// A path a file set is allowed to name.
///
/// Relative, and going nowhere but down. A `FileSet` is data: it arrives from a
/// command, and later from a peer in a cluster. An entry called `../current`
/// would write over the pointer that decides what is running, and `../1/node.toml`
/// would rewrite a generation that is meant to be immutable. Both would still
/// verify afterwards, because the manifest would describe what was written.
/// Found by review.
pub(crate) fn stays_inside(path: &Path) -> Result<(), ConfigError> {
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

/// Make a directory and every level below `under`, each with mode 0750.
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

    /// Only a store listed whole is empty. An entry named like a revision, of any kind, counts.
    /// A store that is not there, a link to nothing, and a store that cannot be listed are errors.
    #[test]
    fn holds_revision_takes_only_a_store_listed_whole_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join(DIRECTORY);
        let generations = Generations::new(dir.path());
        assert!(generations.holds_revision().is_err());
        std::fs::create_dir_all(&store).unwrap();
        assert!(!generations.holds_revision().unwrap());
        std::fs::write(store.join("5"), b"").unwrap();
        assert!(generations.holds_revision().unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o300)).unwrap();
            // Running as root lists it anyway, and then this case proves nothing.
            if std::fs::read_dir(&store).is_err() {
                assert!(generations.holds_revision().is_err());
            }
            std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::remove_dir_all(&store).unwrap();
            std::os::unix::fs::symlink(dir.path().join("nowhere"), &store).unwrap();
            assert!(generations.holds_revision().is_err());
        }
    }

    /// A generation with the marks of its journals reads back with them, and one written before
    /// journals existed reads with none.
    #[test]
    fn a_generation_keeps_its_marks() {
        let mark = JournalMark {
            journal: [1; 16],
            sequence: 3,
            checksum: [2; 32],
        };
        let generation = ConfigGeneration {
            revision: 2,
            parent_revision: Some(1),
            manifest: Vec::new(),
            deletions: Vec::new(),
            journals: vec![ZoneMarks {
                zone: "home-arpa".into(),
                base: mark,
                head: JournalMark {
                    sequence: 5,
                    ..mark
                },
            }],
            unmarked: vec!["lab".into()],
            thaws: Vec::new(),
            moves: Vec::new(),
            nonce: None,
        };
        let bytes = generation.to_bytes().unwrap();
        assert_eq!(ConfigGeneration::from_bytes(&bytes).unwrap(), generation);
        let older = "revision = 1\nmanifest = []\ndeletions = []\n";
        let read = ConfigGeneration::from_bytes(older.as_bytes()).unwrap();
        assert!(read.journals.is_empty() && read.unmarked.is_empty());
    }

    /// The record of a generation with the marks of a journal, as the ledger stores it, is this
    /// TOML: the keys, the nesting of each mark under its zone, and each id and checksum as a list
    /// of octets. The stored bytes are compared as TOML values, so the order of the keys that the
    /// writer picks does not matter, and a renamed, moved or retyped key does. A record that an
    /// older build wrote in this form reads back as the same generation. Breaks: a field of a mark
    /// renamed; an id stored as a string.
    #[test]
    fn the_stored_record_of_marks_is_this_toml() {
        let generation = ConfigGeneration {
            revision: 2,
            parent_revision: Some(1),
            manifest: Vec::new(),
            deletions: Vec::new(),
            journals: vec![ZoneMarks {
                zone: "home-arpa".into(),
                base: JournalMark {
                    journal: [1; 16],
                    sequence: 3,
                    checksum: [2; 32],
                },
                head: JournalMark {
                    journal: [3; 16],
                    sequence: 5,
                    checksum: [4; 32],
                },
            }],
            unmarked: vec!["lab".into()],
            thaws: Vec::new(),
            moves: Vec::new(),
            nonce: None,
        };
        let fixture = "revision = 2\n\
                       parent_revision = 1\n\
                       manifest = []\n\
                       deletions = []\n\
                       unmarked = [\"lab\"]\n\
                       \n\
                       [[journals]]\n\
                       zone = \"home-arpa\"\n\
                       \n\
                       [journals.base]\n\
                       journal = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]\n\
                       sequence = 3\n\
                       checksum = [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]\n\
                       \n\
                       [journals.head]\n\
                       journal = [3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3]\n\
                       sequence = 5\n\
                       checksum = [4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4]\n";
        let stored = String::from_utf8(generation.to_bytes().unwrap()).unwrap();
        let value = |text: &str| text.parse::<toml::Table>().unwrap();
        assert_eq!(value(&stored), value(fixture), "{stored}");
        assert_eq!(
            ConfigGeneration::from_bytes(fixture.as_bytes()).unwrap(),
            generation
        );
    }

    /// An id of a journal of 15 or 17 octets, and a checksum of 31 or 33, does not read, so a
    /// mark never takes a part of a longer list, which a fixed array of serde would keep. Break:
    /// the reader of the length dropped from a field of the mark.
    #[test]
    fn a_mark_of_the_wrong_length_does_not_read() {
        let mark = JournalMark {
            journal: [7; 16],
            sequence: 1,
            checksum: [8; 32],
        };
        let generation = ConfigGeneration {
            revision: 2,
            parent_revision: Some(1),
            manifest: Vec::new(),
            deletions: Vec::new(),
            journals: vec![ZoneMarks {
                zone: "home-arpa".into(),
                base: mark,
                head: mark,
            }],
            unmarked: Vec::new(),
            thaws: Vec::new(),
            moves: Vec::new(),
            nonce: None,
        };
        let text = String::from_utf8(generation.to_bytes().unwrap()).unwrap();
        assert!(ConfigGeneration::from_bytes(text.as_bytes()).is_ok());
        for (octet, length, wrong) in [("7", 16, 15), ("7", 16, 17), ("8", 32, 31), ("8", 32, 33)] {
            let other = text.replace(
                &vec![octet; length].join(", "),
                &vec![octet; wrong].join(", "),
            );
            assert_ne!(other, text, "the test rewrote no field");
            assert!(
                ConfigGeneration::from_bytes(other.as_bytes()).is_err(),
                "{wrong} octets read"
            );
        }
    }

    /// A generation with the thaws it commits reads back with them, and one written before thaws
    /// existed reads with none. A generation with none writes no key for them.
    #[test]
    fn a_generation_keeps_its_thaws() {
        let thaw = ThawRecord {
            zone: "home-arpa".into(),
            sequence: 4,
            serial_before: Serial::new(7),
            serial_after: Serial::new(9),
            time: 1_700_000_000,
            command: [3; 16],
            bumped_from: None,
        };
        let generation = ConfigGeneration {
            revision: 2,
            parent_revision: Some(1),
            manifest: Vec::new(),
            deletions: Vec::new(),
            journals: Vec::new(),
            unmarked: Vec::new(),
            thaws: vec![thaw],
            moves: Vec::new(),
            nonce: None,
        };
        let bytes = generation.to_bytes().unwrap();
        assert_eq!(ConfigGeneration::from_bytes(&bytes).unwrap(), generation);
        let older = "revision = 1\nmanifest = []\ndeletions = []\n";
        assert!(
            ConfigGeneration::from_bytes(older.as_bytes())
                .unwrap()
                .thaws
                .is_empty()
        );
        let none = ConfigGeneration {
            thaws: Vec::new(),
            ..generation
        };
        let text = String::from_utf8(none.to_bytes().unwrap()).unwrap();
        assert!(!text.contains("thaws"), "{text}");
    }

    /// The serials of a thaw and of a move are plain numbers in the stored text, as they were
    /// before serials had a type, across the whole range of `u32`. Text written by hand in that
    /// form reads back to the same serials, and a serial past the range does not read.
    #[test]
    fn the_serials_of_a_generation_are_plain_numbers() {
        let generation = ConfigGeneration {
            revision: 2,
            parent_revision: Some(1),
            manifest: Vec::new(),
            deletions: Vec::new(),
            journals: Vec::new(),
            unmarked: Vec::new(),
            thaws: vec![ThawRecord {
                zone: "home-arpa".into(),
                sequence: 4,
                serial_before: Serial::new(0),
                serial_after: Serial::new(4_294_967_295),
                time: 1_700_000_000,
                command: [3; 16],
                bumped_from: None,
            }],
            moves: vec![MoveRecord {
                zone: "lab-test".into(),
                serial_before: Serial::new(2_147_483_648),
                serial_after: Serial::new(7),
                replaced: [5; 32],
            }],
            nonce: None,
        };
        let text = String::from_utf8(generation.to_bytes().unwrap()).unwrap();
        for line in [
            "serial_before = 0\n",
            "serial_after = 4294967295\n",
            "serial_before = 2147483648\n",
            "serial_after = 7\n",
        ] {
            assert!(text.contains(line), "{line:?} in {text}");
        }
        let by_hand = text
            .replace("serial_after = 4294967295\n", "serial_after = 12\n")
            .replace("serial_before = 2147483648\n", "serial_before = 1\n");
        let read = ConfigGeneration::from_bytes(by_hand.as_bytes()).unwrap();
        assert_eq!(
            (read.thaws[0].serial_before, read.thaws[0].serial_after),
            (Serial::new(0), Serial::new(12))
        );
        assert_eq!(
            (read.moves[0].serial_before, read.moves[0].serial_after),
            (Serial::new(1), Serial::new(7))
        );
        for past in ["serial_after = 4294967296\n", "serial_after = -1\n"] {
            let wrong = text.replace("serial_after = 4294967295\n", past);
            assert!(
                ConfigGeneration::from_bytes(wrong.as_bytes()).is_err(),
                "{past}"
            );
        }
    }

    /// A generation with the serials that it moved reads back with them, one written before the
    /// witness reads with none, and a digest of the replaced text that is not 32 octets does not
    /// read, a longer one included, which a fixed array of serde would cut short.
    #[test]
    fn a_generation_keeps_its_moves() {
        let generation = ConfigGeneration {
            revision: 2,
            parent_revision: Some(1),
            manifest: Vec::new(),
            deletions: Vec::new(),
            journals: Vec::new(),
            unmarked: Vec::new(),
            thaws: Vec::new(),
            moves: vec![MoveRecord {
                zone: "home-arpa".into(),
                serial_before: Serial::new(7),
                serial_after: Serial::new(8),
                replaced: [5; 32],
            }],
            nonce: None,
        };
        let bytes = generation.to_bytes().unwrap();
        assert_eq!(ConfigGeneration::from_bytes(&bytes).unwrap(), generation);
        let older = "revision = 1\nmanifest = []\ndeletions = []\n";
        assert!(
            ConfigGeneration::from_bytes(older.as_bytes())
                .unwrap()
                .moves
                .is_empty()
        );
        let text = String::from_utf8(bytes).unwrap();
        for octets in [31, 33] {
            let list = vec!["5"; octets].join(", ");
            let other = text.replace(&vec!["5"; 32].join(", "), &list);
            assert_ne!(other, text, "the test rewrote the digest");
            assert!(
                ConfigGeneration::from_bytes(other.as_bytes()).is_err(),
                "{octets} octets"
            );
        }
    }

    /// For many thaws, the record makes again the transaction that a journal reads back, with
    /// the checksum of its mark, and a record that differs in any field has another mark. So a
    /// mark of a thaw names one transaction, which the start can append again from the record.
    #[test]
    fn the_mark_of_a_thaw_names_its_transaction_alone() {
        // A small generator of its own, so each run tries the same cases.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let edges = [0, 1, u64::from(u32::MAX), u64::MAX / 2, u64::MAX - 1];
        for case in 0..400_u64 {
            let wide = |value: u64| {
                edges
                    .get(usize::try_from(value % 8).unwrap_or(0))
                    .copied()
                    .unwrap_or(value)
            };
            let sequence = wide(next()).clamp(1, u64::MAX / 2);
            let thaw = ThawRecord {
                zone: "home-arpa".into(),
                sequence,
                serial_before: Serial::new(u32::try_from(next() >> 32).unwrap_or(0)),
                serial_after: Serial::new(u32::try_from(next() >> 32).unwrap_or(0)),
                time: wide(next()),
                command: u128::from(next()).to_be_bytes(),
                bumped_from: None,
            };
            // An id of zeros names no journal.
            let journal = [u8::try_from(case % 251 + 1).unwrap_or(1); 16];
            let mark = thaw.mark(journal).unwrap();
            assert_eq!((mark.journal, mark.sequence), (journal, sequence));

            let mut bytes = Vec::new();
            zone::journal::Header {
                zone: zone::ZoneId::new("home-arpa").unwrap(),
                id: zone::journal::JournalId::new(journal),
                base: sequence - 1,
                base_checksum: [0; 32],
                replacement: None,
            }
            .write(&mut bytes);
            thaw.transaction().write(&mut bytes).unwrap();
            let reading = zone::journal::read(&bytes).unwrap();
            assert_eq!(
                reading.transactions,
                [(thaw.transaction(), mark.checksum)],
                "case {case}"
            );
            assert_eq!(reading.transactions[0].0.kind, zone::journal::Kind::Thaw);

            let others = [
                ThawRecord {
                    sequence: sequence + 1,
                    ..thaw.clone()
                },
                ThawRecord {
                    serial_before: thaw.serial_before.plus(1),
                    ..thaw.clone()
                },
                ThawRecord {
                    serial_after: thaw.serial_after.plus(1),
                    ..thaw.clone()
                },
                ThawRecord {
                    time: thaw.time.wrapping_add(1),
                    ..thaw.clone()
                },
                ThawRecord {
                    command: {
                        let mut command = thaw.command;
                        command[15] ^= 1;
                        command
                    },
                    ..thaw.clone()
                },
            ];
            for other in others {
                assert_ne!(
                    other.mark(journal).unwrap().checksum,
                    mark.checksum,
                    "case {case}: {other:?}"
                );
            }
        }
    }

    fn store() -> (tempfile::TempDir, Generations) {
        let dir = tempfile::tempdir().unwrap();
        let store = Generations::new(dir.path());
        store.prepare(Ownership::Owner).unwrap();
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

    /// The master file of a zone, beside the two files of [`files`] and a small file that never
    /// changes.
    fn with_zone(marker: &str, zone: &[u8]) -> FileSet {
        let mut set = files(marker);
        set.insert(PathBuf::from(ZONE), (zone.to_vec(), Scope::Shared));
        set.insert(
            PathBuf::from("blocking.toml"),
            (b"# the same in every revision\n".to_vec(), Scope::Shared),
        );
        set
    }

    const ZONE: &str = "zones/home-arpa/records.zone";

    /// The text of a master file, for the tests of the link. Any size links.
    fn zone_text() -> Vec<u8> {
        b"; a zone of the test\n".repeat(64)
    }

    /// The inode of a file, and how many names it has.
    #[cfg(unix)]
    fn inode(path: &Path) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = std::fs::symlink_metadata(path).unwrap();
        (metadata.ino(), metadata.nlink())
    }

    /// Stage revision `revision` of `set` on top of `parent`, and activate it.
    fn staged(store: &Generations, revision: u64, parent: Option<u64>, set: &FileSet) {
        let staged = store.stage(revision, parent, set, Vec::new()).unwrap();
        store.activate(staged).unwrap();
    }

    /// Whether a store links nothing here, by design: its directory gives each file an ACL. Said on
    /// standard error, so a test that stops for it is not silent.
    fn links_nothing(store: &Generations) -> bool {
        links_nothing_at(store, ZONE)
    }

    /// [`links_nothing`], read from the file at `path` of revision 1.
    fn links_nothing_at(store: &Generations, path: &str) -> bool {
        let gives_an_acl =
            has_access_acl(&std::fs::File::open(store.directory(1).join(path)).unwrap());
        if gives_an_acl {
            eprintln!("the temporary directory gives each file an ACL, so nothing links here");
        }
        gives_an_acl
    }

    /// Two generations that differ in `server.toml` share the master file of a zone, one file under
    /// two names. A configuration file that did not change either is a copy in each.
    #[cfg(unix)]
    #[test]
    fn an_unchanged_master_file_is_linked_and_another_file_copied() {
        let (_dir, store) = store();
        let zone = zone_text();
        staged(&store, 1, None, &with_zone("1", &zone));
        if links_nothing(&store) {
            return;
        }
        staged(&store, 2, Some(1), &with_zone("2", &zone));

        let (first, second) = (store.directory(1), store.directory(2));
        assert_eq!(
            inode(&first.join(ZONE)).0,
            inode(&second.join(ZONE)).0,
            "one file"
        );
        assert_eq!(inode(&second.join(ZONE)).1, 2, "under two names");
        assert_ne!(
            inode(&first.join("blocking.toml")).0,
            inode(&second.join("blocking.toml")).0,
            "a configuration file is a copy"
        );
    }

    /// A configuration file larger than any zone of the test is copied, because the rule is by
    /// kind and not by size, and a master file that changed is written new.
    #[cfg(unix)]
    #[test]
    fn a_configuration_file_or_a_changed_master_file_is_copied() {
        let (_dir, store) = store();
        let zone = zone_text();
        let mut large = with_zone("1", &zone);
        let list = vec![b'#'; 2 * 1024 * 1024];
        large.insert(
            PathBuf::from("blocking.toml"),
            (list.clone(), Scope::Shared),
        );
        staged(&store, 1, None, &large);
        large.insert(
            PathBuf::from("server.toml"),
            (b"# 2 shared\n".to_vec(), Scope::Shared),
        );
        staged(&store, 2, Some(1), &large);
        let list_file = store.directory(2).join("blocking.toml");
        assert_eq!(inode(&list_file).1, 1, "a large configuration file");

        let mut changed = zone.clone();
        changed[0] = b'#';
        staged(&store, 3, Some(2), &with_zone("3", &changed));
        assert_eq!(inode(&store.directory(3).join(ZONE)).1, 1, "a changed file");
    }

    const LIST: &str = "blocklists/ours.txt";

    /// The two files of [`files`] with a list file under `blocklists/`.
    fn with_list(marker: &str, list: &[u8]) -> FileSet {
        let mut set = files(marker);
        set.insert(PathBuf::from(LIST), (list.to_vec(), Scope::Shared));
        set
    }

    /// A list file is linked as a master file is: two generations that differ in
    /// `server.toml` share an unchanged list, one file under two names. A changed list is written
    /// new. A parent list damaged on the disk fails the link, and the list is a copy that verifies.
    #[cfg(unix)]
    #[test]
    fn an_unchanged_list_file_is_linked_and_a_changed_one_copied() {
        let (_dir, store) = store();
        let list = b"ads.example\n".repeat(64);
        staged(&store, 1, None, &with_list("1", &list));
        if links_nothing_at(&store, LIST) {
            return;
        }
        staged(&store, 2, Some(1), &with_list("2", &list));
        let (first, second) = (store.directory(1), store.directory(2));
        assert_eq!(
            inode(&first.join(LIST)).0,
            inode(&second.join(LIST)).0,
            "one file"
        );
        assert_eq!(inode(&second.join(LIST)).1, 2, "under two names");

        let mut changed = list.clone();
        changed[0] = b'#';
        staged(&store, 3, Some(2), &with_list("3", &changed));
        assert_eq!(inode(&store.directory(3).join(LIST)).1, 1, "a changed list");
        assert_eq!(
            inode(&second.join(LIST)).1,
            2,
            "the shared list stays shared"
        );

        let mut damaged = changed.clone();
        damaged[3] = b'!';
        std::fs::write(store.directory(3).join(LIST), &damaged).unwrap();
        let staged = store
            .stage(4, Some(3), &with_list("4", &changed), Vec::new())
            .unwrap();
        let generation = staged.generation().clone();
        store.activate(staged).unwrap();
        let copy = store.directory(4).join(LIST);
        assert_eq!(inode(&copy).1, 1, "a copy where the link fails");
        store.verify(&generation).unwrap();
        assert_eq!(std::fs::read(&copy).unwrap(), changed);
    }

    /// A list file outside `blocklists/` stays a copy of its own in each generation, as every
    /// other configuration file does: the link is by place, and the place is `blocklists/`.
    #[cfg(unix)]
    #[test]
    fn an_unchanged_list_file_at_another_place_is_copied() {
        let (_dir, store) = store();
        let list = b"ads.example\n".repeat(64);
        let with_other = |marker: &str| {
            let mut set = with_list(marker, &list);
            set.insert(
                PathBuf::from("lists/ours.txt"),
                (list.clone(), Scope::Shared),
            );
            set
        };
        staged(&store, 1, None, &with_other("1"));
        if links_nothing_at(&store, LIST) {
            return;
        }
        staged(&store, 2, Some(1), &with_other("2"));
        let other = Path::new("lists/ours.txt");
        assert_eq!(inode(&store.directory(2).join(other)).1, 1, "a copy");
        assert_ne!(
            inode(&store.directory(1).join(other)).0,
            inode(&store.directory(2).join(other)).0,
            "two files"
        );
        assert_eq!(
            inode(&store.directory(2).join(LIST)).1,
            2,
            "the list beside it links"
        );
    }

    /// A parent file damaged on the disk is never linked: the stage compares the bytes, writes the
    /// file fresh, and the new generation verifies.
    #[cfg(unix)]
    #[test]
    fn a_damaged_parent_file_is_not_linked() {
        let (_dir, store) = store();
        let zone = zone_text();
        staged(&store, 1, None, &with_zone("1", &zone));
        let mut damaged = zone.clone();
        damaged[7] = b'!';
        std::fs::write(store.directory(1).join(ZONE), &damaged).unwrap();

        let staged = store
            .stage(2, Some(1), &with_zone("2", &zone), Vec::new())
            .unwrap();
        let generation = staged.generation().clone();
        store.activate(staged).unwrap();
        assert_eq!(inode(&store.directory(2).join(ZONE)).1, 1, "a copy");
        store.verify(&generation).unwrap();
    }

    /// A parent file whose mode was widened after its stage is copied, so the next generation has
    /// the mode a copy gets rather than the widened one of the shared inode.
    #[cfg(unix)]
    #[test]
    fn a_parent_file_with_another_mode_is_not_linked() {
        use std::os::unix::fs::PermissionsExt as _;
        let (_dir, store) = store();
        let zone = zone_text();
        staged(&store, 1, None, &with_zone("1", &zone));
        let widened = store.directory(1).join(ZONE);
        std::fs::set_permissions(&widened, std::fs::Permissions::from_mode(0o666)).unwrap();

        staged(&store, 2, Some(1), &with_zone("2", &zone));
        let copy = store.directory(2).join(ZONE);
        assert_eq!(inode(&copy).1, 1, "a copy");
        let mode = std::fs::metadata(&copy).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, crate::CONFIG_FILE_MODE);
    }

    /// A parent file with an access ACL is copied, because the mode bits do not show the named
    /// entries that a link would carry into the next generation. Where the filesystem takes no
    /// ACL, there is nothing to test.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_parent_file_with_an_acl_is_not_linked() {
        let (_dir, store) = store();
        let zone = zone_text();
        staged(&store, 1, None, &with_zone("1", &zone));
        let granted = store.directory(1).join(ZONE);

        // The access ACL of mode 0640 with one named user who reads: version 2, then entries
        // of a tag, the permissions and an id, in the order the kernel keeps them.
        let mut acl = 2_u32.to_le_bytes().to_vec();
        let entry = |tag: u16, permissions: u16, id: u32| {
            [
                &tag.to_le_bytes()[..],
                &permissions.to_le_bytes(),
                &id.to_le_bytes(),
            ]
            .concat()
        };
        let unset = u32::MAX;
        acl.extend(entry(0x01, 6, unset)); // the owner reads and writes
        acl.extend(entry(0x02, 4, 4242)); // user 4242 reads
        acl.extend(entry(0x04, 4, unset)); // the group reads
        acl.extend(entry(0x10, 4, unset)); // the mask
        acl.extend(entry(0x20, 0, unset)); // others nothing
        match rustix::fs::lsetxattr(
            &granted,
            "system.posix_acl_access",
            &acl,
            rustix::fs::XattrFlags::empty(),
        ) {
            Err(rustix::io::Errno::NOTSUP) => {
                eprintln!("the temporary directory takes no ACL, so there is nothing to test");
                return;
            }
            other => other.unwrap(),
        }
        assert!(has_access_acl(&std::fs::File::open(&granted).unwrap()));

        staged(&store, 2, Some(1), &with_zone("2", &zone));
        // A copy, and not what ACL it has: a default ACL on the temporary directory gives the copy
        // one of its own. Review found that assertion fragile.
        assert_eq!(inode(&store.directory(2).join(ZONE)).1, 1, "a copy");

        // A default ACL set on the store after the stage of the parent: a copy takes it and a link
        // would not, so the file of a parent with no ACL is copied too.
        let root = store.directory(2).parent().unwrap().to_path_buf();
        rustix::fs::lsetxattr(
            &root,
            "system.posix_acl_default",
            &acl,
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();
        staged(&store, 3, Some(2), &with_zone("3", &zone));
        assert_eq!(inode(&store.directory(3).join(ZONE)).1, 1, "a copy");
    }

    /// The parent going, as pruning makes it go, leaves the linked file in the child whole.
    #[cfg(unix)]
    #[test]
    fn a_linked_file_outlives_its_parent() {
        let (_dir, store) = store();
        let zone = zone_text();
        staged(&store, 1, None, &with_zone("1", &zone));
        if links_nothing(&store) {
            return;
        }
        let staged = store
            .stage(2, Some(1), &with_zone("2", &zone), Vec::new())
            .unwrap();
        let generation = staged.generation().clone();
        store.activate(staged).unwrap();
        let kept = store.directory(2).join(ZONE);
        assert_eq!(inode(&kept).1, 2, "a link, before the parent goes");

        std::fs::remove_dir_all(store.directory(1)).unwrap();
        assert_eq!(inode(&kept).1, 1, "one name left");
        store.verify(&generation).unwrap();
        assert_eq!(std::fs::read(&kept).unwrap(), zone);
    }

    #[test]
    fn a_first_boot_has_no_active_revision() {
        let (_dir, store) = store();
        assert_eq!(store.current().unwrap(), None);
        assert!(store.revisions().is_empty());
    }

    /// Each record that a stage writes has a nonce of its own: the same revision with the same
    /// files in two stores, as after a restore that brings a revision number back, has two
    /// identities. A record of an older build has no nonce, reads back with none, and is named
    /// by the digest of its bytes.
    #[test]
    fn each_record_has_a_nonce_of_its_own() {
        let (_one, first) = store();
        let (_two, second) = store();
        let a = first.stage(1, None, &files("same"), Vec::new()).unwrap();
        let b = second.stage(1, None, &files("same"), Vec::new()).unwrap();
        let (a, b) = (a.generation(), b.generation());
        assert!(a.nonce.is_some() && b.nonce.is_some(), "{a:?}");
        assert_ne!(a.nonce, b.nonce);
        assert_eq!(a.manifest, b.manifest);
        let (bytes_a, bytes_b) = (a.to_bytes().unwrap(), b.to_bytes().unwrap());
        assert_ne!(a.identity(&bytes_a), b.identity(&bytes_b));
        assert_eq!(ConfigGeneration::from_bytes(&bytes_a).unwrap(), *a);
        // A record read twice has one identity.
        let again = ConfigGeneration::from_bytes(&bytes_a).unwrap();
        assert_eq!(again.identity(&bytes_a), a.identity(&bytes_a));
    }

    /// Two records with no nonce, as an older build wrote them, under one revision and with other
    /// files, have two identities: the digest of the stored bytes covers every file. The same
    /// stored record, read twice, has one.
    #[test]
    fn records_with_no_nonce_are_named_by_their_files() {
        let entry = |digest: u8| {
            format!(
                "revision = 4\ndeletions = []\n\n[[manifest]]\npath = \"server.toml\"\nbytes = 3\n\
                 digest = [{}]\nscope = \"shared\"\n",
                [digest; 32].map(|byte| byte.to_string()).join(", ")
            )
        };
        let (one, other) = (entry(1), entry(2));
        let first = ConfigGeneration::from_bytes(one.as_bytes()).unwrap();
        let second = ConfigGeneration::from_bytes(other.as_bytes()).unwrap();
        assert_eq!((first.nonce, second.nonce), (None, None));
        assert_eq!(first.revision, second.revision);
        assert_ne!(first.manifest, second.manifest);
        assert_ne!(
            first.identity(one.as_bytes()),
            second.identity(other.as_bytes())
        );
        let again = ConfigGeneration::from_bytes(one.as_bytes()).unwrap();
        assert_eq!(
            again.identity(one.as_bytes()),
            first.identity(one.as_bytes())
        );
    }

    /// Each field of a fixed length in a record reads at its length alone: the id of a journal and
    /// the command of a thaw at 16 bytes, the checksum of a mark at 32. A list of one byte less or
    /// more, or a value past a byte, does not read. The reader of a fixed array of serde took a
    /// longer list and kept its start.
    #[test]
    fn each_field_of_a_fixed_length_reads_at_its_length() {
        let mark = JournalMark {
            journal: [11; 16],
            sequence: 3,
            checksum: [22; 32],
        };
        let generation = ConfigGeneration {
            revision: 2,
            parent_revision: Some(1),
            manifest: Vec::new(),
            deletions: Vec::new(),
            journals: vec![ZoneMarks {
                zone: "home-arpa".into(),
                base: mark,
                head: mark,
            }],
            unmarked: Vec::new(),
            thaws: vec![ThawRecord {
                zone: "home-arpa".into(),
                sequence: 4,
                serial_before: Serial::new(7),
                serial_after: Serial::new(9),
                time: 1_700_000_000,
                command: [33; 16],
                bumped_from: None,
            }],
            moves: Vec::new(),
            nonce: None,
        };
        let text = String::from_utf8(generation.to_bytes().unwrap()).unwrap();
        assert_eq!(
            ConfigGeneration::from_bytes(text.as_bytes()).unwrap(),
            generation
        );
        let list = |value: &str, count: usize| format!("[{}]", vec![value; count].join(", "));
        for (value, length) in [("11", 16), ("22", 32), ("33", 16)] {
            let whole = list(value, length);
            assert!(text.contains(&whole), "{whole} in {text}");
            let mut wide = vec![value; length - 1];
            wide.push("256");
            for bad in [
                list(value, length - 1),
                list(value, length + 1),
                format!("[{}]", wide.join(", ")),
            ] {
                let changed = text.replacen(&whole, &bad, 1);
                assert!(
                    ConfigGeneration::from_bytes(changed.as_bytes()).is_err(),
                    "{bad} read in place of {whole}"
                );
            }
        }
    }

    /// A nonce that is not 16 bytes does not read, so no record carries an empty or a short one.
    #[test]
    fn a_nonce_that_is_not_sixteen_bytes_does_not_read() {
        let record =
            |nonce: &str| format!("revision = 1\nmanifest = []\ndeletions = []\nnonce = {nonce}\n");
        let sixteen = format!("[{}]", ["7"; 16].join(", "));
        assert_eq!(
            ConfigGeneration::from_bytes(record(&sixteen).as_bytes())
                .unwrap()
                .nonce,
            Some([7; 16])
        );
        for bad in [
            "[]",
            "[1, 2]",
            "\"00112233445566778899aabbccddeeff\"",
            "\"\"",
        ] {
            assert!(
                ConfigGeneration::from_bytes(record(bad).as_bytes()).is_err(),
                "{bad} read"
            );
        }
        let long = format!("[{}]", ["7"; 17].join(", "));
        assert!(ConfigGeneration::from_bytes(record(&long).as_bytes()).is_err());
        let wide = format!("[{}, 256]", ["7"; 15].join(", "));
        assert!(ConfigGeneration::from_bytes(record(&wide).as_bytes()).is_err());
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

        Generations::new(dir.path())
            .prepare(Ownership::Owner)
            .unwrap();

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

    /// A generation holding files its manifest does not name is refused with the lowest of them,
    /// whatever order the directory lists them in. The names are collected one file at a time, and
    /// collecting them in the order of the listing named another file on another disk. Review found
    /// it. Twenty files past `a.toml`, one of them in a directory, so a listing that puts `a.toml`
    /// first by chance is rare.
    #[test]
    fn a_generation_with_unnamed_files_is_refused_with_the_lowest() {
        let (_dir, store) = store();
        let staged = store.stage(1, None, &files("one"), Vec::new()).unwrap();
        let generation = staged.generation().clone();
        store.activate(staged).unwrap();
        let directory = store.directory(1);
        std::fs::create_dir_all(directory.join("z")).unwrap();
        std::fs::write(directory.join("z/b.toml"), "# unnamed\n").unwrap();
        for at in 0..19 {
            std::fs::write(directory.join(format!("y-{at}.toml")), "# unnamed\n").unwrap();
        }
        std::fs::write(directory.join("a.toml"), "# unnamed\n").unwrap();

        let error = store.verify(&generation).unwrap_err().to_string();
        assert!(error.contains("not in what was recorded"), "{error}");
        assert!(error.contains("a.toml"), "{error}");
    }

    /// The count on its own, with no ancestors named.
    #[test]
    fn pruning_keeps_the_newest_ten() {
        let (_dir, store) = store();
        make(&store, 15);
        store.prune(&BTreeSet::new()).unwrap();

        assert_eq!(store.revisions(), (6..=15).collect::<Vec<_>>());
        assert_eq!(store.current().unwrap(), Some(15));
    }

    /// A revision the caller names as an ancestor of the running generation is
    /// kept, whatever the count says.
    ///
    /// The numbers a refused change takes are what makes this matter. Ten of them
    /// used to be enough to take every revision a rollback could name, because
    /// the count cannot tell a number that was activated from a number that was
    /// allocated and thrown away. Found by review.
    #[test]
    fn pruning_keeps_the_ancestors_the_caller_names() {
        let (_dir, store) = store();
        make(&store, 3);

        // Twelve more numbers, staged and never activated.
        for revision in 4..=15 {
            store
                .stage(revision, Some(revision - 1), &files("staged"), Vec::new())
                .unwrap();
        }

        let ancestors: BTreeSet<u64> = [1, 2].into_iter().collect();
        store.prune(&ancestors).unwrap();

        for revision in [1, 2, 3] {
            assert!(
                store.directory(revision).is_dir(),
                "pruning deleted revision {revision}, which a rollback could reach"
            );
        }
        assert!(
            !store.directory(4).is_dir(),
            "nothing was pruned, so the count is not bounding the directory"
        );
        assert_eq!(store.current().unwrap(), Some(3));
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

        store.prune(&BTreeSet::new()).unwrap();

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

    /// A rollback reads the old generation again after its check through held directories, so a
    /// file swapped for a pipe between the check and the read is refused at once. The read by the
    /// path waited on the pipe for a writer. The pipe comes at the second open of the file, which
    /// is the read of the rollback: the first is the check.
    #[cfg(unix)]
    #[test]
    fn a_rollback_does_not_wait_on_a_pipe_swapped_in_after_its_check() {
        let (dir, store) = store();
        let recorded = make(&store, 2);
        let file = store.directory(1).join("node.toml");
        let (sent, got) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut opens = 0;
            let _hooked = crate::walk::hook(move |path, point| {
                if point == crate::walk::Point::File && path == file {
                    opens += 1;
                    if opens == 2 {
                        std::fs::remove_file(&file).unwrap();
                        let made = std::process::Command::new("mkfifo")
                            .arg(&file)
                            .status()
                            .expect("mkfifo runs on every Unix");
                        assert!(made.success(), "mkfifo said {made}");
                    }
                }
            });
            let done = store.rollback(3, &recorded[1], &recorded[0]);
            let _ = sent.send(done.map(|_| ()).map_err(|error| error.to_string()));
            drop(dir);
        });
        let done = got
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("the rollback waited on the pipe");
        let error = done.expect_err("a pipe is no file to roll back to");
        assert!(
            error.contains("node.toml") && error.contains("not a regular file"),
            "{error}"
        );
    }

    /// A file of the old generation that grows between the check of a rollback and its read is
    /// refused by its recorded length, and the message says so.
    #[cfg(unix)]
    #[test]
    fn a_rollback_refuses_a_file_that_grew_after_its_check() {
        let (_dir, store) = store();
        let recorded = make(&store, 2);
        let file = store.directory(1).join("node.toml");
        let mut opens = 0;
        let _hooked = crate::walk::hook(move |path, point| {
            if point == crate::walk::Point::File && path == file {
                opens += 1;
                if opens == 2 {
                    use std::io::Write as _;
                    let mut grown = std::fs::OpenOptions::new()
                        .append(true)
                        .open(&file)
                        .unwrap();
                    grown.write_all(b"# more\n").unwrap();
                }
            }
        });
        let error = store
            .rollback(3, &recorded[1], &recorded[0])
            .map(|_| ())
            .expect_err("a file past its recorded length was taken")
            .to_string();
        assert!(error.contains("is longer than the"), "{error}");
    }

    /// A manifest that names one path twice does not verify, whichever of the two entries is the
    /// wrong one. A map of the entries kept the last, so a wrong entry before a right one passed.
    #[test]
    fn a_manifest_with_one_path_twice_does_not_verify() {
        let (_dir, store) = store();
        let recorded = make(&store, 1);
        let right = recorded[0].manifest[0].clone();
        let wrong = FileEntry {
            digest: [0; 32],
            ..right.clone()
        };
        for twice in [
            vec![wrong.clone(), right.clone()],
            vec![right.clone(), wrong.clone()],
        ] {
            let mut generation = recorded[0].clone();
            generation.manifest.retain(|entry| entry.path != right.path);
            generation.manifest.extend(twice);
            let error = store
                .verify(&generation)
                .expect_err("one path twice verified")
                .to_string();
            assert!(error.contains("recorded twice"), "{error}");
        }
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
            store.prune(&BTreeSet::new()).is_err(),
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

    /// A recorded generation can be activated again. `stage` refuses a revision that
    /// already exists, so without `reopen` a command left staged by the last run could
    /// never be finished.
    #[test]
    fn a_recorded_generation_can_be_activated_again() {
        let (_dir, store) = store();
        let recorded = make(&store, 3);
        store.activate(store.reopen(&recorded[2]).unwrap()).unwrap();
        assert_eq!(store.current().unwrap(), Some(3));

        // And an older one, which is what a rollback reads.
        let staged = store.reopen(&recorded[1]).unwrap();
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
            PathBuf::from("zones/example-test/zone.toml"),
            (b"# a zone\n".to_vec(), Scope::Shared),
        );
        let staged = store.stage(1, None, &set, Vec::new()).unwrap();

        assert_eq!(staged.generation().manifest.len(), 3);
        assert!(
            store
                .directory(1)
                .join("zones/example-test/zone.toml")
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

    /// The files and directories a generation is made of get the modes of the
    /// config root, 0640 and 0750, whatever the umask says.
    #[cfg(unix)]
    #[test]
    fn a_generation_is_written_with_0640_and_0750() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, store) = store();
        let mut set = files("one");
        set.insert(
            PathBuf::from("zones/example-test/zone.toml"),
            (b"# a zone\n".to_vec(), Scope::Shared),
        );
        store.stage(1, None, &set, Vec::new()).unwrap();

        let file = std::fs::metadata(store.directory(1).join("node.toml")).unwrap();
        assert_eq!(file.permissions().mode() & 0o777, crate::CONFIG_FILE_MODE);

        let nested = std::fs::metadata(store.directory(1).join("zones/example-test")).unwrap();
        assert_eq!(nested.permissions().mode() & 0o777, crate::DIRECTORY_MODE);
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
        assert!(error.to_string().contains("symbolic link"), "{error}");
    }

    /// `make_directory` reports every level it made, because every level has to
    /// be flushed. Reporting only the deepest left the directory that names it
    /// unflushed, so a power failure could lose the entry.
    #[test]
    fn making_a_directory_reports_every_level() {
        let dir = tempfile::tempdir().unwrap();
        let under = dir.path();

        let made = make_directory(under, &under.join("zones/example-test")).unwrap();
        assert_eq!(
            made,
            vec![under.join("zones"), under.join("zones/example-test")],
            "a level was made and not reported"
        );

        // Again, over what is already there, still reports both.
        let made = make_directory(under, &under.join("zones/example-test")).unwrap();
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
            PathBuf::from("zones/example-test/zone.toml"),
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

    /// Every file and every directory a generation is made of gets its mode, 0640
    /// and 0750, including the levels in between.
    ///
    /// This does not prove independence from the umask, and cannot: a test
    /// cannot change the mask of a process it shares with every other test. The
    /// code sets modes with `set_permissions`, which the mask does not filter,
    /// rather than through `create_dir` or `OpenOptions`, which it does. Under
    /// the usual mask of 022 both produce the same answer here, so this test
    /// covers the levels and not the mask. Review pointed that out.
    #[cfg(unix)]
    #[test]
    fn every_level_of_a_generation_gets_its_mode() {
        use std::os::unix::fs::PermissionsExt;

        let (dir, store) = store();
        let mut set = files("one");
        set.insert(
            PathBuf::from("zones/example-test/zone.toml"),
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
            mode(&store.directory(1).join("zones/example-test")),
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
