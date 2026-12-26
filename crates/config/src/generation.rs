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

pub mod catalogs;
// The hooks of the tests of the store: the faults of a listing and of a discard, and the step before
// the rename of the pointer.
#[cfg(test)]
mod hooks;
pub(crate) mod judge;
pub mod marks;
#[cfg(test)]
use hooks::DISCARD_SYNCS;
#[cfg(test)]
pub(crate) use hooks::{BEFORE_POINTER, FAIL_LISTING, ListingHook, VANISH_LISTING, VANISH_STORE};
#[cfg(all(test, debug_assertions))]
pub(crate) use hooks::{FAIL_DISCARD, FAIL_DISCARD_REMOVAL};

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use dns_proto::Serial;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tadoru_core::Revision;

// The set of files, its digests and the scope of a file, which the checks of a set read too.
pub(crate) use settings::file_set::digest_of;
pub use settings::file_set::{Digests, FileSet, Scope};

use crate::atomic;
pub use catalogs::{CatalogMembers, Catalogs, SyncRecord};
use settings::error::ConfigError;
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
    pub revision: Revision,
    /// What this was derived from, so the chain can be walked back.
    pub parent_revision: Option<Revision>,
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
    /// The secondary catalog zones of the set, with the members that the last sync of each wrote.
    /// A generation written before the record of a sync reads with none.
    #[serde(default, skip_serializing_if = "Catalogs::is_empty")]
    pub catalogs: Catalogs,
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
    #[serde(with = "settings::serial_number")]
    pub serial_before: Serial,
    /// The serial of the edited file.
    #[serde(with = "settings::serial_number")]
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
    #[serde(with = "settings::serial_number")]
    pub serial_before: Serial,
    /// The serial that the generation serves.
    #[serde(with = "settings::serial_number")]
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
    /// The secondary catalog zones of the set ([`ConfigGeneration::catalogs`]).
    pub catalogs: Catalogs,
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
                // The line and the kind of the fault. The words of the parser quote the line, which
                // names a file of the configuration, and an answer gives this to an account that can
                // be one who cannot view that file.
                format!(
                    "could not be read back: line {}: {}",
                    error
                        .span()
                        .map_or(0, |span| file_io::toml_line::line_at(text, span.start)),
                    settings::decode_words::words(error.message())
                ),
            )
        })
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
    pub fn revision(&self) -> Revision {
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
    ///
    /// A bare number is no revision:
    ///
    /// ```compile_fail
    /// let store = config::Generations::new(std::path::Path::new("state"));
    /// let _ = store.files(12_u64);
    /// ```
    ///
    /// The same lines with a revision build:
    ///
    /// ```
    /// let store = config::Generations::new(std::path::Path::new("state"));
    /// let _ = store.files(tadoru_core::Revision::new(12));
    /// ```
    pub fn files(&self, revision: Revision) -> Result<FileSet, ConfigError> {
        crate::command::read_set(&self.directory(revision))
    }

    /// The active revision, or `None` on a first boot.
    ///
    /// The pointer decides and nothing else. A generation that was staged and
    /// never activated must not become active because its number sorts last,
    /// and after a rollback the newest directory is deliberately not the
    /// running one.
    pub fn current(&self) -> Result<Option<Revision>, ConfigError> {
        self.pointed(|path| std::fs::read_to_string(path))
    }

    /// [`Generations::current`] for a report of a bug, which goes on where the pointer does not
    /// read. A pipe or a device there, or behind a link there, is an error at once and never a wait,
    /// and so is a file past 1 KiB.
    pub fn current_for_report(&self) -> Result<Option<Revision>, ConfigError> {
        self.pointed(|path| crate::known_files::text_of(path, 1024))
    }

    /// The revision that the pointer names, with `read` as the reader of its text.
    fn pointed(
        &self,
        read: impl FnOnce(&Path) -> std::io::Result<String>,
    ) -> Result<Option<Revision>, ConfigError> {
        let path = self.root.join(POINTER);
        let text = match read(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(ConfigError::unreadable(&path, &error)),
        };
        text.trim()
            .parse()
            .map(|number| Some(Revision::new(number)))
            .map_err(|_| {
                ConfigError::invalid(
                    &path,
                    "generation",
                    format!("holds {:?}, which is not a revision number", text.trim()),
                )
            })
    }

    /// Where a revision's files live.
    pub fn directory(&self, revision: Revision) -> PathBuf {
        self.root.join(revision.to_string())
    }

    /// Write a file set into a new generation and verify what was written.
    ///
    /// `revision` is supplied rather than allocated here. The number is kept in the ledger,
    /// inside the transaction that records the command that caused the change, so that two writers
    /// cannot get the same one. Counting the directories instead would give a number that goes
    /// backwards after a restore, so this takes the number from whoever allocated it.
    pub fn stage(
        &self,
        revision: Revision,
        parent: Option<Revision>,
        files: &FileSet,
        deletions: Vec<PathBuf>,
    ) -> Result<Staged, ConfigError> {
        self.stage_with_marks(revision, parent, files, deletions, Marks::default())
    }

    /// The same as [`Generations::stage`], with the marks of the journals of the zones, which the
    /// command applier reads when it makes a generation ([`marks::marks`]).
    pub fn stage_with_marks(
        &self,
        revision: Revision,
        parent: Option<Revision>,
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
                    catalogs: marks.catalogs,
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
        revision: Revision,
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
    pub fn activate(&self, staged: Staged) -> Result<Revision, ConfigError> {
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
        hooks::before_pointer(revision);
        atomic::write(
            &self.root.join(POINTER),
            &format!("{revision}\n"),
            crate::CONFIG_FILE_MODE,
        )?;
        Ok(revision)
    }

    /// Flush the directory of the pointer, so a power cut cannot bring back the pointer of before.
    /// [`Generations::activate`] only warns where its flush fails, because the rename has
    /// happened. A caller that must not act on a pointer that is not durable, such as the settle
    /// of a secret staged with a command, calls this and gets the error.
    pub fn sync_pointer(&self) -> Result<(), ConfigError> {
        if let Some(error) = pointer_sync::fails() {
            return Err(ConfigError::unwritable(&self.root, &error));
        }
        flush_directory(&self.root)
    }

    /// Delete the directory of `revision`, a generation that was staged and never ran, so that
    /// nothing can finish or restore it. The caller knows that its pointer never moved: an
    /// [`Generations::activate`] that fails, fails before the rename of the pointer. A pointer that
    /// names `revision` is refused all the same, and the directory stays. A directory that is not
    /// there is not an error, once the store is flushed: an earlier call can have moved it aside
    /// and failed at its flush, and then a power failure brings it back. So `Ok` always says that
    /// the name is gone for good, and a caller can call this again until it gets it.
    ///
    /// The directory is first renamed to a name under [`STAGING_PREFIX`], which no reader takes as
    /// a revision, and the store is flushed, so the rename survives a power failure. Only then is
    /// the tree deleted. A deletion that a crash or an error leaves half done leaves no part of the
    /// generation under its own name: the next start of the owner deletes it with every other
    /// entry under that prefix. A deletion straight from the name of the revision could leave part
    /// of the tree there after a power failure, and the next start could then finish the change.
    /// Found by review.
    pub(crate) fn discard(&self, revision: Revision) -> Result<(), ConfigError> {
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
        if let Some(error) = hooks::discard_fails(&path) {
            return Err(error);
        }
        let gone = matches!(
            std::fs::symlink_metadata(&path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        );
        if !gone {
            // One that an earlier run left, so the rename finds the name free. Not before this: the
            // one of a call whose flush failed is deleted only after the flush below.
            let _ = std::fs::remove_dir_all(&aside);
            std::fs::rename(&path, &aside)
                .map_err(|error| ConfigError::unwritable(&path, &error))?;
        }
        let flushed =
            hooks::discard_sync_fails(&self.root).map_or_else(|| flush_directory(&self.root), Err);
        flushed.map_err(|_| {
            ConfigError::unwritable(
                &path,
                &std::io::Error::other(
                    "was moved aside, and the store could not be flushed, so a power failure can \
                     bring it back",
                ),
            )
        })?;
        if gone && !aside.exists() {
            return Ok(());
        }
        let removed = hooks::removal_fails().map_or_else(|| std::fs::remove_dir_all(&aside), Err);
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
    pub fn revisions_strict(&self) -> Result<Vec<Revision>, ConfigError> {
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
    pub fn try_revisions(&self) -> Result<Vec<Revision>, ConfigError> {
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
    ) -> Result<Vec<Revision>, ConfigError> {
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
            hooks::vanish(revision, &entry, &self.root);
            let meta = hooks::listing_fails(revision)
                .map_or_else(|| std::fs::symlink_metadata(entry.path()), Err);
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
                revisions.push(Revision::new(revision));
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
    pub fn revisions(&self) -> Vec<Revision> {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return Vec::new();
        };
        let mut revisions: Vec<Revision> = entries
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
                (revision.to_string() == name).then_some(Revision::new(revision))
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
    pub fn prune(&self, ancestors: &BTreeSet<Revision>) -> Result<(), ConfigError> {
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
    settings::zones::is_zone_file(path) || settings::is_list_file(path)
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
    revision: Revision,
    parent: Option<Revision>,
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
        catalogs: marks.catalogs.clone(),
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

/// A build that is no test of this crate has the fallbacks of the hooks of the store, which give
/// what the store does alone: no step before the pointer, no fault of a discard or of a listing,
/// and no entry that goes in the middle of a listing.
#[cfg(not(test))]
mod hooks {
    use std::path::Path;

    use settings::error::ConfigError;

    #[inline(always)]
    pub(super) fn before_pointer(_: tadoru_core::Revision) {}

    #[inline(always)]
    pub(super) fn discard_fails(_: &Path) -> Option<ConfigError> {
        None
    }

    #[inline(always)]
    pub(super) fn discard_sync_fails(_: &Path) -> Option<ConfigError> {
        None
    }

    #[inline(always)]
    pub(super) fn removal_fails() -> Option<std::io::Error> {
        None
    }

    #[inline(always)]
    pub(super) fn vanish(_: u64, _: &std::fs::DirEntry, _: &Path) {}

    #[inline(always)]
    pub(super) fn listing_fails(_: u64) -> Option<std::io::Error> {
        None
    }
}

/// The fault of [`Generations::sync_pointer`] that a test sets, also a test of another crate, which
/// must not act on a pointer that is not durable.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub(crate) mod pointer_sync {
    use std::cell::Cell;

    thread_local! {
        static FAILS: Cell<bool> = const { Cell::new(false) };
        static SYNCS: Cell<usize> = const { Cell::new(0) };
    }

    /// How many syncs of the pointer this thread asked for by itself, and count from zero again.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn taken() -> usize {
        SYNCS.with(Cell::take)
    }

    /// Make each sync of the pointer of this thread fail while `on`, as a flush of its directory
    /// that the disk refuses.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn fail_pointer_sync_for_tests(on: bool) {
        FAILS.with(|fails| fails.set(on));
    }

    /// The fault, where a test set it.
    pub(super) fn fails() -> Option<std::io::Error> {
        SYNCS.with(|syncs| syncs.set(syncs.get() + 1));
        FAILS
            .with(Cell::get)
            .then(|| std::io::Error::from_raw_os_error(5))
    }
}

/// The fallback of [`pointer_sync`] in a build with no test: no fault.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod pointer_sync {
    #[inline(always)]
    pub(super) fn fails() -> Option<std::io::Error> {
        None
    }
}

#[cfg(test)]
mod tests;
