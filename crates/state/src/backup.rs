//! One archive holding what a rebuilt server needs, and the reverse.
//!
//! Everything in this phase is durable and none of it is safe. A disk fails, a
//! container is recreated without its volume, somebody deletes the wrong
//! directory. Without a backup, rebuilding a configured server means remembering
//! what was configured.
//!
//! A recursive copy of the state root is not a backup. Three of the files in it are
//! SQLite databases being written to, and copying one mid-transaction produces a
//! file that opens and is wrong. That is the failure this exists to avoid, and it
//! is why a database goes through SQLite's own backup interface rather than through
//! a file copy.

use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::StoreError;
pub use crate::open::online_backup;

/// The manifest's name inside the archive.
///
/// First in the archive, so a reader can check what it is about to unpack before
/// unpacking it.
pub const MANIFEST: &str = "manifest.json";

/// What the archive says about itself.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    /// The version of the server that wrote it. A newer one is refused, for the
    /// reason a newer schema is refused.
    pub version: String,
    /// The configuration revision that was running.
    pub revision: u64,
    /// When it was written, in seconds since the Unix epoch.
    pub created: i64,
    /// Whether the secrets in it are encrypted, and how the key was made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encryption: Option<Encryption>,
    pub entries: Vec<Entry>,
}

/// One file in the archive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    /// Where it goes, relative to the state root.
    pub path: PathBuf,
    pub bytes: u64,
    /// The checksum of what is **in the archive**, so a reader can check the
    /// archive without a key.
    pub blake3: String,
    pub encrypted: bool,
}

/// How the secrets in an archive were encrypted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Encryption {
    /// The algorithm, written down so a reader knows what it cannot read rather
    /// than guessing.
    pub cipher: String,
    /// The argon2id salt for the key, in hexadecimal.
    pub salt: String,
    /// How the keys and the MAC were made. Absent in an archive written before them,
    /// and then left out when the manifest is written again, so the fingerprint of the mark of a
    /// restore of such an archive stays as it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<Keys>,
}

/// The cipher the secrets are encrypted with.
pub const CIPHER: &str = "xchacha20poly1305";

/// What a backup did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backed {
    pub archive: PathBuf,
    pub manifest: Manifest,
    /// The revisions of the configuration in the archive, oldest first, when the
    /// caller named which ones to try. `None` when it asked for the whole store.
    ///
    /// A caller cannot work this out from what it asked for. Pruning can take a
    /// revision while the copy runs, so the archive holds fewer than the list said,
    /// and the count an operator reads has to be this one. Found by review.
    pub carried: Option<Vec<u64>>,
    /// Why the archive carries no copy of the serial witness where one was asked for and the file
    /// stands: the file is no witness that a restore can read, such as a database with no witness
    /// schema. A restore refuses a copy that it cannot read, so none goes in.
    pub witness_left_out: Option<String>,
    /// Why the archive carries no query log where [`What::telemetry`] asked for it:
    /// `telemetry.place` names the runtime root, or does not read. A backup takes the query log only
    /// in the state root, and in memory mode the file there is an old copy.
    pub telemetry_left_out: Option<String>,
    /// Each directory or file in `pki/` whose name is that of the store of the certificate that
    /// the node makes in another case, and that is not the store. The archive does not carry it.
    pub self_signed_left_out: Vec<PathBuf>,
    /// The path of `pki/acme/current` where the archive holds a copy of the ACME store in which
    /// `current` names no certificate whose files the copy holds: the last try of the copy that
    /// held still so, where no try held whole. It says what the archive holds, as the store stood
    /// when that try read it, and not what the node holds now.
    pub acme_unserved: Option<PathBuf>,
}

/// What to put in the archive.
#[derive(Debug, Clone)]
pub struct What {
    /// The state root, holding the generations and the databases.
    pub state_root: PathBuf,
    /// Which generations to carry.
    pub carry: Carry,
    /// Include the query log. Off by default: it is the one an operator sometimes
    /// wants and never needs.
    pub telemetry: bool,
    /// The passphrase for the secrets, when there are any to encrypt.
    pub passphrase: Option<tadoru_core::Secret>,
    /// The revision that was running, for the manifest.
    pub revision: u64,
    /// The version writing it.
    pub version: String,
    /// Carry the copy of the serial witness, `witness-copy/serials.sqlite`, made with the online
    /// backup of SQLite after the generations. No file, no entry. `tadoru backup`
    /// turns it on.
    pub witness: bool,
}

/// The directory of the archive that holds the copy of the serial witness. A restore merges the
/// copy and puts no entry under it in place, so [`put_in_place`] and [`would_replace`] skip every
/// such entry. A stray copy that a build before the merge left in the state root stays as it is.
const WITNESS_COPY_DIRECTORY: &str = "witness-copy";

/// The manifest path of the copy of the serial witness.
fn witness_copy_entry() -> PathBuf {
    Path::new(WITNESS_COPY_DIRECTORY).join(crate::witness::FILE)
}

/// Whether the manifest path `path` lies under the directory of the copy of the serial witness.
/// The check of a path of a manifest holds that first part to its one spelling.
fn under_witness_copy(path: &Path) -> bool {
    path.starts_with(WITNESS_COPY_DIRECTORY)
}

/// Which generations an archive carries.
///
/// Two answers, because a backup runs in two situations. With the server stopped this
/// holds the state root's lock, nothing is being written, and the whole store is worth
/// carrying. Beside a running server nothing holds still: a generation can be half
/// staged, and pruning can take an old one away mid-copy. So the caller names the
/// revisions it checked, and the archive carries those and says the pointer names the
/// one that was running.
#[derive(Debug, Clone)]
pub enum Carry {
    /// Everything under `generations`, pointer included. For a stopped server.
    Everything,
    /// These revisions, and a pointer this writes naming `What::revision`.
    These(Vec<Wanted>),
}

/// One revision to carry, and the files it was recorded as holding.
///
/// The files come with the revision because "whole" is what the record says, not what
/// the directory holds when a reader looks. Pruning deletes a directory file by file, so
/// two reads of one that is going away can agree on a subset. The caller has the record,
/// and this crate has the files. Found by review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub revision: u64,
    /// Relative to the generation's own directory, as the manifest spells it.
    pub files: Vec<PathBuf>,
}

/// The mode an archive is written with.
///
/// The owner, and nobody else. It can hold password verifiers in the clear, and it
/// travels, so the narrow mode is the default and widening it is the operator's
/// decision.
pub const ARCHIVE_MODE: u32 = 0o600;

/// The mode a restored file that is neither a secret nor a database is given.
///
/// The same mode this server writes a configuration file with.
/// A restore is not the place where a file's
/// mode comes from the umask of whoever ran it.
const RESTORED_FILE_MODE: u32 = 0o640;

/// The mode a directory a restore makes is given.
const RESTORED_DIRECTORY_MODE: u32 = 0o750;

/// The mode a directory holding secrets is given.
const SECRET_DIRECTORY_MODE: u32 = 0o700;

/// Whether this path is inside a directory of secrets, one of [`SECRET_DIRECTORIES`].
fn in_secret_directory(path: &Path) -> bool {
    let folded = folded(path);
    let first = folded.split('/').next().unwrap_or_default();
    SECRET_DIRECTORIES.contains(&first)
}

/// Whether this path is one of the SQLite databases. No database opens under `generations/`, whose
/// files are those of the config root under any name a person gives them, so a file there is never
/// one.
fn is_database(path: &Path) -> bool {
    database_place(path)
        && path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("sqlite"))
}

/// The ends that SQLite gives the side files of a database `<name>`: its write-ahead log, its
/// shared memory and its rollback journal. One list for the backup, the restore and the dry run of
/// the witness.
pub const SIDE_FILES: [&str; 3] = ["-wal", "-shm", "-journal"];

/// Whether `path`, a path of an archive, lies where a database of the archive can open or be put in
/// place: anywhere but under `generations/`, whose files are the files of the config root, which a
/// person names.
fn database_place(path: &Path) -> bool {
    path.components()
        .next()
        .is_none_or(|first| !first.as_os_str().eq_ignore_ascii_case("generations"))
}

/// The file that says a restore started and did not finish.
///
/// A restore replaces a directory of files and several databases, which are several
/// durability domains, so it cannot be one atomic step. A failure halfway leaves a
/// mixture: configuration from the archive beside credentials from the installation
/// that was there, or the other way round. That mixture starts and serves, and it
/// looks like a working server. So the restore writes this file before it replaces
/// anything and removes it when the revision is recorded, and a start that finds it
/// refuses rather than serving a mixture. Found by review.
pub const UNFINISHED: &str = "restore-unfinished";

/// The directories whose files are encrypted in the archive.
///
/// Every directory of the state root that holds secrets. `auth.sqlite` is a secret too, but a
/// database of verifiers rather than of keys, and it goes in as a database. The setup token is not
/// here because it is not in the archive at all.
const SECRET_DIRECTORIES: &[&str] = &["secrets", "pki", "cluster"];

/// The databases worth keeping, and whether one is optional.
///
/// The cache snapshot, the compiled blocklists, the signed zone output and the
/// secondary zone data are all left out, because the server rebuilds them.
/// `record_times.sqlite` is left out too: the times are this node's, and a restore deletes the
/// store, so every time after it is unknown rather than a time of another installation.
/// `trust-anchors.toml` is left out too, because each machine tracks the root's keys for
/// itself, and a copy from before a revocation trusts the revoked key again.
///
/// A file that no code writes is not here: it cannot be backed up wrongly, and a row here for one
/// is a promise this code cannot keep.
const DATABASES: &[(&str, bool)] = &[
    (crate::control::FILE, true),
    (crate::auth::FILE, true),
    (::query_log::FILE, false),
];

#[cfg(test)]
thread_local! {
    /// How many files this thread read for their checksum, for the tests that count the reads.
    static CHECKSUM_READS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// What a test runs in `write` after the copy of the databases, on its own thread.
    static AFTER_DATABASES: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, debug_assertions))]
thread_local! {
    /// What a test runs in `write` after the copy of the generations and before the copy of the
    /// serial witness, on its own thread.
    static AFTER_GENERATIONS: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    /// Whether the next read of whether the serial witness stands fails, for a test.
    static WITNESS_UNREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether the serial witness `path` stands, by its name with no link followed. Only a name that is
/// not there is no witness: any other error fails the backup, so an archive never leaves the copy
/// out for a fault that a run again does not meet.
fn witness_stands(path: &Path) -> Result<bool, StoreError> {
    let read = std::fs::symlink_metadata(path);
    #[cfg(all(test, debug_assertions))]
    let read = match WITNESS_UNREAD.with(|unread| unread.replace(false)) {
        true => Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
        false => read,
    };
    match read {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(StoreError::unopenable(path, &error)),
    }
}

/// Refuse an archive whose directory is in the state root. A file renamed into place there can
/// take the name of a file that the server holds, such as `prune.lock`, whose lock holds its inode
/// and not its name. Review found a backup to `prune.lock` replacing the lock it held.
fn outside(state_root: &Path, archive: &Path) -> Result<(), StoreError> {
    let parent = match archive.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let (Ok(root), Ok(directory)) = (state_root.canonicalize(), parent.canonicalize()) else {
        // A directory that does not resolve fails at the write, with its own reason.
        return Ok(());
    };
    if directory.starts_with(&root) {
        return Err(StoreError::failed(
            "writing the backup",
            &Message(format!(
                "{} is in the state root {}, which holds the files that the server runs on. \
                 Write the archive somewhere else",
                archive.display(),
                state_root.display()
            )),
        ));
    }
    Ok(())
}

/// Write one archive.
///
/// The order is the whole design. Each database goes through SQLite's backup
/// interface into a temporary file, which produces a consistent copy of a live
/// database; the generation directory and the configuration files are copied as
/// they are, with the caller holding the write path still.
pub fn write(what: &What, archive: &Path) -> Result<Backed, StoreError> {
    write_reporting(what, archive, &mut |_| {})
}

/// [`write()`], where `waiting` runs once with the path of the lock of the certificate that the
/// node makes, before the backup waits for a change of that store that holds it, so the caller can
/// say why it waits.
pub fn write_reporting(
    what: &What,
    archive: &Path,
    waiting: &mut dyn FnMut(&Path),
) -> Result<Backed, StoreError> {
    outside(&what.state_root, archive)?;
    // The lock of the prune, shared, from before the copy of `control.sqlite` to after the last
    // copy into the staging directory. A prune that holds it finishes first, and a restore that
    // holds it keeps this waiting. The archive carries no journal today, so the hold only orders a
    // backup against the prune. It is for a backup that copies the journals after `control.sqlite`,
    // so that no prune raises a base between the two. Beside a running server the server made the
    // file at its start, and a file that is missing is refused. With the lock of the state root no
    // prune runs, so a missing file needs no hold.
    let prune = match crate::prune_lock::PruneLock::share(&what.state_root)? {
        Some(held) => Some(held),
        None => match what.carry {
            Carry::Everything => None,
            Carry::These(_) => return Err(crate::prune_lock::missing(&what.state_root)),
        },
    };
    let staging = tempfile::tempdir()
        .map_err(|error| StoreError::failed("making a place to stage the backup", &error))?;

    let mut entries = Vec::new();
    let mut files: Vec<(PathBuf, PathBuf)> = Vec::new();
    // The revisions this archive holds, which is not always the ones the caller named.
    let mut carried: Vec<u64> = Vec::new();

    // The query log only where `telemetry.place` names the state root, or is missing. Where it
    // names the runtime root, the file of the state root is an old copy of a change, and no archive
    // carries it as the log.
    let telemetry_left_out = match what.telemetry {
        false => None,
        true => match ::query_log::place_file::query_log_root(&what.state_root) {
            ::query_log::place_file::QueryLogRoot::State => None,
            ::query_log::place_file::QueryLogRoot::Runtime => Some(String::from(
                "the query log is in memory, and a backup carries only a query log in the state \
                 root",
            )),
            ::query_log::place_file::QueryLogRoot::Unknown(unread) => Some(format!(
                "{unread}, so where the query log is cannot be known"
            )),
        },
    };
    let telemetry = what.telemetry && telemetry_left_out.is_none();

    // The databases first, each through SQLite rather than through a file copy.
    for (name, always) in DATABASES {
        let source = what.state_root.join(name);
        if !source.exists() || (!*always && !telemetry) {
            continue;
        }
        let copy = staging.path().join(name);
        online_backup(&source, &copy)?;
        files.push((PathBuf::from(name), copy));
    }
    #[cfg(test)]
    AFTER_DATABASES.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });

    // The generation store, which is what the server runs, and the pointer to the
    // one that is current. Copied into the staging directory first, and the checksum
    // taken from the copy: a file read twice, once to hash it and once to archive
    // it, is a file somebody can edit in between, and the archive would then fail
    // its own manifest. The owner lock holds this server still and not a person with
    // an editor. Found by review.
    let generations = what.state_root.join("generations");
    if generations.exists() {
        match &what.carry {
            Carry::Everything => {
                for (relative, full) in walk(&generations, &what.state_root)? {
                    let copy = copy_into(staging.path().join("state"), &relative, &full)?;
                    files.push((relative, copy));
                }
            }
            Carry::These(revisions) => {
                for wanted in revisions {
                    match carry_generation(wanted, &what.state_root, staging.path())? {
                        Some(copied) => {
                            files.extend(copied);
                            carried.push(wanted.revision);
                        }
                        // The copies of a revision that is left out stay in the staging
                        // directory, which goes away with it. Nothing outside `files`
                        // reaches the archive.
                        None => tracing::warn!(
                            revision = wanted.revision,
                            "the server changed a generation while the backup ran, so the \
                             archive does not carry that revision"
                        ),
                    }
                }

                // The pointer this archive means, rather than the file on disk. That file
                // can already name a revision this archive does not carry, because the
                // server keeps working while a backup runs.
                let pointer = staging.path().join("state").join("generations/current");
                if let Some(parent) = pointer.parent() {
                    std::fs::create_dir_all(parent).map_err(|error| {
                        StoreError::failed("making a place for the pointer", &error)
                    })?;
                }
                std::fs::write(&pointer, format!("{}\n", what.revision))
                    .map_err(|error| StoreError::failed("writing the pointer", &error))?;
                files.push((PathBuf::from("generations/current"), pointer));
            }
        }
    }

    #[cfg(all(test, debug_assertions))]
    AFTER_GENERATIONS.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });

    // The copy of the serial witness, after the generations, so it holds a row at or past each
    // serial that a carried generation serves. Through SQLite, as each database, so a copy beside a
    // running server is one state of the store. A link at its name is not followed, and refuses the
    // backup. The copy opens as a restore opens it, with the checks of a start, before it goes in:
    // one that the restore would refuse stays out, with why.
    let witness = what.state_root.join(crate::witness::FILE);
    let mut witness_left_out = None;
    if what.witness && witness_stands(&witness)? {
        let directory = staging.path().join(WITNESS_COPY_DIRECTORY);
        std::fs::create_dir_all(&directory).map_err(|error| {
            StoreError::failed("making a place for the copy of the serial witness", &error)
        })?;
        let copy = directory.join(crate::witness::FILE);
        online_backup(&witness, &copy)?;
        match crate::witness::SerialWitness::open_copy(&directory) {
            Ok(opened) => {
                drop(opened);
                files.push((witness_copy_entry(), copy));
            }
            Err(StoreError::WitnessCopyDamaged { problem }) => {
                tracing::warn!(
                    path = %witness.display(),
                    %problem,
                    "the serial witness is no store that a restore can read, so the archive \
                     carries no copy of it"
                );
                witness_left_out = Some(problem);
            }
            Err(error) => return Err(error),
        }
    }

    // The config root is not in here, and that is the change review asked for. The
    // generation is what the server runs and the config root is an editable checkout of
    // it. An archive carrying both carries two answers: a checkout
    // holding a hand edit nobody adopted would be restored and then adopted as a
    // revision, so a restore of a machine's authoritative history would quietly bring
    // that machine's unadopted edits with it. A restore projects the checkout from the
    // generation it restored instead, so the two cannot disagree.

    // The secrets, encrypted. An archive travels: to another machine, to an object
    // store, into somebody's home directory.
    //
    // Every directory of secrets, not only `secrets/`: the node key and the ACME material are keys
    // as much as a zone signing key is. The setup token is deliberately left out of the archive
    // altogether: it lasts a day, it is spent once, and a restored server with nobody who can log
    // in writes a fresh one.
    let secret_roots: Vec<PathBuf> = SECRET_DIRECTORIES
        .iter()
        .map(|name| what.state_root.join(name))
        .filter(|path| path.exists())
        .collect();
    let mut encrypted_auth = false;
    let mut self_signed_left_out = Vec::new();
    let mut acme_unserved = None;
    // With a passphrase, one run of Argon2id makes the key that seals and the key of the MAC, also
    // where nothing is sealed, so an archive with a passphrase always has its MAC.
    let sealing = what
        .passphrase
        .as_ref()
        .map(mac::Sealing::fresh)
        .transpose()?;
    if !secret_roots.is_empty() {
        let Some((_, sealing)) = sealing.as_ref() else {
            return Err(StoreError::failed(
                "encrypting the secrets",
                &Message(String::from(
                    "this state root holds secrets and no passphrase was given. An \
                     archive with keys in the clear is a way to lose them by ordinary \
                     carelessness",
                )),
            ));
        };
        let key = &sealing.seal;
        // `pki/` is copied on its own, through descriptors, with the ACME store in tries
        // ([`acme::copy`]) and the store of the certificate that the node makes under its lock
        // ([`self_signed::copy`]), so this walk by the path never enters it.
        let pki = what.state_root.join("pki");
        let mut found = Vec::new();
        for root in secret_roots.iter().filter(|root| **root != pki) {
            found.extend(walk(root, &what.state_root)?);
        }
        for (relative, full) in found {
            // Under its own relative path, not its base name. Two zones with a file
            // called `key` shared one staged name, so both entries in the archive
            // held the last of them, and a secret called `control.sqlite` could
            // overwrite the staged database. Found by review.
            let sealed = staging.path().join("sealed").join(&relative);
            if let Some(parent) = sealed.parent() {
                std::fs::create_dir_all(parent).map_err(|error| {
                    StoreError::failed("making a place for an encrypted secret", &error)
                })?;
            }
            // The path is the associated data, so a ciphertext cannot be moved to
            // another name inside the archive and still open. Found by review.
            seal(&full, &sealed, key, &relative)?;
            files.push((relative, sealed));
        }
        if secret_roots.contains(&pki) {
            let server = match what.carry {
                Carry::These(_) => self_signed::Server::Running,
                Carry::Everything => self_signed::Server::Stopped,
            };
            let copied =
                self_signed::copy(&what.state_root, server, waiting, &mut |relative, plain| {
                    let sealed = staging.path().join("sealed").join(relative);
                    if let Some(parent) = sealed.parent() {
                        std::fs::create_dir_all(parent).map_err(|error| {
                            StoreError::failed("making a place for an encrypted secret", &error)
                        })?;
                    }
                    seal_bytes(plain, &sealed, key, relative)?;
                    files.push((relative.to_path_buf(), sealed));
                    Ok(())
                })?;
            self_signed_left_out = copied.left_out;
            acme_unserved = copied.acme_unserved;
            if let Some(path) = &acme_unserved {
                tracing::warn!(
                    path = %path.display(),
                    "the archive holds a copy of pki/acme whose current names no certificate that \
                     the copy holds whole, as the store stood when the backup read it"
                );
            }
            for path in &self_signed_left_out {
                tracing::warn!(
                    path = %path.display(),
                    "a name in pki is the name of the store of the certificate that the node makes \
                     in another case, and is not that store, so the archive does not carry it"
                );
            }
        }
    }

    // What proves an identity, encrypted when there is a passphrase to encrypt it
    // with. `auth.sqlite` is a secret of the state root, and what it holds is
    // verifiers and token hashes rather than keys, so an archive without a passphrase
    // still carries it: a backup nobody can take is a backup nobody has. Found by
    // review.
    if let Some((_, sealing)) = sealing.as_ref()
        && let Some((_, staged_auth)) = files
            .iter()
            .find(|(relative, _)| relative == Path::new(crate::auth::FILE))
            .cloned()
    {
        let sealed = staging.path().join("sealed").join(crate::auth::FILE);
        if let Some(parent) = sealed.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                StoreError::failed("making a place for the credentials", &error)
            })?;
        }
        seal(
            &staged_auth,
            &sealed,
            &sealing.seal,
            Path::new(crate::auth::FILE),
        )?;
        for entry in &mut files {
            if entry.0 == Path::new(crate::auth::FILE) {
                entry.1 = sealed.clone();
            }
        }
        encrypted_auth = true;
    }

    // Every copy is in the staging directory, so the prune can go on while this seals and packs.
    drop(prune);

    // The checksums, over what is in the archive rather than over the original, so
    // a reader can check the archive without a key.
    for (relative, full) in &files {
        let bytes = std::fs::metadata(full)
            .map_err(|error| StoreError::failed("measuring a file for the backup", &error))?
            .len();
        entries.push(Entry {
            path: relative.clone(),
            bytes,
            blake3: checksum(full)?,
            encrypted: in_secret_directory(relative)
                || (encrypted_auth && relative == Path::new(crate::auth::FILE)),
        });
    }

    let manifest = Manifest {
        version: what.version.clone(),
        revision: what.revision,
        created: now_seconds(),
        encryption: sealing.as_ref().map(|(encryption, _)| encryption.clone()),
        entries,
    };

    // Written beside the final name and renamed onto it at the end. Writing the
    // final name directly truncates it first, so a backup that failed halfway had
    // already destroyed the archive it was replacing. Found by review.
    //
    // The name carries this process's number, so two backups writing to one output path
    // cannot unlink each other's half-written file. The state root's lock stops two
    // backups of one state root, and nothing stops two of different roots aiming at the
    // same output. Found by review.
    let partial = archive.with_extension(format!("partial-{}", std::process::id()));

    // The owner, and nobody else. An archive can hold password verifiers in the clear
    // when no passphrase was given, and the process umask is not a promise about who
    // reads it. The mode is set as the file is made, so there is no moment where a
    // wider one exists. Found by review.
    //
    // Created fresh rather than opened. The name is predictable, so a link planted at
    // it would send the whole archive wherever it points, and `create` follows one.
    // Whatever holds the name is removed first, which removes a link itself and not
    // what it points at. Found by review.
    match std::fs::remove_file(&partial) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(StoreError::failed(
                "clearing a leftover half-written archive",
                &error,
            ));
        }
    }
    let mut opening = std::fs::OpenOptions::new();
    opening.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opening.mode(ARCHIVE_MODE);
    }
    let file = opening
        .open(&partial)
        .map_err(|error| StoreError::failed("creating the archive", &error))?;
    let compressed = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    let mut writing = tar::Builder::new(compressed);

    // The manifest first, so a reader can check what it is about to unpack.
    let text = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| StoreError::failed("writing the manifest", &error))?;
    let mut header = tar::Header::new_gnu();
    header.set_size(text.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    writing
        .append_data(&mut header, MANIFEST, &text[..])
        .map_err(|error| StoreError::failed("writing the manifest", &error))?;
    // The MAC of those bytes, right after them.
    if let Some(signed) = sealing
        .as_ref()
        .and_then(|(_, sealing)| sealing.sign(&text))
    {
        let mut header = tar::Header::new_gnu();
        header.set_size(signed.len() as u64);
        header.set_mode(0o600);
        header.set_cksum();
        writing
            .append_data(&mut header, MANIFEST_MAC, signed.as_bytes())
            .map_err(|error| StoreError::failed("writing the MAC of the manifest", &error))?;
    }

    for (relative, full) in &files {
        let inside = inside(relative);
        writing
            .append_path_with_name(full, &inside)
            .map_err(|error| StoreError::failed("adding a file to the archive", &error))?;
    }
    let file = writing
        .into_inner()
        .and_then(flate2::write::GzEncoder::finish)
        .map_err(|error| StoreError::failed("finishing the archive", &error))?;
    // Flushed, renamed onto the final name, and the directory flushed. The rename is
    // what publishes it: until then the old archive under that name is untouched, and
    // a failure leaves a `.partial` beside it rather than a truncated archive.
    file.sync_all()
        .map_err(|error| StoreError::failed("flushing the archive", &error))?;
    drop(file);
    std::fs::rename(&partial, archive)
        .map_err(|error| StoreError::failed("publishing the archive", &error))?;
    if let Some(parent) = archive.parent()
        && parent.as_os_str() != ""
    {
        flush(parent)?;
    }

    Ok(Backed {
        archive: archive.to_path_buf(),
        manifest,
        carried: match &what.carry {
            Carry::These(_) => Some(carried),
            // The store as it was found, so there is no shorter list to report.
            Carry::Everything => None,
        },
        witness_left_out,
        telemetry_left_out,
        self_signed_left_out,
        acme_unserved,
    })
}

/// Copy one generation, or answer `None` when what is on disk is not what was recorded.
///
/// A generation goes into the archive whole or not at all. A generation never changes
/// after it is written, so the one thing that happens to one beside a running server is
/// pruning, and pruning deletes a directory file by file. A copy
/// that reads such a directory finds a subset, and every copy of what it found succeeds.
/// The archive then holds a generation with a file missing. A restore checks each
/// generation against its record and refuses the whole archive, so a race here becomes a
/// failure on the day somebody needs the backup.
///
/// What "whole" means is the record, which `Wanted::files` carries. An earlier version
/// read the directory twice and compared the two reads. Review was right that this is not
/// enough: both reads can land between the same two deletions and agree on a subset.
///
/// A deletion that starts after the comparison ends one of two ways. The copy finishes
/// from the file it opened, which is a whole generation and belongs in the archive. Or it
/// fails, and that fails the backup with the revision named and no archive written. Either
/// answer is safe, and the archive is written only where every recorded file of every
/// carried revision was copied.
fn carry_generation(
    wanted: &Wanted,
    state_root: &Path,
    staging: &Path,
) -> Result<Option<Vec<(PathBuf, PathBuf)>>, StoreError> {
    let inside = Path::new("generations").join(wanted.revision.to_string());
    let directory = state_root.join(&inside);
    if !directory.exists() {
        return Ok(None);
    }

    let found = walk(&directory, state_root).map_err(|error| {
        StoreError::failed(
            "reading a generation to copy it",
            &Message(format!(
                "{error}. The backup was reading revision {}, and a generation the server \
                 deleted while the backup ran reads like this. No archive was written. Run \
                 the backup again",
                wanted.revision
            )),
        )
    })?;
    let present: std::collections::BTreeSet<&PathBuf> =
        found.iter().map(|(relative, _)| relative).collect();
    let recorded: Vec<PathBuf> = wanted.files.iter().map(|file| inside.join(file)).collect();
    if present != recorded.iter().collect() {
        return Ok(None);
    }

    let mut copied = Vec::with_capacity(found.len());
    for (relative, full) in &found {
        match copy_into(staging.join("state"), relative, full) {
            Ok(copy) => copied.push((relative.clone(), copy)),
            Err(error) => {
                return Err(StoreError::failed(
                    "copying a generation",
                    &Message(format!(
                        "{error}. The server changed revision {} while the backup copied \
                         it, which is what pruning does beside a backup. No archive was \
                         written. Run the backup again",
                        wanted.revision
                    )),
                ));
            }
        }
    }
    Ok(Some(copied))
}

/// Copy one file into the staging directory, under its own relative path.
fn copy_into(under: PathBuf, relative: &Path, from: &Path) -> Result<PathBuf, StoreError> {
    let to = under.join(relative);
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| StoreError::failed("making a place to stage a file", &error))?;
    }
    std::fs::copy(from, &to)
        .map_err(|error| StoreError::failed("staging a file for the backup", &error))?;
    Ok(to)
}

/// Where a file lives inside the archive.
fn inside(relative: &Path) -> PathBuf {
    Path::new("state").join(relative)
}

/// The most a manifest can be, read before anything else in an archive is.
///
/// The manifest is read first, so it is the one part of an archive that no declared size bounds.
/// A gzip bomb written as the manifest fills memory rather than the staging directory, which is
/// the same attack one step earlier. Review found it.
///
/// An entry holds a path, a size, a hash and two words, which is about 200 bytes of JSON. Eight
/// megabytes is tens of thousands of entries, and a state root holds a handful of databases and
/// one directory per generation.
const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;

/// How many bytes of slack one entry adds to an unpacked archive.
///
/// A `tar` entry is a 512 byte header and its content padded to the next 512. A path over 100
/// bytes adds a second header and the path itself, in the GNU or the PAX form, and a long link
/// name adds another. Four kilobytes covers all of that per entry, which is slack rather than a
/// measurement: the bound it feeds is there to stop a bomb, not to predict a byte count. Review
/// found 1024 too tight for a long path.
const SLACK_PER_ENTRY: u64 = 4096;

/// Read the manifest without unpacking anything else.
pub fn manifest_of(archive: &Path) -> Result<Manifest, StoreError> {
    head_of(archive).map(|head| head.manifest)
}

/// The head of the archive at `archive`: its manifest, the bytes that hold it, and its MAC
/// ([`Head::read`]).
fn head_of(archive: &Path) -> Result<Head, StoreError> {
    let file = std::fs::File::open(archive)
        .map_err(|error| StoreError::failed("opening the archive", &error))?;
    Head::read(flate2::read::GzDecoder::new(file))
}

/// What a staged restore holds, before anything is put in place.
#[derive(Debug)]
pub struct Staged {
    /// Where the files were unpacked.
    pub directory: tempfile::TempDir,
    pub manifest: Manifest,
    /// The secrets that were left sealed, because no passphrase was given.
    pub sealed: Vec<PathBuf>,
    /// What the restore checked of the archive: its MAC, or nothing, and why.
    pub checked: Checked,
    /// The entries that the restore leaves in the archive by its own choice: the query log, where
    /// [`plan_query_log`] leaves it out.
    held_back: Vec<PathBuf>,
}

impl Staged {
    /// Leave the query log of the archive in it: no put in place writes it, and no listing names it
    /// as replaced.
    pub fn hold_back_query_log(&mut self) {
        let file = PathBuf::from(::query_log::FILE);
        if !self.held_back.contains(&file) {
            self.held_back.push(file);
        }
    }

    /// Whether the restore leaves the query log of the archive in it, by the choice of its plan.
    pub fn holds_back_query_log(&self) -> bool {
        self.held_back
            .iter()
            .any(|held| held == Path::new(::query_log::FILE))
    }

    /// Whether the restore leaves `path` in the archive: sealed, or held back.
    fn left_in_archive(&self, path: &Path) -> bool {
        self.sealed.iter().any(|sealed| sealed == path)
            || self.held_back.iter().any(|held| held == path)
    }

    /// The staged directory that holds the copy of the serial witness, for
    /// [`crate::SerialWitness::open_copy`], or `None` where the manifest names no copy. It goes by
    /// the manifest entry `witness-copy/serials.sqlite` alone: a `-wal` beside the copy would
    /// replay into it, and no checksum covers what the manifest does not name. It reads the staged
    /// directory as the stage left it, so a caller asks before the copy opens: an open makes the
    /// `-wal` and the `-shm` of the copy there.
    ///
    /// # Errors
    ///
    /// [`StoreError::Failed`] where the manifest names another entry under `witness-copy/`, or the
    /// staged directory holds another name beside the copy: no backup writes either.
    pub fn witness_copy(&self) -> Result<Option<PathBuf>, StoreError> {
        let entry = witness_copy_entry();
        let refused = |what: String| {
            StoreError::failed(
                "checking the copy of the serial witness",
                &Message(format!(
                    "{what}, which no backup writes, so the archive is not one to restore"
                )),
            )
        };
        if let Some(other) = self
            .manifest
            .entries
            .iter()
            .find(|found| under_witness_copy(&found.path) && found.path != entry)
        {
            return Err(refused(format!(
                "the manifest names {} beside the copy of the serial witness",
                other.path.display()
            )));
        }
        if !self
            .manifest
            .entries
            .iter()
            .any(|found| found.path == entry)
        {
            return Ok(None);
        }
        let directory = self
            .directory
            .path()
            .join(inside(Path::new(WITNESS_COPY_DIRECTORY)));
        let names = std::fs::read_dir(&directory).map_err(|error| {
            StoreError::failed("reading the copy of the serial witness", &error)
        })?;
        for name in names {
            let name = name
                .map_err(|error| {
                    StoreError::failed("reading the copy of the serial witness", &error)
                })?
                .file_name();
            if name != crate::witness::FILE {
                return Err(refused(format!(
                    "the archive holds {} beside the copy of the serial witness",
                    Path::new(WITNESS_COPY_DIRECTORY).join(&name).display()
                )));
            }
        }
        Ok(Some(directory))
    }
}

/// Unpack an archive and check every file against the manifest.
///
/// Nothing is put in place here. A damaged archive is refused with the name of the
/// file whose checksum failed, and the caller has changed nothing.
///
/// With a passphrase, an archive with no MAC is refused ([`stage_with`]).
pub fn stage(
    archive: &Path,
    version: &str,
    passphrase: Option<&tadoru_core::Secret>,
) -> Result<Staged, StoreError> {
    stage_with(archive, version, passphrase, WithoutMac::Refuse)
}

/// [`stage`], where `without_mac` says what a passphrase does with an archive that has no MAC.
///
/// The MAC is checked, and an archive with no MAC refused, before the staging directory is made
/// and before any entry is read past the head. [`WithoutMac::Accept`] never
/// passes a MAC that is there and does not match.
pub fn stage_with(
    archive: &Path,
    version: &str,
    passphrase: Option<&tadoru_core::Secret>,
    without_mac: WithoutMac,
) -> Result<Staged, StoreError> {
    let head = head_of(archive)?;
    let manifest_bytes = u64::try_from(head.text.len()).unwrap_or(u64::MAX);

    // A backup from a newer server is refused, the same way a newer schema is: an
    // older build reading a newer file misreads it without saying so.
    if newer(&head.manifest.version, version) {
        return Err(StoreError::failed(
            "reading the archive",
            &Message(format!(
                "this archive was written by version {} and this is version {}. An \
                 older build must not restore a newer backup",
                head.manifest.version, version
            )),
        ));
    }

    // The keys, once, and the MAC, before anything else is read. A refused setting runs no
    // derivation.
    let encryption = head.manifest.encryption.as_ref();
    let (sealing, checked) = match (passphrase, encryption, head.mac.as_ref()) {
        (Some(passphrase), Some(encryption), Some(mac)) => {
            let keys = encryption.keys.as_ref().ok_or_else(|| {
                StoreError::failed(
                    "checking the archive",
                    &Message(String::from("its MAC has no keys")),
                )
            })?;
            let sealing = mac::Sealing::of(passphrase, encryption, keys)?;
            sealing.verify(&head.text, mac)?;
            (Some(sealing), Checked::Mac)
        }
        (Some(_), _, _) if without_mac == WithoutMac::Refuse => {
            return Err(StoreError::failed(
                "checking the archive",
                &Message(String::from(
                    "this archive carries no MAC, so nothing proves that its files are as they \
                     were written: it was written without a passphrase, an older version wrote \
                     it, or somebody removed the MAC. Restore it with --without-mac only where \
                     you know where it came from",
                )),
            ));
        }
        (Some(passphrase), Some(encryption), None)
            if head.manifest.entries.iter().any(|entry| entry.encrypted) =>
        {
            (
                Some(mac::Sealing::before_keys(passphrase, encryption)?),
                Checked::NoMac,
            )
        }
        (None, _, Some(_)) => (None, Checked::NoPassphrase),
        _ => (None, Checked::NoMac),
    };
    let Head { manifest, mac, .. } = head;

    // Owner-only from its make, whatever the umask: no other user enters the staged tree, whatever
    // modes the archive gives the directories in it, so nothing comes into it between the checks
    // below and the opens of its databases.
    let directory = {
        use std::os::unix::fs::PermissionsExt as _;
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
    }
    .map_err(|error| StoreError::failed("making a place to stage the restore", &error))?;
    let file = std::fs::File::open(archive)
        .map_err(|error| StoreError::failed("opening the archive", &error))?;

    // An archive unpacks to no more than it says it holds. Compressed bytes say nothing
    // about how many come out: a kilobyte of zeros is a gigabyte of zeros, and without a
    // bound the staging directory fills before a single checksum is read. Review found it.
    //
    // The manifest is already in hand, and it names every file with its size, so the bound is
    // the sum of those sizes and the slack `tar` adds. The slack is [`SLACK_PER_ENTRY`] for each
    // file, the manifest itself, which is not one of the entries it lists, and the empty blocks
    // that end an archive.
    //
    // A manifest that lies about a size is caught below, where each file's checksum is read.
    // This bound is what keeps the disk from filling before that.
    let allowed = manifest
        .entries
        .iter()
        .try_fold(0u64, |sum, entry| sum.checked_add(entry.bytes))
        .and_then(|sum| {
            // The MAC is one more entry the manifest does not list.
            let unlisted = 1 + u64::from(mac.is_some());
            let per_entry = u64::try_from(manifest.entries.len()).ok()? * SLACK_PER_ENTRY;
            sum.checked_add(per_entry)?
                .checked_add(manifest_bytes)?
                .checked_add(unlisted * SLACK_PER_ENTRY)
        })
        .ok_or_else(|| {
            StoreError::failed(
                "reading the archive",
                &Message(String::from(
                    "its manifest says it holds more bytes than a number can hold",
                )),
            )
        })?;
    let mut reading = tar::Archive::new(flate2::read::GzDecoder::new(file).take(allowed));
    let unpacking = |error: std::io::Error| {
        StoreError::failed(
            "unpacking the archive",
            &Message(format!(
                "{error}. An archive unpacks to at most {allowed} bytes here, which is what \
                 its own manifest says it holds"
            )),
        )
    };
    // Entry by entry, so a kind that no backup writes is refused before `tar` writes it. The
    // bound above counts the bytes that the archive stores, and a sparse entry stores a few and
    // unpacks to as many as its header says. A backup writes plain files alone, so a
    // link of either kind is refused here too: a hard link in place of one of two equal listed
    // files passes their sizes and checksums, a link that a later entry overwrites leaves no
    // trace for the walk below, and a symbolic link can point out of the staging directory.
    for entry in reading.entries().map_err(unpacking)? {
        let mut entry = entry.map_err(unpacking)?;
        let kind = entry.header().entry_type();
        let what = match kind {
            _ if kind.is_file() || kind.is_dir() => None,
            _ if kind.is_symlink() => Some(String::from("a link")),
            _ if kind.is_hard_link() => Some(String::from("a hard link")),
            _ => Some(format!("an entry of the kind {kind:?}")),
        };
        if let Some(what) = what {
            // Named inside the state root, as the walk below names a path, and never by where a
            // link points.
            let name = entry.path().map_or_else(
                |_| String::from("an entry"),
                |path| match path.strip_prefix("state") {
                    Ok(inside) if !inside.as_os_str().is_empty() => inside.display().to_string(),
                    _ => path.display().to_string(),
                },
            );
            return Err(StoreError::failed(
                "checking the archive",
                &Message(format!(
                    "{name} is {what}, which no backup writes, so this archive is not one to \
                     unpack"
                )),
            ));
        }
        entry.unpack_in(directory.path()).map_err(unpacking)?;
    }

    // Every path in the manifest, checked before it is joined onto anything. A
    // manifest is a file somebody can write, and `../../etc/thing` joined onto the
    // state root writes outside it. The archive's own entries go through `tar`, which
    // checks its own names; this is the second mapping, which does not. Found by
    // review, and it was the worst defect in this file.
    let mut seen = std::collections::BTreeSet::new();
    for entry in &manifest.entries {
        check_path(&entry.path)?;
        // The flag says how the file is held in the archive, and the layout says which files are
        // secrets. A secret marked as plain would be restored as it stands, and a plain file marked
        // as sealed would stay in the archive. `auth.sqlite` is either, by whether the backup had a
        // passphrase. Review found the mode of a restored secret taken from the flag.
        let secret = in_secret_directory(&entry.path);
        if entry.encrypted != secret && entry.path != Path::new(crate::auth::FILE) {
            let (said, is) = match secret {
                true => ("plain", "a secret"),
                false => ("encrypted", "no secret"),
            };
            return Err(StoreError::failed(
                "checking the archive",
                &Message(format!(
                    "{} is {is} by the layout of a state root, and the manifest says it is \
                     {said}, so the archive is not one that a backup writes",
                    entry.path.display()
                )),
            ));
        }
        if !seen.insert(folded(&entry.path)) {
            return Err(StoreError::failed(
                "checking the archive",
                &Message(format!(
                    "{} is in the manifest twice, so what it holds depends on the \
                     order it is read in",
                    entry.path.display()
                )),
            ));
        }
    }

    // The entries of the archive itself, beside the paths of its manifest: an entry that the
    // manifest does not list is unpacked all the same, so the refusals of the reserved names and of
    // the side files of a database read the staged state root too, before any staged database
    // opens.
    unpacked_entries(directory.path(), &manifest, mac.is_some())?;

    let mut sealed = Vec::new();
    for entry in &manifest.entries {
        let staged = directory.path().join(inside(&entry.path));
        // A plain file, not a link that points somewhere else.
        if staged.symlink_metadata().is_ok_and(|kind| !kind.is_file()) {
            return Err(StoreError::failed(
                "checking the archive",
                &Message(format!(
                    "{} is not a plain file in the archive",
                    entry.path.display()
                )),
            ));
        }
        if !staged.exists() {
            return Err(StoreError::failed(
                "checking the archive",
                &Message(format!(
                    "{} is in the manifest and not in the archive",
                    entry.path.display()
                )),
            ));
        }
        // The length first, so a file of another size is refused before it is read whole.
        let length = staged
            .metadata()
            .map_err(|error| StoreError::failed("checking the archive", &error))?
            .len();
        if length != entry.bytes {
            return Err(StoreError::failed(
                "checking the archive",
                &Message(format!(
                    "{} is {length} bytes, and the manifest says {}",
                    entry.path.display(),
                    entry.bytes
                )),
            ));
        }
        let found = checksum(&staged)?;
        if found != entry.blake3 {
            return Err(StoreError::failed(
                "checking the archive",
                &Message(format!(
                    "{} is not what the manifest says it is",
                    entry.path.display()
                )),
            ));
        }

        if entry.encrypted {
            match &sealing {
                Some(sealing) => open_sealed(&staged, &sealing.seal, &entry.path)?,
                // No passphrase, so the configuration is restored and the secrets
                // are not. Said plainly rather than discovered later.
                None => sealed.push(entry.path.clone()),
            }
        }
    }

    Ok(Staged {
        directory,
        manifest,
        sealed,
        checked,
        held_back: Vec::new(),
    })
}

/// Put a staged restore in place.
///
/// The staging directory was checked before this ran, so what is left is moving
/// files. Every file is written through a temporary name and renamed, so a failure
/// halfway leaves a file that is either the old one or the new one.
///
/// It replaces. A restore never merges: two configurations mixed together is a
/// third that nobody chose.
pub fn put_in_place(staged: &Staged, root: &PinnedRoot) -> Result<Vec<PathBuf>, StoreError> {
    let state_root = root.path();
    // The checks before the mark read the state root by the path: what a restore would replace,
    // and the zones that are frozen. So the restore goes on only where the path still names the
    // root that it opened, and those checks were of the root that it changes.
    root.still_at_its_path()?;
    // Nothing goes where an entry that is neither a file nor a directory stands in a directory
    // that the archive does not carry, because that directory could not be removed: the restore
    // refuses before its first removal. The caller asks first, before its mark
    // ([`sweep_blockers`]), and this asks again for a link made since. Review found the restore
    // stopped after the sweep, and a run of the same archive stopped there again.
    let blockers = sweep_blockers(staged, root)?;
    if let Some(first) = blockers.first() {
        return Err(blocked(first, blockers.len()));
    }
    // Then the sweep, through directories opened from the state root down with no link followed
    // ([`Sweep`]): each file and each directory that the archive does not carry, the deepest
    // first, and a flush of each directory that stays once its entries are settled. A removal
    // that is not durable can come back after a power loss, and the mark that this restore
    // clears at the end **is** durable. Each directory is flushed at each run, so a removal that a
    // run before made and did not flush is made durable by the next run, which no longer finds
    // it. Review found both: the removals went by the path, through any link swapped in after the
    // listing, and a removal that a run before made was never flushed.
    let sweep = Sweep::of(staged, state_root);
    let state = root.handle();
    for owned in owned_names(staged) {
        let relative = Path::new(owned);
        match open_directory(state, relative, &state_root.join(relative)) {
            Ok(opened) => sweep.directory(&opened, relative)?,
            Err(error) if error.missing => continue,
            Err(error) => return Err(error.into()),
        }
    }
    flush_directory(state, Path::new(""))?;

    let mut written = Vec::new();
    for entry in &staged.manifest.entries {
        // A secret nobody could open stays in the archive rather than being written
        // back as ciphertext, which would look like a key and not be one. A query log that the
        // plan leaves out stays there too.
        if staged.left_in_archive(&entry.path) {
            continue;
        }
        // The copy of the serial witness is merged, and never put in place.
        if under_witness_copy(&entry.path) {
            continue;
        }
        hooks::writing(&entry.path);
        stops::reached(&entry.path, stops::Side::Before)?;
        put_file(staged, root, entry)?;
        written.push(entry.path.clone());
        stops::reached(&entry.path, stops::Side::After)?;
    }
    // What comes after the files goes by the path: the databases open there, and the revision
    // that records the restore is written there. So the restore stops where the path no longer
    // names the root that holds the files.
    root.still_at_its_path()?;
    Ok(written)
}

/// Write the restored file of `entry` into the state root `root`, through directories opened from
/// its handle down, with no link followed: a state root or a directory swapped for a link after it
/// was opened takes nothing of the restore into the target of the link. Review found the files
/// written by the path once the sweep went through the handle.
fn put_file(staged: &Staged, root: &PinnedRoot, entry: &Entry) -> Result<(), StoreError> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    let shown = root.path().join(&entry.path);
    let from = staged.directory.path().join(inside(&entry.path));
    let Some(name) = entry.path.file_name() else {
        return Err(StoreError::failed(
            "restoring a file",
            &Message(format!("{} names no file", entry.path.display())),
        ));
    };
    let directory = restored_directory(root, &entry.path)?;

    // A link at the name of the file stops the restore, as one on the way to it does. The rename
    // would replace a link rather than follow it, but a link where a file is meant to be is
    // somebody's, so it is not replaced without a word. Found by review.
    match rustix::fs::statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(found) if FileType::from_raw_mode(found.st_mode) == FileType::Symlink => {
            return Err(StoreError::failed(
                "restoring a file",
                &Message(format!(
                    "{} is a link, and a restore does not write through links",
                    shown.display()
                )),
            ));
        }
        Ok(_) | Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(failed_at("reading a restore destination", &shown, error)),
    }

    // A database's write-ahead log and its shared-memory file belong to the database that was
    // there. Leaving them beside a restored file lets the next open replay pages from another
    // database, or refuse to open at all. Found by review. A leftover that cannot be removed fails
    // the restore for the same reason: pretending it is gone restores a database that replays
    // another database's pages. Also found by review.
    let database = is_database(&entry.path);
    if database {
        // The rollback journal too: a hot journal of the store that was here would roll its pages
        // back over the restored file at the next open.
        for beside in SIDE_FILES {
            let mut leftover = name.to_os_string();
            leftover.push(beside);
            match rustix::fs::unlinkat(&directory, leftover.as_os_str(), AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(error) => {
                    return Err(failed_at(
                        "removing a leftover side file of a database",
                        &shown.with_file_name(&leftover),
                        error,
                    ));
                }
            }
        }
    }

    // Copied to a name beside the target and renamed onto it, so a reader never sees half a file
    // and a failure leaves the old one. The file and its directory are flushed, or a restore that
    // a power cut follows leaves a name with nothing behind it.
    //
    // The temporary is created fresh, never opened if something already holds the name, and a
    // link there is not followed: a planted `.restoring` link was a second way to write outside
    // the roots. Whatever holds the name is removed first, which removes a link itself and not
    // what it points at. Found by review.
    let temporary = Path::new(name).with_extension("restoring");
    match rustix::fs::unlinkat(&directory, temporary.as_os_str(), AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(failed_at("clearing a leftover temporary", &shown, error)),
    }
    let fresh = rustix::fs::openat(
        &directory,
        temporary.as_os_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|error| failed_at("creating a restored file", &shown, error))?;
    let mut fresh = std::fs::File::from(fresh);
    let mut source = std::fs::File::open(&from)
        .map_err(|error| StoreError::failed("opening a staged file", &error))?;
    std::io::copy(&mut source, &mut fresh)
        .map_err(|error| StoreError::failed("copying a restored file", &error))?;
    // The mode that the server writes, whatever the archive or the umask said. A secret and a
    // database are owner-only, by the path of the file and not by the flag of the manifest, and
    // everything else follows the mode this server writes a configuration file with. Without this a
    // restored file took the umask of whoever ran the restore, so a restored `auth.sqlite` could be
    // world-readable while the same file written by the server is not. Found by review. Set on the
    // open file, before its rename, so no path is followed and the file has no other mode under its
    // name.
    let mode = if in_secret_directory(&entry.path) || database {
        crate::open::DATABASE_MODE
    } else {
        RESTORED_FILE_MODE
    };
    rustix::fs::fchmod(&fresh, crate::open::rustix_mode(mode))
        .map_err(|error| failed_at("setting the mode of a restored file", &shown, error))?;
    fresh
        .sync_all()
        .map_err(|error| StoreError::failed("flushing a restored file", &error))?;
    drop(fresh);
    stops::renaming(&entry.path);
    rustix::fs::renameat(&directory, temporary.as_os_str(), &directory, name)
        .map_err(|error| failed_at("putting a restored file in place", &shown, error))?;
    rustix::fs::fsync(&directory)
        .map_err(|error| failed_at("flushing a restored file", &shown, error))
}

/// The directory that holds `relative`, opened one component at a time from the handle of `root`,
/// with no link followed. Each directory on the way gets its mode, 0700 for a directory of secrets
/// and 0750 for any other, whether this run made it or found it, so a rerun repairs a directory
/// that a run before made and did not finish. The mode is set relative to the parent before the
/// directory is opened, so a umask that takes the bits of the owner away cannot stop the open. A
/// component that is a link stops the restore, and so does one that is no directory. A plain join
/// and `create_dir_all` follow whatever is on the disk, so a link planted inside a root sent the
/// write outside the root. Found by review, and it was the worst defect in this file's third
/// review.
fn restored_directory(root: &PinnedRoot, relative: &Path) -> Result<OwnedFd, StoreError> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mode = if in_secret_directory(relative) {
        SECRET_DIRECTORY_MODE
    } else {
        RESTORED_DIRECTORY_MODE
    };
    let mut opened = rustix::fs::openat(root.handle(), ".", flags, Mode::empty())
        .map_err(|error| failed_at("opening the state root", root.path(), error))?;
    let mut at = root.path().to_path_buf();
    let Some(parent) = relative.parent() else {
        return Ok(opened);
    };
    let in_the_way = |at: &Path, link: bool| {
        let why = if link {
            "is a link, and a restore does not write through links"
        } else {
            "is in the way of a restored directory"
        };
        StoreError::failed(
            "restoring a file",
            &Message(format!("{} {why}", at.display())),
        )
    };
    for component in parent.components() {
        let component = component.as_os_str();
        at.push(component);
        let found = match rustix::fs::statat(&opened, component, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(found) => Some(FileType::from_raw_mode(found.st_mode)).zip(Some(found.st_mode)),
            Err(rustix::io::Errno::NOENT) => None,
            Err(error) => return Err(failed_at("reading a restore destination", &at, error)),
        };
        let changed = match found {
            None => {
                rustix::fs::mkdirat(&opened, component, crate::open::rustix_mode(mode)).map_err(
                    |error| failed_at("making a directory for a restored file", &at, error),
                )?;
                true
            }
            Some((FileType::Symlink, _)) => return Err(in_the_way(&at, true)),
            Some((FileType::Directory, found)) => crate::open::std_mode(found) & 0o777 != mode,
            Some(_) => return Err(in_the_way(&at, false)),
        };
        if changed {
            // `mkdir` takes the umask off whatever it was asked for, and a run before can have
            // stopped between its `mkdir` and this. A restore is not the place where a mode comes
            // from the shell that ran it. Found by review.
            rustix::fs::chmodat(
                &opened,
                component,
                crate::open::rustix_mode(mode),
                AtFlags::empty(),
            )
            .map_err(|error| failed_at("setting the mode of a restored directory", &at, error))?;
            rustix::fs::fsync(&opened).map_err(|error| {
                failed_at("flushing a directory for a restored file", &at, error)
            })?;
        }
        let next =
            rustix::fs::openat(&opened, component, flags, Mode::empty()).map_err(|error| {
                match error {
                    rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP => in_the_way(&at, true),
                    error => failed_at("opening a restored directory", &at, error),
                }
            })?;
        if changed {
            rustix::fs::fsync(&next).map_err(|error| {
                failed_at("flushing a directory for a restored file", &at, error)
            })?;
        }
        opened = next;
    }
    Ok(opened)
}

/// Every path the archive carries, as it would land in the state root.
fn carried_paths(staged: &Staged, state_root: &Path) -> std::collections::BTreeSet<PathBuf> {
    staged
        .manifest
        .entries
        .iter()
        .map(|entry| state_root.join(&entry.path))
        .collect()
}

/// The names of the directories a restore owns, under the state root: the generation store, and
/// each secret directory that [`owned_directories`] gives.
fn owned_names(staged: &Staged) -> Vec<&'static str> {
    let carries_secrets =
        |directory: &str| {
            staged.manifest.entries.iter().any(|entry| {
                entry.path.starts_with(directory) && !staged.sealed.contains(&entry.path)
            })
        };
    let mut owned = vec!["generations"];
    owned.extend(
        SECRET_DIRECTORIES
            .iter()
            .copied()
            .filter(|directory| carries_secrets(directory)),
    );
    owned
}

/// The directories a restore owns, and therefore sweeps.
///
/// The generation store always, because that is what the archive is about. A secret
/// directory only when the archive carried it **and** the secrets could be opened: a
/// restore that carries no key must not delete the only copy of one, and a restore that
/// carries a key it cannot open must not either. Found by review, after a restore from
/// another machine left that machine's old keys beside the new configuration.
///
/// The config root is not swept, and is not in the archive either. It is a checkout of
/// the generation, and a restore projects it from the generation it restored.
fn owned_directories(staged: &Staged, state_root: &Path) -> Vec<PathBuf> {
    let carries_secrets =
        |directory: &str| {
            staged.manifest.entries.iter().any(|entry| {
                entry.path.starts_with(directory) && !staged.sealed.contains(&entry.path)
            })
        };
    let mut owned = vec![state_root.join("generations")];
    for directory in SECRET_DIRECTORIES {
        if carries_secrets(directory) {
            owned.push(state_root.join(directory));
        }
    }
    owned
}

/// The files a restore would replace, for saying so before it does.
///
/// A restore replaces rather than merges, so an operator has to be told what is
/// about to go.
pub fn would_replace(staged: &Staged, state_root: &Path) -> Vec<PathBuf> {
    staged
        .manifest
        .entries
        .iter()
        .filter(|entry| !staged.left_in_archive(&entry.path) && !under_witness_copy(&entry.path))
        .map(|entry| state_root.join(&entry.path))
        .filter(|path| path.exists())
        .collect()
}

/// The files a restore would delete, for saying so before it does.
///
/// The sweep removes what the archive does not carry from the directories it owns, and
/// the preview said nothing about those: an operator was told about the files that would
/// be replaced and not about the ones that would go. Found by review.
pub fn would_remove(staged: &Staged, state_root: &Path) -> Result<Vec<PathBuf>, StoreError> {
    let carried = carried_paths(staged, state_root);
    let mut going = Vec::new();
    for owned in owned_directories(staged, state_root) {
        if !owned.exists() {
            continue;
        }
        // A directory this cannot read is an error and not an empty answer. Swallowing it
        // made the preview a second, weaker plan than the sweep: the sweep would walk the
        // same directory, succeed or fail on its own, and delete files the preview never
        // listed. Found by review.
        for (_, path) in walk(&owned, &owned)? {
            if !carried.contains(&path) {
                going.push(path);
            }
        }
    }
    going.sort();
    Ok(going)
}

/// The directories a restore would remove, for saying so before it does, the deepest first: each
/// directory inside a directory that the restore owns that holds no file the archive carries,
/// such as the directory of a generation past the archive's revision. A directory on the way to
/// a carried file stays, whatever it holds after the sweep. A link is no directory here, as in
/// the sweep of the files.
pub fn would_remove_directories(
    staged: &Staged,
    state_root: &Path,
) -> Result<Vec<PathBuf>, StoreError> {
    let carried = carried_paths(staged, state_root);
    let mut going = Vec::new();
    for owned in owned_directories(staged, state_root) {
        if !owned.exists() {
            continue;
        }
        for directory in directories_in(&owned)? {
            if !carried.iter().any(|path| path.starts_with(&directory)) {
                going.push(directory);
            }
        }
    }
    going.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });
    Ok(going)
}

/// The record of the lists that a pass of the watcher owes and its name before its rename, in the
/// order a restore deletes them.
const PENDING_LISTS_NAMES: [&str; 2] = [PENDING_LISTS, PENDING_LISTS_NEW];

/// The record of the lists that a pass of the watcher owes and its new copy that stand under
/// `state_root`, for saying that a restore deletes them. A link at a name is listed as the link.
pub fn would_remove_pending_lists(state_root: &Path) -> Vec<PathBuf> {
    PENDING_LISTS_NAMES
        .iter()
        .map(|name| state_root.join(name))
        .filter(|path| std::fs::symlink_metadata(path).is_ok())
        .collect()
}

/// The names of that record under the pinned state root `root` that stand as no file and no link,
/// such as a directory, which the delete cannot remove: read before the mark, so the restore
/// refuses while nothing is replaced.
///
/// # Errors
///
/// Where a name does not read for another cause than that it is not there.
pub fn pending_lists_blockers(root: &PinnedRoot) -> Result<Vec<PathBuf>, StoreError> {
    use rustix::fs::FileType;
    let mut found = Vec::new();
    for name in PENDING_LISTS_NAMES {
        let path = root.path().join(name);
        match rustix::fs::statat(root.handle(), name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile | FileType::Symlink => {}
                _ => found.push(path),
            },
            Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                return Err(failed_at("reading the record of owed lists", &path, error));
            }
        }
    }
    Ok(found)
}

/// Delete the record of the lists that a pass of the watcher owes, then its new copy, through the
/// pinned state root, and flush the state root, under the mark of the restore and before any file
/// is replaced. The record belongs to the configuration root that the restore replaces, so a list
/// that it owed is owed no more, and the same bytes saved after the restore are no list that a pass
/// owes. A name that is not there is passed over, so a run after a crash deletes what the run
/// before left, and flushes what it did not flush.
///
/// # Errors
///
/// Where a name stands and cannot be deleted, such as a directory under it, or the flush fails.
pub fn remove_pending_lists(root: &PinnedRoot) -> Result<(), StoreError> {
    for name in PENDING_LISTS_NAMES {
        match rustix::fs::unlinkat(root.handle(), name, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                return Err(failed_at(
                    "deleting the record of owed lists",
                    &root.path().join(name),
                    error,
                ));
            }
        }
    }
    rustix::fs::fsync(root.handle())
        .map_err(|error| failed_at("deleting the record of owed lists", root.path(), error))
}

/// The names of the store of the times of records and of its side files, in the order a restore
/// deletes them: the store first, then its `-wal`, its `-shm` and its
/// `-journal`. The store is in WAL mode, so a `-journal` is what a switch of the journal mode that
/// a crash cut short leaves, and SQLite replays it into a store that opens beside it. A crash
/// between the deletes leaves side files with no store, which the next start moves aside before
/// it makes a new store, and never a store with a log of rows that the restore meant to delete.
fn record_times_names() -> [String; 4] {
    let store = crate::record_times::FILE;
    [
        String::from(store),
        format!("{store}-wal"),
        format!("{store}-shm"),
        format!("{store}-journal"),
    ]
}

/// The store of the times of records and its side files that stand under `state_root`, for
/// saying that a restore deletes them. A link at a name is listed as the link, which the delete
/// removes.
pub fn would_remove_record_times(state_root: &Path) -> Vec<PathBuf> {
    record_times_names()
        .iter()
        .map(|name| state_root.join(name))
        .filter(|path| std::fs::symlink_metadata(path).is_ok())
        .collect()
}

/// The names of the times of records under the pinned state root `root` that stand as no file and
/// no link, such as a directory, which the delete cannot remove: read with no link followed, before
/// the mark, so the restore refuses while nothing is replaced.
///
/// # Errors
///
/// Where a name does not read for another cause than that it is not there.
pub fn record_times_blockers(root: &PinnedRoot) -> Result<Vec<PathBuf>, StoreError> {
    use rustix::fs::FileType;
    let mut found = Vec::new();
    for name in record_times_names() {
        let path = root.path().join(&name);
        match rustix::fs::statat(
            root.handle(),
            name.as_str(),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(stat) => match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile | FileType::Symlink => {}
                _ => found.push(path),
            },
            Err(rustix::io::Errno::NOENT) => {}
            Err(error) => return Err(failed_at("reading the times of records", &path, error)),
        }
    }
    Ok(found)
}

/// Delete the store of the times of records, then its `-wal`, its `-shm` and its `-journal`, through the pinned
/// state root, and flush the state root, under the mark of the restore and before any file is
/// replaced. The times are this node's: an archive carries none, so after a
/// restore every time is unknown, and no row of the installation that was here stays beside the
/// records of the archive. A name that is not there is passed over, so a run after a crash
/// deletes what the run before left, and flushes the deletes that it made and did not flush.
///
/// # Errors
///
/// Where a name stands and cannot be deleted, such as a directory under it, or the flush fails.
pub fn remove_record_times(root: &PinnedRoot) -> Result<(), StoreError> {
    for name in record_times_names() {
        match rustix::fs::unlinkat(root.handle(), name.as_str(), rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                return Err(failed_at(
                    "deleting the times of records",
                    &root.path().join(&name),
                    error,
                ));
            }
        }
    }
    rustix::fs::fsync(root.handle())
        .map_err(|error| failed_at("deleting the times of records", root.path(), error))
}

/// The entries that would stop the sweep of a restore, for refusing before anything goes: each
/// entry that is neither a file nor a directory, such as a link, a FIFO or a device, inside a
/// directory that the restore would remove. Such a directory cannot be removed while it holds
/// one, and the sweep follows no link. One in a directory that stays is left alone, as the sweep
/// always left it. Read through the pinned root, as the sweep reads it.
pub fn sweep_blockers(staged: &Staged, root: &PinnedRoot) -> Result<Vec<PathBuf>, StoreError> {
    let sweep = Sweep::of(staged, root.path());
    let mut found = Vec::new();
    for owned in owned_names(staged) {
        let relative = Path::new(owned);
        match open_directory(root.handle(), relative, &root.path().join(relative)) {
            Ok(opened) => sweep.blockers(&opened, relative, &mut found)?,
            Err(error) if error.missing => continue,
            Err(error) => return Err(error.into()),
        }
    }
    found.sort();
    Ok(found)
}

/// The refusal of a restore where `first` stands in a directory that the archive does not carry,
/// with `count` such entries in all.
fn blocked(first: &Path, count: usize) -> StoreError {
    let more = match count {
        0 | 1 => String::new(),
        more => format!(", and {} more", more - 1),
    };
    StoreError::failed(
        "removing a directory the archive does not carry",
        &Message(format!(
            "{} is neither a file nor a directory, in a directory that the archive does not \
             carry{more}, so that directory cannot be removed. Remove it by hand, then run the \
             same archive again",
            first.display()
        )),
    )
}

/// The sweep of a restore, through directory handles: each entry is opened or removed relative
/// to the directory that holds it, which was opened from the state root down with no link
/// followed. A link swapped in for a directory after the listing fails its open, and nothing
/// behind it is touched.
struct Sweep {
    /// The paths that the archive carries, relative to the state root.
    carried: std::collections::BTreeSet<PathBuf>,
    /// The state root as the operator named it, for the paths that a refusal names.
    root: PathBuf,
}

/// Why a directory of the sweep did not open, and whether it is missing.
struct Unopened {
    missing: bool,
    error: StoreError,
}

impl From<Unopened> for StoreError {
    fn from(unopened: Unopened) -> Self {
        unopened.error
    }
}

/// The failure of `what` at `path`, with what the system said.
fn failed_at(what: &'static str, path: &Path, error: rustix::io::Errno) -> StoreError {
    StoreError::failed(
        what,
        &Message(format!(
            "{}: {}",
            path.display(),
            std::io::Error::from(error)
        )),
    )
}

/// The state root of a restore, opened once, right after the claim, with no link followed, and
/// held: the mark, the preflight, the sweep, its flushes and the writes of the restored files all
/// go through this handle. A state root swapped for a link after the claim sends none of them into
/// the link's target. The checks before the sweep and the databases after the files go by the path,
/// so the restore stops where the path names another directory ([`PinnedRoot::still_at_its_path`]).
/// The roots are made with no link in them, so a state root that is a link is refused here too.
/// Review found the state root opened again by its path at the sweep, and then the files written by
/// the path.
#[derive(Debug)]
pub struct PinnedRoot {
    handle: OwnedFd,
    path: PathBuf,
}

impl PinnedRoot {
    /// Open the state root at `state_root`, which must be a directory and no link.
    pub fn open(state_root: &Path) -> Result<Self, StoreError> {
        use rustix::fs::{Mode, OFlags};
        let handle = rustix::fs::openat(
            rustix::fs::CWD,
            state_root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| match error {
            rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP => StoreError::failed(
                "opening the state root",
                &Message(format!(
                    "{} is a link or no directory, and a restore follows no link",
                    state_root.display()
                )),
            ),
            error => failed_at("opening the state root", state_root, error),
        })?;
        let owner = rustix::fs::fstat(&handle)
            .map_err(|error| failed_at("reading the state root", state_root, error))?
            .st_uid;
        if let Some(refusal) = another_owner(rustix::process::geteuid().as_raw(), owner, state_root)
        {
            return Err(refusal);
        }
        Ok(Self {
            handle,
            path: state_root.to_path_buf(),
        })
    }

    /// The path that the state root was opened at.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn handle(&self) -> &OwnedFd {
        &self.handle
    }

    /// Whether the path still names the directory that was opened, and no link. The checks of a
    /// restore read the state root by the path before the sweep, and the databases open by the
    /// path after the files are in place, so the restore goes on only where the path names the
    /// root that it changes: before the sweep and after the last file.
    fn still_at_its_path(&self) -> Result<(), StoreError> {
        let opened = rustix::fs::fstat(&self.handle)
            .map_err(|error| failed_at("reading the state root", &self.path, error))?;
        // A path that names nothing now, or whose parent is no directory, is a root that moved as
        // much as one replaced. Review found a moved root answered with a bare "No such file" after
        // the files were written.
        let (now, why) = match rustix::fs::statat(
            rustix::fs::CWD,
            &self.path,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(now) => (Some(now), String::new()),
            Err(error) => (None, format!(" ({})", std::io::Error::from(error))),
        };
        match now.is_some_and(|now| (opened.st_dev, opened.st_ino) == (now.st_dev, now.st_ino)) {
            true => Ok(()),
            false => Err(StoreError::failed(
                "putting a restore in place",
                &Message(format!(
                    "{} is no longer the state root that the restore opened{why}, so the \
                     restore stops there. Put the directory that it opened back at that path, \
                     and run the same archive again",
                    self.path.display()
                )),
            )),
        }
    }
}

/// The refusal of a restore that runs as root, `euid` 0, over a state root that user `owner`
/// owns. The restore runs as the user of the server, with the server stopped, as `zone export`
/// does: the files it makes are that user's, and a restore as root makes files that the server
/// cannot open. A state root of root is root's to restore.
fn another_owner(euid: u32, owner: u32, state_root: &Path) -> Option<StoreError> {
    (euid == 0 && owner != 0).then(|| {
        StoreError::failed(
            "opening the state root",
            &Message(format!(
                "{} belongs to user {owner}, and a restore that runs as root makes files that \
                 user cannot open. Run it as that user, with the server stopped, as in \
                 `sudo -u tadoru tadoru restore <archive>`",
                state_root.display()
            )),
        )
    })
}

/// Open the directory `relative`, one component at a time from `parent`, with no link followed.
/// `shown` names it in a refusal.
fn open_directory(
    parent: impl std::os::fd::AsFd,
    relative: &Path,
    shown: &Path,
) -> Result<OwnedFd, Unopened> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let unopened = |error: rustix::io::Errno| Unopened {
        missing: error == rustix::io::Errno::NOENT,
        error: match error {
            // What `NOFOLLOW` with `DIRECTORY` gives a link: said as what it is.
            rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP => StoreError::failed(
                "opening a directory a restore owns",
                &Message(format!(
                    "{} is a link or no directory, and a restore follows no link",
                    shown.display()
                )),
            ),
            error => failed_at("opening a directory a restore owns", shown, error),
        },
    };
    let mut components = relative.components();
    let Some(first) = components.next() else {
        return Err(unopened(rustix::io::Errno::INVAL));
    };
    let mut opened =
        rustix::fs::openat(&parent, first.as_os_str(), flags, Mode::empty()).map_err(unopened)?;
    for component in components {
        opened = rustix::fs::openat(&opened, component.as_os_str(), flags, Mode::empty())
            .map_err(unopened)?;
    }
    Ok(opened)
}

/// Flush the directory `directory`, which `relative` names in a refusal.
fn flush_directory(directory: impl std::os::fd::AsFd, relative: &Path) -> Result<(), StoreError> {
    rustix::fs::fsync(&directory)
        .map_err(|error| failed_at("flushing a directory a restore swept", relative, error))?;
    hooks::flushed(relative);
    Ok(())
}

impl Sweep {
    fn of(staged: &Staged, state_root: &Path) -> Self {
        Self {
            carried: staged
                .manifest
                .entries
                .iter()
                .map(|entry| entry.path.clone())
                .collect(),
            root: state_root.to_path_buf(),
        }
    }

    /// Whether the archive carries `relative` or anything below it.
    fn keeps(&self, relative: &Path) -> bool {
        self.carried.iter().any(|path| path.starts_with(relative))
    }

    /// The entries below the open directory `directory`, which `relative` names, that stop its
    /// sweep ([`sweep_blockers`]), into `found`.
    fn blockers(
        &self,
        directory: &OwnedFd,
        relative: &Path,
        found: &mut Vec<PathBuf>,
    ) -> Result<(), StoreError> {
        use rustix::fs::{AtFlags, FileType};
        use std::os::unix::ffi::OsStrExt as _;
        let listing = rustix::fs::Dir::read_from(directory).map_err(|error| {
            failed_at(
                "reading a directory a restore owns",
                &self.root.join(relative),
                error,
            )
        })?;
        let kept = self.keeps(relative);
        for entry in listing {
            let entry = entry.map_err(|error| {
                failed_at(
                    "reading a directory a restore owns",
                    &self.root.join(relative),
                    error,
                )
            })?;
            let name = std::ffi::OsStr::from_bytes(entry.file_name().to_bytes()).to_os_string();
            if name == "." || name == ".." {
                continue;
            }
            let path = relative.join(&name);
            let mut kind = entry.file_type();
            if kind == FileType::Unknown {
                let stat =
                    rustix::fs::statat(directory, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW)
                        .map_err(|error| {
                            failed_at(
                                "reading what a directory entry is",
                                &self.root.join(&path),
                                error,
                            )
                        })?;
                kind = FileType::from_raw_mode(stat.st_mode);
            }
            match kind {
                FileType::RegularFile => {}
                FileType::Directory => {
                    let child =
                        open_directory(directory, Path::new(&name), &self.root.join(&path))?;
                    self.blockers(&child, &path, found)?;
                }
                _ if !kept => found.push(self.root.join(&path)),
                _ => {}
            }
        }
        Ok(())
    }

    /// Sweep the open directory `directory`, which `relative` names under the state root: remove
    /// each file and each directory below it that the archive does not carry, the deepest first,
    /// and flush it once its entries are settled.
    fn directory(&self, directory: &OwnedFd, relative: &Path) -> Result<(), StoreError> {
        use rustix::fs::{AtFlags, FileType};
        use std::os::unix::ffi::OsStrExt as _;
        let mut entries = Vec::new();
        let listing = rustix::fs::Dir::read_from(directory)
            .map_err(|error| failed_at("reading a directory a restore owns", relative, error))?;
        for entry in listing {
            let entry = entry.map_err(|error| {
                failed_at("reading a directory a restore owns", relative, error)
            })?;
            let name = std::ffi::OsStr::from_bytes(entry.file_name().to_bytes()).to_os_string();
            if name == "." || name == ".." {
                continue;
            }
            entries.push((name, entry.file_type()));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        hooks::listed(relative);
        let kept = self.keeps(relative);
        for (name, mut kind) in entries {
            let path = relative.join(&name);
            if kind == FileType::Unknown {
                let stat =
                    rustix::fs::statat(directory, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW)
                        .map_err(|error| {
                            failed_at("reading what a directory entry is", &path, error)
                        })?;
                kind = FileType::from_raw_mode(stat.st_mode);
            }
            match kind {
                FileType::RegularFile if self.carried.contains(&path) => {}
                FileType::RegularFile => {
                    rustix::fs::unlinkat(directory, name.as_os_str(), AtFlags::empty()).map_err(
                        |error| {
                            failed_at(
                                "removing a file the archive does not carry",
                                &self.root.join(&path),
                                error,
                            )
                        },
                    )?;
                    hooks::removed(&path)?;
                }
                FileType::Directory => {
                    let child =
                        open_directory(directory, Path::new(&name), &self.root.join(&path))?;
                    self.directory(&child, &path)?;
                    drop(child);
                    if !self.keeps(&path) {
                        rustix::fs::unlinkat(directory, name.as_os_str(), AtFlags::REMOVEDIR)
                            .map_err(|error| {
                                failed_at(
                                    "removing a directory the archive does not carry",
                                    &self.root.join(&path),
                                    error,
                                )
                            })?;
                        hooks::removed(&path)?;
                    }
                }
                // A link, a FIFO or a device in a directory that goes: that directory cannot go.
                // `sweep_blockers` refused it before the sweep, so this is one made since.
                _ if !kept => return Err(blocked(&self.root.join(&path), 1)),
                _ => tracing::warn!(
                    path = %path.display(),
                    "an entry inside a storage root that is neither a file nor a directory is \
                     left alone"
                ),
            }
        }
        flush_directory(directory, relative)
    }
}

/// The points where a test of the sweep steps in. Nothing happens at them outside the tests.
#[cfg(not(test))]
mod hooks {
    use std::path::Path;

    pub(super) fn listed(_: &Path) {}

    pub(super) fn removed(_: &Path) -> Result<(), crate::error::StoreError> {
        Ok(())
    }

    pub(super) fn flushed(_: &Path) {}

    pub(super) fn writing(_: &Path) {}
}

/// The points where a test of another crate stops the files of a restore, as a crash would there:
/// right before or right after the file of one path is put in place. Only the feature
/// `test-support` builds them, and only in a build with debug assertions. Only the tests of
/// `tadoru` turn the feature on, so an ordinary build of the binary has none, and a release build
/// of `--all-targets` has none either. Review asked for a stop inside the real loop of the files.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub mod stops {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    use crate::error::StoreError;

    /// The side of the write of its file that a stop is on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Side {
        Before,
        After,
    }

    /// What a test runs on the thread of a restore, at the file of a path.
    pub type Run = (PathBuf, Box<dyn FnMut()>);

    thread_local! {
        static AT: RefCell<Option<(PathBuf, Side)>> = const { RefCell::new(None) };
        static RENAMING: RefCell<Option<Run>> = const { RefCell::new(None) };
    }

    /// Stop each restore on this thread at the file of `at`, on its side, or nowhere with `None`.
    pub fn stop_at(at: Option<(PathBuf, Side)>) {
        AT.with(|cell| *cell.borrow_mut() = at);
    }

    /// Run something in each restore on this thread at the file of a path, after the leftovers of a
    /// database beside it are removed and its copy is written, right before the rename that puts it
    /// in place, or nowhere with `None`.
    pub fn run_before_rename(at: Option<Run>) {
        RENAMING.with(|cell| *cell.borrow_mut() = at);
    }

    pub(super) fn renaming(path: &Path) {
        RENAMING.with(|cell| {
            if let Some((at, run)) = cell.borrow_mut().as_mut()
                && at == path
            {
                run();
            }
        });
    }

    /// End the process at the step `step` of a restore, where `TADORU_TEST_RESTORE_ABORT` names
    /// it, as a crash there would: no unwind, and no close of a database. A line on standard error
    /// says first that the step was reached, for the test that waits for it.
    pub fn abort_at(step: &str) {
        if std::env::var("TADORU_TEST_RESTORE_ABORT").is_ok_and(|named| named == step) {
            eprintln!("reached {step}");
            std::process::abort();
        }
    }

    pub(super) fn reached(path: &Path, side: Side) -> Result<(), StoreError> {
        abort_at(&format!(
            "{}:{}",
            path.display(),
            match side {
                Side::Before => "before",
                Side::After => "after",
            }
        ));
        AT.with(|cell| match cell.borrow().as_ref() {
            Some((at, on)) if at == path && *on == side => Err(StoreError::failed(
                "restoring a file",
                &super::Message(format!(
                    "a test stopped the restore {} {}",
                    match side {
                        Side::Before => "before",
                        Side::After => "after",
                    },
                    path.display()
                )),
            )),
            _ => Ok(()),
        })
    }
}

/// Outside the feature `test-support`, or in a build without debug assertions, the stops of the
/// files do nothing.
#[cfg(not(all(debug_assertions, feature = "test-support")))]
mod stops {
    use std::path::Path;

    use crate::error::StoreError;

    pub(super) enum Side {
        Before,
        After,
    }

    pub(super) fn reached(_: &Path, _: Side) -> Result<(), StoreError> {
        Ok(())
    }

    pub(super) fn renaming(_: &Path) {}

    /// The step of a restore where a test of the binary ends the process: nothing here.
    pub fn abort_at(_: &str) {}
}

/// The points where a test of the sweep steps in: after a directory is listed, after each
/// removal, which can fail as a crash there would, after each flush, which it records, and before
/// each restored file is written.
#[cfg(test)]
pub(crate) mod hooks {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    type Listed = Box<dyn FnMut(&Path)>;

    thread_local! {
        pub(crate) static LISTED: RefCell<Option<Listed>> = RefCell::new(None);
        pub(crate) static WRITING: RefCell<Option<Listed>> = RefCell::new(None);
        pub(crate) static FAIL_AFTER: RefCell<Option<usize>> = const { RefCell::new(None) };
        pub(crate) static FLUSHED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn listed(relative: &Path) {
        LISTED.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(relative);
            }
        });
    }

    pub(super) fn removed(relative: &Path) -> Result<(), crate::error::StoreError> {
        FAIL_AFTER.with(|left| match left.borrow_mut().as_mut() {
            Some(0) => Err(crate::error::StoreError::failed(
                "a test",
                &super::Message(format!(
                    "a fault after the removal of {}",
                    relative.display()
                )),
            )),
            Some(left) => {
                *left -= 1;
                Ok(())
            }
            None => Ok(()),
        })
    }

    pub(super) fn flushed(relative: &Path) {
        FLUSHED.with(|flushed| flushed.borrow_mut().push(relative.to_path_buf()));
    }

    pub(super) fn writing(relative: &Path) {
        WRITING.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(relative);
            }
        });
    }
}

/// Every directory below `directory`, not following a link, and not `directory` itself.
fn directories_in(directory: &Path) -> Result<Vec<PathBuf>, StoreError> {
    let start = std::fs::symlink_metadata(directory)
        .map_err(|error| StoreError::failed("reading a directory a restore owns", &error))?;
    if start.file_type().is_symlink() {
        return Err(StoreError::failed(
            "reading a directory a restore owns",
            &Message(format!(
                "{} is a link, and a restore does not follow one",
                directory.display()
            )),
        ));
    }
    let mut found = Vec::new();
    let mut waiting = vec![directory.to_path_buf()];
    while let Some(next) = waiting.pop() {
        let entries = std::fs::read_dir(&next)
            .map_err(|error| StoreError::failed("reading a directory a restore owns", &error))?;
        for entry in entries {
            let entry =
                entry.map_err(|error| StoreError::failed("reading a directory entry", &error))?;
            let kind = entry
                .file_type()
                .map_err(|error| StoreError::failed("reading what a directory entry is", &error))?;
            if kind.is_dir() {
                found.push(entry.path());
                waiting.push(entry.path());
            }
        }
    }
    Ok(found)
}

/// Refuse a path that would write outside the root it is joined onto.
///
/// Relative, no `..`, no root, no prefix, and nothing empty. A manifest is a file an
/// attacker can write, and this is the only thing between it and the filesystem.
/// Found by review.
fn check_path(path: &Path) -> Result<(), StoreError> {
    use std::path::Component;

    let refused = |why: &str| {
        StoreError::failed(
            "checking the archive",
            &Message(format!(
                "{} {why}, so this archive is not one to unpack",
                path.display()
            )),
        )
    };
    // A first part outside ASCII, before any other check. A volume that folds Unicode case and
    // normalization, as APFS does, takes `ſerials.sqlite` (long s) as `serials.sqlite` and
    // `auth.locK` (Kelvin sign) as `auth.lock`, and the ASCII fold of [`folded`] misses both. Every
    // name that a restore treats in a special way is a first part: the locks, the witness, the
    // databases, the generations, the secret directories and `witness-copy`. A part below it can be
    // outside ASCII, as the name of a file of the configuration root in a generation.
    let raw = path.as_os_str().as_encoded_bytes();
    let first_raw = raw.split(|byte| *byte == b'/').next().unwrap_or_default();
    if !first_raw.is_ascii() {
        return Err(refused(
            "holds a first part outside ASCII, a name at the root that this server never writes",
        ));
    }
    if path.as_os_str().is_empty() {
        return Err(StoreError::failed(
            "checking the archive",
            &Message(String::from("the manifest holds an entry with no name")),
        ));
    }
    for part in path.components() {
        if matches!(
            part,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(refused("is not a path inside the roots"));
        }
    }
    // One spelling of each path. A part that is `.` or empty is another spelling of a path without
    // it, and `Path::components` drops such a part inside a path. Each check of an entry compares
    // one spelling, the reserved names, the duplicates, the secrets and the skips, so another one
    // would pass beside it. No backup writes one.
    let Some(text) = path.to_str() else {
        return Err(refused("is not UTF-8"));
    };
    if text.split('/').any(|part| part.is_empty() || part == ".") {
        return Err(refused(
            "names `.` or an empty part in its path, which no backup writes",
        ));
    }
    let first = folded(path);
    let first = first.split('/').next().unwrap_or_default();

    // A first part that only a node writes, which no archive holds ([`reserved`]).
    if let Some(why) = reserved(first) {
        return Err(refused(why));
    }

    // Where a database can open or be put in place, so anywhere but under `generations/`: every
    // part in ASCII, since a volume that folds Unicode takes `control.ſqlite-wal` as a side file,
    // and no side file of a database, which no backup writes, since each database goes in through
    // the online backup of SQLite as one file. A planted log beside a database that the restore
    // opens is read over it, with rows of another store. A file of the config root keeps any name
    // below `generations/`.
    if database_place(path) {
        if !path.as_os_str().is_ascii() {
            return Err(refused(OUTSIDE_ASCII_REFUSAL));
        }
        if path
            .components()
            .any(|part| side_file(&part.as_os_str().to_string_lossy()))
        {
            return Err(refused(SIDE_FILE_REFUSAL));
        }
    }

    // A name that a backup writes at the root, spelled in another case. On a volume that ignores
    // case it is that file or directory, and every check that compares the exact name misses it.
    let exact = path
        .components()
        .next()
        .and_then(|part| part.as_os_str().to_str())
        .unwrap_or_default();
    if ROOT_NAMES.contains(&first) && exact != first {
        return Err(refused(
            "spells a name that a backup writes in another case",
        ));
    }
    Ok(())
}

/// The name of the file of the zone clock in the state root, `zone_store::zone_clock::FILE`. `state`
/// cannot depend on `config`, so a test of `config` holds the two names equal.
pub const ZONE_CLOCK_FILE: &str = "aging.clock";

/// Why an archive that holds a name of the times of records is refused, after the name.
const RECORD_TIMES_REFUSAL: &str = "is the store of the times of records of a node, which no \
     archive holds and a restore deletes";

/// Why an archive that holds a side file of a database is refused, after the name.
const SIDE_FILE_REFUSAL: &str = "is a side file of a database, which no backup writes";

/// The refusal of an entry of an archive that its manifest does not list.
const UNLISTED_REFUSAL: &str = "is in the archive and not in its manifest, which no backup writes";

/// Why an archive with a name outside ASCII where a database can open is refused, after the name.
const OUTSIDE_ASCII_REFUSAL: &str =
    "holds a part outside ASCII outside generations/, where no backup writes one";

/// Whether `name`, one part of a path, is the name of a side file of a database, in any case: a
/// name that ends with `.sqlite` and one of [`SIDE_FILES`].
fn side_file(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    SIDE_FILES.iter().any(|side| {
        name.strip_suffix(side)
            .is_some_and(|database| database.ends_with(".sqlite"))
    })
}

/// Why `first`, the first part of a path in an archive folded to lowercase, names a file or a
/// directory of the node that no archive holds, or `None`. One rule for the paths of the manifest
/// and for the entries that `tar` unpacked.
fn reserved(first: &str) -> Option<&'static str> {
    // The locks of the node: their holders hold an inode, and a file put back over one is another
    // lock. No archive that this writes holds them. Compared case-blind: a volume that ignores case
    // makes `OWNER.SQLITE` the lock itself.
    if [
        crate::prune_lock::FILE,
        crate::owner::FILE,
        crate::auth_lock::FILE,
        crate::auth_lock::GATE,
    ]
    .contains(&first)
    {
        return Some("is a lock of the node that the archive came from, which no archive holds");
    }
    // The serial witness of the node, under each of its names and below them: a restore merges
    // the copy that the archive holds under `witness-copy/` into it, and never puts a file in its
    // place. No backup writes an entry at one of these names.
    if first.starts_with(crate::witness::FILE) {
        return Some(
            "is the serial witness of the node, which a restore merges and never replaces",
        );
    }
    // The file of the zone clock, under each of its names and below them: `aging.clock`, its `.new`
    // and its `.damaged` copy. It belongs to the node, no backup writes it, and a restore keeps it.
    // A planted entry could end a hold of the resume, or replace the copy
    // that a person keeps.
    if first.starts_with(ZONE_CLOCK_FILE) {
        return Some(
            "is the file of the zone clock of the node, which no archive holds and a restore keeps",
        );
    }
    // The times of records, under each name of the store, its side files and the names that a
    // start moves it to: they are this node's, no backup writes them, and a restore deletes them.
    // A planted entry would put rows of another installation in place, as times
    // that no change of this node gave.
    if first.starts_with(crate::record_times::FILE) {
        return Some(RECORD_TIMES_REFUSAL);
    }
    // The copies of overwritten edits and the record of what this server wrote into the config root
    // belong to the node, and no backup writes them. A restore leaves both as they are, so a
    // planted entry can replace neither the only copy of an edit nor the record.
    if NODE_NAMES.contains(&first) {
        return Some(
            "is a copy of an overwritten edit or the record of the projection of the node, which \
             no archive holds and a restore leaves as it is",
        );
    }
    // The record of the lists of bytes that a pass of the watcher owes, its name before its rename
    // and each copy set aside: this node's, no backup writes them, and a restore deletes the
    // record. A planted entry would make a file that no source names enter as a list.
    if first.starts_with(PENDING_LISTS) {
        return Some(
            "is the record of the lists that a pass of the watcher of the node owes, which no \
             archive holds and a restore deletes",
        );
    }
    // The place of the query log and its `.new`: an archive must not plant where the store of this
    // node is.
    if first.starts_with(::query_log::place_file::PLACE_FILE) {
        return Some(
            "is the record of the place of the query log of the node, which no archive holds and a \
             restore leaves as it is",
        );
    }
    // The log files of the node, which the prune of the logs counts.
    if first == LOGS {
        return Some(
            "is the directory of the log files of the node, which no archive holds and a restore \
             leaves as it is",
        );
    }
    // The marker of a reset of the query log in memory, and the directory of a store in
    // memory. They live in the runtime root, and no backup writes either.
    if first.starts_with(::query_log::RESET_MARKER) || first.starts_with("telemetry-") {
        return Some("is a file of the query log in memory, which no archive holds");
    }
    None
}

/// The directory of the log files of a node, at the root of the state root.
const LOGS: &str = "logs";

/// Refuse what `tar` unpacked beside the manifest, whether the manifest lists it or not, before any
/// staged database opens:
///
/// - at the top of `staging`, any name but `manifest.json`, a regular file, `manifest.mac`, a
///   regular file where `mac` says that the head held one, and `state`, a directory that is no
///   link. The restore makes the scratch stores of the serial witness beside `state`, so a planted
///   directory there would hold a side file of one;
/// - in `state`, walked through directory handles that follow no link: a first part under a name
///   that [`reserved`] gives; outside `generations/`, a name outside ASCII or the name of a side
///   file of a database; any link, which would take the checks and the opens of a file that the
///   manifest lists to another place, under any spelling on a volume that ignores case; and any
///   entry that `manifest` does not list, or a directory that holds none that it lists. A check of
///   the staged files reads them by the directory, so such an entry would change what it checks
///   with no change to the MAC.
///
/// Each refusal names the path inside the archive, never where a link points.
fn unpacked_entries(staging: &Path, manifest: &Manifest, mac: bool) -> Result<(), StoreError> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    let refused = |name: &Path, why: &str| {
        StoreError::failed(
            "checking the archive",
            &Message(format!(
                "{} {why}, so this archive is not one to unpack",
                name.display()
            )),
        )
    };
    let unread = |name: &Path, error: rustix::io::Errno| {
        StoreError::failed(
            "checking the archive",
            &Message(format!(
                "{} could not be read in the staging directory: {}",
                name.display(),
                std::io::Error::from(error)
            )),
        )
    };
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let kind_of = |directory: &OwnedFd, name: &std::ffi::CStr, shown: &Path| {
        rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
            .map(|stat| FileType::from_raw_mode(stat.st_mode))
            .map_err(|error| unread(shown, error))
    };

    // The top of the staging directory.
    let top = rustix::fs::openat(rustix::fs::CWD, staging, flags, Mode::empty())
        .map_err(|error| unread(Path::new("."), error))?;
    let mut state = None;
    for entry in rustix::fs::Dir::read_from(&top).map_err(|error| unread(Path::new("."), error))? {
        let entry = entry.map_err(|error| unread(Path::new("."), error))?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let shown = PathBuf::from(String::from_utf8_lossy(bytes).into_owned());
        let kind = kind_of(&top, entry.file_name(), &shown)?;
        match (bytes, kind) {
            (b"manifest.json", FileType::RegularFile) => {}
            (b"manifest.mac", FileType::RegularFile) if mac => {}
            (b"state", FileType::Directory) => {
                state = Some(
                    rustix::fs::openat(&top, entry.file_name(), flags, Mode::empty())
                        .map_err(|error| unread(&shown, error))?,
                );
            }
            (b"state", _) => return Err(refused(&shown, "is no directory, or is a link")),
            _ => {
                return Err(refused(
                    &shown,
                    "is beside the state root in the archive, where a backup writes nothing but \
                     its manifest",
                ));
            }
        }
    }
    let Some(state) = state else {
        return Ok(());
    };
    let listed: std::collections::BTreeSet<&Path> = manifest
        .entries
        .iter()
        .map(|entry| entry.path.as_path())
        .collect();
    let holding: std::collections::BTreeSet<&Path> = listed
        .iter()
        .flat_map(|path| path.ancestors().skip(1))
        .filter(|path| !path.as_os_str().is_empty())
        .collect();
    // The first entry that the manifest does not list, refused after the walk, so a refusal of
    // its own above, such as a side file in an unlisted directory, keeps its words.
    let mut unlisted = None;

    let mut directories = vec![(state, PathBuf::new())];
    while let Some((directory, relative)) = directories.pop() {
        let shown_directory = Path::new("state").join(&relative);
        let listing = rustix::fs::Dir::read_from(&directory)
            .map_err(|error| unread(&shown_directory, error))?;
        for entry in listing {
            let entry = entry.map_err(|error| unread(&shown_directory, error))?;
            let bytes = entry.file_name().to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            let text = String::from_utf8_lossy(bytes).into_owned();
            let inside = relative.join(&text);
            let kind = kind_of(&directory, entry.file_name(), &inside)?;
            if relative.as_os_str().is_empty()
                && let Some(why) = reserved(&text.to_ascii_lowercase())
            {
                return Err(refused(&inside, why));
            }
            if database_place(&inside) {
                if !bytes.is_ascii() {
                    return Err(refused(&inside, OUTSIDE_ASCII_REFUSAL));
                }
                if side_file(&text) {
                    return Err(refused(&inside, SIDE_FILE_REFUSAL));
                }
            }
            match kind {
                // No backup writes a link, and a link under any spelling can stand for a directory
                // or a file that the manifest names, on a volume that ignores case too.
                FileType::Symlink => {
                    return Err(refused(&inside, "is a link, which no backup writes"));
                }
                FileType::Directory => {
                    if !holding.contains(inside.as_path()) {
                        unlisted.get_or_insert_with(|| inside.clone());
                    }
                    let opened =
                        rustix::fs::openat(&directory, entry.file_name(), flags, Mode::empty())
                            .map_err(|error| unread(&inside, error))?;
                    directories.push((opened, inside));
                }
                FileType::RegularFile if listed.contains(inside.as_path()) => {}
                _ => {
                    unlisted.get_or_insert(inside);
                }
            }
        }
    }
    match unlisted {
        Some(inside) => Err(refused(&inside, UNLISTED_REFUSAL)),
        None => Ok(()),
    }
}

/// The side files of each database that a restore puts in place, as they stand in the state root
/// of `root`, where one is no file and no link: a directory, say, which the restore cannot remove
/// before it renames the database in. Read before the mark, so such a name refuses the restore
/// before anything is replaced, and the preview names it. A database that the
/// restore leaves sealed, and the copy of the witness, are not put in place, and are passed over.
///
/// # Errors
///
/// Where a name does not read for another cause than that it is not there.
pub fn database_side_blockers(
    staged: &Staged,
    root: &PinnedRoot,
) -> Result<Vec<PathBuf>, StoreError> {
    use rustix::fs::{AtFlags, FileType};
    let mut found = Vec::new();
    for entry in &staged.manifest.entries {
        if staged.left_in_archive(&entry.path)
            || under_witness_copy(&entry.path)
            || !is_database(&entry.path)
        {
            continue;
        }
        let Some(name) = entry.path.file_name() else {
            continue;
        };
        let parent = entry.path.parent().unwrap_or(Path::new(""));
        let directory = match parent.as_os_str().is_empty() {
            true => rustix::fs::openat(
                root.handle(),
                ".",
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|error| failed_at("opening the state root", root.path(), error))?,
            false => match open_directory(root.handle(), parent, &root.path().join(parent)) {
                Ok(opened) => opened,
                Err(error) if error.missing => continue,
                Err(error) => return Err(error.into()),
            },
        };
        for side in SIDE_FILES {
            let mut leftover = name.to_os_string();
            leftover.push(side);
            let path = root.path().join(parent).join(&leftover);
            match rustix::fs::statat(&directory, leftover.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => match FileType::from_raw_mode(stat.st_mode) {
                    FileType::RegularFile | FileType::Symlink => {}
                    _ => found.push(path),
                },
                Err(rustix::io::Errno::NOENT) => {}
                Err(error) => {
                    return Err(failed_at("reading a side file of a database", &path, error));
                }
            }
        }
    }
    found.sort();
    Ok(found)
}

/// The directory of the copies of overwritten edits, at the root of the state root. `config`
/// writes it, and names it by this.
pub const COPIES: &str = "overwritten";

/// The record of what the server wrote into the config root, at the root of the state root.
/// `config` writes it, and names it by this.
pub const PROJECTION: &str = "projected.toml";

/// The record of the lists of a pass of the watcher that wait for their commands, at the root of
/// the state root. `config` writes
/// it, and names it by this.
pub const PENDING_LISTS: &str = "pending-lists.toml";

/// The name of that record before its rename into place.
pub const PENDING_LISTS_NEW: &str = "pending-lists.toml.new";

/// The names of the node that an archive never holds and a restore never touches, beside the
/// locks and the serial witness.
const NODE_NAMES: &[&str] = &[COPIES, PROJECTION];

/// The names that a backup writes at the root of the state root: the databases, the generation
/// store, the secret directories, and the copy of the serial witness.
const ROOT_NAMES: &[&str] = &[
    crate::control::FILE,
    crate::auth::FILE,
    ::query_log::FILE,
    "generations",
    "secrets",
    "pki",
    "cluster",
    "witness-copy",
];

/// The one identity of an archive path for its checks: the path as text, with ASCII folded to
/// lowercase, so two spellings that a volume that ignores case takes as one file are one path.
fn folded(path: &Path) -> String {
    path.to_string_lossy().to_ascii_lowercase()
}

/// Whether the first version is newer than the second.
///
/// Compared by the numbers, part by part. A version this cannot read is treated as
/// **not** newer, because refusing every archive with an unusual version is worse
/// than restoring one written by a build that spelled its version oddly.
fn newer(archive: &str, running: &str) -> bool {
    // The leading numbers, and nothing after them. `0.2.0-alpha` and `0.2.0` are
    // the same release to this comparison, which is deliberate: this is a guard
    // against an older build reading a newer file, and a prerelease suffix does not
    // change which release it is. A version this cannot read at all is treated as
    // **not** newer, because refusing every archive with an unusual version is worse
    // than restoring one written by a build that spelled its version oddly. Found by
    // review, which was right that the first version compared the suffixes too.
    let parts = |version: &str| -> Vec<u64> {
        version
            .split(['-', '+'])
            .next()
            .unwrap_or(version)
            .split('.')
            .map_while(|part| part.parse().ok())
            .collect()
    };
    parts(archive) > parts(running)
}

/// The checksum of a file, as hexadecimal.
fn checksum(path: &Path) -> Result<String, StoreError> {
    #[cfg(test)]
    CHECKSUM_READS.with(|reads| reads.set(reads.get() + 1));
    let mut file = std::fs::File::open(path)
        .map_err(|error| StoreError::failed("reading a file to check it", &error))?;
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| StoreError::failed("reading a file to check it", &error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Every file under a directory, as (path relative to `against`, full path).
fn walk(directory: &Path, against: &Path) -> Result<Vec<(PathBuf, PathBuf)>, StoreError> {
    // The directory this starts from, before anything is read out of it. Every entry
    // inside is checked for being a link, and the root itself was not: a `generations`
    // replaced by a link to somewhere else was read through, so a backup copied files
    // from outside the state root and the restore's sweep **deleted** them. The test
    // that was supposed to catch it counted the files left in the other directory, which
    // cannot tell "wrote nothing" from "deleted everything". Found by review.
    let start = std::fs::symlink_metadata(directory)
        .map_err(|error| StoreError::failed("reading a directory to back it up", &error))?;
    if start.file_type().is_symlink() {
        return Err(StoreError::failed(
            "reading a directory to back it up",
            &Message(format!(
                "{} is a link, and neither a backup nor a restore follows one",
                directory.display()
            )),
        ));
    }

    let mut found = Vec::new();
    let mut waiting = vec![directory.to_path_buf()];
    while let Some(next) = waiting.pop() {
        let entries = std::fs::read_dir(&next)
            .map_err(|error| StoreError::failed("reading a directory to back it up", &error))?;
        for entry in entries {
            let entry =
                entry.map_err(|error| StoreError::failed("reading a directory entry", &error))?;
            // The entry's own type, which does not follow a link. `is_dir` does follow
            // one, so a symlinked directory here was descended into: a backup then
            // copied whatever it pointed at, and the restore's removal sweep deleted
            // files outside both roots on the way past. A link is skipped rather than
            // followed, and rather than being treated as the file it names. Found by
            // review, and it was the worst defect in this file.
            let kind = entry
                .file_type()
                .map_err(|error| StoreError::failed("reading what a directory entry is", &error))?;
            let path = entry.path();
            if kind.is_symlink() {
                tracing::warn!(
                    path = %path.display(),
                    "a link inside a storage root is skipped rather than followed"
                );
                continue;
            }
            if kind.is_dir() {
                waiting.push(path);
                continue;
            }
            if !kind.is_file() {
                tracing::warn!(
                    path = %path.display(),
                    "something inside a storage root is not a file, so it is skipped"
                );
                continue;
            }
            let relative = path.strip_prefix(against).unwrap_or(&path).to_path_buf();
            found.push((relative, path));
        }
    }
    found.sort();
    Ok(found)
}

/// Encrypt one file in place, into `to`.
///
/// The nonce goes in front of the ciphertext, because a reader needs it and it is
/// not a secret. A new one per file, from the operating system's generator.
fn seal(from: &Path, to: &Path, key: &[u8; 32], name: &Path) -> Result<(), StoreError> {
    let plain = std::fs::read(from)
        .map_err(|error| StoreError::failed("reading a secret to encrypt it", &error))?;
    seal_bytes(&plain, to, key, name)
}

/// [`seal`] of the bytes `plain`, read already.
fn seal_bytes(plain: &[u8], to: &Path, key: &[u8; 32], name: &Path) -> Result<(), StoreError> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use rand::Rng as _;

    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; 24];
    rand::rng().fill(&mut nonce[..]);
    let sealed = cipher
        .encrypt(
            &XNonce::from(nonce),
            chacha20poly1305::aead::Payload {
                msg: plain,
                aad: name.as_os_str().as_encoded_bytes(),
            },
        )
        .map_err(|_| {
            StoreError::failed(
                "encrypting a secret",
                &Message(String::from("the cipher refused the input")),
            )
        })?;

    let mut out = Vec::with_capacity(nonce.len() + sealed.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    std::fs::write(to, &out)
        .map_err(|error| StoreError::failed("writing an encrypted secret", &error))?;
    Ok(())
}

/// Decrypt one file in place, so a restore can put it back.
fn open_sealed(path: &Path, key: &[u8; 32], name: &Path) -> Result<(), StoreError> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};

    let sealed = std::fs::read(path)
        .map_err(|error| StoreError::failed("reading an encrypted secret", &error))?;
    if sealed.len() < 24 {
        return Err(StoreError::failed(
            "decrypting a secret",
            &Message(format!("{} is too short to hold a nonce", path.display())),
        ));
    }
    let (nonce, body) = sealed.split_at(24);
    let Ok(nonce) = <[u8; 24]>::try_from(nonce) else {
        return Err(StoreError::failed(
            "decrypting a secret",
            &Message(format!("{} does not start with a nonce", path.display())),
        ));
    };
    let cipher = XChaCha20Poly1305::new(key.into());
    let plain = cipher
        .decrypt(
            &XNonce::from(nonce),
            chacha20poly1305::aead::Payload {
                msg: body,
                aad: name.as_os_str().as_encoded_bytes(),
            },
        )
        .map_err(|_| {
            StoreError::failed(
                "decrypting a secret",
                &Message(String::from(
                    "that passphrase does not open this archive's secrets",
                )),
            )
        })?;
    std::fs::write(path, &plain)
        .map_err(|error| StoreError::failed("writing a decrypted secret", &error))?;
    Ok(())
}

/// A moment as the date and time in an archive's name.
///
/// `YYYYMMDD-HHMMSS` in UTC, worked out here rather than with a date library: a
/// name for a file is the only thing this server formats a date for, and a
/// dependency for it would be a dependency for one string.
pub fn stamp(seconds: i64) -> String {
    // Days since the epoch, and the time inside the day.
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (hour, minute, second) = (rest / 3600, (rest % 3600) / 60, rest % 60);

    // The civil date from the day count, by Howard Hinnant's algorithm, which is
    // the one every date library uses.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };

    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

/// Seconds since the Unix epoch.
fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Flush one file or directory, so a rename survives a power cut.
fn flush(path: &Path) -> Result<(), StoreError> {
    let file = std::fs::File::open(path)
        .map_err(|error| StoreError::failed("opening a restored file to flush it", &error))?;
    file.sync_all()
        .map_err(|error| StoreError::failed("flushing a restored file", &error))
}

/// Seconds since the Unix epoch, for a caller that has no clock of its own.
pub fn now() -> i64 {
    now_seconds()
}

/// The start of the line of the mark that names the files a run left sealed, as a JSON list.
const SEALED: &str = "sealed: ";

/// Where the unfinished-restore mark lives.
pub fn unfinished_path(state_root: &Path) -> PathBuf {
    state_root.join(UNFINISHED)
}

/// Which archive a mark belongs to.
///
/// A hash of the whole manifest, so two archives are the same only when they carry
/// the same files with the same checksums.
fn fingerprint(manifest: &Manifest) -> String {
    // The whole manifest, hashed, not the revision and the second. An account change
    // does not move the configuration revision, so two archives taken in one second
    // at one revision carried different files under one fingerprint, and the wrong
    // one could finish the other's restore. Found by review.
    let serialized = serde_json::to_vec(manifest).unwrap_or_default();
    blake3::hash(&serialized).to_hex().to_string()
}

/// Say that a restore is under way, before anything is replaced.
///
/// The text is for the person who finds it. The file's existence is what a start
/// reads, and the fingerprint is what a second restore reads: an archive that is not
/// the one that left the mark must not be able to clear it, because the two carry
/// different files and a mixture of both is not either of them. Found by review.
///
/// Written through the pinned state root, as the files are, so the mark is always in the directory
/// whose files it guards. Review found it written by the path while the files went through the
/// handle.
///
/// The second line names the files that this run leaves in the archive, because no passphrase
/// opened them ([`Staged::sealed`]), so a run after it cannot restore fewer ([`mark_allows`]).
pub fn mark_unfinished(
    root: &PinnedRoot,
    archive: &Path,
    manifest: &Manifest,
    sealed: &[PathBuf],
) -> Result<(), StoreError> {
    use rustix::fs::{AtFlags, OFlags};
    use std::io::Write as _;
    let sealed: Vec<String> = sealed
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    let text = format!(
        "{}\n{SEALED}{}\nA restore of {} started and did not finish.\nRun the same archive \
         again to finish it, with the passphrase file of the first run where it had one. This \
         server will not serve until it is gone.\n",
        fingerprint(manifest),
        serde_json::to_string(&sealed).unwrap_or_default(),
        archive.display()
    );
    let shown = unfinished_path(root.path());
    // Written beside the mark and renamed on, so the mark is whole or absent and never
    // half of one. Writing in place truncates a mark that is already there, and a crash
    // in the middle leaves a fingerprint that matches no archive: the retry then reports
    // a different archive and refuses the restore that would have finished. Found by
    // review.
    // Created fresh, for the reason the archive's own temporary is: the name is
    // predictable and a link at it would send the mark somewhere else.
    let partial = Path::new(UNFINISHED).with_extension("partial");
    match rustix::fs::unlinkat(root.handle(), partial.as_os_str(), AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(failed_at("clearing a leftover mark", &shown, error)),
    }
    let fresh = rustix::fs::openat(
        root.handle(),
        partial.as_os_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        crate::open::rustix_mode(crate::open::DATABASE_MODE),
    )
    .map_err(|error| failed_at("marking a restore as started", &shown, error))?;
    // The mode on the open file, before its sync: `open` takes the umask off the mode it asked for,
    // and a mark that nobody can read stops the run that finishes the restore. Review found it
    // under a umask of 0777.
    rustix::fs::fchmod(&fresh, crate::open::rustix_mode(crate::open::DATABASE_MODE))
        .map_err(|error| failed_at("marking a restore as started", &shown, error))?;
    let mut fresh = std::fs::File::from(fresh);
    fresh
        .write_all(text.as_bytes())
        .and_then(|()| fresh.sync_all())
        .map_err(|error| StoreError::failed("marking a restore as started", &error))?;
    drop(fresh);
    rustix::fs::renameat(
        root.handle(),
        partial.as_os_str(),
        root.handle(),
        UNFINISHED,
    )
    .map_err(|error| failed_at("marking a restore as started", &shown, error))?;
    rustix::fs::fsync(root.handle())
        .map_err(|error| failed_at("marking a restore as started", &shown, error))
}

/// Refuse when a mark from a different archive is there, or from a run of this archive that
/// restored files that this run leaves sealed.
///
/// Called before a restore replaces anything. Finishing restore A with archive B
/// leaves the files of B and whatever of A that B does not carry, and clears the
/// mark that said so. Found by review. Read through the pinned state root, with no link
/// followed, as the mark is written.
///
/// A run with a passphrase that stopped among its files, and a run of the same archive without it,
/// left the secrets and the credentials that the first run had not reached as they were, and
/// cleared the mark over that mixture. So every file that this run leaves sealed must have been
/// sealed in the run that left the mark: a run can restore more than that run, never less. A mark
/// from a build before this rule names no sealed files, so a run after it must seal none. The plan
/// pass found it, a defect older than this rule.
pub fn mark_allows(
    root: &PinnedRoot,
    manifest: &Manifest,
    sealed: &[PathBuf],
) -> Result<(), StoreError> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read as _;
    let shown = unfinished_path(root.path());
    let opened = match rustix::fs::openat(
        root.handle(),
        UNFINISHED,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(opened) => opened,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(error) => return Err(failed_at("reading the mark a restore left", &shown, error)),
    };
    let mut text = String::new();
    std::fs::File::from(opened)
        .read_to_string(&mut text)
        .map_err(|error| StoreError::failed("reading the mark a restore left", &error))?;
    let mut lines = text.lines();
    let held = lines.next().unwrap_or_default().trim();
    if held == fingerprint(manifest) {
        // `None` for a mark of a build before the rule, which has no such line, or one that does
        // not read: it names no file, so only a run that seals none finishes it.
        let sealed_then: Option<Vec<String>> = lines
            .next()
            .and_then(|line| line.strip_prefix(SEALED))
            .and_then(|list| serde_json::from_str(list).ok());
        let fewer: Vec<&PathBuf> = sealed
            .iter()
            .filter(|path| {
                !sealed_then
                    .iter()
                    .flatten()
                    .any(|then| Path::new(then) == path.as_path())
            })
            .collect();
        let Some(first) = fewer.first() else {
            return Ok(());
        };
        // A mark of an older build cannot say whether its run had the passphrase, so the way out is
        // a run that opens every file. Review found the text of a new mark here.
        let way_out = match sealed_then {
            Some(_) => "Run it again with the passphrase file of the first run",
            None => {
                "The mark comes from an older build, which did not note which files its run \
                 restored, so only a run that opens them all finishes it. Run it again with the \
                 passphrase file of the archive"
            }
        };
        return Err(StoreError::failed(
            "checking the mark a restore left",
            &Message(format!(
                "a restore of this archive started here and can have restored files that this run \
                 cannot open, such as {} ({} in all), so this run would leave them as they were \
                 and clear the mark over part of one installation and part of another. {way_out}. \
                 The mark is {}",
                first.display(),
                fewer.len(),
                shown.display()
            )),
        ));
    }
    Err(StoreError::failed(
        "checking the mark a restore left",
        &Message(format!(
            "a restore of another archive started here and did not finish, so this \
             state root is part one installation and part another. Finish that one \
             first, with the archive it names in {}",
            shown.display()
        )),
    ))
}

/// Say that the restore finished, through the pinned state root.
pub fn mark_finished(root: &PinnedRoot) -> Result<(), StoreError> {
    let shown = unfinished_path(root.path());
    match rustix::fs::unlinkat(root.handle(), UNFINISHED, rustix::fs::AtFlags::empty()) {
        Ok(()) => {}
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(error) => return Err(failed_at("clearing the mark a restore left", &shown, error)),
    }
    rustix::fs::fsync(root.handle())
        .map_err(|error| failed_at("clearing the mark a restore left", &shown, error))
}

/// Whether a restore started and did not finish.
///
/// Fail closed. A path that cannot be read is not a path that says no: the answer
/// decides whether a server serves a mixture of two installations, so an unreadable
/// answer counts as yes. Found by review.
pub fn unfinished(state_root: &Path) -> bool {
    match std::fs::metadata(unfinished_path(state_root)) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

/// Something to say, as an error this crate can carry.
#[derive(Debug)]
struct Message(String);

impl std::fmt::Display for Message {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Message {}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod witness_copy_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod side_file_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod telemetry_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod mac_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod copy_refusal_tests;

// Its tests run the points of the copy, which only a build with debug assertions has.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod self_signed_tests;

// Its tests run the points of the copy, which only a build with debug assertions has.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod acme_tests;

pub mod acme;
mod mac;
pub use mac::{
    Checked, HEAD_LIMIT, Head, Keys, MANIFEST_MAC, MOST_MEMORY_KIB, MOST_PASSES, WithoutMac,
};
mod query_log;
pub mod self_signed;
pub use query_log::{QueryLogPlan, plan_query_log, write_query_log_place};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[cfg_attr(not(debug_assertions), allow(unused_imports))]
mod query_log_tests;

#[cfg(test)]
mod tests;
