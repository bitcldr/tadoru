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
//!
//! See `docs/03-config-store-and-api/14-backup-restore.md`.

use std::io::Read;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::error::StoreError;

/// The manifest's name inside the archive.
///
/// First in the archive, so a reader can check what it is about to unpack before
/// unpacking it.
pub const MANIFEST: &str = "manifest.json";

/// What the archive says about itself.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    /// The version of the server that wrote it. A newer one is refused, for the
    /// reason a newer schema is refused (`08-state-stores.md`).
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
    /// How the keys and the MAC were made (ADR-380). Absent in an archive written before them,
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
    /// schema. A restore refuses a copy that it cannot read, so none goes in (C-002 of r-b14).
    pub witness_left_out: Option<String>,
    /// Why the archive carries no query log where [`What::telemetry`] asked for it:
    /// `telemetry.place` names the runtime root, or does not read. A backup takes the query log only
    /// in the state root (decision 720), and in memory mode the file there is an old copy.
    pub telemetry_left_out: Option<String>,
    /// Each directory or file in `pki/` whose name is that of the store of the certificate that
    /// the node makes in another case, and that is not the store. The archive does not carry it
    /// (task 16a of `11-console-parity/07-web-service.md`).
    pub self_signed_left_out: Vec<PathBuf>,
    /// The path of `pki/acme/current` where the archive holds a copy of the ACME store in which
    /// `current` names no certificate whose files the copy holds: the last try of the copy that
    /// held still so, where no try held whole. It says what the archive holds, as the store stood
    /// when that try read it, and not what the node holds now (task 16b of
    /// `11-console-parity/07-web-service.md`, review AB-Y-004).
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
    /// backup of SQLite after the generations (ADR-317 point 1). No file, no entry. `tadoru backup`
    /// turns it on.
    pub witness: bool,
}

/// The directory of the archive that holds the copy of the serial witness. A restore merges the
/// copy and puts no entry under it in place, so [`put_in_place`] and [`would_replace`] skip every
/// such entry (ADR-317 point 2, C-001 of r-b14). A stray copy that an older build left in the state
/// root stays as it is.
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
/// one that was running (ADR-027).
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
/// The same mode this server writes a configuration file with
/// (`00-project/05-storage-layout.md`). A restore is not the place where a file's
/// mode comes from the umask of whoever ran it.
const RESTORED_FILE_MODE: u32 = 0o640;

/// The mode a directory a restore makes is given.
const RESTORED_DIRECTORY_MODE: u32 = 0o750;

/// The mode a directory holding secrets is given.
const SECRET_DIRECTORY_MODE: u32 = 0o700;

/// Whether this path is inside a directory that the storage layout marks as secret.
fn in_secret_directory(path: &Path) -> bool {
    let folded = folded(path);
    let first = folded.split('/').next().unwrap_or_default();
    SECRET_DIRECTORIES.contains(&first)
}

/// Whether this path is one of the SQLite databases. No database opens under `generations/`, whose
/// files are those of the config root under any name a person gives them, so a file there is never
/// one (review PB-A-002).
fn is_database(path: &Path) -> bool {
    database_place(path)
        && path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("sqlite"))
}

/// The ends that SQLite gives the side files of a database `<name>`: its write-ahead log, its
/// shared memory and its rollback journal. One list for the backup, the restore and the dry run of
/// the witness (review PB-A-006).
pub const SIDE_FILES: [&str; 3] = ["-wal", "-shm", "-journal"];

/// Whether `path`, a path of an archive, lies where a database of the archive can open or be put in
/// place: anywhere but under `generations/`, whose files are the files of the config root, which a
/// person names (review PB-A-002).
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
/// Everything the storage layout marks secret, except `auth.sqlite`, which is
/// a database of verifiers rather than of keys and which goes in as a database. The
/// setup token is not here because it is not in the archive at all.
const SECRET_DIRECTORIES: &[&str] = &["secrets", "pki", "cluster"];

/// The databases worth keeping, and whether one is optional.
///
/// The cache snapshot, the compiled blocklists, the signed zone output and the
/// secondary zone data are all left out, because the server rebuilds them.
/// `record_times.sqlite` is left out too: the times are this node's, and a restore deletes the
/// store, so every time after it is unknown rather than a time of another installation (ADR-307).
/// `trust-anchors.toml` is left out too, because each machine tracks the root's keys for
/// itself, and a copy from before a revocation trusts the revoked key again.
///
/// `leases.sqlite` is not here. Phase 15 builds the DHCP engine that writes it, and
/// this list grows with that phase. A file nothing writes cannot be backed up wrongly,
/// and a row here for one is a promise this code cannot keep yet.
const DATABASES: &[(&str, bool)] = &[
    (crate::control::FILE, true),
    (crate::auth::FILE, true),
    (crate::telemetry::FILE, false),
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

/// Whether the serial witness `path` stands, by its name with no link followed. Only a name that
/// is not there is no witness: any other error fails the backup, so an archive never leaves the
/// copy out for a fault that a run again does not meet (R-B14-001 of r-b14).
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
/// and not its name (ADR-151). Review found a backup to `prune.lock` replacing the lock it held.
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

/// [`write`], where `waiting` runs once with the path of the lock of the certificate that the node
/// makes, before the backup waits for a change of that store that holds it, so the caller can say
/// why it waits.
pub fn write_reporting(
    what: &What,
    archive: &Path,
    waiting: &mut dyn FnMut(&Path),
) -> Result<Backed, StoreError> {
    outside(&what.state_root, archive)?;
    // The lock of the prune, shared, from before the copy of `control.sqlite` to after the last
    // copy into the staging directory (ADR-151). A prune that holds it finishes first, and a
    // restore that holds it keeps this waiting. The archive carries no journal today, so the hold
    // only orders a backup against the prune. It is for the backup task of
    // `10-dynamic-updates-later.md`, which copies the journals after `control.sqlite`, so that
    // no prune raises a base between the two. Beside a running server the server made the file at
    // its start, and a file that is missing is refused. With the lock of the state root no prune
    // runs, so a missing file needs no hold.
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

    // The query log only where `telemetry.place` names the state root, or is missing (decision
    // 720, task 18b). Where it names the runtime root, the file of the state root is an old copy of
    // a change, and no archive carries it as the log.
    let telemetry_left_out = match what.telemetry {
        false => None,
        true => match crate::telemetry::place_file::query_log_root(&what.state_root) {
            crate::telemetry::place_file::QueryLogRoot::State => None,
            crate::telemetry::place_file::QueryLogRoot::Runtime => Some(String::from(
                "the query log is in memory, and a backup carries only a query log in the state \
                 root",
            )),
            crate::telemetry::place_file::QueryLogRoot::Unknown(unread) => Some(format!(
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
    // an editor (ADR-014). Found by review.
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
    // serial that a carried generation serves (ADR-317 point 1). Through SQLite, as each database,
    // so a copy beside a running server is one state of the store. A link at its name is not
    // followed, and refuses the backup. The copy opens as a restore opens it, with the checks of a
    // start, before it goes in: one that the restore would refuse stays out, with why (C-002).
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
    // it (ADR-013, ADR-022). An archive carrying both carries two answers: a checkout
    // holding a hand edit nobody adopted would be restored and then adopted as a
    // revision, so a restore of a machine's authoritative history would quietly bring
    // that machine's unadopted edits with it. A restore projects the checkout from the
    // generation it restored instead, so the two cannot disagree.

    // The secrets, encrypted. An archive travels: to another machine, to an object
    // store, into somebody's home directory.
    //
    // Every directory the storage layout marks as secret, not only `secrets/`: the
    // node key and the ACME material are keys as much as a zone signing key is
    // (`00-project/05-storage-layout.md`). The setup token is deliberately left out
    // of the archive altogether: it lasts a day, it is spent once, and a restored
    // server with nobody who can log in writes a fresh one.
    let secret_roots: Vec<PathBuf> = SECRET_DIRECTORIES
        .iter()
        .map(|name| what.state_root.join(name))
        .filter(|path| path.exists())
        .collect();
    let mut encrypted_auth = false;
    let mut self_signed_left_out = Vec::new();
    let mut acme_unserved = None;
    // With a passphrase, one run of Argon2id makes the key that seals and the key of the MAC, also
    // where nothing is sealed, so an archive with a passphrase always has its MAC (ADR-380).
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
        // ([`self_signed::copy`]), so this walk by the path never enters it (review BL-X-003).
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
    // with. The storage layout marks `auth.sqlite` as a secret, and what it holds is
    // verifiers and token hashes rather than keys, so an archive without a passphrase
    // still carries it: a backup nobody can take is a backup nobody has. Found by
    // review, which was right that the layout and this file disagreed.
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
    // The MAC of those bytes, right after them (ADR-380).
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
/// pruning (`03-generations.md`), and pruning deletes a directory file by file. A copy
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
    /// What the restore checked of the archive: its MAC, or nothing, and why (ADR-380).
    pub checked: Checked,
    /// The entries that the restore leaves in the archive by its own choice: the query log, where
    /// [`plan_query_log`] leaves it out (task 18c).
    held_back: Vec<PathBuf>,
}

impl Staged {
    /// Leave the query log of the archive in it: no put in place writes it, and no listing names it
    /// as replaced (task 18c).
    pub fn hold_back_query_log(&mut self) {
        let file = PathBuf::from(crate::telemetry::FILE);
        if !self.held_back.contains(&file) {
            self.held_back.push(file);
        }
    }

    /// Whether the restore leaves the query log of the archive in it, by the choice of its plan.
    pub fn holds_back_query_log(&self) -> bool {
        self.held_back
            .iter()
            .any(|held| held == Path::new(crate::telemetry::FILE))
    }

    /// Whether the restore leaves `path` in the archive: sealed, or held back.
    fn left_in_archive(&self, path: &Path) -> bool {
        self.sealed.iter().any(|sealed| sealed == path)
            || self.held_back.iter().any(|held| held == path)
    }

    /// The staged directory that holds the copy of the serial witness, for
    /// [`crate::SerialWitness::open_copy`], or `None` where the manifest names no copy. It goes
    /// by the manifest entry `witness-copy/serials.sqlite` alone (C-004): a `-wal` beside the copy
    /// would replay into it, and no checksum covers what the manifest does not name. It reads the
    /// staged directory as the stage left it, so a caller asks before the copy opens: an open makes
    /// the `-wal` and the `-shm` of the copy there.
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
/// and before any entry is read past the head (ADR-380, AM-P-003). [`WithoutMac::Accept`] never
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
    // derivation (AM-P-005).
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
    // below and the opens of its databases (review PB-Y-002).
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
    // unpacks to as many as its header says (AM-X-001). A backup writes plain files alone, so a
    // link of either kind is refused here too: a hard link in place of one of two equal listed
    // files passes their sizes and checksums, a link that a later entry overwrites leaves no
    // trace for the walk below, and a symbolic link can point out of the staging directory
    // (AM-Y-001).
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
        // secrets. A secret marked as plain would be restored as it stands, and a plain file
        // marked as sealed would stay in the archive. `auth.sqlite` is either, by whether the
        // backup had a passphrase. Review found the mode of a restored secret taken from the flag
        // (RW1-006).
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
    // opens (R-RT5-001, reviews PB-P-008 and PB-P-009).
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
        // plan leaves out stays there too (task 18c).
        if staged.left_in_archive(&entry.path) {
            continue;
        }
        // The copy of the serial witness is merged, and never put in place (ADR-317 point 2).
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
/// written by the path once the sweep went through the handle (RRC1-001).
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
        // back over the restored file at the next open (task 18a).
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
    // The mode the storage layout asks for, whatever the archive or the umask said. A secret and
    // a database are owner-only, by the path of the file and not by the flag of the manifest, and everything else follows the mode this server writes a
    // configuration file with. Without this a restored file took the umask of whoever ran the
    // restore, so a restored `auth.sqlite` could be world-readable while the same file written by
    // the server is not. Found by review. Set on the open file, before its rename, so no path is
    // followed and the file has no other mode under its name.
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
/// with no link followed. Each directory on the way gets the mode that the storage layout asks
/// for, whether this run made it or found it, so a rerun repairs a directory that a run before
/// made and did not finish. The mode is set relative to the parent before the directory is
/// opened, so a umask that takes the bits of the owner away cannot stop the open (RW1-004). A
/// component that is a link stops the restore, and so does one that is no directory. A plain join
/// and `create_dir_all` follow whatever is on the disk, so a link planted inside a root sent the
/// write outside the root. Found by review, and it was the worst defect in this file's third
/// review.
fn restored_directory(
    root: &PinnedRoot,
    relative: &Path,
) -> Result<std::os::fd::OwnedFd, StoreError> {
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
/// order a restore deletes them (task 10d).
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
/// is replaced (task 10d, review PL10-P-003). The record belongs to the configuration root that the
/// restore replaces, so a list that it owed is owed no more, and the same bytes saved after the
/// restore are no list that a pass owes. A name that is not there is passed over, so a run after a
/// crash deletes what the run before left, and flushes what it did not flush.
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
/// deletes them (ADR-307 point 8): the store first, then its `-wal`, its `-shm` and its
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
/// no link, such as a directory, which the delete cannot remove: read with no link followed,
/// before the mark, so the restore refuses while nothing is replaced (A-RT5-003).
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
/// replaced (ADR-307 point 8). The times are this node's: an archive carries none, so after a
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
/// the link's target. The checks before the sweep and the databases after the files go by the
/// path, so the restore stops where the path names another directory
/// ([`PinnedRoot::still_at_its_path`]). The roots are made with no link in them, so a state root
/// that is a link is refused here too. Review found the state root opened again by its path at the
/// sweep, and then the files written by the path (RRC1-001).
#[derive(Debug)]
pub struct PinnedRoot {
    handle: std::os::fd::OwnedFd,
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

    fn handle(&self) -> &std::os::fd::OwnedFd {
        &self.handle
    }

    /// Whether the path still names the directory that was opened, and no link. The checks of a
    /// restore read the state root by the path before the sweep, and the databases open by the
    /// path after the files are in place, so the restore goes on only where the path names the
    /// root that it changes: before the sweep and after the last file.
    fn still_at_its_path(&self) -> Result<(), StoreError> {
        let opened = rustix::fs::fstat(&self.handle)
            .map_err(|error| failed_at("reading the state root", &self.path, error))?;
        // A path that names nothing now, or whose parent is no directory, is a root that moved
        // as much as one replaced. Review found a moved root answered with a bare "No such file"
        // after the files were written (RWN1-02).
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
) -> Result<std::os::fd::OwnedFd, Unopened> {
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
        directory: &std::os::fd::OwnedFd,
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
    fn directory(
        &self,
        directory: &std::os::fd::OwnedFd,
        relative: &Path,
    ) -> Result<(), StoreError> {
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
/// of `--all-targets` has none either (F4-006). Review asked for a stop inside the real loop of the
/// files (E4C-004).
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
    /// says first that the step was reached, for the test that waits for it (task 18c).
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
    // `auth.locK` (Kelvin sign) as `auth.lock`, and the ASCII fold of [`folded`] misses both
    // (R-W17B-001). Every name that a restore treats in a special way is a first part: the locks,
    // the witness, the databases, the generations, the secret directories and `witness-copy`.
    // A part below it can be outside ASCII, as the name of a file of the configuration root in
    // a generation (decision 89).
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
    // One spelling of each path. A part that is `.` or empty is another spelling of a path
    // without it, and `Path::components` drops such a part inside a path. Each check of an
    // entry compares one spelling, the reserved names, the duplicates, the secrets and the
    // skips, so another one would pass beside it (W17P-001, A-003). No backup writes one.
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
    // part in ASCII, since a volume that folds Unicode takes `control.ſqlite-wal` as a side file
    // (review PB-X-001), and no side file of a database, which no backup writes, since each
    // database goes in through the online backup of SQLite as one file. A planted log beside a
    // database that the restore opens is read over it, with rows of another store (task 18a of
    // `11-console-parity/04-logs-and-stats.md`). A file of the config root keeps any name below
    // `generations/` (review PB-A-002).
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
    // case it is that file or directory, and every check that compares the exact name misses it
    // (C-001).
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

/// The name of the file of the zone clock in the state root, `config::zone_clock::FILE`. `state`
/// cannot depend on `config`, so a test of `config` holds the two names equal.
pub const ZONE_CLOCK_FILE: &str = "aging.clock";

/// Why an archive that holds a name of the times of records is refused, after the name.
const RECORD_TIMES_REFUSAL: &str = "is the store of the times of records of a node, which no \
     archive holds and a restore deletes";

/// Why an archive that holds a side file of a database is refused, after the name.
const SIDE_FILE_REFUSAL: &str = "is a side file of a database, which no backup writes";

/// The refusal of an entry of an archive that its manifest does not list (AM-P-002).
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
/// and for the entries that `tar` unpacked (review PB-P-009).
fn reserved(first: &str) -> Option<&'static str> {
    // The locks of the node: their holders hold an inode, and a file put back over one is another
    // lock (ADR-151, ADR-176). No archive that this writes holds them. Compared case-blind: a
    // volume that ignores case makes `OWNER.SQLITE` the lock itself (C-001).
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
    // place (ADR-194 Decision 13, ADR-317). No backup writes an entry at one of these names.
    if first.starts_with(crate::witness::FILE) {
        return Some(
            "is the serial witness of the node, which a restore merges and never replaces",
        );
    }
    // The file of the zone clock, under each of its names and below them: `aging.clock`, its `.new`
    // and its `.damaged` copy. It belongs to the node, no backup writes it, and a restore keeps it
    // (`05-storage-layout.md`). A planted entry could end a hold of the resume, or replace the copy
    // that a person keeps (decision 517, review ZC2-A-008).
    if first.starts_with(ZONE_CLOCK_FILE) {
        return Some(
            "is the file of the zone clock of the node, which no archive holds and a restore keeps",
        );
    }
    // The times of records, under each name of the store, its side files and the names that a
    // start moves it to: they are this node's, no backup writes them, and a restore deletes them
    // (ADR-307 point 8). A planted entry would put rows of another installation in place, as times
    // that no change of this node gave.
    if first.starts_with(crate::record_times::FILE) {
        return Some(RECORD_TIMES_REFUSAL);
    }
    // The copies of overwritten edits and the record of what this server wrote into the config
    // root belong to the node, and no backup writes them. A restore leaves both as they are, so
    // a planted entry can replace neither the only copy of an edit nor the record (R-RSC2-001).
    if NODE_NAMES.contains(&first) {
        return Some(
            "is a copy of an overwritten edit or the record of the projection of the node, which \
             no archive holds and a restore leaves as it is",
        );
    }
    // The record of the lists of bytes that a pass of the watcher owes, its name before its rename
    // and each copy set aside: this node's, no backup writes them, and a restore deletes the
    // record. A planted entry would make a file that no source names enter as a list (task 10d,
    // review PL10-P-003).
    if first.starts_with(PENDING_LISTS) {
        return Some(
            "is the record of the lists that a pass of the watcher of the node owes, which no \
             archive holds and a restore deletes",
        );
    }
    // The place of the query log and its `.new`: an archive must not plant where the store of this
    // node is (ADR-340 point 8, review LG-A-006).
    if first.starts_with(crate::telemetry::place_file::PLACE_FILE) {
        return Some(
            "is the record of the place of the query log of the node, which no archive holds and a \
             restore leaves as it is",
        );
    }
    // The log files of the node, which the prune of the logs counts (ADR-339).
    if first == LOGS {
        return Some(
            "is the directory of the log files of the node, which no archive holds and a restore \
             leaves as it is",
        );
    }
    // The marker of a reset of the query log in memory (task 16e), and the directory of a store in
    // memory. They live in the runtime root, and no backup writes either.
    if first.starts_with(crate::telemetry::reset::MARKER) || first.starts_with("telemetry-") {
        return Some("is a file of the query log in memory, which no archive holds");
    }
    None
}

/// The directory of the log files of a node, at the root of the state root (ADR-339).
const LOGS: &str = "logs";

/// Refuse what `tar` unpacked beside the manifest, whether the manifest lists it or not, before any
/// staged database opens (R-RT5-001, reviews PB-P-008, PB-P-009, PB-A-001, PB-A-003, PB-X-001 and
/// PB-X-002):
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
///   with no change to the MAC (ADR-380, AM-P-002).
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
    let kind_of = |directory: &std::os::fd::OwnedFd, name: &std::ffi::CStr, shown: &Path| {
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
                // or a file that the manifest names, on a volume that ignores case too (review
                // PB-Y-001).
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
/// before anything is replaced, and the preview names it (review PB-A-004). A database that the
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
/// the state root (task 10d of `11-console-parity/02-allow-and-block-lists.md`). `config` writes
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
    crate::telemetry::FILE,
    "generations",
    "secrets",
    "pki",
    "cluster",
    "witness-copy",
];

/// The one identity of an archive path for its checks: the path as text, with ASCII folded to
/// lowercase, so two spellings that a volume that ignores case takes as one file are one path
/// (C-001).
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

/// Copy a live database, consistently.
///
/// SQLite's own backup interface, not a file copy. With write-ahead logging, the
/// file on disk is missing whatever is in the log, so a copy of it opens and is
/// wrong.
pub fn online_backup(from: &Path, to: &Path) -> Result<(), StoreError> {
    let source = Connection::open_with_flags(
        crate::open::resolved(from)?,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_URI
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|error| StoreError::unopenable(from, &error))?;
    let mut destination =
        Connection::open_with_flags(crate::open::resolved(to)?, crate::open::flags())
            .map_err(|error| StoreError::unopenable(to, &error))?;

    let backup = rusqlite::backup::Backup::new(&source, &mut destination)
        .map_err(|error| StoreError::failed("starting a database backup", &error))?;
    backup
        .run_to_completion(64, std::time::Duration::from_millis(10), None)
        .map_err(|error| StoreError::failed("copying a database", &error))?;
    Ok(())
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
/// Written through the pinned state root, as the files are, so the mark is always in the
/// directory whose files it guards. Review found it written by the path while the files went
/// through the handle (RWN1-01).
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
    // The mode on the open file, before its sync: `open` takes the umask off the mode it asked
    // for, and a mark that nobody can read stops the run that finishes the restore. Review found
    // it under a umask of 0777 (RWC2-002).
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
/// A run with a passphrase that stopped among its files, and a run of the same archive without
/// it, left the secrets and the credentials that the first run had not reached as they were, and
/// cleared the mark over that mixture. So every file that this run leaves sealed must have been
/// sealed in the run that left the mark: a run can restore more than that run, never less. A mark
/// from a build before this rule names no sealed files, so a run after it must seal none. Found by
/// the plan pass of ADR-176 (AL-003), as a defect older than that decision.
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
        // A mark of an older build cannot say whether its run had the passphrase, so the way out
        // is a run that opens every file. Review found the text of a new mark here (RALA-003).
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
mod query_log_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// [`put_in_place`] over the state root at `state_root`, pinned now, made where it is not
    /// there yet, as the roots of a restore are made before its claim.
    pub(super) fn placed(staged: &Staged, state_root: &Path) -> Result<Vec<PathBuf>, StoreError> {
        std::fs::create_dir_all(state_root).unwrap();
        put_in_place(staged, &PinnedRoot::open(state_root)?)
    }

    /// A state root with a database, a generation and a secret in it.
    ///
    /// No config root: an archive carries the generation, which is what the server runs,
    /// and a restore writes the config root from it (ADR-013).
    pub(super) fn a_server() -> (tempfile::TempDir, What) {
        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path().join("state");
        std::fs::create_dir_all(state_root.join("generations/1")).unwrap();
        std::fs::create_dir_all(state_root.join("secrets/dnssec")).unwrap();

        std::fs::write(
            state_root.join("generations/1/server.toml"),
            "max_retries = 4\n",
        )
        .unwrap();
        std::fs::write(state_root.join("generations/current"), "1").unwrap();
        std::fs::write(state_root.join("secrets/dnssec/key"), "a signing key").unwrap();

        // A real database, with a row in it.
        let store = crate::ControlStore::open(&state_root).unwrap();
        drop(store);
        // The lock of the prune, which the server makes at its start.
        crate::prune_lock::PruneLock::make(&state_root).unwrap();

        let what = What {
            carry: Carry::Everything,
            state_root,
            telemetry: false,
            passphrase: Some(tadoru_core::Secret::new(PASSPHRASE)),
            revision: 1,
            version: String::from("0.1.0"),
            witness: false,
        };
        (dir, what)
    }

    /// A generation on disk that is not what was recorded is left out of the archive.
    ///
    /// The record says what whole means. Pruning deletes a directory file by file, so a
    /// reader can find the same subset twice and take it for the whole generation, and an
    /// archive carrying that is one a restore refuses. Found by review, twice: the check
    /// was missing, and then it compared two reads of the directory instead of the record.
    #[test]
    fn a_generation_that_is_not_what_was_recorded_is_not_carried() {
        let (dir, what) = a_server();
        let directory = what.state_root.join("generations/1");
        std::fs::write(directory.join("node.toml"), "listen = []\n").unwrap();
        let whole = Wanted {
            revision: 1,
            files: vec![PathBuf::from("node.toml"), PathBuf::from("server.toml")],
        };
        let staging = dir.path().join("staging");

        let copied = carry_generation(&whole, &what.state_root, &staging)
            .unwrap()
            .expect("the directory holds what the record names");
        assert_eq!(copied.len(), 2);

        // Pruning, part way through the directory.
        std::fs::remove_file(directory.join("node.toml")).unwrap();
        assert!(
            carry_generation(&whole, &what.state_root, &staging)
                .unwrap()
                .is_none(),
            "a generation missing a recorded file was carried, so the archive would hold \
             half of it and a restore would refuse the archive"
        );

        // A file the record does not name is a difference as well. A restore refuses a
        // generation that grew a file, so carrying one is carrying a refusal.
        std::fs::write(directory.join("node.toml"), "listen = []\n").unwrap();
        std::fs::write(directory.join("later.toml"), "# later\n").unwrap();
        assert!(
            carry_generation(&whole, &what.state_root, &staging)
                .unwrap()
                .is_none()
        );

        std::fs::remove_dir_all(&directory).unwrap();
        assert!(
            carry_generation(&whole, &what.state_root, &staging)
                .unwrap()
                .is_none(),
            "a directory that is gone was carried"
        );
    }

    /// The archive says which revisions it holds, and the caller reads that rather than
    /// the list it asked for.
    ///
    /// A revision can go away between the caller checking it and the copy reaching it,
    /// and the count an operator reads has to be about the archive. Found by review.
    #[test]
    fn a_revision_that_is_gone_is_not_reported_as_carried() {
        let (dir, mut what) = a_server();
        what.carry = Carry::These(vec![
            Wanted {
                revision: 1,
                files: vec![PathBuf::from("server.toml")],
            },
            Wanted {
                revision: 7,
                files: vec![PathBuf::from("server.toml")],
            },
        ]);
        let archive = dir.path().join("backup.tar.gz");

        let backed = write(&what, &archive).unwrap();

        assert_eq!(
            backed.carried,
            Some(vec![1]),
            "it reported a revision the archive does not hold"
        );
        assert!(
            backed
                .manifest
                .entries
                .iter()
                .any(|entry| entry.path == Path::new("generations/1/server.toml")),
            "revision 1 is not in the archive"
        );
        assert!(
            !backed
                .manifest
                .entries
                .iter()
                .any(|entry| entry.path.starts_with("generations/7")),
            "it carried a revision that is not on disk"
        );
    }

    /// A backup and a restore put back what was there.
    #[test]
    fn a_round_trip_restores_what_was_backed_up() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();

        assert_eq!(backed.manifest.revision, 1);
        assert!(archive.exists());
        // The manifest names the files, with a checksum each.
        let names: Vec<String> = backed
            .manifest
            .entries
            .iter()
            .map(|entry| entry.path.display().to_string())
            .collect();
        assert!(
            names.iter().any(|name| name == "control.sqlite"),
            "{names:?}"
        );
        assert!(
            names.iter().any(|name| name == "generations/current"),
            "{names:?}"
        );
        assert!(
            names.iter().any(|name| name == "generations/1/server.toml"),
            "{names:?}"
        );
        assert!(
            backed
                .manifest
                .entries
                .iter()
                .all(|entry| !entry.blake3.is_empty())
        );
        // The query log is left out unless it is asked for.
        assert!(
            !names.iter().any(|name| name.contains("telemetry")),
            "{names:?}"
        );

        // Now wipe the state root and restore.
        std::fs::remove_dir_all(&what.state_root).unwrap();
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        assert!(staged.sealed.is_empty(), "the secret could not be opened");
        let written = placed(&staged, &what.state_root).unwrap();
        assert_eq!(written.len(), backed.manifest.entries.len());

        assert_eq!(
            std::fs::read_to_string(what.state_root.join("generations/1/server.toml")).unwrap(),
            "max_retries = 4\n"
        );
        assert_eq!(
            std::fs::read_to_string(what.state_root.join("generations/current")).unwrap(),
            "1"
        );
        // The secret is back as itself, not as ciphertext.
        assert_eq!(
            std::fs::read_to_string(what.state_root.join("secrets/dnssec/key")).unwrap(),
            "a signing key"
        );
        // And the database opens, which a file copy of a live one would not promise.
        crate::ControlStore::open(&what.state_root).unwrap();
    }

    /// The secret in the archive is encrypted, so an archive that travels does not
    /// carry keys in the clear.
    #[test]
    fn the_secret_is_not_in_the_archive_in_the_clear() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();

        // The unpacked file, not the compressed stream: compression alone would hide
        // the plaintext and prove nothing. Found by review.
        let unpacked = tempfile::tempdir().unwrap();
        let file = std::fs::File::open(&archive).unwrap();
        tar::Archive::new(flate2::read::GzDecoder::new(file))
            .unpack(unpacked.path())
            .unwrap();
        let sealed = std::fs::read(unpacked.path().join("state/secrets/dnssec/key")).unwrap();
        assert!(
            !String::from_utf8_lossy(&sealed).contains("a signing key"),
            "the key is in the archive in the clear"
        );
    }

    /// Without the passphrase, the configuration is restored and the secrets are
    /// not, and the answer says which.
    #[test]
    fn without_the_passphrase_the_secrets_are_skipped() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        std::fs::remove_dir_all(&what.state_root).unwrap();

        let staged = stage(&archive, "0.1.0", None).unwrap();
        assert_eq!(staged.sealed.len(), 1, "{:?}", staged.sealed);
        placed(&staged, &what.state_root).unwrap();

        assert!(what.state_root.join("generations/1/server.toml").exists());
        assert!(
            !what.state_root.join("secrets/dnssec/key").exists(),
            "a secret was written back as ciphertext"
        );
    }

    /// A wrong passphrase is refused, and nothing is put in place.
    #[test]
    fn a_wrong_passphrase_is_refused() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();

        let error = stage(
            &archive,
            "0.1.0",
            Some(&tadoru_core::Secret::new("not the passphrase")),
        )
        .expect_err("that passphrase does not open it");
        assert!(error.to_string().contains("passphrase"), "{error}");
    }

    /// A damaged archive is refused, naming the file, and nothing is activated.
    #[test]
    fn a_damaged_archive_is_refused() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();

        // Rewrite the manifest with a checksum that is not the file's.
        let mut manifest = backed.manifest.clone();
        manifest.entries[0].blake3 = String::from("00");
        let broken = dir.path().join("broken.tar.gz");
        rewrite_with(&archive, &broken, &manifest);

        let error = stage(&broken, "0.1.0", what.passphrase.as_ref())
            .expect_err("that archive does not match its manifest");
        let name = manifest.entries[0].path.display().to_string();
        assert!(error.to_string().contains(&name), "{error}");
    }

    /// An archive unpacks to no more than its manifest says it holds.
    ///
    /// Compressed bytes say nothing about how many come out. Without a bound, an archive of a
    /// kilobyte fills the staging directory before one checksum is read. Found by review.
    #[test]
    fn an_archive_does_not_unpack_past_what_its_manifest_says() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();

        // The same archive, with a manifest that understates every file. The content is the
        // real content, so the bound is what stops the unpacking rather than a checksum.
        let mut manifest = backed.manifest.clone();
        for entry in &mut manifest.entries {
            entry.bytes = 1;
        }
        let small = dir.path().join("understated.tar.gz");
        rewrite_with(&archive, &small, &manifest);

        let error = stage(&small, "0.1.0", what.passphrase.as_ref())
            .expect_err("that archive holds more than it says");
        assert!(error.to_string().contains("unpack"), "{error}");

        // And the honest manifest still stages, so the bound is not one a real backup meets.
        stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    }

    /// A backup from a newer server is refused, naming both versions.
    #[test]
    fn a_newer_archive_is_refused() {
        let (dir, mut what) = a_server();
        what.version = String::from("0.2.0");
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();

        let error = stage(&archive, "0.1.0", what.passphrase.as_ref()).expect_err("that is newer");
        assert!(error.to_string().contains("0.2.0"), "{error}");
        assert!(error.to_string().contains("0.1.0"), "{error}");

        // The same version is fine, and so is an older one.
        what.version = String::from("0.1.0");
        write(&what, &archive).unwrap();
        stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        stage(&archive, "0.2.0", what.passphrase.as_ref()).unwrap();
    }

    /// A state root with secrets and no passphrase is refused, rather than written
    /// into an archive in the clear.
    #[test]
    fn secrets_without_a_passphrase_are_refused() {
        let (dir, mut what) = a_server();
        what.passphrase = None;
        let archive = dir.path().join("backup.tar.gz");

        let error = write(&what, &archive).expect_err("that would write keys in the clear");
        assert!(error.to_string().contains("passphrase"), "{error}");
    }

    /// The query log is included when it is asked for.
    #[test]
    fn the_query_log_is_included_on_request() {
        let (dir, mut what) = a_server();
        let telemetry =
            crate::TelemetryStore::open(&what.state_root, crate::telemetry::Retention::default())
                .unwrap();
        drop(telemetry.writer);
        what.telemetry = true;

        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        assert!(
            backed.manifest.entries.iter().any(|entry| entry
                .path
                .display()
                .to_string()
                .contains("telemetry")),
            "the query log was left out when it was asked for"
        );
    }

    /// The query log in `archive`, as bytes.
    fn query_log_in(archive: &Path) -> Vec<u8> {
        let staged = tempfile::tempdir().unwrap();
        tar::Archive::new(flate2::read::GzDecoder::new(
            std::fs::File::open(archive).unwrap(),
        ))
        .unpack(staged.path())
        .unwrap();
        std::fs::read(staged.path().join("state").join(crate::telemetry::FILE)).unwrap()
    }

    /// An archive holds the query log as the backup's copy of it ended, before the archive is
    /// written: a redaction that commits after that copy and before the archive ends is not in it.
    /// A backup taken once the scrub after the redaction ended has no row that keeps a cleared
    /// value and no free page that holds one. A copy in the unused space of a page in use is
    /// allowed (ADR-324 points 5 and 6, plan pass SD-P-006, review R-SD2-004). Breaks: no chunk in
    /// the scrub, and the scrub that the second archive waits for never ends; a scrub that ends
    /// before its chunk, with a redaction at `FAST`, and a free page keeps the path.
    #[test]
    fn an_archive_holds_the_query_log_as_the_backup_copied_it() {
        use crate::telemetry::gate::{Gate, Point};
        use crate::telemetry::{Column, QueryRow, Source};

        let outer = std::time::Duration::from_secs(60);
        let (dir, mut what) = a_server();
        what.telemetry = true;
        let scrubbed = Gate::hold(&what.state_root, Point::Scrubbed).unwrap();
        let telemetry = crate::TelemetryStore::open(&what.state_root, Default::default()).unwrap();
        telemetry.store.reload(Default::default(), true, true);
        assert!(scrubbed.reached(outer), "the start's scrub never ended");
        drop(scrubbed);
        let marker = "zqarchivedpathvx";
        for _ in 0..10 {
            telemetry.log.record(QueryRow {
                name: Some(String::from("zqarchivednamevx.example.")),
                path: Some(format!("[{{\"zone\":\"{}{marker}\"}}]", "s".repeat(6000))),
                ..QueryRow::new(1, 1, 0, Source::Forwarded)
            });
        }
        let reader = telemetry.store.reader().unwrap();
        while reader.count().unwrap() < 10 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        drop(reader);

        let scrubbed = Gate::hold(&what.state_root, Point::Scrubbed).unwrap();
        let log = telemetry.log.clone();
        AFTER_DATABASES.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                assert_eq!(log.redact(Column::Name, true, "alice", 2).unwrap(), 10);
            }));
        });
        let first = dir.path().join("first.tar.gz");
        write(&what, &first).unwrap();
        assert!(
            in_bytes(&query_log_in(&first), marker.as_bytes()),
            "the archive lost a value that its copy held before the redaction"
        );

        assert!(scrubbed.reached(outer), "the scrub never ended");
        drop(scrubbed);
        let second = dir.path().join("second.tar.gz");
        write(&what, &second).unwrap();
        let copied = query_log_in(&second);
        let place = tempfile::tempdir().unwrap();
        let file = place.path().join(crate::telemetry::FILE);
        std::fs::write(&file, &copied).unwrap();
        let connection = rusqlite::Connection::open(&file).unwrap();
        let kept: i64 = connection
            .query_row(
                "SELECT count(*) FROM queries WHERE name IS NOT NULL OR instr(path, ?1) > 0",
                [marker],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(kept, 0, "a row of the second archive keeps a cleared value");
        let in_use = crate::telemetry::scrub_tests::pages_in_use(&connection);
        let page_size: u64 = connection
            .query_row("PRAGMA page_size", [], |row| row.get(0))
            .unwrap();
        for cleared in [marker, "zqarchivednamevx"] {
            let free: Vec<u64> =
                crate::telemetry::scrub_tests::pages_holding(&copied, cleared, page_size)
                    .into_iter()
                    .filter(|page| !in_use.contains(page))
                    .collect();
            assert!(
                free.is_empty(),
                "free pages {free:?} of the second archive hold {cleared}"
            );
        }
        drop(telemetry);
    }

    fn in_bytes(bytes: &[u8], marker: &[u8]) -> bool {
        bytes.windows(marker.len()).any(|window| window == marker)
    }

    /// The passphrase of [`a_server`].
    pub(super) const PASSPHRASE: &str = "a long enough passphrase";

    /// The MAC entry of `text`, the bytes of `manifest`, signed with [`PASSPHRASE`] as a backup
    /// signs it, where the manifest names keys: the crafted archive of a test that knows the
    /// passphrase, so each check after the MAC is still reached (ADR-380).
    pub(super) fn signed(
        writing: &mut tar::Builder<impl std::io::Write>,
        manifest: &Manifest,
        text: &[u8],
    ) {
        let Some(encryption) = manifest.encryption.as_ref() else {
            return;
        };
        let Some(keys) = encryption.keys.as_ref() else {
            return;
        };
        let passphrase = tadoru_core::Secret::new(PASSPHRASE);
        let mac = mac::Sealing::of(&passphrase, encryption, keys)
            .unwrap()
            .sign(text)
            .unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_size(mac.len() as u64);
        header.set_mode(0o600);
        header.set_cksum();
        writing
            .append_data(&mut header, MANIFEST_MAC, mac.as_bytes())
            .unwrap();
    }

    /// Write an archive again with a manifest of our own, for the damage test.
    pub(super) fn rewrite_with(from: &Path, to: &Path, manifest: &Manifest) {
        rewrite(from, to, manifest, &[]);
    }

    /// The same, with named files inside the archive replaced by other files.
    ///
    /// `swap` is a list of (name inside the archive, name to take the content from),
    /// which is how a test moves a ciphertext to another name.
    fn rewrite(from: &Path, to: &Path, manifest: &Manifest, swap: &[(PathBuf, PathBuf)]) {
        let staged = tempfile::tempdir().unwrap();
        let file = std::fs::File::open(from).unwrap();
        tar::Archive::new(flate2::read::GzDecoder::new(file))
            .unpack(staged.path())
            .unwrap();

        let out = std::fs::File::create(to).unwrap();
        let mut writing = tar::Builder::new(flate2::write::GzEncoder::new(
            out,
            flate2::Compression::default(),
        ));
        let text = serde_json::to_vec_pretty(manifest).unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_size(text.len() as u64);
        header.set_mode(0o600);
        header.set_cksum();
        writing
            .append_data(&mut header, MANIFEST, &text[..])
            .unwrap();
        signed(&mut writing, manifest, &text);

        // Whatever the original archive held, under the names it held them under. The
        // manifest is the only thing a crafted archive changes, unless a swap says
        // otherwise.
        let mut held = Vec::new();
        for (relative, full) in walk(staged.path(), staged.path()).unwrap() {
            if relative == Path::new(MANIFEST) || relative == Path::new(MANIFEST_MAC) {
                continue;
            }
            let content = swap
                .iter()
                .find(|(name, _)| *name == relative)
                .map_or_else(|| full.clone(), |(_, from)| staged.path().join(from));
            writing.append_path_with_name(&content, &relative).unwrap();
            held.push(relative);
        }
        // A swap of a name that the archive does not hold adds the file under that name.
        for (name, from) in swap {
            if !held.contains(name) && !name.components().any(|part| part.as_os_str() == ".") {
                writing
                    .append_path_with_name(staged.path().join(from), name)
                    .unwrap();
            }
        }
        writing
            .into_inner()
            .and_then(flate2::write::GzEncoder::finish)
            .unwrap();
    }

    /// A manifest path that points outside the roots is refused, and nothing is
    /// written. A manifest is a file somebody can write, and this is the only thing
    /// between it and the filesystem.
    #[test]
    fn a_path_that_escapes_the_roots_is_refused() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();

        for escape in ["../escaped", "/etc/escaped", "a/../../escaped"] {
            let mut manifest = backed.manifest.clone();
            manifest.entries[0].path = PathBuf::from(escape);
            let crafted = dir.path().join("crafted.tar.gz");
            rewrite_with(&archive, &crafted, &manifest);

            let error = stage(&crafted, "0.1.0", what.passphrase.as_ref())
                .expect_err("that path is not inside the roots");
            assert!(
                error.to_string().contains("inside the roots"),
                "{escape}: {error}"
            );
        }
    }

    /// A manifest naming one path twice is refused, because what it holds then
    /// depends on the order it is read in.
    #[test]
    fn a_path_named_twice_is_refused() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();

        let mut manifest = backed.manifest.clone();
        let first = manifest.entries[0].clone();
        manifest.entries.push(first);
        let crafted = dir.path().join("crafted.tar.gz");
        rewrite_with(&archive, &crafted, &manifest);

        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref())
            .expect_err("that manifest names a path twice");
        assert!(error.to_string().contains("twice"), "{error}");
    }

    /// A path that names `.` is refused, so no other spelling of a name passes the reserved
    /// names, the check of the duplicates or of the secrets (W17P-001). A secret spelled with a
    /// `.` and marked plain would be restored with the mode of a plain file. The control: the same
    /// entries with no `.` stage.
    #[test]
    fn a_path_that_names_a_dot_is_refused() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        for (spelled, plain, twice) in [
            ("./control.sqlite", "control.sqlite", true),
            ("./secrets/dnssec/key", "secrets/dnssec/key", false),
            ("./generations/current", "generations/current", true),
            ("secrets/./dnssec/key", "secrets/dnssec/key", false),
            ("generations//current", "generations/current", true),
            ("generations/current/", "generations/current", true),
        ] {
            let mut manifest = backed.manifest.clone();
            let plain = Path::new(plain);
            let at = manifest
                .entries
                .iter()
                .position(|entry| entry.path == plain)
                .unwrap();
            let mut planted = manifest.entries[at].clone();
            planted.path = PathBuf::from(spelled);
            if spelled.contains("secrets") {
                planted.encrypted = false;
            }
            match twice {
                true => manifest.entries.push(planted),
                false => manifest.entries[at] = planted,
            }
            let crafted = dir.path().join("crafted.tar.gz");
            rewrite_with(&archive, &crafted, &manifest);
            let error = stage(&crafted, "0.1.0", what.passphrase.as_ref())
                .expect_err("a path that names a dot");
            assert!(
                error.to_string().contains("names `.`"),
                "{spelled}: {error}"
            );
        }
        stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    }

    /// No archive unpacks the serial witness of the node, at any of its names or spellings, so a
    /// restore never puts a file in its place (ADR-317). The control: the copy under
    /// `witness-copy/` stages, and the witness of the node keeps its octets.
    #[test]
    fn no_archive_unpacks_the_serial_witness_of_the_node() {
        let (dir, what) = a_server();
        crate::SerialWitness::open(&what.state_root).unwrap();
        let witness = what.state_root.join(crate::witness::FILE);
        let before = std::fs::read(&witness).unwrap();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        let control = PathBuf::from(crate::control::FILE);
        let carried = backed
            .manifest
            .entries
            .iter()
            .find(|entry| entry.path == control)
            .unwrap()
            .clone();
        let staged_with = |name: &str| {
            let mut manifest = backed.manifest.clone();
            let mut planted = carried.clone();
            planted.path = PathBuf::from(name);
            manifest.entries.push(planted);
            let crafted = dir.path().join("crafted.tar.gz");
            let added = [(inside(Path::new(name)), inside(&control))];
            rewrite(&archive, &crafted, &manifest, &added);
            stage(&crafted, "0.1.0", what.passphrase.as_ref())
        };
        for name in [
            "serials.sqlite",
            "./serials.sqlite",
            "SERIALS.SQLITE",
            "Serials.sqlite-wal",
            "serials.sqlite-wal/x",
            "serials.sqlite.damaged.3/x",
            "serials.sqlite-wal",
            "serials.sqlite-shm",
            "serials.sqlite.new",
            "serials.sqlite.aside",
            "serials.sqlite.damaged",
            "serials.sqlite.damaged.2",
        ] {
            let error = staged_with(name).expect_err("the witness of the node");
            let said = match name.starts_with("./") {
                true => "names `.`",
                false => "serial witness",
            };
            assert!(error.to_string().contains(said), "{name}: {error}");
        }
        staged_with("witness-copy/serials.sqlite").unwrap();
        assert_eq!(std::fs::read(&witness).unwrap(), before);
    }

    /// No archive unpacks the file of the zone clock, at any of its names or spellings, so a
    /// restore never puts a file in its place (decision 517). The control: a backup of a node
    /// whose state root holds the file carries none of it, and its archive stages, and the file
    /// of the node keeps its octets.
    #[test]
    fn no_archive_unpacks_the_file_of_the_zone_clock() {
        let (dir, what) = a_server();
        let clock = what.state_root.join(ZONE_CLOCK_FILE);
        std::fs::write(&clock, "version = 1\n").unwrap();
        std::fs::write(what.state_root.join("aging.clock.damaged"), "kept\n").unwrap();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        assert!(
            backed
                .manifest
                .entries
                .iter()
                .all(|entry| !entry.path.to_string_lossy().contains("aging")),
            "a backup carries no file of the zone clock"
        );
        stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        let control = PathBuf::from(crate::control::FILE);
        let carried = backed
            .manifest
            .entries
            .iter()
            .find(|entry| entry.path == control)
            .unwrap()
            .clone();
        let staged_with = |name: &str| {
            let mut manifest = backed.manifest.clone();
            let mut planted = carried.clone();
            planted.path = PathBuf::from(name);
            manifest.entries.push(planted);
            let crafted = dir.path().join("crafted.tar.gz");
            let added = [(inside(Path::new(name)), inside(&control))];
            rewrite(&archive, &crafted, &manifest, &added);
            stage(&crafted, "0.1.0", what.passphrase.as_ref())
        };
        for name in [
            "aging.clock",
            "AGING.CLOCK",
            "Aging.Clock",
            "aging.clock.new",
            "aging.clock.damaged",
            "Aging.Clock.Damaged",
            "aging.clock.damaged/x",
            "aging.clocks",
        ] {
            let error = staged_with(name).expect_err("the file of the zone clock");
            assert!(
                error.to_string().contains("file of the zone clock"),
                "{name}: {error}"
            );
        }
        assert_eq!(std::fs::read(&clock).unwrap(), b"version = 1\n");
    }

    /// The checks of a path compare one identity, folded to lowercase, since a volume that ignores
    /// case takes two spellings as one file (C-001): a name that a backup writes at the root in
    /// another case is refused, and so are two entries that differ in case alone. The control: the
    /// archive as it was written stages, an entry whose name differs in more than case stages, and
    /// a path below the root keeps its case.
    #[test]
    fn a_path_is_checked_by_one_identity_whatever_its_case() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        let entry_of = |name: &str| {
            backed
                .manifest
                .entries
                .iter()
                .find(|entry| entry.path == Path::new(name))
                .unwrap()
                .clone()
        };
        let staged_with = |planted: Entry, swap: (&str, &str)| {
            let mut manifest = backed.manifest.clone();
            manifest.entries.push(planted);
            let crafted = dir.path().join("crafted.tar.gz");
            let added = [(inside(Path::new(swap.0)), inside(Path::new(swap.1)))];
            rewrite(&archive, &crafted, &manifest, &added);
            stage(&crafted, "0.1.0", what.passphrase.as_ref())
        };
        for (name, from, said) in [
            ("CONTROL.SQLITE", "control.sqlite", "in another case"),
            (
                "Generations/1/server.toml",
                "generations/1/server.toml",
                "in another case",
            ),
            (
                "SECRETS/dnssec/key",
                "secrets/dnssec/key",
                "in another case",
            ),
            (
                "generations/1/SERVER.TOML",
                "generations/1/server.toml",
                "twice",
            ),
        ] {
            let mut planted = entry_of(from);
            planted.path = PathBuf::from(name);
            let error = staged_with(planted, (name, from)).expect_err(name);
            assert!(error.to_string().contains(said), "{name}: {error}");
        }
        stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        let mut planted = entry_of("generations/1/server.toml");
        planted.path = PathBuf::from("generations/1/Other.toml");
        staged_with(
            planted,
            ("generations/1/Other.toml", "generations/1/server.toml"),
        )
        .unwrap();
    }

    /// A first part outside ASCII is refused before any other check: a volume that folds Unicode
    /// case and normalization takes `ſerials.sqlite` (long s) as the witness and `auth.locK`
    /// (Kelvin sign) as the lock of the accounts, which the ASCII fold misses (R-W17B-001). The
    /// live witness and the lock keep their octets and their inodes. The controls: the archive of
    /// ASCII names stages, and so does one with `generations/1/notes-é.md`, a file of the
    /// configuration root that a generation can hold (decision 89). Breaks: the ASCII fold alone
    /// stages both aliases, and a refusal of every path outside ASCII refuses the second control.
    #[test]
    fn a_first_part_outside_ascii_is_refused_before_any_other_check() {
        let (dir, what) = a_server();
        crate::SerialWitness::open(&what.state_root).unwrap();
        let witness = what.state_root.join(crate::witness::FILE);
        let lock = what.state_root.join(crate::prune_lock::FILE);
        let inode =
            |path: &Path| std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(path).unwrap());
        let (octets, witness_inode, lock_inode) = (
            std::fs::read(&witness).unwrap(),
            inode(&witness),
            inode(&lock),
        );
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        let carried = backed
            .manifest
            .entries
            .iter()
            .find(|entry| entry.path == Path::new(crate::control::FILE))
            .unwrap()
            .clone();
        for name in [
            "\u{17f}erials.sqlite",
            "auth.loc\u{212a}",
            "prune.loc\u{212a}",
        ] {
            let mut manifest = backed.manifest.clone();
            let mut planted = carried.clone();
            planted.path = PathBuf::from(name);
            manifest.entries.push(planted);
            let crafted = dir.path().join("crafted.tar.gz");
            let added = [(
                inside(Path::new(name)),
                inside(Path::new(crate::control::FILE)),
            )];
            rewrite(&archive, &crafted, &manifest, &added);
            let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(name);
            assert!(
                error.to_string().contains("outside ASCII"),
                "{name}: {error}"
            );
        }
        assert_eq!(std::fs::read(&witness).unwrap(), octets);
        assert_eq!((inode(&witness), inode(&lock)), (witness_inode, lock_inode));
        stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();

        let note = "generations/1/notes-\u{e9}.md";
        let mut manifest = backed.manifest.clone();
        let mut planted = backed
            .manifest
            .entries
            .iter()
            .find(|entry| entry.path == Path::new("generations/1/server.toml"))
            .unwrap()
            .clone();
        planted.path = PathBuf::from(note);
        manifest.entries.push(planted);
        let crafted = dir.path().join("noted.tar.gz");
        let added = [(
            inside(Path::new(note)),
            inside(Path::new("generations/1/server.toml")),
        )];
        rewrite(&archive, &crafted, &manifest, &added);
        let staged = stage(&crafted, "0.1.0", what.passphrase.as_ref()).unwrap();
        assert!(
            staged
                .manifest
                .entries
                .iter()
                .any(|entry| entry.path == Path::new(note))
        );
    }

    /// Two secrets with the same file name are two different secrets in the archive.
    /// Staging them under their base name made both of them the last one.
    #[test]
    fn two_secrets_with_one_name_stay_apart() {
        let (dir, what) = a_server();
        std::fs::create_dir_all(what.state_root.join("secrets/dnssec/second")).unwrap();
        std::fs::write(
            what.state_root.join("secrets/dnssec/second/key"),
            "the second key",
        )
        .unwrap();

        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        std::fs::remove_dir_all(what.state_root.join("secrets")).unwrap();

        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        placed(&staged, &what.state_root).unwrap();

        assert_eq!(
            std::fs::read_to_string(what.state_root.join("secrets/dnssec/key")).unwrap(),
            "a signing key"
        );
        assert_eq!(
            std::fs::read_to_string(what.state_root.join("secrets/dnssec/second/key")).unwrap(),
            "the second key"
        );
    }

    /// A ciphertext moved to another name in the archive does not open, because the
    /// path is part of what the cipher checks.
    #[test]
    fn a_secret_moved_to_another_name_does_not_open() {
        let (dir, what) = a_server();
        std::fs::write(what.state_root.join("secrets/dnssec/other"), "another key").unwrap();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();

        // Swap what is **at** the two names, and swap the checksums with them, so the
        // archive still passes its own check. What is left is a ciphertext at a name
        // it was not sealed under, which is what the associated data catches.
        let mut manifest = backed.manifest.clone();
        let mut secrets: Vec<usize> = manifest
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.encrypted)
            .map(|(at, _)| at)
            .collect();
        assert_eq!(secrets.len(), 2);
        let (first, second) = (secrets.remove(0), secrets.remove(0));
        let checksum = manifest.entries[first].blake3.clone();
        manifest.entries[first].blake3 = manifest.entries[second].blake3.clone();
        manifest.entries[second].blake3 = checksum;
        // The sizes too, which a restore checks before the checksums (AM-X-001).
        let bytes = manifest.entries[first].bytes;
        manifest.entries[first].bytes = manifest.entries[second].bytes;
        manifest.entries[second].bytes = bytes;

        let inside_first = inside(&manifest.entries[first].path);
        let inside_second = inside(&manifest.entries[second].path);
        let crafted = dir.path().join("crafted.tar.gz");
        rewrite(
            &archive,
            &crafted,
            &manifest,
            &[
                (inside_first.clone(), inside_second.clone()),
                (inside_second, inside_first),
            ],
        );

        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref())
            .expect_err("a moved ciphertext does not open");
        assert!(error.to_string().contains("passphrase"), "{error}");
    }

    /// A restore replaces rather than merges: a file the archive does not carry goes.
    #[test]
    fn a_restore_removes_what_the_archive_does_not_carry() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();

        // Something the archive knows nothing about, in a directory a restore owns.
        std::fs::write(
            what.state_root.join("generations/1/blocking.toml"),
            "# later\n",
        )
        .unwrap();

        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        // Said before it is done, as well as done.
        assert!(
            would_remove(&staged, &what.state_root)
                .unwrap()
                .iter()
                .any(|path| path.ends_with(Path::new("generations/1/blocking.toml"))),
            "the preview did not say what would go"
        );
        placed(&staged, &what.state_root).unwrap();

        assert!(
            !what.state_root.join("generations/1/blocking.toml").exists(),
            "a restore left a file the archive does not carry"
        );
        assert!(what.state_root.join("generations/1/server.toml").exists());
    }

    /// A restore removes the directories that the archive does not carry, the deepest first, as
    /// it removes their files: the directory of a generation past the archive goes, and the
    /// preview names it. A directory on the way to a carried file stays, and so does the
    /// generation of the archive. Review found the directory of a later generation left empty,
    /// which kept its number from the revision that records the restore.
    #[test]
    fn a_restore_removes_the_directories_that_the_archive_does_not_carry() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();

        // A later generation, with a zone in it, and an empty one, as an older sweep left it.
        let later = what.state_root.join("generations/2");
        std::fs::create_dir_all(later.join("zones/example-test")).unwrap();
        std::fs::write(later.join("server.toml"), "max_retries = 6\n").unwrap();
        std::fs::write(later.join("zones/example-test/records.zone"), "; later\n").unwrap();
        std::fs::create_dir_all(what.state_root.join("generations/7")).unwrap();
        std::fs::create_dir_all(what.state_root.join("generations/1/zones")).unwrap();

        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        let named = would_remove_directories(&staged, &what.state_root).unwrap();
        let generations = what.state_root.join("generations");
        assert_eq!(
            named,
            [
                generations.join("2/zones/example-test"),
                generations.join("1/zones"),
                generations.join("2/zones"),
                generations.join("2"),
                generations.join("7"),
            ],
            "the deepest first"
        );
        placed(&staged, &what.state_root).unwrap();
        for directory in &named {
            assert!(!directory.exists(), "{} stayed", directory.display());
        }
        assert!(generations.join("1/server.toml").exists());
        assert!(generations.join("current").exists());
        assert!(what.state_root.join("secrets/dnssec").is_dir());
    }

    /// An entry that is neither a file nor a directory, in a directory that the archive does not
    /// carry, stops the restore before anything is removed: the preflight names it, and every file
    /// that the sweep would remove is still there. One in a directory that stays is left alone,
    /// as before. Review found the restore stopped after the sweep (RR1-003, RRN1-01).
    #[cfg(unix)]
    #[test]
    fn a_link_in_a_directory_that_goes_stops_the_restore_before_any_removal() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep"), "keep").unwrap();
        let old = what.state_root.join("generations/1/zones/old");
        std::fs::create_dir_all(&old).unwrap();
        std::os::unix::fs::symlink(&outside, old.join("linked")).unwrap();
        let extra = what.state_root.join("generations/1/blocking.toml");
        std::fs::write(&extra, "# later\n").unwrap();

        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        assert_eq!(
            sweep_blockers(&staged, &PinnedRoot::open(&what.state_root).unwrap()).unwrap(),
            [old.join("linked")]
        );
        let error = placed(&staged, &what.state_root).expect_err("a link in the way");
        assert!(error.to_string().contains("zones/old/linked"), "{error}");
        assert!(extra.exists(), "a file went before the refusal");
        assert!(outside.join("keep").exists());

        // A link in a directory that stays is left alone, and the restore goes on.
        std::fs::remove_file(old.join("linked")).unwrap();
        std::os::unix::fs::symlink(&outside, what.state_root.join("generations/1/linked")).unwrap();
        assert!(
            sweep_blockers(&staged, &PinnedRoot::open(&what.state_root).unwrap())
                .unwrap()
                .is_empty()
        );
        placed(&staged, &what.state_root).unwrap();
        assert!(!extra.exists() && !old.exists());
        assert!(outside.join("keep").exists());
    }

    /// The sweep removes relative to the directories it opened: a directory swapped for a link
    /// after its own handle is open and listed loses its files from the directory that was opened,
    /// and nothing of the link's target goes. Review found the removal by path, which went through
    /// such a link (RR1-001), and then a test that swapped before the open (RRC1-002).
    #[cfg(unix)]
    #[test]
    fn a_directory_swapped_for_a_link_after_its_listing_is_swept_where_it_was_opened() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        let later = what.state_root.join("generations/2");
        std::fs::create_dir_all(&later).unwrap();
        std::fs::write(later.join("server.toml"), "max_retries = 6\n").unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("server.toml"), "not the state root's\n").unwrap();
        let aside = dir.path().join("aside");
        let (moved, swapped, target) = (aside.clone(), later.clone(), outside.clone());
        hooks::LISTED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |relative: &Path| {
                if relative == Path::new("generations/2") && swapped.is_dir() {
                    std::fs::rename(&swapped, &moved).unwrap();
                    std::os::unix::fs::symlink(&target, &swapped).unwrap();
                }
            }));
        });

        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        let _ = placed(&staged, &what.state_root);
        hooks::LISTED.with(|hook| *hook.borrow_mut() = None);
        assert!(
            !aside.join("server.toml").exists(),
            "the opened directory kept the file the archive lacks"
        );
        assert!(outside.join("server.toml").exists(), "a file outside went");
    }

    /// Every file below `directory`, with its bytes, and every directory, with none: what a test
    /// compares to say that nothing there changed.
    fn tree(directory: &Path) -> std::collections::BTreeMap<PathBuf, Option<Vec<u8>>> {
        let mut found = std::collections::BTreeMap::new();
        let mut waiting = vec![directory.to_path_buf()];
        while let Some(next) = waiting.pop() {
            for entry in std::fs::read_dir(&next).unwrap() {
                let path = entry.unwrap().path();
                let relative = path.strip_prefix(directory).unwrap().to_path_buf();
                if path.symlink_metadata().unwrap().is_dir() {
                    found.insert(relative, None);
                    waiting.push(path);
                } else {
                    found.insert(relative, Some(std::fs::read(&path).unwrap()));
                }
            }
        }
        found
    }

    /// A state root and a target for a link to take its place: the root holds a file that the
    /// archive lacks and a file that the archive holds otherwise, and the target holds files of
    /// its own under the same names.
    fn a_root_and_a_target() -> (tempfile::TempDir, What, Staged, PathBuf) {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        let generation = what.state_root.join("generations/1");
        std::fs::write(generation.join("blocking.toml"), "# later\n").unwrap();
        std::fs::write(generation.join("server.toml"), "max_retries = 9\n").unwrap();
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir_all(target.join("generations/1")).unwrap();
        std::fs::write(target.join("generations/1/blocking.toml"), "theirs\n").unwrap();
        std::fs::write(target.join("generations/1/server.toml"), "theirs\n").unwrap();
        (dir, what, staged, target)
    }

    /// A state root swapped for a link after the claim and the mark, before the restore is put in
    /// place, changes nothing: neither the root that was opened nor the target of the link. The
    /// mark went by the path, so the restore does not sweep a root that the mark may not be in
    /// (RRC1-001).
    #[cfg(unix)]
    #[test]
    fn a_state_root_swapped_for_a_link_before_the_sweep_changes_nothing() {
        let (dir, what, staged, target) = a_root_and_a_target();
        let pinned = PinnedRoot::open(&what.state_root).unwrap();
        let moved = dir.path().join("moved");
        std::fs::rename(&what.state_root, &moved).unwrap();
        std::os::unix::fs::symlink(&target, &what.state_root).unwrap();
        let (theirs, ours) = (tree(&target), tree(&moved));

        let refused = put_in_place(&staged, &pinned).expect_err("the root moved");
        assert!(
            refused.to_string().contains("no longer the state root"),
            "{refused}"
        );
        assert_eq!(tree(&target), theirs, "the target of the link changed");
        assert_eq!(tree(&moved), ours, "the root that was opened changed");
        assert!(
            PinnedRoot::open(&what.state_root).is_err(),
            "a state root that is a link was opened"
        );
    }

    /// A state root swapped for a link while the restored files are written takes none of them
    /// into the target of the link: each file goes into the root that was opened, through its
    /// handle. The restore then stops, because what comes after the files goes by the path
    /// (RRC1-001).
    #[cfg(unix)]
    #[test]
    fn a_state_root_swapped_for_a_link_during_the_writes_writes_nothing_into_its_target() {
        let (dir, what, staged, target) = a_root_and_a_target();
        let pinned = PinnedRoot::open(&what.state_root).unwrap();
        let moved = dir.path().join("moved");
        let theirs = tree(&target);
        let swap = {
            let (state_root, moved, target) =
                (what.state_root.clone(), moved.clone(), target.clone());
            move |_: &Path| {
                if !moved.exists() {
                    std::fs::rename(&state_root, &moved).unwrap();
                    std::os::unix::fs::symlink(&target, &state_root).unwrap();
                }
            }
        };
        hooks::WRITING.with(|hook| *hook.borrow_mut() = Some(Box::new(swap)));
        let refused = put_in_place(&staged, &pinned);
        hooks::WRITING.with(|hook| *hook.borrow_mut() = None);

        let refused = refused.expect_err("the root moved");
        assert!(
            refused.to_string().contains("no longer the state root"),
            "{refused}"
        );
        assert!(moved.exists(), "the root was not swapped");
        assert_eq!(tree(&target), theirs, "the restore wrote into the target");
        assert_eq!(
            std::fs::read_to_string(moved.join("generations/1/server.toml")).unwrap(),
            "max_retries = 4\n",
            "the root that was opened did not get the restored file"
        );
        assert!(moved.join("secrets/dnssec/key").exists());
        assert!(
            !moved.join("generations/1/blocking.toml").exists(),
            "the root that was opened was not swept"
        );
    }

    /// A state root moved away during the writes, with nothing put at its path, is the same
    /// refusal as one replaced, and the files are in the directory that was opened (RWN1-02).
    #[cfg(unix)]
    #[test]
    fn a_state_root_moved_away_during_the_writes_is_the_same_refusal() {
        let (dir, what, staged, _target) = a_root_and_a_target();
        let pinned = PinnedRoot::open(&what.state_root).unwrap();
        let moved = dir.path().join("moved");
        let away = {
            let (state_root, moved) = (what.state_root.clone(), moved.clone());
            move |_: &Path| {
                if !moved.exists() {
                    std::fs::rename(&state_root, &moved).unwrap();
                }
            }
        };
        hooks::WRITING.with(|hook| *hook.borrow_mut() = Some(Box::new(away)));
        let refused = put_in_place(&staged, &pinned);
        hooks::WRITING.with(|hook| *hook.borrow_mut() = None);

        let refused = refused.expect_err("the root moved");
        assert!(
            refused.to_string().contains("no longer the state root"),
            "{refused}"
        );
        assert_eq!(
            std::fs::read_to_string(moved.join("generations/1/server.toml")).unwrap(),
            "max_retries = 4\n"
        );
    }

    /// A directory on the way to a restored file, swapped for a link while the files are written,
    /// stops the restore, and nothing behind the link changes (RWN1-03).
    #[cfg(unix)]
    #[test]
    fn a_directory_on_the_way_swapped_for_a_link_stops_the_writes() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, what, staged, _target) = a_root_and_a_target();
        let pinned = PinnedRoot::open(&what.state_root).unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("server.toml"), "theirs\n").unwrap();
        let theirs = tree(&outside);
        let mode = std::fs::metadata(&outside).unwrap().permissions().mode();
        let swap = {
            let (generation, aside, outside) = (
                what.state_root.join("generations/1"),
                dir.path().join("aside"),
                outside.clone(),
            );
            move |relative: &Path| {
                if relative.starts_with("generations/1") && !aside.exists() {
                    std::fs::rename(&generation, &aside).unwrap();
                    std::os::unix::fs::symlink(&outside, &generation).unwrap();
                }
            }
        };
        hooks::WRITING.with(|hook| *hook.borrow_mut() = Some(Box::new(swap)));
        let refused = put_in_place(&staged, &pinned);
        hooks::WRITING.with(|hook| *hook.borrow_mut() = None);

        let refused = refused.expect_err("a link on the way");
        assert!(
            refused
                .to_string()
                .contains("is a link, and a restore does not write through links"),
            "{refused}"
        );
        assert_eq!(tree(&outside), theirs, "the restore wrote behind the link");
        assert_eq!(
            std::fs::metadata(&outside).unwrap().permissions().mode(),
            mode,
            "the restore set the mode of the directory behind the link"
        );
    }

    /// A link at the name of a restored file, in a directory that stays, stops the restore: the
    /// link and what it points at stay as they were (RWN1-03).
    #[cfg(unix)]
    #[test]
    fn a_link_at_the_name_of_a_restored_file_stops_the_restore() {
        let (dir, what, staged, _target) = a_root_and_a_target();
        let outside = dir.path().join("outside.toml");
        std::fs::write(&outside, "theirs\n").unwrap();
        let name = what.state_root.join("generations/1/server.toml");
        std::fs::remove_file(&name).unwrap();
        std::os::unix::fs::symlink(&outside, &name).unwrap();

        let refused = placed(&staged, &what.state_root).expect_err("a link at the name");
        assert!(
            refused
                .to_string()
                .contains("is a link, and a restore does not write through links"),
            "{refused}"
        );
        assert!(name.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "theirs\n");
    }

    /// A directory on the way that a run before left with a narrow mode, as a stop between its
    /// `mkdir` and its mode leaves it, gets the mode of the layout from the next run (RW1-004).
    #[cfg(unix)]
    #[test]
    fn a_directory_left_narrow_by_a_run_before_gets_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            // Root writes into any directory, and then this case proves nothing.
            return;
        }
        let (_dir, what, staged, _target) = a_root_and_a_target();
        let generation = what.state_root.join("generations/1");
        std::fs::remove_file(generation.join("blocking.toml")).unwrap();
        std::fs::set_permissions(&generation, std::fs::Permissions::from_mode(0o500)).unwrap();

        placed(&staged, &what.state_root).unwrap();
        let mode = std::fs::metadata(&generation).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, RESTORED_DIRECTORY_MODE);
        assert_eq!(
            std::fs::read_to_string(generation.join("server.toml")).unwrap(),
            "max_retries = 4\n"
        );
    }

    /// The flag of a manifest entry has to agree with the layout: a secret marked as plain, and a
    /// plain file marked as sealed, refuse the archive before anything is written. The mode of a
    /// restored file follows its path (RW1-006).
    #[test]
    fn a_manifest_whose_flag_contradicts_the_layout_is_refused() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        for (name, flag) in [
            ("secrets/dnssec/key", false),
            ("generations/1/server.toml", true),
        ] {
            let mut manifest = backed.manifest.clone();
            let entry = manifest
                .entries
                .iter_mut()
                .find(|entry| entry.path == Path::new(name))
                .expect("the entry");
            entry.encrypted = flag;
            let crafted = dir.path().join("crafted.tar.gz");
            rewrite_with(&archive, &crafted, &manifest);
            let refused = stage(&crafted, "0.1.0", what.passphrase.as_ref())
                .expect_err("a flag against the layout");
            assert!(
                refused
                    .to_string()
                    .contains("by the layout of a state root"),
                "{name}: {refused}"
            );
        }
    }

    /// Root is refused over a state root of another user, and nobody else is refused here.
    #[test]
    fn root_is_refused_over_a_state_root_of_another_user() {
        let root = Path::new("/var/lib/tadoru");
        let refused = another_owner(0, 998, root).expect("root over the state root of 998");
        assert!(
            refused.to_string().contains("belongs to user 998")
                && refused.to_string().contains("sudo -u tadoru"),
            "{refused}"
        );
        for (euid, owner) in [(0, 0), (998, 998), (998, 0), (1000, 998)] {
            assert!(another_owner(euid, owner, root).is_none(), "{euid} {owner}");
        }
    }

    /// Each directory that stays is flushed at each run, so a removal that a run made and did not
    /// flush, before a crash, is made durable by the next run, which no longer finds it. Review
    /// found the parent of such a removal never flushed (RR1-002).
    #[test]
    fn a_run_after_a_crash_flushes_the_directory_of_a_removal_it_does_not_find() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        std::fs::write(
            what.state_root.join("generations/1/blocking.toml"),
            "# later\n",
        )
        .unwrap();
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        // A crash right after the first removal, before any flush.
        hooks::FAIL_AFTER.with(|left| *left.borrow_mut() = Some(0));
        hooks::FLUSHED.with(|flushed| flushed.borrow_mut().clear());
        assert!(placed(&staged, &what.state_root).is_err());
        hooks::FAIL_AFTER.with(|left| *left.borrow_mut() = None);
        assert!(!what.state_root.join("generations/1/blocking.toml").exists());
        assert!(
            hooks::FLUSHED
                .with(|flushed| !flushed.borrow().contains(&PathBuf::from("generations/1"))),
            "the run that crashed flushed nothing"
        );

        placed(&staged, &what.state_root).unwrap();
        let flushed = hooks::FLUSHED.with(|flushed| flushed.borrow().clone());
        for directory in ["generations/1", "generations", ""] {
            assert!(
                flushed.contains(&PathBuf::from(directory)),
                "{directory:?} was not flushed: {flushed:?}"
            );
        }
    }

    /// A secret directory that the archive carries, and that the passphrase opens, is swept as the
    /// generation store is: a directory of it that the archive does not carry goes, and the
    /// directory itself stays. Without the passphrase, the secret directory is the machine's, and
    /// nothing of it goes (RRN1-06).
    #[test]
    fn a_secret_directory_is_swept_only_where_the_archive_opens_it() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        let other = what.state_root.join("secrets/dnssec/other");

        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("key"), "another key").unwrap();
        let sealed = stage(&archive, "0.1.0", None).unwrap();
        placed(&sealed, &what.state_root).unwrap();
        assert!(
            other.join("key").exists(),
            "a secret went without the passphrase"
        );

        let opened = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        assert!(
            would_remove_directories(&opened, &what.state_root)
                .unwrap()
                .contains(&other)
        );
        placed(&opened, &what.state_root).unwrap();
        assert!(
            !other.exists(),
            "a secret directory the archive lacks stayed"
        );
        assert!(what.state_root.join("secrets/dnssec/key").exists());
    }

    /// The root's trust anchor file belongs to the machine, so the archive does not carry it and a
    /// restore leaves it as it is. A copy from before a revocation trusts the revoked key again.
    #[test]
    fn the_archive_and_the_restore_leave_the_trust_anchor_file_alone() {
        let (dir, what) = a_server();
        let anchors = what.state_root.join("trust-anchors.toml");
        std::fs::write(&anchors, "# before\n").unwrap();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        assert!(
            backed
                .manifest
                .entries
                .iter()
                .all(|entry| !entry.path.ends_with("trust-anchors.toml")),
            "the archive carries the trust anchor file"
        );

        std::fs::write(&anchors, "# after\n").unwrap();
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        assert!(
            !would_remove(&staged, &what.state_root)
                .unwrap()
                .contains(&anchors),
            "the preview names the trust anchor file"
        );
        placed(&staged, &what.state_root).unwrap();
        assert_eq!(std::fs::read_to_string(&anchors).unwrap(), "# after\n");
    }

    /// The copies of overwritten edits belong to the machine and stay until the operator deletes
    /// them, so the archive does not carry `overwritten/` and a restore neither names, replaces nor
    /// sweeps it (`03-config-store-and-api/05-file-watcher.md`).
    #[test]
    fn the_archive_and_the_restore_leave_the_copies_of_overwritten_edits_alone() {
        let (dir, what) = a_server();
        let copies = what.state_root.join("overwritten");
        std::fs::create_dir(&copies).unwrap();
        let copy = copies.join("server.toml");
        std::fs::write(&copy, "# my save\n").unwrap();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        assert!(
            backed
                .manifest
                .entries
                .iter()
                .all(|entry| !entry.path.starts_with("overwritten")),
            "the archive carries a copy"
        );

        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        assert!(
            !would_remove(&staged, &what.state_root)
                .unwrap()
                .contains(&copy),
            "the preview names the copy"
        );
        placed(&staged, &what.state_root).unwrap();
        assert_eq!(std::fs::read_to_string(&copy).unwrap(), "# my save\n");
    }

    /// An archive that names a copy of an overwritten edit or the record of the projection, in any
    /// case, is refused before anything is put in place, so the copy and the record of the node
    /// stay as they are. The archive without them still restores, and leaves both too.
    #[test]
    fn an_archive_that_names_the_copies_or_the_record_of_the_node_is_refused() {
        let (dir, what) = a_server();
        let copy = what.state_root.join("overwritten/server.toml");
        std::fs::create_dir(what.state_root.join("overwritten")).unwrap();
        std::fs::write(&copy, "# my save\n").unwrap();
        let record = what.state_root.join("projected.toml");
        let recorded = "[files]\n\"server.toml\" = \"0000000000000000000000000000000000000000000000000000000000000000\"\n";
        std::fs::write(&record, recorded).unwrap();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        for name in [
            "overwritten/server.toml",
            "Overwritten/server.toml",
            "overwritten",
            "projected.toml",
            "PROJECTED.TOML",
        ] {
            let mut manifest = backed.manifest.clone();
            let mut planted = manifest.entries[0].clone();
            planted.path = PathBuf::from(name);
            manifest.entries.push(planted);
            let crafted = dir.path().join("crafted.tar.gz");
            rewrite_with(&archive, &crafted, &manifest);
            let error =
                stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err("a name of the node");
            assert!(
                error
                    .to_string()
                    .contains("record of the projection of the node"),
                "{name}: {error}"
            );
        }
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        placed(&staged, &what.state_root).unwrap();
        assert_eq!(std::fs::read_to_string(&copy).unwrap(), "# my save\n");
        assert_eq!(std::fs::read_to_string(&record).unwrap(), recorded);
    }

    /// An archive that names the record of the lists that a pass of the watcher owes, its new copy
    /// or a copy set aside, in any case, is refused, and a backup writes none of them. The control:
    /// the archive as written stages (task 10d, review PL10-P-003). Break: drop the refusal of the
    /// name, and a crafted archive stages.
    #[test]
    fn an_archive_that_names_the_record_of_owed_lists_is_refused() {
        let (dir, what) = a_server();
        std::fs::write(what.state_root.join(PENDING_LISTS), "version = 1\n").unwrap();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        assert!(
            backed
                .manifest
                .entries
                .iter()
                .all(|entry| !entry.path.to_string_lossy().contains("pending-lists"))
        );
        for name in [
            "pending-lists.toml",
            "Pending-Lists.TOML",
            "pending-lists.toml.new",
            "pending-lists.toml.set-aside-20261115T000000Z",
        ] {
            let mut manifest = backed.manifest.clone();
            let mut planted = manifest.entries[0].clone();
            planted.path = PathBuf::from(name);
            manifest.entries.push(planted);
            let crafted = dir.path().join("crafted.tar.gz");
            rewrite_with(&archive, &crafted, &manifest);
            let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(name);
            assert!(
                error
                    .to_string()
                    .contains("lists that a pass of the watcher"),
                "{name}: {error}"
            );
        }
        stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    }

    /// The delete of the record of owed lists takes the record and its new copy, a link as the link,
    /// and leaves a copy set aside. A second run finds nothing and succeeds, as a run after a crash
    /// does. A directory at the name is a blocker, and stops the delete. Breaks: delete the record
    /// alone, or refuse a name that is not there.
    #[test]
    fn the_record_of_owed_lists_goes_with_its_new_copy() {
        let (dir, what) = a_server();
        let root = &what.state_root;
        let record = root.join(PENDING_LISTS);
        let new = root.join(PENDING_LISTS_NEW);
        let aside = root.join(format!("{PENDING_LISTS}.set-aside-20261115T000000Z"));
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, "not the state root's\n").unwrap();
        std::os::unix::fs::symlink(&target, &record).unwrap();
        std::fs::write(&new, "new\n").unwrap();
        std::fs::write(&aside, "kept\n").unwrap();
        let pinned = PinnedRoot::open(root).unwrap();
        assert!(pending_lists_blockers(&pinned).unwrap().is_empty());
        assert_eq!(
            would_remove_pending_lists(root),
            [record.clone(), new.clone()]
        );
        remove_pending_lists(&pinned).unwrap();
        assert!(std::fs::symlink_metadata(&record).is_err());
        assert!(std::fs::symlink_metadata(&new).is_err());
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "not the state root's\n"
        );
        assert_eq!(std::fs::read_to_string(&aside).unwrap(), "kept\n");
        remove_pending_lists(&pinned).unwrap();
        std::fs::create_dir(&record).unwrap();
        assert_eq!(
            pending_lists_blockers(&pinned).unwrap(),
            std::slice::from_ref(&record)
        );
        let error = remove_pending_lists(&pinned).unwrap_err().to_string();
        assert!(
            error.starts_with("deleting the record of owed lists: "),
            "{error}"
        );
    }

    /// An archive that names the store of the times of records, a side file of it, or a name that a
    /// start moves it to, in any case, is refused, so a crafted archive cannot put rows of another
    /// installation in place after the restore deleted them (ADR-307 point 8). A backup carries
    /// none of them, the query log asked for too. The control: the archive as written stages.
    /// Breaks: drop the refusal of the name, or list the store among the databases.
    #[test]
    fn an_archive_does_not_carry_the_times_of_records() {
        let (dir, mut what) = a_server();
        what.telemetry = true;
        let store = crate::RecordTimes::open_at_start(&what.state_root)
            .unwrap()
            .store;
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        drop(store);
        assert!(
            backed
                .manifest
                .entries
                .iter()
                .all(|entry| !entry.path.to_string_lossy().starts_with("record_times")),
            "{:?}",
            backed.manifest.entries
        );
        for name in [
            "record_times.sqlite",
            "Record_Times.SQLITE",
            "record_times.sqlite-wal",
            "record_times.sqlite-shm",
            "record_times.sqlite-journal",
            "record_times.sqlite.damaged",
            "record_times.sqlite.new",
        ] {
            let mut manifest = backed.manifest.clone();
            let mut planted = manifest.entries[0].clone();
            planted.path = PathBuf::from(name);
            manifest.entries.push(planted);
            let crafted = dir.path().join("crafted.tar.gz");
            rewrite_with(&archive, &crafted, &manifest);
            let error = stage(&crafted, "0.1.0", what.passphrase.as_ref())
                .expect_err("a name of the times of records");
            assert!(
                error.to_string().contains("times of records of a node"),
                "{name}: {error}"
            );
        }
        stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    }

    /// What a test appends to an archive.
    type Extra<'a> = Box<dyn FnOnce(&mut tar::Builder<Vec<u8>>) + 'a>;

    /// The archive `from` again at `to`, with each entry that it holds and then what `extra`
    /// appends, which its manifest does not list.
    pub(super) fn with_unlisted(
        from: &Path,
        to: &Path,
        extra: impl FnOnce(&mut tar::Builder<Vec<u8>>),
    ) {
        let mut writing = tar::Builder::new(Vec::new());
        let file = std::fs::File::open(from).unwrap();
        let mut reading = tar::Archive::new(flate2::read::GzDecoder::new(file));
        for entry in reading.entries().unwrap() {
            let entry = entry.unwrap();
            let header = entry.header().clone();
            writing.append(&header, entry).unwrap();
        }
        extra(&mut writing);
        let bytes = writing.into_inner().unwrap();
        let mut gzip = flate2::write::GzEncoder::new(
            std::fs::File::create(to).unwrap(),
            flate2::Compression::default(),
        );
        std::io::Write::write_all(&mut gzip, &bytes).unwrap();
        gzip.finish().unwrap();
    }

    /// [`with_unlisted`] of the file `path` of the state root with `bytes` in it, which the
    /// manifest lists too, signed: an entry that a restore takes (AM-P-002).
    pub(super) fn with_listed(from: &Path, to: &Path, path: &str, bytes: &[u8]) {
        let mut manifest = manifest_of(from).unwrap();
        manifest.entries.push(Entry {
            path: PathBuf::from(path),
            bytes: bytes.len() as u64,
            blake3: blake3::hash(bytes).to_hex().to_string(),
            encrypted: false,
        });
        let listed = to.with_extension("listed");
        rewrite_with(from, &listed, &manifest);
        with_unlisted(&listed, to, |writing| {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o640);
            header.set_cksum();
            writing
                .append_data(&mut header, Path::new("state").join(path), bytes)
                .unwrap();
        });
    }

    /// An entry under a name of the times of records that the manifest does not list is refused
    /// too: a regular file in another case, a directory, and a hard link to a listed file. The
    /// control: a listed file of that name below `generations/`, as a zone can name one, stages.
    /// Break: check the paths of the manifest alone (R-RT5-001).
    #[test]
    fn an_unlisted_entry_of_the_times_of_records_is_refused() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        let listed = inside(&backed.manifest.entries[0].path);
        let file = |name: &str| {
            let name = name.to_string();
            move |writing: &mut tar::Builder<Vec<u8>>| {
                let mut header = tar::Header::new_gnu();
                header.set_size(4);
                header.set_mode(0o600);
                header.set_cksum();
                writing
                    .append_data(&mut header, name, &b"rows"[..])
                    .unwrap();
            }
        };
        let directory = |writing: &mut tar::Builder<Vec<u8>>| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o700);
            header.set_cksum();
            writing
                .append_data(
                    &mut header,
                    "state/record_times.sqlite-wal/",
                    std::io::empty(),
                )
                .unwrap();
        };
        let link = |writing: &mut tar::Builder<Vec<u8>>| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Link);
            header.set_size(0);
            header.set_mode(0o600);
            writing
                .append_link(&mut header, "state/record_times.sqlite", &listed)
                .unwrap();
        };
        let crafted = dir.path().join("crafted.tar.gz");
        let cases: [(&str, Extra<'_>); 3] = [
            ("a file", Box::new(file("state/Record_Times.SQLITE"))),
            ("a directory", Box::new(directory)),
            ("a hard link", Box::new(link)),
        ];
        for (case, extra) in cases {
            with_unlisted(&archive, &crafted, extra);
            let error = stage(&crafted, "0.1.0", what.passphrase.as_ref())
                .expect_err(case)
                .to_string();
            // A hard link is refused as a link before it is unpacked (AM-Y-001).
            let words = match case {
                "a hard link" => "record_times.sqlite is a hard link, which no backup writes",
                _ => "times of records of a node",
            };
            assert!(error.contains(words), "{case}: {error}");
        }
        with_listed(
            &archive,
            &crafted,
            "generations/1/record_times.sqlite",
            b"x",
        );
        stage(&crafted, "0.1.0", what.passphrase.as_ref()).unwrap();
    }

    /// A directory at a name of the times of records is a blocker, read with no link
    /// followed; a file, a link and a name that is not there are none. Break: take every entry
    /// that stands for a file.
    #[test]
    fn a_name_of_the_times_of_records_that_is_no_file_blocks_the_delete() {
        let (dir, what) = a_server();
        let root = &what.state_root;
        let pinned = PinnedRoot::open(root).unwrap();
        assert!(record_times_blockers(&pinned).unwrap().is_empty());
        std::fs::write(root.join(crate::record_times::FILE), "a store\n").unwrap();
        std::os::unix::fs::symlink(dir.path(), root.join("record_times.sqlite-wal")).unwrap();
        assert!(record_times_blockers(&pinned).unwrap().is_empty());
        let shm = root.join("record_times.sqlite-shm");
        let journal = root.join("record_times.sqlite-journal");
        std::fs::create_dir(&shm).unwrap();
        std::fs::create_dir(&journal).unwrap();
        assert_eq!(record_times_blockers(&pinned).unwrap(), [shm, journal]);
    }

    /// The delete of the times of records takes the store, its `-wal`, its `-shm` and its
    /// `-journal`, a link at a
    /// name as the link and not its target, and leaves a store moved aside as `.damaged`, which is
    /// kept for a person. A second run finds nothing and succeeds, as a run after a crash does. The
    /// listing of a preview names what stands, in the order of the delete. Breaks: delete the store
    /// alone, leave the `-journal`, or refuse a name that is not there.
    #[test]
    fn the_times_of_records_go_with_their_side_files() {
        let (dir, what) = a_server();
        let root = &what.state_root;
        let store = root.join(crate::record_times::FILE);
        let wal = root.join("record_times.sqlite-wal");
        let shm = root.join("record_times.sqlite-shm");
        let journal = root.join("record_times.sqlite-journal");
        let damaged = root.join(crate::record_times::DAMAGED_FILE);
        let target = dir.path().join("elsewhere");
        std::fs::write(&store, "a store\n").unwrap();
        std::fs::write(&wal, "a log\n").unwrap();
        std::fs::write(&journal, "a journal\n").unwrap();
        std::fs::write(&target, "not the state root's\n").unwrap();
        std::os::unix::fs::symlink(&target, &shm).unwrap();
        std::fs::write(&damaged, "kept\n").unwrap();
        assert_eq!(
            would_remove_record_times(root),
            [store.clone(), wal.clone(), shm.clone(), journal.clone()]
        );
        let pinned = PinnedRoot::open(root).unwrap();
        remove_record_times(&pinned).unwrap();
        for path in [&store, &wal, &shm, &journal] {
            assert!(std::fs::symlink_metadata(path).is_err(), "{path:?}");
        }
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "not the state root's\n"
        );
        assert_eq!(std::fs::read_to_string(&damaged).unwrap(), "kept\n");
        assert!(would_remove_record_times(root).is_empty());
        remove_record_times(&pinned).unwrap();
        // A directory at a name stops the delete, with the words and the path that
        // `manual/troubleshooting.md` gives.
        std::fs::create_dir(&journal).unwrap();
        let error = remove_record_times(&pinned).unwrap_err().to_string();
        assert!(
            error.starts_with("deleting the times of records: ")
                && error.contains(&journal.display().to_string()),
            "{error}"
        );
    }

    /// An archive holds `auth.sqlite` as the backup's copy of it ended (ADR-328 point 5). Sessions
    /// pruned before the backup leave nothing in it, not even in the pages that their prune freed,
    /// and sessions pruned after the copy of the databases and before the archive is written are in
    /// it. Break: `FAST` for `auth.sqlite`, and the freed pages of the copy keep the sessions
    /// pruned before.
    #[test]
    fn an_archive_holds_the_credentials_as_their_copy_ended() {
        let (dir, what) = a_server();
        let store = std::sync::Arc::new(crate::AuthStore::open(&what.state_root).unwrap());
        let by = crate::Actor::nobody("test");
        let held = "$argon2id$v=19$m=19456,t=2,p=1$held";
        let bob = store
            .create_account(
                "bob",
                tadoru_core::Role::Operator,
                None,
                Some(held),
                &by,
                100,
            )
            .unwrap();
        let csrf = |when: &str, n: usize| format!("csrf-{when}-{n:03}-0123456789abcdef0123456789");
        for (when, expires_at) in [("before", 150), ("after", 250)] {
            let count = if when == "before" { 300 } else { 3 };
            for n in 0..count {
                let session = crate::Session {
                    id: format!("{when}-{n:03}"),
                    verifier: format!("verifier-{when}-{n:03}"),
                    account: bob.id.clone(),
                    csrf: csrf(when, n),
                    created_at: 100,
                    expires_at,
                };
                assert!(store.start_session(&session, held).unwrap());
            }
        }
        assert_eq!(store.prune_sessions(200).unwrap(), 300);
        let after = std::sync::Arc::clone(&store);
        AFTER_DATABASES.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                assert_eq!(after.prune_sessions(300).unwrap(), 3);
            }));
        });
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        let copied = std::fs::read(
            staged
                .directory
                .path()
                .join("state")
                .join(crate::auth::FILE),
        )
        .unwrap();
        for n in 0..300 {
            assert!(!in_bytes(&copied, csrf("before", n).as_bytes()), "{n}");
        }
        for n in 0..3 {
            assert!(in_bytes(&copied, csrf("after", n).as_bytes()), "{n}");
        }
    }

    /// A database's write-ahead log goes with the database it belonged to. Left
    /// beside a restored file, the next open can replay pages from another database.
    #[test]
    fn a_restored_database_leaves_no_old_write_ahead_log() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();

        // What a live database leaves beside itself.
        std::fs::write(what.state_root.join("control.sqlite-wal"), "old pages").unwrap();
        std::fs::write(what.state_root.join("control.sqlite-shm"), "old shared").unwrap();

        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        placed(&staged, &what.state_root).unwrap();

        assert!(!what.state_root.join("control.sqlite-wal").exists());
        assert!(!what.state_root.join("control.sqlite-shm").exists());
        crate::ControlStore::open(&what.state_root).unwrap();
    }

    /// A restored secret is readable by its owner and by nobody else, whatever the
    /// archive said.
    #[cfg(unix)]
    #[test]
    fn a_restored_secret_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        std::fs::remove_dir_all(what.state_root.join("secrets")).unwrap();

        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        placed(&staged, &what.state_root).unwrap();

        let mode = std::fs::metadata(what.state_root.join("secrets/dnssec/key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
    }

    /// A prerelease suffix does not decide which release an archive came from.
    #[test]
    fn a_suffix_is_not_a_version() {
        assert!(newer("0.2.0", "0.1.0"));
        assert!(!newer("0.1.0", "0.2.0"));
        assert!(!newer("0.1.0", "0.1.0"));
        // The same release, whatever it calls itself.
        assert!(!newer("0.2.0-alpha", "0.2.0"));
        assert!(!newer("0.2.0", "0.2.0-beta"));
        assert!(newer("0.3.0-alpha", "0.2.0"));
        // A version this cannot read is not newer, so an odd one does not refuse
        // every archive.
        assert!(!newer("what", "0.1.0"));
    }

    /// The setup token is not in the archive. It lasts a day and it is spent once, so
    /// a restored server writes a fresh one instead.
    #[test]
    fn the_setup_token_is_not_in_the_archive() {
        let (dir, what) = a_server();
        std::fs::write(what.state_root.join("setup-token"), "abc.def").unwrap();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();

        assert!(
            backed
                .manifest
                .entries
                .iter()
                .all(|entry| entry.path != Path::new("setup-token")),
            "the setup token is in the archive"
        );
    }

    /// A run may finish the restore of a run that left more files sealed, and never of one that
    /// left fewer: a run without the passphrase after a run with it would clear the mark over the
    /// files that the first run had not reached (AL-003). A mark of an older build names no sealed
    /// file, so only a run that seals none finishes it.
    #[test]
    fn a_run_finishes_a_restore_only_where_it_restores_no_less() {
        let (dir, what) = a_server();
        let manifest = write(&what, &dir.path().join("first.tar.gz"))
            .unwrap()
            .manifest;
        let pinned = PinnedRoot::open(&what.state_root).unwrap();
        let auth = PathBuf::from("auth.sqlite");
        let key = PathBuf::from("secrets/zone.key");
        let archive = Path::new("an-archive.tar.gz");

        mark_unfinished(&pinned, archive, &manifest, &[]).unwrap();
        mark_allows(&pinned, &manifest, &[]).unwrap();
        let refused = mark_allows(&pinned, &manifest, std::slice::from_ref(&auth))
            .expect_err("a run that restores less");
        let text = refused.to_string();
        assert!(text.contains("auth.sqlite (1 in all)"), "{text}");
        assert!(text.contains("passphrase file of the first run"), "{text}");

        mark_unfinished(&pinned, archive, &manifest, &[auth.clone(), key.clone()]).unwrap();
        mark_allows(&pinned, &manifest, &[auth.clone(), key.clone()]).unwrap();
        mark_allows(&pinned, &manifest, std::slice::from_ref(&key)).unwrap();
        mark_allows(&pinned, &manifest, &[]).unwrap();

        // The mark of a build before the rule: the fingerprint and the text, no sealed line.
        std::fs::write(
            unfinished_path(&what.state_root),
            format!(
                "{}\nA restore of an archive started and did not finish.\n",
                fingerprint(&manifest)
            ),
        )
        .unwrap();
        mark_allows(&pinned, &manifest, &[]).unwrap();
        let refused =
            mark_allows(&pinned, &manifest, &[auth]).expect_err("sealed after an old mark");
        let text = refused.to_string();
        assert!(
            text.contains("from an older build") && text.contains("passphrase file of the archive"),
            "{text}"
        );
        assert!(!text.contains("of the first run"), "{text}");
    }

    /// The mark a restore leaves says a restore is under way, clears once, and
    /// clears again without complaining. A start reads it to refuse a state root
    /// that is part one installation and part another.
    #[test]
    fn the_mark_a_restore_leaves_says_it_is_unfinished() {
        let (dir, what) = a_server();

        // A manifest to fingerprint the mark with, from a real archive of this root.
        let first = dir.path().join("first.tar.gz");
        let manifest = write(&what, &first).unwrap().manifest;

        let pinned = PinnedRoot::open(&what.state_root).unwrap();
        assert!(!unfinished(&what.state_root));
        mark_unfinished(&pinned, Path::new("an-archive.tar.gz"), &manifest, &[]).unwrap();
        assert!(unfinished(&what.state_root));

        // The archive that left the mark may clear it. Another one may not, because
        // finishing one restore with a different archive leaves a mixture of both.
        mark_allows(&pinned, &manifest, &[]).unwrap();
        let other = Manifest {
            created: manifest.created + 1,
            ..manifest.clone()
        };
        let refused = mark_allows(&pinned, &other, &[]).expect_err("another archive");
        assert!(refused.to_string().contains("another archive"), "{refused}");

        // It says what to do, for the person who finds it.
        let text = std::fs::read_to_string(unfinished_path(&what.state_root)).unwrap();
        assert!(text.contains("an-archive.tar.gz"), "{text}");
        assert!(text.contains("again"), "{text}");

        mark_finished(&pinned).unwrap();
        assert!(!unfinished(&what.state_root));
        // Clearing what is already gone is not a failure: the restore calls this
        // after a step that may have run before.
        mark_finished(&pinned).unwrap();

        // And it never travels in an archive, because it describes this machine's
        // half-finished restore and not the installation being carried.
        mark_unfinished(&pinned, Path::new("an-archive.tar.gz"), &manifest, &[]).unwrap();
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        assert!(
            backed
                .manifest
                .entries
                .iter()
                .all(|entry| entry.path != Path::new(UNFINISHED)),
            "the mark is in the archive"
        );
    }

    /// The mark goes through the pinned root: with the state root swapped for a link after the
    /// pin, the mark is written, read and cleared in the directory that was opened, and the
    /// target of the link, with a mark of its own, stays as it was (RWN1-01).
    #[cfg(unix)]
    #[test]
    fn the_mark_goes_where_the_restore_opened() {
        let (dir, what) = a_server();
        let first = dir.path().join("first.tar.gz");
        let manifest = write(&what, &first).unwrap().manifest;
        let pinned = PinnedRoot::open(&what.state_root).unwrap();
        let moved = dir.path().join("moved");
        std::fs::rename(&what.state_root, &moved).unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join(UNFINISHED), "another archive\n").unwrap();
        std::fs::write(target.join("restore-unfinished.partial"), "half\n").unwrap();
        std::os::unix::fs::symlink(&target, &what.state_root).unwrap();
        let theirs = tree(&target);

        mark_unfinished(&pinned, Path::new("an-archive.tar.gz"), &manifest, &[]).unwrap();
        assert!(unfinished(&moved));
        assert_eq!(tree(&target), theirs, "the mark went into the target");
        mark_allows(&pinned, &manifest, &[]).unwrap();
        mark_finished(&pinned).unwrap();
        assert!(!unfinished(&moved));
        assert_eq!(tree(&target), theirs, "the mark of the target went");
    }

    /// An archive is about the state root, and a restore writes nothing outside it.
    ///
    /// `bootstrap.toml` is the reason this is worth a test. It says where every root is,
    /// no archive carries it, and an earlier version of the sweep deleted it while
    /// replacing the config root. Nothing here touches the config root at all now: the
    /// caller writes it from the generation this put back. Found by review, twice.
    #[test]
    fn a_restore_writes_nothing_outside_the_state_root() {
        let (dir, what) = a_server();
        let config_root = dir.path().join("config");
        std::fs::create_dir_all(&config_root).unwrap();
        let bootstrap = config_root.join("bootstrap.toml");
        std::fs::write(&bootstrap, "state_dir = \"/somewhere\"\n").unwrap();
        std::fs::write(config_root.join("server.toml"), "# somebody's own\n").unwrap();

        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        let staged = stage(&archive, "0.1.0", None).unwrap();
        for entry in &staged.manifest.entries {
            assert!(
                !entry.path.starts_with(".."),
                "an entry leaves the state root: {:?}",
                entry.path
            );
        }
        placed(&staged, &what.state_root).unwrap();

        assert_eq!(
            std::fs::read_to_string(&bootstrap).unwrap(),
            "state_dir = \"/somewhere\"\n",
            "the restore wrote outside the state root"
        );
        assert_eq!(
            std::fs::read_to_string(config_root.join("server.toml")).unwrap(),
            "# somebody's own\n",
            "the restore wrote outside the state root"
        );
    }

    /// A link inside a root is skipped rather than followed.
    ///
    /// `is_dir` follows a link, so a symlinked directory was descended into: the backup
    /// copied whatever it pointed at, and the restore's removal sweep deleted files
    /// outside both roots on the way past. Found by review.
    #[cfg(unix)]
    #[test]
    fn a_link_inside_a_root_is_not_followed() {
        let (dir, what) = a_server();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let theirs = outside.join("somebody-elses-file");
        std::fs::write(&theirs, "not ours").unwrap();
        std::os::unix::fs::symlink(&outside, what.state_root.join("generations/linked")).unwrap();

        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        assert!(
            backed
                .manifest
                .entries
                .iter()
                .all(|entry| !entry.path.starts_with("linked")),
            "the backup followed a link out of the root"
        );

        let staged = stage(&archive, "0.1.0", None).unwrap();
        placed(&staged, &what.state_root).unwrap();
        assert!(
            theirs.exists(),
            "the restore deleted a file outside the state root"
        );
    }

    /// A backup refuses a planted link as well, and for the same reason: the walk would
    /// copy files from outside the state root into the archive. Found by review.
    #[cfg(unix)]
    #[test]
    fn a_backup_does_not_read_through_a_planted_link() {
        let (dir, what) = a_server();
        let outside = dir.path().join("elsewhere");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("somebody-elses-file"), "not ours").unwrap();
        let generations = what.state_root.join("generations");
        std::fs::remove_dir_all(&generations).unwrap();
        std::os::unix::fs::symlink(&outside, &generations).unwrap();

        let archive = dir.path().join("backup.tar.gz");
        let refused = write(&what, &archive).expect_err("a backup read through a link");
        assert!(refused.to_string().contains("link"), "{refused}");
    }

    /// The archive is readable by its owner and by nobody else.
    ///
    /// It can hold password verifiers in the clear when no passphrase was given, and
    /// the process umask is not a promise about who reads it. Found by review.
    #[cfg(unix)]
    #[test]
    fn the_archive_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();

        let mode = std::fs::metadata(&archive).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, ARCHIVE_MODE, "{mode:o}");
    }

    /// A restore does not write through a link planted at its destination.
    ///
    /// `create_dir_all` and a plain join follow whatever is on disk, so a link inside
    /// a root sent the write outside both roots, and so did a link holding the
    /// temporary's name. Both found by review.
    #[cfg(unix)]
    #[test]
    fn a_restore_does_not_write_through_a_planted_link() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();

        // A directory component replaced by a link to somewhere else, with somebody
        // else's file in it. The file is what proves the sweep did not walk through the
        // link: a count of nothing cannot tell "wrote nothing" from "deleted
        // everything", which is what the first version of this test asserted. Found by
        // review.
        let outside = dir.path().join("elsewhere");
        std::fs::create_dir_all(&outside).unwrap();
        let theirs = outside.join("somebody-elses-file");
        std::fs::write(&theirs, "not ours").unwrap();
        let generations = what.state_root.join("generations");
        std::fs::remove_dir_all(&generations).unwrap();
        std::os::unix::fs::symlink(&outside, &generations).unwrap();

        let staged = stage(&archive, "0.1.0", None).unwrap();
        let refused = placed(&staged, &what.state_root)
            .expect_err("a restore wrote through a directory link");
        assert!(refused.to_string().contains("link"), "{refused}");
        assert!(
            theirs.exists(),
            "the sweep deleted a file outside the state root"
        );
        assert_eq!(
            std::fs::read_dir(&outside).unwrap().count(),
            1,
            "something was written outside the state root"
        );
        std::fs::remove_file(&generations).unwrap();

        // The temporary's name held by a link to a file outside.
        let target = dir.path().join("target-file");
        std::fs::write(&target, "not ours").unwrap();
        std::fs::create_dir_all(what.state_root.join("generations/1")).unwrap();
        std::os::unix::fs::symlink(
            &target,
            what.state_root.join("generations/1/server.restoring"),
        )
        .unwrap();

        let staged = stage(&archive, "0.1.0", None).unwrap();
        placed(&staged, &what.state_root).unwrap();
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "not ours",
            "the restore wrote through the planted temporary"
        );
    }

    /// A failed backup leaves the archive it was replacing, because the final name
    /// is written by a rename at the end. Found by review: the final name was
    /// truncated first, so a failure destroyed the previous archive.
    #[test]
    fn a_failed_backup_leaves_the_previous_archive() {
        let (dir, mut what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        let before = std::fs::read(&archive).unwrap();

        // Secrets with no passphrase is a refusal partway through the write.
        std::fs::create_dir_all(what.state_root.join("secrets")).unwrap();
        std::fs::write(what.state_root.join("secrets/key"), "a key").unwrap();
        what.passphrase = None;
        write(&what, &archive).expect_err("secrets with no passphrase");

        assert_eq!(
            std::fs::read(&archive).unwrap(),
            before,
            "the failed backup destroyed the previous archive"
        );
        assert!(
            !archive.with_extension("partial").exists()
                || std::fs::read(&archive).unwrap() == before,
            "the archive itself changed"
        );
    }

    /// Two archives with the same revision and second are still two archives.
    ///
    /// An account change does not move the configuration revision, so the fingerprint
    /// hashes the whole manifest rather than the revision and the clock. Found by
    /// review.
    #[test]
    fn two_archives_in_one_second_have_two_fingerprints() {
        let (_dir, what) = a_server();
        let manifest = Manifest {
            version: what.version.clone(),
            revision: 3,
            created: 1_000,
            encryption: None,
            entries: vec![],
        };
        let other = Manifest {
            entries: vec![Entry {
                path: PathBuf::from("auth.sqlite"),
                bytes: 1,
                blake3: String::from("different"),
                encrypted: false,
            }],
            ..manifest.clone()
        };
        assert_ne!(fingerprint(&manifest), fingerprint(&other));
    }

    /// With a passphrase, what proves an identity is encrypted in the archive too.
    /// The storage layout marks that database as a secret.
    #[test]
    fn the_credentials_are_encrypted_when_there_is_a_passphrase() {
        let (dir, what) = a_server();
        let store = crate::AuthStore::open(&what.state_root).unwrap();
        store
            .create_account(
                "alice",
                tadoru_core::Role::Admin,
                None,
                Some(crate::auth::tests::verifier()),
                &crate::Actor::nobody("test"),
                100,
            )
            .unwrap();
        drop(store);

        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        let entry = backed
            .manifest
            .entries
            .iter()
            .find(|entry| entry.path == Path::new(crate::auth::FILE))
            .expect("the credentials are in the archive");
        assert!(entry.encrypted, "the credentials are in the clear");

        // Not readable in the archive, and readable again after a restore.
        let unpacked = tempfile::tempdir().unwrap();
        let file = std::fs::File::open(&archive).unwrap();
        tar::Archive::new(flate2::read::GzDecoder::new(file))
            .unpack(unpacked.path())
            .unwrap();
        let sealed = std::fs::read(unpacked.path().join("state").join(crate::auth::FILE)).unwrap();
        assert!(
            !String::from_utf8_lossy(&sealed).contains("a-verifier-nobody-should-read"),
            "the verifier is in the archive in the clear"
        );

        std::fs::remove_file(what.state_root.join(crate::auth::FILE)).unwrap();
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        placed(&staged, &what.state_root).unwrap();
        let store = crate::AuthStore::open(&what.state_root).unwrap();
        let restored = store.account_named("alice").unwrap().expect("the account");
        assert!(restored.can_log_in());
    }

    /// Without a passphrase the credentials still travel, because a backup nobody can
    /// take is a backup nobody has. The archive then holds verifiers, which are
    /// hashes rather than passwords.
    #[test]
    fn the_credentials_travel_without_a_passphrase() {
        let (dir, mut what) = a_server();
        drop(crate::AuthStore::open(&what.state_root).unwrap());
        std::fs::remove_dir_all(what.state_root.join("secrets")).unwrap();
        what.passphrase = None;

        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        let entry = backed
            .manifest
            .entries
            .iter()
            .find(|entry| entry.path == Path::new(crate::auth::FILE))
            .expect("the credentials are in the archive");
        assert!(!entry.encrypted);
        assert!(backed.manifest.encryption.is_none());
    }

    /// A backup holds the lock of the prune while it copies: it waits for a prune that holds the
    /// lock, a prune that tries it after the copy of the databases gets nothing, and the lock is
    /// free once the backup is done (ADR-151). Review found a test that passed with a hold let go
    /// at once.
    #[test]
    fn a_backup_holds_the_lock_of_the_prune_while_it_copies() {
        let (dir, mut what) = a_server();
        what.carry = Carry::These(Vec::new());
        let archive = dir.path().join("backup.tar.gz");
        let prune = crate::prune_lock::PruneLock::try_take(&what.state_root)
            .unwrap()
            .expect("free");
        let (sender, receiver) = std::sync::mpsc::channel();
        let backing = {
            let what = what.clone();
            let archive = archive.clone();
            std::thread::spawn(move || {
                let root = what.state_root.clone();
                let (seen, told) = std::sync::mpsc::channel();
                AFTER_DATABASES.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        let busy = crate::prune_lock::PruneLock::try_take(&root)
                            .unwrap()
                            .is_none();
                        seen.send(busy).unwrap();
                    }));
                });
                let backed = write(&what, &archive);
                sender.send(()).unwrap();
                (backed, told.try_recv().ok())
            })
        };
        // A backup of this root takes well under a second, so two seconds of no answer is a
        // backup that waits.
        assert!(
            receiver
                .recv_timeout(std::time::Duration::from_secs(2))
                .is_err(),
            "the backup did not wait for the prune"
        );
        drop(prune);
        receiver
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the backup ran once the prune let the lock go");
        let (backed, busy) = backing.join().unwrap();
        backed.unwrap();
        assert_eq!(
            busy,
            Some(true),
            "the prune took the lock while the backup copied"
        );
        assert!(
            crate::prune_lock::PruneLock::try_take(&what.state_root)
                .unwrap()
                .is_some()
        );
    }

    /// Beside a running server, a backup refuses where the lock file is missing, because the
    /// server made it at its start. With the lock of the state root no prune runs, so a missing
    /// file needs no hold.
    #[test]
    fn a_missing_lock_of_the_prune_is_refused_beside_a_server_alone() {
        let (dir, mut what) = a_server();
        std::fs::remove_file(what.state_root.join(crate::prune_lock::FILE)).unwrap();
        write(&what, &dir.path().join("offline.tar.gz")).unwrap();
        what.carry = Carry::These(Vec::new());
        let refused = write(&what, &dir.path().join("online.tar.gz")).expect_err("missing");
        assert!(refused.to_string().contains("is missing"), "{refused}");
        assert!(!what.state_root.join(crate::prune_lock::FILE).exists());
    }

    /// No archive is written into the state root, where its rename could take the name of a lock
    /// that a process holds, and no archive unpacks a lock of the node, at any spelling of its
    /// name. Review found both ways to replace `prune.lock` (ADR-151).
    #[test]
    fn no_archive_replaces_a_lock_of_the_node() {
        let (dir, what) = a_server();
        let lock = what.state_root.join(crate::prune_lock::FILE);
        let inode =
            |path: &Path| std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(path).unwrap());
        let before = inode(&lock);
        for inside in [
            lock.clone(),
            what.state_root.join("generations/backup.tar.gz"),
        ] {
            let refused = write(&what, &inside).expect_err("inside the state root");
            assert!(
                refused.to_string().contains("in the state root"),
                "{refused}"
            );
        }
        assert_eq!(inode(&lock), before);

        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        for name in [
            "prune.lock",
            "./prune.lock",
            "Prune.Lock",
            "OWNER.SQLITE",
            "auth.lock/x",
            "owner.sqlite",
            "auth.lock",
            "./auth.lock",
            "auth.gate",
        ] {
            let mut manifest = backed.manifest.clone();
            let mut planted = manifest.entries[0].clone();
            planted.path = PathBuf::from(name);
            manifest.entries.push(planted);
            let crafted = dir.path().join("crafted.tar.gz");
            rewrite_with(&archive, &crafted, &manifest);
            let error =
                stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err("a lock of the node");
            // A spelling with `.` is refused for its `.`, before the name is read (A-003).
            let said = match name.starts_with("./") {
                true => "names `.`",
                false => "lock of the node",
            };
            assert!(error.to_string().contains(said), "{name}: {error}");
        }
    }
}
