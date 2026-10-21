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

/// Whether this path is one of the SQLite databases.
fn is_database(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension == "sqlite")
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

/// Write one archive.
///
/// The order is the whole design. Each database goes through SQLite's backup
/// interface into a temporary file, which produces a consistent copy of a live
/// database; the generation directory and the configuration files are copied as
/// they are, with the caller holding the write path still.
pub fn write(what: &What, archive: &Path) -> Result<Backed, StoreError> {
    let staging = tempfile::tempdir()
        .map_err(|error| StoreError::failed("making a place to stage the backup", &error))?;

    let mut entries = Vec::new();
    let mut files: Vec<(PathBuf, PathBuf)> = Vec::new();
    // The revisions this archive holds, which is not always the ones the caller named.
    let mut carried: Vec<u64> = Vec::new();

    // The databases first, each through SQLite rather than through a file copy.
    for (name, always) in DATABASES {
        let source = what.state_root.join(name);
        if !source.exists() || (!*always && !what.telemetry) {
            continue;
        }
        let copy = staging.path().join(name);
        online_backup(&source, &copy)?;
        files.push((PathBuf::from(name), copy));
    }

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
    let mut encryption = if !secret_roots.is_empty() {
        let Some(passphrase) = what.passphrase.as_ref() else {
            return Err(StoreError::failed(
                "encrypting the secrets",
                &Message(String::from(
                    "this state root holds secrets and no passphrase was given. An \
                     archive with keys in the clear is a way to lose them by ordinary \
                     carelessness",
                )),
            ));
        };
        let salt = tadoru_core::Secret::generate(16);
        let key = derive(passphrase, salt.expose())?;
        let mut found = Vec::new();
        for root in &secret_roots {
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
            seal(&full, &sealed, &key, &relative)?;
            files.push((relative, sealed));
        }
        Some(Encryption {
            cipher: String::from(CIPHER),
            salt: salt.expose().to_string(),
        })
    } else {
        None
    };

    // What proves an identity, encrypted when there is a passphrase to encrypt it
    // with. The storage layout marks `auth.sqlite` as a secret, and what it holds is
    // verifiers and token hashes rather than keys, so an archive without a passphrase
    // still carries it: a backup nobody can take is a backup nobody has. Found by
    // review, which was right that the layout and this file disagreed.
    if let Some(passphrase) = what.passphrase.as_ref()
        && let Some((_, staged_auth)) = files
            .iter()
            .find(|(relative, _)| relative == Path::new(crate::auth::FILE))
            .cloned()
    {
        let salt = encryption
            .as_ref()
            .map(|encryption| encryption.salt.clone())
            .unwrap_or_else(|| tadoru_core::Secret::generate(16).expose().to_string());
        let key = derive(passphrase, &salt)?;
        let sealed = staging.path().join("sealed").join(crate::auth::FILE);
        if let Some(parent) = sealed.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                StoreError::failed("making a place for the credentials", &error)
            })?;
        }
        seal(&staged_auth, &sealed, &key, Path::new(crate::auth::FILE))?;
        for entry in &mut files {
            if entry.0 == Path::new(crate::auth::FILE) {
                entry.1 = sealed.clone();
            }
        }
        encryption = Some(Encryption {
            cipher: String::from(CIPHER),
            salt,
        });
        encrypted_auth = true;
    }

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
            encrypted: SECRET_DIRECTORIES
                .iter()
                .any(|directory| relative.starts_with(directory))
                || (encrypted_auth && relative == Path::new(crate::auth::FILE)),
        });
    }

    let manifest = Manifest {
        version: what.version.clone(),
        revision: what.revision,
        created: now_seconds(),
        encryption,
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
    manifest_and_length(archive).map(|(manifest, _)| manifest)
}

/// The same, and how many bytes the manifest took inside the archive.
///
/// The length is measured rather than worked out from the value, because the bytes in the archive
/// are what the unpacking bound has to allow. Writing the value out again gives a different
/// number: whitespace, key order and a float written another way are all free in JSON. Review
/// found the bound reading a re-serialized length.
fn manifest_and_length(archive: &Path) -> Result<(Manifest, u64), StoreError> {
    let file = std::fs::File::open(archive)
        .map_err(|error| StoreError::failed("opening the archive", &error))?;
    let mut reading = tar::Archive::new(flate2::read::GzDecoder::new(file));
    let entries = reading
        .entries()
        .map_err(|error| StoreError::failed("reading the archive", &error))?;
    for entry in entries {
        let entry = entry.map_err(|error| StoreError::failed("reading the archive", &error))?;
        let path = entry
            .path()
            .map_err(|error| StoreError::failed("reading a name in the archive", &error))?
            .to_path_buf();
        if path == Path::new(MANIFEST) {
            // One byte more than the limit, so a manifest that fills it is refused rather than
            // read short and then rejected as broken JSON.
            let mut text = Vec::new();
            entry
                .take(MAX_MANIFEST_BYTES + 1)
                .read_to_end(&mut text)
                .map_err(|error| StoreError::failed("reading the manifest", &error))?;
            if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_MANIFEST_BYTES {
                return Err(StoreError::failed(
                    "reading the manifest",
                    &Message(format!(
                        "it is longer than {MAX_MANIFEST_BYTES} bytes, which is more entries \
                         than a state root has"
                    )),
                ));
            }
            let read = u64::try_from(text.len()).unwrap_or(u64::MAX);
            return serde_json::from_slice(&text)
                .map(|manifest| (manifest, read))
                .map_err(|error| StoreError::failed("reading the manifest", &error));
        }
    }
    Err(StoreError::failed(
        "reading the manifest",
        &Message(format!("{} holds no manifest", archive.display())),
    ))
}

/// What a staged restore holds, before anything is put in place.
#[derive(Debug)]
pub struct Staged {
    /// Where the files were unpacked.
    pub directory: tempfile::TempDir,
    pub manifest: Manifest,
    /// The secrets that were left sealed, because no passphrase was given.
    pub sealed: Vec<PathBuf>,
}

/// Unpack an archive and check every file against the manifest.
///
/// Nothing is put in place here. A damaged archive is refused with the name of the
/// file whose checksum failed, and the caller has changed nothing.
pub fn stage(
    archive: &Path,
    version: &str,
    passphrase: Option<&tadoru_core::Secret>,
) -> Result<Staged, StoreError> {
    let (manifest, manifest_bytes) = manifest_and_length(archive)?;

    // A backup from a newer server is refused, the same way a newer schema is: an
    // older build reading a newer file misreads it without saying so.
    if newer(&manifest.version, version) {
        return Err(StoreError::failed(
            "reading the archive",
            &Message(format!(
                "this archive was written by version {} and this is version {}. An \
                 older build must not restore a newer backup",
                manifest.version, version
            )),
        ));
    }

    let directory = tempfile::tempdir()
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
            let per_entry = u64::try_from(manifest.entries.len()).ok()? * SLACK_PER_ENTRY;
            sum.checked_add(per_entry)?
                .checked_add(manifest_bytes)?
                .checked_add(SLACK_PER_ENTRY)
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
    reading.unpack(directory.path()).map_err(|error| {
        StoreError::failed(
            "unpacking the archive",
            &Message(format!(
                "{error}. An archive unpacks to at most {allowed} bytes here, which is what \
                 its own manifest says it holds"
            )),
        )
    })?;

    // Every path in the manifest, checked before it is joined onto anything. A
    // manifest is a file somebody can write, and `../../etc/thing` joined onto the
    // state root writes outside it. The archive's own entries go through `tar`, which
    // checks its own names; this is the second mapping, which does not. Found by
    // review, and it was the worst defect in this file.
    let mut seen = std::collections::BTreeSet::new();
    for entry in &manifest.entries {
        check_path(&entry.path)?;
        if !seen.insert(entry.path.clone()) {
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
            match (passphrase, manifest.encryption.as_ref()) {
                (Some(passphrase), Some(encryption)) => {
                    let key = derive(passphrase, &encryption.salt)?;
                    open_sealed(&staged, &key, &entry.path)?;
                }
                // No passphrase, so the configuration is restored and the secrets
                // are not. Said plainly rather than discovered later.
                _ => sealed.push(entry.path.clone()),
            }
        }
    }

    Ok(Staged {
        directory,
        manifest,
        sealed,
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
    // The writes go by the path, so only where it still names the root that was swept.
    root.still_at_its_path()?;

    let mut written = Vec::new();
    for entry in &staged.manifest.entries {
        // A secret nobody could open stays in the archive rather than being written
        // back as ciphertext, which would look like a key and not be one.
        if staged.sealed.contains(&entry.path) {
            continue;
        }
        let from = staged.directory.path().join(inside(&entry.path));
        // The destination is built one component at a time, and a component that
        // exists and is a link stops the restore. `create_dir_all` and a plain join
        // follow whatever is already on disk, so a link planted inside a root sent
        // the write outside the root. Found by review, and it was the worst defect
        // in this file's third review.
        let to = assured_within(state_root, &entry.path)?;

        // A database's write-ahead log and its shared-memory file belong to the
        // database that was there. Leaving them beside a restored file lets the next
        // open replay pages from another database, or refuse to open at all. Found
        // by review. A leftover that cannot be removed fails the restore for the
        // same reason: pretending it is gone restores a database that replays
        // another database's pages. Also found by review.
        if is_database(&to) {
            for beside in ["-wal", "-shm"] {
                let mut name = to.clone().into_os_string();
                name.push(beside);
                match std::fs::remove_file(PathBuf::from(name)) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(StoreError::failed(
                            "removing a database's leftover write-ahead log",
                            &error,
                        ));
                    }
                }
            }
        }

        // Copied to a name beside the target and renamed onto it, so a reader never
        // sees half a file and a failure leaves the old one. Both the file and the
        // directory are flushed, or a restore that is followed by a power cut leaves
        // a name with nothing behind it.
        //
        // The temporary is created fresh, never opened if something already holds
        // the name. `fs::copy` follows a link at the destination, so a planted
        // `.restoring` link was a second way to write outside the roots. Whatever
        // holds the name is removed first, which removes a link itself and not what
        // it points at. Found by review.
        let temporary = to.with_extension("restoring");
        match std::fs::remove_file(&temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(StoreError::failed("clearing a leftover temporary", &error));
            }
        }
        {
            let mut opening = std::fs::OpenOptions::new();
            opening.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opening.mode(0o600);
            }
            let mut fresh = opening
                .open(&temporary)
                .map_err(|error| StoreError::failed("creating a restored file", &error))?;
            let mut source = std::fs::File::open(&from)
                .map_err(|error| StoreError::failed("opening a staged file", &error))?;
            std::io::copy(&mut source, &mut fresh)
                .map_err(|error| StoreError::failed("copying a restored file", &error))?;
        }
        flush(&temporary)?;
        std::fs::rename(&temporary, &to)
            .map_err(|error| StoreError::failed("putting a restored file in place", &error))?;
        if let Some(parent) = to.parent() {
            flush(parent)?;
        }

        // The mode the storage layout asks for, whatever the archive or the umask
        // said. A secret and a database are owner-only, and everything else follows
        // the mode this server writes a configuration file with. Without this a
        // restored file took the umask of whoever ran the restore, so a restored
        // `auth.sqlite` could be world-readable while the same file written by the
        // server is not. Found by review.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if entry.encrypted || is_database(&to) {
                crate::open::DATABASE_MODE
            } else {
                RESTORED_FILE_MODE
            };
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(mode)).map_err(
                |error| StoreError::failed("setting the mode of a restored file", &error),
            )?;
        }
        written.push(entry.path.clone());
    }
    Ok(written)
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
        .filter(|entry| !staged.sealed.contains(&entry.path))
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
/// held: the preflight, the sweep and its flushes all go through this handle. A state root swapped
/// for a link after the claim sends nothing of the restore into the link's target, and the
/// restore refuses before its first write ([`PinnedRoot::still_at_its_path`]). The roots are
/// made with no link in them, so a state root that is a link is refused here too. Review found
/// the state root opened again by its path at the sweep, through any link put there since.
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

    /// Whether the path still names the directory that was opened, and no link: the writes of a
    /// restore go by the path, so they go only where it does.
    fn still_at_its_path(&self) -> Result<(), StoreError> {
        let opened = rustix::fs::fstat(&self.handle)
            .map_err(|error| failed_at("reading the state root", &self.path, error))?;
        let now = rustix::fs::statat(
            rustix::fs::CWD,
            &self.path,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|error| failed_at("reading the state root", &self.path, error))?;
        match (opened.st_dev, opened.st_ino) == (now.st_dev, now.st_ino) {
            true => Ok(()),
            false => Err(StoreError::failed(
                "writing the restored files",
                &Message(format!(
                    "{} is no longer the state root that the restore opened, so it writes \
                     nothing there. Run the restore again",
                    self.path.display()
                )),
            )),
        }
    }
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
}

/// The points where a test of the sweep steps in: after a directory is listed, after each
/// removal, which can fail as a crash there would, and after each flush, which it records.
#[cfg(test)]
pub(crate) mod hooks {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    type Listed = Box<dyn FnMut(&Path)>;

    thread_local! {
        pub(crate) static LISTED: RefCell<Option<Listed>> = RefCell::new(None);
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

/// Join a relative path onto a root, one component at a time, refusing links.
///
/// The manifest's paths are already checked for `..` and absolutes, and that is not
/// enough: a component that exists on disk as a link sends the rest of the path
/// wherever the link points, which is how a planted link inside a root turned a
/// restore into a write outside both roots. Each directory is created if missing and
/// refused if it exists as anything but a real directory. The final component is
/// refused if it exists as a link. Found by review.
fn assured_within(root: &Path, relative: &Path) -> Result<PathBuf, StoreError> {
    // The root itself is the operator's path, not the manifest's, so making it whole
    // is not following anybody's link. A restore onto a wiped machine starts from
    // nothing.
    std::fs::create_dir_all(root)
        .map_err(|error| StoreError::failed("making a storage root", &error))?;
    let mut at = root.to_path_buf();
    let components: Vec<_> = relative.components().collect();
    for (position, component) in components.iter().enumerate() {
        at.push(component);
        let found = match at.symlink_metadata() {
            Ok(found) => found,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if position + 1 < components.len() {
                    // The mode the storage layout asks for, rather than the umask of
                    // whoever ran the restore. A secret directory is owner-only.
                    let mut making = std::fs::DirBuilder::new();
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::DirBuilderExt;
                        let secret = SECRET_DIRECTORIES
                            .iter()
                            .any(|name| relative.starts_with(name));
                        making.mode(if secret {
                            SECRET_DIRECTORY_MODE
                        } else {
                            RESTORED_DIRECTORY_MODE
                        });
                    }
                    making.create(&at).map_err(|error| {
                        StoreError::failed("making a directory for a restored file", &error)
                    })?;
                    // And set it, because `mkdir` takes the umask off whatever it was
                    // asked for. A restore is not the place where a mode comes from the
                    // shell that ran it. Found by review.
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let secret = SECRET_DIRECTORIES
                            .iter()
                            .any(|name| relative.starts_with(name));
                        let mode = if secret {
                            SECRET_DIRECTORY_MODE
                        } else {
                            RESTORED_DIRECTORY_MODE
                        };
                        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(mode))
                            .map_err(|error| {
                                StoreError::failed(
                                    "setting the mode of a restored directory",
                                    &error,
                                )
                            })?;
                    }
                }
                continue;
            }
            Err(error) => {
                return Err(StoreError::failed("reading a restore destination", &error));
            }
        };
        if found.file_type().is_symlink() {
            return Err(StoreError::failed(
                "restoring a file",
                &Message(format!(
                    "{} is a link, and a restore does not write through links",
                    at.display()
                )),
            ));
        }
        if position + 1 < components.len() && !found.is_dir() {
            return Err(StoreError::failed(
                "restoring a file",
                &Message(format!(
                    "{} is in the way of a restored directory",
                    at.display()
                )),
            ));
        }
    }
    Ok(at)
}

/// Refuse a path that would write outside the root it is joined onto.
///
/// Relative, no `..`, no root, no prefix, and nothing empty. A manifest is a file an
/// attacker can write, and this is the only thing between it and the filesystem.
/// Found by review.
fn check_path(path: &Path) -> Result<(), StoreError> {
    use std::path::Component;

    if path.as_os_str().is_empty() {
        return Err(StoreError::failed(
            "checking the archive",
            &Message(String::from("the manifest holds an entry with no name")),
        ));
    }
    for part in path.components() {
        match part {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(StoreError::failed(
                    "checking the archive",
                    &Message(format!(
                        "{} is not a path inside the roots, so this archive is not one \
                         to unpack",
                        path.display()
                    )),
                ));
            }
        }
    }
    Ok(())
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
        from,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|error| StoreError::unopenable(from, &error))?;
    let mut destination =
        Connection::open(to).map_err(|error| StoreError::unopenable(to, &error))?;

    let backup = rusqlite::backup::Backup::new(&source, &mut destination)
        .map_err(|error| StoreError::failed("starting a database backup", &error))?;
    backup
        .run_to_completion(64, std::time::Duration::from_millis(10), None)
        .map_err(|error| StoreError::failed("copying a database", &error))?;
    Ok(())
}

/// The checksum of a file, as hexadecimal.
fn checksum(path: &Path) -> Result<String, StoreError> {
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

/// A key from a passphrase, by argon2id with the salt from the manifest.
fn derive(passphrase: &tadoru_core::Secret, salt: &str) -> Result<[u8; 32], StoreError> {
    use argon2::{Algorithm, Argon2, Params, Version};

    let mut key = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::DEFAULT)
        .hash_password_into(passphrase.expose().as_bytes(), salt.as_bytes(), &mut key)
        .map_err(|error| {
            StoreError::failed("deriving the archive key", &Message(error.to_string()))
        })?;
    Ok(key)
}

/// Encrypt one file in place, into `to`.
///
/// The nonce goes in front of the ciphertext, because a reader needs it and it is
/// not a secret. A new one per file, from the operating system's generator.
fn seal(from: &Path, to: &Path, key: &[u8; 32], name: &Path) -> Result<(), StoreError> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use rand::Rng as _;

    let plain = std::fs::read(from)
        .map_err(|error| StoreError::failed("reading a secret to encrypt it", &error))?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; 24];
    rand::rng().fill(&mut nonce[..]);
    let sealed = cipher
        .encrypt(
            &XNonce::from(nonce),
            chacha20poly1305::aead::Payload {
                msg: plain.as_slice(),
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
pub fn mark_unfinished(
    state_root: &Path,
    archive: &Path,
    manifest: &Manifest,
) -> Result<(), StoreError> {
    let path = unfinished_path(state_root);
    let text = format!(
        "{}\nA restore of {} started and did not finish.\nRun the same archive \
         again to finish it. This server will not serve until it is gone.\n",
        fingerprint(manifest),
        archive.display()
    );
    // Written beside the mark and renamed on, so the mark is whole or absent and never
    // half of one. Writing in place truncates a mark that is already there, and a crash
    // in the middle leaves a fingerprint that matches no archive: the retry then reports
    // a different archive and refuses the restore that would have finished. Found by
    // review.
    // Created fresh, for the reason the archive's own temporary is: the name is
    // predictable and a link at it would send the mark somewhere else.
    let partial = path.with_extension("partial");
    match std::fs::remove_file(&partial) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(StoreError::failed("clearing a leftover mark", &error));
        }
    }
    let mut opening = std::fs::OpenOptions::new();
    opening.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opening.mode(crate::open::DATABASE_MODE);
    }
    {
        use std::io::Write;
        let mut fresh = opening
            .open(&partial)
            .map_err(|error| StoreError::failed("marking a restore as started", &error))?;
        fresh
            .write_all(text.as_bytes())
            .map_err(|error| StoreError::failed("marking a restore as started", &error))?;
    }
    flush(&partial)?;
    std::fs::rename(&partial, &path)
        .map_err(|error| StoreError::failed("marking a restore as started", &error))?;
    if let Some(parent) = path.parent() {
        flush(parent)?;
    }
    Ok(())
}

/// Refuse when a mark from a different archive is there.
///
/// Called before a restore replaces anything. Finishing restore A with archive B
/// leaves the files of B and whatever of A that B does not carry, and clears the
/// mark that said so. Found by review.
pub fn mark_allows(state_root: &Path, manifest: &Manifest) -> Result<(), StoreError> {
    let path = unfinished_path(state_root);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(StoreError::failed(
                "reading the mark a restore left",
                &error,
            ));
        }
    };
    let held = text.lines().next().unwrap_or_default().trim();
    if held == fingerprint(manifest) {
        return Ok(());
    }
    Err(StoreError::failed(
        "checking the mark a restore left",
        &Message(format!(
            "a restore of another archive started here and did not finish, so this \
             state root is part one installation and part another. Finish that one \
             first, with the archive it names in {}",
            path.display()
        )),
    ))
}

/// Say that the restore finished.
pub fn mark_finished(state_root: &Path) -> Result<(), StoreError> {
    let path = unfinished_path(state_root);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(StoreError::failed(
                "clearing the mark a restore left",
                &error,
            ));
        }
    }
    if let Some(parent) = path.parent() {
        flush(parent)?;
    }
    Ok(())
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
mod tests {
    use super::*;

    /// [`put_in_place`] over the state root at `state_root`, pinned now, made where it is not
    /// there yet, as the roots of a restore are made before its claim.
    fn placed(staged: &Staged, state_root: &Path) -> Result<Vec<PathBuf>, StoreError> {
        std::fs::create_dir_all(state_root).unwrap();
        put_in_place(staged, &PinnedRoot::open(state_root)?)
    }

    /// A state root with a database, a generation and a secret in it.
    ///
    /// No config root: an archive carries the generation, which is what the server runs,
    /// and a restore writes the config root from it (ADR-013).
    fn a_server() -> (tempfile::TempDir, What) {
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

        let what = What {
            carry: Carry::Everything,
            state_root,
            telemetry: false,
            passphrase: Some(tadoru_core::Secret::new("a long enough passphrase")),
            revision: 1,
            version: String::from("0.1.0"),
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

    /// Write an archive again with a manifest of our own, for the damage test.
    fn rewrite_with(from: &Path, to: &Path, manifest: &Manifest) {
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

        // Whatever the original archive held, under the names it held them under. The
        // manifest is the only thing a crafted archive changes, unless a swap says
        // otherwise.
        for (relative, full) in walk(staged.path(), staged.path()).unwrap() {
            if relative == Path::new(MANIFEST) {
                continue;
            }
            let content = swap
                .iter()
                .find(|(name, _)| *name == relative)
                .map_or_else(|| full.clone(), |(_, from)| staged.path().join(from));
            writing.append_path_with_name(&content, &relative).unwrap();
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

    /// A state root swapped for a link after the claim and the mark sends nothing of the restore
    /// into the link's target: the sweep goes through the handle that was opened, and the restore
    /// writes nothing once the path names another directory (RRC1-001).
    #[cfg(unix)]
    #[test]
    fn a_state_root_swapped_for_a_link_after_the_claim_sweeps_and_writes_nothing_there() {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        std::fs::write(
            what.state_root.join("generations/1/blocking.toml"),
            "# later\n",
        )
        .unwrap();
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        let pinned = PinnedRoot::open(&what.state_root).unwrap();

        let moved = dir.path().join("moved");
        std::fs::rename(&what.state_root, &moved).unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir_all(target.join("generations/1")).unwrap();
        std::fs::write(target.join("generations/1/blocking.toml"), "theirs\n").unwrap();
        std::os::unix::fs::symlink(&target, &what.state_root).unwrap();

        let refused = put_in_place(&staged, &pinned).expect_err("the root moved");
        assert!(
            refused.to_string().contains("no longer the state root"),
            "{refused}"
        );
        assert!(
            target.join("generations/1/blocking.toml").exists(),
            "a file of the target went"
        );
        assert!(
            !target.join("generations/1/server.toml").exists(),
            "the restore wrote there"
        );
        assert!(
            !moved.join("generations/1/blocking.toml").exists(),
            "the opened root was not swept"
        );
        assert!(
            PinnedRoot::open(&what.state_root).is_err(),
            "a state root that is a link was opened"
        );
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

    /// The mark a restore leaves says a restore is under way, clears once, and
    /// clears again without complaining. A start reads it to refuse a state root
    /// that is part one installation and part another.
    #[test]
    fn the_mark_a_restore_leaves_says_it_is_unfinished() {
        let (dir, what) = a_server();

        // A manifest to fingerprint the mark with, from a real archive of this root.
        let first = dir.path().join("first.tar.gz");
        let manifest = write(&what, &first).unwrap().manifest;

        assert!(!unfinished(&what.state_root));
        mark_unfinished(&what.state_root, Path::new("an-archive.tar.gz"), &manifest).unwrap();
        assert!(unfinished(&what.state_root));

        // The archive that left the mark may clear it. Another one may not, because
        // finishing one restore with a different archive leaves a mixture of both.
        mark_allows(&what.state_root, &manifest).unwrap();
        let other = Manifest {
            created: manifest.created + 1,
            ..manifest.clone()
        };
        let refused = mark_allows(&what.state_root, &other).expect_err("another archive");
        assert!(refused.to_string().contains("another archive"), "{refused}");

        // It says what to do, for the person who finds it.
        let text = std::fs::read_to_string(unfinished_path(&what.state_root)).unwrap();
        assert!(text.contains("an-archive.tar.gz"), "{text}");
        assert!(text.contains("again"), "{text}");

        mark_finished(&what.state_root).unwrap();
        assert!(!unfinished(&what.state_root));
        // Clearing what is already gone is not a failure: the restore calls this
        // after a step that may have run before.
        mark_finished(&what.state_root).unwrap();

        // And it never travels in an archive, because it describes this machine's
        // half-finished restore and not the installation being carried.
        mark_unfinished(&what.state_root, Path::new("an-archive.tar.gz"), &manifest).unwrap();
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
}
