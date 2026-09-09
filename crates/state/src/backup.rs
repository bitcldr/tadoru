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
    /// Where it goes, relative to the state root or the config root.
    pub path: PathBuf,
    /// Which root it belongs to.
    pub root: Root,
    pub bytes: u64,
    /// The checksum of what is **in the archive**, so a reader can check the
    /// archive without a key.
    pub blake3: String,
    pub encrypted: bool,
}

/// Which root a file in the archive belongs to.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Root {
    Config,
    State,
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
}

/// What to put in the archive.
#[derive(Debug, Clone)]
pub struct What {
    /// The config root, whose files are the configuration itself.
    pub config_root: PathBuf,
    /// The state root, holding the generations and the databases.
    pub state_root: PathBuf,
    /// Include the query log. Off by default: it is the one an operator sometimes
    /// wants and never needs.
    pub telemetry: bool,
    /// The passphrase for the secrets, when there are any to encrypt.
    pub passphrase: Option<ariadne_core::Secret>,
    /// The revision that was running, for the manifest.
    pub revision: u64,
    /// The version writing it.
    pub version: String,
}

/// The databases worth keeping, and whether one is optional.
///
/// The cache snapshot, the compiled blocklists, the signed zone output and the
/// secondary zone data are all left out, because the server rebuilds them.
/// The one file in the config root an archive never carries.
///
/// It says where everything lives, it is root-owned, and it is read to find the
/// roots before anything else runs (`00-project/05-storage-layout.md`).
const BOOTSTRAP: &str = "bootstrap.toml";

/// The directories whose files are encrypted in the archive.
///
/// Everything the storage layout marks with an `S`, except `auth.sqlite`, which is
/// a database of verifiers rather than of keys and which goes in as a database. The
/// setup token is not here because it is not in the archive at all.
const SECRET_DIRECTORIES: &[&str] = &["secrets", "pki", "cluster"];

const DATABASES: &[(&str, bool)] = &[
    (crate::control::FILE, true),
    (crate::auth::FILE, true),
    (crate::leases::FILE, true),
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
    let mut files: Vec<(PathBuf, Root, PathBuf)> = Vec::new();

    // The databases first, each through SQLite rather than through a file copy.
    for (name, always) in DATABASES {
        let source = what.state_root.join(name);
        if !source.exists() || (!*always && !what.telemetry) {
            continue;
        }
        let copy = staging.path().join(name);
        online_backup(&source, &copy)?;
        files.push((PathBuf::from(name), Root::State, copy));
    }

    // The generation store, which is what the server runs, and the pointer to the
    // one that is current. Copied into the staging directory first, and the checksum
    // taken from the copy: a file read twice, once to hash it and once to archive
    // it, is a file somebody can edit in between, and the archive would then fail
    // its own manifest. The owner lock holds this server still and not a person with
    // an editor (ADR-014). Found by review.
    let generations = what.state_root.join("generations");
    if generations.exists() {
        for (relative, full) in walk(&generations, &what.state_root)? {
            let copy = copy_into(staging.path().join("state"), &relative, &full)?;
            files.push((relative, Root::State, copy));
        }
    }
    // What the operator reads and edits. The generation is the truth and this is a
    // copy of it, and a restore that put back only the generation would leave
    // somebody looking at the configuration of the machine that died.
    for (relative, full) in walk(&what.config_root, &what.config_root)? {
        // `bootstrap.toml` says where everything lives. It is root-owned and outside
        // the generation model, so an archive that carried it could move the roots of
        // the machine it is restored onto. Found by review.
        if relative == Path::new(BOOTSTRAP) {
            continue;
        }
        let copy = copy_into(staging.path().join("config"), &relative, &full)?;
        files.push((relative, Root::Config, copy));
    }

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
        let salt = ariadne_core::Secret::generate(16);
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
            files.push((relative, Root::State, sealed));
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
        && let Some((_, _, staged_auth)) = files
            .iter()
            .find(|(relative, _, _)| relative == Path::new(crate::auth::FILE))
            .cloned()
    {
        let salt = encryption
            .as_ref()
            .map(|encryption| encryption.salt.clone())
            .unwrap_or_else(|| ariadne_core::Secret::generate(16).expose().to_string());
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
                entry.2 = sealed.clone();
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
    for (relative, root, full) in &files {
        let bytes = std::fs::metadata(full)
            .map_err(|error| StoreError::failed("measuring a file for the backup", &error))?
            .len();
        entries.push(Entry {
            path: relative.clone(),
            root: *root,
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

    let file = std::fs::File::create(archive)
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

    for (relative, root, full) in &files {
        let inside = inside(*root, relative);
        writing
            .append_path_with_name(full, &inside)
            .map_err(|error| StoreError::failed("adding a file to the archive", &error))?;
    }
    writing
        .into_inner()
        .and_then(flate2::write::GzEncoder::finish)
        .map_err(|error| StoreError::failed("finishing the archive", &error))?;

    Ok(Backed {
        archive: archive.to_path_buf(),
        manifest,
    })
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
fn inside(root: Root, relative: &Path) -> PathBuf {
    match root {
        Root::Config => Path::new("config").join(relative),
        Root::State => Path::new("state").join(relative),
    }
}

/// Read the manifest without unpacking anything else.
pub fn manifest_of(archive: &Path) -> Result<Manifest, StoreError> {
    let file = std::fs::File::open(archive)
        .map_err(|error| StoreError::failed("opening the archive", &error))?;
    let mut reading = tar::Archive::new(flate2::read::GzDecoder::new(file));
    let entries = reading
        .entries()
        .map_err(|error| StoreError::failed("reading the archive", &error))?;
    for entry in entries {
        let mut entry = entry.map_err(|error| StoreError::failed("reading the archive", &error))?;
        let path = entry
            .path()
            .map_err(|error| StoreError::failed("reading a name in the archive", &error))?
            .to_path_buf();
        if path == Path::new(MANIFEST) {
            let mut text = Vec::new();
            entry
                .read_to_end(&mut text)
                .map_err(|error| StoreError::failed("reading the manifest", &error))?;
            return serde_json::from_slice(&text)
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
    passphrase: Option<&ariadne_core::Secret>,
) -> Result<Staged, StoreError> {
    let manifest = manifest_of(archive)?;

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
    let mut reading = tar::Archive::new(flate2::read::GzDecoder::new(file));
    reading
        .unpack(directory.path())
        .map_err(|error| StoreError::failed("unpacking the archive", &error))?;

    // Every path in the manifest, checked before it is joined onto anything. A
    // manifest is a file somebody can write, and `../../etc/thing` joined onto the
    // state root writes outside it. The archive's own entries go through `tar`, which
    // checks its own names; this is the second mapping, which does not. Found by
    // review, and it was the worst defect in this file.
    let mut seen = std::collections::BTreeSet::new();
    for entry in &manifest.entries {
        check_path(&entry.path)?;
        if !seen.insert((entry.root, entry.path.clone())) {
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
        let staged = directory.path().join(inside(entry.root, &entry.path));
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
pub fn put_in_place(
    staged: &Staged,
    config_root: &Path,
    state_root: &Path,
) -> Result<Vec<PathBuf>, StoreError> {
    // What the archive does not carry goes, inside the directories the archive owns.
    // A restore replaces: leaving a file the archive knows nothing about is a
    // configuration that is part one server and part another, which is a third that
    // nobody chose. Found by review.
    //
    // `owner.sqlite` is left alone, because it is the lock this restore is holding,
    // and so is anything the server rebuilds for itself.
    let carried: std::collections::BTreeSet<PathBuf> = staged
        .manifest
        .entries
        .iter()
        .map(|entry| match entry.root {
            Root::Config => config_root.join(&entry.path),
            Root::State => state_root.join(&entry.path),
        })
        .collect();
    // The secret directories are owned only when the archive carried them **and**
    // they could be opened. A restore that carries no key must not delete the only
    // copy of one, and a restore that carries a key it cannot open must not either.
    // Found by review: a restore from another machine left that machine's old keys
    // in place beside the new configuration.
    let carries_secrets = |directory: &str| {
        staged.manifest.entries.iter().any(|entry| {
            entry.root == Root::State
                && entry.path.starts_with(directory)
                && !staged.sealed.contains(&entry.path)
        })
    };
    let mut owned_directories = vec![config_root.to_path_buf(), state_root.join("generations")];
    for directory in SECRET_DIRECTORIES {
        if carries_secrets(directory) {
            owned_directories.push(state_root.join(directory));
        }
    }

    for owned in owned_directories {
        if !owned.exists() {
            continue;
        }
        for (_, path) in walk(&owned, &owned)? {
            if carried.contains(&path) {
                continue;
            }
            std::fs::remove_file(&path).map_err(|error| {
                StoreError::failed("removing a file the archive does not carry", &error)
            })?;
        }
    }

    let mut written = Vec::new();
    for entry in &staged.manifest.entries {
        // A secret nobody could open stays in the archive rather than being written
        // back as ciphertext, which would look like a key and not be one.
        if staged.sealed.contains(&entry.path) {
            continue;
        }
        let from = staged
            .directory
            .path()
            .join(inside(entry.root, &entry.path));
        let root = match entry.root {
            Root::Config => config_root,
            Root::State => state_root,
        };
        let to = root.join(&entry.path);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                StoreError::failed("making a directory for a restored file", &error)
            })?;
        }

        // A database's write-ahead log and its shared-memory file belong to the
        // database that was there. Leaving them beside a restored file lets the next
        // open replay pages from another database, or refuse to open at all. Found
        // by review.
        if to
            .extension()
            .is_some_and(|extension| extension == "sqlite")
        {
            for beside in ["-wal", "-shm"] {
                let mut name = to.clone().into_os_string();
                name.push(beside);
                let _ = std::fs::remove_file(PathBuf::from(name));
            }
        }

        // Copied to a name beside the target and renamed onto it, so a reader never
        // sees half a file and a failure leaves the old one. Both the file and the
        // directory are flushed, or a restore that is followed by a power cut leaves
        // a name with nothing behind it.
        let temporary = to.with_extension("restoring");
        std::fs::copy(&from, &temporary)
            .map_err(|error| StoreError::failed("copying a restored file", &error))?;
        flush(&temporary)?;
        std::fs::rename(&temporary, &to)
            .map_err(|error| StoreError::failed("putting a restored file in place", &error))?;
        if let Some(parent) = to.parent() {
            flush(parent)?;
        }

        // A restored secret is readable by its owner and by nobody else, whatever the
        // archive said about it.
        #[cfg(unix)]
        if entry.encrypted {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600))
                .map_err(|error| StoreError::failed("setting the mode of a secret", &error))?;
        }
        written.push(entry.path.clone());
    }
    Ok(written)
}

/// The files a restore would replace, for saying so before it does.
///
/// A restore replaces rather than merges, so an operator has to be told what is
/// about to go.
pub fn would_replace(staged: &Staged, config_root: &Path, state_root: &Path) -> Vec<PathBuf> {
    staged
        .manifest
        .entries
        .iter()
        .filter(|entry| !staged.sealed.contains(&entry.path))
        .map(|entry| match entry.root {
            Root::Config => config_root.join(&entry.path),
            Root::State => state_root.join(&entry.path),
        })
        .filter(|path| path.exists())
        .collect()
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
    let mut found = Vec::new();
    let mut waiting = vec![directory.to_path_buf()];
    while let Some(next) = waiting.pop() {
        let entries = std::fs::read_dir(&next)
            .map_err(|error| StoreError::failed("reading a directory to back it up", &error))?;
        for entry in entries {
            let entry =
                entry.map_err(|error| StoreError::failed("reading a directory entry", &error))?;
            let path = entry.path();
            if path.is_dir() {
                waiting.push(path);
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
fn derive(passphrase: &ariadne_core::Secret, salt: &str) -> Result<[u8; 32], StoreError> {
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

    /// A state root with a database, a generation, a configuration file and a
    /// secret in it.
    fn a_server() -> (tempfile::TempDir, What) {
        let dir = tempfile::tempdir().unwrap();
        let config_root = dir.path().join("config");
        let state_root = dir.path().join("state");
        std::fs::create_dir_all(&config_root).unwrap();
        std::fs::create_dir_all(state_root.join("generations/1")).unwrap();
        std::fs::create_dir_all(state_root.join("secrets/dnssec")).unwrap();

        std::fs::write(config_root.join("server.toml"), "max_retries = 4\n").unwrap();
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
            config_root,
            state_root,
            telemetry: false,
            passphrase: Some(ariadne_core::Secret::new("a long enough passphrase")),
            revision: 1,
            version: String::from("0.1.0"),
        };
        (dir, what)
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
        assert!(names.iter().any(|name| name == "server.toml"), "{names:?}");
        assert!(
            names.iter().any(|name| name.contains("generations")),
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

        // Now wipe both roots and restore.
        std::fs::remove_dir_all(&what.config_root).unwrap();
        std::fs::remove_dir_all(&what.state_root).unwrap();
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        assert!(staged.sealed.is_empty(), "the secret could not be opened");
        let written = put_in_place(&staged, &what.config_root, &what.state_root).unwrap();
        assert_eq!(written.len(), backed.manifest.entries.len());

        assert_eq!(
            std::fs::read_to_string(what.config_root.join("server.toml")).unwrap(),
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
        std::fs::remove_dir_all(&what.config_root).unwrap();
        std::fs::remove_dir_all(&what.state_root).unwrap();

        let staged = stage(&archive, "0.1.0", None).unwrap();
        assert_eq!(staged.sealed.len(), 1, "{:?}", staged.sealed);
        put_in_place(&staged, &what.config_root, &what.state_root).unwrap();

        assert!(what.config_root.join("server.toml").exists());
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
            Some(&ariadne_core::Secret::new("not the passphrase")),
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
        put_in_place(&staged, &what.config_root, &what.state_root).unwrap();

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

        let inside_first = inside(Root::State, &manifest.entries[first].path);
        let inside_second = inside(Root::State, &manifest.entries[second].path);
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

        // Something the archive knows nothing about, in each directory a restore
        // owns.
        std::fs::write(what.config_root.join("blocking.toml"), "# later\n").unwrap();
        std::fs::write(
            what.state_root.join("generations/1/blocking.toml"),
            "# later\n",
        )
        .unwrap();

        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        put_in_place(&staged, &what.config_root, &what.state_root).unwrap();

        assert!(
            !what.config_root.join("blocking.toml").exists(),
            "a restore left a file the archive does not carry"
        );
        assert!(!what.state_root.join("generations/1/blocking.toml").exists());
        assert!(what.config_root.join("server.toml").exists());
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
        put_in_place(&staged, &what.config_root, &what.state_root).unwrap();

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
        put_in_place(&staged, &what.config_root, &what.state_root).unwrap();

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

    /// With a passphrase, what proves an identity is encrypted in the archive too.
    /// The storage layout marks that database as a secret.
    #[test]
    fn the_credentials_are_encrypted_when_there_is_a_passphrase() {
        let (dir, what) = a_server();
        let store = crate::AuthStore::open(&what.state_root).unwrap();
        store
            .put_credential(
                "alice",
                "$argon2id$a-verifier-nobody-should-read",
                None,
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
        put_in_place(&staged, &what.config_root, &what.state_root).unwrap();
        let store = crate::AuthStore::open(&what.state_root).unwrap();
        assert!(store.credential("alice").unwrap().is_some());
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
