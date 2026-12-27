//! The files of ACME under the state root: the account of each directory, each certificate, and
//! `current`, the one that serves.
//!
//! ```text
//! pki/acme/
//!   accounts/<directory-id>/key.pem            the account key, PKCS #8 PEM
//!   accounts/<directory-id>/account.toml       the directory URL, the account URL, its time
//!   accounts/<directory-id>/key.next.pem       the new key of a rotation that did not finish
//!   certificates/<serial>-<digest>/chain.pem   the chain the authority returned, leaf first
//!   certificates/<serial>-<digest>/key.pem     the certificate key, PKCS #8 PEM
//!   certificates/<serial>-<digest>/order.toml  the names, the directory, the order, the ARI state
//!   current                                    the name of the certificate directory that serves
//!   challenges.toml                            the DNS-01 records that may stand in a zone
//! ```
//!
//! Every directory is mode 0700 and every file 0600, because the tree holds keys. A file goes in
//! with `file_io::atomic::write_bytes`. A new certificate writes its whole directory first, and one
//! write of `current` then makes it the one that serves. A crash before that write leaves the old
//! certificate serving.

use std::collections::HashMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tokio_rustls::rustls::pki_types::CertificateDer;
use tokio_rustls::rustls::pki_types::pem::PemObject;

use crate::der::{self, CertificateKey};

/// The mode of every directory of the tree.
const DIRECTORY_MODE: u32 = 0o700;
/// The mode of every file of the tree.
const FILE_MODE: u32 = 0o600;
/// The account key a rotation wrote before it asked the authority, beside `key.pem`.
const NEXT_KEY: &str = "key.next.pem";

/// Why the store refused or failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StoreError {
    /// A file or a directory could not be read or written.
    #[error("{path}: {detail}")]
    Io { path: PathBuf, detail: String },
    /// The chain holds no certificate that reads.
    #[error("the chain holds no certificate")]
    NoCertificate,
    /// The leaf does not read.
    #[error("the leaf does not read: {0}")]
    Leaf(der::DerError),
    /// The certificate at this place of the chain, the leaf as 1, is not one.
    #[error("certificate {place} of the chain does not read as an X.509 certificate")]
    NotACertificate { place: usize },
    /// The leaf was issued for another key than the key of the order.
    #[error("the leaf names another key than the key of the order")]
    OtherKey,
    /// The leaf names other names than the order. The variant holds neither list, so neither its
    /// `Display` nor its `Debug` shows one: the names of the leaf come from the authority, and
    /// those of the order from `order.toml`, a file of the state root.
    #[error("the leaf names other names than the order")]
    OtherNames,
    /// A file of the tree does not hold what the store wrote.
    #[error("{path} does not read: {detail}")]
    Unreadable { path: PathBuf, detail: String },
}

/// Whether `serial` is the name of a certificate directory that this store writes: hexadecimal
/// digits and hyphens.
fn is_serial(serial: &str) -> bool {
    !serial.is_empty()
        && serial
            .bytes()
            .all(|octet| octet.is_ascii_hexdigit() || octet == b'-')
}

/// The most bytes of a `current` that names a certificate: the longest name that a directory can
/// have, and the line feed that [`Store::make_current`] writes after it.
pub const POINTER_BOUND: u64 = 256;

/// The name of the certificate directory that `text`, the content of `current`, names, or `None`
/// where it names none. The one rule of every reader of `current`. A reader takes one byte more
/// than [`POINTER_BOUND`] at most, and this refuses a text of that length.
pub fn pointed(text: &[u8]) -> Option<&str> {
    if text.len() as u64 > POINTER_BOUND {
        return None;
    }
    let serial = std::str::from_utf8(text).ok()?.trim_end_matches('\n');
    is_serial(serial).then_some(serial)
}

/// What `account.toml` holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRecord {
    /// The URL of the directory the account belongs to.
    pub directory: String,
    /// The URL of the account, which every request after the first names as `kid`.
    pub account: String,
    /// When the account was made, in seconds since 1970.
    pub created: i64,
}

/// One line of `challenges.toml`: the record of a DNS-01 challenge that the server added, or is
/// about to add, and has not yet removed for good. The line is written and synced before
/// its command goes, and goes only once the removal settles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeLine {
    /// The name of `acme_names` that the record answers. A line that the end of a restore wrote
    /// from the ledger does not know it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The id of the zone that holds the record.
    pub zone: String,
    /// The owner of the record, after the alias where there is one.
    pub owner: String,
    /// The value of the record.
    pub value: String,
    /// The digest of the placement of the name, which a start compares with the placement then. A
    /// line that the end of a restore wrote has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement: Option<String>,
    /// The id of the command that adds the record.
    pub add: String,
    /// The id of the try of a removal that goes now, once one is chosen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal: Option<String>,
}

/// The digest of the placement of a line: SHA-256 in hex of the name of `acme_names`, the id of
/// the zone and the owner in lower case, each with its length first. A start compares it with the
/// placement then.
pub fn placement_digest(name: &str, zone: &str, owner: &str) -> String {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    for part in [name, zone, &owner.to_ascii_lowercase()] {
        context.update(&(part.len() as u64).to_le_bytes());
        context.update(part.as_bytes());
    }
    context
        .finish()
        .as_ref()
        .iter()
        .map(|octet| format!("{octet:02x}"))
        .collect()
}

/// What `challenges.toml` holds.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengesFile {
    #[serde(default, rename = "challenge")]
    challenges: Vec<ChallengeLine>,
}

/// The account of one directory, as the tree holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAccount {
    /// The account key, PKCS #8 DER.
    pub key: zeroize::Zeroizing<Vec<u8>>,
    /// The record of the account, or `None` where it was lost and only the key is left.
    pub record: Option<AccountRecord>,
}

/// What `order.toml` holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderRecord {
    /// The names of the certificate, in lower case and without a final dot.
    pub names: Vec<String>,
    /// The URL of the directory that issued it.
    pub directory: String,
    /// The URL of the order.
    pub order: String,
    /// What the renewal task learned from the renewal information of the authority (RFC 9773).
    /// `None` until the task first asks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal: Option<Renewal>,
}

/// The renewal information state of a certificate, in `order.toml`. All times are seconds since
/// 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Renewal {
    /// The window the authority suggested, or `None` where it named none: the directory has no
    /// `renewalInfo`, or the last request failed. Without a window, the certificate renews at two
    /// thirds of its lifetime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<Window>,
    /// When the task asks the authority again.
    pub ask_again: i64,
}

/// A renewal window of the authority (RFC 9773 section 4.2), and the moment the task picked in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    pub start: i64,
    pub end: i64,
    /// The moment of the renewal, picked once at random inside the window, so each ask does not
    /// pick again.
    pub renew_at: i64,
}

/// A certificate of the tree: its chain, its key, and what its order asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// The directory name of the certificate, the serial number in lower case hexadecimal.
    pub serial: String,
    /// The chain in PEM, leaf first.
    pub chain: Vec<u8>,
    /// The certificate key, PKCS #8 DER.
    pub key: zeroize::Zeroizing<Vec<u8>>,
    /// What the order asked for.
    pub order: OrderRecord,
    /// The leaf of the chain, read.
    pub leaf: der::Leaf,
}

/// The ACME tree of one node, under `pki/acme/` of the state root, and the adds of DNS-01 records
/// whose tries still run in this process. A clone shares both.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
    /// How many tries of each add id run now. A try runs as a task of its own, which a cancel of
    /// its order does not end, and the sweep leaves the line of such an add alone until it ends.
    running: Arc<Mutex<HashMap<String, usize>>>,
}

/// One try of an add that runs, from [`Store::add_runs`] until it drops.
#[derive(Debug)]
pub struct RunningAdd {
    add: String,
    running: Arc<Mutex<HashMap<String, usize>>>,
}

impl Drop for RunningAdd {
    fn drop(&mut self) {
        let mut running = self
            .running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = running.get_mut(&self.add) {
            *count -= 1;
            if *count == 0 {
                running.remove(&self.add);
            }
        }
    }
}

impl Store {
    /// Make `dir` and every directory between `pki/` and it, each a real directory of mode 0700.
    /// A directory that exists gets mode 0700 too, so a tree made by hand with a wider mode is
    /// narrowed rather than trusted, and a symbolic link anywhere on the way is refused. The parent
    /// of every directory on the way is synced at each call, so a call that made a directory and
    /// then failed to sync its parent leaves the sync to the next call.
    fn make_dir(&self, dir: &Path) -> Result<(), StoreError> {
        let pki = self.root.parent().unwrap_or(&self.root);
        let mut steps: Vec<&Path> = dir
            .ancestors()
            .take_while(|step| step.starts_with(pki))
            .collect();
        steps.reverse();
        // One component at a time, each checked before the next, so nothing is made through a
        // link.
        for step in steps {
            if !real_dir(step)? {
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                std::os::unix::fs::DirBuilderExt::mode(&mut builder, DIRECTORY_MODE);
                builder.create(step).map_err(|error| io(step, &error))?;
            }
            // The entry of a directory is durable only once its parent is synced, and a line of
            // `challenges.toml` must be durable before its add goes. A directory that exists may
            // be one that an earlier call made and failed to sync, so its parent is synced too.
            if let Some(parent) = step.parent() {
                sync_dir(parent)?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(step, std::fs::Permissions::from_mode(DIRECTORY_MODE))
                    .map_err(|error| io(step, &error))?;
            }
        }
        Ok(())
    }

    /// Whether `dir` exists as a real directory with no symbolic link from `pki/` down to it.
    /// `false` where a component is missing, and a refusal where one is a link.
    fn real_tree(&self, dir: &Path) -> Result<bool, StoreError> {
        let pki = self.root.parent().unwrap_or(&self.root);
        let mut steps: Vec<&Path> = dir
            .ancestors()
            .take_while(|step| step.starts_with(pki))
            .collect();
        steps.reverse();
        for step in steps {
            if !real_dir(step)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The tree under `state_root`. Nothing is read or made until a call needs it.
    pub fn new(state_root: &Path) -> Self {
        Self {
            root: state_root.join("pki").join("acme"),
            running: Arc::default(),
        }
    }

    /// Note that a try of the add `add` runs, until the value it gives drops.
    pub fn add_runs(&self, add: &str) -> RunningAdd {
        *self
            .running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(add.to_owned())
            .or_default() += 1;
        RunningAdd {
            add: add.to_owned(),
            running: Arc::clone(&self.running),
        }
    }

    /// Whether a try of the add `add` runs now in this process.
    pub fn add_is_running(&self, add: &str) -> bool {
        self.running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(add)
    }

    /// The directory of the account of `directory`: the host name of the URL and the first 8
    /// hexadecimal digits of the SHA-256 of the whole URL. Staging and production keep separate
    /// accounts, and a change of directory never reuses a key with the wrong authority.
    pub fn account_dir(&self, directory: &str) -> PathBuf {
        let host = directory
            .strip_prefix("https://")
            .unwrap_or(directory)
            .split(['/', ':', '?'])
            .next()
            .unwrap_or_default();
        let host: String = host
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
            .collect();
        let digest = ring::digest::digest(&ring::digest::SHA256, directory.as_bytes());
        let prefix: String = digest.as_ref()[..4]
            .iter()
            .map(|octet| format!("{octet:02x}"))
            .collect();
        self.root.join("accounts").join(format!("{host}-{prefix}"))
    }

    /// The account key of `directory`, PKCS #8 DER, and its record, where the tree holds both. A
    /// key whose record was lost comes back with `None`, and the order finds its account again
    /// with `onlyReturnExisting`.
    pub fn account(&self, directory: &str) -> Result<Option<StoredAccount>, StoreError> {
        let dir = self.account_dir(directory);
        if !self.real_tree(&dir)? {
            return Ok(None);
        }
        let Some(pem) = read_optional(&dir.join("key.pem"))? else {
            return Ok(None);
        };
        let key = pem_decode(&pem, "PRIVATE KEY").ok_or_else(|| StoreError::Unreadable {
            path: dir.join("key.pem"),
            detail: String::from("no PKCS #8 key in PEM"),
        })?;
        let record = match read_optional(&dir.join("account.toml"))? {
            None => None,
            Some(text) => {
                let record: AccountRecord = read_toml(&dir.join("account.toml"), &text)?;
                // The directory id is a short digest, so a record of another URL in the same
                // directory is a collision, and its key belongs to another authority. Each URL as
                // its scheme and host alone, since the record is a file of the state root and
                // either can carry a credential.
                if record.directory != directory {
                    return Err(StoreError::Unreadable {
                        path: dir.join("account.toml"),
                        detail: format!(
                            "names another directory than {}, at {}",
                            tadoru_core::redact::shown(directory),
                            tadoru_core::redact::shown(&record.directory)
                        ),
                    });
                }
                Some(record)
            }
        };
        Ok(Some(StoredAccount {
            key: key.into(),
            record,
        }))
    }

    /// Write the account key of `directory`. The key is written once, at the first order.
    pub fn save_account_key(&self, directory: &str, key: &[u8]) -> Result<(), StoreError> {
        let dir = self.account_dir(directory);
        self.make_dir(&dir)?;
        write(
            &dir.join("key.pem"),
            pem_encode(key, "PRIVATE KEY").as_bytes(),
        )
    }

    /// The key that a rotation of the account key of `directory` wrote before it asked the
    /// authority, PKCS #8 DER, where one is left. A key here means a rotation that did not finish:
    /// the authority may hold this key or the one in `key.pem`.
    pub fn next_account_key(&self, directory: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let dir = self.account_dir(directory);
        if !self.real_tree(&dir)? {
            return Ok(None);
        }
        let path = dir.join(NEXT_KEY);
        let Some(pem) = read_optional(&path)? else {
            return Ok(None);
        };
        pem_decode(&pem, "PRIVATE KEY")
            .map(Some)
            .ok_or_else(|| StoreError::Unreadable {
                path,
                detail: String::from("no PKCS #8 key in PEM"),
            })
    }

    /// Write the next account key of `directory`, before the rotation asks the authority. So a
    /// key the authority takes is on the disk before it holds the account. The directory is
    /// flushed, and a failed flush is an error: a power cut must not lose the entry of a key that
    /// the authority may already hold.
    pub fn save_next_account_key(&self, directory: &str, key: &[u8]) -> Result<(), StoreError> {
        let dir = self.account_dir(directory);
        self.make_dir(&dir)?;
        write(
            &dir.join(NEXT_KEY),
            pem_encode(key, "PRIVATE KEY").as_bytes(),
        )?;
        sync_dir(&dir)
    }

    /// Make the next account key of `directory` the account key: write it to `key.pem`, then
    /// delete `key.next.pem`. A crash between the two leaves both with the same key, and the next
    /// rotation finishes the same way.
    pub fn adopt_next_account_key(&self, directory: &str) -> Result<(), StoreError> {
        let Some(key) = self.next_account_key(directory)? else {
            return Err(StoreError::Unreadable {
                path: self.account_dir(directory).join(NEXT_KEY),
                detail: String::from("missing"),
            });
        };
        self.save_account_key(directory, &key)?;
        // `key.pem` holds the new key on the disk before `key.next.pem` goes, so no power cut
        // leaves the old key alone.
        sync_dir(&self.account_dir(directory))?;
        self.discard_next_account_key(directory)?;
        sync_dir(&self.account_dir(directory))
    }

    /// Delete the next account key of `directory`, after the authority refused it.
    pub fn discard_next_account_key(&self, directory: &str) -> Result<(), StoreError> {
        let dir = self.account_dir(directory);
        if !self.real_tree(&dir)? {
            return Ok(());
        }
        let path = dir.join(NEXT_KEY);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(io(&path, &error)),
        }
    }

    /// The lines of `challenges.toml`, in their order, or none where the file is not there.
    pub fn challenges(&self) -> Result<Vec<ChallengeLine>, StoreError> {
        if !self.real_tree(&self.root)? {
            return Ok(Vec::new());
        }
        let path = self.root.join("challenges.toml");
        let Some(text) = read_optional(&path)? else {
            return Ok(Vec::new());
        };
        Ok(read_toml::<ChallengesFile>(&path, &text)?.challenges)
    }

    /// Write `lines` as the whole of `challenges.toml`, and sync it: the file holds them, all of
    /// them or none, before this returns. The directory is synced too, and a sync that fails is an
    /// error, because an add goes only once its line is durable.
    pub fn write_challenges(&self, lines: &[ChallengeLine]) -> Result<(), StoreError> {
        self.make_dir(&self.root)?;
        let path = self.root.join("challenges.toml");
        let file = ChallengesFile {
            challenges: lines.to_vec(),
        };
        write(&path, toml_text(&path, &file)?.as_bytes())?;
        sync_dir(&self.root)
    }

    /// Add `line` at the end of `challenges.toml`, synced, before the add of its record goes.
    pub fn push_challenge(&self, line: ChallengeLine) -> Result<(), StoreError> {
        let mut lines = self.challenges()?;
        lines.push(line);
        self.write_challenges(&lines)
    }

    /// Write `removal` into the line of the add `add`, synced, before the try of that removal goes,
    /// and say whether the line was there. A line that is not there writes nothing, and no removal
    /// goes for it.
    pub fn set_removal(&self, add: &str, removal: &str) -> Result<bool, StoreError> {
        let mut lines = self.challenges()?;
        let Some(line) = lines.iter_mut().find(|line| line.add == add) else {
            return Ok(false);
        };
        line.removal = Some(removal.to_owned());
        self.write_challenges(&lines)?;
        Ok(true)
    }

    /// Take the line of the add `add` out of `challenges.toml`, synced, once its removal settled
    /// or its add was refused. A line that is not there writes nothing.
    pub fn drop_challenge(&self, add: &str) -> Result<(), StoreError> {
        let mut lines = self.challenges()?;
        let before = lines.len();
        lines.retain(|line| line.add != add);
        if lines.len() == before {
            return Ok(());
        }
        self.write_challenges(&lines)
    }

    /// Write the record of the account of `record.directory`.
    pub fn save_account(&self, record: &AccountRecord) -> Result<(), StoreError> {
        let dir = self.account_dir(&record.directory);
        self.make_dir(&dir)?;
        write(
            &dir.join("account.toml"),
            toml_text(&dir.join("account.toml"), record)?.as_bytes(),
        )
    }

    /// Write the whole directory of a new certificate: its chain, its key and its order. Nothing
    /// serves it until [`Store::make_current`].
    ///
    /// The leaf is checked first. A leaf issued for another key than `key`, or for other names than
    /// `order.names`, is never stored.
    pub fn write_certificate(
        &self,
        chain: &[u8],
        key: &[u8],
        order: &OrderRecord,
    ) -> Result<String, StoreError> {
        let (certificates, read) = checked_chain(chain, key, &order.names)?;
        let chain: String = certificates
            .iter()
            .map(|certificate| pem_encode(certificate.as_ref(), "CERTIFICATE"))
            .collect();
        // The serial number is unique per issuer alone, so the name adds 16 octets of the digest
        // of the whole chain. Two chains never share a directory, so a new one never writes over
        // the files of the one that serves. The same chain written twice writes the same octets.
        let digest = ring::digest::digest(&ring::digest::SHA256, chain.as_bytes());
        let serial: String = read
            .serial
            .iter()
            .chain(&digest.as_ref()[..16])
            .enumerate()
            .map(|(at, octet)| match at == read.serial.len() {
                true => format!("-{octet:02x}"),
                false => format!("{octet:02x}"),
            })
            .collect();
        let dir = self.root.join("certificates").join(&serial);
        self.make_dir(&dir)?;
        write(&dir.join("chain.pem"), chain.as_bytes())?;
        write(
            &dir.join("key.pem"),
            pem_encode(key, "PRIVATE KEY").as_bytes(),
        )?;
        write(
            &dir.join("order.toml"),
            toml_text(&dir.join("order.toml"), order)?.as_bytes(),
        )?;
        Ok(serial)
    }

    /// Make the certificate of `serial` the one that serves, with one write of `current`.
    pub fn make_current(&self, serial: &str) -> Result<(), StoreError> {
        // The pointer goes in only where the certificate reads back as `current` reads it, so a
        // start never meets a pointer at nothing.
        self.read_certificate(serial)?;
        self.make_dir(&self.root)?;
        write(&self.root.join("current"), format!("{serial}\n").as_bytes())
    }

    /// The certificate that serves, where `current` names one.
    pub fn current(&self) -> Result<Option<Stored>, StoreError> {
        if !self.real_tree(&self.root)? {
            return Ok(None);
        }
        let pointer = self.root.join("current");
        let Some(text) = read_pointer(&pointer)? else {
            return Ok(None);
        };
        // The pointer is text of the state root, so a pointer at no certificate is named by its own
        // path, and its text stays out of the error.
        let Some(serial) = pointed(&text) else {
            return Err(StoreError::Unreadable {
                path: pointer,
                detail: String::from("names no certificate"),
            });
        };
        self.read_certificate(serial).map(Some)
    }

    /// The certificate directory `serial`, read whole: a name of hexadecimal digits and hyphens,
    /// a chain with a leaf, a key in PEM, and an order record.
    fn read_certificate(&self, serial: &str) -> Result<Stored, StoreError> {
        let unreadable = |path: PathBuf, detail: &str| StoreError::Unreadable {
            path,
            detail: detail.to_owned(),
        };
        if !is_serial(serial) {
            return Err(unreadable(
                self.root.join("certificates"),
                "asked for a name that is not the name of a certificate",
            ));
        }
        let dir = self.root.join("certificates").join(serial);
        if !self.real_tree(&dir)? {
            return Err(unreadable(dir, "missing"));
        }
        let must = |name: &str| -> Result<String, StoreError> {
            read_optional(&dir.join(name))?.ok_or_else(|| unreadable(dir.join(name), "missing"))
        };
        let chain = must("chain.pem")?.into_bytes();
        let key = pem_decode(&must("key.pem")?, "PRIVATE KEY")
            .ok_or_else(|| unreadable(dir.join("key.pem"), "no PKCS #8 key in PEM"))?;
        let order: OrderRecord = read_toml(&dir.join("order.toml"), &must("order.toml")?)?;
        // The same check as the write, so a directory changed on the disk never serves.
        let (_, leaf) = checked_chain(&chain, &key, &order.names)
            .map_err(|error| unreadable(dir.clone(), &error.to_string()))?;
        Ok(Stored {
            serial: serial.to_owned(),
            chain,
            key: key.into(),
            order,
            leaf,
        })
    }

    /// Write `renewal` into `order.toml` of the certificate `serial`. The rest of the record stays
    /// as it is.
    pub fn save_renewal(&self, serial: &str, renewal: &Renewal) -> Result<(), StoreError> {
        let mut order = self.read_certificate(serial)?.order;
        order.renewal = Some(*renewal);
        let path = self
            .root
            .join("certificates")
            .join(serial)
            .join("order.toml");
        write(&path, toml_text(&path, &order)?.as_bytes())
    }

    /// Delete every certificate directory but `current` and `previous`, the one that served last.
    pub fn prune(&self, current: &str, previous: Option<&str>) -> Result<(), StoreError> {
        let dir = self.root.join("certificates");
        // A link at `certificates`, or above it, would point the deletes below at another
        // directory.
        if !self.real_tree(&dir)? {
            return Ok(());
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(io(&dir, &error)),
        };
        for entry in entries {
            let entry = entry.map_err(|error| io(&dir, &error))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == current || Some(name.as_str()) == previous {
                continue;
            }
            // A real directory alone. A link or a file here is not one this store made.
            if !real_dir(&entry.path())? {
                continue;
            }
            std::fs::remove_dir_all(entry.path()).map_err(|error| io(&entry.path(), &error))?;
        }
        Ok(())
    }
}

/// The certificates of `chain`, and its leaf read, where every block reads as a certificate, the
/// leaf was issued for `key`, and it names `names` and no other name.
fn checked_chain(
    chain: &[u8],
    key: &[u8],
    names: &[String],
) -> Result<(Vec<CertificateDer<'static>>, der::Leaf), StoreError> {
    // Every block reads, or nothing is stored. The chain goes in written again from the
    // blocks that read, so text around them never reaches the listeners.
    let certificates = CertificateDer::pem_slice_iter(chain)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| StoreError::NoCertificate)?;
    let leaf = certificates.first().ok_or(StoreError::NoCertificate)?;
    let read = der::read_leaf(leaf.as_ref()).map_err(StoreError::Leaf)?;
    if let Some(index) = certificates
        .iter()
        .position(|der| !der::is_certificate(der))
    {
        return Err(StoreError::NotACertificate { place: index + 1 });
    }
    let certificate_key = CertificateKey::from_pkcs8(key).map_err(|_| StoreError::OtherKey)?;
    if read.public_key != certificate_key.public_key() {
        return Err(StoreError::OtherKey);
    }
    let mut found: Vec<String> = read
        .dns_names
        .iter()
        .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
        .collect();
    let mut ordered = names.to_vec();
    found.sort();
    found.dedup();
    ordered.sort();
    if found != ordered || read.other_names > 0 {
        return Err(StoreError::OtherNames);
    }
    Ok((certificates, read))
}

fn io(path: &Path, error: &std::io::Error) -> StoreError {
    StoreError::Io {
        path: path.to_path_buf(),
        detail: error.to_string(),
    }
}

/// The text of `path`, or `None` where it does not exist. A symbolic link is refused, because the
/// tree of a secret follows none.
fn read_optional(path: &Path) -> Result<Option<String>, StoreError> {
    read_with(path, |path| std::fs::read_to_string(path))
}

/// The start of `current` at `path`, one byte more than [`POINTER_BOUND`] at most, as
/// [`read_optional`] reads a file.
fn read_pointer(path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
    read_with(path, |path| {
        let mut text = Vec::new();
        let file = std::fs::File::open(path)?;
        file.take(POINTER_BOUND + 1).read_to_end(&mut text)?;
        Ok(text)
    })
}

/// What `read` gives of `path`, or `None` where it does not exist. A symbolic link is refused.
fn read_with<T>(
    path: &Path,
    read: impl FnOnce(&Path) -> std::io::Result<T>,
) -> Result<Option<T>, StoreError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(StoreError::Io {
                path: path.to_path_buf(),
                detail: String::from("is a symbolic link, and the tree of a secret follows none"),
            });
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        _ => {}
    }
    match read(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io(path, &error)),
    }
}

/// Make `dir` and its parents, each with mode 0700.
/// Whether `path` is a real directory: one that exists and is not a symbolic link.
fn real_dir(path: &Path) -> Result<bool, StoreError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(StoreError::Io {
            path: path.to_path_buf(),
            detail: String::from("is a symbolic link, and the tree of a secret follows none"),
        }),
        Ok(metadata) => Ok(metadata.is_dir()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io(path, &error)),
    }
}

/// Flush the entries of `dir` to the disk, and fail where that fails.
fn sync_dir(dir: &Path) -> Result<(), StoreError> {
    std::fs::File::open(dir)
        .and_then(|handle| handle.sync_all())
        .map_err(|error| io(dir, &error))
}

fn write(path: &Path, contents: &[u8]) -> Result<(), StoreError> {
    file_io::atomic::write_bytes(path, contents, FILE_MODE).map_err(|error| StoreError::Io {
        path: path.to_path_buf(),
        detail: error.to_string(),
    })
}

fn toml_text<T: Serialize>(path: &Path, value: &T) -> Result<String, StoreError> {
    toml::to_string(value).map_err(|error| StoreError::Unreadable {
        path: path.to_path_buf(),
        detail: error.to_string(),
    })
}

fn read_toml<T: for<'de> Deserialize<'de>>(path: &Path, text: &str) -> Result<T, StoreError> {
    toml::from_str(text).map_err(|error| StoreError::Unreadable {
        path: path.to_path_buf(),
        detail: file_io::toml_line::unread_at(text, &error),
    })
}

/// `der` as a PEM block of `label`, 64 characters to a line (RFC 7468 section 2).
pub(crate) fn pem_encode(der: &[u8], label: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::with_capacity(der.len() * 4 / 3 + 4);
    for chunk in der.chunks(3) {
        let bits = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for index in 0..4 {
            text.push(match index <= chunk.len() {
                true => char::from(ALPHABET[((bits >> (18 - 6 * index)) & 63) as usize]),
                false => '=',
            });
        }
    }
    let mut pem = format!("-----BEGIN {label}-----\n");
    for line in text.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

/// The DER of the first PEM block of `label` in `text`.
fn pem_decode(text: &str, label: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let body = text.split_once(&begin)?.1.split_once(&end)?.0;
    let mut bits = 0u32;
    let mut count = 0;
    let mut out = Vec::new();
    for octet in body
        .bytes()
        .filter(|octet| !octet.is_ascii_whitespace() && *octet != b'=')
    {
        let value = match octet {
            b'A'..=b'Z' => octet - b'A',
            b'a'..=b'z' => octet - b'a' + 26,
            b'0'..=b'9' => octet - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A file of the store that does not read names its line, and never a value of it, which the
    /// task logs whole. Break: the text of the parser in `detail`.
    #[test]
    fn a_damaged_file_of_the_store_names_its_line_alone() {
        #[derive(Debug, serde::Deserialize)]
        struct Held {
            #[serde(rename = "created")]
            _created: i64,
        }
        let text = "created = \"hunter2\"\n";
        let refused = read_toml::<Held>(Path::new("/var/lib/tadoru/acme/state.toml"), text)
            .unwrap_err()
            .to_string();
        assert!(refused.contains("line 1 does not read"), "{refused}");
        assert!(!refused.contains("hunter2"), "{refused}");
    }

    /// A chain of one certificate for `names`, issued for the key of `pkcs8`, as PEM.
    fn chain_for(pkcs8: &[u8], names: &[&str]) -> Vec<u8> {
        let key = rcgen::KeyPair::try_from(pkcs8).unwrap();
        let params = rcgen::CertificateParams::new(
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        params.self_signed(&key).unwrap().pem().into_bytes()
    }

    fn order(names: &[&str]) -> OrderRecord {
        OrderRecord {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            directory: String::from("https://acme-staging-v02.api.letsencrypt.org/directory"),
            order: String::from("https://ca.test/order/1"),
            renewal: None,
        }
    }

    /// A call that made `pki/` and then failed to sync its parent fails again on a retry while the
    /// parent cannot be synced, though `pki/` now stands, and passes once it can. The parent
    /// refuses a sync here by a mode without read, which lets a directory be made in it.
    #[cfg(unix)]
    #[test]
    fn a_retry_syncs_the_parent_of_a_directory_an_earlier_call_made() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let mode = |bits| std::fs::set_permissions(dir.path(), Permissions::from_mode(bits));
        use std::fs::Permissions;
        mode(0o300).unwrap();
        if std::fs::File::open(dir.path()).is_ok() {
            // A user that the mode does not hold, such as root, cannot see the fault.
            mode(0o700).unwrap();
            return;
        }
        assert!(
            store.write_challenges(&[]).is_err(),
            "the parent of pki/ did not sync"
        );
        assert!(dir.path().join("pki").is_dir(), "the first call made pki/");
        let retry = store.write_challenges(&[]);
        mode(0o700).unwrap();
        assert!(
            retry.is_err(),
            "a retry passed with the parent of pki/ never synced"
        );
        store.write_challenges(&[]).unwrap();
    }

    /// The lines of `challenges.toml` read back in their order, with mode 0600. No file is no line,
    /// and a field this build does not know is a file that does not read.
    #[test]
    fn the_challenges_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        assert_eq!(store.challenges(), Ok(Vec::new()));
        let line = |add: &str, removal: Option<&str>| ChallengeLine {
            name: removal.map(|_| String::from("example.test")),
            zone: String::from("example-test"),
            owner: String::from("_acme-challenge.example.test."),
            value: String::from("JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk"),
            placement: removal.map(|_| String::from("00ff")),
            add: add.to_owned(),
            removal: removal.map(str::to_owned),
        };
        let lines = [line("acme:1", Some("acme:2")), line("acme:3", None)];
        store.write_challenges(&lines).unwrap();
        assert_eq!(store.challenges().unwrap(), lines);
        let path = dir.path().join("pki/acme/challenges.toml");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let written = std::fs::read_to_string(&path).unwrap();
        store.write_challenges(&[]).unwrap();
        assert_eq!(store.challenges(), Ok(Vec::new()));
        std::fs::write(&path, format!("{written}surprise = 1\n")).unwrap();
        assert!(matches!(
            store.challenges(),
            Err(StoreError::Unreadable { .. })
        ));
    }

    /// A line goes in at the end, its removal goes into it, and it comes out alone. A line that is
    /// not there changes nothing.
    #[test]
    fn a_line_goes_in_takes_its_removal_and_comes_out() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let line = |add: &str| ChallengeLine {
            name: Some(String::from("example.test")),
            zone: String::from("example-test"),
            owner: String::from("_acme-challenge.example.test."),
            value: String::from("JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk"),
            placement: Some(String::from("00ff")),
            add: add.to_owned(),
            removal: None,
        };
        store.push_challenge(line("acme:1")).unwrap();
        store.push_challenge(line("acme:2")).unwrap();
        assert!(store.set_removal("acme:2", "acme:3").unwrap());
        assert!(!store.set_removal("acme:9", "acme:10").unwrap(), "no line");
        let mut removing = line("acme:2");
        removing.removal = Some(String::from("acme:3"));
        assert_eq!(
            store.challenges().unwrap(),
            [line("acme:1"), removing.clone()]
        );
        store.drop_challenge("acme:1").unwrap();
        store.drop_challenge("acme:9").unwrap();
        assert_eq!(store.challenges().unwrap(), [removing]);
    }

    /// The renewal state goes into `order.toml` of its certificate and reads back, and the rest of
    /// the record stays. A record without it, as the first write leaves it, reads as `None`.
    #[test]
    fn the_renewal_state_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (_, key) = CertificateKey::generate().unwrap();
        let chain = chain_for(&key, &["dns.example.net"]);
        let serial = store
            .write_certificate(&chain, &key, &order(&["dns.example.net"]))
            .unwrap();
        store.make_current(&serial).unwrap();
        assert_eq!(store.current().unwrap().unwrap().order.renewal, None);
        let renewal = Renewal {
            window: Some(Window {
                start: 1_000,
                end: 2_000,
                renew_at: 1_500,
            }),
            ask_again: 900,
        };
        store.save_renewal(&serial, &renewal).unwrap();
        let current = store.current().unwrap().unwrap();
        assert_eq!(current.order.renewal, Some(renewal));
        assert_eq!(current.order.names, ["dns.example.net"]);
        assert_eq!(current.leaf.dns_names, ["dns.example.net"]);
    }

    /// A certificate goes in whole, `current` names it, and it reads back. The account key and its
    /// record read back as well, under the directory id of their URL.
    #[test]
    fn a_certificate_and_an_account_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        assert_eq!(store.current(), Ok(None));

        let (_, key) = CertificateKey::generate().unwrap();
        let chain = chain_for(&key, &["dns.example.net", "doh.example.net"]);
        let serial = store
            .write_certificate(
                &chain,
                &key,
                &order(&["doh.example.net", "dns.example.net"]),
            )
            .unwrap();
        store.make_current(&serial).unwrap();
        let current = store.current().unwrap().unwrap();
        assert_eq!(current.serial, serial);
        assert_eq!(current.chain, chain);
        assert_eq!(*current.key, key);
        // The `Debug` of a key as plain bytes is this list.
        let bytes = format!("{key:?}");
        assert!(!format!("{current:?}").contains(&bytes));
        assert_eq!(
            current.order,
            order(&["doh.example.net", "dns.example.net"])
        );

        let directory = "https://acme-staging-v02.api.letsencrypt.org/directory";
        let account_dir = store.account_dir(directory);
        assert!(
            account_dir
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("acme-staging-v02.api.letsencrypt.org-"),
            "{}",
            account_dir.display()
        );
        assert_ne!(
            account_dir,
            store.account_dir("https://acme-v02.api.letsencrypt.org/directory")
        );
        assert_eq!(store.account(directory), Ok(None));
        store.save_account_key(directory, &key).unwrap();
        assert!(!format!("{:?}", store.account(directory)).contains(&bytes));
        assert_eq!(
            store.account(directory),
            Ok(Some(StoredAccount {
                key: key.clone().into(),
                record: None
            }))
        );
        let record = AccountRecord {
            directory: directory.to_owned(),
            account: String::from("https://ca.test/acct/1"),
            created: 1_788_532_472,
        };
        store.save_account(&record).unwrap();
        let other = AccountRecord {
            directory: String::from("https://ca.test/other"),
            ..record.clone()
        };
        let collided = store.account_dir(directory).join("account.toml");
        std::fs::write(&collided, toml::to_string(&other).unwrap()).unwrap();
        assert!(
            store.account(directory).is_err(),
            "a record of another URL was used"
        );
        store.save_account(&record).unwrap();
        assert_eq!(
            store.account(directory),
            Ok(Some(StoredAccount {
                key: key.into(),
                record: Some(record)
            }))
        );
    }

    /// Every directory of the tree is 0700 and every file 0600, because it holds keys.
    #[cfg(unix)]
    #[test]
    fn the_tree_holds_the_modes_of_a_secret() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (_, key) = CertificateKey::generate().unwrap();
        let serial = store
            .write_certificate(
                &chain_for(&key, &["dns.example.net"]),
                &key,
                &order(&["dns.example.net"]),
            )
            .unwrap();
        store.make_current(&serial).unwrap();
        store.save_account_key("https://ca.test/dir", &key).unwrap();
        let mut walk = vec![dir.path().join("pki").join("acme")];
        let mut seen = 0;
        while let Some(path) = walk.pop() {
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            if path.is_dir() {
                assert_eq!(mode, DIRECTORY_MODE, "{}", path.display());
                walk.extend(
                    std::fs::read_dir(&path)
                        .unwrap()
                        .map(|entry| entry.unwrap().path()),
                );
            } else {
                assert_eq!(mode, FILE_MODE, "{}", path.display());
                seen += 1;
            }
        }
        assert_eq!(seen, 5, "chain, key, order, current and the account key");
    }

    /// A new certificate written whole, with no write of `current` after it, as a crash leaves it:
    /// the old certificate still serves.
    #[test]
    fn a_crash_before_current_leaves_the_old_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let names = ["dns.example.net"];
        let (_, old_key) = CertificateKey::generate().unwrap();
        let old = store
            .write_certificate(&chain_for(&old_key, &names), &old_key, &order(&names))
            .unwrap();
        store.make_current(&old).unwrap();

        let (_, new_key) = CertificateKey::generate().unwrap();
        let new = store
            .write_certificate(&chain_for(&new_key, &names), &new_key, &order(&names))
            .unwrap();
        assert_ne!(new, old);
        assert_eq!(store.current().unwrap().unwrap().serial, old);

        store.make_current(&new).unwrap();
        store.prune(&new, Some(&old)).unwrap();
        assert_eq!(store.current().unwrap().unwrap().serial, new);
    }

    /// A leaf issued for another key, or for other names, is never stored.
    #[test]
    fn a_leaf_of_another_key_or_other_names_is_never_stored() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (_, key) = CertificateKey::generate().unwrap();
        let (_, other) = CertificateKey::generate().unwrap();
        let names = ["dns.example.net"];
        assert_eq!(
            store.write_certificate(&chain_for(&other, &names), &key, &order(&names)),
            Err(StoreError::OtherKey)
        );
        let other_names = store
            .write_certificate(
                &chain_for(&key, &["dns.example.net", "evil.example.net"]),
                &key,
                &order(&names),
            )
            .unwrap_err();
        assert_eq!(other_names, StoreError::OtherNames);
        // Neither form of the error names a name of the leaf or of the order.
        for shown in [other_names.to_string(), format!("{other_names:?}")] {
            assert!(!shown.contains("example.net"), "{shown}");
        }
        // The ordered name, and an IP address that the order did not name.
        assert!(matches!(
            store.write_certificate(
                &chain_for(&key, &["dns.example.net", "192.0.2.1"]),
                &key,
                &order(&names)
            ),
            Err(StoreError::OtherNames)
        ));
        assert_eq!(
            store.write_certificate(b"not a chain", &key, &order(&names)),
            Err(StoreError::NoCertificate)
        );
        assert!(
            !dir.path().join("pki/acme/certificates").exists(),
            "something was stored"
        );
    }

    /// A tree made by hand with a wide mode is narrowed, and a symbolic link on the way is
    /// refused. `prune` deletes nothing through a link.
    #[cfg(unix)]
    #[test]
    fn the_tree_follows_no_link_and_narrows_a_wide_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let acme = dir.path().join("pki/acme");
        std::fs::create_dir_all(&acme).unwrap();
        std::fs::set_permissions(&acme, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(store.make_current("01-aa").is_err(), "a pointer at nothing");
        let other = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(other.path().join("pki/acme/certificates/gg")).unwrap();
        assert!(
            Store::new(other.path()).make_current("gg").is_err(),
            "a name current cannot read"
        );
        store
            .save_account_key("https://ca.test/dir", b"key")
            .unwrap();
        let mode = std::fs::metadata(&acme).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, DIRECTORY_MODE);

        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::create_dir(elsewhere.path().join("keep")).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), acme.join("certificates")).unwrap();
        let (_, key) = CertificateKey::generate().unwrap();
        let names = ["dns.example.net"];
        assert!(matches!(
            store.write_certificate(&chain_for(&key, &names), &key, &order(&names)),
            Err(StoreError::Io { .. })
        ));
        assert!(matches!(
            store.prune("none", None),
            Err(StoreError::Io { .. })
        ));
        assert!(
            elsewhere.path().join("keep").exists(),
            "prune followed the link"
        );
        let made = std::fs::read_dir(elsewhere.path()).unwrap().count();
        assert_eq!(made, 1, "a directory was made through the link");

        // A link above `certificates`, at `pki/acme` itself.
        let root = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(target.path().join("certificates/old")).unwrap();
        std::fs::create_dir(root.path().join("pki")).unwrap();
        std::os::unix::fs::symlink(target.path(), root.path().join("pki/acme")).unwrap();
        assert!(Store::new(root.path()).prune("new", None).is_err());
        assert!(
            target.path().join("certificates/old").exists(),
            "prune followed pki/acme"
        );
        assert!(
            Store::new(root.path()).current().is_err(),
            "a read followed pki/acme"
        );
    }

    /// The longest pointer that a write can leave names its certificate, and one byte more names
    /// none, whatever the byte. Break: a bound below the longest name of a directory, or none.
    #[test]
    fn a_pointer_has_one_bound() {
        let longest = "a".repeat(255);
        let written = format!("{longest}\n");
        assert_eq!(pointed(written.as_bytes()), Some(longest.as_str()));
        for more in ["\n", "a"] {
            assert_eq!(pointed(format!("{written}{more}").as_bytes()), None);
        }
        let dir = tempfile::tempdir().unwrap();
        let acme = dir.path().join("pki/acme");
        std::fs::create_dir_all(&acme).unwrap();
        std::fs::write(acme.join("current"), "0a\n".repeat(100_000)).unwrap();
        let read = read_pointer(&acme.join("current")).unwrap().unwrap();
        assert_eq!(read.len() as u64, POINTER_BOUND + 1);
    }

    /// A chain with a block that does not read is refused whole, and a stored chain holds the
    /// blocks alone, with nothing around them.
    #[test]
    fn a_chain_is_stored_whole_or_not_at_all() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (_, key) = CertificateKey::generate().unwrap();
        let names = ["dns.example.net"];
        let good = chain_for(&key, &names);
        let mut broken = good.clone();
        broken.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n");
        assert_eq!(
            store.write_certificate(&broken, &key, &order(&names)),
            Err(StoreError::NoCertificate)
        );
        // A block of good base64 that holds no certificate.
        let mut not_der = good.clone();
        not_der.extend_from_slice(
            b"-----BEGIN CERTIFICATE-----\nAAECAwQF\n-----END CERTIFICATE-----\n",
        );
        assert!(matches!(
            store.write_certificate(&not_der, &key, &order(&names)),
            Err(StoreError::NotACertificate { place: 2 })
        ));
        let mut wrapped = b"text before\n".to_vec();
        wrapped.extend_from_slice(&good);
        let serial = store
            .write_certificate(&wrapped, &key, &order(&names))
            .unwrap();
        store.make_current(&serial).unwrap();
        let chain = store.current().unwrap().unwrap().chain;
        assert!(
            chain.starts_with(b"-----BEGIN CERTIFICATE-----"),
            "{}",
            String::from_utf8_lossy(&chain)
        );
    }

    /// PEM goes out in lines of 64 and reads back.
    #[test]
    fn pem_reads_back() {
        for len in [0, 1, 2, 3, 47, 48, 49, 138] {
            let der: Vec<u8> = (0..len).map(|at| (at * 7) as u8).collect();
            let pem = pem_encode(&der, "PRIVATE KEY");
            assert!(pem.lines().all(|line| line.len() <= 64), "{pem}");
            assert_eq!(pem_decode(&pem, "PRIVATE KEY"), Some(der));
        }
    }
}
