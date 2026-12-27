//! The staged password of a PKCS #12 file: a new `tls_pkcs12_password` that one transaction writes
//! beside the password in place, so a new file and its password come into force in one revision,
//! also across a crash.
//!
//! A stage is two files in `secrets/node/`, each with the rules of a secret file:
//!
//! - the value, `.tls_pkcs12_password.staged.<id>`, where `<id>` is the id of the transaction, 32 hex
//!   digits of 16 random bytes that name nothing
//! - the record, `.tls_pkcs12_password.pair`, one line of four fields: `2`, the id of the
//!   transaction, then the id of the command that names the file and the path of the file, each in
//!   hex, so every byte of a path round-trips.
//!
//! The value is written and synced first, then the record, which is the commit of the stage. A
//! record whose value is gone is a promote that renamed the value over the password, and its syncs
//! are finished by the next settle.
//!
//! The settle decides a stage under the lock of the applier, from the facts of
//! `config::command::Transactions`: it promotes the value where its command came into force with
//! its file and the value opens that file, removes it where the command never landed or its file
//! is no longer in force, and keeps it in every other case. Nothing removes the only value that can
//! open the file in force. A settle that acts runs with `prune.lock` held, which its caller takes.

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;
use tadoru_core::{CommandId, NodeSecret, Secret, SecretFault};

use super::files::{Cause, Failed, Files, Found, Held, Leaf, Step, Walk};

/// The name of the value starts with this, and ends with the id of its transaction.
const VALUE_PREFIX: &str = ".tls_pkcs12_password.staged.";
/// The name of the record.
pub(super) const RECORD: &str = ".tls_pkcs12_password.pair";
/// The temporary files of the two writes. Neither is a stage, and a start removes both.
const VALUE_TEMPORARY: &str = ".tls_pkcs12_password.staged.tmp";
const RECORD_TEMPORARY: &str = ".tls_pkcs12_password.pair.tmp";
pub(super) const TEMPORARIES: [&str; 2] = [VALUE_TEMPORARY, RECORD_TEMPORARY];
/// The most bytes of a record: the path of 4,096 bytes and the id of a command, in hex.
const RECORD_LARGEST: u64 = 9_000;
/// The version of the line of a record.
const RECORD_VERSION: &str = "2";

/// The id of one transaction: 16 random bytes from the system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transaction([u8; 16]);

impl Transaction {
    /// A new id.
    pub(crate) fn new() -> Self {
        use rand::Rng as _;
        let mut octets = [0u8; 16];
        rand::rng().fill(&mut octets[..]);
        Self(octets)
    }

    /// The id in 32 lower-case hex digits.
    pub fn hex(self) -> String {
        hex(&self.0)
    }

    fn parse(text: &str) -> Option<Self> {
        let bytes = unhex(text)?;
        bytes.try_into().ok().map(Self)
    }

    pub(super) fn value_name(self) -> String {
        format!("{VALUE_PREFIX}{}", self.hex())
    }
}

/// What the record of a stage holds. No secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub transaction: Transaction,
    /// The command that names the file, whose row decides the stage.
    pub command: CommandId,
    /// The PKCS #12 file of the command.
    pub path: PathBuf,
}

impl Record {
    fn encode(&self) -> Vec<u8> {
        format!(
            "{RECORD_VERSION} {} {} {}\n",
            self.transaction.hex(),
            hex(self.command.as_str().as_bytes()),
            hex(self.path.as_os_str().as_bytes())
        )
        .into_bytes()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
        let mut fields = text.split(' ');
        let (Some(RECORD_VERSION), Some(transaction), Some(command), Some(path), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return None;
        };
        let command = String::from_utf8(unhex(command)?).ok()?;
        let path = PathBuf::from(std::ffi::OsString::from(
            <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(&unhex(path)?),
        ));
        Some(Self {
            transaction: Transaction::parse(transaction)?,
            command: CommandId::new(command)?,
            path,
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || text.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

/// What `secrets/node/` shows of a stage.
#[derive(Debug)]
pub(crate) enum OnDisk {
    /// No record, and no value of a record.
    None,
    /// A record and its value, both readable.
    Stage { record: Record, value: Secret },
    /// A record whose value is gone: a promote renamed it over the password.
    Spent { record: Record },
    /// A value or a record that fails a check, or a directory that does not read. Offered to no
    /// read, and never removed.
    Unreadable(Arc<str>),
}

/// A look at the stage: what it shows, and each value of no record, which the settle removes.
#[derive(Debug)]
pub(crate) struct Looked {
    pub(crate) found: OnDisk,
    pub(crate) leftovers: Vec<String>,
}

impl Looked {
    fn record(&self) -> Option<&Record> {
        match &self.found {
            OnDisk::Stage { record, .. } | OnDisk::Spent { record } => Some(record),
            OnDisk::None | OnDisk::Unreadable(_) => None,
        }
    }
}

/// The words of an unreadable file of a stage.
fn unreadable(name: &str, fault: SecretFault) -> OnDisk {
    let words = match fault {
        SecretFault::TooLarge => String::from("is larger than a record of a stage can be"),
        fault => fault.to_string(),
    };
    OnDisk::Unreadable(Arc::from(format!("secrets/node/{name}: {words}")))
}

impl Files {
    /// Read the stage as a start and a settle read it. A missing directory holds none.
    pub(crate) fn look_stage(&self) -> Looked {
        let none = |found| Looked {
            found,
            leftovers: Vec::new(),
        };
        let walk = match self.walk(Leaf::Node, false) {
            Ok(Found::Missing) => return none(OnDisk::None),
            Ok(Found::Walked(walk)) => walk,
            Err(failed) => {
                return none(OnDisk::Unreadable(Arc::from(format!(
                    "secrets/node: {failed}"
                ))));
            }
        };
        let names = match names_in(walk.leaf.as_fd()) {
            Ok(names) => names,
            Err(errno) => {
                return none(OnDisk::Unreadable(Arc::from(format!(
                    "secrets/node does not list (os error {})",
                    errno.raw_os_error()
                ))));
            }
        };
        // A temporary file of a write of the stage that did not finish goes with the values of no
        // record: it holds a password, and a backup refuses while it is there.
        let mut values: Vec<String> = names
            .iter()
            .filter(|name| is_value_name(name) || TEMPORARIES.contains(&name.as_str()))
            .cloned()
            .collect();
        if !names.iter().any(|name| name == RECORD) {
            return Looked {
                found: OnDisk::None,
                leftovers: values,
            };
        }
        let record = match read_record(&walk) {
            Ok(record) => record,
            Err(fault) => return none(unreadable(RECORD, fault)),
        };
        let name = record.transaction.value_name();
        values.retain(|value| *value != name);
        let found =
            match super::files::read_named(&walk, &name, NodeSecret::TlsPkcs12Password.into()) {
                Held::Set { value, .. } => OnDisk::Stage { record, value },
                Held::Unset => OnDisk::Spent { record },
                Held::Unreadable(fault) => unreadable(&name, fault),
            };
        Looked {
            found,
            leftovers: values,
        }
    }

    /// Write the stage of `record` with `value`: the value, synced, then the record, synced. A step
    /// that fails removes what was written, record first, and answers the step.
    pub(crate) fn write_stage(&self, record: &Record, value: &Secret) -> Result<(), Failed> {
        let written = |name: &str, temporary: &str, bytes: &[u8]| match self.replace(
            Leaf::Node,
            name,
            temporary,
            bytes,
            None,
        ) {
            super::Outcome::Committed { synced, .. } => synced,
            super::Outcome::Uncommitted(failed) | super::Outcome::Unknown(failed) => Err(failed),
        };
        let name = record.transaction.value_name();
        written(&name, VALUE_TEMPORARY, value.expose().as_bytes())
            .and_then(|()| written(RECORD, RECORD_TEMPORARY, &record.encode()))
            .inspect_err(|_| {
                let _ = self.remove_stage(record.transaction);
            })
    }

    /// Remove the stage of `transaction`: the record, a sync of `node/`, then the value and a sync.
    /// A crash between the two leaves a value of no record, which the next settle removes.
    pub(crate) fn remove_stage(&self, transaction: Transaction) -> Result<(), Failed> {
        let walk = self.walked()?;
        self.unlink(&walk, RECORD, Step::UnlinkRecord)?;
        self.sync(&walk.leaf, Step::SyncNode)?;
        self.unlink(&walk, &transaction.value_name(), Step::Remove)?;
        self.sync(&walk.leaf, Step::SyncNode)
    }

    /// Whether `secrets/node/` lists a file of a stage, or a temporary file of its write, with no
    /// entry opened. A directory that does not open or list counts as one, so the settle that
    /// follows says why.
    pub(crate) fn stage_listed(&self) -> bool {
        match self.walk(Leaf::Node, false) {
            Ok(Found::Missing) => false,
            Ok(Found::Walked(walk)) => names_in(walk.leaf.as_fd())
                .map_or(true, |names| names.iter().any(|name| is_stage_name(name))),
            Err(_) => true,
        }
    }

    pub(super) fn walked(&self) -> Result<Walk, Failed> {
        match self.walk(Leaf::Node, false)? {
            Found::Walked(walk) => Ok(walk),
            Found::Missing => Err(Failed {
                step: Step::OpenDirectory,
                cause: Cause::System(Some(Errno::NOENT.raw_os_error())),
            }),
        }
    }

    /// Unlink `name`, where it is there.
    pub(super) fn unlink(&self, walk: &Walk, name: &str, step: Step) -> Result<(), Failed> {
        self.before(step)?;
        match rustix::fs::unlinkat(&walk.leaf, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => self.after(step),
            Err(errno) => Err(failed(step, errno)),
        }
    }
}

pub(super) fn failed(step: Step, errno: Errno) -> Failed {
    Failed {
        step,
        cause: Cause::System(Some(errno.raw_os_error())),
    }
}

/// Whether `path`, relative to a state root, is a file of a stage: the record, a value, or a
/// temporary file of the write of either in `secrets/node/`. A restore refuses an archive whose
/// manifest lists one.
pub fn is_stage_file(path: &Path) -> bool {
    path.parent() == Some(Path::new("secrets/node"))
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(is_stage_name)
}

/// Whether `name` in `secrets/node/` is the record, a value, or a temporary file of the write of
/// either, which holds the new password where a write of the value stopped.
fn is_stage_name(name: &str) -> bool {
    name == RECORD || is_value_name(name) || TEMPORARIES.contains(&name)
}

/// Whether `name` is the name of a staged value: the prefix and 32 hex digits.
fn is_value_name(name: &str) -> bool {
    name.strip_prefix(VALUE_PREFIX)
        .is_some_and(|id| Transaction::parse(id).is_some())
}

/// The names in the directory `directory`, with no entry opened.
fn names_in(directory: BorrowedFd<'_>) -> Result<Vec<String>, Errno> {
    let duplicate = rustix::fs::openat(
        directory,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let listing = rustix::fs::Dir::read_from(&duplicate)?;
    let mut names = Vec::new();
    for entry in listing {
        let entry = entry?;
        if let Ok(name) = entry.file_name().to_str() {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

/// Read the record with the checks of a secret file, with its own bound of size.
fn read_record(walk: &Walk) -> Result<Record, SecretFault> {
    use std::io::Read as _;
    let opened = rustix::fs::openat(&walk.leaf, RECORD, super::files::READ_FLAGS, Mode::empty())
        .map_err(|errno| match errno {
            Errno::LOOP => SecretFault::Link,
            Errno::NXIO => SecretFault::NotAFile,
            _ => SecretFault::Unread,
        })?;
    let file = std::fs::File::from(opened);
    let metadata = file.metadata().map_err(|_| SecretFault::Unread)?;
    if !metadata.file_type().is_file() {
        return Err(SecretFault::NotAFile);
    }
    if metadata.uid() != super::files::service() {
        return Err(SecretFault::WrongOwner);
    }
    if metadata.mode() & 0o7777 != 0o600 {
        return Err(SecretFault::WrongMode);
    }
    let mut bytes = Vec::new();
    file.take(RECORD_LARGEST + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| SecretFault::Unread)?;
    match bytes.len() as u64 {
        0 => Err(SecretFault::Empty),
        length if length > RECORD_LARGEST => Err(SecretFault::TooLarge),
        _ => Record::decode(&bytes).ok_or(SecretFault::BadCharacter),
    }
}

/// Whether `secrets/node/` of the state root that `root` holds open shows a stage: the value or the
/// record of one, readable or not, or a temporary file of the write of either. It opens `secrets` and `node` relative to `root`, with no link
/// followed, and lists the names alone, so nothing in the directory can block it. A backup and a
/// restore ask it before they copy or change anything.
///
/// # Errors
///
/// Where `secrets/` or `secrets/node/` is there and does not open or list. The caller then cannot
/// tell whether a stage is there, and refuses.
pub fn stage_seen(root: BorrowedFd<'_>) -> std::io::Result<Option<String>> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut above: Option<OwnedFd> = None;
    for name in ["secrets", "node"] {
        let at = above.as_ref().map_or(root, |fd| fd.as_fd());
        match rustix::fs::openat(at, name, flags, Mode::empty()) {
            Ok(opened) => above = Some(opened),
            Err(Errno::NOENT) => return Ok(None),
            Err(errno) => return Err(errno.into()),
        }
    }
    let Some(node) = above else {
        return Ok(None);
    };
    let names = names_in(node.as_fd())?;
    Ok(names
        .into_iter()
        .find(|name| is_stage_name(name))
        .map(|name| format!("secrets/node/{name}")))
}

/// What the book holds of a stage, beside the password in place. Each change moves the
/// generation of `tls_pkcs12_password`.
#[derive(Clone, Debug, Default)]
pub(crate) enum Staging {
    #[default]
    None,
    Staged(Arc<Stage>),
    /// A stage that does not read, with the words that name its file and its fault. It is offered
    /// to no read, and it stops a pair and a write of the password alone until a settle.
    Unreadable(Arc<str>),
    /// A promote renamed the value over the password, so the book holds it in place, and its syncs
    /// have not all passed. `unlinked_unsynced`: the record is gone and the sync of `node/` after it
    /// failed, so the disk shows no stage.
    Promoting {
        path: PathBuf,
        unlinked_unsynced: bool,
    },
}

/// A stage that reads.
#[derive(Debug)]
pub(crate) struct Stage {
    pub(crate) value: Secret,
    pub(crate) record: Record,
    /// The revision where its command came into force, which only a settle sets.
    pub(crate) activated_at: Option<tadoru_core::Revision>,
    /// The descriptor of the file that the pair tried, which the save of its command and the end
    /// of the pair read again. `None` for a stage that a start or a settle read from the disk.
    pub(crate) pinned: Option<Arc<crate::certificates::Pinned>>,
}

impl Staging {
    /// The book of a stage that a start or a settle found on the disk.
    pub(crate) fn of(found: &OnDisk) -> Self {
        match found {
            OnDisk::None => Self::None,
            // The rename took, and its syncs may not have: no revision of another file reads the
            // new password before they pass.
            OnDisk::Spent { record } => Self::Promoting {
                path: record.path.clone(),
                unlinked_unsynced: false,
            },
            OnDisk::Stage { record, value } => Self::Staged(Arc::new(Stage {
                value: value.clone(),
                record: record.clone(),
                activated_at: None,
                pinned: None,
            })),
            OnDisk::Unreadable(words) => Self::Unreadable(Arc::clone(words)),
        }
    }

    /// Whether a new pair or a write of the password alone must wait for a settle.
    pub(crate) fn kept(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// The words of a stage that the book keeps, where a new pair or a write of the password alone
    /// must wait, with what a running server does about it. `None` where it keeps none.
    pub(crate) fn pending(&self) -> Option<String> {
        match self {
            Self::None => None,
            Self::Unreadable(words) => Some(Kept::Unreadable(Arc::clone(words)).pending()),
            Self::Promoting { .. } => Some(String::from(
                "the password of the last change of the PKCS #12 file is in place and not durable \
                 yet. The server syncs it again every 30 seconds",
            )),
            Self::Staged(stage) => Some(match stage.activated_at {
                Some(_) => Kept::NeitherOpens.pending(),
                None => Kept::Landing.pending(),
            }),
        }
    }
}

mod settle;
pub(crate) use settle::{Kept, Opens, Removed, Settled, Settling};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod read_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(super) mod tests;
