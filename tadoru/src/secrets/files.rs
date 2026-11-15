//! The files of `secrets/node/` under the state root: the checks, the read, and the removal of a
//! write that stopped (`11-console-parity/07-web-service.md`, "The secrets of a node", ADR-343).
//!
//! Synchronous, and the one code that touches the directory, so the secret task calls it on a
//! blocking thread and `tadoru secret set` with the server stopped calls it as it is. Either way
//! one writer holds the directory, so each secret has one fixed temporary name.
//!
//! Every step opens relative to the descriptor of the directory above it, with `O_NOFOLLOW`, and
//! judges the descriptor that it opened. Nothing here writes a log line or holds a byte of a value
//! in an error: a failure is a [`Step`] and a code of the system, or a [`SecretFault`].

use std::fs::File;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::time::SystemTime;

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use tadoru_core::{NodeSecret, Secret, SecretFault};
use zeroize::Zeroizing;

/// The mode of each directory of the secrets, and of each file.
const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

/// What one name holds.
#[derive(Clone, Debug)]
pub(crate) enum Held {
    Unset,
    Set {
        value: Secret,
        /// The time of the last change of the file, from the descriptor that was read or written.
        changed_at: Option<SystemTime>,
    },
    /// The file is there, or may be, and is not read: not the same as not set.
    Unreadable(SecretFault),
}

/// Each step that can fail, for the answer and for the faults of a test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    OpenRoot,
    OpenDirectory,
    MakeDirectory,
    RemoveLeftover,
    Create,
    Write,
    SyncFile,
    Rename,
    Remove,
    Look,
    SyncNode,
    SyncSecrets,
    SyncRoot,
    CleanUp,
}

impl Step {
    fn words(self) -> &'static str {
        match self {
            Self::OpenRoot => "the state root did not open",
            Self::OpenDirectory => "a directory of the secrets did not open",
            Self::MakeDirectory => "a directory of the secrets could not be made",
            Self::RemoveLeftover => "the temporary file of an earlier write could not be removed",
            Self::Create => "the temporary file could not be made",
            Self::Write => "the temporary file could not be written",
            Self::SyncFile => "the temporary file did not sync",
            Self::Rename => "the temporary file could not be renamed over the secret",
            Self::Remove => "the file of the secret could not be removed",
            Self::Look => "the name of the secret could not be looked at after an error",
            Self::SyncNode => "secrets/node did not sync",
            Self::SyncSecrets => "secrets did not sync",
            Self::SyncRoot => "the state root did not sync",
            Self::CleanUp => "the temporary file could not be removed after a failure",
        }
    }
}

/// Why a step failed: the code of the system, or a check that the directory did not pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cause {
    System(Option<i32>),
    Judged(SecretFault),
}

/// A step that failed. It holds a step and a code or a word, so no text of it can hold a byte of a
/// value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Failed {
    pub(crate) step: Step,
    pub(crate) cause: Cause,
}

impl Failed {
    fn system(step: Step, errno: Errno) -> Self {
        Self {
            step,
            cause: Cause::System(Some(errno.raw_os_error())),
        }
    }

    fn io(step: Step, error: &std::io::Error) -> Self {
        Self {
            step,
            cause: Cause::System(error.raw_os_error()),
        }
    }
}

impl std::fmt::Display for Failed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.cause {
            Cause::System(Some(code)) => {
                write!(formatter, "{} (os error {code})", self.step.words())
            }
            Cause::System(None) => formatter.write_str(self.step.words()),
            Cause::Judged(fault) => write!(formatter, "{}: {fault}", self.step.words()),
        }
    }
}

/// The three directories of an operation, each judged on its descriptor, and kept for the whole
/// operation.
struct Walk {
    root: OwnedFd,
    secrets: OwnedFd,
    node: OwnedFd,
}

/// The directory of the secrets, as one operation found it.
enum Found {
    Missing,
    Walked(Walk),
}

/// The files of the secrets of one state root.
#[derive(Clone)]
pub(crate) struct Files {
    state_root: PathBuf,
    #[cfg(test)]
    pub(crate) faults: std::sync::Arc<tests::Faults>,
}

impl Files {
    pub(crate) fn new(state_root: PathBuf) -> Self {
        Self {
            state_root,
            #[cfg(test)]
            faults: std::sync::Arc::default(),
        }
    }

    /// What a start reads: each name of [`NodeSecret::ALL`], after the removal of each temporary
    /// file that a stopped write left. A directory that fails a check makes every name unreadable
    /// with its word, and nothing is removed from it. `removed` names each temporary file that was
    /// removed, and `left` each that could not be.
    pub(crate) fn open(&self) -> Opened {
        let mut opened = Opened {
            held: NodeSecret::ALL.map(|_| Held::Unset),
            removed: Vec::new(),
            left: Vec::new(),
        };
        let walk = match self.walk() {
            Ok(Found::Missing) => return opened,
            Ok(Found::Walked(walk)) => walk,
            Err(failed) => {
                let fault = match failed.cause {
                    Cause::Judged(fault) => fault,
                    Cause::System(_) => SecretFault::DirectoryUnread,
                };
                opened.held = NodeSecret::ALL.map(|_| Held::Unreadable(fault));
                return opened;
            }
        };
        for secret in NodeSecret::ALL {
            match self.remove_leftover(&walk, secret) {
                Ok(true) => opened.removed.push(secret),
                Ok(false) => {}
                Err(failed) => opened.left.push((secret, failed)),
            }
        }
        if !opened.removed.is_empty() {
            // Best effort: a removal that a crash undoes leaves a file that the next start removes.
            let _ = rustix::fs::fsync(&walk.node);
        }
        opened.held = NodeSecret::ALL.map(|secret| read(&walk, secret));
        opened
    }

    /// Read one name again, as a start does, with no removal.
    pub(crate) fn read(&self, secret: NodeSecret) -> Held {
        match self.walk() {
            Ok(Found::Missing) => Held::Unset,
            Ok(Found::Walked(walk)) => read(&walk, secret),
            Err(Failed {
                cause: Cause::Judged(fault),
                ..
            }) => Held::Unreadable(fault),
            Err(_) => Held::Unreadable(SecretFault::DirectoryUnread),
        }
    }

    /// Open `secrets/` and `secrets/node/`, each relative to the one above and judged on its
    /// descriptor before the next step.
    fn walk(&self) -> Result<Found, Failed> {
        self.before(Step::OpenRoot)?;
        let root = rustix::fs::open(
            &self.state_root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| Failed::system(Step::OpenRoot, errno))?;
        let Some(secrets) = self.directory(&root, "secrets")? else {
            return Ok(Found::Missing);
        };
        let Some(node) = self.directory(&secrets, "node")? else {
            return Ok(Found::Missing);
        };
        Ok(Found::Walked(Walk {
            root,
            secrets,
            node,
        }))
    }

    /// A directory that is not there is `None`. One that is there is judged as it is, and never
    /// repaired.
    fn directory(&self, above: &OwnedFd, name: &str) -> Result<Option<OwnedFd>, Failed> {
        let open = || {
            self.before(Step::OpenDirectory)?;
            rustix::fs::openat(
                above,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|errno| match errno {
                Errno::LOOP | Errno::NOTDIR => Failed {
                    step: Step::OpenDirectory,
                    cause: Cause::Judged(not_a_directory(above, name)),
                },
                errno => Failed::system(Step::OpenDirectory, errno),
            })
        };
        let descriptor = match open() {
            Ok(descriptor) => descriptor,
            Err(Failed {
                cause: Cause::System(Some(code)),
                ..
            }) if code == Errno::NOENT.raw_os_error() => return Ok(None),
            Err(failed) => return Err(failed),
        };
        let directory = File::from(descriptor);
        let metadata = directory
            .metadata()
            .map_err(|error| Failed::io(Step::OpenDirectory, &error))?;
        if let Err(fault) = judge_directory(metadata.uid(), metadata.mode(), service()) {
            return Err(Failed {
                step: Step::OpenDirectory,
                cause: Cause::Judged(fault),
            });
        }
        Ok(Some(OwnedFd::from(directory)))
    }

    /// Remove the temporary file of `secret`, and answer whether one was there.
    fn remove_leftover(&self, walk: &Walk, secret: NodeSecret) -> Result<bool, Failed> {
        self.before(Step::RemoveLeftover)?;
        match rustix::fs::unlinkat(&walk.node, temporary_name(secret), AtFlags::empty()) {
            Ok(()) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(errno) => Err(Failed::system(Step::RemoveLeftover, errno)),
        }
    }

    #[cfg(test)]
    fn before(&self, step: Step) -> Result<(), Failed> {
        self.faults.before(step)
    }

    #[cfg(not(test))]
    #[inline]
    fn before(&self, _step: Step) -> Result<(), Failed> {
        Ok(())
    }
}

/// What a start found.
pub(crate) struct Opened {
    /// Each name, in the order of [`NodeSecret::ALL`].
    pub(crate) held: [Held; NodeSecret::ALL.len()],
    pub(crate) removed: Vec<NodeSecret>,
    pub(crate) left: Vec<(NodeSecret, Failed)>,
}

/// The one temporary name of a secret.
pub(crate) fn temporary_name(secret: NodeSecret) -> String {
    format!(".{}.tmp", secret.name())
}

/// Read the file of `secret`. Each check runs on the descriptor that is read, and a file that fails
/// one is unreadable with its word, never read.
fn read(walk: &Walk, secret: NodeSecret) -> Held {
    let descriptor = match rustix::fs::openat(
        &walk.node,
        secret.name(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(descriptor) => descriptor,
        Err(Errno::NOENT) => return Held::Unset,
        Err(Errno::LOOP) if is_link(&walk.node, secret.name()) => {
            return Held::Unreadable(SecretFault::Link);
        }
        // A socket, or a device with nothing behind it: not a regular file.
        Err(Errno::NXIO) => return Held::Unreadable(SecretFault::NotAFile),
        Err(_) => return Held::Unreadable(SecretFault::Unread),
    };
    let mut file = File::from(descriptor);
    let Ok(metadata) = file.metadata() else {
        return Held::Unreadable(SecretFault::Unread);
    };
    if let Err(fault) = judge_file(
        metadata.file_type().is_file(),
        metadata.uid(),
        metadata.mode(),
        metadata.size(),
        service(),
    ) {
        return Held::Unreadable(fault);
    }
    // One allocation of a fixed length, wiped at its drop, so no growth leaves a copy behind.
    let mut bytes = Zeroizing::new(vec![0u8; NodeSecret::LARGEST + 1]);
    let mut length = 0;
    while length < bytes.len() {
        match file.read(&mut bytes[length..]) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Held::Unreadable(SecretFault::Unread),
        }
    }
    match length {
        0 => return Held::Unreadable(SecretFault::Empty),
        length if length > NodeSecret::LARGEST => {
            return Held::Unreadable(SecretFault::TooLarge);
        }
        length => bytes.truncate(length),
    }
    let Some(value) = Secret::from_utf8(bytes) else {
        return Held::Unreadable(SecretFault::NotUtf8);
    };
    if secret.check(&value).is_err() {
        return Held::Unreadable(SecretFault::BadCharacter);
    }
    Held::Set {
        value,
        changed_at: metadata.modified().ok(),
    }
}

fn is_link(above: &OwnedFd, name: &str) -> bool {
    rustix::fs::statat(above, name, AtFlags::SYMLINK_NOFOLLOW)
        .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Symlink)
}

fn not_a_directory(above: &OwnedFd, name: &str) -> SecretFault {
    match is_link(above, name) {
        true => SecretFault::DirectoryLink,
        false => SecretFault::DirectoryNotADirectory,
    }
}

/// The user that runs the server, which owns every file and directory of the secrets.
fn service() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The rule of a directory of the secrets: the owner runs the server, and the mode is 0700.
pub(crate) fn judge_directory(owner: u32, mode: u32, service: u32) -> Result<(), SecretFault> {
    if owner != service {
        return Err(SecretFault::DirectoryWrongOwner);
    }
    if mode & 0o7777 != DIRECTORY_MODE {
        return Err(SecretFault::DirectoryWrongMode);
    }
    Ok(())
}

/// The rule of a file of a secret: a regular file, of the user that runs the server, of mode 0600,
/// and of 1 to 1024 bytes.
pub(crate) fn judge_file(
    regular: bool,
    owner: u32,
    mode: u32,
    size: u64,
    service: u32,
) -> Result<(), SecretFault> {
    if !regular {
        return Err(SecretFault::NotAFile);
    }
    if owner != service {
        return Err(SecretFault::WrongOwner);
    }
    if mode & 0o7777 != FILE_MODE {
        return Err(SecretFault::WrongMode);
    }
    match size {
        0 => Err(SecretFault::Empty),
        size if size > NodeSecret::LARGEST as u64 => Err(SecretFault::TooLarge),
        _ => Ok(()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests;
