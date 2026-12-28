//! The files of `secrets/node/` and `secrets/shared/` under the state root: the checks, the read, the order of a write
//! and of a clear, and the removal of a write that stopped. The walk to a directory under
//! `secrets/` and the order of a write serve the key file of TSIG in `secrets/tsig/` too, the walk and the temporary
//! file serve the seal key of the second factors in `secrets/accounts/`, and the
//! open of a directory and the checks serve the key files of the zones in `secrets/dnssec/`.
//!
//! Synchronous, and the one code that touches the directory, so the secret task calls it on a
//! blocking thread and `tadoru secret set` with the server stopped calls it as it is. Either way
//! one writer holds the directory, so each secret has one fixed temporary name.
//!
//! Every step opens relative to the descriptor of the directory above it, with `O_NOFOLLOW`, and
//! judges the descriptor that it opened. Nothing here writes a log line or holds a byte of a value
//! in an error: a failure is a [`Step`] and a code of the system, or a [`SecretFault`].

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::time::{Instant, SystemTime};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use tadoru_core::{
    CLIENT_SECRET_FILE_MAX, NodeSecret, Secret, SecretBinding, SecretFault, ServerSecret,
    SharedSecret, client_secret_file, split_client_secret_file,
};
use zeroize::Zeroizing;

/// The mode of each directory of the secrets, as `MetadataExt::mode` gives it. A call that sets it takes
/// `Mode::RWXU`, the same bits, because `RawMode` is `u32` on Linux and `u16` on macOS.
const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

/// What one name holds.
#[derive(Clone, Debug)]
pub enum Held {
    Unset,
    Set {
        value: Secret,
        /// The time of the last change of the file, from the descriptor that was read or written.
        /// It is for display. It does not prove which value was in use at a moment: a clock can be
        /// set back, two writes can have one time, and a restore gives the file a time of its own.
        changed_at: Option<SystemTime>,
    },
    /// The file is there, or may be, and is not read: not the same as not set.
    Unreadable(SecretFault),
}

/// Each step that can fail, for the answer and for the faults of a test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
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
    SyncShared,
    SyncTsig,
    SyncAccounts,
    SyncSecrets,
    SyncRoot,
    SyncDnssec,
    SyncZone,
    CleanUp,
    /// The read of the key file of TSIG, a point where a test makes it fail.
    Read,
    /// The rename of a staged password over the password, which commits the new password.
    Promote,
    /// The removal of the record of a staged password.
    UnlinkRecord,
    /// The sync of `secrets/node/` after the record of a staged password went.
    SyncUnlinked,
    /// The work of a change ended without its answer, such as by a panic.
    Ended,
    /// The pointer of the configuration, which a change of `tls_pkcs12_password` and a write of the
    /// client secret need read, synced and served before they write.
    Pointer,
    /// The sign-in settings of the active configuration, which a write of the client secret reads.
    Provider,
    /// The PKCS #12 file in force changed at its path after the try of the value.
    FileMoved,
    /// The look at the end of the time of a change, right before its commit.
    Expired,
    /// The path of the state root names another directory than the one that this process locked.
    RootMoved,
    /// The rename of the seal key of the second factors to its name, which replaces nothing, and its sync there.
    PlaceSeal,
    SyncSeal,
    /// The renames of the key file of a zone, the plain rename where the exclusive one is missing,
    /// the look at a name, the sync of a file in place, the removal of the next one, and the list
    /// of a directory of the keys.
    CommitKeys,
    RetireKeys,
    ReturnKeys,
    RenameKeys,
    LookKeys,
    SyncKeys,
    DiscardKeys,
    ListKeys,
}

impl Step {
    pub(super) fn words(self) -> &'static str {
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
            Self::SyncShared => "secrets/shared did not sync",
            Self::SyncTsig => "secrets/tsig did not sync",
            Self::SyncAccounts => "secrets/accounts did not sync",
            Self::PlaceSeal => "the temporary file could not be renamed to seal.key",
            Self::SyncSeal => "seal.key did not sync",
            Self::SyncSecrets => "secrets did not sync",
            Self::SyncRoot => "the state root did not sync",
            Self::SyncDnssec => "secrets/dnssec did not sync",
            Self::SyncZone => "the directory of the keys of the zone did not sync",
            Self::Expired => "the time of the change ended before its commit",
            Self::RootMoved => config::command::KeyFileFault::ROOT_MOVED,
            Self::CommitKeys => "the next key file could not be renamed to keys.toml",
            Self::RetireKeys => "keys.toml could not be renamed to its retired name",
            Self::ReturnKeys => "a retired key file could not be renamed back to keys.toml",
            Self::RenameKeys => "a key file could not be renamed",
            Self::LookKeys => "the name of a key file could not be looked at",
            Self::SyncKeys => "a key file did not sync in its place",
            Self::DiscardKeys => "the next key file could not be removed",
            Self::ListKeys => "a directory of the keys could not be listed",
            Self::CleanUp => "the temporary file could not be removed after a failure",
            Self::Read => "the file could not be read",
            Self::Promote => "the staged password could not be renamed over the password",
            Self::UnlinkRecord => "the record of the staged password could not be removed",
            Self::SyncUnlinked => {
                "secrets/node did not sync after the record of the staged password went"
            }
            Self::Ended => "the work of the change ended without its answer",
            Self::Provider => "the sign-in settings of the active configuration do not read",
            Self::FileMoved => {
                "the PKCS #12 file in force changed at its path after the value was tried on it"
            }
            Self::Pointer => {
                "the pointer of the configuration did not read or sync, or is not the revision \
                 that the server serves"
            }
        }
    }
}

/// Why a step failed: the code of the system, or a check that the directory did not pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    System(Option<i32>),
    Judged(SecretFault),
}

/// A step that failed. It holds a step and a code or a word, so no text of it can hold a byte of a
/// value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failed {
    pub step: Step,
    pub cause: Cause,
}

impl Failed {
    fn system(step: Step, errno: Errno) -> Self {
        Self {
            step,
            cause: Cause::System(Some(errno.raw_os_error())),
        }
    }

    pub(super) fn io(step: Step, error: &std::io::Error) -> Self {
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

/// A change whose time ended before its commit, so nothing changed.
const EXPIRED: Failed = Failed {
    step: Step::Expired,
    cause: Cause::System(None),
};

/// Whether a change came to this point too late: its caller was checked too long ago, and their
/// rights can be gone by now.
pub(super) fn past(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

/// How a write or a clear ended. Only `Committed` and `Uncommitted` are known. `Unknown` is a step
/// that failed where a look at the disk could not tell whether it took.
#[derive(Debug)]
pub enum Outcome<T> {
    Committed {
        done: T,
        /// The sync after the commit. A failure leaves the change in place, and a crash can still
        /// lose it.
        synced: Result<(), Failed>,
    },
    Uncommitted(Failed),
    Unknown(Failed),
}

/// The directory under `secrets/` that an operation works in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Leaf {
    /// `secrets/node/`, the secrets of the node.
    Node,
    /// `secrets/shared/`, the secrets that all nodes share.
    Shared,
    /// `secrets/tsig/`, the key file of TSIG.
    Tsig,
    /// `secrets/accounts/`, the seal key of the second factors.
    Accounts,
}

impl Leaf {
    /// The directory of the file of `secret`.
    fn of(secret: ServerSecret) -> Self {
        match secret {
            ServerSecret::Node(_) => Self::Node,
            ServerSecret::Shared(_) => Self::Shared,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Shared => "shared",
            Self::Tsig => "tsig",
            Self::Accounts => "accounts",
        }
    }

    fn sync_step(self) -> Step {
        match self {
            Self::Node => Step::SyncNode,
            Self::Shared => Step::SyncShared,
            Self::Tsig => Step::SyncTsig,
            Self::Accounts => Step::SyncAccounts,
        }
    }
}

/// The three directories of an operation, each judged on its descriptor, and kept for the whole
/// operation.
pub(super) struct Walk {
    root: OwnedFd,
    secrets: OwnedFd,
    /// The directory of the [`Leaf`].
    pub(super) leaf: OwnedFd,
    /// The step of the sync of `leaf`.
    sync: Step,
}

/// The directory of the secrets, as one operation found it.
pub(super) enum Found {
    Missing,
    Walked(Walk),
}

/// The files of the secrets of one state root.
#[derive(Clone)]
pub struct Files {
    root: Root,
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub faults: std::sync::Arc<hooks::Faults>,
}

/// How an operation finds the state root.
#[derive(Clone)]
enum Root {
    /// By its path, at each operation: the server, with the path of [`Files::of_owner`].
    Path(PathBuf),
    /// Through a descriptor that the caller opened and checked once: `tadoru secret` with the
    /// server stopped, so a path that names another directory later sends nothing there.
    Opened(std::sync::Arc<OwnedFd>),
}

impl Files {
    pub fn new(state_root: PathBuf) -> Self {
        Self::of(Root::Path(state_root))
    }

    /// The files of the state root that `owner` holds. Its path is taken with every link resolved,
    /// so a link of the configured path that names another root later sends nothing there. Where
    /// the path names another directory than the held one already, this refuses.
    pub fn of_owner(owner: &state::owner::Owner) -> Result<Self, Failed> {
        let configured = owner.path().parent().unwrap_or(owner.path());
        let failed = |error: std::io::Error| Failed::io(Step::OpenRoot, &error);
        let root = std::fs::canonicalize(configured).map_err(failed)?;
        let found = std::fs::metadata(&root).map_err(failed)?;
        if (found.dev(), found.ino()) != owner.root() {
            return Err(Failed {
                step: Step::RootMoved,
                cause: Cause::System(None),
            });
        }
        Ok(Self::new(root))
    }

    /// The files of the state root that `owner` holds, through one descriptor of it, so a path that names another
    /// directory later sends nothing there and reads nothing from there.
    pub fn pinned(owner: &state::owner::Owner) -> Result<Self, Failed> {
        let configured = owner.path().parent().unwrap_or(owner.path());
        let failed = |error: std::io::Error| Failed::io(Step::OpenRoot, &error);
        // As a directory alone, so a pipe at the path does not hold the start.
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let root = rustix::fs::open(configured, flags, Mode::empty())
            .map_err(|errno| Failed::system(Step::OpenRoot, errno))?;
        let root = File::from(root);
        let found = root.metadata().map_err(failed)?;
        if (found.dev(), found.ino()) != owner.root() {
            return Err(Failed {
                step: Step::RootMoved,
                cause: Cause::System(None),
            });
        }
        Ok(Self::at(OwnedFd::from(root)))
    }

    /// The files of the state root that `root` is a descriptor of, whatever its path names later.
    pub fn at(root: OwnedFd) -> Self {
        Self::of(Root::Opened(std::sync::Arc::new(root)))
    }

    /// Whether `path` names another directory now than the state root of these files.
    pub(super) fn names_another_root(&self, path: &std::path::Path) -> bool {
        let found = |path: &std::path::Path| {
            std::fs::metadata(path)
                .ok()
                .map(|root| (root.dev(), root.ino()))
        };
        found(path) != found(&self.state_root())
    }

    /// The path of the state root, for the lock of the prune beside it and for the stores of the
    /// keys in `pki/`. A root that a descriptor holds names it through `/proc/self/fd`.
    pub fn state_root(&self) -> PathBuf {
        match &self.root {
            Root::Path(path) => path.clone(),
            Root::Opened(root) => {
                use std::os::fd::AsRawFd as _;
                PathBuf::from(format!("/proc/self/fd/{}", root.as_raw_fd()))
            }
        }
    }

    fn of(root: Root) -> Self {
        Self {
            root,
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            faults: std::sync::Arc::default(),
        }
    }

    /// What a start reads: each name of [`NodeSecret::ALL`] and of [`SharedSecret::ALL`], after the
    /// removal of each temporary file that a stopped write left. A directory that fails a check makes
    /// every name in it unreadable with its word, and nothing is removed from it. The other directory
    /// is read all the same. `removed` names each temporary file that was removed, and `left` each
    /// that could not be.
    pub fn open(&self) -> Opened {
        let mut swept = Swept::default();
        // The temporary files of a write of a stage, which no read takes either.
        let stages = super::stage::TEMPORARIES
            .map(|temporary| (temporary.to_owned(), NodeSecret::TlsPkcs12Password.into()));
        let held = self.open_leaf(Leaf::Node, NodeSecret::ALL, &stages, &mut swept);
        let mut shared = self.open_leaf(Leaf::Shared, SharedSecret::ALL, &[], &mut swept);
        // Read once more for the provider that it was set for. Nothing else writes at a start.
        let (client, client_binding) = self.read_client_secret();
        shared[SharedSecret::OidcClientSecret.index()] = client;
        Opened {
            held,
            shared,
            client_binding,
            removed: swept.removed,
            left: swept.left,
        }
    }

    /// [`Files::open`] of the names `names` in the directory `leaf`, with the temporary files
    /// `others` beside the one of each name.
    fn open_leaf<S: Copy + Into<ServerSecret>, const NAMES: usize>(
        &self,
        leaf: Leaf,
        names: [S; NAMES],
        others: &[(String, ServerSecret)],
        swept: &mut Swept,
    ) -> [Held; NAMES] {
        let walk = match self.walk(leaf, false) {
            Ok(Found::Missing) => return names.map(|_| Held::Unset),
            Ok(Found::Walked(walk)) => walk,
            Err(failed) => {
                let fault = match failed.cause {
                    Cause::Judged(fault) => fault,
                    Cause::System(_) => SecretFault::DirectoryUnread,
                };
                return names.map(|_| Held::Unreadable(fault));
            }
        };
        let before = swept.removed.len();
        let own = names.map(|name| (name.into().temporary_name(), name.into()));
        for (temporary, secret) in own.iter().chain(others) {
            match self.remove_leftover(&walk, temporary) {
                Ok(true) => swept.removed.push(*secret),
                Ok(false) => {}
                Err(failed) => swept.left.push((*secret, failed)),
            }
        }
        if swept.removed.len() > before {
            // Best effort: a removal that a crash undoes leaves a file that the next start removes.
            let _ = state::sync::full(&walk.leaf);
        }
        names.map(|name| read(&walk, name.into()))
    }

    /// Whether a file is at the name, for a clear to tell a change from nothing to do. A missing
    /// directory holds nothing.
    pub(crate) fn present(&self, secret: impl Into<ServerSecret>) -> Result<bool, Failed> {
        let secret = secret.into();
        let Found::Walked(walk) = self.walk(Leaf::of(secret), false)? else {
            return Ok(false);
        };
        self.before(Step::Look)?;
        match rustix::fs::statat(&walk.leaf, secret.name(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(errno) => Err(Failed::system(Step::Look, errno)),
        }
    }

    /// Read one name again, as a start does, with no removal.
    pub fn read(&self, secret: impl Into<ServerSecret>) -> Held {
        let secret = secret.into();
        match self.walk(Leaf::of(secret), false) {
            Ok(Found::Missing) => Held::Unset,
            Ok(Found::Walked(walk)) => read(&walk, secret),
            Err(Failed {
                cause: Cause::Judged(fault),
                ..
            }) => Held::Unreadable(fault),
            Err(_) => Held::Unreadable(SecretFault::DirectoryUnread),
        }
    }

    /// The client secret, with the provider that it was set for, from one read of its file.
    pub fn read_client_secret(&self) -> (Held, Option<SecretBinding>) {
        let secret = ServerSecret::Shared(SharedSecret::OidcClientSecret);
        match self.walk(Leaf::of(secret), false) {
            Ok(Found::Missing) => (Held::Unset, None),
            Ok(Found::Walked(walk)) => {
                let opened =
                    rustix::fs::openat(&walk.leaf, secret.name(), READ_FLAGS, Mode::empty());
                read_parts(opened, || is_link(&walk.leaf, secret.name()), secret, None)
            }
            Err(Failed {
                cause: Cause::Judged(fault),
                ..
            }) => (Held::Unreadable(fault), None),
            Err(_) => (Held::Unreadable(SecretFault::DirectoryUnread), None),
        }
    }

    /// Write the client secret `value`, set for the provider of `binding`, in the order of
    /// [`Files::write_until`]. The one rename writes the value and the provider together.
    pub(super) fn write_client_secret_until(
        &self,
        value: &Secret,
        binding: Option<&SecretBinding>,
        deadline: Option<Instant>,
    ) -> Outcome<Option<SystemTime>> {
        let secret = ServerSecret::Shared(SharedSecret::OidcClientSecret);
        self.replace(
            Leaf::of(secret),
            secret.name(),
            &secret.temporary_name(),
            &client_secret_file(value, binding),
            deadline,
        )
    }

    /// [`Files::write_client_secret_until`] with no deadline.
    pub fn write_client_secret(
        &self,
        value: &Secret,
        binding: Option<&SecretBinding>,
    ) -> Outcome<Option<SystemTime>> {
        self.write_client_secret_until(value, binding, None)
    }

    /// Write `value` as the secret, in this order: a temporary file, synced, then renamed over the
    /// name, which is the commit, then the sync of the directory, `secrets/` and the state root. The
    /// chain is synced at each write, so a directory that an earlier attempt made is durable before
    /// this one says that it is. `done` is the time of the change of the file.
    pub fn write(
        &self,
        secret: impl Into<ServerSecret>,
        value: &Secret,
    ) -> Outcome<Option<SystemTime>> {
        self.write_until(secret, value, None)
    }

    /// [`Files::write`], where the rename does not run once `deadline` is past: the temporary file
    /// goes, and the step of the failure is [`Step::Expired`].
    pub(super) fn write_until(
        &self,
        secret: impl Into<ServerSecret>,
        value: &Secret,
        deadline: Option<Instant>,
    ) -> Outcome<Option<SystemTime>> {
        let secret = secret.into();
        self.replace(
            Leaf::of(secret),
            secret.name(),
            &secret.temporary_name(),
            value.expose().as_bytes(),
            deadline,
        )
    }

    /// Put `bytes` at `name` in `leaf`, through `temporary`, in the order of
    /// [`Files::write_until`]. A missing directory is made with mode 0700.
    pub(super) fn replace(
        &self,
        leaf: Leaf,
        name: &str,
        temporary: &str,
        bytes: &[u8],
        deadline: Option<Instant>,
    ) -> Outcome<Option<SystemTime>> {
        let walk = match self.walk(leaf, true) {
            Ok(Found::Walked(walk)) => walk,
            Ok(Found::Missing) => {
                return Outcome::Uncommitted(Failed {
                    step: Step::OpenDirectory,
                    cause: Cause::System(None),
                });
            }
            Err(failed) => return Outcome::Uncommitted(failed),
        };
        let staged = match self.stage(&walk, temporary, bytes) {
            Ok(staged) => staged,
            Err(failed) => {
                self.clean_up(&walk, temporary);
                return Outcome::Uncommitted(failed);
            }
        };
        let ready = self.before(Step::Rename);
        // The write and the sync above can take long. Nothing is renamed, so no look is needed.
        if ready.is_ok() && past(deadline) {
            self.clean_up(&walk, temporary);
            return Outcome::Uncommitted(EXPIRED);
        }
        let renamed = ready.and_then(|()| {
            rustix::fs::renameat(&walk.leaf, temporary, &walk.leaf, name)
                .map_err(|errno| Failed::system(Step::Rename, errno))?;
            self.after(Step::Rename)
        });
        if let Err(failed) = renamed {
            match self.took(&walk, name, &staged) {
                Ok(true) => {}
                Ok(false) => {
                    self.clean_up(&walk, temporary);
                    return Outcome::Uncommitted(failed);
                }
                Err(_) => return Outcome::Unknown(failed),
            }
        }
        Outcome::Committed {
            done: staged.changed_at,
            synced: self.sync_chain(&walk),
        }
    }

    /// Remove the secret. The removal is the commit, then its directory syncs. The sync runs where
    /// nothing was there too, so a retry of a clear whose sync failed ends with an answer that a
    /// crash cannot undo. `done` says whether a file was removed.
    pub fn clear(&self, secret: impl Into<ServerSecret>) -> Outcome<bool> {
        self.clear_until(secret, None)
    }

    /// [`Files::clear`], where the removal does not run once `deadline` is past: the step of the
    /// failure is [`Step::Expired`].
    pub(super) fn clear_until(
        &self,
        secret: impl Into<ServerSecret>,
        deadline: Option<Instant>,
    ) -> Outcome<bool> {
        let secret = secret.into();
        let walk = match self.walk(Leaf::of(secret), false) {
            Ok(Found::Walked(walk)) => walk,
            Ok(Found::Missing) => {
                return Outcome::Committed {
                    done: false,
                    synced: Ok(()),
                };
            }
            Err(failed) => return Outcome::Uncommitted(failed),
        };
        let ready = self.before(Step::Remove);
        if ready.is_ok() && past(deadline) {
            return Outcome::Uncommitted(EXPIRED);
        }
        let removed = ready.and_then(|()| {
            match rustix::fs::unlinkat(&walk.leaf, secret.name(), AtFlags::empty()) {
                Ok(()) => self.after(Step::Remove).map(|()| true),
                Err(Errno::NOENT) => Ok(false),
                Err(errno) => Err(Failed::system(Step::Remove, errno)),
            }
        });
        let removed = match removed {
            Ok(removed) => removed,
            // Only an absence proves that the removal took.
            Err(failed) => match self.before(Step::Look).and_then(|()| {
                match rustix::fs::statat(&walk.leaf, secret.name(), AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(_) => Ok(false),
                    Err(Errno::NOENT) => Ok(true),
                    Err(errno) => Err(Failed::system(Step::Look, errno)),
                }
            }) {
                Ok(true) => true,
                Ok(false) => return Outcome::Uncommitted(failed),
                Err(_) => return Outcome::Unknown(failed),
            },
        };
        Outcome::Committed {
            done: removed,
            synced: self.sync(&walk.leaf, walk.sync),
        }
    }

    /// Sync the directory of `secret` alone, for a clear that has nothing to remove.
    pub(crate) fn sync_directory(&self, secret: ServerSecret) -> Result<(), Failed> {
        match self.walk(Leaf::of(secret), false)? {
            Found::Missing => Ok(()),
            Found::Walked(walk) => self.sync(&walk.leaf, walk.sync),
        }
    }

    /// Open `secrets/` and the directory of `leaf` below it, each relative to the one above and
    /// judged on its descriptor before the next step. With `create`, a missing one is made with
    /// mode 0700. No directory has its mode changed or is removed here.
    pub(super) fn walk(&self, leaf: Leaf, create: bool) -> Result<Found, Failed> {
        let root = self.open_root()?;
        let Some(secrets) = self.directory(&root, "secrets", create)? else {
            return Ok(Found::Missing);
        };
        let Some(below) = self.directory(&secrets, leaf.name(), create)? else {
            return Ok(Found::Missing);
        };
        Ok(Found::Walked(Walk {
            root,
            secrets,
            leaf: below,
            sync: leaf.sync_step(),
        }))
    }

    /// [`Files::walk`] with each missing directory made. One that this call made gets the mode 0700 on its
    /// descriptor, whatever the umask took from it. One that was there is never changed.
    pub(super) fn walk_made(&self, leaf: Leaf) -> Result<Walk, Failed> {
        let root = self.open_root()?;
        let secrets = self.made(&root, "secrets")?;
        let below = self.made(&secrets, leaf.name())?;
        Ok(Walk {
            root,
            secrets,
            leaf: below,
            sync: leaf.sync_step(),
        })
    }

    fn made(&self, above: &OwnedFd, name: &str) -> Result<OwnedFd, Failed> {
        self.before(Step::MakeDirectory)?;
        let made = match rustix::fs::mkdirat(above, name, Mode::RWXU) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(errno) => return Err(Failed::system(Step::MakeDirectory, errno)),
        };
        self.after(Step::MakeDirectory)?;
        let Some((directory, mut metadata)) = self.open_directory(above, name, false)? else {
            return Err(Failed::system(Step::OpenDirectory, Errno::NOENT));
        };
        let directory = File::from(directory);
        if made {
            rustix::fs::fchmod(&directory, Mode::RWXU)
                .map_err(|errno| Failed::system(Step::MakeDirectory, errno))?;
            metadata = directory
                .metadata()
                .map_err(|error| Failed::io(Step::OpenDirectory, &error))?;
        }
        judge(&metadata)?;
        Ok(OwnedFd::from(directory))
    }

    /// Whether a new walk from the state root still finds the two directories of `walk` and, at `name`, the file
    /// `file`, which must have that name alone. A sync of a descriptor says nothing of a name that moved.
    pub(super) fn still_names(
        &self,
        walk: &Walk,
        leaf: Leaf,
        name: &str,
        file: &File,
    ) -> Result<bool, Failed> {
        let Found::Walked(now) = self.walk(leaf, false)? else {
            return Ok(false);
        };
        self.before(Step::Look)?;
        let failed = |errno| Failed::system(Step::Look, errno);
        let same = |one: rustix::fs::Stat, other: rustix::fs::Stat| {
            (one.st_dev, one.st_ino) == (other.st_dev, other.st_ino)
        };
        for (held, found) in [(&walk.secrets, &now.secrets), (&walk.leaf, &now.leaf)] {
            let held = rustix::fs::fstat(held).map_err(failed)?;
            if !same(held, rustix::fs::fstat(found).map_err(failed)?) {
                return Ok(false);
            }
        }
        let found = match rustix::fs::statat(&now.leaf, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(found) => found,
            Err(Errno::NOENT) => return Ok(false),
            Err(errno) => return Err(failed(errno)),
        };
        Ok(found.st_nlink == 1 && same(found, rustix::fs::fstat(file).map_err(failed)?))
    }

    /// The state root, in a descriptor of its own.
    pub(super) fn open_root(&self) -> Result<OwnedFd, Failed> {
        self.before(Step::OpenRoot)?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        match &self.root {
            Root::Path(path) => rustix::fs::open(path, flags, Mode::empty()),
            Root::Opened(root) => rustix::fs::openat(root.as_ref(), ".", flags, Mode::empty()),
        }
        .map_err(|errno| Failed::system(Step::OpenRoot, errno))
    }

    pub(super) fn directory(
        &self,
        above: &OwnedFd,
        name: &str,
        create: bool,
    ) -> Result<Option<OwnedFd>, Failed> {
        let Some((directory, metadata)) = self.open_directory(above, name, create)? else {
            return Ok(None);
        };
        // A directory is judged on the descriptor that was opened, whoever made it, and never
        // changed. One that a umask narrowed, or that another process put at the
        // name after the mkdir, is refused with its word and left as it is.
        judge(&metadata)?;
        Ok(Some(directory))
    }

    /// Open the directory `name` with no link followed, and give what its descriptor says. The
    /// caller judges it.
    pub(super) fn open_directory(
        &self,
        above: &OwnedFd,
        name: &str,
        create: bool,
    ) -> Result<Option<(OwnedFd, std::fs::Metadata)>, Failed> {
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
            }) if create && code == Errno::NOENT.raw_os_error() => {
                self.make_directory(above, name)?;
                open()?
            }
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
        Ok(Some((OwnedFd::from(directory), metadata)))
    }

    /// Make a directory with mode 0700. One that another process made first is taken as found, and
    /// is judged as every directory is.
    fn make_directory(&self, above: &OwnedFd, name: &str) -> Result<(), Failed> {
        self.before(Step::MakeDirectory)?;
        match rustix::fs::mkdirat(above, name, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(errno) => return Err(Failed::system(Step::MakeDirectory, errno)),
        }
        self.after(Step::MakeDirectory)
    }

    /// The leftover removed, the temporary file made with mode 0600, written, synced, and its
    /// identity read.
    pub(super) fn stage(
        &self,
        walk: &Walk,
        temporary: &str,
        bytes: &[u8],
    ) -> Result<Staged, Failed> {
        self.remove_leftover(walk, temporary)?;
        self.before(Step::Create)?;
        let descriptor = rustix::fs::openat(
            &walk.leaf,
            temporary,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|errno| Failed::system(Step::Create, errno))?;
        // The umask can only narrow it, and a start reads a file of exactly 0600.
        rustix::fs::fchmod(&descriptor, Mode::from_raw_mode(0o600))
            .map_err(|errno| Failed::system(Step::Create, errno))?;
        let mut file = File::from(descriptor);
        self.before(Step::Write)?;
        file.write_all(bytes)
            .map_err(|error| Failed::io(Step::Write, &error))?;
        self.before(Step::SyncFile)?;
        file.sync_all()
            .map_err(|error| Failed::io(Step::SyncFile, &error))?;
        let metadata = file
            .metadata()
            .map_err(|error| Failed::io(Step::SyncFile, &error))?;
        Ok(Staged {
            device: metadata.dev(),
            inode: metadata.ino(),
            changed_at: metadata.modified().ok(),
        })
    }

    /// Whether the rename took after it gave an error: the name holds the staged file, by its
    /// device and inode. Any other file there, or none, proves that it did not. An error of the
    /// look proves nothing.
    pub(super) fn took(&self, walk: &Walk, name: &str, staged: &Staged) -> Result<bool, Failed> {
        self.before(Step::Look)?;
        match rustix::fs::statat(&walk.leaf, name, AtFlags::SYMLINK_NOFOLLOW) {
            // The widths differ between systems, so the casts are not needless everywhere.
            #[allow(clippy::unnecessary_cast)]
            Ok(stat) => {
                Ok(stat.st_dev as u64 == staged.device && stat.st_ino as u64 == staged.inode)
            }
            Err(Errno::NOENT) => Ok(false),
            Err(errno) => Err(Failed::system(Step::Look, errno)),
        }
    }

    /// Remove the temporary file `temporary`, and answer whether one was there.
    pub(super) fn remove_leftover(&self, walk: &Walk, temporary: &str) -> Result<bool, Failed> {
        self.before(Step::RemoveLeftover)?;
        match rustix::fs::unlinkat(&walk.leaf, temporary, AtFlags::empty()) {
            Ok(()) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(errno) => Err(Failed::system(Step::RemoveLeftover, errno)),
        }
    }

    /// Best effort: a file that stays is removed by the next write and the next start, and never
    /// read as the value.
    pub(super) fn clean_up(&self, walk: &Walk, temporary: &str) {
        if self.before(Step::CleanUp).is_ok() {
            let _ = rustix::fs::unlinkat(&walk.leaf, temporary, AtFlags::empty());
        }
    }

    pub(super) fn sync_chain(&self, walk: &Walk) -> Result<(), Failed> {
        self.sync(&walk.leaf, walk.sync)?;
        self.sync(&walk.secrets, Step::SyncSecrets)?;
        self.sync(&walk.root, Step::SyncRoot)
    }

    pub(super) fn sync(&self, directory: &OwnedFd, step: Step) -> Result<(), Failed> {
        self.before(step)?;
        state::sync::full(directory).map_err(|errno| Failed::system(step, errno))
    }

    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(super) fn before(&self, step: Step) -> Result<(), Failed> {
        self.faults.before(step)
    }

    #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
    #[inline]
    pub(super) fn before(&self, _step: Step) -> Result<(), Failed> {
        Ok(())
    }

    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(super) fn after(&self, step: Step) -> Result<(), Failed> {
        self.faults.after(step)
    }

    #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
    #[inline]
    pub(super) fn after(&self, _step: Step) -> Result<(), Failed> {
        Ok(())
    }
}

/// What a start found.
pub struct Opened {
    /// Each name, in the order of [`NodeSecret::ALL`].
    pub held: [Held; NodeSecret::ALL.len()],
    /// Each shared name, in the order of [`SharedSecret::ALL`].
    pub shared: [Held; SharedSecret::ALL.len()],
    /// The provider that the client secret was set for, where it is set and bound.
    pub client_binding: Option<SecretBinding>,
    pub removed: Vec<ServerSecret>,
    pub(crate) left: Vec<(ServerSecret, Failed)>,
}

/// The temporary files that the read of a start met: each that it removed, and each that stays.
#[derive(Default)]
struct Swept {
    removed: Vec<ServerSecret>,
    left: Vec<(ServerSecret, Failed)>,
}

/// The identity of a staged file, which proves a rename that gave an error.
pub(super) struct Staged {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) changed_at: Option<SystemTime>,
}

/// Read the file of `secret`. Each check runs on the descriptor that is read, and a file that fails
/// one is unreadable with its word, never read.
fn read(walk: &Walk, secret: ServerSecret) -> Held {
    read_named(walk, secret.name(), secret)
}

/// [`read`] of the file `name`, which holds a value of `secret`, such as a staged value.
pub(super) fn read_named(walk: &Walk, name: &str, secret: ServerSecret) -> Held {
    let opened = rustix::fs::openat(&walk.leaf, name, READ_FLAGS, Mode::empty());
    read_opened(opened, || is_link(&walk.leaf, name), secret, None)
}

/// The flags of the open of the file of a secret: no link followed, and no wait for a writer.
pub(super) const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);

/// What [`read_placed`] reads.
#[derive(Clone, Debug)]
pub enum PlacedRead {
    /// The staged file, as a start will read it once the restore places it.
    Held(Held),
    /// `secrets/` or `secrets/node/` of the state root fails the rule of a start, as the restore
    /// leaves it.
    Directory(SecretFault),
}

/// Read the staged file `staged` of `secret` as a start will read it once a restore places it in
/// the state root `root`: owned by the user that runs the restore, with the mode `mode`, under
/// `secrets/` and `secrets/node/` of `root`. Each of the two that is there now is judged by its
/// owner, its kind and the mode that the placement leaves it ([`state::backup::directory_mode_left`]).
/// One that is missing passes, since the restore makes it with mode 0700. Every other rule of a
/// start holds for the staged file, which is read once and never changed.
pub fn read_placed(
    root: &OwnedFd,
    staged: &std::path::Path,
    mode: u32,
    secret: NodeSecret,
) -> PlacedRead {
    read_placed_as(root, staged, (mode, secret), service())
}

/// [`read_placed`] for the user `service`, so a test can name an owner that no test process can
/// make.
pub(crate) fn read_placed_as(
    root: &OwnedFd,
    staged: &std::path::Path,
    (mode, secret): (u32, NodeSecret),
    service: u32,
) -> PlacedRead {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let Ok(mut above) = rustix::fs::openat(root, ".", flags, Mode::empty()) else {
        return PlacedRead::Directory(SecretFault::DirectoryUnread);
    };
    let mut relative = std::path::PathBuf::new();
    for name in ["secrets", Leaf::Node.name()] {
        relative.push(name);
        let opened = match rustix::fs::openat(&above, name, flags, Mode::empty()) {
            Ok(opened) => opened,
            Err(Errno::NOENT) => break,
            Err(Errno::LOOP | Errno::NOTDIR) => {
                return PlacedRead::Directory(not_a_directory(&above, name));
            }
            Err(_) => return PlacedRead::Directory(SecretFault::DirectoryUnread),
        };
        let Ok(found) = rustix::fs::fstat(&opened) else {
            return PlacedRead::Directory(SecretFault::DirectoryUnread);
        };
        // The mode is a `u16` on macOS and a `u32` on Linux.
        #[allow(clippy::useless_conversion)]
        let found_mode = u32::from(found.st_mode) & 0o7777;
        let left = state::backup::directory_mode_left(&relative, found_mode, DIRECTORY_MODE);
        if let Err(fault) = judge_directory(found.st_uid, left, service) {
            return PlacedRead::Directory(fault);
        }
        above = opened;
    }
    let opened = rustix::fs::open(staged, READ_FLAGS, Mode::empty());
    let link =
        || std::fs::symlink_metadata(staged).is_ok_and(|found| found.file_type().is_symlink());
    PlacedRead::Held(read_opened(
        opened,
        link,
        secret.into(),
        Some((service, mode)),
    ))
}

/// The read of the file of `secret` that `opened` opened, where `link` tells a link at its name.
/// With `placed`, the owner and the mode judged are those that a restore gives the file.
fn read_opened(
    opened: rustix::io::Result<OwnedFd>,
    link: impl FnOnce() -> bool,
    secret: ServerSecret,
    placed: Option<(u32, u32)>,
) -> Held {
    read_parts(opened, link, secret, placed).0
}

/// [`read_opened`], with the provider of a client secret.
fn read_parts(
    opened: rustix::io::Result<OwnedFd>,
    link: impl FnOnce() -> bool,
    secret: ServerSecret,
    placed: Option<(u32, u32)>,
) -> (Held, Option<SecretBinding>) {
    let descriptor = match opened {
        Ok(descriptor) => descriptor,
        Err(Errno::NOENT) => return (Held::Unset, None),
        Err(Errno::LOOP) if link() => {
            return (Held::Unreadable(SecretFault::Link), None);
        }
        // A socket, or a device with nothing behind it: not a regular file.
        Err(Errno::NXIO) => return (Held::Unreadable(SecretFault::NotAFile), None),
        Err(_) => return (Held::Unreadable(SecretFault::Unread), None),
    };
    let mut file = File::from(descriptor);
    let Ok(metadata) = file.metadata() else {
        return (Held::Unreadable(SecretFault::Unread), None);
    };
    let (owner, mode) = placed.unwrap_or((metadata.uid(), metadata.mode()));
    let service = placed.map_or_else(service, |(owner, _)| owner);
    let client = secret == ServerSecret::Shared(SharedSecret::OidcClientSecret);
    // The file of a client secret holds its provider beside the value.
    let largest = match client {
        true => CLIENT_SECRET_FILE_MAX,
        false => NodeSecret::LARGEST,
    };
    if let Err(fault) = judge_file_of(
        largest,
        metadata.file_type().is_file(),
        owner,
        mode,
        metadata.size(),
        service,
    ) {
        return (Held::Unreadable(fault), None);
    }
    // A name elsewhere of the same file: another program can hold it, and no check of a directory
    // sees it. A file that a write replaced since the open has no name left, and it reads.
    if matches!(secret, ServerSecret::Shared(_)) && metadata.nlink() > 1 {
        return (Held::Unreadable(SecretFault::HardLink), None);
    }
    // One allocation of a fixed length, wiped at its drop, so no growth leaves a copy behind.
    let mut bytes = Zeroizing::new(vec![0u8; largest + 1]);
    let mut length = 0;
    while length < bytes.len() {
        match file.read(&mut bytes[length..]) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return (Held::Unreadable(SecretFault::Unread), None),
        }
    }
    match length {
        0 => return (Held::Unreadable(SecretFault::Empty), None),
        length if length > largest => {
            return (Held::Unreadable(SecretFault::TooLarge), None);
        }
        length => bytes.truncate(length),
    }
    let mut binding = None;
    if client {
        let Some((value, found)) = split_client_secret_file(&bytes) else {
            return (Held::Unreadable(SecretFault::BadCharacter), None);
        };
        (length, binding) = (value.len(), found);
        bytes.truncate(length);
        match length {
            0 => return (Held::Unreadable(SecretFault::Empty), None),
            length if length > NodeSecret::LARGEST => {
                return (Held::Unreadable(SecretFault::TooLarge), None);
            }
            _ => {}
        }
    }
    let Some(value) = Secret::from_utf8(bytes) else {
        return (Held::Unreadable(SecretFault::NotUtf8), None);
    };
    if secret.check(&value).is_err() {
        return (Held::Unreadable(SecretFault::BadCharacter), None);
    }
    let held = Held::Set {
        value,
        changed_at: metadata.modified().ok(),
    };
    (held, binding)
}

pub(super) fn is_link(above: &OwnedFd, name: &str) -> bool {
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
pub(super) fn service() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The rule of a directory, on its metadata, as a failure of the walk.
pub(super) fn judge(metadata: &std::fs::Metadata) -> Result<(), Failed> {
    judge_directory(metadata.uid(), metadata.mode(), service()).map_err(|fault| Failed {
        step: Step::OpenDirectory,
        cause: Cause::Judged(fault),
    })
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
#[cfg(test)]
pub(crate) fn judge_file(
    regular: bool,
    owner: u32,
    mode: u32,
    size: u64,
    service: u32,
) -> Result<(), SecretFault> {
    judge_file_of(NodeSecret::LARGEST, regular, owner, mode, size, service)
}

/// [`judge_file`] of a file of at most `largest` bytes.
fn judge_file_of(
    largest: usize,
    regular: bool,
    owner: u32,
    mode: u32,
    size: u64,
    service: u32,
) -> Result<(), SecretFault> {
    judge_kept(regular, owner, mode, service)?;
    match size {
        0 => Err(SecretFault::Empty),
        size if size > largest as u64 => Err(SecretFault::TooLarge),
        _ => Ok(()),
    }
}

/// The rule of each file that only the server reads and writes: a regular file, of the user that
/// runs the server, of mode 0600.
pub(super) fn judge_kept(
    regular: bool,
    owner: u32,
    mode: u32,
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
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests;

/// The faults of the files, which change a path of production where a test sets them. The tests
/// of the binary set them in a build with debug assertions alone. They call `fail` alone, so outside
/// the tests of this crate the rest is left out.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[allow(clippy::unwrap_used)]
pub mod hooks;

/// A build without debug assertions holds no fault of the files. A twin of the name of the module
/// makes such a build fail to compile where its gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
mod hooks {}
