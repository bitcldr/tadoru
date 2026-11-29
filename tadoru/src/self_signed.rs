//! The store of the certificate that the node makes, one generation at a time, under the state
//! root.
//!
//! ```text
//! pki/self-signed/
//!   <serial>/key.pem     the key, PKCS #8 PEM, which each renewal keeps
//!   <serial>/chain.pem   the certificate, which signs itself
//!   current              the serial that serves, then the one before it, one to a line
//!   .current.tmp         the next `current`, before its rename
//!   lock                 the flock that each change of the tree holds, and a backup shared
//! ```
//!
//! A generation writes its directory whole and syncs it before anything names it. The rename of
//! `current` is the commit, and the certificate that serves is always the one that the durable
//! `current` names. A commit whose rename or sync fails puts the old `current` back and fails.
//! Where even that fails, the store is unresolved: each later call puts the old `current` back
//! first, and does nothing else until that works, so no sync of the store makes the new pointer
//! durable behind the one that serves. Every directory that a pointer which a crash could leave
//! names stays until a sync settles the pointer.
//!
//! Each step opens relative to the descriptor of its parent with `O_NOFOLLOW`, and judges what it
//! opened: a directory is real, of the user that runs the server, and of mode 0700, and a file is a
//! regular one of mode 0600 within its bound. An entry that the store does not make is left as it
//! is, with a warning, and never read or removed.
//!
//! The locks, in their order: the flock of `lock`, the publishing mutex of `config::Live`, the
//! slots of the listeners, then the mutex of this store. The store calls nothing of the
//! configuration or of the listeners while it holds its mutex. A backup takes the flock alone,
//! shared, from the listing of the tree to its last read (`state::backup::self_signed`), so a
//! change waits for a backup, and no archive holds `lock`.
//!
//! A change holds the flock as a [`Locked`], taken before any lock of its caller. [`Store::lock`]
//! waits for it until one deadline, and gives `Busy` after it. [`Store::try_lock`] does not wait,
//! for a caller that holds the publishing mutex and the slots: the commit of a revision. The drop of
//! a [`Pending`] does no work on the tree, so a drop under those locks waits for nothing either.
//! No cycle forms: a wait for the flock happens only where its
//! taker holds no lock of the server, or the lock of the applier alone, which no holder of the
//! flock waits for. So each wait for the flock ends when the backup or the change that holds it
//! ends, or at its deadline. The names of the store and of its lock are those of `state`, which
//! cannot depend on this crate.

use std::collections::BTreeSet;
use std::ffi::CStr;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::pki_types::pem::PemObject as _;

use crate::certificates;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::self_signed";

pub(crate) mod make;
pub(crate) mod names;

/// The mode of each directory of the store, and of each file. `RawMode` is `u32` on Linux and `u16`
/// on macOS, as `st_mode` is.
const DIRECTORY_MODE: rustix::fs::RawMode = 0o700;
const FILE_MODE: rustix::fs::RawMode = 0o600;
/// The names that the store makes in `pki/self-signed/`, beside the directory of each generation.
const POINTER: &str = "current";
const TEMPORARY: &str = ".current.tmp";
const LOCK: &str = state::backup::self_signed::LOCK;
/// The directory of the store, in `pki/`.
const DIRECTORY: &str = state::backup::self_signed::DIRECTORY;
/// How many times a change opens `lock` again where another file took its name while it waited.
const LOCK_TRIES: usize = 3;
/// How long a change waits for the flock of `lock` at most, from its first try to its last: a
/// backup holds it for the moment of its copy, so the bound bites only a backup that stalls.
pub(crate) const LOCK_BOUND: Duration = Duration::from_secs(30);
/// How often a change that waits tries the flock again.
const LOCK_POLL: Duration = Duration::from_millis(20);
/// The two files of a generation.
const KEY: &str = "key.pem";
const CHAIN: &str = "chain.pem";
/// The longest `current`: two lines of 40 digits each.
const POINTER_BOUND: u64 = 82;
/// The longest key or chain file. A key of P-256 in PEM is about 240 bytes, and its certificate
/// about 800.
const PEM_BOUND: u64 = 64 * 1024;

/// The serial number of a generation, which names its directory: the content octets of the DER
/// INTEGER of the leaf, in lowercase hexadecimal, 1 to 20 octets (RFC 5280 section 4.1.2.2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Serial(String);

impl Serial {
    /// The most octets of a serial number (RFC 5280 section 4.1.2.2).
    pub(crate) const MAX_OCTETS: usize = 20;

    fn of_octets(octets: &[u8]) -> Option<Self> {
        if octets.is_empty() || octets.len() > Self::MAX_OCTETS {
            return None;
        }
        Some(Self(
            octets.iter().map(|octet| format!("{octet:02x}")).collect(),
        ))
    }

    /// A name of 2 to 40 lowercase hexadecimal digits, an even count. Checked before any path is
    /// built from it.
    fn parse(text: &str) -> Option<Self> {
        let fits = (2..=2 * Self::MAX_OCTETS).contains(&text.len())
            && text.len().is_multiple_of(2)
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        fits.then(|| Self(text.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Serial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// When a generation started to be made: the revision that it serves, and a ticket of the store.
/// A commit goes only where its stamp is newer than the stamp of the last rename of `current`, so a
/// stale renewal never renames `current` after a newer one. Not `Clone`: each stamp is one
/// generation's.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Stamp {
    revision: u64,
    ticket: u64,
}

impl Stamp {
    fn mark(&self) -> Mark {
        Mark {
            revision: self.revision,
            ticket: self.ticket,
        }
    }
}

/// The order of a stamp, kept after the stamp: by revision, then by ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Mark {
    revision: u64,
    ticket: u64,
}

/// The last rename of `current` that took, or may have: its mark, and whether a sync of the store
/// made it durable.
#[derive(Debug, Clone, Copy)]
struct Last {
    mark: Mark,
    synced: bool,
}

/// What `current` holds: the serial that serves, and the one before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pointer {
    pub(crate) serving: Serial,
    pub(crate) previous: Option<Serial>,
}

impl Pointer {
    /// The text of `current`: one serial to a line, each line ended by `\n`.
    fn text(&self) -> String {
        match &self.previous {
            Some(previous) => format!("{}\n{}\n", self.serving, previous),
            None => format!("{}\n", self.serving),
        }
    }

    /// Read `current`: one or two lines, each a serial ended by `\n`, and two lines that differ.
    fn read(bytes: &[u8]) -> Result<Self, &'static str> {
        let text = std::str::from_utf8(bytes).map_err(|_| "is not text")?;
        let Some(body) = text.strip_suffix('\n') else {
            return Err("does not end with a new line");
        };
        let mut lines = body.split('\n');
        let serial = |line: Option<&str>| line.and_then(Serial::parse);
        let serving = serial(lines.next()).ok_or("names no serial number on its first line")?;
        let previous = match lines.next() {
            None => None,
            Some(line) => {
                Some(Serial::parse(line).ok_or("names no serial number on its second line")?)
            }
        };
        if lines.next().is_some() {
            return Err("holds more than two lines");
        }
        if previous.as_ref() == Some(&serving) {
            return Err("names the same serial number twice");
        }
        Ok(Self { serving, previous })
    }

    fn names(&self, serial: &Serial) -> bool {
        self.serving == *serial || self.previous.as_ref() == Some(serial)
    }

    fn serials(&self) -> impl Iterator<Item = Serial> {
        std::iter::once(self.serving.clone()).chain(self.previous.clone())
    }
}

/// A generation that reads whole: its key and certificate as the files hold them, judged as every
/// source is, and the serial of its leaf, which is the name of its directory.
#[derive(Debug)]
pub(crate) struct Generation {
    pub(crate) serial: Serial,
    /// The key, PKCS #8 PEM, which a renewal signs the next certificate with.
    pub(crate) key: zeroize::Zeroizing<Vec<u8>>,
    /// The certificate, PEM, as the file holds it. The listeners serve `loaded`, which was read
    /// from it, so only the tests read the text again.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the tests compare the text of the file")
    )]
    pub(crate) chain: Vec<u8>,
    pub(crate) loaded: certificates::Loaded,
}

/// Each step that can fail, for the words of an error and for the faults of a test.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Step {
    OpenRoot,
    OpenDirectory,
    MakeDirectory,
    Lock,
    Read,
    List,
    MakeGeneration,
    WriteKey,
    WriteChain,
    SyncGeneration,
    SyncStore,
    SyncPki,
    SyncRoot,
    StagePointer,
    Rename,
    Unlink,
    Look,
    SyncRename,
    SyncOpen,
    Remove,
    SyncRemoval,
}

impl Step {
    fn words(self) -> &'static str {
        match self {
            Self::OpenRoot => "opening the state root",
            Self::OpenDirectory => "opening a directory of the store",
            Self::MakeDirectory => "making a directory of the store",
            Self::Lock => "taking the lock of the store",
            Self::Read => "reading a file of the store",
            Self::List => "listing the store",
            Self::MakeGeneration => "making the directory of a generation",
            Self::WriteKey => "writing the key of a generation",
            Self::WriteChain => "writing the certificate of a generation",
            Self::SyncGeneration => "syncing the directory of a generation",
            Self::SyncStore | Self::SyncRemoval => "syncing the store",
            Self::SyncPki => "syncing pki",
            Self::SyncRoot => "syncing the state root",
            Self::StagePointer => "writing the next current",
            Self::Rename => "renaming the next current into place",
            Self::Unlink => "removing current",
            Self::Look => "looking at current after a change that gave an error",
            Self::SyncRename => "syncing the change of current",
            Self::SyncOpen => "syncing the store before the start trusts current",
            Self::Remove => "removing a generation",
        }
    }
}

/// Why the store refused or failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum StoreError {
    /// A call of the system failed.
    #[error("{} at {}: {detail}", step.words(), path.display())]
    Failed {
        step: Step,
        path: PathBuf,
        detail: String,
    },
    /// An entry fails a check of its kind, its owner or its mode: a link, a file that is not a
    /// regular one, a wrong mode. Somebody changed it, and the store changes nothing of it.
    #[error("{} {reason}", path.display())]
    Refused { path: PathBuf, reason: String },
    /// The content of an entry does not read: a `current` out of its grammar, a missing file, a
    /// pair that does not serve, a certificate of another serial.
    #[error("{} {reason}", path.display())]
    Damaged { path: PathBuf, reason: String },
    /// A generation of this serial number is in the store already.
    #[error("a generation of the serial number {0} is in the store already")]
    SerialTaken(Serial),
    /// The pair to write does not serve.
    #[error("the new certificate cannot serve: {0}")]
    Unfit(String),
    /// The flock of `lock` stayed held, by a backup or another change, until the deadline of the
    /// wait.
    #[error("{} is busy: another process, such as a backup, held it past {} seconds", path.display(), LOCK_BOUND.as_secs())]
    Busy { path: PathBuf },
    /// The tickets of the store ran out, which takes 2^64 generations.
    #[error("the store of the self-signed certificate has no ticket left")]
    Exhausted,
    /// A commit could not put the old `current` back, and this call could not either, so it did
    /// nothing else.
    #[error("the store of the self-signed certificate cannot put current back: {0}")]
    Unresolved(Box<StoreError>),
}

impl StoreError {
    fn system(step: Step, path: &Path, errno: Errno) -> Self {
        Self::Failed {
            step,
            path: path.to_path_buf(),
            detail: std::io::Error::from(errno).to_string(),
        }
    }

    fn io(step: Step, path: &Path, error: &std::io::Error) -> Self {
        Self::Failed {
            step,
            path: path.to_path_buf(),
            detail: error.to_string(),
        }
    }

    fn refused(path: &Path, reason: impl Into<String>) -> Self {
        Self::Refused {
            path: path.to_path_buf(),
            reason: reason.into(),
        }
    }

    fn damaged(path: &Path, reason: impl Into<String>) -> Self {
        Self::Damaged {
            path: path.to_path_buf(),
            reason: reason.into(),
        }
    }
}

/// Why a commit did not make its generation the one that serves.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CommitError {
    /// A newer generation renamed `current` first, or this one already committed. Nothing was
    /// written.
    Stale,
    /// A step failed. The durable `current` names what it named before, so the certificate that
    /// serves stays. A retry of the same generation passes the check of its stamp.
    Failed(StoreError),
    /// A step failed after the rename may have taken, and the old `current` could not be put back
    /// either. The disk may name the new generation while the old one serves. The caller keeps the
    /// old pair serving and refuses the revision. Each later call of the store puts the old
    /// `current` back first.
    Unresolved(StoreError),
}

impl From<StoreError> for CommitError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Unresolved(error) => Self::Unresolved(*error),
            error => Self::Failed(error),
        }
    }
}

/// What a start found.
#[derive(Debug, Default)]
pub(crate) struct Opened {
    /// The generation that `current` names, or `None` where no `current` is there.
    pub(crate) serving: Option<Arc<Generation>>,
    /// The generation before it, where it reads.
    pub(crate) previous: Option<Serial>,
    /// Why the previous generation was dropped from `current`: its content does not read.
    pub(crate) dropped: Option<StoreError>,
    /// Why the previous generation does not read, where `current` keeps it: a change of its mode
    /// or owner, or a failed call, which somebody can still put right.
    pub(crate) unread: Option<StoreError>,
    /// The directories of generations that nothing named, which the start removed.
    pub(crate) removed: Vec<Serial>,
    /// The entries that the store does not make, left as they are, and why.
    pub(crate) left: Vec<(String, &'static str)>,
}

/// A generation that is written whole and that nothing names yet. A commit can make it the one that
/// serves. Its drop does no work on the tree, so it waits for no backup under any lock of its
/// caller: a refused revision, a dropped candidate and a stale commit leave a directory that the
/// next sweep, the prune of the next commit or the next start removes.
#[derive(Debug)]
pub(crate) struct Pending {
    shared: Arc<Shared>,
    serial: Serial,
    stamp: Stamp,
    /// The digest of the pair that the write put in the directory, which the commit checks before
    /// it renames `current`.
    content: [u8; 32],
}

impl Pending {
    pub(crate) fn serial(&self) -> &Serial {
        &self.serial
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.shared.state().pending.remove(&self.serial);
    }
}

/// What the store knows in memory, under its mutex.
#[derive(Debug, Default)]
struct State {
    /// The next ticket of a stamp, one counter for the store.
    next_ticket: u64,
    /// The last rename of `current` that took or may have.
    last: Option<Last>,
    /// `current` as of the last sync that worked, or as the start read and synced it. The
    /// certificate that serves is the one that it names.
    durable: Option<Pointer>,
    /// Where a commit could not put `durable` back after a rename that took or may have: each
    /// serial of each pointer that the disk may hold. Nothing that they name goes, and nothing
    /// syncs the store, until `durable` is back and synced.
    unresolved: Option<BTreeSet<Serial>>,
    /// The serials of the generations that are written and neither committed nor dropped.
    pending: BTreeSet<Serial>,
    /// The generation that `durable` names first, as the start or the last commit that settled
    /// read it.
    serving: Option<Arc<Generation>>,
}

#[derive(Debug)]
struct Shared {
    state_root: PathBuf,
    state: Mutex<State>,
    #[cfg(test)]
    faults: tests::Faults,
}

/// The store of the generations of the certificate that the node makes.
#[derive(Debug, Clone)]
pub(crate) struct Store {
    shared: Arc<Shared>,
}

/// The directory `pki/self-signed/`, opened, and its path for the words of an error.
#[derive(Debug)]
struct Walk {
    store: OwnedFd,
    store_path: PathBuf,
}

/// The store with the flock of its `lock` held exclusive, until this drops. Each change of the tree
/// runs through one, so its caller takes the flock before any lock of its own.
#[derive(Debug)]
pub(crate) struct Locked {
    store: Store,
    walk: Walk,
    _lock: OwnedFd,
}

/// How a change waits for the flock.
#[derive(Debug, Clone, Copy)]
enum Wait {
    /// Not at all: a lock held elsewhere gives `None`.
    No,
    /// Until this deadline, then `Busy`.
    Until(Instant),
}

impl Store {
    /// [`Store::open_within`] with a wait of [`LOCK_BOUND`], for the tests.
    #[cfg(test)]
    pub(crate) fn open(state_root: &Path) -> Result<(Self, Opened), StoreError> {
        Self::open_within(state_root, LOCK_BOUND)
    }

    /// Open the store under `state_root`, as a start does: see [`Shared::start`], with a wait for
    /// the flock of at most `within`. Only an opened store writes or commits, so a commit always
    /// knows the generation that serves and keeps it as the one before.
    pub(crate) fn open_within(
        state_root: &Path,
        within: Duration,
    ) -> Result<(Self, Opened), StoreError> {
        Self::open_with(
            state_root,
            within,
            #[cfg(test)]
            tests::Faults::default(),
        )
    }

    /// [`Store::open_within`] with `faults`, for a test of a caller.
    #[cfg(test)]
    pub(crate) fn open_with_faults(
        state_root: &Path,
        within: Duration,
        faults: tests::Faults,
    ) -> Result<(Self, Opened), StoreError> {
        Self::open_with(state_root, within, faults)
    }

    fn open_with(
        state_root: &Path,
        within: Duration,
        #[cfg(test)] faults: tests::Faults,
    ) -> Result<(Self, Opened), StoreError> {
        let store = Self {
            shared: Arc::new(Shared {
                state_root: state_root.to_path_buf(),
                state: Mutex::default(),
                #[cfg(test)]
                faults,
            }),
        };
        let opened = store.shared.start(within)?;
        Ok((store, opened))
    }

    /// The path of the store, for the words of a log line.
    pub(crate) fn path(&self) -> PathBuf {
        self.shared.state_root.join("pki").join(DIRECTORY)
    }

    /// A stamp for a generation that the revision `revision` makes, taken before the making starts.
    pub(crate) fn stamp(&self, revision: u64) -> Result<Stamp, StoreError> {
        let mut state = self.shared.state();
        let ticket = state.next_ticket;
        state.next_ticket = ticket.checked_add(1).ok_or(StoreError::Exhausted)?;
        Ok(Stamp { revision, ticket })
    }

    /// The generation that serves: the one that the durable `current` names, or `None` where the
    /// store holds no `current`.
    pub(crate) fn serving(&self) -> Option<Arc<Generation>> {
        self.shared.state().serving.clone()
    }

    /// Take the flock of the store, waiting for it until `within` ends, and give the store held.
    /// With `make`, the tree and `lock` are made where they are missing. `None` where the store is
    /// missing and `make` is false. A flock still held at the end gives `Busy`.
    pub(crate) fn lock(&self, make: bool, within: Duration) -> Result<Option<Locked>, StoreError> {
        self.locked(make, Wait::Until(Instant::now() + within))
    }

    /// Take the flock of the store with no wait, for a caller under the publishing mutex and the
    /// slots. `None` where the flock is held, by a backup or by a change of this process, or where
    /// the store is missing.
    pub(crate) fn try_lock(&self) -> Result<Option<Locked>, StoreError> {
        self.locked(false, Wait::No)
    }

    fn locked(&self, make: bool, wait: Wait) -> Result<Option<Locked>, StoreError> {
        let Some(walk) = self.shared.walk(make)? else {
            if make {
                return Err(StoreError::refused(
                    &self.shared.state_root,
                    "has no store after the store made it",
                ));
            }
            return Ok(None);
        };
        let Some(lock) = self.shared.lock(&walk, wait)? else {
            return Ok(None);
        };
        Ok(Some(Locked {
            store: self.clone(),
            walk,
            _lock: lock,
        }))
    }

    /// [`Locked::write`], with the flock taken first, within [`LOCK_BOUND`].
    #[cfg(test)]
    pub(crate) fn write(
        &self,
        stamp: Stamp,
        key: &[u8],
        chain: &[u8],
    ) -> Result<Pending, StoreError> {
        let locked = self
            .lock(true, LOCK_BOUND)
            .map_err(|error| self.owing(error))?;
        let locked = locked.ok_or_else(|| {
            StoreError::refused(
                &self.shared.state_root,
                "has no store after the store made it",
            )
        })?;
        locked.write(stamp, key, chain)
    }

    /// [`Locked::commit`], with the flock taken first, within [`LOCK_BOUND`].
    #[cfg(test)]
    pub(crate) fn commit(&self, pending: &Pending) -> Result<Arc<Generation>, CommitError> {
        if !Arc::ptr_eq(&pending.shared, &self.shared) {
            return Err(StoreError::refused(&self.path(), "did not write this generation").into());
        }
        let locked = self
            .lock(false, LOCK_BOUND)
            .map_err(|error| owed(&self.shared.state(), error))?
            .ok_or_else(|| {
                owed(
                    &self.shared.state(),
                    StoreError::damaged(&self.path(), "is missing, so the generation is gone"),
                )
            })?;
        locked.commit(pending)
    }

    /// A failure before the store could put `current` back is `Unresolved` while it owes that.
    #[cfg(test)]
    fn owing(&self, error: StoreError) -> StoreError {
        match error {
            StoreError::Unresolved(_) => error,
            error if self.shared.state().unresolved.is_some() => {
                StoreError::Unresolved(Box::new(error))
            }
            error => error,
        }
    }

    #[cfg(test)]
    pub(crate) fn faults(&self) -> &tests::Faults {
        &self.shared.faults
    }
}

impl Locked {
    /// Write the directory of a new generation whole, and sync it: `key` is a PKCS #8 key in PEM,
    /// and `chain` its certificate in PEM. Nothing serves it until [`Locked::commit`].
    ///
    /// The mutex of the store is held from the check of the serial to its note as pending, so no
    /// commit and no prune runs between the directory and its note. An unresolved store puts
    /// `current` back first, because the write syncs the store.
    pub(crate) fn write(
        &self,
        stamp: Stamp,
        key: &[u8],
        chain: &[u8],
    ) -> Result<Pending, StoreError> {
        let (serial, content) = serial_of(key, chain)?;
        let shared = &self.store.shared;
        let walk = &self.walk;
        let mut state = shared.state();
        let named = state
            .durable
            .as_ref()
            .is_some_and(|pointer| pointer.names(&serial));
        let unresolved = state
            .unresolved
            .as_ref()
            .is_some_and(|serials| serials.contains(&serial));
        if named || unresolved || state.pending.contains(&serial) {
            return Err(StoreError::SerialTaken(serial));
        }
        shared.resolve(walk, &mut state)?;
        let path = walk.store_path.join(serial.as_str());
        shared.before(Step::MakeGeneration)?;
        match rustix::fs::mkdirat(
            &walk.store,
            serial.as_str(),
            Mode::from_raw_mode(DIRECTORY_MODE),
        ) {
            Ok(()) => {}
            Err(Errno::EXIST) => return Err(StoreError::SerialTaken(serial)),
            Err(errno) => return Err(StoreError::system(Step::MakeGeneration, &path, errno)),
        }
        shared.after(Step::MakeGeneration);
        let written = shared.fill(walk, &serial, key, chain);
        if let Err(error) = written {
            if shared.alive() {
                let _ = shared.remove_generation(walk, &serial);
                let _ = rustix::fs::fsync(&walk.store);
            }
            return Err(error);
        }
        state.pending.insert(serial.clone());
        Ok(Pending {
            shared: Arc::clone(shared),
            serial,
            stamp,
            content,
        })
    }

    /// Make `pending` the generation that serves, with the rename of `current`, and give it back as
    /// it reads from the disk. The listeners call it under their slots, with the flock taken first.
    ///
    /// `Stale` where a newer stamp renamed `current` first, or where this one committed already.
    /// `Failed` keeps the durable `current`, and a retry of the same `pending` passes the check of
    /// its stamp. A generation whose pair is not the one that its write put there is `Failed`
    /// before `current` moves. `Unresolved` is a failure whose old `current`
    /// could not be put back.
    pub(crate) fn commit(&self, pending: &Pending) -> Result<Arc<Generation>, CommitError> {
        let shared = &self.store.shared;
        let walk = &self.walk;
        // The stamp and the pending note belong to the store that wrote the generation.
        if !Arc::ptr_eq(&pending.shared, shared) {
            return Err(
                StoreError::refused(&self.store.path(), "did not write this generation").into(),
            );
        }
        let mut state = shared.state();
        let mark = pending.stamp.mark();
        if let Some(last) = state.last
            && (mark < last.mark || (mark == last.mark && last.synced))
        {
            return Err(CommitError::Stale);
        }
        // While the store is unresolved, every failure before `resolve` works leaves it so, and
        // `Failed` would claim a durable `current` that the store cannot promise.
        shared
            .resolve(walk, &mut state)
            .map_err(|error| owed(&state, error))?;
        let directory = walk.store_path.join(pending.serial.as_str());
        let generation = shared
            .read_generation(walk, &pending.serial)?
            .ok_or_else(|| StoreError::damaged(&directory, "is missing"))?;
        if generation.loaded.content != pending.content {
            return Err(CommitError::Failed(StoreError::damaged(
                &directory,
                "holds another pair than the one written there",
            )));
        }
        let generation = Arc::new(generation);
        let pointer = Pointer {
            serving: pending.serial.clone(),
            previous: state
                .durable
                .as_ref()
                .map(|durable| durable.serving.clone())
                .filter(|serving| *serving != pending.serial),
        };
        match shared.put_pointer(walk, Some(&pointer)) {
            Ok(()) => {}
            Err(Put::NotChanged(error)) => return Err(CommitError::Failed(error)),
            Err(Put::Uncertain(error)) => {
                // The rename took or may have, and a crash may keep it or not. The certificate
                // that serves stays the durable one, so its pointer goes back, and nothing that
                // either names goes until a sync settles which one the disk holds.
                state.last = Some(Last {
                    mark,
                    synced: false,
                });
                let mut serials: BTreeSet<Serial> = pointer.serials().collect();
                serials.extend(state.durable.iter().flat_map(Pointer::serials));
                state
                    .unresolved
                    .get_or_insert_with(BTreeSet::new)
                    .extend(serials);
                return match shared.resolve(walk, &mut state) {
                    Ok(()) => Err(CommitError::Failed(error)),
                    Err(_) => Err(CommitError::Unresolved(error)),
                };
            }
        }
        state.last = Some(Last { mark, synced: true });
        state.durable = Some(pointer);
        state.serving = Some(Arc::clone(&generation));
        shared.prune(walk, &state);
        Ok(generation)
    }

    /// Put `current` back where the store owes that, then remove every directory of a generation
    /// that no pointer names and nothing pends: those of the dropped candidates. A failure of a
    /// removal warns, and the next sweep, commit or start tries again.
    pub(crate) fn sweep(&self) -> Result<(), StoreError> {
        let shared = &self.store.shared;
        let mut state = shared.state();
        shared.resolve(&self.walk, &mut state)?;
        shared.prune(&self.walk, &state);
        Ok(())
    }
}

/// Open `lock` of the store, made where it is missing, with no link followed, and judge it a
/// regular file. The answer holds its `fstat`.
fn open_lock(walk: &Walk, path: &Path) -> Result<(OwnedFd, rustix::fs::Stat), StoreError> {
    let file = rustix::fs::openat(
        &walk.store,
        LOCK,
        OFlags::RDONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::from_raw_mode(FILE_MODE),
    )
    .map_err(|errno| match errno {
        Errno::LOOP => StoreError::refused(path, "is a symbolic link, and the store follows none"),
        errno => StoreError::system(Step::Lock, path, errno),
    })?;
    let stat =
        rustix::fs::fstat(&file).map_err(|errno| StoreError::system(Step::Lock, path, errno))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(StoreError::refused(path, "is not a regular file"));
    }
    Ok((file, stat))
}

/// A failure before the store could put `current` back: `Unresolved` while it still owes that,
/// whatever step failed, and `Failed` where it owes nothing.
fn owed(state: &State, error: StoreError) -> CommitError {
    match error {
        StoreError::Unresolved(error) => CommitError::Unresolved(*error),
        error if state.unresolved.is_some() => CommitError::Unresolved(error),
        error => CommitError::Failed(error),
    }
}

/// The serial of the leaf of `chain` and the digest of the pair, where `key` is its key in PKCS #8
/// PEM and the pair serves.
fn serial_of(key: &[u8], chain: &[u8]) -> Result<(Serial, [u8; 32]), StoreError> {
    let key = PrivatePkcs8KeyDer::from_pem_slice(key)
        .map_err(|error| StoreError::Unfit(format!("the key is not PKCS #8 PEM: {error}")))?;
    let loaded = certificates::issued(chain, key.secret_pkcs8_der()).map_err(StoreError::Unfit)?;
    let serial = leaf_serial(&loaded).map_err(StoreError::Unfit)?;
    Ok((serial, loaded.content))
}

fn leaf_serial(loaded: &certificates::Loaded) -> Result<Serial, String> {
    let leaf = loaded.leaf();
    let (_, parsed) =
        x509_parser::parse_x509_certificate(&leaf).map_err(|error| error.to_string())?;
    Serial::of_octets(parsed.tbs_certificate.raw_serial())
        .ok_or_else(|| String::from("its serial number is not 1 to 20 octets"))
}

/// Where a change of `current` stopped.
enum Put {
    /// `current` is as it was: the change failed before its rename or unlink, or a look after an
    /// error proved that it did not take.
    NotChanged(StoreError),
    /// The rename or the unlink took, or may have, and no sync made it durable.
    Uncertain(StoreError),
}

impl Shared {
    /// The mutex of the store.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What a start reads: the generation that `current` names, checked whole before anything is
    /// removed. A `current` that does not read, or that names a generation that does not read,
    /// stops the start and leaves the store as it is.
    ///
    /// The visible `current` may be a rename that a stopped process never synced. So the store is
    /// synced before the start trusts it, and a failed sync stops the start with every directory
    /// kept. Then the start removes the temporary file and every directory of a generation that
    /// nothing names.
    fn start(&self, within: Duration) -> Result<Opened, StoreError> {
        let mut state = self.state();
        let mut opened = Opened::default();
        let Some(walk) = self.walk(false)? else {
            return Ok(opened);
        };
        let Some(_lock) = self.lock(&walk, Wait::Until(Instant::now() + within))? else {
            return Err(StoreError::Busy {
                path: walk.store_path.join(LOCK),
            });
        };
        let pointer_path = walk.store_path.join(POINTER);
        let pointer = match self.read_file(&walk.store, POINTER, &pointer_path, POINTER_BOUND)? {
            None => None,
            Some(bytes) => Some(
                Pointer::read(&bytes)
                    .map_err(|reason| StoreError::damaged(&pointer_path, reason))?,
            ),
        };
        let mut repair = None;
        if let Some(pointer) = &pointer {
            let path = walk.store_path.join(pointer.serving.as_str());
            let serving = self
                .read_generation(&walk, &pointer.serving)?
                .ok_or_else(|| StoreError::damaged(&path, "is missing, and current names it"))?;
            opened.serving = Some(Arc::new(serving));
            if let Some(previous) = &pointer.previous {
                let path = walk.store_path.join(previous.as_str());
                let read = self.read_generation(&walk, previous).and_then(|read| {
                    read.map(drop).ok_or_else(|| {
                        StoreError::damaged(&path, "is missing, and current names it")
                    })
                });
                match read {
                    Ok(()) => opened.previous = Some(previous.clone()),
                    // Content that does not read cannot come back, so `current` loses the line,
                    // and the warning does not come back at each start.
                    Err(error @ StoreError::Damaged { .. }) => {
                        tracing::warn!(target: TARGET, %error, "the generation before the self-signed certificate that serves does not read, and current drops it");
                        repair = Some(Pointer {
                            serving: pointer.serving.clone(),
                            previous: None,
                        });
                        opened.dropped = Some(error);
                    }
                    // A mode, an owner or a failed call can be put right, so the line and the
                    // directory stay.
                    Err(error) => {
                        tracing::warn!(target: TARGET, %error, "the generation before the self-signed certificate that serves does not read, and current keeps it");
                        opened.unread = Some(error);
                    }
                }
            }
        }
        // The pointer that the start read is the one that it serves, so it is made durable before
        // the start trusts it, and before anything that another pointer could name goes.
        self.sync(&walk.store, &walk.store_path, Step::SyncOpen)?;
        let mut kept = pointer;
        if let Some(repaired) = repair {
            match self.put_pointer(&walk, Some(&repaired)) {
                Ok(()) => kept = Some(repaired),
                // The rename may have taken. Either pointer serves the same generation, and the
                // one with both lines names every directory that the other does, so the clean-up
                // keeps them all.
                Err(Put::NotChanged(error) | Put::Uncertain(error)) => {
                    tracing::warn!(target: TARGET, %error, "current keeps the generation before the one that serves, which does not read");
                }
            }
        }
        self.clean(&walk, kept.as_ref(), &mut opened);
        state.durable = kept;
        state.serving = opened.serving.clone();
        Ok(opened)
    }

    /// Put `durable` back as `current`, where a commit could not, and sync it. Until that works,
    /// the store does nothing else: each call that changes the tree comes here first.
    fn resolve(&self, walk: &Walk, state: &mut State) -> Result<(), StoreError> {
        if state.unresolved.is_none() {
            return Ok(());
        }
        match self.put_pointer(walk, state.durable.as_ref()) {
            Ok(()) => {
                state.unresolved = None;
                Ok(())
            }
            Err(Put::NotChanged(error) | Put::Uncertain(error)) => {
                Err(StoreError::Unresolved(Box::new(error)))
            }
        }
    }

    /// Open `pki/` and `pki/self-signed/`, each relative to the one above, with no link followed,
    /// and judge each. With `make`, a missing one is made with mode 0700, and the parent of each is
    /// synced at every call, so a call after one whose sync failed syncs it again. `None` where one
    /// is missing and `make` is false.
    fn walk(&self, make: bool) -> Result<Option<Walk>, StoreError> {
        self.before(Step::OpenRoot)?;
        let root = rustix::fs::open(
            &self.state_root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| StoreError::system(Step::OpenRoot, &self.state_root, errno))?;
        let pki_path = self.state_root.join("pki");
        let Some(pki) = self.directory(&root, "pki", &pki_path, make, Step::SyncRoot)? else {
            return Ok(None);
        };
        let store_path = pki_path.join(DIRECTORY);
        let Some(store) = self.directory(&pki, DIRECTORY, &store_path, make, Step::SyncPki)? else {
            return Ok(None);
        };
        Ok(Some(Walk { store, store_path }))
    }

    fn directory(
        &self,
        above: &OwnedFd,
        name: &str,
        path: &Path,
        make: bool,
        sync: Step,
    ) -> Result<Option<OwnedFd>, StoreError> {
        let mut made = false;
        if make {
            self.before(Step::MakeDirectory)?;
            match rustix::fs::mkdirat(above, name, Mode::from_raw_mode(DIRECTORY_MODE)) {
                Ok(()) => made = true,
                Err(Errno::EXIST) => {}
                Err(errno) => return Err(StoreError::system(Step::MakeDirectory, path, errno)),
            }
        }
        let Some(directory) = self.open_directory(above, name, path)? else {
            return Ok(None);
        };
        if made {
            // The umask can only narrow the mode, and the store reads a directory of exactly 0700.
            rustix::fs::fchmod(&directory, Mode::from_raw_mode(DIRECTORY_MODE))
                .map_err(|errno| StoreError::system(Step::MakeDirectory, path, errno))?;
        }
        judge_directory(&directory, path)?;
        // The entry of a directory is durable only once its parent is synced. One that exists may
        // be one that an earlier call made and failed to sync, so its parent is synced too.
        if make {
            self.sync(above, path, sync)?;
        }
        Ok(Some(directory))
    }

    /// Open the directory `name` of `above`, with no link followed. `None` where it is missing.
    fn open_directory(
        &self,
        above: &OwnedFd,
        name: &str,
        path: &Path,
    ) -> Result<Option<OwnedFd>, StoreError> {
        self.before(Step::OpenDirectory)?;
        match rustix::fs::openat(
            above,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(directory) => Ok(Some(directory)),
            Err(Errno::NOENT) => Ok(None),
            Err(Errno::LOOP | Errno::NOTDIR) => Err(StoreError::refused(
                path,
                match is_link(above, name) {
                    true => "is a symbolic link, and the store follows none",
                    false => "is not a directory",
                },
            )),
            Err(errno) => Err(StoreError::system(Step::OpenDirectory, path, errno)),
        }
    }

    /// Hold the flock of `lock`, exclusive, until the descriptor drops. The file is made where it
    /// is missing. A `flock` holds an inode and not a name, so a hold checks that the name still
    /// names the inode that it locked, and opens the name again where it does not, up to
    /// [`LOCK_TRIES`] times: a backup that holds the file now under the name holds this change off
    /// too. Every try of one hold shares one deadline, after which it gives
    /// `Busy`; with `Wait::No` a flock held elsewhere gives `None` at once. The first wait of a
    /// hold says so in the log, once.
    fn lock(&self, walk: &Walk, wait: Wait) -> Result<Option<OwnedFd>, StoreError> {
        let path = walk.store_path.join(LOCK);
        self.before(Step::Lock)?;
        let mut told = false;
        for _ in 0..LOCK_TRIES {
            let (file, locked) = open_lock(walk, &path)?;
            loop {
                match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
                    Ok(()) => break,
                    Err(Errno::WOULDBLOCK) => {
                        #[cfg(test)]
                        self.faults.found_locked();
                        let Wait::Until(deadline) = wait else {
                            return Ok(None);
                        };
                        let now = Instant::now();
                        if now >= deadline {
                            return Err(StoreError::Busy { path });
                        }
                        if !told {
                            told = true;
                            tracing::warn!(target: TARGET, lock = %path.display(), "the store of the self-signed certificate is busy, and this change waits for it");
                        }
                        std::thread::sleep(LOCK_POLL.min(deadline - now));
                    }
                    Err(errno) => return Err(StoreError::system(Step::Lock, &path, errno)),
                }
            }
            match rustix::fs::statat(&walk.store, LOCK, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(named) if (named.st_dev, named.st_ino) == (locked.st_dev, locked.st_ino) => {
                    return Ok(Some(file));
                }
                Ok(_) | Err(Errno::NOENT) => continue,
                Err(errno) => return Err(StoreError::system(Step::Lock, &path, errno)),
            }
        }
        Err(StoreError::refused(
            &path,
            "took another file under its name each time a change waited for its lock, and only \
             the server makes it",
        ))
    }

    /// The bytes of the file `name` of `directory`, at most `bound`, or `None` where it is missing.
    /// The file is opened with no wait and no link followed, and judged on its descriptor before a
    /// read: a regular file, of the user that runs the server, of mode 0600.
    fn read_file(
        &self,
        directory: &OwnedFd,
        name: &str,
        path: &Path,
        bound: u64,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        self.before(Step::Read)?;
        let descriptor = match rustix::fs::openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(descriptor) => descriptor,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) => {
                return Err(StoreError::refused(
                    path,
                    "is a symbolic link, and the store follows none",
                ));
            }
            // A socket, or a device with nothing behind it.
            Err(Errno::NXIO) => return Err(StoreError::refused(path, "is not a regular file")),
            Err(errno) => return Err(StoreError::system(Step::Read, path, errno)),
        };
        let file = File::from(descriptor);
        let metadata = file
            .metadata()
            .map_err(|error| StoreError::io(Step::Read, path, &error))?;
        if !metadata.file_type().is_file() {
            return Err(StoreError::refused(path, "is not a regular file"));
        }
        if metadata.uid() != euid() {
            return Err(StoreError::refused(
                path,
                "is not of the user that runs the server",
            ));
        }
        // `mode_t` is a `u32` on Linux and a `u16` on macOS.
        #[allow(clippy::useless_conversion)]
        let file_mode = u32::from(FILE_MODE);
        if metadata.mode() & 0o7777 != file_mode {
            return Err(StoreError::refused(path, "does not have mode 0600"));
        }
        let mut bytes = Vec::new();
        file.take(bound + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| StoreError::io(Step::Read, path, &error))?;
        if bytes.len() as u64 > bound {
            return Err(StoreError::damaged(
                path,
                format!("is longer than {bound} bytes"),
            ));
        }
        Ok(Some(bytes))
    }

    /// The generation `serial`, read whole and judged: its directory, its key and its certificate,
    /// a pair that serves, and a leaf of the same serial. `None` where its directory is missing.
    fn read_generation(
        &self,
        walk: &Walk,
        serial: &Serial,
    ) -> Result<Option<Generation>, StoreError> {
        let path = walk.store_path.join(serial.as_str());
        let Some(directory) = self.open_directory(&walk.store, serial.as_str(), &path)? else {
            return Ok(None);
        };
        judge_directory(&directory, &path)?;
        let must = |name: &str| -> Result<Vec<u8>, StoreError> {
            let file = path.join(name);
            self.read_file(&directory, name, &file, PEM_BOUND)?
                .ok_or_else(|| StoreError::damaged(&file, "is missing"))
        };
        let key = zeroize::Zeroizing::new(must(KEY)?);
        let chain = must(CHAIN)?;
        let der = PrivatePkcs8KeyDer::from_pem_slice(&key)
            .map_err(|_| StoreError::damaged(&path.join(KEY), "holds no PKCS #8 key in PEM"))?;
        let loaded = certificates::issued(&chain, der.secret_pkcs8_der())
            .map_err(|reason| StoreError::damaged(&path, format!("does not serve: {reason}")))?;
        let found = leaf_serial(&loaded).map_err(|reason| StoreError::damaged(&path, reason))?;
        if found != *serial {
            return Err(StoreError::damaged(
                &path,
                format!("holds a certificate of the serial number {found}"),
            ));
        }
        Ok(Some(Generation {
            serial: serial.clone(),
            key,
            chain,
            loaded,
        }))
    }

    /// Write the key and the certificate into the new directory of `serial`, each synced, then sync
    /// the directory and the store.
    fn fill(
        &self,
        walk: &Walk,
        serial: &Serial,
        key: &[u8],
        chain: &[u8],
    ) -> Result<(), StoreError> {
        let path = walk.store_path.join(serial.as_str());
        let directory = self
            .open_directory(&walk.store, serial.as_str(), &path)?
            .ok_or_else(|| StoreError::damaged(&path, "went right after the store made it"))?;
        rustix::fs::fchmod(&directory, Mode::from_raw_mode(DIRECTORY_MODE))
            .map_err(|errno| StoreError::system(Step::MakeGeneration, &path, errno))?;
        self.create(&directory, KEY, &path.join(KEY), key, Step::WriteKey)?;
        self.create(
            &directory,
            CHAIN,
            &path.join(CHAIN),
            chain,
            Step::WriteChain,
        )?;
        self.sync(&directory, &path, Step::SyncGeneration)?;
        self.sync(&walk.store, &walk.store_path, Step::SyncStore)
    }

    /// Make the file `name` of `directory`, which must not exist, with mode 0600, and write and sync
    /// `bytes` into it. Returns the device and the inode of the file.
    fn create(
        &self,
        directory: &OwnedFd,
        name: &str,
        path: &Path,
        bytes: &[u8],
        step: Step,
    ) -> Result<(u64, u64), StoreError> {
        self.before(step)?;
        let descriptor = rustix::fs::openat(
            directory,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(FILE_MODE),
        )
        .map_err(|errno| StoreError::system(step, path, errno))?;
        rustix::fs::fchmod(&descriptor, Mode::from_raw_mode(FILE_MODE))
            .map_err(|errno| StoreError::system(step, path, errno))?;
        let mut file = File::from(descriptor);
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| StoreError::io(step, path, &error))?;
        self.after(step);
        let metadata = file
            .metadata()
            .map_err(|error| StoreError::io(step, path, &error))?;
        Ok((metadata.dev(), metadata.ino()))
    }

    /// Write `pointer` as `current`: the temporary file synced, its rename, and the sync of the
    /// store. `None` removes `current`, for the restore of a store that had none.
    ///
    /// A rename or an unlink that gives an error may still have taken. Only a look that proves it
    /// did not, by `ENOENT` or another inode at the name, makes the change `NotChanged`. A look
    /// that fails proves nothing, so the change is `Uncertain`, as one whose sync failed is.
    fn put_pointer(&self, walk: &Walk, pointer: Option<&Pointer>) -> Result<(), Put> {
        let store = &walk.store;
        let path = walk.store_path.join(POINTER);
        let Some(pointer) = pointer else {
            let unlinked = self.before(Step::Unlink).and_then(|()| {
                match rustix::fs::unlinkat(store, POINTER, AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => self.after_fails(Step::Unlink),
                    Err(errno) => Err(StoreError::system(Step::Unlink, &path, errno)),
                }
            });
            if let Err(error) = unlinked {
                match self.look(store) {
                    // Gone: the unlink took.
                    Some(None) => {}
                    Some(Some(_)) => return Err(Put::NotChanged(error)),
                    None => return Err(Put::Uncertain(error)),
                }
            }
            return self
                .sync(store, &walk.store_path, Step::SyncRename)
                .map_err(Put::Uncertain);
        };
        let temporary = walk.store_path.join(TEMPORARY);
        let staged = self
            .remove_temporary(walk)
            .and_then(|()| {
                self.create(
                    store,
                    TEMPORARY,
                    &temporary,
                    pointer.text().as_bytes(),
                    Step::StagePointer,
                )
            })
            .map_err(Put::NotChanged)?;
        let renamed = self.before(Step::Rename).and_then(|()| {
            rustix::fs::renameat(store, TEMPORARY, store, POINTER)
                .map_err(|errno| StoreError::system(Step::Rename, &path, errno))
                .and_then(|()| self.after_fails(Step::Rename))
        });
        if let Err(error) = renamed {
            match self.look(store) {
                Some(Some(found)) if found == staged => {}
                Some(_) => {
                    if self.alive() {
                        let _ = self.remove_temporary(walk);
                    }
                    return Err(Put::NotChanged(error));
                }
                None => return Err(Put::Uncertain(error)),
            }
        }
        self.sync(store, &walk.store_path, Step::SyncRename)
            .map_err(Put::Uncertain)
    }

    /// The device and the inode at `current`, `Some(None)` where nothing is there, and `None`
    /// where the look fails and proves nothing.
    fn look(&self, store: &OwnedFd) -> Option<Option<(u64, u64)>> {
        self.before(Step::Look).ok()?;
        match rustix::fs::statat(store, POINTER, AtFlags::SYMLINK_NOFOLLOW) {
            // The widths differ between systems, so the casts are not needless everywhere.
            #[allow(clippy::unnecessary_cast)]
            Ok(stat) => Some(Some((stat.st_dev as u64, stat.st_ino as u64))),
            Err(Errno::NOENT) => Some(None),
            Err(_) => None,
        }
    }

    fn remove_temporary(&self, walk: &Walk) -> Result<(), StoreError> {
        let path = walk.store_path.join(TEMPORARY);
        // A process that a test stopped changes nothing more.
        if !self.alive() {
            return Err(StoreError::system(Step::StagePointer, &path, Errno::IO));
        }
        match rustix::fs::unlinkat(&walk.store, TEMPORARY, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(errno) => Err(StoreError::system(
                Step::StagePointer,
                &walk.store_path.join(TEMPORARY),
                errno,
            )),
        }
    }

    /// Each entry of the store, as the store sees it.
    fn entries(&self, walk: &Walk) -> Result<Vec<Entry>, StoreError> {
        self.before(Step::List)?;
        let listing = rustix::fs::Dir::read_from(&walk.store)
            .map_err(|errno| StoreError::system(Step::List, &walk.store_path, errno))?;
        let mut entries = Vec::new();
        for entry in listing {
            let entry =
                entry.map_err(|errno| StoreError::system(Step::List, &walk.store_path, errno))?;
            let name: &CStr = entry.file_name();
            let Ok(name) = name.to_str() else {
                entries.push(Entry::Other(
                    name.to_string_lossy().into_owned(),
                    "is not a name of the store",
                ));
                continue;
            };
            if matches!(name, "." | ".." | POINTER | LOCK) {
                continue;
            }
            if name == TEMPORARY {
                entries.push(Entry::Temporary);
                continue;
            }
            let Some(serial) = Serial::parse(name) else {
                entries.push(Entry::Other(name.to_owned(), "is not a name of the store"));
                continue;
            };
            // A directory of ours alone: real, of the user that runs the server, of mode 0700.
            let ours = rustix::fs::statat(&walk.store, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(
                |stat| {
                    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
                        && stat.st_uid == euid()
                        && stat.st_mode & 0o7777 == DIRECTORY_MODE
                },
            );
            match ours {
                true => entries.push(Entry::Generation(serial)),
                false => entries.push(Entry::Other(
                    name.to_owned(),
                    "is not a directory of mode 0700 that the store made",
                )),
            }
        }
        Ok(entries)
    }

    /// Remove the directory of `serial`: each entry in it, then the directory. Nothing is
    /// followed, so a link in it goes and what it points at stays. A directory in it is one that
    /// the store never makes, so the removal is refused before it unlinks anything.
    fn remove_generation(&self, walk: &Walk, serial: &Serial) -> Result<(), StoreError> {
        let path = walk.store_path.join(serial.as_str());
        self.before(Step::Remove)?;
        let Some(directory) = self.open_directory(&walk.store, serial.as_str(), &path)? else {
            return Ok(());
        };
        let listing = rustix::fs::Dir::read_from(&directory)
            .map_err(|errno| StoreError::system(Step::Remove, &path, errno))?;
        let mut names = Vec::new();
        for entry in listing {
            let entry = entry.map_err(|errno| StoreError::system(Step::Remove, &path, errno))?;
            let name = entry.file_name().to_owned();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            let inner = rustix::fs::statat(&directory, name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|errno| StoreError::system(Step::Remove, &path, errno))?;
            if FileType::from_raw_mode(inner.st_mode) == FileType::Directory {
                return Err(StoreError::refused(
                    &path,
                    "holds a directory, which the store never makes",
                ));
            }
            names.push(name);
        }
        for name in names {
            match rustix::fs::unlinkat(&directory, name.as_c_str(), AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(errno) => return Err(StoreError::system(Step::Remove, &path, errno)),
            }
        }
        match rustix::fs::unlinkat(&walk.store, serial.as_str(), AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(errno) => Err(StoreError::system(Step::Remove, &path, errno)),
        }
    }

    /// Remove every directory of ours that `state` neither names nor holds as pending, each on its
    /// own, then sync the store where any went. Only after a sync of `current` that worked. Best
    /// effort: what stays goes at the next commit or start.
    fn prune(&self, walk: &Walk, state: &State) {
        let entries = match self.entries(walk) {
            Ok(entries) => entries,
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "an old generation of the self-signed certificate stays until the next commit or start");
                return;
            }
        };
        let mut removed = false;
        for entry in entries {
            let Entry::Generation(serial) = entry else {
                continue;
            };
            let named = state
                .durable
                .as_ref()
                .is_some_and(|pointer| pointer.names(&serial));
            if named || state.pending.contains(&serial) {
                continue;
            }
            match self.remove_generation(walk, &serial) {
                Ok(()) => removed = true,
                Err(error) => {
                    tracing::warn!(target: TARGET, %error, generation = %serial, "an old generation of the self-signed certificate stays until the next commit or start");
                }
            }
        }
        if removed && let Err(error) = self.sync(&walk.store, &walk.store_path, Step::SyncRemoval) {
            tracing::warn!(target: TARGET, %error, "a removal of an old generation may come back after a crash, and the next start removes it again");
        }
    }

    /// The clean-up of a start, after its checks and its sync: the temporary file, and each
    /// directory of ours that `kept` does not name. Best effort: what stays is removed by the next
    /// start, and a failure here stops nothing.
    fn clean(&self, walk: &Walk, kept: Option<&Pointer>, opened: &mut Opened) {
        let entries = match self.entries(walk) {
            Ok(entries) => entries,
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "the start did not clean the store of the self-signed certificate");
                return;
            }
        };
        let mut changed = false;
        for entry in entries {
            match entry {
                Entry::Temporary => match self.remove_temporary(walk) {
                    Ok(()) => changed = true,
                    Err(error) => {
                        tracing::warn!(target: TARGET, %error, "the next current of a write that stopped stays")
                    }
                },
                Entry::Generation(serial) => {
                    if kept.is_some_and(|pointer| pointer.names(&serial)) {
                        continue;
                    }
                    match self.remove_generation(walk, &serial) {
                        Ok(()) => {
                            tracing::info!(target: TARGET, generation = %serial, "removed a generation of the self-signed certificate that nothing names");
                            opened.removed.push(serial);
                            changed = true;
                        }
                        Err(error) => {
                            tracing::warn!(target: TARGET, %error, generation = %serial, "a generation of the self-signed certificate that nothing names stays")
                        }
                    }
                }
                Entry::Other(name, why) => {
                    tracing::warn!(target: TARGET, entry = %walk.store_path.join(&name).display(), why, "left an entry that the store of the self-signed certificate does not make");
                    opened.left.push((name, why));
                }
            }
        }
        opened.removed.sort();
        opened.left.sort();
        if changed && let Err(error) = self.sync(&walk.store, &walk.store_path, Step::SyncRemoval) {
            tracing::warn!(target: TARGET, %error, "a removal of the start may come back after a crash, and the next start removes it again");
        }
    }

    fn sync(&self, directory: &OwnedFd, path: &Path, step: Step) -> Result<(), StoreError> {
        self.before(step)?;
        rustix::fs::fsync(directory).map_err(|errno| StoreError::system(step, path, errno))
    }

    #[cfg(test)]
    fn before(&self, step: Step) -> Result<(), StoreError> {
        self.faults.before(step)
    }

    #[cfg(not(test))]
    #[inline]
    fn before(&self, _step: Step) -> Result<(), StoreError> {
        Ok(())
    }

    #[cfg(test)]
    fn after(&self, step: Step) {
        self.faults.after(step);
    }

    #[cfg(not(test))]
    #[inline]
    fn after(&self, _step: Step) {}

    /// An error after a step that did its work, as a call of the system that took and still gave
    /// an error. Only a test makes one.
    #[cfg(test)]
    fn after_fails(&self, step: Step) -> Result<(), StoreError> {
        self.faults.after_fails(step)
    }

    #[cfg(not(test))]
    #[inline]
    fn after_fails(&self, _step: Step) -> Result<(), StoreError> {
        Ok(())
    }

    /// Whether clean-up runs. A test stops the store dead to model a process that stopped.
    #[cfg(test)]
    fn alive(&self) -> bool {
        self.faults.alive()
    }

    #[cfg(not(test))]
    #[inline]
    fn alive(&self) -> bool {
        true
    }
}

/// One entry of `pki/self-signed/`, beside `current` and `lock`.
enum Entry {
    Temporary,
    Generation(Serial),
    /// An entry that the store does not make, and why.
    Other(String, &'static str),
}

/// The rule of a directory of the store, on its descriptor: of the user that runs the server, and
/// of mode 0700.
fn judge_directory(directory: &OwnedFd, path: &Path) -> Result<(), StoreError> {
    let stat = rustix::fs::fstat(directory)
        .map_err(|errno| StoreError::system(Step::OpenDirectory, path, errno))?;
    if stat.st_uid != euid() {
        return Err(StoreError::refused(
            path,
            "is not of the user that runs the server",
        ));
    }
    if stat.st_mode & 0o7777 != DIRECTORY_MODE {
        return Err(StoreError::refused(path, "does not have mode 0700"));
    }
    Ok(())
}

fn is_link(above: &OwnedFd, name: &str) -> bool {
    rustix::fs::statat(above, name, AtFlags::SYMLINK_NOFOLLOW)
        .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Symlink)
}

/// The effective user of the process, which runs the server and owns every entry of the store.
fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests;
