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
//!   lock.<pid>-<n>.new   a new `lock`, of mode 0600 before its link at `lock`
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
//! Each step opens relative to the descriptor of its parent with no link followed, and a directory
//! (`pki/`, the store, a generation) with no mount crossed either, and judges what it opened: a directory is real, of the user that runs the server, and of mode 0700, and a file is a
//! regular one of mode 0600 within its bound. An entry that the store does not make is left as it
//! is, with a warning, and never read or removed.
//!
//! The locks, in their order: the flock of `lock`, the publishing mutex of `settings::Live`, the
//! slots of the listeners, then the mutex of this store. The store calls nothing of the
//! configuration or of the listeners while it holds its mutex. A backup takes the flock alone,
//! shared, from the listing of the tree to its last read (`state::backup::self_signed`), so a
//! change waits for a backup, and no archive holds `lock`.
//!
//! A change holds the flock as a [`Locked`], taken before any lock of its caller. [`Store::lock`]
//! waits for it until one deadline, and gives `Busy` after it. That deadline also admits work: a
//! start or a lock that comes past it, or takes the flock past it, makes no directory and no lock
//! file, cleans nothing and writes nothing. [`Store::try_lock`] does not wait,
//! for a caller that holds the publishing mutex and the slots: the commit of a revision. The drop of
//! a [`Pending`] does no work on the tree, so a drop under those locks waits for nothing either.
//! No cycle forms: a wait for the flock happens only where its
//! taker holds no lock of the server, or the lock of the applier alone, which no holder of the
//! flock waits for. So each wait for the flock ends when the backup or the change that holds it
//! ends, or at its deadline. The names of the store and of its lock are those of `state`, which
//! cannot depend on this crate.
//!
//! The same code keeps a second store, `pki/transfer-client/`, the client identity of zone
//! transfers ([`Kind::TransferClient`]), with its own `lock`. Its `current` names one generation
//! alone, and a start that finds the generation in force unreadable goes on and removes only
//! `.current.tmp`, so a replace can still write over it. The two stores share no lock, and no code
//! holds both.

use std::collections::BTreeSet;
use std::ffi::CStr;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::pki_types::pem::PemObject as _;

use crate::certificates;

/// The target of each log event of both stores: the path that this module had in the binary. The
/// words of an event name the store that it is about.
const TARGET: &str = "tadoru::self_signed";

/// Which store of `pki/` this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// `pki/self-signed/`, the certificate that the listeners serve where `tls_self_signed` asks.
    SelfSigned,
    /// `pki/transfer-client/`, the client identity of zone transfers.
    TransferClient,
}

impl Kind {
    /// The directory of the store, in `pki/`. The names are those of `state`, which copies both.
    pub(crate) fn directory(self) -> &'static str {
        match self {
            Self::SelfSigned => state::backup::self_signed::DIRECTORY,
            Self::TransferClient => state::backup::self_signed::TRANSFER_CLIENT,
        }
    }

    /// What the store holds, as its words name it.
    fn noun(self) -> &'static str {
        match self {
            Self::SelfSigned => "the self-signed certificate",
            Self::TransferClient => "the client identity of transfers",
        }
    }

    /// Whether `current` names one generation alone, with no line for the one before it.
    fn one_generation(self) -> bool {
        self == Self::TransferClient
    }

    /// What `bytes`, the content of `current` of this store, name: the one rule of every reader. The
    /// error says why they name nothing.
    pub(crate) fn pointer(self, bytes: &[u8]) -> Result<Pointer, &'static str> {
        // Only the store of the client identity writes the mark, so only it reads it so.
        if self.one_generation() && bytes == UNSETTLED.as_bytes() {
            return Err(
                "holds the mark of a replace that stopped before it settled, over an identity \
                 that did not read. Only a replace makes a new one",
            );
        }
        let pointer = Pointer::read(bytes)?;
        if self.one_generation() && pointer.previous.is_some() {
            return Err("names more than one generation");
        }
        Ok(pointer)
    }

    /// Whether a generation holds exactly one certificate, its leaf: a chain of more does not read.
    fn one_certificate(self) -> bool {
        self == Self::TransferClient
    }

    /// Whether a start goes on where the generation in force does not read, keeping every
    /// directory, rather than stop.
    fn opens_unread(self) -> bool {
        self == Self::TransferClient
    }

    /// The end of the words of an old generation that a prune could not remove.
    fn left_tail(self) -> &'static str {
        match self {
            Self::SelfSigned => "",
            Self::TransferClient => {
                ", and until then its key stays on the disk and goes into each backup"
            }
        }
    }
}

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
/// What a rollback writes as `current` where the `current` of before did not read, so the store
/// cannot put it back: a line that never reads as a serial, so the identity stays unreadable after
/// a restart, and no start takes the store for one with no identity.
const UNSETTLED: &str = "unsettled\n";
/// How many times a change opens `lock` again where another file took its name while it waited.
const LOCK_TRIES: usize = 3;
/// How many times a make of a directory looks for it again where its new directory went before
/// the rename, or another maker put one in place first.
const DIRECTORY_TRIES: usize = 3;
/// How long a change waits for the flock of `lock` at most, from its first try to its last: a
/// backup holds it for the moment of its copy, so the bound bites only a backup that stalls.
pub(crate) const LOCK_BOUND: Duration = Duration::from_secs(30);
/// How often a change that waits tries the flock again.
const LOCK_POLL: Duration = Duration::from_millis(20);
/// The two files of a generation.
const KEY: &str = "key.pem";
const CHAIN: &str = "chain.pem";
/// The longest `current`: two lines of 40 digits each.
pub(crate) const POINTER_BOUND: u64 = 82;
/// The longest key or chain file. A key of P-256 in PEM is about 240 bytes, and its certificate
/// about 800.
pub(crate) const PEM_BOUND: u64 = 64 * 1024;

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
/// source is, and the serial of its leaf, which is the name of its directory. Its `Debug` leaves
/// the key out, so no value that holds one prints it.
pub(crate) struct Generation {
    pub(crate) serial: Serial,
    /// The key, PKCS #8 PEM, which a renewal signs the next certificate with.
    pub(crate) key: zeroize::Zeroizing<Vec<u8>>,
    /// The certificate, PEM, as the file holds it. The listeners serve `loaded`, which was read
    /// from it, and nothing hands this text out, because it can hold a section that the parse
    /// skipped, such as a key. The tests compare it.
    pub(crate) chain: Vec<u8>,
    pub(crate) loaded: certificates::Loaded,
}

impl std::fmt::Debug for Generation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Generation")
            .field("serial", &self.serial)
            .field("key", &"<left out>")
            .field("chain", &format_args!("{} bytes", self.chain.len()))
            .field("loaded", &self.loaded)
            .finish()
    }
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
    LockMode,
    DirectoryMode,
    PublishDirectory,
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
            Self::LockMode => "setting the mode of a new lock file",
            Self::DirectoryMode => "setting the mode of a new directory",
            Self::PublishDirectory => "renaming a new directory into place",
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
    /// The deadline of the call passed before the store could take the flock of `lock` and start
    /// its work: one deadline from the start of the call, which the work on the disk before the
    /// wait uses too. A backup or another change that holds the flock is the usual cause, and a
    /// slow disk is another. `owed` says whether the store owed a put-back of `current` at the
    /// moment the deadline passed, read there, so no later put-back or commit changes what the
    /// caller learns of the disk.
    #[error("{} is busy: the lock-wait budget of this call, at most {} seconds after the call started, ran out before the store could take the lock and start its work, such as while a backup or another change held it", path.display(), LOCK_BOUND.as_secs())]
    Busy { path: PathBuf, owed: bool },
    /// The tickets of the store ran out, which takes 2^64 generations.
    #[error("the store of {} has no ticket left", .0.noun())]
    Exhausted(Kind),
    /// A commit could not put the old `current` back, and this call could not either, so it did
    /// nothing else.
    #[error("the store of {} cannot put current back: {}", .0.noun(), .1)]
    Unresolved(Kind, Box<StoreError>),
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
            StoreError::Unresolved(_, error) => Self::Unresolved(*error),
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
    /// Why the generation in force does not read, where the store of the kind opens with it: the
    /// start then kept every directory, and `serving` is `None`.
    pub(crate) unread_serving: Option<StoreError>,
}

/// What a store holds in force.
pub(crate) enum InForce {
    /// No `current`.
    Absent,
    /// The generation that `current` names, which reads whole.
    Ready(Arc<Generation>),
    /// A `current` that does not read, or that names a generation that does not.
    Unreadable,
}

/// A generation that is written whole and that nothing names yet. A commit can make it the one that
/// serves. Its drop does no work on the tree, so it waits for no backup under any lock of its
/// caller: a refused revision, a dropped candidate and a stale commit leave a directory that the
/// next sweep, the prune of the next commit or the next start removes.
#[derive(Debug)]
pub(crate) struct Pending {
    shared: Arc<Shared>,
    serial: Serial,
    /// The device and the inode of the directory that the write made, which a removal checks.
    made: (u64, u64),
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
    /// The durable `current` does not read, so `durable` cannot stand for it: a rollback writes
    /// [`UNSETTLED`] in its place rather than remove it, and no prune runs, because nothing tells
    /// which directory it names. Only a store of the kind that opens unread sets it.
    unread: bool,
}

#[derive(Debug)]
struct Shared {
    kind: Kind,
    state_root: PathBuf,
    /// The root that the paths in the words of an error and of a log line start from: the state
    /// root for the store of the listeners, and none for the client identity, whose words name
    /// fixed paths from the state root, such as `pki/transfer-client/current`. Every call of the
    /// system goes through a descriptor, so these paths are words alone.
    shown_root: PathBuf,
    state: Mutex<State>,
    /// The debt that a caller learns: whether the store owes a put-back of `current`, written under
    /// the mutex and read without it, so a call that failed reads the debt with no wait for a
    /// writer that holds the mutex. It follows `unresolved` of the state, except while a commit
    /// runs: that one sets `unresolved` before `current` moves, and this only once its rename
    /// fails or it stops before it settles, so a healthy commit owes no caller anything.
    owing: AtomicBool,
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

/// A failure to take the flock, and whether the store owed a put-back of `current` then.
#[derive(Debug)]
pub(crate) struct LockFailure {
    pub(crate) error: StoreError,
    pub(crate) owed: bool,
}

/// A commit between the note of its put-back and its settling. Settled, it writes the debt that it
/// left. Dropped unsettled, as by a panic, it says that the store owes the put-back, because
/// `current` may have moved.
struct Moving<'a> {
    owing: &'a AtomicBool,
    settled: bool,
}

impl Moving<'_> {
    fn settle(mut self, owes: bool) {
        self.owing.store(owes, Ordering::SeqCst);
        self.settled = true;
    }
}

impl Drop for Moving<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.owing.store(true, Ordering::SeqCst);
        }
    }
}

/// How a change waits for the flock.
#[derive(Debug, Clone, Copy)]
enum Wait {
    /// Not at all: a lock held elsewhere gives `None`.
    No,
    /// Until this deadline, then `Busy`.
    Until(Instant),
}

impl Wait {
    /// The deadline of the wait, which is also a deadline of admission: see [`Shared::admitted`].
    fn deadline(self) -> Option<Instant> {
        match self {
            Self::No => None,
            Self::Until(deadline) => Some(deadline),
        }
    }
}

/// How a store is entered: the start, which sweeps and syncs it, or a read that writes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Entering {
    Start,
    Peek,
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
        Self::open_kind(Kind::SelfSigned, state_root, within)
    }

    /// [`Store::open_within`] for the store of `kind`.
    pub(crate) fn open_kind(
        kind: Kind,
        state_root: &Path,
        within: Duration,
    ) -> Result<(Self, Opened), StoreError> {
        Self::open_kind_until(kind, state_root, Instant::now() + within, Entering::Start)
    }

    /// [`Store::open_kind`] with a wait for the flock until `deadline`, a deadline of the caller
    /// that the steps of the start before the flock do not move. With [`Entering::Peek`] the store is
    /// only read and `deadline` is not used.
    pub(crate) fn open_kind_until(
        kind: Kind,
        state_root: &Path,
        deadline: Instant,
        entry: Entering,
    ) -> Result<(Self, Opened), StoreError> {
        Self::open_with(
            kind,
            state_root,
            deadline,
            entry,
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
        Self::open_with(
            Kind::SelfSigned,
            state_root,
            Instant::now() + within,
            Entering::Start,
            faults,
        )
    }

    /// [`Store::open_kind_until`] with `faults`, for a test of a caller.
    #[cfg(test)]
    pub(crate) fn open_kind_with_faults(
        kind: Kind,
        state_root: &Path,
        deadline: Instant,
        faults: tests::Faults,
    ) -> Result<(Self, Opened), StoreError> {
        Self::open_with(kind, state_root, deadline, Entering::Start, faults)
    }

    fn open_with(
        kind: Kind,
        state_root: &Path,
        deadline: Instant,
        entry: Entering,
        #[cfg(test)] faults: tests::Faults,
    ) -> Result<(Self, Opened), StoreError> {
        let store = Self {
            shared: Arc::new(Shared {
                kind,
                state_root: state_root.to_path_buf(),
                shown_root: match kind {
                    Kind::SelfSigned => state_root.to_path_buf(),
                    Kind::TransferClient => PathBuf::new(),
                },
                state: Mutex::default(),
                owing: AtomicBool::new(false),
                #[cfg(test)]
                faults,
            }),
        };
        let opened = match entry {
            Entering::Start => store.shared.start(deadline)?,
            Entering::Peek => store.shared.peek()?,
        };
        Ok((store, opened))
    }

    /// Read the store of `kind` under `state_root` and change nothing: see [`Shared::peek`]. The
    /// caller holds the state root alone, as a command with the server stopped does.
    pub(crate) fn read_only(kind: Kind, state_root: &Path) -> Result<Opened, StoreError> {
        Self::open_kind_until(kind, state_root, Instant::now(), Entering::Peek)
            .map(|(_, opened)| opened)
    }

    /// The path of the store, for the words of a log line.
    pub(crate) fn path(&self) -> PathBuf {
        self.shared
            .shown_root
            .join("pki")
            .join(self.shared.kind.directory())
    }

    /// A stamp for a generation that the revision `revision` makes, taken before the making starts.
    pub(crate) fn stamp(&self, revision: u64) -> Result<Stamp, StoreError> {
        let mut state = self.shared.state();
        let ticket = state.next_ticket;
        state.next_ticket = ticket
            .checked_add(1)
            .ok_or(StoreError::Exhausted(self.shared.kind))?;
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
        self.lock_until(make, Instant::now() + within)
    }

    /// [`Store::lock`] with a wait until `deadline`, a deadline of the caller.
    pub(crate) fn lock_until(
        &self,
        make: bool,
        deadline: Instant,
    ) -> Result<Option<Locked>, StoreError> {
        self.lock_until_with_debt(make, deadline)
            .map_err(|failure| failure.error)
    }

    /// [`Store::lock_until`], where a failure carries the debt of the store as it stood when the
    /// store gave up, read before it let go of any flock that it held: so no put-back or commit
    /// that runs after changes what the caller learns of the disk.
    pub(crate) fn lock_until_with_debt(
        &self,
        make: bool,
        deadline: Instant,
    ) -> Result<Option<Locked>, LockFailure> {
        let locked = self.locked(make, Wait::Until(deadline));
        #[cfg(test)]
        if locked.is_err() {
            self.shared.faults.failed_lock();
        }
        locked
    }

    /// Take the flock of the store with no wait, for a caller under the publishing mutex and the
    /// slots. `None` where the flock is held, by a backup or by a change of this process, or where
    /// the store is missing.
    pub(crate) fn try_lock(&self) -> Result<Option<Locked>, StoreError> {
        self.locked(false, Wait::No)
            .map_err(|failure| failure.error)
    }

    fn locked(&self, make: bool, wait: Wait) -> Result<Option<Locked>, LockFailure> {
        let shared = &self.shared;
        #[cfg(test)]
        if let Wait::Until(deadline) = wait {
            shared.faults.waited_until(deadline);
        }
        shared
            .admitted(wait.deadline())
            .map_err(|error| shared.failure(error))?;
        let walk = shared
            .walk(make, wait.deadline())
            .map_err(|error| shared.failure(error))?;
        let Some(walk) = walk else {
            if make {
                return Err(shared.failure(StoreError::refused(
                    &shared.root_words(),
                    "has no store after the store made it",
                )));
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
                &self.shared.root_words(),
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

    /// Whether the store owes a put-back of `current`: a commit could not put the old one back, so
    /// the disk may name a generation that does not serve, and a restart may load it. It takes no
    /// mutex, so it waits for no writer: it gives the debt as the last commit or put-back left it.
    pub(crate) fn owes(&self) -> bool {
        self.shared.owing.load(Ordering::SeqCst)
    }

    /// What the store holds in force, as its start or its last commit read it.
    pub(crate) fn in_force(&self) -> InForce {
        let state = self.shared.state();
        match &state.serving {
            Some(generation) => InForce::Ready(Arc::clone(generation)),
            // A durable `current` that names a generation that did not read, or one that did not
            // read itself.
            None if state.unread || state.durable.is_some() => InForce::Unreadable,
            None => InForce::Absent,
        }
    }

    /// A failure before the store could put `current` back is `Unresolved` while it owes that.
    #[cfg(test)]
    fn owing(&self, error: StoreError) -> StoreError {
        match error {
            StoreError::Unresolved(..) => error,
            error if self.shared.state().unresolved.is_some() => {
                StoreError::Unresolved(self.shared.kind, Box::new(error))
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
        let mut made = None;
        let written = shared.fill(walk, &serial, key, chain, &mut made);
        let made = match (written, made) {
            (Ok(()), Some(made)) => made,
            (written, made) => {
                if shared.alive() {
                    // Only the directory that this write opened loses its files. A directory that
                    // it never opened, such as one that the umask left with no bit of reading,
                    // holds nothing of it, and goes only where it is empty.
                    let removed = match made {
                        Some(made) => shared.remove_generation(walk, &serial, Some(made)),
                        None => Err(StoreError::damaged(&path, "was never opened")),
                    };
                    if removed.is_err() {
                        let _ =
                            rustix::fs::unlinkat(&walk.store, serial.as_str(), AtFlags::REMOVEDIR);
                    }
                    let _ = state::sync::full(&walk.store);
                }
                return Err(written
                    .err()
                    .unwrap_or_else(|| StoreError::damaged(&path, "was never opened")));
            }
        };
        state.pending.insert(serial.clone());
        Ok(Pending {
            shared: Arc::clone(shared),
            serial,
            made,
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
                .filter(|_| !shared.kind.one_generation())
                .map(|durable| durable.serving.clone())
                .filter(|serving| *serving != pending.serial),
        };
        // The put-back is noted before `current` moves, and settled only once the commit noted
        // what it did: so a commit that stops between the two, such as by a panic, leaves the
        // store owing the put-back of `durable`, which the next change makes first. Nothing that
        // either pointer names goes meanwhile. `resolve` above left no debt, and a caller learns
        // of one only where the rename fails or the commit stops before it settles.
        let mut serials: BTreeSet<Serial> = pointer.serials().collect();
        serials.extend(state.durable.iter().flat_map(Pointer::serials));
        state.unresolved = Some(serials);
        let moving = Moving {
            owing: &shared.owing,
            settled: false,
        };
        match shared.put_pointer(walk, Some(&pointer)) {
            Ok(()) => {}
            Err(Put::NotChanged(error)) => {
                state.unresolved = None;
                moving.settle(false);
                return Err(CommitError::Failed(error));
            }
            Err(Put::Uncertain(error)) => {
                // The rename took or may have, and a crash may keep it or not. The certificate
                // that serves stays the durable one, so its pointer goes back, and nothing that
                // either names goes until a sync settles which one the disk holds. The store owes
                // until the put-back works.
                moving.settle(true);
                state.last = Some(Last {
                    mark,
                    synced: false,
                });
                return match shared.resolve(walk, &mut state) {
                    Ok(()) => Err(CommitError::Failed(error)),
                    Err(_) => Err(CommitError::Unresolved(error)),
                };
            }
        }
        state.last = Some(Last { mark, synced: true });
        state.durable = Some(pointer);
        state.unread = false;
        state.serving = Some(Arc::clone(&generation));
        state.unresolved = None;
        moving.settle(false);
        shared.prune(walk, &state);
        Ok(generation)
    }

    /// Remove the directory of `pending`, whose commit failed with `current` put back or never
    /// changed, so that no `current` that the disk can hold names it and no start could serve it.
    /// Best effort: a removal that fails warns, and the directory stays until a prune or a start.
    pub(crate) fn discard(&self, pending: Pending) {
        let shared = &self.store.shared;
        let named = {
            let state = shared.state();
            state
                .durable
                .as_ref()
                .is_some_and(|pointer| pointer.names(&pending.serial))
                || state
                    .unresolved
                    .as_ref()
                    .is_some_and(|serials| serials.contains(&pending.serial))
        };
        let serial = pending.serial.clone();
        let made = pending.made;
        drop(pending);
        if named || !shared.alive() {
            return;
        }
        match shared.remove_generation(&self.walk, &serial, Some(made)) {
            Ok(()) => {
                if let Err(error) =
                    shared.sync(&self.walk.store, &self.walk.store_path, Step::SyncRemoval)
                {
                    tracing::warn!(target: TARGET, %error, "a removal of a generation that a failed commit left may come back after a crash, and the next start removes it again");
                }
            }
            Err(error) => {
                tracing::warn!(target: TARGET, %error, generation = %serial, "a generation of {} that a failed commit left stays until the next commit or start{}", shared.kind.noun(), shared.kind.left_tail());
            }
        }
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
///
/// A missing `lock` is made under a name of its own, given its mode on the descriptor, and only
/// then linked at `lock`, so no umask and no stop between the two leaves a `lock` that a later open
/// cannot read.
fn open_lock(
    walk: &Walk,
    path: &Path,
    shared: &Shared,
    deadline: Option<Instant>,
) -> Result<(OwnedFd, rustix::fs::Stat), StoreError> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let mut tries = 0;
    let file = loop {
        match rustix::fs::openat(&walk.store, LOCK, flags, Mode::empty()) {
            Ok(file) => break file,
            Err(Errno::NOENT) if tries < LOCK_TRIES => {
                tries += 1;
                shared.admitted(deadline)?;
                publish_lock(walk, path, shared)?;
            }
            Err(Errno::LOOP) => {
                return Err(StoreError::refused(
                    path,
                    "is a symbolic link, and the store follows none",
                ));
            }
            Err(errno) => return Err(StoreError::system(Step::Lock, path, errno)),
        }
    };
    let stat =
        rustix::fs::fstat(&file).map_err(|errno| StoreError::system(Step::Lock, path, errno))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(StoreError::refused(path, "is not a regular file"));
    }
    Ok((file, stat))
}

/// Counts the lock files that this process makes, so two threads that make one at once use two
/// names.
static LOCKS_MADE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The start of the name of a lock file before its link at `lock`, and its end.
const LOCK_FRESH: (&str, &str) = ("lock.", ".new");

/// Make a lock file of mode 0600 under a name of its own, and link it at `lock` where nothing took
/// that name first. A stop before the link leaves the file under its own name alone, which the next
/// start of the store removes.
fn publish_lock(walk: &Walk, path: &Path, shared: &Shared) -> Result<(), StoreError> {
    let fresh = format!(
        "{}{}-{}{}",
        LOCK_FRESH.0,
        std::process::id(),
        LOCKS_MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        LOCK_FRESH.1
    );
    let create = || {
        rustix::fs::openat(
            &walk.store,
            fresh.as_str(),
            OFlags::RDONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(FILE_MODE),
        )
    };
    // A file of this name is left only by a process of the same number that stopped, and nobody
    // locks such a file, so it goes.
    let file = match create() {
        Err(Errno::EXIST) => {
            let _ = rustix::fs::unlinkat(&walk.store, fresh.as_str(), AtFlags::empty());
            create()
        }
        made => made,
    }
    .map_err(|errno| StoreError::system(Step::Lock, path, errno))?;
    let moded = shared.before(Step::LockMode).and_then(|()| {
        rustix::fs::fchmod(&file, Mode::from_raw_mode(FILE_MODE))
            .map_err(|errno| StoreError::system(Step::LockMode, path, errno))
    });
    drop(file);
    let linked = moded.and_then(|()| {
        rustix::fs::linkat(
            &walk.store,
            fresh.as_str(),
            &walk.store,
            LOCK,
            AtFlags::empty(),
        )
        .or_else(|errno| match errno {
            // Another maker linked its file first, of the same mode. Or a start removed this file
            // as one that a stopped make left: the caller opens the name again and makes another.
            Errno::EXIST | Errno::NOENT => Ok(()),
            errno => Err(StoreError::system(Step::Lock, path, errno)),
        })
    });
    // Gone whether the link took or not, unless the process stopped.
    if shared.alive() {
        let _ = rustix::fs::unlinkat(&walk.store, fresh.as_str(), AtFlags::empty());
    }
    linked
}

/// Open the directory `name` of `above` for reading, with no link followed and no mount crossed:
/// an entry that another mount covers gives `EXDEV`, and a system with no `openat2` gives
/// `ENOSYS`, or `EPERM` where a filter of system calls refuses it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_beneath(above: &OwnedFd, name: &str) -> Result<OwnedFd, Errno> {
    rustix::fs::openat2(
        above,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        rustix::fs::ResolveFlags::NO_XDEV | rustix::fs::ResolveFlags::NO_SYMLINKS,
    )
}

/// Open the directory `name` of `above` for reading, with no link followed, and give `EXDEV` where
/// it is on another device than `above`. There is no `openat2` here, so a mount of a directory of
/// the same device is not told apart.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn open_beneath(above: &OwnedFd, name: &str) -> Result<OwnedFd, Errno> {
    let directory = rustix::fs::openat(
        above,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if rustix::fs::fstat(&directory)?.st_dev != rustix::fs::fstat(above)?.st_dev {
        return Err(Errno::XDEV);
    }
    Ok(directory)
}

/// The failure of a system with no `openat2`, or one that refuses it, where the store cannot open a
/// directory with no mount crossed and so changes and removes nothing there.
fn no_beneath(step: Step, path: &Path) -> StoreError {
    StoreError::Failed {
        step,
        path: path.to_path_buf(),
        detail: String::from(
            "the system has no openat2, or a filter of system calls refuses it, and the store \
             needs it to open a directory of its own with no mount crossed, so it changes nothing \
             there",
        ),
    }
}

/// Counts the new directories that this process makes, so two threads that make one at once use
/// two names.
static DIRECTORIES_MADE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The name of a new directory of `name` before its rename into place: `.<name>.<pid>-<n>.new`.
fn fresh_name(name: &str) -> String {
    format!(
        ".{name}.{}-{}.new",
        std::process::id(),
        DIRECTORIES_MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

/// Whether `entry` is a name that [`fresh_name`] gives for `name`, and nothing else.
fn is_fresh_of(entry: &str, name: &str) -> bool {
    entry
        .strip_prefix('.')
        .and_then(|rest| rest.strip_prefix(name))
        .and_then(|rest| rest.strip_prefix('.'))
        .and_then(|rest| rest.strip_suffix(".new"))
        .is_some_and(is_count)
}

/// Whether `entry` is a name that [`publish_lock`] gives, `lock.<pid>-<n>.new`, and nothing else.
fn is_fresh_lock(entry: &str) -> bool {
    entry
        .strip_prefix(LOCK_FRESH.0)
        .and_then(|rest| rest.strip_suffix(LOCK_FRESH.1))
        .is_some_and(is_count)
}

/// Whether `text` is `<digits>-<digits>`, the process and the count of a new name.
fn is_count(text: &str) -> bool {
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    text.split_once('-')
        .is_some_and(|(process, count)| digits(process) && digits(count))
}

/// A failure before the store could put `current` back: `Unresolved` while it still owes that,
/// whatever step failed, and `Failed` where it owes nothing.
fn owed(state: &State, error: StoreError) -> CommitError {
    match error {
        StoreError::Unresolved(_, error) => CommitError::Unresolved(*error),
        error if state.unresolved.is_some() => CommitError::Unresolved(error),
        error => CommitError::Failed(error),
    }
}

/// The serial of the leaf of `chain` and the digest of the pair, where `key` is its key in PKCS #8
/// PEM and the pair serves.
fn serial_of(key: &[u8], chain: &[u8]) -> Result<(Serial, [u8; 32]), StoreError> {
    let key = PrivatePkcs8KeyDer::from_pem_slice(key).map_err(|error| {
        StoreError::Unfit(format!(
            "the key is not PKCS #8 PEM: {}",
            certificates::pem_fault(&error)
        ))
    })?;
    let loaded = certificates::issued(chain, key.secret_pkcs8_der()).map_err(StoreError::Unfit)?;
    let serial = leaf_serial(&loaded).map_err(StoreError::Unfit)?;
    Ok((serial, loaded.content))
}

/// The serial of the leaf of `loaded`. A leaf that does not parse gives fixed words, with none of
/// the parser, whose words can repeat bytes of the file.
fn leaf_serial(loaded: &certificates::Loaded) -> Result<Serial, String> {
    let leaf = loaded.leaf();
    let (_, parsed) = x509_parser::parse_x509_certificate(&leaf)
        .map_err(|_| String::from(certificates::LEAF_UNPARSED))?;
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
    fn start(&self, deadline: Instant) -> Result<Opened, StoreError> {
        // A start that comes past its deadline removes nothing.
        self.admitted(Some(deadline))?;
        let mut state = self.state();
        let mut opened = Opened::default();
        self.remove_fresh_directories();
        let Some(walk) = self.walk(false, Some(deadline))? else {
            return Ok(opened);
        };
        #[cfg(test)]
        self.faults.waited_until(deadline);
        let locked = self.lock(&walk, Wait::Until(deadline));
        let Some(_lock) = locked.map_err(|failure| failure.error)? else {
            return Err(StoreError::Busy {
                path: walk.store_path.join(LOCK),
                owed: false,
            });
        };
        let pointer = self.read_pointer(&walk);
        let pointer = match pointer {
            Ok(pointer) => pointer,
            Err(error) if self.opens_unread(&error) => {
                self.open_unread(&walk, &mut state, None, error, &mut opened)?;
                return Ok(opened);
            }
            Err(error) => return Err(error),
        };
        let mut repair = None;
        if let Some(pointer) = &pointer {
            let path = walk.store_path.join(pointer.serving.as_str());
            let serving = self
                .read_generation(&walk, &pointer.serving)
                .and_then(|read| {
                    read.ok_or_else(|| {
                        StoreError::damaged(&path, "is missing, and current names it")
                    })
                });
            let serving = match serving {
                Ok(serving) => serving,
                Err(error) if self.opens_unread(&error) => {
                    self.open_unread(&walk, &mut state, Some(pointer.clone()), error, &mut opened)?;
                    return Ok(opened);
                }
                Err(error) => return Err(error),
            };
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
                        tracing::warn!(target: TARGET, %error, "the generation before {} that serves does not read, and current drops it", self.kind.noun());
                        repair = Some(Pointer {
                            serving: pointer.serving.clone(),
                            previous: None,
                        });
                        opened.dropped = Some(error);
                    }
                    // A mode, an owner or a failed call can be put right, so the line and the
                    // directory stay.
                    Err(error) => {
                        tracing::warn!(target: TARGET, %error, "the generation before {} that serves does not read, and current keeps it", self.kind.noun());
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

    /// `current` of the store of `walk`, read and judged as a start judges it: `None` where there
    /// is none, an error where it holds the mark of a replace that did not settle, or does not read.
    fn read_pointer(&self, walk: &Walk) -> Result<Option<Pointer>, StoreError> {
        let pointer_path = walk.store_path.join(POINTER);
        self.read_file(&walk.store, POINTER, &pointer_path, POINTER_BOUND)
            .and_then(|bytes| {
                let Some(bytes) = bytes else {
                    return Ok(None);
                };
                self.kind
                    .pointer(&bytes)
                    .map(Some)
                    .map_err(|reason| StoreError::damaged(&pointer_path, reason))
            })
    }

    /// What the store holds, read and nothing else: no sweep, no sync, no lock and no write, so a
    /// reader with the server stopped changes nothing on the disk. It judges `current` and the
    /// generation that it names as a start does, and a store of a kind that opens with an
    /// identity that does not read gives that as `unread_serving`, as the start does.
    fn peek(&self) -> Result<Opened, StoreError> {
        let mut opened = Opened::default();
        let Some(walk) = self.walk(false, None)? else {
            return Ok(opened);
        };
        let pointer = match self.read_pointer(&walk) {
            Ok(Some(pointer)) => pointer,
            Ok(None) => return Ok(opened),
            Err(error) if self.opens_unread(&error) => {
                opened.unread_serving = Some(error);
                return Ok(opened);
            }
            Err(error) => return Err(error),
        };
        let path = walk.store_path.join(pointer.serving.as_str());
        let serving = self
            .read_generation(&walk, &pointer.serving)
            .and_then(|read| {
                read.ok_or_else(|| StoreError::damaged(&path, "is missing, and current names it"))
            });
        match serving {
            Ok(serving) => opened.serving = Some(Arc::new(serving)),
            Err(error) if self.opens_unread(&error) => opened.unread_serving = Some(error),
            Err(error) => return Err(error),
        }
        Ok(opened)
    }

    /// Whether a start of this kind goes on past `error`, which the read of the generation in force
    /// gave: a `current` or a generation whose content, kind, mode or owner does not read. A failed
    /// call stops it, as it stops every store, so the next need opens it again.
    fn opens_unread(&self, error: &StoreError) -> bool {
        self.kind.opens_unread()
            && matches!(
                error,
                StoreError::Refused { .. } | StoreError::Damaged { .. }
            )
    }

    /// The start of a store whose generation in force does not read: the store is synced, as
    /// every start syncs it before it trusts what it sees, `.current.tmp` goes, and every directory
    /// stays. `durable` is the `current` that read, where it did, so a rollback puts it back; where
    /// it did not, a rollback writes [`UNSETTLED`].
    fn open_unread(
        &self,
        walk: &Walk,
        state: &mut State,
        durable: Option<Pointer>,
        error: StoreError,
        opened: &mut Opened,
    ) -> Result<(), StoreError> {
        self.sync(&walk.store, &walk.store_path, Step::SyncOpen)?;
        // No reason: an operator reads the recent lines of the log, and the API shows the reason
        // of the state to an admin, or to the socket of the server's own user, alone.
        tracing::warn!(target: TARGET, "{} does not read, so the start keeps every directory of its store", self.kind.noun());
        let temporary =
            rustix::fs::statat(&walk.store, TEMPORARY, AtFlags::SYMLINK_NOFOLLOW).is_ok();
        if temporary {
            match self.remove_temporary(walk) {
                Ok(()) => {
                    if let Err(error) = self.sync(&walk.store, &walk.store_path, Step::SyncRemoval)
                    {
                        tracing::warn!(target: TARGET, %error, "a removal of the start may come back after a crash, and the next start removes it again");
                    }
                }
                Err(error) => {
                    tracing::warn!(target: TARGET, %error, "the next current of a write that stopped stays")
                }
            }
        }
        state.unread = durable.is_none();
        state.durable = durable;
        state.serving = None;
        opened.unread_serving = Some(error);
        Ok(())
    }

    /// Put `durable` back as `current`, where a commit could not, and sync it. Until that works,
    /// the store does nothing else: each call that changes the tree comes here first.
    fn resolve(&self, walk: &Walk, state: &mut State) -> Result<(), StoreError> {
        if state.unresolved.is_none() {
            return Ok(());
        }
        let put = match state.unread {
            true => self.put_text(walk, Some(UNSETTLED.as_bytes())),
            false => self.put_pointer(walk, state.durable.as_ref()),
        };
        match put {
            Ok(()) => {
                state.unresolved = None;
                self.owing.store(false, Ordering::SeqCst);
                Ok(())
            }
            Err(Put::NotChanged(error) | Put::Uncertain(error)) => {
                Err(StoreError::Unresolved(self.kind, Box::new(error)))
            }
        }
    }

    /// Open `pki/` and `pki/self-signed/`, each relative to the one above, with no link followed,
    /// and judge each. With `make`, a missing one is made with mode 0700, and the parent of each is
    /// synced at every call, so a call after one whose sync failed syncs it again. `None` where one
    /// is missing and `make` is false. No new directory is published past `deadline`.
    fn walk(&self, make: bool, deadline: Option<Instant>) -> Result<Option<Walk>, StoreError> {
        self.before(Step::OpenRoot)?;
        let root = rustix::fs::open(
            &self.state_root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| StoreError::system(Step::OpenRoot, &self.root_words(), errno))?;
        let pki_path = self.shown_root.join("pki");
        let made = (make, deadline);
        let Some(pki) = self.directory(&root, "pki", &pki_path, made, Step::SyncRoot)? else {
            return Ok(None);
        };
        let directory = self.kind.directory();
        let store_path = pki_path.join(directory);
        let Some(store) = self.directory(&pki, directory, &store_path, made, Step::SyncPki)? else {
            return Ok(None);
        };
        Ok(Some(Walk { store, store_path }))
    }

    /// The directory `name` of `above`, made where `made` asks: whether to make it, and the
    /// deadline past which no try publishes one.
    fn directory(
        &self,
        above: &OwnedFd,
        name: &str,
        path: &Path,
        (make, deadline): (bool, Option<Instant>),
        sync: Step,
    ) -> Result<Option<OwnedFd>, StoreError> {
        if make {
            self.before(Step::MakeDirectory)?;
        }
        let mut tries = 0;
        let directory = loop {
            if let Some(directory) = self.open_directory(above, name, path)? {
                break directory;
            }
            if !make {
                return Ok(None);
            }
            // A walk can be slow, a sync or a retry, so each try checks the deadline again.
            self.admitted(deadline)?;
            match self.publish_directory(above, name, path)? {
                Some(directory) => break directory,
                None if tries < DIRECTORY_TRIES => tries += 1,
                None => return Err(StoreError::system(Step::MakeDirectory, path, Errno::AGAIN)),
            }
        };
        judge_directory(&directory, path)?;
        // The entry of a directory is durable only once its parent is synced. One that exists may
        // be one that an earlier call made and failed to sync, so its parent is synced too.
        if make {
            self.sync(above, path, sync)?;
        }
        Ok(Some(directory))
    }

    /// Make the directory `name` of `above` under a name of its own, give it its mode, and only
    /// then rename it into place where nothing took the name first, so no umask and no stop leaves
    /// at `name` a directory that a later open cannot read. A stop before the rename leaves the
    /// new directory under its own name, which the next start of a store removes. `None` where
    /// another maker put a directory at `name` first, or where a start removed the new one before
    /// its rename: the caller looks again.
    fn publish_directory(
        &self,
        above: &OwnedFd,
        name: &str,
        path: &Path,
    ) -> Result<Option<OwnedFd>, StoreError> {
        let fresh = fresh_name(name);
        let fresh_path = path.with_file_name(&fresh);
        let mode = Mode::from_raw_mode(DIRECTORY_MODE);
        let made = rustix::fs::mkdirat(above, fresh.as_str(), mode).or_else(|errno| match errno {
            // A directory of this name is left only by a process of the same number that
            // stopped, and nobody renames such a directory, so it goes.
            Errno::EXIST => {
                let _ = rustix::fs::unlinkat(above, fresh.as_str(), AtFlags::REMOVEDIR);
                rustix::fs::mkdirat(above, fresh.as_str(), mode)
            }
            errno => Err(errno),
        });
        if let Err(errno) = made {
            return Err(StoreError::system(Step::MakeDirectory, path, errno));
        }
        self.after(Step::MakeDirectory);
        let published = self
            .moded_directory(above, &fresh, &fresh_path, Step::MakeDirectory)
            .and_then(|directory| self.renamed(above, &fresh, name, path, directory))
            .or_else(|error| match error {
                // A start removed the new directory before its mode was set.
                StoreError::Damaged { .. }
                    if rustix::fs::statat(above, fresh.as_str(), AtFlags::SYMLINK_NOFOLLOW)
                        .is_err_and(|errno| errno == Errno::NOENT) =>
                {
                    Ok(None)
                }
                error => Err(error),
            });
        // Gone unless the rename took or the process stopped. Only an empty directory goes, and
        // a link or a file at the name stays.
        if !matches!(published, Ok(Some(_))) && self.alive() {
            let _ = rustix::fs::unlinkat(above, fresh.as_str(), AtFlags::REMOVEDIR);
        }
        published
    }

    /// Rename the new directory `fresh`, open as `directory`, to `name` where nothing took that
    /// name, and check that the entry that moved is the one that got the mode. `None` where
    /// another maker put a directory at `name` first, or `fresh` went.
    fn renamed(
        &self,
        above: &OwnedFd,
        fresh: &str,
        name: &str,
        path: &Path,
        directory: OwnedFd,
    ) -> Result<Option<OwnedFd>, StoreError> {
        let failed = |errno| StoreError::system(Step::PublishDirectory, path, errno);
        self.before(Step::PublishDirectory)?;
        match rustix::fs::renameat_with(
            above,
            fresh,
            above,
            name,
            rustix::fs::RenameFlags::NOREPLACE,
        ) {
            Ok(()) => {}
            Err(Errno::EXIST | Errno::NOENT) => return Ok(None),
            Err(errno) => return Err(failed(errno)),
        }
        let moved = rustix::fs::statat(above, name, AtFlags::SYMLINK_NOFOLLOW).map_err(failed)?;
        let held = rustix::fs::fstat(&directory).map_err(failed)?;
        if (moved.st_dev, moved.st_ino) != (held.st_dev, held.st_ino) {
            return Err(StoreError::refused(
                path,
                "is not the directory that the store made, and the store follows no link",
            ));
        }
        Ok(Some(directory))
    }

    /// Remove each new directory that a stopped make left under its own name, in the state root
    /// for `pki/` and in `pki/` for the directory of this store. Best effort: only an empty
    /// directory goes, and what stays goes at the next start.
    fn remove_fresh_directories(&self) {
        let Ok(root) = rustix::fs::open(
            &self.state_root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return;
        };
        self.remove_fresh(&root, &self.root_words(), "pki");
        let Ok(pki) = self.beneath(&root, "pki") else {
            return;
        };
        self.remove_fresh(&pki, &self.shown_root.join("pki"), self.kind.directory());
    }

    /// Remove each new directory of `name` that a stopped make left in `above`. A make in this
    /// process may lose its own to it: it then finds the name gone and makes another.
    fn remove_fresh(&self, above: &OwnedFd, above_path: &Path, name: &str) {
        let Ok(listing) = rustix::fs::Dir::read_from(above) else {
            return;
        };
        let left: Vec<String> = listing
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().to_str().ok().map(str::to_owned))
            .filter(|entry| is_fresh_of(entry, name))
            .collect();
        for fresh in left {
            match rustix::fs::unlinkat(above, fresh.as_str(), AtFlags::REMOVEDIR) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(errno) => {
                    let error = StoreError::system(Step::Remove, &above_path.join(&fresh), errno);
                    tracing::warn!(target: TARGET, %error, "a new directory that a stopped make left stays");
                }
            }
        }
    }

    /// Give the directory `name` of `above`, which this call just made, the mode 0700, which the
    /// umask could only narrow, and open it, with no link followed and no mount crossed at any
    /// point: another entry at the name, such as a link or a mount, is refused, and nothing
    /// outside the store changes its mode.
    ///
    /// The mode is set on a descriptor opened for reading. Where the umask took the bit of reading
    /// away, no such descriptor opens. A mode set by the name could follow a link put there, and
    /// the server has no safe call that sets it on a descriptor that needs no right on the
    /// directory. So the call fails closed, changes no mode, and its caller removes the directory.
    fn moded_directory(
        &self,
        above: &OwnedFd,
        name: &str,
        path: &Path,
        step: Step,
    ) -> Result<OwnedFd, StoreError> {
        let mode = Mode::from_raw_mode(DIRECTORY_MODE);
        let failed = |errno| StoreError::system(step, path, errno);
        let not_made = |errno| match errno {
            Errno::LOOP | Errno::NOTDIR => StoreError::refused(
                path,
                "is not the directory that the store made, and the store follows no link",
            ),
            Errno::NOENT => StoreError::damaged(path, "went right after the store made it"),
            errno => failed(errno),
        };
        self.before(Step::OpenDirectory)?;
        match self.beneath(above, name) {
            Ok(directory) => {
                rustix::fs::fchmod(&directory, mode).map_err(failed)?;
                return Ok(directory);
            }
            Err(Errno::ACCESS) => {}
            Err(Errno::XDEV) => {
                return Err(StoreError::refused(
                    path,
                    "is a mount point, and the store crosses no mount",
                ));
            }
            Err(Errno::NOSYS | Errno::PERM) => return Err(no_beneath(step, path)),
            Err(errno) => return Err(not_made(errno)),
        }
        self.after(Step::DirectoryMode);
        self.before(Step::DirectoryMode)?;
        Err(StoreError::Failed {
            step: Step::DirectoryMode,
            path: path.to_path_buf(),
            detail: String::from(
                "the umask of the server takes the owner's right to read, so a new directory does \
                 not open, and the store sets its mode on nothing else. Run the server under a \
                 umask that keeps the owner's right to read, such as 077",
            ),
        })
    }

    /// Open the directory `name` of `above`, with no link followed and no mount crossed. `None`
    /// where it is missing. A mount at the name is refused, so no store reads, writes or removes
    /// in a directory that a mount put there, such as the store of another kind.
    fn open_directory(
        &self,
        above: &OwnedFd,
        name: &str,
        path: &Path,
    ) -> Result<Option<OwnedFd>, StoreError> {
        self.before(Step::OpenDirectory)?;
        match self.beneath(above, name) {
            Ok(directory) => Ok(Some(directory)),
            Err(Errno::NOENT) => Ok(None),
            Err(Errno::XDEV) => Err(StoreError::refused(
                path,
                "is a mount point, and the store crosses no mount",
            )),
            Err(Errno::NOSYS | Errno::PERM) => Err(no_beneath(Step::OpenDirectory, path)),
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

    /// A deadline of admission: `Busy` where the time is at or past `deadline`, so no work starts
    /// after it. Work that passed the check goes on past it. `None` admits every call.
    fn admitted(&self, deadline: Option<Instant>) -> Result<(), StoreError> {
        match deadline {
            Some(deadline) if self.now() >= deadline => Err(StoreError::Busy {
                path: self
                    .shown_root
                    .join("pki")
                    .join(self.kind.directory())
                    .join(LOCK),
                owed: self.owing.load(Ordering::SeqCst),
            }),
            _ => Ok(()),
        }
    }

    /// The state root, as the words of an error name it: its path for the store of the listeners,
    /// and fixed words for the client identity.
    fn root_words(&self) -> PathBuf {
        match self.shown_root.as_os_str().is_empty() {
            true => PathBuf::from("the state root"),
            false => self.shown_root.clone(),
        }
    }

    /// The time that a deadline is checked against, which a test can move.
    #[cfg(test)]
    fn now(&self) -> Instant {
        self.faults.shifted(Instant::now())
    }

    #[cfg(not(test))]
    fn now(&self) -> Instant {
        Instant::now()
    }

    /// Hold the flock of `lock`, exclusive, until the descriptor drops. The file is made where it
    /// is missing. A `flock` holds an inode and not a name, so a hold checks that the name still
    /// names the inode that it locked, and opens the name again where it does not, up to
    /// [`LOCK_TRIES`] times: a backup that holds the file now under the name holds this change off
    /// too. Every try of one hold shares one deadline, after which it gives
    /// `Busy`; with `Wait::No` a flock held elsewhere gives `None` at once. The first wait of a
    /// hold says so in the log, once.
    fn lock(&self, walk: &Walk, wait: Wait) -> Result<Option<OwnedFd>, LockFailure> {
        let path = walk.store_path.join(LOCK);
        self.before(Step::Lock)
            .map_err(|error| self.failure(error))?;
        let mut told = false;
        // The debt as the last flock of a try left it, read before it went.
        let mut owed = self.owing.load(Ordering::SeqCst);
        for _ in 0..LOCK_TRIES {
            let (file, locked) = open_lock(walk, &path, self, wait.deadline())
                .map_err(|error| self.failure(error))?;
            loop {
                match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
                    Ok(()) => {
                        #[cfg(test)]
                        self.faults.took_flock();
                        break;
                    }
                    Err(Errno::WOULDBLOCK) => {
                        #[cfg(test)]
                        self.faults.found_locked();
                        let Wait::Until(deadline) = wait else {
                            return Ok(None);
                        };
                        let now = self.now();
                        if now >= deadline {
                            return Err(self.failure(StoreError::Busy {
                                path,
                                owed: self.owing.load(Ordering::SeqCst),
                            }));
                        }
                        if !told {
                            told = true;
                            tracing::warn!(target: TARGET, lock = %path.display(), "the store of {} is busy, and this change waits for it", self.kind.noun());
                        }
                        std::thread::sleep(LOCK_POLL.min(deadline - now));
                        #[cfg(test)]
                        self.faults.slept();
                    }
                    Err(errno) => {
                        return Err(self.failure(StoreError::system(Step::Lock, &path, errno)));
                    }
                }
            }
            // From here the flock is held, so each failure reads the debt before `file` drops.
            match rustix::fs::statat(&walk.store, LOCK, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(named) if (named.st_dev, named.st_ino) == (locked.st_dev, locked.st_ino) => {
                    // The flock can free in the last sleep before the deadline: a hold taken
                    // past it drops, and the clean-up of a start or the write of a change that
                    // waited for it does not run.
                    self.after_fails(Step::Lock)
                        .and_then(|()| self.admitted(wait.deadline()))
                        .map_err(|error| self.failure(error))?;
                    return Ok(Some(file));
                }
                Ok(_) | Err(Errno::NOENT) => {
                    owed = self.owing.load(Ordering::SeqCst);
                    continue;
                }
                Err(errno) => {
                    return Err(self.failure(StoreError::system(Step::Lock, &path, errno)));
                }
            }
        }
        Err(LockFailure {
            error: StoreError::refused(
                &path,
                "took another file under its name each time a change waited for its lock, and only \
                 the server makes it",
            ),
            owed,
        })
    }

    /// `error` with the debt of the store as it stands now. A caller with the flock held calls it
    /// before the flock goes, so no writer that takes the flock after can change the debt that
    /// the failure says. `Busy` keeps the debt that its deadline read.
    fn failure(&self, error: StoreError) -> LockFailure {
        let owed = match &error {
            StoreError::Busy { owed, .. } => *owed,
            _ => self.owing.load(Ordering::SeqCst),
        };
        LockFailure { error, owed }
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
        // After the checks of the pair and of the serial, so the first block is the leaf that
        // the key matched, and the repair by hand keeps the pin.
        let count = loaded.key.cert.len();
        if self.kind.one_certificate() && count != 1 {
            return Err(StoreError::damaged(
                &path.join(CHAIN),
                format!(
                    "holds {count} certificates, and {} holds one. To keep the pin, keep the \
                     first CERTIFICATE block of {CHAIN} alone and restart",
                    self.kind.noun()
                ),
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
        made: &mut Option<(u64, u64)>,
    ) -> Result<(), StoreError> {
        let path = walk.store_path.join(serial.as_str());
        let directory =
            self.moded_directory(&walk.store, serial.as_str(), &path, Step::MakeGeneration)?;
        let opened = rustix::fs::fstat(&directory)
            .map_err(|errno| StoreError::system(Step::MakeGeneration, &path, errno))?;
        // The widths differ between systems, so the casts are not needless everywhere.
        #[allow(clippy::unnecessary_cast)]
        {
            *made = Some((opened.st_dev as u64, opened.st_ino as u64));
        }
        judge_directory(&directory, &path)?;
        self.create(&directory, KEY, &path.join(KEY), key, Step::WriteKey)?;
        self.after(Step::WriteKey);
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
        let text = pointer.map(Pointer::text);
        self.put_text(walk, text.as_deref().map(str::as_bytes))
    }

    /// [`Shared::put_pointer`] with the text of `current` as it is given, or `None` to remove it.
    fn put_text(&self, walk: &Walk, text: Option<&[u8]>) -> Result<(), Put> {
        let store = &walk.store;
        let path = walk.store_path.join(POINTER);
        let Some(text) = text else {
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
            .and_then(|()| self.create(store, TEMPORARY, &temporary, text, Step::StagePointer))
            .map_err(Put::NotChanged)?;
        let renamed = self.before(Step::Rename).and_then(|()| {
            rustix::fs::renameat(store, TEMPORARY, store, POINTER)
                .map_err(|errno| StoreError::system(Step::Rename, &path, errno))
                .and_then(|()| self.after_fails(Step::Rename))
        });
        if renamed.is_ok() {
            self.after(Step::Rename);
        }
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
            if is_fresh_lock(name)
                && rustix::fs::statat(&walk.store, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(
                    |stat| FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile,
                )
            {
                entries.push(Entry::FreshLock(name.to_owned()));
                continue;
            }
            let Some(serial) = Serial::parse(name) else {
                entries.push(Entry::Other(name.to_owned(), "is not a name of the store"));
                continue;
            };
            // A directory of ours alone: real, on the mount of the store, of the user that runs
            // the server, of mode 0700. A mount point is left as it is, and never emptied.
            let ours = self.beneath(&walk.store, name).map(|directory| {
                rustix::fs::fstat(&directory).is_ok_and(|stat| {
                    stat.st_uid == euid() && stat.st_mode & 0o7777 == DIRECTORY_MODE
                })
            });
            match ours {
                Ok(true) => entries.push(Entry::Generation(serial)),
                Err(Errno::XDEV) => entries.push(Entry::Other(
                    name.to_owned(),
                    "is a mount point, which the store never makes",
                )),
                Err(Errno::NOSYS | Errno::PERM) => entries.push(Entry::Other(
                    name.to_owned(),
                    "is not judged, because the system has no openat2 or refuses it, and the store \
                     opens a directory of its own with no mount crossed",
                )),
                Ok(false) | Err(_) => entries.push(Entry::Other(
                    name.to_owned(),
                    "is not a directory of mode 0700 that the store made",
                )),
            }
        }
        self.after(Step::List);
        Ok(entries)
    }

    /// Remove the directory of `serial`: each entry in it, then the directory. Nothing is
    /// followed, so a link in it goes and what it points at stays. A directory in it is one that
    /// the store never makes, so the removal is refused before it unlinks anything. So is a
    /// directory at the name that another mount covers, one of another user, and, where `made`
    /// names the directory that a write made, any other directory: nothing in it is unlinked.
    fn remove_generation(
        &self,
        walk: &Walk,
        serial: &Serial,
        made: Option<(u64, u64)>,
    ) -> Result<(), StoreError> {
        let path = walk.store_path.join(serial.as_str());
        self.before(Step::Remove)?;
        let directory = match self.beneath(&walk.store, serial.as_str()) {
            Ok(directory) => directory,
            Err(Errno::NOENT) => return Ok(()),
            Err(Errno::XDEV) => {
                return Err(StoreError::refused(
                    &path,
                    "is a mount point, and the store removes nothing beneath one",
                ));
            }
            Err(Errno::NOSYS | Errno::PERM) => return Err(no_beneath(Step::Remove, &path)),
            Err(Errno::LOOP | Errno::NOTDIR) => {
                return Err(StoreError::refused(
                    &path,
                    "is not a directory of the store, and the store follows no link",
                ));
            }
            Err(errno) => return Err(StoreError::system(Step::Remove, &path, errno)),
        };
        let held = rustix::fs::fstat(&directory)
            .map_err(|errno| StoreError::system(Step::Remove, &path, errno))?;
        if held.st_uid != euid() {
            return Err(StoreError::refused(
                &path,
                "is not of the user that runs the server, and the store removes nothing in it",
            ));
        }
        // The widths differ between systems, so the casts are not needless everywhere.
        #[allow(clippy::unnecessary_cast)]
        let held = (held.st_dev as u64, held.st_ino as u64);
        if made.is_some_and(|made| made != held) {
            return Err(StoreError::refused(
                &path,
                "is not the directory that the write made, and the store removes nothing in it",
            ));
        }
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
        // Nothing tells which directory a `current` that does not read names.
        if state.unread {
            return;
        }
        let entries = match self.entries(walk) {
            Ok(entries) => entries,
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "an old generation of {} stays until the next commit or start{}", self.kind.noun(), self.kind.left_tail());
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
            match self.remove_generation(walk, &serial, None) {
                Ok(()) => removed = true,
                Err(error) => {
                    tracing::warn!(target: TARGET, %error, generation = %serial, "an old generation of {} stays until the next commit or start{}", self.kind.noun(), self.kind.left_tail());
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
                tracing::warn!(target: TARGET, %error, "the start did not clean the store of {}", self.kind.noun());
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
                // A make of the lock in another process may link it now: it then finds the name
                // gone and makes another.
                Entry::FreshLock(name) => {
                    match rustix::fs::unlinkat(&walk.store, name.as_str(), AtFlags::empty()) {
                        Ok(()) | Err(Errno::NOENT) => changed = true,
                        Err(errno) => {
                            let error = StoreError::system(
                                Step::Remove,
                                &walk.store_path.join(&name),
                                errno,
                            );
                            tracing::warn!(target: TARGET, %error, "a lock file that a stopped make left in the store of {} stays", self.kind.noun())
                        }
                    }
                }
                Entry::Generation(serial) => {
                    if kept.is_some_and(|pointer| pointer.names(&serial)) {
                        continue;
                    }
                    match self.remove_generation(walk, &serial, None) {
                        Ok(()) => {
                            tracing::info!(target: TARGET, generation = %serial, "removed a generation of {} that nothing names", self.kind.noun());
                            opened.removed.push(serial);
                            changed = true;
                        }
                        Err(error) => {
                            tracing::warn!(target: TARGET, %error, generation = %serial, "a generation of {} that nothing names stays", self.kind.noun())
                        }
                    }
                }
                Entry::Other(name, why) => {
                    // The name is anybody's text, so the line names the store alone.
                    let store = format!("pki/{}", self.kind.directory());
                    tracing::warn!(target: TARGET, store, why, "left an entry that the store of {} does not make, its name left out", self.kind.noun());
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
        state::sync::full(directory).map_err(|errno| StoreError::system(step, path, errno))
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

    /// [`open_beneath`], or the errno that a test gave the name.
    fn beneath(&self, above: &OwnedFd, name: &str) -> Result<OwnedFd, Errno> {
        #[cfg(test)]
        if let Some(errno) = self.faults.beneath(name) {
            return Err(errno);
        }
        open_beneath(above, name)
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
    /// A lock file that a stopped make left before its link at `lock`.
    FreshLock(String),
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
