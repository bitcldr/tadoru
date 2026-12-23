//! The client identity of zone transfers: a key of ECDSA P-256 and a self-signed certificate for a
//! client alone, which the node shows to a primary that asks for mutual TLS. A primary allows the
//! node by the pin of the key, so nothing renews it, and its pin stays until a replace.
//!
//! It lives in `pki/transfer-client/`, by the code of the store of the self-signed certificate:
//!
//! ```text
//! pki/transfer-client/
//!   <serial>/key.pem     the key, PKCS #8 PEM
//!   <serial>/chain.pem   the certificate, which signs itself
//!   current              the serial in force, on one line
//!   .current.tmp         the next `current`, before its rename
//!   lock                 the flock of each change, and of a backup shared
//! ```
//!
//! A make writes and syncs a new generation, then renames `current`. The rename is the commit, and
//! nothing names the pin before the store synced it: the log line and the answer come after. A
//! replace removes the old generation once the rename is durable. That removal is best effort: one
//! that fails warns, and the old key stays on the disk, and in each backup, until the next commit
//! or start removes it.
//!
//! An identity that does not read stops nothing. The start keeps every directory, the state says
//! why, and only a replace makes a new one, with a new pin. A replace that cannot settle over it
//! leaves it unreadable, never absent, so no later need makes a pin that nobody asked for.
//!
//! The locks, in their order: the turn to open the store, the flock of `pki/transfer-client/lock`,
//! the mutex of the store, then the mutex of the state of this handle. One call opens the store at
//! a time, and the next one finds it in the slot, so no second start of the store cleans it while
//! the first store may still owe a put-back of `current`. A call waits for the turn until its one
//! deadline. The slot of the store is a mutex of its own. It is taken
//! before the mutex of the state where a call writes both, and never while a wait for the flock
//! runs, so each wait ends at the one deadline of its call. A state is written only with the slot
//! held and empty, or under the flock from what the store holds: so no call that failed late takes
//! the place of a store that another call opened, and no change decides from an old state. A
//! change that holds the flock takes the slot for a moment, to say that it runs before it touches
//! `current`, and again to say that it ended after it wrote the state: so a read of the slot and
//! the state never takes a state for the disk while a change may move `current`. The bind half of
//! a revision may call [`TransferIdentity::ensure`]
//! under the lock of the applier, which no holder of this flock waits for. No call here runs under
//! the publishing mutex or the slots of the listeners.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use dns_proto::KeyPin;

use crate::self_signed::make::{self, Leaf};
use crate::self_signed::{
    CommitError, Entering, Generation, InForce, Kind, LOCK_BOUND, LockFailure, Store, StoreError,
};

mod door;

pub use door::TransferIdentityDoor;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::transfer_identity";

/// How long the certificate is valid, from the floor of the clock gate: ten years of 365 days.
pub const VALIDITY_DAYS: i64 = 3650;

/// The end of the common name of the certificate, after the name of the node.
const NAME_TAIL: &str = " transfer client";

/// The longest common name (RFC 5280 appendix A, `ub-common-name`).
const COMMON_NAME_BOUND: usize = 64;

/// The client identity in force, as it reads from the store.
pub struct Identity {
    /// The serial of the leaf, which names its directory.
    pub serial: String,
    /// SHA-256 of the leaf, and of its `SubjectPublicKeyInfo`: the pin.
    pub fingerprints: tadoru_core::Fingerprints,
    /// The leaf in PEM, which is public, written again from the DER that the store read and
    /// parsed: one block, whatever else the file holds.
    pub certificate: String,
    /// `notBefore` and `notAfter`, in seconds since 1970.
    pub not_before: i64,
    pub not_after: i64,
    /// The key and the chain that a handshake shows.
    pub key: Arc<rustls::sign::CertifiedKey>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Identity")
            .field("serial", &self.serial)
            .field("fingerprints", &self.fingerprints)
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .field("key", &"<left out>")
            .finish_non_exhaustive()
    }
}

impl Identity {
    fn of(generation: &Generation) -> Result<Self, String> {
        let der = generation.loaded.leaf();
        // Fixed words: the words of the parser can repeat bytes of the file.
        let leaf =
            Leaf::read(&der).map_err(|_| String::from(crate::certificates::LEAF_UNPARSED))?;
        let validity = generation.loaded.validity;
        Ok(Self {
            serial: generation.serial.to_string(),
            fingerprints: leaf.fingerprints,
            // From the leaf that the load parsed, never from the text of the file, which could
            // hold another section, such as a key, that the parse skips.
            certificate: String::from_utf8_lossy(&make::pem("CERTIFICATE", &der)).into_owned(),
            not_before: make::seconds(validity.not_before),
            not_after: make::seconds(validity.expires),
            key: Arc::new(generation.loaded.key.clone()),
        })
    }
}

/// What the node knows of its client identity.
#[derive(Debug, Clone)]
pub enum IdentityState {
    /// The node has made none yet.
    Absent,
    /// The identity in force reads whole.
    Ready(Arc<Identity>),
    /// The identity in force does not read: the words say why, with paths and fixed words alone.
    /// Only a replace makes a new one.
    Unreadable(String),
    /// The store could not be opened for now, such as while a backup held it: the next need tries
    /// again.
    Unopened(String),
    /// No call opened the store yet. Its word is `unopened` too, with no reason.
    Unasked,
}

impl IdentityState {
    /// The word of the state, as the health names it.
    pub fn word(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Ready(_) => "ready",
            Self::Unreadable(_) => "unreadable",
            Self::Unopened(_) | Self::Unasked => "unopened",
        }
    }

    /// Why the identity cannot serve, where it cannot.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Absent | Self::Ready(_) | Self::Unasked => None,
            Self::Unreadable(reason) | Self::Unopened(reason) => Some(reason),
        }
    }
}

/// Why a make made nothing. The identity of before stands in each case but
/// [`MakeError::Uncertain`], where the disk may name the new one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MakeError {
    /// A make without a replace, where an identity is in force.
    #[error("the node has a client identity of transfers already")]
    Exists,
    /// A make without a replace, where the identity in force does not read.
    #[error("the client identity of transfers does not read: {0}")]
    Unreadable(String),
    /// A replace of the identity that the caller saw, where another one is in force: the pin of
    /// that one, or `None` where none that reads is in force.
    #[error("the client identity of transfers in force is not the one that the replace names")]
    Moved(Option<KeyPin>),
    /// A backup or another change held the store until the deadline.
    #[error("{0}")]
    Busy(String),
    /// The store did not open, for what is on the disk, such as a directory of a wrong mode or a
    /// link, or for a failed call of the system, so no identity of it can serve. Apart from an identity that does not read in a store
    /// that opened, which is [`MakeError::Unreadable`].
    #[error("the store of the client identity of transfers did not open: {0}")]
    Unopened(String),
    /// The write of the files failed, and the store owes nothing: the identity of before stands.
    #[error("the client identity of transfers could not be written: {0}")]
    Unwritten(String),
    /// The disk may name the new generation, and a restart may load it: a change failed while the
    /// store owes a put-back of the old `current`, which it could not make, or a commit worked and
    /// its new generation did not read back. Each next change, and each ensure, goes to the flock
    /// first, tries a put-back that is owed, and writes the state again from the generation in
    /// force that the store holds.
    #[error("whether the change of the client identity of transfers took is not known: {0}")]
    Uncertain(String),
}

/// What a make took the place of, as the store held it under its flock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replaced {
    /// No identity was in force.
    Nothing,
    /// An identity that read, with its pin.
    Readable([u8; 32]),
    /// An identity that did not read, so no pin of it was in force.
    Unreadable,
}

/// A new identity, and what it replaced.
#[derive(Debug)]
pub struct Made {
    pub identity: Arc<Identity>,
    pub replaced: Replaced,
}

/// The state of the handle, whether a call opened its store, and whether the state stands for the
/// disk, read together: no read pairs an old failure with a store that opened since, or a state
/// with the word of a later read that a change settled.
#[derive(Debug, Clone)]
pub struct Seen {
    pub state: IdentityState,
    pub store_opened: bool,
    /// The store is open, no change holds its flock, the store owes no put-back of `current`, and
    /// no commit waits to be read back.
    pub settled: bool,
}

/// What a call asks of the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ask {
    /// The identity in force, made where none is.
    Ensure,
    /// A new identity where none is.
    Make,
    /// A new identity in every state.
    Replace,
    /// A new identity in the place of the one that the caller saw alone: its pin, or `None` where
    /// the caller saw none that reads.
    ReplaceSeen(Option<KeyPin>),
}

/// A step that a test runs once inside a call.
#[cfg(test)]
type Hook = Box<dyn FnOnce() + Send>;

/// What a call found under the flock of the store, after it swept a put-back that was owed: the
/// identity in force, the reason why it does not read, or none.
type InForceRead = Option<Result<Arc<Identity>, String>>;

/// The client identity of the node, and its store. Cheap to clone.
#[derive(Clone)]
pub struct TransferIdentity {
    shared: Arc<Shared>,
}

struct Shared {
    state_root: PathBuf,
    /// The floor of the clock gate, in seconds since 1970: the `notBefore` of a new certificate.
    floor: i64,
    /// The budget of one call for its waits of the store: the call ends at `bound` after its start,
    /// and the turn of another open, the flock of the open and the flock of the change all wait
    /// until that one deadline. The work on the disk between them counts in it.
    bound: Duration,
    /// The store, once a call opened it. Taken alone.
    store: Mutex<Option<Store>>,
    /// Whether a change holds the flock now, from before it touches `current` to after it wrote
    /// the state. Written and read only with the slot held, so one read of the slot sees it with
    /// the state that it covers.
    changing: std::sync::atomic::AtomicBool,
    /// Whether a call opens the store now, and the signal of the end of its open.
    opening: Mutex<bool>,
    opened: Condvar,
    state: Mutex<IdentityState>,
    /// The faults of the store that the next open makes, for a test.
    #[cfg(test)]
    faults: Mutex<Option<crate::self_signed::tests::Faults>>,
    /// What the next change runs between the open of the store and the wait for its flock, for a
    /// test.
    #[cfg(test)]
    before_the_lock: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// What the next open runs before it waits for its turn, for a test.
    #[cfg(test)]
    before_the_turn: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// What the next open that fails runs before it takes the slot, for a test.
    #[cfg(test)]
    on_failed_open: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// How long the last change gave the flock to wait at most, for a test.
    #[cfg(test)]
    lock_budget: Mutex<Option<Duration>>,
    /// The deadline that the last change made at its start, for a test.
    #[cfg(test)]
    change_deadline: Mutex<Option<Instant>>,
    /// What the next open that works runs between its write of the slot and of the state, with
    /// the slot held, for a test.
    #[cfg(test)]
    between_the_writes: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// What the next open that works runs after its write of the state, with the slot free and the
    /// turn held, for a test.
    #[cfg(test)]
    after_the_install: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// What the next change runs right after its commit worked, before it writes the state, for a
    /// test of this crate or of a caller.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    after_the_commit: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Whether the next change whose commit works fails its read of the new generation, for a
    /// test of this crate or of a caller.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    unread_after_the_commit: std::sync::atomic::AtomicBool,
    /// What a read of [`TransferIdentity::seen`] runs after its sample, once the count of reads to
    /// pass by is 0, for a test.
    #[cfg(test)]
    after_the_sample: Mutex<Option<(usize, Hook)>>,
    /// Where the next read of [`TransferIdentity::seen`] says how far it came, once, for a test.
    #[cfg(test)]
    probes: Mutex<Option<std::sync::mpsc::Sender<tests::Probe>>>,
    /// The opens of the store that each call started, for a test of a caller.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    opens: std::sync::atomic::AtomicUsize,
}

impl TransferIdentity {
    /// Open the client identity under `state_root`, as a start does. Where `pki/transfer-client/`
    /// is missing, nothing is made. Where it is there, the start of the store runs: it syncs the
    /// store, removes `.current.tmp`, and, where the identity reads, every generation that
    /// `current` does not name, and makes `lock` where it is missing. It never fails: a store that
    /// does not open is a state, and the next need opens it again.
    pub fn open(state_root: &Path, gate: &tadoru_core::ClockGate) -> Self {
        let floor = gate.report(SystemTime::now(), Instant::now()).floor;
        Self::build(
            state_root,
            make::seconds(floor),
            LOCK_BOUND,
            #[cfg(test)]
            None,
        )
    }

    /// [`TransferIdentity::open`] where each call waits for the store at most `bound`, for a test
    /// of a caller that holds the lock of the store.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn open_bounded(state_root: &Path, gate: &tadoru_core::ClockGate, bound: Duration) -> Self {
        let floor = gate.report(SystemTime::now(), Instant::now()).floor;
        Self::build(
            state_root,
            make::seconds(floor),
            bound,
            #[cfg(test)]
            None,
        )
    }

    /// The client identity under `state_root`, with no open of the store: the first need opens it,
    /// within the bound of its own call, so it waits for the store once.
    pub fn unopened(state_root: &Path, gate: &tadoru_core::ClockGate) -> Self {
        let floor = gate.report(SystemTime::now(), Instant::now()).floor;
        Self::shell(
            state_root,
            make::seconds(floor),
            LOCK_BOUND,
            #[cfg(test)]
            None,
        )
    }

    /// [`TransferIdentity::unopened`] where each call waits for the store at most `bound`, for a
    /// test of a caller whose first need finds the store held.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn unopened_bounded(
        state_root: &Path,
        gate: &tadoru_core::ClockGate,
        bound: Duration,
    ) -> Self {
        let floor = gate.report(SystemTime::now(), Instant::now()).floor;
        Self::shell(
            state_root,
            make::seconds(floor),
            bound,
            #[cfg(test)]
            None,
        )
    }

    /// Whether a call opened the store: a state of `Unreadable` with the store open is an identity
    /// that does not read, and with no store a store that did not open.
    pub fn store_opened(&self) -> bool {
        self.shared.slot().is_some()
    }

    /// [`TransferIdentity::open`] with a floor, a bound and the faults of the store, for a test.
    #[cfg(test)]
    pub(crate) fn open_for_tests(
        state_root: &Path,
        floor: i64,
        bound: Duration,
        faults: Option<crate::self_signed::tests::Faults>,
    ) -> Self {
        Self::build(state_root, floor, bound, faults)
    }

    fn build(
        state_root: &Path,
        floor: i64,
        bound: Duration,
        #[cfg(test)] faults: Option<crate::self_signed::tests::Faults>,
    ) -> Self {
        let identity = Self::shell(
            state_root,
            floor,
            bound,
            #[cfg(test)]
            faults,
        );
        let deadline = Instant::now() + bound;
        if let Err(error) = identity.opened(deadline) {
            tracing::warn!(target: TARGET, %error, "the store of the client identity of transfers did not open, and the next need tries again");
        }
        identity
    }

    /// The identity under `state_root`, with its store not opened yet.
    fn shell(
        state_root: &Path,
        floor: i64,
        bound: Duration,
        #[cfg(test)] faults: Option<crate::self_signed::tests::Faults>,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                state_root: state_root.to_path_buf(),
                floor,
                bound,
                store: Mutex::new(None),
                changing: std::sync::atomic::AtomicBool::new(false),
                opening: Mutex::new(false),
                opened: Condvar::new(),
                state: Mutex::new(IdentityState::Unasked),
                #[cfg(test)]
                faults: Mutex::new(faults),
                #[cfg(test)]
                before_the_lock: Mutex::new(None),
                #[cfg(test)]
                before_the_turn: Mutex::new(None),
                #[cfg(test)]
                on_failed_open: Mutex::new(None),
                #[cfg(test)]
                lock_budget: Mutex::new(None),
                #[cfg(test)]
                change_deadline: Mutex::new(None),
                #[cfg(test)]
                between_the_writes: Mutex::new(None),
                #[cfg(test)]
                after_the_install: Mutex::new(None),
                #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
                after_the_commit: Mutex::new(None),
                #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
                unread_after_the_commit: std::sync::atomic::AtomicBool::new(false),
                #[cfg(test)]
                after_the_sample: Mutex::new(None),
                #[cfg(test)]
                probes: Mutex::new(None),
                #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
                opens: std::sync::atomic::AtomicUsize::new(0),
            }),
        }
    }

    /// What the node knows of its identity now. Reads no file.
    pub fn state(&self) -> IdentityState {
        self.shared.state().clone()
    }

    /// The state, whether a call opened the store, and whether the state stands for the disk, in
    /// one read: the slot first and the state second, the order of the open that writes both.
    /// Reads no file and waits for no store.
    pub fn seen(&self) -> Seen {
        let (state, store, settled) = self.sample();
        #[cfg(test)]
        self.shared.after_the_sample();
        Seen {
            state,
            store_opened: store.is_some(),
            settled,
        }
    }

    /// The state where it stands for the disk, in one read: the store is open, no change holds its
    /// flock, the store owes no put-back of `current`, and no commit waits to be read back. `None`
    /// otherwise. A caller that shows the key reads this, never [`TransferIdentity::state`].
    pub fn standing(&self) -> Option<IdentityState> {
        let seen = self.seen();
        seen.settled.then_some(seen.state)
    }

    /// The state and the store in the slot, in one read: the slot first and the state second, with
    /// the slot held, the order of the open that writes both. The third value says whether the
    /// state stands for the disk: no change holds the flock, and the store owes no put-back.
    fn sample(&self) -> (IdentityState, Option<Store>, bool) {
        #[cfg(test)]
        self.shared.probe_the_slot();
        let slot = self.shared.slot();
        let state = self.shared.state().clone();
        #[cfg(test)]
        self.shared.probe(tests::Probe::Sampled);
        let settled = !self
            .shared
            .changing
            .load(std::sync::atomic::Ordering::SeqCst)
            && slot.as_ref().is_some_and(|store| !store.owes());
        (state, slot.clone(), settled)
    }

    /// The step of the bind half of a revision that needs the identity: the identity in force, or
    /// a new one where the node has none. It never replaces one. One that does not read is
    /// `Unreadable`, which the revision warns about rather than refuses. `Busy`, `Unopened`,
    /// `Unwritten` and `Uncertain` refuse it, with their words. While the store owes a put-back of
    /// `current`, it tries the put-back under the flock first, and gives `Uncertain` where that
    /// fails: the disk may then name another identity, so no revision goes on beside it.
    pub fn ensure(&self, node_name: Option<&str>) -> Result<Arc<Identity>, MakeError> {
        // The usual case reads no file and waits for no backup: one read of the state, the slot
        // and whether the state stands for the disk. A store that did not open is opened again,
        // whatever its state says. A store that owes a put-back, or whose `current` a change may
        // move now, goes to the flock.
        let (state, _, settled) = self.sample();
        match state {
            IdentityState::Ready(identity) if settled => return Ok(identity),
            IdentityState::Unreadable(reason) if settled => {
                return Err(MakeError::Unreadable(reason));
            }
            _ => {}
        }
        self.change(node_name, Ask::Ensure, Instant::now() + self.shared.bound)
            .map(|made| made.identity)
    }

    /// Open the store where no call opened it, within the bound of one call, and give the state
    /// that the handle knows then. A store that does not open leaves its state, and the next call
    /// opens it again.
    pub fn open_store(&self) -> IdentityState {
        let _ = self.opened(Instant::now() + self.shared.bound);
        self.state()
    }

    /// Open the store where no call opened it, waiting until `deadline` at most, within the bound
    /// of one call. `Ok` only where the store is open, with the state then. `Busy` where a backup
    /// or another call held it, and `Unopened` for each other failure.
    pub fn open_checked(&self, deadline: Instant) -> Result<IdentityState, MakeError> {
        match self.opened(deadline.min(Instant::now() + self.shared.bound)) {
            Ok(_) => Ok(self.state()),
            Err(error @ StoreError::Busy { owed: true, .. }) => {
                Err(MakeError::Uncertain(error.to_string()))
            }
            Err(error @ StoreError::Busy { .. }) => Err(MakeError::Busy(error.to_string())),
            Err(error) => Err(MakeError::Unopened(error.to_string())),
        }
    }

    /// Settle the store where a change left it unsettled, waiting for it until `deadline` at most,
    /// within the bound of one call: open it where no call opened it, take its flock, put back a
    /// `current` that it owes, and write the state from the generation in force that it holds.
    /// It never makes an identity, so a node where no zone needs one settles a change that a
    /// request left, and a read then names the identity that the disk holds. The refusals are
    /// those of [`TransferIdentity::ensure`].
    pub fn settle(&self, deadline: Instant) -> Result<(), MakeError> {
        let deadline = deadline.min(Instant::now() + self.shared.bound);
        let store = self
            .opened(deadline)
            .map_err(|error| open_refusal(error, Ask::Ensure))?;
        let locked = flock(&store, deadline)?;
        let _running = Running::start(&self.shared);
        let in_force = self.swept(&store, &locked)?;
        self.write_state(in_force);
        Ok(())
    }

    /// Write the state from `in_force`, what [`TransferIdentity::swept`] found, under the flock.
    fn write_state(&self, in_force: InForceRead) {
        match in_force {
            // The read of the generation wrote the state.
            Some(Ok(_)) => {}
            Some(Err(reason)) => *self.shared.state() = IdentityState::Unreadable(reason),
            None => *self.shared.state() = IdentityState::Absent,
        }
    }

    /// The step of a request to make the identity: a new one where none is, or with `replace`, a
    /// new one in every state, with a new pin.
    pub fn make(&self, node_name: Option<&str>, replace: bool) -> Result<Made, MakeError> {
        self.make_until(node_name, replace, Instant::now() + self.shared.bound)
    }

    /// [`TransferIdentity::make`] where the waits for the store end at `deadline`, or at the bound
    /// of one call where that comes first. It is a deadline of admission: the store starts no
    /// work past it and gives `Busy`, and work that started goes on.
    pub fn make_until(
        &self,
        node_name: Option<&str>,
        replace: bool,
        deadline: Instant,
    ) -> Result<Made, MakeError> {
        let ask = match replace {
            true => Ask::Replace,
            false => Ask::Make,
        };
        let deadline = deadline.min(Instant::now() + self.shared.bound);
        self.change(node_name, ask, deadline)
    }

    /// A replace of the identity that the caller saw alone, with the waits of
    /// [`TransferIdentity::make_until`]: `seen` is its pin, or `None` where the caller saw none
    /// that reads. [`MakeError::Moved`] where another one is in force, and nothing changed. The
    /// compare runs under the flock, after a put-back that the store owed, so no change comes
    /// between it and the replace.
    pub fn replace_seen(
        &self,
        node_name: Option<&str>,
        seen: Option<KeyPin>,
        deadline: Instant,
    ) -> Result<Made, MakeError> {
        let deadline = deadline.min(Instant::now() + self.shared.bound);
        self.change(node_name, Ask::ReplaceSeen(seen), deadline)
    }

    /// The store, opened where no call opened it yet, within `deadline`. The slot is not held
    /// while the store opens: two calls that open at once each wait for the flock, and the first
    /// store put in the slot stays.
    fn opened(&self, deadline: Instant) -> Result<Store, StoreError> {
        if let Some(store) = self.shared.slot().clone() {
            return Ok(store);
        }
        #[cfg(test)]
        {
            // Taken out first, so that the mutex of the hook is not held while the hook runs.
            let run = self
                .shared
                .before_the_turn
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(run) = run {
                run();
            }
        }
        // One open at a time: a second start of the store would clean it while the store in the
        // slot may owe a put-back of `current`, and remove what that one still names.
        let turn = self.turn(deadline)?;
        if let Some(store) = self.shared.slot().clone() {
            return Ok(store);
        }
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        self.shared
            .opens
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        #[cfg(test)]
        let faults = self
            .shared
            .faults
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        #[cfg(test)]
        let opened = match faults {
            Some(faults) => Store::open_kind_with_faults(
                Kind::TransferClient,
                &self.shared.state_root,
                deadline,
                faults,
            ),
            None => Store::open_kind_until(
                Kind::TransferClient,
                &self.shared.state_root,
                deadline,
                Entering::Start,
            ),
        };
        #[cfg(not(test))]
        let opened = Store::open_kind_until(
            Kind::TransferClient,
            &self.shared.state_root,
            deadline,
            Entering::Start,
        );
        let (store, opened) = match opened {
            Ok(found) => found,
            Err(error) => {
                // The open is over, so the next call may take its turn. The state below is
                // written only under the slot, and only while the slot is empty.
                drop(turn);
                #[cfg(test)]
                {
                    // Taken out first, so that the mutex of the hook is not held while the hook runs.
                    let run = self
                        .shared
                        .on_failed_open
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .take();
                    if let Some(run) = run {
                        run();
                    }
                }
                // Another call opened the store in the meantime: its state stands.
                let slot = self.shared.slot();
                if let Some(store) = slot.as_ref() {
                    return Ok(store.clone());
                }
                *self.shared.state() = state_of_error(&error);
                return Err(error);
            }
        };
        let mut slot = self.shared.slot();
        if let Some(store) = slot.as_ref() {
            return Ok(store.clone());
        }
        let state = state_of_found(&opened);
        *slot = Some(store.clone());
        #[cfg(test)]
        self.shared.run(&self.shared.between_the_writes);
        *self.shared.state() = state;
        drop(slot);
        #[cfg(test)]
        self.shared.run(&self.shared.after_the_install);
        drop(turn);
        Ok(store)
    }

    /// The turn to open the store, waited for until `deadline`. It is taken before the slot and the
    /// flock and never while either is held, and it goes when the guard drops.
    fn turn(&self, deadline: Instant) -> Result<Turn<'_>, StoreError> {
        let mut opening = self
            .shared
            .opening
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while *opening {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                // A store that the call that holds the turn put in the slot may owe a put-back
                // already, so the refusal says what that store owes now.
                let owed = self.shared.slot().as_ref().is_some_and(Store::owes);
                return Err(StoreError::Busy {
                    path: PathBuf::from("pki")
                        .join(state::backup::self_signed::TRANSFER_CLIENT)
                        .join(state::backup::self_signed::LOCK),
                    owed,
                });
            }
            opening = self
                .shared
                .opened
                .wait_timeout(opening, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        *opening = true;
        Ok(Turn {
            shared: &self.shared,
        })
    }

    /// Open the store where it is not, take its flock, and do what `ask` asks under it, all within
    /// `deadline`.
    fn change(
        &self,
        node_name: Option<&str>,
        ask: Ask,
        deadline: Instant,
    ) -> Result<Made, MakeError> {
        #[cfg(test)]
        {
            *self
                .shared
                .change_deadline
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(deadline);
        }
        let store = self
            .opened(deadline)
            .map_err(|error| open_refusal(error, ask))?;
        #[cfg(test)]
        {
            // Taken out first, so that the mutex of the hook is not held while the hook runs.
            let run = self
                .shared
                .before_the_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(run) = run {
                run();
            }
        }
        #[cfg(test)]
        {
            *self
                .shared
                .lock_budget
                .lock()
                .unwrap_or_else(PoisonError::into_inner) =
                Some(deadline.saturating_duration_since(Instant::now()));
        }
        self.under_the_flock(&store, node_name, ask, deadline)
    }

    /// The part of [`TransferIdentity::change`] from the wait for the flock on.
    fn under_the_flock(
        &self,
        store: &Store,
        node_name: Option<&str>,
        ask: Ask,
        deadline: Instant,
    ) -> Result<Made, MakeError> {
        let locked = flock(store, deadline)?;
        // From here to its end the change says that it runs, so no read of the slot takes the
        // state for the disk while `current` may move.
        let _running = Running::start(&self.shared);
        let in_force = self.swept(store, &locked)?;
        if let Ask::ReplaceSeen(seen) = ask {
            let pin = match &in_force {
                Some(Ok(identity)) => Some(KeyPin::new(identity.fingerprints.public_key)),
                Some(Err(_)) | None => None,
            };
            if pin != seen {
                self.write_state(in_force);
                return Err(MakeError::Moved(pin));
            }
        }
        let replaced = match (in_force, ask) {
            (Some(Ok(identity)), Ask::Ensure) => {
                return Ok(Made {
                    identity,
                    replaced: Replaced::Nothing,
                });
            }
            (Some(Ok(_)), Ask::Make) => return Err(MakeError::Exists),
            (Some(Err(reason)), Ask::Ensure | Ask::Make) => {
                *self.shared.state() = IdentityState::Unreadable(reason.clone());
                return Err(MakeError::Unreadable(reason));
            }
            (Some(Ok(identity)), Ask::Replace | Ask::ReplaceSeen(_)) => {
                Replaced::Readable(identity.fingerprints.public_key)
            }
            (Some(Err(_)), Ask::Replace | Ask::ReplaceSeen(_)) => Replaced::Unreadable,
            (None, _) => Replaced::Nothing,
        };
        let pair = new_pair(node_name, self.shared.floor).map_err(MakeError::Unwritten)?;
        let stamp = store
            .stamp(0)
            .map_err(|error| MakeError::Unwritten(error.to_string()))?;
        let pending = locked
            .write(stamp, &pair.key, &pair.chain)
            .map_err(|error| match error {
                StoreError::Unresolved(..) => MakeError::Uncertain(error.to_string()),
                error => MakeError::Unwritten(error.to_string()),
            })?;
        let generation = match locked.commit(&pending) {
            Ok(generation) => {
                #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
                self.shared.run(&self.shared.after_the_commit);
                generation
            }
            Err(CommitError::Unresolved(error)) => {
                return Err(MakeError::Uncertain(error.to_string()));
            }
            // Nothing that the disk can hold names the new generation, so no start can serve it,
            // and its key goes.
            Err(CommitError::Stale) => {
                locked.discard(pending);
                return Err(MakeError::Unwritten(String::from(
                    "a newer change of the store committed first",
                )));
            }
            Err(CommitError::Failed(error)) => {
                locked.discard(pending);
                return Err(MakeError::Unwritten(error.to_string()));
            }
        };
        drop(pending);
        let read = Identity::of(&generation);
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        let read = match self
            .shared
            .unread_after_the_commit
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            true => Err(String::from(crate::certificates::LEAF_UNPARSED)),
            false => read,
        };
        // The commit worked, so `current` names the new generation, and a restart can load it. The
        // state still names the old one, so the change stays said, as after a change that unwinds:
        // each later ensure and ask goes to the flock, and writes the state again from the
        // generation in force that the store holds since this commit, with no new read of the disk.
        let identity = match read {
            Ok(identity) => Arc::new(identity),
            Err(reason) => {
                std::mem::forget(_running);
                return Err(MakeError::Uncertain(reason));
            }
        };
        *self.shared.state() = IdentityState::Ready(Arc::clone(&identity));
        log_made(&identity, replaced);
        Ok(Made { identity, replaced })
    }

    /// What the store holds in force under its flock `locked`, after a put-back that it owes.
    ///
    /// Each ask first puts the old `current` back where the store owes that, and removes the
    /// generation that the failed change left, under the flock. Else `exists`, `unreadable` or
    /// the identity of an ensure would speak of a store whose disk may name another identity.
    /// Past this point the store owes nothing, and only the commit of a change can leave a debt,
    /// which it gives as `Unresolved`: so each failure after it has its kind already, decided
    /// while the flock is held.
    fn swept(
        &self,
        store: &Store,
        locked: &crate::self_signed::Locked,
    ) -> Result<InForceRead, MakeError> {
        if store.owes() {
            locked
                .sweep()
                .map_err(|error| MakeError::Uncertain(error.to_string()))?;
        }
        // Under the flock no other change runs, here or in another process, so what the store holds
        // decides, and never the state of the handle, which a call may have written before.
        Ok(match store.in_force() {
            InForce::Ready(generation) => Some(self.identity_of(&generation)),
            InForce::Unreadable => Some(Err(self.unread_reason())),
            InForce::Absent => None,
        })
    }

    /// The identity of `generation`, the one of the state where it names the same serial.
    fn identity_of(&self, generation: &Generation) -> Result<Arc<Identity>, String> {
        if let IdentityState::Ready(identity) = self.state()
            && identity.serial == generation.serial.to_string()
        {
            return Ok(identity);
        }
        let identity = Arc::new(Identity::of(generation)?);
        *self.shared.state() = IdentityState::Ready(Arc::clone(&identity));
        Ok(identity)
    }

    /// Why the identity in force does not read, as the state says it, or in general words where
    /// the state says nothing of it.
    fn unread_reason(&self) -> String {
        match self.state() {
            IdentityState::Unreadable(reason) => reason,
            _ => String::from("the identity in force does not read"),
        }
    }

    /// Run `run` in the next open, before it waits for its turn.
    #[cfg(test)]
    pub(crate) fn run_before_the_turn(&self, run: Box<dyn FnOnce() + Send>) {
        *self
            .shared
            .before_the_turn
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(run);
    }

    /// Give the store that the next open makes these faults.
    #[cfg(test)]
    pub(crate) fn fault_the_next_open(&self, faults: crate::self_signed::tests::Faults) {
        *self
            .shared
            .faults
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(faults);
    }

    /// Run `run` in the next open that fails, before it takes the slot.
    #[cfg(test)]
    pub(crate) fn run_on_a_failed_open(&self, run: Box<dyn FnOnce() + Send>) {
        *self
            .shared
            .on_failed_open
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(run);
    }

    /// How long the last change gave the flock to wait at most.
    #[cfg(test)]
    pub(crate) fn lock_budget(&self) -> Option<Duration> {
        *self
            .shared
            .lock_budget
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The deadline that the last change made at its start.
    #[cfg(test)]
    pub(crate) fn change_deadline(&self) -> Option<Instant> {
        *self
            .shared
            .change_deadline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The opens of the store that the calls of this handle started, for a test of a caller.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn opens(&self) -> usize {
        self.shared.opens.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Run `run` in the next open that works, between its write of the slot and of the state.
    #[cfg(test)]
    pub(crate) fn run_between_the_writes(&self, run: Box<dyn FnOnce() + Send>) {
        *self
            .shared
            .between_the_writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(run);
    }

    /// Run `run` in the next open that works, after its write of the state, with the turn held.
    #[cfg(test)]
    pub(crate) fn run_after_the_install(&self, run: Box<dyn FnOnce() + Send>) {
        *self
            .shared
            .after_the_install
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(run);
    }

    /// Run `run` in the next change whose commit works, before it writes the state, for a test of
    /// this crate or of a caller. The flock of the store is held while it runs, and `current`
    /// names the new generation.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn run_after_the_commit(&self, run: Box<dyn FnOnce() + Send>) {
        *self
            .shared
            .after_the_commit
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(run);
    }

    /// Make the next change whose commit works fail its read of the new generation, as a leaf that
    /// did not read back would, for a test of this crate or of a caller.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn fault_the_read_after_the_commit(&self) {
        self.shared
            .unread_after_the_commit
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Run `run` in a read of [`TransferIdentity::seen`] right after its sample, with no lock of
    /// the handle held, once `pass` more reads passed by.
    #[cfg(test)]
    pub(crate) fn run_after_the_sample(&self, pass: usize, run: Hook) {
        *self
            .shared
            .after_the_sample
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((pass, run));
    }

    /// Where the next read of [`TransferIdentity::seen`] sends its first probe.
    #[cfg(test)]
    pub(crate) fn probe_the_next_seen(&self) -> std::sync::mpsc::Receiver<tests::Probe> {
        let (sender, receiver) = std::sync::mpsc::channel();
        *self
            .shared
            .probes
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(sender);
        receiver
    }

    /// Run `run` in the next change, between the open of the store and the wait for its flock.
    #[cfg(test)]
    pub(crate) fn run_before_the_lock(&self, run: Box<dyn FnOnce() + Send>) {
        *self
            .shared
            .before_the_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(run);
    }

    /// The store, for a test that strikes its faults.
    #[cfg(test)]
    pub(crate) fn store(&self) -> Option<Store> {
        self.shared.slot().clone()
    }
}

/// The turn of one call to open the store. Its drop lets the next call take it.
struct Turn<'a> {
    shared: &'a Shared,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        *self
            .shared
            .opening
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = false;
        self.shared.opened.notify_all();
    }
}

/// A change under the flock, said in the slot from its start to its drop. It is made after the
/// flock and drops before it.
struct Running<'a> {
    shared: &'a Shared,
}

impl<'a> Running<'a> {
    fn start(shared: &'a Shared) -> Self {
        let _slot = shared.slot();
        shared
            .changing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Self { shared }
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        // A change that unwinds may have moved `current` and not written the state, so the word
        // stays: each later ensure then goes to the flock, and the next change writes the state
        // from the store and clears it.
        if std::thread::panicking() {
            return;
        }
        let _slot = self.shared.slot();
        self.shared
            .changing
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Shared {
    fn slot(&self) -> MutexGuard<'_, Option<Store>> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn state(&self) -> MutexGuard<'_, IdentityState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run the hook in `hook` once, taken out first, so that its mutex is not held while it runs.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    fn run(&self, hook: &Mutex<Option<Box<dyn FnOnce() + Send>>>) {
        let run = hook.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(run) = run {
            run();
        }
    }

    /// Run the hook of the reads of [`TransferIdentity::seen`] where no more reads are to pass by,
    /// else count this one.
    #[cfg(test)]
    fn after_the_sample(&self) {
        let run = {
            let mut hook = self
                .after_the_sample
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match hook.as_mut() {
                Some((pass, _)) if *pass > 0 => {
                    *pass -= 1;
                    None
                }
                Some(_) => hook.take().map(|(_, run)| run),
                None => None,
            }
        };
        if let Some(run) = run {
            run();
        }
    }

    /// Say `Contended` where the slot is held now, before a read blocks on it.
    #[cfg(test)]
    fn probe_the_slot(&self) {
        if matches!(
            self.store.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ) {
            self.probe(tests::Probe::Contended);
        }
    }

    /// Send `probe` where a test waits for the first one.
    #[cfg(test)]
    fn probe(&self, probe: tests::Probe) {
        let probes = self
            .probes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(probes) = probes {
            let _ = probes.send(probe);
        }
    }
}

/// The state that a store which did not open gives: busy or a failed call is `Unopened`, the rest
/// does not read.
fn state_of_error(error: &StoreError) -> IdentityState {
    match error {
        StoreError::Busy { .. } | StoreError::Failed { .. } => {
            IdentityState::Unopened(error.to_string())
        }
        _ => IdentityState::Unreadable(unread_words(error)),
    }
}

/// The state that what a start or a read found gives.
fn state_of_found(opened: &crate::self_signed::Opened) -> IdentityState {
    match (&opened.unread_serving, &opened.serving) {
        (Some(error), _) => IdentityState::Unreadable(unread_words(error)),
        (None, Some(generation)) => match Identity::of(generation) {
            Ok(identity) => IdentityState::Ready(Arc::new(identity)),
            Err(reason) => IdentityState::Unreadable(reason),
        },
        (None, None) => IdentityState::Absent,
    }
}

/// What the client identity under `state_root` is, read with the server stopped: the same state
/// that a start gives, by the same reader of the store, and nothing written. It removes no
/// directory, syncs nothing and takes no flock of the store, so the caller holds the state root
/// alone, as the lock of the state root does for a command. The words of an identity that does not
/// read are those of the start.
pub fn read_stopped(state_root: &Path) -> IdentityState {
    match Store::read_only(Kind::TransferClient, state_root) {
        Ok(found) => state_of_found(&found),
        Err(error) => state_of_error(&error),
    }
}

/// The refusal of a call of `ask` whose open of the store failed with `error`.
fn open_refusal(error: StoreError, ask: Ask) -> MakeError {
    match error {
        StoreError::Busy { owed: true, .. } => MakeError::Uncertain(error.to_string()),
        StoreError::Busy { .. } => MakeError::Busy(error.to_string()),
        // A failure of the open is `Unopened`, a failed call of the system too, as in
        // `open_checked`: its reason stays out of the refusal of a revision and the log.
        error if matches!(ask, Ask::Ensure | Ask::Make) => MakeError::Unopened(error.to_string()),
        error => MakeError::Unwritten(error.to_string()),
    }
}

/// The flock of `store`, waited for until `deadline`.
///
/// A failure before the flock, while the store owes a put-back of `current`, leaves the disk free
/// to name the new generation of an earlier change, so its outcome is not known. Each failure
/// carries the debt as it stood when the store gave up, read with no wait for a writer that holds
/// the mutex of the store.
fn flock(store: &Store, deadline: Instant) -> Result<crate::self_signed::Locked, MakeError> {
    let locked = store
        .lock_until_with_debt(true, deadline)
        .map_err(|failure| match failure {
            LockFailure { error, owed: true } => MakeError::Uncertain(error.to_string()),
            LockFailure {
                error: error @ StoreError::Busy { .. },
                ..
            } => MakeError::Busy(error.to_string()),
            LockFailure { error, .. } => MakeError::Unwritten(error.to_string()),
        })?;
    locked.ok_or_else(|| {
        let words = String::from("the store went right after the store made it");
        match store.owes() {
            true => MakeError::Uncertain(words),
            false => MakeError::Unwritten(words),
        }
    })
}

/// Why the identity does not read, with what to do. A replace writes a new `current` over a file or
/// a link there, and a new generation beside a broken one, but no rename replaces a directory at
/// `current`, so that one must go by hand first.
fn unread_words(error: &StoreError) -> String {
    match error {
        StoreError::Refused { path, .. }
            if path.file_name() == Some(std::ffi::OsStr::new("current")) =>
        {
            format!(
                "{error}. A replace writes a new current over it, unless it is a directory: remove \
                 a directory at {} by hand first, and then a replace makes a new identity, with a \
                 new pin",
                path.display()
            )
        }
        error => error.to_string(),
    }
}

/// A new key and its certificate, both PEM.
struct Pair {
    key: zeroize::Zeroizing<Vec<u8>>,
    chain: Vec<u8>,
}

/// The common name of the certificate: the name of the node and [`NAME_TAIL`] where the whole
/// fits in 64 octets, and the name of the product with it otherwise.
pub(crate) fn common_name(node_name: Option<&str>) -> String {
    match node_name {
        Some(name) if !name.is_empty() && name.len() + NAME_TAIL.len() <= COMMON_NAME_BOUND => {
            format!("{name}{NAME_TAIL}")
        }
        _ => format!("{}{NAME_TAIL}", acme::der::FALLBACK_NAME),
    }
}

fn new_pair(node_name: Option<&str>, floor: i64) -> Result<Pair, String> {
    let (signer, pkcs8) =
        acme::der::CertificateKey::generate().map_err(|error| error.to_string())?;
    let pkcs8 = zeroize::Zeroizing::new(pkcs8);
    let name = common_name(node_name);
    let der = acme::der::client_certificate(
        &signer,
        &acme::der::ClientCertificate {
            common_name: &name,
            not_before: floor,
            not_after: floor.saturating_add(VALIDITY_DAYS * 24 * 60 * 60),
        },
    )
    .map_err(|error| error.to_string())?;
    Ok(Pair {
        key: zeroize::Zeroizing::new(make::pem("PRIVATE KEY", &pkcs8)),
        chain: make::pem("CERTIFICATE", &der),
    })
}

/// The line of a new identity: its pin and its fingerprint, and what it replaced. Never the key.
fn log_made(identity: &Identity, replaced: Replaced) {
    use base64::Engine as _;
    let fingerprints = api::routes::CertificateFingerprints::from(&identity.fingerprints);
    match replaced {
        Replaced::Readable(old) => tracing::info!(
            target: TARGET,
            public_key_sha256 = %fingerprints.public_key_sha256,
            certificate_sha256 = %fingerprints.certificate_sha256,
            replaced = %base64::engine::general_purpose::STANDARD.encode(old),
            "made the client identity of transfers"
        ),
        Replaced::Unreadable => tracing::info!(
            target: TARGET,
            public_key_sha256 = %fingerprints.public_key_sha256,
            certificate_sha256 = %fingerprints.certificate_sha256,
            replaced = "an identity that did not read",
            "made the client identity of transfers"
        ),
        Replaced::Nothing => tracing::info!(
            target: TARGET,
            public_key_sha256 = %fingerprints.public_key_sha256,
            certificate_sha256 = %fingerprints.certificate_sha256,
            "made the client identity of transfers"
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
