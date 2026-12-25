//! The refresh task of the secondary zones: their timers, the tries over their primaries, the
//! places of the transfers, the retry, the expiry of a copy, and the report of the tries.
//!
//! The task follows the revision in force, as the refresh task of the learned stubs does. For each
//! secondary that is on, it keeps the timers of its copy, the next try, the wait of the retry, the
//! try that runs and the start of the last one. A try asks the primaries in the order of
//! `zone.toml` ([`attempt`]): the SOA check, then IXFR from the copy, or AXFR where the zone holds
//! none, then the build of the copy and its load under the lock of the applier. A try ends within
//! [`TRY_LIMIT`], but for a load or a check that started, which waits for the lock to its end:
//! the lock then refuses it where the try ended, and nothing changes.
//!
//! - **The timers.** After a load or a check that worked, the next try comes after the refresh of
//!   the copy, held to the bounds of the zone (`zone::copy::CopyTimers`). After a try that failed
//!   with every primary, it comes after the retry. A zone with no copy retries at `min_retry`,
//!   and each later failure doubles the wait, up to `max_retry`.
//! - **The places.** At most [`AT_ONCE`] tries run at once over the server, and at most
//!   [`PER_PRIMARY`] transfers at once from one primary address. A zone whose primary is full
//!   waits for a free place, within its try.
//! - **The expiry.** The deadline of a copy is the cell of the zone that is published now, which
//!   the task reads at the top of each turn. It wakes at the earliest deadline of a secondary that
//!   is on and serves a copy, and asks the applier to stop the zone with the reason `expired`
//!   there. A check that landed first wins. A load or a check that brings a deadline earlier with
//!   no publish wakes the task too. The expiry waits for no read of the applier: the read of a
//!   revision runs as a job beside the turns, and no try starts while it runs.
//! - **The files.** A revision that takes a secondary away, or gives its id another apex, hands
//!   its files to the task, which deletes them, and tries again after [`REMOVAL_RETRY`] where that
//!   fails. A zone that the task begins to follow where the applier holds no copy has any copy
//!   left at its id deleted before its first try. So does a zone, on or off, whose generation in
//!   the applier changed: it left and came back in a revision that the task did not see. Each
//!   deletion holds the lock of the applier, and spares a copy that the applier holds, which a
//!   load put in place. So a zone made again at an id never takes a stale copy, and the disk holds
//!   the copy of each zone that serves one.
//! - **The incarnation and the generation.** Each time the task begins to follow a zone, the zone
//!   takes a new count, and the end of a try of the zone before counts for nothing. Each load and
//!   check of a try carries that count and the generation of the zone in the applier, the
//!   revision since which it has been a secondary at its apex. The lock refuses a try of another
//!   incarnation or generation.
//! - **The report.** The task publishes `zone::copy::CopyTries` at the start and the end of each
//!   try, and at each turn where a state changed. It holds the last ZONEMD verification of a copy
//!   of each zone, where the value of `zonemd` in force is not `off`.
//! - **ZONEMD.** A try verifies each copy that a transfer brings, between its build and its load
//!   ([`zonemd`]). A revision that changes `zonemd` keeps the copy that serves, and starts a full
//!   try at once: AXFR from each primary whose serial is not behind, so the copy meets the new
//!   value. The task knows the value under which the copy took its mark from the last try that
//!   loaded a copy, or that found it current by a transfer. Each try is full while that value is
//!   not the one in force. A check of the serial, and a try that started under the value before,
//!   leave the tries full. Where the task does not know the value, at its start and for a zone
//!   that it begins to follow again, each try is full until one marks the copy, unless `zonemd`
//!   is `off`. At its start, the task knows the value of a copy whose mark on the disk is the one
//!   that the verification of the start gave, under the value of the start. A copy that the start
//!   doubted, or judged under another value than the one in force, is tried at once.
//!
//! - **The asks.** An ask of the API ([`Asks`]) starts a try now, at most once in
//!   [`zone::REFRESH_FLOOR`] from the start of the last try, whatever started it, on the monotonic
//!   clock. An ask while a try of the zone runs starts nothing. An ask that finds every place taken
//!   marks the zone, and the marked zones take the next free places in the order of their first
//!   mark. An ask with `full` asks each primary for AXFR with no check of the serial first.
//!
//! - **NOTIFY.** With [`Asks::with_notifies`], the task takes the slots that the pipeline fills
//!   for each NOTIFY ([`notified`]) before each decision that can start a try. A slot with a check
//!   starts a try of its zone, with its sender first where that is still a primary. A NOTIFY
//!   during a try leads to one more try after it, however many come. The tries that a NOTIFY alone
//!   makes due start at most [`NOTIFY_CHECKS`] in any one second over the server.
//!
//! - **The metrics** ([`meters`]). Each try that ended, each transfer in by how it ended, and
//!   the secondaries of the revision in force by their state, which read 0 once the task ends.
//!
//! A zone that is off is not followed: it runs no try and gets no expiry, and its deadline runs
//! on. Turned on again, it is followed as a new zone: a copy past its deadline expires, and a try
//! starts at once.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, SystemTime};

use config::{ConfigManager, CopyExpired, HeldCopy, STOP_EXPIRED};
use dns_proto::{Name, Serial, Soa};
use settings::local_root_state::StartCheck;
use settings::zones::ZonemdPolicy;
use tadoru_core::tsig::ReplyFault;
use wall::Wall;
use zone::ZoneId;
use zone::copy::{
    CopyBounds, CopyDeadline, CopyLastTry, CopyOutcome, CopyState, CopyTimers, CopyTransferKind,
    CopyTries, CopyTry, CopyVerification,
};

mod attempt;
mod catalog;
mod identity;
mod meters;
mod notified;
mod root;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
mod wall;
mod zonemd;

use attempt::{Places, Tried, Way, Why};
pub use catalog::{
    CATALOG_MESSAGES, CATALOG_OCTETS, CATALOG_RECORDS, REFUSED_SEEN, SYNC_DAY, SYNC_GAP,
};

/// The target of the log events of this module: the path that it would have in the crate
/// `tadoru`, as the other tasks name theirs.
const TARGET: &str = "tadoru::secondary";

/// How long one try of a secondary runs at most, over every primary. A load that started runs to
/// its end.
pub const TRY_LIMIT: Duration = Duration::from_secs(15 * 60);

/// How many tries run at once over the server, as the refresh of the learned stubs.
const AT_ONCE: usize = 4;

/// How many transfers run at once from one primary address: the places that a transfer out of
/// this server gives one client.
const PER_PRIMARY: usize = 2;

/// How many tries that a NOTIFY alone makes due start in any one second over the server, which
/// bounds the SOA queries that forged NOTIFY can cause (RFC 1996 section 5).
pub const NOTIFY_CHECKS: usize = 20;

/// The longest the task sleeps before it reads the wall clock again, so a clock that jumps
/// forward wakes it within this.
const LONGEST_SLEEP: Duration = Duration::from_secs(300);

/// The longest wait of the read of the book of the applier at the end of a try that committed
/// nothing, which waits for its lock behind a load.
const BOOK_WAIT: Duration = Duration::from_secs(60);

/// How long the task waits before it tries again to delete the files of a zone, to read the
/// secondaries of a revision, or to expire a copy whose last answer left it due with no publish
/// since.
const REMOVAL_RETRY: Duration = Duration::from_secs(60);

/// The end of the refresh on demand that the task keeps: the asks of the API, and the report of the
/// tries that the API reads.
pub struct Asks {
    asks: tokio::sync::mpsc::Receiver<zone::RefreshAsk>,
    tries: Arc<arc_swap::ArcSwap<CopyTries>>,
    notifies: Option<pipeline::NotifyWake>,
    root: Option<root::follow::RootFollow>,
    catalogs: Option<catalog::Syncs>,
    releases: Option<tokio::sync::mpsc::Receiver<config::CatalogRelease>>,
    xot: Option<resolver::xot::XotClients>,
    identity: Option<tokio::sync::watch::Receiver<u64>>,
}

impl Asks {
    /// The task's end: it takes the asks from `asks`, and stores its report in `tries`.
    pub fn new(
        asks: tokio::sync::mpsc::Receiver<zone::RefreshAsk>,
        tries: Arc<arc_swap::ArcSwap<CopyTries>>,
    ) -> Self {
        Self {
            asks,
            tries,
            notifies: None,
            root: None,
            catalogs: None,
            releases: None,
            xot: None,
            identity: None,
        }
    }

    /// The same, with the clients of TLS and QUIC, which ask the encrypted primaries. Without
    /// them, each try of a zone with encrypted primaries ends with `tls-unserved`: the task has no
    /// client of TLS or QUIC, so the try sends nothing.
    #[must_use]
    pub fn with_xot(mut self, clients: resolver::xot::XotClients) -> Self {
        self.xot = Some(clients);
        self
    }

    /// The same, with the wake of the client identity, whose value moves at each show of a new
    /// key to the clients. A zone whose try failed with `tls-no-identity` on its channel of now
    /// tries again at once after the next show. Without it, such a zone waits for its retry.
    #[must_use]
    pub fn with_identity_wake(mut self, wake: tokio::sync::watch::Receiver<u64>) -> Self {
        self.identity = Some(wake);
        self
    }

    /// The same, with the end of the slots of NOTIFY of the pipeline, whose wake the task follows.
    /// Without it, the task takes no NOTIFY.
    #[must_use]
    pub fn with_notifies(mut self, wake: pipeline::NotifyWake) -> Self {
        self.notifies = Some(wake);
        self
    }

    /// The same, with the slot of the walk that the task puts the copy of the local root in, and
    /// the trust anchors and the clock gate that prove the apex of each copy. Without it, the task
    /// follows no local root.
    #[must_use]
    pub fn with_local_root(
        mut self,
        slot: Arc<resolver::LocalRoot>,
        anchors: Arc<resolver::Anchors>,
        clock: Arc<tadoru_core::ClockGate>,
    ) -> Self {
        self.root = Some(root::follow::RootFollow::new(slot, anchors, clock));
        self
    }

    /// The same, with the sync of the secondary catalog zones, which stores its report in
    /// `reports`, and whose pace waits at a start until `clock` trusts the wall clock. Without it,
    /// the task syncs no catalog zone.
    #[must_use]
    pub fn with_catalog_reports(
        mut self,
        reports: Arc<arc_swap::ArcSwap<zone::CatalogReports>>,
        clock: Arc<tadoru_core::ClockGate>,
    ) -> Self {
        self.catalogs = Some(catalog::Syncs::new(reports, clock));
        self
    }

    /// The same, with the end of the releases of the API, each of which the task answers once.
    /// A release finds no catalog zone where [`Asks::with_catalog_reports`] gave no sync.
    #[must_use]
    pub fn with_catalog_releases(
        mut self,
        releases: tokio::sync::mpsc::Receiver<config::CatalogRelease>,
    ) -> Self {
        self.releases = Some(releases);
        self
    }
}

/// One reading of the two clocks: the wall clock of the task for the timers and the report, and
/// the monotonic one for the floor of an ask, which a wall clock that jumps does not move.
#[derive(Debug, Clone, Copy)]
struct Now {
    wall: SystemTime,
    instant: tokio::time::Instant,
}

impl Now {
    fn read(wall: Wall) -> Self {
        Self {
            wall: wall.now(),
            instant: tokio::time::Instant::now(),
        }
    }
}

/// The start of a try, on both clocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Started {
    at: tokio::time::Instant,
    wall: SystemTime,
}

/// An ask that waits for a free place: the count of the task at its first mark, which orders the
/// marked zones, and whether an ask of the mark wants a whole transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Marked {
    order: u64,
    full: bool,
}

/// What an ask does after its reply was taken, with the `full` of the ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    Nothing,
    Mark(bool),
    Start(bool),
}

/// What the task follows of one secondary of the revision: its name, its primaries in the order of
/// `zone.toml`, the bounds of its timers, what a copy needs of its ZONEMD record to load, whether
/// it is a catalog zone, and the TSIG key of its primaries.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Definition {
    apex: Name<'static>,
    primaries: Vec<SocketAddr>,
    bounds: CopyBounds,
    zonemd: ZonemdPolicy,
    /// Whether the zone is a secondary catalog zone, whose transfer and copy take the bounds of
    /// [`catalog`].
    catalog: bool,
    /// The name of the TSIG key that signs each check and each transfer, from `primary_key`.
    key: Option<Name<'static>>,
    /// How the zone asks its primaries: over plain DNS, or over TLS or QUIC alone with its
    /// entries, pins and client certificate. The book grants a try the turn of its channel only
    /// where this is the channel noted for the zone.
    channel: settings::zones::PrimaryChannel,
}

impl Definition {
    fn of(secondary: &settings::zones::SecondaryZone) -> Self {
        Self {
            apex: secondary.apex().clone(),
            primaries: secondary.primaries().iter().copied().collect(),
            bounds: secondary.bounds(),
            zonemd: secondary.zonemd(),
            catalog: secondary.is_catalog(),
            key: secondary.primary_key().cloned(),
            channel: secondary.channel().clone(),
        }
    }

    /// Whether the zone is a secondary catalog zone over TLS or QUIC, whose copy plans its members
    /// only once a whole transfer over its channel proves it.
    fn proves_catalog(&self) -> bool {
        self.catalog && self.channel.encrypted().is_some()
    }
}

/// What the task saw of the copy that the applier holds: the SOA of its zone, the cell of its
/// deadline, which the applier and the task share, and what the start found of it where the start
/// read it from the disk.
#[derive(Debug, Clone)]
struct Seen {
    soa: Soa<'static>,
    deadline: CopyDeadline,
    start: Option<StartCheck>,
}

impl Seen {
    fn of(held: &HeldCopy) -> Self {
        Self {
            soa: held.copy().zone().soa().clone(),
            deadline: held.deadline().clone(),
            start: held.start().cloned(),
        }
    }

    fn timers(&self, bounds: CopyBounds) -> CopyTimers {
        CopyTimers::of(&self.soa, bounds)
    }
}

/// The seconds since 1970 of `at`, as the applier stamps its rows, and 0 before 1970.
fn seconds(at: SystemTime) -> i64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The hooks of the tests of the task.
#[cfg(test)]
#[derive(Debug)]
struct Hooks {
    /// The next try panics at its start.
    panic_next: std::sync::atomic::AtomicBool,
    /// The checks that reached their call of the applier.
    checks: std::sync::atomic::AtomicUsize,
    /// Each check holds this before its call of the applier, so a test can hold the checks.
    before_check: std::sync::Mutex<()>,
    /// The times that the lock of the applier asked a try whether it holds: a load or a check took
    /// the lock.
    asked: std::sync::atomic::AtomicUsize,
    /// Each read of a revision holds this first, so a test can hold the task before it follows.
    before_read: std::sync::Mutex<()>,
    /// The reads of a revision that reached [`Hooks::before_read`].
    reads: std::sync::atomic::AtomicUsize,
    /// Each deletion of files holds this first, so a test can hold the task before it deletes.
    before_remove: std::sync::Mutex<()>,
    /// The deletions of files that reached [`Hooks::before_remove`].
    removes: std::sync::atomic::AtomicUsize,
    /// The deletion of the files of this zone fails, each time.
    fail_remove: std::sync::Mutex<Option<ZoneId>>,
    /// Each zone whose files a deletion reached, in its order.
    removed: Mutex<Vec<ZoneId>>,
    /// The zone whose stages and check writes the next tries see refused, as on a system with no
    /// `openat2`.
    held_back: std::sync::Mutex<Option<ZoneId>>,
    /// The next deletion of files panics.
    panic_remove: std::sync::atomic::AtomicBool,
    /// Each read of a revision from this count on, counted from 1, fails: 0 for none.
    fail_reads_from: std::sync::atomic::AtomicUsize,
    /// The turns of the loop of the task.
    turns: std::sync::atomic::AtomicUsize,
    /// The loop of the task panics at the start of this turn, counted from 1: 0 for none.
    panic_turn: std::sync::atomic::AtomicUsize,
    /// The revisions that the task followed.
    follows: std::sync::atomic::AtomicUsize,
    /// The ZONEMD verifications that a try ran.
    verifications: std::sync::atomic::AtomicUsize,
    /// The builds of a copy that a try began, after a transfer.
    builds: std::sync::atomic::AtomicUsize,
    /// Each load holds this after its temporary file and before the lock, so a test can hold it.
    before_load: std::sync::Mutex<()>,
    /// The loads that reached [`Hooks::before_load`].
    loads: std::sync::atomic::AtomicUsize,
    /// Each load holds this after the applier answered it, before the try goes on, so a test can
    /// land a revision between a load and the end of its try.
    after_load: std::sync::Mutex<()>,
    /// The loads that reached [`Hooks::after_load`].
    answered: std::sync::atomic::AtomicUsize,
    /// Each ZONEMD verification holds this before it runs, on its blocking thread.
    before_verification: std::sync::Mutex<()>,
    /// The recorder of the metrics that the blocking threads of the tries count in, which hold no
    /// recorder of the test.
    recorder: std::sync::OnceLock<metrics_exporter_prometheus::PrometheusRecorder>,
    /// The next try that ends gives no read of the book at its end, as one whose read timed out.
    lose_book: std::sync::atomic::AtomicBool,
    /// The calls of the applier to expire a copy.
    expiries: std::sync::atomic::AtomicUsize,
    /// The tries whose future lives: each holds a [`Alive`] beside its client and socket.
    alive: Arc<std::sync::atomic::AtomicUsize>,
    /// The [`Alive`] of each try waits this long in its drop, as a slow release would.
    slow_drop: Mutex<Duration>,
    /// The source addresses of the clients of the task, where a test names some.
    sources: Mutex<Vec<std::net::IpAddr>>,
    /// The next try whose load or check the applier took panics right after it, before the try
    /// reads its end.
    panic_after_commit: std::sync::atomic::AtomicBool,
    /// Each read of the book at the end of a try holds this first, so a test can hold it.
    hold_end_read: std::sync::Mutex<()>,
    /// Each try holds this at its very end, before it gives its end to the loop.
    hold_try_end: tokio::sync::Mutex<()>,
    /// Each transfer of a try holds this after its check and before its call of the client, once
    /// it counted itself in [`Hooks::transfer_calls`].
    before_transfer: tokio::sync::Mutex<()>,
    /// The transfers of the tries that reached [`Hooks::before_transfer`].
    transfer_calls: std::sync::atomic::AtomicUsize,
    /// The reads of the copy and its proof at the start of a try.
    proof_reads: std::sync::atomic::AtomicUsize,
    /// The polls of the tries that ended, each counted at its end.
    polls: std::sync::atomic::AtomicUsize,
    /// The links to an encrypted primary that ended, made or failed.
    link_ends: std::sync::atomic::AtomicUsize,
    /// Each gate of a send of a try over TLS or QUIC waits here first, so a test can hold one.
    gate_pause: Arc<tests::xot::GatePause>,
    /// Each call of the applier to expire a copy holds this first, after its count in
    /// [`Hooks::expiries`].
    hold_expiry: std::sync::Mutex<()>,
    /// The calls of the applier to expire a copy that the applier answered.
    expiry_answers: std::sync::atomic::AtomicUsize,
    /// Each call of the applier to expire a copy holds this after the applier answered it, after
    /// its count in [`Hooks::expiry_answers`].
    hold_expiry_answer: std::sync::Mutex<()>,
    /// A test step that the loop runs once, right after its next read of the published zones.
    after_snapshot: AfterSnapshot,
    /// A test step that the next start of a try runs once, after it read the key set and before
    /// it takes the lock of the publish, so a test can publish a revision there.
    before_admit: AfterSnapshot,
    /// A test step that the next try of a secondary runs once right before its spawn, which the
    /// admission runs inside the lock of the publish.
    at_spawn: AfterSnapshot,
    /// Each write of the slot of the walk, in its order.
    slot_writes: Mutex<Vec<root::follow::SlotWrite>>,
    /// The turns skip the sync of the local root while this is set, so a join is the only sync.
    skip_root_sync: std::sync::atomic::AtomicBool,
    /// Each index job of the local root holds this before its build, so a test can hold it.
    before_index: std::sync::Mutex<()>,
    /// The index jobs that reached [`Hooks::before_index`].
    indexes: std::sync::atomic::AtomicUsize,
    /// The builds of the index jobs fail while this is set, as for a copy that does not build.
    fail_index: std::sync::atomic::AtomicBool,
    /// The index jobs panic after their build while this is set.
    lose_index: std::sync::atomic::AtomicBool,
    /// The builds of the index jobs panic while this is set.
    panic_index_build: std::sync::atomic::AtomicBool,
    /// The index jobs that the loop took at their join.
    index_joins: std::sync::atomic::AtomicUsize,
    /// The hooks of the sync of the catalog zones.
    catalog: catalog::CatalogHooks,
    /// The wake of the client identity that the start of the test gives the task, where a test
    /// sets one.
    identity_wake: Mutex<Option<tokio::sync::watch::Receiver<u64>>>,
}

/// A step of a test that the loop of the task runs once after it reads the published zones.
#[cfg(test)]
#[derive(Default)]
struct AfterSnapshot(std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>);

#[cfg(test)]
impl std::fmt::Debug for AfterSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AfterSnapshot")
    }
}

#[cfg(test)]
impl AfterSnapshot {
    /// Run the step once, where a test set one.
    fn run(&self) {
        let step = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(step) = step {
            step();
        }
    }
}

/// The place of a try in [`Hooks::alive`], held by the future of the try, so a test sees when the
/// future, and the socket of its transfer with it, is gone.
#[cfg(test)]
struct Alive {
    alive: Arc<std::sync::atomic::AtomicUsize>,
    slow: Duration,
}

#[cfg(test)]
impl Alive {
    fn of(hooks: &Hooks) -> Self {
        hooks.alive.fetch_add(1, Ordering::SeqCst);
        Self {
            alive: Arc::clone(&hooks.alive),
            slow: *hooks
                .slow_drop
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        }
    }
}

#[cfg(test)]
impl Drop for Alive {
    fn drop(&mut self) {
        std::thread::sleep(self.slow);
        self.alive.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
impl Hooks {
    /// Panic where [`Hooks::panic_after_commit`] is set and the applier took the load or the
    /// check of the try (`committed`).
    fn after_commit(&self, committed: bool) {
        if committed && self.panic_after_commit.swap(false, Ordering::SeqCst) {
            panic!("a try panics after its commit");
        }
    }

    /// `joined`, with no read of the book at the end of its try where [`Hooks::lose_book`] is set.
    fn lost_book(
        &self,
        joined: Result<(tokio::task::Id, Job), tokio::task::JoinError>,
    ) -> Result<(tokio::task::Id, Job), tokio::task::JoinError> {
        match joined {
            Ok((task, Job::Tried(id, incarnation, mut tried, sessions)))
                if self.lose_book.swap(false, Ordering::SeqCst) =>
            {
                tried.book = None;
                Ok((task, Job::Tried(id, incarnation, tried, sessions)))
            }
            joined => joined,
        }
    }
}

#[cfg(test)]
impl Default for Hooks {
    fn default() -> Self {
        Self {
            panic_next: std::sync::atomic::AtomicBool::new(false),
            checks: std::sync::atomic::AtomicUsize::new(0),
            before_check: std::sync::Mutex::new(()),
            asked: std::sync::atomic::AtomicUsize::new(0),
            before_read: std::sync::Mutex::new(()),
            reads: std::sync::atomic::AtomicUsize::new(0),
            before_remove: std::sync::Mutex::new(()),
            removes: std::sync::atomic::AtomicUsize::new(0),
            removed: Mutex::default(),
            fail_remove: std::sync::Mutex::new(None),
            held_back: std::sync::Mutex::new(None),
            panic_remove: std::sync::atomic::AtomicBool::new(false),
            fail_reads_from: std::sync::atomic::AtomicUsize::new(0),
            turns: std::sync::atomic::AtomicUsize::new(0),
            panic_turn: std::sync::atomic::AtomicUsize::new(0),
            follows: std::sync::atomic::AtomicUsize::new(0),
            verifications: std::sync::atomic::AtomicUsize::new(0),
            builds: std::sync::atomic::AtomicUsize::new(0),
            before_load: std::sync::Mutex::new(()),
            loads: std::sync::atomic::AtomicUsize::new(0),
            after_load: std::sync::Mutex::new(()),
            answered: std::sync::atomic::AtomicUsize::new(0),
            before_verification: std::sync::Mutex::new(()),
            recorder: std::sync::OnceLock::new(),
            lose_book: std::sync::atomic::AtomicBool::new(false),
            expiries: std::sync::atomic::AtomicUsize::new(0),
            alive: Arc::default(),
            slow_drop: Mutex::new(Duration::ZERO),
            sources: Mutex::default(),
            panic_after_commit: std::sync::atomic::AtomicBool::new(false),
            hold_end_read: std::sync::Mutex::new(()),
            hold_try_end: tokio::sync::Mutex::new(()),
            before_transfer: tokio::sync::Mutex::new(()),
            transfer_calls: std::sync::atomic::AtomicUsize::new(0),
            proof_reads: std::sync::atomic::AtomicUsize::new(0),
            polls: std::sync::atomic::AtomicUsize::new(0),
            link_ends: std::sync::atomic::AtomicUsize::new(0),
            gate_pause: Arc::default(),
            hold_expiry: std::sync::Mutex::new(()),
            expiry_answers: std::sync::atomic::AtomicUsize::new(0),
            hold_expiry_answer: std::sync::Mutex::new(()),
            after_snapshot: AfterSnapshot::default(),
            before_admit: AfterSnapshot::default(),
            at_spawn: AfterSnapshot::default(),
            slot_writes: Mutex::default(),
            skip_root_sync: std::sync::atomic::AtomicBool::new(false),
            before_index: std::sync::Mutex::new(()),
            indexes: std::sync::atomic::AtomicUsize::new(0),
            fail_index: std::sync::atomic::AtomicBool::new(false),
            lose_index: std::sync::atomic::AtomicBool::new(false),
            panic_index_build: std::sync::atomic::AtomicBool::new(false),
            index_joins: std::sync::atomic::AtomicUsize::new(0),
            catalog: catalog::CatalogHooks::default(),
            identity_wake: Mutex::default(),
        }
    }
}

#[cfg(test)]
impl Hooks {
    /// Count a read of a revision that reached its call of the applier, and wait for the test to
    /// let it go. Whether the read fails ([`Hooks::fail_reads_from`]).
    fn before_read(&self) -> bool {
        let at = self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        drop(
            self.before_read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let from = self
            .fail_reads_from
            .load(std::sync::atomic::Ordering::SeqCst);
        from != 0 && at >= from
    }

    /// The refusal that a test gives a stage or a check write of `id`: that of a system with no
    /// `openat2`.
    fn place_refused(&self, id: &ZoneId) -> Option<zone_store::secondary_copies::PlaceError> {
        let held = self
            .held_back
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        (held.as_ref() == Some(id)).then(|| {
            zone_store::secondary_copies::PlaceError::NoBeneath(PathBuf::from(id.as_str()))
        })
    }

    /// What a test makes of the deletion of the files of `id`: a panic, or a failure.
    #[allow(clippy::panic)]
    fn at_remove(&self, id: &ZoneId) -> Result<(), zone_store::secondary_copies::PlaceError> {
        if self
            .panic_remove
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            panic!("a test panics this deletion");
        }
        self.removed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(id.clone());
        let fails = self
            .fail_remove
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match fails.as_ref() == Some(id) {
            true => Err(zone_store::secondary_copies::PlaceError::Io {
                path: PathBuf::from(id.as_str()),
                source: std::io::Error::other("a test fails this deletion"),
            }),
            false => Ok(()),
        }
    }

    /// Count a deletion of files that reached its call of the applier, and wait for the test to
    /// let it go.
    fn before_remove(&self) -> std::sync::MutexGuard<'_, ()> {
        self.removes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.before_remove
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Count a load that wrote its temporary file, and wait for the test to let it go.
    fn before_load(&self) -> std::sync::MutexGuard<'_, ()> {
        self.loads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.before_load
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Count a load that the applier answered, and wait for the test to let it go.
    fn after_load(&self) -> std::sync::MutexGuard<'_, ()> {
        self.answered
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.after_load
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Count a ZONEMD verification, and wait for the test to let it go.
    fn before_verification(&self) {
        self.verifications
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        drop(
            self.before_verification
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
    }

    /// Count an index job of the local root, and wait for the test to let it go. Whether its build
    /// fails ([`Hooks::fail_index`]).
    fn before_index(&self) -> bool {
        self.indexes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        drop(
            self.before_index
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        self.fail_index.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Count a check that reached its call of the applier, and wait for the test to let it go.
    fn before_check(&self) -> std::sync::MutexGuard<'_, ()> {
        self.checks
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.before_check
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// What every try and every call of the applier shares: the manager, held weakly so the task never
/// keeps it, the state root, the places of the transfers and the wall clock.
#[derive(Debug)]
struct Shared {
    manager: Weak<ConfigManager>,
    state_root: PathBuf,
    places: Places,
    wall: Wall,
    /// The incarnation of each zone that the task follows, which the lock of the applier asks
    /// through each load and check ([`config::CopyAsk`]).
    incarnations: Mutex<HashMap<ZoneId, u64>>,
    /// The stop of the task, which every call of the applier passes ([`on_manager`]).
    stop: Stop,
    #[cfg(test)]
    hooks: Hooks,
}

/// The gate of the stop of the task. Each call of the applier enters it before it runs and
/// leaves it when its work ends. Once [`Stop::close`] ran, no call enters, [`Stop::closed`] ends
/// the loop of the task, and [`Stop::drained`] waits for each call inside to leave. So once the
/// stop of the task returns, no work of the task holds the manager or a file under the state root,
/// and none starts.
#[derive(Debug, Default)]
pub(super) struct Stop {
    gate: Mutex<Gate>,
    /// Set first by [`Stop::close`]: the gate of each send of a try over TLS or QUIC reads it.
    revoked: Arc<std::sync::atomic::AtomicBool>,
    left: tokio::sync::Notify,
    closing: tokio::sync::Notify,
}

#[derive(Debug, Default)]
struct Gate {
    closed: bool,
    /// The calls of the applier that entered and did not leave yet.
    inside: usize,
}

impl Stop {
    /// Enter the gate, or `false` once it is closed.
    fn enter(&self) -> bool {
        let mut gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        if gate.closed {
            return false;
        }
        gate.inside += 1;
        true
    }

    /// Leave the gate, and wake the stop that waits where this call was the last inside.
    fn leave(&self) {
        let mut gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        gate.inside = gate.inside.saturating_sub(1);
        if gate.closed && gate.inside == 0 {
            self.left.notify_waiters();
        }
    }

    /// Close the gate: no send of a try over TLS or QUIC passes its gate after this, no call of
    /// the applier enters, and the loop of the task ends.
    fn close(&self) {
        self.revoked.store(true, Ordering::SeqCst);
        self.gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed = true;
        self.closing.notify_waiters();
    }

    /// Wait until the gate is closed.
    async fn closed(&self) {
        let closing = self.closing.notified();
        tokio::pin!(closing);
        // Registered before the flag is read, so a close between the two still wakes it.
        closing.as_mut().enable();
        if self
            .gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed
        {
            return;
        }
        closing.await;
    }

    /// Wait until no call of the applier is inside the gate.
    async fn drained(&self) {
        loop {
            let left = self.left.notified();
            tokio::pin!(left);
            // Registered before the count is read, so a leave between the two still wakes it.
            left.as_mut().enable();
            if self
                .gate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .inside
                == 0
            {
                return;
            }
            left.await;
        }
    }
}

/// A call of the applier inside the gate of [`Stop`], which leaves it when it drops: when its work
/// ends, or when the runtime drops the work before it runs.
struct Inside(Arc<Shared>);

impl Drop for Inside {
    fn drop(&mut self) {
        self.0.stop.leave();
    }
}

impl Shared {
    fn incarnation_of(&self, id: &ZoneId) -> Option<u64> {
        self.incarnations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .copied()
    }
}

/// Run `work` with the manager on a blocking thread, where the applier takes its lock, and give
/// what it gave. Why it did not run, where the task is stopping, the manager is gone or the thread
/// panicked. The work holds its place inside the gate of the stop until it ends, so the stop of
/// the task waits for it, and none starts once the stop began.
async fn on_manager<T: Send + 'static>(
    shared: &Arc<Shared>,
    work: impl FnOnce(&ConfigManager, &Shared) -> T + Send + 'static,
) -> Result<T, Why> {
    if !shared.stop.enter() {
        return Err(Why::Other(String::from("the server is stopping")));
    }
    let inside = Inside(Arc::clone(shared));
    match tokio::task::spawn_blocking(move || {
        let shared = &inside.0;
        let manager = shared.manager.upgrade()?;
        let done = work(&manager, shared);
        // The manager goes before the work leaves the gate, so the stop never returns while
        // this thread still holds it.
        drop(manager);
        drop(inside);
        Some(done)
    })
    .await
    {
        Ok(Some(done)) => Ok(done),
        Ok(None) => Err(Why::Other(String::from("the server is stopping"))),
        Err(_) => Err(Why::Other(String::from(
            "the work of the applier stopped without an answer",
        ))),
    }
}

/// The last failure of a zone since its last load or check that worked, and the wait after it
/// where the zone holds no copy.
#[derive(Debug, Clone, Copy)]
struct Failed {
    at: SystemTime,
    wait: Duration,
}

/// The warnings of a zone that are logged once in a row: until a try works again.
#[derive(Debug, Clone, Copy, Default)]
struct Warned {
    failed: bool,
    behind: bool,
    kept: bool,
    /// The reason of the last ZONEMD refusal that was logged: another reason logs again.
    zonemd: Option<&'static str>,
}

/// What a zone that the task follows is: a secondary of the revision, or the local root, which
/// [`root::follow`] follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Secondary,
    Root,
}

/// One secondary of the revision in force that is on, or the local root while it is usable.
#[derive(Debug)]
struct Followed {
    kind: Kind,
    /// The count of the task at the moment it began to follow the zone. A zone that leaves and
    /// comes back at its id is followed anew with another one, so the end of a try of the zone
    /// before counts for nothing.
    incarnation: u64,
    /// The generation of the zone in the applier, which each load and check of a try presents.
    generation: u64,
    /// The key turn of the zone in the applier, which each load and check of a try presents too:
    /// the revision that last changed its key, or turned it off or on with a key.
    key_turn: u64,
    /// The channel turn of the zone in the applier, with its cell, which each try reads: the
    /// revision that last changed how the zone asks its primaries.
    channel: attempt::Channel,
    definition: Definition,
    /// The copy that the applier held at the last look, or `None` where it held none.
    seen: Option<Seen>,
    /// The last load or check that worked. For a copy that the task found held when it began to
    /// follow the zone, the earliest moment that its deadline allows.
    worked: Option<SystemTime>,
    failed: Option<Failed>,
    /// The wait after the next failure, where the zone holds no copy.
    backoff: Duration,
    /// A revision changed the primaries, or found the copy no longer served, so a try starts at
    /// once, after the one that runs.
    again: bool,
    /// The start of the last try, whatever started it, on both clocks.
    started: Option<Started>,
    /// An ask that waits for a free place. The zone is due at once, before the zones that are
    /// not marked.
    asked: Option<Marked>,
    last_try: Option<CopyLastTry>,
    warned: Warned,
    /// The value of `zonemd` under which the copy that the applier holds took its mark: the value
    /// of the last try that loaded a copy or found it current by a transfer, or of the start where
    /// its verification gives the mark on the disk. `None` where the task does not know it: a copy
    /// that it found held when it began to follow the zone, but for that case of the start.
    marked: Option<ZonemdPolicy>,
    /// The last ZONEMD verification of a copy of the zone.
    verification: Option<CopyVerification>,
    /// The serial of the last copy that loaded with no supported ZONEMD pair and was logged, so
    /// the warning comes once for each serial.
    unsupported: Option<Serial>,
    /// The check that a NOTIFY asked for, which the start of the next try takes.
    notified: Option<notified::Notify>,
    /// The last TSIG reason of each primary that a try logged: another reason logs at warn again.
    /// A try that works clears it.
    tsig_warned: HashMap<SocketAddr, &'static str>,
    /// The TLS of the encrypted primaries that the last try left, which the next try resumes.
    sessions: attempt::Sessions,
    /// A show of a key of the client identity came after a try that failed for want of one, so a
    /// try is due at once. Apart from [`Followed::again`], which a revision sets.
    identity_due: bool,
    /// The value of the wake of the identity at the start of the last try, where that try failed
    /// for want of a key on the channel of now: a later value makes the zone due.
    identity_wait: Option<u64>,
    /// The value of the wake of the identity and the channel turn at the start of the try that
    /// runs.
    identity_started: Option<(u64, u64)>,
}

impl Followed {
    /// A zone that the task begins to follow at `now`, with the copy `seen` that the applier
    /// holds, and the zone of the revision in force. In the first revision that the task follows,
    /// `at_start`, a copy that serves within its deadline waits for its refresh, counted from the
    /// earliest moment that its deadline allows, so the check is never late. Any other zone is due
    /// at once: one that a revision adds or turns on again can have missed changes of its primary.
    ///
    /// `at_start`, what the start found of the copy counts too. A copy that the start doubted is
    /// due at once. So is one that the start judged under another value of `zonemd` than the one
    /// in force, as where a revision changed it before this first read. The value under which the
    /// copy holds its mark is the value of the start, where the mark on the disk is the one that
    /// the verification of the start gives, so such a copy needs no full try; it is never the value
    /// of a later revision. The verification of the start is the last of the zone in the report.
    fn first(
        incarnation: u64,
        definition: Definition,
        seen: Option<Seen>,
        zone: Option<&zone::Zone>,
        (now, at_start): (SystemTime, bool),
    ) -> Self {
        let serves = zone.is_some_and(|zone| zone.stopped().is_none() && zone.held_soa().is_some());
        let worked = match &seen {
            Some(seen) if at_start && serves && !seen.deadline.expired(now) => {
                let expire = seen.timers(definition.bounds).expire();
                let from = seen.deadline.at().checked_sub(expire);
                Some(from.unwrap_or(SystemTime::UNIX_EPOCH).min(now))
            }
            _ => None,
        };
        let backoff = definition.bounds.min_retry();
        let start = seen
            .as_ref()
            .filter(|_| at_start)
            .and_then(|seen| seen.start.as_ref());
        let doubted =
            start.is_some_and(|start| start.doubted() || start.policy() != definition.zonemd);
        let marked = start.and_then(StartCheck::marked);
        let proves = definition.proves_catalog();
        let verification = start.and_then(StartCheck::reported).cloned();
        Self {
            kind: Kind::Secondary,
            incarnation,
            generation: 0,
            key_turn: 0,
            channel: attempt::Channel::unread(),
            definition,
            // A secondary catalog zone over TLS or QUIC has no proof of its copy after a start, and
            // plans nothing until a whole transfer over its channel loads, so it is due at once.
            again: worked.is_none() || doubted || (at_start && proves),
            seen,
            worked,
            failed: None,
            backoff,
            started: None,
            asked: None,
            last_try: None,
            warned: Warned::default(),
            marked,
            verification,
            unsupported: None,
            notified: None,
            tsig_warned: HashMap::new(),
            sessions: attempt::Sessions::default(),
            identity_due: false,
            identity_wait: None,
            identity_started: None,
        }
    }

    /// Whether the next try is full, so it asks for AXFR at the serial of the copy too: the copy
    /// took its mark under another value of `zonemd` than the one in force, or under a value that
    /// the task does not know where the value in force is not `off`.
    fn full(&self) -> bool {
        match self.marked {
            Some(marked) => marked != self.definition.zonemd,
            None => self.definition.zonemd != ZonemdPolicy::Off,
        }
    }

    /// Whether the zone is due by its NOTIFY alone at `now`: its timers, a revision and an ask
    /// leave it waiting.
    fn notify_only(&self, now: SystemTime) -> bool {
        self.notified.is_some() && self.due(now) > now
    }

    /// When the next try can start: `now` where a NOTIFY waits, else [`Followed::due`].
    fn next_check(&self, now: SystemTime) -> SystemTime {
        match self.notified {
            Some(_) => now.min(self.due(now)),
            None => self.due(now),
        }
    }

    /// When the next try is due, a NOTIFY apart: at once where a revision or an ask that waits
    /// asked for one; after the refresh of the copy from the last load or check that worked; after
    /// the retry from the last failure. A time of the past later than `now`, after the clock moved
    /// back, counts as `now`.
    fn due(&self, now: SystemTime) -> SystemTime {
        if self.again || self.asked.is_some() || self.identity_due {
            return now;
        }
        let bounds = self.definition.bounds;
        match (&self.seen, self.failed) {
            (_, Some(failed)) => {
                let wait = match &self.seen {
                    Some(seen) => seen.timers(bounds).retry(),
                    None => failed.wait.clamp(bounds.min_retry(), bounds.max_retry()),
                };
                failed.at.min(now) + wait
            }
            (Some(seen), None) => match self.worked {
                Some(worked) if worked <= now => worked + seen.timers(bounds).refresh(),
                Some(_) | None => now,
            },
            (None, None) => now,
        }
    }

    /// The state of the local root at `now`, from the copy of the book, which no set publishes:
    /// `unloaded` with no copy, and `expired` where its deadline passed.
    fn root_state(&self, running: bool, now: SystemTime) -> CopyState {
        let Some(seen) = &self.seen else {
            return CopyState::Unloaded;
        };
        if seen.deadline.expired(now) {
            return CopyState::Expired;
        }
        if running || self.next_check(now) <= now {
            return CopyState::Due;
        }
        match self.failed {
            Some(_) => CopyState::Retrying,
            None => CopyState::Fresh,
        }
    }

    /// The state of the zone at `now`, where `zone` is the published zone at its id: `expired`
    /// where it is stopped for its deadline, or serves a copy whose deadline passed.
    fn state(&self, zone: Option<&zone::Zone>, running: bool, now: SystemTime) -> CopyState {
        let Some(zone) = zone.filter(|zone| zone.held_soa().is_some()) else {
            return CopyState::Unloaded;
        };
        let passed = zone
            .copy_deadline()
            .is_some_and(|deadline| deadline.expired(now));
        if passed || zone.stopped() == Some(STOP_EXPIRED) {
            return CopyState::Expired;
        }
        if running || self.next_check(now) <= now {
            return CopyState::Due;
        }
        match self.failed {
            Some(_) => CopyState::Retrying,
            None => CopyState::Fresh,
        }
    }
}

/// The zone of `snapshot` at `id`, of the operator.
fn zone_of<'s>(snapshot: &'s settings::Snapshot, id: &ZoneId) -> Option<&'s zone::Zone> {
    snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
}

/// What the task read for a revision: its secondaries, and the copy that the applier holds for
/// each one that is on.
struct Read {
    secondaries: Vec<settings::zones::SecondaryZone>,
    book: BTreeMap<ZoneId, Option<Seen>>,
    /// The generation of each secondary, on or off: the revision since which the applier has held
    /// it as a secondary at its apex.
    generations: BTreeMap<ZoneId, u64>,
    /// The key turn of each secondary, on or off, from the book of the applier.
    key_turns: BTreeMap<ZoneId, u64>,
    /// The channel turn of each secondary, on or off, with its cell, from the book of the applier.
    channels: BTreeMap<ZoneId, attempt::Channel>,
}

/// Read the secondaries of `snapshot`, and for each, on or off, the copy that the applier holds
/// and its generation.
async fn read(shared: &Arc<Shared>, snapshot: Arc<settings::Snapshot>) -> Result<Read, Why> {
    on_manager(shared, move |manager, shared| {
        #[cfg(test)]
        if shared.hooks.before_read() {
            return Err(Why::Other(String::from("a test fails this read")));
        }
        #[cfg(not(test))]
        let _ = shared;
        let secondaries = manager
            .zones()
            .secondaries(&snapshot)
            .map_err(|refused| Why::Other(refused.to_string()))?;
        let (mut book, mut generations) = (BTreeMap::new(), BTreeMap::new());
        let (mut key_turns, mut channels) = (BTreeMap::new(), BTreeMap::new());
        for secondary in &secondaries {
            let id = secondary.id();
            // The book compares the channel of this zone of `snapshot`, which the definition of
            // its try keeps, with the channel noted for the zone.
            let asked = secondary.channel().encrypted();
            let Some(held) = manager.zones().secondary_book(&snapshot, id, asked) else {
                continue;
            };
            generations.insert(id.clone(), held.generation);
            key_turns.insert(id.clone(), held.key_turn);
            channels.insert(
                id.clone(),
                attempt::Channel {
                    turn: held.channel_turn,
                    cell: held.channel_cell.clone(),
                },
            );
            book.insert(id.clone(), held.copy.as_ref().map(Seen::of));
        }
        Ok(Read {
            secondaries,
            book,
            generations,
            key_turns,
            channels,
        })
    })
    .await?
}

/// The deletion of the files of the copy of `id`, under the lock of the applier, which a test can
/// make fail or panic.
fn remove_copy_files(
    manager: &ConfigManager,
    shared: &Shared,
    id: &ZoneId,
) -> Result<config::CopyFiles, zone_store::secondary_copies::PlaceError> {
    #[cfg(test)]
    shared.hooks.at_remove(id)?;
    #[cfg(not(test))]
    let _ = shared;
    manager.zones().remove_copy_files(id)
}

/// What a job of the task gave.
enum Job {
    /// A try of the zone, for the incarnation that it started for, with the TLS that it left.
    Tried(ZoneId, u64, Box<Tried>, attempt::Sessions),
    /// The read of the secondaries of the revision of a snapshot, and the snapshot.
    Read(Arc<settings::Snapshot>, Result<Read, Why>),
    /// The expiry of the zone, started at the value of `zones_changed` that the turn read before
    /// its snapshot, and the answer of the applier, or `None` where the work gave none.
    Expired(ZoneId, u64, Option<CopyExpired>),
    /// The deletion of the files of these zones, and those whose files stay, each with why, or
    /// `None` where the server stops.
    Removed(BTreeSet<ZoneId>, Option<BTreeMap<ZoneId, String>>),
    /// A try of the local root, which [`Task::took`] takes with the state of the local root.
    RootTried(Box<root::follow::RootTry>),
    /// The index of the copy of the book of the local root, which [`Task::took`] takes too.
    RootIndexed(Box<root::follow::Indexed>),
    /// A round of the sync of the catalog zones, or `None` where its work gave no answer.
    Synced(Option<Box<catalog::RoundEnd>>),
}

/// What runs for each task of the set of jobs, so a job that panicked is known.
enum Flight {
    Try(ZoneId, u64),
    /// The read of the revision of this count.
    Read(u64),
    /// The expiry of the zone, with the value of `zones_changed` that it started at.
    Expiry(ZoneId, u64),
    Removal(BTreeSet<ZoneId>),
    /// The index of the copy of the book of the local root.
    RootIndex,
    /// A round of the sync of the catalog zones.
    Round,
}

/// The state of the refresh task between two of its turns.
#[derive(Default)]
struct Task {
    /// Each secondary of the revision in force, on or off, with its generation in the applier.
    known: BTreeMap<ZoneId, Option<u64>>,
    /// Each of those that is on.
    followed: BTreeMap<ZoneId, Followed>,
    /// The zones whose files are to be deleted. No try of such a zone starts until they are.
    removals: BTreeSet<ZoneId>,
    jobs: tokio::task::JoinSet<Job>,
    flights: HashMap<tokio::task::Id, Flight>,
    /// The client of the revision it was built for.
    client: Option<(u64, resolver::UpstreamClient)>,
    /// The revision that the task followed last.
    revision: Option<u64>,
    /// The secondaries of the revision in force did not read, so the task tries again.
    unread: bool,
    /// The revision whose last read failed, and when: the task reads it again after
    /// [`REMOVAL_RETRY`]. A newer revision reads at once.
    read_failed: Option<(u64, tokio::time::Instant)>,
    /// The task followed a revision since the loop last looked, so the loop shares the
    /// incarnations in force.
    just_followed: bool,
    /// The cell of the copy of each secondary of the published set that is on and serves a copy
    /// with no stop, read at the top of the turn. The expiry follows these cells alone.
    published: BTreeMap<ZoneId, CopyDeadline>,
    /// The value of `zones_changed` that the turn read before its snapshot.
    version: u64,
    /// The ids whose last expiry left them due: a new expiry of such an id waits until
    /// `zones_changed` holds another value than the one of the gate, or [`REMOVAL_RETRY`] passed
    /// since it was set. A gate goes once its id is not due.
    expiry_gates: BTreeMap<ZoneId, (u64, tokio::time::Instant)>,
    /// The count of the zones that the task began to follow, which gives each its incarnation.
    incarnations: u64,
    /// When the last deletion of the files of each zone failed: the next deletion of that zone
    /// waits for [`REMOVAL_RETRY`]. The deletion of the other zones does not wait.
    removal_failed: BTreeMap<ZoneId, tokio::time::Instant>,
    /// The count of the marks of asks that waited for a place, which orders them.
    marks: u64,
    /// The places of the tries that a NOTIFY alone starts.
    bucket: notified::Bucket,
    /// The slots of NOTIFY that wait until the task follows a revision as new as theirs.
    held: notified::Held,
    /// The count of the checks that a NOTIFY asked for, which orders the zones that wait on one.
    notify_count: u64,
    /// The end of the slots of NOTIFY of the pipeline, or `None` where the task takes no NOTIFY.
    wake: Option<pipeline::NotifyWake>,
    /// The local root that the task follows, or `None` where [`Asks::with_local_root`] gave none.
    root: Option<root::follow::RootFollow>,
    /// The sync of the secondary catalog zones, or `None` where
    /// [`Asks::with_catalog_reports`] gave none.
    syncs: Option<catalog::Syncs>,
    /// The secondary catalog zones of the revision that the task just followed, which the sync
    /// takes with the zones that serve now.
    catalogs_read: Option<BTreeSet<ZoneId>>,
    /// The end of the releases of the API, or `None` where the task takes none.
    releasing: Option<tokio::sync::mpsc::Receiver<config::CatalogRelease>>,
    /// The clients of TLS and QUIC, or `None` where [`Asks::with_xot`] gave none.
    xot: Option<resolver::xot::XotClients>,
    /// The wake of the client identity, or `None` where [`Asks::with_identity_wake`] gave none.
    identity: Option<tokio::sync::watch::Receiver<u64>>,
    /// The zone and the first primary of each try that started, for the tests in memory.
    #[cfg(test)]
    firsts: Vec<(ZoneId, Option<SocketAddr>)>,
    /// What a test runs in `start_due` between the take of the slots and the starts.
    #[cfg(test)]
    between: Option<Box<dyn FnOnce() + Send>>,
}

impl Task {
    /// Follow the revision of `snapshot`, whose secondaries, book and generations `read` holds. A
    /// secondary whose generation in the applier changed, because it left, took another apex, or
    /// left and came back in a revision that the task did not see, is to have its files deleted,
    /// on or off, and is followed anew. So is each zone that the task begins to follow where the
    /// applier holds no copy, one that a revision adds among them: any file at its id is left from
    /// before, as after a revision between the start and the first read. Each deletion holds the
    /// lock of the applier and spares a copy that it holds.
    fn follow(&mut self, snapshot: &settings::Snapshot, read: Read, now: SystemTime) {
        let at_start = self.revision.is_none();
        let configured: BTreeMap<ZoneId, (Definition, bool)> = read
            .secondaries
            .iter()
            .map(|secondary| {
                let id = secondary.id().clone();
                let on = zone_of(snapshot, &id).is_some_and(zone::Zone::enabled);
                (id, (Definition::of(secondary), on))
            })
            .collect();
        self.catalogs_read = Some(
            read.secondaries
                .iter()
                .filter(|secondary| secondary.is_catalog())
                .map(|secondary| secondary.id().clone())
                .collect(),
        );
        let generations = &read.generations;
        // The local root is no secondary: its sync follows it. A revision that makes its id a
        // secondary, as a rollback does, drops it, and the id is followed anew as a secondary,
        // unless the state of the local root that the task read is of a later revision than this
        // read, which then keeps the local root at that id.
        let root_later = self
            .root
            .as_ref()
            .and_then(root::follow::RootFollow::revision_read)
            .is_some_and(|revision| revision > snapshot.revision.value());
        self.followed.retain(|id, followed| match followed.kind {
            Kind::Root => root_later || !configured.contains_key(id),
            Kind::Secondary => configured
                .get(id)
                .is_some_and(|(_, on)| *on && generations.get(id) == Some(&followed.generation)),
        });
        // The files at an id that the local root still holds are its own: its sync deletes them,
        // so no deletion runs beside a try of the local root.
        let followed = &self.followed;
        let rooted = |id: &ZoneId| {
            followed
                .get(id)
                .is_some_and(|followed| followed.kind == Kind::Root)
        };
        // A zone whose generation in the applier is another, or that has none: it left, took
        // another apex, or left and came back, on or off, in a revision that the task saw or not.
        for (id, generation) in &self.known {
            if generations.get(id) != generation.as_ref() && !rooted(id) {
                self.removals.insert(id.clone());
            }
        }
        let mut book = read.book;
        // A zone that the task meets for the first time, on or off, where the applier holds no
        // copy: any file at its id is left from before, as from a zone that left and came back
        // before the first read. The deletion spares a copy that the applier holds.
        for id in configured.keys() {
            let held = book.get(id).is_some_and(Option::is_some);
            if !self.known.contains_key(id) && !held && !rooted(id) {
                self.removals.insert(id.clone());
            }
        }
        for (id, (definition, on)) in &configured {
            if !on {
                continue;
            }
            let zone = zone_of(snapshot, id);
            match self.followed.get_mut(id) {
                // The local root of a later revision at this id: its sync follows it.
                Some(followed) if followed.kind == Kind::Root => {}
                Some(followed) => {
                    // A revision that changes the primaries starts a try at once. So does one that
                    // publishes the zone with no copy where the applier held one. One that changes
                    // `zonemd` starts a try, which is full while the mark of the copy is of
                    // another value, and the copy that serves stays.
                    let unserved = zone.is_none_or(|zone| zone.held_soa().is_none());
                    if followed.definition.primaries != definition.primaries
                        || (unserved && followed.seen.is_some())
                    {
                        followed.again = true;
                    }
                    if followed.definition.zonemd != definition.zonemd {
                        followed.again = true;
                    }
                    // A zone that turns into a secondary catalog zone over TLS or QUIC needs the
                    // proof of its copy, so it is due at once. Each other revision keeps the time
                    // of its next try: a change of the channel moves its turn below.
                    if !followed.definition.proves_catalog() && definition.proves_catalog() {
                        followed.again = true;
                    }
                    // A new key starts a try at once, and so does a turn of the key that the task
                    // did not read, such as a key changed to another and back: the applier moved
                    // the turn at each publish, and refuses a try that the turn crossed.
                    let key_turn = read.key_turns.get(id).copied().unwrap_or(0);
                    if followed.definition.key != definition.key || followed.key_turn != key_turn {
                        followed.again = true;
                    }
                    followed.key_turn = key_turn;
                    // A change of the channel starts a try at once too, which meets the channel in
                    // force: the applier moved the turn at each publish.
                    let channel = read
                        .channels
                        .get(id)
                        .cloned()
                        .unwrap_or_else(attempt::Channel::unread);
                    if followed.channel.turn != channel.turn {
                        followed.again = true;
                    }
                    followed.channel = channel;
                    followed.definition = definition.clone();
                }
                None => {
                    // A zone of no generation in the revision in force, as where it left since
                    // the snapshot: it is not followed, and the task reads again.
                    let Some(&generation) = generations.get(id) else {
                        self.removals.insert(id.clone());
                        self.unread = true;
                        continue;
                    };
                    let seen = book.remove(id).flatten();
                    if seen.is_none() {
                        self.removals.insert(id.clone());
                    }
                    self.incarnations += 1;
                    let mut followed = Followed::first(
                        self.incarnations,
                        definition.clone(),
                        seen,
                        zone,
                        (now, at_start),
                    );
                    followed.generation = generation;
                    followed.key_turn = read.key_turns.get(id).copied().unwrap_or(0);
                    followed.channel = read
                        .channels
                        .get(id)
                        .cloned()
                        .unwrap_or_else(attempt::Channel::unread);
                    self.followed.insert(id.clone(), followed);
                }
            }
        }
        self.known = configured
            .into_keys()
            .map(|id| {
                let generation = generations.get(&id).copied();
                (id, generation)
            })
            .collect();
        self.revision = Some(snapshot.revision.value());
    }

    /// Take the published zones of `snapshot`, which the turn read after it copied the value
    /// `version` of `zones_changed`. The expiry follows the cell of each secondary that is on and
    /// serves a copy with no stop. Each zone that the task follows and that serves a copy takes
    /// that copy for its timers. A zone that serves none keeps the copy that the task saw last,
    /// from the commit of a try or the read at its end.
    fn track(&mut self, snapshot: &settings::Snapshot, version: u64) {
        self.version = version;
        self.published = snapshot
            .secondaries
            .iter()
            .filter_map(|id| {
                let zone = zone_of(snapshot, id).filter(|zone| {
                    zone.enabled() && zone.stopped().is_none() && zone.held_soa().is_some()
                })?;
                Some((id.clone(), zone.copy_deadline()?.clone()))
            })
            .collect();
        for (id, followed) in &mut self.followed {
            let (Some(deadline), Some(soa)) = (
                self.published.get(id),
                zone_of(snapshot, id).and_then(zone::Zone::held_soa),
            ) else {
                continue;
            };
            // What the start found of the copy stays with its cell.
            let start = followed
                .seen
                .as_ref()
                .filter(|seen| seen.deadline == *deadline)
                .and_then(|seen| seen.start.clone());
            followed.seen = Some(Seen {
                soa: soa.clone(),
                deadline: deadline.clone(),
                start,
            });
        }
    }

    /// Start the read of the secondaries of the revision of `snapshot` as a job, which holds its
    /// worker until the read ends. The turns go on meanwhile, with no try.
    fn start_read(&mut self, shared: &Arc<Shared>, snapshot: Arc<settings::Snapshot>) {
        let revision = snapshot.revision;
        let shared = Arc::clone(shared);
        let handle = self.jobs.spawn(async move {
            let read = read(&shared, Arc::clone(&snapshot)).await;
            Job::Read(snapshot, read)
        });
        self.flights
            .insert(handle.id(), Flight::Read(revision.value()));
    }

    /// Whether the read of a revision is due at `now` for `snapshot`: the task has not followed its
    /// revision, or the last read failed, and no read runs. A revision whose read failed waits for
    /// [`REMOVAL_RETRY`] from the failure.
    fn read_due(&self, snapshot: &settings::Snapshot, now: tokio::time::Instant) -> bool {
        (self.revision != Some(snapshot.revision.value()) || self.unread)
            && !self.reading()
            && self.read_failed.is_none_or(|(revision, at)| {
                revision != snapshot.revision || now >= at + REMOVAL_RETRY
            })
    }

    /// Take the end of the read of the revision of `snapshot` at `now`: follow the revision, or
    /// note that the read failed, so the task reads again.
    fn took_read(
        &mut self,
        snapshot: &settings::Snapshot,
        read: Result<Read, Why>,
        now: SystemTime,
    ) {
        match read {
            Ok(read) => {
                self.unread = false;
                self.read_failed = None;
                self.follow(snapshot, read, now);
                self.just_followed = true;
            }
            Err(why) => {
                self.unread = true;
                self.read_failed = Some((snapshot.revision.value(), tokio::time::Instant::now()));
                tracing::warn!(
                    target: TARGET,
                    revision = snapshot.revision.value(),
                    %why,
                    "the secondary zones of a revision did not read, and the task tries again"
                );
            }
        }
    }

    /// What a turn starts at `now`: the deletions, the expiries and the tries that are due, which
    /// take the slots of NOTIFY first.
    fn starts(&mut self, shared: &Arc<Shared>, now: Now) {
        self.start_removal(shared);
        self.start_expiries(shared, now);
        self.start_due(shared, now);
        self.start_round(shared);
    }

    /// Start a round of the sync of the catalog zones as a job, where one is due and the task
    /// follows a revision. One round runs at a time, so one sync at a time.
    fn start_round(&mut self, shared: &Arc<Shared>) {
        if self.revision.is_none() {
            return;
        }
        let Some(syncs) = self.syncs.as_mut() else {
            return;
        };
        if !syncs.due(tokio::time::Instant::now()) {
            return;
        }
        let input = syncs.input(shared);
        let shared = Arc::clone(shared);
        let handle = self.jobs.spawn(async move {
            let end = on_manager(&shared, move |manager, shared| {
                catalog::round(manager, shared, input)
            })
            .await
            .ok();
            Job::Synced(end.map(Box::new))
        });
        self.flights.insert(handle.id(), Flight::Round);
    }

    /// Take the end of a round of the sync of the catalog zones, or `None` where it ended
    /// abnormally.
    fn round_ended(&mut self, end: Option<catalog::RoundEnd>, shared: &Shared) {
        let followed = &self.followed;
        let detail = |id: &ZoneId| {
            followed
                .get(id)
                .and_then(|followed| followed.last_try.as_ref())
                .map(|last| last.detail().to_owned())
        };
        if let Some(syncs) = self.syncs.as_mut() {
            syncs.ended(end, &detail, shared.wall);
        }
        #[cfg(test)]
        shared
            .hooks
            .catalog
            .rounds_joined
            .fetch_add(1, Ordering::SeqCst);
    }

    /// Give the sync of the catalog zones the secondary catalog zones that the task just followed,
    /// with `published`, the zones that serve now.
    fn catalogs_followed(&mut self, published: &settings::Snapshot) {
        if let (Some(ids), Some(syncs)) = (self.catalogs_read.take(), self.syncs.as_mut()) {
            syncs.follow(ids, published);
        }
    }

    /// Start the deletion of the files of the zones to be removed, under the lock of the applier,
    /// as a job of the task, where none runs. The deletion waits for the lock behind a load, and
    /// the task goes on meanwhile. Its zones stay to be removed until it ends, so no try of them
    /// starts, and no second deletion of them can run beside it and delete the temporary file of
    /// a later try. The files of a copy that the applier holds stay. A zone whose deletion
    /// failed waits for [`REMOVAL_RETRY`] from that failure, and the deletion of the others goes
    /// on without it.
    fn start_removal(&mut self, shared: &Arc<Shared>) {
        if self.removing() {
            return;
        }
        let now = tokio::time::Instant::now();
        let taken: BTreeSet<ZoneId> = self
            .removals
            .iter()
            .filter(|id| {
                self.removal_failed
                    .get(*id)
                    .is_none_or(|failed| now >= *failed + REMOVAL_RETRY)
            })
            .cloned()
            .collect();
        if taken.is_empty() {
            return;
        }
        let (deleting, taken_kept) = (taken.clone(), taken.clone());
        let shared = Arc::clone(shared);
        let handle = self.jobs.spawn(async move {
            let deleted = on_manager(&shared, move |manager, shared| {
                #[cfg(test)]
                let _held = shared.hooks.before_remove();
                #[cfg(not(test))]
                let _ = shared;
                deleting
                    .into_iter()
                    .filter_map(|id| match remove_copy_files(manager, shared, &id) {
                        // Nothing was deleted, so the zone stays in the list of the task.
                        Ok(config::CopyFiles::NotSettled) => {
                            tracing::debug!(
                                target: TARGET,
                                zone = %id,
                                "the copy of a zone that is no longer a secondary stays while a change of signed zones has not settled, and the task tries again"
                            );
                            Some((id, String::from("a change of signed zones has not settled")))
                        }
                        Ok(
                            config::CopyFiles::Removed(_)
                            | config::CopyFiles::Held
                            | config::CopyFiles::Stopping,
                        ) => None,
                        // A mount at the directory of the zone, or a system with no openat2,
                        // holds the zone back until a person acts, so it logs at error.
                        Err(
                            error @ (zone_store::secondary_copies::PlaceError::MountPoint(_)
                            | zone_store::secondary_copies::PlaceError::NoBeneath(_)),
                        ) => {
                            tracing::error!(
                                target: TARGET,
                                zone = %id,
                                %error,
                                "the copy of a zone that is no longer a secondary stays, and the task tries again"
                            );
                            Some((id, error.to_string()))
                        }
                        Err(error) => {
                            tracing::warn!(
                                target: TARGET,
                                zone = %id,
                                %error,
                                "the copy of a zone that is no longer a secondary stays, and the task tries again"
                            );
                            Some((id, error.to_string()))
                        }
                    })
                    .collect::<BTreeMap<_, _>>()
            })
            .await;
            let kept = match deleted {
                Ok(kept) => Some(kept),
                // The manager is gone, as the server stops.
                Err(_) if shared.manager.strong_count() == 0 => None,
                // The deletion panicked: each of its zones stays, and the task tries again.
                Err(_) => Some(
                    taken
                        .iter()
                        .map(|id| (id.clone(), String::from("the deletion stopped without an answer")))
                        .collect(),
                ),
            };
            Job::Removed(taken, kept)
        });
        self.flights
            .insert(handle.id(), Flight::Removal(taken_kept));
    }

    /// The incarnation of each zone that the task follows.
    fn incarnations_in_force(&self) -> HashMap<ZoneId, u64> {
        self.followed
            .iter()
            .map(|(id, followed)| (id.clone(), followed.incarnation))
            .collect()
    }

    /// Whether a try of `id` runs.
    fn runs(&self, id: &ZoneId) -> bool {
        self.flights
            .values()
            .any(|flight| matches!(flight, Flight::Try(running, _) if running == id))
    }

    fn running_tries(&self) -> usize {
        self.flights
            .values()
            .filter(|flight| matches!(flight, Flight::Try(..)))
            .count()
    }

    fn removing(&self) -> bool {
        self.flights
            .values()
            .any(|flight| matches!(flight, Flight::Removal(_)))
    }

    fn expiring(&self, id: &ZoneId) -> bool {
        self.flights
            .values()
            .any(|flight| matches!(flight, Flight::Expiry(expiring, _) if expiring == id))
    }

    fn reading(&self) -> bool {
        self.flights
            .values()
            .any(|flight| matches!(flight, Flight::Read(_)))
    }

    /// Whether the gate of `id` stands at `now`: `zones_changed` holds the value of the gate and
    /// [`REMOVAL_RETRY`] has not passed since it was set.
    fn gated(&self, id: &ZoneId, now: tokio::time::Instant) -> bool {
        self.expiry_gates
            .get(id)
            .is_some_and(|&(version, at)| version == self.version && now < at + REMOVAL_RETRY)
    }

    /// The ids whose copy the task asks the applier to expire at `now`, each with its deadline:
    /// a published cell that passed, of an id with no expiry in flight and no gate that stands.
    /// The gate of an id whose cell did not pass goes.
    fn due_expiries(&mut self, now: Now) -> Vec<(ZoneId, SystemTime)> {
        let passed: BTreeMap<ZoneId, SystemTime> = self
            .published
            .iter()
            .filter(|(_, deadline)| deadline.expired(now.wall))
            .map(|(id, deadline)| (id.clone(), deadline.at()))
            .collect();
        self.expiry_gates.retain(|id, _| passed.contains_key(id));
        passed
            .into_iter()
            .filter(|(id, _)| !self.expiring(id) && !self.gated(id, now.instant))
            .collect()
    }

    /// Ask the applier to stop each zone whose published copy passed its deadline at `now`. Each
    /// job holds its worker until the applier answers, with no timeout, and carries the value of
    /// `zones_changed` that the turn read before its snapshot. The answer moves no cell.
    fn start_expiries(&mut self, shared: &Arc<Shared>, now: Now) {
        for (id, at) in self.due_expiries(now) {
            self.expiry_gates.remove(&id);
            let (shared, expiring, version) = (Arc::clone(shared), id.clone(), self.version);
            let handle = self.jobs.spawn(async move {
                let stopping = id.clone();
                let done = on_manager(&shared, move |manager, shared| {
                    #[cfg(test)]
                    {
                        shared.hooks.expiries.fetch_add(1, Ordering::SeqCst);
                        drop(
                            shared
                                .hooks
                                .hold_expiry
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner),
                        );
                    }
                    #[cfg(not(test))]
                    let _ = shared;
                    let done = manager.zones().expire_copy(&stopping, at);
                    #[cfg(test)]
                    shared.hooks.expiry_answers.fetch_add(1, Ordering::SeqCst);
                    #[cfg(test)]
                    drop(
                        shared
                            .hooks
                            .hold_expiry_answer
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner),
                    );
                    done
                })
                .await
                .ok();
                Job::Expired(id, version, done)
            });
            self.flights
                .insert(handle.id(), Flight::Expiry(expiring, version));
        }
    }

    /// Start the try of each zone that is due and not under way, up to [`AT_ONCE`] at once. The
    /// zones that an ask marked go first, in the order of their first mark, so a later ask cannot
    /// pass one that waits. Then the earliest due by its timers or a revision. Then the zones that
    /// a NOTIFY alone makes due, in the order of their first NOTIFY, each with a place of the
    /// bucket. Where the bucket is full, those wait, and the others still start.
    ///
    /// It takes the slots of NOTIFY first, so each NOTIFY that came before rides the try that it
    /// starts.
    fn start_due(&mut self, shared: &Arc<Shared>, now: Now) {
        self.drain();
        #[cfg(test)]
        if let Some(between) = self.between.take() {
            between();
        }
        // A read of a newer revision runs: a try of the revision before can ask a primary that
        // left.
        if self.client.is_none() || self.reading() {
            return;
        }
        // The class: 0 for a mark, by its order; 1 for a zone due by its timers or a revision, by
        // its time; 2 for a zone due by its NOTIFY alone, by the order of that NOTIFY.
        let mut due: Vec<(u8, u64, SystemTime, ZoneId)> = self
            .followed
            .iter()
            .filter(|(id, _)| !self.runs(id) && !self.removals.contains(*id))
            .filter_map(|(id, followed)| {
                let at = followed.due(now.wall);
                if let Some(marked) = followed.asked {
                    return Some((0, marked.order, at, id.clone()));
                }
                if at <= now.wall {
                    return Some((1, 0, at, id.clone()));
                }
                let notify = followed.notified?;
                Some((2, notify.order, SystemTime::UNIX_EPOCH, id.clone()))
            })
            .collect();
        due.sort();
        for (class, _, _, id) in due {
            if self.running_tries() >= AT_ONCE {
                return;
            }
            if class == 2 && !self.bucket.take(now.instant) {
                continue;
            }
            // A revision that the task did not follow yet admits no try, of any zone.
            if !self.start(shared, &id, now, false) {
                return;
            }
        }
    }

    /// Start a try of `id` now, whatever asked for it, where the revision in force is the one that
    /// the task follows: `false` where it is not, and the try waits for the follow.
    ///
    /// The key set is read first, then the revision in force under the lock of its publish, and
    /// the try is spawned under that lock. So no try starts on a definition older than the
    /// revision in force, and a key that a revision names never meets an unsigned try that starts
    /// after it. A try that started before keeps its key, and the applier refuses its copy where
    /// the key in force is another. Where no revision is published, as in a test of the task in
    /// memory, no key set is either, so a zone that names a key fails its try with nothing sent.
    fn start(&mut self, shared: &Arc<Shared>, id: &ZoneId, now: Now, full: bool) -> bool {
        let manager = shared.manager.upgrade();
        let Some(live) = manager.as_ref().and_then(|manager| manager.live()).cloned() else {
            self.admitted(shared, id, now, full, None);
            return true;
        };
        drop(manager);
        let keys = live.tsig_keys();
        #[cfg(test)]
        shared.hooks.before_admit.run();
        live.while_current(|published| {
            if self.unread || self.revision != Some(published.revision.value()) {
                return false;
            }
            self.admitted(shared, id, now, full, keys.as_deref());
            true
        })
    }

    /// The start of a try of `id` that the revision in force admits, signed by the key that its
    /// zone names in `keys`, and the floor of the asks counted from it. The try is whole where
    /// `full` is set, a mark of an ask with `full` waits, or the key is new for the copy. It
    /// clears the mark and the try that a revision asked for, because the try reads the
    /// definition in force now.
    fn admitted(
        &mut self,
        shared: &Arc<Shared>,
        id: &ZoneId,
        now: Now,
        full: bool,
        keys: Option<&tadoru_core::TsigKeys>,
    ) {
        let Some((_, client)) = self.client.clone() else {
            return;
        };
        let shown = self.identity_shown();
        let Some(followed) = self.followed.get_mut(id) else {
            return;
        };
        followed.started = Some(Started {
            at: now.instant,
            wall: now.wall,
        });
        followed.again = false;
        // The try reads the key in force now, so a show before it is taken. Only a try of this
        // channel that fails for want of a key waits for the next show.
        followed.identity_due = false;
        followed.identity_wait = None;
        followed.identity_started = Some((shown, followed.channel.turn));
        let whole = full || followed.asked.take().is_some_and(|marked| marked.full);
        let way = match (whole, followed.full()) {
            (true, _) => Way::Whole,
            (false, true) => Way::Marked,
            (false, false) => Way::Checked,
        };
        // The try takes the NOTIFY that waits, whatever started it, and asks its sender first
        // where that is still a primary: the primary at its host now, as a revision can move a
        // port after the NOTIFY.
        let primaries = &followed.definition.primaries;
        let sender = followed
            .notified
            .take()
            .and_then(|notify| notified::primary_at(primaries, notify.sender?));
        let mut definition = followed.definition.clone();
        definition.primaries = notified::sender_first(&definition.primaries, sender);
        let signing = crate::signing::signing(definition.key.clone(), keys);
        let (incarnation, generation) = (followed.incarnation, followed.generation);
        let key_turn = followed.key_turn;
        let channel = followed.channel.clone();
        let linked = attempt::Linked {
            clients: self.xot.clone(),
            sessions: std::mem::take(&mut followed.sessions),
            sender,
        };
        if followed.kind == Kind::Root {
            // The generation of the local root is its token.
            let ask = self
                .root
                .as_ref()
                .and_then(|root| root.ask(id, (incarnation, generation), way));
            let Some(ask) = ask else {
                tracing::debug!(target: TARGET, zone = %id, "no state of the local root to try");
                return;
            };
            #[cfg(test)]
            self.firsts
                .push((id.clone(), ask.definition.sources.first().copied()));
            let (shared, zone) = (Arc::clone(shared), id.clone());
            let handle = self.jobs.spawn(async move {
                #[cfg(test)]
                let _alive = Alive::of(&shared.hooks);
                let tried = root::attempt(shared, client, ask).await;
                Job::RootTried(Box::new(root::follow::RootTry {
                    id: zone,
                    incarnation,
                    since: generation,
                    way,
                    tried,
                }))
            });
            self.flights
                .insert(handle.id(), Flight::Try(id.clone(), incarnation));
            return;
        }
        #[cfg(test)]
        self.firsts
            .push((id.clone(), definition.primaries.first().copied()));
        #[cfg(test)]
        shared.hooks.at_spawn.run();
        let (shared, zone) = (Arc::clone(shared), id.clone());
        let handle = self.jobs.spawn(async move {
            #[cfg(test)]
            let _alive = Alive::of(&shared.hooks);
            let mut linked = linked;
            let trying = attempt::attempt_linked(
                Arc::clone(&shared),
                client,
                zone.clone(),
                (incarnation, generation, key_turn, channel),
                definition,
                way,
                signing,
                &mut linked,
            );
            #[cfg(test)]
            let tried = tests::xot::polled(&shared.hooks.polls, trying).await;
            #[cfg(not(test))]
            let tried = trying.await;
            Job::Tried(zone, incarnation, Box::new(tried), linked.sessions)
        });
        self.flights
            .insert(handle.id(), Flight::Try(id.clone(), incarnation));
    }

    /// What an ask for `id` gets at `now`, where the revision in force is `revision`, and what the
    /// task does once the reply is taken. A zone that the task does not follow, as one that is off
    /// or one of a revision that it has not read, starts nothing. Nor does a zone other than the
    /// one that the asker found at the id: the local root of the token `root`, or a secondary where
    /// `root` is `None`. Nor does an ask while a try of the zone runs, or inside the floor of the
    /// start of the last try.
    fn decide(
        &self,
        id: &ZoneId,
        now: Now,
        revision: u64,
        full: bool,
        (root, apex): (Option<u64>, Option<&Name<'static>>),
    ) -> (zone::RefreshAsked, Act) {
        let followed = match self.followed.get(id) {
            Some(followed)
                if !self.removals.contains(id)
                    && !self.unread
                    && self.client.is_some()
                    && self.revision == Some(revision)
                    && self.asked_for(id, followed, root)
                    && apex.is_none_or(|apex| *apex == followed.definition.apex) =>
            {
                followed
            }
            _ => return (zone::RefreshAsked::NotFollowed, Act::Nothing),
        };
        // What is left of the floor on the monotonic clock, added to the wall clock of now, so it
        // is ahead of now inside the floor whatever the wall clock did.
        let floor_end = followed
            .started
            .map(|started| started.at + zone::REFRESH_FLOOR);
        let next_refresh_at = now.wall
            + floor_end.map_or(Duration::ZERO, |end| {
                end.saturating_duration_since(now.instant)
            });
        if self.runs(id) {
            return (
                zone::RefreshAsked::Running { next_refresh_at },
                Act::Nothing,
            );
        }
        if floor_end.is_some_and(|end| now.instant < end) {
            return (
                zone::RefreshAsked::InsideFloor { next_refresh_at },
                Act::Nothing,
            );
        }
        if self.running_tries() >= AT_ONCE {
            return (zone::RefreshAsked::Waiting, Act::Mark(full));
        }
        let next_refresh_at = now.wall + zone::REFRESH_FLOOR;
        (
            zone::RefreshAsked::Started { next_refresh_at },
            Act::Start(full),
        )
    }

    /// Whether `followed`, the zone that the task follows at `id`, is the one that an ask with the
    /// token `root` names: the local root at that token, or a secondary where `root` is `None`.
    fn asked_for(&self, id: &ZoneId, followed: &Followed, root: Option<u64>) -> bool {
        match (followed.kind, root) {
            (Kind::Secondary, None) => true,
            (Kind::Root, Some(since)) => self
                .root
                .as_ref()
                .and_then(root::follow::RootFollow::followed)
                .is_some_and(|(at, token)| at == id && token == since),
            (Kind::Secondary, Some(_)) | (Kind::Root, None) => false,
        }
    }

    /// Answer `ask` at `now`, where the revision in force is `revision`: decide, give the answer
    /// to the reply, and act only where the reply took it. An asker that gave up starts and marks
    /// nothing. A mark keeps the order of its first ask, and takes the `full` of each. It takes the
    /// slots of NOTIFY first, so a try that it starts takes each NOTIFY that came before it.
    fn ask(&mut self, shared: &Arc<Shared>, ask: zone::RefreshAsk, now: Now, revision: u64) {
        self.drain();
        let (answer, act) = self.decide(
            &ask.zone,
            now,
            revision,
            ask.full,
            (ask.root, ask.apex.as_ref()),
        );
        if !(ask.reply)(answer) {
            return;
        }
        match act {
            Act::Nothing => {}
            Act::Mark(full) => self.mark(&ask.zone, full),
            // A revision landed since the reply: the try starts once the task follows it.
            Act::Start(full) if !self.start(shared, &ask.zone, now, full) => {
                self.mark(&ask.zone, full);
            }
            Act::Start(_) => {}
        }
    }

    /// Mark `id` for a try once a place is free, with `full` where the ask had it.
    fn mark(&mut self, id: &ZoneId, full: bool) {
        let order = self.marks + 1;
        if let Some(followed) = self.followed.get_mut(id) {
            let marked = followed.asked.get_or_insert(Marked { order, full });
            marked.full |= full;
            if marked.order == order {
                self.marks = order;
            }
        }
    }

    /// The report of each zone that the task follows, with its state at `now` against `snapshot`.
    fn report(&self, snapshot: &settings::Snapshot, now: SystemTime) -> CopyTries {
        let zones = self
            .followed
            .iter()
            .map(|(id, followed)| {
                let running = self.runs(id);
                let state = match followed.kind {
                    Kind::Secondary => followed.state(zone_of(snapshot, id), running, now),
                    Kind::Root => followed.root_state(running, now),
                };
                let tried = CopyTry {
                    state,
                    last_try: followed.last_try.clone(),
                    running,
                    next_check_at: (!running).then(|| followed.next_check(now)),
                    started: followed.started.map(|started| started.wall),
                    verification: followed
                        .verification
                        .clone()
                        .filter(|_| followed.definition.zonemd != ZonemdPolicy::Off),
                };
                (id.clone(), tried)
            })
            .collect();
        // The local root that the task follows: only where its row is of the local root, so a
        // root that is off or idle, whose id and token the follow still knows, names none.
        let root = self
            .root
            .as_ref()
            .and_then(root::follow::RootFollow::followed)
            .filter(|(id, _)| {
                self.followed
                    .get(*id)
                    .is_some_and(|followed| followed.kind == Kind::Root)
            })
            .map(|(id, since)| zone::copy::RootFollowed {
                id: id.clone(),
                since: since.value(),
            });
        CopyTries { zones, root }
    }

    /// How long to sleep: until the next zone is due that [`Task::start_due`] can start, the next
    /// published deadline of a copy with no expiry in flight, or the end of a gate, at most
    /// [`LONGEST_SLEEP`], and at most [`REMOVAL_RETRY`] while a delete or a read waits. With
    /// [`AT_ONCE`] tries under way no zone can start, so the end of one of them wakes the task for
    /// the zones that are due already. A zone that comes due later still wakes it then, so the
    /// report shows it `due` while it waits for a place. While a read of a revision runs, no try
    /// can start, so no zone due wakes the task: the end of the read does.
    ///
    /// A zone that waits on its NOTIFY alone wakes it when the bucket frees, and its timers still
    /// wake it at their time where that is earlier.
    fn sleep(&self, now: SystemTime) -> Duration {
        let reading = self.reading();
        let full = self.running_tries() >= AT_ONCE;
        let instant = tokio::time::Instant::now();
        let freed = now
            + self
                .bucket
                .free_at(instant)
                .saturating_duration_since(instant);
        let due = self
            .followed
            .iter()
            .filter(|(id, _)| {
                !reading && !self.unread && !self.removals.contains(*id) && !self.runs(id)
            })
            .flat_map(|(_, followed)| {
                let notify = followed.notify_only(now).then_some(freed);
                std::iter::once(followed.due(now)).chain(notify)
            })
            .filter(|at| !full || *at > now);
        let deadlines = self
            .published
            .iter()
            .filter(|(id, _)| !self.expiring(id) && !self.gated(id, instant))
            .map(|(_, deadline)| deadline.at())
            .filter(|at| *at > now);
        let wait = due.chain(deadlines).min().map_or(LONGEST_SLEEP, |at| {
            at.duration_since(now).unwrap_or_default()
        });
        // A gate that stands opens at the end of its retry. A read that failed reads again at the
        // end of its own.
        let gates = self
            .expiry_gates
            .values()
            .map(|&(_, at)| at + REMOVAL_RETRY)
            .chain(
                self.read_failed
                    .filter(|_| self.unread && !reading)
                    .map(|(_, at)| at + REMOVAL_RETRY),
            )
            .map(|end| end.saturating_duration_since(instant));
        let wait = gates.fold(wait, Duration::min);
        let wait = self
            .syncs
            .as_ref()
            .and_then(catalog::Syncs::wake)
            .map_or(wait, |wake| {
                wait.min(wake.saturating_duration_since(instant))
            });
        let wait = match self.removals.is_empty() && !self.unread {
            true => wait.min(LONGEST_SLEEP),
            false => wait.min(REMOVAL_RETRY),
        };
        // A zone whose deletion failed lets the next one start at the end of its retry, whatever
        // turn came between. While a deletion runs, its end wakes the task.
        if self.removing() {
            return wait;
        }
        let now = tokio::time::Instant::now();
        self.removals
            .iter()
            .filter_map(|id| self.removal_failed.get(id))
            .map(|failed| (*failed + REMOVAL_RETRY).saturating_duration_since(now))
            .fold(wait, Duration::min)
    }

    /// Take the end of a job as [`Task::joined`] does, where the loop read `root` of the local
    /// root just before, with no await between: a job of the local root syncs with it first.
    fn took(
        &mut self,
        shared: &Arc<Shared>,
        joined: Result<(tokio::task::Id, Job), tokio::task::JoinError>,
        root: Option<&Arc<settings::local_root_state::LocalRootState>>,
        now: SystemTime,
    ) -> bool {
        match joined {
            Ok((task, Job::Synced(end))) => {
                self.flights.remove(&task);
                self.round_ended(end.map(|end| *end), shared);
                false
            }
            Err(error) if matches!(self.flights.get(&error.id()), Some(Flight::Round)) => {
                self.flights.remove(&error.id());
                self.round_ended(None, shared);
                false
            }
            Ok((task, Job::RootTried(ended))) => {
                self.flights.remove(&task);
                self.root_tried(shared, *ended, root, now);
                true
            }
            Ok((task, Job::RootIndexed(indexed))) => {
                self.flights.remove(&task);
                self.root_indexed(shared, *indexed, root);
                #[cfg(test)]
                shared
                    .hooks
                    .index_joins
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                false
            }
            joined => self.joined(joined, now),
        }
    }

    /// Take the end of a job as the join of the set gives it, at `now`. Whether a try ended. A try
    /// that panicked fails as any failure does, for the zone that it started for, so its retry
    /// holds it back.
    fn joined(
        &mut self,
        joined: Result<(tokio::task::Id, Job), tokio::task::JoinError>,
        now: SystemTime,
    ) -> bool {
        match joined {
            Ok((task, job)) => {
                self.flights.remove(&task);
                match job {
                    Job::Tried(id, incarnation, tried, sessions) => {
                        self.ended(&id, incarnation, *tried, now);
                        // The TLS of a zone that left since drops with the try.
                        if let Some(followed) = self.followed.get_mut(&id)
                            && followed.incarnation == incarnation
                        {
                            followed.sessions = sessions;
                        }
                        true
                    }
                    Job::Removed(taken, kept) => {
                        // A zone whose files went leaves the removals. One whose delete failed
                        // stays, and the task tries again. Where the server stops, nothing is
                        // deleted, and the next start deletes the files of each zone that is
                        // not a secondary.
                        // A zone whose delete failed waits for the retry before its next one. A
                        // zone that the task follows takes no try until its files go, so its last
                        // try says why it waits.
                        let at = tokio::time::Instant::now();
                        for id in taken {
                            match kept.as_ref().and_then(|kept| kept.get(&id)) {
                                Some(why) => {
                                    if let Some(followed) = self.followed.get_mut(&id) {
                                        followed.last_try = Some(CopyLastTry::new(
                                            now,
                                            CopyOutcome::Failed,
                                            CopyTransferKind::None,
                                            &format!(
                                                "the files of a copy that stand from before must \
                                                 go before a transfer, and they cannot: {why}. \
                                                 The task tries again"
                                            ),
                                        ));
                                    }
                                    self.removal_failed.insert(id, at);
                                }
                                None => {
                                    self.removals.remove(&id);
                                    self.removal_failed.remove(&id);
                                }
                            }
                        }
                        false
                    }
                    Job::Read(snapshot, read) => {
                        self.took_read(&snapshot, read, now);
                        false
                    }
                    // The loop takes these through [`Task::took`], with the state of the local
                    // root. Without it, a try ends as one that installs nothing.
                    Job::RootTried(ended) => {
                        self.ended(&ended.id, ended.incarnation, ended.tried.tried, now);
                        true
                    }
                    Job::RootIndexed(_) | Job::Synced(_) => false,
                    Job::Expired(id, version, done) => {
                        // A stop is published before the applier answers, so the zone is no
                        // longer due. Any other answer can leave the published cell passed for a
                        // moment, so the id waits behind a gate, which the next publish opens.
                        if done != Some(CopyExpired::Stopped) {
                            self.gate(id, version);
                        }
                        false
                    }
                }
            }
            Err(error) => match self.flights.remove(&error.id()) {
                Some(Flight::Try(id, incarnation)) => {
                    // The log of the runtime says where it panicked.
                    let tried = Tried::stopped("the try stopped without an answer");
                    self.ended(&id, incarnation, tried, now);
                    true
                }
                // The zones of a deletion that panicked stay, and wait for the retry.
                Some(Flight::Removal(taken)) => {
                    let at = tokio::time::Instant::now();
                    for id in taken {
                        self.removal_failed.insert(id, at);
                    }
                    false
                }
                // A read that panicked fails as one that gives an error.
                Some(Flight::Read(revision)) => {
                    self.unread = true;
                    self.read_failed = Some((revision, tokio::time::Instant::now()));
                    false
                }
                Some(Flight::Expiry(id, version)) => {
                    self.gate(id, version);
                    false
                }
                // The index job catches a panic in its build, whose join then asks for a full
                // try, so this is a panic after the build, as of its set aside. No state starts
                // the job again while the local root stays usable, so the next try of the local
                // root starts at once and is full: it asks for AXFR at the serial of the copy too,
                // and its join puts the copy in force.
                Some(Flight::RootIndex) => {
                    for followed in self.followed.values_mut() {
                        if followed.kind == Kind::Root {
                            followed.again = true;
                            followed.marked = None;
                        }
                    }
                    false
                }
                Some(Flight::Round) | None => false,
            },
        }
    }

    /// Set the gate of the expiry of `id` at the value `version` of `zones_changed`, now.
    fn gate(&mut self, id: ZoneId, version: u64) {
        self.expiry_gates
            .insert(id, (version, tokio::time::Instant::now()));
    }

    /// Note the end of a try of `id` that started for its zone at `incarnation`: the copy that it
    /// left, the next timer, the log, and the last try of the report. A try of a zone that left
    /// since, and came back or not, leaves the zone of the revision in force as it is, and still
    /// counts in the metrics.
    fn ended(&mut self, id: &ZoneId, incarnation: u64, tried: Tried, now: SystemTime) {
        // Each try that ended counts, also one of a zone that left while it ran.
        meters::tried(tried.outcome);
        let shown = self.identity_shown();
        let Some(followed) = self
            .followed
            .get_mut(id)
            .filter(|followed| followed.incarnation == incarnation)
        else {
            return;
        };
        // The copy that the try committed, else the one that the read at its end saw. The next
        // turn takes the copy of the published zone where it serves one.
        match (&tried.committed, &tried.book) {
            (Some(committed), _) => followed.seen = Some(committed.clone()),
            (None, Some(seen)) => followed.seen.clone_from(seen),
            (None, None) => {}
        }
        if let Some(verification) = tried.verification.clone() {
            followed.verification = Some(verification);
        }
        // A secondary catalog zone that a key now proves plans again. A whole copy with the
        // records that it held already ends `Current`, keeps its look and publishes nothing, so no
        // look is a trigger of it.
        if tried.proved
            && followed.definition.catalog
            && let Some(syncs) = self.syncs.as_mut()
        {
            syncs.want();
        }
        let detail = tried.detail();
        match tried.outcome {
            CopyOutcome::Loaded | CopyOutcome::Current => {
                followed.worked = Some(now);
                followed.failed = None;
                followed.backoff = followed.definition.bounds.min_retry();
                followed.warned = Warned::default();
                // A check, or a copy that took no mark, leaves the mark as it was.
                if let Some(marked) = tried.marked_under {
                    followed.marked = Some(marked);
                }
            }
            CopyOutcome::Failed => {
                let wait = followed.backoff;
                if followed.seen.is_none() {
                    followed.backoff = (wait * 2).min(followed.definition.bounds.max_retry());
                }
                followed.failed = Some(Failed { at: now, wait });
            }
        }
        identity::waits_for_identity(followed, &tried, shown);
        logged(id, followed, &tried, &detail);
        followed.last_try = Some(CopyLastTry::new(
            now,
            tried.outcome,
            tried.transfer,
            &detail,
        ));
    }
}

/// The log of the end of a try of `id`, which `followed` follows, each warning of a kind once in a
/// row. A copy that loaded with no supported ZONEMD pair warns once for each serial.
fn logged(id: &ZoneId, followed: &mut Followed, tried: &Tried, detail: &str) {
    let apex = &followed.definition.apex;
    let warned = &mut followed.warned;
    for (primary, refusal) in &tried.refusals {
        if warned.zonemd != Some(refusal.reason) {
            warned.zonemd = Some(refusal.reason);
            tracing::warn!(target: TARGET, zone = %id, %apex, serial = refusal.serial.value(), %primary, reason = refusal.reason, transfer = ?refusal.transfer, detail = %refusal.detail, "the ZONEMD verification of a copy failed");
        }
    }
    // A try that worked ends the row, also where it refused a copy before the one that worked.
    if tried.outcome != CopyOutcome::Failed {
        warned.zonemd = None;
    }
    // A copy that loaded, or that a full try found current, with only pairs of no support.
    if let (CopyOutcome::Loaded | CopyOutcome::Current, Some(serial), false) =
        (tried.outcome, tried.serial, tried.unsupported.is_empty())
        && followed.unsupported != Some(serial)
    {
        followed.unsupported = Some(serial);
        let pairs = zonemd::pairs_of(&tried.unsupported);
        tracing::warn!(target: TARGET, zone = %id, %apex, serial = serial.value(), %pairs, "a copy holds only ZONEMD records that this server cannot verify");
    }
    // The serial of the copy that serves, for the line of a bad signature.
    let serial = followed.seen.as_ref().map(|seen| seen.soa.serial.value());
    let warned = &mut followed.warned;
    for failure in &tried.failures {
        match failure.why {
            Why::Behind { serial, copy } if !warned.behind => {
                warned.behind = true;
                tracing::warn!(target: TARGET, zone = %id, %apex, primary = ?failure.primary, serial = serial.value(), copy = copy.value(), "a primary serves a serial behind the copy");
            }
            Why::KeptSerial { serial } if !warned.kept => {
                warned.kept = true;
                tracing::warn!(target: TARGET, zone = %id, %apex, primary = ?failure.primary, serial = serial.value(), "a primary changed a zone and kept its serial");
            }
            Why::Tsig(ref fault) => {
                let reason = fault.reason();
                let peer = failure.primary;
                let first = peer
                    .is_none_or(|peer| followed.tsig_warned.insert(peer, reason) != Some(reason));
                bad_signature_line(first, id, serial, peer, tried.key.as_ref(), fault);
            }
            Why::NoKey(ref key) => {
                let key = settings::transfer::shown_key(key);
                tracing::debug!(target: TARGET, zone = %id, %apex, key, "checked nothing: the zone names a TSIG key that this server does not hold");
            }
            _ => {}
        }
    }
    // A try that worked ends each row of a primary, also one that a primary before it began.
    if tried.outcome != CopyOutcome::Failed {
        followed.tsig_warned.clear();
    }
    // A failure of TSIG alone has its own lines, so it warns once. A refusal that the try passed
    // by is no failure of its own.
    let mut failed = tried
        .failures
        .iter()
        .filter(|failure| !matches!(failure.why, Why::Passed(_)))
        .peekable();
    let signatures = failed.peek().is_some()
        && failed.all(|failure| matches!(failure.why, Why::Tsig(_) | Why::NoKey(_)));
    let warned = &mut followed.warned;
    match tried.outcome {
        CopyOutcome::Loaded => {
            let zonemd = tried.mark.map_or("off", zonemd::mark_word);
            tracing::info!(target: TARGET, zone = %id, %apex, serial = ?tried.serial.map(dns_proto::Serial::value), primary = ?tried.primary, transport = tried.transport, transfer = ?tried.transfer, zonemd, "loaded a copy of a zone");
            if tried.warnings > 0 {
                tracing::warn!(target: TARGET, zone = %id, %apex, warnings = tried.warnings, "a copy of a zone loads with warnings");
            }
        }
        CopyOutcome::Current => {
            tracing::debug!(target: TARGET, zone = %id, %apex, serial = ?tried.serial.map(dns_proto::Serial::value), primary = ?tried.primary, "the copy of a zone is current");
        }
        CopyOutcome::Failed if signatures => {
            tracing::debug!(target: TARGET, zone = %id, %apex, %detail, "a refresh of a secondary zone failed");
        }
        CopyOutcome::Failed if !warned.failed => {
            warned.failed = true;
            tracing::warn!(target: TARGET, zone = %id, %apex, %detail, "a refresh of a secondary zone failed");
        }
        CopyOutcome::Failed => {
            tracing::debug!(target: TARGET, zone = %id, %apex, %detail, "a refresh of a secondary zone failed");
        }
    }
}

/// The line of a primary `peer` that answered a check or a transfer of the zone `id` without a
/// valid signature of `key`, at warn where its reason is new for that primary. A BADTIME of the
/// primary gives its time, which nothing checked.
fn bad_signature_line(
    first: bool,
    id: &ZoneId,
    serial: Option<u32>,
    peer: Option<SocketAddr>,
    key: Option<&Name<'static>>,
    fault: &ReplyFault,
) {
    let key = key.map(settings::transfer::shown_key);
    let reason = fault.reason();
    let peer_time = match fault {
        ReplyFault::Refused { server_time, .. } => *server_time,
        _ => None,
    };
    match first {
        true => {
            tracing::warn!(target: TARGET, zone = %id, serial, peer = ?peer, key, reason, error = %fault, peer_time, "a peer answered without a valid signature")
        }
        false => {
            tracing::debug!(target: TARGET, zone = %id, serial, peer = ?peer, key, reason, error = %fault, peer_time, "a peer answered without a valid signature")
        }
    }
}

/// The next failure of a copy that `withdraws` counts, a withdraw of the copy in force or the first
/// failure of a copy that left force, or no end where there is none to watch.
async fn withdrawn(
    withdraws: Option<&mut tokio::sync::watch::Receiver<u64>>,
) -> Result<(), tokio::sync::watch::error::RecvError> {
    match withdraws {
        Some(withdraws) => withdraws.changed().await,
        None => std::future::pending().await,
    }
}

/// The next release of `releases`, or `None` once every sender is gone.
async fn released(
    releases: Option<&mut tokio::sync::mpsc::Receiver<config::CatalogRelease>>,
) -> Option<config::CatalogRelease> {
    match releases {
        Some(releases) => releases.recv().await,
        None => std::future::pending().await,
    }
}

/// The next wake of `wake`, or never where there is none.
async fn woken(wake: Option<&mut pipeline::NotifyWake>) -> Result<(), pipeline::WakeGone> {
    match wake {
        Some(wake) => wake.woken().await,
        None => std::future::pending().await,
    }
}

/// The refresh task of the secondary zones of `live`: each secondary that is on is tried when its
/// timers say, through the applier of `manager`, with the client that `client_of` builds for each
/// revision. The copies live under `state_root`. It answers each ask of `asks` at once, and stores
/// the report of the tries after each turn that changes it. Gives the running task, which the
/// binary stops before the applier closes ([`Watching::stop`]).
///
/// The task holds `live` and `manager` weakly, so it also ends when the last owner of the
/// revisions drops them, and the tries in flight go with it. The asks still queued then drop with
/// their replies, so each asker sees no answer. A drop of the [`Watching`] stops nothing.
pub fn watch(
    live: &Arc<settings::Live>,
    manager: &Arc<ConfigManager>,
    state_root: PathBuf,
    asks: Asks,
    client_of: impl Fn(&settings::Snapshot) -> resolver::UpstreamClient + Send + 'static,
) -> Watching {
    let shared = Arc::new(Shared {
        manager: Arc::downgrade(manager),
        state_root,
        places: Places::default(),
        wall: Wall::default(),
        incarnations: Mutex::default(),
        stop: Stop::default(),
        #[cfg(test)]
        hooks: Hooks::default(),
    });
    let xot = asks.xot.clone();
    let (ended, task) = spawned(live, Arc::clone(&shared), asks, client_of);
    Watching {
        ended,
        shared,
        task,
        xot,
    }
}

/// The refresh task of the secondary zones as [`watch`] started it.
#[derive(Debug)]
pub struct Watching {
    ended: Arc<AtomicUsize>,
    shared: Arc<Shared>,
    task: tokio::task::JoinHandle<()>,
    /// The clients of TLS and QUIC of the tries, whose sends the stop fences.
    xot: Option<resolver::xot::XotClients>,
}

impl Watching {
    /// The count of the tries that ended, which a test waits on.
    pub fn ended(&self) -> &Arc<AtomicUsize> {
        &self.ended
    }

    /// Stop the task, and return once none of its work runs. No call of the applier starts after
    /// the stop begins. The loop of the task ends, and the task cancels each of its jobs and waits
    /// until it is gone, a try with its socket included. Then the stop waits for each call of the
    /// applier that runs on a blocking
    /// thread, a load or a check under the lock of the applier, or a write of a copy file, so the
    /// applier can close after it with no work of the task inside. Last, it fences the sends of
    /// the sockets of QUIC, which quinn can still hold after a try: their gates fail from the
    /// start of the stop, and the fence waits for a send that passed its gate before. So once the
    /// stop returns, no socket of a try sends. The asks still queued drop with their replies.
    pub async fn stop(self) {
        self.shared.stop.close();
        // The close ends the loop, and the task then cancels each of its jobs and waits for it,
        // so the task is gone once its handle ends. A loop that panicked closes and waits the
        // same way before its task ends.
        let _ = self.task.await;
        self.shared.stop.drained().await;
        if let Some(clients) = self.xot {
            // The fence blocks its thread.
            let _ = tokio::task::spawn_blocking(move || clients.fence()).await;
        }
        tracing::info!(target: TARGET, "the refresh task of the secondary zones stopped");
    }
}

/// [`spawned`] with no handle of the task, for the tests that let it run to the end of the test.
#[cfg(test)]
fn run(
    live: &Arc<settings::Live>,
    shared: Arc<Shared>,
    asks: Asks,
    client_of: impl Fn(&settings::Snapshot) -> resolver::UpstreamClient + Send + 'static,
) -> Arc<AtomicUsize> {
    spawned(live, shared, asks, client_of).0
}

/// [`watch`] with what the tries share: the count of the tries that ended, and the task.
fn spawned(
    live: &Arc<settings::Live>,
    shared: Arc<Shared>,
    asks: Asks,
    client_of: impl Fn(&settings::Snapshot) -> resolver::UpstreamClient + Send + 'static,
) -> (Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let ended = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&ended);
    let mut revisions = live.changed();
    // Before the first read of the snapshot, so no publish after it goes unseen.
    let mut zones = live.zones_changed();
    let mut root_changed = live.local_root_changed();
    let live = Arc::downgrade(live);
    let Asks {
        asks: mut asking,
        tries,
        notifies: wake,
        root,
        catalogs,
        releases: releasing,
        xot,
        identity,
    } = asks;
    let task = tokio::spawn(async move {
        // The gauge of the states reads 0 once the task ends, however it ends, and so do the gauges
        // of the local root.
        let _zeroed = meters::Zeroed;
        let _root_zeroed = root.is_some().then_some(meters::RootZeroed);
        let closing = Arc::clone(&shared);
        let mut task = Task {
            wake,
            root,
            syncs: catalogs,
            releasing,
            xot,
            identity,
            ..Task::default()
        };
        let mut zones_open = true;
        let mut root_open = task.root.is_some();
        // Each failure of a copy that the slot counts wakes the task, a withdraw of the copy in
        // force or the first failure of a copy that left force, so its look at the local root
        // shows it.
        let mut withdraws = task.root.as_ref().map(root::follow::RootFollow::withdraws);
        // The loop owns what it reads, and borrows the task alone, whose jobs outlive it.
        let turns = {
            let task = &mut task;
            async move {
                loop {
                    #[cfg(test)]
                    {
                        let turn = shared
                            .hooks
                            .turns
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                            + 1;
                        if shared
                            .hooks
                            .panic_turn
                            .load(std::sync::atomic::Ordering::SeqCst)
                            == turn
                        {
                            panic!("the loop of the task panics at turn {turn}, as a test asks");
                        }
                    }
                    // Held for this read alone, so the task never keeps `Live`.
                    let Some(owner) = live.upgrade() else {
                        tracing::info!(target: TARGET, "the refresh task of the secondary zones stopped: the revisions are gone");
                        return;
                    };
                    // The value of the watch before the snapshot, in one statement, so it marks
                    // nothing as seen and is never newer than the snapshot.
                    let version = *zones.borrow();
                    let snapshot = owner.snapshot();
                    let root_state = task.root.is_some().then(|| owner.local_root());
                    drop(owner);
                    #[cfg(test)]
                    shared.hooks.after_snapshot.run();
                    task.track(&snapshot, version);
                    if let Some(syncs) = task.syncs.as_mut() {
                        syncs.track(&snapshot, &shared);
                    }
                    if let Some(root) = task.root.as_mut() {
                        root.revision(&snapshot);
                    }
                    #[cfg(test)]
                    let root_state = root_state.filter(|_| {
                        !shared
                            .hooks
                            .skip_root_sync
                            .load(std::sync::atomic::Ordering::SeqCst)
                    });
                    if let Some(state) = &root_state {
                        task.sync_root(&shared, state, root::follow::Path::Turn);
                    }
                    if task.read_due(&snapshot, tokio::time::Instant::now()) {
                        let client = client_of(&snapshot);
                        task.client = Some((snapshot.revision.value(), client));
                        task.start_read(&shared, Arc::clone(&snapshot));
                    }
                    let now = Now::read(shared.wall);
                    task.starts(&shared, now);
                    let now = now.wall;
                    if let Some(root) = task.root.as_mut() {
                        root.observe(now);
                    }
                    let report = task.report(&snapshot, now);
                    meters::states(&snapshot, &report);
                    if **tries.load() != report {
                        tries.store(Arc::new(report));
                    }
                    let sleep = task.sleep(now);
                    drop(snapshot);
                    tokio::select! {
                        () = tokio::time::sleep(sleep) => {}
                        Some(joined) = task.jobs.join_next_with_id(), if !task.jobs.is_empty() => {
                            #[cfg(test)]
                            let joined = shared.hooks.lost_book(joined);
                            // The state of the local root, read with no await before its sync and
                            // its install.
                            let root_state = task
                                .root
                                .is_some()
                                .then(|| live.upgrade().map(|owner| owner.local_root()))
                                .flatten();
                            if task.took(&shared, joined, root_state.as_ref(), shared.wall.now()) {
                                counted.fetch_add(1, Ordering::SeqCst);
                            }
                            // The catalog zones of a revision just followed take their looks from
                            // the zones that serve now, before any try of them starts.
                            if task.catalogs_read.is_some()
                                && let Some(owner) = live.upgrade()
                            {
                                let published = owner.snapshot();
                                drop(owner);
                                task.catalogs_followed(&published);
                            }
                            if std::mem::take(&mut task.just_followed) {
                                #[cfg(test)]
                                shared
                                    .hooks
                                    .follows
                                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                *shared
                                    .incarnations
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner) =
                                    task.incarnations_in_force();
                            }
                        }
                        Some(ask) = asking.recv() => {
                            // The revisions are gone, so the task ends at its next turn. The ask goes with
                            // no reply, so the asker reads that no task runs.
                            let Some(owner) = live.upgrade() else {
                                drop(ask);
                                continue;
                            };
                            // A fresh reading, because the turn's one can be a whole sleep old, and the
                            // revision in force, which the task may not have followed yet.
                            let revision = owner.snapshot().revision;
                            drop(owner);
                            task.ask(&shared, ask, Now::read(shared.wall), revision.value());
                        }
                        release = released(task.releasing.as_mut()), if task.releasing.is_some() => {
                            match (release, task.syncs.as_mut()) {
                                (Some(release), Some(syncs)) => syncs.queue(release),
                                (Some(release), None) => {
                                    (release.reply)(config::CatalogReleased::NotCatalog);
                                }
                                // Every sender is gone.
                                (None, _) => task.releasing = None,
                            }
                        }
                        woke = woken(task.wake.as_mut()), if task.wake.is_some() => {
                            // A wake ends the wait, and the turn takes the slots. Once every sender is
                            // gone, the task takes the slots left, and runs on without NOTIFY.
                            if woke.is_err() {
                                task.drain();
                                task.wake = None;
                                tracing::debug!(target: TARGET, "the refresh task of the secondary zones takes no more NOTIFY: the pipeline is gone");
                            }
                        }
                        changed = identity::shown(task.identity.as_mut()), if task.identity.is_some() => {
                            match changed {
                                Some(shown) => task.identity_moved(shown),
                                // The binary is gone: no key is shown again.
                                None => task.identity = None,
                            }
                        }
                        changed = withdrawn(withdraws.as_mut()), if withdraws.is_some() => {
                            if changed.is_err() {
                                withdraws = None;
                            }
                        }
                        // A publish of the state of the local root.
                        changed = root_changed.changed(), if root_open => {
                            if changed.is_err() {
                                root_open = false;
                            }
                        }
                        // A publish of the zones, or a deadline that a commit brought earlier.
                        changed = zones.changed(), if zones_open => {
                            if changed.is_err() {
                                zones_open = false;
                            }
                        }
                        changed = revisions.changed() => {
                            if changed.is_err() {
                                tracing::info!(target: TARGET, "the refresh task of the secondary zones stopped: no revision can follow");
                                return;
                            }
                        }
                    }
                }
            }
        };
        // The stop ends the loop wherever it waits, a read of the applier included, whose work
        // on its blocking thread the drain of the stop waits for. A panic of the loop is caught,
        // so its end runs the steps below too, and the task panics on with it after them.
        let mut turns = Box::pin(turns);
        let caught = std::future::poll_fn(move |context| {
            let polled = std::panic::AssertUnwindSafe(|| turns.as_mut().poll(context));
            match std::panic::catch_unwind(polled) {
                Ok(polled) => polled.map(|()| None),
                Err(panic) => std::task::Poll::Ready(Some(panic)),
            }
        });
        let panicked = tokio::select! {
            biased;
            () = closing.stop.closed() => None,
            panicked = caught => panicked,
        };
        // A loop that panicked stops as a stop would: the gates of the sends fail from here, and
        // no call of the applier enters.
        if panicked.is_some() {
            closing.stop.close();
        }
        // Each job of the task is cancelled and gone before the task ends, a try with its socket
        // included, so none of them runs or sends once the stop returns. A drop of the set alone
        // asks them to stop and waits for none.
        task.jobs.shutdown().await;
        // Each release that waits gets its answer: those of the queue as it drops, and those that
        // the task did not take yet here.
        drop(task.syncs.take());
        if let Some(mut releasing) = task.releasing.take() {
            releasing.close();
            while let Ok(release) = releasing.try_recv() {
                (release.reply)(config::CatalogReleased::Failed(String::from(
                    "the release was not done: the refresh task stopped",
                )));
            }
        }
        if let Some(panic) = panicked {
            std::panic::resume_unwind(panic);
        }
    });
    (ended, task)
}
