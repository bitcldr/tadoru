//! A look and the task of the looks, with a network and a store that the test makes, and a real zone
//! clock on a host that the test moves.

use std::collections::{BTreeSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use config::{LookNotWritten, LookRead, LookUnread, LookWrite, SignedZone};
use dns_proto::{Dnskey, Name, Serial};
use pipeline::{NoLook, ParentAsked};
use resolver::Family;
use resolver::look::{
    Delegated, Delivery, DsAnswer, DsTtl, Heard, KeysReply, ListedServer, NamedServer,
    ParentMissing, ParentReply, ParentServers, ServerQuestion, ServerReply, SignedBy, Unasked,
    ZoneAddresses,
};
use signer::{
    KeyFile, KeyMode, KeyRole, Lengths, NewKeyAlgorithm, RolloverState, SigningAlgorithm,
    StoredKey, first_ds_key,
};
use state::{
    DsTtlSeen, RunningWait, SigningFact, SigningRollover, SigningServer, SigningWait, WaitKind,
};
use tadoru_core::{
    CommandId, MOST_UNCONFIRMED, ServerDoubt, ServerOrigin, SigningTask, UnixSeconds,
};
use tokio::sync::{Notify, mpsc};
use zone::sign::ZoneKey as _;
use zone::{Zone, ZoneId};
use zone_store::zone_clock::{Reading, Reliance, Sample, SharedClock, ZoneClock};

use super::debt::Debts;
use super::report::unconfirmed;
use super::rollover::ByWait;
use super::rows::HISTORY_WAIT;
use super::*;
use tadoru_core::ParentShowed;

mod ds_wait;
#[cfg(debug_assertions)]
mod paced;
#[cfg(debug_assertions)]
mod property;
#[cfg(debug_assertions)]
mod rollover;

const T: u64 = 1_900_000_000;
const WEEK: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MINUTE: Duration = Duration::from_secs(60);
const SERIAL: u32 = 20;

const TEXT: &str = "\
$TTL 300
@ SOA ns1 admin 20 3600 600 86400 300
@ NS ns1
ns1 A 192.0.2.1
";

/// A host that a test moves, on both clocks.
#[derive(Clone)]
struct Host(Arc<Mutex<Reading>>);

impl Host {
    fn new() -> Self {
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(T);
        let reading = Reading::new(wall, Duration::from_secs(1_000));
        Self(Arc::new(Mutex::new(reading)))
    }

    fn pass(&self, by: Duration) {
        let mut reading = self.0.lock().unwrap();
        *reading = Reading::new(reading.wall() + by, reading.boot() + by);
    }

    fn clock(&self, dir: &std::path::Path) -> Arc<SharedClock> {
        let now = *self.0.lock().unwrap();
        let (clock, _) = ZoneClock::start(dir, now, Reliance::Nothing);
        let sampler = self.clone();
        Arc::new(SharedClock::new(
            clock,
            move || Sample::Coherent(*sampler.0.lock().unwrap()),
            |_| tadoru_core::Clock::Synchronized,
        ))
    }
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn ip(last: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, last])
}

fn at(last: u8) -> SocketAddr {
    SocketAddr::new(ip(last), 53)
}

fn key_file(keys: &[(KeyRole, RolloverState)]) -> KeyFile {
    let algorithm = NewKeyAlgorithm::Ed25519;
    let key = |(role, state): &(KeyRole, RolloverState)| {
        StoredKey::generate(algorithm, *role, *state).unwrap()
    };
    let mode = match keys.iter().all(|(role, _)| *role == KeyRole::Csk) {
        true => KeyMode::Csk,
        false => KeyMode::KskZsk,
    };
    let keys = keys.iter().map(key).collect();
    let apex = name("example.test");
    KeyFile::new(1, &apex, SigningAlgorithm::Ed25519, mode, keys).unwrap()
}

fn csk() -> KeyFile {
    key_file(&[(KeyRole::Csk, RolloverState::Active)])
}

/// A KSK and two ZSKs, as while a change of the zone signing key runs.
fn rolling() -> KeyFile {
    key_file(&[
        (KeyRole::Ksk, RolloverState::Active),
        (KeyRole::Zsk, RolloverState::Active),
        (KeyRole::Zsk, RolloverState::Incoming),
    ])
}

/// Two KSKs and a ZSK, as while a change of the key that the parent names runs.
fn doubled() -> KeyFile {
    key_file(&[
        (KeyRole::Ksk, RolloverState::Active),
        (KeyRole::Ksk, RolloverState::Incoming),
        (KeyRole::Zsk, RolloverState::Active),
    ])
}

/// What the store holds of the one zone.
struct Held {
    file: KeyFile,
    ready: Option<[u8; 32]>,
    waits: Vec<SigningWait>,
    lost: Option<RunningWait>,
    servers: Vec<SigningServer>,
    /// The NOTIFY targets of the zone.
    targets: Vec<SocketAddr>,
    /// What earlier looks stored of the TTL of the DS record.
    ds_ttl: DsTtlSeen,
}

#[derive(Debug, Clone, PartialEq)]
enum Wrote {
    Parent {
        ds_ttl: DsTtlSeen,
        named: Vec<SocketAddr>,
        cut: bool,
    },
    Server(SocketAddr, Option<RunningWait>),
    Lost(Option<RunningWait>),
    /// A look said that a mark comes.
    Coming(WaitKind),
    Put {
        wait: SigningWait,
        replaces: bool,
        ds_ttl: DsTtlSeen,
    },
    End(Option<[u8; 32]>),
    Withdraw,
    Drop,
    Saw(WaitKind),
    Written,
}

/// Which writes the store refuses.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
enum Refuses {
    #[default]
    Nothing,
    /// Each write that adds time, begins a wait or ends one, as where a save changed the servers.
    Adds,
    All,
    /// The first write alone.
    First,
    /// The first write panics.
    Panics,
}

/// Whether `write` takes time away from a wait, or keeps what a parent showed.
fn takes_away(write: &LookWrite<'_>) -> bool {
    match *write {
        LookWrite::PutWait { wait, expect, .. } => expect.is_some_and(|old| {
            wait.boot_id == [0; 16]
                && wait.proved_ms <= old.proved_ms
                && wait.needed_ms >= old.needed_ms
                && wait.serial == old.serial
        }),
        LookWrite::EndWait { .. } => false,
        LookWrite::KeepServer { wait, .. } | LookWrite::KeepLost { wait, .. } => {
            wait.is_some_and(|wait| wait.boot_id == [0; 16])
        }
        LookWrite::SawParent { .. }
        | LookWrite::WithdrawReady { .. }
        | LookWrite::DropReady { .. } => true,
        LookWrite::KeepZsk { .. } => false,
    }
}

/// The key file as a read of it gives it again.
fn copy(file: &KeyFile) -> KeyFile {
    let out = tempfile::tempfile().unwrap();
    // `write_to` takes a file of mode 0600 alone, and the mode of a new file is that of the host.
    let owner_alone = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    out.set_permissions(owner_alone).unwrap();
    file.write_to(&out).unwrap();
    std::io::Seek::rewind(&mut &out).unwrap();
    KeyFile::read_from(file.apex(), &mut &out).unwrap()
}

struct Disk {
    held: Mutex<Option<Held>>,
    refuses: Mutex<Refuses>,
    wrote: Mutex<Vec<Wrote>>,
    written: Notify,
    /// The read leaves the zone out, as while it is held, stopped or off.
    away: AtomicBool,
    /// The number of the last mark, and each mark that stands.
    marks: Mutex<(u64, Vec<(u64, SigningWait)>)>,
    /// What the task keeps of the zone between two looks.
    debts: Debts,
    /// The read of the zones fails.
    fails: AtomicBool,
    /// Where set, the next write waits here.
    barrier: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    at_barrier: AtomicBool,
    /// Where set, the next read waits here.
    read_barrier: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    barrier_timed_out: AtomicBool,
    read_panics: AtomicBool,
    holds_the_worker: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    confirmed: Mutex<BTreeSet<SocketAddr>>,
    /// The zones that ask for a look now.
    asked: Mutex<Vec<(ZoneId, u64)>>,
    /// The waits whose row lacks what a look found.
    unsure: Mutex<Vec<WaitKind>>,
    /// For each write that takes the last look of the wait before an end of signing away, whether
    /// its word was said when the write began.
    said_first: Mutex<Vec<bool>>,
    /// The next writes that carry a TTL of a DS record do not end.
    refuses_ttl: AtomicUsize,
    /// The held names that the read gives.
    held_names: Mutex<Vec<(ZoneId, Name<'static>)>>,
    /// Each end of a hold that was asked, with what the parent showed.
    ends: Mutex<Vec<ParentEvidence>>,
    /// An end of a hold gives that it failed.
    fails_end: AtomicBool,
    confirmed_waits: Mutex<ByWait>,
    of_step: Mutex<OfStep>,
    rollover: Mutex<OfRollover>,
    /// Where set, the next start or step waits here.
    step_barrier: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

/// What the store has for a rollover of the ZSK, and what the task asked of it.
#[derive(Default)]
struct OfRollover {
    goal: Option<SigningRollover>,
    facts: Vec<SigningFact>,
    frozen: Option<zone::journal::Frozen>,
    /// When the key file came into the zone.
    brought_at: Option<UnixSeconds>,
    is_new_zsk_unused: bool,
    /// The ZSK whose age a look kept.
    ages: Vec<[u8; 32]>,
    asked: Vec<Asked>,
    /// What each start and step gives, in order. A key file takes the place of the one before.
    gives: VecDeque<Result<KeyFile, NotRolled>>,
}

#[derive(Debug, Clone, PartialEq)]
enum Asked {
    Start,
    Step(Vec<SigningWait>),
}

impl Disk {
    fn new(held: Option<Held>) -> Arc<Self> {
        Arc::new(Self {
            held: Mutex::new(held),
            refuses: Mutex::default(),
            wrote: Mutex::default(),
            written: Notify::new(),
            away: AtomicBool::default(),
            marks: Mutex::default(),
            debts: Debts::default(),
            fails: AtomicBool::default(),
            barrier: Mutex::default(),
            at_barrier: AtomicBool::default(),
            read_barrier: Mutex::default(),
            barrier_timed_out: AtomicBool::default(),
            read_panics: AtomicBool::default(),
            holds_the_worker: Mutex::default(),
            confirmed: Mutex::default(),
            asked: Mutex::default(),
            unsure: Mutex::default(),
            said_first: Mutex::default(),
            refuses_ttl: AtomicUsize::default(),
            held_names: Mutex::default(),
            ends: Mutex::default(),
            fails_end: AtomicBool::default(),
            confirmed_waits: Mutex::default(),
            of_step: Mutex::default(),
            rollover: Mutex::default(),
            step_barrier: Mutex::default(),
        })
    }

    fn zone(held: &Held) -> SignedZone {
        let id = ZoneId::new("own").unwrap();
        let version = Zone::read(id.clone(), name("example.test"), TEXT).unwrap();
        SignedZone {
            zone: id,
            apex: name("example.test"),
            version: Arc::new(version),
            file: copy(&held.file),
            since: UnixSeconds::new(1),
            brought: Some(Serial::new(SERIAL)),
            brought_at: None,
            ds_ttl: held.ds_ttl,
            targets: held.targets.clone(),
            restore: None,
            ready: held.ready,
            waits: held.waits.clone(),
            goal: None,
            facts: Vec::new(),
            is_new_zsk_unused: false,
            lost: held.lost,
            servers: held.servers.clone(),
            named: Default::default(),
        }
    }

    fn wrote(&self) -> Vec<Wrote> {
        self.wrote.lock().unwrap().clone()
    }

    fn look(&self) -> SignedZone {
        self.with_rollover(Self::zone(self.held.lock().unwrap().as_ref().unwrap()))
    }

    fn with_rollover(&self, zone: SignedZone) -> SignedZone {
        let of = self.rollover.lock().unwrap();
        let version = Zone::clone(&zone.version).with_frozen(of.frozen);
        SignedZone {
            version: Arc::new(version),
            goal: of.goal.clone(),
            facts: of.facts.clone(),
            brought_at: of.brought_at,
            is_new_zsk_unused: of.is_new_zsk_unused,
            ..zone
        }
    }

    fn step_of(&self, asked: Asked) -> Result<KeyFileId, NotRolled> {
        self.rollover.lock().unwrap().asked.push(asked);
        let barrier = self.step_barrier.lock().unwrap().take();
        if let Some(barrier) = barrier {
            let _ = barrier.recv();
        }
        let gives = self.rollover.lock().unwrap().gives.pop_front();
        let file = gives.unwrap_or(Err(NotRolled::NotDue))?;
        let identity = file.identity();
        let mut held = self.held.lock().unwrap();
        let held = held.as_mut().unwrap();
        // The settle of a step takes its waits with it.
        (held.file, held.waits) = (file, Vec::new());
        Ok(identity)
    }

    /// Write `proved` into each wait, as looks of that long leave it.
    fn prove(&self, proved: Duration) {
        for wait in &mut self.held.lock().unwrap().as_mut().unwrap().waits {
            wait.proved_ms = u64::try_from(proved.as_millis()).unwrap();
        }
    }

    /// Move the last look of each wait `by` into the past on the boot clock, which no test can
    /// move. On a host that runs for less than `by`, the look is at the boot, and counts less.
    fn age(&self, by: Duration) {
        let by = u64::try_from(by.as_millis()).unwrap();
        let mut held = self.held.lock().unwrap();
        let held = held.as_mut().unwrap();
        for wait in &mut held.waits {
            wait.boot_ms = wait.boot_ms.saturating_sub(by);
        }
        let of_history = held.servers.iter_mut().map(|row| &mut row.wait);
        for wait in of_history.chain(held.lost.as_mut()) {
            wait.boot_ms = wait.boot_ms.saturating_sub(by);
        }
    }

    /// The one wait of the DNSKEY set that the store holds.
    fn wait(&self) -> Option<SigningWait> {
        let held = self.held.lock().unwrap();
        let mut waits = held.as_ref().unwrap().waits.iter();
        waits.find(|wait| wait.kind == WaitKind::Dnskey).cloned()
    }
}

impl Store for Disk {
    type Mark = (u64, SigningWait);

    fn old_coming(&self, wait: &SigningWait) {
        self.wrote.lock().unwrap().push(Wrote::Coming(wait.kind));
        // Holds the one thread of a test that has one, before the write of the mark is queued.
        let hold = self.holds_the_worker.lock().unwrap().take();
        if let Some(hold) = hold {
            drop(tokio::task::spawn_blocking(move || {
                let _ = hold.recv_timeout(Duration::from_secs(60));
            }));
        }
    }

    fn saw_old(&self, wait: &SigningWait) -> Self::Mark {
        let mut marks = self.marks.lock().unwrap();
        let mark = (marks.0 + 1, wait.clone());
        marks.0 = mark.0;
        marks.1.push(mark.clone());
        self.wrote.lock().unwrap().push(Wrote::Saw(wait.kind));
        mark
    }

    fn old_written(&self, mark: &Self::Mark) {
        self.marks.lock().unwrap().1.retain(|one| one.0 != mark.0);
        self.wrote.lock().unwrap().push(Wrote::Written);
    }

    fn write_failed(&self, wait: &SigningWait) {
        self.unsure.lock().unwrap().push(wait.kind);
    }

    fn write_ended(&self, wait: &SigningWait) {
        self.unsure
            .lock()
            .unwrap()
            .retain(|kind| *kind != wait.kind);
    }

    fn end_hold(
        &self,
        _: &Name<'_>,
        seen: &ParentEvidence,
        _: WaitLook,
    ) -> Result<bool, OverrideError> {
        self.ends.lock().unwrap().push(seen.clone());
        match self.fails_end.load(Ordering::SeqCst) {
            true => Err(OverrideError::Failed {
                command: CommandId::new("evidence-test").unwrap(),
                problem: String::from("the write of the test"),
            }),
            false => Ok(true),
        }
    }

    fn asked_looks(&self) -> Vec<(ZoneId, u64)> {
        self.asked.lock().unwrap().clone()
    }

    fn look_ended(&self, zone: &ZoneId, number: u64) {
        let mut asked = self.asked.lock().unwrap();
        asked.retain(|one| !(one.0 == *zone && one.1 == number));
    }

    fn keep_asked_looks(&self, signed: &HashSet<&ZoneId>) {
        let mut asked = self.asked.lock().unwrap();
        asked.retain(|one| signed.contains(&one.0));
    }

    fn old_marks(&self, _: &[u8], _: &[SigningWait]) -> Vec<Self::Mark> {
        self.marks.lock().unwrap().1.clone()
    }

    fn is_about(mark: &Self::Mark, wait: &SigningWait) -> bool {
        mark.1.kind == wait.kind && mark.1.serial == wait.serial
    }

    fn zones(&self, told: &dyn Fn(Option<&LookRead>)) -> Result<LookRead, LookUnread> {
        let barrier = self.read_barrier.lock().unwrap().take();
        if let Some(barrier) = barrier {
            self.at_barrier.store(true, Ordering::SeqCst);
            if barrier.recv_timeout(Duration::from_secs(60)).is_err() {
                self.barrier_timed_out.store(true, Ordering::SeqCst);
            }
        }
        let panics = self.read_panics.swap(false, Ordering::SeqCst);
        assert!(!panics, "the read of the test");
        let read = self.read();
        told(read.as_ref().ok());
        read
    }

    fn write(
        &self,
        seen: &SignedZone,
        mut write: LookWrite<'_>,
        owes: &dyn Fn() -> bool,
    ) -> Result<Option<u64>, LookNotWritten> {
        // The gate of the real store.
        if owes() {
            if write.adds_time() {
                return Err(LookNotWritten::Changed);
            }
            if let LookWrite::SawParent { begun, .. } = &mut write {
                begun.boot_id = [0; 16];
            }
        }
        if let LookWrite::PutWait { wait, .. } = &write
            && wait.kind == WaitKind::Unsigned
            && wait.boot_id == [0; 16]
        {
            let is_said = self.unsure.lock().unwrap().contains(&wait.kind);
            self.said_first.lock().unwrap().push(is_said);
        }
        let has_ttl = match &write {
            LookWrite::PutWait { ds_ttl, .. } | LookWrite::SawParent { ds_ttl, .. } => {
                ds_ttl.is_seen()
            }
            _ => false,
        };
        let is_refused = has_ttl
            && self
                .refuses_ttl
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_ok();
        if is_refused {
            return Err(LookNotWritten::Changed);
        }
        self.store_write(seen, write)
    }

    fn start_zsk(&self, _: &ZoneId) -> Result<KeyFileId, NotRolled> {
        self.step_of(Asked::Start)
    }

    fn take_step(&self, ask: &StepAsk<'_>) -> Result<KeyFileId, NotRolled> {
        assert!(ask.zone_seen.named.get().is_some());
        self.step_of(Asked::Step(ask.waits.to_vec()))
    }
}

impl Disk {
    fn read(&self) -> Result<LookRead, LookUnread> {
        if self.fails.load(Ordering::SeqCst) {
            return Err(LookUnread::Shut);
        }
        let held = self.held.lock().unwrap();
        let here = held.as_ref().filter(|_| !self.away.load(Ordering::SeqCst));
        Ok(LookRead {
            zones: (here.map(Self::zone).into_iter())
                .map(|zone| self.with_rollover(zone))
                .collect(),
            faults: Vec::new(),
            held: self.held_names.lock().unwrap().clone(),
        })
    }

    fn store_write(
        &self,
        _: &SignedZone,
        write: LookWrite<'_>,
    ) -> Result<Option<u64>, LookNotWritten> {
        let barrier = self.barrier.lock().unwrap().take();
        if let Some(barrier) = barrier {
            self.at_barrier.store(true, Ordering::SeqCst);
            let _ = barrier.recv();
        }
        let refuses = *self.refuses.lock().unwrap();
        if matches!(refuses, Refuses::First | Refuses::Panics) {
            *self.refuses.lock().unwrap() = Refuses::Nothing;
            assert!(refuses != Refuses::Panics, "the write of the test");
            return Err(LookNotWritten::Changed);
        }
        if refuses == Refuses::All || refuses == Refuses::Adds && !takes_away(&write) {
            return Err(LookNotWritten::Changed);
        }
        let mut held = self.held.lock().unwrap();
        let held = held.as_mut().unwrap();
        let mut revision = None;
        if let LookWrite::PutWait { ds_ttl, .. } | LookWrite::SawParent { ds_ttl, .. } = &write {
            held.ds_ttl.largest = held.ds_ttl.largest.max(ds_ttl.largest);
            held.ds_ttl.is_unknown |= ds_ttl.is_unknown;
        }
        let wrote = match write {
            LookWrite::SawParent {
                ds_ttl, named, cut, ..
            } => Wrote::Parent {
                ds_ttl,
                named: named.to_vec(),
                cut,
            },
            LookWrite::KeepServer { server, wait, .. } => {
                match wait {
                    Some(wait) => {
                        let rows = held.servers.iter_mut();
                        for row in rows.filter(|row| row.server == server) {
                            row.wait = wait;
                        }
                    }
                    None => held.servers.retain(|row| row.server != server),
                }
                Wrote::Server(server, wait)
            }
            LookWrite::KeepLost { wait, .. } => {
                held.lost = wait;
                Wrote::Lost(wait)
            }
            LookWrite::PutWait {
                wait,
                expect,
                ds_ttl,
            } => {
                revision = Some(9);
                let row = SigningWait {
                    revision: 9,
                    ..wait.clone()
                };
                held.waits.retain(|one| one.kind != row.kind);
                held.waits.push(row);
                Wrote::Put {
                    wait: wait.clone(),
                    replaces: expect.is_some(),
                    ds_ttl,
                }
            }
            LookWrite::EndWait { expect, ready, .. } => {
                held.waits.retain(|one| one.kind != expect.kind);
                held.ready = ready;
                Wrote::End(ready)
            }
            LookWrite::WithdrawReady { wait, .. } => {
                revision = Some(9);
                held.ready = None;
                held.waits = vec![wait.clone()];
                Wrote::Withdraw
            }
            LookWrite::KeepZsk { zsk, .. } => {
                self.rollover.lock().unwrap().ages.push(zsk);
                return Ok(None);
            }
            LookWrite::DropReady { .. } => {
                held.ready = None;
                Wrote::Drop
            }
        };
        self.wrote.lock().unwrap().push(wrote);
        self.written.notify_one();
        Ok(revision)
    }
}

/// What a server of the zone shows.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Shows {
    /// The keys of the file, each set signed by them.
    Keys,
    /// That the zone has no DNSKEY set.
    NoKeys,
    /// The keys of the file, at the serial of an earlier version.
    Behind(u32),
    /// Nothing comes back to any question.
    Silent,
    /// The keys of the file, and an SOA record with the signature of the first one alone.
    #[cfg(debug_assertions)]
    OldSignature,
    /// The keys of the file, where the time ended before each signature over the SOA was tried.
    NotEnded,
    /// Nothing, because this host has no route to the server.
    NoRoute,
    /// Nothing, because the time of the look ended before the first question.
    #[cfg(debug_assertions)]
    NotAsked,
    /// SERVFAIL to each question.
    #[cfg(debug_assertions)]
    Fails,
    /// The keys of the file without the one that signs the records, and nothing else.
    #[cfg(debug_assertions)]
    OldSet,
}

/// The keys of `file` that sign the records of the zone.
fn signers_of(file: &KeyFile) -> Vec<Dnskey<'static>> {
    let keys = file.keys().iter();
    let keys = keys.filter(|key| key.signs(zone::sign::Covered::Rest));
    keys.map(|key| key.key().dnskey().clone()).collect()
}

/// The network of one zone: one server of the parent, and one address for each name.
struct Net {
    parent: Mutex<Vec<ParentReply>>,
    parent_delivery: Delivery,
    /// The parent zone. The root has no names of servers, as the root hints have none.
    parent_zone: Mutex<Name<'static>>,
    /// What the list of the servers of the parent lacks.
    parent_lacks: Mutex<Vec<ParentMissing>>,
    /// The servers of the zone by their address, with what each one shows.
    shows: Mutex<Vec<(SocketAddr, Shows)>>,
    keys: Mutex<Vec<Dnskey<'static>>>,
    /// Those of `keys` that sign the records of the zone.
    signers: Mutex<Vec<Dnskey<'static>>>,
    /// Where set, the second server answers only after the store got a write.
    store: Mutex<Option<Arc<Disk>>>,
    written_first: AtomicBool,
    /// Whether the look of the parent never ends.
    hangs: AtomicBool,
    /// Ends a look of the parent that hangs.
    released: Notify,
    /// Whether the look of the parent gives its replies and then never ends.
    hangs_after: AtomicBool,
    parent_fails: AtomicBool,
    /// Why the next look asks no parent.
    unasked: Mutex<Option<NoLook>>,
    /// The addresses of the name servers, where they are not those of each server that answers.
    names_at: Mutex<Option<Vec<IpAddr>>>,
    /// Each server of the zone that was asked.
    asked_servers: Mutex<Vec<SocketAddr>>,
    asked: AtomicUsize,
    /// The name of each question to the parent.
    apexes: Mutex<Vec<Name<'static>>>,
    family: Mutex<Family>,
}

impl Net {
    fn new(file: &KeyFile, shows: &[(u8, Shows)]) -> Arc<Self> {
        let keys = file.keys().iter().map(|key| key.key().dnskey().clone());
        let parent = ParentReply {
            address: ip(100),
            ds: DsAnswer::Absent,
            referred: None,
            delegated: Delegated::Referral {
                names: vec![name("ns1.example.test")],
                glue: Vec::new(),
            },
            ttl: DsTtl::default(),
            has_spoken: true,
            all_asked: true,
        };
        Arc::new(Self {
            parent: Mutex::new(vec![parent]),
            parent_delivery: Delivery::Whole,
            parent_zone: Mutex::new(name("test")),
            parent_lacks: Mutex::default(),
            family: Mutex::default(),
            released: Notify::new(),
            hangs_after: AtomicBool::default(),
            parent_fails: AtomicBool::default(),
            unasked: Mutex::default(),
            names_at: Mutex::default(),
            asked_servers: Mutex::default(),
            shows: Mutex::new(
                shows
                    .iter()
                    .map(|&(last, shows)| (at(last), shows))
                    .collect(),
            ),
            keys: Mutex::new(keys.collect()),
            signers: Mutex::new(signers_of(file)),
            store: Mutex::new(None),
            written_first: AtomicBool::new(false),
            hangs: AtomicBool::new(false),
            asked: AtomicUsize::new(0),
            apexes: Mutex::default(),
        })
    }

    fn silence(server: SocketAddr) -> ServerReply {
        ServerReply {
            server,
            heard: Heard::NoReply,
            all_asked: true,
            clock: true,
            last: true,
            soa: [None, None],
            keys: KeysReply::Missing,
            denial: None,
        }
    }

    fn reply(
        keys: &[Dnskey<'static>],
        signers: &[Dnskey<'static>],
        server: SocketAddr,
        shows: Shows,
    ) -> ServerReply {
        let by = |serial| SignedBy {
            what: serial,
            keys: signers.to_vec(),
            ended: true,
        };
        let serial = match shows {
            Shows::Behind(serial) => serial,
            Shows::Silent => return Net::silence(server),
            Shows::NoRoute => {
                return ServerReply {
                    heard: Heard::NoRoute,
                    ..Net::silence(server)
                };
            }
            #[cfg(debug_assertions)]
            Shows::NotAsked => {
                return ServerReply {
                    heard: Heard::NotAsked,
                    all_asked: false,
                    ..Net::silence(server)
                };
            }
            #[cfg(debug_assertions)]
            Shows::Fails => {
                return ServerReply {
                    heard: Heard::Other,
                    ..Net::silence(server)
                };
            }
            _ => SERIAL,
        };
        let soa = Some(SignedBy {
            ended: shows != Shows::NotEnded,
            keys: match shows {
                #[cfg(debug_assertions)]
                Shows::OldSignature => signers[..1].to_vec(),
                _ => signers.to_vec(),
            },
            ..by(Serial::new(serial))
        });
        // The set of the keys has the signature of the KSK or the CSK alone, as a server gives it.
        let of_the_set = keys.iter().filter(|key| key.flags().secure_entry_point());
        let whole = || {
            KeysReply::Set(SignedBy {
                what: keys.to_vec(),
                keys: of_the_set.clone().cloned().collect(),
                ended: true,
            })
        };
        let set = match shows {
            Shows::Keys | Shows::Behind(_) | Shows::NotEnded => whole(),
            #[cfg(debug_assertions)]
            Shows::OldSignature => whole(),
            Shows::NoKeys => KeysReply::NoSet,
            #[cfg(debug_assertions)]
            Shows::OldSet => {
                let old = keys.iter().filter(|key| !signers.contains(key));
                return ServerReply {
                    heard: Heard::Authority,
                    keys: KeysReply::Set(SignedBy {
                        what: old.cloned().collect(),
                        keys: of_the_set.cloned().collect(),
                        ended: true,
                    }),
                    ..Net::silence(server)
                };
            }
            _ => {
                unreachable!("such a server has no set")
            }
        };
        ServerReply {
            server,
            heard: Heard::Authority,
            all_asked: true,
            clock: true,
            last: true,
            soa: [soa.clone(), soa],
            keys: set,
            denial: Some(SignedBy {
                what: (),
                keys: signers.to_vec(),
                ended: true,
            }),
        }
    }
}

impl Network for Net {
    fn pin(self: &Arc<Self>) -> Arc<Self> {
        Arc::clone(self)
    }

    fn family(&self) -> Family {
        *self.family.lock().unwrap()
    }

    async fn parent(
        &self,
        apex: Name<'static>,
        _: LookBudget,
        _: std::time::Instant,
        replies: mpsc::Sender<ParentReply>,
    ) -> Result<ParentAsked, NoLook> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.apexes.lock().unwrap().push(apex);
        if self.parent_fails.load(Ordering::SeqCst) {
            return Err(NoLook::NoWalk);
        }
        if let Some(why) = self.unasked.lock().unwrap().take() {
            return Err(why);
        }
        if self.hangs.load(Ordering::SeqCst) {
            self.released.notified().await;
        }
        let sent = self.parent.lock().unwrap().clone();
        for reply in sent {
            replies.send(reply).await.unwrap();
        }
        if self.hangs_after.load(Ordering::SeqCst) {
            self.released.notified().await;
        }
        let zone = self.parent_zone.lock().unwrap().clone();
        Ok(ParentAsked {
            servers: ParentServers {
                zone: zone.clone(),
                servers: vec![ListedServer {
                    name: if zone.is_root() { zone } else { name("a.test") },
                    delegated: true,
                    at_apex: true,
                    addresses: vec![ip(100)],
                }],
                missing: self.parent_lacks.lock().unwrap().clone(),
            },
            delivery: self.parent_delivery,
        })
    }

    async fn addresses(
        &self,
        names: Vec<NamedServer>,
        _: LookBudget,
        _: std::time::Instant,
    ) -> Result<ZoneAddresses, NoLook> {
        let servers = self.shows.lock().unwrap();
        let first = match self.names_at.lock().unwrap().as_ref() {
            Some(named) => named.iter().copied().collect(),
            None => servers.iter().map(|(server, _)| server.ip()).collect(),
        };
        let mut found = vec![std::collections::BTreeSet::new(); names.len()];
        if let Some(one) = found.first_mut() {
            *one = first;
        }
        Ok(ZoneAddresses {
            servers: found,
            missing: Vec::new(),
        })
    }

    fn servers(
        &self,
        servers: Vec<SocketAddr>,
        _: ServerQuestion,
        _: LookBudget,
        _: std::time::Instant,
    ) -> (
        mpsc::Receiver<ServerReply>,
        impl Future<Output = Result<Delivery, NoLook>> + Send,
    ) {
        self.asked_servers.lock().unwrap().extend(&servers);
        let (sender, replies) = mpsc::channel(64);
        let shows = self.shows.lock().unwrap().clone();
        let store = self.store.lock().unwrap().clone();
        let keys = self.keys.lock().unwrap().clone();
        let signers = self.signers.lock().unwrap().clone();
        let written_first = &self.written_first;
        let asking = async move {
            let asked = shows.iter().filter(|(one, _)| servers.contains(one));
            for (at, &(server, shows)) in asked.enumerate() {
                if at == 1
                    && let Some(store) = &store
                {
                    // Far past what a write needs. A look that stores nothing comes here.
                    let waited = tokio::time::timeout(Duration::from_secs(120), async {
                        store.written.notified().await;
                        while !store.wrote().iter().any(
                            |one| matches!(one, Wrote::Put { wait, .. } if wait.proved_ms == 0),
                        ) {
                            store.written.notified().await;
                        }
                    });
                    written_first.store(waited.await.is_ok(), Ordering::SeqCst);
                }
                let reply = Net::reply(&keys, &signers, server, shows);
                sender.send(reply).await.unwrap();
            }
            Ok(Delivery::Whole)
        };
        (replies, asking)
    }
}

/// A look with what `store` keeps of the looks before, as the task keeps it.
async fn looked(
    network: Arc<Net>,
    store: Arc<Disk>,
    clock: Arc<SharedClock>,
    zone: SignedZone,
) -> look::Looked {
    let (writes, _written) = mpsc::channel(1);
    let kept = look::Kept {
        debts: store.debts.clone(),
        began: store.debts.last(),
        writes,
        confirmed: store.confirmed.lock().unwrap().clone(),
        confirmed_waits: store.confirmed_waits.lock().unwrap().clone(),
        of_step: store.of_step.lock().unwrap().clone(),
    };
    let of = Arc::clone(&store);
    let found = look::look(network, store, clock, zone, kept).await;
    *of.confirmed.lock().unwrap() = found.confirmed.clone();
    *of.of_step.lock().unwrap() = found.of_step.clone();
    *of.confirmed_waits.lock().unwrap() = found.confirmed_waits.clone();
    found
}

/// One look with `network` at the zone of `store`, on a host that has run `by` more.
async fn look_once(
    network: &Arc<Net>,
    store: &Arc<Disk>,
    host: &Host,
    clock: &Arc<SharedClock>,
    by: Duration,
) -> look::Looked {
    host.pass(by);
    let zone = store.look();
    let (network, store, clock) = (Arc::clone(network), Arc::clone(store), Arc::clone(clock));
    looked(network, store, clock, zone).await
}

fn held(file: KeyFile) -> Held {
    Held {
        file,
        ready: None,
        waits: Vec::new(),
        lost: None,
        servers: Vec::new(),
        targets: Vec::new(),
        ds_ttl: DsTtlSeen::default(),
    }
}

/// The wait that a look of `file` writes, with `proved` behind it and no boot of a last look.
fn first_wait(file: &KeyFile, proved: Duration) -> SigningWait {
    SigningWait {
        apex: b"\x07example\x04test\x00".to_vec(),
        kind: WaitKind::Dnskey,
        restore: None,
        key_identity: Some(*file.identity().octets()),
        serial: Some(SERIAL),
        needed_ms: u64::try_from(WEEK.as_millis()).unwrap(),
        proved_ms: u64::try_from(proved.as_millis()).unwrap(),
        boot_id: [0; 16],
        boot_ms: 0,
        goal: 0,
        revision: 3,
    }
}

fn running(proved: Duration) -> RunningWait {
    RunningWait {
        restore: None,
        proved_ms: u64::try_from(proved.as_millis()).unwrap(),
        boot_id: [0; 16],
        boot_ms: 0,
    }
}

/// A look that confirms begins the first wait with no time, and the wait ends at the first look
/// that confirms once the whole time is proved. The zone clock counts that time, by the boot clock of
/// the host, so the test writes it into the row.
/// Breaks: a wait begins with time behind it, or ends while time is left.
#[tokio::test]
async fn the_looks_run_the_wait_of_the_first_ds() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let key = first_ds_key(&file).unwrap();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    let store = Disk::new(Some(held(file)));

    let found = look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    assert!(found.report.whole && found.report.unconfirmed.is_empty());
    assert!(found.waits_run);
    let wait = store.wait().unwrap();
    assert_eq!((wait.proved_ms, wait.serial), (0, Some(SERIAL)));

    let hour = Duration::from_secs(60 * 60);
    store.prove(WEEK - hour);
    look_once(&network, &store, &host, &clock, hour).await;
    assert!(!store.wrote().contains(&Wrote::End(Some(key))));
    store.prove(WEEK);
    let found = look_once(&network, &store, &host, &clock, hour).await;
    assert!(store.wrote().contains(&Wrote::End(Some(key))));
    // The parent has no DS record, so the wait before an end of signing runs and keeps the looks
    // soon.
    assert!(found.waits_run && store.wait().is_none());
}

/// A server that shows the zone with no DNSKEY set starts the wait again, and the write is stored
/// before the look reads the next server.
/// Break: store the old thing only after the whole look.
#[tokio::test]
async fn an_old_reply_is_stored_before_the_look_reads_on() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::NoKeys), (2, Shows::Keys)]);
    let mut begun = held(file);
    begun.waits = vec![first_wait(&begun.file, Duration::from_secs(3_600))];
    let store = Disk::new(Some(begun));
    *network.store.lock().unwrap() = Some(Arc::clone(&store));

    let found = look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    assert!(network.written_first.load(Ordering::SeqCst));
    assert_eq!(store.wait().unwrap().proved_ms, 0);
    let [one] = found.report.unconfirmed.as_slice() else {
        panic!("{:?}", found.report.unconfirmed);
    };
    assert_eq!(
        (one.of.server, one.doubt, one.of.origin),
        (at(1), ServerDoubt::OtherKeys, ServerOrigin::Delegation)
    );
}

/// The wait is almost over, one server shows the old thing, and a save refuses each write that adds.
/// The next look confirms and ends nothing, also where the store refused each write of that look.
/// Breaks: a refused write stops the start again that comes after it. The next look counts over a
/// look whose writes did not end.
#[tokio::test]
async fn a_wait_does_not_count_over_an_old_thing_that_a_save_met() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let hour = Duration::from_secs(60 * 60);
    for refuses in [Refuses::Adds, Refuses::All] {
        let file = csk();
        let key = first_ds_key(&file).unwrap();
        let network = Net::new(&file, &[(1, Shows::Keys)]);
        // A parent that says nothing begins no wait before an end of signing, whose writes add time.
        network.parent.lock().unwrap()[0].ds = DsAnswer::Silent;
        let mut almost = held(file);
        almost.waits = vec![first_wait(&almost.file, WEEK - 2 * hour)];
        let store = Disk::new(Some(almost));
        look_once(&network, &store, &host, &clock, Duration::ZERO).await;

        *store.refuses.lock().unwrap() = refuses;
        network.shows.lock().unwrap()[0].1 = Shows::NoKeys;
        look_once(&network, &store, &host, &clock, hour).await;
        // A start again takes time away, so a save refuses none of the writes of this look.
        let id = ZoneId::new("own").unwrap();
        assert_eq!(store.debts.is_open(&id), refuses == Refuses::All);

        *store.refuses.lock().unwrap() = Refuses::Nothing;
        network.shows.lock().unwrap()[0].1 = Shows::Keys;
        store.age(4 * hour);
        host.pass(4 * hour);
        let zone = store.look();
        let (network_of, store_of) = (Arc::clone(&network), Arc::clone(&store));
        looked(network_of, store_of, Arc::clone(&clock), zone).await;
        assert!(!store.wrote().contains(&Wrote::End(Some(key))));
        let proved = store.wait().unwrap().proved_ms;
        match refuses {
            // The start again was stored.
            Refuses::Adds => assert_eq!(proved, 0),
            // Nothing was stored, so the row keeps its time and counts none of the gap.
            _ => assert!(proved < u64::try_from((WEEK - hour).as_millis()).unwrap()),
        }
    }
}

/// A server that went back after the wait ended takes the key back, and in a change of a key the row
/// of that change keeps its time.
/// Breaks: the key stays ready. The row of the change is replaced.
#[tokio::test]
async fn a_server_that_goes_back_takes_the_key_back() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    for (file, is_rolling) in [(csk(), false), (rolling(), true), (doubled(), true)] {
        let key = first_ds_key(&file).unwrap();
        let network = Net::new(&file, &[(1, Shows::NoKeys)]);
        let mut ended = held(file);
        ended.ready = Some(key);
        if is_rolling {
            let other = first_wait(&ended.file, Duration::from_secs(900));
            ended.waits = vec![SigningWait { goal: 1, ..other }];
        }
        let before = ended.waits.clone();
        let store = Disk::new(Some(ended));
        *store.confirmed.lock().unwrap() = [at(1)].into();
        look_once(&network, &store, &host, &clock, Duration::ZERO).await;
        let wrote = store.wrote();
        let taken = match is_rolling {
            true => Wrote::Drop,
            false => Wrote::Withdraw,
        };
        assert!(wrote.contains(&taken), "{wrote:?}");
        if is_rolling {
            let mut waits = store.held.lock().unwrap().as_ref().unwrap().waits.clone();
            waits.retain(|wait| wait.kind != WaitKind::Unsigned);
            assert_eq!(waits, before);
        }
    }
}

/// A parent look that did not give each reply to the reader confirms nothing.
/// Break: take the list for whole.
#[tokio::test]
async fn a_part_of_the_replies_of_the_parent_confirms_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let mut network = Net::new(&file, &[(1, Shows::Keys)]);
    Arc::get_mut(&mut network).unwrap().parent_delivery = Delivery::Part;
    let store = Disk::new(Some(held(file)));
    let found = look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    assert!(!found.report.whole);
    assert!(store.wait().is_none());
}

/// A server that the parent named before stays in the list for 7 days, and the mark of a list that
/// lost one goes after 7 days too. A parent that says nothing counts none of that time.
/// Breaks: the row goes at once. Time counts while the parent is unknown.
#[tokio::test]
async fn a_server_that_no_parent_names_goes_after_seven_days() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    let mut old = held(file);
    old.servers = vec![SigningServer {
        apex: b"\x07example\x04test\x00".to_vec(),
        server: at(9),
        wait: running(HISTORY_WAIT),
    }];
    old.lost = Some(running(HISTORY_WAIT));
    let store = Disk::new(Some(old));
    look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    let wrote = store.wrote();
    assert!(wrote.contains(&Wrote::Server(at(9), None)), "{wrote:?}");
    assert!(wrote.contains(&Wrote::Lost(None)), "{wrote:?}");

    network.parent.lock().unwrap()[0].delegated = Delegated::Unknown;
    let mut unknown = held(csk());
    unknown.servers = vec![SigningServer {
        apex: b"\x07example\x04test\x00".to_vec(),
        server: at(9),
        wait: running(HISTORY_WAIT),
    }];
    let store = Disk::new(Some(unknown));
    look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    let kept = store.wrote().into_iter().any(
        |one| matches!(one, Wrote::Server(server, Some(wait)) if server == at(9) && wait.boot_id == [0; 16]),
    );
    assert!(kept, "{:?}", store.wrote());
}

/// While a change of a key runs, the zone is looked at each hour, also with no row of a wait. The
/// first wait does not take the row that the change needs, whether the key is ready or not.
/// Breaks: look once a day where the store holds no wait. Only a change of the zone signing key
/// counts.
#[tokio::test]
async fn a_zone_whose_keys_change_has_a_wait_that_runs() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    for file in [rolling(), doubled()] {
        for is_ready in [true, false] {
            let network = Net::new(&file, &[(1, Shows::Keys)]);
            let mut held = held(copy(&file));
            held.ready = is_ready.then(|| first_ds_key(&held.file).unwrap());
            let store = Disk::new(Some(held));

            let found = look_once(&network, &store, &host, &clock, Duration::ZERO).await;
            let needed = store.wait().map(|wait| wait.needed_ms);
            let of_change = u64::try_from(Lengths::default().dnskey.as_millis()).unwrap();
            let is_of_zsk = file
                .keys()
                .iter()
                .filter(|key| key.key().role() == KeyRole::Zsk);
            let expected = (is_of_zsk.count() > 1).then_some(of_change);
            assert_eq!(needed, expected, "{is_ready}");
            assert!(found.waits_run, "{is_ready}");
        }
    }
}

/// While a change of the zone signing key runs, a server that shows the old keys starts its wait
/// again. The mark stands before the write of that, and it goes once the row is written.
/// Breaks: no mark. The mark goes although the write did not end. No later look takes it up.
#[tokio::test]
async fn an_old_key_set_marks_the_wait_of_a_change_and_starts_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let hour = Duration::from_secs(60 * 60);
    for refused in [false, true] {
        let file = rolling();
        let network = Net::new(&file, &[(1, Shows::NoKeys)]);
        let mut begun = held(file);
        begun.ready = Some(first_ds_key(&begun.file).unwrap());
        begun.waits = vec![first_wait(&begun.file, 2 * hour)];
        let store = Disk::new(Some(begun));
        *store.confirmed.lock().unwrap() = [at(1)].into();
        if refused {
            *store.refuses.lock().unwrap() = Refuses::All;
        }

        look_once(&network, &store, &host, &clock, Duration::ZERO).await;
        // Each start again can be more than one write, so doubles in a row count once.
        let marks = || {
            let wrote = store.wrote().into_iter();
            let marks = wrote
                .filter(|one| matches!(one, Wrote::Saw(_) | Wrote::Written | Wrote::Put { .. }))
                .map(|one| match one {
                    Wrote::Put { wait, .. } if wait.proved_ms == 0 => "start",
                    Wrote::Saw(WaitKind::Dnskey) => "saw",
                    Wrote::Written => "written",
                    _ => "other",
                })
                .collect::<Vec<_>>();
            let mut marks = marks;
            marks.dedup();
            marks
        };
        if refused {
            assert_eq!(marks(), ["saw"]);
            *store.refuses.lock().unwrap() = Refuses::Nothing;
            network.shows.lock().unwrap()[0].1 = Shows::Keys;
            look_once(&network, &store, &host, &clock, hour).await;
        }
        let marks = marks();
        assert!(marks.starts_with(&["saw", "start", "written"]), "{marks:?}");
        assert_eq!(store.wait().unwrap().proved_ms, 0, "{refused}");
    }
}

/// Each server is named once, with what says the most about it, and the list is bounded.
/// Breaks: a server is named twice. The bound is not said.
#[test]
fn each_server_is_named_once() {
    use signer::Missing;
    let of_zone = |server| tadoru_core::ZoneServer {
        server,
        origin: ServerOrigin::History,
        from_settings: false,
    };
    let missing = [
        Missing::Silent(at(1)),
        Missing::OtherKeys(at(1)),
        Missing::Behind(at(1)),
        Missing::OtherKeys(at(1)),
        Missing::Servers,
    ];
    let (servers, cut) = unconfirmed(&missing, of_zone);
    assert!(!cut);
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].doubt, ServerDoubt::OtherKeys);
    let many: Vec<Missing> = (0..=u8::try_from(MOST_UNCONFIRMED).unwrap())
        .map(|last| Missing::Silent(at(last)))
        .collect();
    let (servers, cut) = unconfirmed(&many, of_zone);
    assert!(cut && servers.len() == MOST_UNCONFIRMED);
}

/// Let the task run while time passes, on the runtime and on the host. The paused clock of the
/// runtime moves only when each task and each call of the blocking pool has ended its work.
async fn pass(host: &Host, by: Duration) {
    let mut left = by;
    while !left.is_zero() {
        let now = left.min(MINUTE);
        host.pass(now);
        tokio::time::sleep(now).await;
        left -= now;
    }
}

/// A node with no signed zone asks no server and writes nothing.
/// Break: ask for a zone that no read gave.
#[tokio::test(start_paused = true)]
async fn a_node_with_no_signed_zone_asks_nothing_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let network = Net::new(&csk(), &[(1, Shows::Keys)]);
    let store = Disk::new(None);
    let report = Arc::<LooksReport>::default();
    let looking = started(
        Arc::clone(&network),
        Arc::clone(&store),
        host.clock(dir.path()),
        Arc::clone(&report),
    );
    pass(&host, Duration::from_secs(60 * 60)).await;
    assert_eq!(network.asked.load(Ordering::SeqCst), 0);
    assert!(store.wrote().is_empty());
    assert_eq!(report.load().task, SigningTask::Running);
    looking.stop().await;
    assert_eq!(report.load().task, SigningTask::Stopped);
}

/// The first look comes soon after the start, the next one an hour later while a wait runs, and the
/// report has the zone.
/// Breaks: no look at the start. A look each minute. A look once a day while a wait runs.
#[tokio::test(start_paused = true)]
async fn a_signed_zone_is_looked_at_each_hour_while_a_wait_runs() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    let store = Disk::new(Some(held(file)));
    let report = Arc::<LooksReport>::default();
    let looking = started(
        Arc::clone(&network),
        Arc::clone(&store),
        host.clock(dir.path()),
        Arc::clone(&report),
    );
    pass(&host, MINUTE).await;
    assert_eq!(network.asked.load(Ordering::SeqCst), 1);
    assert!(report.load().zones.contains_key("own"));
    pass(&host, Duration::from_secs(30 * 60)).await;
    assert_eq!(network.asked.load(Ordering::SeqCst), 1);
    pass(&host, Duration::from_secs(45 * 60)).await;
    assert_eq!(network.asked.load(Ordering::SeqCst), 2);
    looking.stop().await;
}

/// One look of a zone runs at a time, also where it takes longer than the hour to the next one.
/// Break: start a look of a zone whose look runs.
#[tokio::test(start_paused = true)]
async fn one_look_of_a_zone_runs_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    network.hangs.store(true, Ordering::SeqCst);
    let store = Disk::new(Some(held(file)));
    let report = Arc::<LooksReport>::default();
    let looking = started(Arc::clone(&network), store, host.clock(dir.path()), report);
    pass(&host, Duration::from_secs(2 * 60 * 60)).await;
    assert_eq!(network.asked.load(Ordering::SeqCst), 1);
    looking.stop().await;
}

/// A zone that is held, stopped or off leaves the read, and its rows keep the last look. When it is
/// back, and after a start of the server too, no wait counts the time between.
/// Break: take the last look for one that the next look counts from.
#[tokio::test(start_paused = true)]
async fn no_wait_counts_the_time_of_a_zone_that_was_away() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    let store = Disk::new(Some(held(file)));
    let four_hours = Duration::from_secs(4 * 60 * 60);
    let task = || {
        let report = Arc::<LooksReport>::default();
        let (network, store) = (Arc::clone(&network), Arc::clone(&store));
        started(network, store, Arc::clone(&clock), report)
    };

    let looking = task();
    pass(&host, MINUTE).await;
    assert_eq!(store.wait().unwrap().proved_ms, 0);
    store.away.store(true, Ordering::SeqCst);
    pass(&host, TICK).await;
    store.age(four_hours);
    store.away.store(false, Ordering::SeqCst);
    pass(&host, TICK).await;
    assert_eq!(network.asked.load(Ordering::SeqCst), 2);
    let hour = u64::try_from(HOUR.as_millis()).unwrap();
    assert!(store.wait().unwrap().proved_ms < hour, "away");

    looking.stop().await;
    store.age(four_hours);
    let looking = task();
    pass(&host, MINUTE).await;
    assert_eq!(network.asked.load(Ordering::SeqCst), 3);
    assert!(store.wait().unwrap().proved_ms < hour, "start");
    looking.stop().await;
}

fn own() -> ZoneId {
    ZoneId::new("own").unwrap()
}

/// A start again or a key that goes back, whose write did not end, is written by the next look,
/// although every server confirms then.
/// Breaks: a failed write owes a cut alone. A write that panics owes nothing.
#[tokio::test]
async fn a_take_away_that_did_not_end_is_written_by_the_next_look() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let hour = Duration::from_secs(60 * 60);
    for (refuses, is_ready) in [
        (Refuses::All, false),
        (Refuses::Panics, false),
        (Refuses::All, true),
    ] {
        let file = csk();
        let network = Net::new(&file, &[(1, Shows::NoKeys)]);
        let mut begun = held(file);
        match is_ready {
            true => begun.ready = Some(first_ds_key(&begun.file).unwrap()),
            false => begun.waits = vec![first_wait(&begun.file, hour)],
        }
        let store = Disk::new(Some(begun));
        *store.confirmed.lock().unwrap() = [at(1)].into();
        *store.refuses.lock().unwrap() = refuses;
        look_once(&network, &store, &host, &clock, Duration::ZERO).await;
        assert!(store.debts.is_open(&own()), "{is_ready}");

        *store.refuses.lock().unwrap() = Refuses::Nothing;
        network.shows.lock().unwrap()[0].1 = Shows::Keys;
        look_once(&network, &store, &host, &clock, hour).await;
        assert!(!store.debts.is_open(&own()), "{is_ready}");
        match is_ready {
            true => assert_eq!(store.look().ready, None),
            false => assert_eq!(store.wait().unwrap().proved_ms, 0),
        }
    }
}

/// Where the write of a cut does not end, the look adds no time and ends no wait.
/// Break: a debt does not stop a write that adds.
#[tokio::test]
async fn a_look_that_owes_a_cut_it_cannot_write_adds_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let hour = Duration::from_secs(60 * 60);
    let file = csk();
    let key = first_ds_key(&file).unwrap();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    let mut almost = held(file);
    almost.waits = vec![first_wait(&almost.file, WEEK - 2 * hour)];
    let store = Disk::new(Some(almost));
    look_once(&network, &store, &host, &clock, Duration::ZERO).await;

    store.age(4 * hour);
    store.debts.cut(&own());
    *store.refuses.lock().unwrap() = Refuses::First;
    look_once(&network, &store, &host, &clock, 4 * hour).await;
    assert!(!store.wrote().contains(&Wrote::End(Some(key))));
    let proved = u64::try_from((WEEK - 2 * hour).as_millis()).unwrap();
    assert_eq!(store.wait().unwrap().proved_ms, proved);
}

/// With IPv6 off, an IPv6 server of the history is not asked, and the look is not whole. The report
/// names that server.
/// Breaks: look with each family. The report says that all servers were asked.
#[tokio::test]
async fn a_look_sends_to_the_families_of_the_walk_alone() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    *network.family.lock().unwrap() = Family::Disabled;
    let six: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
    let mut begun = held(file);
    begun.servers = vec![SigningServer {
        apex: b"\x07example\x04test\x00".to_vec(),
        server: six,
        wait: running(Duration::ZERO),
    }];
    let store = Disk::new(Some(begun));

    let found = look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    assert!(!found.report.whole);
    let named: Vec<SocketAddr> =
        (found.report.unconfirmed.iter().map(|one| one.of.server)).collect();
    assert_eq!(named, [six]);
    assert!(!network.asked_servers.lock().unwrap().contains(&six));
}

/// The report does not say that all servers were asked where this host has no route to one of them.
/// Break: only a server that the settings leave out counts.
#[tokio::test]
async fn a_look_with_no_route_to_a_server_is_not_whole() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys), (2, Shows::NoRoute)]);
    let store = Disk::new(Some(held(file)));
    let found = look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    assert!(!found.report.whole);
    let named: Vec<SocketAddr> =
        (found.report.unconfirmed.iter().map(|one| one.of.server)).collect();
    assert_eq!(named, [at(2)]);
}

/// The time of a look ended before each signature of a server was tried, and nothing that was tried is
/// old. That server confirmed nothing, so the next look counts no time from before it.
/// Break: a server with no old answer confirms, also where its judgment did not end.
#[tokio::test]
async fn a_look_that_did_not_end_at_a_server_cuts_the_time_for_the_next_one() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let hour = Duration::from_secs(60 * 60);
    for (middle, is_cut) in [(Shows::Keys, false), (Shows::NotEnded, true)] {
        let file = csk();
        let network = Net::new(&file, &[(1, Shows::Keys)]);
        let mut begun = held(file);
        begun.waits = vec![first_wait(&begun.file, hour)];
        let store = Disk::new(Some(begun));
        look_once(&network, &store, &host, &clock, Duration::ZERO).await;
        let before = store.wait().unwrap().proved_ms;

        for shows in [middle, Shows::Keys] {
            store.age(4 * hour);
            network.shows.lock().unwrap()[0].1 = shows;
            look_once(&network, &store, &host, &clock, 4 * hour).await;
            let confirmed = store.confirmed.lock().unwrap().contains(&at(1));
            assert_eq!(confirmed, shows == Shows::Keys);
        }
        let grew = store.wait().unwrap().proved_ms - before;
        assert_eq!(grew < 60_000, is_cut, "{middle:?} {grew}");
    }
}

/// On a host with IPv4 alone, the wait runs where each server of the parent and of the zone above it
/// answers at IPv4, and the mark of a list that lost a server runs out. Neither happens where one of them
/// has IPv6 alone.
/// Breaks: an address that this host cannot ask holds each wait. It holds none. It holds the mark.
#[tokio::test]
async fn a_host_with_ipv4_alone_runs_the_wait() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let lacks = |server: &str, has_answered, is_above| ParentMissing {
        server: name(server),
        address: Some(
            format!("2001:db8::{:x}", server.as_bytes()[0])
                .parse()
                .unwrap(),
        ),
        why: Unasked::Family,
        is_above,
        has_answered,
    };
    let known = vec![lacks("a.test", false, false), lacks("r.test", true, true)];
    for (more, runs) in [
        (None, true),
        (Some(lacks("b.test", false, false)), false),
        (Some(lacks("s.test", false, true)), false),
    ] {
        let file = csk();
        let network = Net::new(&file, &[(1, Shows::Keys)]);
        network.parent_lacks.lock().unwrap().extend(known.clone());
        network.parent_lacks.lock().unwrap().extend(more);
        let store = Disk::new(Some(held(copy(&file))));
        let found = look_once(&network, &store, &host, &clock, Duration::ZERO).await;
        assert_eq!((found.report.whole, store.wait().is_some()), (runs, runs));

        let mut begun = held(file);
        begun.lost = Some(running(WEEK));
        let store = Disk::new(Some(begun));
        look_once(&network, &store, &host, &clock, Duration::ZERO).await;
        let wrote = store.wrote();
        assert_eq!(wrote.contains(&Wrote::Lost(None)), runs, "{wrote:?}");
    }
}

/// The mark of a list that lost a server does not run out while the parent does not say which
/// servers it names.
/// Break: count the time of the mark at each look.
#[tokio::test]
async fn the_mark_of_a_lost_server_waits_for_the_parent() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    for what in ["unknown", "part", "fails"] {
        let mut network = Net::new(&file, &[(1, Shows::Keys)]);
        match what {
            "unknown" => network.parent.lock().unwrap()[0].delegated = Delegated::Unknown,
            "part" => Arc::get_mut(&mut network).unwrap().parent_delivery = Delivery::Part,
            _ => network.parent_fails.store(true, Ordering::SeqCst),
        }
        let mut begun = held(copy(&file));
        begun.lost = Some(running(WEEK));
        let store = Disk::new(Some(begun));

        look_once(&network, &store, &host, &clock, Duration::ZERO).await;
        let wrote = store.wrote();
        assert!(!wrote.contains(&Wrote::Lost(None)), "{what}: {wrote:?}");
    }
}

/// A look that asks an address which did not confirm at the look before counts no time since then:
/// an address that the parent names now, and a NOTIFY target that a save added.
/// Break: compare nothing with the look before.
#[tokio::test]
async fn a_server_that_is_new_to_the_looks_cuts_the_time_since_the_last_one() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let hour = Duration::from_secs(60 * 60);
    for is_target in [false, true] {
        let file = csk();
        let network = Net::new(&file, &[(1, Shows::Keys)]);
        let mut begun = held(file);
        begun.waits = vec![first_wait(&begun.file, hour)];
        let store = Disk::new(Some(begun));
        look_once(&network, &store, &host, &clock, Duration::ZERO).await;

        store.age(4 * hour);
        let added = match is_target {
            true => SocketAddr::new(at(1).ip(), 5353),
            false => at(2),
        };
        network.shows.lock().unwrap().push((added, Shows::Keys));
        if is_target {
            store.held.lock().unwrap().as_mut().unwrap().targets = vec![added];
        }
        look_once(&network, &store, &host, &clock, 4 * hour).await;
        assert!(network.asked_servers.lock().unwrap().contains(&added));
        let proved = u64::try_from((2 * hour).as_millis()).unwrap();
        assert!(store.wait().unwrap().proved_ms < proved, "{is_target}");
    }
}

/// A read that failed, and a read that did not give a zone while its look ran, leave a cut that the
/// end of that look does not take away.
/// Breaks: a failed read owes nothing. The end of a look clears what a later read set.
#[tokio::test(start_paused = true)]
async fn what_a_read_owes_stands_until_a_later_look_writes_it() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let four_hours = Duration::from_secs(4 * 60 * 60);
    let hour = u64::try_from(HOUR.as_millis()).unwrap();
    for what in ["failed", "away", "panic"] {
        let file = csk();
        let network = Net::new(&file, &[(1, Shows::Keys)]);
        network.hangs.store(what == "away", Ordering::SeqCst);
        let mut begun = held(file);
        begun.waits = vec![first_wait(&begun.file, Duration::ZERO)];
        let store = Disk::new(Some(begun));
        let report = Arc::<LooksReport>::default();
        let looking = started(
            Arc::clone(&network),
            Arc::clone(&store),
            Arc::clone(&clock),
            report,
        );
        pass(&host, MINUTE).await;
        let flag = match what {
            "failed" => &store.fails,
            "away" => &store.away,
            _ => &store.read_panics,
        };
        flag.store(true, Ordering::SeqCst);
        pass(&host, TICK).await;
        network.hangs.store(false, Ordering::SeqCst);
        network.released.notify_one();
        pass(&host, MINUTE).await;
        store.age(four_hours);
        flag.store(false, Ordering::SeqCst);
        pass(&host, HOUR + TICK).await;
        assert_eq!(network.asked.load(Ordering::SeqCst), 2, "{what}");
        assert!(store.wait().unwrap().proved_ms < hour, "{what}");
        looking.stop().await;
    }
}

/// What a read set after a look began stays for a later look, also where the read came before the
/// look wrote what it owes.
/// Break: a look pays what a later read set.
#[test]
fn a_look_does_not_pay_what_a_read_set_after_it_began() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    for is_later in [true, false] {
        let mut begun = held(csk());
        begun.waits = vec![first_wait(&begun.file, HOUR)];
        let store = Disk::new(Some(begun));
        let before = store.debts.last();
        store.debts.unread(&own());
        let (writes, _written) = mpsc::channel(1);
        let zone = store.look();
        let mut rows = rows::Rows::of(&zone);
        let writer = rows::Writer {
            store: Arc::clone(&store),
            clock: Arc::clone(&clock),
            zone: Arc::new(zone),
            debts: store.debts.clone(),
            began: if is_later { before } else { store.debts.last() },
            writes,
        };
        writer.pay(&mut rows);
        assert_eq!(store.debts.is_open(&own()), is_later);
    }
}

/// The stop waits for a write that began, up to its bound, and the report says where one had not
/// ended then.
/// Breaks: the stop does not wait. It waits for ever. It does not say.
#[tokio::test(start_paused = true)]
async fn the_stop_waits_for_a_write_that_began() {
    let dir = tempfile::tempdir().unwrap();
    for ends in [true, false] {
        let host = Host::new();
        let file = csk();
        let network = Net::new(&file, &[(1, Shows::Keys)]);
        let store = Disk::new(Some(held(file)));
        let (release, barrier) = std::sync::mpsc::channel();
        *store.barrier.lock().unwrap() = Some(barrier);
        let report = Arc::<LooksReport>::default();
        let looking = started(
            network,
            Arc::clone(&store),
            host.clock(dir.path()),
            Arc::clone(&report),
        );
        while !store.at_barrier.load(Ordering::SeqCst) {
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::task::spawn_blocking(|| {}).await.unwrap();
        }
        let stopping = tokio::spawn(looking.stop());
        // A blocking task that ends before its first poll gives no other task a turn, and the clock of
        // the test must not move before the bound of the stop runs.
        for _ in 0..20 {
            tokio::task::spawn_blocking(|| {}).await.unwrap();
            tokio::task::yield_now().await;
        }
        assert!(!stopping.is_finished(), "{ends}");
        match ends {
            true => release.send(()).unwrap(),
            false => tokio::time::advance(STOP_BOUND + Duration::from_secs(1)).await,
        }
        stopping.await.unwrap();
        assert_eq!(report.load().task, SigningTask::Stopped, "{ends}");
        assert_eq!(report.load().writing, !ends, "{ends}");
        let _ = release.send(());
    }
}

/// A key that was ready for another key file is not ready for this one, so the zone is looked at
/// each hour.
/// Break: take any ready key for this one.
#[tokio::test]
async fn a_ready_key_of_another_file_leaves_the_wait_to_run() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::NoKeys)]);
    let mut begun = held(file);
    begun.ready = Some([1; 32]);
    let store = Disk::new(Some(begun));

    let found = look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    assert!(found.waits_run && store.wait().is_none());
}

/// The zones that are due come in the order of their due time, one with no look yet first.
/// Break: take the order of the read, so the last zones of a long read never get a turn.
#[tokio::test(start_paused = true)]
async fn the_zone_that_waited_longest_is_looked_at_first() {
    let held = held(csk());
    let zone = |id: &str| SignedZone {
        zone: ZoneId::new(id).unwrap(),
        ..Disk::zone(&held)
    };
    let mut memory = Memory::default();
    let now = Instant::now();
    tokio::time::advance(2 * HOUR).await;
    let file = held.file.identity();
    for (id, after) in [("later", HOUR), ("sooner", MINUTE)] {
        memory
            .due
            .insert(ZoneId::new(id).unwrap(), (file, now + after));
    }
    let found = LookRead {
        zones: vec![zone("later"), zone("sooner"), zone("new")],
        faults: Vec::new(),
        held: Vec::new(),
    };
    let mut watch = Watch::new(Arc::default());
    let due = memory.read(Ok(found), &HashSet::new(), &mut watch);
    let order: Vec<&str> = due.iter().map(|zone| zone.zone.as_str()).collect();
    assert_eq!(order, ["new", "sooner", "later"]);
}

/// A server of the history that is silent, or that shows an old copy, does not hold the history back:
/// its row goes after 7 days of looks, and then the wait for the first DS can end. The same holds for
/// the mark of a list that lost a server.
/// Break: a server that did not confirm cuts the history too.
#[tokio::test]
async fn a_removed_server_leaves_the_list_and_the_wait_ends() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let day = Duration::from_secs(24 * 60 * 60);
    for (old, has_mark) in [(false, false), (true, false), (false, true), (true, true)] {
        let file = csk();
        let mut shows = vec![(1, Shows::Keys)];
        if old {
            shows.push((9, Shows::NoKeys));
        }
        let network = Net::new(&file, &shows);
        // The parent names the first server alone.
        *network.names_at.lock().unwrap() = Some(vec![ip(1)]);
        let mut begun = held(copy(&file));
        begun.servers = vec![SigningServer {
            apex: b"\x07example\x04test\x00".to_vec(),
            server: at(9),
            wait: running(Duration::ZERO),
        }];
        begun.lost = has_mark.then(|| running(Duration::ZERO));
        let store = Disk::new(Some(begun));

        // On a host that has run for less than a day, a look counts less, so more of them run.
        let mut looks = 0;
        while store.look().ready.is_none() && looks < 2_000 {
            look_once(&network, &store, &host, &clock, day).await;
            store.age(day);
            looks += 1;
        }
        let held = store.look();
        assert!(held.ready.is_some(), "{old} {has_mark}");
        assert!(
            held.servers.is_empty() && held.lost.is_none(),
            "{old} {has_mark}"
        );
    }
}

/// A server of the history that is silent is left out, and confirms nothing. When it answers again,
/// the time since the last look does not count.
/// Break: remember each listed address as one that confirmed.
#[tokio::test]
async fn a_server_that_was_left_out_cuts_the_time_when_it_comes_back() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let hour = Duration::from_secs(60 * 60);
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys), (9, Shows::Silent)]);
    *network.names_at.lock().unwrap() = Some(vec![ip(1)]);
    let mut begun = held(file);
    begun.waits = vec![first_wait(&begun.file, hour)];
    begun.servers = vec![SigningServer {
        apex: b"\x07example\x04test\x00".to_vec(),
        server: at(9),
        wait: running(Duration::ZERO),
    }];
    let store = Disk::new(Some(begun));
    look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    assert!(!store.confirmed.lock().unwrap().contains(&at(9)));

    store.age(4 * hour);
    network.shows.lock().unwrap()[1].1 = Shows::Keys;
    look_once(&network, &store, &host, &clock, 4 * hour).await;
    let proved = u64::try_from((2 * hour).as_millis()).unwrap();
    assert!(store.wait().unwrap().proved_ms < proved);
}

/// Where the write that takes the key back did not end, a server that gives no reply confirms
/// nothing.
/// Break: a server confirms where the judgment does not name it, also while it takes the key back.
#[tokio::test]
async fn a_silent_server_confirms_nothing_while_the_key_is_taken_back() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::NoKeys), (2, Shows::Silent)]);
    let mut ended = held(file);
    ended.ready = Some(first_ds_key(&ended.file).unwrap());
    let store = Disk::new(Some(ended));
    *store.refuses.lock().unwrap() = Refuses::All;
    look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    assert!(!store.confirmed.lock().unwrap().contains(&at(2)));
}

/// The mark of an old key set is said before the write of it has a thread.
/// Break: say it in the write alone.
#[test]
fn a_mark_is_said_before_its_write_has_a_thread() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::new();
        let clock = host.clock(dir.path());
        let file = rolling();
        let network = Net::new(&file, &[(1, Shows::NoKeys)]);
        let mut begun = held(file);
        begun.ready = Some(first_ds_key(&begun.file).unwrap());
        begun.waits = vec![first_wait(&begun.file, Duration::from_secs(3_600))];
        let store = Disk::new(Some(begun));
        let (release, hold) = std::sync::mpsc::channel();
        *store.holds_the_worker.lock().unwrap() = Some(hold);

        let looking = look_once(&network, &store, &host, &clock, Duration::ZERO);
        let checking = async {
            let is_said = |one: &Wrote| *one == Wrote::Coming(WaitKind::Dnskey);
            let limit = std::time::Instant::now() + Duration::from_secs(60);
            while !store.wrote().iter().any(is_said) {
                assert!(std::time::Instant::now() < limit, "no mark was said");
                tokio::task::yield_now().await;
            }
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
            let wrote = store.wrote();
            assert!(!wrote.contains(&Wrote::Saw(WaitKind::Dnskey)), "{wrote:?}");
            release.send(()).unwrap();
        };
        tokio::join!(looking, checking);
        assert!(store.wrote().contains(&Wrote::Saw(WaitKind::Dnskey)));
    });
}

/// The stop does not wait for a read of the zones.
/// Break: read inline, so the task hears no stop while the read runs.
#[tokio::test(start_paused = true)]
async fn the_stop_does_not_wait_for_a_read() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    let store = Disk::new(Some(held(file)));
    let (release, barrier) = std::sync::mpsc::channel();
    *store.read_barrier.lock().unwrap() = Some(barrier);
    let report = Arc::<LooksReport>::default();
    let looking = started(
        network,
        Arc::clone(&store),
        host.clock(dir.path()),
        Arc::clone(&report),
    );
    while !store.at_barrier.load(Ordering::SeqCst) {
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
    }
    looking.stop().await;
    assert_eq!(report.load().task, SigningTask::Stopped);
    assert!(!store.barrier_timed_out.load(Ordering::SeqCst));
    release.send(()).unwrap();
}

/// A server that is one version behind the zone, and not behind the wait, confirms the wait, so the
/// wait goes on.
/// Break: ask each server for the newest serial of the zone.
#[tokio::test]
async fn a_server_behind_the_zone_and_not_behind_the_wait_confirms() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let hour = Duration::from_secs(60 * 60);
    for (file, is_rolling) in [(csk(), false), (rolling(), true)] {
        let network = Net::new(&file, &[(1, Shows::Behind(SERIAL - 1))]);
        let mut begun = held(file);
        let row = first_wait(&begun.file, hour);
        begun.waits = vec![SigningWait {
            serial: Some(SERIAL - 2),
            boot_id: [7; 16],
            boot_ms: 1,
            ..row
        }];
        let store = Disk::new(Some(begun));
        *store.confirmed.lock().unwrap() = [at(1)].into();

        look_once(&network, &store, &host, &clock, Duration::ZERO).await;
        assert!(store.confirmed.lock().unwrap().contains(&at(1)));
        // The wait of a change of the zone signing key is not run here, so its row keeps its boot.
        if is_rolling {
            assert_eq!(store.wait().unwrap().boot_id, [7; 16]);
            continue;
        }
        let before = store.wait().unwrap().proved_ms;
        store.age(4 * hour);
        look_once(&network, &store, &host, &clock, 4 * hour).await;
        assert!(store.wait().unwrap().proved_ms > before);
    }
}

/// The wait before the zone can go unsigned that the store holds.
fn gone_wait(store: &Disk) -> Option<SigningWait> {
    let held = store.held.lock().unwrap();
    let mut waits = held.as_ref().unwrap().waits.iter();
    waits.find(|wait| wait.kind == WaitKind::Unsigned).cloned()
}

fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap()
}

/// Where each server of the parent says that no DS record is there, the first look begins the wait
/// before the zone can go unsigned. It is 10 days long where this server never saw the TTL of a DS
/// record of the zone, and its row stays when it is whole. A name that the root denies, such as
/// `corp.lan`, gets the same answer.
/// Breaks: the wait begins with time behind it, is 7 days long, or goes when it is whole.
#[tokio::test]
async fn the_looks_run_the_wait_before_a_zone_goes_unsigned() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let identity = *file.identity().octets();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    let store = Disk::new(Some(held(file)));
    let day = Duration::from_secs(24 * 60 * 60);
    let hour = Duration::from_secs(60 * 60);

    look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    let wait = gone_wait(&store).unwrap();
    assert_eq!((wait.proved_ms, wait.needed_ms), (0, millis(10 * day)));
    assert_eq!((wait.serial, wait.goal), (None, 0));
    assert_eq!(wait.key_identity, Some(identity));

    store.age(hour);
    look_once(&network, &store, &host, &clock, hour).await;
    let counted = gone_wait(&store).unwrap().proved_ms;
    assert!(counted > 0 && counted < millis(2 * hour), "{counted}");

    store.prove(10 * day);
    look_once(&network, &store, &host, &clock, hour).await;
    let wait = gone_wait(&store).unwrap();
    assert!(wait.proved_ms >= wait.needed_ms && wait.boot_id != [0; 16]);
}

/// A server of the parent that says nothing keeps the time of the wait and counts none, and no
/// silence begins one. A DS record, also one that a referral alone shows or a set too large to
/// judge, starts the wait again, and the mark is said before the write.
/// Breaks: silence counts, or begins a wait. A DS record keeps the time. The referral is not read.
/// The row is written with no mark.
#[tokio::test]
async fn silence_keeps_the_wait_and_a_ds_record_starts_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    let store = Disk::new(Some(held(file)));
    let hour = Duration::from_secs(60 * 60);
    let days = |count: u64| Duration::from_secs(count * 24 * 60 * 60);
    let answers = |ds: DsAnswer, referred: Option<DsAnswer>| {
        let mut parent = network.parent.lock().unwrap();
        (parent[0].ds, parent[0].referred) = (ds, referred);
    };

    answers(DsAnswer::Silent, None);
    look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    assert_eq!(gone_wait(&store), None);

    for (ds, referred) in [
        (DsAnswer::TooMany, None),
        (DsAnswer::Absent, Some(DsAnswer::TooMany)),
    ] {
        answers(DsAnswer::Absent, None);
        look_once(&network, &store, &host, &clock, hour).await;
        store.prove(days(3));
        answers(DsAnswer::Silent, None);
        look_once(&network, &store, &host, &clock, hour).await;
        let wait = gone_wait(&store).unwrap();
        assert_eq!((wait.proved_ms, wait.boot_id), (millis(days(3)), [0; 16]));

        let before = store.wrote().len();
        answers(ds, referred);
        look_once(&network, &store, &host, &clock, hour).await;
        let wait = gone_wait(&store).unwrap();
        assert_eq!((wait.proved_ms, wait.boot_id), (0, [0; 16]));
        let wrote = store.wrote().split_off(before);
        let kind = WaitKind::Unsigned;
        let saw = wrote.iter().position(|one| *one == Wrote::Saw(kind));
        let put = wrote.iter().position(|one| {
            matches!(one, Wrote::Put { wait, .. } if wait.kind == kind && wait.proved_ms == 0)
        });
        assert!(saw.is_some() && saw < put, "{wrote:?}");
    }
}

/// The wait is as long as a resolver can keep the DS record: a TTL that was seen and 3 days, and
/// never less than 7 days. A DS record that shows again with a larger TTL makes a running wait
/// longer.
/// Breaks: the TTL is not read. A restart keeps the old length.
#[tokio::test]
async fn a_large_ds_ttl_makes_the_wait_longer() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    let store = Disk::new(Some(held(file)));
    let day = 24 * 60 * 60;
    let days = |count: u32| millis(Duration::from_secs(u64::from(count * day)));

    look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    assert_eq!(gone_wait(&store).unwrap().needed_ms, days(10));
    {
        let mut parent = network.parent.lock().unwrap();
        parent[0].ds = DsAnswer::TooMany;
        parent[0].ttl.largest = dns_proto::Ttl::new(30 * day);
    }
    look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    assert_eq!(gone_wait(&store).unwrap().needed_ms, days(33));
}

/// A DS set whose TTL was not read once keeps the long wait, also beside a TTL that was read.
/// Break: the stored mark is not read.
#[tokio::test]
async fn a_ds_ttl_that_was_not_read_keeps_the_long_wait() {
    let day = 24 * 60 * 60;
    for (is_unknown, needs) in [(false, 7), (true, 10)] {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::new();
        let clock = host.clock(dir.path());
        let file = csk();
        let network = Net::new(&file, &[(1, Shows::Keys)]);
        let mut stored = held(file);
        stored.ds_ttl = DsTtlSeen {
            largest: Some(day),
            is_unknown,
        };
        let store = Disk::new(Some(stored));

        look_once(&network, &store, &host, &clock, Duration::ZERO).await;
        let needed = millis(Duration::from_secs(u64::from(needs * day)));
        assert_eq!(gone_wait(&store).unwrap().needed_ms, needed, "{is_unknown}");
    }
}

/// The next look comes at the short interval while the wait before an end of signing runs, also
/// where one server of the parent already shows no DS record and another still shows one, and in the
/// look that takes the time away. A whole wait, and a DS record that stays, ask for no look.
/// Breaks: the wait asks for no look. A whole wait asks for one. A change at the parent asks for
/// none.
#[tokio::test]
async fn a_running_wait_before_unsigned_keeps_the_looks_soon() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    let mut settled = held(file);
    settled.ready = Some(first_ds_key(&settled.file).unwrap());
    let store = Disk::new(Some(settled));
    let hour = Duration::from_secs(60 * 60);
    let answers = |ds: DsAnswer, referred: Option<DsAnswer>| {
        let mut parent = network.parent.lock().unwrap();
        (parent[0].ds, parent[0].referred) = (ds, referred);
    };
    let looks = async || {
        let found = look_once(&network, &store, &host, &clock, hour).await;
        found.waits_run
    };

    answers(DsAnswer::TooMany, None);
    assert!(!looks().await);
    // One answer of the server still shows a DS record.
    answers(DsAnswer::Absent, Some(DsAnswer::TooMany));
    assert!(looks().await);
    answers(DsAnswer::Absent, None);
    assert!(looks().await);
    store.prove(11 * 24 * hour);
    assert!(!looks().await);
    answers(DsAnswer::TooMany, None);
    assert!(looks().await);
    assert!(!looks().await);
}

/// A zone that asked for a look gets it at the next tick, before its own time. The ask stays until
/// that look ended, and the ask of a zone that is gone goes.
/// Breaks: the tick does not read the asks. The ask goes when the look begins. A gone zone keeps
/// its ask.
#[tokio::test(start_paused = true)]
async fn a_zone_that_asked_is_looked_at_at_the_next_tick() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    let mut settled = held(file);
    settled.ready = Some(first_ds_key(&settled.file).unwrap());
    let store = Disk::new(Some(settled));
    network.parent.lock().unwrap()[0].ds = DsAnswer::TooMany;
    let report = Arc::<LooksReport>::default();
    let looking = started(Arc::clone(&network), Arc::clone(&store), clock, report);

    pass(&host, MINUTE).await;
    assert_eq!(network.asked.load(Ordering::SeqCst), 1);
    pass(&host, 20 * MINUTE).await;
    assert_eq!(network.asked.load(Ordering::SeqCst), 1);

    network.hangs.store(true, Ordering::SeqCst);
    let id = ZoneId::new("own").unwrap();
    let gone = ZoneId::new("gone").unwrap();
    *store.asked.lock().unwrap() = vec![(id.clone(), 1), (gone, 2)];
    pass(&host, 11 * MINUTE).await;
    assert_eq!(network.asked.load(Ordering::SeqCst), 2);
    assert_eq!(*store.asked.lock().unwrap(), [(id, 1)]);
    network.hangs.store(false, Ordering::SeqCst);
    network.released.notify_one();
    pass(&host, MINUTE).await;
    assert!(store.asked.lock().unwrap().is_empty());
    pass(&host, 20 * MINUTE).await;
    assert_eq!(network.asked.load(Ordering::SeqCst), 2);
    looking.stop().await;
}

/// A server of the zone that never confirms holds back the waits for a step. The wait before the zone
/// can go unsigned is about the parent alone, and counts on.
/// Break: a silent server of the zone cuts each wait.
#[tokio::test]
async fn a_silent_server_of_the_zone_does_not_stop_the_wait_for_the_ds() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys), (2, Shows::Silent)]);
    let store = Disk::new(Some(held(file)));
    let hour = Duration::from_secs(60 * 60);

    // The waits count by the clock of the boot, which no test moves, so each last look is moved.
    look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    store.age(hour);
    look_once(&network, &store, &host, &clock, hour).await;
    let first = gone_wait(&store).unwrap();
    store.age(hour);
    look_once(&network, &store, &host, &clock, hour).await;
    let second = gone_wait(&store).unwrap();
    assert!(
        first.proved_ms > 0 && second.proved_ms > first.proved_ms,
        "{first:?} {second:?}"
    );
    assert_ne!(second.boot_id, [0; 16]);
    assert_eq!(store.wait().map_or(0, |wait| wait.proved_ms), 0);
}

/// The TTL of a DS set is stored as its reply comes, also where no wait has a row yet, so a look
/// that ends before it keeps its list loses nothing. A row that starts again stores it in the same
/// write.
/// Breaks: the TTL goes with the list alone. The new start stores no TTL.
#[tokio::test]
async fn the_ttl_of_a_ds_set_is_stored_as_its_reply_comes() {
    let expected = DsTtlSeen {
        largest: Some(777),
        is_unknown: false,
    };
    for has_row in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::new();
        let clock = host.clock(dir.path());
        let file = csk();
        let network = Net::new(&file, &[(1, Shows::Keys)]);
        let store = Disk::new(Some(held(file)));
        if has_row {
            look_once(&network, &store, &host, &clock, Duration::ZERO).await;
            store.prove(Duration::from_secs(3_600));
        }
        {
            let mut parent = network.parent.lock().unwrap();
            parent[0].ds = DsAnswer::TooMany;
            parent[0].ttl = DsTtl {
                largest: dns_proto::Ttl::new(777),
                not_known: false,
            };
        }
        network.hangs_after.store(true, Ordering::SeqCst);
        let before = store.wrote().len();
        let kept = |one: &Wrote| match one {
            Wrote::Parent { ds_ttl, .. } => !has_row && *ds_ttl == expected,
            Wrote::Put {
                wait,
                replaces: true,
                ds_ttl,
            } => has_row && wait.kind == WaitKind::Unsigned && *ds_ttl == expected,
            _ => false,
        };
        let stored = async {
            let limit = std::time::Instant::now() + Duration::from_secs(60);
            while !store.wrote()[before..].iter().any(kept) {
                assert!(
                    std::time::Instant::now() < limit,
                    "{has_row}: {:?}",
                    store.wrote()
                );
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::select! {
            () = stored => {}
            _ = look_once(&network, &store, &host, &clock, Duration::ZERO) => {
                panic!("the look of the parent does not end")
            }
        }
    }
}

/// The DS mark of the wait before an end of signing is said before the write of it has a thread.
/// Break: say it in the write alone.
#[test]
fn a_ds_mark_is_said_before_its_write_has_a_thread() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::new();
        let clock = host.clock(dir.path());
        let file = csk();
        let network = Net::new(&file, &[(1, Shows::Keys)]);
        let store = Disk::new(Some(held(file)));
        look_once(&network, &store, &host, &clock, Duration::ZERO).await;
        store.prove(Duration::from_secs(3_600));
        network.parent.lock().unwrap()[0].ds = DsAnswer::TooMany;
        let (release, hold) = std::sync::mpsc::channel();
        *store.holds_the_worker.lock().unwrap() = Some(hold);

        let looking = look_once(&network, &store, &host, &clock, Duration::ZERO);
        let checking = async {
            let kind = WaitKind::Unsigned;
            let limit = std::time::Instant::now() + Duration::from_secs(60);
            while !store.wrote().contains(&Wrote::Coming(kind)) {
                assert!(std::time::Instant::now() < limit, "no mark was said");
                tokio::task::yield_now().await;
            }
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
            let wrote = store.wrote();
            assert!(!wrote.contains(&Wrote::Saw(kind)), "{wrote:?}");
            release.send(()).unwrap();
        };
        tokio::join!(looking, checking);
        assert!(store.wrote().contains(&Wrote::Saw(WaitKind::Unsigned)));
    });
}

/// A write that takes the last look of the wait before an end of signing away says so before it
/// begins, so a save that waits behind it is refused where it does not end, until a write of that row
/// ends.
/// Breaks: the word comes after the write. A failed write says nothing. A later write does not take
/// it back.
#[tokio::test]
async fn a_cut_that_is_not_written_is_said_until_a_write_ends() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    let store = Disk::new(Some(held(file)));
    let hour = Duration::from_secs(60 * 60);
    look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    assert!(store.unsure.lock().unwrap().is_empty());

    network.parent.lock().unwrap()[0].ds = DsAnswer::Silent;
    *store.refuses.lock().unwrap() = Refuses::All;
    look_once(&network, &store, &host, &clock, hour).await;
    let unsure = store.unsure.lock().unwrap().clone();
    assert!(unsure.contains(&WaitKind::Unsigned), "{unsure:?}");
    let said = store.said_first.lock().unwrap().clone();
    assert!(
        !said.is_empty() && said.iter().all(|said| *said),
        "{said:?}"
    );

    *store.refuses.lock().unwrap() = Refuses::Nothing;
    look_once(&network, &store, &host, &clock, hour).await;
    assert!(!store.unsure.lock().unwrap().contains(&WaitKind::Unsigned));
}

/// The TTL of a DS record that the earlier writes of a look could not keep is stored with the last
/// write of the wait before an end of signing.
/// Break: that write stores no TTL.
#[tokio::test]
async fn the_last_write_of_a_look_keeps_the_ttl_of_a_ds_set() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    let store = Disk::new(Some(held(file)));
    look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    {
        let mut parent = network.parent.lock().unwrap();
        parent[0].ds = DsAnswer::TooMany;
        parent[0].ttl = DsTtl {
            largest: dns_proto::Ttl::new(777),
            not_known: false,
        };
    }
    // The new start, the write of the TTL alone, and the write of the list.
    store.refuses_ttl.store(3, Ordering::SeqCst);
    look_once(&network, &store, &host, &clock, Duration::from_secs(3_600)).await;
    assert_eq!(store.refuses_ttl.load(Ordering::SeqCst), 0);
    let keeps = |one: &Wrote| {
        matches!(one, Wrote::Put { wait, ds_ttl, .. }
            if wait.kind == WaitKind::Unsigned && ds_ttl.largest == Some(777))
    };
    assert!(store.wrote().iter().any(keeps), "{:?}", store.wrote());
}

fn held_name() -> (ZoneId, Name<'static>) {
    (ZoneId::new("own").unwrap(), name("example.test"))
}

/// The signed zone of a name whose held look still runs waits for that look, not for the next read, also
/// with four other held names that wait.
/// Break: a zone whose name is busy leaves the queue.
#[tokio::test(start_paused = true)]
async fn a_signed_zone_starts_when_the_held_look_of_its_name_ends() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    network.hangs.store(true, Ordering::SeqCst);
    let store = Disk::new(Some(held(file)));
    store.held_names.lock().unwrap().push(held_name());
    for one in 0..4 {
        let zone = ZoneId::new(&format!("held{one}")).unwrap();
        let apex = name(&format!("held{one}.test"));
        store.held_names.lock().unwrap().push((zone, apex));
    }
    let report = Arc::<LooksReport>::default();
    let looking = started(Arc::clone(&network), store, clock, report);
    pass(&host, MINUTE).await;
    let of_signed = || {
        let asked = network.apexes.lock().unwrap();
        asked
            .iter()
            .filter(|one| **one == name("example.test"))
            .count()
    };
    assert_eq!(of_signed(), 1);

    network.hangs.store(false, Ordering::SeqCst);
    network.released.notify_waiters();
    pass(&host, Duration::from_secs(1)).await;
    assert_eq!(of_signed(), 2);
    looking.stop().await;
}

/// What a server of the parent answers about the DS set: the set of the first key of `file`.
fn names_key(file: &KeyFile) -> DsAnswer {
    let ds = file.keys()[0].key().ds(file.apex()).unwrap();
    DsAnswer::Names(vec![ds])
}

/// The hold of a name ends by its parent only where every server of it shows the same DS set.
/// Breaks: a server that is silent, that differs or that was not asked counts for nothing. A parent
/// with no DS ends a hold.
#[tokio::test]
async fn a_hold_ends_only_where_the_whole_parent_shows_the_same_ds_set() {
    let (file, other) = (csk(), csk());
    let same = names_key(&file);
    let cases = [
        ("same", Some(same.clone()), false, 1),
        ("one silent", Some(DsAnswer::Silent), false, 0),
        ("one with no DS", Some(DsAnswer::Absent), false, 0),
        ("one with another set", Some(names_key(&other)), false, 0),
        ("one not asked", Some(same.clone()), true, 0),
        ("no DS at all", None, false, 0),
    ];
    for (case, second, lacks, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::new();
        let clock = host.clock(dir.path());
        let network = Net::new(&file, &[(1, Shows::Keys)]);
        {
            let mut parent = network.parent.lock().unwrap();
            if let Some(second) = second {
                parent[0].ds = same.clone();
                let mut next = parent[0].clone();
                (next.address, next.ds) = (ip(101), second);
                parent.push(next);
            }
        }
        if lacks {
            network.parent_lacks.lock().unwrap().push(ParentMissing {
                server: name("ns2.example"),
                address: None,
                why: Unasked::Spent,
                is_above: false,
                has_answered: false,
            });
        }
        let store = Disk::new(None);
        let (writes, _written) = mpsc::channel(1);
        held::look(
            Arc::clone(&network),
            Arc::clone(&store),
            clock,
            held_name(),
            writes,
        )
        .await;
        let ends = store.ends.lock().unwrap().clone();
        assert_eq!(ends.len(), expected, "{case}: {ends:?}");
        assert!(
            ends.iter()
                .all(|seen| matches!(seen, ParentEvidence::Names(_))),
            "{case}"
        );
    }
}

/// The task looks at the parent of a held name soon after its start, and again an hour later.
/// Breaks: a held name gets no look, or one at each read.
#[tokio::test(start_paused = true)]
async fn a_held_name_gets_a_look_at_its_parent_each_hour() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    network.parent.lock().unwrap()[0].ds = names_key(&file);
    let store = Disk::new(None);
    store.held_names.lock().unwrap().push(held_name());
    let report = Arc::<LooksReport>::default();
    let looking = started(network, Arc::clone(&store), clock, report);
    let ends = || store.ends.lock().unwrap().len();
    pass(&host, MINUTE).await;
    assert_eq!(ends(), 1);
    pass(&host, TICK).await;
    assert_eq!(ends(), 1);
    pass(&host, HOUR).await;
    assert_eq!(ends(), 2);
    looking.stop().await;
}

/// The hold of a name ends while its parent is asked: no look of the signed zone starts beside that
/// one.
/// Break: each queue asks only its own looks.
#[tokio::test(start_paused = true)]
async fn one_look_of_a_name_runs_at_a_time_also_where_its_hold_ends() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    network.hangs.store(true, Ordering::SeqCst);
    let store = Disk::new(Some(held(file)));
    store.away.store(true, Ordering::SeqCst);
    store.held_names.lock().unwrap().push(held_name());
    let report = Arc::<LooksReport>::default();
    let looking = started(Arc::clone(&network), Arc::clone(&store), clock, report);
    pass(&host, MINUTE).await;
    assert_eq!(network.asked.load(Ordering::SeqCst), 1);

    store.held_names.lock().unwrap().clear();
    store.away.store(false, Ordering::SeqCst);
    pass(&host, TICK).await;
    assert_eq!(network.asked.load(Ordering::SeqCst), 1);

    network.hangs.store(false, Ordering::SeqCst);
    network.released.notify_waiters();
    pass(&host, TICK).await;
    assert_eq!(network.asked.load(Ordering::SeqCst), 2);
    looking.stop().await;
}

/// An end of a hold that failed is tried again after a day, not after an hour.
/// Break: the next try comes with the next look of an hour.
#[tokio::test(start_paused = true)]
async fn an_end_that_failed_is_tried_again_after_a_day() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    network.parent.lock().unwrap()[0].ds = names_key(&file);
    let store = Disk::new(None);
    store.fails_end.store(true, Ordering::SeqCst);
    store.held_names.lock().unwrap().push(held_name());
    let report = Arc::<LooksReport>::default();
    let looking = started(network, Arc::clone(&store), clock, report);
    let ends = || store.ends.lock().unwrap().len();
    pass(&host, MINUTE).await;
    assert_eq!(ends(), 1);
    pass(&host, 2 * HOUR).await;
    assert_eq!(ends(), 1);
    store.fails_end.store(false, Ordering::SeqCst);
    pass(&host, 20 * HOUR).await;
    assert_eq!(ends(), 1);
    // A short time past the day: the store of the test keeps the name, so the next look of an hour
    // would be a third end.
    pass(&host, 2 * HOUR + 10 * MINUTE).await;
    assert_eq!(ends(), 2);
    looking.stop().await;
}

/// Held names take at most three of the four looks while a signed zone waits.
/// Break: held names take each place.
#[tokio::test(start_paused = true)]
async fn held_names_leave_a_place_for_a_signed_zone() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    network.hangs.store(true, Ordering::SeqCst);
    let store = Disk::new(Some(held(file)));
    for one in 0..5 {
        let zone = ZoneId::new(&format!("held{one}")).unwrap();
        let apex = name(&format!("held{one}.test"));
        store.held_names.lock().unwrap().push((zone, apex));
    }
    let report = Arc::<LooksReport>::default();
    let looking = started(Arc::clone(&network), store, clock, report);
    pass(&host, MINUTE).await;
    let asked = network.apexes.lock().unwrap().clone();
    assert_eq!(asked.len(), 4, "{asked:?}");
    assert!(asked.contains(&name("example.test")), "{asked:?}");
    looking.stop().await;
}

/// The held names that are due go by how long they waited, one with no look yet first.
/// Break: they go in the order of the read.
#[tokio::test(start_paused = true)]
async fn the_held_name_that_waited_longest_goes_first() {
    let of = |id: &str| (ZoneId::new(id).unwrap(), name(&format!("{id}.test")));
    let mut memory = Memory::default();
    let now = Instant::now();
    for (id, after) in [("later", HOUR), ("sooner", MINUTE)] {
        memory.held.insert(of(id).0, now + after);
    }
    tokio::time::advance(2 * HOUR).await;
    let found = [of("later"), of("sooner"), of("new")];
    let due = memory.held(&found, &HashSet::new());
    let order: Vec<&str> = due.iter().map(|(zone, _)| zone.as_str()).collect();
    assert_eq!(order, ["new", "sooner", "later"]);
}

/// The report of a look says what the parent showed of the key file: nothing, and then its record.
/// Break: the report does not take what the look read.
#[tokio::test]
async fn a_look_reports_what_the_parent_showed() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let own = file.keys()[0].key();
    let record = own.ds(file.apex()).unwrap();
    let tag = own.dnskey().key_tag();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    let store = Disk::new(Some(held(file)));

    let found = look_once(&network, &store, &host, &clock, Duration::ZERO).await;
    assert_eq!(found.report.parent, ParentShowed::None);
    network.parent.lock().unwrap()[0].ds = DsAnswer::Names(vec![record]);
    let found = look_once(&network, &store, &host, &clock, Duration::from_secs(60)).await;
    assert_eq!(found.report.parent, ParentShowed::ThisKey(vec![tag]));
}
