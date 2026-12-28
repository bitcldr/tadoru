//! The refresh task with a local root against a source on loopback, through the applier of a
//! started server, under a paused clock: the following, the sync of the state, and each write of
//! the slot of the walk, which [`Hooks::slot_writes`] records in its order. Each wait is on an
//! event, with a bound in real time and in virtual time.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};
use tadoru_core::UnixSeconds;

use config::{ConfigManager, Payload};
use dns_proto::{RData, Record, RecordType};
use resolver::local_root::{Origin, Revised, Stale, Unused, Validating};
use resolver::{LocalRoot, SerialTime};
use settings::{Live, local_root_state::RootUse};
use tadoru_core::ClockGate;
use zone::ZoneId;
use zone::copy::{CopyState, CopyTries};

use super::source::{Fault, Scratch, Source};
use crate::secondary::root::follow::{Path, SlotWrite};
use crate::secondary::{Asks, Hooks, Places, Shared, Stop, Wall, run};

mod observed;

/// The time of the commands that make the local root.
const NOW: i64 = 1_791_374_400;

fn wall_start() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(NOW).unwrap() + 3600)
}

fn id(text: &str) -> ZoneId {
    ZoneId::new(text).unwrap()
}

fn command(name: &str, payload: Payload) -> config::Command {
    config::Command {
        id: config::CommandId::new(name).unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    }
}

fn roots(dir: &tempfile::TempDir) -> config::Roots {
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    }
}

/// The path of the `zone.toml` of the zone `at`.
fn meta(at: &str) -> PathBuf {
    PathBuf::from(format!("zones/{at}/zone.toml"))
}

/// The `zone.toml` of a local root that copies from `sources`, with `more` after it.
fn root_toml(sources: &[&Source], more: &str) -> String {
    let list: Vec<String> = sources
        .iter()
        .map(|source| format!("\"{}\"", source.address))
        .collect();
    format!(
        "name = \".\"\nkind = \"local_root\"\nprimaries = [{}]\n{more}",
        list.join(", ")
    )
}

/// The records of `zone` as an answer that holds the whole zone: its SOA first and last.
fn whole(zone: &[Record<'static>]) -> Vec<Record<'static>> {
    let soa = zone
        .iter()
        .find(|record| matches!(record.rdata, RData::Soa(_)))
        .cloned()
        .unwrap();
    let mut answer = vec![soa.clone()];
    answer.extend(
        zone.iter()
            .filter(|record| !matches!(record.rdata, RData::Soa(_)))
            .cloned(),
    );
    answer.push(soa);
    answer
}

/// A clock gate that trusts the paused wall.
fn trusted() -> Arc<ClockGate> {
    let gate = ClockGate::new(
        wall_start() - Duration::from_secs(86_400),
        std::time::Instant::now(),
        Duration::ZERO,
    );
    gate.witness();
    Arc::new(gate)
}

/// A started server whose revision holds a local root, the refresh task with the slot of the
/// walk, and the scratch root that the sources serve.
struct Rooted {
    dir: Option<tempfile::TempDir>,
    manager: Arc<ConfigManager>,
    live: Arc<Live>,
    shared: Arc<Shared>,
    slot: Arc<LocalRoot>,
    tries: Arc<arc_swap::ArcSwap<CopyTries>>,
    ended: Arc<AtomicUsize>,
    asks: tokio::sync::mpsc::Sender<zone::RefreshAsk>,
    scratch: Scratch,
    /// The time of the next command.
    clock: AtomicUsize,
}

/// A server whose first revision holds the local root `root` with `text` as its `zone.toml`, and
/// `server.toml` as `server`, started with its witness, and the refresh task with a new slot.
fn rooted_at(root: &str, text: &str, server: &str) -> Rooted {
    rooted_gated(root, text, server, trusted())
}

/// The same, with `gate` as the clock gate of the task.
fn rooted_gated(root: &str, text: &str, server: &str, gate: Arc<ClockGate>) -> Rooted {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots(&dir);
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let writer = ConfigManager::open(&roots).unwrap();
    let files = vec![
        Payload::CreateFile {
            path: meta(root),
            content: text.to_owned(),
        },
        Payload::ReplaceFile {
            path: PathBuf::from("server.toml"),
            content: server.to_owned(),
        },
    ];
    writer
        .submit(
            command("local-root", Payload::Batch(files)),
            UnixSeconds::new(NOW),
        )
        .unwrap();
    drop(writer);
    boot_gated(
        dir,
        Scratch::new(wall_start()),
        LocalRoot::new(),
        (NOW + 10, gate),
        |_| {},
    )
}

/// The local root `root` from `sources`, on a server that walks from the root and validates.
fn rooted(sources: &[&Source]) -> Rooted {
    rooted_at(
        "root",
        &root_toml(sources, ""),
        "resolution = \"recurse\"\n",
    )
}

/// A start over `dir` at `now`, as the binary starts, and the refresh task with `slot`, which
/// `before` sets the hooks of first.
fn boot(
    dir: tempfile::TempDir,
    scratch: Scratch,
    slot: Arc<LocalRoot>,
    now: i64,
    before: impl FnOnce(&Hooks),
) -> Rooted {
    boot_gated(dir, scratch, slot, (now, trusted()), before)
}

/// The same, with `gate` as the clock gate of the task.
fn boot_gated(
    dir: tempfile::TempDir,
    scratch: Scratch,
    slot: Arc<LocalRoot>,
    (now, gate): (i64, Arc<ClockGate>),
    before: impl FnOnce(&Hooks),
) -> Rooted {
    let roots = roots(&dir);
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    manager
        .witness()
        .open_witness(UnixSeconds::new(now))
        .unwrap();
    manager.recover(UnixSeconds::new(now)).unwrap();
    let running = manager.verified_current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    let manager = Arc::new(manager);
    let shared = Shared {
        parents: None,
        manager: Arc::downgrade(&manager),
        state_root: dir.path().join("state"),
        places: Places::default(),
        wall: Wall {
            paused: Some((wall_start(), tokio::time::Instant::now())),
        },
        incarnations: std::sync::Mutex::default(),
        stop: Stop::default(),
        hooks: Hooks::default(),
    };
    before(&shared.hooks);
    let shared = Arc::new(shared);
    let tries = Arc::<arc_swap::ArcSwap<CopyTries>>::default();
    let (asks, asking) = tokio::sync::mpsc::channel(crate::learned::ASKS);
    let ended = run(
        &live,
        Arc::clone(&shared),
        Asks::new(asking, Arc::clone(&tries), zone::REFRESH_FLOOR).with_local_root(
            Arc::clone(&slot),
            scratch.anchors(),
            gate,
        ),
        |_| resolver::UpstreamClient::new(),
    );
    Rooted {
        dir: Some(dir),
        manager,
        live,
        shared,
        slot,
        tries,
        ended,
        asks,
        scratch,
        clock: AtomicUsize::new(usize::try_from(now - NOW + 90).unwrap()),
    }
}

impl Rooted {
    /// A stop of this server and a start over its directory with the same slot, as a restart of
    /// the process that keeps nothing in memory but the slot of a new process: a new slot.
    async fn restarted(mut self, before: impl FnOnce(&Hooks)) -> Self {
        let dir = self.dir.take().unwrap();
        let Self {
            manager,
            live,
            shared,
            scratch,
            ..
        } = self;
        let weak = Arc::downgrade(&manager);
        drop((manager, live, shared));
        let end = std::time::Instant::now() + Duration::from_secs(20);
        while weak.strong_count() > 0 {
            assert!(
                std::time::Instant::now() < end,
                "the manager outlives the stop"
            );
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
        boot(dir, scratch, LocalRoot::new(), NOW + 100_000, before)
    }

    /// A revision of `payload`, as an edit of the configuration root makes it, which the check of
    /// a hand edit would refuse for the `zone.toml` of a local root.
    fn revise(&self, name: &str, payload: Payload) {
        config::uncheck_hand_edits_for_tests();
        let at = NOW + i64::try_from(self.clock.fetch_add(10, Ordering::SeqCst)).unwrap();
        self.manager
            .submit(command(name, payload), UnixSeconds::new(at))
            .unwrap();
    }

    /// A revision of `server.toml` to `text`.
    fn serve(&self, name: &str, text: &str) {
        self.revise(
            name,
            Payload::ReplaceFile {
                path: PathBuf::from("server.toml"),
                content: text.to_owned(),
            },
        );
    }

    fn ended(&self) -> usize {
        self.ended.load(Ordering::SeqCst)
    }

    fn writes(&self) -> Vec<SlotWrite> {
        self.shared.hooks.slot_writes.lock().unwrap().clone()
    }

    /// The deletions that reached the files at `at`.
    fn removed(&self, at: &str) -> usize {
        let at = id(at);
        let removed = self.shared.hooks.removed.lock().unwrap();
        removed.iter().filter(|removed| **removed == at).count()
    }

    /// The serial of the copy in force, with the anchors of the scratch root and a checked clock,
    /// or why none is.
    fn in_force(&self) -> Result<u32, Unused> {
        let now = self.shared.wall.now();
        let seconds = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let anchors = self.scratch.anchors().load();
        let validating = Validating {
            anchors: &anchors,
            wall: resolver::Wall::Checked(SerialTime::from_unix(seconds)),
        };
        self.slot
            .in_force(now, Some(validating))
            .map(|installed| installed.index().serial().value())
    }

    /// The state that the report gives the local root at `root`.
    fn state(&self, root: &str) -> CopyState {
        self.tries.load().state_of(&id(root))
    }

    /// The serial of the copy of the book.
    fn book(&self) -> Option<u32> {
        self.live
            .local_root()
            .copy()
            .map(|held| held.serial().value())
    }

    /// Wait for `done`, with the clock running, at most 20 seconds of real time and 10 minutes of
    /// virtual time.
    async fn until(&self, what: &str, done: impl Fn(&Self) -> bool) {
        let real = std::time::Instant::now() + Duration::from_secs(20);
        let virtual_end = tokio::time::Instant::now() + Duration::from_secs(600);
        while !done(self) {
            assert!(
                std::time::Instant::now() < real && tokio::time::Instant::now() < virtual_end,
                "waited for {what}: {:?} {:?}",
                self.writes(),
                self.tries.load()
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Wait for the try `count` to end.
    async fn tries_end(&self, count: usize) {
        self.until(&format!("try {count}"), |rooted| rooted.ended() >= count)
            .await;
    }

    /// A withdraw of the copy in force, as the walk makes one where a set that the root signed
    /// fails from it.
    fn withdrawn_by_the_walk(&self) {
        let now = self.shared.wall.now();
        let seconds = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let anchors = self.scratch.anchors().load();
        let validating = Validating {
            anchors: &anchors,
            wall: resolver::Wall::Checked(SerialTime::from_unix(seconds)),
        };
        let copy = self.slot.in_force(now, Some(validating)).unwrap();
        let walk = resolver::Iteration::new(
            resolver::UpstreamClient::new(),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits::default(),
        )
        .with_local_root(Arc::clone(&self.slot));
        let failure = resolver::CopyFailure {
            owner: dns_proto::Name::root(),
            rtype: RecordType::DNSKEY,
            fault: tadoru_core::Fault::Signature,
            copy,
        };
        walk.withdraw_copy(
            &failure,
            tadoru_core::Validation::Bogus(tadoru_core::Fault::Signature),
        );
        assert_eq!(self.in_force(), Err(Unused::Withdrawn));
    }
}

/// Wait for `done` with the clock stopped, through the yields of the runtime alone, at most 20
/// seconds of real time: a load or an index job that waits on a hook stops the clock, so a sleep
/// would never end.
async fn until_stopped(what: &str, done: impl Fn() -> bool) {
    let end = std::time::Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(std::time::Instant::now() < end, "waited for {what}");
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Whether `write` installs from `origin` on `path`, and went in.
fn installed(write: &SlotWrite, path: Path, origin: Origin) -> bool {
    matches!(write, SlotWrite::Install { path: at, origin: from, refused: None, .. } if *at == path && *from == origin)
}

/// Whether `write` withdraws for `reason`.
fn withdrew(write: &SlotWrite, reason: Revised) -> bool {
    matches!(write, SlotWrite::Withdraw { reason: why, .. } if *why == reason)
}

/// A root at 10 that loaded from one source and is in force, its queries forgotten.
async fn in_force_at_10() -> (Source, Rooted) {
    let source = Source::new().await;
    let rooted = rooted(&[&source]);
    source.serve(rooted.scratch.zone(10, Fault::None), None);
    rooted.tries_end(1).await;
    assert_eq!(rooted.in_force(), Ok(10), "{:?}", rooted.writes());
    source.forget();
    (source, rooted)
}

/// The first try of a new local root loads the copy, and its join installs it as a load, in force
/// at the serial of the load. The report says `fresh`. Break: no install at the join.
#[tokio::test(start_paused = true)]
async fn a_root_loads_and_is_installed() {
    let (source, rooted) = in_force_at_10().await;
    let writes = rooted.writes();
    assert_eq!(writes.len(), 1, "{writes:?}");
    assert!(installed(&writes[0], Path::Try, Origin::Load), "{writes:?}");
    assert_eq!(rooted.book(), Some(10));
    assert_eq!(rooted.state("root"), CopyState::Fresh);
    drop(source);
}

/// The refresh timer of the SOA alone brings a new serial: the source moves to 11, and nothing
/// asks, no NOTIFY, no revision and no ask of the API. No query goes out before the refresh of
/// 1800 seconds. After it, one try asks the SOA, takes the zone and installs it as a load. Break:
/// a refresh that counts from now and not from the last load, so it never comes.
#[tokio::test(start_paused = true)]
async fn the_refresh_of_the_soa_alone_brings_a_new_serial() {
    let (source, rooted) = in_force_at_10().await;
    source.serve(rooted.scratch.zone(11, Fault::None), None);
    tokio::time::sleep(Duration::from_secs(1700)).await;
    assert_eq!(rooted.ended(), 1);
    assert_eq!(source.asked(), Vec::new());
    assert_eq!(rooted.in_force(), Ok(10));

    rooted.tries_end(2).await;
    let asked = source.asked();
    assert_eq!(asked.first(), Some(&("udp", RecordType::SOA)), "{asked:?}");
    let writes = rooted.writes();
    assert_eq!(writes.len(), 2, "{writes:?}");
    assert!(installed(&writes[1], Path::Try, Origin::Load), "{writes:?}");
    assert_eq!(rooted.in_force(), Ok(11));
    assert_eq!(rooted.book(), Some(11));
    assert_eq!(rooted.state("root"), CopyState::Fresh);
}

/// A revision that turns the zone off lands between `load_root` and the end of the try, while the
/// turns skip their sync, so the join is the only sync. The join withdraws for the revision, and
/// makes no install, because the state no longer makes the local root usable. Break: the gate of
/// the state taken off the install, which then shows a refused install.
// The hook holds the task on its blocking thread, which the waits of the test let run.
#[allow(clippy::await_holding_lock)]
#[tokio::test(start_paused = true)]
async fn a_revision_between_the_load_and_the_join_withdraws_and_installs_nothing() {
    let source = Source::new().await;
    let rooted = rooted(&[&source]);
    source.serve(rooted.scratch.zone(10, Fault::None), None);
    let held = rooted.shared.hooks.after_load.lock().unwrap();
    until_stopped("the load", || {
        rooted.shared.hooks.answered.load(Ordering::SeqCst) == 1
    })
    .await;
    rooted
        .shared
        .hooks
        .skip_root_sync
        .store(true, Ordering::SeqCst);
    rooted.revise(
        "off",
        Payload::ReplaceFile {
            path: meta("root"),
            content: root_toml(&[&source], "enabled = false\n"),
        },
    );
    assert_eq!(rooted.live.local_root().usage(), RootUse::Off);
    drop(held);
    rooted.tries_end(1).await;
    let writes = rooted.writes();
    assert_eq!(writes.len(), 1, "{writes:?}");
    assert!(
        matches!(
            &writes[0],
            SlotWrite::Withdraw {
                path: Path::Try,
                reason: Revised::Off,
                ..
            }
        ),
        "{writes:?}"
    );
    assert_eq!(rooted.in_force(), Err(Unused::Off));
}

/// The slot refuses an install that comes behind a generation that it saw, at the boundary of the
/// slot. While the try is held after its load, a revision adds a source, which moves the
/// generation and keeps the local root usable, and a withdraw at that generation lands in the
/// slot. The join installs at the generation of the load, which the slot refuses as behind.
/// Break: the generation of the load read from the state at the join, which the slot refuses as
/// revised.
// The hook holds the task on its blocking thread, which the waits of the test let run.
#[allow(clippy::await_holding_lock)]
#[tokio::test(start_paused = true)]
async fn an_install_behind_the_slot_is_refused_as_behind() {
    let source = Source::new().await;
    let second = Source::new().await;
    let rooted = rooted(&[&source]);
    source.serve(rooted.scratch.zone(10, Fault::None), None);
    let held = rooted.shared.hooks.after_load.lock().unwrap();
    until_stopped("the load", || {
        rooted.shared.hooks.answered.load(Ordering::SeqCst) == 1
    })
    .await;
    let loaded = rooted.live.local_root().generation().value();
    rooted.revise(
        "sources",
        Payload::ReplaceFile {
            path: meta("root"),
            content: root_toml(&[&source, &second], ""),
        },
    );
    let state = rooted.live.local_root();
    assert_eq!(state.usage(), RootUse::Usable);
    let generation = state.generation().value();
    assert!(generation > loaded, "{generation} {loaded}");
    rooted
        .slot
        .withdraw_for(resolver::CopyGeneration::new(generation), Revised::Off);
    drop(held);
    rooted.tries_end(1).await;
    let writes = rooted.writes();
    assert!(
        matches!(
            writes.last(),
            Some(SlotWrite::Install {
                path: Path::Try,
                refused: Some(Stale::Behind { .. }),
                ..
            })
        ),
        "{writes:?}"
    );
}

/// An index job of the copy of the book is held while a revision turns the zone off and the next
/// deletes it, and the turns skip their sync until the job joined. So the join of the job is the
/// sync: it withdraws the copy as deleted, and installs nothing. Break: no gate at the join of the
/// job, which an install in the job, before the sync, also skips.
// The hook holds the task on its blocking thread, which the waits of the test let run.
#[allow(clippy::await_holding_lock)]
#[tokio::test(start_paused = true)]
async fn a_held_index_job_installs_nothing_after_an_off_and_a_delete() {
    let (source, rooted) = in_force_at_10().await;
    rooted.serve("forward", "resolution = \"forward\"\n");
    rooted
        .until("the withdraw", |rooted| {
            rooted.in_force() == Err(Unused::Forwarding)
        })
        .await;
    let held = rooted.shared.hooks.before_index.lock().unwrap();
    rooted.serve("recurse", "resolution = \"recurse\"\n");
    until_stopped("the index job", || {
        rooted.shared.hooks.indexes.load(Ordering::SeqCst) == 1
    })
    .await;
    rooted
        .shared
        .hooks
        .skip_root_sync
        .store(true, Ordering::SeqCst);
    rooted.revise(
        "off",
        Payload::ReplaceFile {
            path: meta("root"),
            content: root_toml(&[&source], "enabled = false\n"),
        },
    );
    rooted.revise("delete", Payload::DeleteFile { path: meta("root") });
    drop(held);
    rooted
        .until("the join of the index job", |rooted| {
            rooted.shared.hooks.index_joins.load(Ordering::SeqCst) == 1
        })
        .await;
    rooted
        .shared
        .hooks
        .skip_root_sync
        .store(false, Ordering::SeqCst);
    // On a slow host the try of the last revision can join before the index job. It withdraws the
    // copy then, and the job must still install nothing.
    let writes = rooted.writes();
    assert!(
        writes.iter().any(|write| matches!(
            write,
            SlotWrite::Withdraw {
                path: Path::Index | Path::Try,
                reason: Revised::Deleted,
                ..
            }
        )),
        "{writes:?}"
    );
    assert!(
        !writes.iter().any(|write| matches!(
            write,
            SlotWrite::Install {
                path: Path::Index,
                ..
            }
        )),
        "{writes:?}"
    );
    assert_eq!(rooted.in_force(), Err(Unused::Unloaded));
}

/// Idle and back. A revision to `forward` withdraws the copy as `forwarding`, no query goes to the
/// source, and the book keeps the copy. Back to `recurse`, the copy of the book is in force at
/// once from the book, with no transfer, and the check at the equal serial keeps it in force.
/// Breaks: no withdraw at idle; no install of the copy of the book.
#[tokio::test(start_paused = true)]
async fn an_idle_root_is_withdrawn_and_comes_back_from_the_book() {
    let (source, rooted) = in_force_at_10().await;
    rooted.serve("forward", "resolution = \"forward\"\n");
    rooted
        .until("the withdraw", |rooted| {
            rooted.in_force() == Err(Unused::Forwarding)
        })
        .await;
    assert!(withdrew(
        rooted.writes().last().unwrap(),
        Revised::Forwarding
    ));
    // An hour on, no try ran, and the book keeps the copy.
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_eq!(rooted.ended(), 1);
    assert_eq!(source.asked(), Vec::new());
    assert_eq!(rooted.book(), Some(10));

    rooted.serve("recurse", "resolution = \"recurse\"\n");
    rooted
        .until("the copy of the book in force", |rooted| {
            rooted.in_force() == Ok(10)
        })
        .await;
    assert!(
        rooted
            .writes()
            .iter()
            .any(|write| installed(write, Path::Index, Origin::Book)),
        "{:?}",
        rooted.writes()
    );
    rooted.tries_end(2).await;
    assert_eq!(source.asked(), vec![("udp", RecordType::SOA)]);
    assert_eq!(rooted.in_force(), Ok(10));
}

/// A copy that the walk withdrew is not put back from the book after idle and back: the slot
/// refuses it as withdrawn, and reports `withdrawn`, not `forwarding`. A check at the equal serial
/// leaves it withdrawn. A lagging source, whose SOA is ahead and whose IXFR gives the whole zone
/// at the serial of the copy, installs from the book, which the slot refuses. Breaks: the copy of
/// the book installed as a load; the fix of the slot taken out; a load for each copy found
/// current.
#[tokio::test(start_paused = true)]
async fn a_copy_that_the_walk_withdrew_stays_withdrawn() {
    let (source, rooted) = in_force_at_10().await;
    rooted.withdrawn_by_the_walk();
    rooted.serve("forward", "resolution = \"forward\"\n");
    rooted
        .until("the withdraw", |rooted| {
            rooted.in_force() == Err(Unused::Forwarding)
        })
        .await;
    rooted.serve("recurse", "resolution = \"recurse\"\n");
    rooted.tries_end(2).await;
    let writes = rooted.writes();
    assert!(
        writes.iter().any(|write| matches!(
            write,
            SlotWrite::Install {
                path: Path::Index,
                origin: Origin::Book,
                refused: Some(Stale::Withdrawn { .. }),
                ..
            }
        )),
        "{writes:?}"
    );
    assert_eq!(rooted.in_force(), Err(Unused::Withdrawn));

    // A lagging source: its SOA says 11, and its IXFR gives the whole zone at 10. The ask comes
    // past the floor of the try before it.
    tokio::time::sleep(zone::REFRESH_FLOOR).await;
    let zone = rooted.scratch.zone(10, Fault::None);
    let mut ahead = rooted.scratch.zone(11, Fault::None);
    ahead.retain(|record| matches!(record.rdata, RData::Soa(_)));
    source.serve(ahead, Some(whole(&zone)));
    let (answer, _answered) = tokio::sync::oneshot::channel();
    rooted
        .asks
        .try_send(zone::RefreshAsk {
            zone: id("root"),
            full: false,
            root: Some((rooted.live.local_root().since()).value()),
            apex: None,
            reply: Box::new(move |asked| answer.send(asked).is_ok()),
        })
        .unwrap();
    rooted.tries_end(3).await;
    let writes = rooted.writes();
    assert!(
        matches!(
            writes.last(),
            Some(SlotWrite::Install {
                path: Path::Try,
                origin: Origin::Book,
                refused: Some(Stale::Withdrawn { .. }),
                ..
            })
        ),
        "{writes:?} {:?}",
        rooted.tries.load()
    );
    assert_eq!(rooted.in_force(), Err(Unused::Withdrawn));
}

/// After a withdraw of the walk, an operator ask with `full` gives the same records, which the
/// try finds current, and the copy is in force again as a load. Break: no install of a copy that
/// an operator asked for whole.
#[tokio::test(start_paused = true)]
async fn an_operator_ask_with_full_puts_a_withdrawn_copy_back() {
    let (source, rooted) = in_force_at_10().await;
    rooted.withdrawn_by_the_walk();
    // Past the floor of an ask from the first try.
    tokio::time::sleep(zone::REFRESH_FLOOR).await;
    let (answer, _answered) = tokio::sync::oneshot::channel();
    rooted
        .asks
        .try_send(zone::RefreshAsk {
            zone: id("root"),
            full: true,
            root: Some((rooted.live.local_root().since()).value()),
            apex: None,
            reply: Box::new(move |asked| answer.send(asked).is_ok()),
        })
        .unwrap();
    rooted.tries_end(2).await;
    assert_eq!(
        source.asked(),
        vec![("tcp", RecordType::AXFR)],
        "{:?}",
        rooted.tries.load()
    );
    assert!(installed(
        rooted.writes().last().unwrap(),
        Path::Try,
        Origin::Load
    ));
    assert_eq!(rooted.in_force(), Ok(10), "{:?}", rooted.tries.load());
}

/// A start with a copy on the disk puts it in force from the book before any transfer, and its
/// try finds the serial equal. A copy that does not build at the start is set aside, its index
/// installs nothing, and a try loads the zone again. The failed index asks for one more try, as a
/// try that started before the set aside can hold that copy, so a check can follow the load.
/// Breaks: no install of the copy of the start; no set aside.
#[tokio::test(start_paused = true)]
async fn a_copy_of_the_start_is_in_force_or_set_aside() {
    let (source, rooted) = in_force_at_10().await;
    let rooted = rooted.restarted(|_| {}).await;
    rooted
        .until("the copy of the start in force", |rooted| {
            rooted.in_force() == Ok(10)
        })
        .await;
    assert!(installed(&rooted.writes()[0], Path::Index, Origin::Book));
    rooted.tries_end(1).await;
    assert_eq!(source.asked(), vec![("udp", RecordType::SOA)]);

    source.forget();
    let rooted = rooted
        .restarted(|hooks| hooks.fail_index.store(true, Ordering::SeqCst))
        .await;
    let damaged = zone_store::secondary_copies::path(&rooted.shared.state_root, &id("root"))
        .with_extension("zone.damaged");
    rooted
        .until("the copy set aside", |_| damaged.exists())
        .await;
    rooted
        .until("the load after the set aside", |rooted| {
            rooted
                .writes()
                .iter()
                .any(|write| installed(write, Path::Try, Origin::Load))
        })
        .await;
    assert!(
        source.asked().contains(&("tcp", RecordType::AXFR)),
        "{:?}",
        source.asked()
    );
    let writes = rooted.writes();
    assert!(
        !writes.iter().any(|write| matches!(
            write,
            SlotWrite::Install {
                path: Path::Index,
                ..
            }
        )),
        "{writes:?}"
    );
    assert_eq!(rooted.in_force(), Ok(10));
}

/// A copy of the start that does not build, while a change of signed zones holds its set aside: the
/// file stays, and the next try asks for the whole zone, although the source has the same serial. So
/// after the end of the change a load puts the root in force. Break: the refused set aside taken as
/// done, after which each check finds the serial equal and installs nothing.
#[cfg(debug_assertions)]
#[tokio::test(start_paused = true)]
async fn a_copy_that_a_change_of_signed_zones_keeps_is_loaded_again() {
    let (source, rooted) = in_force_at_10().await;
    let rooted = rooted
        .restarted(|hooks| hooks.fail_index.store(true, Ordering::SeqCst))
        .await;
    // The task runs from the next await on, so the change is open before the first index job.
    let open = config::CommandId::new("signs").unwrap();
    config::open_change_for_tests(&rooted.manager, &open, true);
    rooted
        .until("the join of the index job", |rooted| {
            rooted.shared.hooks.index_joins.load(Ordering::SeqCst) == 1
        })
        .await;
    let copy = zone_store::secondary_copies::path(&rooted.shared.state_root, &id("root"));
    assert!(copy.exists(), "nothing moved");
    assert!(!copy.with_extension("zone.damaged").exists());
    assert!(rooted.in_force().is_err());
    // The try that follows the index job loads the whole zone, and its load waits too.
    rooted.tries_end(1).await;
    config::open_change_for_tests(&rooted.manager, &open, false);
    // The RETRY of the SOA.
    tokio::time::advance(Duration::from_secs(900)).await;
    rooted
        .until("the root in force", |rooted| rooted.in_force() == Ok(10))
        .await;
    assert!(
        rooted
            .writes()
            .iter()
            .any(|write| installed(write, Path::Try, Origin::Book)),
        "{:?}",
        rooted.writes()
    );
    assert!(source.asked().contains(&("tcp", RecordType::AXFR)));
    assert!(!copy.with_extension("zone.damaged").exists());
}

/// A revision that changes the sources installs nothing, and starts a try at once from the new
/// source, a check at the equal serial, which installs nothing either. Breaks: an install at each
/// new generation; an install of the copy of the book after each check.
#[tokio::test(start_paused = true)]
async fn a_change_of_the_sources_installs_nothing_and_tries_at_once() {
    let (first, rooted) = in_force_at_10().await;
    let second = Source::new().await;
    second.serve(rooted.scratch.zone(10, Fault::None), None);
    let before = rooted.writes().len();
    rooted.revise(
        "sources",
        Payload::ReplaceFile {
            path: meta("root"),
            content: root_toml(&[&second], ""),
        },
    );
    rooted.tries_end(2).await;
    assert_eq!(second.asked(), vec![("udp", RecordType::SOA)]);
    assert_eq!(first.asked(), Vec::new());
    assert_eq!(rooted.writes().len(), before, "{:?}", rooted.writes());
    assert_eq!(rooted.in_force(), Ok(10));
}

/// A delete withdraws the copy as deleted, and its files go. Break: no withdraw at a delete.
#[tokio::test(start_paused = true)]
async fn a_delete_withdraws_and_deletes_the_files() {
    let (_source, rooted) = in_force_at_10().await;
    rooted.revise("delete", Payload::DeleteFile { path: meta("root") });
    rooted
        .until("the withdraw", |rooted| {
            rooted.in_force() == Err(Unused::Unloaded)
        })
        .await;
    assert!(withdrew(rooted.writes().last().unwrap(), Revised::Deleted));
    let file = zone_store::secondary_copies::path(&rooted.shared.state_root, &id("root"));
    rooted.until("the files go", |_| !file.exists()).await;
}

/// `dnssec_validation = false` withdraws the copy as `not-validating`, and no query goes to the
/// source. Break: the use `not-validating` taken as usable.
#[tokio::test(start_paused = true)]
async fn a_server_that_does_not_validate_withdraws_and_asks_nothing() {
    let (source, rooted) = in_force_at_10().await;
    rooted.serve(
        "no-validation",
        "resolution = \"recurse\"\ndnssec_validation = false\n",
    );
    rooted
        .until("the withdraw", |rooted| {
            rooted.in_force() == Err(Unused::NotValidating)
        })
        .await;
    assert!(withdrew(
        rooted.writes().last().unwrap(),
        Revised::NotValidating
    ));
    tokio::time::sleep(Duration::from_secs(3 * 86_400)).await;
    assert_eq!(rooted.ended(), 1);
    assert_eq!(source.asked(), Vec::new());
}

/// A local root that moves to another id: the old id is withdrawn as deleted and its files go,
/// and the new id is followed and loads. Break: the old id kept.
#[tokio::test(start_paused = true)]
async fn a_root_that_moves_to_another_id_is_followed_there() {
    let (source, rooted) = in_force_at_10().await;
    source.serve(rooted.scratch.zone(11, Fault::None), None);
    rooted.revise(
        "move",
        Payload::Batch(vec![
            Payload::DeleteFile { path: meta("root") },
            Payload::CreateFile {
                path: meta("moved"),
                content: root_toml(&[&source], ""),
            },
        ]),
    );
    rooted
        .until("the copy at the new id", |rooted| {
            rooted.in_force() == Ok(11)
        })
        .await;
    let writes = rooted.writes();
    assert!(
        writes.iter().any(|write| withdrew(write, Revised::Deleted)),
        "{writes:?}"
    );
    assert!(installed(writes.last().unwrap(), Path::Try, Origin::Load));
    let old = zone_store::secondary_copies::path(&rooted.shared.state_root, &id("root"));
    rooted.until("the old files go", |_| !old.exists()).await;
    assert_eq!(rooted.state("moved"), CopyState::Fresh);
    assert_eq!(rooted.tries.load().zones.get(&id("root")), None);
}

/// A local root that the task follows at a turn with no read after it: the read of the move
/// joined while the turns did not sync, so the incarnations that its join wrote lack the new id.
/// The follow writes the incarnation of the new id to the lock at once, so the first load there
/// is not refused as left, and its join installs it. Break: the incarnations written only at a
/// join.
#[tokio::test(start_paused = true)]
async fn a_root_followed_at_a_turn_with_no_read_loads_at_once() {
    let (source, rooted) = in_force_at_10().await;
    source.serve(rooted.scratch.zone(11, Fault::None), None);
    rooted
        .shared
        .hooks
        .skip_root_sync
        .store(true, Ordering::SeqCst);
    let follows = rooted.shared.hooks.follows.load(Ordering::SeqCst);
    rooted.revise(
        "move",
        Payload::Batch(vec![
            Payload::DeleteFile { path: meta("root") },
            Payload::CreateFile {
                path: meta("moved"),
                content: root_toml(&[&source], ""),
            },
        ]),
    );
    rooted
        .until("the read of the move", |rooted| {
            rooted.shared.hooks.follows.load(Ordering::SeqCst) > follows
        })
        .await;
    rooted
        .shared
        .hooks
        .skip_root_sync
        .store(false, Ordering::SeqCst);
    rooted
        .until("the copy at the new id", |rooted| {
            rooted.in_force() == Ok(11)
        })
        .await;
    assert!(installed(
        rooted.writes().last().unwrap(),
        Path::Try,
        Origin::Load
    ));
    assert_eq!(
        rooted.shared.hooks.follows.load(Ordering::SeqCst),
        follows + 1
    );
}

/// A revision that makes the id of the local root a secondary of `example`, as a rollback does,
/// read while the turns skip the sync of the local root, so the read joins before the state of the
/// local root moves. The id is followed anew as a secondary, whose follow deletes the files at the
/// id once. The sync that withdraws the local root later leaves the secondary and its files, and
/// a try goes to its primary. Breaks: the local root kept by the read; a deletion at the old id of
/// the local root that a secondary holds.
#[tokio::test(start_paused = true)]
async fn a_root_id_that_a_revision_makes_a_secondary_is_followed_as_one() {
    let (source, rooted) = in_force_at_10().await;
    let removed = rooted.removed("root");
    rooted
        .shared
        .hooks
        .skip_root_sync
        .store(true, Ordering::SeqCst);
    let follows = rooted.shared.hooks.follows.load(Ordering::SeqCst);
    rooted.revise(
        "secondary",
        Payload::ReplaceFile {
            path: meta("root"),
            content: format!(
                "name = \"example\"\nkind = \"secondary\"\nprimaries = [\"{}\"]\n",
                source.address
            ),
        },
    );
    rooted
        .until("the read of the secondary", |rooted| {
            rooted.shared.hooks.follows.load(Ordering::SeqCst) > follows
        })
        .await;
    rooted
        .until("the deletion of the follow", |rooted| {
            rooted.removed("root") == removed + 1
        })
        .await;
    rooted
        .shared
        .hooks
        .skip_root_sync
        .store(false, Ordering::SeqCst);
    rooted
        .until("the withdraw", |rooted| {
            rooted.in_force() == Err(Unused::Unloaded)
        })
        .await;
    rooted
        .until("the try of the secondary", |_| !source.asked().is_empty())
        .await;
    assert!(
        rooted.tries.load().zones.contains_key(&id("root")),
        "{:?}",
        rooted.tries.load()
    );
    assert_eq!(rooted.removed("root"), removed + 1);
}

/// An ask of an operator for a whole try of the local root, with the token `root`, and its answer.
async fn asked_with(rooted: &Rooted, root: Option<u64>) -> zone::RefreshAsked {
    let (answer, answered) = tokio::sync::oneshot::channel();
    rooted
        .asks
        .try_send(zone::RefreshAsk {
            zone: id("root"),
            full: true,
            root,
            apex: None,
            reply: Box::new(move |asked| answer.send(asked).is_ok()),
        })
        .unwrap();
    answered.await.unwrap()
}

/// An ask that a route sent for the local root, with its token, reaches the task after a revision
/// made the id a secondary of `example`, which the task follows: it starts nothing, and is
/// `NotFollowed`. An ask with no token, as for a secondary, reaches the secondary. Break: the task
/// that takes an ask for the zone at the id, whatever the token.
#[tokio::test(start_paused = true)]
async fn a_late_ask_of_the_local_root_starts_nothing_for_a_secondary_at_its_id() {
    let (source, rooted) = in_force_at_10().await;
    let since = rooted.live.local_root().since();
    rooted.revise(
        "secondary",
        Payload::ReplaceFile {
            path: meta("root"),
            content: format!(
                "name = \"example\"\nkind = \"secondary\"\nprimaries = [\"{}\"]\n",
                source.address
            ),
        },
    );
    rooted
        .until("the follow of the secondary", |rooted| {
            let tries = rooted.tries.load();
            tries.root.is_none() && tries.zones.contains_key(&id("root"))
        })
        .await;
    assert_eq!(
        asked_with(&rooted, Some(since.value())).await,
        zone::RefreshAsked::NotFollowed
    );
    assert_ne!(
        asked_with(&rooted, None).await,
        zone::RefreshAsked::NotFollowed
    );
}

/// An ask that a route sent for the local root reaches the task after the root was deleted and
/// made again at its id, in two revisions, so its token is of the root before: it starts nothing,
/// and is `NotFollowed`. The ask with the token of the root now reaches it. Break: the task that
/// takes an ask for the zone at the id, whatever the token.
#[tokio::test(start_paused = true)]
async fn a_late_ask_of_a_local_root_made_again_starts_nothing() {
    let (source, rooted) = in_force_at_10().await;
    let before = rooted.live.local_root().since();
    rooted.revise("delete", Payload::DeleteFile { path: meta("root") });
    rooted.revise(
        "again",
        Payload::CreateFile {
            path: meta("root"),
            content: root_toml(&[&source], ""),
        },
    );
    rooted
        .until("the follow of the root made again", |rooted| {
            rooted
                .tries
                .load()
                .root
                .as_ref()
                .is_some_and(|root| root.since != before)
        })
        .await;
    let now = rooted.tries.load().root.as_ref().unwrap().since;
    assert_eq!(now, rooted.live.local_root().since());
    assert_eq!(
        asked_with(&rooted, Some(before.value())).await,
        zone::RefreshAsked::NotFollowed
    );
    assert_ne!(
        asked_with(&rooted, Some(now)).await,
        zone::RefreshAsked::NotFollowed
    );
}

/// A secondary of `example` at the id `root`, with an empty book, that a revision makes the local
/// root. The sync of the local root deletes the files at the id once, before its try. The read of
/// the revision, held until that deletion joined, deletes nothing more, as the local root holds the
/// id. Break: the read deletes the files at an id that the local root holds.
// The hook holds the read on its blocking thread, which the waits of the test let run.
#[allow(clippy::await_holding_lock)]
#[tokio::test(start_paused = true)]
async fn a_secondary_that_becomes_the_local_root_is_deleted_once() {
    let (source, rooted) = in_force_at_10().await;
    source.serve(Vec::new(), None);
    let ended = rooted.ended();
    rooted.revise(
        "secondary",
        Payload::ReplaceFile {
            path: meta("root"),
            content: format!(
                "name = \"example\"\nkind = \"secondary\"\nprimaries = [\"{}\"]\n",
                source.address
            ),
        },
    );
    rooted
        .until("the try of the secondary", |rooted| rooted.ended() > ended)
        .await;
    assert_eq!(rooted.book(), None);
    let removed = rooted.removed("root");
    let reads = rooted.shared.hooks.reads.load(Ordering::SeqCst);
    let held = rooted.shared.hooks.before_read.lock().unwrap();
    source.serve(rooted.scratch.zone(11, Fault::None), None);
    rooted.revise(
        "root",
        Payload::ReplaceFile {
            path: meta("root"),
            content: root_toml(&[&source], ""),
        },
    );
    until_stopped("the read of the local root", || {
        rooted.shared.hooks.reads.load(Ordering::SeqCst) > reads
    })
    .await;
    until_stopped("the deletion of the sync", || {
        rooted.removed("root") == removed + 1
    })
    .await;
    drop(held);
    rooted
        .until("the copy of the local root", |rooted| {
            rooted.in_force() == Ok(11)
        })
        .await;
    assert_eq!(rooted.removed("root"), removed + 1);
}

/// An index job of the copy of the start that panics after its build. No state starts the job
/// again while the local root stays usable, so the next try is full: it asks for AXFR at the
/// serial of the copy, and its join puts the copy in force from the book. Break: nothing at the
/// join of a lost index job.
#[tokio::test(start_paused = true)]
async fn a_lost_index_job_puts_the_copy_in_force_by_a_full_try() {
    let (source, rooted) = in_force_at_10().await;
    let rooted = rooted
        .restarted(|hooks| hooks.lose_index.store(true, Ordering::SeqCst))
        .await;
    rooted
        .until("the copy in force from a try", |rooted| {
            rooted
                .writes()
                .iter()
                .any(|write| installed(write, Path::Try, Origin::Book))
        })
        .await;
    assert!(
        source.asked().contains(&("tcp", RecordType::AXFR)),
        "{:?}",
        source.asked()
    );
    let writes = rooted.writes();
    assert!(
        !writes.iter().any(|write| matches!(
            write,
            SlotWrite::Install {
                path: Path::Index,
                ..
            }
        )),
        "{writes:?}"
    );
    assert_eq!(rooted.in_force(), Ok(10));
}

/// The other order: a read of a revision that makes the id of the local root a secondary is held
/// until the task followed the local root of a later revision at that id. The read, older than
/// that state, leaves the local root, which a try then loads. Break: the local root dropped by a
/// read older than the state of the local root.
// The hook holds the read on its blocking thread, which the waits of the test let run.
#[allow(clippy::await_holding_lock)]
#[tokio::test(start_paused = true)]
async fn a_read_older_than_the_state_of_the_root_keeps_the_root() {
    let (source, rooted) = in_force_at_10().await;
    let reads = rooted.shared.hooks.reads.load(Ordering::SeqCst);
    let held = rooted.shared.hooks.before_read.lock().unwrap();
    rooted.revise(
        "secondary",
        Payload::ReplaceFile {
            path: meta("root"),
            content: format!(
                "name = \"example\"\nkind = \"secondary\"\nprimaries = [\"{}\"]\n",
                source.address
            ),
        },
    );
    until_stopped("the read of the secondary", || {
        rooted.shared.hooks.reads.load(Ordering::SeqCst) > reads
    })
    .await;
    until_stopped("the withdraw", || {
        rooted.in_force() == Err(Unused::Unloaded)
    })
    .await;
    source.serve(rooted.scratch.zone(11, Fault::None), None);
    rooted.revise(
        "root",
        Payload::ReplaceFile {
            path: meta("root"),
            content: root_toml(&[&source], ""),
        },
    );
    until_stopped("the follow of the local root", || {
        rooted.shared.incarnation_of(&id("root")).is_some()
    })
    .await;
    drop(held);
    rooted
        .until("the copy of the later local root", |rooted| {
            rooted.in_force() == Ok(11)
        })
        .await;
    assert!(installed(
        rooted.writes().last().unwrap(),
        Path::Try,
        Origin::Load
    ));
}

/// An index job of the copy of the start whose build panics. The job catches it, and its join
/// makes the next try full: it asks for AXFR at the serial of the copy, and its join puts the copy
/// in force from the book. Break: the next try left as a check.
#[tokio::test(start_paused = true)]
async fn a_panic_in_the_index_build_puts_the_copy_in_force_by_a_full_try() {
    let (source, rooted) = in_force_at_10().await;
    let rooted = rooted
        .restarted(|hooks| hooks.panic_index_build.store(true, Ordering::SeqCst))
        .await;
    rooted
        .until("the copy in force from a try", |rooted| {
            rooted
                .writes()
                .iter()
                .any(|write| installed(write, Path::Try, Origin::Book))
        })
        .await;
    assert!(
        source.asked().contains(&("tcp", RecordType::AXFR)),
        "{:?}",
        source.asked()
    );
    assert_eq!(rooted.in_force(), Ok(10));
}
