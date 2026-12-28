//! The refresh task of the secondary zones against a primary on loopback, through the applier of a
//! started server, under a paused clock. Each test waits for an event with a deadline: a real one,
//! and the virtual time that the clock runs to meanwhile.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};
use tadoru_core::UnixSeconds;

use config::{ConfigManager, Payload};
use dns_proto::RecordType;
use settings::Live;
use zone::ZoneId;
use zone::copy::{CopyOutcome, CopyState, CopyTransferKind, CopyTries, CopyTry};

use super::{Asks, Hooks, Places, Shared, Stop, TRY_LIMIT, Wall, run};

mod again;
// These tests hold the lock of the witness through a hook of `config` that a build with debug
// assertions alone holds.
#[cfg(debug_assertions)]
mod asked;
mod asks;
// The tests of the catalog zones read hooks of `config` that a build with debug assertions alone
// holds.
#[cfg(debug_assertions)]
mod catalog;
#[cfg(debug_assertions)]
mod catalog_reset;
mod deadline;
mod downstream;
// These tests count the transfers of a zone through a helper of the fake primary that a build with
// debug assertions alone holds.
#[cfg(debug_assertions)]
mod encrypted;
#[cfg(debug_assertions)]
mod flows;
mod identity_wake;
mod metrics;
mod moved;
mod notified;
mod parent;
mod primary;
mod retries;
mod signed;
mod stop;
pub(super) mod tsig;
#[cfg(debug_assertions)]
mod waits;
pub(super) mod xot;
mod xot_fallback;
mod xot_held;
mod xot_link;
mod xot_metrics;
mod xot_over;
mod xot_try;
mod zonemd;

use primary::{Ixfr, Primary, Served};

/// The time of the commands that make the zones.
const NOW: i64 = 1_791_374_400;

/// The wall time at the start of the task: an hour after the zones were made.
fn wall_start() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(NOW).unwrap() + 3600)
}

fn id(text: &str) -> ZoneId {
    ZoneId::new(text).unwrap()
}

/// The `zone.toml` of the secondary `apex` that copies from `primaries`, with `more` after it.
fn meta(apex: &str, primaries: &[SocketAddr], more: &str) -> String {
    let list: Vec<String> = primaries
        .iter()
        .map(|primary| format!("\"{primary}\""))
        .collect();
    format!(
        "name = \"{apex}\"\nkind = \"secondary\"\nprimaries = [{}]\n{more}",
        list.join(", ")
    )
}

/// The bound of a signed copy never refuses what the reader of a whole transfer took: the octets of its
/// messages, and at most three names of 255 octets that compression left out of each record.
#[test]
fn a_whole_transfer_meets_no_bound_of_a_signed_copy() {
    let limits = super::attempt::limits();
    let expanded = 3 * 255 * zone::MAX_RECORDS;
    assert!(zone::copy::Copy::MAX_SIGNED_OCTETS >= limits.octets + expanded);
}

/// The zone of `apex`, its id the apex with a dash for each dot.
fn zone_id(apex: &str) -> ZoneId {
    id(&apex.replace('.', "-"))
}

fn meta_path(apex: &str) -> PathBuf {
    PathBuf::from(format!("zones/{}/zone.toml", zone_id(apex)))
}

/// A started server, its refresh task of the secondaries, and what the tests read.
struct Running {
    _dir: tempfile::TempDir,
    manager: Arc<ConfigManager>,
    live: Arc<Live>,
    tries: Arc<arc_swap::ArcSwap<CopyTries>>,
    ended: Arc<AtomicUsize>,
    shared: Arc<Shared>,
    /// The sender of the asks of the API, as the binary gives it to the route.
    asks: tokio::sync::mpsc::Sender<zone::RefreshAsk>,
    /// The slots of NOTIFY and the wake of the task, as the binary gives them to the pipeline, or
    /// `None` once the test dropped them.
    notifies: std::sync::Mutex<Option<pipeline::Notifies>>,
    /// The time of the next command.
    clock: AtomicUsize,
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

/// A server over a new directory whose first revision holds the secondaries `zones`, each its apex
/// and its `zone.toml`, started with its witness as the binary starts, and the refresh task of its
/// secondaries. `before` sets the hooks first, and can put files under the state root.
fn started_with(
    zones: &[(&str, String)],
    before: impl FnOnce(&Hooks, &std::path::Path),
) -> Running {
    started_keyed_with(zones, before, None)
}

/// [`started`], where the server holds the TSIG keys of `keys` from its start.
fn started_keyed(
    zones: &[(&str, String)],
    keys: Arc<arc_swap::ArcSwap<tadoru_core::TsigKeys>>,
) -> Running {
    started_keyed_with(zones, |_, _| {}, Some(keys))
}

/// [`started_with`], with the TSIG keys of `keys` where there are some.
fn started_keyed_with(
    zones: &[(&str, String)],
    before: impl FnOnce(&Hooks, &std::path::Path),
    keys: Option<Arc<arc_swap::ArcSwap<tadoru_core::TsigKeys>>>,
) -> Running {
    started_over(zones, before, keys, None)
}

/// [`started_keyed_with`], where the task asks encrypted primaries with `xot`.
fn started_over(
    zones: &[(&str, String)],
    before: impl FnOnce(&Hooks, &std::path::Path),
    keys: Option<Arc<arc_swap::ArcSwap<tadoru_core::TsigKeys>>>,
    xot: Option<resolver::xot::XotClients>,
) -> Running {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots(&dir);
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let writer = ConfigManager::open(&roots).unwrap();
    let files = zones
        .iter()
        .map(|(apex, text)| Payload::CreateFile {
            path: meta_path(apex),
            content: text.clone(),
        })
        .collect();
    writer
        .submit(
            command("secondaries", Payload::Batch(files)),
            UnixSeconds::new(NOW),
        )
        .unwrap();
    drop(writer);
    boot_over(dir, NOW + 10, before, keys, xot)
}

/// A start over `dir` at `now`, with its witness, as the binary starts, and the refresh task of
/// its secondaries, which `before` sets first.
fn boot(
    dir: tempfile::TempDir,
    now: i64,
    before: impl FnOnce(&Hooks, &std::path::Path),
) -> Running {
    boot_keyed(dir, now, before, None)
}

/// [`boot`], where the server holds the TSIG keys of `keys` from its start, as the binary serves
/// them before the first revision.
fn boot_keyed(
    dir: tempfile::TempDir,
    now: i64,
    before: impl FnOnce(&Hooks, &std::path::Path),
    keys: Option<Arc<arc_swap::ArcSwap<tadoru_core::TsigKeys>>>,
) -> Running {
    boot_over(dir, now, before, keys, None)
}

/// [`boot_keyed`], where the task asks encrypted primaries with `xot` where there are some.
fn boot_over(
    dir: tempfile::TempDir,
    now: i64,
    before: impl FnOnce(&Hooks, &std::path::Path),
    keys: Option<Arc<arc_swap::ArcSwap<tadoru_core::TsigKeys>>>,
    xot: Option<resolver::xot::XotClients>,
) -> Running {
    let roots = roots(&dir);
    let live = Arc::new(Live::starting());
    if let Some(keys) = keys {
        live.serve_tsig_keys(keys);
    }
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
    let mut shared = Shared {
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
    before(&shared.hooks, &shared.state_root);
    shared.parents = Some(
        (shared.hooks.parents.lock().unwrap().take()).unwrap_or_else(parent::unsigned_parents),
    );
    let shared = Arc::new(shared);
    let tries = Arc::<arc_swap::ArcSwap<CopyTries>>::default();
    let (asks, asking) = tokio::sync::mpsc::channel(crate::learned::ASKS);
    let (notifies, wake) = pipeline::Notifies::new();
    let sourced = Arc::clone(&shared);
    let taken = Asks::new(asking, Arc::clone(&tries), zone::REFRESH_FLOOR).with_notifies(wake);
    let taken = match xot {
        Some(clients) => taken.with_xot(clients),
        None => taken,
    };
    let wake = shared.hooks.identity_wake.lock().unwrap().take();
    let taken = match wake {
        Some(wake) => taken.with_identity_wake(wake),
        None => taken,
    };
    let ended = run(&live, Arc::clone(&shared), taken, move |_| {
        let sources = sourced.hooks.sources.lock().unwrap().clone();
        match sources.is_empty() {
            true => resolver::UpstreamClient::new(),
            false => resolver::UpstreamClient::new().with_sources(&sources),
        }
    });
    Running {
        _dir: dir,
        manager,
        live,
        tries,
        ended,
        shared,
        asks,
        notifies: std::sync::Mutex::new(Some(notifies)),
        // The commands after the start come after it.
        clock: AtomicUsize::new(usize::try_from(now - NOW + 90).unwrap()),
    }
}

fn started(zones: &[(&str, String)]) -> Running {
    started_with(zones, |_, _| {})
}

impl Running {
    /// A stop of this server and a start over its directory, with the refresh task again. The
    /// start reads the copies on the disk.
    async fn restarted(self) -> Self {
        self.restarted_with(|_, _| {}).await
    }

    /// [`Running::restarted`], where `before` sets the hooks of the new start first.
    async fn restarted_with(self, before: impl FnOnce(&Hooks, &std::path::Path)) -> Self {
        let Self {
            _dir: dir,
            manager,
            live,
            shared,
            ..
        } = self;
        let weak = Arc::downgrade(&manager);
        drop((manager, live, shared));
        // The blocking threads of the task let the manager go once their work ends.
        let end = std::time::Instant::now() + Duration::from_secs(20);
        while weak.strong_count() > 0 {
            assert!(
                std::time::Instant::now() < end,
                "the manager outlives the stop"
            );
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
        boot(dir, NOW + 100_000, before)
    }

    /// [`Running::restarted`], where the new start holds the TSIG keys of `keys`.
    async fn restarted_keyed(self, keys: Arc<arc_swap::ArcSwap<tadoru_core::TsigKeys>>) -> Self {
        let Self {
            _dir: dir,
            manager,
            live,
            shared,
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
        boot_keyed(dir, NOW + 100_000, |_, _| {}, Some(keys))
    }

    /// A revision of `payload`, as an edit of the configuration root makes it.
    fn revise(&self, name: &str, payload: Payload) {
        let at = NOW + i64::try_from(self.clock.fetch_add(10, Ordering::SeqCst)).unwrap();
        self.manager
            .submit(command(name, payload), UnixSeconds::new(at))
            .unwrap();
    }

    fn ended(&self) -> usize {
        self.ended.load(Ordering::SeqCst)
    }

    fn report(&self, apex: &str) -> Option<CopyTry> {
        self.tries.load().zones.get(&zone_id(apex)).cloned()
    }

    /// The report of `apex`, which the task follows.
    fn tried(&self, apex: &str) -> CopyTry {
        self.report(apex).expect("the task follows the zone")
    }

    fn state(&self, apex: &str) -> CopyState {
        self.tries.load().state_of(&zone_id(apex))
    }

    /// The last try of `apex`: its outcome, its transfer and its words, and when it ended.
    fn last(&self, apex: &str) -> (CopyOutcome, CopyTransferKind, String, SystemTime) {
        let last = self.tried(apex).last_try.expect("a try ended");
        (
            last.outcome(),
            last.transfer(),
            last.detail().to_owned(),
            last.at(),
        )
    }

    /// The serial that the revision in force serves for `apex`, and the reason of its stop.
    fn served(&self, apex: &str) -> (Option<u32>, Option<String>) {
        let snapshot = self.live.snapshot();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.id() == &zone_id(apex))
            .expect("the set holds the zone");
        (
            zone.held_soa().map(|soa| soa.serial.value()),
            zone.stopped().map(str::to_owned),
        )
    }

    /// The deadline of the copy of `apex` that the applier holds.
    fn deadline(&self, apex: &str) -> SystemTime {
        self.manager
            .zones()
            .held_copy(&zone_id(apex))
            .expect("the applier holds a copy")
            .deadline()
            .at()
    }

    fn copy_file(&self, apex: &str) -> PathBuf {
        zone_store::secondary_copies::path(&self.shared.state_root, &zone_id(apex))
    }

    /// Wait for `done`, with the clock running, at most 20 seconds of real time and `most` of
    /// virtual time.
    async fn until(&self, what: &str, most: Duration, done: impl Fn(&Self) -> bool) {
        let real = std::time::Instant::now() + Duration::from_secs(20);
        let virtual_end = tokio::time::Instant::now() + most;
        while !done(self) {
            assert!(
                std::time::Instant::now() < real && tokio::time::Instant::now() < virtual_end,
                "waited for {what}: {:?}",
                self.tries.load()
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Wait for try `count` to end.
    async fn tries_end(&self, count: usize, most: Duration) {
        self.until(&format!("try {count}"), most, |running| {
            running.ended() >= count
        })
        .await;
        assert_eq!(self.ended(), count, "one try at a time");
    }
}

/// The whole seconds from `from` to `to`.
fn span(from: SystemTime, to: SystemTime) -> u64 {
    let seconds = |at: SystemTime| at.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
    seconds(to) - seconds(from)
}

/// The deadline of a copy is in whole seconds, so it can be up to a second short of `at` plus
/// `seconds`.
fn about(deadline: SystemTime, at: SystemTime, seconds: u64) {
    let span = span(at, deadline);
    assert!(
        span == seconds || span + 1 == seconds,
        "{span} seconds, not {seconds}"
    );
}

/// A secondary of `copy.test` from one primary that serves serial 10 with `timers`.
async fn one(timers: (u32, u32, u32)) -> (Primary, Running) {
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            timers,
            ..Served::at(10)
        },
    )])
    .await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    (primary, running)
}

/// A zone goes through each state, and the report holds each change. `pending` before the task
/// follows it; `unloaded` after its first try, at once, which a silent primary fails; `fresh` after
/// the AXFR of the retry; `due` while the
/// timer's try runs; `retrying` after it fails; `expired` at the deadline, where the zone answers
/// no name; and `fresh` again after a check of the same serial, where the zone serves the copy
/// again. Break: the state of a zone whose deadline passed read `retrying`; the task never asks
/// the applier to expire a copy.
#[tokio::test(start_paused = true)]
async fn a_secondary_goes_through_each_state() {
    assert_eq!(
        CopyTries::default().state_of(&id("copy-test")),
        CopyState::Pending
    );
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            timers: (300, 60, 600),
            silent: true,
            ..Served::at(10)
        },
    )])
    .await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, _, _, failed) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert_eq!(running.state("copy.test"), CopyState::Unloaded);
    assert_eq!(
        running.served("copy.test"),
        (None, Some(String::from(zone::Zone::UNLOADED)))
    );
    assert_eq!(
        running.tried("copy.test").next_check_at,
        Some(failed + Duration::from_secs(60))
    );
    primary.set("copy.test", |served| served.silent = false);
    running.tries_end(2, Duration::from_secs(120)).await;
    let (outcome, transfer, detail, loaded) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr)
    );
    assert!(detail.ends_with("gave serial 10 by AXFR"), "{detail}");
    assert_eq!(running.state("copy.test"), CopyState::Fresh);
    assert_eq!(running.served("copy.test"), (Some(10), None));
    assert_eq!(
        running.tried("copy.test").next_check_at,
        Some(loaded + Duration::from_secs(300))
    );
    about(running.deadline("copy.test"), loaded, 600);

    primary.set("copy.test", |served| served.silent = true);
    running
        .until(
            "the try of the refresh",
            Duration::from_secs(400),
            |running| running.tried("copy.test").running,
        )
        .await;
    assert_eq!(running.state("copy.test"), CopyState::Due);
    running.tries_end(3, Duration::from_secs(60)).await;
    let (outcome, _, detail, failed) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(
        detail.contains("gave no answer to the SOA query"),
        "{detail}"
    );
    assert_eq!(running.state("copy.test"), CopyState::Retrying);
    assert_eq!(
        running.tried("copy.test").next_check_at,
        Some(failed + Duration::from_secs(60))
    );
    assert_eq!(running.served("copy.test"), (Some(10), None));

    running
        .until("the deadline", Duration::from_secs(400), |running| {
            running.state("copy.test") == CopyState::Expired
                && running.served("copy.test").1.as_deref() == Some(config::STOP_EXPIRED)
        })
        .await;
    assert!(running.shared.wall.now() >= loaded + Duration::from_secs(599));

    primary.set("copy.test", |served| served.silent = false);
    let before = running.ended();
    running
        .until(
            "a check that serves the copy again",
            Duration::from_secs(200),
            |running| running.ended() > before && running.state("copy.test") == CopyState::Fresh,
        )
        .await;
    let (outcome, transfer, _, checked) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Current, CopyTransferKind::None)
    );
    assert_eq!(running.served("copy.test"), (Some(10), None));
    about(running.deadline("copy.test"), checked, 600);
    assert_eq!(primary.transfers(), vec![RecordType::AXFR]);
}

/// The timers of the SOA are held to the bounds of the zone. With the bounds by default, a refresh
/// of 30 seconds is 300, a retry of 5 is 60, and an expire of 10 is the refresh and the retry,
/// 360. With bounds of `zone.toml`, a refresh of 100,000 seconds is `max_refresh` 600, a retry of
/// 5,000 is `max_retry` 900 and then the refresh, 600, and the expire is 1,200. Break: the timers
/// of the SOA as they are, or the retry not held to the refresh.
#[tokio::test(start_paused = true)]
async fn the_timers_follow_the_clamps() {
    let primary = Primary::new(&[
        (
            "low.test",
            Served {
                timers: (30, 5, 10),
                ..Served::at(10)
            },
        ),
        (
            "high.test",
            Served {
                timers: (100_000, 5000, 50),
                ..Served::at(10)
            },
        ),
    ])
    .await;
    let bounds = "min_refresh = 120\nmax_refresh = 600\nmin_retry = 30\nmax_retry = 900\n";
    let running = started(&[
        ("low.test", meta("low.test", &[primary.address], "")),
        ("high.test", meta("high.test", &[primary.address], bounds)),
    ]);
    running.tries_end(2, Duration::from_secs(60)).await;
    for (apex, refresh, expire) in [("low.test", 300, 360), ("high.test", 600, 1200)] {
        let (outcome, _, _, loaded) = running.last(apex);
        assert_eq!(outcome, CopyOutcome::Loaded, "{apex}");
        assert_eq!(
            running.tried(apex).next_check_at,
            Some(loaded + Duration::from_secs(refresh)),
            "{apex}"
        );
        about(running.deadline(apex), loaded, expire);
    }
    primary.set("low.test", |served| served.silent = true);
    primary.set("high.test", |served| served.silent = true);
    running
        .until("a failure of each", Duration::from_secs(700), |running| {
            ["low.test", "high.test"].iter().all(|apex| {
                let tried = running.tried(apex);
                !tried.running
                    && tried
                        .last_try
                        .is_some_and(|last| last.outcome() == CopyOutcome::Failed)
            })
        })
        .await;
    for (apex, retry) in [("low.test", 60), ("high.test", 600)] {
        let (outcome, _, _, failed) = running.last(apex);
        assert_eq!(outcome, CopyOutcome::Failed, "{apex}");
        assert_eq!(
            running.tried(apex).next_check_at,
            Some(failed + Duration::from_secs(retry)),
            "{apex}"
        );
    }
}

/// EDNS EXPIRE moves the deadline as RFC 7314 says. A load with the value 1,000, under the expire
/// of 7,200, ends at 1,000. A check with 100, smaller than the 700 left, keeps what is left. A
/// check with 5,000, larger than the 400 left, gives 5,000. A check with no value gives the
/// expire. Break: a check that takes the value of the option alone, or a load that takes the
/// larger of the two.
#[tokio::test(start_paused = true)]
async fn edns_expire_larger_and_smaller_than_what_is_left() {
    let (primary, running) = one((300, 60, 7200)).await;
    primary.set("copy.test", |served| served.expire = Some(1000));
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, _, _, loaded) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded);
    about(running.deadline("copy.test"), loaded, 1000);
    let deadline = running.deadline("copy.test");

    primary.set("copy.test", |served| served.expire = Some(100));
    running.tries_end(2, Duration::from_secs(400)).await;
    let (outcome, _, _, checked) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Current);
    assert_eq!(span(loaded, checked), 300);
    assert_eq!(
        running.deadline("copy.test"),
        deadline,
        "what is left stays"
    );

    primary.set("copy.test", |served| served.expire = Some(5000));
    running.tries_end(3, Duration::from_secs(400)).await;
    let (_, _, _, checked) = running.last("copy.test");
    about(running.deadline("copy.test"), checked, 5000);

    primary.set("copy.test", |served| served.expire = None);
    running.tries_end(4, Duration::from_secs(400)).await;
    let (_, _, _, checked) = running.last("copy.test");
    about(running.deadline("copy.test"), checked, 7200);
    assert_eq!(primary.transfers(), vec![RecordType::AXFR]);
}

/// A primary behind the copy fails the check, and the try asks the next one: serial 9 at the
/// first primary is `behind 9 < 10`, and the second holds 10, so the copy is current. Where the
/// second is silent too, the try fails and the copy serves on at 10. Break: a serial that is not
/// ahead taken as a check that worked.
#[tokio::test(start_paused = true)]
async fn a_primary_behind_fails_and_the_next_one_answers() {
    let first = Primary::new(&[(
        "copy.test",
        Served {
            timers: (300, 60, 7200),
            ..Served::at(10)
        },
    )])
    .await;
    let second = Primary::new(&[(
        "copy.test",
        Served {
            timers: (300, 60, 7200),
            ..Served::at(10)
        },
    )])
    .await;
    let running = started(&[(
        "copy.test",
        meta("copy.test", &[first.address, second.address], ""),
    )]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    first.set("copy.test", |served| served.answers = Some(9));
    running.tries_end(2, Duration::from_secs(400)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Current);
    let behind = format!("{}: behind 9 < 10", first.address);
    assert!(detail.contains(&behind), "{detail}");
    assert!(detail.starts_with(&second.address.to_string()), "{detail}");

    second.set("copy.test", |served| served.silent = true);
    running.tries_end(3, Duration::from_secs(400)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(detail.starts_with(&behind), "{detail}");
    assert_eq!(running.state("copy.test"), CopyState::Retrying);
    assert_eq!(running.served("copy.test"), (Some(10), None));
    assert_eq!(first.transfers(), vec![RecordType::AXFR]);
    assert!(second.transfers().is_empty());
}

/// An IXFR answer of the SOA alone counts only at the serial of the copy. The primary says 11 to
/// the check. Its SOA alone at 9 is `behind 9 < 10`, and the copy serves on. At 10 it is a check
/// that worked. Break: an SOA alone taken as current at any serial.
#[tokio::test(start_paused = true)]
async fn an_ixfr_answer_of_the_soa_alone_counts_only_at_the_serial_of_the_copy() {
    let (primary, running) = one((300, 60, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    primary.set("copy.test", |served| {
        served.answers = Some(11);
        served.ixfr = Ixfr::Alone(9);
    });
    running.tries_end(2, Duration::from_secs(400)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Failed, CopyTransferKind::Ixfr)
    );
    assert!(detail.ends_with("behind 9 < 10"), "{detail}");
    assert_eq!(running.served("copy.test"), (Some(10), None));

    primary.set("copy.test", |served| served.ixfr = Ixfr::Alone(10));
    running.tries_end(3, Duration::from_secs(400)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Current, CopyTransferKind::Ixfr)
    );

    assert_eq!(running.served("copy.test"), (Some(10), None));
    let (axfr, ixfr) = (RecordType::AXFR, RecordType::IXFR);
    assert_eq!(primary.transfers(), vec![axfr, ixfr, ixfr]);
}

/// Wait for `done` with the clock stopped, through the yields of the runtime alone, at most 20
/// seconds of real time: a load that waits on a lock stops the clock, so a sleep would never end.
async fn until_stopped(what: &str, done: impl Fn() -> bool) {
    let end = std::time::Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(std::time::Instant::now() < end, "waited for {what}");
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
}
