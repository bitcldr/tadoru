//! A started server with secondary catalog zones and the refresh task, for the tests of the
//! catalog zones. The catalog zones copy from a primary on loopback, whose content a test gives.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use tadoru_core::ClockGate;

use dns_proto::{Class, Name, RData, Record, Ttl, TxtData};

use super::super::primary::{self, Content};
use super::super::{
    Asks, CopyTries, Hooks, NOW, Places, Running, Shared, Stop, Wall, command, roots, run,
    wall_start,
};
use config::{ConfigManager, Payload};
use settings::Live;

/// The `zone.toml` of the secondary catalog zone `apex` from `primary`, which takes the names
/// below `partner.example`, with `more` after it.
pub(super) fn catalog_meta(apex: &str, primary: SocketAddr, more: &str) -> String {
    format!(
        "name = \"{apex}\"\nkind = \"secondary_catalog\"\nprimaries = [\"{primary}\"]\n\
         member_names = [\"partner.example\"]\n{more}"
    )
}

/// A server over a new directory whose first revision holds `zones`, each its apex and its
/// `zone.toml`, started with its witness and the refresh task.
pub(super) fn started(zones: &[(&str, String)]) -> Running {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots(&dir);
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let writer = ConfigManager::open(&roots).unwrap();
    let files = zones
        .iter()
        .map(|(apex, text)| Payload::CreateFile {
            path: super::super::meta_path(apex),
            content: text.clone(),
        })
        .collect();
    writer
        .submit(
            command("zones", Payload::Batch(files)),
            UnixSeconds::new(NOW),
        )
        .unwrap();
    drop(writer);
    boot(dir, NOW + 10, wall_start(), None)
}

/// The sync of the catalog zones of a test: the report that the task stores, and the clock gate
/// that its pace waits for at a start.
pub(super) type Sync = (Arc<arc_swap::ArcSwap<zone::CatalogReports>>, Arc<ClockGate>);

/// A clock gate that trusts the wall clock where `trusted`, and else waits for its witness.
pub(super) fn gate(trusted: bool) -> Arc<ClockGate> {
    let window = match trusted {
        true => Duration::ZERO,
        false => Duration::from_secs(365 * 24 * 3600),
    };
    Arc::new(ClockGate::new(
        SystemTime::UNIX_EPOCH,
        std::time::Instant::now(),
        window,
    ))
}

/// A start over `dir` at `now`, as [`super::super::boot`] starts, with a wall clock that starts at `wall`, and the sync of the catalog
/// zones where `sync` gives it.
pub(super) fn boot(
    dir: tempfile::TempDir,
    now: i64,
    wall: SystemTime,
    sync: Option<Sync>,
) -> Running {
    boot_delayed(
        dir,
        now,
        wall,
        sync,
        &Arc::default(),
        None,
        Extras::default(),
    )
}

/// What a start of these tests holds beside its revision: the TSIG keys that it serves from its
/// start, and the clients that its task asks encrypted primaries with.
#[derive(Clone, Default)]
pub(super) struct Extras {
    pub(super) keys: Option<Arc<arc_swap::ArcSwap<tadoru_core::TsigKeys>>>,
    pub(super) xot: Option<resolver::xot::XotClients>,
}

/// [`boot`], where the publish of the next revision takes ten seconds of the wall clock of the
/// task while `delay` is set, with the keys and the clients of `extras`.
pub(super) fn boot_delayed(
    dir: tempfile::TempDir,
    now: i64,
    wall: SystemTime,
    sync: Option<Sync>,
    delay: &Arc<std::sync::atomic::AtomicBool>,
    releases: Option<tokio::sync::mpsc::Receiver<config::CatalogRelease>>,
    extras: Extras,
) -> Running {
    let roots = roots(&dir);
    let live = Arc::new(Live::starting());
    if let Some(keys) = extras.keys {
        live.serve_tsig_keys(keys);
    }
    let clock = Wall {
        paused: Some((wall, tokio::time::Instant::now())),
    };
    let delayed = Arc::clone(delay);
    let commit = move |_: &settings::Snapshot| {
        if delayed.swap(false, Ordering::SeqCst) {
            clock.shift(10);
        }
    };
    let manager = ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(&live))
        .with_commit(Box::new(commit));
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
    let shared = Arc::new(Shared {
        parents: None,
        manager: Arc::downgrade(&manager),
        state_root: dir.path().join("state"),
        places: Places::default(),
        wall: clock,
        incarnations: std::sync::Mutex::default(),
        stop: Stop::default(),
        hooks: Hooks::default(),
    });
    let tries = Arc::<arc_swap::ArcSwap<CopyTries>>::default();
    let (asks, asking) = tokio::sync::mpsc::channel(crate::learned::ASKS);
    let (notifies, wake) = pipeline::Notifies::new();
    let mut asks_of =
        Asks::new(asking, Arc::clone(&tries), zone::REFRESH_FLOOR).with_notifies(wake);
    if let Some((reports, clock)) = sync {
        asks_of = asks_of.with_catalog_reports(reports, clock);
    }
    if let Some(releases) = releases {
        asks_of = asks_of.with_catalog_releases(releases);
    }
    if let Some(xot) = extras.xot {
        asks_of = asks_of.with_xot(xot);
    }
    let ended = run(&live, Arc::clone(&shared), asks_of, |_| {
        resolver::UpstreamClient::new()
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
        clock: AtomicUsize::new(usize::try_from(now - NOW + 90).unwrap()),
    }
}

/// A record of `owner` in the zone `apex` with `data`.
fn record(owner: &str, apex: &str, data: RData<'static>) -> Record<'static> {
    let owner = match owner {
        "@" => primary::name(apex),
        owner => primary::name(&format!("{owner}.{apex}")),
    };
    Record::new(owner, Class::IN, Ttl::new(0).unwrap(), data)
}

/// The records of the catalog zone `apex` after its SOA: the NS of `invalid.`, the version, a
/// member node at each label of `members` for each name, and `filler` TXT records below `ext`,
/// each of `strings` strings of 255 octets.
pub(super) fn catalog_records(
    apex: &str,
    members: &[(&str, &str)],
    (filler, strings): (usize, usize),
) -> Vec<Record<'static>> {
    let mut records = vec![
        record("@", apex, RData::Ns(primary::name("invalid"))),
        record("version", apex, txt(&[b"2"])),
    ];
    for (label, name) in members {
        let target: Name<'static> = primary::name(name);
        records.push(record(&format!("{label}.zones"), apex, RData::Ptr(target)));
    }
    let long = [b'x'; 255];
    let parts: Vec<&[u8]> = (0..strings).map(|_| &long[..]).collect();
    for at in 0..filler {
        records.push(record(&format!("e{at}.ext"), apex, txt(&parts)));
    }
    records
}

/// The TXT data of `strings`.
fn txt(strings: &[&[u8]]) -> RData<'static> {
    let mut bytes = Vec::new();
    for string in strings {
        bytes.push(u8::try_from(string.len()).unwrap());
        bytes.extend_from_slice(string);
    }
    RData::Txt(TxtData::new(&bytes).unwrap().into_owned())
}

/// The content of a zone of `records`, `per_message` records in each message.
pub(super) fn content(records: Vec<Record<'static>>, per_message: usize) -> Arc<Content> {
    Arc::new(Content {
        records,
        per_message,
        ixfr: None,
    })
}

/// A server of [`started`] with the sync of its catalog zones, whose clock gate trusts the wall
/// clock where `trusted`.
pub(super) fn syncing(zones: &[(&str, String)], trusted: bool) -> Synced {
    syncing_keyed(zones, trusted, None)
}

/// [`syncing`], where the server holds the TSIG keys of `keys` from its start.
pub(super) fn syncing_keyed(
    zones: &[(&str, String)],
    trusted: bool,
    keys: Option<Arc<arc_swap::ArcSwap<tadoru_core::TsigKeys>>>,
) -> Synced {
    syncing_with(zones, trusted, Extras { keys, xot: None })
}

/// [`syncing`], with the keys and the clients of `extras`. A restart keeps the clients.
pub(super) fn syncing_with(zones: &[(&str, String)], trusted: bool, extras: Extras) -> Synced {
    let xot = extras.xot.clone();
    let dir = tempfile::tempdir().unwrap();
    let roots = roots(&dir);
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let writer = ConfigManager::open(&roots).unwrap();
    let files = zones
        .iter()
        .map(|(apex, text)| Payload::CreateFile {
            path: super::super::meta_path(apex),
            content: text.clone(),
        })
        .collect();
    writer
        .submit(
            command("zones", Payload::Batch(files)),
            UnixSeconds::new(NOW),
        )
        .unwrap();
    drop(writer);
    let sync: Sync = (Arc::default(), gate(trusted));
    // The start of a server reads the system clock for the deadline of a copy on the disk, so the
    // wall clock of the task starts at the system clock, in whole seconds.
    let wall = SystemTime::UNIX_EPOCH
        + Duration::from_secs(crate::secondary::seconds(SystemTime::now()).unsigned_abs());
    let delay = Arc::default();
    let (releases, releasing) = tokio::sync::mpsc::channel(64);
    let running = boot_delayed(
        dir,
        NOW + 10,
        wall,
        Some(sync.clone()),
        &delay,
        Some(releasing),
        extras,
    );
    Synced {
        running,
        sync,
        delay,
        releases,
        xot,
    }
}

/// A server with the sync of its catalog zones.
pub(super) struct Synced {
    pub(super) running: Running,
    pub(super) sync: Sync,
    /// The publish of the next revision takes ten seconds of the wall clock while this is set.
    pub(super) delay: Arc<std::sync::atomic::AtomicBool>,
    /// The sender of the releases, as the route of the API holds it.
    pub(super) releases: tokio::sync::mpsc::Sender<config::CatalogRelease>,
    /// The clients of the encrypted primaries, which a restart gives the new start.
    pub(super) xot: Option<resolver::xot::XotClients>,
}

/// The address that the catalog zones of the tests that load their copies by hand name as their
/// primary: nothing answers there, so each try fails, and the copy that a test loads stays.
pub(super) fn nowhere() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9))
}

impl Synced {
    pub(super) fn hooks(&self) -> &crate::secondary::catalog::CatalogHooks {
        &self.running.shared.hooks.catalog
    }

    /// The rounds that ended.
    pub(super) fn rounds(&self) -> usize {
        self.hooks().rounds_ended.load(Ordering::SeqCst)
    }

    /// The submits of the rounds.
    pub(super) fn submits(&self) -> usize {
        self.hooks().submits.load(Ordering::SeqCst)
    }

    /// The wall clock of the task now, in seconds since 1970.
    pub(super) fn wall(&self) -> i64 {
        crate::secondary::seconds(self.running.shared.wall.now())
    }

    /// Wait in real time, with the paused clock held still, until the task followed its first
    /// revision, each deletion of files ended, and each round that started ended and the loop took
    /// its end. The first deletion takes the temporary file of a copy that a test loads by hand
    /// before it. A read of many members takes real time, and the paused clock would run past it.
    pub(super) async fn settle(&self) {
        let end = std::time::Instant::now() + Duration::from_secs(120);
        loop {
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
            let (task, hooks) = (&self.running.shared.hooks, self.hooks());
            let count = |of: &AtomicUsize| of.load(Ordering::SeqCst);
            let follows = count(&task.follows);
            let removals = (count(&task.removals_started), count(&task.removals_ended));
            let rounds = (count(&hooks.rounds_started), count(&hooks.rounds_joined));
            if follows > 0 && removals.0 == removals.1 && rounds.0 == rounds.1 {
                for _ in 0..200 {
                    tokio::task::yield_now().await;
                }
                return;
            }
            assert!(
                std::time::Instant::now() < end,
                "the task does not settle: {follows} revisions followed, and of the deletions \
                 {removals:?} and the rounds {rounds:?} started and ended"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Wait for `done`, with the clock running, at most `most` of virtual time.
    pub(super) async fn until(&self, what: &str, most: Duration, done: impl Fn(&Self) -> bool) {
        let real = std::time::Instant::now() + Duration::from_secs(20);
        let virtual_end = tokio::time::Instant::now() + most;
        while !done(self) {
            assert!(
                std::time::Instant::now() < real && tokio::time::Instant::now() < virtual_end,
                "waited for {what}: {:?}",
                self.sync.0.load()
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Load the copy of the catalog zone `apex` at `serial` that lists `members`, each a label and
    /// a name, by hand, as a transfer from [`nowhere`] loads it.
    pub(super) fn load(&self, apex: &str, serial: u32, members: &[(String, String)]) {
        self.load_with(apex, serial, members, "");
    }

    /// [`Synced::load`], with the lines `more` in the zone too.
    pub(super) fn load_with(
        &self,
        apex: &str,
        serial: u32,
        members: &[(String, String)],
        more: &str,
    ) {
        (self.loader_with(apex, serial, members.to_vec(), more.to_owned()))();
    }

    /// The load of [`Synced::load`], to run later on any thread.
    pub(super) fn loader(
        &self,
        apex: &str,
        serial: u32,
        members: Vec<(String, String)>,
    ) -> impl FnOnce() + Send + 'static {
        self.loader_with(apex, serial, members, String::new())
    }

    fn loader_with(
        &self,
        apex: &str,
        serial: u32,
        members: Vec<(String, String)>,
        more: String,
    ) -> impl FnOnce() + Send + 'static {
        let manager = Arc::clone(&self.running.manager);
        let shared = Arc::clone(&self.running.shared);
        let apex = apex.to_owned();
        move || {
            let mut text = format!(
                "$TTL 0\n@ IN SOA invalid. invalid. {serial} 3600 600 2419200 0\n@ IN NS invalid.\n\
                 version IN TXT \"2\"\n{more}"
            );
            for (label, name) in &members {
                text.push_str(&format!("{label}.zones IN PTR {name}.\n"));
            }
            let id = super::super::zone_id(&apex);
            let name = primary::name(&apex);
            let zone = zone::Zone::read(id.clone(), name.clone(), &text).unwrap();
            let copy =
                zone::copy::Copy::whole(id.clone(), name, zone.holds().cloned().collect()).unwrap();
            let transferred = shared.wall.now();
            let expires = transferred + Duration::from_secs(2_419_200);
            let staged = zone_store::secondary_copies::stage(
                &shared.state_root,
                &id,
                &copy,
                nowhere(),
                transferred,
                expires,
                zone::copy::CopyMark::Off,
            )
            .unwrap();
            let load = config::CopyLoad {
                id,
                copy,
                staged,
                from: nowhere(),
                transferred,
                expires,
                transfer: config::CopyTransfer::Whole,
                deadline: std::time::Instant::now() + Duration::from_secs(600),
                zonemd: settings::zones::ZonemdPolicy::Verify,
            };
            manager
                .zones()
                .load_copy(
                    load,
                    UnixSeconds::new(crate::secondary::seconds(transferred)),
                )
                .unwrap();
        }
    }

    /// The names of the members of the revision in force, below `partner.example`.
    pub(super) fn members(&self) -> std::collections::BTreeSet<String> {
        self.running
            .live
            .snapshot()
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator)
            .map(|zone| zone.apex().to_string())
            .filter(|apex| apex.ends_with(".partner.example."))
            .collect()
    }

    /// The report of the catalog zone `apex`.
    pub(super) fn report(&self, apex: &str) -> Option<zone::catalog::CatalogReport> {
        self.sync
            .0
            .load()
            .catalogs
            .get(&super::super::zone_id(apex))
            .cloned()
    }

    /// The syncs of the ledger whose revision ran or can run.
    pub(super) fn syncs(&self) -> Vec<config::SyncSeen> {
        self.running
            .manager
            .zones()
            .catalog_syncs_after(Revision::new(0))
            .unwrap()
            .rows
            .into_iter()
            .filter(|row| row.ran != config::Ran::Not)
            .collect()
    }

    /// A stop of this server and a start over its directory, `after` past the wall clock of the
    /// stop, with the sync again and the clock gate `gate`.
    pub(super) async fn restarted(self, after: Duration, gate: Arc<ClockGate>) -> Self {
        self.restarted_with(after, gate, 0).await
    }

    /// [`Synced::restarted`], where the clock of the start of the applier, and so of its
    /// recovery, reads `wrong` seconds off the system clock.
    pub(super) async fn restarted_with(
        self,
        after: Duration,
        gate: Arc<ClockGate>,
        wrong: i64,
    ) -> Self {
        let Synced {
            running,
            delay,
            xot,
            ..
        } = self;
        let (releases, releasing) = tokio::sync::mpsc::channel(64);
        let wall = running.shared.wall.now() + after;
        let Running {
            _dir: dir,
            manager,
            live,
            shared,
            ..
        } = running;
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
        // The start of the applier reads the system clock too, so it starts at the system clock,
        // whatever the wall clock of the task reads.
        let now = crate::secondary::seconds(SystemTime::now()) + wrong;
        let sync: Sync = (Arc::default(), gate);
        let running = boot_delayed(
            dir,
            now,
            wall,
            Some(sync.clone()),
            &delay,
            Some(releasing),
            Extras {
                keys: None,
                xot: xot.clone(),
            },
        );
        let server = Synced {
            running,
            sync,
            delay,
            releases,
            xot,
        };
        server.settle().await;
        server
    }
}

/// `count` members, each a label and a name below `partner.example`, of the series `series`.
pub(super) fn named(series: &str, count: usize) -> Vec<(String, String)> {
    (0..count)
        .map(|at| {
            (
                format!("{series}{at}"),
                format!("n{at}.{series}.partner.example"),
            )
        })
        .collect()
}

impl Synced {
    /// Move the wall clock of the task by `seconds`, as a wall clock that jumps does.
    pub(super) fn shift(&self, seconds: i64) {
        self.running.shared.wall.shift(seconds);
    }

    /// Run the paused clock until the wall clock of the task reads `at` in seconds since 1970, in
    /// one step, and let the task settle.
    pub(super) async fn run_to(&self, at: i64) {
        let left = at - self.wall();
        if left > 0 {
            tokio::time::advance(Duration::from_secs(left.unsigned_abs())).await;
        }
        self.settle().await;
    }

    /// The time of the sync of `revision` in the ledger.
    pub(super) fn finished(&self, revision: u64) -> i64 {
        (self
            .syncs()
            .iter()
            .find(|row| row.revision == revision)
            .and_then(|row| row.at)
            .expect("the sync has a time"))
        .value()
    }

    /// The refusals of the report of `apex` for the budget of the witness.
    pub(super) fn budget_refused(&self, apex: &str) -> usize {
        self.report(apex).map_or(0, |report| {
            report
                .refused
                .iter()
                .filter(|refused| *refused.reason() == zone::catalog::Reason::WitnessBudget)
                .count()
                + report.refused_more
        })
    }
}

impl Synced {
    /// The digest of the plan of `apex` that waits, read by hand.
    pub(super) fn held_digest(&self, apex: &str) -> zone::catalog::PlanDigest {
        let read = self
            .running
            .manager
            .zones()
            .catalog_plan(
                &super::super::zone_id(apex),
                0,
                UnixSeconds::new(self.wall()),
            )
            .unwrap();
        match read {
            config::PlanRead::Planned { plan, .. } => match *plan {
                zone::catalog::CatalogPlan::Held(_, held) => *held.digest(),
                other => panic!("no plan waits: {other:?}"),
            },
            other => panic!("no plan: {other:?}"),
        }
    }

    /// Send a release of `digest` for `apex`, and give the end of its answer.
    pub(super) fn send_release(
        &self,
        apex: &str,
        digest: zone::catalog::PlanDigest,
    ) -> tokio::sync::oneshot::Receiver<config::CatalogReleased> {
        self.send_release_on(config::Authority::Socket, apex, digest)
    }

    /// [`Synced::send_release`] on the word `authority`.
    pub(super) fn send_release_on(
        &self,
        authority: config::Authority,
        apex: &str,
        digest: zone::catalog::PlanDigest,
    ) -> tokio::sync::oneshot::Receiver<config::CatalogReleased> {
        let (answer, answered) = tokio::sync::oneshot::channel();
        self.releases
            .try_send(config::CatalogRelease {
                catalog: super::super::zone_id(apex),
                digest,
                authority,
                acting: tadoru_core::Acting::server(),
                reply: Box::new(move |released| {
                    let _ = answer.send(released);
                }),
            })
            .unwrap();
        answered
    }

    /// Release `digest` for `apex`, and wait for its answer within `most` of virtual time.
    pub(super) async fn release(
        &self,
        apex: &str,
        digest: zone::catalog::PlanDigest,
        most: Duration,
    ) -> config::CatalogReleased {
        self.released(self.send_release(apex, digest), most).await
    }

    /// The answer of a release that was sent, within `most` of virtual time.
    pub(super) async fn released(
        &self,
        mut answered: tokio::sync::oneshot::Receiver<config::CatalogReleased>,
        most: Duration,
    ) -> config::CatalogReleased {
        let real = std::time::Instant::now() + Duration::from_secs(20);
        let end = tokio::time::Instant::now() + most;
        loop {
            if let Ok(answer) = answered.try_recv() {
                return answer;
            }
            assert!(
                std::time::Instant::now() < real && tokio::time::Instant::now() < end,
                "the release got no answer"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}
