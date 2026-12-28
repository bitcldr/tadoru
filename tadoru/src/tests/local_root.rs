//! The local root in the binary: which walk reads the slot, the slot of the refresh task, and the
//! flush and the delete after a withdraw of the walk, at a run and at its stop.
//!
//! A server of the test runs the walk, the refresh task, the cache snapshot and the loop of the
//! withdraws as the binary wires them, over a configuration root and a state root of the test. Its
//! walk asks the source, the root server and the servers of `com` and `net` of `scratch` on
//! loopback, through the routes of the walk.

mod api_read;
mod left;
mod scratch;
mod steps;

use super::*;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::SystemTime;

use dns_proto::{Class, Edns, Message, Opcode, Question, Rcode, RecordType};
use resolver::local_root::{CopyGeneration, Origin, Unused, Validating};
use tadoru_core::ClockGate;
use tadoru_core::cached::Flush;
use zone::copy::{CopyOutcome, CopyState};

use crate::local_root::{Withdraws, each_withdraw, watch_withdraws, withdrawn};
use crate::secondary_refresh::Refresh;
use scratch::{COM_SERVER, Fault, NET_SERVER, ROOT_SERVER, Scratch, Server, Source};

/// The serial of the first copy of every test.
const SERIAL: u32 = 2_026_121_501;

/// The id of the local root of every test.
fn root_id() -> zone::ZoneId {
    zone::ZoneId::new("root").unwrap()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
}

fn command(name: &str, payload: config::Payload) -> config::Command {
    config::Command {
        id: config::CommandId::new(name).unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    }
}

fn unix_now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// A clock gate that trusts the wall clock: its floor is a day before it, and a witness came.
fn trusted() -> Arc<ClockGate> {
    let gate = ClockGate::new(
        SystemTime::now() - Duration::from_secs(86_400),
        std::time::Instant::now(),
        Duration::ZERO,
    );
    gate.witness();
    Arc::new(gate)
}

/// Wait for `done`, at most `most` of real time. Whether it came.
async fn within(most: Duration, done: impl Fn() -> bool) -> bool {
    let end = std::time::Instant::now() + most;
    while !done() {
        if std::time::Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    true
}

/// The bits of a question that a test sets: AD, and DO in its OPT record. CD stays clear.
#[derive(Clone, Copy)]
struct Bits {
    ad: bool,
    dnssec: bool,
}

/// AD set and DO clear, as `dig` asks by default.
const AD: Bits = Bits {
    ad: true,
    dnssec: false,
};
/// AD and DO set.
const DO: Bits = Bits {
    ad: true,
    dnssec: true,
};
/// AD, DO and CD clear.
const CLEAR: Bits = Bits {
    ad: false,
    dnssec: false,
};

/// How the refresh task of a server of the test starts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Task {
    /// No task: the test installs in the slot by hand.
    None,
    /// Through `Refresh::of`, as the binary starts it.
    Of,
    /// Through `Refresh::with_asks`, with an end of the asks that the test keeps.
    WithAsks,
}

/// The loop of the withdraws of a server of the test.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Loop {
    /// None: the test starts its own over `withdrawn`.
    None,
    /// `watch_withdraws`, as `spawn_routes` starts it.
    Binary,
}

/// The servers on loopback that the walk asks.
struct Servers {
    root: Server,
    com: Server,
    net: Server,
}

/// A server of the test: a revision with the local root of `source`, the walk, the task, the cache
/// snapshot and the loop of the withdraws.
struct Rig {
    dir: tempfile::TempDir,
    manager: Arc<config::ConfigManager>,
    live: Arc<settings::Live>,
    reload: Arc<Reload>,
    gate: Arc<ClockGate>,
    anchors: Arc<resolver::Anchors>,
    snapshots: Option<snapshots::Snapshots>,
    withdraws: Option<Withdraws>,
    watching: Option<tasks::secondary::Watching>,
    copies: Option<api::CopyRefresh>,
    asks: Option<tokio::sync::mpsc::Sender<zone::RefreshAsk>>,
    _notifies: pipeline::Notifies,
    servers: Servers,
    source: Source,
    scratch: Scratch,
    /// The count of the commands, for their times.
    commands: AtomicU64,
}

/// How long after the start of a try an ask of a test can start another. The floor of the server is
/// a minute, and no test here is about its length.
const FLOOR: Duration = Duration::from_secs(1);

/// What a server of the test starts with.
struct Start {
    fault: Fault,
    gate: Arc<ClockGate>,
    task: Task,
    watch: Loop,
    /// The minutes between two writes of the cache snapshot, from the start of its task.
    snapshot_minutes: u32,
    /// How long each of those minutes lasts.
    snapshot_minute: Duration,
    /// The seconds of EDNS EXPIRE that the source sends in each transfer, where it sends one.
    expire: Option<u32>,
}

impl Start {
    fn new(fault: Fault, task: Task, watch: Loop) -> Self {
        Self {
            fault,
            gate: trusted(),
            task,
            watch,
            snapshot_minutes: 60,
            snapshot_minute: snapshots::MINUTE,
            expire: None,
        }
    }
}

/// The text of `zones/root/zone.toml` for the source at `source`.
fn root_toml(source: SocketAddr, more: &str) -> String {
    format!("name = \".\"\nkind = \"local_root\"\nprimaries = [\"{source}\"]\n{more}")
}

/// The `server.toml` of every test: the walk from the one hint of the root server, which
/// validates, with no shortened names.
const SERVER: &str = "resolution = \"recurse\"\nroot_hints = [\"192.0.2.1\"]\n\
                      qname_minimization = \"off\"\n";

impl Rig {
    /// A new server whose source serves the root at [`SERIAL`] with `start.fault`.
    fn start(runtime: &tokio::runtime::Runtime, start: Start) -> Self {
        let scratch = Scratch::new();
        let (source, servers) = runtime.block_on(async {
            let source = Source::new().await;
            source.serve(scratch.zone(SERIAL, start.fault));
            if let Some(seconds) = start.expire {
                source.expire_in(seconds);
            }
            let truth = scratch.zone(SERIAL, Fault::None);
            let servers = Servers {
                root: Server::root(&truth).await,
                com: Server::authority(scratch.com_answers()).await,
                net: Server::authority(scratch::net_answers()).await,
            };
            (source, servers)
        });
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_of(&dir);
        config::prepare(&roots).unwrap();
        state::testing::state_file(&roots.state.path).unwrap();
        let writer = config::ConfigManager::open(&roots).unwrap();
        let files = vec![
            config::Payload::CreateFile {
                path: PathBuf::from("zones/root/zone.toml"),
                content: root_toml(source.address(), ""),
            },
            config::Payload::ReplaceFile {
                path: PathBuf::from("server.toml"),
                content: String::from(SERVER),
            },
            config::Payload::ReplaceFile {
                path: PathBuf::from("node.toml"),
                content: format!("cache_snapshot_minutes = {}\n", start.snapshot_minutes),
            },
        ];
        writer
            .submit(
                command("local-root", config::Payload::Batch(files)),
                UnixSeconds::new(unix_now()),
            )
            .unwrap();
        drop(writer);
        Self::boot(runtime, dir, (scratch, source, servers), start)
    }

    /// A start over `dir`, as the binary starts: the revision of the files, the walk, the cache
    /// snapshot, the loop of the withdraws, then the refresh task.
    fn boot(
        runtime: &tokio::runtime::Runtime,
        dir: tempfile::TempDir,
        (scratch, source, servers): (Scratch, Source, Servers),
        start: Start,
    ) -> Self {
        let roots = roots_of(&dir);
        let live = Arc::new(settings::Live::starting());
        let manager = config::ConfigManager::open(&roots)
            .unwrap()
            .with_live(Arc::clone(&live));
        manager
            .witness()
            .open_witness(UnixSeconds::new(unix_now()))
            .unwrap();
        manager.recover(UnixSeconds::new(unix_now())).unwrap();
        let running = manager.verified_current().unwrap().unwrap();
        let snapshot = manager.snapshot_of(running).unwrap();
        manager
            .zones()
            .replay_and_publish(snapshot, |snapshot| {
                live.publish(snapshot);
                Ok::<(), config::CommandError>(())
            })
            .unwrap();
        let anchors = scratch.anchors();
        // One gate for the walk, the task and the reload, and the anchors of the scratch root, as
        // `build_reload` makes them.
        let reload = Arc::new(Reload {
            walking: std::sync::Mutex::new(Walking {
                clock: Some(Arc::clone(&start.gate)),
                anchors: Arc::clone(&anchors),
                ..Walking::default()
            }),
            clock: Arc::clone(&start.gate),
            ..test_reload(runtime, &roots.config.path)
        });
        let (notifies, wake) = pipeline::Notifies::new();
        let mut rig = Self {
            dir,
            manager: Arc::new(manager),
            live,
            reload,
            gate: start.gate,
            anchors,
            snapshots: None,
            withdraws: None,
            watching: None,
            copies: None,
            asks: None,
            _notifies: notifies,
            servers,
            source,
            scratch,
            commands: AtomicU64::new(0),
        };
        rig.serve(runtime);
        let _entered = runtime.enter();
        let snapshots = snapshots::Snapshots::start(
            runtime.handle(),
            rig.reload.service.clone(),
            Arc::clone(&rig.reload.cache),
            Arc::clone(&rig.live),
            Arc::clone(&rig.gate),
            &rig.roots().state.path,
            start.snapshot_minute,
        );
        if start.watch == Loop::Binary {
            rig.withdraws = Some(watch_withdraws(runtime.handle(), &rig.reload, &snapshots));
        }
        rig.snapshots = Some(snapshots);
        let state_root = rig.roots().state.path.clone();
        match start.task {
            Task::None => {}
            Task::Of => {
                let (copies, refresh) = Refresh::of(&rig.reload, wake);
                rig.watching = Some(refresh.start(&rig.live, &rig.manager, state_root));
                rig.copies = Some(copies);
            }
            Task::WithAsks => {
                let (sender, receiver) = tokio::sync::mpsc::channel(8);
                let tries: Arc<arc_swap::ArcSwap<zone::copy::CopyTries>> = Arc::default();
                rig.copies = Some(api::CopyRefresh::new(
                    sender.clone(),
                    api::Published::new(Arc::clone(&tries)),
                ));
                let asks = tasks::secondary::Asks::new(receiver, tries, FLOOR);
                let refresh = Refresh::with_asks(&rig.reload, wake, asks);
                rig.watching = Some(refresh.start(&rig.live, &rig.manager, state_root));
                rig.asks = Some(sender);
            }
        }
        rig
    }

    /// Serve the revision in force of `live`.
    fn serve(&self, runtime: &tokio::runtime::Runtime) {
        let snapshot = self.live.snapshot();
        self.serve_snapshot(runtime, &snapshot);
    }

    /// Serve `snapshot` with the settings that the reload builds for it, and the routes of the
    /// servers on loopback added to the walk of the root. Whether the walk is the walk of the root.
    fn serve_snapshot(
        &self,
        runtime: &tokio::runtime::Runtime,
        snapshot: &settings::Snapshot,
    ) -> bool {
        let _entered = runtime.enter();
        let mut settings = self.reload.settings_for(snapshot);
        let routes = [
            self.servers.root.route(ROOT_SERVER),
            self.servers.com.route(COM_SERVER),
            self.servers.net.route(NET_SERVER),
        ];
        let mut rooted = false;
        settings.walk = settings.walk.map(|walk| match walk {
            pipeline::WalkBase::Root(walk) => {
                rooted = true;
                pipeline::WalkBase::Root(
                    routes
                        .iter()
                        .fold(walk, |walk, (at, to)| walk.with_route(*at, *to)),
                )
            }
            stubs => stubs,
        });
        self.reload.service.reload(snapshot.revision, settings);
        rooted
    }

    /// A revision of `payload`, as an edit of the configuration root makes it, which the check of
    /// a hand edit would refuse for the `zone.toml` of a local root.
    fn revise(&self, name: &str, payload: config::Payload) {
        config::uncheck_hand_edits_for_tests();
        let at = unix_now() + i64::try_from(self.commands.fetch_add(1, Ordering::SeqCst)).unwrap();
        self.manager
            .submit(command(name, payload), UnixSeconds::new(at))
            .unwrap();
    }

    /// The roots of the directory of this server.
    fn roots(&self) -> Roots {
        roots_of(&self.dir)
    }

    fn slot(&self) -> Arc<resolver::LocalRoot> {
        Arc::clone(&self.reload.walking.lock().unwrap().local_root)
    }

    /// The count of the withdraws of the walk.
    fn withdrawn(&self) -> u64 {
        *self.slot().withdraws().borrow()
    }

    /// What the slot reports now, with the anchors and the clock gate of the run.
    fn report(&self) -> resolver::LocalRootReport {
        let now = SystemTime::now();
        let anchors = self.anchors.load();
        let wall = resolver::Wall::of(self.gate.clock(now, std::time::Instant::now()), now, false);
        self.slot().report(
            now,
            Some(Validating {
                anchors: &anchors,
                wall,
            }),
        )
    }

    /// The serial of the copy in force, or why none is.
    fn in_force(&self) -> Result<u32, Unused> {
        let report = self.report();
        match report.unused {
            Some(unused) => Err(unused),
            None => Ok(report.serial.unwrap().value()),
        }
    }

    /// Wait until the copy at `serial` is in force, at most 30 seconds.
    async fn until_in_force(&self, serial: u32) {
        let came = within(Duration::from_secs(30), || self.in_force() == Ok(serial)).await;
        assert!(
            came,
            "the copy at {serial} is not in force: {:?}, {:?}",
            self.in_force(),
            self.copies
                .as_ref()
                .map(|copies| copies.tries().zones.clone())
        );
    }

    /// The answer of the server to `name` of `rtype`, asked with `bits` from a client on
    /// loopback.
    async fn ask(&self, name: &str, rtype: RecordType, bits: Bits) -> Message<'static> {
        let question = Question {
            name: scratch::name(name),
            qtype: rtype,
            qclass: Class::IN,
        };
        let mut query = Message::query(0x4c52, Opcode::QUERY, question);
        query.flags = query
            .flags
            .with_recursion_desired(true)
            .with_authentic_data(bits.ad);
        let mut edns = Edns::new(1232);
        edns.dnssec_ok = bits.dnssec;
        query.edns = Some(edns);
        let mut wire = Vec::new();
        query.write(&mut wire).unwrap();
        let context = pipeline::QueryContext::new(
            pipeline::PeerAddress::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 5353))).unwrap(),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
            pipeline::Transport::Udp,
            1232,
            pipeline::Relays::Ip {
                proxy_header: false,
                http: None,
            },
        );
        let mut out = Vec::new();
        self.reload.service.handle(&wire, context, &mut out).await;
        Message::parse(&out).unwrap().into_owned()
    }

    /// Flush every store of the service, as the cache route does for everything.
    fn flush(&self) {
        let _ = self.reload.service.flush(&Flush::All);
    }

    /// Whether the cache holds an answer at `name`.
    fn cached(&self, name: &str) -> bool {
        let page = tadoru_core::cached::Page::new(10, None).unwrap();
        !self
            .reload
            .service
            .survey(&scratch::name(name), &page, std::time::Instant::now())
            .entries
            .is_empty()
    }

    /// Whether the store of the walk holds the cut at `name`.
    fn cut(&self, name: &str) -> bool {
        let page = tadoru_core::cached::Page::new(10, None).unwrap();
        self.reload
            .service
            .survey(&scratch::name(name), &page, std::time::Instant::now())
            .delegation
            .is_some()
    }

    /// The file of the cache snapshot.
    fn snapshot_file(&self) -> PathBuf {
        self.roots().state.path.join("cache").join("snapshot.bin")
    }

    /// Write a file of the cache snapshot that no load reads, as a file that a write left.
    fn plant_snapshot(&self) {
        let file = self.snapshot_file();
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"a snapshot of the test").unwrap();
    }
}

fn roots_of(dir: &tempfile::TempDir) -> Roots {
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    }
}

/// An expiry that never passes, for a copy that a test installs by hand.
struct Never;

impl resolver::CopyExpiry for Never {
    fn expired(&self, _now: SystemTime) -> bool {
        false
    }
}

/// A move of the watch before the loop first polls it still runs the action, and the loop
/// ends when the slot drops. Break: the loop marks the value seen before it starts, as a
/// subscribe inside the task does.
#[test]
fn a_withdraw_before_the_first_poll_runs_the_action() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (slot, withdraws) = tokio::sync::watch::channel(0u64);
        let acts: Arc<AtomicUsize> = Arc::default();
        let counted = Arc::clone(&acts);
        let looping = tokio::spawn(each_withdraw(withdraws, move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
            std::future::ready(())
        }));
        // The spawned loop has not run yet: this thread did not yield.
        slot.send_modify(|count| *count += 1);
        assert!(
            within(Duration::from_secs(5), || acts.load(Ordering::SeqCst) == 1).await,
            "the move before the first poll ran no action"
        );
        drop(slot);
        tokio::time::timeout(Duration::from_secs(5), looping)
            .await
            .expect("the loop ends with the slot")
            .unwrap();
    });
}

/// A move while an action runs gives a second action, with the count of the second move.
/// Breaks: the loop marks the value seen after the action; the loop runs one action and
/// ends.
#[test]
fn a_withdraw_during_an_action_runs_it_again() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (slot, withdraws) = tokio::sync::watch::channel(0u64);
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let (began, mut begun) = tokio::sync::mpsc::unbounded_channel();
        let seen: Arc<std::sync::Mutex<Vec<u64>>> = Arc::default();
        let (held, counted) = (Arc::clone(&release), Arc::clone(&seen));
        let _looping = tokio::spawn(each_withdraw(withdraws, move |count| {
            let (held, counted, began) = (Arc::clone(&held), Arc::clone(&counted), began.clone());
            async move {
                let _ = began.send(count);
                held.acquire().await.unwrap().forget();
                counted.lock().unwrap().push(count);
            }
        }));
        slot.send_modify(|count| *count += 1);
        let first = tokio::time::timeout(Duration::from_secs(5), begun.recv()).await;
        assert_eq!(first, Ok(Some(1)), "the first action began");
        // The first action holds: this move comes while it runs.
        slot.send_modify(|count| *count += 1);
        release.add_permits(2);
        assert!(
            within(Duration::from_secs(5), || seen.lock().unwrap().len() == 2).await,
            "the move during the action ran no second action: {:?}",
            seen.lock().unwrap()
        );
        assert_eq!(*seen.lock().unwrap(), vec![1, 2]);
    });
}

/// The walk of a revision reads the slot only where the revision makes its local root usable,
/// and the walk of each revision after a reload reads it again. A copy is installed by hand, and no
/// task runs. Each case flushes every store first and asks a name of its own, so no answer or
/// denial of a case before it answers. Breaks: the slot whatever the use (the zone that is off
/// reads the copy); no slot (the usable revision asks the root server); the slot only
/// where no walk came before (the revision after the reload asks the root server).
#[test]
fn only_a_walk_of_a_usable_local_root_reads_the_copy() {
    let runtime = runtime();
    let rig = Rig::start(&runtime, Start::new(Fault::None, Task::None, Loop::Binary));
    let copy = rig.scratch.zone(SERIAL, Fault::None);
    let index = Arc::new(resolver::RootIndex::build(&copy).unwrap());
    rig.slot()
        .install(index, Arc::new(Never), CopyGeneration::new(1), Origin::Load)
        .unwrap();
    assert_eq!(rig.in_force(), Ok(SERIAL));
    let asked = |rig: &Rig, label: &str| -> (Rcode, usize) {
        rig.flush();
        let before = rig.servers.root.queries();
        let answer = runtime.block_on(rig.ask(&format!("{label}."), RecordType::A, AD));
        (answer.rcode(), rig.servers.root.queries() - before)
    };

    // The revision of the start, usable.
    assert_eq!(asked(&rig, "no-such-tld-1"), (Rcode::NXDOMAIN, 0));

    // A reload to a revision that keeps the local root and changes another setting.
    rig.revise(
        "hedge",
        config::Payload::ReplaceFile {
            path: PathBuf::from("server.toml"),
            content: format!("{SERVER}hedge = false\n"),
        },
    );
    rig.serve(&runtime);
    assert_eq!(asked(&rig, "no-such-tld-2"), (Rcode::NXDOMAIN, 0));

    // The zone turned off.
    rig.revise(
        "off",
        config::Payload::ReplaceFile {
            path: PathBuf::from("zones/root/zone.toml"),
            content: root_toml(rig.source.address(), "enabled = false\n"),
        },
    );
    rig.serve(&runtime);
    let (code, root) = asked(&rig, "no-such-tld-3");
    assert_eq!(code, Rcode::NXDOMAIN);
    assert!(root > 0, "a walk of a zone that is off read the copy");

    // No local root, and a server that does not validate, each in a snapshot of its own.
    let usable = {
        rig.revise(
            "on",
            config::Payload::ReplaceFile {
                path: PathBuf::from("zones/root/zone.toml"),
                content: root_toml(rig.source.address(), ""),
            },
        );
        rig.live.snapshot()
    };
    let none = settings::Snapshot {
        local_root: None,
        ..(*usable).clone()
    };
    rig.serve_snapshot(&runtime, &none);
    let (_, root) = asked(&rig, "no-such-tld-4");
    assert!(
        root > 0,
        "a walk of a revision with no local root read the copy"
    );
    let server_of = |text: &str| {
        let raw: settings::raw::Server = toml::from_str(text).unwrap();
        settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap()
    };
    let not_validating = settings::Snapshot {
        server: server_of(&format!("{SERVER}dnssec_validation = false\n")),
        ..(*usable).clone()
    };
    rig.serve_snapshot(&runtime, &not_validating);
    let (_, root) = asked(&rig, "no-such-tld-5");
    assert!(root > 0, "a walk with no validator read the copy");

    // A server that forwards walks from no root.
    let forwarding = settings::Snapshot {
        server: server_of("forwarders = [\"192.0.2.99\"]\n"),
        ..(*usable).clone()
    };
    assert!(!rig.serve_snapshot(&runtime, &forwarding));

    // Back to the usable revision: the copy again.
    rig.serve_snapshot(&runtime, &usable);
    assert_eq!(asked(&rig, "no-such-tld-6"), (Rcode::NXDOMAIN, 0));
}

/// Steps 1 and 2 of the scratch root on loopback. The task that `Refresh::of` starts loads the
/// copy, and the walk reads it from the same slot. A name under `com` is Secure, a name under
/// `net` is proven Insecure, and a TLD that does not exist is NXDOMAIN from the copy with AD set by
/// the pipeline, for a request with AD set and DO and CD clear. The root server is asked nothing.
/// Breaks: the task takes a slot of its own; the task takes the built-in anchors (`apex: keys`);
/// the task takes a gate that reads the wall clock as wrong (`apex: clock`); a walk given no slot.
#[test]
fn the_task_loads_the_copy_and_the_walk_answers_from_it() {
    let runtime = runtime();
    let rig = Rig::start(&runtime, Start::new(Fault::None, Task::Of, Loop::Binary));
    runtime.block_on(async {
        rig.until_in_force(SERIAL).await;
        // The read of the zone says the same, through the end of the refresh that the binary
        // makes, once the report of the task names the local root.
        let read = rig.until_read(Duration::from_secs(10), None).await;
        assert_eq!(read["in_use"], true, "{read}");
        assert_eq!(read["serial"], SERIAL, "{read}");
        // What the task saw: a copy that loaded, with no refusal.
        let tries = rig.copies.as_ref().unwrap().tries();
        assert_eq!(tries.state_of(&root_id()), CopyState::Fresh);
        let last = tries.zones[&root_id()].last_try.clone().unwrap();
        assert_eq!(last.outcome(), CopyOutcome::Loaded, "{}", last.detail());

        let www = rig.ask("www.com.", RecordType::A, AD).await;
        assert_eq!(www.rcode(), Rcode::NOERROR);
        assert!(www.flags.authentic_data(), "www.com is Secure");
        let net = rig.ask("www.net.", RecordType::A, AD).await;
        assert_eq!(net.rcode(), Rcode::NOERROR);
        assert!(!net.answers.is_empty());
        assert!(!net.flags.authentic_data(), "www.net is Insecure");

        // The test of AD that the walk leaves to the binary.
        let absent = rig.ask("no-such-tld.", RecordType::A, AD).await;
        assert_eq!(absent.rcode(), Rcode::NXDOMAIN);
        assert!(
            absent.flags.authentic_data(),
            "the denial of the copy is Secure"
        );
        assert!(
            absent
                .authorities
                .iter()
                .all(|record| record.record_type() != RecordType::NSEC)
        );
        let proven = rig.ask("no-such-tld-2.", RecordType::A, DO).await;
        assert_eq!(proven.rcode(), Rcode::NXDOMAIN);
        assert!(proven.flags.authentic_data());
        assert!(
            proven
                .authorities
                .iter()
                .any(|record| record.record_type() == RecordType::NSEC),
            "{proven:?}"
        );
        // RFC 6840 section 5.8: AD for a client that set DO or AD alone.
        let plain = rig.ask("no-such-tld-3.", RecordType::A, CLEAR).await;
        assert_eq!(plain.rcode(), Rcode::NXDOMAIN);
        assert!(!plain.flags.authentic_data());

        assert_eq!(rig.servers.root.queries(), 0, "the root server was asked");
        assert_eq!(rig.source.transfers(), 1);
    });
}

/// A withdraw of the walk flushes every store and deletes the cache snapshot. A copy whose
/// signature over the DS set of `com` is broken loads, and `www.com` withdraws it. The file goes,
/// the answer of `www.net` and the cut of `net` go, and the next `www.net` asks the root server for
/// the referral of `net`. Beside it, the control: no withdraw, and the file, the answer and the cut
/// stay. Breaks: the loop reads the withdraws of a new slot; a flush of `www.com.` alone;
/// no delete.
#[test]
fn a_withdraw_flushes_the_cache_and_deletes_the_snapshot() {
    for fault in [Fault::BrokenDs, Fault::None] {
        let runtime = runtime();
        let rig = Rig::start(&runtime, Start::new(fault, Task::Of, Loop::Binary));
        runtime.block_on(async {
            rig.until_in_force(SERIAL).await;
            let net = rig.ask("www.net.", RecordType::A, AD).await;
            assert_eq!(net.rcode(), Rcode::NOERROR);
            assert!(rig.cached("www.net.") && rig.cut("net."));
            rig.plant_snapshot();
            assert!(rig.snapshot_file().exists());

            let www = rig.ask("www.com.", RecordType::A, AD).await;
            assert_eq!(www.rcode(), Rcode::NOERROR, "{fault:?}");
            assert!(www.flags.authentic_data(), "{fault:?}");
            if fault == Fault::None {
                assert_eq!(rig.withdrawn(), 0);
                assert!(rig.snapshot_file().exists());
                assert!(rig.cached("www.net.") && rig.cut("net."));
                assert_eq!(rig.servers.root.queries(), 0);
                return;
            }
            assert_eq!(rig.withdrawn(), 1);
            assert!(rig.servers.root.queries() > 0, "the question asked again");
            assert!(
                within(Duration::from_secs(5), || !rig.snapshot_file().exists()).await,
                "the withdraw left the snapshot"
            );
            assert!(
                !rig.cached("www.net."),
                "the answer of the withdrawn copy stays"
            );
            assert!(!rig.cut("net."), "the cut of the withdrawn copy stays");
            let before = rig.servers.root.queries();
            let again = rig.ask("www.net.", RecordType::A, AD).await;
            assert_eq!(again.rcode(), Rcode::NOERROR);
            assert!(
                rig.servers.root.queries() > before,
                "the referral of net came from the cache"
            );
        });
    }
}

/// A server of the test over the state root of `rig`, with a cache of its own that the snapshot
/// task fills from the file, and whether an answer came back from it within `most`.
fn restores(runtime: &tokio::runtime::Runtime, rig: &Rig, most: Duration) -> bool {
    let cache = Arc::new(cache::Cache::new(
        TtlLimits::default(),
        cache::StaleLimits::OFF,
        1 << 20,
    ));
    let service = DnsService::new().with_cache(Arc::clone(&cache));
    {
        let _entered = runtime.enter();
        let settings = rig.reload.settings_for(&rig.live.snapshot());
        service.reload(rig.live.snapshot().revision, settings);
    }
    let started = snapshots::Snapshots::start(
        runtime.handle(),
        service,
        Arc::clone(&cache),
        Arc::clone(&rig.live),
        trusted(),
        &rig.roots().state.path,
        snapshots::MINUTE,
    );
    let came = runtime.block_on(within(most, || !cache.is_empty()));
    drop(started);
    came
}

/// The stop of a server whose last withdraw the loop did not delete, in the order of the stop of
/// the binary: the snapshot task stops with its last write, then the runtime, then the stop settles
/// the file. In the first case the action of a withdraw holds until the snapshot task wrote its last
/// file and ended. In the second, a withdraw of the loop of the binary comes after the snapshot
/// task ended, so its delete finds no task. Each leaves no file after the stop, so a start restores
/// no answer of the withdrawn copy. The control holds no withdraw: the file stays, and a start
/// restores its answers. Breaks: no delete at the stop; the count stored before the delete; the
/// count of the stop read from a new slot.
#[test]
fn the_stop_deletes_a_snapshot_that_a_withdraw_left() {
    for case in ["held", "after", "control"] {
        let runtime = runtime();
        let fault = match case {
            "control" => Fault::None,
            _ => Fault::BrokenDs,
        };
        let watch = match case {
            "held" => Loop::None,
            _ => Loop::Binary,
        };
        let mut rig = Rig::start(&runtime, Start::new(fault, Task::Of, watch));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let acted: Arc<AtomicUsize> = Arc::default();
        if case == "held" {
            // The loop of the binary, with a hold before each action.
            let snapshots = rig.snapshots.as_ref().unwrap();
            let withdraws = Withdraws::new(rig.slot().withdraws(), snapshots.fence());
            let (service, deleter, deleted) = (
                rig.reload.service.clone(),
                snapshots.deleter(),
                withdraws.deleted(),
            );
            let (held, done) = (Arc::clone(&release), Arc::clone(&acted));
            runtime.spawn(each_withdraw(rig.slot().withdraws(), move |count| {
                let (service, deleter, deleted) =
                    (service.clone(), deleter.clone(), Arc::clone(&deleted));
                let (held, done) = (Arc::clone(&held), Arc::clone(&done));
                async move {
                    held.acquire().await.unwrap().forget();
                    withdrawn(count, service, deleter, deleted).await;
                    done.fetch_add(1, Ordering::SeqCst);
                }
            }));
            rig.withdraws = Some(withdraws);
        }
        runtime.block_on(async {
            rig.until_in_force(SERIAL).await;
            let net = rig.ask("www.net.", RecordType::A, AD).await;
            assert_eq!(net.rcode(), Rcode::NOERROR);
        });
        let stop_snapshots = |rig: &mut Rig| {
            rig.snapshots.take().unwrap().stop(&runtime);
            assert!(rig.snapshot_file().exists(), "{case}: the last snapshot");
        };
        if case == "after" {
            stop_snapshots(&mut rig);
        }
        runtime.block_on(async {
            let www = rig.ask("www.com.", RecordType::A, AD).await;
            assert_eq!(www.rcode(), Rcode::NOERROR);
        });
        match case {
            "control" => assert_eq!(rig.withdrawn(), 0),
            _ => assert_eq!(rig.withdrawn(), 1, "{case}"),
        }
        if case != "after" {
            stop_snapshots(&mut rig);
        }
        match case {
            "held" => {
                release.add_permits(1);
                let came = runtime.block_on(within(Duration::from_secs(10), || {
                    acted.load(Ordering::SeqCst) == 1
                }));
                assert!(came, "the action of the withdraw");
            }
            "after" => {
                let came =
                    runtime.block_on(within(Duration::from_secs(10), || !rig.cached("www.net.")));
                assert!(came, "the flush of the withdraw");
            }
            _ => {}
        }
        // The stop of the binary: the runtime stops, then the stop settles the file.
        runtime.shutdown_timeout(Duration::from_secs(1));
        rig.withdraws
            .as_ref()
            .unwrap()
            .settle(&rig.roots().state.path);
        let after = self::runtime();
        match case {
            "control" => {
                assert!(rig.snapshot_file().exists());
                assert!(
                    restores(&after, &rig, Duration::from_secs(10)),
                    "the control restores nothing, so the cases below prove nothing"
                );
            }
            _ => {
                assert!(
                    !rig.snapshot_file().exists(),
                    "{case}: the stop left the file"
                );
                assert!(!restores(&after, &rig, Duration::from_secs(3)), "{case}");
            }
        }
    }
}

/// A periodic writer of the snapshot that read the answers of the copy, then holds before its
/// temporary file, outlives the stop. The walk withdraws the copy, the stop of the snapshot task
/// passes its deadline behind the held write, and the stop of the runtime leaves the write on its
/// thread. The stop then settles the file. Once released, the write renames nothing, so no file
/// comes back and a start restores nothing. Breaks: the writer ignores the fence; the last delete
/// does not close the fence; the stop deletes the file without the fence.
#[test]
fn a_writer_that_outlives_the_stop_puts_no_snapshot_back() {
    let runtime = runtime();
    let start = Start {
        snapshot_minutes: 1,
        snapshot_minute: Duration::from_secs(2),
        ..Start::new(Fault::BrokenDs, Task::Of, Loop::Binary)
    };
    let mut rig = Rig::start(&runtime, start);
    runtime.block_on(async {
        rig.until_in_force(SERIAL).await;
        let net = rig.ask("www.net.", RecordType::A, AD).await;
        assert_eq!(net.rcode(), Rcode::NOERROR);
    });
    // A write comes every 2 seconds. The hold comes after the answer of `www.net` that the copy
    // proved, so the write that it holds read that answer.
    let hold = tasks::snapshots::hold_writes_for_tests(&rig.roots().state.path);
    assert!(
        hold.reached(Duration::from_secs(30)),
        "no periodic write reached its hold"
    );
    runtime.block_on(async {
        let www = rig.ask("www.com.", RecordType::A, AD).await;
        assert_eq!(www.rcode(), Rcode::NOERROR);
        assert_eq!(rig.withdrawn(), 1);
        let came = within(Duration::from_secs(10), || !rig.cached("www.net.")).await;
        assert!(came, "the flush of the withdraw");
    });
    // The stop: the last write waits behind the held one past its deadline, then the runtime goes
    // and leaves the held write on its thread.
    rig.snapshots.take().unwrap().stop(&runtime);
    runtime.shutdown_timeout(Duration::from_secs(1));
    let state_root = rig.roots().state.path;
    rig.withdraws.as_ref().unwrap().settle(&state_root);
    assert!(!rig.snapshot_file().exists(), "the stop left the file");
    hold.release();
    assert!(hold.ended(Duration::from_secs(10)), "the held write ended");
    assert!(
        !rig.snapshot_file().exists(),
        "the held write put its file back"
    );
    assert!(!state_root.join("cache").join("snapshot.bin.tmp").exists());
    let after = self::runtime();
    assert!(!restores(&after, &rig, Duration::from_secs(3)));
}
