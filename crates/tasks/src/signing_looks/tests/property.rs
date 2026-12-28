//! Random rollovers of the ZSK on the real parts: the look of the task, the clock of the waits, the
//! store on a disk, the manager and its steps. The network, the key files and the clock of the host
//! are of the test, and [`truth::Truth`] says what is true outside, with no word of the code.
//!
//! The manager runs on one thread, because signing is open on the thread of the test alone. A look
//! makes its writes on the blocking pool, as in the server.

use std::panic::{AssertUnwindSafe, catch_unwind};

use config::{Payload, Renewed, Roots, Source, ThawSerial};
use settings::live::Live;
use signer::{RolloverStage, ZoneAnswers};
use state::{HoldWord, OverrideWay, RanBefore, RanPointer, RestoreId, RestoreSigning};
use tadoru_core::rights::Authority;
use tadoru_core::{Acting, ChangeOrigin, CommandId};

use super::super::rollover::Next;
use super::*;
use keys::{Cut, Keys};
use truth::{Content, DAY, HOUR as TRUE_HOUR, Minutes, Truth};

mod keys;
mod support;
#[path = "../../../../signer/tests/rollover_model/truth.rs"]
mod truth;

const APEX: &str = "example.org";
/// How far in the past a script begins. The age of a ZSK is read against the clock of this host, so
/// each ZSK of a script is due at once.
const AGO: Duration = Duration::from_secs(150 * 24 * 60 * 60);
/// How long a rollover can take after its last fault: its two waits, the hours between the looks, and
/// two days.
const OVER: Minutes = 3 * DAY + TRUE_HOUR + 7 * DAY + 2 * DAY;

fn zone_id() -> ZoneId {
    ZoneId::new("example-org").unwrap()
}

fn records(serial: u32, host: u64) -> String {
    format!(
        "$TTL 300\n@ SOA ns1 admin {serial} 3600 600 86400 300\n@ NS ns1\nns1 A 192.0.2.1\n\
         www A 192.0.2.{}\n",
        host % 250 + 1
    )
}

/// What the network of one look shows.
#[derive(Default)]
struct Wire {
    shows: Vec<(SocketAddr, ZoneAnswers)>,
    /// A server is missing in the list, and the look knows it.
    lacks_one: bool,
    ds: Vec<dns_proto::Ds<'static>>,
}

struct Scripted(Mutex<Wire>);

fn reply_of(server: SocketAddr, answers: &ZoneAnswers) -> ServerReply {
    let Some(set) = &answers.keys else {
        return Net::silence(server);
    };
    let by = |keys: &[Dnskey<'static>]| keys.to_vec();
    ServerReply {
        heard: Heard::Authority,
        soa: [0, 1].map(|at| {
            answers.soa[at].as_ref().map(|soa| SignedBy {
                what: soa.serial,
                keys: by(&soa.signed_by),
                ended: true,
            })
        }),
        keys: KeysReply::Set(SignedBy {
            what: set.keys.clone(),
            keys: by(&set.signed_by),
            ended: true,
        }),
        denial: answers.denial_signed_by.as_ref().map(|signers| SignedBy {
            what: (),
            keys: by(signers),
            ended: true,
        }),
        ..Net::silence(server)
    }
}

impl Network for Scripted {
    fn pin(self: &Arc<Self>) -> Arc<Self> {
        Arc::clone(self)
    }

    fn family(&self) -> Family {
        Family::default()
    }

    async fn parent(
        &self,
        _: Name<'static>,
        _: LookBudget,
        _: std::time::Instant,
        replies: mpsc::Sender<ParentReply>,
    ) -> Result<ParentAsked, NoLook> {
        let ds = self.0.lock().unwrap().ds.clone();
        let reply = ParentReply {
            address: ip(100),
            ds: DsAnswer::Names(ds),
            referred: None,
            delegated: Delegated::Referral {
                names: vec![name("ns1.example.org")],
                glue: Vec::new(),
            },
            ttl: DsTtl {
                largest: dns_proto::Ttl::new(86_400),
                not_known: false,
            },
            has_spoken: true,
            all_asked: true,
        };
        replies.send(reply).await.unwrap();
        Ok(ParentAsked {
            servers: ParentServers {
                zone: name("org"),
                servers: vec![ListedServer {
                    name: name("a.org"),
                    delegated: true,
                    at_apex: true,
                    addresses: vec![ip(100)],
                }],
                missing: Vec::new(),
            },
            delivery: Delivery::Whole,
        })
    }

    async fn addresses(
        &self,
        names: Vec<NamedServer>,
        _: LookBudget,
        _: std::time::Instant,
    ) -> Result<ZoneAddresses, NoLook> {
        let wire = self.0.lock().unwrap();
        let mut servers = vec![BTreeSet::new(); names.len()];
        servers[0] = wire.shows.iter().map(|(server, _)| server.ip()).collect();
        let lacks = |named: &NamedServer| resolver::look::Missing {
            server: named.name.clone(),
            address: None,
            why: Unasked::Lookup,
        };
        let missing = names.iter().filter(|_| wire.lacks_one).take(1).map(lacks);
        Ok(ZoneAddresses {
            servers,
            missing: missing.collect(),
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
        let (sender, replies) = mpsc::channel(64);
        let shows = self.0.lock().unwrap().shows.clone();
        let asking = async move {
            for server in servers {
                let shown = shows.iter().find(|(one, _)| *one == server);
                let reply = match shown {
                    Some((_, answers)) => reply_of(server, answers),
                    None => Net::silence(server),
                };
                sender.send(reply).await.unwrap();
            }
            Ok(Delivery::Whole)
        };
        (replies, asking)
    }
}

/// The manager in a process that can die at each write of a look, before it and after it.
struct Process {
    manager: ConfigManager,
    cut: Arc<Cut>,
}

impl Store for Process {
    type Mark = OldMark;

    fn saw_old(&self, wait: &SigningWait) -> OldMark {
        self.cut.passes();
        self.manager.saw_old(wait)
    }

    fn old_written(&self, mark: &OldMark) {
        self.manager.old_written(mark);
    }

    fn old_marks(&self, apex: &[u8], waits: &[SigningWait]) -> Vec<OldMark> {
        self.manager.old_marks(apex, waits)
    }

    fn is_about(mark: &OldMark, wait: &SigningWait) -> bool {
        mark.is_about(wait)
    }

    fn old_coming(&self, wait: &SigningWait) {
        self.manager.old_coming(wait);
    }

    fn write_failed(&self, wait: &SigningWait) {
        self.manager.write_failed(wait);
    }

    fn write_ended(&self, wait: &SigningWait) {
        self.manager.write_ended(wait);
    }

    fn asked_looks(&self) -> Vec<(ZoneId, u64)> {
        self.manager.asked_looks()
    }

    fn look_ended(&self, zone: &ZoneId, number: u64) {
        self.manager.look_ended(zone, number);
    }

    fn keep_asked_looks(&self, signed: &HashSet<&ZoneId>) {
        self.manager.keep_asked_looks(signed);
    }

    fn zones(&self, told: &dyn Fn(Option<&LookRead>)) -> Result<LookRead, LookUnread> {
        Store::zones(&self.manager, told)
    }

    fn write(
        &self,
        seen: &SignedZone,
        write: LookWrite<'_>,
        owes: &dyn Fn() -> bool,
    ) -> Result<Option<u64>, LookNotWritten> {
        if self.cut.passes() || self.cut.fails() {
            return Err(LookNotWritten::Changed);
        }
        let wrote = self.manager.write(seen, write, owes);
        self.cut.passes();
        wrote
    }

    fn end_hold(
        &self,
        apex: &Name<'_>,
        seen: &ParentEvidence,
        at: WaitLook,
    ) -> Result<bool, OverrideError> {
        self.manager.end_hold(apex, seen, at)
    }

    fn start_zsk(&self, zone: &ZoneId) -> Result<KeyFileId, NotRolled> {
        self.manager.start_zsk(zone)
    }

    fn take_step(&self, ask: &StepAsk<'_>) -> Result<KeyFileId, NotRolled> {
        self.manager.take_step(ask)
    }
}

/// One start of the server, with what its memory keeps.
struct Running {
    process: Arc<Process>,
    live: Arc<Live>,
    clock: Arc<SharedClock>,
    debts: Debts,
    confirmed: BTreeSet<SocketAddr>,
    confirmed_waits: ByWait,
}

struct World {
    dir: tempfile::TempDir,
    keys: Keys,
    host: Host,
    boot: [u8; 16],
    network: Arc<Scripted>,
    runtime: tokio::runtime::Runtime,
    running: Option<Running>,
    truth: Truth,
    /// The version of the step before.
    before: Content,
    /// The number of the last command.
    commands: usize,
    /// How many starts and steps the server made.
    steps: usize,
    seed: u64,
    /// What the last look said.
    last: String,
    _open: settings::SigningOpen,
}

/// How a look ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    Look,
    Step,
    Cut,
}

impl World {
    fn new(servers: usize, seed: u64) -> Self {
        let open = settings::open_signing_for_tests();
        let algorithm = NewKeyAlgorithm::Ed25519;
        let key = |role| StoredKey::generate(algorithm, role, RolloverState::Active).unwrap();
        let keys = vec![key(KeyRole::Ksk), key(KeyRole::Zsk)];
        let mode = KeyMode::KskZsk;
        let file = KeyFile::new(1, &name(APEX), algorithm.into(), mode, keys).unwrap();
        let wall = SystemTime::now() - AGO;
        let host = Host(Arc::new(Mutex::new(Reading::new(
            wall,
            Duration::from_secs(1_000),
        ))));
        let content = truth::content_of(&file, 1);
        let named = (
            truth::number(&file.keys()[0]),
            dns_proto::DigestType::SHA256,
        );
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        let mut world = Self {
            dir: tempfile::tempdir().unwrap(),
            keys: Keys::new(&file),
            host,
            boot: [1; 16],
            network: Arc::new(Scripted(Mutex::default())),
            runtime: runtime.enable_time().build().unwrap(),
            running: None,
            truth: Truth::new(copy(&file), content.clone(), named, (servers, 1)),
            before: content,
            commands: 0,
            steps: 0,
            seed,
            last: String::new(),
            _open: open,
        };
        let roots = world.roots();
        config::prepare(&roots).unwrap();
        state::testing::state_file(&roots.state.path).unwrap();
        world.start();
        let file = |path: &str, content: String| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/example-org/{path}")),
            content,
        };
        let policy = "name = \"example.org\"\nkind = \"primary\"\n[signing]\nenabled = true\n\
                      split_keys = true\nzsk_days = 30\nalgorithm = \"ed25519\"\n";
        world.submit(Payload::Batch(vec![
            file("zone.toml", String::from(policy)),
            file("records.zone", records(1, 1)),
        ]));
        // The servers have the first signed version from the start.
        let first = truth::content_of(&world.keys.current_file(), world.serves());
        for server in 0..servers {
            world.truth.serve(server, first.clone());
        }
        world.truth.current = first.clone();
        world.before = first;
        world
    }

    fn roots(&self) -> Roots {
        let decided = |name: &str| config::Decided {
            path: self.dir.path().join(name),
            source: Source::Flag,
        };
        Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        }
    }

    fn now(&self) -> UnixSeconds {
        UnixSeconds::of(self.host.0.lock().unwrap().wall())
    }

    fn running(&self) -> &Running {
        self.running.as_ref().unwrap()
    }

    fn manager(&self) -> &ConfigManager {
        &self.running().process.manager
    }

    fn command(&mut self) -> CommandId {
        self.commands += 1;
        CommandId::new(format!("test-{}", self.commands)).unwrap()
    }

    fn by() -> config::By {
        (
            ChangeOrigin::Filesystem,
            Authority::Server,
            Acting::server(),
        )
    }

    fn submit(&mut self, payload: Payload) {
        let (origin, authority, acting) = Self::by();
        let command = config::Command {
            id: self.command(),
            origin,
            authority,
            acting,
            revision: None,
            payload,
        };
        self.manager().submit(command, self.now()).unwrap();
    }

    /// Start the server on the disk as it is.
    fn start(&mut self) {
        let (cut, live) = (Arc::<Cut>::default(), Arc::new(Live::starting()));
        let own = self.keys.of_process(&cut);
        let manager = ConfigManager::open(&self.roots()).unwrap();
        let manager = manager.with_live(Arc::clone(&live));
        let manager = config::with_key_files(manager, move || Ok(Box::new(own.clone())));
        let now = self.now();
        manager.witness().open_witness(now).unwrap();
        manager.recover(now).unwrap();
        manager.zones().signing().hold_at_start(now).unwrap();
        manager.adopt(now).unwrap();
        let running = manager.verified_current().unwrap().unwrap();
        let snapshot = manager.snapshot_of(running).unwrap();
        let publish = |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        };
        manager
            .zones()
            .replay_and_publish(snapshot, publish)
            .unwrap();
        let clocks = self.dir.path().join("clock");
        std::fs::create_dir_all(&clocks).unwrap();
        let clock = Arc::into_inner(self.host.clock(&clocks)).unwrap();
        let raw = self.host.clone();
        let raw = move || raw.0.lock().unwrap().boot();
        let clock = Arc::new(clock.with_boot_for_tests(self.boot, raw));
        manager.zones().sign_by(Arc::clone(&clock));
        self.running = Some(Running {
            process: Arc::new(Process { manager, cut }),
            live,
            clock,
            debts: Debts::default(),
            confirmed: BTreeSet::new(),
            confirmed_waits: ByWait::new(),
        });
    }

    fn stop(&mut self) {
        let running = self.running.take().unwrap();
        // Each write of a look ended with its look, so nothing else has the process.
        assert_eq!(Arc::strong_count(&running.process), 1);
        // After a cut the clock finds no clean stop, so no wait ends for its quiet hour.
        if !running.process.cut.is_dead() {
            running.clock.stop().unwrap().unwrap();
        }
    }

    /// The server stops, and it starts after `down` hours, where `boots` with its host.
    fn restart(&mut self, boots: bool, down: u64) {
        self.stop();
        // The time over a stop does not count, whatever the servers show.
        self.truth.cut_time();
        if boots {
            let mut reading = self.host.0.lock().unwrap();
            *reading = Reading::new(reading.wall(), Duration::from_secs(10));
            drop(reading);
            self.boot[0] += 1;
        }
        // The clock of a new boot can be past the one of the old boot when the server starts.
        self.host.pass(Duration::from_secs(down * 60 * 60));
        self.truth.pass(down * TRUE_HOUR);
        self.truth.note(format_args!("starts, boots: {boots}"));
        self.start();
        self.settle(&[0]);
    }

    fn pass(&mut self, minutes: Minutes) {
        self.host.pass(Duration::from_secs(minutes * 60));
        self.truth.pass(minutes);
        // As the task of the zone clock does each minute.
        self.running().clock.tick().unwrap();
    }

    fn zone(&self) -> Zone {
        let zones = self.running().live.snapshot().zones.clone();
        let own = zones.iter().find(|zone| *zone.id() == zone_id()).unwrap();
        own.clone()
    }

    fn serves(&self) -> u32 {
        self.zone().served_soa().serial.value()
    }

    /// Take what the server serves now into the truth: a step where the key file is another one, or a
    /// new version of the same keys. The servers have it after `delays`.
    fn settle(&mut self, delays: &[Minutes]) {
        let (file, serial) = (self.keys.current_file(), self.serves());
        let is_step = file.identity() != self.truth.file().identity();
        if is_step {
            self.steps += 1;
            self.truth.ends();
            self.before = self.truth.current.clone();
            self.truth.file = Some(copy(&file));
            self.truth.forget();
            self.truth.brought = Some(serial);
        }
        if self.truth.current.serial != serial {
            self.truth.send(truth::content_of(&file, serial), delays);
        }
    }

    /// One look, and the start or the step that it gives.
    fn look(&mut self, delays: &[Minutes]) -> Ended {
        self.truth.look_at_the_truth();
        let zone = self.truth.zone();
        let parent = &self.truth.parents[0];
        *self.network.0.lock().unwrap() = Wire {
            shows: zone.servers,
            lacks_one: !zone.is_listed,
            ds: parent.names.iter().map(|of| truth::ds(*of)).collect(),
        };
        let running = self.running.as_mut().unwrap();
        let (store, clock) = (Arc::clone(&running.process), Arc::clone(&running.clock));
        let read = Store::zones(&*store, &|_| {}).unwrap();
        let Some(zone) = read.zones.into_iter().next() else {
            self.last = String::from("the read has no zone");
            return Ended::Look;
        };
        let (writes, _written) = mpsc::channel(1);
        let kept = look::Kept {
            debts: running.debts.clone(),
            began: running.debts.last(),
            writes,
            confirmed: std::mem::take(&mut running.confirmed),
            confirmed_waits: std::mem::take(&mut running.confirmed_waits),
        };
        let network = Arc::clone(&self.network);
        let looking = look::look(network, Arc::clone(&store), clock, zone, kept);
        let found = self.runtime.block_on(looking);
        self.last = format!("{:?}, {:?}", found.report, found.next);
        running.confirmed = found.confirmed;
        running.confirmed_waits = found.confirmed_waits;
        if store.cut.is_dead() {
            return Ended::Cut;
        }
        self.agrees();
        let took = catch_unwind(AssertUnwindSafe(|| match &found.next {
            Next::Nothing => None,
            Next::Start => Some(store.start_zsk(&zone_id())),
            Next::Step(ready) => Some(store.take_step(&ready.ask())),
        }));
        if store.cut.is_dead() {
            return Ended::Cut;
        }
        match took.unwrap() {
            Some(Ok(_)) => {
                self.settle(delays);
                Ended::Step
            }
            Some(Err(NotRolled::DsNotReady)) | None => Ended::Look,
            Some(Err(error)) => panic!("{error:?}\n{}", self.story()),
        }
    }

    /// No row has more time than what is true. While no write ends, a look owes what it saw, and the next
    /// one that can write pays it before it counts any time.
    fn agrees(&self) {
        if self
            .running
            .as_ref()
            .is_some_and(|one| one.process.cut.fails_on())
        {
            return;
        }
        let read = Store::zones(self.manager(), &|_| {}).unwrap();
        let Some(zone) = read.zones.first() else {
            return;
        };
        let own = Some(*zone.file.identity().octets());
        for row in zone.waits.iter().filter(|row| row.key_identity == own) {
            let kind = match row.kind {
                WaitKind::Dnskey if self.truth.own_stage() == RolloverStage::ZskPublished => 0,
                WaitKind::Signature => 1,
                _ => continue,
            };
            let truth = self.truth.proved(kind) * 60_000;
            assert!(
                row.proved_ms <= truth,
                "{row:?} of {truth}\n{}",
                self.story()
            );
        }
    }

    fn story(&self) -> String {
        let events = self.truth.events.join("\n");
        let read = self.running.as_ref().map(|running| {
            let read = Store::zones(&running.process.manager, &|_| {});
            let zones = read.map(|read| read.zones).unwrap_or_default();
            let of = zones.first();
            of.map(|zone| (zone.brought, zone.restore, zone.waits.clone()))
        });
        let events = format!(
            "{events}\nthe last look: {}\nthe store: {read:?}",
            self.last
        );
        format!(
            "seed {}\n{}\n{events}",
            self.seed,
            self.truth.failures.join("\n")
        )
    }

    fn passes(&self) {
        assert!(self.truth.failures.is_empty(), "{}", self.story());
    }

    /// A restore over this node: the zone is held, until a person ends that after `hours`.
    fn restore(&mut self, hours: u64) {
        self.truth.note("restores");
        self.stop();
        {
            let store = state::testing::witness(&self.roots().state.path).unwrap();
            let restore = RestoreSigning {
                id: RestoreId::random(),
                keeps_ledger: true,
                ran: RanBefore {
                    node: RanPointer::Unknown,
                    archive: RanPointer::Unknown,
                },
                word: &|_, _| HoldWord::Node,
                unproved: &[],
            };
            store.restore_signing(&restore, self.now()).unwrap();
        }
        self.truth.forget();
        self.start();
        for _ in 0..hours {
            self.pass(TRUE_HOUR);
            assert_eq!(self.look(&[0]), Ended::Look, "a held zone moves");
        }
        let command = self.command();
        let signing = self.manager().zones().signing();
        let shown = signing.preview_override("a", &name(APEX)).unwrap();
        let mut ways = shown.ways.into_iter();
        let (_, way) = ways.find(|(way, _)| *way == OverrideWay::Serve).unwrap();
        let config::OfferedWay::Open { ask, .. } = way else {
            panic!("{way:?}\n{}", self.story());
        };
        let by = Acting::server();
        signing
            .release_hold(&command, ("a", &by), &name(APEX), &ask)
            .unwrap();
        self.settle(&[0]);
    }

    /// A freeze of the zone for `hours`, with a look in each hour.
    fn freeze(&mut self, hours: u64) {
        self.truth.note("freezes");
        let (command, now) = (self.command(), self.now());
        let zones = self.manager().zones();
        zones.freeze(&zone_id(), command, Self::by(), now).unwrap();
        self.settle(&[0]);
        // The time of a freeze does not count, also where each server is right.
        self.truth.cut_time();
        let before = self.steps;
        for _ in 0..hours {
            self.pass(TRUE_HOUR);
            self.look(&[0]);
            self.truth.cut_time();
        }
        assert_eq!(self.steps, before, "a frozen zone moves");
        let (command, now) = (self.command(), self.now());
        let serial = ThawSerial::AsWritten;
        let zones = self.manager().zones();
        zones
            .thaw(&zone_id(), command, Self::by(), now, serial)
            .unwrap();
        self.truth.note("thaws");
        self.settle(&[0]);
    }

    fn renew(&mut self, delays: &[Minutes]) {
        let clock = Arc::clone(&self.running().clock);
        let signing = self.manager().zones();
        let renewed = signing.renew_signatures(&zone_id(), &clock);
        assert!(
            matches!(renewed, Renewed::Same | Renewed::Moved { .. }),
            "{renewed:?}\n{}",
            self.story()
        );
        self.settle(delays);
    }

    /// Each server is here, answers, and has the version of now.
    fn calm(&mut self) {
        self.truth.note("the faults end");
        for server in 0..self.truth.servers.len() {
            self.truth.drop_second(server);
            let one = &mut self.truth.servers[server];
            (one.is_silent, one.is_unknown) = (false, false);
            if one.serves.serial != self.truth.current.serial {
                let current = self.truth.current.clone();
                self.truth.serve(server, current);
            }
        }
    }
}

/// A generator of numbers, seeded so that a failure runs again the same. The keys are other ones.
struct Draw(u64);

impl Draw {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 33) % bound.max(1)
    }

    fn one_in(&mut self, count: u64) -> bool {
        self.below(count) == 0
    }

    fn delays(&mut self, count: usize) -> Vec<Minutes> {
        (0..count)
            .map(|_| self.below(3) * self.below(5 * DAY) / 2)
            .collect()
    }
}

/// How many scripts run at once.
const THREADS: usize = 4;

type Counts = std::collections::BTreeMap<&'static str, usize>;

/// One fault of a script, by chance.
fn fault(world: &mut World, draw: &mut Draw, counts: &mut Counts) {
    let mut count = |what| *counts.entry(what).or_default() += 1;
    let server = draw.below(world.truth.servers.len() as u64) as usize;
    if draw.one_in(20) {
        let one = &mut world.truth.servers[server];
        match draw.one_in(2) {
            true => {
                count("an unknown server");
                one.is_unknown = !one.is_unknown;
            }
            false => {
                count("a silent server");
                one.is_silent = !one.is_silent;
            }
        }
    }
    let is_seen = |world: &World| {
        let one = &world.truth.servers[server];
        !one.is_silent && !one.is_unknown
    };
    // Nobody can see that a server goes back while it does not answer, so it answers.
    if draw.one_in(60) && is_seen(world) {
        count("an older version");
        let before = world.before.clone();
        world.truth.serve(server, before);
        // The mark of what this look sees is in the memory alone, until its write ends. A look that
        // the process does not end counts as none, so the server has the old version until one ends.
        let (writes, cut) = (draw.below(8) as usize, &world.running().process.cut);
        let fault = draw.below(4);
        match fault {
            0 => {
                count("a cut at an older version");
                cut.after(writes);
            }
            1 => {
                count("a failed write at an older version");
                cut.fail_after(writes);
            }
            2 => {
                count("no write at an older version");
                cut.fail_from(writes);
            }
            _ => {}
        }
        world.look_to_the_end();
        if is_seen(world) {
            let current = world.truth.current.clone();
            world.truth.serve(server, current);
        }
        // What that look could not write is owed, and the next one pays it. A process that dies before
        // that loses it, so this one lives.
        if fault == 2 {
            world.running().process.cut.heal();
            world.look_to_the_end();
        }
    }
    if draw.one_in(60) && is_seen(world) {
        count("two versions");
        let before = world.before.clone();
        world.truth.servers[server].second = Some(before);
        world.look_to_the_end();
        world.truth.drop_second(server);
    }
    if draw.one_in(40) {
        let boots = draw.one_in(2);
        count(["a stop", "a boot"][usize::from(boots)]);
        let down = draw.below(3) * draw.below(24);
        world.restart(boots, down);
    }
    if draw.one_in(30) {
        count("a renewal");
        let delays = draw.delays(world.truth.servers.len());
        world.renew(&delays);
    }
    if draw.one_in(80) {
        count("an edit");
        let serial = u32::try_from(world.commands).unwrap() + 2;
        world.submit(Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-org/records.zone"),
            content: records(serial, u64::from(serial)),
        });
        let delays = draw.delays(world.truth.servers.len());
        world.settle(&delays);
    }
    if draw.one_in(150) {
        count("a freeze");
        world.freeze(1 + draw.below(20));
    }
    if draw.one_in(150) {
        count("a restore");
        world.restore(1 + draw.below(20));
    }
    if draw.one_in(20) {
        count("a failed write");
        world
            .running()
            .process
            .cut
            .fail_after(draw.below(8) as usize);
    }
    if draw.one_in(15) {
        count("a cut");
        world.running().process.cut.after(draw.below(12) as usize);
    }
}

impl World {
    /// Looks until one of them ends.
    fn look_to_the_end(&mut self) {
        while self.look_and_go_on(&[0]) == Ended::Cut {}
    }

    /// A look, and a new start of the server where the process died in it.
    fn look_and_go_on(&mut self, delays: &[Minutes]) -> Ended {
        let ended = self.look(delays);
        if ended == Ended::Cut {
            self.truth.note("the process dies");
            self.restart(false, 0);
        }
        ended
    }
}

/// One zone with one rollover or two, with faults up to a random day of each one.
fn random(seed: u64, counts: &mut Counts) {
    let mut draw = Draw(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut world = World::new(1 + draw.below(4) as usize, seed);
    // The wait for the first DS, with no fault.
    while world.steps == 0 {
        world.pass(12 * TRUE_HOUR);
        world.look(&[0]);
        if world.truth.now.is_multiple_of(3 * DAY) {
            world.renew(&[0]);
        }
        assert!(world.truth.now < 30 * DAY, "no start\n{}", world.story());
    }
    let mut rollovers = 1 + usize::from(draw.one_in(3));
    loop {
        let quiet = world.truth.now + draw.below(18 * DAY);
        let mut is_calm = false;
        while !world.truth.is_idle() {
            if world.truth.now >= quiet && !is_calm {
                world.calm();
                is_calm = true;
            }
            if !is_calm {
                fault(&mut world, &mut draw, counts);
            }
            let delays = match is_calm {
                true => vec![0],
                false => draw.delays(world.truth.servers.len()),
            };
            world.look_and_go_on(&delays);
            world.passes();
            let end = quiet + OVER;
            assert!(world.truth.now < end, "no end\n{}", world.story());
            world.pass(TRUE_HOUR + draw.below(3) * TRUE_HOUR);
        }
        *counts.entry("a rollover").or_default() += 1;
        rollovers -= 1;
        if rollovers == 0 {
            break;
        }
        world.calm();
        let (idle, steps) = (world.truth.now, world.steps);
        while world.steps == steps {
            world.pass(TRUE_HOUR);
            world.look_and_go_on(&[0]);
            assert!(world.truth.now < idle + DAY, "no start\n{}", world.story());
        }
    }
    // What the caches can still hold after the last step.
    world.pass(12 * DAY);
    world.passes();
}

/// In random rollovers with the real parts, no validator refuses what a cache can hold, each step has
/// the whole time of its wait behind it in truth, no row says more time than is true, and each rollover
/// ends once the faults do. The number of seeds comes from `TADORU_ROLLOVER_SEEDS` for a longer run.
#[test]
fn no_random_rollover_takes_a_step_too_early() {
    let seeds = std::env::var("TADORU_ROLLOVER_SEEDS").map_or(4, |seeds| seeds.parse().unwrap());
    let begun = std::time::Instant::now();
    // Each thread opens signing for itself.
    let run = |first: u64| {
        let mut counts = Counts::new();
        for seed in (first..=seeds).step_by(THREADS) {
            random(seed, &mut counts);
        }
        counts
    };
    let mut counts = Counts::new();
    std::thread::scope(|scope| {
        let running: Vec<_> = (1..=THREADS as u64)
            .map(|first| scope.spawn(move || run(first)))
            .collect();
        for one in running {
            for (what, count) in one.join().unwrap() {
                *counts.entry(what).or_default() += count;
            }
        }
    });
    println!("{seeds} seeds in {:?}: {counts:?}", begun.elapsed());
    // Too few seeds do not meet each kind of fault, and a long run has to.
    if seeds >= 100 {
        for what in [
            "a boot",
            "a cut",
            "a cut at an older version",
            "a failed write",
            "a failed write at an older version",
            "a freeze",
            "a renewal",
            "a restore",
            "a rollover",
            "a silent server",
            "a stop",
            "an edit",
            "an older version",
            "an unknown server",
            "no write at an older version",
            "two versions",
        ] {
            let count = counts.get(what).copied().unwrap_or_default();
            assert!(count >= 5, "{what}: {counts:?}");
        }
    }
}
