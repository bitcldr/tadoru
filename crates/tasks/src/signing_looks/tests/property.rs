//! Random rollovers on the real parts, those of the ZSK here and those of the other keys in [`named`]: the look of the task, the clock of the waits, the
//! store on a disk, the manager and its steps. The network, the key files and the clock of the host
//! are of the test, and [`truth::Truth`] says what is true outside, with no word of the code.
//!
//! The manager runs on one thread, because signing is open on the thread of the test alone. A look
//! makes its writes on the blocking pool, as in the server.

use std::panic::{AssertUnwindSafe, catch_unwind};

use config::{NotRenewed, Payload, Renewed, Roots, Source, ThawSerial};
use settings::live::Live;
use signer::{
    ClockSays, NextStep, Notice, ParentServerSeen, RolloverChoice, RolloverFacts, RolloverStage,
    StatedFact, Waited, ZoneAnswers, ZoneSeen, judge_rollover,
};
use state::{HoldWord, OverrideWay, RanBefore, RanPointer, RestoreId, RestoreSigning};
use tadoru_core::rights::Authority;
use tadoru_core::{Acting, ChangeOrigin, CommandId};
use zone_store::zone_clock::NoSigning;

use super::super::rollover::Next;
use super::*;
use doubt::Doubt;
use keys::{Cut, Keys};
use truth::{Content, DAY, HOUR as TRUE_HOUR, Minutes, Truth};

mod doubt;
mod keys;
mod named;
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

fn seconds(minutes: Minutes) -> u32 {
    u32::try_from(minutes * 60).unwrap()
}

fn zone_id() -> ZoneId {
    ZoneId::new("example-org").unwrap()
}

/// The TTLs of the records of the zone. The last one is the largest that a signed zone takes.
const TTLS: [u32; 3] = [300, 86_400, 4 * 86_400];

fn records(serial: u32, host: u64) -> String {
    let ttl = TTLS[usize::try_from(serial).unwrap() % TTLS.len()];
    format!(
        "$TTL {ttl}\n@ SOA ns1 admin {serial} 3600 600 86400 300\n@ NS ns1\nns1 A 192.0.2.1\n\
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
    /// The DS set of each server of the parent with its TTL in seconds, `None` for one that is silent.
    parents: Vec<Option<(Vec<dns_proto::Ds<'static>>, u32)>>,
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
        let parents = self.0.lock().unwrap().parents.clone();
        let addresses: Vec<_> = (100..).take(parents.len()).map(ip).collect();
        for (shown, address) in parents.into_iter().zip(&addresses) {
            let has_spoken = shown.is_some();
            let (ds, largest) = match shown {
                None => (DsAnswer::Silent, None),
                Some((ds, _)) if ds.is_empty() => (DsAnswer::Absent, None),
                Some((ds, ttl)) => (DsAnswer::Names(ds), dns_proto::Ttl::new(ttl)),
            };
            let delegated = match has_spoken {
                true => Delegated::Referral {
                    names: vec![name("ns1.example.org")],
                    glue: Vec::new(),
                },
                false => Delegated::Unknown,
            };
            let reply = ParentReply {
                address: *address,
                ds,
                referred: None,
                delegated,
                ttl: DsTtl {
                    largest,
                    not_known: false,
                },
                has_spoken,
                all_asked: true,
            };
            replies.send(reply).await.unwrap();
        }
        Ok(ParentAsked {
            servers: ParentServers {
                zone: name("org"),
                servers: vec![ListedServer {
                    name: name("a.org"),
                    delegated: true,
                    at_apex: true,
                    addresses,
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
    /// The key file that a process put in its place before it died, with what the end of its step lacked
    /// at that moment.
    moved: Option<(KeyFileId, Vec<String>)>,
    /// The key whose first DS wait is over, from the first start on. No rollover of a ZSK takes it away.
    ready: Option<[u8; 32]>,
    /// What the test knows of the clock of the server.
    doubt: Doubt,
    /// Whether the last process stopped, and did not die.
    was_clean: bool,
    /// What the last look said.
    last: String,
    /// What the last look asks a person to change at the parent.
    notice: Option<Notice>,
    /// The time at which each server of the parent has the last edit.
    edited: Minutes,
    /// No step that a look gives is taken.
    takes_no_step: bool,
    _open: settings::SigningOpen,
}

/// What happens to the writes of a look, after so many that end.
#[derive(Debug, Clone, Copy)]
enum Fault {
    /// The process dies.
    Cut(usize),
    /// One write fails.
    Fails(usize),
    /// Each later write fails.
    FailsOn(usize),
}

/// How a look ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    Look,
    Step,
    Cut,
}

impl World {
    /// A zone with a KSK and a ZSK that is due at once.
    fn new(servers: usize, seed: u64) -> Self {
        Self::of(KeyRole::Zsk, (servers, 1), seed)
    }

    /// A zone for a rollover of the key `role`. In one of the KSK, the ZSK stays for ever.
    fn of(role: KeyRole, (servers, parents): (usize, usize), seed: u64) -> Self {
        let open = settings::open_signing_for_tests();
        let algorithm = NewKeyAlgorithm::Ed25519;
        let key = |role| StoredKey::generate(algorithm, role, RolloverState::Active).unwrap();
        let (mode, keys, policy) = match role {
            KeyRole::Csk => (KeyMode::Csk, vec![key(KeyRole::Csk)], ""),
            KeyRole::Ksk | KeyRole::Zsk => (
                KeyMode::KskZsk,
                vec![key(KeyRole::Ksk), key(KeyRole::Zsk)],
                match role == KeyRole::Zsk {
                    true => "split_keys = true\nzsk_days = 30\n",
                    false => "split_keys = true\nzsk_days = 0\n",
                },
            ),
        };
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
            truth: Truth::new(copy(&file), content.clone(), named, (servers, parents)),
            before: content,
            commands: 0,
            steps: 0,
            seed,
            moved: None,
            ready: None,
            doubt: Doubt::default(),
            was_clean: true,
            last: String::new(),
            notice: None,
            edited: 0,
            takes_no_step: false,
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
        let policy = format!(
            "name = \"example.org\"\nkind = \"primary\"\n[signing]\nenabled = true\n{policy}\
             algorithm = \"ed25519\"\n"
        );
        world.submit(Payload::Batch(vec![
            file("zone.toml", policy),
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

    fn read_zone(&self) -> SignedZone {
        let read = Store::zones(self.manager(), &|_| {}).unwrap();
        read.zones.into_iter().next().unwrap()
    }

    /// The goal of now is the one of the store. Each wait begins again with a new one.
    fn takes_the_goal(&mut self) {
        self.truth.forget();
        self.truth.goal = self.read_zone().rollover_goal();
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
        self.ask(payload).unwrap();
    }

    fn ask(&mut self, payload: Payload) -> Result<(), config::CommandError> {
        let (origin, authority, acting) = Self::by();
        let command = config::Command {
            id: self.command(),
            origin,
            authority,
            acting,
            revision: None,
            payload,
        };
        self.manager().submit(command, self.now()).map(drop)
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
        self.doubt.start(self.truth.now, self.was_clean);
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
            self.doubt.stop(self.truth.now);
        }
        self.was_clean = !running.process.cut.is_dead();
    }

    /// The server stops, and it starts after `down` hours, where `boots` with its host.
    fn restart(&mut self, boots: bool, down: u64) {
        self.stop();
        // The next start can end a step whose key file has its place, and the step then rests on what
        // was true at this moment.
        let current = self.keys.current_identity();
        let current = current.filter(|current| *current != self.truth.file().identity());
        self.moved = current.map(|current| (current, self.truth.lacks()));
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
        self.doubt.tick(self.truth.now);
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
            let moved = self.moved.take();
            match moved.filter(|(moved, _)| *moved == file.identity()) {
                Some((_, lacks)) => self.truth.ends_with(lacks),
                None => self.truth.ends(),
            }
            self.before = self.truth.current.clone();
            self.truth.file = Some(copy(&file));
            self.takes_the_goal();
            self.truth.brought = Some(serial);
            // The end of a rollover leaves the key that stays ready, unless the first DS wait was open.
            if self.steps == 1 || self.ready.is_some() && self.truth.is_idle() {
                self.ready = first_ds_key(&file).ok();
            }
        }
        self.moved = None;
        if self.truth.current.serial != serial {
            self.truth.send(truth::content_of(&file, serial), delays);
        }
    }

    /// One look, and the start or the step that it gives.
    fn look(&mut self, delays: &[Minutes]) -> Ended {
        self.truth.look_at_the_truth();
        let zone = self.truth.zone();
        // It keeps the largest TTL that a server of the parent showed.
        let parent = self.truth.parent();
        let shown = parent.now.servers.iter().zip(&self.truth.parents);
        let parents = shown.map(|((_, seen), parent)| {
            let names = parent.names.iter().map(|of| truth::ds(*of)).collect();
            (*seen != ParentServerSeen::Silent).then(|| (names, seconds(parent.ttl)))
        });
        let (parents, seen) = (parents.collect(), self.truth.zone());
        self.notice = None;
        *self.network.0.lock().unwrap() = Wire {
            shows: zone.servers,
            lacks_one: !zone.is_listed,
            parents,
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
        self.notice = self.asks(seen, &parent);
        if self.takes_no_step {
            return Ended::Look;
        }
        let store = Arc::clone(&self.running().process);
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
            // A ZSK that stays for ever is never due.
            Some(Err(NotRolled::DsNotReady | NotRolled::NotDue)) | None => Ended::Look,
            Some(Err(error)) => panic!("{error:?}\n{}", self.story()),
        }
    }

    /// What a person has to change at the parent, by the rows as they are after the look that saw `zone`
    /// and `parent`. No report has it yet.
    fn asks(
        &self,
        zone: signer::SeenServers<ZoneAnswers>,
        parent: &signer::ParentSeen,
    ) -> Option<Notice> {
        let read = self.read_zone();
        let zone = ZoneSeen {
            servers: zone,
            without_key: Vec::new(),
            not_ended: Vec::new(),
            lacks_parent_alone: false,
        };
        let stated = read.statements();
        let judged = judge_rollover(&RolloverFacts {
            file: &read.file,
            brought: read.brought,
            goal: read.rollover_goal(),
            zone: &zone,
            parent,
            stated: &stated,
            ready: read.ready,
            is_new_zsk_unused: read.is_new_zsk_unused,
            lengths: Lengths::default(),
        });
        let judged = judged.unwrap();
        let waited = |need: &signer::Need| {
            let kind = match need.kind() {
                signer::WaitKind::Dnskey => WaitKind::Dnskey,
                signer::WaitKind::Signature => WaitKind::Signature,
                signer::WaitKind::Ds => WaitKind::Ds,
            };
            let about = need.about();
            let row = read.waits.iter().find(|row| {
                row.kind == kind
                    && row.key_identity == Some(*about.file.octets())
                    && row.serial == Some(about.brought.value())
                    && row.goal == about.goal.map_or(0, |goal| goal.number)
            })?;
            Some(Waited {
                kind: need.kind(),
                about,
                length: Duration::from_millis(row.needed_ms),
                proved: Duration::from_millis(row.proved_ms),
                clock: ClockSays::MayEnd,
            })
        };
        let waited: Vec<Waited> = judged.needs().iter().filter_map(waited).collect();
        match judged.next(&waited) {
            NextStep::AskPerson { notice, .. } => Some(notice),
            NextStep::Step { notice, .. } => notice,
            _ => None,
        }
    }

    /// No row has more time than what is true. While no write ends, a look owes what it saw, and the next
    /// one that can write pays it before it counts any time.
    fn agrees(&mut self) {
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
        let first = first_ds_key(&zone.file).ok();
        if self.steps > 0 && zone.ready != self.ready {
            // A cancel makes the old key ready again once each server had it for the whole wait.
            let is_cancel =
                (self.truth.goal).is_some_and(|goal| goal.choice == RolloverChoice::Cancel);
            assert!(
                is_cancel && self.ready.is_none() && zone.ready == first,
                "{}",
                self.story()
            );
            self.ready = first;
        }
        let own = Some(*zone.file.identity().octets());
        let (stage, goal) = (self.truth.own_stage(), self.truth.goal);
        let number = goal.map_or(0, |goal| goal.number);
        let is_finish = goal.is_none_or(|goal| goal.choice == RolloverChoice::Finish);
        let is_own = |row: &&SigningWait| row.key_identity == own && row.goal == number;
        for row in zone.waits.iter().filter(is_own) {
            // In a cancel, the row of the DNSKEY set is the first DS wait of the old key.
            let kind = match (row.kind, stage) {
                (_, RolloverStage::Idle) => continue,
                (WaitKind::Dnskey, RolloverStage::ZskReplaced) => continue,
                (WaitKind::Dnskey, _) if is_finish => 0,
                (WaitKind::Signature, _) => 1,
                (WaitKind::Ds, RolloverStage::KskDoubled | RolloverStage::CskDoubled) => 2,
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
        // Whether the wait for the first DS goes on is the matter of the restore, and not of a rollover.
        self.ready = self.read_zone().ready;
        self.takes_the_goal();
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

    /// The clock of the host goes forward or back, and the time of the boot does not.
    fn jump(&mut self, hours: u64, is_forward: bool) {
        self.truth
            .note(format_args!("the clock jumps {hours} hours: {is_forward}"));
        let mut reading = self.host.0.lock().unwrap();
        let by = Duration::from_secs(hours * 60 * 60);
        let wall = match is_forward {
            true => reading.wall() + by,
            false => reading.wall() - by,
        };
        *reading = Reading::new(wall, reading.boot());
        drop(reading);
        let by = i64::try_from(hours * TRUE_HOUR).unwrap();
        self.doubt.step(if is_forward { by } else { -by });
    }

    /// Each server of the parent gives the DS set with a TTL of `ttl` from now on.
    fn raise_ttl(&mut self, ttl: Minutes) {
        self.truth.note(format_args!("the TTL of the DS is {ttl}"));
        self.truth.change_ttl(0, ttl);
        self.look_to_the_end();
    }

    /// The server `server` goes back to the version of before until a look ended. `fault` breaks the
    /// writes of that look.
    fn go_back(&mut self, server: usize, fault: Option<Fault>) {
        let before = self.before.clone();
        self.truth.serve(server, before);
        // The mark of what this look sees is in the memory alone, until its write ends. A look that
        // the process does not end counts as none, so the server has the old version until one ends.
        let cut = &self.running().process.cut;
        match fault {
            Some(Fault::Cut(writes)) => cut.after(writes),
            Some(Fault::Fails(writes)) => cut.fail_after(writes),
            Some(Fault::FailsOn(writes)) => cut.fail_from(writes),
            None => {}
        }
        self.look_to_the_end();
        if self.is_seen(server) {
            let current = self.truth.current.clone();
            self.truth.serve(server, current);
        }
        // What that look could not write is owed, and the next one pays it. A process that dies before
        // that loses it, so this one lives.
        if let Some(Fault::FailsOn(_)) = fault {
            self.running().process.cut.heal();
            self.look_to_the_end();
        }
    }

    /// The server `server` gives two versions in one look.
    fn show_two(&mut self, server: usize) {
        let before = self.before.clone();
        self.truth.servers[server].second = Some(before);
        self.look_to_the_end();
        self.truth.drop_second(server);
    }

    fn is_seen(&self, server: usize) -> bool {
        let one = &self.truth.servers[server];
        !one.is_silent && !one.is_unknown
    }

    /// An edit of the records, and whether the server took it.
    fn edit(&mut self, delays: &[Minutes]) -> bool {
        let serial = u32::try_from(self.commands).unwrap() + 2;
        let edited = self.ask(Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-org/records.zone"),
            content: records(serial, u64::from(serial)),
        });
        let is_taken = match &edited {
            Ok(()) => true,
            Err(error) if error.to_string().contains("the zone clock is in doubt") => false,
            Err(error) => panic!("{error}\n{}", self.story()),
        };
        self.signs(is_taken);
        self.settle(delays);
        is_taken
    }

    /// The server signs, or it refuses that for its clock, exactly where the test says so.
    fn signs(&self, is_signed: bool) {
        let (doubt, story) = (&self.doubt, self.story());
        assert_eq!(is_signed, !doubt.refuses(), "{doubt:?}\n{story}");
    }

    /// A renewal, and whether the clock let the server sign.
    fn renew(&mut self, delays: &[Minutes]) -> bool {
        let clock = Arc::clone(&self.running().clock);
        let signing = self.manager().zones();
        let renewed = signing.renew_signatures(&zone_id(), &clock);
        let is_signed = match &renewed {
            Renewed::Same | Renewed::Moved { .. } => true,
            Renewed::Refused(NotRenewed::Clock(NoSigning::Held(_))) => false,
            _ => panic!("{renewed:?}\n{}", self.story()),
        };
        self.signs(is_signed);
        self.settle(delays);
        is_signed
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
    // Nobody can see that a server goes back while it does not answer, so it answers.
    if draw.one_in(60) && world.is_seen(server) {
        count("an older version");
        let writes = draw.below(8) as usize;
        let fault = match draw.below(4) {
            0 => {
                count("a cut at an older version");
                Some(Fault::Cut(writes))
            }
            1 => {
                count("a failed write at an older version");
                Some(Fault::Fails(writes))
            }
            2 => {
                count("no write at an older version");
                Some(Fault::FailsOn(writes))
            }
            _ => None,
        };
        world.go_back(server, fault);
    }
    if draw.one_in(60) && world.is_seen(server) {
        count("two versions");
        world.show_two(server);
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
        if !world.renew(&delays) {
            count("a refused signature");
        }
    }
    if draw.one_in(80) {
        count("an edit");
        let delays = draw.delays(world.truth.servers.len());
        if !world.edit(&delays) {
            count("a refused signature");
        }
    }
    // A step back is rare, so the server is asked for a signature more often after one.
    if world.doubt.refuses() && draw.one_in(2) {
        count("a refused signature");
        assert!(!world.renew(&[0]));
    }
    // The end of a freeze and of a restore signs the zone.
    if draw.one_in(150) && !world.doubt.refuses() {
        count("a freeze");
        world.freeze(1 + draw.below(20));
    }
    if draw.one_in(150) && !world.doubt.refuses() {
        count("a restore");
        world.restore(1 + draw.below(20));
    }
    if draw.one_in(80) {
        count("a jump of the clock");
        world.jump(1 + draw.below(48), draw.one_in(2));
    }
    if draw.one_in(80) {
        count("a larger TTL");
        let ttl = world.truth.parents[0].ttl + draw.below(2 * DAY);
        world.raise_ttl(ttl);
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
    if draw.one_in(80) {
        count("a cut after the move");
        world.running().process.cut.after_the_move();
    }
}

impl World {
    /// The wait for the first DS, with no fault, and the start of the first rollover.
    fn first_start(&mut self) {
        while self.steps == 0 {
            self.pass(12 * TRUE_HOUR);
            self.look(&[0]);
            if self.truth.now.is_multiple_of(3 * DAY) {
                assert!(self.renew(&[0]));
            }
            assert!(self.truth.now < 30 * DAY, "no start\n{}", self.story());
        }
    }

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
    world.first_start();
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

/// Run `one` for each seed from 1 to `seeds`, and count what the scripts met.
fn in_threads(seeds: u64, one: impl Fn(u64, &mut Counts) + Sync) -> Counts {
    // Each thread opens signing for itself.
    let run = |first: u64| {
        let mut counts = Counts::new();
        for seed in (first..=seeds).step_by(THREADS) {
            one(seed, &mut counts);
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
    counts
}

/// In random rollovers with the real parts, no validator refuses what a cache can hold, each step has
/// the whole time of its wait behind it in truth, no row says more time than is true, and each rollover
/// ends once the faults do. The number of seeds comes from `TADORU_ROLLOVER_SEEDS` for a longer run.
#[test]
fn no_random_rollover_takes_a_step_too_early() {
    let seeds = std::env::var("TADORU_ROLLOVER_SEEDS").map_or(4, |seeds| seeds.parse().unwrap());
    let begun = std::time::Instant::now();
    let counts = in_threads(seeds, random);
    println!("{seeds} seeds in {:?}: {counts:?}", begun.elapsed());
    // Too few seeds do not meet each kind of fault, and a long run has to.
    if seeds >= 100 {
        for what in [
            "a boot",
            "a cut",
            "a cut after the move",
            "a cut at an older version",
            "a failed write",
            "a failed write at an older version",
            "a freeze",
            "a jump of the clock",
            "a larger TTL",
            "a refused signature",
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

/// One rollover with each rare fault at a fixed day, in both of its waits, so a short run meets them
/// too. The process dies right after each new key file gets its place.
#[test]
fn a_rollover_meets_each_rare_fault() {
    let mut world = World::new(2, 0);
    world.first_start();
    for (number, stage, ttl) in [
        (1, RolloverStage::ZskPublished, 2 * DAY),
        (2, RolloverStage::ZskReplaced, 6 * DAY),
    ] {
        assert_eq!(world.truth.own_stage(), stage);
        let hours = |world: &mut World, count: u64| {
            for _ in 0..count {
                world.pass(TRUE_HOUR);
                assert_eq!(world.look(&[0]), Ended::Look, "{}", world.story());
                world.passes();
            }
        };
        hours(&mut world, 3);
        let faults: [&dyn Fn(&mut World); 9] = [
            &|world| world.freeze(3),
            &|world| world.go_back(1, None),
            &|world| world.go_back(0, Some(Fault::FailsOn(0))),
            &|world| world.show_two(1),
            &|world| world.jump(30, true),
            &|world| {
                // The quiet hour begins at the tick that sees the step.
                world.jump(40, false);
                for is_signed in [false, false, true] {
                    assert_eq!(world.renew(&[0]), is_signed, "{}", world.story());
                    world.pass(TRUE_HOUR);
                }
                assert!(world.renew(&[0]));
            },
            &|world| world.raise_ttl(ttl),
            &|world| assert!(world.edit(&[0])),
            &|world| world.restore(2),
        ];
        for one in faults {
            one(&mut world);
            world.passes();
            hours(&mut world, 3);
        }
        let (steps, end) = (world.steps, world.truth.now + OVER);
        while world.steps == steps {
            world.running().process.cut.after_the_move();
            world.pass(6 * TRUE_HOUR);
            world.look_and_go_on(&[0]);
            assert!(world.truth.now < end, "no end\n{}", world.story());
        }
        // The process died in each step, so the next start ended that step.
        let deaths = world.truth.events.iter();
        let deaths = deaths.filter(|event| event.contains("the process dies"));
        assert_eq!(deaths.count(), number, "{}", world.story());
        world.passes();
    }
    assert!(world.truth.is_idle());
    let zone = Store::zones(world.manager(), &|_| {})
        .unwrap()
        .zones
        .remove(0);
    assert_eq!(zone.ds_ttl.largest, Some(seconds(6 * DAY)));
    world.pass(12 * DAY);
    world.passes();
}
