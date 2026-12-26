//! One try of a local root, step by step, for the bench of its cost and its test: a source of the
//! root on loopback, a started server that holds a local root of that source, and the steps of a
//! try in the order of `tasks::secondary::root`, each through the public call that the try makes.
//!
//! The steps are those of a try that transfers the whole zone: the first try, or a try whose source
//! answers IXFR with the whole zone. An IXFR with differences, and `RootRecords::apply`, are not
//! among them.
//!
//! The source answers the SOA query over UDP, and AXFR over TCP with the messages that
//! `dns_proto::transfer::Pack` writes at its aim of 16,000 octets. It packs them when a root is
//! served, so a transfer costs the source only the writes.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tadoru_core::UnixSeconds;

use config::{AskHolds, ConfigManager, CopyTransfer, Payload, RootLoad, RootLoaded};
use dns_proto::transfer::{Pack, TRANSFER_MESSAGE, Transferred};
use dns_proto::{Class, Edns, Message, Name, Question, RData, Record, RecordType};
use resolver::local_root::Origin;
use resolver::zonemd::{ApexTrust, ZonemdTrust, authenticate_apex};
use resolver::{CopyExpiry, CopyGeneration, CryptoBudget, CryptoLimits, LocalRoot, RootIndex};
use settings::{Live, local_root_state::HeldRoot};
use tadoru_core::ClockGate;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zone::ZoneId;
use zone::copy::{CopyMark, CopyTimers, RootRecords};
use zone::zonemd::{HashAlgorithm, Scheme, ZonemdOutcome};

/// The steps of a try, in their order, by the names that the bench prints.
pub const STEPS: [&str; 11] = [
    "check", "transfer", "records", "shape", "apex", "zonemd", "digest", "stage", "load", "drop",
    "install",
];

/// What a root served: its wire form as the source sends it.
struct Served {
    soa: Record<'static>,
    /// Each message of the answer to AXFR with its two octets of length in front.
    framed: Vec<Vec<u8>>,
}

/// The size of the answer to AXFR of a root.
#[derive(Debug, Clone, Copy)]
pub struct Wire {
    pub messages: usize,
    /// The octets of the messages, with no octets of length.
    pub octets: usize,
}

/// The source of the root on loopback.
pub struct Source {
    pub address: SocketAddr,
    served: Arc<Mutex<Option<Arc<Served>>>>,
}

impl Source {
    /// A source on a port of 127.0.0.1 that serves nothing yet, on the runtime of the caller.
    pub async fn start() -> Self {
        let (udp, tcp) = loop {
            let tcp = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("a TCP port of loopback");
            let port = tcp.local_addr().expect("its address").port();
            if let Ok(udp) = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await {
                break (udp, tcp);
            }
        };
        let source = Self {
            address: tcp.local_addr().expect("its address"),
            served: Arc::default(),
        };
        let served = Arc::clone(&source.served);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((length, sender)) = udp.recv_from(&mut buffer).await {
                let now = served.lock().expect("the served root").clone();
                if let Some(reply) = now.and_then(|now| soa_reply(&now, &buffer[..length])) {
                    let _ = udp.send_to(&reply, sender).await;
                }
            }
        });
        let served = Arc::clone(&source.served);
        tokio::spawn(async move {
            while let Ok((stream, _)) = tcp.accept().await {
                let now = served.lock().expect("the served root").clone();
                if let Some(now) = now {
                    tokio::spawn(transfer(now, stream));
                }
            }
        });
        source
    }

    /// Serve `records`, the root with its SOA among them. Gives the size of the answer to AXFR.
    pub fn serve(&self, records: &[Record<'static>]) -> Wire {
        let soa = records
            .iter()
            .find(|record| matches!(record.rdata, RData::Soa(_)))
            .cloned()
            .expect("the root holds its SOA");
        let mut ordered = vec![&soa];
        ordered.extend(
            records
                .iter()
                .filter(|record| record.record_type() != RecordType::SOA),
        );
        ordered.push(&soa);
        let question = Question {
            name: Name::root(),
            qtype: RecordType::AXFR,
            qclass: Class::IN,
        };
        let edns = Edns::new(1232);
        let pack = Pack::new(
            0,
            question,
            false,
            Some(&edns),
            1232,
            0,
            ordered.into_iter(),
        );
        let mut framed = Vec::new();
        let mut wire = Wire {
            messages: 0,
            octets: 0,
        };
        for message in pack {
            let message = message.expect("each record of the root fits a message");
            let length = u16::try_from(message.len()).expect("a message within 65,535 octets");
            let mut one = length.to_be_bytes().to_vec();
            one.extend(&message);
            framed.push(one);
            wire.messages += 1;
            wire.octets += message.len();
        }
        *self.served.lock().expect("the served root") = Some(Arc::new(Served { soa, framed }));
        wire
    }
}

/// The answer to the SOA query `query` over UDP.
fn soa_reply(served: &Served, query: &[u8]) -> Option<Vec<u8>> {
    let query = Message::parse(query).ok()?;
    let mut reply = Message::response_to(&query, 1232);
    reply.flags = reply.flags.with_authoritative(true);
    reply.answers.push(served.soa.clone());
    let mut wire = Vec::new();
    reply.write(&mut wire).ok()?;
    Some(wire)
}

/// Read one query from `stream`, and answer AXFR with the messages of `served`, each with the ID of
/// the query.
async fn transfer(served: Arc<Served>, mut stream: tokio::net::TcpStream) {
    let mut length = [0u8; 2];
    if stream.read_exact(&mut length).await.is_err() {
        return;
    }
    let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
    if stream.read_exact(&mut query).await.is_err() {
        return;
    }
    let Some(id) = query.get(..2).map(|id| [id[0], id[1]]) else {
        return;
    };
    // One message at a time through one buffer, so the heap of the source stays small beside that
    // of the try, which the bench counts with it.
    let _ = stream.set_nodelay(true);
    let mut out = Vec::with_capacity(TRANSFER_MESSAGE + 1024);
    for message in &served.framed {
        out.clear();
        out.extend_from_slice(message);
        out[2..4].copy_from_slice(&id);
        if stream.write_all(&out).await.is_err() {
            return;
        }
    }
    let _ = stream.shutdown().await;
}

/// The deadline of a copy in the slot of the bench, which never passes.
struct Never;

impl CopyExpiry for Never {
    fn expired(&self, _now: SystemTime) -> bool {
        false
    }
}

/// A started server whose revision holds the local root `root` from one source, walks from the
/// root and validates, with the slot of its walk and the trust of its tries.
pub struct Server {
    _dir: tempfile::TempDir,
    pub manager: Arc<ConfigManager>,
    pub live: Arc<Live>,
    pub state_root: PathBuf,
    pub slot: Arc<LocalRoot>,
    anchors: Arc<resolver::Anchors>,
    gate: ClockGate,
    /// The copy of the last load, which the book holds too.
    held: Option<HeldRoot>,
}

/// The id of the local root.
pub fn id() -> ZoneId {
    ZoneId::new("root").expect("the id of the local root")
}

fn command(name: &str, payload: Payload) -> config::Command {
    config::Command {
        id: config::CommandId::new(name).expect("a command id"),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    }
}

fn seconds(at: SystemTime) -> i64 {
    let since = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
}

impl Server {
    /// The server, whose local root names `source` alone and trusts `anchors`.
    pub fn new(source: SocketAddr, anchors: Arc<resolver::Anchors>) -> Self {
        // The state root of a server is on its disk, where the system temporary directory can be
        // in memory, so the sync of a file there costs nothing.
        let dir = match std::env::var_os("TADORU_BENCH_DIR") {
            Some(place) => tempfile::tempdir_in(place),
            None => tempfile::tempdir(),
        }
        .expect("a temporary directory");
        let decided = |name: &str| config::Decided {
            path: dir.path().join(name),
            source: config::Source::Flag,
        };
        let roots = config::Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).expect("the roots");
        state::testing::state_file(&roots.state.path).expect("the state file");
        let now = seconds(SystemTime::now());
        let writer = ConfigManager::open(&roots).expect("the manager");
        let files = vec![
            Payload::CreateFile {
                path: PathBuf::from("zones/root/zone.toml"),
                content: format!(
                    "name = \".\"\nkind = \"local_root\"\nprimaries = [\"{source}\"]\n"
                ),
            },
            Payload::ReplaceFile {
                path: PathBuf::from("server.toml"),
                content: String::from("resolution = \"recurse\"\n"),
            },
        ];
        writer
            .submit(
                command("local-root", Payload::Batch(files)),
                UnixSeconds::new(now),
            )
            .expect("the local root is made");
        drop(writer);
        let live = Arc::new(Live::starting());
        let manager = ConfigManager::open(&roots)
            .expect("the manager")
            .with_live(Arc::clone(&live));
        manager
            .witness()
            .open_witness(UnixSeconds::new(now))
            .expect("the witness");
        manager
            .recover(UnixSeconds::new(now))
            .expect("the recovery");
        let running = manager
            .verified_current()
            .expect("the generation")
            .expect("a generation in force");
        let snapshot = manager.snapshot_of(running).expect("the snapshot");
        manager
            .zones()
            .replay_and_publish(snapshot, |snapshot| {
                live.publish(snapshot);
                Ok::<(), config::CommandError>(())
            })
            .expect("the publish");
        let gate = ClockGate::new(
            SystemTime::now() - Duration::from_secs(86_400),
            Instant::now(),
            Duration::ZERO,
        );
        gate.witness();
        Self {
            state_root: dir.path().join("state"),
            _dir: dir,
            manager: Arc::new(manager),
            live,
            slot: LocalRoot::new(),
            anchors,
            gate,
            held: None,
        }
    }

    /// One try of the local root from `source` with `client`, on `runtime`, which must load a new
    /// copy: each step in the order of [`STEPS`], with its time. `probe` runs after each step with
    /// its place in [`STEPS`], outside the time of the step.
    pub fn try_once(
        &mut self,
        runtime: &tokio::runtime::Runtime,
        client: &resolver::UpstreamClient,
        source: SocketAddr,
        probe: &mut dyn FnMut(usize),
    ) -> Tried {
        let mut times = [Duration::ZERO; STEPS.len()];
        let mut step = |at: usize, started: Instant, probe: &mut dyn FnMut(usize)| {
            times[at] = started.elapsed();
            probe(at);
        };
        let until = tokio::time::Instant::now() + Duration::from_secs(60);

        let started = Instant::now();
        let checked = runtime
            .block_on(client.check_soa(source, &Name::root(), None, until))
            .expect("the check of the SOA");
        step(0, started, probe);

        let started = Instant::now();
        let limits = dns_proto::transfer::Limits {
            records: zone::MAX_RECORDS + 1,
            messages: resolver::transfer::TRANSFER_IN_MESSAGES,
            octets: resolver::transfer::TRANSFER_IN_OCTETS,
        };
        let ask = resolver::TransferAsk::axfr().with_edns(checked.edns());
        let received = runtime
            .block_on(client.transfer(source, &Name::root(), ask, None, limits, until))
            .expect("the transfer");
        let expire = received.expire();
        let Transferred::Whole { soa, mut records } = received.into_transferred() else {
            panic!("the source sent the whole root");
        };
        records.push(soa);
        step(1, started, probe);

        let started = Instant::now();
        let records = RootRecords::whole(id(), records).expect("the records of a root");
        step(2, started, probe);

        let started = Instant::now();
        let index = RootIndex::build(records.received()).expect("the shape of a root");
        step(3, started, probe);

        let started = Instant::now();
        let wall = SystemTime::now();
        let clock = self.gate.clock(wall, Instant::now());
        let mut budget = CryptoBudget::uncounted(CryptoLimits::default());
        let apex = authenticate_apex(
            &index.apex_sets(),
            ApexTrust::Anchors(&self.anchors.load()),
            resolver::Wall::of(clock, wall, false),
            resolver::Support::new(resolver::Sha1::Validate),
            &mut budget,
        );
        assert!(
            matches!(apex, Ok(ZonemdTrust::Secure)),
            "the apex: {apex:?}"
        );
        step(4, started, probe);

        let started = Instant::now();
        let outcome = records.verify_zonemd();
        assert!(
            matches!(outcome, ZonemdOutcome::Verified { .. }),
            "the ZONEMD digest: {outcome:?}"
        );
        step(5, started, probe);

        let started = Instant::now();
        let digest = records.digest();
        step(6, started, probe);

        let started = Instant::now();
        // The state of the revision holds the copy before, which it drops here, as the try does.
        let (since, bounds) = {
            let state = self.live.local_root();
            let zone = state.zone().expect("the revision holds the local root");
            (state.since(), zone.bounds())
        };
        let now = SystemTime::now();
        let expires = CopyTimers::of(records.soa(), bounds).after_load(now, expire);
        let mark = CopyMark::Verified {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha384,
        };
        let staged = zone_store::secondary_copies::stage(
            &self.state_root,
            &id(),
            &records,
            source,
            now,
            expires,
            mark,
        )
        .expect("the temporary file of the copy");
        step(7, started, probe);

        // The bench holds the copy before until the step `drop`, so the load under the lock of the
        // applier does not time the free of its records.
        let before = self.held.take();
        let started = Instant::now();
        let serial = records.serial();
        let load = RootLoad {
            id: id(),
            since,
            records,
            digest,
            staged,
            from: source,
            transferred: now,
            transfer: CopyTransfer::Whole,
            deadline: until.into_std(),
            expire,
            holds: Box::new(|| AskHolds::Holds),
        };
        let (loaded, held) = self
            .manager
            .zones()
            .load_root(load, UnixSeconds::new(seconds(now)))
            .expect("the load of the copy")
            .into_parts();
        assert_eq!(loaded, RootLoaded::Served { serial });
        let generation = CopyGeneration::new(held.generation().value());
        self.held = Some(held);
        step(8, started, probe);

        // The copy before left the book with the load, so the free of its records is here.
        let started = Instant::now();
        drop(before);
        step(9, started, probe);

        // The install frees the index before, which the slot held alone.
        let started = Instant::now();
        self.slot
            .install(Arc::new(index), Arc::new(Never), generation, Origin::Load)
            .expect("the install of the copy");
        step(10, started, probe);
        Tried { times }
    }
}

/// The time of each step of one try, in the order of [`STEPS`].
pub struct Tried {
    pub times: [Duration; STEPS.len()],
}
