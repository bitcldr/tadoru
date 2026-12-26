//! The refresh task of the secondary zones as the binary starts it, through [`start_refresh`], with
//! the slots of NOTIFY of a service of the queries, against a fake primary on `127.0.0.1`. The
//! timers of each zone hold every next try an hour away, so a try within seconds comes from a
//! NOTIFY alone.

use super::*;
use crate::secondary_refresh::start_refresh;
use dns_proto::{Class, Edns, Expire, Message, Name, RData, Rcode, Record, Serial, Soa, Ttl};
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use tasks::secondary;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The time of the commands that make the zone.
const NOW: i64 = 1_791_374_400;

/// The apex of the secondary of every test.
const APEX: &str = "copy.test.";

/// How a fake primary serves [`APEX`].
#[derive(Clone, Copy)]
enum Serves {
    /// The zone at serial 10.
    Zone,
    /// The zone at serial 10, whose transfer gives the copy two seconds by EDNS EXPIRE.
    Expiring,
    /// REFUSED for every query, so the secondary holds no copy.
    Refused,
}

/// A fake primary on a port of `127.0.0.1`, over UDP and TCP, and the queries that it got.
struct Primary {
    address: SocketAddr,
    queries: Arc<AtomicUsize>,
    serves: Arc<Mutex<Serves>>,
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn soa() -> Record<'static> {
    Record::new(
        name(APEX),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(Soa {
            mname: name("ns.copy.test."),
            rname: name("admin.copy.test."),
            serial: Serial::new(10),
            refresh: 3600,
            retry: 3600,
            expire: 604_800,
            minimum: 300,
        }),
    )
}

impl Primary {
    async fn new(serves: Serves) -> Self {
        let (udp, tcp) = loop {
            let tcp = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let port = tcp.local_addr().unwrap().port();
            if let Ok(udp) = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await {
                break (udp, tcp);
            }
        };
        let primary = Self {
            address: tcp.local_addr().unwrap(),
            queries: Arc::default(),
            serves: Arc::new(Mutex::new(serves)),
        };
        let (queries, serving) = (Arc::clone(&primary.queries), Arc::clone(&primary.serves));
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((length, sender)) = udp.recv_from(&mut buffer).await {
                queries.fetch_add(1, Ordering::SeqCst);
                let serves = *serving.lock().unwrap();
                let reply = answer(&buffer[..length], serves, false);
                let _ = udp.send_to(&reply, sender).await;
            }
        });
        let (queries, serving) = (Arc::clone(&primary.queries), Arc::clone(&primary.serves));
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                queries.fetch_add(1, Ordering::SeqCst);
                let serves = *serving.lock().unwrap();
                tokio::spawn(async move {
                    let mut length = [0u8; 2];
                    if stream.read_exact(&mut length).await.is_err() {
                        return;
                    }
                    let mut wire = vec![0u8; usize::from(u16::from_be_bytes(length))];
                    if stream.read_exact(&mut wire).await.is_err() {
                        return;
                    }
                    let reply = answer(&wire, serves, true);
                    let mut framed = u16::try_from(reply.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend(reply);
                    let _ = stream.write_all(&framed).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        primary
    }

    fn queries(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }
}

/// The answer of a primary that `serves` to `query`: the SOA alone, or over TCP the whole zone.
fn answer(query: &[u8], serves: Serves, stream: bool) -> Vec<u8> {
    let query = Message::parse(query).unwrap().into_owned();
    let mut reply = Message::response_to(&query, 1232).into_owned();
    reply.flags = reply.flags.with_authoritative(true);
    match serves {
        Serves::Refused => reply.set_rcode(Rcode::REFUSED),
        Serves::Zone | Serves::Expiring => {
            reply.answers.push(soa());
            if stream {
                reply.answers.push(Record::new(
                    name(APEX),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::Ns(name("ns.copy.test.")),
                ));
                reply.answers.push(Record::new(
                    name("ns.copy.test."),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::A(Ipv4Addr::new(192, 0, 2, 250)),
                ));
                reply.answers.push(soa());
            }
            if let (Serves::Expiring, true) = (serves, stream) {
                reply.edns = query
                    .edns
                    .as_ref()
                    .map(|_| Edns::new(1232).with_expire(Some(Expire::Seconds(2))));
            }
        }
    }
    let mut out = Vec::new();
    reply.write(&mut out).unwrap();
    out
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

/// A server over a new directory whose revision holds the secondary [`APEX`] of `primary`, with
/// every timer an hour, started with its witness as the binary starts.
fn started(
    primary: SocketAddr,
) -> (
    tempfile::TempDir,
    Arc<config::ConfigManager>,
    Arc<settings::Live>,
) {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let meta = format!(
        "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"{primary}\"]\n\
         min_refresh = 3600\nmax_refresh = 3600\nmin_retry = 3600\nmax_retry = 3600\n"
    );
    let writer = config::ConfigManager::open(&roots).unwrap();
    let file = config::Payload::CreateFile {
        path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
        content: meta,
    };
    writer
        .submit(command("secondary", file), UnixSeconds::new(NOW))
        .unwrap();
    drop(writer);
    let live = Arc::new(settings::Live::starting());
    let manager = config::ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    manager
        .witness()
        .open_witness(UnixSeconds::new(NOW + 10))
        .unwrap();
    manager.recover(UnixSeconds::new(NOW + 10)).unwrap();
    let running = manager.verified_current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    (dir, Arc::new(manager), live)
}

/// A NOTIFY of [`APEX`] from the host of `primary`, from another port, over UDP through
/// `service`, which serves the revision in force of `live`. Its code, or `None` for no answer.
async fn notify(service: &DnsService, live: &settings::Live, primary: SocketAddr) -> Option<Rcode> {
    let snapshot = live.snapshot();
    service.reload(
        snapshot.revision,
        build_settings(&snapshot, &Walking::default()),
    );
    let request = dns_proto::notify::Notify::new(0x4e51, &name(APEX), None, 0);
    let ctx = pipeline::QueryContext::new(
        pipeline::PeerAddress::new(SocketAddr::new(primary.ip(), 40_000)).unwrap(),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
        pipeline::Transport::Udp,
        1232,
        pipeline::Relays::PLAIN,
    );
    let mut out = Vec::new();
    service.handle(request.wire(), ctx, &mut out).await;
    (!out.is_empty()).then(|| Message::parse(&out).unwrap().rcode())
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

/// The serial that the revision in force serves for [`APEX`], and the reason of its stop.
fn served(live: &settings::Live) -> (Option<u32>, Option<String>) {
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.apex() == &name(APEX))
        .expect("the set holds the zone");
    (
        zone.held_soa().map(|soa| soa.serial.value()),
        zone.stopped().map(str::to_owned),
    )
}

/// The task as the binary starts it, for the secondary of `primary`, and the service whose NOTIFY
/// it takes, with the API's end of its asks and of its report, which the binary keeps until the
/// stop.
fn refreshing(
    live: &Arc<settings::Live>,
    manager: &Arc<config::ConfigManager>,
    dir: &tempfile::TempDir,
) -> (secondary::Watching, DnsService, api::CopyRefresh) {
    let (notifies, wake) = pipeline::Notifies::new();
    let service = DnsService::new().with_notifies(notifies);
    let (copies, asks) = crate::zone_handles::copy_handles();
    let watching = start_refresh(
        live,
        manager,
        dir.path().join("state"),
        asks,
        wake,
        clients(resolver::SocketBudget::default(), Arc::default()),
    );
    (watching, service, copies)
}

/// The two ends of the refresh of the secondaries, as the binary makes them, share one report: the
/// report that the task stores after its first try reads through the API's end, with the state of
/// the copy and the try that loaded it. The ask path of the same ends goes through the binary, in
/// its test of the route. Break: give the task a report of its own (`Arc::default()`), and the API's end stays empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_report_of_the_task_reads_through_the_end_of_the_api() {
    let primary = Primary::new(Serves::Zone).await;
    let (dir, manager, live) = started(primary.address);
    let id = zone::ZoneId::new("copy-test").unwrap();
    let (watching, _service, copies) = refreshing(&live, &manager, &dir);
    assert!(
        within(Duration::from_secs(20), || {
            watching.ended().load(Ordering::SeqCst) >= 1
        })
        .await,
        "the first try"
    );
    assert!(
        within(Duration::from_secs(5), || {
            copies.tries().state_of(&id) == zone::copy::CopyState::Fresh
        })
        .await,
        "the report through the end of the API: {:?}",
        copies.tries()
    );
    let tries = copies.tries();
    let tried = tries.zones.get(&id).expect("the zone in the report");
    assert!(tried.last_try.is_some(), "the try that loaded: {tried:?}");
    assert_eq!(served(&live), (Some(10), None));
    // The API's end keeps the queue of asks open, so only the stop ends the task.
    tokio::time::timeout(Duration::from_secs(20), watching.stop())
        .await
        .expect("the stop of the task returns within 20 seconds");
}

/// In each state of a secondary whose next try is an hour away, a NOTIFY from its primary gets
/// NOERROR, and the task that the binary starts asks the primary again within seconds: a copy
/// that loaded and is fresh, a zone whose primary refused so it holds no copy, and a copy whose
/// deadline passed. Break: a task that the binary starts with no wake of NOTIFY, while the service
/// still fills the slots, asks no primary after the NOTIFY.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notify_wakes_the_task_that_the_binary_starts_in_each_state() {
    for (serves, state) in [
        (Serves::Zone, (Some(10), None)),
        (
            Serves::Refused,
            (None, Some(String::from(zone::Zone::UNLOADED))),
        ),
        (Serves::Expiring, (Some(10), Some(String::from("expired")))),
    ] {
        let primary = Primary::new(serves).await;
        let (dir, manager, live) = started(primary.address);
        let (watching, service, _asks) = refreshing(&live, &manager, &dir);
        assert!(
            within(Duration::from_secs(20), || {
                watching.ended().load(Ordering::SeqCst) >= 1 && served(&live) == state
            })
            .await,
            "the first try and its state: {:?}",
            served(&live)
        );
        // The try is over, with every timer an hour away.
        let asked = primary.queries();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(primary.queries(), asked, "a try with no NOTIFY");
        assert_eq!(
            notify(&service, &live, primary.address).await,
            Some(Rcode::NOERROR)
        );
        assert!(
            within(Duration::from_secs(10), || primary.queries() > asked).await,
            "no query after the NOTIFY in {state:?}"
        );
        watching.stop().await;
        assert_eq!(
            Arc::strong_count(&manager),
            1,
            "the stop let the manager go"
        );
    }
}

/// Wait for `done` on this thread, at most `most` of real time. Whether it came.
fn waited(most: Duration, done: impl Fn() -> bool) -> bool {
    let end = std::time::Instant::now() + most;
    while !done() {
        if std::time::Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

/// The stop of the binary, [`crate::secondary_refresh::stop`], waits for the work of the task that
/// runs under the applier: while the lock of the witness holds the load of the first copy on its
/// blocking thread, the stop does not return. Once the lock goes it returns, with no work of the
/// task holding the manager. A NOTIFY after it gets no answer over UDP, because no task takes it,
/// and asks no primary. Break: a stop of serving that lets the task run returns at once.
#[test]
fn the_stop_of_the_binary_waits_for_a_held_load() {
    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap(),
    );
    let primary = runtime.block_on(Primary::new(Serves::Zone));
    let (dir, manager, live) = started(primary.address);
    let held = config::hold_witness_for_tests(&manager);
    let (watching, service, _asks) = {
        let _entered = runtime.enter();
        refreshing(&live, &manager, &dir)
    };
    assert!(
        waited(Duration::from_secs(20), || primary.queries() >= 2),
        "the SOA query and the transfer of the first try"
    );
    // The try is at its load, which waits for the lock of the witness.
    std::thread::sleep(Duration::from_millis(300));
    let stopping = {
        let runtime = Arc::clone(&runtime);
        std::thread::spawn(move || crate::secondary_refresh::stop(Some(watching), &runtime))
    };
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        !stopping.is_finished(),
        "the stop returned while a load runs"
    );
    drop(held);
    assert!(
        waited(Duration::from_secs(20), || stopping.is_finished()),
        "the stop ends once the load goes on"
    );
    stopping.join().unwrap();
    assert_eq!(
        Arc::strong_count(&manager),
        1,
        "no work of the task holds the manager after the stop"
    );
    let asked = primary.queries();
    assert_eq!(
        runtime.block_on(notify(&service, &live, primary.address)),
        None,
        "no task takes a NOTIFY after the stop"
    );
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(primary.queries(), asked, "a try after the stop");
}
