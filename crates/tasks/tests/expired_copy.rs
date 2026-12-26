//! A copy of a secondary past its deadline answers as `expired` on the query path while the lock
//! of the applier is held: the query path reads the deadline cell of the published zone itself,
//! with no lock of `config` and no wait for the refresh task. The refresh task does not run here,
//! so nothing publishes the stop. A check of the same serial then moves the cell ahead, and the
//! zone answers again with no new publish.
//!
//! A build with debug assertions alone holds the hooks of `config` that the test takes.

#![cfg(debug_assertions)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tadoru_core::UnixSeconds;

use config::{ConfigManager, CopyLoad, CopyLoaded, Payload};
use dns_proto::{Class, IpNet, Message, Name, Opcode, Question, Rcode, RecordType};
use pipeline::{DnsService, PeerAddress, QueryContext, Relays, Response};
use settings::Live;
use tadoru_core::{RateLimits, Transport};
use zone::ZoneId;
use zone::copy::{Copy, CopyMark};

const APEX: &str = "copy.test";

/// The serial of the copy that the test loads, and checks again.
const SERIAL: u32 = 7;

/// The primary that the zone names, which gives the copy. No task asks it.
fn primary() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 53))
}

fn copy_id() -> ZoneId {
    ZoneId::new("copy-test").unwrap()
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// The seconds of `at` since the epoch, as the commands of `config` read time.
fn seconds(at: SystemTime) -> i64 {
    i64::try_from(at.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs()).unwrap()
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

/// A manager over a new directory whose revision holds the secondary `copy.test`, with `zonemd`
/// off, started as the binary starts one: its witness open, recovered, and its snapshot published
/// into `live`.
fn started(dir: &tempfile::TempDir, live: &Arc<Live>, now: i64) -> ConfigManager {
    let roots = roots(dir);
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let meta = format!(
        "name = \"{APEX}\"\nkind = \"secondary\"\nprimaries = [\"{}\"]\nzonemd = \"off\"\n",
        primary()
    );
    let writer = ConfigManager::open(&roots).unwrap();
    let made = config::Command {
        id: config::CommandId::new("secondary").unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::CreateFile {
            path: format!("zones/{}/zone.toml", copy_id()).into(),
            content: meta,
        },
    };
    writer.submit(made, UnixSeconds::new(now)).unwrap();
    drop(writer);
    let manager = ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(live));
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
    manager
}

/// The whole copy at [`SERIAL`], staged under the state root of `dir`, with the deadline
/// `expires`.
fn load_of(dir: &tempfile::TempDir, expires: SystemTime) -> CopyLoad {
    let text = format!(
        ";tadoru secondary copy, form 1\n;serial={SERIAL}\n;from={}\n\
         ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
         {APEX}. 300 IN SOA ns.{APEX}. admin.{APEX}. {SERIAL} 3600 600 7200 300\n\
         {APEX}. 300 IN NS ns.{APEX}.\nns.{APEX}. 300 IN A 192.0.2.5\n",
        primary()
    );
    let copy = Copy::read(copy_id(), name(APEX), &text).unwrap().1;
    let transferred = SystemTime::now();
    let staged = zone_store::secondary_copies::stage(
        &dir.path().join("state"),
        &copy_id(),
        &copy,
        primary(),
        transferred,
        expires,
        CopyMark::Off,
    )
    .unwrap();
    CopyLoad {
        id: copy_id(),
        copy,
        staged,
        from: primary(),
        transferred,
        expires,
        transfer: config::CopyTransfer::Whole,
        deadline: std::time::Instant::now() + Duration::from_secs(600),
        zonemd: settings::zones::ZonemdPolicy::Off,
    }
}

/// A service over the zones that `live` publishes now, which answers every client.
fn service_of(live: &Live) -> DnsService {
    let snapshot = live.snapshot();
    let service = DnsService::new();
    service.reload(
        snapshot.revision,
        pipeline::Settings {
            zones: Arc::clone(&snapshot.zones),
            zone_query_from: vec![
                IpNet::parse("0.0.0.0/0").unwrap(),
                IpNet::parse("::/0").unwrap(),
            ],
            rates: RateLimits::off(),
            ..pipeline::Settings::default()
        },
    );
    service
}

/// The code and the AA bit of the answer of `service` to the question of `owner` and `qtype`. The
/// query runs on a thread of its own with a runtime of its own, and the test waits 5 s at most
/// for its answer, so a query that blocks the thread, on the lock of the applier or on anything
/// else, fails the test and does not hang it.
fn asked(service: &DnsService, owner: &str, qtype: RecordType) -> (Rcode, bool) {
    let question = Question {
        name: name(owner),
        qtype,
        qclass: Class::IN,
    };
    let mut query = Vec::new();
    Message::query(0x2222, Opcode::QUERY, question)
        .write(&mut query)
        .unwrap();
    let ctx = QueryContext::new(
        PeerAddress::new(SocketAddr::from(([192, 0, 2, 1], 40_000))).unwrap(),
        SocketAddr::from(([127, 0, 0, 1], 53)),
        Transport::Udp,
        1232,
        Relays::PLAIN,
    );
    let service = service.clone();
    let (sent, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut out = Vec::new();
        let response = runtime.block_on(service.handle(&query, ctx, &mut out));
        let _ = sent.send((response, out));
    });
    let (response, out) = answer
        .recv_timeout(Duration::from_secs(5))
        .expect("an answer within 5 s from a query on a thread of its own");
    assert!(matches!(response, Response::Answered), "an answer");
    let reply = Message::parse(&out).unwrap();
    (reply.rcode(), reply.flags.authoritative())
}

/// The codes and the AA bits of the SOA of the zone and of the address of its server.
fn both(service: &DnsService) -> [(Rcode, bool); 2] {
    [
        asked(service, APEX, RecordType::SOA),
        asked(service, &format!("ns.{APEX}"), RecordType::A),
    ]
}

/// The real lock of the applier, held across an expiry and the check after it.
///
/// - The control: a copy loaded with a deadline 1,000 s ahead answers the SOA and the address of
///   its server with NOERROR and AA set.
/// - With the lock of the applier held, the cell of the published zone moves 60 s into the past.
///   The zone holds no published stop. Both queries get SERVFAIL, each within 5 s.
/// - The lock goes. A check of the same serial with a deadline 1,000 s ahead moves the cell, and
///   both queries answer again, with no new publish.
///
/// Break: read the published stop alone on the query path, and both queries answer NOERROR while
/// the lock is held.
#[test]
fn a_copy_past_its_deadline_answers_expired_while_the_applier_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let live = Arc::new(Live::starting());
    let now = SystemTime::now();
    let manager = started(&dir, &live, seconds(now));
    let loaded = manager
        .zones()
        .load_copy(
            load_of(&dir, now + Duration::from_secs(1_000)),
            UnixSeconds::new(seconds(now)),
        )
        .unwrap();
    assert!(matches!(loaded, CopyLoaded::Served { .. }), "{loaded:?}");
    let snapshot = live.snapshot();
    let service = service_of(&live);
    let answered = [(Rcode::NOERROR, true); 2];
    assert_eq!(both(&service), answered, "the control");

    let held = config::hold_applier_for_tests(&manager).expect("an open applier");
    let zone = snapshot
        .zones
        .covering(&name(APEX))
        .expect("the published zone");
    assert_eq!(zone.stopped(), None, "no published stop");
    let cell = zone.copy_deadline().expect("the cell of the copy");
    cell.set(SystemTime::now() - Duration::from_secs(60));
    assert_eq!(
        both(&service),
        [(Rcode::SERVFAIL, false); 2],
        "past the cell, with the lock held"
    );
    drop(held);

    let later = SystemTime::now();
    let checked = manager
        .zones()
        .load_copy(
            load_of(&dir, later + Duration::from_secs(1_000)),
            UnixSeconds::new(seconds(later)),
        )
        .unwrap();
    assert!(matches!(checked, CopyLoaded::Current { .. }), "{checked:?}");
    assert!(Arc::ptr_eq(&snapshot, &live.snapshot()), "no new publish");
    assert_eq!(both(&service), answered, "the cell later");
}
