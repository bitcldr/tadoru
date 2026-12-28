//! What the health, the signing route and the metrics of the binary say of a signed zone that gets
//! no new signatures, of the same zone after its key file is back, and of a healthy zone beside it.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use tadoru_core::Clock;
use zone::ZoneId;
use zone_store::zone_clock::{Reading, Reliance, SharedClock, ZoneClock};

use crate::common;
use crate::key_import::signing;
use crate::resign::{META, RECORDS, put_key, signed_serial};
use crate::server::{Root, Whole};

const DAY: u64 = 24 * 60 * 60;
/// How long a look waits for what the task of the server reports.
const LIMIT: Duration = Duration::from_secs(60);

/// What a server says of one zone at one moment.
#[derive(Debug)]
struct Said {
    /// The entry of the zone in the health.
    health: Option<Value>,
    /// The end of its first signature, by the signing route.
    end: u64,
    /// Why the last try to renew it gave nothing, by the same route.
    fault: Value,
}

/// A server with a session of its administrator and the address of its metrics.
struct Asked<'r> {
    server: &'r Whole<'r>,
    admin: &'r (&'static str, String),
    metrics: SocketAddr,
}

impl Asked<'_> {
    fn of(&self, zone: &str) -> Said {
        // The health is read last, so it is as new as the route at least.
        let path = format!("/api/zones/{zone}/signing");
        let signing = self.server.read(&path, self.admin);
        let health = self.server.read("/api/health", self.admin);
        let zones = health["zones"].as_array().cloned().unwrap_or_default();
        Said {
            health: zones.into_iter().find(|entry| entry["zone"] == zone),
            end: signing["signatures_end"].as_u64().unwrap_or_default(),
            fault: signing["renewal"]["fault"].clone(),
        }
    }

    /// What the server says of `zone` once that `holds`. The task sets its metrics before it publishes
    /// the report that the routes read, so a page that is read after this has the same state.
    fn once(&self, zone: &str, holds: impl Fn(&Said) -> bool) -> Said {
        let began = Instant::now();
        loop {
            let said = self.of(zone);
            if holds(&said) {
                return said;
            }
            assert!(began.elapsed() < LIMIT, "{zone}: {said:?}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The page of the metrics once it counts `zones` zones in each named state, and none in another.
    fn page_with(&self, zones: &[(&str, u8)]) -> Page {
        let began = Instant::now();
        loop {
            let page = Page(page(self.metrics));
            if page.counts(zones) {
                return page;
            }
            let lines = (page.0.lines()).filter(|line| line.contains("zone_signing"));
            assert!(
                began.elapsed() < LIMIT,
                "not {zones:?}: {:#?}",
                lines.collect::<Vec<_>>()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

struct Page(String);

impl Page {
    /// The value of the one line that begins with `series`.
    fn metric(&self, series: &str) -> Option<f64> {
        let line = self.0.lines().find_map(|line| line.strip_prefix(series));
        line.and_then(|value| value.trim().parse().ok())
    }

    fn counts(&self, zones: &[(&str, u8)]) -> bool {
        ["fresh", "failing", "ended", "future", "unserved"]
            .iter()
            .all(|state| {
                let count = zones.iter().find(|(name, _)| name == state);
                let count = count.map_or(0, |(_, count)| *count);
                let series = format!("dns_zone_signing_zones{{state=\"{state}\"}}");
                self.metric(&series) == Some(f64::from(count))
            })
    }
}

/// The page of `/metrics` at `address`, or an empty text where it does not answer.
fn page(address: SocketAddr) -> String {
    let mut page = String::new();
    if let Ok(mut stream) = TcpStream::connect_timeout(&address, LIMIT) {
        let asked = stream
            .set_read_timeout(Some(LIMIT))
            .and_then(|()| stream.write_all(b"GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n"));
        if asked.is_err() || stream.read_to_string(&mut page).is_err() {
            return String::new();
        }
    }
    page
}

/// Run what a server does on `root` whose clock says `at`: it starts, and it gives `example-test` its
/// first signatures.
fn sign_at(root: &Root, at: SystemTime) {
    let _open = settings::open_signing_for_tests();
    let decided = |path: std::path::PathBuf| config::Decided {
        path,
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided(root.node.config()),
        state: decided(root.state()),
        runtime: decided(root.node.dir.join("run")),
    };
    let owner = state::owner::testing::take(&roots.state.path).expect("the state root");
    let keys = front::secrets::DnssecFiles::opener(Arc::new(owner));
    let now = state::backup::now();
    let live = Arc::new(settings::Live::starting());
    let manager = config::ConfigManager::open(&roots)
        .expect("the manager")
        .with_live(Arc::clone(&live));
    let manager = config::with_key_files(manager, keys);
    manager.witness().open_witness(now).expect("the witness");
    manager.recover(now).expect("the recovery");
    let running = manager.generations().current().expect("the pointer");
    let snapshot = manager.snapshot_of(running.expect("a revision"));
    manager
        .zones()
        .replay_and_publish(snapshot.expect("the snapshot"), |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .expect("the journals");
    // The file of this clock is not in the state root, so the next server does not find it.
    let other = tempfile::tempdir().expect("a directory");
    let reading = Reading::new(at, Duration::from_secs(100));
    let (clock, _) = ZoneClock::start(other.path(), reading, Reliance::Nothing);
    let clock = SharedClock::new(clock, move || reading.into(), |_| Clock::Synchronized);
    let zone = ZoneId::new("example-test").expect("an id");
    let renewed = manager.zones().renew_signatures(&zone, &clock);
    assert!(
        matches!(renewed, config::Renewed::Moved { .. }),
        "{renewed:?}"
    );
}

/// Give `metrics_listen` of `root` an address.
fn metrics_of(root: &Root) -> SocketAddr {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, common::port()));
    let path = root.node.config().join("node.toml");
    let text = std::fs::read_to_string(path).expect("node.toml");
    let off = "metrics_listen = \"\"";
    assert!(text.contains(off), "{text}");
    let on = format!("metrics_listen = \"{address}\"");
    root.node.write("node.toml", &text.replace(off, &on));
    address
}

fn seconds(time: SystemTime) -> u64 {
    let since = time.duration_since(UNIX_EPOCH).expect("a time after 1970");
    since.as_secs()
}

/// The command turns signing on for `own-test`, which stays healthy through all starts.
///
/// `example-test` waits for its key. A server whose clock was 28 days behind then signs it for 30 days,
/// so its signatures have about 2 days left. No test can move the clock of the binary, so the test
/// process makes this version by the renewal of the server. Its key file goes away: the server serves
/// the old version, and the health, the signing route and the metrics say that no new signatures
/// come. The key file is back at the next start, and all three show the new version.
/// Breaks: the task and the API have two reports, so the health is silent. The task does not store
/// its report after a try, so the reason is another one.
#[test]
fn a_zone_whose_key_file_is_gone_is_in_the_health_until_the_file_is_back() {
    let witness = tempfile::NamedTempFile::new().expect("a file");
    let line = format!("clock_synchronized_file = {:?}\n", witness.path());
    let own = "name = \"own.test\"\nkind = \"primary\"\n";
    let files = [
        ("zones/own-test/zone.toml", own),
        ("zones/own-test/records.zone", RECORDS),
        ("zones/example-test/zone.toml", META),
        ("zones/example-test/records.zone", RECORDS),
    ];
    let mut root = Root::new(&line, &files);
    root.variable("TADORU_TEST_SIGNING", String::from("1"));
    let metrics = metrics_of(&root);
    let first_end = "dns_zone_signing_first_end_timestamp_seconds";

    let server = root.start();
    let admin = server.administrator();
    let asked = Asked {
        server: &server,
        admin: &admin,
        metrics,
    };
    asked.page_with(&[("unserved", 1)]);
    let (done, said) = signing(&root, &["on", "own-test", "--new-key"], Stdio::null());
    assert!(done, "{said}");
    let healthy = asked.once("own-test", |said| said.end > 0);
    let page = asked.page_with(&[("unserved", 1), ("fresh", 1)]);
    assert!(healthy.health.is_none(), "{:?}", healthy.health);
    assert!(healthy.fault.is_null(), "{}", healthy.fault);
    let now = SystemTime::now();
    assert!(healthy.end > seconds(now) + 28 * DAY, "{}", healthy.end);
    assert_eq!(page.metric(first_end), Some(healthy.end as f64));
    server.stop();

    put_key(&root.state());
    sign_at(&root, now - Duration::from_secs(28 * DAY));
    let key = root.state().join("secrets/dnssec/example-test/keys.toml");
    let aside = root.node.dir.join("aside.toml");
    std::fs::rename(&key, &aside).expect("the key file goes away");
    let server = root.start();
    let first = signed_serial(&server).expect("the old version serves");
    let asked = Asked {
        server: &server,
        admin: &admin,
        metrics,
    };
    let failing = asked.once("example-test", |said| said.fault == "no_key");
    let page = asked.page_with(&[("failing", 1), ("fresh", 1)]);
    let entry = failing.health.as_ref().expect("an entry in the health");
    assert_eq!(entry["state"], "renewal_failing", "{entry}");
    let reason = entry["reason"].as_str().expect("a reason");
    assert!(reason.contains("the zone has no key file"), "{reason}");
    let left = failing.end.saturating_sub(seconds(now));
    assert!((DAY..3 * DAY).contains(&left), "{left}");
    assert_eq!(page.metric(first_end), Some(failing.end as f64));
    let no_key = page.metric("dns_zone_signing_renewals_total{result=\"no-key\"}");
    assert!(no_key >= Some(1.0), "{no_key:?}");
    assert_eq!(page.metric("dns_zone_signing_task_running"), Some(1.0));
    let beside = asked.of("own-test");
    assert!(beside.health.is_none(), "{:?}", beside.health);
    assert_eq!(beside.end, healthy.end);
    assert_eq!(signed_serial(&server), Some(first));
    server.stop();

    std::fs::rename(&aside, &key).expect("the key file is back");
    let server = root.start();
    let asked = Asked {
        server: &server,
        admin: &admin,
        metrics,
    };
    let fresh = asked.once("example-test", |said| said.end > failing.end);
    let page = asked.page_with(&[("fresh", 2)]);
    assert!(fresh.health.is_none(), "{:?}", fresh.health);
    assert!(fresh.fault.is_null(), "{}", fresh.fault);
    assert!(fresh.end > seconds(now) + 28 * DAY, "{}", fresh.end);
    let least = fresh.end.min(healthy.end);
    assert_eq!(page.metric(first_end), Some(least as f64));
    assert!(signed_serial(&server) > Some(first));
    server.stop();
}
