//! The metrics of the sync of the secondary catalog zones, through a started server: the plans by
//! outcome, the catalog zones by state, the refusals of the last plan by reason, and the members.
//! Each test counts in a recorder of its own, on the thread of the test, which runs the task. Each
//! waits for an event with a deadline, and names its planted break.

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use config::Payload;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

use super::fixture::{Synced, catalog_meta, named, nowhere, syncing};

const X: &str = "x.catalog.test";
const MAX: &str = "max_members = 200\n";

/// The states of `dns_catalog_zones`.
const STATES: [&str; 11] = [
    "valid",
    "broken",
    "expired",
    "unloaded",
    "stopped",
    "off",
    "over-limit",
    "held",
    "paced",
    "failed",
    "pending",
];

/// The reasons of `dns_catalog_refused`.
const REASONS: [&str; 11] = [
    "reserved",
    "out-of-scope",
    "not-taken",
    "clash",
    "below-zone",
    "below-forward",
    "above-forward",
    "above-stub",
    "below-dname",
    "id-taken",
    "witness-budget",
];

/// A recorder of the metrics, the default of the thread of the test while it lives.
pub(super) struct Meters {
    handle: PrometheusHandle,
    _local: ::metrics::LocalRecorderGuard<'static>,
}

impl Meters {
    pub(super) fn new() -> Self {
        // The recorder lives to the end of the test run, so the guard can borrow it.
        let recorder: &'static _ = Box::leak(Box::new(PrometheusBuilder::new().build_recorder()));
        Self {
            handle: recorder.handle(),
            _local: ::metrics::set_default_local_recorder(recorder),
        }
    }

    /// The value of `series`, its name and labels as the exporter writes them, or `None` where the
    /// exporter shows no such series.
    fn shown(&self, series: &str) -> Option<u64> {
        let text = self.handle.render();
        text.lines()
            .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
            .map(|value| value.trim().parse::<f64>().unwrap() as u64)
    }

    /// The count of the plans that ended in `outcome`, 0 where none did.
    pub(super) fn syncs(&self, outcome: &str) -> u64 {
        self.shown(&format!("dns_catalog_syncs_total{{outcome=\"{outcome}\"}}"))
            .unwrap_or(0)
    }

    /// The catalog zones in `state`, or `None` where the label does not show.
    pub(super) fn zones(&self, state: &str) -> Option<u64> {
        self.shown(&format!("dns_catalog_zones{{state=\"{state}\"}}"))
    }

    fn refused(&self, reason: &str) -> Option<u64> {
        self.shown(&format!("dns_catalog_refused{{reason=\"{reason}\"}}"))
    }

    fn members(&self) -> Option<u64> {
        self.shown("dns_catalog_members")
    }

    /// Whether every label of the gauges shows, with `state` alone at 1 among the states and every
    /// reason at 0.
    fn only(&self, state: &str) -> bool {
        STATES
            .iter()
            .all(|each| self.zones(each) == Some(u64::from(*each == state)))
            && REASONS.iter().all(|each| self.refused(each) == Some(0))
    }

    /// Whether every label of the three gauges shows with 0.
    fn all_zero(&self) -> bool {
        STATES.iter().all(|each| self.zones(each) == Some(0))
            && REASONS.iter().all(|each| self.refused(each) == Some(0))
            && self.members() == Some(0)
    }
}

/// The `zone.toml` of a secondary of the operator at `apex`.
fn secondary(apex: &str) -> String {
    format!(
        "name = \"{apex}\"\nkind = \"secondary\"\nprimaries = [\"{}\"]\n",
        nowhere()
    )
}

/// The `zone.toml` path of `apex`.
fn meta_path(apex: &str) -> PathBuf {
    super::super::meta_path(apex)
}

/// The rounds that the loop took.
fn joined(server: &Synced) -> usize {
    server.hooks().rounds_joined.load(Ordering::SeqCst)
}

/// A revision that adds the secondary `apex`, which is a trigger of a round, and the wait until a
/// round after it ended.
async fn round_after_revision(server: &Synced, apex: &str) {
    let before = joined(server);
    server.running.revise(
        apex,
        Payload::CreateFile {
            path: meta_path(apex),
            content: secondary(apex),
        },
    );
    server
        .until(
            "a round after the revision",
            Duration::from_secs(30),
            |server| joined(server) > before,
        )
        .await;
    server.settle().await;
}

/// Test 1. A load that adds two members counts `applied` once, shows two members, and shows the
/// catalog zone `valid`, with every other state and every reason at 0. A secondary of the operator
/// beside the catalog zone is no member. Breaks: `Done::Applied` counts nothing; the members count
/// every secondary.
#[tokio::test(start_paused = true)]
async fn a_load_counts_applied_and_the_members() {
    let meters = Meters::new();
    let server = syncing(
        &[
            (X, catalog_meta(X, nowhere(), MAX)),
            ("plain.test", secondary("plain.test")),
        ],
        true,
    );
    server.settle().await;
    server
        .until("pending", Duration::from_secs(30), |_| {
            meters.only("pending") || meters.only("unloaded")
        })
        .await;
    server.load(X, 1, &named("a", 2));
    server
        .until("two members", Duration::from_secs(60), |_| {
            meters.members() == Some(2)
        })
        .await;
    server
        .until("valid", Duration::from_secs(30), |_| meters.only("valid"))
        .await;
    server
        .until("the members made", Duration::from_secs(30), |server| {
            server.members().len() == 2
        })
        .await;
    // The follow of the revision of the sync counts the members again.
    tokio::time::advance(Duration::from_secs(5)).await;
    server.settle().await;
    assert_eq!(meters.syncs("applied"), 1);
    assert_eq!(meters.members(), Some(2));
}

/// Test 2. The refusals follow the last plan: a copy lists a name outside `member_names` and a name
/// that a secondary of the operator holds, `out-of-scope` 1 and `clash` 1. The next serial lists
/// neither, and both read 0. Break: the refusals keep the counts of a plan before the last.
#[tokio::test(start_paused = true)]
async fn the_refusals_follow_the_last_plan() {
    let meters = Meters::new();
    let taken = "taken.partner.example";
    let server = syncing(
        &[
            (X, catalog_meta(X, nowhere(), MAX)),
            (taken, secondary(taken)),
        ],
        true,
    );
    server.settle().await;
    let listed = vec![
        (String::from("t1"), taken.to_owned()),
        (String::from("o1"), String::from("one.other.example")),
    ];
    server.load(X, 1, &listed);
    server
        .until("two refusals", Duration::from_secs(60), |_| {
            meters.refused("out-of-scope") == Some(1) && meters.refused("clash") == Some(1)
        })
        .await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(X, 2, &named("b", 1));
    server
        .until("no refusal", Duration::from_secs(60), |_| {
            meters.refused("out-of-scope") == Some(0) && meters.refused("clash") == Some(0)
        })
        .await;
    assert_eq!(meters.members(), Some(1));
}

/// Test 3. Every refusal counts, past the 100 that the report keeps: 150 names outside the scope
/// read `out-of-scope` 150. Break: the gauge counts the refusals of the report.
#[tokio::test(start_paused = true)]
async fn every_refusal_counts_past_the_report() {
    let meters = Meters::new();
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    let outside: Vec<(String, String)> = (0..150)
        .map(|at| (format!("o{at}"), format!("n{at}.other.example")))
        .collect();
    server.load(X, 1, &outside);
    server
        .until("150 refusals", Duration::from_secs(60), |_| {
            meters.refused("out-of-scope") == Some(150)
        })
        .await;
    let report = server.report(X).unwrap();
    assert_eq!(report.refused.len(), 100);
    assert_eq!(report.refused_more, 50);
}

/// Test 4. A plan that waits for the operator counts `held` at each round that plans it: X drops
/// three of its four members, `held` 1 and the state `held`. Past the gap, a revision of another
/// zone asks a round, which the count of rounds shows, and `held` is 2. Breaks: `Done::Held`
/// counts `applied`; `held` counts once and not at each round.
#[tokio::test(start_paused = true)]
async fn a_plan_that_waits_counts_held_at_each_round() {
    let meters = Meters::new();
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    let members = named("f", 4);
    server.load(X, 1, &members);
    server
        .until("applied", Duration::from_secs(60), |_| {
            meters.syncs("applied") == 1
        })
        .await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(X, 2, &members[..1]);
    server
        .until("held", Duration::from_secs(60), |_| {
            meters.syncs("held") == 1 && meters.zones("held") == Some(1)
        })
        .await;
    tokio::time::advance(Duration::from_secs(61)).await;
    round_after_revision(&server, "other.test").await;
    server
        .until("held again", Duration::from_secs(30), |_| {
            meters.syncs("held") == 2
        })
        .await;
    assert_eq!(meters.syncs("applied"), 1);
    assert_eq!(meters.members(), Some(4));
}

/// Gives a directory the mode 0700 again when it drops, so a test that panics leaves no directory
/// at 0500 behind.
#[cfg(unix)]
struct Opened(PathBuf);

#[cfg(unix)]
impl Drop for Opened {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
    }
}

/// Test 5. A sync that fails counts `failed`, and the rounds of its wait count nothing: the copy
/// that an earlier zone left at the id of the new member cannot be deleted, so the sync is refused
/// before its row is staged. A revision inside the wait asks a round, which plans nothing. Once the
/// directory can change again, the retry after the wait applies. A user that the mode does not
/// stop, such as root, cannot run this test, so it ends there. Breaks: `Done::Failed` counts
/// nothing; `Done::Waiting` counts `failed`.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_sync_that_fails_counts_failed_and_its_wait_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let meters = Meters::new();
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    let listed = named("e", 1);
    let name = dns_proto::Name::from_text(&listed[0].1).unwrap();
    let label = zone::catalog::Label::new(listed[0].0.as_bytes()).unwrap();
    let id = zone::catalog::member_id(&name, &label);
    let copy = zone_store::secondary_copies::path(&server.running.shared.state_root, &id);
    let directory = copy.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(&copy, "left by an earlier zone\n").unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();
    let opened = Opened(directory.clone());
    let probe = directory.join("probe");
    if std::fs::write(&probe, b"").is_ok() {
        std::fs::remove_file(&probe).unwrap();
        return;
    }
    server.load(X, 1, &listed);
    server
        .until("failed", Duration::from_secs(60), |_| {
            meters.syncs("failed") == 1 && meters.zones("failed") == Some(1)
        })
        .await;
    tokio::time::advance(Duration::from_secs(5)).await;
    round_after_revision(&server, "other.test").await;
    let outcomes = ["applied", "unchanged", "held", "paced", "failed", "unknown"];
    let counts: Vec<u64> = outcomes.iter().map(|each| meters.syncs(each)).collect();
    assert_eq!(
        counts,
        [0, 0, 0, 0, 1, 0],
        "the round in the wait counts nothing"
    );
    drop(opened);
    server
        .until("the retry", Duration::from_secs(300), |_| {
            meters.syncs("applied") == 1
        })
        .await;
    assert_eq!(meters.syncs("failed"), 1);
    assert_eq!(meters.members(), Some(1));
}

/// Test 5, the unknown case. A check refuses the sync after its row, so the submit does not say
/// whether its revision runs: `unknown` 1, `failed` 0, and the state `failed`. The outcome starts
/// the gap of the catalog zone, so a revision inside it asks a round that does not plan the zone
/// and counts nothing, and the retry after the wait applies. Break: `Done::Unknown` counts
/// `failed`.
#[tokio::test(start_paused = true)]
async fn an_unknown_sync_counts_unknown() {
    let meters = Meters::new();
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    config::refuse_catalog_syncs_for_tests(&server.running.manager, 1);
    server.load(X, 1, &named("u", 1));
    server
        .until("unknown", Duration::from_secs(60), |_| {
            meters.syncs("unknown") == 1 && meters.zones("failed") == Some(1)
        })
        .await;
    assert_eq!(meters.syncs("failed"), 0);
    tokio::time::advance(Duration::from_secs(5)).await;
    round_after_revision(&server, "other.test").await;
    let outcomes = ["applied", "unchanged", "held", "paced", "failed", "unknown"];
    let counts: Vec<u64> = outcomes.iter().map(|each| meters.syncs(each)).collect();
    assert_eq!(
        counts,
        [0, 0, 0, 0, 0, 1],
        "the round in the gap counts nothing"
    );
    server
        .until("the retry", Duration::from_secs(300), |_| {
            meters.syncs("applied") == 1
        })
        .await;
    assert_eq!(meters.syncs("failed"), 0);
}

/// Test 6. A plan that changes nothing counts `unchanged`, and `applied` stays: a load syncs, and
/// past the gap a revision of another zone asks a round. Break: `unchanged` counts only where the
/// report takes the outcome.
#[tokio::test(start_paused = true)]
async fn a_plan_that_changes_nothing_counts_unchanged() {
    let meters = Meters::new();
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    server.load(X, 1, &named("c", 1));
    server
        .until("applied", Duration::from_secs(60), |_| {
            meters.syncs("applied") == 1
        })
        .await;
    tokio::time::advance(Duration::from_secs(61)).await;
    let before = meters.syncs("unchanged");
    round_after_revision(&server, "other.test").await;
    server
        .until("unchanged", Duration::from_secs(30), |_| {
            meters.syncs("unchanged") > before
        })
        .await;
    assert_eq!(meters.syncs("applied"), 1);
}

/// Test 7. A revision that deletes the catalog zone and its members takes its state, its refusals
/// and its members out of the gauges. Breaks: `follow` keeps the refusals of a catalog zone that
/// left; `publish` sets only the states with a count above 0.
#[tokio::test(start_paused = true)]
async fn a_catalog_zone_that_goes_leaves_the_gauges() {
    let meters = Meters::new();
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    let mut listed = named("d", 2);
    listed.push((String::from("o1"), String::from("one.other.example")));
    server.load(X, 1, &listed);
    server
        .until("the members", Duration::from_secs(60), |_| {
            meters.members() == Some(2)
                && meters.zones("valid") == Some(1)
                && meters.refused("out-of-scope") == Some(1)
        })
        .await;
    let catalog = super::super::zone_id(X);
    let mut files: Vec<Payload> = server
        .running
        .live
        .snapshot()
        .zones
        .iter()
        .filter(|zone| {
            zone.overrides()
                .consumer()
                .is_some_and(|consumer| *consumer.catalog() == catalog)
        })
        .map(|zone| Payload::DeleteFile {
            path: PathBuf::from(format!("zones/{}/zone.toml", zone.id())),
        })
        .collect();
    assert_eq!(files.len(), 2);
    files.push(Payload::DeleteFile { path: meta_path(X) });
    server.running.revise("gone", Payload::Batch(files));
    server
        .until("the gauges at 0", Duration::from_secs(60), |_| {
            meters.all_zero()
        })
        .await;
}

/// Test 8. The stop of the task sets every label of the three gauges to 0. Break: the drop of
/// `Syncs` zeroes nothing.
#[tokio::test(start_paused = true)]
async fn the_stop_sets_the_gauges_to_zero() {
    let meters = Meters::new();
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    let mut listed = named("s", 1);
    listed.push((String::from("o1"), String::from("one.other.example")));
    server.load(X, 1, &listed);
    server
        .until("the member", Duration::from_secs(60), |_| {
            meters.members() == Some(1)
                && meters.zones("valid") == Some(1)
                && meters.refused("out-of-scope") == Some(1)
        })
        .await;
    server.running.shared.stop.close();
    server
        .until("the gauges at 0", Duration::from_secs(60), |_| {
            meters.all_zero()
        })
        .await;
}
