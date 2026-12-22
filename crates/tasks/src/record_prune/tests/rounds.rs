//! The counters, the gauge and the warning of the ledger with real rounds of the prunes over a real
//! store. The rows of the ledger and the failure of the store come through a second connection to
//! `state.sqlite`: a trigger that aborts the stamp rolls the whole batch back, as a full disk
//! does. Each test opens that connection once, before the trigger goes in, and keeps it: an open
//! checks the schema of the ledger and refuses a trigger that is not of the part.

#[cfg(debug_assertions)]
use std::path::Path;
use std::path::PathBuf;
use tadoru_core::UnixSeconds;

use super::*;
use config::{Decided, Roots, Source};

/// The wall time of the frame of the process.
const WALL: i64 = 1_800_000_000;
#[cfg(debug_assertions)]
const ORIGINS: [&str; 3] = ["dynamic-update", "acme", "aging"];

/// A server with an adopted configuration, its state root and its manager.
fn server() -> (tempfile::TempDir, PathBuf, ConfigManager) {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::state_file::testing::state_file(&roots.state.path).unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    manager.adopt(UnixSeconds::new(100)).unwrap();
    let root = roots.state.path.clone();
    (dir, root, manager)
}

/// The connection of its own to the ledger under `root`, opened while the schema is still the one
/// of the part.
#[cfg(debug_assertions)]
fn open_side(root: &Path) -> state::ControlStore {
    state::state_file::testing::control(root).unwrap()
}

/// Run `sql` on the connection of its own to the ledger.
#[cfg(debug_assertions)]
fn on_the_side(side: &state::ControlStore, sql: &str) {
    side.lock_for_tests().execute_batch(sql).unwrap();
}

/// `count` finished commands of the prune, tagged `tag`, of the three origins in turn.
#[cfg(debug_assertions)]
fn finished(side: &state::ControlStore, tag: &str, count: usize) {
    for index in 0..count {
        let origin = ORIGINS[index % ORIGINS.len()];
        on_the_side(
            side,
            &format!(
                "INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
                 VALUES ('{origin}:{tag}{index}', '{origin}', 'a change', 'failed', 1, 1)"
            ),
        );
    }
}

/// Make each stamp of the ledger fail, as a full disk would, or stop that.
#[cfg(debug_assertions)]
fn failing(side: &state::ControlStore, fail: bool) {
    on_the_side(
        side,
        if fail {
            "CREATE TRIGGER a_test_of_the_disk BEFORE UPDATE OF kept_from ON commands
             BEGIN SELECT RAISE(ABORT, 'a test of the disk'); END"
        } else {
            "DROP TRIGGER a_test_of_the_disk"
        },
    );
}

/// The rows of `tag` that have a stamp.
#[cfg(debug_assertions)]
fn stamped(side: &state::ControlStore, tag: &str) -> i64 {
    side.lock_for_tests()
        .query_row(
            "SELECT count(*) FROM commands WHERE id GLOB ?1 AND kept_from IS NOT NULL",
            [format!("*:{tag}*")],
            |row| row.get(0),
        )
        .unwrap()
}

/// One tick of the real rounds at the instant `at`, reported to `warnings` at `at`: the warnings
/// of the ledger that are due.
#[cfg(debug_assertions)]
fn tick(manager: &ConfigManager, warnings: &mut Warnings, at: Instant) -> Vec<String> {
    let rounds = manager.prune_rounds(&|| UnixSeconds::new(WALL), &|| false, &|| at, 0);
    assert!(
        rounds
            .events
            .iter()
            .any(|event| event.kind == PruneKind::Ledger),
        "the ledger is an arm: {rounds:?}"
    );
    warnings
        .report(&rounds.events, at)
        .into_iter()
        .filter(|(kind, _)| *kind == PruneKind::Ledger)
        .map(|(_, error)| error)
        .collect()
}

/// The ledger counts what a batch committed and nothing of a batch that rolled back: the first tick
/// stamps 5 rows in the start hold, with the gauge at 1; a failure at the stamp inside the hold
/// moves no count and stamps no row, counts one failure, and the gauge stays 1; the tick after it
/// stamps the 2 rows that waited; past the hold every row goes, and the gauge reads 0, as it does
/// at the next tick, which deletes nothing. Breaks: the counts of a batch taken before its commit,
/// and a gauge set from the deletes.
#[cfg(debug_assertions)]
#[test]
fn real_rounds_count_the_ledger_after_a_commit_alone() {
    let (_dir, root, manager) = server();
    let side = open_side(&root);
    finished(&side, "a", 5);
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let mut warnings = Warnings::default();
    let start = Instant::now();
    let read = |series: &str| sample(&handle.render(), series);
    metrics::with_local_recorder(&recorder, || {
        assert!(tick(&manager, &mut warnings, start).is_empty());
        assert_eq!(read("dns_ledger_rows_stamped_total"), Some(5.0));
        assert_eq!(read("dns_ledger_rows_pruned_total"), Some(0.0));
        assert_eq!(read("dns_ledger_prune_start_hold"), Some(1.0));

        finished(&side, "b", 2);
        failing(&side, true);
        let minute = start + Duration::from_secs(60);
        assert_eq!(tick(&manager, &mut warnings, minute).len(), 1);
        assert_eq!(stamped(&side, "b"), 0, "the batch rolled back");
        assert_eq!(read("dns_ledger_rows_stamped_total"), Some(5.0));
        assert_eq!(read("dns_ledger_rows_capped_total"), Some(0.0));
        assert_eq!(read("dns_ledger_prune_failures_total"), Some(1.0));
        assert_eq!(read("dns_ledger_prune_start_hold"), Some(1.0));

        failing(&side, false);
        let two = start + Duration::from_secs(120);
        assert!(tick(&manager, &mut warnings, two).is_empty());
        assert_eq!(stamped(&side, "b"), 2);
        assert_eq!(read("dns_ledger_rows_stamped_total"), Some(7.0));
        assert_eq!(read("dns_ledger_rows_pruned_total"), Some(0.0));

        let past = start + state::LEDGER_HOLD + Duration::from_secs(86_400);
        assert!(tick(&manager, &mut warnings, past).is_empty());
        assert_eq!(read("dns_ledger_rows_pruned_total"), Some(7.0));
        assert_eq!(read("dns_ledger_rows_stamped_total"), Some(7.0));
        assert_eq!(read("dns_ledger_prune_failures_total"), Some(1.0));
        assert_eq!(read("dns_ledger_prune_start_hold"), Some(0.0));
        let later = past + Duration::from_secs(60);
        assert!(tick(&manager, &mut warnings, later).is_empty());
        assert_eq!(read("dns_ledger_rows_pruned_total"), Some(7.0));
        assert_eq!(read("dns_ledger_prune_start_hold"), Some(0.0));
    });
    assert_eq!(
        stamped(&side, "a") + stamped(&side, "b"),
        0,
        "every row went"
    );
}

/// A store that fails warns once an hour with its error: at once, not a minute later, and again
/// an hour later. A batch that commits, one of no rows too, starts the hour again, so the next
/// failure warns at once. Breaks: a commit of no rows that clears nothing, and a warning at every
/// failure.
#[cfg(debug_assertions)]
#[test]
fn a_failing_ledger_warns_once_an_hour_and_again_after_a_commit_of_no_rows() {
    let (_dir, root, manager) = server();
    let side = open_side(&root);
    let mut warnings = Warnings::default();
    let start = Instant::now();
    let at = |seconds: u64| start + Duration::from_secs(seconds);
    assert!(tick(&manager, &mut warnings, at(0)).is_empty());
    finished(&side, "a", 1);
    failing(&side, true);
    let first = tick(&manager, &mut warnings, at(60));
    assert!(
        matches!(&first[..], [error] if error.contains("a test of the disk")),
        "{first:?}"
    );
    assert!(tick(&manager, &mut warnings, at(120)).is_empty());
    assert_eq!(tick(&manager, &mut warnings, at(60 + 3_600)).len(), 1);

    // The row that failed goes by hand, so the next batch commits with no row to stamp.
    on_the_side(&side, "DELETE FROM commands WHERE id GLOB '*:a*'");
    failing(&side, false);
    let rounds = manager.prune_rounds(&|| UnixSeconds::new(WALL), &|| false, &|| at(3_700), 0);
    let ledger: Vec<_> = rounds
        .events
        .iter()
        .filter(|event| event.kind == PruneKind::Ledger)
        .collect();
    assert!(
        matches!(&ledger[..], [event] if event.outcome == Ok(0) && event.marked.stamped == 0),
        "{ledger:?}"
    );
    warnings.report(&rounds.events, at(3_700));

    finished(&side, "b", 1);
    failing(&side, true);
    assert_eq!(tick(&manager, &mut warnings, at(3_760)).len(), 1);
}

/// The gauge follows the hold while every batch fails: a start whose batch fails reads 1, and a
/// failure past the end of the hold reads 0. The batch that commits after it, which stamps and
/// deletes nothing, reads 0 too. Break: a failure that leaves the gauge.
#[cfg(debug_assertions)]
#[test]
fn the_gauge_follows_the_hold_while_the_batches_fail() {
    let (_dir, root, manager) = server();
    let side = open_side(&root);
    finished(&side, "a", 2);
    failing(&side, true);
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let start = Instant::now();
    let read = |series: &str| sample(&handle.render(), series);
    metrics::with_local_recorder(&recorder, || {
        let mut warnings = at_start(&manager);
        assert_eq!(read("dns_ledger_prune_start_hold"), Some(1.0));
        assert_eq!(read("dns_ledger_prune_failures_total"), Some(1.0));
        assert_eq!(read("dns_ledger_rows_stamped_total"), None);
        let past = start + state::LEDGER_HOLD + Duration::from_secs(3_600);
        assert_eq!(tick(&manager, &mut warnings, past).len(), 1);
        assert_eq!(read("dns_ledger_prune_start_hold"), Some(0.0));
        assert_eq!(read("dns_ledger_prune_failures_total"), Some(2.0));
        failing(&side, false);
        let later = past + Duration::from_secs(60);
        assert!(tick(&manager, &mut warnings, later).is_empty());
        assert_eq!(read("dns_ledger_rows_stamped_total"), Some(2.0));
        assert_eq!(read("dns_ledger_rows_pruned_total"), Some(0.0));
        assert_eq!(read("dns_ledger_prune_start_hold"), Some(0.0));
    });
    assert_eq!(stamped(&side, "a"), 2);
}

/// The gauge reads 1 from the start of the process, before its first batch: the first batch of the
/// start, the window's, finds it at 1 when it reads its clock under the lock of the applier, and a
/// start whose applier is closed runs no batch and still says the hold. Breaks: a start that does
/// not set the gauge first, and one that sets it after its batches.
#[test]
fn the_start_sets_the_gauge_before_its_first_batch() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let gauge = || sample(&handle.render(), "dns_ledger_prune_start_hold");
    let (_dir, _root, manager) = server();
    let first = std::cell::Cell::new(None);
    metrics::with_local_recorder(&recorder, || {
        at_start_with(&manager, &|| {
            if first.get().is_none() {
                first.set(Some(gauge()));
            }
            tadoru_core::UnixSeconds::new(WALL)
        });
    });
    assert_eq!(
        first.get(),
        Some(Some(1.0)),
        "at the clock of the first batch"
    );

    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let (_dir, _root, manager) = server();
    manager.close();
    metrics::with_local_recorder(&recorder, || {
        at_start(&manager);
    });
    let text = handle.render();
    assert_eq!(sample(&text, "dns_ledger_prune_start_hold"), Some(1.0));
    assert_eq!(sample(&text, "dns_ledger_prune_failures_total"), None);
}
