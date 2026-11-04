//! The metrics of the store (task 19 of `12-zone-replication/01-serial-witness.md`, "What an
//! operator sees"): the time of each write, its failures, and the rows.

use metrics_exporter_prometheus::PrometheusBuilder;

use super::tests::{served, store};
use super::*;
use crate::telemetry::names::{WITNESS_FAILURES, WITNESS_ROWS, WITNESS_SYNC};

/// What `run` records, in the text that `/metrics` serves.
fn rendered(run: impl FnOnce()) -> String {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, run);
    handle.render()
}

/// The value of the series `series` in `text`, the whole name with its labels.
fn value(text: &str, series: &str) -> Option<f64> {
    text.lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' ')?.parse().ok())
}

/// One write that lands, one that fails before its commit, and one that fails after it. The
/// failures count the two that failed, the time counts the two that reached their commit, and the
/// rows follow each commit and each read. A refused write counts as a failure too, and records no
/// time. Break: drop the count of a failure, the time of a commit or the set of the rows, and
/// this fails.
#[test]
fn a_write_counts_its_time_its_failure_and_the_rows() {
    let (_dir, store) = store();
    let text = rendered(|| {
        store
            .record(&[WitnessWrite::Serve(served("a.test", 1, 1))])
            .unwrap();
        store.fail_next_write();
        assert!(
            store
                .record(&[WitnessWrite::Serve(served("b.test", 1, 1))])
                .is_err()
        );
        store.fail_next_write_after_commit();
        assert!(
            store
                .record(&[WitnessWrite::Serve(served("c.test", 1, 1))])
                .is_err()
        );
        // A serial that goes back is refused before its commit.
        assert!(
            store
                .record(&[WitnessWrite::Serve(served("a.test", 1, 0))])
                .is_err()
        );
    });
    assert_eq!(value(&text, WITNESS_FAILURES), Some(3.0), "{text}");
    assert_eq!(
        value(&text, &format!("{WITNESS_SYNC}_count")),
        Some(2.0),
        "{text}"
    );
    assert_eq!(value(&text, WITNESS_ROWS), Some(2.0), "{text}");

    // A read sets the rows from what it reads.
    let text = rendered(|| {
        store.read_all().unwrap();
    });
    assert_eq!(value(&text, WITNESS_ROWS), Some(2.0), "{text}");
    assert_eq!(value(&text, WITNESS_FAILURES), None, "{text}");
}

/// A write that lands with no failure counts no failure. The control of the test above.
#[test]
fn a_write_that_lands_counts_no_failure() {
    let (_dir, store) = store();
    let text = rendered(|| {
        store
            .record(&[WitnessWrite::Serve(served("a.test", 1, 1))])
            .unwrap();
    });
    assert_eq!(value(&text, WITNESS_FAILURES), None, "{text}");
    assert_eq!(value(&text, WITNESS_ROWS), Some(1.0), "{text}");
}
