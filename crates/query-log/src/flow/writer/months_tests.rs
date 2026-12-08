//! The tests of the prune of the month files of the rollups: a month past the days of the stats
//! goes, by the rollups and by the writer, and the month of the clock and the months within the
//! days of the stats stay.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};

use crate::OneIn;
use crate::durable::Tree;
use crate::flow::testing::{NOW, Run, free, put_seal};
use crate::frame::{Client, Row};
use crate::rollup::bench::{Bench, in_the_seals};
use crate::rollup::{HOUR_MS, OPEN_HOUR, month_days, months};
use crate::{Kind as Request, PolicyState, Source};

const MINUTE: i64 = 60_000;

fn row(at: i64) -> Row<'static> {
    Row {
        id: 0,
        at,
        elapsed_us: 1_000,
        qtype: 1,
        rcode: 0,
        answers: 1,
        source: Source::Cache,
        dnssec: None,
        policy: PolicyState::Applied,
        block_origin: None,
        kind: Request::Query,
        authoritative: None,
        extended_errors: None,
        transport: None,
        name: Some("example.org"),
        client: Some(Client {
            address: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            name: None,
            group: None,
        }),
        via: None,
        upstream: None,
        block_list: None,
        block_rule: None,
        block_name: None,
        chain: None,
        path: None,
        block_group: None,
    }
}

/// With one day of the stats, the month files of October and November go once the open hour is
/// on 2 December, and the file of December stays. A start after the deletes reads the rest, and
/// its prune finds nothing more.
#[test]
fn a_month_file_goes_once_its_last_day_is_before_the_days_of_the_stats() {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    let december = month_days(2026, 12).0;
    put_seal(&tree, month_days(2026, 10).0 + HOUR_MS, None);
    let (mut bench, _) = Bench::start(root.path(), december - HOUR_MS + 10 * MINUTE, OPEN_HOUR, 1);
    bench.rows(vec![row(december - HOUR_MS + 20 * MINUTE)], OneIn::EVERY);
    let mut now = december + 30 * MINUTE;
    bench.flush(now);
    let out = tree.backups_out().unwrap().unwrap();
    // The first day of the stats is 30 November: November stays.
    let (gone, failed) = bench.rollups.prune_months(&tree, &out, now);
    assert!(failed.is_none());
    assert_eq!(gone, [(2026, 10)]);
    now += 24 * HOUR_MS;
    bench.rows(vec![row(now - 5 * MINUTE)], OneIn::EVERY);
    bench.flush(now);
    let (gone, _) = bench.rollups.prune_months(&tree, &out, now);
    assert_eq!(gone, [(2026, 11)]);
    assert_eq!(months(&tree).unwrap(), [(2026, 12)]);
    drop(bench);
    let (mut bench, _) = Bench::start(root.path(), now + MINUTE, OPEN_HOUR, 1);
    assert!(!in_the_seals(root.path()).is_empty());
    let (gone, _) = bench.rollups.prune_months(&tree, &out, now + MINUTE);
    assert_eq!(gone, []);
}

/// The writer deletes the month files past the days of the stats after the first close of its
/// start, and keeps the others. A restart finds the same months.
#[test]
fn the_writer_deletes_the_month_files_past_the_days_of_the_stats_at_its_start() {
    let mut run = Run::new();
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    put_seal(&tree, month_days(2025, 1).0 + HOUR_MS, None);
    put_seal(&tree, month_days(2026, 1).0 + HOUR_MS, None);
    run.start(free());
    run.until_started();
    run.flush_until("the delete of the old month", |_| {
        !months(&tree).unwrap().contains(&(2025, 1))
    });
    let kept = months(&tree).unwrap();
    assert!(kept.contains(&(2026, 1)), "{kept:?}");
    assert!(kept.contains(&crate::rollup::month_of(NOW)), "{kept:?}");
    assert!(run.stop());
    run.start(free());
    run.until_started();
    assert_eq!(months(&tree).unwrap(), kept);
}
