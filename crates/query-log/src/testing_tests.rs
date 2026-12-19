//! The fixtures that read the rows of a log of segments for the tests of other crates:
//! `testing::rows` gives each row that the reads see once, newest first, from the frames that a
//! flush synced and from the rows that still wait, and `testing::stored` gives the row that it
//! was given.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::testing as t;
use crate::{Privacy, QueryFacts, Source};

/// Three rows go into synced frames at a flush, then two more wait in the snapshot. The five come
/// back once each, newest first, with the fields that they were given. A control holds that the
/// first three left the snapshot. Break: read the rows that wait alone, and the first three are
/// lost.
#[test]
fn the_rows_of_the_frames_and_the_rows_that_wait_come_back_once_each() {
    let dir = tempfile::tempdir().unwrap();
    let clock = crate::flow::Manual::at(3_600_000);
    let running = t::store_on_disk_at(dir.path(), Privacy::STORE_ALL, &clock);
    let record = |n: i64| {
        running.log.record_stamped(t::row(QueryFacts {
            name: Some(t::name(&format!("host-{n}.example."))),
            ..t::facts(3_600_000 + n, 1, 0, Source::Forwarded)
        }));
    };
    for n in 0..3 {
        record(n);
    }
    t::until_published(&running.store, &clock);
    t::step_store(&clock, crate::flow::FLUSH_EVERY);
    let flow = running.store.flow().unwrap();
    assert_eq!(
        flow.published_snapshot().waiting().count(),
        0,
        "the flush synced the first three rows"
    );
    for n in 3..5 {
        record(n);
    }
    t::until_published(&running.store, &clock);
    let rows = t::rows(&running.store, 5);
    let names: Vec<String> = rows.iter().map(|row| row.name.clone().unwrap()).collect();
    assert_eq!(
        names,
        (0..5)
            .rev()
            .map(|n| format!("host-{n}.example."))
            .collect::<Vec<_>>()
    );
    let times: Vec<i64> = rows.iter().map(|row| row.at).collect();
    assert_eq!(
        times,
        (0..5).rev().map(|n| 3_600_000 + n).collect::<Vec<_>>()
    );
}

/// `stored` gives back the row that it was given, with its name and its client.
#[test]
fn stored_gives_the_row_that_it_was_given() {
    let stored = t::stored(t::row(QueryFacts {
        name: Some(t::name("one.example.")),
        client: Some("192.0.2.7".parse().unwrap()),
        ..t::facts(1_000, 28, 0, Source::Cache)
    }));
    assert_eq!(stored.name.as_deref(), Some("one.example."));
    assert_eq!(stored.client, Some("192.0.2.7".parse().unwrap()));
    assert_eq!(stored.qtype, 28);
}
