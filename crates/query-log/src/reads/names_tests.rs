//! The dictionary of the names of the open segment in the snapshot: a filter of the name over the
//! open segment decodes only the frames whose name bloom holds a name of the dictionary that
//! matches, a read whose snapshot outlives a seal keeps the names of its own segment, and the
//! writer publishes the names of each frame that a sync covers, and of a segment that its start
//! took up again.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::LazyLock;
use std::time::Duration;

use dns_proto::Name;

use super::filter_tests::{HOUR, ORDERS};
use super::testing::{Asked, DAY, TestLog, read, read_noting, row};
use super::{Bounds, Busy, ReadError};
use crate::cursor::{Cursor, Page};
use crate::flow::testing::{NOW, Run, free, send, shown, taken};
use crate::frame::{IndexEntry, Kind, Row};
use crate::index::INDEX_CACHE;
use crate::segment::name_bits;
use crate::{Filter, NameFilter, NamePart};

/// The rows of each of the first five frames of the open segment of [`open_log`].
const SMALL: u64 = 300;
/// The rows of its last frame, whose bloom holds many bits.
const DENSE: u64 = 2_000;
const FRAMES: u64 = 6;

/// The frame of [`open_log`] that holds the row `id`, from 0.
const fn frame_of(id: u64) -> u64 {
    match id <= 5 * SMALL {
        true => (id - 1) / SMALL,
        false => 5,
    }
}

/// The name of each row of [`open_log`]: each its own, under the zone of its frame.
static NAMES: LazyLock<Vec<String>> = LazyLock::new(|| {
    (0..=5 * SMALL + DENSE + 10)
        .map(|id| format!("r{id}.f{}.open.test.", frame_of(id.max(1))))
        .collect()
});

fn named(id: u64, at: i64, client: u8) -> Row<'static> {
    Row {
        name: Some(NAMES[usize::try_from(id).unwrap()].as_str()),
        ..row(id, at, client)
    }
}

/// A log whose open segment holds six frames, with no sealed segment and no row that waits.
fn open_log() -> TestLog {
    let mut log = TestLog::new(INDEX_CACHE);
    log.make = named;
    log.open_at(DAY);
    for frame in 0..FRAMES {
        let count = if frame < 5 { SMALL } else { DENSE };
        let times: Vec<i64> = (0..count)
            .map(|n| DAY + i64::try_from(frame * 10_000 + n).unwrap())
            .collect();
        log.wait(&times, &[1]);
        log.flush();
    }
    log
}

/// The entries of the frames of rows of the open segment of `log`.
fn open_entries(log: &TestLog) -> Vec<IndexEntry> {
    let snapshot = log.snapshots.lock().unwrap().clone();
    snapshot
        .frames
        .iter()
        .flat_map(|frames| frames.iter())
        .filter(|entry| entry.kind == Kind::Rows)
        .cloned()
        .collect()
}

/// Whether the name bloom of `entry` holds every bit of `name`.
fn bloom_holds(entry: &IndexEntry, name: &str) -> bool {
    name_bits(name)
        .iter()
        .all(|bit| entry.name_bloom[bit / 8] & (1 << (bit % 8)) != 0)
}

/// The ids of the rows of `log` that `filter` takes.
fn expected(log: &TestLog, filter: &Filter) -> BTreeSet<i64> {
    log.rows
        .keys()
        .filter(|id| filter.matches(&log.row_of(**id)))
        .map(|id| *id as i64)
        .collect()
}

fn ids(page: &Page) -> BTreeSet<i64> {
    page.rows.iter().map(|row| row.id).collect()
}

/// A name alone that the open segment holds, one that it does not hold though the bloom of a
/// frame holds its bits, a subtree and a part of a name decode only the frames whose name bloom
/// holds a name of the dictionary that matches, and give the rows that match. The name that the
/// segment does not hold decodes no frame. Break: read the frames of the open segment by their
/// blooms alone.
#[test]
fn a_name_filter_over_the_open_segment_decodes_only_the_frames_of_its_names() {
    let log = open_log();
    let entries = open_entries(&log);
    assert_eq!(entries.len(), FRAMES as usize);
    let held: Vec<&str> = (1..=5 * SMALL + DENSE)
        .map(|id| NAMES[id as usize].as_str())
        .collect();
    let absent = (0..100_000)
        .map(|n| format!("probe-{n}.absent.test."))
        .find(|name| bloom_holds(&entries[5], name))
        .expect("a name that the bloom of the dense frame holds");
    let filters = [
        Filter {
            name: Some(NameFilter::exact(
                &Name::from_text("r10.f0.open.test").unwrap(),
            )),
            ..Filter::default()
        },
        Filter {
            name: Some(NameFilter::exact(
                &Name::from_text(absent.trim_end_matches('.')).unwrap(),
            )),
            ..Filter::default()
        },
        Filter {
            name: NameFilter::subtree(&Name::from_text("f3.open.test").unwrap()),
            ..Filter::default()
        },
        Filter {
            name_contains: NamePart::new("f2.open"),
            ..Filter::default()
        },
    ];
    for (at, filter) in filters.iter().enumerate() {
        let matching: Vec<&str> = held
            .iter()
            .copied()
            .filter(|name| filter.name_matches(name))
            .collect();
        assert_eq!(matching.is_empty(), at == 1, "{filter:?}");
        let frames: BTreeSet<u32> = entries
            .iter()
            .filter(|entry| matching.iter().any(|name| bloom_holds(entry, name)))
            .map(|entry| entry.number)
            .collect();
        assert!(frames.len() < entries.len() / 2, "{filter:?}: {frames:?}");
        let (page, decoded) = read_noting(
            &log.reads,
            &log.snapshots,
            Asked {
                filter: filter.clone(),
                ..Asked::every(ORDERS[0], Cursor::Newest, 5_000)
            },
        );
        let page = page.unwrap();
        assert_eq!(ids(&page), expected(&log, filter), "{filter:?}");
        let decoded: BTreeSet<u32> = decoded.iter().map(|(_, number)| *number).collect();
        assert_eq!(decoded, frames, "{filter:?}");
    }
}

/// A search of the dictionary of the open segment that the time of the page stops never says
/// that no name matches: the page ends at its bound with no row, and the same page with the time
/// of a page gives the row. Break: answer `NoName` where the time stops the search.
#[test]
fn a_page_whose_time_stops_the_search_of_the_open_segment_loses_no_row() {
    let log = open_log();
    let filter = Filter {
        name_contains: NamePart::new("r1999.f5"),
        ..Filter::default()
    };
    for order in ORDERS {
        let asked = |bounds| Asked {
            filter: filter.clone(),
            bounds,
            ..Asked::every(order, Cursor::Newest, 10)
        };
        let stopped = Bounds {
            time: Duration::ZERO,
            ..Bounds::PAGE
        };
        match read(&log.reads, &log.snapshots, asked(stopped)) {
            Err(ReadError::Busy(Busy::NoProgress)) => {}
            Ok(page) => {
                assert!(page.rows.is_empty(), "{order:?}");
                assert!(page.before.is_some(), "{order:?}: the walk goes on");
            }
            Err(error) => panic!("{order:?}: {error}"),
        }
        let page = read(&log.reads, &log.snapshots, asked(Bounds::PAGE)).unwrap();
        assert_eq!(ids(&page), BTreeSet::from([1999]), "{order:?}");
    }
}

/// A read whose snapshot outlives the seal of its segment and the open of the next one keeps
/// the dictionary of its own segment, and gives the rows that it gave before the seal. The next
/// segment publishes a dictionary of its own names alone.
#[test]
fn a_snapshot_that_outlives_a_seal_keeps_the_names_of_its_segment() {
    let mut log = open_log();
    let filters = [
        Filter {
            name: NameFilter::subtree(&Name::from_text("f4.open.test").unwrap()),
            ..Filter::default()
        },
        Filter {
            name: Some(NameFilter::exact(
                &Name::from_text("r7.f0.open.test").unwrap(),
            )),
            ..Filter::default()
        },
    ];
    let page = |log: &TestLog, filter: &Filter| {
        read(
            &log.reads,
            &log.snapshots,
            Asked {
                filter: filter.clone(),
                ..Asked::every(ORDERS[0], Cursor::Newest, 5_000)
            },
        )
        .unwrap()
    };
    let before: Vec<BTreeSet<i64>> = filters
        .iter()
        .map(|filter| ids(&page(&log, filter)))
        .collect();
    assert!(before.iter().all(|ids| !ids.is_empty()));
    let old = log.snapshots.lock().unwrap().clone();
    log.open_at(DAY + HOUR);
    log.wait(&[DAY + HOUR], &[1]);
    log.flush();
    let new = log.snapshots.lock().unwrap().clone();
    let names = new.names.as_ref().expect("the names of the new segment");
    assert_eq!(names.len(), 1);
    assert!(names.contains(&NAMES[5 * SMALL as usize + DENSE as usize + 1]));
    *log.snapshots.lock().unwrap() = old;
    for (filter, before) in filters.iter().zip(&before) {
        assert_eq!(&ids(&page(&log, filter)), before, "{filter:?}");
    }
}

/// The names that the snapshot of `run` publishes for its open segment.
fn published(run: &Run) -> BTreeSet<String> {
    let snapshot = run.flow().snapshot();
    let names = snapshot
        .names
        .as_ref()
        .expect("the snapshot holds the names of its open segment");
    let mut all = BTreeSet::new();
    for part in names.parts() {
        for at in 0..part.len() {
            assert!(all.insert(part.get(at).to_owned()), "a name in two parts");
        }
    }
    all
}

/// The names of the rows that [`send`] sends from `from`.
fn sent(from: u64, count: u64) -> BTreeSet<String> {
    (from..from + count)
        .map(|n| format!("host-{n}.example."))
        .collect()
}

/// Send `count` rows from `from` and flush them to a frame on the disk.
fn written(run: &Run, from: u64, count: u64) {
    send(run, from, count, NOW);
    taken(run);
    shown(run, usize::try_from(count).unwrap());
    run.flush_until("the rows on the disk", |flow| {
        flow.snapshot().waiting().count() == 0
    });
}

/// The writer publishes the names of the frames of its open segment with each sync: after each
/// flush, the snapshot holds exactly the names of the rows of the segment. After a seal, the next
/// segment holds the names of its own rows alone, and a snapshot of before the seal still holds
/// its own. Breaks: keep the names of the sealed segment in the next one; publish the frames of a
/// sync and not their names.
#[test]
fn the_writer_publishes_the_names_of_each_frame_of_its_open_segment() {
    let run = Run::started();
    written(&run, 0, 20);
    assert_eq!(published(&run), sent(0, 20));
    written(&run, 10, 30);
    assert_eq!(published(&run), sent(0, 40));
    let old = run.flow().snapshot();
    run.flow()
        .shared()
        .seal_before
        .lock()
        .unwrap()
        .push(Kind::Rows);
    written(&run, 100, 5);
    assert_ne!(run.flow().snapshot().segment, old.segment, "a seal came");
    assert_eq!(published(&run), sent(100, 5));
    let kept = old.names.as_ref().unwrap();
    assert_eq!(kept.len(), 40);
    assert!(!kept.contains("host-100.example."));
}

/// A start that takes the open segment up again publishes the dictionary of its names with its
/// frames. Break: publish an empty dictionary at the start.
#[test]
fn a_start_publishes_the_names_of_the_segment_that_it_takes_up() {
    let mut run = Run::started();
    written(&run, 0, 25);
    let segment = run.flow().snapshot().segment;
    assert!(run.stop());
    run.start(free());
    run.until_started();
    assert_eq!(
        run.flow().snapshot().segment,
        segment,
        "the start took it up"
    );
    assert_eq!(published(&run), sent(0, 25));
}

/// The ids of the rows of a whole page of the flow of `run` under `filter`, newest first.
fn flow_ids(run: &Run, filter: &Filter) -> BTreeSet<i64> {
    let mut body = run
        .flow()
        .page(&super::Ask {
            from: i64::MIN,
            to: i64::MAX,
            order: ORDERS[0],
            cursor: Cursor::Newest,
            limit: 1_000,
            filter,
        })
        .unwrap();
    let bytes: Vec<u8> = std::iter::from_fn(|| body.next_chunk())
        .flat_map(|chunk| chunk.bytes().to_vec())
        .collect();
    let page: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    page["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_i64().unwrap())
        .collect()
}

/// Send 20 rows of the frame `frame`, each named `r<n>.f<frame>.flow.test.`, and flush them into
/// a frame of their own. The ids of the rows on the disk after it.
fn named_frame(run: &Run, frame: u64) {
    let feed = run.flow().feed();
    for n in 0..20 {
        feed.record_stamped(crate::flow::testing::row_named(
            NOW,
            &format!("r{n}.f{frame}.flow.test."),
        ));
    }
    taken(run);
    shown(run, 20);
    run.flush_until("the rows on the disk", |flow| {
        flow.snapshot().waiting().count() == 0
    });
}

/// A page of the flow reads the dictionary that the snapshot of the writer published: a subtree
/// over the open segment decodes only the frames whose name bloom holds a name of it, through the
/// reads of the flow. After a panic of the writer, the read of the disk publishes the frames with
/// no dictionary, and a page reads the named rows of the frame that the panic left by their
/// blooms. Breaks: the reads of the flow take no dictionary from the snapshot; a snapshot keeps
/// a dictionary that does not hold the names of its last frame.
#[test]
fn a_page_of_the_flow_reads_the_dictionary_and_falls_back_after_a_panic() {
    let run = Run::started();
    for frame in 0..4 {
        named_frame(&run, frame);
    }
    let snapshot = run.flow().snapshot();
    assert!(snapshot.names.is_some());
    let entries: Vec<IndexEntry> = snapshot
        .frames()
        .filter(|entry| entry.kind == Kind::Rows)
        .cloned()
        .collect();
    assert_eq!(entries.len(), 4);
    let filter = Filter {
        name: NameFilter::subtree(&Name::from_text("f2.flow.test").unwrap()),
        ..Filter::default()
    };
    let matching: Vec<String> = (0..20).map(|n| format!("r{n}.f2.flow.test.")).collect();
    let frames: BTreeSet<u32> = entries
        .iter()
        .filter(|entry| matching.iter().any(|name| bloom_holds(entry, name)))
        .map(|entry| entry.number)
        .collect();
    assert!(frames.len() < entries.len(), "{frames:?}");
    let decoded = super::hooks::Decoded::default();
    let noting = super::hooks::noting_tree(&run.telemetry(), std::sync::Arc::clone(&decoded));
    let ids = flow_ids(&run, &filter);
    drop(noting);
    assert_eq!(ids.len(), 20);
    let decoded: BTreeSet<u32> = decoded
        .lock()
        .unwrap()
        .iter()
        .map(|(_, number)| *number)
        .collect();
    assert_eq!(decoded, frames);
    // A panic before the sync of the next frame: its rows are in the file, and the read of the
    // disk after the panic takes them up, with a gap after them.
    run.flow()
        .shared()
        .before_sync
        .set(|| panic!("the writer panics before its sync"));
    let feed = run.flow().feed();
    for n in 0..5 {
        feed.record_stamped(crate::flow::testing::row_named(
            NOW,
            &format!("late{n}.f4.flow.test."),
        ));
    }
    taken(&run);
    shown(&run, 5);
    run.step(crate::flow::FLUSH_EVERY);
    crate::flow::testing::until("the read of the disk after the panic", || {
        let snapshot = run.flow().snapshot();
        snapshot.names.is_none() && snapshot.waiting().count() == 0
    });
    let late = Filter {
        name_contains: NamePart::new("late"),
        ..Filter::default()
    };
    assert_eq!(
        flow_ids(&run, &late).len(),
        5,
        "the rows that the panic left"
    );
    assert_eq!(flow_ids(&run, &filter), ids);
}
