//! The place of a segment and its names, the size at which it seals, the name bloom, and the rules
//! of the seal at their edges. Also the helpers that the other tests of the segment share.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use super::*;
use crate::durable::hooks::Recorder;
use crate::durable::{BackupsOut, Tree};
use crate::frame::{Body, Client, Gap, GapCause, Row};
use crate::keep_out::{Hold, KeepBackupsOut};
use crate::{Kind as Request, PolicyState, Source};

/// 2026-12-03 00:00 UTC, in milliseconds.
pub(super) const DAY: i64 = 1_796_256_000_000;
/// An hour, in milliseconds.
pub(super) const HOUR: i64 = 3_600_000;
/// The id of the store of the tests.
pub(super) const STORE: [u8; 16] = [7; 16];

/// A hold of `prune.lock` that no backup ever holds.
pub(super) fn free() -> Arc<dyn KeepBackupsOut> {
    Arc::new(|| Ok(Some(Box::new(()) as Hold)))
}

/// A hold of `prune.lock` that a backup always holds.
pub(super) fn held() -> Arc<dyn KeepBackupsOut> {
    Arc::new(|| Ok(None))
}

/// The hold of a step that moves or removes a file of `tree`.
pub(super) fn out(tree: &Tree) -> BackupsOut {
    tree.backups_out().unwrap().unwrap()
}

/// A state root with a recorder on it and the tree of the store in it.
pub(super) fn store() -> (tempfile::TempDir, Arc<Recorder>, Tree) {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    (root, recorder, tree)
}

/// A row of the id `id` at `at`, for `name` where one is given, from a client of the address
/// `10.0.0.<client>`.
pub(super) fn row(id: u64, at: i64, name: Option<&'static str>, client: u8) -> Row<'static> {
    Row {
        id,
        at,
        elapsed_us: 1_000 + (id % 7) as u32 * 50_000,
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
        name,
        client: Some(Client {
            address: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, client))),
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

/// The names of the rows of the tests.
pub(super) const NAMES: [&str; 4] = ["a.example", "b.example", "c.example.org", "d.example.net"];

/// A body of `count` rows from the id `first`, from `at` a second apart.
pub(super) fn rows(first: u64, count: u64, at: i64) -> Body<'static> {
    Body::Rows(
        (0..count)
            .map(|n| {
                let name = NAMES[((first + n) % NAMES.len() as u64) as usize];
                row(first + n, at + n as i64 * 1_000, Some(name), (n % 3) as u8)
            })
            .collect(),
    )
}

/// A gap frame, as a frame of the log that holds no rows.
pub(super) fn gap(at: i64) -> Body<'static> {
    Body::Gap(Gap {
        from_at: at,
        to_at: at + 1_000,
        rows: Some(3),
        cause: GapCause::Dropped,
    })
}

/// A new segment of `tree`: the first of the day of `at`, as segment `number`.
pub(super) fn opened(tree: &Tree, at: i64, number: u64) -> OpenSegment {
    let place = Place::of_day(at, 1).unwrap();
    OpenSegment::open(tree, place, number, STORE, at, segment_bytes(1024)).unwrap()
}

#[test]
fn a_place_names_its_day_and_its_number_and_reads_back() {
    let place = Place::of_day(DAY + 5 * HOUR, 7).unwrap();
    assert_eq!(place.path(), "log/2026/12/03/007.seg");
    assert_eq!(place.folder(), "log/2026/12/03");
    assert_eq!(place.day_start(), DAY);
    assert_eq!(Place::parse(&place.path()), Some(place));
    let big = Place {
        number: 1234,
        ..place
    };
    assert_eq!(big.path(), "log/2026/12/03/1234.seg");
    assert_eq!(Place::parse(&big.path()), Some(big));
    // The day before the epoch, a day past 9999, and the number 0 have no place.
    assert_eq!(Place::of_day(-1, 1), None);
    assert_eq!(Place::of_day(253_402_300_800_000, 1), None);
    assert_eq!(Place::of_day(DAY, 0), None);
    assert!(Place::of_day(253_402_300_799_999, 1).is_some());
}

#[test]
fn only_the_one_written_form_of_a_name_reads_as_a_segment() {
    for path in [
        "log/2026/12/03/0001.seg",
        "log/2026/12/03/01.seg",
        "log/2026/12/03/000.seg",
        "log/2026/12/03/001.seg.new",
        "log/2026/12/03/001.sEg",
        "log/2026/12/03/+01.seg",
        "log/2026/12/32/001.seg",
        "log/2026/02/30/001.seg",
        "log/2026/13/01/001.seg",
        "log/1969/12/31/001.seg",
        "log/026/12/03/001.seg",
        "log/2026/1/03/001.seg",
        "log/2026/12/03/x/001.seg",
        "rollups/2026/12/03/001.seg",
    ] {
        assert_eq!(Place::parse(path), None, "{path}");
    }
    assert!(Place::parse("log/2028/02/29/001.seg").is_some());
}

#[test]
fn a_folder_is_on_the_path_of_a_segment_only_where_it_holds_it() {
    let place = Place::of_day(DAY, 1).unwrap();
    for folder in ["log", "log/2026", "log/2026/12", "log/2026/12/03"] {
        assert!(place.on_path(folder), "{folder}");
    }
    for folder in [
        "log/2025",
        "log/2026/11",
        "log/2026/12/02",
        "log/2026/12/03/x",
        "lo",
        "",
    ] {
        assert!(!place.on_path(folder), "{folder}");
    }
}

#[test]
fn a_segment_seals_at_a_sixty_fourth_of_retention_in_steps_of_eight_mib() {
    let mib = |retention| segment_bytes(retention) >> 20;
    for (retention, segment) in [
        (64, 8),
        (511, 8),
        (1023, 8),
        (1024, 16),
        (1535, 16),
        (1536, 24),
        (4095, 56),
        (4096, 64),
        (262_144, 64),
        (u64::MAX, 64),
    ] {
        assert_eq!(mib(retention), segment, "{retention}");
    }
}

#[test]
fn a_name_bloom_holds_each_name_added_and_its_bits_stay_fixed() {
    let mut bloom = [0; crate::frame::NAME_BLOOM_BYTES];
    for name in NAMES {
        name_bloom_add(&mut bloom, name);
    }
    for name in NAMES {
        assert!(name_bloom_holds(&bloom, name), "{name}");
    }
    assert_eq!(bloom.iter().map(|byte| byte.count_ones()).sum::<u32>(), 16);
    // The bits of a name are part of the form of a trailer, so they never change.
    assert_eq!(name_bits("a.example"), [3_112, 5_113, 7_114, 923]);
    assert_eq!(name_bits(""), [805, 10, 7_407, 6_612]);
    let mut one = [0; crate::frame::NAME_BLOOM_BYTES];
    name_bloom_add(&mut one, "a.example");
    let missing = (0..10_000)
        .filter(|n| name_bloom_holds(&one, &format!("n{n}.example")))
        .count();
    assert!(missing < 10, "{missing} names pass a bloom of one name");
}

#[test]
fn the_head_is_frame_zero_and_on_the_disk_before_the_open_returns() {
    let (root, recorder, tree) = store();
    let start = recorder.mark();
    let segment = opened(&tree, DAY + HOUR, 5);
    assert_eq!(segment.number(), 5);
    assert_eq!(segment.entries().len(), 1);
    assert_eq!(segment.entries()[0].kind, crate::frame::Kind::Head);
    assert_eq!(
        segment.durable_end(),
        u64::from(segment.entries()[0].length)
    );
    let lines = recorder.lines(start);
    let expected = [
        "mkdir telemetry/log",
        "fsync telemetry",
        "mkdir telemetry/log/2026",
        "fsync telemetry/log",
        "mkdir telemetry/log/2026/12",
        "fsync telemetry/log/2026",
        "mkdir telemetry/log/2026/12/03",
        "fsync telemetry/log/2026/12",
        "create telemetry/log/2026/12/03/001.seg",
        "fsync telemetry/log/2026/12/03",
    ];
    assert_eq!(lines[..expected.len()], expected);
    let rest: Vec<&str> = lines[expected.len()..]
        .iter()
        .map(|line| line.split(' ').next().unwrap())
        .collect();
    assert_eq!(rest, ["fallocate", "write", "fdatasync"]);
    let file = std::fs::read(root.path().join("telemetry/log/2026/12/03/001.seg")).unwrap();
    let mut unpacked = Vec::new();
    let read = crate::frame::read(&file, 0, crate::frame::Before::default(), &mut unpacked);
    let Ok(crate::frame::Read::Valid {
        body: Body::Head(head),
        header,
    }) = read
    else {
        panic!("{read:?}");
    };
    assert_eq!((header.number, head.segment, head.store), (0, 5, STORE));
    assert_eq!(head.opened_at, DAY + HOUR);
}

#[test]
fn rule_one_seals_at_the_next_utc_day_and_never_on_a_step_back() {
    let (_root, _recorder, tree) = store();
    let segment = opened(&tree, DAY + 23 * HOUR, 1);
    assert_eq!(segment.due(DAY + 24 * HOUR - 1), None);
    assert_eq!(segment.due(DAY + 24 * HOUR), Some(Rule::Day));
    assert_eq!(segment.due(DAY - 30 * 24 * HOUR), None);
}

#[test]
fn rule_two_seals_before_a_frame_that_passes_the_size_and_a_fresh_segment_takes_any_frame() {
    let (_root, _recorder, tree) = store();
    let place = Place::of_day(DAY, 1).unwrap();
    let mut segment = OpenSegment::open(&tree, place, 1, STORE, DAY, 1).unwrap();
    // A frame past the whole size goes into a segment of its head alone.
    let big = rows(1, 600, DAY);
    segment.append(&big).unwrap();
    assert!(segment.written_end > 1);
    let refused = segment.append(&rows(601, 1, DAY));
    assert!(
        matches!(refused, Err(AppendError::SealFirst(Rule::Size))),
        "{refused:?}"
    );
    // At the edge: a frame that ends exactly at the size fits.
    let mut exact =
        OpenSegment::open(&tree, Place { number: 2, ..place }, 2, STORE, DAY, u64::MAX).unwrap();
    exact.append(&rows(1, 1, DAY)).unwrap();
    let len = |segment: &OpenSegment, body: &Body<'_>| {
        crate::frame::write(segment.next_frame, body).unwrap().len() as u64
    };
    exact.size_bound = exact.written_end + len(&exact, &rows(2, 1, DAY));
    exact.append(&rows(2, 1, DAY)).unwrap();
    exact.size_bound = exact.written_end + len(&exact, &rows(3, 1, DAY)) - 1;
    let refused = exact.append(&rows(3, 1, DAY));
    assert!(
        matches!(refused, Err(AppendError::SealFirst(Rule::Size))),
        "{refused:?}"
    );
}

#[test]
fn rule_three_holds_the_rows_of_a_segment_to_24_hours_of_their_time() {
    let (_root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    let first = Body::Rows(vec![row(1, DAY, None, 1), row(2, DAY + 24 * HOUR, None, 1)]);
    segment.append(&first).unwrap();
    assert!(segment.span_takes(DAY + 24 * HOUR));
    assert!(!segment.span_takes(DAY + 24 * HOUR + 1));
    assert!(!segment.span_takes(DAY - 1));
    let past = Body::Rows(vec![row(3, DAY + 24 * HOUR + 1, None, 1)]);
    let refused = segment.append(&past);
    assert!(
        matches!(refused, Err(AppendError::SealFirst(Rule::Span))),
        "{refused:?}"
    );
    // A frame that spans more than 24 hours alone is refused in any segment, so the writer
    // splits it, and no seal and retry can loop.
    let mut fresh = opened(&tree, DAY + 25 * HOUR, 2);
    let wide = Body::Rows(vec![
        row(10, DAY, None, 1),
        row(11, DAY + 24 * HOUR + 1, None, 1),
    ]);
    let refused = fresh.append(&wide);
    assert!(
        matches!(refused, Err(AppendError::Span(span)) if span == 24 * HOUR + 1),
        "{refused:?}"
    );
    let exactly = Body::Rows(vec![
        row(10, DAY, None, 1),
        row(11, DAY + 24 * HOUR, None, 1),
    ]);
    fresh.append(&exactly).unwrap();
    // Frames of no rows take no part in the span.
    fresh.append(&gap(DAY + 100 * HOUR)).unwrap();
}

#[test]
fn rule_four_seals_at_the_bound_of_the_index_and_of_the_names() {
    let (_root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    let entry = std::mem::size_of::<crate::frame::IndexEntry>();
    let most = (MAX_INDEX_BYTES / entry).min(crate::frame::MAX_ENTRIES);
    while segment.entries().len() < most {
        segment.append(&gap(DAY)).unwrap();
    }
    let refused = segment.append(&gap(DAY));
    assert!(
        matches!(refused, Err(AppendError::SealFirst(Rule::Index))),
        "{refused:?}"
    );
    // The names: a set at its bound of names takes a known name and refuses a new one.
    let mut named = opened(&tree, DAY + 30 * HOUR, 2);
    named.append(&rows(1, 1, DAY + 30 * HOUR)).unwrap();
    named.names.bytes = crate::frame::MAX_NAME_BYTES;
    let known = Body::Rows(vec![row(2, DAY + 30 * HOUR, Some(NAMES[1]), 1)]);
    named.append(&known).unwrap();
    let fresh = Body::Rows(vec![row(3, DAY + 30 * HOUR, Some("new.example"), 1)]);
    let refused = named.append(&fresh);
    assert!(
        matches!(refused, Err(AppendError::SealFirst(Rule::Dictionary))),
        "{refused:?}"
    );
}

#[test]
fn a_frame_of_rows_whose_ids_do_not_follow_is_refused_and_nothing_is_written() {
    let (_root, recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(10, 3, DAY)).unwrap();
    let start = recorder.mark();
    let end = segment.written_end;
    let refused = segment.append(&rows(12, 1, DAY));
    assert!(
        matches!(
            refused,
            Err(AppendError::Ids {
                first: 12,
                last: 12
            })
        ),
        "{refused:?}"
    );
    assert_eq!(recorder.lines(start), [] as [&str; 0]);
    assert_eq!(segment.written_end, end);
    segment.append(&rows(13, 1, DAY)).unwrap();
}

/// A row with no name but a field of the name, and a row with no client but a field of the
/// client: each counts for its column, as the clear of a redaction empties each such field.
/// Break: count the name alone and the client alone.
#[test]
fn an_entry_counts_each_field_of_the_name_and_of_the_client() {
    let (_root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    let fields: [fn(&mut Row<'static>); 9] = [
        |row| row.upstream = Some("192.0.2.1:53"),
        |row| row.block_rule = Some("||a.example^"),
        |row| row.block_name = Some("a.example"),
        |row| row.chain = Some("b.example"),
        |row| row.path = Some("/dns-query"),
        |row| row.via = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))),
        |row| row.block_group = Some("kids"),
        |row| row.transport = Some(tadoru_core::Transport::Udp),
        |row| row.block_list = Some("ads"),
    ];
    for (n, set) in fields.iter().enumerate() {
        let id = n as u64 + 1;
        let mut row = row(id, DAY + n as i64, None, 1);
        row.client = None;
        set(&mut row);
        segment.append(&Body::Rows(vec![row])).unwrap();
    }
    let counts: Vec<(u32, u32)> = segment.entries()[1..]
        .iter()
        .map(|entry| (entry.with_name, entry.with_client))
        .collect();
    let name = [(1, 0); 5];
    let client = [(0, 1); 3];
    let expected: Vec<(u32, u32)> = name.into_iter().chain(client).chain([(0, 0)]).collect();
    assert_eq!(counts, expected);
}

#[test]
fn an_entry_counts_the_names_the_clients_and_the_bands_of_its_rows() {
    let (_root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    let mut body = vec![row(1, DAY, Some("a.example"), 1), row(2, DAY + 5, None, 2)];
    body[0].elapsed_us = 1_050;
    body[1].client = None;
    body[1].elapsed_us = 20_000_000;
    segment.append(&Body::Rows(body)).unwrap();
    let entry = &segment.entries()[1];
    assert_eq!((entry.rows, entry.with_name, entry.with_client), (2, 1, 1));
    assert_eq!((entry.first_id, entry.last_id), (1, 2));
    assert_eq!((entry.min_at, entry.max_at), (DAY, DAY + 5));
    assert_eq!(entry.bands[crate::bands::band_of(1_050)], 1);
    assert_eq!(entry.bands[crate::bands::BANDS - 1], 1);
    assert!(name_bloom_holds(&entry.name_bloom, "a.example"));
    assert_eq!(
        segment.entries()[0].name_bloom,
        [0; crate::frame::NAME_BLOOM_BYTES]
    );
}

#[test]
fn the_room_grows_in_steps_of_eight_mib_before_the_write_that_passes_it() {
    let (_root, recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    let Some(room) = segment.room_end else {
        // The file system of the test gives no room; the appends still work.
        segment.append(&rows(1, 1, DAY)).unwrap();
        return;
    };
    assert_eq!(room, ROOM_STEP);
    segment.written_end = ROOM_STEP - 10;
    segment.durable_end = segment.written_end;
    let start = recorder.mark();
    segment.append(&rows(1, 1, DAY)).unwrap();
    let lines = recorder.lines(start);
    assert!(lines[0].starts_with("fallocate "), "{lines:?}");
    assert!(lines[1].starts_with("write "), "{lines:?}");
    assert_eq!(segment.room_end, Some(2 * ROOM_STEP));
}
