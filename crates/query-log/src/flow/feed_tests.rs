//! The feed of the catalog of the reads of a run: the writer gives the catalog the log of its start,
//! each seal, each open of a segment, each delete and each rewrite, before the snapshot that goes
//! with the change, so a page of the run reads every sealed segment and the synced frames of the
//! open one. The count of the rows that carry a value reads the same catalog, refuses before the
//! ids, counts each segment once across a roll, and says `AtLeast` while a file of the log is not
//! counted in full. A start gives the id before the first id of the run as its synced id, and the
//! recovery after a panic makes the catalog again from the disk.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::io::Errno;

use super::testing::{
    HOUR, NOW, PATIENCE, Run, free, send, shown, step_shown, switch, taken, until,
};
use super::writer::Writer;
use crate::cursor::{Cursor, Direction, Order, Sort};
use crate::durable::{Step, Tree};
use crate::frame::{self, Before, Body, HEADER_BYTES, Kind, Read};
use crate::index::{Carried, SegmentEntry, Uncounted};
use crate::keep_out::KeepBackupsOut;
use crate::reads::testing::row;
use crate::reads::{Ask, BodyChunk, Busy, FaultKind, ReadError};
use crate::segment::{self, Evidence, OpenSegment, Place, Rule, segment_bytes};
use crate::{Column, Filter, Privacy, QueryRow, Source, Top};

const NEWEST: Order = Order {
    sort: Sort::Time,
    direction: Direction::Descending,
};

/// The store of the logs that a test writes before the first start.
const STORE: [u8; 16] = [7; 16];

/// The path of the month file of the clock of the runs.
const MONTH: &str = "rollups/2026-12.rollup";

/// The ids of a page of `run` of every row, newest first.
fn page_ids(run: &Run) -> Vec<i64> {
    let filter = Filter::default();
    let ask = Ask {
        from: i64::MIN,
        to: i64::MAX,
        order: NEWEST,
        cursor: Cursor::Newest,
        limit: 1000,
        filter: &filter,
    };
    let mut body = run.flow().page(&ask).unwrap();
    let chunks: Vec<BodyChunk> = std::iter::from_fn(|| body.next_chunk()).collect();
    let bytes: Vec<u8> = chunks.iter().flat_map(|c| c.bytes().to_vec()).collect();
    let page: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    page["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_i64().unwrap())
        .collect()
}

/// The ids of the rows that the files of `run` hold, each once, rising.
fn disk_ids(run: &Run) -> Vec<i64> {
    let mut ids: Vec<i64> = run
        .ids_on_disk()
        .into_iter()
        .map(|id| i64::try_from(id).unwrap())
        .collect();
    ids.sort_unstable();
    ids
}

/// The ids of a page of `run`, rising, each once.
fn paged(run: &Run) -> Vec<i64> {
    let mut ids = page_ids(run);
    let count = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), count, "a row twice in a page");
    ids
}

/// Run `step` on the writer of `run` in its next wait for a turn, and give what it gives.
fn on_writer<T: Send + 'static>(
    run: &Run,
    step: impl FnOnce(&mut Writer) -> T + Send + 'static,
) -> T {
    let (answer, answered) = channel();
    *run.flow().shared().on_writer.lock().unwrap() = Some(Box::new(move |writer: &mut Writer| {
        let _ = answer.send(step(writer));
    }));
    answered.recv_timeout(PATIENCE).unwrap()
}

/// The entries of the catalog of the reads of `run`, its open segment and its count of the
/// files that are not counted in full.
fn catalog(run: &Run) -> (Vec<SegmentEntry>, Option<(u64, Place)>, Uncounted) {
    run.flow().flow_reads().catalog().entries()
}

/// The entries that the segments of retention give, and the open segment of the writer, as the
/// writer of `run` holds them in its next wait for a turn.
fn retained(run: &Run) -> (Vec<SegmentEntry>, Option<(u64, Place)>) {
    on_writer(run, |writer| {
        let (retain, open) = writer.fed();
        let mut entries: Vec<SegmentEntry> = retain
            .segments()
            .iter()
            .filter_map(SegmentEntry::of_known)
            .collect();
        entries.sort_by_key(|entry| entry.number);
        (entries, open.map(|open| (open.number(), open.place())))
    })
}

/// The catalog of `run` holds the entries of retention, each the same, and the open segment of
/// the writer.
fn fed_as_retained(run: &Run) {
    let (entries, open) = retained(run);
    let (held, held_open, _) = catalog(run);
    assert_eq!(held, entries, "the catalog against retention");
    assert_eq!(held_open, open, "the open segment");
}

/// The catalog of `run` holds the entries of the segments that a survey of the disk finds, the
/// open segment of the writer aside.
fn fed_as_on_disk(run: &Run) {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let (held, open, _) = catalog(run);
    let open = open.map(|(number, _)| number);
    let mut surveyed: Vec<SegmentEntry> = segment::survey(&tree)
        .unwrap()
        .iter()
        .filter(|known| known.number != open)
        .filter_map(SegmentEntry::of_known)
        .collect();
    surveyed.sort_by_key(|entry| entry.number);
    assert_eq!(held, surveyed, "the catalog against the disk");
}

/// Step the clock by flushes until the files of `run` hold `count` rows.
fn on_disk(run: &Run, count: usize) {
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == count);
}

/// The next frame of rows of `run` goes into a segment of its own: the writer seals the open one
/// before it, by the rule of its size.
fn roll_next(run: &Run) {
    run.flow()
        .shared()
        .seal_before
        .lock()
        .unwrap()
        .push(Kind::Rows);
}

/// Send `count` rows at `at`, each with a name and a client.
fn send_carrying(run: &Run, count: u64, at: i64) {
    let feed = run.flow().feed();
    for n in 0..count {
        let mut facts = crate::testing::facts(at, 1, 0, Source::Cache);
        facts.name = Some(crate::testing::name(&format!("host-{n}.example.")));
        facts.client = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)));
        feed.record_stamped(QueryRow::new(facts, Privacy::STORE_ALL));
    }
}

/// A started run with 5 rows in segment 1, sealed, and 5 rows synced into segment 2, open, each
/// row with a name and a client. No row waits.
fn two_segments() -> Run {
    let run = Run::started();
    send_carrying(&run, 5, NOW + 1);
    taken(&run);
    on_disk(&run, 5);
    roll_next(&run);
    send_carrying(&run, 5, NOW + 2);
    taken(&run);
    on_disk(&run, 10);
    // The rows are on the disk before the sync of the flush lets them go from the snapshot.
    run.until("no row waits", |flow| {
        flow.snapshot().waiting().count() == 0
    });
    assert_eq!(run.flow().snapshot().segment(), Some(2));
    run
}

/// The ids of the rows on the disk of `run`, of the open segment of its writer where `open`, else
/// of every other segment.
fn ids_of(run: &Run, open: bool) -> Vec<i64> {
    let place = retained(run).1.map(|(_, place)| place.path());
    let mut ids: Vec<i64> = super::testing::frames(&run.telemetry())
        .into_iter()
        .filter(|(path, _)| (place.as_deref() == Some(path.as_str())) == open)
        .flat_map(|(_, frames)| frames)
        .flat_map(|frame| frame.ids)
        .map(|id| i64::try_from(id).unwrap())
        .collect();
    ids.sort_unstable();
    ids
}

/// Run 1 writes rows into three segments and stops. Run 2 starts on its log: a page of run 2
/// gives each row of run 1 once, and then the rows of run 2 too. Break: the feed of the start
/// puts no sealed segment into the catalog.
#[test]
fn a_page_of_a_run_reads_each_segment_of_the_log_of_its_start() {
    let mut run = Run::started();
    for round in 0..3 {
        roll_next(&run);
        send(&run, round * 10, 4, NOW + i64::try_from(round).unwrap());
        taken(&run);
        on_disk(&run, usize::try_from(4 * (round + 1)).unwrap());
    }
    assert!(run.stop());
    let before = disk_ids(&run);
    assert_eq!(before.len(), 12);
    run.start(free());
    run.until_started();
    assert!(catalog(&run).0.len() >= 3, "{:?}", catalog(&run).0.len());
    assert_eq!(paged(&run), before);
    let at = run.flow().shared().clock.wall_ms();
    send(&run, 100, 2, at);
    taken(&run);
    shown(&run, 2);
    let paged = paged(&run);
    assert_eq!(paged.len(), 14, "{paged:?}");
    assert!(before.iter().all(|id| paged.contains(id)));
}

/// A run whose sealed segment 1 holds rows: a page reads them once the next segment opened, as
/// the roll put segment 1 into the catalog. Break: `Retain::sealed` puts nothing into the
/// catalog.
#[test]
fn the_rows_of_a_segment_that_the_run_sealed_read_once_the_next_one_opened() {
    let run = two_segments();
    let sealed = ids_of(&run, false);
    assert_eq!(sealed.len(), 5);
    let paged = paged(&run);
    assert!(
        sealed.iter().all(|id| paged.contains(id)),
        "{sealed:?} in {paged:?}"
    );
    assert_eq!(paged, disk_ids(&run));
}

/// A run whose open segment 2 holds synced rows and no row waits: a page reads them, as the open
/// of segment 2 gave the catalog its place. Break: `open_next` feeds no `opened`.
#[test]
fn the_synced_rows_of_the_open_segment_read_while_no_row_waits() {
    let run = two_segments();
    let open = ids_of(&run, true);
    assert_eq!(open.len(), 5);
    let paged = paged(&run);
    assert!(
        open.iter().all(|id| paged.contains(id)),
        "{open:?} in {paged:?}"
    );
}

/// At each publish of a snapshot that names a segment, three rolls included, the catalog knows
/// the place of that segment. Break: `open_next` feeds `opened` after its publish.
#[test]
fn each_snapshot_names_a_segment_whose_place_the_catalog_knows() {
    let run = Run::started();
    let missed = Arc::new(AtomicBool::new(false));
    let named = Arc::new(Mutex::new(std::collections::BTreeSet::new()));
    {
        let shared = Arc::downgrade(run.flow().shared());
        let reads = Arc::clone(run.flow().flow_reads());
        let (missed, named) = (Arc::clone(&missed), Arc::clone(&named));
        run.flow().shared().on_publish.every(move || {
            let Some(shared) = shared.upgrade() else {
                return;
            };
            if let Some(number) = shared.snapshot().segment() {
                named.lock().unwrap().insert(number);
                if reads.catalog().place_of(number).is_none() {
                    missed.store(true, Ordering::Release);
                }
            }
        });
    }
    for round in 0..3 {
        roll_next(&run);
        send_carrying(&run, 3, NOW + round);
        taken(&run);
        on_disk(&run, usize::try_from(3 * (round + 1)).unwrap());
    }
    run.flow().shared().on_publish.clear();
    assert!(
        named.lock().unwrap().len() >= 3,
        "{:?}",
        named.lock().unwrap()
    );
    assert!(
        !missed.load(Ordering::Acquire),
        "a snapshot named a segment that the catalog did not know"
    );
}

/// A run with segments of one frame each, whose days of retention pass: one turn of the prune
/// deletes at least two segments, and the catalog forgets each, as retention and the disk do. A
/// page gives no row of them, and no error. Break: `Retain::after` forgets nothing.
#[test]
fn a_prune_takes_each_segment_that_it_deletes_out_of_the_catalog() {
    let mut run = Run::new();
    run.size_bound = 1;
    run.retention_days = 1;
    run.start(free());
    run.until_started();
    for round in 0..4 {
        send(&run, round * 10, 3, NOW + i64::try_from(round).unwrap());
        taken(&run);
        on_disk(&run, usize::try_from(3 * (round + 1)).unwrap());
    }
    let before = catalog(&run).0.len();
    assert!(before >= 4, "{before} segments");
    fed_as_retained(&run);
    past_retention(&run);
    run.flush_until("the prune", |_| catalog(&run).0.len() + 2 <= before);
    fed_as_retained(&run);
    fed_as_on_disk(&run);
    assert_eq!(paged(&run), disk_ids(&run));
}

/// Three hours of the clock, so the seals of the rollups cover the rows of the hour of [`NOW`],
/// then past the end of the day after on the wall clock, so the day of retention of each segment
/// of the day of [`NOW`] is past, also of one with no row, which ages from the end of its day.
fn past_retention(run: &Run) {
    run.step(Duration::from_millis(u64::try_from(3 * HOUR).unwrap()));
    run.clock.step_wall(40 * HOUR);
}

/// A purge of the clients ends: each segment that step 4 wrote again has its new entry in the
/// catalog, with no bloom of a client and no row that carries one, as retention and the disk
/// have it, and the count of the clients is exact at 0. Break: `Retain::rewritten` replaces
/// the summary and feeds nothing to the catalog.
#[test]
fn a_purge_gives_the_catalog_the_entry_of_each_segment_that_it_wrote_again() {
    let run = two_segments();
    let before = catalog(&run).0;
    assert!(before.iter().any(|entry| entry.with_client > 0));
    let ticket = run
        .flow()
        .redact(Column::Client, true, "admin", NOW + 3, PATIENCE)
        .unwrap();
    open_gate(&run);
    until_done(&run, ticket);
    let (entries, _, _) = catalog(&run);
    assert!(!entries.is_empty());
    for entry in &entries {
        assert_eq!(entry.with_client, 0, "{entry:?}");
        assert_eq!(entry.client_bloom, [0; frame::BLOOM_BYTES], "{entry:?}");
    }
    assert_eq!(
        run.flow().carrying(Column::Client).unwrap(),
        Carried::Exact(0)
    );
    fed_as_retained(&run);
    fed_as_on_disk(&run);
}

/// A log whose newest segment holds a frame of a later version: step 1 of a redaction deletes
/// it, and the catalog forgets it. Break: `Retain::deleted` forgets nothing.
#[test]
fn a_segment_that_step_1_deletes_leaves_the_catalog() {
    let mut run = Run::started();
    send(&run, 0, 5, NOW);
    taken(&run);
    on_disk(&run, 5);
    assert!(run.stop());
    let later = later_segment(&run);
    run.start(free());
    run.until_started();
    let numbers = |run: &Run| -> Vec<u64> { catalog(run).0.iter().map(|e| e.number).collect() };
    assert!(numbers(&run).contains(&later), "{:?}", numbers(&run));
    let ticket = run
        .flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    open_gate(&run);
    // The segment held rows of the hour of NOW, so step 6 waits for a seal past that hour.
    run.step(Duration::from_secs(3 * 3_600));
    until_done(&run, ticket);
    assert!(!numbers(&run).contains(&later), "{:?}", numbers(&run));
    fed_as_retained(&run);
}

/// A run on the next UTC day: the start seals the newest segment of the day before and opens a
/// new one, which holds no frame of rows, and the run has no row. A page from the newest gives
/// the rows of the day before. Break: `give` sets no synced id of the start.
#[test]
fn a_run_with_no_row_of_its_own_on_a_new_day_reads_the_rows_before_it() {
    let mut run = Run::started();
    send(&run, 0, 5, NOW);
    taken(&run);
    on_disk(&run, 5);
    assert!(run.stop());
    run.clock.step_wall(24 * HOUR);
    run.start(free());
    run.until_started();
    assert_eq!(run.flow().snapshot().waiting().count(), 0);
    assert!(
        run.flow()
            .snapshot()
            .frames()
            .all(|entry| entry.kind != Kind::Rows),
        "the open segment is new"
    );
    assert_eq!(paged(&run), disk_ids(&run));
}

/// Rows reach the intake while a backup holds the start: once the start ends, and before the
/// first sync of the run, a page gives each of them and each row of the run before. Then their
/// frame cannot be encoded: they count as dropped, and no frame holds them. Break: `give`
/// takes the synced id of the start after the rows that waited took their ids.
#[test]
fn rows_that_wait_through_the_start_read_before_the_first_sync() {
    let mut run = Run::started();
    send(&run, 0, 5, NOW);
    taken(&run);
    on_disk(&run, 5);
    assert!(run.stop());
    let held = Arc::new(AtomicBool::new(true));
    run.start(switch(Arc::clone(&held)));
    run.step(Duration::from_secs(2));
    assert!(run.flow().health().starting, "the backup holds the start");
    send(&run, 100, 4, NOW + 3);
    taken(&run);
    assert_eq!(run.flow().shared().lock().unnumbered.len(), 4);
    held.store(false, Ordering::Release);
    run.step_until("the start", Duration::from_secs(10), |flow| {
        !flow.health().starting
    });
    assert!(
        run.ids_on_disk().len() == 5,
        "no frame of the rows that waited"
    );
    let paged = paged(&run);
    assert_eq!(paged.len(), 9, "{paged:?}");
    assert!(disk_ids(&run).iter().all(|id| paged.contains(id)));
    let dropped = run.flow().shared().dropped.total();
    run.flow()
        .shared()
        .unencodable
        .lock()
        .unwrap()
        .push(Kind::Rows);
    run.flush_until("the rows that waited go", |flow| {
        flow.snapshot().waiting().count() == 0
    });
    assert_eq!(run.flow().shared().dropped.total(), dropped + 4);
    assert_eq!(run.ids_on_disk().len(), 5);
}

/// Run 1 counts names in an hour and closes it, so its hourly lists go into its open segment.
/// Run 2 takes that segment up again: a top list of the hour reads the lists through the place
/// that the catalog gives. Break: the start feeds no `opened` for the segment that it took up.
#[test]
fn a_top_list_reads_the_lists_of_the_segment_that_the_start_took_up() {
    let mut run = Run::started();
    let feed = run.flow().feed();
    for _ in 0..3 {
        feed.record_stamped(super::testing::row_named(NOW + 5, "listed.example."));
    }
    taken(&run);
    on_disk(&run, 3);
    run.clock.step_wall(HOUR);
    run.flush_until("the close of the hour", |flow| {
        top_text(flow).contains("listed.example.")
    });
    assert!(run.stop());
    run.start(free());
    run.until_started();
    assert_eq!(
        run.flow().snapshot().segment(),
        Some(1),
        "the start took segment 1 up"
    );
    let text = top_text(run.flow());
    assert!(text.contains("listed.example."), "{text}");
}

/// The top list of the names of the hour of [`NOW`], as text.
fn top_text(flow: &super::Flow) -> String {
    let mut body = flow
        .top(
            Top::Domains,
            NOW - NOW % HOUR,
            NOW - NOW % HOUR + HOUR - 1,
            100,
        )
        .unwrap();
    let chunks: Vec<BodyChunk> = std::iter::from_fn(|| body.next_chunk()).collect();
    String::from_utf8(chunks.iter().flat_map(|c| c.bytes().to_vec()).collect()).unwrap()
}

/// The rows of a sealed segment and the synced rows of the open one count, each with a name and a
/// client. After a redaction of the names, only the rows after its line carry one. Break:
/// `carrying` leaves out the frames of the open segment.
#[test]
fn the_count_of_the_rows_that_carry_a_value_reads_the_sealed_and_the_open_segments() {
    let run = two_segments();
    let flow = run.flow();
    assert_eq!(flow.carrying(Column::Name).unwrap(), Carried::Exact(10));
    assert_eq!(flow.carrying(Column::Client).unwrap(), Carried::Exact(10));
    let ticket = flow
        .redact(Column::Name, false, "admin", NOW + 3, PATIENCE)
        .unwrap();
    open_gate(&run);
    until_done(&run, ticket);
    assert_eq!(flow.carrying(Column::Name).unwrap(), Carried::Exact(0));
    assert_eq!(flow.carrying(Column::Client).unwrap(), Carried::Exact(10));
    send_carrying(&run, 3, NOW + 4);
    taken(&run);
    on_disk(&run, 13);
    // The frames of the open segment count once the sync of the flush publishes them.
    run.until("the count of the new rows", |flow| {
        flow.carrying(Column::Name).unwrap() == Carried::Exact(3)
    });
}

/// The writer waits in a roll after the catalog took the sealed segment and before the next one
/// opens, so the snapshot still names the sealed segment: the count takes each row once. Break:
/// `Catalog::carrying` counts every entry, with no bound at the open number.
#[test]
fn a_count_in_a_roll_takes_the_sealed_segment_once() {
    let run = two_segments();
    let (entered, waits) = channel::<()>();
    let (go, gate) = channel::<()>();
    run.flow().shared().after_seal_feed.set(move || {
        entered.send(()).unwrap();
        let _ = gate.recv_timeout(PATIENCE);
    });
    roll_next(&run);
    send_carrying(&run, 2, NOW + 3);
    taken(&run);
    step_shown(&run, super::FLUSH_EVERY);
    waits.recv_timeout(PATIENCE).unwrap();
    let flow = run.flow();
    assert_eq!(
        flow.snapshot().segment(),
        Some(2),
        "the snapshot names the sealed segment"
    );
    let (entries, open, _) = catalog(&run);
    assert!(entries.iter().any(|entry| entry.number == 2) && open.is_none());
    assert_eq!(flow.carrying(Column::Name).unwrap(), Carried::Exact(10));
    go.send(()).unwrap();
    on_disk(&run, 12);
    // The frames of the open segment count once the sync of the flush publishes them.
    run.until("the count of the new rows", |flow| {
        flow.carrying(Column::Name).unwrap() == Carried::Exact(12)
    });
}

/// A roll runs to its publish between the read of the snapshot and the read of the catalog of a
/// count: the count still takes each row of the snapshot once, the sealed segment from its frames.
/// Break: `carrying` reads the catalog first.
#[test]
fn a_roll_between_the_two_reads_of_a_count_loses_no_row() {
    let run = two_segments();
    let shared = Arc::clone(run.flow().shared());
    let clock = Arc::clone(&run.clock);
    let feed = run.flow().feed();
    let rolled = Arc::new(AtomicBool::new(false));
    {
        let rolled = Arc::clone(&rolled);
        run.flow().shared().in_carrying.set(move || {
            shared.seal_before.lock().unwrap().push(Kind::Rows);
            for n in 0..3 {
                let mut facts = crate::testing::facts(NOW + 3, 1, 0, Source::Cache);
                facts.name = Some(crate::testing::name(&format!("late-{n}.example.")));
                feed.record_stamped(QueryRow::new(facts, Privacy::STORE_ALL));
            }
            let began = Instant::now();
            while !shared
                .snapshot()
                .frames()
                .any(|entry| entry.kind == Kind::Rows && entry.rows == 3)
                || shared.snapshot().segment() != Some(3)
            {
                assert!(began.elapsed() < PATIENCE, "the roll in the count");
                clock.step(Duration::from_secs(1));
                std::thread::sleep(Duration::from_millis(20));
            }
            rolled.store(true, Ordering::Release);
        });
    }
    // The snapshot names segment 2 with its 5 rows, and segment 1 is sealed with 5.
    assert_eq!(
        run.flow().carrying(Column::Name).unwrap(),
        Carried::Exact(10)
    );
    assert!(rolled.load(Ordering::Acquire));
    assert_eq!(
        run.flow().carrying(Column::Name).unwrap(),
        Carried::Exact(13)
    );
}

/// Let the job of `run` go past its step 4.
fn open_gate(run: &Run) {
    run.flow()
        .shared()
        .redaction_hooks
        .let_finish
        .store(true, Ordering::Release);
}

/// Step the clock until the wait of `ticket` gives `Done`.
fn until_done(run: &Run, ticket: super::Ticket) {
    let began = Instant::now();
    loop {
        match run.flow().wait_redaction(ticket, Duration::ZERO) {
            super::Outcome::Done(_) => return,
            super::Outcome::Unknown => panic!("{ticket:?} is unknown"),
            super::Outcome::Pending | super::Outcome::TimedOut => {}
        }
        assert!(
            began.elapsed() < PATIENCE,
            "the end of {ticket:?}: {:?}",
            run.flow().health()
        );
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Step the clock by flushes until the count of the names of `run` is `carried`: the end of a
/// turn of the writer gives the catalog the files that it does not count in full.
fn until_carried(run: &Run, carried: Carried) {
    run.flush_until("the count", |flow| {
        flow.carrying(Column::Name).ok() == Some(carried)
    });
}

/// Write `bytes` as the file `path` of `tree`, with its folders.
fn put(tree: &Tree, path: &str, bytes: &[u8]) {
    if let Some((folder, _)) = path.rsplit_once('/') {
        tree.make_folders(folder).unwrap();
    }
    let file = tree.create(path).unwrap();
    file.write_at(0, bytes).unwrap();
    file.sync_data().unwrap();
}

/// The segment `number` at the place `slot` of the day of `at`, open, with a frame of `count` rows
/// from the id `first`, synced, of the store [`STORE`].
fn segment_of(
    tree: &Tree,
    (at, slot, number): (i64, u32, u64),
    first: u64,
    count: u64,
) -> (OpenSegment, String) {
    let place = Place::of_day(at, slot).unwrap();
    let mut open = OpenSegment::open(tree, place, number, STORE, at, segment_bytes(1024)).unwrap();
    let rows = (0..count)
        .map(|k| row(first + k, at + i64::try_from(k).unwrap(), 1))
        .collect();
    open.append(&Body::Rows(rows)).unwrap();
    open.sync().unwrap();
    (open, place.path())
}

/// A frame of a later version, number `number`: version 2, with its CRC written again.
fn later_frame(number: u32, at: i64) -> Vec<u8> {
    let gap = Body::Gap(frame::Gap {
        from_at: at,
        to_at: at + 1_000,
        rows: Some(3),
        cause: frame::GapCause::Dropped,
    });
    let mut bytes = frame::write(number, &gap).unwrap();
    bytes[6] = 2;
    let crc = frame::crc_for(&bytes).unwrap();
    bytes[frame::CRC_AT..frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    bytes
}

/// Append a frame of a later version to the newest segment of `run`, which is stopped. Its number.
fn later_segment(run: &Run) -> u64 {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let newest = segment::survey(&tree)
        .unwrap()
        .into_iter()
        .filter(|known| known.number.is_some())
        .max_by_key(|known| known.number)
        .unwrap();
    let path = run.telemetry().join(newest.place.path());
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(&later_frame(newest.next_frame.unwrap_or(1), NOW));
    std::fs::write(&path, &bytes).unwrap();
    newest.number.unwrap()
}

/// The place and the length of each frame of rows of the segment file `bytes`, in its order.
fn rows_frames(bytes: &[u8]) -> Vec<(u64, u64)> {
    let mut found = Vec::new();
    let mut at = 0;
    let mut unpacked = Vec::new();
    while let Ok(Read::Valid { header, .. }) =
        frame::read(bytes, at, Before::default(), &mut unpacked)
    {
        if header.kind == Kind::Rows {
            found.push((at as u64, header.frame_len() as u64));
        }
        at += header.frame_len();
    }
    found
}

/// Flip 4 bytes of the body of the frame at `at` of the file `path`, in place.
fn damage_body(path: &Path, at: u64) {
    let mut bytes = std::fs::read(path).unwrap();
    let from = usize::try_from(at).unwrap() + HEADER_BYTES + 2;
    for byte in &mut bytes[from..from + 4] {
        *byte ^= 0x5a;
    }
    std::fs::write(path, bytes).unwrap();
}

/// A segment of [`STORE`] whose frames pass the bound of an index: a head, 2,100 gaps, then a
/// frame of rows, at the place `slot` of the day of `at`.
fn past_bounds(tree: &Tree, (at, slot, number): (i64, u32, u64)) {
    let mut bodies = vec![Body::Head(frame::Head {
        store: STORE,
        segment: number,
        opened_at: at,
        bound: frame::HeadBound::Unknown,
    })];
    bodies.extend((0..2_100).map(|_| {
        Body::Gap(frame::Gap {
            from_at: at,
            to_at: at + 1_000,
            rows: Some(3),
            cause: frame::GapCause::Dropped,
        })
    }));
    bodies.push(Body::Rows(vec![row(900, at + 5, 1)]));
    let mut bytes = Vec::new();
    for (n, body) in bodies.iter().enumerate() {
        bytes.extend(frame::write(u32::try_from(n).unwrap(), body).unwrap());
    }
    put(tree, &Place::of_day(at, slot).unwrap().path(), &bytes);
}

/// A log of [`STORE`] with a sealed segment of 5 rows, a segment with a frame of a later version,
/// and a file in `set-aside/`: the count of a run on it is at least its rows, past two files. A
/// redaction of the names deletes the two at its step 1, and once a turn of the writer ended,
/// the count is exact. Break: the count leaves out the files of `set-aside/`.
#[test]
fn the_count_is_at_least_its_rows_while_a_file_is_not_counted_in_full() {
    let mut run = Run::new();
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let day = NOW - 2 * HOUR;
    let (open, _) = segment_of(&tree, (day, 1, 1), 1, 5);
    open.seal(Rule::Size).unwrap();
    let (open, later) = segment_of(&tree, (day, 2, 2), 10, 2);
    drop(open);
    let path = run.telemetry().join(&later);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(&later_frame(2, day));
    std::fs::write(&path, &bytes).unwrap();
    put(&tree, "set-aside/hold", b"raw rows");
    drop(tree);
    run.start(free());
    run.until_started();
    let counted = run.flow().carrying(Column::Name).unwrap();
    assert!(
        matches!(counted, Carried::AtLeast { files: Some(2), .. }),
        "{counted:?}"
    );
    let ticket = run
        .flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    open_gate(&run);
    until_done(&run, ticket);
    until_carried(&run, Carried::Exact(0));
}

/// A log of [`STORE`] with a sealed segment and a segment whose frames pass the bound of an
/// index, so its summary misses the rows past that bound: the count is at least its rows, past
/// that one file. Break: the count of the files leaves out a segment of `Kept::Bounds`.
#[test]
fn the_count_is_at_least_its_rows_past_a_segment_beyond_the_bound_of_an_index() {
    let mut run = Run::new();
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let day = NOW - 2 * HOUR;
    let (open, _) = segment_of(&tree, (day, 1, 1), 1, 5);
    open.seal(Rule::Size).unwrap();
    past_bounds(&tree, (day, 2, 2));
    drop(tree);
    run.start(free());
    run.until_started();
    let counted = run.flow().carrying(Column::Name).unwrap();
    assert!(
        matches!(counted, Carried::AtLeast { files: Some(1), .. }),
        "{counted:?}"
    );
}

/// A log whose `set-aside/` is a symbolic link, which the bind does not list: the count says
/// that the files there are not known. Break: the account counts the names of `set-aside/`
/// also where its list failed.
#[test]
fn the_count_does_not_know_the_files_of_a_set_aside_that_does_not_list() {
    let mut run = Run::new();
    let elsewhere = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(run.telemetry()).unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), run.telemetry().join("set-aside")).unwrap();
    run.start(free());
    run.until_started();
    let counted = run.flow().carrying(Column::Name).unwrap();
    assert_eq!(
        counted,
        Carried::AtLeast {
            rows: 0,
            files: None
        }
    );
}

/// The damaged log: a sealed segment with a frame of rows that does not read, and a newest
/// segment with damaged bytes between valid frames, which the start takes up. A page of the run
/// lists the frame in the health of the run, once over two pages. The count is at least its rows,
/// past the newest segment, and once a purge of the names wrote the log again and a turn of the
/// writer ended, it is exact. Breaks: `start_on` gives its reads a sink of their own; the count
/// leaves out the open segment that the start took up untiled.
#[test]
fn a_page_of_the_run_records_a_damaged_frame_and_the_count_waits_for_the_damaged_segment() {
    let mut run = Run::new();
    let (frame_path, hit, _) = damaged_log(&run);
    run.start(free());
    run.until_started();
    for _ in 0..2 {
        let _ = page_ids(&run);
    }
    let health = run.flow().health();
    let frame_damage: Vec<_> = health
        .damaged
        .iter()
        .filter(|damage| matches!(damage.evidence, Evidence::Frame { .. }))
        .collect();
    assert_eq!(frame_damage.len(), 1, "{:?}", health.damaged);
    assert_eq!(frame_damage[0].path, frame_path);
    assert_eq!(frame_damage[0].evidence, Evidence::Frame { at: hit });
    let counted = run.flow().carrying(Column::Name).unwrap();
    assert!(
        matches!(counted, Carried::AtLeast { files: Some(1), .. }),
        "{counted:?}"
    );
    let ticket = run
        .flow()
        .redact(Column::Name, true, "admin", NOW, PATIENCE)
        .unwrap();
    open_gate(&run);
    until_done(&run, ticket);
    until_carried(&run, Carried::Exact(0));
}

/// The damaged log in `run`, of [`STORE`]: a sealed segment with a frame of rows that does not
/// read, and a newest segment with damaged bytes between valid frames, which a start takes up.
/// The path of the sealed segment, the place of its damaged frame, and the path of the newest
/// segment.
fn damaged_log(run: &Run) -> (String, u64, String) {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let day = NOW - 2 * HOUR;
    let (open, frame_path) = segment_of(&tree, (day, 1, 1), 1, 3);
    let mut open = open;
    open.append(&Body::Rows(
        (4..7)
            .map(|id| row(id, day + 10 + i64::try_from(id).unwrap(), 1))
            .collect(),
    ))
    .unwrap();
    open.sync().unwrap();
    open.seal(Rule::Size).unwrap();
    let hit = rows_frames(&std::fs::read(run.telemetry().join(&frame_path)).unwrap())[1].0;
    damage_body(&run.telemetry().join(&frame_path), hit);
    let (mut open, bytes_path) = segment_of(&tree, (day, 2, 2), 10, 2);
    for first in [20, 30] {
        open.append(&Body::Rows(
            (first..first + 2)
                .map(|id| row(id, day + id_at(id), 1))
                .collect(),
        ))
        .unwrap();
    }
    open.sync().unwrap();
    drop(open);
    let frames = rows_frames(&std::fs::read(run.telemetry().join(&bytes_path)).unwrap());
    damage_body(&run.telemetry().join(&bytes_path), frames[1].0);
    (frame_path, hit, bytes_path)
}

/// A start takes up the newest segment of the damaged log, with its damaged bytes, and the run
/// seals it by a roll: the count is at least its rows, past that sealed segment, as its summary
/// marks damaged input. Break: the count leaves out a segment whose summary marks damage.
#[test]
fn a_damaged_segment_that_the_run_seals_is_not_counted_in_full() {
    let mut run = Run::new();
    damaged_log(&run);
    run.start(free());
    run.until_started();
    let taken_up = run.flow().snapshot().segment();
    roll_next(&run);
    send_carrying(&run, 2, NOW);
    taken(&run);
    run.flush_until("the roll", |flow| flow.snapshot().segment() != taken_up);
    // The writer is in its next wait for a turn, so the turn of the roll ended, with its feed.
    let (_, open) = retained(&run);
    assert_ne!(
        open.map(|(number, _)| number),
        taken_up,
        "a new open segment"
    );
    let counted = run.flow().carrying(Column::Name).unwrap();
    assert!(
        matches!(counted, Carried::AtLeast { files: Some(1), .. }),
        "{counted:?}"
    );
}

/// The start takes up the newest segment of the damaged log, with its damaged bytes. A flush
/// whose sync fails, and whose repair fails too, stops the writes, and the writer drops its
/// handle of that segment, while the file stays on the disk. After the writer ended, the count is
/// still at least its rows, past that segment. Break: the count of the files takes the mark of
/// the open segment from its handle.
#[test]
fn a_damaged_open_segment_stays_not_counted_after_the_writes_stop() {
    let mut run = Run::new();
    let (_, _, newest) = damaged_log(&run);
    run.start(free());
    run.until_started();
    let path = format!("telemetry/{newest}");
    run.recorder.fail(Step::SyncData, &path, Errno::IO);
    run.recorder.fail(Step::SyncData, &path, Errno::IO);
    send_carrying(&run, 2, NOW);
    taken(&run);
    step_shown(&run, super::FLUSH_EVERY);
    run.until("the stop of the writes", |flow| {
        flow.health().writes_stopped.is_some()
    });
    let shared = Arc::clone(run.flow().shared());
    until("the end of the writer", || {
        shared.writer_ended.load(Ordering::Acquire)
    });
    let counted = run.flow().carrying(Column::Name).unwrap();
    assert!(
        matches!(counted, Carried::AtLeast { files: Some(1), .. }),
        "{counted:?}"
    );
}

/// A clean log: a flush appends a frame of rows that carry a name, its sync fails, and the sync of
/// its repair fails too, so the writes stop and the writer drops its handle of the segment. The
/// snapshot holds no frame of those rows, while the file holds them and a later start takes them
/// up: after the writer ended, the count is at least its rows, past that segment. Break: the stop
/// leaves the mark of the open segment as it was.
#[test]
fn a_segment_that_a_failed_sync_leaves_behind_is_not_counted_in_full() {
    let run = Run::started();
    send_carrying(&run, 3, NOW);
    taken(&run);
    shown(&run, 3);
    let (_, open) = retained(&run);
    let path = format!("telemetry/{}", open.unwrap().1.path());
    run.recorder.fail(Step::SyncData, &path, Errno::IO);
    run.recorder.fail(Step::SyncData, &path, Errno::IO);
    step_shown(&run, super::FLUSH_EVERY);
    run.until("the stop of the writes", |flow| {
        flow.health().writes_stopped.is_some()
    });
    let shared = Arc::clone(run.flow().shared());
    until("the end of the writer", || {
        shared.writer_ended.load(Ordering::Acquire)
    });
    let counted = run.flow().carrying(Column::Name).unwrap();
    assert!(
        matches!(counted, Carried::AtLeast { files: Some(1), .. }),
        "{counted:?}"
    );
}

/// The run seals the damaged segment that its start took up, then the days of retention take
/// it: the prune deletes it, and the count turns exact. Break: the prune counts the segments
/// that a count does not read in full no more.
#[test]
fn a_prune_of_a_damaged_segment_makes_the_count_exact() {
    let mut run = Run::new();
    run.retention_days = 1;
    damaged_log(&run);
    run.start(free());
    run.until_started();
    let taken_up = run.flow().snapshot().segment();
    roll_next(&run);
    send_carrying(&run, 2, NOW);
    taken(&run);
    run.flush_until("the roll", |flow| flow.snapshot().segment() != taken_up);
    let counted = run.flow().carrying(Column::Name).unwrap();
    assert!(
        matches!(counted, Carried::AtLeast { files: Some(1), .. }),
        "{counted:?}"
    );
    past_retention(&run);
    run.flush_until("the prune of the damaged segment", |flow| {
        matches!(flow.carrying(Column::Name), Ok(Carried::Exact(_)))
    });
    let (entries, _, _) = catalog(&run);
    assert!(
        entries.iter().all(|entry| Some(entry.number) != taken_up),
        "{entries:?}"
    );
}

/// The writer panics in a flush of a run on the damaged log. The recovery reads the log again,
/// with its damaged segment: after it, the count is still at least its rows, past that segment.
/// Break: the restart of the recovery gives the catalog no count of such files.
#[test]
fn after_a_panic_the_count_still_waits_for_the_damaged_segment() {
    let mut run = Run::new();
    damaged_log(&run);
    run.start(free());
    run.until_started();
    assert!(
        !run.flow()
            .snapshot()
            .frames()
            .any(|entry| entry.kind == Kind::Gap),
        "no gap before the panic"
    );
    run.flow()
        .shared()
        .before_sync
        .set(|| panic!("the writer panics before a sync"));
    send_carrying(&run, 2, NOW);
    taken(&run);
    step_shown(&run, super::FLUSH_EVERY);
    // The snapshot of the recovery holds the first gap of the panic, and the restart of the
    // catalog comes before it.
    until("the snapshot of the recovery", || {
        run.flow()
            .snapshot()
            .frames()
            .any(|entry| entry.kind == Kind::Gap)
    });
    let counted = run.flow().carrying(Column::Name).unwrap();
    assert!(
        matches!(counted, Carried::AtLeast { files: Some(1), .. }),
        "{counted:?}"
    );
}

/// A start whose close of the rollups cannot sync the log, after the log of the start synced its
/// start frame: the writes stop before the run has its ids. A page and a count of the run end
/// with a fault of the kind `Ended`, and no read takes the run for an empty log. Break: the
/// writer gives the ids after a start of the rollups that stopped the writes.
#[test]
fn a_start_whose_rollups_stop_the_writes_gives_no_ids() {
    let mut run = Run::started();
    send(&run, 0, 5, NOW + 5);
    taken(&run);
    on_disk(&run, 5);
    assert!(run.stop());
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let newest = segment::survey(&tree)
        .unwrap()
        .into_iter()
        .filter(|known| known.number.is_some())
        .max_by_key(|known| known.number)
        .unwrap();
    drop(tree);
    // Two hours on, the start of the rollups closes the hour of the rows, and syncs the log.
    run.clock.step_wall(2 * HOUR);
    let path = format!("telemetry/{}", newest.place.path());
    let armed = Mutex::new(Some((Arc::clone(&run.recorder), path)));
    crate::part::hooks::at_resume(&run.state_file(), move || {
        if let Some((recorder, path)) = armed.lock().unwrap().take() {
            recorder.fail(Step::SyncData, &path, Errno::IO);
            recorder.fail(Step::SyncData, &path, Errno::IO);
        }
    });
    run.start(free());
    run.until("the stop of the writes", |flow| {
        flow.health().writes_stopped.is_some()
    });
    let shared = Arc::clone(run.flow().shared());
    until("the end of the writer", || {
        shared.writer_ended.load(Ordering::Acquire)
    });
    assert!(shared.lock().ids.is_none(), "no ids");
    let filter = Filter::default();
    let page = run.flow().page(&Ask {
        from: i64::MIN,
        to: i64::MAX,
        order: NEWEST,
        cursor: Cursor::Newest,
        limit: 10,
        filter: &filter,
    });
    assert!(
        matches!(&page, Err(ReadError::Fault(fault)) if fault.kind() == FaultKind::Ended),
        "{:?}",
        page.map(drop)
    );
    let counted = run.flow().carrying(Column::Name);
    assert!(
        matches!(&counted, Err(ReadError::Fault(fault)) if fault.kind() == FaultKind::Ended),
        "{counted:?}"
    );
}

/// The time of the row `id` in a segment of the log of a damaged frame.
fn id_at(id: u64) -> i64 {
    i64::try_from(id).unwrap() * 10
}

/// A start whose month file of the clock holds no valid frame: the start of the rollups gives it
/// a second name in `set-aside/`, after the writer first fed the catalog. Before any turn of the
/// writer ends, the count is at least its rows, past that file. Break: `give` feeds no count
/// of the files after the start of the rollups.
#[test]
fn a_month_file_that_the_start_of_the_rollups_sets_aside_is_not_counted() {
    let mut run = Run::new();
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    put(&tree, MONTH, &junk(4096, 9));
    drop(tree);
    // The start waits at the take-up of the job until the test set the step that holds the
    // writer in its first wait for a turn, so no turn of the writer ends before the count.
    let (set, armed) = channel::<()>();
    let armed = Mutex::new(Some(armed));
    crate::part::hooks::at_resume(&run.state_file(), move || {
        if let Some(armed) = armed.lock().unwrap().take() {
            let _ = armed.recv_timeout(PATIENCE);
        }
    });
    let (go, gate) = channel::<()>();
    let gate = Mutex::new(Some(gate));
    run.start(free());
    let shared = Arc::clone(run.flow().shared());
    *shared.on_writer.lock().unwrap() = Some(Box::new(move |_: &mut Writer| {
        if let Some(gate) = gate.lock().unwrap().take() {
            let _ = gate.recv_timeout(PATIENCE);
        }
    }));
    set.send(()).unwrap();
    run.until_started();
    assert!(
        run.telemetry()
            .join("set-aside")
            .read_dir()
            .unwrap()
            .count()
            == 1,
        "the month file has a second name"
    );
    let counted = run.flow().carrying(Column::Name).unwrap();
    let _ = go.send(());
    assert_eq!(
        counted,
        Carried::AtLeast {
            rows: 0,
            files: Some(1)
        }
    );
}

/// Bytes of a seeded generator: no frame starts in them.
fn junk(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            u8::try_from(state >> 56).unwrap()
        })
        .collect()
}

/// A run whose segments hold one frame each: the intake panics, and the recovery seals the
/// newest segment, at its bound, for the gap of the panic. A page after the recovery gives each
/// synced row once. Break: the restart of the recovery leaves out the seal of `append_synced`.
#[test]
fn after_a_panic_that_seals_for_its_gap_a_page_gives_each_synced_row_once() {
    let mut run = Run::new();
    run.size_bound = 1;
    run.start(free());
    run.until_started();
    send(&run, 0, 5, NOW);
    taken(&run);
    on_disk(&run, 5);
    run.flow()
        .shared()
        .before_wait
        .set(|| panic!("the intake panics in a run"));
    until("the recovery", || {
        run.flow().shared().recovered.load(Ordering::Acquire)
    });
    until("the snapshot of the recovery", || {
        run.flow().snapshot().segment() == catalog(&run).1.map(|(number, _)| number)
    });
    assert_eq!(paged(&run), disk_ids(&run));
}

/// The writer panics in a roll once the seal of segment 1 is on the disk and before the catalog
/// takes it. The recovery reads segment 1 as sealed and opens the next one: a page after it gives
/// each synced row once. Break: the recovery makes no catalog again.
#[test]
fn after_a_panic_between_a_seal_and_its_feed_a_page_gives_each_synced_row_once() {
    let run = Run::started();
    send(&run, 0, 5, NOW);
    taken(&run);
    on_disk(&run, 5);
    run.flow()
        .shared()
        .before_seal_feed
        .set(|| panic!("the writer panics between a seal and its feed"));
    roll_next(&run);
    send(&run, 10, 2, NOW + 1);
    taken(&run);
    step_shown(&run, super::FLUSH_EVERY);
    until("the recovery", || {
        run.flow().shared().recovered.load(Ordering::Acquire)
    });
    until("the snapshot of the recovery", || {
        run.flow()
            .snapshot()
            .segment()
            .is_some_and(|number| number > 1)
    });
    let paged = paged(&run);
    let on_disk = disk_ids(&run);
    assert_eq!(on_disk.len(), 5);
    assert!(
        on_disk.iter().all(|id| paged.contains(id)),
        "{on_disk:?} in {paged:?}"
    );
}

/// A backup holds the start at the take-up of the job, so the run has no ids: the count refuses
/// as busy. Once the start ends, it gives the count of the log. A run whose writes stop before its
/// ids, as the hold of the backups fails, gives a fault of the kind `Ended`. Break: `carrying`
/// does not look at the ids.
#[test]
fn the_count_refuses_until_the_run_has_its_ids() {
    let mut run = Run::started();
    send(&run, 0, 5, NOW);
    taken(&run);
    on_disk(&run, 5);
    assert!(run.stop());
    let (entered, waits) = channel::<()>();
    let (go, gate) = channel::<()>();
    let gate = Mutex::new(Some(gate));
    let entered: Mutex<Option<Sender<()>>> = Mutex::new(Some(entered));
    crate::part::hooks::at_resume(&run.state_file(), move || {
        if let Some(entered) = entered.lock().unwrap().take() {
            let _ = entered.send(());
        }
        if let Some(gate) = gate.lock().unwrap().take() {
            let _ = gate.recv_timeout(PATIENCE);
        }
    });
    run.start(free());
    waits.recv_timeout(PATIENCE).unwrap();
    assert!(run.flow().shared().lock().ids.is_none());
    assert!(
        matches!(
            run.flow().carrying(Column::Name),
            Err(ReadError::Busy(Busy::NoProgress))
        ),
        "a count with no ids"
    );
    go.send(()).unwrap();
    run.until_started();
    assert_eq!(
        run.flow().carrying(Column::Name).unwrap(),
        Carried::Exact(5)
    );
    assert!(run.stop());

    let keep_out: Arc<dyn KeepBackupsOut> = Arc::new(|| {
        Err(crate::StoreError::Unopenable {
            path: std::path::PathBuf::from("prune.lock"),
            problem: String::from("the hold of the test fails"),
        })
    });
    let mut stopped = Run::new();
    stopped.start(keep_out);
    stopped.until("the stop", |flow| flow.health().writes_stopped.is_some());
    let answer = stopped.flow().carrying(Column::Name);
    assert!(
        matches!(&answer, Err(ReadError::Fault(fault)) if fault.kind() == FaultKind::Ended),
        "{answer:?}"
    );
}

/// A long run: rolls, a prune that takes at least two segments in one turn, then a purge of the
/// clients. After each, the catalog holds what retention holds, with the open segment of the
/// writer, and at the end what the disk holds. Break: `Retain::after` forgets only the first
/// segment of a turn.
#[test]
fn across_rolls_a_prune_and_a_purge_the_catalog_holds_the_log() {
    let mut run = Run::new();
    run.size_bound = 1;
    run.retention_days = 1;
    run.start(free());
    run.until_started();
    for round in 0..4u64 {
        send(&run, round * 10, 2, NOW + i64::try_from(round).unwrap());
        taken(&run);
        on_disk(&run, usize::try_from(2 * (round + 1)).unwrap());
        fed_as_retained(&run);
    }
    let before = catalog(&run).0.len();
    past_retention(&run);
    let at = run.flow().shared().clock.wall_ms();
    send(&run, 100, 2, at);
    taken(&run);
    run.flush_until("the prune", |_| catalog(&run).0.len() + 2 <= before);
    fed_as_retained(&run);
    let ticket = run
        .flow()
        .redact(Column::Client, true, "admin", at + 1, PATIENCE)
        .unwrap();
    open_gate(&run);
    until_done(&run, ticket);
    fed_as_retained(&run);
    fed_as_on_disk(&run);
}
