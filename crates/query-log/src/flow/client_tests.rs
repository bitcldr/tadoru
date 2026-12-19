//! The client of a row that waits when `store_clients` turns off: it goes, also where the switch
//! is on again by the next step, in the queue, in the chunks, in the hands of the writer and on a
//! page of the rows in memory. A row that a frame holds keeps its client.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tadoru_core::Transport;

use super::testing::{NOW, PATIENCE, Run, taken, until};
use crate::cursor::{Cursor, Direction, Order, Sort};
use crate::frame::{self, Before, Body, Kind};
use crate::reads::{Ask, Busy, READ_TIME, ReadError};
use crate::rollup::bench::in_the_log;
use crate::{Filter, OFFS_LIMIT, OneIn, Privacy, QueryFacts, QueryRow, Source};

/// The switch of the clients off, and the names on.
const OFF: Privacy = Privacy {
    store_names: true,
    store_clients: false,
};

/// The address of the client `n`.
fn address(n: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, n])
}

/// A question of `at` from the client `n`, with each of the six facts that `store_clients`
/// covers: the address, the client name, the group, `via`, the group of a blocked row and the
/// transport.
fn asked(at: i64, n: u8) -> QueryFacts<'static> {
    let mut facts = crate::testing::facts(at, 1, 0, Source::Cache);
    facts.name = Some(crate::testing::name(&format!("host-{n}.example.")));
    facts.client = Some(address(n));
    facts.client_name = Some(crate::testing::client(&format!("laptop-{n}")));
    facts.client_group = Some(crate::testing::group("kids"));
    facts.via = Some(IpAddr::from([198, 51, 100, 1]));
    facts.block_group = Some(crate::testing::group("kids"));
    facts.transport = Some(Transport::Tls);
    facts
}

/// A question of `at` whose one fact of the six is its transport.
fn transported(at: i64, n: u8) -> QueryFacts<'static> {
    let mut facts = crate::testing::facts(at, 1, 0, Source::Cache);
    facts.name = Some(crate::testing::name(&format!("host-{n}.example.")));
    facts.transport = Some(Transport::Tls);
    facts
}

/// The row of `facts` that the flow of `run` makes now, as the query path makes it.
fn made(run: &Run, facts: QueryFacts<'_>) -> QueryRow {
    run.flow().feed().row_of(facts, Privacy::STORE_ALL)
}

/// Send `row` to the flow of `run`, and wait until the intake took it.
fn send(run: &Run, row: QueryRow) {
    run.flow().feed().record(row);
    taken(run);
}

/// What a frame on the disk holds of a row: its name, and each fact that `store_clients` covers.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Kept {
    name: Option<String>,
    address: Option<IpAddr>,
    client_name: Option<String>,
    group: Option<String>,
    via: Option<IpAddr>,
    block_group: Option<String>,
    transport: Option<Transport>,
}

impl Kept {
    fn of(row: &frame::Row<'_>) -> Self {
        let client = row.client.as_ref();
        Self {
            name: row.name.map(str::to_owned),
            address: client.and_then(|client| client.address),
            client_name: client.and_then(|client| client.name.map(str::to_owned)),
            group: client.and_then(|client| client.group.map(str::to_owned)),
            via: row.via,
            block_group: row.block_group.map(str::to_owned),
            transport: row.transport,
        }
    }

    /// The row as it holds no fact of a client, with its name.
    fn bare(&self) -> Self {
        Self {
            name: self.name.clone(),
            ..Self::default()
        }
    }

    /// Each of the six facts of the client `n` of [`asked`].
    fn whole(n: u8) -> Self {
        Self {
            name: Some(format!("host-{n}.example.")),
            address: Some(address(n)),
            client_name: Some(format!("laptop-{n}")),
            group: Some(String::from("kids")),
            via: Some(IpAddr::from([198, 51, 100, 1])),
            block_group: Some(String::from("kids")),
            transport: Some(Transport::Tls),
        }
    }
}

/// Each frame of each segment under `folder`, in the order of its file.
pub(super) fn each_frame(folder: &Path, visit: &mut dyn FnMut(&Body<'_>)) {
    let mut walk = vec![folder.to_path_buf()];
    let mut files = Vec::new();
    while let Some(folder) = walk.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            match path.is_dir() {
                true => walk.push(path),
                false => files.push(path),
            }
        }
    }
    files.sort();
    for path in files {
        let bytes = std::fs::read(&path).unwrap();
        let (mut at, mut unpacked) = (0, Vec::new());
        while let Ok(frame::Read::Valid { header, body }) =
            frame::read(&bytes, at, Before::default(), &mut unpacked)
        {
            visit(&body);
            at += header.frame_len();
        }
    }
}

/// The rows of the frames on the disk of `run`, by their id. A row twice fails the test.
fn on_disk(run: &Run) -> BTreeMap<u64, Kept> {
    let mut rows = BTreeMap::new();
    each_frame(&run.telemetry().join("log"), &mut |body| {
        if let Body::Rows(found) = body {
            for row in found {
                let before = rows.insert(row.id, Kept::of(row));
                assert!(before.is_none(), "the id {} twice in the log", row.id);
            }
        }
    });
    rows
}

/// The kinds of the frames of rows and of runs on the disk of `run`, in order, each with the ids
/// of its rows or the first id of its run.
fn rows_and_runs(run: &Run) -> Vec<(Kind, Vec<u64>)> {
    let mut found = Vec::new();
    each_frame(&run.telemetry().join("log"), &mut |body| match body {
        Body::Rows(rows) => found.push((Kind::Rows, rows.iter().map(|row| row.id).collect())),
        Body::Run(run) => found.push((Kind::Run, vec![run.first_id])),
        _ => {}
    });
    found
}

/// Step the clock a flush at a time until the frames on the disk hold `rows` rows, and give them.
fn flushed(run: &Run, rows: usize) -> BTreeMap<u64, Kept> {
    run.flush_until("the rows on the disk", |_| on_disk(run).len() >= rows);
    let found = on_disk(run);
    assert_eq!(found.len(), rows, "{found:?}");
    found
}

/// The rows on the disk of `run`, their ids rising.
fn kept(found: &BTreeMap<u64, Kept>) -> Vec<Kept> {
    found.values().cloned().collect()
}

/// The questions of the hour of [`NOW`] that the frames on the disk count, and those over TLS.
fn counted_now(run: &Run) -> (u64, u64) {
    let counters = in_the_log(run.root.path()).remove(&NOW).unwrap_or_default();
    (counters.queries, counters.transport(Transport::Tls))
}

/// Set `store_clients` off and on again on the switches of `run`, with no step between.
fn off_and_on(shared: &super::shared::Shared) {
    shared.switches.set(OFF);
    shared.switches.set(Privacy::STORE_ALL);
}

/// A row of [`asked`] made with the switch on. The `in_take` hook sets an off and an on before
/// the intake takes it. The frame holds the row with its name and with no fact of its client, and
/// the hour counts its question with no transport. Break: the intake ignores the stamp, and reads
/// the switch of its moment.
#[test]
fn an_off_and_on_before_the_intake_drops_the_client() {
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    run.flow().shared().in_take.set(move || off_and_on(&shared));
    send(&run, made(&run, asked(NOW + 1, 1)));
    let found = kept(&flushed(&run, 1));
    assert_eq!(found, [Kept::whole(1).bare()]);
    assert_eq!(counted_now(&run), (1, 0));
}

/// A row that the intake took with the switch on, and an off and an on before the flush: the
/// frame holds no fact of its client. Break: the frame views each row under the switch of its
/// moment, with no look at the count of the offs of the row.
#[test]
fn an_off_and_on_before_the_frame_drops_the_client() {
    let run = Run::started();
    send(&run, made(&run, asked(NOW + 1, 1)));
    off_and_on(run.flow().shared());
    let found = kept(&flushed(&run, 1));
    assert_eq!(found, [Kept::whole(1).bare()]);
    assert_eq!(counted_now(&run), (1, 0));
}

/// One flush of two frames of rows: two rows of every fact at N 1, then two rows at N 2 whose one
/// fact of a client is their transport. An off and an on come at the encode of the second frame.
/// The first frame keeps its clients. The second frame is written again with no transport, and the
/// run frame of N 2 stands before it with its first id. Each row is on the disk once, and the hour
/// counts each question once. The flush of the off writes all four rows, with three encodes: the
/// first frame, the second refused, and the second again. Breaks: (a) the frames of rows are
/// accepted with no check; (b) on a refused frame the next pass starts at the start of the pass,
/// and writes the first frame twice; (c) the check looks at the address of the client alone; (d)
/// the second pass views the rows under the read of the first, so its frame is refused again and
/// waits for a later turn.
#[test]
fn an_off_at_the_second_frame_of_a_flush_drops_the_clients_of_the_rest() {
    let run = Run::started();
    let feed = run.flow().feed();
    for n in 1..=2 {
        feed.record(made(&run, asked(NOW + i64::from(n), n)).kept_one_in(OneIn::EVERY));
    }
    for n in 3..=4 {
        feed.record(made(&run, transported(NOW + i64::from(n), n)).kept_one_in(OneIn::of(2)));
    }
    taken(&run);
    let shared = Arc::clone(run.flow().shared());
    let encodes = Arc::new(AtomicUsize::new(0));
    run.flow().shared().after_encode.every({
        let encodes = Arc::clone(&encodes);
        move || {
            if encodes.fetch_add(1, Ordering::AcqRel) == 1 {
                off_and_on(&shared);
            }
        }
    });
    let found = flushed(&run, 4);
    run.flow().shared().after_encode.clear();
    assert_eq!(
        encodes.load(Ordering::Acquire),
        3,
        "the encodes of the flush of the off"
    );
    let bare = |n: u8| Kept {
        name: Some(format!("host-{n}.example.")),
        ..Kept::default()
    };
    assert_eq!(
        kept(&found),
        [Kept::whole(1), Kept::whole(2), bare(3), bare(4)]
    );
    let ids: Vec<u64> = found.keys().copied().collect();
    let frames = rows_and_runs(&run);
    let rows_frames: Vec<_> = frames
        .iter()
        .filter(|(kind, _)| *kind == Kind::Rows)
        .map(|(_, ids)| ids.clone())
        .collect();
    assert_eq!(rows_frames, [ids[..2].to_vec(), ids[2..].to_vec()]);
    let runs: Vec<_> = frames
        .iter()
        .filter(|(kind, _)| *kind == Kind::Run)
        .map(|(_, first)| first[0])
        .collect();
    assert_eq!(runs.last(), Some(&ids[2]), "{frames:?}");
    let at = frames
        .iter()
        .position(|(kind, first)| *kind == Kind::Run && first[0] == ids[2])
        .unwrap();
    assert_eq!(
        frames[at + 1],
        (Kind::Rows, ids[2..].to_vec()),
        "{frames:?}"
    );
    assert_eq!(counted_now(&run), (4, 2));
}

/// A row that waited through an off and an on loses its client, and a row made after the on keeps
/// its own, in the same frame. Break: the frame drops the client of every row where the count of
/// the offs is not 0.
#[test]
fn a_row_made_after_the_on_keeps_its_client() {
    let run = Run::started();
    send(&run, made(&run, asked(NOW + 1, 1)));
    off_and_on(run.flow().shared());
    send(&run, made(&run, asked(NOW + 2, 2)));
    let found = kept(&flushed(&run, 2));
    assert_eq!(found, [Kept::whole(1).bare(), Kept::whole(2)]);
    assert_eq!(counted_now(&run), (2, 1));
}

/// Every row, newest first, as a page of the route asks.
fn every_row(filter: &Filter) -> Ask<'_> {
    Ask {
        from: i64::MIN,
        to: i64::MAX,
        order: Order {
            sort: Sort::Time,
            direction: Direction::Descending,
        },
        cursor: Cursor::Newest,
        limit: 100,
        filter,
    }
}

/// The page of every row of `run` under `filter`.
pub(super) fn page(run: &Run, filter: &Filter) -> Result<crate::Page, ReadError> {
    run.flow().page_of_tests(&every_row(filter), PATIENCE)
}

/// The addresses of the clients of a page, newest first.
fn addresses(page: &crate::Page) -> Vec<Option<IpAddr>> {
    page.rows.iter().map(|logged| logged.row.client).collect()
}

/// Wait until `rows` rows wait in the snapshot of the flow of `shared`, stepping the clock of the
/// flow so that the intake shows what it took.
fn shown_in(shared: &super::shared::Shared, clock: &super::clock::Manual, rows: usize) {
    clock.step(Duration::from_secs(1));
    until("the rows show", || {
        shared.snapshot().waiting().count() == rows
    });
}

/// A row framed and synced with the switch on, then an off: a page reads the row from its frame on
/// the disk, and shows its client. Break: the page drops the client of each row, the rows of the
/// disk too, where the switch is off.
#[test]
fn a_row_on_the_disk_keeps_its_client_on_a_page_after_the_off() {
    let run = Run::started();
    send(&run, made(&run, asked(NOW + 1, 1)));
    flushed(&run, 1);
    let shared = Arc::clone(run.flow().shared());
    run.flush_until("the sync of the row", |_| {
        shared.snapshot().waiting().count() == 0
    });
    run.flow().set_privacy(OFF);
    let page = page(&run, &Filter::default()).unwrap();
    assert_eq!(addresses(&page), [Some(address(1))]);
    assert_eq!(page.rows[0].row.client_name.as_deref(), Some("laptop-1"));
}

/// A page of a row that waits in memory, with an off and an on after the walk of its first try:
/// the page walks again and shows the row with no client. A page with no off shows the client.
/// Breaks: (a) the page views the rows in memory under the switch of its moment; (b) the page skips
/// the check after its walk.
#[test]
fn an_off_and_on_during_a_page_drops_the_client_of_a_row_in_memory() {
    let run = Run::started();
    send(&run, made(&run, asked(NOW + 1, 1)));
    super::testing::shown(&run, 1);
    let page_of = page(&run, &Filter::default()).unwrap();
    assert_eq!(addresses(&page_of), [Some(address(1))], "the control");
    let shared = Arc::clone(run.flow().shared());
    run.flow().shared().in_page.set(move || off_and_on(&shared));
    let page_of = page(&run, &Filter::default()).unwrap();
    assert_eq!(addresses(&page_of), [None]);
    assert_eq!(page_of.rows[0].row.client_name, None);
    assert_eq!(page_of.rows[0].row.transport, None);
    assert_eq!(page_of.rows[0].row.name.as_deref(), Some("host-1.example."));
}

/// A page filtered by the address of a client finds the row that waits in memory at its first
/// walk. An off and an on come after that walk: the second walk runs the filter again on the row
/// with no client, and the page holds no row. Break: the second walk keeps the rows of the first.
#[test]
fn the_second_walk_of_a_page_runs_the_filter_of_the_client_again() {
    let run = Run::started();
    send(&run, made(&run, asked(NOW + 1, 1)));
    super::testing::shown(&run, 1);
    let filter = Filter {
        client: Some(address(1)),
        ..Filter::default()
    };
    assert_eq!(addresses(&page(&run, &filter).unwrap()), [Some(address(1))]);
    let shared = Arc::clone(run.flow().shared());
    run.flow().shared().in_page.set(move || off_and_on(&shared));
    assert_eq!(addresses(&page(&run, &filter).unwrap()), []);
}

/// A page whose second walk meets a second off: a fresh row, made after the first off, waits in
/// the snapshot of the second walk with its client. An off and an on after each walk leave no page
/// that stands, and the read is busy. Break: the page gives the page of its second walk with no
/// check.
#[test]
fn a_second_off_in_the_second_walk_of_a_page_answers_busy() {
    let run = Run::started();
    send(&run, made(&run, asked(NOW + 1, 1)));
    super::testing::shown(&run, 1);
    let shared = Arc::clone(run.flow().shared());
    let feed = run.flow().feed().clone();
    let clock = Arc::clone(&run.clock);
    let mut walks = 0;
    run.flow().shared().in_page.every(move || {
        walks += 1;
        off_and_on(&shared);
        if walks == 1 {
            feed.record(feed.row_of(asked(NOW + 2, 2), Privacy::STORE_ALL));
            shown_in(&shared, &clock, 2);
        }
    });
    let answer = page(&run, &Filter::default());
    run.flow().shared().in_page.clear();
    assert!(
        matches!(answer, Err(ReadError::Busy(Busy::NoProgress))),
        "{answer:?}"
    );
    let page_of = page(&run, &Filter::default()).unwrap();
    assert_eq!(addresses(&page_of), [None, None]);
}

/// A page whose first walk spends the time of a page, with a row of the disk decoded, and then
/// meets an off: no bound is left for a second walk, and the read is busy. Break: the page walks
/// again on new bounds.
#[test]
fn a_page_with_no_bound_left_for_its_second_walk_answers_busy() {
    let run = Run::started();
    send(&run, made(&run, asked(NOW + 1, 1)));
    flushed(&run, 1);
    let shared = Arc::clone(run.flow().shared());
    run.flush_until("the sync of the row", |_| {
        shared.snapshot().waiting().count() == 0
    });
    send(&run, made(&run, asked(NOW + 2, 2)));
    super::testing::shown(&run, 1);
    run.flow().shared().in_page.set(move || {
        off_and_on(&shared);
        // The walk decoded the frame of the disk, so its time counts: past it, no bound is left.
        std::thread::sleep(READ_TIME);
    });
    let answer = page(&run, &Filter::default());
    assert!(
        matches!(answer, Err(ReadError::Busy(Busy::NoProgress))),
        "{answer:?}"
    );
}

/// Each of the six facts that `store_clients` covers, alone, makes a row hold a client: the
/// address, the name and the group of the client, and `via`, the group of a blocked row and the
/// transport with no client. A row of none of them holds none. Break: `holds_client` looks at
/// the client alone.
#[test]
fn each_of_the_six_facts_alone_holds_a_client() {
    let row = QueryRow::new(
        crate::testing::facts(NOW, 1, 0, Source::Cache),
        Privacy::STORE_ALL,
    );
    let held = super::held::Held::of(&row, Privacy::STORE_ALL);
    let bare = || {
        let mut view = held.view(Privacy::STORE_ALL);
        (view.client, view.via, view.block_group, view.transport) = (None, None, None, None);
        view
    };
    assert!(!bare().holds_client(), "no fact");
    let client = |address, name, group| frame::Client {
        address,
        name,
        group,
    };
    let cases: [(&str, frame::Row<'_>); 6] = [
        (
            "the address",
            frame::Row {
                client: Some(client(Some(address(1)), None, None)),
                ..bare()
            },
        ),
        (
            "the client name",
            frame::Row {
                client: Some(client(None, Some("laptop-1"), None)),
                ..bare()
            },
        ),
        (
            "the group",
            frame::Row {
                client: Some(client(None, None, Some("kids"))),
                ..bare()
            },
        ),
        (
            "via",
            frame::Row {
                via: Some(IpAddr::from([198, 51, 100, 1])),
                ..bare()
            },
        ),
        (
            "the group of a block",
            frame::Row {
                block_group: Some("kids"),
                ..bare()
            },
        ),
        (
            "the transport",
            frame::Row {
                transport: Some(Transport::Tls),
                ..bare()
            },
        ),
    ];
    for (what, row) in cases {
        assert!(row.holds_client(), "{what}");
    }
}

/// A page whose first walk is refused while the switch is off: the switch is on again, and a fresh
/// row of a new client waits, before the snapshot of the second walk. The second walk reads the
/// switches after its snapshot, so the page filtered by the new client finds the fresh row with
/// its client. Break: the second walk views its snapshot under the read of the refusal, and the
/// page skips the fresh row.
#[test]
fn the_second_walk_of_a_page_reads_the_switches_after_its_snapshot() {
    let run = Run::started();
    send(&run, made(&run, asked(NOW + 1, 1)));
    super::testing::shown(&run, 1);
    let shared = Arc::clone(run.flow().shared());
    run.flow().shared().in_page.set({
        let shared = Arc::clone(&shared);
        move || shared.switches.set(OFF)
    });
    let feed = run.flow().feed().clone();
    let clock = Arc::clone(&run.clock);
    let mut snapshots = 0;
    run.flow().shared().before_snapshot.every(move || {
        snapshots += 1;
        if snapshots == 2 {
            shared.switches.set(Privacy::STORE_ALL);
            feed.record(feed.row_of(asked(NOW + 2, 2), Privacy::STORE_ALL));
            shown_in(&shared, &clock, 2);
        }
    });
    let filter = Filter {
        client: Some(address(2)),
        ..Filter::default()
    };
    let answer = page(&run, &filter);
    run.flow().shared().before_snapshot.clear();
    assert_eq!(addresses(&answer.unwrap()), [Some(address(2))]);
}

/// A page of a range past the row that waits in memory: the walk views the chunk for its range,
/// and decodes no frame and no chunk. The first walk spends the time of a page, and then meets an
/// off. No time is left for a second walk, and the read is busy. Break: the page checks the time
/// before a second walk only where a frame or a chunk decoded.
#[test]
fn a_page_of_memory_alone_with_no_time_left_answers_busy() {
    let run = Run::started();
    send(&run, made(&run, asked(NOW + 1, 1)));
    super::testing::shown(&run, 1);
    let shared = Arc::clone(run.flow().shared());
    run.flow().shared().in_page.set(move || {
        off_and_on(&shared);
        std::thread::sleep(READ_TIME);
    });
    let filter = Filter::default();
    let past = Ask {
        from: NOW + 10_000,
        to: NOW + 20_000,
        ..every_row(&filter)
    };
    let answer = run.flow().page_of_tests(&past, PATIENCE);
    assert!(
        matches!(answer, Err(ReadError::Busy(Busy::NoProgress))),
        "{answer:?}"
    );
}

/// A row that the flow of another run made: both flows have the same count of the offs, so only
/// the serial of the flow tells them apart. The intake keeps no client of it, and no name. Break:
/// the intake checks the count of the offs and not the serial.
#[test]
fn a_row_of_another_flow_keeps_no_client() {
    let run = Run::started();
    let other = Run::started();
    let read = |run: &Run| run.flow().shared().switches.read().offs;
    assert_eq!(read(&run), read(&other));
    send(&run, made(&other, asked(NOW + 1, 1)));
    assert_eq!(kept(&flushed(&run, 1)), [Kept::default()]);
}

/// `row_of` at its construction, read on the row itself: the caller off with the flow on, and
/// the caller on with the flow off, each give no fact of a client. Both on give them. At the limit
/// of the count of the offs, with the flow on, none. Break: `row_of` reads the switch of the flow
/// in place of the caller's.
#[test]
fn row_of_holds_a_client_only_where_the_caller_and_the_flow_let_it() {
    let run = Run::started();
    let feed = run.flow().feed();
    let row = |privacy: Privacy| feed.row_of(asked(NOW + 1, 1), privacy);
    assert!(row(Privacy::STORE_ALL).clients.is_some());
    assert!(row(OFF).clients.is_none(), "the caller off");
    assert!(row(OFF).names.is_some());
    run.flow().set_privacy(OFF);
    assert!(row(Privacy::STORE_ALL).clients.is_none(), "the flow off");
    run.flow().set_privacy(Privacy::STORE_ALL);
    run.flow().shared().switches.set_offs(OFF_LIMIT);
    assert!(run.flow().shared().switches.read().privacy.store_clients);
    assert!(row(Privacy::STORE_ALL).clients.is_none(), "the limit");
}

/// The count of the offs at its limit, the name of [`OFFS_LIMIT`] for this file.
const OFF_LIMIT: u64 = OFFS_LIMIT;

/// A row of `row_of` with the flow off and the caller on, and the flow on before the intake: the
/// on adds no off, so only the row itself can refuse its client. No fact of it is on the disk.
/// Break: `row_of` stamps the row and does not narrow it.
#[test]
fn a_row_made_while_the_flow_is_off_keeps_no_client_after_the_on() {
    let run = Run::started();
    run.flow().set_privacy(OFF);
    let row = made(&run, asked(NOW + 1, 1));
    run.flow().set_privacy(Privacy::STORE_ALL);
    send(&run, row);
    assert_eq!(kept(&flushed(&run, 1)), [Kept::whole(1).bare()]);
}

/// A row of `QueryRow::new`, with no stamp: an off and an on before its send, then the send. The
/// store keeps no fact of its client, and no name. A second such row, with the switch on from
/// start to end, keeps neither. Break: `record` or the intake gives a row with no stamp the stamp of the
/// moment.
#[test]
fn a_row_with_no_stamp_keeps_no_client() {
    let run = Run::started();
    let early = QueryRow::new(asked(NOW + 1, 1), Privacy::STORE_ALL);
    off_and_on(run.flow().shared());
    send(&run, early);
    send(&run, QueryRow::new(asked(NOW + 2, 2), Privacy::STORE_ALL));
    assert_eq!(kept(&flushed(&run, 2)), [Kept::default(), Kept::default()]);
}

/// A row of `QueryRow::new` that a test sends with `record_stamped` while the flow is off, and the
/// flow on again before the intake: the store keeps no fact of its client, as `Feed::stamped`
/// drops the transport of a count. With the flow on, the row keeps its client. Break:
/// `record_stamped` stamps the row and keeps its client whatever the flow says.
#[test]
fn record_stamped_while_the_flow_is_off_keeps_no_client() {
    let run = Run::started();
    run.flow().set_privacy(OFF);
    let shared = Arc::clone(run.flow().shared());
    run.flow()
        .shared()
        .in_take
        .set(move || shared.switches.set(Privacy::STORE_ALL));
    run.flow()
        .feed()
        .record_stamped(QueryRow::new(asked(NOW + 1, 1), Privacy::STORE_ALL));
    taken(&run);
    run.flow()
        .feed()
        .record_stamped(QueryRow::new(asked(NOW + 2, 2), Privacy::STORE_ALL));
    taken(&run);
    assert_eq!(
        kept(&flushed(&run, 2)),
        [Kept::whole(1).bare(), Kept::whole(2)]
    );
}

/// The stamp takes 16 bytes with its two counts of the offs, and the two counts of the offs of a
/// row that waits 8, the 8 of the one count before the count of the names. The sizes of a row
/// and of a row that waits are those of this build, so a field more of either shows here, and the
/// charge of each in the bound of the queue follows its size. Break: none, a check of the cost of
/// the query path.
#[test]
fn the_sizes_of_a_row_and_of_a_row_that_waits_stay() {
    assert_eq!(std::mem::size_of::<Option<crate::count::Stamp>>(), 16);
    assert_eq!(std::mem::size_of::<QueryRow>(), QUERY_ROW, "a row");
    assert_eq!(
        std::mem::size_of::<super::held::Held>(),
        HELD,
        "a row that waits"
    );
}

/// The size of a [`QueryRow`] on this target.
const QUERY_ROW: usize = 360;

/// The size of a [`super::held::Held`] on this target.
const HELD: usize = 312;
