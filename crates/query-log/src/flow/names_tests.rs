//! The names of a row that waits when `store_names` turns off: they go, also where the switch is
//! on again by the next step, in the queue, in the chunks, in the hands of the writer and on a page
//! of the rows in memory. The six values are the name, the upstream, the rule and the name of a
//! block, the chain and the path. An off of `store_names` leaves the client, and an off of
//! `store_clients` leaves the names.
//!
//! The rows come in three shapes, so that no check of the names can lean on the client: a whole
//! row, with the six names and the six facts of a client; a row of names alone, which a caller
//! with `store_clients` off made; and a row of the path alone.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tadoru_core::Transport;

use super::client_tests::{each_frame, page};
use super::testing::{NOW, Run, taken};
use crate::frame::{self, Body};
use crate::rollup::bench::in_the_log;
use crate::{Filter, NamePart, OFFS_LIMIT, OneIn, Privacy, QueryFacts, QueryRow, Source};

/// The switch of the names off, and the clients on.
const NAMES_OFF: Privacy = Privacy {
    store_names: false,
    store_clients: true,
};

/// The switch of the clients off, and the names on.
const CLIENTS_OFF: Privacy = Privacy {
    store_names: true,
    store_clients: false,
};

/// A question of `at` with each of the six names, of the name `n`, and each of the six facts of
/// a client.
fn whole(at: i64, n: u8) -> QueryFacts<'static> {
    let mut facts = path_alone(at, n);
    facts.name = Some(crate::testing::name(&format!("host-{n}.example.")));
    facts.upstream = Some(crate::testing::upstream("192.0.2.53:53"));
    facts.block_rule = Some(format!("rule-{n}.example"));
    facts.block_name = Some(format!("blocked-{n}.example."));
    facts.chain = Some(format!("[\"alias-{n}.example.\"]"));
    facts.client = Some(std::net::IpAddr::from([192, 0, 2, n]));
    facts.client_name = Some(crate::testing::client(&format!("laptop-{n}")));
    facts.client_group = Some(crate::testing::group("kids"));
    facts.via = Some(std::net::IpAddr::from([198, 51, 100, 1]));
    facts.block_group = Some(crate::testing::group("kids"));
    facts.transport = Some(Transport::Tls);
    facts
}

/// A question of `at` whose one value of the six names is its path, with no client, and a list
/// of a block, which `store_names` does not cover.
fn path_alone(at: i64, n: u8) -> QueryFacts<'static> {
    let mut facts = crate::testing::facts(at, 1, 0, Source::Cache);
    facts.path = Some(format!("{{\"step\":\"path-{n}\"}}"));
    facts.block_list = Some(String::from("ads"));
    facts
}

/// The row of `facts` that the flow of `run` makes now, as the query path makes it, under the
/// privacy of the caller `privacy`.
fn made_as(run: &Run, facts: QueryFacts<'_>, privacy: Privacy) -> QueryRow {
    run.flow().feed().row_of(facts, privacy)
}

/// A whole row that the flow of `run` makes now.
fn made(run: &Run, at: i64, n: u8) -> QueryRow {
    made_as(run, whole(at, n), Privacy::STORE_ALL)
}

/// A row of names alone, which a caller with `store_clients` off made.
fn names_alone(run: &Run, at: i64, n: u8) -> QueryRow {
    made_as(run, whole(at, n), CLIENTS_OFF)
}

/// Send `row` to the flow of `run`, and wait until the intake took it.
fn send(run: &Run, row: QueryRow) {
    run.flow().feed().record(row);
    taken(run);
}

/// Set `privacy` and the switches back on, on the switches of `shared`, with no step between.
fn off_and_on(shared: &super::shared::Shared, privacy: Privacy) {
    shared.switches.set(privacy);
    shared.switches.set(Privacy::STORE_ALL);
}

/// What a frame on the disk or a page holds of a row: whether it holds each of the six names, in
/// the order name, upstream, rule, name of a block, chain and path, and whether it holds a fact of
/// a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    names: [bool; 6],
    client: bool,
}

/// No name and no client.
const BARE: Seen = Seen {
    names: [false; 6],
    client: false,
};

/// The six names and a client.
const WHOLE: Seen = Seen {
    names: [true; 6],
    client: true,
};

/// The six names, and no client.
const NAMED: Seen = Seen {
    names: [true; 6],
    client: false,
};

/// The client, and no name.
const CLIENT: Seen = Seen {
    names: [false; 6],
    client: true,
};

/// The path alone.
const PATH: Seen = Seen {
    names: [false, false, false, false, false, true],
    client: false,
};

impl Seen {
    fn of(row: &frame::Row<'_>) -> Self {
        Self {
            names: [
                row.name.is_some(),
                row.upstream.is_some(),
                row.block_rule.is_some(),
                row.block_name.is_some(),
                row.chain.is_some(),
                row.path.is_some(),
            ],
            // A row whose caller kept clients holds an empty client where it has no fact of one.
            client: row.client.as_ref().is_some_and(|client| {
                client.address.is_some() || client.name.is_some() || client.group.is_some()
            }) || row.via.is_some()
                || row.block_group.is_some()
                || row.transport.is_some(),
        }
    }

    fn of_stored(row: &crate::StoredRow) -> Self {
        Self {
            names: [
                row.name.is_some(),
                row.upstream.is_some(),
                row.block_rule.is_some(),
                row.block_name.is_some(),
                row.chain.is_some(),
                row.path.is_some(),
            ],
            client: row.client.is_some()
                || row.client_name.is_some()
                || row.client_group.is_some()
                || row.via.is_some()
                || row.block_group.is_some()
                || row.transport.is_some(),
        }
    }
}

/// The rows of the frames on the disk of `run`, by their id. A row twice fails the test.
fn on_disk(run: &Run) -> BTreeMap<u64, Seen> {
    let mut rows = BTreeMap::new();
    each_frame(&run.telemetry().join("log"), &mut |body| {
        if let Body::Rows(found) = body {
            for row in found {
                let before = rows.insert(row.id, Seen::of(row));
                assert!(before.is_none(), "the id {} twice in the log", row.id);
            }
        }
    });
    rows
}

/// Step the clock a flush at a time until the frames on the disk hold `rows` rows, and give them,
/// their ids rising.
fn flushed(run: &Run, rows: usize) -> Vec<Seen> {
    run.flush_until("the rows on the disk", |_| on_disk(run).len() >= rows);
    let found = on_disk(run);
    assert_eq!(found.len(), rows, "{found:?}");
    found.into_values().collect()
}

/// What a page of every row of `run` under `filter` holds of each row, newest first.
fn paged(run: &Run, filter: &Filter) -> Vec<Seen> {
    let page = page(run, filter).unwrap();
    page.rows
        .iter()
        .map(|logged| Seen::of_stored(&logged.row))
        .collect()
}

/// Count each run of the `after_encode` hook of `run`, and run `at` at the run of the number
/// `which`, from 0. Gives the count.
fn at_encode(run: &Run, which: usize, at: impl Fn() + Send + 'static) -> Arc<AtomicUsize> {
    let encodes = Arc::new(AtomicUsize::new(0));
    run.flow().shared().after_encode.every({
        let encodes = Arc::clone(&encodes);
        move || {
            if encodes.fetch_add(1, Ordering::AcqRel) == which {
                at();
            }
        }
    });
    encodes
}

/// A whole row made with the switch on. The `in_take` hook sets an off and an on of the names
/// before the intake takes it. The frame holds no name, and keeps the client. Breaks: the intake
/// keeps the names under the switch of its moment; a set adds an off of the names to the count of
/// the clients, and the client goes too.
#[test]
fn an_off_and_on_before_the_intake_drops_the_names() {
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    run.flow()
        .shared()
        .in_take
        .set(move || off_and_on(&shared, NAMES_OFF));
    send(&run, made(&run, NOW + 1, 1));
    assert_eq!(flushed(&run, 1), [CLIENT]);
}

/// A whole row that the intake took with the switch on, and an off and an on of the names before
/// the flush: the frame holds no name, and keeps the client. Break: the frame views the names of
/// each row under the switch of its moment, with no look at the count of the row.
#[test]
fn an_off_and_on_before_the_frame_drops_the_names() {
    let run = Run::started();
    send(&run, made(&run, NOW + 1, 1));
    off_and_on(run.flow().shared(), NAMES_OFF);
    assert_eq!(flushed(&run, 1), [CLIENT]);
}

/// Send two rows of `first` at N 1 and two rows of `second` at N 2, so one flush writes two
/// frames, and set an off and an on of the names at the encode of the second frame. Gives the
/// rows on the disk and the count of the encodes.
fn two_frames(
    run: &Run,
    first: &dyn Fn(u8) -> QueryRow,
    second: &dyn Fn(u8) -> QueryRow,
) -> (Vec<Seen>, usize) {
    let feed = run.flow().feed();
    for n in 1..=2 {
        feed.record(first(n).kept_one_in(OneIn::EVERY));
    }
    for n in 3..=4 {
        feed.record(second(n).kept_one_in(OneIn::of(2)));
    }
    taken(run);
    let shared = Arc::clone(run.flow().shared());
    let encodes = at_encode(run, 1, move || off_and_on(&shared, NAMES_OFF));
    let found = flushed(run, 4);
    run.flow().shared().after_encode.clear();
    (found, encodes.load(Ordering::Acquire))
}

/// One flush of two frames of whole rows, and an off and an on of the names at the encode of the
/// second. The first frame keeps its names. The second is written again with none, and keeps its
/// clients. Each row is on the disk once, after three encodes. Break: the accept of a frame of rows
/// ignores the names.
#[test]
fn an_off_at_the_second_frame_of_a_flush_drops_the_names_of_the_rest() {
    let run = Run::started();
    let row = |n: u8| made(&run, NOW + i64::from(n), n);
    let (found, encodes) = two_frames(&run, &row, &row);
    assert_eq!(found, [WHOLE, WHOLE, CLIENT, CLIENT]);
    assert_eq!(encodes, 3, "the encodes of the flush of the off");
}

/// One frame of rows of names alone, and an off and an on of the names at its encode: the frame
/// is written again with no name. Breaks: the accept of a frame of rows ignores the names; the
/// check of the names runs only where the frame holds a client.
#[test]
fn a_frame_of_names_alone_is_written_again_after_an_off_at_its_encode() {
    let run = Run::started();
    let feed = run.flow().feed();
    for n in 1..=2 {
        feed.record(names_alone(&run, NOW + i64::from(n), n));
    }
    taken(&run);
    let shared = Arc::clone(run.flow().shared());
    let encodes = at_encode(&run, 0, move || off_and_on(&shared, NAMES_OFF));
    let found = flushed(&run, 2);
    run.flow().shared().after_encode.clear();
    assert_eq!(found, [BARE, BARE]);
    assert_eq!(encodes.load(Ordering::Acquire), 2);
}

/// One frame of a bare row and a row of the path alone, and an off and an on of the names at its
/// encode: the frame is written again, and both rows are on the disk once, with no path. Break:
/// a frame holds a name only where every row of it holds one.
#[test]
fn a_frame_where_one_row_of_two_holds_a_name_is_written_again() {
    let run = Run::started();
    let feed = run.flow().feed();
    feed.record(made_as(
        &run,
        crate::testing::facts(NOW + 1, 1, 0, Source::Cache),
        Privacy::STORE_ALL,
    ));
    feed.record(made_as(&run, path_alone(NOW + 2, 2), Privacy::STORE_ALL));
    taken(&run);
    let shared = Arc::clone(run.flow().shared());
    let encodes = at_encode(&run, 0, move || off_and_on(&shared, NAMES_OFF));
    let found = flushed(&run, 2);
    run.flow().shared().after_encode.clear();
    assert_eq!(found, [BARE, BARE]);
    assert_eq!(encodes.load(Ordering::Acquire), 2);
}

/// As the second frame of a flush above, with rows of the path alone in the second frame: the
/// path goes. Break: `holds_name` looks at the name of the question alone.
#[test]
fn an_off_at_the_frame_drops_a_path_alone() {
    let run = Run::started();
    let row = |n: u8| made(&run, NOW + i64::from(n), n);
    let path = |n: u8| made_as(&run, path_alone(NOW + i64::from(n), n), Privacy::STORE_ALL);
    let (found, encodes) = two_frames(&run, &row, &path);
    assert_eq!(found, [WHOLE, WHOLE, BARE, BARE]);
    assert_eq!(encodes, 3);
}

/// An off of the clients at the first encode of a frame, and an off of the names at the encode of
/// its second pass: the third pass writes every row with neither value. All of it is on the disk
/// when the `before_sync` hook runs for the first time, so the one flush wrote it. Break:
/// `write_rows` runs two passes, and the rows wait for a later turn.
#[test]
fn an_off_of_each_switch_in_one_flush_takes_three_passes() {
    let run = Run::started();
    send(&run, made(&run, NOW + 1, 1));
    send(&run, names_alone(&run, NOW + 2, 2));
    super::testing::shown(&run, 2);
    let shared = Arc::clone(run.flow().shared());
    let encodes = Arc::new(AtomicUsize::new(0));
    run.flow().shared().after_encode.every({
        let encodes = Arc::clone(&encodes);
        move || match encodes.fetch_add(1, Ordering::AcqRel) {
            0 => off_and_on(&shared, CLIENTS_OFF),
            1 => off_and_on(&shared, NAMES_OFF),
            _ => {}
        }
    });
    let at_sync = Arc::new(Mutex::new(None));
    let folder = run.telemetry().join("log");
    run.flow().shared().before_sync.every({
        let at_sync = Arc::clone(&at_sync);
        move || {
            let mut at_sync = at_sync.lock().unwrap();
            if at_sync.is_none() {
                let mut rows = 0;
                each_frame(&folder, &mut |body| {
                    if let Body::Rows(found) = body {
                        rows += found.len();
                    }
                });
                *at_sync = Some(rows);
            }
        }
    });
    let found = flushed(&run, 2);
    run.flow().shared().after_encode.clear();
    run.flow().shared().before_sync.clear();
    assert_eq!(found, [BARE, BARE]);
    assert_eq!(
        *at_sync.lock().unwrap(),
        Some(2),
        "the rows at the first sync"
    );
    assert_eq!(encodes.load(Ordering::Acquire), 3);
}

/// A row that waited through an off and an on of the names loses them, and a row made after the
/// on keeps its own, in the same frame. Break: the frame drops the names of every row whose count
/// of the offs of the names is not 0.
#[test]
fn a_row_made_after_the_on_keeps_its_names() {
    let run = Run::started();
    send(&run, made(&run, NOW + 1, 1));
    off_and_on(run.flow().shared(), NAMES_OFF);
    send(&run, made(&run, NOW + 2, 2));
    assert_eq!(flushed(&run, 2), [CLIENT, WHOLE]);
}

/// Wait until the rows that `run` took show in its snapshot.
fn shown(run: &Run, rows: usize) {
    super::testing::shown(run, rows);
}

/// A page of a row that waits in memory, with an off and an on of the names after the walk of its
/// first try: the page shows no name, and keeps the client. The page of a second run, whose one
/// row in memory holds its path alone, drops the path the same way. Each control page shows the
/// names. Breaks: the flag of the names of the page looks at the name of the question alone; the
/// page skips the check of the names; the page views the names of the rows in memory under the
/// switch of its moment; the second walk views its snapshot under the read of the first.
#[test]
fn an_off_and_on_during_a_page_drops_the_names_of_a_row_in_memory() {
    for (row, before, after) in [(Shape::Whole, WHOLE, CLIENT), (Shape::Path, PATH, BARE)] {
        let run = Run::started();
        let made = match row {
            Shape::Whole => made(&run, NOW + 1, 1),
            Shape::Path => made_as(&run, path_alone(NOW + 1, 1), Privacy::STORE_ALL),
        };
        send(&run, made);
        shown(&run, 1);
        assert_eq!(paged(&run, &Filter::default()), [before], "the control");
        let shared = Arc::clone(run.flow().shared());
        run.flow()
            .shared()
            .in_page
            .set(move || off_and_on(&shared, NAMES_OFF));
        assert_eq!(paged(&run, &Filter::default()), [after], "{row:?}");
    }
}

/// The shape of the row of a test.
#[derive(Debug, Clone, Copy)]
enum Shape {
    Whole,
    Path,
}

/// A page of a row of names alone in memory, and an off and an on of the names after its first
/// walk: the page shows no name. Breaks: the page skips the check of the names; the flag of the
/// names of the page comes from `holds_client`.
#[test]
fn an_off_and_on_during_a_page_drops_the_names_of_a_row_with_no_client() {
    let run = Run::started();
    send(&run, names_alone(&run, NOW + 1, 1));
    shown(&run, 1);
    assert_eq!(paged(&run, &Filter::default()), [NAMED], "the control");
    let shared = Arc::clone(run.flow().shared());
    run.flow()
        .shared()
        .in_page
        .set(move || off_and_on(&shared, NAMES_OFF));
    assert_eq!(paged(&run, &Filter::default()), [BARE]);
}

/// A page filtered by a part of the name finds the row that waits in memory at its first walk. An
/// off and an on of the names come after that walk: the second walk runs the filter again on the
/// row with no name, and the page holds no row. Break: the second walk views its snapshot under
/// the read of the first walk.
#[test]
fn the_second_walk_of_a_page_runs_the_filter_of_the_name_again() {
    let run = Run::started();
    send(&run, made(&run, NOW + 1, 1));
    shown(&run, 1);
    let filter = Filter {
        name_contains: NamePart::new("host-1"),
        ..Filter::default()
    };
    assert_eq!(paged(&run, &filter), [WHOLE]);
    let shared = Arc::clone(run.flow().shared());
    run.flow()
        .shared()
        .in_page
        .set(move || off_and_on(&shared, NAMES_OFF));
    assert_eq!(paged(&run, &filter), []);
}

/// A page of a row of names alone in memory, and an off and an on of the clients after its walk:
/// the page stands at its first walk and shows the names, with one snapshot. Break: the page
/// compares both counts of the offs, whatever it showed, and walks again.
#[test]
fn an_off_of_the_clients_leaves_a_page_of_names_alone_standing() {
    let run = Run::started();
    send(&run, names_alone(&run, NOW + 1, 1));
    shown(&run, 1);
    let shared = Arc::clone(run.flow().shared());
    run.flow()
        .shared()
        .in_page
        .set(move || off_and_on(&shared, CLIENTS_OFF));
    let snapshots = Arc::new(AtomicUsize::new(0));
    run.flow().shared().before_snapshot.every({
        let snapshots = Arc::clone(&snapshots);
        move || {
            snapshots.fetch_add(1, Ordering::AcqRel);
        }
    });
    assert_eq!(paged(&run, &Filter::default()), [NAMED]);
    run.flow().shared().before_snapshot.clear();
    assert_eq!(
        snapshots.load(Ordering::Acquire),
        1,
        "the walks of the page"
    );
}

/// Each of the six names, alone, makes a row hold a name. A row of none of them holds none, also
/// with a list of a block and a client. Break: `holds_name` looks at the name of the question
/// alone.
#[test]
fn each_of_the_six_names_alone_holds_a_name() {
    let holds = |facts: QueryFacts<'_>| {
        let row = QueryRow::new(facts, Privacy::STORE_ALL);
        super::held::Held::of(&row, Privacy::STORE_ALL)
            .view(Privacy::STORE_ALL)
            .holds_name()
    };
    let none = || crate::testing::facts(NOW, 1, 0, Source::Cache);
    let each: [fn(&mut QueryFacts<'static>); 6] = [
        |facts| facts.name = Some(crate::testing::name("host.example.")),
        |facts| facts.upstream = Some(crate::testing::upstream("192.0.2.53:53")),
        |facts| facts.block_rule = Some(String::from("rule.example")),
        |facts| facts.block_name = Some(String::from("blocked.example.")),
        |facts| facts.chain = Some(String::from("[]")),
        |facts| facts.path = Some(String::from("{}")),
    ];
    for (at, set) in each.iter().enumerate() {
        let mut facts = none();
        set(&mut facts);
        assert!(holds(facts), "the name {at} alone");
    }
    let mut facts = none();
    facts.block_list = Some(String::from("ads"));
    facts.client = Some(std::net::IpAddr::from([192, 0, 2, 1]));
    assert!(!holds(facts), "a list and a client");
}

/// `row_of` at its construction, read on the row itself: the caller off with the flow on, the
/// caller on with the flow off, and the count of the offs of the names at its limit with the flow
/// on, each give no name. Both on give all six. Break: `row_of` keeps the names by the caller
/// alone.
#[test]
fn row_of_holds_the_names_only_where_the_caller_and_the_flow_let_it() {
    let run = Run::started();
    let feed = run.flow().feed();
    let row = |privacy: Privacy| feed.row_of(whole(NOW + 1, 1), privacy);
    let names = row(Privacy::STORE_ALL).names.unwrap();
    assert!(names.name.is_some() && names.upstream.is_some() && names.block_rule.is_some());
    assert!(names.block_name.is_some() && names.chain.is_some() && names.path.is_some());
    assert!(row(NAMES_OFF).names.is_none(), "the caller off");
    assert!(row(NAMES_OFF).clients.is_some());
    run.flow().set_privacy(NAMES_OFF);
    assert!(row(Privacy::STORE_ALL).names.is_none(), "the flow off");
    assert!(row(Privacy::STORE_ALL).clients.is_some());
    run.flow().set_privacy(Privacy::STORE_ALL);
    run.flow().shared().switches.set_names_offs(OFFS_LIMIT);
    assert!(run.flow().shared().switches.read().privacy.store_names);
    assert!(row(Privacy::STORE_ALL).names.is_none(), "the limit");
    assert!(row(Privacy::STORE_ALL).clients.is_some());
}

/// A row of `row_of` with the names of the flow off and the caller on, and the flow on before the
/// intake: the on adds no off, so only the row itself can refuse its names. No name is on the
/// disk. Break: `row_of` keeps the names by the caller alone.
#[test]
fn a_row_made_while_the_names_are_off_keeps_none_after_the_on() {
    let run = Run::started();
    run.flow().set_privacy(NAMES_OFF);
    let row = made(&run, NOW + 1, 1);
    run.flow().set_privacy(Privacy::STORE_ALL);
    send(&run, row);
    assert_eq!(flushed(&run, 1), [CLIENT]);
}

/// A row of `QueryRow::new`, with no stamp, sent with `record` while both switches are on from
/// start to end: the store keeps no name and no client of it. Break: the intake keeps the names of
/// a row with no stamp.
#[test]
fn a_row_with_no_stamp_keeps_no_name() {
    let run = Run::started();
    send(&run, QueryRow::new(whole(NOW + 1, 1), Privacy::STORE_ALL));
    assert_eq!(flushed(&run, 1), [BARE]);
}

/// A row of `QueryRow::new` that a test sends with `record_stamped` while the names of the flow
/// are off, and the flow on again before the intake: no name is on the disk, and the client is.
/// With the flow on, the row keeps its names. Break: `record_stamped` keeps the names whatever
/// the flow says.
#[test]
fn record_stamped_while_the_names_are_off_keeps_no_name() {
    let run = Run::started();
    run.flow().set_privacy(NAMES_OFF);
    let shared = Arc::clone(run.flow().shared());
    run.flow()
        .shared()
        .in_take
        .set(move || shared.switches.set(Privacy::STORE_ALL));
    let feed = run.flow().feed();
    feed.record_stamped(QueryRow::new(whole(NOW + 1, 1), Privacy::STORE_ALL));
    taken(&run);
    feed.record_stamped(QueryRow::new(whole(NOW + 2, 2), Privacy::STORE_ALL));
    taken(&run);
    assert_eq!(flushed(&run, 2), [CLIENT, WHOLE]);
}

/// A row that the flow of another run made, with the same counts of the offs: only the serial of
/// the flow tells them apart. The intake keeps no name of it. Break: the proof of the names checks
/// the count of the offs of the names and not the serial.
#[test]
fn a_row_of_another_flow_keeps_no_name() {
    let run = Run::started();
    let other = Run::started();
    let read = |run: &Run| run.flow().shared().switches.read();
    assert_eq!(read(&run).names_offs, read(&other).names_offs);
    send(&run, made(&other, NOW + 1, 1));
    assert_eq!(flushed(&run, 1), [BARE]);
}

/// A count of a question over TLS, and an off and an on of the names at the encode of its counts
/// frame: the frame keeps its transport, and the flush encodes it once, as a count holds no name.
/// Break: the check of a counts frame compares the counts of the offs of the names too, so the
/// frame goes back and a second pass writes it again.
#[test]
fn an_off_of_the_names_at_a_counts_frame_keeps_its_transport() {
    let run = Run::started();
    let mut facts = crate::testing::facts(NOW + 1, 28, 0, Source::Forwarded);
    facts.transport = Some(Transport::Tls);
    run.flow()
        .feed()
        .count(run.flow().feed().count_of(&facts, Privacy::STORE_ALL));
    taken(&run);
    let shared = Arc::clone(run.flow().shared());
    let frames = Arc::new(AtomicUsize::new(0));
    run.flow().shared().in_counts.every({
        let frames = Arc::clone(&frames);
        move || {
            if frames.fetch_add(1, Ordering::AcqRel) == 0 {
                let off = Arc::clone(&shared);
                shared.after_encode.set(move || off_and_on(&off, NAMES_OFF));
            }
        }
    });
    let root = run.root.path().to_path_buf();
    run.flush_until("the counts frame", |_| {
        in_the_log(&root)
            .get(&NOW)
            .is_some_and(|hour| hour.queries == 1)
    });
    run.flow().shared().in_counts.clear();
    let counters = in_the_log(&root).remove(&NOW).unwrap();
    assert_eq!(counters.transport(Transport::Tls), 1, "{counters:?}");
    assert_eq!(
        frames.load(Ordering::Acquire),
        1,
        "the encodes of the counts frame"
    );
}
