//! The room of a publication of the fold in memory: its bound counts the rows that it deletes, a
//! fold of the writer admits that bound, and a pass that does not fit shrinks to what the room left
//! takes, and waits its interval. The mount is a temporary directory with a fake of its kind and
//! figures.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use rusqlite::params;

use super::admit::{self, hook};
use super::mount::{Figures, fake};
use super::*;
use crate::QueryFacts;
use crate::fold::{
    HOURS_PER_PASS, HourFold, Marks, aggregate_within, fail_a_fold, fold_bound, pending, read_hour,
    watermark_of, write_folds,
};
use crate::testing as t;
use crate::writer::opening::in_memory;
use crate::writer::{Sink, write_batch};

const OUTER: Duration = Duration::from_secs(120);
const MIB: u64 = 1024 * 1024;
const TMPFS: u64 = 0x0102_1994;
const ID: StoreId = StoreId::from_bytes([9; 16]);

struct Roots {
    _dir: tempfile::TempDir,
    state: PathBuf,
    runtime: PathBuf,
}

fn roots() -> Roots {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let runtime = dir.path().join("run");
    std::fs::create_dir(&state).unwrap();
    std::fs::create_dir(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
    Roots {
        state: std::fs::canonicalize(state).unwrap(),
        runtime: std::fs::canonicalize(runtime).unwrap(),
        _dir: dir,
    }
}

fn retention() -> Retention {
    Retention {
        max_age: Duration::from_secs(30 * 86_400),
        max_bytes: 512 * MIB,
        stats_max_age: Duration::from_secs(30 * 86_400),
    }
}

/// A store in memory of 64 MiB, its held directory and a writer's connection, with no writer
/// thread.
fn placed(roots: &Roots) -> (fake::Given, mount::Placed, Connection) {
    let fake = fake::give(
        &roots.runtime,
        Some(TMPFS),
        Some(Figures {
            blocks: 1 << 20,
            free: 512 * MIB,
        }),
        mount::AfterMake::Nothing,
    );
    let placed = mount::settle(&Asked {
        storage: Storage::Memory,
        room: Room::new(64).unwrap(),
        id: IdFrom::Given(ID),
        retention: retention(),
        state_root: roots.state.clone(),
        runtime_root: roots.runtime.clone(),
    })
    .unwrap();
    placed.file.held().unwrap().make_file().unwrap();
    let connection = crate::open::open_committing_with(
        placed.file.path(),
        Durability::Relaxed,
        Freed::ZeroedInPlace,
        MIGRATIONS,
        &crate::open::Steps {
            prepare: &|_, _| Ok(()),
            commit: &|commit| commit(),
        },
    )
    .unwrap();
    (fake, placed, connection)
}

fn everything() -> Switches {
    let privacy = Switches::default();
    privacy.set(crate::Privacy::STORE_ALL);
    privacy
}

/// `names` rows in each of `hours` hours, each with its own name of about 200 octets.
fn rows_in_hours(connection: &Connection, privacy: &Switches, hours: i64, names: i64) {
    let start = 10 * HOUR_MS;
    for hour in 0..hours {
        let rows: Vec<QueryRow> = (0..names)
            .map(|n| {
                t::row(QueryFacts {
                    name: Some(t::name(&format!(
                        "{hour:03}-{n:05}-{}.example.",
                        "x".repeat(180)
                    ))),
                    ..t::facts(start + hour * HOUR_MS + n, 1, 0, Source::Forwarded)
                })
            })
            .collect();
        write_batch(connection, &rows, privacy, &Live::default()).unwrap();
    }
}

fn sink_of<'a>(
    connection: &'a mut Connection,
    held: &'a mount::Held,
    parts: &'a (Arc<Dropped>, Switches, Live, Stage),
) -> Sink<'a> {
    Sink {
        connection,
        dropped: &parts.0,
        privacy: &parts.1,
        live: &parts.2,
        memory: Some(held),
        stage: &parts.3,
        refused: std::cell::Cell::new(false),
        counts: std::cell::RefCell::default(),
    }
}

/// A fold of the writer that the room left cannot take, though its bound is more than one reserve,
/// is refused, and the watermark stays. Once the room is there, it publishes. Break: admit the
/// reserve in place of the bound of the folds.
#[test]
fn a_fold_of_the_writer_admits_the_bound_of_what_it_publishes() {
    let roots = roots();
    let (_fake, placed, mut connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    let privacy = everything();
    rows_in_hours(&connection, &privacy, 24, 300);
    let folds: Vec<HourFold> = pending(&connection, HOURS_PER_PASS)
        .unwrap()
        .0
        .iter()
        .map(|&hour| read_hour(&connection, hour, privacy.reading()).unwrap())
        .collect();
    let bound = fold_bound(&connection, &folds).unwrap();
    let room = held.room();
    assert!(bound > admit::reserve(room), "{bound}");
    let measure = admit::measure(held, &connection).unwrap();
    // Room for two reserves past the reserve kept, and not for the bound.
    let left = 2 * admit::reserve(room);
    assert!(bound > left);
    hook::give_taken(
        held.path(),
        room.bytes() - admit::reserve(room) - left - measure.taken,
    );
    let parts = (
        Arc::default(),
        privacy,
        Live::default(),
        Stage::new(Lifecycle::Ready),
    );
    let sink = sink_of(&mut connection, held, &parts);
    let before = watermark_of(sink.connection).unwrap();
    let refused = aggregate_within(sink.connection, &parts.1, &|c, f| {
        sink.checks().fold_room(c, f)
    });
    assert!(refused.is_err());
    assert_eq!(watermark_of(sink.connection).unwrap(), before);
    hook::untake(held.path());
    let folded = aggregate_within(sink.connection, &parts.1, &|c, f| {
        sink.checks().fold_room(c, f)
    })
    .unwrap();
    assert_eq!(folded.hours, 24);
}

/// A fold of the writer that the room refuses holds the data lower. An admitted fold whose write
/// then fails leaves the watermark and that aim as they were; a retry that commits clears the aim.
/// Break: clear the aim at the admission.
#[test]
fn the_aim_of_a_refused_fold_stays_until_a_fold_commits() {
    let roots = roots();
    let (_fake, placed, mut connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    let privacy = everything();
    rows_in_hours(&connection, &privacy, 24, 300);
    let room = held.room();
    let measure = admit::measure(held, &connection).unwrap();
    hook::give_taken(
        held.path(),
        room.bytes() - admit::reserve(room) - admit::reserve(room) - measure.taken,
    );
    let parts = (
        Arc::default(),
        privacy,
        Live::default(),
        Stage::new(Lifecycle::Ready),
    );
    let sink = sink_of(&mut connection, held, &parts);
    admit::writer::clear_data_aim();
    let before = watermark_of(sink.connection).unwrap();
    assert!(
        aggregate_within(sink.connection, &parts.1, &|c, f| sink
            .checks()
            .fold_room(c, f))
        .is_err()
    );
    let aim = admit::writer::data_aim();
    assert!(aim.is_some(), "a refused fold set no aim");
    hook::untake(held.path());
    fail_a_fold::arm();
    assert!(
        aggregate_within(sink.connection, &parts.1, &|c, f| sink
            .checks()
            .fold_room(c, f))
        .is_err()
    );
    assert_eq!(watermark_of(sink.connection).unwrap(), before);
    assert_eq!(
        admit::writer::data_aim(),
        aim,
        "a fold that did not commit cleared the aim"
    );
    let folded = aggregate_within(sink.connection, &parts.1, &|c, f| {
        sink.checks().fold_room(c, f)
    })
    .unwrap();
    assert_eq!(folded.hours, 24);
    assert_eq!(admit::writer::data_aim(), None);
}

/// The statistics keep up at every room, driven on one thread so that no scheduler decides it: at
/// the least room, 16 MiB, with the data near its bound of 12 MiB, the publication of a busy hour
/// of 1,500 names needs more room than the store has left. Each turn does what a pass of the writer
/// does, in its order: 256 rows, the prune, and the publication of the fold. A refused publication
/// holds the data lower by what it lacks, the prune frees it, and the next publication fits. The
/// turns are the same at each run: the rows of one fixed hour, no reader, no timer. A row of version
/// 20 takes no entry of an index by name, so 200 turns bring the data to its bound. Under that load
/// the last 40 of 200 turns hold no two refusals in a row and at least 15 publications that wrote
/// hours, no row is lost, written down or waiting, and the prune keeps nine tenths of the most
/// rows. Break: no aim for a refused fold.
///
/// The measure counts the blocks of the files on the file system of the test, and a file there can
/// take one block more at any turn, as ext4 does for the tree of the extents of a file. With no
/// slack in the aim, a publication after a refusal fitted by less than a page, and such a block
/// refused it again: the test failed by the state of the disk. So one block more comes after the
/// first refusal of the last 40 turns, and the next publication still fits. Break: no slack in the
/// aim.
#[test]
fn a_busy_hour_at_the_bound_of_the_least_room_publishes() {
    let roots = roots();
    let _fake = fake::give(
        &roots.runtime,
        Some(TMPFS),
        Some(Figures {
            blocks: 1 << 20,
            free: 512 * MIB,
        }),
        mount::AfterMake::Nothing,
    );
    let room = Room::new(16).unwrap();
    let placed = mount::settle(&Asked {
        storage: Storage::Memory,
        room,
        id: IdFrom::Given(ID),
        retention: retention(),
        state_root: roots.state.clone(),
        runtime_root: roots.runtime.clone(),
    })
    .unwrap();
    let held = placed.file.held().unwrap();
    held.make_file().unwrap();
    let path = placed.file.path().to_path_buf();
    let mut connection = crate::open::open_committing_with(
        &path,
        Durability::Relaxed,
        Freed::ZeroedInPlace,
        MIGRATIONS,
        &crate::open::Steps {
            prepare: &|_, _| Ok(()),
            commit: &|commit| commit(),
        },
    )
    .unwrap();
    in_memory(&mut connection, &path, room, None).unwrap();
    admit::steps::hold(placed.file.held_shared());
    admit::writer::clear_data_aim();
    let limits = Limits::new(retention());
    limits.set(retention());
    limits.bound(room);
    let mut pruning = prune::Pruning::new().holding(placed.file.clone());
    let parts = (
        Arc::default(),
        everything(),
        Live::default(),
        Stage::new(Lifecycle::Ready),
    );
    let sink = sink_of(&mut connection, held, &parts);
    // One hour two hours back, so every row of the 200 turns lies in it, and the prune by age
    // takes none.
    let hour = (now_millis() / HOUR_MS - 2) * HOUR_MS;
    let mut block_more = true;
    let (mut refused, mut published, mut most) = (0, 0, 0);
    let (mut run, mut longest) = (0, 0);
    for turn in 0..200 {
        let mut rows: Vec<QueryRow> = (0..256)
            .map(|n| {
                t::row(QueryFacts {
                    name: Some(t::name(&format!(
                        "{:04}{}.example.",
                        (turn * 256 + n) % 1_500,
                        "n".repeat(190)
                    ))),
                    ..t::facts(
                        hour + i64::from(turn) * 256 + i64::from(n),
                        1,
                        0,
                        Source::Forwarded,
                    )
                })
            })
            .collect();
        sink.write(&mut rows);
        if sink.may_give_room_back(&path) {
            pruning.run_beside(sink.connection, &limits, &path, None);
        }
        let folded = aggregate_within(sink.connection, &parts.1, &|c, f| {
            sink.checks().fold_room(c, f)
        });
        sink.end_pass();
        let kept: i64 = sink
            .connection
            .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
            .unwrap();
        most = most.max(kept);
        if turn >= 160 {
            match folded {
                Ok(folded) if folded.hours > 0 => {
                    published += 1;
                    run = 0;
                }
                Ok(_) => run = 0,
                Err(_) => {
                    if std::mem::take(&mut block_more) {
                        // A file of the store takes one block more of the file system after the
                        // aim of the refusal, and keeps it.
                        hook::give_taken(held.path(), 4096);
                    }
                    refused += 1;
                    run += 1;
                    longest = longest.max(run);
                }
            }
        }
        let taken = admit::measure(held, sink.connection).unwrap().taken;
        assert!(taken <= room.bytes(), "turn {turn}: {taken}");
    }
    admit::steps::hold(None);
    hook::untake(held.path());
    assert!(!block_more, "no refusal took the block more");
    assert!(
        refused > 0,
        "no publication was refused, so the room was never short"
    );
    assert!(
        published >= 15,
        "{published} of the last 40 turns published"
    );
    assert!(longest <= 1, "{longest} turns in a row were refused");
    // The record of drops is the writer loop's: here every lost row stays counted in the sink.
    assert_eq!(parts.0.total(), 0, "rows were lost for want of room");
    let kept: i64 = connection
        .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    assert!(kept * 10 >= most * 9, "{kept} rows of {most}");
}

/// The growth of the log and the pending growth of the main file that `write` leaves, with no
/// checkpoint after its commit, which would fold the log in and hide its peak.
fn growth_of(connection: &Connection, path: &Path, write: impl FnOnce()) -> u64 {
    checkpoint(connection);
    connection
        .execute_batch("PRAGMA wal_autocheckpoint = 0")
        .unwrap();
    let size = |path: &Path| std::fs::metadata(path).map_or(0, |metadata| metadata.len());
    let mut wal = path.as_os_str().to_os_string();
    wal.push("-wal");
    let wal = PathBuf::from(wal);
    let main = size(path);
    write();
    let logical = pragma_number(connection, "page_count") * 4096;
    size(&wal).saturating_sub(32) + logical.saturating_sub(size(path).max(main))
}

/// A publication that replaces large old lists with small ones, or with none, writes the deletes of
/// the old ones, and its bound counts them. Break: count the new rows alone.
#[test]
fn the_bound_of_a_publication_counts_the_lists_that_it_deletes() {
    let roots = roots();
    let (_fake, placed, connection) = placed(&roots);
    let privacy = everything();
    let hour = 40 * HOUR_MS;
    for case in ["small", "empty"] {
        connection
            .execute_batch("DELETE FROM stats_domains; DELETE FROM stats_blocked;")
            .unwrap();
        let mut insert = connection
            .prepare(
                "INSERT INTO stats_domains (hour, name, queries, blocked) VALUES (?1, ?2, 1, 0)",
            )
            .unwrap();
        for n in 0..1_000 {
            insert
                .execute(params![hour, format!("{n:05}{}", "d".repeat(1000))])
                .unwrap();
        }
        drop(insert);
        let fold = match case {
            "small" => {
                write_batch(
                    &connection,
                    &[t::row(QueryFacts {
                        name: Some(t::name("one.example.")),
                        ..t::facts(hour + 5, 1, 0, Source::Forwarded)
                    })],
                    &privacy,
                    &Live::default(),
                )
                .unwrap();
                read_hour(&connection, hour, privacy.reading()).unwrap()
            }
            _ => HourFold::Empty { hour },
        };
        let folds = [fold];
        let bound = fold_bound(&connection, &folds).unwrap();
        let grown = growth_of(&connection, placed.file.path(), || {
            connection.execute_batch("BEGIN").unwrap();
            write_folds(&connection, &folds, Marks::default()).unwrap();
            connection.execute_batch("COMMIT").unwrap();
        });
        assert!(grown <= bound, "{case}: grew {grown}, past {bound}");
        let mut alone = admit::Cells::default();
        folds[0].cells(&mut alone);
        assert!(
            bound > admit::publication_bound(alone, admit::Cells::default()),
            "{case}: the bound counts the old lists"
        );
    }
}

/// A publication of the longest names, each escaped to 1,004 octets of text, into trees that hold
/// nothing yet. Each key spills a page of overflow in the index of its list, and a parent holds a
/// copy of a key, overflow and all, for each leaf. The growth stays within the bound. Break: count
/// a key as its octets over half a page, as before.
#[test]
fn a_publication_of_the_longest_names_into_new_trees_stays_within_its_bound() {
    let roots = roots();
    let (_fake, placed, connection) = placed(&roots);
    let privacy = everything();
    let hour = 50 * HOUR_MS;
    // Labels of 63, 63, 63 and 61 octets, each written as an escape: a name of 255 octets on the
    // wire is 1,004 of text.
    let rows: Vec<QueryRow> = (0..1_001)
        .flat_map(|n| {
            let name = t::longest_name(u32::try_from(n).unwrap());
            assert_eq!(name.to_string().len(), 1_004);
            [Source::Forwarded, Source::Blocked].map(|source| {
                t::row(QueryFacts {
                    name: Some(name.clone()),
                    ..t::facts(hour + n, 1, 0, source)
                })
            })
        })
        .collect();
    write_batch(&connection, &rows, &privacy, &Live::default()).unwrap();
    let folds = [read_hour(&connection, hour, privacy.reading()).unwrap()];
    let bound = fold_bound(&connection, &folds).unwrap();
    let grown = growth_of(&connection, placed.file.path(), || {
        connection.execute_batch("BEGIN").unwrap();
        write_folds(&connection, &folds, Marks::default()).unwrap();
        connection.execute_batch("COMMIT").unwrap();
    });
    assert!(grown > 8 * MIB, "the names took only {grown} octets");
    assert!(grown <= bound, "grew {grown}, past {bound}");
}

/// At the least room left: 24 hours wait, and the room left takes about three hours at a time. A
/// refused pass cuts its hours to what the room left takes and waits its interval rather than
/// reading again at once, and the fold reaches the newest row within a bound of turns. Break: halve
/// only past a quarter of the room, and read again at once.
#[test]
fn a_fold_that_does_not_fit_shrinks_to_the_room_left_and_goes_on() {
    let roots = roots();
    let (_fake, placed, connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    let privacy = everything();
    rows_in_hours(&connection, &privacy, 24, 300);
    let (hours, newest, _) = pending(&connection, HOURS_PER_PASS).unwrap();
    assert_eq!(hours.len(), 24);
    let one = fold_bound(
        &connection,
        &[read_hour(&connection, hours[0], privacy.reading()).unwrap()],
    )
    .unwrap();
    let room = held.room();
    let keep_left = |connection: &Connection| {
        hook::untake(held.path());
        let real = admit::measure(held, connection).unwrap().taken;
        hook::give_taken(
            held.path(),
            room.bytes()
                .saturating_sub(admit::reserve(room))
                .saturating_sub(3 * one)
                .saturating_sub(real),
        );
    };
    let mut folding = folding::Folding::of(placed.file.clone(), Arc::new(Limits::new(retention())));
    let mut refused = false;
    let began = Instant::now();
    let mut turns = 0;
    while watermark_of(&connection).unwrap() < newest.rows {
        assert!(
            began.elapsed() < OUTER && turns < 10_000,
            "the fold did not reach the newest row"
        );
        keep_left(&connection);
        folding.turn(&connection, &privacy);
        turns += 1;
        if folding.hours_per_pass() < HOURS_PER_PASS && !refused {
            refused = true;
            assert!(!folding.is_due(), "a refused pass read again at once");
        }
        if !folding.is_due() {
            folding.make_due();
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    hook::untake(held.path());
    assert!(refused, "no pass was refused");
}
