//! The form of version 20: each address as its bytes, and two indexes fewer. The copy from version
//! 19, its crash points, its stop, its room, an older build, and what each part costs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;

use rusqlite::params;
use rusqlite::types::Value;

use super::gate::{self, Gate, Point};
use super::*;

/// An outer limit that only a hung test meets.
const OUTER: Duration = Duration::from_secs(60);

/// The version that the copy makes.
const FORM: u32 = 20;

/// The newest version, which an open migrates every file to.
const NEWEST: u32 = MIGRATIONS[MIGRATIONS.len() - 1].version;

/// Bounds that keep every row: the rows of these tests are from 1970, which the prune by age of a
/// writer would take.
const KEEP_ALL: Retention = Retention {
    max_age: Duration::from_secs(100 * 365 * 24 * 60 * 60),
    max_bytes: u64::MAX,
    stats_max_age: Duration::from_secs(100 * 365 * 24 * 60 * 60),
};

/// Migrate the file under `state_root` as the open of the store does, with its prepare and the
/// functions of the copy, and no writer, which can fold or prune beside the test.
fn migrated(state_root: &Path) -> Connection {
    let path = state_root.join(FILE);
    crate::open::open_committing_with(
        &path,
        Durability::Relaxed,
        Freed::ZeroedInPlace,
        MIGRATIONS,
        &Steps {
            prepare: &|connection, version| room::prepare(connection, &path, version, &|| false),
            commit: &|commit| commit(),
        },
    )
    .unwrap()
}

/// The columns of `queries` at version 19 and at 20, past `id`, `client` and `via`, which the
/// copy keeps as they are.
const KEPT: &str = "at, name, qtype, rcode, answers, elapsed_us, source, upstream, dnssec, \
                    block_group, block_list, block_rule, block_name, chain, policy, client_name, \
                    block_origin, extended_errors, kind, client_group, path, transport, \
                    authoritative";

/// A file at version 19 under `state_root`.
fn at_nineteen(state_root: &Path) -> Connection {
    crate::open::open(
        &state_root.join(FILE),
        Durability::Relaxed,
        &MIGRATIONS[..19],
    )
    .unwrap()
}

/// The addresses of the rows of `rows_of_every_shape`, as a build of version 19 wrote them.
const CLIENTS: [Option<&str>; 7] = [
    Some("192.0.2.7"),
    Some("2001:db8::1"),
    Some("::ffff:192.0.2.9"),
    Some("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    // A text that is no address, which a read gives as none.
    Some("not an address"),
    None,
    Some("0.0.0.0"),
];

/// Rows of every shape at version 19: both families of address, a mapped one, a text that is no
/// address, none, every column that can be NULL as NULL and as a value, both kinds. Their ids
/// leave gaps, and the sequence is past the largest, as after a prune of the newest rows. The
/// watermark of the folds is inside them.
fn rows_of_every_shape(connection: &Connection) {
    connection.execute_batch("BEGIN").unwrap();
    for (i, client) in CLIENTS.iter().enumerate() {
        let id = i64::try_from(i).unwrap() * 3 + 1;
        let via = CLIENTS[(i + 2) % CLIENTS.len()];
        let full = i % 2 == 0;
        connection
            .execute(
                "INSERT INTO queries
                     (id, at, client, name, qtype, rcode, answers, elapsed_us, source, upstream,
                      dnssec, block_group, block_list, block_rule, block_name, chain, policy,
                      client_name, block_origin, extended_errors, via, kind, client_group, path,
                      transport, authoritative)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, 1, ?6, 'blocked', ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                         'applied', ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
                params![
                    id,
                    HOUR_MS + id,
                    client,
                    full.then(|| format!("host-{id}.example.")),
                    1 + id,
                    100 + id,
                    full.then_some("192.0.2.53:53"),
                    full.then_some("secure"),
                    full.then_some("kids"),
                    full.then_some("ads"),
                    full.then_some("ads.example."),
                    full.then_some("cdn.ads.example."),
                    full.then_some(r#"["a.example."]"#),
                    full.then_some("laptop"),
                    full.then_some("source"),
                    full.then_some("15,16"),
                    via,
                    if i == 3 { "update" } else { "query" },
                    full.then_some("kids"),
                    full.then_some("[]"),
                    full.then_some("udp"),
                    full.then_some(1),
                ],
            )
            .unwrap();
    }
    connection
        .execute_batch(
            "UPDATE sqlite_sequence SET seq = 500 WHERE name = 'queries';
             INSERT OR REPLACE INTO stats_watermark (id, folded_rowid) VALUES (1, 7);
             INSERT INTO stats_clients (hour, client, queries, blocked)
                 VALUES (0, '192.0.2.7', 3, 1);
             INSERT INTO drops (first_at, last_at, lost) VALUES (10, 20, 5);
             COMMIT;",
        )
        .unwrap();
}

/// What the copy must keep: each row by its id, with every kept column as SQLite holds it, and
/// its two addresses as `IpAddr`. Version 19 holds the text, and 20 the bytes.
type Kept = Vec<(i64, Vec<Value>, Option<IpAddr>, Option<IpAddr>)>;

fn kept(connection: &Connection) -> Kept {
    let version: u32 = connection
        .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
            row.get(0)
        })
        .unwrap();
    let columns = KEPT.split(", ").count();
    let mut statement = connection
        .prepare(&format!(
            "SELECT id, client, via, {KEPT} FROM queries ORDER BY id"
        ))
        .unwrap();
    statement
        .query_map([], |row| {
            let address = |index: usize| -> rusqlite::Result<Option<IpAddr>> {
                Ok(match version {
                    version if version >= FORM => address::read(row.get_ref(index)?),
                    _ => row
                        .get::<_, Option<String>>(index)?
                        .and_then(|text| text.parse().ok()),
                })
            };
            let values = (3..3 + columns)
                .map(|index| row.get::<_, Value>(index))
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok((row.get(0)?, values, address(1)?, address(2)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// What the copy keeps beside the rows: the sequence, the watermark, the lists and the drops.
/// The sequence, the watermark, the lists of clients and the drops.
type Beside = (i64, i64, Vec<(i64, String, i64)>, Vec<(i64, i64, i64)>);

fn beside(connection: &Connection) -> Beside {
    let seq = connection
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'queries'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let watermark = connection
        .query_row(
            "SELECT folded_rowid FROM stats_watermark WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let lists = connection
        .prepare("SELECT hour, client, queries FROM stats_clients ORDER BY hour, client")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let drops = connection
        .prepare("SELECT first_at, last_at, lost FROM drops ORDER BY first_at")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    (seq, watermark, lists, drops)
}

/// The indexes of `queries`, by name.
fn indexes(connection: &Connection) -> Vec<String> {
    connection
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'queries'
             ORDER BY name",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn raw(state_root: &Path) -> Connection {
    Connection::open(state_root.join(FILE)).unwrap()
}

fn integrity(connection: &Connection) -> String {
    connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap()
}

/// A store at version 19 opens, migrates to 20 and reads the same rows: every kept column of each
/// row as it was, each address as the `IpAddr` of its text, a text that is no address as none, and
/// the sequence, the watermark, the lists and the drops as they were. The reader gives the rows
/// with their addresses. Breaks: copy `via` as NULL, or leave the sequence to the rename, and a
/// value differs.
#[test]
fn a_log_at_19_migrates_and_reads_the_same_rows() {
    let dir = tempfile::tempdir().unwrap();
    let before = {
        let connection = at_nineteen(dir.path());
        rows_of_every_shape(&connection);
        (kept(&connection), beside(&connection))
    };
    assert_eq!(before.0.len(), CLIENTS.len());
    assert_eq!(before.1.0, 500);

    drop(migrated(dir.path()));
    assert_eq!(gate::version(dir.path()).unwrap(), NEWEST);
    let connection = raw(dir.path());
    assert_eq!((kept(&connection), beside(&connection)), before);
    assert_eq!(
        indexes(&connection),
        ["queries_by_duration", "queries_by_time"]
    );
    let types: Vec<(String, String)> = connection
        .prepare(
            "SELECT name, type FROM pragma_table_info('queries') WHERE name IN ('client', 'via')",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        types,
        [
            (String::from("client"), String::from("BLOB")),
            (String::from("via"), String::from("BLOB"))
        ]
    );
    assert_eq!(integrity(&connection), "ok");

    let telemetry = TelemetryStore::open(dir.path(), KEEP_ALL).unwrap();
    let read = telemetry
        .store
        .reader()
        .unwrap()
        .between(0, i64::MAX, None, 100)
        .unwrap()
        .rows;
    let mut addresses: Vec<(i64, Option<IpAddr>, Option<IpAddr>)> = read
        .iter()
        .map(|row| (row.at - HOUR_MS, row.client, row.via))
        .collect();
    addresses.sort_unstable_by_key(|(id, ..)| *id);
    let expected: Vec<_> = before
        .0
        .iter()
        .map(|(id, _, client, via)| (*id, *client, *via))
        .collect();
    assert_eq!(addresses, expected);
    assert_eq!(
        expected[2].1,
        Some("::ffff:192.0.2.9".parse::<IpAddr>().unwrap()),
        "a mapped address stays IPv6"
    );
    assert_eq!(expected[4].1, None, "a text that is no address");

    // A new row takes an id past the sequence that the copy kept.
    telemetry
        .log
        .record(crate::testing::row(crate::testing::facts(
            5 * HOUR_MS,
            1,
            0,
            Source::Forwarded,
        )));
    let began = Instant::now();
    while connection
        .query_row("SELECT MAX(id) FROM queries", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
        < 501
        && began.elapsed() < OUTER
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        connection
            .query_row("SELECT MAX(id) FROM queries", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        501
    );
}

/// The open of a fixture with no prepare of its own migrates too: every open registers the
/// functions of the copy before its steps, a direct `open_committing_with` as well. Break:
/// register them in `room::prepare` alone, and this open fails on `packed_address`.
#[test]
fn every_open_registers_the_functions_of_the_copy() {
    let dir = tempfile::tempdir().unwrap();
    rows_of_every_shape(&at_nineteen(dir.path()));
    let connection = crate::open::open_committing_with(
        &dir.path().join(FILE),
        Durability::Relaxed,
        Freed::ZeroedInPlace,
        MIGRATIONS,
        &Steps {
            prepare: &|_, _| Ok(()),
            commit: &|commit| commit(),
        },
    )
    .unwrap();
    assert_eq!(gate::version(dir.path()).unwrap(), NEWEST);
    assert_eq!(kept(&connection).len(), CLIENTS.len());
}

/// The test binary runs itself as this child, which starts the log under the state root of the
/// gate across processes, as the server does. Ignored, so it runs only when a parent asks for it.
#[test]
#[cfg(debug_assertions)]
#[ignore = "the child of the crash tests of the copy of version 20"]
fn child_opens_the_log_of_20() {
    if let Some(root) = std::env::var_os(gate::ROOT) {
        let telemetry = TelemetryStore::start(Path::new(&root), KEEP_ALL);
        telemetry.store.stage.wait_while_opening(gate::LONGEST);
    }
}

/// Kill a child that opens the log under `state_root` while it waits at the gate `label`.
#[cfg(debug_assertions)]
fn killed_at(state_root: &Path, label: &str) {
    let place = tempfile::tempdir().unwrap();
    let file = place.path().join("gate");
    std::fs::write(&file, "").unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "form_tests::child_opens_the_log_of_20",
            "--ignored",
            "--test-threads=1",
        ])
        .env(gate::VARIABLE, format!("{label}:{}", file.display()))
        .env(gate::ROOT, state_root)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let marker = gate::reached_marker(&file);
    let began = Instant::now();
    while !marker.exists() && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(10));
    }
    let reached = marker.exists();
    let running = child.try_wait().unwrap().is_none();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(reached, "{label}: the child never reached the gate");
    assert!(running, "{label}: the child ended at the gate");
}

/// A process killed after each statement of the copy leaves the file at version 19, whole, with
/// its rows, its four indexes, its sequence and no `queries_new`, and a retry migrates to 20 with
/// the same rows. One killed after the `COMMIT` leaves version 20. Break: commit the copy before
/// the drop (a step of its own), and the kill after the drop finds a file of neither form.
#[test]
#[cfg(debug_assertions)]
fn a_crash_at_each_statement_of_the_copy_leaves_a_file_that_opens() {
    for label in [
        "copy-copied",
        "copy-dropped",
        "copy-renamed",
        "copy-indexed",
        "copy-sequenced",
        "in-step",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let before = {
            let connection = at_nineteen(dir.path());
            rows_of_every_shape(&connection);
            (kept(&connection), beside(&connection))
        };
        killed_at(dir.path(), label);

        assert_eq!(gate::version(dir.path()).unwrap(), 19, "{label}");
        let connection = raw(dir.path());
        assert_eq!(integrity(&connection), "ok", "{label}");
        assert_eq!((kept(&connection), beside(&connection)), before, "{label}");
        assert_eq!(indexes(&connection).len(), 4, "{label}");
        let copy: bool = connection
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'queries_new')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!copy, "{label}");
        drop(connection);

        drop(migrated(dir.path()));
        assert_eq!(gate::version(dir.path()).unwrap(), NEWEST, "{label}");
        let connection = raw(dir.path());
        assert_eq!((kept(&connection), beside(&connection)), before, "{label}");
    }

    let dir = tempfile::tempdir().unwrap();
    let before = {
        let connection = at_nineteen(dir.path());
        rows_of_every_shape(&connection);
        kept(&connection)
    };
    killed_at(dir.path(), "before-ready");
    assert_eq!(gate::version(dir.path()).unwrap(), NEWEST);
    let connection = raw(dir.path());
    assert_eq!(integrity(&connection), "ok");
    assert_eq!(kept(&connection), before);
}

/// A stop that gives up while the copy waits after its rows leaves version 19 with its rows, and a
/// later start migrates. Break: commit the step without `commit_unless_given_up`.
#[test]
fn a_stop_during_the_copy_leaves_version_19() {
    let dir = tempfile::tempdir().unwrap();
    let before = {
        let connection = at_nineteen(dir.path());
        rows_of_every_shape(&connection);
        kept(&connection)
    };
    let gate = Gate::hold(dir.path(), Point::CopyCopied).unwrap();
    let Telemetry {
        store, mut writer, ..
    } = TelemetryStore::start(dir.path(), KEEP_ALL);
    assert!(gate.reached(OUTER));
    writer.stop_within(Duration::from_millis(300));
    gate.release();
    assert_eq!(store.stage.wait_while_opening(OUTER), Lifecycle::Failed);
    drop(writer);
    let began = Instant::now();
    while Arc::strong_count(&store.stage) > 1 && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 19);
    assert_eq!(kept(&raw(dir.path())), before);

    let later = TelemetryStore::start(dir.path(), KEEP_ALL);
    assert_eq!(
        later.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    assert_eq!(gate::version(dir.path()).unwrap(), NEWEST);
    assert_eq!(kept(&raw(dir.path())), before);
}

/// Rows of 19 with `count` rows and a text of an address each.
fn at_nineteen_with_rows(state_root: &Path, count: i64) {
    let connection = at_nineteen(state_root);
    connection.execute_batch("BEGIN").unwrap();
    for id in 1..=count {
        connection
            .execute(
                "INSERT INTO queries (id, at, client, name, qtype, rcode, answers, elapsed_us, source)
                 VALUES (?1, ?2, ?3, ?4, 1, 0, 1, ?5, 'forwarded')",
                params![
                    id,
                    3_600 + id,
                    format!("2001:db8::{:x}", id % 5000),
                    format!("host-{id:06}.example."),
                    id % 997
                ],
            )
            .unwrap();
    }
    connection.execute_batch("COMMIT").unwrap();
}

/// Less free space than the copy needs refuses it before any write: the log is off, and the file
/// stays at 19 with its rows. Break: no branch for 20 in `room::prepare`, and the copy runs.
#[test]
fn short_room_leaves_the_log_at_19() {
    let dir = tempfile::tempdir().unwrap();
    at_nineteen_with_rows(dir.path(), 2_000);
    let _room = gate::Room::report(dir.path(), gate::Reported::Free(1024 * 1024)).unwrap();
    let refused = TelemetryStore::open(dir.path(), Retention::default()).err();
    assert!(
        matches!(refused, Some(StoreError::NoRoom { .. })),
        "{refused:?}"
    );
    assert_eq!(gate::version(dir.path()).unwrap(), 19);
    let rows: i64 = raw(dir.path())
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 2_000);
}

/// An index on `queries` that no build makes refuses the copy, and the refusal names it. Break:
/// give `dependents` the indexes of 20 rather than those of 19, and the copy drops it unsaid.
#[test]
fn an_index_of_a_hand_edit_stops_the_copy() {
    let dir = tempfile::tempdir().unwrap();
    {
        let connection = at_nineteen(dir.path());
        rows_of_every_shape(&connection);
        connection
            .execute_batch("CREATE INDEX by_hand ON queries (qtype)")
            .unwrap();
    }
    let refused = TelemetryStore::open(dir.path(), Retention::default()).err();
    match refused {
        Some(StoreError::MigrationFailed {
            version, problem, ..
        }) => {
            assert_eq!(version, FORM);
            assert!(problem.contains("by_hand"), "{problem}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 19);
}

/// A build that knows 19 refuses a file of 20 or later, here at the newest version, and names both
/// versions, and its schema, its rows and its version do not change. The open sets its pragmas
/// before it reads the version, so the header of the file can change. Break: none in this crate; it holds the rule of `sqlite-base` for this
/// store.
#[test]
fn an_older_build_refuses_the_file_of_20() {
    let dir = tempfile::tempdir().unwrap();
    rows_of_every_shape(&at_nineteen(dir.path()));
    drop(migrated(dir.path()));
    let file = dir.path().join(FILE);
    let state = || {
        let connection = raw(dir.path());
        let schema: Vec<String> = connection
            .prepare("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        (schema, kept(&connection))
    };
    let before = state();
    let refused = crate::open::open(&file, Durability::Relaxed, &MIGRATIONS[..19]).err();
    assert!(
        matches!(
            refused,
            Some(StoreError::SchemaFromTheFuture {
                found: NEWEST,
                known: 19,
                ..
            })
        ),
        "{refused:?}"
    );
    assert_eq!(state(), before);
    assert_eq!(gate::version(dir.path()).unwrap(), NEWEST);
}

/// The busiest clients of a migrated hour are the texts of their addresses, as before the copy,
/// and a filter by client finds the rows of its bytes. Breaks: write the bytes into
/// `stats_clients`, or bind the text of a client, and the lists or the filter differ.
#[test]
fn the_lists_and_the_filters_of_a_migrated_log_name_the_same_clients() {
    let dir = tempfile::tempdir().unwrap();
    {
        let connection = at_nineteen(dir.path());
        connection.execute_batch("BEGIN").unwrap();
        for (id, client) in [
            (1, "2001:db8::1"),
            (2, "2001:db8::1"),
            (3, "192.0.2.7"),
            (4, "2001:db8::1"),
            (5, "192.0.2.7"),
            (6, "::ffff:192.0.2.9"),
        ] {
            connection
                .execute(
                    "INSERT INTO queries (id, at, client, qtype, rcode, answers, elapsed_us, source)
                     VALUES (?1, ?2, ?3, 1, 0, 1, 10, 'forwarded')",
                    params![id, id, client],
                )
                .unwrap();
        }
        connection.execute_batch("COMMIT").unwrap();
    }
    let telemetry = TelemetryStore::open(dir.path(), KEEP_ALL).unwrap();
    let reader = telemetry.store.reader().unwrap();
    let both = crate::Privacy::STORE_ALL;
    let listed: Vec<(String, u64)> = top_of(&reader.connection, 0, Top::Clients, both)
        .unwrap()
        .into_iter()
        .map(|ranked| (ranked.key, ranked.queries))
        .collect();
    assert_eq!(
        listed,
        [
            (String::from("2001:db8::1"), 3),
            (String::from("192.0.2.7"), 2),
            (String::from("::ffff:192.0.2.9"), 1),
        ]
    );
    let client: IpAddr = "192.0.2.7".parse().unwrap();
    let page = reader
        .filtered(
            0,
            i64::MAX,
            &Filter {
                client: Some(client),
                ..Filter::default()
            },
            Cursor::Newest,
            10,
        )
        .unwrap();
    let ids: Vec<i64> = page.rows.iter().map(|logged| logged.id).collect();
    assert_eq!(ids, [5, 3]);
    let between = reader.between(0, i64::MAX, Some(client), 10).unwrap().rows;
    assert_eq!(between.len(), 2);
}

/// The read of one client checks the newest `MAX_EXAMINED` rows of its range at most: a row of the
/// client below them is not in the answer, and a range that holds it finds it. Break: drop the
/// bound of the inner read, and the first answer holds the old row.
#[test]
fn a_read_of_one_client_checks_a_bounded_number_of_rows() {
    let dir = tempfile::tempdir().unwrap();
    drop(migrated(dir.path()));
    let connection = raw(dir.path());
    let rare: IpAddr = "192.0.2.1".parse().unwrap();
    let busy: IpAddr = "192.0.2.2".parse().unwrap();
    connection.execute_batch("BEGIN").unwrap();
    let mut insert = connection
        .prepare(
            "INSERT INTO queries (at, client, qtype, rcode, answers, elapsed_us, source)
             VALUES (?1, ?2, 1, 0, 1, 10, 'forwarded')",
        )
        .unwrap();
    insert
        .execute(params![1, address::Packed::of(rare)])
        .unwrap();
    for at in 2..2 + i64::try_from(MAX_EXAMINED).unwrap() {
        insert
            .execute(params![at, address::Packed::of(busy)])
            .unwrap();
    }
    drop(insert);
    connection.execute_batch("COMMIT").unwrap();
    drop(connection);

    let telemetry = TelemetryStore::open(dir.path(), KEEP_ALL).unwrap();
    let reader = telemetry.store.reader().unwrap();
    assert!(
        reader
            .between(0, i64::MAX, Some(rare), 10)
            .unwrap()
            .rows
            .is_empty()
    );
    assert_eq!(reader.between(0, 1, Some(rare), 10).unwrap().rows.len(), 1);
    assert_eq!(
        reader
            .between(0, i64::MAX, Some(busy), 10)
            .unwrap()
            .rows
            .len(),
        10
    );
}

/// The frames that one transaction writes to the log, counted from the size of the log, which a
/// truncating checkpoint empties before it.
fn frames_of(connection: &Connection, path: &Path, work: &dyn Fn(&Connection)) -> u64 {
    connection
        .execute_batch("PRAGMA wal_autocheckpoint = 0; PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    connection.execute_batch("BEGIN").unwrap();
    work(connection);
    connection.execute_batch("COMMIT").unwrap();
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    let bytes = std::fs::metadata(&wal).map_or(0, |found| found.len());
    bytes.saturating_sub(32) / (4096 + 24)
}

/// One batch of 2,048 rows of many clients and names, and one delete of the 1,000 oldest, as the
/// writer and the prune write them: the frames of both.
fn frames_of_a_round(path: &Path, seed: i64) -> u64 {
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch("PRAGMA journal_mode = WAL; PRAGMA secure_delete = FAST;")
        .unwrap();
    let batch = |connection: &Connection| {
        let mut insert = connection
            .prepare(
                "INSERT INTO queries (at, client, name, qtype, rcode, answers, elapsed_us, source)
                 VALUES (?1, ?2, ?3, 1, 0, 1, ?4, 'forwarded')",
            )
            .unwrap();
        for i in 0..2048 {
            let n = (seed + i) * 7919 % 9973;
            let client = IpAddr::from([10, 0, (n % 250) as u8, (n % 241) as u8]);
            insert
                .execute(params![
                    1_000_000 + seed + i,
                    address::Packed::of(client),
                    format!("h{}.site{}.example.", n % 4001, n % 3001),
                    n * 37 % 50_000
                ])
                .unwrap();
        }
    };
    let delete = |connection: &Connection| {
        connection
            .execute(
                "DELETE FROM queries WHERE id IN (SELECT id FROM queries ORDER BY at LIMIT 1000)",
                [],
            )
            .unwrap();
    };
    frames_of(&connection, path, &batch) + frames_of(&connection, path, &delete)
}

/// Each of the two indexes that the copy drops costs pages of its own on each write, apart from
/// the bytes of the addresses: the same migrated file, with the same packed rows, writes more
/// frames with either index made again by hand. `IF NOT EXISTS`, so a copy that kept an index
/// makes the two files the same, and the test fails. Break: keep `queries_by_client` or
/// `queries_by_name` in the copy.
#[test]
fn each_dropped_index_cost_pages_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    {
        let connection = at_nineteen(dir.path());
        connection.execute_batch("BEGIN").unwrap();
        for id in 1..=20_000_i64 {
            let n = id * 7919 % 9973;
            connection
                .execute(
                    "INSERT INTO queries (id, at, client, name, qtype, rcode, answers, elapsed_us,
                                          source)
                     VALUES (?1, ?2, ?3, ?4, 1, 0, 1, ?5, 'forwarded')",
                    params![
                        id,
                        id,
                        format!("10.0.{}.{}", n % 250, n % 241),
                        format!("h{}.site{}.example.", n % 4001, n % 3001),
                        n * 37 % 50_000
                    ],
                )
                .unwrap();
        }
        connection.execute_batch("COMMIT").unwrap();
    }
    drop(migrated(dir.path()));
    let migrated = dir.path().join(FILE);
    let copy = |name: &str, index: Option<&str>| {
        let path = dir.path().join(name);
        let source = Connection::open(&migrated).unwrap();
        source
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        drop(source);
        std::fs::copy(&migrated, &path).unwrap();
        if let Some(index) = index {
            Connection::open(&path)
                .unwrap()
                .execute_batch(index)
                .unwrap();
        }
        path
    };
    let as_migrated = frames_of_a_round(&copy("as-migrated.sqlite", None), 0);
    let with_client = frames_of_a_round(
        &copy(
            "with-client.sqlite",
            Some("CREATE INDEX IF NOT EXISTS queries_by_client ON queries (client, at)"),
        ),
        0,
    );
    let with_name = frames_of_a_round(
        &copy(
            "with-name.sqlite",
            Some("CREATE INDEX IF NOT EXISTS queries_by_name ON queries (name, at)"),
        ),
        0,
    );
    assert!(
        with_client > as_migrated + as_migrated / 5,
        "{as_migrated} {with_client}"
    );
    assert!(
        with_name > as_migrated + as_migrated / 5,
        "{as_migrated} {with_name}"
    );
}

/// The measure of a redaction of `client` counts the key of a client in the lists that its fold
/// writes as the text of the address, not its bytes: 39 bytes for the longest IPv6 address. Then
/// a redaction with little free space does not take less room than its fold writes. Break: measure
/// `length(client)`, and the key reads 16.
#[test]
fn the_measure_of_a_redaction_counts_the_text_of_a_long_address() {
    let dir = tempfile::tempdir().unwrap();
    drop(migrated(dir.path()));
    let connection = raw(dir.path());
    for (id, client) in [
        (1, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        (2, "1111:2222:3333:4444:5555:6666:7777:8888"),
        (3, "192.0.2.7"),
    ] {
        connection
            .execute(
                "INSERT INTO queries (id, at, client, name, qtype, rcode, answers, elapsed_us, source)
                 VALUES (?1, ?2, ?3, 'a.example.', 1, 0, 1, 10, 'forwarded')",
                params![id, id, address::Packed::of(client.parse().unwrap())],
            )
            .unwrap();
    }
    let keys = |hour_end: i64| -> (i64, i64, i64) {
        connection
            .query_row(room::redaction::HOUR_KEYS, params![0, hour_end], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .unwrap()
    };
    assert_eq!(keys(HOUR_MS), (3, 10, 39));
    assert_eq!(keys(3), (2, 10, 39));
    connection
        .execute("DELETE FROM queries WHERE id < 3", [])
        .unwrap();
    assert_eq!(keys(HOUR_MS), (1, 10, 15));
    // The text that the fold writes fits the measured key.
    let both = crate::Privacy::STORE_ALL;
    connection
        .execute(
            "INSERT INTO queries (id, at, client, qtype, rcode, answers, elapsed_us, source)
             VALUES (4, 4, ?1, 1, 0, 1, 10, 'forwarded')",
            params![address::Packed::of(
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()
            )],
        )
        .unwrap();
    let longest = top_of(&connection, 0, Top::Clients, both)
        .unwrap()
        .into_iter()
        .map(|ranked| ranked.key.len() as i64)
        .max()
        .unwrap();
    assert!(longest <= keys(HOUR_MS).2, "{longest}");
}

/// In memory, a copy that the room of the store does not hold starts the store empty at version
/// 20 and says why, with the step and the room, as for the copy of version 10. Break: no branch
/// for 20 in `room::prepare`, and the copy runs past the room.
#[test]
#[cfg(target_os = "linux")]
fn in_memory_a_copy_that_does_not_fit_starts_the_store_empty_at_20() {
    use super::reset_tests::{asked, directory, roots, started, tmpfs, version_of};
    let roots = roots();
    let _fake = tmpfs(&roots);
    let dir = directory(&roots);
    at_nineteen_with_rows(&dir, 60_000);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    match telemetry.store.emptied() {
        Some(Emptied::Room {
            migration,
            needed,
            free,
        }) => {
            assert_eq!(migration, FORM);
            assert!(needed > free, "{needed} {free}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(version_of(&telemetry.store), NEWEST);
    assert_eq!(telemetry.store.reader().unwrap().count().unwrap(), 0);
}

/// A measure, run by hand in release mode on the disk to measure: the first start of a full log
/// of version 19 after the upgrade, until the log is ready. It holds the copy of version 20, its
/// checkpoint and the give-back of the free pages before `Ready`.
///
/// `TADORU_MEASURE_DIR=<dir> TADORU_MEASURE_ROWS=2000000 cargo test --release -p query-log --lib
/// -- --ignored the_time_of_the_first_start_after_the_upgrade --nocapture`
#[test]
#[ignore = "a measure, run by hand in release mode"]
fn the_time_of_the_first_start_after_the_upgrade() {
    let rows: i64 = std::env::var("TADORU_MEASURE_ROWS")
        .ok()
        .and_then(|rows| rows.parse().ok())
        .unwrap_or(100_000);
    let temporary = tempfile::tempdir().unwrap();
    let dir = std::env::var_os("TADORU_MEASURE_DIR")
        .map_or_else(|| temporary.path().to_path_buf(), std::path::PathBuf::from);
    let first = now_millis() - 23 * HOUR_MS;
    {
        let connection = at_nineteen(&dir);
        connection
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < ?2 - 1)
                 INSERT INTO queries (at, client, name, qtype, rcode, answers, elapsed_us, source,
                                      kind, transport)
                 SELECT ?1 + i * (23 * 3600000 / ?2),
                        CASE WHEN i % 4 = 0 THEN 'fd00::' || printf('%x', i % 1000)
                             ELSE '192.168.' || (i % 1000 / 250) || '.' || (i % 250 + 1) END,
                        'host' || printf('%05d', i % 10000) || '.r' || printf('%09d', i)
                            || '.bench.example.',
                        1 + i % 3 * 27, 0, 1, 300 + i % 5000,
                        CASE WHEN i % 10 < 5 THEN 'cache' WHEN i % 10 < 8 THEN 'forwarded'
                             ELSE 'blocked' END, 'query', 'udp'
                 FROM n",
                params![first, rows],
            )
            .unwrap();
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
    }
    let size = std::fs::metadata(dir.join(FILE)).unwrap().len();
    let began = Instant::now();
    let telemetry = TelemetryStore::start(&dir, KEEP_ALL);
    let lifecycle = telemetry.store.stage.wait_while_opening(gate::LONGEST);
    let opened = began.elapsed();
    let after = std::fs::metadata(dir.join(FILE)).unwrap().len();
    let free: i64 = raw(&dir)
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .unwrap();
    println!(
        "rows {rows}, file {} MiB at 19; {lifecycle:?} after {:.1} s; file {} MiB with {} MiB \
         free pages at Ready",
        size / (1024 * 1024),
        opened.as_secs_f64(),
        after / (1024 * 1024),
        free * 4096 / (1024 * 1024)
    );
    assert_eq!(lifecycle, Lifecycle::Ready);
}
