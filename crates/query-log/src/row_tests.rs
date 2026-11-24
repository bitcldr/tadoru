//! The row of the query log and the privacy settings: what a written row holds with each switch
//! off, at the constructor and at the writer, the columns it writes, and its `Debug`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

/// A hook after each insert of the writer, for a test that changes the switches between two rows
/// of one batch. Keyed by the file of the store, because the tests of the crate share the process.
pub(crate) mod hook {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, PoisonError};

    type After = Arc<dyn Fn() + Send + Sync>;

    static AFTER: Mutex<Vec<(PathBuf, After)>> = Mutex::new(Vec::new());

    /// Run `after` after each row that the writer of the store at `file` inserts, until [`clear`].
    pub(crate) fn set(file: &Path, after: impl Fn() + Send + Sync + 'static) {
        AFTER
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((file.to_path_buf(), Arc::new(after)));
    }

    pub(crate) fn clear(file: &Path) {
        AFTER
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(held, _)| held != file);
    }

    pub(crate) fn after_a_row(connection: &rusqlite::Connection) {
        let Some(file) = connection.path().map(Path::new) else {
            return;
        };
        let held = AFTER.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if held.is_empty() {
            return;
        }
        // By the canonical path, because a temporary directory can sit behind a link.
        let file = std::fs::canonicalize(file).ok();
        let found = held
            .iter()
            .find(|(held, _)| std::fs::canonicalize(held).ok() == file)
            .map(|(_, after)| Arc::clone(after));
        if let Some(after) = found {
            after();
        }
    }
}

use std::net::IpAddr;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use dns_proto::Rcode;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use tadoru_core::Transport;

use crate::gate::{Gate, Point};
use crate::testing as t;
use crate::{
    BlockOrigin, Kind, PolicyState, Privacy, QueryFacts, QueryRow, Retention, Source, Telemetry,
    TelemetryStore,
};

const NAMES_OFF: Privacy = Privacy {
    store_names: false,
    store_clients: true,
};

const CLIENTS_OFF: Privacy = Privacy {
    store_names: true,
    store_clients: false,
};

/// The marker of every fact that `store_names` covers.
const NAME: &str = "hidden-name";

/// The markers of every fact that `store_clients` covers: the client and group names, and the
/// address and the relay, as text and as the bytes that their columns hold, in the hex of
/// [`columns`].
const CLIENT: [&str; 5] = [
    "hidden-client",
    "192.0.2.77",
    "198.51.100.77",
    "c000024d",
    "c633644d",
];

/// A row with every fact set, the facts of each switch holding its marker. Every field by name,
/// with no `..`, so a new fact does not build until this sets it.
fn marked() -> QueryFacts<'static> {
    QueryFacts {
        at: 1_000,
        client: Some(IpAddr::from([192, 0, 2, 77])),
        client_name: Some(t::client("hidden-client")),
        client_group: Some(t::group("hidden-client")),
        via: Some(IpAddr::from([198, 51, 100, 77])),
        name: Some(t::name("www.hidden-name.example.")),
        qtype: t::qtype(1),
        rcode: Rcode::NXDOMAIN,
        answers: 1,
        elapsed: Duration::from_micros(250),
        source: Source::Blocked,
        upstream: Some(t::upstream("dns.hidden-name.example:853")),
        dnssec: Some(t::dnssec("bogus")),
        policy: PolicyState::Applied,
        block_group: Some(t::group("hidden-client")),
        block_origin: Some(BlockOrigin::Source),
        block_list: Some(String::from("ads")),
        block_rule: Some(String::from("*.hidden-name.example")),
        block_name: Some(String::from("cdn.hidden-name.example.")),
        chain: Some(String::from("[\"www.hidden-name.example.\"]")),
        extended_errors: Some(t::codes(vec![15])),
        kind: Kind::Query,
        path: Some(String::from(
            "{\"steps\":[{\"zone\":\"hidden-name.example.\"}]}",
        )),
        transport: Some(Transport::Https),
        authoritative: Some(false),
    }
}

/// A store whose writer `gate` holds before its open, with the switches at `privacy`, so the rows
/// it is given wait in the queue until the gate goes.
fn held(dir: &Path, privacy: Privacy) -> (Telemetry, Gate) {
    let gate = Gate::hold(dir, Point::BeforeOpen).unwrap();
    let telemetry = TelemetryStore::start(dir, Retention::default());
    telemetry.store.reload(Retention::default(), privacy);
    assert!(
        gate.reached(Duration::from_secs(30)),
        "the writer never reached the gate"
    );
    (telemetry, gate)
}

/// Wait until the store holds `count` rows, for 30 s at most.
fn wait_for(telemetry: &Telemetry, count: u64) {
    let stop = Instant::now() + Duration::from_secs(30);
    while Instant::now() < stop {
        if telemetry
            .store
            .reader()
            .and_then(|reader| reader.count())
            .unwrap_or(0)
            >= count
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("waited 30 s for {count} rows");
}

/// Every column of every row of the store, by name, as text: a blob in hex as `x'..'`, and `NULL`.
#[allow(
    clippy::let_and_return,
    reason = "the rows borrow the statement, which has to outlive them"
)]
fn columns(telemetry: &Telemetry) -> Vec<Vec<(String, String)>> {
    let path = telemetry.store.path().unwrap();
    let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut statement = connection
        .prepare("SELECT * FROM queries ORDER BY rowid")
        .unwrap();
    let names: Vec<String> = statement
        .column_names()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let rows = statement
        .query_map([], |row| {
            Ok(names
                .iter()
                .enumerate()
                .map(|(index, name)| {
                    let text = match row.get_ref(index).unwrap() {
                        ValueRef::Null => String::from("NULL"),
                        ValueRef::Integer(value) => value.to_string(),
                        ValueRef::Real(value) => value.to_string(),
                        ValueRef::Text(text) => String::from_utf8_lossy(text).into_owned(),
                        // In hex, so an address that a column holds as its bytes reads as a
                        // marker can find it.
                        ValueRef::Blob(bytes) => {
                            let hex: String =
                                bytes.iter().map(|byte| format!("{byte:02x}")).collect();
                            format!("x'{hex}'")
                        }
                    };
                    (name.clone(), text)
                })
                .collect::<Vec<_>>())
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    rows
}

fn column<'a>(row: &'a [(String, String)], name: &str) -> &'a str {
    &row.iter()
        .find(|(column, _)| column == name)
        .unwrap_or_else(|| panic!("no column {name}"))
        .1
}

/// Two rows of the marked facts, written with `privacy` off by each of the two roads, each in a
/// store of its own: the first made with the switch off while the store writes everything, and
/// the second made with both on while the switches of the store say off, as a row is that waited
/// in the queue across a reload.
fn both_roads(privacy: Privacy) -> Vec<Vec<(String, String)>> {
    let mut rows = Vec::new();
    for (made, writes) in [(privacy, Privacy::STORE_ALL), (Privacy::STORE_ALL, privacy)] {
        let dir = tempfile::tempdir().unwrap();
        let (telemetry, gate) = held(dir.path(), writes);
        telemetry.log.record(QueryRow::new(marked(), made));
        gate.release();
        wait_for(&telemetry, 1);
        rows.extend(columns(&telemetry));
    }
    rows
}

/// With `store_names` off, no column of a written row holds the name or any name, for every
/// column of the table, by both roads. The address still is there, so the rows were read. Breaks:
/// build the group of the names whatever the switch says in `QueryRow::new`, and the first row
/// holds every name; return the groups whole from `covered`, and the second row does.
#[test]
fn with_names_off_no_column_holds_a_name() {
    let rows = both_roads(NAMES_OFF);
    assert_eq!(rows.len(), 2);
    for (index, row) in rows.iter().enumerate() {
        for (name, text) in row {
            assert!(!text.contains(NAME), "row {index}, column {name}: {text}");
        }
        assert_eq!(column(row, "client"), "x'c000024d'", "row {index}");
    }
}

/// With `store_clients` off, no column of a written row holds the address, the relay, the client
/// name or a group, for every column of the table, by both roads, and the transport is empty. The
/// name still is there. Breaks: write `transport` from the row and not from the group that
/// `covered` gives; return the groups whole from `covered`.
#[test]
fn with_clients_off_no_column_holds_the_client() {
    let rows = both_roads(CLIENTS_OFF);
    assert_eq!(rows.len(), 2);
    for (index, row) in rows.iter().enumerate() {
        for (name, text) in row {
            for marker in CLIENT {
                assert!(!text.contains(marker), "row {index}, column {name}: {text}");
            }
        }
        assert_eq!(column(row, "transport"), "NULL", "row {index}");
        assert_eq!(
            column(row, "name"),
            "www.hidden-name.example.",
            "row {index}"
        );
    }
}

/// A row with every fact set writes each column as the writer wrote it before the row had typed
/// fields, the addresses as their bytes, which the store holds from version 20: the texts, the
/// words, the bytes and the numbers below are written by hand. Breaks: write the word
/// of the state in upper case, the upstream with `{:?}`, or the codes with a space.
#[test]
fn the_writer_writes_the_columns_it_wrote_before() {
    let dir = tempfile::tempdir().unwrap();
    let (telemetry, gate) = held(dir.path(), Privacy::STORE_ALL);
    telemetry.log.record(t::row(QueryFacts {
        at: 1_000,
        client: Some(IpAddr::from([192, 0, 2, 10])),
        client_name: Some(t::client("kids-tablet")),
        client_group: Some(t::group("kids")),
        via: Some(IpAddr::from([192, 0, 2, 1])),
        name: Some(t::name("Ads.Example.")),
        qtype: t::qtype(28),
        rcode: Rcode::NXDOMAIN,
        answers: 2,
        elapsed: Duration::from_micros(1234),
        source: Source::Blocked,
        upstream: Some(t::upstream("192.0.2.53:53")),
        dnssec: Some(t::dnssec("secure")),
        policy: PolicyState::GroupOff,
        block_group: Some(t::group("kids-block")),
        block_origin: Some(BlockOrigin::Regex),
        block_list: Some(String::from("list")),
        block_rule: Some(String::from("rule")),
        block_name: Some(String::from("Cdn.Example.")),
        chain: Some(String::from("[\"x.example.\"]")),
        extended_errors: Some(t::codes(vec![15, 17])),
        kind: Kind::Query,
        path: Some(String::from("{\"steps\":[],\"left_out\":3}")),
        transport: Some(Transport::Https),
        authoritative: Some(true),
    }));
    telemetry
        .log
        .record(t::row(t::facts(2_000, 0, 2, Source::Local)));
    gate.release();
    wait_for(&telemetry, 2);
    let rows = columns(&telemetry);
    let full: Vec<(&str, &str)> = vec![
        ("id", "1"),
        ("at", "1000"),
        // The address as its four bytes, as the column holds it from version 20.
        ("client", "x'c000020a'"),
        ("name", "ads.example."),
        ("qtype", "28"),
        ("rcode", "3"),
        ("answers", "2"),
        ("elapsed_us", "1234"),
        ("source", "blocked"),
        ("upstream", "192.0.2.53:53"),
        ("dnssec", "secure"),
        ("block_group", "kids-block"),
        ("block_list", "list"),
        ("block_rule", "rule"),
        ("block_name", "Cdn.Example."),
        ("chain", "[\"x.example.\"]"),
        ("policy", "group-off"),
        ("client_name", "kids-tablet"),
        ("block_origin", "regex"),
        ("extended_errors", "15,17"),
        ("via", "x'c0000201'"),
        ("kind", "query"),
        ("client_group", "kids"),
        ("path", "{\"steps\":[],\"left_out\":3}"),
        ("transport", "https"),
        ("authoritative", "1"),
    ];
    let empty: Vec<(&str, &str)> = vec![
        ("id", "2"),
        ("at", "2000"),
        ("client", "NULL"),
        ("name", "NULL"),
        ("qtype", "0"),
        ("rcode", "2"),
        ("answers", "0"),
        ("elapsed_us", "0"),
        ("source", "local"),
        ("upstream", "NULL"),
        ("dnssec", "NULL"),
        ("block_group", "NULL"),
        ("block_list", "NULL"),
        ("block_rule", "NULL"),
        ("block_name", "NULL"),
        ("chain", "NULL"),
        ("policy", "applied"),
        ("client_name", "NULL"),
        ("block_origin", "NULL"),
        ("extended_errors", "NULL"),
        ("via", "NULL"),
        ("kind", "query"),
        ("client_group", "NULL"),
        ("path", "NULL"),
        ("transport", "NULL"),
        ("authoritative", "NULL"),
    ];
    for (row, expected) in rows.iter().zip([full, empty]) {
        // Every column of the table is in the list, so a new column is written out here too.
        let written: Vec<&str> = row.iter().map(|(name, _)| name.as_str()).collect();
        let listed: Vec<&str> = expected.iter().map(|(name, _)| *name).collect();
        assert_eq!(written, listed, "the columns of the table");
        for (name, text) in expected {
            assert_eq!(column(row, name), text, "column {name}");
        }
    }
}

/// Rows that wait in the queue while a reload turns the names off are written without them,
/// because the writer reads the switches for each row as it inserts it. Break: read the switches
/// when the row is made rather than at its insert, and both rows hold the name.
#[test]
fn rows_queued_before_a_reload_follow_the_switches_at_the_write() {
    let dir = tempfile::tempdir().unwrap();
    let (telemetry, gate) = held(dir.path(), Privacy::STORE_ALL);
    telemetry
        .log
        .record(QueryRow::new(marked(), Privacy::STORE_ALL));
    telemetry
        .log
        .record(QueryRow::new(marked(), Privacy::STORE_ALL));
    telemetry.store.reload(Retention::default(), NAMES_OFF);
    gate.release();
    wait_for(&telemetry, 2);
    for row in columns(&telemetry) {
        assert_eq!(column(&row, "name"), "NULL");
        assert_eq!(column(&row, "client"), "x'c000024d'");
    }
}

/// The row of an update is made when the update arrives and finished with its answer. A reload
/// between the two turns the names off for it as for a question. Break: skip the switches of the
/// writer, and the zone is written.
#[test]
fn a_row_finished_after_a_reload_follows_the_switches_at_the_write() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    telemetry
        .store
        .reload(Retention::default(), Privacy::STORE_ALL);
    let pending = QueryRow::new(
        QueryFacts {
            name: Some(t::name("hidden-name.example.")),
            kind: Kind::Update,
            ..t::facts(0, 6, 0, Source::Local)
        },
        Privacy::STORE_ALL,
    );
    telemetry.store.reload(Retention::default(), NAMES_OFF);
    telemetry.log.record(pending.with_answer(
        1_000,
        Rcode::REFUSED,
        Duration::from_millis(3),
        t::codes(vec![18]),
    ));
    wait_for(&telemetry, 1);
    let rows = columns(&telemetry);
    assert_eq!(column(&rows[0], "name"), "NULL");
    assert_eq!(column(&rows[0], "kind"), "update");
    assert_eq!(column(&rows[0], "rcode"), "5");
    assert_eq!(column(&rows[0], "at"), "1000");
    assert_eq!(column(&rows[0], "elapsed_us"), "3000");
    assert_eq!(column(&rows[0], "extended_errors"), "18");
}

/// A reload between two rows of one batch reaches the second row: the switches are read for each
/// row just before its insert. Both rows wait in the queue before the writer opens, so its first
/// turn takes both in one batch, which the test checks. The first row holds the name, and the second does not. Break: read the
/// switches once before the loop of the batch, and the second row holds it too.
#[test]
fn a_reload_between_two_rows_of_one_batch_reaches_the_second() {
    let dir = tempfile::tempdir().unwrap();
    let (telemetry, gate) = held(dir.path(), Privacy::STORE_ALL);
    telemetry
        .log
        .record(QueryRow::new(marked(), Privacy::STORE_ALL));
    telemetry
        .log
        .record(QueryRow::new(marked(), Privacy::STORE_ALL));
    let file = dir.path().join(crate::FILE);
    let store = telemetry.store.clone();
    let (inserted, rows_in) = mpsc::channel();
    hook::set(&file, move || {
        store.reload(Retention::default(), NAMES_OFF);
        let _ = inserted.send(());
    });
    gate.release();
    wait_for(&telemetry, 2);
    hook::clear(&file);
    assert_eq!(
        rows_in.try_iter().count(),
        2,
        "each row ran the hook after its insert"
    );
    assert_eq!(
        crate::written_batches::of(&file),
        vec![2],
        "the two rows went in one batch"
    );
    let rows = columns(&telemetry);
    assert_eq!(column(&rows[0], "name"), "www.hidden-name.example.");
    assert_eq!(column(&rows[1], "name"), "NULL");
}

/// The `Debug` of the facts and of a row says which covered fact is there and shows none of them,
/// whatever the switches say, and so does the message of a failed assertion of two rows. Breaks:
/// derive `Debug` for `QueryRow`, `QueryFacts`, `NameFacts` or `ClientFacts`.
#[test]
fn the_debug_of_a_row_holds_no_name_and_no_client() {
    let facts = marked();
    let row = QueryRow::new(marked(), Privacy::STORE_ALL);
    let other = QueryRow::new(marked(), NAMES_OFF);
    let texts = [
        format!("{facts:?}"),
        format!("{row:?}"),
        format!("{row:#?}"),
        format!("{other:?}"),
    ];
    let failed = std::panic::catch_unwind(|| assert_eq!(row, other)).unwrap_err();
    let message = failed.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(
        message.contains("QueryRow"),
        "the assertion did not fail on the rows: {message}"
    );
    for text in texts.iter().chain([&message]) {
        assert!(!text.contains(NAME), "{text}");
        for marker in CLIENT {
            assert!(!text.contains(marker), "{text}");
        }
        assert!(text.contains("<held>") || text.contains("None"), "{text}");
    }
    assert!(texts[1].contains("name: <held>"), "{}", texts[1]);
}

/// A vector of codes past the bound is rebuilt, by the constructor and by `with_answer`, so the row
/// in the queue holds 64 codes and no buffer for more. Break: `truncate` it in place, and the
/// capacity of 10,000 stays.
#[test]
fn a_long_vector_of_codes_keeps_no_buffer_past_the_bound() {
    let many = || t::codes(vec![15; 10_000]);
    let made = QueryRow::new(
        QueryFacts {
            extended_errors: Some(many()),
            ..t::facts(1, 1, 0, Source::Forwarded)
        },
        Privacy::STORE_ALL,
    );
    let answered = t::row(t::facts(1, 6, 0, Source::Local)).with_answer(
        2,
        Rcode::REFUSED,
        Duration::from_millis(1),
        many(),
    );
    for (road, row) in [("new", &made), ("with_answer", &answered)] {
        let codes = row.extended_errors.as_ref().unwrap();
        assert_eq!(codes.len(), crate::MAX_ROW_CODES, "{road}");
        assert!(
            codes.capacity() <= crate::MAX_ROW_CODES,
            "{road} kept a buffer of {}",
            codes.capacity()
        );
    }
}

/// The doc tests of `QueryRow` refuse to build where a caller outside the crate sets a field.
/// Here, inside the crate, the same lines build, so the doc tests fail on the privacy of the
/// fields alone and not on a field that is gone or a syntax that changed.
#[test]
fn the_lines_of_the_doc_tests_build_inside_the_crate() {
    let facts = QueryFacts::new(0, None, Rcode::NOERROR, Source::Cache);
    let row = QueryRow::new(facts, Privacy::STORE_ALL);
    let mut moved = QueryRow { at: 1, ..row };
    moved.names = None;
    moved.at = 2;
    assert_eq!((moved.at, moved.names.is_none()), (2, true));
}
