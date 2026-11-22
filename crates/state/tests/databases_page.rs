//! `manual/server/databases.md` names every store, every table, and each store's journal and sync.
//!
//! Each store is opened the way a fresh start makes it, in a temporary state root. The page has
//! one section per store, which starts with a line `## `<file>``, and each table of that store is
//! a row of the table in the section whose first cell is the name in backticks. The overview table
//! under `## The files` has one row per store.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::Path;

use state::telemetry::Retention;

/// The stores of the page. The sync and delete settings of each are held by the unit test
/// `page_tests`, which reads them from the connection that the constructor configures.
const STORES: [&str; 6] = [
    "owner.sqlite",
    "control.sqlite",
    "serials.sqlite",
    "record_times.sqlite",
    "auth.sqlite",
    "telemetry.sqlite",
];

fn connection(root: &Path, file: &str) -> rusqlite::Connection {
    rusqlite::Connection::open_with_flags(
        root.join(file),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap_or_else(|error| panic!("{file} did not open: {error}"))
}

/// The tables a fresh start makes in the file `file` under `root`.
fn tables(root: &Path, file: &str) -> BTreeSet<String> {
    let connection = connection(root, file);
    let mut statement = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .unwrap();
    statement
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The lines of the one section that starts with `heading`.
fn section<'a>(page: &'a str, heading: &str) -> Vec<&'a str> {
    let starts = page.lines().filter(|line| *line == heading).count();
    assert_eq!(
        starts, 1,
        "manual/server/databases.md has {starts} sections {heading}"
    );
    page.lines()
        .skip_while(|line| *line != heading)
        .skip(1)
        .take_while(|line| !line.starts_with("## "))
        .collect()
}

/// The names in the first cell of each table row of a section, in order.
fn names(section: &[&str]) -> Vec<String> {
    section
        .iter()
        .filter_map(|line| line.strip_prefix("| `"))
        .filter_map(|rest| rest.split_once('`').map(|(name, _)| name.to_string()))
        .collect()
}

#[test]
fn the_page_names_every_store_and_table() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    // The server opens these stores at a start, in this order: `Owner::take`, `ControlStore::open`,
    // `SerialWitness::open_at_start`, `RecordTimes::open_at_start`, `AuthStore::open`, and
    // `TelemetryStore::start`, which opens on a thread of its own. The whole server start is too
    // heavy for a test of the state crate, so a new store must be added here, and the check of the
    // files below fails on one that a start makes and the page lacks.
    // The owner holds its lock for as long as it lives, so it goes before the file is read.
    drop(state::Owner::take(path).unwrap());
    let control = state::ControlStore::open(path).unwrap();
    drop(state::witness::SerialWitness::open_at_start(path, &control, 1).unwrap());
    drop(state::RecordTimes::open_at_start(path).unwrap());
    drop(state::AuthStore::open(path).unwrap());
    let telemetry = state::telemetry::TelemetryStore::start(path, Retention::default());
    let began = std::time::Instant::now();
    while telemetry.store.lifecycle() == state::telemetry::Lifecycle::Opening {
        assert!(began.elapsed().as_secs() < 30, "the query log did not open");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(
        telemetry.store.lifecycle(),
        state::telemetry::Lifecycle::Ready
    );
    drop(telemetry);
    drop(control);

    let page_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../manual/server/databases.md");
    let page = std::fs::read_to_string(&page_path).expect("manual/server/databases.md is there");

    // The files a start makes are the stores of the page, and the page adds `leases.sqlite`.
    let made: BTreeSet<String> = std::fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".sqlite"))
        .collect();
    let headings: Vec<String> = page
        .lines()
        .filter_map(|line| line.strip_prefix("## `"))
        .filter_map(|rest| rest.strip_suffix('`'))
        .filter(|name| name.ends_with(".sqlite"))
        .map(String::from)
        .collect();
    let mut headed: BTreeSet<String> = headings.iter().cloned().collect();
    assert_eq!(
        headings.len(),
        headed.len(),
        "a store has two sections on the page"
    );
    assert!(
        headed.remove("leases.sqlite"),
        "the page has no section for leases.sqlite"
    );
    assert_eq!(
        made, headed,
        "the files a start makes differ from the sections of the page"
    );

    // The overview has one row for each store and for `leases.sqlite`, and for nothing else.
    let overview = section(&page, "## The files");
    let rows: Vec<String> = overview
        .iter()
        .filter_map(|line| line.strip_prefix("| `"))
        .filter_map(|rest| rest.split_once('`').map(|(name, _)| name.to_string()))
        .filter(|name| name.ends_with(".sqlite"))
        .collect();
    let rowed: BTreeSet<String> = rows.iter().cloned().collect();
    assert_eq!(rows.len(), rowed.len(), "the overview has a store twice");
    assert_eq!(
        rowed,
        made.iter()
            .cloned()
            .chain(["leases.sqlite".to_string()])
            .collect()
    );

    for file in STORES {
        let made = tables(path, file);
        let listed = names(&section(&page, &format!("## `{file}`")));
        let named: BTreeSet<String> = listed.iter().cloned().collect();
        assert_eq!(
            listed.len(),
            named.len(),
            "manual/server/databases.md names a table of {file} twice"
        );
        let missing: Vec<_> = made.difference(&named).collect();
        let invented: Vec<_> = named.difference(&made).collect();
        assert!(
            missing.is_empty(),
            "manual/server/databases.md does not name the tables {missing:?} of {file}"
        );
        assert!(
            invented.is_empty(),
            "manual/server/databases.md names the tables {invented:?}, which {file} does not make"
        );

        // The journal mode is kept in the file: WAL for every store but the lock.
        let mode: String = connection(path, file)
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        let wal = mode == "wal";
        let overview_row = overview
            .iter()
            .find(|l| l.starts_with(&format!("| `{file}` ")))
            .unwrap();
        assert_eq!(
            wal,
            overview_row.contains("WAL"),
            "the journal mode of {file} on the page"
        );
    }
}
