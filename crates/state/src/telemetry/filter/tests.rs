#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::{Connection, OpenFlags};

use super::{Filter, MAX_VALUES, Values};
use crate::telemetry::{
    Cursor, Kind, Policy, Privacy, QueryRow, Reader, Retention, Source, TelemetryStore, write_batch,
};

/// A query log that holds `rows`, written as the writer thread writes them, with ids from 1.
fn written(rows: &[QueryRow]) -> (tempfile::TempDir, Reader) {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    let path = telemetry.store.path().to_path_buf();
    drop(telemetry);
    let privacy = Privacy::default();
    privacy.set(true, true);
    write_batch(&Connection::open(&path).unwrap(), rows, &privacy).unwrap();
    let connection = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    (dir, Reader { connection })
}

/// The ids that `filter` matches, the same along the older walk and the newer one.
fn matched(reader: &Reader, filter: &Filter) -> Vec<i64> {
    let read = |cursor| {
        let page = reader
            .filtered(i64::MIN, i64::MAX, filter, cursor, 100)
            .unwrap();
        let mut ids: Vec<i64> = page.rows.iter().map(|logged| logged.id).collect();
        ids.sort_unstable();
        ids
    };
    let older = read(Cursor::Newest);
    assert_eq!(older, read(Cursor::After(0)), "{filter:?}");
    older
}

/// A filter of `Filter::default()` with `set` applied.
fn with(set: impl FnOnce(&mut Filter)) -> Filter {
    let mut filter = Filter::default();
    set(&mut filter);
    filter
}

fn row(at: i64, qtype: u16, rcode: u16, source: Source) -> QueryRow {
    QueryRow::new(at, qtype, rcode, source)
}

/// Each filter alone matches the rows that hold its value, a list matches any of its values, and
/// two filters match the rows that both match. A row with no value in a column, as under a
/// privacy switch, matches no filter on it. Break: drop any one fragment, and its line fails.
#[test]
fn each_filter_matches_what_it_names_and_nothing_else() {
    let (_dir, reader) = written(&[
        QueryRow {
            name: Some("www.example.com.".to_string()),
            client: Some("192.0.2.1".parse().unwrap()),
            client_group: Some("kids".to_string()),
            client_name: Some("tablet".to_string()),
            ..row(10, 1, 0, Source::Forwarded)
        },
        QueryRow {
            name: Some("mail.example.org.".to_string()),
            client: Some("192.0.2.2".parse().unwrap()),
            client_group: Some("adults".to_string()),
            client_name: Some("laptop".to_string()),
            policy: Policy::Bypassed,
            ..row(20, 28, 2, Source::Cache)
        },
        QueryRow {
            policy: Policy::GroupOff,
            ..row(30, 16, 3, Source::Blocked)
        },
    ]);
    let values = |list: Vec<u16>| Values::new(list);
    let b = "192.0.2.2".parse().ok();
    for (filter, ids) in [
        (Filter::default(), vec![1, 2, 3]),
        (with(|f| f.client = b), vec![2]),
        (with(|f| f.qtype = values(vec![28])), vec![2]),
        (with(|f| f.qtype = values(vec![1, 16])), vec![1, 3]),
        (with(|f| f.rcode = values(vec![3])), vec![3]),
        (
            with(|f| f.source = Values::new(vec![Source::Cache])),
            vec![2],
        ),
        (
            with(|f| f.policy = Values::new(vec![Policy::GroupOff, Policy::Applied])),
            vec![1, 3],
        ),
        (with(|f| f.group = Some("kids".to_string())), vec![1]),
        (
            with(|f| f.client_name = Some("laptop".to_string())),
            vec![2],
        ),
        (
            with(|f| {
                f.qtype = values(vec![1, 28]);
                f.source = Values::new(vec![Source::Cache]);
            }),
            vec![2],
        ),
    ] {
        assert_eq!(matched(&reader, &filter), ids, "{filter:?}");
    }
}

/// `failure=true` is the "Failed" of the console: a question, not blocked, with a code other than
/// NOERROR and NXDOMAIN, a code that the console does not know included. `false` is every other
/// row. Break: leave `kind` or `source` out of the fragment, and rows 4 or 5 match.
#[test]
fn failure_is_the_failed_of_the_console() {
    let (_dir, reader) = written(&[
        row(1, 1, 2, Source::Forwarded),
        row(2, 1, 5, Source::Recursed),
        row(3, 1, 23, Source::Forwarded),
        row(4, 1, 2, Source::Blocked),
        QueryRow {
            kind: Kind::Update,
            ..row(5, 6, 5, Source::Local)
        },
        row(6, 1, 0, Source::Cache),
        row(7, 1, 3, Source::Forwarded),
    ]);
    assert_eq!(
        matched(&reader, &with(|f| f.failure = Some(true))),
        [1, 2, 3]
    );
    assert_eq!(
        matched(&reader, &with(|f| f.failure = Some(false))),
        [4, 5, 6, 7]
    );
}

/// A filter of no value, or of more than `MAX_VALUES`, cannot be asked.
#[test]
fn a_filter_that_cannot_be_asked_is_refused() {
    assert_eq!(Values::<u16>::new(Vec::new()), None);
    assert_eq!(Values::new(vec![1_u16; 17]).map(|_| ()), None);
    assert!(Values::new(vec![1_u16; MAX_VALUES]).is_some());
}
