#![allow(clippy::unwrap_used, clippy::expect_used)]

use dns_proto::Name;
use rusqlite::{Connection, OpenFlags};

use super::{Filter, MAX_VALUES, NameFilter, Values};
use crate::telemetry::{
    Cursor, Kind, Live, Policy, Privacy, QueryRow, Reader, Retention, Source, TelemetryStore,
    write_batch,
};

/// A query log that holds `rows`, written as the writer thread writes them, with ids from 1.
fn written(rows: &[QueryRow]) -> (tempfile::TempDir, Reader) {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    let path = telemetry.store.path().unwrap().to_path_buf();
    drop(telemetry);
    let privacy = Privacy::default();
    privacy.set(true, true);
    write_batch(
        &Connection::open(&path).unwrap(),
        rows,
        &privacy,
        &Live::default(),
    )
    .unwrap();
    let connection = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    (
        dir,
        Reader {
            connection,
            privacy: std::sync::Arc::default(),
            live: std::sync::Arc::default(),
        },
    )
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

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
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
    let (a, b) = ("192.0.2.1".parse().ok(), "192.0.2.2".parse().ok());
    let www = || Some(NameFilter::exact(&name("www.example.com.")));
    for (filter, ids) in [
        (Filter::default(), vec![1, 2, 3]),
        (with(|f| f.name = www()), vec![1]),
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
        (
            with(|f| {
                f.name = www();
                f.client = b;
            }),
            vec![],
        ),
        (
            with(|f| {
                f.name = www();
                f.client = a;
            }),
            vec![1],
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

/// `subtree` finds the name and the names under it, on a boundary of labels: not a name that
/// only ends in the same letters, not one whose last dot before them is escaped, and `_` is a
/// letter rather than a wildcard. The name filter matches a row written in another case, because
/// the writer folds the column and the filter folds the name. The pages of one row each come
/// full though the check of `subtree` drops rows after the SQL. Break: answer `true` from
/// `keeps`, and `a\.example.com.` and `\9.example.com.` come. Compare an exact name with `LIKE`, and `ax.example.com.`
/// comes.
#[test]
fn subtree_keeps_to_labels() {
    let names = [
        "www.example.com.",
        "Example.COM.",
        "xexample.com.",
        "a\\.example.com.",
        "_dmarc.example.com.",
        "ax.example.com.",
        "a\\\\.example.com.",
        // Not a name: a backslash and one digit. It reads as no name, so it is under no zone.
        "\\9.example.com.",
    ];
    let rows: Vec<QueryRow> = (0..)
        .zip(names)
        .map(|(at, name)| QueryRow {
            name: Some(name.to_string()),
            client: Some("192.0.2.1".parse().unwrap()),
            ..row(at, 1, 0, Source::Forwarded)
        })
        .collect();
    let (_dir, reader) = written(&rows);
    let subtree = |zone, client: bool| Filter {
        name: NameFilter::subtree(&name(zone)),
        client: client.then(|| "192.0.2.1".parse().unwrap()),
        ..Filter::default()
    };
    for client in [false, true] {
        assert_eq!(
            matched(&reader, &subtree("EXAMPLE.com.", client)),
            [1, 2, 5, 6, 7]
        );
        assert_eq!(
            matched(&reader, &subtree("_x.example.com.", client)),
            Vec::<i64>::new()
        );
    }
    let exact = |text| Filter {
        name: Some(NameFilter::exact(&name(text))),
        ..Filter::default()
    };
    assert_eq!(matched(&reader, &exact("example.com.")), [2]);
    assert_eq!(
        matched(&reader, &exact("_x.example.com.")),
        Vec::<i64>::new()
    );

    // Newest first: `\9.`, which the check drops, then `a\\.`, `ax.` and `_dmarc.`, then `a\.` and
    // `xexample.`, which the check drops too.
    let filter = subtree("example.com.", false);
    let mut cursor = Cursor::Newest;
    let mut walked = Vec::new();
    loop {
        let page = reader
            .filtered(i64::MIN, i64::MAX, &filter, cursor, 1)
            .unwrap();
        walked.extend(page.rows.iter().map(|logged| logged.id));
        let Some(before) = page.before else { break };
        assert_eq!(page.rows.len(), 1);
        cursor = Cursor::Before(before);
    }
    assert_eq!(walked, [7, 6, 5, 2, 1]);
}

/// A filter of no value, or of more than `MAX_VALUES`, and a subtree of the root, which covers
/// every name, cannot be asked.
#[test]
fn a_filter_that_cannot_be_asked_is_refused() {
    assert_eq!(Values::<u16>::new(Vec::new()), None);
    assert_eq!(Values::new(vec![1_u16; 17]).map(|_| ()), None);
    assert!(Values::new(vec![1_u16; MAX_VALUES]).is_some());
    assert_eq!(NameFilter::subtree(&Name::root()), None);
}
