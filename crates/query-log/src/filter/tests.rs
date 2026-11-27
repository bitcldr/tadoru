#![allow(clippy::unwrap_used, clippy::expect_used)]

use dns_proto::Name;
use rusqlite::{Connection, OpenFlags};

use super::{Filter, MAX_VALUES, NameFilter, NamePart, Values};
use crate::QueryFacts;
use crate::testing as t;
use crate::writer::write_batch;
use crate::{
    Cursor, Kind, Live, PolicyState, QueryRow, Reader, Retention, Source, Switches, TelemetryStore,
};

/// A query log that holds `rows`, written as the writer thread writes them, with ids from 1.
fn written(rows: &[QueryRow]) -> (tempfile::TempDir, Reader) {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    let path = telemetry.store.path().unwrap().to_path_buf();
    drop(telemetry);
    let privacy = Switches::default();
    privacy.set(crate::Privacy::STORE_ALL);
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
            connection: connection.into(),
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

fn row(at: i64, qtype: u16, rcode: u16, source: Source) -> QueryFacts<'static> {
    t::facts(at, qtype, rcode, source)
}

/// Each filter alone matches the rows that hold its value, a list matches any of its values, and
/// two filters match the rows that both match. A row with no value in a column, as under a
/// privacy switch, matches no filter on it. Break: drop any one fragment, and its line fails.
#[test]
fn each_filter_matches_what_it_names_and_nothing_else() {
    let (_dir, reader) = written(&[
        t::row(QueryFacts {
            name: Some(t::name("www.example.com.")),
            client: Some("192.0.2.1".parse().unwrap()),
            client_group: Some(t::group("kids")),
            client_name: Some(t::client("tablet")),
            ..row(10, 1, 0, Source::Forwarded)
        }),
        t::row(QueryFacts {
            name: Some(t::name("mail.example.org.")),
            client: Some("192.0.2.2".parse().unwrap()),
            client_group: Some(t::group("adults")),
            client_name: Some(t::client("laptop")),
            policy: PolicyState::Bypassed,
            ..row(20, 28, 2, Source::Cache)
        }),
        t::row(QueryFacts {
            policy: PolicyState::GroupOff,
            ..row(30, 16, 3, Source::Blocked)
        }),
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
            with(|f| f.policy = Values::new(vec![PolicyState::GroupOff, PolicyState::Applied])),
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
        t::row(row(1, 1, 2, Source::Forwarded)),
        t::row(row(2, 1, 5, Source::Recursed)),
        t::row(row(3, 1, 23, Source::Forwarded)),
        t::row(row(4, 1, 2, Source::Blocked)),
        t::row(QueryFacts {
            kind: Kind::Update,
            ..row(5, 6, 5, Source::Local)
        }),
        t::row(row(6, 1, 0, Source::Cache)),
        t::row(row(7, 1, 3, Source::Forwarded)),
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
    ];
    let rows: Vec<QueryRow> = (0..)
        .zip(names)
        .map(|(at, name)| {
            t::row(QueryFacts {
                name: Some(t::name(name)),
                client: Some("192.0.2.1".parse().unwrap()),
                ..row(at, 1, 0, Source::Forwarded)
            })
        })
        .collect();
    let (dir, reader) = written(&rows);
    // Not a name: a backslash and one digit. It reads as no name, so it is under no zone. No row
    // that the query path records holds one, so it is written by SQL, as an older tool could.
    Connection::open(dir.path().join(crate::FILE))
        .unwrap()
        .execute(
            "INSERT INTO queries (at, client, name, qtype, rcode, answers, elapsed_us, source,
                 kind, policy)
             VALUES (7, x'c0000201', '\\9.example.com.', 1, 0, 0, 0, 'forwarded', 'query',
                 'applied')",
            [],
        )
        .unwrap();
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

/// A part holds what the column can hold: 1 to 255 bytes, each from `!` to `~`, folded. Break: let
/// a space or the 256th byte through, or skip the fold, and a line fails.
#[test]
fn a_name_part_holds_what_the_column_can_hold() {
    for text in ["", " ", "a b", "\t", "\0", "\x7f", "m\u{fc}nchen"] {
        assert_eq!(NamePart::new(text), None, "{text:?}");
    }
    assert_eq!(NamePart::new(&"a".repeat(256)), None);
    for text in ["!", "~", "%", "_", "\\195", "."] {
        assert!(NamePart::new(text).is_some(), "{text:?}");
    }
    assert!(NamePart::new(&"a".repeat(255)).is_some());
    assert_eq!(NamePart::new("ADS"), NamePart::new("ads"));
    assert_ne!(NamePart::new("ads"), NamePart::new("adz"));
}

/// The rows that each part finds, in the text of the name as the log writes it: in lower case,
/// with its last dot, and with escapes. `%` and `_` are plain characters, and a row with no name
/// matches no part. Break: compare with `LIKE '%' || ? || '%'`, and `_dm` finds `xdmarc.` and `%`
/// finds every row; drop the fragment, and `nothing-here` finds every row.
#[test]
fn name_contains_matches_the_text_of_the_name() {
    let names = [
        Some("www.example.com."),
        Some("_dmarc.example.com."),
        Some("xdmarc.example.com."),
        Some("a%b.example."),
        Some("axb.example."),
        Some("a\\.b.example."),
        Some("m\\195\\188nchen.de."),
        Some("xn--mnchen-3ya.de."),
        Some("example.community."),
        None,
    ];
    let rows: Vec<QueryRow> = (0..)
        .zip(names)
        .map(|(at, name)| {
            t::row(QueryFacts {
                name: name.map(t::name),
                ..row(at, 1, 0, Source::Forwarded)
            })
        })
        .collect();
    let (_dir, reader) = written(&rows);
    let part = |text: &str| with(|f| f.name_contains = NamePart::new(text));
    for (text, ids) in [
        ("example", vec![1, 2, 3, 4, 5, 6, 9]),
        ("EXAMPLE", vec![1, 2, 3, 4, 5, 6, 9]),
        ("_dm", vec![2]),
        ("%", vec![4]),
        ("\\.", vec![6]),
        ("a.b", vec![]),
        ("\\195", vec![7]),
        // The two forms of an internationalized name are two texts: neither finds the other.
        ("xn--mnchen", vec![8]),
        ("\\188nchen", vec![7]),
        ("de.", vec![7, 8]),
        ("example.com.", vec![1, 2, 3]),
        ("example.com", vec![1, 2, 3, 9]),
        (".", vec![1, 2, 3, 4, 5, 6, 7, 8, 9]),
        ("nothing-here", vec![]),
    ] {
        assert_eq!(matched(&reader, &part(text)), ids, "{text}");
    }
}

/// A part combines with every other filter by AND: with an exact name, with `subtree`, and with
/// a client, whose index the walk then reads. Break: drop the fragment, and the exact name
/// `www.example.com.` finds its row.
#[test]
fn name_contains_combines_with_the_other_filters() {
    let (a, b) = ("192.0.2.1".parse().ok(), "192.0.2.2".parse().ok());
    let rows: Vec<QueryRow> = [
        ("ads.example.com.", a, 1),
        ("www.example.com.", a, 28),
        ("ads.example.net.", b, 1),
        ("myads.example.com.", b, 28),
    ]
    .into_iter()
    .zip(0..)
    .map(|((name, client, qtype), at)| {
        t::row(QueryFacts {
            name: Some(t::name(name)),
            client,
            ..row(at, qtype, 0, Source::Forwarded)
        })
    })
    .collect();
    let (_dir, reader) = written(&rows);
    let ads = || NamePart::new("ads");
    for (filter, ids) in [
        (with(|f| f.name_contains = ads()), vec![1, 3, 4]),
        (
            with(|f| {
                f.name_contains = ads();
                f.name = Some(NameFilter::exact(&name("www.example.com.")));
            }),
            vec![],
        ),
        (
            with(|f| {
                f.name_contains = ads();
                f.name = Some(NameFilter::exact(&name("ads.example.net.")));
            }),
            vec![3],
        ),
        (
            with(|f| {
                f.name_contains = ads();
                f.name = NameFilter::subtree(&name("example.com."));
            }),
            vec![1, 4],
        ),
        (
            with(|f| {
                f.name_contains = ads();
                f.client = b;
            }),
            vec![3, 4],
        ),
        (
            with(|f| {
                f.name_contains = ads();
                f.qtype = Values::new(vec![28]);
            }),
            vec![4],
        ),
    ] {
        assert_eq!(matched(&reader, &filter), ids, "{filter:?}");
    }
}

/// A sort by duration reads a small range whole with the part in its SQL, so each page is full
/// until the last, and the rows come slowest first. Break: check the part in `keeps` alone, after
/// the SQL, and a page holds the rows of other names that it then drops.
#[test]
fn a_duration_window_with_name_contains_gives_full_pages() {
    let rows: Vec<QueryRow> = (0..30)
        .map(|at| {
            t::row(QueryFacts {
                name: Some(t::name(if at % 3 == 0 {
                    "ads.example."
                } else {
                    "www.example."
                })),
                elapsed: std::time::Duration::from_micros(u64::try_from(at * 10).unwrap()),
                ..row(at, 1, 0, Source::Forwarded)
            })
        })
        .collect();
    let (_dir, reader) = written(&rows);
    let filter = with(|f| f.name_contains = NamePart::new("ads"));
    let order = crate::Order {
        sort: crate::Sort::Duration,
        direction: crate::Direction::Descending,
    };
    let mut cursor = Cursor::Newest;
    let mut pages = Vec::new();
    // Five reads at most: the four pages, and one more that a walk which does not end takes.
    for _ in 0..5 {
        let page = reader
            .sorted(i64::MIN, i64::MAX, &filter, order, cursor, 3)
            .unwrap();
        pages.push(
            page.rows
                .iter()
                .map(|logged| logged.row.at)
                .collect::<Vec<_>>(),
        );
        let Some(before) = page.before else { break };
        assert_ne!(Cursor::Before(before), cursor, "the walk did not move");
        cursor = Cursor::Before(before);
    }
    assert_eq!(
        pages,
        [vec![27, 24, 21], vec![18, 15, 12], vec![9, 6, 3], vec![0]]
    );
}
