#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::AtomicU64;

use rusqlite::params;
use tadoru_core::{ClientName, UnixMillis};

use super::*;
use crate::testing as t;
use crate::writer::{Sink, Work, drain, write_and_clear};

/// A query log that may write everything, the way a running server's first
/// commit leaves it. The store opens knowing nothing, so a test that does not
/// say what it allows records rows with the sensitive columns empty.
fn opened(state_root: &std::path::Path, retention: Retention) -> Telemetry {
    let telemetry = TelemetryStore::open(state_root, retention).unwrap();
    telemetry.store.reload(retention, crate::Privacy::STORE_ALL);
    telemetry
}

fn row(at: i64, client: &str, name: &str) -> QueryFacts<'static> {
    QueryFacts {
        client: Some(client.parse().unwrap()),
        name: Some(t::name(name)),
        answers: 1,
        elapsed: std::time::Duration::from_micros(1234),
        ..t::facts(at, 1, 0, Source::Forwarded)
    }
}

/// Wait for the writer to have written this many rows, or give up.
///
/// The writer is a thread on its own clock, so a test either waits for it or
/// races it. Bounded, so a failure is a failed test rather than a hang.
fn wait_for_rows(reader: &Reader, count: u64) {
    let stop = Instant::now() + Duration::from_secs(10);
    while Instant::now() < stop {
        if reader.count().unwrap_or(0) >= count {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("waited ten seconds for {count} rows");
}

#[test]
fn a_recorded_query_is_written_and_read_back() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());

    telemetry
        .log
        .record(t::row(row(1_000, "192.0.2.10", "example.com.")));
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 1);

    let answered = reader.between(0, 2_000, None, 10).unwrap();
    assert_eq!(answered.rows.len(), 1);
    assert_eq!(answered.rows[0].name.as_deref(), Some("example.com."));
    assert_eq!(answered.rows[0].source, Source::Forwarded);
    assert_eq!(answered.rows[0].policy, PolicyState::Applied);
    assert_eq!(answered.dropped_in_range, 0);
}

/// The writer folds the name of every row to lower case, a question and an update alike, and
/// the ASCII letters alone: an escaped byte and a letter outside ASCII stay. A name the row
/// does not carry stays missing, and `block_name` keeps its case. Break: write `name` as it
/// came, or fold it with `str::to_lowercase`.
#[test]
fn the_writer_writes_every_name_in_lower_case() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let question = |at: i64, name: Option<&str>| QueryFacts {
        name: name.map(t::name),
        ..t::facts(at, 1, 0, Source::Forwarded)
    };
    telemetry.log.record(t::row(QueryFacts {
        block_name: Some(String::from("Ads.Example.")),
        ..question(1, Some("WWW.Example.COM."))
    }));
    telemetry.log.record(t::row(QueryFacts {
        name: Some(t::name("Home.Arpa.")),
        kind: Kind::Update,
        ..t::facts(2, 6, 0, Source::Local)
    }));
    telemetry
        .log
        .record(t::row(question(3, Some(r"A\.B.\195X\$."))));
    telemetry
        .log
        .record(t::row(question(4, Some("\u{dc}N\u{cf}.Example."))));
    telemetry.log.record(t::row(question(5, None)));
    drop(telemetry.writer);

    let connection = rusqlite::Connection::open(telemetry.store.path().unwrap()).unwrap();
    let mut statement = connection
        .prepare("SELECT name, block_name FROM queries ORDER BY id")
        .unwrap();
    let rows: Vec<(Option<String>, Option<String>)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let name = |text: &str| Some(String::from(text));
    assert_eq!(
        rows,
        [
            (name("www.example.com."), name("Ads.Example.")),
            (name("home.arpa."), None),
            (name(r"a\.b.\195x\$."), None),
            // A byte outside ASCII is written as its escape, as a name from the wire is, and
            // the letter between stays the only one folded.
            (name(r"\195\156n\195\143.example."), None),
            (None, None),
        ]
    );
}

/// Every string a caller hands over is cut to the bound before it joins the queue, and a
/// typed fact is bounded by its type: the longest name, a client or group name of its most
/// octets, an upstream and a state word are stored whole.
///
/// The bound is what makes a full queue bound memory, so a column added without a
/// `cut` is a column a caller can fill the queue with. `client_name` was that column
/// for one revision of this file. Found by review. The path is left out whole past its
/// bound, because a cut would leave JSON that does not parse. Break: drop a `cut` from
/// `QueryRow::new`, and its column comes back whole.
#[test]
fn a_caller_cannot_queue_a_string_past_the_bound() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    // Past the wider of the two bounds, so one string tests every column of text.
    let huge = "a".repeat(MAX_CHAIN_TEXT * 2);
    let most = "a".repeat(ClientName::MAX);

    telemetry.log.record(t::row(QueryFacts {
        client: Some(std::net::IpAddr::from([192, 0, 2, 10])),
        name: Some(t::longest_name(0)),
        client_name: Some(t::client(&most)),
        client_group: Some(t::group(&most)),
        upstream: Some(t::upstream(&format!("{}.example:853", "h".repeat(63)))),
        dnssec: Some(t::dnssec("indeterminate")),
        block_group: Some(t::group(&most)),
        block_list: Some(huge.clone()),
        block_rule: Some(huge.clone()),
        block_name: Some(huge.clone()),
        chain: Some(huge.clone()),
        // Past the bound of the path, which is left out whole rather than cut.
        path: Some("a".repeat(MAX_PATH_TEXT + 1)),
        ..t::facts(1_000, 1, 0, Source::Forwarded)
    }));
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 1);

    let answered = reader.between(0, 2_000, None, 10).unwrap();
    let stored = &answered.rows[0];
    for (column, held, whole) in [
        ("name", stored.name.as_deref(), 1004),
        (
            "client_name",
            stored.client_name.as_deref(),
            ClientName::MAX,
        ),
        (
            "client_group",
            stored.client_group.as_deref(),
            ClientName::MAX,
        ),
        ("upstream", stored.upstream.as_deref(), 63 + 12),
        ("dnssec", stored.dnssec.as_deref(), "indeterminate".len()),
        (
            "block_group",
            stored.block_group.as_deref(),
            ClientName::MAX,
        ),
    ] {
        assert_eq!(
            held.map(str::len),
            Some(whole),
            "{column} was not stored whole"
        );
    }
    assert_eq!(
        stored.block_list.as_deref().map(str::len),
        Some(MAX_ROW_TEXT),
        "block_list was not cut to the bound"
    );
    assert_eq!(
        stored.block_name.as_deref().map(str::len),
        Some(MAX_NAME_TEXT),
        "block_name was not cut to the name bound"
    );
    assert_eq!(stored.chain.as_deref().map(str::len), Some(MAX_CHAIN_TEXT));
    assert_eq!(stored.path, None, "a path past its bound was queued");
    // The rule holds a pattern, which is longer than a name.
    assert_eq!(
        stored.block_rule.as_deref().map(str::len),
        Some(MAX_RULE_TEXT)
    );
}

/// A rule as long as a pattern can be is stored whole.
///
/// The row bound cut it at 512 bytes, so two patterns that share a first half were one row
/// that names neither of them. Found by review.
#[test]
fn a_rule_the_length_of_a_pattern_is_not_cut() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let pattern = format!("^{}$", "a".repeat(MAX_RULE_TEXT - 2));

    telemetry.log.record(t::row(QueryFacts {
        block_rule: Some(pattern.clone()),
        ..row(1_000, "192.0.2.10", "ads.example.com")
    }));
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 1);

    let answered = reader.between(0, 2_000, None, 10).unwrap();
    assert_eq!(answered.rows[0].block_rule.as_deref(), Some(&*pattern));
}

/// A name as long as its presentation form goes is stored whole.
///
/// The row bound cut a name at 512 characters, and a name of escaped bytes is about two
/// thousand. So the column named half a name, and a cut inside `\255` named a different one.
/// The alias chain column made that worse: a chain too long for its own bound is left out,
/// and the row's fallback is this column. Found by review.
#[test]
fn a_name_the_length_of_its_escaped_form_is_not_cut() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    // The longest name there is, in its longest form. A name is 255 wire bytes, and four
    // labels of 63, 63, 63 and 61 bytes spend all of them with their length bytes and the
    // root. Each of those 250 bytes writes as four characters, and the dots and the trailing
    // dot add four more, which is 1004.
    //
    // The first version built 999 characters and left the trailing dot off, so a bound
    // reduced to 1000 passed it while cutting a real name inside an escape. Found by review.
    let labels = [63, 63, 63, 61].map(|bytes| "\\000".repeat(bytes));
    let escaped = format!("{}.", labels.join("."));
    assert_eq!(escaped.len(), 1004, "the longest a name reaches");
    assert!(
        escaped.len() > MAX_ROW_TEXT,
        "past the bound of a short column"
    );
    assert!(
        escaped.len() <= MAX_NAME_TEXT,
        "the name bound holds the longest name whole"
    );

    telemetry.log.record(t::row(QueryFacts {
        block_name: Some(escaped.clone()),
        ..row(1_000, "192.0.2.10", &escaped)
    }));
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 1);

    let answered = reader.between(0, 2_000, None, 10).unwrap();
    assert_eq!(answered.rows[0].name.as_deref(), Some(&*escaped));
    assert_eq!(answered.rows[0].block_name.as_deref(), Some(&*escaped));
}

/// A policy other than the default is written and read back as what it was.
#[test]
fn a_bypassed_rows_policy_is_written_and_read_back() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());

    telemetry.log.record(t::row(QueryFacts {
        policy: PolicyState::Bypassed,
        ..row(1_000, "192.0.2.10", "example.com")
    }));
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 1);

    let answered = reader.between(0, 2_000, None, 10).unwrap();
    assert_eq!(answered.rows[0].policy, PolicyState::Bypassed);
}

/// The question this log exists for: everything one client asked between two
/// moments.
#[test]
fn one_clients_queries_come_back_in_a_range() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());

    telemetry
        .log
        .record(t::row(row(1_000, "192.0.2.10", "one.example.")));
    telemetry
        .log
        .record(t::row(row(2_000, "192.0.2.11", "two.example.")));
    telemetry
        .log
        .record(t::row(row(3_000, "192.0.2.10", "three.example.")));
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 3);

    let mine = reader
        .between(0, 4_000, Some("192.0.2.10".parse().unwrap()), 10)
        .unwrap();
    let names: Vec<String> = mine
        .rows
        .iter()
        .filter_map(|row| row.name.clone())
        .collect();
    assert_eq!(names, ["three.example.", "one.example."], "newest first");

    let narrow = reader
        .between(2_500, 4_000, Some("192.0.2.10".parse().unwrap()), 10)
        .unwrap();
    assert_eq!(narrow.rows.len(), 1);
}

/// A full queue drops rather than waits, and says how many.
///
/// The writer is held off by a reader that never returns, which is the only
/// way to fill the queue on purpose. What matters is that `record` returned
/// every time.
#[test]
fn a_full_queue_drops_rather_than_waiting() {
    let (rows, waiting) = std::sync::mpsc::sync_channel(2);
    let log = QueryLog {
        rows,
        dropped: Arc::new(Dropped::default()),
        stage: Arc::new(Stage::new(Lifecycle::Ready)),
        live: Arc::default(),
        seen: Arc::default(),
        feed: None,
    };

    for at in 0..100 {
        log.record(t::row(row(at, "192.0.2.10", "flood.example")));
    }

    assert!(log.dropped() >= 90, "it dropped {}", log.dropped());
    // And the two that fit are still there to be written.
    assert!(waiting.try_recv().is_ok());
}

/// A range that overlaps dropped rows says so, because an answer that looks
/// complete and is not is worse than one that admits the gap.
#[test]
fn a_range_with_drops_reports_them() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());

    // What a full queue leaves behind: the counter moved, and the writer
    // writes that down on its next pass.
    for _ in 0..17 {
        telemetry.log.dropped.record(1_000);
    }
    telemetry
        .log
        .record(t::row(row(now_millis(), "192.0.2.10", "after.example")));

    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 1);
    let stop = Instant::now() + Duration::from_secs(10);
    let mut answered = reader.between(0, i64::MAX, None, 10).unwrap();
    while answered.dropped_in_range == 0 && Instant::now() < stop {
        std::thread::sleep(Duration::from_millis(20));
        answered = reader.between(0, i64::MAX, None, 10).unwrap();
    }
    assert_eq!(answered.dropped_in_range, 17);
}

/// Rows past the age limit go, oldest first.
#[test]
fn retention_by_age_removes_the_oldest() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(
        dir.path(),
        Retention {
            max_age: Duration::from_secs(60),
            ..Retention::default()
        },
    );

    let now = now_millis();
    telemetry
        .log
        .record(t::row(row(now - 120_000, "192.0.2.10", "old.example.")));
    telemetry
        .log
        .record(t::row(row(now, "192.0.2.10", "new.example.")));
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 2);

    // Pruning is on a timer, so this asks for it directly rather than waiting
    // a minute. What it proves is the rule, not the timer.
    {
        let connection = open(
            telemetry.store.path().unwrap(),
            Durability::Relaxed,
            MIGRATIONS,
        )
        .unwrap();
        prune(
            &connection,
            Retention {
                max_age: Duration::from_secs(60),
                ..Retention::default()
            },
            telemetry.store.path().unwrap(),
        );
    }

    let left = reader.between(0, i64::MAX, None, 10).unwrap();
    let names: Vec<String> = left
        .rows
        .iter()
        .filter_map(|row| row.name.clone())
        .collect();
    assert_eq!(names, ["new.example."], "the old row was kept or both went");
}

/// A gap is recorded against the interval it fell in, not the moment the
/// writer noticed it.
///
/// A range over the drop's own time must say it is incomplete, and a range
/// after it must not. Found by review: the first version timestamped the
/// bookkeeping.
#[test]
fn a_gap_belongs_to_the_interval_it_fell_in() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());

    // Dropped at a moment long past, which is nothing like now.
    telemetry.log.dropped.record(1_000);
    telemetry.log.dropped.record(1_500);
    telemetry
        .log
        .record(t::row(row(now_millis(), "192.0.2.10", "after.example")));

    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 1);
    let stop = Instant::now() + Duration::from_secs(10);
    let mut inside = reader.between(900, 1_600, None, 10).unwrap();
    while inside.dropped_in_range == 0 && Instant::now() < stop {
        std::thread::sleep(Duration::from_millis(20));
        inside = reader.between(900, 1_600, None, 10).unwrap();
    }
    assert_eq!(
        inside.dropped_in_range, 2,
        "the gap is not where it happened"
    );

    let elsewhere = reader.between(5_000, 9_000, None, 10).unwrap();
    assert_eq!(
        elsewhere.dropped_in_range, 0,
        "an interval with no drops in it was reported as incomplete"
    );
}

/// Rows in the queue when the last sender goes are written, not lost.
///
/// Dropping the handles is what a shutdown is, and a shutdown that threw away
/// what was queued would lose the last half second of every run.
#[test]
fn what_is_queued_at_shutdown_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let path = {
        let telemetry = opened(dir.path(), Retention::default());
        for at in 0..50 {
            telemetry
                .log
                .record(t::row(row(1_000 + at, "192.0.2.10", "closing.example")));
        }
        let path = telemetry.store.path().unwrap().to_path_buf();
        // The log goes first, which closes the queue, and then the writer is
        // joined by its own `Drop`.
        drop(telemetry.log);
        drop(telemetry.writer);
        path
    };

    let store = TelemetryStore {
        file: Arc::new(std::sync::OnceLock::from(mount::StoreFile::at(path))),
        limits: Arc::new(Limits::new(Retention::default())),
        privacy: Arc::new(Switches::default()),
        stage: Arc::new(Stage::new(Lifecycle::Ready)),
        live: Arc::default(),
    };
    let reader = store.reader().unwrap();
    assert_eq!(reader.count().unwrap(), 50, "rows in flight were lost");
}

/// Rows past the size limit go, oldest first, and the file comes back inside
/// it. This is the limit that protects the machine.
#[test]
fn retention_by_size_brings_the_file_back_inside_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    // Small enough that a few thousand rows pass it, and above what an empty
    // database with its indexes already costs.
    let limit = Retention {
        max_bytes: 200 * 1024,
        ..Retention::default()
    };
    let telemetry = opened(dir.path(), limit);

    // Fewer rows than the queue is deep, so none is dropped, and a long name
    // in each so the file passes the limit anyway.
    let name = format!("{}.filling.example", "a".repeat(200));
    let now = now_millis();
    for n in 0..3_000 {
        telemetry
            .log
            .record(t::row(row(now - i64::from(n), "192.0.2.10", &name)));
    }
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 3_000);
    let before = reader.count().unwrap();

    // The writer goes first, so what follows is the only connection open.
    // Pruning is the writer's job in production and it runs on a timer; this
    // asks for it directly, because a test that waited a minute would be
    // testing the timer.
    let path = telemetry.store.path().unwrap().to_path_buf();
    drop(reader);
    drop(telemetry.log);
    drop(telemetry.writer);

    let connection = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    assert!(
        live_bytes(&connection, &path) > limit.max_bytes,
        "the test did not fill the database: {} bytes",
        live_bytes(&connection, &path)
    );
    prune(&connection, limit, &path);

    assert!(
        live_bytes(&connection, &path) <= limit.max_bytes,
        "{} bytes of data, over a limit of {}",
        live_bytes(&connection, &path),
        limit.max_bytes
    );

    let left: i64 = connection
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    assert!(
        u64::try_from(left).unwrap_or(0) < before,
        "nothing was pruned"
    );

    // Oldest first: what is left is the newest, so the oldest timestamp that
    // remains is above the oldest that was written.
    if left > 0 {
        let oldest: i64 = connection
            .query_row("SELECT MIN(at) FROM queries", [], |row| row.get(0))
            .unwrap();
        assert!(oldest > now - 3_000, "it pruned the newest rows");
    }
}

/// A reader cannot write, however the statement is spelled.
#[test]
fn the_reading_connection_is_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let reader = telemetry.store.reader().unwrap();

    let refused = reader
        .connection
        .execute("DELETE FROM queries", [])
        .expect_err("a read-only connection cannot write");
    assert!(refused.to_string().contains("read"), "{refused}");
}

/// A row from before the column reads as a question, and a row of an update beside it reads as
/// one, through the reader.
#[test]
fn a_database_from_before_the_kind_column_upgrades() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    {
        // Migration 9 is the one that adds `kind`.
        let connection = open(&path, Durability::Relaxed, &MIGRATIONS[..8]).unwrap();
        connection
            .execute(
                "INSERT INTO queries (at, client, qtype, rcode, answers, elapsed_us, source)
                     VALUES (1000, '192.0.2.10', 1, 0, 0, 0, 'forwarded')",
                [],
            )
            .unwrap();
    }

    let telemetry = opened(dir.path(), Retention::default());
    telemetry.log.record(t::row(QueryFacts {
        kind: Kind::Update,
        ..t::facts(1_500, 6, 5, Source::Local)
    }));
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 2);
    let rows = reader.between(0, 2_000, None, 10).unwrap().rows;
    let kinds: Vec<Kind> = rows.iter().map(|row| row.kind).collect();
    assert_eq!(kinds, [Kind::Update, Kind::Query], "newest first");
}

/// A kind of request this build does not know is a refusal, as an unknown source is.
#[test]
fn a_kind_this_build_does_not_know_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    {
        let connection = open(
            telemetry.store.path().unwrap(),
            Durability::Relaxed,
            MIGRATIONS,
        )
        .unwrap();
        connection
            .execute(
                "INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source, kind)
                     VALUES (1000, 1, 0, 0, 0, 'forwarded', 'transfer')",
                [],
            )
            .unwrap();
    }

    let reader = telemetry.store.reader().unwrap();
    let error = reader
        .between(0, 2_000, None, 10)
        .expect_err("the kind is unknown");
    assert!(error.to_string().contains("transfer"), "{error}");
}

/// Each transport and each value of the AA bit is written and read back as itself, and a
/// row with neither reads none. Break: write `transport` in another case, or read
/// `authoritative` from the wrong column, and a row comes back otherwise.
#[test]
fn the_transport_and_the_aa_bit_read_back() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let transports = [
        Transport::Udp,
        Transport::Tcp,
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
        Transport::Http3,
    ];
    let mut expected = Vec::new();
    for (at, transport) in (1_000..).zip(transports) {
        telemetry.log.record(t::row(QueryFacts {
            transport: Some(transport),
            authoritative: Some(at % 2 == 0),
            ..t::facts(at, 1, 0, Source::Local)
        }));
        expected.push((Some(transport), Some(at % 2 == 0)));
    }
    telemetry
        .log
        .record(t::row(t::facts(1_006, 1, 0, Source::Forwarded)));
    expected.push((None, None));

    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 7);
    let mut read = reader.between(0, 2_000, None, 10).unwrap().rows;
    read.reverse();
    let between: Vec<(Option<Transport>, Option<bool>)> = read
        .iter()
        .map(|row| (row.transport, row.authoritative))
        .collect();
    assert_eq!(between, expected);
    let page = reader
        .page(0, 2_000, None, Cursor::Newest, 10)
        .unwrap()
        .rows;
    let paged: Vec<(Option<Transport>, Option<bool>)> = page
        .iter()
        .rev()
        .map(|logged| (logged.row.transport, logged.row.authoritative))
        .collect();
    assert_eq!(paged, expected);
}

/// Each transport stands at its own place in the list, and its label reads back as itself.
/// With [`transport_index`], which has no catch-all, the list holds every transport. Break:
/// leave one out of the list, and its index points at another.
#[test]
fn every_transport_reads_back_from_its_label() {
    for (place, transport) in TRANSPORTS.into_iter().enumerate() {
        assert_eq!(transport_index(transport), place, "{transport:?}");
        assert_eq!(transport_of(transport.label()), Some(transport));
    }
    assert_eq!(transport_of("UDP"), None);
    assert_eq!(transport_of("h3"), Some(Transport::Http3));
    assert_eq!(transport_of("http3"), None);
}

/// The transport follows `store_clients` on each path the address follows: the writer of a row
/// queued before the switch went off, the count, and the redaction. The AA bit follows
/// neither switch. The maintainer chose this on 2026-11-02. Breaks: drop the filter in
/// `write_batch`, and the last row keeps `https`. Leave the column out of the redaction, and
/// the count stays at 1.
#[test]
fn the_transport_follows_the_switch_that_the_client_follows() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let alone = |at| {
        t::row(QueryFacts {
            transport: Some(Transport::Https),
            authoritative: Some(true),
            ..t::facts(at, 1, 0, Source::Local)
        })
    };
    telemetry.log.record(alone(1_000));
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 1);
    // A row whose only client column is the transport still counts.
    assert_eq!(telemetry.store.carrying(Column::Client).unwrap(), 1);
    telemetry
        .log
        .redact(Column::Client, false, "alice", UnixMillis::new(3000))
        .unwrap();
    assert_eq!(telemetry.store.carrying(Column::Client).unwrap(), 0);

    // Clients off, then a row made while they were on.
    telemetry.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: true,
            store_clients: false,
        },
    );
    telemetry.log.record(alone(1_100));
    drop(telemetry.writer);
    let rows = reader.between(0, 2_000, None, 10).unwrap().rows;
    assert_eq!(rows.len(), 2, "a row went with its transport");
    let facts: Vec<_> = rows
        .iter()
        .map(|row| (row.transport, row.authoritative))
        .collect();
    assert_eq!(facts, [(None, Some(true)), (None, Some(true))]);
}

/// A transport this build does not know is refused as an unknown source is, and a page passes
/// over the row and counts it, so one such row does not stop a walk. Break: read the word as
/// absent, and the row reads as one of an older build.
#[test]
fn a_transport_this_build_does_not_know_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    {
        let connection = open(
            telemetry.store.path().unwrap(),
            Durability::Relaxed,
            MIGRATIONS,
        )
        .unwrap();
        connection
            .execute(
                "INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source, transport)
                     VALUES (1000, 1, 0, 0, 0, 'forwarded', 'doq3'),
                            (1001, 1, 0, 0, 0, 'forwarded', 'udp')",
                [],
            )
            .unwrap();
    }

    let reader = telemetry.store.reader().unwrap();
    let error = reader
        .between(0, 2_000, None, 10)
        .expect_err("the transport is unknown");
    assert!(error.to_string().contains("doq3"), "{error}");
    let page = reader.page(0, 2_000, None, Cursor::Newest, 10).unwrap();
    assert_eq!(page.unreadable, 1);
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.rows[0].row.transport, Some(Transport::Udp));
}

/// A source this build does not know is a refusal rather than a guess.
#[test]
fn a_source_this_build_does_not_know_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    {
        let connection = open(
            telemetry.store.path().unwrap(),
            Durability::Relaxed,
            MIGRATIONS,
        )
        .unwrap();
        connection
            .execute(
                "INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source)
                     VALUES (1000, 1, 0, 0, 0, 'from-the-future')",
                [],
            )
            .unwrap();
    }

    let reader = telemetry.store.reader().unwrap();
    let error = reader
        .between(0, 2_000, None, 10)
        .expect_err("the source is unknown");
    assert!(error.to_string().contains("from-the-future"), "{error}");
}

/// The same, for a policy this build does not know.
#[test]
fn a_policy_this_build_does_not_know_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    {
        let connection = open(
            telemetry.store.path().unwrap(),
            Durability::Relaxed,
            MIGRATIONS,
        )
        .unwrap();
        connection
            .execute(
                "INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source, policy)
                     VALUES (1000, 1, 0, 0, 0, 'local', 'from-the-future')",
                [],
            )
            .unwrap();
    }

    let reader = telemetry.store.reader().unwrap();
    let error = reader
        .between(0, 2_000, None, 10)
        .expect_err("the policy is unknown");
    assert!(error.to_string().contains("from-the-future"), "{error}");
}

/// A database from before `policy` existed upgrades cleanly, and the row it already held
/// reads back with the column's default rather than a refusal.
#[test]
fn a_database_from_before_the_policy_column_upgrades() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    {
        // Migration 4 is the one that adds `policy`, so opening at only the first three
        // is a database from before it existed.
        let connection = open(&path, Durability::Relaxed, &MIGRATIONS[..3]).unwrap();
        connection
            .execute(
                "INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source)
                     VALUES (1000, 1, 0, 0, 0, 'forwarded')",
                [],
            )
            .unwrap();
    }

    let telemetry = opened(dir.path(), Retention::default());
    let rows = telemetry
        .store
        .reader()
        .unwrap()
        .between(0, 2_000, None, 10)
        .unwrap()
        .rows;
    assert_eq!(
        rows.len(),
        1,
        "the row from before the migration went missing"
    );
    assert_eq!(
        rows[0].policy,
        PolicyState::Applied,
        "a row with no way to know otherwise reads the default"
    );
}

/// The same, for the column that names the client.
///
/// It reads back absent rather than `default`, which is the honest answer: nothing
/// recorded who asked, and the `default` client is a fact this build would be inventing.
#[test]
fn a_database_from_before_the_client_name_column_upgrades() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    {
        // Migration 5 is the one that adds `client_name`, so opening at only the first
        // four is a database from before it existed.
        let connection = open(&path, Durability::Relaxed, &MIGRATIONS[..4]).unwrap();
        connection
            .execute(
                "INSERT INTO queries (at, client, qtype, rcode, answers, elapsed_us, source)
                     VALUES (1000, '192.0.2.9', 1, 0, 0, 0, 'forwarded')",
                [],
            )
            .unwrap();
    }

    let telemetry = opened(dir.path(), Retention::default());
    let rows = telemetry
        .store
        .reader()
        .unwrap()
        .between(0, 2_000, None, 10)
        .unwrap()
        .rows;
    assert_eq!(
        rows.len(),
        1,
        "the row from before the migration went missing"
    );
    assert_eq!(rows[0].client_name, None);
    assert!(rows[0].client.is_some(), "the address it did hold is there");
}

/// The same, for the column that names the kind of rule.
///
/// Absent rather than a word, and with no default, unlike `policy`. `applied` was the truth
/// about every older row, and no build wrote a kind of rule before this column existed.
#[test]
fn a_database_from_before_the_block_origin_column_upgrades() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    {
        // Migration 6 is the one that adds `block_origin`, so opening at only the first five
        // is a database from before it existed.
        let connection = open(&path, Durability::Relaxed, &MIGRATIONS[..5]).unwrap();
        connection
            .execute(
                "INSERT INTO queries
                         (at, qtype, rcode, answers, elapsed_us, source, block_list, block_rule)
                     VALUES (1000, 1, 0, 0, 0, 'blocked', 'ours', '*.ads.example.com')",
                [],
            )
            .unwrap();
    }

    let telemetry = opened(dir.path(), Retention::default());
    let rows = telemetry
        .store
        .reader()
        .unwrap()
        .between(0, 2_000, None, 10)
        .unwrap()
        .rows;
    assert_eq!(
        rows.len(),
        1,
        "the row from before the migration went missing"
    );
    assert_eq!(rows[0].block_origin, None);
    assert_eq!(
        rows[0].block_list.as_deref(),
        Some("ours"),
        "the list it did hold is there"
    );
}

// A new value of `Source` stops the match in `named` from building, and that match stands
// beside `Source::ALL` so the list gains the value too.
const fn named(source: Source) -> bool {
    match source {
        Source::Cache
        | Source::Stale
        | Source::Synthesized
        | Source::Forwarded
        | Source::Recursed
        | Source::Local
        | Source::Blocked => true,
    }
}

/// Every `Source` value reads back from its label, `synthesized` among them.
#[test]
fn every_source_reads_back_from_its_label() {
    assert_eq!(Source::Synthesized.label(), "synthesized");
    for source in Source::ALL {
        assert!(named(source));
        assert_eq!(Source::from_label(source.label()), Some(source));
    }
    assert_eq!(Source::from_label(""), None);
}

/// `manual/server/query-log.md` names every source a row can hold, so a new one cannot go unnamed.
#[test]
fn the_manual_names_every_source() {
    let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("the workspace root is two directories up")
        .join("manual/server/query-log.md");
    let text = std::fs::read_to_string(&page).expect("the manual page is there");
    for source in Source::ALL {
        let word = format!("`{}`", source.label());
        assert!(text.contains(&word), "the manual does not name {word}");
    }
}

/// Every `BlockOrigin` value reads back as itself, and a word this build does not know is
/// refused rather than read as an unblocked query.
#[test]
fn a_block_origin_reads_back_as_itself() {
    // The words themselves, and not only the round trip. Two labels swapped in both
    // directions still round trip, and an operator reads this column as text.
    assert_eq!(BlockOrigin::Source.label(), "source");
    assert_eq!(BlockOrigin::Baseline.label(), "baseline");
    assert_eq!(BlockOrigin::Group.label(), "group");
    assert_eq!(BlockOrigin::Regex.label(), "regex");
    assert_eq!(BlockOrigin::Canary.label(), "canary");
    assert_eq!(BlockOrigin::PrivateRelay.label(), "private-relay");
    for origin in [
        BlockOrigin::Source,
        BlockOrigin::Baseline,
        BlockOrigin::Group,
        BlockOrigin::Regex,
        BlockOrigin::Canary,
        BlockOrigin::PrivateRelay,
    ] {
        assert_eq!(BlockOrigin::from_label(origin.label()), Some(origin));
    }
    assert_eq!(
        BlockOrigin::from_label("cname"),
        None,
        "a later feature's word"
    );
    assert_eq!(BlockOrigin::from_label(""), None);

    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    telemetry.log.record(t::row(QueryFacts {
        block_origin: Some(BlockOrigin::Group),
        block_rule: Some(String::from("*.ads.example.com")),
        client_name: Some(t::client("kids-tablet")),
        ..row(1_000, "192.0.2.10", "ads.example.com")
    }));
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 1);
    let rows = reader.between(0, 2_000, None, 10).unwrap().rows;
    assert_eq!(rows[0].block_origin, Some(BlockOrigin::Group));
    assert_eq!(rows[0].client_name.as_deref(), Some("kids-tablet"));

    // A client filter is a second SELECT with its own column list, so it is read as well.
    // Two text columns at the end of that list, each holding a different word, is what a
    // swapped index shows up in. Found by review.
    let filtered = reader
        .between(0, 2_000, Some("192.0.2.10".parse().unwrap()), 10)
        .unwrap()
        .rows;
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].block_origin, Some(BlockOrigin::Group));
    assert_eq!(filtered[0].client_name.as_deref(), Some("kids-tablet"));
    assert_eq!(filtered[0].block_rule.as_deref(), Some("*.ads.example.com"));
}

/// A word a newer build wrote is refused rather than read as a query nobody blocked.
///
/// The same rule `policy` follows. A row that drops the word says an unblocked query, which
/// is a statement of somebody else's choosing.
#[test]
fn a_block_origin_this_build_does_not_know_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    {
        let connection = open(
            telemetry.store.path().unwrap(),
            Durability::Relaxed,
            MIGRATIONS,
        )
        .unwrap();
        connection
            .execute(
                "INSERT INTO queries
                         (at, qtype, rcode, answers, elapsed_us, source, block_origin)
                     VALUES (1000, 1, 0, 0, 0, 'blocked', 'from-the-future')",
                [],
            )
            .unwrap();
    }

    let reader = telemetry.store.reader().unwrap();
    let error = reader
        .between(0, 2_000, None, 10)
        .expect_err("the origin is unknown");
    assert!(error.to_string().contains("from-the-future"), "{error}");
}

/// A row from before the column reads as `None`. The builds before it sent codes and did
/// not record them, so an empty list would say something nobody knows.
#[test]
fn a_database_from_before_the_extended_errors_column_upgrades() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    {
        // Migration 7 is the one that adds `extended_errors`.
        let connection = open(&path, Durability::Relaxed, &MIGRATIONS[..6]).unwrap();
        connection
            .execute(
                "INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source)
                     VALUES (1000, 1, 2, 0, 0, 'forwarded')",
                [],
            )
            .unwrap();
    }

    let telemetry = opened(dir.path(), Retention::default());
    let rows = telemetry
        .store
        .reader()
        .unwrap()
        .between(0, 2_000, None, 10)
        .unwrap()
        .rows;
    assert_eq!(
        rows.len(),
        1,
        "the row from before the migration went missing"
    );
    assert_eq!(
        rows[0].extended_errors, None,
        "a row nobody recorded codes for read as a row with none"
    );
}

/// A row from before the column reads with no relay, and a new row beside it keeps one.
#[test]
fn a_database_from_before_the_via_column_upgrades() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    {
        // Migration 8 is the one that adds `via`.
        let connection = open(&path, Durability::Relaxed, &MIGRATIONS[..7]).unwrap();
        connection
            .execute(
                "INSERT INTO queries (at, client, qtype, rcode, answers, elapsed_us, source)
                     VALUES (1000, '192.0.2.10', 1, 0, 0, 0, 'forwarded')",
                [],
            )
            .unwrap();
    }

    let telemetry = opened(dir.path(), Retention::default());
    telemetry.log.record(t::row(QueryFacts {
        via: Some(std::net::IpAddr::from([10, 0, 0, 5])),
        ..row(1_500, "192.0.2.10", "www.example.com")
    }));
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 2);
    let rows = reader.between(0, 2_000, None, 10).unwrap().rows;
    assert_eq!(rows[1].via, None, "the row from before the migration");
    assert_eq!(rows[0].via, Some(std::net::IpAddr::from([10, 0, 0, 5])));
}

/// The codes read back in the order they were written, through both SELECTs, and with both
/// privacy switches off. The column holds the numbers as `6,3,15`.
#[test]
fn extended_errors_read_back_in_their_order() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    telemetry.store.privacy.set(crate::Privacy {
        store_names: false,
        store_clients: false,
    });
    telemetry.log.record(t::row(QueryFacts {
        extended_errors: Some(t::codes(vec![6, 3, 15])),
        block_origin: Some(BlockOrigin::Source),
        ..row(1_000, "192.0.2.10", "ads.example.com")
    }));
    telemetry.log.record(t::row(QueryFacts {
        extended_errors: Some(t::codes(Vec::new())),
        ..row(1_500, "192.0.2.10", "www.example.com")
    }));
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 2);

    let rows = reader.between(0, 2_000, None, 10).unwrap().rows;
    assert_eq!(rows[1].extended_errors, Some(vec![6, 3, 15]));
    assert_eq!(
        rows[0].extended_errors,
        Some(Vec::new()),
        "a row with no code holds none, which is not the same as nobody recording it"
    );
    let stored: String = rusqlite::Connection::open(telemetry.store.path().unwrap())
        .unwrap()
        .query_row(
            "SELECT extended_errors FROM queries WHERE at = 1000",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored, "6,3,15");

    // The client filter is a second SELECT with its own column list. With `store_clients`
    // off no row holds an address, so this reads with the switch on again.
    telemetry.store.privacy.set(crate::Privacy::STORE_ALL);
    telemetry.log.record(t::row(QueryFacts {
        extended_errors: Some(t::codes(vec![9])),
        ..row(1_800, "192.0.2.11", "broken.example.com")
    }));
    // A caller that hands over more codes than a row holds gets the first of them.
    telemetry.log.record(t::row(QueryFacts {
        extended_errors: Some(t::codes((0..1000).collect())),
        ..row(1_900, "192.0.2.12", "many.example.com")
    }));
    wait_for_rows(&reader, 4);
    let filtered = reader
        .between(0, 2_000, Some("192.0.2.11".parse().unwrap()), 10)
        .unwrap()
        .rows;
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].extended_errors, Some(vec![9]));
    assert_eq!(filtered[0].block_origin, None);
    let many = reader
        .between(0, 2_000, Some("192.0.2.12".parse().unwrap()), 10)
        .unwrap()
        .rows;
    assert_eq!(
        many[0].extended_errors,
        Some((0..64).collect::<Vec<u16>>()),
        "{MAX_ROW_CODES} codes at most"
    );
}

/// Text that is not a list of numbers is refused, like an origin this build does not know.
#[test]
fn extended_errors_this_build_cannot_read_are_refused() {
    assert_eq!(codes_of(""), Some(Vec::new()));
    assert_eq!(codes_of("22"), Some(vec![22]));
    assert_eq!(codes_of("6,,3"), None);
    assert_eq!(codes_of("6,70000"), None, "past a u16");
    assert_eq!(codes_text(&[]), "");
    assert_eq!(codes_text(&t::codes(vec![33, 33])), "33,33");

    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    {
        let connection = open(
            telemetry.store.path().unwrap(),
            Durability::Relaxed,
            MIGRATIONS,
        )
        .unwrap();
        connection
            .execute(
                "INSERT INTO queries
                         (at, qtype, rcode, answers, elapsed_us, source, extended_errors)
                     VALUES (1000, 1, 0, 0, 0, 'forwarded', '6;stale')",
                [],
            )
            .unwrap();
    }
    let error = telemetry
        .store
        .reader()
        .unwrap()
        .between(0, 2_000, None, 10)
        .expect_err("the codes are unreadable");
    assert!(error.to_string().contains("6;stale"), "{error}");
}

/// The counters a test reads, by name and labels, for a recorder installed on its thread.
#[derive(Default)]
pub(super) struct Tally {
    counts: std::sync::Mutex<std::collections::HashMap<String, Arc<AtomicU64>>>,
}

impl Tally {
    pub(super) fn of(&self, key: &str) -> u64 {
        self.counts
            .lock()
            .unwrap()
            .get(key)
            .map_or(0, |count| count.load(Ordering::Relaxed))
    }
}

impl metrics::Recorder for Tally {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let labels: Vec<String> = key
            .labels()
            .map(|label| format!("{}={}", label.key(), label.value()))
            .collect();
        let name = format!("{}{{{}}}", key.name(), labels.join(","));
        let mut counts = self.counts.lock().unwrap();
        metrics::Counter::from_arc(Arc::clone(counts.entry(name).or_default())
            as Arc<dyn metrics::CounterFn + Send + Sync>)
    }

    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }

    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// Each lost row counts under the reason it was lost for: a full queue, a writer that has
/// ended, and a batch that did not commit. Breaks: one reason for two causes, or no label.
#[test]
fn each_lost_row_counts_under_its_reason() {
    let tally = Tally::default();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    // A table gone under the writer, so a batch cannot commit.
    connection.execute_batch("DROP TABLE queries").unwrap();

    metrics::with_local_recorder(&tally, || {
        let (rows, waiting) = std::sync::mpsc::sync_channel(1);
        let log = QueryLog {
            rows,
            dropped: Arc::default(),
            stage: Arc::new(Stage::new(Lifecycle::Ready)),
            live: Arc::default(),
            seen: Arc::default(),
            feed: None,
        };
        // The first fills the queue, and the next two find it full.
        for at in [1, 2, 3] {
            log.record(t::row(t::facts(at, 1, 0, Source::Forwarded)));
        }
        // The writer has ended, so the next one has nothing to go to.
        drop(waiting);
        log.record(t::row(t::facts(4, 1, 0, Source::Forwarded)));

        let mut batch = vec![
            t::row(t::facts(5, 1, 0, Source::Forwarded)),
            t::row(t::facts(6, 1, 0, Source::Forwarded)),
            t::row(t::facts(7, 1, 0, Source::Forwarded)),
        ];
        write_and_clear(
            &connection,
            &mut batch,
            &Arc::default(),
            &Switches::default(),
            &Live::default(),
        );
        assert!(batch.is_empty(), "the batch is spent either way");
    });

    let of = |reason: &str| tally.of(&format!("dns_querylog_dropped_total{{reason={reason}}}"));
    assert_eq!(of("queue_full"), 2);
    assert_eq!(of("log_off"), 1);
    assert_eq!(of("write_failed"), 3);
    assert_eq!(
        tally.of("dns_querylog_dropped_total{}"),
        0,
        "no drop without a reason"
    );
}

/// A batch that does not commit in the drain of the stop counts under `write_failed`, and
/// never without a reason. Break: the drain counting with no label, or as `queue_full`.
#[test]
fn a_batch_that_fails_at_the_stop_counts_as_write_failed() {
    let tally = Tally::default();
    let dir = tempfile::tempdir().unwrap();
    let mut connection = open(&dir.path().join(FILE), Durability::Relaxed, MIGRATIONS).unwrap();
    connection.execute_batch("DROP TABLE queries").unwrap();
    let (rows, waiting) = std::sync::mpsc::sync_channel(4);
    for at in [1, 2] {
        rows.send(Work::Row(t::row(t::facts(at, 1, 0, Source::Forwarded))))
            .unwrap();
    }

    let (dropped, privacy, live) = (Arc::default(), Switches::default(), Live::default());
    let stage = Stage::new(Lifecycle::Ready);
    let mut sink = Sink {
        connection: &mut connection,
        dropped: &dropped,
        privacy: &privacy,
        live: &live,
        memory: None,
        stage: &stage,
        refused: std::cell::Cell::new(false),
        counts: std::cell::RefCell::default(),
    };
    metrics::with_local_recorder(&tally, || {
        drain(
            &mut sink,
            &waiting,
            &mut scrub::Scrub::owed_at_start(),
            &mut folding::Folding::new(
                &dir.path().join(FILE),
                Arc::new(Limits::new(Retention::default())),
            ),
            &dir.path().join(FILE),
        );
    });

    assert_eq!(
        tally.of("dns_querylog_dropped_total{reason=write_failed}"),
        2
    );
    assert_eq!(tally.of("dns_querylog_dropped_total{reason=queue_full}"), 0);
    assert_eq!(
        tally.of("dns_querylog_dropped_total{}"),
        0,
        "no drop without a reason"
    );
}

/// The names follow the rule `pipeline::telemetry` sets, which this crate
/// cannot depend on and must not contradict.
#[test]
fn every_metric_name_follows_the_convention() {
    for name in [
        telemetry::ROWS,
        telemetry::DROPPED,
        telemetry::BYTES,
        telemetry::SEGMENTS,
        telemetry::FRAMES,
        telemetry::SYNC_SECONDS,
        telemetry::WAL_BYTES,
        telemetry::SCRUB_PENDING,
        telemetry::SCRUBS,
    ] {
        assert!(name.starts_with("dns_"), "{name} lacks the prefix");
        assert!(
            name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
            "{name} is not lowercase with underscores"
        );
    }
    assert!(telemetry::ROWS.ends_with("_total"), "a counter says so");
    assert!(telemetry::DROPPED.ends_with("_total"), "a counter says so");
    assert!(!telemetry::BYTES.ends_with("_total"), "a gauge does not");
    assert!(!telemetry::SEGMENTS.ends_with("_total"), "a gauge does not");
    assert!(telemetry::FRAMES.ends_with("_total"), "a counter says so");
    assert!(
        telemetry::SYNC_SECONDS.ends_with("_seconds"),
        "a histogram of time says its unit"
    );
    assert!(
        !telemetry::WAL_BYTES.ends_with("_total"),
        "a gauge does not"
    );
    assert!(
        !telemetry::SCRUB_PENDING.ends_with("_total"),
        "a gauge does not"
    );
    assert!(telemetry::SCRUBS.ends_with("_total"), "a counter says so");
}

/// Two rows written in one millisecond come back in a fixed order, so a caller
/// paging through a range sees each of them once.
#[test]
fn rows_in_one_millisecond_have_an_order() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    for name in ["first", "second", "third"] {
        telemetry.log.record(t::row(QueryFacts {
            name: Some(t::name(name)),
            ..t::facts(1000, 1, 0, Source::Cache)
        }));
    }
    drop(telemetry.writer);

    let reader = telemetry.store.reader().unwrap();
    let all = reader.between(0, i64::MAX, None, 10).unwrap().rows;
    assert_eq!(all.len(), 3);

    // The same question twice gives the same order, and a page of one is the
    // first of that order.
    let again = reader.between(0, i64::MAX, None, 10).unwrap().rows;
    assert_eq!(
        all.iter().map(|row| row.name.clone()).collect::<Vec<_>>(),
        again.iter().map(|row| row.name.clone()).collect::<Vec<_>>()
    );
    let page = reader.between(0, i64::MAX, None, 1).unwrap().rows;
    assert_eq!(page.first().and_then(|row| row.name.clone()), all[0].name);
}

/// A change to the retention takes effect without a restart, and a pass reads
/// both bounds as they were written together.
#[test]
fn the_retention_can_be_changed_while_running() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    assert_eq!(telemetry.store.retention(), Retention::default());

    let tighter = Retention {
        max_age: Duration::from_secs(60),
        max_bytes: 1024,
        stats_max_age: Duration::from_secs(120),
    };
    telemetry.store.reload(tighter, crate::Privacy::STORE_ALL);
    assert_eq!(telemetry.store.retention(), tighter);
}

/// The count of what is still stored covers every name-bearing column.
///
/// A row can hold a rule and no question name: an older build wrote it, or a redaction
/// stopped half way. Counting `name` by itself told an operator that nothing is stored
/// while a name was still there, which is the wrong way for a privacy answer to be wrong.
/// Found by review.
#[test]
fn what_is_still_stored_counts_every_name_bearing_column() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    telemetry.log.record(t::row(QueryFacts {
        name: None,
        block_rule: Some(String::from("*.ads.example.com")),
        block_list: Some(String::from("ours")),
        ..t::facts(1000, 1, 0, Source::Blocked)
    }));
    telemetry.log.record(t::row(QueryFacts {
        name: None,
        chain: Some(String::from("[\"alias.example.test.\"]")),
        ..t::facts(2000, 1, 0, Source::Forwarded)
    }));
    wait_for_rows(&telemetry.store.reader().unwrap(), 2);

    assert_eq!(
        telemetry.store.carrying(Column::Name).unwrap(),
        2,
        "a rule and an alias chain are names, and neither row has a question name"
    );

    // And the redaction takes them, so the count goes to zero rather than staying at two
    // for a column nothing clears.
    telemetry
        .log
        .redact(Column::Name, false, "alice", UnixMillis::new(3000))
        .unwrap();
    assert_eq!(telemetry.store.carrying(Column::Name).unwrap(), 0);
}

/// The client column is who asked, and the client's name is who asked as well.
///
/// A count and a redaction that took the address alone left `kids-tablet` in the row,
/// which still says which machine it was.
#[test]
fn what_is_still_stored_counts_the_client_name_too() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    telemetry.log.record(t::row(QueryFacts {
        client: None,
        client_name: Some(t::client("kids-tablet")),
        ..t::facts(1000, 1, 0, Source::Cache)
    }));
    wait_for_rows(&telemetry.store.reader().unwrap(), 1);

    assert_eq!(
        telemetry.store.carrying(Column::Client).unwrap(),
        1,
        "a client name is who asked, with no address in the row"
    );

    telemetry
        .log
        .redact(Column::Client, false, "alice", UnixMillis::new(3000))
        .unwrap();
    assert_eq!(telemetry.store.carrying(Column::Client).unwrap(), 0);

    let rows = telemetry
        .store
        .reader()
        .unwrap()
        .between(0, i64::MAX, None, 10)
        .unwrap()
        .rows;
    assert_eq!(rows.len(), 1, "the row stays, and only who asked goes");
    assert_eq!(rows[0].client_name, None);
}

/// The relay in `via` follows `store_clients` on each path the address follows: the read of
/// both SELECTs, the writer of a row queued before the switch went off, the count and the
/// redaction.
#[test]
fn the_relay_follows_the_switch_that_the_client_follows() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let balancer = std::net::IpAddr::from([10, 0, 0, 5]);
    telemetry.log.record(t::row(QueryFacts {
        via: Some(balancer),
        ..row(1_000, "192.0.2.10", "www.example.com")
    }));
    telemetry
        .log
        .record(t::row(row(1_100, "192.0.2.11", "www.example.com")));
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 2);
    let rows = reader.between(0, 2_000, None, 10).unwrap().rows;
    assert_eq!(rows[1].via, Some(balancer), "the relay was not kept");
    assert_eq!(rows[0].via, None, "a query from its client gained a relay");
    let filtered = reader
        .between(0, 2_000, "192.0.2.10".parse().ok(), 10)
        .unwrap()
        .rows;
    assert_eq!(filtered[0].via, Some(balancer), "the client SELECT lost it");

    // A row whose only client column is `via` still names a machine.
    telemetry.log.record(t::row(QueryFacts {
        via: Some(balancer),
        ..t::facts(1_200, 1, 0, Source::Cache)
    }));
    wait_for_rows(&reader, 3);
    telemetry
        .log
        .redact(Column::Client, false, "alice", UnixMillis::new(3000))
        .unwrap();
    telemetry.log.record(t::row(QueryFacts {
        via: Some(balancer),
        ..t::facts(1_300, 1, 0, Source::Cache)
    }));
    wait_for_rows(&reader, 4);
    // Counted after the redaction, so the one row it counts is the one written since.
    assert_eq!(
        telemetry.store.carrying(Column::Client).unwrap(),
        1,
        "a row with the relay alone counted as one that names nobody"
    );
    telemetry
        .log
        .redact(Column::Client, false, "alice", UnixMillis::new(4000))
        .unwrap();
    assert_eq!(telemetry.store.carrying(Column::Client).unwrap(), 0);

    // Clients off, then a row made while they were on.
    telemetry.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: true,
            store_clients: false,
        },
    );
    telemetry.log.record(t::row(QueryFacts {
        via: Some(balancer),
        ..t::facts(1_400, 1, 0, Source::Cache)
    }));
    drop(telemetry.writer);
    let rows = reader.between(0, 2_000, None, 10).unwrap().rows;
    assert_eq!(rows.len(), 5, "a row went with its relay");
    assert!(
        rows.iter().all(|row| row.via.is_none()),
        "a relay outlived the redaction or the switch: {rows:?}"
    );
}

/// A redaction clears the column in the rows already written, leaves the rows,
/// and writes down that it happened.
#[test]
fn a_redaction_clears_a_column_and_keeps_the_rows() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    for at in [1000, 2000] {
        telemetry.log.record(t::row(QueryFacts {
            name: Some(t::name("example.test.")),
            client: Some(std::net::IpAddr::from([192, 0, 2, 9])),
            answers: 1,
            ..t::facts(at, 1, 0, Source::Cache)
        }));
    }

    assert_eq!(
        telemetry
            .log
            .redact(Column::Name, false, "alice", UnixMillis::new(3000))
            .unwrap(),
        2
    );
    assert_eq!(telemetry.store.carrying(Column::Name).unwrap(), 0);
    // The client is a separate decision, so it is untouched.
    assert_eq!(telemetry.store.carrying(Column::Client).unwrap(), 2);

    let rows = telemetry
        .store
        .reader()
        .unwrap()
        .between(0, i64::MAX, None, 10)
        .unwrap()
        .rows;
    assert_eq!(rows.len(), 2, "a redaction removed rows");
    assert!(rows.iter().all(|row| row.name.is_none()));
    assert!(rows.iter().all(|row| row.answers == 1));

    // And a second redaction has nothing left to clear.
    assert_eq!(
        telemetry
            .log
            .redact(Column::Name, false, "alice", UnixMillis::new(4000))
            .unwrap(),
        0
    );
}

/// A redaction runs after the rows recorded before it, so a row on the queue
/// does not survive with its value.
#[test]
fn a_row_on_the_queue_is_redacted_too() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    telemetry.log.record(t::row(QueryFacts {
        name: Some(t::name("example.test.")),
        ..t::facts(1000, 1, 0, Source::Cache)
    }));
    // No wait between the two: the row is still on the queue.
    assert_eq!(
        telemetry
            .log
            .redact(Column::Name, false, "alice", UnixMillis::new(2000))
            .unwrap(),
        1
    );
    assert_eq!(telemetry.store.carrying(Column::Name).unwrap(), 0);
}

/// The switches give back each of the four values of `Privacy` that they were set to, from
/// one read, and say that a generation spoke. Breaks: swap the two bits in `set`, and the two
/// values with one switch on fail.
#[test]
fn the_switches_give_back_the_privacy_they_were_set_to() {
    let switches = Switches::default();
    assert!(!switches.known(), "the switches start closed");
    for (store_names, store_clients) in [(true, true), (true, false), (false, true), (false, false)]
    {
        let privacy = Privacy {
            store_names,
            store_clients,
        };
        switches.set(privacy);
        assert_eq!(switches.reading(), privacy);
        assert!(switches.known());
    }
}

/// A column label this build does not know is refused rather than guessed at.
#[test]
fn a_column_this_build_does_not_know_is_refused() {
    assert_eq!(Column::from_label("name"), Some(Column::Name));
    assert_eq!(Column::from_label("client"), Some(Column::Client));
    assert_eq!(Column::from_label("qtype"), None);
    assert_eq!(Column::from_label(""), None);
}

/// Every `PolicyState` value reads back as itself.
///
/// A value added without its label writes a row this build cannot read afterwards, and the
/// row becomes `unreadable` rather than a policy nobody recognizes. The match below fails to
/// build when somebody adds a variant, so `PolicyState::ALL` and both matches gain it.
#[test]
fn every_policy_survives_its_label() {
    for policy in PolicyState::ALL {
        // A new value stops this match from building, so `PolicyState::ALL` gains it too.
        match policy {
            PolicyState::Applied
            | PolicyState::Bypassed
            | PolicyState::Disabled
            | PolicyState::GroupOff => {}
        }
        assert_eq!(
            PolicyState::from_label(policy.label()),
            Some(policy),
            "{} did not read back",
            policy.label()
        );
    }
    assert_eq!(PolicyState::from_label("group off"), None);
}

/// A row written after a setting is turned off carries nothing, even when the
/// row itself was made with the value. That is the query in flight when the
/// change applied.
#[test]
fn a_row_made_before_the_change_is_written_without_it() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());

    // Names off, then a row that still carries one.
    telemetry.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: false,
            store_clients: true,
        },
    );
    telemetry.log.record(t::row(QueryFacts {
        // In two cases, so a fold that runs past the switch writes a name it brings back.
        name: Some(t::name("Example.TEST.")),
        client: Some(std::net::IpAddr::from([192, 0, 2, 9])),
        // Three more names by another road: a rule is a name, a pattern rule is a name in
        // an expression, and a chain is the names a CNAME walked. Review asked for the rule
        // here, because the request path can queue a row and the operator can then turn the
        // setting off.
        block_rule: Some(String::from(r"\.ads\.example\.com$")),
        block_name: Some(String::from("ads.example.com.")),
        chain: Some(String::from("a.example.test. b.example.test.")),
        block_origin: Some(BlockOrigin::Regex),
        ..t::facts(1000, 1, 0, Source::Cache)
    }));
    drop(telemetry.writer);

    let rows = telemetry
        .store
        .reader()
        .unwrap()
        .between(0, i64::MAX, None, 10)
        .unwrap()
        .rows;
    assert_eq!(rows.len(), 1, "the row went as well as the name");
    assert_eq!(
        rows[0].name, None,
        "a name was written after names went off"
    );
    assert_eq!(rows[0].block_rule, None, "a rule was written");
    assert_eq!(rows[0].block_name, None, "a matched name was written");
    assert_eq!(rows[0].chain, None, "a chain was written");
    // The client is a separate switch, and it was left on.
    assert!(rows[0].client.is_some());
    // Under neither switch: it names a kind of rule and no name at all.
    assert_eq!(rows[0].block_origin, Some(BlockOrigin::Regex));
}

/// The group that blocked a query is who asked, so `store_clients` governs it in every
/// place the address is governed: the writer, the count and the redaction.
///
/// Found by review. The request path left the group out of a new row, and these three
/// paths stored it, counted nothing and cleared nothing.
#[test]
fn the_group_follows_the_switch_that_the_client_follows() {
    let dir = tempfile::tempdir().unwrap();

    // Clients off, then a row made before the change, carrying the group.
    let early = opened(dir.path(), Retention::default());
    early.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: true,
            store_clients: false,
        },
    );
    early.log.record(t::row(QueryFacts {
        block_group: Some(t::group("kids")),
        ..t::facts(1000, 1, 0, Source::Blocked)
    }));
    drop(early.writer);
    let rows = early
        .store
        .reader()
        .unwrap()
        .between(0, i64::MAX, None, 10)
        .unwrap()
        .rows;
    assert_eq!(rows.len(), 1, "the row went as well as the group");
    assert_eq!(
        rows[0].block_group, None,
        "a group was written after clients went off"
    );

    // With the switch on, the group is stored, counted and then cleared.
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    telemetry.log.record(t::row(QueryFacts {
        block_group: Some(t::group("kids")),
        ..t::facts(1000, 1, 0, Source::Blocked)
    }));
    wait_for_rows(&telemetry.store.reader().unwrap(), 1);
    assert_eq!(
        telemetry.store.carrying(Column::Client).unwrap(),
        1,
        "a group is who asked, with no address in the row"
    );

    telemetry
        .log
        .redact(Column::Client, false, "alice", UnixMillis::new(3000))
        .unwrap();
    assert_eq!(telemetry.store.carrying(Column::Client).unwrap(), 0);
    let rows = telemetry
        .store
        .reader()
        .unwrap()
        .between(0, i64::MAX, None, 10)
        .unwrap()
        .rows;
    assert_eq!(rows.len(), 1, "the row stays, and only the group goes");
    assert_eq!(rows[0].block_group, None);
}

/// A row with every column set reads back whole, with its group and its path, through
/// `between` and through `page`, which read the columns by their place. Break: leave
/// `client_group` out of the `INSERT`, and it reads `None`. A second: read `id` at 22 in
/// `page`, and the page fails on the text of the path. A third: leave `path` out of the
/// `SELECT` of `between`, and its row fails.
#[test]
fn a_group_is_written_and_read_back() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let written = t::row(QueryFacts {
        client: Some(std::net::IpAddr::from([192, 0, 2, 10])),
        client_name: Some(t::client("kids-tablet")),
        client_group: Some(t::group("kids")),
        via: Some(std::net::IpAddr::from([192, 0, 2, 1])),
        name: Some(t::name("ads.example.")),
        answers: 2,
        elapsed: std::time::Duration::from_micros(1234),
        upstream: Some(t::upstream("192.0.2.53:53")),
        dnssec: Some(t::dnssec("secure")),
        block_group: Some(t::group("kids-block")),
        block_origin: Some(BlockOrigin::Regex),
        block_list: Some(String::from("list")),
        block_rule: Some(String::from("rule")),
        block_name: Some(String::from("Cdn.Example.")),
        chain: Some(String::from("[\"x.example.\"]")),
        extended_errors: Some(t::codes(vec![15, 17])),
        path: Some(String::from("{\"steps\":[],\"left_out\":3}")),
        ..t::facts(1000, 28, 3, Source::Blocked)
    });
    telemetry.log.record(written);
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 1);

    // Written out by hand: what the read gives back of the row above.
    let read = StoredRow {
        at: 1000,
        client: Some(std::net::IpAddr::from([192, 0, 2, 10])),
        client_name: Some(String::from("kids-tablet")),
        client_group: Some(String::from("kids")),
        via: Some(std::net::IpAddr::from([192, 0, 2, 1])),
        name: Some(String::from("ads.example.")),
        qtype: 28,
        rcode: 3,
        answers: 2,
        elapsed_us: 1234,
        source: Source::Blocked,
        upstream: Some(String::from("192.0.2.53:53")),
        dnssec: Some(String::from("secure")),
        policy: PolicyState::Applied,
        block_group: Some(String::from("kids-block")),
        block_origin: Some(BlockOrigin::Regex),
        block_list: Some(String::from("list")),
        block_rule: Some(String::from("rule")),
        block_name: Some(String::from("Cdn.Example.")),
        chain: Some(String::from("[\"x.example.\"]")),
        extended_errors: Some(vec![15, 17]),
        kind: Kind::Query,
        path: Some(String::from("{\"steps\":[],\"left_out\":3}")),
        transport: None,
        authoritative: None,
    };
    let between = reader.between(0, 2_000, None, 10).unwrap().rows;
    assert_eq!(between, std::slice::from_ref(&read));
    let page = reader
        .page(0, 2_000, None, page::Cursor::Newest, 10)
        .unwrap();
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.rows[0].row, read);
}

/// The group of every query follows `store_clients` and not `store_names`, in the writer, the
/// count and the redaction, as `block_group` does. A redaction of the name leaves it, and a
/// redaction of the client clears it and counts the row that held it alone. Breaks: filter it
/// on `names` in `write_batch`, and the two first rows fail. Leave it out of the `SET` or the
/// `WHERE` of the redaction, and it stays, still counted. Leave it out of `carrying`, and the
/// count is 0.
#[test]
fn the_group_of_every_query_follows_the_switch_that_the_client_follows() {
    let grouped = || {
        t::row(QueryFacts {
            client_group: Some(t::group("kids")),
            ..t::facts(1000, 1, 0, Source::Forwarded)
        })
    };
    let stored = |telemetry: &Telemetry| {
        telemetry
            .store
            .reader()
            .unwrap()
            .between(0, i64::MAX, None, 10)
            .unwrap()
            .rows
    };

    // Clients off: the row of the queue at the switch is written without its group.
    let dir = tempfile::tempdir().unwrap();
    let early = opened(dir.path(), Retention::default());
    early.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: true,
            store_clients: false,
        },
    );
    early.log.record(grouped());
    wait_for_rows(&early.store.reader().unwrap(), 1);
    let rows = stored(&early);
    assert_eq!(rows.len(), 1, "the row went as well as the group");
    assert_eq!(
        rows[0].client_group, None,
        "a group was written with clients off"
    );

    // Names off and clients on: the group is kept.
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    telemetry.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: false,
            store_clients: true,
        },
    );
    telemetry.log.record(grouped());
    wait_for_rows(&telemetry.store.reader().unwrap(), 1);
    assert_eq!(stored(&telemetry)[0].client_group.as_deref(), Some("kids"));
    assert_eq!(
        telemetry.store.carrying(Column::Client).unwrap(),
        1,
        "a group is who asked, with nothing else of the client in the row"
    );

    // The name goes, and the group stays.
    telemetry
        .log
        .redact(Column::Name, false, "alice", UnixMillis::new(2000))
        .unwrap();
    assert_eq!(stored(&telemetry)[0].client_group.as_deref(), Some("kids"));
    assert_eq!(telemetry.store.carrying(Column::Client).unwrap(), 1);

    // The client goes, and the group with it, from the row that held the group alone.
    telemetry
        .log
        .redact(Column::Client, false, "alice", UnixMillis::new(3000))
        .unwrap();
    assert_eq!(telemetry.store.carrying(Column::Client).unwrap(), 0);
    let rows = stored(&telemetry);
    assert_eq!(rows.len(), 1, "the row stays, and only the group goes");
    assert_eq!(rows[0].client_group, None);
    let counted: i64 = telemetry
        .store
        .reader()
        .unwrap()
        .connection
        .query_row(
            "SELECT rows FROM redactions WHERE column_name = 'client'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(counted, 1, "the record of the redaction counts the row");
}

/// The upstream follows `store_names`, in the writer, the count and the redaction. A row that
/// carries an upstream from a query that read the old settings is written without it once names
/// are off, and the control with names on keeps it. Clients off leaves it. The redaction of the
/// name clears it and counts the row that held it alone. Breaks: write `row.upstream` without the
/// filter, and the first row keeps it. Leave it out of the `SET` or the `WHERE` of the
/// redaction, and it stays. Leave it out of `carrying`, and the count is 0.
#[test]
fn the_upstream_follows_the_switch_that_the_name_follows() {
    let answered = || {
        t::row(QueryFacts {
            upstream: Some(t::upstream("192.0.2.53:53")),
            ..t::facts(1000, 1, 0, Source::Forwarded)
        })
    };
    let stored = |telemetry: &Telemetry| {
        telemetry
            .store
            .reader()
            .unwrap()
            .between(0, i64::MAX, None, 10)
            .unwrap()
            .rows
    };

    // Names off while the row waits for the writer: it is written without its upstream.
    let dir = tempfile::tempdir().unwrap();
    let off = opened(dir.path(), Retention::default());
    off.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: false,
            store_clients: true,
        },
    );
    off.log.record(answered());
    wait_for_rows(&off.store.reader().unwrap(), 1);
    let rows = stored(&off);
    assert_eq!(rows.len(), 1, "the row went as well as the upstream");
    assert_eq!(
        rows[0].upstream, None,
        "an upstream was written with names off"
    );

    // Names on and clients off: the upstream is kept, and counted under the name.
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    telemetry.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: true,
            store_clients: false,
        },
    );
    telemetry.log.record(answered());
    wait_for_rows(&telemetry.store.reader().unwrap(), 1);
    assert_eq!(
        stored(&telemetry)[0].upstream.as_deref(),
        Some("192.0.2.53:53")
    );
    assert_eq!(telemetry.store.carrying(Column::Name).unwrap(), 1);
    assert_eq!(telemetry.store.carrying(Column::Client).unwrap(), 0);

    // The client goes, and the upstream stays.
    telemetry
        .log
        .redact(Column::Client, false, "alice", UnixMillis::new(2000))
        .unwrap();
    assert_eq!(
        stored(&telemetry)[0].upstream.as_deref(),
        Some("192.0.2.53:53")
    );

    // The name goes, and the upstream with it, from the row that held the upstream alone.
    telemetry
        .log
        .redact(Column::Name, false, "alice", UnixMillis::new(3000))
        .unwrap();
    assert_eq!(telemetry.store.carrying(Column::Name).unwrap(), 0);
    let rows = stored(&telemetry);
    assert_eq!(rows.len(), 1, "the row stays, and only the upstream goes");
    assert_eq!(rows[0].upstream, None);
    let counted: i64 = telemetry
        .store
        .reader()
        .unwrap()
        .connection
        .query_row(
            "SELECT rows FROM redactions WHERE column_name = 'name'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(counted, 1, "the record of the redaction counts the row");
}

/// The path follows `store_names`, in the writer, the count and the redaction, as the upstream
/// does. A row of the queue at the switch is written without it, and the control with names on
/// keeps it. The redaction of the client leaves it. The redaction of the name clears it, and
/// counts the row that held it alone. Breaks: write `row.path` without the filter, and the
/// first row keeps it. Leave it out of `carrying`, and the count is 0. Leave it out of the
/// `SET` or the `WHERE` of the redaction, and it stays.
#[test]
fn the_path_follows_the_switch_that_the_name_follows() {
    const PATH: &str = r#"{"steps":[{"server":"192.0.2.53:53"}],"left_out":0}"#;
    let answered = || {
        t::row(QueryFacts {
            path: Some(String::from(PATH)),
            ..t::facts(1000, 1, 0, Source::Recursed)
        })
    };
    let stored = |telemetry: &Telemetry| {
        telemetry
            .store
            .reader()
            .unwrap()
            .between(0, i64::MAX, None, 10)
            .unwrap()
            .rows
    };

    // Names off while the row waits for the writer: it is written without its path.
    let dir = tempfile::tempdir().unwrap();
    let off = opened(dir.path(), Retention::default());
    off.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: false,
            store_clients: true,
        },
    );
    off.log.record(answered());
    wait_for_rows(&off.store.reader().unwrap(), 1);
    let rows = stored(&off);
    assert_eq!(rows.len(), 1, "the row went as well as the path");
    assert_eq!(rows[0].path, None, "a path was written with names off");

    // Names on and clients off: the path is kept, and counted under the name alone.
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    telemetry.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: true,
            store_clients: false,
        },
    );
    telemetry.log.record(answered());
    wait_for_rows(&telemetry.store.reader().unwrap(), 1);
    assert_eq!(stored(&telemetry)[0].path.as_deref(), Some(PATH));
    assert_eq!(telemetry.store.carrying(Column::Name).unwrap(), 1);
    assert_eq!(telemetry.store.carrying(Column::Client).unwrap(), 0);

    // The client goes, and the path stays.
    telemetry
        .log
        .redact(Column::Client, false, "alice", UnixMillis::new(2000))
        .unwrap();
    assert_eq!(stored(&telemetry)[0].path.as_deref(), Some(PATH));

    // The name goes, and the path with it, from the row that held the path alone.
    let cleared = telemetry
        .log
        .redact(Column::Name, false, "alice", UnixMillis::new(3000))
        .unwrap();
    assert_eq!(cleared, 1, "the redaction counts the row of the path");
    assert_eq!(telemetry.store.carrying(Column::Name).unwrap(), 0);
    let rows = stored(&telemetry);
    assert_eq!(rows.len(), 1, "the row stays, and only the path goes");
    assert_eq!(rows[0].path, None);
}

/// A path past [`MAX_PATH_TEXT`] is left out whole, and not cut into JSON that does not parse.
/// A path at the bound is kept as it is. The writer of the path keeps under the bound, so this
/// is the net under a bug. Breaks: `cut` the path, and the long one is stored at the bound.
/// Compare with `>=`, and the path at the bound is lost.
#[test]
fn a_path_past_the_bound_is_left_out_whole() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    // JSON of exactly `length` bytes, which parses whole and not once cut.
    let path = |length: usize| {
        let frame = r#"{"steps":[],"left_out":0,"pad":""}"#.len();
        format!(
            r#"{{"steps":[],"left_out":0,"pad":"{}"}}"#,
            "a".repeat(length - frame)
        )
    };
    assert_eq!(path(MAX_PATH_TEXT).len(), MAX_PATH_TEXT);
    telemetry.log.record(t::row(QueryFacts {
        path: Some(path(MAX_PATH_TEXT)),
        ..t::facts(1000, 1, 0, Source::Recursed)
    }));
    telemetry.log.record(t::row(QueryFacts {
        path: Some(path(MAX_PATH_TEXT + 1)),
        ..t::facts(2000, 1, 0, Source::Recursed)
    }));
    let reader = telemetry.store.reader().unwrap();
    wait_for_rows(&reader, 2);

    let rows = reader.between(0, 3_000, None, 10).unwrap().rows;
    assert_eq!(rows.len(), 2, "both rows are written");
    assert_eq!(rows[0].at, 2000);
    assert_eq!(rows[0].path, None, "a path past the bound was kept");
    assert_eq!(rows[1].path.as_deref(), Some(path(MAX_PATH_TEXT).as_str()));
}

/// The redaction is written down: when, which column, how many rows, and who
/// asked. In the same transaction as the clearing, so the two cannot disagree.
#[test]
fn a_redaction_is_written_down() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    telemetry.log.record(t::row(QueryFacts {
        client: Some(std::net::IpAddr::from([192, 0, 2, 9])),
        ..t::facts(1000, 1, 0, Source::Cache)
    }));
    telemetry
        .log
        .redact(Column::Client, false, "alice", UnixMillis::new(5000))
        .unwrap();
    drop(telemetry.writer);

    let reader = telemetry.store.reader().unwrap();
    let (at, column, rows, who): (i64, String, i64, String) = reader
        .connection
        .query_row(
            "SELECT at, column_name, rows, who FROM redactions",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        (at, column.as_str(), rows, who.as_str()),
        (5000, "client", 1, "alice")
    );
}

/// A fixture with rows spread over two hours, folded into buckets.
fn folded() -> (tempfile::TempDir, Telemetry) {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());

    // The first hour: four queries, one blocked, one from the cache, one failed.
    let hour = 400 * 24 * HOUR_MS;
    for (at, name, source, rcode, elapsed) in [
        (hour + 10, "one.example.", Source::Forwarded, 0, 1000),
        (hour + 20, "one.example.", Source::Cache, 0, 10),
        (hour + 30, "two.example.", Source::Blocked, 0, 5),
        (hour + 40, "three.example.", Source::Forwarded, 2, 50_000),
    ] {
        telemetry.log.record(t::row(QueryFacts {
            client: Some(std::net::IpAddr::from([192, 0, 2, 1])),
            name: Some(t::name(name)),
            elapsed: std::time::Duration::from_micros(elapsed),
            ..t::facts(at, 1, rcode, source)
        }));
    }
    // The next hour: one query.
    telemetry.log.record(t::row(QueryFacts {
        client: Some(std::net::IpAddr::from([192, 0, 2, 2])),
        name: Some(t::name("four.example.")),
        elapsed: std::time::Duration::from_micros(7),
        ..t::facts(hour + HOUR_MS + 10, 1, 0, Source::Forwarded)
    }));
    // And a dynamic update in the first hour, the fastest of it and failed, from a client and
    // for a zone of its own. It counts in no bucket, in no percentile and in no top list, so
    // every count below holds without it.
    telemetry.log.record(t::row(QueryFacts {
        client: Some(std::net::IpAddr::from([192, 0, 2, 9])),
        name: Some(t::name("update.example.")),
        elapsed: std::time::Duration::from_micros(1),
        kind: Kind::Update,
        ..t::facts(hour + 50, 6, 2, Source::Local)
    }));

    let folded = telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!(folded.hours, 2);
    (dir, telemetry)
}

/// An update counts in no top list: neither its zone nor its client is ranked, and the lists
/// sum to the five questions of the fixture.
#[test]
fn an_update_stays_out_of_the_top_lists() {
    let (_dir, telemetry) = folded();
    let reader = telemetry.store.reader().unwrap();
    for (which, key) in [
        (Top::Domains, "update.example."),
        (Top::Clients, "192.0.2.9"),
    ] {
        let ranked = reader.top(which, 0, i64::MAX, 10).unwrap().ranked;
        assert!(ranked.iter().all(|row| row.key != key), "{ranked:?}");
        let total: u64 = ranked.iter().map(|row| row.queries).sum();
        assert_eq!(total, 5, "{ranked:?}");
    }
}

/// An hour that holds only a dynamic update has no bucket and no top list, and a bucket that
/// was there for it goes. The watermark still moves past the update, so no pass reads it again.
#[test]
fn an_hour_of_updates_alone_has_no_bucket() {
    let (_dir, telemetry) = folded();
    let lonely = 400 * 24 * HOUR_MS + 2 * HOUR_MS;
    // A bucket and top lists left for that hour, as a pass of an older build wrote them.
    let raw = rusqlite::Connection::open(telemetry.store.path().unwrap()).unwrap();
    raw.execute_batch(&format!(
        "INSERT INTO stats_hourly (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us)
                 VALUES ({lonely}, 1, 0, 0, 0, 3, 3, 3);
             INSERT INTO stats_domains (hour, name, queries, blocked)
                 VALUES ({lonely}, 'old.example.', 1, 0);
             INSERT INTO stats_clients (hour, client, queries, blocked)
                 VALUES ({lonely}, '192.0.2.3', 1, 0);"
    ))
    .unwrap();
    telemetry.log.record(t::row(QueryFacts {
        client: Some(std::net::IpAddr::from([192, 0, 2, 9])),
        name: Some(t::name("update.example.")),
        kind: Kind::Update,
        ..t::facts(lonely + 10, 6, 0, Source::Local)
    }));

    let folded = telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!(folded.hours, 1, "the hour of the update is read once");
    let newest: i64 = raw
        .query_row("SELECT MAX(id) FROM queries", [], |row| row.get(0))
        .unwrap();
    assert_eq!(folded.folded_to, newest, "the watermark passes the update");
    let reader = telemetry.store.reader().unwrap();
    let hours = reader.hourly(0, i64::MAX).unwrap();
    assert_eq!(hours.len(), 2, "{hours:?}");
    assert!(
        hours.iter().all(|bucket| bucket.hour != lonely),
        "{hours:?}"
    );
    for which in [Top::Domains, Top::Clients] {
        assert!(
            reader
                .top(which, lonely, lonely + HOUR_MS, 10)
                .unwrap()
                .ranked
                .is_empty()
        );
    }
    assert_eq!(telemetry.store.fold_now(&telemetry.log).unwrap().hours, 0);
}

/// The buckets carry the counts of their hour, and the percentiles come from the
/// rows rather than from an average.
#[test]
fn an_hour_is_folded_into_a_bucket() {
    let (_dir, telemetry) = folded();
    let hours = telemetry
        .store
        .reader()
        .unwrap()
        .hourly(0, i64::MAX)
        .unwrap();

    assert_eq!(hours.len(), 2);
    let first = &hours[0];
    assert_eq!(first.queries, 4);
    assert_eq!(first.blocked, 1);
    assert_eq!(first.cached, 1);
    assert_eq!(first.failed, 1);
    // Sorted latencies are 5, 10, 1000, 50000. The nearest-rank percentile is
    // the smallest value that at least that share of the queries are at or
    // below: half of four is the second value.
    assert_eq!(first.p50_us, 10);
    assert_eq!(first.p95_us, 50_000);
    assert_eq!(first.p99_us, 50_000);
    assert_eq!(hours[1].queries, 1);
    // A bucket of one query is that query at every percentile.
    assert_eq!(hours[1].p50_us, 7);
    assert_eq!(hours[1].p99_us, 7);
}

/// Folding twice writes the same buckets. That is what lets a pass resume after
/// a crash without counting anything twice.
#[test]
fn folding_twice_writes_the_same_buckets() {
    let (_dir, telemetry) = folded();
    let before = telemetry
        .store
        .reader()
        .unwrap()
        .hourly(0, i64::MAX)
        .unwrap();

    // A second pass has nothing new, and a third after re-reading everything
    // still agrees.
    assert_eq!(telemetry.store.fold_now(&telemetry.log).unwrap().hours, 0);
    let reader = telemetry.store.reader().unwrap();
    assert_eq!(reader.hourly(0, i64::MAX).unwrap(), before);
}

/// The two functions give the literal lists of the fixture, and the folding stores them.
#[test]
fn bucket_of_and_top_of_give_the_lists_of_the_fixture() {
    let (_dir, telemetry) = folded();
    let reader = telemetry.store.reader().unwrap();
    let hour = 400 * 24 * HOUR_MS;
    let both = Privacy {
        store_names: true,
        store_clients: true,
    };
    let list = |which, at, reading| -> Vec<(String, u64, u64)> {
        top_of(&reader.connection, at, which, reading)
            .unwrap()
            .into_iter()
            .map(|ranked| (ranked.key, ranked.queries, ranked.blocked))
            .collect()
    };
    let named = |rows: &[(&str, u64, u64)]| -> Vec<(String, u64, u64)> {
        rows.iter()
            .map(|(key, queries, blocked)| (key.to_string(), *queries, *blocked))
            .collect()
    };
    assert_eq!(
        list(Top::Domains, hour, both),
        named(&[
            ("one.example.", 2, 0),
            ("three.example.", 1, 0),
            ("two.example.", 1, 1)
        ])
    );
    assert_eq!(
        list(Top::Domains, hour + HOUR_MS, both),
        named(&[("four.example.", 1, 0)])
    );
    assert_eq!(
        list(Top::Clients, hour, both),
        named(&[("192.0.2.1", 4, 1)])
    );
    assert_eq!(
        list(Top::Clients, hour + HOUR_MS, both),
        named(&[("192.0.2.2", 1, 0)])
    );
    // Names off: no list of names, but the clients stay.
    let names_off = Privacy {
        store_names: false,
        store_clients: true,
    };
    assert!(list(Top::Domains, hour, names_off).is_empty());
    assert!(!list(Top::Clients, hour, names_off).is_empty());

    assert_eq!(
        bucket_of(&reader.connection, hour, both).unwrap(),
        Bucket {
            queries: 4,
            blocked: 1,
            cached: 1,
            failed: 1,
            p50_us: 10,
            p95_us: 50_000,
            p99_us: 50_000,
            // One address asked the four questions. The update from another counts not.
            devices: Some(1),
            breakdown: Breakdown {
                forwarded: 2,
                failures: 1,
                ..Breakdown::default()
            },
            // 5 and 10 µs under 100, 1000 µs from 1 ms, and 50 ms from 42.2 ms.
            bands: bands::Bands::new({
                let mut counts = [0; bands::BANDS];
                counts[0] = 2;
                counts[9] = 1;
                counts[22] = 1;
                counts
            }),
            // Rows before every run of N, and no count.
            kept: kept::HourKept::Kept(Kept::All),
        }
    );
    assert_eq!(
        bucket_of(&reader.connection, 0, both).unwrap(),
        Bucket::default()
    );

    // What the folding stored is the same list.
    let stored: Vec<(String, i64, i64)> = reader
        .connection
        .prepare("SELECT name, queries, blocked FROM stats_domains WHERE hour = ?1 ORDER BY name")
        .unwrap()
        .query_map([hour], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        stored,
        [
            ("one.example.".to_string(), 2, 0),
            ("three.example.".to_string(), 1, 0),
            ("two.example.".to_string(), 1, 1)
        ]
    );
}

/// An hour past the cut, with questions of no name and a name that reads `other`: the
/// remainder joins the key, the fold goes on, and the list sums to the bucket.
#[test]
fn the_remainder_counts_blocked_and_joins_a_key_named_other() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let hour = 400 * 24 * HOUR_MS;
    let mut at = hour;
    // `other` has three questions, so it sits inside the list, one of them blocked. A name
    // the query path records ends in a dot, so no recorded row reads `other`: these three are
    // written by SQL, as a store from elsewhere could hold them.
    {
        let writer = Connection::open(telemetry.store.path().unwrap()).unwrap();
        for source in [Source::Blocked, Source::Forwarded, Source::Forwarded] {
            at += 1;
            writer
                .execute(
                    "INSERT INTO queries (at, client, name, qtype, rcode, answers, elapsed_us,
                             source, kind, policy)
                         VALUES (?1, x'c0000201', ?2, 1, 0, 0, 0, ?3, 'query', 'applied')",
                    params![at, OTHER, source.label()],
                )
                .unwrap();
        }
    }
    let mut ask = |name: Option<String>, source: Source| {
        at += 1;
        telemetry.log.record(t::row(QueryFacts {
            client: Some(std::net::IpAddr::from([192, 0, 2, 1])),
            name: name.as_deref().map(t::name),
            ..t::facts(at, 1, 0, source)
        }));
    };
    // 1005 names of one question each. n0000 is blocked and inside the list. The last six
    // fall outside it, and two of them are blocked.
    for number in 0..1005 {
        let blocked = matches!(number, 0 | 1000 | 1003);
        ask(
            Some(format!("n{number:04}")),
            if blocked {
                Source::Blocked
            } else {
                Source::Forwarded
            },
        );
    }
    // Two questions of no name, one blocked.
    ask(None, Source::Blocked);
    ask(None, Source::Forwarded);
    telemetry.store.fold_now(&telemetry.log).unwrap();

    let reader = telemetry.store.reader().unwrap();
    let rows: Vec<(String, i64, i64)> = reader
        .connection
        .prepare("SELECT name, queries, blocked FROM stats_domains WHERE hour = ?1")
        .unwrap()
        .query_map([hour], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows.len(), TOP_PER_HOUR, "999 names and the remainder");
    let other = rows.iter().find(|row| row.0 == OTHER).expect("a remainder");
    // other (3, 1 blocked) + six names (2 blocked) + two of no name (1 blocked).
    assert_eq!((other.1, other.2), (11, 4));
    assert_eq!(
        rows.iter().find(|row| row.0 == "n0000.").map(|row| row.2),
        Some(1)
    );
    let bucket = reader.hourly(0, i64::MAX).unwrap().swap_remove(0);
    assert_eq!(bucket.queries, 1010);
    assert_eq!(rows.iter().map(|row| row.1).sum::<i64>(), 1010);
    assert_eq!(
        rows.iter().map(|row| row.2).sum::<i64>(),
        i64::try_from(bucket.blocked).unwrap(),
        "the blocked of the list and of the bucket disagree"
    );
    assert_eq!(bucket.blocked, 5);
    // The cut holds 999 real names, the first by key among the ties, and no name past it.
    let names: Vec<&str> = rows
        .iter()
        .map(|row| row.0.as_str())
        .filter(|key| *key != OTHER)
        .collect();
    assert_eq!(names.len(), 999);
    assert!(names.contains(&"n0998.") && !names.contains(&"n0999."));
    let watermark: i64 = reader
        .connection
        .query_row("SELECT folded_rowid FROM stats_watermark", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert!(watermark > 0, "the fold did not finish");
}

/// A restart resumes from the watermark rather than rebuilding.
#[test]
fn a_restart_resumes_from_the_watermark() {
    let (dir, telemetry) = folded();
    let watermark = {
        let reader = telemetry.store.reader().unwrap();
        reader
            .connection
            .query_row("SELECT folded_rowid FROM stats_watermark", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
    };
    assert!(watermark > 0);
    drop(telemetry.writer);

    // Opening it again and folding finds nothing to do, because the watermark
    // says where the last pass reached.
    let again = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    assert_eq!(again.store.fold_now(&again.log).unwrap().hours, 0);
    assert_eq!(
        again
            .store
            .reader()
            .unwrap()
            .hourly(0, i64::MAX)
            .unwrap()
            .len(),
        2
    );
}

/// Two queries for one name in two cases count as one name in the top list of their hour.
/// Break: write `name` as it came.
#[test]
fn a_name_in_two_cases_counts_once_in_its_hour() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let hour = 400 * 24 * HOUR_MS;
    for (at, name) in [(hour, "WWW.Example.COM."), (hour + 1, "www.example.com.")] {
        telemetry.log.record(t::row(QueryFacts {
            name: Some(t::name(name)),
            ..t::facts(at, 1, 0, Source::Forwarded)
        }));
    }
    telemetry.store.fold_now(&telemetry.log).unwrap();

    let connection = rusqlite::Connection::open(telemetry.store.path().unwrap()).unwrap();
    let mut statement = connection
        .prepare("SELECT name, queries FROM stats_domains WHERE hour = ?1 ORDER BY name")
        .unwrap();
    let keys: Vec<(String, i64)> = statement
        .query_map([hour], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .filter(|(key, _)| key != OTHER)
        .collect();
    assert_eq!(keys, [(String::from("www.example.com."), 2)]);
}

/// An hour that an older build folded holds one name in two cases, and a top list over the
/// range sums them as one name in lower case. `other` still carries what the list leaves out.
/// Break: group by `name` in `top`, and the list has two keys of 3 and 4.
#[test]
fn the_top_list_sums_the_cases_of_an_older_build() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let hour = 400 * 24 * HOUR_MS;
    let raw = rusqlite::Connection::open(telemetry.store.path().unwrap()).unwrap();
    raw.execute_batch(&format!(
        "INSERT INTO stats_hourly (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us)
                 VALUES ({hour}, 10, 2, 0, 0, 3, 3, 3);
             INSERT INTO stats_domains (hour, name, queries, blocked) VALUES
                 ({hour}, 'WWW.Example.COM.', 3, 1),
                 ({hour}, 'www.example.com.', 4, 0),
                 ({hour}, 'other', 3, 1);"
    ))
    .unwrap();

    let reader = telemetry.store.reader().unwrap();
    let top = reader.top(Top::Domains, 0, i64::MAX, 10).unwrap().ranked;
    let rows: Vec<(&str, u64, u64)> = top
        .iter()
        .map(|ranked| (ranked.key.as_str(), ranked.queries, ranked.blocked))
        .collect();
    assert_eq!(rows, [("www.example.com.", 7, 1), (OTHER, 3, 1)]);

    // A limit of one leaves the rest to `other`, which still sums to the bucket.
    let top = reader.top(Top::Domains, 0, i64::MAX, 1).unwrap().ranked;
    let rows: Vec<(&str, u64, u64)> = top
        .iter()
        .map(|ranked| (ranked.key.as_str(), ranked.queries, ranked.blocked))
        .collect();
    assert_eq!(rows, [("www.example.com.", 7, 1), (OTHER, 3, 1)]);
}

/// The top list is bounded per hour, and the remainder row keeps the total
/// right.
#[test]
fn the_remainder_row_makes_the_total_add_up() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let hour = 400 * 24 * HOUR_MS;

    // More distinct names than the list keeps.
    let names = TOP_PER_HOUR + 500;
    for n in 0..names {
        telemetry.log.record(t::row(QueryFacts {
            name: Some(t::name(&format!("name{n}.example."))),
            ..t::facts(
                hour + i64::try_from(n).unwrap_or(0),
                1,
                0,
                Source::Forwarded,
            )
        }));
    }
    telemetry.store.fold_now(&telemetry.log).unwrap();

    let reader = telemetry.store.reader().unwrap();
    let top = reader
        .top(Top::Domains, 0, i64::MAX, TOP_PER_HOUR * 2)
        .unwrap()
        .ranked;
    assert_eq!(top.len(), TOP_PER_HOUR + 1, "the list is not bounded");
    let summed: u64 = top.iter().map(|ranked| ranked.queries).sum();
    assert_eq!(
        summed,
        reader.hourly(0, i64::MAX).unwrap()[0].queries,
        "the top list and the bucket disagree"
    );
    let other = top
        .iter()
        .find(|ranked| ranked.key == OTHER)
        .expect("a remainder");
    assert_eq!(
        other.queries,
        u64::try_from(names - TOP_PER_HOUR).unwrap_or(0)
    );
}

/// Buckets outlive the rows they came from, which is what makes a question about
/// last year answerable.
#[test]
fn a_bucket_outlives_its_rows() {
    let (_dir, telemetry) = folded();
    {
        // The rows go, the way retention takes them.
        let reader = telemetry.store.reader().unwrap();
        drop(reader);
    }
    let connection = open(
        telemetry.store.path().unwrap(),
        Durability::Relaxed,
        MIGRATIONS,
    )
    .unwrap();
    connection.execute("DELETE FROM queries", []).unwrap();

    let reader = telemetry.store.reader().unwrap();
    assert!(
        reader
            .between(0, i64::MAX, None, 10)
            .unwrap()
            .rows
            .is_empty()
    );
    assert_eq!(reader.hourly(0, i64::MAX).unwrap().len(), 2);
    assert!(
        !reader
            .top(Top::Domains, 0, i64::MAX, 10)
            .unwrap()
            .ranked
            .is_empty()
    );
}

/// With a value not stored, no list is built for it, rather than one built from
/// the rows written before the setting changed.
#[test]
fn a_list_is_not_built_for_what_is_not_stored() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let hour = 400 * 24 * HOUR_MS;
    telemetry.log.record(t::row(QueryFacts {
        name: Some(t::name("one.example.")),
        client: Some(std::net::IpAddr::from([192, 0, 2, 1])),
        ..t::facts(hour + 10, 1, 0, Source::Forwarded)
    }));
    // Names off, before the folding.
    telemetry.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: false,
            store_clients: true,
        },
    );
    telemetry.store.fold_now(&telemetry.log).unwrap();

    let reader = telemetry.store.reader().unwrap();
    let domains = reader.top(Top::Domains, 0, i64::MAX, 10).unwrap().ranked;
    // Nothing named. The one row is the remainder, which is what keeps the total
    // right for a caller drawing percentages.
    assert_eq!(domains.len(), 1, "{domains:?}");
    assert_eq!(domains[0].key, OTHER);
    assert_eq!(domains[0].queries, 1);

    // The counts and the client list are unaffected.
    assert_eq!(reader.hourly(0, i64::MAX).unwrap()[0].queries, 1);
    let clients = reader.top(Top::Clients, 0, i64::MAX, 10).unwrap().ranked;
    assert!(
        clients.iter().any(|ranked| ranked.key != OTHER),
        "{clients:?}"
    );
}

/// A row inserted after the folding, with an older time than rows already
/// folded, is still folded. The watermark follows insertion order for exactly
/// this: a slow query's row is written after faster rows that arrived later.
#[test]
fn a_row_written_late_is_still_folded() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let hour = 400 * 24 * HOUR_MS;

    telemetry.log.record(t::row(QueryFacts {
        name: Some(t::name("fast.example.")),
        elapsed: std::time::Duration::from_micros(10),
        ..t::facts(hour + 5000, 1, 0, Source::Forwarded)
    }));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!(
        telemetry
            .store
            .reader()
            .unwrap()
            .hourly(0, i64::MAX)
            .unwrap()[0]
            .queries,
        1
    );

    // The slow query arrived first and finished last, so its row is written now
    // with an older time.
    telemetry.log.record(t::row(QueryFacts {
        name: Some(t::name("slow.example.")),
        elapsed: std::time::Duration::from_micros(2_000_000),
        ..t::facts(hour + 1000, 1, 0, Source::Forwarded)
    }));
    let folded = telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!(folded.hours, 1, "a row written late was skipped");

    let hours = telemetry
        .store
        .reader()
        .unwrap()
        .hourly(0, i64::MAX)
        .unwrap();
    assert_eq!(hours[0].queries, 2);
    assert_eq!(hours[0].p99_us, 2_000_000);
}

/// A pass stops at a run of rows that holds 24 hours, so it never passes a row whose hour it
/// did not read. One question in each of 25 hours, then an update written late into the
/// first hour: the first pass reads the first 24 hours and stops before the 25th, and the
/// next pass reads the 25th and the late update. Every question is in a bucket.
#[test]
fn a_pass_never_passes_a_row_it_did_not_read() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let start = 400 * 24 * HOUR_MS;
    for hour in 0..25 {
        telemetry.log.record(t::row(t::facts(
            start + hour * HOUR_MS + 10,
            1,
            0,
            Source::Forwarded,
        )));
    }
    telemetry.log.record(t::row(QueryFacts {
        kind: Kind::Update,
        ..t::facts(start + 20, 6, 0, Source::Local)
    }));

    let first = telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!((first.hours, first.more), (24, true), "{first:?}");
    let second = telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!((second.hours, second.more), (2, false), "{second:?}");
    assert_eq!(telemetry.store.fold_now(&telemetry.log).unwrap().hours, 0);
    let hours = telemetry
        .store
        .reader()
        .unwrap()
        .hourly(0, i64::MAX)
        .unwrap();
    assert_eq!(hours.len(), 25, "{hours:?}");
    assert!(hours.iter().all(|bucket| bucket.queries == 1), "{hours:?}");
}

/// Two rows in one hour give the smaller value as the median, which is the
/// nearest-rank convention.
#[test]
fn two_rows_have_the_smaller_median() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let hour = 400 * 24 * HOUR_MS;
    for (at, elapsed) in [(hour + 10, 100), (hour + 20, 900)] {
        telemetry.log.record(t::row(QueryFacts {
            elapsed: std::time::Duration::from_micros(elapsed),
            ..t::facts(at, 1, 0, Source::Forwarded)
        }));
    }
    telemetry.store.fold_now(&telemetry.log).unwrap();

    let hours = telemetry
        .store
        .reader()
        .unwrap()
        .hourly(0, i64::MAX)
        .unwrap();
    assert_eq!(hours[0].p50_us, 100);
    assert_eq!(hours[0].p95_us, 900);
}

/// A limited answer carries its own remainder, so a caller asking for the top
/// two of five still has a total to draw percentages against.
#[test]
fn a_limited_answer_carries_its_remainder() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let hour = 400 * 24 * HOUR_MS;
    // Five names, with a different number of queries each.
    for (n, name) in ["a", "b", "c", "d", "e"].into_iter().enumerate() {
        for q in 0..=n {
            telemetry.log.record(t::row(QueryFacts {
                name: Some(t::name(&format!("{name}.example."))),
                ..t::facts(
                    hour + i64::try_from(n * 10 + q).unwrap_or(0),
                    1,
                    0,
                    Source::Forwarded,
                )
            }));
        }
    }
    telemetry.store.fold_now(&telemetry.log).unwrap();

    let reader = telemetry.store.reader().unwrap();
    // The same wait every other connection takes. This one is opened by hand, so the
    // pragma is set by hand as well and nothing else would say if it stopped being.
    assert_eq!(
        reader.wait_ms(),
        i64::try_from(crate::open::BUSY_TIMEOUT.as_millis()).unwrap_or(i64::MAX),
        "a reader with no wait answers `database is locked` under a writer"
    );
    let total = reader.hourly(0, i64::MAX).unwrap()[0].queries;
    let top = reader.top(Top::Domains, 0, i64::MAX, 2).unwrap().ranked;
    assert_eq!(top.len(), 3, "{top:?}");
    assert_eq!(top.iter().map(|ranked| ranked.queries).sum::<u64>(), total);
    assert_eq!(top[2].key, OTHER);
}

/// A purge drops the aggregates built from the column as well as clearing it, so
/// the value is not readable in a top list afterwards.
#[test]
fn a_purge_drops_the_lists_too() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let hour = 400 * 24 * HOUR_MS;
    telemetry.log.record(t::row(QueryFacts {
        name: Some(t::name("one.example.")),
        client: Some(std::net::IpAddr::from([192, 0, 2, 1])),
        ..t::facts(hour + 10, 1, 0, Source::Forwarded)
    }));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    assert!(
        telemetry
            .store
            .reader()
            .unwrap()
            .top(Top::Domains, 0, i64::MAX, 10)
            .unwrap()
            .ranked
            .iter()
            .any(|ranked| ranked.key == "one.example.")
    );

    telemetry
        .log
        .redact(Column::Name, true, "alice", UnixMillis::new(9000))
        .unwrap();

    let reader = telemetry.store.reader().unwrap();
    let domains = reader.top(Top::Domains, 0, i64::MAX, 10).unwrap().ranked;
    assert!(
        domains.iter().all(|ranked| ranked.key == OTHER),
        "the name is still in the list: {domains:?}"
    );
    // Clearing without a purge leaves the client list alone.
    assert!(
        reader
            .top(Top::Clients, 0, i64::MAX, 10)
            .unwrap()
            .ranked
            .iter()
            .any(|ranked| ranked.key == "192.0.2.1")
    );
}

/// A rebuild of an hour drops a key that has left the top list, rather than
/// leaving it at its old count for ever.
#[test]
fn a_rebuild_drops_a_key_that_left_the_list() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path(), Retention::default());
    let hour = 400 * 24 * HOUR_MS;
    telemetry.log.record(t::row(QueryFacts {
        name: Some(t::name("one.example.")),
        ..t::facts(hour + 10, 1, 0, Source::Forwarded)
    }));
    telemetry.store.fold_now(&telemetry.log).unwrap();

    // The row goes, the way a redaction takes a name.
    telemetry
        .log
        .redact(Column::Name, false, "alice", UnixMillis::new(3000))
        .unwrap();
    // And a new row makes the hour dirty again, so it is rebuilt.
    telemetry.log.record(t::row(QueryFacts {
        name: Some(t::name("two.example.")),
        ..t::facts(hour + 20, 1, 0, Source::Forwarded)
    }));
    telemetry.store.fold_now(&telemetry.log).unwrap();

    let domains = telemetry
        .store
        .reader()
        .unwrap()
        .top(Top::Domains, 0, i64::MAX, 10)
        .unwrap()
        .ranked;
    assert!(
        domains.iter().all(|ranked| ranked.key != "one.example."),
        "a key that left the rows stayed in the list: {domains:?}"
    );
    assert!(domains.iter().any(|ranked| ranked.key == "two.example."));
}
