//! The counts of an hour that migration 15 adds: the sources, `authoritative`, `failures`, the
//! transports and `devices`, as the folding writes them and `Reader::hourly` reads them back.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::params;
use tadoru_core::UnixMillis;

use super::*;
use crate::QueryFacts;
use crate::testing as t;

/// The start of an hour, in milliseconds since the Unix epoch.
const HOUR: i64 = 400 * 24 * HOUR_MS;

/// A log that may write everything, the way a running server's first commit leaves it.
fn opened(state_root: &Path) -> Telemetry {
    let telemetry = TelemetryStore::open(state_root, Retention::default()).unwrap();
    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);
    telemetry
}

/// The bucket of `hour`, as the API reads it.
fn bucket(telemetry: &Telemetry, hour: i64) -> Hourly {
    let mut hours = telemetry
        .store
        .reader()
        .unwrap()
        .hourly(hour, hour)
        .unwrap();
    assert_eq!(hours.len(), 1, "{hours:?}");
    hours.swap_remove(0)
}

/// A question of `source` over `transport`, with this code and AA bit, from 192.0.2.1.
fn asked(
    at: i64,
    source: Source,
    rcode: u16,
    authoritative: bool,
    transport: Transport,
) -> QueryFacts<'static> {
    QueryFacts {
        client: Some(IpAddr::from([192, 0, 2, 1])),
        transport: Some(transport),
        authoritative: Some(authoritative),
        ..t::facts(at, 1, rcode, source)
    }
}

/// One hour with a different count for each source and each transport: zone answers, a REFUSED
/// that the server wrote, a `local` row with no AA bit, an alias of a zone that an upstream
/// finished (`forwarded` with the AA bit), and an update that looks like all of them. The parts of
/// "How answered" partition the questions: `authoritative`, the rest of `local`, and every other
/// source. `failures` is what `failure=true` finds, and the update counts nowhere. A second fold
/// of the hour from nothing writes the same bucket. Break: count `authoritative = 1` without
/// `source = 'local'`, and the alias counts too. A second: leave `kind = 'query'` out, and the
/// update counts in `local`, `authoritative`, `udp` and `failures`. A third: swap two sums, and
/// the literal differs.
#[test]
fn the_parts_of_how_answered_are_disjoint_by_source() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path());
    // Source, code, AA bit, and how many such rows.
    let kinds: [(Source, u16, Option<bool>, usize); 13] = [
        (Source::Cache, 0, Some(false), 3),
        (Source::Stale, 0, Some(false), 1),
        (Source::Synthesized, 3, Some(false), 2),
        (Source::Forwarded, 3, Some(false), 3),
        // An alias in a zone of this server to a name outside it, which an upstream finished.
        (Source::Forwarded, 0, Some(true), 1),
        (Source::Recursed, 2, Some(false), 5),
        // Zone answers, a REFUSED that the server wrote, a row with no AA bit, and two more.
        (Source::Local, 0, Some(true), 3),
        (Source::Local, 5, Some(false), 1),
        (Source::Local, 0, None, 1),
        (Source::Local, 0, Some(false), 2),
        // A blocked question is not a failure, whatever its code.
        (Source::Blocked, 5, Some(false), 6),
        (Source::Blocked, 0, Some(false), 0),
        (Source::Cache, 0, Some(false), 0),
    ];
    // The transports of the first 21 rows: 1, 2, 3, 4, 5 and 6 of each, so a column or a parameter
    // that two transports swap shows. The other 7 have none.
    let transports = [
        Transport::Udp,
        Transport::Tcp,
        Transport::Tcp,
        Transport::Tls,
        Transport::Tls,
        Transport::Tls,
        Transport::Https,
        Transport::Https,
        Transport::Https,
        Transport::Https,
        Transport::Quic,
        Transport::Quic,
        Transport::Quic,
        Transport::Quic,
        Transport::Quic,
        Transport::Http3,
        Transport::Http3,
        Transport::Http3,
        Transport::Http3,
        Transport::Http3,
        Transport::Http3,
    ];
    let rows = kinds
        .iter()
        .flat_map(|&(source, rcode, aa, count)| std::iter::repeat_n((source, rcode, aa), count));
    for (place, (source, rcode, aa)) in (0..).zip(rows) {
        telemetry.log.record(t::row(QueryFacts {
            client: Some(IpAddr::from([192, 0, 2, 1])),
            transport: transports.get(place).copied(),
            authoritative: aa,
            ..t::facts(HOUR + 1 + i64::try_from(place).unwrap(), 1, rcode, source)
        }));
    }
    telemetry.log.record(t::row(QueryFacts {
        kind: Kind::Update,
        client_name: Some(t::client("laptop")),
        ..asked(HOUR + 100, Source::Local, 2, true, Transport::Udp)
    }));
    telemetry.store.fold_now(&telemetry.log).unwrap();

    let hour = bucket(&telemetry, HOUR);
    assert_eq!(
        (hour.queries, hour.cached, hour.blocked, hour.failed),
        (28, 3, 6, 5)
    );
    assert_eq!(hour.devices, Some(1), "the update's client counts not");
    let parts = hour.breakdown.unwrap();
    assert_eq!(
        parts,
        Breakdown {
            authoritative: 3,
            forwarded: 4,
            recursed: 5,
            local: 7,
            stale: 1,
            synthesized: 2,
            failures: 6,
            transports: Transports {
                udp: 1,
                tcp: 2,
                tls: 3,
                https: 4,
                quic: 5,
                h3: 6,
            },
        }
    );
    // The parts of "How answered", as the console draws them, cover each question once.
    let other_local = parts.local - parts.authoritative;
    assert_eq!(
        parts.authoritative
            + other_local
            + parts.forwarded
            + parts.recursed
            + hour.cached
            + parts.stale
            + parts.synthesized
            + hour.blocked,
        hour.queries
    );

    // The rows that the filter of a page finds are the count, and the update is not among them.
    let reader = telemetry.store.reader().unwrap();
    let failed = reader
        .filtered(
            HOUR,
            HOUR + HOUR_MS - 1,
            &Filter {
                failure: Some(true),
                ..Filter::default()
            },
            Cursor::Newest,
            100,
        )
        .unwrap();
    assert_eq!(failed.rows.len(), 6);

    // The fold of the hour again, from a watermark of nothing, writes the same bucket.
    let raw = Connection::open(telemetry.store.path().unwrap()).unwrap();
    raw.execute("UPDATE stats_watermark SET folded_rowid = 0", [])
        .unwrap();
    assert_eq!(telemetry.store.fold_now(&telemetry.log).unwrap().hours, 1);
    assert_eq!(bucket(&telemetry, HOUR), hour);
}

/// A name of `clients.toml` counts once whatever addresses it used, and an address with no name
/// once. A name that reads like an address and that address unnamed are two devices, and the name
/// `default` is no name. An hour where no question names a client has no count, a name with no
/// address is one device, and one address under two names is two. Break: count
/// `COALESCE(NULLIF(client_name, 'default'), client)` with no prefix, and the second hour counts
/// 2. A second: answer 0 rather than `None`, and the third hour reads `Some(0)`.
#[test]
fn devices_count_a_name_once_and_each_unnamed_address_once() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path());
    let from = |at: i64, address: Option<[u8; 4]>, name: Option<&str>| {
        t::row(QueryFacts {
            client: address.map(IpAddr::from),
            client_name: name.map(t::client),
            ..t::facts(at, 1, 0, Source::Forwarded)
        })
    };
    let hour = |n: i64| HOUR + n * HOUR_MS;
    for row in [
        from(hour(0) + 1, Some([192, 0, 2, 1]), Some("laptop")),
        from(hour(0) + 2, Some([192, 0, 2, 2]), Some("laptop")),
        from(hour(0) + 3, Some([192, 0, 2, 3]), Some("laptop")),
        from(hour(0) + 4, Some([192, 0, 2, 4]), None),
        from(hour(0) + 5, Some([192, 0, 2, 5]), None),
        from(hour(0) + 6, Some([192, 0, 2, 5]), None),
        from(hour(1) + 2, Some([192, 0, 2, 7]), None),
        from(hour(1) + 3, Some([192, 0, 2, 8]), Some("default")),
        from(hour(2) + 1, None, None),
        from(hour(2) + 2, None, None),
        from(hour(3) + 1, None, Some("printer")),
        from(hour(4) + 1, Some([192, 0, 2, 10]), Some("phone")),
        from(hour(4) + 2, Some([192, 0, 2, 10]), Some("tablet")),
    ] {
        telemetry.log.record(row);
    }
    // A client name that reads like an address. A name of `clients.toml` holds no dot, so no
    // row that the query path records has one: it goes in by SQL, as an older build could
    // write it.
    Connection::open(telemetry.store.path().unwrap())
        .unwrap()
        .execute(
            "INSERT INTO queries (at, client, client_name, qtype, rcode, answers, elapsed_us,
                 source, kind, policy)
             VALUES (?1, x'c0000209', '192.0.2.7', 1, 0, 0, 0, 'forwarded', 'query', 'applied')",
            [hour(1) + 1],
        )
        .unwrap();
    telemetry.store.fold_now(&telemetry.log).unwrap();

    let devices: Vec<Option<u64>> = (0..5)
        .map(|n| bucket(&telemetry, hour(n)).devices)
        .collect();
    assert_eq!(devices, [Some(3), Some(3), None, Some(1), Some(2)]);
}

/// `devices` follows `store_clients`, and the transports stay counts of the hour. An hour first
/// folded with the switch off has no `devices`, though its rows name clients, and its other
/// counts are there. With the switch on, the hour counts its devices. A later fold with the switch
/// off keeps that count, and a row with no client carries no transport, as the writer leaves it
/// with the switch off, so the sum of the transports falls below the questions. The rows go in by
/// SQL, so the first pass of the writer, which can fold at any moment, folds under the same
/// switches as the test. Break: ignore the switch in `bucket_of`, and the first read is `Some(2)`.
/// A second: write `excluded.devices` with the switch off, and the last read is `None`.
#[test]
fn devices_follow_the_clients_switch() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path());
    let raw = Connection::open(telemetry.store.path().unwrap()).unwrap();
    let insert = |at: i64, client: Option<&str>, transport: Option<&str>| {
        raw.execute(
            "INSERT INTO queries (at, client, qtype, rcode, answers, elapsed_us, source, transport)
             VALUES (?1, ?2, 1, 0, 1, 10, 'forwarded', ?3)",
            params![
                at,
                client.map(|client| address::Packed::of(client.parse().unwrap())),
                transport
            ],
        )
        .unwrap();
    };
    let switch = |clients: bool| {
        telemetry.store.reload(
            Retention::default(),
            crate::Privacy {
                store_names: true,
                store_clients: clients,
            },
        );
    };

    switch(false);
    insert(HOUR + 1, Some("192.0.2.1"), Some("udp"));
    insert(HOUR + 2, Some("192.0.2.2"), Some("udp"));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let first = bucket(&telemetry, HOUR);
    assert_eq!(first.devices, None);
    assert_eq!(first.breakdown.map(|parts| parts.transports.udp), Some(2));

    switch(true);
    insert(HOUR + 3, Some("192.0.2.3"), Some("udp"));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!(bucket(&telemetry, HOUR).devices, Some(3));

    switch(false);
    insert(HOUR + 4, None, None);
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let off = bucket(&telemetry, HOUR);
    assert_eq!(off.queries, 4);
    assert_eq!(off.devices, Some(3));
    assert_eq!(off.breakdown.map(|parts| parts.transports.udp), Some(3));

    // With the switch on again, a fold counts the devices of the rows, and a new one adds.
    switch(true);
    insert(HOUR + 5, Some("192.0.2.5"), Some("udp"));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!(bucket(&telemetry, HOUR).devices, Some(4));
}

/// Before the first reload of the switches, a redaction of `client` is refused ahead of the measure
/// of its room: a disk of one byte answers `PrivacyNotRead` too. It clears nothing and records
/// nothing, and the rows of the last run that wait keep their clients. A redaction of `name` does
/// not fold, so it clears then. After the first reload the redaction of `client` clears, and the
/// hour keeps two devices, one over UDP and one over HTTPS. Breaks: leave the check
/// out of `do_work`, and the disk of one byte answers `NoRoomToRedact`. Leave out both checks, and
/// the first redaction clears both rows. Refuse a redaction of `name` too, and the control fails.
#[test]
fn a_redaction_of_clients_before_the_first_reload_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let from = |at: i64, last: u8, transport: Transport| {
        t::row(QueryFacts {
            client: Some(IpAddr::from([192, 0, 2, last])),
            name: Some(t::name("www.example.com.")),
            transport: Some(transport),
            ..t::facts(at, 1, 0, Source::Forwarded)
        })
    };
    {
        let last_run = opened(dir.path());
        // Past the first pass of the writer, so the rows wait for the fold in the next run.
        std::thread::sleep(BATCH_WAIT * 3);
        last_run.log.record(from(HOUR + 1, 1, Transport::Udp));
        last_run.log.record(from(HOUR + 2, 2, Transport::Https));
        let reader = last_run.store.reader().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while reader.count().unwrap() < 2 {
            assert!(Instant::now() < deadline, "the rows were never written");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    let recorded = |column: &str| -> i64 {
        telemetry
            .store
            .reader()
            .unwrap()
            .connection
            .query_row(
                "SELECT COUNT(*) FROM redactions WHERE column_name = ?1",
                [column],
                |row| row.get(0),
            )
            .unwrap()
    };
    {
        let _room = super::gate::Room::report(dir.path(), super::gate::Reported::Free(1)).unwrap();
        let refused = telemetry
            .log
            .redact(Column::Client, false, "alice", UnixMillis::new(5000));
        assert!(
            matches!(refused, Err(StoreError::PrivacyNotRead)),
            "{refused:?}"
        );
    }
    let refused = telemetry
        .log
        .redact(Column::Client, true, "alice", UnixMillis::new(5000));
    assert!(
        matches!(refused, Err(StoreError::PrivacyNotRead)),
        "{refused:?}"
    );
    assert_eq!(telemetry.store.carrying(Column::Client).unwrap(), 2);
    assert_eq!(recorded("client"), 0);

    assert_eq!(
        telemetry
            .log
            .redact(Column::Name, false, "alice", UnixMillis::new(5000))
            .unwrap(),
        2
    );
    assert_eq!(telemetry.store.carrying(Column::Name).unwrap(), 0);
    assert_eq!(recorded("name"), 1);

    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);
    assert_eq!(
        telemetry
            .log
            .redact(Column::Client, false, "alice", UnixMillis::new(6000))
            .unwrap(),
        2
    );
    assert_eq!(telemetry.store.carrying(Column::Client).unwrap(), 0);
    assert_eq!(recorded("client"), 1);
    let kept = bucket(&telemetry, HOUR);
    assert_eq!((kept.queries, kept.devices), (2, Some(2)));
    assert_eq!(
        kept.breakdown.map(|parts| parts.transports),
        Some(Transports {
            udp: 1,
            https: 1,
            ..Transports::default()
        })
    );
}

/// A redaction of `client` keeps the device and transport counts of an hour, and the rows after
/// it add to them. An hour is folded with two devices over HTTPS, and a third row over UDP waits
/// unfolded. With the switch off, the redaction folds that row first and clears every row. A
/// question with no client folds in the hour and lowers nothing. With the switch on, a new device
/// over TLS adds one device and one TLS question. Break: leave `keep_counts` out, and the last
/// read gives HTTPS 0 and one device. A second: leave `fold_pending` out of it, and UDP is 0.
#[test]
fn a_redaction_of_clients_keeps_the_counts_of_an_hour() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path());
    // The first pass of the writer folds at the end of its first batch, and the next one five
    // minutes later. Past it, only the calls of the test fold, so the row that waits is folded by
    // the redaction and by nothing else.
    std::thread::sleep(BATCH_WAIT * 3);
    let reader = telemetry.store.reader().unwrap();
    let from = |at: i64, last: u8, transport: Transport| {
        t::row(QueryFacts {
            client: Some(IpAddr::from([192, 0, 2, last])),
            transport: Some(transport),
            ..t::facts(at, 1, 0, Source::Forwarded)
        })
    };
    telemetry.log.record(from(HOUR + 1, 1, Transport::Https));
    telemetry.log.record(from(HOUR + 2, 2, Transport::Https));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    telemetry.log.record(from(HOUR + 3, 3, Transport::Udp));
    let deadline = Instant::now() + Duration::from_secs(10);
    while reader.count().unwrap() < 3 {
        assert!(Instant::now() < deadline, "the row was never written");
        std::thread::sleep(Duration::from_millis(10));
    }

    telemetry.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: true,
            store_clients: false,
        },
    );
    telemetry
        .log
        .redact(Column::Client, false, "alice", UnixMillis::new(5000))
        .unwrap();
    assert_eq!(telemetry.store.carrying(Column::Client).unwrap(), 0);
    telemetry
        .log
        .record(t::row(t::facts(HOUR + 4, 1, 0, Source::Forwarded)));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let after = bucket(&telemetry, HOUR);
    assert_eq!((after.queries, after.devices), (4, Some(2)));
    assert_eq!(
        after.breakdown.map(|parts| parts.transports),
        Some(Transports {
            udp: 1,
            https: 2,
            ..Transports::default()
        })
    );

    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);
    telemetry.log.record(from(HOUR + 5, 4, Transport::Tls));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let grown = bucket(&telemetry, HOUR);
    assert_eq!((grown.queries, grown.devices), (5, Some(3)));
    assert_eq!(
        grown.breakdown.map(|parts| parts.transports),
        Some(Transports {
            udp: 1,
            tls: 1,
            https: 2,
            ..Transports::default()
        })
    );
}

/// A redaction of `client` keeps the count of DoH on HTTP/3 of an hour beside the others, from a
/// folded row and from one that waits, and a fold after it adds the new rows to it. A second
/// redaction runs the update of a kept hour, and the count stays. The counts differ, so a column
/// that `keep_counts`, its update or the sum of the kept counts swaps or drops shows. Breaks: leave
/// `h3` out of the insert of `keep_counts`, and the read after the first fold gives 1; leave it out
/// of its update, and the second redaction gives 2; leave `kept.h3` out of the sum, and the read
/// after the first fold gives 1.
#[test]
fn a_redaction_of_clients_keeps_the_count_of_http3() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = opened(dir.path());
    // As above: past the first passes of the writer, only the calls of the test fold.
    std::thread::sleep(BATCH_WAIT * 3);
    let reader = telemetry.store.reader().unwrap();
    let from = |at: i64, last: u8, transport: Transport| {
        t::row(QueryFacts {
            client: Some(IpAddr::from([192, 0, 2, last])),
            transport: Some(transport),
            ..t::facts(at, 1, 0, Source::Forwarded)
        })
    };
    telemetry.log.record(from(HOUR + 1, 1, Transport::Http3));
    telemetry.log.record(from(HOUR + 2, 2, Transport::Https));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    telemetry.log.record(from(HOUR + 3, 3, Transport::Http3));
    let deadline = Instant::now() + Duration::from_secs(10);
    while reader.count().unwrap() < 3 {
        assert!(Instant::now() < deadline, "the row was never written");
        std::thread::sleep(Duration::from_millis(10));
    }
    let transports = |telemetry: &Telemetry| {
        bucket(telemetry, HOUR)
            .breakdown
            .map(|parts| (parts.transports.https, parts.transports.h3))
    };

    telemetry.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: true,
            store_clients: false,
        },
    );
    telemetry
        .log
        .redact(Column::Client, false, "alice", UnixMillis::new(5000))
        .unwrap();
    assert_eq!(transports(&telemetry), Some((1, 2)), "after the redaction");

    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);
    telemetry.log.record(from(HOUR + 4, 4, Transport::Http3));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!(transports(&telemetry), Some((1, 3)), "a new row adds to it");

    telemetry.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: true,
            store_clients: false,
        },
    );
    telemetry
        .log
        .redact(Column::Client, false, "alice", UnixMillis::new(5000))
        .unwrap();
    telemetry
        .log
        .record(t::row(t::facts(HOUR + 5, 1, 0, Source::Forwarded)));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!(transports(&telemetry), Some((1, 3)), "the second redaction");
}
