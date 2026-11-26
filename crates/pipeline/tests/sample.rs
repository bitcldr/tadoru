//! A query log that keeps one question in N as a row: the rows that the pipeline writes, and the
//! questions that the statistics still count.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use cache::{Cache, StaleLimits, TtlLimits};
use dns_proto::{Class, Name, RData, Record, Ttl};
use pipeline::{DnsService, PeerAddress, QueryContext, Relays, Transport};
use query_log::{OneIn, Privacy, Retention, Telemetry, TelemetryStore};
use tadoru_core::{Kept, RecordSet, Revision};

/// A question for `host.example.test.` of type `qtype`, class IN, with the RD bit and no EDNS.
fn query(qtype: u16) -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["host", "example", "test"] {
        bytes.push(u8::try_from(label.len()).unwrap());
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes.extend_from_slice(&qtype.to_be_bytes());
    bytes.extend_from_slice(&[0, 1]);
    bytes
}

fn context() -> QueryContext {
    QueryContext::new(
        PeerAddress::new(SocketAddr::from(([192, 168, 0, 1], 53535))).unwrap(),
        SocketAddr::from(([192, 0, 2, 53], 53)),
        Transport::Udp,
        1232,
        Relays::PLAIN,
    )
}

/// A service whose cache answers `host.example.test.` type A, with a log at `dir` that keeps one
/// question in `n`.
fn service(dir: &std::path::Path, n: u32) -> (DnsService, Telemetry) {
    let telemetry = TelemetryStore::open(dir, Retention::default()).unwrap();
    telemetry
        .store
        .reload(Retention::default(), Privacy::STORE_ALL);
    let cache = Arc::new(Cache::new(
        TtlLimits::default(),
        StaleLimits::OFF,
        Cache::DEFAULT_BYTES,
    ));
    let service = DnsService::new()
        .with_cache(Arc::clone(&cache))
        .with_query_log(telemetry.log.clone());
    sample(&service, n, 1);
    let record = Record::new(
        Name::from_text("host.example.test.").unwrap(),
        Class::IN,
        Ttl::new(3_600).unwrap(),
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    );
    let set = RecordSet::new(vec![record]).unwrap();
    assert!(cache.insert(
        service.cache_generation(),
        set,
        Kept::UNCHECKED,
        Instant::now()
    ));
    (service, telemetry)
}

/// Reload `service` to keep one question in `n`, as revision `revision`.
fn sample(service: &DnsService, n: u32, revision: u64) {
    let mut settings = service.settings();
    settings.sample = OneIn::of(n);
    service.reload(Revision::new(revision), settings);
}

/// Ask `service` `times` questions of type `qtype`.
fn ask(service: &DnsService, qtype: u16, times: usize) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let query = query(qtype);
    for _ in 0..times {
        let mut out = Vec::with_capacity(1232);
        runtime.block_on(service.handle(&query, context(), &mut out));
    }
}

/// The rows of the log, and the questions that the hours of today count, after a fold that
/// flushes the counts first.
fn rows_and_questions(telemetry: &Telemetry) -> (u64, u64) {
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let reader = telemetry.store.reader().unwrap();
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let hours = reader.hourly(now - 2 * 3_600_000, now + 3_600_000).unwrap();
    let questions = hours.iter().map(|hour| hour.queries).sum();
    (reader.count().unwrap(), questions)
}

/// Ten answered questions at one in 3 leave 4 rows, the 1st, 4th, 7th and 10th, and the hours count
/// all 10. At one in 1 every question is a row. Break: record every question as a row whatever the
/// sample, and the log holds 10 rows.
#[test]
fn one_question_in_n_is_a_row_and_every_one_is_counted() {
    for (n, rows) in [(3, 4), (1, 10)] {
        let dir = tempfile::tempdir().unwrap();
        let (service, telemetry) = service(dir.path(), n);
        ask(&service, 1, 10);
        assert_eq!(rows_and_questions(&telemetry), (rows, 10), "one in {n}");
    }
}

/// A transfer asked over the query path, an AXFR or an IXFR, is always a row, whatever the sample,
/// and it does not move the counter: at one in 10, three AXFR and two IXFR, then an A question,
/// which is the first that the counter sees, and is kept. Breaks: sample transfers as other
/// questions, and the five leave one row; let a transfer step the counter, and the A question is
/// the sixth and is counted.
#[test]
fn a_transfer_is_always_a_row() {
    let dir = tempfile::tempdir().unwrap();
    let (service, telemetry) = service(dir.path(), 10);
    ask(&service, 252, 3);
    ask(&service, 251, 2);
    ask(&service, 1, 1);
    assert_eq!(rows_and_questions(&telemetry), (6, 6));
}

/// A transfer between kept questions starts no run of N: at one in 10, ten A questions and an AXFR
/// in turn, three times, leave one run in the file. Break: give a transfer a row of one in 1, and
/// each transfer and the row after it start a run. Only in a debug build, which has the held read
/// of the log.
#[cfg(debug_assertions)]
#[test]
fn a_transfer_starts_no_run() {
    let dir = tempfile::tempdir().unwrap();
    let (service, telemetry) = service(dir.path(), 10);
    for _ in 0..3 {
        ask(&service, 1, 10);
        ask(&service, 252, 1);
    }
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let read = query_log::hold_read(dir.path());
    let runs: i64 = read
        .query_row("SELECT COUNT(*) FROM sample_runs", (), |row| row.get(0))
        .unwrap();
    assert_eq!(runs, 1);
}

/// A reload changes N for the next question: at one in 3 the 1st of 3 is kept, then at one in 1
/// every one is. Break: take N from elsewhere than the settings of the question, and the second
/// three keep one.
#[test]
fn a_reload_changes_n_for_the_next_question() {
    let dir = tempfile::tempdir().unwrap();
    let (service, telemetry) = service(dir.path(), 3);
    ask(&service, 1, 3);
    sample(&service, 1, 2);
    ask(&service, 1, 3);
    assert_eq!(rows_and_questions(&telemetry), (4, 6));
}
