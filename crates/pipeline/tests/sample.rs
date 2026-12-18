//! A query log that keeps one question in N as a row: the rows that the pipeline writes, and the
//! questions that the statistics still count.
//!
//! Only in a build with debug assertions: the counts reach the hours only after a flush of the log
//! and a build of the view, which the manual clock of the tests steps, and a release build has no
//! manual clock. A wait on the wall clock would take a minute for each test.

#![cfg(debug_assertions)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use cache::{Cache, StaleLimits, TtlLimits};
use dns_proto::{Class, Name, RData, Record, Ttl};
use pipeline::{DnsService, PeerAddress, QueryContext, Relays, Transport};
use query_log::{OneIn, Privacy, Running};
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

/// A service whose cache answers `host.example.test.` type A, with a log of segments at `dir`
/// that keeps one question in `n`, on the manual clock of the test: the writer flushes and builds
/// the view of the hours only at a step of the test.
fn service(dir: &std::path::Path, n: u32) -> (DnsService, Running, Arc<query_log::flow::Manual>) {
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let clock = query_log::flow::Manual::at(now);
    let telemetry = query_log::testing::store_on_disk_at(dir, Privacy::STORE_ALL, &clock);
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
    (service, telemetry, clock)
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

/// Take every item of the feed, flush the frames and the counts, and build the view of the hours,
/// each by a step of the manual clock.
fn settled(telemetry: &Running, clock: &query_log::flow::Manual) {
    query_log::testing::until_published(&telemetry.store, clock);
    query_log::testing::step_store(clock, query_log::flow::FLUSH_EVERY);
    query_log::testing::step_store(clock, query_log::VIEW_EVERY);
}

/// The rows of the log, and the questions that the hours of today count, once every item is
/// flushed and the view is built.
fn rows_and_questions(telemetry: &Running, clock: &query_log::flow::Manual) -> (u64, u64) {
    settled(telemetry, clock);
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let questions =
        query_log::testing::questions(&telemetry.store, now - 2 * 3_600_000, now + 3_600_000);
    let rows = query_log::testing::rows(&telemetry.store, 0).len();
    (u64::try_from(rows).unwrap(), questions)
}

/// Ten answered questions at one in 3 leave 4 rows, the 1st, 4th, 7th and 10th, and the hours count
/// all 10. At one in 1 every question is a row. Break: record every question as a row whatever the
/// sample, and the log holds 10 rows.
#[test]
fn one_question_in_n_is_a_row_and_every_one_is_counted() {
    for (n, rows) in [(3, 4), (1, 10)] {
        let dir = tempfile::tempdir().unwrap();
        let (service, telemetry, clock) = service(dir.path(), n);
        ask(&service, 1, 10);
        assert_eq!(
            rows_and_questions(&telemetry, &clock),
            (rows, 10),
            "one in {n}"
        );
    }
}

/// With `store_clients` on, a question that the log keeps no row of counts its transport in its
/// hour, as a row does: ten questions over UDP at one in 3 give 10 in `udp`, from 4 rows and 6
/// counts. Break: the pipeline makes the count with `QueryCount::new`, and the hours give 4.
#[test]
fn a_counted_question_keeps_its_transport_in_its_hour() {
    let dir = tempfile::tempdir().unwrap();
    let (service, telemetry, clock) = service(dir.path(), 3);
    ask(&service, 1, 10);
    assert_eq!(rows_and_questions(&telemetry, &clock), (4, 10));
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let transports =
        query_log::testing::transports(&telemetry.store, now - 2 * 3_600_000, now + 3_600_000);
    assert_eq!((transports.udp, transports.tls), (10, 0), "{transports:?}");
}

/// A transfer asked over the query path, an AXFR or an IXFR, is always a row, whatever the sample,
/// and it does not move the counter: at one in 10, three AXFR and two IXFR, then an A question,
/// which is the first that the counter sees, and is kept. Breaks: sample transfers as other
/// questions, and the five leave one row; let a transfer step the counter, and the A question is
/// the sixth and is counted.
#[test]
fn a_transfer_is_always_a_row() {
    let dir = tempfile::tempdir().unwrap();
    let (service, telemetry, clock) = service(dir.path(), 10);
    ask(&service, 252, 3);
    ask(&service, 251, 2);
    ask(&service, 1, 1);
    assert_eq!(rows_and_questions(&telemetry, &clock), (6, 6));
}

/// A transfer between kept questions starts no run of N: at one in 10, ten A questions and an AXFR
/// in turn, three times, keep six rows, and the writer puts all six in one frame. The log on the
/// disk holds one run, of one in 10 from the id of the first row, and then the frame of the six
/// rows: the transfers start no other run. A frame holds rows of one N, and a transfer holds none,
/// so a transfer that held one in 1 would start a frame of its own, and the A row after it another.
/// Breaks: give a transfer `OneIn::EVERY`, and the six rows are six frames under six runs; write no
/// run, and the log holds the rows alone.
#[test]
fn a_transfer_starts_no_run() {
    let dir = tempfile::tempdir().unwrap();
    let (service, telemetry, clock) = service(dir.path(), 10);
    for _ in 0..3 {
        ask(&service, 1, 10);
        ask(&service, 252, 1);
    }
    settled(&telemetry, &clock);
    assert_eq!(query_log::testing::frames_of_rows(&telemetry.store), [6]);
    let sampling = query_log::testing::sampling_on_disk(&telemetry.store);
    let ten = OneIn::of(10);
    match sampling.as_slice() {
        [(Some(one_in), first_id), (None, first_row)] => {
            assert_eq!(*one_in, ten, "{sampling:?}");
            assert_eq!(
                first_id, first_row,
                "the run starts at the first row: {sampling:?}"
            );
        }
        _ => panic!("not one run and then the frame of the rows: {sampling:?}"),
    }
}

/// A reload changes N for the next question: at one in 3 the 1st of 3 is kept, then at one in 1
/// every one is. Break: take N from elsewhere than the settings of the question, and the second
/// three keep one.
#[test]
fn a_reload_changes_n_for_the_next_question() {
    let dir = tempfile::tempdir().unwrap();
    let (service, telemetry, clock) = service(dir.path(), 3);
    ask(&service, 1, 3);
    sample(&service, 1, 2);
    ask(&service, 1, 3);
    assert_eq!(rows_and_questions(&telemetry, &clock), (4, 6));
}
