//! The answer of the route and the blocking thread of its conversion. The waits of these tests
//! end on a signal of the code or at a bound of seconds, never on a guess of timing.

use std::sync::atomic::AtomicUsize;
use std::sync::mpsc;
use std::time::Duration;

use serde_json::json;

use super::*;

/// The flags of a reply with QR, RD and RA set and the response code 0.
const ANSWER: [u8; 2] = [0x81, 0x80];

/// A reply of ID 0x1234 to `a. A IN`, with the record `a. 300 IN A 192.0.2.1`.
fn small() -> Vec<u8> {
    [
        &[0x12, 0x34][..],
        &ANSWER,
        &[0, 1, 0, 1, 0, 0, 0, 0],
        &[1, b'a', 0, 0, 1, 0, 1],
        &[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1],
    ]
    .concat()
}

/// A reply to `. A IN` with `count` A records of the root.
fn many(count: u16) -> Vec<u8> {
    let mut out = [
        &[0x12, 0x34][..],
        &ANSWER,
        &[0, 1],
        &count.to_be_bytes(),
        &[0, 0, 0, 0],
    ]
    .concat();
    out.extend_from_slice(&[0, 0, 1, 0, 1]);
    for _ in 0..count {
        out.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1]);
    }
    out
}

fn server() -> DnsClientServer {
    DnsClientServer {
        address: Some("192.0.2.53".parse().unwrap()),
        port: 853,
        certificate_name: Some("dns.example".to_owned()),
        path: None,
        host_name: None,
        resolved: Vec::new(),
    }
}

fn attempt(outcome: DnsClientAttemptOutcome, problem: Option<&str>) -> DnsClientAttempt {
    DnsClientAttempt {
        transport: DnsClientTransport::Tls,
        outcome,
        problem: problem.map(str::to_owned),
        handshake_us: Some(1200),
        elapsed_us: 3400,
        size: Some(43),
        status: None,
        content_type: None,
        dropped_datagrams: None,
        age: None,
    }
}

fn answered(octets: Vec<u8>) -> Unconverted {
    Unconverted::answered(
        server(),
        vec![attempt(DnsClientAttemptOutcome::Answered, None)],
        octets,
    )
}

fn later() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

/// The JSON of the attempt of [`answered`], written by hand.
fn attempt_json() -> serde_json::Value {
    json!({"transport": "tls", "outcome": "answered", "handshake_us": 1200, "elapsed_us": 3400,
           "size": 43})
}

/// Wait, by a bound of seconds, until `permit` is the one share left.
async fn alone(permit: &Arc<()>) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while Arc::strong_count(permit) > 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the permit dropped");
}

#[tokio::test]
async fn a_query_with_no_answer_is_built_at_once_and_drops_its_permit() {
    let permit = Arc::new(());
    let query = Unconverted::unanswered(
        server(),
        vec![DnsClientAttempt {
            transport: DnsClientTransport::Udp,
            handshake_us: None,
            size: None,
            dropped_datagrams: Some(2),
            ..attempt(
                DnsClientAttemptOutcome::Timeout,
                Some("no reply came back in time"),
            )
        }],
        Unanswered::Timeout,
        None,
    );
    let reply = query.convert(later(), Arc::clone(&permit)).await.unwrap();
    assert_eq!(Arc::strong_count(&permit), 1);
    assert_eq!(
        serde_json::to_value(&reply).unwrap(),
        json!({
            "server": {"address": "192.0.2.53", "port": 853, "certificate_name": "dns.example",
                       "resolved": []},
            "outcome": "timeout",
            "attempts": [{"transport": "udp", "outcome": "timeout",
                          "problem": "no reply came back in time", "elapsed_us": 3400,
                          "dropped_datagrams": 2}],
        })
    );
}

#[tokio::test]
async fn an_answer_is_converted_on_a_blocking_thread() {
    let permit = Arc::new(());
    let reply = answered(small())
        .convert(later(), Arc::clone(&permit))
        .await
        .unwrap();
    alone(&permit).await;
    assert_eq!(reply.outcome, DnsClientOutcome::Answered);
    assert_eq!(reply.problem, None);
    let value = serde_json::to_value(&reply).unwrap();
    assert_eq!(value["attempts"], json!([attempt_json()]));
    assert_eq!(
        value["message"]["answer"],
        json!([{"owner": "a.", "ttl": 300, "class": "IN", "type": "A", "data": "192.0.2.1",
                "zone_line": "a. 300 IN A 192.0.2.1"}])
    );
}

/// The deadline has passed as the conversion begins: it converts nothing, and the permit drops.
#[tokio::test]
async fn a_deadline_that_passed_before_the_conversion_converts_nothing() {
    let permit = Arc::new(());
    let ran = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&ran);
    let reply = answered(small())
        .convert_by(
            Instant::now(),
            Arc::clone(&permit),
            move |octets, time_left| {
                seen.store(true, Ordering::Release);
                convert(octets, time_left)
            },
        )
        .await
        .unwrap();
    alone(&permit).await;
    assert!(!ran.load(Ordering::Acquire), "the conversion ran");
    assert_eq!(
        serde_json::to_value(&reply).unwrap(),
        json!({
            "server": {"address": "192.0.2.53", "port": 853, "certificate_name": "dns.example",
                       "resolved": []},
            "outcome": "timeout",
            "problem": "no time was left to convert the reply",
            "attempts": [attempt_json()],
        })
    );
}

/// A conversion that stops at its clock, as `convert` does past the deadline, answers `timeout`.
#[tokio::test]
async fn a_conversion_that_finds_no_time_left_answers_timeout() {
    let reply = answered(small())
        .convert_by(later(), (), |_, _| Converted::Late)
        .await
        .unwrap();
    assert_eq!(
        (reply.outcome, reply.problem.as_deref(), reply.message),
        (DnsClientOutcome::Timeout, Some(NO_TIME), None)
    );
}

/// The handler answers at the deadline while the conversion still runs. The conversion keeps the
/// permit until it ends, and its flag is set, so its clock now says no. The clock of the runtime is
/// paused, and moves only when the test moves it, after the conversion said that it started
/// (review CR-004).
#[tokio::test(start_paused = true)]
async fn the_permit_stays_with_a_running_conversion_until_it_ends() {
    let permit = Arc::new(());
    let (started, start) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let (told, tell) = mpsc::channel::<bool>();
    let deadline = Instant::now() + Duration::from_secs(60);
    let handler = tokio::spawn(answered(small()).convert_by(
        deadline,
        Arc::clone(&permit),
        move |_, time_left| {
            let _ = started.send(());
            let _ = released.recv_timeout(Duration::from_secs(30));
            let _ = told.send(time_left());
            Converted::Late
        },
    ));
    // Another blocking thread waits for the start, so the task of the test stays free.
    tokio::task::spawn_blocking(move || start.recv_timeout(Duration::from_secs(30)))
        .await
        .unwrap()
        .expect("the conversion started");
    tokio::time::advance(Duration::from_secs(61)).await;
    let reply = handler.await.unwrap().unwrap();
    assert_eq!(reply.outcome, DnsClientOutcome::Timeout);
    assert_eq!(
        Arc::strong_count(&permit),
        2,
        "the conversion still holds the permit"
    );
    release.send(()).unwrap();
    assert_eq!(
        tell.recv_timeout(Duration::from_secs(10)),
        Ok(false),
        "the clock of the conversion says no after the handler answered"
    );
    alone(&permit).await;
}

/// A runtime with one blocking thread, which the test holds, so a conversion waits in the queue.
fn one_thread(paused: bool) -> tokio::runtime::Runtime {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.max_blocking_threads(1).enable_time();
    if paused {
        builder.start_paused(true);
    }
    builder.build().unwrap()
}

/// Wait until the one blocking thread has run every closure queued before this one. The queue of
/// the pool is in order, so a conversion queued before it has run by then.
async fn queue_drained() {
    tokio::time::timeout(Duration::from_secs(10), tokio::task::spawn_blocking(|| ()))
        .await
        .expect("the queue drains")
        .unwrap();
}

/// The future goes away while its conversion waits for the thread: the permit drops at once, while
/// the thread is still held, and the conversion never runs (reviews CR-P-004 and CR-001). The
/// control keeps the future.
#[test]
fn a_conversion_whose_future_went_away_frees_its_permit_and_never_runs() {
    for keep in [false, true] {
        one_thread(false).block_on(async {
            let (free, held) = mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = held.recv_timeout(Duration::from_secs(30));
            });
            let permit = Arc::new(());
            let ran = Arc::new(AtomicUsize::new(0));
            let seen = Arc::clone(&ran);
            let mut future = Box::pin(answered(small()).convert_by(
                later(),
                Arc::clone(&permit),
                move |octets, time_left| {
                    seen.fetch_add(1, Ordering::AcqRel);
                    convert(octets, time_left)
                },
            ));
            // One poll queues the conversion behind the blocker, which holds the only thread.
            let polled = tokio::time::timeout(Duration::from_millis(1), &mut future).await;
            assert!(
                polled.is_err(),
                "the conversion cannot run while the thread is held"
            );
            if !keep {
                drop(future);
                assert_eq!(
                    Arc::strong_count(&permit),
                    1,
                    "the permit drops while the thread is still held"
                );
                free.send(()).unwrap();
                blocker.await.unwrap();
                queue_drained().await;
                assert_eq!(ran.load(Ordering::Acquire), 0, "the conversion ran");
            } else {
                assert_eq!(Arc::strong_count(&permit), 2);
                free.send(()).unwrap();
                let reply = tokio::time::timeout(Duration::from_secs(10), future)
                    .await
                    .expect("the conversion ends")
                    .unwrap();
                assert_eq!(reply.outcome, DnsClientOutcome::Answered);
                assert_eq!(ran.load(Ordering::Acquire), 1);
                alone(&permit).await;
            }
        });
    }
}

/// The deadline passes while the conversion waits for the held thread: the handler answers
/// `timeout`, and the permit drops at once, while the thread is still held (review CR-001).
#[test]
fn a_deadline_that_passes_in_the_queue_frees_the_permit_at_once() {
    one_thread(true).block_on(async {
        let (free, held) = mpsc::channel::<()>();
        let blocker = tokio::task::spawn_blocking(move || {
            let _ = held.recv_timeout(Duration::from_secs(30));
        });
        let permit = Arc::new(());
        let ran = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&ran);
        let handler = tokio::spawn(answered(small()).convert_by(
            Instant::now() + Duration::from_secs(5),
            Arc::clone(&permit),
            move |octets, time_left| {
                seen.fetch_add(1, Ordering::AcqRel);
                convert(octets, time_left)
            },
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(6)).await;
        let reply = handler.await.unwrap().unwrap();
        assert_eq!(
            (reply.outcome, reply.problem.as_deref()),
            (DnsClientOutcome::Timeout, Some(NO_TIME))
        );
        assert_eq!(
            Arc::strong_count(&permit),
            1,
            "the permit drops while the thread is still held"
        );
        free.send(()).unwrap();
        blocker.await.unwrap();
        queue_drained().await;
        assert_eq!(ran.load(Ordering::Acquire), 0, "the conversion ran");
    });
}

#[tokio::test]
async fn a_conversion_that_panics_fails_and_drops_its_permit() {
    let permit = Arc::new(());
    let failed = answered(small())
        .convert_by(later(), Arc::clone(&permit), |_, _| panic!("a fault"))
        .await;
    assert_eq!(failed, Err(ConversionPanicked));
    alone(&permit).await;
}

#[tokio::test]
async fn a_reply_past_a_bound_or_that_does_not_read_says_why() {
    let reply = answered(many(4096)).convert(later(), ()).await.unwrap();
    assert_eq!(reply.outcome, DnsClientOutcome::TooLarge);
    assert_eq!(
        reply.problem.as_deref(),
        Some("the reply holds more than 4096 questions and records")
    );
    let message = reply.message.expect("the header part");
    assert_eq!((message.answer.len(), message.counts.answer), (0, 4096));

    // 12 octets of header, 7 of the question and 16 of the record.
    let mut trailing = small();
    trailing.push(0);
    let reply = answered(trailing).convert(later(), ()).await.unwrap();
    assert_eq!(
        (reply.outcome, reply.problem.as_deref(), reply.message),
        (
            DnsClientOutcome::Malformed,
            Some(
                "the reply does not read: 1 bytes remain after the last section, starting at offset 35"
            ),
            None
        )
    );
}

/// The words of the answer, written by hand from the tables of "The outcomes of an attempt".
#[test]
fn the_words_of_the_outcomes_and_the_transports() {
    let words = |value: serde_json::Value| value.as_str().unwrap().to_owned();
    let query: Vec<String> = [
        DnsClientOutcome::Answered,
        DnsClientOutcome::Timeout,
        DnsClientOutcome::Unreachable,
        DnsClientOutcome::Refused,
        DnsClientOutcome::Tls,
        DnsClientOutcome::Http,
        DnsClientOutcome::Malformed,
        DnsClientOutcome::Local,
        DnsClientOutcome::Unresolved,
        DnsClientOutcome::TooLarge,
    ]
    .into_iter()
    .map(|outcome| words(serde_json::to_value(outcome).unwrap()))
    .collect();
    assert_eq!(
        query,
        [
            "answered",
            "timeout",
            "unreachable",
            "refused",
            "tls",
            "http",
            "malformed",
            "local",
            "unresolved",
            "too-large"
        ]
    );
    let unanswered: Vec<String> = [
        Unanswered::Timeout,
        Unanswered::Unreachable,
        Unanswered::Refused,
        Unanswered::Tls,
        Unanswered::Http,
        Unanswered::Malformed,
        Unanswered::Local,
        Unanswered::Unresolved,
    ]
    .into_iter()
    .map(|outcome| words(serde_json::to_value(DnsClientOutcome::from(outcome)).unwrap()))
    .collect();
    assert_eq!(unanswered, query[1..9]);
    let transports: Vec<String> = [
        Transport::Udp,
        Transport::Tcp,
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
    ]
    .into_iter()
    .map(|transport| words(serde_json::to_value(DnsClientTransport::from(transport)).unwrap()))
    .collect();
    assert_eq!(transports, ["udp", "tcp", "tls", "https", "quic"]);
    let attempts: Vec<String> = [
        DnsClientAttemptOutcome::Answered,
        DnsClientAttemptOutcome::Timeout,
        DnsClientAttemptOutcome::Unreachable,
        DnsClientAttemptOutcome::Refused,
        DnsClientAttemptOutcome::Tls,
        DnsClientAttemptOutcome::Http,
        DnsClientAttemptOutcome::Malformed,
        DnsClientAttemptOutcome::Local,
    ]
    .into_iter()
    .map(|outcome| words(serde_json::to_value(outcome).unwrap()))
    .collect();
    assert_eq!(attempts, query[..8]);
}
