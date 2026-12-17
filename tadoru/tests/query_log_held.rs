//! DNS answers keep their time while every part of the query log is held: the writer inside a
//! sync of the disk, the intake with the queue full to its bound, and each thread of the reads,
//! two pages and two reads of the top names, held with their leases. The query path never waits
//! for the log, so an answer under the holds comes as fast as one with nothing held.
//!
//! One process: a UDP listener of the server on loopback, with the pipeline on a local zone and
//! the store of the log on a temporary state root, and a client that asks one question at a time.
//! Every wait has a deadline, and each hold lets go by itself after a minute.
// The holds of the log are hooks of a build with debug assertions alone.
#![cfg(all(target_os = "linux", debug_assertions))]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The questions of each timed loop.
const QUERIES: u16 = 200;

/// How much slower than the slowest answer with nothing held an answer under the holds may come.
const SLACK: Duration = Duration::from_millis(50);

/// How much slower than the median answer with nothing held the median answer under the holds may
/// come: a send that waited a few milliseconds for room in the queue passes the bound of each
/// answer, and not this one.
const MEDIAN_SLACK: Duration = Duration::from_millis(5);

/// The longest that the client waits for an answer.
const ANSWER_WAIT: Duration = Duration::from_secs(2);

/// The longest that the test waits for a hold to take, or for the queue to fill.
const HOLD_WAIT: Duration = Duration::from_secs(10);

/// The wall time of the manual clock of the log: 2026-12-01, 10:00 UTC.
const NOW: i64 = 1_796_292_000_000;

/// The zone `lab.test`, which answers each name below it.
fn zones() -> Arc<zone::Zones> {
    let read = zone::Zone::read(
        zone::ZoneId::new("lab-test").unwrap(),
        dns_proto::Name::from_text("lab.test.").unwrap(),
        "$TTL 300\n\
         @  IN SOA ns.lab.test. admin.lab.test. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.lab.test.\n\
         @  IN A   192.0.2.1\n\
         *  IN A   192.0.2.2\n",
    )
    .unwrap();
    Arc::new(zone::Zones::new(vec![read], zone::Served::Upstream).unwrap())
}

/// A question of type A for `name`, with the id `id`, as bytes.
fn question(id: u16, name: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(32 + name.len());
    bytes.extend_from_slice(&id.to_be_bytes());
    // A standard query that asks for recursion, with one question.
    bytes.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        bytes.push(u8::try_from(label.len()).unwrap());
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.extend_from_slice(&[0, 0, 1, 0, 1]);
    bytes
}

/// Ask `name` with the id `id` at `server`, and give the time the answer took. An answer of
/// another id, left by an earlier question, is passed over.
fn ask(socket: &UdpSocket, server: SocketAddr, id: u16, name: &str) -> Result<Duration, String> {
    let began = Instant::now();
    socket
        .send_to(&question(id, name), server)
        .map_err(|error| format!("the send of {id}: {error}"))?;
    let mut answer = [0_u8; 1_500];
    loop {
        let left = ANSWER_WAIT.saturating_sub(began.elapsed());
        if left.is_zero() {
            return Err(format!("no answer to {id} within {ANSWER_WAIT:?}"));
        }
        socket.set_read_timeout(Some(left)).unwrap();
        match socket.recv(&mut answer) {
            Ok(read) if read >= 12 && answer[..2] == id.to_be_bytes() => {
                return Ok(began.elapsed());
            }
            Ok(_) => {}
            Err(error) => return Err(format!("no answer to {id}: {error}")),
        }
    }
}

/// The median of `times`.
fn median(times: &[Duration]) -> Duration {
    let mut sorted = times.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

/// Ask [`QUERIES`] questions one at a time, from the id `first`, and give the time of each.
fn timed(socket: &UdpSocket, server: SocketAddr, first: u16) -> Vec<Duration> {
    (0..QUERIES)
        .map(|n| {
            let id = first + n;
            ask(socket, server, id, &format!("q{id}.lab.test.")).unwrap()
        })
        .collect()
}

/// A page of every row, as the route asks for one.
fn page(flow: &query_log::flow::Flow) -> Result<(), query_log::ReadError> {
    let filter = query_log::Filter::default();
    let ask = query_log::Ask {
        from: i64::MIN,
        to: i64::MAX,
        order: query_log::Order {
            sort: query_log::Sort::Time,
            direction: query_log::Direction::Descending,
        },
        cursor: query_log::Cursor::Newest,
        limit: 100,
        filter: &filter,
    };
    flow.page(&ask).map(drop)
}

/// With nothing held, 200 questions are timed. Then the writer waits inside a sync, the
/// intake is held and the queue fills to its bound by questions, and each thread of the reads is
/// held: two pages, and two reads of the top names whose merges take names of 200 bytes. A fifth
/// read answers busy at once. Under the holds, 200 questions more each get an answer within 2
/// seconds, and within 50 ms of the slowest answer with nothing held. Their median is within 5
/// ms of the median with nothing held, and the full queue drops the row of each of them. Breaks:
/// the send of the query path waits for room in the queue, and the first question past the full
/// queue gets no answer; the send tries again for 20 ms before it drops its row.
#[test]
fn dns_answers_keep_their_time_while_the_log_is_held() {
    let root = tempfile::tempdir().unwrap();
    let clock = query_log::flow::Manual::at(NOW);
    let running =
        query_log::testing::store_on_disk_at(root.path(), query_log::Privacy::STORE_ALL, &clock);
    let store = running.store.clone();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let service = pipeline::DnsService::new()
        .with_zones(zones())
        .with_query_log(running.log.clone());
    // The client asks thousands of questions a minute from loopback: no rate limit applies to it.
    let unlimited =
        tadoru_core::RateLimits::new(0, vec![dns_proto::IpNet::parse("127.0.0.0/8").unwrap()])
            .with_udp_queries(0)
            .with_strangers(0, 0);
    let settings = service.settings();
    service.reload(
        tadoru_core::Revision::new(1),
        pipeline::Settings {
            rates: unlimited,
            ..settings
        },
    );
    let bound = server::udp::bind_all("127.0.0.1:0".parse().unwrap(), 2).unwrap();
    let server = bound.address();
    let serving = runtime.spawn(server::udp::serve_bound(bound, service, 1_232));
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();

    // The first answers warm the path, and the loop with nothing held sets the bound.
    for id in 0..20 {
        ask(&socket, server, id, "warm.lab.test.").unwrap();
    }
    let free = timed(&socket, server, 1_000);
    let slowest = free.iter().max().copied().unwrap();
    let limit = slowest + SLACK;

    // Rows of long names, for the merges of the top reads, which the writer then flushes.
    let long = "n".repeat(63);
    for id in 0..40_u16 {
        let name = format!("{long}.{long}.{long}.l{id}.lab.test.");
        ask(&socket, server, 2_000 + id, &name).unwrap();
    }
    query_log::testing::until_taken(&store);
    query_log::testing::until_published(&store, &clock);

    // The writer waits inside the sync of its flush.
    let syncs = query_log::hold_syncs_for_tests(&root.path().join("telemetry")).unwrap();
    clock.step(query_log::flow::FLUSH_EVERY);
    assert!(
        syncs.until_waiting(1, HOLD_WAIT),
        "the writer never reached a sync"
    );

    // The intake waits at the top of its loop, and the queue fills to its bound.
    let intake = query_log::testing::hold_intake(&store);
    assert!(intake.until_held(HOLD_WAIT), "the intake never held");
    let depth = query_log::flow::QUEUE_DEPTH;
    let filled = u16::try_from(depth + 64).unwrap();
    for n in 0..filled {
        let id = 10_000 + n;
        ask(&socket, server, id, &format!("f{id}.lab.test.")).unwrap();
    }
    // A wake that the writer sent the intake before the holds can take one place of the queue.
    let full = |queued: Option<usize>| queued.is_some_and(|queued| queued + 1 >= depth);
    let began = Instant::now();
    while !full(query_log::testing::queued(&store)) {
        assert!(
            began.elapsed() < HOLD_WAIT,
            "the queue holds {:?} of {depth}",
            query_log::testing::queued(&store)
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    // Each thread of the reads holds a job with its lease: two pages, two top reads.
    let reads = query_log::testing::hold_reads(&store);
    let flow = store.flow().unwrap();
    let mut readers = Vec::new();
    for n in 0..query_log::READ_THREADS {
        let flow = Arc::clone(&flow);
        readers.push(std::thread::spawn(move || match n % 2 {
            0 => drop(page(&flow)),
            _ => drop(flow.top(query_log::Top::Domains, 0, i64::MAX, 100)),
        }));
    }
    assert!(
        reads.until_held(query_log::READ_THREADS, HOLD_WAIT),
        "the reads never held"
    );
    let asked = Instant::now();
    assert!(
        matches!(page(&flow), Err(query_log::ReadError::Busy(_))),
        "a fifth read finds no thread free"
    );
    assert!(asked.elapsed() < Duration::from_secs(1));
    assert!(
        syncs.until_waiting(1, Duration::ZERO),
        "the writer still waits"
    );
    assert!(
        full(query_log::testing::queued(&store)),
        "the queue is still full"
    );

    // Under the holds, each answer comes as fast as with nothing held, and the row of each
    // drops at the full queue: no send waited for room.
    let lost = query_log::lost_to_a_full_queue_for_tests(&store).unwrap();
    let held = timed(&socket, server, 20_000);
    let dropped = query_log::lost_to_a_full_queue_for_tests(&store).unwrap() - lost;
    assert!(
        dropped >= u64::from(QUERIES),
        "{dropped} rows dropped at the full queue under {QUERIES} questions"
    );
    let (free_median, held_median) = (median(&free), median(&held));
    assert!(
        held_median <= free_median + MEDIAN_SLACK,
        "the median answer {held_median:?} under the holds, {free_median:?} with nothing held"
    );
    let late: Vec<(usize, Duration)> = held
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, took)| *took > limit)
        .collect();
    assert!(
        late.is_empty(),
        "answers past {limit:?}, the slowest with nothing held and {SLACK:?}: {late:?}"
    );

    // Each hold lets go, and the log stops within its bound.
    drop(reads);
    for reader in readers {
        reader.join().unwrap();
    }
    drop(intake);
    drop(syncs);
    drop(flow);
    serving.abort();
    drop(runtime);
    let stopped = Instant::now();
    drop(running);
    assert!(stopped.elapsed() < query_log::STOP_WAIT + Duration::from_secs(1));
    eprintln!(
        "the slowest answer: {slowest:?} with nothing held, {:?} under the holds; the median: {free_median:?} and {held_median:?}",
        held.iter().max().unwrap()
    );
}
