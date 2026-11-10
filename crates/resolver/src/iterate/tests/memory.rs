//! The walk with the memory of servers that lost a large datagram (task 9f of
//! `11-console-parity/06-transport-settings.md`, decisions 432 and 433). The servers of
//! `example.com` sit behind a path that drops each datagram larger than 1232 ([`crate::lossy`]).

use super::*;
use crate::lossy::{Lossy, Over, many};

/// A root that refers `example.com` to `ns1.example.com` at test address 6, with glue.
async fn root() -> FakeServer {
    FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example.com",
            &[("ns1.example.com", Some(ip(6)))],
        ))
    }))
    .await
}

/// A walk from the root whose client offers 4096, with `server` behind test address 6, and the
/// table of marks of its client, or none.
fn namespace(
    root: &FakeServer,
    server: SocketAddr,
    marks: Option<&Arc<crate::PayloadMarks>>,
) -> Namespace {
    let mut namespace = Namespace::new(&[(ip(1), root)], Limits::default());
    let client = namespace.iteration.client.clone().with_payload_size(4096);
    namespace.iteration.client = match marks {
        Some(marks) => client.with_payload_marks(Arc::clone(marks)),
        None => client,
    };
    namespace
        .iteration
        .routes
        .extend([(IpAddr::V4(ip(6)), server)]);
    namespace
}

/// A zone of one address behind the lossy path. The first question loses its datagram at 4096,
/// marks the server, and is answered by the retry at 1232. The second question asks the server
/// once, at 1232, with no retry and no timeout. The control, a walk with no table, asks the second
/// question at 4096 first again. Break: skip the table in `attempt`, and the second question offers
/// 4096 first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_question_asks_a_marked_server_at_1232_at_once() {
    for (remembers, second) in [
        (true, vec![Some(1232)]),
        (false, vec![Some(4096), Some(1232)]),
    ] {
        let root = root().await;
        let server = Lossy::serve(
            1232,
            0,
            Box::new(|query| {
                let mut reply = many(query, 120);
                reply.flags = reply.flags.with_authoritative(true);
                reply
            }),
        )
        .await;
        let marks = Arc::new(crate::PayloadMarks::default());
        let namespace = namespace(&root, server.address, remembers.then_some(&marks));
        let first = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .expect("the retry at 1232 answers");
        assert_eq!(first.answers.len(), 120);
        assert_eq!(server.offers(Over::Udp), [Some(4096), Some(1232)]);
        let started = Instant::now();
        let next = namespace
            .resolve("ftp.example.com", RecordType::A)
            .await
            .expect("the second question is answered");
        assert_eq!(next.answers.len(), 120);
        let mut offered = vec![Some(4096), Some(1232)];
        offered.extend(second);
        assert_eq!(server.offers(Over::Udp), offered, "{remembers}");
        if remembers {
            assert!(started.elapsed() < Duration::from_millis(300), "no timeout");
        }
    }
}

/// A dead zone of one address (decision 432). The first question waits its whole 300 ms at 4096,
/// marks the server, and its retry at 1232 is cut by a deadline of 450 ms: DeadlineSpent, the zone
/// unmarked. A second question under a deadline of 200 ms asks the marked server at 1232, and the
/// deadline cuts that wait too: DeadlineSpent, the zone still unmarked. A third question with time
/// for a whole wait asks at 1232 once, hears nothing for 300 ms, and the zone is marked failing:
/// Unresolvable. Break: skip the table, and the third question asks at 4096 and then at 1232, so
/// the server hears five datagrams.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dead_zone_is_marked_failing_after_one_whole_wait_at_1232() {
    let root = root().await;
    let silent = FakeServer::serve(Box::new(|_| None)).await;
    let marks = Arc::new(crate::PayloadMarks::default());
    let namespace = namespace(&root, silent.socket, Some(&marks));
    let failing = || {
        namespace.iteration.delegations.failing_zone(
            &name("www.example.com"),
            &name("example.com"),
            std::time::Instant::now(),
        )
    };
    let cut = namespace
        .resolve_within("www.example.com", RecordType::A, Duration::from_millis(450))
        .await;
    assert!(matches!(cut, Err(IterationError::DeadlineSpent)), "{cut:?}");
    assert_eq!(silent.queries(), 2);
    assert!(marks.smaller(silent.socket, std::time::Instant::now()));
    assert_eq!(failing(), None);

    let short = namespace
        .resolve_within("ftp.example.com", RecordType::A, Duration::from_millis(200))
        .await;
    assert!(
        matches!(short, Err(IterationError::DeadlineSpent)),
        "{short:?}"
    );
    assert_eq!(silent.queries(), 3);
    assert_eq!(failing(), None, "a cut wait marks no zone");

    let whole = namespace
        .resolve_within(
            "mail.example.com",
            RecordType::A,
            Duration::from_millis(900),
        )
        .await;
    assert!(
        matches!(&whole, Err(IterationError::Unresolvable { zone }) if *zone == name("example.com")),
        "{whole:?}"
    );
    assert_eq!(silent.queries(), 4, "one datagram at 1232, and no retry");
    assert_eq!(failing(), Some(name("example.com")));
}

/// A walk whose deadline of 200 ms cuts the wait of 300 ms of a datagram at 4096 marks nothing,
/// and the walk answers DeadlineSpent. Break: give the exchange of the walk `uncut` whatever its
/// deadline, and the server is marked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_walk_whose_deadline_cut_the_wait_marks_no_server() {
    let root = root().await;
    let silent = FakeServer::serve(Box::new(|_| None)).await;
    let marks = Arc::new(crate::PayloadMarks::default());
    let namespace = namespace(&root, silent.socket, Some(&marks));
    let cut = namespace
        .resolve_within("www.example.com", RecordType::A, Duration::from_millis(200))
        .await;
    assert!(matches!(cut, Err(IterationError::DeadlineSpent)), "{cut:?}");
    assert_eq!(silent.queries(), 1);
    assert!(!marks.smaller(silent.socket, std::time::Instant::now()));
}

/// A hedge whose second half starts with less than one timeout left before the deadline of the
/// walk. Both servers of the zone are silent. The lead, measured at 50 ms, waits its whole 300 ms
/// at 4096 and is marked. The second, asked 150 ms later, has its wait cut by the deadline of
/// 380 ms, so it is not marked (decision 433, review EM-A-003). Break: give the second half `uncut`
/// whatever is left, and the second server is marked too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_second_half_of_a_hedge_that_the_deadline_cuts_marks_no_server() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example.com",
            &[
                ("ns1.example.com", Some(ip(6))),
                ("ns2.example.com", Some(ip(3))),
            ],
        ))
    }))
    .await;
    let (lead, second) = (
        FakeServer::serve(Box::new(|_| None)).await,
        FakeServer::serve(Box::new(|_| None)).await,
    );
    let marks = Arc::new(crate::PayloadMarks::default());
    let mut namespace = namespace(&root, lead.socket, Some(&marks));
    namespace
        .iteration
        .routes
        .extend([(IpAddr::V4(ip(3)), second.socket)]);
    let now = std::time::Instant::now();
    namespace
        .iteration
        .health
        .record(IpAddr::V4(ip(6)), Duration::from_millis(50), now);
    namespace
        .iteration
        .health
        .record(IpAddr::V4(ip(3)), Duration::from_millis(60), now);
    let cut = namespace
        .resolve_within("www.example.com", RecordType::A, Duration::from_millis(380))
        .await;
    assert!(cut.is_err(), "{cut:?}");
    assert_eq!((lead.queries(), second.queries()), (1, 1), "a hedge");
    let now = std::time::Instant::now();
    assert!(
        marks.smaller(lead.socket, now),
        "the lead waited its whole timeout"
    );
    assert!(
        !marks.smaller(second.socket, now),
        "the deadline cut the second"
    );
}

/// The lead of a hedge whose deadline falls exactly at the end of its whole timeout. Its wait is
/// whole, so the loss of its datagram at 4096 marks its server, as it does a second half whose
/// timeout ends on the deadline. Before, the lead read a deadline that equals its end as a cut,
/// and marked nothing (review 9C-01). The same flag gives the lead its cut where it loses, so a
/// timeout of it, after TC or not, is a silence and a sample as `lose` books it. Break: read the
/// wait of the lead as cut where its end and the deadline are one moment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lead_whose_deadline_is_its_whole_timeout_marks_its_server() {
    let root = root().await;
    let silent = FakeServer::serve(Box::new(|_| None)).await;
    let marks = Arc::new(crate::PayloadMarks::default());
    let namespace = namespace(&root, silent.socket, Some(&marks));
    let request = Request::new(Question {
        name: name("www.example.com"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let zone = name("example.com");
    let full = Instant::now() + namespace.iteration.client.timeout();
    let sent = Outgoing {
        asking: &request,
        asked: Asked {
            name: &request.question.name,
            qtype: RecordType::A,
            zone: &zone,
            query: Query::Whole,
        },
        query: Query::Whole,
        on_mismatch: OnMismatch::MoveOn,
        deadline: full,
    };
    // A second that starts long after the deadline, so the lead goes alone in its group.
    let hedge = Hedge {
        lead: IpAddr::V4(ip(6)),
        second: IpAddr::V4(ip(3)),
        after: Duration::from_secs(10),
    };
    let mut walk = Walk::new(Limits::default());
    let raced = namespace
        .iteration
        .race(
            &mut walk,
            &sent,
            (IpAddr::V4(ip(6)), silent.socket),
            hedge,
            (full, full),
        )
        .await
        .unwrap();
    assert!(
        matches!(raced.exchange.reply, Err(UpstreamError::TimedOut { .. })),
        "{:?}",
        raced.exchange.reply
    );
    assert!(marks.smaller(silent.socket, std::time::Instant::now()));
}
