//! What the walk counts of its last hour, for every server together.

use super::*;
use crate::stub::{Ordinary, Outside, PrivateRoute, StubStart, StubWalk};
use tokio::sync::Semaphore;

/// The answered, the failed and the dropped exchanges of `iteration`.
pub(super) fn counted(iteration: &Iteration) -> (u64, u64, u64) {
    let hour = iteration.last_hour(Instant::now()).expect("the counts");
    (hour.answered, hour.failed, hour.dropped)
}

/// A root that refers `good.example`, `lame.example` and `silent.example` to a server of each, and
/// those three servers. The silent one gives one permit of `got` for each query.
async fn three_zones(got: Arc<Semaphore>) -> [FakeServer; 4] {
    let root = FakeServer::serve(Box::new(|query| {
        let (zone, last) = match asked(query).0 {
            qname if qname.ends_with("good.example") => ("good.example", 2),
            qname if qname.ends_with("lame.example") => ("lame.example", 3),
            _ => ("silent.example", 4),
        };
        let server = format!("ns.{zone}");
        Some(referral(query, zone, &[(server.as_str(), Some(ip(last)))]))
    }))
    .await;
    let good = FakeServer::serve(Box::new(|query| {
        Some(answer(query, vec![a("www.good.example", ip(80))]))
    }))
    .await;
    let lame = FakeServer::serve(Box::new(|query| {
        let mut refused = reply(query, false);
        refused.set_rcode(Rcode::REFUSED);
        Some(refused)
    }))
    .await;
    let silent = FakeServer::serve(Box::new(move |_| {
        got.add_permits(1);
        None
    }))
    .await;
    [root, good, lame, silent]
}

/// A usable reply counts as answered with its time, and a useless reply and a silence as failed with
/// none. The referrals of the root are usable. A time is less than the timeout, so a useless reply
/// in a band shows. Breaks: count a useless reply as an answer at the timeout; count nothing of a
/// silence.
#[tokio::test]
async fn each_exchange_of_a_walk_counts_by_how_it_ended() {
    let got = Arc::new(Semaphore::new(0));
    let [root, good, lame, silent] = three_zones(Arc::clone(&got)).await;
    let routes = [
        (ip(1), &root),
        (ip(2), &good),
        (ip(3), &lame),
        (ip(4), &silent),
    ];
    let namespace = Namespace::new(&routes, Limits::default());
    let iteration = &namespace.iteration;
    assert_eq!(counted(iteration), (0, 0, 0));

    namespace
        .resolve("www.good.example", RecordType::A)
        .await
        .unwrap();
    assert_eq!(
        counted(iteration),
        (2, 0, 0),
        "the root and the good server"
    );

    let refused = namespace.resolve("www.lame.example", RecordType::A).await;
    assert!(refused.is_err());
    assert_eq!(counted(iteration), (3, 1, 0), "the root and the lame one");

    // The clock stops once the question is out, and then jumps to the end of the wait.
    let (unheard, ()) = tokio::join!(
        namespace.resolve("www.silent.example", RecordType::A),
        async {
            let sent = tokio::time::timeout(Duration::from_secs(10), got.acquire());
            sent.await.expect("a query within 10 s").unwrap().forget();
            tokio::time::pause();
        }
    );
    assert!(unheard.is_err());
    assert_eq!(counted(iteration), (4, 2, 0), "the root and the silent one");
    let hour = iteration.last_hour(Instant::now()).unwrap();
    assert_eq!(
        hour.times.total(),
        u128::from(hour.answered),
        "a time for each answer alone"
    );
}

/// The walk of a stub counts nothing, in its own counts or in those of the walk it was made from.
/// Break: the walk of a stub that keeps the counts of its base.
#[tokio::test]
async fn the_walk_of_a_stub_counts_nothing() {
    let dc1 = FakeServer::serve(Box::new(|query| {
        Some(answer(query, vec![a("www.corp.example", ip(80))]))
    }))
    .await;
    let namespace = Namespace::new(&[(ip(53), &dc1)], Limits::default());
    let start = StubStart::new(
        name("corp.example"),
        vec![(name("dc1.corp.example"), vec![IpAddr::V4(ip(53))])],
    )
    .expect("a start");
    let walk = StubWalk::new(&namespace.iteration, start, None).expect("a walk");
    let request = Request::new(Question {
        name: name("www.corp.example"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    walk.resolve(&request, Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(dc1.queries(), 1);
    assert_eq!(counted(&namespace.iteration), (0, 0, 0));
}

/// The walk from the root finds the address of a server of a stub, and that lookup counts, whether
/// the stub asks for it or another stub on the way to its server. The lookup of a probe goes the
/// same two ways and counts nothing. Breaks: probe with the outside route as it is; with the route
/// through the other stub as it is.
#[tokio::test]
async fn the_lookup_of_a_stub_server_counts_and_the_one_of_a_probe_does_not() {
    let root = FakeServer::serve(Box::new(|query| {
        (asked(query).0 == "ns.elsewhere.example")
            .then(|| answer(query, vec![a("ns.elsewhere.example", ip(55))]))
    }))
    .await;
    let far = FakeServer::serve(Box::new(|query| {
        Some(answer(query, vec![a("ns.lab.example", ip(56))]))
    }))
    .await;
    let near = FakeServer::serve(Box::new(|query| {
        Some(answer(query, vec![a("www.corp.example", ip(80))]))
    }))
    .await;
    let routes = [(ip(1), &root), (ip(55), &far), (ip(56), &near)];
    let namespace = Namespace::new(&routes, Limits::default());
    let public = &namespace.iteration;
    let stub = |apex: &str, server: &str, private: &[&str]| {
        let start = StubStart::new(name(apex), vec![(name(server), Vec::new())]).unwrap();
        let private = private.iter().map(|apex| name(apex)).collect();
        let outside = Outside::new(Ordinary::Walk(public.clone()), private);
        StubWalk::new(public, start, Some(outside)).unwrap()
    };
    let lab = stub("lab.example", "ns.elsewhere.example", &[]);
    let corp = stub("corp.example", "ns.lab.example", &["lab.example"]).with_routes(vec![(
        name("ns.lab.example"),
        PrivateRoute::Stub(Box::new(lab.clone())),
    )]);
    let deadline = || Instant::now() + Duration::from_secs(5);
    let mut before = 0;
    for (walk, qname, apex) in [
        (&lab, "ns.lab.example", "lab.example"),
        (&corp, "www.corp.example", "corp.example"),
    ] {
        let request = Request::new(Question {
            name: name(qname),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        walk.resolve(&request, deadline()).await.unwrap();
        let (answered, failed, dropped) = counted(public);
        assert!(answered > before, "{apex}: the root answered");
        assert_eq!((failed, dropped), (0, 0), "{apex}");
        let asked = root.queries();
        walk.probe(&name(apex), deadline()).await.unwrap();
        assert!(root.queries() > asked, "{apex}: the probe asked the root");
        assert_eq!(counted(public), (answered, 0, 0), "{apex}: the probe");
        before = answered;
    }
}

/// The exchanges with a thousand servers add up in the counts that every clone of the walk shares,
/// and the walk of a reload goes on with them. The size of the counts is no part of the test: the
/// walk has one field for them, with no address in it. Breaks: a reload that starts the counts
/// anew; a clone with counts of its own.
#[tokio::test]
async fn a_thousand_servers_add_up_and_a_reload_keeps_the_sum() {
    let namespace = Namespace::new(&[], Limits::default());
    let walk = namespace.iteration.clone();
    for number in 0..1_000_u32 {
        let address = IpAddr::V4(Ipv4Addr::from(0xC633_6400 + number));
        walk.sample(address, Duration::from_millis(5));
    }
    assert_eq!(counted(&namespace.iteration), (1_000, 0, 0));

    let reloaded = Namespace::new(&[], Limits::default())
        .iteration
        .keeping(&namespace.iteration);
    assert_eq!(counted(&reloaded), (1_000, 0, 0));
    // An exchange that was out at the reload ends in the walk before it, and counts in both.
    walk.useless(IpAddr::V4(ip(9)));
    assert_eq!(counted(&reloaded), (1_000, 1, 0));
}

/// An exchange that the walk dropped counts as dropped, with a sample or without one. Break: count
/// it as failed.
#[tokio::test]
async fn a_dropped_exchange_is_dropped_with_a_sample_or_without() {
    let iteration = Namespace::new(&[], Limits::default()).iteration;
    let server = IpAddr::V4(ip(9));
    iteration.dropped(server, None);
    iteration.dropped(server, Some(Duration::from_millis(5)));
    assert_eq!(counted(&iteration), (0, 0, 2));
}
