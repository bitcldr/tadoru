//! A route of a server of a stub that holds until a deadline: the route that a copy of a secondary
//! gave. The walk judges it at its own clock, which it reads once, and only where it meets such a
//! route.

use std::cell::Cell;
use std::rc::Rc;
use std::time::SystemTime;

use super::*;
use crate::stub::{Deadline, Ordinary, Outside, PrivateRoute, Resolved, StubStart, StubWalk};
use crate::walk::wall_source;

/// A deadline at a moment of the test.
#[derive(Debug)]
struct At(SystemTime);

impl Deadline for At {
    fn passed(&self, now: SystemTime) -> bool {
        now >= self.0
    }
}

/// The moment T of a test, far from any clock of the machine, and a deadline 60 s after it.
fn t() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
}

fn until(route: PrivateRoute) -> PrivateRoute {
    PrivateRoute::Until(Arc::new(At(t() + Duration::from_secs(60))), Box::new(route))
}

/// The wall clock of the walks of this thread at `at`, with a count of its reads.
fn wall_at(at: SystemTime) -> (wall_source::Set, Rc<Cell<usize>>) {
    let reads = Rc::new(Cell::new(0));
    let counted = Rc::clone(&reads);
    let set = wall_source::set(move || {
        counted.set(counted.get() + 1);
        at
    });
    (set, reads)
}

fn request(qname: &str) -> Request<'static> {
    Request::new(Question {
        name: name(qname),
        qtype: RecordType::A,
        qclass: Class::IN,
    })
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

/// The stub `apex` whose one server is `server`, named outside it.
fn start(apex: &str, server: &str) -> StubStart {
    StubStart::new(name(apex), vec![(name(server), Vec::new())]).expect("a start")
}

/// A server of a stub, which answers every name with `ip(80)`.
async fn stub_server() -> FakeServer {
    FakeServer::serve(Box::new(|query| {
        let (qname, _) = asked(query);
        Some(answer(query, vec![a(&qname, ip(80))]))
    }))
    .await
}

/// `route_of` gives the route inside an `Until` before its deadline, and a zone with no address
/// after it, the route of a published stop. A route inside two gives the same. It reads the clock
/// once for a route with a deadline, and not at all for one with none.
#[test]
fn a_route_until_a_deadline_holds_before_it_alone() {
    let namespace = Namespace::new(&[], Limits::default());
    let outside = Outside::new(
        Ordinary::Walk(namespace.iteration.clone()),
        vec![name("lab.example")],
    )
    .with_routes(vec![
        (
            name("ns.lab.example"),
            until(PrivateRoute::Zone(vec![IpAddr::V4(ip(55))])),
        ),
        (
            name("ns2.lab.example"),
            until(until(PrivateRoute::Zone(vec![IpAddr::V4(ip(56))]))),
        ),
        (
            name("ns3.lab.example"),
            PrivateRoute::Zone(vec![IpAddr::V4(ip(57))]),
        ),
    ]);
    let reads = &Cell::new(0);
    let at = |moment: SystemTime| {
        move || {
            reads.set(reads.get() + 1);
            moment
        }
    };
    let before = t() + Duration::from_secs(10);
    let after = t() + Duration::from_secs(70);
    for (server, address) in [("ns.lab.example", 55), ("ns2.lab.example", 56)] {
        let held = outside.route_of(&name(server), at(before));
        assert!(
            matches!(held, Some(Resolved::Zone(found)) if found == [IpAddr::V4(ip(address))]),
            "{server} before: {held:?}"
        );
        let gone = outside.route_of(&name(server), at(after));
        assert!(
            matches!(gone, Some(Resolved::Zone([]))),
            "{server} after: {gone:?}"
        );
    }
    assert_eq!(reads.get(), 4, "one read for each look");
    let plain = outside.route_of(&name("ns3.lab.example"), at(after));
    assert!(matches!(plain, Some(Resolved::Zone([_]))), "{plain:?}");
    assert_eq!(reads.get(), 4, "no read for a route with no deadline");
}

/// A walk of a stub whose one server has a route until a deadline asks it before the deadline,
/// and sends it nothing past it, as for a server of a zone that holds no address. Break: a
/// `route_of` that ignores `Until`, and a question leaves past the deadline.
#[tokio::test]
async fn a_walk_asks_nothing_through_a_route_past_its_deadline() {
    for (moment, asks) in [(10, true), (70, false)] {
        let server = stub_server().await;
        let namespace = Namespace::new(&[(ip(55), &server)], Limits::default());
        let outside = Outside::new(
            Ordinary::Walk(namespace.iteration.clone()),
            vec![name("lab.example")],
        );
        let walk = StubWalk::new(
            &namespace.iteration,
            start("corp.example", "ns.lab.example"),
            Some(outside),
        )
        .expect("a walk")
        .with_routes(vec![(
            name("ns.lab.example"),
            until(PrivateRoute::Zone(vec![IpAddr::V4(ip(55))])),
        )]);
        let (_wall, _) = wall_at(t() + Duration::from_secs(moment));
        let walked = walk.resolve(&request("www.corp.example"), deadline()).await;
        assert_eq!(walked.is_ok(), asks, "T + {moment} s: {walked:?}");
        assert_eq!(
            server.queries(),
            usize::from(asks),
            "T + {moment} s: the server"
        );
    }
}

/// A walk reads its clock once, for the lookup of its own server and for the lookup nested in it.
/// The stub `corp.example` names `ns.lab.example`, whose route, until a deadline, is the stub
/// `lab.example`. That stub names `ns.home.example`, whose route, until a deadline too, is the
/// address of the server of `lab.example`. Both lookups judge their route at one moment. The
/// control: a walk whose routes have no deadline reads the clock not at all. Breaks: a `wall`
/// that reads the source at each call, and the count is 2. A `route_of` that calls `wall` before
/// it looks at the route, and the control counts 1.
#[tokio::test]
async fn a_walk_reads_its_clock_once_across_its_nested_lookups() {
    for deadlines in [true, false] {
        let corp = stub_server().await;
        // The server of `lab.example`, which knows where `ns.lab.example` is.
        let lab = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(answer(query, vec![a(&qname, ip(55))]))
        }))
        .await;
        let namespace = Namespace::new(&[(ip(55), &corp), (ip(56), &lab)], Limits::default());
        let private = vec![name("lab.example"), name("home.example")];
        let outside = || Outside::new(Ordinary::Walk(namespace.iteration.clone()), private.clone());
        let wrap = |route: PrivateRoute| match deadlines {
            true => until(route),
            false => route,
        };
        let nested = StubWalk::new(
            &namespace.iteration,
            start("lab.example", "ns.home.example"),
            Some(outside()),
        )
        .expect("a walk")
        .with_routes(vec![(
            name("ns.home.example"),
            wrap(PrivateRoute::Zone(vec![IpAddr::V4(ip(56))])),
        )]);
        let walk = StubWalk::new(
            &namespace.iteration,
            start("corp.example", "ns.lab.example"),
            Some(outside()),
        )
        .expect("a walk")
        .with_routes(vec![(
            name("ns.lab.example"),
            wrap(PrivateRoute::Stub(Box::new(nested))),
        )]);
        let (_wall, reads) = wall_at(t() + Duration::from_secs(10));
        let walked = walk.resolve(&request("www.corp.example"), deadline()).await;
        assert!(walked.is_ok(), "{deadlines}: {walked:?}");
        assert_eq!(
            (lab.queries(), corp.queries()),
            (1, 1),
            "{deadlines}: both servers"
        );
        assert_eq!(
            reads.get(),
            usize::from(deadlines),
            "{deadlines}: the reads"
        );
    }
}
