//! The reads of a route past a cut of a copy: the kind of the route, its stub, its part of the
//! cache, the route of its chain of trust and the route of a server of a stub, at the clock of
//! each read.

use super::*;
use crate::route::{ChainRoute, RouteKind};

/// The name past the cut of `copy.test`.
const PAST: &str = "www.lab.copy.test.";

/// A name of `home.test`, a zone that never stops.
const HOME: &str = "www.home.test.";

/// The three forms of one test of a cut. Fresh has the cell [`LEFT`] seconds ahead. Expired is
/// the same service as fresh, with the cell moved 60 seconds into the past. Published is a service
/// of `with_stopped`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Fresh,
    Published,
    Expired,
}

impl Form {
    const ALL: [Self; 3] = [Self::Fresh, Self::Published, Self::Expired];

    /// Whether the read of this form goes past the cut, as a copy that serves reads.
    fn past(self) -> bool {
        self == Self::Fresh
    }
}

/// A service of [`zones`] with `copy.test` in `form`, and `lab.copy.test` taken by a
/// `[[forward]]`, or by a static stub where `stub` says so. Neither route is asked.
fn routed(form: Form, stub: bool) -> DnsService {
    let how = match form {
        Form::Published => Stop::Published,
        Form::Fresh | Form::Expired => Stop::Expired,
    };
    let (set, cells) = stopped_as(&zones(), &[expired("copy.test")], how);
    let at = match form {
        Form::Fresh => SystemTime::now() + Duration::from_secs(LEFT),
        Form::Published | Form::Expired => SystemTime::now() - Duration::from_secs(60),
    };
    for cell in &cells {
        cell.set(at);
    }
    let set = Arc::new(set);
    let lab = Name::from_text("lab.copy.test.").unwrap();
    let (forwards, stubs) = match stub {
        false => (
            vec![forward_to_router(
                "lab.copy.test",
                "192.0.2.99:53".parse().unwrap(),
            )],
            Vec::new(),
        ),
        true => {
            let servers =
                zone::StubServers::read(&lab, "lab.copy.test. 300 IN NS ns.example.com.\n")
                    .expect("a stub this test wrote");
            let stub = zone::StubZone::new(
                ZoneId::new("lab-copy-test").unwrap(),
                lab,
                true,
                zone::StubSource::Static(servers),
            )
            .expect("a stub zone");
            (Vec::new(), vec![stub])
        }
    };
    let stubs = zone::Stubs::new(stubs, &set).expect("a set of stubs");
    DnsService::new().built_with(Settings {
        zones: set,
        stubs: Arc::new(stubs),
        forwards: tadoru_core::Forwards::of(forwards),
        ..settings()
    })
}

/// Each read of the route of a name past the cut of a copy reads the cell at the
/// clock of the read. Fresh goes past the cut, to the `[[forward]]` or the stub there. Expired
/// answers as the published stop: the zone holds no cut, so the name is the zone's. Each read of
/// a copy marks its clock, and so does each read of the published stop, whose lift moves no cache
/// generation for a primary. Breaks, each planted alone in its read: a `past_a_cut` that reads the
/// published stop alone in `route_kind`, `stub_of`, `part_of` or `chain_route` gives the expired
/// form the route of the fresh one. Drop the touch in `stop::published`, and the published form of
/// each read is not marked.
#[test]
fn the_route_past_a_cut_of_a_copy_reads_its_cell() {
    let past = Name::from_text(PAST).unwrap();
    for form in Form::ALL {
        // `route_kind`.
        let service = routed(form, false);
        let policy = service.inner.policy.load_full();
        let clock = Clock::new();
        let kind = policy.route_kind(&past, RecordType::A, false, &clock);
        let want = match form.past() {
            true => RouteKind::Forward(Name::from_text("lab.copy.test.").unwrap()),
            false => RouteKind::Zone,
        };
        assert_eq!(kind, want, "route_kind {form:?}");
        assert!(clock.touched(), "route_kind {form:?}");

        // `part_of`.
        let shared = tadoru_core::Partition::from(policy.cache_generation);
        let forward = match policy.elsewhere(&past) {
            Route::Forwarded(forwarder) => forwarder.partition(policy.cache_generation),
            route => panic!("the forward of lab.copy.test, not {route:?}"),
        };
        let clock = Clock::new();
        let part = policy.part_of(&past, RecordType::A, &clock);
        let want = match form.past() {
            true => &forward,
            false => &shared,
        };
        assert_eq!(&part, want, "part_of {form:?}");
        assert_ne!(forward, shared, "the forward has a part of its own");
        assert!(clock.touched(), "part_of {form:?}");

        // `chain_route` of the DS question of the name.
        let question = Question {
            name: past.clone(),
            qtype: RecordType::DS,
            qclass: Class::IN,
        };
        let clock = Clock::new();
        let route = policy.chain_route(&question, &clock);
        match (form.past(), route) {
            (true, ChainRoute::Ask(forwarder)) => assert_eq!(
                forwarder.suffix,
                Some(Name::from_text("lab.copy.test.").unwrap()),
                "chain_route {form:?}"
            ),
            (false, ChainRoute::Local) => {}
            (_, route) => panic!("chain_route {form:?}: {route:?}"),
        }
        assert!(clock.touched(), "chain_route {form:?}");

        // `stub_of`, in the set with a stub at the cut.
        let service = routed(form, true);
        let policy = service.inner.policy.load_full();
        let clock = Clock::new();
        let stub = policy
            .stub_of(&past, RecordType::A, &clock)
            .map(|stub| stub.apex.to_string());
        let want = form.past().then(|| "lab.copy.test.".to_owned());
        assert_eq!(stub, want, "stub_of {form:?}");
        assert!(clock.touched(), "stub_of {form:?}");
    }
}

/// The restore of the cache: an entry of a name past the cut of a copy is left out where
/// its place read the cell, fresh or expired, because the deadline moves with no publish. Under
/// the published stop it is left out too, because the lift of the stop of a primary moves no
/// generation. The control, an entry of `www.home.test.` in a zone that never stopped, is filed in
/// each form. Breaks: keep each block in `restore_cache` whatever its flight read, and each form
/// files the entry past the cut. Drop the touch in `stop::published`, and the published form files
/// it. Touch the clock in `stop::published` for a zone with no stop, and the control is left out.
#[tokio::test]
async fn a_restore_leaves_out_a_name_whose_place_read_a_cell() {
    for form in Form::ALL {
        let service = routed(form, true);
        let generation = service.cache_generation();
        for (name, last) in [(PAST, 70), (HOME, 71)] {
            let set = RecordSet::new(vec![Record {
                name: Name::from_text(name).unwrap(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A([192, 0, 2, last].into()),
            }])
            .unwrap();
            service.cache().insert(
                generation,
                set,
                tadoru_core::Kept::UNCHECKED,
                Instant::now(),
            );
        }
        let bytes = service.cache_snapshot().expect("store_names is on");
        // A start of the same server: the same zones and routes, and an empty cache.
        let service = routed(form, true);
        let generation = service.cache_generation();
        let restored = service.restore_cache(bytes, || true).unwrap();
        assert_eq!(restored.stop_dropped, 1, "{form:?}");
        assert_eq!(restored.restored.filed, 1, "{form:?}");
        let read = |name: &str| {
            service.cache().get(
                &tadoru_core::CacheKey::new(Name::from_text(name).unwrap(), Class::IN, generation),
                RecordType::A,
                Instant::now(),
            )
        };
        assert!(read(PAST).is_none(), "past the cut, {form:?}");
        assert!(read(HOME).is_some(), "the control, {form:?}");
    }
}

// The items below route the questions of a walk to servers on loopback, through a hook that a
// build without debug assertions does not hold.

/// The address that F gives `ns.lab.copy.test`, which the walk sends to S.
#[cfg(debug_assertions)]
const AT: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 53);

/// The glue of the cut of `copy.test`, which the walk sends to S too.
#[cfg(debug_assertions)]
const GLUE: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 54);

/// A loopback server that answers each address question with `at`, and counts the questions.
#[cfg(debug_assertions)]
pub(crate) async fn counting(
    at: std::net::Ipv4Addr,
) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counted.fetch_add(1, Ordering::SeqCst);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let question = query.questions[0].clone().into_owned();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            if question.qtype == RecordType::A {
                reply.answers.push(Record::new(
                    question.name.clone(),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::A(at),
                ));
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, asked)
}

/// The servers of a test of the route of a server past the cut: F, the forward of `lab.copy.test`,
/// and S, the server of the stub `other.test`, each with its count.
#[cfg(debug_assertions)]
pub(crate) struct PastTheCut {
    pub(crate) f: Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) s: Arc<std::sync::atomic::AtomicUsize>,
    f_at: SocketAddr,
    s_at: SocketAddr,
    ordinary: SocketAddr,
}

#[cfg(debug_assertions)]
impl PastTheCut {
    pub(crate) async fn new() -> Self {
        let (f_at, f) = counting(AT).await;
        let (s_at, s) = counting(std::net::Ipv4Addr::new(203, 0, 113, 80)).await;
        // An ordinary route, which a stub whose servers are all named outside it needs. It is
        // never asked.
        let (ordinary, _) = counting(std::net::Ipv4Addr::new(192, 0, 2, 99)).await;
        Self {
            f,
            s,
            f_at,
            s_at,
            ordinary,
        }
    }

    /// The questions that F and S heard.
    pub(crate) fn heard(&self) -> (usize, usize) {
        use std::sync::atomic::Ordering;
        (self.f.load(Ordering::SeqCst), self.s.load(Ordering::SeqCst))
    }

    /// A service of `set` with the static stub `other.test`, whose one server `ns.lab.copy.test`
    /// sits outside it and below the cut of `copy.test`. Where `forward` says so, a `[[forward]]`
    /// for `lab.copy.test` goes to F, the working route past the cut, and F gives the server
    /// [`AT`]. Else the glue of the cut, [`GLUE`], gives its address. The walk sends the questions
    /// for both addresses to S.
    pub(crate) fn service(&self, set: Arc<Zones>, forward: bool) -> DnsService {
        let base = resolver::Iteration::new(
            resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits::default(),
        )
        .with_hints(Vec::new())
        .with_route(std::net::IpAddr::V4(AT), self.s_at)
        .with_route(std::net::IpAddr::V4(GLUE), self.s_at);
        let other = Name::from_text("other.test.").unwrap();
        let servers = zone::StubServers::read(&other, "other.test. 300 IN NS ns.lab.copy.test.\n")
            .expect("a stub this test wrote");
        let stub = zone::StubZone::new(
            ZoneId::new("other-test").unwrap(),
            other,
            true,
            zone::StubSource::Static(servers),
        )
        .expect("a stub zone");
        let stubs = zone::Stubs::new(vec![stub], &set).expect("a set of stubs");
        let forwards = match forward {
            true => vec![forward_to_router("lab.copy.test", self.f_at)],
            false => Vec::new(),
        };
        DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![Upstream::udp([self.ordinary])]),
            walk: Some(WalkBase::Stubs(base)),
            stubs: Arc::new(stubs),
            forwards: tadoru_core::Forwards::of(forwards),
            zones: set,
            ..settings()
        })
    }
}

/// [`zones`] with `copy.test` a copy that serves by a deadline cell at `at`, with no stop, and the
/// cell. A test moves the cell with no publish.
#[cfg(debug_assertions)]
pub(crate) fn copy_until(at: SystemTime) -> (Arc<Zones>, CopyDeadline) {
    let (set, cells) = stopped_as(&zones(), &[expired("copy.test")], Stop::Expired);
    let cell = cells.into_iter().next().expect("the cell of the copy");
    cell.set(at);
    (Arc::new(set), cell)
}

/// [`zones`] with `copy.test` stopped `expired` as `config` publishes it.
#[cfg(debug_assertions)]
pub(crate) fn copy_published() -> Arc<Zones> {
    let (set, _) = stopped_as(&zones(), &[expired("copy.test")], Stop::Published);
    Arc::new(set)
}

/// A query of `name`, of type A, with RD set.
#[cfg(debug_assertions)]
pub(crate) fn address_of(name: &str) -> Vec<u8> {
    let mut message = Message::query(
        0x5151,
        Opcode::QUERY,
        Question {
            name: Name::from_text(name).unwrap(),
            qtype: RecordType::A,
            qclass: Class::IN,
        },
    );
    message.flags = message.flags.with_recursion_desired(true);
    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    out
}

/// The last read past a cut: the route of a server of a stub, named outside the stub and
/// below the cut of a copy. Fresh, the server takes the `[[forward]]` past the cut: F gives its
/// address and S answers. The same service with the cell moved 60 seconds into the past answers
/// SERVFAIL, and neither F nor S hears a question, as under the published stop. Break: give the
/// route of a cut no deadline in `route_stub_servers`, and the expired form asks F and S.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_route_of_a_server_past_a_cut_of_a_copy_reads_its_cell() {
    let servers = PastTheCut::new().await;
    let (set, cell) = copy_until(SystemTime::now() + Duration::from_secs(LEFT));
    let service = servers.service(set, true);
    let fresh = answer_from(&service, &address_of("www1.other.test.")).await;
    assert_eq!(fresh.rcode(), Rcode::NOERROR, "fresh: {fresh:?}");
    let (f, s) = servers.heard();
    assert!(f >= 1, "fresh: F heard nothing");
    assert_eq!(s, 1, "fresh: S");

    cell.set(SystemTime::now() - Duration::from_secs(60));
    let expired = answer_from(&service, &address_of("www2.other.test.")).await;
    assert_eq!(expired.rcode(), Rcode::SERVFAIL, "expired: {expired:?}");
    assert_eq!(servers.heard(), (f, s), "expired: F and S");

    let published = servers.service(copy_published(), true);
    let stopped = answer_from(&published, &address_of("www3.other.test.")).await;
    assert_eq!(stopped.rcode(), Rcode::SERVFAIL, "published: {stopped:?}");
    assert_eq!(servers.heard(), (f, s), "published: F and S");
}
