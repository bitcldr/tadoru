//! What a published stop shaped goes into no store that another query reads, for every kind of
//! zone. A primary under a stop of the witness holds no cut, so an alias from outside into a name
//! past its cut takes no exit, and a publish lifts the stop with no new cache generation. The read
//! of the route past the cut marks the work instead, as the read of the cell of a copy does.

use super::cut::{Says, ask_here, cut_with, question_of, through_the_exit};
use super::flights::ask_edns_at;
use super::*;

/// The reasons of the stops of the witness that `config` publishes for a primary.
const WITNESS_STOPS: [&str; 5] = [
    "witness",
    "witness-bound",
    "witness-fenced",
    "witness-history-lost",
    "freeze-uncertain",
];

/// The name past the cut of `copy.test`, which F answers.
const PAST: &str = "www.lab.copy.test.";

/// [`zones`] with the primary `copy.test` under the published stop `reason`.
fn stopped_by(reason: &str) -> Zones {
    zones().with_stopped(&[(ZoneId::new("copy-test").unwrap(), Arc::from(reason))])
}

/// How many times U heard the question of `name`, type A.
fn upstream_heard(fixture: &super::cut::Cut, name: &str) -> usize {
    fixture
        .upstream
        .lock()
        .unwrap()
        .iter()
        .filter(|(asked, rtype)| asked == name && *rtype == RecordType::A)
        .count()
}

/// The denial of a primary under each stop of the witness is stored nowhere, so the next query
/// after the lift takes the exit. `copy.test` is a primary with a cut at `lab.copy.test`, whose
/// `[[forward]]` F answers [`PAST`]. U, the ordinary route with a validator, answers
/// `alias.example.` with a CNAME to [`PAST`], NXDOMAIN and an SOA, as a resolver that cannot see
/// the forward does. Each stop runs with the check of rebinding off, and on with F protected: the
/// check refuses no NXDOMAIN, so the denial meets it in both forms.
///
/// - Under the stop the query gets SERVFAIL, and F hears nothing. The lift goes through
///   `reload_zones` with the zones before the stop, and the cache generation stays. The next query
///   asks U again, takes the exit, and gets the address of F, which hears one question.
/// - A waiter across the lift. W1 leads under the stop while U holds its reply, and then the stop
///   lifts. W2 asks under the policy of the lift and joins the flight of W1, which met the stop. The
///   hold of the retry of W2 proves the join: only a waiter that read a touched answer takes it. W1
///   gets SERVFAIL, and W2 gets the address of F through the exit.
///
/// Breaks: drop the touch in `stop::published`, and the query after the lift reads the stored
/// denial, so U hears one question and F none. Let a waiter take a touched answer, and the retry of
/// W2 never comes, so the wait of 5 s for it fails.
#[tokio::test]
async fn the_denial_of_a_stopped_primary_is_not_read_after_the_lift() {
    let ip: std::net::IpAddr = [192, 0, 2, 77].into();
    assert!(
        !crate::tests::rebinding(true).points_inside(ip),
        "the address of F is in no default inside list"
    );
    for reason in WITNESS_STOPS {
        for rebinding in [false, true] {
            let case = format!("{reason}, the check of rebinding {rebinding}");

            // The stop and its lift.
            let fixture = cut_with(stopped_by(reason), Says::Denial, rebinding).await;
            fixture.held.release(1);
            let [stopped] = joined([fixture.ask(Clock::new())]).await;
            assert_eq!(stopped.rcode(), Rcode::SERVFAIL, "{case}: {stopped:?}");
            assert_eq!(fixture.forward.lock().unwrap().len(), 0, "{case}: F");
            let generation = fixture.service.cache_generation();
            fixture.service.reload_zones(zones(), None);
            assert_eq!(
                fixture.service.cache_generation(),
                generation,
                "{case}: the lift of the stop of a primary keeps the generation"
            );
            fixture.held.release(2);
            let [lifted] = joined([fixture.ask(Clock::new())]).await;
            assert_eq!(
                fixture.held.asked(),
                2,
                "{case}: the denial was stored nowhere"
            );
            assert!(
                through_the_exit(&lifted),
                "{case}: after the lift: {lifted:?}"
            );
            assert_eq!(fixture.heard(PAST, RecordType::A), 1, "{case}: F");

            // A waiter across the lift.
            let fixture = cut_with(stopped_by(reason), Says::Denial, rebinding).await;
            let w1 = fixture.ask(Clock::new());
            fixture.held.reaches(1).await;
            fixture.service.reload_zones(zones(), None);
            let (retried, release) = crate::tests::hold_retry(question_of("alias.example."));
            let mut w2 = std::pin::pin!(ask_here(&fixture.service, "alias.example", Clock::new()));
            let early = tokio::time::timeout(Duration::from_millis(200), &mut w2).await;
            assert!(early.is_err(), "{case}: W2 waits on the flight of W1");
            fixture.held.release(1);
            let retry = async {
                retried.notified().await;
                release.notify_one();
                fixture.held.reaches(2).await;
                fixture.held.release(2);
            };
            let (w2, ()) =
                tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(w2, retry) })
                    .await
                    .unwrap_or_else(|_| {
                        panic!("{case}: W2 retried within 5 s, as a waiter on touched work")
                    });
            let [w1] = joined([w1]).await;
            assert_eq!(w1.rcode(), Rcode::SERVFAIL, "{case}: W1 {w1:?}");
            assert!(through_the_exit(&w2), "{case}: W2 {w2:?}");
            assert_eq!(fixture.held.asked(), 2, "{case}: U");
            assert_eq!(fixture.heard(PAST, RecordType::A), 1, "{case}: F");
        }
    }
}

/// The mark of a published stop is no wider than the stopped zone. U answers `other.example.`
/// with an address, and `home.example.` with a CNAME to `www.home.test.`, a name of the primary
/// `home.test`, which never stops. Each is asked before the stop of `copy.test`, under it and after
/// its lift, each through `reload_zones`. The generation stays at both, and U hears each name once:
/// the cache keeps both answers, the alias asked under the stop among them.
///
/// Breaks: count primaries in `stops_moved`, and the generation moves at the stop, so U hears
/// `other.example.` again. Touch the clock in `stop::published` for a zone with no stop, and the
/// alias into `home.test` is stored nowhere, so U hears it again.
#[tokio::test]
async fn a_zone_that_never_stopped_keeps_its_cache() {
    let fixture = cut_with((*zones()).clone(), Says::Denial, false).await;
    let generation = fixture.service.cache_generation();
    let other = joined([ask_edns_at(&fixture.service, "other.example", Clock::new())]).await;
    assert_eq!(other[0].rcode(), Rcode::NOERROR, "{other:?}");
    fixture
        .service
        .reload_zones(Arc::new(stopped_by("witness")), None);
    assert_eq!(fixture.service.cache_generation(), generation, "the stop");
    for name in ["home.example", "home.example", "other.example"] {
        let [answer] = joined([ask_edns_at(&fixture.service, name, Clock::new())]).await;
        assert_eq!(
            answer.rcode(),
            Rcode::NOERROR,
            "{name} under the stop: {answer:?}"
        );
    }
    fixture.service.reload_zones(zones(), None);
    assert_eq!(fixture.service.cache_generation(), generation, "the lift");
    for name in ["home.example", "other.example"] {
        let [answer] = joined([ask_edns_at(&fixture.service, name, Clock::new())]).await;
        assert_eq!(
            answer.rcode(),
            Rcode::NOERROR,
            "{name} after the lift: {answer:?}"
        );
    }
    assert_eq!(
        upstream_heard(&fixture, "other.example."),
        1,
        "other.example"
    );
    assert_eq!(upstream_heard(&fixture, "home.example."), 1, "home.example");
}

/// The address that the learned stub `corp.example` names for its server, which the walk sends
/// to S.
#[cfg(debug_assertions)]
const DC1: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 53);

/// S, a server on loopback that answers each A question with `203.0.113.80` and AA set, and counts
/// the questions.
#[cfg(debug_assertions)]
async fn stub_server() -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            counted.fetch_add(1, Ordering::SeqCst);
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            reply.answers.push(address_of(
                &query.questions[0].name.to_string(),
                [203, 0, 113, 80],
            ));
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, asked)
}

/// What `corp.example` learned now: the server `dc1.corp.example` at [`DC1`].
#[cfg(debug_assertions)]
fn learned_now() -> zone::LearnedStub {
    let apex = Name::from_text("corp.example.").unwrap();
    let text =
        format!("corp.example. 300 IN NS dc1.corp.example.\ndc1.corp.example. 300 IN A {DC1}\n");
    let servers = zone::StubServers::read(&apex, &text).expect("servers");
    let soa = dns_proto::Soa {
        mname: Name::from_text("dc1.corp.example.").unwrap(),
        rname: Name::from_text("admin.corp.example.").unwrap(),
        serial: dns_proto::Serial::new(1),
        refresh: 3_600,
        retry: 600,
        expire: 86_400,
        minimum: 300,
    };
    let primary: std::net::SocketAddr = "192.0.2.53:53".parse().unwrap();
    zone::LearnedStub::new(
        servers,
        SystemTime::now(),
        zone::StubTimers::of_soa(&soa),
        &[primary],
    )
}

/// A learned stub before its first refresh has no hole of a stored denial. The stub
/// `corp.example` learns its servers, and its rule turns dnssec off, so its walk asks S alone. U,
/// the ordinary route with a validator, answers `alias.example.` with a CNAME to
/// `www.corp.example.`, NXDOMAIN and an SOA. The exit into the stub is taken before its first
/// refresh: the query gets SERVFAIL with code 22, and S hears nothing. The first refresh puts the
/// servers in force through `reload_learned_stubs`. The next query asks U again, takes the exit,
/// and gets the address that S gives, and S hears one question.
///
/// Break: read a stub with no servers as the ordinary route in `route_kind`, and the first query
/// takes no exit. The validator then judges the unsigned denial of U under `example`, and the
/// query gets code 12, not code 22.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_learned_stub_before_its_first_refresh_stores_no_denial() {
    use resolver::testing::Signed;
    let root = Signed::around_now(".");
    let example = Signed::around_now("example");
    let mut table = std::collections::HashMap::new();
    table.insert((".".to_owned(), RecordType::DNSKEY), root.key_set());
    table.insert(
        ("example.".to_owned(), RecordType::DS),
        root.sign(vec![example.ds()]),
    );
    table.insert(
        ("example.".to_owned(), RecordType::DNSKEY),
        example.key_set(),
    );
    table.insert(
        ("alias.example.".to_owned(), RecordType::A),
        example.sign(vec![alias("alias.example", "www.corp.example")]),
    );
    let log: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let held = super::flights::Held::replying(move |bytes| {
        let mut out = scripted_reply(&table, &[], &log, bytes)?;
        if super::flights::asks_the_held_name(bytes) {
            let mut reply = Message::parse(&out).ok()?.into_owned();
            reply.set_rcode(Rcode::NXDOMAIN);
            reply.authorities.push(Record::new(
                Name::from_text("example.").unwrap(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Soa(dns_proto::Soa {
                    mname: Name::from_text("ns.example.").unwrap(),
                    rname: Name::from_text("admin.example.").unwrap(),
                    serial: dns_proto::Serial::new(1),
                    refresh: 3_600,
                    retry: 600,
                    expire: 604_800,
                    minimum: 300,
                }),
            ));
            out.clear();
            reply.write(&mut out).unwrap();
        }
        Some(out)
    })
    .await;
    let (server, asked) = stub_server().await;
    let apex = Name::from_text("corp.example.").unwrap();
    let stub = zone::StubZone::new(
        ZoneId::new("corp-example").unwrap(),
        apex.clone(),
        true,
        zone::StubSource::Learned {
            primaries: vec![server],
        },
    )
    .expect("a stub zone");
    let base = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(Vec::new())
    .with_route(std::net::IpAddr::V4(DC1), server);
    let zones: Arc<Zones> = Arc::default();
    let learned = Arc::new(crate::LearnedStubs::default());
    let service = DnsService::new()
        .with_learned_stubs(Arc::clone(&learned))
        .built_with(Settings {
            forwarding: Forwarding::to(vec![held.upstream.clone()]),
            walk: Some(WalkBase::Stubs(base)),
            stubs: Arc::new(zone::Stubs::new(vec![stub], &zones).expect("a set of stubs")),
            stub_rules: vec![tadoru_core::StubRule::new(
                apex,
                tadoru_core::Dnssec::Insecure { note: None },
                true,
            )],
            dnssec: Some(validating(root.anchor())),
            zones,
            rebinding: crate::tests::rebinding(false),
            recursion: everybody(),
            ..settings()
        });

    held.release(1);
    let [before] = joined([ask_edns_at(&service, "alias.example", Clock::new())]).await;
    assert_eq!(
        before.rcode(),
        Rcode::SERVFAIL,
        "before the refresh: {before:?}"
    );
    let codes: Vec<u16> = before.edns.as_ref().map_or_else(Vec::new, |edns| {
        edns.extended_errors()
            .map(|error| error.expect("an option this server wrote").code().value())
            .collect()
    });
    assert_eq!(codes, [22], "no reachable authority");
    assert_eq!(asked.load(Ordering::SeqCst), 0, "S before the refresh");

    learned.put(ZoneId::new("corp-example").unwrap(), learned_now());
    service.reload_learned_stubs();
    held.release(2);
    let [after] = joined([ask_edns_at(&service, "alias.example", Clock::new())]).await;
    assert_eq!(held.asked(), 2, "the denial was stored nowhere");
    assert_eq!(
        after.rcode(),
        Rcode::NOERROR,
        "after the refresh: {after:?}"
    );
    assert!(
        after
            .answers
            .iter()
            .any(|record| record.rdata == RData::A([203, 0, 113, 80].into())),
        "the address that S gives: {after:?}"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 1, "S heard one question");
}
