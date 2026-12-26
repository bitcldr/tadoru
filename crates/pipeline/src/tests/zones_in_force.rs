//! `reload_zones`, and the aliases and chains that meet a zone in force or a stopped zone.

use super::*;
use crate::tests::expired::{Stop, stopped_as};

thread_local! {
    /// The form of the stop that [`stopping`] gives the tests of this thread.
    static FORM: std::cell::Cell<Stop> = const { std::cell::Cell::new(Stop::Published) };
}

/// Make [`stopping`] give its zones stopped as `how` says, for the rest of the test of this
/// thread. Each test of a stop that a read of the deadline of a copy covers runs once for each
/// form, with the same asserts.
fn form(how: Stop) {
    FORM.with(|form| form.set(how));
}

/// `example.test` with `host` at `address`, `printer` at a private address where it is given,
/// and `www` and `svc`, local aliases to the names of the same label in `example.com`.
fn example_with(address: &str, printer: Option<&str>) -> Arc<zone::Zones> {
    let printer = printer.map_or_else(String::new, |at| format!("printer IN A {at}\n"));
    let text = format!(
        "$TTL 300\n\
         @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @    IN NS  ns.example.test.\n\
         ns   IN A   192.0.2.53\n\
         host IN A   {address}\n\
         www  IN CNAME www.example.com.\n\
         svc  IN CNAME svc.example.com.\n{printer}"
    );
    zones_from(&[("example-test", "example.test.", &text)])
}

/// `reload_zones` puts a new set of zones and a designation in force, and keeps the rest. A
/// query answers from the new zone, and every other setting is the one before. The revision
/// does not move, and the forwarder, the forwards, the questions in flight and the cache
/// generation are the ones before. A question in flight before the swap is the one that a
/// question after it joins, so the upstream is asked once. An answer that the cache took before
/// it is still found, a name of the forward still goes there, and the flattened sets stay, with
/// their revision.
#[tokio::test]
async fn reload_zones_puts_the_zones_in_force_and_keeps_the_rest() {
    let host = query_for(&wire_of("host.example.test"), RecordType::A);
    let address = |message: Message<'static>| {
        message
            .answers
            .into_iter()
            .next()
            .map(|record| record.rdata)
    };
    let records = vec![
        address_of("www.example.com", [203, 0, 113, 9]),
        address_of("cached.example.com", [203, 0, 113, 10]),
    ];
    let (upstream, asked, gate) = gated_upstream(records).await;
    let (router, routed) =
        answering_upstream(vec![address_of("x.lab.example", [203, 0, 113, 11])]).await;
    let service = service();
    service.reload(
        Revision::new(5),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            forwards: tadoru_core::Forwards::of(vec![forward_to(
                "lab.example",
                socket_at(&router.addresses()[0]),
            )]),
            zones: example_with("192.0.2.1", None),
            ..settings()
        },
    );
    flatten(
        &service,
        "owner.example.test",
        &["203.0.113.80"],
        &[],
        Duration::from_secs(120),
    );
    gate.notify_one();
    let cached = query_for(&wire_of("cached.example.com"), RecordType::A);
    answer_from(&service, &cached).await;
    let before = service.inner.policy.load_full();
    let blank = |settings: Settings| {
        format!(
            "{:?}",
            Settings {
                zones: Arc::default(),
                designation: None,
                ..settings
            }
        )
    };
    let unchanged = blank(service.settings());
    assert_eq!(
        address(answer_from(&service, &host).await),
        Some(RData::A([192, 0, 2, 1].into()))
    );
    let www = query_for(&wire_of("www.example.com"), RecordType::A);
    let first = tokio::spawn({
        let (service, www) = (service.clone(), www.clone());
        async move { answer_from(&service, &www).await }
    });
    asked_reaches(&asked, 2).await;

    let listening = designation::Listening {
        address: "192.0.2.53".parse().unwrap(),
        dot: vec![853],
        https: Vec::new(),
        doq: Vec::new(),
        http3: Vec::new(),
    };
    let target = name_of("dns.example.net");
    let designated = designation::Designation::new(&target, &[listening], "/dns-query");
    service.reload_zones(example_with("192.0.2.2", None), Some(designated.clone()));
    let second = tokio::spawn({
        let (service, www) = (service.clone(), www.clone());
        async move { answer_from(&service, &www).await }
    });
    settle().await;
    gate.notify_one();
    let [first, second] = joined([first, second]).await;
    assert_eq!((first.answers.len(), first.answers), (1, second.answers));
    assert_eq!(
        address(answer_from(&service, &host).await),
        Some(RData::A([192, 0, 2, 2].into()))
    );
    answer_from(&service, &cached).await;
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "the cache and the flight held"
    );
    let lab = query_for(&wire_of("x.lab.example"), RecordType::A);
    answer_from(&service, &lab).await;
    assert_eq!(routed.load(Ordering::Relaxed), 1, "the forward");

    let after = service.inner.policy.load_full();
    assert_eq!(
        (service.revision(), after.cache_generation),
        (Revision::new(5), before.cache_generation)
    );
    let same = |old: &Option<Arc<Forwarder>>, new: &Option<Arc<Forwarder>>| matches!((old, new), (Some(old), Some(new)) if Arc::ptr_eq(old, new));
    assert!(same(&before.forwarder, &after.forwarder), "the forwarder");
    assert!(
        Arc::ptr_eq(&before.by_suffix[0].1, &after.by_suffix[0].1),
        "the forward"
    );
    assert!(Arc::ptr_eq(&before.asking, &after.asking), "the flights");
    assert_eq!(service.settings().designation, Some(designated));
    assert_eq!(blank(service.settings()), unchanged, "every other setting");

    let key = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        name_of("owner.example.test"),
    );
    assert!(service.flattened().get(&key).is_some(), "the set");
    let now = Instant::now();
    let set = flattened::FlatSet::new(
        vec!["203.0.113.81".parse().expect("an address")],
        Vec::new(),
        now + Duration::from_secs(60),
        now + Duration::from_secs(600),
    );
    assert!(
        service.flattened().insert(&key, Revision::new(5), set),
        "a set of the revision"
    );
}

/// The alias check of rebinding reads the zones in force as an answer from outside leaves.
/// An answer that passed it and was cached, an HTTPS record in ServiceMode and a CNAME to a
/// name that a local zone does not hold, is refused from the cache once a change of the zone
/// gives that name a private address: asked straight, through a local alias that a chase
/// follows, and with RD clear. The entry stays, so the next query is refused from the cache
/// again, and once the address goes the same entry is served with no new question. An answer
/// that `fetch` refuses at once logs the source of the upstream, as the cache logs its own.
/// With the check off, the cached answer is served. Each refusal counts once.
#[test]
fn a_cached_alias_meets_the_zones_in_force() {
    use query_log::Source::{Cache, Forwarded};
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let https = Record::new(
        name_of("svc.example.com"),
        Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::Https(
            dns_proto::ServiceBinding::new(1, name_of("printer.example.test"), Vec::new())
                .expect("a binding"),
        ),
    );
    let cname = vec![
        alias("www.example.com", "printer.example.test"),
        address_of("printer.example.test", [203, 0, 113, 9]),
    ];
    let private = Some("192.168.1.20");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            for (records, label, qtype, served) in [
                (vec![https], "svc", RecordType::HTTPS, 1),
                (cname, "www", RecordType::A, 2),
            ] {
                let outside = query_for(&wire_of(&format!("{label}.example.com")), qtype);
                let chased = query_for(&wire_of(&format!("{label}.example.test")), qtype);
                let mut quiet = outside.clone();
                quiet[2] &= !0x01;
                for (way, on) in [
                    ("straight", true),
                    ("chase", true),
                    ("RD clear", true),
                    ("fresh", true),
                    ("off", false),
                ] {
                    let dir = tempfile::tempdir().expect("a directory");
                    let telemetry = query_log(dir.path());
                    let (upstream, asked) = answering_upstream(records.clone()).await;
                    let service = service().with_query_log(telemetry.log.clone());
                    let reload = |revision, printer| {
                        service.reload(
                            revision,
                            Settings {
                                forwarding: Forwarding::to(vec![upstream.clone()]),
                                zones: example_with("192.0.2.1", printer),
                                rebinding: rebinding(on),
                                ..settings()
                            },
                        );
                    };
                    let case = format!("{label} {way}");
                    reload(Revision::new(1), None);
                    if way != "fresh" {
                        let first = answer_from(&service, &outside).await;
                        assert_eq!(sized(&first), (Rcode::NOERROR, served), "{case}");
                    }
                    reload(Revision::new(2), private);
                    let (query, expected) = match way {
                        "chase" => (&chased, (Rcode::SERVFAIL, 1)),
                        "RD clear" => (&quiet, (Rcode::SERVFAIL, 0)),
                        "off" => (&outside, (Rcode::NOERROR, served)),
                        _ => (&outside, (Rcode::SERVFAIL, 0)),
                    };
                    assert_eq!(
                        sized(&answer_from(&service, query).await),
                        expected,
                        "{case}"
                    );
                    assert_eq!(asked.load(Ordering::Relaxed), 1, "{case}: asked once");
                    if way == "fresh" {
                        let rows = wait_for_rows(&telemetry.store, 1);
                        assert_eq!(rows[0].source, Forwarded, "{case}");
                    }
                    if way != "straight" {
                        continue;
                    }
                    let again = answer_from(&service, &outside).await;
                    assert_eq!(sized(&again), (Rcode::SERVFAIL, 0), "{case}: again");
                    reload(Revision::new(3), None);
                    let back = answer_from(&service, &outside).await;
                    assert_eq!(sized(&back), (Rcode::NOERROR, served), "{case}");
                    assert_eq!(asked.load(Ordering::Relaxed), 1, "{case}: from the cache");
                    let rows = wait_for_rows(&telemetry.store, 4);
                    let sources: Vec<_> = rows.iter().map(|row| row.source).collect();
                    assert_eq!(sources, [Cache, Cache, Cache, Forwarded], "{case}");
                }
            }
        });
    });
    // Each of the two answers is refused five times: twice from the cache straight, through
    // the chase, with RD clear, and by `fetch` at once.
    let refused = tally.of(
        telemetry::REFUSED,
        Some(("reason", telemetry::REFUSED_REBINDING)),
    );
    assert_eq!(refused, 10);
}

/// A forwarder target that answers the first query with `records` and then keeps its socket and
/// stays silent. A refresh that finds nobody home times out instead of meeting a socket that
/// closed, whose port another test of the process may take for its own server and answer with
/// its own records.
async fn answering_once_then_silent(records: Vec<Record<'static>>) -> Upstream {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        let mut records = Some(records);
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Some(answers) = records.take() else {
                continue;
            };
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 4096).into_owned();
            reply.answers = answers;
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    Upstream::udp([local])
}

/// A stale answer meets the zones in force as well. Its upstream no longer answers, so the
/// stale answer is served where the zone is unchanged, and refused where the target of its
/// CNAME turned private meanwhile, twice, because the stale entry stays. The query log says
/// `stale`.
#[tokio::test]
async fn a_stale_alias_meets_the_zones_in_force() {
    let ttl = Ttl::new(1).expect("a lifetime");
    let records = vec![
        Record::new(
            name_of("www.example.com"),
            Class::IN,
            ttl,
            RData::Cname(name_of("printer.example.test")),
        ),
        Record::new(
            name_of("printer.example.test"),
            Class::IN,
            ttl,
            RData::A([203, 0, 113, 9].into()),
        ),
    ];
    let query = query_for(&wire_of("www.example.com"), RecordType::A);
    let mut services = Vec::new();
    for (printer, expected) in [
        (None, (Rcode::NOERROR, 2)),
        (Some("192.168.1.20"), (Rcode::SERVFAIL, 0)),
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let telemetry = query_log(dir.path());
        let service = stale::serving_stale(answering_once_then_silent(records.clone()).await, true)
            .with_query_log(telemetry.log.clone());
        let settings = service.settings();
        service.reload(
            Revision::new(1),
            Settings {
                zones: example_with("192.0.2.1", None),
                rebinding: rebinding(true),
                ..settings
            },
        );
        assert_eq!(
            sized(&answer_from(&service, &query).await),
            (Rcode::NOERROR, 2)
        );
        services.push((service, printer, expected, telemetry, dir));
    }
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    for (service, printer, expected, telemetry, _dir) in services {
        let zones = example_with("192.0.2.1", printer);
        let settings = service.settings();
        service.reload(Revision::new(2), Settings { zones, ..settings });
        for _ in 0..2 {
            let message = answer_from(&service, &query).await;
            assert_eq!(sized(&message), expected, "{printer:?}");
        }
        let rows = wait_for_rows(&telemetry.store, 3);
        let sources: Vec<_> = rows.iter().map(|row| row.source).collect();
        use query_log::Source::{Forwarded, Stale};
        assert_eq!(sources, [Stale, Stale, Forwarded], "{printer:?}");
    }
}

/// The held chain of a failure of validation meets the zones in force for a client with CD
/// set, which reads it. Once the target of the chain turns private, that client gets SERVFAIL,
/// and the chain comes back once the address goes. A client without CD reads no held chain: it
/// gets the failure, and the counter of rebinding does not move for it.
#[test]
fn a_held_alias_meets_the_zones_in_force() {
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let refused = || {
        tally.of(
            telemetry::REFUSED,
            Some(("reason", telemetry::REFUSED_REBINDING)),
        )
    };
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let (service, _) = signed_forwarding(|example| {
                let mut signed = example.sign(vec![alias("www.example", "x.example.test")]);
                signed[0].rdata = RData::Cname(name_of("printer.example.test"));
                signed
            })
            .await;
            let reload = |revision, printer| {
                let settings = service.settings();
                service.reload(
                    revision,
                    Settings {
                        zones: example_with("192.0.2.1", printer),
                        rebinding: rebinding(true),
                        ..settings
                    },
                );
            };
            let plain = query_for(&wire_of("www.example"), RecordType::A);
            let mut checking_disabled = plain.clone();
            checking_disabled[3] |= 0x10;
            reload(Revision::new(2), None);
            let data = answer_from(&service, &checking_disabled).await;
            assert_eq!(sized(&data), (Rcode::NOERROR, 1));
            reload(Revision::new(3), Some("192.168.1.20"));
            assert_eq!(
                sized(&answer_from(&service, &plain).await),
                (Rcode::SERVFAIL, 0)
            );
            assert_eq!(refused(), 0, "no held chain for a client without CD");
            let refusal = answer_from(&service, &checking_disabled).await;
            assert_eq!(sized(&refusal), (Rcode::SERVFAIL, 0));
            assert_eq!(refused(), 1);
            reload(Revision::new(4), None);
            let back = answer_from(&service, &checking_disabled).await;
            assert_eq!(sized(&back), (Rcode::NOERROR, 1));
        });
    });
}

/// A question that joins one in flight from before `reload_zones` meets the zones in force:
/// the update gave the target of its CNAME a private address, so it is refused. The question
/// that started before the swap gets the answer, and the upstream is asked once.
#[tokio::test]
async fn a_joined_flight_meets_the_zones_in_force() {
    let (upstream, asked, gate) = gated_upstream(vec![
        alias("www.example.com", "printer.example.test"),
        address_of("printer.example.test", [203, 0, 113, 9]),
    ])
    .await;
    let service = service();
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            zones: example_with("192.0.2.1", None),
            rebinding: tadoru_core::Rebinding::new(true, Vec::new(), Vec::new(), Vec::new()),
            ..settings()
        },
    );
    let www = query_for(&wire_of("www.example.com"), RecordType::A);
    let ask = || {
        let (service, www) = (service.clone(), www.clone());
        tokio::spawn(async move { answer_from(&service, &www).await })
    };
    let first = ask();
    asked_reaches(&asked, 1).await;
    service.reload_zones(example_with("192.0.2.1", Some("192.168.1.20")), None);
    let second = ask();
    settle().await;
    gate.notify_one();
    let [first, second] = joined([first, second]).await;
    assert_eq!(sized(&first), (Rcode::NOERROR, 2));
    assert_eq!(sized(&second), (Rcode::SERVFAIL, 0));
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

/// A DS question at the apex of a zone whose parent is stopped goes to the parent, which
/// answers SERVFAIL, whether or not the files of the parent hold the cut: its journal can.
#[tokio::test]
async fn a_ds_question_under_a_stopped_parent_answers_servfail() {
    for how in Stop::BOTH {
        form(how);
        let parent = "$TTL 300\n\
                      @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                      @  IN NS  ns.example.test.\n\
                      ns IN A   192.168.1.1\n";
        let child = "$TTL 300\n\
                     @  IN SOA ns admin ( 1 3600 600 604800 300 )\n\
                     @  IN NS  ns.lab.example.test.\n\
                     ns IN A   192.168.1.5\n";
        let zones = zones_from(&[
            ("example-test", "example.test.", parent),
            ("lab-example-test", "lab.example.test.", child),
        ]);
        let ds = query_for(&wire_of("lab.example.test"), RecordType::DS);
        let answering = serving(Arc::clone(&zones), Vec::new());
        assert_eq!(answer_from(&answering, &ds).await.rcode(), Rcode::NOERROR);
        let parent_id = zone::ZoneId::new("example-test").expect("an id this test wrote");
        let stopped = Arc::new(stopped_as(&zones, &[(parent_id, Arc::from("damaged"))], how).0);
        let service = serving(stopped, Vec::new());
        assert_eq!(answer_from(&service, &ds).await.rcode(), Rcode::SERVFAIL);
    }
}

/// An upstream alias into a stopped zone is refused where the check of rebinding is on: the
/// files of the zone can lack the record an update added, so what the name leads to is not
/// known.
#[tokio::test]
async fn an_alias_into_a_stopped_zone_is_refused() {
    for how in Stop::BOTH {
        form(how);
        let text = "$TTL 300\n\
                    @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                    @  IN NS  ns.example.test.\n\
                    ns IN A   192.0.2.53\n";
        let zones = zones_from(&[("example-test", "example.test.", text)]);
        let id = zone::ZoneId::new("example-test").expect("an id this test wrote");
        for (stopped, rcode) in [(false, Rcode::NOERROR), (true, Rcode::SERVFAIL)] {
            let zones = match stopped {
                true => Arc::new(stopped_as(&zones, &[(id.clone(), Arc::from("damaged"))], how).0),
                false => Arc::clone(&zones),
            };
            let (upstream, _) =
                answering_upstream(vec![alias("www.example.com", "new.example.test")]).await;
            let service = service();
            service.reload(
                Revision::new(1),
                Settings {
                    forwarding: Forwarding::to(vec![upstream]),
                    zones,
                    rebinding: tadoru_core::Rebinding::default(),
                    ..settings()
                },
            );
            let message = answer_from(
                &service,
                &query_for(&wire_of("www.example.com"), RecordType::A),
            )
            .await;
            assert_eq!(message.rcode(), rcode, "stopped: {stopped}");
        }
    }
}

/// The zones of the tests of an answer from outside into a stopped zone: `example.test` and
/// `arpa`, and `home.test` with an alias out of it, which is never stopped. The first two are
/// stopped where `stopped` says so, in the form that [`form`] set, and checked to be: with the
/// published stop, or as copies past their deadline.
fn stopping(stopped: bool) -> Arc<zone::Zones> {
    let zones = zones_from(&[
        (
            "example-test",
            "example.test.",
            "$TTL 300\n\
             @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
             @   IN NS  ns.example.test.\n\
             ns  IN A   192.0.2.53\n",
        ),
        (
            "arpa",
            "arpa.",
            "$TTL 300\n\
             @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
             @   IN NS  ns.example.test.\n",
        ),
        (
            "home-test",
            "home.test.",
            "$TTL 300\n\
             @   IN SOA ns.home.test. admin.home.test. ( 1 3600 600 604800 300 )\n\
             @   IN NS  ns.home.test.\n\
             ns  IN A   192.0.2.54\n\
             out IN CNAME www.example.com.\n",
        ),
    ]);
    if !stopped {
        return zones;
    }
    let ids = ["example-test", "arpa"].map(|id| {
        (
            zone::ZoneId::new(id).expect("an id this test wrote"),
            Arc::from("damaged"),
        )
    });
    let (stopped, _) = stopped_as(&zones, &ids, FORM.with(std::cell::Cell::get));
    for apex in ["example.test", "arpa"] {
        assert!(
            stopped
                .covering_in(&name_of(apex), zone::Origin::Operator)
                .is_some_and(|zone| crate::stop::stopped(zone, &crate::stop::Clock::new())),
            "the stop of {apex} took"
        );
    }
    Arc::new(stopped)
}

/// A service that forwards to an upstream answering every question with `records`, over the
/// zones of [`stopping`], with the check of rebinding on or off, and the count of the asking.
async fn forwarding_into(
    records: Vec<Record<'static>>,
    stopped: bool,
    check: bool,
) -> (DnsService, Arc<AtomicUsize>) {
    let (upstream, asked) = answering_upstream(records).await;
    let service = service();
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            zones: stopping(stopped),
            rebinding: tadoru_core::Rebinding::new(check, Vec::new(), Vec::new(), Vec::new()),
            ..settings()
        },
    );
    (service, asked)
}

/// `MAX_CHAIN` DNAMEs and one: `old.example.com` into `example.net`, which rewrites
/// `host.old.example.com`, and the rest under `o`, which rewrite no name of the answer. The
/// names are short, so the answer fits in a datagram of 512 bytes.
fn unrelated_dnames() -> Vec<Record<'static>> {
    let mut dnames = vec![dname("old.example.com", "example.net")];
    dnames.extend((1..=MAX_CHAIN).map(|n| dname(&format!("u{n}.o"), &format!("v{n}.o"))));
    dnames
}

/// A chain of `MAX_CHAIN` DNAMEs and one, each into the owner of the next: `d1.o` into `d2.o`,
/// and on to `d18.o`. A client that asks for `h.d1.o` follows every one of them.
fn chained_dnames() -> Vec<Record<'static>> {
    (1..=MAX_CHAIN + 1)
        .map(|n| dname(&format!("d{n}.o"), &format!("d{}.o", n + 1)))
        .collect()
}

/// The upstream answers of the tests below, each with its question and the size of the answer
/// that the zone served gives. Each passes with the zone served.
fn into_stopped_answers() -> Vec<(Vec<Record<'static>>, &'static str, RecordType, usize)> {
    let www = vec![
        alias("www.example.com", "h.example.test"),
        address_of("h.example.test", [203, 0, 113, 9]),
    ];
    let made = alias("host.old.example.com", "host.example.test");
    let host = "host.old.example.com";
    let service = "svc.example.com";
    let target = "host.example.test";
    vec![
        (www, "www.example.com", RecordType::A, 2),
        // A question for the alias itself reads its target, stricter than the query path.
        (
            vec![alias("www.example.com", "h.example.test")],
            "www.example.com",
            RecordType::CNAME,
            1,
        ),
        (
            vec![dname("old.example.com", "example.test")],
            host,
            RecordType::A,
            1,
        ),
        (
            vec![
                dname("old.example.com", "example.test"),
                made,
                address_of("host.example.test", [203, 0, 113, 9]),
            ],
            host,
            RecordType::A,
            3,
        ),
        (
            vec![
                dname("a.example.com", "b.example.net"),
                dname("b.example.net", "example.test"),
            ],
            "host.a.example.com",
            RecordType::A,
            2,
        ),
        (
            vec![binding(service, true, 0, target, None)],
            service,
            RecordType::HTTPS,
            1,
        ),
        (
            vec![binding(service, false, 0, target, None)],
            service,
            RecordType::SVCB,
            1,
        ),
        (
            vec![binding(service, true, 1, target, Some([203, 0, 113, 9]))],
            service,
            RecordType::HTTPS,
            1,
        ),
        (
            vec![dname("old.example.com", "example.test")],
            host,
            RecordType::ANY,
            1,
        ),
    ]
}

/// Answers whose chain of DNAMEs passes the bound of a walk, which no route takes from an
/// upstream whatever the zones, because the names past the bound are not read: a DNAME into a
/// name below its own owner, which makes names without end, and a chain of DNAMEs past the bound.
/// They were answered where the zone was served until the forwarder read a DNAME as a link.
fn past_the_bound_answers() -> Vec<(Vec<Record<'static>>, &'static str)> {
    vec![
        (
            vec![dname("loop.example.com", "a.loop.example.com")],
            "host.loop.example.com",
        ),
        (chained_dnames(), "h.d1.o"),
    ]
}

/// A forwarded answer that leads into a stopped zone answers SERVFAIL, with no record of the
/// upstream in it, whether the check of rebinding is on or off: each row of
/// [`into_stopped_answers`], with the zone served as the control. A chain under `resolver.arpa`
/// enters the built-in zone rather than the stopped `arpa`, so it passes, for a question of
/// type A and for one of type CNAME, and so does a CNAME into the served `home.test`. So do
/// many DNAMEs that rewrite no name of the walk. A question of type ANY reads no CNAME target,
/// so it passes with the check of rebinding off, which reads ANY as a question for an address
/// and refuses it on its own.
#[tokio::test]
async fn a_fresh_answer_into_a_stopped_zone_answers_servfail() {
    for how in Stop::BOTH {
        form(how);
        let passing = [
            (
                vec![alias("discovery.example.com", "foo.resolver.arpa")],
                "discovery.example.com",
                RecordType::A,
            ),
            // A question for the alias itself, whose target the built-in zone answers.
            (
                vec![alias("www.example.com", "foo.resolver.arpa")],
                "www.example.com",
                RecordType::CNAME,
            ),
            // And one whose target is in `home.test`, which stays served.
            (
                vec![alias("www.example.com", "x.home.test")],
                "www.example.com",
                RecordType::CNAME,
            ),
        ];
        for check in [false, true] {
            for stopped in [false, true] {
                for (records, name, qtype, served) in into_stopped_answers() {
                    let (service, _) = forwarding_into(records, stopped, check).await;
                    let message = answer_from(&service, &query_for(&wire_of(name), qtype)).await;
                    let expected = match stopped {
                        true => (Rcode::SERVFAIL, 0),
                        false => (Rcode::NOERROR, served),
                    };
                    assert_eq!(
                        sized(&message),
                        expected,
                        "{name} {qtype} {check} {stopped}"
                    );
                }
                for (records, name) in past_the_bound_answers() {
                    let (service, _) = forwarding_into(records, stopped, check).await;
                    let query = query_for(&wire_of(name), RecordType::A);
                    let message = answer_from(&service, &query).await;
                    assert_eq!(
                        sized(&message),
                        (Rcode::SERVFAIL, 0),
                        "{name} {check} {stopped}"
                    );
                }
                for (records, name, qtype) in passing.clone() {
                    let (service, _) = forwarding_into(records, stopped, check).await;
                    let message = answer_from(&service, &query_for(&wire_of(name), qtype)).await;
                    let expected = (Rcode::NOERROR, 1);
                    assert_eq!(
                        sized(&message),
                        expected,
                        "{name} {qtype} {check} {stopped}"
                    );
                }
                // A question for every type reads the target of an HTTPS record, as one for HTTPS
                // does.
                let https = vec![binding(
                    "svc.example.com",
                    true,
                    1,
                    "host.example.test",
                    None,
                )];
                let (service, _) = forwarding_into(https, stopped, check).await;
                let query = query_for(&wire_of("svc.example.com"), RecordType::ANY);
                let expected = match stopped {
                    true => (Rcode::SERVFAIL, 0),
                    false => (Rcode::NOERROR, 1),
                };
                let message = answer_from(&service, &query).await;
                assert_eq!(sized(&message), expected, "ANY HTTPS {check} {stopped}");
                // One DNAME, the CNAME made from it, and `MAX_CHAIN` HTTPS records in
                // ServiceMode at its target, each to a host of its own: the targets are no steps
                // of the walk, so the answer passes beside a stopped zone.
                let mut fan_out = vec![
                    dname("old.example.com", "n.o"),
                    alias("svc.old.example.com", "svc.n.o"),
                ];
                fan_out.extend(
                    (1..=MAX_CHAIN).map(|n| binding("svc.n.o", true, 1, &format!("t{n}.o"), None)),
                );
                let (service, _) = forwarding_into(fan_out, stopped, check).await;
                let query = query_for(&wire_of("svc.old.example.com"), RecordType::HTTPS);
                let message = answer_from(&service, &query).await;
                let expected = (Rcode::NOERROR, MAX_CHAIN + 2);
                assert_eq!(sized(&message), expected, "fan-out {check} {stopped}");
                // The DNAME that rewrites the name asked for is a step of the walk, so the scrub
                // reads the answer and keeps that DNAME alone: the rest rewrite no name of it. While
                // a DNAME with no CNAME stopped the walk, the scrub left all of them in.
                let (service, _) = forwarding_into(unrelated_dnames(), stopped, check).await;
                let query = query_for(&wire_of("host.old.example.com"), RecordType::A);
                let message = answer_from(&service, &query).await;
                let expected = (Rcode::NOERROR, 1);
                assert_eq!(sized(&message), expected, "unrelated {check} {stopped}");
                // The check of rebinding reads ANY as a question for an address, and refuses the
                // alias into the stopped zone on its own.
                let any = vec![alias("www.example.com", "h.example.test")];
                let (service, _) = forwarding_into(any, stopped, check).await;
                let query = query_for(&wire_of("www.example.com"), RecordType::ANY);
                let expected = match check && stopped {
                    true => (Rcode::SERVFAIL, 0),
                    false => (Rcode::NOERROR, 1),
                };
                let message = answer_from(&service, &query).await;
                assert_eq!(sized(&message), expected, "ANY {check} {stopped}");
            }
        }
    }
}

/// An upstream that answers every query with `answers`, `authorities` in the authority section,
/// and `raw`, one record written by hand, at the end of the answer section.
async fn answering_wire(
    answers: Vec<Record<'static>>,
    authorities: Vec<Record<'static>>,
    raw: Vec<u8>,
) -> Upstream {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 4096).into_owned();
            reply.answers = answers.clone();
            reply.authorities = authorities.clone();
            // No OPT record either, so the answer section ends the message.
            if !raw.is_empty() {
                reply.edns = None;
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            if !raw.is_empty() {
                assert!(
                    authorities.is_empty(),
                    "a raw record goes after the answers alone"
                );
                out.extend_from_slice(&raw);
                let count = u16::from_be_bytes([out[6], out[7]]) + 1;
                out[6..8].copy_from_slice(&count.to_be_bytes());
            }
            let _ = socket.send_to(&out, from).await;
        }
    });
    Upstream::udp([local])
}

/// Answers that lead into the stopped zone by a record that is no alias it can follow. A
/// question for the CNAME of a name below `old.example.com DNAME example.test`: the scrub takes
/// the DNAME out, and the target of the CNAME it made is read, with the SOA of `example.test`
/// where the upstream followed it and without. Each answers SERVFAIL where the zone is stopped,
/// with the check of rebinding on or off, and passes where it is served. An opaque DNAME, whose
/// payload holds a name and a byte more, above the name asked for, is a link that cannot be
/// read, so the forwarder takes it from no upstream and it answers SERVFAIL in both.
#[tokio::test]
async fn an_answer_that_names_a_stopped_zone_without_an_alias_answers_servfail() {
    for how in Stop::BOTH {
        form(how);
        let soa = Record::new(
            name_of("example.test"),
            Class::IN,
            Ttl::new(300).expect("a lifetime"),
            RData::Soa(dns_proto::Soa {
                mname: name_of("ns.example.test"),
                rname: name_of("admin.example.test"),
                serial: dns_proto::Serial::new(1),
                refresh: 3600,
                retry: 600,
                expire: 604_800,
                minimum: 300,
            }),
        );
        let made = alias("host.old.example.com", "host.example.test");
        let mut opaque = wire_of("old.example.com");
        opaque.extend_from_slice(&[0x00, 0x27, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c]);
        let mut payload = wire_of("example.test");
        payload.push(0x01);
        opaque.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        opaque.extend_from_slice(&payload);
        for check in [false, true] {
            for stopped in [false, true] {
                for (answers, authorities, raw, qtype, served) in [
                    (
                        vec![dname("old.example.com", "example.test"), made.clone()],
                        vec![soa.clone()],
                        Vec::new(),
                        RecordType::CNAME,
                        1,
                    ),
                    (
                        vec![dname("old.example.com", "example.test"), made.clone()],
                        Vec::new(),
                        Vec::new(),
                        RecordType::CNAME,
                        1,
                    ),
                    // A DNAME whose payload is no name is a link that cannot be read, so no route
                    // takes the answer, whatever the zone.
                    (Vec::new(), Vec::new(), opaque.clone(), RecordType::A, 0),
                ] {
                    let upstream = answering_wire(answers, authorities, raw).await;
                    let service = service();
                    service.reload(
                        Revision::new(1),
                        Settings {
                            forwarding: Forwarding::to(vec![upstream]),
                            zones: stopping(stopped),
                            rebinding: tadoru_core::Rebinding::new(
                                check,
                                Vec::new(),
                                Vec::new(),
                                Vec::new(),
                            ),
                            ..settings()
                        },
                    );
                    let query = query_for(&wire_of("host.old.example.com"), qtype);
                    let message = answer_from(&service, &query).await;
                    let expected = match (stopped, served) {
                        (true, _) | (_, 0) => (Rcode::SERVFAIL, 0),
                        (false, served) => (Rcode::NOERROR, served),
                    };
                    assert_eq!(sized(&message), expected, "{qtype} {check} {stopped}");
                }
            }
        }
    }
}

/// A question of another type caches the CNAME that a DNAME makes, and the cache keeps no
/// DNAME. A later question for that CNAME, once the zone of its target stopped, answers
/// SERVFAIL from the cache, with RD clear too, and with the check of rebinding on or off. The
/// zone served is the control, and the cache answers each time.
#[tokio::test]
async fn a_cached_cname_made_by_a_dname_meets_the_zones_in_force() {
    let records = vec![
        dname("old.example.com", "example.test"),
        alias("host.old.example.com", "host.example.test"),
        address_of("host.example.test", [203, 0, 113, 9]),
    ];
    let address = query_for(&wire_of("host.old.example.com"), RecordType::A);
    let cname = query_for(&wire_of("host.old.example.com"), RecordType::CNAME);
    let mut quiet = cname.clone();
    quiet[2] &= !0x01;
    for check in [false, true] {
        for (stopped, expected) in [(false, (Rcode::NOERROR, 1)), (true, (Rcode::SERVFAIL, 0))] {
            let (service, asked) = forwarding_into(records.clone(), false, check).await;
            let first = answer_from(&service, &address).await;
            assert_eq!(sized(&first), (Rcode::NOERROR, 3), "{check} {stopped}");
            let zones = stopping(stopped);
            let settings = service.settings();
            service.reload(Revision::new(2), Settings { zones, ..settings });
            for query in [&cname, &quiet] {
                let message = answer_from(&service, query).await;
                assert_eq!(sized(&message), expected, "{check} {stopped}");
            }
            assert_eq!(
                asked.load(Ordering::Relaxed),
                1,
                "{check} {stopped}: the cache"
            );
        }
    }
}

/// The same from a stale entry: the upstream is gone, the CNAME that a DNAME made is served
/// stale where the zone of its target is served, and refused where it stopped.
#[tokio::test]
async fn a_stale_cname_made_by_a_dname_meets_the_zones_in_force() {
    let ttl = Ttl::new(1).expect("a lifetime");
    let records = vec![
        Record::new(
            name_of("old.example.com"),
            Class::IN,
            ttl,
            RData::Dname(name_of("example.test")),
        ),
        Record::new(
            name_of("host.old.example.com"),
            Class::IN,
            ttl,
            RData::Cname(name_of("host.example.test")),
        ),
        Record::new(
            name_of("host.example.test"),
            Class::IN,
            ttl,
            RData::A([203, 0, 113, 9].into()),
        ),
    ];
    let address = query_for(&wire_of("host.old.example.com"), RecordType::A);
    let cname = query_for(&wire_of("host.old.example.com"), RecordType::CNAME);
    let mut services = Vec::new();
    for (stopped, expected) in [(false, (Rcode::NOERROR, 1)), (true, (Rcode::SERVFAIL, 0))] {
        let dir = tempfile::tempdir().expect("a directory");
        let telemetry = query_log(dir.path());
        let service = stale::serving_stale(answering_once_then_silent(records.clone()).await, true)
            .with_query_log(telemetry.log.clone());
        let settings = service.settings();
        service.reload(
            Revision::new(1),
            Settings {
                zones: stopping(false),
                ..settings
            },
        );
        assert_eq!(
            sized(&answer_from(&service, &address).await),
            (Rcode::NOERROR, 3)
        );
        services.push((service, stopped, expected, telemetry, dir));
    }
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    for (service, stopped, expected, telemetry, _dir) in services {
        let zones = stopping(stopped);
        let settings = service.settings();
        service.reload(Revision::new(2), Settings { zones, ..settings });
        let message = answer_from(&service, &cname).await;
        assert_eq!(sized(&message), expected, "stopped {stopped}");
        if let Some(record) = message.answers.first() {
            assert_eq!(record.ttl.seconds(), 30, "the lifetime of a stale answer");
        }
        let rows = wait_for_rows(&telemetry.store, 2);
        let sources: Vec<_> = rows.iter().map(|row| row.source).collect();
        use query_log::Source::{Forwarded, Stale};
        assert_eq!(sources, [Stale, Forwarded], "stopped {stopped}");
    }
}

/// The walk of the DNAMEs makes at most `MAX_CHAIN` names, and reads at most `MAX_CHAIN`
/// DNAMEs that rewrite a name, and charges the names it starts from to neither bound.
#[test]
fn the_walk_of_the_dnames_keeps_its_bound() {
    let walk = |first: &[&str], dnames: &[Record<'static>]| {
        let first: Vec<Name<'static>> = first.iter().map(|name| name_of(name)).collect();
        dname_rewrites(
            &first.iter().collect::<Vec<_>>(),
            &dnames.iter().collect::<Vec<_>>(),
        )
        .0
    };
    let names = |texts: &[String]| -> Vec<Name<'static>> {
        texts.iter().map(|text| name_of(text)).collect()
    };

    // A DNAME into a name below its own owner makes names without end, and the walk stops
    // with `MAX_CHAIN` names made.
    let looped = walk(
        &["host.loop.example.com"],
        &[dname("loop.example.com", "a.loop.example.com")],
    );
    let Rewrites::Unread(made) = &looped else {
        panic!("{looped:?}");
    };
    assert_eq!(made.len(), MAX_CHAIN);

    // A chain of DNAMEs, each into the owner of the next. `MAX_CHAIN` of them make
    // `MAX_CHAIN` names, all read. One more makes a walk of `MAX_CHAIN` and two names, the
    // question with them, which stops short.
    let chain: Vec<Record<'static>> = (1..=MAX_CHAIN + 1)
        .map(|n| dname(&format!("d{n}.o"), &format!("d{}.o", n + 1)))
        .collect();
    let hosts: Vec<String> = (2..=MAX_CHAIN + 2).map(|n| format!("h.d{n}.o")).collect();
    assert_eq!(
        walk(&["h.d1.o"], &chain[..MAX_CHAIN]),
        Rewrites::Read(names(&hosts[..MAX_CHAIN]))
    );
    assert_eq!(
        walk(&["h.d1.o"], &chain),
        Rewrites::Unread(names(&hosts[..MAX_CHAIN]))
    );

    // `MAX_CHAIN` and one DNAMEs above the question `h.a17….a1.z`, each into what makes of it
    // the name `h.a17….a2.y.z`, make one name, and stop at the bound of the DNAMEs.
    let labels = |from: usize| -> Vec<String> {
        (from..=MAX_CHAIN + 1)
            .rev()
            .map(|n| format!("a{n}"))
            .collect()
    };
    let question = format!("h.{}.z", labels(1).join("."));
    let same: Vec<Record<'static>> = (1..=MAX_CHAIN + 1)
        .map(|depth| {
            let owner: Vec<String> = (1..=depth).rev().map(|n| format!("a{n}")).collect();
            let into: Vec<String> = (2..=depth).rev().map(|n| format!("a{n}")).collect();
            let into = match into.is_empty() {
                true => String::from("y.z"),
                false => format!("{}.y.z", into.join(".")),
            };
            dname(&format!("{}.z", owner.join(".")), &into)
        })
        .collect();
    let made = vec![format!("h.{}.y.z", labels(2).join("."))];
    assert_eq!(walk(&[&question], &same), Rewrites::Unread(names(&made)));
    assert_eq!(
        walk(&[&question], &same[..MAX_CHAIN]),
        Rewrites::Read(names(&made))
    );

    // Two DNAMEs one after the other make two names.
    let two = [
        dname("a.example.com", "b.example.net"),
        dname("b.example.net", "example.test"),
    ];
    let made = [
        String::from("host.b.example.net"),
        String::from("host.example.test"),
    ];
    assert_eq!(
        walk(&["host.a.example.com"], &two),
        Rewrites::Read(names(&made))
    );

    // A hostile answer: many names to start from, many DNAMEs that rewrite none of them, and
    // one DNAME above all of them. The names to start from cost no bound, so the walk makes
    // `MAX_CHAIN` names and stops there. Without that DNAME it makes none.
    let many: Vec<String> = (0..300).map(|n| format!("n{n}.x.o")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let mut unrelated: Vec<Record<'static>> = (0..300)
        .map(|n| dname(&format!("u{n}.o"), &format!("v{n}.o")))
        .collect();
    assert_eq!(walk(&many, &unrelated), Rewrites::Read(Vec::new()));
    unrelated.push(dname("x.o", "y.o"));
    let hostile = walk(&many, &unrelated);
    let Rewrites::Unread(made) = &hostile else {
        panic!("{hostile:?}");
    };
    assert_eq!(made.len(), MAX_CHAIN);
}

/// The walk of the DNAMEs reads the names above a name at the depths of the owners alone, and
/// no more than `MAX_DNAME_PROBES` of them. With no DNAME, thousands of deep targets read none.
/// With one DNAME, each name reads one, and the walk passes while it stays within the bound, and
/// is `Unread` past it.
#[test]
fn the_walk_of_the_dnames_keeps_its_cost() {
    let deep = |count: usize| -> Vec<Name<'static>> {
        let labels = vec!["l"; 60].join(".");
        (0..count)
            .map(|n| name_of(&format!("t{n}.{labels}.o")))
            .collect()
    };
    let probe = |names: &[Name<'static>], dnames: &[Record<'static>]| {
        dname_rewrites(
            &names.iter().collect::<Vec<_>>(),
            &dnames.iter().collect::<Vec<_>>(),
        )
    };
    let many = deep(3_000);
    assert_eq!(probe(&many, &[]), (Rewrites::Read(Vec::new()), 0));

    // An owner that is above none of them, at a depth of two labels.
    let elsewhere = [dname("x.p", "y.p")];
    let within = deep(MAX_DNAME_PROBES / 2);
    assert_eq!(
        probe(&within, &elsewhere),
        (Rewrites::Read(Vec::new()), MAX_DNAME_PROBES / 2)
    );
    assert_eq!(
        probe(&many, &elsewhere),
        (Rewrites::Unread(Vec::new()), MAX_DNAME_PROBES)
    );
}

/// The target of a CNAME that the cache gives back without the DNAME it was made from is read,
/// where no record of the answer is owned in the stopped zone: the guard refuses it there. The
/// zone served is the control.
#[test]
fn a_cached_synthesized_cname_into_a_stopped_zone_answers_servfail() {
    for how in Stop::BOTH {
        form(how);
        let question = Question {
            name: name_of("host.old.example.com"),
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        let plain = Asked {
            dnssec_ok: false,
            checking_disabled: false,
            authentic_data: false,
        };
        for (stopped, rcode) in [(false, Rcode::NOERROR), (true, Rcode::SERVFAIL)] {
            let service = DnsService::new().built_with(Settings {
                zones: stopping(stopped),
                ..settings()
            });
            let policy = service.inner.policy.load_full();
            let answer = Answer {
                source: Source::Cache,
                ..Answer::authoritative(vec![alias("host.old.example.com", "host.example.test")])
            };
            let guarded = held_to_stops(
                &policy,
                &question,
                (plain, &crate::stop::Clock::new()),
                answer,
            );
            assert_eq!(guarded.rcode, rcode, "stopped {stopped}");
        }
    }
}

/// A question for the CNAME of a name in class ANY, which the scrub leaves as it arrived: an
/// address owned in the stopped zone beside the CNAME out of it answers SERVFAIL. The zone
/// served is the control. The query path answers such a question NOTIMP before it asks anybody,
/// so this calls the guard itself.
#[test]
fn a_record_of_a_stopped_zone_beside_a_cname_in_class_any_answers_servfail() {
    for how in Stop::BOTH {
        form(how);
        let question = Question {
            name: name_of("host.old.example.com"),
            qtype: RecordType::CNAME,
            qclass: Class::ANY,
        };
        let plain = Asked {
            dnssec_ok: false,
            checking_disabled: false,
            authentic_data: false,
        };
        for (stopped, rcode) in [(false, Rcode::NOERROR), (true, Rcode::SERVFAIL)] {
            let service = DnsService::new().built_with(Settings {
                zones: stopping(stopped),
                ..settings()
            });
            let policy = service.inner.policy.load_full();
            let answer = Answer {
                source: Source::Forwarded,
                ..Answer::authoritative(vec![
                    alias("host.old.example.com", "x.example.org"),
                    address_of("h.example.test", [203, 0, 113, 9]),
                ])
            };
            let guarded = held_to_stops(
                &policy,
                &question,
                (plain, &crate::stop::Clock::new()),
                answer,
            );
            assert_eq!(guarded.rcode, rcode, "stopped {stopped}");
        }
    }
}

/// The chain of a failure of validation that a client with CD set reads is read for a question
/// for the CNAME of a name: where its SOA is the SOA of the stopped zone, or where its CNAME
/// leads into that zone with no SOA, that client gets SERVFAIL. The zone served is the control,
/// and the held chain stays for the client.
#[test]
fn a_held_soa_of_a_stopped_zone_answers_servfail() {
    for how in Stop::BOTH {
        form(how);
        let soa = Record::new(
            name_of("example.test"),
            Class::IN,
            Ttl::new(300).expect("a lifetime"),
            RData::Soa(dns_proto::Soa {
                mname: name_of("ns.example.test"),
                rname: name_of("admin.example.test"),
                serial: dns_proto::Serial::new(1),
                refresh: 3600,
                retry: 600,
                expire: 604_800,
                minimum: 300,
            }),
        );
        let question = Question {
            name: name_of("host.old.example.com"),
            qtype: RecordType::CNAME,
            qclass: Class::IN,
        };
        let checking_disabled = Asked {
            dnssec_ok: false,
            checking_disabled: true,
            authentic_data: false,
        };
        // The SOA of the stopped zone beside a CNAME out of it, and a CNAME into it with no SOA.
        let held = [
            (
                alias("host.old.example.com", "host.other.example"),
                vec![soa.clone()],
            ),
            (
                alias("host.old.example.com", "host.example.test"),
                Vec::new(),
            ),
        ];
        for (cname, authorities) in held {
            for (stopped, rcode) in [(false, Rcode::NOERROR), (true, Rcode::SERVFAIL)] {
                let service = DnsService::new().built_with(Settings {
                    zones: stopping(stopped),
                    ..settings()
                });
                let policy = service.inner.policy.load_full();
                let answer = Answer {
                    held: Some(Box::new(tadoru_core::BadAnswer {
                        rcode: Rcode::NOERROR,
                        answers: vec![cname.clone()],
                        authorities: authorities.clone(),
                        proofs: None,
                    })),
                    source: Source::Cache,
                    ..Answer::code(Rcode::SERVFAIL)
                };
                let guarded = held_to_stops(
                    &policy,
                    &question,
                    (checking_disabled, &crate::stop::Clock::new()),
                    answer,
                );
                let read = with_held(guarded, checking_disabled);
                assert_eq!(read.rcode, rcode, "{cname:?} stopped {stopped}");
            }
        }
    }
}

/// An answer that the cache took while the zone was served answers SERVFAIL once the zone
/// stops, with the check of rebinding on or off, and with RD clear too. The query log says
/// that the cache answered. The cache still holds it: the upstream is asked once, and the
/// answer comes back when the zone is served again. A DNAME with no CNAME made from it is left
/// out, because the cache keeps no bare DNAME. The DNAME with its CNAME stays: the cache gives
/// the CNAME back without the DNAME, and its target is still read.
#[tokio::test]
async fn a_cached_answer_into_a_stopped_zone_answers_servfail() {
    for how in Stop::BOTH {
        form(how);
        use query_log::Source::{Cache, Forwarded};
        for check in [false, true] {
            let mut answers = into_stopped_answers();
            answers.retain(|(records, ..)| {
                records
                    .iter()
                    .all(|record| record.record_type() != RecordType::DNAME)
                    || records
                        .iter()
                        .any(|record| matches!(record.rdata, RData::Cname(_)))
            });
            for (records, name, qtype, served) in answers {
                let dnames = records
                    .iter()
                    .filter(|record| record.record_type() == RecordType::DNAME)
                    .count();
                let loud = query_for(&wire_of(name), qtype);
                let mut quiet = loud.clone();
                quiet[2] &= !0x01;
                let dir = tempfile::tempdir().expect("a directory");
                let telemetry = query_log(dir.path());
                let (service, asked) = forwarding_into(records, false, check).await;
                let service = service.with_query_log(telemetry.log.clone());
                // The first answer is the upstream's, and each one after it the cache's.
                let cached = served - dnames;
                for (revision, stopped, first, after) in [
                    (1, false, (Rcode::NOERROR, served), (Rcode::NOERROR, cached)),
                    (2, true, (Rcode::SERVFAIL, 0), (Rcode::SERVFAIL, 0)),
                    (3, false, (Rcode::NOERROR, cached), (Rcode::NOERROR, cached)),
                ] {
                    let zones = stopping(stopped);
                    let settings = service.settings();
                    service.reload(Revision::new(revision), Settings { zones, ..settings });
                    for (query, expected) in [(&loud, first), (&quiet, after)] {
                        let message = answer_from(&service, query).await;
                        let case = format!("{name} {qtype} {check} {stopped} {}", query == &loud);
                        assert_eq!(sized(&message), expected, "{case}");
                    }
                }
                assert_eq!(asked.load(Ordering::Relaxed), 1, "{name} {qtype} {check}");
                let rows = wait_for_rows(&telemetry.store, 6);
                let sources: Vec<_> = rows.iter().map(|row| row.source).collect();
                assert_eq!(sources, [Cache, Cache, Cache, Cache, Cache, Forwarded]);
            }
        }
    }
}

/// A local alias whose target is outside, where the answer from there enters a stopped zone,
/// answers SERVFAIL with the local alias alone, as an alias into the stopped zone does. The
/// zone served is the control.
#[tokio::test]
async fn a_chase_into_a_stopped_zone_answers_servfail() {
    for how in Stop::BOTH {
        form(how);
        for (stopped, expected) in [(false, (Rcode::NOERROR, 3)), (true, (Rcode::SERVFAIL, 1))] {
            let records = into_stopped_answers().swap_remove(0).0;
            let (service, _) = forwarding_into(records, stopped, false).await;
            let query = query_for(&wire_of("out.home.test"), RecordType::A);
            let message = answer_from(&service, &query).await;
            assert_eq!(sized(&message), expected, "stopped {stopped}");
            let first = &message.answers[0];
            assert_eq!(
                (&first.name, &first.rdata),
                (
                    &name_of("out.home.test"),
                    &RData::Cname(name_of("www.example.com"))
                ),
                "stopped {stopped}"
            );
        }
    }
}

/// The chain of a failure of validation, which the cache holds for a client with CD set, leads
/// into the stopped zone. Such a client gets SERVFAIL, twice and with RD clear, where the zone
/// served gives it the chain, from the cache the last two times: the upstream is asked once.
/// The refusal keeps the state of the answer: code 6, the row of the query log and the count of
/// a Bogus answer, as the zone served gives them. A client without CD reads no held chain, so it
/// gets the failure as it is, with code 6, served or stopped.
///
/// Under a published stop the chain is held nowhere: the read of the route of its target meets
/// the stop and marks the work, because the lift of the stop of a primary moves no cache
/// generation. So the second client with CD asks the upstream again and gets SERVFAIL with code
/// 6, and the client with RD clear finds nothing in the cache: REFUSED with code 20, and a row
/// with no state of DNSSEC. The upstream is asked three times. Break: drop the touch in
/// `stop::published`, and the published form reads the held chain again.
#[test]
fn a_held_chain_into_a_stopped_zone_answers_servfail() {
    for how in Stop::BOTH {
        form(how);
        for (stopped, expected) in [(false, (Rcode::NOERROR, 1)), (true, (Rcode::SERVFAIL, 0))] {
            let held_nowhere = stopped && how == Stop::Published;
            let tally = browsing::Tally::default();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime");
            let dir = tempfile::tempdir().expect("a directory");
            let telemetry = query_log(dir.path());
            let rows = metrics::with_local_recorder(&tally, || {
                runtime.block_on(async {
                    let (service, asked) = signed_forwarding(|example| {
                        let mut signed = example.sign(vec![alias("www.example", "x.example.test")]);
                        signed[0].rdata = RData::Cname(name_of("h.example.test"));
                        signed
                    })
                    .await;
                    let service = service.with_query_log(telemetry.log.clone());
                    // The check of rebinding off, because it refuses such an answer before the
                    // cache.
                    let rebinding =
                        tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new());
                    let zones = stopping(stopped);
                    let settings = service.settings();
                    service.reload(
                        Revision::new(2),
                        Settings {
                            zones,
                            rebinding,
                            ..settings
                        },
                    );
                    let plain = query_with_edns(&wire_of("www.example"), RecordType::A, 1232);
                    let mut checking_disabled = plain.clone();
                    checking_disabled[3] |= 0x10;
                    let mut quiet = checking_disabled.clone();
                    quiet[2] &= !0x01;
                    let from_the_cache = match held_nowhere {
                        true => ((Rcode::REFUSED, 0), 20),
                        false => (expected, 6),
                    };
                    for (query, expected, code) in [
                        (&checking_disabled, expected, 6),
                        (&checking_disabled, expected, 6),
                        (&quiet, from_the_cache.0, from_the_cache.1),
                        (&plain, (Rcode::SERVFAIL, 0), 6),
                    ] {
                        let message = answer_from(&service, query).await;
                        let codes: Vec<u16> = message.edns.as_ref().map_or_else(Vec::new, |edns| {
                            edns.extended_errors()
                                .map(|error| error.expect("a code").code().value())
                                .collect()
                        });
                        assert_eq!(
                            (sized(&message), codes),
                            (expected, vec![code]),
                            "{how:?}, stopped {stopped}"
                        );
                    }
                    let www = ("www.example.".to_string(), RecordType::A);
                    let times = asked
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|key| **key == www)
                        .count();
                    let want = match held_nowhere {
                        true => 3,
                        false => 1,
                    };
                    assert_eq!(times, want, "{how:?}, stopped {stopped}");
                    wait_for_rows(&telemetry.store, 4)
                })
            });
            let mut states: Vec<_> = rows.iter().map(|row| row.dnssec.as_deref()).collect();
            states.sort();
            let bogus = tally.of(telemetry::DNSSEC_BOGUS, Some(("fault", "signature")));
            match held_nowhere {
                true => {
                    assert_eq!(states, [None, Some("bogus"), Some("bogus"), Some("bogus")]);
                    assert_eq!(bogus, 3, "{how:?}, the published stop");
                }
                false => {
                    assert_eq!(states, [Some("bogus"); 4], "{how:?}, stopped {stopped}");
                    assert_eq!(bogus, 4, "{how:?}, stopped {stopped}");
                }
            }
        }
    }
}

/// A Secure chain into a stopped zone answers SERVFAIL with AD clear, though the refusal keeps
/// the state of the answer. The zone served is the control: there the chain answers with AD.
#[tokio::test]
async fn a_secure_chain_into_a_stopped_zone_has_no_ad() {
    for how in Stop::BOTH {
        form(how);
        let text = "$TTL 300\n\
                    @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                    @  IN NS  ns.example.test.\n";
        let zones = zones_from(&[("host-example", "host.example.", text)]);
        let id = zone::ZoneId::new("host-example").expect("an id this test wrote");
        let stopped = Arc::new(stopped_as(&zones, &[(id.clone(), Arc::from("damaged"))], how).0);
        for (zones, rcode, authentic) in [
            (zones, Rcode::NOERROR, true),
            (stopped, Rcode::SERVFAIL, false),
        ] {
            let (service, _) = signed_forwarding(|example| {
                let mut chain = example.sign(vec![alias("www.example", "host.example")]);
                chain.extend(example.sign(vec![a_record("host.example")]));
                chain
            })
            .await;
            let rebinding = tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new());
            let settings = service.settings();
            service.reload(
                Revision::new(2),
                Settings {
                    zones,
                    rebinding,
                    ..settings
                },
            );
            let query = query_with_dnssec(&wire_of("www.example"), RecordType::A);
            let message = answer_from(&service, &query).await;
            assert_eq!(
                (message.rcode(), message.flags.authentic_data()),
                (rcode, authentic)
            );
        }
    }
}

/// A name that the set withholds with no zone there stops an answer from outside that leads into
/// it, as a stopped zone does, where nothing else of the set is stopped. A CNAME into it gets
/// SERVFAIL for the address that came beside it and for the CNAME itself, and so does the target of
/// an HTTPS record: at once, and from the cache of the time before. The cached answer comes back
/// once the name is no longer withheld, and it is served all along where nothing is withheld.
/// Break: the early return of `leads_into_stopped` reads the zones of the set alone.
#[tokio::test]
async fn an_alias_into_a_withheld_name_is_refused() {
    let into = "host.child.example.test";
    let binding = binding("svc.example.com", true, 1, into, None);
    let chain = vec![
        alias("www.example.com", into),
        address_of(into, [203, 0, 113, 9]),
    ];
    let link = vec![alias("www.example.com", into)];
    let open = example_with("192.0.2.1", None);
    let held = Arc::new(open.with_withheld(&[(
        name_of("child.example.test"),
        Arc::from("signed-before: a test"),
    )]));
    assert!(held.iter().all(|zone| !crate::stop::may_stop(zone)));
    for (records, asked_for, qtype) in [
        (chain, "www.example.com", RecordType::A),
        (link, "www.example.com", RecordType::CNAME),
        (vec![binding], "svc.example.com", RecordType::HTTPS),
    ] {
        let served = (Rcode::NOERROR, records.len());
        let refused = (Rcode::SERVFAIL, 0);
        let query = query_for(&wire_of(asked_for), qtype);
        // Each step is the set in force and what the client gets under it.
        for (case, steps) in [
            ("fresh", vec![(&held, refused)]),
            (
                "from the cache",
                vec![(&open, served), (&held, refused), (&open, served)],
            ),
            ("nothing withheld", vec![(&open, served), (&open, served)]),
        ] {
            let (upstream, asked) = answering_upstream(records.clone()).await;
            let service = service();
            for (step, (zones, expected)) in (1..).zip(steps) {
                service.reload(
                    Revision::new(step),
                    Settings {
                        forwarding: Forwarding::to(vec![upstream.clone()]),
                        zones: Arc::clone(zones),
                        ..settings()
                    },
                );
                let got = answer_from(&service, &query).await;
                assert_eq!(sized(&got), expected, "{qtype:?}, {case}, step {step}");
            }
            assert_eq!(asked.load(Ordering::Relaxed), 1, "{qtype:?}, {case}");
        }
    }
}
