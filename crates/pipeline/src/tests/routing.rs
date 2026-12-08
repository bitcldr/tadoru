//! The route of each kind of name, written by hand: the zones of an operator and of this build, the
//! forwards and the stubs, in every order that the route reads them.

use super::*;
use crate::tests::expired::{Stop, stopped_as};

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap_or_else(|| panic!("{text} is a name"))
}

/// A zone of an operator at `apex`, with `extra` lines after its SOA and NS.
fn operator(apex: &str, extra: &str) -> zone::Zone {
    let text = format!(
        "$TTL 300\n\
         @ IN SOA ns.example.com. admin.example.com. ( 1 3600 600 604800 300 )\n\
         @ IN NS  ns.example.com.\n\
         {extra}"
    );
    zone::Zone::read(
        zone::ZoneId::new(&apex.replace('.', "-")).expect("an id"),
        name(apex),
        &text,
    )
    .expect("a zone this test wrote")
}

/// A static stub at `apex`, with one server outside it.
fn stub(apex: &str, enabled: bool) -> zone::StubZone {
    let text = format!("{apex}. 300 IN NS ns.example.com.\n");
    let servers = zone::StubServers::read(&name(apex), &text).expect("a stub this test wrote");
    zone::StubZone::new(
        zone::ZoneId::new(&apex.replace('.', "-")).expect("an id"),
        name(apex),
        enabled,
        zone::StubSource::Static(servers),
    )
    .expect("a stub zone")
}

/// A forward of `suffix` to a documentation address, which no test here asks.
fn forward(suffix: &str) -> tadoru_core::Forward {
    forward_to(suffix, "192.0.2.99:53".parse().expect("an address"))
}

/// A service with the zones of this build, `zones` of an operator, `forwards` and `stubs`.
fn routed(
    zones: Vec<zone::Zone>,
    forwards: Vec<tadoru_core::Forward>,
    stubs: Vec<zone::StubZone>,
) -> DnsService {
    let zones = Arc::new(zone::Zones::new(zones, zone::Served::Locally).expect("a set of zones"));
    let stubs = zone::Stubs::new(stubs, &zones).expect("a set of stubs");
    DnsService::new().built_with(Settings {
        zones,
        stubs: Arc::new(stubs),
        forwards: tadoru_core::Forwards::of(forwards),
        ..settings()
    })
}

/// The server of most cases below.
///
/// - `home.lan`, with a cut at `sub` that a forward takes and a cut at `stubby` that a stub takes.
/// - `corp.example`, with a cut at the zone `child.corp.example`.
/// - `gp.example`, with a cut at `kid.mid.gp.example`, the zone `mid.gp.example` with no cut
///   there, and the zone `kid.mid.gp.example`.
/// - `off.lan`, turned off.
/// - The forwards `fwd.test`, `in.fwd.test`, `f.ad.corp` (inside a stub), `168.192.in-addr.arpa`
///   (at the apex of a zone of this build) and `sub.home.lan` (at a cut).
/// - The stubs `ad.corp`, `inner.ad.corp` (inside a stub), `st.fwd.test` (inside a forward),
///   `stubby.home.lan` (at a cut), `10.in-addr.arpa` (at the apex of a zone of this build) and
///   `offstub.corp`, turned off.
fn many() -> DnsService {
    routed(
        vec![
            operator(
                "home.lan",
                "nas IN A 192.168.1.10\n\
                 sub IN NS ns.example.com.\n\
                 stubby IN NS ns.example.com.\n",
            ),
            operator("corp.example", "child IN NS ns.example.com.\n"),
            operator("child.corp.example", ""),
            operator("gp.example", "kid.mid IN NS ns.example.com.\n"),
            operator("mid.gp.example", ""),
            operator("kid.mid.gp.example", ""),
            operator("off.lan", "x IN A 192.168.1.11\n").with_enabled(false),
        ],
        vec![
            forward("fwd.test"),
            forward("in.fwd.test"),
            forward("f.ad.corp"),
            forward("168.192.in-addr.arpa"),
            forward("sub.home.lan"),
        ],
        vec![
            stub("ad.corp", true),
            stub("inner.ad.corp", true),
            stub("st.fwd.test", true),
            stub("stubby.home.lan", true),
            stub("10.in-addr.arpa", true),
            stub("offstub.corp", false),
        ],
    )
}

/// What a route is, as text: the kind and the name of what answers.
fn way(route: Route<'_>) -> String {
    match route {
        Route::Zone(zone) => format!("zone {} {:?}", zone.apex(), zone.origin()),
        Route::Forwarded(forwarder) => match &forwarder.suffix {
            Some(suffix) => format!("forward {suffix}"),
            None => "forward of no suffix".to_owned(),
        },
        Route::Stub(stub) => format!("stub {}", stub.apex),
        Route::Upstream => "upstream".to_owned(),
    }
}

/// The route of `name` of `qtype` under the policy of `service`, with DO as `dnssec_ok` says.
fn route_of(service: &DnsService, name: &Name<'_>, qtype: RecordType, dnssec_ok: bool) -> String {
    let policy = service.inner.policy.load();
    let question = Question {
        name: name.clone(),
        qtype,
        qclass: Class::IN,
    };
    way(policy.route(&question, dnssec_ok, &crate::stop::Clock::new()))
}

/// Each row: the name, the type, the DO bit, and the route written by hand.
fn check(service: &DnsService, rows: &[(Name<'static>, RecordType, bool, &str)]) {
    for (asked, qtype, dnssec_ok, expected) in rows {
        assert_eq!(
            route_of(service, asked, *qtype, *dnssec_ok),
            *expected,
            "{asked} {qtype:?} DO {dnssec_ok}"
        );
    }
}

/// A name of 255 wire bytes: four long labels in front of `suffix`, whose wire form is 10 bytes.
fn longest_under(suffix: &str) -> Name<'static> {
    let text = format!(
        "{a}.{a}.{a}.{b}.{suffix}",
        a = "A".repeat(63),
        b = "b".repeat(52)
    );
    let longest = name(&text);
    assert_eq!(longest.wire_len(), 255, "the name is at its bound");
    longest
}

/// The names of the zones, the forwards and the stubs, in any case, at a label boundary only.
#[test]
fn each_name_takes_the_route_of_its_longest_cover() {
    const A: RecordType = RecordType::A;
    const PTR: RecordType = RecordType::PTR;
    check(
        &many(),
        &[
            (name("nas.home.lan"), A, false, "zone home.lan. Operator"),
            (name("NAS.Home.LAN"), A, false, "zone home.lan. Operator"),
            (name("dc.ad.corp"), A, false, "stub ad.corp."),
            (name("DC.AD.Corp"), A, false, "stub ad.corp."),
            (name("a.inner.ad.corp"), A, false, "stub inner.ad.corp."),
            (name("y.f.ad.corp"), A, false, "forward f.ad.corp."),
            (name("a.fwd.test"), A, false, "forward fwd.test."),
            (name("A.FWD.Test"), A, false, "forward fwd.test."),
            (name("fwd.test"), A, false, "forward fwd.test."),
            (name("b.in.fwd.test"), A, false, "forward in.fwd.test."),
            (name("x.st.fwd.test"), A, false, "stub st.fwd.test."),
            // A suffix starts at a label, so neither of these is under `fwd.test`.
            (name("xfwd.test"), A, false, "zone test. BuiltIn"),
            (name("a\\.fwd.test"), A, false, "zone test. BuiltIn"),
            (name("fwd\\.test"), A, false, "upstream"),
            (name("x\\004fwd.test"), A, false, "zone test. BuiltIn"),
            (Name::root(), A, false, "upstream"),
            (name("www.example.com"), A, false, "upstream"),
            (longest_under("fwd.test"), A, false, "forward fwd.test."),
            (
                longest_under("home.lan"),
                A,
                false,
                "zone home.lan. Operator",
            ),
            // A forward beats the zone of this build at its apex, and a stub does too.
            (
                name("1.1.168.192.in-addr.arpa"),
                PTR,
                false,
                "forward 168.192.in-addr.arpa.",
            ),
            (
                name("1.16.172.in-addr.arpa"),
                PTR,
                false,
                "zone 16.172.in-addr.arpa. BuiltIn",
            ),
            (
                name("1.10.in-addr.arpa"),
                PTR,
                false,
                "stub 10.in-addr.arpa.",
            ),
            // A zone of an operator answers a name below its cut, and its referral arm goes on.
            (name("x.sub.home.lan"), A, false, "zone home.lan. Operator"),
            (
                name("x.stubby.home.lan"),
                A,
                false,
                "zone home.lan. Operator",
            ),
            // A zone and a stub that are off answer nothing.
            (name("x.off.lan"), A, false, "upstream"),
            (name("x.offstub.corp"), A, false, "upstream"),
            (
                name("_dns.resolver.arpa"),
                RecordType::SVCB,
                false,
                "zone resolver.arpa. BuiltIn",
            ),
        ],
    );
}

/// A DS question asks the zone above a cut, and a stub's DS question the route above the stub.
#[test]
fn a_ds_question_takes_the_route_of_the_parent_side() {
    const A: RecordType = RecordType::A;
    const DS: RecordType = RecordType::DS;
    check(
        &many(),
        &[
            // The apex of a zone whose parent zone holds the cut asks the parent.
            (
                name("child.corp.example"),
                DS,
                false,
                "zone corp.example. Operator",
            ),
            (
                name("child.corp.example"),
                A,
                false,
                "zone child.corp.example. Operator",
            ),
            // A middle zone with no cut is passed over, to the grandparent with the cut.
            (
                name("kid.mid.gp.example"),
                DS,
                false,
                "zone gp.example. Operator",
            ),
            // No zone above holds the cut, so the zone answers its own DS question.
            (name("home.lan"), DS, true, "zone home.lan. Operator"),
            // The DS question at the apex of a stub moves up one name, once.
            (name("st.fwd.test"), DS, false, "forward fwd.test."),
            (name("inner.ad.corp"), DS, false, "stub ad.corp."),
            (name("ad.corp"), DS, false, "upstream"),
            // The parent of a stub at the apex of a zone of this build is not in that zone.
            (name("10.in-addr.arpa"), DS, false, "upstream"),
            // RFC 8375 section 4: the DS set of `home.arpa` with DO is the public one.
            (name("home.arpa"), DS, true, "upstream"),
            (name("HOME.Arpa"), DS, true, "upstream"),
            (name("home.arpa"), DS, false, "zone home.arpa. BuiltIn"),
            (name("x.home.arpa"), DS, true, "zone home.arpa. BuiltIn"),
        ],
    );
}

/// A DS question at the apex of a child is the parent's, which answers it stopped as well, and a
/// copy past its deadline as well.
#[test]
fn a_stopped_parent_still_takes_the_ds_question_of_its_child() {
    for how in Stop::BOTH {
        let service = many();
        let mut settings = settings_of(&service);
        let id = zone::ZoneId::new("corp-example").expect("an id");
        settings.zones = Arc::new(stopped_as(&settings.zones, &[(id, Arc::from("a test"))], how).0);
        let service = service.built_with(settings);
        check(
            &service,
            &[
                (
                    name("child.corp.example"),
                    RecordType::DS,
                    false,
                    "zone corp.example. Operator",
                ),
                (
                    name("x.corp.example"),
                    RecordType::A,
                    false,
                    "zone corp.example. Operator",
                ),
            ],
        );
    }
}

/// `resolver.arpa` stays with the zone of this build, whatever an operator wrote at `arpa`. The
/// zone of the operator at `arpa` beats the forward for `arpa` and every deeper zone of this
/// build.
#[test]
fn resolver_arpa_stays_here_under_a_zone_and_a_forward_at_arpa() {
    const A: RecordType = RecordType::A;
    const PTR: RecordType = RecordType::PTR;
    const SVCB: RecordType = RecordType::SVCB;
    check(
        &routed(
            vec![operator("arpa", "")],
            vec![forward("arpa")],
            Vec::new(),
        ),
        &[
            (
                name("_dns.resolver.arpa"),
                SVCB,
                false,
                "zone resolver.arpa. BuiltIn",
            ),
            (
                name("x.Resolver.ARPA"),
                A,
                false,
                "zone resolver.arpa. BuiltIn",
            ),
            (name("1.10.in-addr.arpa"), PTR, false, "zone arpa. Operator"),
            (name("x.home.arpa"), A, false, "zone arpa. Operator"),
        ],
    );
    check(
        &routed(Vec::new(), vec![forward("arpa")], Vec::new()),
        &[
            (
                name("x.resolver.arpa"),
                A,
                false,
                "zone resolver.arpa. BuiltIn",
            ),
            (name("1.10.in-addr.arpa"), PTR, false, "forward arpa."),
        ],
    );
}

/// A forward for `home.arpa` takes its names and its DS question without DO, and the DS question
/// with DO still leaves for the public answer.
#[test]
fn a_forward_for_home_arpa_leaves_its_ds_question_with_do_to_the_upstream() {
    const A: RecordType = RecordType::A;
    const DS: RecordType = RecordType::DS;
    check(
        &routed(Vec::new(), vec![forward("home.arpa")], Vec::new()),
        &[
            (name("home.arpa"), DS, true, "upstream"),
            (name("home.arpa"), DS, false, "forward home.arpa."),
            (name("nas.home.arpa"), A, false, "forward home.arpa."),
        ],
    );
}

/// A forward at the root covers every name no longer route takes. `config` refuses it, and the
/// rule of the longest suffix holds for it all the same.
#[test]
fn a_forward_at_the_root_covers_every_other_name() {
    check(
        &routed(
            vec![operator("home.lan", "")],
            vec![forward("."), forward("fwd.test")],
            Vec::new(),
        ),
        &[
            (name("www.example.com"), RecordType::A, false, "forward ."),
            (Name::root(), RecordType::NS, false, "forward ."),
            (
                name("a.fwd.test"),
                RecordType::A,
                false,
                "forward fwd.test.",
            ),
            (
                name("nas.home.lan"),
                RecordType::A,
                false,
                "zone home.lan. Operator",
            ),
        ],
    );
}

/// `forward_for` gives the longest forward whatever stub lies below it, and `elsewhere` the longer
/// of the two.
#[test]
fn the_forward_of_a_name_and_its_route_elsewhere_read_their_own_sets() {
    let service = many();
    let policy = service.inner.policy.load();
    let rows: [(&str, Option<&str>, &str); 6] = [
        ("dc.st.fwd.test", Some("fwd.test."), "stub st.fwd.test."),
        ("y.f.ad.corp", Some("f.ad.corp."), "forward f.ad.corp."),
        ("dc.ad.corp", None, "stub ad.corp."),
        ("A.Fwd.Test", Some("fwd.test."), "forward fwd.test."),
        (
            "x.sub.home.lan",
            Some("sub.home.lan."),
            "forward sub.home.lan.",
        ),
        ("www.example.com", None, "upstream"),
    ];
    for (asked, forward, elsewhere) in rows {
        let asked = name(asked);
        let found = policy
            .forward_for(&asked)
            .map(|(entry, _)| entry.suffix().to_string());
        assert_eq!(found.as_deref(), forward, "the forward of {asked}");
        assert_eq!(
            way(policy.elsewhere(&asked)),
            elsewhere,
            "elsewhere {asked}"
        );
    }
}

/// A client inside the recursion list and outside the `query_from` of a zone asks for a name
/// below a cut of that zone, where a stub sits under a forward that covers the zone. The forward
/// answers it, as a forward covers a name of a narrowed zone, and the stub inside does not hide
/// the forward.
#[tokio::test]
async fn a_narrowed_zone_sends_a_stranger_of_the_zone_to_the_forward_above_a_stub() {
    let (router, _keep) = fake_router([198, 51, 100, 42]).await;
    let zones = Arc::new(
        zone::Zones::new(
            vec![operator("corp.example", "ad IN NS ns.example.com.\n")],
            zone::Served::Upstream,
        )
        .expect("a set of zones"),
    );
    let stubs = zone::Stubs::new(vec![stub("ad.corp.example", true)], &zones).expect("stubs");
    let service = DnsService::new().built_with(Settings {
        zones,
        stubs: Arc::new(stubs),
        forwards: tadoru_core::Forwards::of(vec![forward_to("example", router)]),
        zone_query_from: vec![dns_proto::IpNet::parse("192.168.1.0/24").expect("a range")],
        ..settings()
    });
    let query = query_for(b"\x02dc\x02ad\x04corp\x07example\x00", RecordType::A);
    let outside: std::net::IpAddr = "198.51.100.7".parse().expect("an address");
    let ctx =
        context(Transport::Udp).with_client(crate::tests::peer(SocketAddr::new(outside, 5353)));
    let mut out = Vec::new();
    service.handle(&query, ctx, &mut out).await;
    let message = Message::parse(&out).expect("a response");
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    assert_eq!(
        message.answers[0].rdata,
        RData::A([198, 51, 100, 42].into())
    );
}

/// A message with no question, or with two, is FORMERR for every client, before any rule that
/// reads the question: a client inside the recursion list and a stranger alike.
#[tokio::test]
async fn a_message_without_one_question_is_formerr_for_every_client() {
    let service = DnsService::new().built_with(Settings {
        recursion: tadoru_core::Recursion::default(),
        zones: zones_from(&[("home-lan", "home.lan.", HOME_LAN)]),
        ..settings()
    });
    let none = vec![0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut two = query_for(b"\x03nas\x04home\x03lan\x00", RecordType::A);
    two[5] = 2;
    two.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
    for client in ["192.168.1.50", "198.51.100.7"] {
        let ip: std::net::IpAddr = client.parse().expect("an address");
        for query in [&none, &two] {
            let ctx =
                context(Transport::Udp).with_client(crate::tests::peer(SocketAddr::new(ip, 5353)));
            let mut out = Vec::new();
            let outcome = service.handle(query, ctx, &mut out).await;
            assert_eq!(outcome, Response::Answered, "{client}");
            let message = Message::parse(&out).expect("a response");
            assert_eq!(message.rcode(), Rcode::FORMERR, "{client}");
        }
    }
}

/// The zone of the test of the questions.
const HOME_LAN: &str = "$TTL 300\n\
     @   IN SOA ns.home.lan. admin.home.lan. ( 1 3600 600 604800 300 )\n\
     @   IN NS  ns.home.lan.\n\
     ns  IN A   192.168.1.1\n\
     nas IN A   192.168.1.10\n";

/// xorshift64 of a fixed seed, so each run reads the same names.
fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

/// A name in any case takes the route of the same name in lower case, with labels in front of it
/// or not, for a question of each type that the rules read apart.
#[test]
fn a_name_in_any_case_takes_the_route_of_its_lower_case() {
    let service = many();
    let bases = [
        "nas.home.lan",
        "x.sub.home.lan",
        "dc.ad.corp",
        "a.inner.ad.corp",
        "y.f.ad.corp",
        "a.fwd.test",
        "b.in.fwd.test",
        "x.st.fwd.test",
        "st.fwd.test",
        "inner.ad.corp",
        "xfwd.test",
        "1.1.168.192.in-addr.arpa",
        "1.10.in-addr.arpa",
        "10.in-addr.arpa",
        "child.corp.example",
        "kid.mid.gp.example",
        "home.arpa",
        "_dns.resolver.arpa",
        "x.off.lan",
        "www.example.com",
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15;
    for round in 0..600 {
        let base = bases[round % bases.len()];
        let mut text = String::new();
        for _ in 0..next(&mut state) % 3 {
            text.push_str(&format!("q{}.", next(&mut state) % 9));
        }
        text.push_str(base);
        let lower = name(&text);
        let mixed: String = text
            .chars()
            .map(|letter| match next(&mut state) % 2 {
                0 => letter.to_ascii_uppercase(),
                _ => letter,
            })
            .collect();
        let mixed = name(&mixed);
        for qtype in [RecordType::A, RecordType::DS] {
            for dnssec_ok in [false, true] {
                assert_eq!(
                    route_of(&service, &mixed, qtype, dnssec_ok),
                    route_of(&service, &lower, qtype, dnssec_ok),
                    "{mixed} {qtype:?} DO {dnssec_ok}"
                );
            }
        }
    }
}

/// The routes that `service` reads for one query of `query` from `client`.
async fn routes_of(service: &DnsService, query: &[u8], client: &str) -> (usize, Rcode) {
    let ip: std::net::IpAddr = client.parse().expect("an address");
    let ctx = context(Transport::Udp).with_client(crate::tests::peer(SocketAddr::new(ip, 5353)));
    let mut out = Vec::new();
    let before = crate::route::hooks::routes();
    service.handle(query, ctx, &mut out).await;
    let routes = crate::route::hooks::routes() - before;
    (routes, Message::parse(&out).expect("a response").rcode())
}

/// A query reads its route once: a client inside the recursion list, and a stranger, whose gate
/// reads the route that the answer then takes. A blocked name is answered before it has a route.
#[tokio::test]
async fn a_query_reads_its_route_once() {
    let (router, _keep) = fake_router([198, 51, 100, 42]).await;
    let service = DnsService::new().built_with(Settings {
        recursion: tadoru_core::Recursion::default(),
        zones: zones_from(&[("home-lan", "home.lan.", HOME_LAN)]),
        forwards: tadoru_core::Forwards::of(vec![forward_to("fwd.test", router)]),
        ..settings()
    });
    let zone_name = query_for(b"\x03nas\x04home\x03lan\x00", RecordType::A);
    let forwarded = query_for(b"\x01a\x03fwd\x04test\x00", RecordType::A);
    let inside = "192.168.1.50";
    let stranger = "198.51.100.7";
    assert_eq!(
        routes_of(&service, &zone_name, inside).await,
        (1, Rcode::NOERROR)
    );
    assert_eq!(
        routes_of(&service, &forwarded, inside).await,
        (1, Rcode::NOERROR)
    );
    assert_eq!(
        routes_of(&service, &zone_name, stranger).await,
        (1, Rcode::NOERROR)
    );
    assert_eq!(
        routes_of(&service, &forwarded, stranger).await,
        (1, Rcode::REFUSED)
    );

    let blocked = blocking(&["ads.example.com"], &[], &[], &[]);
    let ads = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
    assert_eq!(routes_of(&blocked, &ads, inside).await, (0, Rcode::NOERROR));
}
